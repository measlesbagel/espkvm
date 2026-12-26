/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "oidc_api.h"

#include <stdatomic.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#include "esp_heap_caps.h"
#include "esp_sntp.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/task.h"
#include "mbedtls/platform_util.h"
#include "nvs.h"

#include "http_priv.h"
#include "http_recv.h"
#include "kvm_auth.h"
#include "kvm_caps.h"
#include "kvm_settings.h"
#include "oidc_client.h"
#include "web_priv.h"

#define BINDING "__Host-kvm_oidc"
#define CLEAR_BINDING BINDING "=; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=0"
#define CONFIG_KEY "oidc"
#define MAX_DOCUMENT 2048
#define LOGIN_SLOTS 4

/* httpd owns all state transitions. A single worker takes a snapshot for the
 * slow TLS operations and returns it to httpd before issuing any cookie. */
typedef struct {
    oidc_config_t cfg;
    oidc_endpoints_t ep;
    oidc_flow_t flow;
    uint32_t generation;
    bool test;
    uint8_t owner[32];
    httpd_req_t *req;
    char *code;
    char *url;
    bool verified;
    oidc_identity_t id;
    cJSON *groups;
} login_t;

static oidc_config_t s_cfg;
static uint32_t s_generation;
static atomic_bool s_busy;
static login_t *s_pending[LOGIN_SLOTS + 1]; /* reserve one for an owner's test */
static char *s_result;
static uint8_t s_owner[32];
static int64_t s_result_until;

static void release(login_t *job)
{
    if (job) {
        free(job->code);
        free(job->url);
        cJSON_Delete(job->groups);
        mbedtls_platform_zeroize(job, sizeof(*job));
        free(job);
    }
}

static void prune(int64_t now)
{
    for (size_t i = 0; i <= LOGIN_SLOTS; ++i) {
        if (s_pending[i] && now >= s_pending[i]->flow.deadline_us) {
            release(s_pending[i]);
            s_pending[i] = NULL;
        }
    }
    if (now >= s_result_until) {
        free(s_result);
        s_result = NULL;
    }
}

void oidc_cancel_pending(void)
{
    ++s_generation;
    prune(INT64_MAX);
}

static bool ready(void)
{
    return kvm_cap_available(KVM_CAP_OIDC) && kvm_setting_bool("sec_https") &&
           kvm_auth_required() && kvm_auth_password_set();
}

static bool clock_ready(void)
{
    /* A browser-supplied clock is useful for recordings, but cannot vouch for
     * a certificate or token. IDF's completed flag clears on the first read. */
    static bool synced;
    synced = synced || esp_sntp_get_sync_status() == SNTP_SYNC_STATUS_COMPLETED;
    return synced && time(NULL) >= 1735689600LL;
}

static bool same_console(httpd_req_t *req, const oidc_config_t *cfg, bool check_origin)
{
    char host[sizeof(cfg->origin)], origin[sizeof(cfg->origin)];
    bool sent = check_origin && httpd_req_get_hdr_value_len(req, "Origin");
    return httpd_req_get_hdr_value_str(req, "Host", host, sizeof(host)) == ESP_OK &&
           (!sent || httpd_req_get_hdr_value_str(req, "Origin", origin, sizeof(origin)) == ESP_OK) &&
           oidc_origin_matches(cfg, host, sent ? origin : NULL);
}

const char *oidc_provider(httpd_req_t *req)
{
    return s_cfg.enabled && ready() && same_console(req, &s_cfg, false) ? s_cfg.label : NULL;
}

bool oidc_mcp_active(httpd_req_t *req)
{
    return s_cfg.mcp && ready() && kvm_setting_bool("agent_api") &&
           same_console(req, &s_cfg, false);
}

bool oidc_mcp_challenge(httpd_req_t *req, const char *err, const char *scope, char *out, size_t cap)
{
    return oidc_mcp_active(req) && oidc_mcp_www_authenticate(&s_cfg, err, scope, out, cap);
}

static bool extract_jwt_bearer(httpd_req_t *req, char **out)
{
    const size_t len = httpd_req_get_hdr_value_len(req, "Authorization");
    if (len < 12 || len > OIDC_TOKEN_MAX + 7) {
        return false;
    }
    char *hdr = heap_caps_malloc(len + 1, MALLOC_CAP_SPIRAM);
    if (!hdr) {
        return false;
    }
    bool ok = httpd_req_get_hdr_value_str(req, "Authorization", hdr, len + 1) == ESP_OK &&
              strncasecmp(hdr, "Bearer ", 7) == 0;
    const char *tok = hdr + 7;
    const char *first = ok ? strchr(tok, '.') : NULL;
    const char *second = first ? strchr(first + 1, '.') : NULL;
    ok = ok && first && second && !strchr(second + 1, '.');
    if (ok && out) {
        memmove(hdr, tok, strlen(tok) + 1);
        *out = hdr;
        return true;
    }
    mbedtls_platform_zeroize(hdr, len + 1);
    free(hdr);
    return ok;
}

bool oidc_mcp_has_jwt_bearer(httpd_req_t *req)
{
    return extract_jwt_bearer(req, NULL);
}

static esp_err_t error(httpd_req_t *req, const char *status, const char *reason)
{
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return send_json_error(req, status, reason);
}

static cJSON *document(httpd_req_t *req)
{
    size_t len = req->content_len;
    if (!len || len > MAX_DOCUMENT) {
        return NULL;
    }
    char *raw = malloc(len + 1);
    if (!raw) {
        return NULL;
    }
    cJSON *obj = NULL;
    if (kvm_recv_all(req, raw, (int)len) == (int)len) {
        raw[len] = 0;
        obj = oidc_parse(raw, len);
    }
    mbedtls_platform_zeroize(raw, len + 1);
    free(raw);
    return obj;
}

static void load_config(void)
{
    nvs_handle_t nvs;
    if (nvs_open(AUTH_NVS_NAMESPACE, NVS_READONLY, &nvs) != ESP_OK) {
        return;
    }
    size_t len = 0;
    if (nvs_get_str(nvs, CONFIG_KEY, NULL, &len) == ESP_OK && len && len <= MAX_DOCUMENT + 1) {
        char *raw = malloc(len);
        if (raw && nvs_get_str(nvs, CONFIG_KEY, raw, &len) == ESP_OK) {
            cJSON *obj = oidc_parse(raw, len - 1);
            if (!oidc_config_read(obj, &s_cfg)) {
                memset(&s_cfg, 0, sizeof(s_cfg));
            }
            cJSON_Delete(obj);
        }
        free(raw);
    }
    nvs_close(nvs);
    kvm_caps_oidc_enabled(s_cfg.enabled || s_cfg.mcp);
}

static bool save_config(const oidc_config_t *cfg)
{
    char *json = cfg ? oidc_config_json(cfg) : NULL;
    if (cfg && !json) {
        return false;
    }
    nvs_handle_t nvs;
    esp_err_t err = nvs_open(AUTH_NVS_NAMESPACE, NVS_READWRITE, &nvs);
    if (err == ESP_OK) {
        err = json ? nvs_set_str(nvs, CONFIG_KEY, json) : nvs_erase_key(nvs, CONFIG_KEY);
        if (err == ESP_OK || (!json && err == ESP_ERR_NVS_NOT_FOUND)) {
            err = nvs_commit(nvs);
        }
        nvs_close(nvs);
    }
    free(json);
    return err == ESP_OK;
}

static esp_err_t config_get(httpd_req_t *req)
{
    if (!ready() || !kvm_auth_check(req)) {
        return kvm_auth_challenge(req);
    }
    char *cfg = s_cfg.issuer[0] ? oidc_config_json(&s_cfg) : strdup("null");
    char *json = NULL;
    if (cfg && asprintf(&json, "{\"config\":%s,\"clockReady\":%s}", cfg,
                        clock_ready() ? "true" : "false") < 0) {
        json = NULL;
    }
    free(cfg);
    return send_json_owned(req, json);
}

static esp_err_t config_put(httpd_req_t *req)
{
    if (!ready() || !kvm_auth_check(req)) {
        return kvm_auth_challenge(req);
    }
    if (kvm_auth_attempt_locked()) {
        return error(req, "429 Too Many Requests", "try again later");
    }
    cJSON *body = document(req);
    cJSON *cfg = cJSON_GetObjectItemCaseSensitive(body, "config");
    char *current = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(body, "current"));
    oidc_config_t next = {0};
    bool clear = cJSON_IsNull(cfg);
    bool valid = clear || oidc_config_read(cfg, &next);
    bool password = valid && auth_oidc_password(current);
    if (current) {
        mbedtls_platform_zeroize(current, strlen(current));
    }
    cJSON_Delete(body);
    if (!valid) {
        return error(req, "400 Bad Request", "invalid OIDC settings");
    }
    if (!password) {
        return error(req, "403 Forbidden", "the current password is wrong");
    }
    if (!save_config(clear ? NULL : &next)) {
        return error(req, "500 Internal Server Error", "could not store OIDC settings");
    }
    oidc_cancel_pending();
    s_cfg = next;
    kvm_caps_oidc_enabled(s_cfg.enabled || s_cfg.mcp);
    auth_oidc_revoke(req->handle);
    return send_ok(req);
}

static esp_err_t test_get(httpd_req_t *req)
{
    uint8_t owner[32];
    if (!ready() || !kvm_auth_check(req) || !kvm_auth_session_of(req, owner)) {
        return kvm_auth_challenge(req);
    }
    prune(esp_timer_get_time());
    if (!s_result || memcmp(owner, s_owner, sizeof(owner))) {
        return error(req, "404 Not Found", "no test for this session");
    }
    char *json = s_result;
    s_result = NULL;
    return send_json_owned(req, json);
}

static bool preview(login_t *job)
{
    cJSON *o = cJSON_CreateObject();
    const char *role = job->id.role == OIDC_OWNER ? "owner" :
                       job->id.role == OIDC_VIEWER ? "viewer" : "denied";
    char *json = NULL;
    if (o && cJSON_AddStringToObject(o, "subject", job->id.subject) &&
        cJSON_AddStringToObject(o, "username", job->id.username) &&
        cJSON_AddStringToObject(o, "role", role) && cJSON_AddItemToObject(o, "groups", job->groups)) {
        job->groups = NULL;
        json = cJSON_PrintUnformatted(o);
    }
    cJSON_Delete(o);
    if (!json) {
        return false;
    }
    free(s_result);
    s_result = json;
    memcpy(s_owner, job->owner, sizeof(s_owner));
    s_result_until = esp_timer_get_time() + 120000000LL;
    return true;
}

static esp_err_t redirect(httpd_req_t *req, const char *target)
{
    /* No code, state, token or identity in the destination or the page URL. */
    httpd_resp_set_status(req, "303 See Other");
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    httpd_resp_set_hdr(req, "Location", target);
    return httpd_resp_send(req, NULL, 0);
}

static bool send_start(login_t *job)
{
    cJSON *o = cJSON_CreateObject();
    char *json = NULL;
    if (o && cJSON_AddStringToObject(o, "url", job->url)) {
        json = cJSON_PrintUnformatted(o);
    }
    cJSON_Delete(o);
    if (!json) {
        error(job->req, "503 Service Unavailable", "OIDC worker unavailable");
        return false;
    }
    char cookie[160];
    snprintf(cookie, sizeof(cookie), BINDING "=%s; Path=/; Secure; HttpOnly; SameSite=Lax; Max-Age=%d",
             job->flow.binding, OIDC_TRANSACTION_S);
    if (httpd_resp_set_hdr(job->req, "Set-Cookie", cookie) != ESP_OK) {
        free(json);
        error(job->req, "503 Service Unavailable", "OIDC worker unavailable");
        return false;
    }
    return send_json_owned(job->req, json) == ESP_OK;
}

static void keep(login_t *job)
{
    /* Bound unauthenticated RAM use. A lost tab cannot block all new logins
     * for five minutes and public starts cannot evict the owner's test. */
    size_t slot = LOGIN_SLOTS;
    if (!job->test) {
        slot = 0;
        for (size_t i = 0; i < LOGIN_SLOTS; ++i) {
            if (!s_pending[i]) {
                slot = i;
                break;
            }
            if (s_pending[i]->flow.deadline_us < s_pending[slot]->flow.deadline_us) {
                slot = i;
            }
        }
    }
    release(s_pending[slot]);
    job->req = NULL;
    free(job->url);
    job->url = NULL;
    s_pending[slot] = job;
}

static void finish(void *arg)
{
    login_t *job = arg;
    httpd_req_t *req = job->req;
    bool valid = job->generation == s_generation && ready() && clock_ready() &&
                 (!job->test || kvm_auth_session_alive(job->owner)) &&
                 esp_timer_get_time() < job->flow.deadline_us;
    if (!job->code) {
        if (valid && job->url) {
            if (send_start(job)) {
                keep(job);
                job = NULL;
            }
        } else {
            error(req, "502 Bad Gateway", "OIDC discovery failed");
        }
    } else {
        httpd_resp_set_hdr(req, "Set-Cookie", CLEAR_BINDING);
        char cookie[192];
        const char *target = job->test ? "/#oidc-test-error" : "/#oidc-error";
        if (valid && job->verified && job->id.expires_at > time(NULL)) {
            if (job->test) {
                if (preview(job)) {
                    target = "/#oidc-test";
                }
            } else if (job->id.role == OIDC_DENIED) {
                target = "/#oidc-denied";
            } else if (auth_oidc_login(req, &job->id, cookie, sizeof(cookie))) {
                target = "/";
            }
        }
        redirect(req, target);
    }
    web_async_complete(req);
    release(job);
    atomic_store(&s_busy, false);
}

static void worker(void *arg)
{
    login_t *job = arg;
    int64_t now = esp_timer_get_time();
    if (job->code) {
        job->verified = oidc_exchange(&job->cfg, &job->ep, &job->flow, job->code, now,
                                      &job->id, job->test ? &job->groups : NULL);
    } else if (oidc_discover(&job->cfg, &job->ep, now, job->test) &&
               oidc_begin(&job->flow, esp_timer_get_time())) {
        job->url = oidc_authorize_url(&job->cfg, &job->ep, &job->flow);
    }
    if (httpd_queue_work(job->req->handle, finish, job) != ESP_OK) {
        error(job->req, "503 Service Unavailable", "OIDC worker unavailable");
        web_async_complete(job->req);
        release(job);
        atomic_store(&s_busy, false);
    }
    vTaskDeleteWithCaps(NULL);
}

static esp_err_t submit(httpd_req_t *req, login_t *job)
{
    if (atomic_exchange(&s_busy, true)) {
        bool callback = job->code != NULL;
        bool test = job->test;
        release(job);
        if (callback) {
            return redirect(req, test ? "/#oidc-test-error" : "/#oidc-error");
        }
        return error(req, "429 Too Many Requests", "OIDC busy");
    }
    if (web_async_begin(req, &job->req) != ESP_OK) {
        release(job);
        atomic_store(&s_busy, false);
        return error(req, "503 Service Unavailable", "OIDC worker unavailable");
    }
    if (xTaskCreateWithCaps(worker, "oidc", 20 * 1024, job, 5, NULL, MALLOC_CAP_SPIRAM) != pdPASS) {
        error(job->req, "503 Service Unavailable", "OIDC worker unavailable");
        web_async_complete(job->req);
        release(job);
        atomic_store(&s_busy, false);
    }
    return ESP_OK;
}

static esp_err_t start(httpd_req_t *req)
{
    static int64_t next_start;
    char marker[8];
    if (!ready() || httpd_req_get_hdr_value_str(req, KVM_CONSOLE_HEADER, marker, sizeof(marker)) != ESP_OK ||
        strcmp(marker, "1") || !kvm_auth_origin_ok(req)) {
        return error(req, "403 Forbidden", "OIDC sign-in unavailable");
    }
    cJSON *body = document(req);
    if (!body) {
        return error(req, "400 Bad Request", "invalid OIDC request");
    }
    const cJSON *draft = cJSON_GetObjectItemCaseSensitive(body, "test");
    if (draft && !kvm_auth_check(req)) {
        cJSON_Delete(body);
        return kvm_auth_challenge(req);
    }
    int64_t now = esp_timer_get_time();
    prune(now);
    if (atomic_load(&s_busy) || (!draft && now < next_start)) {
        cJSON_Delete(body);
        return error(req, "429 Too Many Requests", "OIDC busy");
    }
    login_t *job = calloc(1, sizeof(*job));
    if (!job) {
        cJSON_Delete(body);
        return error(req, "503 Service Unavailable", "OIDC worker unavailable");
    }
    job->generation = s_generation;
    job->test = draft != NULL;
    bool ok;
    if (job->test) {
        ok = oidc_config_read(draft, &job->cfg) && kvm_auth_session_of(req, job->owner);
    } else {
        job->cfg = s_cfg;
        ok = !body->child && job->cfg.enabled;
    }
    cJSON_Delete(body);
    if (!ok || !same_console(req, &job->cfg, true)) {
        release(job);
        return error(req, "400 Bad Request", "check OIDC settings and console origin");
    }
    if (!clock_ready()) {
        release(job);
        return error(req, "409 Conflict", "waiting for NTP synchronization");
    }
    next_start = now + 1000000;
    return submit(req, job);
}

static esp_err_t callback(httpd_req_t *req)
{
    int64_t now = esp_timer_get_time();
    prune(now);
    char binding[OIDC_RANDOM_CHARS + 1];
    size_t len = httpd_req_get_url_query_len(req);
    if (!ready() || !clock_ready() || !len || len > CONFIG_HTTPD_MAX_URI_LEN ||
        !auth_cookie(req, BINDING, binding, sizeof(binding))) {
        return redirect(req, "/#oidc-error");
    }
    char *query = malloc(len + 1);
    char *code, *state, *issuer;
    login_t *job = NULL;
    if (query && httpd_req_get_url_query_str(req, query, len + 1) == ESP_OK &&
        oidc_callback_query(query, &code, &state, &issuer)) {
        for (size_t i = 0; i <= LOGIN_SLOTS; ++i) {
            login_t *p = s_pending[i];
            if (p && oidc_bound(&p->flow, state, binding, now) &&
                (!issuer || !strcmp(issuer, p->cfg.issuer)) && same_console(req, &p->cfg, false)) {
                /* Consume before leaving httpd, even if the exchange fails. */
                job = p;
                s_pending[i] = NULL;
                job->code = code ? strdup(code) : NULL;
                break;
            }
        }
    }
    free(query);
    if (!job || !job->code || (job->test && !kvm_auth_session_alive(job->owner))) {
        bool test = job && job->test;
        if (job) {
            httpd_resp_set_hdr(req, "Set-Cookie", CLEAR_BINDING);
        }
        release(job);
        return redirect(req, test ? "/#oidc-test-error" : "/#oidc-error");
    }
    return submit(req, job);
}

typedef struct {
    oidc_config_t cfg;
    uint32_t generation;
    httpd_req_t *req;
    char *token;
    char *body;
    oidc_mcp_dispatch_t dispatch;
    oidc_result_t result;
    uint8_t scopes;
} mcp_auth_t;

static void mcp_release(mcp_auth_t *job)
{
    if (job) {
        if (job->token) {
            mbedtls_platform_zeroize(job->token, strlen(job->token));
            free(job->token);
        }
        free(job->body);
        mbedtls_platform_zeroize(job, sizeof(*job));
        free(job);
    }
}

static void mcp_finish(void *arg)
{
    mcp_auth_t *job = arg;
    httpd_req_t *req = job->req;
    bool adopted = false;
    bool valid = job->generation == s_generation && ready() && s_cfg.mcp && clock_ready() &&
                 kvm_setting_bool("agent_api");
    if (valid && job->result == OIDC_VERIFIED) {
        char *body = job->body;
        job->body = NULL;
        adopted = job->dispatch(req, body, job->scopes, true, true);
    } else if (valid && job->result == OIDC_INSUFFICIENT_SCOPE) {
        char hdr[320];
        if (oidc_mcp_www_authenticate(&job->cfg, "insufficient_scope", OIDC_MCP_SCOPE_READ,
                                      hdr, sizeof(hdr))) {
            httpd_resp_set_hdr(req, "WWW-Authenticate", hdr);
        }
        error(req, "403 Forbidden", "token requires " OIDC_MCP_SCOPE_READ " scope");
    } else {
        char hdr[320];
        if (oidc_mcp_www_authenticate(&job->cfg, "invalid_token", OIDC_MCP_SCOPE_READ,
                                      hdr, sizeof(hdr))) {
            httpd_resp_set_hdr(req, "WWW-Authenticate", hdr);
        }
        error(req, "401 Unauthorized", "invalid or expired OAuth access token");
    }
    if (!adopted) {
        web_async_complete(req);
    }
    mcp_release(job);
    atomic_store(&s_busy, false);
}

static void mcp_worker(void *arg)
{
    mcp_auth_t *job = arg;
    job->result = oidc_verify_bearer(&job->cfg, job->token, esp_timer_get_time(), &job->scopes);
    if (httpd_queue_work(job->req->handle, mcp_finish, job) != ESP_OK) {
        error(job->req, "503 Service Unavailable", "OIDC worker unavailable");
        web_async_complete(job->req);
        mcp_release(job);
        atomic_store(&s_busy, false);
    }
    vTaskDeleteWithCaps(NULL);
}

esp_err_t oidc_mcp_verify_async(httpd_req_t *req, char *body, oidc_mcp_dispatch_t dispatch)
{
    if (!clock_ready()) {
        free(body);
        return error(req, "503 Service Unavailable", "waiting for NTP synchronization");
    }
    char *token = NULL;
    if (!extract_jwt_bearer(req, &token)) {
        free(body);
        return error(req, "401 Unauthorized", "invalid bearer token");
    }
    if (atomic_exchange(&s_busy, true)) {
        mbedtls_platform_zeroize(token, strlen(token));
        free(token);
        free(body);
        httpd_resp_set_hdr(req, "Retry-After", "1");
        return error(req, "503 Service Unavailable", "OIDC busy");
    }
    mcp_auth_t *job = calloc(1, sizeof(*job));
    if (!job || web_async_begin(req, &job->req) != ESP_OK) {
        if (job) {
            free(job);
        }
        mbedtls_platform_zeroize(token, strlen(token));
        free(token);
        free(body);
        atomic_store(&s_busy, false);
        return error(req, "503 Service Unavailable", "OIDC worker unavailable");
    }
    job->cfg = s_cfg;
    job->generation = s_generation;
    job->token = token;
    job->body = body;
    job->dispatch = dispatch;
    if (xTaskCreateWithCaps(mcp_worker, "oidc_mcp", 20 * 1024, job, 5, NULL, MALLOC_CAP_SPIRAM) !=
        pdPASS) {
        error(job->req, "503 Service Unavailable", "OIDC worker unavailable");
        web_async_complete(job->req);
        mcp_release(job);
        atomic_store(&s_busy, false);
    }
    return ESP_OK;
}

static esp_err_t resource_metadata_get(httpd_req_t *req)
{
    if (!oidc_mcp_active(req)) {
        return error(req, "404 Not Found", "MCP OAuth is not enabled");
    }
    httpd_resp_set_hdr(req, "Cache-Control", "no-store");
    return send_json_owned(req, oidc_resource_metadata(&s_cfg));
}

const httpd_uri_t *oidc_routes(size_t *count, bool tls)
{
    static const httpd_uri_t routes[] = {
        {.uri = OIDC_PATH, .method = HTTP_GET, .handler = config_get},
        {.uri = OIDC_PATH, .method = HTTP_PUT, .handler = config_put},
        {.uri = OIDC_PATH "/start", .method = HTTP_POST, .handler = start},
        {.uri = OIDC_CALLBACK, .method = HTTP_GET, .handler = callback},
        {.uri = OIDC_PATH "/test", .method = HTTP_GET, .handler = test_get},
        {.uri = OIDC_RESOURCE_METADATA, .method = HTTP_GET, .handler = resource_metadata_get},
        {.uri = OIDC_MCP_METADATA, .method = HTTP_GET, .handler = resource_metadata_get},
    };
    kvm_cap_report(KVM_CAP_OIDC, tls, "OpenID Connect requires HTTPS");
    if (tls) {
        load_config();
    }
    *count = tls ? sizeof(routes) / sizeof(routes[0]) : 0;
    return routes;
}
