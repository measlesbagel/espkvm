/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "oidc_client.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define CACHE_US (5 * 60 * 1000000LL)
#define ROTATE_COOLDOWN_US (30 * 1000000LL)

static char s_jwks_uri[321];
static cJSON *s_keys;
static int64_t s_keys_until;
static int64_t s_rotate_after;

bool oidc_discover(const oidc_config_t *cfg, oidc_endpoints_t *ep, int64_t now_us, bool fresh)
{
    static char issuer[sizeof(cfg->issuer)];
    static oidc_endpoints_t cached;
    static int64_t until;
    if (!fresh && now_us < until && !strcmp(issuer, cfg->issuer)) {
        *ep = cached;
        return true;
    }
    char url[sizeof(cfg->issuer) + sizeof("/.well-known/openid-configuration")];
    size_t len = strlen(cfg->issuer);
    if (len && cfg->issuer[len - 1] == '/') {
        --len;
    }
    snprintf(url, sizeof(url), "%.*s/.well-known/openid-configuration", (int)len, cfg->issuer);
    cJSON *doc = oidc_https(url, NULL);
    bool ok = doc && oidc_discovery(cfg, doc, ep);
    cJSON_Delete(doc);
    if (ok && !fresh) {
        strcpy(issuer, cfg->issuer);
        until = now_us + CACHE_US;
        cached = *ep;
    }
    return ok;
}

static bool verify(const oidc_config_t *cfg, const oidc_endpoints_t *ep, const oidc_flow_t *flow,
                   const char *jwt, int64_t now_us, oidc_identity_t *id, cJSON **groups)
{
    /* A test always exercises the live endpoints, even on a warm console.
     * Refresh early just once on a new kid. Never retry a code exchange. */
    if (!groups && s_keys && now_us < s_keys_until && !strcmp(s_jwks_uri, ep->jwks)) {
        oidc_result_t result = oidc_verify(cfg, flow, jwt, s_keys, time(NULL), id, groups);
        if (result != OIDC_UNKNOWN_KEY) {
            return result == OIDC_VERIFIED;
        }
    }
    cJSON *fresh = oidc_https(ep->jwks, NULL);
    bool ok = fresh && oidc_verify(cfg, flow, jwt, fresh, time(NULL), id, groups) == OIDC_VERIFIED;
    if (ok && !groups) {
        cJSON_Delete(s_keys);
        s_keys = fresh;
        strcpy(s_jwks_uri, ep->jwks);
        s_keys_until = now_us + CACHE_US;
        s_rotate_after = now_us + ROTATE_COOLDOWN_US;
    } else {
        cJSON_Delete(fresh);
    }
    return ok;
}

bool oidc_exchange(const oidc_config_t *cfg, const oidc_endpoints_t *ep, const oidc_flow_t *flow,
                   const char *code, int64_t now_us, oidc_identity_t *id, cJSON **groups)
{
    char *form = oidc_token_form(cfg, flow, code);
    if (!form) {
        return false;
    }
    cJSON *reply = oidc_https(ep->token, form);
    free(form);
    const char *jwt = cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(reply, "id_token"));
    bool ok = jwt && !cJSON_GetObjectItemCaseSensitive(reply, "error") &&
              verify(cfg, ep, flow, jwt, now_us, id, groups);
    cJSON_Delete(reply);
    return ok;
}

oidc_result_t oidc_verify_bearer(const oidc_config_t *cfg, const char *jwt, int64_t now_us,
                                 uint8_t *scopes)
{
    if (scopes) {
        *scopes = 0;
    }
    oidc_endpoints_t ep;
    if (!oidc_discover(cfg, &ep, now_us, false)) {
        return OIDC_INVALID;
    }
    bool have_cache = s_keys && now_us < s_keys_until && !strcmp(s_jwks_uri, ep.jwks);
    if (have_cache) {
        oidc_result_t r = oidc_verify_access_token(cfg, jwt, s_keys, time(NULL), scopes);
        if (r != OIDC_UNKNOWN_KEY || now_us < s_rotate_after) {
            return r;
        }
    }
    /* Bound early refreshes so unknown kids cannot trigger a JWKS flood. */
    s_rotate_after = now_us + ROTATE_COOLDOWN_US;
    cJSON *fresh = oidc_https(ep.jwks, NULL);
    if (!fresh) {
        return OIDC_INVALID;
    }
    oidc_result_t r = oidc_verify_access_token(cfg, jwt, fresh, time(NULL), scopes);
    if (r == OIDC_VERIFIED || r == OIDC_INSUFFICIENT_SCOPE) {
        cJSON_Delete(s_keys);
        s_keys = fresh;
        strcpy(s_jwks_uri, ep.jwks);
        s_keys_until = now_us + CACHE_US;
    } else {
        cJSON_Delete(fresh);
    }
    return r;
}
