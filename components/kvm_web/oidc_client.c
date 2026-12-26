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
    static char uri[sizeof(ep->jwks)];
    static cJSON *keys;
    static int64_t until;
    /* A test always exercises the live endpoints, even on a warm console.
     * Refresh early just once on a new kid. Never retry a code exchange. */
    if (!groups && keys && now_us < until && !strcmp(uri, ep->jwks)) {
        oidc_result_t result = oidc_verify(cfg, flow, jwt, keys, time(NULL), id, groups);
        if (result != OIDC_UNKNOWN_KEY) {
            return result == OIDC_VERIFIED;
        }
    }
    cJSON *fresh = oidc_https(ep->jwks, NULL);
    bool ok = fresh && oidc_verify(cfg, flow, jwt, fresh, time(NULL), id, groups) == OIDC_VERIFIED;
    if (ok && !groups) {
        cJSON_Delete(keys);
        keys = fresh;
        strcpy(uri, ep->jwks);
        until = now_us + CACHE_US;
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
