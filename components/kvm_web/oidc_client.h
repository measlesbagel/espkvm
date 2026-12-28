/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include "oidc.h"

/* Serialized on the login worker. The only cache entries are public discovery
 * data and signing keys, never provider tokens or the user's claims. */
static inline bool oidc_discover(const oidc_config_t *cfg, oidc_endpoints_t *ep, int64_t now_us,
                                 bool fresh)
{
    if (!cfg || !ep) {
        return false;
    }
    uint8_t pcfg[OIDC_PACK_CFG_BYTES];
    uint8_t pep[OIDC_PACK_EP_BYTES];
    oidc_pack_cfg_(cfg, pcfg);
    if (!kvm_blood_oidc_svc_discover(pcfg, sizeof(pcfg), pep, sizeof(pep), now_us, fresh)) {
        return false;
    }
    oidc_unpack_ep_(pep, ep);
    return true;
}

/* Verify a Bearer access token for /mcp using the shared discovery and JWKS
 * cache, refreshing keys at most once per cooldown on an unknown kid. */
static inline oidc_result_t oidc_verify_bearer(const oidc_config_t *cfg, const char *jwt,
                                               int64_t now_us, uint8_t *scopes)
{
    if (scopes) {
        *scopes = 0;
    }
    if (!cfg || !jwt) {
        return OIDC_INVALID;
    }
    uint8_t pcfg[OIDC_PACK_CFG_BYTES];
    oidc_pack_cfg_(cfg, pcfg);
    uint8_t sc = 0;
    const int32_t res = kvm_blood_oidc_svc_verify_bearer(
        pcfg, sizeof(pcfg), (const uint8_t *)jwt, strlen(jwt), now_us, &sc, 1);
    if (res == (int32_t)OIDC_VERIFIED && scopes) {
        *scopes = sc;
    }
    return (oidc_result_t)res;
}

#ifndef ESP_PLATFORM
static inline bool oidc_exchange(const oidc_config_t *cfg, const oidc_endpoints_t *ep,
                                 const oidc_flow_t *flow, const char *code, int64_t now_us,
                                 oidc_identity_t *id, cJSON **groups)
{
    if (id) {
        memset(id, 0, sizeof(*id));
    }
    if (groups) {
        *groups = NULL;
    }
    if (!cfg || !ep || !flow || !code || !id) {
        return false;
    }
    uint8_t pcfg[OIDC_PACK_CFG_BYTES];
    uint8_t pep[OIDC_PACK_EP_BYTES];
    uint8_t pflow[OIDC_PACK_FLOW_BYTES];
    uint8_t pid[OIDC_PACK_ID_BYTES];
    oidc_pack_cfg_(cfg, pcfg);
    oidc_pack_ep_(ep, pep);
    oidc_pack_flow_(flow, pflow);

    uint8_t *gbuf = groups ? (uint8_t *)malloc(OIDC_RESPONSE_MAX + 1) : NULL;
    if (groups && !gbuf) {
        return false;
    }
    uint8_t dummy = 0;
    bool ok = kvm_blood_oidc_svc_exchange(
        pcfg, sizeof(pcfg), pep, sizeof(pep), pflow, sizeof(pflow), (const uint8_t *)code,
        strlen(code), now_us, pid, sizeof(pid), gbuf ? gbuf : &dummy,
        gbuf ? (OIDC_RESPONSE_MAX + 1) : 1, groups != NULL);
    if (ok) {
        oidc_unpack_id_(pid, id);
        if (groups) {
            *groups = cJSON_Parse((const char *)gbuf);
            if (!*groups) {
                ok = false;
            }
        }
    }
    free(gbuf);
    return ok;
}

/* GET when form is NULL, otherwise a single form POST. Caller owns the JSON. */
cJSON *oidc_https(const char *url, const char *form);
#endif /* !ESP_PLATFORM */
