/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "kvm_blood.h"
#ifndef ESP_PLATFORM
#include "cJSON.h"
#endif

#define OIDC_PATH "/api/v1/auth/oidc"
#define OIDC_CALLBACK OIDC_PATH "/callback"
#define OIDC_MCP_PATH "/mcp"
#define OIDC_RESOURCE_METADATA "/.well-known/oauth-protected-resource"
#define OIDC_MCP_METADATA OIDC_RESOURCE_METADATA OIDC_MCP_PATH
#define OIDC_MCP_SCOPE_READ "kvm:read"
#define OIDC_MCP_SCOPE_INPUT "kvm:input"
#define OIDC_MCP_SCOPE_POWER "kvm:power"
#define OIDC_MCP_SCOPE_BIT_INPUT 0x01
#define OIDC_MCP_SCOPE_BIT_POWER 0x02
#define OIDC_RESPONSE_MAX (16 * 1024)
#define OIDC_TOKEN_MAX 4096
#define OIDC_LIFETIME_S 3600
#define OIDC_TRANSACTION_S 300
#define OIDC_RANDOM_CHARS 43 /* 32 bytes, unpadded base64url */

/* One public client, one registered console origin and one authority for all
 * discovery endpoints. No shared client secret or refresh token in flash. */
typedef struct {
    bool enabled;
    bool mcp;
    char label[49];
    char issuer[193];
    char client[129];
    char origin[105];
    char owner[97];
    char viewer[97];
} oidc_config_t;

typedef struct {
    char authorize[321];
    char token[321];
    char jwks[321];
} oidc_endpoints_t;

typedef struct {
    char state[OIDC_RANDOM_CHARS + 1];
    char binding[OIDC_RANDOM_CHARS + 1];
    char verifier[OIDC_RANDOM_CHARS + 1];
    char nonce[OIDC_RANDOM_CHARS + 1];
    int64_t deadline_us;
} oidc_flow_t;

typedef enum { OIDC_DENIED, OIDC_VIEWER, OIDC_OWNER } oidc_role_t;
typedef struct {
    oidc_role_t role;
    char subject[256];
    char username[97];
    int64_t expires_at;
} oidc_identity_t;
#ifdef ESP_PLATFORM
_Static_assert(sizeof(oidc_identity_t) == 368 && offsetof(oidc_identity_t, role) == 0 &&
                   offsetof(oidc_identity_t, subject) == 4 &&
                   offsetof(oidc_identity_t, username) == 260 &&
                   offsetof(oidc_identity_t, expires_at) == 360,
               "oidc_identity_t layout must match kvm_blood_rt.c::rt_oidc_identity_t");
#endif

typedef enum {
    OIDC_INVALID,
    OIDC_UNKNOWN_KEY,
    OIDC_INSUFFICIENT_SCOPE,
    OIDC_VERIFIED,
} oidc_result_t;

/* Fixed packed byte layouts matching blood/kvm_core/oidc_json.blood. */
#define OIDC_PACK_CFG_BYTES 704u
#define OIDC_PACK_EP_BYTES 976u
#define OIDC_PACK_FLOW_BYTES 192u
#define OIDC_PACK_ID_BYTES 384u

static inline int32_t oidc_rd_i32_le_(const uint8_t *p)
{
    uint32_t u = (uint32_t)p[0] | ((uint32_t)p[1] << 8) | ((uint32_t)p[2] << 16) |
                 ((uint32_t)p[3] << 24);
    return (int32_t)u;
}

static inline int64_t oidc_rd_i64_le_(const uint8_t *p)
{
    uint64_t u = (uint64_t)p[0] | ((uint64_t)p[1] << 8) | ((uint64_t)p[2] << 16) |
                 ((uint64_t)p[3] << 24) | ((uint64_t)p[4] << 32) | ((uint64_t)p[5] << 40) |
                 ((uint64_t)p[6] << 48) | ((uint64_t)p[7] << 56);
    return (int64_t)u;
}

static inline void oidc_wr_i64_le_(uint8_t *p, int64_t v)
{
    uint64_t u = (uint64_t)v;
    p[0] = (uint8_t)(u & 0xffu);
    p[1] = (uint8_t)((u >> 8) & 0xffu);
    p[2] = (uint8_t)((u >> 16) & 0xffu);
    p[3] = (uint8_t)((u >> 24) & 0xffu);
    p[4] = (uint8_t)((u >> 32) & 0xffu);
    p[5] = (uint8_t)((u >> 40) & 0xffu);
    p[6] = (uint8_t)((u >> 48) & 0xffu);
    p[7] = (uint8_t)((u >> 56) & 0xffu);
}

static inline void oidc_pack_cfg_(const oidc_config_t *cfg, uint8_t buf[OIDC_PACK_CFG_BYTES])
{
    memset(buf, 0, OIDC_PACK_CFG_BYTES);
    buf[0] = cfg->enabled ? 1u : 0u;
    buf[1] = cfg->mcp ? 1u : 0u;
    memcpy(buf + 4, cfg->label, sizeof(cfg->label));
    memcpy(buf + 56, cfg->issuer, sizeof(cfg->issuer));
    memcpy(buf + 252, cfg->client, sizeof(cfg->client));
    memcpy(buf + 384, cfg->origin, sizeof(cfg->origin));
    memcpy(buf + 492, cfg->owner, sizeof(cfg->owner));
    memcpy(buf + 592, cfg->viewer, sizeof(cfg->viewer));
}

static inline void oidc_unpack_cfg_(const uint8_t buf[OIDC_PACK_CFG_BYTES], oidc_config_t *cfg)
{
    memset(cfg, 0, sizeof(*cfg));
    cfg->enabled = buf[0] != 0u;
    cfg->mcp = buf[1] != 0u;
    memcpy(cfg->label, buf + 4, sizeof(cfg->label));
    cfg->label[sizeof(cfg->label) - 1] = '\0';
    memcpy(cfg->issuer, buf + 56, sizeof(cfg->issuer));
    cfg->issuer[sizeof(cfg->issuer) - 1] = '\0';
    memcpy(cfg->client, buf + 252, sizeof(cfg->client));
    cfg->client[sizeof(cfg->client) - 1] = '\0';
    memcpy(cfg->origin, buf + 384, sizeof(cfg->origin));
    cfg->origin[sizeof(cfg->origin) - 1] = '\0';
    memcpy(cfg->owner, buf + 492, sizeof(cfg->owner));
    cfg->owner[sizeof(cfg->owner) - 1] = '\0';
    memcpy(cfg->viewer, buf + 592, sizeof(cfg->viewer));
    cfg->viewer[sizeof(cfg->viewer) - 1] = '\0';
}

static inline void oidc_pack_ep_(const oidc_endpoints_t *ep, uint8_t buf[OIDC_PACK_EP_BYTES])
{
    memset(buf, 0, OIDC_PACK_EP_BYTES);
    memcpy(buf + 0, ep->authorize, sizeof(ep->authorize));
    memcpy(buf + 324, ep->token, sizeof(ep->token));
    memcpy(buf + 648, ep->jwks, sizeof(ep->jwks));
}

static inline void oidc_unpack_ep_(const uint8_t buf[OIDC_PACK_EP_BYTES], oidc_endpoints_t *ep)
{
    memset(ep, 0, sizeof(*ep));
    memcpy(ep->authorize, buf + 0, sizeof(ep->authorize));
    ep->authorize[sizeof(ep->authorize) - 1] = '\0';
    memcpy(ep->token, buf + 324, sizeof(ep->token));
    ep->token[sizeof(ep->token) - 1] = '\0';
    memcpy(ep->jwks, buf + 648, sizeof(ep->jwks));
    ep->jwks[sizeof(ep->jwks) - 1] = '\0';
}

static inline void oidc_pack_flow_(const oidc_flow_t *flow, uint8_t buf[OIDC_PACK_FLOW_BYTES])
{
    memset(buf, 0, OIDC_PACK_FLOW_BYTES);
    memcpy(buf + 0, flow->state, sizeof(flow->state));
    memcpy(buf + 44, flow->binding, sizeof(flow->binding));
    memcpy(buf + 88, flow->verifier, sizeof(flow->verifier));
    memcpy(buf + 132, flow->nonce, sizeof(flow->nonce));
    oidc_wr_i64_le_(buf + 176, flow->deadline_us);
}

static inline void oidc_unpack_flow_(const uint8_t buf[OIDC_PACK_FLOW_BYTES], oidc_flow_t *flow)
{
    memset(flow, 0, sizeof(*flow));
    memcpy(flow->state, buf + 0, sizeof(flow->state));
    flow->state[sizeof(flow->state) - 1] = '\0';
    memcpy(flow->binding, buf + 44, sizeof(flow->binding));
    flow->binding[sizeof(flow->binding) - 1] = '\0';
    memcpy(flow->verifier, buf + 88, sizeof(flow->verifier));
    flow->verifier[sizeof(flow->verifier) - 1] = '\0';
    memcpy(flow->nonce, buf + 132, sizeof(flow->nonce));
    flow->nonce[sizeof(flow->nonce) - 1] = '\0';
    flow->deadline_us = oidc_rd_i64_le_(buf + 176);
}

static inline void oidc_unpack_id_(const uint8_t buf[OIDC_PACK_ID_BYTES], oidc_identity_t *id)
{
    memset(id, 0, sizeof(*id));
    id->role = (oidc_role_t)oidc_rd_i32_le_(buf + 0);
    id->expires_at = oidc_rd_i64_le_(buf + 8);
    memcpy(id->subject, buf + 16, sizeof(id->subject));
    id->subject[sizeof(id->subject) - 1] = '\0';
    memcpy(id->username, buf + 272, sizeof(id->username));
    id->username[sizeof(id->username) - 1] = '\0';
}

/* Pure-Blood backed wrappers forwarding to kvm_blood_oidc_svc_*. */

static inline char *oidc_config_json(const oidc_config_t *cfg)
{
    if (!cfg) {
        return NULL;
    }
    uint8_t pcfg[OIDC_PACK_CFG_BYTES];
    oidc_pack_cfg_(cfg, pcfg);
    char *out = (char *)malloc(4608);
    if (!out) {
        return NULL;
    }
    if (kvm_blood_oidc_svc_cfg_to_json(pcfg, sizeof(pcfg), (uint8_t *)out, 4608) < 0) {
        free(out);
        return NULL;
    }
    return out;
}

static inline char *oidc_resource_metadata(const oidc_config_t *cfg)
{
    if (!cfg) {
        return NULL;
    }
    uint8_t pcfg[OIDC_PACK_CFG_BYTES];
    oidc_pack_cfg_(cfg, pcfg);
    char *out = (char *)malloc(2048);
    if (!out) {
        return NULL;
    }
    if (kvm_blood_oidc_svc_resource_metadata(pcfg, sizeof(pcfg), (uint8_t *)out, 2048) < 0) {
        free(out);
        return NULL;
    }
    return out;
}

static inline bool oidc_mcp_www_authenticate(const oidc_config_t *cfg, const char *err,
                                             const char *scope, char *out, size_t cap)
{
    static const uint8_t empty = 0;
    if (!cfg || !out || !cap) {
        return false;
    }
    uint8_t pcfg[OIDC_PACK_CFG_BYTES];
    oidc_pack_cfg_(cfg, pcfg);
    const int32_t n = kvm_blood_oidc_svc_www_authenticate(
        pcfg, sizeof(pcfg), err ? (const uint8_t *)err : &empty, err ? strlen(err) : 0,
        scope ? (const uint8_t *)scope : &empty, scope ? strlen(scope) : 0, (uint8_t *)out, cap);
    return n > 0 && (size_t)n < cap;
}

static inline bool oidc_origin_matches(const oidc_config_t *cfg, const char *host,
                                       const char *origin)
{
    static const uint8_t empty = 0;
    if (!cfg || !host) {
        return false;
    }
    uint8_t pcfg[OIDC_PACK_CFG_BYTES];
    oidc_pack_cfg_(cfg, pcfg);
    return kvm_blood_oidc_svc_origin_matches(pcfg, sizeof(pcfg), (const uint8_t *)host,
                                             strlen(host),
                                             origin ? (const uint8_t *)origin : &empty,
                                             origin ? strlen(origin) : 0, origin != NULL);
}

static inline bool oidc_begin(oidc_flow_t *flow, int64_t now_us)
{
    if (!flow) {
        return false;
    }
    uint8_t pflow[OIDC_PACK_FLOW_BYTES];
    if (!kvm_blood_oidc_svc_begin(pflow, sizeof(pflow), now_us)) {
        return false;
    }
    oidc_unpack_flow_(pflow, flow);
    return true;
}

static inline char *oidc_authorize_url(const oidc_config_t *cfg, const oidc_endpoints_t *ep,
                                       const oidc_flow_t *flow)
{
    if (!cfg || !ep || !flow) {
        return NULL;
    }
    uint8_t pcfg[OIDC_PACK_CFG_BYTES];
    uint8_t pep[OIDC_PACK_EP_BYTES];
    uint8_t pflow[OIDC_PACK_FLOW_BYTES];
    oidc_pack_cfg_(cfg, pcfg);
    oidc_pack_ep_(ep, pep);
    oidc_pack_flow_(flow, pflow);
    char *out = (char *)malloc(2048);
    if (!out) {
        return NULL;
    }
    if (kvm_blood_oidc_svc_authorize_url(pcfg, sizeof(pcfg), pep, sizeof(pep), pflow,
                                         sizeof(pflow), (uint8_t *)out, 2048) < 0) {
        free(out);
        return NULL;
    }
    return out;
}

static inline char *oidc_token_form(const oidc_config_t *cfg, const oidc_flow_t *flow,
                                    const char *code)
{
    if (!cfg || !flow || !code) {
        return NULL;
    }
    uint8_t pcfg[OIDC_PACK_CFG_BYTES];
    uint8_t pflow[OIDC_PACK_FLOW_BYTES];
    oidc_pack_cfg_(cfg, pcfg);
    oidc_pack_flow_(flow, pflow);
    const size_t clen = strlen(code);
    const size_t cap = 1024 + clen * 3 + 1;
    char *out = (char *)malloc(cap);
    if (!out) {
        return NULL;
    }
    if (kvm_blood_oidc_svc_token_form(pcfg, sizeof(pcfg), pflow, sizeof(pflow),
                                      (const uint8_t *)code, clen, (uint8_t *)out, cap) < 0) {
        free(out);
        return NULL;
    }
    return out;
}

static inline bool oidc_bound(const oidc_flow_t *flow, const char *state, const char *binding,
                              int64_t now_us)
{
    if (!flow || !state || !binding) {
        return false;
    }
    uint8_t pflow[OIDC_PACK_FLOW_BYTES];
    oidc_pack_flow_(flow, pflow);
    return kvm_blood_oidc_svc_bound(pflow, sizeof(pflow), (const uint8_t *)state, strlen(state),
                                    (const uint8_t *)binding, strlen(binding), now_us);
}

/* A provider refusal also carries state. It returns true with *code == NULL
 * so the caller can consume the bound transaction without a token POST. */
static inline bool oidc_callback_query(char *query, char **code, char **state, char **issuer)
{
    if (code) {
        *code = NULL;
    }
    if (state) {
        *state = NULL;
    }
    if (issuer) {
        *issuer = NULL;
    }
    if (!query || !code || !state || !issuer) {
        return false;
    }
    const size_t qlen = strlen(query);
    const size_t cap = qlen + 1;
    uint8_t *tmp = (uint8_t *)malloc(cap * 3);
    if (!tmp) {
        return false;
    }
    uint8_t flags = 0;
    const bool ok = kvm_blood_oidc_svc_callback_query((const uint8_t *)query, qlen, tmp, cap,
                                                      tmp + cap, cap, tmp + cap * 2, cap, &flags,
                                                      1);
    if (ok) {
        char *p = query;
        const size_t slen = strlen((const char *)(tmp + cap));
        memcpy(p, tmp + cap, slen + 1);
        *state = p;
        p += slen + 1;
        if ((flags & 1u) != 0u) {
            const size_t clen = strlen((const char *)tmp);
            memcpy(p, tmp, clen + 1);
            *code = p;
            p += clen + 1;
        }
        if ((flags & 2u) != 0u) {
            const size_t ilen = strlen((const char *)(tmp + cap * 2));
            memcpy(p, tmp + cap * 2, ilen + 1);
            *issuer = p;
        }
    }
    free(tmp);
    return ok;
}

#ifndef ESP_PLATFORM
/* Host-test cJSON adapters (zero cJSON on ESP_PLATFORM firmware builds).
 * All documents include their final NUL in memory, outside len. */
static inline cJSON *oidc_parse(const char *json, size_t len)
{
    if (!json || !kvm_blood_oidc_svc_json_valid_object((const uint8_t *)json, len)) {
        return NULL;
    }
    return cJSON_ParseWithLengthOpts(json, len + 1, NULL, true);
}

static inline bool oidc_config_read(const cJSON *obj, oidc_config_t *cfg)
{
    if (!obj || !cfg || !cJSON_IsObject(obj)) {
        return false;
    }
    char *raw = cJSON_PrintUnformatted(obj);
    if (!raw) {
        return false;
    }
    uint8_t pcfg[OIDC_PACK_CFG_BYTES];
    const bool ok =
        kvm_blood_oidc_svc_cfg_read((const uint8_t *)raw, strlen(raw), pcfg, sizeof(pcfg));
    free(raw);
    if (ok) {
        oidc_unpack_cfg_(pcfg, cfg);
    }
    return ok;
}

static inline bool oidc_discovery(const oidc_config_t *cfg, const cJSON *json,
                                  oidc_endpoints_t *out)
{
    if (!cfg || !json || !out || !cJSON_IsObject(json)) {
        return false;
    }
    char *raw = cJSON_PrintUnformatted(json);
    if (!raw) {
        return false;
    }
    uint8_t pcfg[OIDC_PACK_CFG_BYTES];
    uint8_t pep[OIDC_PACK_EP_BYTES];
    oidc_pack_cfg_(cfg, pcfg);
    const bool ok = kvm_blood_oidc_svc_discovery(pcfg, sizeof(pcfg), (const uint8_t *)raw,
                                                 strlen(raw), pep, sizeof(pep));
    free(raw);
    if (ok) {
        oidc_unpack_ep_(pep, out);
    }
    return ok;
}

static inline oidc_result_t oidc_verify(const oidc_config_t *cfg, const oidc_flow_t *flow,
                                        const char *jwt, const cJSON *keys, int64_t now,
                                        oidc_identity_t *out, cJSON **groups)
{
    if (out) {
        memset(out, 0, sizeof(*out));
    }
    if (groups) {
        *groups = NULL;
    }
    if (!cfg || !flow || !jwt || !keys || !out) {
        return OIDC_INVALID;
    }
    char *kjson = cJSON_PrintUnformatted(keys);
    if (!kjson) {
        return OIDC_INVALID;
    }
    uint8_t pcfg[OIDC_PACK_CFG_BYTES];
    uint8_t pflow[OIDC_PACK_FLOW_BYTES];
    uint8_t pid[OIDC_PACK_ID_BYTES];
    oidc_pack_cfg_(cfg, pcfg);
    oidc_pack_flow_(flow, pflow);

    uint8_t *gbuf = groups ? (uint8_t *)malloc(OIDC_RESPONSE_MAX + 1) : NULL;
    if (groups && !gbuf) {
        free(kjson);
        return OIDC_INVALID;
    }
    uint8_t dummy = 0;
    int32_t res = kvm_blood_oidc_svc_verify_id(
        pcfg, sizeof(pcfg), pflow, sizeof(pflow), (const uint8_t *)jwt, strlen(jwt),
        (const uint8_t *)kjson, strlen(kjson), now, pid, sizeof(pid), gbuf ? gbuf : &dummy,
        gbuf ? (OIDC_RESPONSE_MAX + 1) : 1, groups != NULL);
    free(kjson);
    if (res == (int32_t)OIDC_VERIFIED) {
        oidc_unpack_id_(pid, out);
        if (groups) {
            *groups = cJSON_Parse((const char *)gbuf);
            if (!*groups) {
                res = (int32_t)OIDC_INVALID;
            }
        }
    }
    free(gbuf);
    return (oidc_result_t)res;
}

/* Verify an RFC 9068 RS256 access token for <origin>/mcp and map kvm:* scopes
 * to the agent scope bits. Requires kvm:read; returns OIDC_INSUFFICIENT_SCOPE
 * when the signature and audience are valid but kvm:read is absent. */
static inline oidc_result_t oidc_verify_access_token(const oidc_config_t *cfg, const char *jwt,
                                                     const cJSON *keys, int64_t now,
                                                     uint8_t *scopes_out)
{
    if (scopes_out) {
        *scopes_out = 0;
    }
    if (!cfg || !jwt || !keys) {
        return OIDC_INVALID;
    }
    char *kjson = cJSON_PrintUnformatted(keys);
    if (!kjson) {
        return OIDC_INVALID;
    }
    uint8_t pcfg[OIDC_PACK_CFG_BYTES];
    oidc_pack_cfg_(cfg, pcfg);
    uint8_t sc = 0;
    const int32_t res = kvm_blood_oidc_svc_verify_access(
        pcfg, sizeof(pcfg), (const uint8_t *)jwt, strlen(jwt), (const uint8_t *)kjson,
        strlen(kjson), now, &sc, 1);
    free(kjson);
    if (res == (int32_t)OIDC_VERIFIED && scopes_out) {
        *scopes_out = sc;
    }
    return (oidc_result_t)res;
}
#endif /* !ESP_PLATFORM */

/* PSA in the firmware. Host tests can use the system crypto library. */
bool oidc_random(uint8_t *out, size_t len);
bool oidc_sha256(const void *data, size_t len, uint8_t digest[32]);
bool oidc_rs256(const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen,
                const void *data, size_t len, const uint8_t *sig, size_t slen);
