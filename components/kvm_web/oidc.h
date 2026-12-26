/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cJSON.h"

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

typedef enum {
    OIDC_INVALID,
    OIDC_UNKNOWN_KEY,
    OIDC_INSUFFICIENT_SCOPE,
    OIDC_VERIFIED,
} oidc_result_t;

/* All documents include their final NUL in memory, outside len. */
cJSON *oidc_parse(const char *json, size_t len);
bool oidc_config_read(const cJSON *obj, oidc_config_t *cfg);
char *oidc_config_json(const oidc_config_t *cfg);
char *oidc_resource_metadata(const oidc_config_t *cfg);
bool oidc_mcp_www_authenticate(const oidc_config_t *cfg, const char *err, const char *scope,
                               char *out, size_t cap);
bool oidc_discovery(const oidc_config_t *cfg, const cJSON *json, oidc_endpoints_t *out);
bool oidc_origin_matches(const oidc_config_t *cfg, const char *host, const char *origin);
bool oidc_begin(oidc_flow_t *flow, int64_t now_us);
char *oidc_authorize_url(const oidc_config_t *cfg, const oidc_endpoints_t *ep, const oidc_flow_t *flow);
char *oidc_token_form(const oidc_config_t *cfg, const oidc_flow_t *flow, const char *code);
bool oidc_bound(const oidc_flow_t *flow, const char *state, const char *binding, int64_t now_us);
/* A provider refusal also carries state. It returns true with *code == NULL
 * so the caller can consume the bound transaction without a token POST. */
bool oidc_callback_query(char *query, char **code, char **state, char **issuer);
oidc_result_t oidc_verify(const oidc_config_t *cfg, const oidc_flow_t *flow, const char *jwt,
                          const cJSON *keys, int64_t now, oidc_identity_t *out, cJSON **groups);
/* Verify an RFC 9068 RS256 access token for <origin>/mcp and map kvm:* scopes
 * to the agent scope bits. Requires kvm:read; returns OIDC_INSUFFICIENT_SCOPE
 * when the signature and audience are valid but kvm:read is absent. */
oidc_result_t oidc_verify_access_token(const oidc_config_t *cfg, const char *jwt,
                                       const cJSON *keys, int64_t now, uint8_t *scopes_out);

/* PSA in the firmware. Host tests can use the system crypto library. */
bool oidc_random(uint8_t *out, size_t len);
bool oidc_sha256(const void *data, size_t len, uint8_t digest[32]);
bool oidc_rs256(const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen,
                const void *data, size_t len, const uint8_t *sig, size_t slen);
