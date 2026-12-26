/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include "oidc.h"

/* Serialized on the login worker. The only cache entries are public discovery
 * data and signing keys, never provider tokens or the user's claims. */
bool oidc_discover(const oidc_config_t *cfg, oidc_endpoints_t *ep, int64_t now_us, bool fresh);
bool oidc_exchange(const oidc_config_t *cfg, const oidc_endpoints_t *ep, const oidc_flow_t *flow,
                   const char *code, int64_t now_us, oidc_identity_t *id, cJSON **groups);
/* Verify a Bearer access token for /mcp using the shared discovery and JWKS
 * cache, refreshing keys at most once per cooldown on an unknown kid. */
oidc_result_t oidc_verify_bearer(const oidc_config_t *cfg, const char *jwt, int64_t now_us,
                                 uint8_t *scopes);

/* GET when form is NULL, otherwise a single form POST. Caller owns the JSON. */
cJSON *oidc_https(const char *url, const char *form);
