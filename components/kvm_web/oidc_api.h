/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include "esp_http_server.h"
#include "oidc.h"
#include "sdkconfig.h"

/* Private interface between the session store, MCP and the OIDC module. */
#define AUTH_NVS_NAMESPACE "kvm_auth"

bool auth_cookie(httpd_req_t *req, const char *name, char *out, size_t len);

/* Returns true when the callee adopted the async request (slow_task owns
 * web_async_complete); false when the reply has already been sent. Always
 * frees @p body. */
typedef bool (*oidc_mcp_dispatch_t)(httpd_req_t *req, char *body, uint8_t scopes, bool oauth,
                                    bool async);

#if CONFIG_KVM_ENABLE_OIDC
const httpd_uri_t *oidc_routes(size_t *count, bool tls);
const char *oidc_provider(httpd_req_t *req);
void oidc_cancel_pending(void);
bool oidc_mcp_active(httpd_req_t *req);
bool oidc_mcp_challenge(httpd_req_t *req, const char *err, const char *scope, char *out, size_t cap);
bool oidc_mcp_has_jwt_bearer(httpd_req_t *req);
esp_err_t oidc_mcp_verify_async(httpd_req_t *req, char *body, oidc_mcp_dispatch_t dispatch);

bool auth_oidc_password(const char *current);
bool auth_oidc_login(httpd_req_t *req, const oidc_identity_t *id, char *cookie, size_t len);
void auth_oidc_revoke(httpd_handle_t server);
#else
static inline const char *oidc_provider(httpd_req_t *req) { (void)req; return NULL; }
static inline void oidc_cancel_pending(void) {}
static inline bool oidc_mcp_active(httpd_req_t *req) { (void)req; return false; }
static inline bool oidc_mcp_challenge(httpd_req_t *req, const char *err, const char *scope,
                                      char *out, size_t cap)
{
    (void)req;
    (void)err;
    (void)scope;
    (void)out;
    (void)cap;
    return false;
}
static inline bool oidc_mcp_has_jwt_bearer(httpd_req_t *req) { (void)req; return false; }
static inline esp_err_t oidc_mcp_verify_async(httpd_req_t *req, char *body,
                                              oidc_mcp_dispatch_t dispatch)
{
    (void)req;
    (void)body;
    (void)dispatch;
    return ESP_FAIL;
}
#endif
