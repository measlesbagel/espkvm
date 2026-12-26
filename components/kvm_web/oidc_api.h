/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include "esp_http_server.h"
#include "oidc.h"
#include "sdkconfig.h"

/* Private interface between the session store and the browser flow. */
#define AUTH_NVS_NAMESPACE "kvm_auth"

bool auth_cookie(httpd_req_t *req, const char *name, char *out, size_t len);

#if CONFIG_KVM_ENABLE_OIDC
const httpd_uri_t *oidc_routes(size_t *count, bool tls);
const char *oidc_provider(httpd_req_t *req);
void oidc_cancel_pending(void);

bool auth_oidc_password(const char *current);
bool auth_oidc_login(httpd_req_t *req, const oidc_identity_t *id, char *cookie, size_t len);
void auth_oidc_revoke(httpd_handle_t server);
#else
static inline const char *oidc_provider(httpd_req_t *req) { (void)req; return NULL; }
static inline void oidc_cancel_pending(void) {}
#endif
