/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_http_server.h"
#include "kvm_blood.h"
#include "oidc.h"
#include "sdkconfig.h"

/* Private interface between the session store and the Blood OIDC module. */
#define AUTH_NVS_NAMESPACE "kvm_auth"

bool auth_cookie(httpd_req_t *req, const char *name, char *out, size_t len);

#if CONFIG_KVM_ENABLE_OIDC
static inline const char *oidc_provider(httpd_req_t *req)
{
    const uint64_t p = kvm_blood_oidc_provider_ptr((uint64_t)(uintptr_t)req);
    return p ? (const char *)(uintptr_t)p : NULL;
}

static inline void oidc_cancel_pending(void)
{
    kvm_blood_oidc_cancel_pending();
}

bool auth_oidc_password(const char *current);
bool auth_oidc_login(httpd_req_t *req, const oidc_identity_t *id, char *cookie, size_t len);
void auth_oidc_revoke(httpd_handle_t server);
#else
static inline const char *oidc_provider(httpd_req_t *req)
{
    (void)req;
    return NULL;
}
static inline void oidc_cancel_pending(void) {}
#endif
