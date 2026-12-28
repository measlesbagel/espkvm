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
#else
static inline const char *oidc_provider(httpd_req_t *req)
{
    (void)req;
    return NULL;
}
static inline void oidc_cancel_pending(void) {}
#endif
