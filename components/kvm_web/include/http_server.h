/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_http_server.h"
#include "kvm_blood.h"

static inline httpd_handle_t http_server_start(void)
{
    return (httpd_handle_t)(uintptr_t)kvm_blood_http_server_start();
}

/** Put the headers every answer carries on this response, before its body. */
static inline void kvm_web_security_headers(httpd_req_t *req)
{
    kvm_blood_http_set_sec_headers((uint64_t)(uintptr_t)req);
}
