/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Shared between the web component's own files.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_http_server.h"
#include "esp_https_server.h"
#include "esp_transport.h"
#include "kvm_blood.h"

/** {"error": message} with @p status, e.g. "409 Conflict". */
esp_err_t send_json_error(httpd_req_t *req, const char *status, const char *message);

#ifdef ESP_PLATFORM
static inline esp_err_t web_async_begin(httpd_req_t *req, httpd_req_t **out)
{
    const esp_err_t err = httpd_req_async_handler_begin(req, out);
    if (err == ESP_OK) {
        kvm_blood_mem_svc_async_mark(httpd_req_to_sockfd(*out), true);
    }
    return err;
}

static inline esp_err_t web_async_complete(httpd_req_t *req)
{
    kvm_blood_mem_svc_async_mark(httpd_req_to_sockfd(req), false);
    return httpd_req_async_handler_complete(req);
}

static inline int web_tls_hello_cb(mbedtls_ssl_context *ssl)
{
    (void)ssl;
    return kvm_blood_tls_svc_hello() ? 0 : MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE;
}

static inline void web_tls_session_cb(esp_https_server_user_cb_arg_t *arg)
{
    if (!arg || (arg->user_cb_state != HTTPD_SSL_USER_CB_SESS_CREATE &&
                 arg->user_cb_state != HTTPD_SSL_USER_CB_SESS_ERROR)) {
        return;
    }
    kvm_blood_tls_svc_session();
}
#else
esp_err_t web_async_begin(httpd_req_t *req, httpd_req_t **out);
esp_err_t web_async_complete(httpd_req_t *req);
int web_tls_hello_cb(mbedtls_ssl_context *ssl);
void web_tls_session_cb(esp_https_server_user_cb_arg_t *arg);
#endif

static inline void web_mem_guard_start(void)
{
    kvm_blood_mem_svc_start();
}

static inline void web_auth_sweep(httpd_handle_t h)
{
    kvm_blood_auth_sweep((uint64_t)(uintptr_t)h);
}

static inline void web_io_note(int fd)
{
    kvm_blood_mem_svc_io_note((int32_t)fd);
}

static inline void web_io_forget(int fd)
{
    kvm_blood_mem_svc_io_forget((int32_t)fd);
}

static inline int web_mem_guard_json(char *out, size_t cap)
{
    if (!out || cap == 0) {
        return 0;
    }
    return (int)kvm_blood_mem_svc_json((uint8_t *)out, cap);
}

static inline void kvm_web_peer_ip(int fd, char *out, size_t cap)
{
    if (!out || cap == 0) {
        return;
    }
    (void)kvm_blood_ws_peer_ip((int32_t)fd, (uint8_t *)out, cap);
}

esp_transport_handle_t kvm_web_chacha_transport(void);

static inline esp_err_t media_ws_init(void)
{
    return (esp_err_t)kvm_blood_media_ws_init();
}

static inline void media_ws_drop(int fd)
{
    kvm_blood_media_ws_drop((int32_t)fd);
}

static inline void serial_api_drop(int fd)
{
    kvm_blood_web_serial_drop((int32_t)fd);
}

static inline esp_err_t kvm_web_ws_pre_handshake(httpd_req_t *req)
{
    return (esp_err_t)kvm_blood_ws_pre_handshake((uint64_t)(uintptr_t)req);
}

static inline esp_err_t kvm_web_ws_send_binary(int fd, const uint8_t *data, size_t len)
{
    static const uint8_t z = 0;
    return (esp_err_t)kvm_blood_ws_send_binary((int32_t)fd, data ? data : &z, data ? len : 0u);
}

static inline bool kvm_web_agent_allowed(httpd_req_t *req, esp_err_t *out)
{
    int32_t err = 0;
    const bool ok = kvm_blood_web_agent_allowed((uint64_t)(uintptr_t)req, &err, 1);
    if (!ok && out) {
        *out = (esp_err_t)err;
    }
    return ok;
}

static inline void kvm_web_restart_soon(uint32_t delay_ms)
{
    kvm_blood_web_restart_soon(delay_ms);
}
