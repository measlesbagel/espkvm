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

/** {"error": message} with @p status, e.g. "409 Conflict". */
esp_err_t send_json_error(httpd_req_t *req, const char *status, const char *message);

esp_err_t web_async_begin(httpd_req_t *req, httpd_req_t **out);
esp_err_t web_async_complete(httpd_req_t *req);
void web_mem_guard_start(void);
void web_auth_sweep(httpd_handle_t h);

int web_tls_hello_cb(mbedtls_ssl_context *ssl);
void web_tls_session_cb(esp_https_server_user_cb_arg_t *arg);
void web_io_note(int fd);
void web_io_forget(int fd);
int web_mem_guard_json(char *out, size_t cap);
void kvm_web_peer_ip(int fd, char *out, size_t cap);

const httpd_uri_t *profiles_api_routes(size_t *count);
const httpd_uri_t *serial_api_routes(size_t *count);
const httpd_uri_t *usb_api_routes(size_t *count);
esp_transport_handle_t kvm_web_chacha_transport(void);
const httpd_uri_t *media_ws_routes(size_t *count);
esp_err_t media_ws_init(void);
void media_ws_drop(int fd);
void serial_api_drop(int fd);

esp_err_t kvm_web_ws_pre_handshake(httpd_req_t *req);
esp_err_t kvm_web_ws_send_binary(int fd, const uint8_t *data, size_t len);
bool kvm_web_agent_allowed(httpd_req_t *req, esp_err_t *out);
void kvm_web_clock_from_browser(long long t);
void kvm_web_restart_soon(uint32_t delay_ms);
