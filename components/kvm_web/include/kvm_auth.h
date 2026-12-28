/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Who is allowed to drive the target machine.
 *
 * A KVM hands whoever reaches it a keyboard and a screen on someone else's
 * computer, so the question is not decoration. The password is stored as a
 * PBKDF2-HMAC-SHA256 hash with a per-device salt. Sessions use random tokens
 * handed out in an HttpOnly cookie. Only local and Tailscale session hashes
 * survive a reboot. OpenID Connect grants have a fixed expiry and live in RAM.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "esp_err.h"
#include "esp_http_server.h"
#include "kvm_blood.h"

#ifdef __cplusplus
extern "C" {
#endif

/*
 * The header our own console puts on everything it sends.
 *
 * A page on another site can make a browser send a request with this device's
 * cookie attached, but it cannot add a header of its own without asking
 * permission first - which this device never gives. So a state-changing request
 * has to carry either this or a JSON content type, neither of which a plain
 * cross-site form can produce.
 */
#define KVM_CONSOLE_HEADER "X-ESP-KVM"

/*
 * The viewing token: a credential that opens the picture and nothing else.
 *
 * Off until one is made. Only the SHA-256 of it is stored, and it is shown once.
 */
#define KVM_AUTH_TOKEN_CHARS 32

/*
 * The agent token: what an MCP client sends to /mcp instead of signing in.
 * Only its SHA-256 is stored, and it is shown once.
 */
#define KVM_AUTH_AGENT_TOKEN_CHARS 64
#define KVM_AGENT_SCOPE_INPUT 0x01 /**< keyboard, pointer, profiles */
#define KVM_AGENT_SCOPE_POWER 0x02 /**< power button, reset, Wake-on-LAN */
#define KVM_AGENT_SCOPES (KVM_AGENT_SCOPE_INPUT | KVM_AGENT_SCOPE_POWER)

/**
 * How the start-up reset window is going, for whatever the board can show it
 * on. Called from the polling loop, so it must return promptly and must not
 * assume any particular subsystem is up yet.
 *
 * @param pct  -1 while the window is open and the button is not down, else
 *             0..100 of the hold still needed to trigger the reset
 * @param done NULL until the reset fires, then a short line saying what it did
 */
typedef void (*kvm_auth_reset_ui_cb_t)(int pct, const char *done);

/** Load the stored credentials. Call once at start-up. */
static inline esp_err_t kvm_auth_init(void)
{
    return (esp_err_t)kvm_blood_auth_init();
}

/**
 * Watch the board button for a few seconds and clear the password if it is
 * held. Call early in start-up, before the network is brought up: the pin is
 * shared with the Ethernet interface, and claiming it later takes the network
 * down with it.
 */
static inline void kvm_auth_check_reset_button(kvm_auth_reset_ui_cb_t ui)
{
    kvm_blood_auth_check_reset_button((uint64_t)(uintptr_t)ui);
}

/**
 * Whether a real password has ever been set. False on a device nobody has
 * claimed yet, where the default one still works.
 */
static inline bool kvm_auth_password_set(void)
{
    return kvm_blood_auth_password_set();
}

/** Whether a request must carry a valid session to be served at all. */
static inline bool kvm_auth_required(void)
{
    return kvm_blood_auth_required();
}

/**
 * True when the request carries a valid session, or when authentication is
 * switched off. Handlers call this first and answer 401 when it is false.
 */
static inline bool kvm_auth_check(httpd_req_t *req)
{
    return kvm_blood_auth_check((uint64_t)(uintptr_t)req);
}

/** Send the 401/403 that tells the console to show a login form or refusal. */
static inline esp_err_t kvm_auth_challenge(httpd_req_t *req)
{
    return (esp_err_t)kvm_blood_auth_challenge((uint64_t)(uintptr_t)req);
}

/**
 * Compute PBKDF2-HMAC-SHA256. Exposed for the start-up self-test, which
 * checks it against a published vector.
 */
static inline esp_err_t kvm_auth_pbkdf2(const char *password, const uint8_t *salt, size_t salt_len,
                                        uint32_t iterations, uint8_t *out, size_t out_len)
{
    if (!password || !salt || !out || out_len == 0 || iterations == 0) {
        return ESP_ERR_INVALID_ARG;
    }
    if (salt_len > 64) {
        return ESP_ERR_INVALID_SIZE;
    }
    return kvm_blood_auth_pbkdf2_sha256((const uint8_t *)password, strlen(password), salt, salt_len,
                                        iterations, out, out_len)
               ? ESP_OK
               : ESP_FAIL;
}

static inline esp_err_t kvm_auth_route_trampoline_(httpd_req_t *req)
{
    return (esp_err_t)kvm_blood_auth_route((uint32_t)(uintptr_t)req->user_ctx,
                                           (uint64_t)(uintptr_t)req);
}

/** Register the login, logout, session, password, viewer and 2FA endpoints. */
static inline void kvm_auth_register(httpd_handle_t server)
{
    static const httpd_uri_t uris[] = {
        {.uri = "/api/v1/auth/session", .method = HTTP_GET, .handler = kvm_auth_route_trampoline_, .user_ctx = (void *)(uintptr_t)0},
        {.uri = "/api/v1/auth/login", .method = HTTP_POST, .handler = kvm_auth_route_trampoline_, .user_ctx = (void *)(uintptr_t)1},
        {.uri = "/api/v1/auth/logout", .method = HTTP_POST, .handler = kvm_auth_route_trampoline_, .user_ctx = (void *)(uintptr_t)2},
        {.uri = "/api/v1/auth/password", .method = HTTP_POST, .handler = kvm_auth_route_trampoline_, .user_ctx = (void *)(uintptr_t)3},
        {.uri = "/api/v1/auth/viewer", .method = HTTP_POST, .handler = kvm_auth_route_trampoline_, .user_ctx = (void *)(uintptr_t)4},
        {.uri = "/api/v1/auth/2fa/begin", .method = HTTP_POST, .handler = kvm_auth_route_trampoline_, .user_ctx = (void *)(uintptr_t)5},
        {.uri = "/api/v1/auth/2fa/enable", .method = HTTP_POST, .handler = kvm_auth_route_trampoline_, .user_ctx = (void *)(uintptr_t)6},
        {.uri = "/api/v1/auth/2fa/disable", .method = HTTP_POST, .handler = kvm_auth_route_trampoline_, .user_ctx = (void *)(uintptr_t)7},
        {.uri = "/api/v1/auth/2fa/recovery", .method = HTTP_POST, .handler = kvm_auth_route_trampoline_, .user_ctx = (void *)(uintptr_t)8},
    };
    for (size_t i = 0; i < sizeof(uris) / sizeof(uris[0]); i++) {
        httpd_register_uri_handler(server, &uris[i]);
    }
}

#ifdef __cplusplus
}
#endif
