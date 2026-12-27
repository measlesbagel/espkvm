/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin ESP-IDF callback adapter for the Blood TLS handshake token bucket
 * (`blood/kvm_core/web_guards.blood`).
 */
#include "web_priv.h"

#include "esp_log.h"
#include "esp_timer.h"
#include "kvm_blood.h"

static const char *TAG = "tls";

/* [0] credit_us, [1] refill_at, [2] start_us, [3] refused_at,
 * [4] refused_count, [5] refusing, [6] recovered_count */
static int64_t s_st[7] = {3000000, 0, 0, 0, 0, 0, 0};

static const char *const s_quiet_tags[] = {"esp-tls-mbedtls", "esp_https_server", "httpd"};
static esp_log_level_t s_saved[sizeof(s_quiet_tags) / sizeof(s_quiet_tags[0])];

static void quiet(bool on)
{
    for (size_t i = 0; i < sizeof(s_quiet_tags) / sizeof(s_quiet_tags[0]); i++) {
        if (on) {
            s_saved[i] = esp_log_level_get(s_quiet_tags[i]);
        }
        esp_log_level_set(s_quiet_tags[i], on ? ESP_LOG_NONE : s_saved[i]);
    }
}

int web_tls_hello_cb(mbedtls_ssl_context *ssl)
{
    (void)ssl;
    const uint32_t act = kvm_blood_tls_guard_hello(esp_timer_get_time(), s_st, 7);
    if ((act & 1u) == 0u) {
        if (act & 2u) {
            ESP_LOGW(TAG, "too many new connections, turning some away");
            quiet(true);
        }
        return MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE;
    }
    if (act & 4u) {
        quiet(false);
        ESP_LOGW(TAG, "new connections back to normal (%lu turned away)", (unsigned long)s_st[6]);
    }
    return 0;
}

void web_tls_session_cb(esp_https_server_user_cb_arg_t *arg)
{
    if (arg->user_cb_state != HTTPD_SSL_USER_CB_SESS_CREATE &&
        arg->user_cb_state != HTTPD_SSL_USER_CB_SESS_ERROR) {
        return;
    }
    kvm_blood_tls_guard_finish(esp_timer_get_time(), s_st, 7);
}
