/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Internal shared header for the split `kvm_rt_*.c` Blood runtime modules.
 */
#pragma once

#ifndef ESP_PLATFORM
#define _POSIX_C_SOURCE 200809L
#endif

#include "kvm_blood.h"

#include <stdatomic.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifdef ESP_PLATFORM
#include "sdkconfig.h"
#include <errno.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <unistd.h>
#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "driver/temperature_sensor.h"
#include "driver/uart.h"
#include "esp_app_desc.h"
#include "esp_attr.h"
#include "esp_chip_info.h"
#if CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH
#include "esp_core_dump.h"
#endif
#include "esp_crt_bundle.h"
#include "esp_err.h"
#include "esp_event.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_http_server.h"
#include "esp_https_server.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "esp_ota_ops.h"
#include "esp_partition.h"
#include "esp_random.h"
#include "esp_rom_sys.h"
#include "esp_sntp.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_tls.h"
#include "esp_tls_errors.h"
#include "esp_transport.h"
#include "esp_transport_ssl.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "hal/wdt_hal.h"
#include "lwip/etharp.h"
#include "lwip/sockets.h"
#include "lwip/tcpip.h"
#include "mbedtls/asn1.h"
#include "mbedtls/asn1write.h"
#include "mbedtls/oid.h"
#include "mbedtls/pk.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"
#include "mqtt_client.h"
#include "nvs.h"
#include "nvs_flash.h"
#include "psa/crypto.h"
#include "qrcode.h"
#include "soc/rtc.h"
#define KVM_RT_HOST_WEAK
#else
#include <arpa/inet.h>
#include <pthread.h>
#include <unistd.h>
#define KVM_RT_HOST_WEAK __attribute__((weak))
#endif

static inline uint32_t rt_copy_str(uint8_t *dst, size_t cap, const char *s)
{
    if (!dst || cap == 0) {
        return 0;
    }
    const char *src = s ? s : "";
    const size_t n = strnlen(src, cap - 1);
    if (n) {
        memcpy(dst, src, n);
    }
    dst[n] = 0;
    return (uint32_t)n;
}

static inline void rt_copy_key(char *dst, size_t cap, const uint8_t *src, size_t len)
{
    size_t n = 0;
    if (src) {
        while (n < len && n + 1 < cap && src[n] != 0) {
            dst[n] = (char)src[n];
            n++;
        }
    }
    dst[n] = '\0';
}

#ifdef ESP_PLATFORM
static inline char *rt_dup_slice(const uint8_t *src, size_t len)
{
    char *s = (char *)malloc(len + 1);
    if (!s) {
        return NULL;
    }
    if (src && len > 0) {
        memcpy(s, src, len);
    }
    s[len] = '\0';
    return s;
}

static inline void rt_http_set_sec_headers(httpd_req_t *req)
{
    httpd_resp_set_hdr(req, "Content-Security-Policy",
                       "default-src 'self'; script-src 'self' 'unsafe-inline' 'wasm-unsafe-eval'; "
                       "style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; "
                       "media-src 'self' blob:; connect-src 'self' https: ws: wss:; "
                       "font-src 'self' data:; object-src 'none'; base-uri 'none'; "
                       "form-action 'self'; frame-ancestors 'none'");
    httpd_resp_set_hdr(req, "X-Content-Type-Options", "nosniff");
    httpd_resp_set_hdr(req, "Referrer-Policy", "no-referrer");
    httpd_resp_set_hdr(req, "X-Frame-Options", "DENY");
}

void kvm_rt_set_httpd_handle(httpd_handle_t h);
#endif

void kvm_rt_sleep_ms(uint32_t ms);
extern void kvm_eth_link(bool *up, int *mbps);
int32_t kvm_rt_nvs_get_str(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                           uint8_t *out, size_t out_cap, uint32_t *out_len, size_t len_cap);
int32_t kvm_rt_nvs_set_str(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                           const uint8_t *val, size_t val_len);
