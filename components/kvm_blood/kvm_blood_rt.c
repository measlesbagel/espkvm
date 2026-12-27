/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Central Blood runtime & OS primitive bridge (`kvm_rt_*`):
 * - Trap diagnostics (`kvm_blood_last_trap_*`)
 * - 32-slot atomic handle table (`kvm_rt_slot_get/set`) for Blood-owned singletons
 * - FreeRTOS / POSIX mutexes, PSRAM allocation, tasks, clocks, TZ, SNTP, GPIO,
 *   RTC-noinit persistence, logging, and HTTPS POST/PUT requests
 * - Weak host-only fallback stubs (`#ifndef ESP_PLATFORM`) so standalone Linux
 *   host test binaries link cleanly against `libkvm_blood.a` without ESP-IDF.
 */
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
#include "driver/gpio.h"
#include "esp_attr.h"
#include "esp_crt_bundle.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_log.h"
#include "esp_sntp.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#else
#include <pthread.h>
#include <unistd.h>
#endif

int32_t kvm_blood_last_trap_code(void)
{
    return blood_last_trap_code();
}

const char *kvm_blood_last_trap_msg(void)
{
    return blood_last_trap_msg();
}

/* ---- Process-wide atomic handle slots for Blood-owned subsystems --------- */
#define KVM_RT_SLOT_COUNT 32u
static _Atomic uint64_t s_rt_slots[KVM_RT_SLOT_COUNT];

uint64_t kvm_rt_slot_get(uint32_t id)
{
    return id < KVM_RT_SLOT_COUNT ? atomic_load(&s_rt_slots[id]) : 0;
}

void kvm_rt_slot_set(uint32_t id, uint64_t val)
{
    if (id < KVM_RT_SLOT_COUNT) {
        atomic_store(&s_rt_slots[id], val);
    }
}

/* ---- Mutexes ------------------------------------------------------------- */

uint64_t kvm_rt_mutex_new(void)
{
#ifdef ESP_PLATFORM
    return (uint64_t)(uintptr_t)xSemaphoreCreateMutex();
#else
    pthread_mutex_t *m = calloc(1, sizeof(*m));
    if (m) {
        pthread_mutex_init(m, NULL);
    }
    return (uint64_t)(uintptr_t)m;
#endif
}

void kvm_rt_mutex_lock(uint64_t h)
{
    if (!h) {
        return;
    }
#ifdef ESP_PLATFORM
    xSemaphoreTake((SemaphoreHandle_t)(uintptr_t)h, portMAX_DELAY);
#else
    pthread_mutex_lock((pthread_mutex_t *)(uintptr_t)h);
#endif
}

void kvm_rt_mutex_unlock(uint64_t h)
{
    if (!h) {
        return;
    }
#ifdef ESP_PLATFORM
    xSemaphoreGive((SemaphoreHandle_t)(uintptr_t)h);
#else
    pthread_mutex_unlock((pthread_mutex_t *)(uintptr_t)h);
#endif
}

/* ---- Memory & raw C buffer helpers --------------------------------------- */

uint64_t kvm_rt_psram_calloc(uint64_t bytes)
{
    if (bytes == 0) {
        return 0;
    }
#ifdef ESP_PLATFORM
    return (uint64_t)(uintptr_t)heap_caps_calloc(1, (size_t)bytes,
                                                 MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
#else
    return (uint64_t)(uintptr_t)calloc(1, (size_t)bytes);
#endif
}

void kvm_rt_free(uint64_t ptr)
{
    if (ptr) {
        free((void *)(uintptr_t)ptr);
    }
}

uint64_t kvm_rt_psram_free_bytes(void)
{
#ifdef ESP_PLATFORM
    return (uint64_t)heap_caps_get_free_size(MALLOC_CAP_SPIRAM);
#else
    return 16ULL * 1024ULL * 1024ULL;
#endif
}

void kvm_rt_memcpy(uint64_t dst, uint64_t src, uint64_t len)
{
    if (dst && src && len) {
        memcpy((void *)(uintptr_t)dst, (const void *)(uintptr_t)src, (size_t)len);
    }
}

void kvm_rt_memset(uint64_t dst, uint8_t val, uint64_t len)
{
    if (dst && len) {
        memset((void *)(uintptr_t)dst, val, (size_t)len);
    }
}

void kvm_rt_read_bytes(uint64_t src, uint8_t *dst, size_t len)
{
    if (src && dst && len) {
        memcpy(dst, (const void *)(uintptr_t)src, len);
    }
}

void kvm_rt_write_bytes(uint64_t dst, const uint8_t *src, size_t len)
{
    if (dst && src && len) {
        memcpy((void *)(uintptr_t)dst, src, len);
    }
}

uint32_t kvm_rt_cstr_read(uint64_t cstr_addr, uint8_t *dst, size_t dst_cap)
{
    if (!dst || dst_cap == 0) {
        return 0;
    }
    if (!cstr_addr) {
        dst[0] = 0;
        return 0;
    }
    const char *s = (const char *)(uintptr_t)cstr_addr;
    const size_t n = strnlen(s, dst_cap - 1);
    if (n) {
        memcpy(dst, s, n);
    }
    dst[n] = 0;
    return (uint32_t)n;
}

void kvm_rt_cstr_write(uint64_t dst_addr, uint64_t dst_cap, const uint8_t *src, size_t src_len)
{
    if (!dst_addr || dst_cap == 0) {
        return;
    }
    char *dst = (char *)(uintptr_t)dst_addr;
    size_t n = 0;
    if (src) {
        while (n < src_len && n + 1 < (size_t)dst_cap && src[n] != 0) {
            dst[n] = (char)src[n];
            n++;
        }
    }
    dst[n] = '\0';
}

/* ---- Clocks, timezone, sleep & tasks ------------------------------------- */

int64_t kvm_rt_time_us(void)
{
#ifdef ESP_PLATFORM
    return esp_timer_get_time();
#else
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (int64_t)ts.tv_sec * 1000000LL + (int64_t)(ts.tv_nsec / 1000);
#endif
}

int64_t kvm_rt_unix_sec(void)
{
    return (int64_t)time(NULL);
}

void kvm_rt_localtime(int64_t epoch, int32_t *out, size_t len)
{
    if (!out || len < 7) {
        return;
    }
    const time_t ts = (time_t)epoch;
    struct tm t;
    memset(&t, 0, sizeof(t));
    localtime_r(&ts, &t);
    out[0] = t.tm_year + 1900;
    out[1] = t.tm_mon + 1;
    out[2] = t.tm_mday;
    out[3] = t.tm_hour;
    out[4] = t.tm_min;
    out[5] = t.tm_sec;
    out[6] = t.tm_wday;
}

void kvm_rt_set_tz(const uint8_t *tz, size_t len)
{
    char buf[64];
    const size_t n = len < sizeof(buf) - 1 ? len : sizeof(buf) - 1;
    if (tz && n) {
        memcpy(buf, tz, n);
    }
    buf[n] = '\0';
    setenv("TZ", buf, 1);
    tzset();
}

void kvm_rt_sleep_ms(uint32_t ms)
{
#ifdef ESP_PLATFORM
    vTaskDelay(pdMS_TO_TICKS(ms > 0 ? ms : 1));
#else
    (void)ms;
#endif
}

#ifdef ESP_PLATFORM
typedef struct {
    TaskFunction_t fn;
    void *arg;
    bool psram;
} kvm_rt_task_desc_t;

extern void blood_thread_leave(void);

static void kvm_rt_task_trampoline(void *p)
{
    kvm_rt_task_desc_t desc = *(kvm_rt_task_desc_t *)p;
    free(p);
    desc.fn(desc.arg);
    blood_thread_leave();
    if (desc.psram) {
        vTaskDeleteWithCaps(NULL);
    } else {
        vTaskDelete(NULL);
    }
}
#endif

bool kvm_rt_spawn_task(uint64_t fn_addr, uint64_t arg, const uint8_t *name, size_t name_len,
                       uint32_t stack, int32_t prio, bool psram)
{
#ifdef ESP_PLATFORM
    if (!fn_addr) {
        return false;
    }
    char nm[20];
    const size_t n = name_len < sizeof(nm) - 1 ? name_len : sizeof(nm) - 1;
    if (name && n) {
        memcpy(nm, name, n);
    }
    nm[n] = '\0';
    kvm_rt_task_desc_t *desc = (kvm_rt_task_desc_t *)malloc(sizeof(*desc));
    if (!desc) {
        return false;
    }
    desc->fn = (TaskFunction_t)(uintptr_t)fn_addr;
    desc->arg = (void *)(uintptr_t)arg;
    desc->psram = psram;
    BaseType_t ok;
    if (psram) {
        ok = xTaskCreateWithCaps(kvm_rt_task_trampoline, nm, stack, desc, (UBaseType_t)prio, NULL,
                                 MALLOC_CAP_SPIRAM);
    } else {
        ok = xTaskCreate(kvm_rt_task_trampoline, nm, stack, desc, (UBaseType_t)prio, NULL);
    }
    if (ok != pdPASS) {
        free(desc);
        return false;
    }
    return true;
#else
    (void)fn_addr;
    (void)arg;
    (void)name;
    (void)name_len;
    (void)stack;
    (void)prio;
    (void)psram;
    return false;
#endif
}

/* ---- Logging, SNTP, RTC-noinit, GPIO, and HTTPS client ------------------- */

void kvm_rt_log(int32_t level, const uint8_t *tag, size_t tag_len, const uint8_t *msg,
                size_t msg_len)
{
#ifdef ESP_PLATFORM
    char tbuf[24];
    const size_t tn = tag_len < sizeof(tbuf) - 1 ? tag_len : sizeof(tbuf) - 1;
    if (tag && tn) {
        memcpy(tbuf, tag, tn);
    }
    tbuf[tn] = '\0';
    const esp_log_level_t lv = level <= 1 ? ESP_LOG_ERROR : (level == 2 ? ESP_LOG_WARN : ESP_LOG_INFO);
    ESP_LOG_LEVEL_LOCAL(lv, tbuf, "%.*s", (int)msg_len, msg ? (const char *)msg : "");
#else
    (void)level;
    (void)tag;
    (void)tag_len;
    (void)msg;
    (void)msg_len;
#endif
}

#ifdef ESP_PLATFORM
static RTC_NOINIT_ATTR uint32_t s_rtc_noinit[4];
#else
static uint32_t s_rtc_noinit[4];
#endif

void kvm_rt_rtc_noinit_read(uint32_t slot, uint32_t *out, size_t len)
{
    if (!out || len == 0 || slot >= 4u) {
        return;
    }
    for (size_t i = 0; i < len && i < (size_t)(4u - slot); i++) {
        out[i] = s_rtc_noinit[slot + i];
    }
}

void kvm_rt_rtc_noinit_write(uint32_t slot, const uint32_t *in, size_t len)
{
    if (!in || len == 0 || slot >= 4u) {
        return;
    }
    for (size_t i = 0; i < len && i < (size_t)(4u - slot); i++) {
        s_rtc_noinit[slot + i] = in[i];
    }
}

bool kvm_rt_sntp_start(const uint8_t *server, size_t len)
{
#ifdef ESP_PLATFORM
    static char s_ntp_host[65];
    if (esp_sntp_enabled()) {
        return false;
    }
    const size_t n = len < sizeof(s_ntp_host) - 1 ? len : sizeof(s_ntp_host) - 1;
    if (server && n) {
        memcpy(s_ntp_host, server, n);
    }
    s_ntp_host[n] = '\0';
    esp_sntp_setoperatingmode(ESP_SNTP_OPMODE_POLL);
    esp_sntp_setservername(0, s_ntp_host);
    esp_sntp_init();
    return true;
#else
    (void)server;
    (void)len;
    return false;
#endif
}

bool kvm_rt_gpio_config_in(int32_t pin, bool active_high)
{
#ifdef ESP_PLATFORM
    if (pin < 0 || pin >= 64) {
        return false;
    }
    const gpio_config_t io = {
        .pin_bit_mask = 1ULL << (unsigned)pin,
        .mode = GPIO_MODE_INPUT,
        .pull_up_en = active_high ? GPIO_PULLUP_DISABLE : GPIO_PULLUP_ENABLE,
        .pull_down_en = active_high ? GPIO_PULLDOWN_ENABLE : GPIO_PULLDOWN_DISABLE,
    };
    return gpio_config(&io) == ESP_OK;
#else
    (void)pin;
    (void)active_high;
    return false;
#endif
}

int32_t kvm_rt_gpio_get(int32_t pin)
{
#ifdef ESP_PLATFORM
    return pin >= 0 ? gpio_get_level((gpio_num_t)pin) : 0;
#else
    (void)pin;
    return 0;
#endif
}

void kvm_rt_gpio_reset(int32_t pin)
{
#ifdef ESP_PLATFORM
    if (pin >= 0) {
        gpio_reset_pin((gpio_num_t)pin);
    }
#else
    (void)pin;
#endif
}

#ifdef ESP_PLATFORM
__attribute__((noinline)) static void kvm_rt_http_apply_headers(
    esp_http_client_handle_t c, const uint8_t *auth, size_t auth_len, const uint8_t *ct,
    size_t ct_len)
{
    if (auth && auth_len > 0) {
        char ah[256];
        const size_t an = auth_len < sizeof(ah) - 1 ? auth_len : sizeof(ah) - 1;
        memcpy(ah, auth, an);
        ah[an] = '\0';
        esp_http_client_set_header(c, "Authorization", ah);
    }
    if (ct && ct_len > 0) {
        char ctb[96];
        const size_t cn = ct_len < sizeof(ctb) - 1 ? ct_len : sizeof(ctb) - 1;
        memcpy(ctb, ct, cn);
        ctb[cn] = '\0';
        esp_http_client_set_header(c, "Content-Type", ctb);
    }
}

static int32_t kvm_rt_http_perform_impl(const uint8_t *url, size_t url_len, int32_t method,
                                        const uint8_t *ct, size_t ct_len, const uint8_t *auth,
                                        size_t auth_len, const uint8_t *body, size_t body_len,
                                        int32_t timeout_ms, int32_t tx_buf_sz)
{
    if (!url || url_len == 0) {
        return 0;
    }
    char *u = malloc(url_len + 1);
    if (!u) {
        return 0;
    }
    memcpy(u, url, url_len);
    u[url_len] = '\0';

    esp_http_client_config_t cfg = {
        .url = u,
        .method = (method == 1) ? HTTP_METHOD_PUT : HTTP_METHOD_POST,
        .timeout_ms = timeout_ms > 0 ? timeout_ms : 15000,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .buffer_size_tx = tx_buf_sz > 0 ? tx_buf_sz : 512,
    };
    esp_http_client_handle_t c = esp_http_client_init(&cfg);
    if (!c) {
        free(u);
        return 0;
    }
    kvm_rt_http_apply_headers(c, auth, auth_len, ct, ct_len);
    esp_http_client_set_post_field(c, (body && body_len > 0) ? (const char *)body : "",
                                   (int)body_len);
    (void)esp_http_client_perform(c);
    const int status = esp_http_client_get_status_code(c);
    esp_http_client_cleanup(c);
    free(u);
    return (int32_t)status;
}
#endif

int32_t kvm_rt_http_request(const uint8_t *url, size_t url_len, int32_t method,
                            const uint8_t *ct, size_t ct_len, const uint8_t *auth, size_t auth_len,
                            const uint8_t *body, size_t body_len, int32_t timeout_ms,
                            int32_t tx_buf_sz)
{
#ifdef ESP_PLATFORM
    return kvm_rt_http_perform_impl(url, url_len, method, ct, ct_len, auth, auth_len, body,
                                    body_len, timeout_ms, tx_buf_sz);
#else
    (void)url;
    (void)url_len;
    (void)method;
    (void)ct;
    (void)ct_len;
    (void)auth;
    (void)auth_len;
    (void)body;
    (void)body_len;
    (void)timeout_ms;
    (void)tx_buf_sz;
    return 0;
#endif
}

int32_t kvm_rt_http_request_raw_body(const uint8_t *url, size_t url_len, int32_t method,
                                     const uint8_t *ct, size_t ct_len, const uint8_t *auth,
                                     size_t auth_len, uint64_t body_addr, uint64_t body_len,
                                     int32_t timeout_ms, int32_t tx_buf_sz)
{
#ifdef ESP_PLATFORM
    const uint8_t *body = body_addr ? (const uint8_t *)(uintptr_t)body_addr : NULL;
    return kvm_rt_http_perform_impl(url, url_len, method, ct, ct_len, auth, auth_len, body,
                                    (size_t)body_len, timeout_ms, tx_buf_sz);
#else
    (void)url;
    (void)url_len;
    (void)method;
    (void)ct;
    (void)ct_len;
    (void)auth;
    (void)auth_len;
    (void)body_addr;
    (void)body_len;
    (void)timeout_ms;
    (void)tx_buf_sz;
    return 0;
#endif
}

extern size_t kvm_log_read(char *out, size_t cap);

uint32_t kvm_rt_log_read(uint8_t *dst, size_t cap)
{
    if (!dst || cap == 0) {
        return 0;
    }
    return (uint32_t)kvm_log_read((char *)dst, cap);
}

/* ---- Weak HAL & host-only fallback stubs --------------------------------- */

__attribute__((weak)) bool kvm_blood_hal_i2c_read(uint8_t reg, uint8_t *dst, size_t len)
{
    (void)reg;
    (void)dst;
    (void)len;
    return false;
}

__attribute__((weak)) bool kvm_blood_hal_i2c_write(uint8_t reg, const uint8_t *data, size_t len)
{
    (void)reg;
    (void)data;
    (void)len;
    return false;
}

__attribute__((weak)) bool kvm_blood_hal_i2c16_read(uint16_t reg, uint8_t *dst, size_t len)
{
    (void)reg;
    (void)dst;
    (void)len;
    return false;
}

__attribute__((weak)) bool kvm_blood_hal_i2c16_write(uint16_t reg, const uint8_t *data, size_t len)
{
    (void)reg;
    (void)data;
    (void)len;
    return false;
}

__attribute__((weak)) void kvm_blood_hal_delay_ms(uint32_t ms)
{
    kvm_rt_sleep_ms(ms);
}

/* Weak fallbacks for BootPal hooks owned by main/main.c on firmware builds. */
__attribute__((weak)) void kvm_pal_init_logging(void) {}
__attribute__((weak)) int32_t kvm_pal_get_reset_reason(void) { return 0; }
__attribute__((weak)) void kvm_pal_boot_guard_read(uint32_t *state, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        state[i] = 0;
    }
}
__attribute__((weak)) void kvm_pal_boot_guard_write(uint32_t magic, uint8_t tries, uint8_t swapped)
{
    (void)magic;
    (void)tries;
    (void)swapped;
}
__attribute__((weak)) bool kvm_pal_boot_guard_try_swap_and_restart(void) { return false; }
__attribute__((weak)) void kvm_pal_boot_guard_arm_healthy_timer(uint32_t ms) { (void)ms; }
__attribute__((weak)) void kvm_pal_set_boot_stage(uint32_t stage) { (void)stage; }
__attribute__((weak)) bool kvm_pal_init_storage_and_settings(void) { return false; }
__attribute__((weak)) int32_t kvm_pal_log_level_setting(void) { return 2; }
__attribute__((weak)) void kvm_pal_apply_log_level(int32_t level) { (void)level; }
__attribute__((weak)) bool kvm_pal_init_platform_hw(void) { return false; }
__attribute__((weak)) bool kvm_pal_start_network(void) { return false; }
__attribute__((weak)) bool kvm_pal_start_web_server(void) { return false; }
__attribute__((weak)) void kvm_pal_confirm_ota_or_trial(void) {}
__attribute__((weak)) void kvm_pal_start_services(void) {}
__attribute__((weak)) bool kvm_pal_start_usb_hid(void) { return false; }
__attribute__((weak)) void kvm_pal_start_automation_and_capture(bool usb_ok) { (void)usb_ok; }
__attribute__((weak)) void kvm_pal_apply_media_selection(void) {}
__attribute__((weak)) void kvm_pal_apply_serial(void) {}
__attribute__((weak)) void kvm_pal_apply_mqtt(void) {}
__attribute__((weak)) void kvm_pal_notify_mqtt(void) {}
__attribute__((weak)) void kvm_pal_report_ota_cap(void) {}
__attribute__((weak)) void kvm_pal_finish_boot(void) {}

#ifndef ESP_PLATFORM
/* Host-test-only weak stubs for ESP-IDF / remaining C subsystem symbols called
 * directly by Blood `extern service`s on firmware builds. */
__attribute__((weak)) int32_t kvm_setting_int(const char *key) { (void)key; return 0; }
__attribute__((weak)) bool kvm_setting_bool(const char *key) { (void)key; return false; }
__attribute__((weak)) const char *kvm_setting_str(const char *key) { (void)key; return ""; }
__attribute__((weak)) void kvm_cap_report_ok(uint32_t cap) { (void)cap; }
__attribute__((weak)) bool usb_hid_ready(void) { return false; }
__attribute__((weak)) void usb_hid_keyboard(uint8_t mod, const uint8_t *keys)
{
    (void)mod;
    (void)keys;
}
__attribute__((weak)) void usb_hid_release_all(void) {}
__attribute__((weak)) int32_t usb_hid_power_on(void) { return 0; }
__attribute__((weak)) int32_t kvm_wol_send(const char *mac) { (void)mac; return -1; }
__attribute__((weak)) void esp_restart(void) {}
__attribute__((weak)) size_t kvm_log_read(char *out, size_t cap)
{
    if (out && cap) {
        out[0] = '\0';
    }
    return 0;
}
__attribute__((weak)) bool capture_is_flat_over(uint32_t ms) { (void)ms; return false; }
__attribute__((weak)) uint64_t capture_snapshot_jpeg_alloc(uint32_t max_bytes, uint32_t *out_len)
{
    (void)max_bytes;
    if (out_len) {
        *out_len = 0;
    }
    return 0;
}
#endif
