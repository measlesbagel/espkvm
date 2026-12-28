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
#include <sys/time.h>
#include "driver/gpio.h"
#include "driver/i2c_master.h"
#include "driver/temperature_sensor.h"
#include "driver/uart.h"
#include "esp_app_desc.h"
#include "esp_attr.h"
#include "esp_crt_bundle.h"
#include "esp_err.h"
#include "esp_heap_caps.h"
#include "esp_http_client.h"
#include "esp_http_server.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "esp_ota_ops.h"
#include "esp_sntp.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/queue.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "hal/wdt_hal.h"
#include "lwip/etharp.h"
#include "lwip/sockets.h"
#include "lwip/tcpip.h"
#include "mbedtls/ssl.h"
#include "mqtt_client.h"
#include "nvs.h"
#include "soc/rtc.h"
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

bool kvm_rt_mutex_lock_ms(uint64_t h, uint32_t timeout_ms)
{
    if (!h) {
        return false;
    }
#ifdef ESP_PLATFORM
    return xSemaphoreTake((SemaphoreHandle_t)(uintptr_t)h, pdMS_TO_TICKS(timeout_ms)) == pdTRUE;
#else
    (void)timeout_ms;
    return pthread_mutex_lock((pthread_mutex_t *)(uintptr_t)h) == 0;
#endif
}

void kvm_rt_mutex_delete(uint64_t h)
{
    if (!h) {
        return;
    }
#ifdef ESP_PLATFORM
    vSemaphoreDelete((SemaphoreHandle_t)(uintptr_t)h);
#else
    pthread_mutex_t *m = (pthread_mutex_t *)(uintptr_t)h;
    pthread_mutex_destroy(m);
    free(m);
#endif
}

#define KVM_RT_CRIT_COUNT 8u
#ifdef ESP_PLATFORM
static portMUX_TYPE s_rt_crits[KVM_RT_CRIT_COUNT] = {
    portMUX_INITIALIZER_UNLOCKED,
    portMUX_INITIALIZER_UNLOCKED,
    portMUX_INITIALIZER_UNLOCKED,
    portMUX_INITIALIZER_UNLOCKED,
    portMUX_INITIALIZER_UNLOCKED,
    portMUX_INITIALIZER_UNLOCKED,
    portMUX_INITIALIZER_UNLOCKED,
    portMUX_INITIALIZER_UNLOCKED,
};
#else
static pthread_mutex_t s_rt_crits[KVM_RT_CRIT_COUNT] = {
    PTHREAD_MUTEX_INITIALIZER,
    PTHREAD_MUTEX_INITIALIZER,
    PTHREAD_MUTEX_INITIALIZER,
    PTHREAD_MUTEX_INITIALIZER,
    PTHREAD_MUTEX_INITIALIZER,
    PTHREAD_MUTEX_INITIALIZER,
    PTHREAD_MUTEX_INITIALIZER,
    PTHREAD_MUTEX_INITIALIZER,
};
#endif

void kvm_rt_crit_enter(uint32_t id)
{
    if (id >= KVM_RT_CRIT_COUNT) {
        return;
    }
#ifdef ESP_PLATFORM
    taskENTER_CRITICAL(&s_rt_crits[id]);
#else
    pthread_mutex_lock(&s_rt_crits[id]);
#endif
}

void kvm_rt_crit_exit(uint32_t id)
{
    if (id >= KVM_RT_CRIT_COUNT) {
        return;
    }
#ifdef ESP_PLATFORM
    taskEXIT_CRITICAL(&s_rt_crits[id]);
#else
    pthread_mutex_unlock(&s_rt_crits[id]);
#endif
}

/* ---- FreeRTOS queues ----------------------------------------------------- */

uint64_t kvm_rt_queue_new(uint32_t len, uint32_t item_bytes)
{
#ifdef ESP_PLATFORM
    return (uint64_t)(uintptr_t)xQueueCreate((UBaseType_t)len, (UBaseType_t)item_bytes);
#else
    (void)len;
    (void)item_bytes;
    return 0;
#endif
}

void kvm_rt_queue_delete(uint64_t q)
{
#ifdef ESP_PLATFORM
    if (q) {
        vQueueDelete((QueueHandle_t)(uintptr_t)q);
    }
#else
    (void)q;
#endif
}

bool kvm_rt_queue_send_nowait(uint64_t q, const uint8_t *item, size_t len)
{
#ifdef ESP_PLATFORM
    if (!q || !item || len == 0) {
        return false;
    }
    return xQueueSend((QueueHandle_t)(uintptr_t)q, item, 0) == pdTRUE;
#else
    (void)q;
    (void)item;
    (void)len;
    return false;
#endif
}

bool kvm_rt_queue_recv(uint64_t q, uint8_t *out, size_t len, int32_t timeout_ms)
{
#ifdef ESP_PLATFORM
    if (!q || !out || len == 0) {
        return false;
    }
    const TickType_t wait =
        timeout_ms < 0 ? portMAX_DELAY : pdMS_TO_TICKS((uint32_t)timeout_ms);
    return xQueueReceive((QueueHandle_t)(uintptr_t)q, out, wait) == pdTRUE;
#else
    (void)q;
    (void)out;
    (void)len;
    (void)timeout_ms;
    return false;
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

uint64_t kvm_rt_psram_aligned_alloc(uint64_t align, uint64_t bytes)
{
    if (bytes == 0) {
        return 0;
    }
#ifdef ESP_PLATFORM
    return (uint64_t)(uintptr_t)heap_caps_aligned_alloc((size_t)align, (size_t)bytes,
                                                        MALLOC_CAP_SPIRAM);
#else
    void *p = NULL;
    if (posix_memalign(&p, (size_t)align, (size_t)bytes) != 0) {
        return 0;
    }
    return (uint64_t)(uintptr_t)p;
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

uint64_t kvm_rt_internal_free_bytes(void)
{
#ifdef ESP_PLATFORM
    return (uint64_t)heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
#else
    return 256ULL * 1024ULL;
#endif
}

uint64_t kvm_rt_internal_largest_bytes(void)
{
#ifdef ESP_PLATFORM
    return (uint64_t)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL);
#else
    return 128ULL * 1024ULL;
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
    TickType_t ticks = pdMS_TO_TICKS(ms);
    if (ticks == 0) {
        ticks = 1;
    }
    vTaskDelay(ticks);
#else
    (void)ms;
#endif
}

#ifdef ESP_PLATFORM
typedef struct {
    TaskFunction_t fn;
    void *arg;
    uint8_t alloc_kind; /* 0 = internal DRAM, 1 = PSRAM caps, 2 = RTCRAM caps */
} kvm_rt_task_desc_t;

extern void blood_thread_leave(void);

static void kvm_rt_task_trampoline(void *p)
{
    kvm_rt_task_desc_t desc = *(kvm_rt_task_desc_t *)p;
    free(p);
    desc.fn(desc.arg);
    blood_thread_leave();
    if (desc.alloc_kind != 0u) {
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
    desc->alloc_kind = psram ? 1u : 0u;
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

bool kvm_rt_spawn_task_quiet(uint64_t fn_addr, uint64_t arg, const uint8_t *name, size_t name_len,
                             uint32_t stack, int32_t prio)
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
    desc->alloc_kind = 0u;
#ifdef MALLOC_CAP_RTCRAM
    if (heap_caps_get_largest_free_block(MALLOC_CAP_RTCRAM) >= (size_t)stack + 512u) {
        desc->alloc_kind = 2u;
        if (xTaskCreateWithCaps(kvm_rt_task_trampoline, nm, stack, desc, (UBaseType_t)prio, NULL,
                                MALLOC_CAP_RTCRAM) == pdPASS) {
            return true;
        }
        desc->alloc_kind = 0u;
    }
#endif
    if (xTaskCreate(kvm_rt_task_trampoline, nm, stack, desc, (UBaseType_t)prio, NULL) != pdPASS) {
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
    return false;
#endif
}

uint64_t kvm_rt_spawn_task_handle(uint64_t fn_addr, uint64_t arg, const uint8_t *name,
                                  size_t name_len, uint32_t stack, int32_t prio, bool psram)
{
#ifdef ESP_PLATFORM
    if (!fn_addr) {
        return 0;
    }
    char nm[20];
    const size_t n = name_len < sizeof(nm) - 1 ? name_len : sizeof(nm) - 1;
    if (name && n) {
        memcpy(nm, name, n);
    }
    nm[n] = '\0';
    kvm_rt_task_desc_t *desc = (kvm_rt_task_desc_t *)malloc(sizeof(*desc));
    if (!desc) {
        return 0;
    }
    desc->fn = (TaskFunction_t)(uintptr_t)fn_addr;
    desc->arg = (void *)(uintptr_t)arg;
    desc->alloc_kind = psram ? 1u : 0u;
    TaskHandle_t th = NULL;
    BaseType_t ok;
    if (psram) {
        ok = xTaskCreateWithCaps(kvm_rt_task_trampoline, nm, stack, desc, (UBaseType_t)prio, &th,
                                 MALLOC_CAP_SPIRAM);
    } else {
        ok = xTaskCreate(kvm_rt_task_trampoline, nm, stack, desc, (UBaseType_t)prio, &th);
    }
    if (ok != pdPASS) {
        free(desc);
        return 0;
    }
    return (uint64_t)(uintptr_t)th;
#else
    (void)fn_addr;
    (void)arg;
    (void)name;
    (void)name_len;
    (void)stack;
    (void)prio;
    (void)psram;
    return 0;
#endif
}

void kvm_rt_task_notify_give(uint64_t handle)
{
#ifdef ESP_PLATFORM
    if (handle) {
        xTaskNotifyGive((TaskHandle_t)(uintptr_t)handle);
    }
#else
    (void)handle;
#endif
}

uint32_t kvm_rt_task_notify_take(int32_t timeout_ms)
{
#ifdef ESP_PLATFORM
    const TickType_t wait =
        timeout_ms < 0 ? portMAX_DELAY : pdMS_TO_TICKS((uint32_t)timeout_ms);
    return (uint32_t)ulTaskNotifyTake(pdTRUE, wait);
#else
    (void)timeout_ms;
    return 0;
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

#define KVM_RT_RTC_NOINIT_COUNT 8u
#ifdef ESP_PLATFORM
static RTC_NOINIT_ATTR uint32_t s_rtc_noinit[KVM_RT_RTC_NOINIT_COUNT];
#else
static uint32_t s_rtc_noinit[KVM_RT_RTC_NOINIT_COUNT];
#endif

void kvm_rt_rtc_noinit_read(uint32_t slot, uint32_t *out, size_t len)
{
    if (!out || len == 0 || slot >= KVM_RT_RTC_NOINIT_COUNT) {
        return;
    }
    for (size_t i = 0; i < len && i < (size_t)(KVM_RT_RTC_NOINIT_COUNT - slot); i++) {
        out[i] = s_rtc_noinit[slot + i];
    }
}

void kvm_rt_rtc_noinit_write(uint32_t slot, const uint32_t *in, size_t len)
{
    if (!in || len == 0 || slot >= KVM_RT_RTC_NOINIT_COUNT) {
        return;
    }
    for (size_t i = 0; i < len && i < (size_t)(KVM_RT_RTC_NOINIT_COUNT - slot); i++) {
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

/* ---- Clock, system metadata, UART, I2C, Media callbacks, and MQTT -------- */

void kvm_rt_set_unix_sec(int64_t sec)
{
#ifdef ESP_PLATFORM
    const struct timeval tv = {.tv_sec = (time_t)sec, .tv_usec = 0};
    settimeofday(&tv, NULL);
#else
    (void)sec;
#endif
}

void kvm_rt_gmtime(int64_t epoch, int32_t *out, size_t len)
{
    if (!out || len < 7) {
        return;
    }
    const time_t t = (time_t)epoch;
    struct tm tm;
    memset(&tm, 0, sizeof(tm));
    gmtime_r(&t, &tm);
    out[0] = tm.tm_year + 1900;
    out[1] = tm.tm_mon + 1;
    out[2] = tm.tm_mday;
    out[3] = tm.tm_hour;
    out[4] = tm.tm_min;
    out[5] = tm.tm_sec;
    out[6] = tm.tm_wday;
}

static uint32_t rt_copy_str(uint8_t *dst, size_t cap, const char *s)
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

uint32_t kvm_rt_app_version(uint8_t *dst, size_t cap)
{
#ifdef ESP_PLATFORM
    const esp_app_desc_t *app = esp_app_get_description();
    return rt_copy_str(dst, cap, app ? app->version : "?");
#else
    return rt_copy_str(dst, cap, "host");
#endif
}

uint32_t kvm_rt_running_slot(uint8_t *dst, size_t cap)
{
#ifdef ESP_PLATFORM
    const esp_partition_t *p = esp_ota_get_running_partition();
    return rt_copy_str(dst, cap, p ? p->label : "?");
#else
    return rt_copy_str(dst, cap, "ota_0");
#endif
}

int32_t kvm_rt_reset_reason(void)
{
#ifdef ESP_PLATFORM
    return (int32_t)esp_reset_reason();
#else
    return 0;
#endif
}

bool kvm_rt_eth_mac(uint8_t *dst, size_t cap)
{
    if (!dst || cap < 6) {
        return false;
    }
    memset(dst, 0, 6);
#ifdef ESP_PLATFORM
    return esp_read_mac(dst, ESP_MAC_ETH) == ESP_OK;
#else
    return true;
#endif
}

uint32_t kvm_rt_err_name(int32_t err, uint8_t *dst, size_t cap)
{
#ifdef ESP_PLATFORM
    return rt_copy_str(dst, cap, esp_err_to_name((esp_err_t)err));
#else
    char tmp[32];
    snprintf(tmp, sizeof(tmp), "err %d", (int)err);
    return rt_copy_str(dst, cap, tmp);
#endif
}

int32_t kvm_rt_uart_open(int32_t port, int32_t baud, int32_t tx, int32_t rx, int32_t rx_buf,
                         int32_t tx_buf)
{
#ifdef ESP_PLATFORM
    const uart_config_t cfg = {
        .baud_rate = (int)baud,
        .data_bits = UART_DATA_8_BITS,
        .parity = UART_PARITY_DISABLE,
        .stop_bits = UART_STOP_BITS_1,
        .flow_ctrl = UART_HW_FLOWCTRL_DISABLE,
        .source_clk = UART_SCLK_DEFAULT,
    };
    esp_err_t err = uart_driver_install((uart_port_t)port, rx_buf, tx_buf, 0, NULL, 0);
    if (err == ESP_OK) {
        err = uart_param_config((uart_port_t)port, &cfg);
    }
    if (err == ESP_OK) {
        err = uart_set_pin((uart_port_t)port, tx, rx, UART_PIN_NO_CHANGE, UART_PIN_NO_CHANGE);
    }
    if (err != ESP_OK) {
        (void)uart_driver_delete((uart_port_t)port);
        return (int32_t)err;
    }
    (void)gpio_pullup_en((gpio_num_t)rx);
    return 0;
#else
    (void)port;
    (void)baud;
    (void)tx;
    (void)rx;
    (void)rx_buf;
    (void)tx_buf;
    return -1;
#endif
}

void kvm_rt_uart_close(int32_t port)
{
#ifdef ESP_PLATFORM
    (void)uart_driver_delete((uart_port_t)port);
#else
    (void)port;
#endif
}

int32_t kvm_rt_uart_read(int32_t port, uint8_t *dst, size_t cap, uint32_t timeout_ms)
{
#ifdef ESP_PLATFORM
    if (!dst || cap == 0) {
        return 0;
    }
    return (int32_t)uart_read_bytes((uart_port_t)port, dst, cap, pdMS_TO_TICKS(timeout_ms));
#else
    (void)port;
    (void)dst;
    (void)cap;
    (void)timeout_ms;
    return 0;
#endif
}

int32_t kvm_rt_uart_write(int32_t port, const uint8_t *src, size_t len)
{
#ifdef ESP_PLATFORM
    if (!src || len == 0) {
        return 0;
    }
    return (int32_t)uart_write_bytes((uart_port_t)port, src, len);
#else
    (void)port;
    (void)src;
    (void)len;
    return -1;
#endif
}

bool kvm_rt_i2c_probe(uint64_t bus, uint8_t addr, int32_t timeout_ms)
{
#ifdef ESP_PLATFORM
    if (!bus) {
        return false;
    }
    return i2c_master_probe((i2c_master_bus_handle_t)(uintptr_t)bus, addr, timeout_ms) == ESP_OK;
#else
    (void)bus;
    (void)addr;
    (void)timeout_ms;
    return false;
#endif
}

uint64_t kvm_rt_i2c_add_dev(uint64_t bus, uint8_t addr, uint32_t hz)
{
#ifdef ESP_PLATFORM
    if (!bus) {
        return 0;
    }
    const i2c_device_config_t cfg = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = addr,
        .scl_speed_hz = hz,
    };
    i2c_master_dev_handle_t dev = NULL;
    if (i2c_master_bus_add_device((i2c_master_bus_handle_t)(uintptr_t)bus, &cfg, &dev) != ESP_OK) {
        return 0;
    }
    return (uint64_t)(uintptr_t)dev;
#else
    (void)bus;
    (void)addr;
    (void)hz;
    return 0;
#endif
}

void kvm_rt_i2c_rm_dev(uint64_t dev)
{
#ifdef ESP_PLATFORM
    if (dev) {
        (void)i2c_master_bus_rm_device((i2c_master_dev_handle_t)(uintptr_t)dev);
    }
#else
    (void)dev;
#endif
}

uint64_t kvm_rt_i2c_get_or_new_bus1(int32_t sda, int32_t scl)
{
#ifdef ESP_PLATFORM
    i2c_master_bus_handle_t bus = NULL;
    if (i2c_master_get_bus_handle(I2C_NUM_1, &bus) == ESP_OK && bus) {
        return (uint64_t)(uintptr_t)bus;
    }
    const i2c_master_bus_config_t cfg = {
        .i2c_port = I2C_NUM_1,
        .sda_io_num = sda,
        .scl_io_num = scl,
        .clk_source = I2C_CLK_SRC_DEFAULT,
        .glitch_ignore_cnt = 7,
        .flags = {.enable_internal_pullup = 1},
    };
    if (i2c_new_master_bus(&cfg, &bus) != ESP_OK) {
        return 0;
    }
    return (uint64_t)(uintptr_t)bus;
#else
    (void)sda;
    (void)scl;
    return 0;
#endif
}

bool kvm_rt_i2c_txrx(uint64_t dev, uint8_t reg, uint8_t *dst, size_t len)
{
#ifdef ESP_PLATFORM
    if (!dev || (!dst && len > 0)) {
        return false;
    }
    return i2c_master_transmit_receive((i2c_master_dev_handle_t)(uintptr_t)dev, &reg, 1, dst, len,
                                       100) == ESP_OK;
#else
    (void)dev;
    (void)reg;
    (void)dst;
    (void)len;
    return false;
#endif
}

bool kvm_rt_i2c_tx(uint64_t dev, uint8_t reg, const uint8_t *data, size_t len)
{
#ifdef ESP_PLATFORM
    uint8_t buf[16];
    if (!dev || len >= sizeof(buf) || (!data && len > 0)) {
        return false;
    }
    buf[0] = reg;
    if (len > 0) {
        memcpy(buf + 1, data, len);
    }
    return i2c_master_transmit((i2c_master_dev_handle_t)(uintptr_t)dev, buf, len + 1, 100) ==
           ESP_OK;
#else
    (void)dev;
    (void)reg;
    (void)data;
    (void)len;
    return false;
#endif
}

/* ---- C function-pointer dispatchers for virtual media sources ------------ */

int32_t kvm_rt_call_media_read(uint64_t fn_addr, uint64_t ctx, uint64_t off, uint64_t buf,
                               uint32_t len)
{
    if (!fn_addr) {
        return -1;
    }
    typedef int32_t (*media_read_fn)(void *, uint64_t, void *, uint32_t);
    media_read_fn fn = (media_read_fn)(uintptr_t)fn_addr;
    return fn((void *)(uintptr_t)ctx, off, (void *)(uintptr_t)buf, len);
}

int32_t kvm_rt_call_media_write(uint64_t fn_addr, uint64_t ctx, uint64_t off, uint64_t buf,
                                uint32_t len)
{
    if (!fn_addr) {
        return -1;
    }
    typedef int32_t (*media_write_fn)(void *, uint64_t, const void *, uint32_t);
    media_write_fn fn = (media_write_fn)(uintptr_t)fn_addr;
    return fn((void *)(uintptr_t)ctx, off, (const void *)(uintptr_t)buf, len);
}

void kvm_rt_call_media_ctx_void(uint64_t fn_addr, uint64_t ctx)
{
    if (!fn_addr) {
        return;
    }
    typedef void (*ctx_void_fn)(void *);
    ctx_void_fn fn = (ctx_void_fn)(uintptr_t)fn_addr;
    fn((void *)(uintptr_t)ctx);
}

void kvm_rt_call_void(uint64_t fn_addr)
{
    if (!fn_addr) {
        return;
    }
    typedef void (*void_fn)(void);
    void_fn fn = (void_fn)(uintptr_t)fn_addr;
    fn();
}

void kvm_rt_call_media_done(uint64_t fn_addr, int32_t result, uint64_t arg)
{
    if (!fn_addr) {
        return;
    }
    typedef void (*done_fn)(int32_t, void *);
    done_fn fn = (done_fn)(uintptr_t)fn_addr;
    fn(result, (void *)(uintptr_t)arg);
}

/* ---- Thin esp-mqtt client bridge for blood/kvm_fw/mqtt_mod.blood --------- */

__attribute__((weak)) void kvm_blood_mqtt_on_event(int32_t ev_id, const uint8_t *topic,
                                                   size_t topic_len, const uint8_t *data,
                                                   size_t data_len, uint32_t flags)
{
    (void)ev_id;
    (void)topic;
    (void)topic_len;
    (void)data;
    (void)data_len;
    (void)flags;
}

#ifdef ESP_PLATFORM
static void rt_mqtt_event_cb(void *arg, esp_event_base_t base, int32_t id, void *ev_data)
{
    (void)arg;
    (void)base;
    esp_mqtt_event_handle_t e = (esp_mqtt_event_handle_t)ev_data;
    if ((esp_mqtt_event_id_t)id == MQTT_EVENT_CONNECTED) {
        kvm_blood_mqtt_on_event(0, NULL, 0, NULL, 0, 0);
    } else if ((esp_mqtt_event_id_t)id == MQTT_EVENT_DISCONNECTED) {
        kvm_blood_mqtt_on_event(1, NULL, 0, NULL, 0, 0);
    } else if ((esp_mqtt_event_id_t)id == MQTT_EVENT_DATA && e) {
        uint32_t flags = 0;
        if (e->retain) {
            flags |= 1u;
        }
        if (e->current_data_offset == 0 && e->data_len == e->total_data_len) {
            flags |= 2u;
        }
        kvm_blood_mqtt_on_event(2, (const uint8_t *)e->topic,
                                e->topic && e->topic_len > 0 ? (size_t)e->topic_len : 0u,
                                (const uint8_t *)e->data,
                                e->data && e->data_len > 0 ? (size_t)e->data_len : 0u, flags);
    }
}
#endif

uint64_t kvm_rt_mqtt_start(const uint8_t *uri, size_t uri_len, const uint8_t *user,
                           size_t user_len, const uint8_t *pass, size_t pass_len,
                           const uint8_t *lwt_topic, size_t lwt_len, uint32_t flags,
                           int32_t keepalive_s)
{
#ifdef ESP_PLATFORM
    if (!uri || uri_len == 0) {
        return 0;
    }
    char ubuf[128], usr[65], pwd[129], lwt[112];
    const size_t un = uri_len < sizeof(ubuf) - 1 ? uri_len : sizeof(ubuf) - 1;
    memcpy(ubuf, uri, un);
    ubuf[un] = '\0';

    esp_mqtt_client_config_t cfg = {0};
    cfg.task.stack_size = 12288;
    cfg.broker.address.uri = ubuf;
    if (user && user_len > 0) {
        const size_t n = user_len < sizeof(usr) - 1 ? user_len : sizeof(usr) - 1;
        memcpy(usr, user, n);
        usr[n] = '\0';
        cfg.credentials.username = usr;
    }
    if (pass && pass_len > 0) {
        const size_t n = pass_len < sizeof(pwd) - 1 ? pass_len : sizeof(pwd) - 1;
        memcpy(pwd, pass, n);
        pwd[n] = '\0';
        cfg.credentials.authentication.password = pwd;
    }
    if (lwt_topic && lwt_len > 0) {
        const size_t n = lwt_len < sizeof(lwt) - 1 ? lwt_len : sizeof(lwt) - 1;
        memcpy(lwt, lwt_topic, n);
        lwt[n] = '\0';
        cfg.session.last_will.topic = lwt;
        cfg.session.last_will.msg = "offline";
        cfg.session.last_will.qos = 1;
        cfg.session.last_will.retain = 1;
    }
    cfg.session.keepalive = keepalive_s > 0 ? keepalive_s : 30;
    if ((flags & 1u) != 0u) {
        cfg.broker.verification.crt_bundle_attach = esp_crt_bundle_attach;
    }

    esp_mqtt_client_handle_t client = esp_mqtt_client_init(&cfg);
    if (!client) {
        return 0;
    }
    esp_mqtt_client_register_event(client, ESP_EVENT_ANY_ID, rt_mqtt_event_cb, NULL);
    return (uint64_t)(uintptr_t)client;
#else
    (void)uri;
    (void)uri_len;
    (void)user;
    (void)user_len;
    (void)pass;
    (void)pass_len;
    (void)lwt_topic;
    (void)lwt_len;
    (void)flags;
    (void)keepalive_s;
    return 0;
#endif
}

int32_t kvm_rt_mqtt_begin(uint64_t client)
{
#ifdef ESP_PLATFORM
    if (!client) {
        return -1;
    }
    return (int32_t)esp_mqtt_client_start((esp_mqtt_client_handle_t)(uintptr_t)client);
#else
    (void)client;
    return -1;
#endif
}

void kvm_rt_mqtt_stop_destroy(uint64_t client)
{
#ifdef ESP_PLATFORM
    if (!client) {
        return;
    }
    esp_mqtt_client_handle_t c = (esp_mqtt_client_handle_t)(uintptr_t)client;
    esp_mqtt_client_stop(c);
    esp_mqtt_client_destroy(c);
#else
    (void)client;
#endif
}

bool kvm_rt_mqtt_publish(uint64_t client, const uint8_t *topic, size_t topic_len,
                         const uint8_t *payload, size_t payload_len, int32_t qos, bool retain)
{
#ifdef ESP_PLATFORM
    if (!client || !topic || topic_len == 0) {
        return false;
    }
    char tbuf[160];
    const size_t tn = topic_len < sizeof(tbuf) - 1 ? topic_len : sizeof(tbuf) - 1;
    memcpy(tbuf, topic, tn);
    tbuf[tn] = '\0';
    const char *p = (payload && payload_len > 0) ? (const char *)payload : NULL;
    return esp_mqtt_client_publish((esp_mqtt_client_handle_t)(uintptr_t)client, tbuf, p,
                                   (int)payload_len, (int)qos, retain ? 1 : 0) >= 0;
#else
    (void)client;
    (void)topic;
    (void)topic_len;
    (void)payload;
    (void)payload_len;
    (void)qos;
    (void)retain;
    return false;
#endif
}

bool kvm_rt_mqtt_publish_raw(uint64_t client, const uint8_t *topic, size_t topic_len,
                             uint64_t payload_addr, uint32_t payload_len, int32_t qos, bool retain)
{
#ifdef ESP_PLATFORM
    if (!client || !topic || topic_len == 0) {
        return false;
    }
    char tbuf[160];
    const size_t tn = topic_len < sizeof(tbuf) - 1 ? topic_len : sizeof(tbuf) - 1;
    memcpy(tbuf, topic, tn);
    tbuf[tn] = '\0';
    const char *p = (payload_addr && payload_len > 0) ? (const char *)(uintptr_t)payload_addr : NULL;
    return esp_mqtt_client_publish((esp_mqtt_client_handle_t)(uintptr_t)client, tbuf, p,
                                   (int)payload_len, (int)qos, retain ? 1 : 0) >= 0;
#else
    (void)client;
    (void)topic;
    (void)topic_len;
    (void)payload_addr;
    (void)payload_len;
    (void)qos;
    (void)retain;
    return false;
#endif
}

bool kvm_rt_mqtt_subscribe(uint64_t client, const uint8_t *topic, size_t topic_len, int32_t qos)
{
#ifdef ESP_PLATFORM
    if (!client || !topic || topic_len == 0) {
        return false;
    }
    char tbuf[160];
    const size_t tn = topic_len < sizeof(tbuf) - 1 ? topic_len : sizeof(tbuf) - 1;
    memcpy(tbuf, topic, tn);
    tbuf[tn] = '\0';
    return esp_mqtt_client_subscribe((esp_mqtt_client_handle_t)(uintptr_t)client, tbuf,
                                     (int)qos) >= 0;
#else
    (void)client;
    (void)topic;
    (void)topic_len;
    (void)qos;
    return false;
#endif
}

/* ---- Wave 2B reusable OS primitives: NVS, esp_timer, tsens, bridge, OTA,
 *      RWDT, log-level, alloc-fail hook, lwIP ARP, httpd shed & adapters --- */

static void rt_copy_key(char *dst, size_t cap, const uint8_t *src, size_t len)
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

int32_t kvm_rt_nvs_get_u32(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                           uint32_t *out, size_t out_len)
{
    if (!out || out_len == 0) {
        return 0x102; /* ESP_ERR_INVALID_ARG */
    }
    out[0] = 0;
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READONLY, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    uint32_t v = 0;
    err = nvs_get_u32(h, kbuf, &v);
    nvs_close(h);
    if (err == ESP_OK) {
        out[0] = v;
    }
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    return 0x1102; /* ESP_ERR_NVS_NOT_FOUND */
#endif
}

int32_t kvm_rt_nvs_set_u32(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                           uint32_t val)
{
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    err = nvs_set_u32(h, kbuf, val);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    (void)val;
    return 0;
#endif
}

int32_t kvm_rt_nvs_get_str(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                           uint8_t *out, size_t out_cap, uint32_t *out_written, size_t ow_len)
{
    if (out && out_cap > 0) {
        out[0] = 0;
    }
    if (out_written && ow_len > 0) {
        out_written[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!out || out_cap == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READONLY, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    size_t len = out_cap;
    err = nvs_get_str(h, kbuf, (char *)out, &len);
    nvs_close(h);
    if (err == ESP_OK) {
        out[out_cap - 1] = 0;
        if (out_written && ow_len > 0) {
            out_written[0] = len > 0 ? (uint32_t)(len - 1) : 0u;
        }
    } else {
        out[0] = 0;
    }
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    return 0x1102;
#endif
}

int32_t kvm_rt_nvs_set_str(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                           const uint8_t *val, size_t val_len)
{
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    char stack_buf[256];
    char *vbuf = stack_buf;
    size_t n = 0;
    if (val) {
        while (n < val_len && val[n] != 0) {
            n++;
        }
    }
    if (n >= sizeof(stack_buf)) {
        vbuf = (char *)malloc(n + 1);
        if (!vbuf) {
            return (int32_t)ESP_ERR_NO_MEM;
        }
    }
    if (val && n > 0) {
        memcpy(vbuf, val, n);
    }
    vbuf[n] = '\0';
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = nvs_set_str(h, kbuf, vbuf);
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        nvs_close(h);
    }
    if (vbuf != stack_buf) {
        free(vbuf);
    }
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    (void)val;
    (void)val_len;
    return 0;
#endif
}

int32_t kvm_rt_nvs_get_blob(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                            uint8_t *out, size_t out_cap, uint32_t *out_written, size_t ow_len)
{
    if (out_written && ow_len > 0) {
        out_written[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!out || out_cap == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READONLY, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    size_t len = out_cap;
    err = nvs_get_blob(h, kbuf, out, &len);
    nvs_close(h);
    if (err == ESP_OK && out_written && ow_len > 0) {
        out_written[0] = (uint32_t)len;
    }
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    (void)out;
    (void)out_cap;
    return 0x1102;
#endif
}

int32_t kvm_rt_nvs_set_blob(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                            const uint8_t *val, size_t val_len)
{
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    err = nvs_set_blob(h, kbuf, val, val_len);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    (void)val;
    (void)val_len;
    return 0;
#endif
}

int32_t kvm_rt_nvs_erase_key(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len)
{
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    err = nvs_erase_key(h, kbuf);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    return 0;
#endif
}

int32_t kvm_rt_nvs_erase_all(const uint8_t *ns, size_t ns_len)
{
#ifdef ESP_PLATFORM
    char nbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    err = nvs_erase_all(h);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    return 0;
#endif
}

uint64_t kvm_rt_timer_new(uint64_t cb_addr, uint64_t arg, const uint8_t *name, size_t name_len)
{
#ifdef ESP_PLATFORM
    if (!cb_addr) {
        return 0;
    }
    char *nm = NULL;
    if (name && name_len > 0) {
        const size_t n = name_len < 24u ? name_len : 24u;
        nm = (char *)malloc(n + 1);
        if (nm) {
            memcpy(nm, name, n);
            nm[n] = '\0';
        }
    }
    const esp_timer_create_args_t args = {
        .callback = (esp_timer_cb_t)(uintptr_t)cb_addr,
        .arg = (void *)(uintptr_t)arg,
        .name = nm ? nm : "kvm_rt",
    };
    esp_timer_handle_t h = NULL;
    if (esp_timer_create(&args, &h) != ESP_OK) {
        free(nm);
        return 0;
    }
    return (uint64_t)(uintptr_t)h;
#else
    (void)cb_addr;
    (void)arg;
    (void)name;
    (void)name_len;
    return 0;
#endif
}

int32_t kvm_rt_timer_start_once(uint64_t h, uint64_t us)
{
#ifdef ESP_PLATFORM
    if (!h) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)esp_timer_start_once((esp_timer_handle_t)(uintptr_t)h, us);
#else
    (void)h;
    (void)us;
    return -1;
#endif
}

int32_t kvm_rt_timer_start_periodic(uint64_t h, uint64_t us)
{
#ifdef ESP_PLATFORM
    if (!h) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)esp_timer_start_periodic((esp_timer_handle_t)(uintptr_t)h, us);
#else
    (void)h;
    (void)us;
    return -1;
#endif
}

void kvm_rt_timer_stop(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (h) {
        (void)esp_timer_stop((esp_timer_handle_t)(uintptr_t)h);
    }
#else
    (void)h;
#endif
}

int32_t kvm_rt_tsens_open(int32_t min_c, int32_t max_c, uint64_t *out_h, size_t out_len)
{
    if (out_h && out_len > 0) {
        out_h[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!out_h || out_len == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    const temperature_sensor_config_t cfg = TEMPERATURE_SENSOR_CONFIG_DEFAULT(min_c, max_c);
    temperature_sensor_handle_t s = NULL;
    esp_err_t err = temperature_sensor_install(&cfg, &s);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    err = temperature_sensor_enable(s);
    if (err != ESP_OK) {
        (void)temperature_sensor_uninstall(s);
        return (int32_t)err;
    }
    out_h[0] = (uint64_t)(uintptr_t)s;
    return 0;
#else
    (void)min_c;
    (void)max_c;
    return -1;
#endif
}

bool kvm_rt_tsens_read_mc(uint64_t h, int32_t *out_mc, size_t out_len)
{
    if (!out_mc || out_len == 0) {
        return false;
    }
    out_mc[0] = 0;
#ifdef ESP_PLATFORM
    if (!h) {
        return false;
    }
    float c = 0.0f;
    if (temperature_sensor_get_celsius((temperature_sensor_handle_t)(uintptr_t)h, &c) != ESP_OK) {
        return false;
    }
    out_mc[0] = (int32_t)(c >= 0.0f ? c * 1000.0f + 0.5f : c * 1000.0f - 0.5f);
    return true;
#else
    (void)h;
    return false;
#endif
}

/* Constructor-safe static bridge driver registry (runs before app_main). */
#define KVM_RT_BRIDGE_MAX 4u
static struct {
    const char *name;
    uint64_t fn_addr;
} s_rt_bridges[KVM_RT_BRIDGE_MAX];
static uint32_t s_rt_bridge_count;

int32_t kvm_rt_bridge_reg(const char *name, uint64_t fn_addr)
{
    if (!name || !fn_addr) {
        return 0x102; /* ESP_ERR_INVALID_ARG */
    }
    if (s_rt_bridge_count >= KVM_RT_BRIDGE_MAX) {
        return 0x101; /* ESP_ERR_NO_MEM */
    }
    s_rt_bridges[s_rt_bridge_count].name = name;
    s_rt_bridges[s_rt_bridge_count].fn_addr = fn_addr;
    s_rt_bridge_count++;
    return 0;
}

uint32_t kvm_rt_bridge_count(void)
{
    return s_rt_bridge_count;
}

bool kvm_rt_bridge_get(uint32_t idx, uint64_t *out_pair, size_t pair_len)
{
    if (!out_pair || pair_len < 2 || idx >= s_rt_bridge_count) {
        return false;
    }
    out_pair[0] = (uint64_t)(uintptr_t)s_rt_bridges[idx].name;
    out_pair[1] = s_rt_bridges[idx].fn_addr;
    return true;
}

int32_t kvm_rt_bridge_call_detect(uint64_t fn_addr, uint64_t bus, uint64_t out_bridge_ptr,
                                  uint8_t *out_name, size_t out_name_cap, uint32_t *out_name_len,
                                  size_t len_cap)
{
    if (out_name && out_name_cap > 0) {
        out_name[0] = 0;
    }
    if (out_name_len && len_cap > 0) {
        out_name_len[0] = 0;
    }
    if (!fn_addr || !bus || !out_bridge_ptr) {
        return 0x102;
    }
    typedef int32_t (*bridge_detect_fn)(void *, void *);
    bridge_detect_fn fn = (bridge_detect_fn)(uintptr_t)fn_addr;
    const int32_t err = fn((void *)(uintptr_t)bus, (void *)(uintptr_t)out_bridge_ptr);
    if (err == 0 && out_name && out_name_cap > 0) {
        /* First field of `kvm_bridge_t` is `const char *name` (verified by _Static_assert). */
        const char *const *name_slot = (const char *const *)(uintptr_t)out_bridge_ptr;
        if (*name_slot) {
            const uint32_t n = rt_copy_str(out_name, out_name_cap, *name_slot);
            if (out_name_len && len_cap > 0) {
                out_name_len[0] = n;
            }
        }
    }
    return err;
}

int32_t kvm_rt_ota_part_desc(uint64_t part_addr, uint8_t *out_ver, size_t ver_cap,
                             uint32_t *out_ver_len, size_t vl_cap, uint8_t *out_sha, size_t sha_cap)
{
    if (out_ver && ver_cap > 0) {
        out_ver[0] = 0;
    }
    if (out_ver_len && vl_cap > 0) {
        out_ver_len[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!part_addr || !out_sha || sha_cap < 32) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    esp_app_desc_t d;
    esp_err_t err = esp_ota_get_partition_description((const esp_partition_t *)(uintptr_t)part_addr, &d);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    const uint32_t vn = rt_copy_str(out_ver, ver_cap, d.version);
    if (out_ver_len && vl_cap > 0) {
        out_ver_len[0] = vn;
    }
    memcpy(out_sha, d.app_elf_sha256, 32);
    return 0;
#else
    (void)part_addr;
    (void)out_sha;
    (void)sha_cap;
    return -1;
#endif
}

bool kvm_rt_app_sha256(uint8_t *out_sha, size_t sha_cap)
{
    if (!out_sha || sha_cap < 32) {
        return false;
    }
#ifdef ESP_PLATFORM
    const esp_app_desc_t *d = esp_app_get_description();
    if (!d) {
        return false;
    }
    memcpy(out_sha, d->app_elf_sha256, 32);
    return true;
#else
    memset(out_sha, 0, 32);
    return false;
#endif
}

bool kvm_rt_ota_is_pending_verify(void)
{
#ifdef ESP_PLATFORM
    esp_ota_img_states_t st;
    return esp_ota_get_state_partition(esp_ota_get_running_partition(), &st) == ESP_OK &&
           st == ESP_OTA_IMG_PENDING_VERIFY;
#else
    return false;
#endif
}

int32_t kvm_rt_ota_mark_valid(void)
{
#ifdef ESP_PLATFORM
    return (int32_t)esp_ota_mark_app_valid_cancel_rollback();
#else
    return 0;
#endif
}

int32_t kvm_rt_ota_mark_invalid_rollback(void)
{
#ifdef ESP_PLATFORM
    return (int32_t)esp_ota_mark_app_invalid_rollback();
#else
    return 0;
#endif
}

void kvm_rt_rwdt_set(uint32_t seconds)
{
#ifdef ESP_PLATFORM
    wdt_hal_context_t ctx;
    wdt_hal_init(&ctx, WDT_RWDT, 0, false);
    if (!seconds) {
        return;
    }
    const uint32_t ticks = (uint32_t)((uint64_t)seconds * rtc_clk_slow_freq_get_hz());
    wdt_hal_write_protect_disable(&ctx);
    wdt_hal_config_stage(&ctx, WDT_STAGE0, ticks, WDT_STAGE_ACTION_RESET_SYSTEM);
    wdt_hal_enable(&ctx);
    wdt_hal_write_protect_enable(&ctx);
#else
    (void)seconds;
#endif
}

int32_t kvm_rt_log_level_get(const uint8_t *tag, size_t len)
{
#ifdef ESP_PLATFORM
    char tbuf[32];
    rt_copy_key(tbuf, sizeof(tbuf), tag, len);
    return (int32_t)esp_log_level_get(tbuf);
#else
    (void)tag;
    (void)len;
    return 3;
#endif
}

void kvm_rt_log_level_set(const uint8_t *tag, size_t len, int32_t level)
{
#ifdef ESP_PLATFORM
    char tbuf[32];
    rt_copy_key(tbuf, sizeof(tbuf), tag, len);
    esp_log_level_set(tbuf, (esp_log_level_t)level);
#else
    (void)tag;
    (void)len;
    (void)level;
#endif
}

/* Alloc-fail callback MUST stay minimal C (runs in arbitrary allocator contexts). */
static _Atomic uint32_t s_rt_alloc_failed_any;
static _Atomic uint32_t s_rt_alloc_failed_small;
static volatile uint32_t s_rt_alloc_last_size;
static volatile uint32_t s_rt_alloc_last_caps;
static const char *volatile s_rt_alloc_last_fn;

#ifdef ESP_PLATFORM
static void rt_on_alloc_failed(size_t size, uint32_t caps, const char *function_name)
{
    atomic_fetch_add(&s_rt_alloc_failed_any, 1u);
    if (size <= 4096u) {
        atomic_fetch_add(&s_rt_alloc_failed_small, 1u);
    }
    s_rt_alloc_last_size = (uint32_t)size;
    s_rt_alloc_last_caps = caps;
    s_rt_alloc_last_fn = function_name;
}
#endif

void kvm_rt_alloc_fail_install(void)
{
#ifdef ESP_PLATFORM
    (void)heap_caps_register_failed_alloc_callback(rt_on_alloc_failed);
#endif
}

void kvm_rt_alloc_fail_snapshot(uint32_t *out_u32, size_t u32_len, uint8_t *out_fn, size_t fn_cap,
                                uint32_t *out_fn_len, size_t fl_len)
{
    if (out_u32 && u32_len >= 4) {
        out_u32[0] = atomic_load(&s_rt_alloc_failed_any);
        out_u32[1] = atomic_load(&s_rt_alloc_failed_small);
        out_u32[2] = s_rt_alloc_last_size;
        out_u32[3] = s_rt_alloc_last_caps;
    }
    const char *fn = s_rt_alloc_last_fn;
    const uint32_t n = rt_copy_str(out_fn, fn_cap, fn ? fn : "?");
    if (out_fn_len && fl_len > 0) {
        out_fn_len[0] = n;
    }
}

int32_t kvm_rt_lwip_sock_offset(void)
{
#ifdef ESP_PLATFORM
    return (int32_t)LWIP_SOCKET_OFFSET;
#else
    return 0;
#endif
}

int32_t kvm_rt_lwip_max_sockets(void)
{
#ifdef ESP_PLATFORM
    return (int32_t)CONFIG_LWIP_MAX_SOCKETS;
#else
    return 24;
#endif
}

#ifdef ESP_PLATFORM
extern httpd_handle_t s_httpd __attribute__((weak));
__attribute__((weak)) void web_auth_sweep(httpd_handle_t h) { (void)h; }
#endif

uint64_t kvm_rt_web_httpd(void)
{
#ifdef ESP_PLATFORM
    return (&s_httpd != NULL) ? (uint64_t)(uintptr_t)s_httpd : 0u;
#else
    return 0u;
#endif
}

void kvm_rt_web_auth_sweep(uint64_t hd)
{
#ifdef ESP_PLATFORM
    web_auth_sweep((httpd_handle_t)(uintptr_t)hd);
#else
    (void)hd;
#endif
}

uint32_t kvm_rt_httpd_list_http_fds(uint64_t hd, int32_t *out_fds, size_t cap)
{
#ifdef ESP_PLATFORM
    if (!hd || !out_fds || cap == 0) {
        return 0;
    }
    httpd_handle_t h = (httpd_handle_t)(uintptr_t)hd;
    size_t n = CONFIG_LWIP_MAX_SOCKETS;
    int fds[CONFIG_LWIP_MAX_SOCKETS];
    if (httpd_get_client_list(h, &n, fds) != ESP_OK) {
        return 0;
    }
    uint32_t w = 0;
    for (size_t i = 0; i < n && (size_t)w < cap; i++) {
        if (httpd_ws_get_fd_info(h, fds[i]) == HTTPD_WS_CLIENT_HTTP) {
            out_fds[w++] = (int32_t)fds[i];
        }
    }
    return w;
#else
    (void)hd;
    (void)out_fds;
    (void)cap;
    return 0;
#endif
}

bool kvm_rt_httpd_close_fd(uint64_t hd, int32_t fd)
{
#ifdef ESP_PLATFORM
    if (!hd || fd < 0) {
        return false;
    }
    return httpd_sess_trigger_close((httpd_handle_t)(uintptr_t)hd, (int)fd) == ESP_OK;
#else
    (void)hd;
    (void)fd;
    return false;
#endif
}

bool kvm_rt_gw_arp_ok(void)
{
#ifdef ESP_PLATFORM
    esp_netif_t *nif = esp_netif_get_default_netif();
    esp_netif_ip_info_t ii;
    if (!nif || esp_netif_get_ip_info(nif, &ii) != ESP_OK || ii.ip.addr == 0) {
        return false;
    }
    if (ii.gw.addr == 0) {
        return true;
    }
    struct netif *ln = esp_netif_get_netif_impl(nif);
    if (!ln) {
        return false;
    }
    ip4_addr_t gw;
    gw.addr = ii.gw.addr;
    LOCK_TCPIP_CORE();
    (void)etharp_request(ln, &gw);
    UNLOCK_TCPIP_CORE();
    vTaskDelay(pdMS_TO_TICKS(1500));
    struct eth_addr *ea = NULL;
    const ip4_addr_t *ia = NULL;
    LOCK_TCPIP_CORE();
    const ssize_t idx = etharp_find_addr(ln, &gw, &ea, &ia);
    UNLOCK_TCPIP_CORE();
    return idx >= 0;
#else
    return false;
#endif
}

/* Thin adapters to remaining C subsystems (removed as those move to Blood). */
typedef struct {
    const char *cec_name;
    const char *cec_vendor;
    const char *usb_os;
} rt_prof_seen_t;

extern void kvm_eth_link(bool *up, int *mbps);
extern bool kvm_ipv6_routable(char *out, size_t len);
extern void kvm_web_restart_soon(uint32_t delay_ms);
extern const char *usb_hid_target_os(void);
extern void net_snap_hold(const char *snap);
extern void net_snap_release(void);
extern int net_snap_put_back(const char *snap);
extern bool kvm_profiles_any(void);
extern uint8_t kvm_profiles_active(void);
extern bool kvm_profiles_manual(void);
extern bool kvm_profiles_restart_allowed(void);
extern void kvm_profiles_uptime_ok(void);
extern void kvm_profiles_note_seen(const rt_prof_seen_t *seen, const char *fp);
extern bool kvm_profiles_device_settled(const rt_prof_seen_t *seen, const char *fp);

bool kvm_rt_eth_link_up(void)
{
    bool up = false;
    int mbps = 0;
    kvm_eth_link(&up, &mbps);
    return up;
}

bool kvm_rt_ipv6_routable(void)
{
    return kvm_ipv6_routable(NULL, 0);
}

void kvm_rt_web_restart_soon(uint32_t delay_ms)
{
    kvm_web_restart_soon(delay_ms);
}

uint32_t kvm_rt_usb_target_os(uint8_t *out, size_t cap)
{
    return rt_copy_str(out, cap, usb_hid_target_os());
}

void kvm_rt_net_snap_hold(const uint8_t *snap, size_t len)
{
    if (!snap || len == 0) {
        net_snap_hold(NULL);
        return;
    }
    char *s = (char *)malloc(len + 1);
    if (!s) {
        return;
    }
    memcpy(s, snap, len);
    s[len] = '\0';
    net_snap_hold(s);
    free(s);
}

void kvm_rt_net_snap_release(void)
{
    net_snap_release();
}

int32_t kvm_rt_net_snap_put_back(const uint8_t *snap, size_t len)
{
    if (!snap || len == 0) {
        return (int32_t)net_snap_put_back(NULL);
    }
    char *s = (char *)malloc(len + 1);
    if (!s) {
        return 0;
    }
    memcpy(s, snap, len);
    s[len] = '\0';
    const int r = net_snap_put_back(s);
    free(s);
    return (int32_t)r;
}

bool kvm_rt_profiles_any(void) { return kvm_profiles_any(); }
uint8_t kvm_rt_profiles_active(void) { return kvm_profiles_active(); }
bool kvm_rt_profiles_manual(void) { return kvm_profiles_manual(); }
bool kvm_rt_profiles_restart_allowed(void) { return kvm_profiles_restart_allowed(); }
void kvm_rt_profiles_uptime_ok(void) { kvm_profiles_uptime_ok(); }

void kvm_rt_profiles_note_seen_os(const uint8_t *os, size_t os_len, const uint8_t *fp,
                                  size_t fp_len)
{
    char osb[16], fpb[40];
    rt_copy_key(osb, sizeof(osb), os, os_len);
    rt_copy_key(fpb, sizeof(fpb), fp, fp_len);
    const rt_prof_seen_t seen = {"", "", osb};
    kvm_profiles_note_seen(&seen, fpb);
}

bool kvm_rt_profiles_device_settled_os(const uint8_t *os, size_t os_len, const uint8_t *fp,
                                       size_t fp_len)
{
    char osb[16], fpb[40];
    rt_copy_key(osb, sizeof(osb), os, os_len);
    rt_copy_key(fpb, sizeof(fpb), fp, fp_len);
    const rt_prof_seen_t seen = {"", "", osb};
    return kvm_profiles_device_settled(&seen, fpb);
}

/* ---- Wave 3A reusable HTTP/WS request primitives & REST adapters --------- */

#ifdef ESP_PLATFORM
static bool rt_http_recv_stalled(int n)
{
    return n == HTTPD_SOCK_ERR_TIMEOUT || n == MBEDTLS_ERR_SSL_WANT_READ ||
           n == MBEDTLS_ERR_SSL_WANT_WRITE || n == MBEDTLS_ERR_SSL_TIMEOUT;
}

static int32_t rt_http_recv_into(httpd_req_t *r, uint8_t *dst, size_t want)
{
    size_t got = 0;
    int stalls = 0;
    while (got < want) {
        const int n = httpd_req_recv(r, (char *)(dst + got), want - got);
        if (rt_http_recv_stalled(n) && ++stalls <= 8) {
            continue;
        }
        if (n <= 0) {
            return -1;
        }
        stalls = 0;
        got += (size_t)n;
    }
    return (int32_t)got;
}
#endif

uint32_t kvm_rt_http_content_len(uint64_t req)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return 0;
    }
    return (uint32_t)((httpd_req_t *)(uintptr_t)req)->content_len;
#else
    (void)req;
    return 0;
#endif
}

int32_t kvm_rt_http_sockfd(uint64_t req)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return -1;
    }
    return (int32_t)httpd_req_to_sockfd((httpd_req_t *)(uintptr_t)req);
#else
    (void)req;
    return -1;
#endif
}

int32_t kvm_rt_http_query_param(uint64_t req, const uint8_t *key, size_t key_len, uint8_t *dst,
                                size_t dst_cap)
{
    if (dst && dst_cap > 0) {
        dst[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!req || !key || key_len == 0 || !dst || dst_cap == 0) {
        return -1;
    }
    char q[128], kbuf[32];
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    if (httpd_req_get_url_query_str((httpd_req_t *)(uintptr_t)req, q, sizeof(q)) != ESP_OK) {
        return -1;
    }
    if (httpd_query_key_value(q, kbuf, (char *)dst, dst_cap) != ESP_OK) {
        dst[0] = 0;
        return -1;
    }
    dst[dst_cap - 1] = 0;
    return (int32_t)strnlen((const char *)dst, dst_cap - 1);
#else
    (void)req;
    (void)key;
    (void)key_len;
    return -1;
#endif
}

int32_t kvm_rt_http_recv_body(uint64_t req, uint8_t *dst, size_t dst_cap)
{
    if (dst && dst_cap > 0) {
        dst[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!req || !dst || dst_cap == 0) {
        return -1;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    const size_t want = r->content_len < dst_cap ? r->content_len : dst_cap;
    const int32_t got = rt_http_recv_into(r, dst, want);
    if (got < 0) {
        dst[0] = 0;
        return -1;
    }
    if ((size_t)got < dst_cap) {
        dst[got] = 0;
    }
    return got;
#else
    (void)req;
    return -1;
#endif
}

int32_t kvm_rt_http_recv_body_raw(uint64_t req, uint64_t dst_addr, uint32_t want)
{
#ifdef ESP_PLATFORM
    if (!req || (!dst_addr && want > 0)) {
        return -1;
    }
    return rt_http_recv_into((httpd_req_t *)(uintptr_t)req, (uint8_t *)(uintptr_t)dst_addr,
                             (size_t)want);
#else
    (void)req;
    (void)dst_addr;
    (void)want;
    return -1;
#endif
}

int32_t kvm_rt_http_send_resp(uint64_t req, const uint8_t *status, size_t st_len,
                              const uint8_t *ct, size_t ct_len, uint32_t flags,
                              const uint8_t *body, size_t body_len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    char stbuf[48], ctbuf[64];
    if (status && st_len > 0) {
        rt_copy_key(stbuf, sizeof(stbuf), status, st_len);
        httpd_resp_set_status(r, stbuf);
    }
    if (ct && ct_len > 0) {
        rt_copy_key(ctbuf, sizeof(ctbuf), ct, ct_len);
        httpd_resp_set_type(r, ctbuf);
    }
    if ((flags & 1u) != 0u) {
        httpd_resp_set_hdr(r, "Cache-Control", "no-store");
    }
    const char *p = (body && body_len > 0) ? (const char *)body : NULL;
    return (int32_t)httpd_resp_send(r, p, (ssize_t)body_len);
#else
    (void)req;
    (void)status;
    (void)st_len;
    (void)ct;
    (void)ct_len;
    (void)flags;
    (void)body;
    (void)body_len;
    return 0;
#endif
}

int32_t kvm_rt_http_send_resp_raw(uint64_t req, const uint8_t *status, size_t st_len,
                                  const uint8_t *ct, size_t ct_len, uint32_t flags,
                                  uint64_t body_addr, uint64_t body_len)
{
    const uint8_t *p = (body_addr && body_len > 0) ? (const uint8_t *)(uintptr_t)body_addr : NULL;
    return kvm_rt_http_send_resp(req, status, st_len, ct, ct_len, flags, p,
                                 p ? (size_t)body_len : 0u);
}

int32_t kvm_rt_http_ws_recv(uint64_t req, uint8_t *dst, size_t dst_cap, int32_t *out_meta,
                            size_t meta_len)
{
    if (out_meta && meta_len >= 2) {
        out_meta[0] = 0;
        out_meta[1] = 0;
    }
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    httpd_ws_frame_t pkt = {0};
    esp_err_t err = httpd_ws_recv_frame(r, &pkt, 0);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    if (out_meta && meta_len >= 2) {
        out_meta[0] = (int32_t)pkt.type;
        out_meta[1] = (int32_t)pkt.len;
    }
    if (pkt.type == HTTPD_WS_TYPE_CLOSE || pkt.len == 0) {
        return 0;
    }
    if (!dst || pkt.len > dst_cap) {
        return -2;
    }
    pkt.payload = dst;
    return (int32_t)httpd_ws_recv_frame(r, &pkt, pkt.len);
#else
    (void)req;
    (void)dst;
    (void)dst_cap;
    return -1;
#endif
}

#ifdef ESP_PLATFORM
extern bool kvm_auth_check(httpd_req_t *req);
extern esp_err_t kvm_auth_challenge(httpd_req_t *req);
extern bool kvm_auth_token_ok(httpd_req_t *req);
extern bool kvm_auth_socket_ok(int fd);
extern bool kvm_auth_socket_view_only(int fd);
extern esp_err_t kvm_auth_reject_ws(httpd_req_t *req);
extern esp_err_t kvm_web_ws_send_binary(int fd, const uint8_t *data, size_t len);
#endif

bool kvm_rt_http_auth_check(uint64_t req)
{
#ifdef ESP_PLATFORM
    return req ? kvm_auth_check((httpd_req_t *)(uintptr_t)req) : false;
#else
    (void)req;
    return false;
#endif
}

int32_t kvm_rt_http_auth_challenge(uint64_t req)
{
#ifdef ESP_PLATFORM
    return req ? (int32_t)kvm_auth_challenge((httpd_req_t *)(uintptr_t)req) : -1;
#else
    (void)req;
    return -1;
#endif
}

bool kvm_rt_http_auth_token_ok(uint64_t req)
{
#ifdef ESP_PLATFORM
    return req ? kvm_auth_token_ok((httpd_req_t *)(uintptr_t)req) : false;
#else
    (void)req;
    return false;
#endif
}

bool kvm_rt_http_auth_socket_ok(int32_t fd)
{
#ifdef ESP_PLATFORM
    return kvm_auth_socket_ok((int)fd);
#else
    (void)fd;
    return false;
#endif
}

bool kvm_rt_http_auth_socket_view_only(int32_t fd)
{
#ifdef ESP_PLATFORM
    return kvm_auth_socket_view_only((int)fd);
#else
    (void)fd;
    return false;
#endif
}

int32_t kvm_rt_http_auth_reject_ws(uint64_t req)
{
#ifdef ESP_PLATFORM
    return req ? (int32_t)kvm_auth_reject_ws((httpd_req_t *)(uintptr_t)req) : -1;
#else
    (void)req;
    return -1;
#endif
}

int32_t kvm_rt_http_ws_send_binary(int32_t fd, const uint8_t *data, size_t len)
{
#ifdef ESP_PLATFORM
    return (int32_t)kvm_web_ws_send_binary((int)fd, data, len);
#else
    (void)fd;
    (void)data;
    (void)len;
    return -1;
#endif
}

/* Thin adapters to remaining C subsystems for Wave 3A (removed in Wave 3B/3C). */
typedef struct {
    const char *state;
    char message[96];
    uint64_t size;
} rt_url_media_status_t;

typedef struct {
    const char *state;
    char name[64];
    uint64_t size;
} rt_browser_media_status_t;

extern void usb_hid_functions(uint32_t *on, uint32_t *left_out);
extern void usb_hid_reattach(void);
extern void usb_hid_mouse_abs(uint8_t buttons, uint16_t x, uint16_t y, int8_t wheel, int8_t hwheel);
extern void usb_hid_mouse_nudge(int16_t dx, int16_t dy);
extern int64_t usb_hid_last_input_us(void);
extern bool usb_hid_target_suspended(void);
extern bool usb_hid_pad_present(void);
extern uint8_t usb_hid_pad_hat(const char *name);
extern uint16_t usb_hid_pad_button(const char *name);
extern void usb_hid_pad_tap(uint16_t buttons, uint8_t hat, uint16_t hold_ms);
extern void usb_hid_pad(uint16_t buttons, uint8_t hat, uint8_t lx, uint8_t ly, uint8_t rx,
                        uint8_t ry);
extern int32_t capture_reconnect_source(void);
extern int32_t capture_snapshot_jpeg(uint8_t **out_buf, size_t *out_len, uint32_t timeout_ms);
extern void kvm_url_media_status(rt_url_media_status_t *out);
extern void kvm_url_media_shown(const char *url, char *out, size_t cap);
extern void kvm_browser_media_status(rt_browser_media_status_t *out);
extern char *kvm_profiles_json(void);
extern int32_t kvm_profiles_create(const char *json, uint8_t *id, bool *reboot, char *err,
                                   size_t err_len);
extern int32_t kvm_profiles_update(const char *json, bool *reboot, char *err, size_t err_len);
extern int32_t kvm_profiles_delete(uint8_t id, bool *reboot);
extern int32_t kvm_profiles_select(uint8_t id, bool manual, bool *reboot);
extern int32_t kvm_profiles_dismiss(const char *json, char *err, size_t err_len);
extern bool kvm_profiles_usb_net_blocker(char *name, size_t cap);
extern bool kvm_tls_byo_present(void);
extern int32_t kvm_tls_byo_set(const char *cert_pem, const char *key_pem, char *err, size_t errlen);
extern int32_t kvm_tls_byo_clear(void);

void kvm_rt_usb_functions(uint32_t *out_pair, size_t len)
{
    uint32_t on = 0, lo = 0;
    usb_hid_functions(&on, &lo);
    if (out_pair && len >= 2) {
        out_pair[0] = on;
        out_pair[1] = lo;
    }
}

void kvm_rt_usb_reattach(void) { usb_hid_reattach(); }

void kvm_rt_usb_mouse_abs(uint8_t btn, uint16_t x, uint16_t y, int8_t wheel, int8_t hwheel)
{
    usb_hid_mouse_abs(btn, x, y, wheel, hwheel);
}

void kvm_rt_usb_mouse_nudge(int16_t dx, int16_t dy) { usb_hid_mouse_nudge(dx, dy); }
int64_t kvm_rt_usb_last_input_us(void) { return usb_hid_last_input_us(); }
bool kvm_rt_usb_target_suspended(void) { return usb_hid_target_suspended(); }
bool kvm_rt_usb_pad_present(void) { return usb_hid_pad_present(); }

uint8_t kvm_rt_usb_pad_hat(const uint8_t *name, size_t len)
{
    char buf[24];
    rt_copy_key(buf, sizeof(buf), name, len);
    return usb_hid_pad_hat(buf);
}

uint16_t kvm_rt_usb_pad_button(const uint8_t *name, size_t len)
{
    char buf[24];
    rt_copy_key(buf, sizeof(buf), name, len);
    return usb_hid_pad_button(buf);
}

void kvm_rt_usb_pad_tap(uint16_t bits, uint8_t hat, uint16_t hold_ms)
{
    usb_hid_pad_tap(bits, hat, hold_ms);
}

void kvm_rt_usb_pad(uint16_t bits, uint8_t hat, uint8_t lx, uint8_t ly, uint8_t rx, uint8_t ry)
{
    usb_hid_pad(bits, hat, lx, ly, rx, ry);
}

int32_t kvm_rt_capture_reconnect(void) { return capture_reconnect_source(); }

int32_t kvm_rt_capture_snapshot_jpeg_timeout(uint32_t timeout_ms, uint64_t *out_ptr_len, size_t n)
{
    if (out_ptr_len && n >= 2) {
        out_ptr_len[0] = 0;
        out_ptr_len[1] = 0;
    }
    uint8_t *jpeg = NULL;
    size_t len = 0;
    const int32_t err = capture_snapshot_jpeg(&jpeg, &len, timeout_ms);
    if (err == 0 && out_ptr_len && n >= 2) {
        out_ptr_len[0] = (uint64_t)(uintptr_t)jpeg;
        out_ptr_len[1] = (uint64_t)len;
    } else if (jpeg) {
        free(jpeg);
    }
    return err;
}

void kvm_rt_url_media_status(uint8_t *out_state, size_t st_cap, uint8_t *out_msg, size_t msg_cap,
                             uint64_t *out_size, size_t sz_len)
{
    rt_url_media_status_t st;
    memset(&st, 0, sizeof(st));
    kvm_url_media_status(&st);
    (void)rt_copy_str(out_state, st_cap, st.state ? st.state : "off");
    (void)rt_copy_str(out_msg, msg_cap, st.message);
    if (out_size && sz_len > 0) {
        out_size[0] = st.size;
    }
}

uint32_t kvm_rt_url_media_shown(const uint8_t *url, size_t url_len, uint8_t *out, size_t cap)
{
    if (!out || cap == 0) {
        return 0;
    }
    char ubuf[512];
    rt_copy_key(ubuf, sizeof(ubuf), url, url_len);
    out[0] = 0;
    kvm_url_media_shown(ubuf, (char *)out, cap);
    out[cap - 1] = 0;
    return (uint32_t)strnlen((const char *)out, cap - 1);
}

void kvm_rt_browser_media_status(uint8_t *out_state, size_t st_cap, uint8_t *out_name,
                                 size_t name_cap, uint64_t *out_size, size_t sz_len)
{
    rt_browser_media_status_t st;
    memset(&st, 0, sizeof(st));
    kvm_browser_media_status(&st);
    (void)rt_copy_str(out_state, st_cap, st.state ? st.state : "off");
    (void)rt_copy_str(out_name, name_cap, st.name);
    if (out_size && sz_len > 0) {
        out_size[0] = st.size;
    }
}

uint64_t kvm_rt_profiles_json_alloc(void)
{
    return (uint64_t)(uintptr_t)kvm_profiles_json();
}

static char *rt_dup_slice(const uint8_t *src, size_t len)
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

int32_t kvm_rt_profiles_create(const uint8_t *body, size_t body_len, uint32_t *out_flags,
                               size_t fl_len, uint8_t *out_err, size_t err_cap)
{
    if (out_err && err_cap > 0) {
        out_err[0] = 0;
    }
    if (out_flags && fl_len > 0) {
        out_flags[0] = 0;
    }
    char *s = rt_dup_slice(body, body_len);
    if (!s) {
        return 0x101;
    }
    uint8_t id = 0;
    bool reboot = false;
    const int32_t rc = kvm_profiles_create(s, &id, &reboot, (char *)out_err, err_cap);
    free(s);
    if (out_flags && fl_len > 0) {
        out_flags[0] = (reboot ? 1u : 0u) | ((uint32_t)id << 8);
    }
    return rc;
}

int32_t kvm_rt_profiles_update(const uint8_t *body, size_t body_len, uint32_t *out_flags,
                               size_t fl_len, uint8_t *out_err, size_t err_cap)
{
    if (out_err && err_cap > 0) {
        out_err[0] = 0;
    }
    if (out_flags && fl_len > 0) {
        out_flags[0] = 0;
    }
    char *s = rt_dup_slice(body, body_len);
    if (!s) {
        return 0x101;
    }
    bool reboot = false;
    const int32_t rc = kvm_profiles_update(s, &reboot, (char *)out_err, err_cap);
    free(s);
    if (out_flags && fl_len > 0) {
        out_flags[0] = reboot ? 1u : 0u;
    }
    return rc;
}

int32_t kvm_rt_profiles_delete(uint8_t id, uint32_t *out_flags, size_t fl_len)
{
    bool reboot = false;
    const int32_t rc = kvm_profiles_delete(id, &reboot);
    if (out_flags && fl_len > 0) {
        out_flags[0] = reboot ? 1u : 0u;
    }
    return rc;
}

int32_t kvm_rt_profiles_select(uint8_t id, bool manual, uint32_t *out_flags, size_t fl_len)
{
    bool reboot = false;
    const int32_t rc = kvm_profiles_select(id, manual, &reboot);
    if (out_flags && fl_len > 0) {
        out_flags[0] = reboot ? 1u : 0u;
    }
    return rc;
}

int32_t kvm_rt_profiles_dismiss(const uint8_t *body, size_t body_len, uint8_t *out_err,
                                size_t err_cap)
{
    if (out_err && err_cap > 0) {
        out_err[0] = 0;
    }
    char *s = rt_dup_slice(body, body_len);
    if (!s) {
        return 0x101;
    }
    const int32_t rc = kvm_profiles_dismiss(s, (char *)out_err, err_cap);
    free(s);
    return rc;
}

bool kvm_rt_profiles_usb_net_blocker(uint8_t *out, size_t cap)
{
    if (out && cap > 0) {
        out[0] = 0;
    }
    return kvm_profiles_usb_net_blocker((char *)out, cap);
}

bool kvm_rt_tls_byo_present(void) { return kvm_tls_byo_present(); }

int32_t kvm_rt_tls_byo_set_raw(uint64_t cert_addr, uint64_t key_addr, uint8_t *out_err,
                               size_t err_cap)
{
    if (out_err && err_cap > 0) {
        out_err[0] = 0;
    }
    if (!cert_addr || !key_addr) {
        return 0x102;
    }
    return kvm_tls_byo_set((const char *)(uintptr_t)cert_addr, (const char *)(uintptr_t)key_addr,
                           (char *)out_err, err_cap);
}

int32_t kvm_rt_tls_byo_clear(void) { return kvm_tls_byo_clear(); }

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
__attribute__((weak)) int32_t kvm_setting_set_int(const char *key, int32_t val)
{
    (void)key;
    (void)val;
    return 0;
}
__attribute__((weak)) bool kvm_setting_bool(const char *key) { (void)key; return false; }
__attribute__((weak)) const char *kvm_setting_str(const char *key) { (void)key; return ""; }
__attribute__((weak)) bool usb_hid_ready(void) { return false; }
__attribute__((weak)) bool usb_hid_bus_alive(void) { return false; }
__attribute__((weak)) bool usb_hid_serial_present(void) { return false; }
__attribute__((weak)) void kvm_usb_serial_set_rx_u32(void (*cb)(const uint8_t *data, uint32_t len))
{
    (void)cb;
}
__attribute__((weak)) uint32_t kvm_usb_serial_write_u32(const uint8_t *data, size_t len)
{
    (void)data;
    (void)len;
    return 0;
}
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
__attribute__((weak)) void capture_status_get_flat(uint32_t *out, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        out[i] = 0;
    }
}
__attribute__((weak)) int32_t video_frame_viewer_count(void) { return 0; }
__attribute__((weak)) int32_t video_frame_payload(void) { return 0; }
__attribute__((weak)) bool fw_install_busy(void) { return false; }
__attribute__((weak)) int32_t fw_latest_version_u8(uint8_t *out, size_t cap)
{
    if (out && cap) {
        out[0] = 0;
    }
    return -1;
}
__attribute__((weak)) int32_t fw_install_start_u8(const uint8_t *ver, size_t len, uint32_t trial_s)
{
    (void)ver;
    (void)len;
    (void)trial_s;
    return -1;
}
__attribute__((weak)) void fw_install_status_flat(int32_t *out_st_pct, size_t len)
{
    if (out_st_pct && len >= 2) {
        out_st_pct[0] = 0;
        out_st_pct[1] = -1;
    }
}
__attribute__((weak)) uint64_t capture_snapshot_jpeg_alloc(uint32_t max_bytes, uint32_t *out_len)
{
    (void)max_bytes;
    if (out_len) {
        *out_len = 0;
    }
    return 0;
}
__attribute__((weak)) void kvm_eth_link(bool *up, int *mbps)
{
    if (up) {
        *up = false;
    }
    if (mbps) {
        *mbps = 0;
    }
}
__attribute__((weak)) bool kvm_ipv6_routable(char *out, size_t len)
{
    if (out && len) {
        out[0] = '\0';
    }
    return false;
}
__attribute__((weak)) void kvm_web_restart_soon(uint32_t delay_ms) { (void)delay_ms; }
__attribute__((weak)) const char *usb_hid_target_os(void) { return "unknown"; }
__attribute__((weak)) void net_snap_hold(const char *snap) { (void)snap; }
__attribute__((weak)) void net_snap_release(void) {}
__attribute__((weak)) int net_snap_put_back(const char *snap)
{
    (void)snap;
    return 0;
}
__attribute__((weak)) bool kvm_profiles_any(void) { return false; }
__attribute__((weak)) uint8_t kvm_profiles_active(void) { return 0; }
__attribute__((weak)) bool kvm_profiles_manual(void) { return false; }
__attribute__((weak)) bool kvm_profiles_restart_allowed(void) { return false; }
__attribute__((weak)) void kvm_profiles_uptime_ok(void) {}
__attribute__((weak)) void kvm_profiles_note_seen(const rt_prof_seen_t *seen, const char *fp)
{
    (void)seen;
    (void)fp;
}
__attribute__((weak)) bool kvm_profiles_device_settled(const rt_prof_seen_t *seen, const char *fp)
{
    (void)seen;
    (void)fp;
    return false;
}
__attribute__((weak)) void usb_hid_functions(uint32_t *on, uint32_t *left_out)
{
    if (on) {
        *on = 0;
    }
    if (left_out) {
        *left_out = 0;
    }
}
__attribute__((weak)) void usb_hid_reattach(void) {}
__attribute__((weak)) void usb_hid_mouse_abs(uint8_t btn, uint16_t x, uint16_t y, int8_t wheel,
                                             int8_t hwheel)
{
    (void)btn;
    (void)x;
    (void)y;
    (void)wheel;
    (void)hwheel;
}
__attribute__((weak)) void usb_hid_mouse_nudge(int16_t dx, int16_t dy)
{
    (void)dx;
    (void)dy;
}
__attribute__((weak)) int64_t usb_hid_last_input_us(void) { return 0; }
__attribute__((weak)) bool usb_hid_target_suspended(void) { return false; }
__attribute__((weak)) bool usb_hid_pad_present(void) { return false; }
__attribute__((weak)) uint8_t usb_hid_pad_hat(const char *name)
{
    (void)name;
    return 8;
}
__attribute__((weak)) uint16_t usb_hid_pad_button(const char *name)
{
    (void)name;
    return 0;
}
__attribute__((weak)) void usb_hid_pad_tap(uint16_t bits, uint8_t hat, uint16_t hold_ms)
{
    (void)bits;
    (void)hat;
    (void)hold_ms;
}
__attribute__((weak)) void usb_hid_pad(uint16_t bits, uint8_t hat, uint8_t lx, uint8_t ly,
                                       uint8_t rx, uint8_t ry)
{
    (void)bits;
    (void)hat;
    (void)lx;
    (void)ly;
    (void)rx;
    (void)ry;
}
__attribute__((weak)) int32_t capture_reconnect_source(void) { return -1; }
__attribute__((weak)) int32_t capture_snapshot_jpeg(uint8_t **out_buf, size_t *out_len,
                                                    uint32_t timeout_ms)
{
    (void)timeout_ms;
    if (out_buf) {
        *out_buf = NULL;
    }
    if (out_len) {
        *out_len = 0;
    }
    return -1;
}
__attribute__((weak)) void kvm_url_media_status(rt_url_media_status_t *out)
{
    if (out) {
        memset(out, 0, sizeof(*out));
        out->state = "off";
    }
}
__attribute__((weak)) void kvm_url_media_shown(const char *url, char *out, size_t cap)
{
    (void)url;
    if (out && cap) {
        out[0] = '\0';
    }
}
__attribute__((weak)) void kvm_browser_media_status(rt_browser_media_status_t *out)
{
    if (out) {
        memset(out, 0, sizeof(*out));
        out->state = "off";
    }
}
__attribute__((weak)) char *kvm_profiles_json(void) { return NULL; }
__attribute__((weak)) int32_t kvm_profiles_create(const char *json, uint8_t *id, bool *reboot,
                                                  char *err, size_t err_len)
{
    (void)json;
    (void)id;
    (void)reboot;
    if (err && err_len) {
        err[0] = '\0';
    }
    return -1;
}
__attribute__((weak)) int32_t kvm_profiles_update(const char *json, bool *reboot, char *err,
                                                  size_t err_len)
{
    (void)json;
    (void)reboot;
    if (err && err_len) {
        err[0] = '\0';
    }
    return -1;
}
__attribute__((weak)) int32_t kvm_profiles_delete(uint8_t id, bool *reboot)
{
    (void)id;
    (void)reboot;
    return -1;
}
__attribute__((weak)) int32_t kvm_profiles_select(uint8_t id, bool manual, bool *reboot)
{
    (void)id;
    (void)manual;
    (void)reboot;
    return -1;
}
__attribute__((weak)) int32_t kvm_profiles_dismiss(const char *json, char *err, size_t err_len)
{
    (void)json;
    if (err && err_len) {
        err[0] = '\0';
    }
    return -1;
}
__attribute__((weak)) bool kvm_profiles_usb_net_blocker(char *name, size_t cap)
{
    if (name && cap) {
        name[0] = '\0';
    }
    return false;
}
__attribute__((weak)) bool kvm_tls_byo_present(void) { return false; }
__attribute__((weak)) int32_t kvm_tls_byo_set(const char *cert_pem, const char *key_pem, char *err,
                                              size_t errlen)
{
    (void)cert_pem;
    (void)key_pem;
    if (err && errlen) {
        err[0] = '\0';
    }
    return -1;
}
__attribute__((weak)) int32_t kvm_tls_byo_clear(void) { return -1; }
#endif
