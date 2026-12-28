/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Central Blood runtime & OS primitive bridge (`kvm_rt_*`):
 * - Trap diagnostics (`kvm_blood_last_trap_*`)
 * - 64-slot atomic handle table (`kvm_rt_slot_get/set/cas`) for Blood-owned singletons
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

int32_t kvm_blood_last_trap_code(void)
{
    return blood_last_trap_code();
}

const char *kvm_blood_last_trap_msg(void)
{
    return blood_last_trap_msg();
}

/* ---- Process-wide atomic handle slots for Blood-owned subsystems --------- */
#define KVM_RT_SLOT_COUNT 64u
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

bool kvm_rt_slot_cas(uint32_t id, uint64_t expected, uint64_t desired)
{
    if (id >= KVM_RT_SLOT_COUNT) {
        return false;
    }
    uint64_t exp = expected;
    return atomic_compare_exchange_strong(&s_rt_slots[id], &exp, desired);
}

/* ---- Mutexes ------------------------------------------------------------- */

KVM_RT_HOST_WEAK uint64_t kvm_rt_mutex_new(void)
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

KVM_RT_HOST_WEAK void kvm_rt_mutex_lock(uint64_t h)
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

KVM_RT_HOST_WEAK void kvm_rt_mutex_unlock(uint64_t h)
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

KVM_RT_HOST_WEAK bool kvm_rt_mutex_lock_ms(uint64_t h, uint32_t timeout_ms)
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

KVM_RT_HOST_WEAK void kvm_rt_mutex_delete(uint64_t h)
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

#define KVM_RT_CRIT_COUNT 16u
#ifdef ESP_PLATFORM
static portMUX_TYPE s_rt_crits[KVM_RT_CRIT_COUNT] = {
    portMUX_INITIALIZER_UNLOCKED, portMUX_INITIALIZER_UNLOCKED,
    portMUX_INITIALIZER_UNLOCKED, portMUX_INITIALIZER_UNLOCKED,
    portMUX_INITIALIZER_UNLOCKED, portMUX_INITIALIZER_UNLOCKED,
    portMUX_INITIALIZER_UNLOCKED, portMUX_INITIALIZER_UNLOCKED,
    portMUX_INITIALIZER_UNLOCKED, portMUX_INITIALIZER_UNLOCKED,
    portMUX_INITIALIZER_UNLOCKED, portMUX_INITIALIZER_UNLOCKED,
    portMUX_INITIALIZER_UNLOCKED, portMUX_INITIALIZER_UNLOCKED,
    portMUX_INITIALIZER_UNLOCKED, portMUX_INITIALIZER_UNLOCKED,
};
#else
static pthread_mutex_t s_rt_crits[KVM_RT_CRIT_COUNT] = {
    PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
    PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
    PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
    PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
    PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
    PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
    PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
    PTHREAD_MUTEX_INITIALIZER, PTHREAD_MUTEX_INITIALIZER,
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

KVM_RT_HOST_WEAK uint64_t kvm_rt_queue_new(uint32_t len, uint32_t item_bytes)
{
#ifdef ESP_PLATFORM
    return (uint64_t)(uintptr_t)xQueueCreate((UBaseType_t)len, (UBaseType_t)item_bytes);
#else
    (void)len;
    (void)item_bytes;
    return 0;
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_queue_delete(uint64_t q)
{
#ifdef ESP_PLATFORM
    if (q) {
        vQueueDelete((QueueHandle_t)(uintptr_t)q);
    }
#else
    (void)q;
#endif
}

KVM_RT_HOST_WEAK bool kvm_rt_queue_send_nowait(uint64_t q, const uint8_t *item, size_t len)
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

KVM_RT_HOST_WEAK bool kvm_rt_queue_send(uint64_t q, const uint8_t *item, size_t len,
                                        int32_t timeout_ms)
{
#ifdef ESP_PLATFORM
    if (!q || !item || len == 0) {
        return false;
    }
    const TickType_t ticks = timeout_ms < 0 ? portMAX_DELAY : pdMS_TO_TICKS((uint32_t)timeout_ms);
    return xQueueSend((QueueHandle_t)(uintptr_t)q, item, ticks) == pdTRUE;
#else
    (void)q;
    (void)item;
    (void)len;
    (void)timeout_ms;
    return false;
#endif
}

KVM_RT_HOST_WEAK bool kvm_rt_queue_recv(uint64_t q, uint8_t *out, size_t len, int32_t timeout_ms)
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

KVM_RT_HOST_WEAK uint32_t kvm_rt_queue_waiting(uint64_t q)
{
#ifdef ESP_PLATFORM
    return q ? (uint32_t)uxQueueMessagesWaiting((QueueHandle_t)(uintptr_t)q) : 0u;
#else
    (void)q;
    return 0u;
#endif
}

/* ---- Memory & raw C buffer helpers --------------------------------------- */

KVM_RT_HOST_WEAK uint64_t kvm_rt_dram_calloc(uint64_t bytes)
{
    if (bytes == 0) {
        return 0;
    }
#ifdef ESP_PLATFORM
    void *p = heap_caps_calloc(1, (size_t)bytes, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!p) {
        p = heap_caps_calloc(1, (size_t)bytes, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    }
    return (uint64_t)(uintptr_t)p;
#else
    return (uint64_t)(uintptr_t)calloc(1, (size_t)bytes);
#endif
}

KVM_RT_HOST_WEAK uint64_t kvm_rt_psram_calloc(uint64_t bytes)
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

uint64_t kvm_rt_cstr_len(uint64_t cstr_addr)
{
    return cstr_addr ? (uint64_t)strlen((const char *)(uintptr_t)cstr_addr) : 0u;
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

KVM_RT_HOST_WEAK void kvm_rt_sleep_ms(uint32_t ms)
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

KVM_RT_HOST_WEAK uint32_t kvm_rt_ticks_ms(void)
{
#ifdef ESP_PLATFORM
    return (uint32_t)pdTICKS_TO_MS(xTaskGetTickCount());
#else
    return 0u;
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

KVM_RT_HOST_WEAK bool kvm_rt_spawn_task(uint64_t fn_addr, uint64_t arg, const uint8_t *name,
                                        size_t name_len, uint32_t stack, int32_t prio, bool psram)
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

KVM_RT_HOST_WEAK uint64_t kvm_rt_task_current_handle(void)
{
#ifdef ESP_PLATFORM
    return (uint64_t)(uintptr_t)xTaskGetCurrentTaskHandle();
#else
    return (uint64_t)(uintptr_t)pthread_self();
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_task_notify_give(uint64_t handle)
{
#ifdef ESP_PLATFORM
    if (handle) {
        xTaskNotifyGive((TaskHandle_t)(uintptr_t)handle);
    }
#else
    (void)handle;
#endif
}

KVM_RT_HOST_WEAK uint32_t kvm_rt_task_notify_take(int32_t timeout_ms)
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

KVM_RT_HOST_WEAK bool kvm_rt_nvs_ns_exists(const uint8_t *ns, size_t ns_len)
{
#ifdef ESP_PLATFORM
    char nbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    nvs_handle_t h;
    if (nvs_open(nbuf, NVS_READONLY, &h) != ESP_OK) {
        return false;
    }
    nvs_close(h);
    return true;
#else
    (void)ns;
    (void)ns_len;
    return false;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_get_i32(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                            size_t key_len, int32_t *out, size_t out_len)
{
    if (!out || out_len == 0) {
        return 0x102;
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
    int32_t v = 0;
    err = nvs_get_i32(h, kbuf, &v);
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
    return 0x1102;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_set_i32(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                            size_t key_len, int32_t val)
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
    err = nvs_set_i32(h, kbuf, val);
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

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_get_u8(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                           size_t key_len, uint8_t *out, size_t out_len)
{
    if (!out || out_len == 0) {
        return 0x102;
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
    uint8_t v = 0;
    err = nvs_get_u8(h, kbuf, &v);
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
    return 0x1102;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_set_u8(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                           size_t key_len, uint8_t val)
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
    err = nvs_set_u8(h, kbuf, val);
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

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_get_str(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                            size_t key_len, uint8_t *out, size_t out_cap,
                                            uint32_t *out_written, size_t ow_len)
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

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_set_str(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                            size_t key_len, const uint8_t *val, size_t val_len)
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
        mbedtls_platform_zeroize(vbuf, n + 1);
        free(vbuf);
    } else {
        mbedtls_platform_zeroize(stack_buf, sizeof(stack_buf));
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

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_erase_key(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                              size_t key_len)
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

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_erase_all(const uint8_t *ns, size_t ns_len)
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

void kvm_rt_call_settings_cb(uint64_t cb_addr, uint64_t key_cstr_addr, uint64_t user_addr)
{
    if (!cb_addr || !key_cstr_addr) {
        return;
    }
    typedef void (*fn_t)(const char *, void *);
    ((fn_t)(uintptr_t)cb_addr)((const char *)(uintptr_t)key_cstr_addr, (void *)(uintptr_t)user_addr);
}

bool kvm_rt_call_bool_fn(uint64_t fn_addr)
{
    if (!fn_addr) {
        return false;
    }
    typedef bool (*fn_t)(void);
    return ((fn_t)(uintptr_t)fn_addr)();
}

#ifdef ESP_PLATFORM
typedef struct {
    int gpio;
    const char *use;
} rt_board_reserved_t;

static const rt_board_reserved_t s_rt_board_reserved[] = {
    {CONFIG_KVM_I2C_SDA_GPIO, "Capture I2C SDA"},
    {CONFIG_KVM_I2C_SCL_GPIO, "Capture I2C SCL"},
    {CONFIG_KVM_TC358743_RST_GPIO, "Capture reset"},
    {CONFIG_KVM_BRIDGE_INT_GPIO, "Capture interrupt"},
#if CONFIG_KVM_ETH_ENABLE
    {CONFIG_KVM_ETH_RMII_CLK_GPIO, "Ethernet REFCLK"},
    {CONFIG_KVM_ETH_RMII_CLK_OUT_GPIO, "Ethernet REFCLK out"},
    {CONFIG_KVM_ETH_RMII_TX_EN_GPIO, "Ethernet TX_EN"},
    {CONFIG_KVM_ETH_RMII_TXD0_GPIO, "Ethernet TXD0"},
    {CONFIG_KVM_ETH_RMII_TXD1_GPIO, "Ethernet TXD1"},
    {CONFIG_KVM_ETH_RMII_CRS_DV_GPIO, "Ethernet CRS_DV"},
    {CONFIG_KVM_ETH_RMII_RXD0_GPIO, "Ethernet RXD0"},
    {CONFIG_KVM_ETH_RMII_RXD1_GPIO, "Ethernet RXD1"},
    {CONFIG_KVM_ETH_MDC_GPIO, "Ethernet MDC"},
    {CONFIG_KVM_ETH_MDIO_GPIO, "Ethernet MDIO"},
    {CONFIG_KVM_ETH_PHY_RST_GPIO, "Ethernet PHY reset"},
#endif
    {CONFIG_KVM_BUTTON_GPIO, "BOOT button"},
#if CONFIG_ESP_CONSOLE_UART_DEFAULT
    {37, "Console UART TX"},
    {38, "Console UART RX"},
#endif
};
#endif

KVM_RT_HOST_WEAK uint32_t kvm_rt_board_reserved_by(int32_t gpio, uint8_t *out, size_t cap)
{
    if (out && cap > 0) {
        out[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (gpio < 0) {
        return 0;
    }
    const size_t n = sizeof(s_rt_board_reserved) / sizeof(s_rt_board_reserved[0]);
    for (size_t i = 0; i < n; i++) {
        if (s_rt_board_reserved[i].gpio == (int)gpio) {
            return rt_copy_str(out, cap, s_rt_board_reserved[i].use);
        }
    }
    return 0;
#else
    (void)gpio;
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

void kvm_rt_timer_delete(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (h) {
        (void)esp_timer_stop((esp_timer_handle_t)(uintptr_t)h);
        (void)esp_timer_delete((esp_timer_handle_t)(uintptr_t)h);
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
static httpd_handle_t s_rt_httpd;
#endif

uint64_t kvm_rt_web_httpd(void)
{
#ifdef ESP_PLATFORM
    return (uint64_t)(uintptr_t)s_rt_httpd;
#else
    return 0u;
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
extern void kvm_eth_link(bool *up, int *mbps);
extern const char *usb_hid_target_os(void);

bool kvm_rt_eth_link_up(void)
{
    bool up = false;
    int mbps = 0;
    kvm_eth_link(&up, &mbps);
    return up;
}

uint32_t kvm_rt_usb_target_os(uint8_t *out, size_t cap)
{
    return rt_copy_str(out, cap, usb_hid_target_os());
}

/* Global C entrypoints for Blood-owned settings (`kvm_settings.h` + Blood `SysDeps`). */
int32_t kvm_setting_int(const char *key)
{
    const char *k = key ? key : "";
    return kvm_blood_cfg_int((const uint8_t *)k, strlen(k));
}

bool kvm_setting_bool(const char *key)
{
    const char *k = key ? key : "";
    return kvm_blood_cfg_bool((const uint8_t *)k, strlen(k));
}

const char *kvm_setting_str(const char *key)
{
    const char *k = key ? key : "";
    const uint64_t p = kvm_blood_cfg_str_ptr((const uint8_t *)k, strlen(k));
    return p ? (const char *)(uintptr_t)p : "";
}

int32_t kvm_setting_set_int(const char *key, int32_t value)
{
    const char *k = key ? key : "";
    return kvm_blood_cfg_set_int((const uint8_t *)k, strlen(k), value);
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
    char q[160], kbuf[32];
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    if (httpd_req_get_url_query_str((httpd_req_t *)(uintptr_t)req, q, sizeof(q)) != ESP_OK) {
        mbedtls_platform_zeroize(q, sizeof(q));
        return -1;
    }
    if (httpd_query_key_value(q, kbuf, (char *)dst, dst_cap) != ESP_OK) {
        mbedtls_platform_zeroize(q, sizeof(q));
        dst[0] = 0;
        return -1;
    }
    mbedtls_platform_zeroize(q, sizeof(q));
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
    } else if ((flags & 2u) != 0u) {
        httpd_resp_set_hdr(r, "Cache-Control", "no-cache");
    }
    if ((flags & 4u) != 0u) {
        httpd_resp_set_hdr(r, "Content-Encoding", "gzip");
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

/* Thin adapters to remaining C silicon/HAL drivers (usb_hid, capture). */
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

#ifdef ESP_PLATFORM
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
#endif

/* ---- Wave 3B reusable HTTP/OTA/HTTPc/IPv6/Board/System primitives -------- */

int32_t kvm_rt_http_recv_once_raw(uint64_t req, uint64_t dst_addr, uint32_t want,
                                  uint8_t *out_stalled, size_t st_len)
{
    if (out_stalled && st_len > 0) {
        out_stalled[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!req || (!dst_addr && want > 0)) {
        return -1;
    }
    const int n = httpd_req_recv((httpd_req_t *)(uintptr_t)req, (char *)(uintptr_t)dst_addr,
                                 (size_t)want);
    if (out_stalled && st_len > 0) {
        out_stalled[0] = rt_http_recv_stalled(n) ? 1u : 0u;
    }
    return (int32_t)n;
#else
    (void)req;
    (void)dst_addr;
    (void)want;
    return -1;
#endif
}

int32_t kvm_rt_http_send_resp_ex_raw(uint64_t req, const uint8_t *status, size_t st_len,
                                     const uint8_t *ct, size_t ct_len, uint32_t flags,
                                     const uint8_t *h1k, size_t h1k_len,
                                     const uint8_t *h1v, size_t h1v_len,
                                     const uint8_t *h2k, size_t h2k_len,
                                     const uint8_t *h2v, size_t h2v_len,
                                     uint64_t body_addr, uint64_t body_len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    char stbuf[48], ctbuf[64], k1[48], k2[48];
    char *v1 = NULL;
    char *v2 = NULL;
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
    } else if ((flags & 2u) != 0u) {
        httpd_resp_set_hdr(r, "Cache-Control", "no-cache");
    }
    if ((flags & 4u) != 0u) {
        httpd_resp_set_hdr(r, "Content-Encoding", "gzip");
    }
    if (h1k && h1k_len > 0 && h1v) {
        rt_copy_key(k1, sizeof(k1), h1k, h1k_len);
        const size_t n1 = h1v_len < 383 ? h1v_len : 383;
        v1 = (char *)malloc(n1 + 1);
        if (!v1) {
            return (int32_t)ESP_ERR_NO_MEM;
        }
        memcpy(v1, h1v, n1);
        v1[n1] = '\0';
        httpd_resp_set_hdr(r, k1, v1);
    }
    if (h2k && h2k_len > 0 && h2v) {
        rt_copy_key(k2, sizeof(k2), h2k, h2k_len);
        const size_t n2 = h2v_len < 383 ? h2v_len : 383;
        v2 = (char *)malloc(n2 + 1);
        if (!v2) {
            free(v1);
            return (int32_t)ESP_ERR_NO_MEM;
        }
        memcpy(v2, h2v, n2);
        v2[n2] = '\0';
        httpd_resp_set_hdr(r, k2, v2);
    }
    const char *p = (body_addr && body_len > 0) ? (const char *)(uintptr_t)body_addr : NULL;
    const esp_err_t rc = httpd_resp_send(r, p, p ? (ssize_t)body_len : 0);
    if (v1) {
        mbedtls_platform_zeroize(v1, strlen(v1));
        free(v1);
    }
    if (v2) {
        mbedtls_platform_zeroize(v2, strlen(v2));
        free(v2);
    }
    return (int32_t)rc;
#else
    (void)req;
    (void)status;
    (void)st_len;
    (void)ct;
    (void)ct_len;
    (void)flags;
    (void)h1k;
    (void)h1k_len;
    (void)h1v;
    (void)h1v_len;
    (void)h2k;
    (void)h2k_len;
    (void)h2v;
    (void)h2v_len;
    (void)body_addr;
    (void)body_len;
    return 0;
#endif
}

int32_t kvm_rt_http_send_chunk_first(uint64_t req, const uint8_t *ct, size_t ct_len,
                                     const uint8_t *disp, size_t disp_len,
                                     const uint8_t *data, size_t data_len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    char ctbuf[64], dispbuf[128];
    if (ct && ct_len > 0) {
        rt_copy_key(ctbuf, sizeof(ctbuf), ct, ct_len);
        httpd_resp_set_type(r, ctbuf);
    }
    if (disp && disp_len > 0) {
        rt_copy_key(dispbuf, sizeof(dispbuf), disp, disp_len);
        httpd_resp_set_hdr(r, "Content-Disposition", dispbuf);
    }
    return (int32_t)httpd_resp_send_chunk(r, (const char *)data, (ssize_t)data_len);
#else
    (void)req;
    (void)ct;
    (void)ct_len;
    (void)disp;
    (void)disp_len;
    (void)data;
    (void)data_len;
    return 0;
#endif
}

int32_t kvm_rt_http_send_chunk_next(uint64_t req, const uint8_t *data, size_t data_len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)httpd_resp_send_chunk((httpd_req_t *)(uintptr_t)req, (const char *)data,
                                          (ssize_t)data_len);
#else
    (void)req;
    (void)data;
    (void)data_len;
    return 0;
#endif
}

int32_t kvm_rt_http_send_chunk_end(uint64_t req)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)httpd_resp_send_chunk((httpd_req_t *)(uintptr_t)req, NULL, 0);
#else
    (void)req;
    return 0;
#endif
}

int32_t kvm_rt_http_ws_recv_bin_frag(uint64_t req, uint64_t rx_addr, uint32_t rx_cap, int32_t fd,
                                     int32_t *io_asm, size_t io_len)
{
    if (!io_asm || io_len < 4) {
        return -1;
    }
    io_asm[2] = 0;
    io_asm[3] = 0;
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
    if (pkt.type == HTTPD_WS_TYPE_CLOSE) {
        return 0;
    }
    int32_t asm_fd = io_asm[0];
    uint32_t asm_len = io_asm[1] > 0 ? (uint32_t)io_asm[1] : 0u;
    if (pkt.type == HTTPD_WS_TYPE_BINARY) {
        asm_fd = fd;
        asm_len = 0u;
    } else if (pkt.type != HTTPD_WS_TYPE_CONTINUE || asm_fd != fd) {
        return (int32_t)ESP_FAIL;
    }
    if (!rx_addr || asm_len > rx_cap || pkt.len > (size_t)(rx_cap - asm_len)) {
        io_asm[0] = -1;
        io_asm[1] = 0;
        return (int32_t)ESP_FAIL;
    }
    if (pkt.len > 0) {
        pkt.payload = (uint8_t *)(uintptr_t)(rx_addr + asm_len);
        err = httpd_ws_recv_frame(r, &pkt, pkt.len);
        if (err != ESP_OK) {
            io_asm[0] = -1;
            io_asm[1] = 0;
            return (int32_t)err;
        }
        asm_len += (uint32_t)pkt.len;
    }
    if (!pkt.final) {
        io_asm[0] = asm_fd;
        io_asm[1] = (int32_t)asm_len;
        return 0;
    }
    io_asm[0] = -1;
    io_asm[1] = 0;
    if (asm_len > 0) {
        io_asm[2] = 1;
        io_asm[3] = (int32_t)asm_len;
    }
    return 0;
#else
    (void)req;
    (void)rx_addr;
    (void)rx_cap;
    (void)fd;
    return -1;
#endif
}

uint32_t kvm_rt_ota_next_part(uint64_t *out_info, size_t info_len, uint8_t *out_label,
                              size_t label_cap)
{
    if (out_info && info_len >= 2) {
        out_info[0] = 0;
        out_info[1] = 0;
    }
    if (out_label && label_cap > 0) {
        out_label[0] = 0;
    }
#ifdef ESP_PLATFORM
    const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
    if (!part) {
        return 0;
    }
    if (out_info && info_len >= 2) {
        out_info[0] = (uint64_t)(uintptr_t)part;
        out_info[1] = (uint64_t)part->size;
    }
    return rt_copy_str(out_label, label_cap, part->label);
#else
    return 0;
#endif
}

int32_t kvm_rt_ota_begin(uint64_t part_addr, uint64_t size, uint32_t *out_handle, size_t h_len)
{
    if (out_handle && h_len > 0) {
        out_handle[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!part_addr || !out_handle || h_len == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    esp_ota_handle_t h = 0;
    const size_t sz = size > 0 ? (size_t)size : OTA_WITH_SEQUENTIAL_WRITES;
    const esp_err_t err = esp_ota_begin((const esp_partition_t *)(uintptr_t)part_addr, sz, &h);
    if (err == ESP_OK) {
        out_handle[0] = (uint32_t)h;
    }
    return (int32_t)err;
#else
    (void)part_addr;
    (void)size;
    return -1;
#endif
}

int32_t kvm_rt_ota_write_raw(uint32_t handle, uint64_t data_addr, uint32_t len)
{
#ifdef ESP_PLATFORM
    if (!data_addr && len > 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)esp_ota_write((esp_ota_handle_t)handle, (const void *)(uintptr_t)data_addr,
                                  (size_t)len);
#else
    (void)handle;
    (void)data_addr;
    (void)len;
    return -1;
#endif
}

int32_t kvm_rt_ota_end(uint32_t handle)
{
#ifdef ESP_PLATFORM
    return (int32_t)esp_ota_end((esp_ota_handle_t)handle);
#else
    (void)handle;
    return -1;
#endif
}

int32_t kvm_rt_ota_abort(uint32_t handle)
{
#ifdef ESP_PLATFORM
    return (int32_t)esp_ota_abort((esp_ota_handle_t)handle);
#else
    (void)handle;
    return -1;
#endif
}

int32_t kvm_rt_ota_set_boot(uint64_t part_addr)
{
#ifdef ESP_PLATFORM
    if (!part_addr) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)esp_ota_set_boot_partition((const esp_partition_t *)(uintptr_t)part_addr);
#else
    (void)part_addr;
    return -1;
#endif
}

uint32_t kvm_rt_ota_find_slot(const uint8_t *label, size_t label_len, uint64_t *out_part,
                              size_t p_len, uint32_t *out_flags, size_t f_len, uint8_t *out_ver,
                              size_t ver_cap)
{
    if (out_part && p_len > 0) {
        out_part[0] = 0;
    }
    if (out_flags && f_len > 0) {
        out_flags[0] = 0;
    }
    if (out_ver && ver_cap > 0) {
        out_ver[0] = 0;
    }
#ifdef ESP_PLATFORM
    char lbuf[20];
    rt_copy_key(lbuf, sizeof(lbuf), label, label_len);
    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_partition_t *target =
        esp_partition_find_first(ESP_PARTITION_TYPE_APP, ESP_PARTITION_SUBTYPE_ANY, lbuf);
    const bool valid_ota = target &&
                           target->subtype >= ESP_PARTITION_SUBTYPE_APP_OTA_MIN &&
                           target->subtype <= ESP_PARTITION_SUBTYPE_APP_OTA_MAX;
    const bool is_running = valid_ota && running && target->address == running->address;
    esp_app_desc_t d = {0};
    const bool has_app_desc =
        valid_ota && !is_running && esp_ota_get_partition_description(target, &d) == ESP_OK;
    esp_ota_img_states_t st = ESP_OTA_IMG_UNDEFINED;
    const bool marked_bad = has_app_desc && esp_ota_get_state_partition(target, &st) == ESP_OK &&
                            (st == ESP_OTA_IMG_INVALID || st == ESP_OTA_IMG_ABORTED);
    const uint32_t flags = (valid_ota ? 1u : 0u) | (is_running ? 2u : 0u) |
                           (has_app_desc ? 4u : 0u) | (marked_bad ? 8u : 0u);
    if (out_part && p_len > 0 && valid_ota) {
        out_part[0] = (uint64_t)(uintptr_t)target;
    }
    if (out_flags && f_len > 0) {
        out_flags[0] = flags;
    }
    return has_app_desc ? rt_copy_str(out_ver, ver_cap, d.version) : 0u;
#else
    (void)label;
    (void)label_len;
    return 0;
#endif
}

bool kvm_rt_ota_slot_info(uint32_t idx, uint32_t *out_flags, size_t f_len, uint8_t *out_label,
                          size_t l_cap, uint8_t *out_ver, size_t v_cap)
{
    if (out_flags && f_len >= 2) {
        out_flags[0] = 5u;
        out_flags[1] = 0u;
    }
    if (out_label && l_cap > 0) {
        out_label[0] = 0;
    }
    if (out_ver && v_cap > 0) {
        out_ver[0] = 0;
    }
#ifdef ESP_PLATFORM
    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_partition_t *boot = esp_ota_get_boot_partition();
    esp_partition_iterator_t it =
        esp_partition_find(ESP_PARTITION_TYPE_APP, ESP_PARTITION_SUBTYPE_ANY, NULL);
    uint32_t seen = 0;
    bool found = false;
    for (; it != NULL; it = esp_partition_next(it)) {
        const esp_partition_t *part = esp_partition_get(it);
        if (part->subtype < ESP_PARTITION_SUBTYPE_APP_OTA_MIN ||
            part->subtype > ESP_PARTITION_SUBTYPE_APP_OTA_MAX) {
            continue;
        }
        if (seen == idx) {
            esp_app_desc_t d = {0};
            const bool has_d = esp_ota_get_partition_description(part, &d) == ESP_OK;
            esp_ota_img_states_t st = ESP_OTA_IMG_UNDEFINED;
            uint32_t st_ord = 5u;
            if (esp_ota_get_state_partition(part, &st) == ESP_OK) {
                switch (st) {
                case ESP_OTA_IMG_NEW: st_ord = 0u; break;
                case ESP_OTA_IMG_PENDING_VERIFY: st_ord = 1u; break;
                case ESP_OTA_IMG_VALID: st_ord = 2u; break;
                case ESP_OTA_IMG_INVALID: st_ord = 3u; break;
                case ESP_OTA_IMG_ABORTED: st_ord = 4u; break;
                default: st_ord = 5u; break;
                }
            }
            if (out_flags && f_len >= 2) {
                out_flags[0] = st_ord;
                out_flags[1] =
                    ((running && part->address == running->address) ? 1u : 0u) |
                    ((boot && part->address == boot->address) ? 2u : 0u);
            }
            (void)rt_copy_str(out_label, l_cap, part->label);
            (void)rt_copy_str(out_ver, v_cap, has_d ? d.version : "");
            found = true;
            break;
        }
        seen++;
    }
    esp_partition_iterator_release(it);
    return found;
#else
    (void)idx;
    return false;
#endif
}

void kvm_rt_app_info(uint8_t *out_proj, size_t p_cap, uint8_t *out_ver, size_t v_cap,
                     uint8_t *out_date, size_t d_cap, uint8_t *out_time, size_t t_cap,
                     uint8_t *out_idf, size_t i_cap)
{
#ifdef ESP_PLATFORM
    const esp_app_desc_t *app = esp_app_get_description();
    (void)rt_copy_str(out_proj, p_cap, app ? app->project_name : "");
    (void)rt_copy_str(out_ver, v_cap, app ? app->version : "");
    (void)rt_copy_str(out_date, d_cap, app ? app->date : "");
    (void)rt_copy_str(out_time, t_cap, app ? app->time : "");
    (void)rt_copy_str(out_idf, i_cap, app ? app->idf_ver : "");
#else
    (void)rt_copy_str(out_proj, p_cap, "espkvm");
    (void)rt_copy_str(out_ver, v_cap, "host");
    (void)rt_copy_str(out_date, d_cap, "");
    (void)rt_copy_str(out_time, t_cap, "");
    (void)rt_copy_str(out_idf, i_cap, "");
#endif
}

bool kvm_rt_coredump_enabled(void)
{
#if defined(ESP_PLATFORM) && CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH
    return true;
#else
    return false;
#endif
}

uint32_t kvm_rt_coredump_check(void)
{
#if defined(ESP_PLATFORM) && CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH
    size_t addr = 0, size = 0;
    if (esp_core_dump_image_check() == ESP_OK && esp_core_dump_image_get(&addr, &size) == ESP_OK) {
        return (uint32_t)size;
    }
#endif
    return 0;
}

bool kvm_rt_coredump_find(uint64_t *out_ps, size_t len)
{
    if (out_ps && len >= 2) {
        out_ps[0] = 0;
        out_ps[1] = 0;
    }
#if defined(ESP_PLATFORM) && CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH
    size_t addr = 0, size = 0;
    const esp_partition_t *part = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_COREDUMP, NULL);
    if (!part || esp_core_dump_image_get(&addr, &size) != ESP_OK || size == 0 ||
        size > part->size) {
        return false;
    }
    if (out_ps && len >= 2) {
        out_ps[0] = (uint64_t)(uintptr_t)part;
        out_ps[1] = (uint64_t)size;
    }
    return true;
#else
    return false;
#endif
}

int32_t kvm_rt_part_read(uint64_t part_addr, uint32_t off, uint8_t *dst, size_t dst_len)
{
#ifdef ESP_PLATFORM
    if (!part_addr || (!dst && dst_len > 0)) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)esp_partition_read((const esp_partition_t *)(uintptr_t)part_addr, (size_t)off,
                                       dst, dst_len);
#else
    (void)part_addr;
    (void)off;
    (void)dst;
    (void)dst_len;
    return -1;
#endif
}

int32_t kvm_rt_coredump_erase(void)
{
#if defined(ESP_PLATFORM) && CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH
    return (int32_t)esp_core_dump_image_erase();
#else
    return -1;
#endif
}

uint32_t kvm_rt_chip_rev(void)
{
#ifdef ESP_PLATFORM
    esp_chip_info_t chip;
    esp_chip_info(&chip);
    return (uint32_t)chip.revision;
#else
    return 0;
#endif
}

void kvm_rt_nvs_stats(uint32_t *out3, size_t len)
{
    if (!out3 || len < 3) {
        return;
    }
    out3[0] = 0;
    out3[1] = 0;
    out3[2] = 0;
#ifdef ESP_PLATFORM
    nvs_stats_t nvs = {0};
    (void)nvs_get_stats(NULL, &nvs);
    out3[0] = (uint32_t)nvs.used_entries;
    out3[1] = (uint32_t)nvs.free_entries;
    out3[2] = (uint32_t)nvs.total_entries;
#endif
}

void kvm_rt_heap_stats(uint32_t *out7, size_t len)
{
    if (!out7 || len < 7) {
        return;
    }
    for (size_t i = 0; i < 7; i++) {
        out7[i] = 0;
    }
#ifdef ESP_PLATFORM
    out7[0] = (uint32_t)esp_get_free_heap_size();
    out7[1] = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_SPIRAM);
    out7[2] = (uint32_t)heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM);
    out7[3] = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
    out7[4] = (uint32_t)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL);
    out7[5] = (uint32_t)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL);
    out7[6] = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
#endif
}

/* Streaming HTTPS client wrapper (for fw_install and url_media). */
#ifdef ESP_PLATFORM
static const int *rt_chacha_suites(void)
{
    static int list[4];
    static bool built;
    if (!built) {
        built = true;
        static const int want[] = {0xCCA9, 0xCCA8, 0xCCAA};
        const int *have = esp_tls_get_ciphersuites_list();
        size_t n = 0;
        for (size_t i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
            for (const int *h = have; h && *h; h++) {
                if (*h == want[i]) {
                    list[n++] = want[i];
                    break;
                }
            }
        }
        list[n] = 0;
    }
    return list[0] ? list : NULL;
}

esp_transport_handle_t kvm_web_chacha_transport(void)
{
    const int *suites = rt_chacha_suites();
    if (!suites) {
        return NULL;
    }
    esp_transport_handle_t ssl = esp_transport_ssl_init();
    if (!ssl) {
        return NULL;
    }
    esp_transport_set_default_port(ssl, 443);
    esp_transport_ssl_crt_bundle_attach(ssl, esp_crt_bundle_attach);
    esp_transport_ssl_set_ciphersuites_list(ssl, suites);
    return ssl;
}

typedef struct {
    esp_http_client_handle_t client;
    esp_transport_handle_t tls;
} rt_httpc_t;
#endif

uint64_t kvm_rt_httpc_open(const uint8_t *url, size_t url_len, int32_t timeout_ms, int32_t buf_sz,
                           uint32_t flags)
{
#ifdef ESP_PLATFORM
    if (!url || url_len == 0) {
        return 0;
    }
    char *ubuf = rt_dup_slice(url, url_len);
    if (!ubuf) {
        return 0;
    }
    rt_httpc_t *wrap = (rt_httpc_t *)calloc(1, sizeof(*wrap));
    if (!wrap) {
        free(ubuf);
        return 0;
    }
    if ((flags & 1u) != 0u) {
        wrap->tls = kvm_web_chacha_transport();
    }
    esp_http_client_config_t cfg = {
        .url = ubuf,
        .timeout_ms = timeout_ms,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .buffer_size = buf_sz,
        .buffer_size_tx = buf_sz,
        .disable_auto_redirect = true,
        .keep_alive_enable = (flags & 2u) != 0u,
        .transport = wrap->tls,
    };
    wrap->client = esp_http_client_init(&cfg);
    free(ubuf);
    if (!wrap->client) {
        if (wrap->tls) {
            esp_transport_destroy(wrap->tls);
        }
        free(wrap);
        return 0;
    }
    return (uint64_t)(uintptr_t)wrap;
#else
    (void)url;
    (void)url_len;
    (void)timeout_ms;
    (void)buf_sz;
    (void)flags;
    return 0;
#endif
}

int32_t kvm_rt_httpc_connect(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (!h) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)esp_http_client_open(((rt_httpc_t *)(uintptr_t)h)->client, 0);
#else
    (void)h;
    return -1;
#endif
}

int32_t kvm_rt_httpc_fetch_headers(uint64_t h, int64_t *out_sl, size_t len)
{
    if (out_sl && len >= 2) {
        out_sl[0] = 0;
        out_sl[1] = 0;
    }
#ifdef ESP_PLATFORM
    if (!h) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    esp_http_client_handle_t c = ((rt_httpc_t *)(uintptr_t)h)->client;
    const int64_t total = esp_http_client_fetch_headers(c);
    const int status = esp_http_client_get_status_code(c);
    if (out_sl && len >= 2) {
        out_sl[0] = (int64_t)status;
        out_sl[1] = total;
    }
    return 0;
#else
    (void)h;
    return -1;
#endif
}

int32_t kvm_rt_httpc_redirect(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (!h) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    esp_http_client_handle_t c = ((rt_httpc_t *)(uintptr_t)h)->client;
    const esp_err_t err = esp_http_client_set_redirection(c);
    (void)esp_http_client_close(c);
    return (int32_t)err;
#else
    (void)h;
    return -1;
#endif
}

void kvm_rt_httpc_close(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (h) {
        (void)esp_http_client_close(((rt_httpc_t *)(uintptr_t)h)->client);
    }
#else
    (void)h;
#endif
}

int32_t kvm_rt_httpc_read_raw(uint64_t h, uint64_t dst_addr, uint32_t want, uint8_t *out_eagain,
                              size_t ea_len)
{
    if (out_eagain && ea_len > 0) {
        out_eagain[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!h || (!dst_addr && want > 0)) {
        return -1;
    }
    const int n = esp_http_client_read(((rt_httpc_t *)(uintptr_t)h)->client,
                                       (char *)(uintptr_t)dst_addr, (int)want);
    if (out_eagain && ea_len > 0) {
        out_eagain[0] = (n == -ESP_ERR_HTTP_EAGAIN) ? 1u : 0u;
    }
    return (int32_t)n;
#else
    (void)h;
    (void)dst_addr;
    (void)want;
    return -1;
#endif
}

bool kvm_rt_httpc_tls_oom(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (!h) {
        return false;
    }
    esp_transport_handle_t tls = ((rt_httpc_t *)(uintptr_t)h)->tls;
    if (!tls) {
        return false;
    }
    const esp_tls_error_handle_t e = esp_transport_get_error_handle(tls);
    return e && e->esp_tls_error_code == -MBEDTLS_ERR_SSL_ALLOC_FAILED;
#else
    (void)h;
    return false;
#endif
}

void kvm_rt_httpc_close_free(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (!h) {
        return;
    }
    rt_httpc_t *wrap = (rt_httpc_t *)(uintptr_t)h;
    if (wrap->client) {
        (void)esp_http_client_close(wrap->client);
        (void)esp_http_client_cleanup(wrap->client);
    }
    if (wrap->tls) {
        esp_transport_destroy(wrap->tls);
    }
    free(wrap);
#else
    (void)h;
#endif
}

/* IPv6 & netif OS primitives. */
#if defined(ESP_PLATFORM) && CONFIG_LWIP_IPV6
static uint8_t rt_ip6_rank(const esp_ip6_addr_t *addr)
{
    switch (esp_netif_ip6_get_addr_type((esp_ip6_addr_t *)addr)) {
    case ESP_IP6_ADDR_IS_GLOBAL: return 3u;
    case ESP_IP6_ADDR_IS_UNIQUE_LOCAL: return 2u;
    case ESP_IP6_ADDR_IS_SITE_LOCAL: return 1u;
    default: return 0u;
    }
}

typedef void (*rt_ip6_got_fn_t)(uint64_t ev_netif, uint64_t text_ptr, uint32_t text_len,
                                int32_t rank);

static void rt_ip6_event_trampoline(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)base;
    (void)id;
    rt_ip6_got_fn_t cb = (rt_ip6_got_fn_t)(uintptr_t)arg;
    ip_event_got_ip6_t *e = (ip_event_got_ip6_t *)data;
    if (!cb || !e) {
        return;
    }
    char text[46] = {0};
    inet_ntop(AF_INET6, e->ip6_info.ip.addr, text, (socklen_t)sizeof(text));
    cb((uint64_t)(uintptr_t)e->esp_netif, (uint64_t)(uintptr_t)text, (uint32_t)strlen(text),
       (int32_t)rt_ip6_rank(&e->ip6_info.ip));
}
#endif

bool kvm_rt_ip6_compiled(void)
{
#if defined(ESP_PLATFORM) && CONFIG_LWIP_IPV6
    return true;
#else
    return false;
#endif
}

int32_t kvm_rt_ip6_start(uint64_t netif, uint64_t cb_addr)
{
#if defined(ESP_PLATFORM) && CONFIG_LWIP_IPV6
    if (!netif) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    (void)esp_event_handler_register(IP_EVENT, IP_EVENT_GOT_IP6, rt_ip6_event_trampoline,
                                     (void *)(uintptr_t)cb_addr);
    return (int32_t)esp_netif_create_ip6_linklocal((esp_netif_t *)(uintptr_t)netif);
#else
    (void)netif;
    (void)cb_addr;
    return -1;
#endif
}

int32_t kvm_rt_ip6_get_all(uint64_t netif, uint8_t *out_flat, size_t flat_len, uint8_t *out_ranks,
                           size_t ranks_len)
{
#if defined(ESP_PLATFORM) && CONFIG_LWIP_IPV6
    if (!netif || !out_flat || !out_ranks || ranks_len == 0) {
        return 0;
    }
    esp_ip6_addr_t all[CONFIG_LWIP_IPV6_NUM_ADDRESSES];
    int n = esp_netif_get_all_ip6((esp_netif_t *)(uintptr_t)netif, all);
    if (n <= 0) {
        return 0;
    }
    const size_t max_slots = flat_len / 46u;
    size_t lim = ranks_len < max_slots ? ranks_len : max_slots;
    if ((size_t)n > lim) {
        n = (int)lim;
    }
    for (int i = 0; i < n; i++) {
        char *dst = (char *)(out_flat + (size_t)i * 46u);
        dst[0] = '\0';
        inet_ntop(AF_INET6, all[i].addr, dst, 46u);
        dst[45] = '\0';
        out_ranks[i] = rt_ip6_rank(&all[i]);
    }
    return (int32_t)n;
#else
    (void)netif;
    (void)out_flat;
    (void)flat_len;
    (void)out_ranks;
    (void)ranks_len;
    return 0;
#endif
}

bool kvm_rt_ip6_call_identity_cb(uint64_t cb_addr, const uint8_t *global, size_t g_len,
                                 const uint8_t *ula, size_t u_len)
{
    if (!cb_addr) {
        return false;
    }
    char gb[46], ub[46];
    rt_copy_key(gb, sizeof(gb), global, g_len);
    rt_copy_key(ub, sizeof(ub), ula, u_len);
    bool (*fn)(const char *, const char *) = (bool (*)(const char *, const char *))(uintptr_t)cb_addr;
    return fn(gb, ub);
}

void kvm_rt_netif_ip4_mac(uint8_t *out_ip4, size_t ip4_cap, uint8_t *out_mac, size_t mac_cap)
{
    if (out_ip4 && ip4_cap > 0) {
        out_ip4[0] = 0;
    }
    if (out_mac && mac_cap > 0) {
        out_mac[0] = 0;
    }
#ifdef ESP_PLATFORM
    esp_netif_t *netif = esp_netif_get_default_netif();
    if (!netif) {
        return;
    }
    esp_netif_ip_info_t ip4_info;
    if (out_ip4 && ip4_cap > 0 && esp_netif_get_ip_info(netif, &ip4_info) == ESP_OK &&
        ip4_info.ip.addr != 0) {
        snprintf((char *)out_ip4, ip4_cap, IPSTR, IP2STR(&ip4_info.ip));
    }
    uint8_t mac_raw[6] = {0};
    if (out_mac && mac_cap > 0 && esp_netif_get_mac(netif, mac_raw) == ESP_OK) {
        snprintf((char *)out_mac, mac_cap, "%02X:%02X:%02X:%02X:%02X:%02X", mac_raw[0], mac_raw[1],
                 mac_raw[2], mac_raw[3], mac_raw[4], mac_raw[5]);
    }
#endif
}

/* Thin adapters to remaining C components for Wave 3B. */
extern void kvm_net_name_taken(char *lan, size_t lan_len, char *tailnet, size_t tailnet_len);
extern bool capture_csi_link_last_flat(uint32_t *out, size_t len);
extern bool capture_source_power_known(void);
extern void video_frame_upload_begin(void);
extern void video_frame_upload_end(void);
extern size_t kvm_log_tail_capacity(void);
extern size_t kvm_log_capacity(void);
extern size_t kvm_log_tail(uint64_t *pos, char *out, size_t cap, uint64_t *head);
extern size_t kvm_log_read(char *out, size_t cap);
extern size_t usb_hid_probe_trace(char *out, size_t cap);
extern const char *usb_hid_pad_kind(void);
extern void usb_hid_msc_set_type(bool cdrom);

void kvm_rt_eth_link_info(int32_t *out2, size_t len)
{
    bool up = false;
    int mbps = 0;
    kvm_eth_link(&up, &mbps);
    if (out2 && len >= 2) {
        out2[0] = up ? 1 : 0;
        out2[1] = (int32_t)mbps;
    }
}

void kvm_rt_net_name_taken(uint8_t *out_lan, size_t lan_cap, uint8_t *out_ts, size_t ts_cap)
{
    if (out_lan && lan_cap > 0) {
        out_lan[0] = 0;
    }
    if (out_ts && ts_cap > 0) {
        out_ts[0] = 0;
    }
    kvm_net_name_taken((char *)out_lan, lan_cap, (char *)out_ts, ts_cap);
}

uint32_t kvm_rt_default_hostname(uint8_t *out, size_t cap)
{
#ifdef CONFIG_KVM_MDNS_HOSTNAME
    return rt_copy_str(out, cap, CONFIG_KVM_MDNS_HOSTNAME);
#else
    return rt_copy_str(out, cap, "espkvm");
#endif
}

uint32_t kvm_rt_board_reserved_count(void)
{
#ifdef ESP_PLATFORM
    return (uint32_t)(sizeof(s_rt_board_reserved) / sizeof(s_rt_board_reserved[0]));
#else
    return 0;
#endif
}

int32_t kvm_rt_board_reserved_get(uint32_t idx, uint8_t *out_use, size_t use_cap)
{
    if (out_use && use_cap > 0) {
        out_use[0] = 0;
    }
#ifdef ESP_PLATFORM
    const size_t n = sizeof(s_rt_board_reserved) / sizeof(s_rt_board_reserved[0]);
    if (idx >= n) {
        return -1;
    }
    (void)rt_copy_str(out_use, use_cap, s_rt_board_reserved[idx].use);
    return (int32_t)s_rt_board_reserved[idx].gpio;
#else
    (void)idx;
    return -1;
#endif
}

int32_t kvm_rt_gpio_install_isr_service(void)
{
#ifdef ESP_PLATFORM
    return (int32_t)gpio_install_isr_service(0);
#else
    return 0;
#endif
}

bool kvm_rt_capture_csi_link(uint32_t *out6, size_t len)
{
    return capture_csi_link_last_flat(out6, len);
}

bool kvm_rt_capture_source_power_known(void) { return capture_source_power_known(); }

void kvm_rt_video_upload_begin(void) { video_frame_upload_begin(); }
void kvm_rt_video_upload_end(void) { video_frame_upload_end(); }

uint32_t kvm_rt_log_tail_cap(void) { return (uint32_t)kvm_log_tail_capacity(); }
uint32_t kvm_rt_log_cap(void) { return (uint32_t)kvm_log_capacity(); }

uint32_t kvm_rt_log_tail_raw(uint64_t *io_ph, size_t ph_len, uint64_t dst_addr, uint32_t cap)
{
    if (!io_ph || ph_len < 2 || !dst_addr || cap == 0) {
        return 0;
    }
    uint64_t pos = io_ph[0];
    uint64_t head = 0;
    const size_t n = kvm_log_tail(&pos, (char *)(uintptr_t)dst_addr, (size_t)cap, &head);
    io_ph[0] = pos;
    io_ph[1] = head;
    return (uint32_t)n;
}

uint32_t kvm_rt_log_read_raw(uint64_t dst_addr, uint32_t cap)
{
    if (!dst_addr || cap == 0) {
        return 0;
    }
    return (uint32_t)kvm_log_read((char *)(uintptr_t)dst_addr, (size_t)cap);
}

uint32_t kvm_rt_usb_probe_trace(uint8_t *out, size_t cap)
{
    if (!out || cap == 0) {
        return 0;
    }
    out[0] = 0;
    usb_hid_probe_trace((char *)out, cap);
    out[cap - 1] = 0;
    return (uint32_t)strnlen((const char *)out, cap - 1);
}

uint32_t kvm_rt_usb_pad_kind(uint8_t *out, size_t cap)
{
    return rt_copy_str(out, cap, usb_hid_pad_kind());
}

void kvm_rt_usb_msc_set_type(bool cdrom) { usb_hid_msc_set_type(cdrom); }

/* ---- Wave 3C primitives: crypto/zeroize, OIDC HTTPS, URL-media HTTP, HTTP async/headers, auth ---- */

void kvm_rt_zeroize_raw(uint64_t addr, uint64_t len)
{
    if (!addr || len == 0) {
        return;
    }
#ifdef ESP_PLATFORM
    mbedtls_platform_zeroize((void *)(uintptr_t)addr, (size_t)len);
#else
    volatile uint8_t *p = (volatile uint8_t *)(uintptr_t)addr;
    for (uint64_t i = 0; i < len; i++) {
        p[i] = 0;
    }
#endif
}

void kvm_rt_zeroize_slice(uint8_t *buf, size_t len)
{
    if (!buf || len == 0) {
        return;
    }
#ifdef ESP_PLATFORM
    mbedtls_platform_zeroize(buf, len);
#else
    volatile uint8_t *p = (volatile uint8_t *)buf;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
#endif
}

bool kvm_rt_sntp_synced(void)
{
#ifdef ESP_PLATFORM
    return esp_sntp_get_sync_status() == SNTP_SYNC_STATUS_COMPLETED;
#else
    return false;
#endif
}

KVM_RT_HOST_WEAK bool kvm_rt_random_bytes(uint8_t *out, size_t len)
{
    if (!out || len == 0) {
        return false;
    }
#ifdef ESP_PLATFORM
    return psa_generate_random(out, len) == PSA_SUCCESS;
#else
    memset(out, 0, len);
    return false;
#endif
}

KVM_RT_HOST_WEAK bool kvm_rt_oidc_rs256(const uint8_t *n, size_t nlen, const uint8_t *e,
                                        size_t elen, const uint8_t *data, size_t dlen,
                                        const uint8_t *sig, size_t slen)
{
#ifdef ESP_PLATFORM
    if (!n || !e || !data || !sig || nlen == 0 || elen == 0 || slen == 0) {
        return false;
    }
    uint8_t der[544], *end = der + sizeof(der), *p = end;
    if (mbedtls_asn1_write_integer(&p, der, e, elen) < 0 ||
        mbedtls_asn1_write_integer(&p, der, n, nlen) < 0 ||
        mbedtls_asn1_write_len(&p, der, (size_t)(end - p)) < 0 ||
        mbedtls_asn1_write_tag(&p, der, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) < 0) {
        return false;
    }
    const psa_algorithm_t alg = PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256);
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_RSA_PUBLIC_KEY);
    psa_set_key_algorithm(&attributes, alg);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_MESSAGE);
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;
    if (psa_import_key(&attributes, p, (size_t)(end - p), &key) != PSA_SUCCESS) {
        return false;
    }
    const bool ok = psa_verify_message(key, alg, data, dlen, sig, slen) == PSA_SUCCESS;
    (void)psa_destroy_key(key);
    return ok;
#else
    (void)n;
    (void)nlen;
    (void)e;
    (void)elen;
    (void)data;
    (void)dlen;
    (void)sig;
    (void)slen;
    return false;
#endif
}

#if defined(ESP_PLATFORM) && !defined(MBEDTLS_HAVE_TIME_DATE)
extern int esp_crt_verify_callback(void *, mbedtls_x509_crt *, int, uint32_t *);

static int rt_oidc_check_time(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    struct tm utc;
    const time_t now = time(NULL);
    if (!gmtime_r(&now, &utc)) {
        return MBEDTLS_ERR_X509_FATAL_ERROR;
    }
    mbedtls_x509_time t = {utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
                           utc.tm_hour,        utc.tm_min,     utc.tm_sec};
    if (mbedtls_x509_time_cmp(&t, &crt->valid_from) < 0) {
        *flags |= MBEDTLS_X509_BADCERT_FUTURE;
    }
    if (mbedtls_x509_time_cmp(&t, &crt->valid_to) > 0) {
        *flags |= MBEDTLS_X509_BADCERT_EXPIRED;
    }
    return esp_crt_verify_callback(ctx, crt, depth, flags);
}
#endif

#ifdef ESP_PLATFORM
static esp_err_t rt_oidc_attach_bundle(void *conf)
{
    const esp_err_t rc = esp_crt_bundle_attach(conf);
#if !defined(MBEDTLS_HAVE_TIME_DATE)
    if (rc == ESP_OK && conf) {
        mbedtls_ssl_conf_verify(conf, rt_oidc_check_time, NULL);
    }
#endif
    return rc;
}
#endif

KVM_RT_HOST_WEAK int32_t kvm_rt_oidc_https_raw(const uint8_t *url, size_t url_len,
                                               const uint8_t *form, size_t form_len, bool has_form,
                                               uint64_t dst_addr, uint32_t dst_cap)
{
#ifdef ESP_PLATFORM
    if (!url || url_len < 8 || memcmp(url, "https://", 8) != 0 || !dst_addr || dst_cap < 2) {
        return -1;
    }
    char *ubuf = rt_dup_slice(url, url_len);
    if (!ubuf) {
        return -1;
    }
    const esp_http_client_config_t config = {
        .url = ubuf,
        .method = has_form ? HTTP_METHOD_POST : HTTP_METHOD_GET,
        .crt_bundle_attach = rt_oidc_attach_bundle,
        .disable_auto_redirect = true,
        .timeout_ms = 5000,
        .buffer_size = 2048,
    };
    esp_http_client_handle_t client = esp_http_client_init(&config);
    free(ubuf);
    if (!client) {
        return -1;
    }
    int32_t res = -1;
    const int flen = has_form ? (int)form_len : 0;
    if (esp_http_client_set_header(client, "Accept", "application/json") != ESP_OK ||
        (has_form && esp_http_client_set_header(client, "Content-Type",
                                                "application/x-www-form-urlencoded") != ESP_OK) ||
        esp_http_client_open(client, flen) != ESP_OK ||
        (has_form && flen > 0 && esp_http_client_write(client, (const char *)form, flen) != flen)) {
        goto done;
    }
    const int64_t size = esp_http_client_fetch_headers(client);
    const uint32_t max_body = dst_cap - 1u;
    if (size < 0 || size > (int64_t)max_body || esp_http_client_get_status_code(client) != 200) {
        goto done;
    }
    char *out = (char *)(uintptr_t)dst_addr;
    uint32_t got = 0;
    const int64_t deadline = esp_timer_get_time() + 10000000LL;
    while (got <= max_body && esp_timer_get_time() < deadline) {
        const uint32_t left = (max_body + 1u) - got;
        const int want = left < 2048u ? (int)left : 2048;
        const int n = esp_http_client_read(client, out + got, want);
        if (n < 0) {
            goto done;
        }
        if (n == 0) {
            if (esp_http_client_is_complete_data_received(client)) {
                out[got] = '\0';
                res = (int32_t)got;
            }
            break;
        }
        got += (uint32_t)n;
    }
done:
    if (res < 0) {
        mbedtls_platform_zeroize((void *)(uintptr_t)dst_addr, dst_cap);
    }
    (void)esp_http_client_close(client);
    (void)esp_http_client_cleanup(client);
    return res;
#else
    (void)url;
    (void)url_len;
    (void)form;
    (void)form_len;
    (void)has_form;
    (void)dst_addr;
    (void)dst_cap;
    return -1;
#endif
}

/* URL-media HTTP Range client wrapper (weak on host for test_url_media.c). */
#ifdef ESP_PLATFORM
typedef struct {
    esp_http_client_handle_t client;
    esp_transport_handle_t tls;
    int64_t range_first;
    int64_t range_total;
} rt_url_http_t;

static esp_err_t rt_url_http_event(esp_http_client_event_t *e)
{
    rt_url_http_t *w = (rt_url_http_t *)e->user_data;
    if (w && e->event_id == HTTP_EVENT_ON_HEADER && e->header_key &&
        strcasecmp(e->header_key, "Content-Range") == 0) {
        const char *v = e->header_value ? e->header_value : "";
        int64_t ft[2] = {-1, -1};
        kvm_blood_url_media_parse_content_range((const uint8_t *)v, strlen(v), ft, 2);
        w->range_first = ft[0];
        w->range_total = ft[1];
    }
    return ESP_OK;
}
#endif

KVM_RT_HOST_WEAK uint64_t kvm_rt_url_http_open(const uint8_t *url, size_t url_len,
                                               int32_t timeout_ms, int32_t buf_sz, bool no_chacha)
{
#ifdef ESP_PLATFORM
    if (!url || url_len == 0) {
        return 0;
    }
    char *ubuf = rt_dup_slice(url, url_len);
    if (!ubuf) {
        return 0;
    }
    rt_url_http_t *w = (rt_url_http_t *)calloc(1, sizeof(*w));
    if (!w) {
        free(ubuf);
        return 0;
    }
    w->range_first = -1;
    w->range_total = -1;
    if (!no_chacha && url_len >= 8 && memcmp(url, "https://", 8) == 0) {
        w->tls = kvm_web_chacha_transport();
    }
    esp_http_client_config_t cfg = {
        .url = ubuf,
        .timeout_ms = timeout_ms,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .buffer_size = buf_sz,
        .buffer_size_tx = buf_sz,
        .disable_auto_redirect = true,
        .transport = w->tls,
        .event_handler = rt_url_http_event,
        .user_data = w,
    };
    w->client = esp_http_client_init(&cfg);
    free(ubuf);
    if (!w->client) {
        if (w->tls) {
            esp_transport_destroy(w->tls);
        }
        free(w);
        return 0;
    }
    return (uint64_t)(uintptr_t)w;
#else
    (void)url;
    (void)url_len;
    (void)timeout_ms;
    (void)buf_sz;
    (void)no_chacha;
    return 0;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_url_http_request(uint64_t h, uint64_t off, uint32_t len, bool reuse,
                                                 int64_t *out_meta, size_t meta_len)
{
    if (out_meta && meta_len >= 4) {
        out_meta[0] = 0;
        out_meta[1] = -1;
        out_meta[2] = -1;
        out_meta[3] = -1;
    }
#ifdef ESP_PLATFORM
    if (!h || len == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    rt_url_http_t *w = (rt_url_http_t *)(uintptr_t)h;
    char range[48];
    snprintf(range, sizeof(range), "bytes=%llu-%llu", (unsigned long long)off,
             (unsigned long long)(off + len - 1u));
    (void)esp_http_client_set_header(w->client, "Range", range);
    w->range_first = -1;
    w->range_total = -1;
    esp_err_t err;
    if (reuse) {
        err = esp_http_client_prepare(w->client);
        if (err == ESP_OK) {
            err = esp_http_client_request_send(w->client, 0);
        }
    } else {
        err = esp_http_client_open(w->client, 0);
        const int fd = (err == ESP_OK) ? esp_http_client_get_socket(w->client) : -1;
        if (fd >= 0) {
            const int one = 1;
            (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        }
    }
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    const int64_t clen = esp_http_client_fetch_headers(w->client);
    const int status = esp_http_client_get_status_code(w->client);
    if (out_meta && meta_len >= 4) {
        out_meta[0] = (int64_t)status;
        out_meta[1] = clen;
        out_meta[2] = w->range_first;
        out_meta[3] = w->range_total;
    }
    return clen < 0 ? (int32_t)ESP_FAIL : 0;
#else
    (void)h;
    (void)off;
    (void)len;
    (void)reuse;
    return -1;
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_url_http_redirect(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (h) {
        rt_url_http_t *w = (rt_url_http_t *)(uintptr_t)h;
        (void)esp_http_client_set_redirection(w->client);
        (void)esp_http_client_close(w->client);
    }
#else
    (void)h;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_url_http_read_raw(uint64_t h, uint64_t dst_addr, uint32_t want)
{
#ifdef ESP_PLATFORM
    if (!h || (!dst_addr && want > 0)) {
        return -1;
    }
    return (int32_t)esp_http_client_read(((rt_url_http_t *)(uintptr_t)h)->client,
                                         (char *)(uintptr_t)dst_addr, (int)want);
#else
    (void)h;
    (void)dst_addr;
    (void)want;
    return -1;
#endif
}

KVM_RT_HOST_WEAK bool kvm_rt_url_http_is_persistent(uint64_t h)
{
#ifdef ESP_PLATFORM
    return h ? esp_http_client_is_persistent_connection(((rt_url_http_t *)(uintptr_t)h)->client)
             : false;
#else
    (void)h;
    return false;
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_url_http_close(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (h) {
        (void)esp_http_client_close(((rt_url_http_t *)(uintptr_t)h)->client);
    }
#else
    (void)h;
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_url_http_drop(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (!h) {
        return;
    }
    rt_url_http_t *w = (rt_url_http_t *)(uintptr_t)h;
    if (w->client) {
        (void)esp_http_client_close(w->client);
        (void)esp_http_client_cleanup(w->client);
    }
    if (w->tls) {
        esp_transport_destroy(w->tls);
    }
    free(w);
#else
    (void)h;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_url_media_insert(const uint64_t *meta_u64, size_t n64,
                                                 const uint32_t *meta_u32, size_t n32,
                                                 const uint8_t *name, size_t name_len)
{
    return kvm_blood_media_insert(meta_u64, n64, meta_u32, n32, name, name_len);
}

KVM_RT_HOST_WEAK void kvm_rt_url_media_eject(uint64_t ops_id)
{
    kvm_blood_media_eject_ops(ops_id);
}

/* HTTP server header/query/async/work-queue/chunked-JSON helpers. */
int32_t kvm_rt_http_get_hdr(uint64_t req, const uint8_t *name, size_t name_len, uint8_t *out,
                            size_t out_cap)
{
    if (out && out_cap > 0) {
        out[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!req || !name || name_len == 0 || !out || out_cap == 0) {
        return -1;
    }
    char nbuf[48];
    rt_copy_key(nbuf, sizeof(nbuf), name, name_len);
    if (httpd_req_get_hdr_value_str((httpd_req_t *)(uintptr_t)req, nbuf, (char *)out, out_cap) !=
        ESP_OK) {
        out[0] = 0;
        return -1;
    }
    out[out_cap - 1] = 0;
    return (int32_t)strnlen((const char *)out, out_cap - 1);
#else
    (void)req;
    (void)name;
    (void)name_len;
    return -1;
#endif
}

uint32_t kvm_rt_http_get_hdr_len(uint64_t req, const uint8_t *name, size_t name_len)
{
#ifdef ESP_PLATFORM
    if (!req || !name || name_len == 0) {
        return 0;
    }
    char nbuf[48];
    rt_copy_key(nbuf, sizeof(nbuf), name, name_len);
    return (uint32_t)httpd_req_get_hdr_value_len((httpd_req_t *)(uintptr_t)req, nbuf);
#else
    (void)req;
    (void)name;
    (void)name_len;
    return 0;
#endif
}

int32_t kvm_rt_http_get_hdr_raw(uint64_t req, const uint8_t *name, size_t name_len,
                                uint64_t dst_addr, uint32_t dst_cap)
{
    if (dst_addr && dst_cap > 0) {
        ((uint8_t *)(uintptr_t)dst_addr)[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!req || !name || name_len == 0 || !dst_addr || dst_cap == 0) {
        return -1;
    }
    char nbuf[48];
    rt_copy_key(nbuf, sizeof(nbuf), name, name_len);
    char *dst = (char *)(uintptr_t)dst_addr;
    if (httpd_req_get_hdr_value_str((httpd_req_t *)(uintptr_t)req, nbuf, dst, (size_t)dst_cap) !=
        ESP_OK) {
        dst[0] = 0;
        return -1;
    }
    dst[dst_cap - 1] = 0;
    return (int32_t)strnlen(dst, (size_t)(dst_cap - 1));
#else
    (void)req;
    (void)name;
    (void)name_len;
    return -1;
#endif
}

int32_t kvm_rt_http_query_str_raw(uint64_t req, uint64_t dst_addr, uint32_t dst_cap)
{
    if (dst_addr && dst_cap > 0) {
        ((uint8_t *)(uintptr_t)dst_addr)[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!req || !dst_addr || dst_cap < 2) {
        return -1;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    const size_t qlen = httpd_req_get_url_query_len(r);
    if (qlen == 0 || qlen >= (size_t)dst_cap) {
        return -1;
    }
    char *dst = (char *)(uintptr_t)dst_addr;
    if (httpd_req_get_url_query_str(r, dst, qlen + 1) != ESP_OK) {
        dst[0] = 0;
        return -1;
    }
    dst[qlen] = '\0';
    return (int32_t)qlen;
#else
    (void)req;
    return -1;
#endif
}

uint64_t kvm_rt_http_req_handle(uint64_t req)
{
#ifdef ESP_PLATFORM
    return req ? (uint64_t)(uintptr_t)((httpd_req_t *)(uintptr_t)req)->handle : 0u;
#else
    (void)req;
    return 0u;
#endif
}

int32_t kvm_rt_http_async_begin(uint64_t req, uint64_t *out_req, size_t out_len)
{
    if (out_req && out_len > 0) {
        out_req[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!req || !out_req || out_len == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *copy = NULL;
    const esp_err_t err = httpd_req_async_handler_begin((httpd_req_t *)(uintptr_t)req, &copy);
    if (err == ESP_OK) {
        kvm_blood_mem_svc_async_mark((int32_t)httpd_req_to_sockfd(copy), true);
        out_req[0] = (uint64_t)(uintptr_t)copy;
    }
    return (int32_t)err;
#else
    (void)req;
    return -1;
#endif
}

int32_t kvm_rt_http_async_complete(uint64_t req)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    kvm_blood_mem_svc_async_mark((int32_t)httpd_req_to_sockfd(r), false);
    return (int32_t)httpd_req_async_handler_complete(r);
#else
    (void)req;
    return -1;
#endif
}

int32_t kvm_rt_httpd_queue_work(uint64_t hd, uint64_t fn_addr, uint64_t arg)
{
#ifdef ESP_PLATFORM
    if (!hd || !fn_addr) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)httpd_queue_work((httpd_handle_t)(uintptr_t)hd,
                                     (httpd_work_fn_t)(uintptr_t)fn_addr, (void *)(uintptr_t)arg);
#else
    (void)hd;
    (void)fn_addr;
    (void)arg;
    return -1;
#endif
}

int32_t kvm_rt_http_send_chunk_json_first(uint64_t req, uint32_t flags, const uint8_t *data,
                                          size_t data_len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    httpd_resp_set_type(r, "application/json");
    if ((flags & 1u) != 0u) {
        httpd_resp_set_hdr(r, "Cache-Control", "no-store");
    } else if ((flags & 2u) != 0u) {
        httpd_resp_set_hdr(r, "Cache-Control", "no-cache");
    }
    if ((flags & 4u) != 0u) {
        httpd_resp_set_hdr(r, "Content-Encoding", "gzip");
    }
    return (int32_t)httpd_resp_send_chunk(r, (const char *)data, (ssize_t)data_len);
#else
    (void)req;
    (void)flags;
    (void)data;
    (void)data_len;
    return 0;
#endif
}

/* Thin adapter to video capture region snapshot. */
extern int32_t capture_snapshot_jpeg_region(uint32_t x, uint32_t y, uint32_t w, uint32_t h,
                                            uint8_t **out, size_t *out_len, uint32_t timeout_ms);

int32_t kvm_rt_capture_snapshot_jpeg_region(uint32_t x, uint32_t y, uint32_t w, uint32_t h,
                                            uint32_t timeout_ms, uint64_t *out_ptr_len, size_t n)
{
    if (out_ptr_len && n >= 2) {
        out_ptr_len[0] = 0;
        out_ptr_len[1] = 0;
    }
    uint8_t *jpeg = NULL;
    size_t len = 0;
    const int32_t err = capture_snapshot_jpeg_region(x, y, w, h, &jpeg, &len, timeout_ms);
    if (err == 0 && out_ptr_len && n >= 2) {
        out_ptr_len[0] = (uint64_t)(uintptr_t)jpeg;
        out_ptr_len[1] = (uint64_t)len;
    } else if (jpeg) {
        free(jpeg);
    }
    return err;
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

/* ---- Wave 3E-1: WebSocket transport, video stream, and TLS cert primitives - */

KVM_RT_HOST_WEAK uint64_t kvm_rt_rmutex_new(void)
{
#ifdef ESP_PLATFORM
    return (uint64_t)(uintptr_t)xSemaphoreCreateRecursiveMutex();
#else
    pthread_mutex_t *m = calloc(1, sizeof(*m));
    if (m) {
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(m, &attr);
        pthread_mutexattr_destroy(&attr);
    }
    return (uint64_t)(uintptr_t)m;
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_rmutex_lock(uint64_t h)
{
    if (!h) {
        return;
    }
#ifdef ESP_PLATFORM
    (void)xSemaphoreTakeRecursive((SemaphoreHandle_t)(uintptr_t)h, portMAX_DELAY);
#else
    pthread_mutex_lock((pthread_mutex_t *)(uintptr_t)h);
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_rmutex_unlock(uint64_t h)
{
    if (!h) {
        return;
    }
#ifdef ESP_PLATFORM
    (void)xSemaphoreGiveRecursive((SemaphoreHandle_t)(uintptr_t)h);
#else
    pthread_mutex_unlock((pthread_mutex_t *)(uintptr_t)h);
#endif
}

KVM_RT_HOST_WEAK uint64_t kvm_rt_bsem_new_given(void)
{
#ifdef ESP_PLATFORM
    SemaphoreHandle_t s = xSemaphoreCreateBinary();
    if (s) {
        xSemaphoreGive(s);
    }
    return (uint64_t)(uintptr_t)s;
#else
    pthread_mutex_t *m = calloc(1, sizeof(*m));
    if (m) {
        pthread_mutex_init(m, NULL);
    }
    return (uint64_t)(uintptr_t)m;
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_bsem_take(uint64_t h)
{
    if (!h) {
        return;
    }
#ifdef ESP_PLATFORM
    (void)xSemaphoreTake((SemaphoreHandle_t)(uintptr_t)h, portMAX_DELAY);
#else
    pthread_mutex_lock((pthread_mutex_t *)(uintptr_t)h);
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_bsem_give(uint64_t h)
{
    if (!h) {
        return;
    }
#ifdef ESP_PLATFORM
    (void)xSemaphoreGive((SemaphoreHandle_t)(uintptr_t)h);
#else
    pthread_mutex_unlock((pthread_mutex_t *)(uintptr_t)h);
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_bsem_delete(uint64_t h)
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

#ifdef ESP_PLATFORM
extern int32_t kvm_blood_ws_tx_lock(int32_t fd);
extern void kvm_blood_ws_tx_unlock(int32_t slot);

static SemaphoreHandle_t s_rt_tls_write_turn;
static __thread bool t_rt_stream_sender;

typedef struct {
    esp_tls_t *tls;
} rt_https_transport_head_t;

#define RT_SEND_STALL_US 5000000LL

static bool rt_wait_sendable(int sockfd, bool for_read, int64_t deadline)
{
    const int64_t left = deadline - esp_timer_get_time();
    if (left <= 0) {
        return false;
    }
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(sockfd, &fds);
    struct timeval tv = {.tv_sec = (time_t)(left / 1000000LL),
                         .tv_usec = (suseconds_t)(left % 1000000LL)};
    return select(sockfd + 1, for_read ? &fds : NULL, for_read ? NULL : &fds, NULL, &tv) != 0;
}

static int rt_locked_ssl_send(httpd_handle_t hd, int sockfd, const char *buf, size_t buf_len,
                              int flags)
{
    (void)flags;
    const rt_https_transport_head_t *ctx = httpd_sess_get_transport_ctx(hd, sockfd);
    if (!ctx || !ctx->tls) {
        return HTTPD_SOCK_ERR_FAIL;
    }
    const int32_t slot = kvm_blood_ws_tx_lock((int32_t)sockfd);
    int64_t deadline = esp_timer_get_time() + RT_SEND_STALL_US;
    size_t done = 0;
    const bool turn = s_rt_tls_write_turn && (t_rt_stream_sender || buf_len > 16u * 1024u);
    bool want_read = false;
    while (done < buf_len && rt_wait_sendable(sockfd, want_read, deadline)) {
        const size_t left = buf_len - done;
        const size_t piece = left < CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN
                                 ? left
                                 : (size_t)CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN;
        if (turn) {
            (void)xSemaphoreTake(s_rt_tls_write_turn, portMAX_DELAY);
        }
        const ssize_t ret = esp_tls_conn_write(ctx->tls, buf + done, piece);
        if (turn) {
            xSemaphoreGive(s_rt_tls_write_turn);
        }
        want_read = (ret == ESP_TLS_ERR_SSL_WANT_READ);
        if (ret > 0) {
            done += (size_t)ret;
            deadline = esp_timer_get_time() + RT_SEND_STALL_US;
            kvm_blood_mem_svc_io_note((int32_t)sockfd);
        } else if (ret != 0 && ret != ESP_TLS_ERR_SSL_WANT_WRITE && !want_read) {
            break;
        }
    }
    kvm_blood_ws_tx_unlock(slot);
    return done == buf_len ? (int)done : HTTPD_SOCK_ERR_FAIL;
}

static int rt_noted_ssl_recv(httpd_handle_t hd, int sockfd, char *buf, size_t buf_len, int flags)
{
    (void)flags;
    const rt_https_transport_head_t *ctx = httpd_sess_get_transport_ctx(hd, sockfd);
    if (!ctx || !ctx->tls) {
        return HTTPD_SOCK_ERR_FAIL;
    }
    const int ret = (int)esp_tls_conn_read(ctx->tls, buf, buf_len);
    if (ret > 0) {
        kvm_blood_mem_svc_io_note((int32_t)sockfd);
    }
    return ret;
}

static int rt_noted_http_recv(httpd_handle_t hd, int sockfd, char *buf, size_t buf_len, int flags)
{
    (void)hd;
    if (!buf) {
        return HTTPD_SOCK_ERR_INVALID;
    }
    const int ret = (int)recv(sockfd, buf, buf_len, flags);
    if (ret > 0) {
        kvm_blood_mem_svc_io_note((int32_t)sockfd);
        return ret;
    }
    if (ret == 0) {
        return 0;
    }
    switch (errno) {
    case EAGAIN:
    case EINTR:
        return HTTPD_SOCK_ERR_TIMEOUT;
    case EINVAL:
    case EBADF:
    case EFAULT:
    case ENOTSOCK:
        return HTTPD_SOCK_ERR_INVALID;
    default:
        return HTTPD_SOCK_ERR_FAIL;
    }
}

static int rt_locked_http_send(httpd_handle_t hd, int sockfd, const char *buf, size_t buf_len,
                               int flags)
{
    (void)hd;
    const int32_t slot = kvm_blood_ws_tx_lock((int32_t)sockfd);
    const int64_t deadline = esp_timer_get_time() + RT_SEND_STALL_US;
    size_t done = 0;
    while (done < buf_len && esp_timer_get_time() < deadline) {
        const ssize_t ret = send(sockfd, buf + done, buf_len - done, flags);
        if (ret > 0) {
            done += (size_t)ret;
            kvm_blood_mem_svc_io_note((int32_t)sockfd);
        } else if (ret < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            break;
        } else {
            (void)rt_wait_sendable(sockfd, false, deadline);
        }
    }
    kvm_blood_ws_tx_unlock(slot);
    return done == buf_len ? (int)done : HTTPD_SOCK_ERR_FAIL;
}
#endif

void kvm_rt_ws_set_tls_turn_sem(uint64_t sem_h)
{
#ifdef ESP_PLATFORM
    s_rt_tls_write_turn = (SemaphoreHandle_t)(uintptr_t)sem_h;
#else
    (void)sem_h;
#endif
}

void kvm_rt_ws_set_stream_sender(bool on)
{
#ifdef ESP_PLATFORM
    t_rt_stream_sender = on;
#else
    (void)on;
#endif
}

void kvm_rt_ws_sess_prep(uint64_t hd, int32_t sockfd)
{
#ifdef ESP_PLATFORM
    if (sockfd >= 0) {
        const int one = 1;
        (void)setsockopt((int)sockfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
    if (!hd) {
        return;
    }
    httpd_handle_t h = (httpd_handle_t)(uintptr_t)hd;
    size_t n = CONFIG_LWIP_MAX_SOCKETS;
    int fds[CONFIG_LWIP_MAX_SOCKETS];
    if (httpd_get_client_list(h, &n, fds) == ESP_OK) {
        for (size_t i = 0; i < n; i++) {
            if (fds[i] != (int)sockfd &&
                httpd_ws_get_fd_info(h, fds[i]) == HTTPD_WS_CLIENT_WEBSOCKET) {
                (void)httpd_sess_update_lru_counter(h, fds[i]);
            }
        }
    }
#else
    (void)hd;
    (void)sockfd;
#endif
}

void kvm_rt_ws_sess_install_io(uint64_t hd, int32_t sockfd)
{
#ifdef ESP_PLATFORM
    if (!hd || sockfd < 0) {
        return;
    }
    httpd_handle_t h = (httpd_handle_t)(uintptr_t)hd;
    const bool tls = httpd_sess_get_transport_ctx(h, (int)sockfd) != NULL;
    (void)httpd_sess_set_send_override(h, (int)sockfd,
                                       tls ? rt_locked_ssl_send : rt_locked_http_send);
    (void)httpd_sess_set_recv_override(h, (int)sockfd,
                                       tls ? rt_noted_ssl_recv : rt_noted_http_recv);
#else
    (void)hd;
    (void)sockfd;
#endif
}

void kvm_rt_sock_close(int32_t fd)
{
#ifdef ESP_PLATFORM
    if (fd >= 0) {
        close((int)fd);
    }
#else
    (void)fd;
#endif
}

uint32_t kvm_rt_sock_peer_ip(int32_t fd, uint8_t *out, size_t cap)
{
    if (!out || cap == 0) {
        return 0;
    }
    char buf[48];
    snprintf(buf, sizeof(buf), "?");
#ifdef ESP_PLATFORM
    if (fd >= 0) {
        struct sockaddr_storage ss;
        socklen_t len = sizeof(ss);
        if (getpeername((int)fd, (struct sockaddr *)&ss, &len) == 0) {
            if (ss.ss_family == AF_INET) {
                inet_ntop(AF_INET, &((struct sockaddr_in *)&ss)->sin_addr, buf, sizeof(buf));
            } else if (ss.ss_family == AF_INET6) {
                const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)&ss;
                const uint8_t *b = (const uint8_t *)&a6->sin6_addr;
                static const uint8_t v4map[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
                if (memcmp(b, v4map, sizeof(v4map)) == 0) {
                    snprintf(buf, sizeof(buf), "%u.%u.%u.%u", b[12], b[13], b[14], b[15]);
                } else {
                    inet_ntop(AF_INET6, &a6->sin6_addr, buf, sizeof(buf));
                }
            }
        }
    }
#else
    (void)fd;
#endif
    return rt_copy_str(out, cap, buf);
}

int32_t kvm_rt_httpd_ws_send_frame_raw(uint64_t hd, int32_t fd, uint32_t ws_type,
                                       uint64_t data_addr, uint64_t data_len)
{
#ifdef ESP_PLATFORM
    if (!hd || fd < 0) {
        return (int32_t)ESP_FAIL;
    }
    httpd_ws_frame_t frame = {
        .final = true,
        .type = (ws_type == 1u) ? HTTPD_WS_TYPE_TEXT : HTTPD_WS_TYPE_BINARY,
        .payload = (uint8_t *)(uintptr_t)data_addr,
        .len = (size_t)data_len,
    };
    return (int32_t)httpd_ws_send_frame_async((httpd_handle_t)(uintptr_t)hd, (int)fd, &frame);
#else
    (void)hd;
    (void)fd;
    (void)ws_type;
    (void)data_addr;
    (void)data_len;
    return -1;
#endif
}

int32_t kvm_rt_httpd_ws_send_frame_slice(uint64_t hd, int32_t fd, uint32_t ws_type,
                                         const uint8_t *data, size_t data_len)
{
    return kvm_rt_httpd_ws_send_frame_raw(hd, fd, ws_type, (uint64_t)(uintptr_t)data,
                                          (uint64_t)data_len);
}

extern void usb_hid_mouse_rel(uint8_t buttons, int16_t dx, int16_t dy, int8_t wheel, int8_t hwheel);
extern void usb_hid_consumer(uint16_t usage);
extern void usb_hid_release_console(void);
extern uint8_t usb_hid_leds(void);
extern bool capture_source_is_usb(void);

void kvm_rt_usb_mouse_rel(uint8_t btn, int16_t dx, int16_t dy, int8_t wheel, int8_t hwheel)
{
    usb_hid_mouse_rel(btn, dx, dy, wheel, hwheel);
}

void kvm_rt_usb_consumer(uint16_t usage) { usb_hid_consumer(usage); }
void kvm_rt_usb_release_console(void) { usb_hid_release_console(); }
uint8_t kvm_rt_usb_leds(void) { return usb_hid_leds(); }
bool kvm_rt_capture_source_is_usb(void) { return capture_source_is_usb(); }

bool kvm_rt_sock_peek_disconnected(int32_t fd)
{
#ifdef ESP_PLATFORM
    if (fd < 0) {
        return true;
    }
    unsigned char b = 0;
    const int n = (int)recv((int)fd, &b, 1, MSG_DONTWAIT | MSG_PEEK);
    if (n == 0) {
        return true;
    }
    if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
        return true;
    }
    return false;
#else
    (void)fd;
    return true;
#endif
}

int32_t kvm_rt_sock_wait_writable(int32_t fd, uint32_t timeout_ms)
{
#ifdef ESP_PLATFORM
    if (fd < 0) {
        return -1;
    }
    fd_set wfds;
    FD_ZERO(&wfds);
    FD_SET((int)fd, &wfds);
    struct timeval tv = {.tv_sec = (time_t)(timeout_ms / 1000u),
                         .tv_usec = (suseconds_t)((timeout_ms % 1000u) * 1000u)};
    return (int32_t)select((int)fd + 1, NULL, &wfds, NULL, &tv);
#else
    (void)fd;
    (void)timeout_ms;
    return -1;
#endif
}

int32_t kvm_rt_http_stream_begin_hdrs(uint64_t req)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    httpd_resp_set_hdr(r, "Cache-Control", "no-cache, no-store, must-revalidate");
    httpd_resp_set_hdr(r, "Pragma", "no-cache");
    httpd_resp_set_hdr(r, "Expires", "0");
    httpd_resp_set_hdr(r, "X-Accel-Buffering", "no");
    return (int32_t)httpd_resp_set_type(r, "multipart/x-mixed-replace; boundary=frame");
#else
    (void)req;
    return -1;
#endif
}

int32_t kvm_rt_http_send_chunk_raw(uint64_t req, uint64_t data_addr, uint64_t len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)httpd_resp_send_chunk((httpd_req_t *)(uintptr_t)req,
                                          (const char *)(uintptr_t)data_addr, (ssize_t)len);
#else
    (void)req;
    (void)data_addr;
    (void)len;
    return -1;
#endif
}

int32_t kvm_rt_http_send_custom_err(uint64_t req, const uint8_t *status, size_t st_len,
                                    const uint8_t *msg, size_t msg_len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    char stbuf[48], msgbuf[192];
    rt_copy_key(stbuf, sizeof(stbuf), status, st_len);
    rt_copy_key(msgbuf, sizeof(msgbuf), msg, msg_len);
    return (int32_t)httpd_resp_send_custom_err((httpd_req_t *)(uintptr_t)req, stbuf, msgbuf);
#else
    (void)req;
    (void)status;
    (void)st_len;
    (void)msg;
    (void)msg_len;
    return -1;
#endif
}

uint64_t kvm_rt_psram_realloc(uint64_t ptr, uint64_t bytes)
{
#ifdef ESP_PLATFORM
    return (uint64_t)(uintptr_t)heap_caps_realloc((void *)(uintptr_t)ptr, (size_t)bytes,
                                                    MALLOC_CAP_SPIRAM);
#else
    return (uint64_t)(uintptr_t)realloc((void *)(uintptr_t)ptr, (size_t)bytes);
#endif
}

void kvm_rt_sleep_ticks(uint32_t ticks)
{
#ifdef ESP_PLATFORM
    vTaskDelay((TickType_t)ticks);
#else
    kvm_rt_sleep_ms(ticks * 10u);
#endif
}

/* Video frame store bindings (`components/video_pipeline/video_frame.c`). */
typedef struct {
    int slot;
    const uint8_t *data;
    size_t len;
    uint32_t seq;
    int payload;
    bool keyframe;
    int64_t at_us;
    int64_t src_us;
} rt_video_frame_ref_t;

#ifdef ESP_PLATFORM
_Static_assert(sizeof(rt_video_frame_ref_t) == 40 &&
                   offsetof(rt_video_frame_ref_t, slot) == 0 &&
                   offsetof(rt_video_frame_ref_t, data) == 4 &&
                   offsetof(rt_video_frame_ref_t, len) == 8 &&
                   offsetof(rt_video_frame_ref_t, seq) == 12 &&
                   offsetof(rt_video_frame_ref_t, payload) == 16 &&
                   offsetof(rt_video_frame_ref_t, keyframe) == 20 &&
                   offsetof(rt_video_frame_ref_t, at_us) == 24 &&
                   offsetof(rt_video_frame_ref_t, src_us) == 32,
               "rt_video_frame_ref_t must match video_frame_ref_t on RV32");
#endif

extern bool video_frame_store_ready(void);
extern uint32_t video_frame_seq(void);
extern bool video_frame_wait_new(uint32_t seen, uint32_t timeout_ms);
extern bool video_frame_acquire(rt_video_frame_ref_t *out);
extern void video_frame_release(const rt_video_frame_ref_t *ref);
extern void video_frame_viewer_enter(void);
extern void video_frame_viewer_leave(void);
extern void video_frame_watch(int kind, int delta);
extern void video_frame_request_keyframe(void);
extern void video_frame_request_repair_keyframe(void);
extern void video_frame_set_demand_cb(bool (*cb)(int64_t));
extern void capture_link_miss(void);
extern void capture_status_add_sent(uint32_t send_us, uint32_t total_us);

bool kvm_rt_vf_store_ready(void) { return video_frame_store_ready(); }
uint32_t kvm_rt_vf_seq(void) { return video_frame_seq(); }
bool kvm_rt_vf_wait_new(uint32_t seen, uint32_t timeout_ms)
{
    return video_frame_wait_new(seen, timeout_ms);
}

bool kvm_rt_vf_acquire(uint64_t *out_u64, size_t u64_len, int64_t *out_i64, size_t i64_len)
{
    if (out_u64 && u64_len >= 6) {
        memset(out_u64, 0, 6 * sizeof(uint64_t));
    }
    if (out_i64 && i64_len >= 2) {
        out_i64[0] = 0;
        out_i64[1] = 0;
    }
    rt_video_frame_ref_t f = {0};
    if (!video_frame_acquire(&f)) {
        return false;
    }
    if (out_u64 && u64_len >= 6) {
        out_u64[0] = (uint64_t)(uint32_t)f.slot;
        out_u64[1] = (uint64_t)(uintptr_t)f.data;
        out_u64[2] = (uint64_t)f.len;
        out_u64[3] = (uint64_t)f.seq;
        out_u64[4] = (uint64_t)(uint32_t)f.payload;
        out_u64[5] = f.keyframe ? 1u : 0u;
    }
    if (out_i64 && i64_len >= 2) {
        out_i64[0] = f.at_us;
        out_i64[1] = f.src_us;
    }
    return true;
}

void kvm_rt_vf_release(int32_t slot)
{
    rt_video_frame_ref_t r = {0};
    r.slot = (int)slot;
    video_frame_release(&r);
}

void kvm_rt_vf_viewer_enter(void) { video_frame_viewer_enter(); }
void kvm_rt_vf_viewer_leave(void) { video_frame_viewer_leave(); }
void kvm_rt_vf_watch(int32_t watcher, int32_t delta) { video_frame_watch((int)watcher, (int)delta); }
void kvm_rt_vf_req_keyframe(void) { video_frame_request_keyframe(); }
void kvm_rt_vf_req_repair_keyframe(void) { video_frame_request_repair_keyframe(); }

void kvm_rt_vf_set_demand_cb(uint64_t fn_addr)
{
    video_frame_set_demand_cb((bool (*)(int64_t))(uintptr_t)fn_addr);
}

void kvm_rt_capture_link_miss(void) { capture_link_miss(); }
void kvm_rt_capture_status_add_sent(uint32_t send_us, uint32_t total_us)
{
    capture_status_add_sent(send_us, total_us);
}

/* TLS identity / mbedTLS crypto & raw NVS string helpers. */
bool kvm_rt_efuse_mac(uint8_t *dst6, size_t len)
{
    if (!dst6 || len < 6) {
        return false;
    }
    memset(dst6, 0, 6);
#ifdef ESP_PLATFORM
    return esp_efuse_mac_get_default(dst6) == ESP_OK;
#else
    return false;
#endif
}

bool kvm_rt_parse_ip6(const uint8_t *s, size_t len, uint8_t *out16, size_t out_len)
{
    if (!s || len == 0 || !out16 || out_len < 16) {
        return false;
    }
    char buf[64];
    size_t n = 0;
    while (n < len && s[n] != 0) {
        if (s[n] == '%' || n + 1 >= sizeof(buf)) {
            return false;
        }
        buf[n] = (char)s[n];
        n++;
    }
    if (n == 0) {
        return false;
    }
    buf[n] = '\0';
    return inet_pton(AF_INET6, buf, out16) == 1;
}

int32_t kvm_rt_nvs_get_str_raw(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                               uint64_t dst_addr, uint32_t dst_cap, uint32_t *out_written,
                               size_t ow_len)
{
    if (out_written && ow_len > 0) {
        out_written[0] = 0;
    }
    if (!dst_addr || dst_cap == 0) {
        return 0x102;
    }
    return kvm_rt_nvs_get_str(ns, ns_len, key, key_len, (uint8_t *)(uintptr_t)dst_addr,
                              (size_t)dst_cap, out_written, ow_len);
}

int32_t kvm_rt_nvs_set_str_raw(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                               uint64_t src_addr)
{
    if (!src_addr) {
        return 0x102;
    }
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    err = nvs_set_str(h, kbuf, (const char *)(uintptr_t)src_addr);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return (int32_t)err;
#else
    const char *s = (const char *)(uintptr_t)src_addr;
    return kvm_rt_nvs_set_str(ns, ns_len, key, key_len, (const uint8_t *)s, strlen(s));
#endif
}

int32_t kvm_rt_nvs_str_len(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len)
{
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    if (nvs_open(nbuf, NVS_READONLY, &h) != ESP_OK) {
        return -1;
    }
    size_t len = 0;
    esp_err_t err = nvs_get_str(h, kbuf, NULL, &len);
    nvs_close(h);
    return err == ESP_OK ? (int32_t)len : -1;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    return -1;
#endif
}

#ifdef ESP_PLATFORM
#define RT_TLS_VALID_FROM "20200101000000"
#define RT_TLS_VALID_TO "20500101000000"

static esp_err_t rt_tls_gen_key(mbedtls_pk_context *key, char *pem, size_t pem_len)
{
    if (psa_crypto_init() != PSA_SUCCESS) {
        return ESP_FAIL;
    }
    mbedtls_svc_key_id_t key_id = MBEDTLS_SVC_KEY_ID_INIT;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_SIGN_MESSAGE |
                                       PSA_KEY_USAGE_EXPORT);
    if (psa_generate_key(&attr, &key_id) != PSA_SUCCESS) {
        return ESP_FAIL;
    }
    esp_err_t res = ESP_FAIL;
    if (mbedtls_pk_copy_from_psa(key_id, key) == 0 &&
        mbedtls_pk_write_key_pem(key, (unsigned char *)pem, pem_len) == 0) {
        res = ESP_OK;
    }
    (void)psa_destroy_key(key_id);
    return res;
}

static void rt_tls_random_serial(unsigned char serial[16])
{
    esp_fill_random(serial, 16);
    serial[0] &= 0x7f;
    if (serial[0] == 0x00) {
        serial[0] = 0x01;
    }
}

static __attribute__((noinline)) bool rt_tls_signs_for(mbedtls_pk_context *key,
                                                       mbedtls_pk_context *cert_pk)
{
    unsigned char hash[32];
    memset(hash, 0x5a, sizeof(hash));
    unsigned char sig[MBEDTLS_PK_SIGNATURE_MAX_SIZE];
    size_t sig_len = 0;
    if (mbedtls_pk_sign(key, MBEDTLS_MD_SHA256, hash, sizeof(hash), sig, sizeof(sig), &sig_len) !=
        0) {
        return false;
    }
    return mbedtls_pk_verify(cert_pk, MBEDTLS_MD_SHA256, hash, sizeof(hash), sig, sig_len) == 0;
}
#endif

int32_t kvm_rt_tls_gen_ca_raw(uint64_t subject_addr, uint64_t cert_out_addr, uint32_t cert_cap,
                              uint64_t key_out_addr, uint32_t key_cap)
{
#ifdef ESP_PLATFORM
    if (!subject_addr || !cert_out_addr || !key_out_addr || cert_cap == 0 || key_cap == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    const char *subj = (const char *)(uintptr_t)subject_addr;
    char *cert_pem = (char *)(uintptr_t)cert_out_addr;
    char *key_pem = (char *)(uintptr_t)key_out_addr;
    esp_err_t res = ESP_FAIL;
    mbedtls_pk_context key;
    mbedtls_x509write_cert crt;
    mbedtls_pk_init(&key);
    mbedtls_x509write_crt_init(&crt);
    if (rt_tls_gen_key(&key, key_pem, (size_t)key_cap) != ESP_OK) {
        goto done;
    }
    unsigned char serial[16];
    rt_tls_random_serial(serial);
    mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&crt, &key);
    mbedtls_x509write_crt_set_issuer_key(&crt, &key);
    if (mbedtls_x509write_crt_set_subject_name(&crt, subj) != 0 ||
        mbedtls_x509write_crt_set_issuer_name(&crt, subj) != 0 ||
        mbedtls_x509write_crt_set_serial_raw(&crt, serial, sizeof(serial)) != 0 ||
        mbedtls_x509write_crt_set_validity(&crt, RT_TLS_VALID_FROM, RT_TLS_VALID_TO) != 0 ||
        mbedtls_x509write_crt_set_basic_constraints(&crt, 1, 0) != 0 ||
        mbedtls_x509write_crt_set_key_usage(&crt, MBEDTLS_X509_KU_KEY_CERT_SIGN |
                                                      MBEDTLS_X509_KU_CRL_SIGN) != 0 ||
        mbedtls_x509write_crt_set_subject_key_identifier(&crt) != 0 ||
        mbedtls_x509write_crt_set_authority_key_identifier(&crt) != 0) {
        ESP_LOGE("tls", "CA fields rejected");
        goto done;
    }
    int written = mbedtls_x509write_crt_pem(&crt, (unsigned char *)cert_pem, (size_t)cert_cap);
    if (written != 0) {
        ESP_LOGE("tls", "CA PEM write failed (-0x%04x)", -written);
        goto done;
    }
    res = ESP_OK;
done:
    mbedtls_x509write_crt_free(&crt);
    mbedtls_pk_free(&key);
    return (int32_t)res;
#else
    (void)subject_addr;
    (void)cert_out_addr;
    (void)cert_cap;
    (void)key_out_addr;
    (void)key_cap;
    return -1;
#endif
}

int32_t kvm_rt_tls_gen_leaf_raw(uint64_t ca_key_addr, uint64_t subject_addr, uint64_t issuer_addr,
                                uint64_t san_dns_addr, uint32_t dns_len, uint64_t san_ip_addr,
                                uint32_t ip_len, uint64_t cert_out_addr, uint32_t cert_cap,
                                uint64_t key_out_addr, uint32_t key_cap)
{
#ifdef ESP_PLATFORM
    if (!ca_key_addr || !subject_addr || !issuer_addr || !cert_out_addr || !key_out_addr ||
        cert_cap == 0 || key_cap == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    const char *ca_key_pem = (const char *)(uintptr_t)ca_key_addr;
    const char *subj = (const char *)(uintptr_t)subject_addr;
    const char *iss = (const char *)(uintptr_t)issuer_addr;
    const uint8_t *san_dns_flat = (const uint8_t *)(uintptr_t)san_dns_addr;
    const uint8_t *san_ip_flat = (const uint8_t *)(uintptr_t)san_ip_addr;
    char *cert_pem = (char *)(uintptr_t)cert_out_addr;
    char *key_pem = (char *)(uintptr_t)key_out_addr;

    esp_err_t res = ESP_FAIL;
    mbedtls_pk_context ca_key;
    mbedtls_pk_context key;
    mbedtls_x509write_cert crt;
    mbedtls_pk_init(&ca_key);
    mbedtls_pk_init(&key);
    mbedtls_x509write_crt_init(&crt);

    if (mbedtls_pk_parse_key(&ca_key, (const unsigned char *)ca_key_pem, strlen(ca_key_pem) + 1,
                             NULL, 0) != 0) {
        ESP_LOGE("tls", "CA key could not be parsed");
        goto done;
    }
    if (rt_tls_gen_key(&key, key_pem, (size_t)key_cap) != ESP_OK) {
        goto done;
    }

    mbedtls_x509_san_list nodes[12];
    memset(nodes, 0, sizeof(nodes));
    size_t n_nodes = 0;
    mbedtls_x509_san_list *san_head = NULL;

    /* DNS entries: NUL-terminated strings packed in san_dns_flat. */
    if (san_dns_flat && dns_len > 0) {
        size_t p = 0;
        while (p < dns_len && n_nodes < 12) {
            size_t s0 = p;
            while (p < dns_len && san_dns_flat[p] != 0) {
                p++;
            }
            if (p > s0) {
                nodes[n_nodes].node.type = MBEDTLS_X509_SAN_DNS_NAME;
                nodes[n_nodes].node.san.unstructured_name.p = (unsigned char *)(san_dns_flat + s0);
                nodes[n_nodes].node.san.unstructured_name.len = p - s0;
                nodes[n_nodes].next = san_head;
                san_head = &nodes[n_nodes];
                n_nodes++;
            }
            if (p < dns_len) {
                p++;
            }
        }
    }

    /* IP entries: packed (len: u8, bytes[len]) where len is 4 or 16. */
    if (san_ip_flat && ip_len > 0) {
        size_t p = 0;
        while (p < ip_len && n_nodes < 12) {
            const size_t elen = san_ip_flat[p++];
            if ((elen == 4u || elen == 16u) && p + elen <= ip_len) {
                nodes[n_nodes].node.type = MBEDTLS_X509_SAN_IP_ADDRESS;
                nodes[n_nodes].node.san.unstructured_name.p = (unsigned char *)(san_ip_flat + p);
                nodes[n_nodes].node.san.unstructured_name.len = elen;
                nodes[n_nodes].next = san_head;
                san_head = &nodes[n_nodes];
                n_nodes++;
                p += elen;
            } else {
                break;
            }
        }
    }

    mbedtls_asn1_sequence eku = {
        .buf = {.tag = MBEDTLS_ASN1_OID,
                .p = (unsigned char *)MBEDTLS_OID_SERVER_AUTH,
                .len = MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH)},
        .next = NULL,
    };

    unsigned char serial[16];
    rt_tls_random_serial(serial);
    mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&crt, &key);
    mbedtls_x509write_crt_set_issuer_key(&crt, &ca_key);
    if (mbedtls_x509write_crt_set_subject_name(&crt, subj) != 0 ||
        mbedtls_x509write_crt_set_issuer_name(&crt, iss) != 0 ||
        mbedtls_x509write_crt_set_serial_raw(&crt, serial, sizeof(serial)) != 0 ||
        mbedtls_x509write_crt_set_validity(&crt, RT_TLS_VALID_FROM, RT_TLS_VALID_TO) != 0 ||
        mbedtls_x509write_crt_set_basic_constraints(&crt, 0, -1) != 0 ||
        mbedtls_x509write_crt_set_key_usage(&crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE |
                                                      MBEDTLS_X509_KU_KEY_AGREEMENT) != 0 ||
        mbedtls_x509write_crt_set_ext_key_usage(&crt, &eku) != 0 ||
        (san_head && mbedtls_x509write_crt_set_subject_alternative_name(&crt, san_head) != 0) ||
        mbedtls_x509write_crt_set_subject_key_identifier(&crt) != 0 ||
        mbedtls_x509write_crt_set_authority_key_identifier(&crt) != 0) {
        ESP_LOGE("tls", "leaf fields rejected");
        goto done;
    }
    int written = mbedtls_x509write_crt_pem(&crt, (unsigned char *)cert_pem, (size_t)cert_cap);
    if (written != 0) {
        ESP_LOGE("tls", "leaf PEM write failed (-0x%04x)", -written);
        goto done;
    }
    res = ESP_OK;
done:
    mbedtls_x509write_crt_free(&crt);
    mbedtls_pk_free(&key);
    mbedtls_pk_free(&ca_key);
    return (int32_t)res;
#else
    (void)ca_key_addr;
    (void)subject_addr;
    (void)issuer_addr;
    (void)san_dns_addr;
    (void)dns_len;
    (void)san_ip_addr;
    (void)ip_len;
    (void)cert_out_addr;
    (void)cert_cap;
    (void)key_out_addr;
    (void)key_cap;
    return -1;
#endif
}

int32_t kvm_rt_tls_validate_pair_raw(uint64_t cert_addr, uint64_t key_addr, uint64_t norm_out_addr,
                                     uint32_t norm_cap, uint64_t err_out_addr, uint32_t err_cap)
{
    char *err = (err_out_addr && err_cap > 0) ? (char *)(uintptr_t)err_out_addr : NULL;
    if (err) {
        err[0] = '\0';
    }
#ifdef ESP_PLATFORM
    if (!cert_addr || !key_addr) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    const char *cert_pem = (const char *)(uintptr_t)cert_addr;
    const char *key_pem = (const char *)(uintptr_t)key_addr;

    mbedtls_x509_crt crt;
    mbedtls_pk_context key;
    mbedtls_x509_crt_init(&crt);
    mbedtls_pk_init(&key);
    esp_err_t res = ESP_ERR_INVALID_ARG;

    if (mbedtls_x509_crt_parse(&crt, (const unsigned char *)cert_pem, strlen(cert_pem) + 1) != 0) {
        if (err) {
            snprintf(err, err_cap, "the certificate could not be parsed (is it PEM?)");
        }
        goto done;
    }
    int rc = mbedtls_pk_parse_key(&key, (const unsigned char *)key_pem, strlen(key_pem) + 1, NULL,
                                  0);
    if (rc != 0) {
        if (err) {
            snprintf(err, err_cap,
                     "the private key could not be parsed (an unencrypted PEM key?) [-0x%04x]",
                     (unsigned)-rc);
        }
        goto done;
    }
    rc = mbedtls_pk_check_pair(&crt.pk, &key);
    if (rc != 0 && !rt_tls_signs_for(&key, &crt.pk)) {
        if (err) {
            snprintf(err, err_cap, "the private key does not match the certificate [-0x%04x, %u bits]",
                     (unsigned)-rc, (unsigned)mbedtls_pk_get_bitlen(&key));
        }
        ESP_LOGW("tls", "check_pair: -0x%04x; cert %u bits, key %u bits", (unsigned)-rc,
                 (unsigned)mbedtls_pk_get_bitlen(&crt.pk), (unsigned)mbedtls_pk_get_bitlen(&key));
        goto done;
    }
    if (norm_out_addr && norm_cap > 0) {
        if (mbedtls_pk_write_key_pem(&key, (unsigned char *)(uintptr_t)norm_out_addr,
                                     (size_t)norm_cap) != 0) {
            if (err) {
                snprintf(err, err_cap, "out of memory rewriting the private key");
            }
            goto done;
        }
    }
    res = ESP_OK;
done:
    mbedtls_pk_free(&key);
    mbedtls_x509_crt_free(&crt);
    return (int32_t)res;
#else
    (void)cert_addr;
    (void)key_addr;
    (void)norm_out_addr;
    (void)norm_cap;
    return -1;
#endif
}

/* ---- Wave 3E-2: Auth NVS/HTTP/QR/Reset-button primitives ----------------- */

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_get_u64(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                            size_t key_len, uint64_t *out, size_t out_len)
{
    if (out && out_len > 0) {
        out[0] = 0;
    }
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READONLY, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    uint64_t val = 0;
    err = nvs_get_u64(h, kbuf, &val);
    nvs_close(h);
    if (err == ESP_OK && out && out_len > 0) {
        out[0] = val;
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

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_set_u64(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                            size_t key_len, uint64_t val)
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
    err = nvs_set_u64(h, kbuf, val);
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

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_blob_len(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                             size_t key_len)
{
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    if (nvs_open(nbuf, NVS_READONLY, &h) != ESP_OK) {
        return -1;
    }
    size_t len = 0;
    esp_err_t err = nvs_get_blob(h, kbuf, NULL, &len);
    nvs_close(h);
    return err == ESP_OK ? (int32_t)len : -1;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    return -1;
#endif
}

int32_t kvm_rt_http_req_method(uint64_t req)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return -1;
    }
    const httpd_req_t *r = (const httpd_req_t *)(uintptr_t)req;
    if (r->method == HTTP_GET) {
        return 0;
    }
    if (r->method == HTTP_POST) {
        return 1;
    }
    if (r->method == HTTP_PUT) {
        return 2;
    }
    if (r->method == HTTP_DELETE) {
        return 3;
    }
    return -1;
#else
    (void)req;
    return -1;
#endif
}

uint32_t kvm_rt_http_req_uri(uint64_t req, uint8_t *out, size_t cap)
{
    if (!out || cap == 0) {
        return 0;
    }
    out[0] = 0;
#ifdef ESP_PLATFORM
    if (!req) {
        return 0;
    }
    const httpd_req_t *r = (const httpd_req_t *)(uintptr_t)req;
    return rt_copy_str(out, cap, r->uri);
#else
    (void)req;
    return 0;
#endif
}

#ifdef ESP_PLATFORM
static void rt_http_set_sec_headers(httpd_req_t *req)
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
#endif

int32_t kvm_rt_http_send_sec_resp_raw(uint64_t req, const uint8_t *status, size_t st_len,
                                      const uint8_t *h1k, size_t h1k_len, const uint8_t *h1v,
                                      size_t h1v_len, uint64_t body_addr, uint64_t body_len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    char stbuf[48], k1[32], v1[256];
    v1[0] = '\0';
    httpd_resp_set_type(r, "application/json");
    if (status && st_len > 0) {
        rt_copy_key(stbuf, sizeof(stbuf), status, st_len);
        httpd_resp_set_status(r, stbuf);
    }
    esp_err_t herr = httpd_resp_set_hdr(r, "Cache-Control", "no-store");
    rt_http_set_sec_headers(r);
    if (herr == ESP_OK && h1k && h1k_len > 0 && h1v && h1v_len > 0) {
        rt_copy_key(k1, sizeof(k1), h1k, h1k_len);
        rt_copy_key(v1, sizeof(v1), h1v, h1v_len);
        herr = httpd_resp_set_hdr(r, k1, v1);
    }
    esp_err_t rc;
    if (herr != ESP_OK) {
        ESP_LOGE("kvm_rt", "sec resp header overflow (%d)", (int)herr);
        rc = httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, "header limit");
    } else {
        const char *p = (body_addr && body_len > 0) ? (const char *)(uintptr_t)body_addr : NULL;
        rc = httpd_resp_send(r, p, p ? (ssize_t)body_len : 0);
    }
    mbedtls_platform_zeroize(v1, sizeof(v1));
    return (int32_t)rc;
#else
    (void)req;
    (void)status;
    (void)st_len;
    (void)h1k;
    (void)h1k_len;
    (void)h1v;
    (void)h1v_len;
    (void)body_addr;
    (void)body_len;
    return 0;
#endif
}

int32_t kvm_rt_http_send_sec_resp(uint64_t req, const uint8_t *status, size_t st_len,
                                  const uint8_t *h1k, size_t h1k_len, const uint8_t *h1v,
                                  size_t h1v_len, const uint8_t *body, size_t body_len)
{
    return kvm_rt_http_send_sec_resp_raw(req, status, st_len, h1k, h1k_len, h1v, h1v_len,
                                         (uint64_t)(uintptr_t)body, (uint64_t)body_len);
}

int32_t kvm_rt_http_send_redirect_cookies(uint64_t req, const uint8_t *status, size_t st_len,
                                          const uint8_t *loc, size_t loc_len, const uint8_t *c1,
                                          size_t c1_len, const uint8_t *c2, size_t c2_len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    char stbuf[48], locbuf[192], ck1[256], ck2[160];
    ck1[0] = '\0';
    ck2[0] = '\0';
    rt_copy_key(stbuf, sizeof(stbuf), status, st_len);
    rt_copy_key(locbuf, sizeof(locbuf), loc, loc_len);
    httpd_resp_set_status(r, stbuf);
    esp_err_t herr = httpd_resp_set_hdr(r, "Cache-Control", "no-store");
    if (herr == ESP_OK && c1 && c1_len > 0) {
        rt_copy_key(ck1, sizeof(ck1), c1, c1_len);
        herr = httpd_resp_set_hdr(r, "Set-Cookie", ck1);
    }
    if (herr == ESP_OK && c2 && c2_len > 0) {
        rt_copy_key(ck2, sizeof(ck2), c2, c2_len);
        herr = httpd_resp_set_hdr(r, "Set-Cookie", ck2);
    }
    if (herr == ESP_OK) {
        herr = httpd_resp_set_hdr(r, "Location", locbuf);
    }
    esp_err_t rc;
    if (herr != ESP_OK) {
        ESP_LOGE("kvm_rt", "redirect header overflow (%d)", (int)herr);
        rc = httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, "header limit");
    } else {
        rc = httpd_resp_send(r, NULL, 0);
    }
    mbedtls_platform_zeroize(ck1, sizeof(ck1));
    mbedtls_platform_zeroize(ck2, sizeof(ck2));
    return (int32_t)rc;
#else
    (void)req;
    (void)status;
    (void)st_len;
    (void)loc;
    (void)loc_len;
    (void)c1;
    (void)c1_len;
    (void)c2;
    (void)c2_len;
    return 0;
#endif
}

#ifdef ESP_PLATFORM
typedef struct {
    char *out;
    size_t cap;
    int size;
} rt_qr_out_t;

static void rt_qr_collect(esp_qrcode_handle_t qr, void *user)
{
    rt_qr_out_t *q = (rt_qr_out_t *)user;
    q->size = esp_qrcode_get_size(qr);
    size_t o = 0;
    for (int y = 0; y < q->size; y++) {
        for (int x = 0; x < q->size && o + 1 < q->cap; x++) {
            q->out[o++] = esp_qrcode_get_module(qr, x, y) ? '1' : '0';
        }
    }
    q->out[o] = '\0';
}
#endif

bool kvm_rt_qrcode_generate_raw(const uint8_t *uri, size_t uri_len, uint64_t out_addr,
                                uint32_t out_cap, int32_t *out_size, size_t os_len)
{
    if (out_size && os_len > 0) {
        out_size[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!uri || uri_len == 0 || !out_addr || out_cap == 0) {
        return false;
    }
    char ubuf[256];
    rt_copy_key(ubuf, sizeof(ubuf), uri, uri_len);
    char *dst = (char *)(uintptr_t)out_addr;
    dst[0] = '\0';
    rt_qr_out_t q = {.out = dst, .cap = (size_t)out_cap, .size = 0};
    esp_qrcode_config_t cfg = ESP_QRCODE_CONFIG_DEFAULT();
    cfg.display_func_with_cb = rt_qr_collect;
    cfg.user_data = &q;
    /* espressif__qrcode logs the raw input string at ESP_LOG_INFO ("QRCODE"),
     * which would leak the plaintext otpauth:// TOTP secret to UART and /api/v1/system/log. */
    const esp_log_level_t prev_lvl = esp_log_level_get("QRCODE");
    esp_log_level_set("QRCODE", ESP_LOG_NONE);
    const esp_err_t err = esp_qrcode_generate(&cfg, ubuf);
    esp_log_level_set("QRCODE", prev_lvl);
    mbedtls_platform_zeroize(ubuf, sizeof(ubuf));
    if (out_size && os_len > 0) {
        out_size[0] = (int32_t)q.size;
    }
    return err == ESP_OK;
#else
    (void)uri;
    (void)uri_len;
    (void)out_addr;
    (void)out_cap;
    return false;
#endif
}

int32_t kvm_rt_board_button_gpio(void)
{
#ifdef ESP_PLATFORM
    return (int32_t)CONFIG_KVM_BUTTON_GPIO;
#else
    return -1;
#endif
}

void kvm_rt_call_reset_ui(uint64_t cb_addr, int32_t pct, const uint8_t *done_msg, size_t done_len)
{
    if (!cb_addr) {
        return;
    }
    void (*fn)(int, const char *) = (void (*)(int, const char *))(uintptr_t)cb_addr;
    if (done_msg && done_len > 0) {
        char buf[64];
        rt_copy_key(buf, sizeof(buf), done_msg, done_len);
        fn((int)pct, buf);
    } else {
        fn((int)pct, NULL);
    }
}

/* ---- Boot / RTC_NOINIT / IDF hardware bringup primitives ----------------- */
#ifdef ESP_PLATFORM
_Static_assert(ESP_RST_POWERON == 1 && ESP_RST_EXT == 2 && ESP_RST_SW == 3 &&
                   ESP_RST_PANIC == 4 && ESP_RST_INT_WDT == 5 && ESP_RST_TASK_WDT == 6 &&
                   ESP_RST_WDT == 7 && ESP_RST_DEEPSLEEP == 8 && ESP_RST_BROWNOUT == 9 &&
                   ESP_RST_SDIO == 10,
               "esp_reset_reason_t ordinals must match blood/kvm_fw/boot.blood");
_Static_assert(ESP_OTA_IMG_NEW == 0 && ESP_OTA_IMG_PENDING_VERIFY == 1 &&
                   ESP_OTA_IMG_VALID == 2 && ESP_OTA_IMG_INVALID == 3 &&
                   ESP_OTA_IMG_ABORTED == 4,
               "esp_ota_img_states_t ordinals must match blood/kvm_fw/boot.blood");

#define RT_BOOT_STAGE_MAGIC 0x42533031u
static RTC_NOINIT_ATTR struct {
    uint32_t magic;
    uint32_t stage;
} s_rt_boot_stage;

static RTC_NOINIT_ATTR struct {
    uint32_t magic;
    uint8_t tries;
    uint8_t swapped;
} s_rt_boot_guard;

extern void kvm_log_init(void);
extern void kvm_log_start_tail(void);
extern esp_err_t capture_i2c_bus_init(void);
extern void *capture_i2c_bus(void);
extern void capture_reserve_early(void);
extern void capture_start(void);
extern void capture_status_get_flat(uint32_t *out, size_t len);
typedef bool (*rt_ip4_id_cb_t)(const char *ip, int link);
extern void kvm_net_set_ip4_identity_cb(rt_ip4_id_cb_t cb);
extern esp_err_t ethernet_init(void);
extern void video_frame_store_init(void);
typedef void (*rt_hid_screen_fn_t)(uint16_t *w, uint16_t *h);
extern void usb_hid_set_screen_fn(rt_hid_screen_fn_t fn);
typedef void (*rt_hid_led_cb_t)(uint8_t leds, void *user);
extern void usb_hid_set_led_callback(rt_hid_led_cb_t cb, void *user);
extern esp_err_t usb_hid_init(void);

extern const char next_html_gz_start[] asm("_binary_next_html_gz_start");
extern const char next_html_gz_end[] asm("_binary_next_html_gz_end");
extern const char next_wasm_gz_start[] asm("_binary_next_wasm_gz_start");
extern const char next_wasm_gz_end[] asm("_binary_next_wasm_gz_end");
extern const char favicon_ico_start[] asm("_binary_favicon_ico_start");
extern const char favicon_ico_end[] asm("_binary_favicon_ico_end");
extern const char manifest_start[] asm("_binary_manifest_webmanifest_start");
extern const char manifest_end[] asm("_binary_manifest_webmanifest_end");
extern const char sw_js_start[] asm("_binary_sw_js_start");
extern const char sw_js_end[] asm("_binary_sw_js_end");
extern const char icon_192_start[] asm("_binary_icon_192_png_start");
extern const char icon_192_end[] asm("_binary_icon_192_png_end");
extern const char icon_512_start[] asm("_binary_icon_512_png_start");
extern const char icon_512_end[] asm("_binary_icon_512_png_end");

static esp_err_t rt_httpd_blood_handler(httpd_req_t *req)
{
    return (esp_err_t)kvm_blood_http_dispatch((uint32_t)(uintptr_t)req->user_ctx,
                                              (uint64_t)(uintptr_t)req);
}

static esp_err_t rt_httpd_blood_pre_handshake(httpd_req_t *req)
{
    return (esp_err_t)kvm_blood_ws_pre_handshake((uint64_t)(uintptr_t)req);
}

static esp_err_t rt_httpd_blood_err_handler(httpd_req_t *req, httpd_err_code_t err)
{
    return (esp_err_t)kvm_blood_http_err_handler((uint64_t)(uintptr_t)req, (int32_t)err);
}

static esp_err_t rt_httpd_blood_redirect_handler(httpd_req_t *req, httpd_err_code_t err)
{
    (void)err;
    return (esp_err_t)kvm_blood_http_redirect_handler((uint64_t)(uintptr_t)req);
}

static esp_err_t rt_httpd_blood_sess_open(httpd_handle_t hd, int sockfd)
{
    return (esp_err_t)kvm_blood_ws_sess_open((uint64_t)(uintptr_t)hd, (int32_t)sockfd);
}

static void rt_httpd_blood_sess_close(httpd_handle_t hd, int sockfd)
{
    kvm_blood_ws_sess_close((uint64_t)(uintptr_t)hd, (int32_t)sockfd);
}

static int rt_httpd_tls_hello_cb(mbedtls_ssl_context *ssl)
{
    (void)ssl;
    return kvm_blood_tls_svc_hello() ? 0 : MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE;
}

static void rt_httpd_tls_session_cb(esp_https_server_user_cb_arg_t *arg)
{
    if (!arg || (arg->user_cb_state != HTTPD_SSL_USER_CB_SESS_CREATE &&
                 arg->user_cb_state != HTTPD_SSL_USER_CB_SESS_ERROR)) {
        return;
    }
    kvm_blood_tls_svc_session();
}

static void rt_httpd_on_hid_leds(uint8_t leds, void *user)
{
    (void)user;
    kvm_blood_ws_on_hid_leds(leds);
}

static bool rt_boot_ip4_identity_cb(const char *ip, int link)
{
    const char *s = ip ? ip : "";
    return kvm_blood_tls_set_ip4((const uint8_t *)s, strlen(s), (int32_t)link);
}

static void rt_boot_hid_screen_size(uint16_t *w, uint16_t *h)
{
    uint32_t st[7] = {0};
    capture_status_get_flat(st, 7);
    *w = st[0] ? (uint16_t)st[1] : 0;
    *h = st[0] ? (uint16_t)st[2] : 0;
}
#endif

uint32_t kvm_rt_boot_stage_get(void)
{
#ifdef ESP_PLATFORM
    return (s_rt_boot_stage.magic == RT_BOOT_STAGE_MAGIC) ? s_rt_boot_stage.stage : 0u;
#else
    return 0u;
#endif
}

void kvm_rt_boot_stage_set(uint32_t stage)
{
#ifdef ESP_PLATFORM
    s_rt_boot_stage.magic = RT_BOOT_STAGE_MAGIC;
    s_rt_boot_stage.stage = stage;
#else
    (void)stage;
#endif
}

void kvm_rt_boot_guard_read(uint32_t *state, size_t len)
{
    if (!state || len < 3) {
        return;
    }
#ifdef ESP_PLATFORM
    state[0] = s_rt_boot_guard.magic;
    state[1] = s_rt_boot_guard.tries;
    state[2] = s_rt_boot_guard.swapped;
#else
    state[0] = 0;
    state[1] = 0;
    state[2] = 0;
#endif
}

void kvm_rt_boot_guard_write(uint32_t magic, uint8_t tries, uint8_t swapped)
{
#ifdef ESP_PLATFORM
    s_rt_boot_guard.magic = magic;
    s_rt_boot_guard.tries = tries;
    s_rt_boot_guard.swapped = swapped;
#else
    (void)magic;
    (void)tries;
    (void)swapped;
#endif
}

void kvm_rt_boot_log_init(int32_t *out_info, size_t info_len, uint8_t *out_part, size_t part_cap,
                          uint8_t *out_reason, size_t reason_cap)
{
    if (out_info) {
        for (size_t i = 0; i < info_len; i++) {
            out_info[i] = 0;
        }
    }
    if (out_part && part_cap > 0) {
        out_part[0] = 0;
    }
    if (out_reason && reason_cap > 0) {
        out_reason[0] = 0;
    }
#ifdef ESP_PLATFORM
    kvm_log_init();
    kvm_log_start_tail();
    const esp_reset_reason_t rst = esp_reset_reason();
    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t state = ESP_OTA_IMG_UNDEFINED;
    int32_t st_code = -1;
    if (running && esp_ota_get_state_partition(running, &state) == ESP_OK) {
        st_code = (int32_t)state;
    }
    if (running) {
        (void)rt_copy_str(out_part, part_cap, running->label);
    }
    int32_t dump_ok = 0;
    int32_t dump_size = 0;
#if CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH
    if (esp_core_dump_image_check() == ESP_OK) {
        size_t addr = 0, size = 0;
        esp_core_dump_image_get(&addr, &size);
        char reason[64] = "";
        if (esp_core_dump_get_panic_reason(reason, sizeof(reason)) == ESP_OK) {
            (void)rt_copy_str(out_reason, reason_cap, reason);
        }
        dump_ok = 1;
        dump_size = (int32_t)size;
    }
#endif
    if (out_info && info_len >= 5) {
        out_info[0] = (int32_t)rst;
        out_info[1] = (int32_t)esp_rom_get_reset_reason(0);
        out_info[2] = st_code;
        out_info[3] = dump_ok;
        out_info[4] = dump_size;
    }
#endif
}

int32_t kvm_rt_boot_nvs_init(void)
{
#ifdef ESP_PLATFORM
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        err = nvs_flash_erase();
        if (err == ESP_OK) {
            err = nvs_flash_init();
        }
    }
    return (int32_t)err;
#else
    return 0;
#endif
}

void kvm_rt_boot_kcfg_defaults(int32_t *out_ints, size_t ilen, uint8_t *out_host, size_t hcap,
                               uint8_t *out_upd, size_t ucap, uint8_t *out_btn1, size_t b1cap,
                               uint8_t *out_btn2, size_t b2cap)
{
    if (out_ints && ilen >= 11) {
#ifdef CONFIG_KVM_JPEG_QUALITY
        out_ints[0] = CONFIG_KVM_JPEG_QUALITY;
#else
        out_ints[0] = 60;
#endif
#if defined(CONFIG_KVM_ENABLE_USB_NET) && CONFIG_KVM_ENABLE_USB_NET
        out_ints[1] = 1;
#else
        out_ints[1] = 0;
#endif
#ifdef CONFIG_KVM_BTN_COUNT
        out_ints[2] = CONFIG_KVM_BTN_COUNT;
#else
        out_ints[2] = 4;
#endif
#if defined(CONFIG_KVM_BTN1_FIXED) && CONFIG_KVM_BTN1_FIXED
        out_ints[3] = 1;
#else
        out_ints[3] = 0;
#endif
#if defined(CONFIG_KVM_BTN2_FIXED) && CONFIG_KVM_BTN2_FIXED
        out_ints[4] = 1;
#else
        out_ints[4] = 0;
#endif
#ifdef CONFIG_KVM_BTN_GPIO_DEFAULT
        out_ints[5] = CONFIG_KVM_BTN_GPIO_DEFAULT;
#else
        out_ints[5] = -1;
#endif
#ifdef CONFIG_KVM_BTN_PRESS_DEFAULT
        out_ints[6] = CONFIG_KVM_BTN_PRESS_DEFAULT;
#else
        out_ints[6] = 0;
#endif
#ifdef CONFIG_KVM_BTN_HOLD_DEFAULT
        out_ints[7] = CONFIG_KVM_BTN_HOLD_DEFAULT;
#else
        out_ints[7] = 0;
#endif
#ifdef CONFIG_KVM_BTN2_GPIO_DEFAULT
        out_ints[8] = CONFIG_KVM_BTN2_GPIO_DEFAULT;
#else
        out_ints[8] = -1;
#endif
#ifdef CONFIG_KVM_BTN2_PRESS_DEFAULT
        out_ints[9] = CONFIG_KVM_BTN2_PRESS_DEFAULT;
#else
        out_ints[9] = 0;
#endif
#ifdef CONFIG_KVM_BTN2_HOLD_DEFAULT
        out_ints[10] = CONFIG_KVM_BTN2_HOLD_DEFAULT;
#else
        out_ints[10] = 0;
#endif
    }
#ifdef CONFIG_KVM_MDNS_HOSTNAME
    (void)rt_copy_str(out_host, hcap, CONFIG_KVM_MDNS_HOSTNAME);
#else
    (void)rt_copy_str(out_host, hcap, "espkvm");
#endif
#ifdef CONFIG_KVM_UPDATE_URL
    (void)rt_copy_str(out_upd, ucap, CONFIG_KVM_UPDATE_URL);
#else
    (void)rt_copy_str(out_upd, ucap, "https://fw.espkvm.io/");
#endif
#ifdef CONFIG_KVM_BTN1_NAME
    (void)rt_copy_str(out_btn1, b1cap, CONFIG_KVM_BTN1_NAME);
#else
    (void)rt_copy_str(out_btn1, b1cap, "Button 1");
#endif
#ifdef CONFIG_KVM_BTN2_NAME
    (void)rt_copy_str(out_btn2, b2cap, CONFIG_KVM_BTN2_NAME);
#else
    (void)rt_copy_str(out_btn2, b2cap, "Button 2");
#endif
}

uint32_t kvm_rt_boot_caps_compiled_mask(void)
{
    uint32_t mask = 0u;
    mask |= 1u << 0;  /* VIDEO */
    mask |= 1u << 1;  /* MJPEG */
#if CONFIG_KVM_ENABLE_H264
    mask |= 1u << 2;  /* H264 */
#endif
    mask |= 1u << 3;  /* HID */
#if CONFIG_KVM_ENABLE_MSC
    mask |= 1u << 4;  /* MSC */
#endif
    mask |= 1u << 6;  /* WOL */
    mask |= 1u << 19; /* SERIAL */
    mask |= 1u << 21; /* EDID */
#if CONFIG_KVM_ENABLE_HTTPS
    mask |= 1u << 8;  /* HTTPS */
#endif
    mask |= 1u << 9;  /* OTA */
    mask |= 1u << 10; /* NET_STATIC */
    mask |= 1u << 15; /* RUNBOOK */
    mask |= 1u << 23; /* GPIO */
    mask |= 1u << 16; /* SCHED */
    mask |= 1u << 17; /* NOTIFY */
    mask |= 1u << 26; /* LOCAL_FRAMES */
#if CONFIG_KVM_ENABLE_OIDC
    mask |= 1u << 27; /* OIDC */
#endif
    return mask;
}

void kvm_rt_boot_apply_log_level(int32_t choice)
{
#ifdef ESP_PLATFORM
    static const esp_log_level_t levels[] = {ESP_LOG_ERROR, ESP_LOG_WARN, ESP_LOG_INFO,
                                             ESP_LOG_DEBUG};
    const esp_log_level_t level = levels[(choice >= 0 && choice < 4) ? choice : 2];
    esp_log_level_set("*", level);
    const bool hold = level == ESP_LOG_INFO;
    esp_log_level_set("esp_https_server", hold ? ESP_LOG_WARN : level);
    esp_log_level_set("httpd_uri", hold ? ESP_LOG_ERROR : level);
    esp_log_level_set("esp-tls-mbedtls", hold ? ESP_LOG_WARN : level);
#else
    (void)choice;
#endif
}

bool kvm_rt_boot_ota_select_other(uint8_t *out_label, size_t cap)
{
    if (out_label && cap > 0) {
        out_label[0] = 0;
    }
#ifdef ESP_PLATFORM
    const esp_partition_t *other = esp_ota_get_next_update_partition(NULL);
    esp_ota_img_states_t st = ESP_OTA_IMG_UNDEFINED;
    if (other && esp_ota_get_state_partition(other, &st) == ESP_OK &&
        st != ESP_OTA_IMG_INVALID && st != ESP_OTA_IMG_ABORTED &&
        esp_ota_set_boot_partition(other) == ESP_OK) {
        (void)rt_copy_str(out_label, cap, other->label);
        return true;
    }
#endif
    return false;
}

int32_t kvm_rt_boot_ota_confirm_running(uint8_t *out_label, size_t cap)
{
    if (out_label && cap > 0) {
        out_label[0] = 0;
    }
#ifdef ESP_PLATFORM
    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t ota_state = ESP_OTA_IMG_UNDEFINED;
    if (!running || esp_ota_get_state_partition(running, &ota_state) != ESP_OK ||
        ota_state != ESP_OTA_IMG_PENDING_VERIFY) {
        return (int32_t)ESP_OK;
    }
    const esp_err_t err = esp_ota_mark_app_valid_cancel_rollback();
    if (err == ESP_OK) {
        (void)rt_copy_str(out_label, cap, running->label);
    }
    return (int32_t)err;
#else
    return 0;
#endif
}

uint64_t kvm_rt_boot_capture_i2c_init(void)
{
#ifdef ESP_PLATFORM
    (void)capture_i2c_bus_init();
    return (uint64_t)(uintptr_t)capture_i2c_bus();
#else
    return 0;
#endif
}

void kvm_rt_boot_capture_reserve_early(void)
{
#ifdef ESP_PLATFORM
    capture_reserve_early();
#endif
}

void kvm_rt_boot_capture_start(void)
{
#ifdef ESP_PLATFORM
    capture_start();
#endif
}

int32_t kvm_rt_boot_ethernet_start(void)
{
#ifdef ESP_PLATFORM
    kvm_net_set_ip4_identity_cb(rt_boot_ip4_identity_cb);
    return (int32_t)ethernet_init();
#else
    return 0;
#endif
}

void kvm_rt_boot_video_frame_store_init(void)
{
#ifdef ESP_PLATFORM
    video_frame_store_init();
#endif
}

int32_t kvm_rt_boot_usb_hid_start(void)
{
#ifdef ESP_PLATFORM
    usb_hid_set_screen_fn(rt_boot_hid_screen_size);
    return (int32_t)usb_hid_init();
#else
    return 0;
#endif
}

/* ---- HTTP/HTTPS server lifecycle & static asset primitives --------------- */

void kvm_rt_http_set_sec_headers(uint64_t req)
{
#ifdef ESP_PLATFORM
    if (req) {
        rt_http_set_sec_headers((httpd_req_t *)(uintptr_t)req);
    }
#else
    (void)req;
#endif
}

int32_t kvm_rt_http_send_err_code(uint64_t req, int32_t err_code)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_FAIL;
    }
    return (int32_t)httpd_resp_send_err((httpd_req_t *)(uintptr_t)req,
                                        (httpd_err_code_t)err_code, NULL);
#else
    (void)req;
    (void)err_code;
    return -1;
#endif
}

void kvm_rt_http_asset_span(uint32_t asset_id, uint64_t *out_span, size_t len)
{
    if (!out_span || len < 2) {
        return;
    }
    out_span[0] = 0;
    out_span[1] = 0;
#ifdef ESP_PLATFORM
    const char *start = NULL;
    const char *end = NULL;
    switch (asset_id) {
    case 0: start = next_html_gz_start; end = next_html_gz_end; break;
    case 1: start = next_wasm_gz_start; end = next_wasm_gz_end; break;
    case 2: start = favicon_ico_start; end = favicon_ico_end; break;
    case 3: start = manifest_start; end = manifest_end; break;
    case 4: start = sw_js_start; end = sw_js_end; break;
    case 5: start = icon_192_start; end = icon_192_end; break;
    case 6: start = icon_512_start; end = icon_512_end; break;
    default: break;
    }
    if (start && end && end >= start) {
        out_span[0] = (uint64_t)(uintptr_t)start;
        out_span[1] = (uint64_t)(size_t)(end - start);
    }
#else
    (void)asset_id;
#endif
}

bool kvm_rt_http_oidc_compiled(void)
{
#if defined(ESP_PLATFORM) && CONFIG_KVM_ENABLE_OIDC
    return true;
#else
    return false;
#endif
}

bool kvm_rt_http_usb_net_compiled(void)
{
#if defined(ESP_PLATFORM) && CONFIG_KVM_ENABLE_USB_NET
    return true;
#else
    return false;
#endif
}

void kvm_rt_http_wire_hid_leds(void)
{
#ifdef ESP_PLATFORM
    usb_hid_set_led_callback(rt_httpd_on_hid_leds, NULL);
#endif
}

uint64_t kvm_rt_httpd_start_server(bool use_ssl, uint64_t cert_addr, uint64_t cert_len,
                                   uint64_t key_addr, uint64_t key_len, int32_t *out_err,
                                   size_t err_len)
{
    if (out_err && err_len > 0) {
        out_err[0] = 0;
    }
#ifdef ESP_PLATFORM
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.max_req_hdr_len = 8192;
    cfg.max_resp_headers = 12;
    cfg.server_port = 80;
    cfg.stack_size = 12 * 1024;
    cfg.task_priority = tskIDLE_PRIORITY + 6;
    cfg.send_wait_timeout = 10;
    cfg.recv_wait_timeout = 5;
    cfg.keep_alive_enable = true;
    cfg.uri_match_fn = httpd_uri_match_wildcard;
    cfg.open_fn = rt_httpd_blood_sess_open;
    cfg.close_fn = rt_httpd_blood_sess_close;
    cfg.lru_purge_enable = true;
    cfg.max_open_sockets = 12;
    cfg.max_uri_handlers = 160;

    httpd_handle_t h = NULL;
    esp_err_t err;
    if (use_ssl) {
        httpd_ssl_config_t ssl = HTTPD_SSL_CONFIG_DEFAULT();
        ssl.httpd = cfg;
        ssl.port_secure = 443;
        ssl.httpd.max_open_sockets = 7;
        ssl.servercert = (const unsigned char *)(uintptr_t)cert_addr;
        ssl.servercert_len = (size_t)cert_len;
        ssl.prvtkey_pem = (const unsigned char *)(uintptr_t)key_addr;
        ssl.prvtkey_len = (size_t)key_len;
        ssl.transport_mode = HTTPD_SSL_TRANSPORT_SECURE;
        ssl.session_tickets = true;
        ssl.cert_select_cb = rt_httpd_tls_hello_cb;
        ssl.user_cb = rt_httpd_tls_session_cb;
        err = httpd_ssl_start(&h, &ssl);
    } else {
        err = httpd_start(&h, &cfg);
    }
    if (out_err && err_len > 0) {
        out_err[0] = (int32_t)err;
    }
    if (err != ESP_OK) {
        return 0;
    }
    s_rt_httpd = h;
    return (uint64_t)(uintptr_t)h;
#else
    (void)use_ssl;
    (void)cert_addr;
    (void)cert_len;
    (void)key_addr;
    (void)key_len;
    return 0;
#endif
}

uint64_t kvm_rt_httpd_start_redirect(void)
{
#ifdef ESP_PLATFORM
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.server_port = 80;
    cfg.ctrl_port = 32769;
    cfg.max_uri_handlers = 2;
    cfg.max_open_sockets = 6;
    cfg.lru_purge_enable = true;
    cfg.stack_size = 4096;
    cfg.max_req_hdr_len = 1024;
    httpd_handle_t h = NULL;
    if (httpd_start(&h, &cfg) != ESP_OK) {
        return 0;
    }
    const httpd_uri_t u_cert = {
        .uri = "/cert.pem",
        .method = HTTP_GET,
        .handler = rt_httpd_blood_handler,
        .user_ctx = (void *)(uintptr_t)3u,
    };
    (void)httpd_register_uri_handler(h, &u_cert);
    (void)httpd_register_err_handler(h, HTTPD_404_NOT_FOUND, rt_httpd_blood_redirect_handler);
    return (uint64_t)(uintptr_t)h;
#else
    return 0;
#endif
}

void kvm_rt_httpd_register_err_handlers(uint64_t hd)
{
#ifdef ESP_PLATFORM
    if (!hd) {
        return;
    }
    httpd_handle_t h = (httpd_handle_t)(uintptr_t)hd;
    for (int code = 0; code < HTTPD_ERR_CODE_MAX; code++) {
        const esp_err_t err =
            httpd_register_err_handler(h, (httpd_err_code_t)code, rt_httpd_blood_err_handler);
        if (err != ESP_OK) {
            ESP_LOGW("web", "error handler %d not registered: %s", code, esp_err_to_name(err));
        }
    }
#else
    (void)hd;
#endif
}

int32_t kvm_rt_httpd_register_route(uint64_t hd, int32_t method, const uint8_t *uri,
                                    size_t uri_len, uint32_t route_id, bool is_ws)
{
#ifdef ESP_PLATFORM
    if (!hd || !uri || uri_len == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    char ubuf[96];
    rt_copy_key(ubuf, sizeof(ubuf), uri, uri_len);
    httpd_method_t m = HTTP_GET;
    switch (method) {
    case 0: m = HTTP_GET; break;
    case 1: m = HTTP_POST; break;
    case 2: m = HTTP_PUT; break;
    case 3: m = HTTP_DELETE; break;
    default: return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_uri_t u = {
        .uri = ubuf,
        .method = m,
        .handler = rt_httpd_blood_handler,
        .user_ctx = (void *)(uintptr_t)route_id,
        .is_websocket = is_ws,
        .ws_pre_handshake_cb = is_ws ? rt_httpd_blood_pre_handshake : NULL,
    };
    return (int32_t)httpd_register_uri_handler((httpd_handle_t)(uintptr_t)hd, &u);
#else
    (void)hd;
    (void)method;
    (void)uri;
    (void)uri_len;
    (void)route_id;
    (void)is_ws;
    return 0;
#endif
}

#ifndef ESP_PLATFORM
/* Host-test-only weak stubs for ESP-IDF / remaining C subsystem symbols called
 * directly by Blood `extern service`s on firmware builds. */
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
__attribute__((weak)) const char *usb_hid_target_os(void) { return "unknown"; }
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
__attribute__((weak)) void kvm_net_name_taken(char *lan, size_t lan_len, char *tailnet,
                                              size_t tailnet_len)
{
    if (lan && lan_len) {
        lan[0] = '\0';
    }
    if (tailnet && tailnet_len) {
        tailnet[0] = '\0';
    }
}
__attribute__((weak)) bool capture_csi_link_last_flat(uint32_t *out, size_t len)
{
    (void)out;
    (void)len;
    return false;
}
__attribute__((weak)) bool capture_source_power_known(void) { return false; }
__attribute__((weak)) void video_frame_upload_begin(void) {}
__attribute__((weak)) void video_frame_upload_end(void) {}
__attribute__((weak)) size_t kvm_log_tail_capacity(void) { return 0; }
__attribute__((weak)) size_t kvm_log_capacity(void) { return 0; }
__attribute__((weak)) size_t kvm_log_tail(uint64_t *pos, char *out, size_t cap, uint64_t *head)
{
    (void)pos;
    if (out && cap) {
        out[0] = '\0';
    }
    if (head) {
        *head = 0;
    }
    return 0;
}
__attribute__((weak)) size_t usb_hid_probe_trace(char *out, size_t cap)
{
    if (out && cap) {
        out[0] = '\0';
    }
    return 0;
}
__attribute__((weak)) const char *usb_hid_pad_kind(void) { return ""; }
__attribute__((weak)) void usb_hid_msc_set_type(bool cdrom) { (void)cdrom; }
__attribute__((weak)) int32_t capture_snapshot_jpeg_region(uint32_t x, uint32_t y, uint32_t w,
                                                           uint32_t h, uint8_t **out,
                                                           size_t *out_len, uint32_t timeout_ms)
{
    (void)x;
    (void)y;
    (void)w;
    (void)h;
    (void)timeout_ms;
    if (out) {
        *out = NULL;
    }
    if (out_len) {
        *out_len = 0;
    }
    return -1;
}
__attribute__((weak)) void usb_hid_mouse_rel(uint8_t btn, int16_t dx, int16_t dy, int8_t wheel,
                                             int8_t hwheel)
{
    (void)btn;
    (void)dx;
    (void)dy;
    (void)wheel;
    (void)hwheel;
}
__attribute__((weak)) void usb_hid_consumer(uint16_t usage) { (void)usage; }
__attribute__((weak)) void usb_hid_release_console(void) {}
__attribute__((weak)) uint8_t usb_hid_leds(void) { return 0; }
__attribute__((weak)) bool capture_source_is_usb(void) { return false; }
__attribute__((weak)) bool video_frame_store_ready(void) { return false; }
__attribute__((weak)) uint32_t video_frame_seq(void) { return 0; }
__attribute__((weak)) bool video_frame_wait_new(uint32_t seen, uint32_t timeout_ms)
{
    (void)seen;
    (void)timeout_ms;
    return false;
}
__attribute__((weak)) bool video_frame_acquire(rt_video_frame_ref_t *out)
{
    (void)out;
    return false;
}
__attribute__((weak)) void video_frame_release(const rt_video_frame_ref_t *ref) { (void)ref; }
__attribute__((weak)) void video_frame_viewer_enter(void) {}
__attribute__((weak)) void video_frame_viewer_leave(void) {}
__attribute__((weak)) void video_frame_watch(int kind, int delta)
{
    (void)kind;
    (void)delta;
}
__attribute__((weak)) void video_frame_request_keyframe(void) {}
__attribute__((weak)) void video_frame_request_repair_keyframe(void) {}
__attribute__((weak)) void video_frame_set_demand_cb(bool (*cb)(int64_t)) { (void)cb; }
__attribute__((weak)) void capture_link_miss(void) {}
__attribute__((weak)) void capture_status_add_sent(uint32_t send_us, uint32_t total_us)
{
    (void)send_us;
    (void)total_us;
}
#endif
