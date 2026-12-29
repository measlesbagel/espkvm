/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Blood runtime core: traps, slots, mutexes, queues, PSRAM/raw mem, tasks, UART/I2C, MQTT.
 */
#include "kvm_rt_priv.h"

int32_t kvm_blood_last_trap_code(void)
{
    return blood_last_trap_code();
}

const char *kvm_blood_last_trap_msg(void)
{
    return blood_last_trap_msg();
}

/* ---- Process-wide atomic handle slots for Blood-owned subsystems --------- */
/* Use native pointer width (`uintptr_t`) so 32-bit ESP32-P4 emits lock-free
 * single-instruction RV32A atomics instead of libatomic `__atomic_*_8`
 * interrupt-disabling helpers, while staying 64-bit on x86_64 host tests. */
#define KVM_RT_SLOT_COUNT 64u
static _Atomic uintptr_t s_rt_slots[KVM_RT_SLOT_COUNT];

uint64_t kvm_rt_slot_get(uint32_t id)
{
    return id < KVM_RT_SLOT_COUNT ? (uint64_t)atomic_load(&s_rt_slots[id]) : 0u;
}

void kvm_rt_slot_set(uint32_t id, uint64_t val)
{
    if (id < KVM_RT_SLOT_COUNT) {
        atomic_store(&s_rt_slots[id], (uintptr_t)val);
    }
}

bool kvm_rt_slot_cas(uint32_t id, uint64_t expected, uint64_t desired)
{
    if (id >= KVM_RT_SLOT_COUNT) {
        return false;
    }
    uintptr_t exp = (uintptr_t)expected;
    return atomic_compare_exchange_strong(&s_rt_slots[id], &exp, (uintptr_t)desired);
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

#define KVM_RT_CRIT_COUNT 24u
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
    /* Guarantee 8-byte alignment for Blood RV32 `i64:64` (`std.ffi.Ptr<u64|i64>`). */
    void *p = heap_caps_aligned_calloc(8, 1, (size_t)bytes, MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
    if (!p) {
        p = heap_caps_aligned_calloc(8, 1, (size_t)bytes, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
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
    return (uint64_t)(uintptr_t)heap_caps_aligned_calloc(8, 1, (size_t)bytes,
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

bool kvm_rt_memcmp_raw(uint64_t a, uint64_t b, uint64_t len)
{
    if (!a || !b) {
        return false;
    }
    if (len == 0) {
        return true;
    }
    return memcmp((const void *)(uintptr_t)a, (const void *)(uintptr_t)b, (size_t)len) == 0;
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

void kvm_rt_write_bytes_z(uint64_t dst, const uint8_t *src, size_t len)
{
    if (!dst) {
        return;
    }
    uint8_t *p = (uint8_t *)(uintptr_t)dst;
    if (src && len) {
        memcpy(p, src, len);
    }
    p[len] = 0u;
}

uint8_t kvm_rt_rd_u8(uint64_t addr)
{
    return addr ? *(const uint8_t *)(uintptr_t)addr : 0u;
}

void kvm_rt_wr_u8(uint64_t addr, uint8_t val)
{
    if (addr) {
        *(uint8_t *)(uintptr_t)addr = val;
    }
}

uint16_t kvm_rt_rd_u16(uint64_t addr)
{
    if (!addr) {
        return 0u;
    }
    uint16_t v = 0u;
    memcpy(&v, (const void *)(uintptr_t)addr, sizeof(v));
    return v;
}

void kvm_rt_wr_u16(uint64_t addr, uint16_t val)
{
    if (addr) {
        memcpy((void *)(uintptr_t)addr, &val, sizeof(val));
    }
}

uint32_t kvm_rt_rd_u32(uint64_t addr)
{
    if (!addr) {
        return 0u;
    }
    uint32_t v = 0u;
    memcpy(&v, (const void *)(uintptr_t)addr, sizeof(v));
    return v;
}

void kvm_rt_wr_u32(uint64_t addr, uint32_t val)
{
    if (addr) {
        memcpy((void *)(uintptr_t)addr, &val, sizeof(val));
    }
}

uint64_t kvm_rt_rd_u64(uint64_t addr)
{
    if (!addr) {
        return 0u;
    }
    uint64_t v = 0u;
    memcpy(&v, (const void *)(uintptr_t)addr, sizeof(v));
    return v;
}

void kvm_rt_wr_u64(uint64_t addr, uint64_t val)
{
    if (addr) {
        memcpy((void *)(uintptr_t)addr, &val, sizeof(val));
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

uint32_t kvm_rt_time_ms(void)
{
    return (uint32_t)((uint64_t)kvm_rt_time_us() / 1000ULL);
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

int32_t kvm_rt_i2c_txrx16(uint64_t dev, uint16_t reg, uint8_t *dst, size_t len)
{
#ifdef ESP_PLATFORM
    if (!dev || (!dst && len > 0)) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    const uint8_t addr[2] = {(uint8_t)(reg >> 8), (uint8_t)(reg & 0xff)};
    return (int32_t)i2c_master_transmit_receive((i2c_master_dev_handle_t)(uintptr_t)dev, addr,
                                                sizeof(addr), dst, len, 200);
#else
    (void)dev;
    (void)reg;
    (void)dst;
    (void)len;
    return 0x106; /* ESP_ERR_NOT_SUPPORTED */
#endif
}

int32_t kvm_rt_i2c_tx16(uint64_t dev, uint16_t reg, const uint8_t *data, size_t len)
{
#ifdef ESP_PLATFORM
    /* Largest single write is a 128-byte EDID block + 2-byte big-endian register address. */
    uint8_t buf[2 + 128];
    if (!dev || (!data && len > 0)) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    if (len > sizeof(buf) - 2) {
        return (int32_t)ESP_ERR_INVALID_SIZE;
    }
    buf[0] = (uint8_t)(reg >> 8);
    buf[1] = (uint8_t)(reg & 0xff);
    if (len > 0) {
        memcpy(buf + 2, data, len);
    }
    return (int32_t)i2c_master_transmit((i2c_master_dev_handle_t)(uintptr_t)dev, buf, len + 2, 200);
#else
    (void)dev;
    (void)reg;
    (void)data;
    (void)len;
    return 0x106; /* ESP_ERR_NOT_SUPPORTED */
#endif
}

void kvm_rt_tc_board_cfg(uint32_t *out2, size_t len)
{
    if (!out2 || len < 2) {
        return;
    }
#ifdef ESP_PLATFORM
    out2[0] = (uint32_t)CONFIG_KVM_TC358743_REFCLK_HZ;
    out2[1] = (uint32_t)CONFIG_KVM_MIPI_LANE_MBPS;
#else
    out2[0] = 27000000u;
    out2[1] = 972u;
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

bool kvm_rt_call_demand_cb(uint64_t fn_addr, int64_t lead_us)
{
    if (!fn_addr) {
        return true;
    }
    typedef bool (*demand_fn_t)(int64_t);
    demand_fn_t fn = (demand_fn_t)(uintptr_t)fn_addr;
    return fn(lead_us);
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

