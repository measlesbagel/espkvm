/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host test bridge for `test_url_media`: provides strong overrides for the
 * weak `kvm_rt_*` runtime hooks in `kvm_blood_rt.c` so `url_media_mod.blood`
 * drives `test_url_media.c`'s fake FreeRTOS primitives, fake HTTP client, and
 * fake media layer directly without modifying `test_url_media.c`.
 */
#include "host.h"
#include "kvm_media.h"
#include "kvm_blood.h"

#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

extern esp_transport_handle_t kvm_web_chacha_transport(void);

/* ---- Mutexes ------------------------------------------------------------- */

uint64_t kvm_rt_mutex_new(void)
{
    return (uint64_t)(uintptr_t)xSemaphoreCreateMutex();
}

void kvm_rt_mutex_lock(uint64_t h)
{
    if (h) {
        xSemaphoreTake((SemaphoreHandle_t)(uintptr_t)h, portMAX_DELAY);
    }
}

bool kvm_rt_mutex_lock_ms(uint64_t h, uint32_t timeout_ms)
{
    if (!h) {
        return false;
    }
    return xSemaphoreTake((SemaphoreHandle_t)(uintptr_t)h, pdMS_TO_TICKS(timeout_ms)) == pdTRUE;
}

void kvm_rt_mutex_unlock(uint64_t h)
{
    if (h) {
        xSemaphoreGive((SemaphoreHandle_t)(uintptr_t)h);
    }
}

void kvm_rt_mutex_delete(uint64_t h)
{
    if (h) {
        vSemaphoreDelete((SemaphoreHandle_t)(uintptr_t)h);
    }
}

/* ---- Queues -------------------------------------------------------------- */

uint64_t kvm_rt_queue_new(uint32_t len, uint32_t item_bytes)
{
    return (uint64_t)(uintptr_t)xQueueCreate((UBaseType_t)len, (UBaseType_t)item_bytes);
}

void kvm_rt_queue_delete(uint64_t q)
{
    if (q) {
        vQueueDelete((QueueHandle_t)(uintptr_t)q);
    }
}

bool kvm_rt_queue_send_nowait(uint64_t q, const uint8_t *item, size_t len)
{
    (void)len;
    if (!q || !item) {
        return false;
    }
    return xQueueSend((QueueHandle_t)(uintptr_t)q, item, 0) == pdTRUE;
}

bool kvm_rt_queue_send(uint64_t q, const uint8_t *item, size_t len, int32_t timeout_ms)
{
    (void)len;
    if (!q || !item) {
        return false;
    }
    const TickType_t wait =
        timeout_ms < 0 ? portMAX_DELAY : pdMS_TO_TICKS((uint32_t)timeout_ms);
    return xQueueSend((QueueHandle_t)(uintptr_t)q, item, wait) == pdTRUE;
}

bool kvm_rt_queue_recv(uint64_t q, uint8_t *out, size_t len, int32_t timeout_ms)
{
    (void)len;
    if (!q || !out) {
        return false;
    }
    const TickType_t wait =
        timeout_ms < 0 ? portMAX_DELAY : pdMS_TO_TICKS((uint32_t)timeout_ms);
    return xQueueReceive((QueueHandle_t)(uintptr_t)q, out, wait) == pdTRUE;
}

uint32_t kvm_rt_queue_waiting(uint64_t q)
{
    return q ? (uint32_t)uxQueueMessagesWaiting((QueueHandle_t)(uintptr_t)q) : 0u;
}

/* ---- Memory, clock, tasks & notifications -------------------------------- */

uint64_t kvm_rt_psram_calloc(uint64_t bytes)
{
    if (bytes == 0) {
        return 0;
    }
    return (uint64_t)(uintptr_t)heap_caps_calloc(1, (size_t)bytes,
                                                 MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
}

void kvm_rt_sleep_ms(uint32_t ms)
{
    vTaskDelay(pdMS_TO_TICKS(ms));
}

uint32_t kvm_rt_ticks_ms(void)
{
    return (uint32_t)xTaskGetTickCount();
}

bool kvm_rt_spawn_task(uint64_t fn_addr, uint64_t arg, const uint8_t *name, size_t name_len,
                       uint32_t stack, int32_t prio, bool psram)
{
    if (!fn_addr) {
        return false;
    }
    char nm[20];
    const size_t n = name_len < sizeof(nm) - 1 ? name_len : sizeof(nm) - 1;
    if (name && n) {
        memcpy(nm, name, n);
    }
    nm[n] = '\0';
    return xTaskCreateWithCaps((void (*)(void *))(uintptr_t)fn_addr, nm, stack,
                               (void *)(uintptr_t)arg, (UBaseType_t)prio, NULL,
                               psram ? MALLOC_CAP_SPIRAM : 0u) == pdPASS;
}

uint64_t kvm_rt_task_current_handle(void)
{
    return (uint64_t)(uintptr_t)xTaskGetCurrentTaskHandle();
}

void kvm_rt_task_notify_give(uint64_t handle)
{
    if (handle) {
        xTaskNotifyGive((TaskHandle_t)(uintptr_t)handle);
    }
}

uint32_t kvm_rt_task_notify_take(int32_t timeout_ms)
{
    const TickType_t wait =
        timeout_ms < 0 ? portMAX_DELAY : pdMS_TO_TICKS((uint32_t)timeout_ms);
    return (uint32_t)ulTaskNotifyTake(pdTRUE, wait);
}

/* ---- URL HTTP Range client bridge ---------------------------------------- */

typedef struct {
    esp_http_client_handle_t client;
    esp_transport_handle_t tls;
    int64_t range_first;
    int64_t range_total;
} bridge_url_http_t;

static esp_err_t bridge_url_http_event(esp_http_client_event_t *e)
{
    bridge_url_http_t *w = (bridge_url_http_t *)e->user_data;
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

uint64_t kvm_rt_url_http_open(const uint8_t *url, size_t url_len, int32_t timeout_ms,
                              int32_t buf_sz, bool no_chacha)
{
    if (!url || url_len == 0) {
        return 0;
    }
    char *ubuf = (char *)malloc(url_len + 1u);
    if (!ubuf) {
        return 0;
    }
    memcpy(ubuf, url, url_len);
    ubuf[url_len] = '\0';

    bridge_url_http_t *w = (bridge_url_http_t *)calloc(1, sizeof(*w));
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
        .event_handler = bridge_url_http_event,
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
}

int32_t kvm_rt_url_http_request(uint64_t h, uint64_t off, uint32_t len, bool reuse,
                                int64_t *out_meta, size_t meta_len)
{
    if (out_meta && meta_len >= 4) {
        out_meta[0] = 0;
        out_meta[1] = -1;
        out_meta[2] = -1;
        out_meta[3] = -1;
    }
    if (!h || len == 0) {
        return (int32_t)ESP_FAIL;
    }
    bridge_url_http_t *w = (bridge_url_http_t *)(uintptr_t)h;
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
}

void kvm_rt_url_http_redirect(uint64_t h)
{
    if (h) {
        bridge_url_http_t *w = (bridge_url_http_t *)(uintptr_t)h;
        (void)esp_http_client_set_redirection(w->client);
        (void)esp_http_client_close(w->client);
    }
}

int32_t kvm_rt_url_http_read_raw(uint64_t h, uint64_t dst_addr, uint32_t want)
{
    if (!h || (!dst_addr && want > 0)) {
        return -1;
    }
    bridge_url_http_t *w = (bridge_url_http_t *)(uintptr_t)h;
    return (int32_t)esp_http_client_read(w->client, (char *)(uintptr_t)dst_addr, (int)want);
}

bool kvm_rt_url_http_is_persistent(uint64_t h)
{
    if (!h) {
        return false;
    }
    bridge_url_http_t *w = (bridge_url_http_t *)(uintptr_t)h;
    return esp_http_client_is_persistent_connection(w->client);
}

void kvm_rt_url_http_close(uint64_t h)
{
    if (h) {
        bridge_url_http_t *w = (bridge_url_http_t *)(uintptr_t)h;
        (void)esp_http_client_close(w->client);
    }
}

void kvm_rt_url_http_drop(uint64_t h)
{
    if (!h) {
        return;
    }
    bridge_url_http_t *w = (bridge_url_http_t *)(uintptr_t)h;
    if (w->client) {
        (void)esp_http_client_close(w->client);
        (void)esp_http_client_cleanup(w->client);
    }
    if (w->tls) {
        esp_transport_destroy(w->tls);
    }
    free(w);
}

/* ---- Virtual media insert/eject bridge ----------------------------------- */

static pthread_mutex_t s_bridge_ops_lk = PTHREAD_MUTEX_INITIALIZER;
static kvm_media_ops_t s_bridge_ops;
static uint64_t s_bridge_ops_id;

int32_t kvm_rt_url_media_insert(const uint64_t *meta_u64, size_t n64,
                                const uint32_t *meta_u32, size_t n32,
                                const uint8_t *name, size_t name_len)
{
    if (!meta_u64 || n64 < 9u || !meta_u32 || n32 < 2u) {
        return (int32_t)ESP_FAIL;
    }
    pthread_mutex_lock(&s_bridge_ops_lk);
    if (s_bridge_ops_id != meta_u64[0]) {
        s_bridge_ops.kind =
            meta_u64[8] ? (const char *)(uintptr_t)meta_u64[8] : "URL";
        s_bridge_ops.read =
            (esp_err_t (*)(void *, uint64_t, void *, uint32_t))(uintptr_t)meta_u64[3];
        s_bridge_ops.write =
            (esp_err_t (*)(void *, uint64_t, const void *, uint32_t))(uintptr_t)meta_u64[4];
        s_bridge_ops.close = (void (*)(void *))(uintptr_t)meta_u64[5];
        s_bridge_ops.idle = (void (*)(void *))(uintptr_t)meta_u64[6];
        s_bridge_ops.cancel = (void (*)(void))(uintptr_t)meta_u64[7];
        s_bridge_ops.read_ahead = meta_u32[1];
        s_bridge_ops_id = meta_u64[0];
    }
    pthread_mutex_unlock(&s_bridge_ops_lk);

    kvm_media_source_t src;
    memset(&src, 0, sizeof(src));
    src.ops = &s_bridge_ops;
    src.ctx = (void *)(uintptr_t)meta_u64[1];
    src.size = meta_u64[2];
    src.cdrom = meta_u32[0] != 0u;
    const size_t n = name_len < sizeof(src.name) - 1u ? name_len : sizeof(src.name) - 1u;
    if (name && n) {
        memcpy(src.name, name, n);
    }
    src.name[n] = '\0';
    return (int32_t)kvm_media_insert(&src);
}

void kvm_rt_url_media_eject(uint64_t ops_id)
{
    if (!ops_id) {
        return;
    }
    kvm_media_eject_ops(&s_bridge_ops);
}
