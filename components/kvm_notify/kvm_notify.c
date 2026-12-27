/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Notification worker: watches screen-text alerts and flat-screen events,
 * delivering queued events over webhook (notify_hook.c) and ntfy (notify_ntfy.c).
 */
#include "kvm_notify.h"
#include "notify_priv.h"
#include "kvm_blood.h"

#include "capture.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "kvm_caps.h"
#include "kvm_log.h"
#include "kvm_settings.h"
#include "screentext_store.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char *TAG = "notify";

#define TASK_STACK 8192
#define TASK_PRIO 3
#define POLL_MS 2000
#define QUEUE_DEPTH 6

#define PENDING_MAX 50
#define PENDING_PHOTO_BYTES (2 * 1024 * 1024)
#define RETRY_FIRST_MS 15000
#define RETRY_MAX_MS (5 * 60 * 1000)
#define LATE_NOTE_US (60LL * 1000 * 1000)

static const notify_channel_t *const s_channels[] = {
    &notify_channel_hook,
    &notify_channel_ntfy,
};
#define NCH (sizeof(s_channels) / sizeof(s_channels[0]))
_Static_assert(NCH <= NOTIFY_CH_MAX, "more channels than a waiting event has room for");
_Static_assert(KVM_NOTIFY_KINDS < KVM_NOTIFY_ALL, "kinds overlap the everywhere value");

send_res_t notify_classify(int status)
{
    switch (kvm_blood_notify_http_classify(status)) {
    case 0:
        return SEND_OK;
    case 2:
        return SEND_REFUSED;
    default:
        return SEND_RETRY;
    }
}

static notify_pending_t *s_pending[PENDING_MAX];
static int s_npending;
static size_t s_pending_photo_bytes;
static unsigned s_dropped;
static int64_t s_next_retry_us;
static int64_t s_last_try_us;
static uint32_t s_retry_ms = RETRY_FIRST_MS;

static QueueHandle_t s_queue;
static SemaphoreHandle_t s_lock;
static kvm_notify_status_t s_status;

bool notify_post(const notify_event_t *ev)
{
    return s_queue && xQueueSend(s_queue, ev, 0) == pdTRUE;
}

static portMUX_TYPE s_last_mu = portMUX_INITIALIZER_UNLOCKED;
static struct {
    uint32_t seq;
    kvm_notify_ev_t kind;
    char title[32];
    char body[96];
} s_last;

void kvm_notify_send(kvm_notify_ev_t kind, const char *title, const char *body, bool want_photo)
{
    notify_event_t ev = {.op = EV_SEND, .kind = kind, .want_photo = want_photo};
    strlcpy(ev.title, title ? title : "", sizeof(ev.title));
    strlcpy(ev.body, body ? body : "", sizeof(ev.body));
    portENTER_CRITICAL(&s_last_mu);
    s_last.seq++;
    s_last.kind = kind;
    strlcpy(s_last.title, ev.title, sizeof(s_last.title));
    strlcpy(s_last.body, ev.body, sizeof(s_last.body));
    portEXIT_CRITICAL(&s_last_mu);
    (void)notify_post(&ev);
}

uint32_t kvm_notify_last(kvm_notify_ev_t *kind, char *title, size_t title_cap, char *body, size_t body_cap)
{
    portENTER_CRITICAL(&s_last_mu);
    const uint32_t seq = s_last.seq;
    if (kind) {
        *kind = s_last.kind;
    }
    if (title && title_cap) {
        strlcpy(title, s_last.title, title_cap);
    }
    if (body && body_cap) {
        strlcpy(body, s_last.body, body_cap);
    }
    portEXIT_CRITICAL(&s_last_mu);
    return seq;
}

void kvm_notify_send_clip(const char *path, const char *card_path, const char *caption)
{
    (void)path;
    (void)card_path;
    (void)caption;
}

static void set_result(const char *result)
{
    time_t now = time(NULL);
    struct tm t;
    localtime_r(&now, &t);
    xSemaphoreTake(s_lock, portMAX_DELAY);
    strlcpy(s_status.last_result, result, sizeof(s_status.last_result));
    if (now > 1600000000) {
        strftime(s_status.last_at, sizeof(s_status.last_at), "%Y-%m-%d %H:%M:%S", &t);
    }
    xSemaphoreGive(s_lock);
}

void notify_url_encode(const char *src, char *dst, size_t cap)
{
    if (!dst || !cap) {
        return;
    }
    static const uint8_t empty = 0;
    kvm_blood_dav_enc_segment(src ? (const uint8_t *)src : &empty, src ? strlen(src) : 0,
                              (uint8_t *)dst, cap);
}

void notify_json_escape(const char *src, char *dst, size_t cap)
{
    if (!dst || !cap) {
        return;
    }
    static const uint8_t empty = 0;
    kvm_blood_mqtt_json_escape(src ? (const uint8_t *)src : &empty, src ? strlen(src) : 0,
                               (uint8_t *)dst, cap);
}

static uint8_t *grab_photo(size_t *out_len)
{
    uint8_t *jpeg = NULL;
    const esp_err_t err = capture_snapshot_jpeg(&jpeg, out_len, 3000);
    if (err != ESP_OK) {
        ESP_LOGI(TAG, "no screenshot for the alert: %s", esp_err_to_name(err));
        *out_len = 0;
        return NULL;
    }
    if (*out_len > NOTIFY_PHOTO_MAX) {
        ESP_LOGI(TAG, "no screenshot for the alert: %u bytes is too big", (unsigned)*out_len);
        free(jpeg);
        *out_len = 0;
        return NULL;
    }
    return jpeg;
}

static void pending_free(notify_pending_t *p)
{
    if (!p) {
        return;
    }
    s_pending_photo_bytes -= p->photo_len;
    free(p->photo);
    free(p->logtail);
    free(p);
}

static void pending_pop_front(void)
{
    pending_free(s_pending[0]);
    memmove(&s_pending[0], &s_pending[1], (size_t)(s_npending - 1) * sizeof(s_pending[0]));
    s_npending--;
}

static void pending_add(const notify_event_t *ev)
{
    uint32_t left[NCH] = {0};
    bool any_set_up = false, any = false, photo = false;
    for (size_t c = 0; c < NCH; c++) {
        const uint32_t t = s_channels[c]->targets();
        any_set_up |= t != 0;
        const bool takes = ev->only[0] ? strcmp(ev->only, s_channels[c]->route_key) == 0
                           : ev->kind == KVM_NOTIFY_ALL ||
                               (((uint32_t)kvm_setting_int(s_channels[c]->route_key) >> ev->kind) & 1u);
        left[c] = takes ? t : 0;
        any |= left[c] != 0;
        photo |= left[c] && s_channels[c]->photo;
    }
    if (!any_set_up) {
        set_result("no channel configured (set a webhook URL or ntfy topic)");
        return;
    }
    if (!any) {
        return;
    }

    notify_pending_t *p = heap_caps_calloc(1, sizeof(*p), MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
    if (!p) {
        set_result("out of memory");
        return;
    }
    p->ev = *ev;
    p->at = time(NULL);
    if (p->at < 1600000000) {
        p->at = 0;
    }
    p->at_us = esp_timer_get_time();
    memcpy(p->left, left, sizeof(left));
    if (ev->op == EV_SEND) {
        if (photo && ev->want_photo && kvm_setting_bool("notify_snap") &&
            s_pending_photo_bytes < PENDING_PHOTO_BYTES &&
            heap_caps_get_free_size(MALLOC_CAP_SPIRAM) > NOTIFY_PHOTO_TYPICAL + NOTIFY_PSRAM_RESERVE) {
            p->photo = grab_photo(&p->photo_len);
            if (p->photo && (s_pending_photo_bytes + p->photo_len > PENDING_PHOTO_BYTES ||
                             heap_caps_get_free_size(MALLOC_CAP_SPIRAM) < NOTIFY_PSRAM_RESERVE)) {
                free(p->photo);
                p->photo = NULL;
                p->photo_len = 0;
            }
            s_pending_photo_bytes += p->photo_len;
        }
        if (kvm_setting_bool("notify_log")) {
            p->logtail = heap_caps_malloc(NOTIFY_LOG_TAIL_MAX, MALLOC_CAP_SPIRAM | MALLOC_CAP_8BIT);
            if (p->logtail) {
                kvm_log_read(p->logtail, NOTIFY_LOG_TAIL_MAX);
            }
        }
    }

    if (s_npending == PENDING_MAX) {
        pending_pop_front();
        s_dropped++;
    }
    s_pending[s_npending++] = p;
}

void notify_compose(const notify_pending_t *p, char *text, size_t cap)
{
    int n = p->ev.body[0] ? snprintf(text, cap, "%s\n\n%s", p->ev.title, p->ev.body)
                          : snprintf(text, cap, "%s", p->ev.title);
    if (n <= 0 || (size_t)n >= cap) {
        return;
    }
    const int64_t late_us = esp_timer_get_time() - p->at_us;
    if (late_us < LATE_NOTE_US) {
        return;
    }
    const unsigned mins = (unsigned)(late_us / (60LL * 1000 * 1000));
    if (p->at) {
        struct tm t;
        localtime_r(&p->at, &t);
        char when[24];
        strftime(when, sizeof(when), "%H:%M:%S", &t);
        snprintf(text + n, cap - n, "\n\n(Happened at %s, %u min ago - the device could not send it then.)",
                 when, mins);
    } else {
        snprintf(text + n, cap - n, "\n\n(Happened %u min ago - the device could not send it then.)",
                 mins);
    }
}

const uint8_t *notify_photo(const notify_pending_t *p, size_t *len, uint8_t **loaded)
{
    *loaded = NULL;
    *len = p->photo_len;
    return p->photo;
}

const char *notify_logtail(const notify_pending_t *p, char **loaded)
{
    *loaded = NULL;
    return p->logtail;
}

void notify_clip_text(const notify_pending_t *p, char *text, size_t cap)
{
    snprintf(text, cap, "%.160s", p->ev.body);
}

static bool try_front(void)
{
    notify_pending_t *p = s_pending[0];
    bool refused = false, waiting = false;
    for (size_t c = 0; c < NCH; c++) {
        if (!p->left[c]) {
            continue;
        }
        if (!s_channels[c]->targets()) {
            p->left[c] = 0;
            continue;
        }
        refused |= s_channels[c]->send(p, &p->left[c]);
        waiting |= p->left[c] != 0;
    }

    if (waiting) {
        char msg[96];
        snprintf(msg, sizeof(msg), "no network to send on - %d waiting, retrying", s_npending);
        set_result(msg);
        return false;
    }
    set_result(refused ? "the last send failed - check the webhook URL or ntfy topic" : "ok");
    return true;
}

static void flush_pending(void)
{
    while (s_npending > 0) {
        if (s_next_retry_us && esp_timer_get_time() < s_next_retry_us) {
            return;
        }
        s_last_try_us = esp_timer_get_time();
        if (!try_front()) {
            s_next_retry_us = esp_timer_get_time() + (int64_t)s_retry_ms * 1000;
            s_retry_ms = s_retry_ms * 2 > RETRY_MAX_MS ? RETRY_MAX_MS : s_retry_ms * 2;
            return;
        }
        pending_pop_front();
        s_next_retry_us = 0;
        s_retry_ms = RETRY_FIRST_MS;
    }
    if (s_dropped) {
        notify_event_t ev = {.op = EV_SEND, .kind = KVM_NOTIFY_ALL, .title = "Alerts dropped"};
        snprintf(ev.body, sizeof(ev.body), "%u older alert%s did not fit while the device was offline.",
                 s_dropped, s_dropped == 1 ? "" : "s");
        s_dropped = 0;
        pending_add(&ev);
    }
}

static void pending_clear(void)
{
    while (s_npending > 0) {
        pending_pop_front();
    }
    s_dropped = 0;
    s_next_retry_us = 0;
    s_retry_ms = RETRY_FIRST_MS;
}

static void poll_events(void)
{
    static uint32_t s_alert_seen;
    uint32_t seq = 0;
    char phrase[SCREENTEXT_ALERT_MAX];
    const bool alerting = screentext_alert_get(phrase, sizeof(phrase), &seq);
    if (seq != s_alert_seen) {
        s_alert_seen = seq;
        if (alerting) {
            char body[NOTIFY_BODY_MAX];
            snprintf(body, sizeof(body), "On the screen: %.180s", phrase);
            kvm_notify_send(KVM_NOTIFY_WATCH, "Screen alert", body, true);
        }
    }

    static bool s_flat_seen;
    kvm_video_status_t v;
    capture_status_get(&v);
    const bool flat = v.signal && v.flat_ms >= 30000u;
    if (flat && !s_flat_seen) {
        kvm_notify_send(KVM_NOTIFY_FLAT, "Screen went blank",
                        "The output has been one flat colour for a while.", true);
    }
    s_flat_seen = flat;
}

static void task(void *arg)
{
    (void)arg;
    for (;;) {
        notify_event_t ev;
        const bool got = xQueueReceive(s_queue, &ev, pdMS_TO_TICKS(POLL_MS)) == pdTRUE;
        const bool on = kvm_setting_bool("notify_enable");
        xSemaphoreTake(s_lock, portMAX_DELAY);
        s_status.enabled = on;
        s_status.pending = s_npending;
        xSemaphoreGive(s_lock);
        if (!on) {
            pending_clear();
            continue;
        }
        if (got) {
            pending_add(&ev);
            if (esp_timer_get_time() - s_last_try_us >= (int64_t)RETRY_FIRST_MS * 1000) {
                s_next_retry_us = 0;
            }
        }
        flush_pending();
        poll_events();
    }
}

void kvm_notify_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    s_queue = xQueueCreate(QUEUE_DEPTH, sizeof(notify_event_t));
    strlcpy(s_status.last_result, "nothing sent yet", sizeof(s_status.last_result));
    kvm_cap_report(KVM_CAP_NOTIFY, true, NULL);
    if (xTaskCreate(task, "notify", TASK_STACK, NULL, TASK_PRIO, NULL) != pdPASS) {
        ESP_LOGE(TAG, "could not start the notify task");
    }
}

void kvm_notify_status(kvm_notify_status_t *out)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    *out = s_status;
    xSemaphoreGive(s_lock);
}

esp_err_t kvm_notify_send_test(const char *route_key)
{
    notify_event_t ev = {.op = EV_SEND, .kind = KVM_NOTIFY_ALL, .want_photo = true};
    if (route_key && route_key[0]) {
        bool known = false;
        for (size_t c = 0; c < NCH; c++) {
            known |= strcmp(route_key, s_channels[c]->route_key) == 0;
        }
        if (!known || strlen(route_key) >= sizeof(ev.only)) {
            return ESP_ERR_NOT_FOUND;
        }
        strlcpy(ev.only, route_key, sizeof(ev.only));
    }
    strlcpy(ev.title, "ESP-KVM test", sizeof(ev.title));
    strlcpy(ev.body, "If you can read this, notifications work.", sizeof(ev.body));
    return notify_post(&ev) ? ESP_OK : ESP_ERR_NO_MEM;
}

bool kvm_notify_routes(kvm_notify_ev_t kind)
{
    if (!kvm_setting_bool("notify_enable") || kind >= KVM_NOTIFY_KINDS) {
        return false;
    }
    for (size_t c = 0; c < NCH; c++) {
        if (s_channels[c]->targets() &&
            (((uint32_t)kvm_setting_int(s_channels[c]->route_key) >> kind) & 1u)) {
            return true;
        }
    }
    return false;
}

size_t kvm_notify_ready_json(char *out, size_t cap)
{
    size_t o = 0;
    for (size_t c = 0; c < NCH && o < cap; c++) {
        o += (size_t)snprintf(out + o, cap - o, "%s\"%s\":%s", c ? "," : "{", s_channels[c]->route_key,
                              s_channels[c]->targets() ? "true" : "false");
    }
    if (o + 2 > cap) {
        return 0;
    }
    out[o++] = '}';
    out[o] = '\0';
    return o;
}
