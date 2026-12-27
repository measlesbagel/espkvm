/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Notifications: when something happens the operator would want to know about
 * while nobody is watching - a watched phrase on the screen, the screen going
 * blank - send a message to the configured webhook and ntfy channels. All
 * runtime state, queueing, polling, and HTTP delivery live in
 * blood/kvm_fw/notify_mod.blood.
 */
#pragma once

#include "esp_err.h"
#include "kvm_blood.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/**
 * What a notification is about, which picks the channels it goes to. The bit
 * order of the notify_*_ev settings: append, never reorder.
 */
typedef enum {
    KVM_NOTIFY_WATCH,   /**< a watched phrase on the screen */
    KVM_NOTIFY_FLAT,    /**< the screen went one colour */
    KVM_NOTIFY_AREA,    /**< a screen area fired */
    KVM_NOTIFY_CLIP,    /**< the dashcam saved a clip */
    KVM_NOTIFY_NETLOG,  /**< a watched word in the target's log */
    KVM_NOTIFY_TSKEY,   /**< the tailnet key runs out soon */
    KVM_NOTIFY_RELEASE, /**< a newer firmware release is out */
    KVM_NOTIFY_KINDS,
    KVM_NOTIFY_ALL = 31, /**< every channel: a test, the "alerts dropped" note */
} kvm_notify_ev_t;

#ifndef __cplusplus
_Static_assert(KVM_NOTIFY_WATCH == 0 && KVM_NOTIFY_FLAT == 1 && KVM_NOTIFY_KINDS == 7 &&
               KVM_NOTIFY_ALL == 31 && KVM_NOTIFY_KINDS < KVM_NOTIFY_ALL,
               "kvm_notify_ev_t ordinals must match Blood NT_EV_*");
#endif

/** Start the worker and the event poll, and register the capability. Once. */
static inline void kvm_notify_init(void)
{
    kvm_blood_notify_svc_init();
}

/**
 * Queue a notification. @p want_photo asks for a screenshot; it is attached
 * only if the setting allows it and there is a signal to take it from.
 * Safe to call from any task; it copies and returns at once.
 */
static inline void kvm_notify_send(kvm_notify_ev_t kind, const char *title, const char *body,
                                   bool want_photo)
{
    const char *t = title ? title : "";
    const char *b = body ? body : "";
    kvm_blood_notify_svc_send((uint32_t)kind, (const uint8_t *)t, strlen(t), (const uint8_t *)b,
                              strlen(b), want_photo);
}

/**
 * Send the test message, with a screenshot, to one channel: @p route_key is the
 * setting that routes to it, such as "notify_ntfy_ev". NULL or "" sends it to
 * every channel set up. ESP_ERR_NOT_FOUND for a key no channel has.
 */
static inline esp_err_t kvm_notify_send_test(const char *route_key)
{
    const char *k = route_key ? route_key : "";
    return (esp_err_t)kvm_blood_notify_svc_send_test((const uint8_t *)k, strlen(k));
}

/**
 * Stub kept for API compatibility; clip notifications are disabled in this build.
 */
static inline void kvm_notify_send_clip(const char *path, const char *card_path,
                                        const char *caption)
{
    (void)path;
    (void)card_path;
    (void)caption;
}

typedef struct {
    bool enabled;
    char last_result[96]; /* "ok", or why the last send failed */
    char last_at[24];     /* device local time of the last attempt, or "" */
    int pending;          /* events waiting for the network to come back */
} kvm_notify_status_t;

static inline void kvm_notify_status(kvm_notify_status_t *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    int32_t en_pend[2] = {0, 0};
    kvm_blood_notify_svc_status(en_pend, 2, (uint8_t *)out->last_result, sizeof(out->last_result),
                                (uint8_t *)out->last_at, sizeof(out->last_at));
    out->enabled = en_pend[0] != 0;
    out->pending = en_pend[1];
}

/**
 * The last notification sent, for a status screen to show: its kind, title
 * and text. Returns a number that goes up with each one, 0 before the first.
 */
static inline uint32_t kvm_notify_last(kvm_notify_ev_t *kind, char *title, size_t title_cap,
                                       char *body, size_t body_cap)
{
    uint32_t k = 0;
    const uint32_t seq = kvm_blood_notify_svc_last(
        &k, 1, (uint8_t *)title, title ? title_cap : 0u, (uint8_t *)body, body ? body_cap : 0u);
    if (kind) {
        *kind = (kvm_notify_ev_t)k;
    }
    return seq;
}

/**
 * Which channels are set up, keyed by the setting that routes to each:
 * {"notify_hook_ev":false,"notify_ntfy_ev":true}. Returns the length, or 0
 * if @p cap is too small.
 */
static inline size_t kvm_notify_ready_json(char *out, size_t cap)
{
    if (!out || cap == 0) {
        return 0;
    }
    return (size_t)kvm_blood_notify_svc_ready_json((uint8_t *)out, cap);
}

/**
 * Whether a notification of @p kind would go anywhere: notifications are on,
 * and a channel that is set up has its box ticked. Lets a sender skip work that
 * only feeds a notification, such as asking the internet whether a release is out.
 */
static inline bool kvm_notify_routes(kvm_notify_ev_t kind)
{
    return kvm_blood_notify_svc_routes((uint32_t)kind);
}

#ifdef __cplusplus
}
#endif
