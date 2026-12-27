/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Inside kvm_notify: memory-only pending queue feeding webhook and ntfy channels.
 */
#pragma once

#include "kvm_notify.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <time.h>

#define NOTIFY_TITLE_MAX 80
#define NOTIFY_BODY_MAX 200
#define NOTIFY_HTTP_TIMEOUT_MS 15000
#define NOTIFY_PHOTO_MAX (2 * 1024 * 1024)
#define NOTIFY_PHOTO_TYPICAL (512 * 1024)
#define NOTIFY_LOG_TAIL_MAX 2048
#define NOTIFY_PSRAM_RESERVE (3 * 1024 * 1024)

typedef enum {
    EV_SEND,
    EV_CLIP,
} notify_ev_op_t;

typedef struct {
    notify_ev_op_t op;
    kvm_notify_ev_t kind;
    char title[NOTIFY_TITLE_MAX];
    char body[NOTIFY_BODY_MAX];
    bool want_photo;
    char path[112];
    char card_path[80];
    char only[16];
} notify_event_t;

typedef enum {
    SEND_OK,
    SEND_RETRY,
    SEND_REFUSED,
} send_res_t;

#define NOTIFY_CH_MAX 4

typedef struct {
    notify_event_t ev;
    time_t at;
    int64_t at_us;
    uint8_t *photo;
    size_t photo_len;
    char *logtail;
    uint32_t left[NOTIFY_CH_MAX];
} notify_pending_t;

typedef struct {
    const char *id;
    const char *route_key;
    bool photo;
    uint32_t (*targets)(void);
    bool (*send)(const notify_pending_t *p, uint32_t *left);
} notify_channel_t;

extern const notify_channel_t notify_channel_hook;
extern const notify_channel_t notify_channel_ntfy;

send_res_t notify_classify(int status);
void notify_url_encode(const char *src, char *dst, size_t cap);
void notify_json_escape(const char *src, char *dst, size_t cap);
void notify_compose(const notify_pending_t *p, char *text, size_t cap);
const uint8_t *notify_photo(const notify_pending_t *p, size_t *len, uint8_t **loaded);
const char *notify_logtail(const notify_pending_t *p, char **loaded);
void notify_clip_text(const notify_pending_t *p, char *text, size_t cap);
bool notify_post(const notify_event_t *ev);
