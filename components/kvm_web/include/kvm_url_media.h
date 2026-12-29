/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Virtual media from a URL: the target boots an image that stays on a web
 * server, a NAS for one. Nothing is written to the card. The device reads the
 * parts the target asks for with HTTP Range requests, so the server has to
 * support them (nginx, Apache, Caddy and most NAS servers do).
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "kvm_blood.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Serve the image at @p url as the medium, or stop with an empty @p url.
 * Returns at once. The connection is made on a task of its own and tried
 * again while it fails, so a URL picked before the network is up still
 * arrives. Whatever medium was in the drive is ejected first.
 */
static inline void kvm_url_media_select(const char *url, bool cdrom)
{
    const char *u = url ? url : "";
    kvm_blood_url_media_select((const uint8_t *)u, strlen(u), cdrom);
}

/**
 * @p url as it may be shown: no user name, password, query or fragment
 * (msc_url is a secret setting, and a link may carry a signed token). Enough to
 * recognise the image.
 */
static inline void kvm_url_media_shown(const char *url, char *out, size_t cap)
{
    if (!out || cap == 0) {
        return;
    }
    const char *u = url ? url : "";
    const uint32_t n = kvm_blood_url_media_shown(
        (const uint8_t *)u, strlen(u), (uint8_t *)out, cap - 1u);
    out[n] = '\0';
}

typedef struct {
    const char *state;  /**< "off", "connecting", "ready", "error" */
    char message[96];   /**< why it failed, for "error" */
    uint64_t size;      /**< bytes, once "ready" */
} kvm_url_media_status_t;

static inline void kvm_url_media_status(kvm_url_media_status_t *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    uint8_t state_buf[16] = {0};
    uint64_t sz = 0;
    kvm_blood_url_media_status(state_buf, sizeof(state_buf),
                               (uint8_t *)out->message, sizeof(out->message),
                               &sz, 1u);
    out->message[sizeof(out->message) - 1] = '\0';
    state_buf[sizeof(state_buf) - 1] = '\0';
    if (strcmp((const char *)state_buf, "connecting") == 0) {
        out->state = "connecting";
    } else if (strcmp((const char *)state_buf, "ready") == 0) {
        out->state = "ready";
    } else if (strcmp((const char *)state_buf, "error") == 0) {
        out->state = "error";
    } else {
        out->state = "off";
    }
    out->size = sz;
}

#ifdef __cplusplus
}
#endif
