/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Virtual media from a console tab: the target boots a file that stays on the
 * operator's computer. The tab serves it over the /ws/media WebSocket, and
 * nothing is written to the card. The protocol is in blood/kvm_fw/web_media_ws.blood.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "kvm_blood.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Whether a tab's file is in the drive now, for the media selection. */
static inline bool kvm_browser_media_inserted(void)
{
    return kvm_blood_browser_media_inserted();
}

typedef struct {
    const char *state; /**< "off", "serving", "waiting" (the tab dropped; it may come back) */
    char name[64];
    uint64_t size;
} kvm_browser_media_status_t;

static inline void kvm_browser_media_status(kvm_browser_media_status_t *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    uint8_t state_buf[16] = {0};
    uint64_t sz = 0;
    kvm_blood_browser_media_status(state_buf, sizeof(state_buf),
                                   (uint8_t *)out->name, sizeof(out->name),
                                   &sz, 1u);
    out->name[sizeof(out->name) - 1] = '\0';
    state_buf[sizeof(state_buf) - 1] = '\0';
    if (strcmp((const char *)state_buf, "serving") == 0) {
        out->state = "serving";
    } else if (strcmp((const char *)state_buf, "waiting") == 0) {
        out->state = "waiting";
    } else {
        out->state = "off";
    }
    out->size = sz;
}

#ifdef __cplusplus
}
#endif
