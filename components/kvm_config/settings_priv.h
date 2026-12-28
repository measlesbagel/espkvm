/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Shared declarations between the settings store and host tests.
 */
#pragma once

#include <stdint.h>
#include <string.h>

#include "kvm_blood.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Default's own value of numeric @p key, whichever profile is active; 0 for an unknown key. */
static inline int32_t settings_default_int(const char *key)
{
    static const uint8_t empty = 0;
    return kvm_blood_cfg_default_int(key ? (const uint8_t *)key : &empty,
                                     key ? strlen(key) : 0u);
}

/** The refusal while turning the USB network off is not settled yet. */
#define KVM_USB_NET_HELD_MSG                                                                      \
    "The old BIOS keyboard and a pad-only gamepad need the USB network off for good. Turn it "   \
    "off on its own, and choose this once the device is back after the restart."

#ifdef __cplusplus
}
#endif
