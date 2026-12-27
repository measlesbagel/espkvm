/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Which VPN workers a settings change wakes, and in what order.
 * Delegates wake-order decision to pure Blood (`blood/kvm_core/media_usb_net.blood`).
 */
#pragma once

#include <stdbool.h>
#include <string.h>

#include "esp_err.h"
#include "kvm_blood.h"

static inline void kvm_vpn_wake(const char *key, bool wg_on, esp_err_t (*wake_wg)(void),
                                esp_err_t (*wake_ts)(void))
{
    static const uint8_t empty = 0;
    const uint8_t plan = kvm_blood_net_vpn_wake_order(
        key ? (const uint8_t *)key : &empty, key ? strlen(key) : 0, wg_on);
    switch (plan) {
    case 1:
        (void)wake_wg();
        break;
    case 2:
        (void)wake_ts();
        break;
    case 3:
        (void)wake_ts();
        (void)wake_wg();
        break;
    case 4:
        (void)wake_wg();
        (void)wake_ts();
        break;
    default:
        break;
    }
}
