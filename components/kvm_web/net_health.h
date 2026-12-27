/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Network health & watchdog policy: delegates decision rules to pure Blood
 * (`blood/kvm_core/media_usb_net.blood`).
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "kvm_blood.h"

static inline bool net_health_on_network(bool hotspot, bool hotspot_up, bool usb_only,
                                         bool (*gateway)(void), bool (*ipv6)(void))
{
    const uint8_t flags = (uint8_t)((hotspot ? 1u : 0u) | (hotspot_up ? 2u : 0u) |
                                    (usb_only ? 4u : 0u));
    const uint8_t plan = kvm_blood_net_health_probe_plan(flags);
    if (plan == 0) {
        return false;
    }
    if (plan == 1) {
        return true;
    }
    if (plan == 2) {
        return ipv6();
    }
    return gateway() || ipv6();
}

static inline bool net_health_wd_station(bool auto_mode, bool eth_up, bool wifi_known,
                                         bool usb_up)
{
    const uint8_t flags = (uint8_t)((auto_mode ? 1u : 0u) | (eth_up ? 2u : 0u) |
                                    (wifi_known ? 4u : 0u) | (usb_up ? 8u : 0u));
    return kvm_blood_net_health_wd_station_ok(flags);
}
