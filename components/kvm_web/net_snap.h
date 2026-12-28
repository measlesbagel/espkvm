/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The way back from a network change on trial (net_guard.c): a JSON object of
 * the link settings as they were, each value a string, and whether undoing the
 * change would turn the USB network back on. While it would, the settings
 * count the network as on (kvm_settings_usb_net_trial), so nothing that leaves
 * it no room is saved meanwhile; that holds until the put-back is written.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "kvm_blood.h"
#include "kvm_settings.h"

/** @p d's current value, as the snapshot stores it. */
static inline void net_snap_value_str(const kvm_setting_t *d, char *out, size_t cap)
{
    if (!out || cap == 0) {
        return;
    }
    if (!d || !d->key) {
        out[0] = '\0';
        return;
    }
    kvm_blood_net_snap_value_str((const uint8_t *)d->key, strlen(d->key), (uint8_t *)out, cap);
}

/** Hold the USB network on while @p snap is the way back, if it has it on. */
static inline void net_snap_hold(const char *snap)
{
    if (!snap) {
        const uint8_t empty = 0;
        kvm_blood_net_snap_hold(&empty, 0);
        return;
    }
    kvm_blood_net_snap_hold((const uint8_t *)snap, strlen(snap));
}

/** The change was kept or forgotten: nothing will turn the network back on. */
static inline void net_snap_release(void)
{
    kvm_blood_net_snap_release();
}

/** Undoing the change on trial would turn the USB network back on. */
static inline bool net_snap_holds_usb_net(void)
{
    return kvm_blood_net_snap_holds_usb_net();
}

/**
 * Write @p snap's values back, then release the hold: until every value is
 * written, the settings still count the USB network as on.
 * @return how many values were put back
 */
static inline int net_snap_put_back(const char *snap)
{
    if (!snap) {
        const uint8_t empty = 0;
        return kvm_blood_net_snap_put_back(&empty, 0);
    }
    return kvm_blood_net_snap_put_back((const uint8_t *)snap, strlen(snap));
}
