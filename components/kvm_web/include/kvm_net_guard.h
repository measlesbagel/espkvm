/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The safety net for a device nobody can walk up to.
 *
 * A network change on trial: a settings change that can cut the device off
 * (Wi-Fi, address, Tailscale, WireGuard) keeps the old values, and if the
 * device is not back on the network within 10 minutes of the change taking
 * effect, they are put back and the device restarts (setting net_trial).
 *
 * A network watchdog: with no working network for a long time, restart, with
 * the wait growing each time (setting net_watchdog). It covers a Wi-Fi chip
 * that did not start or stopped answering, and whatever nobody foresaw.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#include "esp_err.h"
#include "esp_http_server.h"
#include "kvm_blood.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Start the trial left by the last boot, if any, and the watchdog. Once, after
 *  the network and the VPN workers exist. */
static inline void kvm_net_guard_start(void)
{
    kvm_blood_net_svc_start();
}

/** Before a settings PUT is applied: note which link settings it changes and
 *  keep their current values. @p req is the request, for the path it came by. */
static inline void kvm_net_guard_before_put(const char *json, httpd_req_t *req)
{
    (void)req;
    if (!json) {
        const uint8_t empty = 0;
        kvm_blood_net_svc_before_put(&empty, 0);
        return;
    }
    kvm_blood_net_svc_before_put((const uint8_t *)json, strlen(json));
}

/** After the PUT: @p applied says whether the values were written. */
static inline void kvm_net_guard_after_put(bool applied)
{
    kvm_blood_net_svc_after_put(applied);
}

/** A signed-in request was served: the device is reachable. Cheap. */
static inline void kvm_net_guard_seen(httpd_req_t *req)
{
    (void)req;
    kvm_blood_net_svc_seen();
}

/** Drop a pending trial without putting anything back (settings reset, the
 *  button reset at start-up). */
static inline void kvm_net_guard_forget(void)
{
    kvm_blood_net_svc_forget();
}

/** True when @p req came over Tailscale (to the device's tailnet address). */
static inline bool kvm_net_guard_via_tailscale(httpd_req_t *req)
{
    (void)req;
    return false;
}

/** Seconds left on a running trial, 0 when none. */
static inline uint32_t kvm_net_guard_trial_left(void)
{
    return kvm_blood_net_svc_trial_left();
}

/**
 * Undoing the network change on trial would turn the USB network back on. Until
 * it is kept, the old BIOS keyboard and a pad-only gamepad stay refused
 * (kvm_settings_usb_net_trial()).
 */
static inline bool kvm_net_guard_restores_usb_net(void)
{
    return kvm_blood_net_snap_holds_usb_net();
}

/** What the last revert put back and why, "" when nothing was reverted. */
static inline const char *kvm_net_guard_last_revert(void)
{
    const uint64_t ptr = kvm_blood_net_svc_last_revert_ptr();
    return ptr ? (const char *)(uintptr_t)ptr : "";
}

#ifdef __cplusplus
}
#endif
