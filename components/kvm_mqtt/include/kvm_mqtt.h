/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Optional MQTT bridge: reports the device's live state to an MQTT broker and,
 * through Home Assistant's MQTT discovery, appears there as one device with a
 * handful of sensors (temperature, viewers, video mode, target power, ...) and
 * buttons (power/reset/force-off, Wake-on-LAN, restart). All runtime state,
 * discovery, state reporting, and command handling live in
 * blood/kvm_fw/mqtt_mod.blood.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "esp_err.h"
#include "kvm_blood.h"

#ifdef __cplusplus
extern "C" {
#endif

/** Create the worker task and internal state. Does not connect. */
static inline esp_err_t kvm_mqtt_init(void)
{
    return (esp_err_t)kvm_blood_mqtt_svc_init();
}

/**
 * Reconcile the client with the mqtt_* settings: connect (or reconnect with new
 * parameters) when enabled and a broker host is set, otherwise stop and free the
 * client. Safe to call repeatedly - e.g. whenever a setting changes.
 */
static inline esp_err_t kvm_mqtt_apply(void)
{
    return (esp_err_t)kvm_blood_mqtt_svc_apply();
}

/**
 * Re-publish discovery and state now, if connected. Call after something that
 * changes which entities should exist (e.g. ATX became available) so Home
 * Assistant learns about it without waiting for the next reconnect.
 */
static inline void kvm_mqtt_notify(void)
{
    kvm_blood_mqtt_svc_notify();
}

/**
 * Report the bridge's state for the UI. @p enabled is whether a client is
 * running at all (MQTT turned on with a broker set); @p connected is whether it
 * currently has a live session with the broker. Either pointer may be NULL.
 */
static inline void kvm_mqtt_status(bool *enabled, bool *connected)
{
    uint8_t flags[2] = {0, 0};
    kvm_blood_mqtt_svc_status(flags, 2u);
    if (enabled) {
        *enabled = flags[0] != 0u;
    }
    if (connected) {
        *connected = flags[1] != 0u;
    }
}

#ifdef __cplusplus
}
#endif
