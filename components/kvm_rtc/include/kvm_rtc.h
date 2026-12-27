/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * An optional battery-backed clock (DS3231, PCF8563/BM8563, PCF85063, PCF8523)
 * on the capture I2C bus or its own I2C bus, so the device knows the time after
 * a restart with no network to ask - which signed file names and two-factor
 * codes both need. Without one, nothing changes.
 *
 * All runtime state, I2C discovery, chip attachment, clock restore, temperature
 * caching, and the periodic sync task live in blood/kvm_fw/rtc_mod.blood.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "driver/i2c_master.h"
#include "kvm_blood.h"

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Look for the clock chip the settings ask for (rtc_chip, rtc_bus, rtc_sda,
 * rtc_scl) - on @p bus, the capture board's, unless it is wired to pins of its
 * own. If it holds a valid time and the system clock
 * is unset, set the system clock from it. Then keep it in step: once the
 * system clock is right (NTP, or a browser at sign-in), the time is written
 * back to the chip. Call once, as early as the bus exists.
 */
static inline void kvm_rtc_init(i2c_master_bus_handle_t bus)
{
    kvm_blood_rtc_svc_init((uint64_t)(uintptr_t)bus);
}

/** A clock chip answered on the bus. */
static inline bool kvm_rtc_present(void)
{
    return kvm_blood_rtc_svc_present();
}

/* Chip IDs matching blood/kvm_shared/rtc.blood (`RTC_CHIP_*`). */
enum {
    KVM_RTC_CHIP_DS3231 = 2,
    KVM_RTC_CHIP_PCF8563 = 3,
    KVM_RTC_CHIP_PCF85063 = 4,
    KVM_RTC_CHIP_PCF8523 = 5,
};

/** Which one: "DS3231", "PCF8563", "PCF85063", "PCF8523", or "" without one. */
static inline const char *kvm_rtc_name(void)
{
    switch (kvm_blood_rtc_svc_chip_id()) {
    case KVM_RTC_CHIP_DS3231:
        return "DS3231";
    case KVM_RTC_CHIP_PCF8563:
        return "PCF8563";
    case KVM_RTC_CHIP_PCF85063:
        return "PCF85063";
    case KVM_RTC_CHIP_PCF8523:
        return "PCF8523";
    default:
        return "";
    }
}

/** The clock chip's thermometer (the air by the board), read once a minute. */
static inline bool kvm_rtc_temperature(float *celsius)
{
    if (!celsius) {
        return false;
    }
    int32_t q = 0;
    if (!kvm_blood_rtc_svc_temp_q(&q, 1)) {
        return false;
    }
    *celsius = (float)q / 4.0f;
    return true;
}

#ifdef __cplusplus
}
#endif
