/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host FFI round-trip test: exercises C -> Blood (@export kvm_blood_rtc_*) ->
 * Blood `extern service HalI2c` -> C (`kvm_blood_hal_i2c_{read,write}`) over
 * an in-memory 256-byte C register bank for all 4 RTC chips.
 */
#include "kvm_blood.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint8_t s_regs[256];
static bool s_fail_io;

bool kvm_blood_hal_i2c_read(uint8_t reg, uint8_t *dst, size_t len)
{
    if (s_fail_io) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        dst[i] = s_regs[(reg + i) & 0xffu];
    }
    return true;
}

bool kvm_blood_hal_i2c_write(uint8_t reg, const uint8_t *data, size_t len)
{
    if (s_fail_io) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        s_regs[(reg + i) & 0xffu] = data[i];
    }
    return true;
}

static int failures;
static void check(bool ok, const char *what)
{
    printf("%-64s %s\n", what, ok ? "ok" : "FAIL");
    if (!ok) {
        failures++;
    }
}

int main(void)
{
    /* DS3231 recognise, temp, write/read round-trip, OSF clear */
    memset(s_regs, 0, sizeof(s_regs));
    s_regs[0x11] = 25;
    s_regs[0x12] = 0x80; /* 25.50 C = 102 quarters */
    s_regs[0x0f] = 0x80; /* OSF set */
    check(kvm_blood_rtc_recognise(2), "C->Blood->C DS3231 recognise");
    int32_t q = 0;
    check(kvm_blood_rtc_temp_q(2, &q, 1) && q == 102, "C->Blood->C DS3231 temp (25.50 C)");
    check(kvm_blood_rtc_read(2) == -1, "C->Blood->C DS3231 OSF rejects stale time");
    const int64_t ts = 1798300800LL; /* 2026-12-26T16:00:00Z */
    check(kvm_blood_rtc_write(2, ts) && (s_regs[0x0f] & 0x80) == 0 &&
              kvm_blood_rtc_read(2) == ts,
          "C->Blood->C DS3231 write clears OSF and round-trips");

    /* PCF8563, PCF85063, PCF8523 round-trip */
    for (uint8_t chip = 3; chip <= 5; chip++) {
        memset(s_regs, 0, sizeof(s_regs));
        if (chip == 5) {
            s_regs[0x02] = 0xe0;
            check(kvm_blood_rtc_setup(chip) && s_regs[0x02] == 0x00,
                  "C->Blood->C PCF8523 setup enables battery switch-over");
        }
        check(kvm_blood_rtc_write(chip, ts) && kvm_blood_rtc_read(chip) == ts,
              "C->Blood->C PCF85xx write/read round-trip");
    }

    /* Fault propagation through `extern service HalI2c` */
    s_fail_io = true;
    check(kvm_blood_rtc_read(2) == -1 && !kvm_blood_rtc_write(2, ts) &&
              blood_last_trap_code() == 0,
          "C->Blood->C I2C NAK fails cleanly with zero traps");

    printf("%s\n", failures ? "FAILED" : "rtc ffi: all passed");
    return failures != 0;
}
