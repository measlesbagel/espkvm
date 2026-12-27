/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C bridge exposing the Blood runtime's per-task trap status and weak
 * fallback HAL hooks so standalone host tests that do not link hardware
 * drivers still link cleanly against `libkvm_blood.a`.
 */
#include "kvm_blood.h"

int32_t kvm_blood_last_trap_code(void)
{
    return blood_last_trap_code();
}

const char *kvm_blood_last_trap_msg(void)
{
    return blood_last_trap_msg();
}

__attribute__((weak)) bool kvm_blood_hal_i2c_read(uint8_t reg, uint8_t *dst, size_t len)
{
    (void)reg;
    (void)dst;
    (void)len;
    return false;
}

__attribute__((weak)) bool kvm_blood_hal_i2c_write(uint8_t reg, const uint8_t *data, size_t len)
{
    (void)reg;
    (void)data;
    (void)len;
    return false;
}

__attribute__((weak)) bool kvm_blood_hal_i2c16_read(uint16_t reg, uint8_t *dst, size_t len)
{
    (void)reg;
    (void)dst;
    (void)len;
    return false;
}

__attribute__((weak)) bool kvm_blood_hal_i2c16_write(uint16_t reg, const uint8_t *data, size_t len)
{
    (void)reg;
    (void)data;
    (void)len;
    return false;
}

__attribute__((weak)) void kvm_blood_hal_delay_ms(uint32_t ms)
{
    (void)ms;
}

__attribute__((weak)) bool kvm_blood_hal_oled_write(uint8_t ctrl, const uint8_t *payload, size_t len)
{
    (void)ctrl;
    (void)payload;
    (void)len;
    return false;
}
