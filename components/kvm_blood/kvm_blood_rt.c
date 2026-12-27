/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C bridge exposing the Blood runtime's per-task trap status and weak
 * fallback HAL hooks so standalone host tests that do not link hardware
 * drivers still link cleanly against `libkvm_blood.a`.
 */
#include "kvm_blood.h"
#ifdef ESP_PLATFORM
#include "esp_rom_sys.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#endif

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
#ifdef ESP_PLATFORM
    vTaskDelay(pdMS_TO_TICKS(ms > 0 ? ms : 1));
#else
    (void)ms;
#endif
}

__attribute__((weak)) void kvm_blood_hal_delay_us(uint32_t us)
{
#ifdef ESP_PLATFORM
    esp_rom_delay_us(us);
#else
    (void)us;
#endif
}

__attribute__((weak)) bool kvm_blood_hal_oled_write(uint8_t ctrl, const uint8_t *payload, size_t len)
{
    (void)ctrl;
    (void)payload;
    (void)len;
    return false;
}

__attribute__((weak)) bool kvm_blood_hal_i2c32_read(uint32_t reg, uint32_t *out_val, size_t len)
{
    (void)reg;
    if (out_val && len > 0) {
        out_val[0] = 0;
    }
    return false;
}

__attribute__((weak)) bool kvm_blood_hal_i2c32_write(uint32_t reg, uint32_t val)
{
    (void)reg;
    (void)val;
    return false;
}

__attribute__((weak)) bool kvm_blood_hal_lt_i2c_read(uint8_t reg, uint8_t *dst, size_t len)
{
    (void)reg;
    (void)dst;
    (void)len;
    return false;
}

__attribute__((weak)) bool kvm_blood_hal_lt_i2c_write(uint8_t reg, const uint8_t *data, size_t len)
{
    (void)reg;
    (void)data;
    (void)len;
    return false;
}
