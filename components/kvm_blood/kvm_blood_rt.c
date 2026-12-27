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

/* Weak fallbacks for the BootPal hooks owned by main/main.c on firmware builds. */
__attribute__((weak)) void kvm_pal_init_logging(void) {}
__attribute__((weak)) int32_t kvm_pal_get_reset_reason(void) { return 0; }
__attribute__((weak)) void kvm_pal_boot_guard_read(uint32_t *state, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        state[i] = 0;
    }
}
__attribute__((weak)) void kvm_pal_boot_guard_write(uint32_t magic, uint8_t tries, uint8_t swapped)
{
    (void)magic;
    (void)tries;
    (void)swapped;
}
__attribute__((weak)) bool kvm_pal_boot_guard_try_swap_and_restart(void) { return false; }
__attribute__((weak)) void kvm_pal_boot_guard_arm_healthy_timer(uint32_t ms) { (void)ms; }
__attribute__((weak)) void kvm_pal_set_boot_stage(uint32_t stage) { (void)stage; }
__attribute__((weak)) bool kvm_pal_init_storage_and_settings(void) { return false; }
__attribute__((weak)) int32_t kvm_pal_log_level_setting(void) { return 2; }
__attribute__((weak)) void kvm_pal_apply_log_level(int32_t level) { (void)level; }
__attribute__((weak)) bool kvm_pal_init_platform_hw(void) { return false; }
__attribute__((weak)) bool kvm_pal_start_network(void) { return false; }
__attribute__((weak)) bool kvm_pal_start_web_server(void) { return false; }
__attribute__((weak)) void kvm_pal_confirm_ota_or_trial(void) {}
__attribute__((weak)) void kvm_pal_start_services(void) {}
__attribute__((weak)) bool kvm_pal_start_usb_hid(void) { return false; }
__attribute__((weak)) void kvm_pal_start_automation_and_capture(bool usb_ok) { (void)usb_ok; }
__attribute__((weak)) void kvm_pal_apply_media_selection(void) {}
__attribute__((weak)) void kvm_pal_apply_serial(void) {}
__attribute__((weak)) void kvm_pal_apply_mqtt(void) {}
__attribute__((weak)) void kvm_pal_notify_mqtt(void) {}
__attribute__((weak)) void kvm_pal_report_ota_cap(void) {}
__attribute__((weak)) void kvm_pal_finish_boot(void) {}
