/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Picks the device profile for the attached device from USB OS fingerprinting.
 */
#include "profile_auto.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_log.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "kvm_profiles.h"
#include "kvm_settings.h"
#include "usb_hid.h"

static const char *TAG = "prof_auto";

#define SETTLE_S 3
#define RESTART_STILL_S 10
#define RESTART_UPTIME_S 20
#define CALM_UPTIME_S 300

static const char *const k_boot_keys[] = {"usb_pad", "usb_legacy", "edid_prof"};
static int32_t s_boot_val[sizeof(k_boot_keys) / sizeof(k_boot_keys[0])];
static uint8_t s_boot_profile;

static void take_boot_values(void)
{
    for (size_t i = 0; i < sizeof(k_boot_keys) / sizeof(k_boot_keys[0]); i++) {
        s_boot_val[i] = kvm_setting_int(k_boot_keys[i]);
    }
    s_boot_profile = kvm_profiles_active();
}

static bool boot_values_moved(void)
{
    for (size_t i = 0; i < sizeof(k_boot_keys) / sizeof(k_boot_keys[0]); i++) {
        if (kvm_setting_int(k_boot_keys[i]) != s_boot_val[i]) {
            return true;
        }
    }
    return false;
}

static void task(void *arg)
{
    (void)arg;
    char os[12], fp[32], last[32] = "", acted[32] = "";
    int still = 0;
    bool calm_done = false;

    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(1000));
        const int64_t up_s = esp_timer_get_time() / 1000000;
        if (!calm_done && up_s >= CALM_UPTIME_S) {
            kvm_profiles_uptime_ok();
            calm_done = true;
        }
        if (!kvm_profiles_any()) {
            continue;
        }

        os[0] = '\0';
        const char *guess = usb_hid_target_os();
        if (guess && strcmp(guess, "unknown") != 0) {
            strlcpy(os, guess, sizeof(os));
        }
        if (os[0]) {
            snprintf(fp, sizeof(fp), "||%s", os);
        } else {
            fp[0] = '\0';
        }
        const kvm_prof_seen_t seen = {"", "", os};
        kvm_profiles_note_seen(&seen, fp);

        if (strcmp(fp, last) != 0) {
            strlcpy(last, fp, sizeof(last));
            still = 0;
            continue;
        }
        still++;
        if (fp[0] && still >= SETTLE_S && strcmp(fp, acted) != 0) {
            strlcpy(acted, fp, sizeof(acted));
            (void)kvm_profiles_device_settled(&seen, fp);
        }
        if (kvm_profiles_active() == s_boot_profile) {
            take_boot_values();
        }
        if (still >= RESTART_STILL_S && up_s >= RESTART_UPTIME_S && !kvm_profiles_manual() &&
            boot_values_moved()) {
            if (kvm_profiles_restart_allowed()) {
                ESP_LOGW(TAG, "the profile changes the gamepad or the EDID: restarting to apply it");
                vTaskDelay(pdMS_TO_TICKS(200));
                esp_restart();
            }
            take_boot_values();
        }
    }
}

void profile_auto_start(void)
{
    take_boot_values();
    if (xTaskCreate(task, "prof_auto", 3072, NULL, 2, NULL) != pdPASS) {
        ESP_LOGE(TAG, "task not started; profiles are picked by hand only");
    }
}
