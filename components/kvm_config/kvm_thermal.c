/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin ESP-IDF temperature sensor + task shim; the hysteresis state machine
 * and FPS throttling policy live in Blood (`blood/kvm_core/thermal_policy.blood`).
 */
#include "kvm_thermal.h"

#include "driver/temperature_sensor.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"

#include "kvm_blood.h"
#include "kvm_settings.h"

#define TAG "thermal"

_Static_assert(KVM_THERMAL_NORMAL == 0 && KVM_THERMAL_HOT == 1 && KVM_THERMAL_CRITICAL == 2 &&
                   KVM_THERMAL_UNKNOWN == 3,
               "kvm_thermal_state_t must match blood/kvm_core/thermal_policy.blood");

#define SENSOR_RANGE_MIN 20
#define SENSOR_RANGE_MAX 100
#define SAMPLE_INTERVAL_MS 1000

static temperature_sensor_handle_t s_sensor;
static volatile float s_celsius;
static volatile kvm_thermal_state_t s_state = KVM_THERMAL_UNKNOWN;

float kvm_thermal_celsius(void)
{
    return s_celsius;
}

int32_t kvm_thermal_celsius_dc(void)
{
    return (int32_t)(s_celsius * 10.0f);
}

kvm_thermal_state_t kvm_thermal_state(void)
{
    return s_state;
}

int32_t kvm_thermal_state_i32(void)
{
    return (int32_t)s_state;
}

const char *kvm_thermal_state_name(kvm_thermal_state_t state)
{
    switch (state) {
    case KVM_THERMAL_NORMAL: return "normal";
    case KVM_THERMAL_HOT: return "hot";
    case KVM_THERMAL_CRITICAL: return "critical";
    default: return "unknown";
    }
}

int kvm_thermal_fps_limit(int configured_fps)
{
    return (int)kvm_blood_thermal_fps_limit((int32_t)s_state, (int32_t)configured_fps);
}

static void thermal_task(void *arg)
{
    (void)arg;
    kvm_thermal_state_t state = KVM_THERMAL_NORMAL;

    for (;;) {
        float c = 0.0f;
        if (temperature_sensor_get_celsius(s_sensor, &c) == ESP_OK) {
            s_celsius = c;
            const bool guard = kvm_setting_bool("therm_guard");
            const int32_t temp_dc = (int32_t)(c >= 0.0f ? c * 10.0f + 0.5f : c * 10.0f - 0.5f);
            const kvm_thermal_state_t next = (kvm_thermal_state_t)kvm_blood_thermal_step(
                (int32_t)state, temp_dc, guard, kvm_setting_int("therm_warn"),
                kvm_setting_int("therm_stop"));
            if (next != state) {
                if (!guard) {
                    ESP_LOGW(TAG, "thermal guard switched off at %.1f C", c);
                } else {
                    ESP_LOGW(TAG, "%.1f C: %s -> %s", c, kvm_thermal_state_name(state),
                             kvm_thermal_state_name(next));
                }
            }
            state = next;
            s_state = state;
        }
        vTaskDelay(pdMS_TO_TICKS(SAMPLE_INTERVAL_MS));
    }
}

void kvm_thermal_init(void)
{
    if (s_sensor) {
        return;
    }
    const temperature_sensor_config_t cfg =
        TEMPERATURE_SENSOR_CONFIG_DEFAULT(SENSOR_RANGE_MIN, SENSOR_RANGE_MAX);
    esp_err_t err = temperature_sensor_install(&cfg, &s_sensor);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "sensor install: %s", esp_err_to_name(err));
        s_sensor = NULL;
        return;
    }
    err = temperature_sensor_enable(s_sensor);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "sensor enable: %s", esp_err_to_name(err));
        temperature_sensor_uninstall(s_sensor);
        s_sensor = NULL;
        return;
    }
    s_state = KVM_THERMAL_NORMAL;
    xTaskCreate(thermal_task, "kvm_therm", 2048, NULL, 3, NULL);
}
