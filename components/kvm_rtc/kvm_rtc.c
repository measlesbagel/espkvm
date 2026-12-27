/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Battery-backed clock chips (DS3231, PCF8563/BM8563, PCF85063, PCF8523).
 *
 * All chip register sequences, BCD/UTC calendar math, and recognition heuristics
 * live in pure Blood (`blood/kvm_drivers/rtc.blood`) over `service I2cBus`.
 * This file stays a thin ESP-IDF shell owning I2C bus discovery, `settimeofday`,
 * logging, the FreeRTOS sync task, and the two `kvm_blood_hal_i2c_*` bus shims.
 */
#include "kvm_rtc.h"

#include <limits.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "kvm_blood.h"
#include "kvm_settings.h"

static const char *TAG = "rtc";

/* Before this the system clock is taken as unset (no NTP, no browser yet). */
#define CLOCK_VALID_EPOCH 1735689600LL /* 2025-01-01 */
#define SYNC_PERIOD_MIN 10
#define SYNC_DRIFT_S 2
/* Blood tasks require 8 KB of stack for trap frames and call guards. */
#define RTC_TASK_STACK_BYTES 8192

enum { CHIP_AUTO, CHIP_OFF, CHIP_DS3231, CHIP_PCF8563, CHIP_PCF85063, CHIP_PCF8523 };

typedef struct {
    const char *name;
    uint8_t chip_id;
    uint8_t addr;
    bool auto_detect;
    bool has_temp;
} rtc_chip_info_t;

static const rtc_chip_info_t k_chips[] = {
    [CHIP_DS3231] = {"DS3231", CHIP_DS3231, 0x68, true, true},
    [CHIP_PCF8563] = {"PCF8563", CHIP_PCF8563, 0x51, true, false},
    [CHIP_PCF85063] = {"PCF85063", CHIP_PCF85063, 0x51, false, false},
    [CHIP_PCF8523] = {"PCF8523", CHIP_PCF8523, 0x68, false, false},
};

static i2c_master_dev_handle_t s_dev;
static const rtc_chip_info_t *s_chip;
/* The chip's own thermometer, in quarter degrees (DS3231 only). */
static volatile int s_temp_q = INT32_MIN;

/* ---- Blood `extern service HalI2c` callbacks ---------------------------- */

bool kvm_blood_hal_i2c_read(uint8_t reg, uint8_t *dst, size_t len)
{
    if (!s_dev || (!dst && len > 0)) {
        return false;
    }
    return i2c_master_transmit_receive(s_dev, &reg, 1, dst, len, 100) == ESP_OK;
}

bool kvm_blood_hal_i2c_write(uint8_t reg, const uint8_t *data, size_t len)
{
    uint8_t buf[16];
    if (!s_dev || len + 1 > sizeof(buf) || (!data && len > 0)) {
        return false;
    }
    buf[0] = reg;
    if (len > 0) {
        memcpy(buf + 1, data, len);
    }
    return i2c_master_transmit(s_dev, buf, len + 1, 100) == ESP_OK;
}

/* ---- finding it ---------------------------------------------------------- */

static bool attach(i2c_master_bus_handle_t bus, const rtc_chip_info_t *d, bool must_recognise)
{
    if (i2c_master_probe(bus, d->addr, 50) != ESP_OK) {
        return false;
    }
    const i2c_device_config_t cfg = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = d->addr,
        .scl_speed_hz = 100000,
    };
    if (i2c_master_bus_add_device(bus, &cfg, &s_dev) != ESP_OK) {
        s_dev = NULL;
        return false;
    }
    if (must_recognise && !(d->auto_detect && kvm_blood_rtc_recognise(d->chip_id))) {
        i2c_master_bus_rm_device(s_dev);
        s_dev = NULL;
        return false;
    }
    s_chip = d;
    return true;
}

/* The second I2C bus, on @p sda / @p scl: made here, or taken over from the
   status OLED if it made it first on the same pins. */
static i2c_master_bus_handle_t own_bus(int sda, int scl)
{
    i2c_master_bus_handle_t bus = NULL;
    if (i2c_master_get_bus_handle(I2C_NUM_1, &bus) == ESP_OK && bus) {
        return bus; /* already made, for the OLED on the same pins */
    }
    const i2c_master_bus_config_t cfg = {
        .i2c_port = I2C_NUM_1,
        .sda_io_num = sda,
        .scl_io_num = scl,
        .clk_source = I2C_CLK_SRC_DEFAULT,
        .glitch_ignore_cnt = 7,
        .flags = {.enable_internal_pullup = 1},
    };
    if (i2c_new_master_bus(&cfg, &bus) != ESP_OK) {
        ESP_LOGW(TAG, "could not make an I2C bus on SDA %d / SCL %d", sda, scl);
        return NULL;
    }
    return bus;
}

/* The bus the operator wired it to: the capture board's, or the second one on
   pins of their own - which the status OLED may already have made. */
static i2c_master_bus_handle_t rtc_bus(i2c_master_bus_handle_t capture_bus)
{
    if (kvm_setting_int("rtc_bus") != 1) {
        return capture_bus;
    }
    const int sda = (int)kvm_setting_int("rtc_sda");
    const int scl = (int)kvm_setting_int("rtc_scl");
    if (sda < 0 || scl < 0) {
        ESP_LOGW(TAG, "clock chip on its own pins, but SDA or SCL is not set");
        return NULL;
    }
    return own_bus(sda, scl);
}

static bool auto_attach(i2c_master_bus_handle_t bus)
{
    return attach(bus, &k_chips[CHIP_DS3231], true) || attach(bus, &k_chips[CHIP_PCF8563], true);
}

/* ---- keeping it in step -------------------------------------------------- */

static void sync_task(void *arg)
{
    (void)arg;
    int minute = 0;
    for (;;) {
        int32_t q = 0;
        if (s_chip->has_temp && kvm_blood_rtc_temp_q(s_chip->chip_id, &q, 1)) {
            s_temp_q = (int)q;
        }
        vTaskDelay(pdMS_TO_TICKS(60 * 1000)); /* NTP or a sign-in usually comes within a minute */
        if (minute++ % SYNC_PERIOD_MIN != 0) {
            continue;
        }
        const time_t now = time(NULL);
        if ((long long)now < CLOCK_VALID_EPOCH) {
            continue;
        }
        const int64_t chip = kvm_blood_rtc_read(s_chip->chip_id);
        const int64_t diff = chip < 0 ? SYNC_DRIFT_S + 1 : chip - (int64_t)now;
        if (diff > SYNC_DRIFT_S || diff < -SYNC_DRIFT_S) {
            if (kvm_blood_rtc_write(s_chip->chip_id, (int64_t)now)) {
                ESP_LOGI(TAG, "%s set from the system clock (was %s)", s_chip->name,
                         chip < 0 ? "not set" : "off by more than 2 s");
            } else {
                ESP_LOGW(TAG, "could not write the %s", s_chip->name);
            }
        }
    }
}

void kvm_rtc_init(i2c_master_bus_handle_t capture_bus)
{
    const int choice = (int)kvm_setting_int("rtc_chip");
    if (s_dev || choice == CHIP_OFF) {
        return;
    }
    i2c_master_bus_handle_t bus = rtc_bus(capture_bus);
    if (!bus) {
        return;
    }
    if (choice == CHIP_AUTO) {
        bool found = auto_attach(bus);
        const int dsda = (int)kvm_setting_int("disp_sda");
        const int dscl = (int)kvm_setting_int("disp_scl");
        /* Only while the display is on: those pins may be a relay or a button
           otherwise, and must not be turned into an I2C bus behind its back. */
        if (!found && kvm_setting_int("rtc_bus") != 1 && kvm_setting_bool("disp_enable") &&
            dsda >= 0 && dscl >= 0) {
            i2c_master_bus_handle_t other = own_bus(dsda, dscl);
            if (other && auto_attach(other)) {
                found = true;
                bus = other;
                ESP_LOGI(TAG, "clock chip found on the display's bus (SDA %d / SCL %d)", dsda, dscl);
            }
        }
        if (!found) {
            if (i2c_master_probe(bus, 0x68, 50) == ESP_OK) {
                ESP_LOGW(TAG, "something answers at 0x68 but it is not a DS3231 (a DS1307, a "
                              "PCF8523, a motion sensor?) - left alone; a PCF8523 can be named "
                              "in Settings");
            }
            return; /* no clock chip: the device goes on as it always has */
        }
    } else if (choice < (int)(sizeof(k_chips) / sizeof(k_chips[0])) && k_chips[choice].name) {
        if (!attach(bus, &k_chips[choice], false)) {
            ESP_LOGW(TAG, "%s chosen in Settings, but nothing answers at 0x%02x",
                     k_chips[choice].name, k_chips[choice].addr);
            return;
        }
    } else {
        return;
    }

    if (kvm_blood_rtc_setup(s_chip->chip_id)) {
        ESP_LOGI(TAG, "%s: battery switch-over turned on", s_chip->name);
    }
    const int64_t chip = kvm_blood_rtc_read(s_chip->chip_id);
    if (chip < CLOCK_VALID_EPOCH) {
        ESP_LOGW(TAG, "%s found, but it holds no valid time yet; it is set once the device "
                      "learns the time (NTP, or a browser signing in)",
                 s_chip->name);
    } else if ((long long)time(NULL) < CLOCK_VALID_EPOCH) {
        const struct timeval tv = {.tv_sec = (time_t)chip};
        settimeofday(&tv, NULL);
        const time_t now = (time_t)chip;
        struct tm t;
        gmtime_r(&now, &t);
        char when[24];
        strftime(when, sizeof(when), "%Y-%m-%d %H:%M:%S", &t);
        ESP_LOGI(TAG, "%s found; clock set from it: %s UTC", s_chip->name, when);
    } else {
        ESP_LOGI(TAG, "%s found", s_chip->name);
    }
    xTaskCreate(sync_task, "rtc", RTC_TASK_STACK_BYTES, NULL, 2, NULL);
}

bool kvm_rtc_present(void)
{
    return s_dev != NULL;
}

const char *kvm_rtc_name(void)
{
    return s_chip ? s_chip->name : "";
}

bool kvm_rtc_temperature(float *celsius)
{
    const int q = s_temp_q;
    if (!s_dev || q == INT32_MIN) {
        return false;
    }
    *celsius = (float)q / 4.0f;
    return true;
}
