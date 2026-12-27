/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * One task looks at the clock about every twenty seconds. When the wall clock
 * is set (over SNTP) and the minute has turned, it walks the schedules and
 * fires the ones whose cron matches this minute - at most once a minute, so a
 * job cannot run twice. The scripts live in the `schedules_json` setting, the
 * same shape as macros and runbooks.
 */
#include "esp_attr.h"
#include "kvm_sched.h"

#include "cJSON.h"
#include "esp_log.h"
#include "esp_sntp.h"
#include "esp_system.h"
#include "ethernet.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "usb_hid.h"
#include "kvm_caps.h"
#include "kvm_settings.h"
#include "nvs.h"
#include "sdkconfig.h"
#include "runbook.h"
#include "sched_cron.h"
#include "kvm_task.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const char *TAG = "sched";

#define TASK_STACK 8192
#define TASK_PRIO 4
#define TICK_MS 20000
/* A real time is anything after 2020; before SNTP the clock sits at the epoch. */
#define CLOCK_SET_AFTER 1600000000

static SemaphoreHandle_t s_lock;
static kvm_sched_status_t s_status;
static bool s_sntp_up;
static char s_tz[49]; /* sched_tz takes 48 */
static int s_last_min = -1; /* the minute last evaluated; -1 = none yet */
/* The minute last evaluated, as minutes since the epoch, kept over a restart:
 * the clock survives esp_restart, so a "restart" schedule would otherwise run
 * again in its own minute after the reboot it caused. */
#define FIRED_MAGIC 0x5c4ed01eu
static RTC_NOINIT_ATTR uint32_t s_fired_min;
static RTC_NOINIT_ATTR uint32_t s_fired_magic;

static void status_last(const char *name, const char *action)
{
    time_t now = time(NULL);
    struct tm t;
    localtime_r(&now, &t);
    xSemaphoreTake(s_lock, portMAX_DELAY);
    strlcpy(s_status.last_name, name, sizeof(s_status.last_name));
    strlcpy(s_status.last_action, action, sizeof(s_status.last_action));
    strftime(s_status.last_at, sizeof(s_status.last_at), "%Y-%m-%d %H:%M:%S", &t);
    xSemaphoreGive(s_lock);
}

/* Carry out one action. Everything here is quick except a runbook, which starts
   its own task and returns at once. False with a short reason in @p why when it
   could not be done. */
static bool dispatch(const char *name, const char *action, const char *arg, const char *source,
                     char *why, size_t why_len)
{
    char none[1];
    if (!why || !why_len) {
        why = none;
        why_len = sizeof(none);
    }
    why[0] = '\0';
    bool ok = true;
    ESP_LOGI(TAG, "%s: %s%s%s (%s)", name, action, arg && arg[0] ? " " : "", arg ? arg : "", source);
    if (strcmp(action, "wol") == 0) {
        if (kvm_wol_send(kvm_setting_str("pwr_wol_mac")) != ESP_OK) {
            snprintf(why, why_len, "no target MAC");
            ok = false;
        }
    } else if (strcmp(action, "usbwake") == 0) {
        if (usb_hid_power_on() == USB_HID_POWER_NO_ANSWER) {
            ESP_LOGW(TAG, "%s: the target did not answer the USB wake signal", name);
            snprintf(why, why_len, "no answer yet");
            ok = false;
        }
    } else if (strcmp(action, "runbook") == 0) {
        const esp_err_t err = runbook_start(arg ? arg : "", source, NULL, 0);
        if (err != ESP_OK) {
            ESP_LOGW(TAG, "%s: runbook \"%s\": %s", name, arg ? arg : "", esp_err_to_name(err));
            snprintf(why, why_len, "runbook did not start");
            ok = false;
        }
    } else if (strcmp(action, "restart") == 0) {
        ESP_LOGW(TAG, "%s: restarting the device on schedule", name);
        vTaskDelay(pdMS_TO_TICKS(200));
        esp_restart();
    } else {
        ESP_LOGW(TAG, "%s: unsupported action \"%s\"", name, action);
        snprintf(why, why_len, "unsupported action");
        return false;
    }
    status_last(name, action);
    return ok;
}

/* Walk the schedules and fire the ones matching @p t. */
static uint16_t evaluate(const struct tm *t)
{
    cJSON *list = cJSON_Parse(kvm_setting_str("schedules_json"));
    uint16_t count = 0;
    const cJSON *item;
    cJSON_ArrayForEach(item, list) {
        count++;
        const cJSON *jn = cJSON_GetObjectItem(item, "name");
        const cJSON *jc = cJSON_GetObjectItem(item, "cron");
        const cJSON *ja = cJSON_GetObjectItem(item, "action");
        const cJSON *jarg = cJSON_GetObjectItem(item, "arg");
        const cJSON *je = cJSON_GetObjectItem(item, "enabled");
        if (je && !cJSON_IsTrue(je)) {
            continue;
        }
        if (!cJSON_IsString(jn) || !cJSON_IsString(jc) || !cJSON_IsString(ja)) {
            continue;
        }
        cron_t c;
        if (!cron_parse(jc->valuestring, &c, NULL, 0) || !cron_match(&c, t)) {
            continue;
        }
        dispatch(jn->valuestring, ja->valuestring, cJSON_IsString(jarg) ? jarg->valuestring : NULL,
                 "schedule", NULL, 0);
    }
    cJSON_Delete(list);
    return count;
}

static void apply_tz(void)
{
    const char *tz = kvm_setting_str("sched_tz");
    if (tz[0] && strcmp(tz, s_tz) != 0) {
        strlcpy(s_tz, tz, sizeof(s_tz));
        setenv("TZ", s_tz, 1);
        tzset();
        s_last_min = -1; /* a zone change re-bases the minute */
    }
}

static void start_sntp(void)
{
    if (s_sntp_up || esp_sntp_enabled()) {
        s_sntp_up = true;
        return;
    }
    esp_sntp_setoperatingmode(ESP_SNTP_OPMODE_POLL);
    esp_sntp_setservername(0, kvm_setting_str("sched_ntp"));
    esp_sntp_init();
    s_sntp_up = true;
    ESP_LOGI(TAG, "SNTP started (%s)", kvm_setting_str("sched_ntp"));
}

static void task(void *arg)
{
    (void)arg;
    for (;;) {
        const bool on = kvm_setting_bool("sched_enable");
        /* The zone always: recordings are named in local time too. */
        apply_tz();
        if (on || kvm_setting_bool("time_sync")) {
            start_sntp();
        }
        const time_t now = time(NULL);
        const bool valid = now > CLOCK_SET_AFTER;

        struct tm t;
        localtime_r(&now, &t);
        char nowstr[24] = "";
        if (valid) {
            strftime(nowstr, sizeof(nowstr), "%Y-%m-%d %H:%M:%S", &t);
        }

        xSemaphoreTake(s_lock, portMAX_DELAY);
        s_status.enabled = on;
        s_status.clock_valid = valid;
        strlcpy(s_status.now, nowstr, sizeof(s_status.now));
        strlcpy(s_status.tz, s_tz, sizeof(s_status.tz));
        xSemaphoreGive(s_lock);

        if (on && valid && t.tm_min != s_last_min) {
            s_last_min = t.tm_min;
            const uint32_t m = (uint32_t)(now / 60);
            const bool done_before_restart = s_fired_magic == FIRED_MAGIC && s_fired_min == m;
            s_fired_min = m;
            s_fired_magic = FIRED_MAGIC;
            const uint16_t count = done_before_restart ? s_status.count : evaluate(&t);
            xSemaphoreTake(s_lock, portMAX_DELAY);
            s_status.count = count;
            xSemaphoreGive(s_lock);
        }
        vTaskDelay(pdMS_TO_TICKS(TICK_MS));
    }
}

bool kvm_action_run(const char *name, const char *action, const char *arg, const char *source,
                    char *why, size_t why_len)
{
    if (!action || !action[0]) {
        return true;
    }
    return dispatch(name ? name : source, action, arg, source, why, why_len);
}

void kvm_sched_init(void)
{
    s_lock = xSemaphoreCreateMutex();
    kvm_cap_report(KVM_CAP_SCHED, true, NULL);
    if (kvm_task_create_quiet(task, "sched", TASK_STACK, NULL, TASK_PRIO, NULL) != pdPASS) {
        ESP_LOGE(TAG, "could not start the scheduler task");
    }
}

void kvm_sched_status(kvm_sched_status_t *out)
{
    xSemaphoreTake(s_lock, portMAX_DELAY);
    *out = s_status;
    xSemaphoreGive(s_lock);
}

esp_err_t kvm_sched_run(const char *name)
{
    if (!name || !*name) {
        return ESP_ERR_NOT_FOUND;
    }
    cJSON *list = cJSON_Parse(kvm_setting_str("schedules_json"));
    esp_err_t rc = ESP_ERR_NOT_FOUND;
    const cJSON *item;
    cJSON_ArrayForEach(item, list) {
        const cJSON *jn = cJSON_GetObjectItem(item, "name");
        const cJSON *ja = cJSON_GetObjectItem(item, "action");
        const cJSON *jarg = cJSON_GetObjectItem(item, "arg");
        if (cJSON_IsString(jn) && cJSON_IsString(ja) && strcmp(jn->valuestring, name) == 0) {
            dispatch(jn->valuestring, ja->valuestring,
                     cJSON_IsString(jarg) ? jarg->valuestring : NULL, "console", NULL, 0);
            rc = ESP_OK;
            break;
        }
    }
    cJSON_Delete(list);
    return rc;
}
