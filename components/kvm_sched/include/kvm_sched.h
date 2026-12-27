/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The scheduler: cron lines that fire an action on the device - Wake-on-LAN in
 * the morning, a runbook overnight, a reset on a timetable. It needs a wall
 * clock, so it brings up SNTP itself and does nothing until the clock is set.
 * Implemented in pure Blood (`blood/kvm_fw/sched_mod.blood`).
 */
#pragma once

#include "esp_err.h"
#include "kvm_blood.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define KVM_SCHED_NAME_MAX 48

typedef struct {
    bool enabled;          /* the master switch is on */
    bool clock_valid;      /* SNTP has set the time */
    char now[24];          /* local time, "YYYY-MM-DD HH:MM:SS", or "" */
    char tz[49];           /* the POSIX TZ in force */
    uint16_t count;        /* schedules defined */
    char last_name[KVM_SCHED_NAME_MAX]; /* the last one that fired */
    char last_action[16];
    char last_at[24];      /* when it fired, local time */
} kvm_sched_status_t;

/**
 * Carry out one device action, the same set a schedule can fire: "wol",
 * "usbwake" (power on over USB), "runbook" (@p arg is its name), "restart".
 * @p name labels it in the log and the status ("button", a schedule's name);
 * @p source says who asked. Quick: a runbook starts its own task. An empty
 * action does nothing. False when it could not be done, with a short reason in
 * @p why (may be NULL).
 */
static inline bool kvm_action_run(const char *name, const char *action, const char *arg,
                                  const char *source, char *why, size_t why_len)
{
    const char *nm = name ? name : "";
    const char *act = action ? action : "";
    const char *ag = arg ? arg : "";
    const char *src = source ? source : "";
    uint8_t dummy[1] = {0};
    uint8_t *wb = (why && why_len) ? (uint8_t *)why : dummy;
    const size_t wl = (why && why_len) ? why_len : sizeof(dummy);
    return kvm_blood_sched_action_run((const uint8_t *)nm, strlen(nm),
                                      (const uint8_t *)act, strlen(act),
                                      (const uint8_t *)ag, strlen(ag),
                                      (const uint8_t *)src, strlen(src),
                                      wb, wl);
}

/** Start the scheduler task and register the capability. Call once at boot. */
static inline void kvm_sched_init(void)
{
    kvm_blood_sched_init();
}

static inline void kvm_sched_status(kvm_sched_status_t *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    uint32_t flags_cnt[3] = {0};
    kvm_blood_sched_status(flags_cnt, 3,
                           (uint8_t *)out->now, sizeof(out->now),
                           (uint8_t *)out->tz, sizeof(out->tz),
                           (uint8_t *)out->last_name, sizeof(out->last_name),
                           (uint8_t *)out->last_action, sizeof(out->last_action),
                           (uint8_t *)out->last_at, sizeof(out->last_at));
    out->enabled = flags_cnt[0] != 0u;
    out->clock_valid = flags_cnt[1] != 0u;
    out->count = (uint16_t)flags_cnt[2];
}

/**
 * Fire the action of the named schedule now, ignoring its clock and its enabled
 * flag - the console's "Run now" and a test. ESP_ERR_NOT_FOUND if there is no
 * such schedule.
 */
static inline esp_err_t kvm_sched_run(const char *name)
{
    if (!name || !name[0]) {
        return ESP_ERR_NOT_FOUND;
    }
    return (esp_err_t)kvm_blood_sched_run((const uint8_t *)name, strlen(name));
}

/**
 * The button on the box: a push button on a free GPIO (the M5Stack Unit Button
 * on a Grove port, or any switch to ground). A short press and a long hold each
 * run one action from kvm_action_run, as the btn_* settings choose. Call once
 * at boot; it follows the settings as they change.
 */
static inline void kvm_button_init(void)
{
    kvm_blood_sched_button_init();
}

#ifdef __cplusplus
}
#endif
