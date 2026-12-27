/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Runbooks: a script of keys to send and phrases to wait for, run on the
 * device itself so it carries on when the browser tab is gone. One at a time.
 */
#pragma once

#include "esp_err.h"
#include "kvm_blood.h"
#include "runbook_script.h"

#include <stdbool.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RUNBOOK_NAME_MAX 48
#define RUNBOOK_LINE_MAX 96

typedef enum {
    RUNBOOK_IDLE,    /* nothing has run since boot */
    RUNBOOK_RUNNING,
    RUNBOOK_DONE,    /* the last run reached its end */
    RUNBOOK_FAILED,  /* the last run stopped at a step; see message */
    RUNBOOK_STOPPED, /* somebody stopped the last run */
} runbook_state_t;

#ifndef __cplusplus
_Static_assert(RUNBOOK_IDLE == 0 && RUNBOOK_RUNNING == 1 && RUNBOOK_DONE == 2 &&
               RUNBOOK_FAILED == 3 && RUNBOOK_STOPPED == 4,
               "runbook_state_t ordinals must match Blood RB_STATE_*");
#endif

typedef struct {
    runbook_state_t state;
    char name[RUNBOOK_NAME_MAX];
    uint16_t step;               /* 1-based; the one running, or the one it ended on */
    uint16_t steps;
    char line[RUNBOOK_LINE_MAX]; /* that step as written */
    char message[RB_ERR_MAX];    /* why it ended, in words */
    uint32_t elapsed_ms;         /* of the run so far, or of the whole run */
} runbook_status_t;

/** Register the capability. Call once at boot, after the HID stack is up. */
static inline void runbook_init(void)
{
    kvm_blood_runbook_init();
}

/**
 * Start the runbook called @p name from the `runbooks_json` setting.
 * @param source who asked ("console", "mqtt"), for the log.
 * @param err    RB_ERR_MAX bytes for the parse error when the script is bad.
 * @return ESP_ERR_NOT_FOUND     no runbook of that name
 *         ESP_ERR_INVALID_STATE one is already running
 *         ESP_ERR_INVALID_ARG   the script does not parse; @p err says where
 *         ESP_ERR_NOT_SUPPORTED no USB target to send keys to
 *         ESP_ERR_NO_MEM        no room for the task or its buffers
 */
static inline esp_err_t runbook_start(const char *name, const char *source, char *err, size_t err_cap)
{
    const uint8_t *name_ptr = name ? (const uint8_t *)name : NULL;
    const size_t name_len = name ? strlen(name) : 0u;
    const uint8_t *src_ptr = source ? (const uint8_t *)source : NULL;
    const size_t src_len = source ? strlen(source) : 0u;
    uint8_t *err_ptr = (err && err_cap) ? (uint8_t *)err : NULL;
    const size_t err_len = (err && err_cap) ? err_cap : 0u;
    return (esp_err_t)kvm_blood_runbook_start(
        name_ptr, name_len, src_ptr, src_len, err_ptr, err_len);
}

/** Ask the running one to stop at its next step. ESP_ERR_INVALID_STATE if none. */
static inline esp_err_t runbook_stop(void)
{
    return (esp_err_t)kvm_blood_runbook_stop();
}

static inline bool runbook_busy(void)
{
    return kvm_blood_runbook_busy();
}

static inline void runbook_get_status(runbook_status_t *out)
{
    if (!out) {
        return;
    }
    uint32_t fields[4] = {0, 0, 0, 0};
    memset(out, 0, sizeof(*out));
    kvm_blood_runbook_get_status(
        fields, 4u,
        (uint8_t *)out->name, sizeof(out->name),
        (uint8_t *)out->line, sizeof(out->line),
        (uint8_t *)out->message, sizeof(out->message));
    out->state = (runbook_state_t)fields[0];
    out->step = (uint16_t)fields[1];
    out->steps = (uint16_t)fields[2];
    out->elapsed_ms = fields[3];
}

/**
 * Press @p chords one after another, space between them: "scrolllock
 * scrolllock 2" is a KVM switch's hotkey. A run of digits ("12") is pressed
 * digit by digit. Blocks while it types. False when a runbook is typing, there
 * is no USB target, or a chord does not parse (nothing is sent then).
 */
static inline bool runbook_keys(const char *chords)
{
    if (!chords) {
        return false;
    }
    return kvm_blood_runbook_keys((const uint8_t *)chords, strlen(chords));
}

/**
 * A number that changes whenever the state or the step does - for a poller
 * that wants to know "anything new?" without copying the status. Cheap, and
 * it holds nothing on the caller's stack, which matters on the timer task.
 */
static inline uint32_t runbook_seq(void)
{
    return kvm_blood_runbook_seq();
}

#ifdef __cplusplus
}
#endif
