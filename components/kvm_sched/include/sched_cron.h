/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * A small cron parser and matcher. Thin header-only inline forwards over
 * pure Blood (`blood/kvm_fw/sched_mod.blood` and `blood/kvm_fw/main.blood`).
 * Five fields, the usual meanings:
 *
 *   minute   0-59
 *   hour     0-23
 *   dom      1-31   (day of month)
 *   month    1-12
 *   dow      0-7    (day of week, Sunday is 0 or 7)
 *
 * Each field is `*`, a number, a range `a-b`, a step `*` `/` `n` or `a-b/n`, or
 * a comma list of those. When BOTH day-of-month and day-of-week are restricted
 * a match on either fires, which is how cron has always behaved.
 */
#pragma once

#include "kvm_blood.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <time.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct {
    uint64_t minute; /* bits 0..59 */
    uint32_t hour;   /* bits 0..23 */
    uint32_t dom;    /* bits 1..31 */
    uint16_t month;  /* bits 1..12 */
    uint8_t dow;     /* bits 0..6, Sunday 0 */
    bool dom_any;    /* the day-of-month field was `*` */
    bool dow_any;    /* the day-of-week field was `*` */
} cron_t;

/**
 * Parse a five-field cron spec into @p out. False on the first bad field, with
 * @p err holding "what", so an editor can say why before it is saved.
 */
static inline bool cron_parse(const char *spec, cron_t *out, char *err, size_t err_cap)
{
    if (!out) {
        return false;
    }
    memset(out, 0, sizeof(*out));
    if (err && err_cap) {
        err[0] = '\0';
    }
    if (!spec) {
        return false;
    }
    uint32_t fields[7] = {0};
    uint8_t dummy_err[1] = {0};
    uint8_t *ebuf = (err && err_cap) ? (uint8_t *)err : dummy_err;
    const size_t ecap = (err && err_cap) ? err_cap : sizeof(dummy_err);
    const bool ok = kvm_blood_sched_cron_parse_fmt((const uint8_t *)spec, strlen(spec),
                                                   fields, 7, ebuf, ecap);
    if (!ok) {
        return false;
    }
    out->minute = ((uint64_t)fields[0]) | (((uint64_t)fields[1]) << 32);
    out->hour = fields[2];
    out->dom = fields[3];
    out->month = (uint16_t)fields[4];
    out->dow = (uint8_t)fields[5];
    out->dom_any = (fields[6] & 1u) != 0;
    out->dow_any = (fields[6] & 2u) != 0;
    return true;
}

/** Whether @p t (local time) satisfies @p c. Seconds are ignored. */
static inline bool cron_match(const cron_t *c, const struct tm *t)
{
    if (!c || !t) {
        return false;
    }
    const uint8_t flags = (c->dom_any ? 1u : 0u) | (c->dow_any ? 2u : 0u);
    return kvm_blood_cron_match(c->minute, c->hour, c->dom, c->month, c->dow, flags,
                                t->tm_min, t->tm_hour, t->tm_mday, t->tm_mon + 1, t->tm_wday);
}

#ifdef __cplusplus
}
#endif
