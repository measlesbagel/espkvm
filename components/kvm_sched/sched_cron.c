/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C adapter delegating five-field cron parsing and matching to pure Blood
 * (`blood/kvm_core/cron.blood`).
 */
#include "sched_cron.h"
#include "kvm_blood.h"

#include <stdio.h>
#include <string.h>

bool cron_parse(const char *spec, cron_t *out, char *err, size_t err_cap)
{
    memset(out, 0, sizeof(*out));
    const size_t len = strlen(spec);
    uint64_t minute = 0;
    uint32_t fields[7] = {0};
    const int32_t rc = kvm_blood_cron_parse((const uint8_t *)spec, len, &minute, 1, fields, 7);
    if (rc == 1) {
        if (err && err_cap) {
            snprintf(err, err_cap, "the schedule is too long");
        }
        return false;
    }
    if (rc == 2) {
        if (err && err_cap) {
            snprintf(err, err_cap, "a schedule is five fields: minute hour day month weekday");
        }
        return false;
    }
    if (rc >= 3 && rc <= 7) {
        static const char *const names[5] = {"minute", "hour", "day-of-month", "month", "weekday"};
        if (err && err_cap) {
            const uint32_t start = fields[0];
            const uint32_t flen = fields[1];
            const int show = flen > 20u ? 20 : (int)flen;
            snprintf(err, err_cap, "the %s field \"%.*s\" is not valid", names[rc - 3], show, spec + start);
        }
        return false;
    }
    if (rc != 0) {
        return false;
    }
    out->minute = minute;
    out->hour = fields[2];
    out->dom = fields[3];
    out->month = (uint16_t)fields[4];
    out->dow = (uint8_t)fields[5];
    out->dom_any = (fields[6] & 1u) != 0;
    out->dow_any = (fields[6] & 2u) != 0;
    return true;
}

bool cron_match(const cron_t *c, const struct tm *t)
{
    const uint8_t flags = (c->dom_any ? 1u : 0u) | (c->dow_any ? 2u : 0u);
    return kvm_blood_cron_match(c->minute, c->hour, c->dom, c->month, c->dow, flags,
                                t->tm_min, t->tm_hour, t->tm_mday, t->tm_mon + 1, t->tm_wday);
}
