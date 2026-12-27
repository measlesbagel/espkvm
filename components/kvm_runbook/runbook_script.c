/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The runbook parser. Native line parsing, chord resolution, US-ASCII typing
 * table, and DuckyScript transpilation live in pure Blood
 * (blood/kvm_core/runbook.blood, runbook_native.blood, ducky_transpile.blood).
 */
#include "runbook_script.h"
#include "kvm_blood.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(RB_KEY == 0 && RB_TYPE == 1 && RB_DELAY == 2 && RB_TIMEOUT == 3 &&
                   RB_WAIT == 4 && RB_GONE == 5 && RB_RECORD == 6 && RB_RECORD_STOP == 7 &&
                   RB_SCREENSHOT == 8 && RB_TIMELAPSE == 9 && RB_HDMI == 10,
               "rb_kind_t ordinals must match blood/kvm_core/runbook_native.blood");

static void fail(char *err, size_t cap, uint16_t line, const char *what)
{
    if (err && cap) {
        snprintf(err, cap, "line %u: %s", (unsigned)line, what);
    }
}

static bool parse_native(const char *src, rb_script_t *out, char *err, size_t err_cap)
{
    out->count = 0;
    if (err && err_cap) {
        err[0] = '\0';
    }
    uint16_t line_no = 0;
    const char *p = src;
    while (*p) {
        line_no++;
        const char *nl = strchr(p, '\n');
        const size_t len = nl ? (size_t)(nl - p) : strlen(p);
        const char *line = p;
        p = nl ? nl + 1 : p + len;

        uint32_t meta[6] = {0};
        char arg[RB_ARG_MAX];
        const int32_t rc = kvm_blood_rb_parse_native_line(
            (const uint8_t *)line, len, meta, 6, (uint8_t *)arg, sizeof(arg));
        if (rc == 0) {
            continue;
        }
        if (rc < 0) {
            char what[RB_ERR_MAX];
            switch (rc) {
            case -1: fail(err, err_cap, line_no, "that line is too long"); break;
            case -2: fail(err, err_cap, line_no, "unknown command"); break;
            case -3:
                snprintf(what, sizeof(what), "unknown command \"%.*s\"",
                         (int)(meta[0] > 16u ? 16u : meta[0]), arg);
                fail(err, err_cap, line_no, what);
                break;
            case -4: fail(err, err_cap, line_no, "that chord is too long"); break;
            case -5: fail(err, err_cap, line_no, "more than one non-modifier key in the chord"); break;
            case -6: {
                const int show = meta[1] > 60u ? 60 : (int)meta[1];
                snprintf(what, sizeof(what), "unknown key \"%.*s\"", show, arg + meta[0]);
                fail(err, err_cap, line_no, what);
                break;
            }
            case -7: fail(err, err_cap, line_no, "no key in the chord"); break;
            case -8: fail(err, err_cap, line_no, "nothing to type"); break;
            case -9:
                snprintf(what, sizeof(what), "cannot type \"%c\" - US layout, ASCII only",
                         meta[0] < 0x80u ? (char)meta[0] : '?');
                fail(err, err_cap, line_no, what);
                break;
            case -10: fail(err, err_cap, line_no, "delay wants 1..60000 milliseconds"); break;
            case -11: fail(err, err_cap, line_no, "timeout wants 1..3600 seconds"); break;
            case -12:
                fail(err, err_cap, line_no, "record wants nothing, \"stop\" or 1..86400 seconds");
                break;
            case -13:
                fail(err, err_cap, line_no,
                     "timelapse wants 1..3600 seconds between frames, then how long it runs");
                break;
            case -14: fail(err, err_cap, line_no, "screenshot takes nothing after it"); break;
            case -15: fail(err, err_cap, line_no, "hdmi wants standby, wake or key <name>"); break;
            case -16: fail(err, err_cap, line_no, "which phrase?"); break;
            case -17: fail(err, err_cap, line_no, "a phrase is at most 63 characters"); break;
            default:
                fail(err, err_cap, line_no, "a phrase is ASCII only - that is all the screen reader knows");
                break;
            }
            return false;
        }
        if (out->count >= RB_MAX_STEPS) {
            fail(err, err_cap, line_no, "more than 64 steps");
            return false;
        }
        rb_step_t *st = &out->steps[out->count++];
        memset(st, 0, sizeof(*st));
        st->kind = (rb_kind_t)meta[0];
        st->line = line_no;
        st->mod = (uint8_t)meta[1];
        st->code = (uint8_t)meta[2];
        st->value = meta[3];
        st->every = (uint16_t)meta[4];
        memcpy(st->arg, arg, meta[5] + 1u);
    }
    if (!out->count) {
        fail(err, err_cap, 1, "the runbook has no steps");
        return false;
    }
    return true;
}

/* Translate a whole DuckyScript into native text via Blood, malloc'd (caller frees). */
static char *ducky_to_native(const char *src, char *err, size_t err_cap)
{
    const size_t slen = strlen(src);
    const size_t cap = slen * 3 + 256;
    char *buf = malloc(cap);
    if (!buf) {
        fail(err, err_cap, 0, "out of memory");
        return NULL;
    }
    uint32_t info[3] = {0, 0, 0};
    const int32_t n = kvm_blood_rb_ducky_translate(
        (const uint8_t *)src, slen, (uint8_t *)buf, cap - 1, info, 3);
    if (n >= 0) {
        buf[n] = '\0';
        return buf;
    }
    free(buf);
    const uint16_t line = (uint16_t)info[0];
    switch (n) {
    case -1: fail(err, err_cap, 0, "the script is too long once expanded"); break;
    case -2: fail(err, err_cap, line, "DEFAULT_DELAY wants 0..60000 milliseconds"); break;
    case -3: fail(err, err_cap, line, "REPEAT wants 1..1000"); break;
    case -4: fail(err, err_cap, line, "REPEAT with nothing before it"); break;
    case -5: fail(err, err_cap, line, "STRING is US layout, ASCII only"); break;
    case -6: fail(err, err_cap, line, "DELAY wants 1..60000 milliseconds"); break;
    case -7: fail(err, err_cap, line, "more than one key in the line"); break;
    case -8: {
        char what[RB_ERR_MAX];
        const int show = info[2] > 60u ? 60 : (int)info[2];
        snprintf(what, sizeof(what), "unknown key \"%.*s\"", show, src + info[1]);
        fail(err, err_cap, line, what);
        break;
    }
    default: fail(err, err_cap, line, "empty line reached the key handler"); break;
    }
    return NULL;
}

bool rb_parse(const char *src, rb_script_t *out, char *err, size_t err_cap)
{
    if (kvm_blood_rb_is_ducky((const uint8_t *)src, strlen(src))) {
        char *native = ducky_to_native(src, err, err_cap);
        if (!native) {
            out->count = 0;
            return false;
        }
        const bool ok = parse_native(native, out, err, err_cap);
        free(native);
        return ok;
    }
    return parse_native(src, out, err, err_cap);
}

bool rb_chord(const char *chord, uint8_t *mod, uint8_t *code)
{
    uint8_t mc[2] = {0, 0};
    uint32_t span[2] = {0, 0};
    const int32_t rc =
        kvm_blood_rb_parse_chord((const uint8_t *)chord, strlen(chord), mc, 2, span, 2);
    *mod = mc[0];
    *code = mc[1];
    return rc == 0;
}

bool rb_ascii_usage(char c, uint8_t *usage, bool *shift)
{
    uint8_t out[2] = {0, 0};
    if (!kvm_blood_hid_ascii_usage((uint8_t)c, out, 2)) {
        *shift = false;
        return false;
    }
    *usage = out[0];
    *shift = out[1] != 0;
    return true;
}

const char *rb_kind_name(rb_kind_t kind)
{
    switch (kind) {
    case RB_KEY: return "key";
    case RB_TYPE: return "type";
    case RB_DELAY: return "delay";
    case RB_TIMEOUT: return "timeout";
    case RB_WAIT: return "wait";
    case RB_GONE: return "gone";
    case RB_RECORD: return "record";
    case RB_RECORD_STOP: return "record stop";
    case RB_SCREENSHOT: return "screenshot";
    case RB_TIMELAPSE: return "timelapse";
    case RB_HDMI: return "hdmi";
    }
    return "?";
}
