/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The runbook parser. The grammar is the console's macro grammar plus the
 * waits, and the key names are the same ones, so a macro pasted in here runs.
 */
#include "runbook_script.h"
#include "kvm_blood.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

static void fail(char *err, size_t cap, uint16_t line, const char *what)
{
    if (err && cap) {
        snprintf(err, cap, "line %u: %s", (unsigned)line, what);
    }
}

/* "ctrl+alt+f2" -> modifier bits and one usage (delegated to pure Blood). */
static bool parse_combo(const char *combo, uint8_t *mod, uint8_t *code, char *err, size_t cap,
                        uint16_t line)
{
    uint8_t mc[2] = {0, 0};
    uint32_t span[2] = {0, 0};
    const int32_t rc = kvm_blood_rb_parse_chord((const uint8_t *)combo, strlen(combo), mc, 2, span, 2);
    *mod = mc[0];
    *code = mc[1];
    if (rc == 0) {
        return true;
    }
    if (rc == 1) {
        fail(err, cap, line, "that chord is too long");
    } else if (rc == 2) {
        fail(err, cap, line, "more than one non-modifier key in the chord");
    } else if (rc == 3) {
        char what[RB_ERR_MAX];
        const int show = span[1] > 60u ? 60 : (int)span[1];
        snprintf(what, sizeof(what), "unknown key \"%.*s\"", show, combo + span[0]);
        fail(err, cap, line, what);
    } else {
        fail(err, cap, line, "no key in the chord");
    }
    return false;
}

static bool parse_number(const char *s, long lo, long hi, uint32_t *out)
{
    uint32_t val = 0;
    if (!kvm_blood_rb_parse_u32_range((const uint8_t *)s, strlen(s), (uint32_t)lo, (uint32_t)hi, &val, 1)) {
        return false;
    }
    *out = val;
    return true;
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
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        const char *line = p;
        p = nl ? nl + 1 : p + len;

        /* Trim both ends. */
        while (len && (line[0] == ' ' || line[0] == '\t' || line[0] == '\r')) {
            line++;
            len--;
        }
        while (len && (line[len - 1] == ' ' || line[len - 1] == '\t' || line[len - 1] == '\r')) {
            len--;
        }
        if (!len || line[0] == '#') {
            continue;
        }
        if (out->count >= RB_MAX_STEPS) {
            fail(err, err_cap, line_no, "more than 64 steps");
            return false;
        }
        if (len >= RB_ARG_MAX + 8) {
            fail(err, err_cap, line_no, "that line is too long");
            return false;
        }

        /* verb, then the rest of the line. */
        char verb[12];
        size_t v = 0;
        while (v < len && line[v] != ' ' && line[v] != '\t') {
            if (v >= sizeof(verb) - 1) {
                fail(err, err_cap, line_no, "unknown command");
                return false;
            }
            verb[v] = (char)tolower((unsigned char)line[v]);
            v++;
        }
        verb[v] = '\0';
        const char *rest = line + v;
        size_t rlen = len - v;
        while (rlen && (rest[0] == ' ' || rest[0] == '\t')) {
            rest++;
            rlen--;
        }
        char arg[RB_ARG_MAX];
        if (rlen >= sizeof(arg)) {
            fail(err, err_cap, line_no, "that line is too long");
            return false;
        }
        memcpy(arg, rest, rlen);
        arg[rlen] = '\0';

        rb_step_t *st = &out->steps[out->count];
        memset(st, 0, sizeof(*st));
        st->line = line_no;

        if (strcmp(verb, "key") == 0) {
            st->kind = RB_KEY;
            if (!parse_combo(arg, &st->mod, &st->code, err, err_cap, line_no)) {
                return false;
            }
        } else if (strcmp(verb, "type") == 0) {
            st->kind = RB_TYPE;
            if (!rlen) {
                fail(err, err_cap, line_no, "nothing to type");
                return false;
            }
            for (size_t i = 0; i < rlen; i++) {
                uint8_t usage;
                bool shift;
                if (!rb_ascii_usage(arg[i], &usage, &shift)) {
                    char what[RB_ERR_MAX];
                    snprintf(what, sizeof(what), "cannot type \"%c\" - US layout, ASCII only",
                             (unsigned char)arg[i] < 0x80 ? arg[i] : '?');
                    fail(err, err_cap, line_no, what);
                    return false;
                }
            }
        } else if (strcmp(verb, "delay") == 0) {
            st->kind = RB_DELAY;
            if (!parse_number(arg, 1, 60000, &st->value)) {
                fail(err, err_cap, line_no, "delay wants 1..60000 milliseconds");
                return false;
            }
        } else if (strcmp(verb, "timeout") == 0) {
            st->kind = RB_TIMEOUT;
            if (!parse_number(arg, 1, 3600, &st->value)) {
                fail(err, err_cap, line_no, "timeout wants 1..3600 seconds");
                return false;
            }
        } else if (strcmp(verb, "record") == 0) {
            /* "record", "record <seconds>" or "record stop". It starts and goes on
             * to the next line: the recording runs on its own. */
            if (!rlen) {
                st->kind = RB_RECORD;
            } else if (strcmp(arg, "stop") == 0) {
                st->kind = RB_RECORD_STOP;
            } else {
                st->kind = RB_RECORD;
                if (!parse_number(arg, 1, 86400, &st->value)) {
                    fail(err, err_cap, line_no, "record wants nothing, \"stop\" or 1..86400 seconds");
                    return false;
                }
            }
        } else if (strcmp(verb, "timelapse") == 0) {
            /* "timelapse <every>" or "timelapse <every> <seconds>"; "record stop"
             * ends it. Like record, it runs on its own. */
            st->kind = RB_TIMELAPSE;
            char first[16] = "";
            const char *length = strchr(arg, ' ');
            size_t first_len = length ? (size_t)(length - arg) : strlen(arg);
            length = length ? length + 1 : "";
            if (first_len >= sizeof(first)) {
                first_len = 0; /* too long to be a number */
            }
            memcpy(first, arg, first_len);
            first[first_len] = '\0';
            uint32_t every = 0;
            if (!parse_number(first, 1, 3600, &every) ||
                (*length && !parse_number(length, 1, 604800, &st->value))) {
                fail(err, err_cap, line_no,
                     "timelapse wants 1..3600 seconds between frames, then how long it runs");
                return false;
            }
            st->every = (uint16_t)every;
        } else if (strcmp(verb, "screenshot") == 0) {
            st->kind = RB_SCREENSHOT;
            if (rlen) {
                fail(err, err_cap, line_no, "screenshot takes nothing after it");
                return false;
            }
        } else if (strcmp(verb, "hdmi") == 0) {
            /* HDMI-CEC to the source: "hdmi standby", "hdmi wake", "hdmi key up".
             * The key name is checked when it runs: the list lives with CEC. */
            st->kind = RB_HDMI;
            for (size_t i = 0; i < rlen; i++) {
                arg[i] = (char)tolower((unsigned char)arg[i]);
            }
            const bool key = strncmp(arg, "key ", 4) == 0 && arg[4];
            if (strcmp(arg, "standby") != 0 && strcmp(arg, "wake") != 0 && !key) {
                fail(err, err_cap, line_no, "hdmi wants standby, wake or key <name>");
                return false;
            }
        } else if (strcmp(verb, "wait") == 0 || strcmp(verb, "gone") == 0) {
            st->kind = verb[0] == 'w' ? RB_WAIT : RB_GONE;
            if (!rlen) {
                fail(err, err_cap, line_no, "which phrase?");
                return false;
            }
            if (rlen >= RB_PHRASE_MAX) {
                fail(err, err_cap, line_no, "a phrase is at most 63 characters");
                return false;
            }
            /* "wait area Name" names a screen area, which may be called anything. */
            const bool area = rlen > 5 && strncasecmp(arg, "area ", 5) == 0;
            for (size_t i = 0; i < rlen && !area; i++) {
                if ((unsigned char)arg[i] >= 0x80) {
                    fail(err, err_cap, line_no, "a phrase is ASCII only - that is all the screen reader knows");
                    return false;
                }
            }
        } else {
            char what[RB_ERR_MAX];
            snprintf(what, sizeof(what), "unknown command \"%s\"", verb);
            fail(err, err_cap, line_no, what);
            return false;
        }
        memcpy(st->arg, arg, rlen + 1);
        out->count++;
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
    return parse_combo(chord, mod, code, NULL, 0, 0);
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
