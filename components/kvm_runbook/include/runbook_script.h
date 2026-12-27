/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * A runbook's script, parsed. Plain C over a string, so it runs on a host too.
 *
 * One step per line, `#` starts a comment:
 *
 *   key ctrl+alt+del      press a chord and let go
 *   type hello            type text (US layout)
 *   delay 500             wait that many milliseconds
 *   timeout 120           seconds the waits below may take (default 60)
 *   wait Press F2         until a row of the screen contains the phrase
 *   gone Loading          until no row contains it
 *
 * The device reads the screen as characters, so a wait only ever sees a text
 * screen: a BIOS, a boot loader, a console. On a graphical screen it waits for
 * its timeout and the runbook fails there.
 */
#pragma once

#include "kvm_blood.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

#define RB_MAX_STEPS 64
/* Typed text, or a phrase, with its terminator. */
#define RB_ARG_MAX 160
/* A phrase is matched against one row of the screen; longer than this and the
   row matcher would never find it. */
#define RB_PHRASE_MAX 64
#define RB_ERR_MAX 96

typedef enum {
    RB_KEY,
    RB_TYPE,
    RB_DELAY,
    RB_TIMEOUT,
    RB_WAIT,
    RB_GONE,
    RB_RECORD,      /* value: seconds to record, 0 = the rec_max_min setting */
    RB_RECORD_STOP,
    RB_SCREENSHOT,
    RB_TIMELAPSE,   /* every: seconds between frames; value: seconds to run, 0 = until stopped */
    RB_HDMI,        /* HDMI-CEC: arg "standby", "wake" or "key <name>" */
} rb_kind_t;

#ifndef __cplusplus
_Static_assert(RB_KEY == 0 && RB_TYPE == 1 && RB_DELAY == 2 && RB_TIMEOUT == 3 &&
               RB_WAIT == 4 && RB_GONE == 5 && RB_RECORD == 6 && RB_RECORD_STOP == 7 &&
               RB_SCREENSHOT == 8 && RB_TIMELAPSE == 9 && RB_HDMI == 10,
               "rb_kind_t ordinals must match Blood kvm_core.RB_KIND_*");
#endif

typedef struct {
    rb_kind_t kind;
    uint16_t line;        /* 1-based line in the source, for messages */
    uint8_t mod;          /* RB_KEY: modifier bits */
    uint8_t code;         /* RB_KEY: usage */
    uint32_t value;       /* RB_DELAY: milliseconds; RB_TIMEOUT: seconds */
    uint16_t every;       /* RB_TIMELAPSE: seconds between frames */
    char arg[RB_ARG_MAX]; /* RB_TYPE: the text; RB_WAIT/RB_GONE: the phrase;
                             RB_KEY: the chord as written */
} rb_step_t;

typedef struct {
    rb_step_t steps[RB_MAX_STEPS];
    uint16_t count;
} rb_script_t;

/**
 * Parse @p src into @p out. False on the first problem, with @p err holding
 * "line N: what", so an editor can show it before anything runs.
 */
static inline bool rb_parse(const char *src, rb_script_t *out, char *err, size_t err_cap)
{
    if (out) {
        out->count = 0;
    }
    if (err && err_cap) {
        err[0] = '\0';
    }
    if (!src || !out) {
        return false;
    }
    uint32_t *meta = (uint32_t *)calloc(RB_MAX_STEPS * 6u, sizeof(uint32_t));
    uint8_t *args = (uint8_t *)calloc(RB_MAX_STEPS, RB_ARG_MAX);
    if (!meta || !args) {
        free(meta);
        free(args);
        if (err && err_cap) {
            static const char oom[] = "line 0: out of memory";
            size_t n = sizeof(oom) - 1u;
            if (n >= err_cap) {
                n = err_cap - 1u;
            }
            memcpy(err, oom, n);
            err[n] = '\0';
        }
        return false;
    }
    uint16_t count = 0;
    uint8_t *err_ptr = (err && err_cap) ? (uint8_t *)err : NULL;
    const size_t err_len = (err && err_cap) ? err_cap : 0u;
    const bool ok = kvm_blood_rb_parse_full(
        (const uint8_t *)src, strlen(src),
        meta, RB_MAX_STEPS * 6u,
        args, RB_MAX_STEPS * RB_ARG_MAX,
        &count, 1u,
        err_ptr, err_len);
    if (ok) {
        const uint16_t n = count <= RB_MAX_STEPS ? count : RB_MAX_STEPS;
        out->count = n;
        for (uint16_t i = 0; i < n; i++) {
            rb_step_t *st = &out->steps[i];
            memset(st, 0, sizeof(*st));
            st->kind = (rb_kind_t)meta[(size_t)i * 6u + 0u];
            st->line = (uint16_t)meta[(size_t)i * 6u + 1u];
            st->mod = (uint8_t)meta[(size_t)i * 6u + 2u];
            st->code = (uint8_t)meta[(size_t)i * 6u + 3u];
            st->value = meta[(size_t)i * 6u + 4u];
            st->every = (uint16_t)meta[(size_t)i * 6u + 5u];
            memcpy(st->arg, args + (size_t)i * RB_ARG_MAX, RB_ARG_MAX);
            st->arg[RB_ARG_MAX - 1u] = '\0';
        }
    }
    free(meta);
    free(args);
    return ok;
}

/**
 * Map a printable ASCII byte to a US-layout usage and whether Shift is held.
 * False for anything not on a US keyboard.
 */
static inline bool rb_ascii_usage(char c, uint8_t *usage, bool *shift)
{
    uint8_t out[2] = {0, 0};
    if (!kvm_blood_hid_ascii_usage((uint8_t)c, out, 2u)) {
        if (shift) {
            *shift = false;
        }
        return false;
    }
    if (usage) {
        *usage = out[0];
    }
    if (shift) {
        *shift = out[1] != 0;
    }
    return true;
}

/**
 * One chord, "ctrl+alt+f2" or "scrolllock", to modifier bits and a usage, as
 * a `key` step reads it. False for an unknown key or an empty chord.
 */
static inline bool rb_chord(const char *chord, uint8_t *mod, uint8_t *code)
{
    uint8_t mc[2] = {0, 0};
    uint32_t span[2] = {0, 0};
    const int32_t rc = chord
        ? kvm_blood_rb_parse_chord((const uint8_t *)chord, strlen(chord), mc, 2u, span, 2u)
        : 4;
    if (mod) {
        *mod = mc[0];
    }
    if (code) {
        *code = mc[1];
    }
    return rc == 0;
}

/** The verb a step was written with: "key", "wait", ... */
static inline const char *rb_kind_name(rb_kind_t kind)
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

#ifdef __cplusplus
}
#endif
