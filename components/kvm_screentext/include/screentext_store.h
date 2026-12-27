/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The handover between the capture task, which reads the screen, and whoever
 * asks for the result. See screentext.h for what the reading itself is.
 */
#pragma once

#include "kvm_blood.h"
#include "screentext.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

_Static_assert(offsetof(screentext_grid_t, cols) == 0 &&
                   offsetof(screentext_grid_t, rows) == 2 &&
                   offsetof(screentext_grid_t, cells) == 16,
               "screentext_grid_t layout must match blood/kvm_fw/screentext_mod.blood");

#ifdef __cplusplus
extern "C" {
#endif

/**
 * Set up the store. Call once, from a single thread, before capture starts.
 *
 * The buffers and the lock are made here rather than on first use because the
 * store is written from the capture task and cleared from the monitor task:
 * two tasks racing to create one mutex end up holding different mutexes, which
 * is worse than no mutex at all.
 */
static inline void screentext_store_init(void)
{
    kvm_blood_st_store_init((uint64_t)sizeof(screentext_grid_t));
}

/**
 * The capture task's working buffer, or NULL when PSRAM could not spare one.
 * Same buffer every time; only the capture task may write to it.
 */
static inline screentext_grid_t *screentext_scratch(void)
{
    return (screentext_grid_t *)(uintptr_t)kvm_blood_st_scratch();
}

/** Publish a reading, or pass NULL to say the screen no longer holds text. */
static inline void screentext_publish(const screentext_grid_t *grid)
{
    kvm_blood_st_publish((uint64_t)(uintptr_t)grid);
}

/**
 * Copy out the last reading. False when nothing has been read - no text screen
 * has been seen, or the last one has been replaced by a picture.
 */
static inline bool screentext_latest(screentext_grid_t *out, uint32_t *age_ms)
{
    if (!out) {
        return false;
    }
    return kvm_blood_st_latest((uint64_t)(uintptr_t)out, age_ms, age_ms ? 1u : 0u);
}

/**
 * Say that somebody is asking for a reading right now.
 *
 * The device reads narrow modes by itself, but a wide one - a 1080p UEFI
 * console - is only read when asked, because reading every settled 1080p frame
 * on the chance that it is text costs four times what 1024x768 does and is
 * almost always a desktop. Pressing Select or Copy is that ask.
 *
 * The request stands for a few seconds, so the console's polling keeps it alive
 * for as long as the text layer is up and it lapses on its own afterwards. It is
 * a hint, not a command: it lifts the resolution policy, nothing else - the
 * picture must still settle, and the screen must still read as characters.
 */
static inline void screentext_request(void)
{
    kvm_blood_st_request();
}

/** Whether a request made by screentext_request() is still standing. */
static inline bool screentext_requested(void)
{
    return kvm_blood_st_requested();
}

/**
 * How many readings have been published. Changes whenever what a reader would
 * see changes - a new reading, or the screen ceasing to hold text - so somebody
 * pushing readings out can tell "nothing new" from "read it again" without
 * copying a grid to compare.
 */
static inline uint32_t screentext_seq(void)
{
    return kvm_blood_st_seq();
}

/**
 * Say that somebody is being sent every reading as it happens, rather than
 * asking for one now and then.
 *
 * It is the console with its text layer open, and it changes two things: the
 * ask above never lapses while it lasts, and the capture side reads on a
 * streaming budget instead of a polling one - a keypress on a boot menu should
 * move the highlight in about the time the target takes to repaint, not in the
 * second an ask-and-poll round trip costs. Balanced calls; safe to nest.
 */
static inline void screentext_stream_enter(void)
{
    kvm_blood_st_stream_enter();
}

static inline void screentext_stream_leave(void)
{
    kvm_blood_st_stream_leave();
}

/** Whether anyone is being streamed readings right now. */
static inline bool screentext_streaming(void)
{
    return kvm_blood_st_streaming();
}

/** Longest phrase an alert can carry, including its terminator. */
/* Every phrase on screen at once, comma-separated - not just the first. Sized so
   nothing is ever dropped: the setting holds 255 characters, and joining its
   phrases with ", " can add one character per phrase. */
#define SCREENTEXT_ALERT_MAX 384

/**
 * Record that a watched phrase is on the screen, or pass NULL to say none is.
 *
 * Kept here rather than announced, because the two sides of this have no
 * business knowing about each other: the capture task finds the phrase, and
 * whoever reports it - the log, MQTT, the console - reads it when it suits
 * them. @p seq changes on every transition, so a reader can tell a new alert
 * from the same one still standing.
 */
static inline void screentext_alert_set(const char *phrase)
{
    if (phrase && phrase[0] != '\0') {
        kvm_blood_st_alert_set((const uint8_t *)phrase, strlen(phrase), true);
    } else {
        static const uint8_t empty = 0;
        kvm_blood_st_alert_set(&empty, 0, false);
    }
}

/** The phrase currently on screen, if any. False when nothing is raised. */
static inline bool screentext_alert_get(char *buf, size_t cap, uint32_t *seq)
{
    return kvm_blood_st_alert_get((uint8_t *)buf, buf ? cap : 0u, seq, seq ? 1u : 0u);
}

#ifdef __cplusplus
}
#endif
