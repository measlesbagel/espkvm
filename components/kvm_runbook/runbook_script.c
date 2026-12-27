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

/* ------------------------------------------------------------------------ *
 * DuckyScript
 *
 * A second way in, so the payloads people already have run here. Hak5's
 * DuckyScript is UPPERCASE verbs, one per line: STRING types, DELAY waits,
 * REM is a comment, and a line of modifiers and a key (GUI r, CTRL ALT DELETE)
 * is a chord. It has no way to wait for the screen, so it maps cleanly onto
 * the macro half of our language and never onto wait/gone.
 *
 * The whole thing is translated to our native lines and then parsed as those,
 * so there is one engine and one set of limits. Detection is by case: our
 * verbs are lower case, DuckyScript's are upper, so a script is DuckyScript
 * when its first real line begins with a DuckyScript keyword.
 * ------------------------------------------------------------------------ */

typedef struct {
    const char *ducky;
    const char *native;
} keymap_t;

/* DuckyScript modifier -> our modifier name. */
static const keymap_t k_ducky_mods[] = {
    {"CTRL", "ctrl"}, {"CONTROL", "ctrl"}, {"SHIFT", "shift"}, {"ALT", "alt"},
    {"GUI", "gui"},   {"WINDOWS", "gui"},  {"COMMAND", "gui"},
};

/* DuckyScript named key -> our key name. Single letters and digits are handled
   by rule, and F1..F12 too, so only the named keys are here. */
static const keymap_t k_ducky_keys[] = {
    {"ENTER", "enter"},         {"ESCAPE", "esc"},      {"ESC", "esc"},
    {"TAB", "tab"},             {"SPACE", "space"},     {"BACKSPACE", "backspace"},
    {"DELETE", "delete"},       {"DEL", "delete"},      {"INSERT", "insert"},
    {"HOME", "home"},           {"END", "end"},         {"PAGEUP", "pageup"},
    {"PAGEDOWN", "pagedown"},   {"UP", "up"},           {"UPARROW", "up"},
    {"DOWN", "down"},           {"DOWNARROW", "down"},  {"LEFT", "left"},
    {"LEFTARROW", "left"},      {"RIGHT", "right"},     {"RIGHTARROW", "right"},
    {"CAPSLOCK", "capslock"},   {"SCROLLLOCK", "scrolllock"},
    {"PRINTSCREEN", "printscreen"}, {"PAUSE", "pause"}, {"BREAK", "pause"},
};

static const char *map_lookup(const keymap_t *t, size_t n, const char *word)
{
    for (size_t i = 0; i < n; i++) {
        if (strcmp(t[i].ducky, word) == 0) {
            return t[i].native;
        }
    }
    return NULL;
}

static const char *ducky_mod(const char *word)
{
    return map_lookup(k_ducky_mods, sizeof(k_ducky_mods) / sizeof(k_ducky_mods[0]), word);
}

/* A DuckyScript key token -> our native name, into @p out. A single letter or
   digit becomes itself lower-cased; F1..F12 pass through lower-cased. */
static bool ducky_key(const char *word, char *out, size_t cap)
{
    const size_t len = strlen(word);
    if (len == 1 && (isalpha((unsigned char)word[0]) || isdigit((unsigned char)word[0]))) {
        out[0] = (char)tolower((unsigned char)word[0]);
        out[1] = '\0';
        return true;
    }
    if ((word[0] == 'F' || word[0] == 'f') && (len == 2 || len == 3)) {
        char *end;
        const long f = strtol(word + 1, &end, 10);
        if (*end == '\0' && f >= 1 && f <= 12) {
            snprintf(out, cap, "f%ld", f);
            return true;
        }
    }
    const char *n = map_lookup(k_ducky_keys, sizeof(k_ducky_keys) / sizeof(k_ducky_keys[0]), word);
    if (n) {
        snprintf(out, cap, "%s", n);
        return true;
    }
    return false;
}

/* Split a line into its first word and the rest (both trimmed). */
static void first_word(const char *line, char *word, size_t word_cap, const char **rest)
{
    size_t i = 0;
    while (line[i] && line[i] != ' ' && line[i] != '\t') {
        if (i < word_cap - 1) {
            word[i] = line[i];
        }
        i++;
    }
    word[i < word_cap ? i : word_cap - 1] = '\0';
    const char *r = line + i;
    while (*r == ' ' || *r == '\t') {
        r++;
    }
    *rest = r;
}

/* Whether @p src should be read as DuckyScript (delegated to pure Blood). */
static bool is_ducky(const char *src)
{
    return kvm_blood_rb_is_ducky((const uint8_t *)src, strlen(src));
}

/* A growing native-text buffer with an overflow flag, so one length check at
   the end covers every append. */
typedef struct {
    char *buf;
    size_t cap;
    size_t len;
    bool ovf;
} sink_t;

static void emit(sink_t *s, const char *line)
{
    const size_t n = strlen(line);
    if (s->len + n + 2 > s->cap) {
        s->ovf = true;
        return;
    }
    memcpy(s->buf + s->len, line, n);
    s->len += n;
    s->buf[s->len++] = '\n';
    s->buf[s->len] = '\0';
}

/* Turn one DuckyScript line into native lines. @p def_delay, when set, is
   emitted as a `delay` after a key or a string, the way DEFAULT_DELAY works. */
static bool ducky_line(const char *line, sink_t *s, uint32_t def_delay, char *err, size_t err_cap,
                       uint16_t no)
{
    char verb[16];
    const char *rest;
    first_word(line, verb, sizeof(verb), &rest);

    if (strcmp(verb, "REM") == 0 || strcmp(verb, "DEFAULT_DELAY") == 0 ||
        strcmp(verb, "DEFAULTDELAY") == 0) {
        return true; /* handled by the caller, or a comment */
    }
    if (strcmp(verb, "STRING") == 0 || strcmp(verb, "STRINGLN") == 0) {
        if (*rest) {
            for (const char *c = rest; *c; c++) {
                if ((unsigned char)*c < 0x20 || (unsigned char)*c > 0x7e) {
                    fail(err, err_cap, no, "STRING is US layout, ASCII only");
                    return false;
                }
            }
            char out[RB_ARG_MAX + 8];
            snprintf(out, sizeof(out), "type %s", rest);
            emit(s, out);
        }
        if (strcmp(verb, "STRINGLN") == 0) {
            emit(s, "key enter");
        }
        if (def_delay) {
            char d[24];
            snprintf(d, sizeof(d), "delay %u", (unsigned)def_delay);
            emit(s, d);
        }
        return true;
    }
    if (strcmp(verb, "DELAY") == 0) {
        uint32_t ms;
        if (!parse_number(rest, 1, 60000, &ms)) {
            fail(err, err_cap, no, "DELAY wants 1..60000 milliseconds");
            return false;
        }
        char d[24];
        snprintf(d, sizeof(d), "delay %u", (unsigned)ms);
        emit(s, d);
        return true;
    }

    /* Anything else is a key or a chord: modifiers and at most one key. */
    char chord[96];
    size_t clen = 0;
    chord[0] = '\0';
    char key[16] = {0};
    char tokbuf[96];
    snprintf(tokbuf, sizeof(tokbuf), "%s", line);
    char *cur = tokbuf;
    while (*cur) {
        while (*cur == ' ' || *cur == '\t') {
            cur++;
        }
        if (!*cur) {
            break;
        }
        char *tok = cur;
        while (*cur && *cur != ' ' && *cur != '\t') {
            cur++;
        }
        if (*cur) {
            *cur++ = '\0';
        }
        const char *m = ducky_mod(tok);
        if (m) {
            clen += (size_t)snprintf(chord + clen, sizeof(chord) - clen, "%s%s", clen ? "+" : "", m);
            continue;
        }
        if (key[0]) {
            fail(err, err_cap, no, "more than one key in the line");
            return false;
        }
        if (!ducky_key(tok, key, sizeof(key))) {
            char what[RB_ERR_MAX];
            snprintf(what, sizeof(what), "unknown key \"%.60s\"", tok);
            fail(err, err_cap, no, what);
            return false;
        }
    }
    char out[128];
    if (key[0]) {
        snprintf(out, sizeof(out), "key %s%s%s", chord, clen ? "+" : "", key);
    } else if (clen) {
        snprintf(out, sizeof(out), "key %s", chord); /* a lone modifier, e.g. GUI */
    } else {
        fail(err, err_cap, no, "empty line reached the key handler");
        return false;
    }
    emit(s, out);
    if (def_delay) {
        char d[24];
        snprintf(d, sizeof(d), "delay %u", (unsigned)def_delay);
        emit(s, d);
    }
    return true;
}

/* Translate a whole DuckyScript into native text, malloc'd (caller frees). */
static char *ducky_to_native(const char *src, char *err, size_t err_cap)
{
    const size_t cap = strlen(src) * 3 + 256;
    sink_t s = {.buf = malloc(cap), .cap = cap};
    if (!s.buf) {
        fail(err, err_cap, 0, "out of memory");
        return NULL;
    }
    s.buf[0] = '\0';

    uint32_t def_delay = 0;
    char prev[RB_ARG_MAX + 16] = {0}; /* the last real line, for REPEAT */
    uint16_t no = 0;
    const char *p = src;
    while (*p) {
        no++;
        const char *nl = strchr(p, '\n');
        size_t len = nl ? (size_t)(nl - p) : strlen(p);
        char line[RB_ARG_MAX + 16];
        size_t n = len < sizeof(line) - 1 ? len : sizeof(line) - 1;
        memcpy(line, p, n);
        line[n] = '\0';
        p = nl ? nl + 1 : p + len;

        char *l = line;
        while (*l == ' ' || *l == '\t' || *l == '\r') {
            l++;
        }
        size_t e = strlen(l);
        while (e && (l[e - 1] == ' ' || l[e - 1] == '\t' || l[e - 1] == '\r')) {
            l[--e] = '\0';
        }
        if (!e) {
            continue;
        }

        char verb[16];
        const char *rest;
        first_word(l, verb, sizeof(verb), &rest);

        if (strcmp(verb, "REM") == 0) {
            continue;
        }
        if (strcmp(verb, "DEFAULT_DELAY") == 0 || strcmp(verb, "DEFAULTDELAY") == 0) {
            if (!parse_number(rest, 0, 60000, &def_delay)) {
                fail(err, err_cap, no, "DEFAULT_DELAY wants 0..60000 milliseconds");
                free(s.buf);
                return NULL;
            }
            continue;
        }
        if (strcmp(verb, "REPEAT") == 0) {
            uint32_t times;
            if (!parse_number(rest, 1, 1000, &times)) {
                fail(err, err_cap, no, "REPEAT wants 1..1000");
                free(s.buf);
                return NULL;
            }
            if (!prev[0]) {
                fail(err, err_cap, no, "REPEAT with nothing before it");
                free(s.buf);
                return NULL;
            }
            for (uint32_t i = 0; i < times; i++) {
                if (!ducky_line(prev, &s, def_delay, err, err_cap, no)) {
                    free(s.buf);
                    return NULL;
                }
            }
            continue;
        }

        if (!ducky_line(l, &s, def_delay, err, err_cap, no)) {
            free(s.buf);
            return NULL;
        }
        snprintf(prev, sizeof(prev), "%s", l);
    }

    if (s.ovf) {
        fail(err, err_cap, 0, "the script is too long once expanded");
        free(s.buf);
        return NULL;
    }
    return s.buf;
}

bool rb_parse(const char *src, rb_script_t *out, char *err, size_t err_cap)
{
    if (is_ducky(src)) {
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
