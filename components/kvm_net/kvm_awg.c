/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * See kvm_awg.h. Written against amneziawg-go, the reference implementation:
 * the order of what goes out before a handshake, how a datagram is told apart
 * on the way in, and what header protection covers all follow it.
 */
#include "kvm_awg.h"
#include "kvm_blood.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <time.h>

#define HP_NONCE 12
/* amneziawg-go's DefaultUdpWindow: handshake trailers stay within it. */
#define TRAILER_WINDOW 500

/* ---- small helpers -------------------------------------------------------- */

static uint32_t rand_u32(void)
{
    uint32_t v;
    kvm_awg_random(&v, sizeof(v));
    return v;
}

/* Uniform in 0..n-1 (0 when n is 0), as amneziawg-go's fastrandn. */
static uint32_t rand_below(uint32_t n)
{
    return (uint32_t)(((uint64_t)rand_u32() * n) >> 32);
}

static void say(char *err, size_t err_n, const char *fmt, const char *a, const char *b)
{
    if (err && err_n) {
        snprintf(err, err_n, fmt, a, b);
    }
}

static bool parse_u32(const char *s, uint32_t max, uint32_t *out)
{
    if (!*s) {
        *out = 0; /* an empty value means 0, as in amneziawg-go */
        return true;
    }
    char *end;
    unsigned long long v = strtoull(s, &end, 10);
    if (*end || !isdigit((unsigned char)*s) || v > max) {
        return false;
    }
    *out = (uint32_t)v;
    return true;
}

/* "x" or "x-y", x <= y (delegated to pure Blood). */
static bool parse_range(const char *s, kvm_awg_range_t *out)
{
    uint32_t lh[2] = {0, 0};
    if (!kvm_blood_awg_parse_range((const uint8_t *)s, strlen(s), lh, 2)) {
        return false;
    }
    out->lo = lh[0];
    out->hi = lh[1];
    return true;
}

static bool parse_bool(const char *s, bool *out)
{
    static const char *const yes[] = {"on", "true", "yes", "1"};
    static const char *const no[] = {"off", "false", "no", "0", ""};
    for (size_t i = 0; i < sizeof(yes) / sizeof(yes[0]); i++) {
        if (strcasecmp(s, yes[i]) == 0) {
            *out = true;
            return true;
        }
    }
    for (size_t i = 0; i < sizeof(no) / sizeof(no[0]); i++) {
        if (strcasecmp(s, no[i]) == 0) {
            *out = false;
            return true;
        }
    }
    return false;
}

static int hex_val(int c)
{
    if (c >= '0' && c <= '9') return c - '0';
    c = tolower(c);
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

/* A 32-byte key: base64 or 64 hex digits (delegated to pure Blood). */
static bool parse_key(const char *s, uint8_t out[32])
{
    return kvm_blood_awg_parse_key((const uint8_t *)s, strlen(s), out, 32);
}

/* ---- I packets -------------------------------------------------------------- */

/*
 * Walks an I packet's tags. With @p out NULL it only checks them and returns
 * the length; otherwise it writes the packet. -1 on a bad tag or one too long.
 * Text between tags is ignored, as amneziawg-go does.
 */
static long ipacket_build(const char *spec, uint8_t *out, size_t cap)
{
    size_t n = 0;
    const char *p = spec;
    for (;;) {
        const char *lt = strchr(p, '<');
        if (!lt) {
            break;
        }
        const char *gt = strchr(lt, '>');
        if (!gt) {
            return -1;
        }
        char tag[8] = "";
        const char *v = lt + 1;
        while (v < gt && *v == ' ') v++;
        size_t tl = 0;
        while (v < gt && *v != ' ' && tl < sizeof(tag) - 1) tag[tl++] = *v++;
        tag[tl] = '\0';
        while (v < gt && *v == ' ') v++;
        const char *ve = gt;
        while (ve > v && ve[-1] == ' ') ve--;
        const size_t vl = (size_t)(ve - v);

        size_t add = 0;
        if (strcmp(tag, "b") == 0) {
            const char *h = v;
            size_t hl = vl;
            if (hl >= 2 && h[0] == '0' && (h[1] == 'x' || h[1] == 'X')) {
                h += 2;
                hl -= 2;
            }
            if (hl == 0 || hl % 2) {
                return -1;
            }
            add = hl / 2;
            if (n + add > cap && out) return -1;
            for (size_t i = 0; i < add; i++) {
                int a = hex_val(h[2 * i]), b = hex_val(h[2 * i + 1]);
                if (a < 0 || b < 0) {
                    return -1;
                }
                if (out) out[n + i] = (uint8_t)(a << 4 | b);
            }
        } else if (strcmp(tag, "t") == 0) {
            add = 4;
            if (out && n + add <= cap) {
                const uint32_t t = (uint32_t)time(NULL);
                out[n] = (uint8_t)(t >> 24);
                out[n + 1] = (uint8_t)(t >> 16);
                out[n + 2] = (uint8_t)(t >> 8);
                out[n + 3] = (uint8_t)t;
            }
        } else if (strcmp(tag, "r") == 0 || strcmp(tag, "rc") == 0 || strcmp(tag, "rd") == 0 ||
                   strcmp(tag, "dz") == 0) {
            char num[12];
            if (vl == 0 || vl >= sizeof(num)) {
                return -1;
            }
            memcpy(num, v, vl);
            num[vl] = '\0';
            uint32_t len;
            if (!parse_u32(num, KVM_AWG_MAX_PACKET, &len)) {
                return -1;
            }
            add = len;
            if (out && n + add <= cap) {
                uint8_t *d = out + n;
                if (tag[0] == 'd') {
                    memset(d, 0, add); /* <dz n>: the size of no data, n bytes */
                } else {
                    kvm_awg_random(d, add);
                    if (strcmp(tag, "rc") == 0) {
                        static const char letters[] =
                            "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
                        for (size_t i = 0; i < add; i++) d[i] = (uint8_t)letters[d[i] % 52];
                    } else if (strcmp(tag, "rd") == 0) {
                        for (size_t i = 0; i < add; i++) d[i] = (uint8_t)('0' + d[i] % 10);
                    }
                }
            }
        } else if (strcmp(tag, "d") == 0 || strcmp(tag, "ds") == 0) {
            add = 0; /* the data these carry is empty in an I packet */
        } else {
            return -1;
        }
        n += add;
        if (n > KVM_AWG_MAX_PACKET || (out && n > cap)) {
            return -1;
        }
        p = gt + 1;
    }
    return (long)n;
}

size_t kvm_awg_ipacket(const kvm_awg_t *cfg, int i, uint8_t *out, size_t cap)
{
    if (i < 0 || i >= KVM_AWG_IPACKETS || !cfg->ipacket[i]) {
        return 0;
    }
    const long n = ipacket_build(cfg->ipacket[i], out, cap);
    return n > 0 ? (size_t)n : 0;
}

/* ---- options ---------------------------------------------------------------- */

/* A memset the compiler cannot drop, for key material. */
static void wipe(void *p, size_t n)
{
    volatile uint8_t *v = p;
    while (n--) {
        *v++ = 0;
    }
}

void kvm_awg_clear(kvm_awg_t *cfg)
{
    for (int i = 0; i < KVM_AWG_IPACKETS; i++) {
        free(cfg->ipacket[i]);
    }
    wipe(cfg, sizeof(*cfg));
    for (int t = 0; t < 4; t++) {
        cfg->h[t].lo = cfg->h[t].hi = (uint32_t)(t + 1);
    }
}

bool kvm_awg_active(const kvm_awg_t *cfg)
{
    for (int t = 0; t < 4; t++) {
        if (cfg->s[t] || cfg->h[t].lo != (uint32_t)(t + 1) || cfg->h[t].hi != (uint32_t)(t + 1)) {
            return true;
        }
    }
    for (int i = 0; i < KVM_AWG_IPACKETS; i++) {
        if (cfg->ipacket[i]) {
            return true;
        }
    }
    return cfg->jc || cfg->hp || cfg->trailers;
}

/* Options a client may leave to its own defaults: amneziawg-go reads them, but
 * they change only this side's timing or padding, and a server never needs
 * them to match. WireGuard's own timings sit inside the ranges Amnezia uses. */
static const char *const k_own_choice[] = {
    "ContentPaddingAddition", "RekeyAfterTime",       "RekeyTimeout", "RejectAfterTime",
    "KeepaliveTimeout",       "MaxHandshakeAttempts", "DisableCookies",
};

static bool set_option(kvm_awg_t *cfg, const char *key, const char *val, char *err, size_t err_n)
{
    uint32_t u;
    if (strcasecmp(key, "Jc") == 0) {
        if (!parse_u32(val, 128, &cfg->jc)) goto bad;
        return true;
    }
    if (strcasecmp(key, "Jmin") == 0) {
        if (!parse_u32(val, KVM_AWG_MAX_PACKET, &cfg->jmin)) goto bad;
        return true;
    }
    if (strcasecmp(key, "Jmax") == 0) {
        if (!parse_u32(val, KVM_AWG_MAX_PACKET, &cfg->jmax)) goto bad;
        return true;
    }
    if ((key[0] == 'S' || key[0] == 's') && key[1] >= '1' && key[1] <= '4' && !key[2]) {
        if (!parse_u32(val, 1024, &u)) goto bad;
        cfg->s[key[1] - '1'] = (uint16_t)u;
        return true;
    }
    if ((key[0] == 'H' || key[0] == 'h') && key[1] >= '1' && key[1] <= '4' && !key[2]) {
        kvm_awg_range_t r = {(uint32_t)(key[1] - '0'), (uint32_t)(key[1] - '0')};
        if (val[0] && !parse_range(val, &r)) goto bad;
        cfg->h[key[1] - '1'] = r;
        return true;
    }
    if ((key[0] == 'I' || key[0] == 'i') && key[1] >= '1' && key[1] <= '5' && !key[2]) {
        const int i = key[1] - '1';
        free(cfg->ipacket[i]);
        cfg->ipacket[i] = NULL;
        if (!val[0]) {
            return true;
        }
        const long n = ipacket_build(val, NULL, KVM_AWG_MAX_PACKET);
        if (n < 0) goto bad;
        if (n > 0) {
            cfg->ipacket[i] = strdup(val);
            if (!cfg->ipacket[i]) {
                say(err, err_n, "%s%s: out of memory", key, "");
                return false;
            }
        }
        return true;
    }
    if (strcasecmp(key, "HeaderProtectionKey") == 0) {
        cfg->hp = false;
        if (!val[0]) {
            return true;
        }
        if (!parse_key(val, cfg->hp_key)) {
            /* The value is a secret: never repeat it in the error. */
            say(err, err_n, "HeaderProtectionKey is not 44 characters of base64%s%s", "", "");
            return false;
        }
        cfg->hp = true;
        return true;
    }
    if (strcasecmp(key, "RandomTrailers") == 0) {
        if (!parse_bool(val, &cfg->trailers)) goto bad;
        return true;
    }
    for (size_t i = 0; i < sizeof(k_own_choice) / sizeof(k_own_choice[0]); i++) {
        if (strcasecmp(key, k_own_choice[i]) == 0) {
            return true;
        }
    }
    say(err, err_n, "%s is not an AmneziaWG option this device knows%s", key, "");
    return false;
bad:
    say(err, err_n, "%s = %s is not a valid value", key, val);
    return false;
}

bool kvm_awg_parse(kvm_awg_t *cfg, const char *text, const char *hp_key, char *err, size_t err_n)
{
    memset(cfg, 0, sizeof(*cfg));
    kvm_awg_clear(cfg);
    if (err && err_n) {
        err[0] = '\0';
    }
    const char *p = text ? text : "";
    while (*p) {
        const char *eol = strchr(p, '\n');
        const size_t len = eol ? (size_t)(eol - p) : strlen(p);
        char line[1600];
        if (len >= sizeof(line)) {
            say(err, err_n, "A line is too long%s%s", "", "");
            goto fail;
        }
        memcpy(line, p, len);
        line[len] = '\0';
        p += len + (eol ? 1 : 0);

        char *hash = strchr(line, '#');
        if (hash) {
            *hash = '\0';
        }
        char *s = line;
        while (isspace((unsigned char)*s)) s++;
        char *e = s + strlen(s);
        while (e > s && isspace((unsigned char)e[-1])) *--e = '\0';
        if (!*s || *s == '[') {
            continue; /* blank, a comment or a [section] */
        }
        char *eq = strchr(s, '=');
        if (!eq) {
            say(err, err_n, "\"%s\" is not Key = Value%s", s, "");
            goto fail;
        }
        char *k = s, *ke = eq;
        while (ke > k && isspace((unsigned char)ke[-1])) ke--;
        *ke = '\0';
        char *v = eq + 1;
        while (isspace((unsigned char)*v)) v++;
        if (strcasecmp(k, "HeaderProtectionKey") == 0) {
            /* The options are not secret and come back to anyone who reads
             * the settings, so the key has a field of its own. */
            say(err, err_n, "HeaderProtectionKey goes in its own field, not here%s%s", "", "");
            wipe(line, sizeof(line));
            goto fail;
        }
        if (!set_option(cfg, k, v, err, err_n)) {
            goto fail;
        }
    }
    if (hp_key && hp_key[0]) {
        char key[80];
        const char *ks = hp_key;
        while (isspace((unsigned char)*ks)) ks++;
        size_t kn = strlen(ks);
        while (kn && isspace((unsigned char)ks[kn - 1])) kn--;
        if (kn >= sizeof(key)) {
            kn = sizeof(key) - 1;
        }
        memcpy(key, ks, kn);
        key[kn] = '\0';
        const bool ok = set_option(cfg, "HeaderProtectionKey", key, err, err_n);
        wipe(key, sizeof(key));
        if (!ok) {
            goto fail;
        }
    }
    if (cfg->jmin > cfg->jmax) {
        say(err, err_n, "Jmin is larger than Jmax%s%s", "", "");
        goto fail;
    }
    const uint32_t h_ranges[8] = {
        cfg->h[0].lo, cfg->h[0].hi, cfg->h[1].lo, cfg->h[1].hi,
        cfg->h[2].lo, cfg->h[2].hi, cfg->h[3].lo, cfg->h[3].hi,
    };
    uint8_t ab[2] = {0, 0};
    if (kvm_blood_awg_find_h_overlap(h_ranges, 8, ab, 2)) {
        char ha[8], hb[8];
        snprintf(ha, sizeof(ha), "H%u", (unsigned)ab[0] + 1u);
        snprintf(hb, sizeof(hb), "H%u", (unsigned)ab[1] + 1u);
        say(err, err_n, "%s and %s overlap", ha, hb);
        goto fail;
    }
    if (cfg->hp) {
        for (int t = 0; t < 4; t++) {
            if (cfg->s[t] < HP_NONCE) {
                say(err, err_n, "Header protection needs S1 to S4 of 12 or more%s%s", "", "");
                goto fail;
            }
        }
    }
    return true;
fail:
    kvm_awg_clear(cfg);
    return false;
}

/* ---- the wire --------------------------------------------------------------- */

uint32_t kvm_awg_header(const kvm_awg_t *cfg, uint8_t type)
{
    if (type < 1 || type > 4) {
        return type;
    }
    const kvm_awg_range_t r = cfg->h[type - 1];
    const uint32_t span = r.hi - r.lo;
    return span == UINT32_MAX ? rand_u32() : r.lo + rand_below(span + 1);
}

size_t kvm_awg_prefix(const kvm_awg_t *cfg, uint8_t type)
{
    return (type >= 1 && type <= 4) ? cfg->s[type - 1] : 0;
}

size_t kvm_awg_trailer(const kvm_awg_t *cfg, uint8_t type, size_t size)
{
    /* Data gets its trailer inside the encryption in amneziawg-go, as padding
     * the receiver drops anyway. Leaving it off changes nothing for the peer. */
    if (!cfg->trailers || type == KVM_AWG_DATA || size >= TRAILER_WINDOW) {
        return 0;
    }
    return rand_below((uint32_t)(TRAILER_WINDOW - size));
}

/* Pure-Blood RFC 8439 IETF ChaCha20 header protection & datagram classifier. */
static void protect(const kvm_awg_t *cfg, uint8_t type, const uint8_t *nonce, uint8_t *msg, size_t msg_len)
{
    kvm_blood_awg_protect(cfg->hp_key, 32, type, nonce, HP_NONCE, msg, msg_len);
}

void kvm_awg_seal(const kvm_awg_t *cfg, uint8_t type, uint8_t *dgram, size_t msg_len, size_t trailer)
{
    const size_t pre = kvm_awg_prefix(cfg, type);
    if (pre) {
        kvm_awg_random(dgram, pre);
    }
    if (cfg->hp && pre >= HP_NONCE) {
        protect(cfg, type, dgram, dgram + pre, msg_len);
    }
    if (trailer) {
        kvm_awg_random(dgram + pre + msg_len, trailer);
    }
}

uint8_t kvm_awg_input(const kvm_awg_t *cfg, uint8_t *data, size_t len, size_t *offset, size_t *msg_len)
{
    const uint32_t s_pre[4] = {cfg->s[0], cfg->s[1], cfg->s[2], cfg->s[3]};
    const uint32_t h_ranges[8] = {
        cfg->h[0].lo, cfg->h[0].hi, cfg->h[1].lo, cfg->h[1].hi,
        cfg->h[2].lo, cfg->h[2].hi, cfg->h[3].lo, cfg->h[3].hi,
    };
    const uint8_t flags = (cfg->hp ? 1u : 0u) | (cfg->trailers ? 2u : 0u);
    uint32_t off_len[2] = {0, 0};
    const uint8_t mt = kvm_blood_awg_input(s_pre, 4, h_ranges, 8, cfg->hp_key, 32, flags,
                                           data, len, off_len, 2);
    if (mt) {
        *offset = off_len[0];
        *msg_len = off_len[1];
    }
    return mt;
}

size_t kvm_awg_junk_len(const kvm_awg_t *cfg)
{
    return cfg->jmin + rand_below(cfg->jmax - cfg->jmin);
}
