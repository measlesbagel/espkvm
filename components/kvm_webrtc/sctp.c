/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * See sctp.h. Everything here comes off the network, through DTLS but still
 * from the browser: every length is checked before it is read.
 */
#include "sctp.h"

#include <string.h>

#include "kvm_blood.h"

enum {
    CH_DATA = 0,
    CH_INIT = 1,
    CH_INIT_ACK = 2,
    CH_SACK = 3,
    CH_HEARTBEAT = 4,
    CH_HEARTBEAT_ACK = 5,
    CH_ABORT = 6,
    CH_SHUTDOWN = 7,
    CH_SHUTDOWN_ACK = 8,
    CH_COOKIE_ECHO = 10,
    CH_COOKIE_ACK = 11,
    CH_FORWARD_TSN = 192,
};

#define HDR_LEN 12
#define RWND 65536u
/* Inbound streams the device takes; the console uses one. */
#define MAX_STREAMS 16u

static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] << 8 | p[1]);
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

static void wr16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)(v >> 8);
    p[1] = (uint8_t)v;
}

uint32_t sctp_crc32c(const uint8_t *p, size_t len)
{
    return kvm_blood_webrtc_sctp_crc32c(p, len);
}

void sctp_init(sctp_assoc_t *a, uint16_t local_port, uint32_t vtag, uint32_t tsn)
{
    memset(a, 0, sizeof(*a));
    a->local_port = local_port;
    a->my_vtag = vtag ? vtag : 1;
    a->my_tsn = tsn;
}

/* The answer being built: the common header, then chunks. */
typedef struct {
    uint8_t *b;
    size_t cap, len;
    bool full;
} out_t;

static uint8_t *chunk(out_t *o, uint8_t type, uint8_t flags, size_t value_len)
{
    const size_t n = 4 + value_len;
    const size_t padded = (n + 3) & ~(size_t)3;
    if (o->full || o->len + padded > o->cap) {
        o->full = true;
        return NULL;
    }
    uint8_t *c = o->b + o->len;
    memset(c, 0, padded);
    c[0] = type;
    c[1] = flags;
    wr16(c + 2, (uint16_t)n);
    o->len += padded;
    return c + 4;
}

/* Note @p tsn as arrived; false when it already had (or is too far ahead to
   keep track of, which a peer that waits for SACKs never reaches). */
static bool take_tsn(sctp_assoc_t *a, uint32_t tsn)
{
    uint32_t st[2] = {a->cum_tsn, a->ahead};
    const bool ok = kvm_blood_webrtc_sctp_take_tsn(tsn, st, 2);
    a->cum_tsn = st[0];
    a->ahead = st[1];
    return ok;
}

static void put_sack(sctp_assoc_t *a, out_t *o)
{
    if (o->full || o->len >= o->cap) {
        o->full = true;
        return;
    }
    const size_t n = kvm_blood_webrtc_sctp_write_sack(
        a->cum_tsn, a->ahead, RWND, o->b + o->len, o->cap - o->len);
    if (!n) {
        o->full = true;
        return;
    }
    a->unacked = 0;
    o->len += n;
}

static void put_init_ack(const sctp_assoc_t *a, out_t *o)
{
    if (o->full || o->len >= o->cap) {
        o->full = true;
        return;
    }
    const size_t n = kvm_blood_webrtc_sctp_write_init_ack(
        a->my_vtag, a->peer_vtag, a->my_tsn, RWND, MAX_STREAMS, o->b + o->len, o->cap - o->len);
    if (!n) {
        o->full = true;
        return;
    }
    o->len += n;
}

static size_t finish(const sctp_assoc_t *a, out_t *o);

size_t sctp_input(sctp_assoc_t *a, const uint8_t *in, size_t len, uint8_t *out, size_t cap,
                  sctp_msg_fn fn, void *ctx)
{
    if (len < HDR_LEN + 4 || cap < HDR_LEN) {
        return 0;
    }
    const uint32_t vtag = rd32(in + 4);
    out_t o = {.b = out, .cap = cap, .len = HDR_LEN};
    bool sack = false;

    size_t off = HDR_LEN;
    while (off + 4 <= len) {
        const uint8_t type = in[off];
        const uint16_t clen = rd16(in + off + 2);
        if (clen < 4 || off + clen > len) {
            break;
        }
        const uint8_t *v = in + off + 4;
        const size_t vlen = clen - 4u;
        if (type == CH_INIT) {
            /* Alone in its packet, with tag 0. A repeated INIT gets the same
               answer: the browser resends it until an INIT ACK arrives. */
            if (vtag != 0 || vlen < 16 || rd32(v) == 0) {
                return 0;
            }
            a->peer_port = rd16(in);
            a->peer_vtag = rd32(v);
            a->cum_tsn = rd32(v + 12) - 1u;
            a->ahead = 0;
            a->have_tsn = true;
            a->up = false;
            put_init_ack(a, &o);
            break;
        }
        if (vtag != a->my_vtag) {
            return 0; /* not this association */
        }
        switch (type) {
        case CH_COOKIE_ECHO:
            a->up = true;
            (void)chunk(&o, CH_COOKIE_ACK, 0, 0);
            break;
        case CH_DATA:
            if (a->have_tsn && vlen >= 12) {
                const uint8_t flags = in[off + 1];
                const uint32_t tsn = rd32(v);
                const uint16_t stream = rd16(v + 4);
                const uint32_t ppid = rd32(v + 8);
                const bool whole = (flags & 0x03) == 0x03; /* B and E */
                if (take_tsn(a, tsn) && whole && fn) {
                    fn(ctx, stream, ppid, v + 12, vlen - 12);
                }
                /* Every few packets, or at once with a gap to report. */
                if (++a->unacked >= SCTP_SACK_EVERY || a->ahead) {
                    sack = true;
                }
            }
            break;
        case CH_FORWARD_TSN:
            if (a->have_tsn && vlen >= 4) {
                uint32_t st[2] = {a->cum_tsn, a->ahead};
                kvm_blood_webrtc_sctp_forward_tsn(rd32(v), st, 2);
                a->cum_tsn = st[0];
                a->ahead = st[1];
                sack = true;
            }
            break;
        case CH_HEARTBEAT: {
            uint8_t *r = chunk(&o, CH_HEARTBEAT_ACK, 0, vlen);
            if (r) {
                memcpy(r, v, vlen);
            }
            break;
        }
        case CH_SHUTDOWN:
            a->up = false;
            (void)chunk(&o, CH_SHUTDOWN_ACK, 0, 0);
            break;
        case CH_ABORT:
            a->up = false;
            return 0;
        default:
            /* SACK (nothing of ours is in flight), ERROR, and anything this
               side does not speak. */
            break;
        }
        off += (clen + 3u) & ~3u;
    }
    if (sack) {
        put_sack(a, &o);
    }
    return finish(a, &o);
}

size_t sctp_sack(sctp_assoc_t *a, uint8_t *out, size_t cap)
{
    if (!a->up || !a->unacked || cap < HDR_LEN) {
        return 0;
    }
    out_t o = {.b = out, .cap = cap, .len = HDR_LEN};
    put_sack(a, &o);
    return finish(a, &o);
}

/* The common header and the checksum, once the chunks are in. */
static size_t finish(const sctp_assoc_t *a, out_t *o)
{
    if (o->full || o->len == HDR_LEN) {
        return 0;
    }
    kvm_blood_webrtc_sctp_finish(a->local_port, a->peer_port, a->peer_vtag, o->b, o->len);
    return o->len;
}
