/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * See rtp_h264.h. Delegates Annex-B NAL scanning and RTP v2 / playout-delay
 * header encoding to pure Blood.
 */
#include "rtp_h264.h"

#include <stdbool.h>
#include <string.h>

#include "kvm_blood.h"

static size_t header(rtp_h264_t *st, uint8_t *b, bool marker, uint32_t ts)
{
    const size_t h = kvm_blood_webrtc_rtp_write_hdr(
        b, RTP_HDR_LEN + RTP_EXT_LEN, st->pt, st->playout_ext, marker, st->seq, ts, st->ssrc);
    st->seq++;
    return h;
}

int rtp_h264_send(rtp_h264_t *st, const uint8_t *au, size_t len, uint32_t ts, uint8_t *buf,
                  rtp_emit_fn emit, void *ctx)
{
    if (st->max_payload < 3) {
        return -1;
    }
    int count = 0;
    uint32_t from = 0;
    uint32_t span[4] = {0, 0, 0, 0};
    while (kvm_blood_webrtc_rtp_next_nal(au, len, from, span, 4)) {
        const size_t nal = span[0];
        const size_t nal_len = span[1];
        from = span[2];
        const bool last = span[3] != 0;
        if (nal_len == 0) {
            continue;
        }
        const uint8_t nal_hdr = au[nal];
        if ((nal_hdr & 0x1f) == 9) {
            continue; /* access unit delimiter */
        }
        if (nal_len <= st->max_payload) {
            const size_t h = header(st, buf, last, ts);
            memcpy(buf + h, au + nal, nal_len);
            count++;
            if (emit(ctx, buf, h + nal_len) != 0) {
                return -1;
            }
            continue;
        }
        const uint8_t indicator = (uint8_t)((nal_hdr & 0xe0) | 28);
        const size_t chunk = st->max_payload - 2;
        size_t off = nal + 1;
        const size_t stop = nal + nal_len;
        bool first = true;
        while (off < stop) {
            size_t n = stop - off;
            if (n > chunk) {
                n = chunk;
            }
            const bool end_frag = off + n >= stop;
            const size_t h = header(st, buf, last && end_frag, ts);
            buf[h] = indicator;
            buf[h + 1] = (uint8_t)((first ? 0x80 : 0) | (end_frag ? 0x40 : 0) | (nal_hdr & 0x1f));
            memcpy(buf + h + 2, au + off, n);
            count++;
            if (emit(ctx, buf, h + 2 + n) != 0) {
                return -1;
            }
            off += n;
            first = false;
        }
    }
    return count;
}
