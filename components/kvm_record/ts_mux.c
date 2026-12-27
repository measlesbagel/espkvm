/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C callback bridge over pure-Blood MPEG-2 TS muxer (`blood/kvm_core/ts_mux.blood`).
 */
#include "ts_mux.h"

#include <string.h>

#include "kvm_blood.h"

#define PID_VIDEO 0x0100
#define PID_AUDIO 0x0101

void ts_mux_init(ts_mux_t *m, ts_mux_out_t out, void *user)
{
    memset(m, 0, sizeof(*m));
    m->out = out;
    m->user = user;
}

static void emit_pes(ts_mux_t *m, uint16_t pid, uint8_t *cc, const uint8_t *lead, size_t ln,
                     const uint8_t *data, size_t len, uint64_t pcr, bool keyframe)
{
    uint8_t pkt[TS_PACKET];
    uint32_t sent = 0;
    uint32_t next[2] = {0, 0};
    bool first = true;
    while (kvm_blood_ts_pack_pes_packet(
        pid, *cc, (uint8_t)((first ? 1u : 0u) | (keyframe ? 2u : 0u)), pcr, lead, ln, data, len,
        sent, pkt, sizeof(pkt), next, 2)) {
        sent = next[0];
        *cc = (uint8_t)next[1];
        m->out(m->user, pkt);
        first = false;
    }
}

void ts_mux_frame(ts_mux_t *m, const uint8_t *data, size_t len, uint64_t pts_90k, bool keyframe)
{
    if (keyframe) {
        uint8_t pkt[TS_PACKET];
        m->cc_pat = kvm_blood_ts_build_pat(m->cc_pat, pkt, sizeof(pkt));
        m->out(m->user, pkt);
        m->cc_pmt = kvm_blood_ts_build_pmt(m->audio, m->cc_pmt, pkt, sizeof(pkt));
        m->out(m->user, pkt);
    }
    uint8_t lead[20];
    const size_t ln = kvm_blood_ts_build_video_pes_lead(pts_90k, lead, sizeof(lead));
    emit_pes(m, PID_VIDEO, &m->cc_video, lead, ln, data, len, pts_90k, keyframe);
}

void ts_mux_opus(ts_mux_t *m, const uint8_t *packet, size_t len, uint64_t pts_90k)
{
    if (len == 0 || len > KVM_TS_OPUS_MAX) {
        return;
    }
    uint8_t lead[16 + KVM_TS_OPUS_SIZE_BYTES];
    const size_t ln = kvm_blood_ts_build_opus_pes_lead((uint32_t)len, pts_90k, lead, sizeof(lead));
    if (ln) {
        emit_pes(m, PID_AUDIO, &m->cc_audio, lead, ln, packet, len, 0, false);
    }
}
