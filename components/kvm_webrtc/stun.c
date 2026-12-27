/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * See stun.h. Delegates RFC 5389 framing, CRC-32, XOR-MAPPED-ADDRESS, and
 * constant-time MAC check to pure Blood; keeps wr_hmac_sha1 for PSA/host crypto.
 */
#include "stun.h"

#include <string.h>

#include "kvm_blood.h"

uint32_t stun_crc32(const uint8_t *p, size_t len)
{
    return kvm_blood_webrtc_stun_crc32(p, len);
}

bool stun_is(const uint8_t *p, size_t len)
{
    return p != NULL && kvm_blood_webrtc_stun_is(p, len);
}

int stun_check_binding(const uint8_t *p, size_t len, const char *local_ufrag, wr_hmac_t *pwd,
                       stun_req_t *out)
{
    if (!p || !local_ufrag || !pwd || !out) {
        return -1;
    }
    uint32_t meta[2] = {0, 0};
    uint8_t mi_hdr[STUN_HDR_LEN];
    if (!kvm_blood_webrtc_stun_parse_binding(p, len, (const uint8_t *)local_ufrag,
                                             strlen(local_ufrag), meta, 2, mi_hdr, sizeof(mi_hdr))) {
        return -1;
    }
    const size_t mi_off = meta[0];
    const uint8_t *parts[2] = {mi_hdr, p + STUN_HDR_LEN};
    const size_t lens[2] = {STUN_HDR_LEN, mi_off - STUN_HDR_LEN};
    uint8_t mac[20];
    if (wr_hmac_sha1(pwd, parts, lens, 2, mac) != 0 ||
        !kvm_blood_webrtc_ct_eq(mac, 20, p + mi_off + 4, 20)) {
        return -1;
    }
    memcpy(out->txid, p + 8, 12);
    out->use_candidate = meta[1] != 0;
    return 0;
}

int stun_local_ufrag(const uint8_t *p, size_t len, char *out, size_t cap)
{
    if (!p || !out || !cap) {
        return -1;
    }
    return kvm_blood_webrtc_stun_local_ufrag(p, len, (uint8_t *)out, cap);
}

size_t stun_build_success(const uint8_t txid[12], uint32_t ip_be, uint16_t port_be, wr_hmac_t *pwd,
                          uint8_t *out, size_t cap)
{
    if (!txid || !pwd || !out || cap < STUN_RESPONSE_LEN) {
        return 0;
    }
    uint8_t mi_hdr[STUN_HDR_LEN];
    const uint8_t *ip = (const uint8_t *)&ip_be;
    const uint8_t *port = (const uint8_t *)&port_be;
    if (!kvm_blood_webrtc_stun_build_success_prefix(txid, 12, ip, 4, port, 2, out, cap, mi_hdr,
                                                    sizeof(mi_hdr))) {
        return 0;
    }
    const size_t mi_at = STUN_HDR_LEN + 12;
    const uint8_t *parts[2] = {mi_hdr, out + STUN_HDR_LEN};
    const size_t lens[2] = {STUN_HDR_LEN, mi_at - STUN_HDR_LEN};
    if (wr_hmac_sha1(pwd, parts, lens, 2, out + mi_at + 4) != 0) {
        return 0;
    }
    return kvm_blood_webrtc_stun_build_success_finish(out, cap);
}
