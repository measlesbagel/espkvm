/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * See srtp.h. Only what a sender of one video stream needs: RTP out, RTCP in
 * (the browser's loss reports and keyframe requests) and RTCP out.
 */
#include "srtp.h"

#include <string.h>

#include "kvm_blood.h"

#define RTP_HDR_LEN 12

enum {
    LABEL_RTP_KEY = 0,
    LABEL_RTP_AUTH = 1,
    LABEL_RTP_SALT = 2,
    LABEL_RTCP_KEY = 3,
    LABEL_RTCP_AUTH = 4,
    LABEL_RTCP_SALT = 5,
};

#define AUTH_KEY_LEN 20

int srtp_kdf(const uint8_t master_key[SRTP_KEY_LEN], const uint8_t master_salt[SRTP_SALT_LEN],
             uint8_t label, uint8_t *out, size_t len)
{
    /* key_derivation_rate 0: x = master_salt XOR (label << 48), as a counter
       block x * 2^16. */
    uint8_t iv[16] = {0};
    memcpy(iv, master_salt, SRTP_SALT_LEN);
    iv[7] ^= label;
    wr_aes_t *a = wr_aes_new(master_key);
    if (!a) {
        return -1;
    }
    const int r = wr_aes_ctr(a, iv, NULL, out, len);
    wr_aes_free(a);
    return r;
}

int srtp_init(srtp_ctx_t *c, const uint8_t master_key[SRTP_KEY_LEN],
              const uint8_t master_salt[SRTP_SALT_LEN])
{
    memset(c, 0, sizeof(*c));
    uint8_t k[SRTP_KEY_LEN], a[AUTH_KEY_LEN];
    int r = 0;
    r |= srtp_kdf(master_key, master_salt, LABEL_RTP_KEY, k, sizeof(k));
    c->rtp_aes = wr_aes_new(k);
    r |= srtp_kdf(master_key, master_salt, LABEL_RTP_AUTH, a, sizeof(a));
    c->rtp_auth = wr_hmac_new(a, sizeof(a));
    r |= srtp_kdf(master_key, master_salt, LABEL_RTP_SALT, c->rtp_salt, SRTP_SALT_LEN);
    r |= srtp_kdf(master_key, master_salt, LABEL_RTCP_KEY, k, sizeof(k));
    c->rtcp_aes = wr_aes_new(k);
    r |= srtp_kdf(master_key, master_salt, LABEL_RTCP_AUTH, a, sizeof(a));
    c->rtcp_auth = wr_hmac_new(a, sizeof(a));
    r |= srtp_kdf(master_key, master_salt, LABEL_RTCP_SALT, c->rtcp_salt, SRTP_SALT_LEN);
    memset(k, 0, sizeof(k));
    memset(a, 0, sizeof(a));
    if (r || !c->rtp_aes || !c->rtp_auth || !c->rtcp_aes || !c->rtcp_auth) {
        srtp_free(c);
        return -1;
    }
    return 0;
}

void srtp_free(srtp_ctx_t *c)
{
    wr_aes_free(c->rtp_aes);
    wr_aes_free(c->rtcp_aes);
    wr_hmac_free(c->rtp_auth);
    wr_hmac_free(c->rtcp_auth);
    memset(c, 0, sizeof(*c));
}

/* IV = (salt * 2^16) XOR (SSRC * 2^64) XOR (index * 2^16), index 48 bits. */
static void make_iv(uint8_t iv[16], const uint8_t salt[SRTP_SALT_LEN], const uint8_t ssrc[4],
                    uint64_t index)
{
    (void)kvm_blood_webrtc_srtp_make_iv(salt, SRTP_SALT_LEN, ssrc, 4, index, iv, 16);
}

static void put32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static uint32_t get32(const uint8_t *p)
{
    return (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3];
}

int srtp_protect(srtp_ctx_t *c, uint8_t *pkt, size_t len, size_t cap)
{
    if (cap < len + SRTP_TAG_LEN) {
        return -1;
    }
    const int32_t hl_i = kvm_blood_webrtc_srtp_rtp_hdr_len(pkt, len);
    if (hl_i < 0) {
        return -1;
    }
    const size_t hl = (size_t)hl_i;
    const uint16_t seq = (uint16_t)(pkt[2] << 8 | pkt[3]);
    uint32_t roc_st[3] = {c->roc, c->last_seq, c->seq_seen ? 1u : 0u};
    const uint64_t index = kvm_blood_webrtc_srtp_update_roc(seq, roc_st, 3);
    c->roc = roc_st[0];
    c->last_seq = (uint16_t)roc_st[1];
    c->seq_seen = roc_st[2] != 0;

    uint8_t iv[16];
    make_iv(iv, c->rtp_salt, pkt + 8, index);
    if (wr_aes_ctr(c->rtp_aes, iv, pkt + hl, pkt + hl, len - hl) != 0) {
        return -1;
    }
    uint8_t roc[4], mac[20];
    put32(roc, c->roc);
    const uint8_t *parts[2] = {pkt, roc};
    const size_t lens[2] = {len, 4};
    if (wr_hmac_sha1(c->rtp_auth, parts, lens, 2, mac) != 0) {
        return -1;
    }
    memcpy(pkt + len, mac, SRTP_TAG_LEN);
    return (int)(len + SRTP_TAG_LEN);
}

int srtcp_protect(srtp_ctx_t *c, uint8_t *pkt, size_t len, size_t cap)
{
    if (len < 8 || cap < len + SRTCP_TRAILER_LEN) {
        return -1;
    }
    const uint32_t index = c->rtcp_index++ & 0x7fffffffu;
    uint8_t iv[16];
    make_iv(iv, c->rtcp_salt, pkt + 4, index);
    if (wr_aes_ctr(c->rtcp_aes, iv, pkt + 8, pkt + 8, len - 8) != 0) {
        return -1;
    }
    put32(pkt + len, 0x80000000u | index); /* E: encrypted */
    uint8_t mac[20];
    const uint8_t *parts[1] = {pkt};
    const size_t lens[1] = {len + 4};
    if (wr_hmac_sha1(c->rtcp_auth, parts, lens, 1, mac) != 0) {
        return -1;
    }
    memcpy(pkt + len + 4, mac, SRTP_TAG_LEN);
    return (int)(len + SRTCP_TRAILER_LEN);
}

int srtcp_unprotect(srtp_ctx_t *c, uint8_t *pkt, size_t len)
{
    if (len < 8 + SRTCP_TRAILER_LEN) {
        return -1;
    }
    const size_t body = len - SRTCP_TRAILER_LEN;
    uint8_t mac[20];
    const uint8_t *parts[1] = {pkt};
    const size_t lens[1] = {body + 4};
    if (wr_hmac_sha1(c->rtcp_auth, parts, lens, 1, mac) != 0 ||
        !kvm_blood_webrtc_ct_eq(mac, SRTP_TAG_LEN, pkt + body + 4, SRTP_TAG_LEN)) {
        return -1;
    }
    const uint32_t e_index = get32(pkt + body);
    const uint32_t index = e_index & 0x7fffffffu;

    /* Replay window via pure Blood (SRTCP_SENDERS x 4 u64 slots). */
    const uint32_t ssrc = get32(pkt + 4);
    uint64_t slots[SRTCP_SENDERS * 4];
    for (int i = 0; i < SRTCP_SENDERS; i++) {
        slots[i * 4 + 0] = c->in[i].seen ? 1u : 0u;
        slots[i * 4 + 1] = c->in[i].ssrc;
        slots[i * 4 + 2] = c->in[i].max;
        slots[i * 4 + 3] = c->in[i].window;
    }
    if (!kvm_blood_webrtc_srtcp_replay_accept(ssrc, index, SRTCP_SENDERS, slots,
                                              SRTCP_SENDERS * 4)) {
        return -1;
    }
    for (int i = 0; i < SRTCP_SENDERS; i++) {
        c->in[i].seen = slots[i * 4 + 0] != 0;
        c->in[i].ssrc = (uint32_t)slots[i * 4 + 1];
        c->in[i].max = (uint32_t)slots[i * 4 + 2];
        c->in[i].window = slots[i * 4 + 3];
    }

    if (e_index & 0x80000000u) {
        uint8_t iv[16];
        make_iv(iv, c->rtcp_salt, pkt + 4, index);
        if (wr_aes_ctr(c->rtcp_aes, iv, pkt + 8, pkt + 8, body - 8) != 0) {
            return -1;
        }
    }
    return (int)body;
}
