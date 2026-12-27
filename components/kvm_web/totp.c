/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C adapter delegating SHA-1, HMAC-SHA1, RFC 6238 TOTP, and RFC 4648
 * Base32 to pure Blood (`blood/kvm_core/totp.blood`).
 */
#include "totp.h"
#include "kvm_blood.h"

void totp_hmac_sha1(const uint8_t *key, size_t key_len, const uint8_t *msg, size_t msg_len,
                    uint8_t out[20])
{
    kvm_blood_totp_hmac_sha1(key, key_len, msg, msg_len, out, 20);
}

uint32_t totp_code(const uint8_t *secret, size_t secret_len, uint64_t counter, int digits)
{
    return kvm_blood_totp_code(secret, secret_len, counter, digits);
}

bool totp_check(const uint8_t *secret, size_t secret_len, uint64_t unix_time, uint32_t code,
                uint64_t last_used, uint64_t *used_out)
{
    uint64_t used = 0;
    const bool ok = kvm_blood_totp_check(secret, secret_len, unix_time, code, last_used, &used, 1);
    if (ok && used_out) {
        *used_out = used;
    }
    return ok;
}

size_t totp_base32(const uint8_t *in, size_t len, char *out, size_t cap)
{
    if (!out || cap == 0) {
        return 0;
    }
    return kvm_blood_totp_base32(in, len, (uint8_t *)out, cap);
}
