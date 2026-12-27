/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host C FFI test for pure-Blood auth cryptography (PBKDF2-HMAC-SHA256,
 * constant-time compare, hex encode) and HTTP auth guards.
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kvm_blood.h"

#define S(lit) (const uint8_t *)(lit), strlen(lit)

int main(void)
{
    /* PBKDF2-HMAC-SHA256 RFC 6070 / auth.c self_test() exact vector */
    static const uint8_t want_pbkdf2[32] = {
        0xc5, 0xe4, 0x78, 0xd5, 0x92, 0x88, 0xc8, 0x41, 0xaa, 0x53, 0x0d,
        0xb6, 0x84, 0x5c, 0x4c, 0x8d, 0x96, 0x28, 0x93, 0xa0, 0x01, 0xce,
        0x4e, 0x11, 0xa4, 0x96, 0x38, 0x73, 0xaa, 0x98, 0x13, 0x4a,
    };
    uint8_t dk[32] = {0};
    assert(kvm_blood_auth_pbkdf2_sha256(S("password"), S("salt"), 4096, dk, sizeof(dk)));
    assert(kvm_blood_auth_equal_ct(dk, 32, want_pbkdf2, 32));

    /* Hex encode */
    uint8_t raw[4] = {0xde, 0xad, 0xbe, 0xef};
    char hex[16] = {0};
    assert(kvm_blood_auth_hex_encode(raw, 4, (uint8_t *)hex, sizeof(hex)) == 8);
    assert(strcmp(hex, "deadbeef") == 0);

    /* Cookie extract */
    char tok[32] = {0};
    assert(kvm_blood_auth_cookie_extract(S("a=1; kvm_session=abc123; b=2"), S("kvm_session"),
                                         (uint8_t *)tok, sizeof(tok)) == 6);
    assert(strcmp(tok, "abc123") == 0);

    /* Origin vs Host */
    assert(kvm_blood_auth_origin_matches_host(S("https://kvm.local:8443"), S("kvm.local:8443")));
    assert(!kvm_blood_auth_origin_matches_host(S("https://evil.local"), S("kvm.local")));

    /* Recovery code normalize */
    char rc[10] = {0};
    assert(kvm_blood_auth_rc_normalize(S("ab23-cd 45"), (uint8_t *)rc, 9));
    assert(strcmp(rc, "AB23CD45") == 0);

    /* Lockout backoff */
    assert(kvm_blood_auth_lockout_ms(3) == 0);
    assert(kvm_blood_auth_lockout_ms(4) == 500);
    assert(kvm_blood_auth_lockout_ms(9) == 15000);

    /* View-only policy & must-change/write-verdict/self-test */
    assert(kvm_blood_auth_view_allowed(0, S("/api/v1/video/status?t=1")));
    assert(!kvm_blood_auth_view_allowed(0, S("/api/v1/system/log")));
    assert(kvm_blood_auth_view_allowed(1, S("/api/v1/auth/logout")));
    assert(kvm_blood_auth_path_eq(S("/api/v1/auth/login?next=1"), S("/api/v1/auth/login")));
    assert(kvm_blood_auth_must_change_allowed(S("/api/v1/auth/password")));
    assert(!kvm_blood_auth_must_change_allowed(S("/api/v1/settings")));
    assert(kvm_blood_auth_write_verdict(1) == 1);
    assert(kvm_blood_auth_write_verdict(3) == 2);
    assert(kvm_blood_auth_write_verdict(7) == 0);
    assert(kvm_blood_auth_pbkdf2_self_test());

    puts("auth_storage ffi: all passed");
    return 0;
}
