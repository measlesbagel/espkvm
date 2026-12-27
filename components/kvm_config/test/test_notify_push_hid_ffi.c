/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host C FFI test for pure-Blood notify, Web Push (RFC 8291/8292),
 * USB host OS fingerprinting & probe trace, and Wake-on-LAN magic packet.
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kvm_blood.h"

#define S(lit) (const uint8_t *)(lit), strlen(lit)

int main(void)
{
    assert(kvm_blood_notify_http_classify(200) == 0);
    assert(kvm_blood_notify_http_classify(404) == 2);
    assert(kvm_blood_notify_http_classify(429) == 1);
    assert(kvm_blood_notify_http_classify(503) == 1);

    char b64[64] = {0};
    const uint32_t bn = kvm_blood_push_b64url_encode(S("ESP-KVM Push!"), (uint8_t *)b64, sizeof(b64));
    assert(bn > 0);
    uint8_t dec[32] = {0};
    const int32_t dn = kvm_blood_push_b64_decode((const uint8_t *)b64, bn, dec, sizeof(dec));
    assert(dn == 13 && memcmp(dec, "ESP-KVM Push!", 13) == 0);

    assert(kvm_blood_push_parse_http_date(S("Tue, 04 Nov 2026 21:30:00 GMT")) == 1793827800LL);
    assert(kvm_blood_push_origin_len(S("https://fcm.googleapis.com/fcm/send/xyz")) == 26);
    assert(kvm_blood_push_http_verdict(201) == 0);
    assert(kvm_blood_push_http_verdict(410) == 3);

    uint8_t auth[16], secret[32], ua[65], as[65], salt[16], out[28];
    memset(auth, 0x11, sizeof(auth));
    memset(secret, 0x22, sizeof(secret));
    memset(ua, 0x04, sizeof(ua));
    memset(as, 0x04, sizeof(as));
    memset(salt, 0x33, sizeof(salt));
    assert(kvm_blood_push_derive_ece_keys(auth, 16, secret, 32, ua, 65, as, 65, salt, 16, out, 28));

    const uint16_t win[] = {0x0000, 0x1000, 0x2000, 0x2001, 0x20ee, 0x2002};
    const uint16_t lin[] = {0x0000, 0x1000, 0x2000, 0x2001, 0x2003, 0x2003};
    const uint16_t mac[] = {0x0000, 0x1000, 0x2001, 0x2001, 0x2002, 0x2000};
    assert(kvm_blood_hid_os_fingerprint(win, 6) == 1);
    assert(kvm_blood_hid_os_fingerprint(lin, 6) == 4);
    assert(kvm_blood_hid_os_fingerprint(mac, 6) == 3);

    char trace[64] = {0};
    kvm_blood_hid_probe_trace_fmt(lin, 6, (uint8_t *)trace, sizeof(trace));
    assert(strcmp(trace, "D C0 S00 S01 S03 S03") == 0);

    uint8_t wol[102] = {0};
    assert(kvm_blood_net_wol_build_packet(S("de:ad:be:ef:01:23"), wol, sizeof(wol)));
    assert(wol[0] == 0xff && wol[5] == 0xff && wol[6] == 0xde && wol[101] == 0x23);
    assert(!kvm_blood_net_wol_build_packet(S("bad-mac"), wol, sizeof(wol)));

    puts("notify_push_hid ffi: all passed");
    return 0;
}
