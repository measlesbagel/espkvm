/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host C FFI test for pure-Blood RFB/VNC DES auth, keysyms, pointer mapping,
 * SetEncodings negotiation, and ServerInit / Resize / H.264 / Tight headers.
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kvm_blood.h"

int main(void)
{
    assert(kvm_blood_vnc_password_valid((const uint8_t *)"pass1234", 8));
    assert(!kvm_blood_vnc_password_valid((const uint8_t *)"", 0));
    assert(!kvm_blood_vnc_password_valid((const uint8_t *)"123456789", 9));

    uint32_t ks[16] = {0};
    uint8_t keys[6] = {0};
    assert(kvm_blood_vnc_key_event(ks, 16, true, 0xffe3u, keys, 6) == 0x01u);
    assert(kvm_blood_vnc_key_event(ks, 16, true, 0xffe9u, keys, 6) == 0x05u);
    assert(kvm_blood_vnc_key_event(ks, 16, true, 0xffffu, keys, 6) == 0x05u);
    assert(keys[0] == 0x4cu);
    assert(kvm_blood_vnc_key_event(ks, 16, false, 0xffffu, keys, 6) == 0x05u);
    assert(keys[0] == 0x00u);

    int32_t ptr[7] = {0};
    kvm_blood_vnc_pointer_to_hid(0, 1 | 2 | 8, 960, 540, 1920, 1080, ptr, 7);
    assert(ptr[0] == (1 | 4) && ptr[3] == 1 && ptr[4] == 0);
    assert(ptr[1] > 16000 && ptr[1] < 16600);

    const int32_t encs[4] = {7, 50, -223, -442}; /* Tight, H.264, DesktopSize, fine quality 70 */
    int32_t fq[2] = {0, 0};
    kvm_blood_vnc_parse_encodings(encs, 4, fq, 2);
    assert(fq[0] == 7 && fq[1] == 70);

    uint8_t hdr[24];
    assert(kvm_blood_vnc_encode_server_init(1920, 1080, 7, hdr, sizeof(hdr)) == 24);
    assert(hdr[0] == 0x07 && hdr[1] == 0x80 && hdr[4] == 32 && hdr[23] == 7);
    assert(kvm_blood_vnc_encode_resize(1280, 720, hdr, sizeof(hdr)) == 16);
    assert(hdr[3] == 1 && hdr[8] == 0x05 && hdr[9] == 0x00);
    assert(kvm_blood_vnc_encode_h264_hdr(1920, 1080, 4096, true, hdr, sizeof(hdr)) == 24);
    assert(hdr[15] == 50 && hdr[23] == 1);
    assert(kvm_blood_vnc_encode_tight_jpeg_hdr(1920, 1080, 20000, hdr, sizeof(hdr)) == 20);
    assert(hdr[16] == 0x90);

    assert(blood_last_trap_code() == 0);
    puts("test_vnc_ffi: ok");
    return 0;
}
