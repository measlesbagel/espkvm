/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host C FFI test for Blood `/ws` and `/video` binary protocol framing (`kvm_blood.h`).
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kvm_blood.h"
#include "kvm_proto.h"

int main(void)
{
    int32_t f[6] = {0};
    uint8_t k[6] = {0};

    /* 1. Absolute mouse round-trip against C builder */
    uint8_t abs_msg[8];
    assert(kvm_msg_mouse_abs(abs_msg, 0x03, 16384, 32767, -2, 4) == 8);
    assert(kvm_blood_ws_decode_c2d(abs_msg, 8, f, 6, k, 6) == WS_C2D_MOUSE_ABS);
    assert(f[0] == 0x03 && f[1] == 16384 && f[2] == 32767 && f[3] == -2 && f[4] == 4);
    printf("%-64s ok\n", "C->Blood decode WS_C2D_MOUSE_ABS");

    /* 2. Relative mouse signed dx/dy */
    const uint8_t rel_msg[8] = {WS_C2D_MOUSE_REL, 0x01, 0xfe, 0xff, 0x05, 0x00, 0xff, 0x01};
    assert(kvm_blood_ws_decode_c2d(rel_msg, 8, f, 6, k, 6) == WS_C2D_MOUSE_REL);
    assert(f[0] == 0x01 && f[1] == -2 && f[2] == 5 && f[3] == -1 && f[4] == 1);
    printf("%-64s ok\n", "C->Blood decode WS_C2D_MOUSE_REL");

    /* 3. Keyboard 6KRO */
    uint8_t kbd_msg[8];
    const uint8_t in_keys[6] = {0x04, 0x05, 0x4c, 0, 0, 0};
    assert(kvm_msg_keyboard(kbd_msg, 0x05, in_keys) == 8);
    assert(kvm_blood_ws_decode_c2d(kbd_msg, 8, f, 6, k, 6) == WS_C2D_KEYBOARD);
    assert(f[0] == 0x05 && memcmp(k, in_keys, 6) == 0);
    printf("%-64s ok\n", "C->Blood decode WS_C2D_KEYBOARD");

    /* 4. Consumer, pad, simple ops, and short-frame rejection */
    const uint8_t cons_msg[3] = {WS_C2D_CONSUMER, 0xe9, 0x00};
    assert(kvm_blood_ws_decode_c2d(cons_msg, 3, f, 6, k, 6) == WS_C2D_CONSUMER);
    assert(f[0] == 0x00e9);
    assert(kvm_blood_ws_decode_c2d(cons_msg, 2, f, 6, k, 6) == 0);

    const uint8_t pad_msg[8] = {WS_C2D_PAD, 0x34, 0x12, 8, 128, 128, 255, 0};
    assert(kvm_blood_ws_decode_c2d(pad_msg, 8, f, 6, k, 6) == WS_C2D_PAD);
    assert(f[0] == 0x1234 && f[1] == 8 && f[2] == 128 && f[4] == 255 && f[5] == 0);

    const uint8_t ping[1] = {WS_C2D_PING};
    assert(kvm_blood_ws_decode_c2d(ping, 1, f, 6, k, 6) == WS_C2D_PING);
    assert(!kvm_blood_ws_c2d_is_input(WS_C2D_PING));
    assert(kvm_blood_ws_c2d_is_input(WS_C2D_MOUSE_ABS));
    assert(kvm_blood_ws_c2d_is_input(WS_C2D_PAD));
    printf("%-64s ok\n", "C->Blood decode consumer, pad, ping & bounds checks");

    /* 5. D2C encoders match exact wire format */
    uint8_t out[12] = {0};
    assert(kvm_blood_ws_encode_d2c_status(0x03, 0x02, out, sizeof(out)) == 3);
    assert(out[0] == WS_D2C_STATUS && out[1] == 0x03 && out[2] == 0x02);
    assert(kvm_blood_ws_encode_d2c_control(CTRL_YOU, out, sizeof(out)) == 2);
    assert(out[0] == WS_D2C_CONTROL && out[1] == CTRL_YOU);
    assert(kvm_blood_ws_encode_d2c_update(1, 50, out, sizeof(out)) == 3);
    assert(out[0] == WS_D2C_UPDATE && out[1] == 1 && out[2] == 50);
    assert(kvm_blood_ws_encode_d2c_pong(out, sizeof(out)) == 1 && out[0] == WS_D2C_PONG);
    printf("%-64s ok\n", "C->Blood encode D2C status, control, update, pong");

    /* 6. Video 12-byte header matches C kvm_video_hdr_read() */
    assert(kvm_blood_video_hdr_write(VIDEO_TYPE_H264, 1920, 1080, 0x12345678u, 4321, out, 12) == 12);
    kvm_video_hdr_t hdr = {0};
    assert(kvm_video_hdr_read(out, 12, &hdr));
    assert(hdr.type == VIDEO_TYPE_H264 && hdr.width == 1920 && hdr.height == 1080);
    assert(hdr.seq == 0x12345678u && hdr.pts_ms == 4321);
    printf("%-64s ok\n", "C->Blood /video header interop with kvm_video_hdr_read");

    printf("proto ffi: all passed\n");
    return 0;
}
