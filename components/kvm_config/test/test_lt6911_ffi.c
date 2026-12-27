/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host C FFI test exercising C -> Blood (`kvm_blood_lt6911_*`, `kvm_blood_tesmart_*`)
 * -> Blood `extern service HalLtI2c` -> C simulated bank-switched LT6911D chip.
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kvm_blood.h"

static uint8_t s_bank;
static bool s_open;
static uint8_t s_e0[256];
static uint8_t s_e1[256];

bool kvm_blood_hal_lt_i2c_read(uint8_t reg, uint8_t *dst, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        const uint8_t r = (uint8_t)(reg + i);
        if (s_bank == 0xe0u) {
            dst[i] = s_e0[r];
        } else if (s_bank == 0xe1u) {
            dst[i] = s_e1[r];
        } else {
            dst[i] = 0;
        }
    }
    return true;
}

bool kvm_blood_hal_lt_i2c_write(uint8_t reg, const uint8_t *data, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        const uint8_t r = (uint8_t)(reg + i);
        if (r == 0xffu) {
            s_bank = data[i];
        } else if (s_bank == 0xe0u) {
            s_e0[r] = data[i];
            if (r == 0xeeu) {
                s_open = data[i] != 0;
            }
        } else if (s_bank == 0xe1u) {
            s_e1[r] = data[i];
        }
    }
    return true;
}

int main(void)
{
    memset(s_e0, 0, sizeof(s_e0));
    memset(s_e1, 0, sizeof(s_e1));
    s_bank = 0;
    s_open = false;

    s_e1[0] = 0x16u;
    s_e1[1] = 0x05u;
    s_e0[0x80] = 0x25u;
    /* 1920x1080 (total 2200x1125) */
    s_e0[0x88] = 0x04u;
    s_e0[0x89] = 0x4cu;
    s_e0[0x8a] = 0x04u;
    s_e0[0x8b] = 0x65u;
    s_e0[0x8c] = 0x03u;
    s_e0[0x8d] = 0xc0u;
    s_e0[0x8e] = 0x04u;
    s_e0[0x8f] = 0x38u;

    uint16_t id = 0;
    assert(kvm_blood_lt6911_read_chip_id(&id, 1) && id == 0x1605u && !s_open);

    uint8_t ba[2] = {0, 0};
    assert(kvm_blood_lt6911_init_streaming(ba, 2) && ba[0] == 0x00u && ba[1] == 0x01u && !s_open);

    uint16_t f[5] = {0};
    uint8_t raw9[9] = {0};
    assert(kvm_blood_lt6911_read_timings(f, 5, raw9, 9));
    assert(f[0] == 1 && f[1] == 1920 && f[2] == 1080 && f[3] == 2200 && f[4] == 1125);
    assert(raw9[0] == 0x25u && !s_open);

    uint8_t prev = 0xff;
    assert(kvm_blood_lt6911_kick_tx(&prev, 1) == 0);
    s_e0[0xb0] = 0x00u;
    assert(kvm_blood_lt6911_kick_tx(&prev, 1) == 1 && prev == 0x00u && s_e0[0xb0] == 0x01u && !s_open);

    uint8_t dump[32] = {0};
    assert(kvm_blood_lt6911_dump_bank_e0(dump, sizeof(dump)) == 32 && dump[0] == 0x25u && !s_open);

    /* TESmart 6-byte wire codec & reply scanner. */
    uint8_t cmd[6] = {0};
    assert(kvm_blood_tesmart_encode_select(3, cmd, sizeof(cmd)) == 6);
    assert(cmd[0] == 0xaau && cmd[1] == 0xbbu && cmd[2] == 0x03u && cmd[3] == 0x01u && cmd[4] == 4u && cmd[5] == 0xeeu);
    assert(kvm_blood_tesmart_encode_query(cmd, sizeof(cmd)) == 6);
    assert(cmd[3] == 0x10u && cmd[4] == 0x00u);

    const uint8_t noisy[10] = {0x00, 0x01, 0xaa, 0xbb, 0x03, 0x11, 0x05, 0xee, 0xff, 0xff};
    assert(kvm_blood_tesmart_find_reply(noisy, sizeof(noisy)) == 5);
    assert(kvm_blood_tesmart_find_reply(noisy, 5) == -1);

    assert(blood_last_trap_code() == 0);
    puts("test_lt6911_ffi: ok");
    return 0;
}
