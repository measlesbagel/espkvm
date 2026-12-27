/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host C FFI test exercising C -> Blood (`kvm_blood_rk628_*`) -> Blood
 * `extern service HalI2c32`/`HalDelay`/`HalDelayUs` -> C fake RK628F/H
 * register file, plus pure-Blood CEC/jiggler/ASCII-HID round-trips.
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kvm_blood.h"

typedef struct {
    uint32_t reg;
    uint32_t val;
} rk_reg_t;

static rk_reg_t s_regs[512];
static size_t s_reg_count;
static uint32_t s_delay_ms_total;
static uint32_t s_delay_us_total;

static void rk_sim_reset(void)
{
    s_reg_count = 0;
    s_delay_ms_total = 0;
    s_delay_us_total = 0;
}

static void rk_sim_set(uint32_t reg, uint32_t val)
{
    for (size_t i = 0; i < s_reg_count; i++) {
        if (s_regs[i].reg == reg) {
            s_regs[i].val = val;
            return;
        }
    }
    assert(s_reg_count < 512);
    s_regs[s_reg_count].reg = reg;
    s_regs[s_reg_count].val = val;
    s_reg_count++;
}

static uint32_t rk_sim_get(uint32_t reg)
{
    for (size_t i = 0; i < s_reg_count; i++) {
        if (s_regs[i].reg == reg) {
            return s_regs[i].val;
        }
    }
    return 0;
}

bool kvm_blood_hal_i2c32_read(uint32_t reg, uint32_t *out_val, size_t len)
{
    assert(out_val != NULL && len >= 1);
    uint32_t v = rk_sim_get(reg);
    if (reg == 0xc0000u + 0x0044u) {
        v |= (1u << 10); /* Simulate APLL lock bit set by hardware. */
    }
    out_val[0] = v;
    return true;
}

bool kvm_blood_hal_i2c32_write(uint32_t reg, uint32_t val)
{
    rk_sim_set(reg, val);
    return true;
}

void kvm_blood_hal_delay_ms(uint32_t ms)
{
    s_delay_ms_total += ms;
}

void kvm_blood_hal_delay_us(uint32_t us)
{
    s_delay_us_total += us;
}

int main(void)
{
    /* 1. SOC ID classification & fractional divider & audio ACR & TMDS voting. */
    assert(kvm_blood_rk628_id_kind(0x20230321u) == 2);
    assert(kvm_blood_rk628_id_kind(0x20200326u) == 1);
    assert(kvm_blood_rk628_id_kind(0xdeadbeefu) == 0);
    assert(kvm_blood_rk628_frac_word(148500000u, 1188000000u) == ((1u << 16) | 8u));

    const uint16_t samples[9] = {2999, 3000, 3000, 3001, 3000, 3000, 2999, 3000, 3000};
    assert(kvm_blood_rk628_tmds_mode_hz(samples, 9) == 148500000u);
    assert(kvm_blood_rk628_audio_fs_from_acr(148500000u, 6144u, 148500u) == 48000u);

    /* 2. 4K30 -> 1080p30 downscale output mode selection. */
    const uint32_t in_4k30[11] = {3840, 2160, 4400, 2250, 88, 296, 176, 10, 72, 8, 297000000u};
    uint32_t out_mode[11] = {0};
    assert(kvm_blood_rk628_choose_output(in_4k30, 11, out_mode, 11));
    assert(out_mode[0] == 1920 && out_mode[1] == 1080);
    assert(out_mode[10] == 74250000u);

    /* 3. Pixel clocks, audio APLL, scaler, CSC, and EDID over simulated I2c32Bus. */
    rk_sim_reset();
    assert(kvm_blood_rk628_set_pixel_clocks(297000000u, 74250000u));
    assert(rk_sim_get(0xc0000u + 0x00b8u) == ((1u << 16) | 4u));
    assert(rk_sim_get(0xc0000u + 0x00b4u) == ((1u << 16) | 16u));
    assert(s_delay_us_total >= 60u);

    rk_sim_set(0xc0000u + 0x0044u, 1u << 10); /* PLL_LOCK */
    uint8_t locked = 0;
    assert(kvm_blood_rk628_set_audio_clock(48000u, &locked, 1));
    assert(locked == 1);

    assert(kvm_blood_rk628_program_scaler(in_4k30, 11, out_mode, 11));
    assert((rk_sim_get(0x0010u) & 0x1fu) == ((2u << 3) | (2u << 1) | 1u));
    assert(rk_sim_get(0x001cu) == ((44u << 16) | 2200u));

    assert(kvm_blood_rk628_program_csc(0u, 0u, false));
    assert(rk_sim_get(0x01a0u) == ((732u << 16) | 218u));

    uint8_t edid[256];
    for (int i = 0; i < 256; i++) {
        edid[i] = (uint8_t)i;
    }
    assert(kvm_blood_rk628_write_edid(edid, sizeof(edid)));
    assert(rk_sim_get(0xa0000u + 4u * 0u) == 0u);
    assert(rk_sim_get(0xa0000u + 4u * 255u) == 255u);
    assert(rk_sim_get(0x30000u) == 1u);
    assert(s_delay_ms_total >= 500u);

    /* 4. RK628 CEC enable/transmit/poll round-trip. */
    rk_sim_reset();
    assert(kvm_blood_rk628_cec_enable(true, 0u));
    assert(rk_sim_get(0x30000u + 0x1f14u) == 1u);
    assert(rk_sim_get(0x30000u + 0x1f18u) == 0x80u);

    const uint8_t tx[2] = {0x04, 0x83};
    assert(kvm_blood_rk628_cec_transmit(tx, 2, 5));
    assert(rk_sim_get(0x30000u + 0x1f1cu) == 2u);
    assert(rk_sim_get(0x30000u + 0x1f00u) == 3u);

    rk_sim_set(0x30000u + 0x0f98u, (1u << 16) | (1u << 17));
    rk_sim_set(0x30000u + 0x1f20u, 2u);
    rk_sim_set(0x30000u + 0x1f80u, 0x40u);
    rk_sim_set(0x30000u + 0x1f84u, 0x8fu);
    uint8_t rx[16] = {0};
    int32_t len_tx[2] = {0, 0};
    assert(kvm_blood_rk628_cec_poll(rx, sizeof(rx), len_tx, 2));
    assert(len_tx[0] == 2 && len_tx[1] == 1);
    assert(rx[0] == 0x40u && rx[1] == 0x8fu);

    /* 5. Pure-Blood CEC TV responder + ASCII HID + Jiggler smoke checks. */
    uint8_t cec_reply[16] = {0};
    const uint8_t req[2] = {0x40, 0x8f}; /* GIVE_DEVICE_POWER_STATUS -> REPORT_POWER_STATUS */
    assert(kvm_blood_cec_build_tv_reply(0, req, 2, cec_reply, sizeof(cec_reply)) == 3);
    assert(cec_reply[0] == 0x04 && cec_reply[1] == 0x90 && cec_reply[2] == 0x00);

    uint8_t us[2] = {0, 0};
    assert(kvm_blood_hid_ascii_usage('A', us, 2) && us[0] == 0x04 && us[1] == 1);
    assert(kvm_blood_hid_ascii_usage('a', us, 2) && us[0] == 0x04 && us[1] == 0);

    int64_t jst[2] = {0, 0};
    assert(!kvm_blood_jiggler_step(60, 1, 1000000LL, 0LL, jst, 2));
    assert(kvm_blood_jiggler_step(60, 1, 61000000LL, 0LL, jst, 2));

    assert(blood_last_trap_code() == 0);
    puts("test_rk628_ffi: ok");
    return 0;
}
