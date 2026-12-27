/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host C -> Blood -> C FFI test for the pure-Blood TC358743 HDMI bridge driver.
 */
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "kvm_blood.h"

/* Minimal sparse 16-bit register simulator providing strong HalI2c16 + HalDelay hooks. */
static uint16_t s_regs[1024];
static uint8_t s_vals[1024];
static size_t s_count = 0;
static bool s_fail = false;
static uint32_t s_delay_total = 0;

static void sim_put(uint16_t reg, uint8_t val)
{
    for (size_t i = 0; i < s_count; i++) {
        if (s_regs[i] == reg) {
            s_vals[i] = val;
            return;
        }
    }
    assert(s_count < 1024);
    s_regs[s_count] = reg;
    s_vals[s_count] = val;
    s_count++;
}

static uint8_t sim_get(uint16_t reg)
{
    for (size_t i = 0; i < s_count; i++) {
        if (s_regs[i] == reg) {
            return s_vals[i];
        }
    }
    return 0;
}

static uint16_t sim_get16(uint16_t reg)
{
    return (uint16_t)sim_get(reg) | ((uint16_t)sim_get(reg + 1) << 8);
}

static void sim_put16(uint16_t reg, uint16_t v)
{
    sim_put(reg, (uint8_t)(v & 0xff));
    sim_put(reg + 1, (uint8_t)(v >> 8));
}

bool kvm_blood_hal_i2c16_read(uint16_t reg, uint8_t *dst, size_t len)
{
    if (s_fail) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        dst[i] = sim_get((uint16_t)(reg + i));
    }
    return true;
}

bool kvm_blood_hal_i2c16_write(uint16_t reg, const uint8_t *data, size_t len)
{
    if (s_fail) {
        return false;
    }
    for (size_t i = 0; i < len; i++) {
        sim_put((uint16_t)(reg + i), data[i]);
    }
    return true;
}

void kvm_blood_hal_delay_ms(uint32_t ms)
{
    s_delay_total += ms;
}

int main(void)
{
    const uint32_t cfg[18] = {
        27000000u, /* refclk_hz */
        4u,        /* pll_prd */
        144u,      /* pll_fbd */
        374u,      /* fifo_level */
        0x1b58u,   /* lineinitcnt */
        0x007u,    /* lptxtimecnt */
        0x2806u,   /* tclk_headercnt */
        0x00u,     /* tclk_trailcnt */
        0x0806u,   /* ths_headercnt */
        0x4268u,   /* twakeup */
        0x008u,    /* tclk_postcnt */
        0x05u,     /* ths_trailcnt */
        0u,        /* hstxvregcnt */
        0x02u,     /* ddc5v_mode */
        2u,        /* lanes */
        0u,        /* hdmi_detection_delay */
        0u,        /* phy_flags */
        972u,      /* mipi_lane_mbps */
    };

    /* 1. CHIPID validation & full init_streaming */
    assert(kvm_blood_tc358743_chip_id_valid(0x0001));
    assert(!kvm_blood_tc358743_chip_id_valid(0x1200));
    sim_put16(0x0000, 0x0001);
    uint8_t edid[256] = {0};
    edid[1] = 0xff;
    edid[255] = 0xab;
    uint16_t chip_id = 0;
    assert(kvm_blood_tc358743_init_streaming(cfg, 18, edid, sizeof(edid), false, &chip_id, 1));
    assert(chip_id == 0x0001);
    assert(sim_get16(0x0020) == 0x308f);
    assert(sim_get16(0x0006) == 374);
    assert(sim_get(0x8c00 + 255) == 0xab);
    assert(s_delay_total == 31);
    printf("%-64s ok\n", "C->Blood->C TC358743 init_streaming (PLL + EDID + CSI)");

    /* 2. UYVY color space + enable_hdmi_output */
    assert(kvm_blood_tc358743_set_csi_uyvy422(true));
    assert((sim_get(0x8573) & 0xc0) == 0xc0);
    assert(kvm_blood_tc358743_enable_hdmi_output());
    assert((sim_get(0x8544) & 0x01) == 1);
    assert(s_delay_total == 231);
    printf("%-64s ok\n", "C->Blood->C TC358743 UYVY422 + enable_hdmi_output");

    /* 3. 1080p50 UYVY timings & fast-in FIFO adaptation */
    sim_put16(0x8582, 1920);
    sim_put16(0x8588, 1080);
    sim_put16(0x858a, 2640);
    sim_put16(0x858c, 2250);
    sim_put(0x85a1, 200);
    sim_put(0x85a2, 0);
    sim_put(0x8520, 0x93);
    sim_put(0x8523, 0x01);
    sim_put(0x8621, 0x02); /* 48 kHz */
    uint32_t f[11] = {0};
    assert(kvm_blood_tc358743_read_timings(cfg, 18, 0x01u, 374, f, 11));
    assert(f[0] == 0 && f[1] == 1920 && f[2] == 1080 && f[7] == 50 && f[8] == 48000);
    assert(f[9] == 32 && sim_get16(0x0006) == 32 && f[10] == 1);
    printf("%-64s ok\n", "C->Blood->C TC358743 1080p50 UYVY timings + FIFOCTL=32");

    /* 4. Spontaneous reset detection + I2C NAK safety */
    sim_put16(0x0006, 0x0000);
    assert(kvm_blood_tc358743_read_timings(cfg, 18, 0x03u, 32, f, 11));
    assert(f[0] == 1);

    s_fail = true;
    assert(!kvm_blood_tc358743_enable_hdmi_output());
    assert(blood_last_trap_code() == 0);
    printf("%-64s ok\n", "C->Blood->C TC358743 lost_setup + I2C NAK with zero traps");

    printf("tc358743 ffi: all passed\n");
    return 0;
}
