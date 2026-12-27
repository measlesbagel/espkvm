/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host C FFI verification of Blood display_gfx primitives across 1bpp OLED,
 * RGB565 round/square SPI LCD, and MIPI-DSI 1024x600 surfaces.
 */
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "font5x7.h"
#include "kvm_blood.h"
#include "logo.h"

static int fails;
#define CHECK(c, msg)                                       \
    do {                                                    \
        if (!(c)) {                                         \
            printf("FAIL %s:%d: %s\n", __FILE__, __LINE__, msg); \
            fails++;                                        \
        }                                                   \
    } while (0)

int main(void)
{
    /* Exhaustive 96x5 font5x7 parity against reference C table */
    for (int ch = 0x20; ch <= 0x7F; ch++) {
        for (int col = 0; col < 5; col++) {
            const uint8_t got = kvm_blood_disp_font5x7_col((uint8_t)ch, (uint8_t)col);
            const uint8_t want = font5x7[ch - 0x20][col];
            if (got != want) {
                printf("FAIL font5x7 ch=0x%02x col=%d got=0x%02x want=0x%02x\n", ch, col, got, want);
                fails++;
            }
        }
    }

    /* Exhaustive 17x11 ESP-KVM logo parity against reference logo_px() */
    for (int row = -1; row <= LOGO_ROWS; row++) {
        for (int col = -1; col <= LOGO_COLS; col++) {
            const bool got = kvm_blood_disp_logo_px(col, row);
            const bool want = logo_px(col, row) != 0;
            if (got != want) {
                printf("FAIL logo (%d,%d) got=%d want=%d\n", col, row, (int)got, (int)want);
                fails++;
            }
        }
    }

    /* 1bpp OLED framebuffer text, bar, logo, and row-rank selector */
    uint8_t oled[128 * 8];
    memset(oled, 0, sizeof(oled));
    const char *hello = "ESP";
    kvm_blood_mono_fb_text(oled, sizeof(oled), 128, 8, 0, 0, (const uint8_t *)hello, strlen(hello));
    CHECK(oled[0] == 0x7F && oled[4] == 0x41, "mono_fb_text E glyph");
    CHECK(oled[6] == 0x46 && oled[12] == 0x7F, "mono_fb_text S/P glyphs");

    kvm_blood_mono_fb_bar(oled, sizeof(oled), 128, 64, 4, 8, 20, 8, 500);
    CHECK(oled[128 + 4] == 0xFF && (oled[128 + 6] & 0x3C) == 0x3C, "mono_fb_bar");

    const uint8_t ranks[5] = {2, 0, 1, 2, 0};
    uint8_t keep[3] = {0};
    CHECK(kvm_blood_mono_rows_select(ranks, 5, 3, keep, 3) == 3, "mono_rows_select count");
    CHECK(keep[0] == 1 && keep[1] == 2 && keep[2] == 4, "mono_rows_select order");

    /* RGB565 SPI LCD helpers */
    CHECK(kvm_blood_rgb565_be(255, 0, 0) == 0x00F8, "rgb565_be red");
    CHECK(kvm_blood_rgb565_be(0, 255, 0) == 0xE007, "rgb565_be green");
    CHECK(kvm_blood_rgb565_be(0, 0, 255) == 0x1F00, "rgb565_be blue");
    CHECK(kvm_blood_rgb565_text_scale_for(110, 15, 3, 120, 108) == 2, "round chord scale 15 chars");
    CHECK(kvm_blood_rgb565_text_scale_for(110, 6, 3, 120, 108) == 3, "round chord scale 6 chars");

    uint16_t lcd[32 * 32];
    memset(lcd, 0, sizeof(lcd));
    kvm_blood_rgb565_disc(lcd, 32 * 32, 32, 32, 16, 16, 4, 0x55AA);
    CHECK(lcd[16 * 32 + 16] == 0x55AA && lcd[0] == 0, "rgb565_disc");

    /* DSI alpha blend and turned rrect */
    CHECK(kvm_blood_dsi_rgb565_blend(0x0000, 0xFFFF, 0) == 0x0000, "dsi blend 0");
    CHECK(kvm_blood_dsi_rgb565_blend(0x0000, 0xFFFF, 16) == 0xFFFF, "dsi blend 16");
    CHECK(kvm_blood_dsi_corner_inset(0, 40, 8) == kvm_blood_dsi_corner_inset(39, 40, 8), "dsi inset sym");
    kvm_blood_dsi_rrect_fill(lcd, 32 * 32, 32, 32, 0, 0, 10, 10, 3, 0x1234, true);
    CHECK(lcd[26 * 32 + 26] == 0x1234, "dsi_rrect_fill turned");

    printf("display_gfx ffi: %s\n", fails ? "FAILED" : "all passed");
    return fails != 0;
}
