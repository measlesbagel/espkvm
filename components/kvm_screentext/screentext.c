/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C facade over the pure-Blood screen-text scanner
 * (blood/kvm_core/screentext.blood) and generated ROM font hash tables.
 */
#include "screentext.h"
#include "screentext_font.h"
#include "kvm_blood.h"

#include <stddef.h>
#include <string.h>

_Static_assert(sizeof(screentext_glyph_t) == 8 && offsetof(screentext_glyph_t, hash) == 0 &&
                   offsetof(screentext_glyph_t, cp) == 4,
               "screentext_glyph_t layout must match blood/kvm_core/screentext.blood");
_Static_assert(SCREENTEXT_FMT_UYVY == 0 && SCREENTEXT_FMT_YUYV == 1 && SCREENTEXT_FMT_RGB888 == 2,
               "screentext_fmt_t ordinals must match blood/kvm_core/screentext.blood");

bool screentext_mode_supported(uint32_t width, uint32_t height)
{
    return kvm_blood_screentext_mode_ok(width, height, SCREENTEXT_MAX_COLS);
}

bool screentext_mode_unprompted(uint32_t width, uint32_t height)
{
    return kvm_blood_screentext_mode_ok(width, height, SCREENTEXT_UNPROMPTED_MAX_COLS);
}

bool screentext_scan(const screentext_frame_t *frame, screentext_grid_t *out)
{
    if (!frame || !frame->pixels || !out) {
        return false;
    }
    const uint32_t bpp = (frame->fmt == SCREENTEXT_FMT_RGB888) ? 3u : 2u;
    const uint32_t stride = frame->stride ? frame->stride : frame->width * bpp;
    const size_t total = (size_t)stride * (size_t)frame->height;
    const uint32_t params[4] = {frame->width, frame->height, stride, (uint32_t)frame->fmt};

    size_t f16_n = 0, f19_n = 0;
    const screentext_glyph_t *f16 = screentext_font_for(16, &f16_n);
    const screentext_glyph_t *f19 = screentext_font_for(19, &f19_n);
    uint16_t meta[7] = {0};

    if (!kvm_blood_screentext_scan_frame(
            frame->pixels, total, params, 4, (const uint8_t *)f16,
            f16_n * sizeof(screentext_glyph_t), (const uint8_t *)f19,
            f19_n * sizeof(screentext_glyph_t), out->cells, SCREENTEXT_MAX_CELLS, out->marks,
            sizeof(out->marks), meta, 7)) {
        return false;
    }

    out->cols = meta[0];
    out->rows = meta[1];
    out->cell_w = (uint8_t)meta[2];
    out->cell_h = (uint8_t)meta[3];
    out->x0 = meta[4];
    out->y0 = meta[5];
    out->width = (uint16_t)frame->width;
    out->height = (uint16_t)frame->height;
    out->confidence = (uint8_t)meta[6];
    return true;
}

size_t screentext_to_utf8(const screentext_grid_t *grid, char *buf, size_t cap)
{
    if (!grid || !buf || cap == 0) {
        return 0;
    }
    return kvm_blood_screentext_to_utf8(grid->cells, (size_t)grid->cols * grid->rows,
                                        grid->cols, grid->rows, (uint8_t *)buf, cap);
}

bool screentext_row_contains(const screentext_grid_t *g, uint16_t row, const char *needle)
{
    if (!g || !needle) {
        return false;
    }
    return kvm_blood_screentext_row_contains(g->cells, (size_t)g->cols * g->rows,
                                             g->cols, row,
                                             (const uint8_t *)needle, strlen(needle));
}

bool screentext_has(const screentext_grid_t *g, const char *phrase)
{
    if (!g || !phrase) {
        return false;
    }
    return kvm_blood_screentext_has(g->cells, (size_t)g->cols * g->rows,
                                    g->cols, g->rows,
                                    (const uint8_t *)phrase, strlen(phrase));
}
