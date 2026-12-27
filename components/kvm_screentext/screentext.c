/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The scanner. Pure C over a pixel buffer - no ESP-IDF, no allocation, no
 * globals - so it can be built and tested on a host as easily as on the device.
 */
#include "screentext.h"
#include "screentext_font.h"
#include "kvm_blood.h"

#include <string.h>

/*
 * A cell is always 8 pixels wide for hashing purposes. A 720-wide mode spaces
 * them 9 apart, but the 9th column is the character generator's copy of the 8th
 * and carries nothing, so it is stepped over rather than read.
 */
#define CELL_W 8

/** The cell heights there are fonts for, shortest first. */
static const uint8_t k_cell_heights[] = SCREENTEXT_CELL_HEIGHTS;
#define CELL_HEIGHTS_N (sizeof(k_cell_heights) / sizeof(k_cell_heights[0]))

/*
 * Each cell height can be proposed at two vertical origins, so this is the most
 * layouts a mode can produce. See layouts_for().
 */
#define LAYOUTS_MAX (CELL_HEIGHTS_N * 2)

/** Fewest columns that can be a text screen; 80 is what every one of them is. */
#define MIN_COLS 80
/** Fewest rows, so a band of noise across the top of a picture is not a screen. */
#define MIN_ROWS 20

/* A cell whose brightest and darkest pixel are this close carries no ink: it is
 * a blank, and thresholding it would turn sensor noise into a random glyph. */
#define INK_CONTRAST 40

/* Below this many cells with ink there is nothing worth calling a screen of
 * text - a mostly black picture would otherwise score 100% on three cells. */
#define MIN_INK_CELLS 20

/* The sample taken before committing to the whole screen, and the share of it
 * that has to be readable to be worth continuing. */
#define PROBE_CELLS 48
#define PROBE_MIN_PERCENT 50

/* What the whole screen must reach to be handed over as text. */
#define ACCEPT_MIN_PERCENT 90

static uint32_t fnv1a(const uint8_t *data, size_t len)
{
    return kvm_blood_screentext_fnv1a(data, len);
}

/** The table is sorted by hash, so this is a binary search. 0 = no such glyph. */
static uint16_t glyph_lookup(const screentext_glyph_t *font, size_t count, uint32_t hash)
{
    size_t lo = 0, hi = count;
    while (lo < hi) {
        const size_t mid = lo + (hi - lo) / 2;
        if (font[mid].hash == hash) {
            return font[mid].cp;
        }
        if (font[mid].hash < hash) {
            lo = mid + 1;
        } else {
            hi = mid;
        }
    }
    return 0;
}

static uint32_t frame_stride(const screentext_frame_t *f)
{
    if (f->stride) {
        return f->stride;
    }
    return f->width * (f->fmt == SCREENTEXT_FMT_RGB888 ? 3 : 2);
}

static bool cell_bitmap(const screentext_frame_t *f, uint32_t px, uint32_t py, uint8_t cell_h,
                        uint8_t out[SCREENTEXT_CELL_H_MAX])
{
    const uint32_t stride = frame_stride(f);
    const size_t total = (size_t)stride * (size_t)f->height;
    return kvm_blood_screentext_cell_bitmap(f->pixels, total, stride, (uint8_t)f->fmt,
                                            px, py, cell_h, out, SCREENTEXT_CELL_H_MAX);
}

/**
 * One way a frame might be cut into cells, and the font that would fit it.
 *
 * There can be more than one: 640x480 is 30 rows of 16 to a BIOS and 25 rows of
 * 19 to a UEFI console, and nothing but the glyphs themselves can say which it
 * is. So a layout is a proposal, and the probe in screentext_scan() decides.
 */
typedef struct {
    uint8_t cell_w; /**< 8, or 9 at 720 wide */
    uint8_t cell_h;
    uint16_t cols;
    uint16_t rows;
    uint16_t x0; /**< always 0: the columns fill the width exactly */
    uint16_t y0; /**< top of the first row: 0, or the spare pixels halved */
    const screentext_glyph_t *font;
    size_t font_len;
} layout_t;

/**
 * The character in a cell, or 0.
 *
 * Tried both ways round: a selected menu row is drawn dark-on-light, which
 * thresholds to the exact inverse of the glyph in the font. Which way round it
 * was is worth keeping - it is the only thing a text screen says about
 * highlighting - so @p inverted carries it out when the caller wants it.
 */
static uint16_t cell_char(const screentext_frame_t *f, const layout_t *lay, uint16_t col,
                          uint16_t row, bool *had_ink, bool *inverted)
{
    if (inverted) {
        *inverted = false;
    }
    const uint32_t px = (uint32_t)lay->x0 + (uint32_t)col * lay->cell_w;
    const uint32_t py = (uint32_t)lay->y0 + (uint32_t)row * lay->cell_h;

    uint8_t bits[SCREENTEXT_CELL_H_MAX];
    if (!cell_bitmap(f, px, py, lay->cell_h, bits)) {
        *had_ink = false;
        return ' ';
    }
    *had_ink = true;

    uint16_t cp = glyph_lookup(lay->font, lay->font_len, fnv1a(bits, lay->cell_h));
    if (cp) {
        return cp;
    }
    for (uint32_t i = 0; i < lay->cell_h; i++) {
        bits[i] = (uint8_t)~bits[i];
    }
    cp = glyph_lookup(lay->font, lay->font_len, fnv1a(bits, lay->cell_h));
    if (cp && inverted) {
        *inverted = true;
    }
    return cp;
}

/**
 * Every layout a mode could hold, most likely first.
 *
 * The column count is what rules a mode out cheaply: a text screen is 80 columns
 * or, on a UEFI console at 1024 wide, 128. Anything wider than the grid we keep
 * is refused here, before a pixel is read.
 *
 * A height that the cell does not divide leaves a few spare pixels, and where
 * they go is the console's choice, not ours: 1080 is 67 rows of 16 with 8 over,
 * and a Linux framebuffer console puts all 8 at the bottom while a UEFI one
 * splits them. Four pixels either way slices every glyph, so both origins are
 * proposed and the probe picks.
 *
 * @return how many were written, at most LAYOUTS_MAX
 */
static uint8_t layouts_for(uint32_t width, uint32_t height, layout_t out[LAYOUTS_MAX],
                           uint16_t max_cols)
{
    /* 720 wide is 80 columns of 9; everything else is columns of 8. */
    const uint8_t cell_w = (width == 720) ? 9 : 8;
    if (width % cell_w != 0) {
        return 0;
    }
    const uint32_t cols = width / cell_w;
    if (cols < MIN_COLS || cols > max_cols) {
        return 0;
    }

    uint8_t n = 0;
    for (size_t i = 0; i < CELL_HEIGHTS_N; i++) {
        const uint8_t cell_h = k_cell_heights[i];
        const uint32_t rows = height / cell_h;
        if (rows < MIN_ROWS || rows > SCREENTEXT_MAX_ROWS) {
            continue;
        }
        size_t font_len = 0;
        const screentext_glyph_t *font = screentext_font_for(cell_h, &font_len);
        if (!font) {
            continue;
        }
        const uint16_t spare = (uint16_t)(height - rows * cell_h);
        /* Top-aligned first: it is what a framebuffer console does, and it is
           the only layout when the rows fill the height exactly. */
        const uint16_t origins[] = {0, (uint16_t)(spare / 2)};
        for (size_t o = 0; o < sizeof(origins) / sizeof(origins[0]); o++) {
            if (o && origins[o] == origins[0]) {
                continue;
            }
            out[n].cell_w = cell_w;
            out[n].cell_h = cell_h;
            out[n].cols = (uint16_t)cols;
            out[n].rows = (uint16_t)rows;
            out[n].x0 = 0; /* cols * cell_w is width, so there is nothing spare */
            out[n].y0 = origins[o];
            out[n].font = font;
            out[n].font_len = font_len;
            n++;
        }
    }
    return n;
}

bool screentext_mode_supported(uint32_t width, uint32_t height)
{
    layout_t discard[LAYOUTS_MAX];
    return layouts_for(width, height, discard, SCREENTEXT_MAX_COLS) > 0;
}

bool screentext_mode_unprompted(uint32_t width, uint32_t height)
{
    layout_t discard[LAYOUTS_MAX];
    return layouts_for(width, height, discard, SCREENTEXT_UNPROMPTED_MAX_COLS) > 0;
}

/**
 * The sample taken before committing to a layout: cells spread over the whole
 * screen with a stride that shares no factor with the row length, so it cannot
 * land in one column of blanks.
 *
 * A screen with no ink in the sample passes - it is blank, not wrong - and the
 * ink count on the full pass is what turns that down.
 */
static bool layout_probes_ok(const screentext_frame_t *frame, const layout_t *lay)
{
    const uint32_t cells = (uint32_t)lay->cols * lay->rows;
    uint32_t ink = 0, hit = 0;
    for (uint32_t i = 0; i < PROBE_CELLS; i++) {
        const uint32_t cell = (i * 337u) % cells;
        bool had_ink = false;
        const uint16_t cp = cell_char(frame, lay, (uint16_t)(cell % lay->cols),
                                      (uint16_t)(cell / lay->cols), &had_ink, NULL);
        if (had_ink) {
            ink++;
            if (cp) {
                hit++;
            }
        }
    }
    return ink == 0 || hit * 100 >= ink * PROBE_MIN_PERCENT;
}

/** Read the whole screen with one layout. False if it does not hold up. */
static bool scan_with(const screentext_frame_t *frame, const layout_t *lay,
                      screentext_grid_t *out)
{
    uint32_t ink = 0, hit = 0, inverted_cells = 0;
    memset(out->marks, 0, sizeof(out->marks));
    for (uint16_t r = 0; r < lay->rows; r++) {
        for (uint16_t c = 0; c < lay->cols; c++) {
            bool cell_ink = false, cell_inverted = false;
            const uint16_t cp = cell_char(frame, lay, c, r, &cell_ink, &cell_inverted);
            const size_t i = (size_t)r * lay->cols + c;
            if (cell_ink) {
                ink++;
                if (cp) {
                    hit++;
                    if (cell_inverted) {
                        inverted_cells++;
                        out->marks[i >> 3] |= (uint8_t)(1u << (i & 7));
                    }
                }
            }
            out->cells[i] = cp ? cp : SCREENTEXT_UNREADABLE;
        }
    }
    kvm_blood_screentext_finalize_marks(out->cells, (size_t)lay->cols * lay->rows,
                                        out->marks, sizeof(out->marks),
                                        lay->cols, lay->rows, inverted_cells, hit);

    if (ink < MIN_INK_CELLS) {
        return false;
    }
    const uint8_t confidence = (uint8_t)(hit * 100 / ink);
    if (confidence < ACCEPT_MIN_PERCENT) {
        return false;
    }

    out->cols = lay->cols;
    out->rows = lay->rows;
    out->cell_w = lay->cell_w;
    out->cell_h = lay->cell_h;
    out->x0 = lay->x0;
    out->y0 = lay->y0;
    out->width = (uint16_t)frame->width;
    out->height = (uint16_t)frame->height;
    out->confidence = confidence;
    return true;
}

bool screentext_scan(const screentext_frame_t *frame, screentext_grid_t *out)
{
    if (!frame || !frame->pixels || !out) {
        return false;
    }
    /* The scanner reads whatever fits; whether a mode is worth reading unasked
       is the caller's call (screentext_mode_unprompted). */
    layout_t layouts[LAYOUTS_MAX];
    const uint8_t n = layouts_for(frame->width, frame->height, layouts, SCREENTEXT_MAX_COLS);

    /*
     * Which cell height it is cannot be told from the resolution alone - 1024x768
     * is 48 rows of 16 to a Linux console and 40 rows of 19 to a UEFI one - so
     * let the glyphs answer. The sample rules out most layouts for the price of a
     * few dozen cells; a layout that gets past it and then fails on the whole
     * screen is not the end of it either, because the next one may still be right.
     */
    for (uint8_t i = 0; i < n; i++) {
        if (layout_probes_ok(frame, &layouts[i]) && scan_with(frame, &layouts[i], out)) {
            return true;
        }
    }
    return false;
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
