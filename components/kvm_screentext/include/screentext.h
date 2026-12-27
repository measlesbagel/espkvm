/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Reading the characters off a text-mode screen - a BIOS setup, a boot loader,
 * a Linux console, a panic.
 *
 * This is deliberately not OCR. A text-mode screen is drawn by a character
 * generator: a fixed grid, a fixed bitmap per character, no antialiasing. At the
 * source's own resolution every letter is the same handful of bytes every time,
 * so reading the screen is cutting it into cells and looking each one up in a
 * table of bitmaps. That has two consequences worth stating plainly:
 *
 *   - It cannot be a little bit wrong. Either a cell's bitmap is in the table
 *     and the character is certain, or it is not and the cell says so - it comes
 *     back as SCREENTEXT_UNREADABLE, and enough of those turn the whole screen
 *     down. There is no "recognised with errors", which is the failure mode that
 *     makes real OCR a poor fit for a screen someone is about to act on.
 *   - It costs almost nothing. One pass over a 720x400 frame, and only when the
 *     picture has settled, which in a BIOS is a few times a minute.
 *
 * It also means the feature has a hard edge: a graphical UEFI setup, with a
 * proportional antialiased font, has no grid and will not be read at all. That
 * is the honest boundary, not a bug to fix here.
 *
 * The one thing that has to match is the font, and there are two, because the
 * two firmwares that draw text screens do not share one: a legacy BIOS draws
 * with the IBM VGA 8x16 ROM font, a UEFI console with the 8x19 narrow font. The
 * cell height says which, so the height picks the table (screentext_font.h). A
 * machine whose firmware ships its own font will simply score too low to be
 * read, rather than produce wrong text.
 *
 * A UEFI console also centres its text area rather than filling the frame -
 * 1024x768 holds 40 rows of 19 and leaves 4 pixels above and below - so the grid
 * carries the origin it was read at, not just its size.
 */
#pragma once

#include "kvm_blood.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Widest and tallest grid that can be read at all: 240 columns by 68 rows, which
 * is 1920 wide in cells of 8, and 1080 tall in cells of 16. A UEFI console fills
 * a 1080p screen with 240x56 of 8x19 and fits inside it.
 *
 * This is a size limit, not a policy: see SCREENTEXT_UNPROMPTED_MAX_COLS for the
 * narrower grid the device reads on its own.
 */
#define SCREENTEXT_MAX_COLS 240
#define SCREENTEXT_MAX_ROWS 68
#define SCREENTEXT_MAX_CELLS (SCREENTEXT_MAX_COLS * SCREENTEXT_MAX_ROWS)

/*
 * The widest grid worth reading when nobody asked.
 *
 * Reading costs one pass over the frame, and the device does it by itself on
 * every picture that has settled - so the mode it does that for has to be one
 * where text is likely. 128 columns covers a console at 1024x768 and everything
 * below; 1920 wide is 240 columns, four times the pixels of 1024x768, and is
 * overwhelmingly a desktop rather than a boot menu.
 *
 * An operator who presses Select or Copy has said the opposite - that this
 * particular screen IS text - so an asked-for reading is allowed the full
 * SCREENTEXT_MAX_COLS. A UEFI console at 1080p is real and reads perfectly; it
 * just is not worth hunting for on the off chance.
 */
#define SCREENTEXT_UNPROMPTED_MAX_COLS 128

/*
 * What a cell reads as when it has ink but no glyph in the table matches it.
 *
 * It has to be visible. A miss used to come back as a space, and a screen drawn
 * in a font we half know - the Linux console one differs from the IBM ROM font
 * in five printable characters - would then pass the confidence test while
 * quietly dropping every f and v: "de ault" for "default". Silently plausible is
 * the one thing this must never be, so an unread cell says so.
 */
#define SCREENTEXT_UNREADABLE 0xFFFDu /* U+FFFD REPLACEMENT CHARACTER */

/** How the caller's frame stores a pixel. */
typedef enum {
    SCREENTEXT_FMT_UYVY,  /**< packed 4:2:2, luma in the odd bytes */
    SCREENTEXT_FMT_YUYV,  /**< packed 4:2:2, luma in the even bytes */
    SCREENTEXT_FMT_RGB888, /**< three bytes per pixel; the order does not matter
                            *   here, brightness is taken symmetrically */
} screentext_fmt_t;

#ifndef __cplusplus
_Static_assert(SCREENTEXT_FMT_UYVY == 0, "SCREENTEXT_FMT_UYVY must match Blood");
_Static_assert(SCREENTEXT_FMT_YUYV == 1, "SCREENTEXT_FMT_YUYV must match Blood");
_Static_assert(SCREENTEXT_FMT_RGB888 == 2, "SCREENTEXT_FMT_RGB888 must match Blood");
#endif

/** A captured frame to read, as it sits in the capture buffer. */
typedef struct {
    const uint8_t *pixels;
    screentext_fmt_t fmt;
    uint32_t width;
    uint32_t height;
    uint32_t stride; /**< bytes per row; 0 means width * bytes-per-pixel */
} screentext_frame_t;

/** One reading of the screen. */
typedef struct {
    uint16_t cols;
    uint16_t rows;
    uint8_t cell_w; /**< 8 or 9 - the 9th column is the hardware's copy of the 8th */
    uint8_t cell_h; /**< 16 (VGA) or 19 (UEFI) */
    uint16_t x0; /**< where the text area starts in the frame; a console that */
    uint16_t y0; /**< centres its text leaves a margin, and an overlay needs it */
    uint16_t width;  /**< the frame this was read from, so a caller can scale */
    uint16_t height; /**< the grid onto a picture of any displayed size */
    uint8_t confidence; /**< percent of the cells carrying ink that matched a glyph */
    uint16_t cells[SCREENTEXT_MAX_CELLS]; /**< Unicode code points, row-major */
    /**
     * Which cells are drawn the other way round - one bit per cell, row-major.
     *
     * A text screen has no colours to read, but it does say which cells are
     * inverted, and that is what a menu's selected row is: the same glyph with
     * ink and paper swapped. The scanner already had to know - a cell that does
     * not match the font is looked up again inverted - so this is that answer
     * kept rather than thrown away, and it is what makes a menu readable as
     * text at all.
     *
     * It is relative to the screen, not absolute: an installer drawn black on
     * white has every cell "inverted" and none of them highlighted, so the
     * polarity most of the screen is drawn in counts as normal and the minority
     * is what ends up marked.
     *
     * Blanks between two marked cells on a row are marked too, so a highlighted
     * label reads as one bar. Padding beyond the last character of a highlight
     * is not marked: a blank cell is one flat colour and carries no glyph to
     * tell the polarity from.
     */
    uint8_t marks[(SCREENTEXT_MAX_CELLS + 7) / 8];
} screentext_grid_t;

/** Whether the cell at @p index (row-major) is drawn inverted. */
static inline bool screentext_marked(const screentext_grid_t *g, size_t index)
{
    return (g->marks[index >> 3] >> (index & 7)) & 1u;
}

/**
 * Whether a mode can hold a character grid at all, so a caller can skip the
 * scan without touching the frame: cells of 8 pixels (9 at 720 wide) by 16 or
 * 19, and a grid no larger than SCREENTEXT_MAX_COLS by SCREENTEXT_MAX_ROWS.
 * Yes here means "worth looking at", not "is text" - only the scan can say that.
 */
static inline bool screentext_mode_supported(uint32_t width, uint32_t height)
{
    return kvm_blood_screentext_mode_ok(width, height, SCREENTEXT_MAX_COLS);
}

/**
 * Whether a mode is worth reading with nobody asking for it.
 *
 * The same test, narrowed to SCREENTEXT_UNPROMPTED_MAX_COLS. Everything this
 * says yes to, screentext_mode_supported() says yes to as well.
 */
static inline bool screentext_mode_unprompted(uint32_t width, uint32_t height)
{
    return kvm_blood_screentext_mode_ok(width, height, SCREENTEXT_UNPROMPTED_MAX_COLS);
}

/**
 * Read @p frame into @p out.
 *
 * Returns false when the picture is not a character grid - a desktop, a
 * graphical setup, a photograph - which is the common case and costs only the
 * sample of cells it takes to find out.
 */
static inline bool screentext_scan(const screentext_frame_t *frame, screentext_grid_t *out)
{
    if (!frame || !frame->pixels || !out) {
        return false;
    }
    const uint32_t bpp = (frame->fmt == SCREENTEXT_FMT_RGB888) ? 3u : 2u;
    const uint32_t stride = frame->stride ? frame->stride : frame->width * bpp;
    const size_t total = (size_t)stride * (size_t)frame->height;
    const uint32_t params[4] = {frame->width, frame->height, stride, (uint32_t)frame->fmt};
    uint16_t meta[7] = {0};

    if (!kvm_blood_st_scan(frame->pixels, total, params, 4, out->cells, SCREENTEXT_MAX_CELLS,
                           out->marks, sizeof(out->marks), meta, 7)) {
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

/**
 * The grid as UTF-8, rows joined by newlines, trailing blanks on each row
 * removed. Returns the length written, excluding the terminator.
 */
static inline size_t screentext_to_utf8(const screentext_grid_t *grid, char *buf, size_t cap)
{
    if (!grid || !buf || cap == 0) {
        return 0;
    }
    return kvm_blood_screentext_to_utf8(grid->cells, (size_t)grid->cols * grid->rows,
                                        grid->cols, grid->rows, (uint8_t *)buf, cap);
}

/**
 * Does row @p row read as @p needle anywhere along it? @p needle must already
 * be lower case. Matched over one row rather than the whole screen, because a
 * screen has no wrapping: a phrase split across two lines was two phrases.
 * Anything outside ASCII cannot be in a phrase the operator typed, so it
 * simply never matches.
 */
static inline bool screentext_row_contains(const screentext_grid_t *grid, uint16_t row,
                                           const char *needle)
{
    if (!grid || !needle) {
        return false;
    }
    return kvm_blood_screentext_row_contains(grid->cells, (size_t)grid->cols * grid->rows,
                                             grid->cols, row, (const uint8_t *)needle,
                                             strlen(needle));
}

/**
 * Is @p phrase on the screen, on any one row? Case is ignored. A phrase longer
 * than SCREENTEXT_PHRASE_MAX - 1 is never found rather than matched in part.
 */
#define SCREENTEXT_PHRASE_MAX 128
static inline bool screentext_has(const screentext_grid_t *grid, const char *phrase)
{
    if (!grid || !phrase) {
        return false;
    }
    return kvm_blood_screentext_has(grid->cells, (size_t)grid->cols * grid->rows, grid->cols,
                                    grid->rows, (const uint8_t *)phrase, strlen(phrase));
}

#ifdef __cplusplus
}
#endif
