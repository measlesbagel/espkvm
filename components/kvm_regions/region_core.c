/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C adapter delegating region sampling, colour classification, diffing,
 * and state stepping to pure Blood (`blood/kvm_core/regions.blood`).
 */
#include "region_core.h"
#include "kvm_blood.h"

#include <string.h>

region_colour_t region_classify(uint8_t r, uint8_t g, uint8_t b)
{
    return (region_colour_t)kvm_blood_region_classify(r, g, b);
}

bool region_look(const region_frame_t *f, const region_rect_t *r, region_look_t *out)
{
    if (!f || !f->px || !f->w || !f->h || !r || !out) {
        return false;
    }
    const size_t px_len = (size_t)f->w * (size_t)f->h * (size_t)(f->bytes_per_px ? f->bytes_per_px : 2);
    const uint16_t fm[5] = {f->w, f->h, f->bytes_per_px, f->luma_off, f->bgr ? 1u : 0u};
    const uint16_t rect[4] = {r->x, r->y, r->w, r->h};
    uint8_t meta[5] = {0};
    if (!kvm_blood_region_look(f->px, px_len, fm, 5, rect, 4, out->sig, REGION_CELLS, meta, 5)) {
        return false;
    }
    out->rgb[0] = meta[0];
    out->rgb[1] = meta[1];
    out->rgb[2] = meta[2];
    out->colour = (region_colour_t)meta[3];
    out->colour_pct = meta[4];
    return true;
}

uint8_t region_diff(const uint8_t *a, const uint8_t *b)
{
    return kvm_blood_region_diff(a, REGION_CELLS, b, REGION_CELLS);
}

void region_reset(region_state_t *s)
{
    const uint32_t events = s->events;
    memset(s, 0, sizeof(*s));
    s->events = events;
}

bool region_step(const region_cfg_t *c, region_state_t *s, const region_look_t *look, uint32_t now)
{
    s->colour = look->colour;
    s->colour_pct = look->colour_pct;
    memcpy(s->rgb, look->rgb, sizeof(s->rgb));

    const uint32_t cfg_u32[5] = {
        (uint32_t)c->mode,
        (uint32_t)c->threshold,
        (uint32_t)c->hold_s,
        (uint32_t)c->colour,
        c->has_ref ? 1u : 0u,
    };
    uint32_t st_u32[8] = {
        (s->have_base ? 1u : 0u) | (s->settling ? 2u : 0u) | (s->active ? 4u : 0u),
        (uint32_t)s->base_colour,
        s->cond_since_ms,
        s->moved_ms,
        s->active_since_ms,
        s->pulse_until_ms,
        (uint32_t)s->diff,
        s->events,
    };
    const bool ev = kvm_blood_region_step(cfg_u32, 5, st_u32, 8, s->base, REGION_CELLS,
                                          c->ref, REGION_CELLS, look->sig, REGION_CELLS,
                                          (uint8_t)look->colour, now);
    s->have_base = (st_u32[0] & 1u) != 0;
    s->settling = (st_u32[0] & 2u) != 0;
    s->active = (st_u32[0] & 4u) != 0;
    s->base_colour = (region_colour_t)st_u32[1];
    s->cond_since_ms = st_u32[2];
    s->moved_ms = st_u32[3];
    s->active_since_ms = st_u32[4];
    s->pulse_until_ms = st_u32[5];
    s->diff = (uint8_t)st_u32[6];
    s->events = st_u32[7];
    return ev;
}

static const char *const k_modes[REGION_MODES] = {"change", "still", "like", "unlike", "colour"};
static const char *const k_colours[REGION_COLOURS] = {
    "any", "black", "grey", "white", "red", "orange", "yellow", "green", "cyan", "blue", "magenta",
};

const char *region_mode_name(region_mode_t m)
{
    return (unsigned)m < REGION_MODES ? k_modes[m] : "change";
}

int region_mode_parse(const char *s)
{
    if (!s) {
        return -1;
    }
    return kvm_blood_region_mode_parse((const uint8_t *)s, strlen(s));
}

const char *region_colour_name(region_colour_t c)
{
    return (unsigned)c < REGION_COLOURS ? k_colours[c] : "any";
}

int region_colour_parse(const char *s)
{
    if (!s) {
        return -1;
    }
    return kvm_blood_region_colour_parse((const uint8_t *)s, strlen(s));
}
