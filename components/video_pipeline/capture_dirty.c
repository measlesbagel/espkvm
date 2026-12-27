/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C adapter delegating dirty-rectangle stripe/segment FNV-1a tracking to
 * pure Blood (`blood/kvm_core/video_algos.blood`).
 */
#include "capture_dirty.h"

#include <string.h>

#include "kvm_blood.h"

#define CLEAN 0xffu

static uint32_t segs_for(uint32_t w)
{
    return (w + DIRTY_SEG_PX - 1u) / DIRTY_SEG_PX;
}

static uint32_t stripes_for(uint32_t h)
{
    return (h + DIRTY_STRIPE_ROWS - 1u) / DIRTY_STRIPE_ROWS;
}

size_t dirty_mem_bytes(uint32_t max_w, uint32_t max_h)
{
    const size_t hashes = (size_t)max_h * segs_for(max_w) * sizeof(uint32_t);
    const size_t probe = (size_t)stripes_for(max_h) * segs_for(max_w) * sizeof(uint32_t);
    return hashes + probe + 2u * DIRTY_MAX_SLOTS * stripes_for(max_h);
}

void dirty_init(dirty_t *d, void *mem, uint32_t max_w, uint32_t max_h)
{
    memset(d, 0, sizeof(*d));
    d->max_w = max_w;
    d->max_h = max_h;
    d->hash = mem;
    d->probe = d->hash + (size_t)max_h * segs_for(max_w);
    d->lo = (uint8_t *)(d->probe + (size_t)stripes_for(max_h) * segs_for(max_w));
    d->hi = d->lo + DIRTY_MAX_SLOTS * stripes_for(max_h);
}

void dirty_mark_all(dirty_t *d, int slot)
{
    if (slot < 0 || slot >= DIRTY_MAX_SLOTS || !d->w) {
        return;
    }
    for (uint32_t st = 0; st < d->stripes; st++) {
        d->lo[slot * stripes_for(d->max_h) + st] = 0;
        d->hi[slot * stripes_for(d->max_h) + st] = (uint8_t)(d->segs - 1u);
    }
}

bool dirty_reset(dirty_t *d, uint32_t w, uint32_t h)
{
    d->w = 0;
    d->known[0] = d->known[1] = false;
    d->parity = 0;
    d->probe_known = false;
    d->busy = false;
    d->calm = 0;
    d->relearn = 0;
    if (!d->hash || w == 0 || h == 0 || w > d->max_w || h > d->max_h || (w & 1u) || (h & 1u) ||
        segs_for(w) >= CLEAN) {
        return false;
    }
    d->w = w;
    d->h = h;
    d->segs = segs_for(w);
    d->stripes = stripes_for(h);
    for (int s = 0; s < DIRTY_MAX_SLOTS; s++) {
        dirty_mark_all(d, s);
    }
    return true;
}

void dirty_scan(dirty_t *d, const uint8_t *px, uint32_t stride, uint32_t bpp)
{
    if (!d->w || !px) {
        return;
    }
    uint32_t st[9] = {
        d->max_w,
        d->max_h,
        d->w,
        d->h,
        d->segs,
        d->stripes,
        (uint32_t)(d->parity & 1u) | (d->known[0] ? 2u : 0u) | (d->known[1] ? 4u : 0u) |
            (d->probe_known ? 8u : 0u) | (d->busy ? 16u : 0u),
        d->calm,
        d->relearn,
    };
    const size_t hash_len = (size_t)d->max_h * segs_for(d->max_w);
    const size_t probe_len = (size_t)stripes_for(d->max_h) * segs_for(d->max_w);
    const size_t slot_len = (size_t)DIRTY_MAX_SLOTS * stripes_for(d->max_h);
    const size_t px_len = (size_t)d->h * stride;

    kvm_blood_video_dirty_scan(st, 9, d->hash, hash_len, d->probe, probe_len, d->lo, slot_len,
                               d->hi, slot_len, px, px_len, stride, bpp);

    d->parity = (uint8_t)(st[6] & 1u);
    d->known[0] = (st[6] & 2u) != 0;
    d->known[1] = (st[6] & 4u) != 0;
    d->probe_known = (st[6] & 8u) != 0;
    d->busy = (st[6] & 16u) != 0;
    d->calm = (uint8_t)st[7];
    d->relearn = (uint8_t)st[8];
}

int dirty_take(dirty_t *d, int slot, dirty_rect_t *out, int max)
{
    if (slot < 0 || slot >= DIRTY_MAX_SLOTS || max < 1) {
        return 0;
    }
    if (!d->w) {
        return -1;
    }
    uint32_t st[6] = {d->max_w, d->max_h, d->w, d->h, d->segs, d->stripes};
    const size_t slot_len = (size_t)DIRTY_MAX_SLOTS * stripes_for(d->max_h);
    /* dirty_rect_t is 4 x uint16_t packed in order {x, y, w, h}. */
    _Static_assert(sizeof(dirty_rect_t) == 4 * sizeof(uint16_t), "dirty_rect_t layout");
    return kvm_blood_video_dirty_take(st, 6, d->lo, slot_len, d->hi, slot_len, slot,
                                      (uint16_t *)out, (size_t)max * 4u, max);
}
