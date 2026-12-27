/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C adapter delegating sequential LRU read-ahead cache lookup & eviction
 * planning to pure Blood (`blood/kvm_core/media_usb_net.blood`).
 */
#include "media_cache.h"

#include <string.h>

#include "kvm_blood.h"

#define MEDIA_CACHE_STACK_SLOTS 16u

void media_cache_reset(media_cache_t *c, uint64_t size, uint32_t chunk_bytes)
{
    c->size = size;
    c->chunk_bytes = chunk_bytes;
    c->next = 0;
    c->clock = 0;
    media_cache_drop(c);
}

void media_cache_drop(media_cache_t *c)
{
    for (unsigned i = 0; i < c->count; i++) {
        c->chunks[i].len = 0;
        c->chunks[i].used = 0;
    }
}

bool media_cache_get(media_cache_t *c, uint64_t off, void *dst, uint32_t len)
{
    if (!c->count || c->count > MEDIA_CACHE_STACK_SLOTS) {
        return false;
    }
    uint64_t st[4] = {c->size, c->next, c->clock, c->chunk_bytes};
    uint64_t offs[MEDIA_CACHE_STACK_SLOTS];
    uint32_t lens[MEDIA_CACHE_STACK_SLOTS];
    uint64_t used[MEDIA_CACHE_STACK_SLOTS];
    for (unsigned i = 0; i < c->count; i++) {
        offs[i] = c->chunks[i].off;
        lens[i] = c->chunks[i].len;
        used[i] = c->chunks[i].used;
    }
    const int32_t hit =
        kvm_blood_media_cache_lookup(st, 4, offs, c->count, lens, c->count, used, c->count, off, len);
    if (hit < 0) {
        return false;
    }
    media_chunk_t *k = &c->chunks[hit];
    memcpy(dst, k->buf + (off - k->off), len);
    k->used = used[hit];
    c->clock = st[2];
    c->next = st[1];
    return true;
}

media_chunk_t *media_cache_plan(media_cache_t *c, uint64_t off, uint32_t len, uint64_t *fill_off,
                                uint32_t *fill_len)
{
    uint64_t st[4] = {c->size, c->next, c->clock, c->chunk_bytes};
    uint32_t lens[MEDIA_CACHE_STACK_SLOTS] = {0};
    uint64_t used[MEDIA_CACHE_STACK_SLOTS] = {0};
    const unsigned n = c->count <= MEDIA_CACHE_STACK_SLOTS ? c->count : MEDIA_CACHE_STACK_SLOTS;
    for (unsigned i = 0; i < n; i++) {
        lens[i] = c->chunks[i].len;
        used[i] = c->chunks[i].used;
    }
    uint64_t fill[2] = {0, 0};
    const int32_t pick =
        kvm_blood_media_cache_plan_slot(st, 4, lens, n, used, n, off, len, fill, 2);
    c->next = st[1];
    if (pick < 0) {
        return NULL;
    }
    *fill_off = fill[0];
    *fill_len = (uint32_t)fill[1];
    return &c->chunks[pick];
}

void media_cache_filled(media_cache_t *c, media_chunk_t *k, uint64_t off, uint32_t len)
{
    k->off = off;
    k->len = len;
    k->used = ++c->clock;
}
