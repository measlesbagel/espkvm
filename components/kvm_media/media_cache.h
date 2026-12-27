/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The read-ahead cache in front of every source. Header-only thin wrapper
 * delegating sequential LRU read-ahead lookup and eviction planning to pure
 * Blood (`blood/kvm_core/media_usb_net.blood`), so it runs in host tests too.
 *
 * USB hands reads over 4 KB at a time. For a card one command per 4 KB costs
 * more than the data, and for a network one request per 4 KB costs a round
 * trip each. So a read that follows the last one takes a whole chunk from the
 * source in one go, and the next reads come from memory. A read that jumps
 * elsewhere, a file system looking at its tables, goes to the source at its
 * own size, so random access does not pay for data it never uses.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "kvm_blood.h"

#ifdef __cplusplus
extern "C" {
#endif

#define MEDIA_CACHE_STACK_SLOTS 16u

typedef struct {
    uint8_t *buf;
    uint64_t off;  /* medium offset of buf[0] */
    uint32_t len;  /* valid bytes, 0 when empty */
    uint32_t used; /* the cache's clock when last read from */
} media_chunk_t;

typedef struct {
    media_chunk_t *chunks;
    unsigned count;
    uint32_t chunk_bytes; /* 0: no read-ahead */
    uint64_t size;        /* of the medium */
    uint64_t next;        /* where a read straight on would start */
    uint32_t clock;
} media_cache_t;

/** Forget what is held, after a write for one. */
static inline void media_cache_drop(media_cache_t *c)
{
    if (!c) {
        return;
    }
    for (unsigned i = 0; i < c->count; i++) {
        c->chunks[i].len = 0;
        c->chunks[i].used = 0;
    }
}

/** Start empty for a medium of @p size; the chunks keep their buffers. */
static inline void media_cache_reset(media_cache_t *c, uint64_t size, uint32_t chunk_bytes)
{
    if (!c) {
        return;
    }
    c->size = size;
    c->chunk_bytes = chunk_bytes;
    c->next = 0;
    c->clock = 0;
    media_cache_drop(c);
}

/** Copy [off, off + len) from the cache if one chunk holds all of it. */
static inline bool media_cache_get(media_cache_t *c, uint64_t off, void *dst, uint32_t len)
{
    if (!c || !c->count || c->count > MEDIA_CACHE_STACK_SLOTS) {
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
    k->used = (uint32_t)used[hit];
    c->clock = (uint32_t)st[2];
    c->next = st[1];
    return true;
}

/**
 * For a read the cache missed: the chunk to fill and the range to fill it
 * with, or NULL when the read should go to the source as it is - it jumps,
 * there is no read-ahead, or it is bigger than a chunk. Also notes the read,
 * so the next one can tell it goes straight on. The range never passes the
 * end of the medium and always covers the read.
 */
static inline media_chunk_t *media_cache_plan(media_cache_t *c, uint64_t off, uint32_t len,
                                              uint64_t *fill_off, uint32_t *fill_len)
{
    if (!c) {
        return NULL;
    }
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

/** The chunk now holds @p len bytes from @p off. */
static inline void media_cache_filled(media_cache_t *c, media_chunk_t *k, uint64_t off,
                                      uint32_t len)
{
    if (!c || !k) {
        return;
    }
    k->off = off;
    k->len = len;
    k->used = ++c->clock;
}

#ifdef __cplusplus
}
#endif
