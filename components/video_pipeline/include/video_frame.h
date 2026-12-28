/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The published frame.
 *
 * One encoder writes, several readers send. The buffers belong to whichever
 * codec is running - MJPEG needs megabytes per slot, H.264 needs a fraction of
 * that - so the store holds pointers rather than allocations, and a codec
 * hands its buffers over when it opens and takes them back when it closes.
 *
 * Slots exist so that an encode can proceed while a reader is still writing an
 * earlier frame to a slow socket. A slot is writable when no reader holds it
 * and it is not the one currently published.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "esp_err.h"
#include "kvm_blood.h"

#ifdef __cplusplus
extern "C" {
#endif

#define VIDEO_SLOT_COUNT 3

/**
 * What the buffers hold. These values travel in the video WebSocket header, so
 * they are part of the protocol and must not be renumbered.
 */
typedef enum {
    VIDEO_PAYLOAD_NONE = 0,
    VIDEO_PAYLOAD_JPEG = 1,
    VIDEO_PAYLOAD_H264 = 2, /**< Annex-B; SPS and PPS precede every IDR */
} video_payload_t;

/** A published frame held against reuse until released. */
typedef struct {
    int slot;
    const uint8_t *data;
    size_t len;
    uint32_t seq;
    video_payload_t payload;
    /** Decodable on its own: JPEG always, H.264 only on an IDR. */
    bool keyframe;
    /** esp_timer time the frame was published. */
    int64_t at_us;
    /** esp_timer time the picture it was made from landed from the bridge;
     *  0 when unknown. */
    int64_t src_us;
} video_frame_ref_t;

/** Mutexes and semaphores. Call once, before the web server starts. */
static inline void video_frame_store_init(void)
{
    kvm_blood_vf_store_init();
}

/** False until the store has been initialised and a codec has installed buffers. */
static inline bool video_frame_store_ready(void)
{
    return kvm_blood_vf_store_ready();
}

/**
 * Hand the store a codec's output buffers.
 * @param bufs  @p count pointers, kept by the store until the next install
 * @param cap   bytes usable in each buffer
 */
static inline void video_frame_install(video_payload_t payload, uint8_t *const *bufs, int count,
                                       size_t cap)
{
    uint64_t b64[VIDEO_SLOT_COUNT] = {0};
    if (bufs && count > 0) {
        const int n = count > VIDEO_SLOT_COUNT ? VIDEO_SLOT_COUNT : count;
        for (int i = 0; i < n; i++) {
            b64[i] = (uint64_t)(uintptr_t)bufs[i];
        }
    }
    kvm_blood_vf_install((int32_t)payload, b64, VIDEO_SLOT_COUNT, (int32_t)count, (uint64_t)cap);
}

/**
 * Stop publishing and wait for readers to let go, so a codec can free its
 * buffers. Readers see "no frame yet" from here until the next install.
 * @return false when a reader still holds a frame after @p timeout_ms, in
 *         which case the buffers must not be freed.
 */
static inline bool video_frame_quiesce(uint32_t timeout_ms)
{
    return kvm_blood_vf_quiesce(timeout_ms);
}

/** Withdraw the published picture without disturbing readers holding a slot. */
static inline void video_frame_invalidate(void)
{
    kvm_blood_vf_invalidate();
}

/**
 * Claim a slot to encode into. Blocks while every slot is held by a reader.
 * @return ESP_ERR_TIMEOUT when none came free, ESP_ERR_INVALID_STATE with no
 *         buffers installed.
 */
static inline esp_err_t video_frame_begin_write(int *out_slot, uint8_t **out_buf, size_t *out_cap,
                                                uint32_t timeout_ms)
{
    if (!out_slot || !out_buf) {
        return ESP_ERR_INVALID_ARG;
    }
    int32_t slot = -1;
    uint64_t buf = 0;
    uint64_t cap = 0;
    const esp_err_t err =
        (esp_err_t)kvm_blood_vf_begin_write(&slot, 1, &buf, 1, &cap, 1, timeout_ms);
    if (err == ESP_OK) {
        *out_slot = (int)slot;
        *out_buf = (uint8_t *)(uintptr_t)buf;
        if (out_cap) {
            *out_cap = (size_t)cap;
        }
    }
    return err;
}

/** Make the slot written by @ref video_frame_begin_write the published frame. */
static inline void video_frame_publish(int slot, size_t len, bool keyframe)
{
    kvm_blood_vf_publish((int32_t)slot, (uint64_t)len, keyframe);
}

/** When the picture being encoded landed; the next publish carries it. */
static inline void video_frame_set_source_time(int64_t landed_us)
{
    kvm_blood_vf_set_source_time(landed_us);
}

/**
 * Whether the published frame is byte-identical to @p data. Used to drop a
 * re-encode of a screen that has not changed.
 */
static inline bool video_frame_front_matches(const uint8_t *data, size_t len)
{
    return kvm_blood_vf_front_matches((uint64_t)(uintptr_t)data, (uint64_t)len);
}

/** Take a reference to the published frame. @return false when there is none. */
static inline bool video_frame_acquire(video_frame_ref_t *out)
{
    if (!out) {
        return false;
    }
    uint64_t u64[6] = {0};
    int64_t i64[2] = {0};
    if (!kvm_blood_vf_acquire(u64, 6, i64, 2)) {
        return false;
    }
    out->slot = (int)(int32_t)(uint32_t)u64[0];
    out->data = (const uint8_t *)(uintptr_t)u64[1];
    out->len = (size_t)u64[2];
    out->seq = (uint32_t)u64[3];
    out->payload = (video_payload_t)(int32_t)(uint32_t)u64[4];
    out->keyframe = u64[5] != 0;
    out->at_us = i64[0];
    out->src_us = i64[1];
    return true;
}

static inline void video_frame_release(const video_frame_ref_t *ref)
{
    if (ref) {
        kvm_blood_vf_release((int32_t)ref->slot);
    }
}

/** Sequence number of the published frame; advances on every publish. */
static inline uint32_t video_frame_seq(void)
{
    return kvm_blood_vf_seq();
}

/** What the installed codec produces, without holding a frame to find out. */
static inline video_payload_t video_frame_payload(void)
{
    return (video_payload_t)kvm_blood_vf_payload();
}

/** Wait for a frame newer than @p seen. @return false on timeout. */
static inline bool video_frame_wait_new(uint32_t seen, uint32_t timeout_ms)
{
    return kvm_blood_vf_wait_new(seen, timeout_ms);
}

/*
 * Viewers. The encoder runs only while someone is watching: a KVM is idle most
 * of its life, and encoding 1080p into a buffer nobody reads costs the same
 * PSRAM bandwidth as encoding one that is watched.
 */
static inline void video_frame_viewer_enter(void)
{
    kvm_blood_vf_viewer_enter();
}

static inline void video_frame_viewer_leave(void)
{
    kvm_blood_vf_viewer_leave();
}

static inline int video_frame_viewer_count(void)
{
    return (int)kvm_blood_vf_viewer_count();
}

/*
 * The people watching, by how they watch, for a status screen. Not the same
 * as the viewers above: those are what keeps the encoder running (all the
 * browsers on the WebSocket count once there, a recording counts too).
 */
typedef enum {
    VIDEO_WATCH_BROWSER, /* the console's WebSocket stream, or the MJPEG one */
    VIDEO_WATCH_WEBRTC,
    VIDEO_WATCH_VNC,
    VIDEO_WATCH_KINDS,
} video_watch_t;

static inline void video_frame_watch(video_watch_t kind, int delta)
{
    kvm_blood_vf_watch((int32_t)kind, (int32_t)delta);
}

static inline int video_frame_watching(video_watch_t kind)
{
    return (int)kvm_blood_vf_watching((int32_t)kind);
}

/*
 * Whether a viewer can take a new frame soon. The web server's video senders
 * answer it: @p lead_us is how long an encode started now would take. The
 * answer counts only while they are the one viewer registered; with anybody
 * else watching (a recording, an MJPEG stream) every frame is wanted.
 */
typedef bool (*video_frame_demand_cb_t)(int64_t lead_us);

static inline void video_frame_set_demand_cb(video_frame_demand_cb_t cb)
{
    kvm_blood_vf_set_demand_cb((uint64_t)(uintptr_t)cb);
}

static inline bool video_frame_wanted(int64_t lead_us)
{
    return kvm_blood_vf_wanted(lead_us);
}

/*
 * Uploads, and reads from a file a console tab serves to the target
 * (kvm_web/media_ws.c). While one runs the stream is encoded at no more than
 * VIDEO_UPLOAD_FPS. The encoder and the Ethernet MAC share the chip's bus: at
 * full frame rate the MAC drops frames and a 3.5 MB/s upload falls to 0.3.
 */
#define VIDEO_UPLOAD_FPS 2

static inline void video_frame_upload_begin(void)
{
    kvm_blood_vf_upload_begin();
}

static inline void video_frame_upload_end(void)
{
    kvm_blood_vf_upload_end();
}

static inline bool video_frame_upload_active(void)
{
    return kvm_blood_vf_upload_active();
}

/**
 * Ask for the next frame to be decodable on its own. A viewer that joins
 * mid-stream cannot start on an H.264 P-frame; MJPEG ignores this.
 */
static inline void video_frame_request_keyframe(void)
{
    kvm_blood_vf_req_keyframe();
}

/**
 * The same, to repair a broken reference chain, at most every 300 ms whoever
 * asks: IDRs are the biggest frames and would feed the overload they repair.
 * The WebSocket and WebRTC senders share this one limit.
 */
static inline void video_frame_request_repair_keyframe(void)
{
    kvm_blood_vf_req_repair_keyframe();
}

/** For the codec: consume a pending request. */
static inline bool video_frame_take_keyframe_request(void)
{
    return kvm_blood_vf_take_keyframe_req();
}

#ifdef __cplusplus
}
#endif
