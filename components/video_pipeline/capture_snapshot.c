/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * One still picture of the screen, as a JPEG, whatever the stream is.
 *
 * On MJPEG the published frame already is one. On H.264 there is no picture to
 * hand out, so the capture task encodes the frame it is holding once more
 * through the JPEG engine - which H.264 leaves idle - and gives it back. The
 * engine and its output buffer exist only for that one frame: a screenshot is
 * rare, and 2.5 MB of PSRAM held for it the rest of the time is not.
 */
#include <stdlib.h>
#include <string.h>

#include "capture.h"
#include "capture_pixfmt.h"
#include "capture_priv.h"
#include "driver/jpeg_encode.h"
#include "esp_cache.h"
#include "esp_heap_caps.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "freertos/idf_additions.h"
#include "video_frame.h"

#define SNAPSHOT_QUALITY 90
#define SNAPSHOT_QUALITY_LOW 60

static SemaphoreHandle_t s_one;  /* one request at a time */
static SemaphoreHandle_t s_done; /* the capture task answered */
static portMUX_TYPE s_mu = portMUX_INITIALIZER_UNLOCKED;
static bool s_wanted;  /* a caller is waiting for the next frame */
static uint8_t *s_jpeg; /* the answer, owned by the caller once taken */
static size_t s_jpeg_len;
static esp_err_t s_err;
/* A part of the screen asked for, in pixels; s_rw 0 is all of it. */
static uint32_t s_rx, s_ry, s_rw, s_rh;

/*
 * Copy the part of the frame asked for into a buffer of its own, for the JPEG
 * engine, which reads a picture as one block. The edges go to 16 pixels, what
 * the engine's blocks take. Returns NULL for the whole frame.
 */
static uint8_t *crop(capture_ctx_t *c, const uint8_t *src, uint32_t *w, uint32_t *h, size_t *bytes)
{
    portENTER_CRITICAL(&s_mu);
    uint32_t x = s_rx, y = s_ry, rw = s_rw, rh = s_rh;
    portEXIT_CRITICAL(&s_mu);
    if (rw == 0 || x >= c->hres || y >= c->vres) {
        return NULL;
    }
    /* Out to 16 on every side, so all of what was asked for stays in. */
    rw += x & 15u;
    rh += y & 15u;
    x &= ~15u;
    y &= ~15u;
    rw = (rw + 15u) & ~15u;
    rh = (rh + 15u) & ~15u;
    if (x + rw > c->hres) {
        rw = (c->hres - x) & ~15u;
    }
    if (y + rh > c->vres) {
        rh = (c->vres - y) & ~15u;
    }
    if (rw < 16u || rh < 16u || (rw == c->hres && rh == c->vres)) {
        return NULL;
    }
    const size_t bpp = capture_pixfmt_bytes();
    const size_t row = (size_t)rw * bpp;
    jpeg_encode_memory_alloc_cfg_t mcfg = {.buffer_direction = JPEG_ENC_ALLOC_INPUT_BUFFER};
    size_t cap = 0;
    uint8_t *buf = jpeg_alloc_encoder_mem(row * rh, &mcfg, &cap);
    if (!buf) {
        return NULL;
    }
    const size_t stride = (size_t)c->hres * bpp;
    for (uint32_t r = 0; r < rh; r++) {
        memcpy(buf + r * row, src + (size_t)(y + r) * stride + (size_t)x * bpp, row);
    }
    /* The engine reads it by DMA, past the cache. */
    (void)esp_cache_msync(buf, cap, ESP_CACHE_MSYNC_FLAG_DIR_C2M | ESP_CACHE_MSYNC_FLAG_UNALIGNED);
    *w = rw;
    *h = rh;
    *bytes = row * rh;
    return buf;
}

static esp_err_t encode(capture_ctx_t *c, const void *src, uint8_t **out, size_t *out_len)
{
    uint32_t w = c->hres, h = c->vres;
    size_t bytes = c->frame_bytes;
    uint8_t *part = crop(c, src, &w, &h, &bytes);
    if (part) {
        src = part;
    }
    jpeg_encode_engine_cfg_t ecfg = {.intr_priority = 0, .timeout_ms = 500};
    jpeg_encoder_handle_t enc = NULL;
    esp_err_t err = jpeg_new_encoder_engine(&ecfg, &enc);
    if (err != ESP_OK) {
        free(part);
        return err;
    }
    /* The worst case first. A pre-3.0 board running H.264 has under 3 MB of
     * PSRAM left, so smaller buffers are tried after it: a 1080p screen at this
     * quality is rarely over half a megabyte. */
    const size_t worst = (size_t)w * (size_t)h + 512u * 1024u;
    const size_t tries[] = {worst, 1024u * 1024u, 640u * 1024u, 384u * 1024u};
    jpeg_encode_memory_alloc_cfg_t mcfg = {.buffer_direction = JPEG_ENC_ALLOC_OUTPUT_BUFFER};
    size_t cap = 0;
    uint8_t *buf = NULL;
    for (size_t i = 0; i < sizeof(tries) / sizeof(tries[0]) && !buf; i++) {
        /* Skipped when it cannot fit, so the driver does not log a failure. */
        if ((i == 0 || tries[i] < worst) &&
            (tries[i] <= heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM) ||
             i == sizeof(tries) / sizeof(tries[0]) - 1)) {
            buf = jpeg_alloc_encoder_mem(tries[i], &mcfg, &cap);
        }
    }
    if (!buf) {
        jpeg_del_encoder_engine(enc);
        free(part);
        return ESP_ERR_NO_MEM;
    }
    const jpeg_encode_cfg_t cfg = {
        .width = w,
        .height = h,
        .src_type = (jpeg_enc_input_format_t)capture_pixfmt()->jpeg_src,
        .sub_sample = (jpeg_down_sampling_type_t)capture_pixfmt()->jpeg_subsample,
        .image_quality = SNAPSHOT_QUALITY,
    };
    uint32_t len = 0;
    err = jpeg_encoder_process(enc, &cfg, src, (uint32_t)bytes, buf, (uint32_t)cap, &len);
    if (err != ESP_OK && cap < worst) {
        /* A busy picture overflowed the small buffer: fewer bytes, lower quality. */
        jpeg_encode_cfg_t low = cfg;
        low.image_quality = SNAPSHOT_QUALITY_LOW;
        err = jpeg_encoder_process(enc, &low, src, (uint32_t)bytes, buf, (uint32_t)cap, &len);
    }
    if (err == ESP_OK) {
        /* Copied out at its real size: the engine's buffer is sized for the worst
         * case. If there is no room for the copy, the buffer itself goes out. */
        *out = heap_caps_malloc(len, MALLOC_CAP_SPIRAM);
        if (*out) {
            memcpy(*out, buf, len);
        } else {
            *out = buf;
            buf = NULL;
        }
        *out_len = len;
    }
    free(buf);
    free(part);
    jpeg_del_encoder_engine(enc);
    return err;
}

bool capture_snapshot_wanted(void)
{
    portENTER_CRITICAL(&s_mu);
    const bool wanted = s_wanted;
    portEXIT_CRITICAL(&s_mu);
    return wanted;
}

void capture_snapshot_usb_started(void)
{
    /* No raw frame will follow the source switch to satisfy these waits. */
    portENTER_CRITICAL(&s_mu);
    const bool snapshot = s_wanted;
    if (snapshot) {
        s_wanted = false;
        s_err = ESP_ERR_NOT_SUPPORTED;
    }
    portEXIT_CRITICAL(&s_mu);
    if (snapshot) xSemaphoreGive(s_done);
}

void capture_snapshot_tick(capture_ctx_t *c, const void *frame)
{
    portENTER_CRITICAL(&s_mu);
    const bool wanted = s_wanted;
    portEXIT_CRITICAL(&s_mu);
    if (!wanted) {
        return;
    }
    uint8_t *jpeg = NULL;
    size_t len = 0;
    const esp_err_t err = encode(c, frame, &jpeg, &len);
    if (err != ESP_OK) {
        ESP_LOGW(CAPTURE_LOG_TAG, "snapshot: %s (PSRAM free %u KB, largest block %u KB)", esp_err_to_name(err),
                 (unsigned)(heap_caps_get_free_size(MALLOC_CAP_SPIRAM) / 1024),
                 (unsigned)(heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM) / 1024));
    }
    portENTER_CRITICAL(&s_mu);
    const bool still = s_wanted; /* the caller may have given up meanwhile */
    if (still) {
        s_wanted = false;
        s_jpeg = jpeg;
        s_jpeg_len = len;
        s_err = err;
    }
    portEXIT_CRITICAL(&s_mu);
    if (still) {
        xSemaphoreGive(s_done);
    } else {
        free(jpeg);
    }
}

static esp_err_t copy_published(uint8_t **out, size_t *out_len, uint32_t timeout_ms)
{
    /* The newest published frame is the screen as it is: the encoder only skips
     * a frame identical to it. */
    video_frame_viewer_enter();
    video_frame_ref_t ref;
    bool got = video_frame_acquire(&ref);
    if (!got && video_frame_wait_new(video_frame_seq(), timeout_ms)) {
        got = video_frame_acquire(&ref);
    }
    esp_err_t err = ESP_ERR_TIMEOUT;
    if (got) {
        err = ESP_ERR_INVALID_STATE;
        if (ref.payload == VIDEO_PAYLOAD_JPEG && ref.len) {
            *out = heap_caps_malloc(ref.len, MALLOC_CAP_SPIRAM);
            err = *out ? ESP_OK : ESP_ERR_NO_MEM;
            if (*out) {
                memcpy(*out, ref.data, ref.len);
                *out_len = ref.len;
            }
        }
        video_frame_release(&ref);
    }
    video_frame_viewer_leave();
    return err;
}

esp_err_t capture_snapshot_jpeg(uint8_t **out, size_t *out_len, uint32_t timeout_ms)
{
    return capture_snapshot_jpeg_region(0, 0, 0, 0, out, out_len, timeout_ms);
}

esp_err_t capture_snapshot_jpeg_region(uint32_t x, uint32_t y, uint32_t w, uint32_t h, uint8_t **out,
                                       size_t *out_len, uint32_t timeout_ms)
{
    if (!out || !out_len) {
        return ESP_ERR_INVALID_ARG;
    }
    *out = NULL;
    *out_len = 0;
    if (capture_source_is_usb()) {
        return ESP_ERR_NOT_SUPPORTED;
    }
    kvm_video_status_t vs;
    capture_status_get(&vs);
    if (!vs.signal) {
        return ESP_ERR_NOT_FOUND;
    }
    /* The whole screen on MJPEG is the frame already published. A part of
     * it is cut from the next captured frame instead, on either codec. */
    if (w == 0 && video_frame_payload() == VIDEO_PAYLOAD_JPEG) {
        return copy_published(out, out_len, timeout_ms);
    }

    if (!s_one) {
        portENTER_CRITICAL(&s_mu);
        if (!s_one) {
            s_one = xSemaphoreCreateMutex();
            s_done = xSemaphoreCreateBinary();
        }
        portEXIT_CRITICAL(&s_mu);
    }
    if (!s_one || !s_done || xSemaphoreTake(s_one, pdMS_TO_TICKS(timeout_ms)) != pdTRUE) {
        return ESP_ERR_TIMEOUT;
    }
    (void)xSemaphoreTake(s_done, 0); /* a late answer to an abandoned request */
    portENTER_CRITICAL(&s_mu);
    if (capture_source_is_usb()) {
        portEXIT_CRITICAL(&s_mu);
        xSemaphoreGive(s_one);
        return ESP_ERR_NOT_SUPPORTED;
    }
    s_wanted = true;
    s_rx = x;
    s_ry = y;
    s_rw = w;
    s_rh = h;
    portEXIT_CRITICAL(&s_mu);
    /* The capture loop only reaches a frame while somebody is watching. */
    video_frame_viewer_enter();
    const bool answered = xSemaphoreTake(s_done, pdMS_TO_TICKS(timeout_ms)) == pdTRUE;
    video_frame_viewer_leave();

    esp_err_t err = ESP_ERR_TIMEOUT;
    uint8_t *late = NULL;
    portENTER_CRITICAL(&s_mu);
    if (answered) {
        err = s_err;
        *out = s_jpeg;
        *out_len = s_jpeg_len;
    } else {
        s_wanted = false;
        late = s_jpeg; /* an answer that came just after the wait gave up */
    }
    s_jpeg = NULL;
    portEXIT_CRITICAL(&s_mu);
    free(late);
    xSemaphoreGive(s_one);
    return err;
}
