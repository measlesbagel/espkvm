/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "capture.h"

#include <stdatomic.h>
#include <string.h>

#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"

#include "capture_priv.h"
#include "kvm_blood.h"
#include "kvm_caps.h"
#include "screentext_store.h"
#include "esp_task_wdt.h"

/* Telemetry accumulators, rolling 1s window, and adaptive link-quality state
 * live in Blood (`blood/kvm_fw/media/capture_status_mod.blood`). */
void capture_status_set_mode(uint32_t hres, uint32_t vres, bool interlaced)
{
    kvm_blood_cap_set_mode(hres, vres, interlaced);
}

void capture_status_set_input(uint8_t hz, bool too_fast, uint32_t audio_hz)
{
    kvm_blood_cap_set_input(hz, too_fast, audio_hz);
}

void capture_status_set_signal(bool present, uint8_t sys_status)
{
    kvm_blood_cap_set_signal(present, sys_status);
}

void capture_status_add_frame(size_t bytes)
{
    kvm_blood_cap_add_frame((uint64_t)bytes);
}

void capture_status_add_encode_time(uint32_t us)
{
    kvm_blood_cap_add_encode_time(us);
}

void capture_status_add_ppa_time(uint32_t us)
{
    kvm_blood_cap_add_ppa_time(us);
}

void capture_status_add_wait(uint32_t us)
{
    kvm_blood_cap_add_wait(us);
}

void capture_status_add_sent(uint32_t send_us, uint32_t total_us)
{
    kvm_blood_cap_add_sent(send_us, total_us);
}

void capture_link_miss(void)
{
    kvm_blood_cap_link_miss();
}

uint32_t capture_link_pct(void)
{
    return kvm_blood_cap_link_pct();
}

void capture_status_add_skipped(void)
{
    kvm_blood_cap_add_skipped();
}

void capture_status_tick(void)
{
    kvm_blood_cap_status_tick();
}

static capture_memory_pressure_cb_t s_pressure_cb;

void capture_set_memory_pressure_cb(capture_memory_pressure_cb_t cb)
{
    s_pressure_cb = cb;
}

bool capture_release_memory(bool failed)
{
    if (!s_pressure_cb) {
        return false;
    }
    s_pressure_cb(failed);
    return true;
}

bool capture_source_is_usb(void)
{
    return false;
}

void capture_status_get(kvm_video_status_t *out)
{
    if (!out) {
        return;
    }
    uint32_t frames = 0;
    int64_t last_us = 0;
    capture_frame_counter(&frames, &last_us);
    uint32_t flat[25] = {0};
    kvm_blood_cap_status_flat(frames, last_us, CAPTURE_YUV_SWAP != 0, flat, 25);
    out->signal = flat[0] != 0;
    out->hres = flat[1];
    out->vres = flat[2];
    out->fps_x100 = flat[3];
    out->kbps = flat[4];
    out->flat_ms = flat[5];
    out->skipped_fps_x100 = flat[6];
    out->interlaced = flat[7] != 0;
    out->input_hz = (uint8_t)flat[8];
    out->too_fast = flat[9] != 0;
    out->audio_hz = flat[10];
    out->encode_us = flat[11];
    out->ppa_us = flat[12];
    out->encoder_busy_pct = flat[13];
    out->mode_changes = flat[14];
    out->sys_status = (uint8_t)flat[15];
    out->frames = flat[16];
    out->frame_age_ms = flat[17];
    out->h264_cpu = flat[18] != 0;
    out->lag_wait_ms = flat[19];
    out->lag_send_ms = flat[20];
    out->lag_total_ms = flat[21];
    out->lag_total_max_ms = flat[22];
    out->link_pct = flat[23];
    out->flat_dark = flat[24] != 0;
}

static bool s_probed;

static void reserve_task(void *arg)
{
    /* Before the capture pipeline claims memory and the encoder engines. */
    capture_h264_probe();
    capture_mjpeg_probe();
    /* First, while PSRAM is one piece: every codec buffer lives in it. */
    (void)capture_arena_init();
#if CAPTURE_YUV_SWAP
    /*
     * The byte-reordering buffer: 4 MB of PSRAM that MJPEG cannot encode a
     * frame without. Taken first so it sits next to MJPEG's own buffers; H.264
     * hands both back together when it needs the room (capture_h264.c), and
     * MJPEG takes this one again before its outputs when it opens.
     */
    if (capture_yuv_swap_reserve(capture_yuv_swap_max_bytes()) != ESP_OK) {
        ESP_LOGW(CAPTURE_LOG_TAG, "reordering buffer not reserved; MJPEG will try again later");
    }
#endif
    /* The encoder's reference frame wants one internal block of ~135 KB. At
     * this point the block is there; a few seconds of network and TLS later it
     * is often not. Sized for the largest mode, which is what sources send. */
    capture_h264_reserve(0, 0);
    xSemaphoreGive((SemaphoreHandle_t)arg);
    vTaskDelete(NULL);
}

void capture_reserve_early(void)
{
    if (s_probed) {
        return;
    }
    s_probed = true;
    /* Its own task: app_main's stack is 3.5 KB, too small for the encoders. */
    SemaphoreHandle_t done = xSemaphoreCreateBinary();
    if (done && xTaskCreatePinnedToCore(reserve_task, "codecs", 8192, done, 5, NULL, 0) == pdPASS) {
        (void)xSemaphoreTake(done, portMAX_DELAY);
    } else {
        ESP_LOGE(CAPTURE_LOG_TAG, "codec probe task could not start");
    }
    if (done) {
        vSemaphoreDelete(done);
    }
}

static void camera_task(void *arg)
{
    (void)arg;
    capture_reserve_early();

    capture_ctx_t *ctx = capture_hw_init_start();
    if (ctx) {
        capture_monitor_start(ctx);
        /* The loop feeds the dog once per pass; every wait in it is bounded. */
        (void)esp_task_wdt_add(NULL);
        capture_loop_run(ctx);
        (void)esp_task_wdt_delete(NULL);
    }
    /* Falling off the end of a FreeRTOS task function aborts; the capture path
     * now gives up gracefully when there is no capture card. */
    vTaskDelete(NULL);
}

void capture_start(void)
{
    /* Before the task starts: the store is written from the capture task and
     * cleared from the monitor task, so it cannot be built lazily by whichever
     * gets there first. */
    screentext_store_init();
    capture_screentext_init();
    capture_mjpeg_bind_settings();
    kvm_cap_report(KVM_CAP_LOCAL_FRAMES, true, NULL);
    /* 8 KiB gives Blood FFI calls (TC358743 HDMI bridge) clean stack headroom. */
    const uint32_t cam_stack = 8192;
    xTaskCreatePinnedToCore(camera_task, "cam", cam_stack, NULL, 5, NULL, 0);
}

/*
 * Every software restart parks the capture DMA first.
 *
 * Linked with --wrap=esp_restart, so this covers the OTA reboot, the console's
 * restart button and every other deliberate restart in the firmware, without
 * each of them having to remember. The panic path does not come through here -
 * it calls esp_restart_noos() directly - which is why the stop lives in a
 * normal context and can use the driver rather than poking registers.
 *
 * The encoder and the PPA also write PSRAM by DMA, and a 1080p H.264 frame
 * takes 43 ms or more, so the loop is told to start no new frame and the one
 * in hand is waited for, here and in the pre-3.0 boards' separate encoder
 * task.
 */
static atomic_bool s_parking;
static atomic_int s_frames_busy;

bool capture_park_frame_begin(void)
{
    atomic_fetch_add(&s_frames_busy, 1);
    if (atomic_load(&s_parking)) {
        atomic_fetch_sub(&s_frames_busy, 1);
        return false;
    }
    return true;
}

void capture_park_frame_end(void)
{
    atomic_fetch_sub(&s_frames_busy, 1);
}

void __real_esp_restart(void) __attribute__((noreturn));

/* kvm_hid supplies it when USB is in the image; weak, so video does not have to
 * depend on the target interface. */
void usb_hid_prepare_restart(void) __attribute__((weak));

void __wrap_esp_restart(void)
{
    if (usb_hid_prepare_restart) {
        usb_hid_prepare_restart();
    }
    atomic_store(&s_parking, true);
    capture_hw_quiesce();
    for (int i = 0; i < 30 && atomic_load(&s_frames_busy) > 0; i++) {
        vTaskDelay(pdMS_TO_TICKS(10));
    }
    vTaskDelay(pdMS_TO_TICKS(20));
    __real_esp_restart();
}

/* Direct scalar helpers for Blood-native `notify_mod.blood` (avoids struct ABI). */
bool capture_is_flat_over(uint32_t ms)
{
    return kvm_blood_cap_is_flat_over(ms);
}

void capture_status_get_flat(uint32_t *out, size_t len)
{
    if (!out || len < 7) {
        return;
    }
    uint32_t frames = 0;
    int64_t last_us = 0;
    capture_frame_counter(&frames, &last_us);
    kvm_blood_cap_status_flat(frames, last_us, CAPTURE_YUV_SWAP != 0, out, len);
}

bool capture_csi_link_last_flat(uint32_t *out, size_t len)
{
    if (!out || len < 6) {
        return false;
    }
    capture_csi_link_t link;
    uint32_t age_ms = 0;
    if (!capture_csi_link_last(&link, &age_ms)) {
        return false;
    }
    out[0] = (uint32_t)link.clk_hs;
    out[1] = (uint32_t)link.stop_d0;
    out[2] = (uint32_t)link.stop_d1;
    out[3] = (uint32_t)link.stop_clk;
    out[4] = link.phy_err;
    out[5] = age_ms;
    return true;
}

uint64_t capture_snapshot_jpeg_alloc(uint32_t max_bytes, uint32_t *out_len)
{
    uint8_t *jpeg = NULL;
    size_t len = 0;
    if (capture_snapshot_jpeg(&jpeg, &len, 3000) != ESP_OK || !jpeg) {
        if (out_len) {
            *out_len = 0;
        }
        return 0;
    }
    if (len > max_bytes) {
        free(jpeg);
        if (out_len) {
            *out_len = 0;
        }
        return 0;
    }
    if (out_len) {
        *out_len = (uint32_t)len;
    }
    return (uint64_t)(uintptr_t)jpeg;
}
