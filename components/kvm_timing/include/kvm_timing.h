#pragma once
/*
 * A timing log for measuring the delay from input to picture without the
 * network in it. Everything is on the device's esp_timer clock: when a HID
 * report left on USB, and for each video frame when its picture landed from
 * the bridge, when the encoded frame was ready and when it was first sent.
 * A tool starts the log, moves the pointer or types, notes the seq of the
 * frame that showed it (the /video header has it, and over WebRTC the RTP
 * timestamp is src_us * 90 / 1000), and reads the log.
 *
 * The log holds memory only between start and stop. Start, stop and json are
 * for the HTTP server's task; the rest is for any task and costs a load and a
 * branch while the log is off.
 */
#include <stdbool.h>
#include <stdint.h>
#include "esp_err.h"
#include "kvm_blood.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KVM_TIMING_INPUTS 256
#define KVM_TIMING_FRAMES 1024

/* Fast-path check against RT_SLOT_TIMING (slot 4 in blood/kvm_fw/rt.blood) so
 * hot HID/video/WS paths avoid entering the Blood @export trap wrapper when
 * timing capture is off. */
extern uint64_t kvm_rt_slot_get(uint32_t id);

/** A HID report left on USB at us: fn is the HID function (keyboard,
 *  pointer...), id the report id, b0 the report's first byte. */
static inline void kvm_timing_input(uint8_t fn, uint8_t id, uint8_t b0, int64_t us)
{
    if (!kvm_rt_slot_get(4u)) {
        return;
    }
    kvm_blood_timing_input(fn, id, b0, us);
}

#ifdef __cplusplus
}
#endif
