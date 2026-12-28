/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * How hot the chip is, and what to do about it.
 *
 * Encoding video is the only thing this device does that generates real heat,
 * so it is also the only thing worth giving up. Control is not: a KVM that
 * stops accepting keystrokes because it is warm has failed at the job it was
 * bought for, at exactly the moment someone is trying to fix the machine it is
 * attached to. So the video path degrades and everything else keeps running.
 *
 * Nothing here happens silently - the state is reported over the API so the
 * console can say why the picture slowed down or stopped.
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "kvm_blood.h"

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    KVM_THERMAL_NORMAL = 0,
    /** Warm: the frame rate is capped to shed load before it becomes urgent. */
    KVM_THERMAL_HOT,
    /** Too hot: encoding stops until it cools. Input and the web stay up. */
    KVM_THERMAL_CRITICAL,
    /** No usable reading - the sensor did not start. */
    KVM_THERMAL_UNKNOWN,
} kvm_thermal_state_t;

#ifndef __cplusplus
_Static_assert(KVM_THERMAL_NORMAL == 0 && KVM_THERMAL_HOT == 1 && KVM_THERMAL_CRITICAL == 2 &&
                   KVM_THERMAL_UNKNOWN == 3,
               "kvm_thermal_state_t must match blood/kvm_core/thermal_policy.blood");
#endif

/** Install the on-chip sensor and start sampling. Call once at start-up. */
static inline void kvm_thermal_init(void)
{
    kvm_blood_thermal_svc_init();
}

/** Latest reading in Celsius, or 0 when there is no sensor. */
static inline float kvm_thermal_celsius(void)
{
    return (float)kvm_blood_thermal_svc_mc() / 1000.0f;
}

static inline kvm_thermal_state_t kvm_thermal_state(void)
{
    return (kvm_thermal_state_t)kvm_blood_thermal_svc_state();
}

/** "normal", "hot", "critical", "unknown" - as reported over the API. */
static inline const char *kvm_thermal_state_name(kvm_thermal_state_t state)
{
    switch (state) {
    case KVM_THERMAL_NORMAL: return "normal";
    case KVM_THERMAL_HOT: return "hot";
    case KVM_THERMAL_CRITICAL: return "critical";
    default: return "unknown";
    }
}

/**
 * Upper bound on encoded frames per second right now, folding in the thermal
 * state: the configured limit when all is well, half of it when hot, and zero
 * when encoding must stop.
 */
static inline int kvm_thermal_fps_limit(int configured_fps)
{
    return (int)kvm_blood_thermal_fps_limit(kvm_blood_thermal_svc_state(),
                                            (int32_t)configured_fps);
}

#ifdef __cplusplus
}
#endif
