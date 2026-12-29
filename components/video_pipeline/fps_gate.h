/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include <stdbool.h>
#include <stdint.h>

#include "kvm_blood.h"

/**
 * Frame rate limit: delegates to pure Blood (`blood/kvm_core/video_algos.blood`).
 */
static inline bool fps_gate_take(int64_t *next_us, int64_t now_us, int64_t interval_us)
{
    int64_t out = *next_us;
    const bool take = kvm_blood_video_fps_gate_take(*next_us, now_us, interval_us, &out, 1);
    *next_us = out;
    return take;
}

/**
 * Planned encoder divisor: delegates to pure Blood (`blood/kvm_core/video_algos.blood`).
 */
static inline int32_t fps_plan_div(int32_t div, int32_t input_hz, int32_t made)
{
    return kvm_blood_video_fps_plan_div(div, input_hz, made);
}
