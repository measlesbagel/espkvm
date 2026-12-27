/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C adapter delegating H.264 Annex-B SPS VUI + zero-reorder patching to
 * pure Blood (`blood/kvm_core/video_algos.blood`).
 */
#include "h264_sps.h"

#include "kvm_blood.h"

size_t h264_sps_patch(uint8_t *buf, size_t len, size_t cap, bool full_range)
{
    if (!buf) {
        return len;
    }
    return (size_t)kvm_blood_video_h264_sps_patch(buf, cap, (uint64_t)len, full_range);
}
