/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C adapter delegating Q16.16 stereo linear resampling to pure Blood
 * (`blood/kvm_core/fw_version.blood`).
 */
#include "audio_priv.h"
#include "kvm_blood.h"

void resample_reset(resampler_t *rs, uint32_t rate)
{
    *rs = (resampler_t){.rate = rate};
}

size_t resample_block(resampler_t *rs, const kvm_audio_block_t *b, int16_t *out, int64_t *first_us)
{
    *first_us = b->start_us + (int64_t)(rs->pos >> 16) * 1000000 / rs->rate;
    uint32_t st[4] = {
        rs->pos,
        rs->have_prev ? 1u : 0u,
        (uint16_t)rs->prev[0],
        (uint16_t)rs->prev[1],
    };
    const uint32_t n = kvm_blood_audio_resample_block(
        rs->rate, OUT_RATE, b->pcm, (size_t)b->frames * KVM_AUDIO_CHANNELS,
        b->frames, out, (size_t)RESAMPLE_MAX * KVM_AUDIO_CHANNELS,
        RESAMPLE_MAX, st, 4);
    rs->pos = st[0];
    rs->have_prev = st[1] != 0;
    rs->prev[0] = (int16_t)(uint16_t)st[2];
    rs->prev[1] = (int16_t)(uint16_t)st[3];
    return n;
}
