/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C adapter delegating flat/BSOD/blanked frame detection to pure Blood
 * (`blood/kvm_core/video_algos.blood`).
 */
#include "capture_flat_scan.h"

#include "kvm_blood.h"

bool capture_flat_is_flat(const uint8_t *px, size_t pixels, uint8_t bytes_per_px,
                          uint8_t luma_off, bool *dark)
{
    if (dark) {
        *dark = false;
    }
    if (!px || (bytes_per_px != 2 && bytes_per_px != 3)) {
        return false;
    }
    const size_t nbytes = pixels * bytes_per_px;
    const uint8_t res = kvm_blood_video_flat_is_flat(px, nbytes, (uint64_t)pixels,
                                                     bytes_per_px, luma_off);
    if (dark) {
        *dark = (res == 2);
    }
    return res != 0;
}
