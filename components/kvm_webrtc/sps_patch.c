/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * See sps_patch.h. Delegates directly to pure-Blood webrtc_sps_patch*.
 */
#include "sps_patch.h"

#include "kvm_blood.h"

size_t sps_patch(const uint8_t *nal, size_t len, uint8_t *out, size_t cap)
{
    if (!nal || !out) {
        return 0;
    }
    return kvm_blood_webrtc_sps_patch(nal, len, out, cap);
}

size_t sps_patch_au(const uint8_t *au, size_t len, uint8_t *out, size_t cap)
{
    if (!au || !out) {
        return 0;
    }
    return kvm_blood_webrtc_sps_patch_au(au, len, out, cap);
}
