/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C adapter delegating firmware version comparison to pure Blood
 * (`blood/kvm_core/fw_version.blood`).
 */
#include "fw_version.h"
#include "kvm_blood.h"

#include <string.h>

bool fw_version_cmp(const char *a, const char *b, int *out)
{
    if (!a || !b || !out) {
        return false;
    }
    int32_t cmp = 0;
    if (!kvm_blood_fw_version_cmp((const uint8_t *)a, strlen(a), (const uint8_t *)b, strlen(b), &cmp, 1)) {
        return false;
    }
    *out = (int)cmp;
    return true;
}
