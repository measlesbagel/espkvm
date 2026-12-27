/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C adapter for KVM switch template expansion; implementation lives in Blood
 * (`blood/kvm_drivers/kvmsw.blood`).
 */
#include "kvmsw_expand.h"

#include <string.h>

#include "kvm_blood.h"

int kvmsw_expand(const char *tmpl, int machine, uint8_t *out, size_t cap)
{
    if (!tmpl) {
        return 0;
    }
    return (int)kvm_blood_kvmsw_expand((const uint8_t *)tmpl, strlen(tmpl), (int32_t)machine,
                                       out, cap);
}
