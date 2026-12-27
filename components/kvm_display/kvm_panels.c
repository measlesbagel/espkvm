/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C adapter delegating panel geometry lookup to pure Blood
 * (`blood/kvm_drivers/hw_tables.blood`).
 */
#include "kvm_panels.h"

#include <stddef.h>

#include "kvm_blood.h"
#include "kvm_settings.h"

const kvm_panel_t *kvm_panel_selected(void)
{
    static kvm_panel_t s_cur;
    uint16_t spec[4] = {0};
    kvm_blood_panel_spec(kvm_setting_int("disp_type"), spec, 4);
    s_cur.drv = (uint8_t)spec[0];
    s_cur.w = spec[1];
    s_cur.h = spec[2];
    s_cur.extra_col = (uint8_t)spec[3];
    return &s_cur;
}
