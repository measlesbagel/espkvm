/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include "kvm_blood.h"

/** Start picking the device profile from the attached device. After CEC and USB. */
static inline void profile_auto_start(void)
{
    kvm_blood_profile_auto_start();
}
