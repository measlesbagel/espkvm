/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Which device profile fits the attached device. Plain C over strings, so it
 * runs in the host tests.
 */
#pragma once


/* What a profile's rule asks for. "" means "any". */
typedef struct {
    const char *cec_name;   /**< start of the CEC name, any case ("Steam Deck") */
    const char *cec_vendor; /**< CEC vendor id, six hex digits ("0009bf") */
    const char *usb_os;     /**< the OS guessed from USB ("linux") */
} kvm_prof_rule_t;

/* What is attached now. "" when not known. */
typedef struct {
    const char *cec_name;
    const char *cec_vendor;
    const char *usb_os;
} kvm_prof_seen_t;

