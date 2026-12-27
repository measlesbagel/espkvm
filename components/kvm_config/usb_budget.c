/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C adapter preserving `usb_budget.h` while delegating all endpoint/FIFO
 * math and trimming logic to Blood (`blood/usb_budget.blood` via `kvm_blood.h`).
 */
#include "usb_budget.h"

#include "kvm_blood.h"

#include <stddef.h>

static const char *const k_names[KVM_USB_FN_COUNT] = {
    [KVM_USB_FN_KEYBOARD] = "keyboard",
    [KVM_USB_FN_POINTER] = "mouse",
    [KVM_USB_FN_REL_MOUSE] = "relative mouse",
    [KVM_USB_FN_PAD] = "gamepad",
    [KVM_USB_FN_MSC] = "virtual media",
    [KVM_USB_FN_SERIAL] = "serial port",
    [KVM_USB_FN_SPEAKER] = "speaker",
    [KVM_USB_FN_VIDEO] = "USB screen sharing",
    [KVM_USB_FN_NET] = "USB network",
};

const char *kvm_usb_fn_name(kvm_usb_fn_t fn)
{
    return fn < KVM_USB_FN_COUNT ? k_names[fn] : "?";
}

void kvm_usb_fn_eps(kvm_usb_fn_t fn, int *in, int *out)
{
    if (in) {
        *in = (int)kvm_blood_usb_fn_in_eps((uint32_t)fn);
    }
    if (out) {
        *out = (int)kvm_blood_usb_fn_out_eps((uint32_t)fn);
    }
}

void kvm_usb_budget(uint32_t fns, bool high_speed, kvm_usb_budget_t *out)
{
    int32_t fields[4] = {0, 0, 0, 0};
    bool fits = kvm_blood_usb_budget(fns, high_speed, fields, 4);
    if (out) {
        out->in_used = (int)fields[0];
        out->in_max = (int)fields[1];
        out->fifo_used = (int)fields[2];
        out->fifo_max = (int)fields[3];
        out->fits = fits;
    }
}

bool kvm_usb_net_fits(int legacy, int pad)
{
    return kvm_blood_usb_net_fits((int32_t)legacy, (int32_t)pad);
}

uint32_t kvm_usb_fns_from_settings(int legacy, int pad, int msc, int serial, int speaker,
                                   bool video, int net, int rel)
{
    return kvm_blood_usb_fns_from_settings((int32_t)legacy, (int32_t)pad, (int32_t)msc,
                                           (int32_t)serial, (int32_t)speaker, video,
                                           (int32_t)net, (int32_t)rel);
}

uint32_t kvm_usb_budget_trim(uint32_t fns, bool high_speed, uint32_t *dropped)
{
    uint32_t gone = 0;
    uint32_t left = kvm_blood_usb_budget_trim(fns, high_speed, &gone, 1);
    if (dropped) {
        *dropped = gone;
    }
    return left;
}
