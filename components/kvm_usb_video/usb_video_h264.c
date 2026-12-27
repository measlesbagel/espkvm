/* SPDX-License-Identifier: Apache-2.0 */
/* Thin C adapter delegating H.264 Annex-B RBSP/SPS/AU validation to pure Blood. */
#include "usb_video_h264.h"

#include "kvm_blood.h"

bool usb_video_h264_access_unit(const uint8_t *data, size_t len, uint32_t flags,
                                uint32_t max_width, uint32_t max_height)
{
    static const uint8_t empty = 0;
    return kvm_blood_usbv_h264_access_unit(data ? data : &empty, len, flags, max_width, max_height);
}
