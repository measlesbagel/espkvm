/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "usb_video_info.h"

#include <string.h>

#include "cJSON.h"
#include "kvm_blood.h"

/* Bound cJSON's stack depth and node count in pure Blood before passing host input. */
static bool bounded_info_json(const uint8_t *bytes, size_t size)
{
    static const uint8_t empty = 0;
    return kvm_blood_usbv_bounded_info_json(bytes ? bytes : &empty, size, INFO_SIZE_MAX,
                                            DISPLAY_COUNT_MAX + 8);
}

bool usb_video_parse_displays(uint8_t *payload, size_t payload_size, size_t *packed_size)
{
    if (!bounded_info_json(payload, payload_size)) {
        return false;
    }
    payload[payload_size] = 0;
    cJSON *info = cJSON_ParseWithLengthOpts((const char *)payload, payload_size + 1, NULL, true);
    const cJSON *displays = cJSON_GetObjectItemCaseSensitive(info, "displays");
    if (!cJSON_IsArray(displays) || cJSON_GetArraySize(displays) > DISPLAY_COUNT_MAX) {
        cJSON_Delete(info);
        return false;
    }
    const cJSON *display;
    size_t size = 0;
    cJSON_ArrayForEach(display, displays) {
        const char *name = cJSON_GetStringValue(display);
        const size_t len = name ? strlen(name) : 0;
        if (!len || len > DISPLAY_NAME_MAX) {
            cJSON_Delete(info);
            return false;
        }
        payload[size] = len;
        payload[size + 1] = len >> 8;
        memcpy(payload + size + 2, name, len);
        size += len + 2;
    }
    cJSON_Delete(info);
    *packed_size = size;
    return true;
}
