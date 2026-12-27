/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "tg_chats.h"

#include <string.h>

#include "kvm_blood.h"

int tg_chats_from_updates(const char *json, char *out, size_t cap, int max_chats)
{
    if (!json || !out) {
        return -1;
    }
    return kvm_blood_tg_chats_from_updates(
        (const uint8_t *)json, strlen(json), (uint8_t *)out, cap, max_chats);
}

bool tg_bot_username(const char *json, char *out, size_t cap)
{
    if (!out || !cap) {
        return false;
    }
    if (!json) {
        out[0] = '\0';
        return false;
    }
    return kvm_blood_tg_bot_username((const uint8_t *)json, strlen(json), (uint8_t *)out, cap);
}
