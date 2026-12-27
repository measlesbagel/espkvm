/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C adapter preserving `pin_conflict.h` while delegating bus-role
 * classification and conflict resolution to Blood (`blood/kvm_core/pin_conflict.blood`).
 */
#include "pin_conflict.h"

#include "kvm_blood.h"

#include <stdlib.h>
#include <string.h>

enum {
    PIN_FLAG_CHANGING = 1u,
    PIN_FLAG_FIXED_HELD = 2u,
    PIN_FLAG_BUS_SHIFT = 2u,
    PIN_CONFLICT_FIXED = 1,
    PIN_CONFLICT_SETTING = 2,
    PIN_STACK_CAP = 64,
};

bool kvm_pin_conflict_find(const kvm_pin_claim_t *claims, size_t count,
                           const char *(*held_by)(int gpio), kvm_pin_conflict_t *out)
{
    if (!claims || !out || count == 0) {
        return false;
    }

    int32_t stack_gpios[PIN_STACK_CAP];
    uint8_t stack_flags[PIN_STACK_CAP];
    const char *stack_held[PIN_STACK_CAP];

    int32_t *gpios = stack_gpios;
    uint8_t *flags = stack_flags;
    const char **held = stack_held;
    bool heap_used = false;

    if (count > PIN_STACK_CAP) {
        gpios = malloc(count * sizeof(*gpios));
        flags = malloc(count * sizeof(*flags));
        held = malloc(count * sizeof(*held));
        if (!gpios || !flags || !held) {
            free(gpios);
            free(flags);
            free(held);
            return false;
        }
        heap_used = true;
    }

    for (size_t i = 0; i < count; i++) {
        gpios[i] = (int32_t)claims[i].gpio;
        const char *use = (held_by && claims[i].changing && claims[i].gpio >= 0)
                              ? held_by(claims[i].gpio)
                              : NULL;
        held[i] = use;
        uint8_t role = 0;
        if (claims[i].key) {
            role = kvm_blood_pin_bus_role((const uint8_t *)claims[i].key, strlen(claims[i].key));
        }
        uint8_t f = (uint8_t)(role << PIN_FLAG_BUS_SHIFT);
        if (claims[i].changing) {
            f |= PIN_FLAG_CHANGING;
        }
        if (use) {
            f |= PIN_FLAG_FIXED_HELD;
        }
        flags[i] = f;
    }

    int32_t result[3] = {0, -1, -1};
    bool found = kvm_blood_pin_conflict_find(gpios, count, flags, count, result, 3);
    if (found && result[1] >= 0 && (size_t)result[1] < count) {
        const size_t mine = (size_t)result[1];
        out->gpio = claims[mine].gpio;
        out->key = claims[mine].key;
        if (result[0] == PIN_CONFLICT_FIXED) {
            out->other = NULL;
            out->held_by = held[mine];
        } else if (result[0] == PIN_CONFLICT_SETTING && result[2] >= 0 &&
                   (size_t)result[2] < count) {
            out->other = claims[(size_t)result[2]].key;
            out->held_by = NULL;
        } else {
            found = false;
        }
    } else {
        found = false;
    }

    if (heap_used) {
        free(gpios);
        free(flags);
        free(held);
    }
    return found;
}
