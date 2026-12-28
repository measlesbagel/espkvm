/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Two things on one pin.
 *
 * Several settings are GPIO numbers the operator picks: the three ATX signals,
 * the round LCD's five. Nothing used to notice when two of them named the same
 * pin, and the result is never an error message - it is a panel that stays
 * dark, or a target that resets when the power LED is read. Worse, the pins the
 * board's own hardware holds were offered too.
 *
 * The rule is a set comparison over a handful of small structs, so it lives
 * here on its own and is tested on a host with no device and no ESP-IDF.
 */
#pragma once

#include "kvm_blood.h"

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#ifdef __cplusplus
extern "C" {
#endif

/** One setting's claim on a pin. */
typedef struct {
    const char *key; /**< the setting's key, for the message */
    int gpio;        /**< the pin it would hold; negative means unassigned */
    /**
     * Whether this request is what sets the pin.
     *
     * Only a claim the operator is making right now can be refused. A device
     * that already has two settings on one pin - set before this check existed,
     * or by an older firmware - must still be able to change anything else,
     * including the setting that would fix it.
     */
    bool changing;
} kvm_pin_claim_t;

/** What was found. Only filled in when there is a conflict. */
typedef struct {
    int gpio;            /**< the pin two things want */
    const char *key;     /**< the claim being made now */
    const char *other;   /**< the setting already on that pin, or NULL */
    const char *held_by; /**< the fixed peripheral holding it, or NULL */
} kvm_pin_conflict_t;

/**
 * Look for a pin claimed twice.
 *
 * @param claims   every pin setting's resulting value, applied request included
 * @param count    how many
 * @param held_by  maps a GPIO to the fixed peripheral holding it, or NULL when
 *                 nothing does; pass NULL to skip that half of the check
 * @param[out] out filled in when this returns true
 * @return true when a claim being made now collides with fixed hardware or with
 *         another setting
 */
static inline bool kvm_pin_conflict_find(const kvm_pin_claim_t *claims, size_t count,
                                         const char *(*held_by)(int gpio), kvm_pin_conflict_t *out)
{
    enum {
        KVM_PIN_FLAG_CHANGING = 1u,
        KVM_PIN_FLAG_FIXED_HELD = 2u,
        KVM_PIN_FLAG_BUS_SHIFT = 2u,
        KVM_PIN_CONFLICT_FIXED = 1,
        KVM_PIN_CONFLICT_SETTING = 2,
        KVM_PIN_STACK_CAP = 64,
    };

    if (!claims || !out || count == 0) {
        return false;
    }

    int32_t stack_gpios[KVM_PIN_STACK_CAP];
    uint8_t stack_flags[KVM_PIN_STACK_CAP];
    const char *stack_held[KVM_PIN_STACK_CAP];

    int32_t *gpios = stack_gpios;
    uint8_t *flags = stack_flags;
    const char **held = stack_held;
    bool heap_used = false;

    if (count > KVM_PIN_STACK_CAP) {
        gpios = (int32_t *)malloc(count * sizeof(*gpios));
        flags = (uint8_t *)malloc(count * sizeof(*flags));
        held = (const char **)malloc(count * sizeof(*held));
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
        uint8_t f = (uint8_t)(role << KVM_PIN_FLAG_BUS_SHIFT);
        if (claims[i].changing) {
            f |= KVM_PIN_FLAG_CHANGING;
        }
        if (use) {
            f |= KVM_PIN_FLAG_FIXED_HELD;
        }
        flags[i] = f;
    }

    int32_t result[3] = {0, -1, -1};
    bool found = kvm_blood_pin_conflict_find(gpios, count, flags, count, result, 3);
    if (found && result[1] >= 0 && (size_t)result[1] < count) {
        const size_t mine = (size_t)result[1];
        out->gpio = claims[mine].gpio;
        out->key = claims[mine].key;
        if (result[0] == KVM_PIN_CONFLICT_FIXED) {
            out->other = NULL;
            out->held_by = held[mine];
        } else if (result[0] == KVM_PIN_CONFLICT_SETTING && result[2] >= 0 &&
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

#ifdef __cplusplus
}
#endif
