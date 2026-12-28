/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Which device profile fits the attached device. Plain C over strings, so it
 * runs in the host tests.
 */
#pragma once

#include "kvm_blood.h"

#include <stddef.h>
#include <stdint.h>
#include <string.h>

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

static inline const uint8_t *kvm_prof_str_bytes_(const char *s, size_t *len)
{
    if (!s || !s[0]) {
        *len = 0;
        return NULL;
    }
    *len = strlen(s);
    return (const uint8_t *)s;
}

/**
 * How well @p r fits @p s: -1 when it does not, else 2 for the CEC part plus 1
 * for the USB part. The CEC part fits when the name or the vendor does. An
 * empty rule fits nothing.
 */
static inline int kvm_prof_rule_score(const kvm_prof_rule_t *r, const kvm_prof_seen_t *s)
{
    size_t rn_len = 0, rv_len = 0, ro_len = 0;
    size_t sn_len = 0, sv_len = 0, so_len = 0;
    const uint8_t *rn = kvm_prof_str_bytes_(r ? r->cec_name : NULL, &rn_len);
    const uint8_t *rv = kvm_prof_str_bytes_(r ? r->cec_vendor : NULL, &rv_len);
    const uint8_t *ro = kvm_prof_str_bytes_(r ? r->usb_os : NULL, &ro_len);
    const uint8_t *sn = kvm_prof_str_bytes_(s ? s->cec_name : NULL, &sn_len);
    const uint8_t *sv = kvm_prof_str_bytes_(s ? s->cec_vendor : NULL, &sv_len);
    const uint8_t *so = kvm_prof_str_bytes_(s ? s->usb_os : NULL, &so_len);
    return (int)kvm_blood_prof_rule_score(rn, rn_len, rv, rv_len, ro, ro_len, sn, sn_len, sv,
                                          sv_len, so, so_len);
}

/** The index of the best rule, the first of equals; -1 when none fits. */
static inline int kvm_prof_pick(const kvm_prof_rule_t *rules, size_t n, const kvm_prof_seen_t *s)
{
    int best = -1, best_score = -1;
    for (size_t i = 0; i < n; i++) {
        int sc = kvm_prof_rule_score(&rules[i], s);
        if (sc > best_score) {
            best = (int)i;
            best_score = sc;
        }
    }
    return best;
}
