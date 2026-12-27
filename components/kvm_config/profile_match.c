/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C adapter preserving `profile_match.h` while delegating rule scoring to
 * Blood (`blood/kvm_core/profile_match.blood`).
 */
#include "profile_match.h"

#include "kvm_blood.h"

#include <string.h>

static const uint8_t *str_bytes(const char *s, size_t *len)
{
    if (!s || !s[0]) {
        *len = 0;
        return NULL;
    }
    *len = strlen(s);
    return (const uint8_t *)s;
}

int kvm_prof_rule_score(const kvm_prof_rule_t *r, const kvm_prof_seen_t *s)
{
    size_t rn_len = 0, rv_len = 0, ro_len = 0;
    size_t sn_len = 0, sv_len = 0, so_len = 0;
    const uint8_t *rn = str_bytes(r ? r->cec_name : NULL, &rn_len);
    const uint8_t *rv = str_bytes(r ? r->cec_vendor : NULL, &rv_len);
    const uint8_t *ro = str_bytes(r ? r->usb_os : NULL, &ro_len);
    const uint8_t *sn = str_bytes(s ? s->cec_name : NULL, &sn_len);
    const uint8_t *sv = str_bytes(s ? s->cec_vendor : NULL, &sv_len);
    const uint8_t *so = str_bytes(s ? s->usb_os : NULL, &so_len);
    return (int)kvm_blood_prof_rule_score(rn, rn_len, rv, rv_len, ro, ro_len, sn, sn_len, sv,
                                          sv_len, so, so_len);
}

int kvm_prof_pick(const kvm_prof_rule_t *rules, size_t n, const kvm_prof_seen_t *s)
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
