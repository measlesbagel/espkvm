/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Device profiles: settings of their own for each attached device.
 *
 * Default is the settings as they always were, in the same NVS keys; it cannot
 * be deleted. A profile of one's own keeps only the values it changes, and only
 * for KVM_SF_PROFILE keys, in its own namespace. While it is active, reads see
 * its values over Default's and writes to those keys go to it. A device that
 * never made a profile behaves as before profiles existed.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "esp_err.h"
#include "kvm_blood.h"
#include "profile_match.h"

#ifdef __cplusplus
extern "C" {
#endif

#define KVM_PROFILE_DEFAULT 0
/** Profiles of one's own, ids 1..KVM_PROFILES_MAX. */
#define KVM_PROFILES_MAX 8

static inline const uint8_t *kvm_prof_cstr_(const char *s, size_t *out_len)
{
    static const uint8_t empty[1] = {0};
    if (!s || !s[0]) {
        *out_len = 0u;
        return empty;
    }
    *out_len = strlen(s);
    return (const uint8_t *)s;
}

static inline esp_err_t kvm_prof_map_err_(int32_t rc)
{
    if (rc == 0x10d) {
        return ESP_ERR_NOT_ALLOWED;
    }
    return (esp_err_t)rc;
}

static inline uint8_t kvm_profiles_active(void)
{
    return kvm_blood_prof_svc_active();
}

/** The active profile's name into @p out ("Default" for Default). */
static inline void kvm_profiles_active_name(char *out, size_t cap)
{
    if (!out || cap == 0u) {
        return;
    }
    (void)kvm_blood_prof_svc_active_name((uint8_t *)out, cap);
}

/** Whether the active profile was chosen by hand rather than by the device. */
static inline bool kvm_profiles_manual(void)
{
    return kvm_blood_prof_svc_manual();
}

/**
 * malloc'd JSON: the profiles, the active one, the presets, and the console's
 * questions ("welcome", "suggest"). Caller frees.
 */
static inline char *kvm_profiles_json(void)
{
    return (char *)(uintptr_t)kvm_blood_prof_svc_json_alloc();
}

/**
 * Make a profile from {"name", "from", "match", "set", "select"}. "from" is
 * "current" (the active profile's own values, the default), "empty" or a
 * preset id; "set" adds values of its own over that.
 * "select" (default true) makes it active.
 * @param reboot  set when a value that needs a restart moved
 */
static inline esp_err_t kvm_profiles_create(const char *json, uint8_t *id, bool *reboot, char *err,
                                            size_t err_len)
{
    size_t jlen = 0u;
    const uint8_t *jp = kvm_prof_cstr_(json, &jlen);
    uint8_t id_val = id ? *id : 0u;
    uint8_t rb = 0u;
    uint8_t err_dummy = 0u;
    uint8_t *err_p = (err && err_len > 0u) ? (uint8_t *)err : &err_dummy;
    size_t err_n = (err && err_len > 0u) ? err_len : 0u;
    int32_t rc = kvm_blood_prof_svc_create(jp, jlen, &id_val, 1u, &rb, 1u, err_p, err_n);
    if (id) {
        *id = id_val;
    }
    if (reboot) {
        *reboot = rb != 0u;
    }
    return kvm_prof_map_err_(rc);
}

/**
 * Change a profile with {"id", "name", "match", "set", "unset"}: "set" merges
 * values in (null drops one), "unset" is a list of keys to take from Default.
 */
static inline esp_err_t kvm_profiles_update(const char *json, bool *reboot, char *err,
                                            size_t err_len)
{
    size_t jlen = 0u;
    const uint8_t *jp = kvm_prof_cstr_(json, &jlen);
    uint8_t rb = 0u;
    uint8_t err_dummy = 0u;
    uint8_t *err_p = (err && err_len > 0u) ? (uint8_t *)err : &err_dummy;
    size_t err_n = (err && err_len > 0u) ? err_len : 0u;
    int32_t rc = kvm_blood_prof_svc_update(jp, jlen, &rb, 1u, err_p, err_n);
    if (reboot) {
        *reboot = rb != 0u;
    }
    return kvm_prof_map_err_(rc);
}

/** ESP_ERR_NOT_ALLOWED for Default. The active one gives way to Default. */
static inline esp_err_t kvm_profiles_delete(uint8_t id, bool *reboot)
{
    uint8_t rb = 0u;
    int32_t rc = kvm_blood_prof_svc_delete(id, &rb, 1u);
    if (reboot) {
        *reboot = rb != 0u;
    }
    return kvm_prof_map_err_(rc);
}

static inline esp_err_t kvm_profiles_select(uint8_t id, bool manual, bool *reboot)
{
    uint8_t rb = 0u;
    int32_t rc = kvm_blood_prof_svc_select(id, manual, &rb, 1u);
    if (reboot) {
        *reboot = rb != 0u;
    }
    return kvm_prof_map_err_(rc);
}

/** The profile whose rule fits @p seen best, or KVM_PROFILE_DEFAULT. */
static inline uint8_t kvm_profiles_pick(const kvm_prof_seen_t *seen)
{
    size_t cn_len = 0u, cv_len = 0u, uo_len = 0u;
    const uint8_t *cn = kvm_prof_cstr_(seen ? seen->cec_name : NULL, &cn_len);
    const uint8_t *cv = kvm_prof_cstr_(seen ? seen->cec_vendor : NULL, &cv_len);
    const uint8_t *uo = kvm_prof_cstr_(seen ? seen->usb_os : NULL, &uo_len);
    return kvm_blood_prof_svc_pick(cn, cn_len, cv, cv_len, uo, uo_len);
}

/**
 * The first password is set: the console asks once which devices this one
 * will see ("welcome" in the JSON) and makes profiles for them.
 */
static inline void kvm_profiles_welcome(void)
{
    kvm_blood_prof_svc_welcome();
}

/**
 * The console's questions, answered: {"welcome": true} ends the first-run one,
 * {"tour": "<version>"} the overview of features, closed on that firmware
 * version ("tourSeen" in the JSON, "" when never),
 * {"preset": id} stops "suggest" offering that preset again.
 */
static inline esp_err_t kvm_profiles_dismiss(const char *json, char *err, size_t err_len)
{
    size_t jlen = 0u;
    const uint8_t *jp = kvm_prof_cstr_(json, &jlen);
    uint8_t err_dummy = 0u;
    uint8_t *err_p = (err && err_len > 0u) ? (uint8_t *)err : &err_dummy;
    size_t err_n = (err && err_len > 0u) ? err_len : 0u;
    return kvm_prof_map_err_(kvm_blood_prof_svc_dismiss(jp, jlen, err_p, err_n));
}

/** Whether any profile of one's own exists. */
static inline bool kvm_profiles_any(void)
{
    return kvm_blood_prof_svc_any();
}

/**
 * Whether Default leaves the USB network no room (the old BIOS keyboard or a
 * pad-only gamepad): then turning the network on is refused, and "Default"
 * goes in @p name. Other profiles do not block it: while one with such a mode
 * is active, the network is simply left out of the USB port.
 * @return whether Default blocks it
 */
static inline bool kvm_profiles_usb_net_blocker(char *name, size_t cap)
{
    uint8_t dummy = 0u;
    uint8_t *p = (name && cap > 0u) ? (uint8_t *)name : &dummy;
    size_t n = (name && cap > 0u) ? cap : 0u;
    return kvm_blood_prof_svc_usb_net_blocker(p, n);
}

/**
 * What is attached now, @p fp its fingerprint ("" when nothing is): for GET
 * /api/v1/profiles ("seen"), and so a choice by hand holds for this device.
 */
static inline void kvm_profiles_note_seen(const kvm_prof_seen_t *seen, const char *fp)
{
    size_t cn_len = 0u, cv_len = 0u, uo_len = 0u, fp_len = 0u;
    const uint8_t *cn = kvm_prof_cstr_(seen ? seen->cec_name : NULL, &cn_len);
    const uint8_t *cv = kvm_prof_cstr_(seen ? seen->cec_vendor : NULL, &cv_len);
    const uint8_t *uo = kvm_prof_cstr_(seen ? seen->usb_os : NULL, &uo_len);
    const uint8_t *fp_p = kvm_prof_cstr_(fp, &fp_len);
    kvm_blood_prof_svc_note_seen(cn, cn_len, cv, cv_len, uo, uo_len, fp_p, fp_len);
}

/**
 * A device has settled, @p fp being its fingerprint. When it differs from the
 * last one acted on, the choice by hand ends and the best profile is selected.
 * The same device again gets the best profile too, unless one was picked by hand.
 * @return whether the active profile changed
 */
static inline bool kvm_profiles_device_settled(const kvm_prof_seen_t *seen, const char *fp)
{
    size_t cn_len = 0u, cv_len = 0u, uo_len = 0u, fp_len = 0u;
    const uint8_t *cn = kvm_prof_cstr_(seen ? seen->cec_name : NULL, &cn_len);
    const uint8_t *cv = kvm_prof_cstr_(seen ? seen->cec_vendor : NULL, &cv_len);
    const uint8_t *uo = kvm_prof_cstr_(seen ? seen->usb_os : NULL, &uo_len);
    const uint8_t *fp_p = kvm_prof_cstr_(fp, &fp_len);
    return kvm_blood_prof_svc_device_settled(cn, cn_len, cv, cv_len, uo, uo_len, fp_p, fp_len);
}

/**
 * May the device restart by itself to apply a profile? Counts the restarts in
 * a row and refuses the third, so two profiles that keep choosing each other
 * cannot restart it forever. kvm_profiles_uptime_ok() resets the count.
 */
static inline bool kvm_profiles_restart_allowed(void)
{
    return kvm_blood_prof_svc_restart_allowed();
}

static inline void kvm_profiles_uptime_ok(void)
{
    kvm_blood_prof_svc_uptime_ok();
}

#ifdef __cplusplus
}
#endif
