/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Schema-driven settings, persisted in NVS and backed by Blood
 * (`blood/kvm_core/settings_table.blood` + `blood/kvm_fw/settings_mod.blood`).
 *
 * Every setting is declared once in `settings_table.blood` with its type,
 * range, default, owning section and required capability. The REST API serves
 * that schema verbatim, so the settings panel in the browser renders itself
 * and a new setting needs no UI work - only a table row.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "esp_err.h"
#include "kvm_blood.h"
#include "kvm_caps.h"

#if defined(__has_include)
#if __has_include("sdkconfig.h")
#include "sdkconfig.h"
#endif
#elif defined(ESP_PLATFORM)
#include "sdkconfig.h"
#endif

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    KVM_VT_BOOL,
    KVM_VT_INT,
    KVM_VT_ENUM,
    KVM_VT_STR,
} kvm_val_type_t;

enum {
    KVM_SF_REBOOT = 1u << 0, /**< takes effect only after a restart */
    KVM_SF_SECRET = 1u << 1, /**< never serialise the value (passwords) */
    KVM_SF_PIN = 1u << 2,    /**< an INT that is a GPIO number: the console renders it
                                 as a pin picker (free GPIOs + "None"), and it feeds the
                                 pin map. -1 means unassigned. */
    KVM_SF_PROFILE = 1u << 3, /**< a device profile may hold its own value (kvm_profiles.h) */
    KVM_SF_SHOW_NE = 1u << 4, /**< shown while setting[visible_key] is NOT visible_val */
    KVM_SF_SHOW_IN = 1u << 5, /**< visible_val is a bit mask: shown while bit
                                 setting[visible_key] is set in it (with SHOW_NE: clear) */
    KVM_SF_MASK = 1u << 6,    /**< an INT that is a set of bits, one per entry of
                                 @p choices (bit 0 first). The console draws the
                                 mask settings of one group as a table: a row per
                                 bit, a column per setting. */
    KVM_SF_ASCII = 1u << 7,   /**< a STR of printable ASCII only (0x20-0x7e) */
    KVM_SF_LINES = 1u << 8,   /**< a STR of several lines: the console shows a text box */
};

typedef struct {
    const char *key;     /**< NVS key, <= 15 chars, also the JSON field name */
    const char *section; /**< groups settings into UI tabs */
    /** A heading within the section, for the console to gather rows under.
     *  NULL puts the setting above the first heading. */
    const char *group;
    const char *title;
    const char *help;
    kvm_val_type_t type;
    int32_t min;
    int32_t max;
    int32_t def;                /**< default for BOOL/INT/ENUM (enum: index) */
    const char *const *choices; /**< ENUM: @p max + 1 entries. KVM_SF_MASK: one per bit */
    const char *def_str;        /**< STR only */
    uint16_t max_len;           /**< STR only, excluding the terminator */
    int8_t requires_cap;        /**< kvm_cap_t, or -1 when always applicable */
    uint16_t flags;             /**< KVM_SF_* */
    const char *visible_key;    /**< when non-NULL, the console shows this setting only
                                     while setting[visible_key] equals @p visible_val
                                     (or differs from it, with KVM_SF_SHOW_NE), and only
                                     while that setting is shown itself */
    int32_t visible_val;
    const char *const *labels;  /**< ENUM or KVM_SF_MASK, optional: what the console shows
                                     for each choice; @p choices stay the names the API takes */
    const char *unit;           /**< INT only, optional: shown after the number ("ms") */
} kvm_setting_t;

typedef struct {
    const char *id;    /**< matches kvm_setting_t::section */
    const char *title; /**< what the tab says */
    const char *blurb; /**< one line under the title, or NULL */
} kvm_section_t;

/** Called after a value changed and was persisted. @p key is never NULL. */
typedef void (*kvm_settings_cb_t)(const char *key, void *user);

#define KVM_INSTALL_ID_LEN 32

/** Room for any refusal kvm_settings_apply_json and the profile calls give:
 *  an @p err buffer this size gets the message whole. */
#define KVM_SETTINGS_ERR_LEN 192

/* Defined as thin C forwarders in kvm_blood_rt.c (referenced by Blood SysDeps). */
int32_t kvm_setting_int(const char *key);
bool kvm_setting_bool(const char *key);
/** @return the stored string, never NULL; valid for the lifetime of the process. */
const char *kvm_setting_str(const char *key);
/* A KVM_SF_PROFILE key is written to the active profile unless that is Default. */
esp_err_t kvm_setting_set_int(const char *key, int32_t value);

/** Load every setting from NVS, filling in defaults for missing keys. */
static inline esp_err_t kvm_settings_init(void)
{
    /* Order must match blood/kvm_core/settings_table.blood. */
    int32_t kcfg_ints[11];
#ifdef CONFIG_KVM_JPEG_QUALITY
    kcfg_ints[0] = CONFIG_KVM_JPEG_QUALITY;
#else
    kcfg_ints[0] = 60;
#endif
#if defined(CONFIG_KVM_ENABLE_USB_NET) && CONFIG_KVM_ENABLE_USB_NET
    kcfg_ints[1] = 1;
#else
    kcfg_ints[1] = 0;
#endif
#ifdef CONFIG_KVM_BTN_COUNT
    kcfg_ints[2] = CONFIG_KVM_BTN_COUNT;
#else
    kcfg_ints[2] = 4;
#endif
#if defined(CONFIG_KVM_BTN1_FIXED) && CONFIG_KVM_BTN1_FIXED
    kcfg_ints[3] = 1;
#else
    kcfg_ints[3] = 0;
#endif
#if defined(CONFIG_KVM_BTN2_FIXED) && CONFIG_KVM_BTN2_FIXED
    kcfg_ints[4] = 1;
#else
    kcfg_ints[4] = 0;
#endif
#ifdef CONFIG_KVM_BTN_GPIO_DEFAULT
    kcfg_ints[5] = CONFIG_KVM_BTN_GPIO_DEFAULT;
#else
    kcfg_ints[5] = -1;
#endif
#ifdef CONFIG_KVM_BTN_PRESS_DEFAULT
    kcfg_ints[6] = CONFIG_KVM_BTN_PRESS_DEFAULT;
#else
    kcfg_ints[6] = 0;
#endif
#ifdef CONFIG_KVM_BTN_HOLD_DEFAULT
    kcfg_ints[7] = CONFIG_KVM_BTN_HOLD_DEFAULT;
#else
    kcfg_ints[7] = 0;
#endif
#ifdef CONFIG_KVM_BTN2_GPIO_DEFAULT
    kcfg_ints[8] = CONFIG_KVM_BTN2_GPIO_DEFAULT;
#else
    kcfg_ints[8] = -1;
#endif
#ifdef CONFIG_KVM_BTN2_PRESS_DEFAULT
    kcfg_ints[9] = CONFIG_KVM_BTN2_PRESS_DEFAULT;
#else
    kcfg_ints[9] = 0;
#endif
#ifdef CONFIG_KVM_BTN2_HOLD_DEFAULT
    kcfg_ints[10] = CONFIG_KVM_BTN2_HOLD_DEFAULT;
#else
    kcfg_ints[10] = 0;
#endif

#ifdef CONFIG_KVM_MDNS_HOSTNAME
    const char *hostname = CONFIG_KVM_MDNS_HOSTNAME;
#else
    const char *hostname = "espkvm";
#endif
#ifdef CONFIG_KVM_UPDATE_URL
    const char *upd_url = CONFIG_KVM_UPDATE_URL;
#else
    const char *upd_url = "https://fw.espkvm.io/";
#endif
#ifdef CONFIG_KVM_BTN1_NAME
    const char *btn1_name = CONFIG_KVM_BTN1_NAME;
#else
    const char *btn1_name = "Button 1";
#endif
#ifdef CONFIG_KVM_BTN2_NAME
    const char *btn2_name = CONFIG_KVM_BTN2_NAME;
#else
    const char *btn2_name = "Button 2";
#endif

    return (esp_err_t)kvm_blood_cfg_svc_init(
        kcfg_ints, 11u, (const uint8_t *)hostname, strlen(hostname), (const uint8_t *)upd_url,
        strlen(upd_url), (const uint8_t *)btn1_name, strlen(btn1_name), (const uint8_t *)btn2_name,
        strlen(btn2_name));
}

/**
 * The key of the pin setting in use that holds @p gpio, or NULL when none does.
 */
static inline const char *kvm_settings_pin_user(int gpio)
{
    const uint64_t p = kvm_blood_cfg_pin_user_ptr((int32_t)gpio);
    return p ? (const char *)(uintptr_t)p : NULL;
}

static inline esp_err_t kvm_setting_set_str(const char *key, const char *value)
{
    if (!key || !value) {
        return ESP_ERR_INVALID_STATE;
    }
    return (esp_err_t)kvm_blood_cfg_set_str((const uint8_t *)key, strlen(key),
                                            (const uint8_t *)value, strlen(value));
}

/**
 * This install's id: 128 random bits as hex, made on first use and kept in NVS.
 */
static inline void kvm_install_id(char out[KVM_INSTALL_ID_LEN + 1])
{
    if (!out) {
        return;
    }
    (void)kvm_blood_cfg_install_id((uint8_t *)out, KVM_INSTALL_ID_LEN + 1u);
}

/** Restore every setting to its declared default and erase the NVS namespace,
 *  the profiles with it. The install id is kept. */
static inline esp_err_t kvm_settings_reset(void)
{
    return (esp_err_t)kvm_blood_cfg_reset();
}

static inline esp_err_t kvm_settings_subscribe(kvm_settings_cb_t cb, void *user)
{
    return (esp_err_t)kvm_blood_cfg_subscribe((uint64_t)(uintptr_t)cb, (uint64_t)(uintptr_t)user);
}

/**
 * Says whether a network change on trial would turn the USB network back on
 * if it is undone (kvm_net_guard.h). NULL: never (falls back to net_snap).
 */
static inline void kvm_settings_usb_net_trial(bool (*restores_usb_net)(void))
{
    kvm_blood_cfg_usb_net_trial((uint64_t)(uintptr_t)restores_usb_net);
}

/** malloc'd JSON; caller frees. Schema is static, values reflect current state. */
static inline char *kvm_settings_schema_json(void)
{
    return (char *)(uintptr_t)kvm_blood_cfg_schema_json_alloc();
}

static inline char *kvm_settings_values_json(void)
{
    return (char *)(uintptr_t)kvm_blood_cfg_values_json_alloc(true);
}

/** The values Default holds, under whatever profile is active. */
static inline char *kvm_settings_default_values_json(void)
{
    return (char *)(uintptr_t)kvm_blood_cfg_values_json_alloc(false);
}

/**
 * Apply a flat JSON object of key/value pairs. All-or-nothing: the request is
 * validated in full before anything is written.
 * @param err  buffer for a human-readable rejection message
 */
static inline esp_err_t kvm_settings_apply_json(const char *json, char *err, size_t err_len)
{
    if (err && err_len) {
        err[0] = '\0';
    }
    if (!json) {
        return ESP_ERR_INVALID_ARG;
    }
    uint8_t dummy = 0;
    return (esp_err_t)kvm_blood_cfg_apply_json((const uint8_t *)json, strlen(json),
                                               err ? (uint8_t *)err : &dummy,
                                               err ? err_len : 0u);
}

#ifdef __cplusplus
}
#endif
