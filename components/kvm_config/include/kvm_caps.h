/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Capability registry.
 *
 * A capability is "active" only when all three are true:
 *   compiled  - built into this firmware (Kconfig KVM_ENABLE_*)
 *   available - the hardware probe at boot succeeded
 *   enabled   - the user has not switched it off in the settings
 *
 * When a capability is unavailable it carries a human-readable reason, so the
 * web UI can show a disabled control that explains itself instead of a button
 * that silently does nothing.
 */
#pragma once

#include <stdbool.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef enum {
    KVM_CAP_VIDEO,   /**< TC358743 responds on I2C and the CSI path is up */
    KVM_CAP_MJPEG,   /**< hardware JPEG encoder usable */
    KVM_CAP_H264,    /**< hardware H.264 encoder usable */
    KVM_CAP_HID,     /**< USB device stack mounted on the target */
    KVM_CAP_MSC,     /**< virtual media: microSD present and mounted */
    KVM_CAP_ATX,     /**< ATX power control wired and configured */
    KVM_CAP_WOL,     /**< Wake-on-LAN: can send a magic packet over the network */
    KVM_CAP_AUDIO,   /**< HDMI audio over I2S */
    KVM_CAP_HTTPS,   /**< TLS + authentication */
    KVM_CAP_OTA,     /**< two OTA slots present in the partition table */
    KVM_CAP_NET_STATIC, /**< static addressing rather than DHCP */
    KVM_CAP_WG,         /**< classic WireGuard subsystem present (config editable; the
                             live connection state is reported via kvm_wg_status, so a
                             half-configured tunnel never disables its own fields) */
    KVM_CAP_TS,         /**< native Tailscale (microlink) subsystem present (config
                             editable; connection state is reported via kvm_ts_status,
                             so a missing key never disables the key field) */
    KVM_CAP_WIFI,       /**< WiFi via an onboard ESP32-C6 co-processor (esp-hosted over
                             SDIO). Compiled only where a board carries a C6; reported
                             available at runtime once the co-processor answers */
    KVM_CAP_DISPLAY,    /**< status display present: an I2C OLED that answered on the
                             shared bus, or a configured SPI LCD that came up */
    KVM_CAP_RUNBOOK,    /**< runbooks: scripted keys and screen waits run on the device */
    KVM_CAP_SCHED,      /**< scheduler: cron lines that fire actions on the device */
    KVM_CAP_NOTIFY,     /**< push notifications to Telegram / a webhook */
    KVM_CAP_CEC,        /**< HDMI-CEC: the bridge has a controller and the line answers */
    KVM_CAP_SERIAL,     /**< the target's serial console: a UART on pins picked in settings */
    KVM_CAP_NETLOG,     /**< netconsole / syslog receiver: the target's log over UDP */
    KVM_CAP_EDID,       /**< the capture bridge takes an EDID from us (a TC358743; an
                             LT6911D holds its own and cannot be told) */
    KVM_CAP_WEBRTC,     /**< H.264 to the browser over WebRTC (UDP), next to the
                             WebSocket */
    KVM_CAP_GPIO,       /**< free GPIOs come out of the box, for the add-ons wired to pins
                             (ATX, a UART, a clock module, audio); a closed box such as
                             the JetKVM Mini has none (Kconfig KVM_BOARD_NO_FREE_GPIO) */
    KVM_CAP_SPEAKER,    /**< the board's own speaker: its ES8311 codec answered on the bus */
    KVM_CAP_USB_VIDEO,  /**< the target can send USB screen video */
    KVM_CAP_LOCAL_FRAMES, /**< the active source can provide raw frames to local consumers */
    KVM_CAP_OIDC,   /**< OpenID Connect browser sign-in over HTTPS */
    KVM_CAP_COUNT,
} kvm_cap_t;

#ifdef ESP_PLATFORM
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>

#include "kvm_blood.h"
#include "sdkconfig.h"

#ifndef __cplusplus
_Static_assert(KVM_CAP_WOL == 6 && KVM_CAP_RUNBOOK == 15 && KVM_CAP_SCHED == 16 &&
                   KVM_CAP_NOTIFY == 17 && KVM_CAP_SERIAL == 19 && KVM_CAP_COUNT == 28,
               "KVM_CAP_* ordinals must match blood/kvm_fw/caps_mod.blood");
#endif

/** Reset every capability to "compiled per Kconfig, not yet probed". */
static inline void kvm_caps_init(void)
{
    uint32_t mask = 0u;
    mask |= 1u << KVM_CAP_VIDEO;
    mask |= 1u << KVM_CAP_MJPEG;
#if CONFIG_KVM_ENABLE_H264
    mask |= 1u << KVM_CAP_H264;
#endif
    mask |= 1u << KVM_CAP_HID;
#if CONFIG_KVM_ENABLE_MSC
    mask |= 1u << KVM_CAP_MSC;
#endif
    mask |= 1u << KVM_CAP_WOL;
    mask |= 1u << KVM_CAP_SERIAL;
    mask |= 1u << KVM_CAP_EDID;
#if CONFIG_KVM_ENABLE_HTTPS
    mask |= 1u << KVM_CAP_HTTPS;
#endif
    mask |= 1u << KVM_CAP_OTA;
    mask |= 1u << KVM_CAP_NET_STATIC;
    mask |= 1u << KVM_CAP_RUNBOOK;
    mask |= 1u << KVM_CAP_GPIO;
    mask |= 1u << KVM_CAP_SCHED;
    mask |= 1u << KVM_CAP_NOTIFY;
    mask |= 1u << KVM_CAP_LOCAL_FRAMES;
#if CONFIG_KVM_ENABLE_OIDC
    mask |= 1u << KVM_CAP_OIDC;
#endif
    kvm_blood_caps_init(mask);
}

/**
 * Record the outcome of a hardware probe.
 * @param reason_fmt printf format explaining why it is unavailable; pass NULL
 *                   when @p available is true.
 */
static inline void kvm_cap_report(kvm_cap_t cap, bool available, const char *reason_fmt, ...)
    __attribute__((format(printf, 3, 4)));
static inline void kvm_cap_report(kvm_cap_t cap, bool available, const char *reason_fmt, ...)
{
    if (available || !reason_fmt) {
        static const uint8_t empty[1] = {0};
        kvm_blood_caps_report((uint32_t)cap, available, empty, 0u);
        return;
    }
    char buf[96];
    va_list ap;
    va_start(ap, reason_fmt);
    int n = vsnprintf(buf, sizeof(buf), reason_fmt, ap);
    va_end(ap);
    size_t len = (n <= 0) ? 0u : ((size_t)n >= sizeof(buf) ? sizeof(buf) - 1u : (size_t)n);
    kvm_blood_caps_report((uint32_t)cap, false, (const uint8_t *)buf, len);
}

static inline bool kvm_cap_compiled(kvm_cap_t cap)
{
    return kvm_blood_caps_compiled((uint32_t)cap);
}

static inline bool kvm_cap_available(kvm_cap_t cap)
{
    return kvm_blood_caps_available((uint32_t)cap);
}

/** This setting belongs to the password store, outside generic settings imports. */
static inline void kvm_caps_oidc_enabled(bool enabled)
{
    kvm_blood_caps_oidc_enabled(enabled);
}

/** compiled && available && enabled - the only check feature code should make. */
static inline bool kvm_cap_active(kvm_cap_t cap)
{
    return kvm_blood_caps_active((uint32_t)cap);
}

/** Stable identifier used in the REST API and in log lines ("video", "h264", ...). */
static inline const char *kvm_cap_key(kvm_cap_t cap)
{
    switch (cap) {
    case KVM_CAP_VIDEO: return "video";
    case KVM_CAP_MJPEG: return "mjpeg";
    case KVM_CAP_H264: return "h264";
    case KVM_CAP_HID: return "hid";
    case KVM_CAP_MSC: return "msc";
    case KVM_CAP_ATX: return "atx";
    case KVM_CAP_WOL: return "wol";
    case KVM_CAP_AUDIO: return "audio";
    case KVM_CAP_HTTPS: return "https";
    case KVM_CAP_OTA: return "ota";
    case KVM_CAP_NET_STATIC: return "net_static";
    case KVM_CAP_WG: return "wireguard";
    case KVM_CAP_TS: return "tailscale";
    case KVM_CAP_WIFI: return "wifi";
    case KVM_CAP_DISPLAY: return "display";
    case KVM_CAP_RUNBOOK: return "runbooks";
    case KVM_CAP_SCHED: return "scheduler";
    case KVM_CAP_NOTIFY: return "notify";
    case KVM_CAP_CEC: return "cec";
    case KVM_CAP_SERIAL: return "serial";
    case KVM_CAP_NETLOG: return "netlog";
    case KVM_CAP_EDID: return "edid";
    case KVM_CAP_WEBRTC: return "webrtc";
    case KVM_CAP_GPIO: return "gpio_header";
    case KVM_CAP_SPEAKER: return "speaker";
    case KVM_CAP_USB_VIDEO: return "usb_video";
    case KVM_CAP_LOCAL_FRAMES: return "local_frames";
    case KVM_CAP_OIDC: return "oidc";
    default: return "?";
    }
}

/** Why the capability is unavailable, or "" when it is. */
static inline const char *kvm_cap_reason(kvm_cap_t cap)
{
    const uint64_t p = kvm_blood_caps_reason_ptr((uint32_t)cap);
    return p ? (const char *)(uintptr_t)p : "";
}

/** Log one line per capability. Called once after probing, for the boot log. */
static inline void kvm_caps_log(void)
{
    kvm_blood_caps_log();
}

/**
 * Serialise the whole registry.
 * @return malloc'd JSON string the caller must free(), or NULL on allocation failure.
 */
static inline char *kvm_caps_to_json(void)
{
    return (char *)(uintptr_t)kvm_blood_caps_to_json();
}
#else
/** Reset every capability to "compiled per Kconfig, not yet probed". */
void kvm_caps_init(void);

/**
 * Record the outcome of a hardware probe.
 * @param reason_fmt printf format explaining why it is unavailable; pass NULL
 *                   when @p available is true.
 */
void kvm_cap_report(kvm_cap_t cap, bool available, const char *reason_fmt, ...)
    __attribute__((format(printf, 3, 4)));

bool kvm_cap_compiled(kvm_cap_t cap);
bool kvm_cap_available(kvm_cap_t cap);

/** This setting belongs to the password store, outside generic settings imports. */
void kvm_caps_oidc_enabled(bool enabled);

/** compiled && available && enabled - the only check feature code should make. */
bool kvm_cap_active(kvm_cap_t cap);

/** Stable identifier used in the REST API and in log lines ("video", "h264", ...). */
const char *kvm_cap_key(kvm_cap_t cap);

/** Why the capability is unavailable, or "" when it is. */
const char *kvm_cap_reason(kvm_cap_t cap);

/** Log one line per capability. Called once after probing, for the boot log. */
void kvm_caps_log(void);

/**
 * Serialise the whole registry.
 * @return malloc'd JSON string the caller must free(), or NULL on allocation failure.
 */
char *kvm_caps_to_json(void);
#endif

#ifdef __cplusplus
}
#endif
