/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The target's serial console: a UART on two pins the operator picks, wired to
 * the target's console port - straight for 3.3 V logic (a Raspberry Pi, a
 * router's header), through a MAX3232 module for a real RS-232 port. For a box
 * with no video output at all it is the only console there is.
 *
 * What the target sends is kept in a ring in PSRAM, counted in bytes from the
 * start, so a reader can ask for everything after the position it last saw and
 * a console that opens late still gets the boot messages. Settings: ser_enable,
 * ser_tx, ser_rx, ser_baud. Format is fixed at 8N1. With usb_serial on the
 * console is a serial port on the target's USB cable instead, and the pins are
 * not used. Implemented in pure Blood (`blood/kvm_fw/serial_mod.blood`).
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "esp_err.h"
#include "kvm_blood.h"

#ifdef __cplusplus
extern "C" {
#endif

/** How much of the target's output is kept. */
#define KVM_SERIAL_RING_BYTES (64 * 1024)

typedef struct {
    bool running;      /**< the UART is up on valid pins, or the USB port is there */
    bool usb;          /**< the console is the USB serial port (usb_serial), not the UART */
    int tx_gpio;       /**< -1 when not set */
    int rx_gpio;
    uint32_t baud;
    uint64_t rx_bytes; /**< everything ever received, the ring's head */
    uint64_t tx_bytes;
} kvm_serial_status_t;

/** One-time setup: the ring and the reader task. Opens no UART yet. */
static inline esp_err_t kvm_serial_init(void)
{
    return (esp_err_t)kvm_blood_serial_init();
}

/** (Re)read the ser_* settings, reopen the UART and report KVM_CAP_SERIAL. */
static inline void kvm_serial_apply(void)
{
    kvm_blood_serial_apply();
}

static inline void kvm_serial_status(kvm_serial_status_t *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    uint32_t u32s[5] = {0, 0, 0, 0, 0};
    uint64_t u64s[2] = {0, 0};
    kvm_blood_serial_status(u32s, 5, u64s, 2);
    out->running = u32s[0] != 0u;
    out->usb = u32s[1] != 0u;
    out->tx_gpio = (int)u32s[2];
    out->rx_gpio = (int)u32s[3];
    out->baud = u32s[4];
    out->rx_bytes = u64s[0];
    out->tx_bytes = u64s[1];
}

/** Send bytes to the target. ESP_ERR_INVALID_STATE when the UART is not up. */
static inline esp_err_t kvm_serial_write(const void *data, size_t len)
{
    if (!data && len > 0) {
        return ESP_ERR_INVALID_ARG;
    }
    const uint8_t dummy = 0;
    const uint8_t *p = data ? (const uint8_t *)data : &dummy;
    return (esp_err_t)kvm_blood_serial_write(p, len);
}

/**
 * Copy what arrived from @p *pos on, up to @p max bytes, and move @p *pos past
 * it. A position older than the ring jumps to the oldest byte still kept.
 * Returns the number of bytes copied (0 when nothing new).
 */
static inline size_t kvm_serial_read_from(uint64_t *pos, uint8_t *out, size_t max)
{
    if (!pos || !out || max == 0) {
        return 0;
    }
    return (size_t)kvm_blood_serial_read_from(pos, 1, out, max);
}

/** The position of the oldest byte still in the ring. */
static inline uint64_t kvm_serial_oldest(void)
{
    return kvm_blood_serial_oldest();
}

/** Block up to @p timeout_ms until more than @p seen bytes have arrived. */
static inline bool kvm_serial_wait(uint64_t seen, uint32_t timeout_ms)
{
    return kvm_blood_serial_wait(seen, timeout_ms);
}

#ifdef __cplusplus
}
#endif
