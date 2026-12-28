/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * The board's expansion header, as it is printed on the board.
 *
 * Everything else about pins in this firmware is a GPIO number, because that is
 * what the chip and the settings deal in. But nobody solders to a GPIO number:
 * they put a wire on a pin of a connector. The two are not the same list - a P4
 * has 55 GPIOs and a board brings maybe half of them out - so the console needs
 * to be told which pins exist physically, in the order they sit on the board.
 *
 * Only the board this image was built for is compiled in, and a board with no
 * entry here simply has no header to draw; the Pins tab then lists GPIOs, which
 * is what it always did.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/** One pin of a header. */
typedef struct {
    /** The GPIO it carries, or -1 when it is not one (power, ground, nothing). */
    int8_t gpio;
    /** What it is when it is not a GPIO: "3V3", "5V", "GND", "EN", "" for a gap. */
    const char *label;
    /** Anything an operator has to know before using it, or NULL. */
    const char *note;
} kvm_board_pin_t;

/**
 * One header, as two columns read top to bottom with the board the way its
 * silkscreen is written.
 *
 * @c numbered says whether the pins carry printed numbers. Where they do, the
 * numbering is the usual one - left column odd, right column even - so pin 7 is
 * the fourth entry of @c left. Where they do not, the pins are known by their
 * labels alone and a position in the column is all there is.
 */
typedef struct {
    const char *name; /**< silkscreen name ("J1", "GPIO"), or "" when it has none */
    uint8_t rows;     /**< pins per column */
    bool numbered;
    const kvm_board_pin_t *left;
    const kvm_board_pin_t *right; /**< NULL for a single column */
} kvm_board_header_t;

/**
 * A pin the board's own hardware holds, and what holds it.
 *
 * These are not settings: nobody can move the Ethernet PHY or the capture bus
 * off its pins from the console. They are listed so the pin pickers can refuse
 * them, and so a settings write that names one comes back with the reason
 * rather than a device that quietly stops answering.
 */
typedef struct {
    int8_t gpio;      /**< negative when this build has no such peripheral */
    const char *use;  /**< what holds it, in the words the console shows */
} kvm_board_reserved_t;

/** @return what holds @p gpio, or NULL when nothing fixed does. */
const char *kvm_board_reserved_by(int gpio);

/** What to call this board in the interface. */
static inline const char *kvm_board_name(void)
{
    return "Waveshare ESP32-P4-ETH";
}

/**
 * The id this board's published firmware image carries, e.g. "funcev" or
 * "p4-eth-rev3". Matches the release workflow's board matrix, so it names the
 * asset "espkvm-<version>-<id>.bin" in a GitHub release.
 */
static inline const char *kvm_board_id(void)
{
    return "p4-eth-rev3";
}

/**
 * The image id of the same board with the other Wi-Fi chip, e.g. "p4-poe-db"
 * on the PoE board's C6 image, or NULL when the board has no such twin.
 */
static inline const char *kvm_board_twin_id(void)
{
    return NULL;
}

/**
 * Whether the header layout below was checked against the board in front of us
 * rather than only read off the vendor's diagram. The console says so, because
 * a pinout nobody has confirmed is a wire in the wrong place.
 */
static inline bool kvm_board_header_verified(void)
{
    return false;
}

#ifdef __cplusplus
}
#endif
