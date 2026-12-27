/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Waveshare ESP32-P4-ETH rev 3.x pin header metadata.
 * Source: https://www.waveshare.com/wiki/ESP32-P4-ETH
 */
#include "kvm_board_header.h"

#include "sdkconfig.h"

#include <assert.h>

#define PWR(name) {.gpio = -1, .label = (name), .note = NULL}
#define IO(n) {.gpio = (n), .label = NULL, .note = NULL}
#define IO_NOTE(n, why) {.gpio = (n), .label = NULL, .note = (why)}

static const kvm_board_pin_t s_eth_left[] = {
    IO(54), IO(19), PWR("GND"), IO(18),     IO(17),     IO(16),     IO(15),
    PWR("GND"), IO(14), IO(6),  IO(5),      IO(4),      PWR("GND"), IO(3),
    IO(2),  IO(8),  IO(7),      PWR("GND"),
    IO_NOTE(24, "USB DM"), IO_NOTE(25, "USB DP"),
};
_Static_assert(sizeof(s_eth_left) / sizeof(s_eth_left[0]) == 20,
               "s_eth_left: the column must hold exactly 20 pins");

static const kvm_board_pin_t s_eth_right[] = {
    PWR("VBUS"), PWR("VSYS"), PWR("GND"), PWR("EN"),  PWR("3V3"), IO(20), IO(21),
    PWR("GND"),  IO(22),      IO(23),     PWR("RUN"), IO(26),     PWR("GND"), IO(27),
    IO(32),      IO(33),      IO(46),     PWR("GND"), IO(47),     IO(48),
};
_Static_assert(sizeof(s_eth_right) / sizeof(s_eth_right[0]) == 20,
               "s_eth_right: the column must hold exactly 20 pins");

static const kvm_board_header_t s_headers[] = {
    {.name = "", .rows = 20, .numbered = false, .left = s_eth_left, .right = s_eth_right},
};

const char *kvm_board_id(void)
{
    return "p4-eth-rev3";
}

const char *kvm_board_twin_id(void)
{
    return NULL;
}

const char *kvm_board_name(void)
{
    return "Waveshare ESP32-P4-ETH";
}

bool kvm_board_header_verified(void)
{
    return false;
}

const kvm_board_header_t *kvm_board_headers(size_t *count)
{
    *count = sizeof(s_headers) / sizeof(s_headers[0]);
    return s_headers;
}
