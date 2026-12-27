/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Fixed hardware-reserved pins on the ESP32-P4-ETH rev 3.x + TC358743 setup.
 */
#include "kvm_board_header.h"

#include "sdkconfig.h"

static const kvm_board_reserved_t s_reserved[] = {
    {CONFIG_KVM_I2C_SDA_GPIO, "Capture I2C SDA"},
    {CONFIG_KVM_I2C_SCL_GPIO, "Capture I2C SCL"},
    {CONFIG_KVM_TC358743_RST_GPIO, "Capture reset"},
    {CONFIG_KVM_BRIDGE_INT_GPIO, "Capture interrupt"},
#if CONFIG_KVM_ETH_ENABLE
    {CONFIG_KVM_ETH_RMII_CLK_GPIO, "Ethernet REFCLK"},
    {CONFIG_KVM_ETH_RMII_CLK_OUT_GPIO, "Ethernet REFCLK out"},
    {CONFIG_KVM_ETH_RMII_TX_EN_GPIO, "Ethernet TX_EN"},
    {CONFIG_KVM_ETH_RMII_TXD0_GPIO, "Ethernet TXD0"},
    {CONFIG_KVM_ETH_RMII_TXD1_GPIO, "Ethernet TXD1"},
    {CONFIG_KVM_ETH_RMII_CRS_DV_GPIO, "Ethernet CRS_DV"},
    {CONFIG_KVM_ETH_RMII_RXD0_GPIO, "Ethernet RXD0"},
    {CONFIG_KVM_ETH_RMII_RXD1_GPIO, "Ethernet RXD1"},
    {CONFIG_KVM_ETH_MDC_GPIO, "Ethernet MDC"},
    {CONFIG_KVM_ETH_MDIO_GPIO, "Ethernet MDIO"},
    {CONFIG_KVM_ETH_PHY_RST_GPIO, "Ethernet PHY reset"},
#endif
    {CONFIG_KVM_BUTTON_GPIO, "BOOT button"},
#if CONFIG_ESP_CONSOLE_UART_DEFAULT
    {37, "Console UART TX"},
    {38, "Console UART RX"},
#endif
};

const kvm_board_reserved_t *kvm_board_reserved(size_t *count)
{
    *count = sizeof(s_reserved) / sizeof(s_reserved[0]);
    return s_reserved;
}

const char *kvm_board_reserved_by(int gpio)
{
    if (gpio < 0) {
        return NULL;
    }
    for (size_t i = 0; i < sizeof(s_reserved) / sizeof(s_reserved[0]); i++) {
        if (s_reserved[i].gpio == gpio) {
            return s_reserved[i].use;
        }
    }
    return NULL;
}
