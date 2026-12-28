/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin ESP-IDF EMAC/PHY/netif/mDNS/UDP hardware driver primitives + IRAM EMAC
 * restart reset (`--wrap=esp_restart_noos`). All lifecycle, static-vs-DHCP,
 * WoL, IPv4 TLS identity, and mDNS rename policy live in pure Blood
 * (`blood/kvm_fw/net/ethernet_mod.blood`).
 */
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include "esp_attr.h"
#include "esp_check.h"
#include "esp_eth.h"
#include "esp_event.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "lwip/sockets.h"
#include "mdns.h"
#include "sdkconfig.h"
#include "soc/lp_clkrst_reg.h"
#include "soc/soc.h"

static const char *TAG = "net";

/* Reset the Ethernet MAC before every software restart and panic reset
 * (esp-idf #19085): must remain in IRAM for flash-cache-off panic resets. */
void __real_esp_restart_noos(void) __attribute__((noreturn));

IRAM_ATTR void __wrap_esp_restart_noos(void)
{
    SET_PERI_REG_MASK(LP_CLKRST_HP_SDMMC_EMAC_RST_CTRL_REG, LP_CLKRST_RST_EN_EMAC);
    CLEAR_PERI_REG_MASK(LP_CLKRST_HP_SDMMC_EMAC_RST_CTRL_REG, LP_CLKRST_RST_EN_EMAC);
    __real_esp_restart_noos();
}

static void copy_slice_cstr(char *dst, size_t dst_cap, const uint8_t *src, size_t len)
{
    if (!dst || dst_cap == 0) {
        return;
    }
    if (!src || len == 0) {
        dst[0] = '\0';
        return;
    }
    size_t n = len < dst_cap - 1 ? len : dst_cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

#if CONFIG_KVM_ETH_ENABLE
static esp_eth_netif_glue_handle_t s_eth_glue;
static esp_netif_t *s_eth_netif;
static uint64_t s_ev_cb;
static uint64_t s_ip_cb;

static void eth_hw_on_got_ip(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    (void)base;
    (void)id;
    ip_event_got_ip_t *e = (ip_event_got_ip_t *)data;
    if (e->esp_netif != s_eth_netif || !s_ip_cb) {
        return;
    }
    char text[16];
    const int n = snprintf(text, sizeof(text), IPSTR, IP2STR(&e->ip_info.ip));
    if (n > 0) {
        typedef void (*ip_cb_t)(const uint8_t *, uint32_t);
        ((ip_cb_t)(uintptr_t)s_ip_cb)((const uint8_t *)text, (uint32_t)n);
    }
}

static void eth_hw_on_event(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)arg;
    (void)base;
    (void)data;
    if (!s_ev_cb) {
        return;
    }
    typedef void (*ev_cb_t)(uint32_t);
    if (id == ETHERNET_EVENT_CONNECTED) {
        ((ev_cb_t)(uintptr_t)s_ev_cb)(1u);
    } else if (id == ETHERNET_EVENT_DISCONNECTED) {
        ((ev_cb_t)(uintptr_t)s_ev_cb)(0u);
    }
}

int32_t kvm_rt_eth_hw_install(const uint8_t *host, size_t host_len, uint64_t ev_cb,
                              uint64_t ip_cb, uint64_t *out2, size_t out_len)
{
    if (!out2 || out_len < 2) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    out2[0] = 0;
    out2[1] = 0;
    esp_err_t err = esp_netif_init();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        return (int32_t)err;
    }
    err = esp_event_loop_create_default();
    if (err != ESP_OK && err != ESP_ERR_INVALID_STATE) {
        return (int32_t)err;
    }

    eth_mac_config_t mac_config = ETH_MAC_DEFAULT_CONFIG();
    eth_phy_config_t phy_config = ETH_PHY_DEFAULT_CONFIG();
    phy_config.phy_addr = CONFIG_KVM_ETH_PHY_ADDR;
    phy_config.reset_gpio_num = CONFIG_KVM_ETH_PHY_RST_GPIO;

    eth_esp32_emac_config_t emac_config = ETH_ESP32_EMAC_DEFAULT_CONFIG();
    emac_config.interface = EMAC_DATA_INTERFACE_RMII;
#if defined(CONFIG_KVM_ETH_RMII_CLK_OUT_GPIO) && CONFIG_KVM_ETH_RMII_CLK_OUT_GPIO >= 0 && !SOC_EMAC_RMII_CLK_OUT_INTERNAL_LOOPBACK
    emac_config.clock_config.rmii.clock_mode = EMAC_CLK_OUT;
    emac_config.clock_config.rmii.clock_gpio = CONFIG_KVM_ETH_RMII_CLK_OUT_GPIO;
    emac_config.clock_config_out_in.rmii.clock_mode = EMAC_CLK_EXT_IN;
    emac_config.clock_config_out_in.rmii.clock_gpio = CONFIG_KVM_ETH_RMII_CLK_GPIO;
#else
    emac_config.clock_config.rmii.clock_mode = EMAC_CLK_EXT_IN;
    emac_config.clock_config.rmii.clock_gpio = CONFIG_KVM_ETH_RMII_CLK_GPIO;
#endif
#if SOC_EMAC_USE_MULTI_IO_MUX
    emac_config.emac_dataif_gpio.rmii.tx_en_num = CONFIG_KVM_ETH_RMII_TX_EN_GPIO;
    emac_config.emac_dataif_gpio.rmii.txd0_num = CONFIG_KVM_ETH_RMII_TXD0_GPIO;
    emac_config.emac_dataif_gpio.rmii.txd1_num = CONFIG_KVM_ETH_RMII_TXD1_GPIO;
    emac_config.emac_dataif_gpio.rmii.crs_dv_num = CONFIG_KVM_ETH_RMII_CRS_DV_GPIO;
    emac_config.emac_dataif_gpio.rmii.rxd0_num = CONFIG_KVM_ETH_RMII_RXD0_GPIO;
    emac_config.emac_dataif_gpio.rmii.rxd1_num = CONFIG_KVM_ETH_RMII_RXD1_GPIO;
#endif
    emac_config.smi_gpio.mdc_num = CONFIG_KVM_ETH_MDC_GPIO;
    emac_config.smi_gpio.mdio_num = CONFIG_KVM_ETH_MDIO_GPIO;

    esp_eth_mac_t *mac = esp_eth_mac_new_esp32(&emac_config, &mac_config);
    ESP_RETURN_ON_FALSE(mac, ESP_FAIL, TAG, "eth mac");
    esp_eth_phy_t *phy = esp_eth_phy_new_generic(&phy_config);
    if (!phy) {
        mac->del(mac);
        ESP_LOGE(TAG, "eth phy");
        return (int32_t)ESP_FAIL;
    }
    esp_eth_handle_t eth_h = NULL;
    esp_eth_config_t eth_config = ETH_DEFAULT_CONFIG(mac, phy);
    err = esp_eth_driver_install(&eth_config, &eth_h);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "eth install: %s", esp_err_to_name(err));
        phy->del(phy);
        mac->del(mac);
        return (int32_t)err;
    }
#if CONFIG_ETH_SOFT_FLOW_CONTROL
    bool flow = true;
    if (esp_eth_ioctl(eth_h, ETH_CMD_S_FLOW_CTRL, &flow) != ESP_OK) {
        ESP_LOGW(TAG, "no flow control");
    }
#endif
    static const uint8_t all_nodes[6] = {0x33, 0x33, 0x00, 0x00, 0x00, 0x01};
    if (esp_eth_ioctl(eth_h, ETH_CMD_ADD_MAC_FILTER, (void *)all_nodes) != ESP_OK) {
        ESP_LOGW(TAG, "no IPv6 router advertisements");
    }

    esp_netif_config_t netif_cfg = ESP_NETIF_DEFAULT_ETH();
    s_eth_netif = esp_netif_new(&netif_cfg);
    ESP_RETURN_ON_FALSE(s_eth_netif, ESP_FAIL, TAG, "netif");
    char hbuf[64];
    copy_slice_cstr(hbuf, sizeof(hbuf), host, host_len);
    ESP_RETURN_ON_ERROR(esp_netif_set_hostname(s_eth_netif, hbuf[0] ? hbuf : CONFIG_KVM_MDNS_HOSTNAME),
                        TAG, "hostname");
    s_eth_glue = esp_eth_new_netif_glue(eth_h);
    ESP_RETURN_ON_ERROR(esp_netif_attach(s_eth_netif, s_eth_glue), TAG, "glue");
    s_ev_cb = ev_cb;
    s_ip_cb = ip_cb;
    ESP_RETURN_ON_ERROR(esp_event_handler_register(IP_EVENT, IP_EVENT_ETH_GOT_IP, eth_hw_on_got_ip, NULL),
                        TAG, "ip ev");
    ESP_RETURN_ON_ERROR(esp_event_handler_register(ETH_EVENT, ESP_EVENT_ANY_ID, eth_hw_on_event, NULL),
                        TAG, "eth ev");
    out2[0] = (uint64_t)(uintptr_t)eth_h;
    out2[1] = (uint64_t)(uintptr_t)s_eth_netif;
    return (int32_t)ESP_OK;
}

int32_t kvm_rt_eth_hw_start(uint64_t eth_h)
{
    return eth_h ? (int32_t)esp_eth_start((esp_eth_handle_t)(uintptr_t)eth_h) : (int32_t)ESP_ERR_INVALID_ARG;
}

int32_t kvm_rt_eth_hw_speed_mbps(uint64_t eth_h)
{
    eth_speed_t speed = ETH_SPEED_10M;
    if (eth_h && esp_eth_ioctl((esp_eth_handle_t)(uintptr_t)eth_h, ETH_CMD_G_SPEED, &speed) == ESP_OK) {
        return (speed == ETH_SPEED_100M) ? 100 : 10;
    }
    return 0;
}

int32_t kvm_rt_eth_hw_set_static_ip(uint64_t netif_h, const uint8_t *ip_s, size_t ip_len,
                                    const uint8_t *mask_s, size_t mask_len, const uint8_t *gw_s,
                                    size_t gw_len, const uint8_t *dns_s, size_t dns_len)
{
    esp_netif_t *netif = (esp_netif_t *)(uintptr_t)netif_h;
    if (!netif) {
        return 1;
    }
    char ip_b[24], mask_b[24], gw_b[24], dns_b[24];
    copy_slice_cstr(ip_b, sizeof(ip_b), ip_s, ip_len);
    copy_slice_cstr(mask_b, sizeof(mask_b), mask_s, mask_len);
    copy_slice_cstr(gw_b, sizeof(gw_b), gw_s, gw_len);
    copy_slice_cstr(dns_b, sizeof(dns_b), dns_s, dns_len);
    esp_netif_ip_info_t ip = {0};
    if (esp_netif_str_to_ip4(ip_b, &ip.ip) != ESP_OK ||
        esp_netif_str_to_ip4(mask_b, &ip.netmask) != ESP_OK ||
        esp_netif_str_to_ip4(gw_b, &ip.gw) != ESP_OK) {
        return 1;
    }
    esp_netif_dhcpc_stop(netif);
    if (esp_netif_set_ip_info(netif, &ip) != ESP_OK) {
        esp_netif_dhcpc_start(netif);
        return 2;
    }
    esp_netif_dns_info_t dns = {0};
    if (dns_b[0] && esp_netif_str_to_ip4(dns_b, &dns.ip.u_addr.ip4) == ESP_OK) {
        dns.ip.type = ESP_IPADDR_TYPE_V4;
        esp_netif_set_dns_info(netif, ESP_NETIF_DNS_MAIN, &dns);
    }
    return 0;
}
#else
int32_t kvm_rt_eth_hw_install(const uint8_t *host, size_t host_len, uint64_t ev_cb,
                              uint64_t ip_cb, uint64_t *out2, size_t out_len)
{
    (void)host;
    (void)host_len;
    (void)ev_cb;
    (void)ip_cb;
    if (out2 && out_len >= 2) {
        out2[0] = 0;
        out2[1] = 0;
    }
    ESP_LOGW(TAG, "Ethernet disabled (enable KVM_BOARD_ETH_ENABLE for HTTP)");
    return (int32_t)ESP_OK;
}
int32_t kvm_rt_eth_hw_start(uint64_t eth_h) { (void)eth_h; return (int32_t)ESP_OK; }
int32_t kvm_rt_eth_hw_speed_mbps(uint64_t eth_h) { (void)eth_h; return 0; }
int32_t kvm_rt_eth_hw_set_static_ip(uint64_t netif_h, const uint8_t *ip_s, size_t ip_len,
                                    const uint8_t *mask_s, size_t mask_len, const uint8_t *gw_s,
                                    size_t gw_len, const uint8_t *dns_s, size_t dns_len)
{
    (void)netif_h; (void)ip_s; (void)ip_len; (void)mask_s; (void)mask_len;
    (void)gw_s; (void)gw_len; (void)dns_s; (void)dns_len;
    return 1;
}
#endif

int32_t kvm_rt_eth_hw_wol_bcast(const uint8_t *pkt, size_t len)
{
    if (!pkt || len == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    esp_netif_t *netif = esp_netif_get_default_netif();
    esp_netif_ip_info_t ip4;
    if (!netif || esp_netif_get_ip_info(netif, &ip4) != ESP_OK || ip4.ip.addr == 0) {
        return (int32_t)ESP_ERR_INVALID_STATE;
    }
    const int s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    if (s < 0) {
        return (int32_t)ESP_FAIL;
    }
    const int on = 1;
    setsockopt(s, SOL_SOCKET, SO_BROADCAST, &on, sizeof(on));
    struct sockaddr_in dst = {
        .sin_family = AF_INET,
        .sin_port = htons(9),
        .sin_addr.s_addr = htonl(INADDR_BROADCAST),
    };
    const int sent = sendto(s, pkt, len, 0, (struct sockaddr *)&dst, sizeof(dst));
    close(s);
    return (sent == (int)len) ? (int32_t)ESP_OK : (int32_t)ESP_FAIL;
}

int32_t kvm_rt_eth_hw_mdns_advertise(const uint8_t *host, size_t host_len, const uint8_t *board_id,
                                     size_t board_len, uint32_t flags)
{
    char hbuf[64], bbuf[32];
    copy_slice_cstr(hbuf, sizeof(hbuf), host, host_len);
    copy_slice_cstr(bbuf, sizeof(bbuf), board_id, board_len);
    const bool tls = (flags & 1u) != 0;
    const bool ident = (flags & 2u) != 0;

    esp_err_t err = mdns_init();
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "mDNS init failed: %s", esp_err_to_name(err));
        return (int32_t)err;
    }
    err = mdns_hostname_set(hbuf);
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "mDNS hostname: %s", esp_err_to_name(err));
    }
    err = mdns_instance_name_set(hbuf[0] ? hbuf : "ESP-KVM");
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "mDNS instance: %s", esp_err_to_name(err));
    }
    mdns_txt_item_t http_txt[] = {
        {"path", "/"},
        {"product", "ESP-KVM"},
        {"board", bbuf},
    };
    err = mdns_service_add(NULL, tls ? "_https" : "_http", "_tcp", tls ? 443 : 80, http_txt,
                           ident ? 3 : 1);
    if (err == ESP_OK && ident) {
        mdns_txt_item_t kvm_txt[] = {
            {"board", bbuf},
            {"scheme", tls ? "https" : "http"},
        };
        esp_err_t e = mdns_service_add(NULL, "_espkvm", "_tcp", tls ? 443 : 80, kvm_txt, 2);
        if (e != ESP_OK) {
            ESP_LOGW(TAG, "mDNS _espkvm: %s", esp_err_to_name(e));
        }
    }
    if (err != ESP_OK) {
        ESP_LOGW(TAG, "mDNS service: %s", esp_err_to_name(err));
    }
    return (int32_t)err;
}

int32_t kvm_rt_eth_hw_mdns_hostname_get(uint8_t *out, size_t cap)
{
    if (!out || cap == 0) {
        return -1;
    }
    out[0] = 0;
    char cur[MDNS_NAME_BUF_LEN] = "";
    if (mdns_hostname_get(cur) != ESP_OK) {
        return -1;
    }
    const size_t n = strnlen(cur, sizeof(cur));
    const size_t take = n < cap - 1 ? n : cap - 1;
    memcpy(out, cur, take);
    out[take] = 0;
    return (int32_t)take;
}
