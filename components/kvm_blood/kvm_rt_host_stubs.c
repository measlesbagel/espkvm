/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host-only weak stubs (`#ifndef ESP_PLATFORM`) for standalone Linux C integration tests.
 */
#include "kvm_rt_priv.h"

#ifndef ESP_PLATFORM
/* Host-test-only weak stubs for ESP-IDF / remaining C subsystem symbols called
 * directly by Blood `extern service`s on firmware builds. */
__attribute__((weak)) bool usb_hid_ready(void) { return false; }
__attribute__((weak)) bool usb_hid_bus_alive(void) { return false; }
__attribute__((weak)) bool usb_hid_serial_present(void) { return false; }
__attribute__((weak)) void kvm_usb_serial_set_rx_u32(void (*cb)(const uint8_t *data, uint32_t len))
{
    (void)cb;
}
__attribute__((weak)) uint32_t kvm_usb_serial_write_u32(const uint8_t *data, size_t len)
{
    (void)data;
    (void)len;
    return 0;
}
__attribute__((weak)) void usb_hid_keyboard(uint8_t mod, const uint8_t *keys)
{
    (void)mod;
    (void)keys;
}
__attribute__((weak)) void usb_hid_release_all(void) {}
__attribute__((weak)) int32_t usb_hid_power_on(void) { return 0; }
__attribute__((weak)) void esp_restart(void) {}
__attribute__((weak)) size_t kvm_log_read(char *out, size_t cap)
{
    if (out && cap) {
        out[0] = '\0';
    }
    return 0;
}
__attribute__((weak)) bool capture_is_flat_over(uint32_t ms) { (void)ms; return false; }
__attribute__((weak)) void capture_status_get_flat(uint32_t *out, size_t len)
{
    for (size_t i = 0; i < len; i++) {
        out[i] = 0;
    }
}
__attribute__((weak)) uint64_t capture_snapshot_jpeg_alloc(uint32_t max_bytes, uint32_t *out_len)
{
    (void)max_bytes;
    if (out_len) {
        *out_len = 0;
    }
    return 0;
}
__attribute__((weak)) const char *usb_hid_target_os(void) { return "unknown"; }
__attribute__((weak)) void usb_hid_functions(uint32_t *on, uint32_t *left_out)
{
    if (on) {
        *on = 0;
    }
    if (left_out) {
        *left_out = 0;
    }
}
__attribute__((weak)) void usb_hid_reattach(void) {}
__attribute__((weak)) void usb_hid_mouse_abs(uint8_t btn, uint16_t x, uint16_t y, int8_t wheel,
                                             int8_t hwheel)
{
    (void)btn;
    (void)x;
    (void)y;
    (void)wheel;
    (void)hwheel;
}
__attribute__((weak)) void usb_hid_mouse_nudge(int16_t dx, int16_t dy)
{
    (void)dx;
    (void)dy;
}
__attribute__((weak)) int64_t usb_hid_last_input_us(void) { return 0; }
__attribute__((weak)) bool usb_hid_target_suspended(void) { return false; }
__attribute__((weak)) bool usb_hid_pad_present(void) { return false; }
__attribute__((weak)) uint8_t usb_hid_pad_hat(const char *name)
{
    (void)name;
    return 8;
}
__attribute__((weak)) uint16_t usb_hid_pad_button(const char *name)
{
    (void)name;
    return 0;
}
__attribute__((weak)) void usb_hid_pad_tap(uint16_t bits, uint8_t hat, uint16_t hold_ms)
{
    (void)bits;
    (void)hat;
    (void)hold_ms;
}
__attribute__((weak)) void usb_hid_pad(uint16_t bits, uint8_t hat, uint8_t lx, uint8_t ly,
                                       uint8_t rx, uint8_t ry)
{
    (void)bits;
    (void)hat;
    (void)lx;
    (void)ly;
    (void)rx;
    (void)ry;
}
__attribute__((weak)) int32_t capture_reconnect_source(void) { return -1; }
__attribute__((weak)) int32_t capture_snapshot_jpeg(uint8_t **out_buf, size_t *out_len,
                                                    uint32_t timeout_ms)
{
    (void)timeout_ms;
    if (out_buf) {
        *out_buf = NULL;
    }
    if (out_len) {
        *out_len = 0;
    }
    return -1;
}
__attribute__((weak)) int32_t kvm_rt_eth_hw_install(const uint8_t *host, size_t host_len,
                                                    uint64_t ev_cb, uint64_t ip_cb,
                                                    uint64_t *out2, size_t out_len)
{
    (void)host;
    (void)host_len;
    (void)ev_cb;
    (void)ip_cb;
    if (out2 && out_len >= 2) {
        out2[0] = 0;
        out2[1] = 0;
    }
    return 0;
}
__attribute__((weak)) int32_t kvm_rt_eth_hw_start(uint64_t eth_h) { (void)eth_h; return 0; }
__attribute__((weak)) int32_t kvm_rt_eth_hw_speed_mbps(uint64_t eth_h) { (void)eth_h; return 0; }
__attribute__((weak)) int32_t kvm_rt_eth_hw_set_static_ip(uint64_t netif_h, const uint8_t *ip_s,
                                                          size_t ip_len, const uint8_t *mask_s,
                                                          size_t mask_len, const uint8_t *gw_s,
                                                          size_t gw_len, const uint8_t *dns_s,
                                                          size_t dns_len)
{
    (void)netif_h;
    (void)ip_s;
    (void)ip_len;
    (void)mask_s;
    (void)mask_len;
    (void)gw_s;
    (void)gw_len;
    (void)dns_s;
    (void)dns_len;
    return 1;
}
__attribute__((weak)) int32_t kvm_rt_eth_hw_wol_bcast(const uint8_t *pkt, size_t len)
{
    (void)pkt;
    (void)len;
    return -1;
}
__attribute__((weak)) int32_t kvm_rt_eth_hw_mdns_advertise(const uint8_t *host, size_t host_len,
                                                           const uint8_t *board_id,
                                                           size_t board_len, uint32_t flags)
{
    (void)host;
    (void)host_len;
    (void)board_id;
    (void)board_len;
    (void)flags;
    return 0;
}
__attribute__((weak)) int32_t kvm_rt_eth_hw_mdns_hostname_get(uint8_t *out, size_t cap)
{
    if (out && cap) {
        out[0] = 0;
    }
    return -1;
}
__attribute__((weak)) bool capture_csi_link_last_flat(uint32_t *out, size_t len)
{
    (void)out;
    (void)len;
    return false;
}
__attribute__((weak)) bool capture_source_power_known(void) { return false; }
__attribute__((weak)) size_t kvm_log_tail_capacity(void) { return 0; }
__attribute__((weak)) size_t kvm_log_capacity(void) { return 0; }
__attribute__((weak)) size_t kvm_log_tail(uint64_t *pos, char *out, size_t cap, uint64_t *head)
{
    (void)pos;
    if (out && cap) {
        out[0] = '\0';
    }
    if (head) {
        *head = 0;
    }
    return 0;
}
__attribute__((weak)) size_t usb_hid_probe_trace(char *out, size_t cap)
{
    if (out && cap) {
        out[0] = '\0';
    }
    return 0;
}
__attribute__((weak)) const char *usb_hid_pad_kind(void) { return ""; }
__attribute__((weak)) void usb_hid_msc_set_type(bool cdrom) { (void)cdrom; }
__attribute__((weak)) int32_t capture_snapshot_jpeg_region(uint32_t x, uint32_t y, uint32_t w,
                                                           uint32_t h, uint8_t **out,
                                                           size_t *out_len, uint32_t timeout_ms)
{
    (void)x;
    (void)y;
    (void)w;
    (void)h;
    (void)timeout_ms;
    if (out) {
        *out = NULL;
    }
    if (out_len) {
        *out_len = 0;
    }
    return -1;
}
__attribute__((weak)) void usb_hid_mouse_rel(uint8_t btn, int16_t dx, int16_t dy, int8_t wheel,
                                             int8_t hwheel)
{
    (void)btn;
    (void)dx;
    (void)dy;
    (void)wheel;
    (void)hwheel;
}
__attribute__((weak)) void usb_hid_consumer(uint16_t usage) { (void)usage; }
__attribute__((weak)) void usb_hid_release_console(void) {}
__attribute__((weak)) uint8_t usb_hid_leds(void) { return 0; }
__attribute__((weak)) bool capture_source_is_usb(void) { return false; }
__attribute__((weak)) void capture_link_miss(void) {}
__attribute__((weak)) void capture_status_add_sent(uint32_t send_us, uint32_t total_us)
{
    (void)send_us;
    (void)total_us;
}
__attribute__((weak)) void kvm_usb_hw_disconnect(void) {}
__attribute__((weak)) bool kvm_usb_hw_connect(void) { return false; }
__attribute__((weak)) uint32_t kvm_usb_hw_state(void) { return 0; }
__attribute__((weak)) void kvm_usb_hw_msc_set_sense(uint8_t lun, uint8_t key, uint8_t asc,
                                                    uint8_t ascq)
{
    (void)lun;
    (void)key;
    (void)asc;
    (void)ascq;
}
__attribute__((weak)) void kvm_usb_hw_msc_async_done(int32_t res) { (void)res; }
#endif
