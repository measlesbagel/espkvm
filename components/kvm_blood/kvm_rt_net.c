/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Blood runtime net/HTTP/media: HTTP req/resp, USB/capture adapters, OTA write, HTTPc, IPv6, OIDC, URL media.
 */
#include "kvm_rt_priv.h"

/* ---- Wave 3A reusable HTTP/WS request primitives & REST adapters --------- */

#ifdef ESP_PLATFORM
static bool rt_http_recv_stalled(int n)
{
    return n == HTTPD_SOCK_ERR_TIMEOUT || n == MBEDTLS_ERR_SSL_WANT_READ ||
           n == MBEDTLS_ERR_SSL_WANT_WRITE || n == MBEDTLS_ERR_SSL_TIMEOUT;
}

static int32_t rt_http_recv_into(httpd_req_t *r, uint8_t *dst, size_t want)
{
    size_t got = 0;
    int stalls = 0;
    while (got < want) {
        const int n = httpd_req_recv(r, (char *)(dst + got), want - got);
        if (rt_http_recv_stalled(n) && ++stalls <= 8) {
            continue;
        }
        if (n <= 0) {
            return -1;
        }
        stalls = 0;
        got += (size_t)n;
    }
    return (int32_t)got;
}
#endif

uint32_t kvm_rt_http_content_len(uint64_t req)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return 0;
    }
    return (uint32_t)((httpd_req_t *)(uintptr_t)req)->content_len;
#else
    (void)req;
    return 0;
#endif
}

int32_t kvm_rt_http_sockfd(uint64_t req)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return -1;
    }
    return (int32_t)httpd_req_to_sockfd((httpd_req_t *)(uintptr_t)req);
#else
    (void)req;
    return -1;
#endif
}

int32_t kvm_rt_http_query_param(uint64_t req, const uint8_t *key, size_t key_len, uint8_t *dst,
                                size_t dst_cap)
{
    if (dst && dst_cap > 0) {
        dst[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!req || !key || key_len == 0 || !dst || dst_cap == 0) {
        return -1;
    }
    char q[160], kbuf[32];
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    if (httpd_req_get_url_query_str((httpd_req_t *)(uintptr_t)req, q, sizeof(q)) != ESP_OK) {
        mbedtls_platform_zeroize(q, sizeof(q));
        return -1;
    }
    if (httpd_query_key_value(q, kbuf, (char *)dst, dst_cap) != ESP_OK) {
        mbedtls_platform_zeroize(q, sizeof(q));
        dst[0] = 0;
        return -1;
    }
    mbedtls_platform_zeroize(q, sizeof(q));
    dst[dst_cap - 1] = 0;
    return (int32_t)strnlen((const char *)dst, dst_cap - 1);
#else
    (void)req;
    (void)key;
    (void)key_len;
    return -1;
#endif
}

int32_t kvm_rt_http_recv_body(uint64_t req, uint8_t *dst, size_t dst_cap)
{
    if (dst && dst_cap > 0) {
        dst[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!req || !dst || dst_cap == 0) {
        return -1;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    const size_t want = r->content_len < dst_cap ? r->content_len : dst_cap;
    const int32_t got = rt_http_recv_into(r, dst, want);
    if (got < 0) {
        dst[0] = 0;
        return -1;
    }
    if ((size_t)got < dst_cap) {
        dst[got] = 0;
    }
    return got;
#else
    (void)req;
    return -1;
#endif
}

int32_t kvm_rt_http_recv_body_raw(uint64_t req, uint64_t dst_addr, uint32_t want)
{
#ifdef ESP_PLATFORM
    if (!req || (!dst_addr && want > 0)) {
        return -1;
    }
    return rt_http_recv_into((httpd_req_t *)(uintptr_t)req, (uint8_t *)(uintptr_t)dst_addr,
                             (size_t)want);
#else
    (void)req;
    (void)dst_addr;
    (void)want;
    return -1;
#endif
}

int32_t kvm_rt_http_send_resp(uint64_t req, const uint8_t *status, size_t st_len,
                              const uint8_t *ct, size_t ct_len, uint32_t flags,
                              const uint8_t *body, size_t body_len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    char stbuf[48], ctbuf[64];
    if (status && st_len > 0) {
        rt_copy_key(stbuf, sizeof(stbuf), status, st_len);
        httpd_resp_set_status(r, stbuf);
    }
    if (ct && ct_len > 0) {
        rt_copy_key(ctbuf, sizeof(ctbuf), ct, ct_len);
        httpd_resp_set_type(r, ctbuf);
    }
    if ((flags & 1u) != 0u) {
        httpd_resp_set_hdr(r, "Cache-Control", "no-store");
    } else if ((flags & 2u) != 0u) {
        httpd_resp_set_hdr(r, "Cache-Control", "no-cache");
    }
    if ((flags & 4u) != 0u) {
        httpd_resp_set_hdr(r, "Content-Encoding", "gzip");
    }
    const char *p = (body && body_len > 0) ? (const char *)body : NULL;
    return (int32_t)httpd_resp_send(r, p, (ssize_t)body_len);
#else
    (void)req;
    (void)status;
    (void)st_len;
    (void)ct;
    (void)ct_len;
    (void)flags;
    (void)body;
    (void)body_len;
    return 0;
#endif
}

int32_t kvm_rt_http_send_resp_raw(uint64_t req, const uint8_t *status, size_t st_len,
                                  const uint8_t *ct, size_t ct_len, uint32_t flags,
                                  uint64_t body_addr, uint64_t body_len)
{
    const uint8_t *p = (body_addr && body_len > 0) ? (const uint8_t *)(uintptr_t)body_addr : NULL;
    return kvm_rt_http_send_resp(req, status, st_len, ct, ct_len, flags, p,
                                 p ? (size_t)body_len : 0u);
}

int32_t kvm_rt_http_ws_recv(uint64_t req, uint8_t *dst, size_t dst_cap, int32_t *out_meta,
                            size_t meta_len)
{
    if (out_meta && meta_len >= 2) {
        out_meta[0] = 0;
        out_meta[1] = 0;
    }
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    httpd_ws_frame_t pkt = {0};
    esp_err_t err = httpd_ws_recv_frame(r, &pkt, 0);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    if (out_meta && meta_len >= 2) {
        out_meta[0] = (int32_t)pkt.type;
        out_meta[1] = (int32_t)pkt.len;
    }
    if (pkt.type == HTTPD_WS_TYPE_CLOSE || pkt.len == 0) {
        return 0;
    }
    if (!dst || pkt.len > dst_cap) {
        return -2;
    }
    pkt.payload = dst;
    return (int32_t)httpd_ws_recv_frame(r, &pkt, pkt.len);
#else
    (void)req;
    (void)dst;
    (void)dst_cap;
    return -1;
#endif
}

/* Thin adapters to remaining C silicon/HAL drivers (usb_hid, capture). */
extern void usb_hid_functions(uint32_t *on, uint32_t *left_out);
extern void usb_hid_reattach(void);
extern void usb_hid_mouse_abs(uint8_t buttons, uint16_t x, uint16_t y, int8_t wheel, int8_t hwheel);
extern void usb_hid_mouse_nudge(int16_t dx, int16_t dy);
extern int64_t usb_hid_last_input_us(void);
extern bool usb_hid_target_suspended(void);
extern bool usb_hid_pad_present(void);
extern uint8_t usb_hid_pad_hat(const char *name);
extern uint16_t usb_hid_pad_button(const char *name);
extern void usb_hid_pad_tap(uint16_t buttons, uint8_t hat, uint16_t hold_ms);
extern void usb_hid_pad(uint16_t buttons, uint8_t hat, uint8_t lx, uint8_t ly, uint8_t rx,
                        uint8_t ry);
extern int32_t capture_reconnect_source(void);
extern int32_t capture_snapshot_jpeg(uint8_t **out_buf, size_t *out_len, uint32_t timeout_ms);

void kvm_rt_usb_functions(uint32_t *out_pair, size_t len)
{
    uint32_t on = 0, lo = 0;
    usb_hid_functions(&on, &lo);
    if (out_pair && len >= 2) {
        out_pair[0] = on;
        out_pair[1] = lo;
    }
}

void kvm_rt_usb_reattach(void) { usb_hid_reattach(); }

void kvm_rt_usb_mouse_abs(uint8_t btn, uint16_t x, uint16_t y, int8_t wheel, int8_t hwheel)
{
    usb_hid_mouse_abs(btn, x, y, wheel, hwheel);
}

void kvm_rt_usb_mouse_nudge(int16_t dx, int16_t dy) { usb_hid_mouse_nudge(dx, dy); }
int64_t kvm_rt_usb_last_input_us(void) { return usb_hid_last_input_us(); }
bool kvm_rt_usb_target_suspended(void) { return usb_hid_target_suspended(); }
bool kvm_rt_usb_pad_present(void) { return usb_hid_pad_present(); }

uint8_t kvm_rt_usb_pad_hat(const uint8_t *name, size_t len)
{
    char buf[24];
    rt_copy_key(buf, sizeof(buf), name, len);
    return usb_hid_pad_hat(buf);
}

uint16_t kvm_rt_usb_pad_button(const uint8_t *name, size_t len)
{
    char buf[24];
    rt_copy_key(buf, sizeof(buf), name, len);
    return usb_hid_pad_button(buf);
}

void kvm_rt_usb_pad_tap(uint16_t bits, uint8_t hat, uint16_t hold_ms)
{
    usb_hid_pad_tap(bits, hat, hold_ms);
}

void kvm_rt_usb_pad(uint16_t bits, uint8_t hat, uint8_t lx, uint8_t ly, uint8_t rx, uint8_t ry)
{
    usb_hid_pad(bits, hat, lx, ly, rx, ry);
}

int32_t kvm_rt_capture_reconnect(void) { return capture_reconnect_source(); }

int32_t kvm_rt_capture_snapshot_jpeg_timeout(uint32_t timeout_ms, uint64_t *out_ptr_len, size_t n)
{
    if (out_ptr_len && n >= 2) {
        out_ptr_len[0] = 0;
        out_ptr_len[1] = 0;
    }
    uint8_t *jpeg = NULL;
    size_t len = 0;
    const int32_t err = capture_snapshot_jpeg(&jpeg, &len, timeout_ms);
    if (err == 0 && out_ptr_len && n >= 2) {
        out_ptr_len[0] = (uint64_t)(uintptr_t)jpeg;
        out_ptr_len[1] = (uint64_t)len;
    } else if (jpeg) {
        free(jpeg);
    }
    return err;
}

/* ---- Wave 3B reusable HTTP/OTA/HTTPc/IPv6/Board/System primitives -------- */

int32_t kvm_rt_http_recv_once_raw(uint64_t req, uint64_t dst_addr, uint32_t want,
                                  uint8_t *out_stalled, size_t st_len)
{
    if (out_stalled && st_len > 0) {
        out_stalled[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!req || (!dst_addr && want > 0)) {
        return -1;
    }
    const int n = httpd_req_recv((httpd_req_t *)(uintptr_t)req, (char *)(uintptr_t)dst_addr,
                                 (size_t)want);
    if (out_stalled && st_len > 0) {
        out_stalled[0] = rt_http_recv_stalled(n) ? 1u : 0u;
    }
    return (int32_t)n;
#else
    (void)req;
    (void)dst_addr;
    (void)want;
    return -1;
#endif
}

int32_t kvm_rt_http_send_resp_ex_raw(uint64_t req, const uint8_t *status, size_t st_len,
                                     const uint8_t *ct, size_t ct_len, uint32_t flags,
                                     const uint8_t *h1k, size_t h1k_len,
                                     const uint8_t *h1v, size_t h1v_len,
                                     const uint8_t *h2k, size_t h2k_len,
                                     const uint8_t *h2v, size_t h2v_len,
                                     uint64_t body_addr, uint64_t body_len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    char stbuf[48], ctbuf[64], k1[48], k2[48];
    char *v1 = NULL;
    char *v2 = NULL;
    if (status && st_len > 0) {
        rt_copy_key(stbuf, sizeof(stbuf), status, st_len);
        httpd_resp_set_status(r, stbuf);
    }
    if (ct && ct_len > 0) {
        rt_copy_key(ctbuf, sizeof(ctbuf), ct, ct_len);
        httpd_resp_set_type(r, ctbuf);
    }
    if ((flags & 1u) != 0u) {
        httpd_resp_set_hdr(r, "Cache-Control", "no-store");
    } else if ((flags & 2u) != 0u) {
        httpd_resp_set_hdr(r, "Cache-Control", "no-cache");
    }
    if ((flags & 4u) != 0u) {
        httpd_resp_set_hdr(r, "Content-Encoding", "gzip");
    }
    if (h1k && h1k_len > 0 && h1v) {
        rt_copy_key(k1, sizeof(k1), h1k, h1k_len);
        const size_t n1 = h1v_len < 383 ? h1v_len : 383;
        v1 = (char *)malloc(n1 + 1);
        if (!v1) {
            return (int32_t)ESP_ERR_NO_MEM;
        }
        memcpy(v1, h1v, n1);
        v1[n1] = '\0';
        httpd_resp_set_hdr(r, k1, v1);
    }
    if (h2k && h2k_len > 0 && h2v) {
        rt_copy_key(k2, sizeof(k2), h2k, h2k_len);
        const size_t n2 = h2v_len < 383 ? h2v_len : 383;
        v2 = (char *)malloc(n2 + 1);
        if (!v2) {
            free(v1);
            return (int32_t)ESP_ERR_NO_MEM;
        }
        memcpy(v2, h2v, n2);
        v2[n2] = '\0';
        httpd_resp_set_hdr(r, k2, v2);
    }
    const char *p = (body_addr && body_len > 0) ? (const char *)(uintptr_t)body_addr : NULL;
    const esp_err_t rc = httpd_resp_send(r, p, p ? (ssize_t)body_len : 0);
    if (v1) {
        mbedtls_platform_zeroize(v1, strlen(v1));
        free(v1);
    }
    if (v2) {
        mbedtls_platform_zeroize(v2, strlen(v2));
        free(v2);
    }
    return (int32_t)rc;
#else
    (void)req;
    (void)status;
    (void)st_len;
    (void)ct;
    (void)ct_len;
    (void)flags;
    (void)h1k;
    (void)h1k_len;
    (void)h1v;
    (void)h1v_len;
    (void)h2k;
    (void)h2k_len;
    (void)h2v;
    (void)h2v_len;
    (void)body_addr;
    (void)body_len;
    return 0;
#endif
}

int32_t kvm_rt_http_send_chunk_first(uint64_t req, const uint8_t *ct, size_t ct_len,
                                     const uint8_t *disp, size_t disp_len,
                                     const uint8_t *data, size_t data_len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    char ctbuf[64], dispbuf[128];
    if (ct && ct_len > 0) {
        rt_copy_key(ctbuf, sizeof(ctbuf), ct, ct_len);
        httpd_resp_set_type(r, ctbuf);
    }
    if (disp && disp_len > 0) {
        rt_copy_key(dispbuf, sizeof(dispbuf), disp, disp_len);
        httpd_resp_set_hdr(r, "Content-Disposition", dispbuf);
    }
    return (int32_t)httpd_resp_send_chunk(r, (const char *)data, (ssize_t)data_len);
#else
    (void)req;
    (void)ct;
    (void)ct_len;
    (void)disp;
    (void)disp_len;
    (void)data;
    (void)data_len;
    return 0;
#endif
}

int32_t kvm_rt_http_send_chunk_next(uint64_t req, const uint8_t *data, size_t data_len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)httpd_resp_send_chunk((httpd_req_t *)(uintptr_t)req, (const char *)data,
                                          (ssize_t)data_len);
#else
    (void)req;
    (void)data;
    (void)data_len;
    return 0;
#endif
}

int32_t kvm_rt_http_send_chunk_end(uint64_t req)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)httpd_resp_send_chunk((httpd_req_t *)(uintptr_t)req, NULL, 0);
#else
    (void)req;
    return 0;
#endif
}

int32_t kvm_rt_http_ws_recv_bin_frag(uint64_t req, uint64_t rx_addr, uint32_t rx_cap, int32_t fd,
                                     int32_t *io_asm, size_t io_len)
{
    if (!io_asm || io_len < 4) {
        return -1;
    }
    io_asm[2] = 0;
    io_asm[3] = 0;
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    httpd_ws_frame_t pkt = {0};
    esp_err_t err = httpd_ws_recv_frame(r, &pkt, 0);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    if (pkt.type == HTTPD_WS_TYPE_CLOSE) {
        return 0;
    }
    int32_t asm_fd = io_asm[0];
    uint32_t asm_len = io_asm[1] > 0 ? (uint32_t)io_asm[1] : 0u;
    if (pkt.type == HTTPD_WS_TYPE_BINARY) {
        asm_fd = fd;
        asm_len = 0u;
    } else if (pkt.type != HTTPD_WS_TYPE_CONTINUE || asm_fd != fd) {
        return (int32_t)ESP_FAIL;
    }
    if (!rx_addr || asm_len > rx_cap || pkt.len > (size_t)(rx_cap - asm_len)) {
        io_asm[0] = -1;
        io_asm[1] = 0;
        return (int32_t)ESP_FAIL;
    }
    if (pkt.len > 0) {
        pkt.payload = (uint8_t *)(uintptr_t)(rx_addr + asm_len);
        err = httpd_ws_recv_frame(r, &pkt, pkt.len);
        if (err != ESP_OK) {
            io_asm[0] = -1;
            io_asm[1] = 0;
            return (int32_t)err;
        }
        asm_len += (uint32_t)pkt.len;
    }
    if (!pkt.final) {
        io_asm[0] = asm_fd;
        io_asm[1] = (int32_t)asm_len;
        return 0;
    }
    io_asm[0] = -1;
    io_asm[1] = 0;
    if (asm_len > 0) {
        io_asm[2] = 1;
        io_asm[3] = (int32_t)asm_len;
    }
    return 0;
#else
    (void)req;
    (void)rx_addr;
    (void)rx_cap;
    (void)fd;
    return -1;
#endif
}

uint32_t kvm_rt_ota_next_part(uint64_t *out_info, size_t info_len, uint8_t *out_label,
                              size_t label_cap)
{
    if (out_info && info_len >= 2) {
        out_info[0] = 0;
        out_info[1] = 0;
    }
    if (out_label && label_cap > 0) {
        out_label[0] = 0;
    }
#ifdef ESP_PLATFORM
    const esp_partition_t *part = esp_ota_get_next_update_partition(NULL);
    if (!part) {
        return 0;
    }
    if (out_info && info_len >= 2) {
        out_info[0] = (uint64_t)(uintptr_t)part;
        out_info[1] = (uint64_t)part->size;
    }
    return rt_copy_str(out_label, label_cap, part->label);
#else
    return 0;
#endif
}

int32_t kvm_rt_ota_begin(uint64_t part_addr, uint64_t size, uint32_t *out_handle, size_t h_len)
{
    if (out_handle && h_len > 0) {
        out_handle[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!part_addr || !out_handle || h_len == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    esp_ota_handle_t h = 0;
    const size_t sz = size > 0 ? (size_t)size : OTA_WITH_SEQUENTIAL_WRITES;
    const esp_err_t err = esp_ota_begin((const esp_partition_t *)(uintptr_t)part_addr, sz, &h);
    if (err == ESP_OK) {
        out_handle[0] = (uint32_t)h;
    }
    return (int32_t)err;
#else
    (void)part_addr;
    (void)size;
    return -1;
#endif
}

int32_t kvm_rt_ota_write_raw(uint32_t handle, uint64_t data_addr, uint32_t len)
{
#ifdef ESP_PLATFORM
    if (!data_addr && len > 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)esp_ota_write((esp_ota_handle_t)handle, (const void *)(uintptr_t)data_addr,
                                  (size_t)len);
#else
    (void)handle;
    (void)data_addr;
    (void)len;
    return -1;
#endif
}

int32_t kvm_rt_ota_end(uint32_t handle)
{
#ifdef ESP_PLATFORM
    return (int32_t)esp_ota_end((esp_ota_handle_t)handle);
#else
    (void)handle;
    return -1;
#endif
}

int32_t kvm_rt_ota_abort(uint32_t handle)
{
#ifdef ESP_PLATFORM
    return (int32_t)esp_ota_abort((esp_ota_handle_t)handle);
#else
    (void)handle;
    return -1;
#endif
}

int32_t kvm_rt_ota_set_boot(uint64_t part_addr)
{
#ifdef ESP_PLATFORM
    if (!part_addr) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)esp_ota_set_boot_partition((const esp_partition_t *)(uintptr_t)part_addr);
#else
    (void)part_addr;
    return -1;
#endif
}

uint32_t kvm_rt_ota_find_slot(const uint8_t *label, size_t label_len, uint64_t *out_part,
                              size_t p_len, uint32_t *out_flags, size_t f_len, uint8_t *out_ver,
                              size_t ver_cap)
{
    if (out_part && p_len > 0) {
        out_part[0] = 0;
    }
    if (out_flags && f_len > 0) {
        out_flags[0] = 0;
    }
    if (out_ver && ver_cap > 0) {
        out_ver[0] = 0;
    }
#ifdef ESP_PLATFORM
    char lbuf[20];
    rt_copy_key(lbuf, sizeof(lbuf), label, label_len);
    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_partition_t *target =
        esp_partition_find_first(ESP_PARTITION_TYPE_APP, ESP_PARTITION_SUBTYPE_ANY, lbuf);
    const bool valid_ota = target &&
                           target->subtype >= ESP_PARTITION_SUBTYPE_APP_OTA_MIN &&
                           target->subtype <= ESP_PARTITION_SUBTYPE_APP_OTA_MAX;
    const bool is_running = valid_ota && running && target->address == running->address;
    esp_app_desc_t d = {0};
    const bool has_app_desc =
        valid_ota && !is_running && esp_ota_get_partition_description(target, &d) == ESP_OK;
    esp_ota_img_states_t st = ESP_OTA_IMG_UNDEFINED;
    const bool marked_bad = has_app_desc && esp_ota_get_state_partition(target, &st) == ESP_OK &&
                            (st == ESP_OTA_IMG_INVALID || st == ESP_OTA_IMG_ABORTED);
    const uint32_t flags = (valid_ota ? 1u : 0u) | (is_running ? 2u : 0u) |
                           (has_app_desc ? 4u : 0u) | (marked_bad ? 8u : 0u);
    if (out_part && p_len > 0 && valid_ota) {
        out_part[0] = (uint64_t)(uintptr_t)target;
    }
    if (out_flags && f_len > 0) {
        out_flags[0] = flags;
    }
    return has_app_desc ? rt_copy_str(out_ver, ver_cap, d.version) : 0u;
#else
    (void)label;
    (void)label_len;
    return 0;
#endif
}

bool kvm_rt_ota_slot_info(uint32_t idx, uint32_t *out_flags, size_t f_len, uint8_t *out_label,
                          size_t l_cap, uint8_t *out_ver, size_t v_cap)
{
    if (out_flags && f_len >= 2) {
        out_flags[0] = 5u;
        out_flags[1] = 0u;
    }
    if (out_label && l_cap > 0) {
        out_label[0] = 0;
    }
    if (out_ver && v_cap > 0) {
        out_ver[0] = 0;
    }
#ifdef ESP_PLATFORM
    const esp_partition_t *running = esp_ota_get_running_partition();
    const esp_partition_t *boot = esp_ota_get_boot_partition();
    esp_partition_iterator_t it =
        esp_partition_find(ESP_PARTITION_TYPE_APP, ESP_PARTITION_SUBTYPE_ANY, NULL);
    uint32_t seen = 0;
    bool found = false;
    for (; it != NULL; it = esp_partition_next(it)) {
        const esp_partition_t *part = esp_partition_get(it);
        if (part->subtype < ESP_PARTITION_SUBTYPE_APP_OTA_MIN ||
            part->subtype > ESP_PARTITION_SUBTYPE_APP_OTA_MAX) {
            continue;
        }
        if (seen == idx) {
            esp_app_desc_t d = {0};
            const bool has_d = esp_ota_get_partition_description(part, &d) == ESP_OK;
            esp_ota_img_states_t st = ESP_OTA_IMG_UNDEFINED;
            uint32_t st_ord = 5u;
            if (esp_ota_get_state_partition(part, &st) == ESP_OK) {
                switch (st) {
                case ESP_OTA_IMG_NEW: st_ord = 0u; break;
                case ESP_OTA_IMG_PENDING_VERIFY: st_ord = 1u; break;
                case ESP_OTA_IMG_VALID: st_ord = 2u; break;
                case ESP_OTA_IMG_INVALID: st_ord = 3u; break;
                case ESP_OTA_IMG_ABORTED: st_ord = 4u; break;
                default: st_ord = 5u; break;
                }
            }
            if (out_flags && f_len >= 2) {
                out_flags[0] = st_ord;
                out_flags[1] =
                    ((running && part->address == running->address) ? 1u : 0u) |
                    ((boot && part->address == boot->address) ? 2u : 0u);
            }
            (void)rt_copy_str(out_label, l_cap, part->label);
            (void)rt_copy_str(out_ver, v_cap, has_d ? d.version : "");
            found = true;
            break;
        }
        seen++;
    }
    esp_partition_iterator_release(it);
    return found;
#else
    (void)idx;
    return false;
#endif
}

void kvm_rt_app_info(uint8_t *out_proj, size_t p_cap, uint8_t *out_ver, size_t v_cap,
                     uint8_t *out_date, size_t d_cap, uint8_t *out_time, size_t t_cap,
                     uint8_t *out_idf, size_t i_cap)
{
#ifdef ESP_PLATFORM
    const esp_app_desc_t *app = esp_app_get_description();
    (void)rt_copy_str(out_proj, p_cap, app ? app->project_name : "");
    (void)rt_copy_str(out_ver, v_cap, app ? app->version : "");
    (void)rt_copy_str(out_date, d_cap, app ? app->date : "");
    (void)rt_copy_str(out_time, t_cap, app ? app->time : "");
    (void)rt_copy_str(out_idf, i_cap, app ? app->idf_ver : "");
#else
    (void)rt_copy_str(out_proj, p_cap, "espkvm");
    (void)rt_copy_str(out_ver, v_cap, "host");
    (void)rt_copy_str(out_date, d_cap, "");
    (void)rt_copy_str(out_time, t_cap, "");
    (void)rt_copy_str(out_idf, i_cap, "");
#endif
}

bool kvm_rt_coredump_enabled(void)
{
#if defined(ESP_PLATFORM) && CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH
    return true;
#else
    return false;
#endif
}

uint32_t kvm_rt_coredump_check(void)
{
#if defined(ESP_PLATFORM) && CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH
    size_t addr = 0, size = 0;
    if (esp_core_dump_image_check() == ESP_OK && esp_core_dump_image_get(&addr, &size) == ESP_OK) {
        return (uint32_t)size;
    }
#endif
    return 0;
}

bool kvm_rt_coredump_find(uint64_t *out_ps, size_t len)
{
    if (out_ps && len >= 2) {
        out_ps[0] = 0;
        out_ps[1] = 0;
    }
#if defined(ESP_PLATFORM) && CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH
    size_t addr = 0, size = 0;
    const esp_partition_t *part = esp_partition_find_first(
        ESP_PARTITION_TYPE_DATA, ESP_PARTITION_SUBTYPE_DATA_COREDUMP, NULL);
    if (!part || esp_core_dump_image_get(&addr, &size) != ESP_OK || size == 0 ||
        size > part->size) {
        return false;
    }
    if (out_ps && len >= 2) {
        out_ps[0] = (uint64_t)(uintptr_t)part;
        out_ps[1] = (uint64_t)size;
    }
    return true;
#else
    return false;
#endif
}

int32_t kvm_rt_part_read(uint64_t part_addr, uint32_t off, uint8_t *dst, size_t dst_len)
{
#ifdef ESP_PLATFORM
    if (!part_addr || (!dst && dst_len > 0)) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)esp_partition_read((const esp_partition_t *)(uintptr_t)part_addr, (size_t)off,
                                       dst, dst_len);
#else
    (void)part_addr;
    (void)off;
    (void)dst;
    (void)dst_len;
    return -1;
#endif
}

int32_t kvm_rt_coredump_erase(void)
{
#if defined(ESP_PLATFORM) && CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH
    return (int32_t)esp_core_dump_image_erase();
#else
    return -1;
#endif
}

uint32_t kvm_rt_chip_rev(void)
{
#ifdef ESP_PLATFORM
    esp_chip_info_t chip;
    esp_chip_info(&chip);
    return (uint32_t)chip.revision;
#else
    return 0;
#endif
}

void kvm_rt_nvs_stats(uint32_t *out3, size_t len)
{
    if (!out3 || len < 3) {
        return;
    }
    out3[0] = 0;
    out3[1] = 0;
    out3[2] = 0;
#ifdef ESP_PLATFORM
    nvs_stats_t nvs = {0};
    (void)nvs_get_stats(NULL, &nvs);
    out3[0] = (uint32_t)nvs.used_entries;
    out3[1] = (uint32_t)nvs.free_entries;
    out3[2] = (uint32_t)nvs.total_entries;
#endif
}

void kvm_rt_heap_stats(uint32_t *out7, size_t len)
{
    if (!out7 || len < 7) {
        return;
    }
    for (size_t i = 0; i < 7; i++) {
        out7[i] = 0;
    }
#ifdef ESP_PLATFORM
    out7[0] = (uint32_t)esp_get_free_heap_size();
    out7[1] = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_SPIRAM);
    out7[2] = (uint32_t)heap_caps_get_largest_free_block(MALLOC_CAP_SPIRAM);
    out7[3] = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_INTERNAL);
    out7[4] = (uint32_t)heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL);
    out7[5] = (uint32_t)heap_caps_get_minimum_free_size(MALLOC_CAP_INTERNAL);
    out7[6] = (uint32_t)heap_caps_get_free_size(MALLOC_CAP_DMA | MALLOC_CAP_INTERNAL);
#endif
}

/* Streaming HTTPS client wrapper (for fw_install and url_media). */
#ifdef ESP_PLATFORM
static const int *rt_chacha_suites(void)
{
    static int list[4];
    static bool built;
    if (!built) {
        built = true;
        static const int want[] = {0xCCA9, 0xCCA8, 0xCCAA};
        const int *have = esp_tls_get_ciphersuites_list();
        size_t n = 0;
        for (size_t i = 0; i < sizeof(want) / sizeof(want[0]); i++) {
            for (const int *h = have; h && *h; h++) {
                if (*h == want[i]) {
                    list[n++] = want[i];
                    break;
                }
            }
        }
        list[n] = 0;
    }
    return list[0] ? list : NULL;
}

esp_transport_handle_t kvm_web_chacha_transport(void)
{
    const int *suites = rt_chacha_suites();
    if (!suites) {
        return NULL;
    }
    esp_transport_handle_t ssl = esp_transport_ssl_init();
    if (!ssl) {
        return NULL;
    }
    esp_transport_set_default_port(ssl, 443);
    esp_transport_ssl_crt_bundle_attach(ssl, esp_crt_bundle_attach);
    esp_transport_ssl_set_ciphersuites_list(ssl, suites);
    return ssl;
}

typedef struct {
    esp_http_client_handle_t client;
    esp_transport_handle_t tls;
} rt_httpc_t;
#endif

uint64_t kvm_rt_httpc_open(const uint8_t *url, size_t url_len, int32_t timeout_ms, int32_t buf_sz,
                           uint32_t flags)
{
#ifdef ESP_PLATFORM
    if (!url || url_len == 0) {
        return 0;
    }
    char *ubuf = rt_dup_slice(url, url_len);
    if (!ubuf) {
        return 0;
    }
    rt_httpc_t *wrap = (rt_httpc_t *)calloc(1, sizeof(*wrap));
    if (!wrap) {
        free(ubuf);
        return 0;
    }
    if ((flags & 1u) != 0u) {
        wrap->tls = kvm_web_chacha_transport();
    }
    esp_http_client_config_t cfg = {
        .url = ubuf,
        .timeout_ms = timeout_ms,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .buffer_size = buf_sz,
        .buffer_size_tx = buf_sz,
        .disable_auto_redirect = true,
        .keep_alive_enable = (flags & 2u) != 0u,
        .transport = wrap->tls,
    };
    wrap->client = esp_http_client_init(&cfg);
    free(ubuf);
    if (!wrap->client) {
        if (wrap->tls) {
            esp_transport_destroy(wrap->tls);
        }
        free(wrap);
        return 0;
    }
    return (uint64_t)(uintptr_t)wrap;
#else
    (void)url;
    (void)url_len;
    (void)timeout_ms;
    (void)buf_sz;
    (void)flags;
    return 0;
#endif
}

int32_t kvm_rt_httpc_connect(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (!h) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)esp_http_client_open(((rt_httpc_t *)(uintptr_t)h)->client, 0);
#else
    (void)h;
    return -1;
#endif
}

int32_t kvm_rt_httpc_fetch_headers(uint64_t h, int64_t *out_sl, size_t len)
{
    if (out_sl && len >= 2) {
        out_sl[0] = 0;
        out_sl[1] = 0;
    }
#ifdef ESP_PLATFORM
    if (!h) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    esp_http_client_handle_t c = ((rt_httpc_t *)(uintptr_t)h)->client;
    const int64_t total = esp_http_client_fetch_headers(c);
    const int status = esp_http_client_get_status_code(c);
    if (out_sl && len >= 2) {
        out_sl[0] = (int64_t)status;
        out_sl[1] = total;
    }
    return 0;
#else
    (void)h;
    return -1;
#endif
}

int32_t kvm_rt_httpc_redirect(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (!h) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    esp_http_client_handle_t c = ((rt_httpc_t *)(uintptr_t)h)->client;
    const esp_err_t err = esp_http_client_set_redirection(c);
    (void)esp_http_client_close(c);
    return (int32_t)err;
#else
    (void)h;
    return -1;
#endif
}

void kvm_rt_httpc_close(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (h) {
        (void)esp_http_client_close(((rt_httpc_t *)(uintptr_t)h)->client);
    }
#else
    (void)h;
#endif
}

int32_t kvm_rt_httpc_read_raw(uint64_t h, uint64_t dst_addr, uint32_t want, uint8_t *out_eagain,
                              size_t ea_len)
{
    if (out_eagain && ea_len > 0) {
        out_eagain[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!h || (!dst_addr && want > 0)) {
        return -1;
    }
    const int n = esp_http_client_read(((rt_httpc_t *)(uintptr_t)h)->client,
                                       (char *)(uintptr_t)dst_addr, (int)want);
    if (out_eagain && ea_len > 0) {
        out_eagain[0] = (n == -ESP_ERR_HTTP_EAGAIN) ? 1u : 0u;
    }
    return (int32_t)n;
#else
    (void)h;
    (void)dst_addr;
    (void)want;
    return -1;
#endif
}

bool kvm_rt_httpc_tls_oom(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (!h) {
        return false;
    }
    esp_transport_handle_t tls = ((rt_httpc_t *)(uintptr_t)h)->tls;
    if (!tls) {
        return false;
    }
    const esp_tls_error_handle_t e = esp_transport_get_error_handle(tls);
    return e && e->esp_tls_error_code == -MBEDTLS_ERR_SSL_ALLOC_FAILED;
#else
    (void)h;
    return false;
#endif
}

void kvm_rt_httpc_close_free(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (!h) {
        return;
    }
    rt_httpc_t *wrap = (rt_httpc_t *)(uintptr_t)h;
    if (wrap->client) {
        (void)esp_http_client_close(wrap->client);
        (void)esp_http_client_cleanup(wrap->client);
    }
    if (wrap->tls) {
        esp_transport_destroy(wrap->tls);
    }
    free(wrap);
#else
    (void)h;
#endif
}

/* IPv6 & netif OS primitives. */
#if defined(ESP_PLATFORM) && CONFIG_LWIP_IPV6
static uint8_t rt_ip6_rank(const esp_ip6_addr_t *addr)
{
    switch (esp_netif_ip6_get_addr_type((esp_ip6_addr_t *)addr)) {
    case ESP_IP6_ADDR_IS_GLOBAL: return 3u;
    case ESP_IP6_ADDR_IS_UNIQUE_LOCAL: return 2u;
    case ESP_IP6_ADDR_IS_SITE_LOCAL: return 1u;
    default: return 0u;
    }
}

typedef void (*rt_ip6_got_fn_t)(uint64_t ev_netif, uint64_t text_ptr, uint32_t text_len,
                                int32_t rank);

static void rt_ip6_event_trampoline(void *arg, esp_event_base_t base, int32_t id, void *data)
{
    (void)base;
    (void)id;
    rt_ip6_got_fn_t cb = (rt_ip6_got_fn_t)(uintptr_t)arg;
    ip_event_got_ip6_t *e = (ip_event_got_ip6_t *)data;
    if (!cb || !e) {
        return;
    }
    char text[46] = {0};
    inet_ntop(AF_INET6, e->ip6_info.ip.addr, text, (socklen_t)sizeof(text));
    cb((uint64_t)(uintptr_t)e->esp_netif, (uint64_t)(uintptr_t)text, (uint32_t)strlen(text),
       (int32_t)rt_ip6_rank(&e->ip6_info.ip));
}
#endif

bool kvm_rt_ip6_compiled(void)
{
#if defined(ESP_PLATFORM) && CONFIG_LWIP_IPV6
    return true;
#else
    return false;
#endif
}

int32_t kvm_rt_ip6_start(uint64_t netif, uint64_t cb_addr)
{
#if defined(ESP_PLATFORM) && CONFIG_LWIP_IPV6
    if (!netif) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    (void)esp_event_handler_register(IP_EVENT, IP_EVENT_GOT_IP6, rt_ip6_event_trampoline,
                                     (void *)(uintptr_t)cb_addr);
    return (int32_t)esp_netif_create_ip6_linklocal((esp_netif_t *)(uintptr_t)netif);
#else
    (void)netif;
    (void)cb_addr;
    return -1;
#endif
}

int32_t kvm_rt_ip6_get_all(uint64_t netif, uint8_t *out_flat, size_t flat_len, uint8_t *out_ranks,
                           size_t ranks_len)
{
#if defined(ESP_PLATFORM) && CONFIG_LWIP_IPV6
    if (!netif || !out_flat || !out_ranks || ranks_len == 0) {
        return 0;
    }
    esp_ip6_addr_t all[CONFIG_LWIP_IPV6_NUM_ADDRESSES];
    int n = esp_netif_get_all_ip6((esp_netif_t *)(uintptr_t)netif, all);
    if (n <= 0) {
        return 0;
    }
    const size_t max_slots = flat_len / 46u;
    size_t lim = ranks_len < max_slots ? ranks_len : max_slots;
    if ((size_t)n > lim) {
        n = (int)lim;
    }
    for (int i = 0; i < n; i++) {
        char *dst = (char *)(out_flat + (size_t)i * 46u);
        dst[0] = '\0';
        inet_ntop(AF_INET6, all[i].addr, dst, 46u);
        dst[45] = '\0';
        out_ranks[i] = rt_ip6_rank(&all[i]);
    }
    return (int32_t)n;
#else
    (void)netif;
    (void)out_flat;
    (void)flat_len;
    (void)out_ranks;
    (void)ranks_len;
    return 0;
#endif
}

bool kvm_rt_ip6_call_identity_cb(uint64_t cb_addr, const uint8_t *global, size_t g_len,
                                 const uint8_t *ula, size_t u_len)
{
    if (!cb_addr) {
        return false;
    }
    char gb[46], ub[46];
    rt_copy_key(gb, sizeof(gb), global, g_len);
    rt_copy_key(ub, sizeof(ub), ula, u_len);
    bool (*fn)(const char *, const char *) = (bool (*)(const char *, const char *))(uintptr_t)cb_addr;
    return fn(gb, ub);
}

void kvm_rt_netif_ip4_mac(uint8_t *out_ip4, size_t ip4_cap, uint8_t *out_mac, size_t mac_cap)
{
    if (out_ip4 && ip4_cap > 0) {
        out_ip4[0] = 0;
    }
    if (out_mac && mac_cap > 0) {
        out_mac[0] = 0;
    }
#ifdef ESP_PLATFORM
    esp_netif_t *netif = esp_netif_get_default_netif();
    if (!netif) {
        return;
    }
    esp_netif_ip_info_t ip4_info;
    if (out_ip4 && ip4_cap > 0 && esp_netif_get_ip_info(netif, &ip4_info) == ESP_OK &&
        ip4_info.ip.addr != 0) {
        snprintf((char *)out_ip4, ip4_cap, IPSTR, IP2STR(&ip4_info.ip));
    }
    uint8_t mac_raw[6] = {0};
    if (out_mac && mac_cap > 0 && esp_netif_get_mac(netif, mac_raw) == ESP_OK) {
        snprintf((char *)out_mac, mac_cap, "%02X:%02X:%02X:%02X:%02X:%02X", mac_raw[0], mac_raw[1],
                 mac_raw[2], mac_raw[3], mac_raw[4], mac_raw[5]);
    }
#endif
}

/* Thin adapters to remaining C components for Wave 3B. */
extern void kvm_net_name_taken(char *lan, size_t lan_len, char *tailnet, size_t tailnet_len);
extern bool capture_csi_link_last_flat(uint32_t *out, size_t len);
extern bool capture_source_power_known(void);
extern size_t kvm_log_tail_capacity(void);
extern size_t kvm_log_capacity(void);
extern size_t kvm_log_tail(uint64_t *pos, char *out, size_t cap, uint64_t *head);
extern size_t kvm_log_read(char *out, size_t cap);
extern size_t usb_hid_probe_trace(char *out, size_t cap);
extern const char *usb_hid_pad_kind(void);
extern void usb_hid_msc_set_type(bool cdrom);

void kvm_rt_eth_link_info(int32_t *out2, size_t len)
{
    bool up = false;
    int mbps = 0;
    kvm_eth_link(&up, &mbps);
    if (out2 && len >= 2) {
        out2[0] = up ? 1 : 0;
        out2[1] = (int32_t)mbps;
    }
}

void kvm_rt_net_name_taken(uint8_t *out_lan, size_t lan_cap, uint8_t *out_ts, size_t ts_cap)
{
    if (out_lan && lan_cap > 0) {
        out_lan[0] = 0;
    }
    if (out_ts && ts_cap > 0) {
        out_ts[0] = 0;
    }
    kvm_net_name_taken((char *)out_lan, lan_cap, (char *)out_ts, ts_cap);
}

uint32_t kvm_rt_default_hostname(uint8_t *out, size_t cap)
{
#ifdef CONFIG_KVM_MDNS_HOSTNAME
    return rt_copy_str(out, cap, CONFIG_KVM_MDNS_HOSTNAME);
#else
    return rt_copy_str(out, cap, "espkvm");
#endif
}

int32_t kvm_rt_gpio_install_isr_service(void)
{
#ifdef ESP_PLATFORM
    return (int32_t)gpio_install_isr_service(0);
#else
    return 0;
#endif
}

bool kvm_rt_capture_csi_link(uint32_t *out6, size_t len)
{
    return capture_csi_link_last_flat(out6, len);
}

bool kvm_rt_capture_source_power_known(void) { return capture_source_power_known(); }

uint32_t kvm_rt_log_tail_cap(void) { return (uint32_t)kvm_log_tail_capacity(); }
uint32_t kvm_rt_log_cap(void) { return (uint32_t)kvm_log_capacity(); }

uint32_t kvm_rt_log_tail_raw(uint64_t *io_ph, size_t ph_len, uint64_t dst_addr, uint32_t cap)
{
    if (!io_ph || ph_len < 2 || !dst_addr || cap == 0) {
        return 0;
    }
    uint64_t pos = io_ph[0];
    uint64_t head = 0;
    const size_t n = kvm_log_tail(&pos, (char *)(uintptr_t)dst_addr, (size_t)cap, &head);
    io_ph[0] = pos;
    io_ph[1] = head;
    return (uint32_t)n;
}

uint32_t kvm_rt_log_read_raw(uint64_t dst_addr, uint32_t cap)
{
    if (!dst_addr || cap == 0) {
        return 0;
    }
    return (uint32_t)kvm_log_read((char *)(uintptr_t)dst_addr, (size_t)cap);
}

uint32_t kvm_rt_usb_probe_trace(uint8_t *out, size_t cap)
{
    if (!out || cap == 0) {
        return 0;
    }
    out[0] = 0;
    usb_hid_probe_trace((char *)out, cap);
    out[cap - 1] = 0;
    return (uint32_t)strnlen((const char *)out, cap - 1);
}

uint32_t kvm_rt_usb_pad_kind(uint8_t *out, size_t cap)
{
    return rt_copy_str(out, cap, usb_hid_pad_kind());
}

void kvm_rt_usb_msc_set_type(bool cdrom) { usb_hid_msc_set_type(cdrom); }

/* ---- Wave 3C primitives: crypto/zeroize, OIDC HTTPS, URL-media HTTP, HTTP async/headers, auth ---- */

void kvm_rt_zeroize_raw(uint64_t addr, uint64_t len)
{
    if (!addr || len == 0) {
        return;
    }
#ifdef ESP_PLATFORM
    mbedtls_platform_zeroize((void *)(uintptr_t)addr, (size_t)len);
#else
    volatile uint8_t *p = (volatile uint8_t *)(uintptr_t)addr;
    for (uint64_t i = 0; i < len; i++) {
        p[i] = 0;
    }
#endif
}

void kvm_rt_zeroize_slice(uint8_t *buf, size_t len)
{
    if (!buf || len == 0) {
        return;
    }
#ifdef ESP_PLATFORM
    mbedtls_platform_zeroize(buf, len);
#else
    volatile uint8_t *p = (volatile uint8_t *)buf;
    for (size_t i = 0; i < len; i++) {
        p[i] = 0;
    }
#endif
}

bool kvm_rt_sntp_synced(void)
{
#ifdef ESP_PLATFORM
    return esp_sntp_get_sync_status() == SNTP_SYNC_STATUS_COMPLETED;
#else
    return false;
#endif
}

KVM_RT_HOST_WEAK bool kvm_rt_random_bytes(uint8_t *out, size_t len)
{
    if (!out || len == 0) {
        return false;
    }
#ifdef ESP_PLATFORM
    return psa_generate_random(out, len) == PSA_SUCCESS;
#else
    memset(out, 0, len);
    return false;
#endif
}

KVM_RT_HOST_WEAK bool kvm_rt_oidc_rs256(const uint8_t *n, size_t nlen, const uint8_t *e,
                                        size_t elen, const uint8_t *data, size_t dlen,
                                        const uint8_t *sig, size_t slen)
{
#ifdef ESP_PLATFORM
    if (!n || !e || !data || !sig || nlen == 0 || elen == 0 || slen == 0) {
        return false;
    }
    uint8_t der[544], *end = der + sizeof(der), *p = end;
    if (mbedtls_asn1_write_integer(&p, der, e, elen) < 0 ||
        mbedtls_asn1_write_integer(&p, der, n, nlen) < 0 ||
        mbedtls_asn1_write_len(&p, der, (size_t)(end - p)) < 0 ||
        mbedtls_asn1_write_tag(&p, der, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) < 0) {
        return false;
    }
    const psa_algorithm_t alg = PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256);
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_RSA_PUBLIC_KEY);
    psa_set_key_algorithm(&attributes, alg);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_MESSAGE);
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;
    if (psa_import_key(&attributes, p, (size_t)(end - p), &key) != PSA_SUCCESS) {
        return false;
    }
    const bool ok = psa_verify_message(key, alg, data, dlen, sig, slen) == PSA_SUCCESS;
    (void)psa_destroy_key(key);
    return ok;
#else
    (void)n;
    (void)nlen;
    (void)e;
    (void)elen;
    (void)data;
    (void)dlen;
    (void)sig;
    (void)slen;
    return false;
#endif
}

#if defined(ESP_PLATFORM) && !defined(MBEDTLS_HAVE_TIME_DATE)
extern int esp_crt_verify_callback(void *, mbedtls_x509_crt *, int, uint32_t *);

static int rt_oidc_check_time(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    struct tm utc;
    const time_t now = time(NULL);
    if (!gmtime_r(&now, &utc)) {
        return MBEDTLS_ERR_X509_FATAL_ERROR;
    }
    mbedtls_x509_time t = {utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
                           utc.tm_hour,        utc.tm_min,     utc.tm_sec};
    if (mbedtls_x509_time_cmp(&t, &crt->valid_from) < 0) {
        *flags |= MBEDTLS_X509_BADCERT_FUTURE;
    }
    if (mbedtls_x509_time_cmp(&t, &crt->valid_to) > 0) {
        *flags |= MBEDTLS_X509_BADCERT_EXPIRED;
    }
    return esp_crt_verify_callback(ctx, crt, depth, flags);
}
#endif

#ifdef ESP_PLATFORM
static esp_err_t rt_oidc_attach_bundle(void *conf)
{
    const esp_err_t rc = esp_crt_bundle_attach(conf);
#if !defined(MBEDTLS_HAVE_TIME_DATE)
    if (rc == ESP_OK && conf) {
        mbedtls_ssl_conf_verify(conf, rt_oidc_check_time, NULL);
    }
#endif
    return rc;
}
#endif

KVM_RT_HOST_WEAK int32_t kvm_rt_oidc_https_raw(const uint8_t *url, size_t url_len,
                                               const uint8_t *form, size_t form_len, bool has_form,
                                               uint64_t dst_addr, uint32_t dst_cap)
{
#ifdef ESP_PLATFORM
    if (!url || url_len < 8 || memcmp(url, "https://", 8) != 0 || !dst_addr || dst_cap < 2) {
        return -1;
    }
    char *ubuf = rt_dup_slice(url, url_len);
    if (!ubuf) {
        return -1;
    }
    const esp_http_client_config_t config = {
        .url = ubuf,
        .method = has_form ? HTTP_METHOD_POST : HTTP_METHOD_GET,
        .crt_bundle_attach = rt_oidc_attach_bundle,
        .disable_auto_redirect = true,
        .timeout_ms = 5000,
        .buffer_size = 2048,
    };
    esp_http_client_handle_t client = esp_http_client_init(&config);
    free(ubuf);
    if (!client) {
        return -1;
    }
    int32_t res = -1;
    const int flen = has_form ? (int)form_len : 0;
    if (esp_http_client_set_header(client, "Accept", "application/json") != ESP_OK ||
        (has_form && esp_http_client_set_header(client, "Content-Type",
                                                "application/x-www-form-urlencoded") != ESP_OK) ||
        esp_http_client_open(client, flen) != ESP_OK ||
        (has_form && flen > 0 && esp_http_client_write(client, (const char *)form, flen) != flen)) {
        goto done;
    }
    const int64_t size = esp_http_client_fetch_headers(client);
    const uint32_t max_body = dst_cap - 1u;
    if (size < 0 || size > (int64_t)max_body || esp_http_client_get_status_code(client) != 200) {
        goto done;
    }
    char *out = (char *)(uintptr_t)dst_addr;
    uint32_t got = 0;
    const int64_t deadline = esp_timer_get_time() + 10000000LL;
    while (got <= max_body && esp_timer_get_time() < deadline) {
        const uint32_t left = (max_body + 1u) - got;
        const int want = left < 2048u ? (int)left : 2048;
        const int n = esp_http_client_read(client, out + got, want);
        if (n < 0) {
            goto done;
        }
        if (n == 0) {
            if (esp_http_client_is_complete_data_received(client)) {
                out[got] = '\0';
                res = (int32_t)got;
            }
            break;
        }
        got += (uint32_t)n;
    }
done:
    if (res < 0) {
        mbedtls_platform_zeroize((void *)(uintptr_t)dst_addr, dst_cap);
    }
    (void)esp_http_client_close(client);
    (void)esp_http_client_cleanup(client);
    return res;
#else
    (void)url;
    (void)url_len;
    (void)form;
    (void)form_len;
    (void)has_form;
    (void)dst_addr;
    (void)dst_cap;
    return -1;
#endif
}

/* URL-media HTTP Range client wrapper (weak on host for test_url_media.c). */
#ifdef ESP_PLATFORM
typedef struct {
    esp_http_client_handle_t client;
    esp_transport_handle_t tls;
    int64_t range_first;
    int64_t range_total;
} rt_url_http_t;

static esp_err_t rt_url_http_event(esp_http_client_event_t *e)
{
    rt_url_http_t *w = (rt_url_http_t *)e->user_data;
    if (w && e->event_id == HTTP_EVENT_ON_HEADER && e->header_key &&
        strcasecmp(e->header_key, "Content-Range") == 0) {
        const char *v = e->header_value ? e->header_value : "";
        int64_t ft[2] = {-1, -1};
        kvm_blood_url_media_parse_content_range((const uint8_t *)v, strlen(v), ft, 2);
        w->range_first = ft[0];
        w->range_total = ft[1];
    }
    return ESP_OK;
}
#endif

KVM_RT_HOST_WEAK uint64_t kvm_rt_url_http_open(const uint8_t *url, size_t url_len,
                                               int32_t timeout_ms, int32_t buf_sz, bool no_chacha)
{
#ifdef ESP_PLATFORM
    if (!url || url_len == 0) {
        return 0;
    }
    char *ubuf = rt_dup_slice(url, url_len);
    if (!ubuf) {
        return 0;
    }
    rt_url_http_t *w = (rt_url_http_t *)calloc(1, sizeof(*w));
    if (!w) {
        free(ubuf);
        return 0;
    }
    w->range_first = -1;
    w->range_total = -1;
    if (!no_chacha && url_len >= 8 && memcmp(url, "https://", 8) == 0) {
        w->tls = kvm_web_chacha_transport();
    }
    esp_http_client_config_t cfg = {
        .url = ubuf,
        .timeout_ms = timeout_ms,
        .crt_bundle_attach = esp_crt_bundle_attach,
        .buffer_size = buf_sz,
        .buffer_size_tx = buf_sz,
        .disable_auto_redirect = true,
        .transport = w->tls,
        .event_handler = rt_url_http_event,
        .user_data = w,
    };
    w->client = esp_http_client_init(&cfg);
    free(ubuf);
    if (!w->client) {
        if (w->tls) {
            esp_transport_destroy(w->tls);
        }
        free(w);
        return 0;
    }
    return (uint64_t)(uintptr_t)w;
#else
    (void)url;
    (void)url_len;
    (void)timeout_ms;
    (void)buf_sz;
    (void)no_chacha;
    return 0;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_url_http_request(uint64_t h, uint64_t off, uint32_t len, bool reuse,
                                                 int64_t *out_meta, size_t meta_len)
{
    if (out_meta && meta_len >= 4) {
        out_meta[0] = 0;
        out_meta[1] = -1;
        out_meta[2] = -1;
        out_meta[3] = -1;
    }
#ifdef ESP_PLATFORM
    if (!h || len == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    rt_url_http_t *w = (rt_url_http_t *)(uintptr_t)h;
    char range[48];
    snprintf(range, sizeof(range), "bytes=%llu-%llu", (unsigned long long)off,
             (unsigned long long)(off + len - 1u));
    (void)esp_http_client_set_header(w->client, "Range", range);
    w->range_first = -1;
    w->range_total = -1;
    esp_err_t err;
    if (reuse) {
        err = esp_http_client_prepare(w->client);
        if (err == ESP_OK) {
            err = esp_http_client_request_send(w->client, 0);
        }
    } else {
        err = esp_http_client_open(w->client, 0);
        const int fd = (err == ESP_OK) ? esp_http_client_get_socket(w->client) : -1;
        if (fd >= 0) {
            const int one = 1;
            (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
        }
    }
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    const int64_t clen = esp_http_client_fetch_headers(w->client);
    const int status = esp_http_client_get_status_code(w->client);
    if (out_meta && meta_len >= 4) {
        out_meta[0] = (int64_t)status;
        out_meta[1] = clen;
        out_meta[2] = w->range_first;
        out_meta[3] = w->range_total;
    }
    return clen < 0 ? (int32_t)ESP_FAIL : 0;
#else
    (void)h;
    (void)off;
    (void)len;
    (void)reuse;
    return -1;
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_url_http_redirect(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (h) {
        rt_url_http_t *w = (rt_url_http_t *)(uintptr_t)h;
        (void)esp_http_client_set_redirection(w->client);
        (void)esp_http_client_close(w->client);
    }
#else
    (void)h;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_url_http_read_raw(uint64_t h, uint64_t dst_addr, uint32_t want)
{
#ifdef ESP_PLATFORM
    if (!h || (!dst_addr && want > 0)) {
        return -1;
    }
    return (int32_t)esp_http_client_read(((rt_url_http_t *)(uintptr_t)h)->client,
                                         (char *)(uintptr_t)dst_addr, (int)want);
#else
    (void)h;
    (void)dst_addr;
    (void)want;
    return -1;
#endif
}

KVM_RT_HOST_WEAK bool kvm_rt_url_http_is_persistent(uint64_t h)
{
#ifdef ESP_PLATFORM
    return h ? esp_http_client_is_persistent_connection(((rt_url_http_t *)(uintptr_t)h)->client)
             : false;
#else
    (void)h;
    return false;
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_url_http_close(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (h) {
        (void)esp_http_client_close(((rt_url_http_t *)(uintptr_t)h)->client);
    }
#else
    (void)h;
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_url_http_drop(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (!h) {
        return;
    }
    rt_url_http_t *w = (rt_url_http_t *)(uintptr_t)h;
    if (w->client) {
        (void)esp_http_client_close(w->client);
        (void)esp_http_client_cleanup(w->client);
    }
    if (w->tls) {
        esp_transport_destroy(w->tls);
    }
    free(w);
#else
    (void)h;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_url_media_insert(const uint64_t *meta_u64, size_t n64,
                                                 const uint32_t *meta_u32, size_t n32,
                                                 const uint8_t *name, size_t name_len)
{
    return kvm_blood_media_insert(meta_u64, n64, meta_u32, n32, name, name_len);
}

KVM_RT_HOST_WEAK void kvm_rt_url_media_eject(uint64_t ops_id)
{
    kvm_blood_media_eject_ops(ops_id);
}

/* HTTP server header/query/async/work-queue/chunked-JSON helpers. */
int32_t kvm_rt_http_get_hdr(uint64_t req, const uint8_t *name, size_t name_len, uint8_t *out,
                            size_t out_cap)
{
    if (out && out_cap > 0) {
        out[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!req || !name || name_len == 0 || !out || out_cap == 0) {
        return -1;
    }
    char nbuf[48];
    rt_copy_key(nbuf, sizeof(nbuf), name, name_len);
    if (httpd_req_get_hdr_value_str((httpd_req_t *)(uintptr_t)req, nbuf, (char *)out, out_cap) !=
        ESP_OK) {
        out[0] = 0;
        return -1;
    }
    out[out_cap - 1] = 0;
    return (int32_t)strnlen((const char *)out, out_cap - 1);
#else
    (void)req;
    (void)name;
    (void)name_len;
    return -1;
#endif
}

uint32_t kvm_rt_http_get_hdr_len(uint64_t req, const uint8_t *name, size_t name_len)
{
#ifdef ESP_PLATFORM
    if (!req || !name || name_len == 0) {
        return 0;
    }
    char nbuf[48];
    rt_copy_key(nbuf, sizeof(nbuf), name, name_len);
    return (uint32_t)httpd_req_get_hdr_value_len((httpd_req_t *)(uintptr_t)req, nbuf);
#else
    (void)req;
    (void)name;
    (void)name_len;
    return 0;
#endif
}

int32_t kvm_rt_http_get_hdr_raw(uint64_t req, const uint8_t *name, size_t name_len,
                                uint64_t dst_addr, uint32_t dst_cap)
{
    if (dst_addr && dst_cap > 0) {
        ((uint8_t *)(uintptr_t)dst_addr)[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!req || !name || name_len == 0 || !dst_addr || dst_cap == 0) {
        return -1;
    }
    char nbuf[48];
    rt_copy_key(nbuf, sizeof(nbuf), name, name_len);
    char *dst = (char *)(uintptr_t)dst_addr;
    if (httpd_req_get_hdr_value_str((httpd_req_t *)(uintptr_t)req, nbuf, dst, (size_t)dst_cap) !=
        ESP_OK) {
        dst[0] = 0;
        return -1;
    }
    dst[dst_cap - 1] = 0;
    return (int32_t)strnlen(dst, (size_t)(dst_cap - 1));
#else
    (void)req;
    (void)name;
    (void)name_len;
    return -1;
#endif
}

int32_t kvm_rt_http_query_str_raw(uint64_t req, uint64_t dst_addr, uint32_t dst_cap)
{
    if (dst_addr && dst_cap > 0) {
        ((uint8_t *)(uintptr_t)dst_addr)[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!req || !dst_addr || dst_cap < 2) {
        return -1;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    const size_t qlen = httpd_req_get_url_query_len(r);
    if (qlen == 0 || qlen >= (size_t)dst_cap) {
        return -1;
    }
    char *dst = (char *)(uintptr_t)dst_addr;
    if (httpd_req_get_url_query_str(r, dst, qlen + 1) != ESP_OK) {
        dst[0] = 0;
        return -1;
    }
    dst[qlen] = '\0';
    return (int32_t)qlen;
#else
    (void)req;
    return -1;
#endif
}

uint64_t kvm_rt_http_req_handle(uint64_t req)
{
#ifdef ESP_PLATFORM
    return req ? (uint64_t)(uintptr_t)((httpd_req_t *)(uintptr_t)req)->handle : 0u;
#else
    (void)req;
    return 0u;
#endif
}

int32_t kvm_rt_http_async_begin(uint64_t req, uint64_t *out_req, size_t out_len)
{
    if (out_req && out_len > 0) {
        out_req[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!req || !out_req || out_len == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *copy = NULL;
    const esp_err_t err = httpd_req_async_handler_begin((httpd_req_t *)(uintptr_t)req, &copy);
    if (err == ESP_OK) {
        kvm_blood_mem_svc_async_mark((int32_t)httpd_req_to_sockfd(copy), true);
        out_req[0] = (uint64_t)(uintptr_t)copy;
    }
    return (int32_t)err;
#else
    (void)req;
    return -1;
#endif
}

int32_t kvm_rt_http_async_complete(uint64_t req)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    kvm_blood_mem_svc_async_mark((int32_t)httpd_req_to_sockfd(r), false);
    return (int32_t)httpd_req_async_handler_complete(r);
#else
    (void)req;
    return -1;
#endif
}

int32_t kvm_rt_httpd_queue_work(uint64_t hd, uint64_t fn_addr, uint64_t arg)
{
#ifdef ESP_PLATFORM
    if (!hd || !fn_addr) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)httpd_queue_work((httpd_handle_t)(uintptr_t)hd,
                                     (httpd_work_fn_t)(uintptr_t)fn_addr, (void *)(uintptr_t)arg);
#else
    (void)hd;
    (void)fn_addr;
    (void)arg;
    return -1;
#endif
}

int32_t kvm_rt_http_send_chunk_json_first(uint64_t req, uint32_t flags, const uint8_t *data,
                                          size_t data_len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    httpd_resp_set_type(r, "application/json");
    if ((flags & 1u) != 0u) {
        httpd_resp_set_hdr(r, "Cache-Control", "no-store");
    } else if ((flags & 2u) != 0u) {
        httpd_resp_set_hdr(r, "Cache-Control", "no-cache");
    }
    if ((flags & 4u) != 0u) {
        httpd_resp_set_hdr(r, "Content-Encoding", "gzip");
    }
    return (int32_t)httpd_resp_send_chunk(r, (const char *)data, (ssize_t)data_len);
#else
    (void)req;
    (void)flags;
    (void)data;
    (void)data_len;
    return 0;
#endif
}

/* Thin adapter to video capture region snapshot. */
extern int32_t capture_snapshot_jpeg_region(uint32_t x, uint32_t y, uint32_t w, uint32_t h,
                                            uint8_t **out, size_t *out_len, uint32_t timeout_ms);

int32_t kvm_rt_capture_snapshot_jpeg_region(uint32_t x, uint32_t y, uint32_t w, uint32_t h,
                                            uint32_t timeout_ms, uint64_t *out_ptr_len, size_t n)
{
    if (out_ptr_len && n >= 2) {
        out_ptr_len[0] = 0;
        out_ptr_len[1] = 0;
    }
    uint8_t *jpeg = NULL;
    size_t len = 0;
    const int32_t err = capture_snapshot_jpeg_region(x, y, w, h, &jpeg, &len, timeout_ms);
    if (err == 0 && out_ptr_len && n >= 2) {
        out_ptr_len[0] = (uint64_t)(uintptr_t)jpeg;
        out_ptr_len[1] = (uint64_t)len;
    } else if (jpeg) {
        free(jpeg);
    }
    return err;
}


/* ---- Weak HAL & host-only fallback stubs --------------------------------- */

__attribute__((weak)) bool kvm_blood_hal_i2c_read(uint8_t reg, uint8_t *dst, size_t len)
{
    (void)reg;
    (void)dst;
    (void)len;
    return false;
}

__attribute__((weak)) bool kvm_blood_hal_i2c_write(uint8_t reg, const uint8_t *data, size_t len)
{
    (void)reg;
    (void)data;
    (void)len;
    return false;
}

__attribute__((weak)) bool kvm_blood_hal_i2c16_read(uint16_t reg, uint8_t *dst, size_t len)
{
    (void)reg;
    (void)dst;
    (void)len;
    return false;
}

__attribute__((weak)) bool kvm_blood_hal_i2c16_write(uint16_t reg, const uint8_t *data, size_t len)
{
    (void)reg;
    (void)data;
    (void)len;
    return false;
}

__attribute__((weak)) void kvm_blood_hal_delay_ms(uint32_t ms)
{
    kvm_rt_sleep_ms(ms);
}

