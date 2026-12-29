/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Blood runtime TLS/WS/auth: rmutex/bsem, WS transport, mbedTLS cert gen/validate, raw NVS, QR, reset button.
 */
#include "kvm_rt_priv.h"

/* ---- Wave 3E-1: WebSocket transport, video stream, and TLS cert primitives - */

KVM_RT_HOST_WEAK uint64_t kvm_rt_rmutex_new(void)
{
#ifdef ESP_PLATFORM
    return (uint64_t)(uintptr_t)xSemaphoreCreateRecursiveMutex();
#else
    pthread_mutex_t *m = calloc(1, sizeof(*m));
    if (m) {
        pthread_mutexattr_t attr;
        pthread_mutexattr_init(&attr);
        pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE);
        pthread_mutex_init(m, &attr);
        pthread_mutexattr_destroy(&attr);
    }
    return (uint64_t)(uintptr_t)m;
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_rmutex_lock(uint64_t h)
{
    if (!h) {
        return;
    }
#ifdef ESP_PLATFORM
    (void)xSemaphoreTakeRecursive((SemaphoreHandle_t)(uintptr_t)h, portMAX_DELAY);
#else
    pthread_mutex_lock((pthread_mutex_t *)(uintptr_t)h);
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_rmutex_unlock(uint64_t h)
{
    if (!h) {
        return;
    }
#ifdef ESP_PLATFORM
    (void)xSemaphoreGiveRecursive((SemaphoreHandle_t)(uintptr_t)h);
#else
    pthread_mutex_unlock((pthread_mutex_t *)(uintptr_t)h);
#endif
}

KVM_RT_HOST_WEAK uint64_t kvm_rt_bsem_new(void)
{
#ifdef ESP_PLATFORM
    return (uint64_t)(uintptr_t)xSemaphoreCreateBinary();
#else
    pthread_mutex_t *m = calloc(1, sizeof(*m));
    if (m) {
        pthread_mutex_init(m, NULL);
        pthread_mutex_lock(m);
    }
    return (uint64_t)(uintptr_t)m;
#endif
}

KVM_RT_HOST_WEAK uint64_t kvm_rt_bsem_new_given(void)
{
#ifdef ESP_PLATFORM
    SemaphoreHandle_t s = xSemaphoreCreateBinary();
    if (s) {
        xSemaphoreGive(s);
    }
    return (uint64_t)(uintptr_t)s;
#else
    pthread_mutex_t *m = calloc(1, sizeof(*m));
    if (m) {
        pthread_mutex_init(m, NULL);
    }
    return (uint64_t)(uintptr_t)m;
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_bsem_take(uint64_t h)
{
    if (!h) {
        return;
    }
#ifdef ESP_PLATFORM
    (void)xSemaphoreTake((SemaphoreHandle_t)(uintptr_t)h, portMAX_DELAY);
#else
    pthread_mutex_lock((pthread_mutex_t *)(uintptr_t)h);
#endif
}

KVM_RT_HOST_WEAK bool kvm_rt_bsem_take_ms(uint64_t h, uint32_t timeout_ms)
{
    if (!h) {
        return false;
    }
#ifdef ESP_PLATFORM
    return xSemaphoreTake((SemaphoreHandle_t)(uintptr_t)h, pdMS_TO_TICKS(timeout_ms)) == pdTRUE;
#else
    pthread_mutex_t *m = (pthread_mutex_t *)(uintptr_t)h;
    if (pthread_mutex_trylock(m) == 0) {
        return true;
    }
    if (timeout_ms == 0) {
        return false;
    }
    kvm_rt_sleep_ms(timeout_ms);
    return pthread_mutex_trylock(m) == 0;
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_bsem_give(uint64_t h)
{
    if (!h) {
        return;
    }
#ifdef ESP_PLATFORM
    (void)xSemaphoreGive((SemaphoreHandle_t)(uintptr_t)h);
#else
    pthread_mutex_unlock((pthread_mutex_t *)(uintptr_t)h);
#endif
}

KVM_RT_HOST_WEAK void kvm_rt_bsem_delete(uint64_t h)
{
    if (!h) {
        return;
    }
#ifdef ESP_PLATFORM
    vSemaphoreDelete((SemaphoreHandle_t)(uintptr_t)h);
#else
    pthread_mutex_t *m = (pthread_mutex_t *)(uintptr_t)h;
    pthread_mutex_destroy(m);
    free(m);
#endif
}

#ifdef ESP_PLATFORM
extern int32_t kvm_blood_ws_tx_lock(int32_t fd);
extern void kvm_blood_ws_tx_unlock(int32_t slot);

static SemaphoreHandle_t s_rt_tls_write_turn;
static __thread bool t_rt_stream_sender;
/* Set around httpd_socket_send() when Blood's ws_send_*_internal already holds
 * the exclusive per-socket binary semaphore for this fd, avoiding redundant
 * recursive C -> Blood -> C wss_tx_lock/unlock round-trips. Stored as (fd + 1)
 * so 0 = unlocked lives in zero-initialized .tbss instead of .tdata. */
static __thread int32_t t_rt_ws_locked_fd_p1;

/* Debounce C -> Blood mem_guard io_note calls to <= 4 Hz per socket (mem_guard
 * only sheds sockets idle for many seconds). Cuts ~3,850 FFI calls/s to ~4/s. */
static uint32_t s_rt_io_note_tick[64];

static inline void rt_io_note_debounced(int sockfd)
{
    const uint32_t now_tick = (uint32_t)xTaskGetTickCount();
    const int idx = sockfd - LWIP_SOCKET_OFFSET;
    if (idx >= 0 && idx < 64) {
        const uint32_t prev = s_rt_io_note_tick[idx];
        if (prev != 0u && (uint32_t)(now_tick - prev) < (uint32_t)pdMS_TO_TICKS(250)) {
            return;
        }
        s_rt_io_note_tick[idx] = now_tick ? now_tick : 1u;
    }
    kvm_blood_mem_svc_io_note((int32_t)sockfd);
}

static size_t rt_ws_encode_hdr(uint8_t out[10], uint32_t ws_type, size_t payload_len)
{
    out[0] = (uint8_t)(0x80u | ((ws_type == 1u) ? HTTPD_WS_TYPE_TEXT : HTTPD_WS_TYPE_BINARY));
    if (payload_len <= 125u) {
        out[1] = (uint8_t)payload_len;
        return 2u;
    }
    if (payload_len <= 65535u) {
        out[1] = 126u;
        out[2] = (uint8_t)(payload_len >> 8);
        out[3] = (uint8_t)(payload_len & 0xffu);
        return 4u;
    }
    out[1] = 127u;
    const uint64_t len64 = (uint64_t)payload_len;
    for (int i = 0; i < 8; i++) {
        out[2 + i] = (uint8_t)(len64 >> ((7 - i) * 8));
    }
    return 10u;
}

typedef struct {
    esp_tls_t *tls;
} rt_https_transport_head_t;

#define RT_SEND_STALL_US 5000000LL

static bool rt_wait_sendable(int sockfd, bool for_read, int64_t deadline)
{
    const int64_t left = deadline - esp_timer_get_time();
    if (left <= 0) {
        return false;
    }
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(sockfd, &fds);
    struct timeval tv = {.tv_sec = (time_t)(left / 1000000LL),
                         .tv_usec = (suseconds_t)(left % 1000000LL)};
    return select(sockfd + 1, for_read ? &fds : NULL, for_read ? NULL : &fds, NULL, &tv) != 0;
}

static int rt_locked_ssl_send(httpd_handle_t hd, int sockfd, const char *buf, size_t buf_len,
                              int flags)
{
    (void)flags;
    const rt_https_transport_head_t *ctx = httpd_sess_get_transport_ctx(hd, sockfd);
    if (!ctx || !ctx->tls) {
        return HTTPD_SOCK_ERR_FAIL;
    }
    const bool already_locked = (t_rt_ws_locked_fd_p1 == (int32_t)sockfd + 1);
    const int32_t slot = already_locked ? -1 : kvm_blood_ws_tx_lock((int32_t)sockfd);
    int64_t deadline = esp_timer_get_time() + RT_SEND_STALL_US;
    size_t done = 0;
    const bool turn = s_rt_tls_write_turn && (t_rt_stream_sender || buf_len > 16u * 1024u);
    bool want_read = false;
    while (done < buf_len && rt_wait_sendable(sockfd, want_read, deadline)) {
        const size_t left = buf_len - done;
        const size_t piece = left < CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN
                                 ? left
                                 : (size_t)CONFIG_MBEDTLS_SSL_OUT_CONTENT_LEN;
        if (turn) {
            (void)xSemaphoreTake(s_rt_tls_write_turn, portMAX_DELAY);
        }
        const ssize_t ret = esp_tls_conn_write(ctx->tls, buf + done, piece);
        if (turn) {
            xSemaphoreGive(s_rt_tls_write_turn);
        }
        want_read = (ret == ESP_TLS_ERR_SSL_WANT_READ);
        if (ret > 0) {
            done += (size_t)ret;
            if (done < buf_len) {
                deadline = esp_timer_get_time() + RT_SEND_STALL_US;
            }
        } else if (ret != 0 && ret != ESP_TLS_ERR_SSL_WANT_WRITE && !want_read) {
            break;
        }
    }
    if (done > 0) {
        rt_io_note_debounced(sockfd);
    }
    if (!already_locked) {
        kvm_blood_ws_tx_unlock(slot);
    }
    return done == buf_len ? (int)done : HTTPD_SOCK_ERR_FAIL;
}

static int rt_noted_ssl_recv(httpd_handle_t hd, int sockfd, char *buf, size_t buf_len, int flags)
{
    (void)flags;
    const rt_https_transport_head_t *ctx = httpd_sess_get_transport_ctx(hd, sockfd);
    if (!ctx || !ctx->tls) {
        return HTTPD_SOCK_ERR_FAIL;
    }
    const int ret = (int)esp_tls_conn_read(ctx->tls, buf, buf_len);
    if (ret > 0) {
        rt_io_note_debounced(sockfd);
    }
    return ret;
}

static int rt_noted_http_recv(httpd_handle_t hd, int sockfd, char *buf, size_t buf_len, int flags)
{
    (void)hd;
    if (!buf) {
        return HTTPD_SOCK_ERR_INVALID;
    }
    const int ret = (int)recv(sockfd, buf, buf_len, flags);
    if (ret > 0) {
        rt_io_note_debounced(sockfd);
        return ret;
    }
    if (ret == 0) {
        return 0;
    }
    switch (errno) {
    case EAGAIN:
    case EINTR:
        return HTTPD_SOCK_ERR_TIMEOUT;
    case EINVAL:
    case EBADF:
    case EFAULT:
    case ENOTSOCK:
        return HTTPD_SOCK_ERR_INVALID;
    default:
        return HTTPD_SOCK_ERR_FAIL;
    }
}

static int rt_locked_http_send(httpd_handle_t hd, int sockfd, const char *buf, size_t buf_len,
                               int flags)
{
    (void)hd;
    const bool already_locked = (t_rt_ws_locked_fd_p1 == (int32_t)sockfd + 1);
    const int32_t slot = already_locked ? -1 : kvm_blood_ws_tx_lock((int32_t)sockfd);
    int64_t deadline = 0;
    size_t done = 0;
    while (done < buf_len) {
        const ssize_t ret = send(sockfd, buf + done, buf_len - done, flags);
        if (ret > 0) {
            done += (size_t)ret;
        } else if (ret < 0 && errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
            break;
        } else {
            if (deadline == 0) {
                deadline = esp_timer_get_time() + RT_SEND_STALL_US;
            }
            if (!rt_wait_sendable(sockfd, false, deadline)) {
                break;
            }
        }
    }
    if (done > 0) {
        rt_io_note_debounced(sockfd);
    }
    if (!already_locked) {
        kvm_blood_ws_tx_unlock(slot);
    }
    return done == buf_len ? (int)done : HTTPD_SOCK_ERR_FAIL;
}
#endif

void kvm_rt_ws_set_tls_turn_sem(uint64_t sem_h)
{
#ifdef ESP_PLATFORM
    s_rt_tls_write_turn = (SemaphoreHandle_t)(uintptr_t)sem_h;
#else
    (void)sem_h;
#endif
}

void kvm_rt_ws_set_stream_sender(bool on)
{
#ifdef ESP_PLATFORM
    t_rt_stream_sender = on;
#else
    (void)on;
#endif
}

void kvm_rt_ws_sess_prep(uint64_t hd, int32_t sockfd)
{
#ifdef ESP_PLATFORM
    if (sockfd >= 0) {
        const int one = 1;
        (void)setsockopt((int)sockfd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
    }
    if (!hd) {
        return;
    }
    httpd_handle_t h = (httpd_handle_t)(uintptr_t)hd;
    size_t n = CONFIG_LWIP_MAX_SOCKETS;
    int fds[CONFIG_LWIP_MAX_SOCKETS];
    if (httpd_get_client_list(h, &n, fds) == ESP_OK) {
        for (size_t i = 0; i < n; i++) {
            if (fds[i] != (int)sockfd &&
                httpd_ws_get_fd_info(h, fds[i]) == HTTPD_WS_CLIENT_WEBSOCKET) {
                (void)httpd_sess_update_lru_counter(h, fds[i]);
            }
        }
    }
#else
    (void)hd;
    (void)sockfd;
#endif
}

void kvm_rt_ws_sess_install_io(uint64_t hd, int32_t sockfd)
{
#ifdef ESP_PLATFORM
    if (!hd || sockfd < 0) {
        return;
    }
    httpd_handle_t h = (httpd_handle_t)(uintptr_t)hd;
    const bool tls = httpd_sess_get_transport_ctx(h, (int)sockfd) != NULL;
    (void)httpd_sess_set_send_override(h, (int)sockfd,
                                       tls ? rt_locked_ssl_send : rt_locked_http_send);
    (void)httpd_sess_set_recv_override(h, (int)sockfd,
                                       tls ? rt_noted_ssl_recv : rt_noted_http_recv);
#else
    (void)hd;
    (void)sockfd;
#endif
}

void kvm_rt_sock_close(int32_t fd)
{
#ifdef ESP_PLATFORM
    if (fd >= 0) {
        const int idx = (int)fd - LWIP_SOCKET_OFFSET;
        if (idx >= 0 && idx < 64) {
            s_rt_io_note_tick[idx] = 0u;
        }
        close((int)fd);
    }
#else
    (void)fd;
#endif
}

uint32_t kvm_rt_sock_peer_ip(int32_t fd, uint8_t *out, size_t cap)
{
    if (!out || cap == 0) {
        return 0;
    }
    char buf[48];
    buf[0] = '?';
    buf[1] = '\0';
#ifdef ESP_PLATFORM
    if (fd >= 0) {
        struct sockaddr_storage ss;
        socklen_t len = sizeof(ss);
        if (getpeername((int)fd, (struct sockaddr *)&ss, &len) == 0) {
            if (ss.ss_family == AF_INET) {
                inet_ntop(AF_INET, &((struct sockaddr_in *)&ss)->sin_addr, buf, sizeof(buf));
            } else if (ss.ss_family == AF_INET6) {
                const struct sockaddr_in6 *a6 = (const struct sockaddr_in6 *)&ss;
                const uint8_t *b = (const uint8_t *)&a6->sin6_addr;
                static const uint8_t v4map[12] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff};
                if (memcmp(b, v4map, sizeof(v4map)) == 0) {
                    inet_ntop(AF_INET, b + 12, buf, sizeof(buf));
                } else {
                    inet_ntop(AF_INET6, &a6->sin6_addr, buf, sizeof(buf));
                }
            }
        }
    }
#else
    (void)fd;
#endif
    return rt_copy_str(out, cap, buf);
}

int32_t kvm_rt_httpd_ws_send_frame_raw(uint64_t hd, int32_t fd, uint32_t ws_type,
                                       uint64_t data_addr, uint64_t data_len)
{
#ifdef ESP_PLATFORM
    if (!hd || fd < 0) {
        return (int32_t)ESP_FAIL;
    }
    if (data_len > 0u && data_addr == 0u) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_handle_t h = (httpd_handle_t)(uintptr_t)hd;
    const size_t plen = (size_t)data_len;
    const uint8_t *payload = (const uint8_t *)(uintptr_t)data_addr;
    uint8_t ws_hdr[10];
    const size_t hlen = rt_ws_encode_hdr(ws_hdr, ws_type, plen);

    const int32_t prev_p1 = t_rt_ws_locked_fd_p1;
    t_rt_ws_locked_fd_p1 = fd + 1;
    esp_err_t res = ESP_OK;

    if (plen <= 240u) {
        uint8_t flat[256];
        memcpy(flat, ws_hdr, hlen);
        if (plen > 0u) {
            memcpy(flat + hlen, payload, plen);
        }
        const size_t total = hlen + plen;
        if (httpd_socket_send(h, (int)fd, (const char *)flat, total, 0) != (int)total) {
            res = ESP_FAIL;
        }
    } else {
        if (httpd_socket_send(h, (int)fd, (const char *)ws_hdr, hlen, 0) != (int)hlen) {
            res = ESP_FAIL;
        } else if (plen > 0u &&
                   httpd_socket_send(h, (int)fd, (const char *)payload, plen, 0) != (int)plen) {
            res = ESP_FAIL;
        }
    }

    t_rt_ws_locked_fd_p1 = prev_p1;
    return (int32_t)res;
#else
    (void)hd;
    (void)fd;
    (void)ws_type;
    (void)data_addr;
    (void)data_len;
    return -1;
#endif
}

int32_t kvm_rt_httpd_ws_send_video_raw(uint64_t hd, int32_t fd, const uint8_t *hdr,
                                       size_t hdr_len, uint64_t data_addr, uint64_t data_len,
                                       uint32_t headroom_bytes)
{
#ifdef ESP_PLATFORM
    if (!hd || fd < 0 || !hdr || hdr_len == 0u) {
        return (int32_t)ESP_FAIL;
    }
    if (data_len > 0u && data_addr == 0u) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_handle_t h = (httpd_handle_t)(uintptr_t)hd;
    const size_t plen = (size_t)data_len;
    const size_t body_len = hdr_len + plen;
    uint8_t ws_hdr[10];
    const size_t ws_len = rt_ws_encode_hdr(ws_hdr, 2u, body_len);

    const int32_t prev_p1 = t_rt_ws_locked_fd_p1;
    t_rt_ws_locked_fd_p1 = fd + 1;
    esp_err_t res = ESP_OK;

    if (data_addr != 0u && (ws_len + hdr_len) <= (size_t)headroom_bytes) {
        /* Zero-copy single-write: prepend [ws_hdr | kvm_video_hdr_t] directly
         * into the caller-guaranteed headroom ahead of data_addr. */
        uint8_t *base = (uint8_t *)(uintptr_t)data_addr - (ws_len + hdr_len);
        memcpy(base, ws_hdr, ws_len);
        memcpy(base + ws_len, hdr, hdr_len);
        const size_t total = ws_len + body_len;
        if (httpd_socket_send(h, (int)fd, (const char *)base, total, 0) != (int)total) {
            res = ESP_FAIL;
        }
    } else if ((ws_len + body_len) <= 256u) {
        uint8_t flat[256];
        memcpy(flat, ws_hdr, ws_len);
        memcpy(flat + ws_len, hdr, hdr_len);
        if (plen > 0u) {
            memcpy(flat + ws_len + hdr_len, (const void *)(uintptr_t)data_addr, plen);
        }
        const size_t total = ws_len + body_len;
        if (httpd_socket_send(h, (int)fd, (const char *)flat, total, 0) != (int)total) {
            res = ESP_FAIL;
        }
    } else {
        uint8_t prefix[32];
        const size_t pfx_len = ws_len + hdr_len;
        if (pfx_len > sizeof(prefix)) {
            res = ESP_ERR_INVALID_SIZE;
        } else {
            memcpy(prefix, ws_hdr, ws_len);
            memcpy(prefix + ws_len, hdr, hdr_len);
            if (httpd_socket_send(h, (int)fd, (const char *)prefix, pfx_len, 0) != (int)pfx_len) {
                res = ESP_FAIL;
            } else if (plen > 0u &&
                       httpd_socket_send(h, (int)fd, (const char *)(uintptr_t)data_addr, plen, 0) !=
                           (int)plen) {
                res = ESP_FAIL;
            }
        }
    }

    t_rt_ws_locked_fd_p1 = prev_p1;
    return (int32_t)res;
#else
    (void)hd;
    (void)fd;
    (void)hdr;
    (void)hdr_len;
    (void)data_addr;
    (void)data_len;
    (void)headroom_bytes;
    return -1;
#endif
}

int32_t kvm_rt_httpd_ws_send_frame_slice(uint64_t hd, int32_t fd, uint32_t ws_type,
                                         const uint8_t *data, size_t data_len)
{
    return kvm_rt_httpd_ws_send_frame_raw(hd, fd, ws_type, (uint64_t)(uintptr_t)data,
                                          (uint64_t)data_len);
}

extern void usb_hid_mouse_rel(uint8_t buttons, int16_t dx, int16_t dy, int8_t wheel, int8_t hwheel);
extern void usb_hid_consumer(uint16_t usage);
extern void usb_hid_release_console(void);
extern uint8_t usb_hid_leds(void);
extern bool capture_source_is_usb(void);

void kvm_rt_usb_mouse_rel(uint8_t btn, int16_t dx, int16_t dy, int8_t wheel, int8_t hwheel)
{
    usb_hid_mouse_rel(btn, dx, dy, wheel, hwheel);
}

void kvm_rt_usb_consumer(uint16_t usage) { usb_hid_consumer(usage); }
void kvm_rt_usb_release_console(void) { usb_hid_release_console(); }
uint8_t kvm_rt_usb_leds(void) { return usb_hid_leds(); }
bool kvm_rt_capture_source_is_usb(void) { return capture_source_is_usb(); }

bool kvm_rt_sock_peek_disconnected(int32_t fd)
{
#ifdef ESP_PLATFORM
    if (fd < 0) {
        return true;
    }
    unsigned char b = 0;
    const int n = (int)recv((int)fd, &b, 1, MSG_DONTWAIT | MSG_PEEK);
    if (n == 0) {
        return true;
    }
    if (n < 0 && errno != EAGAIN && errno != EWOULDBLOCK) {
        return true;
    }
    return false;
#else
    (void)fd;
    return true;
#endif
}

int32_t kvm_rt_sock_wait_writable(int32_t fd, uint32_t timeout_ms)
{
#ifdef ESP_PLATFORM
    if (fd < 0) {
        return -1;
    }
    fd_set wfds;
    FD_ZERO(&wfds);
    FD_SET((int)fd, &wfds);
    struct timeval tv = {.tv_sec = (time_t)(timeout_ms / 1000u),
                         .tv_usec = (suseconds_t)((timeout_ms % 1000u) * 1000u)};
    return (int32_t)select((int)fd + 1, NULL, &wfds, NULL, &tv);
#else
    (void)fd;
    (void)timeout_ms;
    return -1;
#endif
}

int32_t kvm_rt_http_stream_begin_hdrs(uint64_t req)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    httpd_resp_set_hdr(r, "Cache-Control", "no-cache, no-store, must-revalidate");
    httpd_resp_set_hdr(r, "Pragma", "no-cache");
    httpd_resp_set_hdr(r, "Expires", "0");
    httpd_resp_set_hdr(r, "X-Accel-Buffering", "no");
    return (int32_t)httpd_resp_set_type(r, "multipart/x-mixed-replace; boundary=frame");
#else
    (void)req;
    return -1;
#endif
}

int32_t kvm_rt_http_send_chunk_raw(uint64_t req, uint64_t data_addr, uint64_t len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)httpd_resp_send_chunk((httpd_req_t *)(uintptr_t)req,
                                          (const char *)(uintptr_t)data_addr, (ssize_t)len);
#else
    (void)req;
    (void)data_addr;
    (void)len;
    return -1;
#endif
}

int32_t kvm_rt_http_send_custom_err(uint64_t req, const uint8_t *status, size_t st_len,
                                    const uint8_t *msg, size_t msg_len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    char stbuf[48], msgbuf[192];
    rt_copy_key(stbuf, sizeof(stbuf), status, st_len);
    rt_copy_key(msgbuf, sizeof(msgbuf), msg, msg_len);
    return (int32_t)httpd_resp_send_custom_err((httpd_req_t *)(uintptr_t)req, stbuf, msgbuf);
#else
    (void)req;
    (void)status;
    (void)st_len;
    (void)msg;
    (void)msg_len;
    return -1;
#endif
}

uint64_t kvm_rt_psram_realloc(uint64_t ptr, uint64_t bytes)
{
#ifdef ESP_PLATFORM
    return (uint64_t)(uintptr_t)heap_caps_realloc((void *)(uintptr_t)ptr, (size_t)bytes,
                                                    MALLOC_CAP_SPIRAM);
#else
    return (uint64_t)(uintptr_t)realloc((void *)(uintptr_t)ptr, (size_t)bytes);
#endif
}

void kvm_rt_sleep_ticks(uint32_t ticks)
{
#ifdef ESP_PLATFORM
    vTaskDelay((TickType_t)ticks);
#else
    kvm_rt_sleep_ms(ticks * 10u);
#endif
}

/* Capture telemetry adapters (`components/video_pipeline/capture.c`). */
extern void capture_link_miss(void);
extern void capture_status_add_sent(uint32_t send_us, uint32_t total_us);

void kvm_rt_capture_link_miss(void) { capture_link_miss(); }
void kvm_rt_capture_status_add_sent(uint32_t send_us, uint32_t total_us)
{
    capture_status_add_sent(send_us, total_us);
}

/* TLS identity / mbedTLS crypto & raw NVS string helpers. */
bool kvm_rt_efuse_mac(uint8_t *dst6, size_t len)
{
    if (!dst6 || len < 6) {
        return false;
    }
    memset(dst6, 0, 6);
#ifdef ESP_PLATFORM
    return esp_efuse_mac_get_default(dst6) == ESP_OK;
#else
    return false;
#endif
}

bool kvm_rt_parse_ip6(const uint8_t *s, size_t len, uint8_t *out16, size_t out_len)
{
    if (!s || len == 0 || !out16 || out_len < 16) {
        return false;
    }
    char buf[64];
    size_t n = 0;
    while (n < len && s[n] != 0) {
        if (s[n] == '%' || n + 1 >= sizeof(buf)) {
            return false;
        }
        buf[n] = (char)s[n];
        n++;
    }
    if (n == 0) {
        return false;
    }
    buf[n] = '\0';
    return inet_pton(AF_INET6, buf, out16) == 1;
}

int32_t kvm_rt_nvs_get_str_raw(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                               uint64_t dst_addr, uint32_t dst_cap, uint32_t *out_written,
                               size_t ow_len)
{
    if (out_written && ow_len > 0) {
        out_written[0] = 0;
    }
    if (!dst_addr || dst_cap == 0) {
        return 0x102;
    }
    return kvm_rt_nvs_get_str(ns, ns_len, key, key_len, (uint8_t *)(uintptr_t)dst_addr,
                              (size_t)dst_cap, out_written, ow_len);
}

int32_t kvm_rt_nvs_set_str_raw(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                               uint64_t src_addr)
{
    if (!src_addr) {
        return 0x102;
    }
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    err = nvs_set_str(h, kbuf, (const char *)(uintptr_t)src_addr);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return (int32_t)err;
#else
    const char *s = (const char *)(uintptr_t)src_addr;
    return kvm_rt_nvs_set_str(ns, ns_len, key, key_len, (const uint8_t *)s, strlen(s));
#endif
}

int32_t kvm_rt_nvs_str_len(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len)
{
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    if (nvs_open(nbuf, NVS_READONLY, &h) != ESP_OK) {
        return -1;
    }
    size_t len = 0;
    esp_err_t err = nvs_get_str(h, kbuf, NULL, &len);
    nvs_close(h);
    return err == ESP_OK ? (int32_t)len : -1;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    return -1;
#endif
}

#ifdef ESP_PLATFORM
#define RT_TLS_VALID_FROM "20200101000000"
#define RT_TLS_VALID_TO "20500101000000"

static esp_err_t rt_tls_gen_key(mbedtls_pk_context *key, char *pem, size_t pem_len)
{
    if (psa_crypto_init() != PSA_SUCCESS) {
        return ESP_FAIL;
    }
    mbedtls_svc_key_id_t key_id = MBEDTLS_SVC_KEY_ID_INIT;
    psa_key_attributes_t attr = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attr, PSA_KEY_TYPE_ECC_KEY_PAIR(PSA_ECC_FAMILY_SECP_R1));
    psa_set_key_bits(&attr, 256);
    psa_set_key_algorithm(&attr, PSA_ALG_ECDSA(PSA_ALG_SHA_256));
    psa_set_key_usage_flags(&attr, PSA_KEY_USAGE_SIGN_HASH | PSA_KEY_USAGE_SIGN_MESSAGE |
                                       PSA_KEY_USAGE_EXPORT);
    if (psa_generate_key(&attr, &key_id) != PSA_SUCCESS) {
        return ESP_FAIL;
    }
    esp_err_t res = ESP_FAIL;
    if (mbedtls_pk_copy_from_psa(key_id, key) == 0 &&
        mbedtls_pk_write_key_pem(key, (unsigned char *)pem, pem_len) == 0) {
        res = ESP_OK;
    }
    (void)psa_destroy_key(key_id);
    return res;
}

static void rt_tls_random_serial(unsigned char serial[16])
{
    esp_fill_random(serial, 16);
    serial[0] &= 0x7f;
    if (serial[0] == 0x00) {
        serial[0] = 0x01;
    }
}

static __attribute__((noinline)) bool rt_tls_signs_for(mbedtls_pk_context *key,
                                                       mbedtls_pk_context *cert_pk)
{
    unsigned char hash[32];
    memset(hash, 0x5a, sizeof(hash));
    unsigned char sig[MBEDTLS_PK_SIGNATURE_MAX_SIZE];
    size_t sig_len = 0;
    if (mbedtls_pk_sign(key, MBEDTLS_MD_SHA256, hash, sizeof(hash), sig, sizeof(sig), &sig_len) !=
        0) {
        return false;
    }
    return mbedtls_pk_verify(cert_pk, MBEDTLS_MD_SHA256, hash, sizeof(hash), sig, sig_len) == 0;
}
#endif

int32_t kvm_rt_tls_gen_ca_raw(uint64_t subject_addr, uint64_t cert_out_addr, uint32_t cert_cap,
                              uint64_t key_out_addr, uint32_t key_cap)
{
#ifdef ESP_PLATFORM
    if (!subject_addr || !cert_out_addr || !key_out_addr || cert_cap == 0 || key_cap == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    const char *subj = (const char *)(uintptr_t)subject_addr;
    char *cert_pem = (char *)(uintptr_t)cert_out_addr;
    char *key_pem = (char *)(uintptr_t)key_out_addr;
    esp_err_t res = ESP_FAIL;
    mbedtls_pk_context key;
    mbedtls_x509write_cert crt;
    mbedtls_pk_init(&key);
    mbedtls_x509write_crt_init(&crt);
    if (rt_tls_gen_key(&key, key_pem, (size_t)key_cap) != ESP_OK) {
        goto done;
    }
    unsigned char serial[16];
    rt_tls_random_serial(serial);
    mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&crt, &key);
    mbedtls_x509write_crt_set_issuer_key(&crt, &key);
    if (mbedtls_x509write_crt_set_subject_name(&crt, subj) != 0 ||
        mbedtls_x509write_crt_set_issuer_name(&crt, subj) != 0 ||
        mbedtls_x509write_crt_set_serial_raw(&crt, serial, sizeof(serial)) != 0 ||
        mbedtls_x509write_crt_set_validity(&crt, RT_TLS_VALID_FROM, RT_TLS_VALID_TO) != 0 ||
        mbedtls_x509write_crt_set_basic_constraints(&crt, 1, 0) != 0 ||
        mbedtls_x509write_crt_set_key_usage(&crt, MBEDTLS_X509_KU_KEY_CERT_SIGN |
                                                      MBEDTLS_X509_KU_CRL_SIGN) != 0 ||
        mbedtls_x509write_crt_set_subject_key_identifier(&crt) != 0 ||
        mbedtls_x509write_crt_set_authority_key_identifier(&crt) != 0) {
        ESP_LOGE("tls", "CA fields rejected");
        goto done;
    }
    int written = mbedtls_x509write_crt_pem(&crt, (unsigned char *)cert_pem, (size_t)cert_cap);
    if (written != 0) {
        ESP_LOGE("tls", "CA PEM write failed (-0x%04x)", -written);
        goto done;
    }
    res = ESP_OK;
done:
    mbedtls_x509write_crt_free(&crt);
    mbedtls_pk_free(&key);
    return (int32_t)res;
#else
    (void)subject_addr;
    (void)cert_out_addr;
    (void)cert_cap;
    (void)key_out_addr;
    (void)key_cap;
    return -1;
#endif
}

int32_t kvm_rt_tls_gen_leaf_raw(uint64_t ca_key_addr, uint64_t subject_addr, uint64_t issuer_addr,
                                uint64_t san_dns_addr, uint32_t dns_len, uint64_t san_ip_addr,
                                uint32_t ip_len, uint64_t cert_out_addr, uint32_t cert_cap,
                                uint64_t key_out_addr, uint32_t key_cap)
{
#ifdef ESP_PLATFORM
    if (!ca_key_addr || !subject_addr || !issuer_addr || !cert_out_addr || !key_out_addr ||
        cert_cap == 0 || key_cap == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    const char *ca_key_pem = (const char *)(uintptr_t)ca_key_addr;
    const char *subj = (const char *)(uintptr_t)subject_addr;
    const char *iss = (const char *)(uintptr_t)issuer_addr;
    const uint8_t *san_dns_flat = (const uint8_t *)(uintptr_t)san_dns_addr;
    const uint8_t *san_ip_flat = (const uint8_t *)(uintptr_t)san_ip_addr;
    char *cert_pem = (char *)(uintptr_t)cert_out_addr;
    char *key_pem = (char *)(uintptr_t)key_out_addr;

    esp_err_t res = ESP_FAIL;
    mbedtls_pk_context ca_key;
    mbedtls_pk_context key;
    mbedtls_x509write_cert crt;
    mbedtls_pk_init(&ca_key);
    mbedtls_pk_init(&key);
    mbedtls_x509write_crt_init(&crt);

    if (mbedtls_pk_parse_key(&ca_key, (const unsigned char *)ca_key_pem, strlen(ca_key_pem) + 1,
                             NULL, 0) != 0) {
        ESP_LOGE("tls", "CA key could not be parsed");
        goto done;
    }
    if (rt_tls_gen_key(&key, key_pem, (size_t)key_cap) != ESP_OK) {
        goto done;
    }

    mbedtls_x509_san_list nodes[12];
    memset(nodes, 0, sizeof(nodes));
    size_t n_nodes = 0;
    mbedtls_x509_san_list *san_head = NULL;

    /* DNS entries: NUL-terminated strings packed in san_dns_flat. */
    if (san_dns_flat && dns_len > 0) {
        size_t p = 0;
        while (p < dns_len && n_nodes < 12) {
            size_t s0 = p;
            while (p < dns_len && san_dns_flat[p] != 0) {
                p++;
            }
            if (p > s0) {
                nodes[n_nodes].node.type = MBEDTLS_X509_SAN_DNS_NAME;
                nodes[n_nodes].node.san.unstructured_name.p = (unsigned char *)(san_dns_flat + s0);
                nodes[n_nodes].node.san.unstructured_name.len = p - s0;
                nodes[n_nodes].next = san_head;
                san_head = &nodes[n_nodes];
                n_nodes++;
            }
            if (p < dns_len) {
                p++;
            }
        }
    }

    /* IP entries: packed (len: u8, bytes[len]) where len is 4 or 16. */
    if (san_ip_flat && ip_len > 0) {
        size_t p = 0;
        while (p < ip_len && n_nodes < 12) {
            const size_t elen = san_ip_flat[p++];
            if ((elen == 4u || elen == 16u) && p + elen <= ip_len) {
                nodes[n_nodes].node.type = MBEDTLS_X509_SAN_IP_ADDRESS;
                nodes[n_nodes].node.san.unstructured_name.p = (unsigned char *)(san_ip_flat + p);
                nodes[n_nodes].node.san.unstructured_name.len = elen;
                nodes[n_nodes].next = san_head;
                san_head = &nodes[n_nodes];
                n_nodes++;
                p += elen;
            } else {
                break;
            }
        }
    }

    mbedtls_asn1_sequence eku = {
        .buf = {.tag = MBEDTLS_ASN1_OID,
                .p = (unsigned char *)MBEDTLS_OID_SERVER_AUTH,
                .len = MBEDTLS_OID_SIZE(MBEDTLS_OID_SERVER_AUTH)},
        .next = NULL,
    };

    unsigned char serial[16];
    rt_tls_random_serial(serial);
    mbedtls_x509write_crt_set_version(&crt, MBEDTLS_X509_CRT_VERSION_3);
    mbedtls_x509write_crt_set_md_alg(&crt, MBEDTLS_MD_SHA256);
    mbedtls_x509write_crt_set_subject_key(&crt, &key);
    mbedtls_x509write_crt_set_issuer_key(&crt, &ca_key);
    if (mbedtls_x509write_crt_set_subject_name(&crt, subj) != 0 ||
        mbedtls_x509write_crt_set_issuer_name(&crt, iss) != 0 ||
        mbedtls_x509write_crt_set_serial_raw(&crt, serial, sizeof(serial)) != 0 ||
        mbedtls_x509write_crt_set_validity(&crt, RT_TLS_VALID_FROM, RT_TLS_VALID_TO) != 0 ||
        mbedtls_x509write_crt_set_basic_constraints(&crt, 0, -1) != 0 ||
        mbedtls_x509write_crt_set_key_usage(&crt, MBEDTLS_X509_KU_DIGITAL_SIGNATURE |
                                                      MBEDTLS_X509_KU_KEY_AGREEMENT) != 0 ||
        mbedtls_x509write_crt_set_ext_key_usage(&crt, &eku) != 0 ||
        (san_head && mbedtls_x509write_crt_set_subject_alternative_name(&crt, san_head) != 0) ||
        mbedtls_x509write_crt_set_subject_key_identifier(&crt) != 0 ||
        mbedtls_x509write_crt_set_authority_key_identifier(&crt) != 0) {
        ESP_LOGE("tls", "leaf fields rejected");
        goto done;
    }
    int written = mbedtls_x509write_crt_pem(&crt, (unsigned char *)cert_pem, (size_t)cert_cap);
    if (written != 0) {
        ESP_LOGE("tls", "leaf PEM write failed (-0x%04x)", -written);
        goto done;
    }
    res = ESP_OK;
done:
    mbedtls_x509write_crt_free(&crt);
    mbedtls_pk_free(&key);
    mbedtls_pk_free(&ca_key);
    return (int32_t)res;
#else
    (void)ca_key_addr;
    (void)subject_addr;
    (void)issuer_addr;
    (void)san_dns_addr;
    (void)dns_len;
    (void)san_ip_addr;
    (void)ip_len;
    (void)cert_out_addr;
    (void)cert_cap;
    (void)key_out_addr;
    (void)key_cap;
    return -1;
#endif
}

int32_t kvm_rt_tls_validate_pair_raw(uint64_t cert_addr, uint64_t key_addr, uint64_t norm_out_addr,
                                     uint32_t norm_cap, uint64_t err_out_addr, uint32_t err_cap)
{
    char *err = (err_out_addr && err_cap > 0) ? (char *)(uintptr_t)err_out_addr : NULL;
    if (err) {
        err[0] = '\0';
    }
#ifdef ESP_PLATFORM
    if (!cert_addr || !key_addr) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    const char *cert_pem = (const char *)(uintptr_t)cert_addr;
    const char *key_pem = (const char *)(uintptr_t)key_addr;

    mbedtls_x509_crt crt;
    mbedtls_pk_context key;
    mbedtls_x509_crt_init(&crt);
    mbedtls_pk_init(&key);
    esp_err_t res = ESP_ERR_INVALID_ARG;

    if (mbedtls_x509_crt_parse(&crt, (const unsigned char *)cert_pem, strlen(cert_pem) + 1) != 0) {
        if (err) {
            snprintf(err, err_cap, "the certificate could not be parsed (is it PEM?)");
        }
        goto done;
    }
    int rc = mbedtls_pk_parse_key(&key, (const unsigned char *)key_pem, strlen(key_pem) + 1, NULL,
                                  0);
    if (rc != 0) {
        if (err) {
            snprintf(err, err_cap,
                     "the private key could not be parsed (an unencrypted PEM key?) [-0x%04x]",
                     (unsigned)-rc);
        }
        goto done;
    }
    rc = mbedtls_pk_check_pair(&crt.pk, &key);
    if (rc != 0 && !rt_tls_signs_for(&key, &crt.pk)) {
        if (err) {
            snprintf(err, err_cap, "the private key does not match the certificate [-0x%04x, %u bits]",
                     (unsigned)-rc, (unsigned)mbedtls_pk_get_bitlen(&key));
        }
        ESP_LOGW("tls", "check_pair: -0x%04x; cert %u bits, key %u bits", (unsigned)-rc,
                 (unsigned)mbedtls_pk_get_bitlen(&crt.pk), (unsigned)mbedtls_pk_get_bitlen(&key));
        goto done;
    }
    if (norm_out_addr && norm_cap > 0) {
        if (mbedtls_pk_write_key_pem(&key, (unsigned char *)(uintptr_t)norm_out_addr,
                                     (size_t)norm_cap) != 0) {
            if (err) {
                snprintf(err, err_cap, "out of memory rewriting the private key");
            }
            goto done;
        }
    }
    res = ESP_OK;
done:
    mbedtls_pk_free(&key);
    mbedtls_x509_crt_free(&crt);
    return (int32_t)res;
#else
    (void)cert_addr;
    (void)key_addr;
    (void)norm_out_addr;
    (void)norm_cap;
    return -1;
#endif
}

/* ---- Wave 3E-2: Auth NVS/HTTP/QR/Reset-button primitives ----------------- */

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_get_u64(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                            size_t key_len, uint64_t *out, size_t out_len)
{
    if (out && out_len > 0) {
        out[0] = 0;
    }
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READONLY, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    uint64_t val = 0;
    err = nvs_get_u64(h, kbuf, &val);
    nvs_close(h);
    if (err == ESP_OK && out && out_len > 0) {
        out[0] = val;
    }
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    return 0x1102;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_set_u64(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                            size_t key_len, uint64_t val)
{
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    err = nvs_set_u64(h, kbuf, val);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    (void)val;
    return 0;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_blob_len(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                             size_t key_len)
{
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    if (nvs_open(nbuf, NVS_READONLY, &h) != ESP_OK) {
        return -1;
    }
    size_t len = 0;
    esp_err_t err = nvs_get_blob(h, kbuf, NULL, &len);
    nvs_close(h);
    return err == ESP_OK ? (int32_t)len : -1;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    return -1;
#endif
}

int32_t kvm_rt_http_req_method(uint64_t req)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return -1;
    }
    const httpd_req_t *r = (const httpd_req_t *)(uintptr_t)req;
    if (r->method == HTTP_GET) {
        return 0;
    }
    if (r->method == HTTP_POST) {
        return 1;
    }
    if (r->method == HTTP_PUT) {
        return 2;
    }
    if (r->method == HTTP_DELETE) {
        return 3;
    }
    return -1;
#else
    (void)req;
    return -1;
#endif
}

uint32_t kvm_rt_http_req_uri(uint64_t req, uint8_t *out, size_t cap)
{
    if (!out || cap == 0) {
        return 0;
    }
    out[0] = 0;
#ifdef ESP_PLATFORM
    if (!req) {
        return 0;
    }
    const httpd_req_t *r = (const httpd_req_t *)(uintptr_t)req;
    return rt_copy_str(out, cap, r->uri);
#else
    (void)req;
    return 0;
#endif
}

int32_t kvm_rt_http_send_sec_resp_raw(uint64_t req, const uint8_t *status, size_t st_len,
                                      const uint8_t *h1k, size_t h1k_len, const uint8_t *h1v,
                                      size_t h1v_len, uint64_t body_addr, uint64_t body_len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    char stbuf[48], k1[32], v1[256];
    v1[0] = '\0';
    httpd_resp_set_type(r, "application/json");
    if (status && st_len > 0) {
        rt_copy_key(stbuf, sizeof(stbuf), status, st_len);
        httpd_resp_set_status(r, stbuf);
    }
    esp_err_t herr = httpd_resp_set_hdr(r, "Cache-Control", "no-store");
    rt_http_set_sec_headers(r);
    if (herr == ESP_OK && h1k && h1k_len > 0 && h1v && h1v_len > 0) {
        rt_copy_key(k1, sizeof(k1), h1k, h1k_len);
        rt_copy_key(v1, sizeof(v1), h1v, h1v_len);
        herr = httpd_resp_set_hdr(r, k1, v1);
    }
    esp_err_t rc;
    if (herr != ESP_OK) {
        ESP_LOGE("kvm_rt", "sec resp header overflow (%d)", (int)herr);
        rc = httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, "header limit");
    } else {
        const char *p = (body_addr && body_len > 0) ? (const char *)(uintptr_t)body_addr : NULL;
        rc = httpd_resp_send(r, p, p ? (ssize_t)body_len : 0);
    }
    mbedtls_platform_zeroize(v1, sizeof(v1));
    return (int32_t)rc;
#else
    (void)req;
    (void)status;
    (void)st_len;
    (void)h1k;
    (void)h1k_len;
    (void)h1v;
    (void)h1v_len;
    (void)body_addr;
    (void)body_len;
    return 0;
#endif
}

int32_t kvm_rt_http_send_sec_resp(uint64_t req, const uint8_t *status, size_t st_len,
                                  const uint8_t *h1k, size_t h1k_len, const uint8_t *h1v,
                                  size_t h1v_len, const uint8_t *body, size_t body_len)
{
    return kvm_rt_http_send_sec_resp_raw(req, status, st_len, h1k, h1k_len, h1v, h1v_len,
                                         (uint64_t)(uintptr_t)body, (uint64_t)body_len);
}

int32_t kvm_rt_http_send_redirect_cookies(uint64_t req, const uint8_t *status, size_t st_len,
                                          const uint8_t *loc, size_t loc_len, const uint8_t *c1,
                                          size_t c1_len, const uint8_t *c2, size_t c2_len)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_req_t *r = (httpd_req_t *)(uintptr_t)req;
    char stbuf[48], locbuf[192], ck1[256], ck2[160];
    ck1[0] = '\0';
    ck2[0] = '\0';
    rt_copy_key(stbuf, sizeof(stbuf), status, st_len);
    rt_copy_key(locbuf, sizeof(locbuf), loc, loc_len);
    httpd_resp_set_status(r, stbuf);
    esp_err_t herr = httpd_resp_set_hdr(r, "Cache-Control", "no-store");
    if (herr == ESP_OK && c1 && c1_len > 0) {
        rt_copy_key(ck1, sizeof(ck1), c1, c1_len);
        herr = httpd_resp_set_hdr(r, "Set-Cookie", ck1);
    }
    if (herr == ESP_OK && c2 && c2_len > 0) {
        rt_copy_key(ck2, sizeof(ck2), c2, c2_len);
        herr = httpd_resp_set_hdr(r, "Set-Cookie", ck2);
    }
    if (herr == ESP_OK) {
        herr = httpd_resp_set_hdr(r, "Location", locbuf);
    }
    esp_err_t rc;
    if (herr != ESP_OK) {
        ESP_LOGE("kvm_rt", "redirect header overflow (%d)", (int)herr);
        rc = httpd_resp_send_err(r, HTTPD_500_INTERNAL_SERVER_ERROR, "header limit");
    } else {
        rc = httpd_resp_send(r, NULL, 0);
    }
    mbedtls_platform_zeroize(ck1, sizeof(ck1));
    mbedtls_platform_zeroize(ck2, sizeof(ck2));
    return (int32_t)rc;
#else
    (void)req;
    (void)status;
    (void)st_len;
    (void)loc;
    (void)loc_len;
    (void)c1;
    (void)c1_len;
    (void)c2;
    (void)c2_len;
    return 0;
#endif
}

#ifdef ESP_PLATFORM
typedef struct {
    char *out;
    size_t cap;
    int size;
} rt_qr_out_t;

static void rt_qr_collect(esp_qrcode_handle_t qr, void *user)
{
    rt_qr_out_t *q = (rt_qr_out_t *)user;
    q->size = esp_qrcode_get_size(qr);
    size_t o = 0;
    for (int y = 0; y < q->size; y++) {
        for (int x = 0; x < q->size && o + 1 < q->cap; x++) {
            q->out[o++] = esp_qrcode_get_module(qr, x, y) ? '1' : '0';
        }
    }
    q->out[o] = '\0';
}
#endif

bool kvm_rt_qrcode_generate_raw(const uint8_t *uri, size_t uri_len, uint64_t out_addr,
                                uint32_t out_cap, int32_t *out_size, size_t os_len)
{
    if (out_size && os_len > 0) {
        out_size[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!uri || uri_len == 0 || !out_addr || out_cap == 0) {
        return false;
    }
    char ubuf[256];
    rt_copy_key(ubuf, sizeof(ubuf), uri, uri_len);
    char *dst = (char *)(uintptr_t)out_addr;
    dst[0] = '\0';
    rt_qr_out_t q = {.out = dst, .cap = (size_t)out_cap, .size = 0};
    esp_qrcode_config_t cfg = ESP_QRCODE_CONFIG_DEFAULT();
    cfg.display_func_with_cb = rt_qr_collect;
    cfg.user_data = &q;
    /* espressif__qrcode logs the raw input string at ESP_LOG_INFO ("QRCODE"),
     * which would leak the plaintext otpauth:// TOTP secret to UART and /api/v1/system/log. */
    const esp_log_level_t prev_lvl = esp_log_level_get("QRCODE");
    esp_log_level_set("QRCODE", ESP_LOG_NONE);
    const esp_err_t err = esp_qrcode_generate(&cfg, ubuf);
    esp_log_level_set("QRCODE", prev_lvl);
    mbedtls_platform_zeroize(ubuf, sizeof(ubuf));
    if (out_size && os_len > 0) {
        out_size[0] = (int32_t)q.size;
    }
    return err == ESP_OK;
#else
    (void)uri;
    (void)uri_len;
    (void)out_addr;
    (void)out_cap;
    return false;
#endif
}

int32_t kvm_rt_board_button_gpio(void)
{
#ifdef ESP_PLATFORM
    return (int32_t)CONFIG_KVM_BUTTON_GPIO;
#else
    return -1;
#endif
}

void kvm_rt_call_reset_ui(uint64_t cb_addr, int32_t pct, const uint8_t *done_msg, size_t done_len)
{
    if (!cb_addr) {
        return;
    }
    void (*fn)(int, const char *) = (void (*)(int, const char *))(uintptr_t)cb_addr;
    if (done_msg && done_len > 0) {
        char buf[64];
        rt_copy_key(buf, sizeof(buf), done_msg, done_len);
        fn((int)pct, buf);
    } else {
        fn((int)pct, NULL);
    }
}

