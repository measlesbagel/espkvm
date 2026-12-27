/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * A small RFB 3.8 server. A viewer that knows Open H.264 gets the browser's
 * H.264 stream as it is. Others get Tight/JPEG: the capture pipeline's JPEG
 * as-is, or a snapshot when the pipeline makes H.264.
 */
#include "kvm_vnc.h"

#include <errno.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <unistd.h>

#include "esp_heap_caps.h"
#include "esp_log.h"
#include "esp_random.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/task.h"
#include "freertos/semphr.h"
#include "lwip/inet.h"
#include "lwip/sockets.h"
#include "mbedtls/net_sockets.h"
#include "mbedtls/pk.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

#include "capture.h"
#include "http_server.h"
#include "kvm_auth.h"
#include "kvm_blood.h"
#include "kvm_settings.h"
#include "kvm_tls.h"
#include "vencrypt_protocol.h"
#include "usb_hid.h"
#include "video_frame.h"
#include "kvm_ts.h"
#include "wifi.h"

static const char *TAG = "vnc";

#define VNC_TASK_STACK 8192
#define VNC_TASK_PRIO 5
#define VNC_CLIENT_TEXT_MAX 4096
#define VNC_READ_TIMEOUT_MS 1000
#define VNC_SEND_TIMEOUT_MS 3000
#define VNC_HANDSHAKE_TIMEOUT_MS 10000

static volatile uint32_t s_generation;

/* The connected client, for the console's list of viewers. */
static portMUX_TYPE s_viewer_mu = portMUX_INITIALIZER_UNLOCKED;
static kvm_web_viewer_t s_viewer;
static bool s_viewer_on;

static void viewer_set(const char *ip, bool encrypted)
{
    portENTER_CRITICAL(&s_viewer_mu);
    strlcpy(s_viewer.ip, ip, sizeof(s_viewer.ip));
    s_viewer.kind = "vnc";
    s_viewer.encrypted = encrypted;
    s_viewer.since_us = esp_timer_get_time();
    s_viewer_on = true;
    portEXIT_CRITICAL(&s_viewer_mu);
}

static void viewer_clear(void)
{
    portENTER_CRITICAL(&s_viewer_mu);
    s_viewer_on = false;
    portEXIT_CRITICAL(&s_viewer_mu);
}

static int viewers_list(kvm_web_viewer_t *out, int max)
{
    int n = 0;
    portENTER_CRITICAL(&s_viewer_mu);
    if (s_viewer_on && max > 0) {
        out[n++] = s_viewer;
    }
    portEXIT_CRITICAL(&s_viewer_mu);
    return n;
}
static TaskHandle_t s_task;

typedef struct {
    mbedtls_ssl_context ssl;
    mbedtls_ssl_config config;
    mbedtls_x509_crt cert;
    mbedtls_pk_context key;
} vnc_tls_t;

typedef struct {
    int fd;
    vnc_tls_t *tls;
} vnc_conn_t;

static uint16_t be16(const uint8_t *p)
{
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t be32(const uint8_t *p)
{
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | p[3];
}

static void put_be32(uint8_t *p, uint32_t v)
{
    p[0] = (uint8_t)(v >> 24);
    p[1] = (uint8_t)(v >> 16);
    p[2] = (uint8_t)(v >> 8);
    p[3] = (uint8_t)v;
}

static int tls_send(void *ctx, const unsigned char *buf, size_t len)
{
    const int fd = *(const int *)ctx;
    const int n = send(fd, buf, len, 0);
    if (n > 0) return n;
    if (n == 0 || errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
        return MBEDTLS_ERR_SSL_WANT_WRITE;
    }
    return MBEDTLS_ERR_NET_SEND_FAILED;
}

static int tls_recv(void *ctx, unsigned char *buf, size_t len)
{
    const int fd = *(const int *)ctx;
    const int n = recv(fd, buf, len, 0);
    if (n > 0) return n;
    if (n == 0) return 0;
    if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) {
        return MBEDTLS_ERR_SSL_WANT_READ;
    }
    return MBEDTLS_ERR_NET_RECV_FAILED;
}

static bool recv_exact_until(vnc_conn_t *conn, void *data, size_t len, uint32_t generation,
                             int64_t deadline_us)
{
    uint8_t *p = data;
    while (len) {
        if (deadline_us && esp_timer_get_time() >= deadline_us) {
            return false;
        }
        const int n = conn->tls ? mbedtls_ssl_read(&conn->tls->ssl, p, len)
                                : recv(conn->fd, p, len, 0);
        if (n > 0) {
            p += n;
            len -= (size_t)n;
            continue;
        }
        if (n == 0 || (conn->tls
                           ? (n != MBEDTLS_ERR_SSL_WANT_READ && n != MBEDTLS_ERR_SSL_WANT_WRITE)
                           : (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR))) {
            return false;
        }
        if (generation != s_generation) {
            return false;
        }
        vTaskDelay(1);
    }
    return generation == s_generation;
}

static bool recv_exact(vnc_conn_t *conn, void *data, size_t len, uint32_t generation)
{
    return recv_exact_until(conn, data, len, generation, 0);
}

static bool send_all(vnc_conn_t *conn, const void *data, size_t len, uint32_t generation)
{
    const uint8_t *p = data;
    int64_t last_progress_us = esp_timer_get_time();
    while (len) {
        const size_t chunk = conn->tls && len > 4096 ? 4096 : len;
        const int n = conn->tls ? mbedtls_ssl_write(&conn->tls->ssl, p, chunk)
                                : send(conn->fd, p, len, 0);
        if (n > 0) {
            p += n;
            len -= (size_t)n;
            last_progress_us = esp_timer_get_time();
            continue;
        }
        if (conn->tls && (n == MBEDTLS_ERR_SSL_WANT_READ || n == MBEDTLS_ERR_SSL_WANT_WRITE)) {
            if (generation != s_generation ||
                esp_timer_get_time() - last_progress_us >=
                    (int64_t)VNC_SEND_TIMEOUT_MS * 1000) {
                return false;
            }
            vTaskDelay(1);
            continue;
        }
        if (!conn->tls && n < 0 && errno == EINTR) {
            continue;
        }
        return false;
    }
    return generation == s_generation;
}

static bool send_u32(vnc_conn_t *conn, uint32_t value, uint32_t generation)
{
    uint8_t b[4];
    put_be32(b, value);
    return send_all(conn, b, sizeof(b), generation);
}

static void vnc_tls_free(vnc_conn_t *conn)
{
    if (!conn->tls) return;
    mbedtls_ssl_free(&conn->tls->ssl);
    mbedtls_ssl_config_free(&conn->tls->config);
    mbedtls_x509_crt_free(&conn->tls->cert);
    mbedtls_pk_free(&conn->tls->key);
    free(conn->tls);
    conn->tls = NULL;
}

typedef struct {
    vnc_conn_t *conn;
    uint32_t generation;
    int64_t deadline_us;
} vencrypt_socket_t;

static int vencrypt_socket_send(void *ctx, const uint8_t *data, size_t len)
{
    vencrypt_socket_t *s = ctx;
    const int n = send(s->conn->fd, data, len, 0);
    if (n > 0) return n;
    if (n == 0) return VENC_IO_WANT_WRITE;
    if (errno == EINTR) return VENC_IO_INTERRUPTED;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return VENC_IO_WANT_WRITE;
    return VENC_IO_ERROR;
}

static int vencrypt_socket_recv(void *ctx, uint8_t *data, size_t len)
{
    vencrypt_socket_t *s = ctx;
    const int n = recv(s->conn->fd, data, len, 0);
    if (n > 0) return n;
    if (n == 0) return VENC_IO_CLOSED;
    if (errno == EINTR) return VENC_IO_INTERRUPTED;
    if (errno == EAGAIN || errno == EWOULDBLOCK) return VENC_IO_WANT_READ;
    return VENC_IO_ERROR;
}

static bool vencrypt_socket_wait(void *ctx, bool writing)
{
    vencrypt_socket_t *s = ctx;
    for (;;) {
        if (s->generation != s_generation || esp_timer_get_time() >= s->deadline_us) {
            return false;
        }
        fd_set ready;
        FD_ZERO(&ready);
        FD_SET(s->conn->fd, &ready);
        const int64_t remaining_us = s->deadline_us - esp_timer_get_time();
        const int64_t wait_us = remaining_us < 100000 ? remaining_us : 100000;
        struct timeval wait = {.tv_sec = (long)(wait_us / 1000000),
                               .tv_usec = (long)(wait_us % 1000000)};
        const int selected = select(s->conn->fd + 1, writing ? NULL : &ready,
                                    writing ? &ready : NULL, NULL, &wait);
        if (selected > 0) return s->generation == s_generation;
        if (selected < 0 && errno != EINTR) return false;
    }
}

/*
 * The identity comes from NVS, a flash read, and the cache is off while the
 * flash is read: a task whose stack is in PSRAM must not do it (IDF asserts in
 * spi_flash_disable_interrupts_caches_and_other_cpu). The VNC task's stack is
 * in PSRAM, so a short task with an internal stack does the read.
 */
typedef struct {
    kvm_tls_identity_t *out;
    esp_err_t err;
    SemaphoreHandle_t done;
} identity_job_t;

static void identity_task(void *arg)
{
    identity_job_t *job = arg;
    job->err = kvm_tls_identity_get(job->out, true);
    xSemaphoreGive(job->done);
    vTaskDelete(NULL);
}

static esp_err_t identity_get(kvm_tls_identity_t *out)
{
    identity_job_t job = {.out = out, .err = ESP_FAIL, .done = xSemaphoreCreateBinary()};
    if (!job.done) {
        return ESP_ERR_NO_MEM;
    }
    /* As much stack as the HTTPS server task, which makes the same call: it
     * signs a new leaf when the address changed. */
    if (xTaskCreate(identity_task, "vnc_id", 12 * 1024, &job, VNC_TASK_PRIO, NULL) != pdPASS) {
        vSemaphoreDelete(job.done);
        return ESP_ERR_NO_MEM;
    }
    (void)xSemaphoreTake(job.done, portMAX_DELAY);
    vSemaphoreDelete(job.done);
    return job.err;
}

static bool vnc_tls_start(vnc_conn_t *conn, uint32_t generation, int64_t deadline_us)
{
    kvm_tls_identity_t identity;
    if (identity_get(&identity) != ESP_OK) {
        ESP_LOGE(TAG, "could not load the device TLS identity for VeNCrypt");
        return false;
    }

    vnc_tls_t *tls = calloc(1, sizeof(*tls));
    if (!tls) {
        kvm_tls_identity_free(&identity);
        ESP_LOGE(TAG, "VeNCrypt TLS context allocation failed");
        return false;
    }
    mbedtls_ssl_init(&tls->ssl);
    mbedtls_ssl_config_init(&tls->config);
    mbedtls_x509_crt_init(&tls->cert);
    mbedtls_pk_init(&tls->key);

    int rc = mbedtls_x509_crt_parse(&tls->cert, (const unsigned char *)identity.cert_pem,
                                    identity.cert_len);
    if (rc == 0) {
        rc = mbedtls_pk_parse_key(&tls->key, (const unsigned char *)identity.key_pem,
                                  identity.key_len, NULL, 0);
    }
    if (rc == 0) {
        rc = mbedtls_ssl_config_defaults(&tls->config, MBEDTLS_SSL_IS_SERVER,
                                         MBEDTLS_SSL_TRANSPORT_STREAM,
                                         MBEDTLS_SSL_PRESET_DEFAULT);
    }
    if (rc == 0) {
        rc = mbedtls_ssl_conf_own_cert(&tls->config, &tls->cert, &tls->key);
    }
    if (rc == 0) {
        rc = mbedtls_ssl_setup(&tls->ssl, &tls->config);
    }
    kvm_tls_identity_free(&identity);
    if (rc != 0) {
        ESP_LOGE(TAG, "VeNCrypt TLS setup failed (-0x%04x)", (unsigned)-rc);
        conn->tls = tls;
        vnc_tls_free(conn);
        return false;
    }

    conn->tls = tls;
    mbedtls_ssl_set_bio(&tls->ssl, &conn->fd, tls_send, tls_recv, NULL);
    ESP_LOGD(TAG, "VeNCrypt TLS context initialized");
    ESP_LOGD(TAG, "VeNCrypt TLS handshake starting");
    do {
        rc = mbedtls_ssl_handshake(&tls->ssl);
        if (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE) {
            if (generation != s_generation || esp_timer_get_time() >= deadline_us) {
                rc = MBEDTLS_ERR_SSL_TIMEOUT;
                break;
            }
            vTaskDelay(1);
        }
    } while (rc == MBEDTLS_ERR_SSL_WANT_READ || rc == MBEDTLS_ERR_SSL_WANT_WRITE);

    if (rc != 0) {
        ESP_LOGW(TAG, "VeNCrypt TLS handshake failed (-0x%04x)", (unsigned)-rc);
        vnc_tls_free(conn);
        return false;
    }
    ESP_LOGD(TAG, "VeNCrypt TLS handshake complete");
    return generation == s_generation;
}

typedef enum {
    VNC_AUTH_IO_ERROR,
    VNC_AUTH_BAD_PASSWORD,
    VNC_AUTH_OK,
} vnc_auth_result_t;

static bool vnc_response_matches(const char *password, const uint8_t challenge[16],
                                 const uint8_t response[16])
{
    if (!password) return false;
    return kvm_blood_vnc_response_matches((const uint8_t *)password, strlen(password),
                                          challenge, 16, response, 16);
}

static vnc_auth_result_t vnc_auth(vnc_conn_t *conn, uint32_t generation, int64_t deadline_us)
{
    const char *password = kvm_setting_str("vnc_pass");
    if (!password || !password[0] || strlen(password) > 8) {
        return VNC_AUTH_IO_ERROR;
    }
    uint8_t challenge[16], response[16];
    esp_fill_random(challenge, sizeof(challenge));
    kvm_auth_attempt_wait();
    if (!send_all(conn, challenge, sizeof(challenge), generation) ||
        !recv_exact_until(conn, response, sizeof(response), generation, deadline_us)) {
        return VNC_AUTH_IO_ERROR;
    }

    char tickets[KVM_AUTH_VNC_TICKET_SLOTS][KVM_AUTH_VNC_TICKET_CHARS + 1] = {{0}};
    const size_t count = kvm_auth_vnc_tickets_copy(tickets, KVM_AUTH_VNC_TICKET_SLOTS);
    bool ticket_authenticated = false;
    for (size_t i = 0; i < count; i++) {
        if (vnc_response_matches(tickets[i], challenge, response)) {
            ticket_authenticated = kvm_auth_vnc_ticket_consume(tickets[i]);
            break;
        }
    }
    memset(tickets, 0, sizeof(tickets));
    const bool password_authenticated = !ticket_authenticated &&
                                        vnc_response_matches(password, challenge, response);
    memset(challenge, 0, sizeof(challenge));
    memset(response, 0, sizeof(response));
    return ticket_authenticated || password_authenticated ? VNC_AUTH_OK
                                                           : VNC_AUTH_BAD_PASSWORD;
}

static bool rfb_handshake(vnc_conn_t *conn, uint32_t generation, int64_t deadline_us,
                          uint16_t *width, uint16_t *height)
{
    static const uint8_t version[] = "RFB 003.008\n";
    uint8_t client_version[12];
    if (!send_all(conn, version, 12, generation) ||
        !recv_exact_until(conn, client_version, sizeof(client_version), generation, deadline_us)) {
        return false;
    }
    (void)client_version;
    static const uint8_t security_types[] = {2, 19, 2}; /* Prefer VeNCrypt; keep legacy clients working. */
    uint8_t selected;
    if (!send_all(conn, security_types, sizeof(security_types), generation) ||
        !recv_exact_until(conn, &selected, 1, generation, deadline_us)) {
        return false;
    }
    if (selected != 2 && selected != 19) {
        ESP_LOGW(TAG, "client selected unsupported RFB security type %u", (unsigned)selected);
        return false;
    }
    ESP_LOGD(TAG, "client selected RFB security type %u%s", (unsigned)selected,
             selected == 19 ? " (VeNCrypt)" : " (legacy VNC auth)");

    if (selected == 19) {
        /* VeNCrypt 0.2 offers certificate-authenticated X509Vnc first, then
           TLSVnc for viewers that do not validate the server certificate. */
        vencrypt_socket_t socket = {.conn = conn, .generation = generation,
                                    .deadline_us = deadline_us};
        const vencrypt_io_t io = {.ctx = &socket, .send = vencrypt_socket_send,
                                  .recv = vencrypt_socket_recv, .wait = vencrypt_socket_wait};
        uint32_t subtype_id;
        const vencrypt_result_t result = vencrypt_server_negotiate(&io, &subtype_id);
        if (result != VENC_RESULT_OK) {
            ESP_LOGW(TAG, "VeNCrypt negotiation failed (%s)",
                     result == VENC_RESULT_BAD_VERSION ? "unsupported version" :
                     result == VENC_RESULT_BAD_SUBTYPE ? "unsupported subtype" : "I/O error");
            return false;
        }
        ESP_LOGD(TAG, "client selected VeNCrypt subtype %u", (unsigned)subtype_id);
        ESP_LOGD(TAG, "VeNCrypt success status sent; starting TLS");
        if (!vnc_tls_start(conn, generation, deadline_us)) {
            return false;
        }
    }

    const vnc_auth_result_t auth = vnc_auth(conn, generation, deadline_us);
    if (auth != VNC_AUTH_OK) {
        if (auth == VNC_AUTH_BAD_PASSWORD) {
            ESP_LOGW(TAG, "VNC password authentication rejected");
            kvm_auth_attempt_failed();
        } else {
            ESP_LOGW(TAG, "VNC authentication exchange failed");
        }
        (void)send_u32(conn, 1, generation);
        static const char reason[] = "VNC password is invalid or authentication failed";
        (void)send_u32(conn, sizeof(reason) - 1, generation);
        (void)send_all(conn, reason, sizeof(reason) - 1, generation);
        return false;
    }
    kvm_auth_attempt_succeeded();
    ESP_LOGD(TAG, "VNC authentication succeeded");
    if (!send_u32(conn, 0, generation)) {
        ESP_LOGW(TAG, "could not send successful RFB SecurityResult");
        return false;
    }
    uint8_t shared;
    if (!recv_exact_until(conn, &shared, 1, generation, deadline_us)) {
        ESP_LOGW(TAG, "client closed before RFB ClientInit");
        return false;
    }
    (void)shared;

    kvm_video_status_t status;
    capture_status_get(&status);
    *width = (uint16_t)(status.hres ? status.hres : 1);
    *height = (uint16_t)(status.vres ? status.vres : 1);
    const char *host = kvm_setting_str("net_hostname");
    const char *name = host && host[0] ? host : "ESP-KVM";
    const size_t name_len = strnlen(name, 63);
    uint8_t init[24];
    const uint32_t init_len = kvm_blood_vnc_encode_server_init(*width, *height, (uint32_t)name_len,
                                                               init, sizeof(init));
    if (!send_all(conn, init, init_len, generation) ||
        !send_all(conn, name, name_len, generation)) {
        ESP_LOGW(TAG, "failed to send RFB ServerInit");
        return false;
    }
    ESP_LOGD(TAG, "RFB ServerInit sent (%ux%u)", (unsigned)*width, (unsigned)*height);
    return true;
}

static bool send_empty_update(vnc_conn_t *conn, uint32_t generation)
{
    const uint8_t empty[] = {0, 0, 0, 0};
    return send_all(conn, empty, sizeof(empty), generation);
}

/* Tell the client the screen changed size. Without DesktopSize it cannot be
 * told, so it gets an empty update and keeps its old size. */
static bool send_resize(vnc_conn_t *conn, uint32_t generation, bool desktop_size,
                        uint16_t w, uint16_t h, uint16_t *width, uint16_t *height)
{
    if (!desktop_size) return send_empty_update(conn, generation);
    uint8_t msg[16];
    const uint32_t len = kvm_blood_vnc_encode_resize(w, h, msg, sizeof(msg));
    if (!send_all(conn, msg, len, generation)) {
        return false;
    }
    *width = w;
    *height = h;
    return true;
}

/*
 * Open H.264 (encoding 50, from PiKVM): the browser's own H.264 stream goes to
 * the viewer as it is, so a VNC client costs no second encoder and gets the
 * browser's frame rate. A rectangle is a 32-bit length, 32-bit flags and an
 * Annex-B access unit. Flag 1 tells the viewer to start a new decoder.
 */
#define VNC_ENC_H264 50
#define VNC_H264_RESET_CONTEXT 1u
#define VNC_KEYFRAME_WAIT_MS 1800

typedef struct {
    bool started;
    bool need_key; /* a delta now would decode against nothing */
    bool reset;    /* the next rectangle starts a new decoder */
    uint32_t last_seq;
    uint8_t *buf; /* a copy, so a slow link does not hold a frame slot */
    size_t cap;
} vnc_h264_t;

static void h264_restart(vnc_h264_t *s)
{
    s->started = true;
    s->need_key = true;
    s->reset = true;
    video_frame_request_keyframe();
}

/* A non-incremental request needs no IDR: the viewer's decoder already holds
 * the whole screen, and the next delta updates all of it. Restarting on every
 * one would let a client fill the browser's stream with keyframes. */
static bool rfb_send_h264(vnc_conn_t *conn, uint32_t generation, uint16_t *width, uint16_t *height,
                          bool desktop_size, vnc_h264_t *s)
{
    if (!s->started) h264_restart(s);

    kvm_video_status_t status;
    capture_status_get(&status);
    const uint16_t w = (uint16_t)status.hres;
    const uint16_t h = (uint16_t)status.vres;
    if (w && h && (w != *width || h != *height)) {
        /* The encoder reopens at the new size and starts with an IDR. A client
         * without DesktopSize stays at its old size and gets empty updates,
         * so it must not ask for a keyframe on every request. */
        if (desktop_size) h264_restart(s);
        return send_resize(conn, generation, desktop_size, w, h, width, height);
    }

    /* Waiting for a keyframe skips the deltas before it, within a bound:
     * meanwhile nothing reads the client's keys. */
    const int64_t deadline = esp_timer_get_time() +
                             (int64_t)(s->need_key ? VNC_KEYFRAME_WAIT_MS : VNC_READ_TIMEOUT_MS) * 1000;
    video_frame_ref_t ref;
    for (;;) {
        const int64_t left_ms = (deadline - esp_timer_get_time()) / 1000;
        if (left_ms <= 0 || !video_frame_wait_new(s->last_seq, (uint32_t)left_ms)) {
            return send_empty_update(conn, generation);
        }
        if (!video_frame_acquire(&ref)) {
            /* The front slot is set aside (a codec reinit). last_seq stays the
             * last frame sent, so the gap check below still sees the skip. */
            vTaskDelay(1);
            continue;
        }
        if (ref.payload != VIDEO_PAYLOAD_H264) {
            video_frame_release(&ref);
            return send_empty_update(conn, generation);
        }
        if (ref.seq == s->last_seq) { /* already sent */
            video_frame_release(&ref);
            vTaskDelay(1);
            continue;
        }
        if (s->need_key && !ref.keyframe) {
            s->last_seq = ref.seq;
            video_frame_release(&ref);
            continue;
        }
        break;
    }
    /* A skipped delta breaks the chain: keep sending, the picture smudges
     * until the repair IDR, as in the browser. */
    if (!s->need_key && !ref.keyframe && (uint32_t)(ref.seq - s->last_seq) > 1u) {
        video_frame_request_repair_keyframe();
    }
    if (s->cap < ref.len) {
        uint8_t *grown = heap_caps_realloc(s->buf, ref.len, MALLOC_CAP_SPIRAM);
        if (!grown) {
            video_frame_release(&ref);
            return send_empty_update(conn, generation);
        }
        s->buf = grown;
        s->cap = ref.len;
    }
    memcpy(s->buf, ref.data, ref.len);
    const size_t len = ref.len;
    const uint32_t seq = ref.seq;
    const bool key = ref.keyframe;
    video_frame_release(&ref);

    uint8_t head[24];
    const uint32_t hlen = kvm_blood_vnc_encode_h264_hdr(w ? w : *width, h ? h : *height,
                                                        (uint32_t)len, s->reset, head, sizeof(head));
    if (!send_all(conn, head, hlen, generation) || !send_all(conn, s->buf, len, generation)) {
        return false;
    }
    s->last_seq = seq;
    if (key) s->need_key = false;
    s->reset = false;
    return true;
}

static bool rfb_send_update(vnc_conn_t *conn, uint32_t generation, uint16_t *width, uint16_t *height,
                            bool desktop_size, bool incremental, bool *has_frame,
                            uint32_t *last_seq, bool *stream_open)
{
    if (incremental && *has_frame &&
        !video_frame_wait_new(*last_seq, VNC_READ_TIMEOUT_MS)) {
        return send_empty_update(conn, generation);
    }

    const uint8_t *jpeg = NULL;
    size_t jpeg_len = 0;
    uint32_t seq = video_frame_seq();
    video_frame_ref_t ref = {.slot = -1};
    const bool mjpeg = video_frame_payload() == VIDEO_PAYLOAD_JPEG;
    bool held = false;
    if (mjpeg) {
        if (!video_frame_acquire(&ref)) {
            const uint32_t seen = video_frame_seq();
            if (!video_frame_wait_new(seen, 1800) || !video_frame_acquire(&ref)) {
                return send_empty_update(conn, generation);
            }
        }
        held = true;
        if (ref.payload != VIDEO_PAYLOAD_JPEG ||
            (incremental && *has_frame && ref.seq == *last_seq)) {
            video_frame_release(&ref);
            return send_empty_update(conn, generation);
        }
        jpeg = ref.data;
        jpeg_len = ref.len;
        seq = ref.seq;
        if (*stream_open) {
            capture_vnc_snapshot_end();
            *stream_open = false;
        }
    } else {
        if (!*stream_open) {
            if (capture_vnc_snapshot_begin() != ESP_OK) {
                return send_empty_update(conn, generation);
            }
            *stream_open = true;
        }
        const esp_err_t err = capture_vnc_snapshot_next(&jpeg, &jpeg_len, 1800);
        if (err != ESP_OK || !jpeg || !jpeg_len) {
            return send_empty_update(conn, generation);
        }
        seq = video_frame_seq();
    }
    if (!jpeg || !jpeg_len || jpeg_len > 0x3fffffu) {
        if (held) video_frame_release(&ref);
        return send_empty_update(conn, generation);
    }

    kvm_video_status_t status;
    capture_status_get(&status);
    const uint16_t w = (uint16_t)status.hres;
    const uint16_t h = (uint16_t)status.vres;
    const bool resized = w && h && (w != *width || h != *height);
    if (resized) {
        const bool ok = send_resize(conn, generation, desktop_size, w, h, width, height);
        if (held) video_frame_release(&ref);
        if (ok) {
            *last_seq = seq;
            *has_frame = true;
        }
        return ok;
    }

    uint8_t hdr[20];
    const uint32_t hlen = kvm_blood_vnc_encode_tight_jpeg_hdr(
        w ? w : *width, h ? h : *height, (uint32_t)jpeg_len, hdr, sizeof(hdr));
    const bool ok = send_all(conn, hdr, hlen, generation) &&
                    send_all(conn, jpeg, jpeg_len, generation);
    if (held) video_frame_release(&ref);
    if (ok) {
        *last_seq = seq;
        *has_frame = true;
    }
    return ok;
}

typedef struct {
    uint32_t keysyms[16];
    uint8_t buttons;
    uint16_t x;
    uint16_t y;
    bool tight;
    bool h264;
    bool desktop_size;
} client_state_t;

static void client_key(client_state_t *state, bool down, uint32_t keysym)
{
    uint8_t keys[6] = {0};
    const uint8_t modifier = kvm_blood_vnc_key_event(state->keysyms, 16, down, keysym, keys, 6);
    usb_hid_vnc_keyboard(modifier, keys);
}

static void client_pointer(client_state_t *state, uint8_t mask, uint16_t x, uint16_t y)
{
    kvm_video_status_t status;
    capture_status_get(&status);
    int32_t out[7] = {0};
    kvm_blood_vnc_pointer_to_hid(state->buttons, mask, x, y, status.hres, status.vres, out, 7);
    state->buttons = mask;
    state->x = (uint16_t)out[5];
    state->y = (uint16_t)out[6];
    usb_hid_vnc_mouse_abs((uint8_t)out[0], (uint16_t)out[1], (uint16_t)out[2],
                          (int8_t)out[3], (int8_t)out[4]);
}

static bool discard_bytes(vnc_conn_t *conn, uint32_t len, uint32_t generation)
{
    uint8_t buf[128];
    while (len) {
        const size_t n = len > sizeof(buf) ? sizeof(buf) : len;
        if (!recv_exact(conn, buf, n, generation)) return false;
        len -= (uint32_t)n;
    }
    return true;
}

static void set_client_timeouts(int fd);

/* The listening socket, so a session can see someone else knocking. */
static int s_listener = -1;

/* Accept one connection: -1 when there was none or it came over the hotspot
 * with that not allowed. */
static int accept_client(int listener, char *ip, size_t ip_cap)
{
    struct sockaddr_in peer;
    socklen_t peer_len = sizeof(peer);
    const int client = accept(listener, (struct sockaddr *)&peer, &peer_len);
    if (client < 0) return -1;
    set_client_timeouts(client);
    struct sockaddr_in local = {0};
    socklen_t local_len = sizeof(local);
    if (!kvm_setting_bool("vnc_hotspot") &&
        getsockname(client, (struct sockaddr *)&local, &local_len) == 0 &&
        kvm_wifi_is_ap_address(local.sin_addr.s_addr)) {
        ESP_LOGI(TAG, "rejected client from hotspot (enable vnc_hotspot to allow it)");
        close(client);
        return -1;
    }
    /* ts_only covers VNC as it does the console. */
    if (!kvm_ts_only_allows(client)) {
        ESP_LOGW(TAG, "rejected client: the device answers only over Tailscale");
        close(client);
        return -1;
    }
    inet_ntoa_r(peer.sin_addr, ip, ip_cap);
    return client;
}

static void conn_close(vnc_conn_t *conn)
{
    vnc_tls_free(conn);
    shutdown(conn->fd, SHUT_RDWR);
    close(conn->fd);
    conn->fd = -1;
}

/*
 * Wait up to @p timeout_ms for the next message. Meanwhile a new client may knock:
 * there is one session at a time, and a client left open somewhere would
 * otherwise keep everyone else out. 1: a message is there. 0: nothing yet.
 * 2: someone is at the listener.
 */
static int wait_message(const vnc_conn_t *conn, uint32_t timeout_ms)
{
    if (conn->tls && mbedtls_ssl_get_bytes_avail(&conn->tls->ssl) > 0) return 1;
    fd_set fds;
    FD_ZERO(&fds);
    FD_SET(conn->fd, &fds);
    int top = conn->fd;
    if (s_listener >= 0) {
        FD_SET(s_listener, &fds);
        if (s_listener > top) top = s_listener;
    }
    struct timeval wait = {.tv_sec = timeout_ms / 1000, .tv_usec = (timeout_ms % 1000) * 1000};
    if (select(top + 1, &fds, NULL, NULL, &wait) <= 0) return 0;
    if (s_listener >= 0 && FD_ISSET(s_listener, &fds)) return 2;
    return FD_ISSET(conn->fd, &fds) ? 1 : 0;
}

/*
 * An update request waits for a new frame, and on a still screen with MJPEG
 * none comes for a while. Meanwhile the keys and the mouse must still be read:
 * the move that would change the screen is one of them. Polls the socket once
 * a tick, and wakes at once for a frame. 1 or 2 as wait_message(), 0: a new
 * frame, or @p until passed.
 */
static int wait_frame_or_message(const vnc_conn_t *conn, uint32_t seen, int64_t until)
{
    for (;;) {
        const int ready = wait_message(conn, 0);
        if (ready) return ready;
        const int64_t left_ms = (until - esp_timer_get_time()) / 1000;
        if (left_ms <= 0) return 0;
        if (video_frame_wait_new(seen, left_ms < 10 ? (uint32_t)left_ms : 10)) return 0;
    }
}

/* Closes its connection (and any it took over) before it returns. */
static bool client_loop(int fd, uint32_t generation, const char *first_ip)
{
    char ip[16];
    strlcpy(ip, first_ip, sizeof(ip));
    vnc_conn_t conn = {.fd = fd};
    uint16_t width, height;
    const int64_t handshake_deadline = esp_timer_get_time() +
                                       (int64_t)VNC_HANDSHAKE_TIMEOUT_MS * 1000;
    if (!rfb_handshake(&conn, generation, handshake_deadline, &width, &height)) {
        conn_close(&conn);
        return false;
    }
    viewer_set(ip, conn.tls != NULL);
    client_state_t state = {0};
    video_frame_viewer_enter();
    video_frame_watch(VIDEO_WATCH_VNC, 1);
    bool has_frame = false;
    bool stream_open = false;
    uint32_t last_seq = video_frame_seq();
    vnc_h264_t h264 = {0};
    bool h264_only_warned = false;
    /* An update request not answered yet: what it waits for, and until when. */
    bool pending = false;
    bool pending_incremental = false;
    bool pending_waits = false;
    uint32_t pending_seen = 0;
    int64_t pending_until = 0;
    bool alive = true;
    while (alive && generation == s_generation) {
        int ready;
        if (pending) {
            ready = pending_waits ? wait_frame_or_message(&conn, pending_seen, pending_until) : 0;
            if (ready == 0) {
                pending = false;
                const bool fresh = !pending_waits || video_frame_seq() != pending_seen;
                if (state.h264 && video_frame_payload() == VIDEO_PAYLOAD_H264) {
                    if (stream_open) {
                        capture_vnc_snapshot_end();
                        stream_open = false;
                    }
                    alive = fresh ? rfb_send_h264(&conn, generation, &width, &height, state.desktop_size, &h264)
                                  : send_empty_update(&conn, generation);
                } else if (state.tight && !capture_source_is_usb()) {
                    h264.started = false;
                    alive = fresh ? rfb_send_update(&conn, generation, &width, &height, state.desktop_size,
                                                    pending_incremental, &has_frame, &last_seq, &stream_open)
                                  : send_empty_update(&conn, generation);
                } else {
                    if (stream_open) {
                        capture_vnc_snapshot_end();
                        stream_open = false;
                    }
                    /* The client and source have no encoding in common. */
                    if (!state.tight && !h264_only_warned && !capture_source_is_usb()) {
                        ESP_LOGW(TAG, "client takes only H.264 and the video is MJPEG; switch the codec to H.264");
                        h264_only_warned = true;
                    }
                    alive = send_empty_update(&conn, generation);
                }
                continue;
            }
        } else {
            ready = wait_message(&conn, 1000);
        }
        if (ready == 0) continue;
        if (ready == 2) {
            /* The newcomer takes over only once it has signed in: an
             * unauthenticated connection must not be able to end a session. */
            char new_ip[16];
            const int nfd = accept_client(s_listener, new_ip, sizeof(new_ip));
            if (nfd < 0) continue;
            vnc_conn_t next = {.fd = nfd};
            uint16_t nw, nh;
            const int64_t deadline = esp_timer_get_time() + (int64_t)VNC_HANDSHAKE_TIMEOUT_MS * 1000;
            if (!rfb_handshake(&next, generation, deadline, &nw, &nh)) {
                ESP_LOGI(TAG, "client from %s did not sign in; %s keeps the session", new_ip, ip);
                conn_close(&next);
                continue;
            }
            ESP_LOGI(TAG, "client from %s took over from %s", new_ip, ip);
            usb_hid_vnc_release();
            conn_close(&conn);
            conn = next;
            width = nw;
            height = nh;
            strlcpy(ip, new_ip, sizeof(ip));
            memset(&state, 0, sizeof(state));
            pending = false;
            has_frame = false;
            last_seq = video_frame_seq();
            h264.started = false; /* the newcomer's decoder starts on an IDR */
            viewer_set(ip, conn.tls != NULL);
            continue;
        }
        uint8_t type;
        if (!recv_exact(&conn, &type, 1, generation)) {
            ESP_LOGD(TAG, "client closed while waiting for an RFB message");
            break;
        }
        switch (type) {
        case 0: { /* SetPixelFormat */
            uint8_t rest[19];
            alive = recv_exact(&conn, rest, sizeof(rest), generation);
            break;
        }
        case 1: { /* SetColourMapEntries */
            uint8_t rest[5];
            if (!recv_exact(&conn, rest, sizeof(rest), generation)) { alive = false; break; }
            const uint32_t bytes = (uint32_t)be16(rest + 3) * 6u;
            alive = discard_bytes(&conn, bytes, generation);
            break;
        }
        case 2: { /* SetEncodings */
            uint8_t header[3];
            if (!recv_exact(&conn, header, sizeof(header), generation)) { alive = false; break; }
            const uint16_t count = be16(header + 1);
            if (count > 64) {
                ESP_LOGW(TAG, "client sent invalid SetEncodings count %u", (unsigned)count);
                alive = false;
                break;
            }
            int32_t encs[64];
            for (unsigned i = 0; i < count; i++) {
                uint8_t enc[4];
                if (!recv_exact(&conn, enc, sizeof(enc), generation)) { alive = false; break; }
                encs[i] = (int32_t)be32(enc);
            }
            if (!alive) break;
            int32_t fq[2] = {0, 80};
            kvm_blood_vnc_parse_encodings(encs, count, fq, 2);
            state.tight = (fq[0] & 1) != 0;
            state.h264 = (fq[0] & 2) != 0;
            state.desktop_size = (fq[0] & 4) != 0;
            capture_vnc_snapshot_quality(fq[1]);
            ESP_LOGD(TAG, "client SetEncodings: %u entries, Tight=%s, H.264=%s, DesktopSize=%s, quality %d",
                     (unsigned)count, state.tight ? "yes" : "no", state.h264 ? "yes" : "no",
                     state.desktop_size ? "yes" : "no", (int)fq[1]);
            if (!state.tight && !state.h264) {
                ESP_LOGW(TAG, "client offers neither Tight nor H.264; cannot send frames");
                alive = false;
            }
            break;
        }
        case 3: { /* FramebufferUpdateRequest */
            uint8_t request[9];
            if (!recv_exact(&conn, request, sizeof(request), generation)) { alive = false; break; }
            /* Answered from the loop above once there is something to send.
             * A second request before that only matters if it wants all. */
            const bool incremental = request[0] != 0 && (!pending || pending_incremental);
            const int64_t now = esp_timer_get_time();
            pending = true;
            pending_incremental = incremental;
            if (state.h264 && video_frame_payload() == VIDEO_PAYLOAD_H264) {
                pending_waits = h264.started;
                pending_seen = h264.last_seq;
                pending_until = now + (int64_t)(h264.need_key ? VNC_KEYFRAME_WAIT_MS : VNC_READ_TIMEOUT_MS) * 1000;
            } else if (state.tight && !capture_source_is_usb()) {
                pending_waits = incremental && has_frame;
                pending_seen = last_seq;
                pending_until = now + (int64_t)VNC_READ_TIMEOUT_MS * 1000;
            } else {
                pending_waits = true;
                pending_seen = video_frame_seq();
                pending_until = now + 100 * 1000;
            }
            break;
        }
        case 4: { /* KeyEvent */
            uint8_t event[7];
            if (!recv_exact(&conn, event, sizeof(event), generation)) { alive = false; break; }
            client_key(&state, event[0] != 0, be32(event + 3));
            break;
        }
        case 5: { /* PointerEvent */
            uint8_t event[5];
            if (!recv_exact(&conn, event, sizeof(event), generation)) { alive = false; break; }
            client_pointer(&state, event[0], be16(event + 1), be16(event + 3));
            break;
        }
        case 6: { /* ClientCutText: consume but do not put clipboard data on the target. */
            uint8_t header[7];
            if (!recv_exact(&conn, header, sizeof(header), generation)) { alive = false; break; }
            const uint32_t len = be32(header + 3);
            alive = len <= VNC_CLIENT_TEXT_MAX && discard_bytes(&conn, len, generation);
            break;
        }
        default:
            ESP_LOGW(TAG, "unsupported RFB client message type %u", (unsigned)type);
            alive = false;
            break;
        }
    }
    usb_hid_vnc_release();
    if (stream_open) {
        capture_vnc_snapshot_end();
    }
    free(h264.buf);
    video_frame_watch(VIDEO_WATCH_VNC, -1);
    video_frame_viewer_leave();
    conn_close(&conn);
    return alive;
}

static int open_listener(uint16_t port)
{
    const int fd = socket(AF_INET, SOCK_STREAM, IPPROTO_IP);
    if (fd < 0) return -1;
    int yes = 1;
    (void)setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(yes));
    const struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(port),
        .sin_addr = {.s_addr = htonl(INADDR_ANY)},
    };
    if (bind(fd, (const struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(fd, 1) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

static void set_client_timeouts(int fd)
{
    const struct timeval rx = {.tv_sec = VNC_READ_TIMEOUT_MS / 1000,
                               .tv_usec = (VNC_READ_TIMEOUT_MS % 1000) * 1000};
    const struct timeval tx = {.tv_sec = VNC_SEND_TIMEOUT_MS / 1000,
                               .tv_usec = (VNC_SEND_TIMEOUT_MS % 1000) * 1000};
    (void)setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &rx, sizeof(rx));
    (void)setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tx, sizeof(tx));
    /* A frame's last part-segment would otherwise wait for the ACK of the
     * one before it, and the viewer delays that ACK: tens of ms a frame, so
     * the next frame went by and the H.264 chain broke on every IDR. */
    const int one = 1;
    (void)setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));
}

static void vnc_task(void *arg)
{
    (void)arg;
    uint32_t generation = UINT32_MAX;
    int64_t retry_at_us = 0;
    int listener = -1;
    for (;;) {
        if (generation != s_generation) {
            generation = s_generation;
            retry_at_us = 0;
            if (listener >= 0) close(listener);
            listener = -1;
            if (kvm_setting_bool("vnc_enable")) {
                const char *password = kvm_setting_str("vnc_pass");
                const bool printable = password &&
                    kvm_blood_vnc_password_valid((const uint8_t *)password, strlen(password));
                if (!printable) {
                    ESP_LOGW(TAG, "disabled: set a 1-8 character printable ASCII password first");
                } else {
                    const int port = (int)kvm_setting_int("vnc_port");
                    listener = open_listener((uint16_t)port);
                    if (listener >= 0) {
                        ESP_LOGI(TAG, "listening on TCP port %d (VNC authentication and VeNCrypt enabled)", port);
                    } else {
                        ESP_LOGE(TAG, "could not listen on TCP port %d", port);
                        retry_at_us = esp_timer_get_time() + 5000000;
                    }
                }
            }
        }
        if (listener < 0) {
            if (generation == s_generation && kvm_setting_bool("vnc_enable") &&
                retry_at_us && esp_timer_get_time() >= retry_at_us) {
                retry_at_us = esp_timer_get_time() + 5000000;
                const char *password = kvm_setting_str("vnc_pass");
                const bool printable = password &&
                    kvm_blood_vnc_password_valid((const uint8_t *)password, strlen(password));
                if (printable) {
                    listener = open_listener((uint16_t)kvm_setting_int("vnc_port"));
                    if (listener >= 0) {
                        ESP_LOGI(TAG, "VNC listener is now available on TCP port %d",
                                 (int)kvm_setting_int("vnc_port"));
                        retry_at_us = 0;
                    }
                }
            }
            vTaskDelay(pdMS_TO_TICKS(500));
            continue;
        }
        fd_set readfds;
        FD_ZERO(&readfds);
        FD_SET(listener, &readfds);
        struct timeval wait = {.tv_sec = 1, .tv_usec = 0};
        const int ready = select(listener + 1, &readfds, NULL, NULL, &wait);
        if (ready <= 0 || !FD_ISSET(listener, &readfds)) continue;
        char ip[16];
        const int client = accept_client(listener, ip, sizeof(ip));
        if (client < 0) continue;
        ESP_LOGI(TAG, "client connected from %s", ip);
        s_listener = listener;
        const bool clean = client_loop(client, generation, ip);
        s_listener = -1;
        viewer_clear();
        ESP_LOGI(TAG, "client disconnected%s", clean ? "" : " (protocol or network error)");
    }
}

esp_err_t kvm_vnc_init(void)
{
    if (s_task) return ESP_OK;
    kvm_web_viewers_source(viewers_list);
    if (xTaskCreateWithCaps(vnc_task, "vnc", VNC_TASK_STACK, NULL, VNC_TASK_PRIO,
                            &s_task, MALLOC_CAP_SPIRAM) != pdPASS) {
        s_task = NULL;
        return ESP_ERR_NO_MEM;
    }
    return ESP_OK;
}

void kvm_vnc_apply(void)
{
    kvm_auth_vnc_tickets_clear();
    s_generation++;
}
