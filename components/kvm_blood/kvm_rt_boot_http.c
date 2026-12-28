/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Blood runtime boot & HTTP server lifecycle: RTC_NOINIT boot guard, IDF bringup, httpd start/routes, assets.
 */
#include "kvm_rt_priv.h"

/* ---- Boot / RTC_NOINIT / IDF hardware bringup primitives ----------------- */
#ifdef ESP_PLATFORM
_Static_assert(ESP_RST_POWERON == 1 && ESP_RST_EXT == 2 && ESP_RST_SW == 3 &&
                   ESP_RST_PANIC == 4 && ESP_RST_INT_WDT == 5 && ESP_RST_TASK_WDT == 6 &&
                   ESP_RST_WDT == 7 && ESP_RST_DEEPSLEEP == 8 && ESP_RST_BROWNOUT == 9 &&
                   ESP_RST_SDIO == 10,
               "esp_reset_reason_t ordinals must match blood/kvm_fw/boot.blood");
_Static_assert(ESP_OTA_IMG_NEW == 0 && ESP_OTA_IMG_PENDING_VERIFY == 1 &&
                   ESP_OTA_IMG_VALID == 2 && ESP_OTA_IMG_INVALID == 3 &&
                   ESP_OTA_IMG_ABORTED == 4,
               "esp_ota_img_states_t ordinals must match blood/kvm_fw/boot.blood");

#define RT_BOOT_STAGE_MAGIC 0x42533031u
static RTC_NOINIT_ATTR struct {
    uint32_t magic;
    uint32_t stage;
} s_rt_boot_stage;

static RTC_NOINIT_ATTR struct {
    uint32_t magic;
    uint8_t tries;
    uint8_t swapped;
} s_rt_boot_guard;

extern void kvm_log_init(void);
extern void kvm_log_start_tail(void);
extern esp_err_t capture_i2c_bus_init(void);
extern void *capture_i2c_bus(void);
extern void capture_reserve_early(void);
extern void capture_start(void);
extern void capture_status_get_flat(uint32_t *out, size_t len);
typedef bool (*rt_ip4_id_cb_t)(const char *ip, int link);
extern void kvm_net_set_ip4_identity_cb(rt_ip4_id_cb_t cb);
extern esp_err_t ethernet_init(void);
typedef void (*rt_hid_screen_fn_t)(uint16_t *w, uint16_t *h);
extern void usb_hid_set_screen_fn(rt_hid_screen_fn_t fn);
typedef void (*rt_hid_led_cb_t)(uint8_t leds, void *user);
extern void usb_hid_set_led_callback(rt_hid_led_cb_t cb, void *user);
extern esp_err_t usb_hid_init(void);

extern const char next_html_gz_start[] asm("_binary_next_html_gz_start");
extern const char next_html_gz_end[] asm("_binary_next_html_gz_end");
extern const char next_wasm_gz_start[] asm("_binary_next_wasm_gz_start");
extern const char next_wasm_gz_end[] asm("_binary_next_wasm_gz_end");
extern const char favicon_ico_start[] asm("_binary_favicon_ico_start");
extern const char favicon_ico_end[] asm("_binary_favicon_ico_end");
extern const char manifest_start[] asm("_binary_manifest_webmanifest_start");
extern const char manifest_end[] asm("_binary_manifest_webmanifest_end");
extern const char sw_js_start[] asm("_binary_sw_js_start");
extern const char sw_js_end[] asm("_binary_sw_js_end");
extern const char icon_192_start[] asm("_binary_icon_192_png_start");
extern const char icon_192_end[] asm("_binary_icon_192_png_end");
extern const char icon_512_start[] asm("_binary_icon_512_png_start");
extern const char icon_512_end[] asm("_binary_icon_512_png_end");

static esp_err_t rt_httpd_blood_handler(httpd_req_t *req)
{
    return (esp_err_t)kvm_blood_http_dispatch((uint32_t)(uintptr_t)req->user_ctx,
                                              (uint64_t)(uintptr_t)req);
}

static esp_err_t rt_httpd_blood_pre_handshake(httpd_req_t *req)
{
    return (esp_err_t)kvm_blood_ws_pre_handshake((uint64_t)(uintptr_t)req);
}

static esp_err_t rt_httpd_blood_err_handler(httpd_req_t *req, httpd_err_code_t err)
{
    return (esp_err_t)kvm_blood_http_err_handler((uint64_t)(uintptr_t)req, (int32_t)err);
}

static esp_err_t rt_httpd_blood_redirect_handler(httpd_req_t *req, httpd_err_code_t err)
{
    (void)err;
    return (esp_err_t)kvm_blood_http_redirect_handler((uint64_t)(uintptr_t)req);
}

static esp_err_t rt_httpd_blood_sess_open(httpd_handle_t hd, int sockfd)
{
    return (esp_err_t)kvm_blood_ws_sess_open((uint64_t)(uintptr_t)hd, (int32_t)sockfd);
}

static void rt_httpd_blood_sess_close(httpd_handle_t hd, int sockfd)
{
    kvm_blood_ws_sess_close((uint64_t)(uintptr_t)hd, (int32_t)sockfd);
}

static int rt_httpd_tls_hello_cb(mbedtls_ssl_context *ssl)
{
    (void)ssl;
    return kvm_blood_tls_svc_hello() ? 0 : MBEDTLS_ERR_SSL_HANDSHAKE_FAILURE;
}

static void rt_httpd_tls_session_cb(esp_https_server_user_cb_arg_t *arg)
{
    if (!arg || (arg->user_cb_state != HTTPD_SSL_USER_CB_SESS_CREATE &&
                 arg->user_cb_state != HTTPD_SSL_USER_CB_SESS_ERROR)) {
        return;
    }
    kvm_blood_tls_svc_session();
}

static void rt_httpd_on_hid_leds(uint8_t leds, void *user)
{
    (void)user;
    kvm_blood_ws_on_hid_leds(leds);
}

static bool rt_boot_ip4_identity_cb(const char *ip, int link)
{
    const char *s = ip ? ip : "";
    return kvm_blood_tls_set_ip4((const uint8_t *)s, strlen(s), (int32_t)link);
}

static void rt_boot_hid_screen_size(uint16_t *w, uint16_t *h)
{
    uint32_t st[7] = {0};
    capture_status_get_flat(st, 7);
    *w = st[0] ? (uint16_t)st[1] : 0;
    *h = st[0] ? (uint16_t)st[2] : 0;
}
#endif

uint32_t kvm_rt_boot_stage_get(void)
{
#ifdef ESP_PLATFORM
    return (s_rt_boot_stage.magic == RT_BOOT_STAGE_MAGIC) ? s_rt_boot_stage.stage : 0u;
#else
    return 0u;
#endif
}

void kvm_rt_boot_stage_set(uint32_t stage)
{
#ifdef ESP_PLATFORM
    s_rt_boot_stage.magic = RT_BOOT_STAGE_MAGIC;
    s_rt_boot_stage.stage = stage;
#else
    (void)stage;
#endif
}

void kvm_rt_boot_guard_read(uint32_t *state, size_t len)
{
    if (!state || len < 3) {
        return;
    }
#ifdef ESP_PLATFORM
    state[0] = s_rt_boot_guard.magic;
    state[1] = s_rt_boot_guard.tries;
    state[2] = s_rt_boot_guard.swapped;
#else
    state[0] = 0;
    state[1] = 0;
    state[2] = 0;
#endif
}

void kvm_rt_boot_guard_write(uint32_t magic, uint8_t tries, uint8_t swapped)
{
#ifdef ESP_PLATFORM
    s_rt_boot_guard.magic = magic;
    s_rt_boot_guard.tries = tries;
    s_rt_boot_guard.swapped = swapped;
#else
    (void)magic;
    (void)tries;
    (void)swapped;
#endif
}

void kvm_rt_boot_log_init(int32_t *out_info, size_t info_len, uint8_t *out_part, size_t part_cap,
                          uint8_t *out_reason, size_t reason_cap)
{
    if (out_info) {
        for (size_t i = 0; i < info_len; i++) {
            out_info[i] = 0;
        }
    }
    if (out_part && part_cap > 0) {
        out_part[0] = 0;
    }
    if (out_reason && reason_cap > 0) {
        out_reason[0] = 0;
    }
#ifdef ESP_PLATFORM
    kvm_log_init();
    kvm_log_start_tail();
    const esp_reset_reason_t rst = esp_reset_reason();
    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t state = ESP_OTA_IMG_UNDEFINED;
    int32_t st_code = -1;
    if (running && esp_ota_get_state_partition(running, &state) == ESP_OK) {
        st_code = (int32_t)state;
    }
    if (running) {
        (void)rt_copy_str(out_part, part_cap, running->label);
    }
    int32_t dump_ok = 0;
    int32_t dump_size = 0;
#if CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH
    if (esp_core_dump_image_check() == ESP_OK) {
        size_t addr = 0, size = 0;
        esp_core_dump_image_get(&addr, &size);
        char reason[64] = "";
        if (esp_core_dump_get_panic_reason(reason, sizeof(reason)) == ESP_OK) {
            (void)rt_copy_str(out_reason, reason_cap, reason);
        }
        dump_ok = 1;
        dump_size = (int32_t)size;
    }
#endif
    if (out_info && info_len >= 5) {
        out_info[0] = (int32_t)rst;
        out_info[1] = (int32_t)esp_rom_get_reset_reason(0);
        out_info[2] = st_code;
        out_info[3] = dump_ok;
        out_info[4] = dump_size;
    }
#endif
}

int32_t kvm_rt_boot_nvs_init(void)
{
#ifdef ESP_PLATFORM
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        err = nvs_flash_erase();
        if (err == ESP_OK) {
            err = nvs_flash_init();
        }
    }
    return (int32_t)err;
#else
    return 0;
#endif
}

void kvm_rt_boot_kcfg_defaults(int32_t *out_ints, size_t ilen, uint8_t *out_host, size_t hcap,
                               uint8_t *out_upd, size_t ucap, uint8_t *out_btn1, size_t b1cap,
                               uint8_t *out_btn2, size_t b2cap)
{
    if (out_ints && ilen >= 11) {
#ifdef CONFIG_KVM_JPEG_QUALITY
        out_ints[0] = CONFIG_KVM_JPEG_QUALITY;
#else
        out_ints[0] = 60;
#endif
#if defined(CONFIG_KVM_ENABLE_USB_NET) && CONFIG_KVM_ENABLE_USB_NET
        out_ints[1] = 1;
#else
        out_ints[1] = 0;
#endif
#ifdef CONFIG_KVM_BTN_COUNT
        out_ints[2] = CONFIG_KVM_BTN_COUNT;
#else
        out_ints[2] = 4;
#endif
#if defined(CONFIG_KVM_BTN1_FIXED) && CONFIG_KVM_BTN1_FIXED
        out_ints[3] = 1;
#else
        out_ints[3] = 0;
#endif
#if defined(CONFIG_KVM_BTN2_FIXED) && CONFIG_KVM_BTN2_FIXED
        out_ints[4] = 1;
#else
        out_ints[4] = 0;
#endif
#ifdef CONFIG_KVM_BTN_GPIO_DEFAULT
        out_ints[5] = CONFIG_KVM_BTN_GPIO_DEFAULT;
#else
        out_ints[5] = -1;
#endif
#ifdef CONFIG_KVM_BTN_PRESS_DEFAULT
        out_ints[6] = CONFIG_KVM_BTN_PRESS_DEFAULT;
#else
        out_ints[6] = 0;
#endif
#ifdef CONFIG_KVM_BTN_HOLD_DEFAULT
        out_ints[7] = CONFIG_KVM_BTN_HOLD_DEFAULT;
#else
        out_ints[7] = 0;
#endif
#ifdef CONFIG_KVM_BTN2_GPIO_DEFAULT
        out_ints[8] = CONFIG_KVM_BTN2_GPIO_DEFAULT;
#else
        out_ints[8] = -1;
#endif
#ifdef CONFIG_KVM_BTN2_PRESS_DEFAULT
        out_ints[9] = CONFIG_KVM_BTN2_PRESS_DEFAULT;
#else
        out_ints[9] = 0;
#endif
#ifdef CONFIG_KVM_BTN2_HOLD_DEFAULT
        out_ints[10] = CONFIG_KVM_BTN2_HOLD_DEFAULT;
#else
        out_ints[10] = 0;
#endif
    }
#ifdef CONFIG_KVM_MDNS_HOSTNAME
    (void)rt_copy_str(out_host, hcap, CONFIG_KVM_MDNS_HOSTNAME);
#else
    (void)rt_copy_str(out_host, hcap, "espkvm");
#endif
#ifdef CONFIG_KVM_UPDATE_URL
    (void)rt_copy_str(out_upd, ucap, CONFIG_KVM_UPDATE_URL);
#else
    (void)rt_copy_str(out_upd, ucap, "https://fw.espkvm.io/");
#endif
#ifdef CONFIG_KVM_BTN1_NAME
    (void)rt_copy_str(out_btn1, b1cap, CONFIG_KVM_BTN1_NAME);
#else
    (void)rt_copy_str(out_btn1, b1cap, "Button 1");
#endif
#ifdef CONFIG_KVM_BTN2_NAME
    (void)rt_copy_str(out_btn2, b2cap, CONFIG_KVM_BTN2_NAME);
#else
    (void)rt_copy_str(out_btn2, b2cap, "Button 2");
#endif
}

uint32_t kvm_rt_boot_caps_compiled_mask(void)
{
    uint32_t mask = 0u;
    mask |= 1u << 0;  /* VIDEO */
    mask |= 1u << 1;  /* MJPEG */
#if CONFIG_KVM_ENABLE_H264
    mask |= 1u << 2;  /* H264 */
#endif
    mask |= 1u << 3;  /* HID */
#if CONFIG_KVM_ENABLE_MSC
    mask |= 1u << 4;  /* MSC */
#endif
    mask |= 1u << 6;  /* WOL */
    mask |= 1u << 19; /* SERIAL */
    mask |= 1u << 21; /* EDID */
#if CONFIG_KVM_ENABLE_HTTPS
    mask |= 1u << 8;  /* HTTPS */
#endif
    mask |= 1u << 9;  /* OTA */
    mask |= 1u << 10; /* NET_STATIC */
    mask |= 1u << 15; /* RUNBOOK */
    mask |= 1u << 23; /* GPIO */
    mask |= 1u << 16; /* SCHED */
    mask |= 1u << 17; /* NOTIFY */
    mask |= 1u << 26; /* LOCAL_FRAMES */
#if CONFIG_KVM_ENABLE_OIDC
    mask |= 1u << 27; /* OIDC */
#endif
    return mask;
}

void kvm_rt_boot_apply_log_level(int32_t choice)
{
#ifdef ESP_PLATFORM
    static const esp_log_level_t levels[] = {ESP_LOG_ERROR, ESP_LOG_WARN, ESP_LOG_INFO,
                                             ESP_LOG_DEBUG};
    const esp_log_level_t level = levels[(choice >= 0 && choice < 4) ? choice : 2];
    esp_log_level_set("*", level);
    const bool hold = level == ESP_LOG_INFO;
    esp_log_level_set("esp_https_server", hold ? ESP_LOG_WARN : level);
    esp_log_level_set("httpd_uri", hold ? ESP_LOG_ERROR : level);
    esp_log_level_set("esp-tls-mbedtls", hold ? ESP_LOG_WARN : level);
#else
    (void)choice;
#endif
}

bool kvm_rt_boot_ota_select_other(uint8_t *out_label, size_t cap)
{
    if (out_label && cap > 0) {
        out_label[0] = 0;
    }
#ifdef ESP_PLATFORM
    const esp_partition_t *other = esp_ota_get_next_update_partition(NULL);
    esp_ota_img_states_t st = ESP_OTA_IMG_UNDEFINED;
    if (other && esp_ota_get_state_partition(other, &st) == ESP_OK &&
        st != ESP_OTA_IMG_INVALID && st != ESP_OTA_IMG_ABORTED &&
        esp_ota_set_boot_partition(other) == ESP_OK) {
        (void)rt_copy_str(out_label, cap, other->label);
        return true;
    }
#endif
    return false;
}

int32_t kvm_rt_boot_ota_confirm_running(uint8_t *out_label, size_t cap)
{
    if (out_label && cap > 0) {
        out_label[0] = 0;
    }
#ifdef ESP_PLATFORM
    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t ota_state = ESP_OTA_IMG_UNDEFINED;
    if (!running || esp_ota_get_state_partition(running, &ota_state) != ESP_OK ||
        ota_state != ESP_OTA_IMG_PENDING_VERIFY) {
        return (int32_t)ESP_OK;
    }
    const esp_err_t err = esp_ota_mark_app_valid_cancel_rollback();
    if (err == ESP_OK) {
        (void)rt_copy_str(out_label, cap, running->label);
    }
    return (int32_t)err;
#else
    return 0;
#endif
}

uint64_t kvm_rt_boot_capture_i2c_init(void)
{
#ifdef ESP_PLATFORM
    (void)capture_i2c_bus_init();
    return (uint64_t)(uintptr_t)capture_i2c_bus();
#else
    return 0;
#endif
}

void kvm_rt_boot_capture_reserve_early(void)
{
#ifdef ESP_PLATFORM
    capture_reserve_early();
#endif
}

void kvm_rt_boot_capture_start(void)
{
#ifdef ESP_PLATFORM
    capture_start();
#endif
}

int32_t kvm_rt_boot_ethernet_start(void)
{
#ifdef ESP_PLATFORM
    kvm_net_set_ip4_identity_cb(rt_boot_ip4_identity_cb);
    return (int32_t)ethernet_init();
#else
    return 0;
#endif
}

int32_t kvm_rt_boot_usb_hid_start(void)
{
#ifdef ESP_PLATFORM
    usb_hid_set_screen_fn(rt_boot_hid_screen_size);
    return (int32_t)usb_hid_init();
#else
    return 0;
#endif
}

/* ---- HTTP/HTTPS server lifecycle & static asset primitives --------------- */

void kvm_rt_http_set_sec_headers(uint64_t req)
{
#ifdef ESP_PLATFORM
    if (req) {
        rt_http_set_sec_headers((httpd_req_t *)(uintptr_t)req);
    }
#else
    (void)req;
#endif
}

int32_t kvm_rt_http_send_err_code(uint64_t req, int32_t err_code)
{
#ifdef ESP_PLATFORM
    if (!req) {
        return (int32_t)ESP_FAIL;
    }
    return (int32_t)httpd_resp_send_err((httpd_req_t *)(uintptr_t)req,
                                        (httpd_err_code_t)err_code, NULL);
#else
    (void)req;
    (void)err_code;
    return -1;
#endif
}

void kvm_rt_http_asset_span(uint32_t asset_id, uint64_t *out_span, size_t len)
{
    if (!out_span || len < 2) {
        return;
    }
    out_span[0] = 0;
    out_span[1] = 0;
#ifdef ESP_PLATFORM
    const char *start = NULL;
    const char *end = NULL;
    switch (asset_id) {
    case 0: start = next_html_gz_start; end = next_html_gz_end; break;
    case 1: start = next_wasm_gz_start; end = next_wasm_gz_end; break;
    case 2: start = favicon_ico_start; end = favicon_ico_end; break;
    case 3: start = manifest_start; end = manifest_end; break;
    case 4: start = sw_js_start; end = sw_js_end; break;
    case 5: start = icon_192_start; end = icon_192_end; break;
    case 6: start = icon_512_start; end = icon_512_end; break;
    default: break;
    }
    if (start && end && end >= start) {
        out_span[0] = (uint64_t)(uintptr_t)start;
        out_span[1] = (uint64_t)(size_t)(end - start);
    }
#else
    (void)asset_id;
#endif
}

bool kvm_rt_http_oidc_compiled(void)
{
#if defined(ESP_PLATFORM) && CONFIG_KVM_ENABLE_OIDC
    return true;
#else
    return false;
#endif
}

bool kvm_rt_http_usb_net_compiled(void)
{
#if defined(ESP_PLATFORM) && CONFIG_KVM_ENABLE_USB_NET
    return true;
#else
    return false;
#endif
}

void kvm_rt_http_wire_hid_leds(void)
{
#ifdef ESP_PLATFORM
    usb_hid_set_led_callback(rt_httpd_on_hid_leds, NULL);
#endif
}

uint64_t kvm_rt_httpd_start_server(bool use_ssl, uint64_t cert_addr, uint64_t cert_len,
                                   uint64_t key_addr, uint64_t key_len, int32_t *out_err,
                                   size_t err_len)
{
    if (out_err && err_len > 0) {
        out_err[0] = 0;
    }
#ifdef ESP_PLATFORM
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.max_req_hdr_len = 8192;
    cfg.max_resp_headers = 12;
    cfg.server_port = 80;
    cfg.stack_size = 12 * 1024;
    cfg.task_priority = tskIDLE_PRIORITY + 6;
    cfg.send_wait_timeout = 10;
    cfg.recv_wait_timeout = 5;
    cfg.keep_alive_enable = true;
    cfg.uri_match_fn = httpd_uri_match_wildcard;
    cfg.open_fn = rt_httpd_blood_sess_open;
    cfg.close_fn = rt_httpd_blood_sess_close;
    cfg.lru_purge_enable = true;
    cfg.max_open_sockets = 12;
    cfg.max_uri_handlers = 160;

    httpd_handle_t h = NULL;
    esp_err_t err;
    if (use_ssl) {
        httpd_ssl_config_t ssl = HTTPD_SSL_CONFIG_DEFAULT();
        ssl.httpd = cfg;
        ssl.port_secure = 443;
        ssl.httpd.max_open_sockets = 7;
        ssl.servercert = (const unsigned char *)(uintptr_t)cert_addr;
        ssl.servercert_len = (size_t)cert_len;
        ssl.prvtkey_pem = (const unsigned char *)(uintptr_t)key_addr;
        ssl.prvtkey_len = (size_t)key_len;
        ssl.transport_mode = HTTPD_SSL_TRANSPORT_SECURE;
        ssl.session_tickets = true;
        ssl.cert_select_cb = rt_httpd_tls_hello_cb;
        ssl.user_cb = rt_httpd_tls_session_cb;
        err = httpd_ssl_start(&h, &ssl);
    } else {
        err = httpd_start(&h, &cfg);
    }
    if (out_err && err_len > 0) {
        out_err[0] = (int32_t)err;
    }
    if (err != ESP_OK) {
        return 0;
    }
    kvm_rt_set_httpd_handle(h);
    return (uint64_t)(uintptr_t)h;
#else
    (void)use_ssl;
    (void)cert_addr;
    (void)cert_len;
    (void)key_addr;
    (void)key_len;
    return 0;
#endif
}

uint64_t kvm_rt_httpd_start_redirect(void)
{
#ifdef ESP_PLATFORM
    httpd_config_t cfg = HTTPD_DEFAULT_CONFIG();
    cfg.server_port = 80;
    cfg.ctrl_port = 32769;
    cfg.max_uri_handlers = 2;
    cfg.max_open_sockets = 6;
    cfg.lru_purge_enable = true;
    cfg.stack_size = 4096;
    cfg.max_req_hdr_len = 1024;
    httpd_handle_t h = NULL;
    if (httpd_start(&h, &cfg) != ESP_OK) {
        return 0;
    }
    const httpd_uri_t u_cert = {
        .uri = "/cert.pem",
        .method = HTTP_GET,
        .handler = rt_httpd_blood_handler,
        .user_ctx = (void *)(uintptr_t)3u,
    };
    (void)httpd_register_uri_handler(h, &u_cert);
    (void)httpd_register_err_handler(h, HTTPD_404_NOT_FOUND, rt_httpd_blood_redirect_handler);
    return (uint64_t)(uintptr_t)h;
#else
    return 0;
#endif
}

void kvm_rt_httpd_register_err_handlers(uint64_t hd)
{
#ifdef ESP_PLATFORM
    if (!hd) {
        return;
    }
    httpd_handle_t h = (httpd_handle_t)(uintptr_t)hd;
    for (int code = 0; code < HTTPD_ERR_CODE_MAX; code++) {
        const esp_err_t err =
            httpd_register_err_handler(h, (httpd_err_code_t)code, rt_httpd_blood_err_handler);
        if (err != ESP_OK) {
            ESP_LOGW("web", "error handler %d not registered: %s", code, esp_err_to_name(err));
        }
    }
#else
    (void)hd;
#endif
}

int32_t kvm_rt_httpd_register_route(uint64_t hd, int32_t method, const uint8_t *uri,
                                    size_t uri_len, uint32_t route_id, bool is_ws)
{
#ifdef ESP_PLATFORM
    if (!hd || !uri || uri_len == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    char ubuf[96];
    rt_copy_key(ubuf, sizeof(ubuf), uri, uri_len);
    httpd_method_t m = HTTP_GET;
    switch (method) {
    case 0: m = HTTP_GET; break;
    case 1: m = HTTP_POST; break;
    case 2: m = HTTP_PUT; break;
    case 3: m = HTTP_DELETE; break;
    default: return (int32_t)ESP_ERR_INVALID_ARG;
    }
    httpd_uri_t u = {
        .uri = ubuf,
        .method = m,
        .handler = rt_httpd_blood_handler,
        .user_ctx = (void *)(uintptr_t)route_id,
        .is_websocket = is_ws,
        .ws_pre_handshake_cb = is_ws ? rt_httpd_blood_pre_handshake : NULL,
    };
    return (int32_t)httpd_register_uri_handler((httpd_handle_t)(uintptr_t)hd, &u);
#else
    (void)hd;
    (void)method;
    (void)uri;
    (void)uri_len;
    (void)route_id;
    (void)is_ws;
    return 0;
#endif
}

