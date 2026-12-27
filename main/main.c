/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "sdkconfig.h"

#include <string.h>
#include <strings.h>

#include "esp_attr.h"
#if CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH
#include "esp_core_dump.h"
#endif
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "esp_rom_sys.h"
#include "nvs_flash.h"

#include "capture.h"
#include "kvm_rtc.h"
#include "kvm_net_guard.h"
#include "kvm_log.h"
#include "ethernet.h"
#include "http_server.h"
#include "kvm_ota_trial.h"
#include "kvm_serial.h"
#include "kvm_auth.h"
#include "kvm_caps.h"
#include "kvm_ipv6.h"
#include "kvm_mqtt.h"
#include "kvm_url_media.h"
#include "kvm_browser_media.h"
#include "kvm_media.h"
#include "kvm_tls.h"
#include "kvm_thermal.h"
#include "kvm_settings.h"
#include "kvm_notify.h"
#include "profile_auto.h"
#include "kvm_sched.h"
#include "fw_install.h"
#include "runbook.h"
#include "usb_hid.h"
#include "video_frame.h"

static const char *TAG = "espkvm";

static void apply_log_level(void)
{
    static const esp_log_level_t levels[] = {ESP_LOG_ERROR, ESP_LOG_WARN, ESP_LOG_INFO,
                                             ESP_LOG_DEBUG};
    const int32_t choice = kvm_setting_int("log_level");
    const size_t n = sizeof(levels) / sizeof(levels[0]);
    const esp_log_level_t level = levels[(choice >= 0 && (size_t)choice < n) ? (size_t)choice : 2];
    esp_log_level_set("*", level);

    const bool hold = level == ESP_LOG_INFO;
    esp_log_level_set("esp_https_server", hold ? ESP_LOG_WARN : level);
    esp_log_level_set("httpd_uri", hold ? ESP_LOG_ERROR : level);
    esp_log_level_set("esp-tls-mbedtls", hold ? ESP_LOG_WARN : level);
}

static void apply_media_selection(void);

static void on_setting_changed(const char *key, void *user)
{
    (void)user;
    if (strcmp(key, "log_level") == 0 || strcmp(key, "*") == 0) {
        apply_log_level();
    }
    if (strcmp(key, "msc_enable") == 0 || strcmp(key, "msc_image") == 0 ||
        strcmp(key, "msc_mode") == 0 || strcmp(key, "msc_url") == 0 || strcmp(key, "*") == 0) {
        apply_media_selection();
    }
    if (strncmp(key, "ser_", 4) == 0 || strcmp(key, "*") == 0) {
        kvm_serial_apply();
    }
    if (strncmp(key, "mqtt_", 5) == 0 || strcmp(key, "*") == 0) {
        kvm_mqtt_apply();
    }
    if (strcmp(key, "pwr_wol_mac") == 0 || strcmp(key, "runbooks_json") == 0) {
        kvm_mqtt_notify();
    }
}

/* Reconcile network virtual media (@url / @browser) with the USB MSC drive. */
static bool url_is_cdrom(void)
{
    const int32_t mode = kvm_setting_int("msc_mode");
    if (mode == 1) {
        return true;
    }
    if (mode == 2) {
        return false;
    }
    const char *url = kvm_setting_str("msc_url");
    if (!url || !url[0]) {
        return true;
    }
    const char *q = strchr(url, '?');
    const size_t n = q ? (size_t)(q - url) : strlen(url);
    return n >= 4 && strncasecmp(url + n - 4, ".iso", 4) == 0;
}

static void apply_media_selection(void)
{
    const char *image = kvm_setting_str("msc_image");
    const bool want = kvm_setting_bool("msc_enable") && image && image[0];

    kvm_cap_report(KVM_CAP_MSC, true, NULL);

    if (want && strcmp(image, "@url") == 0) {
        const bool cdrom = url_is_cdrom();
        kvm_media_eject();
        kvm_url_media_select(kvm_setting_str("msc_url"), cdrom);
        usb_hid_msc_set_type(cdrom);
        return;
    }
    kvm_url_media_select("", false);

    if (want && strcmp(image, "@browser") == 0) {
        if (!kvm_browser_media_inserted()) {
            kvm_media_eject();
            usb_hid_msc_set_type(false);
        }
        return;
    }

    kvm_media_eject();
    usb_hid_msc_set_type(false);
}

static void confirm_ota_image(void)
{
    if (kvm_ota_trial_begin()) {
        return;
    }
    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t ota_state;
    if (esp_ota_get_state_partition(running, &ota_state) != ESP_OK) {
        return;
    }
    if (ota_state != ESP_OTA_IMG_PENDING_VERIFY) {
        return;
    }
    esp_err_t err = esp_ota_mark_app_valid_cancel_rollback();
    if (err == ESP_OK) {
        ESP_LOGW(TAG, "OTA image on %s confirmed; rollback cancelled", running->label);
    } else {
        ESP_LOGE(TAG, "esp_ota_mark_app_valid_cancel_rollback: %s", esp_err_to_name(err));
    }
}

static void report_pending_capabilities(void)
{
    apply_media_selection();
    kvm_serial_apply();
    kvm_cap_report(KVM_CAP_WOL, true, NULL);
    kvm_cap_report(KVM_CAP_NET_STATIC, true, NULL);

    const esp_partition_t *ota = esp_ota_get_next_update_partition(NULL);
    kvm_cap_report(KVM_CAP_OTA, ota != NULL, "partition table has no second app slot");

    kvm_mqtt_apply();
}

#define BOOT_STAGE_MAGIC 0x42533031u
enum { BOOT_STAGE_NONE = 0, BOOT_STAGE_APP_MAIN, BOOT_STAGE_CONFIRMED, BOOT_STAGE_UP };
static RTC_NOINIT_ATTR struct {
    uint32_t magic;
    uint32_t stage;
} s_boot_stage;

static void boot_stage_set(uint32_t stage)
{
    s_boot_stage.magic = BOOT_STAGE_MAGIC;
    s_boot_stage.stage = stage;
}

static const char *boot_stage_name(uint32_t stage)
{
    switch (stage) {
    case BOOT_STAGE_APP_MAIN: return "app_main, before its first line";
    case BOOT_STAGE_CONFIRMED: return "the web server, image confirmed";
    case BOOT_STAGE_UP: return "a full minute up";
    default: return "nowhere anyone recorded";
    }
}

static void log_boot_reason(void)
{
    const char *why;
    switch (esp_reset_reason()) {
    case ESP_RST_POWERON: why = "power on"; break;
    case ESP_RST_EXT: why = "reset pin"; break;
    case ESP_RST_SW: why = "software restart"; break;
    case ESP_RST_PANIC: why = "PANIC in the previous run"; break;
    case ESP_RST_INT_WDT: why = "interrupt watchdog"; break;
    case ESP_RST_TASK_WDT: why = "task watchdog"; break;
    case ESP_RST_WDT: why = "another watchdog"; break;
    case ESP_RST_BROWNOUT: why = "BROWNOUT - the supply dipped"; break;
    case ESP_RST_SDIO: why = "SDIO"; break;
    case ESP_RST_DEEPSLEEP: why = "deep sleep"; break;
    default: why = "unknown"; break;
    }

    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t state = ESP_OTA_IMG_UNDEFINED;
    const char *state_name = "unknown";
    if (running && esp_ota_get_state_partition(running, &state) == ESP_OK) {
        switch (state) {
        case ESP_OTA_IMG_NEW: state_name = "new"; break;
        case ESP_OTA_IMG_PENDING_VERIFY: state_name = "awaiting confirmation"; break;
        case ESP_OTA_IMG_VALID: state_name = "confirmed"; break;
        case ESP_OTA_IMG_INVALID: state_name = "marked bad"; break;
        case ESP_OTA_IMG_ABORTED: state_name = "aborted"; break;
        default: break;
        }
    }
    ESP_LOGW(TAG, "boot: after %s (rst 0x%02x); running %s (%s)", why,
             (unsigned)esp_rom_get_reset_reason(0), running ? running->label : "?", state_name);
    const bool crashed = esp_reset_reason() == ESP_RST_PANIC || esp_reset_reason() == ESP_RST_INT_WDT ||
                         esp_reset_reason() == ESP_RST_TASK_WDT || esp_reset_reason() == ESP_RST_WDT;
    if (crashed) {
        ESP_LOGW(TAG, "boot: the previous run got as far as %s",
                 boot_stage_name(s_boot_stage.magic == BOOT_STAGE_MAGIC ? s_boot_stage.stage
                                                                          : BOOT_STAGE_NONE));
    }
    boot_stage_set(BOOT_STAGE_APP_MAIN);

#if CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH
    if (esp_core_dump_image_check() == ESP_OK) {
        size_t addr = 0, size = 0;
        esp_core_dump_image_get(&addr, &size);
        char reason[64] = "";
        if (esp_core_dump_get_panic_reason(reason, sizeof(reason)) != ESP_OK) {
            snprintf(reason, sizeof(reason), "no reason recorded");
        }
        ESP_LOGE(TAG, "crash dump kept, %u bytes: %s", (unsigned)size, reason);
        ESP_LOGE(TAG, "crash dump: GET /api/v1/system/coredump, or the button in Diagnostics");
    }
#endif
}

#define BOOT_GUARD_MAGIC 0x42473031u
#define BOOT_GUARD_TRIES 4
#define BOOT_GUARD_HEALTHY_MS 60000

static RTC_NOINIT_ATTR struct {
    uint32_t magic;
    uint8_t tries;
    uint8_t swapped;
} s_boot_guard;

static void boot_guard_healthy(void *arg)
{
    (void)arg;
    if (s_boot_guard.tries || s_boot_guard.swapped) {
        ESP_LOGI(TAG, "boot guard: this image is up and staying up");
    }
    s_boot_guard.tries = 0;
    s_boot_guard.swapped = 0;
    boot_stage_set(BOOT_STAGE_UP);
}

static void boot_guard_check(void)
{
    if (s_boot_guard.magic != BOOT_GUARD_MAGIC) {
        s_boot_guard.magic = BOOT_GUARD_MAGIC;
        s_boot_guard.tries = 0;
        s_boot_guard.swapped = 0;
    }

    switch (esp_reset_reason()) {
    case ESP_RST_PANIC:
    case ESP_RST_INT_WDT:
    case ESP_RST_TASK_WDT:
    case ESP_RST_WDT:
        s_boot_guard.tries++;
        break;
    default:
        s_boot_guard.tries = 0;
        break;
    }

    if (s_boot_guard.tries >= BOOT_GUARD_TRIES && !s_boot_guard.swapped) {
        const esp_partition_t *other = esp_ota_get_next_update_partition(NULL);
        esp_ota_img_states_t st = ESP_OTA_IMG_UNDEFINED;
        if (other && esp_ota_get_state_partition(other, &st) == ESP_OK &&
            st != ESP_OTA_IMG_INVALID && st != ESP_OTA_IMG_ABORTED &&
            esp_ota_set_boot_partition(other) == ESP_OK) {
            s_boot_guard.swapped = 1;
            s_boot_guard.tries = 0;
            ESP_LOGE(TAG, "boot guard: %u boots got nowhere - starting %s instead",
                     (unsigned)BOOT_GUARD_TRIES, other->label);
            esp_restart();
        }
        ESP_LOGE(TAG, "boot guard: %u boots got nowhere and there is no other image to try",
                 (unsigned)BOOT_GUARD_TRIES);
    }

    const esp_timer_create_args_t args = {
        .callback = boot_guard_healthy,
        .name = "boot_guard",
    };
    static esp_timer_handle_t s_healthy_timer;
    if (esp_timer_create(&args, &s_healthy_timer) == ESP_OK) {
        esp_timer_start_once(s_healthy_timer, (uint64_t)BOOT_GUARD_HEALTHY_MS * 1000);
    }
}

static void hid_screen_size(uint16_t *w, uint16_t *h)
{
    kvm_video_status_t st;
    capture_status_get(&st);
    *w = st.signal ? (uint16_t)st.hres : 0;
    *h = st.signal ? (uint16_t)st.vres : 0;
}

void app_main(void)
{
    kvm_log_init();
    kvm_log_start_tail();
    log_boot_reason();
    boot_guard_check();

    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ESP_ERROR_CHECK(nvs_flash_init());
    }

    ESP_ERROR_CHECK(kvm_settings_init());
    apply_log_level();
    ESP_ERROR_CHECK(kvm_settings_subscribe(on_setting_changed, NULL));
    kvm_caps_init();
    kvm_cap_report(KVM_CAP_GPIO, true, NULL);
    kvm_thermal_init();

    if (kvm_serial_init() != ESP_OK) {
        ESP_LOGW(TAG, "serial console: no memory for its buffer");
    }

    (void)capture_i2c_bus_init();
    kvm_rtc_init(capture_i2c_bus());
    capture_reserve_early();

    kvm_auth_check_reset_button(NULL);

    ESP_ERROR_CHECK(kvm_media_init());

    kvm_ipv6_set_identity_cb(kvm_tls_set_ip6);
    kvm_net_set_ip4_identity_cb(kvm_tls_set_ip4);

    ESP_LOGI(TAG, "boot: ethernet");
    if (ethernet_init() != ESP_OK) {
        ESP_LOGE(TAG, "Ethernet did not start");
    }

    video_frame_store_init();
    ESP_LOGI(TAG, "boot: web server");
    httpd_handle_t httpd = http_server_start();
    if (httpd) {
        confirm_ota_image();
        boot_stage_set(BOOT_STAGE_CONFIRMED);
    } else {
        ESP_LOGE(TAG, "web server did not start; leaving the image unconfirmed for rollback");
    }

    ESP_ERROR_CHECK(kvm_mqtt_init());
    kvm_net_guard_start();

    ESP_LOGI(TAG, "boot: usb");
    usb_hid_set_screen_fn(hid_screen_size);
    esp_err_t hid_err = usb_hid_init();
    if (hid_err != ESP_OK) {
        ESP_LOGE(TAG, "usb_hid_init: %s (continuing without HID)", esp_err_to_name(hid_err));
    } else {
        usb_hid_jiggler_start();
    }
    runbook_init();
    if (hid_err != ESP_OK) {
        kvm_cap_report(KVM_CAP_RUNBOOK, false, "no USB stack");
    }
    kvm_sched_init();
    kvm_button_init();
    kvm_notify_init();
    fw_watch_start();

    ESP_LOGI(TAG, "boot: capture");
    capture_start();
    profile_auto_start();

    report_pending_capabilities();
    kvm_caps_log();

    ESP_LOGI(TAG, "ready");
}
