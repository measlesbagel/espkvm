/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin ESP-IDF Platform Abstraction Layer (PAL) for the Blood-owned boot
 * orchestrator (`blood/kvm_fw/boot.blood`). Policy, crash-loop boot-guard
 * state transitions, log-level clamping, media reconciliation, and
 * setting-change dispatch live in Blood (`blood/kvm_core/boot_policy.blood`).
 */
#include "sdkconfig.h"

#include <string.h>

#include "esp_attr.h"
#if CONFIG_ESP_COREDUMP_ENABLE_TO_FLASH
#include "esp_core_dump.h"
#endif
#include "esp_log.h"
#include "esp_ota_ops.h"
#include "esp_rom_sys.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "nvs_flash.h"

#include "capture.h"
#include "ethernet.h"
#include "fw_install.h"
#include "http_server.h"
#include "kvm_auth.h"
#include "kvm_blood.h"
#include "kvm_browser_media.h"
#include "kvm_caps.h"
#include "kvm_ipv6.h"
#include "kvm_log.h"
#include "kvm_media.h"
#include "kvm_mqtt.h"
#include "kvm_net_guard.h"
#include "kvm_notify.h"
#include "kvm_ota_trial.h"
#include "kvm_rtc.h"
#include "kvm_sched.h"
#include "kvm_serial.h"
#include "kvm_settings.h"
#include "kvm_thermal.h"
#include "kvm_tls.h"
#include "kvm_url_media.h"
#include "profile_auto.h"
#include "runbook.h"
#include "usb_hid.h"
#include "video_frame.h"

static const char *TAG = "espkvm";

#define BOOT_STAGE_MAGIC 0x42533031u
static RTC_NOINIT_ATTR struct {
    uint32_t magic;
    uint32_t stage;
} s_boot_stage;

static RTC_NOINIT_ATTR struct {
    uint32_t magic;
    uint8_t tries;
    uint8_t swapped;
} s_boot_guard;

static const char *boot_stage_name(uint32_t stage)
{
    switch (stage) {
    case 1: return "app_main, before its first line";
    case 2: return "the web server, image confirmed";
    case 3: return "a full minute up";
    default: return "nowhere anyone recorded";
    }
}

static void on_setting_changed_bridge(const char *key, void *user)
{
    (void)user;
    if (key) {
        kvm_blood_on_setting_changed((const uint8_t *)key, strlen(key));
    }
}

static void boot_guard_healthy_cb(void *arg)
{
    (void)arg;
    if (s_boot_guard.tries || s_boot_guard.swapped) {
        ESP_LOGI(TAG, "boot guard: this image is up and staying up");
    }
    kvm_blood_on_boot_healthy();
}

static void hid_screen_size(uint16_t *w, uint16_t *h)
{
    kvm_video_status_t st;
    capture_status_get(&st);
    *w = st.signal ? (uint16_t)st.hres : 0;
    *h = st.signal ? (uint16_t)st.vres : 0;
}

/* ---- BootPal hooks called by Blood (`blood/kvm_fw/boot.blood`) ---------- */

void kvm_pal_set_boot_stage(uint32_t stage)
{
    s_boot_stage.magic = BOOT_STAGE_MAGIC;
    s_boot_stage.stage = stage;
}

void kvm_pal_init_logging(void)
{
    kvm_log_init();
    kvm_log_start_tail();

    const esp_reset_reason_t rst = esp_reset_reason();
    const char *why;
    switch (rst) {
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
    if (kvm_blood_is_crash_reset((int32_t)rst)) {
        ESP_LOGW(TAG, "boot: the previous run got as far as %s",
                 boot_stage_name(s_boot_stage.magic == BOOT_STAGE_MAGIC ? s_boot_stage.stage : 0));
    }
    kvm_pal_set_boot_stage(1);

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

int32_t kvm_pal_get_reset_reason(void)
{
    return (int32_t)esp_reset_reason();
}

void kvm_pal_boot_guard_read(uint32_t *state, size_t len)
{
    if (len >= 3) {
        state[0] = s_boot_guard.magic;
        state[1] = s_boot_guard.tries;
        state[2] = s_boot_guard.swapped;
    }
}

void kvm_pal_boot_guard_write(uint32_t magic, uint8_t tries, uint8_t swapped)
{
    s_boot_guard.magic = magic;
    s_boot_guard.tries = tries;
    s_boot_guard.swapped = swapped;
}

bool kvm_pal_boot_guard_try_swap_and_restart(void)
{
    const esp_partition_t *other = esp_ota_get_next_update_partition(NULL);
    esp_ota_img_states_t st = ESP_OTA_IMG_UNDEFINED;
    if (other && esp_ota_get_state_partition(other, &st) == ESP_OK &&
        st != ESP_OTA_IMG_INVALID && st != ESP_OTA_IMG_ABORTED &&
        esp_ota_set_boot_partition(other) == ESP_OK) {
        ESP_LOGE(TAG, "boot guard: 4 boots got nowhere - starting %s instead", other->label);
        esp_restart();
    }
    ESP_LOGE(TAG, "boot guard: 4 boots got nowhere and there is no other image to try");
    return false;
}

void kvm_pal_boot_guard_arm_healthy_timer(uint32_t ms)
{
    const esp_timer_create_args_t args = {
        .callback = boot_guard_healthy_cb,
        .name = "boot_guard",
    };
    static esp_timer_handle_t s_healthy_timer;
    if (esp_timer_create(&args, &s_healthy_timer) == ESP_OK) {
        esp_timer_start_once(s_healthy_timer, (uint64_t)ms * 1000u);
    }
}

bool kvm_pal_init_storage_and_settings(void)
{
    esp_err_t err = nvs_flash_init();
    if (err == ESP_ERR_NVS_NO_FREE_PAGES || err == ESP_ERR_NVS_NEW_VERSION_FOUND) {
        ESP_ERROR_CHECK(nvs_flash_erase());
        ESP_ERROR_CHECK(nvs_flash_init());
    }
    ESP_ERROR_CHECK(kvm_settings_init());
    ESP_ERROR_CHECK(kvm_settings_subscribe(on_setting_changed_bridge, NULL));
    return true;
}

int32_t kvm_pal_log_level_setting(void)
{
    return kvm_setting_int("log_level");
}

void kvm_pal_apply_log_level(int32_t choice)
{
    static const esp_log_level_t levels[] = {ESP_LOG_ERROR, ESP_LOG_WARN, ESP_LOG_INFO,
                                             ESP_LOG_DEBUG};
    const esp_log_level_t level = levels[(choice >= 0 && choice < 4) ? choice : 2];
    esp_log_level_set("*", level);

    const bool hold = level == ESP_LOG_INFO;
    esp_log_level_set("esp_https_server", hold ? ESP_LOG_WARN : level);
    esp_log_level_set("httpd_uri", hold ? ESP_LOG_ERROR : level);
    esp_log_level_set("esp-tls-mbedtls", hold ? ESP_LOG_WARN : level);
}

bool kvm_pal_init_platform_hw(void)
{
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
    return true;
}

bool kvm_pal_start_network(void)
{
    ESP_LOGI(TAG, "boot: ethernet");
    if (ethernet_init() != ESP_OK) {
        ESP_LOGE(TAG, "Ethernet did not start");
        return false;
    }
    return true;
}

bool kvm_pal_start_web_server(void)
{
    video_frame_store_init();
    ESP_LOGI(TAG, "boot: web server");
    httpd_handle_t httpd = http_server_start();
    if (!httpd) {
        ESP_LOGE(TAG, "web server did not start; leaving the image unconfirmed for rollback");
        return false;
    }
    return true;
}

void kvm_pal_confirm_ota_or_trial(void)
{
    if (kvm_ota_trial_begin()) {
        return;
    }
    const esp_partition_t *running = esp_ota_get_running_partition();
    esp_ota_img_states_t ota_state;
    if (esp_ota_get_state_partition(running, &ota_state) != ESP_OK ||
        ota_state != ESP_OTA_IMG_PENDING_VERIFY) {
        return;
    }
    esp_err_t err = esp_ota_mark_app_valid_cancel_rollback();
    if (err == ESP_OK) {
        ESP_LOGW(TAG, "OTA image on %s confirmed; rollback cancelled", running->label);
    } else {
        ESP_LOGE(TAG, "esp_ota_mark_app_valid_cancel_rollback: %s", esp_err_to_name(err));
    }
}

void kvm_pal_start_services(void)
{
    ESP_ERROR_CHECK(kvm_mqtt_init());
    kvm_net_guard_start();
}

bool kvm_pal_start_usb_hid(void)
{
    ESP_LOGI(TAG, "boot: usb");
    usb_hid_set_screen_fn(hid_screen_size);
    esp_err_t hid_err = usb_hid_init();
    if (hid_err != ESP_OK) {
        ESP_LOGE(TAG, "usb_hid_init: %s (continuing without HID)", esp_err_to_name(hid_err));
        return false;
    }
    usb_hid_jiggler_start();
    return true;
}

void kvm_pal_start_automation_and_capture(bool usb_ok)
{
    runbook_init();
    if (!usb_ok) {
        kvm_cap_report(KVM_CAP_RUNBOOK, false, "no USB stack");
    }
    kvm_sched_init();
    kvm_button_init();
    kvm_notify_init();
    fw_watch_start();

    ESP_LOGI(TAG, "boot: capture");
    capture_start();
    profile_auto_start();
}

void kvm_pal_apply_media_selection(void)
{
    const char *image = kvm_setting_str("msc_image");
    const uint32_t flags = (kvm_setting_bool("msc_enable") ? 1u : 0u) |
                           (kvm_browser_media_inserted() ? 2u : 0u);
    const size_t img_len = image ? strlen(image) : 0;
    const int32_t act = kvm_blood_media_action(flags, (const uint8_t *)(image ? image : ""), img_len);

    kvm_cap_report(KVM_CAP_MSC, true, NULL);

    if (act == 1) {
        const char *url = kvm_setting_str("msc_url");
        const bool cdrom = kvm_blood_url_is_cdrom(
            kvm_setting_int("msc_mode"), (const uint8_t *)(url ? url : ""), url ? strlen(url) : 0);
        kvm_media_eject();
        kvm_url_media_select(url, cdrom);
        usb_hid_msc_set_type(cdrom);
        return;
    }
    kvm_url_media_select("", false);
    if (act == 2) {
        return;
    }
    kvm_media_eject();
    usb_hid_msc_set_type(false);
}

void kvm_pal_apply_serial(void)
{
    kvm_serial_apply();
}

void kvm_pal_apply_mqtt(void)
{
    kvm_mqtt_apply();
}

void kvm_pal_notify_mqtt(void)
{
    kvm_mqtt_notify();
}

void kvm_pal_report_ota_cap(void)
{
    kvm_cap_report(KVM_CAP_WOL, true, NULL);
    kvm_cap_report(KVM_CAP_NET_STATIC, true, NULL);
    const esp_partition_t *ota = esp_ota_get_next_update_partition(NULL);
    kvm_cap_report(KVM_CAP_OTA, ota != NULL, "partition table has no second app slot");
}

void kvm_pal_finish_boot(void)
{
    kvm_caps_log();
    ESP_LOGI(TAG, "ready");
}

void app_main(void)
{
    kvm_blood_app_main();
}
