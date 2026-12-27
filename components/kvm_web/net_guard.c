/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Ethernet network change trial and watchdog (see kvm_net_guard.h).
 */
#include "kvm_net_guard.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cJSON.h"
#include "esp_attr.h"
#include "esp_log.h"
#include "esp_netif.h"
#include "esp_netif_net_stack.h"
#include "esp_system.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "lwip/etharp.h"
#include "lwip/tcpip.h"
#include "nvs.h"

#include "ethernet.h"
#include "fw_install.h"
#include "kvm_ipv6.h"
#include "kvm_settings.h"
#include "net_health.h"
#include "net_snap.h"
#include "web_priv.h"
#include "kvm_task.h"

static const char *TAG = "net_guard";

#define NVS_NS "net_trial"
#define KEY_SNAP "snap"
#define KEY_REV "rev"

#define TRIAL_S 600
#define CONFIRM_AFTER_S 30
#define SETTLE_S 15
#define SEEN_RECENT_S 600
#define HEALTHY_RESET_S 1800

static const char *const LINK_KEYS[] = {
    "net_dhcp", "net_ip", "net_mask", "net_gw", "net_dns",
};
#define LINK_KEY_COUNT (sizeof(LINK_KEYS) / sizeof(LINK_KEYS[0]))

static portMUX_TYPE s_lock = portMUX_INITIALIZER_UNLOCKED;
static int64_t s_effect_us;
static int64_t s_deadline_us;
static volatile int64_t s_seen_us;
static char s_rev[160];
static bool s_awaits_restart;

bool kvm_net_guard_restores_usb_net(void)
{
    return false;
}

bool kvm_net_guard_via_tailscale(httpd_req_t *req)
{
    (void)req;
    return false;
}

static struct {
    bool changes;
    bool live;
    bool at_restart;
    char *snap;
} s_put;

#define WD_MAGIC 0x4e475744u
static RTC_NOINIT_ATTR struct {
    uint32_t magic;
    uint32_t step;
} s_wd;

static const uint16_t WD_WAIT_MIN[] = {2, 5, 15, 30, 60, 120, 240, 360};
#define WD_STEPS (sizeof(WD_WAIT_MIN) / sizeof(WD_WAIT_MIN[0]))
#define WD_FIRST_NORMAL 3

static bool gateway_answers(esp_netif_t *nif)
{
    esp_netif_ip_info_t ii;
    if (!nif || esp_netif_get_ip_info(nif, &ii) != ESP_OK || ii.ip.addr == 0) {
        return false;
    }
    if (ii.gw.addr == 0) {
        return true;
    }
    struct netif *ln = esp_netif_get_netif_impl(nif);
    if (!ln) {
        return false;
    }
    ip4_addr_t gw;
    gw.addr = ii.gw.addr;
    LOCK_TCPIP_CORE();
    (void)etharp_request(ln, &gw);
    UNLOCK_TCPIP_CORE();
    vTaskDelay(pdMS_TO_TICKS(1500));
    struct eth_addr *ea = NULL;
    const ip4_addr_t *ia = NULL;
    LOCK_TCPIP_CORE();
    const ssize_t idx = etharp_find_addr(ln, &gw, &ea, &ia);
    UNLOCK_TCPIP_CORE();
    return idx >= 0;
}

static bool default_gateway_answers(void)
{
    return gateway_answers(esp_netif_get_default_netif());
}

static bool ipv6_routable(void)
{
    return kvm_ipv6_routable(NULL, 0);
}

static bool net_ok(void)
{
    return net_health_on_network(false, false, false, default_gateway_answers, ipv6_routable);
}

static bool seen_since(int64_t t)
{
    return s_seen_us && s_seen_us >= t;
}

static void trial_arm(void)
{
    const int64_t now = esp_timer_get_time();
    portENTER_CRITICAL(&s_lock);
    s_effect_us = now;
    s_deadline_us = now + (int64_t)TRIAL_S * 1000000;
    portEXIT_CRITICAL(&s_lock);
}

static void trial_clear(void)
{
    portENTER_CRITICAL(&s_lock);
    s_effect_us = 0;
    s_deadline_us = 0;
    portEXIT_CRITICAL(&s_lock);
}

static void nvs_erase_trial(void)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        (void)nvs_erase_key(h, KEY_SNAP);
        (void)nvs_commit(h);
        nvs_close(h);
    }
}

void kvm_net_guard_forget(void)
{
    s_awaits_restart = false;
    net_snap_release();
    nvs_erase_trial();
    trial_clear();
}

static char *snap_load(void)
{
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) != ESP_OK) {
        return NULL;
    }
    size_t len = 0;
    char *snap = NULL;
    if (nvs_get_str(h, KEY_SNAP, NULL, &len) == ESP_OK && len > 1) {
        snap = malloc(len);
        if (snap && nvs_get_str(h, KEY_SNAP, snap, &len) != ESP_OK) {
            free(snap);
            snap = NULL;
        }
    }
    nvs_close(h);
    return snap;
}

void kvm_net_guard_before_put(const char *json, httpd_req_t *req)
{
    (void)req;
    free(s_put.snap);
    memset(&s_put, 0, sizeof(s_put));
    if (!json || !kvm_setting_bool("net_trial")) {
        return;
    }
    cJSON *in = cJSON_Parse(json);
    if (!cJSON_IsObject(in)) {
        cJSON_Delete(in);
        return;
    }
    cJSON *snap = cJSON_CreateObject();
    for (size_t i = 0; i < LINK_KEY_COUNT && snap; i++) {
        const kvm_setting_t *d = kvm_setting_find(LINK_KEYS[i]);
        if (!d) {
            continue;
        }
        char cur[160];
        net_snap_value_str(d, cur, sizeof(cur));
        cJSON_AddStringToObject(snap, d->key, cur);

        const cJSON *v = cJSON_GetObjectItemCaseSensitive(in, d->key);
        char next[160];
        if (cJSON_IsString(v)) {
            snprintf(next, sizeof(next), "%s", v->valuestring);
        } else if (cJSON_IsBool(v)) {
            snprintf(next, sizeof(next), "%d", cJSON_IsTrue(v) ? 1 : 0);
        } else if (cJSON_IsNumber(v)) {
            snprintf(next, sizeof(next), "%ld", (long)v->valuedouble);
        } else {
            continue;
        }
        if (strcmp(cur, next) == 0) {
            continue;
        }
        s_put.changes = true;
        if (d->flags & KVM_SF_REBOOT) {
            s_put.at_restart = true;
        } else {
            s_put.live = true;
        }
    }
    cJSON_Delete(in);
    if (s_put.changes && snap) {
        s_put.snap = cJSON_PrintUnformatted(snap);
    }
    cJSON_Delete(snap);
    if (s_put.changes && !s_put.snap) {
        s_put.changes = false;
    }
}

void kvm_net_guard_after_put(bool applied)
{
    if (!applied || !s_put.changes) {
        free(s_put.snap);
        memset(&s_put, 0, sizeof(s_put));
        return;
    }
    char *old = snap_load();
    nvs_handle_t h;
    esp_err_t err = nvs_open(NVS_NS, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        if (!old) {
            err = nvs_set_str(h, KEY_SNAP, s_put.snap);
            if (err == ESP_OK) {
                net_snap_hold(s_put.snap);
            }
        }
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        nvs_close(h);
    }
    free(old);
    if (err != ESP_OK) {
        ESP_LOGE(TAG, "could not keep the old network settings (%s); this change is not on trial",
                 esp_err_to_name(err));
    } else if (s_put.live) {
        s_awaits_restart |= s_put.at_restart;
        trial_arm();
        ESP_LOGW(TAG, "network change on trial for %d s", TRIAL_S);
    } else {
        s_awaits_restart = true;
        ESP_LOGW(TAG, "network change goes on trial for %d s after the restart", TRIAL_S);
    }
    free(s_put.snap);
    memset(&s_put, 0, sizeof(s_put));
}

static void trial_keep(const char *why)
{
    if (s_awaits_restart) {
        trial_clear();
        ESP_LOGW(TAG, "network change kept for now (%s); on trial again after the restart", why);
        return;
    }
    net_snap_release();
    nvs_erase_trial();
    nvs_handle_t h;
    if (s_rev[0] && nvs_open(NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        (void)nvs_erase_key(h, KEY_REV);
        (void)nvs_commit(h);
        nvs_close(h);
    }
    s_rev[0] = '\0';
    trial_clear();
    ESP_LOGW(TAG, "network change kept: %s", why);
}

static void trial_revert(void)
{
    char *snap = snap_load();
    nvs_erase_trial();
    trial_clear();
    const int put_back = net_snap_put_back(snap);
    free(snap);
    snprintf(s_rev, sizeof(s_rev), "Old network settings put back: not on the network within %d minutes",
             TRIAL_S / 60);
    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READWRITE, &h) == ESP_OK) {
        (void)nvs_set_str(h, KEY_REV, s_rev);
        (void)nvs_commit(h);
        nvs_close(h);
    }
    ESP_LOGE(TAG, "%s (%d values); restarting", s_rev, put_back);
    kvm_web_restart_soon(1000);
}

static void trial_tick(void)
{
    int64_t effect, deadline;
    portENTER_CRITICAL(&s_lock);
    effect = s_effect_us;
    deadline = s_deadline_us;
    portEXIT_CRITICAL(&s_lock);
    if (!effect) {
        return;
    }
    const int64_t now = esp_timer_get_time();
    char *snap = snap_load();
    if (!snap) {
        trial_clear();
        return;
    }
    free(snap);
    const int64_t after = effect + (int64_t)CONFIRM_AFTER_S * 1000000;
    if (seen_since(after)) {
        trial_keep("the console was opened");
        return;
    }
    if (now - effect >= (int64_t)SETTLE_S * 1000000 && net_ok()) {
        trial_keep("the device is back on the network");
        return;
    }
    if (now >= deadline) {
        trial_revert();
    }
}

uint32_t kvm_net_guard_trial_left(void)
{
    int64_t deadline;
    portENTER_CRITICAL(&s_lock);
    deadline = s_effect_us ? s_deadline_us : 0;
    portEXIT_CRITICAL(&s_lock);
    if (!deadline) {
        return 0;
    }
    const int64_t left = deadline - esp_timer_get_time();
    return left > 0 ? (uint32_t)((left + 999999) / 1000000) : 1;
}

const char *kvm_net_guard_last_revert(void)
{
    return s_rev;
}

void kvm_net_guard_seen(httpd_req_t *req)
{
    (void)req;
    s_seen_us = esp_timer_get_time();
}

static bool wd_applies(void)
{
    if (!kvm_setting_bool("net_watchdog")) {
        return false;
    }
    bool up = false;
    int mbps = 0;
    kvm_eth_link(&up, &mbps);
    return up;
}

static bool wd_healthy(void)
{
    const int64_t now = esp_timer_get_time();
    if (seen_since(now - (int64_t)SEEN_RECENT_S * 1000000)) {
        return true;
    }
    return net_ok();
}

static bool wd_must_wait(void)
{
    return fw_install_busy() || kvm_net_guard_trial_left() > 0;
}

static void guard_task(void *arg)
{
    (void)arg;
    int64_t bad_since = 0;
    int64_t good_since = esp_timer_get_time();
    int64_t next_wd = esp_timer_get_time() + 60LL * 1000000;
    for (;;) {
        vTaskDelay(pdMS_TO_TICKS(5000));
        trial_tick();

        const int64_t now = esp_timer_get_time();
        if (now < next_wd) {
            continue;
        }
        next_wd = now + 60LL * 1000000;
        if (!wd_applies()) {
            bad_since = 0;
            continue;
        }
        if (wd_healthy()) {
            if (bad_since) {
                ESP_LOGI(TAG, "network back after %lld s", (long long)((now - bad_since) / 1000000));
                good_since = now;
            }
            bad_since = 0;
            if (s_wd.step && now - good_since >= (int64_t)HEALTHY_RESET_S * 1000000) {
                s_wd.step = 0;
            }
            continue;
        }
        if (!bad_since) {
            bad_since = now;
            ESP_LOGW(TAG, "no working network");
        }
        uint32_t i = WD_FIRST_NORMAL + s_wd.step;
        if (i >= WD_STEPS) {
            i = WD_STEPS - 1;
        }
        const int64_t wait = (int64_t)WD_WAIT_MIN[i] * 60 * 1000000;
        if (now - bad_since < wait || wd_must_wait()) {
            continue;
        }
        s_wd.step++;
        ESP_LOGE(TAG, "no working network for %u minutes; restarting (restart %u in a row)",
                 (unsigned)WD_WAIT_MIN[i], (unsigned)s_wd.step);
        kvm_web_restart_soon(1000);
        bad_since = 0;
        next_wd = now + 3600LL * 1000000;
    }
}

void kvm_net_guard_start(void)
{
    static bool started;
    if (started) {
        return;
    }
    started = true;

    if (s_wd.magic != WD_MAGIC || esp_reset_reason() == ESP_RST_POWERON) {
        s_wd.magic = WD_MAGIC;
        s_wd.step = 0;
    }

    nvs_handle_t h;
    if (nvs_open(NVS_NS, NVS_READONLY, &h) == ESP_OK) {
        size_t len = sizeof(s_rev);
        if (nvs_get_str(h, KEY_REV, s_rev, &len) != ESP_OK) {
            s_rev[0] = '\0';
        }
        nvs_close(h);
    }

    char *snap = snap_load();
    if (snap) {
        net_snap_hold(snap);
        free(snap);
        if (kvm_setting_bool("net_trial")) {
            trial_arm();
            ESP_LOGW(TAG, "network change on trial for %d s", TRIAL_S);
        } else {
            kvm_net_guard_forget();
        }
    }

    if (kvm_task_create_quiet(guard_task, "net_guard", 6144, NULL, 3, NULL) != pdPASS) {
        ESP_LOGE(TAG, "no memory for the network guard");
    }
}
