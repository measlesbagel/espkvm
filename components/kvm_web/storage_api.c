/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Virtual media status over REST: network URL (@url) and browser-served (@browser) images.
 */
#include "http_server.h"

#include "cJSON.h"
#include "http_priv.h"
#include "kvm_auth.h"
#include "kvm_browser_media.h"
#include "kvm_settings.h"
#include "kvm_url_media.h"
#include "web_priv.h"

esp_err_t api_storage_images_get(httpd_req_t *req)
{
    if (!kvm_auth_check(req)) {
        return kvm_auth_challenge(req);
    }

    cJSON *root = cJSON_CreateObject();
    if (!root) {
        return send_json_error(req, "500 Internal Server Error", "out of memory");
    }
    cJSON_AddBoolToObject(root, "mounted", false);
    cJSON_AddNumberToObject(root, "totalBytes", 0);
    cJSON_AddNumberToObject(root, "freeBytes", 0);
    cJSON_AddStringToObject(root, "active", kvm_setting_str("msc_image"));
    cJSON_AddBoolToObject(root, "writable", false);
    cJSON_AddStringToObject(root, "writeReason", "no microSD storage in this build");

    cJSON *rj = cJSON_AddObjectToObject(root, "rescue");
    if (rj) {
        cJSON_AddBoolToObject(rj, "supported", false);
        cJSON_AddBoolToObject(rj, "hasImage", false);
        cJSON_AddNumberToObject(rj, "capacityBytes", 0);
    }

    kvm_url_media_status_t us;
    kvm_url_media_status(&us);
    cJSON *uj = cJSON_AddObjectToObject(root, "url");
    if (uj) {
        char shown[160];
        kvm_url_media_shown(kvm_setting_str("msc_url"), shown, sizeof(shown));
        cJSON_AddStringToObject(uj, "url", shown);
        cJSON_AddStringToObject(uj, "state", us.state);
        cJSON_AddStringToObject(uj, "message", us.message);
        cJSON_AddNumberToObject(uj, "size", (double)us.size);
    }

    kvm_browser_media_status_t bs;
    kvm_browser_media_status(&bs);
    cJSON *bj = cJSON_AddObjectToObject(root, "browser");
    if (bj) {
        cJSON_AddStringToObject(bj, "state", bs.state);
        cJSON_AddStringToObject(bj, "name", bs.name);
        cJSON_AddNumberToObject(bj, "size", (double)bs.size);
    }

    cJSON_AddBoolToObject(root, "handedOver", false);
    cJSON_AddArrayToObject(root, "images");

    char *json = cJSON_PrintUnformatted(root);
    cJSON_Delete(root);
    if (!json) {
        return send_json_error(req, "500 Internal Server Error", "out of memory");
    }
    return send_json_owned(req, json);
}
