/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Shared by the files http_server.c was split into: the helpers they all use and
 * the handlers http_server.c registers. Names kept as they were.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "cJSON.h"
#include "esp_heap_caps.h"
#include "esp_http_server.h"
#include "freertos/FreeRTOS.h"
#include "kvm_blood.h"
#include "screentext.h"
#include "screentext_store.h"

/** Body limit for settings writes; the whole table serialises well under this. */
#define API_BODY_MAX 4096

/* Enough for any real screen: a menu has one highlighted row, a dialog two. */
#define HIGHLIGHT_RUNS_MAX 128

/* http_server.c */
esp_err_t send_json_owned(httpd_req_t *req, char *json);
esp_err_t send_ok(httpd_req_t *req);
cJSON *read_json_body(httpd_req_t *req);
bool viewing_allowed(httpd_req_t *req, esp_err_t *out);
extern httpd_handle_t s_httpd;

/* system_api.c */
esp_err_t api_capabilities_get(httpd_req_t *req);
esp_err_t api_settings_schema_get(httpd_req_t *req);
esp_err_t api_pins_get(httpd_req_t *req);
esp_err_t api_token_post(httpd_req_t *req);
/* mcp_api.c: MCP for agents, and the agent token it takes. */
esp_err_t api_mcp_post(httpd_req_t *req);
esp_err_t api_mcp_other(httpd_req_t *req);
esp_err_t api_agent_token_get(httpd_req_t *req);
esp_err_t api_agent_token_post(httpd_req_t *req);
esp_err_t api_agent_token_delete(httpd_req_t *req);
esp_err_t api_token_delete(httpd_req_t *req);
esp_err_t api_settings_get(httpd_req_t *req);
esp_err_t api_settings_put(httpd_req_t *req);
esp_err_t api_video_status_get(httpd_req_t *req);
esp_err_t api_system_info_get(httpd_req_t *req);
esp_err_t api_system_usbprobe_get(httpd_req_t *req);
esp_err_t api_system_log_get(httpd_req_t *req);
esp_err_t api_video_timing_get(httpd_req_t *req);
esp_err_t api_system_coredump_get(httpd_req_t *req);
esp_err_t api_system_coredump_delete(httpd_req_t *req);
esp_err_t api_system_restart_post(httpd_req_t *req);
esp_err_t api_power_wake_post(httpd_req_t *req);
esp_err_t api_power_usb_post(httpd_req_t *req);
esp_err_t api_settings_reset_post(httpd_req_t *req);

/* screentext JSON helpers shared with video_ws.c and mcp_api.c
 * (REST endpoint GET /api/v1/screen/text lives in blood/kvm_fw/web_screentext_api.blood). */
_Static_assert(offsetof(screentext_grid_t, marks) == 32656 && sizeof(screentext_grid_t) == 34696,
               "screentext_grid_t layout must match blood/kvm_fw/web_screentext_api.blood");

static inline char *screentext_utf8_alloc(const screentext_grid_t *g)
{
    const size_t cap = (size_t)g->cols * g->rows * 3u + g->rows + 1u;
    char *text = (char *)heap_caps_malloc(cap, MALLOC_CAP_SPIRAM);
    if (!text) {
        return NULL;
    }
    screentext_to_utf8(g, text, cap);
    return text;
}

static inline int highlight_runs(const screentext_grid_t *grid, uint16_t out[][3])
{
    if (!grid || !out) {
        return 0;
    }
    return (int)kvm_blood_st_highlight_runs((uint64_t)(uintptr_t)grid, &out[0][0],
                                            (size_t)HIGHLIGHT_RUNS_MAX * 3u);
}

static inline void json_add_highlight_runs(cJSON *o, const uint16_t runs[][3], int n)
{
    if (n <= 0) {
        return;
    }
    cJSON *arr = cJSON_CreateArray();
    if (!arr) {
        return;
    }
    for (int i = 0; i < n; i++) {
        const int run[3] = {runs[i][0], runs[i][1], runs[i][2]};
        cJSON *item = cJSON_CreateIntArray(run, 3);
        if (!item) {
            break;
        }
        cJSON_AddItemToArray(arr, item);
    }
    cJSON_AddItemToObject(o, "highlight", arr);
}

__attribute__((noinline, unused)) static void json_add_highlight(cJSON *o,
                                                                 const screentext_grid_t *grid)
{
    uint16_t runs[HIGHLIGHT_RUNS_MAX][3];
    json_add_highlight_runs(o, runs, highlight_runs(grid, runs));
}

__attribute__((noinline, unused)) static void json_add_alert(cJSON *o)
{
    char alert[SCREENTEXT_ALERT_MAX];
    if (screentext_alert_get(alert, sizeof(alert), NULL)) {
        cJSON_AddStringToObject(o, "alert", alert);
    }
}

static inline void json_add_geometry(cJSON *o, const screentext_grid_t *grid, uint32_t age_ms)
{
    cJSON_AddNumberToObject(o, "cols", grid->cols);
    cJSON_AddNumberToObject(o, "rows", grid->rows);
    cJSON_AddNumberToObject(o, "cellWidth", grid->cell_w);
    cJSON_AddNumberToObject(o, "cellHeight", grid->cell_h);
    cJSON_AddNumberToObject(o, "originX", grid->x0);
    cJSON_AddNumberToObject(o, "originY", grid->y0);
    cJSON_AddNumberToObject(o, "width", grid->width);
    cJSON_AddNumberToObject(o, "height", grid->height);
    cJSON_AddNumberToObject(o, "confidence", grid->confidence);
    cJSON_AddNumberToObject(o, "ageMs", (double)age_ms);
}

/* update_api.c */
esp_err_t api_system_update_post(httpd_req_t *req);
esp_err_t api_system_install_post(httpd_req_t *req);
esp_err_t api_system_install_get(httpd_req_t *req);
esp_err_t api_system_update_keep_post(httpd_req_t *req);
esp_err_t api_system_update_rollback_post(httpd_req_t *req);
esp_err_t api_system_boot_slot_post(httpd_req_t *req);

/* ws_server.c */
extern __thread bool t_stream_sender;
esp_err_t ws_send_frame(httpd_handle_t server, int fd, httpd_ws_frame_t *frame);
void ws_send_binary(int fd, const uint8_t *data, size_t len);
void ws_broadcast_update(uint8_t phase, uint8_t percent);
void on_hid_leds(uint8_t leds, void *user);
esp_err_t http_sess_open_cb(httpd_handle_t hd, int sockfd);
void http_sess_close_cb(httpd_handle_t hd, int sockfd);
esp_err_t ws_input_handler(httpd_req_t *req);
esp_err_t api_viewers_get(httpd_req_t *req);
bool ws_server_init(void);

/* video_ws.c */
extern uint8_t s_video_client_count;
extern uint8_t s_text_client_count;
extern volatile int s_stream_workers;
void video_remove_client(int fd);
esp_err_t ws_pre_handshake(httpd_req_t *req);
esp_err_t video_ws_handler(httpd_req_t *req);
esp_err_t stream_get(httpd_req_t *req);
void video_ws_init(httpd_handle_t h);
