/*
 * SPDX-FileCopyrightText: 2026 Jonathan Rowny
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin ESP-IDF I2C/FreeRTOS HAL adapter for the Toshiba TC358743 HDMI -> MIPI CSI-2 bridge.
 * All register programming, PLL/FIFO math, EDID upload, timing measurement, AVI parsing,
 * and HDMI-CEC control live in Blood (`blood/kvm_drivers/tc358743.blood`).
 */
#include "tc358743.h"

#include "sdkconfig.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "esp_check.h"
#include "esp_log.h"
#include "freertos/FreeRTOS.h"
#include "freertos/semphr.h"
#include "freertos/task.h"
#include "kvm_blood.h"
#include "kvm_board.h"
#include "tc358743_hdmi_debug.h"

static const char *TAG = "tc358743";

/* CEC is on: keep its block out of reset and its events unmasked across a re-init. */
static bool s_cec_on;

#define TC358743_PROBE_TRIES 3
#define TC358743_PROBE_GAP_MS 5
#define TC358743_PROBE_TIMEOUT_MS 50
#define TC358743_I2C_TIMEOUT_MS 200
/* Largest single register write: the 128-byte EDID block plus the 2-byte address. */
#define TC358743_MAX_WRITE (2 + 128)

#define REG_CHIPID 0x0000u
#define REG_SYS_STATUS 0x8520u

struct tc358743 {
    i2c_master_dev_handle_t i2c;
    tc358743_cfg_t cfg;
    bool csi_uyvy422;
    uint16_t fifo_set;
    tc358743_edid_profile_t edid_profile;
    kvm_bridge_edid_id_t edid_id;
    bool i2c_ok;
    uint32_t i2c_fails;
    bool analog_on;
    uint8_t cec_la;
};

/* Serializes Blood HAL I2C16 callbacks across cam, cam_mon, and cec tasks. */
static SemaphoreHandle_t s_tc_mu;
static tc358743_t *s_active_tc;

static void tc_lock(tc358743_t *d)
{
    if (!s_tc_mu) {
        s_tc_mu = xSemaphoreCreateRecursiveMutex();
    }
    if (s_tc_mu) {
        (void)xSemaphoreTakeRecursive(s_tc_mu, portMAX_DELAY);
    }
    s_active_tc = d;
}

static void tc_unlock(void)
{
    if (s_tc_mu) {
        xSemaphoreGiveRecursive(s_tc_mu);
    }
}

void tc358743_cfg_defaults_waveshare_pi(tc358743_cfg_t *c)
{
    memset(c, 0, sizeof(*c));
    c->refclk_hz = KVM_BOARD_TC358743_REFCLK_HZ;
    c->pll_prd = c->refclk_hz / 6000000u;
    const uint32_t bps_per_lane = (uint32_t)KVM_BOARD_MIPI_LANE_MBPS * 1000000u;
    c->pll_fbd = (uint16_t)(bps_per_lane / c->refclk_hz * c->pll_prd);
    c->fifo_level = 374;
    c->lanes = 2;
    c->ddc5v_mode = 0x02;
    c->lineinitcnt = 0x1b58;
    c->lptxtimecnt = 0x007;
    c->tclk_headercnt = 0x2806;
    c->tclk_trailcnt = 0x00;
    c->ths_headercnt = 0x0806;
    c->twakeup = 0x4268;
    c->tclk_postcnt = 0x008;
    c->ths_trailcnt = 0x5;
    c->hstxvregcnt = 0;
    c->enable_hdcp = false;
    c->hdmi_detection_delay = 0;
}

static void pack_cfg(const tc358743_cfg_t *c, uint32_t out[18])
{
    const uint32_t phy_flags = (c->hdmi_phy_auto_reset_tmds_detected ? 0x01u : 0u) |
                               (c->hdmi_phy_auto_reset_tmds_in_range ? 0x02u : 0u) |
                               (c->hdmi_phy_auto_reset_tmds_valid ? 0x04u : 0u) |
                               (c->hdmi_phy_auto_reset_hsync_out_of_range ? 0x08u : 0u) |
                               (c->hdmi_phy_auto_reset_vsync_out_of_range ? 0x10u : 0u) |
                               (c->enable_hdcp ? 0x20u : 0u);
    out[0] = c->refclk_hz;
    out[1] = c->pll_prd;
    out[2] = c->pll_fbd;
    out[3] = c->fifo_level;
    out[4] = c->lineinitcnt;
    out[5] = c->lptxtimecnt;
    out[6] = c->tclk_headercnt;
    out[7] = c->tclk_trailcnt;
    out[8] = c->ths_headercnt;
    out[9] = c->twakeup;
    out[10] = c->tclk_postcnt;
    out[11] = c->ths_trailcnt;
    out[12] = c->hstxvregcnt;
    out[13] = c->ddc5v_mode;
    out[14] = c->lanes;
    out[15] = c->hdmi_detection_delay;
    out[16] = phy_flags;
    out[17] = (uint32_t)KVM_BOARD_MIPI_LANE_MBPS;
}

static void i2c_note_result(tc358743_t *d, uint16_t reg, esp_err_t err)
{
    if (err != ESP_OK) {
        d->i2c_fails++;
    }
    if (err == ESP_OK) {
        if (!d->i2c_ok) {
            ESP_LOGI(TAG, "I2C works again");
        }
        d->i2c_ok = true;
        return;
    }
    if (d->i2c_ok) {
        ESP_LOGW(TAG, "I2C transfer failed at reg 0x%04x: %s (bus wedged? register writes are being lost)",
                 reg, esp_err_to_name(err));
        d->i2c_ok = false;
    }
}

static esp_err_t i2c_write_reg(tc358743_t *d, uint16_t reg, const void *data, size_t len)
{
    if (len > TC358743_MAX_WRITE - 2) {
        ESP_LOGE(TAG, "i2c_write_reg: len %u exceeds max %u", (unsigned)len, TC358743_MAX_WRITE - 2);
        return ESP_ERR_INVALID_SIZE;
    }
    uint8_t buf[TC358743_MAX_WRITE];
    buf[0] = (uint8_t)(reg >> 8);
    buf[1] = (uint8_t)(reg & 0xff);
    memcpy(buf + 2, data, len);
    esp_err_t err = i2c_master_transmit(d->i2c, buf, len + 2, TC358743_I2C_TIMEOUT_MS);
    i2c_note_result(d, reg, err);
    return err;
}

static esp_err_t i2c_read_reg(tc358743_t *d, uint16_t reg, void *data, size_t len)
{
    uint8_t addr[2] = {(uint8_t)(reg >> 8), (uint8_t)(reg & 0xff)};
    esp_err_t err =
        i2c_master_transmit_receive(d->i2c, addr, sizeof(addr), data, len, TC358743_I2C_TIMEOUT_MS);
    i2c_note_result(d, reg, err);
    return err;
}

/* Strong Blood HAL implementations for `extern service HalI2c16` and `HalDelay`. */
bool kvm_blood_hal_i2c16_read(uint16_t reg, uint8_t *dst, size_t len)
{
    if (!s_active_tc || (!dst && len > 0)) {
        return false;
    }
    return i2c_read_reg(s_active_tc, reg, dst, len) == ESP_OK;
}

bool kvm_blood_hal_i2c16_write(uint16_t reg, const uint8_t *data, size_t len)
{
    if (!s_active_tc || (!data && len > 0)) {
        return false;
    }
    return i2c_write_reg(s_active_tc, reg, data, len) == ESP_OK;
}

void kvm_blood_hal_delay_ms(uint32_t ms)
{
    if (ms > 0) {
        vTaskDelay(pdMS_TO_TICKS(ms));
    }
}

esp_err_t tc358743_probe(i2c_master_bus_handle_t bus, const tc358743_cfg_t *cfg, tc358743_t **out_dev)
{
    ESP_RETURN_ON_FALSE(bus && out_dev, ESP_ERR_INVALID_ARG, TAG, "args");
    tc358743_t *d = calloc(1, sizeof(tc358743_t));
    ESP_RETURN_ON_FALSE(d, ESP_ERR_NO_MEM, TAG, "calloc");
    d->i2c_ok = true;
    if (cfg) {
        d->cfg = *cfg;
    } else {
        tc358743_cfg_defaults_waveshare_pi(&d->cfg);
    }

    i2c_device_config_t dev_cfg = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = TC358743_I2C_ADDR,
        .scl_speed_hz = 100000,
    };
    esp_err_t err = i2c_master_bus_add_device(bus, &dev_cfg, &d->i2c);
    if (err != ESP_OK) {
        free(d);
        ESP_LOGE(TAG, "i2c add device fail %s", esp_err_to_name(err));
        return err;
    }

    err = ESP_ERR_NOT_FOUND;
    for (int attempt = 0; attempt < TC358743_PROBE_TRIES; attempt++) {
        if (attempt > 0) {
            vTaskDelay(pdMS_TO_TICKS(TC358743_PROBE_GAP_MS));
        }
        if (i2c_master_probe(bus, TC358743_I2C_ADDR, TC358743_PROBE_TIMEOUT_MS) != ESP_OK) {
            continue;
        }
        uint8_t b[2] = {0};
        if (i2c_read_reg(d, REG_CHIPID, b, sizeof(b)) != ESP_OK) {
            continue;
        }
        const uint16_t id = (uint16_t)b[0] | ((uint16_t)b[1] << 8);
        if (!kvm_blood_tc358743_chip_id_valid(id)) {
            ESP_LOGW(TAG, "0x%02x answers, but CHIPID 0x%04x is not a TC358743", TC358743_I2C_ADDR, id);
            continue;
        }
        err = ESP_OK;
        break;
    }
    if (err != ESP_OK) {
        i2c_master_bus_rm_device(d->i2c);
        free(d);
        ESP_LOGD(TAG, "no TC358743 at 0x%02x", TC358743_I2C_ADDR);
        return err;
    }

    d->i2c_ok = true;
    *out_dev = d;
    return ESP_OK;
}

void tc358743_remove(tc358743_t *d)
{
    if (!d) {
        return;
    }
    tc_lock(d);
    if (s_active_tc == d) {
        s_active_tc = NULL;
    }
    tc_unlock();
    i2c_master_bus_rm_device(d->i2c);
    free(d);
}

esp_err_t tc358743_read_chip_id(tc358743_t *d, uint16_t *chip_id)
{
    ESP_RETURN_ON_FALSE(d && chip_id, ESP_ERR_INVALID_ARG, TAG, "args");
    uint8_t b[2] = {0};
    tc_lock(d);
    (void)i2c_read_reg(d, REG_CHIPID, b, sizeof(b));
    tc_unlock();
    *chip_id = (uint16_t)b[0] | ((uint16_t)b[1] << 8);
    return ESP_OK;
}

esp_err_t tc358743_sys_status(tc358743_t *d, uint8_t *out_st)
{
    ESP_RETURN_ON_FALSE(d && out_st, ESP_ERR_INVALID_ARG, TAG, "args");
    uint8_t st = 0;
    tc_lock(d);
    (void)i2c_read_reg(d, REG_SYS_STATUS, &st, 1);
    tc_unlock();
    *out_st = st;
    return ESP_OK;
}

esp_err_t tc358743_set_edid_profile(tc358743_t *d, tc358743_edid_profile_t profile)
{
    ESP_RETURN_ON_FALSE(d, ESP_ERR_INVALID_ARG, TAG, "dev");
    d->edid_profile = profile;
    return ESP_OK;
}

esp_err_t tc358743_set_edid_id(tc358743_t *d, const kvm_bridge_edid_id_t *id)
{
    ESP_RETURN_ON_FALSE(d && id, ESP_ERR_INVALID_ARG, TAG, "args");
    d->edid_id = *id;
    return ESP_OK;
}

void tc358743_set_csi_uyvy422(tc358743_t *d, bool uyvy422)
{
    if (!d) {
        return;
    }
    tc_lock(d);
    d->csi_uyvy422 = uyvy422;
    (void)kvm_blood_tc358743_set_csi_uyvy422(uyvy422);
    tc_unlock();
}

esp_err_t tc358743_init_streaming(tc358743_t *d)
{
    ESP_RETURN_ON_FALSE(d, ESP_ERR_INVALID_ARG, TAG, "dev");

    const char *what = NULL;
    uint8_t edid[KVM_BRIDGE_EDID_LEN];
    kvm_bridge_edid_build(d->edid_profile, &d->edid_id, edid, &what);
    ESP_LOGI(TAG, "EDID profile: %s", what);

    uint32_t cfg_w[18];
    pack_cfg(&d->cfg, cfg_w);
    uint16_t chip_id = 0;

    tc_lock(d);
    d->analog_on = false;
    d->fifo_set = d->cfg.fifo_level;
    d->csi_uyvy422 = false;
    const bool ok = kvm_blood_tc358743_init_streaming(cfg_w, 18, edid, sizeof(edid), s_cec_on,
                                                      &chip_id, 1);
    tc_unlock();

    if (!ok) {
        ESP_LOGW(TAG, "Blood tc358743_init_streaming hit I2C error");
    }
    ESP_LOGI(TAG, "CHIPID 0x%04x (Blood TC358743 driver)", chip_id);
    tc358743_debug_status(d);
    return ESP_OK;
}

esp_err_t tc358743_enable_hdmi_output(tc358743_t *d)
{
    ESP_RETURN_ON_FALSE(d, ESP_ERR_INVALID_ARG, TAG, "dev");
    tc_lock(d);
    (void)kvm_blood_tc358743_enable_hdmi_output();
    tc_unlock();
    tc358743_debug_status(d);
    return ESP_OK;
}

esp_err_t tc358743_hdmi_hotplug_reset(tc358743_t *d)
{
    ESP_RETURN_ON_FALSE(d, ESP_ERR_INVALID_ARG, TAG, "dev");
    tc_lock(d);
    (void)kvm_blood_tc358743_hdmi_hotplug_reset();
    tc_unlock();
    tc358743_debug_status(d);
    return ESP_OK;
}

esp_err_t tc358743_reapply_csi_path_after_hdmi(tc358743_t *d)
{
    ESP_RETURN_ON_FALSE(d, ESP_ERR_INVALID_ARG, TAG, "dev");
    uint32_t cfg_w[18];
    pack_cfg(&d->cfg, cfg_w);
    tc_lock(d);
    (void)kvm_blood_tc358743_reapply_csi_path(cfg_w, 18, d->csi_uyvy422);
    tc_unlock();
    return ESP_OK;
}

static void restore_setup(tc358743_t *d)
{
    ESP_LOGW(TAG, "the chip lost its setup (reset?) - setting it up again");
    const bool uyvy = d->csi_uyvy422;
    tc358743_init_streaming(d);
    tc358743_set_csi_uyvy422(d, uyvy);
    if (s_cec_on) {
        tc358743_cec_enable(d, true, d->cec_la);
    }
    tc358743_enable_hdmi_output(d);
}

esp_err_t tc358743_get_timings(tc358743_t *d, tc358743_timings_t *out)
{
    ESP_RETURN_ON_FALSE(d && out, ESP_ERR_INVALID_ARG, TAG, "args");
    memset(out, 0, sizeof(*out));

    uint32_t cfg_w[18];
    pack_cfg(&d->cfg, cfg_w);
    uint32_t f[11] = {0};

    tc_lock(d);
    const uint8_t state_flags = (d->csi_uyvy422 ? 1u : 0u) | (d->analog_on ? 2u : 0u);
    const bool ok = kvm_blood_tc358743_read_timings(cfg_w, 18, state_flags, d->fifo_set, f, 11);
    if (!ok) {
        tc_unlock();
        return ESP_ERR_TIMEOUT;
    }
    if (f[0] != 0) {
        restore_setup(d);
        tc_unlock();
        return ESP_OK;
    }
    const uint16_t old_fifo = d->fifo_set;
    d->fifo_set = (uint16_t)f[9];
    d->analog_on = f[10] != 0;
    tc_unlock();

    out->hact = (uint16_t)f[1];
    out->vact = (uint16_t)f[2];
    out->htotal = (uint16_t)f[3];
    out->vtotal = (uint16_t)f[4];
    out->sys_status = (uint8_t)f[5];
    out->ddc5v = (f[6] & 1u) != 0;
    out->tmds = (f[6] & 2u) != 0;
    out->hdmi_mode = (f[6] & 4u) != 0;
    out->sync = (f[6] & 8u) != 0;
    out->interlaced = (f[6] & 16u) != 0;
    out->hz = (uint8_t)f[7];
    out->audio_hz = f[8];

    if (d->fifo_set != old_fifo) {
        ESP_LOGI(TAG, "FIFOCTL %u for %u px lines", d->fifo_set, out->hact);
    }
    return ESP_OK;
}

esp_err_t tc358743_get_avi_color_format(tc358743_t *d, uint8_t *out_y)
{
    if (!d || !out_y) {
        return ESP_ERR_INVALID_ARG;
    }
    int32_t y = -1;
    tc_lock(d);
    const bool ok = kvm_blood_tc358743_get_avi_color_format(&y, 1);
    tc_unlock();
    if (!ok) {
        return ESP_ERR_TIMEOUT;
    }
    if (y < 0) {
        return ESP_ERR_NOT_FOUND;
    }
    *out_y = (uint8_t)y;
    return ESP_OK;
}

void tc358743_csi_tx_state(tc358743_t *d, char *buf, size_t len)
{
    uint16_t se[2] = {0, 0};
    if (d) {
        tc_lock(d);
        (void)kvm_blood_tc358743_csi_tx_status(se, 2);
        tc_unlock();
    }
    snprintf(buf, len, "TxAct=%u WSync=%u Hlt=%u err=0x%04x", (unsigned)((se[0] >> 9) & 1u),
             (unsigned)((se[0] >> 10) & 1u), (unsigned)(se[0] & 1u), (unsigned)se[1]);
}

void tc358743_debug_stall_extras(tc358743_t *d)
{
    (void)d;
}

void tc358743_debug_bridge(tc358743_t *d)
{
    (void)d;
}

esp_err_t tc358743_set_streaming(tc358743_t *d, bool on)
{
    ESP_RETURN_ON_FALSE(d, ESP_ERR_INVALID_ARG, TAG, "dev");
    uint32_t cfg_w[18];
    pack_cfg(&d->cfg, cfg_w);
    tc_lock(d);
    (void)kvm_blood_tc358743_set_streaming(cfg_w, 18, on);
    tc_unlock();
    return ESP_OK;
}

esp_err_t tc358743_cec_enable(tc358743_t *d, bool on, uint8_t logical_addr)
{
    if (!d) {
        return ESP_ERR_INVALID_ARG;
    }
    tc_lock(d);
    s_cec_on = on;
    if (on) {
        d->cec_la = logical_addr;
    }
    const bool ok = kvm_blood_tc358743_cec_enable(on, logical_addr);
    tc_unlock();
    return ok ? ESP_OK : ESP_ERR_TIMEOUT;
}

esp_err_t tc358743_cec_transmit(tc358743_t *d, const uint8_t *msg, uint8_t len, uint8_t free_bits)
{
    if (!d || !s_cec_on || !msg || len < 1 || len > 16) {
        return ESP_ERR_INVALID_ARG;
    }
    tc_lock(d);
    const bool ok = kvm_blood_tc358743_cec_transmit(msg, len, free_bits);
    tc_unlock();
    return ok ? ESP_OK : ESP_ERR_TIMEOUT;
}

esp_err_t tc358743_cec_poll(tc358743_t *d, uint8_t *rx, uint8_t *rx_len, int *tx_result)
{
    *rx_len = 0;
    *tx_result = 0;
    if (!d || !s_cec_on) {
        return ESP_ERR_INVALID_STATE;
    }
    int32_t lt[2] = {0, 0};
    tc_lock(d);
    const bool ok = kvm_blood_tc358743_cec_poll(rx, 16, lt, 2);
    tc_unlock();
    if (!ok) {
        return ESP_ERR_TIMEOUT;
    }
    *rx_len = (uint8_t)lt[0];
    *tx_result = (int)lt[1];
    return ESP_OK;
}
