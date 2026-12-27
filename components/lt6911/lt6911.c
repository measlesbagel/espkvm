/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Lontium LT6911D - the bridge on M5Stack's Add-on Display In.
 *
 * This is not a driver yet, it is a way to find out whether one is needed. The
 * chip runs its own firmware: it holds the EDID, locks to the source and decides
 * its own MIPI output without being told - a PC plugged into the add-on sees a
 * monitor before this firmware has said a word to it. So the open question is
 * whether the CSI receiver can simply be switched on and given frames.
 *
 * What is here answers that. Detect finds the chip, reads its ID out of the
 * bank-switched register space and says so in the log; the mode is declared from
 * Kconfig rather than measured, because reading it back needs register maps this
 * project does not have. Everything else a bridge can be asked to do is left out
 * - the helpers in kvm_bridge.h treat a missing operation as "nothing to do".
 *
 * The answer, on hardware, is no. The CSI receiver was set up for the mode the
 * source was sending - 720p60 and 1080p30, in RGB888 and in YUV422, at 972 and at
 * 714 Mbit/s a lane - and the MIPI output was switched on through 0xb0, which read
 * back 0x00 before and 0x01 after, so the write reaches the chip. Not one DMA
 * completion arrived in any of it.
 *
 * What programs the output is the chip's own firmware, not the host: Espressif's
 * mode "register tables" hold a single bank switch and nothing else, and their
 * driver ships an image (LT6911D_v1_default.hex) with instructions to burn it
 * first. The one in this add-on is M5Stack's, and it does not raise the lanes.
 *
 * So this file is a finding, not a driver, and it is off unless
 * CONFIG_KVM_LT6911 says otherwise - left in because the next attempt
 * starts here, and the next attempt is about firmware, not registers.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "driver/i2c_master.h"
#include "esp_check.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include "esp_log.h"
#include "esp_timer.h"
#include "kvm_blood.h"
#include "kvm_bridge.h"

#if CONFIG_KVM_LT6911

static const char *TAG = "lt6911";

/* 0x2b is 0x56 - the address M5Stack publishes - as a 7-bit one. */
#define LT6911_I2C_ADDR 0x2b

/* Bank-switched register space: 0xff picks the bank, and 0xee in bank 0xe0
 * enables register access at all. The chip ID is the first two of bank 0xe1.
 * Sequence taken from Espressif's esp_cam_sensor LT6911 driver. */
#define LT6911_REG_BANK 0xff
/* 0xee opens the chip's internal register bus to I2C. Lontium's own Linux
 * drivers open it for one access and close it again; leaving it open holds the
 * bridge's firmware off its own registers, and that firmware is what locks to
 * HDMI and raises the lanes. So every access here is a pair. */
#define LT6911_REG_SYS_CTLR 0xee
#define LT6911_BANK_SYS 0xe0
#define LT6911_BANK_ID 0xe1
#define LT6911_REG_CHIP_ID_H 0x00
#define LT6911_REG_CHIP_ID_L 0x01
/* MIPI TX: in bank 0xe0, 0x01 puts the output on, 0x00 takes it off. Espressif's
 * driver reads it first and only writes when the state differs. */
#define LT6911_REG_STREAM_CTLR 0xb0

/*
 * The mode the chip has measured, in bank 0xe0. Found by reading every bank with
 * a known signal on the wire and looking for the numbers: nothing documents
 * these, and Espressif's driver does not read them at all. The horizontal pair
 * counts two pixels at a time, which is how the part moves them.
 *
 *   0x80..0x83  NOT a pixel clock, whatever the Linux drivers call it: on this
 *               add-on it reads 25 05 13 01 always - with a mode, with none,
 *               with the source asleep. It looks like a firmware date.
 *   0x88..0x89  htotal / 2, big-endian
 *   0x8a..0x8b  vtotal
 *   0x8c..0x8d  active pixels / 2
 *   0x8e..0x8f  active lines
 *
 * They stay zero for about 1.5 s after the chip locks, and go back to zero when
 * the source goes away - which is what tells this driver there is no signal.
 */
#define LT6911_REG_PIXCLK_MHZ 0x80
#define LT6911_REG_TIMINGS 0x88

typedef struct {
    i2c_master_dev_handle_t i2c;
    bool had_mode; /* so a signal coming and going is said once, not per poll */
    bool tell_empty; /* no mode since start-up or a reset: say what the chip reads, once */
    int64_t read_us;            /* when the timings below were read */
    int64_t quiet_until_us;     /* leave the register bus alone until then */
    int64_t tx_kick_us;         /* when the transmitter was last checked */
    kvm_bridge_timings_t last;  /* what that read returned */
} lt6911_t;

static lt6911_t *s_active_lt;

bool kvm_blood_hal_lt_i2c_read(uint8_t reg, uint8_t *dst, size_t len)
{
    if (!s_active_lt || !dst || len == 0) {
        return false;
    }
    return i2c_master_transmit_receive(s_active_lt->i2c, &reg, 1, dst, len, 100) == ESP_OK;
}

bool kvm_blood_hal_lt_i2c_write(uint8_t reg, const uint8_t *data, size_t len)
{
    if (!s_active_lt || len > 16 || (len > 0 && !data)) {
        return false;
    }
    uint8_t buf[17];
    buf[0] = reg;
    if (len > 0) {
        memcpy(buf + 1, data, len);
    }
    return i2c_master_transmit(s_active_lt->i2c, buf, len + 1, 100) == ESP_OK;
}

/* The ID is logged, not judged: delegated to pure-Blood `lt6911.blood`. */
static void log_chip_id(lt6911_t *d)
{
    uint16_t id = 0;
    s_active_lt = d;
    const bool ok = kvm_blood_lt6911_read_chip_id(&id, 1);
    s_active_lt = NULL;
    if (!ok) {
        ESP_LOGW(TAG, "chip answers at 0x%02x but the ID read failed", LT6911_I2C_ADDR);
        return;
    }
    ESP_LOGI(TAG, "chip id 0x%04x (Blood LT6911 driver)", (unsigned)id);
}

static esp_err_t init_streaming(void *dev)
{
    lt6911_t *d = dev;
    uint8_t ba[2] = {0, 0};
    s_active_lt = d;
    const bool ok = kvm_blood_lt6911_init_streaming(ba, 2);
    s_active_lt = NULL;
    ESP_RETURN_ON_FALSE(ok, ESP_FAIL, TAG, "b0");
    ESP_LOGI(TAG, "MIPI TX 0x%02x -> 0x%02x", ba[0], ba[1]);
    vTaskDelay(pdMS_TO_TICKS(500));
    d->quiet_until_us = esp_timer_get_time() + 2500000;
    d->tell_empty = true;
    return ESP_OK;
}

static esp_err_t get_timings(void *dev, kvm_bridge_timings_t *out)
{
    if (!out) {
        return ESP_ERR_INVALID_ARG;
    }
    lt6911_t *d = dev;

    const int64_t now_us = esp_timer_get_time();
    if (!kvm_blood_lt6911_should_poll(d->had_mode, d->read_us, d->quiet_until_us, now_us)) {
        *out = d->last;
        return ESP_OK;
    }
    d->read_us = now_us;

    memset(out, 0, sizeof(*out));
    uint16_t f[5] = {0};
    uint8_t raw9[9] = {0};
    s_active_lt = d;
    const bool ok = kvm_blood_lt6911_read_timings(f, 5, raw9, 9);
    s_active_lt = NULL;
    ESP_RETURN_ON_FALSE(ok, ESP_FAIL, TAG, "timings");

    const bool valid = f[0] != 0;
    const uint16_t hact = f[1];
    const uint16_t vact = f[2];
    const uint16_t htotal = f[3];
    const uint16_t vtotal = f[4];
    const uint8_t clk = raw9[0];
    const uint8_t *r = raw9 + 1;

    if (!valid) {
        if (now_us - d->tx_kick_us > 5000000) {
            d->tx_kick_us = now_us;
            uint8_t prev = 0;
            s_active_lt = d;
            const int32_t kicked = kvm_blood_lt6911_kick_tx(&prev, 1);
            s_active_lt = NULL;
            if (kicked == 1) {
                ESP_LOGI(TAG, "MIPI TX was 0x%02x with no signal; switched back on", prev);
            }
        }
        if (d->had_mode || d->tell_empty) {
            ESP_LOGW(TAG, "%s: 0x80 %02x, timings %02x %02x %02x %02x %02x %02x %02x %02x",
                     d->had_mode ? "no mode from the chip" : "no mode yet",
                     (unsigned)clk, r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]);
            d->had_mode = false;
            d->tell_empty = false;
            uint8_t d0[32] = {0};
            s_active_lt = d;
            const int32_t dn = kvm_blood_lt6911_dump_bank_e0(d0, sizeof(d0));
            uint16_t id = 0;
            (void)kvm_blood_lt6911_read_chip_id(&id, 1);
            s_active_lt = NULL;
            if (dn >= 0) {
                char hex[sizeof(d0) * 3 + 1];
                for (unsigned i = 0; i < sizeof(d0); i++) {
                    snprintf(hex + i * 3, 4, "%02x ", d0[i]);
                }
                ESP_LOGW(TAG, "bank e0 0x80..0x9f: %s", hex);
            }
            ESP_LOGW(TAG, "chip still answers with id 0x%04x", (unsigned)id);
        }
        d->last = *out;
        return ESP_OK;
    }
    if (!d->had_mode) {
        d->had_mode = true;
        ESP_LOGI(TAG, "mode back: %ux%u", (unsigned)hact, (unsigned)vact);
    }

    out->hact = hact;
    out->vact = vact;
    out->htotal = htotal;
    out->vtotal = vtotal;
    /* The refresh rate is not known: there is no pixel clock to work it out
     * from (see 0x80 above). Worked out from that byte it read 15 Hz for a
     * 1080p60 source. 0 is the honest answer, and the capture reads it as
     * "rate unknown". */
    out->hz = 0;
    out->ddc5v = true;
    out->tmds = true;
    out->hdmi_mode = true;
    out->sync = true;
    d->last = *out;
    return ESP_OK;
}

static void remove_dev(void *dev)
{
    lt6911_t *d = dev;
    if (!d) {
        return;
    }
    if (d->i2c) {
        (void)i2c_master_bus_rm_device(d->i2c);
    }
    free(d);
}

/*
 * What "recover" can mean on this bridge. It owns its own hotplug line and
 * nothing here can pull it, so there is no hotplug_reset to give - but the MIPI
 * transmitter is a register, and a source that came and went may have left it
 * off. Turning it back on is the one thing worth doing before the receiver is
 * rebuilt, and it costs one pass over the register bus rather than the constant
 * polling that reading the mode does.
 */
static esp_err_t reapply_csi_path(void *dev)
{
    return init_streaming(dev);
}

static const kvm_bridge_ops_t s_ops = {
    .init_streaming = init_streaming,
    .reapply_csi_path = reapply_csi_path,
    .get_timings = get_timings,
    .remove = remove_dev,
};

static esp_err_t lt6911_detect(i2c_master_bus_handle_t bus, kvm_bridge_t *out)
{
    if (i2c_master_probe(bus, LT6911_I2C_ADDR, 100) != ESP_OK) {
        return ESP_ERR_NOT_FOUND;
    }

    lt6911_t *d = calloc(1, sizeof(*d));
    if (!d) {
        return ESP_ERR_NO_MEM;
    }
    const i2c_device_config_t dev_cfg = {
        .dev_addr_length = I2C_ADDR_BIT_LEN_7,
        .device_address = LT6911_I2C_ADDR,
        .scl_speed_hz = 100000,
    };
    esp_err_t err = i2c_master_bus_add_device(bus, &dev_cfg, &d->i2c);
    if (err != ESP_OK) {
        free(d);
        ESP_LOGE(TAG, "i2c add device fail %s", esp_err_to_name(err));
        return err;
    }

    log_chip_id(d);

    out->name = "LT6911D";
    out->yuv422_only = true;
    out->ops = &s_ops;
    out->dev = d;
    return ESP_OK;
}

KVM_BRIDGE_DRIVER(lt6911, lt6911_detect)

#endif /* CONFIG_KVM_LT6911 */
