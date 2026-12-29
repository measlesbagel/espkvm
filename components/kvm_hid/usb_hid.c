/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin TinyUSB / FreeRTOS hardware glue for the USB HID + MSC + CDC device.
 * All policy, descriptor assembly, reconnect/watchdog timers, dynamic
 * mouse_mode switching, host OS probe trace, pointer math/coalescing, and
 * MSC/SCSI/MMC state live in `blood/kvm_fw/sys/usb_hid_mod.blood`.
 */
#include "usb_hid.h"

#include <stddef.h>
#include <string.h>

#include "class/hid/hid.h"
#include "class/hid/hid_device.h"
#include "class/msc/msc_device.h"
#include "device/dcd.h"
#include "esp_check.h"
#include "esp_log.h"
#include "esp_mac.h"
#include "esp_task_wdt.h"
#include "esp_timer.h"
#include "freertos/FreeRTOS.h"
#include "freertos/queue.h"
#include "freertos/task.h"
#include "kvm_blood.h"
#include "kvm_board.h"
#include "kvm_caps.h"
#include "kvm_timing.h"
#include "sdkconfig.h"
#include "soc/usb_dwc_struct.h"
#include "tinyusb.h"
#include "tinyusb_cdc_acm.h"
#include "tinyusb_default_config.h"
#include "xinput.h"

static const char *TAG = "usb_hid";

#define HID_KBD_KEYS 6
#define HID_QUEUE_DEPTH 192
#define HID_WORKER_STACK 4096
#define HID_WORKER_PRIO (tskIDLE_PRIORITY + 8)
#define USB_REATTACH_MS 100
#define STR_CDC 8
#define STR_AUDIO 9

enum { RID_ABS_MOUSE = 1, RID_REL_MOUSE = 2, RID_CONSUMER = 3 };
enum { FN_KBD = 0, FN_PTR = 1, FN_REL = 2, FN_PAD = 3 };

_Static_assert(CFG_TUD_HID >= 3, "CONFIG_TINYUSB_HID_COUNT must be >= 3");
_Static_assert(sizeof(tusb_desc_device_t) == 18, "device descriptor must be 18 bytes");
_Static_assert(TUD_MSC_RET_ERROR == -1 && TUD_MSC_RET_ASYNC == -2, "MSC ret codes");
_Static_assert(SCSI_SENSE_NOT_READY == 2 && SCSI_SENSE_MEDIUM_ERROR == 3 &&
                   SCSI_SENSE_ILLEGAL_REQUEST == 5 && SCSI_SENSE_UNIT_ATTENTION == 6 &&
                   SCSI_SENSE_DATA_PROTECT == 7,
               "SCSI sense codes must match Blood usb_hid_mod.blood");

/* ---- Static HID report descriptors and string table --------------------- */

static const uint8_t s_kbd_report_desc[] = {TUD_HID_REPORT_DESC_KEYBOARD()};

#define REPORT_DESC_ABS_MOUSE(...)                                                                  \
    HID_USAGE_PAGE(HID_USAGE_PAGE_DESKTOP), HID_USAGE(HID_USAGE_DESKTOP_MOUSE),                     \
        HID_COLLECTION(HID_COLLECTION_APPLICATION), __VA_ARGS__ HID_USAGE(HID_USAGE_DESKTOP_POINTER),\
        HID_COLLECTION(HID_COLLECTION_PHYSICAL),                                                    \
        HID_USAGE_PAGE(HID_USAGE_PAGE_BUTTON), HID_USAGE_MIN(1), HID_USAGE_MAX(5),                  \
        HID_LOGICAL_MIN(0), HID_LOGICAL_MAX(1), HID_REPORT_COUNT(5), HID_REPORT_SIZE(1),            \
        HID_INPUT(HID_DATA | HID_VARIABLE | HID_ABSOLUTE), HID_REPORT_COUNT(1), HID_REPORT_SIZE(3), \
        HID_INPUT(HID_CONSTANT), HID_USAGE_PAGE(HID_USAGE_PAGE_DESKTOP),                            \
        HID_USAGE(HID_USAGE_DESKTOP_X), HID_USAGE(HID_USAGE_DESKTOP_Y), HID_LOGICAL_MIN_N(0, 2),    \
        HID_LOGICAL_MAX_N(0x7fff, 2), HID_REPORT_SIZE(16), HID_REPORT_COUNT(2),                     \
        HID_INPUT(HID_DATA | HID_VARIABLE | HID_ABSOLUTE), HID_USAGE(HID_USAGE_DESKTOP_WHEEL),      \
        HID_LOGICAL_MIN(0x81), HID_LOGICAL_MAX(0x7f), HID_REPORT_SIZE(8), HID_REPORT_COUNT(1),      \
        HID_INPUT(HID_DATA | HID_VARIABLE | HID_RELATIVE), HID_USAGE_PAGE(HID_USAGE_PAGE_CONSUMER), \
        HID_USAGE_N(HID_USAGE_CONSUMER_AC_PAN, 2), HID_LOGICAL_MIN(0x81), HID_LOGICAL_MAX(0x7f),    \
        HID_REPORT_SIZE(8), HID_REPORT_COUNT(1), HID_INPUT(HID_DATA | HID_VARIABLE | HID_RELATIVE), \
        HID_COLLECTION_END, HID_COLLECTION_END

#define REPORT_DESC_REL_MOUSE(...)                                                                  \
    HID_USAGE_PAGE(HID_USAGE_PAGE_DESKTOP), HID_USAGE(HID_USAGE_DESKTOP_MOUSE),                     \
        HID_COLLECTION(HID_COLLECTION_APPLICATION), __VA_ARGS__ HID_USAGE(HID_USAGE_DESKTOP_POINTER),\
        HID_COLLECTION(HID_COLLECTION_PHYSICAL),                                                    \
        HID_USAGE_PAGE(HID_USAGE_PAGE_BUTTON), HID_USAGE_MIN(1), HID_USAGE_MAX(5),                  \
        HID_LOGICAL_MIN(0), HID_LOGICAL_MAX(1), HID_REPORT_COUNT(5), HID_REPORT_SIZE(1),            \
        HID_INPUT(HID_DATA | HID_VARIABLE | HID_ABSOLUTE), HID_REPORT_COUNT(1), HID_REPORT_SIZE(3), \
        HID_INPUT(HID_CONSTANT), HID_USAGE_PAGE(HID_USAGE_PAGE_DESKTOP),                            \
        HID_USAGE(HID_USAGE_DESKTOP_X), HID_USAGE(HID_USAGE_DESKTOP_Y),                             \
        HID_LOGICAL_MIN_N(-32768, 2), HID_LOGICAL_MAX_N(32767, 2), HID_REPORT_SIZE(16),             \
        HID_REPORT_COUNT(2), HID_INPUT(HID_DATA | HID_VARIABLE | HID_RELATIVE),                     \
        HID_USAGE(HID_USAGE_DESKTOP_WHEEL), HID_LOGICAL_MIN(0x81), HID_LOGICAL_MAX(0x7f),           \
        HID_REPORT_SIZE(8), HID_REPORT_COUNT(1), HID_INPUT(HID_DATA | HID_VARIABLE | HID_RELATIVE), \
        HID_USAGE_PAGE(HID_USAGE_PAGE_CONSUMER), HID_USAGE_N(HID_USAGE_CONSUMER_AC_PAN, 2),         \
        HID_LOGICAL_MIN(0x81), HID_LOGICAL_MAX(0x7f), HID_REPORT_SIZE(8), HID_REPORT_COUNT(1),      \
        HID_INPUT(HID_DATA | HID_VARIABLE | HID_RELATIVE), HID_COLLECTION_END, HID_COLLECTION_END

static const uint8_t s_pointer_report_desc[] = {
    REPORT_DESC_ABS_MOUSE(HID_REPORT_ID(RID_ABS_MOUSE)),
    TUD_HID_REPORT_DESC_CONSUMER(HID_REPORT_ID(RID_CONSUMER)),
};

static const uint8_t s_pointer_rel_report_desc[] = {
    REPORT_DESC_REL_MOUSE(HID_REPORT_ID(RID_REL_MOUSE)),
    TUD_HID_REPORT_DESC_CONSUMER(HID_REPORT_ID(RID_CONSUMER)),
};

static const uint8_t s_pad_report_desc[] = {
    HID_USAGE_PAGE(HID_USAGE_PAGE_DESKTOP), HID_USAGE(HID_USAGE_DESKTOP_GAMEPAD),
    HID_COLLECTION(HID_COLLECTION_APPLICATION),
    HID_LOGICAL_MIN(0), HID_LOGICAL_MAX(1), HID_PHYSICAL_MIN(0), HID_PHYSICAL_MAX(1),
    HID_REPORT_SIZE(1), HID_REPORT_COUNT(16), HID_USAGE_PAGE(HID_USAGE_PAGE_BUTTON),
    HID_USAGE_MIN(1), HID_USAGE_MAX(16), HID_INPUT(HID_DATA | HID_VARIABLE | HID_ABSOLUTE),
    HID_USAGE_PAGE(HID_USAGE_PAGE_DESKTOP), HID_LOGICAL_MAX(7), HID_PHYSICAL_MAX_N(315, 2),
    HID_REPORT_SIZE(4), HID_REPORT_COUNT(1), HID_UNIT(0x14), HID_USAGE(HID_USAGE_DESKTOP_HAT_SWITCH),
    HID_INPUT(HID_DATA | HID_VARIABLE | HID_ABSOLUTE | HID_NULL_STATE), HID_UNIT(0),
    HID_REPORT_COUNT(1), HID_INPUT(HID_CONSTANT),
    HID_LOGICAL_MAX_N(255, 2), HID_PHYSICAL_MAX_N(255, 2), HID_USAGE(HID_USAGE_DESKTOP_X),
    HID_USAGE(HID_USAGE_DESKTOP_Y), HID_USAGE(HID_USAGE_DESKTOP_Z), HID_USAGE(HID_USAGE_DESKTOP_RZ),
    HID_REPORT_SIZE(8), HID_REPORT_COUNT(4), HID_INPUT(HID_DATA | HID_VARIABLE | HID_ABSOLUTE),
    HID_USAGE_PAGE_N(HID_USAGE_PAGE_VENDOR, 2), HID_USAGE(0x20), HID_REPORT_COUNT(1),
    HID_INPUT(HID_DATA | HID_VARIABLE | HID_ABSOLUTE),
    HID_USAGE_N(0x2621, 2), HID_REPORT_COUNT(8), HID_OUTPUT(HID_DATA | HID_VARIABLE | HID_ABSOLUTE),
    HID_COLLECTION_END,
};

static const char *s_string_descriptor[] = {
    (char[]){0x09, 0x04}, "ESP-KVM", "ESP-KVM", "0", "Keyboard", "Pointer",
    "Relative Mouse", "Virtual Media", "ESP-KVM Serial Console", "ESP-KVM Speaker",
    "ESP-KVM Network", "",
};
_Static_assert(sizeof(s_string_descriptor) / sizeof(s_string_descriptor[0]) <= 12,
               "raise USB_STRING_DESCRIPTOR_ARRAY_SIZE in esp_tinyusb");

/* ---- Five minimal TinyUSB hardware primitives called from Blood --------- */

void kvm_usb_hw_disconnect(void) { tud_disconnect(); }
bool kvm_usb_hw_connect(void) { return tud_connect(); }
void kvm_usb_hw_msc_async_done(int32_t res) { tud_msc_async_io_done(res, false); }
uint32_t kvm_usb_hw_state(void)
{
    return (tud_mounted() ? 1u : 0u) | (tud_connected() ? 2u : 0u) | (tud_suspended() ? 4u : 0u);
}
void kvm_usb_hw_msc_set_sense(uint8_t lun, uint8_t key, uint8_t asc, uint8_t ascq)
{
    tud_msc_set_sense(lun, key, asc, ascq);
}

/* ---- Packed 24-byte HID queue message (matches Blood usb_hid_merge_mouse) */

typedef struct __attribute__((packed)) {
    uint16_t buttons;
    uint8_t hat, lx, ly, rx, ry, vendor;
} pad_report_t;

typedef struct __attribute__((packed)) {
    uint8_t buttons;
    uint16_t x, y;
    int8_t wheel, pan;
} abs_mouse_report_t;

enum { Q_MOUSE_ABS = 0, Q_MOUSE_REL = 1, Q_KEY = 2, Q_CONSUMER = 3, Q_PAD = 4, Q_RELEASE_ALL = 5 };

typedef struct __attribute__((packed)) {
    uint8_t type, solo;
    union __attribute__((packed)) {
        abs_mouse_report_t abs;
        struct __attribute__((packed)) {
            uint8_t buttons, pad0;
            int32_t dx, dy;
            int8_t wheel, pan;
        } rel;
        struct __attribute__((packed)) {
            uint8_t modifier, keycode[HID_KBD_KEYS];
        } key;
        uint16_t consumer;
        struct __attribute__((packed)) {
            pad_report_t r;
            uint16_t hold_ms;
        } pad;
        uint8_t raw[22];
    } u;
} q_msg_t;

_Static_assert(sizeof(q_msg_t) == 24, "q_msg_t must be 24 bytes (USB_HID_MSG_BYTES)");
_Static_assert(offsetof(q_msg_t, u.abs.buttons) == 2 && offsetof(q_msg_t, u.abs.x) == 3 &&
                   offsetof(q_msg_t, u.abs.y) == 5 && offsetof(q_msg_t, u.abs.wheel) == 7 &&
                   offsetof(q_msg_t, u.abs.pan) == 8 && offsetof(q_msg_t, u.rel.buttons) == 2 &&
                   offsetof(q_msg_t, u.rel.dx) == 4 && offsetof(q_msg_t, u.rel.dy) == 8 &&
                   offsetof(q_msg_t, u.rel.wheel) == 12 && offsetof(q_msg_t, u.rel.pan) == 13,
               "q_msg_t layout must match Blood usb_hid_merge_mouse");

static QueueHandle_t s_hid_q;
static TaskHandle_t s_hid_task;
static uint8_t s_rhport;
static usb_hid_led_cb_t s_led_cb;
static void *s_led_cb_user;
static usb_hid_screen_fn_t s_screen_fn;
static void (*s_cdc_rx)(const uint8_t *data, size_t len);
static void (*s_cdc_line)(bool dtr);
static void (*volatile s_cdc_rx_u32)(const uint8_t *data, uint32_t len);
static const pad_report_t k_pad_idle = {0, USB_HID_PAD_HAT_NONE, 128, 128, 128, 128, 0};

/* ---- TinyUSB HID, probe, event, CDC, and MSC callbacks ------------------ */

uint8_t const *tud_hid_descriptor_report_cb(uint8_t instance)
{
    if ((int8_t)instance == kvm_blood_usb_get_inst(FN_PAD)) return s_pad_report_desc;
    if ((int8_t)instance == kvm_blood_usb_get_inst(FN_KBD)) return s_kbd_report_desc;
    return kvm_blood_usb_pointer_relative() ? s_pointer_rel_report_desc : s_pointer_report_desc;
}

uint16_t tud_hid_get_report_cb(uint8_t inst, uint8_t rid, hid_report_type_t rt, uint8_t *buf,
                               uint16_t reqlen)
{
    (void)rid;
    if ((int8_t)inst == kvm_blood_usb_get_inst(FN_PAD) && rt == HID_REPORT_TYPE_INPUT) {
        return (uint16_t)kvm_blood_usb_pad_last_get(buf, reqlen);
    }
    return 0;
}

void tud_hid_set_report_cb(uint8_t inst, uint8_t rid, hid_report_type_t rt, uint8_t const *buf,
                           uint16_t len)
{
    (void)rid;
    if ((int8_t)inst == kvm_blood_usb_get_inst(FN_KBD) && rt == HID_REPORT_TYPE_OUTPUT &&
        len >= 1 && kvm_blood_usb_leds_update(buf[0]) && s_led_cb) {
        s_led_cb(buf[0], s_led_cb_user);
    }
}

void tud_hid_report_complete_cb(uint8_t inst, uint8_t const *rep, uint16_t len)
{
    (void)inst; (void)rep; (void)len;
    if (s_hid_task) xTaskNotifyGive(s_hid_task);
}

void kvm_usb_host_probe(int kind, uint16_t index) { kvm_blood_usb_host_probe(kind, index); }

static void tinyusb_on_event(tinyusb_event_t *event, void *arg)
{
    (void)arg;
    if (!event) return;
    switch (event->id) {
    case TINYUSB_EVENT_ATTACHED: kvm_blood_usb_on_event(0, false); break;
    case TINYUSB_EVENT_DETACHED: kvm_blood_usb_on_event(1, false); break;
#ifdef CONFIG_TINYUSB_SUSPEND_CALLBACK
    case TINYUSB_EVENT_SUSPENDED: kvm_blood_usb_on_event(2, event->suspended.remote_wakeup); break;
#endif
#ifdef CONFIG_TINYUSB_RESUME_CALLBACK
    case TINYUSB_EVENT_RESUMED: kvm_blood_usb_on_event(3, false); break;
#endif
    default: break;
    }
}

static void cdc_line_cb(int itf, cdcacm_event_t *ev)
{
    (void)itf;
    if (s_cdc_line) s_cdc_line(ev->line_state_changed_data.dtr);
}

static void cdc_rx_cb(int itf, cdcacm_event_t *ev)
{
    (void)ev;
    uint8_t buf[256];
    size_t n = 0;
    while (tinyusb_cdcacm_read((tinyusb_cdcacm_itf_t)itf, buf, sizeof(buf), &n) == ESP_OK && n > 0) {
        if (s_cdc_rx) s_cdc_rx(buf, n);
    }
}

static void cdc_rx_u32_bridge(const uint8_t *data, size_t len)
{
    void (*cb)(const uint8_t *, uint32_t) = s_cdc_rx_u32;
    if (cb) cb(data, (uint32_t)len);
}

void tud_msc_inquiry_cb(uint8_t lun, uint8_t v[8], uint8_t p[16], uint8_t r[4])
{
    (void)lun;
    kvm_blood_usb_msc_inquiry(v, 8, p, 16, r, 4);
}

uint32_t tud_msc_inquiry2_cb(uint8_t lun, scsi_inquiry_resp_t *resp, uint32_t bufsize)
{
    (void)lun; (void)bufsize;
    resp->peripheral_device_type =
        kvm_blood_usb_msc_is_cdrom() ? SCSI_PDT_CD_DVD : SCSI_PDT_DIRECT_ACCESS;
    resp->is_removable = 1;
    kvm_blood_usb_msc_inquiry(resp->vendor_id, sizeof(resp->vendor_id), resp->product_id,
                              sizeof(resp->product_id), resp->product_rev,
                              sizeof(resp->product_rev));
    return sizeof(scsi_inquiry_resp_t);
}

bool tud_msc_test_unit_ready_cb(uint8_t lun) { return kvm_blood_usb_msc_tur(lun); }
bool tud_msc_is_writable_cb(uint8_t lun) { (void)lun; return kvm_blood_usb_msc_is_writable(); }
void tud_msc_capacity_cb(uint8_t lun, uint32_t *bc, uint16_t *bs)
{
    (void)lun;
    kvm_blood_usb_msc_capacity(bc, 1, bs, 1);
}
bool tud_msc_start_stop_cb(uint8_t lun, uint8_t pwr, bool start, bool load_eject)
{
    (void)lun; (void)pwr;
    kvm_blood_usb_msc_start_stop((start ? 1u : 0u) | (load_eject ? 2u : 0u));
    return true;
}
int32_t tud_msc_request_sense_cb(uint8_t lun, void *buf, uint16_t len)
{
    (void)lun;
    return kvm_blood_usb_msc_request_sense((uint8_t *)buf, len);
}
int32_t tud_msc_read10_cb(uint8_t lun, uint32_t lba, uint32_t off, void *buf, uint32_t len)
{
    return kvm_blood_usb_msc_read10(lun, lba, off, (uint64_t)(uintptr_t)buf, len);
}
int32_t tud_msc_write10_cb(uint8_t lun, uint32_t lba, uint32_t off, uint8_t *buf, uint32_t len)
{
    return kvm_blood_usb_msc_write10(lun, lba, off, (uint64_t)(uintptr_t)buf, len);
}
int32_t tud_msc_scsi_cb(uint8_t lun, uint8_t const cmd[16], void *buf, uint16_t len)
{
    return kvm_blood_usb_msc_scsi(lun, cmd, 16, (uint8_t *)buf, len);
}

/* ---- HID worker & report emission --------------------------------------- */

static bool wait_report_sent(void) { return ulTaskNotifyTake(pdTRUE, pdMS_TO_TICKS(80)) > 0; }
static void xinput_done(void) { if (s_hid_task) xTaskNotifyGive(s_hid_task); }

static void screen_size(uint16_t *w, uint16_t *h)
{
    *w = 0; *h = 0;
    if (s_screen_fn) s_screen_fn(w, h);
}

static void hid_emit(int fn, uint8_t id, const void *data, uint16_t len)
{
    const int inst = kvm_blood_usb_get_inst((uint32_t)fn);
    if (inst < 0) return;
    (void)ulTaskNotifyTake(pdTRUE, 0);
    for (int attempt = 0; attempt < 2; attempt++) {
        if (tud_hid_n_report((uint8_t)inst, id, data, len)) {
            if (wait_report_sent()) {
                kvm_timing_input((uint8_t)fn, id, len ? *(const uint8_t *)data : 0,
                                 esp_timer_get_time());
            }
            return;
        }
        if (!wait_report_sent()) return;
    }
}

static void send_abs(const abs_mouse_report_t *r)
{
    uint16_t sw, sh;
    uint8_t rep[7];
    screen_size(&sw, &sh);
    const uint8_t rid = kvm_blood_usb_prepare_abs(r->buttons, r->x, r->y, r->wheel, r->pan, sw, sh,
                                                  rep, sizeof(rep));
    if (rid) hid_emit(FN_PTR, rid, rep, sizeof(rep));
}

static void send_rel(uint8_t buttons, int32_t dx, int32_t dy, int8_t wheel, int8_t pan)
{
    uint16_t sw, sh;
    uint8_t rep[7];
    screen_size(&sw, &sh);
    const uint8_t rid =
        kvm_blood_usb_prepare_rel(buttons, dx, dy, wheel, pan, sw, sh, rep, sizeof(rep));
    if (rid) hid_emit(FN_PTR, rid, rep, sizeof(rep));
}

static void send_keyboard(uint8_t modifier, const uint8_t keycode[HID_KBD_KEYS])
{
    const int inst = kvm_blood_usb_get_inst(FN_KBD);
    if (inst < 0) return;
    (void)ulTaskNotifyTake(pdTRUE, 0);
    for (int attempt = 0; attempt < 2; attempt++) {
        if (tud_hid_n_keyboard_report((uint8_t)inst, 0, modifier, (uint8_t *)keycode)) {
            (void)wait_report_sent();
            return;
        }
        if (!wait_report_sent()) return;
    }
}

static void send_pad(const pad_report_t *r)
{
    uint8_t rep[XINPUT_REPORT_LEN];
    const uint8_t kind =
        kvm_blood_usb_prepare_pad((const uint8_t *)r, sizeof(*r), rep, sizeof(rep));
    if (kind == 1) {
        hid_emit(FN_PAD, 0, rep, sizeof(*r));
        return;
    }
    if (kind != 2) return;
    (void)ulTaskNotifyTake(pdTRUE, 0);
    for (int attempt = 0; attempt < 2; attempt++) {
        if (xinput_send(rep)) {
            (void)wait_report_sent();
            return;
        }
        if (!wait_report_sent()) return;
    }
}

static void send_release_all(void)
{
    const uint8_t none[HID_KBD_KEYS] = {0};
    const uint16_t zero_usage = 0;
    send_keyboard(0, none);
    send_pad(&k_pad_idle);
    hid_emit(FN_PTR, RID_CONSUMER, &zero_usage, sizeof(zero_usage));
    send_rel(0, 0, 0, 0, 0);
    uint16_t sw, sh;
    uint8_t rep[7];
    screen_size(&sw, &sh);
    const uint8_t rid = kvm_blood_usb_prepare_idle_abs(sw, sh, rep, sizeof(rep));
    if (rid) hid_emit(FN_PTR, rid, rep, sizeof(rep));
}

static void wake_target_if_asleep(void)
{
    static bool s_wake_refused;
    if (!tud_suspended()) {
        s_wake_refused = false;
        return;
    }
    if (!tud_remote_wakeup()) {
        if (!s_wake_refused) {
            ESP_LOGW(TAG, "the target is asleep and will not be woken over USB");
            s_wake_refused = true;
        }
        return;
    }
    ESP_LOGI(TAG, "asked the sleeping target to wake");
    for (int i = 0; i < 100 && tud_suspended(); i++) {
        vTaskDelay(pdMS_TO_TICKS(10));
    }
}

static void dispatch(const q_msg_t *m)
{
    if (m->type != Q_RELEASE_ALL) wake_target_if_asleep();
    switch (m->type) {
    case Q_MOUSE_ABS: send_abs(&m->u.abs); break;
    case Q_MOUSE_REL:
        send_rel(m->u.rel.buttons, m->u.rel.dx, m->u.rel.dy, m->u.rel.wheel, m->u.rel.pan);
        break;
    case Q_KEY: send_keyboard(m->u.key.modifier, m->u.key.keycode); break;
    case Q_CONSUMER: hid_emit(FN_PTR, RID_CONSUMER, &m->u.consumer, sizeof(m->u.consumer)); break;
    case Q_PAD:
        send_pad(&m->u.pad.r);
        if (m->u.pad.hold_ms) {
            const TickType_t t = pdMS_TO_TICKS(m->u.pad.hold_ms);
            vTaskDelay(t ? t : 1);
            send_pad(&k_pad_idle);
        }
        break;
    case Q_RELEASE_ALL: send_release_all(); break;
    }
}

static void hid_worker(void *arg)
{
    (void)arg;
    q_msg_t msg;
    (void)esp_task_wdt_add(NULL);
    const bool has_pad = kvm_blood_usb_pad_present();
    for (;;) {
        esp_task_wdt_reset();
        const TickType_t idle = has_pad ? pdMS_TO_TICKS(8) : pdMS_TO_TICKS(1000);
        if (xQueueReceive(s_hid_q, &msg, idle ? idle : 1) != pdTRUE) {
            if (has_pad && tud_mounted() && !tud_suspended()) {
                pad_report_t last;
                if (kvm_blood_usb_pad_last_get((uint8_t *)&last, sizeof(last)) == sizeof(last)) {
                    send_pad(&last);
                }
            }
            continue;
        }
        if (!tud_mounted()) continue;
        if (msg.type != Q_MOUSE_ABS && msg.type != Q_MOUSE_REL) {
            dispatch(&msg);
            continue;
        }
        q_msg_t acc = msg, next;
        while (xQueuePeek(s_hid_q, &next, 0) == pdTRUE &&
               kvm_blood_usb_merge_mouse((uint8_t *)&acc, sizeof(acc), (const uint8_t *)&next,
                                         sizeof(next))) {
            (void)xQueueReceive(s_hid_q, &next, 0);
        }
        dispatch(&acc);
    }
}

static void enqueue(const q_msg_t *m)
{
    if (!s_hid_q) return;
    kvm_blood_usb_note_input();
    (void)xQueueSend(s_hid_q, m, 0);
}

/* ---- Public C API (usb_hid.h) ------------------------------------------- */

bool usb_hid_ready(void) { return tud_mounted(); }
bool usb_hid_target_suspended(void) { return tud_suspended(); }
bool usb_hid_bus_alive(void) { return tud_connected(); }
bool usb_hid_pointer_relative(void) { return kvm_blood_usb_pointer_relative(); }
bool usb_hid_serial_present(void) { return kvm_blood_usb_serial_present(); }
bool usb_hid_pad_present(void) { return kvm_blood_usb_pad_present(); }
uint8_t usb_hid_leds(void) { return kvm_blood_usb_leds_get(); }
int64_t usb_hid_last_input_us(void) { return kvm_blood_usb_last_input_us(); }
void usb_hid_reattach(void) { kvm_blood_usb_reattach(); }
void usb_hid_prepare_restart(void) { kvm_blood_usb_prepare_restart(); }
void usb_hid_msc_set_type(bool cdrom) { kvm_blood_usb_msc_set_type(cdrom); }
void usb_hid_set_screen_fn(usb_hid_screen_fn_t fn) { s_screen_fn = fn; }
void usb_hid_serial_set_rx(void (*cb)(const uint8_t *data, size_t len)) { s_cdc_rx = cb; }
void usb_hid_serial_set_line_state(void (*cb)(bool dtr)) { s_cdc_line = cb; }
void usb_hid_release_console(void) { usb_hid_release_all(); }
void usb_hid_set_led_callback(usb_hid_led_cb_t cb, void *user) { s_led_cb_user = user; s_led_cb = cb; }
uint32_t kvm_usb_serial_write_u32(const uint8_t *d, size_t n) { return (uint32_t)usb_hid_serial_write(d, n); }
size_t usb_hid_probe_trace(char *out, size_t len)
{
    return (out && len) ? (size_t)kvm_blood_usb_probe_trace((uint8_t *)out, len) : 0;
}
uint16_t usb_hid_pad_button(const char *name)
{
    return name ? kvm_blood_hid_pad_button((const uint8_t *)name, strlen(name)) : 0;
}
uint8_t usb_hid_pad_hat(const char *name)
{
    return name ? kvm_blood_hid_pad_hat((const uint8_t *)name, strlen(name)) : USB_HID_PAD_HAT_NONE;
}
void usb_hid_functions(uint32_t *on, uint32_t *left_out)
{
    uint32_t pair[2] = {0, 0};
    kvm_blood_usb_functions(pair, 2);
    if (on) *on = pair[0];
    if (left_out) *left_out = pair[1];
}
void kvm_usb_serial_set_rx_u32(void (*cb)(const uint8_t *data, uint32_t len))
{
    s_cdc_rx_u32 = cb;
    usb_hid_serial_set_rx(cb ? cdc_rx_u32_bridge : NULL);
}
const char *usb_hid_target_os(void)
{
    static const char *const k_os[] = {"unknown", "windows", "android", "macos", "linux"};
    const uint8_t c = kvm_blood_usb_target_os_code();
    return c < 5 ? k_os[c] : "unknown";
}
const char *usb_hid_pad_kind(void)
{
    static const char *const k_pad[] = {"", "switch", "xinput", "xbox"};
    const uint8_t c = kvm_blood_usb_pad_kind_code();
    return c < 4 ? k_pad[c] : "";
}

size_t usb_hid_serial_write(const void *data, size_t len)
{
    if (!kvm_blood_usb_serial_present()) return 0;
    const uint8_t *p = data;
    size_t done = 0;
    for (int tries = 0; done < len && tries < 50; tries++) {
        done += tinyusb_cdcacm_write_queue(TINYUSB_CDC_ACM_0, p + done, len - done);
        if (tinyusb_cdcacm_write_flush(TINYUSB_CDC_ACM_0, 0) == ESP_OK && done == len) break;
        if (done < len) vTaskDelay(pdMS_TO_TICKS(10));
    }
    return done;
}

usb_hid_power_t usb_hid_power_on(void)
{
    if (tud_mounted() && !tud_suspended()) return USB_HID_POWER_AWAKE;
    if (!tud_remote_wakeup()) dcd_remote_wakeup(s_rhport);
    ESP_LOGI(TAG, "sent the USB wake signal to power the target on");
    for (int i = 0; i < 300; i++) {
        vTaskDelay(pdMS_TO_TICKS(10));
        if (tud_mounted() && !tud_suspended()) return USB_HID_POWER_WOKE;
    }
    return USB_HID_POWER_NO_ANSWER;
}

void usb_hid_mouse_abs(uint8_t buttons, uint16_t x, uint16_t y, int8_t wheel, int8_t pan)
{
    if (x > USB_HID_ABS_MAX) x = USB_HID_ABS_MAX;
    if (y > USB_HID_ABS_MAX) y = USB_HID_ABS_MAX;
    q_msg_t m = {.type = Q_MOUSE_ABS, .u.abs = {buttons, x, y, wheel, pan}};
    enqueue(&m);
}
void usb_hid_mouse_rel(uint8_t buttons, int16_t dx, int16_t dy, int8_t wheel, int8_t pan)
{
    q_msg_t m = {.type = Q_MOUSE_REL, .u.rel = {buttons, 0, dx, dy, wheel, pan}};
    enqueue(&m);
}
void usb_hid_mouse_nudge(int16_t dx, int16_t dy)
{
    q_msg_t m = {.type = Q_MOUSE_REL, .solo = 1, .u.rel = {0, 0, dx, dy, 0, 0}};
    enqueue(&m);
}
void usb_hid_keyboard(uint8_t modifier, const uint8_t keycode[HID_KBD_KEYS])
{
    if (!keycode) return;
    q_msg_t m = {.type = Q_KEY, .u.key.modifier = modifier};
    memcpy(m.u.key.keycode, keycode, HID_KBD_KEYS);
    enqueue(&m);
}
void usb_hid_consumer(uint16_t usage)
{
    q_msg_t m = {.type = Q_CONSUMER, .u.consumer = usage};
    enqueue(&m);
}

static void pad_enqueue(uint16_t buttons, uint8_t hat, uint8_t lx, uint8_t ly, uint8_t rx,
                        uint8_t ry, uint16_t hold_ms)
{
    if (!kvm_blood_usb_pad_present()) return;
    q_msg_t m = {
        .type = Q_PAD,
        .u.pad = {.r = {buttons & 0x3fff, hat <= 7 ? hat : USB_HID_PAD_HAT_NONE, lx, ly, rx, ry, 0},
                  .hold_ms = hold_ms > 2000 ? 2000 : hold_ms},
    };
    enqueue(&m);
}
void usb_hid_pad(uint16_t b, uint8_t hat, uint8_t lx, uint8_t ly, uint8_t rx, uint8_t ry)
{
    pad_enqueue(b, hat, lx, ly, rx, ry, 0);
}
void usb_hid_pad_tap(uint16_t buttons, uint8_t hat, uint16_t hold_ms)
{
    pad_enqueue(buttons, hat, USB_HID_PAD_CENTER, USB_HID_PAD_CENTER, USB_HID_PAD_CENTER,
                USB_HID_PAD_CENTER, hold_ms ? hold_ms : 1);
}
void usb_hid_release_all(void)
{
    if (!s_hid_q) return;
    q_msg_t m = {.type = Q_RELEASE_ALL};
    if (xQueueSend(s_hid_q, &m, 0) != pdTRUE) {
        xQueueReset(s_hid_q);
        (void)xQueueSend(s_hid_q, &m, 0);
    }
}

esp_err_t usb_hid_init(void)
{
    if (s_hid_q) return ESP_OK;
    ESP_RETURN_ON_ERROR(kvm_board_gpio_isr_service(), TAG, "gpio isr service");
    s_hid_q = xQueueCreate(HID_QUEUE_DEPTH, sizeof(q_msg_t));
    ESP_RETURN_ON_FALSE(s_hid_q, ESP_ERR_NO_MEM, TAG, "queue");

    const uint16_t rdesc_lens[4] = {sizeof(s_kbd_report_desc), sizeof(s_pointer_report_desc),
                                    sizeof(s_pointer_rel_report_desc), sizeof(s_pad_report_desc)};
    const uint32_t hw_params[4] = {CFG_TUD_HID_EP_BUFSIZE, CONFIG_TINYUSB_DESC_BCD_DEVICE,
                                   CFG_TUD_ENDPOINT0_SIZE, CFG_TUD_MSC_EP_BUFSIZE};
    uint8_t mac[6] = {0};
    const size_t mac_len = (esp_efuse_mac_get_default(mac) == ESP_OK) ? sizeof(mac) : 0;
    uint64_t ptrs[7] = {0};
    int32_t info[10] = {0};
    ESP_RETURN_ON_FALSE(
        kvm_blood_usb_init_plan(rdesc_lens, 4, hw_params, 4, mac, mac_len, ptrs, 7, info, 10),
        ESP_ERR_NO_MEM, TAG, "usb init plan");

    xinput_enable(info[3] != 0, info[4] != 0);
    xinput_set_done_cb(xinput_done);

    const char *cust_sn = (const char *)(uintptr_t)ptrs[5];
    const char *usb_serial = (const char *)(uintptr_t)ptrs[6];
    if (info[9] != 0) {
        s_string_descriptor[STR_CDC] = "USB Serial";
        s_string_descriptor[STR_AUDIO] = "USB Speaker";
    } else if (info[8] == 2) {
        s_string_descriptor[STR_CDC] = "ESP-KVM Tools";
    }
    if (cust_sn[0]) s_string_descriptor[3] = cust_sn;
    else if (usb_serial[0]) s_string_descriptor[3] = usb_serial;
    switch (info[7]) {
    case 1: s_string_descriptor[1] = "Generic"; s_string_descriptor[2] = "USB Device"; break;
    case 2:
        s_string_descriptor[1] = (const char *)(uintptr_t)ptrs[3];
        s_string_descriptor[2] = (const char *)(uintptr_t)ptrs[4];
        break;
    case 3:
        s_string_descriptor[1] = "HORI CO.,LTD.";
        s_string_descriptor[2] = "POKKEN CONTROLLER";
        s_string_descriptor[3] = "0";
        break;
    case 4:
        s_string_descriptor[1] = "\xc2\xa9Microsoft Corporation";
        s_string_descriptor[2] = "Controller";
        s_string_descriptor[3] = "0";
        break;
    default: break;
    }

    tinyusb_config_t tusb_cfg = TINYUSB_DEFAULT_CONFIG(tinyusb_on_event);
    tusb_cfg.task.size = 8192;
    s_rhport = (uint8_t)tusb_cfg.port;
    tusb_cfg.descriptor.device = (const tusb_desc_device_t *)(uintptr_t)ptrs[0];
    tusb_cfg.descriptor.full_speed_config = (const uint8_t *)(uintptr_t)ptrs[1];
    tusb_cfg.descriptor.string = s_string_descriptor;
    tusb_cfg.descriptor.string_count = sizeof(s_string_descriptor) / sizeof(s_string_descriptor[0]);
#if (TUD_OPT_HIGH_SPEED)
    tusb_cfg.descriptor.high_speed_config = (const uint8_t *)(uintptr_t)ptrs[2];
#endif

    esp_err_t usb_err = ESP_ERR_INVALID_STATE;
    if (kvm_blood_usb_install_begin()) {
        usb_err = tinyusb_driver_install(&tusb_cfg);
        kvm_blood_usb_install_end(usb_err == ESP_OK);
    }
    kvm_cap_report(KVM_CAP_HID, usb_err == ESP_OK, "USB device stack failed to start (%s)",
                   esp_err_to_name(usb_err));
    ESP_RETURN_ON_ERROR(usb_err, TAG, "tinyusb_driver_install");

    if (info[6] != 0) {
        const tinyusb_config_cdcacm_t acm = {
            .cdc_port = TINYUSB_CDC_ACM_0,
            .callback_rx = cdc_rx_cb,
            .callback_line_state_changed = cdc_line_cb,
        };
        if (tinyusb_cdcacm_init(&acm) != ESP_OK) {
            ESP_LOGE(TAG, "serial port: CDC init failed");
            kvm_blood_usb_set_cdc_present(false);
        }
    }
    if (!kvm_blood_usb_timers_init()) return ESP_ERR_INVALID_STATE;
    tud_disconnect();
#if (TUD_OPT_HIGH_SPEED)
    if (info[2] != 0 || info[0] == 2) USB_DWC_HS.dcfg_reg.devspd = 1;
#endif
    vTaskDelay(pdMS_TO_TICKS(USB_REATTACH_MS));
    if (kvm_blood_usb_finish_initial_reattach()) {
        ESP_LOGI(TAG, "re-attached to the target so it enumerates this boot");
    }
    kvm_blood_usb_watchdog_arm();

    BaseType_t ok =
        xTaskCreate(hid_worker, "usb_hid", HID_WORKER_STACK, NULL, HID_WORKER_PRIO, &s_hid_task);
    ESP_RETURN_ON_FALSE(ok == pdPASS, ESP_ERR_NO_MEM, TAG, "task");
    return ESP_OK;
}
