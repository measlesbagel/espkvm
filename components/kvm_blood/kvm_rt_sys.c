/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Blood runtime system: NVS, timers, tsens, board pins, bridge registry, OTA status, lwIP/httpd.
 */
#include "kvm_rt_priv.h"

/* ---- Wave 2B reusable OS primitives: NVS, esp_timer, tsens, bridge, OTA,
 *      RWDT, log-level, alloc-fail hook, lwIP ARP, httpd shed & adapters --- */

KVM_RT_HOST_WEAK bool kvm_rt_nvs_ns_exists(const uint8_t *ns, size_t ns_len)
{
#ifdef ESP_PLATFORM
    char nbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    nvs_handle_t h;
    if (nvs_open(nbuf, NVS_READONLY, &h) != ESP_OK) {
        return false;
    }
    nvs_close(h);
    return true;
#else
    (void)ns;
    (void)ns_len;
    return false;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_get_i32(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                            size_t key_len, int32_t *out, size_t out_len)
{
    if (!out || out_len == 0) {
        return 0x102;
    }
    out[0] = 0;
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READONLY, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    int32_t v = 0;
    err = nvs_get_i32(h, kbuf, &v);
    nvs_close(h);
    if (err == ESP_OK) {
        out[0] = v;
    }
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    return 0x1102;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_set_i32(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                            size_t key_len, int32_t val)
{
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    err = nvs_set_i32(h, kbuf, val);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    (void)val;
    return 0;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_get_u8(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                           size_t key_len, uint8_t *out, size_t out_len)
{
    if (!out || out_len == 0) {
        return 0x102;
    }
    out[0] = 0;
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READONLY, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    uint8_t v = 0;
    err = nvs_get_u8(h, kbuf, &v);
    nvs_close(h);
    if (err == ESP_OK) {
        out[0] = v;
    }
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    return 0x1102;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_set_u8(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                           size_t key_len, uint8_t val)
{
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    err = nvs_set_u8(h, kbuf, val);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    (void)val;
    return 0;
#endif
}

int32_t kvm_rt_nvs_get_u32(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                           uint32_t *out, size_t out_len)
{
    if (!out || out_len == 0) {
        return 0x102; /* ESP_ERR_INVALID_ARG */
    }
    out[0] = 0;
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READONLY, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    uint32_t v = 0;
    err = nvs_get_u32(h, kbuf, &v);
    nvs_close(h);
    if (err == ESP_OK) {
        out[0] = v;
    }
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    return 0x1102; /* ESP_ERR_NVS_NOT_FOUND */
#endif
}

int32_t kvm_rt_nvs_set_u32(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                           uint32_t val)
{
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    err = nvs_set_u32(h, kbuf, val);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    (void)val;
    return 0;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_get_str(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                            size_t key_len, uint8_t *out, size_t out_cap,
                                            uint32_t *out_written, size_t ow_len)
{
    if (out && out_cap > 0) {
        out[0] = 0;
    }
    if (out_written && ow_len > 0) {
        out_written[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!out || out_cap == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READONLY, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    size_t len = out_cap;
    err = nvs_get_str(h, kbuf, (char *)out, &len);
    nvs_close(h);
    if (err == ESP_OK) {
        out[out_cap - 1] = 0;
        if (out_written && ow_len > 0) {
            out_written[0] = len > 0 ? (uint32_t)(len - 1) : 0u;
        }
    } else {
        out[0] = 0;
    }
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    return 0x1102;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_set_str(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                            size_t key_len, const uint8_t *val, size_t val_len)
{
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    char stack_buf[256];
    char *vbuf = stack_buf;
    size_t n = 0;
    if (val) {
        while (n < val_len && val[n] != 0) {
            n++;
        }
    }
    if (n >= sizeof(stack_buf)) {
        vbuf = (char *)malloc(n + 1);
        if (!vbuf) {
            return (int32_t)ESP_ERR_NO_MEM;
        }
    }
    if (val && n > 0) {
        memcpy(vbuf, val, n);
    }
    vbuf[n] = '\0';
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = nvs_set_str(h, kbuf, vbuf);
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        nvs_close(h);
    }
    if (vbuf != stack_buf) {
        mbedtls_platform_zeroize(vbuf, n + 1);
        free(vbuf);
    } else {
        mbedtls_platform_zeroize(stack_buf, sizeof(stack_buf));
    }
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    (void)val;
    (void)val_len;
    return 0;
#endif
}

int32_t kvm_rt_nvs_get_blob(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                            uint8_t *out, size_t out_cap, uint32_t *out_written, size_t ow_len)
{
    if (out_written && ow_len > 0) {
        out_written[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!out || out_cap == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READONLY, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    size_t len = out_cap;
    err = nvs_get_blob(h, kbuf, out, &len);
    nvs_close(h);
    if (err == ESP_OK && out_written && ow_len > 0) {
        out_written[0] = (uint32_t)len;
    }
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    (void)out;
    (void)out_cap;
    return 0x1102;
#endif
}

int32_t kvm_rt_nvs_set_blob(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                            const uint8_t *val, size_t val_len)
{
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    err = nvs_set_blob(h, kbuf, val, val_len);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    (void)val;
    (void)val_len;
    return 0;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_erase_key(const uint8_t *ns, size_t ns_len, const uint8_t *key,
                                              size_t key_len)
{
#ifdef ESP_PLATFORM
    char nbuf[16], kbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    rt_copy_key(kbuf, sizeof(kbuf), key, key_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    err = nvs_erase_key(h, kbuf);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    (void)key;
    (void)key_len;
    return 0;
#endif
}

KVM_RT_HOST_WEAK int32_t kvm_rt_nvs_erase_all(const uint8_t *ns, size_t ns_len)
{
#ifdef ESP_PLATFORM
    char nbuf[16];
    rt_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    nvs_handle_t h;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    err = nvs_erase_all(h);
    if (err == ESP_OK) {
        err = nvs_commit(h);
    }
    nvs_close(h);
    return (int32_t)err;
#else
    (void)ns;
    (void)ns_len;
    return 0;
#endif
}

void kvm_rt_call_settings_cb(uint64_t cb_addr, uint64_t key_cstr_addr, uint64_t user_addr)
{
    if (!cb_addr || !key_cstr_addr) {
        return;
    }
    typedef void (*fn_t)(const char *, void *);
    ((fn_t)(uintptr_t)cb_addr)((const char *)(uintptr_t)key_cstr_addr, (void *)(uintptr_t)user_addr);
}

bool kvm_rt_call_bool_fn(uint64_t fn_addr)
{
    if (!fn_addr) {
        return false;
    }
    typedef bool (*fn_t)(void);
    return ((fn_t)(uintptr_t)fn_addr)();
}

#ifdef ESP_PLATFORM
typedef struct {
    int gpio;
    const char *use;
} rt_board_reserved_t;

static const rt_board_reserved_t s_rt_board_reserved[] = {
    {CONFIG_KVM_I2C_SDA_GPIO, "Capture I2C SDA"},
    {CONFIG_KVM_I2C_SCL_GPIO, "Capture I2C SCL"},
    {CONFIG_KVM_TC358743_RST_GPIO, "Capture reset"},
    {CONFIG_KVM_BRIDGE_INT_GPIO, "Capture interrupt"},
#if CONFIG_KVM_ETH_ENABLE
    {CONFIG_KVM_ETH_RMII_CLK_GPIO, "Ethernet REFCLK"},
    {CONFIG_KVM_ETH_RMII_CLK_OUT_GPIO, "Ethernet REFCLK out"},
    {CONFIG_KVM_ETH_RMII_TX_EN_GPIO, "Ethernet TX_EN"},
    {CONFIG_KVM_ETH_RMII_TXD0_GPIO, "Ethernet TXD0"},
    {CONFIG_KVM_ETH_RMII_TXD1_GPIO, "Ethernet TXD1"},
    {CONFIG_KVM_ETH_RMII_CRS_DV_GPIO, "Ethernet CRS_DV"},
    {CONFIG_KVM_ETH_RMII_RXD0_GPIO, "Ethernet RXD0"},
    {CONFIG_KVM_ETH_RMII_RXD1_GPIO, "Ethernet RXD1"},
    {CONFIG_KVM_ETH_MDC_GPIO, "Ethernet MDC"},
    {CONFIG_KVM_ETH_MDIO_GPIO, "Ethernet MDIO"},
    {CONFIG_KVM_ETH_PHY_RST_GPIO, "Ethernet PHY reset"},
#endif
    {CONFIG_KVM_BUTTON_GPIO, "BOOT button"},
#if CONFIG_ESP_CONSOLE_UART_DEFAULT
    {37, "Console UART TX"},
    {38, "Console UART RX"},
#endif
};
#endif

KVM_RT_HOST_WEAK uint32_t kvm_rt_board_reserved_by(int32_t gpio, uint8_t *out, size_t cap)
{
    if (out && cap > 0) {
        out[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (gpio < 0) {
        return 0;
    }
    const size_t n = sizeof(s_rt_board_reserved) / sizeof(s_rt_board_reserved[0]);
    for (size_t i = 0; i < n; i++) {
        if (s_rt_board_reserved[i].gpio == (int)gpio) {
            return rt_copy_str(out, cap, s_rt_board_reserved[i].use);
        }
    }
    return 0;
#else
    (void)gpio;
    return 0;
#endif
}

uint64_t kvm_rt_timer_new(uint64_t cb_addr, uint64_t arg, const uint8_t *name, size_t name_len)
{
#ifdef ESP_PLATFORM
    if (!cb_addr) {
        return 0;
    }
    char *nm = NULL;
    if (name && name_len > 0) {
        const size_t n = name_len < 24u ? name_len : 24u;
        nm = (char *)malloc(n + 1);
        if (nm) {
            memcpy(nm, name, n);
            nm[n] = '\0';
        }
    }
    const esp_timer_create_args_t args = {
        .callback = (esp_timer_cb_t)(uintptr_t)cb_addr,
        .arg = (void *)(uintptr_t)arg,
        .name = nm ? nm : "kvm_rt",
    };
    esp_timer_handle_t h = NULL;
    if (esp_timer_create(&args, &h) != ESP_OK) {
        free(nm);
        return 0;
    }
    return (uint64_t)(uintptr_t)h;
#else
    (void)cb_addr;
    (void)arg;
    (void)name;
    (void)name_len;
    return 0;
#endif
}

int32_t kvm_rt_timer_start_once(uint64_t h, uint64_t us)
{
#ifdef ESP_PLATFORM
    if (!h) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)esp_timer_start_once((esp_timer_handle_t)(uintptr_t)h, us);
#else
    (void)h;
    (void)us;
    return -1;
#endif
}

int32_t kvm_rt_timer_start_periodic(uint64_t h, uint64_t us)
{
#ifdef ESP_PLATFORM
    if (!h) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    return (int32_t)esp_timer_start_periodic((esp_timer_handle_t)(uintptr_t)h, us);
#else
    (void)h;
    (void)us;
    return -1;
#endif
}

void kvm_rt_timer_stop(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (h) {
        (void)esp_timer_stop((esp_timer_handle_t)(uintptr_t)h);
    }
#else
    (void)h;
#endif
}

void kvm_rt_timer_delete(uint64_t h)
{
#ifdef ESP_PLATFORM
    if (h) {
        (void)esp_timer_stop((esp_timer_handle_t)(uintptr_t)h);
        (void)esp_timer_delete((esp_timer_handle_t)(uintptr_t)h);
    }
#else
    (void)h;
#endif
}

int32_t kvm_rt_tsens_open(int32_t min_c, int32_t max_c, uint64_t *out_h, size_t out_len)
{
    if (out_h && out_len > 0) {
        out_h[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!out_h || out_len == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    const temperature_sensor_config_t cfg = TEMPERATURE_SENSOR_CONFIG_DEFAULT(min_c, max_c);
    temperature_sensor_handle_t s = NULL;
    esp_err_t err = temperature_sensor_install(&cfg, &s);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    err = temperature_sensor_enable(s);
    if (err != ESP_OK) {
        (void)temperature_sensor_uninstall(s);
        return (int32_t)err;
    }
    out_h[0] = (uint64_t)(uintptr_t)s;
    return 0;
#else
    (void)min_c;
    (void)max_c;
    return -1;
#endif
}

bool kvm_rt_tsens_read_mc(uint64_t h, int32_t *out_mc, size_t out_len)
{
    if (!out_mc || out_len == 0) {
        return false;
    }
    out_mc[0] = 0;
#ifdef ESP_PLATFORM
    if (!h) {
        return false;
    }
    float c = 0.0f;
    if (temperature_sensor_get_celsius((temperature_sensor_handle_t)(uintptr_t)h, &c) != ESP_OK) {
        return false;
    }
    out_mc[0] = (int32_t)(c >= 0.0f ? c * 1000.0f + 0.5f : c * 1000.0f - 0.5f);
    return true;
#else
    (void)h;
    return false;
#endif
}

uint32_t kvm_rt_board_reserved_count(void)
{
#ifdef ESP_PLATFORM
    return (uint32_t)(sizeof(s_rt_board_reserved) / sizeof(s_rt_board_reserved[0]));
#else
    return 0;
#endif
}

int32_t kvm_rt_board_reserved_get(uint32_t idx, uint8_t *out_use, size_t use_cap)
{
    if (out_use && use_cap > 0) {
        out_use[0] = 0;
    }
#ifdef ESP_PLATFORM
    const size_t n = sizeof(s_rt_board_reserved) / sizeof(s_rt_board_reserved[0]);
    if (idx >= n) {
        return -1;
    }
    (void)rt_copy_str(out_use, use_cap, s_rt_board_reserved[idx].use);
    return (int32_t)s_rt_board_reserved[idx].gpio;
#else
    (void)idx;
    return -1;
#endif
}

/* Constructor-safe static bridge driver registry (runs before app_main). */
#define KVM_RT_BRIDGE_MAX 4u
static struct {
    const char *name;
    uint64_t fn_addr;
} s_rt_bridges[KVM_RT_BRIDGE_MAX];
static uint32_t s_rt_bridge_count;

int32_t kvm_rt_bridge_reg(const char *name, uint64_t fn_addr)
{
    if (!name || !fn_addr) {
        return 0x102; /* ESP_ERR_INVALID_ARG */
    }
    if (s_rt_bridge_count >= KVM_RT_BRIDGE_MAX) {
        return 0x101; /* ESP_ERR_NO_MEM */
    }
    s_rt_bridges[s_rt_bridge_count].name = name;
    s_rt_bridges[s_rt_bridge_count].fn_addr = fn_addr;
    s_rt_bridge_count++;
    return 0;
}

uint32_t kvm_rt_bridge_count(void)
{
    return s_rt_bridge_count;
}

bool kvm_rt_bridge_get(uint32_t idx, uint64_t *out_pair, size_t pair_len)
{
    if (!out_pair || pair_len < 2 || idx >= s_rt_bridge_count) {
        return false;
    }
    out_pair[0] = (uint64_t)(uintptr_t)s_rt_bridges[idx].name;
    out_pair[1] = s_rt_bridges[idx].fn_addr;
    return true;
}

int32_t kvm_rt_bridge_call_detect(uint64_t fn_addr, uint64_t bus, uint64_t out_bridge_ptr,
                                  uint8_t *out_name, size_t out_name_cap, uint32_t *out_name_len,
                                  size_t len_cap)
{
    if (out_name && out_name_cap > 0) {
        out_name[0] = 0;
    }
    if (out_name_len && len_cap > 0) {
        out_name_len[0] = 0;
    }
    if (!fn_addr || !bus || !out_bridge_ptr) {
        return 0x102;
    }
    typedef int32_t (*bridge_detect_fn)(void *, void *);
    bridge_detect_fn fn = (bridge_detect_fn)(uintptr_t)fn_addr;
    const int32_t err = fn((void *)(uintptr_t)bus, (void *)(uintptr_t)out_bridge_ptr);
    if (err == 0 && out_name && out_name_cap > 0) {
        /* First field of `kvm_bridge_t` is `const char *name` (verified by _Static_assert). */
        const char *const *name_slot = (const char *const *)(uintptr_t)out_bridge_ptr;
        if (*name_slot) {
            const uint32_t n = rt_copy_str(out_name, out_name_cap, *name_slot);
            if (out_name_len && len_cap > 0) {
                out_name_len[0] = n;
            }
        }
    }
    return err;
}

int32_t kvm_rt_ota_part_desc(uint64_t part_addr, uint8_t *out_ver, size_t ver_cap,
                             uint32_t *out_ver_len, size_t vl_cap, uint8_t *out_sha, size_t sha_cap)
{
    if (out_ver && ver_cap > 0) {
        out_ver[0] = 0;
    }
    if (out_ver_len && vl_cap > 0) {
        out_ver_len[0] = 0;
    }
#ifdef ESP_PLATFORM
    if (!part_addr || !out_sha || sha_cap < 32) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    esp_app_desc_t d;
    esp_err_t err = esp_ota_get_partition_description((const esp_partition_t *)(uintptr_t)part_addr, &d);
    if (err != ESP_OK) {
        return (int32_t)err;
    }
    const uint32_t vn = rt_copy_str(out_ver, ver_cap, d.version);
    if (out_ver_len && vl_cap > 0) {
        out_ver_len[0] = vn;
    }
    memcpy(out_sha, d.app_elf_sha256, 32);
    return 0;
#else
    (void)part_addr;
    (void)out_sha;
    (void)sha_cap;
    return -1;
#endif
}

bool kvm_rt_app_sha256(uint8_t *out_sha, size_t sha_cap)
{
    if (!out_sha || sha_cap < 32) {
        return false;
    }
#ifdef ESP_PLATFORM
    const esp_app_desc_t *d = esp_app_get_description();
    if (!d) {
        return false;
    }
    memcpy(out_sha, d->app_elf_sha256, 32);
    return true;
#else
    memset(out_sha, 0, 32);
    return false;
#endif
}

bool kvm_rt_ota_is_pending_verify(void)
{
#ifdef ESP_PLATFORM
    esp_ota_img_states_t st;
    return esp_ota_get_state_partition(esp_ota_get_running_partition(), &st) == ESP_OK &&
           st == ESP_OTA_IMG_PENDING_VERIFY;
#else
    return false;
#endif
}

int32_t kvm_rt_ota_mark_valid(void)
{
#ifdef ESP_PLATFORM
    return (int32_t)esp_ota_mark_app_valid_cancel_rollback();
#else
    return 0;
#endif
}

int32_t kvm_rt_ota_mark_invalid_rollback(void)
{
#ifdef ESP_PLATFORM
    return (int32_t)esp_ota_mark_app_invalid_rollback();
#else
    return 0;
#endif
}

void kvm_rt_rwdt_set(uint32_t seconds)
{
#ifdef ESP_PLATFORM
    wdt_hal_context_t ctx;
    wdt_hal_init(&ctx, WDT_RWDT, 0, false);
    if (!seconds) {
        return;
    }
    const uint32_t ticks = (uint32_t)((uint64_t)seconds * rtc_clk_slow_freq_get_hz());
    wdt_hal_write_protect_disable(&ctx);
    wdt_hal_config_stage(&ctx, WDT_STAGE0, ticks, WDT_STAGE_ACTION_RESET_SYSTEM);
    wdt_hal_enable(&ctx);
    wdt_hal_write_protect_enable(&ctx);
#else
    (void)seconds;
#endif
}

int32_t kvm_rt_log_level_get(const uint8_t *tag, size_t len)
{
#ifdef ESP_PLATFORM
    char tbuf[32];
    rt_copy_key(tbuf, sizeof(tbuf), tag, len);
    return (int32_t)esp_log_level_get(tbuf);
#else
    (void)tag;
    (void)len;
    return 3;
#endif
}

void kvm_rt_log_level_set(const uint8_t *tag, size_t len, int32_t level)
{
#ifdef ESP_PLATFORM
    char tbuf[32];
    rt_copy_key(tbuf, sizeof(tbuf), tag, len);
    esp_log_level_set(tbuf, (esp_log_level_t)level);
#else
    (void)tag;
    (void)len;
    (void)level;
#endif
}

/* Alloc-fail callback MUST stay minimal C (runs in arbitrary allocator contexts). */
static _Atomic uint32_t s_rt_alloc_failed_any;
static _Atomic uint32_t s_rt_alloc_failed_small;
static volatile uint32_t s_rt_alloc_last_size;
static volatile uint32_t s_rt_alloc_last_caps;
static const char *volatile s_rt_alloc_last_fn;

#ifdef ESP_PLATFORM
static void rt_on_alloc_failed(size_t size, uint32_t caps, const char *function_name)
{
    atomic_fetch_add(&s_rt_alloc_failed_any, 1u);
    if (size <= 4096u) {
        atomic_fetch_add(&s_rt_alloc_failed_small, 1u);
    }
    s_rt_alloc_last_size = (uint32_t)size;
    s_rt_alloc_last_caps = caps;
    s_rt_alloc_last_fn = function_name;
}
#endif

void kvm_rt_alloc_fail_install(void)
{
#ifdef ESP_PLATFORM
    (void)heap_caps_register_failed_alloc_callback(rt_on_alloc_failed);
#endif
}

void kvm_rt_alloc_fail_snapshot(uint32_t *out_u32, size_t u32_len, uint8_t *out_fn, size_t fn_cap,
                                uint32_t *out_fn_len, size_t fl_len)
{
    if (out_u32 && u32_len >= 4) {
        out_u32[0] = atomic_load(&s_rt_alloc_failed_any);
        out_u32[1] = atomic_load(&s_rt_alloc_failed_small);
        out_u32[2] = s_rt_alloc_last_size;
        out_u32[3] = s_rt_alloc_last_caps;
    }
    const char *fn = s_rt_alloc_last_fn;
    const uint32_t n = rt_copy_str(out_fn, fn_cap, fn ? fn : "?");
    if (out_fn_len && fl_len > 0) {
        out_fn_len[0] = n;
    }
}

int32_t kvm_rt_lwip_sock_offset(void)
{
#ifdef ESP_PLATFORM
    return (int32_t)LWIP_SOCKET_OFFSET;
#else
    return 0;
#endif
}

int32_t kvm_rt_lwip_max_sockets(void)
{
#ifdef ESP_PLATFORM
    return (int32_t)CONFIG_LWIP_MAX_SOCKETS;
#else
    return 24;
#endif
}

#ifdef ESP_PLATFORM
static httpd_handle_t s_rt_httpd;

void kvm_rt_set_httpd_handle(httpd_handle_t h)
{
    s_rt_httpd = h;
}
#endif

uint64_t kvm_rt_web_httpd(void)
{
#ifdef ESP_PLATFORM
    return (uint64_t)(uintptr_t)s_rt_httpd;
#else
    return 0u;
#endif
}

uint32_t kvm_rt_httpd_list_http_fds(uint64_t hd, int32_t *out_fds, size_t cap)
{
#ifdef ESP_PLATFORM
    if (!hd || !out_fds || cap == 0) {
        return 0;
    }
    httpd_handle_t h = (httpd_handle_t)(uintptr_t)hd;
    size_t n = CONFIG_LWIP_MAX_SOCKETS;
    int fds[CONFIG_LWIP_MAX_SOCKETS];
    if (httpd_get_client_list(h, &n, fds) != ESP_OK) {
        return 0;
    }
    uint32_t w = 0;
    for (size_t i = 0; i < n && (size_t)w < cap; i++) {
        if (httpd_ws_get_fd_info(h, fds[i]) == HTTPD_WS_CLIENT_HTTP) {
            out_fds[w++] = (int32_t)fds[i];
        }
    }
    return w;
#else
    (void)hd;
    (void)out_fds;
    (void)cap;
    return 0;
#endif
}

bool kvm_rt_httpd_close_fd(uint64_t hd, int32_t fd)
{
#ifdef ESP_PLATFORM
    if (!hd || fd < 0) {
        return false;
    }
    return httpd_sess_trigger_close((httpd_handle_t)(uintptr_t)hd, (int)fd) == ESP_OK;
#else
    (void)hd;
    (void)fd;
    return false;
#endif
}

bool kvm_rt_gw_arp_ok(void)
{
#ifdef ESP_PLATFORM
    esp_netif_t *nif = esp_netif_get_default_netif();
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
#else
    return false;
#endif
}

/* Thin adapters to remaining C subsystems (removed as those move to Blood). */
extern void kvm_eth_link(bool *up, int *mbps);
extern const char *usb_hid_target_os(void);

bool kvm_rt_eth_link_up(void)
{
    bool up = false;
    int mbps = 0;
    kvm_eth_link(&up, &mbps);
    return up;
}

uint32_t kvm_rt_usb_target_os(uint8_t *out, size_t cap)
{
    return rt_copy_str(out, cap, usb_hid_target_os());
}

/* Global C entrypoints for Blood-owned settings (`kvm_settings.h` + Blood `SysDeps`). */
int32_t kvm_setting_int(const char *key)
{
    const char *k = key ? key : "";
    return kvm_blood_cfg_int((const uint8_t *)k, strlen(k));
}

bool kvm_setting_bool(const char *key)
{
    const char *k = key ? key : "";
    return kvm_blood_cfg_bool((const uint8_t *)k, strlen(k));
}

const char *kvm_setting_str(const char *key)
{
    const char *k = key ? key : "";
    const uint64_t p = kvm_blood_cfg_str_ptr((const uint8_t *)k, strlen(k));
    return p ? (const char *)(uintptr_t)p : "";
}

int32_t kvm_setting_set_int(const char *key, int32_t value)
{
    const char *k = key ? key : "";
    return kvm_blood_cfg_set_int((const uint8_t *)k, strlen(k), value);
}

