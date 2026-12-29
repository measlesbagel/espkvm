/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host-only runtime bridge for test_profiles.c and test_net_snap.c: provides
 * strong overrides for the host-weak mutex, NVS, random, and board-pin hooks
 * in kvm_blood_rt.c so Blood's settings_mod.blood and profiles_mod.blood run
 * over fake_nvs.c and the pthread contention/release hooks used by the race
 * tests.
 */
#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "nvs.h"

/* Optional test hooks defined in test_profiles.c for multithreaded race tests. */
__attribute__((weak)) void stub_mutex_contended(void) {}
__attribute__((weak)) void stub_mutex_given(void) {}

extern const char *kvm_board_reserved_by(int gpio);

/* ---- Mutexes with contention/release hooks (matches stub/freertos/semphr.h) */

uint64_t kvm_rt_mutex_new(void)
{
    pthread_mutex_t *m = (pthread_mutex_t *)calloc(1, sizeof(*m));
    if (m) {
        pthread_mutex_init(m, NULL);
    }
    return (uint64_t)(uintptr_t)m;
}

void kvm_rt_mutex_lock(uint64_t h)
{
    if (!h) {
        return;
    }
    pthread_mutex_t *m = (pthread_mutex_t *)(uintptr_t)h;
    if (pthread_mutex_trylock(m) == EBUSY) {
        stub_mutex_contended();
        (void)pthread_mutex_lock(m);
    }
}

void kvm_rt_mutex_unlock(uint64_t h)
{
    if (!h) {
        return;
    }
    (void)pthread_mutex_unlock((pthread_mutex_t *)(uintptr_t)h);
    stub_mutex_given();
}

bool kvm_rt_mutex_lock_ms(uint64_t h, uint32_t timeout_ms)
{
    (void)timeout_ms;
    if (!h) {
        return false;
    }
    pthread_mutex_t *m = (pthread_mutex_t *)(uintptr_t)h;
    if (pthread_mutex_trylock(m) == EBUSY) {
        stub_mutex_contended();
        return pthread_mutex_lock(m) == 0;
    }
    return true;
}

void kvm_rt_mutex_delete(uint64_t h)
{
    if (!h) {
        return;
    }
    pthread_mutex_t *m = (pthread_mutex_t *)(uintptr_t)h;
    pthread_mutex_destroy(m);
    free(m);
}

/* ---- NVS forwarding to fake_nvs.c ---------------------------------------- */

static pthread_mutex_t s_nvs_mu = PTHREAD_MUTEX_INITIALIZER;

static void bridge_copy_key(char *dst, size_t cap, const uint8_t *src, size_t len)
{
    size_t n = 0;
    if (src) {
        while (n < len && n + 1 < cap && src[n] != 0) {
            dst[n] = (char)src[n];
            n++;
        }
    }
    dst[n] = '\0';
}

bool kvm_rt_nvs_ns_exists(const uint8_t *ns, size_t ns_len)
{
    char nbuf[16];
    bridge_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    pthread_mutex_lock(&s_nvs_mu);
    nvs_handle_t h = 0;
    const esp_err_t err = nvs_open(nbuf, NVS_READONLY, &h);
    if (err == ESP_OK) {
        nvs_close(h);
    }
    pthread_mutex_unlock(&s_nvs_mu);
    return err == ESP_OK;
}

int32_t kvm_rt_nvs_get_i32(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                           int32_t *out, size_t out_len)
{
    if (!out || out_len == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    out[0] = 0;
    char nbuf[16], kbuf[16];
    bridge_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    bridge_copy_key(kbuf, sizeof(kbuf), key, key_len);
    pthread_mutex_lock(&s_nvs_mu);
    nvs_handle_t h = 0;
    esp_err_t err = nvs_open(nbuf, NVS_READONLY, &h);
    if (err == ESP_OK) {
        int32_t v = 0;
        err = nvs_get_i32(h, kbuf, &v);
        nvs_close(h);
        if (err == ESP_OK) {
            out[0] = v;
        }
    }
    pthread_mutex_unlock(&s_nvs_mu);
    return (int32_t)err;
}

int32_t kvm_rt_nvs_set_i32(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                           int32_t val)
{
    char nbuf[16], kbuf[16];
    bridge_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    bridge_copy_key(kbuf, sizeof(kbuf), key, key_len);
    pthread_mutex_lock(&s_nvs_mu);
    nvs_handle_t h = 0;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = nvs_set_i32(h, kbuf, val);
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        nvs_close(h);
    }
    pthread_mutex_unlock(&s_nvs_mu);
    return (int32_t)err;
}

int32_t kvm_rt_nvs_get_u8(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                          uint8_t *out, size_t out_len)
{
    if (!out || out_len == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    out[0] = 0;
    char nbuf[16], kbuf[16];
    bridge_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    bridge_copy_key(kbuf, sizeof(kbuf), key, key_len);
    pthread_mutex_lock(&s_nvs_mu);
    nvs_handle_t h = 0;
    esp_err_t err = nvs_open(nbuf, NVS_READONLY, &h);
    if (err == ESP_OK) {
        uint8_t v = 0;
        err = nvs_get_u8(h, kbuf, &v);
        nvs_close(h);
        if (err == ESP_OK) {
            out[0] = v;
        }
    }
    pthread_mutex_unlock(&s_nvs_mu);
    return (int32_t)err;
}

int32_t kvm_rt_nvs_set_u8(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                          uint8_t val)
{
    char nbuf[16], kbuf[16];
    bridge_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    bridge_copy_key(kbuf, sizeof(kbuf), key, key_len);
    pthread_mutex_lock(&s_nvs_mu);
    nvs_handle_t h = 0;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = nvs_set_u8(h, kbuf, val);
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        nvs_close(h);
    }
    pthread_mutex_unlock(&s_nvs_mu);
    return (int32_t)err;
}

int32_t kvm_rt_nvs_get_str(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                           uint8_t *out, size_t out_cap, uint32_t *out_written, size_t ow_len)
{
    if (out && out_cap > 0) {
        out[0] = 0;
    }
    if (out_written && ow_len > 0) {
        out_written[0] = 0;
    }
    if (!out || out_cap == 0) {
        return (int32_t)ESP_ERR_INVALID_ARG;
    }
    char nbuf[16], kbuf[16];
    bridge_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    bridge_copy_key(kbuf, sizeof(kbuf), key, key_len);
    pthread_mutex_lock(&s_nvs_mu);
    nvs_handle_t h = 0;
    esp_err_t err = nvs_open(nbuf, NVS_READONLY, &h);
    if (err == ESP_OK) {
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
    }
    pthread_mutex_unlock(&s_nvs_mu);
    return (int32_t)err;
}

int32_t kvm_rt_nvs_set_str(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len,
                           const uint8_t *val, size_t val_len)
{
    char nbuf[16], kbuf[16];
    bridge_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    bridge_copy_key(kbuf, sizeof(kbuf), key, key_len);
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

    pthread_mutex_lock(&s_nvs_mu);
    nvs_handle_t h = 0;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = nvs_set_str(h, kbuf, vbuf);
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        nvs_close(h);
    }
    pthread_mutex_unlock(&s_nvs_mu);

    if (vbuf != stack_buf) {
        free(vbuf);
    }
    return (int32_t)err;
}

int32_t kvm_rt_nvs_erase_key(const uint8_t *ns, size_t ns_len, const uint8_t *key, size_t key_len)
{
    char nbuf[16], kbuf[16];
    bridge_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    bridge_copy_key(kbuf, sizeof(kbuf), key, key_len);
    pthread_mutex_lock(&s_nvs_mu);
    nvs_handle_t h = 0;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = nvs_erase_key(h, kbuf);
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        nvs_close(h);
    }
    pthread_mutex_unlock(&s_nvs_mu);
    return (int32_t)err;
}

int32_t kvm_rt_nvs_erase_all(const uint8_t *ns, size_t ns_len)
{
    char nbuf[16];
    bridge_copy_key(nbuf, sizeof(nbuf), ns, ns_len);
    pthread_mutex_lock(&s_nvs_mu);
    nvs_handle_t h = 0;
    esp_err_t err = nvs_open(nbuf, NVS_READWRITE, &h);
    if (err == ESP_OK) {
        err = nvs_erase_all(h);
        if (err == ESP_OK) {
            err = nvs_commit(h);
        }
        nvs_close(h);
    }
    pthread_mutex_unlock(&s_nvs_mu);
    return (int32_t)err;
}

/* ---- Random bytes & board-reserved GPIO lookup --------------------------- */

bool kvm_rt_random_bytes(uint8_t *out, size_t len)
{
    if (!out || len == 0) {
        return false;
    }
    size_t got = 0;
    FILE *f = fopen("/dev/urandom", "rb");
    if (f) {
        got = fread(out, 1, len, f);
        fclose(f);
    }
    if (got < len) {
        for (size_t i = got; i < len; i++) {
            out[i] = (uint8_t)(0xA5u ^ (uint8_t)(i * 31u + 17u));
        }
    }
    return true;
}

uint32_t kvm_rt_board_reserved_by(int32_t gpio, uint8_t *out, size_t cap)
{
    if (out && cap > 0) {
        out[0] = 0;
    }
    const char *who = kvm_board_reserved_by((int)gpio);
    if (!who || !out || cap == 0) {
        return 0u;
    }
    size_t n = 0;
    while (n + 1 < cap && who[n] != '\0') {
        out[n] = (uint8_t)who[n];
        n++;
    }
    out[n] = 0;
    return (uint32_t)n;
}
