/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host-only test bridge for test_oidc.c: provides strong overrides for the
 * weak OIDC runtime hooks in kvm_blood_rt.c so Blood's oidc_mod.blood calls
 * directly into test_oidc.c's OpenSSL crypto and mock oidc_https transport.
 */
#include "oidc_client.h"
#include "cJSON.h"

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

bool kvm_rt_random_bytes(uint8_t *out, size_t len)
{
    return out && len > 0 && oidc_random(out, len);
}

bool kvm_rt_oidc_rs256(const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen,
                       const uint8_t *data, size_t dlen, const uint8_t *sig, size_t slen)
{
    return oidc_rs256(n, nlen, e, elen, data, dlen, sig, slen);
}

int32_t kvm_rt_oidc_https_raw(const uint8_t *url, size_t url_len, const uint8_t *form,
                              size_t form_len, bool has_form, uint64_t dst_addr, uint32_t dst_cap)
{
    if (!url || url_len == 0 || !dst_addr || dst_cap < 2) {
        return -1;
    }
    char *u = (char *)malloc(url_len + 1);
    if (!u) {
        return -1;
    }
    memcpy(u, url, url_len);
    u[url_len] = '\0';

    char *f = NULL;
    if (has_form) {
        f = (char *)malloc(form_len + 1);
        if (!f) {
            free(u);
            return -1;
        }
        if (form && form_len > 0) {
            memcpy(f, form, form_len);
        }
        f[form_len] = '\0';
    }

    cJSON *doc = oidc_https(u, f);
    free(u);
    free(f);
    if (!doc) {
        return -1;
    }

    char *printed = cJSON_PrintUnformatted(doc);
    cJSON_Delete(doc);
    if (!printed) {
        return -1;
    }

    const size_t len = strlen(printed);
    if (len >= (size_t)dst_cap) {
        free(printed);
        return -1;
    }
    memcpy((void *)(uintptr_t)dst_addr, printed, len + 1);
    free(printed);
    return (int32_t)len;
}
