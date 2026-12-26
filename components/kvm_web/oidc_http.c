/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "oidc_client.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "esp_crt_bundle.h"
#include "esp_http_client.h"
#include "esp_timer.h"
#include "mbedtls/platform_util.h"
#include "mbedtls/ssl.h"
#include "mbedtls/x509_crt.h"

#if !defined(MBEDTLS_HAVE_TIME_DATE)
/* Other clients need to reach the network at boot, before SNTP. IDF 6.1
 * exports its bundle verifier but does not declare it in esp_crt_bundle.h.
 * Keep that verifier, including cross-signed roots, and enforce the validity
 * window on this connection even when the global time check is off. */
extern int esp_crt_verify_callback(void *, mbedtls_x509_crt *, int, uint32_t *);

static int check_time(void *ctx, mbedtls_x509_crt *crt, int depth, uint32_t *flags)
{
    struct tm utc;
    time_t now = time(NULL);
    if (!gmtime_r(&now, &utc)) {
        return MBEDTLS_ERR_X509_FATAL_ERROR;
    }
    mbedtls_x509_time t = {utc.tm_year + 1900, utc.tm_mon + 1, utc.tm_mday,
                           utc.tm_hour, utc.tm_min, utc.tm_sec};
    if (mbedtls_x509_time_cmp(&t, &crt->valid_from) < 0) {
        *flags |= MBEDTLS_X509_BADCERT_FUTURE;
    }
    if (mbedtls_x509_time_cmp(&t, &crt->valid_to) > 0) {
        *flags |= MBEDTLS_X509_BADCERT_EXPIRED;
    }
    /* Only the bundle itself knows which synthetic root has no dates. */
    return esp_crt_verify_callback(ctx, crt, depth, flags);
}
#endif

static esp_err_t attach_bundle(void *conf)
{
    esp_err_t rc = esp_crt_bundle_attach(conf);
#if !defined(MBEDTLS_HAVE_TIME_DATE)
    if (rc == ESP_OK && conf) {
        mbedtls_ssl_conf_verify(conf, check_time, NULL);
    }
#endif
    return rc;
}

cJSON *oidc_https(const char *url, const char *form)
{
    if (strncmp(url, "https://", 8)) {
        return NULL;
    }
    const esp_http_client_config_t config = {
        .url = url,
        .method = form ? HTTP_METHOD_POST : HTTP_METHOD_GET,
        .crt_bundle_attach = attach_bundle,
        .disable_auto_redirect = true,
        .timeout_ms = 5000,
        .buffer_size = 2048,
    };
    esp_http_client_handle_t client = esp_http_client_init(&config);
    if (!client) {
        return NULL;
    }

    cJSON *doc = NULL;
    char *body = NULL;
    int len = form ? (int)strlen(form) : 0;
    if (esp_http_client_set_header(client, "Accept", "application/json") != ESP_OK ||
        (form && esp_http_client_set_header(client, "Content-Type",
                                             "application/x-www-form-urlencoded") != ESP_OK) ||
        esp_http_client_open(client, len) != ESP_OK ||
        (form && esp_http_client_write(client, form, len) != len)) {
        goto done;
    }
    /* Never follow a redirect carrying a code and its verifier. Bound chunked
     * replies too, and reject a truncated response even if it parses as JSON. */
    int64_t size = esp_http_client_fetch_headers(client);
    if (size < 0 || size > OIDC_RESPONSE_MAX || esp_http_client_get_status_code(client) != 200) {
        goto done;
    }
    body = malloc(OIDC_RESPONSE_MAX + 1);
    if (!body) {
        goto done;
    }
    int got = 0;
    int64_t deadline = esp_timer_get_time() + 10000000LL;
    while (got <= OIDC_RESPONSE_MAX && esp_timer_get_time() < deadline) {
        int left = OIDC_RESPONSE_MAX + 1 - got;
        int n = esp_http_client_read(client, body + got, left < 2048 ? left : 2048);
        if (n < 0) {
            goto done;
        }
        if (!n) {
            if (esp_http_client_is_complete_data_received(client)) {
                body[got] = '\0';
                doc = oidc_parse(body, got);
            }
            break;
        }
        got += n;
    }
done:
    if (body) {
        mbedtls_platform_zeroize(body, OIDC_RESPONSE_MAX + 1);
        free(body);
    }
    esp_http_client_cleanup(client);
    return doc;
}
