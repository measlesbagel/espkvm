/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "oidc.h"

#include "mbedtls/asn1write.h"
#include "psa/crypto.h"

bool oidc_random(uint8_t *out, size_t len)
{
    return psa_generate_random(out, len) == PSA_SUCCESS;
}

bool oidc_sha256(const void *data, size_t len, uint8_t digest[32])
{
    size_t n = 0;
    return psa_hash_compute(PSA_ALG_SHA_256, data, len, digest, 32, &n) == PSA_SUCCESS && n == 32;
}

bool oidc_rs256(const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen,
                const void *data, size_t len, const uint8_t *sig, size_t slen)
{
    /* PSA imports an RSA public key as the DER sequence (n, e). Let the
     * library handle the sign octet, lengths and PKCS#1 v1.5 verification. */
    uint8_t der[544], *end = der + sizeof(der), *p = end;
    if (mbedtls_asn1_write_integer(&p, der, e, elen) < 0 ||
        mbedtls_asn1_write_integer(&p, der, n, nlen) < 0 ||
        mbedtls_asn1_write_len(&p, der, end - p) < 0 ||
        mbedtls_asn1_write_tag(&p, der, MBEDTLS_ASN1_CONSTRUCTED | MBEDTLS_ASN1_SEQUENCE) < 0) {
        return false;
    }
    const psa_algorithm_t alg = PSA_ALG_RSA_PKCS1V15_SIGN(PSA_ALG_SHA_256);
    psa_key_attributes_t attributes = PSA_KEY_ATTRIBUTES_INIT;
    psa_set_key_type(&attributes, PSA_KEY_TYPE_RSA_PUBLIC_KEY);
    psa_set_key_algorithm(&attributes, alg);
    psa_set_key_usage_flags(&attributes, PSA_KEY_USAGE_VERIFY_MESSAGE);
    mbedtls_svc_key_id_t key = MBEDTLS_SVC_KEY_ID_INIT;
    if (psa_import_key(&attributes, p, end - p, &key) != PSA_SUCCESS) {
        return false;
    }
    bool ok = psa_verify_message(key, alg, data, len, sig, slen) == PSA_SUCCESS;
    (void)psa_destroy_key(key);
    return ok;
}
