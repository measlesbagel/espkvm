/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "vencrypt_protocol.h"
#include "kvm_blood.h"

static bool send_exact(const vencrypt_io_t *io, const uint8_t *data, size_t len)
{
    while (len) {
        const int n = io->send(io->ctx, data, len);
        if (n > 0) {
            if ((size_t)n > len) return false;
            data += n;
            len -= (size_t)n;
        } else if (n == VENC_IO_INTERRUPTED) {
            continue;
        } else if (n == VENC_IO_WANT_READ || n == VENC_IO_WANT_WRITE) {
            if (!io->wait(io->ctx, n == VENC_IO_WANT_WRITE)) return false;
        } else {
            return false;
        }
    }
    return true;
}

static bool recv_exact(const vencrypt_io_t *io, uint8_t *data, size_t len)
{
    while (len) {
        const int n = io->recv(io->ctx, data, len);
        if (n > 0) {
            if ((size_t)n > len) return false;
            data += n;
            len -= (size_t)n;
        } else if (n == VENC_IO_INTERRUPTED) {
            continue;
        } else if (n == VENC_IO_WANT_READ || n == VENC_IO_WANT_WRITE) {
            if (!io->wait(io->ctx, n == VENC_IO_WANT_WRITE)) return false;
        } else {
            return false;
        }
    }
    return true;
}

vencrypt_result_t vencrypt_server_negotiate(const vencrypt_io_t *io, uint32_t *subtype)
{
    if (!io || !io->send || !io->recv || !io->wait || !subtype) {
        return VENC_RESULT_IO_ERROR;
    }

    static const uint8_t version[] = {0, 2};
    uint8_t client_version[sizeof(version)];
    if (!send_exact(io, version, sizeof(version)) ||
        !recv_exact(io, client_version, sizeof(client_version))) {
        return VENC_RESULT_IO_ERROR;
    }
    if (!kvm_blood_vencrypt_check_client_version(client_version, sizeof(client_version))) {
        const uint8_t rejected = 1;
        (void)send_exact(io, &rejected, sizeof(rejected));
        return VENC_RESULT_BAD_VERSION;
    }

    /* No TLS bytes are consumed here: the next bytes belong to ClientHello. */
    uint8_t offer[10];
    const uint32_t offer_len = kvm_blood_vencrypt_build_offer(offer, sizeof(offer));
    uint8_t selection[4];
    if (!send_exact(io, offer, offer_len) || !recv_exact(io, selection, sizeof(selection))) {
        return VENC_RESULT_IO_ERROR;
    }

    uint32_t parsed = 0;
    const bool sub_ok = kvm_blood_vencrypt_parse_subtype(selection, sizeof(selection), &parsed, 1);
    *subtype = parsed;
    if (!sub_ok) {
        const uint8_t refused = 0;
        (void)send_exact(io, &refused, sizeof(refused));
        return VENC_RESULT_BAD_SUBTYPE;
    }

    const uint8_t status = 1;
    if (!send_exact(io, &status, sizeof(status))) {
        return VENC_RESULT_IO_ERROR;
    }
    return VENC_RESULT_OK;
}
