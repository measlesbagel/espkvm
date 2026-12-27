/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Thin C adapter for SCSI MMC-6 virtual optical drive replies; implementation lives
 * in Blood (`blood/kvm_drivers/mmc.blood`).
 */
#include "mmc.h"

#include "kvm_blood.h"

int32_t mmc_command(const uint8_t cdb[16], const mmc_media_t *m, mmc_events_t *ev,
                    uint8_t *out, uint32_t cap, mmc_sense_t *sense)
{
    uint32_t ev_state[3] = {
        (ev->seen ? 1u : 0u) | (ev->seen_present ? 2u : 0u),
        ev->seen_id,
        ev->pending,
    };
    uint8_t sbuf[3] = {0, 0, 0};
    const int32_t rc = kvm_blood_mmc_command(cdb, 16, m->present, m->blocks, m->id,
                                             ev_state, 3, out, cap, sbuf, 3);
    ev->seen = (ev_state[0] & 1u) != 0u;
    ev->seen_present = (ev_state[0] & 2u) != 0u;
    ev->seen_id = ev_state[1];
    ev->pending = (uint8_t)ev_state[2];
    if (rc == -1 && sense) {
        sense->key = sbuf[0];
        sense->asc = sbuf[1];
        sense->ascq = sbuf[2];
    }
    return rc;
}
