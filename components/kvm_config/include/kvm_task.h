/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#pragma once

#include "esp_heap_caps.h"
#include "freertos/FreeRTOS.h"
#include "freertos/idf_additions.h"
#include "freertos/task.h"

/**
 * A task that mostly waits, with its stack in the ESP32-P4's small, slow LP
 * RAM if it fits there, else in internal RAM as xTaskCreate would. The fast
 * main SRAM then stays for the stacks that compute (crypto, TLS) and for DMA.
 * Still internal RAM, so the task may write to flash. Never returns from it
 * or deletes itself.
 */
static inline BaseType_t kvm_task_create_quiet(TaskFunction_t fn, const char *name, uint32_t stack,
                                               void *arg, UBaseType_t prio, TaskHandle_t *out)
{
#ifdef MALLOC_CAP_RTCRAM
    /* Asked first, so a full LP RAM is not a failed allocation that the
     * memory watch reports as running out. 512 covers the task's own block. */
    if (heap_caps_get_largest_free_block(MALLOC_CAP_RTCRAM) >= stack + 512 &&
        xTaskCreateWithCaps(fn, name, stack, arg, prio, out, MALLOC_CAP_RTCRAM) == pdPASS) {
        return pdPASS;
    }
#endif
    return xTaskCreate(fn, name, stack, arg, prio, out);
}
