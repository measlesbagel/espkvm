/*
 * SPDX-FileCopyrightText: 2026 Evgenij Spitsyn and ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 *
 * Host-test adapter for the pure-Blood MCP JSON-RPC 2.0 protocol core
 * (`blood/kvm_core/mcp_rpc_core.blood` + `blood/kvm_fw/web_mcp_api.blood`).
 *
 * Firmware runs entirely in pure Blood (`kvm_blood_web_mcp_route` /
 * `mcp_dispatch_internal`, zero cJSON). Under `#ifndef ESP_PLATFORM`, this
 * header provides the `static inline` C API exercised by `test/test_mcp_rpc.c`
 * directly against `kvm_blood_mcp_rpc_*`.
 */
#pragma once

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "kvm_blood.h"

#ifndef ESP_PLATFORM
#include "cJSON.h"

/** What a tool needs, as the agent token's scope bits (kvm_auth.h). 0: reading. */
typedef struct {
    const char *name;
    uint8_t scope;
    const char *description;
    const char *schema; /* inputSchema, as JSON */
} mcp_tool_t;

typedef enum {
    MCP_REPLY, /**< reply holds the answer to send */
    MCP_NONE,  /**< a notification: answer 202 with no body */
    MCP_CALL,  /**< tools/call for a known tool the caller may use: run it */
} mcp_kind_t;

typedef struct {
    mcp_kind_t kind;
    char *reply;            /* MCP_REPLY: malloc'd JSON */
    uint8_t missing_scope;  /* non-zero when tools/call lacked a required scope bit */
    const mcp_tool_t *tool; /* MCP_CALL */
    cJSON *msg;             /* MCP_CALL: the request, owning id and arguments */
    const cJSON *id;        /* MCP_CALL: inside msg */
    const cJSON *args;      /* MCP_CALL: inside msg, an object (maybe empty) */
} mcp_step_t;

static inline int mcp_tool_count_get_(void)
{
    uint8_t sc = 0;
    uint8_t dummy = 0;
    return (int)kvm_blood_mcp_rpc_tool_meta(0u, 3u, &sc, 1u, &dummy, 1u);
}

static inline const mcp_tool_t *mcp_tools_get_(void)
{
    static bool s_init = false;
    static mcp_tool_t s_tools[12];
    static char s_names[12][32];
    static char s_descs[12][512];
    static char s_schemas[12][768];
    if (!s_init) {
        const uint32_t count = (uint32_t)mcp_tool_count_get_();
        const uint32_t limit = count < 12u ? count : 12u;
        for (uint32_t i = 0; i < limit; i++) {
            uint8_t sc = 0;
            kvm_blood_mcp_rpc_tool_meta(i, 0u, &sc, 1u, (uint8_t *)s_names[i], sizeof(s_names[i]));
            kvm_blood_mcp_rpc_tool_meta(i, 1u, &sc, 1u, (uint8_t *)s_descs[i], sizeof(s_descs[i]));
            kvm_blood_mcp_rpc_tool_meta(i, 2u, &sc, 1u, (uint8_t *)s_schemas[i],
                                        sizeof(s_schemas[i]));
            s_tools[i].name = s_names[i];
            s_tools[i].scope = sc;
            s_tools[i].description = s_descs[i];
            s_tools[i].schema = s_schemas[i];
        }
        s_init = true;
    }
    return s_tools;
}

#define mcp_tools (mcp_tools_get_())
#define mcp_tool_count (mcp_tool_count_get_())

/**
 * Take one message. @p scopes are what the caller may do; a tool it may not
 * use is neither listed nor run. @p version is the firmware's, for serverInfo.
 * Free with mcp_step_free.
 */
static inline void mcp_take(const char *body, uint8_t scopes, const char *version, mcp_step_t *out)
{
    memset(out, 0, sizeof(*out));
    out->kind = MCP_REPLY;
    const uint8_t *bp = body ? (const uint8_t *)body : (const uint8_t *)"";
    const size_t blen = body ? strlen(body) : 0u;
    const uint8_t *vp = version ? (const uint8_t *)version : (const uint8_t *)"";
    const size_t vlen = version ? strlen(version) : 0u;
    uint32_t meta[4] = {0, 0, 0, 0};
    uint32_t spans[4] = {0, 0, 0, 0};
    const size_t cap = 8192u;
    char *buf = (char *)malloc(cap);
    if (!buf) {
        return;
    }
    const uint32_t n = kvm_blood_mcp_rpc_take_json(bp, blen, scopes, vp, vlen, meta, 4u, spans, 4u,
                                                   (uint8_t *)buf, cap);
    out->missing_scope = (uint8_t)meta[2];
    if (meta[0] == 1u) {
        free(buf);
        out->kind = MCP_NONE;
        return;
    }
    if (meta[0] == 0u) {
        if (n > 0u && n < cap) {
            buf[n] = '\0';
            out->reply = buf;
        } else {
            free(buf);
        }
        out->kind = MCP_REPLY;
        return;
    }
    free(buf);
    const uint32_t tidx = meta[3];
    const mcp_tool_t *tools = mcp_tools_get_();
    if (tidx >= (uint32_t)mcp_tool_count_get_()) {
        return;
    }
    cJSON *msg = cJSON_Parse(body);
    if (!msg) {
        return;
    }
    cJSON *params = cJSON_GetObjectItemCaseSensitive(msg, "params");
    cJSON *args = params ? cJSON_GetObjectItemCaseSensitive(params, "arguments") : NULL;
    if (params && !args) {
        cJSON_AddItemToObject(params, "arguments", cJSON_CreateObject());
        args = cJSON_GetObjectItemCaseSensitive(params, "arguments");
    }
    out->kind = MCP_CALL;
    out->tool = &tools[tidx];
    out->msg = msg;
    out->id = cJSON_GetObjectItemCaseSensitive(msg, "id");
    out->args = args;
}

static inline void mcp_step_free(mcp_step_t *s)
{
    if (!s) {
        return;
    }
    free(s->reply);
    cJSON_Delete(s->msg);
    memset(s, 0, sizeof(*s));
}

/** A tool's answer: text content, isError when @p error. Malloc'd JSON. */
static inline char *mcp_text_result(const cJSON *id, const char *text, bool error)
{
    char *idj = id ? cJSON_PrintUnformatted(id) : NULL;
    const uint8_t *idp = idj ? (const uint8_t *)idj : (const uint8_t *)"";
    const size_t idlen = idj ? strlen(idj) : 0u;
    const uint8_t *tp = text ? (const uint8_t *)text : (const uint8_t *)"";
    const size_t tlen = text ? strlen(text) : 0u;
    const size_t cap = idlen + tlen * 6u + 160u;
    char *out = (char *)malloc(cap);
    if (out) {
        const uint32_t n =
            kvm_blood_mcp_rpc_text_result(idp, idlen, tp, tlen, error, (uint8_t *)out, cap);
        if (n == 0u || n >= cap) {
            free(out);
            out = NULL;
        } else {
            out[n] = '\0';
        }
    }
    free(idj);
    return out;
}

/**
 * The opening and closing of an answer with one image, for a caller that
 * writes the base64 in between itself (a screenshot is too big to build in
 * one piece). Malloc'd.
 */
static inline char *mcp_image_result_head(const cJSON *id, const char *mime)
{
    char *idj = id ? cJSON_PrintUnformatted(id) : NULL;
    const uint8_t *idp = idj ? (const uint8_t *)idj : (const uint8_t *)"";
    const size_t idlen = idj ? strlen(idj) : 0u;
    const uint8_t *mp = mime ? (const uint8_t *)mime : (const uint8_t *)"";
    const size_t mlen = mime ? strlen(mime) : 0u;
    const size_t cap = idlen + mlen * 6u + 160u;
    char *out = (char *)malloc(cap);
    if (out) {
        const uint32_t n =
            kvm_blood_mcp_rpc_image_head(idp, idlen, mp, mlen, (uint8_t *)out, cap);
        if (n == 0u || n >= cap) {
            free(out);
            out = NULL;
        } else {
            out[n] = '\0';
        }
    }
    free(idj);
    return out;
}

static inline const char *mcp_image_result_tail(void)
{
    return "\"}]}}";
}

/** "Is @p want in @p text", ignoring ASCII case. */
static inline bool mcp_contains_nocase(const char *text, const char *want)
{
    if (!text || !want) {
        return false;
    }
    return kvm_blood_mcp_contains_nocase((const uint8_t *)text, strlen(text),
                                         (const uint8_t *)want, strlen(want));
}

#endif /* !ESP_PLATFORM */
