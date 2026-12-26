/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
#include "oidc.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

/* cJSON stores C strings and returns the first duplicate member. Neither a
 * truncated subject nor two different answers for "groups" is an identity. */
static bool unique_names(const cJSON *obj)
{
    const cJSON *a;
    unsigned count = 0;
    cJSON_ArrayForEach(a, obj) {
        if (++count > 128) {
            return false;
        }
        for (const cJSON *b = obj->child; b != a; b = b->next) {
            if (strcmp(a->string, b->string) == 0) {
                return false;
            }
        }
    }
    return true;
}

cJSON *oidc_parse(const char *json, size_t len)
{
    if (!json || !len || len > OIDC_RESPONSE_MAX || memchr(json, 0, len)) {
        return NULL;
    }
    /* Bound the parser's recursion before it gets a worker's small stack. */
    int depth = 0;
    bool quoted = false;
    for (size_t i = 0; i < len; ++i) {
        const char c = json[i];
        if (quoted && c == '\\') {
            if (len - i >= 6 && !memcmp(json + i, "\\u0000", 6)) {
                return NULL;
            }
            ++i;
        } else if (c == '"') {
            quoted = !quoted;
        } else if (!quoted && (c == '[' || c == '{')) {
            if (++depth > 8) {
                return NULL;
            }
        } else if (!quoted && (c == ']' || c == '}')) {
            if (--depth < 0) {
                return NULL;
            }
        } else if ((unsigned char)c < 32 && (quoted || !strchr("\r\n\t", c))) {
            return NULL;
        }
    }
    if (depth || quoted) {
        return NULL;
    }
    cJSON *obj = cJSON_ParseWithLengthOpts(json, len + 1, NULL, true);
    if (!cJSON_IsObject(obj) || !unique_names(obj)) {
        cJSON_Delete(obj);
        return NULL;
    }
    return obj;
}

static const char *string(const cJSON *obj, const char *key)
{
    return cJSON_GetStringValue(cJSON_GetObjectItemCaseSensitive(obj, key));
}

static bool copy_text(char *out, size_t size, const char *in, bool optional)
{
    if (!in || strlen(in) >= size || (!optional && !*in)) {
        return false;
    }
    for (const unsigned char *p = (const unsigned char *)in; *p; ++p) {
        if (*p < 32 || *p == 127) {
            return false;
        }
    }
    strcpy(out, in);
    return true;
}

static bool alnum_ascii(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9');
}

/* Accept a DNS name or IPv4 address, optional port and a simple path. URL
 * parsers on the board and in the browser must agree about the authority. */
static size_t https_origin(const char *url)
{
    if (!url || strncmp(url, "https://", 8)) {
        return 0;
    }
    const char *p = url + 8;
    for (;;) {
        const char *start = p;
        if (!alnum_ascii(*p)) {
            return 0;
        }
        while (alnum_ascii(*p) || *p == '-') {
            ++p;
        }
        if (p - start > 63 || p[-1] == '-') {
            return 0;
        }
        if (*p != '.') {
            break;
        }
        ++p;
    }
    if (*p == ':') {
        ++p;
        unsigned port = 0;
        while (*p >= '0' && *p <= '9') {
            port = 10 * port + (unsigned)(*p++ - '0');
            if (port > 65535) {
                return 0;
            }
        }
        if (!port) {
            return 0;
        }
    }
    const size_t n = p - url;
    if (*p && *p != '/') {
        return 0;
    }
    for (; *p; ++p) {
        if (!alnum_ascii(*p) && !strchr("/-._~", *p)) {
            return 0;
        }
    }
    return n;
}

bool oidc_origin_matches(const oidc_config_t *cfg, const char *host, const char *origin)
{
    return host && *host && !strncmp(cfg->origin, "https://", 8) &&
           !strcmp(cfg->origin + 8, host) && (!origin || !strcmp(cfg->origin, origin));
}

bool oidc_config_read(const cJSON *obj, oidc_config_t *cfg)
{
    const cJSON *enabled = cJSON_GetObjectItemCaseSensitive(obj, "enabled");
    const cJSON *mcp = cJSON_GetObjectItemCaseSensitive(obj, "mcp");
    if (!cJSON_IsObject(obj) || !unique_names(obj) || !cJSON_IsBool(enabled) ||
        (mcp && !cJSON_IsBool(mcp))) {
        return false;
    }
    cfg->enabled = cJSON_IsTrue(enabled);
    cfg->mcp = mcp ? cJSON_IsTrue(mcp) : false;
#define READ(field, name, optional) copy_text(cfg->field, sizeof(cfg->field), string(obj, name), optional)
    if (!READ(issuer, "issuer", false) || !READ(client, "clientId", false) ||
        !READ(origin, "origin", false) || !READ(label, "label", false) ||
        !READ(owner, "ownerGroup", true) || !READ(viewer, "viewerGroup", true)) {
        return false;
    }
#undef READ
    char resource[sizeof(cfg->origin) + sizeof(OIDC_MCP_PATH)];
    snprintf(resource, sizeof(resource), "%s%s", cfg->origin, OIDC_MCP_PATH);
    return https_origin(cfg->issuer) && https_origin(cfg->origin) == strlen(cfg->origin) &&
           (cfg->owner[0] || cfg->viewer[0]) && strcmp(cfg->owner, cfg->viewer) != 0 &&
           (!cfg->mcp || strcmp(cfg->client, resource) != 0);
}

char *oidc_config_json(const oidc_config_t *cfg)
{
    /* Serialize from the allowlist, never the PUT body containing a password. */
    cJSON *o = cJSON_CreateObject();
    char *json = NULL;
    if (o && cJSON_AddBoolToObject(o, "enabled", cfg->enabled) &&
        cJSON_AddBoolToObject(o, "mcp", cfg->mcp) &&
        cJSON_AddStringToObject(o, "label", cfg->label) &&
        cJSON_AddStringToObject(o, "issuer", cfg->issuer) &&
        cJSON_AddStringToObject(o, "clientId", cfg->client) &&
        cJSON_AddStringToObject(o, "origin", cfg->origin) &&
        cJSON_AddStringToObject(o, "ownerGroup", cfg->owner) &&
        cJSON_AddStringToObject(o, "viewerGroup", cfg->viewer)) {
        json = cJSON_PrintUnformatted(o);
    }
    cJSON_Delete(o);
    return json;
}

char *oidc_resource_metadata(const oidc_config_t *cfg)
{
    /* RFC 9728 Protected Resource Metadata for Streamable HTTP MCP at /mcp. */
    if (!cfg || !cfg->origin[0] || !cfg->issuer[0]) {
        return NULL;
    }
    char resource[sizeof(cfg->origin) + sizeof(OIDC_MCP_PATH)];
    snprintf(resource, sizeof(resource), "%s%s", cfg->origin, OIDC_MCP_PATH);
    cJSON *o = cJSON_CreateObject();
    cJSON *servers = o ? cJSON_AddArrayToObject(o, "authorization_servers") : NULL;
    cJSON *methods = o ? cJSON_AddArrayToObject(o, "bearer_methods_supported") : NULL;
    cJSON *scopes = o ? cJSON_AddArrayToObject(o, "scopes_supported") : NULL;
    char *json = NULL;
    if (o && servers && methods && scopes &&
        cJSON_AddStringToObject(o, "resource", resource) &&
        cJSON_AddItemToArray(servers, cJSON_CreateString(cfg->issuer)) &&
        cJSON_AddItemToArray(methods, cJSON_CreateString("header")) &&
        cJSON_AddItemToArray(scopes, cJSON_CreateString(OIDC_MCP_SCOPE_READ)) &&
        cJSON_AddItemToArray(scopes, cJSON_CreateString(OIDC_MCP_SCOPE_INPUT)) &&
        cJSON_AddItemToArray(scopes, cJSON_CreateString(OIDC_MCP_SCOPE_POWER))) {
        json = cJSON_PrintUnformatted(o);
    }
    cJSON_Delete(o);
    return json;
}

bool oidc_mcp_www_authenticate(const oidc_config_t *cfg, const char *err, const char *scope,
                               char *out, size_t cap)
{
    if (!cfg || !cfg->origin[0] || !out || !cap) {
        return false;
    }
    const char *use_scope = scope && *scope ? scope : OIDC_MCP_SCOPE_READ;
    int n = err && *err
                ? snprintf(out, cap,
                           "Bearer error=\"%s\", resource_metadata=\"%s%s\", scope=\"%s\"",
                           err, cfg->origin, OIDC_MCP_METADATA, use_scope)
                : snprintf(out, cap, "Bearer resource_metadata=\"%s%s\", scope=\"%s\"",
                           cfg->origin, OIDC_MCP_METADATA, use_scope);
    return n > 0 && (size_t)n < cap;
}

static bool contains(const cJSON *array, const char *value)
{
    if (!cJSON_IsArray(array)) {
        return false;
    }
    const cJSON *item;
    cJSON_ArrayForEach(item, array) {
        if (cJSON_IsString(item) && !strcmp(item->valuestring, value)) {
            return true;
        }
    }
    return false;
}

static bool endpoint(const oidc_config_t *cfg, const char *url, char *out, size_t cap)
{
    size_t n = https_origin(cfg->issuer);
    return n && https_origin(url) == n && !strncmp(cfg->issuer, url, n) &&
           copy_text(out, cap, url, false);
}

bool oidc_discovery(const oidc_config_t *cfg, const cJSON *json, oidc_endpoints_t *ep)
{
    const char *iss = string(json, "issuer");
    const cJSON *methods = cJSON_GetObjectItemCaseSensitive(json, "code_challenge_methods_supported");
    return iss && !strcmp(iss, cfg->issuer) &&
           (!methods || contains(methods, "S256")) &&
           contains(cJSON_GetObjectItemCaseSensitive(json, "response_types_supported"), "code") &&
           contains(cJSON_GetObjectItemCaseSensitive(json, "id_token_signing_alg_values_supported"), "RS256") &&
           endpoint(cfg, string(json, "authorization_endpoint"), ep->authorize, sizeof(ep->authorize)) &&
           endpoint(cfg, string(json, "token_endpoint"), ep->token, sizeof(ep->token)) &&
           endpoint(cfg, string(json, "jwks_uri"), ep->jwks, sizeof(ep->jwks));
}

static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static void encode32(const uint8_t in[32], char out[OIDC_RANDOM_CHARS + 1])
{
    unsigned bits = 0, word = 0;
    for (int i = 0; i < 32; ++i) {
        word = (word << 8) | in[i];
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            *out++ = alphabet[(word >> bits) & 63];
        }
    }
    *out++ = alphabet[(word << (6 - bits)) & 63];
    *out = 0;
}

/* Compact JWS uses unpadded base64url. Zero means invalid or empty. */
static size_t decode(const char *src, size_t len, uint8_t *out, size_t cap)
{
    if (len % 4 == 1 || len > OIDC_RESPONSE_MAX || (len * 6) / 8 > cap) {
        return 0;
    }
    unsigned word = 0, bits = 0;
    size_t n = 0;
    for (size_t i = 0; i < len; ++i) {
        const char *v = strchr(alphabet, src[i]);
        if (!v || !*v) {
            return 0;
        }
        word = (word << 6) | (unsigned)(v - alphabet);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            out[n++] = (uint8_t)(word >> bits);
        }
    }
    return (word & ((1U << bits) - 1)) ? 0 : n;
}

bool oidc_begin(oidc_flow_t *flow, int64_t now_us)
{
    uint8_t raw[4][32];
    if (!oidc_random(&raw[0][0], sizeof(raw))) {
        return false;
    }
    /* State goes through the provider. The independent binding never does. */
    encode32(raw[0], flow->state);
    encode32(raw[1], flow->binding);
    encode32(raw[2], flow->verifier);
    encode32(raw[3], flow->nonce);
    flow->deadline_us = now_us + OIDC_TRANSACTION_S * 1000000LL;
    return true;
}

bool oidc_bound(const oidc_flow_t *flow, const char *state, const char *binding, int64_t now_us)
{
    if (!state || !binding || now_us >= flow->deadline_us ||
        strlen(state) != OIDC_RANDOM_CHARS || strlen(binding) != OIDC_RANDOM_CHARS) {
        return false;
    }
    unsigned diff = 0;
    for (int i = 0; i < OIDC_RANDOM_CHARS; ++i) {
        diff |= (flow->state[i] ^ state[i]) | (flow->binding[i] ^ binding[i]);
    }
    return !diff;
}

static char *escape(const char *s)
{
    static const char hex[] = "0123456789ABCDEF";
    char *out = malloc(3 * strlen(s) + 1);
    if (out) {
        char *p = out;
        while (*s) {
            const unsigned char c = *s++;
            if (alnum_ascii(c) || strchr("-._~", c)) {
                *p++ = c;
            } else {
                *p++ = '%';
                *p++ = hex[c >> 4];
                *p++ = hex[c & 15];
            }
        }
        *p = 0;
    }
    return out;
}

static char *request(const oidc_config_t *cfg, const oidc_endpoints_t *ep, const oidc_flow_t *flow,
                     const char *code)
{
    char redirect[sizeof(cfg->origin) + sizeof(OIDC_CALLBACK)];
    snprintf(redirect, sizeof(redirect), "%s" OIDC_CALLBACK, cfg->origin);
    char *client = escape(cfg->client), *uri = escape(redirect);
    char *value = code ? escape(code) : NULL;
    char *out = NULL;
    if (client && uri && ep) {
        uint8_t hash[32];
        char challenge[OIDC_RANDOM_CHARS + 1];
        if (oidc_sha256(flow->verifier, strlen(flow->verifier), hash)) {
            encode32(hash, challenge);
            if (asprintf(&out, "%s?response_type=code&scope=openid%%20profile%%20groups&client_id=%s"
                               "&redirect_uri=%s&state=%s&nonce=%s&code_challenge=%s&code_challenge_method=S256",
                         ep->authorize, client, uri, flow->state, flow->nonce, challenge) < 0) {
                out = NULL;
            }
        }
    } else if (client && uri && value) {
        if (asprintf(&out, "grant_type=authorization_code&client_id=%s&redirect_uri=%s&code=%s&code_verifier=%s",
                     client, uri, value, flow->verifier) < 0) {
            out = NULL;
        }
    }
    free(client);
    free(uri);
    free(value);
    return out;
}

char *oidc_authorize_url(const oidc_config_t *cfg, const oidc_endpoints_t *ep, const oidc_flow_t *flow)
{
    return request(cfg, ep, flow, NULL);
}

char *oidc_token_form(const oidc_config_t *cfg, const oidc_flow_t *flow, const char *code)
{
    return request(cfg, NULL, flow, code);
}

static int hex_value(char c)
{
    return c >= '0' && c <= '9' ? c - '0' :
           c >= 'a' && c <= 'f' ? c - 'a' + 10 :
           c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

static bool unescape(char *s)
{
    char *p = s;
    while (*s) {
        unsigned char c = *s++;
        if (c == '%') {
            int hi = hex_value(s[0]);
            int lo = hi < 0 ? -1 : hex_value(s[1]);
            if (lo < 0) {
                return false;
            }
            c = (unsigned char)(hi * 16 + lo);
            s += 2;
        } else if (c == '+') {
            c = ' ';
        }
        if (c < 32 || c == 127) {
            return false;
        }
        *p++ = c;
    }
    *p = 0;
    return true;
}

bool oidc_callback_query(char *query, char **code, char **state, char **issuer)
{
    *code = *state = *issuer = NULL;
    char *refusal = NULL;
    while (query && *query) {
        char *key = query;
        query = strchr(key, '&');
        if (query) {
            *query++ = 0;
        }
        char *value = strchr(key, '=');
        if (!value) {
            return false;
        }
        *value++ = 0;
        if (!unescape(key) || !unescape(value)) {
            return false;
        }
        char **dest = !strcmp(key, "code") ? code : !strcmp(key, "state") ? state :
                      !strcmp(key, "iss") ? issuer : !strcmp(key, "error") ? &refusal : NULL;
        if (dest) {
            if (*dest || !*value) {
                return false;
            }
            *dest = value;
        }
    }
    return *state && ((*code != NULL) != (refusal != NULL));
}

static cJSON *decode_object(const char *text, size_t len)
{
    size_t cap = len * 3 / 4;
    char *json = malloc(cap + 1);
    if (!json) {
        return NULL;
    }
    size_t n = decode(text, len, (uint8_t *)json, cap);
    json[n] = 0;
    cJSON *obj = oidc_parse(json, n);
    free(json);
    return obj;
}

static bool matches(const cJSON *obj, const char *key, const char *expected)
{
    const char *value = string(obj, key);
    return value && !strcmp(value, expected);
}

static bool if_present(const cJSON *obj, const char *key, const char *expected)
{
    return !cJSON_GetObjectItemCaseSensitive(obj, key) || matches(obj, key, expected);
}

static oidc_result_t signature(const cJSON *keys, const char *kid, const char *jwt, const char *dot)
{
    const cJSON *array = cJSON_GetObjectItemCaseSensitive(keys, "keys");
    if (!cJSON_IsArray(array)) {
        return OIDC_INVALID;
    }
    const cJSON *key = NULL, *item;
    cJSON_ArrayForEach(item, array) {
        if (!cJSON_IsObject(item) || !unique_names(item)) {
            return OIDC_INVALID;
        }
        if (matches(item, "kid", kid)) {
            if (key) {
                return OIDC_INVALID;
            }
            key = item;
        }
    }
    if (!key) {
        return OIDC_UNKNOWN_KEY;
    }

    const cJSON *ops = cJSON_GetObjectItemCaseSensitive(key, "key_ops");
    const char *modulus = string(key, "n");
    const char *exponent = string(key, "e");
    if (!matches(key, "kty", "RSA") || !if_present(key, "use", "sig") ||
        !if_present(key, "alg", "RS256") || (ops && !contains(ops, "verify")) ||
        !modulus || !exponent) {
        return OIDC_INVALID;
    }
    uint8_t n[512], e[4], sig[512];
    size_t nlen = decode(modulus, strlen(modulus), n, sizeof(n));
    size_t elen = decode(exponent, strlen(exponent), e, sizeof(e));
    size_t slen = decode(dot + 1, strlen(dot + 1), sig, sizeof(sig));
    if (nlen < 256 || !(n[0] & 0x80) || !elen || !e[0] || slen != nlen) {
        return OIDC_INVALID;
    }
    return oidc_rs256(n, nlen, e, elen, jwt, dot - jwt, sig, slen) ? OIDC_VERIFIED : OIDC_INVALID;
}

static int64_t timestamp(const cJSON *claims, const char *name)
{
    const cJSON *v = cJSON_GetObjectItemCaseSensitive(claims, name);
    if (!cJSON_IsNumber(v) || !(v->valuedouble >= 0 && v->valuedouble <= 253402300799.0) ||
        v->valuedouble != (int64_t)v->valuedouble) {
        return -1;
    }
    return (int64_t)v->valuedouble;
}

static bool identity(const oidc_config_t *cfg, const oidc_flow_t *flow, const cJSON *claims,
                     int64_t now, oidc_identity_t *out, cJSON **groups)
{
    /* No additional trusted audiences in a single-client installation. */
    const cJSON *aud = cJSON_GetObjectItemCaseSensitive(claims, "aud");
    if (cJSON_IsArray(aud) && cJSON_GetArraySize(aud) == 1) {
        aud = aud->child;
    }
    const int64_t exp = timestamp(claims, "exp");
    const int64_t iat = timestamp(claims, "iat");
    const int64_t nbf = timestamp(claims, "nbf");
    if (!matches(claims, "iss", cfg->issuer) || !cJSON_IsString(aud) ||
        strcmp(aud->valuestring, cfg->client) || !if_present(claims, "azp", cfg->client) ||
        !matches(claims, "nonce", flow->nonce) || now < 1735689600LL || exp <= now ||
        exp <= iat || iat < now - OIDC_TRANSACTION_S || iat > now + 60 ||
        (cJSON_GetObjectItemCaseSensitive(claims, "nbf") && (nbf < 0 || nbf > now)) ||
        !copy_text(out->subject, sizeof(out->subject), string(claims, "sub"), false)) {
        return false;
    }

    /* The display name never participates in authorization. The test flow
     * also reports valid identities with no matching group, without a login. */
    (void)copy_text(out->username, sizeof(out->username), string(claims, "preferred_username"), false);
    out->expires_at = exp < now + OIDC_LIFETIME_S ? exp : now + OIDC_LIFETIME_S;
    const cJSON *list = cJSON_GetObjectItemCaseSensitive(claims, "groups");
    if (list && !cJSON_IsArray(list)) {
        return false;
    }
    const cJSON *item;
    cJSON_ArrayForEach(item, list) {
        if (!cJSON_IsString(item)) {
            return false;
        }
    }
    out->role = cfg->owner[0] && contains(list, cfg->owner) ? OIDC_OWNER :
                cfg->viewer[0] && contains(list, cfg->viewer) ? OIDC_VIEWER : OIDC_DENIED;
    if (groups) {
        *groups = list ? cJSON_Duplicate(list, true) : cJSON_CreateArray();
        return *groups != NULL;
    }
    return true;
}

oidc_result_t oidc_verify(const oidc_config_t *cfg, const oidc_flow_t *flow, const char *jwt,
                          const cJSON *keys, int64_t now, oidc_identity_t *out, cJSON **groups)
{
    memset(out, 0, sizeof(*out));
    if (groups) {
        *groups = NULL;
    }
    const char *first = jwt ? strchr(jwt, '.') : NULL;
    const char *last = first ? strchr(first + 1, '.') : NULL;
    if (!last || last == first + 1 || first - jwt > 1024 || strlen(jwt) > OIDC_RESPONSE_MAX) {
        return OIDC_INVALID;
    }
    cJSON *header = decode_object(jwt, first - jwt);
    const char *kid = string(header, "kid");
    oidc_result_t result = OIDC_INVALID;
    if (kid && *kid && strlen(kid) <= 256 && matches(header, "alg", "RS256") &&
        if_present(header, "typ", "JWT") && !cJSON_GetObjectItemCaseSensitive(header, "crit") &&
        !cJSON_GetObjectItemCaseSensitive(header, "b64")) {
        /* Verify the original encoded segments. The key always comes from
         * discovery, never from URLs or key material in the token header. */
        result = signature(keys, kid, jwt, last);
    }
    cJSON_Delete(header);
    if (result == OIDC_VERIFIED) {
        cJSON *claims = decode_object(first + 1, last - first - 1);
        if (!claims || !identity(cfg, flow, claims, now, out, groups)) {
            result = OIDC_INVALID;
        }
        cJSON_Delete(claims);
    }
    return result;
}

static bool access_token_typ(const cJSON *header)
{
    /* RFC 9068 s2.1 + RFC 7515 s4.1.9: explicit typing prevents ID tokens
     * (typ: JWT) and logout tokens (typ: logout+jwt) from entering /mcp. */
    const char *typ = string(header, "typ");
    return typ && (!strcasecmp(typ, "at+jwt") || !strcasecmp(typ, "application/at+jwt"));
}

static bool audience_has(const cJSON *claims, const char *resource)
{
    const cJSON *aud = cJSON_GetObjectItemCaseSensitive(claims, "aud");
    if (cJSON_IsString(aud)) {
        return strcmp(aud->valuestring, resource) == 0;
    }
    if (!cJSON_IsArray(aud) || cJSON_GetArraySize(aud) == 0) {
        return false;
    }
    bool found = false;
    const cJSON *item;
    cJSON_ArrayForEach(item, aud) {
        if (!cJSON_IsString(item)) {
            return false;
        }
        if (strcmp(item->valuestring, resource) == 0) {
            found = true;
        }
    }
    return found;
}

static bool parse_scopes(const char *scope, uint8_t *bits, bool *has_read)
{
    *bits = 0;
    *has_read = false;
    if (!scope) {
        return true;
    }
    const char *p = scope;
    while (*p) {
        while (*p == ' ') {
            ++p;
        }
        if (!*p) {
            break;
        }
        const char *start = p;
        while (*p && *p != ' ') {
            if ((unsigned char)*p < 0x21 || (unsigned char)*p > 0x7e) {
                return false;
            }
            ++p;
        }
        const size_t n = (size_t)(p - start);
        if (n == sizeof(OIDC_MCP_SCOPE_READ) - 1 && !memcmp(start, OIDC_MCP_SCOPE_READ, n)) {
            *has_read = true;
        } else if (n == sizeof(OIDC_MCP_SCOPE_INPUT) - 1 &&
                   !memcmp(start, OIDC_MCP_SCOPE_INPUT, n)) {
            *bits |= OIDC_MCP_SCOPE_BIT_INPUT;
        } else if (n == sizeof(OIDC_MCP_SCOPE_POWER) - 1 &&
                   !memcmp(start, OIDC_MCP_SCOPE_POWER, n)) {
            *bits |= OIDC_MCP_SCOPE_BIT_POWER;
        }
    }
    return true;
}

static oidc_result_t access_claims(const oidc_config_t *cfg, const cJSON *claims, int64_t now,
                                   uint8_t *scopes_out)
{
    char resource[sizeof(cfg->origin) + sizeof(OIDC_MCP_PATH)];
    snprintf(resource, sizeof(resource), "%s%s", cfg->origin, OIDC_MCP_PATH);
    const int64_t exp = timestamp(claims, "exp");
    const cJSON *iat_item = cJSON_GetObjectItemCaseSensitive(claims, "iat");
    const int64_t iat = iat_item ? timestamp(claims, "iat") : 0;
    const cJSON *nbf_item = cJSON_GetObjectItemCaseSensitive(claims, "nbf");
    const int64_t nbf = nbf_item ? timestamp(claims, "nbf") : 0;
    char subject[256];
    if (!matches(claims, "iss", cfg->issuer) || !audience_has(claims, resource) ||
        now < 1735689600LL || exp <= now ||
        (iat_item && (iat < 0 || exp <= iat || iat > now + 60)) ||
        (nbf_item && (nbf < 0 || nbf > now)) ||
        !copy_text(subject, sizeof(subject), string(claims, "sub"), false)) {
        return OIDC_INVALID;
    }
    const cJSON *scope_item = cJSON_GetObjectItemCaseSensitive(claims, "scope");
    if (scope_item && !cJSON_IsString(scope_item)) {
        return OIDC_INVALID;
    }
    uint8_t bits = 0;
    bool has_read = false;
    if (!parse_scopes(scope_item ? scope_item->valuestring : NULL, &bits, &has_read)) {
        return OIDC_INVALID;
    }
    if (!has_read) {
        return OIDC_INSUFFICIENT_SCOPE;
    }
    if (scopes_out) {
        *scopes_out = bits;
    }
    return OIDC_VERIFIED;
}

oidc_result_t oidc_verify_access_token(const oidc_config_t *cfg, const char *jwt,
                                       const cJSON *keys, int64_t now, uint8_t *scopes_out)
{
    if (scopes_out) {
        *scopes_out = 0;
    }
    const char *first = jwt ? strchr(jwt, '.') : NULL;
    const char *last = first ? strchr(first + 1, '.') : NULL;
    if (!cfg || !last || last == first + 1 || first - jwt > 1024 ||
        strlen(jwt) > OIDC_TOKEN_MAX) {
        return OIDC_INVALID;
    }
    cJSON *header = decode_object(jwt, first - jwt);
    const char *kid = string(header, "kid");
    oidc_result_t result = OIDC_INVALID;
    if (kid && *kid && strlen(kid) <= 256 && matches(header, "alg", "RS256") &&
        access_token_typ(header) && !cJSON_GetObjectItemCaseSensitive(header, "crit") &&
        !cJSON_GetObjectItemCaseSensitive(header, "b64")) {
        result = signature(keys, kid, jwt, last);
    }
    cJSON_Delete(header);
    if (result == OIDC_VERIFIED) {
        cJSON *claims = decode_object(first + 1, last - first - 1);
        result = claims ? access_claims(cfg, claims, now, scopes_out) : OIDC_INVALID;
        cJSON_Delete(claims);
    }
    return result;
}
