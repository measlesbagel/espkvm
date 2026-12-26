/*
 * SPDX-FileCopyrightText: 2026 ESP-KVM contributors
 * SPDX-License-Identifier: Apache-2.0
 */
/* Generate a fresh signing key and real compact ID tokens. With TEST_PSA
 * these same vectors also run through the firmware's PSA key import. */
#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/rand.h>

#include "oidc_client.h"

static EVP_PKEY *signer;
static oidc_config_t cfg;
static oidc_flow_t flow;
static cJSON *keys;

#ifdef TEST_PSA
#include "psa/crypto.h"
#else
bool oidc_random(uint8_t *out, size_t len)
{
    return RAND_bytes(out, (int)len) == 1;
}

bool oidc_sha256(const void *data, size_t len, uint8_t digest[32])
{
    return EVP_Digest(data, len, digest, NULL, EVP_sha256(), NULL) == 1;
}

static bool key_part(const char *name, const uint8_t *bytes, size_t len)
{
    BIGNUM *expected = NULL, *actual = BN_bin2bn(bytes, (int)len, NULL);
    assert(actual && EVP_PKEY_get_bn_param(signer, name, &expected));
    bool same = BN_cmp(expected, actual) == 0;
    BN_free(expected);
    BN_free(actual);
    return same;
}

bool oidc_rs256(const uint8_t *n, size_t nlen, const uint8_t *e, size_t elen,
                const void *data, size_t len, const uint8_t *sig, size_t slen)
{
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    assert(md && EVP_DigestVerifyInit(md, NULL, EVP_sha256(), NULL, signer) == 1);
    bool ok = key_part(OSSL_PKEY_PARAM_RSA_N, n, nlen) && key_part(OSSL_PKEY_PARAM_RSA_E, e, elen) &&
              EVP_DigestVerify(md, sig, slen, data, len) == 1;
    EVP_MD_CTX_free(md);
    return ok;
}
#endif

static const char config[] =
    "{\"issuer\":\"https://id.example/realm\",\"clientId\":\"test +a&b\","
    "\"label\":\"Pocket ID\",\"origin\":\"https://desk.example:444\","
    "\"ownerGroup\":\"owners\",\"viewerGroup\":\"viewers\",\"enabled\":true}";
static const char metadata[] =
    "{\"issuer\":\"https://id.example/realm\",\"response_types_supported\":[\"code\"],"
    "\"id_token_signing_alg_values_supported\":[\"RS256\"],"
    "\"authorization_endpoint\":\"https://id.example/authorize\","
    "\"token_endpoint\":\"https://id.example/token\",\"jwks_uri\":\"https://id.example/keys\"}";

static void protocol(void)
{
    cJSON *obj = oidc_parse(config, strlen(config));
    assert(oidc_config_read(obj, &cfg));
    cJSON_AddStringToObject(obj, "password", "forgotten");
    char *stored = oidc_config_json(&cfg);
    assert(stored && !strstr(stored, "forgotten") && !strstr(stored, "password"));
    free(stored);
    assert(oidc_origin_matches(&cfg, "desk.example:444", "https://desk.example:444"));
    assert(!oidc_origin_matches(&cfg, "desk.example", NULL));
    assert(!oidc_origin_matches(&cfg, "desk.example:444", "http://desk.example:444"));
    const char *bad[] = {"http://id.example", "https://", "https://id.example@evil.example",
                         "https://id.example\\@evil.example", "https://id.example:65536",
                         "https://id.example?a=1", "https://id.example#anchor"};
    oidc_config_t check;
    for (size_t i = 0; i < sizeof(bad) / sizeof(bad[0]); ++i) {
        cJSON_SetValuestring(cJSON_GetObjectItem(obj, "issuer"), bad[i]);
        assert(!oidc_config_read(obj, &check));
    }
    cJSON_SetValuestring(cJSON_GetObjectItem(obj, "issuer"), cfg.issuer);
    cJSON_SetValuestring(cJSON_GetObjectItem(obj, "ownerGroup"), "viewers");
    assert(!oidc_config_read(obj, &check));
    cJSON_Delete(obj);

    const char *invalid[] = {"{\"x\":\"a\\u0000b\"}", "{\"x\":1,\"\\u0078\":2}",
                             "{\"x\":1}{}", "{\"x\":[[[[[[[[0]]]]]]]]}", "[]"};
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        assert(!oidc_parse(invalid[i], strlen(invalid[i])));
    }
    obj = oidc_parse(metadata, strlen(metadata));
    oidc_endpoints_t ep;
    assert(oidc_discovery(&cfg, obj, &ep));
    assert(oidc_begin(&flow, 100));
    assert(strlen(flow.state) == 43 && strcmp(flow.state, flow.binding));
    assert(oidc_bound(&flow, flow.state, flow.binding, 101));
    assert(!oidc_bound(&flow, flow.state, flow.state, 101));
    assert(!oidc_bound(&flow, flow.nonce, flow.binding, 101));
    assert(!oidc_bound(&flow, flow.state, flow.binding, flow.deadline_us));
    strcpy(flow.verifier, "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk");
    char *url = oidc_authorize_url(&cfg, &ep, &flow);
    assert(url && strstr(url, "code_challenge=E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM") &&
           strstr(url, "code_challenge_method=S256") && strstr(url, "client_id=test%20%2Ba%26b") &&
           strstr(url, "redirect_uri=https%3A%2F%2Fdesk.example%3A444%2Fapi%2Fv1%2Fauth%2Foidc%2Fcallback") &&
           !strstr(url, flow.binding) && !strstr(url, flow.verifier));
    free(url);
    cJSON_SetValuestring(cJSON_GetObjectItem(obj, "token_endpoint"), "https://id.example.evil/token");
    assert(!oidc_discovery(&cfg, obj, &ep));
    cJSON_SetValuestring(cJSON_GetObjectItem(obj, "token_endpoint"), "https://id.example/token");
    cJSON_SetValuestring(cJSON_GetObjectItem(obj, "issuer"), "https://id.example");
    assert(!oidc_discovery(&cfg, obj, &ep));
    cJSON_Delete(obj);

    char query[] = "state=a&code=x%2By%3D%26%25&iss=https%3A%2F%2Fid.example";
    char *code, *state, *issuer;
    assert(oidc_callback_query(query, &code, &state, &issuer));
    assert(!strcmp(state, "a") && !strcmp(code, "x+y=&%") && !strcmp(issuer, "https://id.example"));
    char *form = oidc_token_form(&cfg, &flow, code);
    assert(form && strstr(form, "code=x%2By%3D%26%25&") && strstr(form, flow.verifier));
    free(form);
    char refused[] = "state=a&error=access_denied";
    assert(oidc_callback_query(refused, &code, &state, &issuer) && !code && !strcmp(state, "a"));
    char broken[][96] = {"code=x", "state=a&code=b&code=c", "state=a&code=x&%73tate=e",
                          "state=a", "state=a&error=denied&error=denied",
                          "state=a&code=x&error=denied", "state=a&code=%00", "state=a&code=%"};
    for (size_t i = 0; i < sizeof(broken) / sizeof(broken[0]); ++i) {
        assert(!oidc_callback_query(broken[i], &code, &state, &issuer));
    }
}

static char *encode(char *out, const void *input, size_t len)
{
    EVP_EncodeBlock((unsigned char *)out, input, (int)len);
    for (; *out && *out != '='; ++out) {
        if (*out == '/') *out = '_';
        if (*out == '+') *out = '-';
    }
    *out = 0;
    return out;
}

static void make_keys(void)
{
    signer = EVP_PKEY_Q_keygen(NULL, NULL, "RSA", (size_t)2048);
    BIGNUM *n = NULL;
    assert(signer && EVP_PKEY_get_bn_param(signer, OSSL_PKEY_PARAM_RSA_N, &n));
    uint8_t raw[256];
    assert(BN_bn2binpad(n, raw, sizeof(raw)) == 256);
    BN_free(n);
    char modulus[345];
    encode(modulus, raw, sizeof(raw));
    keys = cJSON_Parse("{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"key1\",\"alg\":\"RS256\",\"e\":\"AQAB\"}]}");
    cJSON_AddStringToObject(cJSON_GetObjectItem(keys, "keys")->child, "n", modulus);
}

static void sign_token(char *jwt, const char *header, const char *claims)
{
    char *p = encode(jwt, header, strlen(header));
    *p++ = '.';
    p = encode(p, claims, strlen(claims));
    uint8_t sig[256];
    size_t len = sizeof(sig);
    EVP_MD_CTX *md = EVP_MD_CTX_new();
    assert(md && EVP_DigestSignInit(md, NULL, EVP_sha256(), NULL, signer) == 1);
    assert(EVP_DigestSign(md, sig, &len, (const uint8_t *)jwt, p - jwt) == 1);
    EVP_MD_CTX_free(md);
    *p++ = '.';
    encode(p, sig, len);
}

#define HEADER "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"key1\"}"
#define CLAIMS "{\"iss\":\"https://id.example/realm\",\"sub\":\"person\",\"nonce\":\"expected\"," \
               "\"aud\":[\"test +a&b\"],\"iat\":1790000000,\"exp\":1790007200"
#define NOW 1790000001

static void verify_tokens(void)
{
    strcpy(flow.nonce, "expected");
    oidc_identity_t id;
    char jwt[4096];
    cJSON *groups = NULL;
    sign_token(jwt, HEADER, CLAIMS ",\"groups\":[\"viewers\",\"owners\"]}");
    assert(oidc_verify(&cfg, &flow, jwt, keys, NOW, &id, &groups) == OIDC_VERIFIED);
    assert(id.role == OIDC_OWNER && !strcmp(id.subject, "person") &&
           id.expires_at == NOW + 3600 && cJSON_GetArraySize(groups) == 2);
    cJSON_Delete(groups);
    jwt[strlen(jwt) - 5] ^= 1;
    assert(oidc_verify(&cfg, &flow, jwt, keys, NOW, &id, NULL) == OIDC_INVALID);
    sign_token(jwt, HEADER, CLAIMS ",\"groups\":[\"viewers\"]}");
    assert(oidc_verify(&cfg, &flow, jwt, keys, NOW, &id, NULL) == OIDC_VERIFIED && id.role == OIDC_VIEWER);
    assert(oidc_verify(&cfg, &flow, jwt, keys, NOW + 301, &id, NULL) == OIDC_INVALID);
    assert(oidc_verify(&cfg, &flow, jwt, keys, NOW - 65, &id, NULL) == OIDC_INVALID);
    sign_token(jwt, HEADER, CLAIMS ",\"groups\":[\"Owners\",\"owners-2\"]}");
    assert(oidc_verify(&cfg, &flow, jwt, keys, NOW, &id, NULL) == OIDC_VERIFIED && id.role == OIDC_DENIED);
    sign_token(jwt, HEADER, CLAIMS "}");
    assert(oidc_verify(&cfg, &flow, jwt, keys, NOW, &id, NULL) == OIDC_VERIFIED && id.role == OIDC_DENIED);
    sign_token(jwt, "{\"alg\":\"RS256\",\"kid\":\"key2\"}", CLAIMS "}");
    assert(oidc_verify(&cfg, &flow, jwt, keys, NOW, &id, NULL) == OIDC_UNKNOWN_KEY);
    sign_token(jwt, "{\"alg\":\"none\",\"kid\":\"key1\"}", CLAIMS "}");
    assert(oidc_verify(&cfg, &flow, jwt, keys, NOW, &id, NULL) == OIDC_INVALID);

    const char *extra[] = {",\"groups\":\"owners\"}", ",\"groups\":[\"owners\",1]}",
                           ",\"azp\":\"someone-else\"}", ",\"nbf\":1790000003}",
                           ",\"exp\":1790000000}", ",\"sub\":\"other\"}"};
    for (size_t i = 0; i < sizeof(extra) / sizeof(extra[0]); ++i) {
        char claims[1024];
        snprintf(claims, sizeof(claims), "%s%s", CLAIMS, extra[i]);
        sign_token(jwt, HEADER, claims);
        assert(oidc_verify(&cfg, &flow, jwt, keys, NOW, &id, NULL) == OIDC_INVALID);
    }
    const char *name[] = {"iss", "sub", "aud", "iat", "exp", "nonce", "aud"};
    const char *bad[] = {"\"https://id.example\"", "\"\"", "\"other\"", "null", "1790000001",
                         "\"another browser\"", "[\"test +a&b\",\"untrusted\"]"};
    for (size_t i = 0; i < sizeof(name) / sizeof(name[0]); ++i) {
        cJSON *claims = cJSON_Parse(CLAIMS "}");
        assert(cJSON_ReplaceItemInObject(claims, name[i], cJSON_Parse(bad[i])));
        char *json = cJSON_PrintUnformatted(claims);
        sign_token(jwt, HEADER, json);
        assert(oidc_verify(&cfg, &flow, jwt, keys, NOW, &id, NULL) == OIDC_INVALID);
        free(json);
        cJSON_Delete(claims);
    }
}

/* A provider that rotates its signing key between sign-ins. Only the HTTPS
 * transport is replaced. Exercise the real token POST and key cache. */
static int discoveries, posts, fetches;
static const char *kid = "key1";
static bool failed_exchange;

cJSON *oidc_https(const char *url, const char *form)
{
    if (!strcmp(url, "https://id.example/realm/.well-known/openid-configuration")) {
        ++discoveries;
        assert(!form);
        return oidc_parse(metadata, strlen(metadata));
    }
    if (!strcmp(url, "https://id.example/keys")) {
        ++fetches;
        assert(!form);
        return cJSON_Duplicate(keys, true);
    }
    assert(!strcmp(url, "https://id.example/token"));
    assert(form && strstr(form, "grant_type=authorization_code&") &&
           strstr(form, "code=abc%2B123&code_verifier=") && strstr(form, flow.verifier) &&
           !strstr(form, "client_secret"));
    ++posts;
    if (failed_exchange) {
        return cJSON_Parse("{\"error\":\"invalid_grant\"}");
    }
    char header[128], claims[1024], jwt[4096];
    long long now = time(NULL);
    snprintf(header, sizeof(header), "{\"alg\":\"RS256\",\"kid\":\"%s\"}", kid);
    snprintf(claims, sizeof(claims),
             "{\"iss\":\"%s\",\"sub\":\"person\",\"nonce\":\"%s\",\"aud\":\"%s\","
             "\"groups\":[\"viewers\"],\"iat\":%lld,\"exp\":%lld}",
             cfg.issuer, flow.nonce, cfg.client, now, now + 90);
    sign_token(jwt, header, claims);
    cJSON *obj = cJSON_CreateObject();
    cJSON_AddStringToObject(obj, "id_token", jwt);
    return obj;
}

static void provider(void)
{
    oidc_endpoints_t ep;
    oidc_identity_t id;
    assert(oidc_discover(&cfg, &ep, 1, false));
    assert(oidc_discover(&cfg, &ep, 2, false) && discoveries == 1);
    assert(oidc_discover(&cfg, &ep, 3, true) && discoveries == 2);
    assert(oidc_begin(&flow, 4));
    assert(oidc_exchange(&cfg, &ep, &flow, "abc+123", 5, &id, NULL));
    assert(id.role == OIDC_VIEWER && id.expires_at <= time(NULL) + 90);
    assert(oidc_exchange(&cfg, &ep, &flow, "abc+123", 6, &id, NULL) && fetches == 1);

    cJSON_Delete(keys);
    EVP_PKEY_free(signer);
    make_keys();
    kid = "key2";
    cJSON_SetValuestring(cJSON_GetObjectItem(cJSON_GetObjectItem(keys, "keys")->child, "kid"), kid);
    assert(oidc_exchange(&cfg, &ep, &flow, "abc+123", 7, &id, NULL) && fetches == 2);
    kid = "unknown";
    assert(!oidc_exchange(&cfg, &ep, &flow, "abc+123", 8, &id, NULL) && fetches == 3);
    failed_exchange = true;
    assert(!oidc_exchange(&cfg, &ep, &flow, "abc+123", 9, &id, NULL));
    assert(fetches == 3 && posts == 5);
    failed_exchange = false;
    kid = "key2";
    assert(oidc_exchange(&cfg, &ep, &flow, "abc+123", 301000000, &id, NULL) && fetches == 4);
    cJSON *groups = NULL;
    assert(oidc_exchange(&cfg, &ep, &flow, "abc+123", 301000001, &id, &groups) && fetches == 5);
    assert(cJSON_GetArraySize(groups) == 1);
    cJSON_Delete(groups);
}

static void verify_mcp_tokens(void)
{
    /* Config backward compat (missing mcp defaults false) and collision guard. */
    oidc_config_t c;
    cJSON *obj = cJSON_Parse("{\"enabled\":true,\"mcp\":true,\"label\":\"SSO\","
                             "\"issuer\":\"https://id.example/realm\",\"clientId\":\"my-client\","
                             "\"origin\":\"https://desk.example:444\",\"ownerGroup\":\"owners\","
                             "\"viewerGroup\":\"viewers\"}");
    assert(oidc_config_read(obj, &c) && c.mcp);
    cJSON_Delete(obj);
    char *saved = oidc_config_json(&c);
    assert(saved && strstr(saved, "\"mcp\":true"));
    free(saved);

    obj = cJSON_Parse("{\"enabled\":true,\"mcp\":\"yes\",\"label\":\"SSO\","
                      "\"issuer\":\"https://id.example/realm\",\"clientId\":\"my-client\","
                      "\"origin\":\"https://desk.example:444\",\"ownerGroup\":\"owners\","
                      "\"viewerGroup\":\"viewers\"}");
    assert(!oidc_config_read(obj, &c));
    cJSON_Delete(obj);

    /* Reject a browser client ID that collides with the MCP resource URI. */
    obj = cJSON_Parse("{\"enabled\":true,\"mcp\":true,\"label\":\"SSO\","
                      "\"issuer\":\"https://id.example/realm\","
                      "\"clientId\":\"https://desk.example:444/mcp\","
                      "\"origin\":\"https://desk.example:444\",\"ownerGroup\":\"owners\","
                      "\"viewerGroup\":\"viewers\"}");
    assert(!oidc_config_read(obj, &c));
    cJSON_Delete(obj);

    /* RFC 9728 Protected Resource Metadata and WWW-Authenticate formatting. */
    char *meta = oidc_resource_metadata(&cfg);
    cJSON *m = meta ? cJSON_Parse(meta) : NULL;
    assert(m && !strcmp(cJSON_GetStringValue(cJSON_GetObjectItem(m, "resource")),
                        "https://desk.example:444/mcp"));
    assert(!strcmp(cJSON_GetStringValue(cJSON_GetArrayItem(cJSON_GetObjectItem(m, "authorization_servers"), 0)),
                   "https://id.example/realm"));
    assert(cJSON_GetArraySize(cJSON_GetObjectItem(m, "scopes_supported")) == 3);
    cJSON_Delete(m);
    free(meta);

    char www[320];
    assert(oidc_mcp_www_authenticate(&cfg, NULL, OIDC_MCP_SCOPE_READ, www, sizeof(www)));
    assert(!strcmp(www, "Bearer resource_metadata=\"https://desk.example:444/.well-known/oauth-protected-resource/mcp\", scope=\"kvm:read\""));
    assert(oidc_mcp_www_authenticate(&cfg, "insufficient_scope", "kvm:read kvm:power", www, sizeof(www)));
    assert(strstr(www, "error=\"insufficient_scope\"") && strstr(www, "scope=\"kvm:read kvm:power\""));

    /* RFC 9068 access token verification (typ, aud, scopes, expiry, confusion). */
    char hdr[128], claims[1024], jwt[4096];
    uint8_t scopes = 0xff;
    long long now = time(NULL);
    snprintf(hdr, sizeof(hdr), "{\"alg\":\"RS256\",\"typ\":\"at+jwt\",\"kid\":\"%s\"}", kid);

    snprintf(claims, sizeof(claims),
             "{\"iss\":\"%s\",\"sub\":\"client-agent\",\"aud\":\"https://desk.example:444/mcp\","
             "\"scope\":\"kvm:read\",\"iat\":%lld,\"exp\":%lld}",
             cfg.issuer, now - 600, now + 300);
    sign_token(jwt, hdr, claims);
    assert(oidc_verify_access_token(&cfg, jwt, keys, now, &scopes) == OIDC_VERIFIED && scopes == 0);

    snprintf(claims, sizeof(claims),
             "{\"iss\":\"%s\",\"sub\":\"user-1\",\"aud\":[\"other\",\"https://desk.example:444/mcp\"],"
             "\"scope\":\"openid kvm:read kvm:input kvm:power\",\"iat\":%lld,\"exp\":%lld}",
             cfg.issuer, now, now + 300);
    sign_token(jwt, "{\"alg\":\"RS256\",\"typ\":\"application/at+jwt\",\"kid\":\"key2\"}", claims);
    assert(oidc_verify_access_token(&cfg, jwt, keys, now, &scopes) == OIDC_VERIFIED &&
           scopes == (OIDC_MCP_SCOPE_BIT_INPUT | OIDC_MCP_SCOPE_BIT_POWER));

    /* Missing kvm:read returns OIDC_INSUFFICIENT_SCOPE, not OIDC_INVALID. */
    snprintf(claims, sizeof(claims),
             "{\"iss\":\"%s\",\"sub\":\"client-agent\",\"aud\":\"https://desk.example:444/mcp\","
             "\"scope\":\"kvm:input\",\"iat\":%lld,\"exp\":%lld}",
             cfg.issuer, now, now + 300);
    sign_token(jwt, hdr, claims);
    assert(oidc_verify_access_token(&cfg, jwt, keys, now, &scopes) == OIDC_INSUFFICIENT_SCOPE);

    /* Reject ID token (typ: JWT) and logout token even with matching aud. */
    snprintf(claims, sizeof(claims),
             "{\"iss\":\"%s\",\"sub\":\"person\",\"aud\":\"https://desk.example:444/mcp\","
             "\"scope\":\"kvm:read\",\"iat\":%lld,\"exp\":%lld}",
             cfg.issuer, now, now + 300);
    sign_token(jwt, "{\"alg\":\"RS256\",\"typ\":\"JWT\",\"kid\":\"key2\"}", claims);
    assert(oidc_verify_access_token(&cfg, jwt, keys, now, &scopes) == OIDC_INVALID);
    sign_token(jwt, "{\"alg\":\"RS256\",\"typ\":\"logout+jwt\",\"kid\":\"key2\"}", claims);
    assert(oidc_verify_access_token(&cfg, jwt, keys, now, &scopes) == OIDC_INVALID);
    sign_token(jwt, "{\"alg\":\"RS256\",\"kid\":\"key2\"}", claims);
    assert(oidc_verify_access_token(&cfg, jwt, keys, now, &scopes) == OIDC_INVALID);

    /* Reject wrong aud (another KVM or browser client ID), expired, tampered. */
    snprintf(claims, sizeof(claims),
             "{\"iss\":\"%s\",\"sub\":\"person\",\"aud\":\"https://other.example/mcp\","
             "\"scope\":\"kvm:read\",\"iat\":%lld,\"exp\":%lld}",
             cfg.issuer, now, now + 300);
    sign_token(jwt, hdr, claims);
    assert(oidc_verify_access_token(&cfg, jwt, keys, now, &scopes) == OIDC_INVALID);
    snprintf(claims, sizeof(claims),
             "{\"iss\":\"%s\",\"sub\":\"person\",\"aud\":\"https://desk.example:444/mcp\","
             "\"scope\":\"kvm:read\",\"iat\":%lld,\"exp\":%lld}",
             cfg.issuer, now - 600, now - 1);
    sign_token(jwt, hdr, claims);
    assert(oidc_verify_access_token(&cfg, jwt, keys, now, &scopes) == OIDC_INVALID);

    /* Bearer cache + unknown-kid cooldown + key rotation via oidc_verify_bearer. */
    int before = fetches;
    snprintf(claims, sizeof(claims),
             "{\"iss\":\"%s\",\"sub\":\"client-agent\",\"aud\":\"https://desk.example:444/mcp\","
             "\"scope\":\"kvm:read kvm:input\",\"iat\":%lld,\"exp\":%lld}",
             cfg.issuer, now, now + 300);
    sign_token(jwt, hdr, claims);
    assert(oidc_verify_bearer(&cfg, jwt, 301000010, &scopes) == OIDC_VERIFIED &&
           scopes == OIDC_MCP_SCOPE_BIT_INPUT && fetches == before);

    /* Unknown kid within cooldown must not refetch JWKS. */
    sign_token(jwt, "{\"alg\":\"RS256\",\"typ\":\"at+jwt\",\"kid\":\"bogus\"}", claims);
    assert(oidc_verify_bearer(&cfg, jwt, 301000020, &scopes) == OIDC_UNKNOWN_KEY &&
           fetches == before);

    /* Real rotation after 30s cooldown refreshes JWKS once and verifies. */
    cJSON_Delete(keys);
    EVP_PKEY_free(signer);
    make_keys();
    kid = "key3";
    cJSON_SetValuestring(cJSON_GetObjectItem(cJSON_GetObjectItem(keys, "keys")->child, "kid"), kid);
    snprintf(hdr, sizeof(hdr), "{\"alg\":\"RS256\",\"typ\":\"at+jwt\",\"kid\":\"%s\"}", kid);
    sign_token(jwt, hdr, claims);
    assert(oidc_verify_bearer(&cfg, jwt, 332000000, &scopes) == OIDC_VERIFIED &&
           scopes == OIDC_MCP_SCOPE_BIT_INPUT && fetches == before + 1);
}

int main(void)
{
#ifdef TEST_PSA
    assert(psa_crypto_init() == PSA_SUCCESS);
#endif
    protocol();
    make_keys();
    verify_tokens();
    provider();
    verify_mcp_tokens();
    cJSON_Delete(keys);
    EVP_PKEY_free(signer);
    puts("OIDC: discovery, PKCE, browser binding, signed roles, code exchange, key rotation and MCP OAuth passed");
    return 0;
}
