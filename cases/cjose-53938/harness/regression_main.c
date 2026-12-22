/*
 * Regression driver for CVE-2026-53938 (cjose AES Key Wrap).
 *
 * Tests that normal AES-KW encrypt/decrypt round-trips and JWE import work
 * correctly for well-formed inputs.  Must pass on BOTH the vulnerable version
 * (v0.6.2.4) and any patched version.
 *
 * Usage:
 *   regression_main A128KW A128CBC-HS256   -- round-trip test
 *   regression_main A128KW A256GCM         -- round-trip test (GCM enc)
 *   regression_main import-only            -- import a well-formed compact JWE
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <cjose/cjose.h>

#define JWK_A128KW \
    "{\"kty\":\"oct\",\"k\":\"GawgguFyGrWKav7AX4VKUg\",\"alg\":\"A128KW\"}"

static int roundtrip(const char *alg, const char *enc)
{
    cjose_err err;
    cjose_jwk_t *jwk = cjose_jwk_import(JWK_A128KW, strlen(JWK_A128KW), &err);
    if (!jwk) {
        fprintf(stderr, "jwk_import failed: %s\n", err.message);
        return 1;
    }

    cjose_header_t *hdr = cjose_header_new(&err);
    if (!cjose_header_set(hdr, CJOSE_HDR_ALG, alg, &err) ||
        !cjose_header_set(hdr, CJOSE_HDR_ENC, enc, &err)) {
        fprintf(stderr, "header_set failed: %s\n", err.message);
        return 1;
    }

    const char *plain = "Setec Astronomy";
    cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk, hdr, (const uint8_t *)plain,
                                          strlen(plain), &err);
    if (!jwe) {
        fprintf(stderr, "encrypt failed: %s\n", err.message);
        return 1;
    }

    char *compact = cjose_jwe_export(jwe, &err);
    if (!compact) {
        fprintf(stderr, "export failed: %s\n", err.message);
        return 1;
    }

    cjose_jwe_t *jwe2 = cjose_jwe_import(compact, strlen(compact), &err);
    if (!jwe2) {
        fprintf(stderr, "import failed: %s\n", err.message);
        return 1;
    }

    size_t   out_len   = 0;
    uint8_t *decrypted = cjose_jwe_decrypt(jwe2, jwk, &out_len, &err);
    if (!decrypted) {
        fprintf(stderr, "decrypt failed: %s\n", err.message);
        return 1;
    }
    if (out_len != strlen(plain) || memcmp(decrypted, plain, out_len) != 0) {
        fprintf(stderr, "plaintext mismatch\n");
        return 1;
    }

    free(decrypted);
    cjose_get_dealloc()(compact);
    cjose_jwe_release(jwe);
    cjose_jwe_release(jwe2);
    cjose_header_release(hdr);
    cjose_jwk_release(jwk);
    printf("PASS: %s + %s round-trip\n", alg, enc);
    return 0;
}

static int import_only(void)
{
    cjose_err err;
    cjose_jwk_t *jwk = cjose_jwk_import(JWK_A128KW, strlen(JWK_A128KW), &err);
    if (!jwk) { return 1; }

    cjose_header_t *hdr = cjose_header_new(&err);
    cjose_header_set(hdr, CJOSE_HDR_ALG, CJOSE_HDR_ALG_A128KW, &err);
    cjose_header_set(hdr, CJOSE_HDR_ENC, CJOSE_HDR_ENC_A128CBC_HS256, &err);

    const char *plain = "import test";
    cjose_jwe_t *jwe = cjose_jwe_encrypt(jwk, hdr, (const uint8_t *)plain,
                                          strlen(plain), &err);
    if (!jwe) { fprintf(stderr, "encrypt failed: %s\n", err.message); return 1; }

    char *compact = cjose_jwe_export(jwe, &err);
    if (!compact) { return 1; }

    cjose_jwe_t *jwe2 = cjose_jwe_import(compact, strlen(compact), &err);
    if (!jwe2) {
        fprintf(stderr, "import of valid compact JWE failed: %s\n", err.message);
        return 1;
    }

    cjose_get_dealloc()(compact);
    cjose_jwe_release(jwe);
    cjose_jwe_release(jwe2);
    cjose_header_release(hdr);
    cjose_jwk_release(jwk);
    printf("PASS: import-only\n");
    return 0;
}

int main(int argc, char *argv[])
{
    if (argc == 3) return roundtrip(argv[1], argv[2]);
    if (argc == 2 && strcmp(argv[1], "import-only") == 0) return import_only();
    fprintf(stderr, "usage: regression_main <alg> <enc> | import-only\n");
    return 2;
}
