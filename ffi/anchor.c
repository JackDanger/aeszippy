/* FFI anchor shim: the competitor C crypto stacks (external/ submodules,
 * built unmodified) as measurement oracles for lockzippy's AES-256-CBC
 * decrypt/encrypt and the 7z SHA-256 password KDF (NumCyclesPower 19).
 *
 * One matched-settings entry per competitor; no competitor source is
 * patched. See study/confidence-audit-lockzippy.md.
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include <openssl/evp.h>

#include "mbedtls/aes.h"
#include "mbedtls/sha256.h"

/* Match build.rs's -DCBC=1 -DAES256=1 for external/tiny-AES-c/aes.c: the
 * AES_ctx struct layout must agree across translation units. */
#ifndef CBC
#define CBC 1
#endif
#ifndef AES256
#define AES256 1
#endif
#include "aes.h"

/* ── KDF: 7z SHA-256 record loop (salt || pw_utf16le || round u64le) ────────── */

/* Build one round record on the stack and feed it as a single update —
 * the C libraries' natural per-round idiom (mirrors the LZMA SDK loop). */
static int kdf_round(EVP_MD_CTX *ossl, mbedtls_sha256_context *mb, int use_ossl,
                     const unsigned char *pw, size_t pw_len,
                     const unsigned char *salt, size_t salt_len, uint64_t round) {
    unsigned char rec[16 + 64 + 8]; /* max salt 16, pw 32 u16 chars, ctr 8 */
    size_t len = 0;
    if (pw_len > 64 || salt_len > 16)
        return -1;
    memcpy(rec + len, salt, salt_len);
    len += salt_len;
    memcpy(rec + len, pw, pw_len);
    len += pw_len;
    for (int i = 0; i < 8; i++)
        rec[len + i] = (unsigned char)(round >> (8 * i));
    len += 8;
    if (use_ossl)
        return EVP_DigestUpdate(ossl, rec, len) == 1 ? 0 : -1;
    return mbedtls_sha256_update(mb, rec, len) == 0 ? 0 : -1;
}

int anchor_ossl_kdf(const unsigned char *pw, size_t pw_len,
                    const unsigned char *salt, size_t salt_len,
                    unsigned power, unsigned char out[32]) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    int rc = -1;
    if (!ctx || EVP_DigestInit_ex(ctx, EVP_sha256(), NULL) != 1)
        goto out;
    for (uint64_t r = 0; r < (1ULL << power); r++)
        if (kdf_round(ctx, NULL, 1, pw, pw_len, salt, salt_len, r) != 0)
            goto out;
    {
        unsigned olen = 32;
        rc = EVP_DigestFinal_ex(ctx, out, &olen) == 1 ? 0 : -1;
    }
out:
    EVP_MD_CTX_free(ctx);
    return rc;
}

int anchor_mbedtls_kdf(const unsigned char *pw, size_t pw_len,
                       const unsigned char *salt, size_t salt_len,
                       unsigned power, unsigned char out[32]) {
    mbedtls_sha256_context ctx;
    mbedtls_sha256_init(&ctx);
    int rc = mbedtls_sha256_starts(&ctx, 0) == 0 ? 0 : -1;
    if (rc == 0)
        for (uint64_t r = 0; r < (1ULL << power) && rc == 0; r++)
            rc = kdf_round(NULL, &ctx, 0, pw, pw_len, salt, salt_len, r);
    if (rc == 0)
        rc = mbedtls_sha256_finish(&ctx, out) == 0 ? 0 : -1;
    mbedtls_sha256_free(&ctx);
    return rc;
}

/* ── OpenSSL EVP AES-256-CBC (padding off; whole-buffer updates) ────────────── */

int anchor_ossl_cbc_dec(const unsigned char *ct, size_t ct_len,
                        const unsigned char key[32], const unsigned char iv[16],
                        unsigned char *pt) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, rc = -1;
    if (ctx && EVP_CipherInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv, 0) == 1 &&
        EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
        EVP_CipherUpdate(ctx, pt, &outl, ct, (int)ct_len) == 1)
        rc = (outl == (int)ct_len) ? 0 : -1;
    EVP_CIPHER_CTX_free(ctx);
    return rc;
}

int anchor_ossl_cbc_enc(const unsigned char *pt, size_t pt_len,
                        const unsigned char key[32], const unsigned char iv[16],
                        unsigned char *ct) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0, rc = -1;
    if (ctx && EVP_CipherInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv, 1) == 1 &&
        EVP_CIPHER_CTX_set_padding(ctx, 0) == 1 &&
        EVP_CipherUpdate(ctx, ct, &outl, pt, (int)pt_len) == 1)
        rc = (outl == (int)pt_len) ? 0 : -1;
    EVP_CIPHER_CTX_free(ctx);
    return rc;
}

/* ── mbedTLS AES-256-CBC (AES-CE hardware dispatch at runtime) ─────────────── */

int anchor_mbedtls_cbc_dec(const unsigned char *ct, size_t ct_len,
                           const unsigned char key[32], const unsigned char iv[16],
                           unsigned char *pt) {
    mbedtls_aes_context a;
    unsigned char ivc[16];
    mbedtls_aes_init(&a);
    memcpy(ivc, iv, 16);
    int rc = (mbedtls_aes_setkey_dec(&a, key, 256) == 0 &&
              mbedtls_aes_crypt_cbc(&a, MBEDTLS_AES_DECRYPT, ct_len, ivc, ct, pt) == 0)
                 ? 0
                 : -1;
    mbedtls_aes_free(&a);
    return rc;
}

int anchor_mbedtls_cbc_enc(const unsigned char *pt, size_t pt_len,
                           const unsigned char key[32], const unsigned char iv[16],
                           unsigned char *ct) {
    mbedtls_aes_context a;
    unsigned char ivc[16];
    mbedtls_aes_init(&a);
    memcpy(ivc, iv, 16);
    int rc = (mbedtls_aes_setkey_enc(&a, key, 256) == 0 &&
              mbedtls_aes_crypt_cbc(&a, MBEDTLS_AES_ENCRYPT, pt_len, ivc, pt, ct) == 0)
                 ? 0
                 : -1;
    mbedtls_aes_free(&a);
    return rc;
}

/* ── tiny-AES-c (software baseline; CBC buffer API works in place) ─────────── */

int anchor_tinyaes_cbc_dec(const unsigned char *ct, size_t ct_len,
                           const unsigned char key[32], const unsigned char iv[16],
                           unsigned char *pt) {
    struct AES_ctx ctx;
    AES_init_ctx(&ctx, key);
    memcpy(ctx.Iv, iv, 16);
    memcpy(pt, ct, ct_len);
    AES_CBC_decrypt_buffer(&ctx, pt, ct_len);
    return 0;
}

int anchor_tinyaes_cbc_enc(const unsigned char *pt, size_t pt_len,
                           const unsigned char key[32], const unsigned char iv[16],
                           unsigned char *ct) {
    struct AES_ctx ctx;
    AES_init_ctx(&ctx, key);
    memcpy(ctx.Iv, iv, 16);
    memcpy(ct, pt, pt_len);
    AES_CBC_encrypt_buffer(&ctx, ct, pt_len);
    return 0;
}
