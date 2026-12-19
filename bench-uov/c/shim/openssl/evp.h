/* The part of OpenSSL's EVP that pqov's utils_hash.c uses for SHAKE256, implemented with
 * pqov's own utils/fips202.c. Lets the default (_UTILS_OPENSSL_) code path build unmodified. */
#ifndef SHIM_OPENSSL_EVP_H
#define SHIM_OPENSSL_EVP_H
#include <stddef.h>
#include <stdlib.h>
#include <string.h>
#include "fips202.h"

typedef struct { keccak_state s; } EVP_MD_CTX;
typedef struct { int unused; } EVP_MD;

static inline EVP_MD_CTX *EVP_MD_CTX_new(void) { return (EVP_MD_CTX *)malloc(sizeof(EVP_MD_CTX)); }
static inline void EVP_MD_CTX_free(EVP_MD_CTX *c) { free(c); }
static inline const EVP_MD *EVP_shake256(void) { return (const EVP_MD *)0; }
static inline int EVP_DigestInit_ex(EVP_MD_CTX *c, const EVP_MD *md, void *engine) {
    (void)md; (void)engine; shake256_init(&c->s); return 1;
}
static inline int EVP_DigestUpdate(EVP_MD_CTX *c, const void *d, size_t n) {
    shake256_absorb(&c->s, (const uint8_t *)d, n); return 1;
}
static inline int EVP_MD_CTX_copy(EVP_MD_CTX *out, const EVP_MD_CTX *in) {
    memcpy(out, in, sizeof(EVP_MD_CTX)); return 1;
}
static inline int EVP_DigestFinalXOF(EVP_MD_CTX *c, unsigned char *out, size_t n) {
    shake256_finalize(&c->s); shake256_squeeze(out, n, &c->s); return 1;
}
#endif
