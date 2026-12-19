/* Verify-only entry point over PQClean falcon-padded-{512,1024} "clean". This is
 * do_verify() + crypto_sign_verify() from PQClean's pqclean.c, copied so that the
 * key generation and signing code need not be compiled; the only changes are that the
 * header byte and the exact padded length are checked up front, and that
 * -DHTP_VARTIME picks the variable-time hash-to-point (all inputs are public when
 * verifying) where PQClean as shipped calls the constant-time one.
 * Build with -DLOGN=9|10 and -DNS=PQCLEAN_FALCONPADDED<n>_CLEAN. */
#include <stddef.h>
#include <stdint.h>
#include "api.h"
#include "inner.h"

#define CAT_(a, b) a##_##b
#define CAT(a, b) CAT_(a, b)
#define F(x) CAT(NS, x)
#define N (1u << LOGN)
#define NONCELEN 40

int bench_falcon_verify(const uint8_t *sig, size_t siglen, const uint8_t *m, size_t mlen, const uint8_t *pk) {
    union {
        uint8_t b[2 * N];
        uint64_t dummy_u64;
        fpr dummy_fpr;
    } tmp;
    uint16_t h[N], hm[N];
    int16_t s2[N];
    inner_shake256_context sc;
    const uint8_t *nonce, *sigbuf;
    size_t v, sigbuflen;

    if (siglen != F(CRYPTO_BYTES) || sig[0] != 0x30 + LOGN) {
        return -1;
    }
    nonce = sig + 1;
    sigbuf = sig + 1 + NONCELEN;
    sigbuflen = siglen - 1 - NONCELEN;

    if (pk[0] != 0x00 + LOGN) {
        return -1;
    }
    if (F(modq_decode)(h, LOGN, pk + 1, F(CRYPTO_PUBLICKEYBYTES) - 1) != F(CRYPTO_PUBLICKEYBYTES) - 1) {
        return -1;
    }
    F(to_ntt_monty)(h, LOGN);

    v = F(comp_decode)(s2, LOGN, sigbuf, sigbuflen);
    if (v == 0) {
        return -1;
    }
    while (v < sigbuflen) {
        if (sigbuf[v++] != 0) {
            return -1;
        }
    }

    inner_shake256_init(&sc);
    inner_shake256_inject(&sc, nonce, NONCELEN);
    inner_shake256_inject(&sc, m, mlen);
    inner_shake256_flip(&sc);
#ifdef HTP_VARTIME
    F(hash_to_point_vartime)(&sc, hm, LOGN);
#else
    F(hash_to_point_ct)(&sc, hm, LOGN, tmp.b);
#endif
    inner_shake256_ctx_release(&sc);

    if (!F(verify_raw)(hm, s2, h, LOGN, tmp.b)) {
        return -1;
    }
    return 0;
}
