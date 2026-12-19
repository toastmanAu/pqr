/* Entry point called from Rust, and the one symbol pqov needs that verification never uses. */
#include <stddef.h>
#include "params.h"
#include "api.h"
#include "utils_randombytes.h"

/* Only key generation and signing call this. Trap instead of returning fake randomness. */
void randombytes(unsigned char *x, unsigned long long xlen) { (void)x; (void)xlen; __builtin_trap(); }

const unsigned long uov_bench_pk_bytes = CRYPTO_PUBLICKEYBYTES;
const unsigned long uov_bench_sig_bytes = CRYPTO_BYTES;

/* pqov's NIST-API verify: 0 = accepted, -1 = rejected. */
int uov_bench_verify(const unsigned char *sig, size_t siglen, const unsigned char *m, size_t mlen,
                     const unsigned char *pk) {
    return crypto_sign_verify(sig, siglen, m, mlen, pk);
}
