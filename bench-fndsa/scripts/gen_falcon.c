/* Host-side vector maker, linked against PQClean falcon-padded-{512,1024} "clean"
 * (original round 3 Falcon, padded signature format). Prints only public material;
 * the secret key never leaves this process. Build with -DNS=PQCLEAN_FALCONPADDED512_CLEAN.
 * Usage: gen_falcon <message hex> */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "api.h"

#define CAT_(a, b) a##_##b
#define CAT(a, b) CAT_(a, b)
#define F(x) CAT(NS, x)

static void hex(const char *name, const unsigned char *b, size_t n) {
    printf("%s ", name);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc != 2) return 2;
    unsigned char msg[256], sk[F(CRYPTO_SECRETKEYBYTES)], pk[F(CRYPTO_PUBLICKEYBYTES)], sig[F(CRYPTO_BYTES)];
    size_t mlen = strlen(argv[1]) / 2, sig_len = 0;
    if (mlen > sizeof msg) return 2;
    for (size_t i = 0; i < mlen; i++) { unsigned v; sscanf(argv[1] + 2 * i, "%2x", &v); msg[i] = (unsigned char)v; }
    if (F(crypto_sign_keypair)(pk, sk) != 0) return 1;
    if (F(crypto_sign_signature)(sig, &sig_len, msg, mlen, sk) != 0) return 1;
    memset(sk, 0, sizeof sk);
    if (sig_len != sizeof sig) return 1;
    if (F(crypto_sign_verify)(sig, sig_len, msg, mlen, pk) != 0) return 1;
    hex("pubkey", pk, sizeof pk);
    hex("sig", sig, sig_len);
    return 0;
}
