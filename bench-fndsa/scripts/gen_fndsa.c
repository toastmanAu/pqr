/* Host-side vector maker, linked against c-fn-dsa (Thomas Pornin's C implementation).
 * Makes a key pair in memory, signs MESSAGE as FN-DSA (raw message, empty context),
 * checks the signature with the same library, and prints only public material.
 * The signing key never leaves this process. Usage: gen_fndsa <logn> <message hex> */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "fndsa.h"

static void hex(const char *name, const unsigned char *b, size_t n) {
    printf("%s ", name);
    for (size_t i = 0; i < n; i++) printf("%02x", b[i]);
    printf("\n");
}

int main(int argc, char **argv) {
    if (argc != 3) return 2;
    unsigned logn = (unsigned)atoi(argv[1]);
    unsigned char msg[256], sk[FNDSA_SIGN_KEY_SIZE(10)], vk[FNDSA_VRFY_KEY_SIZE(10)], sig[FNDSA_SIGNATURE_SIZE(10)];
    size_t mlen = strlen(argv[2]) / 2;
    if (mlen > sizeof msg) return 2;
    for (size_t i = 0; i < mlen; i++) { unsigned v; sscanf(argv[2] + 2 * i, "%2x", &v); msg[i] = (unsigned char)v; }
    if (!fndsa_keygen(logn, sk, vk)) return 1;
    size_t sk_len = FNDSA_SIGN_KEY_SIZE(logn), vk_len = FNDSA_VRFY_KEY_SIZE(logn);
    size_t sig_len = fndsa_sign(sk, sk_len, NULL, 0, FNDSA_HASH_ID_RAW, msg, mlen, sig, sizeof sig);
    memset(sk, 0, sizeof sk);
    if (sig_len != FNDSA_SIGNATURE_SIZE(logn)) return 1;
    if (!fndsa_verify(sig, sig_len, vk, vk_len, NULL, 0, FNDSA_HASH_ID_RAW, msg, mlen)) return 1;
    hex("pubkey", vk, vk_len);
    hex("sig", sig, sig_len);
    return 0;
}
