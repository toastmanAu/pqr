// Host-side sanity check: the reference verifier must accept the vector and reject every
// single-bit flip of the signature. Usage: host_check <pk hex> <msg hex> <sig hex>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

// The reference renames its API per variant and build type (include/sqisign_namespace.h).
#define sqisign_verify sqisign_lvl1_ref_sqisign_verify
int sqisign_verify(const unsigned char *m, unsigned long long mlen, const unsigned char *sig,
                   unsigned long long siglen, const unsigned char *pk);

static size_t unhex(const char *s, unsigned char *out)
{
    size_t n = strlen(s) / 2;
    for (size_t i = 0; i < n; i++) {
        unsigned v;
        sscanf(s + 2 * i, "%2x", &v);
        out[i] = (unsigned char)v;
    }
    return n;
}

int main(int argc, char **argv)
{
    if (argc != 4)
        return 2;
    unsigned char pk[256], msg[4096], sig[512];
    size_t pklen = unhex(argv[1], pk), mlen = unhex(argv[2], msg), siglen = unhex(argv[3], sig);
    int ok = sqisign_verify(msg, mlen, sig, siglen, pk);
    printf("pk_bytes=%zu sig_bytes=%zu valid_ret=%d\n", pklen, siglen, ok);
    int accepted = 0;
    for (size_t bit = 0; bit < siglen * 8; bit++) {
        sig[bit / 8] ^= (unsigned char)(1u << (bit % 8));
        if (sqisign_verify(msg, mlen, sig, siglen, pk) == 0) {
            accepted++;
            printf("ACCEPTED flipped bit %zu (byte %zu)\n", bit, bit / 8);
        }
        sig[bit / 8] ^= (unsigned char)(1u << (bit % 8));
    }
    printf("flips_tested=%zu flips_accepted=%d\n", siglen * 8, accepted);
    return (ok == 0 && accepted == 0) ? 0 : 1;
}
