// Verification must be deterministic: if it ever asks for randomness, stop loudly.
#include <stdlib.h>
int randombytes(unsigned char *x, unsigned long long xlen) { (void)x; (void)xlen; abort(); }
