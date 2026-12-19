/* Symbols the reference expects from libc or its RNG. None may be reached while verifying:
 * each one stops the script with a distinctive exit code instead of returning. */
#include <stddef.h>

_Noreturn void bench_trap(int code); /* provided by the Rust side: ckb exit syscall */

_Noreturn void abort(void) { bench_trap(100); }
int printf(const char *fmt, ...) { (void)fmt; bench_trap(101); }
int randombytes(unsigned char *x, unsigned long long xlen) { (void)x; (void)xlen; bench_trap(102); }
