/* Minimal freestanding stand-in: malloc/free/exit are defined in src/pqclean.rs. */
#ifndef BENCH_STDLIB_H
#define BENCH_STDLIB_H
#include <stddef.h>
void *malloc(size_t n);
void free(void *p);
_Noreturn void exit(int code);
#endif
