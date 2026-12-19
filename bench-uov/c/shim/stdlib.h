/* Freestanding stand-in: malloc and free are exported by src/main.rs (ckb-std allocator). */
#ifndef SHIM_STDLIB_H
#define SHIM_STDLIB_H
#include <stddef.h>
void *malloc(size_t n);
void free(void *p);
#endif
