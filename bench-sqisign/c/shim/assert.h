/* Freestanding shim: the benchmark is built with NDEBUG, as the reference Release build is. */
#ifndef SHIM_ASSERT_H
#define SHIM_ASSERT_H
#define assert(x) ((void)0)
#endif
