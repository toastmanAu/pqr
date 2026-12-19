#ifndef SHIM_TIME_H
#define SHIM_TIME_H
typedef long clock_t;
#define CLOCKS_PER_SEC 1000000
clock_t clock(void);
#endif
