/* Only the reference's debug printers use printf; they are never called by verification. */
#ifndef SHIM_STDIO_H
#define SHIM_STDIO_H
int printf(const char *fmt, ...);
#endif
