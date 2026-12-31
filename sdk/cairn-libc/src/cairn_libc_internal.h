#ifndef CAIRN_LIBC_INTERNAL_H
#define CAIRN_LIBC_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

/*
 * On x86_64, `build-libc.sh` compiles with `-mno-sse -mno-sse2` by default,
 * while Cairn Ring-0 always enables SSE2/FXSR in Ring 3. Tagging IEEE-754
 * floating-point functions (`printf`, `strtod`, `strtof`) with `target("sse2")`
 * enables full System V XMM `double`/`float` ABI compliance on x86_64 without
 * altering the compiler flags for integer-only objects.
 */
#if defined(__x86_64__) && (defined(__clang__) || defined(__GNUC__))
#  define CAIRN_FP_TARGET __attribute__((target("sse2")))
#else
#  define CAIRN_FP_TARGET
#endif

/* Convert a negative Cairn ABI error code (CAIRN_ERR_*) to a positive POSIX errno. */
int __cairn_errno_from_cairn(int64_t cairn_rc);

/* Returns 1 if paths `a` and `b` resolve to the same backing object/file. */
int __cairn_libc_same_path(const char *a, const char *b);

/* Startup hooks invoked by crt0.c before main(). */
void __cairn_libc_env_init(uintptr_t boot_ptr);
void __cairn_libc_io_init(void);

/* Shutdown hooks invoked by exit() before cairn_app_exit(). */
void __cairn_libc_run_atexit(void);
void __cairn_libc_stdio_flush_all(void);
void __cairn_libc_fd_flush_all(void);

#endif /* CAIRN_LIBC_INTERNAL_H */
