#ifndef CAIRN_APP_H
#define CAIRN_APP_H

/*
 * Cairn OS High-Level C11 Application Runtime (v1.0)
 *
 * Clean, zero-POSIX runtime layered over `include/cairn.h` and `cairn.proc.v1`.
 * Provides startup initialization, command-line arguments, buffered stdout/stdin,
 * cairn-store object access, filesystem I/O, monotonic time/sleep, capability
 * grant claiming, and opt-in `_start` entry macros (`CAIRN_MAIN()`, `CAIRN_ENTRY()`).
 */

#include "cairn.h"

#if defined(__cplusplus)
#  define CAIRN_NORETURN [[noreturn]]
#  define CAIRN_EXTERN_C extern "C"
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#  define CAIRN_NORETURN _Noreturn
#  define CAIRN_EXTERN_C
#else
#  define CAIRN_NORETURN
#  define CAIRN_EXTERN_C
#endif

#if defined(__ELF__)
#  define CAIRN_START_SECTION __attribute__((section(".text._start")))
#else
#  define CAIRN_START_SECTION
#endif

#if defined(__cplusplus)
#  define CAIRN_MAYBE_UNUSED [[maybe_unused]]
#elif defined(__GNUC__) || defined(__clang__)
#  define CAIRN_MAYBE_UNUSED __attribute__((unused))
#else
#  define CAIRN_MAYBE_UNUSED
#endif

#if defined(__cplusplus)
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * LaunchBlock limits & default heap configuration
 * ------------------------------------------------------------------------- */

#define CAIRN_LAUNCH_MAX_ARGS        16U
#define CAIRN_LAUNCH_MAX_GRANTS      8U
#define CAIRN_LAUNCH_FLAG_INTERACTIVE (1U << 0)
#define CAIRN_DEFAULT_HEAP_BYTES     ((size_t)(8U * 1024U * 1024U))

/* -------------------------------------------------------------------------
 * Application lifecycle & launch arguments
 * ------------------------------------------------------------------------- */

/*
 * Initializes the Cairn app runtime from `_start(boot_ptr)`.
 * Pass `heap_bytes > 0` to lazily register a demand-zero heap, or `0` to skip.
 * Attaches `cairn.proc.v1` when launched by a supervisor, or falls back to
 * direct console I/O. Returns 0 on success or a negative Cairn error code.
 */
int32_t  cairn_app_init(uintptr_t boot_ptr, size_t heap_bytes);

/* Returns the number of UTF-8 arguments in the launch block (0 if none). */
size_t   cairn_app_argc(void);

/*
 * Copies the `idx`-th argument into `buf[0..cap]` as a NUL-terminated string.
 * Returns byte length (excluding NUL) on success, or negative Cairn errno
 * (`CAIRN_ERR_INVAL` if out of bounds, `CAIRN_ERR_OVERFLOW` if `cap < len + 1`).
 * Passing `buf == NULL` and `cap == 0` queries the argument length without copying.
 */
int64_t  cairn_app_arg(size_t idx, char *buf, size_t cap);

/* Returns 1 if launched with `CAIRN_LAUNCH_FLAG_INTERACTIVE`, else 0. */
int32_t  cairn_app_is_interactive(void);

/* Flushes stdout, sends `PROC_OP_EXIT` (when attached), and parks forever. */
CAIRN_NORETURN void cairn_app_exit(int code);

/* -------------------------------------------------------------------------
 * Buffered stdout / stdin I/O
 * ------------------------------------------------------------------------- */

/* Writes a NUL-terminated string to stdout without appending an implicit '\n'. */
int64_t  cairn_puts(const char *s);

/* Writes `len` bytes from `buf` to stdout. Returns bytes written or negative errno. */
int64_t  cairn_write(const uint8_t *buf, size_t len);

/* Non-blocking read of up to `cap` bytes from stdin. Returns bytes read or negative errno. */
int64_t  cairn_read(uint8_t *buf, size_t cap);

/* Flushes any buffered stdout bytes. Returns 0 on success or negative errno. */
int64_t  cairn_flush(void);

/* -------------------------------------------------------------------------
 * Object store & filesystem access (`cairn.proc.v1`)
 * ------------------------------------------------------------------------- */

/* Reads named `cairn-store` object into `buf[0..cap]`. Returns bytes read or negative errno. */
int64_t  cairn_store_get(const char *name, uint8_t *buf, size_t cap);

/* Writes or creates named `cairn-store` object. Returns 0 or negative errno. */
int64_t  cairn_store_put(const char *name, const uint8_t *data, size_t len);

/* Reads `/ext4/...` or `/boot/...` file into `buf[0..cap]`. Returns bytes read or negative errno. */
int64_t  cairn_fs_read(const char *path, uint8_t *buf, size_t cap);

/* Writes `/ext4/...` file. Returns 0 or negative errno. */
int64_t  cairn_fs_write(const char *path, const uint8_t *data, size_t len);

/* -------------------------------------------------------------------------
 * Monotonic clock & sleep
 * ------------------------------------------------------------------------- */

/* Returns monotonic kernel timestamp in nanoseconds (0 if unavailable). */
uint64_t cairn_clock_ns(void);

/* Parks the calling VCore for at least `ns` nanoseconds. */
void     cairn_sleep_ns(uint64_t ns);

/* -------------------------------------------------------------------------
 * Pre-staged capability grants & slot lifecycle
 * ------------------------------------------------------------------------- */

/* Returns the number of pre-staged capability grants in the launch block. */
size_t   cairn_cap_grant_count(void);

/* Claims `grant_idx` into CSpace slot `dst_slot`. Returns claimed slot or negative errno. */
int64_t  cairn_cap_claim(size_t grant_idx, uint32_t dst_slot);

/* Closes CSpace slot `cap` synchronously via `OP_CAP_CLOSE`. Returns 0 or negative errno. */
int64_t  cairn_cap_close(uint32_t cap);

/* -------------------------------------------------------------------------
 * Opt-in freestanding crt0 entry helpers
 * ------------------------------------------------------------------------- */

/*
 * Standard pure-Cairn startup trampoline: initializes the runtime and optional
 * demand-zero heap, unpacks `LaunchBlock` arguments into `(argc, argv)` on the
 * stack (zero heap allocation), invokes `entry(argc, argv)`, and exits cleanly.
 */
CAIRN_MAYBE_UNUSED CAIRN_NORETURN static inline void cairn_crt0_entry(
    uintptr_t boot_ptr,
    size_t heap_bytes,
    int (*entry)(int, const char **)) {
    int32_t rc = cairn_app_init(boot_ptr, heap_bytes);
    if (rc < 0) {
        cairn_app_exit((int)rc);
    }

    char arg_pool[4096];
    const char *argv[CAIRN_LAUNCH_MAX_ARGS + 1U];
    size_t raw_argc = cairn_app_argc();
    size_t argc = raw_argc < CAIRN_LAUNCH_MAX_ARGS ? raw_argc : CAIRN_LAUNCH_MAX_ARGS;
    size_t pos = 0U;

    for (size_t i = 0U; i < argc; ++i) {
        size_t rem = sizeof(arg_pool) - pos;
        if (rem == 0U) {
            argv[i] = "";
            continue;
        }
        int64_t n = cairn_app_arg(i, &arg_pool[pos], rem);
        if (n >= 0 && (size_t)n < rem) {
            argv[i] = &arg_pool[pos];
            pos += (size_t)n + 1U;
        } else {
            arg_pool[pos] = '\0';
            argv[i] = &arg_pool[pos];
            pos += 1U;
        }
    }
    argv[argc] = (const char *)0;

    int exit_code = entry((int)argc, argv);
    cairn_app_exit(exit_code);
}

#if defined(__cplusplus)
}
#endif

/*
 * Wires `_start(uintptr_t boot_ptr)` directly to `entry_fn(int argc, const char **argv)`
 * with `heap_bytes` of lazy demand-zero heap reservation.
 */
#define CAIRN_ENTRY(entry_fn, heap_bytes)                                      \
    CAIRN_EXTERN_C CAIRN_START_SECTION CAIRN_NORETURN void _start(             \
        uintptr_t boot_ptr) {                                                  \
        cairn_crt0_entry(boot_ptr, (heap_bytes), (entry_fn));                  \
    }

/*
 * Opt-in entry macro for programs defining `int cairn_main(int argc, const char **argv)`
 * with a custom demand-zero heap size.
 */
#define CAIRN_MAIN_WITH_HEAP(heap_bytes)                                       \
    int cairn_main(int argc, const char **argv);                               \
    CAIRN_ENTRY(cairn_main, (heap_bytes))

/*
 * Opt-in entry macro for programs defining `int cairn_main(int argc, const char **argv)`
 * with the default 8 MiB lazy demand-zero heap.
 */
#define CAIRN_MAIN() CAIRN_MAIN_WITH_HEAP(CAIRN_DEFAULT_HEAP_BYTES)

#endif /* CAIRN_APP_H */
