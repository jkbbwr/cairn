#ifndef CAIRN_APP_H
#define CAIRN_APP_H

/*
 * Cairn OS High-Level C11 Application Runtime (v1.0)
 *
 * Clean, zero-POSIX runtime layered over `include/cairn.h` and `cairn.proc.v1`.
 * Provides startup initialization, command-line arguments, scoped environment
 * variables, buffered stdout/stdin, full cairn-store object/tag/seal/snapshot
 * access, filesystem I/O, capability-scoped DNS/TCP/UDP networking, monotonic
 * and hardware RTC wall-clock time, capability grant claiming, and opt-in
 * `_start` entry macros (`CAIRN_MAIN()`, `CAIRN_ENTRY()`).
 */

#include <stdarg.h>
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

#if defined(__GNUC__) || defined(__clang__)
#  define CAIRN_PRINTF_ATTR(fmt_idx, arg_idx) \
       __attribute__((format(printf, fmt_idx, arg_idx)))
#else
#  define CAIRN_PRINTF_ATTR(fmt_idx, arg_idx)
#endif

#if defined(__cplusplus)
extern "C" {
#endif

/* -------------------------------------------------------------------------
 * LaunchBlock limits & default heap configuration
 * ------------------------------------------------------------------------- */

#define CAIRN_LAUNCH_MAX_ARGS         16U
#define CAIRN_LAUNCH_MAX_GRANTS       8U
#define CAIRN_LAUNCH_FLAG_INTERACTIVE (1U << 0)
#define CAIRN_DEFAULT_HEAP_BYTES      ((size_t)(8U * 1024U * 1024U))

/* Internal header-only string length helper (zero libc dependency). */
CAIRN_MAYBE_UNUSED static inline size_t cairn_cstr_len_(const char *s) {
    size_t n = 0U;
    if (s == (const char *)0) {
        return 0U;
    }
    while (s[n] != '\0') {
        ++n;
    }
    return n;
}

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
uint32_t cairn_app_pid(void);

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
 * Native freestanding formatting (safe printf subset + typed buffer writer)
 * ------------------------------------------------------------------------- */

/*
 * Safe, zero-libc `printf` subset (`%%`, `%c`, `%s`, `%.*s`, `%d`/`%i`, `%u`,
 * `%x`/`%X`, `%p`, flags/width/precision/`l`/`ll`/`z`; `%n` intentionally omitted).
 * Returns total formatted byte count (excluding NUL) or negative errno.
 */
int64_t  cairn_vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap);
int64_t  cairn_snprintf(char *buf, size_t cap, const char *fmt, ...)
    CAIRN_PRINTF_ATTR(3, 4);
int64_t  cairn_vprintf(const char *fmt, va_list ap);
int64_t  cairn_printf(const char *fmt, ...)
    CAIRN_PRINTF_ATTR(1, 2);

/* Fixed-capacity typed buffer writer for slice/binary/text building (zero varargs). */
typedef struct cairn_buf {
    char  *data;
    size_t cap;
    size_t len;
} cairn_buf_t;

CAIRN_MAYBE_UNUSED static inline cairn_buf_t cairn_buf_init(char *storage, size_t cap) {
    cairn_buf_t b;
    b.data = storage;
    b.cap = cap;
    b.len = 0U;
    return b;
}

CAIRN_MAYBE_UNUSED static inline void cairn_buf_reset(cairn_buf_t *b) {
    b->len = 0U;
}

CAIRN_MAYBE_UNUSED static inline void cairn_buf_push_char(cairn_buf_t *b, char ch) {
    if (b->data != (char *)0 && b->len < b->cap) {
        b->data[b->len++] = ch;
    }
}

CAIRN_MAYBE_UNUSED static inline void cairn_buf_push_bytes(
    cairn_buf_t *b, const void *ptr, size_t n) {
    const char *src = (const char *)ptr;
    if (src == (const char *)0 || b->data == (char *)0) {
        return;
    }
    for (size_t i = 0U; i < n && b->len < b->cap; ++i) {
        b->data[b->len++] = src[i];
    }
}

CAIRN_MAYBE_UNUSED static inline void cairn_buf_push_str(cairn_buf_t *b, const char *s) {
    if (s == (const char *)0 || b->data == (char *)0) {
        return;
    }
    while (*s != '\0' && b->len < b->cap) {
        b->data[b->len++] = *s++;
    }
}

CAIRN_MAYBE_UNUSED static inline void cairn_buf_push_u64(cairn_buf_t *b, uint64_t val) {
    char tmp[24];
    size_t n = 0U;
    if (val == 0U) {
        tmp[n++] = '0';
    } else {
        while (val > 0U && n < sizeof(tmp)) {
            tmp[n++] = (char)('0' + (val % 10U));
            val /= 10U;
        }
    }
    while (n > 0U && b->len < b->cap) {
        b->data[b->len++] = tmp[--n];
    }
}

CAIRN_MAYBE_UNUSED static inline void cairn_buf_push_i64(cairn_buf_t *b, int64_t val) {
    if (val < 0) {
        cairn_buf_push_char(b, '-');
        cairn_buf_push_u64(b, (uint64_t)(-(val + 1)) + 1U);
    } else {
        cairn_buf_push_u64(b, (uint64_t)val);
    }
}

CAIRN_MAYBE_UNUSED static inline void cairn_buf_push_hex(cairn_buf_t *b, uint64_t val) {
    static const char HEX[] = "0123456789abcdef";
    char tmp[16];
    size_t n = 0U;
    if (val == 0U) {
        tmp[n++] = '0';
    } else {
        while (val > 0U && n < sizeof(tmp)) {
            tmp[n++] = HEX[val & 0xFU];
            val >>= 4U;
        }
    }
    while (n > 0U && b->len < b->cap) {
        b->data[b->len++] = tmp[--n];
    }
}

CAIRN_MAYBE_UNUSED static inline int64_t cairn_buf_write_stdout(const cairn_buf_t *b) {
    if (b->len == 0U) {
        return 0;
    }
    return cairn_write((const uint8_t *)b->data, b->len);
}

/* -------------------------------------------------------------------------
 * Object store & filesystem access (`cairn.proc.v1`)
 * ------------------------------------------------------------------------- */

/* Reads named `cairn-store` object into `buf[0..cap]`. Returns bytes read or negative errno. */
int64_t  cairn_store_get(const char *name, uint8_t *buf, size_t cap);

/* Reads a slice of named `cairn-store` object starting at `offset` into `buf[0..cap]`. */
int64_t  cairn_store_get_at(const char *name, uint64_t offset, uint8_t *buf, size_t cap);

/* Explicit name-keyed aliases for `cairn_store_get` / `cairn_store_put`. */
int64_t  cairn_store_get_by_name(const char *name, uint8_t *buf, size_t cap);
int64_t  cairn_store_put_by_name(const char *name, const uint8_t *data, size_t len);

/* Writes or creates named `cairn-store` object. Returns 0 or negative errno. */
int64_t  cairn_store_put(const char *name, const uint8_t *data, size_t len);

/*
 * Writes or creates named `cairn-store` object and applies optional comma-separated
 * `key:val` or `key=val` tags from `tags_csv` (may be NULL or empty). Returns 0 or negative errno.
 */
int64_t  cairn_store_put_tagged(const char *name, const uint8_t *data, size_t len,
                                const char *tags_csv);

/*
 * Queries `cairn-store` objects matching optional comma-separated `key:val` / `key=val`
 * tags (`tags_csv` may be NULL or empty to list all). Writes newline-delimited UTF-8
 * records `"<id>\t<name>\t<size>\t<0|1>\t<k1=v1,k2=v2>\n"` into `out_buf[0..out_cap]`.
 * Passing `out_buf == NULL` and `out_cap == 0` queries total byte length.
 */
int64_t  cairn_store_find(const char *tags_csv, uint8_t *out_buf, size_t out_cap);

/*
 * Queries `cairn-store` objects matching optional `"key=value"` filter (`filter_len == 0`
 * queries all). Writes newline-delimited UTF-8 records `"name\tsize\tsealed\ttags\n"`
 * into `out_buf[0..out_cap]`. Passing `out_buf == NULL` and `out_cap == 0` queries total
 * byte length. Returns bytes written or negative errno (`CAIRN_ERR_OVERFLOW` if truncated).
 */
int64_t  cairn_store_query(const char *filter_ptr, size_t filter_len,
                           uint8_t *out_buf, size_t out_cap);

/*
 * Sets (`val_ptr != NULL`) or removes (`val_ptr == NULL`) metadata tag `key` on named
 * `cairn-store` object `name`. Returns 0 or negative errno.
 */
int64_t  cairn_store_tag(const char *name_ptr, size_t name_len,
                         const char *key_ptr, size_t key_len,
                         const char *val_ptr, size_t val_len);

/* Permanently seals named `cairn-store` object immutable. Returns 0 or negative errno. */
int64_t  cairn_store_seal(const char *name_ptr, size_t name_len);

/* Deletes an unsealed named `cairn-store` object. Returns 0 or negative errno. */
int64_t  cairn_store_delete(const char *name_ptr, size_t name_len);

/* Creates an O(1) CoW snapshot named `label`. Returns snapshot ID (`>= 0`) or negative errno. */
int64_t  cairn_store_snap_create(const char *label_ptr, size_t label_len);

/* Convenience NUL-terminated C-string wrapper creating an O(1) CoW snapshot. */
int64_t  cairn_store_snapshot(const char *name);

/* Atomically rolls back `cairn-store` to snapshot `label`. Returns 0 or negative errno. */
int64_t  cairn_store_rollback(const char *label_ptr, size_t label_len);

/* Reads `/ext4/...` or `/boot/...` file into `buf[0..cap]`. Returns bytes read or negative errno. */
int64_t  cairn_fs_read(const char *path, uint8_t *buf, size_t cap);

/* Reads a slice of `/ext4/...` or `/boot/...` file starting at `offset` into `buf[0..cap]`. */
int64_t  cairn_fs_read_at(const char *path, uint64_t offset, uint8_t *buf, size_t cap);

/* Writes `/ext4/...` file. Returns 0 or negative errno. */
int64_t  cairn_fs_write(const char *path, const uint8_t *data, size_t len);

/* Creates a directory at `path`. Returns 0 or negative errno. */
int64_t  cairn_fs_mkdir(const char *path_ptr, size_t path_len);

/* Removes a file or empty directory at `path`. Returns 0 or negative errno. */
int64_t  cairn_fs_remove(const char *path_ptr, size_t path_len);

/*
 * Queries file/directory metadata for `path`. Writes directory flag (`1` = dir, `0` = file)
 * into `*out_is_dir` and byte size into `*out_size` when non-NULL.
 * Returns 0 if `path` exists, or a negative Cairn errno if absent or on error.
 */
int64_t  cairn_fs_stat(const char *path_ptr, size_t path_len,
                       uint8_t *out_is_dir, uint64_t *out_size);

/*
 * Lists directory entries at `path` as newline-delimited UTF-8 records
 * `"name\tdir|file\tsize\n"` into `out_buf[0..out_cap]`. Passing `out_buf == NULL`
 * and `out_cap == 0` queries total formatted byte length without copying.
 * Returns bytes written or negative errno (`CAIRN_ERR_OVERFLOW` if truncated).
 */
int64_t  cairn_fs_list_dir(const char *path_ptr, size_t path_len,
                           uint8_t *out_buf, size_t out_cap);

/* Convenience NUL-terminated C-string wrapper for `cairn_fs_list_dir`. */
int64_t  cairn_fs_list(const char *path, uint8_t *out_buf, size_t out_cap);

/* Convenience NUL-terminated C-string `cairn-store` inline helpers. */
CAIRN_MAYBE_UNUSED static inline int64_t cairn_store_query_str(
    const char *filter, uint8_t *out_buf, size_t out_cap) {
    return cairn_store_query(filter, cairn_cstr_len_(filter), out_buf, out_cap);
}

CAIRN_MAYBE_UNUSED static inline int64_t cairn_store_tag_str(
    const char *name, const char *key, const char *val) {
    return cairn_store_tag(
        name, cairn_cstr_len_(name),
        key, cairn_cstr_len_(key),
        val, val != (const char *)0 ? cairn_cstr_len_(val) : 0U);
}

CAIRN_MAYBE_UNUSED static inline int64_t cairn_store_seal_str(const char *name) {
    return cairn_store_seal(name, cairn_cstr_len_(name));
}

CAIRN_MAYBE_UNUSED static inline int64_t cairn_store_delete_str(const char *name) {
    return cairn_store_delete(name, cairn_cstr_len_(name));
}

CAIRN_MAYBE_UNUSED static inline int64_t cairn_store_snap_create_str(const char *label) {
    return cairn_store_snap_create(label, cairn_cstr_len_(label));
}

CAIRN_MAYBE_UNUSED static inline int64_t cairn_store_rollback_str(const char *label) {
    return cairn_store_rollback(label, cairn_cstr_len_(label));
}

/* Convenience NUL-terminated C-string filesystem inline helpers. */
CAIRN_MAYBE_UNUSED static inline int64_t cairn_fs_mkdir_str(const char *path) {
    return cairn_fs_mkdir(path, cairn_cstr_len_(path));
}

CAIRN_MAYBE_UNUSED static inline int64_t cairn_fs_remove_str(const char *path) {
    return cairn_fs_remove(path, cairn_cstr_len_(path));
}

CAIRN_MAYBE_UNUSED static inline int64_t cairn_fs_stat_str(
    const char *path, uint8_t *out_is_dir, uint64_t *out_size) {
    return cairn_fs_stat(path, cairn_cstr_len_(path), out_is_dir, out_size);
}

CAIRN_MAYBE_UNUSED static inline int64_t cairn_fs_list_dir_str(
    const char *path, uint8_t *out_buf, size_t out_cap) {
    return cairn_fs_list_dir(path, cairn_cstr_len_(path), out_buf, out_cap);
}

/* -------------------------------------------------------------------------
 * Capability-scoped networking (`cairn.proc.v1` -> `net-svc`)
 * ------------------------------------------------------------------------- */

/* Resolves hostname (or IPv4 literal) into 4-byte `out_ip4`. Returns 0 or negative errno. */
int64_t  cairn_net_resolve(const char *host_ptr, size_t host_len, uint8_t *out_ip4);

/* Opens outbound TCP connection to `(ip4[0..4], port)`. Returns `conn_id >= 0` or negative errno. */
int64_t  cairn_tcp_connect(const uint8_t *ip4, uint16_t port);

/* Binds a TCP listener on local `port`. Returns 0 or negative errno. */
int64_t  cairn_tcp_listen(uint16_t port);

/*
 * Accepts one incoming TCP connection on `port` (polling up to `max_polls` ticks).
 * Writes peer IPv4/port into `out_peer_ip4`/`out_peer_port` when non-NULL.
 * Returns `conn_id >= 0`, `CAIRN_ERR_AGAIN`, or another negative errno.
 */
int64_t  cairn_tcp_accept(uint16_t port, uint32_t max_polls,
                          uint8_t *out_peer_ip4, uint16_t *out_peer_port);

/* Reads up to `out_cap` bytes from `conn_id` into `out_buf` (0 on EOF). */
int64_t  cairn_tcp_read(uint32_t conn_id, uint8_t *out_buf, size_t out_cap);

/* Writes up to `data_len` bytes to `conn_id`. Returns bytes sent or negative errno. */
int64_t  cairn_tcp_write(uint32_t conn_id, const uint8_t *data_ptr, size_t data_len);

/* Closes TCP connection `conn_id`. Returns 0 or negative errno. */
int64_t  cairn_tcp_close(uint32_t conn_id);

/* Performs an HTTP/HTTPS (TLS 1.3) GET request into `out_buf[0..out_cap]`. */
int64_t  cairn_net_http_get(const char *url, uint32_t insecure,
                            uint8_t *out_buf, size_t out_cap);

/* `cairn_net_tcp_*` aliases for `cairn_tcp_*`. */
int64_t  cairn_net_tcp_connect(const uint8_t *ip4, uint16_t port);
int64_t  cairn_net_tcp_listen(uint16_t port);
int64_t  cairn_net_tcp_accept(uint16_t port, uint32_t max_polls,
                              uint8_t *out_peer_ip4, uint16_t *out_peer_port);
int64_t  cairn_net_tcp_send(uint32_t conn_id, const uint8_t *data_ptr, size_t data_len);
int64_t  cairn_net_tcp_recv(uint32_t conn_id, uint8_t *out_buf, size_t out_cap);
int64_t  cairn_net_tcp_close(uint32_t conn_id);

/* Sends a UDP datagram to `(dst_ip4[0..4], dst_port)` from `src_port`. */
int64_t  cairn_udp_send(const uint8_t *dst_ip4, uint16_t dst_port, uint16_t src_port,
                        const uint8_t *data_ptr, size_t data_len);

/*
 * Receives a UDP datagram on `local_port` into `out_buf[0..out_cap]`.
 * Writes source IPv4/port into `out_src_ip4`/`out_src_port` when non-NULL.
 * Returns payload length (`>= 0`), `CAIRN_ERR_AGAIN`, or another negative errno.
 */
int64_t  cairn_udp_recv(uint16_t local_port, uint8_t *out_buf, size_t out_cap,
                        uint8_t *out_src_ip4, uint16_t *out_src_port);

CAIRN_MAYBE_UNUSED static inline int64_t cairn_net_resolve_str(
    const char *host, uint8_t *out_ip4) {
    return cairn_net_resolve(host, cairn_cstr_len_(host), out_ip4);
}

/* -------------------------------------------------------------------------
 * Scoped domain environment (`LaunchBlock` props + in-process overlay)
 * ------------------------------------------------------------------------- */

/*
 * Reads scoped environment variable `key` into `out_buf[0..out_cap]`.
 * Writes a convenience NUL terminator whenever `len < out_cap`.
 * Passing `out_buf == NULL` and `out_cap == 0` queries byte length without copying.
 * Returns byte length (`>= 0`), `CAIRN_ERR_OVERFLOW`, or `CAIRN_ERR_INVAL` if unset.
 */
int64_t  cairn_env_get(const char *key_ptr, size_t key_len,
                       char *out_buf, size_t out_cap);

/* Sets or updates scoped environment variable `key` in this domain's overlay. */
int64_t  cairn_env_set(const char *key_ptr, size_t key_len,
                       const char *val_ptr, size_t val_len);

/* Removes scoped environment variable `key` from this domain's effective environment. */
int64_t  cairn_env_remove(const char *key_ptr, size_t key_len);

/* Lists all active scoped environment pairs as NUL-terminated `"KEY=VAL\0"` entries. */
int64_t  cairn_env_list(uint8_t *out_buf, size_t out_cap);

/*
 * NUL-terminated C-string variant of `cairn_env_get`: reserves 1 byte for `'\0'`
 * whenever `out_buf != NULL`, returning `CAIRN_ERR_OVERFLOW` if `len + 1 > out_cap`.
 */
CAIRN_MAYBE_UNUSED static inline int64_t cairn_env_get_str(
    const char *key, char *out_buf, size_t out_cap) {
    size_t klen = cairn_cstr_len_(key);
    if (out_buf == (char *)0) {
        return cairn_env_get(key, klen, (char *)0, out_cap);
    }
    if (out_cap == 0U) {
        return CAIRN_ERR_OVERFLOW;
    }
    int64_t n = cairn_env_get(key, klen, out_buf, out_cap - 1U);
    if (n >= 0) {
        out_buf[(size_t)n] = '\0';
    } else if (n == CAIRN_ERR_OVERFLOW) {
        out_buf[out_cap - 1U] = '\0';
    }
    return n;
}

CAIRN_MAYBE_UNUSED static inline int64_t cairn_env_set_str(
    const char *key, const char *val) {
    if (val == (const char *)0) {
        return CAIRN_ERR_INVAL;
    }
    return cairn_env_set(key, cairn_cstr_len_(key), val, cairn_cstr_len_(val));
}

CAIRN_MAYBE_UNUSED static inline int64_t cairn_env_remove_str(const char *key) {
    return cairn_env_remove(key, cairn_cstr_len_(key));
}

/* -------------------------------------------------------------------------
 * Monotonic clock, hardware RTC wall clock, CSPRNG, hwcap, lifecycle & proc
 * ------------------------------------------------------------------------- */

#define CAIRN_LIFECYCLE_NONE            0
#define CAIRN_LIFECYCLE_INTERRUPT       1
#define CAIRN_LIFECYCLE_STOP            2
#define CAIRN_LIFECYCLE_RELOAD          3
#define CAIRN_LIFECYCLE_UPGRADE         4
#define CAIRN_LIFECYCLE_MEMORY_PRESSURE 5
#define CAIRN_LIFECYCLE_SHUTDOWN        6

/* Returns monotonic kernel timestamp in nanoseconds (0 if unavailable). */
uint64_t cairn_clock_ns(void);

/* Returns monotonic kernel timestamp in nanoseconds (alias for `cairn_clock_ns`). */
uint64_t cairn_time_ns(void);

/* Returns monotonic kernel timestamp in milliseconds (0 if unavailable). */
uint64_t cairn_time_ms(void);

/* Returns monotonic kernel timestamp in nanoseconds (alias for `cairn_clock_ns`). */
uint64_t cairn_sys_mono_ns(void);

/* Returns wall-clock UTC Unix seconds from the platform hardware RTC (0 if unavailable). */
uint64_t cairn_wall_clock_unix_secs(void);

/* Returns wall-clock UTC Unix seconds from the platform hardware RTC (alias). */
uint64_t cairn_sys_wall_secs(void);

/* Returns the kernel-populated CPU hardware capability bitmask (`ClockVdsoPage::hwcap`). */
uint64_t cairn_sys_hwcap(void);

/* Fills `buf[0..len]` from Ring-0's hardware-backed CSPRNG (`OP_RANDOM`). */
int64_t  cairn_random_fill(uint8_t *buf, size_t len);

/* Polls this domain's shared `LifecycleMailbox`, returning `CAIRN_LIFECYCLE_*`. */
int32_t  cairn_lifecycle_poll(void);

/*
 * Spawns child program `prog` via `cairn.proc.v1` (`PROC_SPAWN`), passing optional
 * NUL-separated arguments `args_nul_sep[0..args_len]` and capturing stdout into
 * `out_buf[0..out_cap]`. Writes exit code into `*exit_code_out` (when non-NULL)
 * and returns stdout bytes written (`>= 0`) or a negative Cairn error code.
 */
int64_t  cairn_proc_run(const char *prog, const char *args_nul_sep, size_t args_len,
                        uint8_t *out_buf, size_t out_cap, int32_t *exit_code_out);

/* -------------------------------------------------------------------------
 * SAK Inbox permission & launch-attestation requests (ephemeral runtime
 * grants or SAK-signed CapAttestations; apps never self-elevate)
 * ------------------------------------------------------------------------- */

#define CAIRN_PERM_CAP_FS_READ       1U
#define CAIRN_PERM_CAP_FS_WRITE      2U
#define CAIRN_PERM_CAP_NET_LISTEN    3U
#define CAIRN_PERM_CAP_NET_OUTBOUND  4U
#define CAIRN_PERM_CAP_STORE_READ    5U
#define CAIRN_PERM_CAP_STORE_WRITE   6U
#define CAIRN_PERM_CAP_VAULT_SIGN    7U
#define CAIRN_PERM_CAP_DEVICE_ACCESS 8U
#define CAIRN_PERM_CAP_SYSTEM_OP     9U
#define CAIRN_PERM_CAP_ATTEST_BINARY 10U

#define CAIRN_PERM_SCOPE_ONCE        1U
#define CAIRN_PERM_SCOPE_THIS_RUN    2U

#define CAIRN_PERM_PENDING           0
#define CAIRN_PERM_APPROVED          1
#define CAIRN_PERM_DENIED            2
#define CAIRN_PERM_EXPIRED           3

int64_t  cairn_perm_request(uint16_t cap_kind, uint8_t scope, const char *target,
                            const char *reason, const uint8_t *binary_sha256_or_null);
int64_t  cairn_perm_poll(uint64_t req_id);

/* -------------------------------------------------------------------------
 * Cairn-style concurrent child spawn & zero-copy SPSC IPC channel
 * ------------------------------------------------------------------------- */

#define CAIRN_IPC_WAIT_KILL     (1U << 0)
#define CAIRN_IPC_WAIT_NONBLOCK (1U << 1)
#define CAIRN_IPC_SLAB_SLOTS    16U

typedef struct cairn_ipc_channel {
    uint64_t ring_va;        /* Mapped SPSC peer ring + BufferSlab base VA */
    uint32_t child_handle;   /* Supervisor child handle (parent side; 0 on child side) */
    uint32_t peer_domain_id; /* Child domain ID (parent) or parent domain ID (child) */
    uint32_t db_cap;         /* Peer wakeup Doorbell capability slot */
    uint32_t ring_len;       /* SQ/CQ power-of-two capacity */
    uint32_t slot_size;      /* Shared BufferSlab slot size in bytes (typically 4096) */
    uint16_t slab_slot;      /* Shared BufferSlab capability slot */
    uint16_t slab_gen;       /* Shared BufferSlab generation */
    uint8_t  is_producer;    /* 1 = parent (producer), 0 = child (consumer) */
    uint8_t  active;         /* 1 = open, 0 = closed */
    uint16_t last_slot_idx;  /* Last received slab slot index (child side) */
    uint16_t in_flight_mask; /* Bitmask of in-flight slab slots (0..15) */
    uint16_t next_slot;      /* Round-robin slab slot cursor (0..15) */
    uint64_t next_tag;       /* Monotonic request user_data counter (>= 1) */
    uint64_t slot_tags[CAIRN_IPC_SLAB_SLOTS]; /* In-flight tag per slab slot */
} cairn_ipc_channel_t;

/*
 * Spawns concurrent child domain `prog` via `cairn.proc.v1` (`PROC_SPAWN_IPC`) and
 * attaches a direct zero-copy SPSC IPC ring + shared `BufferSlab` + `Doorbell` into
 * `*out_ch`. Returns 0 on success or a negative Cairn error code.
 */
int64_t  cairn_ipc_spawn(const char *prog, const char *args_nul_sep, size_t args_len,
                         cairn_ipc_channel_t *out_ch);

/*
 * Attaches a child domain to the parent<->child SPSC IPC ring provisioned at launch
 * (`IPC_*` LaunchBlock properties). Returns 0 on success or negative errno.
 */
int64_t  cairn_ipc_attach_parent(cairn_ipc_channel_t *out_ch);

/*
 * Parent-side synchronous zero-copy RPC over `ch`: allocates a free slot across the
 * shared `BufferSlab`, writes `req[0..req_len]`, rings the child's `Doorbell`, waits
 * for the matching reply CQE, releases the slot, and copies up to `resp_cap` bytes
 * into `resp`. Returns reply byte count (`>= 0`) or a negative Cairn error code.
 */
int64_t  cairn_ipc_call(cairn_ipc_channel_t *ch, uint16_t op,
                        const uint8_t *req, size_t req_len,
                        uint8_t *resp, size_t resp_cap);

/*
 * Parent-side non-blocking zero-copy send over `ch`: allocates a free slot across
 * `BufferSlab` slots `0..15` (rotating round-robin), writes `req[0..req_len]`, pushes
 * an SQE, and rings the child's `Doorbell`. Returns positive request tag (`>= 1`) on
 * success, `CAIRN_ERR_AGAIN` if the SQ ring or all 16 slab slots are in flight, or
 * another negative Cairn error code.
 */
int64_t  cairn_ipc_send(cairn_ipc_channel_t *ch, uint16_t op,
                        const uint8_t *req, size_t req_len);

/*
 * Parent-side reply poll/wait over `ch`: waits up to `timeout_ms` (0 = non-blocking)
 * for any reply CQE, releases its slab slot, writes its request tag to `*out_tag`
 * (when non-NULL; set to 0 if no reply arrived), and copies up to `resp_cap` bytes
 * into `resp`. Returns reply byte count (`>= 0`), `CAIRN_ERR_AGAIN` on timeout/empty,
 * or a negative status/errno.
 */
int64_t  cairn_ipc_poll_reply(cairn_ipc_channel_t *ch, uint64_t *out_tag,
                              uint8_t *resp, size_t resp_cap, uint32_t timeout_ms);

/*
 * Child-side receive over `ch`: waits up to `timeout_ms` (0 = non-blocking) for a
 * parent SQE, copies up to `cap` payload bytes into `buf`, and writes `*out_op` and
 * `*out_tag` when non-NULL. Returns payload byte length (`>= 0`), `CAIRN_ERR_AGAIN`
 * on timeout, or another negative Cairn error code.
 */
int64_t  cairn_ipc_recv(cairn_ipc_channel_t *ch, uint16_t *out_op, uint64_t *out_tag,
                        uint8_t *buf, size_t cap, uint32_t timeout_ms);

/*
 * Child-side reply to `tag` received from `cairn_ipc_recv`: writes `resp[0..resp_len]`
 * into the shared `BufferSlab`, pushes a `Cqe`, and rings the parent's `Doorbell`.
 * If `status < 0`, `status` is delivered as the CQE result; otherwise `resp_len` is.
 * Returns 0 on success or a negative Cairn error code.
 */
int64_t  cairn_ipc_reply(cairn_ipc_channel_t *ch, uint64_t tag, int64_t status,
                         const uint8_t *resp, size_t resp_len);

/*
 * Parent-side wait/reap for child domain `ch` (`flags`: 0, `CAIRN_IPC_WAIT_KILL`,
 * or `CAIRN_IPC_WAIT_NONBLOCK`). Writes child exit code to `*exit_code_out` when
 * non-NULL. Returns 0 on clean exit, 1 if the child faulted, or negative errno.
 */
int64_t  cairn_ipc_wait(cairn_ipc_channel_t *ch, uint32_t flags, int32_t *exit_code_out);

/* Parks the calling VCore for at least `ns` nanoseconds. */
void     cairn_sleep_ns(uint64_t ns);

/* Parks the calling VCore for at least `ms` milliseconds. */
void     cairn_sleep_ms(uint64_t ms);

/* -------------------------------------------------------------------------
 * Multi-VCore threads, hardware TLS slots & Ring-0 futex (`OP_FUTEX`)
 * ------------------------------------------------------------------------- */

/* Parks while `*addr == expected` for up to `timeout_ns` (0 = indefinite). */
int32_t  cairn_futex_wait(const uint32_t *addr, uint32_t expected, uint64_t timeout_ns);

/* Wakes up to `count` VCores parked on `addr`. Returns woken count. */
uint32_t cairn_futex_wake(const uint32_t *addr, uint32_t count);

/* Spawns an SMP VCore thread running `entry(arg)` on `stack_bytes` (0 = 64 KiB). */
int64_t  cairn_thread_spawn(void (*entry)(uintptr_t), uintptr_t arg, size_t stack_bytes);

/* Joins thread `handle` returned by `cairn_thread_spawn`, reclaiming VCore + stack. */
int64_t  cairn_thread_join(uint64_t handle);

/* Returns online CPU count (>= 1). */
uint32_t cairn_thread_available_parallelism(void);

/* Per-thread hardware TLS pointer slots (`key` in `0..128`). */
void    *cairn_tls_get(size_t key);
void     cairn_tls_set(size_t key, void *val);

/* -------------------------------------------------------------------------
 * Native GUI framebuffer & compositor (`cairn.fb.v1`)
 * ------------------------------------------------------------------------- */

#define CAIRN_FB_FLAG_RESIZABLE       (1U << 0)
#define CAIRN_FB_FLAG_FIXED_SIZE      (1U << 1)

#define CAIRN_FB_EVENT_NONE           0U
#define CAIRN_FB_EVENT_KEY            1U
#define CAIRN_FB_EVENT_POINTER_MOVE   2U
#define CAIRN_FB_EVENT_POINTER_BUTTON 3U
#define CAIRN_FB_EVENT_SAK_TOGGLE     4U
#define CAIRN_FB_EVENT_RESIZE         5U
#define CAIRN_FB_EVENT_POINTER_SCROLL 6U
#define CAIRN_FB_EVENT_CLOSE          7U

#define CAIRN_FB_MOD_PRESSED          (1U << 0)
#define CAIRN_FB_MOD_CTRL             (1U << 1)
#define CAIRN_FB_MOD_SHIFT            (1U << 2)
#define CAIRN_FB_MOD_ALT              (1U << 3)
#define CAIRN_FB_MOD_ABS              (1U << 4)

typedef struct cairn_fb_window {
    uint32_t *pixels;      /* Writable ARGB8888/BGRX8888 backbuffer (`stride * height`) */
    uint32_t  width;       /* Surface width in pixels */
    uint32_t  height;      /* Surface height in pixels */
    uint32_t  stride;      /* Row stride in pixels (equals `width`) */
    uint32_t  surface_id;  /* Compositor surface ID */
    uint32_t  mem_cap;     /* Backing `MemoryObject` capability ID */
    uint64_t  mem_len;     /* Backing mapping length in bytes */
    uint32_t  flags;       /* Window creation flags */
    uint32_t  _reserved;
} cairn_fb_window_t;

typedef struct cairn_fb_event {
    uint8_t  kind;         /* `CAIRN_FB_EVENT_*` */
    uint8_t  flags;        /* `CAIRN_FB_MOD_*` */
    uint8_t  ascii_or_btn; /* ASCII byte for KEY, button index (0=L,1=R,2=M) for POINTER_BUTTON */
    uint8_t  reserved;
    uint32_t code;         /* Linux evdev keycode for KEY */
    int32_t  x;            /* Pointer X or resize new width */
    int32_t  y;            /* Pointer Y, resize new height, or scroll delta */
} cairn_fb_event_t;

/*
 * Opens a zero-copy GUI window on `fb-svc` (`cairn.fb.v1`) and maps its writable
 * ARGB8888/BGRX8888 pixel backbuffer into `*out`. Returns 0 or negative errno.
 */
int64_t  cairn_fb_window_open(const char *title, uint32_t w, uint32_t h,
                              uint32_t flags, cairn_fb_window_t *out);

/*
 * Presents dirty rectangle `(x, y, w, h)` to `fb-svc` (or full frame if `w == 0 || h == 0`).
 * Returns 0 or negative errno.
 */
int64_t  cairn_fb_present(cairn_fb_window_t *win, uint32_t x, uint32_t y,
                          uint32_t w, uint32_t h);

/*
 * Updates the window title bar text on `fb-svc` (UTF-8, truncated to 64 bytes).
 * Returns 0 or negative errno.
 */
int64_t  cairn_fb_set_title(cairn_fb_window_t *win, const char *title);

/*
 * Non-blocking poll of keyboard/mouse/resize/close events from `fb-svc` while
 * acknowledging supervisor lifecycle pings. Returns 1 if an event was written
 * to `*out`, 0 if idle, or negative errno.
 */
int64_t  cairn_fb_poll_event(cairn_fb_window_t *win, cairn_fb_event_t *out);

/* Destroys the window surface, unmaps its backbuffer, and closes its memory cap. */
int64_t  cairn_fb_window_close(cairn_fb_window_t *win);

/* -------------------------------------------------------------------------
 * Native audio playback (`cairn.audio.v1`)
 * ------------------------------------------------------------------------- */

#define CAIRN_AUDIO_FMT_U8    1U
#define CAIRN_AUDIO_FMT_S16LE 2U
#define CAIRN_AUDIO_FMT_F32LE 3U

typedef struct cairn_audio {
    uint32_t stream_id;    /* `audio-svc` stream handle */
    uint32_t sample_rate;  /* Stream sample rate in Hz */
    uint16_t channels;     /* 1 (mono) or 2 (stereo) */
    uint16_t format;       /* `CAIRN_AUDIO_FMT_*` */
    uint32_t active;       /* 1 when open, 0 when closed */
    uint32_t _reserved;
} cairn_audio_t;

/*
 * Opens a playback stream on `audio-svc` (`cairn.audio.v1`, `PLAY` attenuated).
 * Passing 0 for `sample_rate`, `channels`, or `format` selects 48000 Hz stereo S16LE.
 * Returns 0 on success or negative errno if audio is unavailable.
 */
int64_t  cairn_audio_open(uint32_t sample_rate, uint16_t channels, uint16_t format,
                          cairn_audio_t *out);

/*
 * Writes `frames` interleaved PCM frames to `au`. Returns frames accepted (`>= 0`)
 * or negative errno without blocking the caller indefinitely.
 */
int64_t  cairn_audio_write(cairn_audio_t *au, const int16_t *pcm, uint32_t frames);

/* Closes an open audio playback stream cleanly. */
int64_t  cairn_audio_close(cairn_audio_t *au);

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
 * W^X-safe executable code memory (`OP_MEM_ALLOC` / RW -> RX / `OP_CAP_REVOKE`)
 * ------------------------------------------------------------------------- */

/*
 * Allocates `pages` 4 KiB pages billed to `SELF_QUOTA` as a `MemoryObject`,
 * maps them `READ | WRITE` in a dedicated W^X JIT VA window, writes the
 * capability ID to `*out_cap`, and returns the page-aligned VA (or NULL).
 */
void    *cairn_mem_alloc_wx(size_t pages, uint32_t *out_cap);

/*
 * Transitions `[va, va + pages * 4096)` from `READ | WRITE` to `READ | EXEC`
 * while strictly upholding Cairn's per-`MemoryObject` W^X invariant (`OP_MEM_UNMAP`
 * before `OP_MEM_MAP(READ | EXEC)`). Returns 0 on success or negative errno.
 */
int64_t  cairn_mem_protect_rx(uint32_t mem_cap, void *va, size_t pages);

/*
 * Unmaps `[va, va + pages * 4096)` and revokes `mem_cap` (plus any split RX
 * sub-region capabilities), reclaiming frames and memory quota cleanly.
 * Returns 0 on success or negative errno.
 */
int64_t  cairn_mem_free_wx(uint32_t mem_cap, void *va, size_t pages);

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
