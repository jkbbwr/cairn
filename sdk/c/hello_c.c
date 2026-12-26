/*
 * Cairn OS standalone freestanding C11 application (`hello-c.elf`).
 *
 * Demonstrates the pure-Cairn C11 runtime (`include/cairn_app.h`):
 *   - `CAIRN_MAIN()` entry point in `.text._start`
 *   - Launch arguments (`argc` / `argv`)
 *   - Scoped environment (`cairn_env_set_str`, `cairn_env_get_str`, `cairn_env_remove_str`)
 *   - Domain metadata (`cairn_domain_id`, `cairn_clock_ns`, `cairn_wall_clock_unix_secs`)
 *   - Demand-zero heap allocation (`cairn_alloc` / `cairn_free`)
 *   - Buffered `cairn.proc.v1` stdout I/O (`cairn_write`, `cairn_flush`) and clean exit
 */

#include "cairn_app.h"

typedef struct fmt_buf {
    char data[512];
    size_t len;
} fmt_buf_t;

static void fmt_push_bytes(fmt_buf_t *b, const char *s, size_t n) {
    for (size_t i = 0; i < n && b->len < sizeof(b->data); ++i) {
        b->data[b->len++] = s[i];
    }
}

static void fmt_push_cstr(fmt_buf_t *b, const char *s) {
    if (s == (const char *)0) {
        return;
    }
    while (*s != '\0' && b->len < sizeof(b->data)) {
        b->data[b->len++] = *s++;
    }
}

static void fmt_push_u64(fmt_buf_t *b, uint64_t val) {
    char tmp[24];
    size_t n = 0;
    if (val == 0U) {
        tmp[n++] = '0';
    } else {
        while (val > 0U && n < sizeof(tmp)) {
            tmp[n++] = (char)('0' + (val % 10U));
            val /= 10U;
        }
    }
    while (n > 0U && b->len < sizeof(b->data)) {
        b->data[b->len++] = tmp[--n];
    }
}

int cairn_main(int argc, const char **argv) {
    uint32_t dom = cairn_domain_id();
    uint64_t now_ns = cairn_clock_ns();
    uint64_t unix_secs = cairn_wall_clock_unix_secs();
    (void)now_ns;

    fmt_buf_t out = { .len = 0 };
    fmt_push_cstr(&out, "hello from Cairn C11 SDK (argc=");
    fmt_push_u64(&out, argc > 0 ? (uint64_t)argc : 0U);
    fmt_push_cstr(&out, ", domain=");
    fmt_push_u64(&out, (uint64_t)dom);
    fmt_push_cstr(&out, ")\n");

    if (cairn_write((const uint8_t *)out.data, out.len) < 0) {
        return 1;
    }

    for (int i = 0; i < argc; ++i) {
        fmt_buf_t line = { .len = 0 };
        fmt_push_cstr(&line, "  argv[");
        fmt_push_u64(&line, (uint64_t)i);
        fmt_push_cstr(&line, "] = ");
        fmt_push_cstr(&line, argv[i]);
        fmt_push_bytes(&line, "\n", 1U);
        if (cairn_write((const uint8_t *)line.data, line.len) < 0) {
            return 1;
        }
    }

    /* Exercise scoped in-process environment overlay and hardware RTC wall clock. */
    if (cairn_env_set_str("CAIRN_SDK", "c11") < 0) {
        return 3;
    }
    char env_val[32];
    int64_t env_len = cairn_env_get_str("CAIRN_SDK", env_val, sizeof(env_val));
    if (env_len != 3 || env_val[0] != 'c' || env_val[1] != '1' || env_val[2] != '1') {
        return 4;
    }
    if (cairn_env_remove_str("CAIRN_SDK") < 0 ||
        cairn_env_get_str("CAIRN_SDK", env_val, sizeof(env_val)) >= 0) {
        return 5;
    }

    fmt_buf_t meta = { .len = 0 };
    fmt_push_cstr(&meta, "  env[CAIRN_SDK] = c11, unix_secs = ");
    fmt_push_u64(&meta, unix_secs);
    fmt_push_bytes(&meta, "\n", 1U);
    if (cairn_write((const uint8_t *)meta.data, meta.len) < 0) {
        return 1;
    }

    /* Exercise the lazy demand-zero heap allocator if enabled. */
    uint8_t *scratch = cairn_alloc(64U, 16U);
    if (scratch != (uint8_t *)0) {
        for (size_t i = 0; i < 64U; ++i) {
            scratch[i] = (uint8_t)(0xA0U + (i & 0x0FU));
        }
        uint8_t check = scratch[63];
        cairn_free(scratch, 64U, 16U);
        if (check != 0xAFU) {
            return 2;
        }
    }

    (void)cairn_flush();
    return 0;
}

CAIRN_MAIN()
