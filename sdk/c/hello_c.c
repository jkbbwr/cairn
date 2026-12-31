/*
 * Cairn OS standalone freestanding C11 application (`hello-c.elf`).
 *
 * Demonstrates the pure-Cairn C11 runtime (`<cairn_app.h>`):
 *   - Standard `int main(int argc, char **argv)` via L0 crt0 in `libcairn_c_rt.a`
 *   - Native freestanding formatting (`cairn_printf`) & typed buffer writer (`cairn_buf_t`)
 *   - Scoped environment (`cairn_env_set_str`, `cairn_env_get_str`, `cairn_env_remove_str`)
 *   - Domain metadata (`cairn_domain_id`, `cairn_clock_ns`, `cairn_wall_clock_unix_secs`)
 *   - Demand-zero heap allocation (`cairn_alloc` / `cairn_free`)
 */

#include <cairn_app.h>

int main(int argc, char **argv) {
    uint32_t dom = cairn_domain_id();
    uint64_t now_ns = cairn_clock_ns();
    uint64_t unix_secs = cairn_wall_clock_unix_secs();
    (void)now_ns;

    cairn_printf("hello from Cairn C11 SDK (argc=%d, domain=%u)\n", argc, dom);

    for (int i = 0; i < argc; ++i) {
        cairn_printf("  argv[%d] = %s\n", i, argv[i]);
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

    /* Exercise the typed buffer writer (`cairn_buf_t`). */
    char meta_storage[128];
    cairn_buf_t meta = cairn_buf_init(meta_storage, sizeof(meta_storage));
    cairn_buf_push_str(&meta, "  env[CAIRN_SDK] = c11, unix_secs = ");
    cairn_buf_push_u64(&meta, unix_secs);
    cairn_buf_push_char(&meta, '\n');
    if (cairn_buf_write_stdout(&meta) < 0) {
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

    return 0;
}
