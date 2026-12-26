#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>

#include "cairn_app.h"
#include "cairn_libc_internal.h"

/*
 * Cairn OS Layer-1 POSIX libc C runtime entry (`crt0.c`).
 *
 * 1. Embeds the self-describing `.rodata.cairn.abi` marker `CAIRN_ABI\0L1`
 *    so `cairn-std::elf`, `programs`, and `stone` classify every binary linked
 *    against `libcairn_libc.a` as `compat-l1`.
 * 2. Initializes `cairn-c-rt` (`cairn_app_init`) with the default lazy
 *    demand-zero heap, hydrates the `getenv()` table from `LaunchBlock` slot 15,
 *    unpacks `(argc, argv)` from `cairn_app_argc` / `cairn_app_arg`, invokes
 *    standard C `int main(int argc, char **argv)`, and flushes + exits cleanly.
 */

__attribute__((used, section(".rodata.cairn.abi")))
const char __cairn_abi_layer_tag[16] = {
    'C', 'A', 'I', 'R', 'N', '_', 'A', 'B', 'I', '\0', 'L', '1', '\0', '\0', '\0', '\0'
};

extern int main(int argc, char **argv);

CAIRN_START_SECTION _Noreturn void _start(uintptr_t boot_ptr) {
    int32_t rc = cairn_app_init(boot_ptr, CAIRN_DEFAULT_HEAP_BYTES);
    if (rc < 0) {
        cairn_app_exit((int)rc);
    }

    __cairn_libc_env_init(boot_ptr);
    __cairn_libc_io_init();

    char arg_pool[4096];
    char *argv[CAIRN_LAUNCH_MAX_ARGS + 1U];
    size_t raw_argc = cairn_app_argc();
    size_t argc = raw_argc < CAIRN_LAUNCH_MAX_ARGS ? raw_argc : CAIRN_LAUNCH_MAX_ARGS;
    size_t pos = 0U;

    for (size_t i = 0U; i < argc; ++i) {
        size_t rem = sizeof(arg_pool) - pos;
        if (rem == 0U) {
            argv[i] = &arg_pool[sizeof(arg_pool) - 1U];
            arg_pool[sizeof(arg_pool) - 1U] = '\0';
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
    argv[argc] = NULL;

    int status = main((int)argc, argv);
    exit(status);
}
