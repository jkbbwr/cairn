/*
 * Cairn OS Pure-C Layer-0 Native Entry Point for id Software DOOM (`cairn_start.c`).
 *
 * Embeds the `CAIRN_ABI\0N0` native layer marker, initializes `cairn-c-rt` with
 * a 24 MiB lazy demand-zero virtual heap reservation, unpacks launch arguments
 * into Doom's `myargc`/`myargv`, and transfers control directly to `D_DoomMain()`.
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "cairn_app.h"
#include "cairn_libc_internal.h"

#include "d_main.h"
#include "m_argv.h"

/* Reserve 24 MiB lazy demand-zero heap (only touched pages consume memory quota). */
#define DOOM_HEAP_BYTES ((size_t)(24U * 1024U * 1024U))

/* Self-describing Layer-0 native Cairn ABI tag read by `cairn-std::elf` / `stone`. */
#if defined(__ELF__)
__attribute__((used, section(".rodata.cairn.abi")))
#endif
const char __cairn_abi_layer_tag[16] = {
    'C', 'A', 'I', 'R', 'N', '_', 'A', 'B', 'I', '\0', 'N', '0', '\0', '\0', '\0', '\0'
};

static char  s_arg_pool[4096];
static char *s_argv[CAIRN_LAUNCH_MAX_ARGS + 2U];

CAIRN_START_SECTION CAIRN_NORETURN void _start(uintptr_t boot_ptr) {
    int32_t rc = cairn_app_init(boot_ptr, DOOM_HEAP_BYTES);
    if (rc < 0) {
        cairn_app_exit((int)rc);
    }

    __cairn_libc_env_init(boot_ptr);

    size_t raw_argc = cairn_app_argc();
    size_t pos = 0U;
    size_t argc = 0U;

    /* Ensure argv[0] is always populated with "doom" if supervisor passed 0 args. */
    if (raw_argc == 0U) {
        s_argv[0] = "doom";
        argc = 1U;
    } else {
        size_t limit = raw_argc < CAIRN_LAUNCH_MAX_ARGS ? raw_argc : CAIRN_LAUNCH_MAX_ARGS;
        /* Copy args starting at slot 1, then prepend "doom" unless arg(0) is already the program name. */
        argc = 1U;
        for (size_t i = 0U; i < limit; ++i) {
            size_t rem = sizeof(s_arg_pool) - pos;
            if (rem == 0U) {
                break;
            }
            int64_t n = cairn_app_arg(i, &s_arg_pool[pos], rem);
            if (n >= 0 && (size_t)n < rem) {
                s_argv[argc++] = &s_arg_pool[pos];
                pos += (size_t)n + 1U;
            }
        }
        if (argc == 1U) {
            s_argv[0] = "doom";
        } else {
            const char *base = s_argv[1];
            for (const char *p = s_argv[1]; *p != '\0'; ++p) {
                if (*p == '/') {
                    base = p + 1;
                }
            }
            if (strcmp(base, "doom") == 0 || strcmp(base, "doom.elf") == 0) {
                for (size_t i = 1U; i < argc; ++i) {
                    s_argv[i - 1U] = s_argv[i];
                }
                --argc;
            } else {
                s_argv[0] = "doom";
            }
        }
    }
    s_argv[argc] = NULL;

    myargc = (int)argc;
    myargv = s_argv;

    D_DoomMain();
    cairn_app_exit(0);
}
