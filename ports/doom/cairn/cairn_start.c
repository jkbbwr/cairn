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
        /* Check if first argument looks like a flag (e.g. "--gui" from launcher) */
        int first_is_flag = 0;
        {
            char probe[8];
            int64_t pn = cairn_app_arg(0U, probe, sizeof(probe));
            if (pn > 0 && probe[0] == '-') {
                first_is_flag = 1;
            }
        }
        if (first_is_flag) {
            s_argv[argc++] = "doom";
        }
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
    }
    s_argv[argc] = NULL;

    myargc = (int)argc;
    myargv = s_argv;

    D_DoomMain();
    cairn_app_exit(0);
}
