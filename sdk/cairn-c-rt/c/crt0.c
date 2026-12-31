/*
 * Cairn OS L0 freestanding C/C++ entry trampoline (`crt0.c`).
 *
 * Archived as its own object member (`cairn_crt0.o`) inside `libcairn_c_rt.a`
 * so any native C/C++ application can define a standard `int main(int argc, char **argv)`
 * without needing a `CAIRN_MAIN()` macro.
 *
 * Any binary providing its own `_start` (such as `cairn-libc`'s `crt0.o`,
 * custom `CAIRN_ENTRY(...)`, or Zig `_start`) naturally overrides this archive
 * member at link time with zero symbol conflicts.
 */

#include <stddef.h>
#include <stdint.h>

#include <cairn_app.h>

typedef void (*cairn_init_fn_t)(void);

extern cairn_init_fn_t __init_array_start[] __attribute__((weak));
extern cairn_init_fn_t __init_array_end[] __attribute__((weak));

extern int main(int argc, char **argv) __attribute__((weak));
extern int _Z4mainiPPc(int argc, char **argv) __attribute__((weak));
extern int _Z4mainv(void) __attribute__((weak));

static void run_init_array(void) {
    if (__init_array_start == (cairn_init_fn_t *)0 ||
        __init_array_end == (cairn_init_fn_t *)0) {
        return;
    }
    uintptr_t start = (uintptr_t)__init_array_start;
    uintptr_t end = (uintptr_t)__init_array_end;
    if (end <= start) {
        return;
    }
    size_t count = (end - start) / sizeof(cairn_init_fn_t);
    for (size_t i = 0U; i < count; ++i) {
        cairn_init_fn_t fn = __init_array_start[i];
        if (fn != (cairn_init_fn_t)0 && (uintptr_t)fn != (uintptr_t)-1) {
            fn();
        }
    }
}

CAIRN_START_SECTION CAIRN_NORETURN void _start(uintptr_t boot_ptr) {
    int32_t rc = cairn_app_init(boot_ptr, CAIRN_DEFAULT_HEAP_BYTES);
    if (rc < 0) {
        cairn_app_exit((int)rc);
    }

    run_init_array();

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
    argv[argc] = (char *)0;

    int exit_code;
    if (main != (int (*)(int, char **))0) {
        exit_code = main((int)argc, argv);
    } else if (_Z4mainiPPc != (int (*)(int, char **))0) {
        exit_code = _Z4mainiPPc((int)argc, argv);
    } else if (_Z4mainv != (int (*)(void))0) {
        exit_code = _Z4mainv();
    } else {
        exit_code = CAIRN_ERR_NOSYS;
    }
    cairn_app_exit(exit_code);
}
