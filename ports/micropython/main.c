#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cairn_app.h"
#include "genhdr/mpversion.h"
#include "py/builtin.h"
#include "py/compile.h"
#include "py/cstack.h"
#include "py/gc.h"
#include "py/lexer.h"
#include "py/mperrno.h"
#include "py/mphal.h"
#include "py/mpstate.h"
#include "py/obj.h"
#include "py/objexcept.h"
#include "py/objlist.h"
#include "py/objstringio.h"
#include "py/repl.h"
#include "py/runtime.h"
#include "shared/readline/readline.h"
#include "shared/runtime/pyexec.h"

/*
 * MicroPython standalone userspace entry point for Cairn OS (`python.elf`).
 *
 * Supported invocations:
 *   python                       Interactive friendly REPL (Ctrl-D to exit)
 *   python -c "<code>" [args...] Execute inline Python statement(s)
 *   python <script> [args...]    Execute script from `/...` filesystem or cairn-store
 *   python -V / --version        Print version and exit
 *   python -h / --help           Print usage summary and exit
 */

#define CAIRN_SCRIPT_MAX_BYTES (128U * 1024U)

/* Self-describing Cairn ABI layer marker read by `cairn-std::elf` / `programs`.
 * L0 Native (`N0`): built-in `import cairn` directly bridges Cairn OS's capability-native
 * object store, VFS, networking, hardware CSPRNG, lifecycle mailbox, and child spawning.
 */
__attribute__((used, section(".rodata.cairn.abi")))
static const char CAIRN_ABI_LAYER_TAG[16] = {
    'C', 'A', 'I', 'R', 'N', '_', 'A', 'B', 'I', '\0', 'N', '0', '\0', '\0', '\0', '\0'
};

/* -------------------------------------------------------------------------
 * Garbage collector root scanner (callee-saved registers + C stack)
 * ------------------------------------------------------------------------- */

MP_NOINLINE void gc_collect(void) {
    gc_collect_start();

    #if defined(__aarch64__)
    uintptr_t regs[11];
    __asm__ volatile (
        "stp x19, x20, [%0, #0]\n"
        "stp x21, x22, [%0, #16]\n"
        "stp x23, x24, [%0, #32]\n"
        "stp x25, x26, [%0, #48]\n"
        "stp x27, x28, [%0, #64]\n"
        "str x29,      [%0, #80]\n"
        :
        : "r" (regs)
        : "memory"
        );
    #elif defined(__x86_64__)
    uintptr_t regs[6];
    __asm__ volatile (
        "movq %%rbx, 0(%0)\n"
        "movq %%rbp, 8(%0)\n"
        "movq %%r12, 16(%0)\n"
        "movq %%r13, 24(%0)\n"
        "movq %%r14, 32(%0)\n"
        "movq %%r15, 40(%0)\n"
        :
        : "r" (regs)
        : "memory"
        );
    #elif defined(__riscv) && (__riscv_xlen == 64)
    uintptr_t regs[12];
    __asm__ volatile (
        "sd x8,   0(%0)\n"
        "sd x9,   8(%0)\n"
        "sd x18, 16(%0)\n"
        "sd x19, 24(%0)\n"
        "sd x20, 32(%0)\n"
        "sd x21, 40(%0)\n"
        "sd x22, 48(%0)\n"
        "sd x23, 56(%0)\n"
        "sd x24, 64(%0)\n"
        "sd x25, 72(%0)\n"
        "sd x26, 80(%0)\n"
        "sd x27, 88(%0)\n"
        :
        : "r" (regs)
        : "memory"
        );
    #else
    uintptr_t regs[1] = { 0 };
    #endif

    uintptr_t sp_addr = (uintptr_t)regs;
    uintptr_t top_addr = (uintptr_t)MP_STATE_THREAD(stack_top);
    if (top_addr > sp_addr) {
        gc_collect_root((void **)(void *)regs, (top_addr - sp_addr) / sizeof(uintptr_t));
    }

    gc_collect_end();
}

/* -------------------------------------------------------------------------
 * Cairn filesystem & cairn-store script loader
 * ------------------------------------------------------------------------- */

static int64_t cairn_read_source(const char *path, uint8_t *buf, size_t cap) {
    if (path == NULL || path[0] == '\0') {
        return CAIRN_ERR_INVAL;
    }
    if (path[0] == '/') {
        return cairn_fs_read(path, buf, cap);
    }
    return cairn_store_get(path, buf, cap);
}

mp_import_stat_t mp_import_stat(const char *path) {
    uint8_t probe[1];
    int64_t rc = cairn_read_source(path, probe, sizeof(probe));
    if (rc >= 0 || rc == CAIRN_ERR_OVERFLOW) {
        return MP_IMPORT_STAT_FILE;
    }
    return MP_IMPORT_STAT_NO_EXIST;
}

mp_lexer_t *mp_lexer_new_from_file(qstr filename) {
    const char *path = qstr_str(filename);
    uint8_t *tmp = cairn_alloc(CAIRN_SCRIPT_MAX_BYTES, 16U);
    if (tmp == NULL) {
        mp_raise_OSError(MP_ENOMEM);
    }

    int64_t n = cairn_read_source(path, tmp, CAIRN_SCRIPT_MAX_BYTES);
    if (n < 0) {
        cairn_free(tmp, CAIRN_SCRIPT_MAX_BYTES, 16U);
        mp_raise_OSError(MP_ENOENT);
    }

    char *copy = NULL;
    nlr_buf_t nlr;
    if (nlr_push(&nlr) == 0) {
        copy = m_new(char, (size_t)n);
        if (n > 0) {
            memcpy(copy, tmp, (size_t)n);
        }
        nlr_pop();
        cairn_free(tmp, CAIRN_SCRIPT_MAX_BYTES, 16U);
    } else {
        cairn_free(tmp, CAIRN_SCRIPT_MAX_BYTES, 16U);
        nlr_jump(nlr.ret_val);
    }

    return mp_lexer_new_from_str_len(filename, copy, (size_t)n, (size_t)n);
}

mp_obj_t mp_builtin_open(size_t n_args, const mp_obj_t *args, mp_map_t *kwargs) {
    (void)kwargs;
    const char *path = mp_obj_str_get_str(args[0]);
    const char *mode = (n_args >= 2) ? mp_obj_str_get_str(args[1]) : "r";
    int is_binary = (strchr(mode, 'b') != NULL);
    if (strchr(mode, 'w') != NULL || strchr(mode, 'a') != NULL || strchr(mode, 'x') != NULL) {
        mp_raise_OSError(MP_EROFS);
    }

    uint8_t *tmp = cairn_alloc(CAIRN_SCRIPT_MAX_BYTES, 16U);
    if (tmp == NULL) {
        mp_raise_OSError(MP_ENOMEM);
    }

    int64_t n = cairn_read_source(path, tmp, CAIRN_SCRIPT_MAX_BYTES);
    if (n < 0) {
        cairn_free(tmp, CAIRN_SCRIPT_MAX_BYTES, 16U);
        mp_raise_OSError(MP_ENOENT);
    }

    mp_obj_t data;
    nlr_buf_t nlr;
    if (nlr_push(&nlr) == 0) {
        data = is_binary
            ? mp_obj_new_bytes(tmp, (size_t)n)
            : mp_obj_new_str((const char *)tmp, (size_t)n);
        nlr_pop();
        cairn_free(tmp, CAIRN_SCRIPT_MAX_BYTES, 16U);
    } else {
        cairn_free(tmp, CAIRN_SCRIPT_MAX_BYTES, 16U);
        nlr_jump(nlr.ret_val);
    }

    const mp_obj_type_t *io_type = is_binary ? &mp_type_bytesio : &mp_type_stringio;
    return mp_call_function_1(MP_OBJ_FROM_PTR(io_type), data);
}
MP_DEFINE_CONST_FUN_OBJ_KW(mp_builtin_open_obj, 1, mp_builtin_open);

/* -------------------------------------------------------------------------
 * Exception & fatal error hooks required by MicroPython core
 * ------------------------------------------------------------------------- */

NORETURN void nlr_jump_fail(void *val) {
    (void)val;
    mp_hal_stdout_tx_str("fatal: uncaught NLR jump\r\n");
    cairn_app_exit(1);
}

#ifndef NDEBUG
void __assert_func(const char *file, int line, const char *func, const char *expr) {
    printf("Assertion '%s' failed at %s:%d (%s)\n", expr, file, line, func);
    (void)cairn_flush();
    cairn_app_exit(134);
}
#endif

/* -------------------------------------------------------------------------
 * Script / inline code execution
 * ------------------------------------------------------------------------- */

static int extract_system_exit_code(mp_obj_t exc) {
    mp_obj_exception_t *e = (mp_obj_exception_t *)MP_OBJ_TO_PTR(exc);
    if (e->args == NULL || e->args->len == 0) {
        return 0;
    }
    mp_obj_t arg = e->args->items[0];
    if (arg == mp_const_none) {
        return 0;
    }
    mp_int_t code = 0;
    if (mp_obj_get_int_maybe(arg, &code)) {
        return (int)code;
    }
    mp_obj_print_helper(&mp_plat_print, arg, PRINT_STR);
    mp_hal_stdout_tx_str("\r\n");
    return 1;
}

static int exec_source(const char *src, size_t len, qstr source_name) {
    nlr_buf_t nlr;
    if (nlr_push(&nlr) == 0) {
        mp_lexer_t *lex = mp_lexer_new_from_str_len(source_name, src, len, 0);
        mp_parse_tree_t parse_tree = mp_parse(lex, MP_PARSE_FILE_INPUT);
        mp_obj_t module_fun = mp_compile(&parse_tree, source_name, false);
        mp_call_function_0(module_fun);
        mp_handle_pending(true);
        nlr_pop();
        return 0;
    } else {
        mp_handle_pending(false);
        mp_obj_t exc = MP_OBJ_FROM_PTR(nlr.ret_val);
        if (mp_obj_is_subclass_fast(
                MP_OBJ_FROM_PTR(((mp_obj_base_t *)nlr.ret_val)->type),
                MP_OBJ_FROM_PTR(&mp_type_SystemExit))) {
            return extract_system_exit_code(exc);
        }
        mp_obj_print_exception(&mp_plat_print, exc);
        return 1;
    }
}

/* -------------------------------------------------------------------------
 * CLI argument helpers & entry point
 * ------------------------------------------------------------------------- */

static int is_prog_name_arg0(const char *arg0) {
    if (arg0 == NULL) {
        return 0;
    }
    const char *base = strrchr(arg0, '/');
    base = (base != NULL) ? (base + 1) : arg0;
    return strcmp(base, "python") == 0
        || strcmp(base, "python.elf") == 0
        || strcmp(base, "micropython") == 0
        || strcmp(base, "micropython.elf") == 0;
}

static void populate_sys_argv(int count, const char **items) {
    #if MICROPY_PY_SYS_ARGV
    mp_obj_list_init(MP_OBJ_TO_PTR(mp_sys_argv), 0);
    for (int i = 0; i < count; ++i) {
        mp_obj_list_append(mp_sys_argv, mp_obj_new_str(items[i], strlen(items[i])));
    }
    #else
    (void)count;
    (void)items;
    #endif
}

static void print_usage(void) {
    mp_hal_stdout_tx_str(
        "Usage: python [option] [script [args...]]\r\n"
        "  -c <code>    Execute Python code string\r\n"
        "  -V           Print MicroPython version\r\n"
        "  -h           Print this help message\r\n"
        "  <script>     Run script from /path (ext4/boot) or cairn-store\r\n"
        "  (no args)    Start interactive Python 3 REPL (Ctrl-D to exit)\r\n"
    );
}

int cairn_main(int argc, const char **argv) {
    int arg_idx = 0;
    if (argc > 0 && is_prog_name_arg0(argv[0])) {
        arg_idx = 1;
    }

    if (arg_idx < argc) {
        if (strcmp(argv[arg_idx], "-V") == 0 || strcmp(argv[arg_idx], "--version") == 0) {
            mp_hal_stdout_tx_str(MICROPY_BANNER_NAME_AND_VERSION "; " MICROPY_BANNER_MACHINE "\r\n");
            (void)cairn_flush();
            return 0;
        }
        if (strcmp(argv[arg_idx], "-h") == 0 || strcmp(argv[arg_idx], "--help") == 0) {
            print_usage();
            (void)cairn_flush();
            return 0;
        }
    }

    uint8_t *heap = cairn_alloc(MICROPY_HEAP_SIZE, 16U);
    if (heap == NULL) {
        mp_hal_stdout_tx_str("python: failed to allocate GC heap\r\n");
        (void)cairn_flush();
        return 1;
    }

    mp_cstack_init_with_sp_here(MICROPY_CAIRN_STACK_SIZE);
    gc_init(heap, heap + MICROPY_HEAP_SIZE);
    mp_init();
    readline_init0();

    int exit_code = 0;

    if (arg_idx >= argc) {
        /* Interactive REPL mode */
        const char *empty_argv[1] = { "" };
        populate_sys_argv(1, empty_argv);

        for (;;) {
            int ret;
            if (pyexec_mode_kind == PYEXEC_MODE_RAW_REPL) {
                ret = pyexec_raw_repl();
            } else {
                ret = pyexec_friendly_repl();
            }
            if (ret & PYEXEC_FORCED_EXIT) {
                break;
            }
        }
        exit_code = 0;
    } else if (strcmp(argv[arg_idx], "-c") == 0) {
        if (arg_idx + 1 >= argc) {
            mp_hal_stdout_tx_str("python: option -c requires an argument\r\n");
            exit_code = 2;
        } else {
            const char *code = argv[arg_idx + 1];
            const char *py_argv[CAIRN_LAUNCH_MAX_ARGS];
            int py_argc = 0;
            py_argv[py_argc++] = "-c";
            for (int i = arg_idx + 2; i < argc && py_argc < (int)CAIRN_LAUNCH_MAX_ARGS; ++i) {
                py_argv[py_argc++] = argv[i];
            }
            populate_sys_argv(py_argc, py_argv);
            exit_code = exec_source(code, strlen(code), MP_QSTR__lt_string_gt_);
        }
    } else {
        /* Script file (/ext4/... or /boot/...) or cairn-store object */
        const char *script = argv[arg_idx];
        populate_sys_argv(argc - arg_idx, &argv[arg_idx]);

        uint8_t *buf = cairn_alloc(CAIRN_SCRIPT_MAX_BYTES, 16U);
        if (buf == NULL) {
            mp_hal_stdout_tx_str("python: out of memory reading script\r\n");
            exit_code = 1;
        } else {
            int64_t n = cairn_read_source(script, buf, CAIRN_SCRIPT_MAX_BYTES);
            if (n < 0) {
                mp_hal_stdout_tx_str("python: cannot open '");
                mp_hal_stdout_tx_str(script);
                mp_hal_stdout_tx_str("'\r\n");
                exit_code = 1;
            } else {
                qstr src_qstr = qstr_from_str(script);
                exit_code = exec_source((const char *)buf, (size_t)n, src_qstr);
            }
            cairn_free(buf, CAIRN_SCRIPT_MAX_BYTES, 16U);
        }
    }

    mp_deinit();
    cairn_free(heap, MICROPY_HEAP_SIZE, 16U);
    (void)cairn_flush();
    return exit_code;
}

CAIRN_MAIN()
