#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cairn_app.h"
#include "cairn_qjs.h"
#include "quickjs.h"

/*
 * QuickJS-ng standalone ES2023 JavaScript runtime for Cairn OS (`qjs.elf`).
 *
 * Supported invocations:
 *   qjs -e "<js>" [args...]      Evaluate inline JS script/module & drain Promise jobs
 *   qjs [-m] <script> [args...]  Execute JS from `/tmp/...`, `/ext4/...`, `/boot/...`, or cairn-store
 *   qjs                          Interactive ES2023 REPL (`qjs> ` prompt, `.exit` / Ctrl-D)
 *   qjs -v / --version           Print version and exit
 *   qjs -h / --help              Print usage summary and exit
 */

#ifndef CONFIG_VERSION
#define CONFIG_VERSION "cairn-qjs"
#endif

#if defined(__aarch64__)
#define CAIRN_QJS_ARCH "aarch64"
#elif defined(__x86_64__)
#define CAIRN_QJS_ARCH "x86_64"
#elif defined(__riscv)
#define CAIRN_QJS_ARCH "riscv64"
#else
#define CAIRN_QJS_ARCH "unknown"
#endif

/* Reserve 16 MiB lazy demand-zero user heap (faulted only on touch). */
#define CAIRN_QJS_HEAP_BYTES      (16U * 1024U * 1024U)
#define CAIRN_QJS_MEM_LIMIT       (12U * 1024U * 1024U)
/* Guard JS recursion safely inside Cairn's 1 MiB demand-zero stack. */
#define CAIRN_QJS_STACK_LIMIT     (512U * 1024U)
#define CAIRN_QJS_REPL_LINE_MAX   4096U

/* Self-describing Cairn ABI layer marker read by `cairn-std::elf` / `programs`. */
#if defined(__ELF__)
__attribute__((used, section(".rodata.cairn.abi")))
#endif
static const char CAIRN_ABI_LAYER_TAG[16] = {
    'C', 'A', 'I', 'R', 'N', '_', 'A', 'B', 'I', '\0', 'L', '1', '\0', '\0', '\0', '\0'
};

/* =========================================================================
 * Custom QuickJS Runtime Callbacks (Allocator, Clocks, Entropy)
 * ========================================================================= */

static void *qjs_rt_calloc(void *opaque, size_t count, size_t size) {
    (void)opaque;
    return calloc(count, size);
}

static void *qjs_rt_malloc(void *opaque, size_t size) {
    (void)opaque;
    return malloc(size);
}

static void qjs_rt_free(void *opaque, void *ptr) {
    (void)opaque;
    free(ptr);
}

static void *qjs_rt_realloc(void *opaque, void *ptr, size_t size) {
    (void)opaque;
    return realloc(ptr, size);
}

static size_t qjs_rt_malloc_usable_size(const void *ptr) {
    return cairn_malloc_usable_size(ptr);
}

static int64_t qjs_rt_realtime_clock(void *opaque) {
    (void)opaque;
    uint64_t secs = cairn_wall_clock_unix_secs();
    uint64_t mono = cairn_clock_ns();
    if (secs > 0) {
        return (int64_t)(secs * 1000000000ULL + (mono % 1000000000ULL));
    }
    return (int64_t)mono;
}

static int64_t qjs_rt_monotonic_clock(void *opaque) {
    (void)opaque;
    return (int64_t)cairn_clock_ns();
}

static int qjs_rt_timezone_offset(void *opaque, int64_t time_ms) {
    (void)opaque;
    (void)time_ms;
    return 0; /* UTC */
}

static const JSMallocFunctions s_qjs_malloc_funcs = {
    .js_calloc = qjs_rt_calloc,
    .js_malloc = qjs_rt_malloc,
    .js_free = qjs_rt_free,
    .js_realloc = qjs_rt_realloc,
    .js_malloc_usable_size = qjs_rt_malloc_usable_size,
};

/* =========================================================================
 * Script & Module Evaluation + Promise Job Draining
 * ========================================================================= */

static int has_suffix(const char *str, const char *suffix) {
    size_t slen = strlen(str);
    size_t xlen = strlen(suffix);
    return (slen >= xlen) && (memcmp(str + slen - xlen, suffix, xlen) == 0);
}

static void print_repl_value(JSContext *ctx, JSValueConst val) {
    if (JS_IsUndefined(val)) {
        return;
    }
    if (JS_IsString(val)) {
        JSValue json = JS_JSONStringify(ctx, val, JS_UNDEFINED, JS_UNDEFINED);
        if (!JS_IsException(json) && JS_IsString(json)) {
            const char *s = JS_ToCString(ctx, json);
            if (s != NULL) {
                cairn_qjs_write_str(s);
                cairn_qjs_write_stdout("\n", 1);
                JS_FreeCString(ctx, s);
            }
            JS_FreeValue(ctx, json);
            return;
        }
        JS_FreeValue(ctx, json);
    }
    if (JS_IsBigInt(val)) {
        const char *s = JS_ToCString(ctx, val);
        if (s != NULL) {
            cairn_qjs_write_str(s);
            cairn_qjs_write_str("n\n");
            JS_FreeCString(ctx, s);
            return;
        }
    }
    const char *s = JS_ToCString(ctx, val);
    if (s != NULL) {
        cairn_qjs_write_str(s);
        cairn_qjs_write_stdout("\n", 1);
        JS_FreeCString(ctx, s);
    } else {
        JSValue exc = JS_GetException(ctx);
        JS_FreeValue(ctx, exc);
        cairn_qjs_write_str("[value]\n");
    }
}

static int is_ident_char(unsigned char c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
           (c >= '0' && c <= '9') || c == '_' || c == '$';
}

/*
 * Lightweight ES module syntax detector (zero extra JSRuntime allocation).
 * Detects top-level `import ...` (excluding dynamic `import(` and `import.meta`),
 * `export ...`, and top-level `await ...` statements outside comments/strings.
 */
static int detect_es_module(const char *src, size_t len) {
    size_t i = 0;
    int brace_depth = 0;
    int prev_dot = 0;

    /* Skip optional #! shebang */
    if (len >= 2 && src[0] == '#' && src[1] == '!') {
        while (i < len && src[i] != '\n') ++i;
    }

    while (i < len) {
        unsigned char c = (unsigned char)src[i];

        /* Skip whitespace */
        if (c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\v' || c == '\f') {
            ++i;
            continue;
        }
        /* Skip line comment */
        if (c == '/' && i + 1 < len && src[i + 1] == '/') {
            i += 2;
            while (i < len && src[i] != '\n') ++i;
            continue;
        }
        /* Skip block comment */
        if (c == '/' && i + 1 < len && src[i + 1] == '*') {
            i += 2;
            while (i + 1 < len && !(src[i] == '*' && src[i + 1] == '/')) ++i;
            i = (i + 1 < len) ? (i + 2) : len;
            continue;
        }
        /* Skip string / template literals */
        if (c == '\'' || c == '"' || c == '`') {
            unsigned char q = c;
            ++i;
            while (i < len && (unsigned char)src[i] != q) {
                if (src[i] == '\\' && i + 1 < len) {
                    i += 2;
                } else {
                    ++i;
                }
            }
            if (i < len) ++i;
            prev_dot = 0;
            continue;
        }
        if (c == '{') { ++brace_depth; prev_dot = 0; ++i; continue; }
        if (c == '}') { if (brace_depth > 0) --brace_depth; prev_dot = 0; ++i; continue; }
        if (c == '.') { prev_dot = 1; ++i; continue; }

        if (is_ident_char(c)) {
            size_t start = i;
            while (i < len && is_ident_char((unsigned char)src[i])) ++i;
            size_t tok_len = i - start;

            if (brace_depth == 0 && !prev_dot) {
                size_t j = i;
                while (j < len && (src[j] == ' ' || src[j] == '\t' || src[j] == '\r' || src[j] == '\n')) {
                    ++j;
                }
                if (tok_len == 6 && memcmp(src + start, "import", 6) == 0) {
                    if (j < len && src[j] != '(' && src[j] != '.' && src[j] != ':' && src[j] != '=') {
                        return 1;
                    }
                } else if (tok_len == 6 && memcmp(src + start, "export", 6) == 0) {
                    if (j < len && src[j] != ':' && src[j] != '=') {
                        return 1;
                    }
                } else if (tok_len == 5 && memcmp(src + start, "await", 5) == 0) {
                    if (j < len && src[j] != ':' && src[j] != '=' && src[j] != ';') {
                        return 1;
                    }
                }
            }
            prev_dot = 0;
            continue;
        }

        prev_dot = 0;
        ++i;
    }
    return 0;
}

static int eval_code(JSRuntime *rt, JSContext *ctx,
                     const char *buf, size_t len,
                     const char *filename, int force_module, int print_result) {
    int is_module = force_module;
    if (is_module < 0) {
        is_module = has_suffix(filename, ".mjs") || detect_es_module(buf, len);
    }

    JSValue val;
    if (is_module) {
        val = JS_Eval(ctx, buf, len, filename,
                      JS_EVAL_TYPE_MODULE | JS_EVAL_FLAG_COMPILE_ONLY);
        if (JS_IsException(val)) {
            cairn_qjs_dump_error(ctx);
            return 1;
        }
        JSModuleDef *m = (JSModuleDef *)JS_VALUE_GET_PTR(val);
        JSValue meta = JS_GetImportMeta(ctx, m);
        if (!JS_IsException(meta)) {
            JS_DefinePropertyValueStr(ctx, meta, "url", JS_NewString(ctx, filename),
                                      JS_PROP_C_W_E);
            JS_DefinePropertyValueStr(ctx, meta, "main", JS_NewBool(ctx, true),
                                      JS_PROP_C_W_E);
            JS_FreeValue(ctx, meta);
        }
        val = JS_EvalFunction(ctx, val);
    } else {
        val = JS_Eval(ctx, buf, len, filename, JS_EVAL_TYPE_GLOBAL);
    }

    if (JS_IsException(val)) {
        cairn_qjs_dump_error(ctx);
        (void)cairn_qjs_drain_jobs(rt, ctx);
        return 1;
    }

    int job_rc = cairn_qjs_drain_jobs(rt, ctx);
    int exit_code = (job_rc == 0) ? 0 : 1;

    if (is_module && JS_IsPromise(val)) {
        JSPromiseStateEnum state = JS_PromiseState(ctx, val);
        if (state == JS_PROMISE_REJECTED) {
            JSValue reason = JS_PromiseResult(ctx, val);
            cairn_qjs_dump_val_error(ctx, reason);
            JS_FreeValue(ctx, reason);
            exit_code = 1;
        }
    } else if (print_result) {
        print_repl_value(ctx, val);
    }

    JS_FreeValue(ctx, val);
    return exit_code;
}

/* =========================================================================
 * Interactive REPL (VT100 Line Reader over Cairn Console Stdin)
 * ========================================================================= */

#define RX_BUF_CAP 64U
static uint8_t s_rx_buf[RX_BUF_CAP];
static size_t s_rx_head = 0;
static size_t s_rx_tail = 0;
static uint8_t s_rx_last_was_cr = 0;

static int stdin_read_byte(void) {
    for (;;) {
        if (s_rx_head < s_rx_tail) {
            uint8_t c = s_rx_buf[s_rx_head++];
            if (c == '\n') {
                if (s_rx_last_was_cr) {
                    s_rx_last_was_cr = 0;
                    continue;
                }
                return '\n';
            }
            s_rx_last_was_cr = (c == '\r') ? 1U : 0U;
            return (c == '\r') ? '\n' : (int)c;
        }
        s_rx_head = 0;
        s_rx_tail = 0;
        int64_t n = cairn_read(s_rx_buf, sizeof(s_rx_buf));
        if (n > 0) {
            s_rx_tail = (size_t)n;
            continue;
        }
        if (n == 0 || n == CAIRN_ERR_AGAIN) {
            cairn_sleep_ms(5);
            continue;
        }
        return -1; /* EOF / stream closed */
    }
}

/* Returns line length >= 0, -1 on EOF/Ctrl-D, -2 on Ctrl-C cancel. */
static int repl_read_line(char *buf, size_t cap) {
    size_t len = 0;
    for (;;) {
        int c = stdin_read_byte();
        if (c < 0) {
            if (len > 0) {
                buf[len] = '\0';
                return (int)len;
            }
            return -1;
        }
        if (c == 4) { /* Ctrl-D */
            if (len == 0) {
                cairn_qjs_write_stdout("\n", 1);
                return -1;
            }
            continue;
        }
        if (c == 3) { /* Ctrl-C */
            cairn_qjs_write_str("^C\n");
            return -2;
        }
        if (c == '\n') {
            cairn_qjs_write_stdout("\n", 1);
            buf[len] = '\0';
            return (int)len;
        }
        if (c == 8 || c == 127) { /* Backspace / DEL */
            if (len > 0) {
                --len;
                cairn_qjs_write_str("\b \b");
            }
            continue;
        }
        if (c == 27) { /* Ignore basic VT100 escape sequences */
            int next = stdin_read_byte();
            if (next == '[') {
                for (;;) {
                    int esc = stdin_read_byte();
                    if (esc < 0 || (esc >= 0x40 && esc <= 0x7e)) {
                        break;
                    }
                }
            }
            continue;
        }
        if (c >= 0x20 && c <= 0x7e && len + 1 < cap) {
            char ch = (char)c;
            buf[len++] = ch;
            cairn_qjs_write_stdout(&ch, 1);
        }
    }
}

static void print_repl_help(void) {
    cairn_qjs_write_str(
        "QuickJS-ng REPL commands:\n"
        "  .help    Show this help message\n"
        "  .exit    Exit the REPL (or press Ctrl-D)\n"
        "Globals: cairn.store, cairn.fs, cairn.sys, console.log, print\n"
    );
}

static int run_repl(JSRuntime *rt, JSContext *ctx) {
    printf("QuickJS-ng %s (%s) on Cairn OS (%s)\n",
           JS_GetVersion(), CONFIG_VERSION, CAIRN_QJS_ARCH);
    cairn_qjs_write_str("Type '.help' for commands, '.exit' or Ctrl-D to quit.\n");

    char *line = (char *)malloc(CAIRN_QJS_REPL_LINE_MAX);
    if (line == NULL) {
        cairn_qjs_write_str("qjs: out of memory starting REPL\n");
        return 1;
    }

    for (;;) {
        cairn_qjs_write_str("qjs> ");
        int n = repl_read_line(line, CAIRN_QJS_REPL_LINE_MAX);
        if (n == -1) {
            break;
        }
        if (n == -2) {
            continue;
        }

        /* Trim leading/trailing ASCII whitespace */
        char *start = line;
        while (*start == ' ' || *start == '\t') ++start;
        char *end = line + n;
        while (end > start && (end[-1] == ' ' || end[-1] == '\t')) --end;
        *end = '\0';

        if (start == end) {
            continue;
        }
        if (strcmp(start, ".exit") == 0 || strcmp(start, ".quit") == 0) {
            break;
        }
        if (strcmp(start, ".help") == 0) {
            print_repl_help();
            continue;
        }

        (void)eval_code(rt, ctx, start, (size_t)(end - start), "<repl>", 0, 1);
    }

    free(line);
    return 0;
}

/* =========================================================================
 * CLI Parsing & Entry Point
 * ========================================================================= */

static int is_prog_name_arg0(const char *arg0) {
    if (arg0 == NULL) {
        return 0;
    }
    const char *base = strrchr(arg0, '/');
    base = (base != NULL) ? (base + 1) : arg0;
    return strcmp(base, "qjs") == 0
        || strcmp(base, "qjs.elf") == 0
        || strcmp(base, "quickjs") == 0
        || strcmp(base, "quickjs.elf") == 0;
}

static void print_usage(void) {
    printf(
        "QuickJS-ng %s (%s) on Cairn OS (%s)\n"
        "Usage: qjs [options] [script [args...]]\n"
        "  -e <expr>    Evaluate JavaScript expression/script (ES2023 + Promises)\n"
        "  -m           Force ES module mode\n"
        "  -v, --version  Print QuickJS-ng version\n"
        "  -h, --help   Print this help message\n"
        "  <script>     Run JS file from /tmp, /ext4, /boot, or cairn-store\n"
        "  (no args)    Start interactive REPL ('qjs> ' prompt, .exit / Ctrl-D)\n",
        JS_GetVersion(), CONFIG_VERSION, CAIRN_QJS_ARCH
    );
}

int cairn_main(int argc, const char **argv) {
    int arg_idx = 0;
    if (argc > 0 && is_prog_name_arg0(argv[0])) {
        arg_idx = 1;
    }

    const char *eval_str = NULL;
    int force_module = -1;

    while (arg_idx < argc) {
        const char *arg = argv[arg_idx];
        if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            print_usage();
            (void)cairn_flush();
            return 0;
        }
        if (strcmp(arg, "-v") == 0 || strcmp(arg, "-V") == 0 ||
            strcmp(arg, "--version") == 0) {
            printf("QuickJS-ng %s (%s) on Cairn OS (%s)\n",
                   JS_GetVersion(), CONFIG_VERSION, CAIRN_QJS_ARCH);
            (void)cairn_flush();
            return 0;
        }
        if (strcmp(arg, "-m") == 0 || strcmp(arg, "--module") == 0) {
            force_module = 1;
            ++arg_idx;
            continue;
        }
        if (strcmp(arg, "-e") == 0 || strcmp(arg, "--eval") == 0) {
            if (arg_idx + 1 >= argc) {
                cairn_qjs_write_str("qjs: option -e requires an argument\n");
                (void)cairn_flush();
                return 2;
            }
            eval_str = argv[arg_idx + 1];
            arg_idx += 2;
            break;
        }
        if (strcmp(arg, "--") == 0) {
            ++arg_idx;
            break;
        }
        if (arg[0] == '-' && arg[1] != '\0') {
            printf("qjs: unknown option '%s'\n", arg);
            (void)cairn_flush();
            return 2;
        }
        break;
    }

    /* Populate `cairn.sys.args()` with remaining script/user arguments */
    if (arg_idx < argc) {
        cairn_qjs_set_args(argc - arg_idx, &argv[arg_idx]);
    } else {
        cairn_qjs_set_args(0, NULL);
    }

    JSRuntimeOptions rt_opts;
    memset(&rt_opts, 0, sizeof(rt_opts));
    rt_opts.version = JS_RUNTIME_OPTIONS_VERSION;
    rt_opts.malloc_functions = &s_qjs_malloc_funcs;
    rt_opts.random_bytes = cairn_qjs_random_bytes;
    rt_opts.realtime_clock = qjs_rt_realtime_clock;
    rt_opts.monotonic_clock = qjs_rt_monotonic_clock;
    rt_opts.timezone_offset = qjs_rt_timezone_offset;

    JSRuntime *rt = JS_NewRuntime3(&rt_opts);
    if (rt == NULL) {
        cairn_qjs_write_str("qjs: failed to initialize QuickJS runtime\n");
        (void)cairn_flush();
        return 1;
    }
    JS_SetMemoryLimit(rt, CAIRN_QJS_MEM_LIMIT);
    JS_SetMaxStackSize(rt, CAIRN_QJS_STACK_LIMIT);
    JS_SetModuleLoaderFunc(rt, cairn_qjs_module_normalize,
                           cairn_qjs_module_loader, NULL);
    JS_SetDynamicImportFunc(rt, cairn_qjs_dynamic_import, NULL);

    JSContext *ctx = JS_NewContext(rt);
    if (ctx == NULL) {
        JS_FreeRuntime(rt);
        cairn_qjs_write_str("qjs: failed to create JS context\n");
        (void)cairn_flush();
        return 1;
    }

    if (cairn_qjs_register_cairn(ctx) < 0) {
        cairn_qjs_dump_error(ctx);
        JS_FreeContext(ctx);
        JS_FreeRuntime(rt);
        (void)cairn_flush();
        return 1;
    }

    int exit_code = 0;

    if (eval_str != NULL) {
        exit_code = eval_code(rt, ctx, eval_str, strlen(eval_str),
                              "<eval>", force_module, 0);
    } else if (arg_idx < argc) {
        const char *script = argv[arg_idx];
        uint8_t *buf = NULL;
        size_t len = 0;
        int64_t rc = cairn_qjs_read_source(script, &buf, &len);
        if (rc < 0) {
            printf("qjs: cannot open '%s' (err=%ld)\n", script, (long)rc);
            exit_code = 1;
        } else {
            exit_code = eval_code(rt, ctx, (const char *)buf, len,
                                  script, force_module, 0);
            free(buf);
        }
    } else {
        exit_code = run_repl(rt, ctx);
    }

    JS_FreeContext(ctx);
    JS_FreeRuntime(rt);
    (void)cairn_flush();
    return exit_code;
}

CAIRN_MAIN_WITH_HEAP(CAIRN_QJS_HEAP_BYTES)
