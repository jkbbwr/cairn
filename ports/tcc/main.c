#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "cairn_app.h"
#include "libtcc.h"

/*
 * TinyCC (`tcc.elf`) standalone userspace entry point for Cairn OS.
 *
 * Supported workflows:
 *   tcc -v / --version              Print TinyCC version and target architecture
 *   tcc -h / --help / -hh           Print usage summary
 *   tcc -E <in.c> [-o <out.i>]      Preprocess C source (with built-in /cairn-inc headers)
 *   tcc -c <in.c> [-o <out.o>]      Compile C/asm source into ELF64 relocatable object
 *   tcc <in.c> -o <out.elf>         Compile and emit ELF64 binary (e.g. with -nostdlib)
 *   tcc [opts] -run <in.c> [args]   JIT-compile and execute directly via W^X MemoryObjects
 *   tcc -I<dir> -D<SYM[=VAL]> ...   Standard include & macro flags
 *
 * Input and output paths seamlessly support `/tmp/...`, `/ext4/...`, `/boot/...`,
 * `store:<name>`, and bare cairn-store object names.
 */

/* 16 MiB lazy demand-zero heap (only pages actually touched are faulted in). */
#define CAIRN_TCC_HEAP_BYTES ((size_t)(16U * 1024U * 1024U))

/* Self-describing Cairn ABI layer marker read by `cairn-std::elf` / `programs`. */
__attribute__((used, section(".rodata.cairn.abi")))
static const char CAIRN_ABI_LAYER_TAG[16] = {
    'C', 'A', 'I', 'R', 'N', '_', 'A', 'B', 'I', '\0', 'L', '1', '\0', '\0', '\0', '\0'
};

extern int tcc_main(int argc, char **argv);
extern void cairn_tcc_flush_all_files(void);

static int64_t cairn_tcc_write_stdout(const uint8_t *buf, size_t len) {
    return cairn_write(buf, len);
}

typedef struct {
    const char *name;
    const void *addr;
} run_sym_entry_t;

#define RUN_SYM(sym)        { #sym, (const void *)(uintptr_t)(sym) }
#define RUN_SYM_ADDR(sym)   { #sym, (const void *)&(sym) }
#define RUN_SYM_AS(nm, sym) { (nm), (const void *)(uintptr_t)(sym) }

static void register_run_symbols(TCCState *s) {
    static const run_sym_entry_t syms[] = {
        /* Essential C99 stdio / memory / string runtime */
        RUN_SYM(printf),
        RUN_SYM(vprintf),
        RUN_SYM(fprintf),
        RUN_SYM(vfprintf),
        RUN_SYM(sprintf),
        RUN_SYM(snprintf),
        RUN_SYM(vsnprintf),
        RUN_SYM(sscanf),
        RUN_SYM(puts),
        RUN_SYM(fputs),
        RUN_SYM(putchar),
        RUN_SYM(fputc),
        RUN_SYM(fgetc),
        RUN_SYM(fgets),
        RUN_SYM(fopen),
        RUN_SYM(fclose),
        RUN_SYM(fread),
        RUN_SYM(fwrite),
        RUN_SYM(fflush),
        RUN_SYM(fseek),
        RUN_SYM(ftell),
        RUN_SYM(rewind),
        RUN_SYM(feof),
        RUN_SYM(ferror),
        RUN_SYM(perror),
        RUN_SYM_ADDR(stdin),
        RUN_SYM_ADDR(stdout),
        RUN_SYM_ADDR(stderr),
        RUN_SYM_ADDR(errno),

        RUN_SYM(malloc),
        RUN_SYM(calloc),
        RUN_SYM(realloc),
        RUN_SYM(free),
        RUN_SYM(exit),
        RUN_SYM(abort),
        RUN_SYM(atoi),
        RUN_SYM(atol),
        RUN_SYM(strtol),
        RUN_SYM(strtoul),
        RUN_SYM(strtoll),
        RUN_SYM(strtoull),
        RUN_SYM(strtod),
        RUN_SYM(abs),
        RUN_SYM(labs),
        RUN_SYM(llabs),
        RUN_SYM(qsort),
        RUN_SYM(getenv),

        RUN_SYM(memcpy),
        RUN_SYM(memmove),
        RUN_SYM(memset),
        RUN_SYM(memcmp),
        RUN_SYM(memchr),
        RUN_SYM(strlen),
        RUN_SYM(strnlen),
        RUN_SYM(strcmp),
        RUN_SYM(strncmp),
        RUN_SYM(strcpy),
        RUN_SYM(strncpy),
        RUN_SYM(strcat),
        RUN_SYM(strncat),
        RUN_SYM(strchr),
        RUN_SYM(strrchr),
        RUN_SYM(strstr),
        RUN_SYM(strdup),
        RUN_SYM(strerror),

        RUN_SYM(isalpha),
        RUN_SYM(isdigit),
        RUN_SYM(isalnum),
        RUN_SYM(isxdigit),
        RUN_SYM(isspace),
        RUN_SYM(isprint),
        RUN_SYM(isupper),
        RUN_SYM(islower),
        RUN_SYM(tolower),
        RUN_SYM(toupper),

        RUN_SYM(open),
        RUN_SYM(read),
        RUN_SYM(write),
        RUN_SYM(close),
        RUN_SYM(lseek),
        RUN_SYM(unlink),
        RUN_SYM(time),
        RUN_SYM(gettimeofday),

        /* Native Cairn OS Layer-0 & application runtime */
        RUN_SYM_AS("cairn_write_stdout", cairn_tcc_write_stdout),
        RUN_SYM(cairn_write),
        RUN_SYM(cairn_puts),
        RUN_SYM(cairn_read),
        RUN_SYM(cairn_flush),
        RUN_SYM(cairn_store_get),
        RUN_SYM(cairn_store_put),
        RUN_SYM(cairn_store_put_tagged),
        RUN_SYM(cairn_store_find),
        RUN_SYM(cairn_store_query),
        RUN_SYM(cairn_store_delete),
        RUN_SYM(cairn_fs_read),
        RUN_SYM(cairn_fs_write),
        RUN_SYM(cairn_fs_mkdir),
        RUN_SYM(cairn_fs_remove),
        RUN_SYM(cairn_fs_stat),
        RUN_SYM(cairn_fs_list),
        RUN_SYM(cairn_env_get),
        RUN_SYM(cairn_env_set),
        RUN_SYM(cairn_env_remove),
        RUN_SYM(cairn_clock_ns),
        RUN_SYM(cairn_wall_clock_unix_secs),
        RUN_SYM(cairn_sleep_ns),
        RUN_SYM(cairn_sleep_ms),
        RUN_SYM(cairn_random_fill),
        RUN_SYM(cairn_sys_mono_ns),
        RUN_SYM(cairn_sys_wall_secs),
        RUN_SYM(cairn_sys_hwcap),
        RUN_SYM(cairn_domain_id),
        RUN_SYM(cairn_yield),
        RUN_SYM(cairn_alloc),
        RUN_SYM(cairn_free),
        RUN_SYM(cairn_mem_alloc_wx),
        RUN_SYM(cairn_mem_protect_rx),
        RUN_SYM(cairn_mem_free_wx),
    };

    size_t count = sizeof(syms) / sizeof(syms[0]);
    for (size_t i = 0U; i < count; ++i) {
        (void)tcc_add_symbol(s, syms[i].name, syms[i].addr);
    }
}

static int flag_takes_separate_arg(const char *arg) {
    return strcmp(arg, "-I") == 0
        || strcmp(arg, "-D") == 0
        || strcmp(arg, "-U") == 0
        || strcmp(arg, "-L") == 0
        || strcmp(arg, "-l") == 0
        || strcmp(arg, "-B") == 0
        || strcmp(arg, "-x") == 0
        || strcmp(arg, "-isystem") == 0
        || strcmp(arg, "-include") == 0;
}

static int run_c_in_memory(int tcc_argc, char **tcc_argv, int run_idx) {
    const char *run_extra = tcc_argv[run_idx] + 4; /* optional shebang options after "-run" */
    int file_idx = run_idx + 1;
    if (file_idx >= tcc_argc) {
        fprintf(stderr, "tcc: error: no input files\n");
        return 1;
    }

    TCCState *s = tcc_new();
    if (s == NULL) {
        fprintf(stderr, "tcc: error: failed to initialize compiler state\n");
        return 1;
    }

    /* Always skip external libc/libtcc1 disk lookup; symbols are resolved from our live table. */
    (void)tcc_set_options(s, "-nostdlib");

    const char *pre_files[CAIRN_LAUNCH_MAX_ARGS];
    int nb_pre_files = 0;

    for (int i = 1; i < run_idx; ++i) {
        const char *arg = tcc_argv[i];
        if (arg[0] == '-' && arg[1] != '\0') {
            if (flag_takes_separate_arg(arg) && i + 1 < run_idx) {
                char joined[512];
                snprintf(joined, sizeof(joined), "%s %s", arg, tcc_argv[i + 1]);
                if (tcc_set_options(s, joined) < 0) {
                    tcc_delete(s);
                    return 1;
                }
                ++i;
            } else {
                if (tcc_set_options(s, arg) < 0) {
                    tcc_delete(s);
                    return 1;
                }
            }
        } else if (nb_pre_files < (int)CAIRN_LAUNCH_MAX_ARGS) {
            pre_files[nb_pre_files++] = arg;
        }
    }

    if (run_extra[0] != '\0') {
        if (tcc_set_options(s, run_extra) < 0) {
            tcc_delete(s);
            return 1;
        }
    }

    if (tcc_set_output_type(s, TCC_OUTPUT_MEMORY) < 0) {
        tcc_delete(s);
        return 1;
    }

    for (int i = 0; i < nb_pre_files; ++i) {
        if (tcc_add_file(s, pre_files[i]) < 0) {
            tcc_delete(s);
            return 1;
        }
    }

    const char *main_file = tcc_argv[file_idx];
    if (tcc_add_file(s, main_file) < 0) {
        tcc_delete(s);
        return 1;
    }

    register_run_symbols(s);

    if (tcc_relocate(s) < 0) {
        tcc_delete(s);
        return 1;
    }

    void *entry_sym = tcc_get_symbol(s, "main");
    if (entry_sym == NULL) {
        fprintf(stderr, "tcc: error: 'main' not defined\n");
        tcc_delete(s);
        return 1;
    }

    int prog_argc = tcc_argc - file_idx;
    char **prog_argv = &tcc_argv[file_idx];

    errno = 0;
    (void)fflush(stdout);
    (void)fflush(stderr);

    int (*prog_main)(int, char **) = (int (*)(int, char **))(uintptr_t)entry_sym;
    int rc = prog_main(prog_argc, prog_argv);

    (void)fflush(stdout);
    (void)fflush(stderr);
    cairn_tcc_flush_all_files();
    (void)cairn_flush();

    tcc_delete(s);
    return rc;
}

static int find_run_flag(int tcc_argc, char **tcc_argv) {
    for (int i = 1; i < tcc_argc; ++i) {
        const char *arg = tcc_argv[i];
        if (strcmp(arg, "--") == 0) {
            break;
        }
        if (strcmp(arg, "-run") == 0 ||
            (strncmp(arg, "-run", 4) == 0 && arg[4] == ' ')) {
            return i;
        }
        if (flag_takes_separate_arg(arg) && i + 1 < tcc_argc) {
            ++i;
        }
    }
    return -1;
}

static int is_tcc_prog_arg0(const char *arg0) {
    if (arg0 == NULL || arg0[0] == '\0') {
        return 0;
    }
    const char *base = strrchr(arg0, '/');
    base = (base != NULL) ? (base + 1) : arg0;
    return strcmp(base, "tcc") == 0
        || strcmp(base, "tcc.elf") == 0
        || strcmp(base, "cc") == 0;
}

int cairn_main(int argc, const char **argv) {
    char *tcc_argv[CAIRN_LAUNCH_MAX_ARGS + 2U];
    int tcc_argc = 0;

    if (argc > 0 && is_tcc_prog_arg0(argv[0])) {
        for (int i = 0; i < argc && tcc_argc < (int)(CAIRN_LAUNCH_MAX_ARGS + 1U); ++i) {
            tcc_argv[tcc_argc++] = (char *)argv[i];
        }
    } else {
        tcc_argv[tcc_argc++] = (char *)"tcc";
        for (int i = 0; i < argc && tcc_argc < (int)(CAIRN_LAUNCH_MAX_ARGS + 1U); ++i) {
            tcc_argv[tcc_argc++] = (char *)argv[i];
        }
    }
    tcc_argv[tcc_argc] = NULL;

    /* Handle --help cleanly with exit code 0 (TinyCC handles -h/-hh/--version/-v directly). */
    if (tcc_argc == 2 && strcmp(tcc_argv[1], "--help") == 0) {
        tcc_argv[1] = (char *)"-h";
    }

    int run_idx = find_run_flag(tcc_argc, tcc_argv);
    int rc;
    if (run_idx > 0) {
        rc = run_c_in_memory(tcc_argc, tcc_argv, run_idx);
    } else {
        rc = tcc_main(tcc_argc, tcc_argv);
    }
    cairn_tcc_flush_all_files();
    (void)cairn_flush();
    return rc;
}

CAIRN_MAIN_WITH_HEAP(CAIRN_TCC_HEAP_BYTES)
