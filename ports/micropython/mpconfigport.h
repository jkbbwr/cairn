#ifndef CAIRN_MPCONFIGPORT_H
#define CAIRN_MPCONFIGPORT_H

#include <alloca.h>
#include <stdint.h>

/*
 * Cairn OS MicroPython port configuration.
 *
 * Targets standalone 64-bit freestanding ELFs on aarch64, x86_64, and riscv64
 * layered over Cairn OS's pure-Cairn application runtime (`include/cairn_app.h`).
 */

#define MICROPY_CONFIG_ROM_LEVEL                (MICROPY_CONFIG_ROM_LEVEL_BASIC_FEATURES)

/* Core VM, compiler, garbage collector & interactive REPL */
#define MICROPY_ENABLE_COMPILER                 (1)
#define MICROPY_ENABLE_GC                       (1)
#define MICROPY_GC_ALLOC_THRESHOLD              (1)
#define MICROPY_ENABLE_FINALISER                (1)
#define MICROPY_STACK_CHECK                     (1)
#define MICROPY_STACK_CHECK_MARGIN              (2048)
#define MICROPY_ENABLE_EMERGENCY_EXCEPTION_BUF  (1)
#define MICROPY_KBD_EXCEPTION                   (1)
#define MICROPY_HELPER_REPL                     (1)
#define MICROPY_REPL_AUTO_INDENT                (1)
#define MICROPY_REPL_EMACS_KEYS                 (1)
#define MICROPY_ENABLE_EXTERNAL_IMPORT          (1)
#define MICROPY_CPYTHON_COMPAT                  (1)
#define MICROPY_ERROR_REPORTING                 (MICROPY_ERROR_REPORTING_DETAILED)
#define MICROPY_WARNINGS                        (1)
#define MICROPY_ROM_TEXT_COMPRESSION            (0)
#define MICROPY_ENABLE_SCHEDULER                (0)

/* Numeric types: arbitrary-precision integers & IEEE-754 double floats */
#define MICROPY_LONGINT_IMPL                    (MICROPY_LONGINT_IMPL_MPZ)
#define MICROPY_FLOAT_IMPL                      (MICROPY_FLOAT_IMPL_DOUBLE)
#define MICROPY_PY_BUILTINS_FLOAT               (1)
#define MICROPY_PY_BUILTINS_COMPLEX             (1)
#define MICROPY_PY_MATH                         (1)
#define MICROPY_PY_MATH_CONSTANTS               (1)
#define MICROPY_PY_MATH_SPECIAL_FUNCTIONS       (1)
#define MICROPY_PY_CMATH                        (1)
#define MP_NEED_LOG2                            (1)

/* Built-in & extended modules */
#define MICROPY_PY_BUILTINS_HELP                (1)
#define MICROPY_PY_SYS                          (1)
#define MICROPY_PY_SYS_ARGV                     (1)
#define MICROPY_PY_SYS_EXIT                     (1)
#define MICROPY_PY_SYS_MAXSIZE                  (1)
#define MICROPY_PY_SYS_MODULES                  (1)
#define MICROPY_PY_SYS_STDFILES                 (1)
#define MICROPY_PY_SYS_STDIO_BUFFER             (0)
#define MICROPY_PY_SYS_PLATFORM                 "cairn"
#define MICROPY_PY_IO                           (1)
#define MICROPY_PY_IO_IOBASE                    (0)
#define MICROPY_PY_IO_FILEIO                    (0)
#define MICROPY_PY_TIME                         (1)
#define MICROPY_PY_TIME_GMTIME_LOCALTIME_MKTIME (0)
#define MICROPY_PY_TIME_TIME_TIME_NS            (1)
#define MICROPY_PY_TIME_INCLUDEFILE             "modtime_cairn.c"
#define MICROPY_PY_JSON                         (1)
#define MICROPY_PY_RANDOM                       (1)
#define MICROPY_PY_RANDOM_EXTRA_FUNCS           (1)
#define MICROPY_PY_BINASCII                     (1)
#define MICROPY_PY_HASHLIB                      (1)
#define MICROPY_PY_HASHLIB_SHA256               (1)
#define MICROPY_PY_STRUCT                       (1)
#define MICROPY_PY_COLLECTIONS                  (1)
#define MICROPY_PY_COLLECTIONS_DEQUE            (1)
#define MICROPY_PY_COLLECTIONS_ORDEREDDICT      (1)
#define MICROPY_PY_RE                           (1)
#define MICROPY_PY_RE_SUB                       (1)
#define MICROPY_PY_OS                           (0)
#define MICROPY_PY_SELECT                       (1)
#define MICROPY_PY_ASYNCIO                      (1)
#define MICROPY_VFS                             (0)
#define MICROPY_MODULE_FROZEN_MPY               (0)
#define MICROPY_MODULE_FROZEN_STR               (0)

/* Freestanding printf & errno */
#define MICROPY_USE_INTERNAL_PRINTF             (1)
#define MICROPY_USE_INTERNAL_ERRNO              (0)

/* Path & parser limits */
#define MICROPY_ALLOC_PATH_MAX                  (256)
#define MICROPY_ALLOC_PARSE_CHUNK_INIT          (32)

/* Architecture identification & banner */
#define MICROPY_HW_BOARD_NAME                   "Cairn OS"
#if defined(__aarch64__)
#define MICROPY_HW_MCU_NAME                     "aarch64"
#elif defined(__x86_64__)
#define MICROPY_HW_MCU_NAME                     "x86_64"
#elif defined(__riscv)
#define MICROPY_HW_MCU_NAME                     "riscv64"
#else
#define MICROPY_HW_MCU_NAME                     "unknown"
#endif

#define MICROPY_BANNER_NAME_AND_VERSION         "MicroPython on Cairn OS [L0 Native]"
#define MICROPY_BANNER_MACHINE                  "MicroPython " MICROPY_GIT_TAG " (" MICROPY_HW_MCU_NAME ")"

/* 64-bit LP64 machine type definitions */
typedef intptr_t mp_int_t;
typedef uintptr_t mp_uint_t;
typedef int64_t mp_off_t;

#define MP_SSIZE_MAX                            (0x7fffffffffffffffLL)
#define INT_FMT                                 "%ld"
#define UINT_FMT                                "%lu"

/* GC heap size allocated from Cairn's demand-zero user heap (2 MiB, faulted lazily) */
#define MICROPY_HEAP_SIZE                       (2U * 1024U * 1024U)

/* C stack budget for recursion guard (backed by Cairn's 1 MiB demand-zero stack) */
#define MICROPY_CAIRN_STACK_SIZE                (512U * 1024U)

#define MP_STATE_PORT                           MP_STATE_VM

#endif /* CAIRN_MPCONFIGPORT_H */
