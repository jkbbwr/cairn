#include <stddef.h>
#include <string.h>

#include "embedded_headers.h"

/*
 * Built-in C99/C11 and Cairn OS headers served virtually from `/cairn-inc/...`.
 *
 * Allows `tcc` to preprocess and compile standalone C programs out of the box
 * on Cairn OS with zero external header files staged on disk.
 */

static const char HDR_STDDEF_H[] =
    "#ifndef _STDDEF_H\n"
    "#define _STDDEF_H\n"
    "typedef __SIZE_TYPE__ size_t;\n"
    "typedef __PTRDIFF_TYPE__ ptrdiff_t;\n"
    "typedef __PTRDIFF_TYPE__ ssize_t;\n"
    "typedef __WCHAR_TYPE__ wchar_t;\n"
    "typedef __PTRDIFF_TYPE__ intptr_t;\n"
    "typedef __SIZE_TYPE__ uintptr_t;\n"
    "#if __STDC_VERSION__ >= 201112L\n"
    "typedef union { long long __ll; long double __ld; } max_align_t;\n"
    "#endif\n"
    "#ifndef NULL\n"
    "#define NULL ((void *)0)\n"
    "#endif\n"
    "#undef offsetof\n"
    "#define offsetof(type, field) __builtin_offsetof(type, field)\n"
    "#endif /* _STDDEF_H */\n";

static const char HDR_STDINT_H[] =
    "#ifndef _STDINT_H\n"
    "#define _STDINT_H\n"
    "typedef signed char        int8_t;\n"
    "typedef unsigned char      uint8_t;\n"
    "typedef short              int16_t;\n"
    "typedef unsigned short     uint16_t;\n"
    "typedef int                int32_t;\n"
    "typedef unsigned int       uint32_t;\n"
    "typedef long               int64_t;\n"
    "typedef unsigned long      uint64_t;\n"
    "typedef int8_t             int_least8_t;\n"
    "typedef uint8_t            uint_least8_t;\n"
    "typedef int16_t            int_least16_t;\n"
    "typedef uint16_t           uint_least16_t;\n"
    "typedef int32_t            int_least32_t;\n"
    "typedef uint32_t           uint_least32_t;\n"
    "typedef int64_t            int_least64_t;\n"
    "typedef uint64_t           uint_least64_t;\n"
    "typedef int8_t             int_fast8_t;\n"
    "typedef uint8_t            uint_fast8_t;\n"
    "typedef long               int_fast16_t;\n"
    "typedef unsigned long      uint_fast16_t;\n"
    "typedef long               int_fast32_t;\n"
    "typedef unsigned long      uint_fast32_t;\n"
    "typedef long               int_fast64_t;\n"
    "typedef unsigned long      uint_fast64_t;\n"
    "typedef long               intptr_t;\n"
    "typedef unsigned long      uintptr_t;\n"
    "typedef long               intmax_t;\n"
    "typedef unsigned long      uintmax_t;\n"
    "#define INT8_MIN   (-128)\n"
    "#define INT8_MAX   127\n"
    "#define UINT8_MAX  255U\n"
    "#define INT16_MIN  (-32768)\n"
    "#define INT16_MAX  32767\n"
    "#define UINT16_MAX 65535U\n"
    "#define INT32_MIN  (-2147483647 - 1)\n"
    "#define INT32_MAX  2147483647\n"
    "#define UINT32_MAX 4294967295U\n"
    "#define INT64_MIN  (-9223372036854775807L - 1)\n"
    "#define INT64_MAX  9223372036854775807L\n"
    "#define UINT64_MAX 18446744073709551615UL\n"
    "#define INTPTR_MIN INT64_MIN\n"
    "#define INTPTR_MAX INT64_MAX\n"
    "#define UINTPTR_MAX UINT64_MAX\n"
    "#define INTMAX_MIN INT64_MIN\n"
    "#define INTMAX_MAX INT64_MAX\n"
    "#define UINTMAX_MAX UINT64_MAX\n"
    "#define SIZE_MAX   UINT64_MAX\n"
    "#define PTRDIFF_MIN INT64_MIN\n"
    "#define PTRDIFF_MAX INT64_MAX\n"
    "#define INT8_C(x)   (x)\n"
    "#define UINT8_C(x)  (x)\n"
    "#define INT16_C(x)  (x)\n"
    "#define UINT16_C(x) (x)\n"
    "#define INT32_C(x)  (x)\n"
    "#define UINT32_C(x) (x ## U)\n"
    "#define INT64_C(x)  (x ## L)\n"
    "#define UINT64_C(x) (x ## UL)\n"
    "#define INTMAX_C(x) (x ## L)\n"
    "#define UINTMAX_C(x) (x ## UL)\n"
    "#endif /* _STDINT_H */\n";

static const char HDR_STDBOOL_H[] =
    "#ifndef _STDBOOL_H\n"
    "#define _STDBOOL_H\n"
    "#define bool _Bool\n"
    "#define true 1\n"
    "#define false 0\n"
    "#define __bool_true_false_are_defined 1\n"
    "#endif /* _STDBOOL_H */\n";

static const char HDR_STDARG_H[] =
    "#ifndef _STDARG_H\n"
    "#define _STDARG_H\n"
    "typedef __builtin_va_list va_list;\n"
    "#define va_start __builtin_va_start\n"
    "#define va_arg   __builtin_va_arg\n"
    "#define va_copy  __builtin_va_copy\n"
    "#define va_end   __builtin_va_end\n"
    "typedef va_list __gnuc_va_list;\n"
    "#define _VA_LIST_DEFINED\n"
    "#endif /* _STDARG_H */\n";

static const char HDR_LIMITS_H[] =
    "#ifndef _LIMITS_H\n"
    "#define _LIMITS_H\n"
    "#define CHAR_BIT   8\n"
    "#define SCHAR_MIN  (-128)\n"
    "#define SCHAR_MAX  127\n"
    "#define UCHAR_MAX  255\n"
    "#ifdef __CHAR_UNSIGNED__\n"
    "#define CHAR_MIN   0\n"
    "#define CHAR_MAX   UCHAR_MAX\n"
    "#else\n"
    "#define CHAR_MIN   SCHAR_MIN\n"
    "#define CHAR_MAX   SCHAR_MAX\n"
    "#endif\n"
    "#define SHRT_MIN   (-32768)\n"
    "#define SHRT_MAX   32767\n"
    "#define USHRT_MAX  65535\n"
    "#define INT_MIN    (-2147483647 - 1)\n"
    "#define INT_MAX    2147483647\n"
    "#define UINT_MAX   4294967295U\n"
    "#define LONG_MIN   (-9223372036854775807L - 1)\n"
    "#define LONG_MAX   9223372036854775807L\n"
    "#define ULONG_MAX  18446744073709551615UL\n"
    "#define LLONG_MIN  (-9223372036854775807LL - 1)\n"
    "#define LLONG_MAX  9223372036854775807LL\n"
    "#define ULLONG_MAX 18446744073709551615ULL\n"
    "#define PATH_MAX   1024\n"
    "#endif /* _LIMITS_H */\n";

static const char HDR_FLOAT_H[] =
    "#ifndef _FLOAT_H\n"
    "#define _FLOAT_H\n"
    "#define FLT_RADIX      2\n"
    "#define FLT_MANT_DIG   24\n"
    "#define FLT_DIG        6\n"
    "#define FLT_MIN_EXP    (-125)\n"
    "#define FLT_MAX_EXP    128\n"
    "#define FLT_EPSILON    1.19209290e-7F\n"
    "#define FLT_MIN        1.17549435e-38F\n"
    "#define FLT_MAX        3.40282347e+38F\n"
    "#define DBL_MANT_DIG   53\n"
    "#define DBL_DIG        15\n"
    "#define DBL_MIN_EXP    (-1021)\n"
    "#define DBL_MAX_EXP    1024\n"
    "#define DBL_EPSILON    2.2204460492503131e-16\n"
    "#define DBL_MIN        2.2250738585072014e-308\n"
    "#define DBL_MAX        1.7976931348623157e+308\n"
    "#endif /* _FLOAT_H */\n";

static const char HDR_INTTYPES_H[] =
    "#ifndef _INTTYPES_H\n"
    "#define _INTTYPES_H\n"
    "#include <stdint.h>\n"
    "#define PRId8  \"d\"\n"
    "#define PRId16 \"d\"\n"
    "#define PRId32 \"d\"\n"
    "#define PRId64 \"ld\"\n"
    "#define PRIu8  \"u\"\n"
    "#define PRIu16 \"u\"\n"
    "#define PRIu32 \"u\"\n"
    "#define PRIu64 \"lu\"\n"
    "#define PRIx8  \"x\"\n"
    "#define PRIx16 \"x\"\n"
    "#define PRIx32 \"x\"\n"
    "#define PRIx64 \"lx\"\n"
    "#define PRIX64 \"lX\"\n"
    "#define PRIdPTR \"ld\"\n"
    "#define PRIuPTR \"lu\"\n"
    "#define PRIxPTR \"lx\"\n"
    "#endif /* _INTTYPES_H */\n";

static const char HDR_STDIO_H[] =
    "#ifndef _STDIO_H\n"
    "#define _STDIO_H\n"
    "#include <stddef.h>\n"
    "#include <stdarg.h>\n"
    "#ifndef EOF\n"
    "#define EOF (-1)\n"
    "#endif\n"
    "#ifndef SEEK_SET\n"
    "#define SEEK_SET 0\n"
    "#define SEEK_CUR 1\n"
    "#define SEEK_END 2\n"
    "#endif\n"
    "typedef struct __cairn_file FILE;\n"
    "extern FILE *stdin;\n"
    "extern FILE *stdout;\n"
    "extern FILE *stderr;\n"
    "FILE *fopen(const char *path, const char *mode);\n"
    "int fclose(FILE *stream);\n"
    "int fflush(FILE *stream);\n"
    "size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream);\n"
    "size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream);\n"
    "int fgetc(FILE *stream);\n"
    "char *fgets(char *s, int size, FILE *stream);\n"
    "int fputc(int c, FILE *stream);\n"
    "int putchar(int c);\n"
    "int fputs(const char *s, FILE *stream);\n"
    "int puts(const char *s);\n"
    "int printf(const char *fmt, ...);\n"
    "int vprintf(const char *fmt, va_list ap);\n"
    "int fprintf(FILE *stream, const char *fmt, ...);\n"
    "int vfprintf(FILE *stream, const char *fmt, va_list ap);\n"
    "int sprintf(char *str, const char *fmt, ...);\n"
    "int snprintf(char *str, size_t size, const char *fmt, ...);\n"
    "int vsnprintf(char *str, size_t size, const char *fmt, va_list ap);\n"
    "#endif /* _STDIO_H */\n";

static const char HDR_STDLIB_H[] =
    "#ifndef _STDLIB_H\n"
    "#define _STDLIB_H\n"
    "#include <stddef.h>\n"
    "#define EXIT_SUCCESS 0\n"
    "#define EXIT_FAILURE 1\n"
    "void *malloc(size_t size);\n"
    "void *calloc(size_t nmemb, size_t size);\n"
    "void *realloc(void *ptr, size_t size);\n"
    "void free(void *ptr);\n"
    "void abort(void);\n"
    "void exit(int status);\n"
    "int abs(int x);\n"
    "long labs(long x);\n"
    "int atoi(const char *s);\n"
    "long atol(const char *s);\n"
    "long strtol(const char *nptr, char **endptr, int base);\n"
    "unsigned long strtoul(const char *nptr, char **endptr, int base);\n"
    "long long strtoll(const char *nptr, char **endptr, int base);\n"
    "unsigned long long strtoull(const char *nptr, char **endptr, int base);\n"
    "double strtod(const char *nptr, char **endptr);\n"
    "char *getenv(const char *name);\n"
    "void qsort(void *base, size_t nmemb, size_t size, int (*cmp)(const void *, const void *));\n"
    "#endif /* _STDLIB_H */\n";

static const char HDR_STRING_H[] =
    "#ifndef _STRING_H\n"
    "#define _STRING_H\n"
    "#include <stddef.h>\n"
    "void *memcpy(void *dst, const void *src, size_t n);\n"
    "void *memmove(void *dst, const void *src, size_t n);\n"
    "void *memset(void *dst, int c, size_t n);\n"
    "int memcmp(const void *a, const void *b, size_t n);\n"
    "void *memchr(const void *s, int c, size_t n);\n"
    "size_t strlen(const char *s);\n"
    "size_t strnlen(const char *s, size_t maxlen);\n"
    "int strcmp(const char *a, const char *b);\n"
    "int strncmp(const char *a, const char *b, size_t n);\n"
    "char *strcpy(char *dst, const char *src);\n"
    "char *strncpy(char *dst, const char *src, size_t n);\n"
    "char *strcat(char *dst, const char *src);\n"
    "char *strncat(char *dst, const char *src, size_t n);\n"
    "char *strchr(const char *s, int c);\n"
    "char *strrchr(const char *s, int c);\n"
    "char *strstr(const char *haystack, const char *needle);\n"
    "char *strdup(const char *s);\n"
    "char *strerror(int errnum);\n"
    "#endif /* _STRING_H */\n";

static const char HDR_CTYPE_H[] =
    "#ifndef _CTYPE_H\n"
    "#define _CTYPE_H\n"
    "int isalpha(int c);\n"
    "int isdigit(int c);\n"
    "int isalnum(int c);\n"
    "int isxdigit(int c);\n"
    "int isspace(int c);\n"
    "int isprint(int c);\n"
    "int isupper(int c);\n"
    "int islower(int c);\n"
    "int tolower(int c);\n"
    "int toupper(int c);\n"
    "#endif /* _CTYPE_H */\n";

static const char HDR_ERRNO_H[] =
    "#ifndef _ERRNO_H\n"
    "#define _ERRNO_H\n"
    "extern int errno;\n"
    "#define EPERM 1\n"
    "#define ENOENT 2\n"
    "#define EIO 5\n"
    "#define EBADF 9\n"
    "#define EAGAIN 11\n"
    "#define ENOMEM 12\n"
    "#define EACCES 13\n"
    "#define EEXIST 17\n"
    "#define EISDIR 21\n"
    "#define EINVAL 22\n"
    "#define ENOSPC 28\n"
    "#define EROFS 30\n"
    "#define ERANGE 34\n"
    "#define ENOSYS 38\n"
    "#endif /* _ERRNO_H */\n";

static const char HDR_UNISTD_H[] =
    "#ifndef _UNISTD_H\n"
    "#define _UNISTD_H\n"
    "#include <stddef.h>\n"
    "#define STDIN_FILENO 0\n"
    "#define STDOUT_FILENO 1\n"
    "#define STDERR_FILENO 2\n"
    "ssize_t read(int fd, void *buf, size_t count);\n"
    "ssize_t write(int fd, const void *buf, size_t count);\n"
    "int close(int fd);\n"
    "int unlink(const char *pathname);\n"
    "char *getcwd(char *buf, size_t size);\n"
    "#endif /* _UNISTD_H */\n";

static const char HDR_ASSERT_H[] =
    "#ifndef _ASSERT_H\n"
    "#define _ASSERT_H\n"
    "#ifdef NDEBUG\n"
    "#define assert(expr) ((void)0)\n"
    "#else\n"
    "void abort(void);\n"
    "#define assert(expr) ((expr) ? (void)0 : abort())\n"
    "#endif\n"
    "#endif /* _ASSERT_H */\n";

static const char HDR_CAIRN_H[] =
    "#ifndef CAIRN_H\n"
    "#define CAIRN_H\n"
    "#include <stddef.h>\n"
    "#include <stdint.h>\n"
    "#define CAIRN_ABI_VERSION  0x00010000U\n"
    "#define CAIRN_PAGE_SIZE    4096U\n"
    "#define CAIRN_OK           0\n"
    "#define CAIRN_ERR_INVAL    (-1)\n"
    "#define CAIRN_ERR_PERM     (-2)\n"
    "#define CAIRN_ERR_NOMEM    (-5)\n"
    "#define CAIRN_ERR_AGAIN    (-7)\n"
    "#define CAIRN_ERR_OVERFLOW (-13)\n"
    "#define CAIRN_ERR_NOSYS    (-14)\n"
    "int64_t  cairn_yield(void);\n"
    "uint32_t cairn_abi_version(void);\n"
    "uint32_t cairn_domain_id(void);\n"
    "int64_t  cairn_console_write(const uint8_t *ptr, size_t len);\n"
    "int64_t  cairn_console_read(uint8_t *out, size_t max_len);\n"
    "uint64_t cairn_time_ns(void);\n"
    "void     cairn_sleep_ms(uint64_t ms);\n"
    "uint8_t *cairn_alloc(size_t size, size_t align);\n"
    "void     cairn_free(uint8_t *ptr, size_t size, size_t align);\n"
    "#endif /* CAIRN_H */\n";

static const char HDR_CAIRN_APP_H[] =
    "#ifndef CAIRN_APP_H\n"
    "#define CAIRN_APP_H\n"
    "#include <cairn.h>\n"
    "#define CAIRN_LAUNCH_MAX_ARGS    16U\n"
    "#define CAIRN_DEFAULT_HEAP_BYTES ((size_t)(8U * 1024U * 1024U))\n"
    "int32_t  cairn_app_init(uintptr_t boot_ptr, size_t heap_bytes);\n"
    "size_t   cairn_app_argc(void);\n"
    "int64_t  cairn_app_arg(size_t idx, char *buf, size_t cap);\n"
    "int32_t  cairn_app_is_interactive(void);\n"
    "void     cairn_app_exit(int code);\n"
    "int64_t  cairn_puts(const char *s);\n"
    "int64_t  cairn_write(const uint8_t *buf, size_t len);\n"
    "int64_t  cairn_write_stdout(const uint8_t *buf, size_t len);\n"
    "int64_t  cairn_read(uint8_t *buf, size_t cap);\n"
    "int64_t  cairn_flush(void);\n"
    "int64_t  cairn_store_get(const char *name, uint8_t *buf, size_t cap);\n"
    "int64_t  cairn_store_put(const char *name, const uint8_t *data, size_t len);\n"
    "int64_t  cairn_store_put_tagged(const char *name, const uint8_t *data, size_t len, const char *tags_csv);\n"
    "int64_t  cairn_store_find(const char *tags_csv, uint8_t *out_buf, size_t out_cap);\n"
    "int64_t  cairn_store_delete(const char *name_ptr, size_t name_len);\n"
    "int64_t  cairn_fs_read(const char *path, uint8_t *buf, size_t cap);\n"
    "int64_t  cairn_fs_write(const char *path, const uint8_t *data, size_t len);\n"
    "int64_t  cairn_fs_mkdir(const char *path_ptr, size_t path_len);\n"
    "int64_t  cairn_fs_remove(const char *path_ptr, size_t path_len);\n"
    "int64_t  cairn_fs_stat(const char *path_ptr, size_t path_len, uint8_t *out_is_dir, uint64_t *out_size);\n"
    "int64_t  cairn_fs_list(const char *path, uint8_t *out_buf, size_t out_cap);\n"
    "int64_t  cairn_env_get(const char *key_ptr, size_t key_len, char *out_buf, size_t out_cap);\n"
    "int64_t  cairn_env_set(const char *key_ptr, size_t key_len, const char *val_ptr, size_t val_len);\n"
    "int64_t  cairn_env_remove(const char *key_ptr, size_t key_len);\n"
    "uint64_t cairn_clock_ns(void);\n"
    "uint64_t cairn_wall_clock_unix_secs(void);\n"
    "int64_t  cairn_random_fill(uint8_t *buf, size_t len);\n"
    "void     cairn_sleep_ns(uint64_t ns);\n"
    "void    *cairn_mem_alloc_wx(size_t pages, uint32_t *out_cap);\n"
    "int64_t  cairn_mem_protect_rx(uint32_t mem_cap, void *va, size_t pages);\n"
    "int64_t  cairn_mem_free_wx(uint32_t mem_cap, void *va, size_t pages);\n"
    "#endif /* CAIRN_APP_H */\n";

typedef struct {
    const char *name;
    const char *content;
    size_t len;
} embedded_header_t;

#define EMB_HDR(fname, sym) { (fname), (sym), sizeof(sym) - 1U }

static const embedded_header_t EMBEDDED_HEADERS[] = {
    EMB_HDR("stddef.h",    HDR_STDDEF_H),
    EMB_HDR("stdint.h",    HDR_STDINT_H),
    EMB_HDR("stdbool.h",   HDR_STDBOOL_H),
    EMB_HDR("stdarg.h",    HDR_STDARG_H),
    EMB_HDR("limits.h",    HDR_LIMITS_H),
    EMB_HDR("float.h",     HDR_FLOAT_H),
    EMB_HDR("inttypes.h",  HDR_INTTYPES_H),
    EMB_HDR("stdio.h",     HDR_STDIO_H),
    EMB_HDR("stdlib.h",    HDR_STDLIB_H),
    EMB_HDR("string.h",    HDR_STRING_H),
    EMB_HDR("ctype.h",     HDR_CTYPE_H),
    EMB_HDR("errno.h",     HDR_ERRNO_H),
    EMB_HDR("unistd.h",    HDR_UNISTD_H),
    EMB_HDR("assert.h",    HDR_ASSERT_H),
    EMB_HDR("cairn.h",     HDR_CAIRN_H),
    EMB_HDR("cairn_app.h", HDR_CAIRN_APP_H),
};

const char *cairn_tcc_find_embedded_header(const char *rel_name, size_t *out_len) {
    if (rel_name == NULL) {
        return NULL;
    }
    while (*rel_name == '/') {
        ++rel_name;
    }
    size_t count = sizeof(EMBEDDED_HEADERS) / sizeof(EMBEDDED_HEADERS[0]);
    for (size_t i = 0; i < count; ++i) {
        if (strcmp(EMBEDDED_HEADERS[i].name, rel_name) == 0) {
            if (out_len != NULL) {
                *out_len = EMBEDDED_HEADERS[i].len;
            }
            return EMBEDDED_HEADERS[i].content;
        }
    }
    return NULL;
}
