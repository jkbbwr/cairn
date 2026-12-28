#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "cairn_app.h"

/*
 * Minimal freestanding C11 runtime shim for SQLite 3 on Cairn OS.
 *
 * `libcairn_c_rt.a` already exports `memcpy`, `memmove`, `memset`, `memcmp`,
 * and `strlen`, so those five symbols are intentionally NOT redefined here.
 */

int errno = 0;

struct cairn_file {
    int fd;
};

static struct cairn_file s_stdin_file  = { 0 };
static struct cairn_file s_stdout_file = { 1 };
static struct cairn_file s_stderr_file = { 2 };

FILE *stdin  = &s_stdin_file;
FILE *stdout = &s_stdout_file;
FILE *stderr = &s_stderr_file;

/* -------------------------------------------------------------------------
 * Memory & string routines
 * ------------------------------------------------------------------------- */

void *memchr(const void *s, int c, size_t n) {
    const unsigned char *p = (const unsigned char *)s;
    unsigned char target = (unsigned char)c;
    while (n-- > 0U) {
        if (*p == target) {
            return (void *)p;
        }
        ++p;
    }
    return NULL;
}

size_t strnlen(const char *s, size_t maxlen) {
    size_t n = 0U;
    while (n < maxlen && s[n] != '\0') {
        ++n;
    }
    return n;
}

int strcmp(const char *a, const char *b) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    while (*pa != '\0' && *pa == *pb) {
        ++pa;
        ++pb;
    }
    return (int)*pa - (int)*pb;
}

int strncmp(const char *a, const char *b, size_t n) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    while (n > 0U && *pa != '\0' && *pa == *pb) {
        ++pa;
        ++pb;
        --n;
    }
    if (n == 0U) {
        return 0;
    }
    return (int)*pa - (int)*pb;
}

int strcasecmp(const char *a, const char *b) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    while (*pa != '\0' && tolower(*pa) == tolower(*pb)) {
        ++pa;
        ++pb;
    }
    return tolower(*pa) - tolower(*pb);
}

int strncasecmp(const char *a, const char *b, size_t n) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    while (n > 0U && *pa != '\0' && tolower(*pa) == tolower(*pb)) {
        ++pa;
        ++pb;
        --n;
    }
    if (n == 0U) {
        return 0;
    }
    return tolower(*pa) - tolower(*pb);
}

char *strcpy(char *dst, const char *src) {
    char *d = dst;
    while ((*d++ = *src++) != '\0') {
    }
    return dst;
}

char *strncpy(char *dst, const char *src, size_t n) {
    size_t i = 0U;
    for (; i < n && src[i] != '\0'; ++i) {
        dst[i] = src[i];
    }
    for (; i < n; ++i) {
        dst[i] = '\0';
    }
    return dst;
}

char *strcat(char *dst, const char *src) {
    char *d = dst;
    while (*d != '\0') {
        ++d;
    }
    while ((*d++ = *src++) != '\0') {
    }
    return dst;
}

char *strncat(char *dst, const char *src, size_t n) {
    char *d = dst;
    while (*d != '\0') {
        ++d;
    }
    size_t i = 0U;
    while (i < n && src[i] != '\0') {
        *d++ = src[i++];
    }
    *d = '\0';
    return dst;
}

char *strchr(const char *s, int c) {
    char target = (char)c;
    while (*s != '\0' && *s != target) {
        ++s;
    }
    return (*s == target) ? (char *)s : NULL;
}

char *strrchr(const char *s, int c) {
    char target = (char)c;
    const char *last = NULL;
    for (;;) {
        if (*s == target) {
            last = s;
        }
        if (*s == '\0') {
            break;
        }
        ++s;
    }
    return (char *)last;
}

char *strstr(const char *haystack, const char *needle) {
    if (*needle == '\0') {
        return (char *)haystack;
    }
    size_t nlen = strlen(needle);
    for (; (haystack = strchr(haystack, *needle)) != NULL; ++haystack) {
        if (strncmp(haystack, needle, nlen) == 0) {
            return (char *)haystack;
        }
    }
    return NULL;
}

size_t strspn(const char *s, const char *accept) {
    const char *p = s;
    while (*p != '\0' && strchr(accept, *p) != NULL) {
        ++p;
    }
    return (size_t)(p - s);
}

size_t strcspn(const char *s, const char *reject) {
    const char *p = s;
    while (*p != '\0' && strchr(reject, *p) == NULL) {
        ++p;
    }
    return (size_t)(p - s);
}

char *strdup(const char *s) {
    size_t n = strlen(s) + 1U;
    char *copy = (char *)malloc(n);
    if (copy != NULL) {
        memcpy(copy, s, n);
    }
    return copy;
}

char *strerror(int errnum) {
    switch (errnum) {
        case 0:       return "ok";
        case EPERM:   return "operation not permitted";
        case ENOENT:  return "no such file or directory";
        case EIO:     return "i/o error";
        case EAGAIN:  return "try again";
        case ENOMEM:  return "out of memory";
        case EACCES:  return "permission denied";
        case EBUSY:   return "device or resource busy";
        case EEXIST:  return "file exists";
        case EISDIR:  return "is a directory";
        case EINVAL:  return "invalid argument";
        case ENOSPC:  return "no space left on device";
        case EROFS:   return "read-only file system";
        default:      return "error";
    }
}

/* -------------------------------------------------------------------------
 * Character classification (ASCII)
 * ------------------------------------------------------------------------- */

int isupper(int c)  { return c >= 'A' && c <= 'Z'; }
int islower(int c)  { return c >= 'a' && c <= 'z'; }
int isalpha(int c)  { return isupper(c) || islower(c); }
int isdigit(int c)  { return c >= '0' && c <= '9'; }
int isalnum(int c)  { return isalpha(c) || isdigit(c); }
int isxdigit(int c) { return isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'); }
int isblank(int c)  { return c == ' ' || c == '\t'; }
int isspace(int c)  { return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f'; }
int iscntrl(int c)  { return (c >= 0 && c < 0x20) || c == 0x7f; }
int isprint(int c)  { return c >= 0x20 && c < 0x7f; }
int isgraph(int c)  { return c > 0x20 && c < 0x7f; }
int ispunct(int c)  { return isgraph(c) && !isalnum(c); }
int tolower(int c)  { return isupper(c) ? (c - 'A' + 'a') : c; }
int toupper(int c)  { return islower(c) ? (c - 'a' + 'A') : c; }

/* -------------------------------------------------------------------------
 * Math & numeric helpers
 * ------------------------------------------------------------------------- */

int abs(int x)             { return x < 0 ? -x : x; }
long labs(long x)          { return x < 0 ? -x : x; }
long long llabs(long long x) { return x < 0 ? -x : x; }

double fabs(double x) {
    union {
        double d;
        uint64_t u;
    } v = { x };
    v.u &= 0x7fffffffffffffffULL;
    return v.d;
}

static int digit_val(char c) {
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'z') {
        return 10 + (c - 'a');
    }
    if (c >= 'A' && c <= 'Z') {
        return 10 + (c - 'A');
    }
    return -1;
}

static unsigned long long parse_ull_common(
    const char *nptr,
    char **endptr,
    int base,
    int *out_neg,
    int *out_overflow) {
    const char *p = nptr;
    *out_neg = 0;
    *out_overflow = 0;

    if (base != 0 && (base < 2 || base > 36)) {
        errno = EINVAL;
        if (endptr != NULL) {
            *endptr = (char *)nptr;
        }
        return 0ULL;
    }

    while (isspace((unsigned char)*p)) {
        ++p;
    }
    if (*p == '+' || *p == '-') {
        *out_neg = (*p == '-');
        ++p;
    }
    if (base == 0) {
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
            int d2 = digit_val(p[2]);
            if (d2 >= 0 && d2 < 16) {
                base = 16;
                p += 2;
            } else {
                base = 8;
            }
        } else if (p[0] == '0') {
            base = 8;
        } else {
            base = 10;
        }
    } else if (base == 16 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        int d2 = digit_val(p[2]);
        if (d2 >= 0 && d2 < 16) {
            p += 2;
        }
    }

    unsigned long long acc = 0ULL;
    const char *start = p;
    unsigned long long cutoff = ULLONG_MAX / (unsigned long long)base;
    unsigned long long cutlim = ULLONG_MAX % (unsigned long long)base;

    for (;;) {
        int d = digit_val(*p);
        if (d < 0 || d >= base) {
            break;
        }
        if (acc > cutoff || (acc == cutoff && (unsigned long long)d > cutlim)) {
            *out_overflow = 1;
        } else {
            acc = acc * (unsigned long long)base + (unsigned long long)d;
        }
        ++p;
    }
    if (endptr != NULL) {
        *endptr = (char *)(p == start ? nptr : p);
    }
    return acc;
}

unsigned long long strtoull(const char *nptr, char **endptr, int base) {
    int neg = 0;
    int overflow = 0;
    unsigned long long acc = parse_ull_common(nptr, endptr, base, &neg, &overflow);
    if (overflow) {
        errno = ERANGE;
        return ULLONG_MAX;
    }
    return neg ? (0ULL - acc) : acc;
}

long long strtoll(const char *nptr, char **endptr, int base) {
    int neg = 0;
    int overflow = 0;
    unsigned long long mag = parse_ull_common(nptr, endptr, base, &neg, &overflow);
    if (neg) {
        unsigned long long max_neg = (unsigned long long)LLONG_MAX + 1ULL;
        if (overflow || mag > max_neg) {
            errno = ERANGE;
            return LLONG_MIN;
        }
        if (mag == max_neg) {
            return LLONG_MIN;
        }
        return -(long long)mag;
    }
    if (overflow || mag > (unsigned long long)LLONG_MAX) {
        errno = ERANGE;
        return LLONG_MAX;
    }
    return (long long)mag;
}

unsigned long strtoul(const char *nptr, char **endptr, int base) {
    return (unsigned long)strtoull(nptr, endptr, base);
}

long strtol(const char *nptr, char **endptr, int base) {
    return (long)strtoll(nptr, endptr, base);
}

int atoi(const char *s)       { return (int)strtol(s, NULL, 10); }
long atol(const char *s)      { return strtol(s, NULL, 10); }
long long atoll(const char *s){ return strtoll(s, NULL, 10); }

char *getenv(const char *name) {
    (void)name;
    return NULL;
}

_Noreturn void abort(void) {
    (void)cairn_flush();
    cairn_app_exit(134);
}

_Noreturn void exit(int status) {
    (void)cairn_flush();
    cairn_app_exit(status);
}

#ifndef NDEBUG
_Noreturn void __cairn_assert_fail(const char *expr, const char *file, int line, const char *func) {
    (void)cairn_puts("sqlite3: assertion failed: ");
    (void)cairn_puts(expr);
    (void)cairn_puts(" at ");
    (void)cairn_puts(file);
    (void)cairn_puts(":");
    (void)line;
    (void)cairn_puts(func);
    (void)cairn_puts("\n");
    (void)cairn_flush();
    cairn_app_exit(134);
}
#endif

/* -------------------------------------------------------------------------
 * UTC time decomposition (backed by Cairn hardware RTC)
 * ------------------------------------------------------------------------- */

time_t time(time_t *tloc) {
    uint64_t secs = cairn_wall_clock_unix_secs();
    time_t now = (time_t)secs;
    if (tloc != NULL) {
        *tloc = now;
    }
    return now;
}

/* Howard Hinnant's civil-from-days algorithm for accurate Gregorian UTC dates. */
struct tm *gmtime_r(const time_t *timep, struct tm *result) {
    if (timep == NULL || result == NULL) {
        return NULL;
    }
    int64_t t = (int64_t)*timep;
    int64_t days = t / 86400;
    int64_t rem = t % 86400;
    if (rem < 0) {
        rem += 86400;
        days -= 1;
    }

    int64_t z = days + 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    uint64_t doe = (uint64_t)(z - era * 146097);
    uint64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = (int64_t)yoe + era * 400;
    uint64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    uint64_t mp = (5 * doy + 2) / 153;
    uint64_t d = doy - (153 * mp + 2) / 5 + 1;
    uint64_t m = mp < 10 ? mp + 3 : mp - 9;
    y += (m <= 2);

    static const uint16_t mdays[12] = {
        0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334
    };
    int leap = ((y % 4 == 0) && (y % 100 != 0)) || (y % 400 == 0);
    int yday = (int)mdays[m - 1] + (int)d - 1 + ((leap && m > 2) ? 1 : 0);
    int wday = (int)((days + 4) % 7);
    if (wday < 0) {
        wday += 7;
    }

    result->tm_year  = (int)(y - 1900);
    result->tm_mon   = (int)(m - 1);
    result->tm_mday  = (int)d;
    result->tm_hour  = (int)(rem / 3600);
    result->tm_min   = (int)((rem % 3600) / 60);
    result->tm_sec   = (int)(rem % 60);
    result->tm_wday  = wday;
    result->tm_yday  = yday;
    result->tm_isdst = 0;
    return result;
}

struct tm *gmtime(const time_t *timep) {
    static struct tm s_tm;
    return gmtime_r(timep, &s_tm);
}

struct tm *localtime_r(const time_t *timep, struct tm *result) {
    return gmtime_r(timep, result);
}

struct tm *localtime(const time_t *timep) {
    return gmtime(timep);
}

/* -------------------------------------------------------------------------
 * Minimal stdio helpers (unused functions are garbage-collected by LLD)
 * ------------------------------------------------------------------------- */

int putchar(int c) {
    uint8_t b = (uint8_t)c;
    return (cairn_write(&b, 1U) == 1) ? (int)b : EOF;
}

int puts(const char *s) {
    if (cairn_puts(s) < 0 || cairn_puts("\n") < 0) {
        return EOF;
    }
    return 0;
}

int fputc(int c, FILE *stream) {
    (void)stream;
    return putchar(c);
}

int fputs(const char *s, FILE *stream) {
    (void)stream;
    return (cairn_puts(s) < 0) ? EOF : 0;
}

size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream) {
    (void)stream;
    if (size == 0U || nmemb == 0U) {
        return 0U;
    }
    size_t total = size * nmemb;
    int64_t written = cairn_write((const uint8_t *)ptr, total);
    if (written <= 0) {
        return 0U;
    }
    return (size_t)written / size;
}

int fflush(FILE *stream) {
    (void)stream;
    return (cairn_flush() < 0) ? EOF : 0;
}

/* -------------------------------------------------------------------------
 * Heap allocation backed by Cairn's demand-zero allocator
 * ------------------------------------------------------------------------- */

typedef struct {
    size_t size;
    size_t _pad;
} cairn_malloc_hdr_t;

void *malloc(size_t size) {
    size_t payload = (size > 0U) ? size : 1U;
    if (payload > ((size_t)-1) - sizeof(cairn_malloc_hdr_t)) {
        errno = ENOMEM;
        return NULL;
    }
    size_t total = sizeof(cairn_malloc_hdr_t) + payload;
    uint8_t *raw = cairn_alloc(total, 16U);
    if (raw == NULL) {
        errno = ENOMEM;
        return NULL;
    }
    cairn_malloc_hdr_t *hdr = (cairn_malloc_hdr_t *)raw;
    hdr->size = size;
    hdr->_pad = 0U;
    return (void *)(hdr + 1);
}

void *calloc(size_t nmemb, size_t size) {
    if (nmemb != 0U && size > ((size_t)-1) / nmemb) {
        errno = ENOMEM;
        return NULL;
    }
    size_t total = nmemb * size;
    void *ptr = malloc(total);
    if (ptr != NULL && total > 0U) {
        memset(ptr, 0, total);
    }
    return ptr;
}

void free(void *ptr) {
    if (ptr == NULL) {
        return;
    }
    cairn_malloc_hdr_t *hdr = ((cairn_malloc_hdr_t *)ptr) - 1;
    size_t payload = (hdr->size > 0U) ? hdr->size : 1U;
    size_t total = sizeof(cairn_malloc_hdr_t) + payload;
    cairn_free((uint8_t *)hdr, total, 16U);
}

void *realloc(void *ptr, size_t size) {
    if (ptr == NULL) {
        return malloc(size);
    }
    if (size == 0U) {
        free(ptr);
        return NULL;
    }
    cairn_malloc_hdr_t *hdr = ((cairn_malloc_hdr_t *)ptr) - 1;
    if (size <= hdr->size && (hdr->size - size) < 256U) {
        return ptr;
    }
    void *next = malloc(size);
    if (next == NULL) {
        return NULL;
    }
    size_t copy_n = (hdr->size < size) ? hdr->size : size;
    if (copy_n > 0U) {
        memcpy(next, ptr, copy_n);
    }
    free(ptr);
    return next;
}
