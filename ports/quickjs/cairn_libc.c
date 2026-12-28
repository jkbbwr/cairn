#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <math.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "cairn_app.h"
#include "cairn_qjs.h"

/*
 * Freestanding C11 libc + IEEE-754 double-precision libm for QuickJS-ng on
 * Cairn OS (aarch64, x86_64, riscv64).
 *
 * Note: `libcairn_c_rt.a` already exports `memcpy`, `memmove`, `memset`,
 * `memcmp`, and `strlen`, so those five symbols are NOT redefined here.
 */

int errno = 0;

/* =========================================================================
 * 1. Cairn Console Output & Minimal FILE Streams
 * ========================================================================= */

struct __cairn_file {
    int fd;
};

static struct __cairn_file s_stdin_file  = { STDIN_FILENO };
static struct __cairn_file s_stdout_file = { STDOUT_FILENO };
static struct __cairn_file s_stderr_file = { STDERR_FILENO };

FILE *stdin  = &s_stdin_file;
FILE *stdout = &s_stdout_file;
FILE *stderr = &s_stderr_file;

static uint8_t s_tx_last_byte = 0;

static void cairn_write_all_raw(const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int64_t rc = cairn_write(buf + off, len - off);
        if (rc <= 0) {
            break;
        }
        off += (size_t)rc;
    }
}

void cairn_qjs_write_stdout(const char *buf, size_t len) {
    if (buf == NULL || len == 0) {
        return;
    }
    const uint8_t *p = (const uint8_t *)buf;
    size_t chunk_start = 0;
    for (size_t i = 0; i < len; ++i) {
        uint8_t b = p[i];
        if (b == '\n' && s_tx_last_byte != '\r') {
            if (i > chunk_start) {
                cairn_write_all_raw(p + chunk_start, i - chunk_start);
            }
            static const uint8_t crlf[2] = { '\r', '\n' };
            cairn_write_all_raw(crlf, 2);
            chunk_start = i + 1;
        }
        s_tx_last_byte = b;
    }
    if (len > chunk_start) {
        cairn_write_all_raw(p + chunk_start, len - chunk_start);
    }
    (void)cairn_flush();
}

void cairn_qjs_write_str(const char *s) {
    if (s != NULL) {
        cairn_qjs_write_stdout(s, strlen(s));
    }
}

/* =========================================================================
 * 2. Heap Allocator Backed by Cairn Demand-Zero Allocator
 * ========================================================================= */

typedef struct {
    size_t size;
    size_t magic;
} cairn_malloc_hdr_t;

#define CAIRN_MALLOC_MAGIC ((size_t)0x434149524E514A53ULL)

void *malloc(size_t size) {
    size_t alloc_sz = size > 0 ? size : 1U;
    if (alloc_sz > ((size_t)-1) - sizeof(cairn_malloc_hdr_t)) {
        errno = ENOMEM;
        return NULL;
    }
    size_t total = sizeof(cairn_malloc_hdr_t) + alloc_sz;
    uint8_t *raw = cairn_alloc(total, 16U);
    if (raw == NULL) {
        errno = ENOMEM;
        return NULL;
    }
    cairn_malloc_hdr_t *hdr = (cairn_malloc_hdr_t *)raw;
    hdr->size = size;
    hdr->magic = CAIRN_MALLOC_MAGIC;
    return (void *)(hdr + 1);
}

void *calloc(size_t nmemb, size_t size) {
    if (nmemb != 0 && size > ((size_t)-1) / nmemb) {
        errno = ENOMEM;
        return NULL;
    }
    size_t total = nmemb * size;
    void *ptr = malloc(total);
    if (ptr != NULL && total > 0) {
        memset(ptr, 0, total);
    }
    return ptr;
}

void free(void *ptr) {
    if (ptr == NULL) {
        return;
    }
    cairn_malloc_hdr_t *hdr = ((cairn_malloc_hdr_t *)ptr) - 1;
    size_t alloc_sz = hdr->size > 0 ? hdr->size : 1U;
    size_t total = sizeof(cairn_malloc_hdr_t) + alloc_sz;
    hdr->magic = 0;
    cairn_free((uint8_t *)hdr, total, 16U);
}

void *realloc(void *ptr, size_t size) {
    if (ptr == NULL) {
        return malloc(size);
    }
    if (size == 0) {
        free(ptr);
        return NULL;
    }
    cairn_malloc_hdr_t *hdr = ((cairn_malloc_hdr_t *)ptr) - 1;
    void *next = malloc(size);
    if (next == NULL) {
        return NULL;
    }
    size_t copy_n = hdr->size < size ? hdr->size : size;
    if (copy_n > 0) {
        memcpy(next, ptr, copy_n);
    }
    free(ptr);
    return next;
}

size_t cairn_malloc_usable_size(const void *ptr) {
    if (ptr == NULL) {
        return 0;
    }
    const cairn_malloc_hdr_t *hdr = ((const cairn_malloc_hdr_t *)ptr) - 1;
    if (hdr->magic != CAIRN_MALLOC_MAGIC) {
        return 0;
    }
    return hdr->size;
}

/* =========================================================================
 * 3. Memory & String Routines
 * ========================================================================= */

void *memchr(const void *s, int c, size_t n) {
    const unsigned char *p = (const unsigned char *)s;
    unsigned char target = (unsigned char)c;
    while (n-- > 0) {
        if (*p == target) {
            return (void *)p;
        }
        ++p;
    }
    return NULL;
}

size_t strnlen(const char *s, size_t maxlen) {
    size_t n = 0;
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
    while (n > 0 && *pa != '\0' && *pa == *pb) {
        ++pa;
        ++pb;
        --n;
    }
    if (n == 0) {
        return 0;
    }
    return (int)*pa - (int)*pb;
}

char *strcpy(char *dst, const char *src) {
    char *d = dst;
    while ((*d++ = *src++) != '\0') {
    }
    return dst;
}

char *strncpy(char *dst, const char *src, size_t n) {
    size_t i = 0;
    for (; i < n && src[i] != '\0'; ++i) {
        dst[i] = src[i];
    }
    for (; i < n; ++i) {
        dst[i] = '\0';
    }
    return dst;
}

char *stpcpy(char *dst, const char *src) {
    while (*src != '\0') {
        *dst++ = *src++;
    }
    *dst = '\0';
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
    while (n-- > 0 && *src != '\0') {
        *d++ = *src++;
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
    size_t n = strlen(s) + 1;
    char *copy = (char *)malloc(n);
    if (copy != NULL) {
        memcpy(copy, s, n);
    }
    return copy;
}

char *strndup(const char *s, size_t n) {
    size_t len = strnlen(s, n);
    char *copy = (char *)malloc(len + 1);
    if (copy != NULL) {
        if (len > 0) {
            memcpy(copy, s, len);
        }
        copy[len] = '\0';
    }
    return copy;
}

char *strerror(int errnum) {
    switch (errnum) {
        case 0:       return (char *)"Success";
        case EPERM:   return (char *)"Operation not permitted";
        case ENOENT:  return (char *)"No such file or directory";
        case EINTR:   return (char *)"Interrupted";
        case EIO:     return (char *)"I/O error";
        case EAGAIN:  return (char *)"Resource temporarily unavailable";
        case ENOMEM:  return (char *)"Out of memory";
        case EACCES:  return (char *)"Permission denied";
        case EEXIST:  return (char *)"File exists";
        case EINVAL:  return (char *)"Invalid argument";
        case ENOSPC:  return (char *)"No space left on device";
        case EROFS:   return (char *)"Read-only filesystem";
        case EDOM:    return (char *)"Math argument out of domain";
        case ERANGE:  return (char *)"Result out of range";
        case ENOSYS:  return (char *)"Function not implemented";
        default:      return (char *)"Error";
    }
}

/* =========================================================================
 * 4. Standard Numeric, Sorting, Time, PRNG & Process Helpers
 * ========================================================================= */

int abs(int x) { return x < 0 ? -x : x; }
long labs(long x) { return x < 0 ? -x : x; }
long long llabs(long long x) { return x < 0 ? -x : x; }

static int digit_val(char c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'z') return 10 + (c - 'a');
    if (c >= 'A' && c <= 'Z') return 10 + (c - 'A');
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
    return neg ? (unsigned long long)(0ULL - acc) : acc;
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

int atoi(const char *s) {
    return (int)strtol(s, NULL, 10);
}

double strtod(const char *nptr, char **endptr) {
    const char *p = nptr;
    while (isspace((unsigned char)*p)) {
        ++p;
    }
    int neg = 0;
    if (*p == '+' || *p == '-') {
        neg = (*p == '-');
        ++p;
    }
    const char *start = p;
    double val = 0.0;
    int saw_digit = 0;
    while (*p >= '0' && *p <= '9') {
        val = val * 10.0 + (double)(*p - '0');
        saw_digit = 1;
        ++p;
    }
    if (*p == '.') {
        ++p;
        double frac = 0.1;
        while (*p >= '0' && *p <= '9') {
            val += (double)(*p - '0') * frac;
            frac *= 0.1;
            saw_digit = 1;
            ++p;
        }
    }
    if (!saw_digit) {
        if (endptr != NULL) {
            *endptr = (char *)nptr;
        }
        return 0.0;
    }
    if (*p == 'e' || *p == 'E') {
        const char *ep = p + 1;
        int eneg = 0;
        if (*ep == '+' || *ep == '-') {
            eneg = (*ep == '-');
            ++ep;
        }
        if (*ep >= '0' && *ep <= '9') {
            int exp10 = 0;
            while (*ep >= '0' && *ep <= '9') {
                if (exp10 < 1000) {
                    exp10 = exp10 * 10 + (*ep - '0');
                }
                ++ep;
            }
            p = ep;
            val *= pow(10.0, eneg ? -exp10 : exp10);
        }
    }
    (void)start;
    if (endptr != NULL) {
        *endptr = (char *)p;
    }
    return neg ? -val : val;
}

static void mem_swap(unsigned char *a, unsigned char *b, size_t size) {
    while (size-- > 0) {
        unsigned char t = *a;
        *a++ = *b;
        *b++ = t;
    }
}

void qsort(void *base, size_t nmemb, size_t size,
           int (*compar)(const void *, const void *)) {
    if (nmemb < 2 || size == 0) {
        return;
    }
    unsigned char *arr = (unsigned char *)base;
    /* In-place heapsort: O(n log n) worst-case, O(1) stack. */
    size_t start = nmemb / 2;
    size_t end = nmemb;
    while (end > 1) {
        if (start > 0) {
            --start;
        } else {
            --end;
            mem_swap(arr, arr + end * size, size);
        }
        size_t root = start;
        while (root * 2 + 1 < end) {
            size_t child = root * 2 + 1;
            if (child + 1 < end &&
                compar(arr + child * size, arr + (child + 1) * size) < 0) {
                ++child;
            }
            if (compar(arr + root * size, arr + child * size) < 0) {
                mem_swap(arr + root * size, arr + child * size, size);
                root = child;
            } else {
                break;
            }
        }
    }
}

_Noreturn void abort(void) {
    cairn_qjs_write_str("qjs: fatal abort\n");
    (void)cairn_flush();
    cairn_app_exit(134);
}

_Noreturn void exit(int status) {
    (void)cairn_flush();
    cairn_app_exit(status);
}

_Noreturn void __cairn_assert_fail(const char *expr, const char *file,
                                   int line, const char *func) {
    printf("qjs: assertion failed: %s (%s:%d in %s)\n", expr, file, line, func);
    (void)cairn_flush();
    cairn_app_exit(134);
}

static uint64_t s_prng_state = 0;

int cairn_qjs_random_bytes(void *opaque, uint8_t *buf, size_t len) {
    (void)opaque;
    if (len == 0U) {
        return 0;
    }
    if (buf == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (cairn_random_fill(buf, len) >= 0) {
        return 0;
    }
    /* Fallback SplitMix64 PRNG only if hardware CSPRNG is unavailable. */
    if (s_prng_state == 0) {
        uint64_t t = cairn_clock_ns();
        uint64_t d = (uint64_t)cairn_domain_id();
        s_prng_state = t ^ (d * 0x9E3779B97F4A7C15ULL) ^ 0xA0761D6478BD642FULL;
        if (s_prng_state == 0) {
            s_prng_state = 0x243F6A8885A308D3ULL;
        }
    }
    size_t i = 0;
    while (i < len) {
        s_prng_state += 0x9E3779B97F4A7C15ULL;
        uint64_t z = s_prng_state;
        z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9ULL;
        z = (z ^ (z >> 27)) * 0x94D049BB133111EBULL;
        z = z ^ (z >> 31);
        for (int b = 0; b < 8 && i < len; ++b, ++i) {
            buf[i] = (uint8_t)(z >> (b * 8));
        }
    }
    return 0;
}

int getentropy(void *buf, size_t len) {
    return cairn_qjs_random_bytes(NULL, (uint8_t *)buf, len);
}

int clock_gettime(int clk_id, struct timespec *tp) {
    if (tp == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (clk_id == CLOCK_REALTIME) {
        uint64_t secs = cairn_wall_clock_unix_secs();
        uint64_t ns = cairn_clock_ns();
        if (secs > 0) {
            tp->tv_sec = (time_t)secs;
            tp->tv_nsec = (long)(ns % 1000000000ULL);
        } else {
            tp->tv_sec = (time_t)(ns / 1000000000ULL);
            tp->tv_nsec = (long)(ns % 1000000000ULL);
        }
        return 0;
    }
    uint64_t ns = cairn_clock_ns();
    tp->tv_sec = (time_t)(ns / 1000000000ULL);
    tp->tv_nsec = (long)(ns % 1000000000ULL);
    return 0;
}

int gettimeofday(struct timeval *tv, void *tz) {
    (void)tz;
    if (tv == NULL) {
        return 0;
    }
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    tv->tv_sec = ts.tv_sec;
    tv->tv_usec = ts.tv_nsec / 1000L;
    return 0;
}

time_t time(time_t *tloc) {
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    if (tloc != NULL) {
        *tloc = ts.tv_sec;
    }
    return ts.tv_sec;
}

int open(const char *path, int oflag, ...) {
    (void)path;
    (void)oflag;
    errno = ENOSYS;
    return -1;
}

ssize_t read(int fd, void *buf, size_t count) {
    if (fd == STDIN_FILENO) {
        int64_t n = cairn_read((uint8_t *)buf, count);
        if (n < 0) {
            errno = (n == CAIRN_ERR_AGAIN) ? EAGAIN : EIO;
            return -1;
        }
        return (ssize_t)n;
    }
    errno = EBADF;
    return -1;
}

ssize_t write(int fd, const void *buf, size_t count) {
    if (fd == STDOUT_FILENO || fd == STDERR_FILENO) {
        cairn_qjs_write_stdout((const char *)buf, count);
        return (ssize_t)count;
    }
    errno = EBADF;
    return -1;
}

int close(int fd) {
    (void)fd;
    return 0;
}

/* =========================================================================
 * 5. Freestanding printf / vsnprintf / FILE Output
 * ========================================================================= */

typedef struct {
    char *buf;
    size_t cap;
    size_t pos;
    int to_console;
} fmt_out_t;

static void fmt_emit(fmt_out_t *out, char c) {
    if (out->to_console) {
        cairn_qjs_write_stdout(&c, 1);
        out->pos++;
        return;
    }
    if (out->buf != NULL && out->pos + 1 < out->cap) {
        out->buf[out->pos] = c;
    }
    out->pos++;
}

static void fmt_emit_n(fmt_out_t *out, const char *s, size_t n) {
    if (out->to_console) {
        cairn_qjs_write_stdout(s, n);
        out->pos += n;
        return;
    }
    for (size_t i = 0; i < n; ++i) {
        fmt_emit(out, s[i]);
    }
}

static void fmt_pad(fmt_out_t *out, char c, int count) {
    while (count-- > 0) {
        fmt_emit(out, c);
    }
}

static void fmt_uint(fmt_out_t *out, unsigned long long val, unsigned base,
                     int upper, int width, int prec, int flags,
                     char sign_char, const char *prefix) {
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    char tmp[64];
    int len = 0;

    if (val == 0 && prec != 0) {
        tmp[len++] = '0';
    } else {
        while (val != 0) {
            tmp[len++] = digits[val % base];
            val /= base;
        }
    }

    int zeros = (prec > len) ? (prec - len) : 0;
    int pfx_len = prefix ? (int)strlen(prefix) : 0;
    int sign_len = sign_char ? 1 : 0;
    int total = sign_len + pfx_len + zeros + len;
    int pad = (width > total) ? (width - total) : 0;

    int left = (flags & 1);
    int zero_pad = (flags & 2) && !left && (prec < 0);

    if (!left && !zero_pad) {
        fmt_pad(out, ' ', pad);
    }
    if (sign_char) {
        fmt_emit(out, sign_char);
    }
    if (pfx_len > 0) {
        fmt_emit_n(out, prefix, (size_t)pfx_len);
    }
    if (zero_pad) {
        fmt_pad(out, '0', pad);
    }
    fmt_pad(out, '0', zeros);
    while (len-- > 0) {
        fmt_emit(out, tmp[len]);
    }
    if (left) {
        fmt_pad(out, ' ', pad);
    }
}

static void fmt_double(fmt_out_t *out, double val, char spec,
                       int width, int prec, int flags) {
    char buf[128];
    int pos = 0;

    if (isnan(val)) {
        const char *s = (spec == 'F' || spec == 'E' || spec == 'G') ? "NAN" : "nan";
        fmt_emit_n(out, s, 3);
        return;
    }
    int neg = signbit(val);
    double aval = fabs(val);
    if (isinf(aval)) {
        if (neg) buf[pos++] = '-';
        else if (flags & 4) buf[pos++] = '+';
        else if (flags & 8) buf[pos++] = ' ';
        const char *s = (spec == 'F' || spec == 'E' || spec == 'G') ? "INF" : "inf";
        memcpy(buf + pos, s, 3);
        pos += 3;
        int pad = (width > pos) ? (width - pos) : 0;
        if (!(flags & 1)) fmt_pad(out, ' ', pad);
        fmt_emit_n(out, buf, (size_t)pos);
        if (flags & 1) fmt_pad(out, ' ', pad);
        return;
    }

    if (prec < 0) {
        prec = 6;
    }
    if (prec > 15) {
        prec = 15;
    }

    int use_exp = (spec == 'e' || spec == 'E');
    int strip_zeros = (spec == 'g' || spec == 'G') && !(flags & 16);
    int exp10 = 0;
    double scaled = aval;

    if (aval != 0.0 && (use_exp || spec == 'g' || spec == 'G')) {
        exp10 = (int)floor(log10(aval));
        if (spec == 'g' || spec == 'G') {
            int p = (prec == 0) ? 1 : prec;
            if (exp10 < -4 || exp10 >= p) {
                use_exp = 1;
                prec = p - 1;
            } else {
                use_exp = 0;
                prec = p - 1 - exp10;
                if (prec < 0) prec = 0;
            }
        }
        if (use_exp) {
            scaled = aval / pow(10.0, (double)exp10);
            if (scaled >= 10.0) {
                scaled /= 10.0;
                exp10++;
            } else if (scaled < 1.0 && scaled > 0.0) {
                scaled *= 10.0;
                exp10--;
            }
        }
    } else if ((spec == 'g' || spec == 'G') && aval == 0.0) {
        prec = (prec > 0) ? (prec - 1) : 0;
    }

    if (neg) buf[pos++] = '-';
    else if (flags & 4) buf[pos++] = '+';
    else if (flags & 8) buf[pos++] = ' ';

    double round_add = 0.5;
    for (int i = 0; i < prec; ++i) round_add *= 0.1;
    scaled += round_add;

    if (use_exp && scaled >= 10.0) {
        scaled /= 10.0;
        exp10++;
    }

    unsigned long long ipart = (unsigned long long)scaled;
    double fpart = scaled - (double)ipart;
    char ibuf[32];
    int ilen = 0;
    if (ipart == 0) {
        ibuf[ilen++] = '0';
    } else {
        while (ipart > 0 && ilen < 31) {
            ibuf[ilen++] = (char)('0' + (ipart % 10ULL));
            ipart /= 10ULL;
        }
    }
    while (ilen-- > 0 && pos < (int)sizeof(buf) - 1) {
        buf[pos++] = ibuf[ilen];
    }

    if (prec > 0 || (flags & 16)) {
        buf[pos++] = '.';
        int frac_start = pos;
        for (int i = 0; i < prec && pos < (int)sizeof(buf) - 10; ++i) {
            fpart *= 10.0;
            int d = (int)fpart;
            if (d < 0) d = 0;
            if (d > 9) d = 9;
            buf[pos++] = (char)('0' + d);
            fpart -= (double)d;
        }
        if (strip_zeros) {
            while (pos > frac_start && buf[pos - 1] == '0') {
                --pos;
            }
            if (pos == frac_start) {
                --pos; /* remove trailing '.' */
            }
        }
    }

    if (use_exp && pos < (int)sizeof(buf) - 8) {
        buf[pos++] = (spec == 'E' || spec == 'G') ? 'E' : 'e';
        buf[pos++] = (exp10 < 0) ? '-' : '+';
        int ae = exp10 < 0 ? -exp10 : exp10;
        if (ae >= 100) {
            buf[pos++] = (char)('0' + (ae / 100) % 10);
        }
        buf[pos++] = (char)('0' + (ae / 10) % 10);
        buf[pos++] = (char)('0' + (ae % 10));
    }

    int pad = (width > pos) ? (width - pos) : 0;
    if (!(flags & 1)) {
        fmt_pad(out, (flags & 2) ? '0' : ' ', pad);
    }
    fmt_emit_n(out, buf, (size_t)pos);
    if (flags & 1) {
        fmt_pad(out, ' ', pad);
    }
}

static int fmt_vcore(fmt_out_t *out, const char *fmt, va_list ap) {
    while (*fmt != '\0') {
        if (*fmt != '%') {
            fmt_emit(out, *fmt++);
            continue;
        }
        ++fmt;
        if (*fmt == '%') {
            fmt_emit(out, '%');
            ++fmt;
            continue;
        }

        int flags = 0; /* 1='-', 2='0', 4='+', 8=' ', 16='#' */
        for (;;) {
            if (*fmt == '-')      { flags |= 1;  ++fmt; }
            else if (*fmt == '0') { flags |= 2;  ++fmt; }
            else if (*fmt == '+') { flags |= 4;  ++fmt; }
            else if (*fmt == ' ') { flags |= 8;  ++fmt; }
            else if (*fmt == '#') { flags |= 16; ++fmt; }
            else break;
        }

        int width = 0;
        if (*fmt == '*') {
            width = va_arg(ap, int);
            if (width < 0) { flags |= 1; width = -width; }
            ++fmt;
        } else {
            while (*fmt >= '0' && *fmt <= '9') {
                width = width * 10 + (*fmt++ - '0');
            }
        }

        int prec = -1;
        if (*fmt == '.') {
            ++fmt;
            prec = 0;
            if (*fmt == '*') {
                prec = va_arg(ap, int);
                if (prec < 0) prec = -1;
                ++fmt;
            } else {
                while (*fmt >= '0' && *fmt <= '9') {
                    prec = prec * 10 + (*fmt++ - '0');
                }
            }
        }

        int len_mod = 0; /* 0=int, 1=l, 2=ll, 3=h, 4=hh, 5=z */
        if (*fmt == 'l') {
            ++fmt;
            if (*fmt == 'l') { len_mod = 2; ++fmt; }
            else { len_mod = 1; }
        } else if (*fmt == 'h') {
            ++fmt;
            if (*fmt == 'h') { len_mod = 4; ++fmt; }
            else { len_mod = 3; }
        } else if (*fmt == 'z' || *fmt == 'j' || *fmt == 't') {
            len_mod = 5;
            ++fmt;
        }

        char spec = *fmt++;
        switch (spec) {
            case 'd':
            case 'i': {
                long long v;
                if (len_mod == 2)      v = va_arg(ap, long long);
                else if (len_mod == 1) v = va_arg(ap, long);
                else if (len_mod == 5) v = (long long)va_arg(ap, ptrdiff_t);
                else if (len_mod == 3) v = (short)va_arg(ap, int);
                else if (len_mod == 4) v = (signed char)va_arg(ap, int);
                else                   v = va_arg(ap, int);

                char sign = 0;
                unsigned long long mag;
                if (v < 0) {
                    sign = '-';
                    mag = 0ULL - (unsigned long long)v;
                } else {
                    if (flags & 4) sign = '+';
                    else if (flags & 8) sign = ' ';
                    mag = (unsigned long long)v;
                }
                fmt_uint(out, mag, 10, 0, width, prec, flags, sign, NULL);
                break;
            }
            case 'u':
            case 'o':
            case 'x':
            case 'X': {
                unsigned long long v;
                if (len_mod == 2)      v = va_arg(ap, unsigned long long);
                else if (len_mod == 1) v = va_arg(ap, unsigned long);
                else if (len_mod == 5) v = (unsigned long long)va_arg(ap, size_t);
                else if (len_mod == 3) v = (unsigned short)va_arg(ap, unsigned int);
                else if (len_mod == 4) v = (unsigned char)va_arg(ap, unsigned int);
                else                   v = va_arg(ap, unsigned int);

                unsigned base = (spec == 'u') ? 10 : (spec == 'o' ? 8 : 16);
                const char *pfx = NULL;
                if ((flags & 16) && v != 0) {
                    if (spec == 'x') pfx = "0x";
                    else if (spec == 'X') pfx = "0X";
                    else if (spec == 'o') pfx = "0";
                }
                fmt_uint(out, v, base, spec == 'X', width, prec, flags, 0, pfx);
                break;
            }
            case 'p': {
                uintptr_t p = (uintptr_t)va_arg(ap, void *);
                fmt_uint(out, (unsigned long long)p, 16, 0, width, prec, flags, 0, "0x");
                break;
            }
            case 'c': {
                char c = (char)va_arg(ap, int);
                int pad = (width > 1) ? (width - 1) : 0;
                if (!(flags & 1)) fmt_pad(out, ' ', pad);
                fmt_emit(out, c);
                if (flags & 1) fmt_pad(out, ' ', pad);
                break;
            }
            case 's': {
                const char *s = va_arg(ap, const char *);
                if (s == NULL) s = "(null)";
                size_t slen = (prec >= 0) ? strnlen(s, (size_t)prec) : strlen(s);
                int pad = (width > (int)slen) ? (width - (int)slen) : 0;
                if (!(flags & 1)) fmt_pad(out, ' ', pad);
                fmt_emit_n(out, s, slen);
                if (flags & 1) fmt_pad(out, ' ', pad);
                break;
            }
            case 'f':
            case 'F':
            case 'e':
            case 'E':
            case 'g':
            case 'G': {
                double d = va_arg(ap, double);
                fmt_double(out, d, spec, width, prec, flags);
                break;
            }
            default:
                fmt_emit(out, '%');
                if (spec != '\0') {
                    fmt_emit(out, spec);
                } else {
                    --fmt;
                }
                break;
        }
    }
    if (!out->to_console && out->buf != NULL && out->cap > 0) {
        size_t nul = out->pos < out->cap ? out->pos : out->cap - 1;
        out->buf[nul] = '\0';
    }
    return (int)out->pos;
}

int vsnprintf(char *str, size_t size, const char *fmt, va_list ap) {
    fmt_out_t out = { str, size, 0, 0 };
    return fmt_vcore(&out, fmt, ap);
}

int snprintf(char *str, size_t size, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(str, size, fmt, ap);
    va_end(ap);
    return r;
}

int sprintf(char *str, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(str, (size_t)0x7fffffffU, fmt, ap);
    va_end(ap);
    return r;
}

int vprintf(const char *fmt, va_list ap) {
    fmt_out_t out = { NULL, 0, 0, 1 };
    return fmt_vcore(&out, fmt, ap);
}

int printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vprintf(fmt, ap);
    va_end(ap);
    return r;
}

int vfprintf(FILE *stream, const char *fmt, va_list ap) {
    (void)stream;
    return vprintf(fmt, ap);
}

int fprintf(FILE *stream, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vfprintf(stream, fmt, ap);
    va_end(ap);
    return r;
}

int putchar(int c) {
    char ch = (char)c;
    cairn_qjs_write_stdout(&ch, 1);
    return (unsigned char)c;
}

int fputc(int c, FILE *stream) {
    (void)stream;
    return putchar(c);
}

int putc(int c, FILE *stream) {
    return fputc(c, stream);
}

int fputs(const char *s, FILE *stream) {
    (void)stream;
    if (s == NULL) return EOF;
    cairn_qjs_write_str(s);
    return 0;
}

int puts(const char *s) {
    if (s != NULL) {
        cairn_qjs_write_str(s);
    }
    cairn_qjs_write_stdout("\n", 1);
    return 0;
}

size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream) {
    (void)stream;
    size_t total = size * nmemb;
    if (total > 0) {
        cairn_qjs_write_stdout((const char *)ptr, total);
    }
    return nmemb;
}

int fflush(FILE *stream) {
    (void)stream;
    (void)cairn_flush();
    return 0;
}

/* =========================================================================
 * 6. Pure-C IEEE-754 Double-Precision Math Library (Zero External Deps)
 * ========================================================================= */

typedef union {
    double   d;
    uint64_t u;
} f64_bits_t;

static inline uint64_t f64_to_bits(double x) {
    f64_bits_t v;
    v.d = x;
    return v.u;
}

static inline double bits_to_f64(uint64_t u) {
    f64_bits_t v;
    v.u = u;
    return v.d;
}

int __fpclassifyd(double x) {
    uint64_t u = f64_to_bits(x);
    uint64_t exp = (u >> 52) & 0x7ffULL;
    uint64_t frac = u & 0x000fffffffffffffULL;
    if (exp == 0) {
        return frac == 0 ? FP_ZERO : FP_SUBNORMAL;
    }
    if (exp == 0x7ffULL) {
        return frac == 0 ? FP_INFINITE : FP_NAN;
    }
    return FP_NORMAL;
}

int __signbitd(double x) {
    return (int)(f64_to_bits(x) >> 63);
}

double fabs(double x) {
    return bits_to_f64(f64_to_bits(x) & 0x7fffffffffffffffULL);
}

float fabsf(float x) {
    union { float f; uint32_t u; } v = { x };
    v.u &= 0x7fffffffU;
    return v.f;
}

double copysign(double x, double y) {
    uint64_t ux = f64_to_bits(x) & 0x7fffffffffffffffULL;
    uint64_t sy = f64_to_bits(y) & 0x8000000000000000ULL;
    return bits_to_f64(ux | sy);
}

double nan(const char *tagp) {
    (void)tagp;
    return __builtin_nan("");
}

double fmin(double x, double y) {
    if (isnan(x)) return y;
    if (isnan(y)) return x;
    if (x == 0.0 && y == 0.0) return signbit(x) ? x : y;
    return x < y ? x : y;
}

double fmax(double x, double y) {
    if (isnan(x)) return y;
    if (isnan(y)) return x;
    if (x == 0.0 && y == 0.0) return signbit(x) ? y : x;
    return x > y ? x : y;
}

double trunc(double x) {
    uint64_t u = f64_to_bits(x);
    int exp = (int)((u >> 52) & 0x7ffULL) - 1023;
    if (exp < 0) {
        return bits_to_f64(u & 0x8000000000000000ULL);
    }
    if (exp >= 52) {
        return x;
    }
    uint64_t mask = (1ULL << (52 - exp)) - 1ULL;
    return bits_to_f64(u & ~mask);
}

double floor(double x) {
    if (!isfinite(x)) return x;
    double t = trunc(x);
    if (t > x) {
        t -= 1.0;
    }
    return t;
}

double ceil(double x) {
    if (!isfinite(x)) return x;
    double t = trunc(x);
    if (t < x) {
        t += 1.0;
    }
    if (t == 0.0 && signbit(x)) {
        return -0.0;
    }
    return t;
}

double round(double x) {
    if (!isfinite(x)) return x;
    double a = fabs(x);
    if (a >= 4503599627370496.0) { /* 2^52 */
        return x;
    }
    double r = floor(a + 0.5);
    return copysign(r, x);
}

double rint(double x) {
    if (!isfinite(x)) return x;
    double a = fabs(x);
    if (a >= 4503599627370496.0) {
        return x;
    }
    double f = floor(a);
    double diff = a - f;
    double r;
    if (diff > 0.5) {
        r = f + 1.0;
    } else if (diff < 0.5) {
        r = f;
    } else {
        /* Round ties to even */
        uint64_t fi = (uint64_t)f;
        r = (fi & 1ULL) ? (f + 1.0) : f;
    }
    return copysign(r, x);
}

double nearbyint(double x) {
    return rint(x);
}

long lrint(double x) {
    return (long)rint(x);
}

long long llrint(double x) {
    return (long long)rint(x);
}

double modf(double x, double *iptr) {
    if (isnan(x)) {
        *iptr = x;
        return x;
    }
    if (isinf(x)) {
        *iptr = x;
        return copysign(0.0, x);
    }
    double i = trunc(x);
    *iptr = i;
    double frac = x - i;
    return (frac == 0.0) ? copysign(0.0, x) : frac;
}

double scalbn(double x, int n) {
    if (x == 0.0 || !isfinite(x) || n == 0) {
        return x;
    }
    uint64_t u = f64_to_bits(x);
    uint64_t sign = u & 0x8000000000000000ULL;
    int exp = (int)((u >> 52) & 0x7ffULL);
    uint64_t mant = u & 0x000fffffffffffffULL;

    if (exp == 0) {
        /* Normalize subnormal */
        while ((mant & (1ULL << 52)) == 0) {
            mant <<= 1;
            --exp;
        }
        ++exp;
        mant &= 0x000fffffffffffffULL;
    }

    int64_t new_exp = (int64_t)exp + (int64_t)n;
    if (new_exp >= 0x7ff) {
        return bits_to_f64(sign | 0x7ff0000000000000ULL);
    }
    if (new_exp > 0) {
        return bits_to_f64(sign | ((uint64_t)new_exp << 52) | mant);
    }
    /* Subnormal or underflow to signed zero */
    int shift = (int)(1 - new_exp);
    if (shift >= 54) {
        return bits_to_f64(sign);
    }
    uint64_t full = (1ULL << 52) | mant;
    uint64_t sub = full >> shift;
    /* Round to nearest-even */
    uint64_t rem = full & ((1ULL << shift) - 1ULL);
    uint64_t half = 1ULL << (shift - 1);
    if (rem > half || (rem == half && (sub & 1ULL))) {
        ++sub;
    }
    return bits_to_f64(sign | sub);
}

double ldexp(double x, int exp) {
    return scalbn(x, exp);
}

double frexp(double x, int *exp) {
    if (x == 0.0 || !isfinite(x)) {
        *exp = 0;
        return x;
    }
    uint64_t u = f64_to_bits(x);
    uint64_t sign = u & 0x8000000000000000ULL;
    int e = (int)((u >> 52) & 0x7ffULL);
    uint64_t mant = u & 0x000fffffffffffffULL;

    if (e == 0) {
        /* Subnormal: normalize by multiplying by 2^54 */
        x *= 18014398509481984.0; /* 2^54 */
        u = f64_to_bits(x);
        e = (int)((u >> 52) & 0x7ffULL) - 54;
        mant = u & 0x000fffffffffffffULL;
    }
    *exp = e - 1022;
    return bits_to_f64(sign | ((uint64_t)1022 << 52) | mant);
}

double fmod(double x, double y) {
    if (!isfinite(x) || isnan(y) || y == 0.0) {
        return NAN;
    }
    if (isinf(y) || x == 0.0) {
        return x;
    }
    uint64_t ux = f64_to_bits(x);
    uint64_t uy = f64_to_bits(y);
    uint64_t sx = ux & 0x8000000000000000ULL;
    ux &= 0x7fffffffffffffffULL;
    uy &= 0x7fffffffffffffffULL;

    if (ux < uy) return x;
    if (ux == uy) return bits_to_f64(sx);

    int ex = (int)(ux >> 52);
    int ey = (int)(uy >> 52);
    uint64_t mx = ux & 0x000fffffffffffffULL;
    uint64_t my = uy & 0x000fffffffffffffULL;

    if (ex == 0) {
        ex = 1;
        while ((mx & (1ULL << 52)) == 0) { mx <<= 1; --ex; }
    } else {
        mx |= (1ULL << 52);
    }
    if (ey == 0) {
        ey = 1;
        while ((my & (1ULL << 52)) == 0) { my <<= 1; --ey; }
    } else {
        my |= (1ULL << 52);
    }

    int diff = ex - ey;
    while (diff > 0) {
        if (mx >= my) {
            mx -= my;
        }
        mx <<= 1;
        --diff;
    }
    if (mx >= my) {
        mx -= my;
    }
    if (mx == 0) {
        return bits_to_f64(sx);
    }
    while ((mx & (1ULL << 52)) == 0) {
        mx <<= 1;
        --ey;
    }
    double res = bits_to_f64(sx | (1023ULL << 52) | (mx & 0x000fffffffffffffULL));
    return scalbn(res, ey - 1023);
}

double sqrt(double x) {
    if (isnan(x) || x == 0.0) return x;
    if (x < 0.0) return NAN;
    if (isinf(x)) return x;

    int e = 0;
    double m = frexp(x, &e);
    if (e & 1) {
        m *= 2.0;
        e -= 1;
    }
    /* m is now in [0.5, 2.0); Newton-Raphson converges to full 53-bit precision in 6 steps */
    double y = 0.41731 + 0.59016 * m;
    for (int i = 0; i < 6; ++i) {
        y = 0.5 * (y + m / y);
    }
    return scalbn(y, e / 2);
}

double cbrt(double x) {
    if (x == 0.0 || !isfinite(x)) return x;
    int neg = signbit(x);
    double ax = fabs(x);
    int e = 0;
    double m = frexp(ax, &e); /* m in [0.5, 1.0) */
    int rem = e % 3;
    if (rem < 0) rem += 3;
    if (rem == 1) { m *= 2.0; e -= 1; }
    else if (rem == 2) { m *= 4.0; e -= 2; }
    /* m in [0.5, 4.0); Halley's method converges cubically */
    double y = 0.7 + 0.3 * m;
    for (int i = 0; i < 6; ++i) {
        double y3 = y * y * y;
        y = y * (y3 + 2.0 * m) / (2.0 * y3 + m);
    }
    double r = scalbn(y, e / 3);
    return neg ? -r : r;
}

double hypot(double x, double y) {
    if (isinf(x) || isinf(y)) return INFINITY;
    if (isnan(x) || isnan(y)) return NAN;
    double ax = fabs(x);
    double ay = fabs(y);
    if (ax < ay) {
        double t = ax; ax = ay; ay = t;
    }
    if (ax == 0.0) return 0.0;
    double r = ay / ax;
    return ax * sqrt(1.0 + r * r);
}

/* Cody-Waite split of ln(2) for high-precision exp / log */
static const double QJS_LN2_HI   = 6.93147180369123816490e-01;
static const double QJS_LN2_LO   = 1.90821492927058770002e-10;
static const double QJS_INV_LN2  = 1.44269504088896340736e+00;

static double exp_poly_minus1(double r) {
    /* Evaluate exp(r) - 1 for |r| <= ln(2)/2 (~0.3466) to full 53-bit accuracy */
    double r2 = r * r;
    double p = 1.0 / 6227020800.0; /* 1/13! */
    p = p * r + 1.0 / 479001600.0; /* 1/12! */
    p = p * r + 1.0 / 39916800.0;  /* 1/11! */
    p = p * r + 1.0 / 3628800.0;   /* 1/10! */
    p = p * r + 1.0 / 362880.0;    /* 1/9!  */
    p = p * r + 1.0 / 40320.0;     /* 1/8!  */
    p = p * r + 1.0 / 5040.0;      /* 1/7!  */
    p = p * r + 1.0 / 720.0;       /* 1/6!  */
    p = p * r + 1.0 / 120.0;       /* 1/5!  */
    p = p * r + 1.0 / 24.0;        /* 1/4!  */
    p = p * r + 1.0 / 6.0;         /* 1/3!  */
    p = p * r + 0.5;               /* 1/2!  */
    return r + r2 * p;
}

double exp(double x) {
    if (isnan(x)) return x;
    if (x > 709.782712893384) return INFINITY;
    if (x < -745.1332191019412) return 0.0;
    if (x == 0.0) return 1.0;

    int k = (int)round(x * QJS_INV_LN2);
    double r = (x - (double)k * QJS_LN2_HI) - (double)k * QJS_LN2_LO;
    double res = 1.0 + exp_poly_minus1(r);
    return scalbn(res, k);
}

double expm1(double x) {
    if (isnan(x) || x == 0.0) return x;
    if (x > 709.782712893384) return INFINITY;
    if (x < -37.0) return -1.0;
    if (fabs(x) < 0.34657359027997264) {
        return exp_poly_minus1(x);
    }
    return exp(x) - 1.0;
}

static double log_series_s(double s) {
    /* 2 * s * (1 + s^2/3 + s^4/5 + ... + s^20/21), |s| <= 0.1716 */
    double s2 = s * s;
    double t = 1.0 / 21.0;
    t = t * s2 + 1.0 / 19.0;
    t = t * s2 + 1.0 / 17.0;
    t = t * s2 + 1.0 / 15.0;
    t = t * s2 + 1.0 / 13.0;
    t = t * s2 + 1.0 / 11.0;
    t = t * s2 + 1.0 / 9.0;
    t = t * s2 + 1.0 / 7.0;
    t = t * s2 + 1.0 / 5.0;
    t = t * s2 + 1.0 / 3.0;
    return 2.0 * s * (1.0 + s2 * t);
}

double log(double x) {
    if (isnan(x)) return x;
    if (x < 0.0) return NAN;
    if (x == 0.0) return -INFINITY;
    if (isinf(x)) return INFINITY;
    if (x == 1.0) return 0.0;

    int k = 0;
    double m = frexp(x, &k); /* m in [0.5, 1.0) */
    if (m < M_SQRT1_2) {
        m *= 2.0;
        k -= 1;
    }
    /* Now m in [sqrt(1/2), sqrt(2)], so |s| <= 0.171573 */
    double s = (m - 1.0) / (m + 1.0);
    double ln_m = log_series_s(s);
    return (double)k * QJS_LN2_HI + ((double)k * QJS_LN2_LO + ln_m);
}

double log1p(double x) {
    if (isnan(x) || x == 0.0) return x;
    if (x < -1.0) return NAN;
    if (x == -1.0) return -INFINITY;
    if (isinf(x)) return INFINITY;
    if (fabs(x) < 0.25) {
        /* Avoid catastrophic cancellation near 0 */
        double s = x / (2.0 + x);
        return log_series_s(s);
    }
    return log(1.0 + x);
}

double log2(double x) {
    if (isnan(x)) return x;
    if (x < 0.0) return NAN;
    if (x == 0.0) return -INFINITY;
    if (isinf(x)) return INFINITY;
    if (x == 1.0) return 0.0;

    int k = 0;
    double m = frexp(x, &k);
    if (m < M_SQRT1_2) {
        m *= 2.0;
        k -= 1;
    }
    double s = (m - 1.0) / (m + 1.0);
    return (double)k + log_series_s(s) * QJS_INV_LN2;
}

double log10(double x) {
    return log(x) * M_LOG10E;
}

static int is_odd_integer(double y) {
    if (!isfinite(y) || fabs(y) >= 9007199254740992.0) { /* >= 2^53 is always even */
        return 0;
    }
    double ty = trunc(y);
    if (ty != y) return 0;
    return (((uint64_t)fabs(ty)) & 1ULL) != 0ULL;
}

static int is_integer(double y) {
    if (!isfinite(y)) return 0;
    return trunc(y) == y;
}

double pow(double x, double y) {
    if (y == 0.0) return 1.0;
    if (isnan(x) || isnan(y)) return NAN;
    if (x == 1.0) return 1.0;
    if (y == 1.0) return x;

    int y_odd = is_odd_integer(y);

    if (isinf(y)) {
        double ax = fabs(x);
        if (ax == 1.0) return 1.0;
        if (y > 0.0) return ax > 1.0 ? INFINITY : 0.0;
        return ax > 1.0 ? 0.0 : INFINITY;
    }
    if (x == 0.0) {
        double neg0 = (signbit(x) && y_odd) ? -1.0 : 1.0;
        if (y > 0.0) return copysign(0.0, neg0);
        return copysign(INFINITY, neg0);
    }
    if (isinf(x)) {
        double sgn = (x < 0.0 && y_odd) ? -1.0 : 1.0;
        if (y > 0.0) return copysign(INFINITY, sgn);
        return copysign(0.0, sgn);
    }

    int neg_res = 0;
    if (x < 0.0) {
        if (!is_integer(y)) return NAN;
        neg_res = y_odd;
        x = -x;
    }

    /* Fast & exact path for moderate integer exponents */
    if (is_integer(y) && fabs(y) <= 1024.0) {
        int n = (int)y;
        int neg_exp = n < 0;
        unsigned int un = (unsigned int)(neg_exp ? -n : n);
        double base = x;
        double acc = 1.0;
        while (un > 0) {
            if (un & 1U) acc *= base;
            un >>= 1;
            if (un > 0) base *= base;
        }
        double res = neg_exp ? (1.0 / acc) : acc;
        return neg_res ? -res : res;
    }

    double res = exp(y * log(x));
    return neg_res ? -res : res;
}

/* Extended-precision pi/2 split for trigonometric range reduction */
static const double QJS_PIO2_1 = 1.57079632673412561417e+00;
static const double QJS_PIO2_2 = 6.07710050650619224932e-11;
static const double QJS_PIO2_3 = 2.02226624879595063154e-21;
static const double QJS_INV_PIO2 = 6.36619772367581382433e-01;

static double kernel_sin(double r) {
    /* sin(r) for |r| <= pi/4 */
    double r2 = r * r;
    double p = -1.0 / 355687428096000.0; /* -1/17! */
    p = p * r2 + 1.0 / 1307674368000.0;  /* +1/15! */
    p = p * r2 - 1.0 / 6227020800.0;     /* -1/13! */
    p = p * r2 + 1.0 / 39916800.0;       /* +1/11! */
    p = p * r2 - 1.0 / 362880.0;         /* -1/9!  */
    p = p * r2 + 1.0 / 5040.0;           /* +1/7!  */
    p = p * r2 - 1.0 / 120.0;            /* -1/5!  */
    p = p * r2 + 1.0 / 6.0;              /* +1/3!  */
    return r - r * r2 * p;
}

static double kernel_cos(double r) {
    /* cos(r) for |r| <= pi/4 */
    double r2 = r * r;
    double p = 1.0 / 20922789888000.0;  /* +1/16! */
    p = p * r2 - 1.0 / 87178291200.0;   /* -1/14! */
    p = p * r2 + 1.0 / 479001600.0;     /* +1/12! */
    p = p * r2 - 1.0 / 3628800.0;       /* -1/10! */
    p = p * r2 + 1.0 / 40320.0;         /* +1/8!  */
    p = p * r2 - 1.0 / 720.0;           /* -1/6!  */
    p = p * r2 + 1.0 / 24.0;            /* +1/4!  */
    p = p * r2 - 0.5;                   /* -1/2!  */
    return 1.0 + r2 * p;
}

static int reduce_pio2(double x, double *rem) {
    /* Range-reduce x into [-pi/4, pi/4] and return quadrant mod 4 */
    if (fabs(x) > 1e9) {
        x = fmod(x, 2.0 * M_PI);
    }
    double fn = round(x * QJS_INV_PIO2);
    int64_t n = (int64_t)fn;
    double r = ((x - fn * QJS_PIO2_1) - fn * QJS_PIO2_2) - fn * QJS_PIO2_3;
    *rem = r;
    return (int)(n & 3LL);
}

double sin(double x) {
    if (!isfinite(x)) return NAN;
    if (x == 0.0) return x;
    double r = 0.0;
    int q = reduce_pio2(x, &r);
    switch (q) {
        case 0:  return  kernel_sin(r);
        case 1:  return  kernel_cos(r);
        case 2:  return -kernel_sin(r);
        default: return -kernel_cos(r);
    }
}

double cos(double x) {
    if (!isfinite(x)) return NAN;
    if (x == 0.0) return 1.0;
    double r = 0.0;
    int q = reduce_pio2(x, &r);
    switch (q) {
        case 0:  return  kernel_cos(r);
        case 1:  return -kernel_sin(r);
        case 2:  return -kernel_cos(r);
        default: return  kernel_sin(r);
    }
}

double tan(double x) {
    if (!isfinite(x)) return NAN;
    if (x == 0.0) return x;
    double r = 0.0;
    int q = reduce_pio2(x, &r);
    double s = kernel_sin(r);
    double c = kernel_cos(r);
    return (q & 1) ? (-c / s) : (s / c);
}

double atan(double x) {
    if (isnan(x) || x == 0.0) return x;
    int neg = signbit(x);
    double ax = fabs(x);
    if (isinf(ax)) return neg ? -M_PI_2 : M_PI_2;

    int invert = 0;
    int shift = 0;
    if (ax > 1.0) {
        ax = 1.0 / ax;
        invert = 1;
    }
    /* Reduce to [0, tan(pi/12)] (~0.26795) using tan(pi/6) = 1/sqrt(3) */
    static const double SQRT3 = 1.73205080756887729353;
    static const double TAN_PI_12 = 0.26794919243112270647;
    static const double PI_6 = 0.52359877559829887308;

    if (ax > TAN_PI_12) {
        ax = (SQRT3 * ax - 1.0) / (SQRT3 + ax);
        shift = 1;
    }
    double u2 = ax * ax;
    double p = -1.0 / 27.0;
    p = p * u2 + 1.0 / 25.0;
    p = p * u2 - 1.0 / 23.0;
    p = p * u2 + 1.0 / 21.0;
    p = p * u2 - 1.0 / 19.0;
    p = p * u2 + 1.0 / 17.0;
    p = p * u2 - 1.0 / 15.0;
    p = p * u2 + 1.0 / 13.0;
    p = p * u2 - 1.0 / 11.0;
    p = p * u2 + 1.0 / 9.0;
    p = p * u2 - 1.0 / 7.0;
    p = p * u2 + 1.0 / 5.0;
    p = p * u2 - 1.0 / 3.0;
    double r = ax + ax * u2 * p;
    if (shift) r += PI_6;
    if (invert) r = M_PI_2 - r;
    return neg ? -r : r;
}

double atan2(double y, double x) {
    if (isnan(y) || isnan(x)) return NAN;
    if (isinf(y)) {
        if (isinf(x)) {
            double a = (x < 0.0) ? (3.0 * M_PI_4) : M_PI_4;
            return signbit(y) ? -a : a;
        }
        return signbit(y) ? -M_PI_2 : M_PI_2;
    }
    if (isinf(x)) {
        double a = (x < 0.0) ? M_PI : 0.0;
        return signbit(y) ? -a : a;
    }
    if (y == 0.0) {
        if (signbit(x)) return signbit(y) ? -M_PI : M_PI;
        return y;
    }
    if (x == 0.0) {
        return signbit(y) ? -M_PI_2 : M_PI_2;
    }
    double a = atan(y / x);
    if (x < 0.0) {
        a += (y >= 0.0) ? M_PI : -M_PI;
    }
    return a;
}

double asin(double x) {
    if (isnan(x) || x == 0.0) return x;
    if (x < -1.0 || x > 1.0) return NAN;
    return atan2(x, sqrt((1.0 - x) * (1.0 + x)));
}

double acos(double x) {
    if (isnan(x)) return x;
    if (x < -1.0 || x > 1.0) return NAN;
    return 2.0 * atan2(sqrt((1.0 - x) * 0.5), sqrt((1.0 + x) * 0.5));
}

double sinh(double x) {
    if (isnan(x) || x == 0.0 || isinf(x)) return x;
    double ax = fabs(x);
    double r;
    if (ax < 22.0) {
        double t = expm1(ax);
        r = 0.5 * (t + t / (t + 1.0));
    } else if (ax < 709.782712893384) {
        r = 0.5 * exp(ax);
    } else {
        double h = exp(0.5 * ax);
        r = (0.5 * h) * h;
    }
    return signbit(x) ? -r : r;
}

double cosh(double x) {
    if (isnan(x)) return x;
    double ax = fabs(x);
    if (isinf(ax)) return INFINITY;
    if (ax < 22.0) {
        double e = exp(ax);
        return 0.5 * (e + 1.0 / e);
    }
    if (ax < 709.782712893384) {
        return 0.5 * exp(ax);
    }
    double h = exp(0.5 * ax);
    return (0.5 * h) * h;
}

double tanh(double x) {
    if (isnan(x) || x == 0.0) return x;
    double ax = fabs(x);
    double r;
    if (ax >= 22.0) {
        r = 1.0;
    } else {
        double t = expm1(2.0 * ax);
        r = t / (t + 2.0);
    }
    return signbit(x) ? -r : r;
}

double asinh(double x) {
    if (isnan(x) || x == 0.0 || isinf(x)) return x;
    double ax = fabs(x);
    double r;
    if (ax > 268435456.0) { /* 2^28 */
        r = log(ax) + M_LN2;
    } else if (ax > 2.0) {
        r = log(2.0 * ax + 1.0 / (sqrt(ax * ax + 1.0) + ax));
    } else {
        r = log1p(ax + (ax * ax) / (1.0 + sqrt(1.0 + ax * ax)));
    }
    return signbit(x) ? -r : r;
}

double acosh(double x) {
    if (isnan(x)) return x;
    if (x < 1.0) return NAN;
    if (x == 1.0) return 0.0;
    if (isinf(x)) return INFINITY;
    if (x > 268435456.0) {
        return log(x) + M_LN2;
    }
    return log1p((x - 1.0) + sqrt((x - 1.0) * (x + 1.0)));
}

double atanh(double x) {
    if (isnan(x) || x == 0.0) return x;
    double ax = fabs(x);
    if (ax > 1.0) return NAN;
    if (ax == 1.0) return signbit(x) ? -INFINITY : INFINITY;
    double r = 0.5 * log1p((2.0 * ax) / (1.0 - ax));
    return signbit(x) ? -r : r;
}
