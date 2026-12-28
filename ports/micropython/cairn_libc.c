#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "cairn_app.h"

/*
 * Minimal freestanding C11/POSIX shim for MicroPython on Cairn OS.
 *
 * Note: `libcairn_c_rt.a` already exports `memcpy`, `memmove`, `memset`,
 * `memcmp`, and `strlen`, so those five symbols are intentionally NOT
 * redefined here.
 */

int errno = 0;

/* -------------------------------------------------------------------------
 * Memory & string routines
 * ------------------------------------------------------------------------- */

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

/* -------------------------------------------------------------------------
 * Standard numeric & process helpers
 * ------------------------------------------------------------------------- */

int abs(int x) {
    return x < 0 ? -x : x;
}

long labs(long x) {
    return x < 0 ? -x : x;
}

double fabs(double x) {
    union {
        double d;
        uint64_t u;
    } v = { x };
    v.u &= 0x7fffffffffffffffULL;
    return v.d;
}

double nan(const char *tagp) {
    (void)tagp;
    return __builtin_nan("");
}

static int is_space_ascii(char c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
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

static unsigned long parse_ul_common(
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
        return 0UL;
    }

    while (is_space_ascii(*p)) {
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

    unsigned long acc = 0UL;
    const char *start = p;
    unsigned long cutoff = ULONG_MAX / (unsigned long)base;
    unsigned long cutlim = ULONG_MAX % (unsigned long)base;

    for (;;) {
        int d = digit_val(*p);
        if (d < 0 || d >= base) {
            break;
        }
        if (acc > cutoff || (acc == cutoff && (unsigned long)d > cutlim)) {
            *out_overflow = 1;
        } else {
            acc = acc * (unsigned long)base + (unsigned long)d;
        }
        ++p;
    }
    if (endptr != NULL) {
        *endptr = (char *)(p == start ? nptr : p);
    }
    return acc;
}

unsigned long strtoul(const char *nptr, char **endptr, int base) {
    int neg = 0;
    int overflow = 0;
    unsigned long acc = parse_ul_common(nptr, endptr, base, &neg, &overflow);
    if (overflow) {
        errno = ERANGE;
        return ULONG_MAX;
    }
    return neg ? (unsigned long)(0UL - acc) : acc;
}

long strtol(const char *nptr, char **endptr, int base) {
    int neg = 0;
    int overflow = 0;
    unsigned long mag = parse_ul_common(nptr, endptr, base, &neg, &overflow);
    if (neg) {
        unsigned long max_neg = (unsigned long)LONG_MAX + 1UL;
        if (overflow || mag > max_neg) {
            errno = ERANGE;
            return LONG_MIN;
        }
        if (mag == max_neg) {
            return LONG_MIN;
        }
        return -(long)mag;
    }
    if (overflow || mag > (unsigned long)LONG_MAX) {
        errno = ERANGE;
        return LONG_MAX;
    }
    return (long)mag;
}

int atoi(const char *s) {
    return (int)strtol(s, NULL, 10);
}

_Noreturn void abort(void) {
    (void)cairn_flush();
    cairn_app_exit(134);
}

_Noreturn void exit(int status) {
    (void)cairn_flush();
    cairn_app_exit(status);
}

/* -------------------------------------------------------------------------
 * Heap allocation backed by Cairn's demand-zero allocator
 * ------------------------------------------------------------------------- */

typedef struct {
    size_t size;
    size_t _pad;
} cairn_malloc_hdr_t;

void *malloc(size_t size) {
    size_t total = sizeof(cairn_malloc_hdr_t) + (size > 0 ? size : 1U);
    uint8_t *raw = cairn_alloc(total, 16U);
    if (raw == NULL) {
        errno = ENOMEM;
        return NULL;
    }
    cairn_malloc_hdr_t *hdr = (cairn_malloc_hdr_t *)raw;
    hdr->size = size;
    hdr->_pad = 0;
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
    size_t total = sizeof(cairn_malloc_hdr_t) + (hdr->size > 0 ? hdr->size : 1U);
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
