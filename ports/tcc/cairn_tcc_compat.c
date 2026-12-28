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
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#include "cairn_app.h"
#include "embedded_headers.h"

/*
 * Self-contained Cairn OS C99/POSIX compatibility layer for TinyCC (`tcc.elf`).
 *
 * Layered cleanly over `include/cairn_app.h` (`cairn_alloc`/`cairn_free`,
 * `cairn_fs_*`, `cairn_store_*`, `cairn_write`/`cairn_read`/`cairn_flush`,
 * `cairn_env_get_str`, `cairn_clock_ns`, `cairn_wall_clock_unix_secs`,
 * `cairn_app_exit`).
 *
 * Note: `libcairn_c_rt.a` already exports `memcpy`, `memmove`, `memset`,
 * `memcmp`, and `strlen`, so those five symbols are intentionally NOT
 * redefined here.
 */

int errno = 0;

static char *g_empty_environ[] = { NULL };
char **environ = g_empty_environ;

void cairn_tcc_flush_all_files(void);

/* -------------------------------------------------------------------------
 * Diagnostics & process exit
 * ------------------------------------------------------------------------- */

void __cairn_tcc_assert_fail(const char *expr, const char *file, int line) {
    fprintf(stderr, "tcc: assertion failed: %s (%s:%d)\n", expr, file, line);
    cairn_tcc_flush_all_files();
    (void)cairn_flush();
    cairn_app_exit(134);
}

_Noreturn void abort(void) {
    cairn_tcc_flush_all_files();
    (void)cairn_flush();
    cairn_app_exit(134);
}

_Noreturn void exit(int status) {
    cairn_tcc_flush_all_files();
    (void)cairn_flush();
    cairn_app_exit(status);
}

_Noreturn void _exit(int status) {
    (void)cairn_flush();
    cairn_app_exit(status);
}

int execvp(const char *file, char *const argv[]) {
    (void)file;
    (void)argv;
    errno = ENOSYS;
    return -1;
}

/* -------------------------------------------------------------------------
 * W^X memory allocation / protection (`tcc -run`) & instruction cache sync
 * ------------------------------------------------------------------------- */

typedef struct {
    int in_use;
    uintptr_t va;
    size_t pages;
    uint32_t mem_cap;
    int is_rx;
} cairn_wx_region_t;

#define CAIRN_MAX_WX_REGIONS 32U
static cairn_wx_region_t g_wx_regions[CAIRN_MAX_WX_REGIONS];

void __clear_cache(void *beginning, void *end) {
#if defined(__aarch64__)
    uintptr_t start = (uintptr_t)beginning;
    uintptr_t stop = (uintptr_t)end;
    if (start < stop) {
        uint64_t ctr = 0;
        __asm__ volatile("mrs %0, ctr_el0" : "=r"(ctr));
        uintptr_t icache_line = (uintptr_t)4U << (ctr & 0xFU);
        uintptr_t dcache_line = (uintptr_t)4U << ((ctr >> 16) & 0xFU);

        if ((ctr & (1ULL << 28)) == 0ULL) {
            for (uintptr_t addr = start & ~(dcache_line - 1U); addr < stop; addr += dcache_line) {
                __asm__ volatile("dc cvau, %0" :: "r"(addr) : "memory");
            }
        }
        __asm__ volatile("dsb ish" ::: "memory");

        if ((ctr & (1ULL << 29)) == 0ULL) {
            for (uintptr_t addr = start & ~(icache_line - 1U); addr < stop; addr += icache_line) {
                __asm__ volatile("ic ivau, %0" :: "r"(addr) : "memory");
            }
        }
        __asm__ volatile("dsb ish\n\tisb" ::: "memory");
    } else {
        __asm__ volatile("dsb ish\n\tisb" ::: "memory");
    }
#elif defined(__riscv) && (__riscv_xlen == 64)
    (void)beginning;
    (void)end;
    __asm__ volatile("fence.i" ::: "memory");
#else
    (void)beginning;
    (void)end;
#endif
}

static cairn_wx_region_t *wx_find_containing(uintptr_t start, uintptr_t end) {
    for (size_t i = 0U; i < CAIRN_MAX_WX_REGIONS; ++i) {
        if (!g_wx_regions[i].in_use) {
            continue;
        }
        uintptr_t base = g_wx_regions[i].va;
        uintptr_t limit = base + g_wx_regions[i].pages * 4096U;
        if (start >= base && end <= limit) {
            return &g_wx_regions[i];
        }
    }
    return NULL;
}

void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset) {
    (void)addr;
    (void)flags;
    (void)fd;
    (void)offset;

    size_t pages = (length + 4095U) / 4096U;
    if (pages == 0U) {
        pages = 1U;
    }

    cairn_wx_region_t *slot = NULL;
    for (size_t i = 0U; i < CAIRN_MAX_WX_REGIONS; ++i) {
        if (!g_wx_regions[i].in_use) {
            slot = &g_wx_regions[i];
            break;
        }
    }
    if (slot == NULL) {
        errno = ENOMEM;
        return MAP_FAILED;
    }

    uint32_t mem_cap = 0U;
    void *va = cairn_mem_alloc_wx(pages, &mem_cap);
    if (va == NULL) {
        errno = ENOMEM;
        return MAP_FAILED;
    }

    slot->in_use = 1;
    slot->va = (uintptr_t)va;
    slot->pages = pages;
    slot->mem_cap = mem_cap;
    slot->is_rx = 0;

    if ((prot & PROT_EXEC) != 0 && (prot & PROT_WRITE) == 0) {
        if (cairn_mem_protect_rx(mem_cap, va, pages) < 0) {
            (void)cairn_mem_free_wx(mem_cap, va, pages);
            memset(slot, 0, sizeof(*slot));
            errno = EACCES;
            return MAP_FAILED;
        }
        __clear_cache(va, (char *)va + pages * 4096U);
        slot->is_rx = 1;
    }
    return va;
}

int munmap(void *addr, size_t length) {
    (void)length;
    if (addr == NULL) {
        errno = EINVAL;
        return -1;
    }
    uintptr_t base = (uintptr_t)addr;
    for (size_t i = 0U; i < CAIRN_MAX_WX_REGIONS; ++i) {
        if (g_wx_regions[i].in_use && g_wx_regions[i].va == base) {
            uint32_t cap = g_wx_regions[i].mem_cap;
            size_t pages = g_wx_regions[i].pages;
            memset(&g_wx_regions[i], 0, sizeof(g_wx_regions[i]));
            if (cairn_mem_free_wx(cap, (void *)base, pages) < 0) {
                errno = EINVAL;
                return -1;
            }
            return 0;
        }
    }
    errno = EINVAL;
    return -1;
}

int mprotect(void *addr, size_t len, int prot) {
    if (addr == NULL || len == 0U) {
        return 0;
    }
    uintptr_t start = (uintptr_t)addr & ~(uintptr_t)4095U;
    uintptr_t end = ((uintptr_t)addr + len + 4095U) & ~(uintptr_t)4095U;
    if (end <= start) {
        errno = EINVAL;
        return -1;
    }

    if ((prot & PROT_EXEC) != 0) {
        cairn_wx_region_t *r = wx_find_containing(start, end);
        if (r == NULL) {
            errno = EINVAL;
            return -1;
        }
        size_t rx_pages = (size_t)((end - start) / 4096U);
        if (cairn_mem_protect_rx(r->mem_cap, (void *)start, rx_pages) < 0) {
            errno = EACCES;
            return -1;
        }
        __clear_cache((void *)start, (void *)end);
        r->is_rx = 1;
    }
    return 0;
}

void *VirtualAlloc(void *addr, size_t size, unsigned flAllocationType, unsigned flProtect) {
    (void)flAllocationType;
    (void)flProtect;
    void *p = mmap(addr, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
    return (p == MAP_FAILED) ? NULL : p;
}

int VirtualFree(void *addr, size_t size, unsigned dwFreeType) {
    (void)dwFreeType;
    return munmap(addr, size) == 0 ? 1 : 0;
}

/* -------------------------------------------------------------------------
 * Heap allocation backed by Cairn's demand-zero allocator
 * ------------------------------------------------------------------------- */

typedef struct {
    size_t size;
    size_t magic;
} cairn_malloc_hdr_t;

#define CAIRN_MALLOC_MAGIC ((size_t)0xCA1B7CC012345678ULL)

void *malloc(size_t size) {
    size_t alloc_size = size > 0U ? size : 1U;
    if (alloc_size > ((size_t)-1) - sizeof(cairn_malloc_hdr_t)) {
        errno = ENOMEM;
        return NULL;
    }
    size_t total = sizeof(cairn_malloc_hdr_t) + alloc_size;
    uint8_t *raw = cairn_alloc(total, 16U);
    if (raw == NULL) {
        errno = ENOMEM;
        return NULL;
    }
    cairn_malloc_hdr_t *hdr = (cairn_malloc_hdr_t *)raw;
    hdr->size = alloc_size;
    hdr->magic = CAIRN_MALLOC_MAGIC;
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
    if (hdr->magic != CAIRN_MALLOC_MAGIC) {
        return;
    }
    hdr->magic = 0U;
    size_t total = sizeof(cairn_malloc_hdr_t) + hdr->size;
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
    void *next = malloc(size);
    if (next == NULL) {
        return NULL;
    }
    size_t copy_n = hdr->size < size ? hdr->size : size;
    if (copy_n > 0U) {
        memcpy(next, ptr, copy_n);
    }
    free(ptr);
    return next;
}

/* -------------------------------------------------------------------------
 * Character classification (`ctype.h`)
 * ------------------------------------------------------------------------- */

int isalpha(int c) {
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

int isdigit(int c) {
    return c >= '0' && c <= '9';
}

int isalnum(int c) {
    return isalpha(c) || isdigit(c);
}

int isxdigit(int c) {
    return isdigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

int isspace(int c) {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\v' || c == '\f';
}

int isprint(int c) {
    return c >= 0x20 && c <= 0x7E;
}

int isupper(int c) {
    return c >= 'A' && c <= 'Z';
}

int islower(int c) {
    return c >= 'a' && c <= 'z';
}

int iscntrl(int c) {
    return (c >= 0 && c < 0x20) || c == 0x7F;
}

int ispunct(int c) {
    return isprint(c) && !isalnum(c) && c != ' ';
}

int tolower(int c) {
    return isupper(c) ? (c - 'A' + 'a') : c;
}

int toupper(int c) {
    return islower(c) ? (c - 'a' + 'A') : c;
}

/* -------------------------------------------------------------------------
 * String & memory helpers (`string.h`)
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
    while (n-- > 0U && *src != '\0') {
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

char *strpbrk(const char *s, const char *accept) {
    while (*s != '\0') {
        if (strchr(accept, *s) != NULL) {
            return (char *)s;
        }
        ++s;
    }
    return NULL;
}

char *strdup(const char *s) {
    size_t n = strlen(s) + 1U;
    char *copy = (char *)malloc(n);
    if (copy != NULL) {
        memcpy(copy, s, n);
    }
    return copy;
}

char *strndup(const char *s, size_t n) {
    size_t len = strnlen(s, n);
    char *copy = (char *)malloc(len + 1U);
    if (copy != NULL) {
        memcpy(copy, s, len);
        copy[len] = '\0';
    }
    return copy;
}

char *strerror(int errnum) {
    switch (errnum) {
        case 0:       return (char *)"Success";
        case EPERM:   return (char *)"Operation not permitted";
        case ENOENT:  return (char *)"No such file or directory";
        case EIO:     return (char *)"I/O error";
        case EBADF:   return (char *)"Bad file descriptor";
        case EAGAIN:  return (char *)"Resource temporarily unavailable";
        case ENOMEM:  return (char *)"Out of memory";
        case EACCES:  return (char *)"Permission denied";
        case EEXIST:  return (char *)"File exists";
        case EISDIR:  return (char *)"Is a directory";
        case EINVAL:  return (char *)"Invalid argument";
        case EMFILE:  return (char *)"Too many open files";
        case ENOSPC:  return (char *)"No space left on device";
        case EROFS:   return (char *)"Read-only file system";
        case ERANGE:  return (char *)"Math result not representable";
        case ENOSYS:  return (char *)"Function not implemented";
        default:      return (char *)"Unknown error";
    }
}

/* -------------------------------------------------------------------------
 * Numeric & math helpers (`stdlib.h`, `math.h`)
 * ------------------------------------------------------------------------- */

int abs(int x) { return x < 0 ? -x : x; }
long labs(long x) { return x < 0 ? -x : x; }
long long llabs(long long x) { return x < 0 ? -x : x; }

double fabs(double x) {
    union { double d; uint64_t u; } v = { x };
    v.u &= 0x7fffffffffffffffULL;
    return v.d;
}

static double pow2_double_small(int e) {
    /* e in [-1022, 1023] */
    union { double d; uint64_t u; } v;
    v.u = ((uint64_t)(e + 1023)) << 52;
    return v.d;
}

double ldexp(double x, int exp) {
    if (x == 0.0 || exp == 0) {
        return x;
    }
    while (exp > 1023) {
        x *= pow2_double_small(1023);
        exp -= 1023;
        if (x == 0.0 || x == HUGE_VAL || x == -HUGE_VAL) {
            return x;
        }
    }
    while (exp < -1022) {
        x *= pow2_double_small(-1022);
        exp += 1022;
        if (x == 0.0) {
            return x;
        }
    }
    return x * pow2_double_small(exp);
}

long double ldexpl(long double x, int exp) {
    if (x == 0.0L || exp == 0) {
        return x;
    }
    const long double p_hi = (long double)pow2_double_small(1023);
    const long double p_lo = (long double)pow2_double_small(-1022);
    while (exp > 1023) {
        x *= p_hi;
        exp -= 1023;
    }
    while (exp < -1022) {
        x *= p_lo;
        exp += 1022;
    }
    return x * (long double)pow2_double_small(exp);
}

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

int atoi(const char *s) {
    return (int)strtol(s, NULL, 10);
}

long atol(const char *s) {
    return strtol(s, NULL, 10);
}

long double strtold(const char *nptr, char **endptr) {
    const char *p = nptr;
    while (isspace((unsigned char)*p)) {
        ++p;
    }
    int neg = 0;
    if (*p == '+' || *p == '-') {
        neg = (*p == '-');
        ++p;
    }

    if (strncasecmp(p, "inf", 3) == 0) {
        p += 3;
        if (strncasecmp(p, "inity", 5) == 0) {
            p += 5;
        }
        if (endptr != NULL) {
            *endptr = (char *)p;
        }
        return neg ? -(long double)HUGE_VAL : (long double)HUGE_VAL;
    }
    if (strncasecmp(p, "nan", 3) == 0) {
        p += 3;
        if (*p == '(') {
            const char *q = p + 1;
            while (*q != '\0' && *q != ')') {
                ++q;
            }
            if (*q == ')') {
                p = q + 1;
            }
        }
        if (endptr != NULL) {
            *endptr = (char *)p;
        }
        return (long double)NAN;
    }

    /* Hexadecimal floating-point constant: 0x[hh][.hh][p[+-]dd] */
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) {
        const char *q = p + 2;
        long double val = 0.0L;
        int has_digits = 0;
        int exp2 = 0;
        while (isxdigit((unsigned char)*q)) {
            has_digits = 1;
            val = val * 16.0L + (long double)digit_val(*q);
            ++q;
        }
        if (*q == '.') {
            ++q;
            while (isxdigit((unsigned char)*q)) {
                has_digits = 1;
                val = val * 16.0L + (long double)digit_val(*q);
                exp2 -= 4;
                ++q;
            }
        }
        if (!has_digits) {
            if (endptr != NULL) {
                *endptr = (char *)(p + 1);
            }
            return neg ? -0.0L : 0.0L;
        }
        if (*q == 'p' || *q == 'P') {
            const char *ep = q + 1;
            int eneg = 0;
            if (*ep == '+' || *ep == '-') {
                eneg = (*ep == '-');
                ++ep;
            }
            if (isdigit((unsigned char)*ep)) {
                int pe = 0;
                while (isdigit((unsigned char)*ep)) {
                    if (pe < 100000) {
                        pe = pe * 10 + (*ep - '0');
                    }
                    ++ep;
                }
                exp2 += eneg ? -pe : pe;
                q = ep;
            }
        }
        if (endptr != NULL) {
            *endptr = (char *)q;
        }
        val = ldexpl(val, exp2);
        return neg ? -val : val;
    }

    /* Decimal floating-point constant */
    const char *start = p;
    long double val = 0.0L;
    int has_digits = 0;
    int exp10 = 0;

    while (isdigit((unsigned char)*p)) {
        has_digits = 1;
        val = val * 10.0L + (long double)(*p - '0');
        ++p;
    }
    if (*p == '.') {
        ++p;
        while (isdigit((unsigned char)*p)) {
            has_digits = 1;
            val = val * 10.0L + (long double)(*p - '0');
            --exp10;
            ++p;
        }
    }
    if (!has_digits) {
        if (endptr != NULL) {
            *endptr = (char *)nptr;
        }
        (void)start;
        return 0.0L;
    }

    if (*p == 'e' || *p == 'E') {
        const char *ep = p + 1;
        int eneg = 0;
        if (*ep == '+' || *ep == '-') {
            eneg = (*ep == '-');
            ++ep;
        }
        if (isdigit((unsigned char)*ep)) {
            int pe = 0;
            while (isdigit((unsigned char)*ep)) {
                if (pe < 100000) {
                    pe = pe * 10 + (*ep - '0');
                }
                ++ep;
            }
            exp10 += eneg ? -pe : pe;
            p = ep;
        }
    }

    if (endptr != NULL) {
        *endptr = (char *)p;
    }

    if (val != 0.0L && exp10 != 0) {
        long double p10 = 10.0L;
        int e = exp10 < 0 ? -exp10 : exp10;
        long double scale = 1.0L;
        while (e > 0) {
            if ((e & 1) != 0) {
                scale *= p10;
            }
            p10 *= p10;
            e >>= 1;
        }
        val = (exp10 < 0) ? (val / scale) : (val * scale);
    }

    return neg ? -val : val;
}

double strtod(const char *nptr, char **endptr) {
    return (double)strtold(nptr, endptr);
}

float strtof(const char *nptr, char **endptr) {
    return (float)strtold(nptr, endptr);
}

static void swap_bytes(unsigned char *a, unsigned char *b, size_t size) {
    while (size-- > 0U) {
        unsigned char t = *a;
        *a++ = *b;
        *b++ = t;
    }
}

void qsort(void *base, size_t nmemb, size_t size,
           int (*compar)(const void *, const void *)) {
    if (nmemb < 2U || size == 0U || base == NULL || compar == NULL) {
        return;
    }
    unsigned char *arr = (unsigned char *)base;
    /* In-place heapsort: O(n log n) worst-case, O(1) stack space. */
    size_t start = nmemb / 2U;
    size_t end = nmemb;
    while (end > 1U) {
        if (start > 0U) {
            --start;
        } else {
            --end;
            swap_bytes(arr, arr + end * size, size);
        }
        size_t root = start;
        while (root * 2U + 1U < end) {
            size_t child = root * 2U + 1U;
            if (child + 1U < end &&
                compar(arr + child * size, arr + (child + 1U) * size) < 0) {
                ++child;
            }
            if (compar(arr + root * size, arr + child * size) < 0) {
                swap_bytes(arr + root * size, arr + child * size, size);
                root = child;
            } else {
                break;
            }
        }
    }
}

/* -------------------------------------------------------------------------
 * Environment & Wall/Monotonic Time
 * ------------------------------------------------------------------------- */

#define ENV_RING_SLOTS 8U
#define ENV_SLOT_CAP   512U
static char g_env_ring[ENV_RING_SLOTS][ENV_SLOT_CAP];
static size_t g_env_ring_idx = 0U;

char *getenv(const char *name) {
    if (name == NULL || name[0] == '\0') {
        return NULL;
    }
    char *slot = g_env_ring[g_env_ring_idx];
    g_env_ring_idx = (g_env_ring_idx + 1U) % ENV_RING_SLOTS;
    int64_t n = cairn_env_get_str(name, slot, ENV_SLOT_CAP);
    if (n < 0) {
        return NULL;
    }
    return slot;
}

time_t time(time_t *tloc) {
    time_t secs = (time_t)cairn_wall_clock_unix_secs();
    if (secs == 0) {
        secs = (time_t)(cairn_clock_ns() / 1000000000ULL);
    }
    if (tloc != NULL) {
        *tloc = secs;
    }
    return secs;
}

int gettimeofday(struct timeval *tv, void *tz) {
    (void)tz;
    if (tv != NULL) {
        uint64_t ns = cairn_clock_ns();
        tv->tv_sec = (time_t)(ns / 1000000000ULL);
        tv->tv_usec = (suseconds_t)((ns % 1000000000ULL) / 1000ULL);
    }
    return 0;
}

static struct tm g_tm_buf;

struct tm *gmtime(const time_t *timep) {
    int64_t t = (timep != NULL) ? (int64_t)(*timep) : 0;
    if (t < 0) {
        t = 0;
    }
    int64_t secs_day = t % 86400;
    int64_t days = t / 86400;

    g_tm_buf.tm_sec = (int)(secs_day % 60);
    g_tm_buf.tm_min = (int)((secs_day / 60) % 60);
    g_tm_buf.tm_hour = (int)(secs_day / 3600);
    g_tm_buf.tm_wday = (int)((days + 4) % 7);

    /* Civil date from Unix days (Howard Hinnant algorithm). */
    int64_t z = days + 719468;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097;
    int64_t doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    int64_t y = yoe + era * 400;
    int64_t doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    int64_t d = doy - (153 * mp + 2) / 5 + 1;
    int64_t m = mp + (mp < 10 ? 3 : -9);
    y += (m <= 2);

    g_tm_buf.tm_year = (int)(y - 1900);
    g_tm_buf.tm_mon = (int)(m - 1);
    g_tm_buf.tm_mday = (int)d;
    g_tm_buf.tm_yday = (int)doy;
    g_tm_buf.tm_isdst = 0;
    return &g_tm_buf;
}

struct tm *localtime(const time_t *timep) {
    return gmtime(timep);
}

/* -------------------------------------------------------------------------
 * Virtual FD Table & Cairn FS / Store / Embedded-Headers / Fallback RAMFS
 * ------------------------------------------------------------------------- */

#define MAX_VFDS         64
#define MAX_VPATH        512
#define MAX_MEMTMP_FILES 16
#define MAX_FILE_READ    (8U * 1024U * 1024U)

typedef enum {
    VFD_UNUSED = 0,
    VFD_STDIO,
    VFD_DEVNULL,
    VFD_EMBED,
    VFD_FS,
    VFD_STORE,
    VFD_MEMTMP
} vfd_kind_t;

typedef struct {
    int in_use;
    vfd_kind_t kind;
    int flags;
    int dirty;
    int owns_data;
    char path[MAX_VPATH];
    uint8_t *data;
    size_t len;
    size_t cap;
    size_t pos;
} vfd_t;

typedef struct {
    int in_use;
    char path[MAX_VPATH];
    uint8_t *data;
    size_t len;
} memtmp_file_t;

static vfd_t g_vfds[MAX_VFDS];
static int g_vfds_initialized = 0;
static memtmp_file_t g_memtmp[MAX_MEMTMP_FILES];

struct __cairn_file {
    int fd;
    int eof;
    int err;
    int has_unget;
    unsigned char unget_byte;
    int heap_owned;
};

static struct __cairn_file g_stdin_file  = { STDIN_FILENO,  0, 0, 0, 0, 0 };
static struct __cairn_file g_stdout_file = { STDOUT_FILENO, 0, 0, 0, 0, 0 };
static struct __cairn_file g_stderr_file = { STDERR_FILENO, 0, 0, 0, 0, 0 };

FILE *stdin  = &g_stdin_file;
FILE *stdout = &g_stdout_file;
FILE *stderr = &g_stderr_file;

static void ensure_vfds_init(void) {
    if (g_vfds_initialized) {
        return;
    }
    g_vfds_initialized = 1;
    g_vfds[0].in_use = 1; g_vfds[0].kind = VFD_STDIO; g_vfds[0].flags = O_RDONLY;
    g_vfds[1].in_use = 1; g_vfds[1].kind = VFD_STDIO; g_vfds[1].flags = O_WRONLY;
    g_vfds[2].in_use = 1; g_vfds[2].kind = VFD_STDIO; g_vfds[2].flags = O_WRONLY;
}

static memtmp_file_t *memtmp_find(const char *path) {
    for (int i = 0; i < MAX_MEMTMP_FILES; ++i) {
        if (g_memtmp[i].in_use && strcmp(g_memtmp[i].path, path) == 0) {
            return &g_memtmp[i];
        }
    }
    return NULL;
}

static int memtmp_put(const char *path, const uint8_t *data, size_t len) {
    memtmp_file_t *slot = memtmp_find(path);
    if (slot == NULL) {
        for (int i = 0; i < MAX_MEMTMP_FILES; ++i) {
            if (!g_memtmp[i].in_use) {
                slot = &g_memtmp[i];
                break;
            }
        }
    }
    if (slot == NULL) {
        return -1;
    }
    uint8_t *copy = (uint8_t *)malloc(len > 0U ? len : 1U);
    if (copy == NULL) {
        return -1;
    }
    if (len > 0U) {
        memcpy(copy, data, len);
    }
    if (slot->in_use && slot->data != NULL) {
        free(slot->data);
    }
    slot->in_use = 1;
    strncpy(slot->path, path, sizeof(slot->path) - 1U);
    slot->path[sizeof(slot->path) - 1U] = '\0';
    slot->data = copy;
    slot->len = len;
    return 0;
}

static void memtmp_remove(const char *path) {
    memtmp_file_t *slot = memtmp_find(path);
    if (slot != NULL) {
        if (slot->data != NULL) {
            free(slot->data);
        }
        slot->data = NULL;
        slot->len = 0U;
        slot->in_use = 0;
    }
}

static uint8_t *read_cairn_fs_all(const char *path, size_t *out_len, int *out_errno) {
    uint8_t is_dir = 0U;
    uint64_t fsize = 0U;
    int64_t st = cairn_fs_stat_str(path, &is_dir, &fsize);
    if (st < 0) {
        *out_errno = ENOENT;
        return NULL;
    }
    if (is_dir != 0U) {
        *out_errno = EISDIR;
        return NULL;
    }
    if (fsize > MAX_FILE_READ) {
        *out_errno = EFBIG;
        return NULL;
    }
    size_t cap = (size_t)fsize;
    uint8_t *buf = (uint8_t *)malloc(cap > 0U ? cap : 1U);
    if (buf == NULL) {
        *out_errno = ENOMEM;
        return NULL;
    }
    if (cap == 0U) {
        *out_len = 0U;
        return buf;
    }
    int64_t n = cairn_fs_read(path, buf, cap);
    if (n < 0) {
        free(buf);
        *out_errno = EIO;
        return NULL;
    }
    *out_len = (size_t)n;
    return buf;
}

static uint8_t *read_cairn_store_all(const char *name, size_t *out_len, int *out_errno) {
    size_t cap = 64U * 1024U;
    while (cap <= MAX_FILE_READ) {
        uint8_t *buf = (uint8_t *)malloc(cap);
        if (buf == NULL) {
            *out_errno = ENOMEM;
            return NULL;
        }
        int64_t n = cairn_store_get(name, buf, cap);
        if (n >= 0) {
            if ((size_t)n < cap) {
                *out_len = (size_t)n;
                return buf;
            }
            /* Buffer filled completely: grow and retry, or probe EOF at MAX_FILE_READ. */
            if (cap >= MAX_FILE_READ) {
                uint8_t probe = 0;
                if (cairn_store_get_at(name, (uint64_t)cap, &probe, 1U) > 0) {
                    free(buf);
                    *out_errno = EFBIG;
                    return NULL;
                }
                *out_len = (size_t)n;
                return buf;
            }
            free(buf);
            cap = (cap <= MAX_FILE_READ / 2U) ? (cap * 2U) : MAX_FILE_READ;
            continue;
        }
        free(buf);
        if (n == CAIRN_ERR_OVERFLOW && cap < MAX_FILE_READ) {
            cap = (cap <= MAX_FILE_READ / 2U) ? (cap * 2U) : MAX_FILE_READ;
            continue;
        }
        *out_errno = (n == CAIRN_ERR_OVERFLOW) ? EFBIG : ENOENT;
        return NULL;
    }
    *out_errno = EFBIG;
    return NULL;
}

static int vfd_flush_backing(vfd_t *v) {
    if (!v->dirty) {
        return 0;
    }
    const uint8_t *payload = v->data != NULL ? v->data : (const uint8_t *)"";
    if (v->kind == VFD_STORE) {
        int64_t rc = cairn_store_put(v->path, payload, v->len);
        if (rc < 0) {
            errno = EIO;
            return -1;
        }
        v->dirty = 0;
        return 0;
    }
    if (v->kind == VFD_FS) {
        int64_t rc = cairn_fs_write(v->path, payload, v->len);
        if (rc < 0) {
            /* Fallback to in-process RAMFS for /tmp paths if tmpfs write is unavailable. */
            if (strncmp(v->path, "/tmp/", 5) == 0 &&
                memtmp_put(v->path, payload, v->len) == 0) {
                v->dirty = 0;
                return 0;
            }
            errno = EIO;
            return -1;
        }
        v->dirty = 0;
        return 0;
    }
    if (v->kind == VFD_MEMTMP) {
        if (memtmp_put(v->path, payload, v->len) < 0) {
            errno = ENOMEM;
            return -1;
        }
        v->dirty = 0;
        return 0;
    }
    return 0;
}

void cairn_tcc_flush_all_files(void) {
    if (!g_vfds_initialized) {
        return;
    }
    for (int i = 3; i < MAX_VFDS; ++i) {
        if (g_vfds[i].in_use && g_vfds[i].dirty) {
            (void)vfd_flush_backing(&g_vfds[i]);
        }
    }
}

static int alloc_vfd(void) {
    ensure_vfds_init();
    for (int i = 3; i < MAX_VFDS; ++i) {
        if (!g_vfds[i].in_use) {
            memset(&g_vfds[i], 0, sizeof(g_vfds[i]));
            g_vfds[i].in_use = 1;
            return i;
        }
    }
    errno = EMFILE;
    return -1;
}

int open(const char *pathname, int flags, ...) {
    if (pathname == NULL || pathname[0] == '\0') {
        errno = EINVAL;
        return -1;
    }

    int acc = flags & O_ACCMODE;
    int is_write = (acc == O_WRONLY || acc == O_RDWR);

    /* 1. /dev/null */
    if (strcmp(pathname, "/dev/null") == 0) {
        int fd = alloc_vfd();
        if (fd < 0) return -1;
        g_vfds[fd].kind = VFD_DEVNULL;
        g_vfds[fd].flags = flags;
        return fd;
    }

    /* 2. Embedded virtual header directory `/cairn-inc/...` */
    if (strncmp(pathname, "/cairn-inc/", 11) == 0) {
        if (is_write) {
            errno = EROFS;
            return -1;
        }
        size_t hlen = 0U;
        const char *hdr = cairn_tcc_find_embedded_header(pathname + 11, &hlen);
        if (hdr == NULL) {
            errno = ENOENT;
            return -1;
        }
        int fd = alloc_vfd();
        if (fd < 0) return -1;
        g_vfds[fd].kind = VFD_EMBED;
        g_vfds[fd].flags = O_RDONLY;
        g_vfds[fd].data = (uint8_t *)(uintptr_t)hdr;
        g_vfds[fd].len = hlen;
        g_vfds[fd].cap = hlen;
        g_vfds[fd].owns_data = 0;
        return fd;
    }

    /* 3. Explicit cairn-store URI `store:<name>` */
    if (strncmp(pathname, "store:", 6) == 0) {
        const char *name = pathname + 6;
        if (name[0] == '\0') {
            errno = EINVAL;
            return -1;
        }
        int fd = alloc_vfd();
        if (fd < 0) return -1;
        vfd_t *v = &g_vfds[fd];
        v->kind = VFD_STORE;
        v->flags = flags;
        strncpy(v->path, name, sizeof(v->path) - 1U);

        if ((flags & O_TRUNC) != 0 && is_write) {
            v->data = NULL;
            v->len = 0U;
            v->cap = 0U;
            v->owns_data = 1;
            v->dirty = 1;
            return fd;
        }
        int err = 0;
        size_t len = 0U;
        uint8_t *buf = read_cairn_store_all(name, &len, &err);
        if (buf != NULL) {
            v->data = buf;
            v->len = len;
            v->cap = len;
            v->owns_data = 1;
            if ((flags & O_APPEND) != 0) {
                v->pos = len;
            }
            return fd;
        }
        if (is_write && (flags & O_CREAT) != 0) {
            v->data = NULL;
            v->len = 0U;
            v->cap = 0U;
            v->owns_data = 1;
            v->dirty = 1;
            return fd;
        }
        v->in_use = 0;
        errno = err != 0 ? err : ENOENT;
        return -1;
    }

    /* 4. Absolute filesystem path (`/tmp/...`, `/ext4/...`, `/boot/...`) */
    if (pathname[0] == '/') {
        int fd = alloc_vfd();
        if (fd < 0) return -1;
        vfd_t *v = &g_vfds[fd];
        v->kind = VFD_FS;
        v->flags = flags;
        strncpy(v->path, pathname, sizeof(v->path) - 1U);

        if ((flags & O_TRUNC) != 0 && is_write) {
            v->data = NULL;
            v->len = 0U;
            v->cap = 0U;
            v->owns_data = 1;
            v->dirty = 1;
            return fd;
        }

        int err = 0;
        size_t len = 0U;
        uint8_t *buf = read_cairn_fs_all(pathname, &len, &err);
        if (buf != NULL) {
            v->data = buf;
            v->len = len;
            v->cap = len;
            v->owns_data = 1;
            if ((flags & O_APPEND) != 0) {
                v->pos = len;
            }
            return fd;
        }

        /* Check in-process /tmp fallback table */
        memtmp_file_t *mt = memtmp_find(pathname);
        if (mt != NULL) {
            uint8_t *copy = (uint8_t *)malloc(mt->len > 0U ? mt->len : 1U);
            if (copy == NULL) {
                v->in_use = 0;
                errno = ENOMEM;
                return -1;
            }
            if (mt->len > 0U) {
                memcpy(copy, mt->data, mt->len);
            }
            v->data = copy;
            v->len = mt->len;
            v->cap = mt->len;
            v->owns_data = 1;
            if ((flags & O_APPEND) != 0) {
                v->pos = mt->len;
            }
            return fd;
        }

        /* Fallback to embedded headers for default TCCDIR include path */
        if (!is_write && strncmp(pathname, "/ext4/sdk/tcc/include/", 22) == 0) {
            size_t hlen = 0U;
            const char *hdr = cairn_tcc_find_embedded_header(pathname + 22, &hlen);
            if (hdr != NULL) {
                v->kind = VFD_EMBED;
                v->data = (uint8_t *)(uintptr_t)hdr;
                v->len = hlen;
                v->cap = hlen;
                v->owns_data = 0;
                return fd;
            }
        }

        if (is_write && (flags & O_CREAT) != 0) {
            v->data = NULL;
            v->len = 0U;
            v->cap = 0U;
            v->owns_data = 1;
            v->dirty = 1;
            return fd;
        }

        v->in_use = 0;
        errno = err != 0 ? err : ENOENT;
        return -1;
    }

    /* 5. Relative path: strip leading "./", prefer cairn-store (or /tmp fallback) */
    const char *rel = pathname;
    while (rel[0] == '.' && rel[1] == '/') {
        rel += 2;
    }
    int has_slash = (strchr(rel, '/') != NULL);

    int fd = alloc_vfd();
    if (fd < 0) return -1;
    vfd_t *v = &g_vfds[fd];
    v->flags = flags;

    if (!has_slash) {
        v->kind = VFD_STORE;
        strncpy(v->path, rel, sizeof(v->path) - 1U);

        if ((flags & O_TRUNC) != 0 && is_write) {
            v->owns_data = 1;
            v->dirty = 1;
            return fd;
        }

        int err = 0;
        size_t len = 0U;
        uint8_t *buf = read_cairn_store_all(rel, &len, &err);
        if (buf != NULL) {
            v->data = buf;
            v->len = len;
            v->cap = len;
            v->owns_data = 1;
            if ((flags & O_APPEND) != 0) {
                v->pos = len;
            }
            return fd;
        }

        /* On read, also probe /tmp/<rel> */
        if (!is_write) {
            char tmp_path[MAX_VPATH];
            snprintf(tmp_path, sizeof(tmp_path), "/tmp/%s", rel);
            buf = read_cairn_fs_all(tmp_path, &len, &err);
            if (buf != NULL) {
                v->kind = VFD_FS;
                strncpy(v->path, tmp_path, sizeof(v->path) - 1U);
                v->data = buf;
                v->len = len;
                v->cap = len;
                v->owns_data = 1;
                return fd;
            }
            memtmp_file_t *mt = memtmp_find(tmp_path);
            if (mt != NULL) {
                uint8_t *copy = (uint8_t *)malloc(mt->len > 0U ? mt->len : 1U);
                if (copy != NULL) {
                    if (mt->len > 0U) {
                        memcpy(copy, mt->data, mt->len);
                    }
                    v->kind = VFD_MEMTMP;
                    strncpy(v->path, tmp_path, sizeof(v->path) - 1U);
                    v->data = copy;
                    v->len = mt->len;
                    v->cap = mt->len;
                    v->owns_data = 1;
                    return fd;
                }
            }
        }

        if (is_write && (flags & O_CREAT) != 0) {
            v->owns_data = 1;
            v->dirty = 1;
            return fd;
        }

        v->in_use = 0;
        errno = ENOENT;
        return -1;
    }

    /* Relative path with subdirectories -> map under /tmp/<rel> */
    char mapped[MAX_VPATH];
    snprintf(mapped, sizeof(mapped), "/tmp/%s", rel);
    v->in_use = 0;
    return open(mapped, flags, 0644);
}

ssize_t read(int fd, void *buf, size_t count) {
    ensure_vfds_init();
    if (fd < 0 || fd >= MAX_VFDS || !g_vfds[fd].in_use) {
        errno = EBADF;
        return -1;
    }
    if (count == 0U) {
        return 0;
    }
    if (buf == NULL) {
        errno = EFAULT;
        return -1;
    }

    vfd_t *v = &g_vfds[fd];
    if (v->kind == VFD_STDIO) {
        if (fd != STDIN_FILENO) {
            errno = EBADF;
            return -1;
        }
        int64_t n = cairn_read((uint8_t *)buf, count);
        if (n < 0) {
            if (n == CAIRN_ERR_AGAIN) {
                return 0;
            }
            errno = EIO;
            return -1;
        }
        return (ssize_t)n;
    }
    if (v->kind == VFD_DEVNULL) {
        return 0;
    }

    if (v->pos >= v->len) {
        return 0;
    }
    size_t avail = v->len - v->pos;
    size_t to_read = count < avail ? count : avail;
    memcpy(buf, v->data + v->pos, to_read);
    v->pos += to_read;
    return (ssize_t)to_read;
}

ssize_t write(int fd, const void *buf, size_t count) {
    ensure_vfds_init();
    if (fd < 0 || fd >= MAX_VFDS || !g_vfds[fd].in_use) {
        errno = EBADF;
        return -1;
    }
    if (count == 0U) {
        return 0;
    }
    if (buf == NULL) {
        errno = EFAULT;
        return -1;
    }

    vfd_t *v = &g_vfds[fd];
    if (v->kind == VFD_STDIO) {
        if (fd == STDIN_FILENO) {
            errno = EBADF;
            return -1;
        }
        int64_t n = cairn_write((const uint8_t *)buf, count);
        if (n < 0) {
            errno = EIO;
            return -1;
        }
        return (ssize_t)n;
    }
    if (v->kind == VFD_DEVNULL) {
        return (ssize_t)count;
    }
    if (v->kind == VFD_EMBED) {
        errno = EROFS;
        return -1;
    }

    if ((v->flags & O_APPEND) != 0) {
        v->pos = v->len;
    }
    size_t end_pos = v->pos + count;
    if (end_pos > v->cap) {
        size_t new_cap = v->cap == 0U ? 4096U : v->cap;
        while (new_cap < end_pos) {
            new_cap *= 2U;
        }
        uint8_t *next = (uint8_t *)realloc(v->data, new_cap);
        if (next == NULL) {
            errno = ENOMEM;
            return -1;
        }
        if (new_cap > v->cap) {
            memset(next + v->cap, 0, new_cap - v->cap);
        }
        v->data = next;
        v->cap = new_cap;
        v->owns_data = 1;
    }
    memcpy(v->data + v->pos, buf, count);
    v->pos = end_pos;
    if (v->pos > v->len) {
        v->len = v->pos;
    }
    v->dirty = 1;
    return (ssize_t)count;
}

off_t lseek(int fd, off_t offset, int whence) {
    ensure_vfds_init();
    if (fd < 0 || fd >= MAX_VFDS || !g_vfds[fd].in_use) {
        errno = EBADF;
        return (off_t)-1;
    }
    vfd_t *v = &g_vfds[fd];
    if (v->kind == VFD_STDIO) {
        errno = ESPIPE;
        return (off_t)-1;
    }
    off_t base = 0;
    if (whence == SEEK_SET) {
        base = 0;
    } else if (whence == SEEK_CUR) {
        base = (off_t)v->pos;
    } else if (whence == SEEK_END) {
        base = (off_t)v->len;
    } else {
        errno = EINVAL;
        return (off_t)-1;
    }
    off_t next = base + offset;
    if (next < 0) {
        errno = EINVAL;
        return (off_t)-1;
    }
    v->pos = (size_t)next;
    return next;
}

int close(int fd) {
    ensure_vfds_init();
    if (fd < 0 || fd >= MAX_VFDS || !g_vfds[fd].in_use) {
        errno = EBADF;
        return -1;
    }
    if (fd <= 2) {
        return 0;
    }
    vfd_t *v = &g_vfds[fd];
    int rc = vfd_flush_backing(v);
    if (v->owns_data && v->data != NULL) {
        free(v->data);
    }
    memset(v, 0, sizeof(*v));
    return rc;
}

int fstat(int fd, struct stat *st) {
    ensure_vfds_init();
    if (fd < 0 || fd >= MAX_VFDS || !g_vfds[fd].in_use || st == NULL) {
        errno = EBADF;
        return -1;
    }
    memset(st, 0, sizeof(*st));
    vfd_t *v = &g_vfds[fd];
    if (v->kind == VFD_STDIO || v->kind == VFD_DEVNULL) {
        st->st_mode = S_IFCHR | 0666U;
        st->st_size = 0;
    } else {
        st->st_mode = S_IFREG | 0644U;
        st->st_size = (off_t)v->len;
    }
    st->st_nlink = 1U;
    st->st_blksize = 4096;
    return 0;
}

int stat(const char *path, struct stat *st) {
    if (path == NULL || st == NULL) {
        errno = EINVAL;
        return -1;
    }
    memset(st, 0, sizeof(*st));
    if (strncmp(path, "/cairn-inc/", 11) == 0) {
        size_t hlen = 0U;
        if (cairn_tcc_find_embedded_header(path + 11, &hlen) != NULL) {
            st->st_mode = S_IFREG | 0444U;
            st->st_size = (off_t)hlen;
            st->st_nlink = 1U;
            return 0;
        }
        errno = ENOENT;
        return -1;
    }
    if (path[0] == '/') {
        uint8_t is_dir = 0U;
        uint64_t fsize = 0U;
        if (cairn_fs_stat_str(path, &is_dir, &fsize) == 0) {
            st->st_mode = (is_dir ? S_IFDIR : S_IFREG) | 0644U;
            st->st_size = (off_t)fsize;
            st->st_nlink = 1U;
            return 0;
        }
        memtmp_file_t *mt = memtmp_find(path);
        if (mt != NULL) {
            st->st_mode = S_IFREG | 0644U;
            st->st_size = (off_t)mt->len;
            st->st_nlink = 1U;
            return 0;
        }
        errno = ENOENT;
        return -1;
    }
    int fd = open(path, O_RDONLY);
    if (fd < 0) {
        return -1;
    }
    int rc = fstat(fd, st);
    close(fd);
    return rc;
}

int unlink(const char *pathname) {
    if (pathname == NULL || pathname[0] == '\0') {
        errno = EINVAL;
        return -1;
    }
    if (strncmp(pathname, "store:", 6) == 0) {
        int64_t rc = cairn_store_delete_str(pathname + 6);
        if (rc < 0) {
            errno = ENOENT;
            return -1;
        }
        return 0;
    }
    if (pathname[0] == '/') {
        memtmp_remove(pathname);
        int64_t rc = cairn_fs_remove_str(pathname);
        if (rc < 0) {
            errno = ENOENT;
            return -1;
        }
        return 0;
    }
    int64_t rc = cairn_store_delete_str(pathname);
    if (rc < 0) {
        errno = ENOENT;
        return -1;
    }
    return 0;
}

int remove(const char *pathname) {
    return unlink(pathname);
}

int chmod(const char *path, mode_t mode) {
    (void)path;
    (void)mode;
    return 0;
}

int isatty(int fd) {
    return (fd == STDIN_FILENO || fd == STDOUT_FILENO || fd == STDERR_FILENO) ? 1 : 0;
}

char *getcwd(char *buf, size_t size) {
    static const char default_cwd[] = "/tmp";
    if (buf == NULL) {
        return strdup(default_cwd);
    }
    if (size < sizeof(default_cwd)) {
        errno = ERANGE;
        return NULL;
    }
    strcpy(buf, default_cwd);
    return buf;
}

#ifndef PATH_MAX
#define PATH_MAX 1024
#endif

char *realpath(const char *path, char *resolved_path) {
    if (path == NULL) {
        errno = EINVAL;
        return NULL;
    }
    if (resolved_path == NULL) {
        return strdup(path);
    }
    strncpy(resolved_path, path, PATH_MAX - 1U);
    resolved_path[PATH_MAX - 1U] = '\0';
    return resolved_path;
}

/* -------------------------------------------------------------------------
 * `FILE` buffered/stream layer (`stdio.h`)
 * ------------------------------------------------------------------------- */

static int parse_fopen_mode(const char *mode) {
    if (mode == NULL || mode[0] == '\0') {
        return -1;
    }
    int plus = (strchr(mode, '+') != NULL);
    switch (mode[0]) {
        case 'r':
            return plus ? O_RDWR : O_RDONLY;
        case 'w':
            return (plus ? O_RDWR : O_WRONLY) | O_CREAT | O_TRUNC;
        case 'a':
            return (plus ? O_RDWR : O_WRONLY) | O_CREAT | O_APPEND;
        default:
            return -1;
    }
}

FILE *fdopen(int fd, const char *mode) {
    (void)mode;
    ensure_vfds_init();
    if (fd < 0 || fd >= MAX_VFDS || !g_vfds[fd].in_use) {
        errno = EBADF;
        return NULL;
    }
    if (fd == STDIN_FILENO)  return stdin;
    if (fd == STDOUT_FILENO) return stdout;
    if (fd == STDERR_FILENO) return stderr;

    FILE *f = (FILE *)calloc(1U, sizeof(FILE));
    if (f == NULL) {
        errno = ENOMEM;
        return NULL;
    }
    f->fd = fd;
    f->heap_owned = 1;
    return f;
}

FILE *fopen(const char *path, const char *mode) {
    int flags = parse_fopen_mode(mode);
    if (flags < 0) {
        errno = EINVAL;
        return NULL;
    }
    int fd = open(path, flags, 0644);
    if (fd < 0) {
        return NULL;
    }
    FILE *f = fdopen(fd, mode);
    if (f == NULL) {
        close(fd);
    }
    return f;
}

FILE *freopen(const char *path, const char *mode, FILE *stream) {
    if (stream == NULL) {
        return NULL;
    }
    int flags = parse_fopen_mode(mode);
    if (flags < 0) {
        errno = EINVAL;
        return NULL;
    }
    int fd = open(path, flags, 0644);
    if (fd < 0) {
        return NULL;
    }
    if (stream->fd > 2) {
        close(stream->fd);
    }
    stream->fd = fd;
    stream->eof = 0;
    stream->err = 0;
    stream->has_unget = 0;
    return stream;
}

int fflush(FILE *stream) {
    if (stream == NULL) {
        cairn_tcc_flush_all_files();
        return cairn_flush() < 0 ? EOF : 0;
    }
    if (stream->fd == STDOUT_FILENO || stream->fd == STDERR_FILENO) {
        return cairn_flush() < 0 ? EOF : 0;
    }
    if (stream->fd >= 3 && stream->fd < MAX_VFDS && g_vfds[stream->fd].in_use) {
        return vfd_flush_backing(&g_vfds[stream->fd]) < 0 ? EOF : 0;
    }
    return 0;
}

int fclose(FILE *stream) {
    if (stream == NULL) {
        return EOF;
    }
    int rc = 0;
    if (stream->fd == STDOUT_FILENO || stream->fd == STDERR_FILENO) {
        (void)cairn_flush();
    } else if (stream->fd > 2) {
        if (close(stream->fd) < 0) {
            rc = EOF;
        }
    }
    if (stream->heap_owned) {
        free(stream);
    }
    return rc;
}

size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream) {
    if (stream == NULL || ptr == NULL || size == 0U || nmemb == 0U) {
        return 0U;
    }
    size_t total = size * nmemb;
    uint8_t *dst = (uint8_t *)ptr;
    size_t done = 0U;

    if (stream->has_unget && total > 0U) {
        dst[0] = stream->unget_byte;
        stream->has_unget = 0;
        done = 1U;
    }
    while (done < total) {
        ssize_t n = read(stream->fd, dst + done, total - done);
        if (n < 0) {
            stream->err = 1;
            break;
        }
        if (n == 0) {
            stream->eof = 1;
            break;
        }
        done += (size_t)n;
    }
    return done / size;
}

size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream) {
    if (stream == NULL || ptr == NULL || size == 0U || nmemb == 0U) {
        return 0U;
    }
    size_t total = size * nmemb;
    const uint8_t *src = (const uint8_t *)ptr;
    size_t done = 0U;
    while (done < total) {
        ssize_t n = write(stream->fd, src + done, total - done);
        if (n <= 0) {
            stream->err = 1;
            break;
        }
        done += (size_t)n;
    }
    return done / size;
}

int fgetc(FILE *stream) {
    unsigned char ch = 0;
    if (fread(&ch, 1U, 1U, stream) != 1U) {
        return EOF;
    }
    return (int)ch;
}

int getc(FILE *stream) {
    return fgetc(stream);
}

int ungetc(int c, FILE *stream) {
    if (c == EOF || stream == NULL) {
        return EOF;
    }
    stream->has_unget = 1;
    stream->unget_byte = (unsigned char)c;
    stream->eof = 0;
    return (unsigned char)c;
}

char *fgets(char *s, int size, FILE *stream) {
    if (s == NULL || size <= 0 || stream == NULL) {
        return NULL;
    }
    int i = 0;
    while (i < size - 1) {
        int ch = fgetc(stream);
        if (ch == EOF) {
            if (i == 0) {
                return NULL;
            }
            break;
        }
        s[i++] = (char)ch;
        if (ch == '\n') {
            break;
        }
    }
    s[i] = '\0';
    return s;
}

int fputc(int c, FILE *stream) {
    unsigned char ch = (unsigned char)c;
    if (fwrite(&ch, 1U, 1U, stream) != 1U) {
        return EOF;
    }
    return (int)ch;
}

int putc(int c, FILE *stream) {
    return fputc(c, stream);
}

int putchar(int c) {
    return fputc(c, stdout);
}

int fputs(const char *s, FILE *stream) {
    if (s == NULL || stream == NULL) {
        return EOF;
    }
    size_t n = strlen(s);
    if (n == 0U) {
        return 0;
    }
    return fwrite(s, 1U, n, stream) == n ? 0 : EOF;
}

int puts(const char *s) {
    if (fputs(s, stdout) == EOF || fputc('\n', stdout) == EOF) {
        return EOF;
    }
    return 0;
}

int fseek(FILE *stream, long offset, int whence) {
    if (stream == NULL) {
        errno = EINVAL;
        return -1;
    }
    stream->has_unget = 0;
    stream->eof = 0;
    return lseek(stream->fd, (off_t)offset, whence) < 0 ? -1 : 0;
}

long ftell(FILE *stream) {
    if (stream == NULL) {
        errno = EINVAL;
        return -1L;
    }
    off_t pos = lseek(stream->fd, 0, SEEK_CUR);
    if (pos < 0) {
        return -1L;
    }
    if (stream->has_unget && pos > 0) {
        pos -= 1;
    }
    return (long)pos;
}

void rewind(FILE *stream) {
    if (stream != NULL) {
        (void)fseek(stream, 0L, SEEK_SET);
        stream->err = 0;
    }
}

int feof(FILE *stream) {
    return stream != NULL ? stream->eof : 0;
}

int ferror(FILE *stream) {
    return stream != NULL ? stream->err : 0;
}

void clearerr(FILE *stream) {
    if (stream != NULL) {
        stream->eof = 0;
        stream->err = 0;
    }
}

int fileno(FILE *stream) {
    return stream != NULL ? stream->fd : -1;
}

void perror(const char *s) {
    if (s != NULL && s[0] != '\0') {
        fprintf(stderr, "%s: %s\n", s, strerror(errno));
    } else {
        fprintf(stderr, "%s\n", strerror(errno));
    }
}

/* -------------------------------------------------------------------------
 * C99 printf / snprintf / vfprintf / sscanf engine
 * ------------------------------------------------------------------------- */

typedef struct {
    char *buf;
    size_t cap;
    size_t len;
    FILE *fp;
} fmt_sink_t;

static void sink_putc(fmt_sink_t *s, char c) {
    if (s->fp != NULL) {
        (void)fputc((unsigned char)c, s->fp);
    } else if (s->buf != NULL && s->cap > 0U && s->len + 1U < s->cap) {
        s->buf[s->len] = c;
    }
    s->len += 1U;
}

static void sink_pad(fmt_sink_t *s, char c, int count) {
    while (count-- > 0) {
        sink_putc(s, c);
    }
}

static void sink_str(fmt_sink_t *s, const char *p, size_t n) {
    for (size_t i = 0U; i < n; ++i) {
        sink_putc(s, p[i]);
    }
}

static void fmt_uint(fmt_sink_t *s, unsigned long long val, unsigned base,
                     int upper, int flags_left, int flags_zero, int flags_alt,
                     const char *sign_prefix, int width, int prec) {
    const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
    char tmp[64];
    int n = 0;

    if (val == 0ULL && prec == 0) {
        n = 0;
    } else if (val == 0ULL) {
        tmp[n++] = '0';
    } else {
        while (val > 0ULL && n < (int)sizeof(tmp)) {
            tmp[n++] = digits[val % base];
            val /= base;
        }
    }

    const char *alt = "";
    if (flags_alt && base == 16U && (n > 0 && !(n == 1 && tmp[0] == '0'))) {
        alt = upper ? "0X" : "0x";
    } else if (flags_alt && base == 8U && (n == 0 || tmp[n - 1] != '0')) {
        alt = "0";
    }

    int zero_pad = (prec > n) ? (prec - n) : 0;
    int prefix_len = (int)strlen(sign_prefix) + (int)strlen(alt);
    int body_len = prefix_len + zero_pad + n;
    int space_pad = (width > body_len) ? (width - body_len) : 0;

    if (!flags_left && !(flags_zero && prec < 0)) {
        sink_pad(s, ' ', space_pad);
    }
    sink_str(s, sign_prefix, strlen(sign_prefix));
    sink_str(s, alt, strlen(alt));
    if (!flags_left && flags_zero && prec < 0) {
        sink_pad(s, '0', space_pad);
    }
    sink_pad(s, '0', zero_pad);
    while (n > 0) {
        sink_putc(s, tmp[--n]);
    }
    if (flags_left) {
        sink_pad(s, ' ', space_pad);
    }
}

static void fmt_double(fmt_sink_t *s, double v, char spec, int flags_left,
                       int flags_plus, int flags_space, int flags_zero,
                       int width, int prec) {
    char num[128];
    size_t pos = 0U;
    int neg = 0;
    if (v < 0.0) {
        neg = 1;
        v = -v;
    }
    if (prec < 0) {
        prec = 6;
    }
    if (prec > 18) {
        prec = 18;
    }

    const char *sign = neg ? "-" : (flags_plus ? "+" : (flags_space ? " " : ""));
    if (v != v) {
        const char *nan_s = (spec == 'F' || spec == 'E' || spec == 'G') ? "NAN" : "nan";
        int total = (int)strlen(sign) + 3;
        int pad = width > total ? width - total : 0;
        if (!flags_left) sink_pad(s, ' ', pad);
        sink_str(s, sign, strlen(sign));
        sink_str(s, nan_s, 3U);
        if (flags_left) sink_pad(s, ' ', pad);
        return;
    }
    if (v > 1.7976931348623157e+308) {
        const char *inf_s = (spec == 'F' || spec == 'E' || spec == 'G') ? "INF" : "inf";
        int total = (int)strlen(sign) + 3;
        int pad = width > total ? width - total : 0;
        if (!flags_left) sink_pad(s, ' ', pad);
        sink_str(s, sign, strlen(sign));
        sink_str(s, inf_s, 3U);
        if (flags_left) sink_pad(s, ' ', pad);
        return;
    }

    int use_exp = (spec == 'e' || spec == 'E');
    int exp10 = 0;
    if (use_exp || ((spec == 'g' || spec == 'G') && v != 0.0 && (v >= 1e6 || v < 1e-4))) {
        use_exp = 1;
        if (v != 0.0) {
            while (v >= 10.0) { v /= 10.0; ++exp10; }
            while (v < 1.0)   { v *= 10.0; --exp10; }
        }
    }

    /* Rounding */
    double rnd = 0.5;
    for (int i = 0; i < prec; ++i) {
        rnd *= 0.1;
    }
    v += rnd;
    if (use_exp && v >= 10.0) {
        v /= 10.0;
        ++exp10;
    }

    unsigned long long ipart = (unsigned long long)v;
    double frac = v - (double)ipart;

    char ibuf[32];
    int ilen = 0;
    if (ipart == 0ULL) {
        ibuf[ilen++] = '0';
    } else {
        while (ipart > 0ULL && ilen < (int)sizeof(ibuf)) {
            ibuf[ilen++] = (char)('0' + (ipart % 10ULL));
            ipart /= 10ULL;
        }
    }
    while (ilen > 0 && pos < sizeof(num) - 1U) {
        num[pos++] = ibuf[--ilen];
    }
    if (prec > 0 && pos < sizeof(num) - 1U) {
        num[pos++] = '.';
        for (int i = 0; i < prec && pos < sizeof(num) - 1U; ++i) {
            frac *= 10.0;
            int d = (int)frac;
            if (d < 0) d = 0;
            if (d > 9) d = 9;
            num[pos++] = (char)('0' + d);
            frac -= (double)d;
        }
        if (spec == 'g' || spec == 'G') {
            while (pos > 0U && num[pos - 1U] == '0') {
                --pos;
            }
            if (pos > 0U && num[pos - 1U] == '.') {
                --pos;
            }
        }
    }
    if (use_exp && pos + 6U < sizeof(num)) {
        num[pos++] = (spec == 'E' || spec == 'G') ? 'E' : 'e';
        num[pos++] = exp10 < 0 ? '-' : '+';
        int ae = exp10 < 0 ? -exp10 : exp10;
        if (ae >= 100) {
            num[pos++] = (char)('0' + (ae / 100) % 10);
        }
        num[pos++] = (char)('0' + (ae / 10) % 10);
        num[pos++] = (char)('0' + (ae % 10));
    }

    int total = (int)strlen(sign) + (int)pos;
    int pad = width > total ? width - total : 0;
    if (!flags_left && !flags_zero) sink_pad(s, ' ', pad);
    sink_str(s, sign, strlen(sign));
    if (!flags_left && flags_zero) sink_pad(s, '0', pad);
    sink_str(s, num, pos);
    if (flags_left) sink_pad(s, ' ', pad);
}

static int fmt_engine(fmt_sink_t *s, const char *fmt, va_list ap) {
    while (*fmt != '\0') {
        if (*fmt != '%') {
            sink_putc(s, *fmt++);
            continue;
        }
        ++fmt;
        if (*fmt == '%') {
            sink_putc(s, '%');
            ++fmt;
            continue;
        }

        int flags_left = 0, flags_plus = 0, flags_space = 0, flags_zero = 0, flags_alt = 0;
        for (;;) {
            if (*fmt == '-')      flags_left = 1;
            else if (*fmt == '+') flags_plus = 1;
            else if (*fmt == ' ') flags_space = 1;
            else if (*fmt == '0') flags_zero = 1;
            else if (*fmt == '#') flags_alt = 1;
            else break;
            ++fmt;
        }

        int width = 0;
        if (*fmt == '*') {
            width = va_arg(ap, int);
            if (width < 0) {
                flags_left = 1;
                width = -width;
            }
            ++fmt;
        } else {
            while (isdigit((unsigned char)*fmt)) {
                width = width * 10 + (*fmt - '0');
                ++fmt;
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
                while (isdigit((unsigned char)*fmt)) {
                    prec = prec * 10 + (*fmt - '0');
                    ++fmt;
                }
            }
        }

        int len_mod = 0; /* 0=int, 1=l, 2=ll, 3=h, 4=hh */
        if (*fmt == 'l') {
            ++fmt;
            if (*fmt == 'l') { len_mod = 2; ++fmt; }
            else { len_mod = 1; }
        } else if (*fmt == 'h') {
            ++fmt;
            if (*fmt == 'h') { len_mod = 4; ++fmt; }
            else { len_mod = 3; }
        } else if (*fmt == 'z' || *fmt == 't' || *fmt == 'j') {
            len_mod = 1;
            ++fmt;
        } else if (*fmt == 'L') {
            len_mod = 5;
            ++fmt;
        }

        char spec = *fmt++;
        if (spec == '\0') {
            break;
        }

        switch (spec) {
            case 'd':
            case 'i': {
                long long sv;
                if (len_mod == 2)      sv = va_arg(ap, long long);
                else if (len_mod == 1) sv = va_arg(ap, long);
                else if (len_mod == 3) sv = (short)va_arg(ap, int);
                else if (len_mod == 4) sv = (signed char)va_arg(ap, int);
                else                   sv = va_arg(ap, int);
                const char *sign = "";
                unsigned long long uv;
                if (sv < 0) {
                    sign = "-";
                    uv = (unsigned long long)(-(sv + 1)) + 1ULL;
                } else {
                    if (flags_plus) sign = "+";
                    else if (flags_space) sign = " ";
                    uv = (unsigned long long)sv;
                }
                fmt_uint(s, uv, 10U, 0, flags_left, flags_zero, 0, sign, width, prec);
                break;
            }
            case 'u':
            case 'o':
            case 'x':
            case 'X': {
                unsigned long long uv;
                if (len_mod == 2)      uv = va_arg(ap, unsigned long long);
                else if (len_mod == 1) uv = va_arg(ap, unsigned long);
                else if (len_mod == 3) uv = (unsigned short)va_arg(ap, unsigned int);
                else if (len_mod == 4) uv = (unsigned char)va_arg(ap, unsigned int);
                else                   uv = va_arg(ap, unsigned int);
                unsigned base = (spec == 'o') ? 8U : ((spec == 'u') ? 10U : 16U);
                fmt_uint(s, uv, base, spec == 'X', flags_left, flags_zero, flags_alt, "", width, prec);
                break;
            }
            case 'p': {
                uintptr_t pv = (uintptr_t)va_arg(ap, void *);
                if (pv == 0U) {
                    const char *ns = "(nil)";
                    int pad = width > 5 ? width - 5 : 0;
                    if (!flags_left) sink_pad(s, ' ', pad);
                    sink_str(s, ns, 5U);
                    if (flags_left) sink_pad(s, ' ', pad);
                } else {
                    fmt_uint(s, (unsigned long long)pv, 16U, 0, flags_left, flags_zero, 0, "0x", width, prec);
                }
                break;
            }
            case 'c': {
                char ch = (char)va_arg(ap, int);
                int pad = width > 1 ? width - 1 : 0;
                if (!flags_left) sink_pad(s, ' ', pad);
                sink_putc(s, ch);
                if (flags_left) sink_pad(s, ' ', pad);
                break;
            }
            case 's': {
                const char *str = va_arg(ap, const char *);
                if (str == NULL) {
                    str = "(null)";
                }
                size_t slen = (prec >= 0) ? strnlen(str, (size_t)prec) : strlen(str);
                int pad = (width > (int)slen) ? (width - (int)slen) : 0;
                if (!flags_left) sink_pad(s, ' ', pad);
                sink_str(s, str, slen);
                if (flags_left) sink_pad(s, ' ', pad);
                break;
            }
            case 'f':
            case 'F':
            case 'e':
            case 'E':
            case 'g':
            case 'G': {
                double dv = (len_mod == 5) ? (double)va_arg(ap, long double) : va_arg(ap, double);
                fmt_double(s, dv, spec, flags_left, flags_plus, flags_space, flags_zero, width, prec);
                break;
            }
            default:
                sink_putc(s, '%');
                sink_putc(s, spec);
                break;
        }
    }

    if (s->fp == NULL && s->buf != NULL && s->cap > 0U) {
        size_t nul_pos = (s->len < s->cap) ? s->len : (s->cap - 1U);
        s->buf[nul_pos] = '\0';
    }
    return (int)s->len;
}

int vsnprintf(char *str, size_t size, const char *fmt, va_list ap) {
    fmt_sink_t s = { str, size, 0U, NULL };
    return fmt_engine(&s, fmt, ap);
}

int snprintf(char *str, size_t size, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsnprintf(str, size, fmt, ap);
    va_end(ap);
    return r;
}

int vsprintf(char *str, const char *fmt, va_list ap) {
    return vsnprintf(str, (size_t)0x7fffffffU, fmt, ap);
}

int sprintf(char *str, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vsprintf(str, fmt, ap);
    va_end(ap);
    return r;
}

int vfprintf(FILE *stream, const char *fmt, va_list ap) {
    if (stream == NULL) {
        return -1;
    }
    fmt_sink_t s = { NULL, 0U, 0U, stream };
    return fmt_engine(&s, fmt, ap);
}

int fprintf(FILE *stream, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vfprintf(stream, fmt, ap);
    va_end(ap);
    return r;
}

int vprintf(const char *fmt, va_list ap) {
    return vfprintf(stdout, fmt, ap);
}

int printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int r = vfprintf(stdout, fmt, ap);
    va_end(ap);
    return r;
}

int sscanf(const char *str, const char *fmt, ...) {
    if (str == NULL || fmt == NULL) {
        return 0;
    }
    va_list ap;
    va_start(ap, fmt);
    int matched = 0;
    const char *s = str;
    const char *f = fmt;

    while (*f != '\0') {
        if (isspace((unsigned char)*f)) {
            while (isspace((unsigned char)*f)) ++f;
            while (isspace((unsigned char)*s)) ++s;
            continue;
        }
        if (*f != '%') {
            if (*s != *f) break;
            ++s;
            ++f;
            continue;
        }
        ++f;
        if (*f == '%') {
            if (*s != '%') break;
            ++s;
            ++f;
            continue;
        }
        int is_long = 0;
        if (*f == 'l') {
            is_long = 1;
            ++f;
        }
        char spec = *f++;
        if (spec == 'd' || spec == 'i') {
            char *ep = NULL;
            long v = strtol(s, &ep, spec == 'i' ? 0 : 10);
            if (ep == s) break;
            if (is_long) *va_arg(ap, long *) = v;
            else         *va_arg(ap, int *) = (int)v;
            s = ep;
            ++matched;
        } else if (spec == 'u' || spec == 'x' || spec == 'X') {
            char *ep = NULL;
            unsigned long v = strtoul(s, &ep, spec == 'u' ? 10 : 16);
            if (ep == s) break;
            if (is_long) *va_arg(ap, unsigned long *) = v;
            else         *va_arg(ap, unsigned int *) = (unsigned int)v;
            s = ep;
            ++matched;
        } else if (spec == 's') {
            while (isspace((unsigned char)*s)) ++s;
            if (*s == '\0') break;
            char *dst = va_arg(ap, char *);
            while (*s != '\0' && !isspace((unsigned char)*s)) {
                *dst++ = *s++;
            }
            *dst = '\0';
            ++matched;
        } else {
            break;
        }
    }

    va_end(ap);
    return matched;
}
