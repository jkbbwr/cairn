#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

/*
 * Freestanding C11/POSIX string and memory primitives.
 *
 * `libcairn_c_rt.a` already exports strong `memcpy`, `memmove`, `memset`,
 * `memcmp`, and `strlen` symbols. Those five are defined `__attribute__((weak))`
 * here so linking against both `libcairn_libc.a` and `libcairn_c_rt.a` never
 * produces duplicate-symbol collisions while still keeping `libcairn_libc.a`
 * self-contained if linked standalone.
 */

__attribute__((weak))
void *memcpy(void *dst, const void *src, size_t n) {
    volatile unsigned char *d = (volatile unsigned char *)dst;
    const volatile unsigned char *s = (const volatile unsigned char *)src;
    for (size_t i = 0; i < n; ++i) {
        d[i] = s[i];
    }
    return dst;
}

__attribute__((weak))
void *memmove(void *dst, const void *src, size_t n) {
    volatile unsigned char *d = (volatile unsigned char *)dst;
    const volatile unsigned char *s = (const volatile unsigned char *)src;
    if ((uintptr_t)dst < (uintptr_t)src) {
        for (size_t i = 0; i < n; ++i) {
            d[i] = s[i];
        }
    } else if ((uintptr_t)dst > (uintptr_t)src) {
        for (size_t i = n; i > 0; --i) {
            d[i - 1] = s[i - 1];
        }
    }
    return dst;
}

__attribute__((weak))
void *memset(void *dst, int c, size_t n) {
    volatile unsigned char *d = (volatile unsigned char *)dst;
    unsigned char byte = (unsigned char)c;
    for (size_t i = 0; i < n; ++i) {
        d[i] = byte;
    }
    return dst;
}

__attribute__((weak))
int memcmp(const void *a, const void *b, size_t n) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    for (size_t i = 0; i < n; ++i) {
        if (pa[i] != pb[i]) {
            return (int)pa[i] - (int)pb[i];
        }
    }
    return 0;
}

void *memchr(const void *s, int c, size_t n) {
    const unsigned char *p = (const unsigned char *)s;
    unsigned char target = (unsigned char)c;
    for (size_t i = 0; i < n; ++i) {
        if (p[i] == target) {
            return (void *)(p + i);
        }
    }
    return NULL;
}

__attribute__((weak))
size_t strlen(const char *s) {
    size_t n = 0;
    while (s[n] != '\0') {
        ++n;
    }
    return n;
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

static unsigned char ascii_lower(unsigned char c) {
    return (c >= 'A' && c <= 'Z') ? (unsigned char)(c + ('a' - 'A')) : c;
}

int strcasecmp(const char *a, const char *b) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    while (*pa != '\0' && ascii_lower(*pa) == ascii_lower(*pb)) {
        ++pa;
        ++pb;
    }
    return (int)ascii_lower(*pa) - (int)ascii_lower(*pb);
}

int strncasecmp(const char *a, const char *b, size_t n) {
    const unsigned char *pa = (const unsigned char *)a;
    const unsigned char *pb = (const unsigned char *)b;
    while (n > 0 && *pa != '\0' && ascii_lower(*pa) == ascii_lower(*pb)) {
        ++pa;
        ++pb;
        --n;
    }
    if (n == 0) {
        return 0;
    }
    return (int)ascii_lower(*pa) - (int)ascii_lower(*pb);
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
    size_t i = 0;
    while (i < n && src[i] != '\0') {
        *d++ = src[i++];
    }
    *d = '\0';
    return dst;
}

char *strchr(const char *s, int c) {
    char target = (char)c;
    for (;;) {
        if (*s == target) {
            return (char *)s;
        }
        if (*s == '\0') {
            return NULL;
        }
        ++s;
    }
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
    for (; (haystack = strchr(haystack, (unsigned char)*needle)) != NULL; ++haystack) {
        if (strncmp(haystack, needle, nlen) == 0) {
            return (char *)haystack;
        }
    }
    return NULL;
}

size_t strspn(const char *s, const char *accept) {
    const char *p = s;
    while (*p != '\0' && strchr(accept, (unsigned char)*p) != NULL) {
        ++p;
    }
    return (size_t)(p - s);
}

size_t strcspn(const char *s, const char *reject) {
    const char *p = s;
    while (*p != '\0' && strchr(reject, (unsigned char)*p) == NULL) {
        ++p;
    }
    return (size_t)(p - s);
}

char *strdup(const char *s) {
    if (s == NULL) {
        errno = EINVAL;
        return NULL;
    }
    size_t len = strlen(s) + 1U;
    char *copy = (char *)malloc(len);
    if (copy == NULL) {
        return NULL;
    }
    memcpy(copy, s, len);
    return copy;
}

char *strerror(int errnum) {
    switch (errnum) {
        case 0:            return "Success";
        case EPERM:        return "Operation not permitted";
        case ENOENT:       return "No such file or directory";
        case ESRCH:        return "No such process";
        case EINTR:        return "Interrupted system call";
        case EIO:          return "Input/output error";
        case ENXIO:        return "No such device or address";
        case E2BIG:        return "Argument list too long";
        case ENOEXEC:      return "Exec format error";
        case EBADF:        return "Bad file descriptor";
        case ECHILD:       return "No child processes";
        case EAGAIN:       return "Resource temporarily unavailable";
        case ENOMEM:       return "Cannot allocate memory";
        case EACCES:       return "Permission denied";
        case EFAULT:       return "Bad address";
        case EBUSY:        return "Device or resource busy";
        case EEXIST:       return "File exists";
        case ENODEV:       return "No such device";
        case ENOTDIR:      return "Not a directory";
        case EISDIR:       return "Is a directory";
        case EINVAL:       return "Invalid argument";
        case ENFILE:       return "Too many open files in system";
        case EMFILE:       return "Too many open files";
        case ENOTTY:       return "Inappropriate ioctl for device";
        case EFBIG:        return "File too large";
        case ENOSPC:       return "No space left on device";
        case ESPIPE:       return "Illegal seek";
        case EROFS:        return "Read-only file system";
        case EPIPE:        return "Broken pipe";
        case EDOM:         return "Numerical argument out of domain";
        case ERANGE:       return "Numerical result out of range";
        case EDEADLK:      return "Resource deadlock avoided";
        case ENAMETOOLONG: return "File name too long";
        case ENOSYS:       return "Function not implemented";
        case EOVERFLOW:    return "Value too large for defined data type";
        case EOPNOTSUPP:   return "Operation not supported";
        case ETIMEDOUT:    return "Connection timed out";
        default:           return "Unknown error";
    }
}
