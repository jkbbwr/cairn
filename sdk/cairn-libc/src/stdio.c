#include <assert.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "cairn_app.h"
#include "cairn_libc_internal.h"

/* -------------------------------------------------------------------------
 * Buffered FILE stream table
 * ------------------------------------------------------------------------- */

#define FILE_FLAG_READ   (1U << 0)
#define FILE_FLAG_WRITE  (1U << 1)
#define FILE_FLAG_EOF    (1U << 2)
#define FILE_FLAG_ERR    (1U << 3)
#define FILE_FLAG_LBF    (1U << 4)
#define FILE_FLAG_NBF    (1U << 5)
#define FILE_FLAG_INUSE  (1U << 6)
#define FILE_FLAG_STATIC (1U << 7)

#define CAIRN_LIBC_MAX_FILES 32

struct __cairn_file {
    int      fd;
    uint32_t flags;
    uint8_t  buf[BUFSIZ];
    size_t   buf_len;
    size_t   buf_pos;
    int      ungetc_ch;
    uint8_t  has_ungetc;
};

static struct __cairn_file s_stdin_file  = { .fd = STDIN_FILENO,  .flags = FILE_FLAG_READ  | FILE_FLAG_NBF | FILE_FLAG_INUSE | FILE_FLAG_STATIC };
static struct __cairn_file s_stdout_file = { .fd = STDOUT_FILENO, .flags = FILE_FLAG_WRITE | FILE_FLAG_LBF | FILE_FLAG_INUSE | FILE_FLAG_STATIC };
static struct __cairn_file s_stderr_file = { .fd = STDERR_FILENO, .flags = FILE_FLAG_WRITE | FILE_FLAG_NBF | FILE_FLAG_INUSE | FILE_FLAG_STATIC };

FILE *const stdin  = &s_stdin_file;
FILE *const stdout = &s_stdout_file;
FILE *const stderr = &s_stderr_file;

static struct __cairn_file s_file_pool[CAIRN_LIBC_MAX_FILES];

static int write_all_fd(int fd, const uint8_t *data, size_t len) {
    size_t off = 0U;
    while (off < len) {
        ssize_t n = write(fd, data + off, len - off);
        if (n <= 0) {
            return -1;
        }
        off += (size_t)n;
    }
    return 0;
}

static int flush_one(FILE *stream) {
    if (stream == NULL) {
        return 0;
    }
    if ((stream->flags & FILE_FLAG_WRITE) != 0U && stream->buf_len > 0U) {
        if (write_all_fd(stream->fd, stream->buf, stream->buf_len) < 0) {
            stream->flags |= FILE_FLAG_ERR;
            return EOF;
        }
        stream->buf_len = 0U;
    }
    if (stream->fd == STDOUT_FILENO || stream->fd == STDERR_FILENO) {
        (void)cairn_flush();
    }
    return 0;
}

void __cairn_libc_stdio_flush_all(void) {
    (void)flush_one(&s_stdout_file);
    (void)flush_one(&s_stderr_file);
    for (size_t i = 0; i < CAIRN_LIBC_MAX_FILES; ++i) {
        if ((s_file_pool[i].flags & FILE_FLAG_INUSE) != 0U) {
            (void)flush_one(&s_file_pool[i]);
        }
    }
}

int fflush(FILE *stream) {
    if (stream == NULL) {
        int rc = 0;
        if (flush_one(&s_stdout_file) != 0) {
            rc = EOF;
        }
        if (flush_one(&s_stderr_file) != 0) {
            rc = EOF;
        }
        for (size_t i = 0; i < CAIRN_LIBC_MAX_FILES; ++i) {
            if ((s_file_pool[i].flags & FILE_FLAG_INUSE) != 0U) {
                if (flush_one(&s_file_pool[i]) != 0) {
                    rc = EOF;
                }
            }
        }
        return rc;
    }
    return flush_one(stream);
}

int fputc(int c, FILE *stream) {
    if (stream == NULL || (stream->flags & FILE_FLAG_WRITE) == 0U) {
        errno = EBADF;
        return EOF;
    }
    unsigned char ch = (unsigned char)c;

    if ((stream->flags & FILE_FLAG_NBF) != 0U) {
        if (write_all_fd(stream->fd, &ch, 1U) < 0) {
            stream->flags |= FILE_FLAG_ERR;
            return EOF;
        }
        return (int)ch;
    }

    if (stream->buf_len >= sizeof(stream->buf)) {
        if (flush_one(stream) != 0) {
            return EOF;
        }
    }
    stream->buf[stream->buf_len++] = ch;
    if (((stream->flags & FILE_FLAG_LBF) != 0U && ch == '\n') ||
        stream->buf_len >= sizeof(stream->buf)) {
        if (flush_one(stream) != 0) {
            return EOF;
        }
    }
    return (int)ch;
}

int putchar(int c) {
    return fputc(c, stdout);
}

int fputs(const char *s, FILE *stream) {
    if (s == NULL || stream == NULL) {
        errno = EINVAL;
        return EOF;
    }
    size_t len = strlen(s);
    if (len == 0U) {
        return 0;
    }
    return fwrite(s, 1U, len, stream) == len ? 0 : EOF;
}

int puts(const char *s) {
    if (fputs(s, stdout) == EOF) {
        return EOF;
    }
    if (fputc('\n', stdout) == EOF) {
        return EOF;
    }
    return 0;
}

int fgetc(FILE *stream) {
    if (stream == NULL || (stream->flags & FILE_FLAG_READ) == 0U) {
        errno = EBADF;
        return EOF;
    }
    if (stream->has_ungetc) {
        stream->has_ungetc = 0U;
        stream->flags &= ~FILE_FLAG_EOF;
        return stream->ungetc_ch;
    }
    unsigned char ch = 0U;
    ssize_t n = read(stream->fd, &ch, 1U);
    if (n == 1) {
        return (int)ch;
    }
    if (n == 0) {
        stream->flags |= FILE_FLAG_EOF;
        return EOF;
    }
    stream->flags |= FILE_FLAG_ERR;
    return EOF;
}

int getchar(void) {
    return fgetc(stdin);
}

char *fgets(char *s, int size, FILE *stream) {
    if (s == NULL || size <= 0 || stream == NULL) {
        return NULL;
    }
    int i = 0;
    while (i + 1 < size) {
        int c = fgetc(stream);
        if (c == EOF) {
            if (i == 0) {
                return NULL;
            }
            break;
        }
        s[i++] = (char)c;
        if (c == '\n') {
            break;
        }
    }
    s[i] = '\0';
    return s;
}

int ungetc(int c, FILE *stream) {
    if (c == EOF || stream == NULL || stream->has_ungetc) {
        return EOF;
    }
    stream->ungetc_ch = (unsigned char)c;
    stream->has_ungetc = 1U;
    stream->flags &= ~FILE_FLAG_EOF;
    return stream->ungetc_ch;
}

FILE *fopen(const char *path, const char *mode) {
    if (path == NULL || mode == NULL || mode[0] == '\0') {
        errno = EINVAL;
        return NULL;
    }

    int oflags = 0;
    uint32_t fflags = FILE_FLAG_INUSE;
    int plus = (strchr(mode, '+') != NULL);

    switch (mode[0]) {
        case 'r':
            oflags = plus ? O_RDWR : O_RDONLY;
            fflags |= FILE_FLAG_READ | (plus ? FILE_FLAG_WRITE : 0U);
            break;
        case 'w':
            oflags = (plus ? O_RDWR : O_WRONLY) | O_CREAT | O_TRUNC;
            fflags |= FILE_FLAG_WRITE | (plus ? FILE_FLAG_READ : 0U);
            break;
        case 'a':
            oflags = (plus ? O_RDWR : O_WRONLY) | O_CREAT | O_APPEND;
            fflags |= FILE_FLAG_WRITE | (plus ? FILE_FLAG_READ : 0U);
            break;
        default:
            errno = EINVAL;
            return NULL;
    }

    FILE *slot = NULL;
    for (size_t i = 0; i < CAIRN_LIBC_MAX_FILES; ++i) {
        if ((s_file_pool[i].flags & FILE_FLAG_INUSE) == 0U) {
            slot = &s_file_pool[i];
            break;
        }
    }
    if (slot == NULL) {
        errno = EMFILE;
        return NULL;
    }

    int fd = open(path, oflags, 0644);
    if (fd < 0) {
        return NULL;
    }

    memset(slot, 0, sizeof(*slot));
    slot->fd = fd;
    slot->flags = fflags;
    return slot;
}

size_t fread(void *ptr, size_t size, size_t nmemb, FILE *stream) {
    if (ptr == NULL || stream == NULL || size == 0U || nmemb == 0U) {
        return 0U;
    }
    if ((stream->flags & FILE_FLAG_READ) == 0U) {
        stream->flags |= FILE_FLAG_ERR;
        errno = EBADF;
        return 0U;
    }
    if (nmemb > SIZE_MAX / size) {
        stream->flags |= FILE_FLAG_ERR;
        errno = EOVERFLOW;
        return 0U;
    }

    size_t total = size * nmemb;
    uint8_t *dst = (uint8_t *)ptr;
    size_t got = 0U;

    if (stream->has_ungetc && total > 0U) {
        dst[got++] = (uint8_t)stream->ungetc_ch;
        stream->has_ungetc = 0U;
    }

    while (got < total) {
        ssize_t n = read(stream->fd, dst + got, total - got);
        if (n < 0) {
            stream->flags |= FILE_FLAG_ERR;
            break;
        }
        if (n == 0) {
            stream->flags |= FILE_FLAG_EOF;
            break;
        }
        got += (size_t)n;
    }
    return got / size;
}

size_t fwrite(const void *ptr, size_t size, size_t nmemb, FILE *stream) {
    if (ptr == NULL || stream == NULL || size == 0U || nmemb == 0U) {
        return 0U;
    }
    if ((stream->flags & FILE_FLAG_WRITE) == 0U) {
        stream->flags |= FILE_FLAG_ERR;
        errno = EBADF;
        return 0U;
    }
    if (nmemb > SIZE_MAX / size) {
        stream->flags |= FILE_FLAG_ERR;
        errno = EOVERFLOW;
        return 0U;
    }

    size_t total = size * nmemb;
    const uint8_t *src = (const uint8_t *)ptr;

    if ((stream->flags & FILE_FLAG_NBF) != 0U) {
        if (write_all_fd(stream->fd, src, total) < 0) {
            stream->flags |= FILE_FLAG_ERR;
            return 0U;
        }
        return nmemb;
    }

    size_t written = 0U;
    while (written < total) {
        size_t chunk = total - written;
        size_t space = sizeof(stream->buf) - stream->buf_len;

        if (stream->buf_len == 0U && chunk >= sizeof(stream->buf)) {
            if (write_all_fd(stream->fd, src + written, chunk) < 0) {
                stream->flags |= FILE_FLAG_ERR;
                return written / size;
            }
            written += chunk;
            break;
        }

        size_t take = chunk < space ? chunk : space;
        memcpy(stream->buf + stream->buf_len, src + written, take);
        stream->buf_len += take;
        written += take;

        int has_nl = ((stream->flags & FILE_FLAG_LBF) != 0U) &&
                     (memchr(src + written - take, '\n', take) != NULL);
        if (stream->buf_len >= sizeof(stream->buf) || has_nl) {
            if (flush_one(stream) != 0) {
                return written / size;
            }
        }
    }
    return nmemb;
}

int fclose(FILE *stream) {
    if (stream == NULL) {
        errno = EINVAL;
        return EOF;
    }
    int frc = flush_one(stream);
    int crc = close(stream->fd);
    if ((stream->flags & FILE_FLAG_STATIC) == 0U) {
        memset(stream, 0, sizeof(*stream));
    }
    return (frc == 0 && crc == 0) ? 0 : EOF;
}

int fseek(FILE *stream, long offset, int whence) {
    if (stream == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (flush_one(stream) != 0) {
        return -1;
    }
    stream->has_ungetc = 0U;
    if (lseek(stream->fd, (off_t)offset, whence) == (off_t)-1) {
        return -1;
    }
    stream->flags &= ~FILE_FLAG_EOF;
    return 0;
}

long ftell(FILE *stream) {
    if (stream == NULL) {
        errno = EINVAL;
        return -1L;
    }
    if (flush_one(stream) != 0) {
        return -1L;
    }
    off_t pos = lseek(stream->fd, 0, SEEK_CUR);
    if (pos == (off_t)-1) {
        return -1L;
    }
    if (stream->has_ungetc && pos > 0) {
        --pos;
    }
    return (long)pos;
}

void rewind(FILE *stream) {
    if (stream == NULL) {
        return;
    }
    (void)fseek(stream, 0L, SEEK_SET);
    stream->flags &= ~(FILE_FLAG_ERR | FILE_FLAG_EOF);
}

int feof(FILE *stream) {
    return (stream != NULL && (stream->flags & FILE_FLAG_EOF) != 0U) ? 1 : 0;
}

int ferror(FILE *stream) {
    return (stream != NULL && (stream->flags & FILE_FLAG_ERR) != 0U) ? 1 : 0;
}

void clearerr(FILE *stream) {
    if (stream != NULL) {
        stream->flags &= ~(FILE_FLAG_ERR | FILE_FLAG_EOF);
    }
}

int fileno(FILE *stream) {
    if (stream == NULL) {
        errno = EBADF;
        return -1;
    }
    return stream->fd;
}

void perror(const char *s) {
    int err = errno;
    if (s != NULL && s[0] != '\0') {
        fprintf(stderr, "%s: %s\n", s, strerror(err));
    } else {
        fprintf(stderr, "%s\n", strerror(err));
    }
}

_Noreturn void __cairn_assert_fail(const char *expr, const char *file, int line, const char *func) {
    fprintf(stderr, "Assertion failed: %s (%s:%d in %s)\n", expr, file, line, func);
    abort();
}

/* -------------------------------------------------------------------------
 * Freestanding C11 printf/vsnprintf formatter (zero floating-point ops)
 * ------------------------------------------------------------------------- */

typedef struct {
    void (*emit)(void *ctx, char ch);
    void *ctx;
    size_t count;
} fmt_sink_t;

static void sink_putc(fmt_sink_t *sink, char ch) {
    sink->emit(sink->ctx, ch);
    sink->count++;
}

static void sink_pad(fmt_sink_t *sink, char ch, int n) {
    for (int i = 0; i < n; ++i) {
        sink_putc(sink, ch);
    }
}

static void sink_puts_n(fmt_sink_t *sink, const char *s, size_t n) {
    for (size_t i = 0; i < n; ++i) {
        sink_putc(sink, s[i]);
    }
}

enum {
    LEN_NONE = 0,
    LEN_HH,
    LEN_H,
    LEN_L,
    LEN_LL,
    LEN_Z,
    LEN_T,
    LEN_J
};

#define FMT_FLAG_LEFT  (1U << 0)
#define FMT_FLAG_PLUS  (1U << 1)
#define FMT_FLAG_SPACE (1U << 2)
#define FMT_FLAG_ALT   (1U << 3)
#define FMT_FLAG_ZERO  (1U << 4)

static void format_uint(fmt_sink_t *sink, unsigned long long val, unsigned base,
                        int uppercase, unsigned flags, int width, int prec,
                        char sign_char, const char *prefix) {
    const char *digits = uppercase ? "0123456789ABCDEF" : "0123456789abcdef";
    char rev[32];
    int n_digits = 0;

    if (val == 0ULL) {
        if (prec != 0) {
            rev[n_digits++] = '0';
        }
    } else {
        while (val > 0ULL && n_digits < (int)sizeof(rev)) {
            rev[n_digits++] = digits[val % base];
            val /= base;
        }
    }

    int zero_prec = (prec > n_digits) ? (prec - n_digits) : 0;
    size_t prefix_len = prefix != NULL ? strlen(prefix) : 0U;
    int sign_len = (sign_char != '\0') ? 1 : 0;
    int body_len = sign_len + (int)prefix_len + zero_prec + n_digits;
    int pad = (width > body_len) ? (width - body_len) : 0;

    /* Zero-pad only applies when neither '-' nor explicit precision is given. */
    int use_zero_pad = ((flags & FMT_FLAG_ZERO) != 0U) &&
                       ((flags & FMT_FLAG_LEFT) == 0U) &&
                       (prec < 0);

    if ((flags & FMT_FLAG_LEFT) == 0U && !use_zero_pad) {
        sink_pad(sink, ' ', pad);
    }

    if (sign_char != '\0') {
        sink_putc(sink, sign_char);
    }
    if (prefix_len > 0U) {
        sink_puts_n(sink, prefix, prefix_len);
    }

    if (use_zero_pad) {
        sink_pad(sink, '0', pad);
    }
    sink_pad(sink, '0', zero_prec);

    for (int i = n_digits - 1; i >= 0; --i) {
        sink_putc(sink, rev[i]);
    }

    if ((flags & FMT_FLAG_LEFT) != 0U) {
        sink_pad(sink, ' ', pad);
    }
}

static int format_core(fmt_sink_t *sink, const char *fmt, va_list ap_in) {
    va_list ap;
    va_copy(ap, ap_in);

    const char *p = fmt;
    while (*p != '\0') {
        if (*p != '%') {
            sink_putc(sink, *p++);
            continue;
        }
        ++p;
        if (*p == '\0') {
            break;
        }
        if (*p == '%') {
            sink_putc(sink, '%');
            ++p;
            continue;
        }

        /* Flags */
        unsigned flags = 0U;
        for (;;) {
            if (*p == '-')      flags |= FMT_FLAG_LEFT;
            else if (*p == '+') flags |= FMT_FLAG_PLUS;
            else if (*p == ' ') flags |= FMT_FLAG_SPACE;
            else if (*p == '#') flags |= FMT_FLAG_ALT;
            else if (*p == '0') flags |= FMT_FLAG_ZERO;
            else break;
            ++p;
        }

        /* Width */
        int width = 0;
        if (*p == '*') {
            width = va_arg(ap, int);
            if (width < 0) {
                flags |= FMT_FLAG_LEFT;
                width = -width;
            }
            ++p;
        } else {
            while (*p >= '0' && *p <= '9') {
                width = width * 10 + (*p - '0');
                ++p;
            }
        }

        /* Precision */
        int prec = -1;
        if (*p == '.') {
            ++p;
            if (*p == '*') {
                prec = va_arg(ap, int);
                if (prec < 0) {
                    prec = -1;
                }
                ++p;
            } else {
                prec = 0;
                while (*p >= '0' && *p <= '9') {
                    prec = prec * 10 + (*p - '0');
                    ++p;
                }
            }
        }

        /* Length modifier */
        int len_mod = LEN_NONE;
        if (*p == 'h') {
            ++p;
            if (*p == 'h') {
                len_mod = LEN_HH;
                ++p;
            } else {
                len_mod = LEN_H;
            }
        } else if (*p == 'l') {
            ++p;
            if (*p == 'l') {
                len_mod = LEN_LL;
                ++p;
            } else {
                len_mod = LEN_L;
            }
        } else if (*p == 'z') {
            len_mod = LEN_Z;
            ++p;
        } else if (*p == 't') {
            len_mod = LEN_T;
            ++p;
        } else if (*p == 'j') {
            len_mod = LEN_J;
            ++p;
        }

        char spec = *p;
        if (spec == '\0') {
            break;
        }
        ++p;

        switch (spec) {
            case 'd':
            case 'i': {
                long long sval;
                switch (len_mod) {
                    case LEN_HH: sval = (signed char)va_arg(ap, int); break;
                    case LEN_H:  sval = (short)va_arg(ap, int); break;
                    case LEN_L:  sval = va_arg(ap, long); break;
                    case LEN_LL: sval = va_arg(ap, long long); break;
                    case LEN_Z:  sval = (long long)va_arg(ap, ssize_t); break;
                    case LEN_T:  sval = (long long)va_arg(ap, ptrdiff_t); break;
                    case LEN_J:  sval = (long long)va_arg(ap, intmax_t); break;
                    default:     sval = va_arg(ap, int); break;
                }
                char sign_char = '\0';
                unsigned long long uval;
                if (sval < 0) {
                    sign_char = '-';
                    uval = (unsigned long long)(-(sval + 1LL)) + 1ULL;
                } else {
                    if ((flags & FMT_FLAG_PLUS) != 0U) sign_char = '+';
                    else if ((flags & FMT_FLAG_SPACE) != 0U) sign_char = ' ';
                    uval = (unsigned long long)sval;
                }
                format_uint(sink, uval, 10U, 0, flags, width, prec, sign_char, NULL);
                break;
            }
            case 'u':
            case 'o':
            case 'x':
            case 'X': {
                unsigned long long uval;
                switch (len_mod) {
                    case LEN_HH: uval = (unsigned char)va_arg(ap, unsigned int); break;
                    case LEN_H:  uval = (unsigned short)va_arg(ap, unsigned int); break;
                    case LEN_L:  uval = va_arg(ap, unsigned long); break;
                    case LEN_LL: uval = va_arg(ap, unsigned long long); break;
                    case LEN_Z:  uval = (unsigned long long)va_arg(ap, size_t); break;
                    case LEN_T:  uval = (unsigned long long)va_arg(ap, ptrdiff_t); break;
                    case LEN_J:  uval = (unsigned long long)va_arg(ap, uintmax_t); break;
                    default:     uval = va_arg(ap, unsigned int); break;
                }
                unsigned base = (spec == 'u') ? 10U : (spec == 'o') ? 8U : 16U;
                int upper = (spec == 'X');
                const char *prefix = NULL;
                if ((flags & FMT_FLAG_ALT) != 0U && uval != 0ULL) {
                    if (spec == 'x') prefix = "0x";
                    else if (spec == 'X') prefix = "0X";
                    else if (spec == 'o') prefix = "0";
                }
                format_uint(sink, uval, base, upper, flags, width, prec, '\0', prefix);
                break;
            }
            case 'p': {
                uintptr_t ptr_val = (uintptr_t)va_arg(ap, void *);
                format_uint(sink, (unsigned long long)ptr_val, 16U, 0, flags, width, prec, '\0', "0x");
                break;
            }
            case 'c': {
                char ch = (char)va_arg(ap, int);
                int pad = width > 1 ? width - 1 : 0;
                if ((flags & FMT_FLAG_LEFT) == 0U) {
                    sink_pad(sink, ' ', pad);
                }
                sink_putc(sink, ch);
                if ((flags & FMT_FLAG_LEFT) != 0U) {
                    sink_pad(sink, ' ', pad);
                }
                break;
            }
            case 's': {
                const char *s = va_arg(ap, const char *);
                if (s == NULL) {
                    s = "(null)";
                }
                size_t slen = (prec >= 0) ? strnlen(s, (size_t)prec) : strlen(s);
                int pad = (width > (int)slen) ? (width - (int)slen) : 0;
                if ((flags & FMT_FLAG_LEFT) == 0U) {
                    sink_pad(sink, ' ', pad);
                }
                sink_puts_n(sink, s, slen);
                if ((flags & FMT_FLAG_LEFT) != 0U) {
                    sink_pad(sink, ' ', pad);
                }
                break;
            }
            default:
                sink_putc(sink, '%');
                sink_putc(sink, spec);
                break;
        }
    }

    va_end(ap);
    return (int)sink->count;
}

/* Buffer sink for vsnprintf / vsprintf */
typedef struct {
    char  *dst;
    size_t cap;
    size_t pos;
} str_ctx_t;

static void str_emit(void *ctx, char ch) {
    str_ctx_t *sc = (str_ctx_t *)ctx;
    if (sc->dst != NULL && sc->cap > 0U && sc->pos + 1U < sc->cap) {
        sc->dst[sc->pos] = ch;
    }
    sc->pos++;
}

int vsnprintf(char *str, size_t size, const char *fmt, va_list ap) {
    str_ctx_t ctx = { .dst = str, .cap = size, .pos = 0U };
    fmt_sink_t sink = { .emit = str_emit, .ctx = &ctx, .count = 0U };
    int rc = format_core(&sink, fmt, ap);
    if (str != NULL && size > 0U) {
        size_t nul_pos = ctx.pos < size ? ctx.pos : (size - 1U);
        str[nul_pos] = '\0';
    }
    return rc;
}

int snprintf(char *str, size_t size, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int rc = vsnprintf(str, size, fmt, ap);
    va_end(ap);
    return rc;
}

int vsprintf(char *str, const char *fmt, va_list ap) {
    return vsnprintf(str, SIZE_MAX, fmt, ap);
}

int sprintf(char *str, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int rc = vsnprintf(str, SIZE_MAX, fmt, ap);
    va_end(ap);
    return rc;
}

/* FILE* sink for vfprintf / vprintf */
static void file_emit(void *ctx, char ch) {
    FILE *f = (FILE *)ctx;
    (void)fputc((unsigned char)ch, f);
}

int vfprintf(FILE *stream, const char *fmt, va_list ap) {
    if (stream == NULL) {
        errno = EBADF;
        return -1;
    }
    fmt_sink_t sink = { .emit = file_emit, .ctx = stream, .count = 0U };
    int rc = format_core(&sink, fmt, ap);
    return ferror(stream) ? -1 : rc;
}

int fprintf(FILE *stream, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int rc = vfprintf(stream, fmt, ap);
    va_end(ap);
    return rc;
}

int vprintf(const char *fmt, va_list ap) {
    return vfprintf(stdout, fmt, ap);
}

int printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int rc = vfprintf(stdout, fmt, ap);
    va_end(ap);
    return rc;
}
