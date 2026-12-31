#include <assert.h>
#include <ctype.h>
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
#define FILE_FLAG_RBUF   (1U << 8)
#define FILE_FLAG_WBUF   (1U << 9)

#define CAIRN_LIBC_MAX_FILES 32

struct __cairn_file {
    int           fd;
    uint32_t      flags;
    uint8_t       buf[BUFSIZ];
    size_t        buf_len;
    size_t        buf_pos;
    unsigned char ungetc_buf[2];
    uint8_t       ungetc_len;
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

static void discard_read_buf(FILE *stream) {
    if ((stream->flags & FILE_FLAG_RBUF) == 0U) {
        return;
    }
    if (stream->buf_pos < stream->buf_len) {
        off_t unread = (off_t)(stream->buf_len - stream->buf_pos);
        (void)lseek(stream->fd, -unread, SEEK_CUR);
    }
    stream->buf_pos = 0U;
    stream->buf_len = 0U;
    stream->flags &= ~FILE_FLAG_RBUF;
}

static int flush_one(FILE *stream) {
    if (stream == NULL) {
        return 0;
    }
    if ((stream->flags & FILE_FLAG_WBUF) != 0U) {
        if (stream->buf_len > 0U) {
            if (write_all_fd(stream->fd, stream->buf, stream->buf_len) < 0) {
                stream->flags |= FILE_FLAG_ERR;
                return EOF;
            }
            stream->buf_len = 0U;
        }
        stream->flags &= ~FILE_FLAG_WBUF;
    } else if ((stream->flags & FILE_FLAG_RBUF) != 0U) {
        discard_read_buf(stream);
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
    if ((stream->flags & FILE_FLAG_RBUF) != 0U) {
        discard_read_buf(stream);
        stream->ungetc_len = 0U;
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
    stream->flags |= FILE_FLAG_WBUF;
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

static int refill_read_buf(FILE *stream) {
    ssize_t n = read(stream->fd, stream->buf, sizeof(stream->buf));
    if (n > 0) {
        stream->flags |= FILE_FLAG_RBUF;
        stream->buf_pos = 0U;
        stream->buf_len = (size_t)n;
        return 1;
    }
    stream->flags &= ~FILE_FLAG_RBUF;
    stream->buf_pos = 0U;
    stream->buf_len = 0U;
    if (n == 0) {
        stream->flags |= FILE_FLAG_EOF;
    } else {
        stream->flags |= FILE_FLAG_ERR;
    }
    return 0;
}

int fgetc(FILE *stream) {
    if (stream == NULL || (stream->flags & FILE_FLAG_READ) == 0U) {
        errno = EBADF;
        return EOF;
    }
    if (stream->ungetc_len > 0U) {
        stream->flags &= ~FILE_FLAG_EOF;
        return (int)stream->ungetc_buf[--stream->ungetc_len];
    }
    if ((stream->flags & FILE_FLAG_WBUF) != 0U) {
        if (flush_one(stream) != 0) {
            return EOF;
        }
    }

    if ((stream->flags & FILE_FLAG_NBF) != 0U) {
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

    if ((stream->flags & FILE_FLAG_RBUF) != 0U && stream->buf_pos < stream->buf_len) {
        return (int)stream->buf[stream->buf_pos++];
    }

    if (!refill_read_buf(stream)) {
        return EOF;
    }
    return (int)stream->buf[stream->buf_pos++];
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
        if (stream->ungetc_len == 0U &&
            (stream->flags & FILE_FLAG_RBUF) != 0U &&
            stream->buf_pos < stream->buf_len) {
            size_t avail = stream->buf_len - stream->buf_pos;
            size_t need = (size_t)(size - 1 - i);
            size_t take = avail < need ? avail : need;
            const uint8_t *src = stream->buf + stream->buf_pos;
            const uint8_t *nl = (const uint8_t *)memchr(src, '\n', take);
            if (nl != NULL) {
                size_t line_len = (size_t)(nl - src) + 1U;
                memcpy(s + i, src, line_len);
                stream->buf_pos += line_len;
                i += (int)line_len;
                break;
            }
            memcpy(s + i, src, take);
            stream->buf_pos += take;
            i += (int)take;
            continue;
        }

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
    if (c == EOF || stream == NULL || stream->ungetc_len >= 2U) {
        return EOF;
    }
    unsigned char ch = (unsigned char)c;
    stream->ungetc_buf[stream->ungetc_len++] = ch;
    stream->flags &= ~FILE_FLAG_EOF;
    return (int)ch;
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

FILE *fdopen(int fd, const char *mode) {
    if (fd < 0 || mode == NULL || mode[0] == '\0') {
        errno = EINVAL;
        return NULL;
    }
    uint32_t fflags = FILE_FLAG_INUSE;
    int plus = (strchr(mode, '+') != NULL);
    switch (mode[0]) {
        case 'r':
            fflags |= FILE_FLAG_READ | (plus ? FILE_FLAG_WRITE : 0U);
            break;
        case 'w':
        case 'a':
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
    memset(slot, 0, sizeof(*slot));
    slot->fd = fd;
    slot->flags = fflags;
    return slot;
}

int setvbuf(FILE *stream, char *buf, int mode, size_t size) {
    (void)buf;
    (void)size;
    if (stream == NULL) {
        errno = EBADF;
        return -1;
    }
    stream->flags &= ~(FILE_FLAG_LBF | FILE_FLAG_NBF);
    if (mode == _IOLBF) {
        stream->flags |= FILE_FLAG_LBF;
    } else if (mode == _IONBF) {
        stream->flags |= FILE_FLAG_NBF;
    } else if (mode != _IOFBF) {
        errno = EINVAL;
        return -1;
    }
    return 0;
}

void setbuf(FILE *stream, char *buf) {
    (void)setvbuf(stream, buf, buf != NULL ? _IOFBF : _IONBF, BUFSIZ);
}

int remove(const char *pathname) {
    return unlink(pathname);
}

int rename(const char *oldpath, const char *newpath) {
    if (oldpath == NULL || newpath == NULL) {
        errno = EINVAL;
        return -1;
    }
    if (__cairn_libc_same_path(oldpath, newpath)) {
        int probe = open(oldpath, O_RDONLY, 0);
        if (probe < 0) {
            return -1;
        }
        (void)close(probe);
        return 0;
    }
    int src = open(oldpath, O_RDONLY, 0);
    if (src < 0) {
        return -1;
    }
    int dst = open(newpath, O_WRONLY | O_CREAT | O_TRUNC, 0644);
    if (dst < 0) {
        (void)close(src);
        return -1;
    }
    uint8_t copy_buf[1024];
    int failed = 0;
    for (;;) {
        ssize_t n = read(src, copy_buf, sizeof(copy_buf));
        if (n < 0) {
            failed = 1;
            break;
        }
        if (n == 0) {
            break;
        }
        if (write_all_fd(dst, copy_buf, (size_t)n) < 0) {
            failed = 1;
            break;
        }
    }
    (void)close(src);
    if (close(dst) < 0 || failed) {
        return -1;
    }
    (void)unlink(oldpath);
    return 0;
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
    if ((stream->flags & FILE_FLAG_WBUF) != 0U) {
        if (flush_one(stream) != 0) {
            return 0U;
        }
    }

    size_t total = size * nmemb;
    uint8_t *dst = (uint8_t *)ptr;
    size_t got = 0U;

    while (stream->ungetc_len > 0U && got < total) {
        dst[got++] = (uint8_t)stream->ungetc_buf[--stream->ungetc_len];
    }

    if ((stream->flags & FILE_FLAG_RBUF) != 0U && stream->buf_pos < stream->buf_len && got < total) {
        size_t avail = stream->buf_len - stream->buf_pos;
        size_t need = total - got;
        size_t take = avail < need ? avail : need;
        memcpy(dst + got, stream->buf + stream->buf_pos, take);
        stream->buf_pos += take;
        got += take;
        if (stream->buf_pos >= stream->buf_len) {
            stream->buf_pos = 0U;
            stream->buf_len = 0U;
            stream->flags &= ~FILE_FLAG_RBUF;
        }
    }

    while (got < total) {
        size_t rem = total - got;
        if ((stream->flags & FILE_FLAG_NBF) == 0U && rem < sizeof(stream->buf)) {
            if (!refill_read_buf(stream)) {
                break;
            }
            size_t take = stream->buf_len < rem ? stream->buf_len : rem;
            memcpy(dst + got, stream->buf, take);
            stream->buf_pos = take;
            got += take;
            continue;
        }
        ssize_t n = read(stream->fd, dst + got, rem);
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
    if ((stream->flags & FILE_FLAG_RBUF) != 0U) {
        discard_read_buf(stream);
        stream->ungetc_len = 0U;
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
        stream->flags |= FILE_FLAG_WBUF;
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
    stream->ungetc_len = 0U;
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
    if ((stream->flags & FILE_FLAG_WBUF) != 0U) {
        if (flush_one(stream) != 0) {
            return -1L;
        }
    }
    off_t pos = lseek(stream->fd, 0, SEEK_CUR);
    if (pos == (off_t)-1) {
        return -1L;
    }
    if ((stream->flags & FILE_FLAG_RBUF) != 0U && stream->buf_pos < stream->buf_len) {
        pos -= (off_t)(stream->buf_len - stream->buf_pos);
    }
    if (stream->ungetc_len > 0U) {
        off_t push = (off_t)stream->ungetc_len;
        pos = (pos >= push) ? (pos - push) : 0;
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
 * Freestanding C11 printf/vsnprintf formatter (integers + IEEE-754 double)
 * ------------------------------------------------------------------------- */

typedef struct {
    void (*emit)(void *ctx, char ch);
    void *ctx;
    char *dst;
    size_t cap;
    size_t count;
} fmt_sink_t;

static inline void sink_putc(fmt_sink_t *sink, char ch) {
    if (sink->emit == NULL) {
        if (sink->dst != NULL && sink->cap > 0U && sink->count + 1U < sink->cap) {
            sink->dst[sink->count] = ch;
        }
        sink->count++;
        return;
    }
    sink->emit(sink->ctx, ch);
    sink->count++;
}

static inline void sink_pad(fmt_sink_t *sink, char ch, int n) {
    if (n <= 0) {
        return;
    }
    if (sink->emit == NULL) {
        size_t un = (size_t)n;
        if (sink->dst != NULL && sink->cap > 0U && sink->count + 1U < sink->cap) {
            size_t avail = (sink->cap - 1U) - sink->count;
            size_t take = un < avail ? un : avail;
            memset(sink->dst + sink->count, (unsigned char)ch, take);
        }
        sink->count += un;
        return;
    }
    for (int i = 0; i < n; ++i) {
        sink->emit(sink->ctx, ch);
        sink->count++;
    }
}

static inline void sink_puts_n(fmt_sink_t *sink, const char *s, size_t n) {
    if (n == 0U) {
        return;
    }
    if (sink->emit == NULL) {
        if (sink->dst != NULL && sink->cap > 0U && sink->count + 1U < sink->cap) {
            size_t avail = (sink->cap - 1U) - sink->count;
            size_t take = n < avail ? n : avail;
            memcpy(sink->dst + sink->count, s, take);
        }
        sink->count += n;
        return;
    }
    for (size_t i = 0; i < n; ++i) {
        sink->emit(sink->ctx, s[i]);
        sink->count++;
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
    } else if (base == 10U) {
        while (val > 0ULL && n_digits < (int)sizeof(rev)) {
            unsigned long long q = val / 10ULL;
            rev[n_digits++] = (char)('0' + (val - q * 10ULL));
            val = q;
        }
    } else if (base == 16U) {
        while (val > 0ULL && n_digits < (int)sizeof(rev)) {
            rev[n_digits++] = digits[val & 15ULL];
            val >>= 4;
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

/*
 * Format an IEEE-754 `double` for `%f`, `%F`, `%e`, `%E`, `%g`, `%G` without libm.
 * Handles NaN, +/-Inf, -0.0, subnormals, full 10^-324..10^+308 range, precision,
 * width, left/zero/sign/space/alt flags, and round-half-to-even rounding.
 */
CAIRN_FP_TARGET
static void format_float(fmt_sink_t *sink, double val, char spec,
                         unsigned flags, int width, int prec) {
    static const double k_pow10_pos[9] = {
        1e256, 1e128, 1e64, 1e32, 1e16, 1e8, 1e4, 1e2, 1e1
    };
    static const int k_pow10_exp[9] = {
        256, 128, 64, 32, 16, 8, 4, 2, 1
    };

    uint64_t bits = 0ULL;
    memcpy(&bits, &val, sizeof(bits));
    int neg = (int)((bits >> 63) & 1ULL);
    uint32_t exp_bits = (uint32_t)((bits >> 52) & 0x7FFU);
    uint64_t mant_bits = bits & 0x000FFFFFFFFFFFFFULL;
    int upper = (spec == 'F' || spec == 'E' || spec == 'G');

    char sign_char = '\0';
    if (neg) {
        sign_char = '-';
    } else if ((flags & FMT_FLAG_PLUS) != 0U) {
        sign_char = '+';
    } else if ((flags & FMT_FLAG_SPACE) != 0U) {
        sign_char = ' ';
    }

    /* NaN and Infinity: space-padded (never zero-padded). */
    if (exp_bits == 0x7FFU) {
        const char *word = (mant_bits != 0ULL)
            ? (upper ? "NAN" : "nan")
            : (upper ? "INF" : "inf");
        int sign_len = (sign_char != '\0') ? 1 : 0;
        int total_len = sign_len + 3;
        int pad = (width > total_len) ? (width - total_len) : 0;
        if ((flags & FMT_FLAG_LEFT) == 0U) {
            sink_pad(sink, ' ', pad);
        }
        if (sign_char != '\0') {
            sink_putc(sink, sign_char);
        }
        sink_puts_n(sink, word, 3U);
        if ((flags & FMT_FLAG_LEFT) != 0U) {
            sink_pad(sink, ' ', pad);
        }
        return;
    }

    if (prec < 0) {
        prec = 6;
    }
    if (prec > 128) {
        prec = 128;
    }

    /* Magnitude with sign bit cleared (preserves -0.0 sign_char above). */
    uint64_t abs_bits = bits & ~(1ULL << 63);
    double mag = 0.0;
    memcpy(&mag, &abs_bits, sizeof(mag));

    int is_zero = (abs_bits == 0ULL);
    int dec_exp = 0;
    uint8_t digits[20];
    memset(digits, 0, sizeof(digits));
    int has_extra_nonzero = 0;

    if (!is_zero) {
        double m = mag;
        if (m >= 10.0) {
            for (int i = 0; i < 9; ++i) {
                if (m >= k_pow10_pos[i]) {
                    m /= k_pow10_pos[i];
                    dec_exp += k_pow10_exp[i];
                }
            }
        } else if (m < 1.0) {
            for (int i = 0; i < 9; ++i) {
                if (m * k_pow10_pos[i] < 10.0) {
                    m *= k_pow10_pos[i];
                    dec_exp -= k_pow10_exp[i];
                }
            }
        }
        while (m >= 10.0) {
            m /= 10.0;
            dec_exp += 1;
        }
        while (m < 1.0 && m > 0.0) {
            m *= 10.0;
            dec_exp -= 1;
        }

        /* Extract 18 significant decimal digits in two exact integer chunks. */
        double scaled = m * 1e8;
        uint32_t hi = (uint32_t)scaled;
        double rem = (scaled - (double)hi) * 1e9;
        uint32_t lo = (uint32_t)rem;
        double frac = rem - (double)lo;
        if (lo >= 1000000000U) {
            lo -= 1000000000U;
            hi += 1U;
        }
        if (hi >= 1000000000U) {
            hi /= 10U;
            dec_exp += 1;
        }
        for (int i = 8; i >= 0; --i) {
            digits[i] = (uint8_t)(hi % 10U);
            hi /= 10U;
        }
        for (int i = 17; i >= 9; --i) {
            digits[i] = (uint8_t)(lo % 10U);
            lo /= 10U;
        }
        if (frac > 0.0) {
            has_extra_nonzero = 1;
        }
    }

    int is_g = (spec == 'g' || spec == 'G');
    int is_e = (spec == 'e' || spec == 'E');
    int g_prec = is_g ? (prec == 0 ? 1 : prec) : prec;

    /* Determine how many significant digits to round to. */
    int sig_digits;
    if (is_e) {
        sig_digits = prec + 1;
    } else if (is_g) {
        sig_digits = g_prec;
    } else {
        /* %f / %F */
        if (is_zero) {
            sig_digits = 0;
        } else {
            sig_digits = dec_exp + 1 + prec;
        }
    }

    /* Perform round-half-to-even on `digits[0..18]` when rounding within 18 digits. */
    if (!is_zero) {
        if (sig_digits == 0) {
            /* Value is around 0.5 * 10^(-prec): check if it rounds up to 1 * 10^(-prec). */
            int round_up = 0;
            if (digits[0] > 5U) {
                round_up = 1;
            } else if (digits[0] == 5U) {
                int tail_nz = has_extra_nonzero;
                for (int i = 1; i < 18; ++i) {
                    if (digits[i] != 0U) {
                        tail_nz = 1;
                        break;
                    }
                }
                if (tail_nz) {
                    round_up = 1;
                }
            }
            memset(digits, 0, sizeof(digits));
            if (round_up) {
                digits[0] = 1U;
                dec_exp += 1;
                sig_digits = 1;
            } else {
                is_zero = 1;
                dec_exp = 0;
            }
        } else if (sig_digits < 0) {
            memset(digits, 0, sizeof(digits));
            is_zero = 1;
            dec_exp = 0;
        } else if (sig_digits < 18) {
            uint8_t next_d = digits[sig_digits];
            int round_up = 0;
            if (next_d > 5U) {
                round_up = 1;
            } else if (next_d == 5U) {
                int tail_nz = has_extra_nonzero;
                for (int i = sig_digits + 1; i < 18; ++i) {
                    if (digits[i] != 0U) {
                        tail_nz = 1;
                        break;
                    }
                }
                if (tail_nz || ((digits[sig_digits - 1] & 1U) != 0U)) {
                    round_up = 1;
                }
            }
            for (int i = sig_digits; i < 18; ++i) {
                digits[i] = 0U;
            }
            if (round_up) {
                int carry = 1;
                for (int i = sig_digits - 1; i >= 0 && carry; --i) {
                    unsigned sum = (unsigned)digits[i] + 1U;
                    if (sum >= 10U) {
                        digits[i] = 0U;
                    } else {
                        digits[i] = (uint8_t)sum;
                        carry = 0;
                    }
                }
                if (carry) {
                    digits[0] = 1U;
                    for (int i = 1; i < 18; ++i) {
                        digits[i] = 0U;
                    }
                    dec_exp += 1;
                }
            }
        }
    }

    /* Choose effective mode (`e` vs `f`) and precision after rounding. */
    int use_exp = is_e;
    int eff_prec = prec;
    int trim_zeros = 0;
    if (is_g) {
        if (!is_zero && (dec_exp < -4 || dec_exp >= g_prec)) {
            use_exp = 1;
            eff_prec = g_prec - 1;
        } else {
            use_exp = 0;
            eff_prec = is_zero ? (g_prec - 1) : (g_prec - 1 - dec_exp);
            if (eff_prec < 0) {
                eff_prec = 0;
            }
        }
        trim_zeros = ((flags & FMT_FLAG_ALT) == 0U);
    }

    /* Build formatted body (without sign or padding) into stack buffer. */
    char body[512];
    size_t blen = 0U;

    if (use_exp) {
        body[blen++] = (char)('0' + digits[0]);
        int frac_len = eff_prec;
        if (trim_zeros) {
            while (frac_len > 0) {
                uint8_t d = (frac_len < 18) ? digits[frac_len] : 0U;
                if (d != 0U) {
                    break;
                }
                --frac_len;
            }
        }
        if (frac_len > 0 || (flags & FMT_FLAG_ALT) != 0U) {
            body[blen++] = '.';
            for (int i = 0; i < frac_len && blen + 16U < sizeof(body); ++i) {
                uint8_t d = (i + 1 < 18) ? digits[i + 1] : 0U;
                body[blen++] = (char)('0' + d);
            }
        }
        body[blen++] = upper ? 'E' : 'e';
        int e = is_zero ? 0 : dec_exp;
        if (e < 0) {
            body[blen++] = '-';
            e = -e;
        } else {
            body[blen++] = '+';
        }
        if (e >= 100) {
            body[blen++] = (char)('0' + (e / 100));
            body[blen++] = (char)('0' + ((e / 10) % 10));
            body[blen++] = (char)('0' + (e % 10));
        } else {
            body[blen++] = (char)('0' + (e / 10));
            body[blen++] = (char)('0' + (e % 10));
        }
    } else {
        /* Fixed-point `%f` / `%F` (or `%g` in fixed range). */
        if (is_zero) {
            body[blen++] = '0';
            int frac_len = trim_zeros ? 0 : eff_prec;
            if (frac_len > 0 || (flags & FMT_FLAG_ALT) != 0U) {
                body[blen++] = '.';
                for (int i = 0; i < frac_len && blen + 2U < sizeof(body); ++i) {
                    body[blen++] = '0';
                }
            }
        } else if (dec_exp >= 0) {
            int int_digits = dec_exp + 1;
            for (int i = 0; i < int_digits && blen + 2U < sizeof(body); ++i) {
                uint8_t d = (i < 18) ? digits[i] : 0U;
                body[blen++] = (char)('0' + d);
            }
            int frac_len = eff_prec;
            if (trim_zeros) {
                while (frac_len > 0) {
                    int idx = int_digits + frac_len - 1;
                    uint8_t d = (idx < 18) ? digits[idx] : 0U;
                    if (d != 0U) {
                        break;
                    }
                    --frac_len;
                }
            }
            if (frac_len > 0 || (flags & FMT_FLAG_ALT) != 0U) {
                if (blen + 2U < sizeof(body)) {
                    body[blen++] = '.';
                }
                for (int i = 0; i < frac_len && blen + 2U < sizeof(body); ++i) {
                    int idx = int_digits + i;
                    uint8_t d = (idx < 18) ? digits[idx] : 0U;
                    body[blen++] = (char)('0' + d);
                }
            }
        } else {
            /* 0 < mag < 1: `dec_exp < 0` */
            body[blen++] = '0';
            int lead_zeros = -dec_exp - 1;
            int frac_len = eff_prec;
            if (trim_zeros) {
                while (frac_len > 0) {
                    int d_idx = frac_len - 1 - lead_zeros;
                    uint8_t d = (d_idx >= 0 && d_idx < 18) ? digits[d_idx] : 0U;
                    if (d != 0U) {
                        break;
                    }
                    --frac_len;
                }
            }
            if (frac_len > 0 || (flags & FMT_FLAG_ALT) != 0U) {
                if (blen + 2U < sizeof(body)) {
                    body[blen++] = '.';
                }
                for (int i = 0; i < frac_len && blen + 2U < sizeof(body); ++i) {
                    int d_idx = i - lead_zeros;
                    uint8_t d = (d_idx >= 0 && d_idx < 18) ? digits[d_idx] : 0U;
                    body[blen++] = (char)('0' + d);
                }
            }
        }
    }

    int sign_len = (sign_char != '\0') ? 1 : 0;
    int total_len = sign_len + (int)blen;
    int pad = (width > total_len) ? (width - total_len) : 0;
    int use_zero_pad = ((flags & FMT_FLAG_ZERO) != 0U) && ((flags & FMT_FLAG_LEFT) == 0U);

    if ((flags & FMT_FLAG_LEFT) == 0U && !use_zero_pad) {
        sink_pad(sink, ' ', pad);
    }
    if (sign_char != '\0') {
        sink_putc(sink, sign_char);
    }
    if (use_zero_pad) {
        sink_pad(sink, '0', pad);
    }
    sink_puts_n(sink, body, blen);
    if ((flags & FMT_FLAG_LEFT) != 0U) {
        sink_pad(sink, ' ', pad);
    }
}

CAIRN_FP_TARGET
static int format_core(fmt_sink_t *sink, const char *fmt, va_list ap_in) {
    va_list ap;
    va_copy(ap, ap_in);

    const char *p = fmt;
    while (*p != '\0') {
        if (*p != '%') {
            const char *start = p;
            do {
                ++p;
            } while (*p != '\0' && *p != '%');
            sink_puts_n(sink, start, (size_t)(p - start));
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
        } else if (*p == 'L') {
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
            case 'f':
            case 'F':
            case 'e':
            case 'E':
            case 'g':
            case 'G': {
                double dval = va_arg(ap, double);
                format_float(sink, dval, spec, flags, width, prec);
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

CAIRN_FP_TARGET
int vsnprintf(char *str, size_t size, const char *fmt, va_list ap) {
    fmt_sink_t sink = { .emit = NULL, .ctx = NULL, .dst = str, .cap = size, .count = 0U };
    int rc = format_core(&sink, fmt, ap);
    if (str != NULL && size > 0U) {
        size_t nul_pos = sink.count < size ? sink.count : (size - 1U);
        str[nul_pos] = '\0';
    }
    return rc;
}

CAIRN_FP_TARGET
int snprintf(char *str, size_t size, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int rc = vsnprintf(str, size, fmt, ap);
    va_end(ap);
    return rc;
}

CAIRN_FP_TARGET
int vsprintf(char *str, const char *fmt, va_list ap) {
    return vsnprintf(str, SIZE_MAX, fmt, ap);
}

CAIRN_FP_TARGET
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

CAIRN_FP_TARGET
int vfprintf(FILE *stream, const char *fmt, va_list ap) {
    if (stream == NULL) {
        errno = EBADF;
        return -1;
    }
    fmt_sink_t sink = { .emit = file_emit, .ctx = stream, .dst = NULL, .cap = 0U, .count = 0U };
    int rc = format_core(&sink, fmt, ap);
    return ferror(stream) ? -1 : rc;
}

CAIRN_FP_TARGET
int fprintf(FILE *stream, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int rc = vfprintf(stream, fmt, ap);
    va_end(ap);
    return rc;
}

CAIRN_FP_TARGET
int vprintf(const char *fmt, va_list ap) {
    return vfprintf(stdout, fmt, ap);
}

CAIRN_FP_TARGET
int printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int rc = vfprintf(stdout, fmt, ap);
    va_end(ap);
    return rc;
}

/* -------------------------------------------------------------------------
 * vsscanf / sscanf / fscanf
 * ------------------------------------------------------------------------- */

typedef struct {
    int  (*getc_fn)(void *ctx);
    void (*ungetc_fn)(void *ctx, int c);
    void  *ctx;
    size_t consumed;
} scan_src_t;

static int scan_peek(scan_src_t *src) {
    int c = src->getc_fn(src->ctx);
    if (c != EOF) {
        src->ungetc_fn(src->ctx, c);
    }
    return c;
}

static int scan_next(scan_src_t *src) {
    int c = src->getc_fn(src->ctx);
    if (c != EOF) {
        src->consumed++;
    }
    return c;
}

static void scan_push(scan_src_t *src, int c) {
    if (c != EOF) {
        src->ungetc_fn(src->ctx, c);
        if (src->consumed > 0U) {
            src->consumed--;
        }
    }
}

static int hex_val(int c) {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

static int scan_core(scan_src_t *src, const char *fmt, va_list ap) {
    int assigned = 0;
    int input_seen = 0;

    while (*fmt != '\0') {
        if (isspace((unsigned char)*fmt)) {
            while (isspace((unsigned char)*fmt)) {
                ++fmt;
            }
            for (;;) {
                int c = scan_next(src);
                if (c == EOF) {
                    break;
                }
                input_seen = 1;
                if (!isspace(c)) {
                    scan_push(src, c);
                    break;
                }
            }
            continue;
        }

        if (*fmt != '%') {
            int c = scan_next(src);
            if (c == EOF) {
                return (assigned == 0 && !input_seen) ? EOF : assigned;
            }
            input_seen = 1;
            if (c != (unsigned char)*fmt) {
                scan_push(src, c);
                return assigned;
            }
            ++fmt;
            continue;
        }

        ++fmt; /* skip '%' */
        if (*fmt == '%') {
            int c = scan_next(src);
            if (c == EOF) {
                return (assigned == 0 && !input_seen) ? EOF : assigned;
            }
            input_seen = 1;
            if (c != '%') {
                scan_push(src, c);
                return assigned;
            }
            ++fmt;
            continue;
        }

        int suppress = 0;
        if (*fmt == '*') {
            suppress = 1;
            ++fmt;
        }

        size_t width = 0U;
        while (*fmt >= '0' && *fmt <= '9') {
            width = width * 10U + (size_t)(*fmt - '0');
            ++fmt;
        }

        int len_mod = 0; /* -2=hh, -1=h, 0=int, 1=l, 2=ll */
        if (*fmt == 'h') {
            len_mod = -1;
            ++fmt;
            if (*fmt == 'h') {
                len_mod = -2;
                ++fmt;
            }
        } else if (*fmt == 'l') {
            len_mod = 1;
            ++fmt;
            if (*fmt == 'l') {
                len_mod = 2;
                ++fmt;
            }
        }

        char spec = *fmt;
        if (spec == '\0') {
            break;
        }
        ++fmt;

        if (spec == 'n') {
            if (!suppress) {
                if (len_mod == -2) {
                    signed char *out = va_arg(ap, signed char *);
                    if (out != NULL) {
                        *out = (signed char)src->consumed;
                    }
                } else if (len_mod == -1) {
                    short *out = va_arg(ap, short *);
                    if (out != NULL) {
                        *out = (short)src->consumed;
                    }
                } else if (len_mod == 1) {
                    long *out = va_arg(ap, long *);
                    if (out != NULL) {
                        *out = (long)src->consumed;
                    }
                } else if (len_mod == 2) {
                    long long *out = va_arg(ap, long long *);
                    if (out != NULL) {
                        *out = (long long)src->consumed;
                    }
                } else {
                    int *out = va_arg(ap, int *);
                    if (out != NULL) {
                        *out = (int)src->consumed;
                    }
                }
            }
            continue;
        }

        /* All specifiers except %c and %[ skip leading whitespace. */
        if (spec != 'c' && spec != '[') {
            for (;;) {
                int c = scan_next(src);
                if (c == EOF) {
                    return (assigned == 0 && !input_seen) ? EOF : assigned;
                }
                input_seen = 1;
                if (!isspace(c)) {
                    scan_push(src, c);
                    break;
                }
            }
        }

        if (spec == 'c') {
            size_t count = width > 0U ? width : 1U;
            char *dst = suppress ? NULL : va_arg(ap, char *);
            size_t got = 0U;
            while (got < count) {
                int c = scan_next(src);
                if (c == EOF) {
                    break;
                }
                input_seen = 1;
                if (dst != NULL) {
                    dst[got] = (char)c;
                }
                ++got;
            }
            if (got < count) {
                return (assigned == 0 && !input_seen) ? EOF : assigned;
            }
            if (!suppress) {
                ++assigned;
            }
            continue;
        }

        if (spec == 's') {
            char *dst = suppress ? NULL : va_arg(ap, char *);
            size_t max_w = width > 0U ? width : SIZE_MAX;
            size_t got = 0U;
            while (got < max_w) {
                int c = scan_next(src);
                if (c == EOF) {
                    break;
                }
                input_seen = 1;
                if (isspace(c)) {
                    scan_push(src, c);
                    break;
                }
                if (dst != NULL) {
                    dst[got] = (char)c;
                }
                ++got;
            }
            if (got == 0U) {
                return assigned;
            }
            if (dst != NULL) {
                dst[got] = '\0';
            }
            if (!suppress) {
                ++assigned;
            }
            continue;
        }

        if (spec == '[') {
            uint8_t set[256];
            memset(set, 0, sizeof(set));
            int invert = 0;
            if (*fmt == '^') {
                invert = 1;
                ++fmt;
            }
            if (*fmt == ']') {
                set[(unsigned char)']'] = 1U;
                ++fmt;
            }
            while (*fmt != '\0' && *fmt != ']') {
                unsigned char ch = (unsigned char)*fmt++;
                if (*fmt == '-' && fmt[1] != '\0' && fmt[1] != ']') {
                    ++fmt;
                    unsigned char end = (unsigned char)*fmt++;
                    for (unsigned int k = ch; k <= end; ++k) {
                        set[k] = 1U;
                    }
                } else {
                    set[ch] = 1U;
                }
            }
            if (*fmt == ']') {
                ++fmt;
            }
            char *dst = suppress ? NULL : va_arg(ap, char *);
            size_t max_w = width > 0U ? width : SIZE_MAX;
            size_t got = 0U;
            while (got < max_w) {
                int c = scan_next(src);
                if (c == EOF) {
                    break;
                }
                input_seen = 1;
                int in_set = (int)set[(unsigned char)c];
                if (invert ? in_set : !in_set) {
                    scan_push(src, c);
                    break;
                }
                if (dst != NULL) {
                    dst[got] = (char)c;
                }
                ++got;
            }
            if (got == 0U) {
                return (assigned == 0 && !input_seen) ? EOF : assigned;
            }
            if (dst != NULL) {
                dst[got] = '\0';
            }
            if (!suppress) {
                ++assigned;
            }
            continue;
        }

        if (spec == 'd' || spec == 'i' || spec == 'u' || spec == 'o' ||
            spec == 'x' || spec == 'X' || spec == 'p') {
            int is_signed = (spec == 'd' || spec == 'i');
            int base = 10;
            if (spec == 'i') base = 0;
            else if (spec == 'o') base = 8;
            else if (spec == 'x' || spec == 'X' || spec == 'p') base = 16;

            size_t max_w = width > 0U ? width : SIZE_MAX;
            size_t used = 0U;
            int neg = 0;
            int c = scan_peek(src);
            if (c == EOF) {
                return (assigned == 0 && !input_seen) ? EOF : assigned;
            }
            if (used < max_w && (c == '-' || c == '+')) {
                (void)scan_next(src);
                ++used;
                neg = (c == '-');
            }

            if (base == 0 || base == 16) {
                int c0 = (used < max_w) ? scan_next(src) : EOF;
                if (c0 == '0') {
                    ++used;
                    int c1 = (used < max_w) ? scan_next(src) : EOF;
                    if (c1 == 'x' || c1 == 'X') {
                        ++used;
                        base = 16;
                    } else {
                        scan_push(src, c1);
                        if (base == 0) {
                            base = 8;
                        }
                        /* Push '0' back so at least one digit is always parsed */
                        scan_push(src, c0);
                        --used;
                    }
                } else {
                    scan_push(src, c0);
                    if (base == 0) {
                        base = 10;
                    }
                }
            }

            uint64_t val = 0ULL;
            size_t digits = 0U;
            while (used < max_w) {
                int dch = scan_next(src);
                if (dch == EOF) {
                    break;
                }
                int dv = hex_val(dch);
                if (dv < 0 || dv >= base) {
                    scan_push(src, dch);
                    break;
                }
                val = val * (uint64_t)base + (uint64_t)dv;
                ++digits;
                ++used;
            }
            if (digits == 0U) {
                return assigned;
            }
            if (!suppress) {
                if (spec == 'p') {
                    void **out = va_arg(ap, void **);
                    if (out != NULL) {
                        *out = (void *)(uintptr_t)val;
                    }
                } else if (is_signed) {
                    int64_t sval = neg ? -(int64_t)val : (int64_t)val;
                    if (len_mod == -2) {
                        *va_arg(ap, signed char *) = (signed char)sval;
                    } else if (len_mod == -1) {
                        *va_arg(ap, short *) = (short)sval;
                    } else if (len_mod == 1) {
                        *va_arg(ap, long *) = (long)sval;
                    } else if (len_mod == 2) {
                        *va_arg(ap, long long *) = (long long)sval;
                    } else {
                        *va_arg(ap, int *) = (int)sval;
                    }
                } else {
                    uint64_t uval = neg ? (uint64_t)(-(int64_t)val) : val;
                    if (len_mod == -2) {
                        *va_arg(ap, unsigned char *) = (unsigned char)uval;
                    } else if (len_mod == -1) {
                        *va_arg(ap, unsigned short *) = (unsigned short)uval;
                    } else if (len_mod == 1) {
                        *va_arg(ap, unsigned long *) = (unsigned long)uval;
                    } else if (len_mod == 2) {
                        *va_arg(ap, unsigned long long *) = (unsigned long long)uval;
                    } else {
                        *va_arg(ap, unsigned int *) = (unsigned int)uval;
                    }
                }
                ++assigned;
            }
            continue;
        }

        /* Unsupported specifier: stop cleanly */
        return assigned;
    }

    return assigned;
}

typedef struct {
    const char *p;
} str_scan_ctx_t;

static int str_scan_getc(void *ctx) {
    str_scan_ctx_t *sc = (str_scan_ctx_t *)ctx;
    if (*sc->p == '\0') {
        return EOF;
    }
    return (unsigned char)(*sc->p++);
}

static void str_scan_ungetc(void *ctx, int c) {
    str_scan_ctx_t *sc = (str_scan_ctx_t *)ctx;
    if (c != EOF) {
        sc->p--;
    }
}

int vsscanf(const char *str, const char *fmt, va_list ap) {
    if (str == NULL || fmt == NULL) {
        return EOF;
    }
    str_scan_ctx_t ctx = { .p = str };
    scan_src_t src = {
        .getc_fn = str_scan_getc,
        .ungetc_fn = str_scan_ungetc,
        .ctx = &ctx,
        .consumed = 0U,
    };
    return scan_core(&src, fmt, ap);
}

int sscanf(const char *str, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int rc = vsscanf(str, fmt, ap);
    va_end(ap);
    return rc;
}

static int file_scan_getc(void *ctx) {
    return fgetc((FILE *)ctx);
}

static void file_scan_ungetc(void *ctx, int c) {
    (void)ungetc(c, (FILE *)ctx);
}

int fscanf(FILE *stream, const char *fmt, ...) {
    if (stream == NULL || fmt == NULL) {
        return EOF;
    }
    scan_src_t src = {
        .getc_fn = file_scan_getc,
        .ungetc_fn = file_scan_ungetc,
        .ctx = stream,
        .consumed = 0U,
    };
    va_list ap;
    va_start(ap, fmt);
    int rc = scan_core(&src, fmt, ap);
    va_end(ap);
    return rc;
}
