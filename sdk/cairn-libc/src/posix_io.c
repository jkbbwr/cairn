#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cairn_app.h"
#include "cairn_libc_internal.h"

/*
 * POSIX file-descriptor table layered onto Cairn's `cairn.proc.v1` I/O ABI:
 *   - fd 0 (`STDIN_FILENO`):  `cairn_read`
 *   - fd 1 (`STDOUT_FILENO`): `cairn_write`
 *   - fd 2 (`STDERR_FILENO`): `cairn_write` + immediate `cairn_flush`
 *   - fd 3..31: buffered regular files backed by `cairn_fs_read`/`cairn_fs_write`
 *               for `/...` paths and `cairn_store_get`/`cairn_store_put` for
 *               named `cairn-store` objects.
 */

#define CAIRN_LIBC_MAX_FDS     32
#define CAIRN_FD_FIRST_REG     3
#define CAIRN_FD_INIT_READ_CAP (64U * 1024U)
#define CAIRN_FD_MAX_FILE_CAP  (2U * 1024U * 1024U)
#ifndef PATH_MAX
#  define PATH_MAX 256
#endif

typedef struct {
    uint8_t  in_use;
    uint8_t  is_fs_path;
    uint8_t  dirty;
    int      flags;
    char     path[PATH_MAX];
    uint8_t *buf;
    size_t   len;
    size_t   cap;
    size_t   pos;
} cairn_fd_t;

static cairn_fd_t s_fds[CAIRN_LIBC_MAX_FDS];

void __cairn_libc_io_init(void) {
    /* Static storage is zero-initialized in .bss; reserve nothing extra at startup. */
}

static int64_t backend_read_whole(const char *path, uint8_t is_fs, uint8_t *buf, size_t cap) {
    if (is_fs) {
        return cairn_fs_read(path, buf, cap);
    }
    return cairn_store_get(path, buf, cap);
}

static int64_t backend_write_whole(const char *path, uint8_t is_fs, const uint8_t *data, size_t len) {
    if (is_fs) {
        return cairn_fs_write(path, data, len);
    }
    return cairn_store_put(path, data, len);
}

static int64_t load_backing_file(const char *path, uint8_t is_fs, uint8_t **out_buf, size_t *out_cap) {
    size_t cap = CAIRN_FD_INIT_READ_CAP;
    for (;;) {
        uint8_t *buf = (uint8_t *)malloc(cap);
        if (buf == NULL) {
            return CAIRN_ERR_NOMEM;
        }
        int64_t n = backend_read_whole(path, is_fs, buf, cap);
        if (n >= 0) {
            *out_buf = buf;
            *out_cap = cap;
            return n;
        }
        free(buf);
        if (n == CAIRN_ERR_OVERFLOW && cap < CAIRN_FD_MAX_FILE_CAP) {
            cap *= 2U;
            if (cap > CAIRN_FD_MAX_FILE_CAP) {
                cap = CAIRN_FD_MAX_FILE_CAP;
            }
            continue;
        }
        return n;
    }
}

static int fd_flush_entry(cairn_fd_t *e) {
    if (!e->in_use || !e->dirty) {
        return 0;
    }
    const uint8_t *data = e->buf != NULL ? e->buf : (const uint8_t *)"";
    int64_t rc = backend_write_whole(e->path, e->is_fs_path, data, e->len);
    if (rc < 0) {
        errno = __cairn_errno_from_cairn(rc);
        return -1;
    }
    e->dirty = 0U;
    return 0;
}

void __cairn_libc_fd_flush_all(void) {
    for (int i = CAIRN_FD_FIRST_REG; i < CAIRN_LIBC_MAX_FDS; ++i) {
        if (s_fds[i].in_use && s_fds[i].dirty) {
            (void)fd_flush_entry(&s_fds[i]);
        }
    }
}

int open(const char *path, int flags, ...) {
    if ((flags & O_CREAT) != 0) {
        va_list ap;
        va_start(ap, flags);
        (void)va_arg(ap, int); /* mode_t promoted to int */
        va_end(ap);
    }

    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }
    size_t plen = strlen(path);
    if (plen >= PATH_MAX) {
        errno = ENAMETOOLONG;
        return -1;
    }

    int acc = flags & O_ACCMODE;
    if (acc != O_RDONLY && acc != O_WRONLY && acc != O_RDWR) {
        errno = EINVAL;
        return -1;
    }

    int fd = -1;
    for (int i = CAIRN_FD_FIRST_REG; i < CAIRN_LIBC_MAX_FDS; ++i) {
        if (!s_fds[i].in_use) {
            fd = i;
            break;
        }
    }
    if (fd < 0) {
        errno = EMFILE;
        return -1;
    }

    uint8_t is_fs = (path[0] == '/') ? 1U : 0U;
    uint8_t *buf = NULL;
    size_t len = 0U;
    size_t cap = 0U;
    uint8_t dirty = 0U;

    int skip_load = ((flags & O_TRUNC) != 0) && (acc == O_WRONLY) && ((flags & O_EXCL) == 0);
    if (skip_load) {
        dirty = 1U;
    } else {
        int64_t rc = load_backing_file(path, is_fs, &buf, &cap);
        if (rc >= 0) {
            if ((flags & O_CREAT) != 0 && (flags & O_EXCL) != 0) {
                free(buf);
                errno = EEXIST;
                return -1;
            }
            len = (size_t)rc;
            if ((flags & O_TRUNC) != 0 && acc != O_RDONLY) {
                len = 0U;
                dirty = 1U;
            }
        } else {
            if ((flags & O_CREAT) != 0 && acc != O_RDONLY) {
                len = 0U;
                cap = 0U;
                buf = NULL;
                dirty = 1U;
            } else {
                errno = (rc == CAIRN_ERR_INVAL || rc == CAIRN_ERR_BADCAP)
                    ? ENOENT
                    : __cairn_errno_from_cairn(rc);
                return -1;
            }
        }
    }

    cairn_fd_t *e = &s_fds[fd];
    memset(e, 0, sizeof(*e));
    e->in_use = 1U;
    e->is_fs_path = is_fs;
    e->dirty = dirty;
    e->flags = flags;
    memcpy(e->path, path, plen + 1U);
    e->buf = buf;
    e->len = len;
    e->cap = cap;
    e->pos = ((flags & O_APPEND) != 0) ? len : 0U;
    return fd;
}

ssize_t read(int fd, void *buf, size_t count) {
    if (count > 0U && buf == NULL) {
        errno = EFAULT;
        return -1;
    }

    if (fd == STDIN_FILENO) {
        if (count == 0U) {
            return 0;
        }
        int64_t n = cairn_read((uint8_t *)buf, count);
        if (n < 0) {
            errno = __cairn_errno_from_cairn(n);
            return -1;
        }
        return (ssize_t)n;
    }

    if (fd == STDOUT_FILENO || fd == STDERR_FILENO) {
        errno = EBADF;
        return -1;
    }

    if (fd < CAIRN_FD_FIRST_REG || fd >= CAIRN_LIBC_MAX_FDS || !s_fds[fd].in_use) {
        errno = EBADF;
        return -1;
    }

    cairn_fd_t *e = &s_fds[fd];
    if ((e->flags & O_ACCMODE) == O_WRONLY) {
        errno = EBADF;
        return -1;
    }

    if (e->pos >= e->len || count == 0U) {
        return 0;
    }

    size_t avail = e->len - e->pos;
    size_t to_copy = count < avail ? count : avail;
    memcpy(buf, e->buf + e->pos, to_copy);
    e->pos += to_copy;
    return (ssize_t)to_copy;
}

ssize_t write(int fd, const void *buf, size_t count) {
    if (count > 0U && buf == NULL) {
        errno = EFAULT;
        return -1;
    }

    if (fd == STDOUT_FILENO || fd == STDERR_FILENO) {
        if (count == 0U) {
            return 0;
        }
        int64_t n = cairn_write((const uint8_t *)buf, count);
        if (n < 0) {
            errno = __cairn_errno_from_cairn(n);
            return -1;
        }
        if (fd == STDERR_FILENO) {
            (void)cairn_flush();
        }
        return (ssize_t)n;
    }

    if (fd == STDIN_FILENO) {
        errno = EBADF;
        return -1;
    }

    if (fd < CAIRN_FD_FIRST_REG || fd >= CAIRN_LIBC_MAX_FDS || !s_fds[fd].in_use) {
        errno = EBADF;
        return -1;
    }

    cairn_fd_t *e = &s_fds[fd];
    if ((e->flags & O_ACCMODE) == O_RDONLY) {
        errno = EBADF;
        return -1;
    }

    if (count == 0U) {
        return 0;
    }

    if ((e->flags & O_APPEND) != 0) {
        e->pos = e->len;
    }

    if (count > SIZE_MAX - e->pos) {
        errno = EFBIG;
        return -1;
    }
    size_t end_pos = e->pos + count;
    if (end_pos > CAIRN_FD_MAX_FILE_CAP) {
        errno = EFBIG;
        return -1;
    }

    if (end_pos > e->cap) {
        size_t new_cap = e->cap > 0U ? e->cap : 4096U;
        while (new_cap < end_pos) {
            if (new_cap >= CAIRN_FD_MAX_FILE_CAP / 2U) {
                new_cap = CAIRN_FD_MAX_FILE_CAP;
                break;
            }
            new_cap *= 2U;
        }
        uint8_t *next = (uint8_t *)realloc(e->buf, new_cap);
        if (next == NULL) {
            errno = ENOMEM;
            return -1;
        }
        e->buf = next;
        e->cap = new_cap;
    }

    if (e->pos > e->len) {
        memset(e->buf + e->len, 0, e->pos - e->len);
    }

    memcpy(e->buf + e->pos, buf, count);
    e->pos = end_pos;
    if (end_pos > e->len) {
        e->len = end_pos;
    }
    e->dirty = 1U;
    return (ssize_t)count;
}

int close(int fd) {
    if (fd == STDIN_FILENO) {
        return 0;
    }
    if (fd == STDOUT_FILENO || fd == STDERR_FILENO) {
        (void)cairn_flush();
        return 0;
    }
    if (fd < CAIRN_FD_FIRST_REG || fd >= CAIRN_LIBC_MAX_FDS || !s_fds[fd].in_use) {
        errno = EBADF;
        return -1;
    }

    cairn_fd_t *e = &s_fds[fd];
    int flush_rc = fd_flush_entry(e);
    free(e->buf);
    memset(e, 0, sizeof(*e));
    return flush_rc;
}

off_t lseek(int fd, off_t offset, int whence) {
    if (fd >= STDIN_FILENO && fd <= STDERR_FILENO) {
        errno = ESPIPE;
        return (off_t)-1;
    }
    if (fd < CAIRN_FD_FIRST_REG || fd >= CAIRN_LIBC_MAX_FDS || !s_fds[fd].in_use) {
        errno = EBADF;
        return (off_t)-1;
    }

    cairn_fd_t *e = &s_fds[fd];
    int64_t base;
    switch (whence) {
        case SEEK_SET:
            base = 0;
            break;
        case SEEK_CUR:
            base = (int64_t)e->pos;
            break;
        case SEEK_END:
            base = (int64_t)e->len;
            break;
        default:
            errno = EINVAL;
            return (off_t)-1;
    }

    int64_t target = base + (int64_t)offset;
    if (target < 0) {
        errno = EINVAL;
        return (off_t)-1;
    }
    e->pos = (size_t)target;
    return (off_t)e->pos;
}

int isatty(int fd) {
    if (fd >= STDIN_FILENO && fd <= STDERR_FILENO) {
        return cairn_app_is_interactive() != 0 ? 1 : 0;
    }
    if (fd < CAIRN_FD_FIRST_REG || fd >= CAIRN_LIBC_MAX_FDS || !s_fds[fd].in_use) {
        errno = EBADF;
        return 0;
    }
    errno = ENOTTY;
    return 0;
}

int fstat(int fd, struct stat *st) {
    if (st == NULL) {
        errno = EFAULT;
        return -1;
    }

    if (fd >= STDIN_FILENO && fd <= STDERR_FILENO) {
        memset(st, 0, sizeof(*st));
        st->st_mode = S_IFCHR | 0666U;
        st->st_nlink = 1U;
        st->st_blksize = 4096;
        return 0;
    }

    if (fd < CAIRN_FD_FIRST_REG || fd >= CAIRN_LIBC_MAX_FDS || !s_fds[fd].in_use) {
        errno = EBADF;
        return -1;
    }

    cairn_fd_t *e = &s_fds[fd];
    memset(st, 0, sizeof(*st));
    st->st_mode = S_IFREG | 0644U;
    st->st_nlink = 1U;
    st->st_size = (off_t)e->len;
    st->st_blksize = 4096;
    st->st_blocks = (blkcnt_t)((e->len + 511U) / 512U);
    return 0;
}

int stat(const char *path, struct stat *st) {
    if (path == NULL || path[0] == '\0' || st == NULL) {
        errno = (st == NULL) ? EFAULT : EINVAL;
        return -1;
    }

    uint8_t is_fs = (path[0] == '/') ? 1U : 0U;
    uint8_t *buf = NULL;
    size_t cap = 0U;
    int64_t n = load_backing_file(path, is_fs, &buf, &cap);
    if (n < 0) {
        errno = (n == CAIRN_ERR_INVAL || n == CAIRN_ERR_BADCAP)
            ? ENOENT
            : __cairn_errno_from_cairn(n);
        return -1;
    }
    free(buf);

    memset(st, 0, sizeof(*st));
    st->st_mode = S_IFREG | 0644U;
    st->st_nlink = 1U;
    st->st_size = (off_t)n;
    st->st_blksize = 4096;
    st->st_blocks = (blkcnt_t)(((size_t)n + 511U) / 512U);
    return 0;
}

int usleep(useconds_t usec) {
    if (usec > 0U) {
        cairn_sleep_ns((uint64_t)usec * 1000ULL);
    }
    return 0;
}

unsigned int sleep(unsigned int seconds) {
    if (seconds > 0U) {
        cairn_sleep_ns((uint64_t)seconds * 1000000000ULL);
    }
    return 0U;
}
