#include <arpa/inet.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <netdb.h>
#include <netinet/in.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cairn_app.h"
#include "cairn_libc_internal.h"

/*
 * POSIX file-descriptor, directory, filesystem, and BSD socket table layered
 * onto Cairn's `cairn.proc.v1` I/O, filesystem, and networking ABI:
 *   - fd 0 (`STDIN_FILENO`):  `cairn_read`
 *   - fd 1 (`STDOUT_FILENO`): `cairn_write`
 *   - fd 2 (`STDERR_FILENO`): `cairn_write` + immediate `cairn_flush`
 *   - fd 3..63: buffered regular files (`cairn_fs_*` / `cairn_store_*`) and
 *               AF_INET TCP/UDP sockets (`cairn_tcp_*` / `cairn_udp_*`).
 */

#define CAIRN_LIBC_MAX_FDS     64
#define CAIRN_FD_FIRST_REG     3
#define CAIRN_FD_INIT_READ_CAP (64U * 1024U)
#define CAIRN_FD_MAX_FILE_CAP  (64U * 1024U * 1024U)
#ifndef PATH_MAX
#  define PATH_MAX 256
#endif

enum {
    FD_KIND_NONE = 0,
    FD_KIND_FILE = 1,
    FD_KIND_TCP  = 2,
    FD_KIND_UDP  = 3
};

typedef struct {
    uint8_t  in_use;
    uint8_t  kind;
    uint8_t  is_fs_path;
    uint8_t  dirty;
    int      flags;

    /* Regular file state */
    char     path[PATH_MAX];
    uint8_t *buf;
    size_t   len;
    size_t   cap;
    size_t   pos;

    /* Socket state (AF_INET TCP / UDP) */
    uint32_t conn_id;
    uint8_t  connected;
    uint8_t  listening;
    uint8_t  bound;
    uint8_t  shut_rd;
    uint8_t  shut_wr;
    uint8_t  local_ip[4];
    uint16_t local_port;
    uint8_t  peer_ip[4];
    uint16_t peer_port;
    int      reuse_addr;
} cairn_fd_t;

static cairn_fd_t s_fds[CAIRN_LIBC_MAX_FDS];
static char s_cwd[PATH_MAX] = "/";
static uint16_t s_ephemeral_port = 49152U;

void __cairn_libc_io_init(void) {
    s_cwd[0] = '/';
    s_cwd[1] = '\0';
}

/* -------------------------------------------------------------------------
 * Path normalization & resolution helpers
 * ------------------------------------------------------------------------- */

static int normalize_abs_path(const char *src, char *out, size_t out_cap) {
    if (src == NULL || src[0] != '/' || out_cap < 2U) {
        return -1;
    }
    size_t opos = 0U;
    out[opos++] = '/';
    const char *p = src;
    while (*p != '\0') {
        while (*p == '/') {
            ++p;
        }
        if (*p == '\0') {
            break;
        }
        const char *seg = p;
        while (*p != '\0' && *p != '/') {
            ++p;
        }
        size_t slen = (size_t)(p - seg);
        if (slen == 1U && seg[0] == '.') {
            continue;
        }
        if (slen == 2U && seg[0] == '.' && seg[1] == '.') {
            if (opos > 1U) {
                if (out[opos - 1U] == '/') {
                    --opos;
                }
                while (opos > 1U && out[opos - 1U] != '/') {
                    --opos;
                }
                if (opos > 1U) {
                    --opos;
                }
            }
            continue;
        }
        if (opos > 1U) {
            if (opos + 1U >= out_cap) {
                return -1;
            }
            out[opos++] = '/';
        }
        if (opos + slen >= out_cap) {
            return -1;
        }
        memcpy(out + opos, seg, slen);
        opos += slen;
    }
    out[opos] = '\0';
    return 0;
}

static int resolve_fs_path_strict(const char *path, char *out, size_t out_cap) {
    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }
    char joined[PATH_MAX * 2];
    if (path[0] == '/') {
        size_t n = strlen(path);
        if (n >= sizeof(joined)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(joined, path, n + 1U);
    } else {
        size_t clen = strlen(s_cwd);
        size_t plen = strlen(path);
        if (clen + 1U + plen >= sizeof(joined)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(joined, s_cwd, clen);
        if (clen > 0U && joined[clen - 1U] != '/') {
            joined[clen++] = '/';
        }
        memcpy(joined + clen, path, plen + 1U);
    }
    if (normalize_abs_path(joined, out, out_cap) < 0) {
        errno = ENAMETOOLONG;
        return -1;
    }
    return 0;
}

static int resolve_path_or_store(const char *path, char *out, size_t out_cap, uint8_t *out_is_fs) {
    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }
    /* Absolute paths or any relative path when cwd != "/" map to filesystem paths. */
    if (path[0] == '/' || (s_cwd[0] == '/' && s_cwd[1] != '\0')) {
        *out_is_fs = 1U;
        return resolve_fs_path_strict(path, out, out_cap);
    }
    /* Bare relative name while cwd == "/": keep cairn-store compatibility. */
    size_t plen = strlen(path);
    if (plen >= out_cap) {
        errno = ENAMETOOLONG;
        return -1;
    }
    memcpy(out, path, plen + 1U);
    *out_is_fs = 0U;
    return 0;
}

static int alloc_fd_slot(void) {
    for (int i = CAIRN_FD_FIRST_REG; i < CAIRN_LIBC_MAX_FDS; ++i) {
        if (!s_fds[i].in_use) {
            return i;
        }
    }
    errno = EMFILE;
    return -1;
}

/* -------------------------------------------------------------------------
 * Regular file backend helpers
 * ------------------------------------------------------------------------- */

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

int __cairn_libc_same_path(const char *a, const char *b) {
    char ra[PATH_MAX];
    char rb[PATH_MAX];
    uint8_t fs_a = 0U;
    uint8_t fs_b = 0U;
    if (resolve_path_or_store(a, ra, sizeof(ra), &fs_a) < 0 ||
        resolve_path_or_store(b, rb, sizeof(rb), &fs_b) < 0) {
        return 0;
    }
    return (fs_a == fs_b) && (strcmp(ra, rb) == 0);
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
            if ((size_t)n == cap) {
                /* Probe one byte past `cap` because `cairn_fs_read`/`cairn_store_get`
                 * cap reads at `cap` instead of returning `CAIRN_ERR_OVERFLOW`. */
                uint8_t probe = 0U;
                int64_t more = is_fs
                    ? cairn_fs_read_at(path, (uint64_t)cap, &probe, 1U)
                    : cairn_store_get_at(path, (uint64_t)cap, &probe, 1U);
                if (more > 0) {
                    free(buf);
                    if (cap < CAIRN_FD_MAX_FILE_CAP) {
                        cap *= 2U;
                        if (cap > CAIRN_FD_MAX_FILE_CAP) {
                            cap = CAIRN_FD_MAX_FILE_CAP;
                        }
                        continue;
                    }
                    return CAIRN_ERR_OVERFLOW;
                }
            }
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
    if (!e->in_use || e->kind != FD_KIND_FILE || !e->dirty) {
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
        if (s_fds[i].in_use && s_fds[i].kind == FD_KIND_FILE && s_fds[i].dirty) {
            (void)fd_flush_entry(&s_fds[i]);
        }
    }
}

/* -------------------------------------------------------------------------
 * Core POSIX file descriptor I/O
 * ------------------------------------------------------------------------- */

int open(const char *path, int flags, ...) {
    if ((flags & O_CREAT) != 0) {
        va_list ap;
        va_start(ap, flags);
        (void)va_arg(ap, int); /* mode_t promoted to int */
        va_end(ap);
    }

    char resolved[PATH_MAX];
    uint8_t is_fs = 0U;
    if (resolve_path_or_store(path, resolved, sizeof(resolved), &is_fs) < 0) {
        return -1;
    }

    int acc = flags & O_ACCMODE;
    if (acc != O_RDONLY && acc != O_WRONLY && acc != O_RDWR) {
        errno = EINVAL;
        return -1;
    }

    int fd = alloc_fd_slot();
    if (fd < 0) {
        return -1;
    }

    uint8_t *buf = NULL;
    size_t len = 0U;
    size_t cap = 0U;
    uint8_t dirty = 0U;

    int skip_load = ((flags & O_TRUNC) != 0) &&
                    (acc == O_WRONLY) &&
                    ((flags & O_CREAT) != 0) &&
                    ((flags & O_EXCL) == 0);
    if (skip_load) {
        dirty = 1U;
    } else {
        int64_t rc = load_backing_file(resolved, is_fs, &buf, &cap);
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
            if ((flags & O_CREAT) != 0) {
                len = 0U;
                cap = 0U;
                buf = NULL;
                if (acc == O_RDONLY) {
                    /* Create the empty backing file immediately so O_RDONLY|O_CREAT persists. */
                    int64_t wrc = backend_write_whole(resolved, is_fs, (const uint8_t *)"", 0U);
                    if (wrc < 0) {
                        errno = __cairn_errno_from_cairn(wrc);
                        return -1;
                    }
                    dirty = 0U;
                } else {
                    dirty = 1U;
                }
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
    e->kind = FD_KIND_FILE;
    e->is_fs_path = is_fs;
    e->dirty = dirty;
    e->flags = flags;
    memcpy(e->path, resolved, strlen(resolved) + 1U);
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
    if (e->kind == FD_KIND_TCP || e->kind == FD_KIND_UDP) {
        return recv(fd, buf, count, 0);
    }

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
    if (e->kind == FD_KIND_TCP || e->kind == FD_KIND_UDP) {
        return send(fd, buf, count, 0);
    }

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
    int rc = 0;
    if (e->kind == FD_KIND_FILE) {
        rc = fd_flush_entry(e);
        free(e->buf);
    } else if (e->kind == FD_KIND_TCP && e->connected) {
        int64_t trc = cairn_tcp_close(e->conn_id);
        if (trc < 0) {
            errno = __cairn_errno_from_cairn(trc);
            rc = -1;
        }
    }
    memset(e, 0, sizeof(*e));
    return rc;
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
    if (e->kind != FD_KIND_FILE) {
        errno = ESPIPE;
        return (off_t)-1;
    }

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

/* -------------------------------------------------------------------------
 * Metadata-only stat / fstat / lstat & filesystem operations
 * ------------------------------------------------------------------------- */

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
    if (e->kind == FD_KIND_TCP || e->kind == FD_KIND_UDP) {
        st->st_mode = S_IFSOCK | 0777U;
        st->st_nlink = 1U;
        st->st_blksize = 4096;
        return 0;
    }

    st->st_mode = S_IFREG | 0644U;
    st->st_nlink = 1U;
    st->st_size = (off_t)e->len;
    st->st_blksize = 4096;
    st->st_blocks = (blkcnt_t)((e->len + 511U) / 512U);
    return 0;
}

int stat(const char *path, struct stat *st) {
    if (st == NULL) {
        errno = EFAULT;
        return -1;
    }
    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }

    char resolved[PATH_MAX];
    uint8_t is_fs = 0U;
    if (resolve_path_or_store(path, resolved, sizeof(resolved), &is_fs) < 0) {
        return -1;
    }

    if (is_fs) {
        uint8_t is_dir = 0U;
        uint64_t sz = 0ULL;
        int64_t rc = cairn_fs_stat(resolved, strlen(resolved), &is_dir, &sz);
        if (rc < 0) {
            if (strcmp(resolved, "/") == 0) {
                is_dir = 1U;
                sz = 0ULL;
            } else {
                errno = (rc == CAIRN_ERR_INVAL || rc == CAIRN_ERR_BADCAP)
                    ? ENOENT
                    : __cairn_errno_from_cairn(rc);
                return -1;
            }
        }
        memset(st, 0, sizeof(*st));
        st->st_mode = is_dir ? (S_IFDIR | 0755U) : (S_IFREG | 0644U);
        st->st_nlink = is_dir ? 2U : 1U;
        st->st_size = (off_t)sz;
        st->st_blksize = 4096;
        st->st_blocks = (blkcnt_t)((sz + 511ULL) / 512ULL);
        return 0;
    }

    /* Bare name with cwd == "/": query cairn-store object. */
    uint8_t *buf = NULL;
    size_t cap = 0U;
    int64_t n = load_backing_file(resolved, 0U, &buf, &cap);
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

int lstat(const char *path, struct stat *st) {
    return stat(path, st);
}

int mkdir(const char *path, mode_t mode) {
    (void)mode;
    char resolved[PATH_MAX];
    if (resolve_fs_path_strict(path, resolved, sizeof(resolved)) < 0) {
        return -1;
    }
    int64_t rc = cairn_fs_mkdir(resolved, strlen(resolved));
    if (rc < 0) {
        errno = __cairn_errno_from_cairn(rc);
        return -1;
    }
    return 0;
}

int unlink(const char *pathname) {
    char resolved[PATH_MAX];
    uint8_t is_fs = 0U;
    if (resolve_path_or_store(pathname, resolved, sizeof(resolved), &is_fs) < 0) {
        return -1;
    }
    int64_t rc = is_fs
        ? cairn_fs_remove(resolved, strlen(resolved))
        : cairn_store_delete(resolved, strlen(resolved));
    if (rc < 0) {
        errno = (rc == CAIRN_ERR_INVAL) ? ENOENT : __cairn_errno_from_cairn(rc);
        return -1;
    }
    return 0;
}

int rmdir(const char *pathname) {
    char resolved[PATH_MAX];
    if (resolve_fs_path_strict(pathname, resolved, sizeof(resolved)) < 0) {
        return -1;
    }
    uint8_t is_dir = 0U;
    uint64_t sz = 0ULL;
    int64_t st_rc = cairn_fs_stat(resolved, strlen(resolved), &is_dir, &sz);
    if (st_rc < 0) {
        errno = (st_rc == CAIRN_ERR_INVAL || st_rc == CAIRN_ERR_BADCAP)
            ? ENOENT
            : __cairn_errno_from_cairn(st_rc);
        return -1;
    }
    if (!is_dir) {
        errno = ENOTDIR;
        return -1;
    }
    int64_t rc = cairn_fs_remove(resolved, strlen(resolved));
    if (rc < 0) {
        errno = __cairn_errno_from_cairn(rc);
        return -1;
    }
    return 0;
}

int access(const char *pathname, int mode) {
    (void)mode;
    struct stat st;
    if (stat(pathname, &st) < 0) {
        return -1;
    }
    return 0;
}

char *getcwd(char *buf, size_t size) {
    size_t need = strlen(s_cwd) + 1U;
    if (buf == NULL) {
        size_t alloc_sz = size >= need ? size : need;
        char *out = (char *)malloc(alloc_sz);
        if (out == NULL) {
            errno = ENOMEM;
            return NULL;
        }
        memcpy(out, s_cwd, need);
        return out;
    }
    if (size == 0U) {
        errno = EINVAL;
        return NULL;
    }
    if (size < need) {
        errno = ERANGE;
        return NULL;
    }
    memcpy(buf, s_cwd, need);
    return buf;
}

int chdir(const char *path) {
    char resolved[PATH_MAX];
    if (resolve_fs_path_strict(path, resolved, sizeof(resolved)) < 0) {
        return -1;
    }
    if (strcmp(resolved, "/") != 0) {
        uint8_t is_dir = 0U;
        uint64_t sz = 0ULL;
        int64_t rc = cairn_fs_stat(resolved, strlen(resolved), &is_dir, &sz);
        if (rc < 0) {
            errno = (rc == CAIRN_ERR_INVAL || rc == CAIRN_ERR_BADCAP)
                ? ENOENT
                : __cairn_errno_from_cairn(rc);
            return -1;
        }
        if (!is_dir) {
            errno = ENOTDIR;
            return -1;
        }
    }
    memcpy(s_cwd, resolved, strlen(resolved) + 1U);
    return 0;
}

pid_t getpid(void) {
    uint32_t id = cairn_domain_id();
    return (id == UINT32_MAX) ? (pid_t)1 : (pid_t)id;
}

pid_t getppid(void) {
    return (pid_t)1;
}

uid_t getuid(void)  { return 0U; }
uid_t geteuid(void) { return 0U; }
gid_t getgid(void)  { return 0U; }
gid_t getegid(void) { return 0U; }

/* -------------------------------------------------------------------------
 * POSIX directory traversal (`opendir` / `readdir` / `closedir`)
 * ------------------------------------------------------------------------- */

struct __cairn_dir {
    char         *raw;
    size_t        raw_len;
    size_t        pos;
    ino_t         next_ino;
    struct dirent cur;
};

DIR *opendir(const char *name) {
    char resolved[PATH_MAX];
    if (resolve_fs_path_strict(name, resolved, sizeof(resolved)) < 0) {
        return NULL;
    }
    size_t plen = strlen(resolved);
    int64_t needed = cairn_fs_list_dir(resolved, plen, NULL, 0U);
    if (needed < 0) {
        errno = (needed == CAIRN_ERR_INVAL || needed == CAIRN_ERR_BADCAP)
            ? ENOENT
            : __cairn_errno_from_cairn(needed);
        return NULL;
    }

    size_t cap = (size_t)needed + 1U;
    char *raw = (char *)malloc(cap);
    if (raw == NULL) {
        errno = ENOMEM;
        return NULL;
    }
    int64_t got = 0;
    if (needed > 0) {
        got = cairn_fs_list_dir(resolved, plen, (uint8_t *)raw, (size_t)needed);
        if (got < 0) {
            free(raw);
            errno = __cairn_errno_from_cairn(got);
            return NULL;
        }
    }
    raw[(size_t)got] = '\0';

    DIR *d = (DIR *)calloc(1U, sizeof(*d));
    if (d == NULL) {
        free(raw);
        errno = ENOMEM;
        return NULL;
    }
    d->raw = raw;
    d->raw_len = (size_t)got;
    d->pos = 0U;
    d->next_ino = 1U;
    return d;
}

struct dirent *readdir(DIR *dirp) {
    if (dirp == NULL) {
        errno = EBADF;
        return NULL;
    }
    while (dirp->pos < dirp->raw_len) {
        const char *line = dirp->raw + dirp->pos;
        const char *nl = (const char *)memchr(line, '\n', dirp->raw_len - dirp->pos);
        size_t line_len = (nl != NULL) ? (size_t)(nl - line) : (dirp->raw_len - dirp->pos);
        dirp->pos += line_len + (nl != NULL ? 1U : 0U);
        if (line_len == 0U) {
            continue;
        }

        /* Format: "name\tdir|file\tsize" */
        const char *tab1 = (const char *)memchr(line, '\t', line_len);
        size_t name_len = (tab1 != NULL) ? (size_t)(tab1 - line) : line_len;
        if (name_len == 0U) {
            continue;
        }
        if (name_len >= sizeof(dirp->cur.d_name)) {
            name_len = sizeof(dirp->cur.d_name) - 1U;
        }

        unsigned char dtype = DT_UNKNOWN;
        if (tab1 != NULL) {
            size_t rem = line_len - (size_t)(tab1 - line) - 1U;
            const char *kind = tab1 + 1;
            if (rem >= 3U && memcmp(kind, "dir", 3U) == 0) {
                dtype = DT_DIR;
            } else if (rem >= 4U && memcmp(kind, "file", 4U) == 0) {
                dtype = DT_REG;
            }
        }

        memset(&dirp->cur, 0, sizeof(dirp->cur));
        dirp->cur.d_ino = dirp->next_ino++;
        dirp->cur.d_off = (off_t)dirp->pos;
        dirp->cur.d_reclen = (unsigned short)sizeof(dirp->cur);
        dirp->cur.d_type = dtype;
        memcpy(dirp->cur.d_name, line, name_len);
        dirp->cur.d_name[name_len] = '\0';
        return &dirp->cur;
    }
    return NULL;
}

void rewinddir(DIR *dirp) {
    if (dirp != NULL) {
        dirp->pos = 0U;
        dirp->next_ino = 1U;
    }
}

int closedir(DIR *dirp) {
    if (dirp == NULL) {
        errno = EBADF;
        return -1;
    }
    free(dirp->raw);
    free(dirp);
    return 0;
}

/* -------------------------------------------------------------------------
 * Byte-order & IPv4 presentation helpers (`htons`/`inet_pton`/`inet_ntop`)
 * ------------------------------------------------------------------------- */

uint16_t htons(uint16_t hostshort) {
    return (uint16_t)((hostshort << 8) | (hostshort >> 8));
}

uint32_t htonl(uint32_t hostlong) {
    return ((hostlong & 0x000000FFU) << 24)
         | ((hostlong & 0x0000FF00U) << 8)
         | ((hostlong & 0x00FF0000U) >> 8)
         | ((hostlong & 0xFF000000U) >> 24);
}

uint16_t ntohs(uint16_t netshort) {
    return htons(netshort);
}

uint32_t ntohl(uint32_t netlong) {
    return htonl(netlong);
}

int inet_pton(int af, const char *src, void *dst) {
    if (af != AF_INET) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    if (src == NULL || dst == NULL) {
        return 0;
    }
    uint8_t octets[4];
    const char *p = src;
    for (int i = 0; i < 4; ++i) {
        if (*p < '0' || *p > '9') {
            return 0;
        }
        /* Reject leading zeros like "01" per POSIX inet_pton. */
        if (p[0] == '0' && p[1] >= '0' && p[1] <= '9') {
            return 0;
        }
        unsigned val = 0U;
        int digits = 0;
        while (*p >= '0' && *p <= '9') {
            val = val * 10U + (unsigned)(*p - '0');
            ++digits;
            ++p;
            if (digits > 3 || val > 255U) {
                return 0;
            }
        }
        octets[i] = (uint8_t)val;
        if (i < 3) {
            if (*p != '.') {
                return 0;
            }
            ++p;
        }
    }
    if (*p != '\0') {
        return 0;
    }
    memcpy(dst, octets, 4U);
    return 1;
}

const char *inet_ntop(int af, const void *src, char *dst, socklen_t size) {
    if (af != AF_INET) {
        errno = EAFNOSUPPORT;
        return NULL;
    }
    if (src == NULL || dst == NULL) {
        errno = EINVAL;
        return NULL;
    }
    const uint8_t *b = (const uint8_t *)src;
    int n = snprintf(dst, (size_t)size, "%u.%u.%u.%u",
                     (unsigned)b[0], (unsigned)b[1], (unsigned)b[2], (unsigned)b[3]);
    if (n < 0 || (socklen_t)n >= size) {
        errno = ENOSPC;
        return NULL;
    }
    return dst;
}

in_addr_t inet_addr(const char *cp) {
    struct in_addr addr;
    if (inet_pton(AF_INET, cp, &addr) != 1) {
        return INADDR_NONE;
    }
    return addr.s_addr;
}

char *inet_ntoa(struct in_addr in) {
    static char s_ntoa_buf[INET_ADDRSTRLEN];
    if (inet_ntop(AF_INET, &in, s_ntoa_buf, sizeof(s_ntoa_buf)) == NULL) {
        s_ntoa_buf[0] = '\0';
    }
    return s_ntoa_buf;
}

/* -------------------------------------------------------------------------
 * BSD Sockets (`socket`/`connect`/`bind`/`listen`/`accept`/`send`/`recv`)
 * ------------------------------------------------------------------------- */

static cairn_fd_t *get_socket_fd(int sockfd) {
    if (sockfd < CAIRN_FD_FIRST_REG || sockfd >= CAIRN_LIBC_MAX_FDS || !s_fds[sockfd].in_use) {
        errno = EBADF;
        return NULL;
    }
    cairn_fd_t *e = &s_fds[sockfd];
    if (e->kind != FD_KIND_TCP && e->kind != FD_KIND_UDP) {
        errno = ENOTSOCK;
        return NULL;
    }
    return e;
}

static int parse_sockaddr_in(const struct sockaddr *addr, socklen_t addrlen,
                             uint8_t out_ip[4], uint16_t *out_port) {
    if (addr == NULL || addrlen < (socklen_t)sizeof(struct sockaddr_in)) {
        errno = EINVAL;
        return -1;
    }
    struct sockaddr_in sin;
    memcpy(&sin, addr, sizeof(sin));
    if (sin.sin_family != AF_INET) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    memcpy(out_ip, &sin.sin_addr.s_addr, 4U);
    *out_port = ntohs(sin.sin_port);
    return 0;
}

static void write_sockaddr_in(struct sockaddr *addr, socklen_t *addrlen,
                              const uint8_t ip[4], uint16_t port) {
    if (addr == NULL || addrlen == NULL) {
        return;
    }
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_port = htons(port);
    memcpy(&sin.sin_addr.s_addr, ip, 4U);
    socklen_t copy_n = *addrlen < (socklen_t)sizeof(sin)
        ? *addrlen
        : (socklen_t)sizeof(sin);
    if (copy_n > 0U) {
        memcpy(addr, &sin, copy_n);
    }
    *addrlen = (socklen_t)sizeof(sin);
}

static uint16_t alloc_ephemeral_port(void) {
    uint16_t p = s_ephemeral_port++;
    if (s_ephemeral_port < 49152U) {
        s_ephemeral_port = 49152U;
    }
    return p;
}

int socket(int domain, int type, int protocol) {
    if (domain != AF_INET) {
        errno = EAFNOSUPPORT;
        return -1;
    }
    int base_type = type & ~(SOCK_NONBLOCK | SOCK_CLOEXEC);
    uint8_t kind = FD_KIND_NONE;
    if (base_type == SOCK_STREAM) {
        if (protocol != 0 && protocol != IPPROTO_TCP) {
            errno = EPROTONOSUPPORT;
            return -1;
        }
        kind = FD_KIND_TCP;
    } else if (base_type == SOCK_DGRAM) {
        if (protocol != 0 && protocol != IPPROTO_UDP) {
            errno = EPROTONOSUPPORT;
            return -1;
        }
        kind = FD_KIND_UDP;
    } else {
        errno = EPROTOTYPE;
        return -1;
    }

    int fd = alloc_fd_slot();
    if (fd < 0) {
        return -1;
    }

    cairn_fd_t *e = &s_fds[fd];
    memset(e, 0, sizeof(*e));
    e->in_use = 1U;
    e->kind = kind;
    e->flags = O_RDWR | ((type & SOCK_NONBLOCK) != 0 ? O_NONBLOCK : 0);
    return fd;
}

int bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    cairn_fd_t *e = get_socket_fd(sockfd);
    if (e == NULL) {
        return -1;
    }
    uint8_t ip[4];
    uint16_t port = 0U;
    if (parse_sockaddr_in(addr, addrlen, ip, &port) < 0) {
        return -1;
    }
    if (port == 0U) {
        port = alloc_ephemeral_port();
    }
    memcpy(e->local_ip, ip, 4U);
    e->local_port = port;
    e->bound = 1U;
    return 0;
}

int listen(int sockfd, int backlog) {
    (void)backlog;
    cairn_fd_t *e = get_socket_fd(sockfd);
    if (e == NULL) {
        return -1;
    }
    if (e->kind != FD_KIND_TCP) {
        errno = EOPNOTSUPP;
        return -1;
    }
    if (!e->bound || e->local_port == 0U) {
        e->local_port = alloc_ephemeral_port();
        e->bound = 1U;
    }
    int64_t rc = cairn_tcp_listen(e->local_port);
    if (rc < 0) {
        errno = __cairn_errno_from_cairn(rc);
        return -1;
    }
    e->listening = 1U;
    return 0;
}

int accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    cairn_fd_t *e = get_socket_fd(sockfd);
    if (e == NULL) {
        return -1;
    }
    if (e->kind != FD_KIND_TCP || !e->listening) {
        errno = EINVAL;
        return -1;
    }

    int client_fd = alloc_fd_slot();
    if (client_fd < 0) {
        return -1;
    }

    uint8_t peer_ip[4] = { 0, 0, 0, 0 };
    uint16_t peer_port = 0U;
    uint32_t polls = ((e->flags & O_NONBLOCK) != 0) ? 1U : 4000U;
    int64_t conn = cairn_tcp_accept(e->local_port, polls, peer_ip, &peer_port);
    if (conn < 0) {
        errno = __cairn_errno_from_cairn(conn);
        return -1;
    }

    cairn_fd_t *ce = &s_fds[client_fd];
    memset(ce, 0, sizeof(*ce));
    ce->in_use = 1U;
    ce->kind = FD_KIND_TCP;
    ce->flags = O_RDWR;
    ce->conn_id = (uint32_t)conn;
    ce->connected = 1U;
    ce->bound = 1U;
    memcpy(ce->local_ip, e->local_ip, 4U);
    ce->local_port = e->local_port;
    memcpy(ce->peer_ip, peer_ip, 4U);
    ce->peer_port = peer_port;

    write_sockaddr_in(addr, addrlen, peer_ip, peer_port);
    return client_fd;
}

int connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
    cairn_fd_t *e = get_socket_fd(sockfd);
    if (e == NULL) {
        return -1;
    }
    uint8_t ip[4];
    uint16_t port = 0U;
    if (parse_sockaddr_in(addr, addrlen, ip, &port) < 0) {
        return -1;
    }

    if (e->kind == FD_KIND_TCP) {
        int64_t conn = cairn_tcp_connect(ip, port);
        if (conn < 0) {
            errno = (conn == CAIRN_ERR_TIMEOUT) ? ETIMEDOUT : ECONNREFUSED;
            return -1;
        }
        e->conn_id = (uint32_t)conn;
        e->connected = 1U;
        memcpy(e->peer_ip, ip, 4U);
        e->peer_port = port;
        if (!e->bound) {
            e->local_port = alloc_ephemeral_port();
            e->bound = 1U;
        }
        return 0;
    }

    /* UDP connect sets the default destination peer. */
    memcpy(e->peer_ip, ip, 4U);
    e->peer_port = port;
    e->connected = 1U;
    if (!e->bound) {
        e->local_port = alloc_ephemeral_port();
        e->bound = 1U;
    }
    return 0;
}

ssize_t sendto(int sockfd, const void *buf, size_t len, int flags,
               const struct sockaddr *dest_addr, socklen_t addrlen) {
    (void)flags;
    if (len > 0U && buf == NULL) {
        errno = EFAULT;
        return -1;
    }
    cairn_fd_t *e = get_socket_fd(sockfd);
    if (e == NULL) {
        return -1;
    }
    if (e->shut_wr) {
        errno = EPIPE;
        return -1;
    }

    if (e->kind == FD_KIND_TCP) {
        if (!e->connected) {
            errno = ENOTCONN;
            return -1;
        }
        if (len == 0U) {
            return 0;
        }
        int64_t n = cairn_tcp_write(e->conn_id, (const uint8_t *)buf, len);
        if (n < 0) {
            errno = __cairn_errno_from_cairn(n);
            return -1;
        }
        return (ssize_t)n;
    }

    uint8_t dst_ip[4];
    uint16_t dst_port = 0U;
    if (dest_addr != NULL) {
        if (parse_sockaddr_in(dest_addr, addrlen, dst_ip, &dst_port) < 0) {
            return -1;
        }
    } else if (e->connected) {
        memcpy(dst_ip, e->peer_ip, 4U);
        dst_port = e->peer_port;
    } else {
        errno = EDESTADDRREQ;
        return -1;
    }

    if (!e->bound || e->local_port == 0U) {
        e->local_port = alloc_ephemeral_port();
        e->bound = 1U;
    }
    int64_t n = cairn_udp_send(dst_ip, dst_port, e->local_port,
                               (const uint8_t *)buf, len);
    if (n < 0) {
        errno = __cairn_errno_from_cairn(n);
        return -1;
    }
    return (ssize_t)n;
}

ssize_t recvfrom(int sockfd, void *buf, size_t len, int flags,
                 struct sockaddr *src_addr, socklen_t *addrlen) {
    (void)flags;
    if (len > 0U && buf == NULL) {
        errno = EFAULT;
        return -1;
    }
    cairn_fd_t *e = get_socket_fd(sockfd);
    if (e == NULL) {
        return -1;
    }
    if (e->shut_rd) {
        return 0;
    }

    if (e->kind == FD_KIND_TCP) {
        if (!e->connected) {
            errno = ENOTCONN;
            return -1;
        }
        if (len == 0U) {
            return 0;
        }
        int64_t n = cairn_tcp_read(e->conn_id, (uint8_t *)buf, len);
        if (n < 0) {
            errno = __cairn_errno_from_cairn(n);
            return -1;
        }
        write_sockaddr_in(src_addr, addrlen, e->peer_ip, e->peer_port);
        return (ssize_t)n;
    }

    if (!e->bound || e->local_port == 0U) {
        e->local_port = alloc_ephemeral_port();
        e->bound = 1U;
    }
    uint8_t src_ip[4] = { 0, 0, 0, 0 };
    uint16_t src_port = 0U;
    int64_t n = cairn_udp_recv(e->local_port, (uint8_t *)buf, len, src_ip, &src_port);
    if (n < 0) {
        errno = __cairn_errno_from_cairn(n);
        return -1;
    }
    write_sockaddr_in(src_addr, addrlen, src_ip, src_port);
    return (ssize_t)n;
}

ssize_t send(int sockfd, const void *buf, size_t len, int flags) {
    return sendto(sockfd, buf, len, flags, NULL, 0U);
}

ssize_t recv(int sockfd, void *buf, size_t len, int flags) {
    return recvfrom(sockfd, buf, len, flags, NULL, NULL);
}

int setsockopt(int sockfd, int level, int optname, const void *optval, socklen_t optlen) {
    cairn_fd_t *e = get_socket_fd(sockfd);
    if (e == NULL) {
        return -1;
    }
    if (level == SOL_SOCKET && optname == SO_REUSEADDR &&
        optval != NULL && optlen >= (socklen_t)sizeof(int)) {
        memcpy(&e->reuse_addr, optval, sizeof(int));
    }
    return 0;
}

int getsockopt(int sockfd, int level, int optname, void *optval, socklen_t *optlen) {
    cairn_fd_t *e = get_socket_fd(sockfd);
    if (e == NULL) {
        return -1;
    }
    if (optval == NULL || optlen == NULL || *optlen < (socklen_t)sizeof(int)) {
        errno = EINVAL;
        return -1;
    }
    int val = 0;
    if (level == SOL_SOCKET) {
        if (optname == SO_ERROR) {
            val = 0;
        } else if (optname == SO_TYPE) {
            val = (e->kind == FD_KIND_TCP) ? SOCK_STREAM : SOCK_DGRAM;
        } else if (optname == SO_REUSEADDR) {
            val = e->reuse_addr;
        }
    }
    memcpy(optval, &val, sizeof(int));
    *optlen = (socklen_t)sizeof(int);
    return 0;
}

int getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    cairn_fd_t *e = get_socket_fd(sockfd);
    if (e == NULL) {
        return -1;
    }
    write_sockaddr_in(addr, addrlen, e->local_ip, e->local_port);
    return 0;
}

int getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
    cairn_fd_t *e = get_socket_fd(sockfd);
    if (e == NULL) {
        return -1;
    }
    if (!e->connected) {
        errno = ENOTCONN;
        return -1;
    }
    write_sockaddr_in(addr, addrlen, e->peer_ip, e->peer_port);
    return 0;
}

int shutdown(int sockfd, int how) {
    cairn_fd_t *e = get_socket_fd(sockfd);
    if (e == NULL) {
        return -1;
    }
    if (how != SHUT_RD && how != SHUT_WR && how != SHUT_RDWR) {
        errno = EINVAL;
        return -1;
    }
    if (how == SHUT_RD || how == SHUT_RDWR) {
        e->shut_rd = 1U;
    }
    if (how == SHUT_WR || how == SHUT_RDWR) {
        e->shut_wr = 1U;
    }
    if (how == SHUT_RDWR && e->kind == FD_KIND_TCP && e->connected) {
        (void)cairn_tcp_close(e->conn_id);
        e->connected = 0U;
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * DNS / service lookup (`getaddrinfo` / `freeaddrinfo` / `gai_strerror`)
 * ------------------------------------------------------------------------- */

static int parse_service_port(const char *service, uint16_t *out_port) {
    if (service == NULL || service[0] == '\0') {
        *out_port = 0U;
        return 0;
    }
    if (service[0] >= '0' && service[0] <= '9') {
        char *endp = NULL;
        unsigned long v = strtoul(service, &endp, 10);
        if (endp == service || *endp != '\0' || v > 65535UL) {
            return -1;
        }
        *out_port = (uint16_t)v;
        return 0;
    }
    if (strcmp(service, "http") == 0)   { *out_port = 80U;  return 0; }
    if (strcmp(service, "https") == 0)  { *out_port = 443U; return 0; }
    if (strcmp(service, "domain") == 0 || strcmp(service, "dns") == 0) { *out_port = 53U; return 0; }
    if (strcmp(service, "ssh") == 0)    { *out_port = 22U;  return 0; }
    return -1;
}

int getaddrinfo(const char *node, const char *service,
                const struct addrinfo *hints, struct addrinfo **res) {
    if (res == NULL) {
        return EAI_FAIL;
    }
    *res = NULL;
    if (node == NULL && service == NULL) {
        return EAI_NONAME;
    }

    int family = AF_UNSPEC;
    int socktype = SOCK_STREAM;
    int protocol = IPPROTO_TCP;
    int flags = 0;

    if (hints != NULL) {
        family = hints->ai_family;
        flags = hints->ai_flags;
        if (family != AF_UNSPEC && family != AF_INET) {
            return EAI_FAMILY;
        }
        if (hints->ai_socktype != 0) {
            if (hints->ai_socktype != SOCK_STREAM && hints->ai_socktype != SOCK_DGRAM) {
                return EAI_SOCKTYPE;
            }
            socktype = hints->ai_socktype;
            protocol = (socktype == SOCK_DGRAM) ? IPPROTO_UDP : IPPROTO_TCP;
        }
        if (hints->ai_protocol != 0) {
            protocol = hints->ai_protocol;
        }
    }

    uint16_t port = 0U;
    if (parse_service_port(service, &port) < 0) {
        return EAI_SERVICE;
    }

    uint8_t ip4[4] = { 0, 0, 0, 0 };
    if (node == NULL) {
        if ((flags & AI_PASSIVE) == 0) {
            ip4[0] = 127U;
            ip4[3] = 1U;
        }
    } else if (strcmp(node, "localhost") == 0) {
        ip4[0] = 127U;
        ip4[3] = 1U;
    } else if (inet_pton(AF_INET, node, ip4) != 1) {
        if ((flags & AI_NUMERICHOST) != 0) {
            return EAI_NONAME;
        }
        int64_t rc = cairn_net_resolve(node, strlen(node), ip4);
        if (rc < 0) {
            return (rc == CAIRN_ERR_AGAIN) ? EAI_AGAIN : EAI_NONAME;
        }
    }

    struct addrinfo *ai = (struct addrinfo *)calloc(1U, sizeof(*ai));
    struct sockaddr_in *sin = (struct sockaddr_in *)calloc(1U, sizeof(*sin));
    if (ai == NULL || sin == NULL) {
        free(ai);
        free(sin);
        return EAI_MEMORY;
    }

    sin->sin_family = AF_INET;
    sin->sin_port = htons(port);
    memcpy(&sin->sin_addr.s_addr, ip4, 4U);

    ai->ai_flags = flags;
    ai->ai_family = AF_INET;
    ai->ai_socktype = socktype;
    ai->ai_protocol = protocol;
    ai->ai_addrlen = (socklen_t)sizeof(*sin);
    ai->ai_addr = (struct sockaddr *)sin;
    if ((flags & AI_CANONNAME) != 0 && node != NULL) {
        ai->ai_canonname = strdup(node);
    }
    ai->ai_next = NULL;

    *res = ai;
    return 0;
}

void freeaddrinfo(struct addrinfo *res) {
    while (res != NULL) {
        struct addrinfo *next = res->ai_next;
        free(res->ai_addr);
        free(res->ai_canonname);
        free(res);
        res = next;
    }
}

const char *gai_strerror(int errcode) {
    switch (errcode) {
        case 0:            return "Success";
        case EAI_BADFLAGS: return "Invalid value for ai_flags";
        case EAI_NONAME:   return "Name or service not known";
        case EAI_AGAIN:    return "Temporary failure in name resolution";
        case EAI_FAIL:     return "Non-recoverable failure in name resolution";
        case EAI_FAMILY:   return "ai_family not supported";
        case EAI_SOCKTYPE: return "ai_socktype not supported";
        case EAI_SERVICE:  return "Servname not supported for ai_socktype";
        case EAI_MEMORY:   return "Memory allocation failure";
        case EAI_SYSTEM:   return "System error";
        default:           return "Unknown error";
    }
}

/* -------------------------------------------------------------------------
 * Sleep helpers
 * ------------------------------------------------------------------------- */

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
