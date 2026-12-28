/*
 * Cairn OS Virtual File I/O Backend for id Software DOOM (`cairn_wad_io.c`).
 *
 * Backs `open`/`read`/`write`/`lseek`/`close`/`fstat`/`stat`/`access`/`mkdir`/`unlink`:
 *   - Resolves WADs (`DOOM.wad`, `doom.wad`, `doom1.wad`, `doom2.wad`) case-insensitively
 *     from `cairn-store` (with `/ext4/` and `/boot/` fallback).
 *   - Streams large WAD files (12+ MiB) on demand via `cairn_store_get_at` / `cairn_fs_read_at`
 *     with an 8 x 4 KiB block cache so we never have to copy the entire WAD into RAM.
 *   - Buffers savegames (`doomsav*.dsg`) and config (`.doomrc`) writes and commits them
 *     atomically to `cairn-store` (or `/ext4/`) on `close()`.
 */

#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "cairn_app.h"

#define WAD_IO_MAX_FDS     32
#define WAD_IO_FIRST_FD    3
#define WAD_IO_NAME_MAX    128
#define WAD_CACHE_BLOCKS   128
#define WAD_CACHE_BLK_SZ   8192U

enum {
    BACKING_NONE  = 0,
    BACKING_STORE = 1,
    BACKING_FS    = 2,
    BACKING_MEMWR = 3
};

typedef struct {
    uint8_t  valid;
    uint64_t block_off;
    uint32_t valid_len;
    uint32_t lru_tick;
    uint8_t  data[WAD_CACHE_BLK_SZ];
} wad_cache_slot_t;

typedef struct {
    uint8_t           in_use;
    uint8_t           backing;
    uint8_t           is_fs_write;
    uint8_t           dirty;
    char              target[WAD_IO_NAME_MAX];
    uint64_t          size;
    uint64_t          pos;
    /* Write buffer (for .doomrc / doomsavN.dsg) */
    uint8_t          *wbuf;
    size_t            wcap;
    /* Small read-ahead cache for streamed WAD reads */
    wad_cache_slot_t *cache;
    uint32_t          cache_clock;
} wad_fd_t;

static wad_fd_t s_fds[WAD_IO_MAX_FDS];

/* Normalize `./foo` or `/foo` -> `foo` for cairn-store keys. */
static const char *strip_leading_rel(const char *path) {
    if (path == NULL) {
        return "";
    }
    while (path[0] == '.' && path[1] == '/') {
        path += 2;
    }
    while (path[0] == '/') {
        path += 1;
    }
    return path;
}

static int is_fs_prefix(const char *path) {
    return (strncmp(path, "/ext4/", 6) == 0) ||
           (strncmp(path, "/boot/", 6) == 0) ||
           (strcmp(path, "/ext4") == 0) ||
           (strcmp(path, "/boot") == 0);
}

/*
 * Case-insensitive lookup in `cairn-store` using `cairn_store_query`.
 * Parses `"<name>\t<size>\t<sealed>\t<tags>\n"` records.
 * Returns 1 if found (writing exact store name into `out_name` and byte size into `out_size`).
 */
static int lookup_store_ci(const char *query_name, char *out_name, size_t out_cap, uint64_t *out_size) {
    if (query_name == NULL || query_name[0] == '\0') {
        return 0;
    }
    const char *base = strip_leading_rel(query_name);
    if (base[0] == '\0') {
        return 0;
    }

    /* Probe exact formatted catalog size first so large stores (40+ objects) never truncate. */
    int64_t need = cairn_store_query(NULL, 0U, NULL, 0U);
    if (need > 0) {
        size_t cap = (size_t)need + 1U;
        uint8_t *qbuf = (uint8_t *)malloc(cap);
        if (qbuf != NULL) {
            int64_t n = cairn_store_query(NULL, 0U, qbuf, cap - 1U);
            if (n > 0) {
                qbuf[n] = '\0';
                const char *p = (const char *)qbuf;
                while (*p != '\0') {
                    const char *line = p;
                    const char *nl = strchr(p, '\n');
                    size_t line_len = nl ? (size_t)(nl - line) : strlen(line);
                    p = nl ? (nl + 1) : (line + line_len);

                    const char *t1 = (const char *)memchr(line, '\t', line_len);
                    if (t1 == NULL) {
                        continue;
                    }
                    size_t name_len = (size_t)(t1 - line);
                    if (name_len == 0U || name_len >= out_cap) {
                        continue;
                    }
                    if (strlen(base) == name_len && strncasecmp(line, base, name_len) == 0) {
                        memcpy(out_name, line, name_len);
                        out_name[name_len] = '\0';
                        /* Parse decimal byte size after first tab */
                        uint64_t sz = 0ULL;
                        const char *sp = t1 + 1;
                        while (sp < line + line_len && *sp >= '0' && *sp <= '9') {
                            sz = sz * 10ULL + (uint64_t)(*sp - '0');
                            ++sp;
                        }
                        if (out_size != NULL) {
                            *out_size = sz;
                        }
                        free(qbuf);
                        return 1;
                    }
                }
            }
            free(qbuf);
        }
    }

    /* Direct exact probe fallback if catalog query failed: find real size via exponential + binary probe. */
    uint8_t probe[16];
    int64_t r = cairn_store_get_at(base, 0ULL, probe, sizeof(probe));
    if (r >= 0) {
        size_t blen = strlen(base);
        if (blen >= out_cap) {
            return 0;
        }
        memcpy(out_name, base, blen + 1U);
        if (out_size != NULL) {
            uint64_t sz = (uint64_t)r;
            if ((size_t)r == sizeof(probe)) {
                uint8_t b = 0;
                uint64_t lo = sz;
                uint64_t hi = 4096ULL;
                while (hi < (128ULL * 1024ULL * 1024ULL) &&
                       cairn_store_get_at(base, hi, &b, 1U) == 1) {
                    lo = hi + 1ULL;
                    hi <<= 1;
                }
                while (lo < hi) {
                    uint64_t mid = lo + ((hi - lo) >> 1);
                    if (cairn_store_get_at(base, mid, &b, 1U) == 1) {
                        lo = mid + 1ULL;
                    } else {
                        hi = mid;
                    }
                }
                sz = lo;
            }
            *out_size = sz;
        }
        return 1;
    }

    return 0;
}

/* Fallback lookup in `/ext4/<name>` or `/boot/<name>` or raw fs path. */
static int lookup_fs_ci(const char *path, char *out_path, size_t out_cap, uint64_t *out_size) {
    if (path == NULL || path[0] == '\0') {
        return 0;
    }
    uint8_t is_dir = 0U;
    uint64_t sz = 0ULL;

    if (is_fs_prefix(path)) {
        if (cairn_fs_stat(path, strlen(path), &is_dir, &sz) == 0 && !is_dir) {
            size_t n = strlen(path);
            if (n < out_cap) {
                memcpy(out_path, path, n + 1U);
                if (out_size != NULL) *out_size = sz;
                return 1;
            }
        }
        return 0;
    }

    const char *base = strip_leading_rel(path);
    static const char *const prefixes[] = { "/ext4/", "/boot/" };
    for (size_t i = 0; i < 2U; ++i) {
        char cand[WAD_IO_NAME_MAX];
        int n = snprintf(cand, sizeof(cand), "%s%s", prefixes[i], base);
        if (n > 0 && (size_t)n < sizeof(cand)) {
            if (cairn_fs_stat(cand, (size_t)n, &is_dir, &sz) == 0 && !is_dir) {
                if ((size_t)n < out_cap) {
                    memcpy(out_path, cand, (size_t)n + 1U);
                    if (out_size != NULL) *out_size = sz;
                    return 1;
                }
            }
        }
    }
    return 0;
}

static int64_t read_backend_at(const wad_fd_t *f, uint64_t off, uint8_t *dst, size_t len) {
    if (f->backing == BACKING_STORE) {
        return cairn_store_get_at(f->target, off, dst, len);
    }
    if (f->backing == BACKING_FS) {
        return cairn_fs_read_at(f->target, off, dst, len);
    }
    return -1;
}

static ssize_t read_cached(wad_fd_t *f, uint8_t *dst, size_t count) {
    if (f->pos >= f->size) {
        return 0;
    }
    uint64_t rem_file = f->size - f->pos;
    if ((uint64_t)count > rem_file) {
        count = (size_t)rem_file;
    }
    if (count == 0U) {
        return 0;
    }

    /* Large reads (>= 8 KiB) stream directly without thrashing the small block cache. */
    if (count >= 2U * WAD_CACHE_BLK_SZ || f->cache == NULL) {
        int64_t n = read_backend_at(f, f->pos, dst, count);
        if (n < 0) {
            errno = EIO;
            return -1;
        }
        f->pos += (uint64_t)n;
        return (ssize_t)n;
    }

    size_t done = 0U;
    while (done < count) {
        uint64_t cur = f->pos;
        uint64_t blk_off = cur & ~(uint64_t)(WAD_CACHE_BLK_SZ - 1U);
        uint32_t in_blk = (uint32_t)(cur - blk_off);

        int hit = -1;
        int victim = 0;
        uint32_t oldest = 0xFFFFFFFFU;
        for (int i = 0; i < WAD_CACHE_BLOCKS; ++i) {
            if (f->cache[i].valid && f->cache[i].block_off == blk_off) {
                hit = i;
                break;
            }
            if (!f->cache[i].valid) {
                victim = i;
                oldest = 0U;
            } else if (f->cache[i].lru_tick < oldest) {
                oldest = f->cache[i].lru_tick;
                victim = i;
            }
        }

        if (hit < 0) {
            wad_cache_slot_t *slot = &f->cache[victim];
            size_t want = WAD_CACHE_BLK_SZ;
            if (blk_off + want > f->size) {
                want = (size_t)(f->size - blk_off);
            }
            int64_t got = read_backend_at(f, blk_off, slot->data, want);
            if (got <= 0) {
                if (done > 0U) {
                    break;
                }
                errno = EIO;
                return -1;
            }
            slot->valid = 1U;
            slot->block_off = blk_off;
            slot->valid_len = (uint32_t)got;
            hit = victim;
        }

        wad_cache_slot_t *slot = &f->cache[hit];
        slot->lru_tick = ++f->cache_clock;
        if (in_blk >= slot->valid_len) {
            break;
        }
        size_t avail = (size_t)(slot->valid_len - in_blk);
        size_t take = (count - done) < avail ? (count - done) : avail;
        memcpy(dst + done, slot->data + in_blk, take);
        done += take;
        f->pos += take;
    }

    return (ssize_t)done;
}

static int flush_write_fd(wad_fd_t *f) {
    if (!f->dirty || f->backing != BACKING_MEMWR) {
        return 0;
    }
    const uint8_t *payload = f->wbuf ? f->wbuf : (const uint8_t *)"";
    int64_t rc;
    if (f->is_fs_write) {
        rc = cairn_fs_write(f->target, payload, (size_t)f->size);
    } else {
        rc = cairn_store_put(f->target, payload, (size_t)f->size);
    }
    if (rc < 0) {
        errno = EIO;
        return -1;
    }
    f->dirty = 0U;
    return 0;
}

void __cairn_libc_fd_flush_all(void) {
    for (int i = WAD_IO_FIRST_FD; i < WAD_IO_MAX_FDS; ++i) {
        if (s_fds[i].in_use && s_fds[i].dirty) {
            (void)flush_write_fd(&s_fds[i]);
        }
    }
}

int open(const char *path, int flags, ...) {
    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }

    int fd = -1;
    for (int i = WAD_IO_FIRST_FD; i < WAD_IO_MAX_FDS; ++i) {
        if (!s_fds[i].in_use) {
            fd = i;
            break;
        }
    }
    if (fd < 0) {
        errno = EMFILE;
        return -1;
    }

    wad_fd_t *f = &s_fds[fd];
    memset(f, 0, sizeof(*f));

    int acc = flags & O_ACCMODE;
    int wants_write = (acc == O_WRONLY || acc == O_RDWR || (flags & O_CREAT) != 0);

    if (wants_write) {
        f->in_use = 1U;
        f->backing = BACKING_MEMWR;
        f->is_fs_write = is_fs_prefix(path) ? 1U : 0U;
        const char *key = f->is_fs_write ? path : strip_leading_rel(path);
        size_t klen = strlen(key);
        if (klen == 0U || klen >= sizeof(f->target)) {
            f->in_use = 0U;
            errno = ENAMETOOLONG;
            return -1;
        }
        memcpy(f->target, key, klen + 1U);
        f->size = 0ULL;
        f->pos = 0ULL;
        f->dirty = 1U;

        /* If not truncating, pre-load existing contents (e.g. O_RDWR / O_APPEND). */
        if ((flags & O_TRUNC) == 0) {
            char found[WAD_IO_NAME_MAX];
            uint64_t fsz = 0ULL;
            int exists = f->is_fs_write
                ? lookup_fs_ci(path, found, sizeof(found), &fsz)
                : lookup_store_ci(path, found, sizeof(found), &fsz);
            if (exists && fsz > 0ULL && fsz <= 64U * 1024U * 1024U) {
                uint8_t *buf = (uint8_t *)malloc((size_t)fsz);
                if (buf != NULL) {
                    int64_t n = f->is_fs_write
                        ? cairn_fs_read(found, buf, (size_t)fsz)
                        : cairn_store_get(found, buf, (size_t)fsz);
                    if (n > 0) {
                        f->wbuf = buf;
                        f->wcap = (size_t)fsz;
                        f->size = (uint64_t)n;
                        f->pos = (flags & O_APPEND) ? f->size : 0ULL;
                    } else {
                        free(buf);
                    }
                }
            }
        }
        return fd;
    }

    /* Read-only path: try cairn-store (case-insensitive) first, then /ext4 or /boot. */
    char resolved[WAD_IO_NAME_MAX];
    resolved[0] = '\0';
    uint64_t sz = 0ULL;

    if (!is_fs_prefix(path) && lookup_store_ci(path, resolved, sizeof(resolved), &sz)) {
        size_t rlen = strlen(resolved);
        if (rlen >= sizeof(f->target)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        f->in_use = 1U;
        f->backing = BACKING_STORE;
        memcpy(f->target, resolved, rlen + 1U);
        f->size = sz;
        f->pos = 0ULL;
        f->cache = (wad_cache_slot_t *)calloc(WAD_CACHE_BLOCKS, sizeof(wad_cache_slot_t));
        return fd;
    }

    if (lookup_fs_ci(path, resolved, sizeof(resolved), &sz)) {
        size_t rlen = strlen(resolved);
        if (rlen >= sizeof(f->target)) {
            errno = ENAMETOOLONG;
            return -1;
        }
        f->in_use = 1U;
        f->backing = BACKING_FS;
        memcpy(f->target, resolved, rlen + 1U);
        f->size = sz;
        f->pos = 0ULL;
        f->cache = (wad_cache_slot_t *)calloc(WAD_CACHE_BLOCKS, sizeof(wad_cache_slot_t));
        return fd;
    }

    errno = ENOENT;
    return -1;
}

ssize_t read(int fd, void *buf, size_t count) {
    if (buf == NULL && count > 0U) {
        errno = EFAULT;
        return -1;
    }
    if (fd == STDIN_FILENO) {
        int64_t n = cairn_read((uint8_t *)buf, count);
        return n >= 0 ? (ssize_t)n : -1;
    }
    if (fd < WAD_IO_FIRST_FD || fd >= WAD_IO_MAX_FDS || !s_fds[fd].in_use) {
        errno = EBADF;
        return -1;
    }
    wad_fd_t *f = &s_fds[fd];
    if (f->backing == BACKING_MEMWR) {
        if (f->pos >= f->size || f->wbuf == NULL) {
            return 0;
        }
        size_t avail = (size_t)(f->size - f->pos);
        size_t take = count < avail ? count : avail;
        memcpy(buf, f->wbuf + f->pos, take);
        f->pos += take;
        return (ssize_t)take;
    }
    return read_cached(f, (uint8_t *)buf, count);
}

ssize_t write(int fd, const void *buf, size_t count) {
    if (buf == NULL && count > 0U) {
        errno = EFAULT;
        return -1;
    }
    if (fd == STDOUT_FILENO) {
        int64_t n = cairn_write((const uint8_t *)buf, count);
        return n >= 0 ? (ssize_t)n : -1;
    }
    if (fd == STDERR_FILENO) {
        int64_t n = cairn_write((const uint8_t *)buf, count);
        (void)cairn_flush();
        return n >= 0 ? (ssize_t)n : -1;
    }
    if (fd < WAD_IO_FIRST_FD || fd >= WAD_IO_MAX_FDS || !s_fds[fd].in_use) {
        errno = EBADF;
        return -1;
    }
    wad_fd_t *f = &s_fds[fd];
    if (f->backing != BACKING_MEMWR) {
        errno = EBADF;
        return -1;
    }
    if (count == 0U) {
        return 0;
    }
    uint64_t end = f->pos + (uint64_t)count;
    if (end > f->wcap) {
        size_t new_cap = f->wcap ? f->wcap : 4096U;
        while ((uint64_t)new_cap < end) {
            new_cap *= 2U;
        }
        uint8_t *nb = (uint8_t *)realloc(f->wbuf, new_cap);
        if (nb == NULL) {
            errno = ENOMEM;
            return -1;
        }
        f->wbuf = nb;
        f->wcap = new_cap;
    }
    memcpy(f->wbuf + f->pos, buf, count);
    f->pos = end;
    if (f->pos > f->size) {
        f->size = f->pos;
    }
    f->dirty = 1U;
    return (ssize_t)count;
}

off_t lseek(int fd, off_t offset, int whence) {
    if (fd < WAD_IO_FIRST_FD || fd >= WAD_IO_MAX_FDS || !s_fds[fd].in_use) {
        errno = EBADF;
        return (off_t)-1;
    }
    wad_fd_t *f = &s_fds[fd];
    int64_t base;
    if (whence == SEEK_SET) base = 0;
    else if (whence == SEEK_CUR) base = (int64_t)f->pos;
    else if (whence == SEEK_END) base = (int64_t)f->size;
    else {
        errno = EINVAL;
        return (off_t)-1;
    }
    int64_t next = base + (int64_t)offset;
    if (next < 0) {
        errno = EINVAL;
        return (off_t)-1;
    }
    f->pos = (uint64_t)next;
    return (off_t)f->pos;
}

int close(int fd) {
    if (fd < WAD_IO_FIRST_FD || fd >= WAD_IO_MAX_FDS || !s_fds[fd].in_use) {
        errno = EBADF;
        return -1;
    }
    wad_fd_t *f = &s_fds[fd];
    int rc = flush_write_fd(f);
    if (f->wbuf != NULL) {
        free(f->wbuf);
    }
    if (f->cache != NULL) {
        free(f->cache);
    }
    memset(f, 0, sizeof(*f));
    return rc;
}

int fstat(int fd, struct stat *st) {
    if (st == NULL) {
        errno = EFAULT;
        return -1;
    }
    if (fd < WAD_IO_FIRST_FD || fd >= WAD_IO_MAX_FDS || !s_fds[fd].in_use) {
        errno = EBADF;
        return -1;
    }
    memset(st, 0, sizeof(*st));
    st->st_mode = S_IFREG | 0644U;
    st->st_nlink = 1;
    st->st_size = (off_t)s_fds[fd].size;
    st->st_blksize = WAD_CACHE_BLK_SZ;
    return 0;
}

int stat(const char *path, struct stat *st) {
    if (path == NULL || st == NULL) {
        errno = EFAULT;
        return -1;
    }
    char resolved[WAD_IO_NAME_MAX];
    uint64_t sz = 0ULL;
    if ((!is_fs_prefix(path) && lookup_store_ci(path, resolved, sizeof(resolved), &sz)) ||
        lookup_fs_ci(path, resolved, sizeof(resolved), &sz)) {
        memset(st, 0, sizeof(*st));
        st->st_mode = S_IFREG | 0644U;
        st->st_nlink = 1;
        st->st_size = (off_t)sz;
        st->st_blksize = WAD_CACHE_BLK_SZ;
        return 0;
    }
    errno = ENOENT;
    return -1;
}

int access(const char *pathname, int mode) {
    (void)mode;
    if (pathname == NULL || pathname[0] == '\0') {
        errno = ENOENT;
        return -1;
    }
    char resolved[WAD_IO_NAME_MAX];
    uint64_t sz = 0ULL;
    if (!is_fs_prefix(pathname) && lookup_store_ci(pathname, resolved, sizeof(resolved), &sz)) {
        return 0;
    }
    if (lookup_fs_ci(pathname, resolved, sizeof(resolved), &sz)) {
        return 0;
    }
    errno = ENOENT;
    return -1;
}

int mkdir(const char *path, mode_t mode) {
    (void)mode;
    if (path == NULL || path[0] == '\0') {
        errno = EINVAL;
        return -1;
    }
    if (is_fs_prefix(path)) {
        return cairn_fs_mkdir(path, strlen(path)) == 0 ? 0 : -1;
    }
    /* Non-fs directories (e.g. ~/.doom) are virtual in cairn-store. */
    return 0;
}

int unlink(const char *pathname) {
    if (pathname == NULL || pathname[0] == '\0') {
        errno = EINVAL;
        return -1;
    }
    if (is_fs_prefix(pathname)) {
        return cairn_fs_remove(pathname, strlen(pathname)) == 0 ? 0 : -1;
    }
    const char *key = strip_leading_rel(pathname);
    return cairn_store_delete(key, strlen(key)) == 0 ? 0 : -1;
}
