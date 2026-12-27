#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "cairn_app.h"
#include "sqlite3.h"

/*
 * Native Cairn OS `sqlite3_vfs` ("cairn").
 *
 * Transparently supports three storage backends:
 *   1. `:memory:` & temp/journal files — RAM-backed buffers (in-memory journal
 *      table supports full COMMIT / ROLLBACK transaction semantics).
 *   2. Filesystem paths (`/tmp/...`, `/ext4/...`, `/fat/...`, `/host/...`) —
 *      loaded into RAM on `xOpen`, flushed atomically via `cairn_fs_write` on
 *      `xSync` / `xClose`, queried via `cairn_fs_stat`, deleted via `cairn_fs_remove`.
 *   3. Native `cairn-store` CoW objects (`store:<name>` or bare non-slash `<name>`) —
 *      loaded via `cairn_store_get`, flushed atomically via `cairn_store_put` on
 *      `xSync` / `xClose`, deleted via `cairn_store_delete`.
 */

#define CAIRN_VFS_MAX_PATH      256U
#define CAIRN_VFS_MAX_JOURNALS  16U
#define CAIRN_VFS_INIT_READ_CAP (64U * 1024U)
#define CAIRN_VFS_MAX_DB_BYTES  (12U * 1024U * 1024U)

/* Unix epoch 1970-01-01 00:00:00 UTC in SQLite Julian Day milliseconds. */
#define SQLITE_UNIX_EPOCH_JD_MS 210866760000000LL

typedef enum {
    CAIRN_BACKEND_MEM   = 0,
    CAIRN_BACKEND_FS    = 1,
    CAIRN_BACKEND_STORE = 2
} cairn_backend_kind_t;

typedef struct {
    int      in_use;
    char     path[CAIRN_VFS_MAX_PATH];
    uint8_t *buf;
    size_t   len;
    size_t   cap;
} cairn_mem_slot_t;

typedef struct {
    sqlite3_file         base;
    cairn_backend_kind_t kind;
    int                  readonly;
    int                  delete_on_close;
    int                  dirty;
    int                  lock_level;
    int                  journal_slot;
    char                 path[CAIRN_VFS_MAX_PATH];
    uint8_t             *buf;
    size_t               len;
    size_t               cap;
} cairn_vfs_file_t;

static cairn_mem_slot_t g_journals[CAIRN_VFS_MAX_JOURNALS];
static uint64_t g_prng_state = 0x9e3779b97f4a7c15ULL;

/* -------------------------------------------------------------------------
 * Path & backend classification helpers
 * ------------------------------------------------------------------------- */

static int has_suffix(const char *s, const char *suffix) {
    size_t slen = strlen(s);
    size_t flen = strlen(suffix);
    if (slen < flen) {
        return 0;
    }
    return strcmp(s + (slen - flen), suffix) == 0;
}

static int is_transient_flag(int flags) {
    const int mask = SQLITE_OPEN_TEMP_DB
                   | SQLITE_OPEN_TRANSIENT_DB
                   | SQLITE_OPEN_MAIN_JOURNAL
                   | SQLITE_OPEN_TEMP_JOURNAL
                   | SQLITE_OPEN_SUBJOURNAL
                   | SQLITE_OPEN_SUPER_JOURNAL;
    return (flags & mask) != 0;
}

static int is_named_journal_flag(int flags) {
    const int mask = SQLITE_OPEN_MAIN_JOURNAL | SQLITE_OPEN_SUPER_JOURNAL;
    return (flags & mask) != 0;
}

/*
 * Classifies `zName` into FS, cairn-store, or in-memory and writes the backend
 * key into `out_key[0..key_cap]`.
 *   - NULL / "" / ":memory:" -> CAIRN_BACKEND_MEM
 *   - "/..."                 -> CAIRN_BACKEND_FS (key = zName)
 *   - "store:<name>"         -> CAIRN_BACKEND_STORE (key = <name>)
 *   - "<name>"               -> CAIRN_BACKEND_STORE (key = <name>)
 */
static cairn_backend_kind_t classify_path(const char *zName, char *out_key, size_t key_cap) {
    if (out_key != NULL && key_cap > 0U) {
        out_key[0] = '\0';
    }
    if (zName == NULL || zName[0] == '\0' || strcmp(zName, ":memory:") == 0) {
        return CAIRN_BACKEND_MEM;
    }

    const char *key = zName;
    cairn_backend_kind_t kind;

    if (zName[0] == '/') {
        kind = CAIRN_BACKEND_FS;
        key = zName;
    } else if (strncmp(zName, "store:", 6U) == 0) {
        kind = CAIRN_BACKEND_STORE;
        key = zName + 6U;
        if (key[0] == '\0') {
            return CAIRN_BACKEND_MEM;
        }
    } else {
        kind = CAIRN_BACKEND_STORE;
        key = zName;
    }

    if (out_key != NULL && key_cap > 0U) {
        size_t len = strlen(key);
        if (len >= key_cap) {
            len = key_cap - 1U;
        }
        memcpy(out_key, key, len);
        out_key[len] = '\0';
    }
    return kind;
}

/* -------------------------------------------------------------------------
 * Growable buffer helpers
 * ------------------------------------------------------------------------- */

static int buf_ensure(uint8_t **buf, size_t *cap, size_t needed) {
    if (needed <= *cap) {
        return SQLITE_OK;
    }
    if (needed > CAIRN_VFS_MAX_DB_BYTES) {
        return SQLITE_FULL;
    }
    size_t new_cap = (*cap == 0U) ? 4096U : *cap;
    while (new_cap < needed) {
        if (new_cap >= CAIRN_VFS_MAX_DB_BYTES / 2U) {
            new_cap = CAIRN_VFS_MAX_DB_BYTES;
            break;
        }
        new_cap *= 2U;
    }
    if (new_cap < needed) {
        return SQLITE_FULL;
    }
    uint8_t *next = (uint8_t *)realloc(*buf, new_cap);
    if (next == NULL) {
        return SQLITE_NOMEM;
    }
    *buf = next;
    *cap = new_cap;
    return SQLITE_OK;
}

static void file_get_buf(cairn_vfs_file_t *f, uint8_t ***pbuf, size_t **plen, size_t **pcap) {
    if (f->journal_slot >= 0 && f->journal_slot < (int)CAIRN_VFS_MAX_JOURNALS) {
        cairn_mem_slot_t *s = &g_journals[f->journal_slot];
        *pbuf = &s->buf;
        *plen = &s->len;
        *pcap = &s->cap;
    } else {
        *pbuf = &f->buf;
        *plen = &f->len;
        *pcap = &f->cap;
    }
}

/* -------------------------------------------------------------------------
 * In-memory named journal table (for ACID rollback journals)
 * ------------------------------------------------------------------------- */

static int journal_find(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return -1;
    }
    for (size_t i = 0U; i < CAIRN_VFS_MAX_JOURNALS; ++i) {
        if (g_journals[i].in_use && strcmp(g_journals[i].path, path) == 0) {
            return (int)i;
        }
    }
    return -1;
}

static int journal_open_or_create(const char *path, int create) {
    int idx = journal_find(path);
    if (idx >= 0) {
        return idx;
    }
    if (!create) {
        return -1;
    }
    for (size_t i = 0U; i < CAIRN_VFS_MAX_JOURNALS; ++i) {
        if (!g_journals[i].in_use) {
            size_t len = strlen(path);
            if (len >= CAIRN_VFS_MAX_PATH) {
                len = CAIRN_VFS_MAX_PATH - 1U;
            }
            g_journals[i].in_use = 1;
            memcpy(g_journals[i].path, path, len);
            g_journals[i].path[len] = '\0';
            g_journals[i].buf = NULL;
            g_journals[i].len = 0U;
            g_journals[i].cap = 0U;
            return (int)i;
        }
    }
    return -1;
}

static void journal_release_slot(int slot) {
    if (slot < 0 || slot >= (int)CAIRN_VFS_MAX_JOURNALS) {
        return;
    }
    if (g_journals[slot].in_use) {
        free(g_journals[slot].buf);
        g_journals[slot].buf = NULL;
        g_journals[slot].len = 0U;
        g_journals[slot].cap = 0U;
        g_journals[slot].path[0] = '\0';
        g_journals[slot].in_use = 0;
    }
}

/* -------------------------------------------------------------------------
 * Backend load / flush helpers (FS and cairn-store)
 * ------------------------------------------------------------------------- */

/*
 * Loads an entire object or file into `*out_buf` / `*out_len` / `*out_cap`.
 * Returns:
 *   1  -> loaded successfully (file/object existed)
 *   0  -> file/object does not exist
 *  -1  -> hard I/O or out-of-memory error
 */
static int backend_load_growing(cairn_backend_kind_t kind, const char *key,
                                uint8_t **out_buf, size_t *out_len, size_t *out_cap) {
    *out_buf = NULL;
    *out_len = 0U;
    *out_cap = 0U;

    if (kind == CAIRN_BACKEND_FS) {
        uint8_t is_dir = 0U;
        uint64_t fsize = 0U;
        if (cairn_fs_stat_str(key, &is_dir, &fsize) == 0) {
            if (is_dir != 0U) {
                return -1;
            }
            if (fsize == 0U) {
                return 1;
            }
            if (fsize > CAIRN_VFS_MAX_DB_BYTES) {
                return -1;
            }
            uint8_t *buf = (uint8_t *)malloc((size_t)fsize);
            if (buf == NULL) {
                return -1;
            }
            int64_t n = cairn_fs_read(key, buf, (size_t)fsize);
            if (n < 0) {
                free(buf);
                return -1;
            }
            *out_buf = buf;
            *out_len = (size_t)n;
            *out_cap = (size_t)fsize;
            return 1;
        }
    }

    size_t cap = CAIRN_VFS_INIT_READ_CAP;
    for (;;) {
        uint8_t *buf = (uint8_t *)malloc(cap);
        if (buf == NULL) {
            return -1;
        }
        int64_t n = (kind == CAIRN_BACKEND_FS)
            ? cairn_fs_read(key, buf, cap)
            : cairn_store_get(key, buf, cap);

        if (n < 0) {
            free(buf);
            if (n == CAIRN_ERR_OVERFLOW && cap < CAIRN_VFS_MAX_DB_BYTES) {
                cap = (cap <= CAIRN_VFS_MAX_DB_BYTES / 2U) ? (cap * 2U) : CAIRN_VFS_MAX_DB_BYTES;
                continue;
            }
            /* Object / file does not exist yet. */
            return 0;
        }

        if ((size_t)n < cap) {
            *out_buf = buf;
            *out_len = (size_t)n;
            *out_cap = cap;
            return 1;
        }

        /* Buffer filled completely: grow and re-read to ensure full image. */
        free(buf);
        if (cap >= CAIRN_VFS_MAX_DB_BYTES) {
            return -1;
        }
        cap = (cap <= CAIRN_VFS_MAX_DB_BYTES / 2U) ? (cap * 2U) : CAIRN_VFS_MAX_DB_BYTES;
    }
}

static int backend_flush(cairn_vfs_file_t *f) {
    if (!f->dirty || f->readonly || f->kind == CAIRN_BACKEND_MEM) {
        return SQLITE_OK;
    }
    static const uint8_t empty_byte[1] = { 0U };
    const uint8_t *payload = (f->len > 0U && f->buf != NULL) ? f->buf : empty_byte;
    int64_t rc = (f->kind == CAIRN_BACKEND_FS)
        ? cairn_fs_write(f->path, payload, f->len)
        : cairn_store_put(f->path, payload, f->len);
    if (rc < 0) {
        return SQLITE_IOERR_FSYNC;
    }
    f->dirty = 0;
    return SQLITE_OK;
}

/* -------------------------------------------------------------------------
 * sqlite3_io_methods implementation
 * ------------------------------------------------------------------------- */

static int cairn_io_close(sqlite3_file *pFile) {
    cairn_vfs_file_t *f = (cairn_vfs_file_t *)pFile;
    int rc = SQLITE_OK;

    if (f->journal_slot >= 0) {
        if (f->delete_on_close) {
            journal_release_slot(f->journal_slot);
        }
        f->journal_slot = -1;
        return SQLITE_OK;
    }

    if (f->dirty && !f->readonly && !f->delete_on_close) {
        rc = backend_flush(f);
    }

    if (f->delete_on_close) {
        if (f->kind == CAIRN_BACKEND_FS) {
            (void)cairn_fs_remove_str(f->path);
        } else if (f->kind == CAIRN_BACKEND_STORE) {
            (void)cairn_store_delete_str(f->path);
        }
    }

    free(f->buf);
    f->buf = NULL;
    f->len = 0U;
    f->cap = 0U;
    return rc;
}

static int cairn_io_read(sqlite3_file *pFile, void *zBuf, int iAmt, sqlite3_int64 iOfst) {
    cairn_vfs_file_t *f = (cairn_vfs_file_t *)pFile;
    if (iAmt < 0 || iOfst < 0) {
        return SQLITE_IOERR_READ;
    }
    if (iAmt == 0) {
        return SQLITE_OK;
    }

    uint8_t **pbuf;
    size_t *plen;
    size_t *pcap;
    file_get_buf(f, &pbuf, &plen, &pcap);

    size_t ofst = (size_t)iOfst;
    size_t amt = (size_t)iAmt;

    if (ofst >= *plen) {
        memset(zBuf, 0, amt);
        return SQLITE_IOERR_SHORT_READ;
    }

    size_t avail = *plen - ofst;
    if (avail >= amt) {
        memcpy(zBuf, (*pbuf) + ofst, amt);
        return SQLITE_OK;
    }

    memcpy(zBuf, (*pbuf) + ofst, avail);
    memset(((uint8_t *)zBuf) + avail, 0, amt - avail);
    return SQLITE_IOERR_SHORT_READ;
}

static int cairn_io_write(sqlite3_file *pFile, const void *zBuf, int iAmt, sqlite3_int64 iOfst) {
    cairn_vfs_file_t *f = (cairn_vfs_file_t *)pFile;
    if (f->readonly) {
        return SQLITE_READONLY;
    }
    if (iAmt < 0 || iOfst < 0) {
        return SQLITE_IOERR_WRITE;
    }
    if (iAmt == 0) {
        return SQLITE_OK;
    }

    uint8_t **pbuf;
    size_t *plen;
    size_t *pcap;
    file_get_buf(f, &pbuf, &plen, &pcap);

    size_t ofst = (size_t)iOfst;
    size_t amt = (size_t)iAmt;
    if (ofst > CAIRN_VFS_MAX_DB_BYTES || amt > CAIRN_VFS_MAX_DB_BYTES - ofst) {
        return SQLITE_FULL;
    }
    size_t end = ofst + amt;
    int rc = buf_ensure(pbuf, pcap, end);
    if (rc != SQLITE_OK) {
        return rc;
    }
    if (ofst > *plen) {
        memset((*pbuf) + *plen, 0, ofst - *plen);
    }
    memcpy((*pbuf) + ofst, zBuf, amt);
    if (end > *plen) {
        *plen = end;
    }
    f->dirty = 1;
    return SQLITE_OK;
}

static int cairn_io_truncate(sqlite3_file *pFile, sqlite3_int64 size) {
    cairn_vfs_file_t *f = (cairn_vfs_file_t *)pFile;
    if (f->readonly) {
        return SQLITE_READONLY;
    }
    if (size < 0) {
        return SQLITE_IOERR_TRUNCATE;
    }

    uint8_t **pbuf;
    size_t *plen;
    size_t *pcap;
    file_get_buf(f, &pbuf, &plen, &pcap);

    size_t target = (size_t)size;
    if (target < *plen) {
        *plen = target;
        f->dirty = 1;
    }
    return SQLITE_OK;
}

static int cairn_io_sync(sqlite3_file *pFile, int flags) {
    (void)flags;
    cairn_vfs_file_t *f = (cairn_vfs_file_t *)pFile;
    if (f->journal_slot >= 0 || f->kind == CAIRN_BACKEND_MEM) {
        return SQLITE_OK;
    }
    return backend_flush(f);
}

static int cairn_io_file_size(sqlite3_file *pFile, sqlite3_int64 *pSize) {
    cairn_vfs_file_t *f = (cairn_vfs_file_t *)pFile;
    uint8_t **pbuf;
    size_t *plen;
    size_t *pcap;
    file_get_buf(f, &pbuf, &plen, &pcap);
    *pSize = (sqlite3_int64)(*plen);
    return SQLITE_OK;
}

static int cairn_io_lock(sqlite3_file *pFile, int eLock) {
    cairn_vfs_file_t *f = (cairn_vfs_file_t *)pFile;
    f->lock_level = eLock;
    return SQLITE_OK;
}

static int cairn_io_unlock(sqlite3_file *pFile, int eLock) {
    cairn_vfs_file_t *f = (cairn_vfs_file_t *)pFile;
    f->lock_level = eLock;
    return SQLITE_OK;
}

static int cairn_io_check_reserved_lock(sqlite3_file *pFile, int *pResOut) {
    (void)pFile;
    *pResOut = 0;
    return SQLITE_OK;
}

static int cairn_io_file_control(sqlite3_file *pFile, int op, void *pArg) {
    cairn_vfs_file_t *f = (cairn_vfs_file_t *)pFile;
    switch (op) {
        case SQLITE_FCNTL_LOCKSTATE:
            if (pArg != NULL) {
                *(int *)pArg = f->lock_level;
            }
            return SQLITE_OK;
        case SQLITE_FCNTL_SIZE_HINT:
            if (pArg != NULL && !f->readonly) {
                sqlite3_int64 hint = *(sqlite3_int64 *)pArg;
                if (hint > 0 && (size_t)hint <= CAIRN_VFS_MAX_DB_BYTES) {
                    uint8_t **pbuf;
                    size_t *plen;
                    size_t *pcap;
                    file_get_buf(f, &pbuf, &plen, &pcap);
                    (void)buf_ensure(pbuf, pcap, (size_t)hint);
                }
            }
            return SQLITE_OK;
        case SQLITE_FCNTL_CHUNK_SIZE:
        case SQLITE_FCNTL_SYNC:
        case SQLITE_FCNTL_COMMIT_PHASETWO:
            return SQLITE_OK;
        default:
            return SQLITE_NOTFOUND;
    }
}

static int cairn_io_sector_size(sqlite3_file *pFile) {
    (void)pFile;
    return 4096;
}

static int cairn_io_device_characteristics(sqlite3_file *pFile) {
    (void)pFile;
    return SQLITE_IOCAP_ATOMIC
         | SQLITE_IOCAP_SAFE_APPEND
         | SQLITE_IOCAP_SEQUENTIAL
         | SQLITE_IOCAP_POWERSAFE_OVERWRITE;
}

static const sqlite3_io_methods g_cairn_io_methods = {
    1,                                /* iVersion */
    cairn_io_close,
    cairn_io_read,
    cairn_io_write,
    cairn_io_truncate,
    cairn_io_sync,
    cairn_io_file_size,
    cairn_io_lock,
    cairn_io_unlock,
    cairn_io_check_reserved_lock,
    cairn_io_file_control,
    cairn_io_sector_size,
    cairn_io_device_characteristics,
    NULL,                             /* xShmMap */
    NULL,                             /* xShmLock */
    NULL,                             /* xShmBarrier */
    NULL,                             /* xShmUnmap */
    NULL,                             /* xFetch */
    NULL                              /* xUnfetch */
};

/* -------------------------------------------------------------------------
 * sqlite3_vfs implementation
 * ------------------------------------------------------------------------- */

static int cairn_vfs_open(sqlite3_vfs *pVfs, const char *zName, sqlite3_file *pFile,
                          int flags, int *pOutFlags) {
    (void)pVfs;
    cairn_vfs_file_t *f = (cairn_vfs_file_t *)pFile;
    memset(f, 0, sizeof(*f));
    f->journal_slot = -1;
    f->readonly = (flags & SQLITE_OPEN_READONLY) != 0;
    f->delete_on_close = (flags & SQLITE_OPEN_DELETEONCLOSE) != 0;

    if (is_named_journal_flag(flags) && zName != NULL && zName[0] != '\0') {
        int slot = journal_open_or_create(zName, (flags & SQLITE_OPEN_CREATE) != 0);
        if (slot < 0) {
            return SQLITE_CANTOPEN;
        }
        f->kind = CAIRN_BACKEND_MEM;
        f->journal_slot = slot;
        f->base.pMethods = &g_cairn_io_methods;
        if (pOutFlags != NULL) {
            *pOutFlags = flags;
        }
        return SQLITE_OK;
    }

    if (is_transient_flag(flags) || zName == NULL || zName[0] == '\0'
        || strcmp(zName, ":memory:") == 0) {
        f->kind = CAIRN_BACKEND_MEM;
        f->base.pMethods = &g_cairn_io_methods;
        if (pOutFlags != NULL) {
            *pOutFlags = flags;
        }
        return SQLITE_OK;
    }

    f->kind = classify_path(zName, f->path, sizeof(f->path));
    if (f->kind == CAIRN_BACKEND_MEM) {
        f->base.pMethods = &g_cairn_io_methods;
        if (pOutFlags != NULL) {
            *pOutFlags = flags;
        }
        return SQLITE_OK;
    }

    int loaded = backend_load_growing(f->kind, f->path, &f->buf, &f->len, &f->cap);
    if (loaded < 0) {
        return SQLITE_CANTOPEN;
    }
    if (loaded == 0 && (flags & SQLITE_OPEN_CREATE) == 0) {
        return SQLITE_CANTOPEN;
    }

    f->base.pMethods = &g_cairn_io_methods;
    if (pOutFlags != NULL) {
        *pOutFlags = flags;
    }
    return SQLITE_OK;
}

static int cairn_vfs_delete(sqlite3_vfs *pVfs, const char *zName, int syncDir) {
    (void)pVfs;
    (void)syncDir;
    if (zName == NULL || zName[0] == '\0') {
        return SQLITE_OK;
    }

    int slot = journal_find(zName);
    if (slot >= 0) {
        journal_release_slot(slot);
        return SQLITE_OK;
    }

    if (has_suffix(zName, "-journal") || has_suffix(zName, "-wal") || has_suffix(zName, "-shm")) {
        return SQLITE_IOERR_DELETE_NOENT;
    }

    char key[CAIRN_VFS_MAX_PATH];
    cairn_backend_kind_t kind = classify_path(zName, key, sizeof(key));
    if (kind == CAIRN_BACKEND_FS) {
        int64_t rc = cairn_fs_remove_str(key);
        return (rc >= 0) ? SQLITE_OK : SQLITE_IOERR_DELETE_NOENT;
    }
    if (kind == CAIRN_BACKEND_STORE) {
        int64_t rc = cairn_store_delete_str(key);
        return (rc >= 0) ? SQLITE_OK : SQLITE_IOERR_DELETE_NOENT;
    }
    return SQLITE_OK;
}

static int cairn_vfs_access(sqlite3_vfs *pVfs, const char *zName, int flags, int *pResOut) {
    (void)pVfs;
    (void)flags;
    *pResOut = 0;

    if (zName == NULL || zName[0] == '\0') {
        return SQLITE_OK;
    }

    if (journal_find(zName) >= 0) {
        *pResOut = 1;
        return SQLITE_OK;
    }

    if (has_suffix(zName, "-journal") || has_suffix(zName, "-wal") || has_suffix(zName, "-shm")) {
        *pResOut = 0;
        return SQLITE_OK;
    }

    char key[CAIRN_VFS_MAX_PATH];
    cairn_backend_kind_t kind = classify_path(zName, key, sizeof(key));
    if (kind == CAIRN_BACKEND_FS) {
        uint8_t is_dir = 0U;
        uint64_t fsize = 0U;
        if (cairn_fs_stat_str(key, &is_dir, &fsize) == 0 && is_dir == 0U) {
            *pResOut = 1;
            return SQLITE_OK;
        }
        uint8_t probe[1];
        int64_t rc = cairn_fs_read(key, probe, sizeof(probe));
        *pResOut = (rc >= 0 || rc == CAIRN_ERR_OVERFLOW) ? 1 : 0;
        return SQLITE_OK;
    }
    if (kind == CAIRN_BACKEND_STORE) {
        uint8_t probe[1];
        int64_t rc = cairn_store_get(key, probe, sizeof(probe));
        *pResOut = (rc >= 0 || rc == CAIRN_ERR_OVERFLOW) ? 1 : 0;
        return SQLITE_OK;
    }
    return SQLITE_OK;
}

static int cairn_vfs_full_pathname(sqlite3_vfs *pVfs, const char *zName, int nOut, char *zOut) {
    (void)pVfs;
    if (zName == NULL || nOut <= 0 || zOut == NULL) {
        return SQLITE_CANTOPEN_FULLPATH;
    }
    size_t len = strlen(zName);
    if (len >= (size_t)nOut) {
        return SQLITE_CANTOPEN_FULLPATH;
    }
    memcpy(zOut, zName, len + 1U);
    return SQLITE_OK;
}

static int cairn_vfs_randomness(sqlite3_vfs *pVfs, int nByte, char *zOut) {
    (void)pVfs;
    if (nByte <= 0 || zOut == NULL) {
        return 0;
    }
    int64_t rc = cairn_random_fill((uint8_t *)zOut, (size_t)nByte);
    if (rc >= 0) {
        return nByte;
    }

    /* Fallback xorshift64* seeded from monotonic clock if hardware RNG is unavailable. */
    uint64_t s = g_prng_state ^ cairn_clock_ns() ^ ((uint64_t)(uintptr_t)zOut);
    if (s == 0ULL) {
        s = 0x2545f4914f6cdd1dULL;
    }
    for (int i = 0; i < nByte; ++i) {
        s ^= s >> 12;
        s ^= s << 25;
        s ^= s >> 27;
        uint64_t v = s * 0x2545f4914f6cdd1dULL;
        zOut[i] = (char)(v >> 56);
    }
    g_prng_state = s;
    return nByte;
}

static int cairn_vfs_sleep(sqlite3_vfs *pVfs, int microseconds) {
    (void)pVfs;
    if (microseconds > 0) {
        cairn_sleep_ns((uint64_t)microseconds * 1000ULL);
    }
    return microseconds;
}

static sqlite3_int64 cairn_current_jd_ms(void) {
    uint64_t wall_secs = cairn_wall_clock_unix_secs();
    uint64_t mono_ns = cairn_clock_ns();
    if (wall_secs > 0ULL) {
        uint64_t subsec_ms = (mono_ns % 1000000000ULL) / 1000000ULL;
        return SQLITE_UNIX_EPOCH_JD_MS + (sqlite3_int64)wall_secs * 1000LL + (sqlite3_int64)subsec_ms;
    }
    /* Fallback when hardware RTC is unavailable: monotonic milliseconds since Unix epoch. */
    return SQLITE_UNIX_EPOCH_JD_MS + (sqlite3_int64)(mono_ns / 1000000ULL);
}

static int cairn_vfs_current_time_int64(sqlite3_vfs *pVfs, sqlite3_int64 *piNow) {
    (void)pVfs;
    if (piNow != NULL) {
        *piNow = cairn_current_jd_ms();
    }
    return SQLITE_OK;
}

static int cairn_vfs_current_time(sqlite3_vfs *pVfs, double *prNow) {
    (void)pVfs;
    if (prNow != NULL) {
        *prNow = (double)cairn_current_jd_ms() / 86400000.0;
    }
    return SQLITE_OK;
}

static int cairn_vfs_get_last_error(sqlite3_vfs *pVfs, int nBuf, char *zBuf) {
    (void)pVfs;
    if (nBuf > 0 && zBuf != NULL) {
        zBuf[0] = '\0';
    }
    return 0;
}

static sqlite3_vfs g_cairn_vfs = {
    2,                                /* iVersion */
    (int)sizeof(cairn_vfs_file_t),    /* szOsFile */
    (int)CAIRN_VFS_MAX_PATH,          /* mxPathname */
    NULL,                             /* pNext */
    "cairn",                          /* zName */
    NULL,                             /* pAppData */
    cairn_vfs_open,
    cairn_vfs_delete,
    cairn_vfs_access,
    cairn_vfs_full_pathname,
    NULL,                             /* xDlOpen */
    NULL,                             /* xDlError */
    NULL,                             /* xDlSym */
    NULL,                             /* xDlClose */
    cairn_vfs_randomness,
    cairn_vfs_sleep,
    cairn_vfs_current_time,
    cairn_vfs_get_last_error,
    cairn_vfs_current_time_int64,
    NULL,                             /* xSetSystemCall */
    NULL,                             /* xGetSystemCall */
    NULL                              /* xNextSystemCall */
};

int sqlite3_os_init(void) {
    memset(g_journals, 0, sizeof(g_journals));
    return sqlite3_vfs_register(&g_cairn_vfs, 1);
}

int sqlite3_os_end(void) {
    for (size_t i = 0U; i < CAIRN_VFS_MAX_JOURNALS; ++i) {
        journal_release_slot((int)i);
    }
    return SQLITE_OK;
}
