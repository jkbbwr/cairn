#include <ctype.h>
#include <errno.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "cairn_app.h"
#include "cairn_libc_internal.h"

/* -------------------------------------------------------------------------
 * Freestanding allocator: DemandZeroHeap primary + static free-list fallback
 * ------------------------------------------------------------------------- */

#define HDR_TAG_CAIRN    0xCA1A0001UL
#define HDR_TAG_FALLBACK 0xCA1A0002UL

typedef struct {
    size_t req_size;
    size_t tag;
} cairn_alloc_hdr_t;

_Static_assert(sizeof(cairn_alloc_hdr_t) == 16, "allocator header must be 16 bytes");

/* 128 KiB static fallback arena used only if DemandZeroHeap is unavailable. */
#define FALLBACK_ARENA_BYTES (128U * 1024U)

typedef struct fb_block {
    size_t size; /* payload bytes following this header */
    struct fb_block *next;
    uint32_t is_free;
    uint32_t _pad;
} fb_block_t;

_Static_assert(sizeof(fb_block_t) == 24 || sizeof(fb_block_t) == 32, "fb_block_t size");

static _Alignas(16) uint8_t s_fb_arena[FALLBACK_ARENA_BYTES];
static fb_block_t *s_fb_head = NULL;

static size_t align_up_16(size_t n) {
    return (n + 15U) & ~(size_t)15U;
}

static size_t fb_hdr_stride(void) {
    return align_up_16(sizeof(fb_block_t));
}

static void fb_init_once(void) {
    if (s_fb_head != NULL) {
        return;
    }
    size_t stride = fb_hdr_stride();
    s_fb_head = (fb_block_t *)(void *)s_fb_arena;
    s_fb_head->size = FALLBACK_ARENA_BYTES - stride;
    s_fb_head->next = NULL;
    s_fb_head->is_free = 1U;
    s_fb_head->_pad = 0U;
}

static void *fb_alloc(size_t total_bytes) {
    fb_init_once();
    size_t need = align_up_16(total_bytes);
    size_t stride = fb_hdr_stride();
    if (need < total_bytes) {
        return NULL;
    }

    for (fb_block_t *cur = s_fb_head; cur != NULL; cur = cur->next) {
        if (!cur->is_free || cur->size < need) {
            continue;
        }
        if (cur->size >= need + stride + 16U) {
            uint8_t *base = (uint8_t *)cur;
            fb_block_t *split = (fb_block_t *)(void *)(base + stride + need);
            split->size = cur->size - need - stride;
            split->next = cur->next;
            split->is_free = 1U;
            split->_pad = 0U;
            cur->size = need;
            cur->next = split;
        }
        cur->is_free = 0U;
        return (void *)((uint8_t *)cur + stride);
    }
    return NULL;
}

static void fb_free(void *raw) {
    if (raw == NULL || s_fb_head == NULL) {
        return;
    }
    size_t stride = fb_hdr_stride();
    fb_block_t *blk = (fb_block_t *)(void *)((uint8_t *)raw - stride);
    blk->is_free = 1U;

    /* Coalesce adjacent free blocks. */
    for (fb_block_t *cur = s_fb_head; cur != NULL && cur->next != NULL; ) {
        if (cur->is_free && cur->next->is_free) {
            cur->size += stride + cur->next->size;
            cur->next = cur->next->next;
        } else {
            cur = cur->next;
        }
    }
}

void *malloc(size_t size) {
    size_t payload = size > 0U ? size : 1U;
    if (payload > SIZE_MAX - sizeof(cairn_alloc_hdr_t)) {
        errno = ENOMEM;
        return NULL;
    }
    size_t total = sizeof(cairn_alloc_hdr_t) + payload;

    uint8_t *raw = cairn_alloc(total, 16U);
    if (raw != NULL) {
        cairn_alloc_hdr_t *hdr = (cairn_alloc_hdr_t *)(void *)raw;
        hdr->req_size = size;
        hdr->tag = HDR_TAG_CAIRN;
        return (void *)(hdr + 1);
    }

    raw = (uint8_t *)fb_alloc(total);
    if (raw != NULL) {
        cairn_alloc_hdr_t *hdr = (cairn_alloc_hdr_t *)(void *)raw;
        hdr->req_size = size;
        hdr->tag = HDR_TAG_FALLBACK;
        return (void *)(hdr + 1);
    }

    errno = ENOMEM;
    return NULL;
}

void *calloc(size_t nmemb, size_t size) {
    if (nmemb != 0U && size > SIZE_MAX / nmemb) {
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
    cairn_alloc_hdr_t *hdr = ((cairn_alloc_hdr_t *)ptr) - 1;
    if (hdr->tag == HDR_TAG_CAIRN) {
        size_t payload = hdr->req_size > 0U ? hdr->req_size : 1U;
        size_t total = sizeof(cairn_alloc_hdr_t) + payload;
        hdr->tag = 0U;
        cairn_free((uint8_t *)hdr, total, 16U);
    } else if (hdr->tag == HDR_TAG_FALLBACK) {
        hdr->tag = 0U;
        fb_free((void *)hdr);
    }
}

void *realloc(void *ptr, size_t size) {
    if (ptr == NULL) {
        return malloc(size);
    }
    if (size == 0U) {
        free(ptr);
        return NULL;
    }
    cairn_alloc_hdr_t *hdr = ((cairn_alloc_hdr_t *)ptr) - 1;
    size_t old_size = hdr->req_size;
    void *next = malloc(size);
    if (next == NULL) {
        return NULL;
    }
    size_t copy_n = old_size < size ? old_size : size;
    if (copy_n > 0U) {
        memcpy(next, ptr, copy_n);
    }
    free(ptr);
    return next;
}

/* -------------------------------------------------------------------------
 * Numeric conversions
 * ------------------------------------------------------------------------- */

static int digit_value(int c) {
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

static unsigned long long parse_ull(const char *nptr, char **endptr, int base, int *out_neg, int *out_ovf) {
    const char *p = nptr;
    *out_neg = 0;
    *out_ovf = 0;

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
        if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X') && digit_value((unsigned char)p[2]) >= 0 &&
            digit_value((unsigned char)p[2]) < 16) {
            base = 16;
            p += 2;
        } else if (p[0] == '0') {
            base = 8;
        } else {
            base = 10;
        }
    } else if (base == 16 && p[0] == '0' && (p[1] == 'x' || p[1] == 'X') &&
               digit_value((unsigned char)p[2]) >= 0 && digit_value((unsigned char)p[2]) < 16) {
        p += 2;
    }

    const char *digits_start = p;
    unsigned long long acc = 0ULL;
    unsigned long long ubase = (unsigned long long)base;
    unsigned long long cutoff = ULLONG_MAX / ubase;
    unsigned long long cutlim = ULLONG_MAX % ubase;

    for (;;) {
        int d = digit_value((unsigned char)*p);
        if (d < 0 || d >= base) {
            break;
        }
        if (acc > cutoff || (acc == cutoff && (unsigned long long)d > cutlim)) {
            *out_ovf = 1;
            acc = ULLONG_MAX;
        } else {
            acc = acc * ubase + (unsigned long long)d;
        }
        ++p;
    }

    if (endptr != NULL) {
        *endptr = (char *)(p == digits_start ? nptr : p);
    }
    return acc;
}

unsigned long long strtoull(const char *nptr, char **endptr, int base) {
    int neg = 0;
    int ovf = 0;
    unsigned long long val = parse_ull(nptr, endptr, base, &neg, &ovf);
    if (ovf) {
        errno = ERANGE;
        return ULLONG_MAX;
    }
    return neg ? (0ULL - val) : val;
}

long long strtoll(const char *nptr, char **endptr, int base) {
    int neg = 0;
    int ovf = 0;
    unsigned long long val = parse_ull(nptr, endptr, base, &neg, &ovf);
    if (neg) {
        unsigned long long limit = (unsigned long long)LLONG_MAX + 1ULL;
        if (ovf || val > limit) {
            errno = ERANGE;
            return LLONG_MIN;
        }
        if (val == limit) {
            return LLONG_MIN;
        }
        return -(long long)val;
    }
    if (ovf || val > (unsigned long long)LLONG_MAX) {
        errno = ERANGE;
        return LLONG_MAX;
    }
    return (long long)val;
}

unsigned long strtoul(const char *nptr, char **endptr, int base) {
    int neg = 0;
    int ovf = 0;
    unsigned long long val = parse_ull(nptr, endptr, base, &neg, &ovf);
    if (ovf || val > (unsigned long long)ULONG_MAX) {
        errno = ERANGE;
        return ULONG_MAX;
    }
    unsigned long r = (unsigned long)val;
    return neg ? (0UL - r) : r;
}

long strtol(const char *nptr, char **endptr, int base) {
    int neg = 0;
    int ovf = 0;
    unsigned long long val = parse_ull(nptr, endptr, base, &neg, &ovf);
    if (neg) {
        unsigned long long limit = (unsigned long long)LONG_MAX + 1ULL;
        if (ovf || val > limit) {
            errno = ERANGE;
            return LONG_MIN;
        }
        if (val == limit) {
            return LONG_MIN;
        }
        return -(long)val;
    }
    if (ovf || val > (unsigned long long)LONG_MAX) {
        errno = ERANGE;
        return LONG_MAX;
    }
    return (long)val;
}

int atoi(const char *nptr) {
    return (int)strtol(nptr, NULL, 10);
}

long atol(const char *nptr) {
    return strtol(nptr, NULL, 10);
}

long long atoll(const char *nptr) {
    return strtoll(nptr, NULL, 10);
}

int abs(int x) {
    return x < 0 ? -x : x;
}

long labs(long x) {
    return x < 0 ? -x : x;
}

long long llabs(long long x) {
    return x < 0 ? -x : x;
}

/* -------------------------------------------------------------------------
 * In-place O(n log n) heapsort qsort & binary search
 * ------------------------------------------------------------------------- */

static void swap_bytes(unsigned char *a, unsigned char *b, size_t size) {
    for (size_t i = 0; i < size; ++i) {
        unsigned char tmp = a[i];
        a[i] = b[i];
        b[i] = tmp;
    }
}

static void sift_down(unsigned char *arr, size_t start, size_t end, size_t size,
                      int (*compar)(const void *, const void *)) {
    size_t root = start;
    while (2U * root + 1U <= end) {
        size_t child = 2U * root + 1U;
        size_t swap_idx = root;

        if (compar(arr + swap_idx * size, arr + child * size) < 0) {
            swap_idx = child;
        }
        if (child + 1U <= end && compar(arr + swap_idx * size, arr + (child + 1U) * size) < 0) {
            swap_idx = child + 1U;
        }
        if (swap_idx == root) {
            return;
        }
        swap_bytes(arr + root * size, arr + swap_idx * size, size);
        root = swap_idx;
    }
}

void qsort(void *base, size_t nmemb, size_t size,
           int (*compar)(const void *, const void *)) {
    if (base == NULL || compar == NULL || nmemb < 2U || size == 0U) {
        return;
    }
    unsigned char *arr = (unsigned char *)base;

    /* Build max-heap. */
    size_t start = nmemb / 2U;
    while (start > 0U) {
        --start;
        sift_down(arr, start, nmemb - 1U, size, compar);
    }

    /* Extract max elements one by one. */
    size_t end = nmemb - 1U;
    while (end > 0U) {
        swap_bytes(arr, arr + end * size, size);
        --end;
        sift_down(arr, 0U, end, size, compar);
    }
}

void *bsearch(const void *key, const void *base, size_t nmemb, size_t size,
              int (*compar)(const void *, const void *)) {
    if (key == NULL || base == NULL || compar == NULL || nmemb == 0U || size == 0U) {
        return NULL;
    }
    const unsigned char *arr = (const unsigned char *)base;
    size_t lo = 0U;
    size_t hi = nmemb;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2U;
        const void *elem = arr + mid * size;
        int cmp = compar(key, elem);
        if (cmp == 0) {
            return (void *)elem;
        }
        if (cmp < 0) {
            hi = mid;
        } else {
            lo = mid + 1U;
        }
    }
    return NULL;
}

/* -------------------------------------------------------------------------
 * Process environment hydrated from Cairn LaunchBlock slot 15
 * ------------------------------------------------------------------------- */

#define CAIRN_LIBC_ENV_MAX      32U
#define CAIRN_LIBC_ENV_KEY_MAX  64U
#define CAIRN_LIBC_ENV_VAL_MAX  192U

#define LAUNCH_SLAB_SLOT_IDX    15U
#define LAUNCH_MAGIC            0x4341524EU
#define LAUNCH_FLAG_HAS_PROPS   (1U << 1)
#define LAUNCH_PROP_MAGIC       0x50524F50U
#define LAUNCH_PROP_STR         1U
#define LAUNCH_PROP_INT         2U
#define LAUNCH_PROP_BOOL        3U
#define LAUNCH_PROP_CAP         4U

typedef struct {
    uint32_t tag;
    uint32_t grant_id;
    uint64_t seq_token;
} cairn_launch_grant_t;

typedef struct {
    uint32_t magic;
    uint32_t flags;
    uint32_t argc;
    uint32_t grant_count;
    uint16_t arg_offsets[CAIRN_LAUNCH_MAX_ARGS];
    uint16_t arg_lens[CAIRN_LAUNCH_MAX_ARGS];
    cairn_launch_grant_t grants[CAIRN_LAUNCH_MAX_GRANTS];
} cairn_launch_hdr_t;

_Static_assert(sizeof(cairn_launch_hdr_t) == 208, "LaunchHeader ABI size must be 208 bytes");

typedef struct {
    uint8_t in_use;
    char key[CAIRN_LIBC_ENV_KEY_MAX];
    char val[CAIRN_LIBC_ENV_VAL_MAX];
} cairn_env_entry_t;

static cairn_env_entry_t s_env_table[CAIRN_LIBC_ENV_MAX];

static uint16_t read_le16(const uint8_t *p) {
    return (uint16_t)((uint16_t)p[0] | ((uint16_t)p[1] << 8));
}

static uint32_t read_le32(const uint8_t *p) {
    return (uint32_t)p[0]
        | ((uint32_t)p[1] << 8)
        | ((uint32_t)p[2] << 16)
        | ((uint32_t)p[3] << 24);
}

static uint64_t read_le64(const uint8_t *p) {
    return (uint64_t)read_le32(p) | ((uint64_t)read_le32(p + 4) << 32);
}

static void fmt_i64_dec(int64_t val, char *out, size_t cap) {
    if (cap == 0U) {
        return;
    }
    char tmp[24];
    size_t n = 0U;
    uint64_t mag;
    int neg = 0;
    if (val < 0) {
        neg = 1;
        mag = (uint64_t)(-(val + 1)) + 1ULL;
    } else {
        mag = (uint64_t)val;
    }
    if (mag == 0ULL) {
        tmp[n++] = '0';
    } else {
        while (mag > 0ULL && n < sizeof(tmp)) {
            tmp[n++] = (char)('0' + (mag % 10ULL));
            mag /= 10ULL;
        }
    }
    size_t pos = 0U;
    if (neg && pos + 1U < cap) {
        out[pos++] = '-';
    }
    while (n > 0U && pos + 1U < cap) {
        out[pos++] = tmp[--n];
    }
    out[pos] = '\0';
}

static void fmt_u64_dec(uint64_t val, char *out, size_t cap) {
    if (cap == 0U) {
        return;
    }
    char tmp[24];
    size_t n = 0U;
    if (val == 0ULL) {
        tmp[n++] = '0';
    } else {
        while (val > 0ULL && n < sizeof(tmp)) {
            tmp[n++] = (char)('0' + (val % 10ULL));
            val /= 10ULL;
        }
    }
    size_t pos = 0U;
    while (n > 0U && pos + 1U < cap) {
        out[pos++] = tmp[--n];
    }
    out[pos] = '\0';
}

static int env_put_n(const char *key, size_t key_len, const char *val, size_t val_len, int overwrite) {
    if (key == NULL || key_len == 0U || key_len >= CAIRN_LIBC_ENV_KEY_MAX) {
        return -1;
    }
    if (val_len >= CAIRN_LIBC_ENV_VAL_MAX) {
        val_len = CAIRN_LIBC_ENV_VAL_MAX - 1U;
    }

    int free_idx = -1;
    for (size_t i = 0; i < CAIRN_LIBC_ENV_MAX; ++i) {
        if (s_env_table[i].in_use) {
            if (strlen(s_env_table[i].key) == key_len &&
                memcmp(s_env_table[i].key, key, key_len) == 0) {
                if (!overwrite) {
                    return 0;
                }
                if (val_len > 0U) {
                    memcpy(s_env_table[i].val, val, val_len);
                }
                s_env_table[i].val[val_len] = '\0';
                return 0;
            }
        } else if (free_idx < 0) {
            free_idx = (int)i;
        }
    }

    if (free_idx < 0) {
        errno = ENOMEM;
        return -1;
    }

    cairn_env_entry_t *e = &s_env_table[free_idx];
    e->in_use = 1U;
    memcpy(e->key, key, key_len);
    e->key[key_len] = '\0';
    if (val_len > 0U) {
        memcpy(e->val, val, val_len);
    }
    e->val[val_len] = '\0';
    return 0;
}

void __cairn_libc_env_init(uintptr_t boot_ptr) {
    uintptr_t effective = boot_ptr != 0U ? boot_ptr : CAIRN_USER_BOOTSTRAP_VA;
    const cairn_bootstrap_t *boot = (const cairn_bootstrap_t *)effective;
    if (boot == NULL || boot->slab_va == 0U ||
        boot->slab_slot_count <= LAUNCH_SLAB_SLOT_IDX ||
        boot->slab_slot_size < sizeof(cairn_launch_hdr_t)) {
        return;
    }

    size_t slot_len = (size_t)boot->slab_slot_size;
    const uint8_t *slot = (const uint8_t *)(boot->slab_va + (uintptr_t)LAUNCH_SLAB_SLOT_IDX * slot_len);

    cairn_launch_hdr_t hdr;
    memcpy(&hdr, slot, sizeof(hdr));
    if (hdr.magic != LAUNCH_MAGIC ||
        hdr.argc > CAIRN_LAUNCH_MAX_ARGS ||
        (hdr.flags & LAUNCH_FLAG_HAS_PROPS) == 0U) {
        return;
    }

    size_t arg_end = sizeof(cairn_launch_hdr_t);
    for (uint32_t i = 0; i < hdr.argc; ++i) {
        size_t off = (size_t)hdr.arg_offsets[i];
        size_t len = (size_t)hdr.arg_lens[i];
        if (off < sizeof(cairn_launch_hdr_t) || off > slot_len || len > slot_len - off) {
            return;
        }
        if (off + len > arg_end) {
            arg_end = off + len;
        }
    }

    size_t sec_off = (arg_end + 3U) & ~(size_t)3U;
    if (sec_off + 8U > slot_len) {
        return;
    }
    if (read_le32(slot + sec_off) != LAUNCH_PROP_MAGIC) {
        return;
    }

    uint16_t prop_count = read_le16(slot + sec_off + 4U);
    size_t pos = sec_off + 8U;

    for (uint16_t i = 0; i < prop_count; ++i) {
        if (pos + 4U > slot_len) {
            break;
        }
        uint8_t kind = slot[pos];
        size_t key_len = (size_t)slot[pos + 1U];
        size_t val_len = (size_t)read_le16(slot + pos + 2U);
        pos += 4U;

        if (key_len == 0U || key_len > slot_len - pos) {
            break;
        }
        const char *key = (const char *)(slot + pos);
        pos += key_len;

        if (val_len > slot_len - pos) {
            break;
        }
        const uint8_t *val_bytes = slot + pos;
        pos += val_len;

        char num_buf[32];
        switch (kind) {
            case LAUNCH_PROP_STR:
                (void)env_put_n(key, key_len, (const char *)val_bytes, val_len, 1);
                break;
            case LAUNCH_PROP_INT:
                if (val_len == 8U) {
                    int64_t iv = (int64_t)read_le64(val_bytes);
                    fmt_i64_dec(iv, num_buf, sizeof(num_buf));
                    (void)env_put_n(key, key_len, num_buf, strlen(num_buf), 1);
                }
                break;
            case LAUNCH_PROP_BOOL:
                if (val_len == 1U) {
                    const char *bv = val_bytes[0] != 0U ? "1" : "0";
                    (void)env_put_n(key, key_len, bv, 1U, 1);
                }
                break;
            case LAUNCH_PROP_CAP:
                if (val_len == 4U) {
                    uint32_t cv = read_le32(val_bytes);
                    fmt_u64_dec((uint64_t)cv, num_buf, sizeof(num_buf));
                    (void)env_put_n(key, key_len, num_buf, strlen(num_buf), 1);
                }
                break;
            default:
                break;
        }
    }
}

char *getenv(const char *name) {
    if (name == NULL || name[0] == '\0' || strchr(name, '=') != NULL) {
        return NULL;
    }
    for (size_t i = 0; i < CAIRN_LIBC_ENV_MAX; ++i) {
        if (s_env_table[i].in_use && strcmp(s_env_table[i].key, name) == 0) {
            return s_env_table[i].val;
        }
    }
    return NULL;
}

int setenv(const char *name, const char *value, int overwrite) {
    if (name == NULL || name[0] == '\0' || strchr(name, '=') != NULL || value == NULL) {
        errno = EINVAL;
        return -1;
    }
    return env_put_n(name, strlen(name), value, strlen(value), overwrite);
}

int unsetenv(const char *name) {
    if (name == NULL || name[0] == '\0' || strchr(name, '=') != NULL) {
        errno = EINVAL;
        return -1;
    }
    for (size_t i = 0; i < CAIRN_LIBC_ENV_MAX; ++i) {
        if (s_env_table[i].in_use && strcmp(s_env_table[i].key, name) == 0) {
            s_env_table[i].in_use = 0U;
            return 0;
        }
    }
    return 0;
}

/* -------------------------------------------------------------------------
 * Process termination
 * ------------------------------------------------------------------------- */

_Noreturn void exit(int status) {
    __cairn_libc_stdio_flush_all();
    __cairn_libc_fd_flush_all();
    (void)cairn_flush();
    cairn_app_exit(status);
}

_Noreturn void _Exit(int status) {
    cairn_app_exit(status);
}

_Noreturn void abort(void) {
    __cairn_libc_stdio_flush_all();
    (void)cairn_flush();
    cairn_app_exit(134);
}
