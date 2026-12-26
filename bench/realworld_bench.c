/*
 * Cross-OS Real-World Apples-to-Apples Benchmark (100% Standard C11/POSIX).
 *
 * Compiles with ZERO OS-specific modifications for:
 *   - Native Host POSIX (macOS/Linux `cc -O2`)
 *   - Cairn Layer 1 (`sdk/cairn-libc` `-O2` PIE)
 *   - Unmodified Static Linux `musl` (`zig cc -target aarch64-linux-musl -static -O2`)
 *     executed inside Cairn Layer 2 (`linux-emu`)!
 *
 * Output format:
 *   BENCH|<layer>|<name>|<elapsed_us>|<metric>|<unit>|<checksum_hex16>
 */

#define _POSIX_C_SOURCE 200809L
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

static const uint64_t FNV_OFFSET = 0xcbf29ce484222325ULL;
static const uint64_t FNV_PRIME  = 0x00000100000001b3ULL;

static volatile uint64_t g_sink = 0;

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

static uint64_t fnv1a_bytes(uint64_t h, const uint8_t *p, size_t n) {
    for (size_t i = 0; i < n; i++) {
        h ^= (uint64_t)p[i];
        h *= FNV_PRIME;
    }
    return h;
}

static void emit_bench(
    const char *layer,
    const char *name,
    uint64_t elapsed_ns,
    uint64_t metric,
    const char *unit,
    uint64_t checksum
) {
    uint64_t elapsed_us = elapsed_ns / 1000ULL;
    if (elapsed_us == 0) {
        elapsed_us = 1;
    }
    printf(
        "BENCH|%s|%s|%llu|%llu|%s|%016llx\n",
        layer,
        name,
        (unsigned long long)elapsed_us,
        (unsigned long long)metric,
        unit,
        (unsigned long long)checksum
    );
}

/* -------------------------------------------------------------------------
 * 1. cpu_kv_parse_sort — identical algorithm & checksum to Layer-0 Rust bench!
 * ------------------------------------------------------------------------- */
typedef struct {
    uint32_t score;
    uint8_t  key[16];
    uint8_t  key_len;
    uint64_t val;
} KvRecord;

static size_t write_hex8(char *dst, uint32_t v) {
    static const char HEX[17] = "0123456789abcdef";
    for (int i = 0; i < 8; i++) {
        dst[i] = HEX[(v >> ((7 - i) * 4)) & 0xF];
    }
    return 8;
}

static size_t write_u64_dec(char *dst, uint64_t v) {
    if (v == 0) {
        dst[0] = '0';
        return 1;
    }
    char tmp[24];
    size_t n = 0;
    while (v > 0) {
        tmp[n++] = (char)('0' + (v % 10));
        v /= 10;
    }
    for (size_t i = 0; i < n; i++) {
        dst[i] = tmp[n - 1 - i];
    }
    return n;
}

static size_t format_kv_line(char *dst, uint32_t id_num, uint32_t score, uint64_t val) {
    size_t pos = 0;
    dst[pos++] = 'k';
    pos += write_hex8(dst + pos, id_num);
    memcpy(dst + pos, ",s=", 3);
    pos += 3;
    pos += write_u64_dec(dst + pos, (uint64_t)score);
    memcpy(dst + pos, ",v=", 3);
    pos += 3;
    pos += write_u64_dec(dst + pos, val);
    return pos;
}

static uint64_t parse_u64_ascii(const char *p, size_t n) {
    uint64_t out = 0;
    for (size_t i = 0; i < n; i++) {
        char c = p[i];
        if (c >= '0' && c <= '9') {
            out = out * 10ULL + (uint64_t)(c - '0');
        } else {
            break;
        }
    }
    return out;
}

static KvRecord parse_kv_line(const char *line, size_t len) {
    KvRecord r;
    memset(&r, 0, sizeof(r));
    size_t i = 0;
    while (i < len && line[i] != ',') {
        if (r.key_len < 16) {
            r.key[r.key_len++] = (uint8_t)line[i];
        }
        i++;
    }
    size_t s_start = (i + 3 < len) ? (i + 3) : len;
    size_t j = s_start;
    while (j < len && line[j] != ',') {
        j++;
    }
    r.score = (uint32_t)parse_u64_ascii(line + s_start, j - s_start);
    size_t v_start = (j + 3 < len) ? (j + 3) : len;
    r.val = parse_u64_ascii(line + v_start, len - v_start);
    return r;
}

static int cmp_kv(const void *pa, const void *pb) {
    const KvRecord *a = (const KvRecord *)pa;
    const KvRecord *b = (const KvRecord *)pb;
    if (a->score != b->score) {
        return (a->score < b->score) ? 1 : -1;
    }
    size_t min_len = (a->key_len < b->key_len) ? a->key_len : b->key_len;
    int c = memcmp(a->key, b->key, min_len);
    if (c != 0) {
        return c;
    }
    if (a->key_len != b->key_len) {
        return (a->key_len < b->key_len) ? -1 : 1;
    }
    return 0;
}

static void bench_cpu_kv_parse_sort(const char *layer) {
    enum { N = 20000 };
    uint64_t t0 = now_ns();
    KvRecord *recs = (KvRecord *)malloc((size_t)N * sizeof(KvRecord));
    if (!recs) {
        emit_bench(layer, "cpu_kv_parse_sort", 1, 0, "ERR", 0);
        return;
    }
    uint64_t rng = 0x123456789abcdef0ULL;
    char line[64];
    for (uint32_t i = 0; i < N; i++) {
        uint64_t r = xorshift64(&rng);
        uint32_t score = (uint32_t)(r & 0xFFFFU);
        uint64_t val = (r >> 16) & 0xFFFFFFFFULL;
        uint32_t id_num = (i * 2654435761U) ^ (score << 8);
        size_t len = format_kv_line(line, id_num, score, val);
        recs[i] = parse_kv_line(line, len);
    }
    qsort(recs, (size_t)N, sizeof(KvRecord), cmp_kv);

    uint64_t hash = FNV_OFFSET;
    for (size_t i = 0; i < N; i++) {
        hash = fnv1a_bytes(hash, recs[i].key, recs[i].key_len);
        uint8_t sb[4] = {
            (uint8_t)(recs[i].score),
            (uint8_t)(recs[i].score >> 8),
            (uint8_t)(recs[i].score >> 16),
            (uint8_t)(recs[i].score >> 24),
        };
        uint8_t vb[8] = {
            (uint8_t)(recs[i].val),
            (uint8_t)(recs[i].val >> 8),
            (uint8_t)(recs[i].val >> 16),
            (uint8_t)(recs[i].val >> 24),
            (uint8_t)(recs[i].val >> 32),
            (uint8_t)(recs[i].val >> 40),
            (uint8_t)(recs[i].val >> 48),
            (uint8_t)(recs[i].val >> 56),
        };
        hash = fnv1a_bytes(hash, sb, 4);
        hash = fnv1a_bytes(hash, vb, 8);
    }
    free(recs);

    uint64_t dt = now_ns() - t0;
    uint64_t rps = dt ? (uint64_t)(((unsigned __int128)N * 1000000000ULL) / dt) : 0;
    g_sink ^= hash;
    emit_bench(layer, "cpu_kv_parse_sort", dt, rps, "rec/s", hash);
}

/* -------------------------------------------------------------------------
 * 2. mem_alloc_churn — 10,000 mixed-size malloc/realloc/free cycles
 * ------------------------------------------------------------------------- */
static void bench_mem_alloc_churn(const char *layer) {
    enum { ITERS = 10000, SLOTS = 64 };
    uint64_t t0 = now_ns();
    uint8_t *live[SLOTS];
    memset(live, 0, sizeof(live));
    uint64_t rng = 0xdeadbeefcafebabeULL;
    uint64_t acc = 0;

    for (size_t i = 0; i < ITERS; i++) {
        size_t slot = i & (SLOTS - 1);
        free(live[slot]);
        size_t sz = 32 + ((size_t)xorshift64(&rng) & 2047);
        uint8_t *p = (uint8_t *)malloc(sz);
        if (!p) {
            break;
        }
        memset(p, (int)(i & 0xFF), sz);
        if ((i & 3) == 0) {
            uint8_t *q = (uint8_t *)realloc(p, sz + 512);
            if (q) {
                p = q;
                memset(p + sz, (int)((i >> 2) & 0xFF), 512);
                sz += 512;
            }
        }
        acc += (uint64_t)p[0] + (uint64_t)p[sz - 1];
        live[slot] = p;
    }
    for (size_t s = 0; s < SLOTS; s++) {
        free(live[s]);
    }
    uint64_t dt = now_ns() - t0;
    uint64_t ops = dt ? (uint64_t)(((unsigned __int128)ITERS * 1000000000ULL) / dt) : 0;
    g_sink ^= acc;
    emit_bench(layer, "mem_alloc_churn", dt, ops, "ops/s", acc);
}

/* -------------------------------------------------------------------------
 * 3. sha256_4mib — pure portable C11 SHA-256 over 4 MiB (exact same input as L0)
 * ------------------------------------------------------------------------- */
typedef struct {
    uint32_t state[8];
    uint64_t bitlen;
    uint8_t  buf[64];
    size_t   buflen;
} Sha256Ctx;

static const uint32_t SHA256_K[64] = {
    0x428a2f98U,0x71374491U,0xb5c0fbcfU,0xe9b5dba5U,0x3956c25bU,0x59f111f1U,0x923f82a4U,0xab1c5ed5U,
    0xd807aa98U,0x12835b01U,0x243185beU,0x550c7dc3U,0x72be5d74U,0x80deb1feU,0x9bdc06a7U,0xc19bf174U,
    0xe49b69c1U,0xefbe4786U,0x0fc19dc6U,0x240ca1ccU,0x2de92c6fU,0x4a7484aaU,0x5cb0a9dcU,0x76f988daU,
    0x983e5152U,0xa831c66dU,0xb00327c8U,0xbf597fc7U,0xc6e00bf3U,0xd5a79147U,0x06ca6351U,0x14292967U,
    0x27b70a85U,0x2e1b2138U,0x4d2c6dfcU,0x53380d13U,0x650a7354U,0x766a0abbU,0x81c2c92eU,0x92722c85U,
    0xa2bfe8a1U,0xa81a664bU,0xc24b8b70U,0xc76c51a3U,0xd192e819U,0xd6990624U,0xf40e3585U,0x106aa070U,
    0x19a4c116U,0x1e376c08U,0x2748774cU,0x34b0bcb5U,0x391c0cb3U,0x4ed8aa4aU,0x5b9cca4fU,0x682e6ff3U,
    0x748f82eeU,0x78a5636fU,0x84c87814U,0x8cc70208U,0x90befffaU,0xa4506cebU,0xbef9a3f7U,0xc67178f2U
};

static inline uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32U - n));
}

static void sha256_transform(Sha256Ctx *ctx, const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)block[i * 4] << 24)
             | ((uint32_t)block[i * 4 + 1] << 16)
             | ((uint32_t)block[i * 4 + 2] << 8)
             | ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }
    uint32_t a = ctx->state[0], b = ctx->state[1], c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5], g = ctx->state[6], h = ctx->state[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = h + S1 + ch + SHA256_K[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    ctx->state[0] += a; ctx->state[1] += b; ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f; ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(Sha256Ctx *ctx) {
    ctx->state[0] = 0x6a09e667U; ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U; ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU; ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU; ctx->state[7] = 0x5be0cd19U;
    ctx->bitlen = 0;
    ctx->buflen = 0;
}

static void sha256_update(Sha256Ctx *ctx, const uint8_t *data, size_t len) {
    ctx->bitlen += (uint64_t)len * 8ULL;
    size_t i = 0;
    if (ctx->buflen > 0) {
        while (i < len && ctx->buflen < 64) {
            ctx->buf[ctx->buflen++] = data[i++];
        }
        if (ctx->buflen == 64) {
            sha256_transform(ctx, ctx->buf);
            ctx->buflen = 0;
        }
    }
    while (i + 64 <= len) {
        sha256_transform(ctx, data + i);
        i += 64;
    }
    while (i < len) {
        ctx->buf[ctx->buflen++] = data[i++];
    }
}

static void sha256_final(Sha256Ctx *ctx, uint8_t out[32]) {
    ctx->buf[ctx->buflen++] = 0x80;
    if (ctx->buflen > 56) {
        while (ctx->buflen < 64) {
            ctx->buf[ctx->buflen++] = 0;
        }
        sha256_transform(ctx, ctx->buf);
        ctx->buflen = 0;
    }
    while (ctx->buflen < 56) {
        ctx->buf[ctx->buflen++] = 0;
    }
    for (int i = 0; i < 8; i++) {
        ctx->buf[56 + i] = (uint8_t)(ctx->bitlen >> ((7 - i) * 8));
    }
    sha256_transform(ctx, ctx->buf);
    for (int i = 0; i < 8; i++) {
        out[i * 4]     = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
}

static void bench_sha256_4mib(const char *layer) {
    enum { BLOCKS = 1024, BLOCK_LEN = 4096 };
    uint8_t *block = (uint8_t *)malloc(BLOCK_LEN);
    if (!block) {
        return;
    }
    for (size_t i = 0; i < BLOCK_LEN; i++) {
        block[i] = (uint8_t)((i * 31U + 17U) & 0xFFU);
    }

    uint64_t t0 = now_ns();
    Sha256Ctx ctx;
    sha256_init(&ctx);
    for (size_t i = 0; i < BLOCKS; i++) {
        block[0] = (uint8_t)(i & 0xFFU);
        block[1] = (uint8_t)((i >> 8) & 0xFFU);
        sha256_update(&ctx, block, BLOCK_LEN);
    }
    uint8_t digest[32];
    sha256_final(&ctx, digest);
    uint64_t dt = now_ns() - t0;
    free(block);

    uint64_t mbps = dt
        ? (uint64_t)(((unsigned __int128)(BLOCKS * BLOCK_LEN) * 1000000000ULL) / dt / (1024ULL * 1024ULL))
        : 0;
    uint64_t check = 0;
    for (int i = 0; i < 8; i++) {
        check = (check << 8) | (uint64_t)digest[i];
    }
    g_sink ^= check;
    emit_bench(layer, "sha256_4mib", dt, mbps, "MiB/s", check);
}

/* -------------------------------------------------------------------------
 * 4. demand_zero_4mib — allocate 4 MiB fresh zeroed memory + touch all 1024 pages
 * ------------------------------------------------------------------------- */
static void bench_demand_zero_4mib(const char *layer) {
    enum { BYTES = 4 * 1024 * 1024, PAGE = 4096, PAGES = BYTES / PAGE };
    uint64_t t0 = now_ns();
    uint8_t *buf = (uint8_t *)calloc(BYTES, 1);
    if (!buf) {
        emit_bench(layer, "demand_zero_4mib", 1, 0, "ERR", 0);
        return;
    }
    volatile uint8_t *vbuf = (volatile uint8_t *)buf;
    uint64_t sum = 0;
    for (size_t p = 0; p < PAGES; p++) {
        size_t off = p * PAGE;
        vbuf[off] = (uint8_t)(p & 0xFFU);
        vbuf[off + PAGE - 1] = (uint8_t)((p ^ 0x5AU) & 0xFFU);
        sum += (uint64_t)vbuf[off] + (uint64_t)vbuf[off + PAGE - 1];
    }
    uint64_t dt = now_ns() - t0;
    free(buf);
    uint64_t ns_per_pg = dt / (uint64_t)PAGES;
    g_sink ^= sum;
    emit_bench(layer, "demand_zero_4mib", dt, ns_per_pg, "ns/pg", sum);
}

/* -------------------------------------------------------------------------
 * 5. clock_syscall_10k — 10,000x clock_gettime(CLOCK_MONOTONIC) syscall latency
 * ------------------------------------------------------------------------- */
static void bench_clock_syscall_10k(const char *layer) {
    enum { ITERS = 10000 };
    uint64_t t0 = now_ns();
    uint64_t last = t0;
    for (int i = 0; i < ITERS; i++) {
        last = now_ns();
    }
    uint64_t dt = now_ns() - t0;
    uint64_t ns_per_op = dt / (uint64_t)ITERS;
    g_sink ^= last;
    emit_bench(layer, "clock_syscall_10k", dt, ns_per_op, "ns/op", last & 0xFFFFULL);
}

/* -------------------------------------------------------------------------
 * 6. snprintf_format_5k — 5,000x structured JSON log formatting bursts
 * ------------------------------------------------------------------------- */
static void bench_snprintf_format_5k(const char *layer) {
    enum { ITERS = 5000 };
    uint64_t t0 = now_ns();
    char buf[160];
    uint64_t hash = FNV_OFFSET;
    for (int i = 0; i < ITERS; i++) {
        int n = snprintf(
            buf,
            sizeof(buf),
            "{\"seq\":%d,\"host\":\"node-%02d\",\"status\":%d,\"bytes\":%u,\"ok\":true}",
            i,
            i % 32,
            (i % 5 == 0) ? 201 : 200,
            (unsigned)(i * 137 + 42)
        );
        if (n > 0) {
            size_t len = (size_t)n < sizeof(buf) ? (size_t)n : (sizeof(buf) - 1);
            hash = fnv1a_bytes(hash, (const uint8_t *)buf, len);
        }
    }
    uint64_t dt = now_ns() - t0;
    uint64_t ops = dt ? (uint64_t)(((unsigned __int128)ITERS * 1000000000ULL) / dt) : 0;
    g_sink ^= hash;
    emit_bench(layer, "snprintf_format_5k", dt, ops, "ops/s", hash);
}

int main(int argc, char **argv) {
    const char *layer = (argc >= 2 && argv[1] && argv[1][0] != '\0') ? argv[1] : "HOST";
    bench_cpu_kv_parse_sort(layer);
    bench_mem_alloc_churn(layer);
    bench_sha256_4mib(layer);
    bench_demand_zero_4mib(layer);
    bench_clock_syscall_10k(layer);
    bench_snprintf_format_5k(layer);
    return 0;
}
