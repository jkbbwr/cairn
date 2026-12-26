/*
 * Cairn OS Layer-1 Freestanding C11/POSIX libc smoke test (`hello-libc.elf`).
 *
 * Intentionally includes ONLY standard C11 / POSIX headers — zero Cairn-specific
 * includes — to validate `sdk/cairn-libc/` as a portable Layer-1 sysroot.
 */

#undef NDEBUG
#include <assert.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int cmp_int_asc(const void *a, const void *b) {
    int va = *(const int *)a;
    int vb = *(const int *)b;
    return (va > vb) - (va < vb);
}

int main(int argc, char **argv) {
    /* 1. Formatting: snprintf + printf across integer, hex, width, zero-pad, precision, ptr */
    char fmt_buf[128];
    int fmt_n = snprintf(
        fmt_buf,
        sizeof(fmt_buf),
        "n=%04d hex=0x%04X prec=%.5s pct=100%%",
        42,
        0xBEEF,
        "cairn-posix"
    );
    assert(fmt_n == 36);
    assert(strcmp(fmt_buf, "n=0042 hex=0xBEEF prec=cairn pct=100%") == 0);

    printf("cairn-libc smoke test: argc=%d (%s)\n", argc, fmt_buf);
    for (int i = 0; i < argc; ++i) {
        printf("  argv[%d] = %s\n", i, argv[i]);
    }

    /* 2. Heap allocation: malloc / calloc / realloc / free / strdup */
    int *nums = (int *)calloc(4U, sizeof(int));
    assert(nums != NULL);
    assert(nums[0] == 0 && nums[3] == 0);
    nums[0] = 42;
    nums[1] = -7;
    nums[2] = 100;
    nums[3] = 3;

    int *grown = (int *)realloc(nums, 6U * sizeof(int));
    assert(grown != NULL);
    nums = grown;
    nums[4] = 19;
    nums[5] = -7;

    /* 3. qsort + abs/labs + strtol/strtoull + ctype + string */
    qsort(nums, 6U, sizeof(int), cmp_int_asc);
    assert(nums[0] == -7 && nums[1] == -7 && nums[2] == 3);
    assert(nums[3] == 19 && nums[4] == 42 && nums[5] == 100);
    assert(abs(nums[0]) == 7);
    assert(labs(-123456L) == 123456L);

    char *endp = NULL;
    long parsed = strtol("  -0x2a!", &endp, 0);
    assert(parsed == -42L && endp != NULL && *endp == '!');
    assert(atoi("1337") == 1337);
    assert(strtoull("18446744073709551615", NULL, 10) == 18446744073709551615ULL);

    char *dup = strdup("cairn-libc");
    assert(dup != NULL);
    assert(strlen(dup) == 10U);
    assert(strstr(dup, "libc") != NULL);
    assert(toupper((unsigned char)dup[0]) == 'C');
    assert(isdigit((unsigned char)'9'));

    printf("  heap/qsort ok: min=%d max=%d ptr=%p dup=%s\n",
           nums[0], nums[5], (void *)nums, dup);
    free(dup);
    free(nums);

    /* 4. Environment: getenv + setenv */
    const char *existing = getenv("CAIRN_LIBC_TEST");
    if (existing == NULL) {
        assert(setenv("CAIRN_LIBC_TEST", "ok", 1) == 0);
        existing = getenv("CAIRN_LIBC_TEST");
    }
    assert(existing != NULL && strcmp(existing, "ok") == 0);

    /* 5. POSIX I/O & stat: fstat(STDOUT_FILENO), isatty, write, open error errno */
    struct stat st;
    assert(fstat(STDOUT_FILENO, &st) == 0);
    assert(S_ISCHR(st.st_mode));
    (void)isatty(STDOUT_FILENO);

    errno = 0;
    int bad_fd = open("", O_RDONLY);
    assert(bad_fd == -1 && errno == EINVAL);

    const char *raw_msg = "  posix write(STDOUT_FILENO) ok\n";
    ssize_t wrote = write(STDOUT_FILENO, raw_msg, strlen(raw_msg));
    assert(wrote == (ssize_t)strlen(raw_msg));

    /* 6. POSIX time: clock_gettime(CLOCK_MONOTONIC / CLOCK_REALTIME) & time() */
    struct timespec mono = { 0, 0 };
    struct timespec wall = { 0, 0 };
    assert(clock_gettime(CLOCK_MONOTONIC, &mono) == 0);
    assert(clock_gettime(CLOCK_REALTIME, &wall) == 0);
    time_t now = time(NULL);
    printf("  time ok: mono=%lld.%09lds wall=%lld now=%lld\n",
           (long long)mono.tv_sec,
           mono.tv_nsec,
           (long long)wall.tv_sec,
           (long long)now);

    puts("PASS: cairn-libc C11/POSIX smoke test");
    (void)fflush(stdout);
    return EXIT_SUCCESS;
}
