#define _POSIX_C_SOURCE 200809L

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

int main(int argc, char **argv) {
    struct utsname uts;
    memset(&uts, 0, sizeof(uts));
    if (uname(&uts) != 0) {
        const char *err = "uname() failed\n";
        (void)write(STDERR_FILENO, err, strlen(err));
        return 1;
    }

    pid_t pid = getpid();

    struct timespec ts;
    memset(&ts, 0, sizeof(ts));
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) {
        const char *err = "clock_gettime() failed\n";
        (void)write(STDERR_FILENO, err, strlen(err));
        return 2;
    }

    const size_t buf_sz = 256;
    char *heap_buf = (char *)malloc(buf_sz);
    if (heap_buf == NULL) {
        const char *err = "malloc() failed\n";
        (void)write(STDERR_FILENO, err, strlen(err));
        return 3;
    }

    int n = snprintf(
        heap_buf,
        buf_sz,
        "hello from unmodified static Linux musl ELF!\n"
        "  uname   : %s %s (%s)\n"
        "  pid     : %ld\n"
        "  clock   : %lld.%09ld s\n"
        "  argc    : %d\n",
        uts.sysname,
        uts.release,
        uts.machine,
        (long)pid,
        (long long)ts.tv_sec,
        ts.tv_nsec,
        argc
    );

    if (n > 0) {
        size_t to_write = (size_t)n < buf_sz ? (size_t)n : buf_sz - 1;
        ssize_t written = write(STDOUT_FILENO, heap_buf, to_write);
        if (written < 0) {
            free(heap_buf);
            return 4;
        }
    }

    for (int i = 0; i < argc; ++i) {
        printf("  argv[%d] : %s\n", i, argv[i] ? argv[i] : "(null)");
    }

    fflush(stdout);
    free(heap_buf);
    return 0;
}
