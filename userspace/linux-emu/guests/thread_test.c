#define _GNU_SOURCE

#include <errno.h>
#include <fcntl.h>
#include <linux/futex.h>
#include <pthread.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/sysinfo.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static volatile int g_counter = 0;
static volatile pid_t g_worker_tids[2] = {0, 0};
static volatile int g_worker_ready = 0;
static volatile int g_main_go = 0;

struct worker_arg {
    int index;
    int iterations;
    int handshake;
};

static void *worker_fn(void *arg) {
    struct worker_arg *wa = (struct worker_arg *)arg;
    if (wa->handshake) {
        /* Prove true SMP concurrency with main thread using pure userspace atomics. */
        __atomic_store_n(&g_worker_ready, 1, __ATOMIC_RELEASE);
        while (__atomic_load_n(&g_main_go, __ATOMIC_ACQUIRE) == 0) {
            /* spin until main acknowledges */
        }
    }
    pid_t tid = (pid_t)syscall(SYS_gettid);
    g_worker_tids[wa->index] = tid;

    (void)prctl(PR_SET_NAME, "cairn-worker", 0, 0, 0);

    for (int i = 0; i < wa->iterations; ++i) {
        pthread_mutex_lock(&g_lock);
        g_counter += 1;
        pthread_mutex_unlock(&g_lock);
    }
    return (void *)(uintptr_t)(tid ^ 0x5A5A);
}

static int test_mmap_fixed_and_relro(void) {
    const size_t page = 4096;
    /* Reserve 4 pages PROT_NONE (same pattern ld-linux.so uses for .so loading). */
    char *base = (char *)mmap(NULL, 4 * page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) {
        fprintf(stderr, "FAIL: PROT_NONE reservation\n");
        return 1;
    }

    /* MAP_FIXED_NOREPLACE inside an existing reservation must fail with EEXIST. */
    void *dup = mmap(base + page, page, PROT_READ | PROT_WRITE,
                     MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (dup != MAP_FAILED || errno != EEXIST) {
        fprintf(stderr, "FAIL: MAP_FIXED_NOREPLACE expected EEXIST, got %p errno=%d\n", dup, errno);
        return 2;
    }

    /* Overlay middle 2 pages with MAP_FIXED RW (preserving guard pages on both ends). */
    char *mid = (char *)mmap(base + page, 2 * page, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
    if (mid != base + page) {
        fprintf(stderr, "FAIL: MAP_FIXED overlay got %p != %p\n", (void *)mid, (void *)(base + page));
        return 3;
    }

    mid[0] = 0x42;
    mid[page] = 0x7F;

    /* Split sub-range via mprotect (PT_GNU_RELRO pattern: page 1 -> PROT_READ, page 2 stays RW). */
    if (mprotect(mid, page, PROT_READ) != 0) {
        fprintf(stderr, "FAIL: mprotect RELRO split errno=%d\n", errno);
        return 4;
    }
    if (mid[0] != 0x42) {
        fprintf(stderr, "FAIL: RELRO page content corrupted\n");
        return 5;
    }
    /* Second page must still be writable! */
    mid[page + 1] = 0x55;
    if (mid[page] != 0x7F || mid[page + 1] != 0x55) {
        fprintf(stderr, "FAIL: post-RELRO RW page content corrupted\n");
        return 6;
    }

    if (munmap(base, 4 * page) != 0) {
        fprintf(stderr, "FAIL: munmap\n");
        return 7;
    }
    return 0;
}

static int test_glibc_syscalls(void) {
    struct utsname uts;
    if (uname(&uts) != 0 || strncmp(uts.release, "6.", 2) != 0) {
        fprintf(stderr, "FAIL: uname release=%s\n", uts.release);
        return 10;
    }

    struct rlimit rl;
    if (getrlimit(RLIMIT_STACK, &rl) != 0 || rl.rlim_cur < 8UL * 1024 * 1024) {
        fprintf(stderr, "FAIL: RLIMIT_STACK cur=%llu\n", (unsigned long long)rl.rlim_cur);
        return 11;
    }
    if (getrlimit(RLIMIT_NOFILE, &rl) != 0 || rl.rlim_cur < 1024) {
        fprintf(stderr, "FAIL: RLIMIT_NOFILE cur=%llu\n", (unsigned long long)rl.rlim_cur);
        return 12;
    }

    char comm[16];
    memset(comm, 0, sizeof(comm));
    if (prctl(PR_SET_NAME, "cairn-main", 0, 0, 0) != 0 ||
        prctl(PR_GET_NAME, comm, 0, 0, 0) != 0 ||
        strcmp(comm, "cairn-main") != 0) {
        fprintf(stderr, "FAIL: prctl PR_SET_NAME/PR_GET_NAME got '%s'\n", comm);
        return 13;
    }

    struct timespec res;
    if (clock_getres(CLOCK_MONOTONIC, &res) != 0 || res.tv_sec != 0 || res.tv_nsec <= 0) {
        fprintf(stderr, "FAIL: clock_getres\n");
        return 14;
    }

    cpu_set_t mask;
    CPU_ZERO(&mask);
    if (sched_getaffinity(0, sizeof(mask), &mask) != 0 || CPU_COUNT(&mask) < 1) {
        fprintf(stderr, "FAIL: sched_getaffinity\n");
        return 15;
    }

    struct sysinfo si;
    if (sysinfo(&si) != 0 || si.totalram == 0) {
        fprintf(stderr, "FAIL: sysinfo\n");
        return 16;
    }

    struct statfs sfs;
    if (statfs("/", &sfs) != 0 || sfs.f_bsize == 0) {
        fprintf(stderr, "FAIL: statfs\n");
        return 17;
    }

    int pfd[2] = {-1, -1};
    if (pipe2(pfd, O_CLOEXEC) != 0) {
        fprintf(stderr, "FAIL: pipe2\n");
        return 18;
    }
    const char msg[] = "cairn-pipe";
    char rbuf[16];
    memset(rbuf, 0, sizeof(rbuf));
    if (write(pfd[1], msg, sizeof(msg) - 1) != (ssize_t)(sizeof(msg) - 1) ||
        read(pfd[0], rbuf, sizeof(rbuf)) != (ssize_t)(sizeof(msg) - 1) ||
        strcmp(rbuf, msg) != 0) {
        fprintf(stderr, "FAIL: pipe2 roundtrip\n");
        return 19;
    }
    close(pfd[0]);
    close(pfd[1]);

    /* Stateful sigprocmask & sigaltstack check */
    sigset_t set, oldset;
    sigemptyset(&set);
    sigaddset(&set, SIGUSR1);
    if (sigprocmask(SIG_BLOCK, &set, &oldset) != 0) {
        fprintf(stderr, "FAIL: sigprocmask\n");
        return 20;
    }
    stack_t oss;
    if (sigaltstack(NULL, &oss) != 0) {
        fprintf(stderr, "FAIL: sigaltstack\n");
        return 21;
    }

    /* Timed futex wait mismatch (EAGAIN) + short timeout (ETIMEDOUT) */
    uint32_t fword = 7;
    long frc = syscall(SYS_futex, &fword, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 99, NULL, NULL, 0);
    if (frc != -1 || errno != EAGAIN) {
        fprintf(stderr, "FAIL: futex mismatch expected EAGAIN, got rc=%ld errno=%d\n", frc, errno);
        return 22;
    }
    struct timespec short_ts = {0, 1000000}; /* 1 ms */
    frc = syscall(SYS_futex, &fword, FUTEX_WAIT | FUTEX_PRIVATE_FLAG, 7, &short_ts, NULL, 0);
    if (frc != -1 || errno != ETIMEDOUT) {
        fprintf(stderr, "FAIL: futex timed wait expected ETIMEDOUT, got rc=%ld errno=%d\n", frc, errno);
        return 23;
    }

    return 0;
}

static int test_pthreads(void) {
    pid_t main_tid = (pid_t)syscall(SYS_gettid);
    pthread_t t[2];
    struct worker_arg args[2] = {
        {0, 200, 0},
        {1, 200, 1},
    };

    /* Thread 0: default 8 MiB stack (exercises lazy demand-paged anon RW + pthread_join futex). */
    int rc = pthread_create(&t[0], NULL, worker_fn, &args[0]);
    if (rc != 0) {
        fprintf(stderr, "FAIL: pthread_create[0] rc=%d\n", rc);
        return 30;
    }
    void *retval0 = NULL;
    rc = pthread_join(t[0], &retval0);
    if (rc != 0 || (uintptr_t)retval0 != (uintptr_t)(g_worker_tids[0] ^ 0x5A5A)) {
        fprintf(stderr, "FAIL: pthread_join[0] rc=%d\n", rc);
        return 32;
    }

    /* Thread 1: true SMP atomic handshake between main VCore and worker VCore, then join. */
    rc = pthread_create(&t[1], NULL, worker_fn, &args[1]);
    if (rc != 0) {
        fprintf(stderr, "FAIL: pthread_create[1] rc=%d\n", rc);
        return 31;
    }
    while (__atomic_load_n(&g_worker_ready, __ATOMIC_ACQUIRE) == 0) {
        /* wait for worker VCore to execute concurrently on another CPU */
    }
    __atomic_store_n(&g_main_go, 1, __ATOMIC_RELEASE);

    void *retval1 = NULL;
    rc = pthread_join(t[1], &retval1);
    if (rc != 0 || (uintptr_t)retval1 != (uintptr_t)(g_worker_tids[1] ^ 0x5A5A)) {
        fprintf(stderr, "FAIL: pthread_join[1] rc=%d\n", rc);
        return 33;
    }

    if (g_counter != 400) {
        fprintf(stderr, "FAIL: counter=%d expected 400\n", g_counter);
        return 36;
    }
    if (g_worker_tids[0] == main_tid || g_worker_tids[1] == main_tid ||
        g_worker_tids[0] == g_worker_tids[1]) {
        fprintf(stderr, "FAIL: non-distinct tids main=%d w0=%d w1=%d\n",
                (int)main_tid, (int)g_worker_tids[0], (int)g_worker_tids[1]);
        return 37;
    }
    return 0;
}

int main(void) {
    int rc = test_mmap_fixed_and_relro();
    if (rc != 0) return rc;

    rc = test_glibc_syscalls();
    if (rc != 0) return rc;

    rc = test_pthreads();
    if (rc != 0) return rc;

    printf("linux-emu thread+glibc test PASSED (counter=%d, tids=%d,%d)\n",
           g_counter, (int)g_worker_tids[0], (int)g_worker_tids[1]);
    fflush(stdout);
    return 0;
}
