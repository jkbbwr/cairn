#include <errno.h>
#include <string.h>
#include <sys/time.h>
#include <time.h>

#include "cairn_app.h"

#define NS_PER_SEC 1000000000ULL

static uint64_t query_wall_clock_unix_secs(void) {
    cairn_sqe_t sqe;
    cairn_cqe_t cqe;
    memset(&sqe, 0, sizeof(sqe));
    memset(&cqe, 0, sizeof(cqe));
    sqe.opcode = CAIRN_OP_SYS_INFO;
    sqe.args[0] = 4ULL; /* Wall-clock UTC Unix seconds via platform hardware RTC */
    int64_t rc = cairn_submit_sqe(&sqe, &cqe);
    if (rc >= 0) {
        return cqe.aux64;
    }
    return 0ULL;
}

static uint64_t s_wall_anchor_secs = 0ULL;
static uint64_t s_wall_anchor_mono_ns = 0ULL;

int clock_gettime(clockid_t clk_id, struct timespec *tp) {
    if (tp == NULL) {
        errno = EFAULT;
        return -1;
    }

    if (clk_id == CLOCK_MONOTONIC) {
        uint64_t ns = cairn_clock_ns();
        tp->tv_sec = (time_t)(ns / NS_PER_SEC);
        tp->tv_nsec = (long)(ns % NS_PER_SEC);
        return 0;
    }

    if (clk_id == CLOCK_REALTIME) {
        uint64_t mono_ns = cairn_clock_ns();
        if (s_wall_anchor_secs == 0ULL) {
            uint64_t wall_secs = query_wall_clock_unix_secs();
            if (wall_secs > 0ULL) {
                s_wall_anchor_secs = wall_secs;
                s_wall_anchor_mono_ns = mono_ns;
            }
        }
        if (s_wall_anchor_secs > 0ULL) {
            uint64_t delta_ns = (mono_ns >= s_wall_anchor_mono_ns)
                ? (mono_ns - s_wall_anchor_mono_ns)
                : 0ULL;
            tp->tv_sec = (time_t)(s_wall_anchor_secs + delta_ns / NS_PER_SEC);
            tp->tv_nsec = (long)(delta_ns % NS_PER_SEC);
        } else {
            tp->tv_sec = (time_t)(mono_ns / NS_PER_SEC);
            tp->tv_nsec = (long)(mono_ns % NS_PER_SEC);
        }
        return 0;
    }

    errno = EINVAL;
    return -1;
}

time_t time(time_t *tloc) {
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return (time_t)-1;
    }
    if (tloc != NULL) {
        *tloc = ts.tv_sec;
    }
    return ts.tv_sec;
}

int nanosleep(const struct timespec *req, struct timespec *rem) {
    if (req == NULL || req->tv_sec < 0 || req->tv_nsec < 0 || req->tv_nsec >= (long)NS_PER_SEC) {
        errno = EINVAL;
        return -1;
    }

    uint64_t secs = (uint64_t)req->tv_sec;
    uint64_t nsec = (uint64_t)req->tv_nsec;
    uint64_t total_ns;
    if (secs > (UINT64_MAX - nsec) / NS_PER_SEC) {
        total_ns = UINT64_MAX;
    } else {
        total_ns = secs * NS_PER_SEC + nsec;
    }

    if (total_ns > 0ULL) {
        cairn_sleep_ns(total_ns);
    }

    if (rem != NULL) {
        rem->tv_sec = 0;
        rem->tv_nsec = 0;
    }
    return 0;
}

int gettimeofday(struct timeval *tv, void *tz) {
    (void)tz;
    if (tv == NULL) {
        errno = EFAULT;
        return -1;
    }
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME, &ts) != 0) {
        return -1;
    }
    tv->tv_sec = ts.tv_sec;
    tv->tv_usec = ts.tv_nsec / 1000L;
    return 0;
}
