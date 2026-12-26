#ifndef CAIRN_LIBC_TIME_H
#define CAIRN_LIBC_TIME_H

#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define CLOCK_REALTIME  0
#define CLOCK_MONOTONIC 1

struct timespec {
    time_t tv_sec;
    long   tv_nsec;
};

int    clock_gettime(clockid_t clk_id, struct timespec *tp);
time_t time(time_t *tloc);
int    nanosleep(const struct timespec *req, struct timespec *rem);

#ifdef __cplusplus
}
#endif

#endif /* CAIRN_LIBC_TIME_H */
