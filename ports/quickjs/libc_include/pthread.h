#ifndef CAIRN_QJS_PTHREAD_H
#define CAIRN_QJS_PTHREAD_H

#include <time.h>

/*
 * Single-threaded freestanding pthread stubs for cutils.h inline helpers.
 * QuickJS-ng is built with -D__STDC_NO_ATOMICS__=1 (disabling Atomics/threads),
 * so these are never invoked at runtime and are stripped by --gc-sections.
 */

typedef int pthread_once_t;
typedef int pthread_mutex_t;
typedef int pthread_cond_t;
typedef int pthread_condattr_t;
typedef int pthread_t;
typedef int pthread_attr_t;

#define PTHREAD_ONCE_INIT       0
#define PTHREAD_CREATE_DETACHED 1

static inline int pthread_once(pthread_once_t *once, void (*init)(void)) {
    if (!*once) {
        *once = 1;
        init();
    }
    return 0;
}

static inline int pthread_mutex_init(pthread_mutex_t *m, const void *attr) {
    (void)attr;
    *m = 0;
    return 0;
}
static inline int pthread_mutex_destroy(pthread_mutex_t *m) { (void)m; return 0; }
static inline int pthread_mutex_lock(pthread_mutex_t *m) { (void)m; return 0; }
static inline int pthread_mutex_unlock(pthread_mutex_t *m) { (void)m; return 0; }

static inline int pthread_condattr_init(pthread_condattr_t *a) { *a = 0; return 0; }
static inline int pthread_condattr_setclock(pthread_condattr_t *a, int clk) { (void)a; (void)clk; return 0; }
static inline int pthread_condattr_destroy(pthread_condattr_t *a) { (void)a; return 0; }
static inline int pthread_cond_init(pthread_cond_t *c, const pthread_condattr_t *a) { (void)a; *c = 0; return 0; }
static inline int pthread_cond_destroy(pthread_cond_t *c) { (void)c; return 0; }
static inline int pthread_cond_signal(pthread_cond_t *c) { (void)c; return 0; }
static inline int pthread_cond_broadcast(pthread_cond_t *c) { (void)c; return 0; }
static inline int pthread_cond_wait(pthread_cond_t *c, pthread_mutex_t *m) { (void)c; (void)m; return 0; }
static inline int pthread_cond_timedwait(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *ts) {
    (void)c; (void)m; (void)ts; return 0;
}

static inline int pthread_attr_init(pthread_attr_t *a) { *a = 0; return 0; }
static inline int pthread_attr_destroy(pthread_attr_t *a) { (void)a; return 0; }
static inline int pthread_attr_setstacksize(pthread_attr_t *a, size_t sz) { (void)a; (void)sz; return 0; }
static inline int pthread_attr_setdetachstate(pthread_attr_t *a, int st) { (void)a; (void)st; return 0; }
static inline int pthread_create(pthread_t *t, const pthread_attr_t *a, void *(*fn)(void *), void *arg) {
    (void)t; (void)a; (void)fn; (void)arg; return -1;
}
static inline int pthread_join(pthread_t t, void **ret) { (void)t; (void)ret; return -1; }

#endif /* CAIRN_QJS_PTHREAD_H */
