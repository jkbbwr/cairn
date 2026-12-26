#ifndef CAIRN_LIBC_STDDEF_H
#define CAIRN_LIBC_STDDEF_H

typedef __SIZE_TYPE__ size_t;
typedef __PTRDIFF_TYPE__ ptrdiff_t;

#ifndef __cplusplus
typedef __WCHAR_TYPE__ wchar_t;
#endif

typedef struct {
    long long __max_align_ll __attribute__((__aligned__(__alignof__(long long))));
    long double __max_align_ld __attribute__((__aligned__(__alignof__(long double))));
} max_align_t;

#ifndef NULL
#  ifdef __cplusplus
#    define NULL 0L
#  else
#    define NULL ((void *)0)
#  endif
#endif

#ifndef offsetof
#  define offsetof(type, member) __builtin_offsetof(type, member)
#endif

#endif /* CAIRN_LIBC_STDDEF_H */
