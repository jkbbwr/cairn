#ifndef CAIRN_LIBC_ALLOCA_H
#define CAIRN_LIBC_ALLOCA_H

#include <stddef.h>

#if defined(__GNUC__) || defined(__clang__)
#  ifndef alloca
#    define alloca(size) __builtin_alloca(size)
#  endif
#elif defined(__TINYC__)
#  ifdef __cplusplus
extern "C" {
#  endif
void *alloca(size_t size);
#  ifdef __cplusplus
}
#  endif
#else
#  ifndef alloca
#    define alloca(size) __builtin_alloca(size)
#  endif
#endif

#endif /* CAIRN_LIBC_ALLOCA_H */
