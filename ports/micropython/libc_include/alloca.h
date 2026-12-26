#ifndef CAIRN_LIBC_ALLOCA_H
#define CAIRN_LIBC_ALLOCA_H

#include <stddef.h>

#define alloca(size) __builtin_alloca(size)

#endif /* CAIRN_LIBC_ALLOCA_H */
