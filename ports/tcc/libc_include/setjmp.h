#ifndef CAIRN_TCC_LIBC_SETJMP_H
#define CAIRN_TCC_LIBC_SETJMP_H

#include <stdint.h>

typedef uint64_t jmp_buf[32];

int setjmp(jmp_buf env);
_Noreturn void longjmp(jmp_buf env, int val);

#endif /* CAIRN_TCC_LIBC_SETJMP_H */
