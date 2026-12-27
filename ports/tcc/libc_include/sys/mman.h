#ifndef CAIRN_TCC_LIBC_SYS_MMAN_H
#define CAIRN_TCC_LIBC_SYS_MMAN_H

#include <stddef.h>
#include <sys/types.h>

#define PROT_NONE  0x0
#define PROT_READ  0x1
#define PROT_WRITE 0x2
#define PROT_EXEC  0x4

#define MAP_SHARED  0x01
#define MAP_PRIVATE 0x02
#define MAP_FIXED   0x10
#define MAP_ANON    0x20
#define MAP_FAILED  ((void *)-1)

#define MEM_COMMIT     0x1000U
#define MEM_RESERVE    0x2000U
#define MEM_RELEASE    0x8000U
#define PAGE_READWRITE 0x04U

void *mmap(void *addr, size_t length, int prot, int flags, int fd, off_t offset);
int   munmap(void *addr, size_t length);
int   mprotect(void *addr, size_t len, int prot);

void *VirtualAlloc(void *addr, size_t size, unsigned flAllocationType, unsigned flProtect);
int   VirtualFree(void *addr, size_t size, unsigned dwFreeType);

#endif /* CAIRN_TCC_LIBC_SYS_MMAN_H */
