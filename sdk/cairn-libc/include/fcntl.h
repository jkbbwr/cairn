#ifndef CAIRN_LIBC_FCNTL_H
#define CAIRN_LIBC_FCNTL_H

#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define O_RDONLY   0x0000
#define O_WRONLY   0x0001
#define O_RDWR     0x0002
#define O_ACCMODE  0x0003

#define O_CREAT    0x0040
#define O_EXCL     0x0080
#define O_TRUNC    0x0200
#define O_APPEND   0x0400
#define O_NONBLOCK 0x0800
#define O_CLOEXEC  0x80000
#ifndef O_BINARY
#  define O_BINARY 0x0000
#endif

int open(const char *path, int flags, ...);

#ifdef __cplusplus
}
#endif

#endif /* CAIRN_LIBC_FCNTL_H */
