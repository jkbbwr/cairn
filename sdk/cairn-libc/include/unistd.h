#ifndef CAIRN_LIBC_UNISTD_H
#define CAIRN_LIBC_UNISTD_H

#include <stddef.h>
#include <sys/types.h>

#ifdef __cplusplus
extern "C" {
#endif

#define STDIN_FILENO  0
#define STDOUT_FILENO 1
#define STDERR_FILENO 2

#ifndef SEEK_SET
#  define SEEK_SET 0
#  define SEEK_CUR 1
#  define SEEK_END 2
#endif

ssize_t      read(int fd, void *buf, size_t count);
ssize_t      write(int fd, const void *buf, size_t count);
int          close(int fd);
off_t        lseek(int fd, off_t offset, int whence);
int          isatty(int fd);
int          usleep(useconds_t usec);
unsigned int sleep(unsigned int seconds);

#ifdef __cplusplus
}
#endif

#endif /* CAIRN_LIBC_UNISTD_H */
