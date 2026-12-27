#ifndef CAIRN_TCC_LIBC_UNISTD_H
#define CAIRN_TCC_LIBC_UNISTD_H

#include <stddef.h>
#include <sys/types.h>

#define STDIN_FILENO  0
#define STDOUT_FILENO 1
#define STDERR_FILENO 2

#ifndef SEEK_SET
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2
#endif

extern char **environ;

ssize_t read(int fd, void *buf, size_t count);
ssize_t write(int fd, const void *buf, size_t count);
int close(int fd);
off_t lseek(int fd, off_t offset, int whence);
int unlink(const char *pathname);
char *getcwd(char *buf, size_t size);
int isatty(int fd);
int execvp(const char *file, char *const argv[]);
_Noreturn void _exit(int status);

#endif /* CAIRN_TCC_LIBC_UNISTD_H */
