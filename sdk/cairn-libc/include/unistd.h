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

#define F_OK 0
#define X_OK 1
#define W_OK 2
#define R_OK 4

ssize_t      read(int fd, void *buf, size_t count);
ssize_t      write(int fd, const void *buf, size_t count);
int          close(int fd);
off_t        lseek(int fd, off_t offset, int whence);
int          isatty(int fd);
int          access(const char *pathname, int mode);
int          unlink(const char *pathname);
int          rmdir(const char *pathname);
int          mkdir(const char *path, mode_t mode);
char        *getcwd(char *buf, size_t size);
int          chdir(const char *path);
pid_t        getpid(void);
pid_t        getppid(void);
uid_t        getuid(void);
uid_t        geteuid(void);
gid_t        getgid(void);
gid_t        getegid(void);
int          usleep(useconds_t usec);
unsigned int sleep(unsigned int seconds);

#ifdef __cplusplus
}
#endif

#endif /* CAIRN_LIBC_UNISTD_H */
