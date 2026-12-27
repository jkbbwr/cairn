#ifndef CAIRN_QJS_FCNTL_H
#define CAIRN_QJS_FCNTL_H

#define O_RDONLY  0
#define O_WRONLY  1
#define O_RDWR    2
#define O_CLOEXEC 02000000

int open(const char *path, int oflag, ...);

#endif /* CAIRN_QJS_FCNTL_H */
