#ifndef CAIRN_TCC_LIBC_SYS_STAT_H
#define CAIRN_TCC_LIBC_SYS_STAT_H

#include <sys/types.h>

#define S_IFMT   0170000U
#define S_IFDIR  0040000U
#define S_IFCHR  0020000U
#define S_IFREG  0100000U
#define S_IFLNK  0120000U

#define S_ISDIR(m) (((m) & S_IFMT) == S_IFDIR)
#define S_ISREG(m) (((m) & S_IFMT) == S_IFREG)
#define S_ISCHR(m) (((m) & S_IFMT) == S_IFCHR)

struct stat {
    dev_t     st_dev;
    ino_t     st_ino;
    mode_t    st_mode;
    nlink_t   st_nlink;
    uid_t     st_uid;
    gid_t     st_gid;
    dev_t     st_rdev;
    off_t     st_size;
    blksize_t st_blksize;
    blkcnt_t  st_blocks;
    time_t    st_atime;
    time_t    st_mtime;
    time_t    st_ctime;
};

int stat(const char *path, struct stat *st);
int fstat(int fd, struct stat *st);
int chmod(const char *path, mode_t mode);

#endif /* CAIRN_TCC_LIBC_SYS_STAT_H */
