#include <errno.h>

#include "cairn.h"
#include "cairn_libc_internal.h"

int errno = 0;

int __cairn_errno_from_cairn(int64_t cairn_rc) {
    switch (cairn_rc) {
        case CAIRN_OK:
            return 0;
        case CAIRN_ERR_INVAL:
            return EINVAL;
        case CAIRN_ERR_PERM:
            return EACCES;
        case CAIRN_ERR_BADCAP:
        case CAIRN_ERR_REVOKED:
            return EBADF;
        case CAIRN_ERR_NOMEM:
        case CAIRN_ERR_QUOTA:
            return ENOMEM;
        case CAIRN_ERR_AGAIN:
            return EAGAIN;
        case CAIRN_ERR_BUSY:
            return EBUSY;
        case CAIRN_ERR_DEADLOCK:
            return EDEADLK;
        case CAIRN_ERR_GRANT_EXPIRED:
            return EPERM;
        case CAIRN_ERR_DUP_SLOT:
            return EEXIST;
        case CAIRN_ERR_TIMEOUT:
            return ETIMEDOUT;
        case CAIRN_ERR_OVERFLOW:
            return EOVERFLOW;
        case CAIRN_ERR_NOSYS:
            return ENOSYS;
        default:
            return EIO;
    }
}
