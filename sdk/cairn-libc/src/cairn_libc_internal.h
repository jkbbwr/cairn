#ifndef CAIRN_LIBC_INTERNAL_H
#define CAIRN_LIBC_INTERNAL_H

#include <stddef.h>
#include <stdint.h>

/* Convert a negative Cairn ABI error code (CAIRN_ERR_*) to a positive POSIX errno. */
int __cairn_errno_from_cairn(int64_t cairn_rc);

/* Startup hooks invoked by crt0.c before main(). */
void __cairn_libc_env_init(uintptr_t boot_ptr);
void __cairn_libc_io_init(void);

/* Shutdown hook invoked by exit() before cairn_app_exit(). */
void __cairn_libc_stdio_flush_all(void);
void __cairn_libc_fd_flush_all(void);

#endif /* CAIRN_LIBC_INTERNAL_H */
