#ifndef CAIRN_TCC_CONFIG_H
#define CAIRN_TCC_CONFIG_H

/*
 * TinyCC (tcc) build configuration for Cairn OS (aarch64, x86_64, riscv64).
 */

#ifndef TCC_VERSION
#define TCC_VERSION "0.9.28rc"
#endif

/* Static standalone binary: no dlopen/libdl, no pthreads/semaphores, no libgcc backtrace. */
#define CONFIG_TCC_STATIC    1
#define CONFIG_TCC_SEMLOCK   0
#define CONFIG_TCC_BACKTRACE 0
#define CONFIG_TCC_BCHECK    0
#define CONFIG_TCC_PREDEFS   1
#define CONFIG_NEW_MACHO     0

/* Build separate compilation units (ONE_SOURCE=0) for fast parallel compilation. */
#ifndef ONE_SOURCE
#define ONE_SOURCE 0
#endif

/* Default Cairn OS search paths; /cairn-inc is served directly from embedded headers. */
#define CONFIG_TCCDIR              "/ext4/sdk/tcc"
#define CONFIG_TCC_SYSINCLUDEPATHS "/cairn-inc:{B}/include:/ext4/include"
#define CONFIG_TCC_LIBPATHS        "{B}:/ext4/lib"
#define CONFIG_TCC_CRTPREFIX       "/ext4/lib"
#define CONFIG_TCC_ELFINTERP       "/lib/ld-cairn.so"
#define CONFIG_OS_RELEASE          "1.0.0"

/* Separate RX/RO/RW page alignment + W^X-backed MemoryObject allocation for `tcc -run`. */
#define PAGESIZE                   4096
#define CONFIG_RUNMEM_RO           1
#define CONFIG_RUNMEM_VIRTUALALLOC 1

#ifndef __CAIRN__
#define __CAIRN__ 1
#endif

#endif /* CAIRN_TCC_CONFIG_H */
