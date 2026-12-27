#ifndef CAIRN_QJS_INTTYPES_H
#define CAIRN_QJS_INTTYPES_H

#include <stdint.h>

/* LP64 format specifiers (aarch64, x86_64, riscv64 freestanding) */
#define PRId8   "d"
#define PRId16  "d"
#define PRId32  "d"
#define PRId64  "ld"
#define PRIdPTR "ld"
#define PRIdMAX "ld"

#define PRIi8   "i"
#define PRIi16  "i"
#define PRIi32  "i"
#define PRIi64  "li"
#define PRIiPTR "li"
#define PRIiMAX "li"

#define PRIu8   "u"
#define PRIu16  "u"
#define PRIu32  "u"
#define PRIu64  "lu"
#define PRIuPTR "lu"
#define PRIuMAX "lu"

#define PRIo8   "o"
#define PRIo16  "o"
#define PRIo32  "o"
#define PRIo64  "lo"
#define PRIoPTR "lo"

#define PRIx8   "x"
#define PRIx16  "x"
#define PRIx32  "x"
#define PRIx64  "lx"
#define PRIxPTR "lx"

#define PRIX8   "X"
#define PRIX16  "X"
#define PRIX32  "X"
#define PRIX64  "lX"
#define PRIXPTR "lX"

#endif /* CAIRN_QJS_INTTYPES_H */
