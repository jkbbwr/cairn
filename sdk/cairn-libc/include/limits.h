#ifndef CAIRN_LIBC_LIMITS_H
#define CAIRN_LIBC_LIMITS_H

#ifndef __CHAR_BIT__
#  define __CHAR_BIT__ 8
#endif
#ifndef __LONG_MAX__
#  define __LONG_MAX__ 9223372036854775807L
#endif
#ifndef __LONG_LONG_MAX__
#  define __LONG_LONG_MAX__ 9223372036854775807LL
#endif

#define CHAR_BIT   __CHAR_BIT__

#define SCHAR_MIN  (-128)
#define SCHAR_MAX  127
#define UCHAR_MAX  255

#ifdef __CHAR_UNSIGNED__
#  define CHAR_MIN 0
#  define CHAR_MAX UCHAR_MAX
#else
#  define CHAR_MIN SCHAR_MIN
#  define CHAR_MAX SCHAR_MAX
#endif

#define SHRT_MIN   (-32767 - 1)
#define SHRT_MAX   32767
#define USHRT_MAX  65535

#define INT_MIN    (-2147483647 - 1)
#define INT_MAX    2147483647
#define UINT_MAX   4294967295U

#define LONG_MIN   (-__LONG_MAX__ - 1L)
#define LONG_MAX   __LONG_MAX__
#define ULONG_MAX  (__LONG_MAX__ * 2UL + 1UL)

#define LLONG_MIN  (-__LONG_LONG_MAX__ - 1LL)
#define LLONG_MAX  __LONG_LONG_MAX__
#define ULLONG_MAX (__LONG_LONG_MAX__ * 2ULL + 1ULL)

#define MB_LEN_MAX 4
#define PATH_MAX   256

#endif /* CAIRN_LIBC_LIMITS_H */
