#ifndef CAIRN_TCC_LIBC_MATH_H
#define CAIRN_TCC_LIBC_MATH_H

#ifndef HUGE_VAL
#define HUGE_VAL (__builtin_huge_val())
#endif
#ifndef HUGE_VALF
#define HUGE_VALF (__builtin_huge_valf())
#endif
#ifndef HUGE_VALL
#define HUGE_VALL (__builtin_huge_vall())
#endif
#ifndef INFINITY
#define INFINITY (__builtin_inff())
#endif
#ifndef NAN
#define NAN (__builtin_nanf(""))
#endif

double fabs(double x);
double ldexp(double x, int exp);
long double ldexpl(long double x, int exp);

#endif /* CAIRN_TCC_LIBC_MATH_H */
