#ifndef CAIRN_LIBC_MATH_H
#define CAIRN_LIBC_MATH_H

#ifdef __cplusplus
extern "C" {
#endif

#define M_E        2.71828182845904523536
#define M_LN2      0.69314718055994530942
#define M_LN10     2.30258509299404568402
#define M_PI       3.14159265358979323846
#define M_PI_2     1.57079632679489661923
#define M_PI_4     0.78539816339744830962
#define M_SQRT2    1.41421356237309504880

#if defined(__GNUC__) || defined(__clang__)
#  define HUGE_VAL (__builtin_huge_val())
#  define INFINITY (__builtin_inff())
#  define NAN      (__builtin_nanf(""))
#else
#  define HUGE_VAL (1e308 * 1e308)
#  define INFINITY ((float)(1e308 * 1e308))
#  define NAN      ((float)(0.0 / 0.0))
#endif

double fabs(double x);
float  fabsf(float x);
double floor(double x);
float  floorf(float x);
double ceil(double x);
float  ceilf(float x);
double trunc(double x);
double round(double x);
double fmod(double x, double y);
double sqrt(double x);
float  sqrtf(float x);
double sin(double x);
float  sinf(float x);
double cos(double x);
float  cosf(float x);
double tan(double x);
double atan(double x);
double atan2(double y, double x);
double exp(double x);
double log(double x);
double log2(double x);
double log10(double x);
double pow(double base, double exp_val);
float  powf(float base, float exp_val);
double ldexp(double x, int exp_val);
double frexp(double x, int *exp_out);

int __cairn_isnan(double x);
int __cairn_isinf(double x);

#ifndef isnan
#  define isnan(x) __cairn_isnan((double)(x))
#endif
#ifndef isinf
#  define isinf(x) __cairn_isinf((double)(x))
#endif

#ifdef __cplusplus
}
#endif

#endif /* CAIRN_LIBC_MATH_H */
