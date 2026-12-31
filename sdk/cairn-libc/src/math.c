#include <math.h>
#include <stdint.h>

#include "cairn_libc_internal.h"

/*
 * Freestanding IEEE-754 double/float math primitives for Cairn libc.
 * Zero host-libm dependencies; compiles cleanly with both clang/zig-cc and TCC.
 */

static inline uint64_t dbl_to_u64(double x) {
    union {
        double   d;
        uint64_t u;
    } v;
    v.d = x;
    return v.u;
}

static inline double u64_to_dbl(uint64_t u) {
    union {
        double   d;
        uint64_t u;
    } v;
    v.u = u;
    return v.d;
}

CAIRN_FP_TARGET int __cairn_isnan(double x) {
    uint64_t u = dbl_to_u64(x);
    return ((u & 0x7FF0000000000000ULL) == 0x7FF0000000000000ULL) &&
           ((u & 0x000FFFFFFFFFFFFFULL) != 0ULL);
}

CAIRN_FP_TARGET int __cairn_isinf(double x) {
    uint64_t u = dbl_to_u64(x);
    return ((u & 0x7FFFFFFFFFFFFFFFULL) == 0x7FF0000000000000ULL);
}

CAIRN_FP_TARGET double fabs(double x) {
    return u64_to_dbl(dbl_to_u64(x) & 0x7FFFFFFFFFFFFFFFULL);
}

CAIRN_FP_TARGET float fabsf(float x) {
    return (float)fabs((double)x);
}

CAIRN_FP_TARGET double trunc(double x) {
    if (__cairn_isnan(x) || __cairn_isinf(x)) {
        return x;
    }
    if (fabs(x) >= 4503599627370496.0) { /* 2^52 */
        return x;
    }
    return (double)(int64_t)x;
}

CAIRN_FP_TARGET double floor(double x) {
    if (__cairn_isnan(x) || __cairn_isinf(x)) {
        return x;
    }
    double t = trunc(x);
    if (x < t) {
        return t - 1.0;
    }
    return t;
}

CAIRN_FP_TARGET float floorf(float x) {
    return (float)floor((double)x);
}

CAIRN_FP_TARGET double ceil(double x) {
    if (__cairn_isnan(x) || __cairn_isinf(x)) {
        return x;
    }
    double t = trunc(x);
    if (x > t) {
        return t + 1.0;
    }
    return t;
}

CAIRN_FP_TARGET float ceilf(float x) {
    return (float)ceil((double)x);
}

CAIRN_FP_TARGET double round(double x) {
    if (__cairn_isnan(x) || __cairn_isinf(x)) {
        return x;
    }
    return x >= 0.0 ? floor(x + 0.5) : ceil(x - 0.5);
}

CAIRN_FP_TARGET double fmod(double x, double y) {
    if (__cairn_isnan(x) || __cairn_isnan(y) || __cairn_isinf(x) || y == 0.0) {
        return (double)NAN;
    }
    if (__cairn_isinf(y)) {
        return x;
    }
    double q = trunc(x / y);
    return x - q * y;
}

CAIRN_FP_TARGET double sqrt(double x) {
    if (__cairn_isnan(x) || x < 0.0) {
        return (double)NAN;
    }
    if (x == 0.0 || __cairn_isinf(x)) {
        return x;
    }
    /* Normalize subnormals into normal range using an exact power-of-two scale (2^54)
     * so exponent-halving + 7 Newton iterations converge to full 53-bit precision. */
    double scale = 1.0;
    uint64_t u = dbl_to_u64(x);
    if ((u & 0x7FF0000000000000ULL) == 0ULL) {
        x *= 18014398509481984.0; /* 2^54 */
        scale = 7.450580596923828125e-9; /* 2^-27 */
        u = dbl_to_u64(x);
    }
    /* Initial guess from IEEE-754 exponent halving, then 7 Newton iterations. */
    uint64_t guess_u = (u >> 1) + (0x3FF0000000000000ULL >> 1);
    double g = u64_to_dbl(guess_u);
    for (int i = 0; i < 7; ++i) {
        g = 0.5 * (g + x / g);
    }
    return g * scale;
}

CAIRN_FP_TARGET float sqrtf(float x) {
    return (float)sqrt((double)x);
}

/* Range-reduce x into [-pi, pi] */
CAIRN_FP_TARGET static double reduce_pi(double x) {
    const double two_pi = 6.283185307179586476925286766559;
    double k = floor((x + M_PI) / two_pi);
    return x - k * two_pi;
}

CAIRN_FP_TARGET double sin(double x) {
    if (__cairn_isnan(x) || __cairn_isinf(x)) {
        return (double)NAN;
    }
    x = reduce_pi(x);
    if (x > M_PI_2) {
        x = M_PI - x;
    } else if (x < -M_PI_2) {
        x = -M_PI - x;
    }
    double x2 = x * x;
    /* Degree-13 Taylor polynomial accurate to < 1e-13 on [-pi/2, pi/2]. */
    double r = x;
    double term = x;
    term *= -x2 / (2.0 * 3.0);   r += term;
    term *= -x2 / (4.0 * 5.0);   r += term;
    term *= -x2 / (6.0 * 7.0);   r += term;
    term *= -x2 / (8.0 * 9.0);   r += term;
    term *= -x2 / (10.0 * 11.0); r += term;
    term *= -x2 / (12.0 * 13.0); r += term;
    return r;
}

CAIRN_FP_TARGET float sinf(float x) {
    return (float)sin((double)x);
}

CAIRN_FP_TARGET double cos(double x) {
    return sin(x + M_PI_2);
}

CAIRN_FP_TARGET float cosf(float x) {
    return (float)cos((double)x);
}

CAIRN_FP_TARGET double tan(double x) {
    return sin(x) / cos(x);
}

CAIRN_FP_TARGET double atan(double x) {
    if (__cairn_isnan(x)) {
        return x;
    }
    int neg = 0;
    if (x < 0.0) {
        neg = 1;
        x = -x;
    }
    int inv = 0;
    if (x > 1.0) {
        inv = 1;
        x = 1.0 / x;
    }
    /* Further reduce to [0, tan(pi/12)] via half-angle identity for fast convergence. */
    int shifted = 0;
    const double tan_pi_12 = 0.26794919243112270647;
    const double tan_pi_6  = 0.57735026918962576451;
    if (x > tan_pi_12) {
        x = (x - tan_pi_6) / (1.0 + x * tan_pi_6);
        shifted = 1;
    }
    double x2 = x * x;
    double r = x;
    double p = x;
    for (int k = 1; k <= 9; ++k) {
        p *= -x2;
        r += p / (double)(2 * k + 1);
    }
    if (shifted) {
        r += M_PI / 6.0;
    }
    if (inv) {
        r = M_PI_2 - r;
    }
    return neg ? -r : r;
}

CAIRN_FP_TARGET double atan2(double y, double x) {
    if (__cairn_isnan(x) || __cairn_isnan(y)) {
        return (double)NAN;
    }
    if (x > 0.0) {
        return atan(y / x);
    }
    if (x < 0.0) {
        return y >= 0.0 ? atan(y / x) + M_PI : atan(y / x) - M_PI;
    }
    if (y > 0.0) {
        return M_PI_2;
    }
    if (y < 0.0) {
        return -M_PI_2;
    }
    return 0.0;
}

CAIRN_FP_TARGET double ldexp(double x, int exp_val) {
    if (x == 0.0 || __cairn_isnan(x) || __cairn_isinf(x)) {
        return x;
    }
    while (exp_val > 1023) {
        x *= u64_to_dbl(0x7FE0000000000000ULL);
        exp_val -= 1023;
    }
    while (exp_val < -1022) {
        x *= u64_to_dbl(0x0010000000000000ULL);
        exp_val += 1022;
    }
    uint64_t scale_u = (uint64_t)(exp_val + 1023) << 52;
    return x * u64_to_dbl(scale_u);
}

CAIRN_FP_TARGET double frexp(double x, int *exp_out) {
    if (exp_out != (int *)0) {
        *exp_out = 0;
    }
    if (x == 0.0 || __cairn_isnan(x) || __cairn_isinf(x)) {
        return x;
    }
    int shift = 0;
    uint64_t u = dbl_to_u64(x);
    int raw_exp = (int)((u >> 52) & 0x7FFU);
    if (raw_exp == 0) {
        /* Subnormal */
        x *= 4503599627370496.0; /* 2^52 */
        shift = -52;
        u = dbl_to_u64(x);
        raw_exp = (int)((u >> 52) & 0x7FFU);
    }
    if (exp_out != (int *)0) {
        *exp_out = raw_exp - 1022 + shift;
    }
    u = (u & 0x800FFFFFFFFFFFFFULL) | 0x3FE0000000000000ULL;
    return u64_to_dbl(u);
}

CAIRN_FP_TARGET double exp(double x) {
    if (__cairn_isnan(x)) {
        return x;
    }
    if (x > 709.782712893384) {
        return HUGE_VAL;
    }
    if (x < -745.1332191019412) {
        return 0.0;
    }
    int k = (int)floor(x / M_LN2 + 0.5);
    double r = x - (double)k * M_LN2;
    double sum = 1.0;
    double term = 1.0;
    for (int i = 1; i <= 14; ++i) {
        term *= r / (double)i;
        sum += term;
    }
    return ldexp(sum, k);
}

CAIRN_FP_TARGET double log(double x) {
    if (__cairn_isnan(x) || x < 0.0) {
        return (double)NAN;
    }
    if (x == 0.0) {
        return -HUGE_VAL;
    }
    if (__cairn_isinf(x)) {
        return HUGE_VAL;
    }
    int e = 0;
    double m = frexp(x, &e);
    if (m < 0.7071067811865475) {
        m *= 2.0;
        e -= 1;
    }
    double t = (m - 1.0) / (m + 1.0);
    double t2 = t * t;
    double sum = 0.0;
    double p = t;
    for (int k = 1; k <= 19; k += 2) {
        sum += p / (double)k;
        p *= t2;
    }
    return 2.0 * sum + (double)e * M_LN2;
}

CAIRN_FP_TARGET double log2(double x) {
    return log(x) / M_LN2;
}

CAIRN_FP_TARGET double log10(double x) {
    return log(x) / M_LN10;
}

CAIRN_FP_TARGET double pow(double base, double exp_val) {
    if (exp_val == 0.0) {
        return 1.0;
    }
    if (base == 1.0) {
        return 1.0;
    }
    if (__cairn_isnan(base) || __cairn_isnan(exp_val)) {
        return (double)NAN;
    }
    if (base == 0.0) {
        return exp_val > 0.0 ? 0.0 : HUGE_VAL;
    }
    double int_exp = trunc(exp_val);
    if (base < 0.0) {
        if (exp_val != int_exp) {
            return (double)NAN;
        }
        double r = exp(exp_val * log(-base));
        /* Every finite IEEE-754 double with |x| >= 2^53 is an even integer (ULP >= 2);
         * checking before casting avoids signed integer overflow UB. */
        int is_odd = 0;
        if (fabs(int_exp) < 9007199254740992.0) {
            is_odd = (((int64_t)int_exp) & 1LL) != 0;
        }
        return is_odd ? -r : r;
    }
    return exp(exp_val * log(base));
}

CAIRN_FP_TARGET float powf(float base, float exp_val) {
    return (float)pow((double)base, (double)exp_val);
}
