/* C11 <assert.h> may be re-included with different NDEBUG states. */

#undef assert

#ifdef __cplusplus
extern "C" {
#endif

#ifdef __cplusplus
[[noreturn]] void __cairn_assert_fail(const char *expr, const char *file, int line, const char *func);
#elif defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && !defined(__TINYC__)
_Noreturn void __cairn_assert_fail(const char *expr, const char *file, int line, const char *func);
#else
void __cairn_assert_fail(const char *expr, const char *file, int line, const char *func);
#endif

#ifdef __cplusplus
}
#endif

#ifdef NDEBUG
#  define assert(expr) ((void)0)
#else
#  define assert(expr) \
    ((expr) ? (void)0 : __cairn_assert_fail(#expr, __FILE__, __LINE__, __func__))
#endif

#if !defined(__cplusplus) && defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L
#  ifndef static_assert
#    define static_assert _Static_assert
#  endif
#endif
