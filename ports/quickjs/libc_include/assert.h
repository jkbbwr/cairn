#ifndef CAIRN_QJS_ASSERT_H
#define CAIRN_QJS_ASSERT_H

#ifdef NDEBUG
#define assert(expr) ((void)0)
#else
_Noreturn void __cairn_assert_fail(const char *expr, const char *file,
                                   int line, const char *func);
#define assert(expr)                                                            \
    ((expr) ? (void)0                                                           \
            : __cairn_assert_fail(#expr, __FILE__, __LINE__, __func__))
#endif

#ifndef static_assert
#define static_assert _Static_assert
#endif

#endif /* CAIRN_QJS_ASSERT_H */
