/*
 * Cairn OS freestanding native C formatter (`fmt.c`).
 *
 * Zero-libc, zero-heap safe `printf` subset archived into `libcairn_c_rt.a`:
 *   - `cairn_vsnprintf`, `cairn_snprintf`, `cairn_vprintf`, `cairn_printf`
 *   - Supports: `%%`, `%c`, `%s`, `%.*s`, `%d`/`%i`, `%u`, `%x`/`%X`, `%p`
 *   - Flags: `-`, `0`, `+`, ` `, `#`; width & precision (including `*`);
 *     length modifiers: `hh`, `h`, `l`, `ll`, `z`
 *   - Intentionally omits `%n` (no arbitrary memory writes via format strings)
 */

#include <stdarg.h>
#include <stddef.h>
#include <stdint.h>

#include <cairn_app.h>

typedef struct fmt_sink {
    char  *buf;
    size_t cap;
    size_t pos;
    size_t total;
    int    to_stdout;
} fmt_sink_t;

static void sink_flush_stdout(fmt_sink_t *s) {
    if (s->to_stdout && s->pos > 0U) {
        (void)cairn_write((const uint8_t *)s->buf, s->pos);
        s->pos = 0U;
    }
}

static void sink_putc(fmt_sink_t *s, char c) {
    s->total += 1U;
    if (s->to_stdout) {
        if (s->pos >= s->cap) {
            sink_flush_stdout(s);
        }
        s->buf[s->pos++] = c;
    } else if (s->buf != (char *)0 && s->cap > 0U) {
        if (s->pos + 1U < s->cap) {
            s->buf[s->pos++] = c;
        }
    }
}

static void sink_repeat(fmt_sink_t *s, char c, int count) {
    for (int i = 0; i < count; ++i) {
        sink_putc(s, c);
    }
}

static void sink_puts_n(fmt_sink_t *s, const char *str, size_t n) {
    for (size_t i = 0U; i < n; ++i) {
        sink_putc(s, str[i]);
    }
}

static int fmt_core(fmt_sink_t *s, const char *fmt, va_list ap) {
    if (fmt == (const char *)0) {
        return CAIRN_ERR_INVAL;
    }

    while (*fmt != '\0') {
        if (*fmt != '%') {
            sink_putc(s, *fmt++);
            continue;
        }
        ++fmt;
        if (*fmt == '\0') {
            break;
        }
        if (*fmt == '%') {
            sink_putc(s, '%');
            ++fmt;
            continue;
        }

        /* Flags */
        int flag_left = 0;
        int flag_zero = 0;
        int flag_plus = 0;
        int flag_space = 0;
        int flag_alt = 0;
        for (;;) {
            if (*fmt == '-') {
                flag_left = 1;
            } else if (*fmt == '0') {
                flag_zero = 1;
            } else if (*fmt == '+') {
                flag_plus = 1;
            } else if (*fmt == ' ') {
                flag_space = 1;
            } else if (*fmt == '#') {
                flag_alt = 1;
            } else {
                break;
            }
            ++fmt;
        }
        if (flag_left) {
            flag_zero = 0;
        }

        /* Width */
        int width = 0;
        if (*fmt == '*') {
            ++fmt;
            width = va_arg(ap, int);
            if (width < 0) {
                flag_left = 1;
                flag_zero = 0;
                width = -width;
            }
        } else {
            while (*fmt >= '0' && *fmt <= '9') {
                width = width * 10 + (*fmt - '0');
                ++fmt;
            }
        }

        /* Precision */
        int has_prec = 0;
        int prec = 0;
        if (*fmt == '.') {
            has_prec = 1;
            ++fmt;
            if (*fmt == '*') {
                ++fmt;
                prec = va_arg(ap, int);
                if (prec < 0) {
                    has_prec = 0;
                    prec = 0;
                }
            } else {
                while (*fmt >= '0' && *fmt <= '9') {
                    prec = prec * 10 + (*fmt - '0');
                    ++fmt;
                }
            }
        }

        /* Length modifier: 0=default, 1=l, 2=ll, 3=z, 4=h, 5=hh */
        int len_mod = 0;
        if (*fmt == 'l') {
            ++fmt;
            if (*fmt == 'l') {
                ++fmt;
                len_mod = 2;
            } else {
                len_mod = 1;
            }
        } else if (*fmt == 'z') {
            ++fmt;
            len_mod = 3;
        } else if (*fmt == 'h') {
            ++fmt;
            if (*fmt == 'h') {
                ++fmt;
                len_mod = 5;
            } else {
                len_mod = 4;
            }
        }

        char spec = *fmt;
        if (spec == '\0') {
            break;
        }
        ++fmt;

        if (spec == 'c') {
            char ch = (char)va_arg(ap, int);
            int pad = width > 1 ? width - 1 : 0;
            if (!flag_left) {
                sink_repeat(s, ' ', pad);
            }
            sink_putc(s, ch);
            if (flag_left) {
                sink_repeat(s, ' ', pad);
            }
            continue;
        }

        if (spec == 's') {
            const char *str = va_arg(ap, const char *);
            if (str == (const char *)0) {
                str = "(null)";
            }
            size_t slen = 0U;
            if (has_prec) {
                while (slen < (size_t)prec && str[slen] != '\0') {
                    ++slen;
                }
            } else {
                while (str[slen] != '\0') {
                    ++slen;
                }
            }
            int pad = (int)slen < width ? width - (int)slen : 0;
            if (!flag_left) {
                sink_repeat(s, ' ', pad);
            }
            sink_puts_n(s, str, slen);
            if (flag_left) {
                sink_repeat(s, ' ', pad);
            }
            continue;
        }

        if (spec == 'd' || spec == 'i' || spec == 'u' ||
            spec == 'x' || spec == 'X' || spec == 'p') {
            uint64_t uval = 0U;
            int neg = 0;
            unsigned int base = 10U;
            int upper = 0;
            const char *prefix = "";
            size_t prefix_len = 0U;

            if (spec == 'p') {
                uval = (uint64_t)(uintptr_t)va_arg(ap, const void *);
                base = 16U;
                prefix = "0x";
                prefix_len = 2U;
            } else if (spec == 'd' || spec == 'i') {
                int64_t sval;
                if (len_mod == 2) {
                    sval = (int64_t)va_arg(ap, long long);
                } else if (len_mod == 1) {
                    sval = (int64_t)va_arg(ap, long);
                } else if (len_mod == 3) {
                    sval = (int64_t)va_arg(ap, ptrdiff_t);
                } else {
                    sval = (int64_t)va_arg(ap, int);
                }
                if (sval < 0) {
                    neg = 1;
                    uval = (uint64_t)(-(sval + 1)) + 1U;
                    prefix = "-";
                    prefix_len = 1U;
                } else {
                    uval = (uint64_t)sval;
                    if (flag_plus) {
                        prefix = "+";
                        prefix_len = 1U;
                    } else if (flag_space) {
                        prefix = " ";
                        prefix_len = 1U;
                    }
                }
            } else {
                if (len_mod == 2) {
                    uval = (uint64_t)va_arg(ap, unsigned long long);
                } else if (len_mod == 1) {
                    uval = (uint64_t)va_arg(ap, unsigned long);
                } else if (len_mod == 3) {
                    uval = (uint64_t)va_arg(ap, size_t);
                } else {
                    uval = (uint64_t)va_arg(ap, unsigned int);
                }
                if (spec == 'x' || spec == 'X') {
                    base = 16U;
                    upper = (spec == 'X');
                    if (flag_alt && uval != 0U) {
                        prefix = upper ? "0X" : "0x";
                        prefix_len = 2U;
                    }
                }
            }

            (void)neg;
            const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
            char tmp[24];
            size_t ndigits = 0U;
            if (uval == 0U) {
                if (!has_prec || prec != 0) {
                    tmp[ndigits++] = '0';
                }
            } else {
                while (uval > 0U && ndigits < sizeof(tmp)) {
                    tmp[ndigits++] = digits[uval % base];
                    uval /= base;
                }
            }

            int zero_pad = 0;
            if (has_prec) {
                if (prec > (int)ndigits) {
                    zero_pad = prec - (int)ndigits;
                }
                flag_zero = 0;
            }
            int content_len = (int)prefix_len + zero_pad + (int)ndigits;
            int space_pad = width > content_len ? width - content_len : 0;

            if (flag_zero && !flag_left) {
                zero_pad += space_pad;
                space_pad = 0;
            }

            if (!flag_left) {
                sink_repeat(s, ' ', space_pad);
            }
            sink_puts_n(s, prefix, prefix_len);
            sink_repeat(s, '0', zero_pad);
            while (ndigits > 0U) {
                sink_putc(s, tmp[--ndigits]);
            }
            if (flag_left) {
                sink_repeat(s, ' ', space_pad);
            }
            continue;
        }

        /* Intentionally ignore `%n` and unknown specifiers safely. */
        if (spec != 'n') {
            sink_putc(s, '%');
            sink_putc(s, spec);
        }
    }

    return 0;
}

int64_t cairn_vsnprintf(char *buf, size_t cap, const char *fmt, va_list ap) {
    fmt_sink_t sink = {
        .buf = buf,
        .cap = cap,
        .pos = 0U,
        .total = 0U,
        .to_stdout = 0,
    };
    int rc = fmt_core(&sink, fmt, ap);
    if (rc < 0) {
        return (int64_t)rc;
    }
    if (buf != (char *)0 && cap > 0U) {
        buf[sink.pos] = '\0';
    }
    return (int64_t)sink.total;
}

int64_t cairn_snprintf(char *buf, size_t cap, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int64_t n = cairn_vsnprintf(buf, cap, fmt, ap);
    va_end(ap);
    return n;
}

int64_t cairn_vprintf(const char *fmt, va_list ap) {
    char scratch[256];
    fmt_sink_t sink = {
        .buf = scratch,
        .cap = sizeof(scratch),
        .pos = 0U,
        .total = 0U,
        .to_stdout = 1,
    };
    int rc = fmt_core(&sink, fmt, ap);
    sink_flush_stdout(&sink);
    if (rc < 0) {
        return (int64_t)rc;
    }
    return (int64_t)sink.total;
}

int64_t cairn_printf(const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int64_t n = cairn_vprintf(fmt, ap);
    va_end(ap);
    return n;
}
