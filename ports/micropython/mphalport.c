#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "cairn_app.h"
#include "py/mphal.h"
#include "py/stream.h"
#include "shared/readline/readline.h"

/*
 * Cairn OS Hardware Abstraction Layer for MicroPython.
 *
 * Bridges MicroPython's stdout/stdin console and monotonic timer/sleep hooks
 * onto Cairn's pure-Cairn application runtime (`cairn_write`, `cairn_flush`,
 * `cairn_read`, `cairn_clock_ns`, `cairn_sleep_ms`, `cairn_sleep_ns`).
 */

static int s_interrupt_char = -1;
static uint8_t s_tx_last_byte = 0;

/* Small RX ring buffer so pasted lines / VT100 escape sequences are never lost. */
#define RX_BUF_CAP 64U
static uint8_t s_rx_buf[RX_BUF_CAP];
static size_t s_rx_head = 0;
static size_t s_rx_tail = 0;
static uint8_t s_rx_last_was_cr = 0;

static void write_all(const uint8_t *buf, size_t len) {
    size_t off = 0;
    while (off < len) {
        int64_t rc = cairn_write(buf + off, len - off);
        if (rc <= 0) {
            break;
        }
        off += (size_t)rc;
    }
}

mp_uint_t mp_hal_stdout_tx_strn(const char *str, size_t len) {
    if (str == NULL || len == 0) {
        return 0;
    }

    /* Translate bare '\n' (not already preceded by '\r') into "\r\n" for clean VT100 serial output. */
    const uint8_t *p = (const uint8_t *)str;
    size_t chunk_start = 0;
    for (size_t i = 0; i < len; ++i) {
        uint8_t b = p[i];
        if (b == '\n' && s_tx_last_byte != '\r') {
            if (i > chunk_start) {
                write_all(p + chunk_start, i - chunk_start);
            }
            static const uint8_t crlf[2] = { '\r', '\n' };
            write_all(crlf, 2);
            chunk_start = i + 1;
        }
        s_tx_last_byte = b;
    }
    if (len > chunk_start) {
        write_all(p + chunk_start, len - chunk_start);
    }

    (void)cairn_flush();
    return (mp_uint_t)len;
}

void mp_hal_stdout_tx_strn_cooked(const char *str, size_t len) {
    (void)mp_hal_stdout_tx_strn(str, len);
}

void mp_hal_stdout_tx_str(const char *str) {
    if (str != NULL) {
        (void)mp_hal_stdout_tx_strn(str, strlen(str));
    }
}

static int rx_refill_nonblock(void) {
    if (s_rx_head < s_rx_tail) {
        return 1;
    }
    s_rx_head = 0;
    s_rx_tail = 0;
    int64_t n = cairn_read(s_rx_buf, sizeof(s_rx_buf));
    if (n > 0) {
        s_rx_tail = (size_t)n;
        return 1;
    }
    if (n == 0 || n == CAIRN_ERR_AGAIN) {
        return 0;
    }
    return -1;
}

int mp_hal_stdin_rx_chr(void) {
    for (;;) {
        int ready = rx_refill_nonblock();
        if (ready < 0) {
            /* Stream closed / EOF: signal Ctrl-D to exit REPL cleanly. */
            return CHAR_CTRL_D;
        }
        if (ready == 0) {
            /* Idle wait at ~0% CPU until console input arrives. */
            cairn_sleep_ms(5);
            continue;
        }

        uint8_t c = s_rx_buf[s_rx_head++];
        /* Collapse "\r\n" into a single '\r' and map bare '\n' to '\r' for readline. */
        if (c == '\n') {
            if (s_rx_last_was_cr) {
                s_rx_last_was_cr = 0;
                continue;
            }
            return '\r';
        }
        s_rx_last_was_cr = (c == '\r') ? 1U : 0U;
        return (int)c;
    }
}

uintptr_t mp_hal_stdio_poll(uintptr_t poll_flags) {
    uintptr_t ret = 0;
    if (poll_flags & MP_STREAM_POLL_WR) {
        ret |= MP_STREAM_POLL_WR;
    }
    if (poll_flags & MP_STREAM_POLL_RD) {
        if (rx_refill_nonblock() > 0) {
            ret |= MP_STREAM_POLL_RD;
        }
    }
    return ret;
}

mp_uint_t mp_hal_ticks_ms(void) {
    return (mp_uint_t)(cairn_clock_ns() / 1000000ULL);
}

mp_uint_t mp_hal_ticks_us(void) {
    return (mp_uint_t)(cairn_clock_ns() / 1000ULL);
}

mp_uint_t mp_hal_ticks_cpu(void) {
    return (mp_uint_t)cairn_clock_ns();
}

uint64_t mp_hal_time_ns(void) {
    return cairn_clock_ns();
}

void mp_hal_delay_ms(mp_uint_t ms) {
    cairn_sleep_ms((uint64_t)ms);
}

void mp_hal_delay_us(mp_uint_t us) {
    cairn_sleep_ns((uint64_t)us * 1000ULL);
}

void mp_hal_set_interrupt_char(int c) {
    s_interrupt_char = c;
}
