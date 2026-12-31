/*
 * Cairn OS C11 parent<->child IPC demo (`ipc-ping.elf`).
 *
 * Demonstrates Cairn-style process spawning without POSIX `fork()` or pipes:
 *   1. Spawns `ipc-pong` as an isolated child domain via `cairn_ipc_spawn()`
 *      with a direct kernel-mediated zero-copy SPSC ring + shared BufferSlab + Doorbell.
 *   2. Exchanges structured PING/PONG messages every second (default: 5 rounds at
 *      1000 ms; configurable via `--count N` [0 = infinite] and `--interval-ms M`).
 *   3. Sends an explicit `OP_STOP` message and reaps the child via `cairn_ipc_wait()`.
 */

#include <cairn_app.h>

#define IPC_OP_PING 1U
#define IPC_OP_STOP 2U

static int str_eq(const char *a, const char *b) {
    while (*a != '\0' && *b != '\0') {
        if (*a != *b) {
            return 0;
        }
        ++a;
        ++b;
    }
    return *a == *b;
}

static int parse_u32(const char *s, uint32_t *out) {
    if (s == (const char *)0 || *s == '\0') {
        return 0;
    }
    uint64_t v = 0;
    while (*s != '\0') {
        if (*s < '0' || *s > '9') {
            return 0;
        }
        v = v * 10U + (uint64_t)(*s - '0');
        if (v > 0xFFFFFFFFULL) {
            return 0;
        }
        ++s;
    }
    *out = (uint32_t)v;
    return 1;
}

/* Sleeps `ms` milliseconds in 50 ms slices while polling lifecycle interrupts (Ctrl+C). */
static int sleep_interruptible_ms(uint32_t ms) {
    uint32_t rem = ms;
    while (rem > 0U) {
        if (cairn_lifecycle_poll() != CAIRN_LIFECYCLE_NONE) {
            return 1;
        }
        uint32_t step = rem > 50U ? 50U : rem;
        cairn_sleep_ms(step);
        rem -= step;
    }
    return cairn_lifecycle_poll() != CAIRN_LIFECYCLE_NONE;
}

int main(int argc, char **argv) {
    uint32_t count = 5U;
    uint32_t interval_ms = 1000U;

    for (int i = 0; i < argc; ++i) {
        if (str_eq(argv[i], "--count") && i + 1 < argc) {
            if (!parse_u32(argv[++i], &count)) {
                cairn_printf("ipc-ping: invalid --count value\n");
                return 2;
            }
        } else if (str_eq(argv[i], "--interval-ms") && i + 1 < argc) {
            if (!parse_u32(argv[++i], &interval_ms)) {
                cairn_printf("ipc-ping: invalid --interval-ms value\n");
                return 2;
            }
        } else if (str_eq(argv[i], "--help") || str_eq(argv[i], "-h")) {
            cairn_printf("usage: ipc-ping [--count N (0=forever, default 5)] [--interval-ms M (default 1000)]\n");
            return 0;
        }
    }

    uint32_t my_dom = cairn_domain_id();
    cairn_ipc_channel_t ch;
    int64_t rc = cairn_ipc_spawn("ipc-pong", (const char *)0, 0U, &ch);
    if (rc < 0) {
        cairn_printf("[ipc-ping dom=%u] cairn_ipc_spawn(\"ipc-pong\") failed: %lld\n",
                     my_dom, (long long)rc);
        return 1;
    }

    cairn_printf("[ipc-ping dom=%u] spawned ipc-pong (dom=%u, ring_len=%u, interval=%ums)\n",
                 my_dom, ch.peer_domain_id, ch.ring_len, interval_ms);

    uint32_t seq = 0U;
    int failed = 0;
    while (count == 0U || seq < count) {
        ++seq;

        char req[64];
        int64_t req_len = cairn_snprintf(req, sizeof(req), "PING #%u from dom=%u", seq, my_dom);

        uint8_t resp[256];
        uint64_t t0 = cairn_clock_ns();
        int64_t n = cairn_ipc_call(
            &ch, IPC_OP_PING, (const uint8_t *)req, (size_t)req_len, resp, sizeof(resp));
        uint64_t rtt_us = (cairn_clock_ns() - t0) / 1000ULL;

        if (n < 0) {
            cairn_printf("[ipc-ping dom=%u] call #%u failed: %lld\n", my_dom, seq, (long long)n);
            failed = 1;
            break;
        }

        cairn_printf("[ipc-ping dom=%u] sent \"%s\" -> recv \"%.*s\" (rtt=%llu us)\n",
                     my_dom, req, (int)n, (const char *)resp, (unsigned long long)rtt_us);

        if (count != 0U && seq >= count) {
            break;
        }
        if (sleep_interruptible_ms(interval_ms)) {
            break;
        }
    }

    uint8_t bye[32];
    (void)cairn_ipc_call(&ch, IPC_OP_STOP, (const uint8_t *)"STOP", 4U, bye, sizeof(bye));

    int32_t child_exit = -1;
    int64_t wait_rc = cairn_ipc_wait(&ch, 0U, &child_exit);

    cairn_printf("[ipc-ping dom=%u] completed %u round(s); child exit=%d (wait_rc=%lld)\n",
                 my_dom, seq, child_exit, (long long)wait_rc);

    return (failed || wait_rc != 0 || child_exit != 0) ? 1 : 0;
}
