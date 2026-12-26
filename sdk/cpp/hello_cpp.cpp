/*
 * Cairn OS standalone freestanding C++20 application (`hello-cpp.elf`).
 *
 * Demonstrates the pure-Cairn header-only C++20 RAII SDK (`include/cairn.hpp`):
 *   - Zero-STL, zero-exceptions, zero-RTTI freestanding C++20
 *   - `cairn::StrView`, `cairn::Span`, `cairn::Result`, move-only `cairn::AnyCap`
 *   - Scoped environment (`cairn::env::set` / `get` / `remove`) & RTC wall clock
 *   - `cairn::io::write` / `cairn::io::flush` over `cairn.proc.v1`
 *   - `CAIRN_MAIN()` entry point in `.text._start` and clean `PROC_OP_EXIT(0)`
 */

#include "cairn.hpp"

namespace {

class StackFormatter {
public:
    constexpr void push(cairn::StrView sv) noexcept {
        for (char c : sv) {
            if (len_ < sizeof(buf_)) {
                buf_[len_++] = c;
            }
        }
    }

    constexpr void push_u64(uint64_t val) noexcept {
        char tmp[24] = {};
        size_t n = 0U;
        if (val == 0U) {
            tmp[n++] = '0';
        } else {
            while (val > 0U && n < sizeof(tmp)) {
                tmp[n++] = static_cast<char>('0' + (val % 10U));
                val /= 10U;
            }
        }
        while (n > 0U && len_ < sizeof(buf_)) {
            buf_[len_++] = tmp[--n];
        }
    }

    [[nodiscard]] constexpr cairn::StrView view() const noexcept {
        return cairn::StrView(buf_, len_);
    }

private:
    char buf_[512] = {};
    size_t len_ = 0U;
};

} // namespace

int cairn_main(int argc, const char **argv) {
    const uint32_t dom = cairn::domain_id();
    const uint64_t now_ns = cairn::time::now_ns();
    const uint64_t unix_secs = cairn::time::wall_clock_unix_secs();
    (void)now_ns;

    // Exercise move-only RAII Cap semantics with an invalid handle (safe no-op dtor).
    cairn::AnyCap cap_a = cairn::AnyCap::invalid();
    cairn::AnyCap cap_b = cairn::detail::move(cap_a);
    if (cap_b.valid()) {
        return 3;
    }

    // Exercise IPv4 literal resolution (fast-path local parse, zero network dependency).
    const auto lo = cairn::net::resolve("127.0.0.1");
    if (lo.is_err() || lo.value() != cairn::net::Ipv4Addr::localhost()) {
        return 6;
    }

    StackFormatter out;
    out.push("hello from Cairn C++20 SDK (argc=");
    out.push_u64(argc > 0 ? static_cast<uint64_t>(argc) : 0U);
    out.push(", domain=");
    out.push_u64(static_cast<uint64_t>(dom));
    out.push(")\n");

    if (cairn::io::write(out.view()).is_err()) {
        return 1;
    }

    for (int i = 0; i < argc; ++i) {
        StackFormatter line;
        line.push("  argv[");
        line.push_u64(static_cast<uint64_t>(i));
        line.push("] = ");
        line.push(cairn::StrView(argv[i]));
        line.push("\n");
        if (cairn::io::write(line.view()).is_err()) {
            return 1;
        }
    }

    // Exercise scoped in-process environment overlay and hardware RTC wall clock.
    if (cairn::env::set("CAIRN_SDK", "cpp20").is_err()) {
        return 4;
    }
    char env_buf[32] = {};
    const auto env_res = cairn::env::get("CAIRN_SDK", env_buf);
    if (env_res.is_err() || cairn::StrView(env_buf, env_res.value()) != "cpp20") {
        return 5;
    }
    if (cairn::env::remove("CAIRN_SDK").is_err() ||
        cairn::env::get("CAIRN_SDK", env_buf).is_ok()) {
        return 5;
    }

    StackFormatter meta;
    meta.push("  env[CAIRN_SDK] = cpp20, unix_secs = ");
    meta.push_u64(unix_secs);
    meta.push("\n");
    if (cairn::io::write(meta.view()).is_err()) {
        return 1;
    }

    // Exercise the lazy demand-zero heap allocator via cairn::ByteSpan.
    if (uint8_t *raw = cairn_alloc(64U, 16U); raw != nullptr) {
        cairn::ByteSpan scratch(raw, 64U);
        for (size_t i = 0U; i < scratch.size(); ++i) {
            scratch[i] = static_cast<uint8_t>(0xC0U + (i & 0x0FU));
        }
        const uint8_t check = scratch[63];
        cairn_free(raw, 64U, 16U);
        if (check != 0xCFU) {
            return 2;
        }
    }

    (void)cairn::io::flush();
    return 0;
}

CAIRN_MAIN()
