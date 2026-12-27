#!/usr/bin/env bash
set -euo pipefail

# Build unmodified Linux ELF64 guest binaries for Cairn OS Layer-2 foreign binary
# compatibility (`linux-emu`) into `build/linux-guest-<arch>/`:
#   - `hello-linux.elf`       : unmodified static Linux musl guest (CI baseline)
#   - `thread-test-linux.elf` : multi-threaded pthreads + MAP_FIXED/RELRO + glibc-syscall guest
#   - `dyn-hello-linux.elf`   : dynamically-linked glibc ELF with `PT_INTERP` (`ld-linux*.so`)
#
# Usage:
#   scripts/build-linux-guest.sh <aarch64|x86_64|riscv64|all>

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# shellcheck source=scripts/lib-common.sh
source "$REPO_ROOT/scripts/lib-common.sh"

TARGET_ARG="${1:-all}"

build_arch() {
    local arch="$1"
    local musl_target
    local gnu_target

    case "$arch" in
        aarch64)
            musl_target="aarch64-linux-musl"
            gnu_target="aarch64-linux-gnu"
            ;;
        x86_64)
            musl_target="x86_64-linux-musl"
            gnu_target="x86_64-linux-gnu"
            ;;
        riscv64)
            musl_target="riscv64-linux-musl"
            gnu_target="riscv64-linux-gnu"
            ;;
        *)
            echo "error: unsupported arch '$arch' (expected aarch64, x86_64, riscv64, or all)" >&2
            exit 1
            ;;
    esac

    local out_dir="$REPO_ROOT/build/linux-guest-$arch"
    local out_hello="$out_dir/hello-linux.elf"
    local out_thread="$out_dir/thread-test-linux.elf"
    local out_dyn="$out_dir/dyn-hello-linux.elf"

    if cairn_outputs_up_to_date \
        "$out_hello" \
        "$out_thread" \
        "$out_dyn" \
        -- \
        "$REPO_ROOT/sdk/linux-guest" \
        "$REPO_ROOT/userspace/linux-emu/guests" \
        "$REPO_ROOT/scripts/build-linux-guest.sh"; then
        echo "==> [$arch] linux-guest up-to-date (skip; set CAIRN_FORCE_REBUILD=1 to rebuild)"
        return 0
    fi

    if ! command -v zig >/dev/null 2>&1; then
        echo "error: zig compiler not found in PATH" >&2
        exit 1
    fi

    mkdir -p "$out_dir"

    echo "==> [$arch] Building unmodified static Linux musl guest ($musl_target)"
    zig cc -std=c11 \
        -target "$musl_target" \
        -static \
        -Os \
        -Wall \
        -Wextra \
        -Werror \
        "$REPO_ROOT/sdk/linux-guest/hello_linux.c" \
        -o "$out_hello"

    echo "==> [$arch] Building multi-threaded + glibc-syscall Linux guest ($musl_target)"
    zig cc -std=c11 \
        -target "$musl_target" \
        -static \
        -Os \
        -Wall \
        -Wextra \
        -Werror \
        "$REPO_ROOT/userspace/linux-emu/guests/thread_test.c" \
        -lpthread \
        -o "$out_thread"

    echo "==> [$arch] Building dynamically-linked glibc Linux guest ($gnu_target)"
    zig cc -std=c11 \
        -target "$gnu_target" \
        -Os \
        -Wall \
        -Wextra \
        -Werror \
        "$REPO_ROOT/userspace/linux-emu/guests/dyn_hello.c" \
        -o "$out_dyn"

    ls -lh "$out_hello" "$out_thread" "$out_dyn"
    if command -v file >/dev/null 2>&1; then
        file "$out_hello" "$out_thread" "$out_dyn"
    fi
}

case "$TARGET_ARG" in
    all)
        build_arch aarch64
        build_arch x86_64
        build_arch riscv64
        ;;
    aarch64|x86_64|riscv64)
        build_arch "$TARGET_ARG"
        ;;
    *)
        echo "Usage: $0 <aarch64|x86_64|riscv64|all>" >&2
        exit 1
        ;;
esac
