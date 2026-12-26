#!/usr/bin/env bash
set -euo pipefail

# Build unmodified static Linux musl ELF64 guest binaries (`hello-linux.elf`)
# for Cairn OS Layer-2 foreign binary compatibility (`linux-emu`) into
# `build/linux-guest-<arch>/hello-linux.elf`.
#
# Usage:
#   scripts/build-linux-guest.sh <aarch64|x86_64|riscv64|all>

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TARGET_ARG="${1:-all}"

if ! command -v zig >/dev/null 2>&1; then
    echo "error: zig compiler not found in PATH" >&2
    exit 1
fi

build_arch() {
    local arch="$1"
    local zig_target

    case "$arch" in
        aarch64)
            zig_target="aarch64-linux-musl"
            ;;
        x86_64)
            zig_target="x86_64-linux-musl"
            ;;
        riscv64)
            zig_target="riscv64-linux-musl"
            ;;
        *)
            echo "error: unsupported arch '$arch' (expected aarch64, x86_64, riscv64, or all)" >&2
            exit 1
            ;;
    esac

    local out_dir="$REPO_ROOT/build/linux-guest-$arch"
    local out_elf="$out_dir/hello-linux.elf"
    mkdir -p "$out_dir"

    echo "==> [$arch] Building unmodified static Linux musl guest ($zig_target)"
    zig cc -std=c11 \
        -target "$zig_target" \
        -static \
        -Os \
        -Wall \
        -Wextra \
        -Werror \
        "$REPO_ROOT/sdk/linux-guest/hello_linux.c" \
        -o "$out_elf"

    ls -lh "$out_elf"
    if command -v file >/dev/null 2>&1; then
        file "$out_elf"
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
