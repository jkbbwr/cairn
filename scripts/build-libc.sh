#!/usr/bin/env bash
set -euo pipefail

# Build Cairn OS freestanding C11/POSIX libc (`libcairn_libc.a`) and the
# `hello-libc.elf` smoke test into build/libc-<arch>/.
#
# Usage:
#   scripts/build-libc.sh <aarch64|x86_64|riscv64|all>

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TARGET_ARG="${1:-all}"

if ! command -v zig >/dev/null 2>&1; then
    echo "error: zig compiler not found in PATH" >&2
    exit 1
fi

if ! command -v cargo >/dev/null 2>&1; then
    echo "error: cargo not found in PATH" >&2
    exit 1
fi

if command -v rust-lld >/dev/null 2>&1; then
    LLD="rust-lld"
else
    SYSROOT="$(rustc --print sysroot)"
    LLD="$(find "$SYSROOT/lib/rustlib" -name rust-lld -type f 2>/dev/null | head -n 1 || true)"
    if [[ -z "$LLD" ]]; then
        echo "error: rust-lld not found in PATH or rustc sysroot" >&2
        exit 1
    fi
fi

LIBC_SRCS=(
    crt0.c
    ctype.c
    errno.c
    posix_io.c
    stdio.c
    stdlib.c
    string.c
    time.c
)

build_arch() {
    local arch="$1"
    local rust_target zig_target linker_script
    local cc_arch_flags=()

    case "$arch" in
        aarch64)
            rust_target="aarch64-unknown-none"
            zig_target="aarch64-freestanding-none"
            linker_script="$REPO_ROOT/userspace/linker-aarch64.ld"
            ;;
        x86_64)
            rust_target="x86_64-unknown-none"
            zig_target="x86_64-freestanding-none"
            linker_script="$REPO_ROOT/userspace/linker-x86_64.ld"
            cc_arch_flags=(-mno-red-zone -mno-mmx -mno-sse -mno-sse2)
            ;;
        riscv64)
            rust_target="riscv64gc-unknown-none-elf"
            zig_target="riscv64-freestanding-none"
            linker_script="$REPO_ROOT/userspace/linker-riscv64.ld"
            cc_arch_flags=(-mcpu=generic_rv64+m+a+f+d+c -mabi=lp64d -mcmodel=medany)
            ;;
        *)
            echo "error: unsupported arch '$arch' (expected aarch64, x86_64, riscv64, or all)" >&2
            exit 1
            ;;
    esac

    local out_dir="$REPO_ROOT/build/libc-$arch"
    local obj_dir="$out_dir/obj"
    local rt_target_dir="$REPO_ROOT/build/sdk-rt-target"
    mkdir -p "$out_dir" "$obj_dir" "$rt_target_dir"

    echo "==> [$arch] Building cairn-c-rt staticlib ($rust_target)"
    RUSTFLAGS="-C relocation-model=pic" cargo build \
        --manifest-path "$REPO_ROOT/sdk/cairn-c-rt/Cargo.toml" \
        --target-dir "$rt_target_dir" \
        --release \
        --target "$rust_target"

    local rt_lib="$rt_target_dir/$rust_target/release/libcairn_c_rt.a"
    if [[ ! -f "$rt_lib" ]]; then
        echo "error: missing staticlib $rt_lib" >&2
        exit 1
    fi

    local base_cc_flags=(
        -std=c11
        -target "$zig_target"
        -ffreestanding
        -fno-builtin
        -fno-stack-protector
        -fPIE
        -ffunction-sections
        -fdata-sections
        -Os
        -Wall
        -Wextra
        -Werror
        -nostdinc
        -I"$REPO_ROOT/sdk/cairn-libc/include"
    )

    echo "==> [$arch] Compiling cairn-libc objects"
    local objs=()
    for src in "${LIBC_SRCS[@]}"; do
        local obj="$obj_dir/${src%.c}.o"
        zig cc \
            "${base_cc_flags[@]}" \
            ${cc_arch_flags[@]+"${cc_arch_flags[@]}"} \
            -I"$REPO_ROOT/include" \
            -I"$REPO_ROOT/sdk/cairn-libc/src" \
            -c "$REPO_ROOT/sdk/cairn-libc/src/$src" \
            -o "$obj"
        objs+=("$obj")
    done

    local libc_archive="$out_dir/libcairn_libc.a"
    rm -f "$libc_archive"
    echo "==> [$arch] Archiving $libc_archive"
    zig ar rcs "$libc_archive" "${objs[@]}"

    echo "==> [$arch] Compiling & linking hello-libc.elf (POSIX headers only)"
    zig cc \
        "${base_cc_flags[@]}" \
        ${cc_arch_flags[@]+"${cc_arch_flags[@]}"} \
        -c "$REPO_ROOT/sdk/c/hello_libc.c" \
        -o "$obj_dir/hello_libc.o"

    "$LLD" -flavor gnu \
        -T "$linker_script" \
        --gc-sections \
        --strip-debug \
        -pie \
        --no-dynamic-linker \
        -o "$out_dir/hello-libc.elf" \
        "$obj_dir/hello_libc.o" \
        "$libc_archive" \
        "$rt_lib"

    echo "==> [$arch] Built:"
    ls -lh "$libc_archive" "$out_dir/hello-libc.elf"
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
