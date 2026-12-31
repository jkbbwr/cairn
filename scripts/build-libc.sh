#!/usr/bin/env bash
set -euo pipefail

# Build Cairn OS freestanding C11/POSIX libc (`libcairn_libc.a`) and the
# `hello-libc.elf` smoke test into build/libc-<arch>/.
#
# Usage:
#   scripts/build-libc.sh <aarch64|x86_64|riscv64|all>

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# shellcheck source=scripts/lib-c-port.sh
source "$REPO_ROOT/scripts/lib-c-port.sh"

TARGET_ARG="${1:-all}"
cairn_cport_require_tools zig cargo
cairn_cport_init_toolchain 0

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
    cairn_cport_resolve_arch "$arch" no-fp

    local out_dir="$REPO_ROOT/build/libc-$arch"
    local obj_dir="$out_dir/obj"
    mkdir -p "$out_dir" "$obj_dir"

    cairn_cport_build_rt "$arch" "$RUST_TARGET"

    local base_cc_flags=(
        -std=c11
        -target "$ZIG_TARGET"
        -ffreestanding
        -fno-builtin
        -fno-stack-protector
        -fPIE
        -ffunction-sections
        -fdata-sections
        -O2
        -Wall
        -Wextra
        -Werror
        -nostdinc
        -I"$REPO_ROOT/sdk/cairn-libc/include"
    )

    echo "==> [$arch] Compiling cairn-libc objects"
    local objs=()
    local src
    for src in "${LIBC_SRCS[@]}"; do
        local obj="$obj_dir/${src%.c}.o"
        zig cc \
            "${base_cc_flags[@]}" \
            ${CC_ARCH_FLAGS[@]+"${CC_ARCH_FLAGS[@]}"} \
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
        ${CC_ARCH_FLAGS[@]+"${CC_ARCH_FLAGS[@]}"} \
        -c "$REPO_ROOT/sdk/c/hello_libc.c" \
        -o "$obj_dir/hello_libc.o"

    cairn_cport_link_pie "$LINKER_SCRIPT" "$out_dir/hello-libc.elf" lld \
        "$obj_dir/hello_libc.o" "$libc_archive" "$RT_LIB"

    echo "==> [$arch] Built:"
    ls -lh "$libc_archive" "$out_dir/hello-libc.elf"
}

cairn_cport_dispatch_arch "$TARGET_ARG" build_arch "$0"
