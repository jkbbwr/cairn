#!/usr/bin/env bash
set -euo pipefail

# Build standalone TinyCC (`tcc.elf`) for Cairn OS across aarch64, x86_64,
# and riscv64 into build/sdk-bins-<arch>/tcc.elf.
#
# Usage:
#   scripts/build-tcc.sh <aarch64|x86_64|riscv64|all>

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# shellcheck source=scripts/lib-c-port.sh
source "$REPO_ROOT/scripts/lib-c-port.sh"

TARGET_ARG="${1:-all}"
TCC_DIR="$REPO_ROOT/build/tinycc"
PORT_DIR="$REPO_ROOT/ports/tcc"
GEN_DIR="$REPO_ROOT/build/tcc-gen"

cairn_cport_require_tools zig cargo git
cairn_cport_init_toolchain 1

if [[ ! -f "$TCC_DIR/libtcc.c" ]]; then
    echo "==> Cloning upstream TinyCC into build/tinycc"
    mkdir -p "$REPO_ROOT/build"
    rm -rf "$TCC_DIR"
    if ! git clone --depth=1 https://repo.or.cz/tinycc.git "$TCC_DIR"; then
        echo "==> repo.or.cz unreachable, falling back to github.com/TinyCC/tinycc"
        rm -rf "$TCC_DIR"
        git clone --depth=1 https://github.com/TinyCC/tinycc.git "$TCC_DIR"
    fi
fi

# Generate tccdefs_.h from upstream include/tccdefs.h using host c2str tool.
mkdir -p "$GEN_DIR"
if [[ ! -x "$GEN_DIR/c2str" || "$TCC_DIR/conftest.c" -nt "$GEN_DIR/c2str" ]]; then
    echo "==> Building host c2str helper"
    zig cc -DC2STR "$TCC_DIR/conftest.c" -o "$GEN_DIR/c2str"
fi
if [[ ! -f "$GEN_DIR/tccdefs_.h" || "$TCC_DIR/include/tccdefs.h" -nt "$GEN_DIR/tccdefs_.h" ]]; then
    echo "==> Generating tccdefs_.h"
    "$GEN_DIR/c2str" "$TCC_DIR/include/tccdefs.h" "$GEN_DIR/tccdefs_.h"
fi

TCC_VERSION_STR="$(tr -d ' \r\n' < "$TCC_DIR/VERSION" 2>/dev/null || echo '0.9.28rc')"

CORE_TCC_SRCS=(libtcc.c tccpp.c tccgen.c tccdbg.c tccelf.c tccasm.c tccrun.c)
PORT_C_SRCS=(main.c cairn_tcc_compat.c embedded_headers.c)

build_arch() {
    local arch="$1"
    cairn_cport_resolve_arch "$arch"

    local tcc_target_def
    local arch_tcc_srcs=()
    case "$arch" in
        aarch64)
            tcc_target_def="-DTCC_TARGET_ARM64"
            arch_tcc_srcs=(arm64-gen.c arm64-link.c arm64-asm.c)
            ;;
        x86_64)
            tcc_target_def="-DTCC_TARGET_X86_64"
            arch_tcc_srcs=(x86_64-gen.c x86_64-link.c i386-asm.c)
            ;;
        riscv64)
            tcc_target_def="-DTCC_TARGET_RISCV64"
            arch_tcc_srcs=(riscv64-gen.c riscv64-link.c riscv64-asm.c)
            ;;
    esac

    local out_dir="$REPO_ROOT/build/sdk-bins-$arch"
    local build_dir="$REPO_ROOT/build/tcc-build-$arch"
    local obj_dir="$build_dir/obj"
    mkdir -p "$out_dir" "$obj_dir/tcc" "$obj_dir/port"

    cairn_cport_build_rt "$arch" "$RUST_TARGET"

    local common_flags=(
        -target "$ZIG_TARGET"
        -std=gnu11
        -ffreestanding
        -fno-builtin
        -fno-stack-protector
        -fno-sanitize=undefined
        -fPIE
        -ffunction-sections
        -fdata-sections
        -Os
        -DNDEBUG
        "$tcc_target_def"
        -DONE_SOURCE=0
        -DTCC_VERSION="\"$TCC_VERSION_STR\""
        -isystem "$ZIG_LIB_DIR/include"
        -I"$PORT_DIR"
        -I"$PORT_DIR/libc_include"
        -I"$GEN_DIR"
        -I"$TCC_DIR"
        -I"$REPO_ROOT/include"
    )
    if [[ ${#CC_ARCH_FLAGS[@]} -gt 0 ]]; then
        common_flags+=("${CC_ARCH_FLAGS[@]}")
    fi

    echo "==> [$arch] Compiling TinyCC + Cairn port sources ($NCPU parallel jobs)"
    local objs=()
    local compile_list="$build_dir/compile_tasks.txt"
    : > "$compile_list"

    local s
    for s in "${CORE_TCC_SRCS[@]}" "${arch_tcc_srcs[@]}"; do
        local obj="$obj_dir/tcc/${s%.c}.o"
        objs+=("$obj")
        printf 'upstream\t%s\t%s\n' "$TCC_DIR/$s" "$obj" >> "$compile_list"
    done

    local tcc_main_obj="$obj_dir/tcc/tcc.o"
    objs+=("$tcc_main_obj")
    printf 'tcc_main\t%s\t%s\n' "$TCC_DIR/tcc.c" "$tcc_main_obj" >> "$compile_list"

    for s in "${PORT_C_SRCS[@]}"; do
        local obj="$obj_dir/port/${s%.c}.o"
        objs+=("$obj")
        printf 'port\t%s\t%s\n' "$PORT_DIR/$s" "$obj" >> "$compile_list"
    done

    local setjmp_obj="$obj_dir/port/setjmp.o"
    objs+=("$setjmp_obj")
    printf 'asm\t%s\t%s\n' "$PORT_DIR/setjmp.S" "$setjmp_obj" >> "$compile_list"

    local pids=()
    local failed=0
    while IFS=$'\t' read -r kind src obj; do
        local extra_flags=()
        case "$kind" in
            upstream)
                extra_flags=(-Wno-unused-parameter -Wno-sign-compare -Wno-missing-field-initializers -Wno-unused-function -Wno-pointer-sign)
                ;;
            tcc_main)
                extra_flags=(-Dmain=tcc_main -Wno-unused-parameter -Wno-sign-compare -Wno-missing-field-initializers -Wno-unused-function -Wno-pointer-sign)
                ;;
            port)
                extra_flags=(-Wall -Wextra -Wno-unused-parameter -Werror)
                ;;
            asm)
                extra_flags=()
                ;;
        esac

        zig cc "${common_flags[@]}" ${extra_flags[@]+"${extra_flags[@]}"} -c "$src" -o "$obj" &
        pids+=($!)

        if [[ ${#pids[@]} -ge $NCPU ]]; then
            if ! wait "${pids[0]}"; then
                failed=1
            fi
            pids=("${pids[@]:1}")
            if [[ $failed -ne 0 ]]; then
                break
            fi
        fi
    done < "$compile_list"

    local pid
    for pid in ${pids[@]+"${pids[@]}"}; do
        if ! wait "$pid"; then
            failed=1
        fi
    done

    if [[ $failed -ne 0 ]]; then
        echo "error: [$arch] compilation failed" >&2
        exit 1
    fi

    echo "==> [$arch] Linking $out_dir/tcc.elf"
    cairn_cport_link_pie "$LINKER_SCRIPT" "$out_dir/tcc.elf" post "${objs[@]}" "$RT_LIB"

    local bytes
    bytes="$(wc -c < "$out_dir/tcc.elf" | tr -d ' ')"
    printf '==> [%s] Built %s (%s bytes)\n' "$arch" "$out_dir/tcc.elf" "$bytes"
}

cairn_cport_dispatch_arch "$TARGET_ARG" build_arch "$0"
if [[ "$TARGET_ARG" == "all" ]]; then
    echo "==> Summary of built TinyCC binaries:"
    ls -lh "$REPO_ROOT"/build/sdk-bins-{aarch64,x86_64,riscv64}/tcc.elf
fi
