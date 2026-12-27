#!/usr/bin/env bash
set -euo pipefail

# Build standalone QuickJS-ng (ES2023 JavaScript engine + native L0 "cairn" module)
# for Cairn OS into build/sdk-bins-<arch>/qjs.elf.
#
# Usage:
#   scripts/build-quickjs.sh <aarch64|x86_64|riscv64|all>

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# shellcheck source=scripts/lib-c-port.sh
source "$REPO_ROOT/scripts/lib-c-port.sh"

TARGET_ARG="${1:-all}"
QJS_DIR="$REPO_ROOT/build/quickjs"
PORT_DIR="$REPO_ROOT/ports/quickjs"

cairn_cport_require_tools zig cargo git
cairn_cport_init_toolchain 1

if [[ ! -f "$QJS_DIR/quickjs.c" ]]; then
    echo "==> Cloning upstream QuickJS-ng into build/quickjs"
    mkdir -p "$REPO_ROOT/build"
    rm -rf "$QJS_DIR"
    git clone --depth=1 https://github.com/quickjs-ng/quickjs.git "$QJS_DIR"
fi

QJS_CORE_SRCS=(quickjs.c dtoa.c libregexp.c libunicode.c)
if [[ -f "$QJS_DIR/cutils.c" ]]; then
    QJS_CORE_SRCS+=(cutils.c)
fi
PORT_SRCS=(cairn_libc.c mod_cairn.c main.c)
BUILT_ELFS=()

build_arch() {
    local arch="$1"
    cairn_cport_resolve_arch "$arch"

    local out_dir="$REPO_ROOT/build/sdk-bins-$arch"
    local build_dir="$REPO_ROOT/build/quickjs-build-$arch"
    local obj_dir="$build_dir/obj"
    mkdir -p "$out_dir" "$obj_dir"

    cairn_cport_build_rt "$arch" "$RUST_TARGET"

    local common_flags=(
        -target "$ZIG_TARGET"
        -std=c11
        -ffreestanding
        -fno-builtin
        -fno-stack-protector
        -fno-sanitize=undefined
        -fPIE
        -ffunction-sections
        -fdata-sections
        -funsigned-char
        -Os
        -DNDEBUG
        -DCONFIG_VERSION=\"cairn-qjs\"
        -DQUICKJS_NG_BUILD
        -DQJS_DISABLE_OS_CLOCK
        -D__STDC_NO_ATOMICS__=1
        -I"$PORT_DIR"
        -I"$PORT_DIR/libc_include"
        -I"$QJS_DIR"
        -I"$REPO_ROOT/include"
        -isystem "$ZIG_LIB_DIR/include"
    )
    if [[ ${#CC_ARCH_FLAGS[@]} -gt 0 ]]; then
        common_flags+=("${CC_ARCH_FLAGS[@]}")
    fi

    echo "==> [$arch] Compiling QuickJS-ng core + Cairn port ($NCPU parallel jobs)"
    local objs=()
    local compile_list="$build_dir/compile_tasks.txt"
    : > "$compile_list"

    local s
    for s in "${QJS_CORE_SRCS[@]}"; do
        local obj="$obj_dir/qjs_${s%.c}.o"
        objs+=("$obj")
        printf 'upstream\t%s\t%s\n' "$QJS_DIR/$s" "$obj" >> "$compile_list"
    done
    for s in "${PORT_SRCS[@]}"; do
        local obj="$obj_dir/port_${s%.c}.o"
        objs+=("$obj")
        printf 'port\t%s\t%s\n' "$PORT_DIR/$s" "$obj" >> "$compile_list"
    done

    local pids=()
    local failed=0
    while IFS=$'\t' read -r kind src obj; do
        local extra_flags=()
        case "$kind" in
            upstream)
                extra_flags=(
                    -Wno-unused-parameter
                    -Wno-sign-compare
                    -Wno-missing-field-initializers
                    -Wno-implicit-fallthrough
                    -Wno-unused-but-set-variable
                    -Wno-unused-function
                )
                ;;
            port)
                extra_flags=(-Wall -Wextra -Wno-unused-parameter -Werror)
                ;;
        esac

        zig cc "${common_flags[@]}" "${extra_flags[@]}" -c "$src" -o "$obj" &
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

    local out_elf="$out_dir/qjs.elf"
    echo "==> [$arch] Linking $out_elf"
    cairn_cport_link_pie "$LINKER_SCRIPT" "$out_elf" post "${objs[@]}" "$RT_LIB"
    BUILT_ELFS+=("$out_elf")
}

cairn_cport_dispatch_arch "$TARGET_ARG" build_arch "$0"

echo ""
echo "==> Built QuickJS-ng binaries (exact sizes):"
for elf in "${BUILT_ELFS[@]}"; do
    bytes="$(wc -c < "$elf" | tr -d ' ')"
    kib="$(( (bytes + 1023) / 1024 ))"
    printf "  %-48s %10s bytes (%s KiB)\n" "${elf#$REPO_ROOT/}" "$bytes" "$kib"
done
