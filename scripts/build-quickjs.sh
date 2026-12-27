#!/usr/bin/env bash
set -euo pipefail

# Build standalone QuickJS-ng (ES2023 JavaScript engine + native L0 "cairn" module)
# for Cairn OS into build/sdk-bins-<arch>/qjs.elf.
#
# Usage:
#   scripts/build-quickjs.sh <aarch64|x86_64|riscv64|all>

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TARGET_ARG="${1:-all}"
QJS_DIR="$REPO_ROOT/build/quickjs"
PORT_DIR="$REPO_ROOT/ports/quickjs"

for tool in zig cargo git; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: required tool '$tool' not found in PATH" >&2
        exit 1
    fi
done

SYSROOT="$(rustc --print sysroot)"

if command -v rust-lld >/dev/null 2>&1; then
    LLD="rust-lld"
else
    LLD="$(find "$SYSROOT/lib/rustlib" -name rust-lld -type f 2>/dev/null | head -n 1 || true)"
    if [[ -z "$LLD" ]]; then
        echo "error: rust-lld not found in PATH or rustc sysroot" >&2
        exit 1
    fi
fi

if command -v llvm-strip >/dev/null 2>&1; then
    LLVM_STRIP="llvm-strip"
else
    LLVM_STRIP="$(find "$SYSROOT/lib/rustlib" -name llvm-strip -type f 2>/dev/null | head -n 1 || true)"
fi

if [[ ! -f "$QJS_DIR/quickjs.c" ]]; then
    echo "==> Cloning upstream QuickJS-ng into build/quickjs"
    mkdir -p "$REPO_ROOT/build"
    rm -rf "$QJS_DIR"
    git clone --depth=1 https://github.com/quickjs-ng/quickjs.git "$QJS_DIR"
fi

if command -v nproc >/dev/null 2>&1; then
    NCPU="$(nproc)"
elif command -v sysctl >/dev/null 2>&1; then
    NCPU="$(sysctl -n hw.ncpu)"
else
    NCPU=4
fi

ZIG_LIB_DIR="$(zig env | sed -n 's/.*\.lib_dir = "\([^"]*\)".*/\1/p' | head -n 1)"
if [[ -z "$ZIG_LIB_DIR" || ! -d "$ZIG_LIB_DIR/include" ]]; then
    echo "error: failed to locate zig builtin include directory from 'zig env'" >&2
    exit 1
fi

QJS_CORE_SRCS=(
    quickjs.c
    dtoa.c
    libregexp.c
    libunicode.c
)
if [[ -f "$QJS_DIR/cutils.c" ]]; then
    QJS_CORE_SRCS+=(cutils.c)
fi

PORT_SRCS=(
    cairn_libc.c
    mod_cairn.c
    main.c
)

BUILT_ELFS=()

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
            cc_arch_flags=(-mno-red-zone -mcmodel=small)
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

    local out_dir="$REPO_ROOT/build/sdk-bins-$arch"
    local build_dir="$REPO_ROOT/build/quickjs-build-$arch"
    local obj_dir="$build_dir/obj"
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

    local common_flags=(
        -target "$zig_target"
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
    if [[ ${#cc_arch_flags[@]} -gt 0 ]]; then
        common_flags+=("${cc_arch_flags[@]}")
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

    for pid in "${pids[@]}"; do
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
    "$LLD" -flavor gnu \
        -T "$linker_script" \
        --gc-sections \
        -z max-page-size=0x1000 \
        -pie \
        --no-dynamic-linker \
        -o "$out_elf" \
        "${objs[@]}" \
        "$rt_lib"

    if [[ -n "$LLVM_STRIP" ]]; then
        "$LLVM_STRIP" --strip-debug "$out_elf"
    fi

    BUILT_ELFS+=("$out_elf")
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

echo ""
echo "==> Built QuickJS-ng binaries (exact sizes):"
for elf in "${BUILT_ELFS[@]}"; do
    bytes="$(wc -c < "$elf" | tr -d ' ')"
    kib="$(( (bytes + 1023) / 1024 ))"
    printf "  %-48s %10s bytes (%s KiB)\n" "${elf#$REPO_ROOT/}" "$bytes" "$kib"
done
