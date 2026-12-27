#!/usr/bin/env bash
set -euo pipefail

# Build standalone TinyCC (`tcc.elf`) for Cairn OS across aarch64, x86_64,
# and riscv64 into build/sdk-bins-<arch>/tcc.elf.
#
# Usage:
#   scripts/build-tcc.sh <aarch64|x86_64|riscv64|all>

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TARGET_ARG="${1:-all}"
TCC_DIR="$REPO_ROOT/build/tinycc"
PORT_DIR="$REPO_ROOT/ports/tcc"
GEN_DIR="$REPO_ROOT/build/tcc-gen"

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

CORE_TCC_SRCS=(
    libtcc.c
    tccpp.c
    tccgen.c
    tccdbg.c
    tccelf.c
    tccasm.c
    tccrun.c
)

PORT_C_SRCS=(
    main.c
    cairn_tcc_compat.c
    embedded_headers.c
)

build_arch() {
    local arch="$1"
    local rust_target zig_target tcc_target_def linker_script
    local cc_arch_flags=()
    local arch_tcc_srcs=()

    case "$arch" in
        aarch64)
            rust_target="aarch64-unknown-none"
            zig_target="aarch64-freestanding-none"
            tcc_target_def="-DTCC_TARGET_ARM64"
            linker_script="$REPO_ROOT/userspace/linker-aarch64.ld"
            arch_tcc_srcs=(arm64-gen.c arm64-link.c arm64-asm.c)
            ;;
        x86_64)
            rust_target="x86_64-unknown-none"
            zig_target="x86_64-freestanding-none"
            tcc_target_def="-DTCC_TARGET_X86_64"
            linker_script="$REPO_ROOT/userspace/linker-x86_64.ld"
            cc_arch_flags=(-mno-red-zone -mcmodel=small)
            arch_tcc_srcs=(x86_64-gen.c x86_64-link.c i386-asm.c)
            ;;
        riscv64)
            rust_target="riscv64gc-unknown-none-elf"
            zig_target="riscv64-freestanding-none"
            tcc_target_def="-DTCC_TARGET_RISCV64"
            linker_script="$REPO_ROOT/userspace/linker-riscv64.ld"
            cc_arch_flags=(-mcpu=generic_rv64+m+a+f+d+c -mabi=lp64d -mcmodel=medany)
            arch_tcc_srcs=(riscv64-gen.c riscv64-link.c riscv64-asm.c)
            ;;
        *)
            echo "error: unsupported arch '$arch' (expected aarch64, x86_64, riscv64, or all)" >&2
            exit 1
            ;;
    esac

    local out_dir="$REPO_ROOT/build/sdk-bins-$arch"
    local build_dir="$REPO_ROOT/build/tcc-build-$arch"
    local obj_dir="$build_dir/obj"
    local rt_target_dir="$REPO_ROOT/build/sdk-rt-target"

    mkdir -p "$out_dir" "$obj_dir/tcc" "$obj_dir/port" "$rt_target_dir"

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
    if [[ ${#cc_arch_flags[@]} -gt 0 ]]; then
        common_flags+=("${cc_arch_flags[@]}")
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

    for pid in "${pids[@]}"; do
        if ! wait "$pid"; then
            failed=1
        fi
    done

    if [[ $failed -ne 0 ]]; then
        echo "error: [$arch] compilation failed" >&2
        exit 1
    fi

    echo "==> [$arch] Linking $out_dir/tcc.elf"
    "$LLD" -flavor gnu \
        -T "$linker_script" \
        --gc-sections \
        -pie \
        --no-dynamic-linker \
        -z max-page-size=0x1000 \
        -o "$out_dir/tcc.elf" \
        "${objs[@]}" \
        "$rt_lib"

    if [[ -n "${LLVM_STRIP:-}" ]]; then
        "$LLVM_STRIP" --strip-debug "$out_dir/tcc.elf"
    fi

    local bytes
    bytes="$(wc -c < "$out_dir/tcc.elf" | tr -d ' ')"
    printf '==> [%s] Built %s (%s bytes)\n' "$arch" "$out_dir/tcc.elf" "$bytes"
}

case "$TARGET_ARG" in
    all)
        build_arch aarch64
        build_arch x86_64
        build_arch riscv64
        echo "==> Summary of built TinyCC binaries:"
        ls -lh "$REPO_ROOT"/build/sdk-bins-{aarch64,x86_64,riscv64}/tcc.elf
        ;;
    aarch64|x86_64|riscv64)
        build_arch "$TARGET_ARG"
        ;;
    *)
        echo "Usage: $0 <aarch64|x86_64|riscv64|all>" >&2
        exit 1
        ;;
esac
