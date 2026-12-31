#!/usr/bin/env bash
# Shared cross-compilation helper library for Cairn OS C/SDK port build scripts.
# Sourced by scripts/build-{sqlite,quickjs,micropython,tcc,doom,libc}.sh.
# Compatible with macOS system bash 3.2+ and GNU bash 4/5.

if [[ -n "${_CAIRN_LIB_CPORT_LOADED:-}" ]]; then
    return 0
fi
_CAIRN_LIB_CPORT_LOADED=1

LLD=""
LLVM_STRIP=""
NCPU=4
ZIG_LIB_DIR=""
RUST_TARGET=""
ZIG_TARGET=""
LINKER_SCRIPT=""
RT_LIB=""
CC_ARCH_FLAGS=()
PP_ARCH_FLAGS=()

cairn_cport_require_tools() {
    local tool
    for tool in "$@"; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo "error: required tool '$tool' not found in PATH" >&2
            exit 1
        fi
    done
}

# cairn_cport_init_toolchain [need_zig_lib_dir:0|1]
cairn_cport_init_toolchain() {
    local need_zig_lib="${1:-0}"

    if [[ -z "$LLD" ]]; then
        local sysroot=""
        if command -v rust-lld >/dev/null 2>&1; then
            LLD="rust-lld"
        else
            sysroot="$(rustc --print sysroot)"
            LLD="$(find "$sysroot/lib/rustlib" -name rust-lld -type f 2>/dev/null | head -n 1 || true)"
            if [[ -z "$LLD" ]]; then
                echo "error: rust-lld not found in PATH or rustc sysroot" >&2
                exit 1
            fi
        fi

        if command -v llvm-strip >/dev/null 2>&1; then
            LLVM_STRIP="llvm-strip"
        else
            [[ -n "$sysroot" ]] || sysroot="$(rustc --print sysroot)"
            LLVM_STRIP="$(find "$sysroot/lib/rustlib" -name llvm-strip -type f 2>/dev/null | head -n 1 || true)"
        fi

        if command -v nproc >/dev/null 2>&1; then
            NCPU="$(nproc)"
        elif command -v sysctl >/dev/null 2>&1; then
            NCPU="$(sysctl -n hw.ncpu)"
        else
            NCPU=4
        fi
    fi

    if [[ "$need_zig_lib" == "1" && -z "$ZIG_LIB_DIR" ]]; then
        ZIG_LIB_DIR="$(zig env | sed -n 's/.*\.lib_dir = "\([^"]*\)".*/\1/p' | head -n 1)"
        if [[ -z "$ZIG_LIB_DIR" || ! -d "$ZIG_LIB_DIR/include" ]]; then
            echo "error: failed to locate zig builtin include directory from 'zig env'" >&2
            exit 1
        fi
    fi
}

# cairn_cport_resolve_arch <arch> [x86_mode:default|no-fp]
cairn_cport_resolve_arch() {
    local arch="$1"
    local x86_mode="${2:-default}"
    CC_ARCH_FLAGS=()
    PP_ARCH_FLAGS=()

    case "$arch" in
        aarch64)
            RUST_TARGET="aarch64-unknown-none"
            ZIG_TARGET="aarch64-freestanding-none"
            LINKER_SCRIPT="$REPO_ROOT/userspace/linker-aarch64.ld"
            ;;
        x86_64)
            RUST_TARGET="x86_64-unknown-none"
            ZIG_TARGET="x86_64-freestanding-none"
            LINKER_SCRIPT="$REPO_ROOT/userspace/linker-x86_64.ld"
            if [[ "$x86_mode" == "no-fp" ]]; then
                CC_ARCH_FLAGS=(-mno-red-zone -mno-mmx -mno-sse -mno-sse2)
            else
                CC_ARCH_FLAGS=(-mno-red-zone -mcmodel=small)
            fi
            PP_ARCH_FLAGS=(-mno-red-zone -mcmodel=small)
            ;;
        riscv64)
            RUST_TARGET="riscv64gc-unknown-none-elf"
            ZIG_TARGET="riscv64-freestanding-none"
            LINKER_SCRIPT="$REPO_ROOT/userspace/linker-riscv64.ld"
            CC_ARCH_FLAGS=(-mcpu=generic_rv64+m+a+f+d+c -mabi=lp64d -mcmodel=medany)
            PP_ARCH_FLAGS=(-mabi=lp64d -mcmodel=medany)
            ;;
        *)
            echo "error: unsupported arch '$arch' (expected aarch64, x86_64, riscv64, or all)" >&2
            exit 1
            ;;
    esac
}

# cairn_cport_build_rt <arch> <rust_target>
cairn_cport_build_rt() {
    local arch="$1"
    local rust_target="$2"
    local rt_target_dir="$REPO_ROOT/build/sdk-rt-target"
    mkdir -p "$rt_target_dir"

    echo "==> [$arch] Building cairn-c-rt staticlib ($rust_target)"
    RUSTFLAGS="-C relocation-model=pic" cargo build \
        --manifest-path "$REPO_ROOT/sdk/cairn-c-rt/Cargo.toml" \
        --target-dir "$rt_target_dir" \
        --release \
        --target "$rust_target"

    RT_LIB="$rt_target_dir/$rust_target/release/libcairn_c_rt.a"
    if [[ ! -f "$RT_LIB" ]]; then
        echo "error: missing staticlib $RT_LIB" >&2
        exit 1
    fi

    # Compile L0 C crt0 (`_start -> main`) and freestanding formatter (`cairn_printf` /
    # `cairn_snprintf`) as standalone archive members inside `libcairn_c_rt.a`.
    local rt_c_obj_dir="$rt_target_dir/$rust_target/c-obj"
    mkdir -p "$rt_c_obj_dir"
    local rt_cc_arch=()
    case "$arch" in
        x86_64) rt_cc_arch=(-mno-red-zone -mno-mmx -mno-sse -mno-sse2) ;;
        riscv64) rt_cc_arch=(-mcpu=generic_rv64+m+a+f+d+c -mabi=lp64d -mcmodel=medany) ;;
    esac
    local rt_c_src
    for rt_c_src in crt0 fmt; do
        zig cc -std=c11 \
            -target "$ZIG_TARGET" \
            -ffreestanding \
            -fno-builtin \
            -fno-stack-protector \
            -fPIE \
            -ffunction-sections \
            -fdata-sections \
            -Os \
            -Wall \
            -Wextra \
            -Werror \
            -I"$REPO_ROOT/include" \
            ${rt_cc_arch[@]+"${rt_cc_arch[@]}"} \
            -c "$REPO_ROOT/sdk/cairn-c-rt/c/${rt_c_src}.c" \
            -o "$rt_c_obj_dir/cairn_${rt_c_src}.o"
    done
    zig ar rcs "$RT_LIB" "$rt_c_obj_dir/cairn_crt0.o" "$rt_c_obj_dir/cairn_fmt.o"
}

# cairn_cport_link_pie <linker_script> <out_elf> [strip_mode:post|lld] <inputs...>
cairn_cport_link_pie() {
    local linker_script="$1"
    local out_elf="$2"
    local strip_mode="$3"
    shift 3

    local extra_ld=()
    if [[ "$strip_mode" == "lld" ]]; then
        extra_ld=(--strip-debug)
    fi

    "$LLD" -flavor gnu \
        -T "$linker_script" \
        --gc-sections \
        ${extra_ld[@]+"${extra_ld[@]}"} \
        -z max-page-size=0x1000 \
        -pie \
        --no-dynamic-linker \
        -o "$out_elf" \
        "$@"

    if [[ "$strip_mode" == "post" && -n "$LLVM_STRIP" ]]; then
        "$LLVM_STRIP" --strip-debug "$out_elf"
    fi
}

# cairn_cport_dispatch_arch <target_arg> <build_fn> [prog_name]
cairn_cport_dispatch_arch() {
    local target_arg="$1"
    local build_fn="$2"
    local prog="${3:-$0}"

    case "$target_arg" in
        all)
            "$build_fn" aarch64
            "$build_fn" x86_64
            "$build_fn" riscv64
            ;;
        aarch64|x86_64|riscv64)
            "$build_fn" "$target_arg"
            ;;
        *)
            echo "Usage: $prog <aarch64|x86_64|riscv64|all>" >&2
            exit 1
            ;;
    esac
}
