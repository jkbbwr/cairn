#!/usr/bin/env bash
set -euo pipefail

# Build standalone C11 (hello-c.elf), C++20 (hello-cpp.elf), and Zig (hello-zig.elf)
# userspace applications for Cairn OS into build/sdk-bins-<arch>/.
#
# Usage:
#   scripts/build-sdk-examples.sh <aarch64|x86_64|riscv64|all>

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# shellcheck source=scripts/lib-common.sh
source "$REPO_ROOT/scripts/lib-common.sh"

TARGET_ARG="${1:-all}"
LLD=""

ensure_toolchain() {
    if [[ -n "$LLD" ]]; then
        return 0
    fi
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
        local sysroot
        sysroot="$(rustc --print sysroot)"
        LLD="$(find "$sysroot/lib/rustlib" -name rust-lld -type f 2>/dev/null | head -n 1 || true)"
        if [[ -z "$LLD" ]]; then
            echo "error: rust-lld not found in PATH or rustc sysroot" >&2
            exit 1
        fi
    fi
}

build_arch() {
    local arch="$1"
    local rust_target zig_target zig_cpu linker_script
    local cc_arch_flags=()

    case "$arch" in
        aarch64)
            rust_target="aarch64-unknown-none"
            zig_target="aarch64-freestanding-none"
            zig_cpu="baseline"
            linker_script="$REPO_ROOT/userspace/linker-aarch64.ld"
            ;;
        x86_64)
            rust_target="x86_64-unknown-none"
            zig_target="x86_64-freestanding-none"
            zig_cpu="x86_64-mmx-sse-sse2"
            linker_script="$REPO_ROOT/userspace/linker-x86_64.ld"
            cc_arch_flags=(-mno-red-zone -mno-mmx -mno-sse -mno-sse2)
            ;;
        riscv64)
            rust_target="riscv64gc-unknown-none-elf"
            zig_target="riscv64-freestanding-none"
            zig_cpu="generic_rv64+m+a+f+d+c"
            linker_script="$REPO_ROOT/userspace/linker-riscv64.ld"
            cc_arch_flags=(-mcpu=generic_rv64+m+a+f+d+c -mabi=lp64d -mcmodel=medany)
            ;;
        *)
            echo "error: unsupported arch '$arch' (expected aarch64, x86_64, riscv64, or all)" >&2
            exit 1
            ;;
    esac

    local out_dir="$REPO_ROOT/build/sdk-bins-$arch"
    local obj_dir="$REPO_ROOT/build/sdk-obj-$arch"
    local rt_target_dir="$REPO_ROOT/build/sdk-rt-target"

    if cairn_outputs_up_to_date \
        "$out_dir/hello-c.elf" \
        "$out_dir/ipc-ping.elf" \
        "$out_dir/ipc-pong.elf" \
        "$out_dir/hello-cpp.elf" \
        "$out_dir/hello-zig.elf" \
        -- \
        "$REPO_ROOT/sdk/cairn-c-rt/src" \
        "$REPO_ROOT/sdk/cairn-c-rt/c" \
        "$REPO_ROOT/sdk/cairn-c-rt/Cargo.toml" \
        "$REPO_ROOT/sdk/cairn-libc" \
        "$REPO_ROOT/sdk/c" \
        "$REPO_ROOT/sdk/cpp" \
        "$REPO_ROOT/sdk/zig" \
        "$REPO_ROOT/include" \
        "$linker_script" \
        "$REPO_ROOT/crates/cairn-abi/src" \
        "$REPO_ROOT/crates/cairn-rt/src" \
        "$REPO_ROOT/crates/cairn-std/src" \
        "$REPO_ROOT/crates/cairn-svc/src" \
        "$REPO_ROOT/scripts/build-sdk-examples.sh"; then
        echo "==> [$arch] sdk-examples up-to-date (skip; set CAIRN_FORCE_REBUILD=1 to rebuild)"
        return 0
    fi

    ensure_toolchain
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

    local common_cc_flags=(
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
        -I"$REPO_ROOT/include"
    )

    # Compile & archive L0 crt0 (`_start -> main`) and native formatter (`cairn_printf` / `cairn_snprintf`).
    for rt_c_src in crt0 fmt; do
        zig cc -std=c11 \
            "${common_cc_flags[@]}" \
            ${cc_arch_flags[@]+"${cc_arch_flags[@]}"} \
            -c "$REPO_ROOT/sdk/cairn-c-rt/c/${rt_c_src}.c" \
            -o "$obj_dir/cairn_${rt_c_src}.o"
    done
    zig ar rcs "$rt_lib" "$obj_dir/cairn_crt0.o" "$obj_dir/cairn_fmt.o"

    echo "==> [$arch] Compiling & linking hello-c.elf (C11)"
    zig cc -std=c11 \
        "${common_cc_flags[@]}" \
        ${cc_arch_flags[@]+"${cc_arch_flags[@]}"} \
        -c "$REPO_ROOT/sdk/c/hello_c.c" \
        -o "$obj_dir/hello_c.o"

    "$LLD" -flavor gnu \
        -T "$linker_script" \
        --gc-sections \
        --strip-debug \
        -pie \
        --no-dynamic-linker \
        -o "$out_dir/hello-c.elf" \
        "$obj_dir/hello_c.o" \
        "$rt_lib"

    for ipc_name in ipc_ping ipc_pong; do
        local elf_name="${ipc_name//_/-}.elf"
        echo "==> [$arch] Compiling & linking $elf_name (C11)"
        zig cc -std=c11 \
            "${common_cc_flags[@]}" \
            ${cc_arch_flags[@]+"${cc_arch_flags[@]}"} \
            -c "$REPO_ROOT/sdk/c/${ipc_name}.c" \
            -o "$obj_dir/${ipc_name}.o"

        "$LLD" -flavor gnu \
            -T "$linker_script" \
            --gc-sections \
            --strip-debug \
            -pie \
            --no-dynamic-linker \
            -o "$out_dir/$elf_name" \
            "$obj_dir/${ipc_name}.o" \
            "$rt_lib"
    done

    echo "==> [$arch] Compiling & linking hello-cpp.elf (C++20)"
    zig c++ -std=c++20 \
        "${common_cc_flags[@]}" \
        ${cc_arch_flags[@]+"${cc_arch_flags[@]}"} \
        -fno-exceptions \
        -fno-rtti \
        -fno-threadsafe-statics \
        -fno-use-cxa-atexit \
        -c "$REPO_ROOT/sdk/cpp/hello_cpp.cpp" \
        -o "$obj_dir/hello_cpp.o"

    "$LLD" -flavor gnu \
        -T "$linker_script" \
        --gc-sections \
        --strip-debug \
        -pie \
        --no-dynamic-linker \
        -o "$out_dir/hello-cpp.elf" \
        "$obj_dir/hello_cpp.o" \
        "$rt_lib"

    echo "==> [$arch] Compiling & linking hello-zig.elf (Zig)"
    (
        cd "$REPO_ROOT/sdk/zig"
        zig build \
            -Dtarget="$zig_target" \
            -Dcpu="$zig_cpu" \
            -Doptimize=ReleaseSmall \
            --cache-dir "$obj_dir/zig-cache" \
            -p "$obj_dir/zig-out"
    )

    "$LLD" -flavor gnu \
        -T "$linker_script" \
        --gc-sections \
        --strip-debug \
        -pie \
        --no-dynamic-linker \
        -o "$out_dir/hello-zig.elf" \
        "$obj_dir/zig-out/cairn-hello.o" \
        "$rt_lib"

    echo "==> [$arch] Built:"
    ls -lh "$out_dir/hello-c.elf" "$out_dir/ipc-ping.elf" "$out_dir/ipc-pong.elf" "$out_dir/hello-cpp.elf" "$out_dir/hello-zig.elf"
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
