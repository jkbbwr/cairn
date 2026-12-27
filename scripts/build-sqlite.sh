#!/usr/bin/env bash
set -euo pipefail

# Build standalone native L0 SQLite 3 (`sqlite3.elf`) for Cairn OS into
# build/sdk-bins-<arch>/sqlite3.elf across aarch64, x86_64, and riscv64.
#
# Usage:
#   scripts/build-sqlite.sh <aarch64|x86_64|riscv64|all>

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TARGET_ARG="${1:-all}"
SQLITE_VER="3490100"
SQLITE_YEAR="2025"
SQLITE_URL="https://www.sqlite.org/${SQLITE_YEAR}/sqlite-amalgamation-${SQLITE_VER}.zip"
SQLITE_DIR="$REPO_ROOT/build/sqlite"
PORT_DIR="$REPO_ROOT/ports/sqlite"

for tool in zig cargo curl unzip; do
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

ZIG_LIB_DIR="$(zig env | sed -n 's/.*\.lib_dir = "\([^"]*\)".*/\1/p' | head -n 1)"
if [[ -z "$ZIG_LIB_DIR" || ! -d "$ZIG_LIB_DIR/include" ]]; then
    echo "error: failed to locate zig builtin include directory from 'zig env'" >&2
    exit 1
fi

if [[ ! -f "$SQLITE_DIR/sqlite3.c" || ! -f "$SQLITE_DIR/sqlite3.h" ]]; then
    echo "==> Downloading SQLite amalgamation (${SQLITE_VER}) into build/sqlite"
    mkdir -p "$SQLITE_DIR"
    zip_path="$SQLITE_DIR/sqlite-amalgamation-${SQLITE_VER}.zip"
    curl -fsSL "$SQLITE_URL" -o "$zip_path"
    unzip -q -o "$zip_path" -d "$SQLITE_DIR"
    cp "$SQLITE_DIR/sqlite-amalgamation-${SQLITE_VER}/sqlite3.c" "$SQLITE_DIR/sqlite3.c"
    cp "$SQLITE_DIR/sqlite-amalgamation-${SQLITE_VER}/sqlite3.h" "$SQLITE_DIR/sqlite3.h"
fi

SQLITE_DEFS=(
    -DSQLITE_OS_OTHER=1
    -DSQLITE_THREADSAFE=0
    -DSQLITE_OMIT_LOAD_EXTENSION=1
    -DSQLITE_OMIT_WAL=1
    -DSQLITE_DEFAULT_MEMSTATUS=0
    -DSQLITE_TEMP_STORE=3
    -DSQLITE_MAX_MMAP_SIZE=0
    -DSQLITE_OMIT_UTF16=1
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
    local obj_dir="$REPO_ROOT/build/sqlite-build-$arch/obj"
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
        -Os
        -DNDEBUG
        -isystem "$ZIG_LIB_DIR/include"
        -I"$PORT_DIR/libc_include"
        -I"$SQLITE_DIR"
        -I"$REPO_ROOT/include"
    )
    if [[ ${#cc_arch_flags[@]} -gt 0 ]]; then
        common_flags+=("${cc_arch_flags[@]}")
    fi

    echo "==> [$arch] Compiling SQLite amalgamation & Cairn port sources"
    zig cc "${common_flags[@]}" "${SQLITE_DEFS[@]}" \
        -Wno-unused-parameter -Wno-sign-compare -Wno-unused-function \
        -c "$SQLITE_DIR/sqlite3.c" -o "$obj_dir/sqlite3.o" &
    local pid_sqlite=$!

    local port_flags=(-Wall -Wextra -Wno-unused-parameter -Werror)
    zig cc "${common_flags[@]}" "${SQLITE_DEFS[@]}" "${port_flags[@]}" \
        -c "$PORT_DIR/cairn_vfs.c" -o "$obj_dir/cairn_vfs.o" &
    local pid_vfs=$!

    zig cc "${common_flags[@]}" "${port_flags[@]}" \
        -c "$PORT_DIR/cairn_libc.c" -o "$obj_dir/cairn_libc.o" &
    local pid_libc=$!

    zig cc "${common_flags[@]}" "${SQLITE_DEFS[@]}" "${port_flags[@]}" \
        -c "$PORT_DIR/main.c" -o "$obj_dir/main.o" &
    local pid_main=$!

    local failed=0
    wait "$pid_sqlite" || failed=1
    wait "$pid_vfs"    || failed=1
    wait "$pid_libc"   || failed=1
    wait "$pid_main"   || failed=1
    if [[ $failed -ne 0 ]]; then
        echo "error: [$arch] compilation failed" >&2
        exit 1
    fi

    local out_elf="$out_dir/sqlite3.elf"
    echo "==> [$arch] Linking $out_elf"
    "$LLD" -flavor gnu \
        -T "$linker_script" \
        --gc-sections \
        -pie \
        --no-dynamic-linker \
        -z max-page-size=0x1000 \
        -o "$out_elf" \
        "$obj_dir/main.o" \
        "$obj_dir/cairn_vfs.o" \
        "$obj_dir/cairn_libc.o" \
        "$obj_dir/sqlite3.o" \
        "$rt_lib"

    if [[ -n "$LLVM_STRIP" ]]; then
        "$LLVM_STRIP" --strip-debug "$out_elf"
    fi

    ls -lh "$out_elf"
}

case "$TARGET_ARG" in
    all)
        build_arch aarch64
        build_arch x86_64
        build_arch riscv64
        echo "==> Summary:"
        ls -lh \
            "$REPO_ROOT/build/sdk-bins-aarch64/sqlite3.elf" \
            "$REPO_ROOT/build/sdk-bins-x86_64/sqlite3.elf" \
            "$REPO_ROOT/build/sdk-bins-riscv64/sqlite3.elf"
        ;;
    aarch64|x86_64|riscv64)
        build_arch "$TARGET_ARG"
        ;;
    *)
        echo "Usage: $0 <aarch64|x86_64|riscv64|all>" >&2
        exit 1
        ;;
esac
