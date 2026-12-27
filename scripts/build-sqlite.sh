#!/usr/bin/env bash
set -euo pipefail

# Build standalone native L0 SQLite 3 (`sqlite3.elf`) for Cairn OS into
# build/sdk-bins-<arch>/sqlite3.elf across aarch64, x86_64, and riscv64.
#
# Usage:
#   scripts/build-sqlite.sh <aarch64|x86_64|riscv64|all>

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# shellcheck source=scripts/lib-c-port.sh
source "$REPO_ROOT/scripts/lib-c-port.sh"

TARGET_ARG="${1:-all}"
SQLITE_VER="3490100"
SQLITE_YEAR="2025"
SQLITE_URL="https://www.sqlite.org/${SQLITE_YEAR}/sqlite-amalgamation-${SQLITE_VER}.zip"
SQLITE_DIR="$REPO_ROOT/build/sqlite"
PORT_DIR="$REPO_ROOT/ports/sqlite"

cairn_cport_require_tools zig cargo curl unzip
cairn_cport_init_toolchain 1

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
    cairn_cport_resolve_arch "$arch"

    local out_dir="$REPO_ROOT/build/sdk-bins-$arch"
    local obj_dir="$REPO_ROOT/build/sqlite-build-$arch/obj"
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
        -Os
        -DNDEBUG
        -isystem "$ZIG_LIB_DIR/include"
        -I"$PORT_DIR/libc_include"
        -I"$SQLITE_DIR"
        -I"$REPO_ROOT/include"
    )
    if [[ ${#CC_ARCH_FLAGS[@]} -gt 0 ]]; then
        common_flags+=("${CC_ARCH_FLAGS[@]}")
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
    cairn_cport_link_pie "$LINKER_SCRIPT" "$out_elf" post \
        "$obj_dir/main.o" "$obj_dir/cairn_vfs.o" "$obj_dir/cairn_libc.o" "$obj_dir/sqlite3.o" "$RT_LIB"

    ls -lh "$out_elf"
}

cairn_cport_dispatch_arch "$TARGET_ARG" build_arch "$0"
if [[ "$TARGET_ARG" == "all" ]]; then
    echo "==> Summary:"
    ls -lh \
        "$REPO_ROOT/build/sdk-bins-aarch64/sqlite3.elf" \
        "$REPO_ROOT/build/sdk-bins-x86_64/sqlite3.elf" \
        "$REPO_ROOT/build/sdk-bins-riscv64/sqlite3.elf"
fi
