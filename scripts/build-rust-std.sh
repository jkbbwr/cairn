#!/usr/bin/env bash
# Build native Rust `std` applications for Cairn OS (`*-unknown-cairn`).
#
# Usage:
#   scripts/build-rust-std.sh [aarch64|x86_64|riscv64|all] [manifest_path]
#
# Defaults to building `sdk/rust-std/examples/hello-std/Cargo.toml` for `aarch64`.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$REPO_ROOT/scripts/lib-c-port.sh"

ARCH_ARG="${1:-aarch64}"
MANIFEST="${2:-$REPO_ROOT/sdk/rust-std/examples/hello-std/Cargo.toml}"
NIGHTLY="${CAIRN_NIGHTLY_TOOLCHAIN:-nightly}"
SYSROOT_DIR="$REPO_ROOT/build/cairn-std-sysroot"
TARGET_DIR="$REPO_ROOT/build/rust-std-target"

cairn_cport_require_tools cargo rustc zig python3

echo "==> Preparing patched nightly sysroot ($SYSROOT_DIR)"
CAIRN_NIGHTLY_TOOLCHAIN="$NIGHTLY" python3 "$REPO_ROOT/sdk/rust-std/prepare-sysroot.py" "$SYSROOT_DIR"

RUSTC_WRAPPER_BIN="$SYSROOT_DIR/bin/rustc-cairn"

build_arch() {
    local arch="$1"
    cairn_cport_resolve_arch "$arch"

    local cairn_target_json=""
    case "$arch" in
        aarch64) cairn_target_json="$REPO_ROOT/targets/aarch64-unknown-cairn.json" ;;
        x86_64)  cairn_target_json="$REPO_ROOT/targets/x86_64-unknown-cairn.json" ;;
        riscv64) cairn_target_json="$REPO_ROOT/targets/riscv64gc-unknown-cairn.json" ;;
    esac

    # 1. Build libcairn_c_rt.a for this arch
    cairn_cport_build_rt "$arch" "$RUST_TARGET"
    local rt_dir
    rt_dir="$(dirname "$RT_LIB")"

    echo "==> [$arch] Building Rust std app ($(basename "$(dirname "$MANIFEST")")) for $(basename "$cairn_target_json")"
    mkdir -p "$TARGET_DIR"

    # Run from REPO_ROOT so `-Tuserspace/linker-<arch>.ld` inside targets/*.json resolves,
    # while also explicitly passing `-L native=... -l static=cairn_c_rt`.
    (
        cd "$REPO_ROOT"
        RUSTC="$RUSTC_WRAPPER_BIN" \
        RUSTFLAGS="-L native=$rt_dir -C link-arg=-L$REPO_ROOT" \
        cargo "+$NIGHTLY" build \
            --release \
            --manifest-path "$MANIFEST" \
            --target-dir "$TARGET_DIR" \
            -Z build-std=std,panic_abort \
            -Z json-target-spec \
            --target "$cairn_target_json"
    )

    local target_stem
    target_stem="$(basename "$cairn_target_json" .json)"
    local bin_dir="$TARGET_DIR/$target_stem/release"
    echo "==> [$arch] Built Rust std output in $bin_dir"
}

if [[ "$ARCH_ARG" == "all" ]]; then
    for a in aarch64 x86_64 riscv64; do
        build_arch "$a"
    done
else
    build_arch "$ARCH_ARG"
fi
