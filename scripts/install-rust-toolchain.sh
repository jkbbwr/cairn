#!/usr/bin/env bash
# Prebuild Cairn OS `std` rlibs + `libcairn_c_rt.a` into `build/cairn-std-sysroot/`
# and link it into rustup as the `+cairn` toolchain (`rustup toolchain link cairn`).
#
# After running this script once, any Rust crate can compile for Cairn without
# `-Z build-std` or custom `RUSTFLAGS`:
#   cargo +cairn build --release --target targets/aarch64-unknown-cairn.json -Z json-target-spec
#
# Usage:
#   scripts/install-rust-toolchain.sh [aarch64|x86_64|riscv64|all]

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$REPO_ROOT/scripts/lib-c-port.sh"

ARCH_ARG="${1:-all}"
NIGHTLY="${CAIRN_NIGHTLY_TOOLCHAIN:-nightly}"
TOOLCHAIN_NAME="${CAIRN_RUSTUP_TOOLCHAIN:-cairn}"
SYSROOT_DIR="$REPO_ROOT/build/cairn-std-sysroot"
STUB_MANIFEST="$REPO_ROOT/sdk/rust-std/sysroot-stub/Cargo.toml"
STUB_TARGET_DIR="$REPO_ROOT/build/rust-std-sysroot-build"

cairn_cport_require_tools cargo rustc rustup zig python3

echo "==> Preparing patched nightly sysroot ($SYSROOT_DIR)"
CAIRN_NIGHTLY_TOOLCHAIN="$NIGHTLY" python3 "$REPO_ROOT/sdk/rust-std/prepare-sysroot.py" "$SYSROOT_DIR"

RUSTC_BIN="$SYSROOT_DIR/bin/rustc"

install_arch() {
    local arch="$1"
    cairn_cport_resolve_arch "$arch"

    local target_json=""
    case "$arch" in
        aarch64) target_json="$REPO_ROOT/targets/aarch64-unknown-cairn.json" ;;
        x86_64)  target_json="$REPO_ROOT/targets/x86_64-unknown-cairn.json" ;;
        riscv64) target_json="$REPO_ROOT/targets/riscv64gc-unknown-cairn.json" ;;
    esac
    local target_stem
    target_stem="$(basename "$target_json" .json)"

    # 1. Build libcairn_c_rt.a for this arch
    cairn_cport_build_rt "$arch" "$RUST_TARGET"
    local rt_dir
    rt_dir="$(dirname "$RT_LIB")"

    # 2. Precompile std/core/alloc/panic_abort/compiler_builtins via -Z build-std
    #    Clean the target release dir first so stale hashes never duplicate rlibs in sysroot.
    echo "==> [$arch] Precompiling Rust std rlibs for $target_stem"
    rm -rf "$STUB_TARGET_DIR/$target_stem/release"
    mkdir -p "$STUB_TARGET_DIR"
    (
        cd "$REPO_ROOT"
        RUSTC="$RUSTC_BIN" \
        RUSTFLAGS="-L native=$rt_dir -C embed-bitcode=yes -C force-frame-pointers=yes" \
        cargo "+$NIGHTLY" build \
            --release \
            --manifest-path "$STUB_MANIFEST" \
            --target-dir "$STUB_TARGET_DIR" \
            -Z build-std=std,panic_abort \
            -Z json-target-spec \
            --target "$target_json"
    )

    # 3. Stage rlibs + libcairn_c_rt.a + linker script inside sysroot/lib/rustlib/<target>/lib/
    local dst_lib="$SYSROOT_DIR/lib/rustlib/$target_stem/lib"
    rm -rf "$dst_lib"
    mkdir -p "$dst_lib/userspace"

    while IFS= read -r f; do
        local base
        base="$(basename "$f")"
        case "$base" in
            libcairn_sysroot_stub*) continue ;;
        esac
        cp -f "$f" "$dst_lib/$base"
    done < <(find "$STUB_TARGET_DIR/$target_stem/release" \( -name 'lib*.rlib' -o -name 'lib*.rmeta' \) -type f)

    cp -f "$RT_LIB" "$dst_lib/libcairn_c_rt.a"
    cp -f "$LINKER_SCRIPT" "$dst_lib/userspace/$(basename "$LINKER_SCRIPT")"

    local rlib_count
    rlib_count="$(find "$dst_lib" -maxdepth 1 -name 'lib*.rlib' | wc -l | tr -d ' ')"
    echo "==> [$arch] Installed $rlib_count rlibs + libcairn_c_rt.a -> $dst_lib"
}

if [[ "$ARCH_ARG" == "all" ]]; then
    for a in aarch64 x86_64 riscv64; do
        install_arch "$a"
    done
else
    install_arch "$ARCH_ARG"
fi

echo "==> Linking rustup toolchain '$TOOLCHAIN_NAME' -> $SYSROOT_DIR"
rustup toolchain link "$TOOLCHAIN_NAME" "$SYSROOT_DIR"
echo "==> Done! Build any Cairn std crate with:"
echo "    cargo +$TOOLCHAIN_NAME build --release --target $REPO_ROOT/targets/aarch64-unknown-cairn.json -Z json-target-spec"
