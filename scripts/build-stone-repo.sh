#!/usr/bin/env bash
set -euo pipefail

# Build Cairn OS's Ed25519-signed `.stone` package repository (`cairn-core`)
# containing L0 native ports (`tcc`, `sqlite3`, `qjs`, `git`, `python`, `trace`,
# `wg`, `wg-svc`, `doom`), `cairn-sdk`, and `-src` source packages
# (`hello-src`, `doom-src`), plus the signed `index.stone` + `repo.pub` into
# `build/stone-repo-<arch>/`.
#
# Usage:
#   scripts/build-stone-repo.sh [aarch64|x86_64|riscv64|all]

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:-aarch64}"
STONE_CLI_MANIFEST="$ROOT_DIR/tools/stone-cli/Cargo.toml"
STONE_BIN="$ROOT_DIR/tools/stone-cli/target/release/stone"
KEY_PRIV="$ROOT_DIR/build/stone-repo-key.priv"
KEY_PUB="$ROOT_DIR/build/stone-repo-key.pub"

mkdir -p "$ROOT_DIR/build"

echo "[stone-repo] Building host stone-cli (--release)..."
cargo build --quiet --release --manifest-path "$STONE_CLI_MANIFEST"

if [[ ! -x "$STONE_BIN" ]]; then
    echo "[stone-repo] error: missing compiled stone CLI at $STONE_BIN" >&2
    exit 1
fi

if [[ ! -f "$KEY_PRIV" || ! -f "$KEY_PUB" ]]; then
    echo "[stone-repo] Generating dev Ed25519 repo keypair at build/stone-repo-key.{priv,pub}..."
    rm -f "$ROOT_DIR/build/stone-repo-key.sk" "$ROOT_DIR/build/stone-repo-key.pk" "$KEY_PRIV" "$KEY_PUB"
    "$STONE_BIN" keygen stone-repo-key --out-dir "$ROOT_DIR/build"
    mv "$ROOT_DIR/build/stone-repo-key.sk" "$KEY_PRIV"
    mv "$ROOT_DIR/build/stone-repo-key.pk" "$KEY_PUB"
    chmod 600 "$KEY_PRIV"
fi

format_bytes() {
    awk -v b="$1" 'BEGIN {
        if (b >= 1048576) printf "%.2f MiB", b / 1048576;
        else if (b >= 1024) printf "%.1f KiB", b / 1024;
        else printf "%d B", b;
    }'
}

ensure_sdk_bin() {
    local arch="$1"
    local bin_name="$2"
    local builder="$3"
    local elf_path="$ROOT_DIR/build/sdk-bins-$arch/${bin_name}.elf"
    if [[ ! -f "$elf_path" ]]; then
        echo "[stone-repo] [$arch] Missing ${bin_name}.elf; invoking $(basename "$builder") $arch..."
        "$builder" "$arch"
    fi
    if [[ ! -f "$elf_path" ]]; then
        echo "[stone-repo] error: expected $elf_path after running $builder" >&2
        exit 1
    fi
}

pack_pkg() {
    local arch="$1"
    local repo_dir="$2"
    local elf_path="$3"
    local pkg_name="$4"
    local version="$5"
    local caps="$6"
    local desc="$7"
    local out_stone="$repo_dir/${pkg_name}.stone"

    "$STONE_BIN" pack "$elf_path" \
        --name "$pkg_name" \
        --version "$version" \
        --arch "$arch" \
        --key "$KEY_PRIV" \
        --caps "$caps" \
        --desc "$desc" \
        --out "$out_stone" >/dev/null
    "$STONE_BIN" verify "$out_stone" --pubkey "$KEY_PUB" >/dev/null
}

build_arch() {
    local arch="$1"
    local target

    case "$arch" in
        aarch64) target="aarch64-unknown-none" ;;
        x86_64)  target="x86_64-unknown-none" ;;
        riscv64) target="riscv64gc-unknown-none-elf" ;;
        *)
            echo "[stone-repo] error: unsupported arch '$arch' (expected aarch64 | x86_64 | riscv64 | all)" >&2
            exit 1
            ;;
    esac

    echo ""
    echo "[stone-repo] === Building signed .stone repo for arch=$arch ($target) ==="

    # 1. Build Rust no_std packages (`git`, `trace`, `wg`, `wg-svc`) with the size-optimized `cairn-slim` profile.
    RUSTFLAGS="-C relocation-model=pic" cargo build \
        --manifest-path "$ROOT_DIR/Cargo.toml" \
        --profile cairn-slim \
        -p cairn-git-bin \
        -p cairn-trace \
        -p cairn-wg \
        -p cairn-wg-svc \
        --target "$target"

    local slim_dir="$ROOT_DIR/target/$target/cairn-slim"
    local sdk_dir="$ROOT_DIR/build/sdk-bins-$arch"
    local rt_lib="$ROOT_DIR/build/sdk-rt-target/$target/release/libcairn_c_rt.a"
    local libc_lib="$ROOT_DIR/build/libc-$arch/libcairn_libc.a"
    local doom_elf="$ROOT_DIR/build/ports/doom-$arch.elf"

    # 2. Ensure C/SDK L0 port ELFs & SDK static libraries exist (building incrementally if missing).
    ensure_sdk_bin "$arch" "tcc" "$ROOT_DIR/scripts/build-tcc.sh"
    ensure_sdk_bin "$arch" "sqlite3" "$ROOT_DIR/scripts/build-sqlite.sh"
    ensure_sdk_bin "$arch" "qjs" "$ROOT_DIR/scripts/build-quickjs.sh"
    ensure_sdk_bin "$arch" "python" "$ROOT_DIR/scripts/build-micropython.sh"

    if [[ ! -f "$libc_lib" || ! -f "$rt_lib" ]]; then
        echo "[stone-repo] [$arch] Building cairn-libc + cairn-c-rt SDK libraries..."
        "$ROOT_DIR/scripts/build-libc.sh" "$arch"
    fi

    if [[ ! -f "$doom_elf" ]]; then
        echo "[stone-repo] [$arch] Missing doom-$arch.elf; invoking build-doom.sh $arch..."
        "$ROOT_DIR/scripts/build-doom.sh" "$arch"
    fi

    # 3. Pack and Ed25519-sign all `.stone` bundles into a staging dir, then atomically
    #    replace files inside `build/stone-repo-<arch>/` without unlinking the repo dir
    #    inode (preserves live QEMU 9P `/host` mounts).
    local repo_dir="$ROOT_DIR/build/stone-repo-$arch"
    local stage_dir="${repo_dir}.staging.$$"
    mkdir -p "$repo_dir"
    rm -rf "$stage_dir"
    mkdir -p "$stage_dir"

    pack_pkg "$arch" "$stage_dir" "$sdk_dir/tcc.elf" \
        "tcc" "0.9.28" "stdio,fs,store" \
        "Tiny C Compiler (C99 + embedded headers)"

    pack_pkg "$arch" "$stage_dir" "$sdk_dir/sqlite3.elf" \
        "sqlite3" "3.49.1" "stdio,fs,store" \
        "SQLite 3 database engine with Cairn VFS"

    pack_pkg "$arch" "$stage_dir" "$sdk_dir/qjs.elf" \
        "qjs" "0.19.0" "stdio,fs,store" \
        "QuickJS-ng ES2023 JavaScript runtime"

    pack_pkg "$arch" "$stage_dir" "$slim_dir/git" \
        "git" "0.1.0" "stdio,fs,net" \
        "Native no_std Git client (SHA-1/zlib/packfile/Smart-HTTP)"

    pack_pkg "$arch" "$stage_dir" "$sdk_dir/python.elf" \
        "python" "1.24.1" "stdio,fs,store,net,proc" \
        "L0 Native MicroPython (import cairn)"

    pack_pkg "$arch" "$stage_dir" "$slim_dir/trace" \
        "trace" "0.1.0" "stdio,sys" \
        "Capability-native SPSC ring tracer"

    pack_pkg "$arch" "$stage_dir" "$slim_dir/wg" \
        "wg" "0.1.0" "stdio,net" \
        "WireGuard Noise_IKpsk2 VPN CLI (genkey/pubkey/selftest)"

    pack_pkg "$arch" "$stage_dir" "$slim_dir/wg-svc" \
        "wg-svc" "0.1.0" "net" \
        "Isolated WireGuard tunnel service (cairn.wg.v1)"

    # Pack `cairn-sdk.stone` (`--kind sdk`: headers, cairn-libc, cairn-c-rt, linker script).
    "$STONE_BIN" pack \
        --kind sdk \
        --name cairn-sdk \
        --version 0.1.0 \
        --arch "$arch" \
        --key "$KEY_PRIV" \
        --caps "fs,store" \
        --desc "Cairn OS native C SDK (cairn_app.h, cairn-libc, cairn-c-rt, linker script)" \
        --asset "include/cairn_app.h=$ROOT_DIR/include/cairn_app.h" \
        --asset "include/cairn.h=$ROOT_DIR/include/cairn.h" \
        --asset-dir "cairn-libc/include=$ROOT_DIR/sdk/cairn-libc/include" \
        --asset-dir "cairn-libc/src=$ROOT_DIR/sdk/cairn-libc/src" \
        --asset "lib/libcairn_c_rt.a=$rt_lib" \
        --asset "lib/libcairn_libc.a=$libc_lib" \
        --asset "lib/linker.ld=$ROOT_DIR/userspace/linker-$arch.ld" \
        --out "$stage_dir/cairn-sdk.stone" >/dev/null
    "$STONE_BIN" verify "$stage_dir/cairn-sdk.stone" --pubkey "$KEY_PUB" >/dev/null

    # Pack `hello-src.stone` (`--kind src`, minimal L0 C test package).
    "$STONE_BIN" pack \
        --kind src \
        --name hello-src \
        --version 0.1.0 \
        --arch "$arch" \
        --makedepends "tcc,cairn-sdk" \
        --key "$KEY_PRIV" \
        --caps "stdio,store" \
        --desc "Minimal L0 C smoke-test source package (STONEBUILD)" \
        --asset-dir ".=$ROOT_DIR/ports/hello-src" \
        --out "$stage_dir/hello-src.stone" >/dev/null
    "$STONE_BIN" verify "$stage_dir/hello-src.stone" --pubkey "$KEY_PUB" >/dev/null

    # Pack `doom.stone` (`--kind bin`, GUI Start Menu tags + bundled DOOM.wad if present).
    local doom_wad="$ROOT_DIR/ports/doom/DOOM.wad"
    local doom_pack_extra=()
    if [[ -f "$doom_wad" ]]; then
        doom_pack_extra+=(--asset "DOOM.wad=$doom_wad" --asset-tag "DOOM.wad:app=doom")
    fi
    "$STONE_BIN" pack "$doom_elf" \
        --kind bin \
        --name doom \
        --version 1.10 \
        --arch "$arch" \
        --key "$KEY_PRIV" \
        --caps "stdio,fs,store,gui,audio" \
        --desc "Official id Software DOOM (1993)" \
        --tag "ui=gui" \
        --tag "label=DOOM" \
        --tag "desc=Official id Software DOOM (1993)" \
        --tag "icon=doom" \
        --tag "audio=play" \
        ${doom_pack_extra[@]+"${doom_pack_extra[@]}"} \
        --out "$stage_dir/doom.stone" >/dev/null
    "$STONE_BIN" verify "$stage_dir/doom.stone" --pubkey "$KEY_PUB" >/dev/null

    # Pack `doom-src.stone` (`--kind src`, makedepends=tcc,cairn-sdk + full source tree + DOOM.wad if present).
    local doom_src_extra=()
    if [[ -f "$doom_wad" ]]; then
        doom_src_extra+=(--asset "DOOM.wad=$doom_wad")
    fi
    "$STONE_BIN" pack \
        --kind src \
        --name doom-src \
        --version 1.10 \
        --arch "$arch" \
        --makedepends "tcc,cairn-sdk" \
        --key "$KEY_PRIV" \
        --caps "stdio,fs,store,gui,audio" \
        --desc "Official id Software DOOM (1993) source package (STONEBUILD)" \
        --asset "STONEBUILD=$ROOT_DIR/ports/doom/STONEBUILD" \
        --asset-dir "cairn=$ROOT_DIR/ports/doom/cairn" \
        --asset-dir "upstream/linuxdoom-1.10=$ROOT_DIR/ports/doom/upstream/linuxdoom-1.10" \
        ${doom_src_extra[@]+"${doom_src_extra[@]}"} \
        --out "$stage_dir/doom-src.stone" >/dev/null
    "$STONE_BIN" verify "$stage_dir/doom-src.stone" --pubkey "$KEY_PUB" >/dev/null

    # 4. Generate and cryptographically verify `index.stone` + `repo.pub`, then swap in-place.
    "$STONE_BIN" index "$stage_dir" \
        --key "$KEY_PRIV" \
        --repo cairn-core \
        --arch "$arch" >/dev/null

    local verify_out
    verify_out="$("$STONE_BIN" index-verify "$stage_dir/index.stone" --pub "$stage_dir/repo.pub")"

    local existing base
    for existing in "$repo_dir"/*; do
        [[ -e "$existing" ]] || continue
        base="$(basename "$existing")"
        if [[ ! -e "$stage_dir/$base" ]]; then
            rm -f "$existing"
        fi
    done
    mv -f "$stage_dir"/* "$repo_dir"/
    rmdir "$stage_dir"

    # 5. Print summary table.
    echo "[stone-repo] $verify_out"
    printf "  %-18s %12s  %10s\n" "ARTIFACT" "BYTES" "SIZE"
    local total_bytes=0
    local f name bytes human
    for name in \
        tcc.stone sqlite3.stone qjs.stone git.stone python.stone trace.stone \
        wg.stone wg-svc.stone cairn-sdk.stone hello-src.stone doom.stone doom-src.stone \
        index.stone repo.pub; do
        f="$repo_dir/$name"
        bytes="$(wc -c < "$f" | tr -d ' ')"
        total_bytes=$((total_bytes + bytes))
        human="$(format_bytes "$bytes")"
        printf "  %-18s %12d  %10s\n" "$name" "$bytes" "$human"
    done
    printf "  %-18s %12d  %10s\n" "TOTAL" "$total_bytes" "$(format_bytes "$total_bytes")"
}

case "$MODE" in
    all)
        build_arch aarch64
        build_arch x86_64
        build_arch riscv64
        ;;
    aarch64|x86_64|riscv64)
        build_arch "$MODE"
        ;;
    *)
        echo "Usage: $0 [aarch64|x86_64|riscv64|all]" >&2
        exit 1
        ;;
esac
