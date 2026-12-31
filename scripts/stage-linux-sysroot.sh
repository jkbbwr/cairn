#!/usr/bin/env bash
# Stage an unmodified Linux (aarch64) sysroot onto Cairn's persistent ext4 disk image
# (`build/ext4-aarch64.img`) so Arch Linux ARM glibc (`busybox`, `lua`, `jq`) and
# Alpine Linux v3.21 musl (`curl` + OpenSSL/c-ares/nghttp2/CA bundle) run transparently
# from the Cairn shell via Layer-2 `linux-emu` (e.g. `/ext4/bin/curl ...`).
#
# Usage:
#   scripts/stage-linux-sysroot.sh [--size-mb 48] [--img build/ext4-aarch64.img]

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
SYSROOT_CACHE="$ROOT_DIR/build/glibc-sysroot"
ALPINE_CACHE="$SYSROOT_CACHE/alpine-v3.21"
STAGE_ROOT="$SYSROOT_CACHE/ext4-root"
EXT4_IMG="$ROOT_DIR/build/ext4-aarch64.img"
SIZE_MB=48
MIRROR="${ARCH_ARM_MIRROR:-http://fl.us.mirror.archlinuxarm.org/aarch64}"
ALPINE_MIRROR="${ALPINE_AARCH64_MIRROR:-https://dl-cdn.alpinelinux.org/alpine/v3.21/main/aarch64}"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --size-mb)
            SIZE_MB="${2:?missing value for --size-mb}"
            shift 2
            ;;
        --img)
            EXT4_IMG="${2:?missing value for --img}"
            shift 2
            ;;
        -h|--help)
            sed -n '2,8p' "$0"
            exit 0
            ;;
        *)
            echo "[stage-linux-sysroot] unknown option: $1" >&2
            exit 2
            ;;
    esac
done

find_mke2fs() {
    for cand in \
        "$(command -v mke2fs 2>/dev/null || true)" \
        "/opt/homebrew/opt/e2fsprogs/sbin/mke2fs" \
        "/usr/local/opt/e2fsprogs/sbin/mke2fs" \
        "/sbin/mke2fs" \
        "/usr/sbin/mke2fs"; do
        if [[ -n "$cand" && -x "$cand" ]]; then
            echo "$cand"
            return 0
        fi
    done
    return 1
}

MKE2FS="$(find_mke2fs)" || {
    echo "[stage-linux-sysroot] error: mke2fs not found (on macOS: brew install e2fsprogs)" >&2
    exit 1
}

mkdir -p "$SYSROOT_CACHE"

fetch_pkg() {
    local repo="$1"
    local prefix="$2"
    local out_file="$3"
    if [[ -s "$out_file" ]]; then
        return 0
    fi
    echo "[stage-linux-sysroot] Discovering latest ${prefix}-* in Arch ARM ${repo}..." >&2
    local pkg_name
    pkg_name="$(curl -fsSL "${MIRROR}/${repo}/" \
        | grep -oE "href=\"${prefix}-[0-9][^\"]+\\.pkg\\.tar\\.(xz|zst)\"" \
        | head -n 1 \
        | sed -E 's/^href="([^"]+)"$/\1/')"
    if [[ -z "$pkg_name" ]]; then
        echo "[stage-linux-sysroot] error: failed to locate ${prefix} package on ${MIRROR}/${repo}/" >&2
        exit 1
    fi
    echo "[stage-linux-sysroot] Downloading ${pkg_name}..." >&2
    curl -fsSL "${MIRROR}/${repo}/${pkg_name}" -o "${out_file}.tmp"
    mv -f "${out_file}.tmp" "$out_file"
}

GLIBC_PKG="$SYSROOT_CACHE/glibc.pkg.tar.xz"
BUSYBOX_PKG="$SYSROOT_CACHE/busybox.pkg.tar.xz"
LUA_PKG="$SYSROOT_CACHE/lua.pkg.tar.xz"
JQ_PKG="$SYSROOT_CACHE/jq.pkg.tar.xz"
ONIG_PKG="$SYSROOT_CACHE/oniguruma.pkg.tar.xz"

# Reuse already-downloaded Arch ARM tarballs if present under any versioned name.
if [[ ! -s "$GLIBC_PKG" ]]; then
    existing_glibc="$(find "$SYSROOT_CACHE" -maxdepth 1 -name 'glibc-*.pkg.tar.*' -size +100k 2>/dev/null | head -n 1 || true)"
    if [[ -n "$existing_glibc" ]]; then
        cp "$existing_glibc" "$GLIBC_PKG"
    fi
fi
if [[ ! -s "$LUA_PKG" ]]; then
    existing_lua="$(find "$SYSROOT_CACHE" -maxdepth 1 -name 'lua-*.pkg.tar.*' -size +50k 2>/dev/null | head -n 1 || true)"
    if [[ -n "$existing_lua" ]]; then
        cp "$existing_lua" "$LUA_PKG"
    fi
fi

fetch_pkg "core"  "glibc"     "$GLIBC_PKG"
fetch_pkg "extra" "busybox"   "$BUSYBOX_PKG"
fetch_pkg "extra" "lua"       "$LUA_PKG"
fetch_pkg "extra" "jq"        "$JQ_PKG"
fetch_pkg "extra" "oniguruma" "$ONIG_PKG"

EXTRACT_DIR="$SYSROOT_CACHE/extract-tmp"
rm -rf "$EXTRACT_DIR" "$STAGE_ROOT"
mkdir -p "$EXTRACT_DIR" "$STAGE_ROOT/lib" "$STAGE_ROOT/bin" "$STAGE_ROOT/etc" "$STAGE_ROOT/tmp"

tar -xJf "$GLIBC_PKG"   -C "$EXTRACT_DIR" usr/lib/ld-linux-aarch64.so.1 usr/lib/libc.so.6 usr/lib/libm.so.6 usr/lib/libdl.so.2 usr/lib/libpthread.so.0
tar -xJf "$BUSYBOX_PKG" -C "$EXTRACT_DIR" usr/bin/busybox
tar -xJf "$LUA_PKG"     -C "$EXTRACT_DIR" usr/bin/lua
tar -xJf "$JQ_PKG"      -C "$EXTRACT_DIR" usr/bin/jq usr/lib/
tar -xJf "$ONIG_PKG"    -C "$EXTRACT_DIR" usr/lib/

# Copy dereferenced files (`-L`) so `cairn-ext4` reads regular files cleanly without chasing symlinks.
for lib in ld-linux-aarch64.so.1 libc.so.6 libm.so.6 libdl.so.2 libpthread.so.0 libjq.so.1 libonig.so.5; do
    cp -L "$EXTRACT_DIR/usr/lib/$lib" "$STAGE_ROOT/lib/$lib"
    chmod 0755 "$STAGE_ROOT/lib/$lib"
done

for bin in busybox lua jq; do
    cp -L "$EXTRACT_DIR/usr/bin/$bin" "$STAGE_ROOT/bin/$bin"
    chmod 0755 "$STAGE_ROOT/bin/$bin"
done
# Provide `/bin/sh` as a copy of busybox so Linux scripts & `busybox sh` work directly.
cp -L "$EXTRACT_DIR/usr/bin/busybox" "$STAGE_ROOT/bin/sh"
chmod 0755 "$STAGE_ROOT/bin/sh"

# ---------------------------------------------------------------------------
# Alpine Linux v3.21 (aarch64, musl) `curl` + minimal TLS/HTTP2/DNS closure
# ---------------------------------------------------------------------------
# Arch ARM's `curl` pulls in 37 packages (~110 MiB: krb5, openssl 3+4, gnutls,
# leancrypto, libldap, sqlite, e2fsprogs). Alpine v3.21 `curl` + CA bundle is
# 14 small packages (~10 MiB staged) on a pinned release with zero SONAME
# overlap against Arch ARM glibc (`/lib/ld-musl-aarch64.so.1` vs `ld-linux-aarch64.so.1`).
mkdir -p "$ALPINE_CACHE" "$STAGE_ROOT/etc/ssl/certs"
APKINDEX_TAR="$ALPINE_CACHE/APKINDEX.tar.gz"
if [[ ! -s "$APKINDEX_TAR" ]]; then
    echo "[stage-linux-sysroot] Downloading Alpine v3.21 aarch64 APKINDEX..." >&2
    curl -fsSL "${ALPINE_MIRROR}/APKINDEX.tar.gz" -o "${APKINDEX_TAR}.tmp"
    mv -f "${APKINDEX_TAR}.tmp" "$APKINDEX_TAR"
fi

ALPINE_PKGS=(
    musl
    curl
    libcurl
    libcrypto3
    libssl3
    zlib
    c-ares
    nghttp2-libs
    libidn2
    libunistring
    libpsl
    zstd-libs
    brotli-libs
    ca-certificates-bundle
)

ALPINE_EXTRACT="$EXTRACT_DIR/alpine"
mkdir -p "$ALPINE_EXTRACT"

python3 - "$ALPINE_MIRROR" "$ALPINE_CACHE" "$APKINDEX_TAR" "$ALPINE_EXTRACT" "${ALPINE_PKGS[@]}" <<'PY'
import os, sys, tarfile, urllib.request

mirror, cache_dir, index_tar, extract_dir = sys.argv[1:5]
wanted = sys.argv[5:]

with tarfile.open(index_tar, "r:gz") as tf:
    idx_txt = tf.extractfile("APKINDEX").read().decode("utf-8", "replace")

versions = {}
for block in idx_txt.strip().split("\n\n"):
    pkg = ver = None
    for line in block.splitlines():
        if line.startswith("P:"):
            pkg = line[2:]
        elif line.startswith("V:"):
            ver = line[2:]
    if pkg and ver:
        versions[pkg] = ver

for pkg in wanted:
    ver = versions.get(pkg)
    if not ver:
        sys.exit(f"[stage-linux-sysroot] error: Alpine package '{pkg}' not found in APKINDEX")
    apk_name = f"{pkg}-{ver}.apk"
    apk_path = os.path.join(cache_dir, apk_name)
    if not os.path.exists(apk_path) or os.path.getsize(apk_path) == 0:
        print(f"[stage-linux-sysroot] Downloading Alpine {apk_name}...", file=sys.stderr)
        tmp_path = apk_path + ".tmp"
        urllib.request.urlretrieve(f"{mirror}/{apk_name}", tmp_path)
        os.replace(tmp_path, apk_path)
    with tarfile.open(apk_path, "r:gz") as tf:
        for m in tf.getmembers():
            if m.name.startswith("."):
                continue
            tf.extract(m, extract_dir, filter="tar")
PY

cp -L "$ALPINE_EXTRACT/usr/bin/curl" "$STAGE_ROOT/bin/curl"
chmod 0755 "$STAGE_ROOT/bin/curl"

cp -L "$ALPINE_EXTRACT/lib/ld-musl-aarch64.so.1" "$STAGE_ROOT/lib/ld-musl-aarch64.so.1"
chmod 0755 "$STAGE_ROOT/lib/ld-musl-aarch64.so.1"
# Copy as `libc.musl-aarch64.so.1` too (regular file, no symlink) in case any loader path probes it.
cp -L "$ALPINE_EXTRACT/lib/ld-musl-aarch64.so.1" "$STAGE_ROOT/lib/libc.musl-aarch64.so.1"
chmod 0755 "$STAGE_ROOT/lib/libc.musl-aarch64.so.1"

for lib in \
    libcurl.so.4 \
    libcrypto.so.3 \
    libssl.so.3 \
    libz.so.1 \
    libcares.so.2 \
    libnghttp2.so.14 \
    libidn2.so.0 \
    libunistring.so.5 \
    libpsl.so.5 \
    libzstd.so.1 \
    libbrotlidec.so.1 \
    libbrotlicommon.so.1; do
    cp -L "$ALPINE_EXTRACT/usr/lib/$lib" "$STAGE_ROOT/lib/$lib"
    chmod 0755 "$STAGE_ROOT/lib/$lib"
done

# Stage CA bundle at both OpenSSL/libcurl default paths as regular files (no symlinks for cairn-ext4).
cp -L "$ALPINE_EXTRACT/etc/ssl/certs/ca-certificates.crt" "$STAGE_ROOT/etc/ssl/certs/ca-certificates.crt"
cp -L "$ALPINE_EXTRACT/etc/ssl/certs/ca-certificates.crt" "$STAGE_ROOT/etc/ssl/cert.pem"
chmod 0644 "$STAGE_ROOT/etc/ssl/certs/ca-certificates.crt" "$STAGE_ROOT/etc/ssl/cert.pem"

rm -rf "$EXTRACT_DIR"

mkdir -p "$(dirname "$EXT4_IMG")"
TMP_IMG="${EXT4_IMG}.tmp.$$"
trap 'rm -f "$TMP_IMG"' EXIT

dd if=/dev/zero of="$TMP_IMG" bs=1048576 count="$SIZE_MB" status=none
"$MKE2FS" -q -F -t ext4 -b 4096 -I 256 \
    -L "cairn-ext4" \
    -O 'none,filetype,extent,sparse_super,large_file' \
    -d "$STAGE_ROOT" \
    "$TMP_IMG"

mv -f "$TMP_IMG" "$EXT4_IMG"
trap - EXIT

echo "[stage-linux-sysroot] Staged Arch ARM glibc + Alpine v3.21 musl curl sysroot into $EXT4_IMG (${SIZE_MB} MiB):"
ls -lh "$STAGE_ROOT/bin/" "$STAGE_ROOT/lib/" "$STAGE_ROOT/etc/ssl/certs/"
