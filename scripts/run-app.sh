#!/usr/bin/env bash
# Run a single Cairn OS app via direct `-kernel` boot.
#
# Reuses cached `build/run-app/direct-Image-aarch64` and `build/run-app/init` (rebuilding
# only if missing or CAIRN_REBUILD_KERNEL=1), builds ONLY the requested crate (or takes
# a prebuilt .elf path directly), packs a tiny flat ustar initrd containing ONLY
# `init.elf` + that binary + `run.cmd`, and boots via Apple Silicon HVF (or TCG fallback).
#
# Usage:
#   scripts/run-app.sh [--release] [--rebuild-kernel] [--arch aarch64|riscv64] <pkg_or_elf> [args...]
#
# Environment variables:
#   CAIRN_REBUILD_KERNEL=1  Force rebuild of cached direct-boot kernel & init
#   CAIRN_PROFILE=release   Build in release mode (default: debug)
#   CAIRN_ARCH=aarch64      Target architecture (aarch64 | riscv64; default: aarch64)
#   CAIRN_SMP=4             vCPU count (default: 4)
#   CAIRN_MEM=256M          Guest RAM (default: 256M)
#   CAIRN_TCG=1             Force QEMU TCG instead of Apple Silicon HVF
#   CAIRN_TIMEOUT=0         Optional timeout in seconds (0 = no timeout)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARCH="${CAIRN_ARCH:-aarch64}"
PROFILE="${CAIRN_PROFILE:-debug}"
REBUILD_KERNEL="${CAIRN_REBUILD_KERNEL:-0}"
CAIRN_SMP="${CAIRN_SMP:-4}"
CAIRN_MEM="${CAIRN_MEM:-256M}"
CAIRN_TIMEOUT="${CAIRN_TIMEOUT:-0}"

usage() {
    cat >&2 <<'EOF'
Usage: scripts/run-app.sh [options] <pkg_or_elf> [args...]

Options:
  --release          Build crate (and cached kernel/init if rebuilt) with --release
  --rebuild-kernel   Force rebuild of cached direct-boot kernel & init
  --arch <arch>      Target architecture: aarch64 (default) or riscv64
  --with <elf>       Stage an extra ELF binary into the initrd (repeatable)
  -h, --help         Show this help

Examples:
  scripts/run-app.sh cairn-bench
  scripts/run-app.sh stone --help
  scripts/run-app.sh build/sdk-bins-aarch64/hello-c.elf foo bar
EOF
}

EXTRA_ELFS=()
while [[ $# -gt 0 ]]; do
    case "$1" in
        --release)
            PROFILE="release"
            shift
            ;;
        --rebuild-kernel)
            REBUILD_KERNEL="1"
            shift
            ;;
        --arch)
            ARCH="${2:-}"
            shift 2
            ;;
        --arch=*)
            ARCH="${1#*=}"
            shift
            ;;
        --with)
            EXTRA_ELFS+=("${2:-}")
            shift 2
            ;;
        --with=*)
            EXTRA_ELFS+=("${1#*=}")
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        --)
            shift
            break
            ;;
        -*)
            echo "[run-app] error: unknown option '$1'" >&2
            usage
            exit 2
            ;;
        *)
            break
            ;;
    esac
done

if [[ $# -lt 1 ]]; then
    usage
    exit 2
fi

SPEC="$1"
shift
APP_ARGS=("$@")

case "$ARCH" in
    aarch64)
        TARGET="aarch64-unknown-none"
        ;;
    riscv64)
        TARGET="riscv64gc-unknown-none-elf"
        ;;
    *)
        echo "[run-app] error: unsupported arch '$ARCH' (direct -kernel boot supports: aarch64, riscv64)" >&2
        exit 1
        ;;
esac

CARGO_PROFILE_ARGS=()
PROFILE_DIR="debug"
if [[ "$PROFILE" == "release" ]]; then
    CARGO_PROFILE_ARGS=(--release)
    PROFILE_DIR="release"
fi

find_tool() {
    local tool="$1"
    local sysroot host candidate
    sysroot="$(rustc --print sysroot 2>/dev/null || true)"
    host="$(rustc -vV 2>/dev/null | awk '/^host:/ {print $2}')"
    if [[ -n "$sysroot" && -n "$host" ]]; then
        candidate="$sysroot/lib/rustlib/$host/bin/$tool"
        if [[ -x "$candidate" ]]; then
            echo "$candidate"
            return 0
        fi
    fi
    for candidate in \
        "$(command -v "$tool" 2>/dev/null || true)" \
        "/opt/homebrew/opt/llvm/bin/$tool" \
        "/usr/local/opt/llvm/bin/$tool"; do
        if [[ -n "$candidate" && -x "$candidate" ]]; then
            echo "$candidate"
            return 0
        fi
    done
    return 1
}

CACHE_DIR="$ROOT_DIR/build/run-app"
mkdir -p "$CACHE_DIR"

TMP_DIR=""
KERNEL_TMP=""
INIT_TMP=""
cleanup_tmp() {
    if [[ -n "$TMP_DIR" ]]; then rm -rf "$TMP_DIR"; fi
    if [[ -n "$KERNEL_TMP" ]]; then rm -f "$KERNEL_TMP"; fi
    if [[ -n "$INIT_TMP" ]]; then rm -f "$INIT_TMP"; fi
}
trap cleanup_tmp EXIT

if [[ "$ARCH" == "aarch64" ]]; then
    KERNEL_IMAGE="$CACHE_DIR/direct-Image-aarch64"
    INIT_CACHE="$CACHE_DIR/init"
else
    KERNEL_IMAGE="$CACHE_DIR/direct-kernel-$ARCH"
    INIT_CACHE="$CACHE_DIR/init-$ARCH"
fi

# 1. Build or reuse cached direct-boot kernel + init.elf (atomic rename avoids concurrent corruption)
if [[ "$REBUILD_KERNEL" == "1" || ! -f "$KERNEL_IMAGE" || ! -f "$INIT_CACHE" ]]; then
    echo "[run-app] Building cached direct-boot kernel & init ($ARCH, $PROFILE_DIR)..." >&2
    cargo build \
        --manifest-path "$ROOT_DIR/Cargo.toml" \
        -p cairn-kernel \
        --features direct-boot \
        --target "$TARGET" \
        ${CARGO_PROFILE_ARGS[@]+"${CARGO_PROFILE_ARGS[@]}"} \
        --quiet

    RUSTFLAGS="-C relocation-model=pic -C force-frame-pointers=yes" cargo build \
        --manifest-path "$ROOT_DIR/Cargo.toml" \
        -p cairn-init \
        --target "$TARGET" \
        ${CARGO_PROFILE_ARGS[@]+"${CARGO_PROFILE_ARGS[@]}"} \
        --quiet

    BIN_DIR="$ROOT_DIR/target/$TARGET/$PROFILE_DIR"
    KERNEL_TMP="$(mktemp "$CACHE_DIR/.kernel-$ARCH.XXXXXX")"
    INIT_TMP="$(mktemp "$CACHE_DIR/.init-$ARCH.XXXXXX")"
    if [[ "$ARCH" == "aarch64" ]]; then
        OBJCOPY="$(find_tool llvm-objcopy || find_tool rust-objcopy)" || {
            echo "[run-app] error: llvm-objcopy / rust-objcopy not found (install rustup component llvm-tools)" >&2
            exit 1
        }
        "$OBJCOPY" -O binary "$BIN_DIR/cairn-kernel" "$KERNEL_TMP"
    else
        cp "$BIN_DIR/cairn-kernel" "$KERNEL_TMP"
    fi
    cp "$BIN_DIR/init" "$INIT_TMP"
    if STRIP_TOOL="$(find_tool llvm-strip || true)" && [[ -n "$STRIP_TOOL" ]]; then
        "$STRIP_TOOL" --strip-debug "$INIT_TMP" || true
    fi
    mv -f "$KERNEL_TMP" "$KERNEL_IMAGE"
    KERNEL_TMP=""
    mv -f "$INIT_TMP" "$INIT_CACHE"
    INIT_TMP=""
fi

# 2. Resolve <pkg_or_elf> and build ONLY that single crate (or accept prebuilt ELF directly)
APP_ELF=""
BIN_NAME=""

if [[ -f "$SPEC" ]]; then
    MAGIC="$(od -An -tx1 -N4 "$SPEC" | tr -d ' \n')"
    if [[ "$MAGIC" != "7f454c46" ]]; then
        echo "[run-app] error: '$SPEC' is not a valid ELF binary (magic=$MAGIC)" >&2
        exit 1
    fi
    APP_ELF="$SPEC"
    BIN_NAME="$(basename "$SPEC")"
    BIN_NAME="${BIN_NAME%.elf}"
    if [[ -z "$BIN_NAME" || "$BIN_NAME" == "init" || "$BIN_NAME" == "run.cmd" ]]; then
        BIN_NAME="app"
    fi
    echo "[run-app] Using prebuilt ELF: $APP_ELF (as '$BIN_NAME')" >&2
else
    RESOLVED="$(python3 - "$ROOT_DIR" "$SPEC" <<'PY'
import json, pathlib, subprocess, sys

root = pathlib.Path(sys.argv[1])
spec = sys.argv[2]

meta = json.loads(
    subprocess.check_output(
        ["cargo", "metadata", "--no-deps", "--format-version", "1", "--manifest-path", str(root / "Cargo.toml")],
        stderr=subprocess.DEVNULL,
    )
)

candidates = []
for pkg in meta.get("packages", []):
    bins = [t["name"] for t in pkg.get("targets", []) if "bin" in t.get("kind", [])]
    if not bins:
        continue
    pkg_name = pkg["name"]
    dir_name = pathlib.Path(pkg["manifest_path"]).parent.name
    if spec == pkg_name:
        candidates.append((0, pkg_name, bins[0]))
    elif spec in bins:
        candidates.append((1, pkg_name, spec))
    elif f"cairn-{spec}" == pkg_name:
        candidates.append((2, pkg_name, bins[0]))
    elif spec == dir_name:
        candidates.append((3, pkg_name, bins[0]))

if not candidates:
    sys.exit(1)

candidates.sort(key=lambda x: x[0])
_, pkg_name, bin_name = candidates[0]
print(f"{pkg_name}\t{bin_name}")
PY
    )" || {
        echo "[run-app] error: could not resolve '$SPEC' to a prebuilt ELF file or workspace binary crate" >&2
        exit 1
    }

    PKG_NAME="${RESOLVED%%$'\t'*}"
    BIN_NAME="${RESOLVED#*$'\t'}"

    echo "[run-app] Building $PKG_NAME ($BIN_NAME) for $TARGET ($PROFILE_DIR)..." >&2
    RUSTFLAGS="-C relocation-model=pic -C force-frame-pointers=yes" cargo build \
        --manifest-path "$ROOT_DIR/Cargo.toml" \
        -p "$PKG_NAME" \
        --target "$TARGET" \
        ${CARGO_PROFILE_ARGS[@]+"${CARGO_PROFILE_ARGS[@]}"} \
        --quiet

    APP_ELF="$ROOT_DIR/target/$TARGET/$PROFILE_DIR/$BIN_NAME"
    if [[ ! -f "$APP_ELF" ]]; then
        echo "[run-app] error: expected built binary at $APP_ELF" >&2
        exit 1
    fi
fi

# 3. Pack minimal flat ustar initrd in a per-invocation temp directory
TMP_DIR="$(mktemp -d "$CACHE_DIR/run-$ARCH.XXXXXX")"
STAGE_DIR="$TMP_DIR/stage"
BUNDLE_TAR="$TMP_DIR/bundle.tar"
mkdir -p "$STAGE_DIR"

cp "$INIT_CACHE" "$STAGE_DIR/init.elf"
cp "$APP_ELF" "$STAGE_DIR/$BIN_NAME"
TAR_FILES=(init.elf "$BIN_NAME" run.cmd)
if STRIP_TOOL="$(find_tool llvm-strip || true)" && [[ -n "$STRIP_TOOL" ]]; then
    "$STRIP_TOOL" --strip-debug "$STAGE_DIR/$BIN_NAME" || true
fi
for extra in ${EXTRA_ELFS[@]+"${EXTRA_ELFS[@]}"}; do
    if [[ ! -f "$extra" ]]; then
        echo "[run-app] error: --with file not found: $extra" >&2
        exit 1
    fi
    extra_base="$(basename "$extra")"
    extra_name="${extra_base%.elf}"
    cp "$extra" "$STAGE_DIR/$extra_name"
    if [[ -n "${STRIP_TOOL:-}" ]]; then
        "$STRIP_TOOL" --strip-debug "$STAGE_DIR/$extra_name" || true
    fi
    TAR_FILES+=("$extra_name")
done

{
    printf '%s\0' "$BIN_NAME"
    for arg in ${APP_ARGS[@]+"${APP_ARGS[@]}"}; do
        printf '%s\0' "$arg"
    done
} > "$STAGE_DIR/run.cmd"

COPYFILE_DISABLE=1 tar --format=ustar -cf "$BUNDLE_TAR" -C "$STAGE_DIR" "${TAR_FILES[@]}"

# 4. Boot QEMU via direct -kernel (Apple Silicon HVF on arm64 macOS, TCG fallback elsewhere)
HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
QEMU_CMD=()
ACCEL_LABEL="TCG"

case "$ARCH" in
    aarch64)
        if [[ "$HOST_OS" == "Darwin" && "$HOST_ARCH" == "arm64" && "${CAIRN_TCG:-0}" != "1" ]]; then
            ACCEL_LABEL="Apple Silicon HVF"
            QEMU_CMD=(
                qemu-system-aarch64
                -M virt,gic-version=3
                -accel hvf
                -cpu host
                -smp "$CAIRN_SMP"
                -m "$CAIRN_MEM"
                -display none
                -serial stdio
                -no-reboot
                -kernel "$KERNEL_IMAGE"
                -initrd "$BUNDLE_TAR"
                -append "bench"
            )
        else
            ACCEL_LABEL="QEMU TCG (SMMUv3)"
            QEMU_CMD=(
                qemu-system-aarch64
                -M virt,gic-version=3,iommu=smmuv3
                -accel tcg
                -cpu cortex-a72
                -smp "$CAIRN_SMP"
                -m "$CAIRN_MEM"
                -display none
                -serial stdio
                -no-reboot
                -kernel "$KERNEL_IMAGE"
                -initrd "$BUNDLE_TAR"
                -append "bench"
            )
        fi
        ;;
    riscv64)
        ACCEL_LABEL="QEMU TCG (RISC-V IOMMU)"
        QEMU_CMD=(
            qemu-system-riscv64
            -M virt
            -device riscv-iommu-pci,off=false
            -smp "$CAIRN_SMP"
            -m "$CAIRN_MEM"
            -display none
            -serial stdio
            -no-reboot
            -kernel "$KERNEL_IMAGE"
            -initrd "$BUNDLE_TAR"
            -append "bench"
        )
        ;;
esac

echo "[run-app] Running '$BIN_NAME' ($ARCH, $ACCEL_LABEL)..." >&2

if [[ "$CAIRN_TIMEOUT" =~ ^[0-9]+$ && "$CAIRN_TIMEOUT" -gt 0 ]]; then
    python3 - "$CAIRN_TIMEOUT" "${QEMU_CMD[@]}" <<'PY'
import subprocess, sys

timeout_s = int(sys.argv[1])
cmd = sys.argv[2:]
try:
    proc = subprocess.run(cmd, stdin=subprocess.DEVNULL, timeout=timeout_s)
    sys.exit(proc.returncode)
except subprocess.TimeoutExpired:
    print(f"\n[run-app] error: QEMU timed out after {timeout_s}s", file=sys.stderr)
    sys.exit(124)
PY
else
    set +e
    "${QEMU_CMD[@]}" </dev/null
    QEMU_RC=$?
    set -e
    exit "$QEMU_RC"
fi
