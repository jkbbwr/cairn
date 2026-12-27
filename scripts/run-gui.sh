#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CAIRN_LOG_TAG="cairn-gui"
CAIRN_PROFILE="${CAIRN_PROFILE:-cairn-slim}"
CAIRN_STORE_MB="${CAIRN_STORE_MB:-32}"
CAIRN_SMP="${CAIRN_SMP:-6}"
CAIRN_MEM="${CAIRN_MEM:-4G}"

# shellcheck source=scripts/lib-common.sh
source "$ROOT_DIR/scripts/lib-common.sh"

cairn_parse_run_args "$0" "$@"
cairn_resolve_profile
cairn_ensure_limine "$CAIRN_LOG_TAG"
cairn_resolve_arch "$ARCH"

BIN_DIR="$ROOT_DIR/target/$TARGET/$PROFILE_DIR"
ESP_DIR="$ROOT_DIR/build/esp-gui-$ARCH"
EXT4_IMG="$ROOT_DIR/build/ext4-$ARCH.img"
STORE_IMG="$ROOT_DIR/build/store-$ARCH.img"
NVME_IMG="$ROOT_DIR/build/nvme-$ARCH.img"
SEED_BIN="$ROOT_DIR/tools/cairn-store-seed/target/release/cairn-store-seed"

cairn_ensure_sparse_disks "$EXT4_IMG" "$NVME_IMG"

if [[ "$CAIRN_NO_BUILD" == "1" ]]; then
    if [[ ! -f "$STORE_IMG" ]]; then
        echo "[$CAIRN_LOG_TAG] Error: missing $STORE_IMG (run without --no-build once to seed it)" >&2
        exit 1
    fi
else
    cairn_ensure_store_seed_bin "$CAIRN_LOG_TAG"

    NEED_SEED=0
    if cairn_needs_store_seed "$STORE_IMG" "$SEED_BIN" "$CAIRN_RESEED"; then
        NEED_SEED=1
    fi

    if [[ "$NEED_SEED" == "1" ]]; then
        echo "[$CAIRN_LOG_TAG] Building Stage-1 kernel + GUI core services for arch=$ARCH ($TARGET, profile=$CAIRN_PROFILE)..."
    else
        echo "[$CAIRN_LOG_TAG] Stage-1 fast build for arch=$ARCH ($TARGET, profile=$CAIRN_PROFILE; reusing store-$ARCH.img)..."
    fi

    RUSTFLAGS="-C relocation-model=pic" cargo build \
        --manifest-path "$ROOT_DIR/Cargo.toml" \
        ${CARGO_PROFILE_ARGS[@]+"${CARGO_PROFILE_ARGS[@]}"} \
        -p cairn-kernel -p cairn-init -p cairn-broker-svc -p cairn-blk-svc \
        -p cairn-store-svc -p cairn-fs-svc -p cairn-tty-svc \
        -p cairn-fb-svc -p cairn-term -p cairn-clock \
        --target "$TARGET"

    if [[ "$NEED_SEED" == "1" ]]; then
        cairn_build_and_seed_stage2 "$ARCH" "$TARGET" "$BIN_DIR" "$STORE_IMG" "$SEED_BIN" "$CAIRN_STORE_NEEDS_FORMAT"
    fi
fi

cairn_stage_esp gui "$ARCH" "$BIN_DIR" "$ESP_DIR" gui \
    broker-svc blk-svc store-svc fs-svc tty-svc fb-svc term clock

INITRD_BYTES="$(wc -c < "$ESP_DIR/boot/initrd.tar" | tr -d ' ')"
INITRD_MIB="$(awk -v b="$INITRD_BYTES" 'BEGIN { printf "%.2f MiB", b / 1048576 }')"
STORE_IMG_BYTES="$(wc -c < "$STORE_IMG" | tr -d ' ')"
STORE_IMG_MIB="$(awk -v b="$STORE_IMG_BYTES" 'BEGIN { printf "%.2f MiB", b / 1048576 }')"
if [[ -x "$SEED_BIN" ]]; then
    STORE_OBJ_COUNT="$("$SEED_BIN" list "$STORE_IMG" 2>/dev/null | awk '/^Total:/ { print $2 }')"
else
    STORE_OBJ_COUNT="?"
fi

cairn_build_qemu_base_cmd "$ARCH" "$ESP_DIR" "$EXT4_IMG" "$STORE_IMG" "$NVME_IMG" gui

echo ""
echo "============================================================"
echo "  Cairn OS Graphical Mode ($ARCH, -smp $CAIRN_SMP, -m $CAIRN_MEM, display=$DISPLAY_BACKEND)"
echo "  VirtIO-GPU + VirtIO-Keyboard + VirtIO-Tablet ($ACCEL_LABEL)"
echo "  Two-Stage Boot ($CAIRN_PROFILE): Stage-1 initrd.tar = $INITRD_MIB ($INITRD_BYTES B) | Stage-2 store-$ARCH.img = ${STORE_OBJ_COUNT:-?} objects ($STORE_IMG_MIB)"
if [[ -n "${CAIRN_HOST_SHARE_DIR:-}" ]]; then
    echo "  Host share: $CAIRN_HOST_SHARE_DIR -> /host (VirtIO-9P)"
fi
echo "  Tip: Ctrl+A X exits QEMU, Esc/Ctrl+D in GUI drops to serial cairn-sh (pass --reseed to refresh Stage-2 bins)"
echo "============================================================"
echo ""

cairn_run_qemu
