#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARCH="${1:-aarch64}"
LIMINE_DIR="$ROOT_DIR/build/limine"
LIMINE_BRANCH="v9.x-binary"

mkdir -p "$ROOT_DIR/build"

if [[ ! -d "$LIMINE_DIR" ]]; then
    echo "[cairn] Fetching Limine ($LIMINE_BRANCH)..."
    git clone --depth=1 --branch="$LIMINE_BRANCH" https://github.com/limine-bootloader/limine.git "$LIMINE_DIR"
fi

case "$ARCH" in
    aarch64)
        TARGET="aarch64-unknown-none"
        EFI_SRC="$LIMINE_DIR/BOOTAA64.EFI"
        EFI_DST="BOOTAA64.EFI"
        EDK2_FW="/opt/homebrew/share/qemu/edk2-aarch64-code.fd"
        ;;
    *)
        echo "Unsupported arch in M1: $ARCH (x86_64/riscv64 arrive in M2)" >&2
        exit 1
        ;;
esac

echo "[cairn] Building cairn-kernel, ping, and pong ($TARGET)..."
cargo build --manifest-path "$ROOT_DIR/Cargo.toml" -p cairn-kernel -p cairn-ping -p cairn-pong --target "$TARGET"

BIN_DIR="$ROOT_DIR/target/$TARGET/debug"
ESP_DIR="$ROOT_DIR/build/esp-$ARCH"
rm -rf "$ESP_DIR"
mkdir -p "$ESP_DIR/EFI/BOOT" "$ESP_DIR/boot/limine"

cp "$EFI_SRC" "$ESP_DIR/EFI/BOOT/$EFI_DST"
cp "$BIN_DIR/cairn-kernel" "$ESP_DIR/boot/cairn-kernel.elf"
cp "$BIN_DIR/ping" "$ESP_DIR/boot/ping.elf"
cp "$BIN_DIR/pong" "$ESP_DIR/boot/pong.elf"

cat > "$ESP_DIR/boot/limine/limine.conf" <<'EOF'
timeout: 0
serial: yes

/Cairn
    protocol: limine
    path: boot():/boot/cairn-kernel.elf
    module_path: boot():/boot/ping.elf
    module_path: boot():/boot/pong.elf
EOF

echo "[cairn] Booting QEMU ($ARCH + GICv3 + SMMUv3)..."
exec qemu-system-aarch64 \
    -M virt,gic-version=3,iommu=smmuv3 \
    -cpu cortex-a72 \
    -m 256M \
    -nographic \
    -serial mon:stdio \
    -bios "$EDK2_FW" \
    -drive "format=raw,file=fat:rw:$ESP_DIR,if=none,id=esp" \
    -device virtio-blk-pci,drive=esp
