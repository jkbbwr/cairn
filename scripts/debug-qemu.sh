#!/usr/bin/env bash
# Launch Cairn OS in QEMU paused at reset with GDB stub on localhost:1234 (-s -S)
# and `kaslr: no` in debug limine.conf for deterministic kernel addresses.
#
# Writes a ready-to-use `build/debug.gdb` script and prints exact gdb & lldb attach commands.
#
# Usage:
#   scripts/debug-qemu.sh [aarch64|x86_64|riscv64]
#
# Environment variables:
#   CAIRN_DEBUG_MODE=shell  Boot cmdline: shell (default), test, or gui
#   CAIRN_SMP=2             vCPU count (default: 2)
#   CAIRN_MEM=512M          Guest RAM (default: 512M)
#   CAIRN_GDB_PORT=1234     GDB stub TCP port (default: 1234)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARCH="${1:-aarch64}"
BOOT_MODE="${CAIRN_DEBUG_MODE:-shell}"
CAIRN_SMP="${CAIRN_SMP:-2}"
CAIRN_MEM="${CAIRN_MEM:-512M}"
GDB_PORT="${CAIRN_GDB_PORT:-1234}"
LIMINE_DIR="$ROOT_DIR/build/limine"
LIMINE_BRANCH="v9.x-binary"

mkdir -p "$ROOT_DIR/build"

if [[ ! -d "$LIMINE_DIR" ]]; then
    echo "[cairn-debug] Fetching Limine ($LIMINE_BRANCH)..."
    git clone --depth=1 --branch="$LIMINE_BRANCH" https://github.com/limine-bootloader/limine.git "$LIMINE_DIR"
fi

find_edk2_fw() {
    local arch="$1"
    local names=()
    case "$arch" in
        aarch64)
            names=(edk2-aarch64-code.fd QEMU_EFI.fd AAVMF_CODE.fd)
            ;;
        x86_64)
            names=(edk2-x86_64-code.fd OVMF_CODE.fd OVMF_CODE_4M.fd OVMF.fd)
            ;;
        riscv64)
            names=(edk2-riscv-code.fd RISCV_VIRT_CODE.fd)
            ;;
        riscv64-vars)
            names=(edk2-riscv-vars.fd RISCV_VIRT_VARS.fd)
            ;;
    esac
    local dir name
    for dir in \
        "/opt/homebrew/share/qemu" \
        "/usr/local/share/qemu" \
        "/usr/share/qemu" \
        "/usr/share/OVMF" \
        "/usr/share/AAVMF" \
        "/usr/share/qemu-efi-aarch64"; do
        for name in "${names[@]}"; do
            if [[ -f "$dir/$name" ]]; then
                echo "$dir/$name"
                return 0
            fi
        done
    done
    echo "[cairn-debug] Error: EDK2 firmware for '$arch' not found in standard QEMU/OVMF/AAVMF paths" >&2
    return 1
}

TARGET=""
EFI_SRC=""
EFI_DST=""
EDK2_FW=""
GDB_ARCH=""
GDB_BIN_HINT=""

case "$ARCH" in
    aarch64)
        TARGET="aarch64-unknown-none"
        EFI_SRC="$LIMINE_DIR/BOOTAA64.EFI"
        EFI_DST="BOOTAA64.EFI"
        EDK2_FW="$(find_edk2_fw aarch64)"
        GDB_ARCH="aarch64"
        GDB_BIN_HINT="aarch64-elf-gdb"
        ;;
    x86_64)
        TARGET="x86_64-unknown-none"
        EFI_SRC="$LIMINE_DIR/BOOTX64.EFI"
        EFI_DST="BOOTX64.EFI"
        EDK2_FW="$(find_edk2_fw x86_64)"
        GDB_ARCH="i386:x86-64"
        GDB_BIN_HINT="x86_64-elf-gdb"
        ;;
    riscv64)
        TARGET="riscv64gc-unknown-none-elf"
        EFI_SRC="$LIMINE_DIR/BOOTRISCV64.EFI"
        EFI_DST="BOOTRISCV64.EFI"
        EDK2_FW="$(find_edk2_fw riscv64)"
        GDB_ARCH="riscv:rv64"
        GDB_BIN_HINT="riscv64-unknown-elf-gdb"
        ;;
    *)
        echo "Usage: $0 [aarch64|x86_64|riscv64]" >&2
        exit 1
        ;;
esac

echo "[cairn-debug] Building cairn-kernel + cairn-init ($TARGET)..."
RUSTFLAGS="-C relocation-model=pic" cargo build \
    --manifest-path "$ROOT_DIR/Cargo.toml" \
    -p cairn-kernel \
    -p cairn-init \
    --target "$TARGET"

BIN_DIR="$ROOT_DIR/target/$TARGET/debug"
KERNEL_ELF="$BIN_DIR/cairn-kernel"
INIT_ELF="$BIN_DIR/init"
INITRD_TAR="$ROOT_DIR/build/initrd-$ARCH.tar"
ESP_DIR="$ROOT_DIR/build/esp-debug-$ARCH"
EXT4_IMG="$ROOT_DIR/build/ext4-$ARCH.img"
STORE_IMG="$ROOT_DIR/build/store-$ARCH.img"
NVME_IMG="$ROOT_DIR/build/nvme-$ARCH.img"

# Reuse existing initrd-<arch>.tar if present; otherwise build core services for a clean debug boot.
if [[ ! -f "$INITRD_TAR" || "${CAIRN_REBUILD_INITRD:-0}" == "1" ]]; then
    echo "[cairn-debug] Building core initrd services for $ARCH..."
    RUSTFLAGS="-C relocation-model=pic" cargo build \
        --manifest-path "$ROOT_DIR/Cargo.toml" \
        -p cairn-broker-svc -p cairn-tty-svc -p cairn-blk-svc -p cairn-store-svc -p cairn-net-svc -p cairn-sh-bin \
        --target "$TARGET"

    INITRD_STAGE="$ROOT_DIR/build/initrd-debug-stage-$ARCH"
    rm -rf "$INITRD_STAGE" "$INITRD_TAR"
    mkdir -p "$INITRD_STAGE"
    cp "$ROOT_DIR/userspace/boot.tree" "$INITRD_STAGE/boot.tree"
    for b in broker-svc tty-svc blk-svc store-svc net-svc sh; do
        cp "$BIN_DIR/$b" "$INITRD_STAGE/$b"
    done
    COPYFILE_DISABLE=1 tar --format=ustar -cf "$INITRD_TAR" -C "$INITRD_STAGE" .
fi

rm -rf "$ESP_DIR"
mkdir -p "$ESP_DIR/EFI/BOOT" "$ESP_DIR/boot/limine"

if [[ ! -f "$EXT4_IMG" ]]; then
    dd if=/dev/zero of="$EXT4_IMG" bs=1048576 count=0 seek="${CAIRN_EXT4_MB:-512}" status=none
fi
if [[ ! -f "$STORE_IMG" ]]; then
    dd if=/dev/zero of="$STORE_IMG" bs=1048576 count=0 seek="${CAIRN_STORE_MB:-512}" status=none
fi
if [[ ! -f "$NVME_IMG" ]]; then
    dd if=/dev/zero of="$NVME_IMG" bs=1048576 count=0 seek="${CAIRN_NVME_MB:-128}" status=none
fi

cp "$EFI_SRC" "$ESP_DIR/EFI/BOOT/$EFI_DST"
cp "$KERNEL_ELF" "$ESP_DIR/boot/cairn-kernel.elf"
cp "$INIT_ELF" "$ESP_DIR/boot/init.elf"
cp "$INITRD_TAR" "$ESP_DIR/boot/initrd.tar"

# Disable KASLR in debug mode so kernel symbols match loaded addresses deterministically.
cat > "$ESP_DIR/boot/limine/limine.conf" <<EOF
timeout: 0
serial: yes

/Cairn (Debug, KASLR off)
    protocol: limine
    kaslr: no
    path: boot():/boot/cairn-kernel.elf
    module_path: boot():/boot/init.elf
    module_cmdline: ${BOOT_MODE}
    module_path: boot():/boot/initrd.tar
EOF

GDB_SCRIPT="$ROOT_DIR/build/debug.gdb"
cat > "$GDB_SCRIPT" <<EOF
# Auto-generated by scripts/debug-qemu.sh for arch=${ARCH} (KASLR disabled)
set pagination off
set confirm off
set architecture ${GDB_ARCH}

# Load full kernel DWARF symbols
file ${KERNEL_ELF}

# Connect to QEMU GDB stub
target remote localhost:${GDB_PORT}

# Useful breakpoints (uncomment or type at prompt):
#   hb kmain
#   hb cairn_kernel::domain::boot_root_supervisor
#   add-symbol-file ${INIT_ELF} <pie_load_base>
#
# Type 'c' (continue) to start booting Cairn OS.
EOF

GDB_ARGS=(-s -S)
if [[ "$GDB_PORT" != "1234" ]]; then
    GDB_ARGS=(-gdb "tcp::${GDB_PORT}" -S)
fi

QEMU_CMD=()
case "$ARCH" in
    aarch64)
        QEMU_CMD=(
            qemu-system-aarch64
            -M virt,gic-version=3,iommu=smmuv3
            -cpu cortex-a72
            -smp "$CAIRN_SMP"
            -m "$CAIRN_MEM"
            -display none
            -serial mon:stdio
            -no-reboot
            "${GDB_ARGS[@]}"
            -bios "$EDK2_FW"
            -drive "format=raw,file=fat:rw:$ESP_DIR,if=none,id=esp"
            -device virtio-blk-pci,drive=esp,disable-legacy=on,iommu_platform=on
            -drive "format=raw,file=$EXT4_IMG,if=none,id=ext4disk"
            -device virtio-blk-pci,drive=ext4disk,disable-legacy=on,iommu_platform=on
            -drive "format=raw,file=$STORE_IMG,if=none,id=storedisk"
            -device virtio-blk-pci,drive=storedisk,disable-legacy=on,iommu_platform=on
            -drive "format=raw,file=$NVME_IMG,if=none,id=nvmedisk"
            -device nvme,drive=nvmedisk,serial=cairn-nvme0
            -netdev user,id=net0
            -device virtio-net-pci,netdev=net0,disable-legacy=on,iommu_platform=on
        )
        ;;
    x86_64)
        QEMU_CMD=(
            qemu-system-x86_64
            -M q35
            -device intel-iommu,intremap=off
            -cpu qemu64,+fsgsbase
            -smp "$CAIRN_SMP"
            -m "$CAIRN_MEM"
            -display none
            -serial mon:stdio
            -no-reboot
            "${GDB_ARGS[@]}"
            -drive "if=pflash,format=raw,readonly=on,file=$EDK2_FW"
            -drive "format=raw,file=fat:rw:$ESP_DIR,if=none,id=esp"
            -device virtio-blk-pci,drive=esp,disable-legacy=on,iommu_platform=on
            -drive "format=raw,file=$EXT4_IMG,if=none,id=ext4disk"
            -device virtio-blk-pci,drive=ext4disk,disable-legacy=on,iommu_platform=on
            -drive "format=raw,file=$STORE_IMG,if=none,id=storedisk"
            -device virtio-blk-pci,drive=storedisk,disable-legacy=on,iommu_platform=on
            -drive "format=raw,file=$NVME_IMG,if=none,id=nvmedisk"
            -device nvme,drive=nvmedisk,serial=cairn-nvme0
            -netdev user,id=net0
            -device virtio-net-pci,netdev=net0,disable-legacy=on,iommu_platform=on
        )
        ;;
    riscv64)
        RISCV_VARS="$ROOT_DIR/build/edk2-riscv-vars-debug.fd"
        cp "$(find_edk2_fw riscv64-vars)" "$RISCV_VARS"
        QEMU_CMD=(
            qemu-system-riscv64
            -M virt
            -device riscv-iommu-pci,off=false
            -smp "$CAIRN_SMP"
            -m "$CAIRN_MEM"
            -display none
            -serial mon:stdio
            -no-reboot
            "${GDB_ARGS[@]}"
            -drive "if=pflash,format=raw,readonly=on,file=$EDK2_FW"
            -drive "if=pflash,format=raw,file=$RISCV_VARS"
            -drive "format=raw,file=fat:rw:$ESP_DIR,if=none,id=esp"
            -device virtio-blk-pci,drive=esp,disable-legacy=on,iommu_platform=on
            -drive "format=raw,file=$EXT4_IMG,if=none,id=ext4disk"
            -device virtio-blk-pci,drive=ext4disk,disable-legacy=on,iommu_platform=on
            -drive "format=raw,file=$STORE_IMG,if=none,id=storedisk"
            -device virtio-blk-pci,drive=storedisk,disable-legacy=on,iommu_platform=on
            -drive "format=raw,file=$NVME_IMG,if=none,id=nvmedisk"
            -device nvme,drive=nvmedisk,serial=cairn-nvme0
            -netdev user,id=net0
            -device virtio-net-pci,netdev=net0,disable-legacy=on,iommu_platform=on
        )
        ;;
esac

cat <<EOF

=====================================================================
  Cairn OS GDB Debug Session ($ARCH, kaslr: no, -smp $CAIRN_SMP, -m $CAIRN_MEM)
  QEMU is paused (-S) waiting for debugger on localhost:${GDB_PORT}
  Generated GDB script: build/debug.gdb
=====================================================================

Attach with GDB (in another terminal):
  gdb-multiarch -x build/debug.gdb
  # or: ${GDB_BIN_HINT} -x build/debug.gdb

Attach with LLDB (in another terminal):
  lldb -o "target create ${KERNEL_ELF}" -o "gdb-remote localhost:${GDB_PORT}"

Press Ctrl+A X in this terminal to quit QEMU.
EOF

exec "${QEMU_CMD[@]}"
