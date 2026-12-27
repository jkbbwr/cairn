#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
ARCH="aarch64"
CAIRN_RESEED="${CAIRN_RESEED:-0}"
CAIRN_PROFILE="${CAIRN_PROFILE:-cairn-slim}"
CAIRN_STORE_MB="${CAIRN_STORE_MB:-32}"
CAIRN_SMP="${CAIRN_SMP:-6}"
CAIRN_MEM="${CAIRN_MEM:-4G}"
LIMINE_DIR="$ROOT_DIR/build/limine"
LIMINE_BRANCH="v9.x-binary"

for arg in "$@"; do
    case "$arg" in
        --reseed)
            CAIRN_RESEED=1
            ;;
        aarch64|x86_64|riscv64)
            ARCH="$arg"
            ;;
        -h|--help)
            echo "Usage: $0 [aarch64|x86_64|riscv64] [--reseed]"
            exit 0
            ;;
        *)
            echo "Usage: $0 [aarch64|x86_64|riscv64] [--reseed]" >&2
            exit 1
            ;;
    esac
done

CARGO_PROFILE_ARGS=()
PROFILE_DIR="$CAIRN_PROFILE"
case "$CAIRN_PROFILE" in
    debug|dev)
        PROFILE_DIR="debug"
        ;;
    release)
        CARGO_PROFILE_ARGS=(--release)
        PROFILE_DIR="release"
        ;;
    *)
        CARGO_PROFILE_ARGS=(--profile "$CAIRN_PROFILE")
        ;;
esac

mkdir -p "$ROOT_DIR/build"

if [[ ! -d "$LIMINE_DIR" ]]; then
    echo "[cairn-sh] Fetching Limine ($LIMINE_BRANCH)..."
    git clone --depth=1 --branch="$LIMINE_BRANCH" https://github.com/limine-bootloader/limine.git "$LIMINE_DIR"
fi

find_llvm_strip() {
    local sysroot host candidate
    sysroot="$(rustc --print sysroot 2>/dev/null || true)"
    host="$(rustc -vV 2>/dev/null | awk '/^host:/ {print $2}')"
    if [[ -n "$sysroot" && -n "$host" ]]; then
        candidate="$sysroot/lib/rustlib/$host/bin/llvm-strip"
        if [[ -x "$candidate" ]]; then
            echo "$candidate"
            return 0
        fi
    fi
    for candidate in \
        "$(command -v llvm-strip 2>/dev/null || true)" \
        "/opt/homebrew/opt/llvm/bin/llvm-strip" \
        "/usr/local/opt/llvm/bin/llvm-strip" \
        "$(xcrun -f llvm-strip 2>/dev/null || true)" \
        "$(command -v rust-objcopy 2>/dev/null || true)"; do
        if [[ -n "$candidate" && -x "$candidate" ]]; then
            echo "$candidate"
            return 0
        fi
    done
    return 1
}

strip_initrd_debug() {
    local stage_dir="$1"
    local strip_tool f magic
    if ! strip_tool="$(find_llvm_strip)"; then
        echo "[cairn-sh] Warning: llvm-strip not found; leaving .debug_* sections in initrd ELFs" >&2
        return 0
    fi
    for f in "$stage_dir"/*; do
        [[ -f "$f" ]] || continue
        magic="$(od -An -tx1 -N4 "$f" | tr -d ' \n')"
        if [[ "$magic" == "7f454c46" ]]; then
            # Strip DWARF .debug_* sections only, preserving .symtab/.strtab and .rodata.cairn.abi.
            "$strip_tool" --strip-debug "$f"
        fi
    done
}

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
    echo "[cairn-sh] Error: EDK2 firmware for '$arch' not found in standard QEMU/OVMF/AAVMF paths" >&2
    return 1
}

TARGET=""
EFI_SRC=""
EFI_DST=""
EDK2_FW=""

case "$ARCH" in
    aarch64)
        TARGET="aarch64-unknown-none"
        EFI_SRC="$LIMINE_DIR/BOOTAA64.EFI"
        EFI_DST="BOOTAA64.EFI"
        EDK2_FW="$(find_edk2_fw aarch64)"
        ;;
    x86_64)
        TARGET="x86_64-unknown-none"
        EFI_SRC="$LIMINE_DIR/BOOTX64.EFI"
        EFI_DST="BOOTX64.EFI"
        EDK2_FW="$(find_edk2_fw x86_64)"
        ;;
    riscv64)
        TARGET="riscv64gc-unknown-none-elf"
        EFI_SRC="$LIMINE_DIR/BOOTRISCV64.EFI"
        EFI_DST="BOOTRISCV64.EFI"
        EDK2_FW="$(find_edk2_fw riscv64)"
        ;;
    *)
        echo "Usage: $0 [aarch64|x86_64|riscv64]" >&2
        exit 1
        ;;
esac

echo "[cairn-sh] Building kernel + userspace for arch=$ARCH ($TARGET, profile=$CAIRN_PROFILE)..."
RUSTFLAGS="-C relocation-model=pic" cargo build --manifest-path "$ROOT_DIR/Cargo.toml" "${CARGO_PROFILE_ARGS[@]}" -p cairn-kernel -p cairn-init -p cairn-blk-svc -p cairn-fs-svc -p cairn-tty-svc -p cairn-net-svc -p cairn-broker-svc -p cairn-dmesg -p cairn-top -p cairn-lspci -p cairn-edit -p cairn-httpd -p cairn-sshd -p cairn-sh-bin -p cairn-stone -p cairn-store-svc -p cairn-vault-svc -p cairn-pty-svc -p cairn-usb-svc -p cairn-hid-svc -p cairn-fb-svc -p cairn-time-svc -p cairn-log-svc -p cairn-session-svc -p cairn-crash-svc -p cairn-dns-svc -p cairn-dev-svc -p cairn-ssh-bin -p cairn-curl -p cairn-nc -p cairn-dig -p cairn-tar -p cairn-hexdump -p cairn-term -p cairn-linux-emu -p cairn-bench --target "$TARGET"
"$ROOT_DIR/scripts/build-sdk-examples.sh" "$ARCH"
"$ROOT_DIR/scripts/build-micropython.sh" "$ARCH"
"$ROOT_DIR/scripts/build-linux-guest.sh" "$ARCH"

echo "[cairn-sh] Building host cairn-store-seed CLI..."
cargo build --quiet --release --manifest-path "$ROOT_DIR/tools/cairn-store-seed/Cargo.toml"
SEED_BIN="$ROOT_DIR/tools/cairn-store-seed/target/release/cairn-store-seed"

BIN_DIR="$ROOT_DIR/target/$TARGET/$PROFILE_DIR"
INITRD_STAGE="$ROOT_DIR/build/initrd-stage-$ARCH"
STAGE2_STAGE="$ROOT_DIR/build/stage2-stage-$ARCH"
INITRD_TAR="$ROOT_DIR/build/initrd-$ARCH.tar"
ESP_DIR="$ROOT_DIR/build/esp-shell-$ARCH"
EXT4_IMG="$ROOT_DIR/build/ext4-$ARCH.img"
STORE_IMG="$ROOT_DIR/build/store-$ARCH.img"
NVME_IMG="$ROOT_DIR/build/nvme-$ARCH.img"

rm -rf "$INITRD_STAGE" "$STAGE2_STAGE" "$INITRD_TAR" "$ESP_DIR"
mkdir -p "$INITRD_STAGE" "$STAGE2_STAGE" "$ESP_DIR/EFI/BOOT" "$ESP_DIR/boot/limine"

# Create persistent sparse disks only if absent so /ext4 and NVMe survive reboots.
if [[ ! -f "$EXT4_IMG" ]]; then
    dd if=/dev/zero of="$EXT4_IMG" bs=1048576 count=0 seek=64 status=none
fi
if [[ ! -f "$NVME_IMG" ]]; then
    dd if=/dev/zero of="$NVME_IMG" bs=1048576 count=0 seek=16 status=none
fi

# Stage-1 minimal bootstrap initrd.tar (just enough to bring up blk-svc + store-svc + fs-svc + tty-svc).
cp "$ROOT_DIR/userspace/boot.tree" "$INITRD_STAGE/boot.tree"
cp "$BIN_DIR/broker-svc" "$INITRD_STAGE/broker-svc"
cp "$BIN_DIR/blk-svc" "$INITRD_STAGE/blk-svc"
cp "$BIN_DIR/store-svc" "$INITRD_STAGE/store-svc"
cp "$BIN_DIR/fs-svc" "$INITRD_STAGE/fs-svc"
cp "$BIN_DIR/tty-svc" "$INITRD_STAGE/tty-svc"
strip_initrd_debug "$INITRD_STAGE"
COPYFILE_DISABLE=1 tar --format=ustar -cf "$INITRD_TAR" -C "$INITRD_STAGE" .

# Stage-2 services & CLI tools packed into persistent CairnStore (store-$ARCH.img).
for prog in \
    net-svc vault-svc pty-svc usb-svc hid-svc time-svc log-svc session-svc \
    crash-svc dns-svc dev-svc httpd sshd ssh curl nc dig tar hexdump sh \
    edit top dmesg lspci stone bench term fb-svc linux-emu; do
    cp "$BIN_DIR/$prog" "$STAGE2_STAGE/$prog"
done
cp "$ROOT_DIR/build/sdk-bins-$ARCH/hello-c.elf" "$STAGE2_STAGE/hello-c"
cp "$ROOT_DIR/build/sdk-bins-$ARCH/hello-cpp.elf" "$STAGE2_STAGE/hello-cpp"
cp "$ROOT_DIR/build/sdk-bins-$ARCH/hello-zig.elf" "$STAGE2_STAGE/hello-zig"
cp "$ROOT_DIR/build/sdk-bins-$ARCH/python.elf" "$STAGE2_STAGE/python"
cp "$ROOT_DIR/build/linux-guest-$ARCH/hello-linux.elf" "$STAGE2_STAGE/hello-linux"
strip_initrd_debug "$STAGE2_STAGE"

if [[ ! -f "$STORE_IMG" ]]; then
    echo "[cairn-sh] Formatting & seeding Stage-2 CairnStore ($STORE_IMG, ${CAIRN_STORE_MB} MiB)..."
    "$SEED_BIN" pack "$STORE_IMG" --size-mb "$CAIRN_STORE_MB" --format "$STAGE2_STAGE"
elif [[ "$CAIRN_RESEED" == "1" ]]; then
    echo "[cairn-sh] Reseeding Stage-2 binaries into $STORE_IMG..."
    "$SEED_BIN" pack "$STORE_IMG" --size-mb "$CAIRN_STORE_MB" "$STAGE2_STAGE"
elif ! "$SEED_BIN" list "$STORE_IMG" >/dev/null 2>&1; then
    echo "[cairn-sh] Existing $STORE_IMG is unformatted; formatting & seeding (${CAIRN_STORE_MB} MiB)..."
    "$SEED_BIN" pack "$STORE_IMG" --size-mb "$CAIRN_STORE_MB" --format "$STAGE2_STAGE"
fi

INITRD_BYTES="$(wc -c < "$INITRD_TAR" | tr -d ' ')"
INITRD_MIB="$(awk -v b="$INITRD_BYTES" 'BEGIN { printf "%.2f MiB", b / 1048576 }')"
STORE_OBJ_COUNT="$("$SEED_BIN" list "$STORE_IMG" | awk '/^Total:/ { print $2 }')"
STORE_IMG_BYTES="$(wc -c < "$STORE_IMG" | tr -d ' ')"
STORE_IMG_MIB="$(awk -v b="$STORE_IMG_BYTES" 'BEGIN { printf "%.2f MiB", b / 1048576 }')"

cp "$EFI_SRC" "$ESP_DIR/EFI/BOOT/$EFI_DST"
cp "$BIN_DIR/cairn-kernel" "$ESP_DIR/boot/cairn-kernel.elf"
cp "$BIN_DIR/init" "$ESP_DIR/boot/init.elf"
cp "$INITRD_TAR" "$ESP_DIR/boot/initrd.tar"

cat > "$ESP_DIR/boot/limine/limine.conf" <<'EOF'
timeout: 0
serial: yes

/Cairn
    protocol: limine
    kaslr: yes
    path: boot():/boot/cairn-kernel.elf
    module_path: boot():/boot/init.elf
    module_cmdline: shell
    module_path: boot():/boot/initrd.tar
EOF

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"
USE_HVF=0
if [[ "$ARCH" == "aarch64" && "$HOST_OS" == "Darwin" && "$HOST_ARCH" == "arm64" && "${CAIRN_TCG:-0}" != "1" ]]; then
    USE_HVF=1
fi

ACCEL_LABEL="native IOMMU"
QEMU_CMD=()
case "$ARCH" in
    aarch64)
        if [[ "$USE_HVF" == "1" ]]; then
            ACCEL_LABEL="Apple Silicon HVF (-accel hvf -cpu host)"
            QEMU_CMD=(
                qemu-system-aarch64
                -M virt,gic-version=3
                -accel hvf
                -cpu host
                -smp "$CAIRN_SMP"
                -m "$CAIRN_MEM"
                -display none
                -serial mon:stdio
                -bios "$EDK2_FW"
                -drive "format=raw,file=fat:rw:$ESP_DIR,if=none,id=esp"
                -device virtio-blk-pci,drive=esp,disable-legacy=on
                -drive "format=raw,file=$EXT4_IMG,if=none,id=ext4disk"
                -device virtio-blk-pci,drive=ext4disk,disable-legacy=on
                -drive "format=raw,file=$STORE_IMG,if=none,id=storedisk"
                -device virtio-blk-pci,drive=storedisk,disable-legacy=on
                -drive "format=raw,file=$NVME_IMG,if=none,id=nvmedisk"
                -device nvme,drive=nvmedisk,serial=cairn-nvme0
                -netdev user,id=net0
                -device virtio-net-pci,netdev=net0,disable-legacy=on
                -device virtio-rng-pci,disable-legacy=on
                -device qemu-xhci,id=xhci
                -device usb-kbd,bus=xhci.0
                -device usb-tablet,bus=xhci.0
            )
        else
            QEMU_CMD=(
                qemu-system-aarch64
                -M virt,gic-version=3,iommu=smmuv3
                -cpu cortex-a72
                -smp "$CAIRN_SMP"
                -m "$CAIRN_MEM"
                -display none
                -serial mon:stdio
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
                -device virtio-rng-pci,disable-legacy=on,iommu_platform=on
                -device qemu-xhci,id=xhci
                -device usb-kbd,bus=xhci.0
                -device usb-tablet,bus=xhci.0
            )
        fi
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
            -device virtio-rng-pci,disable-legacy=on,iommu_platform=on
            -device qemu-xhci,id=xhci
            -device usb-kbd,bus=xhci.0
            -device usb-tablet,bus=xhci.0
        )
        ;;
    riscv64)
        RISCV_VARS="$ROOT_DIR/build/edk2-riscv-vars-shell.fd"
        cp "$(find_edk2_fw riscv64-vars)" "$RISCV_VARS"
        QEMU_CMD=(
            qemu-system-riscv64
            -M virt
            -device riscv-iommu-pci,off=false
            -smp "$CAIRN_SMP"
            -m "$CAIRN_MEM"
            -display none
            -serial mon:stdio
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
            -device virtio-rng-pci,disable-legacy=on,iommu_platform=on
            -device qemu-xhci,id=xhci
            -device usb-kbd,bus=xhci.0
            -device usb-tablet,bus=xhci.0
        )
        ;;
esac

if [[ -n "${CAIRN_HOST_SHARE_DIR:-}" ]]; then
    QEMU_CMD+=(
        -virtfs "local,path=$CAIRN_HOST_SHARE_DIR,mount_tag=host,security_model=none"
    )
fi

echo ""
echo "============================================================"
echo "  Cairn OS Interactive Shell ($ARCH, -smp $CAIRN_SMP, -m $CAIRN_MEM, $ACCEL_LABEL)"
echo "  Two-Stage Boot ($CAIRN_PROFILE): Stage-1 initrd.tar = $INITRD_MIB ($INITRD_BYTES B) | Stage-2 store-$ARCH.img = $STORE_OBJ_COUNT objects ($STORE_IMG_MIB)"
if [[ -n "${CAIRN_HOST_SHARE_DIR:-}" ]]; then
    echo "  Host share: $CAIRN_HOST_SHARE_DIR -> /host (VirtIO-9P)"
fi
echo "  Tip: Ctrl+A X exits QEMU, or type 'reboot' / 'shutdown' in cairn-sh (pass --reseed to refresh Stage-2 bins)"
echo "============================================================"
echo ""

if [[ -t 0 ]]; then
    OLD_STTY="$(stty -g)"
    trap 'stty "$OLD_STTY" 2>/dev/null || stty sane' EXIT
    stty raw -echo
fi

"${QEMU_CMD[@]}"
