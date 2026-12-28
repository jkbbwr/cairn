#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:-all}"
CAIRN_PROFILE="${CAIRN_PROFILE:-cairn-slim}"
LIMINE_DIR="$ROOT_DIR/build/limine"
LIMINE_BRANCH="v9.x-binary"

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
    echo "[cairn] Fetching Limine ($LIMINE_BRANCH)..."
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
        echo "[cairn-test] Warning: llvm-strip not found; leaving .debug_* sections in initrd ELFs" >&2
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

run_arch() {
    local ARCH="$1"
    local TARGET EFI_SRC EFI_DST EDK2_FW

    case "$ARCH" in
        aarch64)
            TARGET="aarch64-unknown-none"
            EFI_SRC="$LIMINE_DIR/BOOTAA64.EFI"
            EFI_DST="BOOTAA64.EFI"
            EDK2_FW="/opt/homebrew/share/qemu/edk2-aarch64-code.fd"
            ;;
        x86_64)
            TARGET="x86_64-unknown-none"
            EFI_SRC="$LIMINE_DIR/BOOTX64.EFI"
            EFI_DST="BOOTX64.EFI"
            EDK2_FW="/opt/homebrew/share/qemu/edk2-x86_64-code.fd"
            ;;
        riscv64)
            TARGET="riscv64gc-unknown-none-elf"
            EFI_SRC="$LIMINE_DIR/BOOTRISCV64.EFI"
            EFI_DST="BOOTRISCV64.EFI"
            EDK2_FW="/opt/homebrew/share/qemu/edk2-riscv-code.fd"
            ;;
        *)
            echo "Unsupported arch: $ARCH" >&2
            exit 1
            ;;
    esac

    echo ""
    echo "============================================================"
    echo "[cairn-test] Building & testing arch=$ARCH ($TARGET, profile=$CAIRN_PROFILE)"
    echo "============================================================"

    RUSTFLAGS="-C relocation-model=pic" cargo build --manifest-path "$ROOT_DIR/Cargo.toml" "${CARGO_PROFILE_ARGS[@]}" -p cairn-kernel -p cairn-init -p cairn-ping -p cairn-pong -p cairn-fault-probe -p cairn-virtio-blk -p cairn-blk-svc -p cairn-fs-svc -p cairn-tty-svc -p cairn-net-svc -p cairn-smp-probe -p cairn-broker-svc -p cairn-dmesg -p cairn-top -p cairn-lspci -p cairn-edit -p cairn-httpd -p cairn-sshd -p cairn-sh-bin -p cairn-stone -p cairn-store-svc -p cairn-vault-svc -p cairn-pty-svc -p cairn-usb-svc -p cairn-hid-svc -p cairn-fb-svc -p cairn-audio-svc -p cairn-play -p cairn-time-svc -p cairn-log-svc -p cairn-session-svc -p cairn-crash-svc -p cairn-dns-svc -p cairn-dev-svc -p cairn-ssh-bin -p cairn-curl -p cairn-nc -p cairn-dig -p cairn-tar -p cairn-hexdump -p cairn-term -p cairn-linux-emu -p cairn-bench --target "$TARGET"
    "$ROOT_DIR/scripts/build-sdk-examples.sh" "$ARCH"
    "$ROOT_DIR/scripts/build-micropython.sh" "$ARCH"
    "$ROOT_DIR/scripts/build-linux-guest.sh" "$ARCH"
    "$ROOT_DIR/scripts/build-stone-repo.sh" "$ARCH"

    local BIN_DIR="$ROOT_DIR/target/$TARGET/$PROFILE_DIR"
    local INITRD_STAGE="$ROOT_DIR/build/initrd-stage-$ARCH"
    local INITRD_TAR="$ROOT_DIR/build/initrd-$ARCH.tar"
    local ESP_DIR="$ROOT_DIR/build/esp-$ARCH"
    local EXT4_IMG="$ROOT_DIR/build/test-ext4-$ARCH.img"
    local STORE_IMG="$ROOT_DIR/build/test-store-$ARCH.img"
    local NVME_IMG="$ROOT_DIR/build/test-nvme-$ARCH.img"
    local LOG_FILE="$ROOT_DIR/build/test-$ARCH.log"

    rm -rf "$INITRD_STAGE" "$INITRD_TAR" "$ESP_DIR"
    mkdir -p "$INITRD_STAGE" "$ESP_DIR/EFI/BOOT" "$ESP_DIR/boot/limine"

    # Fresh zeroed raw disks for deterministic ext4, cairn-store (16 MiB for live stone installs), and NVMe 1.4 CI tests.
    dd if=/dev/zero of="$EXT4_IMG" bs=1048576 count=4 status=none
    dd if=/dev/zero of="$STORE_IMG" bs=1048576 count=16 status=none
    dd if=/dev/zero of="$NVME_IMG" bs=1048576 count=2 status=none

    cp "$ROOT_DIR/userspace/boot.tree" "$INITRD_STAGE/boot.tree"
    local SEED_BIN="$ROOT_DIR/tools/cairn-store-seed/target/release/cairn-store-seed"
    if [[ ! -x "$SEED_BIN" || "$ROOT_DIR/tools/cairn-store-seed/src/main.rs" -nt "$SEED_BIN" ]]; then
        cargo build --quiet --release --manifest-path "$ROOT_DIR/tools/cairn-store-seed/Cargo.toml"
    fi
    "$SEED_BIN" emit-caps --workspace "$ROOT_DIR" "$INITRD_STAGE/caps.conf" >/dev/null
    cp "$BIN_DIR/ping" "$INITRD_STAGE/ping"
    cp "$BIN_DIR/pong" "$INITRD_STAGE/pong"
    cp "$BIN_DIR/fault-probe" "$INITRD_STAGE/fault-probe"
    cp "$BIN_DIR/virtio-blk" "$INITRD_STAGE/virtio-blk"
    cp "$BIN_DIR/blk-svc" "$INITRD_STAGE/blk-svc"
    cp "$BIN_DIR/fs-svc" "$INITRD_STAGE/fs-svc"
    cp "$BIN_DIR/tty-svc" "$INITRD_STAGE/tty-svc"
    cp "$BIN_DIR/net-svc" "$INITRD_STAGE/net-svc"
    cp "$BIN_DIR/smp-probe" "$INITRD_STAGE/smp-probe"
    cp "$BIN_DIR/broker-svc" "$INITRD_STAGE/broker-svc"
    cp "$BIN_DIR/dmesg" "$INITRD_STAGE/dmesg"
    cp "$BIN_DIR/top" "$INITRD_STAGE/top"
    cp "$BIN_DIR/lspci" "$INITRD_STAGE/lspci"
    cp "$BIN_DIR/edit" "$INITRD_STAGE/edit"
    cp "$BIN_DIR/httpd" "$INITRD_STAGE/httpd"
    cp "$BIN_DIR/sshd" "$INITRD_STAGE/sshd"
    cp "$BIN_DIR/sh" "$INITRD_STAGE/sh"
    cp "$BIN_DIR/stone" "$INITRD_STAGE/stone"
    cp "$BIN_DIR/store-svc" "$INITRD_STAGE/store-svc"
    cp "$BIN_DIR/vault-svc" "$INITRD_STAGE/vault-svc"
    cp "$BIN_DIR/pty-svc" "$INITRD_STAGE/pty-svc"
    cp "$BIN_DIR/usb-svc" "$INITRD_STAGE/usb-svc"
    cp "$BIN_DIR/hid-svc" "$INITRD_STAGE/hid-svc"
    cp "$BIN_DIR/fb-svc" "$INITRD_STAGE/fb-svc"
    cp "$BIN_DIR/audio-svc" "$INITRD_STAGE/audio-svc"
    cp "$BIN_DIR/play" "$INITRD_STAGE/play"
    cp "$BIN_DIR/time-svc" "$INITRD_STAGE/time-svc"
    cp "$BIN_DIR/log-svc" "$INITRD_STAGE/log-svc"
    cp "$BIN_DIR/session-svc" "$INITRD_STAGE/session-svc"
    cp "$BIN_DIR/crash-svc" "$INITRD_STAGE/crash-svc"
    cp "$BIN_DIR/dns-svc" "$INITRD_STAGE/dns-svc"
    cp "$BIN_DIR/dev-svc" "$INITRD_STAGE/dev-svc"
    cp "$BIN_DIR/ssh" "$INITRD_STAGE/ssh"
    cp "$BIN_DIR/curl" "$INITRD_STAGE/curl"
    cp "$BIN_DIR/nc" "$INITRD_STAGE/nc"
    cp "$BIN_DIR/dig" "$INITRD_STAGE/dig"
    cp "$BIN_DIR/tar" "$INITRD_STAGE/tar"
    cp "$BIN_DIR/hexdump" "$INITRD_STAGE/hexdump"
    cp "$BIN_DIR/term" "$INITRD_STAGE/term"
    cp "$BIN_DIR/linux-emu" "$INITRD_STAGE/linux-emu"
    cp "$BIN_DIR/bench" "$INITRD_STAGE/bench"
    cp "$ROOT_DIR/build/sdk-bins-$ARCH/hello-c.elf" "$INITRD_STAGE/hello-c"
    cp "$ROOT_DIR/build/sdk-bins-$ARCH/hello-cpp.elf" "$INITRD_STAGE/hello-cpp"
    cp "$ROOT_DIR/build/sdk-bins-$ARCH/hello-zig.elf" "$INITRD_STAGE/hello-zig"
    cp "$ROOT_DIR/build/sdk-bins-$ARCH/python.elf" "$INITRD_STAGE/python"
    cp "$ROOT_DIR/build/linux-guest-$ARCH/hello-linux.elf" "$INITRD_STAGE/hello-linux"

    # Stage signed .stone repository artifacts (no bare sqlite3/qjs/git/tcc/trace ELFs in initrd!)
    # for live QEMU dogfooding test #30 (`stone_repo_dogfood_and_ports`).
    mkdir -p "$INITRD_STAGE/stone-repo"
    for f in index.stone repo.pub sqlite3.stone qjs.stone git.stone tcc.stone trace.stone; do
        cp "$ROOT_DIR/build/stone-repo-$ARCH/$f" "$INITRD_STAGE/stone-repo/$f"
    done

    strip_initrd_debug "$INITRD_STAGE"
    COPYFILE_DISABLE=1 tar --format=ustar -cf "$INITRD_TAR" -C "$INITRD_STAGE" .
    local INITRD_BYTES
    INITRD_BYTES="$(wc -c < "$INITRD_TAR" | tr -d ' ')"
    echo "[cairn-test] initrd.tar ($ARCH, $CAIRN_PROFILE): $(awk -v b="$INITRD_BYTES" 'BEGIN { printf "%.2f MiB", b / 1048576 }') ($INITRD_BYTES bytes)"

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
    module_cmdline: test
    module_path: boot():/boot/initrd.tar
EOF

    local QEMU_CMD=()
    case "$ARCH" in
        aarch64)
            QEMU_CMD=(
                qemu-system-aarch64
                -M virt,gic-version=3,iommu=smmuv3
                -cpu cortex-a72
                -smp 4
                -m 256M
                -display none
                -serial stdio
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
                -audiodev none,id=snd0
                -device ich9-intel-hda
                -device hda-duplex,audiodev=snd0
                -device qemu-xhci,id=xhci
                -device usb-kbd,bus=xhci.0
                -device usb-tablet,bus=xhci.0
            )
            ;;
        x86_64)
            QEMU_CMD=(
                qemu-system-x86_64
                -M q35
                -device intel-iommu,intremap=off
                -cpu qemu64,+fsgsbase
                -smp 4
                -m 256M
                -display none
                -serial stdio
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
                -audiodev none,id=snd0
                -device ich9-intel-hda
                -device hda-duplex,audiodev=snd0
                -device qemu-xhci,id=xhci
                -device usb-kbd,bus=xhci.0
                -device usb-tablet,bus=xhci.0
            )
            ;;
        riscv64)
            local RISCV_VARS="$ROOT_DIR/build/edk2-riscv-vars.fd"
            cp /opt/homebrew/share/qemu/edk2-riscv-vars.fd "$RISCV_VARS"
            QEMU_CMD=(
                qemu-system-riscv64
                -M virt
                -device riscv-iommu-pci,off=false
                -smp 4
                -m 256M
                -display none
                -serial stdio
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
                -audiodev none,id=snd0
                -device ich9-intel-hda
                -device hda-duplex,audiodev=snd0
                -device qemu-xhci,id=xhci
                -device usb-kbd,bus=xhci.0
                -device usb-tablet,bus=xhci.0
            )
            ;;
    esac

    set +e
    "${QEMU_CMD[@]}" 2>&1 | tee "$LOG_FILE"
    local QEMU_RC="${PIPESTATUS[0]}"
    set -e

    if ! grep -q "\[TEST-SUMMARY\]" "$LOG_FILE"; then
        echo "[cairn-test] FAIL ($ARCH): missing [TEST-SUMMARY] in serial output (qemu rc=$QEMU_RC)" >&2
        return 1
    fi
    if grep -q "\[TEST\].*FAIL" "$LOG_FILE"; then
        echo "[cairn-test] FAIL ($ARCH): one or more userspace tests failed" >&2
        return 1
    fi
    if ! grep -q "\[TEST-SUMMARY\] passed=31 failed=0 skipped=0" "$LOG_FILE"; then
        echo "[cairn-test] FAIL ($ARCH): expected passed=31 failed=0 skipped=0 (full SMP-4 + IOMMU + fs-svc + net-svc + vault/pty/usb/hid/audio + time/log/session/crash/dns/dev + multi-lang + MicroPython + User sh + Two-Stage Store + Stone Repo Dogfood)" >&2
        return 1
    fi
    echo "[cairn-test] PASS ($ARCH): $(grep '\[TEST-SUMMARY\]' "$LOG_FILE" | tail -n 1)"
}

if [[ "$MODE" == "all" ]]; then
    echo "[cairn-test] Running host unit tests (cargo test)..."
    cargo test --manifest-path "$ROOT_DIR/Cargo.toml"
    run_arch aarch64
    run_arch x86_64
    run_arch riscv64
    echo ""
    echo "[cairn-test] ALL HOST TESTS + AARCH64 + X86_64 + RISCV64 (ALL -smp 4 + NATIVE IOMMU, 31/31 PASS, 0 SKIP) PASSED!"
else
    run_arch "$MODE"
fi
