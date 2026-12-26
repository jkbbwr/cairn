#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:-all}"

mkdir -p "$ROOT_DIR/build"

now_secs() {
    perl -MTime::HiRes=time -e 'printf "%.3f\n", time'
}

find_objcopy() {
    local sysroot host candidate
    sysroot="$(rustc --print sysroot 2>/dev/null || true)"
    host="$(rustc -vV 2>/dev/null | awk '/^host:/ {print $2}')"
    if [[ -n "$sysroot" && -n "$host" ]]; then
        for name in llvm-objcopy rust-objcopy; do
            candidate="$sysroot/lib/rustlib/$host/bin/$name"
            if [[ -x "$candidate" ]]; then
                echo "$candidate"
                return 0
            fi
        done
    fi
    for candidate in \
        "$(command -v rust-objcopy 2>/dev/null || true)" \
        "$(command -v llvm-objcopy 2>/dev/null || true)" \
        "/opt/homebrew/opt/llvm/bin/llvm-objcopy" \
        "/usr/local/opt/llvm/bin/llvm-objcopy"; do
        if [[ -n "$candidate" && -x "$candidate" ]]; then
            echo "$candidate"
            return 0
        fi
    done
    return 1
}

run_arch() {
    local ARCH="$1"
    local TARGET

    case "$ARCH" in
        aarch64)
            TARGET="aarch64-unknown-none"
            ;;
        riscv64)
            TARGET="riscv64gc-unknown-none-elf"
            ;;
        *)
            echo "Unsupported direct-boot arch: $ARCH (supported: aarch64, riscv64)" >&2
            exit 1
            ;;
    esac

    echo ""
    echo "============================================================"
    echo "[cairn-direct] Building & direct-booting arch=$ARCH ($TARGET)"
    echo "============================================================"

    RUSTFLAGS="-D warnings" cargo build \
        --manifest-path "$ROOT_DIR/Cargo.toml" \
        -p cairn-kernel \
        --features direct-boot \
        --target "$TARGET"

    RUSTFLAGS="-C relocation-model=pic" cargo build \
        --manifest-path "$ROOT_DIR/Cargo.toml" \
        -p cairn-init \
        --target "$TARGET"

    local BIN_DIR="$ROOT_DIR/target/$TARGET/debug"
    local STAGE_DIR="$ROOT_DIR/build/direct-stage-$ARCH"
    local BUNDLE_TAR="$ROOT_DIR/build/direct-bundle-$ARCH.tar"
    local LOG_FILE="$ROOT_DIR/build/test-direct-$ARCH.log"

    rm -rf "$STAGE_DIR" "$BUNDLE_TAR"
    mkdir -p "$STAGE_DIR"

    cp "$BIN_DIR/init" "$STAGE_DIR/init.elf"
    if [[ -f "$ROOT_DIR/build/initrd-$ARCH.tar" ]]; then
        cp "$ROOT_DIR/build/initrd-$ARCH.tar" "$STAGE_DIR/initrd.tar"
    else
        local MINI_STAGE="$ROOT_DIR/build/direct-mini-initrd-$ARCH"
        rm -rf "$MINI_STAGE"
        mkdir -p "$MINI_STAGE"
        cp "$ROOT_DIR/userspace/boot.tree" "$MINI_STAGE/boot.tree"
        COPYFILE_DISABLE=1 tar --format=ustar -cf "$STAGE_DIR/initrd.tar" -C "$MINI_STAGE" .
    fi
    COPYFILE_DISABLE=1 tar --format=ustar -cf "$BUNDLE_TAR" -C "$STAGE_DIR" init.elf initrd.tar

    local QEMU_CMD=()
    case "$ARCH" in
        aarch64)
            local OBJCOPY IMAGE_BIN MAGIC
            OBJCOPY="$(find_objcopy)" || {
                echo "[cairn-direct] ERROR: llvm-objcopy / rust-objcopy not found" >&2
                return 1
            }
            IMAGE_BIN="$ROOT_DIR/build/direct-Image-aarch64"
            "$OBJCOPY" -O binary "$BIN_DIR/cairn-kernel" "$IMAGE_BIN"
            MAGIC="$(od -An -tx1 -j 56 -N 4 "$IMAGE_BIN" | tr -d ' \n')"
            if [[ "$MAGIC" != "41524d64" ]]; then
                echo "[cairn-direct] FAIL (aarch64): invalid ARM64 Image magic '$MAGIC' (expected 41524d64)" >&2
                return 1
            fi
            QEMU_CMD=(
                qemu-system-aarch64
                -M virt,gic-version=3,iommu=smmuv3
                -cpu cortex-a72
                -smp 4
                -m 256M
                -display none
                -serial stdio
                -kernel "$IMAGE_BIN"
                -initrd "$BUNDLE_TAR"
                -append "test"
            )
            ;;
        riscv64)
            QEMU_CMD=(
                qemu-system-riscv64
                -M virt
                -device riscv-iommu-pci,off=false
                -smp 4
                -m 256M
                -display none
                -serial stdio
                -kernel "$BIN_DIR/cairn-kernel"
                -initrd "$BUNDLE_TAR"
                -append "test"
            )
            ;;
    esac

    local T_START T_END ELAPSED QEMU_RC
    T_START="$(now_secs)"
    set +e
    "${QEMU_CMD[@]}" 2>&1 | tee "$LOG_FILE"
    QEMU_RC="${PIPESTATUS[0]}"
    set -e
    T_END="$(now_secs)"
    ELAPSED="$(perl -e "printf '%.3f', ($T_END - $T_START)")"

    if ! grep -q "\[boot\] Direct-FDT" "$LOG_FILE"; then
        echo "[cairn-direct] FAIL ($ARCH): missing '[boot] Direct-FDT' (qemu rc=$QEMU_RC)" >&2
        return 1
    fi
    if ! grep -q "\[hw  \]" "$LOG_FILE"; then
        echo "[cairn-direct] FAIL ($ARCH): missing '[hw  ]' line (qemu rc=$QEMU_RC)" >&2
        return 1
    fi
    if [[ "$ARCH" == "aarch64" ]] && ! grep -q "iommu=smmuv3" "$LOG_FILE"; then
        echo "[cairn-direct] FAIL (aarch64): expected native SMMUv3 IOMMU in direct boot" >&2
        return 1
    fi
    if ! grep -q "\[smp \] online_cpus=4 (aps=3," "$LOG_FILE"; then
        echo "[cairn-direct] FAIL ($ARCH): expected '[smp ] online_cpus=4 (aps=3,...)'" >&2
        return 1
    fi
    if ! grep -q "\[TEST\] sys_info_and_boot_modules ... PASS" "$LOG_FILE"; then
        echo "[cairn-direct] FAIL ($ARCH): init.elf did not complete userspace boot check" >&2
        return 1
    fi
    if ! grep -q "\[TEST-SUMMARY\]" "$LOG_FILE"; then
        echo "[cairn-direct] FAIL ($ARCH): missing [TEST-SUMMARY] from init.elf" >&2
        return 1
    fi

    echo "[cairn-direct] PASS ($ARCH): direct -kernel boot (NO EDK2, NO Limine) completed in ${ELAPSED}s"
    echo "  $(grep '\[boot\] Direct-FDT' "$LOG_FILE" | tail -n 1 | tr -d '\r')"
    echo "  $(grep '\[hw  \] ecam=' "$LOG_FILE" | tail -n 1 | tr -d '\r')"
    echo "  $(grep '\[smp \]' "$LOG_FILE" | tail -n 1 | tr -d '\r')"
    echo "  $(grep '\[TEST-SUMMARY\]' "$LOG_FILE" | tail -n 1 | tr -d '\r')"
}

if [[ "$MODE" == "all" ]]; then
    run_arch aarch64
    run_arch riscv64
    echo ""
    echo "[cairn-direct] ALL DIRECT-BOOT TARGETS (AARCH64 booti/Image + RISCV64 OpenSBI, -smp 4, NO EDK2/Limine) PASSED!"
else
    run_arch "$MODE"
fi
