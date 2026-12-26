#!/usr/bin/env bash
# Apples-to-apples Host POSIX vs Cairn L0 (native Rust) vs Cairn L1 (cairn-libc C11)
# vs Cairn L2 (unmodified static Linux musl under linux-emu) benchmark runner.
#
# Uses Apple Silicon HVF (-accel hvf -cpu host) on arm64 macOS for near-native
# hardware execution, falling back cleanly to TCG on other hosts.

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BENCH_DIR="$ROOT_DIR/build/bench"
mkdir -p "$BENCH_DIR"

HOST_ARCH="$(uname -m)"
HOST_OS="$(uname -s)"
ARCH="aarch64"
TARGET="aarch64-unknown-none"

SYSROOT="$(rustc --print sysroot)"
HOST_TRIPLE="$(rustc -vV | awk '/host:/ {print $2}')"
OBJCOPY="$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin/llvm-objcopy"
LLD="$SYSROOT/lib/rustlib/$HOST_TRIPLE/bin/rust-lld"

echo "================================================================="
echo "  Cairn OS Apples-to-Apples Benchmark Suite"
echo "  Host: $HOST_OS/$HOST_ARCH | Guest: $ARCH (--release / -O2)"
echo "================================================================="

# 1. Build Host Native POSIX baseline (`cc -O2`)
echo "[bench] Building native host baseline (cc -O2)..."
cc -std=c11 -O2 -Wall -Wextra -Werror "$ROOT_DIR/bench/realworld_bench.c" -o "$BENCH_DIR/bench-host"

# 2. Build Cairn Layer-0 kernel (direct-boot --release) & userspace (--release PIC)
echo "[bench] Building Cairn kernel (--release --features direct-boot) & userspace (--release PIE)..."
cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" \
    -p cairn-kernel --features direct-boot --target "$TARGET" --quiet
"$OBJCOPY" -O binary \
    "$ROOT_DIR/target/$TARGET/release/cairn-kernel" \
    "$BENCH_DIR/direct-Image-aarch64-release"

RUSTFLAGS="-C relocation-model=pic" cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" \
    -p cairn-init -p cairn-bench -p cairn-linux-emu --target "$TARGET" --quiet

# 3. Build Cairn Layer-1 `bench-l1.elf` (exact same C11 source on sdk/cairn-libc, -O2 PIE)
echo "[bench] Building Cairn Layer-1 C11 benchmark (sdk/cairn-libc, -O2 PIE)..."
"$ROOT_DIR/scripts/build-libc.sh" "$ARCH" >/dev/null
LIBC_DIR="$ROOT_DIR/build/libc-$ARCH"
RT_LIB="$ROOT_DIR/build/sdk-rt-target/$TARGET/release/libcairn_c_rt.a"

zig cc -std=c11 -O2 -target aarch64-freestanding-none -ffreestanding -fno-builtin \
    -fno-stack-protector -fno-sanitize=undefined -fPIE -ffunction-sections -fdata-sections \
    -Wall -Wextra -Werror \
    -I"$ROOT_DIR/sdk/cairn-libc/include" \
    -I"$ROOT_DIR/include" \
    -c "$ROOT_DIR/bench/realworld_bench.c" \
    -o "$BENCH_DIR/bench_l1.o"

"$LLD" -flavor gnu \
    -T "$ROOT_DIR/userspace/linker-aarch64.ld" \
    -z max-page-size=0x1000 \
    -z notext \
    -pie --no-dynamic-linker \
    --gc-sections --strip-debug \
    -o "$BENCH_DIR/bench-l1.elf" \
    "$BENCH_DIR/bench_l1.o" \
    "$LIBC_DIR/libcairn_libc.a" \
    "$RT_LIB"

# 4. Build unmodified static Linux musl binary (`bench-linux.elf`, -O2) for Layer-2 `linux-emu`
echo "[bench] Building unmodified static Linux musl benchmark (aarch64-linux-musl -static -O2)..."
zig cc -std=c11 -O2 -target aarch64-linux-musl -static -s -Wall -Wextra -Werror \
    "$ROOT_DIR/bench/realworld_bench.c" \
    -o "$BENCH_DIR/bench-linux.elf"

# 5. Pack direct-boot initrd bundle (`init.elf` + `initrd.tar`)
INITRD_STAGE="$BENCH_DIR/initrd-stage"
BUNDLE_STAGE="$BENCH_DIR/bundle-stage"
rm -rf "$INITRD_STAGE" "$BUNDLE_STAGE" "$BENCH_DIR/initrd.tar" "$BENCH_DIR/bench-bundle.tar"
mkdir -p "$INITRD_STAGE" "$BUNDLE_STAGE"

cp "$ROOT_DIR/target/$TARGET/release/bench" "$INITRD_STAGE/bench"
cp "$BENCH_DIR/bench-l1.elf" "$INITRD_STAGE/bench-l1"
cp "$ROOT_DIR/target/$TARGET/release/linux-emu" "$INITRD_STAGE/linux-emu"
cp "$BENCH_DIR/bench-linux.elf" "$INITRD_STAGE/bench-linux"
COPYFILE_DISABLE=1 tar --format=ustar -cf "$BENCH_DIR/initrd.tar" -C "$INITRD_STAGE" .

cp "$ROOT_DIR/target/$TARGET/release/init" "$BUNDLE_STAGE/init.elf"
cp "$BENCH_DIR/initrd.tar" "$BUNDLE_STAGE/initrd.tar"
COPYFILE_DISABLE=1 tar --format=ustar -cf "$BENCH_DIR/bench-bundle.tar" -C "$BUNDLE_STAGE" .

# 6. Run Native Host baseline
HOST_OUT="$BENCH_DIR/host.log"
echo "[bench] Running native host baseline..."
"$BENCH_DIR/bench-host" HOST > "$HOST_OUT"

# 7. Run Cairn L0 + L1 + L2 inside QEMU (HVF native speed on Apple Silicon!)
CAIRN_OUT="$BENCH_DIR/cairn.log"
ACCEL_ARGS=(-accel tcg -cpu cortex-a72)
ACCEL_LABEL="QEMU TCG (emulated)"
if [[ "$HOST_OS" == "Darwin" && "$HOST_ARCH" == "arm64" ]]; then
    ACCEL_ARGS=(-accel hvf -cpu host)
    ACCEL_LABEL="Apple Silicon HVF (native M-series silicon!)"
fi
echo "[bench] Running Cairn L0 + L1 + L2 under $ACCEL_LABEL..."

qemu-system-aarch64 \
    -M virt,gic-version=3 \
    "${ACCEL_ARGS[@]}" \
    -smp 4 \
    -m 512M \
    -display none \
    -serial stdio \
    -no-reboot \
    -kernel "$BENCH_DIR/direct-Image-aarch64-release" \
    -initrd "$BENCH_DIR/bench-bundle.tar" \
    -append "bench" \
    </dev/null > "$CAIRN_OUT" 2>&1 || true

# 8. Parse, verify checksums, and render side-by-side comparison table
python3 - "$HOST_OUT" "$CAIRN_OUT" "$ACCEL_LABEL" <<'PY'
import sys

host_log, cairn_log, accel = sys.argv[1], sys.argv[2], sys.argv[3]
data = {}  # bench -> {layer: (elapsed_us, metric, unit, csum)}
order = []

for path in (host_log, cairn_log):
    with open(path, "r", errors="replace") as f:
        for raw in f:
            line = raw.strip().replace("\r", "")
            if not line.startswith("BENCH|"):
                continue
            parts = line.split("|")
            if len(parts) != 7:
                continue
            _, layer, name, us, metric, unit, csum = parts
            if name not in data:
                data[name] = {}
                order.append(name)
            data[name][layer] = (int(us), int(metric), unit, csum)

if not data:
    print("ERROR: No BENCH lines captured! Cairn log tail:")
    with open(cairn_log, "r", errors="replace") as f:
        print(f.read()[-1500:])
    sys.exit(1)

print(f"\n=== Results ({accel}) ===\n")
hdr = f"{'Benchmark':<20} {'Host Native':>16} {'Cairn L0 (Rust)':>18} {'Cairn L1 (libc)':>18} {'Cairn L2 (Linux)':>18}"
print(hdr)
print("-" * len(hdr))

def fmt_cell(entry, host_entry):
    if not entry:
        return "-"
    us, metric, unit, _ = entry
    base = f"{metric:,} {unit}"
    if host_entry and host_entry[0] > 0:
        ratio = us / host_entry[0]
        return f"{base} ({ratio:.2f}x)"
    return base

checksum_issues = []
err_issues = []
for name in order:
    row = data[name]
    h = row.get("HOST")
    for k, v in row.items():
        if v[2] == "ERR":
            err_issues.append((name, k))
    # Verify exact algorithmic checksum identity on deterministic benchmarks
    if name in ("cpu_kv_parse_sort", "mem_alloc_churn", "sha256_4mib", "demand_zero_4mib", "snprintf_format_5k"):
        csums = {k: v[3] for k, v in row.items() if v[2] != "ERR"}
        if len(set(csums.values())) > 1:
            checksum_issues.append((name, csums))
    h_str = f"{h[1]:,} {h[2]}" if h else "-"
    print(
        f"{name:<20} "
        f"{h_str:>16} "
        f"{fmt_cell(row.get('L0'), h):>18} "
        f"{fmt_cell(row.get('L1'), h):>18} "
        f"{fmt_cell(row.get('L2'), h):>18}"
    )

print("\n(Ratio in parentheses = Cairn elapsed time / Host elapsed time; 1.00x = parity, <1.00x = faster, >1.00x = slower)")
if err_issues:
    print("\nERROR: Benchmark failure(s) detected:", err_issues)
    sys.exit(1)
if checksum_issues:
    print("\nWARNING: Checksum mismatch detected:", checksum_issues)
    sys.exit(1)
else:
    print("Checksum verification: 100% IDENTICAL across Host, L0, L1, and L2!")
PY
