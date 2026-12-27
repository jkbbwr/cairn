#!/usr/bin/env bash
# Apples-to-apples Cairn OS (`userspace/httpd`) vs macOS (`bench/httpd-host`)
# RFC-9112 HTTP/1.1 benchmark suite.
#
# Both servers compile the EXACT same `#![no_std]` `httparse` HTTP/1.1 protocol
# engine (`userspace/httpd/src/http.rs`):
#   - macOS host : Darwin kernel TCP + std::net + httpd-host (--release)
#   - Cairn OS   : VirtIO-net + cairn-net + net-svc + cairn::task + httpd (--release, HVF)
#
# Usage:
#   scripts/bench-httpd.sh
#
# Optional environment variables:
#   CAIRN_HTTP_BENCH_DURATION=4s      Duration per oha workload (default: 4s)
#   CAIRN_HTTP_BENCH_CONCURRENCY=4    Concurrent connections for oha (default: 4)
#   CAIRN_HOST_HTTP_PORT=18081        Local port for macOS httpd-host (default: 18081)
#   CAIRN_GUEST_HTTP_PORT=18080       Host-forwarded port for Cairn httpd (default: 18080)
#   CAIRN_SMP=4                       Guest vCPUs (default: 4)
#   CAIRN_MEM=512M                    Guest RAM (default: 512M)
#   CAIRN_TCG=1                       Force QEMU TCG instead of Apple Silicon HVF

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
BENCH_DIR="$ROOT_DIR/build/bench-httpd"
LIMINE_DIR="$ROOT_DIR/build/limine"
LIMINE_BRANCH="v9.x-binary"
mkdir -p "$BENCH_DIR"

HOST_PORT="${CAIRN_HOST_HTTP_PORT:-18081}"
CAIRN_PORT="${CAIRN_GUEST_HTTP_PORT:-18080}"
DURATION="${CAIRN_HTTP_BENCH_DURATION:-4s}"
CONCURRENCY="${CAIRN_HTTP_BENCH_CONCURRENCY:-4}"
CAIRN_SMP="${CAIRN_SMP:-4}"
CAIRN_MEM="${CAIRN_MEM:-512M}"

ARCH="aarch64"
TARGET="aarch64-unknown-none"
HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"

find_oha() {
    if command -v oha >/dev/null 2>&1; then
        command -v oha
        return 0
    fi
    for candidate in /opt/homebrew/bin/oha /usr/local/bin/oha; do
        if [[ -x "$candidate" ]]; then
            echo "$candidate"
            return 0
        fi
    done
    return 1
}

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

find_edk2_fw() {
    local dir name
    for dir in \
        "/opt/homebrew/share/qemu" \
        "/usr/local/share/qemu" \
        "/usr/share/qemu" \
        "/usr/share/AAVMF" \
        "/usr/share/qemu-efi-aarch64"; do
        for name in edk2-aarch64-code.fd QEMU_EFI.fd AAVMF_CODE.fd; do
            if [[ -f "$dir/$name" ]]; then
                echo "$dir/$name"
                return 0
            fi
        done
    done
    return 1
}

OHA_BIN="$(find_oha)" || {
    echo "[bench-httpd] error: 'oha' not found (install with: brew install oha)" >&2
    exit 1
}

for req_tool in cargo python3 curl qemu-system-aarch64; do
    if ! command -v "$req_tool" >/dev/null 2>&1; then
        echo "[bench-httpd] error: '$req_tool' not found in PATH" >&2
        exit 1
    fi
done

EDK2_FW="$(find_edk2_fw)" || {
    echo "[bench-httpd] error: EDK2 aarch64 firmware not found" >&2
    exit 1
}

if [[ ! -d "$LIMINE_DIR" ]]; then
    echo "[bench-httpd] Fetching Limine ($LIMINE_BRANCH)..."
    git clone --depth=1 --branch="$LIMINE_BRANCH" https://github.com/limine-bootloader/limine.git "$LIMINE_DIR"
fi

STRIP_TOOL="$(find_tool llvm-strip || true)"

ACCEL_LABEL="QEMU TCG (SMMUv3)"
USE_HVF=0
if [[ "$HOST_OS" == "Darwin" && "$HOST_ARCH" == "arm64" && "${CAIRN_TCG:-0}" != "1" ]]; then
    ACCEL_LABEL="Apple Silicon HVF (-accel hvf -cpu host)"
    USE_HVF=1
fi

echo "========================================================================"
echo "  Cairn OS vs macOS HTTP/1.1 (httparse) Benchmark Suite"
echo "  Host  : $HOST_OS/$HOST_ARCH (bench/httpd-host --release)"
echo "  Guest : Cairn $ARCH ($ACCEL_LABEL, --release)"
echo "  Load  : oha -c $CONCURRENCY -z $DURATION (keep-alive /, /bench/16k, close /)"
echo "========================================================================"

# 1. Build macOS reference server (`bench/httpd-host` --release)
echo "[bench-httpd] Building macOS reference server (bench/httpd-host --release)..."
cargo build --release --manifest-path "$ROOT_DIR/bench/httpd-host/Cargo.toml" --quiet
HOST_BIN="$ROOT_DIR/bench/httpd-host/target/release/httpd-host"

# 2. Build Cairn OS Limine kernel + minimal userspace services + httpd (--release)
echo "[bench-httpd] Building Cairn kernel & services (--release PIC)..."
RUSTFLAGS="-C relocation-model=pic" cargo build --release --manifest-path "$ROOT_DIR/Cargo.toml" \
    -p cairn-kernel \
    -p cairn-init \
    -p cairn-broker-svc \
    -p cairn-tty-svc \
    -p cairn-blk-svc \
    -p cairn-store-svc \
    -p cairn-net-svc \
    -p cairn-sh-bin \
    -p cairn-httpd \
    --target "$TARGET" \
    --quiet

# 3. Stage UEFI ESP + minimal initrd.tar for fast release boot with VirtIO-net PCI BARs
BIN_DIR="$ROOT_DIR/target/$TARGET/release"
INITRD_STAGE="$BENCH_DIR/initrd-stage"
INITRD_TAR="$BENCH_DIR/initrd.tar"
ESP_DIR="$BENCH_DIR/esp"

rm -rf "$INITRD_STAGE" "$INITRD_TAR" "$ESP_DIR"
mkdir -p "$INITRD_STAGE" "$ESP_DIR/EFI/BOOT" "$ESP_DIR/boot/limine"

cp "$ROOT_DIR/userspace/boot.tree" "$INITRD_STAGE/boot.tree"
for bin in broker-svc tty-svc blk-svc store-svc net-svc sh httpd; do
    cp "$BIN_DIR/$bin" "$INITRD_STAGE/$bin"
    if [[ -n "$STRIP_TOOL" ]]; then
        "$STRIP_TOOL" --strip-debug "$INITRD_STAGE/$bin" || true
    fi
done
COPYFILE_DISABLE=1 tar --format=ustar -cf "$INITRD_TAR" -C "$INITRD_STAGE" .

cp "$LIMINE_DIR/BOOTAA64.EFI" "$ESP_DIR/EFI/BOOT/BOOTAA64.EFI"
cp "$BIN_DIR/cairn-kernel" "$ESP_DIR/boot/cairn-kernel.elf"
cp "$BIN_DIR/init" "$ESP_DIR/boot/init.elf"
if [[ -n "$STRIP_TOOL" ]]; then
    "$STRIP_TOOL" --strip-debug "$ESP_DIR/boot/init.elf" || true
fi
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

# 4. Run benchmarks sequentially (zero CPU contention) with guaranteed process cleanup
SERIAL_LOG="$BENCH_DIR/cairn-serial.log"
rm -f "$SERIAL_LOG"

python3 - \
    "$HOST_BIN" "$HOST_PORT" "$CAIRN_PORT" \
    "$OHA_BIN" "$DURATION" "$CONCURRENCY" \
    "$EDK2_FW" "$ESP_DIR" "$SERIAL_LOG" \
    "$USE_HVF" "$CAIRN_SMP" "$CAIRN_MEM" "$ACCEL_LABEL" <<'PY'
import json
import os
import select
import signal
import socket
import subprocess
import sys
import time
import urllib.request

(
    host_bin,
    host_port_s,
    cairn_port_s,
    oha_bin,
    duration,
    concurrency,
    edk2_fw,
    esp_dir,
    serial_log_path,
    use_hvf_s,
    smp,
    mem,
    accel_label,
) = sys.argv[1:]

host_port = int(host_port_s)
cairn_port = int(cairn_port_s)
use_hvf = use_hvf_s == "1"

active_procs = []

def cleanup():
    for p in list(active_procs):
        if p.poll() is None:
            try:
                p.terminate()
                p.wait(timeout=2)
            except Exception:
                try:
                    p.kill()
                    p.wait(timeout=2)
                except Exception:
                    pass
    active_procs.clear()

def on_signal(signum, _frame):
    cleanup()
    sys.exit(128 + signum)

signal.signal(signal.SIGINT, on_signal)
signal.signal(signal.SIGTERM, on_signal)

def probe_http(port, timeout_s=15.0):
    deadline = time.monotonic() + timeout_s
    url = f"http://127.0.0.1:{port}/"
    while time.monotonic() < deadline:
        try:
            with urllib.request.urlopen(url, timeout=2.0) as resp:
                if resp.status == 200:
                    body = resp.read()
                    if b"Cairn OS httpd" in body:
                        return True
        except Exception:
            time.sleep(0.15)
    return False

def verify_http11_protocol(port, label):
    """Run live RFC-9112 / HTTP/1.1 compliance checks against the server."""
    def raw_req(payload):
        with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
            s.sendall(payload)
            s.settimeout(3.0)
            chunks = []
            try:
                while True:
                    d = s.recv(4096)
                    if not d:
                        break
                    chunks.append(d)
            except socket.timeout:
                pass
            return b"".join(chunks)

    # 1. Keep-alive GET / + ETag + 304 Not Modified + Range 206 on the SAME TCP socket
    with socket.create_connection(("127.0.0.1", port), timeout=5.0) as s:
        s.settimeout(3.0)
        s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\n\r\n")
        r1 = s.recv(4096)
        assert r1.startswith(b"HTTP/1.1 200 OK\r\n"), f"{label}: bad GET /: {r1[:80]!r}"
        assert b"Connection: keep-alive\r\n" in r1, f"{label}: missing keep-alive header"
        etag_lines = [ln for ln in r1.split(b"\r\n") if ln.lower().startswith(b"etag: ")]
        assert etag_lines, f"{label}: missing ETag header"
        etag = etag_lines[0].split(b": ", 1)[1]

        s.sendall(b"GET / HTTP/1.1\r\nHost: localhost\r\nIf-None-Match: " + etag + b"\r\n\r\n")
        r2 = s.recv(4096)
        assert r2.startswith(b"HTTP/1.1 304 Not Modified\r\n"), f"{label}: expected 304, got {r2[:80]!r}"

        s.sendall(b"GET /bench/16k HTTP/1.1\r\nHost: localhost\r\nRange: bytes=0-15\r\nConnection: close\r\n\r\n")
        r3 = s.recv(4096)
        assert r3.startswith(b"HTTP/1.1 206 Partial Content\r\n"), f"{label}: expected 206, got {r3[:80]!r}"
        assert b"Content-Range: bytes 0-15/16384\r\n" in r3, f"{label}: bad Content-Range: {r3[:160]!r}"

    # 2. Missing Host on HTTP/1.1 -> 400
    r400 = raw_req(b"GET / HTTP/1.1\r\n\r\n")
    assert r400.startswith(b"HTTP/1.1 400 Bad Request\r\n"), f"{label}: expected 400, got {r400[:80]!r}"

    # 3. Unknown method -> 405 + Allow: GET, HEAD, PUT
    r405 = raw_req(b"POST / HTTP/1.1\r\nHost: localhost\r\n\r\n")
    assert r405.startswith(b"HTTP/1.1 405 Method Not Allowed\r\n"), f"{label}: expected 405, got {r405[:80]!r}"
    assert b"Allow: GET, HEAD, PUT\r\n" in r405, f"{label}: missing Allow header"

    # 4. Unsupported version -> 505
    r505 = raw_req(b"GET / HTTP/2.0\r\nHost: localhost\r\n\r\n")
    assert r505.startswith(b"HTTP/1.1 505 HTTP Version Not Supported\r\n"), f"{label}: expected 505, got {r505[:80]!r}"

    print(f"[bench-httpd] {label}: RFC-9112 live verification passed (keep-alive, ETag/304, Range/206, 400, 405, 505)")

def run_oha(url, extra_args, label):
    cmd = [
        oha_bin,
        "--no-tui",
        "--output-format", "json",
        "-c", str(concurrency),
        "-z", duration,
        "-t", "10s",
        "--connect-timeout", "5s",
        *extra_args,
        url,
    ]
    print(f"[bench-httpd] Running {label}: {' '.join(cmd)}")
    raw = subprocess.check_output(cmd, text=True)
    data = json.loads(raw)
    summary = data["summary"]
    lat = data["latencyPercentiles"]
    status_dist = data.get("statusCodeDistribution", {})
    ok_200 = int(status_dist.get("200", 0))
    return {
        "rps": float(summary["requestsPerSec"]),
        "p50_ms": float(lat.get("p50", 0.0)) * 1000.0,
        "p99_ms": float(lat.get("p99", 0.0)) * 1000.0,
        "mib_s": float(summary["sizePerSec"]) / (1024.0 * 1024.0),
        "success_rate": float(summary["successRate"]) * 100.0,
        "ok_200": ok_200,
    }

workloads = [
    ("keepalive_small", "Keep-Alive GET /", "/", []),
    ("keepalive_16k", "Keep-Alive GET /bench/16k", "/bench/16k", []),
    ("close_small", "Conn:close GET /", "/", ["--disable-keepalive"]),
]

host_results = {}
cairn_results = {}

try:
    # ------------------------------------------------------------------
    # Phase 1: macOS host baseline (`bench/httpd-host`)
    # ------------------------------------------------------------------
    print(f"\n[bench-httpd] Starting macOS httpd-host on 127.0.0.1:{host_port}...")
    host_proc = subprocess.Popen(
        [host_bin, str(host_port), "--quiet"],
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
    )
    active_procs.append(host_proc)

    if not probe_http(host_port, timeout_s=10.0):
        raise RuntimeError("macOS httpd-host failed to respond on probe")
    verify_http11_protocol(host_port, "macOS httpd-host")

    for key, label, path, extra in workloads:
        host_results[key] = run_oha(f"http://127.0.0.1:{host_port}{path}", extra, f"macOS {label}")

    cleanup()

    # ------------------------------------------------------------------
    # Phase 2: Cairn OS (`userspace/httpd` under QEMU + EDK2/Limine + SMMUv3)
    # ------------------------------------------------------------------
    qemu_cmd = [
        "qemu-system-aarch64",
        "-M", "virt,gic-version=3,iommu=smmuv3",
        *(["-accel", "hvf", "-cpu", "host"] if use_hvf else ["-accel", "tcg", "-cpu", "cortex-a72"]),
        "-smp", smp,
        "-m", mem,
        "-display", "none",
        "-serial", "stdio",
        "-no-reboot",
        "-bios", edk2_fw,
        "-drive", f"format=raw,file=fat:rw:{esp_dir},if=none,id=esp",
        "-device", "virtio-blk-pci,drive=esp,disable-legacy=on,iommu_platform=on",
        "-netdev", f"user,id=net0,hostfwd=tcp:127.0.0.1:{cairn_port}-:8080",
        "-device", "virtio-net-pci,netdev=net0,disable-legacy=on,iommu_platform=on",
        "-device", "virtio-rng-pci,disable-legacy=on,iommu_platform=on",
    ]
    print(f"\n[bench-httpd] Booting Cairn OS ({accel_label}, hostfwd 127.0.0.1:{cairn_port} -> :8080)...")
    qemu_proc = subprocess.Popen(
        qemu_cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
    )
    active_procs.append(qemu_proc)

    serial_buf = bytearray()
    log_file = open(serial_log_path, "wb")

    def wait_for_serial(markers, timeout_s):
        for m in markers:
            if m in serial_buf:
                return True
        fd = qemu_proc.stdout.fileno()
        deadline = time.monotonic() + timeout_s
        while time.monotonic() < deadline:
            if qemu_proc.poll() is not None:
                return False
            r, _, _ = select.select([fd], [], [], 0.1)
            if r:
                chunk = os.read(fd, 4096)
                if not chunk:
                    return False
                serial_buf.extend(chunk)
                log_file.write(chunk)
                log_file.flush()
                for m in markers:
                    if m in serial_buf:
                        return True
        return False

    try:
        if not wait_for_serial([b"\xe2\x96\xb8"], timeout_s=45.0):
            raise RuntimeError(f"Cairn shell prompt did not appear (see {serial_log_path})")

        # Small settle delay, then pace one character per 60ms while draining serial redraws
        def send_paced(cmd_bytes):
            fd_inner = qemu_proc.stdout.fileno()
            for b in cmd_bytes:
                qemu_proc.stdin.write(bytes([b]))
                qemu_proc.stdin.flush()
                char_deadline = time.monotonic() + 0.08
                while True:
                    rem = char_deadline - time.monotonic()
                    if rem <= 0:
                        break
                    r, _, _ = select.select([fd_inner], [], [], rem)
                    if r:
                        chunk = os.read(fd_inner, 4096)
                        if chunk:
                            serial_buf.extend(chunk)
                            log_file.write(chunk)
                            log_file.flush()

        # Small settle delay, then pace one character per 80ms while draining serial redraws
        # so cairn-sh finishes each line-editor render and never drops a UART RX byte.
        workers = os.environ.get("CAIRN_HTTPD_WORKERS", "1").strip() or "1"
        worker_flag = f" --workers {workers}" if workers != "1" else ""
        time.sleep(0.5)
        send_paced(f"httpd 8080 --quiet{worker_flag}\r".encode("ascii"))

        if not wait_for_serial([b"httpd: listening on 0.0.0.0:8080"], timeout_s=20.0):
            raise RuntimeError(f"Cairn httpd did not report listening (see {serial_log_path})")

        if not probe_http(cairn_port, timeout_s=10.0):
            raise RuntimeError(f"Cairn httpd failed HTTP probe on 127.0.0.1:{cairn_port}")
        verify_http11_protocol(cairn_port, "Cairn OS httpd")

        for key, label, path, extra in workloads:
            cairn_results[key] = run_oha(f"http://127.0.0.1:{cairn_port}{path}", extra, f"Cairn {label}")

        # Stop external httpd via Ctrl+C (LifecycleEvent::Interrupt) and run native in-guest 127.0.0.1 loopback benchmark (zero QEMU SLIRP NAT).
        local_results = {}
        try:
            qemu_proc.stdin.write(b"\x03")
            qemu_proc.stdin.flush()
            if wait_for_serial([b"httpd: stopped"], timeout_s=5.0):
                serial_buf.clear()
                wait_for_serial([b"\xe2\x96\xb8"], timeout_s=5.0)
                time.sleep(0.25)
                serial_buf.clear()
                print(f"[bench-httpd] Running Cairn native in-guest 127.0.0.1 loopback benchmark (zero SLIRP, workers={workers})...")
                send_paced(f"httpd 8081 --bench-local{worker_flag}\r".encode("ascii"))
                wait_for_serial([b"LOCAL-BENCH|Conn:close GET /"], timeout_s=25.0)
                time.sleep(0.25)
                fd_inner = qemu_proc.stdout.fileno()
                while select.select([fd_inner], [], [], 0.05)[0]:
                    chunk = os.read(fd_inner, 4096)
                    if not chunk:
                        break
                    serial_buf.extend(chunk)
                    log_file.write(chunk)
                    log_file.flush()
                label_to_key = {lbl: k for k, lbl, _, _ in workloads}
                for ln in serial_buf.decode("utf-8", "replace").splitlines():
                    if "LOCAL-BENCH|" not in ln:
                        continue
                    part = ln.split("LOCAL-BENCH|", 1)[1].strip()
                    fields = part.split("|")
                    if len(fields) < 6:
                        continue
                    k = label_to_key.get(fields[0])
                    if not k:
                        continue
                    kv = dict(f.split("=", 1) for f in fields[1:] if "=" in f)
                    local_results[k] = {
                        "rps": float(kv.get("req_s", "0")),
                        "p50_ms": float(kv.get("p50_ms", "0")),
                        "p99_ms": float(kv.get("p99_ms", "0")),
                        "mib_s": float(kv.get("mib_s", "0")),
                        "ok_200": int(kv.get("ok", "0")),
                    }
        except Exception:
            pass
    finally:
        log_file.close()
        cleanup()

    # ------------------------------------------------------------------
    # Phase 3: Side-by-side comparison table
    # ------------------------------------------------------------------
    print("\n" + "=" * 102)
    print(f"  HTTP/1.1 Benchmark Comparison: Cairn OS vs macOS ({accel_label}, -c {concurrency} -z {duration})")
    print("=" * 102)
    hdr = f"{'Workload':<26} {'Server':<14} {'Req/s':>11} {'p50 (ms)':>10} {'p99 (ms)':>10} {'MiB/s':>10} {'OK 200':>9} {'Ratio':>8}"
    print(hdr)
    print("-" * len(hdr))

    failed = False
    for key, label, _, _ in workloads:
        h = host_results[key]
        c = cairn_results[key]
        ratio = (c["rps"] / h["rps"] * 100.0) if h["rps"] > 0 else 0.0
        print(
            f"{label:<26} {'macOS 127.0':<14} {h['rps']:>11,.1f} {h['p50_ms']:>10.3f} {h['p99_ms']:>10.3f} {h['mib_s']:>10.2f} {h['ok_200']:>9,} {'100.0%':>8}"
        )
        if key in local_results:
            l = local_results[key]
            l_ratio = (l["rps"] / h["rps"] * 100.0) if h["rps"] > 0 else 0.0
            print(
                f"{'':<26} {'Cairn 127.0':<14} {l['rps']:>11,.1f} {l['p50_ms']:>10.3f} {l['p99_ms']:>10.3f} {l['mib_s']:>10.2f} {l['ok_200']:>9,} {l_ratio:>7.1f}%"
            )
        print(
            f"{'':<26} {'Cairn SLIRP':<14} {c['rps']:>11,.1f} {c['p50_ms']:>10.3f} {c['p99_ms']:>10.3f} {c['mib_s']:>10.2f} {c['ok_200']:>9,} {ratio:>7.1f}%"
        )
        print("-" * len(hdr))
        if h["ok_200"] == 0 or c["ok_200"] == 0:
            failed = True

    print("Note: 'Cairn 127.0' = native in-guest loopback TCP (direct 32KiB net-svc + httpd, -c 4, zero SLIRP).")
    print("      'Cairn SLIRP' = macOS oha (-c 4) -> QEMU SLIRP NAT -> VirtIO-net -> net-svc -> httpd.")
    if failed:
        print("ERROR: One or more benchmark workloads recorded zero 200 OK responses!", file=sys.stderr)
        sys.exit(1)

except Exception as exc:
    cleanup()
    print(f"\n[bench-httpd] ERROR: {exc}", file=sys.stderr)
    if os.path.exists(serial_log_path):
        print(f"[bench-httpd] Tail of {serial_log_path}:", file=sys.stderr)
        with open(serial_log_path, "r", errors="replace") as f:
            print(f.read()[-2000:], file=sys.stderr)
    sys.exit(1)
PY
