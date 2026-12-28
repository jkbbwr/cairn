#!/usr/bin/env bash
# Fast smoke-test runner for a single Cairn OS app via scripts/run-app.sh.
#
# Runs the specified crate or prebuilt .elf in a ~1s direct-boot QEMU VM, verifies
# clean exit (zero exit code, no faults/timeouts/panics), and optionally asserts
# that <expected_substring> appears in the output.
#
# Usage:
#   scripts/test-app.sh <pkg_or_elf> [expected_substring]

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

if [[ $# -lt 1 || "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    cat >&2 <<'EOF'
Usage: scripts/test-app.sh <pkg_or_elf> [expected_substring]

Environment variables:
  CAIRN_TIMEOUT=30        Timeout in seconds (default: 30)
  CAIRN_REBUILD_KERNEL=1  Force rebuild of cached direct-boot kernel & init
  CAIRN_ARCH=aarch64      Target architecture (aarch64 | riscv64)
EOF
    [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]] && exit 0 || exit 2
fi

SPEC="$1"
EXPECTED="${2:-}"
TIMEOUT_SECS="${CAIRN_TIMEOUT:-30}"

SAFE_NAME="$(printf '%s' "$SPEC" | tr '/: ' '___')"
LOG_DIR="$ROOT_DIR/build/run-app"
mkdir -p "$LOG_DIR"
LOG_FILE="$LOG_DIR/test-${SAFE_NAME}.log"

set +e
CAIRN_TIMEOUT="$TIMEOUT_SECS" "$ROOT_DIR/scripts/run-app.sh" "$SPEC" 2>&1 | tee "$LOG_FILE"
RC="${PIPESTATUS[0]}"
set -e

if [[ "$RC" -ne 0 ]]; then
    echo "[test-app] FAIL ($SPEC): run-app exited with code $RC (see $LOG_FILE)" >&2
    exit 1
fi

if grep -Eq 'faulted=true|timed_out=true|\[run\] .* timed out|crash: .* faulted at|spawn error:|missing initrd entry:|KERNEL PANIC|\*bonk!\*|\[run-app\] error:' "$LOG_FILE"; then
    echo "[test-app] FAIL ($SPEC): fault, timeout, panic, or spawn error detected in output" >&2
    exit 1
fi

if grep -Eq '(finished|\[RUN-DONE\].*) exit=-[0-9]+|(finished|\[RUN-DONE\].*) exit=[1-9][0-9]*' "$LOG_FILE"; then
    echo "[test-app] FAIL ($SPEC): application returned non-zero exit code" >&2
    exit 1
fi

if ! grep -Eq 'Cairn microkernel|\[BENCH-DONE\]|\[RUN-DONE\]' "$LOG_FILE"; then
    echo "[test-app] FAIL ($SPEC): guest did not boot Cairn microkernel or emit a completion marker" >&2
    exit 1
fi

if [[ -n "$EXPECTED" ]]; then
    if ! grep -Fq -- "$EXPECTED" "$LOG_FILE"; then
        echo "[test-app] FAIL ($SPEC): expected substring not found: '$EXPECTED'" >&2
        exit 1
    fi
    echo "[test-app] PASS ($SPEC): clean exit + matched '$EXPECTED'"
else
    echo "[test-app] PASS ($SPEC): clean exit"
fi
