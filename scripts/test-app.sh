#!/usr/bin/env bash
# Smoke-test runner for a single Cairn OS app via scripts/run-app.sh.
#
# Runs the specified crate or prebuilt .elf in a direct-boot QEMU VM, verifies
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

HARNESS_ARGS=(
    --mode app
    --arch "${CAIRN_ARCH:-aarch64}"
    --label "$SPEC"
    --log "$LOG_FILE"
    --timeout "$TIMEOUT_SECS"
    --idle-timeout "$TIMEOUT_SECS"
)
if [[ -n "$EXPECTED" ]]; then
    HARNESS_ARGS+=(--require-substr "$EXPECTED")
fi

exec python3 "$ROOT_DIR/scripts/cairn-test-harness.py" \
    "${HARNESS_ARGS[@]}" \
    -- env CAIRN_TIMEOUT="$TIMEOUT_SECS" "$ROOT_DIR/scripts/run-app.sh" "$SPEC"
