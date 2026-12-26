#!/usr/bin/env bash
# Side-load a local file into a running Cairn OS VM over HTTP PUT.
#
# Requires Cairn's `httpd --allow-upload` listening inside the guest with QEMU
# host port forwarding (`hostfwd=tcp:127.0.0.1:<port>-:8080`).
#
# Usage:
#   scripts/push-file.sh <local_file> <ext4|store>/<dest> [port]

set -euo pipefail

usage() {
    cat >&2 <<'EOF'
Usage: scripts/push-file.sh <local_file> <ext4|store>/<dest> [port]

Examples:
  scripts/push-file.sh build/sdk-bins-aarch64/hello-c.elf store/hello-c
  scripts/push-file.sh notes.txt ext4/notes.txt 8080
EOF
}

if [[ $# -lt 2 || "${1:-}" == "-h" || "${1:-}" == "--help" ]]; then
    usage
    [[ "${1:-}" == "-h" || "${1:-}" == "--help" ]] && exit 0 || exit 2
fi

LOCAL="$1"
RAW_DEST="$2"
PORT="${3:-${CAIRN_HTTP_PORT:-8080}}"

if [[ ! -f "$LOCAL" ]]; then
    echo "[push] error: local file not found: $LOCAL" >&2
    exit 1
fi

DEST="${RAW_DEST#/}"
case "$DEST" in
    ext4/*|store/*)
        if [[ -z "${DEST#*/}" ]]; then
            echo "[push] error: destination path after '${DEST%%/*}/' cannot be empty" >&2
            exit 2
        fi
        ;;
    *)
        echo "[push] error: destination must start with 'ext4/' or 'store/' (got '$RAW_DEST')" >&2
        usage
        exit 2
        ;;
esac

if ! command -v curl >/dev/null 2>&1; then
    echo "[push] error: curl not found in PATH" >&2
    exit 1
fi

URL="http://127.0.0.1:${PORT}/${DEST}"
echo "[push] Uploading $LOCAL -> $URL"

set +e
ERR_OUT="$(curl -fsS -X PUT --data-binary "@$LOCAL" "$URL" 2>&1)"
RC=$?
set -e

if [[ "$RC" -ne 0 ]]; then
    echo "[push] error: upload failed (curl exit $RC): $ERR_OUT" >&2
    if [[ "$RC" -eq 7 || "$RC" -eq 52 || "$RC" -eq 56 ]]; then
        cat >&2 <<EOF

Could not connect to Cairn httpd on 127.0.0.1:${PORT}.
Make sure:
  1. Cairn is running in QEMU with host port forwarding enabled, e.g.:
       -netdev user,id=net0,hostfwd=tcp:127.0.0.1:${PORT}-:8080
  2. Inside Cairn's shell, start httpd with upload support enabled:
       cairn ▸ httpd --allow-upload
  3. Re-run:
       just push "$LOCAL" "$DEST" "$PORT"
EOF
    fi
    exit "$RC"
fi

if [[ -n "$ERR_OUT" ]]; then
    echo "$ERR_OUT"
fi
echo "[push] OK: uploaded $LOCAL to $DEST"
