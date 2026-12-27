#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck source=scripts/lib-common.sh
source "$ROOT_DIR/scripts/lib-common.sh"

cairn_launch_vm shell "$0" "$@"
