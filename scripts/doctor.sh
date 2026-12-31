#!/usr/bin/env bash
# Check all host prerequisites for building, testing, and running Cairn OS.
# Never short-circuits on the first failure: reports every missing dependency
# at once with concrete install commands for Linux (Debian/Ubuntu) and macOS.
#
# Usage:
#   scripts/doctor.sh [aarch64|x86_64|riscv64|all] [--strict]

set -uo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source "$ROOT_DIR/scripts/lib-common.sh"

ARCH_ARG="aarch64"
STRICT=0
for arg in "$@"; do
    case "$arg" in
        aarch64|x86_64|riscv64|all)
            ARCH_ARG="$arg"
            ;;
        --strict)
            STRICT=1
            ;;
        -h|--help)
            cat <<'EOF'
Usage: scripts/doctor.sh [aarch64|x86_64|riscv64|all] [--strict]

Checks every tool, Rust target/component, QEMU binary, and UEFI firmware file
needed to build, test, and run Cairn OS, reporting all missing items at once.

Options:
  aarch64|x86_64|riscv64|all   Target architecture(s) to check (default: aarch64)
  --strict                     Also fail if optional features (+cairn std/egui, mke2fs) are missing
EOF
            exit 0
            ;;
        *)
            echo "error: unknown argument '$arg' (try --help)" >&2
            exit 2
            ;;
    esac
done

if [[ "$ARCH_ARG" == "all" ]]; then
    ARCHES=(aarch64 x86_64 riscv64)
else
    ARCHES=("$ARCH_ARG")
fi

HOST_OS="$(uname -s)"
HOST_ARCH="$(uname -m)"

# Colors when stdout is a TTY
if [[ -t 1 ]]; then
    C_GREEN=$'\033[32m'
    C_RED=$'\033[31m'
    C_YELLOW=$'\033[33m'
    C_CYAN=$'\033[36m'
    C_BOLD=$'\033[1m'
    C_DIM=$'\033[2m'
    C_RESET=$'\033[0m'
else
    C_GREEN="" C_RED="" C_YELLOW="" C_CYAN="" C_BOLD="" C_DIM="" C_RESET=""
fi

REQ_PASS=0
REQ_FAIL=0
OPT_PASS=0
OPT_MISS=0

MISSING_REQ=()
MISSING_OPT=()
APT_PKGS=()
BREW_PKGS=()
RUSTUP_CMDS=()
EXTRA_HINTS=()

add_unique() {
    local arr_name="$1"
    local val="$2"
    local existing
    eval "for existing in \"\${${arr_name}[@]+\"\${${arr_name}[@]}\"}\"; do
        if [[ \"\$existing\" == \"\$val\" ]]; then return 0; fi
    done"
    eval "${arr_name}+=(\"\$val\")"
}

ok() {
    local label="$1" detail="$2"
    printf "  ${C_GREEN}[OK]${C_RESET}   %-28s %s\n" "$label" "${C_DIM}${detail}${C_RESET}"
    REQ_PASS=$((REQ_PASS + 1))
}

fail() {
    local label="$1" detail="$2"
    printf "  ${C_RED}[MISS]${C_RESET} %-28s %s\n" "$label" "$detail"
    REQ_FAIL=$((REQ_FAIL + 1))
    MISSING_REQ+=("$label: $detail")
}

opt_ok() {
    local label="$1" detail="$2"
    printf "  ${C_GREEN}[OK]${C_RESET}   %-28s %s\n" "$label" "${C_DIM}${detail}${C_RESET}"
    OPT_PASS=$((OPT_PASS + 1))
}

opt_miss() {
    local label="$1" detail="$2"
    printf "  ${C_YELLOW}[OPT]${C_RESET}  %-28s %s\n" "$label" "$detail"
    OPT_MISS=$((OPT_MISS + 1))
    MISSING_OPT+=("$label: $detail")
}

info() {
    local label="$1" detail="$2"
    printf "  ${C_CYAN}[INFO]${C_RESET} %-28s %s\n" "$label" "$detail"
}

find_rust_lld() {
    if command -v rust-lld >/dev/null 2>&1; then
        command -v rust-lld
        return 0
    fi
    local sysroot candidate
    sysroot="$(rustc --print sysroot 2>/dev/null || true)"
    if [[ -n "$sysroot" ]]; then
        candidate="$(find "$sysroot/lib/rustlib" -name rust-lld -type f 2>/dev/null | head -n 1 || true)"
        if [[ -n "$candidate" ]]; then
            echo "$candidate"
            return 0
        fi
    fi
    return 1
}

find_llvm_objcopy() {
    local sysroot host candidate
    sysroot="$(rustc --print sysroot 2>/dev/null || true)"
    host="$(rustc -vV 2>/dev/null | awk '/^host:/ {print $2}')"
    if [[ -n "$sysroot" && -n "$host" ]]; then
        candidate="$sysroot/lib/rustlib/$host/bin/llvm-objcopy"
        if [[ -x "$candidate" ]]; then
            echo "$candidate"
            return 0
        fi
    fi
    for candidate in \
        "$(command -v llvm-objcopy 2>/dev/null || true)" \
        "$(command -v rust-objcopy 2>/dev/null || true)" \
        "/opt/homebrew/opt/llvm/bin/llvm-objcopy" \
        "/usr/local/opt/llvm/bin/llvm-objcopy"; do
        if [[ -n "$candidate" && -x "$candidate" ]]; then
            echo "$candidate"
            return 0
        fi
    done
    return 1
}

find_mke2fs() {
    local candidate
    for candidate in \
        "$(command -v mke2fs 2>/dev/null || true)" \
        "/opt/homebrew/opt/e2fsprogs/sbin/mke2fs" \
        "/usr/local/opt/e2fsprogs/sbin/mke2fs" \
        "/sbin/mke2fs" \
        "/usr/sbin/mke2fs"; do
        if [[ -n "$candidate" && -x "$candidate" ]]; then
            echo "$candidate"
            return 0
        fi
    done
    return 1
}

printf "${C_BOLD}Cairn OS Doctor${C_RESET} (host=%s/%s, checking arch=%s)\n" "$HOST_OS" "$HOST_ARCH" "$ARCH_ARG"

# ---------------------------------------------------------------------------
# 1. Core Rust Toolchain & Targets
# ---------------------------------------------------------------------------
printf "\n${C_BOLD}1. Rust Toolchain & Bare-Metal Targets${C_RESET}\n"

if command -v rustc >/dev/null 2>&1; then
    ok "rustc" "$(rustc --version)"
else
    fail "rustc" "not found in PATH (install via https://rustup.rs)"
    add_unique EXTRA_HINTS "Install Rust via rustup: curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh"
fi

if command -v cargo >/dev/null 2>&1; then
    ok "cargo" "$(cargo --version)"
else
    fail "cargo" "not found in PATH"
fi

INSTALLED_TARGETS=""
INSTALLED_TOOLCHAINS=""
if command -v rustup >/dev/null 2>&1; then
    ok "rustup" "$(rustup --version 2>/dev/null | head -n 1)"
    INSTALLED_TARGETS="$(rustup target list --installed 2>/dev/null || true)"
    INSTALLED_TOOLCHAINS="$(rustup toolchain list 2>/dev/null || true)"
else
    fail "rustup" "not found in PATH"
fi

for arch in "${ARCHES[@]}"; do
    target="$(cairn_target_for_arch "$arch")"
    if grep -qx "$target" <<<"$INSTALLED_TARGETS"; then
        ok "target:$target" "installed"
    else
        fail "target:$target" "missing (needed to compile kernel & userspace for $arch)"
        add_unique RUSTUP_CMDS "rustup target add $target"
    fi
done

if lld_path="$(find_rust_lld)"; then
    ok "rust-lld" "$lld_path"
else
    fail "rust-lld" "not found in PATH or rustc sysroot"
    add_unique RUSTUP_CMDS "rustup component add llvm-tools"
fi

if strip_path="$(cairn_find_llvm_strip 2>/dev/null)"; then
    ok "llvm-strip" "$strip_path"
else
    fail "llvm-strip" "missing (needed to strip DWARF sections from initrd ELFs)"
    add_unique RUSTUP_CMDS "rustup component add llvm-tools"
fi

if objcopy_path="$(find_llvm_objcopy)"; then
    ok "llvm-objcopy" "$objcopy_path"
else
    fail "llvm-objcopy" "missing (needed for direct -kernel boot & run-app)"
    add_unique RUSTUP_CMDS "rustup component add llvm-tools"
fi

# ---------------------------------------------------------------------------
# 2. Compilers & Host Build Utilities
# ---------------------------------------------------------------------------
printf "\n${C_BOLD}2. Compilers & Host Build Tools${C_RESET}\n"

if command -v cc >/dev/null 2>&1; then
    ok "cc" "$(cc --version 2>/dev/null | head -n 1)"
else
    fail "cc" "host C compiler missing (needed by cargo build scripts)"
    add_unique APT_PKGS "build-essential"
fi

if command -v python3 >/dev/null 2>&1; then
    py_ver="$(python3 -c 'import sys; print(f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}")' 2>/dev/null || echo unknown)"
    if python3 -c 'import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)' 2>/dev/null; then
        ok "python3" "Python $py_ver"
    else
        fail "python3" "Python $py_ver found, but >= 3.9 required"
        add_unique APT_PKGS "python3"
        add_unique BREW_PKGS "python3"
    fi
else
    fail "python3" "missing (needed for test harness, symbolizer, rust-std sysroot)"
    add_unique APT_PKGS "python3"
    add_unique BREW_PKGS "python3"
fi

for tool_spec in \
    "git:git:git:needed to clone Limine and port sources" \
    "tar:tar::needed to package initrd.tar" \
    "od:coreutils::needed for ELF magic detection in build scripts"; do
    IFS=':' read -r tool apt_pkg brew_pkg desc <<<"$tool_spec"
    if command -v "$tool" >/dev/null 2>&1; then
        ok "$tool" "$(command -v "$tool")"
    else
        fail "$tool" "missing ($desc)"
        [[ -n "$apt_pkg" ]] && add_unique APT_PKGS "$apt_pkg"
        [[ -n "$brew_pkg" ]] && add_unique BREW_PKGS "$brew_pkg"
    fi
done

# ---------------------------------------------------------------------------
# 3. QEMU Emulators & EDK2 UEFI Firmware
# ---------------------------------------------------------------------------
printf "\n${C_BOLD}3. QEMU & UEFI Firmware${C_RESET}\n"

for arch in "${ARCHES[@]}"; do
    case "$arch" in
        aarch64)
            qemu_bin="qemu-system-aarch64"
            apt_qemu="qemu-system-arm"
            apt_fw="qemu-efi-aarch64"
            ;;
        x86_64)
            qemu_bin="qemu-system-x86_64"
            apt_qemu="qemu-system-x86"
            apt_fw="ovmf"
            ;;
        riscv64)
            qemu_bin="qemu-system-riscv64"
            apt_qemu="qemu-system-misc"
            apt_fw="qemu-efi-riscv64"
            ;;
    esac

    if command -v "$qemu_bin" >/dev/null 2>&1; then
        ok "$qemu_bin" "$("$qemu_bin" --version 2>/dev/null | head -n 1)"
    else
        fail "$qemu_bin" "missing"
        add_unique APT_PKGS "$apt_qemu"
        add_unique BREW_PKGS "qemu"
    fi

    if fw_path="$(cairn_find_edk2_fw "$arch" 2>/dev/null)"; then
        ok "edk2-fw:$arch" "$fw_path"
    else
        fail "edk2-fw:$arch" "UEFI firmware not found in standard QEMU/OVMF/AAVMF paths"
        add_unique APT_PKGS "$apt_fw"
        add_unique BREW_PKGS "qemu"
    fi

    if [[ "$arch" == "riscv64" ]]; then
        if vars_path="$(cairn_find_edk2_fw riscv64-vars 2>/dev/null)"; then
            ok "edk2-vars:riscv64" "$vars_path"
        else
            fail "edk2-vars:riscv64" "RISC-V UEFI vars firmware not found"
            add_unique APT_PKGS "qemu-efi-riscv64"
            add_unique BREW_PKGS "qemu"
        fi
    fi
done

# ---------------------------------------------------------------------------
# 4. Optional Features (C/C++/Zig Ports, Full QEMU CI, Native Rust std/egui)
# ---------------------------------------------------------------------------
printf "\n${C_BOLD}4. Optional Features (Ports, Full CI, Native Rust std/egui)${C_RESET}\n"

if command -v zig >/dev/null 2>&1; then
    opt_ok "zig" "zig $(zig version 2>/dev/null || echo unknown) (C/C++/Zig SDK, ports, test-qemu, +cairn std)"
else
    opt_miss "zig" "optional — skipped by shell/gui; needed for test-qemu, stone-repo, C/Zig ports & +cairn std"
    add_unique EXTRA_HINTS "Optional Zig 0.14+ (for C/Zig ports, stone-repo, test-qemu, +cairn std): https://ziglang.org/download/ or 'brew install zig'"
fi

for opt_spec in \
    "curl:needed for SQLite port & stage-linux-sysroot" \
    "unzip:needed for SQLite port amalgamation"; do
    IFS=':' read -r tool desc <<<"$opt_spec"
    if command -v "$tool" >/dev/null 2>&1; then
        opt_ok "$tool" "$(command -v "$tool") ($desc)"
    else
        opt_miss "$tool" "optional ($desc)"
    fi
done

if grep -q '^nightly' <<<"$INSTALLED_TOOLCHAINS"; then
    opt_ok "rustup:nightly" "$(rustc +nightly --version 2>/dev/null || echo installed)"
    nightly_sysroot="$(rustc +nightly --print sysroot 2>/dev/null || true)"
    if [[ -n "$nightly_sysroot" && -d "$nightly_sysroot/lib/rustlib/src/rust/library/std" ]]; then
        opt_ok "nightly:rust-src" "$nightly_sysroot/lib/rustlib/src/rust"
    else
        opt_miss "nightly:rust-src" "needed for native Rust std & egui apps (cairn-files, cairn-edit)"
        add_unique RUSTUP_CMDS "rustup component add rust-src --toolchain nightly"
    fi
else
    opt_miss "rustup:nightly" "needed for native Rust std & egui apps (cairn-files, cairn-edit)"
    add_unique RUSTUP_CMDS "rustup toolchain install nightly --component rust-src"
fi

if grep -q '^cairn' <<<"$INSTALLED_TOOLCHAINS"; then
    all_std_ok=1
    for arch in "${ARCHES[@]}"; do
        cairn_target="$( [[ "$arch" == "riscv64" ]] && echo "riscv64gc-unknown-cairn" || echo "${arch}-unknown-cairn" )"
        if [[ ! -d "$ROOT_DIR/build/cairn-std-sysroot/lib/rustlib/$cairn_target/lib" ]]; then
            all_std_ok=0
        fi
    done
    if [[ "$all_std_ok" == "1" ]]; then
        opt_ok "rustup:+cairn" "linked ($ROOT_DIR/build/cairn-std-sysroot)"
    else
        opt_miss "rustup:+cairn" "linked, but std rlibs missing for $ARCH_ARG (run: just install-rust-toolchain $ARCH_ARG)"
        add_unique EXTRA_HINTS "Build +cairn Rust std sysroot: just install-rust-toolchain $ARCH_ARG"
    fi
else
    opt_miss "rustup:+cairn" "not linked (optional; run 'just install-rust-toolchain $ARCH_ARG' for cairn-files & cairn-edit)"
    add_unique EXTRA_HINTS "Build +cairn Rust std sysroot (for native egui apps): just install-rust-toolchain $ARCH_ARG"
fi

if mke2fs_path="$(find_mke2fs)"; then
    opt_ok "mke2fs" "$mke2fs_path (for just stage-linux-sysroot)"
else
    opt_miss "mke2fs" "optional (only needed for 'just stage-linux-sysroot' Linux curl/jq/busybox)"
    add_unique EXTRA_HINTS "Optional e2fsprogs (for stage-linux-sysroot): apt-get install e2fsprogs / brew install e2fsprogs"
fi

if command -v c++ >/dev/null 2>&1; then
    opt_ok "c++" "$(command -v c++) (for just check-c-header)"
else
    opt_miss "c++" "optional (only needed for 'just check-c-header')"
fi

if command -v just >/dev/null 2>&1; then
    opt_ok "just" "$(just --version 2>/dev/null || echo installed)"
else
    opt_miss "just" "optional command runner (scripts/* also work directly)"
fi

if [[ -d "$ROOT_DIR/build/limine" ]]; then
    info "build/limine" "cached ($ROOT_DIR/build/limine)"
else
    info "build/limine" "not cached yet (auto-cloned from GitHub on first run; requires internet)"
fi

if [[ "$HOST_OS" == "Linux" && -z "${DISPLAY:-}" && -z "${WAYLAND_DISPLAY:-}" && -z "${CAIRN_DISPLAY:-}" ]]; then
    info "headless Linux GUI" "no DISPLAY/WAYLAND_DISPLAY; shell & test-qemu work headless, use CAIRN_DISPLAY=vnc=:0 for 'just gui'"
fi

# ---------------------------------------------------------------------------
# Summary & Copy-Pasteable Fixes
# ---------------------------------------------------------------------------
printf "\n${C_BOLD}Summary${C_RESET}\n"
printf "  Required : %d passed, %d missing\n" "$REQ_PASS" "$REQ_FAIL"
printf "  Optional : %d passed, %d missing\n" "$OPT_PASS" "$OPT_MISS"

if [[ ${#APT_PKGS[@]} -gt 0 || ${#BREW_PKGS[@]} -gt 0 || ${#RUSTUP_CMDS[@]} -gt 0 || ${#EXTRA_HINTS[@]} -gt 0 ]]; then
    printf "\n${C_BOLD}Suggested Setup Steps${C_RESET}\n"
    if [[ "$HOST_OS" == "Linux" && ${#APT_PKGS[@]} -gt 0 ]]; then
        printf "  Debian/Ubuntu:\n    sudo apt-get update && sudo apt-get install -y %s\n" "${APT_PKGS[*]}"
    fi
    if [[ "$HOST_OS" == "Darwin" && ${#BREW_PKGS[@]} -gt 0 ]]; then
        printf "  macOS (Homebrew):\n    brew install %s\n" "${BREW_PKGS[*]}"
    fi
    if [[ ${#RUSTUP_CMDS[@]} -gt 0 ]]; then
        printf "  Rustup:\n"
        for cmd in "${RUSTUP_CMDS[@]}"; do
            printf "    %s\n" "$cmd"
        done
    fi
    if [[ ${#EXTRA_HINTS[@]} -gt 0 ]]; then
        printf "  Notes:\n"
        for hint in "${EXTRA_HINTS[@]}"; do
            printf "    - %s\n" "$hint"
        done
    fi
fi

if [[ "$REQ_FAIL" -gt 0 ]]; then
    exit 1
fi
if [[ "$STRICT" == "1" && "$OPT_MISS" -gt 0 ]]; then
    exit 1
fi
exit 0
