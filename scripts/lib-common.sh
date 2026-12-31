#!/usr/bin/env bash
# Shared helper library for Cairn OS run & build scripts.
# Sourced by scripts/run-shell.sh, scripts/run-gui.sh, and scripts/build-*.sh.
# Compatible with macOS system bash 3.2+ and GNU bash 4/5.

if [[ -n "${_CAIRN_LIB_COMMON_LOADED:-}" ]]; then
    return 0
fi
_CAIRN_LIB_COMMON_LOADED=1

# ---------------------------------------------------------------------------
# Incremental mtime check
# ---------------------------------------------------------------------------

# cairn_outputs_up_to_date <out1> [out2 ...] -- <dep_file_or_dir1> [dep2 ...]
# Returns 0 if CAIRN_FORCE_REBUILD != 1, all outputs exist and are non-empty,
# and no regular file in any dependency path is newer than the oldest output.
# Returns 1 otherwise (rebuild needed).
cairn_outputs_up_to_date() {
    if [[ "${CAIRN_FORCE_REBUILD:-0}" == "1" ]]; then
        return 1
    fi

    local outputs=()
    local deps=()
    local in_deps=0
    local arg
    for arg in "$@"; do
        if [[ "$arg" == "--" && "$in_deps" -eq 0 ]]; then
            in_deps=1
            continue
        fi
        if [[ "$in_deps" -eq 0 ]]; then
            outputs+=("$arg")
        else
            deps+=("$arg")
        fi
    done

    if [[ ${#outputs[@]} -eq 0 ]]; then
        return 1
    fi

    local oldest=""
    local out
    for out in "${outputs[@]}"; do
        if [[ ! -s "$out" ]]; then
            return 1
        fi
        if [[ -z "$oldest" || "$oldest" -nt "$out" ]]; then
            oldest="$out"
        fi
    done

    local existing_deps=()
    local d
    for d in ${deps[@]+"${deps[@]}"}; do
        if [[ -e "$d" ]]; then
            existing_deps+=("$d")
        fi
    done

    if [[ ${#existing_deps[@]} -eq 0 ]]; then
        return 0
    fi

    local newer
    newer="$(find "${existing_deps[@]}" -type f -newer "$oldest" -print -quit 2>/dev/null || true)"
    if [[ -n "$newer" ]]; then
        return 1
    fi
    return 0
}

# ---------------------------------------------------------------------------
# Toolchain, profile, firmware & architecture resolution
# ---------------------------------------------------------------------------

cairn_resolve_profile() {
    CAIRN_PROFILE="${CAIRN_PROFILE:-cairn-slim}"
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
}

cairn_ensure_limine() {
    local tag="${1:-cairn}"
    LIMINE_DIR="${LIMINE_DIR:-$ROOT_DIR/build/limine}"
    LIMINE_BRANCH="${LIMINE_BRANCH:-v9.x-binary}"
    mkdir -p "$ROOT_DIR/build"
    if [[ ! -d "$LIMINE_DIR" ]]; then
        echo "[$tag] Fetching Limine ($LIMINE_BRANCH)..."
        git clone --depth=1 --branch="$LIMINE_BRANCH" \
            https://github.com/limine-bootloader/limine.git "$LIMINE_DIR"
    fi
}

cairn_find_edk2_fw() {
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
        *)
            echo "[cairn] Error: unknown EDK2 firmware arch '$arch'" >&2
            return 1
            ;;
    esac
    local dir name
    for dir in \
        "/opt/homebrew/share/qemu" \
        "/usr/local/share/qemu" \
        "/usr/share/qemu" \
        "/usr/share/OVMF" \
        "/usr/share/AAVMF" \
        "/usr/share/qemu-efi-aarch64" \
        "/usr/share/qemu-efi-riscv64" \
        "/usr/share/edk2/aarch64" \
        "/usr/share/edk2/ovmf" \
        "/usr/share/edk2/riscv"; do
        for name in "${names[@]}"; do
            if [[ -f "$dir/$name" ]]; then
                echo "$dir/$name"
                return 0
            fi
        done
    done
    echo "[cairn] Error: EDK2 firmware for '$arch' not found in standard QEMU/OVMF/AAVMF paths" >&2
    return 1
}

cairn_resolve_arch() {
    local arch="$1"
    LIMINE_DIR="${LIMINE_DIR:-$ROOT_DIR/build/limine}"
    TARGET=""
    EFI_SRC=""
    EFI_DST=""
    EDK2_FW=""
    QEMU_BIN=""

    case "$arch" in
        aarch64)
            TARGET="aarch64-unknown-none"
            EFI_SRC="$LIMINE_DIR/BOOTAA64.EFI"
            EFI_DST="BOOTAA64.EFI"
            EDK2_FW="$(cairn_find_edk2_fw aarch64)"
            QEMU_BIN="qemu-system-aarch64"
            ;;
        x86_64)
            TARGET="x86_64-unknown-none"
            EFI_SRC="$LIMINE_DIR/BOOTX64.EFI"
            EFI_DST="BOOTX64.EFI"
            EDK2_FW="$(cairn_find_edk2_fw x86_64)"
            QEMU_BIN="qemu-system-x86_64"
            ;;
        riscv64)
            TARGET="riscv64gc-unknown-none-elf"
            EFI_SRC="$LIMINE_DIR/BOOTRISCV64.EFI"
            EFI_DST="BOOTRISCV64.EFI"
            EDK2_FW="$(cairn_find_edk2_fw riscv64)"
            QEMU_BIN="qemu-system-riscv64"
            ;;
        *)
            echo "[cairn] Error: unsupported arch '$arch' (expected aarch64, x86_64, or riscv64)" >&2
            return 1
            ;;
    esac
}

cairn_find_llvm_strip() {
    if [[ -n "${_CAIRN_LLVM_STRIP_CACHE:-}" ]]; then
        if [[ "$_CAIRN_LLVM_STRIP_CACHE" == "NONE" ]]; then
            return 1
        fi
        echo "$_CAIRN_LLVM_STRIP_CACHE"
        return 0
    fi

    local sysroot host candidate
    sysroot="$(rustc --print sysroot 2>/dev/null || true)"
    host="$(rustc -vV 2>/dev/null | awk '/^host:/ {print $2}')"
    if [[ -n "$sysroot" && -n "$host" ]]; then
        candidate="$sysroot/lib/rustlib/$host/bin/llvm-strip"
        if [[ -x "$candidate" ]]; then
            _CAIRN_LLVM_STRIP_CACHE="$candidate"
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
            _CAIRN_LLVM_STRIP_CACHE="$candidate"
            echo "$candidate"
            return 0
        fi
    done
    _CAIRN_LLVM_STRIP_CACHE="NONE"
    return 1
}

cairn_strip_elf_dir() {
    local stage_dir="$1"
    local strip_tool f magic
    if ! strip_tool="$(cairn_find_llvm_strip)"; then
        echo "[cairn] Warning: llvm-strip not found; leaving .debug_* sections in ELFs" >&2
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

# ---------------------------------------------------------------------------
# Canonical package lists (single source of truth for scripts/ and justfile)
# ---------------------------------------------------------------------------

CAIRN_STAGE1_COMMON_PKGS=(
    cairn-kernel cairn-init cairn-broker-svc cairn-blk-svc
    cairn-store-svc cairn-fs-svc cairn-tty-svc
)

CAIRN_STAGE1_GUI_EXTRA_PKGS=(
    cairn-fb-svc cairn-term cairn-gclock
)

CAIRN_STAGE2_PKGS=(
    cairn-net-svc cairn-vault-svc cairn-pty-svc cairn-usb-svc
    cairn-hid-svc cairn-time-svc cairn-log-svc cairn-session-svc
    cairn-crash-svc cairn-dns-svc cairn-dev-svc cairn-audio-svc
    cairn-play cairn-httpd cairn-sshd cairn-ssh-bin cairn-curl
    cairn-nc cairn-dig cairn-tar cairn-hexdump cairn-sh-bin
    cairn-edit cairn-top cairn-gtop cairn-sak-ui cairn-dmesg cairn-lspci cairn-shutdown cairn-stone
    cairn-bench cairn-term cairn-clock cairn-gclock cairn-mixer cairn-gmixer
    cairn-tracker cairn-fb-svc cairn-linux-emu
)

CAIRN_STAGE2_BINS=(
    net-svc vault-svc pty-svc usb-svc hid-svc time-svc log-svc session-svc
    crash-svc dns-svc dev-svc audio-svc play httpd sshd ssh curl nc dig tar hexdump sh
    edit top gtop sak-ui dmesg lspci shutdown stone bench term clock gclock mixer gmixer tracker fb-svc linux-emu
)

CAIRN_EXTRA_WORKSPACE_PKGS=(
    cairn-ping cairn-pong cairn-fault-probe cairn-virtio-blk
    cairn-smp-probe cairn-git-bin cairn-trace cairn-wg cairn-wg-svc
)

CAIRN_ALL_WORKSPACE_PKGS=(
    "${CAIRN_STAGE1_COMMON_PKGS[@]}"
    "${CAIRN_STAGE2_PKGS[@]}"
    "${CAIRN_EXTRA_WORKSPACE_PKGS[@]}"
)

cairn_pkg_args() {
    local out_var="$1"
    shift
    local p args=()
    for p in "$@"; do
        args+=(-p "$p")
    done
    eval "$out_var=(\"\${args[@]}\")"
}

cairn_target_for_arch() {
    case "$1" in
        aarch64) echo "aarch64-unknown-none" ;;
        x86_64)  echo "x86_64-unknown-none" ;;
        riscv64) echo "riscv64gc-unknown-none-elf" ;;
        *)
            echo "[cairn] Error: unsupported arch '$1' (expected aarch64, x86_64, or riscv64)" >&2
            return 1
            ;;
    esac
}

# cairn_build_all <arch> [profile]
cairn_build_all() {
    local arch="${1:-aarch64}"
    CAIRN_PROFILE="${2:-dev}"
    cairn_resolve_profile
    local target pkg_flags=()
    target="$(cairn_target_for_arch "$arch")"
    cairn_pkg_args pkg_flags "${CAIRN_ALL_WORKSPACE_PKGS[@]}"
    RUSTFLAGS="-C relocation-model=pic -C force-frame-pointers=yes" cargo build \
        --manifest-path "$ROOT_DIR/Cargo.toml" \
        ${CARGO_PROFILE_ARGS[@]+"${CARGO_PROFILE_ARGS[@]}"} \
        "${pkg_flags[@]}" \
        --target "$target"
}

# cairn_check_all <arch>
cairn_check_all() {
    local arch="${1:-aarch64}"
    local target pkg_flags=()
    target="$(cairn_target_for_arch "$arch")"
    cairn_pkg_args pkg_flags "${CAIRN_STAGE1_COMMON_PKGS[@]}" "${CAIRN_STAGE2_PKGS[@]}" \
        cairn-smp-probe cairn-git-bin cairn-trace cairn-wg cairn-wg-svc
    RUSTFLAGS="-D warnings -C relocation-model=pic" cargo check \
        --manifest-path "$ROOT_DIR/Cargo.toml" \
        "${pkg_flags[@]}" \
        --target "$target"
}

# ---------------------------------------------------------------------------
# Disk images, cairn-store-seed, Stage-2 seeding & ESP staging
# ---------------------------------------------------------------------------

cairn_ensure_sparse_disks() {
    local ext4_img="$1"
    local nvme_img="$2"
    local ext4_mb="${CAIRN_EXT4_MB:-512}"
    local nvme_mb="${CAIRN_NVME_MB:-128}"
    mkdir -p "$(dirname "$ext4_img")" "$(dirname "$nvme_img")"
    if [[ ! -f "$ext4_img" ]]; then
        dd if=/dev/zero of="$ext4_img" bs=1048576 count=0 seek="$ext4_mb" status=none
    fi
    if [[ ! -f "$nvme_img" ]]; then
        dd if=/dev/zero of="$nvme_img" bs=1048576 count=0 seek="$nvme_mb" status=none
    fi
}

cairn_ensure_store_seed_bin() {
    local tag="${1:-cairn}"
    SEED_BIN="$ROOT_DIR/tools/cairn-store-seed/target/release/cairn-store-seed"
    if [[ ! -x "$SEED_BIN" ]] || ! cairn_outputs_up_to_date "$SEED_BIN" -- \
        "$ROOT_DIR/tools/cairn-store-seed/src" \
        "$ROOT_DIR/tools/cairn-store-seed/Cargo.toml" \
        "$ROOT_DIR/crates/cairn-store/src" \
        "$ROOT_DIR/crates/cairn-fs/src"; then
        echo "[$tag] Building host cairn-store-seed CLI..."
        cargo build --quiet --release --manifest-path "$ROOT_DIR/tools/cairn-store-seed/Cargo.toml"
    fi
}

# cairn_needs_store_seed <store_img> <seed_bin> <reseed_flag>
# Returns 0 if store_img needs initial creation/formatting or reseed, 1 if ready.
# Also sets CAIRN_STORE_NEEDS_FORMAT=1 when --format is required, 0 otherwise.
cairn_needs_store_seed() {
    local store_img="$1"
    local seed_bin="$2"
    local reseed_flag="${3:-0}"

    CAIRN_STORE_NEEDS_FORMAT=0
    if [[ ! -f "$store_img" ]]; then
        CAIRN_STORE_NEEDS_FORMAT=1
        return 0
    fi
    local listing
    if ! listing="$("$seed_bin" list "$store_img" 2>/dev/null)"; then
        CAIRN_STORE_NEEDS_FORMAT=1
        return 0
    fi
    local img_bytes expected_bytes
    img_bytes="$(wc -c < "$store_img" | tr -d ' ')"
    expected_bytes=$(( ${CAIRN_STORE_MB:-512} * 1048576 ))
    if [[ "$img_bytes" -lt "$expected_bytes" ]]; then
        CAIRN_STORE_NEEDS_FORMAT=1
        return 0
    fi
    if ! printf '%s\n' "$listing" | grep -q 'net-svc'; then
        CAIRN_STORE_NEEDS_FORMAT=0
        return 0
    fi
    if [[ "$reseed_flag" == "1" ]]; then
        CAIRN_STORE_NEEDS_FORMAT=0
        return 0
    fi
    return 1
}

# cairn_build_and_seed_stage2 <arch> <target> <bin_dir> <store_img> <seed_bin> <force_format>
cairn_build_and_seed_stage2() {
    local arch="$1"
    local target="$2"
    local bin_dir="$3"
    local store_img="$4"
    local seed_bin="$5"
    local force_format="${6:-0}"
    local tag="${CAIRN_LOG_TAG:-cairn}"
    local store_mb="${CAIRN_STORE_MB:-512}"

    echo "[$tag] Building Stage-2 userspace + SDK/guest payloads for arch=$arch ($target, profile=$CAIRN_PROFILE)..."
    local stage2_pkg_flags=()
    cairn_pkg_args stage2_pkg_flags "${CAIRN_STAGE2_PKGS[@]}"
    RUSTFLAGS="-C relocation-model=pic -C force-frame-pointers=yes" cargo build \
        --manifest-path "$ROOT_DIR/Cargo.toml" \
        ${CARGO_PROFILE_ARGS[@]+"${CARGO_PROFILE_ARGS[@]}"} \
        "${stage2_pkg_flags[@]}" \
        --target "$target"

    local has_zig=0
    if command -v zig >/dev/null 2>&1; then
        has_zig=1
        "$ROOT_DIR/scripts/build-sdk-examples.sh" "$arch"
        "$ROOT_DIR/scripts/build-micropython.sh" "$arch"
        "$ROOT_DIR/scripts/build-linux-guest.sh" "$arch"
    else
        echo "[$tag] Skipping C/C++/Zig SDK examples, MicroPython & Linux guest (zig not installed)"
    fi

    local stage2_stage="$ROOT_DIR/build/stage2-stage-$arch"
    rm -rf "$stage2_stage"
    mkdir -p "$stage2_stage"

    local prog
    for prog in "${CAIRN_STAGE2_BINS[@]}"; do
        cp "$bin_dir/$prog" "$stage2_stage/$prog"
    done
    if [[ "$has_zig" == "1" ]]; then
        cp "$ROOT_DIR/build/sdk-bins-$arch/hello-c.elf" "$stage2_stage/hello-c"
        cp "$ROOT_DIR/build/sdk-bins-$arch/ipc-ping.elf" "$stage2_stage/ipc-ping"
        cp "$ROOT_DIR/build/sdk-bins-$arch/ipc-pong.elf" "$stage2_stage/ipc-pong"
        cp "$ROOT_DIR/build/sdk-bins-$arch/hello-cpp.elf" "$stage2_stage/hello-cpp"
        cp "$ROOT_DIR/build/sdk-bins-$arch/hello-zig.elf" "$stage2_stage/hello-zig"
        cp "$ROOT_DIR/build/sdk-bins-$arch/python.elf" "$stage2_stage/python"
        cp "$ROOT_DIR/build/linux-guest-$arch/hello-linux.elf" "$stage2_stage/hello-linux"
    fi
    cairn_strip_elf_dir "$stage2_stage"

    if [[ "$force_format" == "1" ]]; then
        echo "[$tag] Formatting & seeding Stage-2 CairnStore ($store_img, ${store_mb} MiB)..."
        "$seed_bin" pack "$store_img" --size-mb "$store_mb" --workspace "$ROOT_DIR" --format "$stage2_stage"
    else
        echo "[$tag] Reseeding Stage-2 binaries into $store_img..."
        "$seed_bin" pack "$store_img" --size-mb "$store_mb" --workspace "$ROOT_DIR" "$stage2_stage"
    fi
    "$seed_bin" put "$store_img" --size-mb "$store_mb" \
        --name net.conf --kind config --space system --tag role=network --tag schema=cairn.net.v1 \
        "$ROOT_DIR/userspace/net.conf"
    if [[ -f "$ROOT_DIR/assets/audio/cairn-boot-jingle.wav" ]]; then
        "$seed_bin" put "$store_img" --size-mb "$store_mb" \
            --name cairn-boot-jingle --kind audio --space system --tag format=wav --tag role=boot-jingle \
            "$ROOT_DIR/assets/audio/cairn-boot-jingle.wav"
    fi

    # Optional native Rust `std` + `egui` File Explorer (`cairn-files`) in Start Menu.
    local cairn_target=""
    case "$arch" in
        aarch64) cairn_target="aarch64-unknown-cairn" ;;
        x86_64)  cairn_target="x86_64-unknown-cairn" ;;
        riscv64) cairn_target="riscv64gc-unknown-cairn" ;;
    esac
    if [[ -n "$cairn_target" ]]; then
        local cairn_files_dir="$ROOT_DIR/sdk/rust-std/examples/cairn-files"
        local cairn_files_bin="$ROOT_DIR/build/rust-cairn-test/$cairn_target/release/cairn-files"
        local cairn_files_alt="$cairn_files_dir/target/$cairn_target/release/cairn-files"
        local cairn_target_json="$ROOT_DIR/targets/${cairn_target}.json"

        if command -v rustup >/dev/null 2>&1 \
            && rustup toolchain list 2>/dev/null | grep -q '^cairn' \
            && [[ -f "$cairn_target_json" ]]; then
            local cairn_sysroot
            cairn_sysroot="$(rustc +cairn --print sysroot 2>/dev/null || true)"
            local sysroot_lib="$cairn_sysroot/lib/rustlib/$cairn_target/lib"
            if [[ -d "$sysroot_lib" ]]; then
                if ! cairn_outputs_up_to_date "$cairn_files_bin" -- \
                    "$cairn_files_dir/src" \
                    "$cairn_files_dir/Cargo.toml" \
                    "$ROOT_DIR/sdk/cairn-egui/src" \
                    "$ROOT_DIR/sdk/cairn-window/src" \
                    "$sysroot_lib"; then
                    echo "[$tag] Building native egui cairn-files ($cairn_target)..."
                    cargo +cairn build --release \
                        --manifest-path "$cairn_files_dir/Cargo.toml" \
                        --target-dir "$ROOT_DIR/build/rust-cairn-test" \
                        --target "$cairn_target_json" \
                        -Z json-target-spec
                fi
            fi
        fi

        local seed_files_bin=""
        if [[ -s "$cairn_files_bin" ]]; then
            seed_files_bin="$cairn_files_bin"
        elif [[ -s "$cairn_files_alt" ]]; then
            seed_files_bin="$cairn_files_alt"
        fi

        if [[ -n "$seed_files_bin" ]]; then
            echo "[$tag] Seeding cairn-files into $store_img (Start Menu GUI app)..."
            "$seed_bin" put "$store_img" --size-mb "$store_mb" \
                --name cairn-files --kind bin --space system --seal \
                --tag format=elf \
                --tag ui=gui \
                --tag label=Files \
                --tag "desc=Native egui File Explorer" \
                --tag icon=FL \
                --tag caps=fs,store,gui \
                --tag tier=user \
                "$seed_files_bin"
        else
            echo "[$tag] Skipping cairn-files (+cairn toolchain/sysroot for $cairn_target not installed)"
        fi

        # Optional native Rust `std` + `egui` Code Editor (`cairn-edit-gui`) in Start Menu.
        local cairn_edit_dir="$ROOT_DIR/sdk/rust-std/examples/cairn-edit"
        local cairn_edit_bin="$ROOT_DIR/build/rust-cairn-test/$cairn_target/release/cairn-edit-gui"
        local cairn_edit_alt="$cairn_edit_dir/target/$cairn_target/release/cairn-edit-gui"

        if command -v rustup >/dev/null 2>&1 \
            && rustup toolchain list 2>/dev/null | grep -q '^cairn' \
            && [[ -f "$cairn_target_json" ]]; then
            local cairn_sysroot
            cairn_sysroot="$(rustc +cairn --print sysroot 2>/dev/null || true)"
            local sysroot_lib="$cairn_sysroot/lib/rustlib/$cairn_target/lib"
            if [[ -d "$sysroot_lib" ]]; then
                if ! cairn_outputs_up_to_date "$cairn_edit_bin" -- \
                    "$cairn_edit_dir/src" \
                    "$cairn_edit_dir/Cargo.toml" \
                    "$ROOT_DIR/sdk/cairn-egui/src" \
                    "$ROOT_DIR/sdk/cairn-window/src" \
                    "$sysroot_lib"; then
                    echo "[$tag] Building native egui cairn-edit-gui ($cairn_target)..."
                    cargo +cairn build --release \
                        --manifest-path "$cairn_edit_dir/Cargo.toml" \
                        --target-dir "$ROOT_DIR/build/rust-cairn-test" \
                        --target "$cairn_target_json" \
                        -Z json-target-spec
                fi
            fi
        fi

        local seed_edit_bin=""
        if [[ -s "$cairn_edit_bin" ]]; then
            seed_edit_bin="$cairn_edit_bin"
        elif [[ -s "$cairn_edit_alt" ]]; then
            seed_edit_bin="$cairn_edit_alt"
        fi

        if [[ -n "$seed_edit_bin" ]]; then
            echo "[$tag] Seeding cairn-edit-gui as cairn-edit into $store_img (Start Menu GUI app)..."
            "$seed_bin" put "$store_img" --size-mb "$store_mb" \
                --name cairn-edit --kind bin --space system --seal \
                --tag format=elf \
                --tag ui=gui \
                --tag label=Editor \
                --tag "desc=Native egui Code Editor" \
                --tag icon=ED \
                --tag caps=fs,store,gui \
                --tag tier=user \
                "$seed_edit_bin"
        else
            echo "[$tag] Skipping cairn-edit (+cairn toolchain/sysroot for $cairn_target not installed)"
        fi
    fi
}

# cairn_seed_store_cli <arch> [--format]
# Entrypoint for `just seed-store`.
cairn_seed_store_cli() {
    local arch="${1:-aarch64}"
    shift || true
    local force_format=0
    local arg
    for arg in "$@"; do
        case "$arg" in
            --format) force_format=1 ;;
            *)
                echo "[seed-store] Warning: ignoring unknown extra arg '$arg'" >&2
                ;;
        esac
    done

    CAIRN_LOG_TAG="${CAIRN_LOG_TAG:-seed-store}"
    CAIRN_PROFILE="${CAIRN_PROFILE:-cairn-slim}"
    CAIRN_STORE_MB="${CAIRN_STORE_MB:-512}"
    cairn_resolve_profile
    local target
    target="$(cairn_target_for_arch "$arch")"
    local bin_dir="$ROOT_DIR/target/$target/$PROFILE_DIR"
    local store_img="$ROOT_DIR/build/store-$arch.img"
    mkdir -p "$ROOT_DIR/build"

    cairn_ensure_store_seed_bin "$CAIRN_LOG_TAG"
    if [[ "$force_format" == "0" ]]; then
        if cairn_needs_store_seed "$store_img" "$SEED_BIN" 1; then
            force_format="$CAIRN_STORE_NEEDS_FORMAT"
        fi
    fi

    cairn_build_and_seed_stage2 "$arch" "$target" "$bin_dir" "$store_img" "$SEED_BIN" "$force_format"
    "$SEED_BIN" list "$store_img"
}

cairn_write_limine_conf() {
    local esp_dir="$1"
    local cmdline="$2"
    mkdir -p "$esp_dir/boot/limine"
    cat > "$esp_dir/boot/limine/limine.conf" <<EOF
timeout: 0
serial: yes

/Cairn
    protocol: limine
    kaslr: yes
    path: boot():/boot/cairn-kernel.elf
    module_path: boot():/boot/init.elf
    module_cmdline: $cmdline
    module_path: boot():/boot/initrd.tar
EOF
}

# cairn_stage_esp <mode> <arch> <bin_dir> <esp_dir> <cmdline> <stage1_bins...>
# Stages Stage-1 initrd.tar + kernel + init + Limine EFI into esp_dir,
# skipping re-stripping/re-tarring when esp_dir outputs are already newer than inputs.
cairn_stage_esp() {
    local mode="$1"
    local arch="$2"
    local bin_dir="$3"
    local esp_dir="$4"
    local cmdline="$5"
    shift 5
    local stage1_bins=("$@")

    local dep_files=(
        "$ROOT_DIR/userspace/boot.tree"
        "$ROOT_DIR/userspace/net.conf"
        "$EFI_SRC"
        "$bin_dir/cairn-kernel"
        "$bin_dir/init"
        "$ROOT_DIR/scripts/lib-common.sh"
    )
    local b
    for b in "${stage1_bins[@]}"; do
        dep_files+=("$bin_dir/$b")
    done

    # Verify all Stage-1 binaries exist (especially important under --no-build).
    for b in cairn-kernel init "${stage1_bins[@]}"; do
        if [[ ! -f "$bin_dir/$b" ]]; then
            echo "[${CAIRN_LOG_TAG:-cairn}] Error: missing built binary $bin_dir/$b (run without --no-build first)" >&2
            return 1
        fi
    done

    if cairn_outputs_up_to_date \
        "$esp_dir/EFI/BOOT/$EFI_DST" \
        "$esp_dir/boot/cairn-kernel.elf" \
        "$esp_dir/boot/init.elf" \
        "$esp_dir/boot/initrd.tar" \
        "$esp_dir/boot/limine/limine.conf" \
        -- "${dep_files[@]}"; then
        return 0
    fi

    local initrd_stage="$ROOT_DIR/build/initrd-stage-$mode-$arch"
    rm -rf "$initrd_stage" "$esp_dir"
    mkdir -p "$initrd_stage" "$esp_dir/EFI/BOOT" "$esp_dir/boot/limine"

    cp "$ROOT_DIR/userspace/boot.tree" "$initrd_stage/boot.tree"
    cp "$ROOT_DIR/userspace/net.conf" "$initrd_stage/net.conf"
    cairn_ensure_store_seed_bin
    "$SEED_BIN" emit-caps --workspace "$ROOT_DIR" "$initrd_stage/caps.conf" >/dev/null
    for b in "${stage1_bins[@]}"; do
        cp "$bin_dir/$b" "$initrd_stage/$b"
    done
    cairn_strip_elf_dir "$initrd_stage"
    COPYFILE_DISABLE=1 tar --format=ustar -cf "$esp_dir/boot/initrd.tar" -C "$initrd_stage" .

    cp "$EFI_SRC" "$esp_dir/EFI/BOOT/$EFI_DST"
    cp "$bin_dir/cairn-kernel" "$esp_dir/boot/cairn-kernel.elf"
    cp "$bin_dir/init" "$esp_dir/boot/init.elf"
    cairn_write_limine_conf "$esp_dir" "$cmdline"
}

# ---------------------------------------------------------------------------
# QEMU command construction & CLI argument parsing
# ---------------------------------------------------------------------------

cairn_select_qemu_display() {
    local qemu_bin="$1"
    if [[ -n "${CAIRN_DISPLAY:-}" ]]; then
        echo "$CAIRN_DISPLAY"
        return 0
    fi
    case "$(uname -s)" in
        Darwin)
            echo "cocoa"
            ;;
        *)
            local help_out
            help_out="$("$qemu_bin" -display help 2>/dev/null || true)"
            if grep -qx "gtk" <<<"$help_out"; then
                echo "gtk"
            elif grep -qx "sdl" <<<"$help_out"; then
                echo "sdl"
            else
                echo "gtk"
            fi
            ;;
    esac
}

# cairn_build_qemu_base_cmd <arch> <esp_dir> <ext4_img> <store_img> <nvme_img> <mode:shell|gui>
# Populates QEMU_CMD array, ACCEL_LABEL, and DISPLAY_BACKEND.
cairn_build_qemu_base_cmd() {
    local arch="$1"
    local esp_dir="$2"
    local ext4_img="$3"
    local store_img="$4"
    local nvme_img="$5"
    local mode="$6"

    local smp="${CAIRN_SMP:-6}"
    local mem="${CAIRN_MEM:-4G}"

    if [[ "$mode" == "gui" ]]; then
        DISPLAY_BACKEND="$(cairn_select_qemu_display "$QEMU_BIN")"
    else
        DISPLAY_BACKEND="none"
    fi

    local host_os host_arch use_hvf=0
    host_os="$(uname -s)"
    host_arch="$(uname -m)"
    if [[ "$arch" == "aarch64" && "$host_os" == "Darwin" && "$host_arch" == "arm64" && "${CAIRN_TCG:-0}" != "1" ]]; then
        use_hvf=1
    fi

    ACCEL_LABEL="native IOMMU"
    local iommu_opt=",iommu_platform=on"
    QEMU_CMD=()

    case "$arch" in
        aarch64)
            if [[ "$use_hvf" == "1" ]]; then
                ACCEL_LABEL="Apple Silicon HVF + SMMUv3 (-accel hvf -cpu host)"
                QEMU_CMD=(
                    qemu-system-aarch64
                    -M virt,gic-version=3,iommu=smmuv3
                    -accel hvf
                    -cpu host
                    -smp "$smp"
                    -m "$mem"
                    -display "$DISPLAY_BACKEND"
                    -serial mon:stdio
                    -bios "$EDK2_FW"
                )
            else
                QEMU_CMD=(
                    qemu-system-aarch64
                    -M virt,gic-version=3,iommu=smmuv3
                    -cpu cortex-a72
                    -smp "$smp"
                    -m "$mem"
                    -display "$DISPLAY_BACKEND"
                    -serial mon:stdio
                    -bios "$EDK2_FW"
                )
            fi
            ;;
        x86_64)
            QEMU_CMD=(
                qemu-system-x86_64
                -M q35
                -device intel-iommu,intremap=off
                -cpu qemu64,+fsgsbase
                -smp "$smp"
                -m "$mem"
                -display "$DISPLAY_BACKEND"
                -serial mon:stdio
                -no-reboot
                -drive "if=pflash,format=raw,readonly=on,file=$EDK2_FW"
            )
            ;;
        riscv64)
            local riscv_vars="$ROOT_DIR/build/edk2-riscv-vars-$mode.fd"
            cp "$(cairn_find_edk2_fw riscv64-vars)" "$riscv_vars"
            QEMU_CMD=(
                qemu-system-riscv64
                -M virt
                -device riscv-iommu-pci,off=false
                -smp "$smp"
                -m "$mem"
                -display "$DISPLAY_BACKEND"
                -serial mon:stdio
                -drive "if=pflash,format=raw,readonly=on,file=$EDK2_FW"
                -drive "if=pflash,format=raw,file=$riscv_vars"
            )
            ;;
        *)
            echo "[cairn] Error: unsupported arch '$arch'" >&2
            return 1
            ;;
    esac

    QEMU_CMD+=(
        -drive "format=raw,file=fat:rw:$esp_dir,if=none,id=esp"
        -device "virtio-blk-pci,drive=esp,disable-legacy=on${iommu_opt}"
        -drive "format=raw,file=$ext4_img,if=none,id=ext4disk"
        -device "virtio-blk-pci,drive=ext4disk,disable-legacy=on${iommu_opt}"
        -drive "format=raw,file=$store_img,if=none,id=storedisk"
        -device "virtio-blk-pci,drive=storedisk,disable-legacy=on${iommu_opt}"
        -drive "format=raw,file=$nvme_img,if=none,id=nvmedisk"
        -device "nvme,drive=nvmedisk,serial=cairn-nvme0"
        -netdev user,id=net0
        -device "virtio-net-pci,netdev=net0,disable-legacy=on${iommu_opt}"
        -device "virtio-rng-pci,disable-legacy=on${iommu_opt}"
    )

    if [[ "$mode" == "gui" ]]; then
        QEMU_CMD+=(
            -device "virtio-gpu-pci${iommu_opt}"
            -device "virtio-keyboard-pci${iommu_opt}"
            -device "virtio-tablet-pci${iommu_opt}"
        )
    fi

    local audio_drv="${CAIRN_AUDIO_BACKEND:-}"
    if [[ -z "$audio_drv" ]]; then
        if [[ "$(uname -s)" == "Darwin" ]]; then
            audio_drv="coreaudio"
        else
            audio_drv="none"
        fi
    fi

    local hda_codec="hda-duplex"
    if [[ "$audio_drv" == "coreaudio" && "${CAIRN_AUDIO_DUPLEX:-0}" != "1" ]]; then
        # Avoid macOS CoreAudio `Could not create a backend for voice 'adc'` mic-permission warning
        # on output-only interactive sessions (set CAIRN_AUDIO_DUPLEX=1 for mic capture).
        hda_codec="hda-output"
    fi

    QEMU_CMD+=(
        -audiodev "${audio_drv},id=snd0"
        -device ich9-intel-hda
        -device "${hda_codec},audiodev=snd0"
        -device qemu-xhci,id=xhci
        -device usb-kbd,bus=xhci.0
        -device usb-tablet,bus=xhci.0
    )

    if [[ -n "${CAIRN_HOST_SHARE_DIR:-}" ]]; then
        QEMU_CMD+=(
            -fsdev "local,id=hostfs,path=$CAIRN_HOST_SHARE_DIR,security_model=none"
            -device "virtio-9p-pci,fsdev=hostfs,mount_tag=host,disable-legacy=on${iommu_opt}"
        )
    fi
}

cairn_print_run_usage() {
    local prog="$1"
    cat <<EOF
Usage: $prog [aarch64|x86_64|riscv64] [--reseed] [--with-repo] [--host-dir <path>] [--no-build]

Options:
  aarch64|x86_64|riscv64   Target architecture (default: aarch64)
  --reseed                 Rebuild Stage-2 services/SDK/guests and reseed store-<arch>.img
  --with-repo              Mount build/stone-repo-<arch> at /host via 9P2000.L (builds if missing)
  --host-dir <path>        Mount a host directory at /host via 9P2000.L
  --no-build               Skip cargo/SDK builds and boot directly from existing artifacts
  -h, --help               Show this help message
EOF
}

cairn_parse_run_args() {
    local prog="$1"
    shift

    ARCH="aarch64"
    CAIRN_RESEED="${CAIRN_RESEED:-0}"
    CAIRN_WITH_REPO="${CAIRN_WITH_REPO:-0}"
    CAIRN_NO_BUILD="${CAIRN_NO_BUILD:-0}"
    CAIRN_HOST_SHARE_DIR="${CAIRN_HOST_SHARE_DIR:-}"
    local explicit_host_dir=0

    while [[ $# -gt 0 ]]; do
        case "$1" in
            aarch64|x86_64|riscv64)
                ARCH="$1"
                ;;
            --reseed)
                CAIRN_RESEED=1
                ;;
            --with-repo)
                CAIRN_WITH_REPO=1
                ;;
            --no-build)
                CAIRN_NO_BUILD=1
                ;;
            --host-dir)
                if [[ $# -lt 2 || -z "$2" ]]; then
                    echo "Error: --host-dir requires a directory path" >&2
                    cairn_print_run_usage "$prog" >&2
                    exit 1
                fi
                CAIRN_HOST_SHARE_DIR="$2"
                explicit_host_dir=1
                shift
                ;;
            --host-dir=*)
                CAIRN_HOST_SHARE_DIR="${1#--host-dir=}"
                explicit_host_dir=1
                ;;
            -h|--help)
                cairn_print_run_usage "$prog"
                exit 0
                ;;
            *)
                echo "Error: unknown argument '$1'" >&2
                cairn_print_run_usage "$prog" >&2
                exit 1
                ;;
        esac
        shift
    done

    if [[ "$CAIRN_WITH_REPO" == "1" ]]; then
        if [[ "$explicit_host_dir" == "1" ]]; then
            echo "Error: cannot combine --with-repo and --host-dir" >&2
            exit 1
        fi
        CAIRN_HOST_SHARE_DIR="$ROOT_DIR/build/stone-repo-$ARCH"
        if [[ ! -f "$CAIRN_HOST_SHARE_DIR/index.stone" ]]; then
            echo "[${CAIRN_LOG_TAG:-cairn}] Building signed stone repo for $ARCH ($CAIRN_HOST_SHARE_DIR)..."
            "$ROOT_DIR/scripts/build-stone-repo.sh" "$ARCH"
        fi
    fi

    if [[ -n "$CAIRN_HOST_SHARE_DIR" && ! -d "$CAIRN_HOST_SHARE_DIR" ]]; then
        echo "Error: host share directory does not exist: $CAIRN_HOST_SHARE_DIR" >&2
        exit 1
    fi
}

cairn_run_qemu() {
    if [[ "${CAIRN_DRY_RUN:-0}" == "1" ]]; then
        printf '[dry-run] %q' "${QEMU_CMD[0]}"
        local i
        for ((i = 1; i < ${#QEMU_CMD[@]}; i++)); do
            printf ' %q' "${QEMU_CMD[$i]}"
        done
        printf '\n'
        return 0
    fi

    if [[ -t 0 ]]; then
        local old_stty
        old_stty="$(stty -g)"
        trap "stty '$old_stty' 2>/dev/null || stty sane" EXIT
        stty raw -echo
    fi

    "${QEMU_CMD[@]}"
}

# cairn_launch_vm <mode:shell|gui> <prog> [cli_args...]
# Unified Stage-1/Stage-2 build, store seeding, ESP staging, banner, and QEMU launcher
# shared by scripts/run-shell.sh and scripts/run-gui.sh.
cairn_launch_vm() {
    local mode="$1"
    local prog="$2"
    shift 2

    if [[ "$mode" == "gui" ]]; then
        CAIRN_LOG_TAG="${CAIRN_LOG_TAG:-cairn-gui}"
    else
        CAIRN_LOG_TAG="${CAIRN_LOG_TAG:-cairn-sh}"
    fi
    CAIRN_PROFILE="${CAIRN_PROFILE:-cairn-slim}"
    CAIRN_STORE_MB="${CAIRN_STORE_MB:-512}"
    CAIRN_SMP="${CAIRN_SMP:-6}"
    CAIRN_MEM="${CAIRN_MEM:-4G}"

    cairn_parse_run_args "$prog" "$@"
    cairn_resolve_profile
    cairn_ensure_limine "$CAIRN_LOG_TAG"
    cairn_resolve_arch "$ARCH"

    local bin_dir="$ROOT_DIR/target/$TARGET/$PROFILE_DIR"
    local esp_dir="$ROOT_DIR/build/esp-$mode-$ARCH"
    local ext4_img="$ROOT_DIR/build/ext4-$ARCH.img"
    local store_img="$ROOT_DIR/build/store-$ARCH.img"
    local nvme_img="$ROOT_DIR/build/nvme-$ARCH.img"
    SEED_BIN="$ROOT_DIR/tools/cairn-store-seed/target/release/cairn-store-seed"

    cairn_ensure_sparse_disks "$ext4_img" "$nvme_img"

    local stage1_pkgs=("${CAIRN_STAGE1_COMMON_PKGS[@]}")
    local stage1_bins=(broker-svc blk-svc store-svc fs-svc tty-svc)
    local stage1_desc="core services"
    if [[ "$mode" == "gui" ]]; then
        stage1_pkgs+=("${CAIRN_STAGE1_GUI_EXTRA_PKGS[@]}")
        stage1_bins+=(fb-svc term gclock)
        stage1_desc="GUI core services"
    fi

    if [[ "$CAIRN_NO_BUILD" == "1" ]]; then
        if [[ ! -f "$store_img" ]]; then
            echo "[$CAIRN_LOG_TAG] Error: missing $store_img (run without --no-build once to seed it)" >&2
            exit 1
        fi
    else
        cairn_ensure_store_seed_bin "$CAIRN_LOG_TAG"

        local need_seed=0
        if cairn_needs_store_seed "$store_img" "$SEED_BIN" "$CAIRN_RESEED"; then
            need_seed=1
        fi

        if [[ "$need_seed" == "1" ]]; then
            echo "[$CAIRN_LOG_TAG] Building Stage-1 kernel + $stage1_desc for arch=$ARCH ($TARGET, profile=$CAIRN_PROFILE)..."
        else
            echo "[$CAIRN_LOG_TAG] Stage-1 fast build for arch=$ARCH ($TARGET, profile=$CAIRN_PROFILE; reusing store-$ARCH.img)..."
        fi

        local stage1_pkg_flags=()
        cairn_pkg_args stage1_pkg_flags "${stage1_pkgs[@]}"
        RUSTFLAGS="-C relocation-model=pic -C force-frame-pointers=yes" cargo build \
            --manifest-path "$ROOT_DIR/Cargo.toml" \
            ${CARGO_PROFILE_ARGS[@]+"${CARGO_PROFILE_ARGS[@]}"} \
            "${stage1_pkg_flags[@]}" \
            --target "$TARGET"

        if [[ "$need_seed" == "1" ]]; then
            cairn_build_and_seed_stage2 "$ARCH" "$TARGET" "$bin_dir" "$store_img" "$SEED_BIN" "$CAIRN_STORE_NEEDS_FORMAT"
        fi
    fi

    cairn_stage_esp "$mode" "$ARCH" "$bin_dir" "$esp_dir" "$mode" "${stage1_bins[@]}"

    local initrd_bytes initrd_mib store_img_bytes store_img_mib store_obj_count
    initrd_bytes="$(wc -c < "$esp_dir/boot/initrd.tar" | tr -d ' ')"
    initrd_mib="$(awk -v b="$initrd_bytes" 'BEGIN { printf "%.2f MiB", b / 1048576 }')"
    store_img_bytes="$(wc -c < "$store_img" | tr -d ' ')"
    store_img_mib="$(awk -v b="$store_img_bytes" 'BEGIN { printf "%.2f MiB", b / 1048576 }')"
    if [[ -x "$SEED_BIN" ]]; then
        store_obj_count="$("$SEED_BIN" list "$store_img" 2>/dev/null | awk '/^Total:/ { print $2 }')"
    else
        store_obj_count="?"
    fi

    cairn_build_qemu_base_cmd "$ARCH" "$esp_dir" "$ext4_img" "$store_img" "$nvme_img" "$mode"

    echo ""
    echo "============================================================"
    if [[ "$mode" == "gui" ]]; then
        echo "  Cairn OS Graphical Mode ($ARCH, -smp $CAIRN_SMP, -m $CAIRN_MEM, display=$DISPLAY_BACKEND)"
        echo "  VirtIO-GPU + VirtIO-Keyboard + VirtIO-Tablet ($ACCEL_LABEL)"
    else
        echo "  Cairn OS Interactive Shell ($ARCH, -smp $CAIRN_SMP, -m $CAIRN_MEM, $ACCEL_LABEL)"
    fi
    echo "  Two-Stage Boot ($CAIRN_PROFILE): Stage-1 initrd.tar = $initrd_mib ($initrd_bytes B) | Stage-2 store-$ARCH.img = ${store_obj_count:-?} objects ($store_img_mib)"
    if [[ -n "${CAIRN_HOST_SHARE_DIR:-}" ]]; then
        echo "  Host share: $CAIRN_HOST_SHARE_DIR -> /host (VirtIO-9P)"
    fi
    if [[ "$mode" == "gui" ]]; then
        echo "  Tip: Ctrl+A X exits QEMU, Esc/Ctrl+D in GUI drops to serial cairn-sh (pass --reseed to refresh Stage-2 bins)"
    else
        echo "  Tip: Ctrl+A X exits QEMU, or type 'reboot' / 'shutdown' in cairn-sh (pass --reseed to refresh Stage-2 bins)"
    fi
    echo "============================================================"
    echo ""

    cairn_run_qemu
}
