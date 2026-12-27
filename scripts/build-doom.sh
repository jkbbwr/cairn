#!/usr/bin/env bash
set -euo pipefail

# Build official id Software DOOM (linuxdoom-1.10) pure-C Layer-0 native port
# (`CAIRN_ABI\0N0`) for Cairn OS into build/ports/doom-<arch>.elf.
#
# Usage:
#   scripts/build-doom.sh <aarch64|x86_64|riscv64|all>

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

TARGET_ARG="${1:-all}"
DOOM_UPSTREAM="$REPO_ROOT/ports/doom/upstream/linuxdoom-1.10"
DOOM_CAIRN="$REPO_ROOT/ports/doom/cairn"
LIBC_INC="$REPO_ROOT/sdk/cairn-libc/include"
LIBC_SRC="$REPO_ROOT/sdk/cairn-libc/src"

for tool in zig cargo; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "error: required tool '$tool' not found in PATH" >&2
        exit 1
    fi
done

if [[ ! -f "$DOOM_UPSTREAM/d_main.c" ]]; then
    echo "error: missing upstream linuxdoom-1.10 sources in $DOOM_UPSTREAM" >&2
    exit 1
fi

SYSROOT="$(rustc --print sysroot)"

if command -v rust-lld >/dev/null 2>&1; then
    LLD="rust-lld"
else
    LLD="$(find "$SYSROOT/lib/rustlib" -name rust-lld -type f 2>/dev/null | head -n 1 || true)"
    if [[ -z "$LLD" ]]; then
        echo "error: rust-lld not found in PATH or rustc sysroot" >&2
        exit 1
    fi
fi

if command -v llvm-strip >/dev/null 2>&1; then
    LLVM_STRIP="llvm-strip"
else
    LLVM_STRIP="$(find "$SYSROOT/lib/rustlib" -name llvm-strip -type f 2>/dev/null | head -n 1 || true)"
fi

if command -v nproc >/dev/null 2>&1; then
    NCPU="$(nproc)"
elif command -v sysctl >/dev/null 2>&1; then
    NCPU="$(sysctl -n hw.ncpu)"
else
    NCPU=4
fi

DOOM_CORE_SRCS=(
    am_map.c d_items.c d_main.c d_net.c doomdef.c doomstat.c dstrings.c
    f_finale.c f_wipe.c g_game.c hu_lib.c hu_stuff.c info.c
    m_argv.c m_bbox.c m_cheat.c m_fixed.c m_menu.c m_misc.c m_random.c m_swap.c
    p_ceilng.c p_doors.c p_enemy.c p_floor.c p_inter.c p_lights.c p_map.c
    p_maputl.c p_mobj.c p_plats.c p_pspr.c p_saveg.c p_setup.c p_sight.c
    p_spec.c p_switch.c p_telept.c p_tick.c p_user.c
    r_bsp.c r_data.c r_draw.c r_main.c r_plane.c r_segs.c r_sky.c r_things.c
    s_sound.c sounds.c st_lib.c st_stuff.c tables.c v_video.c w_wad.c
    wi_stuff.c z_zone.c
)

CAIRN_PORT_SRCS=(
    cairn_start.c
    cairn_wad_io.c
    i_net.c
    i_sound.c
    i_system.c
    i_video.c
    opl_mus.c
)

LIBC_SRCS=(
    ctype.c
    errno.c
    math.c
    stdio.c
    stdlib.c
    string.c
    time.c
)

BUILT_ELFS=()

build_arch() {
    local arch="$1"
    local rust_target zig_target linker_script
    local cc_arch_flags=()

    case "$arch" in
        aarch64)
            rust_target="aarch64-unknown-none"
            zig_target="aarch64-freestanding-none"
            linker_script="$REPO_ROOT/userspace/linker-aarch64.ld"
            ;;
        x86_64)
            rust_target="x86_64-unknown-none"
            zig_target="x86_64-freestanding-none"
            linker_script="$REPO_ROOT/userspace/linker-x86_64.ld"
            cc_arch_flags=(-mno-red-zone -mcmodel=small)
            ;;
        riscv64)
            rust_target="riscv64gc-unknown-none-elf"
            zig_target="riscv64-freestanding-none"
            linker_script="$REPO_ROOT/userspace/linker-riscv64.ld"
            cc_arch_flags=(-mcpu=generic_rv64+m+a+f+d+c -mabi=lp64d -mcmodel=medany)
            ;;
        *)
            echo "error: unsupported arch '$arch' (expected aarch64, x86_64, riscv64, or all)" >&2
            exit 1
            ;;
    esac

    local out_dir="$REPO_ROOT/build/ports"
    local build_dir="$REPO_ROOT/build/doom-build-$arch"
    local obj_dir="$build_dir/obj"
    local rt_target_dir="$REPO_ROOT/build/sdk-rt-target"
    mkdir -p "$out_dir" "$obj_dir" "$rt_target_dir"

    echo "==> [$arch] Building cairn-c-rt staticlib ($rust_target)"
    RUSTFLAGS="-C relocation-model=pic" cargo build \
        --manifest-path "$REPO_ROOT/sdk/cairn-c-rt/Cargo.toml" \
        --target-dir "$rt_target_dir" \
        --release \
        --target "$rust_target"

    local rt_lib="$rt_target_dir/$rust_target/release/libcairn_c_rt.a"
    if [[ ! -f "$rt_lib" ]]; then
        echo "error: missing staticlib $rt_lib" >&2
        exit 1
    fi

    local common_flags=(
        -target "$zig_target"
        -std=gnu11
        -ffreestanding
        -fno-builtin
        -fno-stack-protector
        -fno-sanitize=undefined
        -fPIE
        -ffunction-sections
        -fdata-sections
        -O2
        -DNDEBUG
        -DNORMALUNIX
        -nostdinc
        -I"$LIBC_INC"
        -I"$REPO_ROOT/include"
        -I"$LIBC_SRC"
        -I"$DOOM_UPSTREAM"
        -I"$DOOM_CAIRN"
    )
    if [[ ${#cc_arch_flags[@]} -gt 0 ]]; then
        common_flags+=("${cc_arch_flags[@]}")
    fi

    echo "==> [$arch] Compiling linuxdoom-1.10 + Cairn backend + cairn-libc ($NCPU parallel jobs)"
    local objs=()
    local compile_list="$build_dir/compile_tasks.txt"
    : > "$compile_list"

    local s
    for s in "${DOOM_CORE_SRCS[@]}"; do
        local obj="$obj_dir/doom_${s%.c}.o"
        objs+=("$obj")
        printf 'upstream\t%s\t%s\n' "$DOOM_UPSTREAM/$s" "$obj" >> "$compile_list"
    done
    for s in "${CAIRN_PORT_SRCS[@]}"; do
        local obj="$obj_dir/cairn_${s%.c}.o"
        objs+=("$obj")
        printf 'port\t%s\t%s\n' "$DOOM_CAIRN/$s" "$obj" >> "$compile_list"
    done
    for s in "${LIBC_SRCS[@]}"; do
        local obj="$obj_dir/libc_${s%.c}.o"
        objs+=("$obj")
        printf 'libc\t%s\t%s\n' "$LIBC_SRC/$s" "$obj" >> "$compile_list"
    done

    local pids=()
    local failed=0
    while IFS=$'\t' read -r kind src obj; do
        local extra_flags=()
        case "$kind" in
            upstream)
                extra_flags=(
                    -Wno-everything
                )
                ;;
            port)
                extra_flags=(
                    -Wall
                    -Wextra
                    -Wno-unused-parameter
                    -Werror
                )
                ;;
            libc)
                extra_flags=(
                    -Wall
                    -Wextra
                    -Werror
                )
                ;;
        esac

        zig cc "${common_flags[@]}" "${extra_flags[@]}" -c "$src" -o "$obj" &
        pids+=($!)

        if [[ ${#pids[@]} -ge $NCPU ]]; then
            if ! wait "${pids[0]}"; then
                failed=1
            fi
            pids=("${pids[@]:1}")
            if [[ $failed -ne 0 ]]; then
                break
            fi
        fi
    done < "$compile_list"

    for pid in "${pids[@]}"; do
        if ! wait "$pid"; then
            failed=1
        fi
    done

    if [[ $failed -ne 0 ]]; then
        echo "error: [$arch] compilation failed" >&2
        exit 1
    fi

    local out_elf="$out_dir/doom-$arch.elf"
    echo "==> [$arch] Linking $out_elf"
    "$LLD" -flavor gnu \
        -T "$linker_script" \
        --gc-sections \
        -z max-page-size=0x1000 \
        -pie \
        --no-dynamic-linker \
        -o "$out_elf" \
        "${objs[@]}" \
        "$rt_lib"

    if [[ -n "$LLVM_STRIP" ]]; then
        "$LLVM_STRIP" --strip-debug "$out_elf"
    fi

    BUILT_ELFS+=("$out_elf")
}

case "$TARGET_ARG" in
    all)
        build_arch aarch64
        build_arch x86_64
        build_arch riscv64
        ;;
    aarch64|x86_64|riscv64)
        build_arch "$TARGET_ARG"
        ;;
    *)
        echo "Usage: $0 <aarch64|x86_64|riscv64|all>" >&2
        exit 1
        ;;
esac

echo ""
echo "==> Built DOOM pure-C L0 binaries (exact sizes):"
for elf in "${BUILT_ELFS[@]}"; do
    bytes="$(wc -c < "$elf" | tr -d ' ')"
    kib="$(( (bytes + 1023) / 1024 ))"
    printf "  %-48s %10s bytes (%s KiB)\n" "${elf#$REPO_ROOT/}" "$bytes" "$kib"
done
