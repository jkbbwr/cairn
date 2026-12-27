#!/usr/bin/env bash
set -euo pipefail

# Build standalone MicroPython (Python 3 VM + compiler + GC + interactive REPL)
# for Cairn OS into build/sdk-bins-<arch>/python.elf.
#
# Usage:
#   scripts/build-micropython.sh <aarch64|x86_64|riscv64|all>

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

# shellcheck source=scripts/lib-common.sh
source "$REPO_ROOT/scripts/lib-common.sh"

TARGET_ARG="${1:-all}"
MPY_TAG="v1.24.1"
MPY_DIR="$REPO_ROOT/build/micropython"
PORT_DIR="$REPO_ROOT/ports/micropython"
LLD=""
NCPU=""
ZIG_LIB_DIR=""

ensure_toolchain() {
    if [[ -n "$LLD" ]]; then
        return 0
    fi
    local tool
    for tool in zig cargo python3 git; do
        if ! command -v "$tool" >/dev/null 2>&1; then
            echo "error: required tool '$tool' not found in PATH" >&2
            exit 1
        fi
    done

    if command -v rust-lld >/dev/null 2>&1; then
        LLD="rust-lld"
    else
        local sysroot
        sysroot="$(rustc --print sysroot)"
        LLD="$(find "$sysroot/lib/rustlib" -name rust-lld -type f 2>/dev/null | head -n 1 || true)"
        if [[ -z "$LLD" ]]; then
            echo "error: rust-lld not found in PATH or rustc sysroot" >&2
            exit 1
        fi
    fi

    if [[ ! -d "$MPY_DIR/py" ]]; then
        echo "==> Cloning upstream MicroPython ($MPY_TAG) into build/micropython"
        mkdir -p "$REPO_ROOT/build"
        git clone --depth=1 --branch "$MPY_TAG" https://github.com/micropython/micropython.git "$MPY_DIR"
    fi

    if command -v nproc >/dev/null 2>&1; then
        NCPU="$(nproc)"
    elif command -v sysctl >/dev/null 2>&1; then
        NCPU="$(sysctl -n hw.ncpu)"
    else
        NCPU=4
    fi

    ZIG_LIB_DIR="$(zig env | sed -n 's/.*\.lib_dir = "\([^"]*\)".*/\1/p' | head -n 1)"
    if [[ -z "$ZIG_LIB_DIR" || ! -d "$ZIG_LIB_DIR/include" ]]; then
        echo "error: failed to locate zig builtin include directory from 'zig env'" >&2
        exit 1
    fi
}

# Core MicroPython py/*.c sources (matches py/py.mk PY_CORE_O_BASENAME)
PY_CORE_SRCS=(
    py/mpstate.c
    py/nlr.c
    py/nlrx86.c
    py/nlrx64.c
    py/nlrthumb.c
    py/nlraarch64.c
    py/nlrmips.c
    py/nlrpowerpc.c
    py/nlrxtensa.c
    py/nlrrv32.c
    py/nlrrv64.c
    py/nlrsetjmp.c
    py/malloc.c
    py/gc.c
    py/pystack.c
    py/qstr.c
    py/vstr.c
    py/mpprint.c
    py/unicode.c
    py/mpz.c
    py/reader.c
    py/lexer.c
    py/parse.c
    py/scope.c
    py/compile.c
    py/emitcommon.c
    py/emitbc.c
    py/asmbase.c
    py/asmx64.c
    py/emitnx64.c
    py/asmx86.c
    py/emitnx86.c
    py/asmthumb.c
    py/emitnthumb.c
    py/emitinlinethumb.c
    py/asmarm.c
    py/emitnarm.c
    py/asmxtensa.c
    py/emitnxtensa.c
    py/emitinlinextensa.c
    py/emitnxtensawin.c
    py/asmrv32.c
    py/emitnrv32.c
    py/emitndebug.c
    py/formatfloat.c
    py/parsenumbase.c
    py/parsenum.c
    py/emitglue.c
    py/persistentcode.c
    py/runtime.c
    py/runtime_utils.c
    py/scheduler.c
    py/nativeglue.c
    py/pairheap.c
    py/ringbuf.c
    py/cstack.c
    py/stackctrl.c
    py/argcheck.c
    py/warning.c
    py/profile.c
    py/map.c
    py/obj.c
    py/objarray.c
    py/objattrtuple.c
    py/objbool.c
    py/objboundmeth.c
    py/objcell.c
    py/objclosure.c
    py/objcomplex.c
    py/objdeque.c
    py/objdict.c
    py/objenumerate.c
    py/objexcept.c
    py/objfilter.c
    py/objfloat.c
    py/objfun.c
    py/objgenerator.c
    py/objgetitemiter.c
    py/objint.c
    py/objint_longlong.c
    py/objint_mpz.c
    py/objlist.c
    py/objmap.c
    py/objmodule.c
    py/objobject.c
    py/objpolyiter.c
    py/objproperty.c
    py/objnone.c
    py/objnamedtuple.c
    py/objrange.c
    py/objreversed.c
    py/objringio.c
    py/objset.c
    py/objsingleton.c
    py/objslice.c
    py/objstr.c
    py/objstrunicode.c
    py/objstringio.c
    py/objtuple.c
    py/objtype.c
    py/objzip.c
    py/opmethods.c
    py/sequence.c
    py/stream.c
    py/binary.c
    py/builtinimport.c
    py/builtinevex.c
    py/builtinhelp.c
    py/modarray.c
    py/modbuiltins.c
    py/modcollections.c
    py/modgc.c
    py/modio.c
    py/modmath.c
    py/modcmath.c
    py/modmicropython.c
    py/modstruct.c
    py/modsys.c
    py/moderrno.c
    py/modthread.c
    py/vm.c
    py/bc.c
    py/showbc.c
    py/repl.c
    py/smallint.c
    py/frozenmod.c
)

EXT_SHARED_SRCS=(
    extmod/modtime.c
    extmod/modjson.c
    extmod/modrandom.c
    extmod/modbinascii.c
    extmod/modhashlib.c
    extmod/modre.c
    extmod/modselect.c
    extmod/modasyncio.c
    shared/libc/printf.c
    shared/readline/readline.c
    shared/runtime/pyexec.c
    shared/runtime/sys_stdio_mphal.c
)

LIBM_DBL_SRCS=(
    lib/libm_dbl/__cos.c
    lib/libm_dbl/__expo2.c
    lib/libm_dbl/__fpclassify.c
    lib/libm_dbl/__rem_pio2.c
    lib/libm_dbl/__rem_pio2_large.c
    lib/libm_dbl/__signbit.c
    lib/libm_dbl/__sin.c
    lib/libm_dbl/__tan.c
    lib/libm_dbl/acos.c
    lib/libm_dbl/acosh.c
    lib/libm_dbl/asin.c
    lib/libm_dbl/asinh.c
    lib/libm_dbl/atan.c
    lib/libm_dbl/atan2.c
    lib/libm_dbl/atanh.c
    lib/libm_dbl/ceil.c
    lib/libm_dbl/cos.c
    lib/libm_dbl/cosh.c
    lib/libm_dbl/copysign.c
    lib/libm_dbl/erf.c
    lib/libm_dbl/exp.c
    lib/libm_dbl/expm1.c
    lib/libm_dbl/floor.c
    lib/libm_dbl/fmod.c
    lib/libm_dbl/frexp.c
    lib/libm_dbl/ldexp.c
    lib/libm_dbl/lgamma.c
    lib/libm_dbl/log.c
    lib/libm_dbl/log10.c
    lib/libm_dbl/log1p.c
    lib/libm_dbl/modf.c
    lib/libm_dbl/nearbyint.c
    lib/libm_dbl/pow.c
    lib/libm_dbl/rint.c
    lib/libm_dbl/round.c
    lib/libm_dbl/scalbn.c
    lib/libm_dbl/sin.c
    lib/libm_dbl/sinh.c
    lib/libm_dbl/sqrt.c
    lib/libm_dbl/tan.c
    lib/libm_dbl/tanh.c
    lib/libm_dbl/tgamma.c
    lib/libm_dbl/trunc.c
)

PORT_SRCS=(
    main.c
    modcairn.c
    mphalport.c
    cairn_libc.c
)

build_arch() {
    local arch="$1"
    local rust_target zig_target linker_script
    local cc_arch_flags=()
    local pp_arch_flags=()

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
            pp_arch_flags=(-mno-red-zone -mcmodel=small)
            ;;
        riscv64)
            rust_target="riscv64gc-unknown-none-elf"
            zig_target="riscv64-freestanding-none"
            linker_script="$REPO_ROOT/userspace/linker-riscv64.ld"
            cc_arch_flags=(-mcpu=generic_rv64+m+a+f+d+c -mabi=lp64d -mcmodel=medany)
            pp_arch_flags=(-mabi=lp64d -mcmodel=medany)
            ;;
        *)
            echo "error: unsupported arch '$arch' (expected aarch64, x86_64, riscv64, or all)" >&2
            exit 1
            ;;
    esac

    local out_dir="$REPO_ROOT/build/sdk-bins-$arch"
    local build_dir="$REPO_ROOT/build/micropython-build-$arch"
    local genhdr="$build_dir/genhdr"
    local obj_dir="$build_dir/obj"
    local rt_target_dir="$REPO_ROOT/build/sdk-rt-target"

    if cairn_outputs_up_to_date \
        "$out_dir/python.elf" \
        -- \
        "$PORT_DIR" \
        "$REPO_ROOT/sdk/cairn-c-rt/src" \
        "$REPO_ROOT/sdk/cairn-c-rt/Cargo.toml" \
        "$REPO_ROOT/sdk/cairn-libc" \
        "$REPO_ROOT/include" \
        "$linker_script" \
        "$REPO_ROOT/crates/cairn-abi/src" \
        "$REPO_ROOT/crates/cairn-rt/src" \
        "$REPO_ROOT/crates/cairn-std/src" \
        "$REPO_ROOT/crates/cairn-svc/src" \
        "$REPO_ROOT/scripts/build-micropython.sh"; then
        echo "==> [$arch] micropython up-to-date (skip; set CAIRN_FORCE_REBUILD=1 to rebuild)"
        return 0
    fi

    ensure_toolchain
    mkdir -p "$out_dir" "$genhdr" "$obj_dir" "$rt_target_dir"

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
        -std=c11
        -ffreestanding
        -fno-builtin
        -fno-stack-protector
        -fno-sanitize=undefined
        -fPIE
        -ffunction-sections
        -fdata-sections
        -Os
        -DNDEBUG
        -isystem "$ZIG_LIB_DIR/include"
        -I"$PORT_DIR"
        -I"$PORT_DIR/libc_include"
        -I"$MPY_DIR"
        -I"$build_dir"
        -I"$REPO_ROOT/include"
    )
    local pp_flags=("${common_flags[@]}")
    if [[ ${#pp_arch_flags[@]} -gt 0 ]]; then
        pp_flags+=("${pp_arch_flags[@]}")
    fi
    if [[ ${#cc_arch_flags[@]} -gt 0 ]]; then
        common_flags+=("${cc_arch_flags[@]}")
    fi

    echo "==> [$arch] Generating MicroPython headers (mpversion, qstr, moduledefs, root_pointers)"
    (cd "$MPY_DIR" && python3 py/makeversionhdr.py "$genhdr/mpversion.h")

    # Collect all sources containing QSTR / module / root-pointer definitions
    local qstr_sources=()
    local s
    for s in "${PY_CORE_SRCS[@]}"; do
        case "$s" in
            py/nlr*) continue ;;
        esac
        qstr_sources+=("$MPY_DIR/$s")
    done
    for s in "${EXT_SHARED_SRCS[@]}"; do
        qstr_sources+=("$MPY_DIR/$s")
    done
    qstr_sources+=("$PORT_DIR/main.c" "$PORT_DIR/modcairn.c")

    rm -rf "$genhdr/qstr" "$genhdr/module" "$genhdr/root_pointer"
    python3 "$MPY_DIR/py/makeqstrdefs.py" \
        pp zig cc -E \
        output "$genhdr/qstr.i.last" \
        cflags "${pp_flags[@]}" -DNO_QSTR \
        cxxflags \
        sources "${qstr_sources[@]}" \
        dependencies "$MPY_DIR/py/mpconfig.h" "$PORT_DIR/mpconfigport.h" \
        changed_sources "${qstr_sources[@]}"

    python3 "$MPY_DIR/py/makeqstrdefs.py" split qstr "$genhdr/qstr.i.last" "$genhdr/qstr" _
    python3 "$MPY_DIR/py/makeqstrdefs.py" cat qstr _ "$genhdr/qstr" "$genhdr/qstrdefs.collected.h"

    python3 "$MPY_DIR/py/makeqstrdefs.py" split module "$genhdr/qstr.i.last" "$genhdr/module" _
    python3 "$MPY_DIR/py/makeqstrdefs.py" cat module _ "$genhdr/module" "$genhdr/moduledefs.collected"
    python3 "$MPY_DIR/py/makemoduledefs.py" "$genhdr/moduledefs.collected" > "$genhdr/moduledefs.h"

    python3 "$MPY_DIR/py/makeqstrdefs.py" split root_pointer "$genhdr/qstr.i.last" "$genhdr/root_pointer" _
    python3 "$MPY_DIR/py/makeqstrdefs.py" cat root_pointer _ "$genhdr/root_pointer" "$genhdr/root_pointers.collected"
    python3 "$MPY_DIR/py/make_root_pointers.py" "$genhdr/root_pointers.collected" > "$genhdr/root_pointers.h"

    cat "$MPY_DIR/py/qstrdefs.h" "$PORT_DIR/qstrdefsport.h" "$genhdr/qstrdefs.collected.h" \
        | sed 's/^Q(.*)/"&"/' \
        | zig cc -E "${pp_flags[@]}" -x c - \
        | sed 's/^"\(Q(.*)\)"/\1/' > "$genhdr/qstrdefs.preprocessed.h"
    python3 "$MPY_DIR/py/makeqstrdata.py" "$genhdr/qstrdefs.preprocessed.h" > "$genhdr/qstrdefs.generated.h"

    echo "==> [$arch] Compiling MicroPython sources ($NCPU parallel jobs)"
    local objs=()
    local compile_list="$build_dir/compile_tasks.txt"
    : > "$compile_list"

    for s in "${PY_CORE_SRCS[@]}" "${EXT_SHARED_SRCS[@]}"; do
        local obj="$obj_dir/${s%.c}.o"
        mkdir -p "$(dirname "$obj")"
        objs+=("$obj")
        printf 'upstream\t%s\t%s\n' "$MPY_DIR/$s" "$obj" >> "$compile_list"
    done
    for s in "${LIBM_DBL_SRCS[@]}"; do
        local obj="$obj_dir/${s%.c}.o"
        mkdir -p "$(dirname "$obj")"
        objs+=("$obj")
        printf 'libm\t%s\t%s\n' "$MPY_DIR/$s" "$obj" >> "$compile_list"
    done
    for s in "${PORT_SRCS[@]}"; do
        local obj="$obj_dir/port/${s%.c}.o"
        mkdir -p "$(dirname "$obj")"
        objs+=("$obj")
        printf 'port\t%s\t%s\n' "$PORT_DIR/$s" "$obj" >> "$compile_list"
    done

    local pids=()
    local failed=0
    while IFS=$'\t' read -r kind src obj; do
        local extra_flags=()
        case "$kind" in
            upstream)
                extra_flags=(-Wno-unused-parameter -Wno-sign-compare -Wno-missing-field-initializers)
                ;;
            libm)
                extra_flags=(-Wno-unused-parameter -Wno-sign-compare -Wno-double-promotion -Wno-float-conversion -Wno-uninitialized -Wno-shift-negative-value)
                ;;
            port)
                extra_flags=(-Wall -Wextra -Wno-unused-parameter -Werror)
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

    echo "==> [$arch] Linking $out_dir/python.elf"
    "$LLD" -flavor gnu \
        -T "$linker_script" \
        --gc-sections \
        --strip-debug \
        -pie \
        --no-dynamic-linker \
        -o "$out_dir/python.elf" \
        "${objs[@]}" \
        "$rt_lib"

    ls -lh "$out_dir/python.elf"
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
