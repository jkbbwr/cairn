#!/usr/bin/env bash
# Scaffold a new Cairn OS Layer-0 application in Rust, C, C++, or Zig.
#
# Usage:
#   scripts/new-app.sh <name> [--lang rust|c|cpp|zig]
#
# Output locations:
#   --lang rust (default): userspace/<name>/  (Cargo.toml, build.rs, src/main.rs)
#   --lang c|cpp|zig:      apps/<name>/       (source + ready-to-run build.sh using sdk/)

set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME=""
LANG="rust"

usage() {
    cat >&2 <<'EOF'
Usage: scripts/new-app.sh <name> [--lang rust|c|cpp|zig]

Examples:
  scripts/new-app.sh greet
  scripts/new-app.sh greet --lang rust
  scripts/new-app.sh hello-c-app --lang c
  scripts/new-app.sh hello-cpp-app --lang cpp
  scripts/new-app.sh hello-zig-app --lang zig
EOF
}

while [[ $# -gt 0 ]]; do
    case "$1" in
        --lang|-l)
            LANG="${2:-}"
            shift 2
            ;;
        --lang=*)
            LANG="${1#*=}"
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        -*)
            echo "[new-app] error: unknown option '$1'" >&2
            usage
            exit 2
            ;;
        *)
            if [[ -z "$NAME" ]]; then
                NAME="$1"
                shift
            else
                echo "[new-app] error: unexpected extra argument '$1'" >&2
                usage
                exit 2
            fi
            ;;
    esac
done

if [[ -z "$NAME" ]]; then
    usage
    exit 2
fi

if [[ ! "$NAME" =~ ^[a-z][a-z0-9_-]*$ ]]; then
    echo "[new-app] error: app name '$NAME' must match ^[a-z][a-z0-9_-]*$" >&2
    exit 2
fi

case "$LANG" in
    rust|c|cpp|zig) ;;
    *)
        echo "[new-app] error: unsupported --lang '$LANG' (expected rust, c, cpp, or zig)" >&2
        exit 2
        ;;
esac

if [[ "$LANG" == "rust" ]]; then
    APP_DIR="$ROOT_DIR/userspace/$NAME"
    if [[ -e "$APP_DIR" ]]; then
        echo "[new-app] error: $APP_DIR already exists" >&2
        exit 1
    fi

    mkdir -p "$APP_DIR/src"

    cat > "$APP_DIR/Cargo.toml" <<EOF
[package]
name = "cairn-$NAME"
version.workspace = true
edition.workspace = true
license.workspace = true

[[bin]]
name = "$NAME"
path = "src/main.rs"

[dependencies]
cairn.workspace = true
EOF

    cat > "$APP_DIR/build.rs" <<'EOF'
use std::env;
use std::path::PathBuf;

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_ARCH");
    println!("cargo:rerun-if-env-changed=CARGO_CFG_TARGET_OS");

    let arch = env::var("CARGO_CFG_TARGET_ARCH").unwrap_or_default();
    let target_os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "none" {
        return;
    }

    let manifest_dir = PathBuf::from(env::var("CARGO_MANIFEST_DIR").unwrap());
    let script = manifest_dir
        .join("..")
        .join(format!("linker-{arch}.ld"));
    if script.exists() {
        println!("cargo:rerun-if-changed={}", script.display());
        println!("cargo:rustc-link-arg=-T{}", script.display());
        println!("cargo:rustc-link-arg=-z");
        println!("cargo:rustc-link-arg=max-page-size=0x1000");
        println!("cargo:rustc-link-arg=-pie");
        println!("cargo:rustc-link-arg=--no-dynamic-linker");
        if arch == "aarch64" || arch == "riscv64" {
            println!("cargo:rustc-link-arg=-z");
            println!("cargo:rustc-link-arg=notext");
        }
    }
}
EOF

    cat > "$APP_DIR/src/main.rs" <<EOF
#![no_std]
#![no_main]

use cairn::prelude::*;
use cairn::std::env;

#[cairn::main]
fn main() -> Result<()> {
    let args = env::args();
    cairn::println!("Hello from $NAME! args={args:?}");
    Ok(())
}
EOF

    cat <<EOF
[new-app] Created Rust Cairn L0 app at userspace/$NAME/
  - userspace/$NAME/Cargo.toml
  - userspace/$NAME/build.rs
  - userspace/$NAME/src/main.rs

Next steps:
  1. Add "userspace/$NAME" to [workspace].members in Cargo.toml
  2. Run in ~1s via direct boot:
       just run-app $NAME
EOF
    exit 0
fi

# Non-Rust SDK apps live in apps/<name>/
APP_DIR="$ROOT_DIR/apps/$NAME"
if [[ -e "$APP_DIR" ]]; then
    echo "[new-app] error: $APP_DIR already exists" >&2
    exit 1
fi
mkdir -p "$APP_DIR"

write_cc_build_sh() {
    local lang="$1"
    local src_file="$2"
    cat > "$APP_DIR/build.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail

APP_DIR="\$(cd "\$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="\$(cd "\$APP_DIR/../.." && pwd)"
ARCH="\${1:-aarch64}"
NAME="$NAME"

case "\$ARCH" in
    aarch64)
        RUST_TARGET="aarch64-unknown-none"
        ZIG_TARGET="aarch64-freestanding-none"
        ARCH_FLAGS=()
        ;;
    x86_64)
        RUST_TARGET="x86_64-unknown-none"
        ZIG_TARGET="x86_64-freestanding-none"
        ARCH_FLAGS=(-mno-red-zone -mno-mmx -mno-sse -mno-sse2)
        ;;
    riscv64)
        RUST_TARGET="riscv64gc-unknown-none-elf"
        ZIG_TARGET="riscv64-freestanding-none"
        ARCH_FLAGS=(-mcpu=generic_rv64+m+a+f+d+c -mabi=lp64d -mcmodel=medany)
        ;;
    *)
        echo "Usage: \$0 [aarch64|x86_64|riscv64]" >&2
        exit 1
        ;;
esac

if command -v rust-lld >/dev/null 2>&1; then
    LLD="rust-lld"
else
    SYSROOT="\$(rustc --print sysroot)"
    LLD="\$(find "\$SYSROOT/lib/rustlib" -name rust-lld -type f 2>/dev/null | head -n 1 || true)"
    [[ -n "\$LLD" ]] || { echo "error: rust-lld not found" >&2; exit 1; }
fi

RT_TARGET_DIR="\$REPO_ROOT/build/sdk-rt-target"
RT_LIB="\$RT_TARGET_DIR/\$RUST_TARGET/release/libcairn_c_rt.a"
if [[ ! -f "\$RT_LIB" ]]; then
    RUSTFLAGS="-C relocation-model=pic" cargo build \\
        --manifest-path "\$REPO_ROOT/sdk/cairn-c-rt/Cargo.toml" \\
        --target-dir "\$RT_TARGET_DIR" \\
        --release \\
        --target "\$RUST_TARGET"
fi

OUT_DIR="\$APP_DIR/build"
mkdir -p "\$OUT_DIR"

EOF

    if [[ "$lang" == "c" ]]; then
        cat >> "$APP_DIR/build.sh" <<EOF
zig cc -std=c11 \\
    -target "\$ZIG_TARGET" \\
    -ffreestanding -fno-builtin -fno-stack-protector -fPIE \\
    -ffunction-sections -fdata-sections -Os -Wall -Wextra -Werror \\
    -I"\$REPO_ROOT/include" \\
    \${ARCH_FLAGS[@]+"\${ARCH_FLAGS[@]}"} \\
    -c "\$APP_DIR/$src_file" \\
    -o "\$OUT_DIR/\$NAME-\$ARCH.o"
EOF
    else
        cat >> "$APP_DIR/build.sh" <<EOF
zig c++ -std=c++20 \\
    -target "\$ZIG_TARGET" \\
    -ffreestanding -fno-builtin -fno-stack-protector -fPIE \\
    -fno-exceptions -fno-rtti -fno-threadsafe-statics -fno-use-cxa-atexit \\
    -ffunction-sections -fdata-sections -Os -Wall -Wextra -Werror \\
    -I"\$REPO_ROOT/include" \\
    \${ARCH_FLAGS[@]+"\${ARCH_FLAGS[@]}"} \\
    -c "\$APP_DIR/$src_file" \\
    -o "\$OUT_DIR/\$NAME-\$ARCH.o"
EOF
    fi

    cat >> "$APP_DIR/build.sh" <<EOF

"\$LLD" -flavor gnu \\
    -T "\$REPO_ROOT/userspace/linker-\$ARCH.ld" \\
    -z max-page-size=0x1000 \\
    --gc-sections --strip-debug \\
    -pie --no-dynamic-linker \\
    -o "\$OUT_DIR/\$NAME-\$ARCH.elf" \\
    "\$OUT_DIR/\$NAME-\$ARCH.o" \\
    "\$RT_LIB"

echo "Built \$OUT_DIR/\$NAME-\$ARCH.elf"
EOF
    chmod +x "$APP_DIR/build.sh"
}

case "$LANG" in
    c)
        cat > "$APP_DIR/main.c" <<EOF
#include "cairn_app.h"

int cairn_main(int argc, const char **argv) {
    (void)argc;
    (void)argv;
    const char msg[] = "Hello from $NAME (C11)!\n";
    (void)cairn_write((const uint8_t *)msg, sizeof(msg) - 1U);
    (void)cairn_flush();
    return 0;
}

CAIRN_MAIN()
EOF
        write_cc_build_sh c main.c
        ;;
    cpp)
        cat > "$APP_DIR/main.cpp" <<EOF
#include "cairn.hpp"

int cairn_main(int argc, const char **argv) {
    (void)argc;
    (void)argv;
    (void)cairn::io::write("Hello from $NAME (C++20)!\n");
    (void)cairn::io::flush();
    return 0;
}

CAIRN_MAIN()
EOF
        write_cc_build_sh cpp main.cpp
        ;;
    zig)
        cat > "$APP_DIR/main.zig" <<EOF
const cairn = @import("cairn");

comptime {
    cairn.entry(main);
}

pub fn main() !void {
    try cairn.io.print("Hello from $NAME (Zig)! domain={d}\n", .{cairn.domainId()});
    try cairn.io.flush();
}
EOF
        cat > "$APP_DIR/build.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail

APP_DIR="\$(cd "\$(dirname "\${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="\$(cd "\$APP_DIR/../.." && pwd)"
ARCH="\${1:-aarch64}"
NAME="$NAME"

case "\$ARCH" in
    aarch64) RUST_TARGET="aarch64-unknown-none" ;;
    x86_64)  RUST_TARGET="x86_64-unknown-none" ;;
    riscv64) RUST_TARGET="riscv64gc-unknown-none-elf" ;;
    *)
        echo "Usage: \$0 [aarch64|x86_64|riscv64]" >&2
        exit 1
        ;;
esac

RT_TARGET_DIR="\$REPO_ROOT/build/sdk-rt-target"
RT_LIB="\$RT_TARGET_DIR/\$RUST_TARGET/release/libcairn_c_rt.a"
if [[ ! -f "\$RT_LIB" ]]; then
    RUSTFLAGS="-C relocation-model=pic" cargo build \\
        --manifest-path "\$REPO_ROOT/sdk/cairn-c-rt/Cargo.toml" \\
        --target-dir "\$RT_TARGET_DIR" \\
        --release \\
        --target "\$RUST_TARGET"
fi

OUT_DIR="\$APP_DIR/build"
mkdir -p "\$OUT_DIR"

(
    cd "\$REPO_ROOT/sdk/zig"
    zig build link \\
        -Darch="\$ARCH" \\
        -Dsource="\$APP_DIR/main.zig" \\
        -Dname="\$NAME-\$ARCH" \\
        -Dcairn-rt="\$RT_LIB" \\
        -Doptimize=ReleaseSmall \\
        --cache-dir "\$OUT_DIR/zig-cache" \\
        -p "\$OUT_DIR/zig-out"
)

cp "\$OUT_DIR/zig-out/bin/\$NAME-\$ARCH.elf" "\$OUT_DIR/\$NAME-\$ARCH.elf"
echo "Built \$OUT_DIR/\$NAME-\$ARCH.elf"
EOF
        chmod +x "$APP_DIR/build.sh"
        ;;
esac

cat <<EOF
[new-app] Created $LANG Cairn L0 app at apps/$NAME/
Next steps:
  1. Build PIE ELF:
       ./apps/$NAME/build.sh aarch64
  2. Run in ~1s via direct boot:
       just run-app apps/$NAME/build/$NAME-aarch64.elf
EOF
