# Cairn OS developer workflow recipes (`just --list` for all commands).

set shell := ["bash", "-euo", "pipefail", "-c"]

# Show all available Cairn recipes
default:
    @just --list

# Check all build/test/runtime prerequisites and report everything missing at once (arch: aarch64 | x86_64 | riscv64 | all)
doctor arch="aarch64" *ARGS:
    ./scripts/doctor.sh {{arch}} {{ARGS}}

# Run all host unit tests and doc-tests across workspace crates
test:
    cargo test

# Run full QEMU CI suite (arch: all | aarch64 | x86_64 | riscv64)
test-qemu arch="all":
    ./scripts/test-qemu.sh {{arch}}

# Run direct booti / OpenSBI -kernel boot test (no EDK2/Limine; arch: all | aarch64 | riscv64)
test-qemu-direct arch="all":
    ./scripts/test-qemu-direct.sh {{arch}}

# Build freestanding C11/POSIX libc sysroot and hello-libc PIE (arch: all | aarch64 | x86_64 | riscv64)
build-libc arch="all":
    ./scripts/build-libc.sh {{arch}}

# Prebuild Rust `std` rlibs and link `+cairn` into rustup (arch: all | aarch64 | x86_64 | riscv64)
install-rust-toolchain arch="all":
    ./scripts/install-rust-toolchain.sh {{arch}}

# Build native Rust `std` sysroot overlay & app (arch: aarch64 | x86_64 | riscv64 | all)
build-rust-std arch="aarch64" manifest="sdk/rust-std/examples/hello-std/Cargo.toml":
    ./scripts/build-rust-std.sh {{arch}} {{manifest}}

# Build the native Rust `std` + `egui` GUI demo using the `+cairn` rustup toolchain
build-egui-demo arch="aarch64":
    cargo +cairn build --release --manifest-path sdk/rust-std/examples/egui-demo/Cargo.toml --target-dir build/rust-cairn-test --target targets/{{ if arch == "riscv64" { "riscv64gc" } else { arch } }}-unknown-cairn.json -Z json-target-spec

# Build the native Rust `std` + `egui` File Explorer & Inspector (`cairn-files`)
build-cairn-files arch="aarch64":
    cargo +cairn build --release --manifest-path sdk/rust-std/examples/cairn-files/Cargo.toml --target-dir build/rust-cairn-test --target targets/{{ if arch == "riscv64" { "riscv64gc" } else { arch } }}-unknown-cairn.json -Z json-target-spec

# Stage Arch Linux ARM (aarch64) glibc + busybox + lua + jq sysroot onto build/ext4-aarch64.img
stage-linux-sysroot *ARGS:
    ./scripts/stage-linux-sysroot.sh {{ARGS}}

# Launch interactive fish-like cairn-sh in QEMU (arch: aarch64 | x86_64 | riscv64; optional --reseed)
shell arch="aarch64" *ARGS:
    ./scripts/run-shell.sh {{arch}} {{ARGS}}

# Launch interactive graphical Cairn OS (VirtIO-GPU + VirtIO-Input + serial) in QEMU (optional --reseed)
gui arch="aarch64" *ARGS:
    ./scripts/run-gui.sh {{arch}} {{ARGS}}

# Run apples-to-apples Host vs Cairn L0/L1/L2 benchmarks (HVF native speed on Apple Silicon)
bench:
    ./scripts/bench-compare.sh

# Run apples-to-apples macOS vs Cairn HTTP/1.1 (httparse) server benchmark
bench-httpd:
    ./scripts/bench-httpd.sh

# Fast ~1s inner dev loop: build & run a single crate or prebuilt .elf via direct -kernel boot
run-app pkg_or_elf *ARGS:
    ./scripts/run-app.sh {{pkg_or_elf}} {{ARGS}}

# Smoke-test a single app via run-app.sh and optionally assert an expected output substring
test-app pkg_or_elf expected="":
    ./scripts/test-app.sh {{pkg_or_elf}} "{{expected}}"

# Side-load a local file into a running Cairn VM via httpd --allow-upload (dest: ext4/... or store/...)
push local_file dest port="8080":
    ./scripts/push-file.sh {{local_file}} {{dest}} {{port}}

# Scaffold a new Cairn L0 app (usage: just new-app <name> [--lang rust|c|cpp|zig])
new-app name *ARGS:
    ./scripts/new-app.sh {{name}} {{ARGS}}

# Launch QEMU paused with GDB stub (-s -S, kaslr: no) and generate build/debug.gdb
debug arch="aarch64":
    ./scripts/debug-qemu.sh {{arch}}

# Symbolize PIE crash PCs using (pc - load_base) against an ELF's symbols & DWARF info
sym elf load_base_hex +PC_HEX:
    python3 ./scripts/cairn-sym.py {{elf}} {{load_base_hex}} {{PC_HEX}}

# Run the host-side stone package CLI (pack, sign, verify, inspect .stone bundles)
stone-host *ARGS:
    cargo run --quiet --manifest-path tools/stone-cli/Cargo.toml -- {{ARGS}}

# Build Ed25519-signed cairn-core .stone package repo (ports, cairn-sdk, doom, -src + index.stone)
stone-repo arch="aarch64":
    ./scripts/build-stone-repo.sh {{arch}}

# Build kernel + all userspace ELFs for a single architecture
build arch="aarch64":
    ROOT_DIR="$PWD" bash -euo pipefail -c 'source scripts/lib-common.sh; cairn_build_all "$1" dev' _ "{{arch}}"

# Build kernel + all userspace ELFs with the slim size-optimized profile (`cairn-slim`)
build-slim arch="aarch64":
    ROOT_DIR="$PWD" bash -euo pipefail -c 'source scripts/lib-common.sh; cairn_build_all "$1" cairn-slim' _ "{{arch}}"

# Build slim Stage-2 binaries and seed them into build/store-<arch>.img (64 MiB default) via lib-common.sh
seed-store arch="aarch64" *ARGS:
    ROOT_DIR="$PWD" bash -euo pipefail -c 'source scripts/lib-common.sh; cairn_seed_store_cli "$@"' _ "{{arch}}" {{ARGS}}

# Build kernel + all userspace ELFs for all 3 architectures
build-all: (build "aarch64") (build "x86_64") (build "riscv64")

# Strict -D warnings check across host tests and all 3 bare-metal targets
check-all:
    RUSTFLAGS="-D warnings" cargo test --no-run
    ROOT_DIR="$PWD" bash -euo pipefail -c 'source scripts/lib-common.sh; for a in aarch64 x86_64 riscv64; do cairn_check_all "$a"; done'

# Run clippy across all host-testable workspace crates
clippy:
    cargo clippy --all-targets -- -D warnings

# Verify C11 (cairn.h, cairn_app.h) and C++20 (cairn.hpp) SDK headers compile cleanly
check-c-header:
    cc -std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude -fsyntax-only -x c - <<< '#include <cairn.h>'
    cc -std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude -fsyntax-only -x c - <<< '#include <cairn_app.h>'
    c++ -std=c++11 -Wall -Wextra -Wpedantic -Werror -Iinclude -fsyntax-only -x c++ - <<< '#include <cairn.h>'
    c++ -std=c++20 -Wall -Wextra -Wpedantic -Werror -fno-exceptions -fno-rtti -ffreestanding -Iinclude -fsyntax-only -x c++ - <<< '#include <cairn.hpp>'

# Print the single workspace version (from Cargo.toml)
version:
    @awk -F'"' '/^\[workspace\.package\]/{in_pkg=1} in_pkg && /^version =/{print $2; exit}' Cargo.toml

# Bump the single workspace version in Cargo.toml (usage: just bump-version 0.2.0)
bump-version new_version:
    #!/usr/bin/env bash
    set -euo pipefail
    if [[ ! "{{new_version}}" =~ ^[0-9]+\.[0-9]+\.[0-9]+([+-][0-9A-Za-z.-]+)?$ ]]; then
      echo "Invalid SemVer: {{new_version}}" >&2
      exit 1
    fi
    python3 -c '
    import re, pathlib
    p = pathlib.Path("Cargo.toml")
    s = p.read_text()
    out, n = re.subn(r"(\[workspace\.package\][^\[]*?version\s*=\s*\")[^\"]+(\")", r"\g<1>{{new_version}}\g<2>", s, count=1, flags=re.S)
    assert n == 1, "failed to locate [workspace.package] version"
    p.write_text(out)
    '
    echo "Bumped Cairn workspace version to {{new_version}}"

# Reset persistent shell disk images for an architecture (ext4 + cairn-store)
reset-disks arch="aarch64":
    rm -f build/ext4-{{arch}}.img build/store-{{arch}}.img
    @echo "Removed persistent disks for {{arch}} (will re-format cleanly on next 'just shell {{arch}}')"

# Show recent Jujutsu history
log:
    jj --no-pager log --limit 10

# Clean build artifacts (keeps cached Limine binaries in build/limine)
clean:
    cargo clean
    rm -rf build/esp-* build/initrd-* build/test-*.log build/ext4-*.img build/store-*.img build/run-app build/debug.gdb
