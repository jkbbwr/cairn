# Cairn OS developer workflow recipes (`just --list` for all commands).

set shell := ["bash", "-euo", "pipefail", "-c"]

# Show all available Cairn recipes
default:
    @just --list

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

# Launch interactive fish-like cairn-sh in QEMU (arch: aarch64 | x86_64 | riscv64)
shell arch="aarch64":
    ./scripts/run-shell.sh {{arch}}

# Launch interactive graphical Cairn OS (VirtIO-GPU + VirtIO-Input + serial) in QEMU
gui arch="aarch64":
    ./scripts/run-gui.sh {{arch}}

# Run apples-to-apples Host vs Cairn L0/L1/L2 benchmarks (HVF native speed on Apple Silicon)
bench:
    ./scripts/bench-compare.sh

# Build kernel + all userspace ELFs for a single architecture
build arch="aarch64":
    #!/usr/bin/env bash
    set -euo pipefail
    case "{{arch}}" in
      aarch64)
        RUSTFLAGS="-C relocation-model=pic" cargo build -p cairn-kernel -p cairn-init -p cairn-ping -p cairn-pong -p cairn-fault-probe -p cairn-virtio-blk -p cairn-blk-svc -p cairn-tty-svc -p cairn-net-svc -p cairn-smp-probe -p cairn-brokerd -p cairn-dmesg -p cairn-top -p cairn-lspci -p cairn-edit -p cairn-httpd -p cairn-sh-bin -p cairn-stone -p cairn-store-svc -p cairn-fb-svc -p cairn-term -p cairn-linux-emu -p cairn-bench --target aarch64-unknown-none
        ;;
      x86_64)
        RUSTFLAGS="-C relocation-model=pic" cargo build -p cairn-kernel -p cairn-init -p cairn-ping -p cairn-pong -p cairn-fault-probe -p cairn-virtio-blk -p cairn-blk-svc -p cairn-tty-svc -p cairn-net-svc -p cairn-smp-probe -p cairn-brokerd -p cairn-dmesg -p cairn-top -p cairn-lspci -p cairn-edit -p cairn-httpd -p cairn-sh-bin -p cairn-stone -p cairn-store-svc -p cairn-fb-svc -p cairn-term -p cairn-linux-emu -p cairn-bench --target x86_64-unknown-none
        ;;
      riscv64)
        RUSTFLAGS="-C relocation-model=pic" cargo build -p cairn-kernel -p cairn-init -p cairn-ping -p cairn-pong -p cairn-fault-probe -p cairn-virtio-blk -p cairn-blk-svc -p cairn-tty-svc -p cairn-net-svc -p cairn-smp-probe -p cairn-brokerd -p cairn-dmesg -p cairn-top -p cairn-lspci -p cairn-edit -p cairn-httpd -p cairn-sh-bin -p cairn-stone -p cairn-store-svc -p cairn-fb-svc -p cairn-term -p cairn-linux-emu -p cairn-bench --target riscv64gc-unknown-none-elf
        ;;
      *)
        echo "Unsupported arch: {{arch}} (expected aarch64 | x86_64 | riscv64)" >&2
        exit 1
        ;;
    esac

# Build kernel + all userspace ELFs for all 3 architectures
build-all: (build "aarch64") (build "x86_64") (build "riscv64")

# Strict -D warnings check across host tests and all 3 bare-metal targets
check-all:
    RUSTFLAGS="-D warnings" cargo test --no-run
    RUSTFLAGS="-D warnings -C relocation-model=pic" cargo check -p cairn-kernel -p cairn-init -p cairn-blk-svc -p cairn-tty-svc -p cairn-net-svc -p cairn-smp-probe -p cairn-brokerd -p cairn-dmesg -p cairn-top -p cairn-lspci -p cairn-edit -p cairn-httpd -p cairn-sh-bin -p cairn-stone -p cairn-store-svc -p cairn-fb-svc -p cairn-term -p cairn-linux-emu -p cairn-bench --target aarch64-unknown-none
    RUSTFLAGS="-D warnings -C relocation-model=pic" cargo check -p cairn-kernel -p cairn-init -p cairn-blk-svc -p cairn-tty-svc -p cairn-net-svc -p cairn-smp-probe -p cairn-brokerd -p cairn-dmesg -p cairn-top -p cairn-lspci -p cairn-edit -p cairn-httpd -p cairn-sh-bin -p cairn-stone -p cairn-store-svc -p cairn-fb-svc -p cairn-term -p cairn-linux-emu -p cairn-bench --target x86_64-unknown-none
    RUSTFLAGS="-D warnings -C relocation-model=pic" cargo check -p cairn-kernel -p cairn-init -p cairn-blk-svc -p cairn-tty-svc -p cairn-net-svc -p cairn-smp-probe -p cairn-brokerd -p cairn-dmesg -p cairn-top -p cairn-lspci -p cairn-edit -p cairn-httpd -p cairn-sh-bin -p cairn-stone -p cairn-store-svc -p cairn-fb-svc -p cairn-term -p cairn-linux-emu -p cairn-bench --target riscv64gc-unknown-none-elf

# Run clippy across all host-testable workspace crates
clippy:
    cargo clippy --all-targets -- -D warnings

# Verify C11 (cairn.h, cairn_app.h) and C++20 (cairn.hpp) SDK headers compile cleanly
check-c-header:
    cc -std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude -fsyntax-only -x c - <<< '#include "cairn.h"'
    cc -std=c11 -Wall -Wextra -Wpedantic -Werror -Iinclude -fsyntax-only -x c - <<< '#include "cairn_app.h"'
    c++ -std=c++11 -Wall -Wextra -Wpedantic -Werror -Iinclude -fsyntax-only -x c++ - <<< '#include "cairn.h"'
    c++ -std=c++20 -Wall -Wextra -Wpedantic -Werror -fno-exceptions -fno-rtti -ffreestanding -Iinclude -fsyntax-only -x c++ - <<< '#include "cairn.hpp"'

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
    rm -rf build/esp-* build/initrd-* build/test-*.log build/ext4-*.img build/store-*.img
