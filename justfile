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

# Build Ed25519-signed cairn-core .stone package repo (tcc, sqlite3, qjs, git, python, trace + index.stone)
stone-repo arch="aarch64":
    ./scripts/build-stone-repo.sh {{arch}}

# Build kernel + all userspace ELFs for a single architecture
build arch="aarch64":
    #!/usr/bin/env bash
    set -euo pipefail
    case "{{arch}}" in
      aarch64)
        RUSTFLAGS="-C relocation-model=pic" cargo build -p cairn-kernel -p cairn-init -p cairn-ping -p cairn-pong -p cairn-fault-probe -p cairn-virtio-blk -p cairn-blk-svc -p cairn-tty-svc -p cairn-net-svc -p cairn-smp-probe -p cairn-broker-svc -p cairn-dmesg -p cairn-top -p cairn-lspci -p cairn-edit -p cairn-httpd -p cairn-sshd -p cairn-ssh-bin -p cairn-curl -p cairn-nc -p cairn-dig -p cairn-tar -p cairn-hexdump -p cairn-sh-bin -p cairn-stone -p cairn-git-bin -p cairn-trace -p cairn-wg -p cairn-wg-svc -p cairn-store-svc -p cairn-fs-svc -p cairn-time-svc -p cairn-log-svc -p cairn-session-svc -p cairn-crash-svc -p cairn-dns-svc -p cairn-dev-svc -p cairn-vault-svc -p cairn-pty-svc -p cairn-usb-svc -p cairn-hid-svc -p cairn-fb-svc -p cairn-term -p cairn-clock -p cairn-tracker -p cairn-linux-emu -p cairn-bench --target aarch64-unknown-none
        ;;
      x86_64)
        RUSTFLAGS="-C relocation-model=pic" cargo build -p cairn-kernel -p cairn-init -p cairn-ping -p cairn-pong -p cairn-fault-probe -p cairn-virtio-blk -p cairn-blk-svc -p cairn-tty-svc -p cairn-net-svc -p cairn-smp-probe -p cairn-broker-svc -p cairn-dmesg -p cairn-top -p cairn-lspci -p cairn-edit -p cairn-httpd -p cairn-sshd -p cairn-ssh-bin -p cairn-curl -p cairn-nc -p cairn-dig -p cairn-tar -p cairn-hexdump -p cairn-sh-bin -p cairn-stone -p cairn-git-bin -p cairn-trace -p cairn-wg -p cairn-wg-svc -p cairn-store-svc -p cairn-fs-svc -p cairn-time-svc -p cairn-log-svc -p cairn-session-svc -p cairn-crash-svc -p cairn-dns-svc -p cairn-dev-svc -p cairn-vault-svc -p cairn-pty-svc -p cairn-usb-svc -p cairn-hid-svc -p cairn-fb-svc -p cairn-term -p cairn-clock -p cairn-tracker -p cairn-linux-emu -p cairn-bench --target x86_64-unknown-none
        ;;
      riscv64)
        RUSTFLAGS="-C relocation-model=pic" cargo build -p cairn-kernel -p cairn-init -p cairn-ping -p cairn-pong -p cairn-fault-probe -p cairn-virtio-blk -p cairn-blk-svc -p cairn-tty-svc -p cairn-net-svc -p cairn-smp-probe -p cairn-broker-svc -p cairn-dmesg -p cairn-top -p cairn-lspci -p cairn-edit -p cairn-httpd -p cairn-sshd -p cairn-ssh-bin -p cairn-curl -p cairn-nc -p cairn-dig -p cairn-tar -p cairn-hexdump -p cairn-sh-bin -p cairn-stone -p cairn-git-bin -p cairn-trace -p cairn-wg -p cairn-wg-svc -p cairn-store-svc -p cairn-fs-svc -p cairn-time-svc -p cairn-log-svc -p cairn-session-svc -p cairn-crash-svc -p cairn-dns-svc -p cairn-dev-svc -p cairn-vault-svc -p cairn-pty-svc -p cairn-usb-svc -p cairn-hid-svc -p cairn-fb-svc -p cairn-term -p cairn-clock -p cairn-tracker -p cairn-linux-emu -p cairn-bench --target riscv64gc-unknown-none-elf
        ;;
      *)
        echo "Unsupported arch: {{arch}} (expected aarch64 | x86_64 | riscv64)" >&2
        exit 1
        ;;
    esac

# Build kernel + all userspace ELFs with the slim size-optimized profile (`cairn-slim`)
build-slim arch="aarch64":
    #!/usr/bin/env bash
    set -euo pipefail
    case "{{arch}}" in
      aarch64) TARGET="aarch64-unknown-none" ;;
      x86_64)  TARGET="x86_64-unknown-none" ;;
      riscv64) TARGET="riscv64gc-unknown-none-elf" ;;
      *)
        echo "Unsupported arch: {{arch}} (expected aarch64 | x86_64 | riscv64)" >&2
        exit 1
        ;;
    esac
    RUSTFLAGS="-C relocation-model=pic" cargo build --profile cairn-slim -p cairn-kernel -p cairn-init -p cairn-ping -p cairn-pong -p cairn-fault-probe -p cairn-virtio-blk -p cairn-blk-svc -p cairn-tty-svc -p cairn-net-svc -p cairn-smp-probe -p cairn-broker-svc -p cairn-dmesg -p cairn-top -p cairn-lspci -p cairn-edit -p cairn-httpd -p cairn-sshd -p cairn-ssh-bin -p cairn-curl -p cairn-nc -p cairn-dig -p cairn-tar -p cairn-hexdump -p cairn-sh-bin -p cairn-stone -p cairn-git-bin -p cairn-trace -p cairn-wg -p cairn-wg-svc -p cairn-store-svc -p cairn-fs-svc -p cairn-time-svc -p cairn-log-svc -p cairn-session-svc -p cairn-crash-svc -p cairn-dns-svc -p cairn-dev-svc -p cairn-vault-svc -p cairn-pty-svc -p cairn-usb-svc -p cairn-hid-svc -p cairn-fb-svc -p cairn-term -p cairn-clock -p cairn-tracker -p cairn-linux-emu -p cairn-bench --target "$TARGET"

# Build slim Stage-2 binaries and seed them into build/store-<arch>.img via cairn-store-seed
seed-store arch="aarch64" *ARGS:
    #!/usr/bin/env bash
    set -euo pipefail
    case "{{arch}}" in
      aarch64) TARGET="aarch64-unknown-none" ;;
      x86_64)  TARGET="x86_64-unknown-none" ;;
      riscv64) TARGET="riscv64gc-unknown-none-elf" ;;
      *)
        echo "Unsupported arch: {{arch}} (expected aarch64 | x86_64 | riscv64)" >&2
        exit 1
        ;;
    esac
    RUSTFLAGS="-C relocation-model=pic" cargo build --profile cairn-slim -p cairn-net-svc -p cairn-vault-svc -p cairn-pty-svc -p cairn-usb-svc -p cairn-hid-svc -p cairn-time-svc -p cairn-log-svc -p cairn-session-svc -p cairn-crash-svc -p cairn-dns-svc -p cairn-dev-svc -p cairn-audio-svc -p cairn-play -p cairn-httpd -p cairn-sshd -p cairn-ssh-bin -p cairn-curl -p cairn-nc -p cairn-dig -p cairn-tar -p cairn-hexdump -p cairn-sh-bin -p cairn-edit -p cairn-top -p cairn-dmesg -p cairn-lspci -p cairn-stone -p cairn-bench -p cairn-term -p cairn-clock -p cairn-tracker -p cairn-fb-svc -p cairn-linux-emu --target "$TARGET"
    ./scripts/build-sdk-examples.sh "{{arch}}"
    ./scripts/build-micropython.sh "{{arch}}"
    ./scripts/build-linux-guest.sh "{{arch}}"
    cargo build --quiet --release --manifest-path tools/cairn-store-seed/Cargo.toml
    BIN_DIR="target/$TARGET/cairn-slim"
    STAGE2_STAGE="build/stage2-stage-{{arch}}"
    STORE_IMG="build/store-{{arch}}.img"
    rm -rf "$STAGE2_STAGE"
    mkdir -p "$STAGE2_STAGE" build
    for prog in \
      net-svc vault-svc pty-svc usb-svc hid-svc time-svc log-svc session-svc \
      crash-svc dns-svc dev-svc audio-svc play httpd sshd ssh curl nc dig tar hexdump sh \
      edit top dmesg lspci stone bench term clock tracker fb-svc linux-emu; do
      cp "$BIN_DIR/$prog" "$STAGE2_STAGE/$prog"
    done
    cp "build/sdk-bins-{{arch}}/hello-c.elf" "$STAGE2_STAGE/hello-c"
    cp "build/sdk-bins-{{arch}}/hello-cpp.elf" "$STAGE2_STAGE/hello-cpp"
    cp "build/sdk-bins-{{arch}}/hello-zig.elf" "$STAGE2_STAGE/hello-zig"
    cp "build/sdk-bins-{{arch}}/python.elf" "$STAGE2_STAGE/python"
    cp "build/linux-guest-{{arch}}/hello-linux.elf" "$STAGE2_STAGE/hello-linux"
    ./tools/cairn-store-seed/target/release/cairn-store-seed pack "$STORE_IMG" --size-mb "${CAIRN_STORE_MB:-32}" {{ARGS}} "$STAGE2_STAGE"
    ./tools/cairn-store-seed/target/release/cairn-store-seed put "$STORE_IMG" --size-mb "${CAIRN_STORE_MB:-32}" --name net.conf --kind config --space system --tag role=network --tag schema=cairn.net.v1 userspace/net.conf
    ./tools/cairn-store-seed/target/release/cairn-store-seed tag "$STORE_IMG" term ui=gui "label=Terminal" "desc=Interactive Cairn shell" "icon=>_"
    ./tools/cairn-store-seed/target/release/cairn-store-seed tag "$STORE_IMG" tracker ui=gui "label=MIDI Tracker" "desc=4-ch synth & sequencer" "icon=♪" audio=play gui_args=--gui
    ./tools/cairn-store-seed/target/release/cairn-store-seed tag "$STORE_IMG" clock ui=gui "label=Clock" "desc=Analog clock & stopwatch" "icon=◷" gui_args=--gui
    ./tools/cairn-store-seed/target/release/cairn-store-seed tag "$STORE_IMG" top ui=gui "label=System Monitor" "desc=Live CPU, RAM & domains" "icon=▤" tier=system gui_args=--gui
    ./tools/cairn-store-seed/target/release/cairn-store-seed list "$STORE_IMG"

# Build kernel + all userspace ELFs for all 3 architectures
build-all: (build "aarch64") (build "x86_64") (build "riscv64")

# Strict -D warnings check across host tests and all 3 bare-metal targets
check-all:
    RUSTFLAGS="-D warnings" cargo test --no-run
    RUSTFLAGS="-D warnings -C relocation-model=pic" cargo check -p cairn-kernel -p cairn-init -p cairn-blk-svc -p cairn-tty-svc -p cairn-net-svc -p cairn-smp-probe -p cairn-broker-svc -p cairn-dmesg -p cairn-top -p cairn-lspci -p cairn-edit -p cairn-httpd -p cairn-sshd -p cairn-ssh-bin -p cairn-curl -p cairn-nc -p cairn-dig -p cairn-tar -p cairn-hexdump -p cairn-sh-bin -p cairn-stone -p cairn-git-bin -p cairn-trace -p cairn-wg -p cairn-wg-svc -p cairn-store-svc -p cairn-fs-svc -p cairn-time-svc -p cairn-log-svc -p cairn-session-svc -p cairn-crash-svc -p cairn-dns-svc -p cairn-dev-svc -p cairn-vault-svc -p cairn-pty-svc -p cairn-usb-svc -p cairn-hid-svc -p cairn-fb-svc -p cairn-audio-svc -p cairn-play -p cairn-term -p cairn-clock -p cairn-tracker -p cairn-linux-emu -p cairn-bench --target aarch64-unknown-none
    RUSTFLAGS="-D warnings -C relocation-model=pic" cargo check -p cairn-kernel -p cairn-init -p cairn-blk-svc -p cairn-tty-svc -p cairn-net-svc -p cairn-smp-probe -p cairn-broker-svc -p cairn-dmesg -p cairn-top -p cairn-lspci -p cairn-edit -p cairn-httpd -p cairn-sshd -p cairn-ssh-bin -p cairn-curl -p cairn-nc -p cairn-dig -p cairn-tar -p cairn-hexdump -p cairn-sh-bin -p cairn-stone -p cairn-git-bin -p cairn-trace -p cairn-wg -p cairn-wg-svc -p cairn-store-svc -p cairn-fs-svc -p cairn-time-svc -p cairn-log-svc -p cairn-session-svc -p cairn-crash-svc -p cairn-dns-svc -p cairn-dev-svc -p cairn-vault-svc -p cairn-pty-svc -p cairn-usb-svc -p cairn-hid-svc -p cairn-fb-svc -p cairn-audio-svc -p cairn-play -p cairn-term -p cairn-clock -p cairn-tracker -p cairn-linux-emu -p cairn-bench --target x86_64-unknown-none
    RUSTFLAGS="-D warnings -C relocation-model=pic" cargo check -p cairn-kernel -p cairn-init -p cairn-blk-svc -p cairn-tty-svc -p cairn-net-svc -p cairn-smp-probe -p cairn-broker-svc -p cairn-dmesg -p cairn-top -p cairn-lspci -p cairn-edit -p cairn-httpd -p cairn-sshd -p cairn-ssh-bin -p cairn-curl -p cairn-nc -p cairn-dig -p cairn-tar -p cairn-hexdump -p cairn-sh-bin -p cairn-stone -p cairn-git-bin -p cairn-trace -p cairn-wg -p cairn-wg-svc -p cairn-store-svc -p cairn-fs-svc -p cairn-time-svc -p cairn-log-svc -p cairn-session-svc -p cairn-crash-svc -p cairn-dns-svc -p cairn-dev-svc -p cairn-vault-svc -p cairn-pty-svc -p cairn-usb-svc -p cairn-hid-svc -p cairn-fb-svc -p cairn-audio-svc -p cairn-play -p cairn-term -p cairn-clock -p cairn-tracker -p cairn-linux-emu -p cairn-bench --target riscv64gc-unknown-none-elf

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
    rm -rf build/esp-* build/initrd-* build/test-*.log build/ext4-*.img build/store-*.img build/run-app build/debug.gdb
