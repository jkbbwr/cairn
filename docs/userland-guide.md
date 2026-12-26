# Cairn OS Userland Developer Guide

Welcome to Cairn OS userspace. If you have ever built software for Linux or BSD, most of your systems instincts still apply—memory safety, cache locality, non-blocking I/O—except you get to drop fifty years of global mutable state.

In Cairn, there are **no global PIDs**, **no global `/` filesystem**, **no ambient `root` user**, and **no 400-syscall kitchen sink**. Every userspace program runs inside an isolated **Domain**, talks to the kernel and peers through lock-free **SPSC ring buffers** and shared **Buffer Slabs**, and can touch only the exact **capabilities** explicitly delegated to it.

This guide gets you from zero to shipping native Rust and C/Zig domains, zero-copy IPC services, transactional storage apps, and supervised boot trees.

---

## Table of Contents

1. [The Cairn Userland Mental Model (5 Minutes)](#1-the-cairn-userland-mental-model-5-minutes)
2. [Tutorial 1: Your First Pure-Cairn Rust Program (`cairn` & `#[cairn::main]`)](#2-tutorial-1-your-first-pure-cairn-rust-program-cairn--cairnmain)
3. [Tutorial 2: Pure-Cairn C / Zig Programs (`cairn-sys` & `include/cairn.h`)](#3-tutorial-2-pure-cairn-c--zig-programs-cairn-sys--includecairnh)
4. [Tutorial 3: Zero-Copy SPSC IPC & Capabilities (`Cap`, `SlabLease`, `ZeroCopySender`)](#4-tutorial-3-zero-copy-spsc-ipc--capabilities-cap-slablease-zerocopysender)
5. [Tutorial 4: Pathless Storage (`cairn-store`) & `ext4` Interop](#5-tutorial-4-pathless-storage-cairn-store--ext4-interop)
6. [Tutorial 5: Supervision Trees (`boot.tree`) & Live Observability](#6-tutorial-5-supervision-trees-boottree--live-observability)
7. [Tutorial 6: Standalone CLI/TUI Programs, Service Brokering & `#bin` Apps](#7-tutorial-6-standalone-clitui-programs-service-brokering--bin-apps)
8. [Essential Userland Software Roadmap](#8-essential-userland-software-roadmap)

---

## 1. The Cairn Userland Mental Model (5 Minutes)

### Domains vs. POSIX Processes

A Cairn **Domain** is an isolated address space (page tables + ASID/PCID), a 2-level capability table (**CSpace**, indexed by local `CapId: u32`), a `MemoryQuota` lineage, an immutable minimum `TrustTier` (`Kernel`, `System`, `User`, `Untrusted`), and one or more preemptively scheduled **VCores**. A brand-new domain starts with **zero ambient authority**: it cannot open a file, discover a sibling domain, or allocate a byte of RAM without a capability.

| Concept | POSIX / Linux | Cairn OS |
|---|---|---|
| Isolation unit | Process (`pid_t`, UID/GID) | **Domain** (local `CapId`, immutable `TrustTier`) |
| Discovery | Global `/proc`, global PID table | Local CSpace handles only (`@cap` or supervisor alias) |
| Storage | Global `/` VFS mount hierarchy | Delegated `cairn-store` volumes (pathless tags) or confined mounts |
| Kernel interface | 400+ synchronous syscalls | Single `ring_enter` trap + async System SQ/CQ rings |
| Concurrency | 1:1 kernel threads + futexes | Preemptive `VCore`s + userspace N:M `Executor` |
| Heap growth | `brk` / `mmap` (ambient RAM) | `DemandZeroHeap` via `OP_ANON_RANGE_ADD` within `MemoryQuota` |
| Bulk IPC | Kernel-copied pipes/sockets | Shared `BufferSlab` indexed by `(slab_slot, slab_gen, slot_idx, offset, len)` |
| Lifecycle | `fork`/`exec` + `kill(pid)` | Pure userspace ELF64 spawn + cascading `OP_CAP_REVOKE` (CDT) |
| DMA safety | Often trust-the-driver | Hardware IOMMU (`SMMUv3` / `VT-d` / `RISC-V IOMMU`) per device |

### How Rings, Slabs, and `ActiveBitmap` Replace Syscalls

Every VCore owns a kernel-mapped **System SQ/CQ ring pair** and an **RW `ActiveBitmap`** page. User-to-user IPC uses the exact same lock-free SPSC ring geometry, split across **asymmetric control pages** so neither peer can corrupt the other's head/tail pointers:

```
  PRODUCER DOMAIN                                       CONSUMER DOMAIN (or Kernel)
  +-----------------------------------+                 +-----------------------------------+
  | ProducerControl Page (Prod RW)    | --- RO map ---> | reads sq_tail, cq_head            |
  |   sq_tail, cq_head, flags         |                 |                                   |
  |   SQ: [Sqe; N] (64B / cacheline)  |                 | pops Sqe by value (anti-TOCTOU)   |
  +-----------------------------------+                 +-----------------------------------+
                                                                          |
  +-----------------------------------+                 +-----------------------------------+
  | reads sq_head, cq_tail, flags     | <-- RO map ---- | ConsumerControl Page (Cons RW)    |
  |   CQ: [Cqe; N] (32B, flags @ +16) |                 |   sq_head, cq_tail, flags         |
  |                                   |                 |   (SQ_NOTIFY_ON_EMPTY, RESYNC)    |
  +-----------------------------------+                 +-----------------------------------+
             |                                                            |
             +----------->  Shared BufferSlab (page-aligned)  <-----------+
                            [ Slot 0 ][ Slot 1 ][ Slot 2 ] ... [ Slot K-1 ]
                            Referenced by (slab_slot, slab_gen, slot_idx, offset, len)
```

Three mechanisms eliminate almost all kernel traps on the hot path:

1. **Single Trap (`ring_enter`)**: `ring_enter(flags, min_complete, deadline_ns)` is the *only* trap (`svc #0` on `aarch64`, `syscall` on `x86_64`, `ecall` on `riscv64`). It kicks your System SQ (`SUBMIT`), parks until completions arrive or a deadline expires (`WAIT`), declares a DAG-checked wait (`PARK_WAIT`), or yields (`YIELD`). With capability-gated `SQPOLL`, even System SQ submission needs zero traps.
2. **Dekker Wakeup Protocol**: Weak-memory CPUs (`aarch64`, `riscv64`) can reorder stores past loads. Producers write an `Sqe`, store `sq_tail` (`Release`), execute a `SeqCst` StoreLoad fence (`dmb ish` / `fence rw,rw` / `mfence`), and load `consumer.flags` (`Acquire`). They only ring a doorbell if `SQ_NOTIFY_ON_EMPTY` is set. Consumers symmetrically set `SQ_NOTIFY_ON_EMPTY`, fence `SeqCst`, and re-check `sq_tail` before parking. Under load, neither side traps at all.
3. **Coalesced `ActiveBitmap` Wakeups**: When an idle peer ring is kicked, the kernel atomically `fetch_or`s that ring's bit into the consumer VCore's `ActiveBitmap` page and wakes the VCore. Userspace claims all pending rings in one lock-free `swap(0)` and dispatches them in O(1) via `trailing_zeros()`.

### The 3-Tier Userland SDK Stack

Cairn splits userspace libraries into three clean layers so you only pay for what you use:

```
  +-----------------------------------------------------------------------------------+
  | TIER 2: Native Services, Storage, Networking & Opt-In Compat                      |
  |                                                                                   |
  |  cairn-store        cairn-svc             cairn-net           cairn-posix         |
  |  (CoW objects,      (blk, tty, brokerd,   (VirtioNetDriver,   (Opt-in Level-1     |
  |   tags, O(1) snap)   cairn.proc.v1 RPC)    NetStack)           POSIX fd sandbox)  |
  |                                                                                   |
  |  cairn-ext4 & cairn-fs (RW ext4 & FAT interop)     cairn-sh (fish-like shell)     |
  +-----------------------------------------------------------------------------------+
  | TIER 1: Native Language SDKs (Pure-Cairn, Zero POSIX Tax)                         |
  |                                                                                   |
  |  Rust (High-Level Umbrella): cairn                 C / Zig / C++: cairn-sys       |
  |  - #[cairn::main] (auto _start, heap, panic)       - include/cairn.h              |
  |  - cairn::std::{io, env, fs, store, sys, time}     - cairn_runtime_init           |
  |  - cairn::prelude::* (println!, Result, Vec)       - cairn_console_write          |
  |  Rust (Low-Level Building Blocks): cairn-std       - cairn_alloc / cairn_free     |
  |  - Runtime, DemandZeroHeap, Cap<K, RIGHTS>         - cairn_ring_enter             |
  |  - SlabPool / ZeroCopySender / Executor / ELF      - cairn_time_ns                |
  +-----------------------------------------------------------------------------------+
  | TIER 0: Raw Wire ABI & Single Trap                                                |
  |                                                                                   |
  |  cairn-abi (Sqe, Cqe, ActiveBitmap, opcodes, errno, TrustTier, RingProducer/Cons) |
  |  cairn-rt  (ring_enter, UserBootstrap, SystemRing, SlabView, InflightSlotSet)     |
  +-----------------------------------------------------------------------------------+
```

- **Start with `cairn`** if you are writing Rust. It is a single-dependency umbrella crate providing `#[cairn::main]`, `cairn::std::*`, `cairn::prelude::*`, and `println!` with zero `unsafe` boilerplate (and re-exports lower-level `cairn_std` primitives under `cairn::lowlevel`).
- **Use `cairn-sys` + `include/cairn.h`** if you are writing C, Zig, or C++. It is a pure-Cairn `libc` replacement with zero POSIX translation overhead.
- **Reach for `cairn-posix`** only when porting legacy POSIX code. It runs 100% in userspace (`#![forbid(unsafe_code)]`) with zero Ring-0 POSIX state, mapping `fd`s to delegated `PosixMount` and `PosixClock` capabilities and confining every path against `..` escapes.

---

## 2. Tutorial 1: Your First Pure-Cairn Rust Program (`cairn` & `#[cairn::main]`)

For everyday CLI utilities, TUI apps, and system tools, depend on the single **`cairn`** umbrella crate and annotate `fn main()` with **`#[cairn::main]`**. The macro wires up `_start` in `.text._start`, installs a lazy 2 MiB `DemandZeroHeap` (`#[global_allocator]` — zero physical pages charged until touched), attaches a panic handler, flushes buffered stdout, and converts `Result<()>` into a clean supervisor exit code.

Real built-in Cairn programs (`userspace/dmesg`, `userspace/lspci`, `userspace/top`, and `userspace/edit`) are all written this way with **zero `unsafe` code**.

### Step 1: Scaffold or Create Project Layout (`just new-app`)

The fastest way to scaffold a new pure-Cairn Rust app is:

```bash
just new-app hello            # creates userspace/hello/{Cargo.toml,build.rs,src/main.rs}
# Or for C / C++ / Zig SDK apps in apps/<name>/:
just new-app hello-c --lang c
just new-app hello-cpp --lang cpp
just new-app hello-zig --lang zig
```

Then add `"userspace/hello"` to `[workspace].members` in the root `Cargo.toml`.

```toml
# userspace/hello/Cargo.toml
[package]
name = "cairn-hello"
version.workspace = true
edition.workspace = true
license.workspace = true

[[bin]]
name = "hello"
path = "src/main.rs"

[dependencies]
cairn.workspace = true
```

### Step 2: `build.rs` (Strict-W^X Mandatory PIE Multi-Arch Linker Scripts)

Cairn's kernel and userspace ELF64 loader (`cairn_std::parse_elf64`) enforce **strict W^X** and **mandatory Position-Independent Executables (PIE / ASLR)**: any `PT_LOAD` segment carrying both `PF_W` and `PF_X` is rejected with `ERR_PERM`, and every userspace ELF must be linked `-pie --no-dynamic-linker` (compiled with `RUSTFLAGS="-C relocation-model=pic"` across all 3 architectures). The workspace ships page-aligned PIE linker scripts in `userspace/linker-{aarch64,x86_64,riscv64}.ld` that place `.text._start` + `.text` (`PF_R|PF_X`), `.rodata` (`PF_R`), and `.data` + `.bss` (`PF_R|PF_W`) on separate 4 KiB pages.

Copy this `build.rs` into `userspace/hello/build.rs` (or generate it via `just new-app`):

```rust
// userspace/hello/build.rs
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
```

### Step 3: `src/main.rs` (`#[cairn::main]` & `cairn::std::*`)

```rust
// userspace/hello/src/main.rs
#![no_std]
#![no_main]

use cairn::prelude::*;
use cairn::std::{env, fs, store, sys, time};

#[cairn::main] // or #[cairn::main(heap = "4M")] / #[cairn::main(no_heap)]
fn main() -> Result<()> {
    let args = env::args();
    println!("Hello from Cairn OS! uptime={}ms args={args:?}", time::now_ns() / 1_000_000);

    // Inspect Ring-0 hardware/telemetry safely with zero raw SQEs:
    let iommu = sys::iommu_kind_name(sys::iommu_backend()?);
    let pci_count = sys::pci_devices()?.len();
    println!("Hardware: IOMMU={iommu}, PCIe devices={pci_count}");

    // Read capability-scoped /boot or /ext4 files, or pathless cairn-store objects:
    if let Ok(readme) = fs::read_to_string("/boot/README.TXT") {
        println!("/boot/README.TXT: {}", readme.trim());
    }
    store::put("hello-note", b"written via cairn::std::store\n")?;
    Ok(())
}
```

### Low-Level Alternative: Direct `cairn-std` (`Runtime` & `Executor`)

If you are building a raw daemon or driver with custom `SystemRing` / `Executor` loops and no `cairn.proc.v1` channel, you can drop down directly to `cairn_std::Runtime` and `cairn_std::Executor` (also re-exported at `cairn::lowlevel`):

```rust
// Direct low-level Runtime + async Executor example
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::vec::Vec;
use core::panic::PanicInfo;

use cairn_std::{
    DemandZeroHeap, Executor, Runtime, cairn_println, enter_flags, join2, ring_enter, yield_once,
};

// Const-constructible segregated free-list heap (16B..=64KiB classes + LIFO oversized).
// Touches ZERO bytes of RAM until allocations actually fault pages in on demand.
#[global_allocator]
static ALLOC: DemandZeroHeap = DemandZeroHeap::new();

// Reserve a 4 MiB virtual address range for lazy demand-zero backing.
const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 4 * 1024 * 1024;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    // 1. Bootstrap the domain's SystemRing, ActiveBitmap, and console handle.
    let mut rt = unsafe { Runtime::init(boot_ptr) };

    // 2. Register [HEAP_BASE_VA, HEAP_BASE_VA + 4 MiB) via OP_ANON_RANGE_ADD.
    //    Physical frames are faulted lazily by the kernel within our MemoryQuota.
    if let Err(err) = ALLOC.init_via_system_ring(rt.system_ring_mut(), HEAP_BASE_VA, HEAP_SIZE_BYTES, 1) {
        cairn_println!(&mut rt, "hello: heap init failed (errno={err})");
        park_forever();
    }

    // 3. Standard Rust `alloc` collections work out of the box.
    let mut readings = Vec::new();
    for i in 1..=4u32 {
        readings.push(format!("sample-{i}"));
    }

    cairn_println!(
        &mut rt,
        "hello from Cairn domain #{}! heap used={}B committed={}B items={:?}",
        rt.domain_id(),
        ALLOC.bytes_used(),
        ALLOC.bytes_committed(),
        readings,
    );

    // 4. Drive stack-pinned async futures on a single-VCore zero-alloc Executor.
    let mut exec = Executor::<4>::new();
    let (a, b) = exec.poll_until_ready(
        join2(
            async {
                yield_once().await;
                21u32
            },
            async {
                yield_once().await;
                21u32
            },
        ),
        || {
            let _ = ring_enter(enter_flags::YIELD, 0, 0);
        },
    );
    cairn_println!(&mut rt, "hello: async join2 result = {}", a + b);

    park_forever();
}

fn park_forever() -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    park_forever();
}
```

### Step 4: Build, Run in ~1 Second, Unit-Test on Host & Debug

#### Fast ~1-Second Inner Dev Loop (`just run-app` / `just test-app`)

You do **not** need to rebuild all 23 workspace crates or reboot through UEFI/Limine during development. `just run-app` compiles **only** your single crate with mandatory PIE (`-C relocation-model=pic`), reuses a cached direct-boot kernel + `init`, packs a tiny initrd containing only `init.elf` + your binary + `run.cmd`, and executes it in ~1 second under Apple Silicon HVF (or TCG fallback):

```bash
# Build & run a single workspace crate (or pass a prebuilt .elf path directly!)
just run-app hello arg1 arg2

# Smoke-test and assert expected output
just test-app hello "Hello from Cairn OS!"
```

#### Host-Side Unit Testing (`cairn::mock::with_mock_runtime`)

For fast `cargo test` iteration on macOS/Linux without launching QEMU, use `cairn::mock::{MockHost, with_mock_runtime}` to exercise `cairn::std::{io, env, fs, store, time, random}` logic in-process on the host (thread-local so parallel `cargo test` runs never collide):

```rust
#[cfg(test)]
mod tests {
    use cairn::mock::{MockHost, with_mock_runtime};

    #[test]
    fn formats_greeting_in_mock_runtime() {
        let host = MockHost::new()
            .with_args(["hello", "--short"])
            .with_env("MODE", "fast");
        let (host, ()) = with_mock_runtime(host, || {
            cairn::std::store::put("note", b"ok").unwrap();
            cairn::println!("stored={}", cairn::std::store::get("note").unwrap().len());
        });
        assert!(String::from_utf8_lossy(&host.stdout).contains("stored=2"));
    }
}
```

#### Cross-Compiling Manually (Mandatory PIE on All 3 Architectures)

Every Cairn userspace binary is a **PIE ELF** and requires `RUSTFLAGS="-C relocation-model=pic"` on all three architectures:

```bash
# aarch64
RUSTFLAGS="-C relocation-model=pic" cargo build -p cairn-hello --target aarch64-unknown-none

# x86_64
RUSTFLAGS="-C relocation-model=pic" cargo build -p cairn-hello --target x86_64-unknown-none

# riscv64
RUSTFLAGS="-C relocation-model=pic" cargo build -p cairn-hello --target riscv64gc-unknown-none-elf
```

#### Side-Loading, Packaging, GDB Debugging & PIE Crash Symbolization

- **Side-load into a running VM** (with `httpd --allow-upload` running in Cairn):
  ```bash
  just push target/aarch64-unknown-none/debug/hello store/hello
  ```
- **Pack & sign `.stone` bundles on the host**:
  ```bash
  just stone-host --help
  ```
- **Debug with GDB/LLDB** (`kaslr: no` + `-s -S` on `localhost:1234` + auto-generated `build/debug.gdb`):
  ```bash
  just debug aarch64
  ```
- **Symbolize PIE crash PCs** (using `(pc - load_base)` against `.symtab` / DWARF):
  ```bash
  just sym target/aarch64-unknown-none/debug/hello 0x10000000 0x100012a4
  ```

To boot the full interactive shell (`TrustTier::User` `sh` + `Ctrl+]` SAK Admin Console on `-smp 6`, `-m 4G`) or live graphical desktop (`fb-svc` + `term`), run:

```bash
just shell aarch64    # or: just gui aarch64
just bench            # Host vs Cairn L0/L1/L2 apples-to-apples benchmark
```

---

## 3. Tutorial 2: Pure-Cairn C / Zig Programs (`cairn-sys` & `include/cairn.h`)

Most microkernels force C/Zig programmers onto a bloated POSIX `libc` (musl or glibc) that emulates `fork`, `sbrk`, global `errno`, file descriptor tables, and path lookups over IPC. Every `write()` pays for layers of legacy state that Cairn intentionally left behind.

Cairn offers **`cairn-sys`** + **`include/cairn.h`**: a thin, zero-POSIX native C ABI compiled as a static archive (`libcairn_sys.a`). It gives C, Zig, and C++ direct access to Cairn's runtime bootstrap, demand-zero allocator, monotonic clock, console output, and `ring_enter` trap—with binaries measuring a few kilobytes.

### Core `include/cairn.h` Surface

| Symbol | Purpose |
|---|---|
| `int64_t cairn_runtime_init(uintptr_t boot_ptr)` | Initializes the VCore's `SystemRing`, `ActiveBitmap`, and demand-zero heap from `_start`'s entry argument |
| `int64_t cairn_console_write(const void *buf, size_t len)` | Writes bytes to the domain's delegated console capability (`OP_CONSOLE_WRITE` / console ring) |
| `void *cairn_alloc(size_t size)` | Allocates aligned memory from Cairn's `DemandZeroHeap` (backed by `OP_ANON_RANGE_ADD`) |
| `void cairn_free(void *ptr)` | Returns an allocation to the segregated free-lists (or LIFO rewinds oversized blocks) |
| `int64_t cairn_ring_enter(uint64_t flags, uint64_t min_complete, uint64_t deadline_ns)` | Direct single-trap doorbell / park (`CAIRN_ENTER_SUBMIT`, `WAIT`, `PARK_WAIT`, `YIELD`) |
| `uint64_t cairn_time_ns(void)` | Monotonic nanosecond clock (subject to trust-tier coarsening for `Untrusted` domains) |

### Complete C11 Example (`hello.c`)

```c
#include <stddef.h>
#include <stdint.h>
#include "cairn.h"

static void write_str(const char *s) {
    size_t len = 0;
    while (s[len] != '\0') {
        len++;
    }
    cairn_console_write(s, len);
}

static size_t format_u64(uint64_t val, char *out) {
    char tmp[24];
    size_t n = 0;
    if (val == 0) {
        out[0] = '0';
        return 1;
    }
    while (val > 0) {
        tmp[n++] = (char)('0' + (val % 10));
        val /= 10;
    }
    for (size_t i = 0; i < n; i++) {
        out[i] = tmp[n - 1 - i];
    }
    return n;
}

__attribute__((section(".text._start"), noreturn))
void _start(uintptr_t boot_ptr) {
    if (cairn_runtime_init(boot_ptr) < 0) {
        for (;;) {
            cairn_ring_enter(CAIRN_ENTER_WAIT, 1, 0);
        }
    }

    uint64_t t0 = cairn_time_ns();

    // Allocate a dynamic buffer directly from Cairn's demand-zero heap.
    char *msg = (char *)cairn_alloc(128);
    if (msg != NULL) {
        const char prefix[] = "hello from pure-Cairn C11! uptime_ns=";
        size_t pos = sizeof(prefix) - 1;
        for (size_t i = 0; i < pos; i++) {
            msg[i] = prefix[i];
        }
        pos += format_u64(t0, msg + pos);
        msg[pos++] = '\n';

        cairn_console_write(msg, pos);
        cairn_free(msg);
    } else {
        write_str("cairn_alloc returned NULL (quota exhausted)\n");
    }

    // Park VCore cleanly with zero CPU spin.
    for (;;) {
        cairn_ring_enter(CAIRN_ENTER_WAIT, 1, 0);
    }
}
```

### Building & Linking C11, C++20, and Zig Apps (Standalone PIE)

For full `cairn.proc.v1` standalone apps (with `CAIRN_MAIN()`, `argv`, scoped env, heap, and `cairn::io` / `cairn_write`), use the pure-Cairn SDK headers (`include/cairn_app.h` for C11, `include/cairn.hpp` for C++20, `sdk/zig/cairn.zig` for Zig) linked against `libcairn_c_rt.a` and `userspace/linker-<arch>.ld`:

```bash
# Build all reference C11, C++20, and Zig PIE examples (hello-c.elf, hello-cpp.elf, hello-zig.elf)
./scripts/build-sdk-examples.sh aarch64

# Link a standalone Zig PIE .elf directly via sdk/zig/build.zig:
cd sdk/zig
zig build link -Darch=aarch64 -Doptimize=ReleaseSmall
# Output: sdk/zig/zig-out/bin/hello-zig.elf
# (Pass -Dcairn-rt=/path/to/libcairn_c_rt.a, -Dsource=..., -Dname=... for custom Zig apps)

# Or scaffold a ready-to-build C/C++/Zig app in apps/<name>/ and run it in ~1s:
just new-app my-zig-app --lang zig
./apps/my-zig-app/build.sh aarch64
just run-app apps/my-zig-app/build/my-zig-app-aarch64.elf
```

For raw low-level C11 domains without `cairn.proc.v1` (direct `cairn-sys` + `include/cairn.h`):

```bash
RUSTFLAGS="-C relocation-model=pic" cargo build -p cairn-sys --target aarch64-unknown-none --release

zig cc -target aarch64-freestanding-none -std=c11 -O2 -ffreestanding -fPIE -nostdlib \
  -Iinclude \
  -Wl,-T,userspace/linker-aarch64.ld -Wl,-z,max-page-size=0x1000 -Wl,-pie -Wl,--no-dynamic-linker \
  hello.c target/aarch64-unknown-none/release/libcairn_sys.a \
  -o hello-c.elf
```

---

## 4. Tutorial 3: Zero-Copy SPSC IPC & Capabilities (`Cap`, `SlabLease`, `ZeroCopySender`)

Cairn moves bulk data between domains without copying a single byte through the kernel. Ownership of a `BufferSlab` slot flows in a closed loop:

```
  PRODUCER                                              CONSUMER
  --------                                              --------
  1. SlabPool::try_acquire() -> SlabLease
  2. lease.write_bytes(0, payload)
  3. sender.send_lease(op, ud, lease, len, args)
     - consumes lease (into_inflight_slot)
     - pushes 64B Sqe + Dekker SeqCst fence
     - notify_if_needed() -> OP_DOORBELL_RING   =====>  4. ActiveBitmap::drain_range() (swap(0))
                                                        5. receiver.recv_next()
                                                           - copies Sqe by value (anti-TOCTOU)
                                                           - validates (slab_slot, slab_gen, bounds)
                                                           - marks InflightSlotSet (rejects ERR_DUP_SLOT)
                                                        6. processes or mutates payload in-place
                                                        7. receiver.complete(&sqe, result)
  8. sender.poll_completion()                   <=====     - pushes Cqe::slab(...) + releases bit
     - auto-reclaims slot_idx into SlabPool                - rings producer doorbell if armed
```

### Compile-Time Capability Attenuation (`Cap<K, const RIGHTS: u32>`)

`cairn_std::Cap<K, RIGHTS>` is a 4-byte (`#[repr(transparent)]`) zero-cost wrapper around `CapId` that tracks both the capability's object kind (`Domain`, `MemoryQuota`, `BufferSlab`, `RingEndpoint`, `Doorbell`, `IommuDomain`, `PciDevice`, `CapEndpoint`) and its rights bitmask in the Rust type system:

```rust
use cairn_std::{BufferSlab, Cap, CapId, SystemRing, cap_rights};

const RW_GRANT: u32 = cap_rights::READ | cap_rights::WRITE | cap_rights::GRANT;
const RO_ONLY: u32 = cap_rights::READ;

fn delegate_readonly_slab(
    sys: &mut SystemRing,
    slab: Cap<BufferSlab, RW_GRANT>,
    dst_slot: CapId,
) -> Result<Cap<BufferSlab, RO_ONLY>, i64> {
    // 1. Static local view attenuation (zero syscall; fails to compile if widening):
    let _ro_view: Cap<BufferSlab, RO_ONLY> = slab.attenuate::<RO_ONLY>();

    // 2. Kernel CDT derivation via OP_CAP_MINT:
    //    Compile-time checked that `slab` has `cap_rights::GRANT` AND `RO_ONLY ⊆ RW_GRANT`.
    let child_ro: Cap<BufferSlab, RO_ONLY> = slab.mint_via::<RO_ONLY>(sys, dst_slot, 100)?;

    // 3. Linear close: consumes `slab` by value so use-after-close is a compile error.
    slab.close(sys, 101)?;
    Ok(child_ro)
}
```

Attempting `ro_view.attenuate::<RW_GRANT>()` or calling `mint_via` without `cap_rights::GRANT` fails at **compile time** via `const { assert!(...) }`.

### Producer Side: `SlabPool`, `SlabLease`, and `ZeroCopySender`

```rust
use cairn_std::cairn_rt::RingProducer;
use cairn_std::{CapId, SlabPool, SlabView, SystemRing, ZeroCopySender};

const OP_ECHO: u16 = 0x0001;

fn send_request(
    sys: &mut SystemRing,
    peer_ring: &mut RingProducer,
    slab_view: SlabView,
    peer_doorbell: CapId,
) -> Result<i64, i64> {
    let pool = SlabPool::new(slab_view);
    let mut sender = ZeroCopySender::new(peer_ring, &pool, Some(peer_doorbell));

    // Acquire exclusive affine ownership of one free slot.
    // If we return early or drop `lease`, it automatically returns to `pool`.
    let mut lease = sender.try_acquire().ok_or(cairn_std::errno::ERR_AGAIN)?;
    let msg = b"zero-copy hello";
    lease.write_bytes(0, msg);

    // Transfer ownership of the slot across the SPSC ring.
    // On RingFull, `Err((RingFull, lease))` hands our lease back intact!
    let needs_wakeup = match sender.send_lease(OP_ECHO, 42, lease, msg.len() as u32, [0; 4]) {
        Ok(wake) => wake,
        Err((_full, returned_lease)) => {
            drop(returned_lease); // returns slot cleanly to `pool`
            return Err(cairn_std::errno::ERR_AGAIN);
        }
    };

    // Dekker wakeup: only traps into OP_DOORBELL_RING if consumer armed SQ_NOTIFY_ON_EMPTY.
    sender.notify_if_needed(sys, needs_wakeup, 99)?;

    // Wait for completion; poll_completion() automatically reclaims `slot_idx` into `pool`.
    loop {
        if let Some(cqe) = sender.poll_completion() {
            return Ok(cqe.result);
        }
        let _ = sys.wait(1, 0);
    }
}
```

### Consumer Side: `ZeroCopyReceiver`, `InflightSlotSet`, and Dekker Parking

```rust
use cairn_std::cairn_rt::{ACTIVE_BITMAP_WORDS, ActiveBitmap, RingConsumer};
use cairn_std::{CapId, SlabView, SystemRing, ZeroCopyReceiver};

fn serve_loop(
    sys: &mut SystemRing,
    active_bitmap: &ActiveBitmap,
    watch_words: usize,
    peer_ring: &mut RingConsumer,
    slab_view: SlabView,
    producer_doorbell: CapId,
) -> ! {
    let mut receiver = ZeroCopyReceiver::new(peer_ring, slab_view);
    let words = watch_words.min(ACTIVE_BITMAP_WORDS);

    loop {
        // Claim coalesced ring wakeups in userspace with zero traps (swap(0) + trailing_zeros).
        let _ = sys.drain_cq(|_| {});
        let _ = active_bitmap.drain_range(words, |_ring_idx| {});
        receiver.ring_mut().clear_notify_on_empty();

        let mut handled_any = false;
        while let Some(item) = receiver.recv_next() {
            handled_any = true;
            match item {
                Ok((sqe, _payload)) => {
                    // Mutate payload in-place inside the shared BufferSlab (zero copies!).
                    if let Some(buf) = receiver.inflight_slice_mut(&sqe) {
                        for b in buf.iter_mut() {
                            b.make_ascii_uppercase();
                        }
                    }
                    // Publishes Cqe::slab(...) and clears `sqe.slot_idx` from InflightSlotSet.
                    let _ = receiver.complete(&sqe, sqe.len as i64);
                }
                Err((bad_sqe, err)) => {
                    // Rejects duplicate in-flight slots (ERR_DUP_SLOT) or OOB/bad-gen (ERR_INVAL)
                    // without disturbing any legitimate in-flight slot!
                    let _ = receiver.reject(&bad_sqe, err);
                }
            }
        }

        if handled_any {
            let _ = sys.doorbell_ring(producer_doorbell, 1);
            continue;
        }

        // Dekker idle park: set SQ_NOTIFY_ON_EMPTY -> SeqCst fence -> re-check sq_tail.
        if receiver.ring_mut().arm_notify_and_check_empty() && !active_bitmap.any_pending(words) {
            let _ = sys.wait(1, 0);
        }
    }
}
```

### Two-Phase Capability Transfer (`CAP_SEND` / `CAP_RECV` Escrow)

Capabilities are never placed raw in shared memory. Instead, Cairn uses two-phase kernel escrow bound to a `CapEndpoint` (see `userspace/ping/src/main.rs` and `userspace/pong/src/main.rs` for the full live example):

1. **Sender escrows the capability** via the System SQ, optionally attenuating its rights:
   ```rust
   let grant_id: u32 = sys.cap_send(
       CapId(boot.cap_endpoint_cap),
       CapId(boot.peer_doorbell_cap),
       cap_rights::SIGNAL, // attenuated subset of rights
       0x2001,
   )?;
   ```
   The pending escrow is billed to the sender's `MemoryQuota` (preventing escrow-flood DoS).
2. **Sender attaches `grant_id`** inside `sqe.cap_or_grant` (e.g., via `ZeroCopySender::send_lease_at`).
3. **Receiver claims the capability into its own chosen CSpace slot**:
   ```rust
   if sqe.cap_or_grant != 0 {
       let dst_slot = CapId(64);
       sys.cap_recv(CapId(boot.cap_endpoint_cap), sqe.cap_or_grant, dst_slot, 0x3001)?;
   }
   ```
   If the sender cancels (`OP_CAP_CANCEL_GRANT`) or exits before pickup, the kernel cleanly reclaims the escrow slot and refunds the sender's quota.

### Built on This Pattern: `cairn-svc` & `cairn-net`

Cairn's own system services follow this exact zero-copy ring + slab template:

- **Out-of-process storage (`userspace/blk-svc` + `cairn-svc`)**: `userspace/blk-svc` owns the PCIe VirtIO-Blk BAR, IRQ, and hardware `IommuDomain` capability. Client domains (like `init` or storage engines) never touch hardware; they use `cairn_svc::BlkServiceClient` over a peer SPSC ring and shared `BufferSlab` to issue zero-copy sector reads/writes and flushes.
- **Userspace networking (`cairn-net`)**: `VirtioNetDriver` drives VirtIO-Net RX/TX virtqueues inside an IOMMU-isolated `System` domain, feeding Ethernet frames directly into `NetStack` (ARP, IPv4, ICMP, UDP/TCP) with zero kernel networking code.

---

## 5. Tutorial 4: Pathless Storage (`cairn-store`) & `ext4` Interop

Cairn replaces ambient hierarchical filesystems with **`cairn-store`**, a `#![no_std]` + `alloc`, `#![forbid(unsafe_code)]`, Copy-on-Write object store over any `cairn_fs::BlockDevice` (such as `cairn_svc::BlkServiceClient` or a raw VirtIO-Blk driver):

- **Pathless, tag-indexed objects**: Objects carry `key:val` tags (`name:httpd.conf`, `tag:config`, `app:httpd`) instead of fragile directory paths.
- **Dual atomic superblock ring (`txg % 2`)**: Every commit writes fresh 4 KiB CoW extents + catalog, flushes, and flips the alternate superblock—crashing mid-write always recovers cleanly to the prior transaction.
- **End-to-end Castagnoli CRC32C**: Superblocks, catalogs, snapshot tables, and every data extent are checksummed on every read.
- **O(1) CoW snapshots & rollback**: Snapshots pin existing catalog and extent blocks without copying a single byte of data.

### Everyday Rust Workflow (`cairn-store`)

```rust
use cairn_fs::BlockDevice;
use cairn_store::CairnStore;

fn manage_config<B: BlockDevice>(blk: B) -> Result<(), i64> {
    // Mount existing volume (with automatic dual-superblock crash recovery) or format fresh.
    let mut store = CairnStore::open_or_format(blk)?;

    // 1. Create or atomically update a named object with searchable tags.
    let cfg_id = store.put_named(
        "httpd.conf",
        &[("tag", "config"), ("app", "httpd"), ("env", "staging")],
        b"listen=0.0.0.0:8080\nworkers=2\n",
    )?;

    // 2. Query objects by arbitrary tag intersections (no directory traversal).
    let configs = store.query(&[("tag", "config"), ("app", "httpd")]);
    assert_eq!(configs.len(), 1);

    // 3. Take an O(1) CoW snapshot before making risky edits.
    let _txg = store.snapshot("pre-upgrade")?;

    // 4. High-level read -> transactional update -> append -> tag edit via ObjectHandle.
    {
        let mut h = store.handle(cfg_id);
        let before = h.read_to_string()?;
        assert!(before.contains("workers=2"));

        // Transactional RMW: if the closure returns Err, disk state is completely untouched.
        h.update(|bytes| {
            let text = core::str::from_utf8(bytes).map_err(|_| cairn_abi::errno::ERR_INVAL)?;
            let updated = text.replace("workers=2", "workers=4");
            bytes.clear();
            bytes.extend_from_slice(updated.as_bytes());
            Ok(())
        })?;

        h.append(b"tls=strict\n")?;
        h.remove_tag("env", "staging")?;
        h.add_tag("env", "prod")?;
    }

    // 5. Seal sensitive artifacts immutable (further writes/tags/deletes return ERR_PERM).
    let key_id = store.put_named("tls.key", &[("tag", "secret")], b"ed25519-key-material")?;
    store.seal(key_id)?;

    // 6. Something broke in prod? Roll back the entire volume in O(1).
    store.rollback("pre-upgrade")?;
    Ok(())
}
```

### Everyday Interactive `cairn-sh` Workflow

`cairn-sh` brings fish-like syntax highlighting, inline autosuggestions (`→` / `Ctrl+F`), and `Tab` completion over objects, tags, and snapshots. Use `use` to focus on a tag scope (shown directly in your prompt and auto-applied to `ls` and `put`):

```
cairn> use #config app=httpd
scope: #config app=httpd

cairn [#config app=httpd]> put httpd.conf "listen=0.0.0.0:8080" #draft
saved httpd.conf (id=#1, 19 bytes, #config app=httpd #draft)

cairn [#config app=httpd]> append httpd.conf "\nworkers=4"
appended 10 bytes to httpd.conf

cairn [#config app=httpd]> tag httpd.conf +env=prod -#draft
tagged httpd.conf: name=httpd.conf #config app=httpd env=prod

cairn [#config app=httpd]> ls
NAME                     SIZE   GEN  FLAGS   TAGS
httpd.conf               29 B     3  -       #config app=httpd env=prod

cairn [#config app=httpd]> cat httpd.conf
listen=0.0.0.0:8080
workers=4

cairn [#config app=httpd]> snap pre-upgrade
snapshot pre-upgrade created (txg=6)

cairn [#config app=httpd]> put httpd.conf "broken-config"
saved httpd.conf (id=#1, 13 bytes, #config app=httpd)

cairn [#config app=httpd]> rollback pre-upgrade
rolled back store to snapshot pre-upgrade

cairn [#config app=httpd]> use clear
scope cleared

cairn> ls #config
```

### `/ext4` Interop & Opt-In `cairn-posix`

Need to exchange files with Linux host tooling or inspect disk images? `cairn-sh` mounts a persistent RW `ext4` disk (powered by `cairn-ext4`) at `/ext4` alongside the read-only Limine boot FAT volume at `/boot`:

```
cairn> ls /ext4
cairn> mkdir /ext4/export
cairn> write /ext4/export/notes.txt "exported from Cairn"
cairn> cat /ext4/export/notes.txt
cairn> hexdump /ext4/export/notes.txt 64
cairn> rm /ext4/export/notes.txt
cairn> blk info
cairn> blk read 0
```

When porting legacy C/Rust libraries that expect POSIX `open`/`read`/`write`/`openat`/`pipe`/`poll`/`mmap_anon`/`clock_gettime`, wrap your delegated mount and clock in **`cairn_posix::PosixEnv`**. Every path is normalized through `confine_path()` so `openat(dirfd, "../../etc/passwd", ...)` is strictly rejected with `EACCES`—zero Ring-0 POSIX state required.

---

## 6. Tutorial 5: Supervision Trees (`boot.tree`) & Live Observability

In Cairn, there is no `systemd` monolith or global process table. The root supervisor (`init`) parses **`userspace/boot.tree`** from `initrd.tar` and constructs a nested **Capability Derivation Tree (CDT)** of supervisors and services. Every nested block narrows `TrustTier` monotonically and carves out a bounded `MemoryQuota`.

### Writing `userspace/boot.tree`

Here is the live `boot.tree` schema supported by `cairn_sh::boottree::parse_boot_tree` (using Cairn's `*-svc` naming convention):

```
# Nested blocks define strict MemoryQuota, TrustTier, and CDT revocation boundaries.

supervisor init tier=system {
    service broker elf=broker-svc tier=system quota=4M restart=on-fault
    service tty0   elf=tty-svc    tier=system quota=4M restart=on-fault
    service blk0   elf=blk-svc    tier=system quota=4M match=pci:1af4:1042 restart=on-fault
    service store0 elf=store-svc  tier=system quota=8M restart=on-fault
    service net0   elf=net-svc    tier=system quota=8M restart=on-fault
    service fb0    elf=fb-svc     tier=system quota=32M match=pci:1af4:1050 restart=on-fault
}
```

#### Supported `boot.tree` Attributes

| Attribute | Values | Meaning |
|---|---|---|
| `elf` | `<filename.elf>` | ELF64 binary inside `initrd.tar` (required for `service`) |
| `tier` | `kernel`, `system`, `user`, `untrusted` | Immutable minimum `TrustTier` (children can only narrow, never elevate) |
| `quota` | e.g. `512K`, `4M`, `12M` | `MemoryQuota` cap carved from parent via `OP_QUOTA_SPLIT` |
| `match` | `pci:<vendor>:<device>` | Binds matching PCIe ECAM device `(PciDevice, MmioBar, Irq, IommuDomain)` caps |
| `restart` | `never` (default), `on-fault`, `always` | Supervisor restart policy when a domain faults or exits |
| `optional` | `true`, `false` (default) | Do not fail boot if hardware `match=` is absent on this machine |
| `autostart` | `true` (default), `false` | Launch automatically at boot vs. on-demand via `spawn` |
| `needs` / `caps` | comma-separated lists | Declarative service dependencies and capability grants |

Revoking a supervisor's capability (`revoke demo-sv`) cascades through the kernel's CDT (preemptible 64-node quanta + QSBR reclamation) and cleanly tears down every child domain, memory frame, and DMA mapping under that subtree.

### Live Observability & Debugging in `cairn-sh`

All inspection commands operate strictly on domains reachable from your shell's CSpace—address targets by local alias (`blk0`, `ping`) or explicit slot (`@0`, `@12`):

- **`sv` / `sv manifest`** — Renders the declarative `boot.tree` overlaid with live domain states, quotas, and any ad-hoc `spawn`ed domains (`sv manifest` prints the raw numbered `boot.tree`):
  ```
  cairn> sv
  Cairn Supervision Tree (boot.tree + live CSpace)
  ├── init [supervisor] tier=system (RUNNING @0)
  │   ├── blk0 [service] elf=virtio-blk.elf tier=system quota=4M match=pci:1af4:1042
  │   ├── net0 [service] elf=virtio-net.elf tier=system quota=4M optional
  │   └── demo-sv [supervisor] tier=user quota=12M
  │       ├── fault-probe [service] autostart=false
  │       ├── ping [service] autostart=false
  │       └── pong [service] autostart=false
  ```

- **`ps` and `top`** — Reads kernel-updated read-only per-domain `DomainTelemetry` pages (`OP_TELEMETRY_MAP`). `ps` prints a one-shot table (`ALIAS`, `CAP`, `DOM`, `TIER`, `STATE`, `RING_ENTERS`, `SQES`, `FAULTS(I/P)`, `QUOTA`, `[TAP]`); `top` refreshes every 500ms alongside CPU count, RAM frames, SQPOLL serviced count, and active IOMMU backend (`q` to exit).

- **`caps [alias|@cap]`** — Runs `OP_CAP_INSPECT` to display every active or revoking capability slot in a target domain's CSpace, decoding its 12-bit rights mask (`R W X M G V S T D I P Q` = Read, Write, Exec, Map, Grant, Revoke, Signal, Wait, DMA, Inspect, Tap, SQPoll):
  ```
  cairn> caps @0
  SLOT   KIND          RIGHTS           CDT  OBJ_ID STATUS
  @0     Domain        RWXMGVSTDIPQ       1       1 ACTIVE
  @2     MemoryQuota   RW--GV------       3       1 ACTIVE
  ```

- **`trace [alias|@cap]`** — Reads the domain's lock-free overwriting `FlightRecorderPage` (`OP_FLIGHT_RECORDER_MAP`), showing microsecond-timestamped kernel events (`RING_ENTER`, `SQE_EXEC`, `FAULT_INLINE`, `FAULT_PAGER`, `DEADLOCK`, `RING_TAP`, `IOMMU_OP`, `CAP_REVOKE`) without ever stalling the traced domain.

- **`tap [group]`** — Exercises live **`OP_RING_TAP`** interposition (`OP_RING_TAP_ATTACH` / `OP_RING_TAP_DETACH`) on an IPC group. The kernel routes producer/consumer ring PTEs through an intermediate tap ring with read-only `BufferSlab` access, captures live upstream/downstream SQ/CQ head/tail counters and a slab payload hex preview, and detaches transparently.
  - **Strict 1:1 mode (default)**: Tap observes, delays, or fails-closed while preserving monotonic `u32` counters; detach restores direct PTEs with peers' private shadow indices provably coherent.
  - **Resync mode (`sqe_flags::TAP_RESYNC_MODE`)**: For transforming/splitting proxies, detach flags `RESYNC_COUNTERS` in control pages so `cairn-rt` peers re-seed their cached indices automatically.

- **Hardware & lifecycle checks**: Use `lspci` (PCIe ECAM devices + VirtIO caps), `iommu` (ARM SMMUv3 / Intel VT-d / RISC-V IOMMU status), `spawn <elf> --tier user --quota 4M --as <name>`, `revoke <alias|@cap>`, and `test` (on-demand integration suite).

---

## 7. Tutorial 6: Standalone CLI/TUI Programs, Service Brokering & `#bin` Apps

Cairn's pure-userland execution model runs everyday CLI tools (`dmesg.elf`, `lspci.elf`, `top.elf`) and interactive TUI apps (`edit.elf`) as **standalone ELF64 domains** in their own isolated `VSpace`, talking to the supervisor over zero-copy SPSC rings (`cairn.proc.v1`), while core services (`brokerd`, `tty0`) auto-boot from `boot.tree` and expose typed SPSC protocols (`cairn.broker.v1`, `cairn.tty.v1`).

### 7.1 Building Standalone Pure-Cairn CLI & TUI Programs (`cairn.proc.v1` / `ProcClient`)

When `cairn-sh` runs a standalone binary such as `dmesg.elf`, `lspci.elf`, `top.elf`, or `edit.elf`, the supervisor spawns it in an isolated `VSpace` as `SPAWN_ROLE_IPC_PRODUCER` (`boot.is_producer == 1`) with:

- **ZERO Ring-0 `OP_CONSOLE_*` calls** — all terminal output and interactive keystrokes flow through the supervisor's SPSC ring (`WRITE_STDOUT` / `READ_STDIN`).
- **ZERO direct disk, PCI, or IOMMU authority** — storage and file access flow through capability-scoped `STORE_GET`/`STORE_PUT` and `FS_READ`/`FS_WRITE` RPCs mediated by the supervisor.
- **Zero-copy shared `BufferSlab` (16 slots)** — slot `0` (`PROC_REQ_SLOT_IDX`) carries request payloads (stdout, stdin, object names, paths), slot `1` (`PROC_DATA_SLOT_IDX`) carries object/file data, and slot `15` (`LAUNCH_SLAB_SLOT_IDX`) carries the read-only launch block.

#### Shared Slab Slot 15 (`LAUNCH_SLAB_SLOT_IDX`) Layout

Before starting the child VCore, the supervisor calls `cairn_svc::encode_launch_block()` to populate shared `BufferSlab` slot `15` (`LAUNCH_SLAB_SLOT_IDX`):

```text
Shared BufferSlab Slot 15 (LAUNCH_SLAB_SLOT_IDX = 15)
┌────────────────────────────────────────────────────────────────────────────┐
│ Offset 0..208: LaunchHeader (#[repr(C)], 208 bytes, 0 padding)             │
│   magic       : u32 = 0x4341_524E ("CARN" big-endian ASCII)                │
│   flags       : u32 (bit 0 = LAUNCH_FLAG_INTERACTIVE)                      │
│   argc        : u32 (0..=LAUNCH_MAX_ARGS = 16)                             │
│   grant_count : u32 (0..=LAUNCH_MAX_GRANTS = 8)                            │
│   arg_offsets : [u16; 16]  (byte offset of arg i from start of slot 15)    │
│   arg_lens    : [u16; 16]  (UTF-8 byte length of arg i)                    │
│   grants      : [LaunchGrant; 8]  (each 16B: { tag: u32, grant_id: u32,    │
│                                                seq_token: u64 })           │
├────────────────────────────────────────────────────────────────────────────┤
│ Offset 208..N: Contiguous UTF-8 argument bytes                             │
│   [ arg[0] bytes ][ arg[1] bytes ] ... [ arg[argc-1] bytes ]               │
└────────────────────────────────────────────────────────────────────────────┘
```

#### `cairn.proc.v1` Wire Opcodes (`cairn_svc::proc_op`)

| Opcode | ID | `ProcClient` Method | Slab Slots Used | Purpose |
|---|---:|---|---|---|
| `WRITE_STDOUT` | `1` | `write_stdout`, `write_str`, `stdout(&mut sys)` | Slot 0 (`PROC_REQ_SLOT_IDX`) | Chunked write to supervisor stdout (`ProcStdout` implements `core::fmt::Write`) |
| `READ_STDIN` | `2` | `read_stdin(&mut sys, &mut buf)` | Slot 0 (`PROC_REQ_SLOT_IDX`) | Non-blocking interactive stdin read (`0` bytes if empty) |
| `STORE_GET` | `3` | `store_get(&mut sys, name, &mut out)` | Slot 0 (name) → Slot 1 (data) | Read a named `cairn-store` object |
| `STORE_PUT` | `4` | `store_put(&mut sys, name, data)` | Slot 0 (name), Slot 1 (data) | Write or create a named `cairn-store` object |
| `FS_READ` | `5` | `fs_read(&mut sys, path, &mut out)` | Slot 0 (path) → Slot 1 (data) | Read a `/ext4/...` or `/boot/...` file |
| `FS_WRITE` | `6` | `fs_write(&mut sys, path, data)` | Slot 0 (path), Slot 1 (data) | Write a `/ext4/...` file |
| `EXIT` | `7` | `exit(&mut sys, code)` | None (`args[0] = code`) | Signal clean termination with exit code before parking |

#### Receiving Pre-Staged Capability Grants at Launch (`OP_CAP_SEND` → `OP_CAP_RECV`)

When a supervisor wants to delegate a specific capability (such as a device cap, scoped service ring, or memory object) to a standalone program at launch, it escrows the capability via `OP_CAP_SEND` on the child's `CapEndpoint` and records the returned `(tag, grant_id, seq_token)` inside `LaunchHeader.grants[]`. On startup, the child claims each grant into a chosen local CSpace slot using `proc.claim_grant(...)`, which submits `OP_CAP_RECV` with `args = [grant.grant_id, dst_slot, grant.seq_token, 0]`:

```rust
const CLAIMED_SLOT: CapId = CapId(32);

if let Some(grant) = proc.grant(0) {
    let cap: CapId = proc.claim_grant(&mut sys, grant, CLAIMED_SLOT, 1)?;
    // `cap` is now active at local slot `@32` with the supervisor's attenuated rights.
}
```

#### Complete Minimal Standalone Program (`#![no_std]`, `#![no_main]`)

Drop this into a new workspace binary crate (with `cairn-rt` and `cairn-svc` in `Cargo.toml` and the standard `build.rs` from Tutorial 1). See [`userspace/dmesg/src/main.rs`](../userspace/dmesg/src/main.rs) and [`userspace/edit/src/main.rs`](../userspace/edit/src/main.rs) for full production examples.

```rust
#![no_std]
#![no_main]

use core::fmt::Write as _;
use core::panic::PanicInfo;

use cairn_rt::{CapId, UserBootstrap, enter_flags, ring_enter};
use cairn_svc::ProcClient;

const CLAIMED_GRANT_SLOT: CapId = CapId(32);

fn park_forever() -> ! {
    loop {
        let _ = ring_enter(enter_flags::WAIT, 1, 0);
    }
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };

    // Attach to the supervisor's SPSC ring, shared BufferSlab, doorbell, and CapEndpoint.
    let Some(mut proc) = (unsafe { ProcClient::from_bootstrap(&boot) }) else {
        park_forever();
    };

    // 1. Optional: claim any pre-staged capability grant handed off via OP_CAP_SEND.
    if let Some(grant) = proc.grant(0) {
        if let Err(e) = proc.claim_grant(&mut sys, grant, CLAIMED_GRANT_SLOT, 1) {
            let _ = writeln!(proc.stdout(&mut sys), "failed to claim grant 0 (errno={e})\r");
            let _ = proc.exit(&mut sys, 2);
            park_forever();
        }
    }

    // 2. Read CLI arguments from shared BufferSlab slot 15 (LAUNCH_SLAB_SLOT_IDX).
    let argc = proc.argc();
    let _ = writeln!(proc.stdout(&mut sys), "standalone tool: argc={argc}\r");
    for i in 0..argc {
        if let Some(arg) = proc.arg(i) {
            let _ = writeln!(proc.stdout(&mut sys), "  arg[{i}] = {arg}\r");
        }
    }

    // 3. Capability-scoped storage / file I/O (zero direct disk or PCI authority).
    let target = proc.arg(0).unwrap_or("greeting.txt");
    let _ = proc.store_put(&mut sys, target, b"hello from cairn.proc.v1\n");

    let mut buf = [0u8; 256];
    if let Ok(n) = proc.store_get(&mut sys, target, &mut buf) {
        if let Ok(text) = core::str::from_utf8(&buf[..n]) {
            let _ = writeln!(proc.stdout(&mut sys), "stored '{target}': {text}\r");
        }
    }
    // For `/ext4/...` paths, use `proc.fs_read(&mut sys, path, &mut buf)` and
    // `proc.fs_write(&mut sys, path, bytes)` identically.

    // 4. Interactive stdin poll (non-blocking; returns 0 when no keystrokes are queued).
    let mut key = [0u8; 16];
    if let Ok(n) = proc.read_stdin(&mut sys, &mut key) {
        if n > 0 {
            let _ = writeln!(proc.stdout(&mut sys), "read {n} stdin byte(s)\r");
        }
    }

    // 5. Notify supervisor of clean exit code 0 and park VCore.
    let _ = proc.exit(&mut sys, 0);
    park_forever();
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    park_forever();
}
```

> **Note:** On raw serial terminals, end printed lines with `\r\n` (e.g. `writeln!(..., "...\r")`) so carriage return and line feed both render cleanly. For heap-backed TUI tools like `edit.elf` or `top.elf`, add `#[global_allocator] static HEAP: DemandZeroHeap = DemandZeroHeap::new();` and call `HEAP.init_via_system_ring(&mut sys, ...)` before allocating.

---

### 7.2 Service Discovery & Capability Brokering (`broker-svc` / `cairn.broker.v1`)

Instead of ambient filesystem socket paths (`/var/run/*.sock`), Cairn boots an isolated out-of-process service registry and capability broker — **`broker-svc`** — declared right at the top of `userspace/boot.tree` alongside **`tty-svc`**, **`blk-svc`**, **`store-svc`**, **`net-svc`**, and **`fb-svc`**:

```text
supervisor init tier=system {
    service broker elf=broker-svc tier=system quota=4M restart=on-fault
    service tty0   elf=tty-svc    tier=system quota=4M restart=on-fault
    service blk0   elf=blk-svc    tier=system quota=4M match=pci:1af4:1042 restart=on-fault
    service store0 elf=store-svc  tier=system quota=8M restart=on-fault
    service net0   elf=net-svc    tier=system quota=8M restart=on-fault
    service fb0    elf=fb-svc     tier=system quota=32M match=pci:1af4:1050 restart=on-fault
}
```

#### `cairn.broker.v1` Protocol (`BrokerClient` & `BrokerRecord`)

`brokerd.elf` runs as an isolated `IPC_CONSUMER` (`is_producer == 0`) domain serving zero-copy RPCs over a shared `BufferSlab` (slot 0) using fixed **96-byte `#[repr(C)]` `BrokerRecord`** entries (`name`: up to 24 UTF-8 bytes, `protocol`: up to 32 UTF-8 bytes, `tier`, `state`, `ipc_group`, `domain_id`, `cap_hint`):

| Opcode (`broker_op`) | ID | `BrokerClient` Method | Purpose |
|---|---:|---|---|
| `REGISTER` | `1` | `register(&mut sys, &record)` | Insert or update a 96-byte `BrokerRecord` by service name |
| `LOOKUP` | `2` | `lookup(&mut sys, name) -> Result<BrokerRecord, i64>` | Look up a single service record by UTF-8 name |
| `LIST` | `3` | `list(&mut sys, &mut out) -> Result<usize, i64>` | Enumerate all registered `BrokerRecord`s into `out` |
| `UNREGISTER` | `4` | `unregister(&mut sys, name)` | Remove a service entry from the registry |
| `SHUTDOWN` | `5` | `shutdown_service(&mut sys)` | Cleanly park `brokerd` (emits `BROKER_SHUTDOWN_MARKER`) |
| `SVC_OP_DESCRIBE` | `0xFFFF` | `describe(&mut sys, &mut out) -> Result<usize, i64>` | Universal live service self-description |

```rust
use cairn_abi::TrustTier;
use cairn_rt::SystemRing;
use cairn_svc::{BrokerClient, BrokerRecord};

fn register_and_query(broker: &mut BrokerClient, sys: &mut SystemRing) -> Result<(), i64> {
    // 1. Register a service record (updates in place if name already exists).
    let rec = BrokerRecord::new(
        "tty0",
        "cairn.tty.v1",
        /* ipc_group */ 3,
        /* domain_id */ 2,
        TrustTier::System as u8,
        /* state */ 1,
    )
    .with_cap_hint(9);
    broker.register(sys, &rec)?;

    // 2. Look up a single service or list the entire registry.
    let found = broker.lookup(sys, "tty0")?;
    assert_eq!(found.protocol_str(), "cairn.tty.v1");

    let mut records = [BrokerRecord::default(); 16];
    let count = broker.list(sys, &mut records)?;
    let _ = count;

    // 3. Universal self-description (SVC_OP_DESCRIBE = 0xFFFF).
    let mut desc = [0u8; 256];
    let n = broker.describe(sys, &mut desc)?;
    let _text = core::str::from_utf8(&desc[..n]);

    // 4. Remove when tearing down a service.
    broker.unregister(sys, "tty0")?;
    Ok(())
}
```

#### Out-of-Process Console I/O (`tty-svc.elf` / `cairn.tty.v1`)

With `tty0` auto-booted from `boot.tree`, **`cairn-sh` routes interactive console TX/RX through out-of-process `tty-svc.elf`** (`cairn_svc::TtyServiceClient`, protocol `cairn.tty.v1`) rather than calling Ring-0 `OP_CONSOLE_*` syscalls directly:

- `tty-svc.elf` claims the platform UART IRQ via `tty_op::ATTACH_IRQ` (`1`) (`OP_IRQ_CLAIM(0)` + multishot `OP_WATCH_ADD`).
- `cairn-sh` transmits output via `tty_op::WRITE` (`2`) and drains keyboard input via `tty_op::READ` (`3`) across shared `BufferSlab` slot 0 with Dekker `Doorbell` / `ActiveBitmap` wakeups.
- `describe tty0` queries `SVC_OP_DESCRIBE` (`0xFFFF`) live over the same ring to inspect UART IRQ and TX/RX byte counters.

---

### 7.3 Installing & Running Custom Programs from `cairn-store` (`#bin`)

You do **not** have to rebuild `initrd.tar` or reboot Cairn to install and run new userland programs. When you type a command name in `cairn-sh`, the shell resolves standalone ELF64 binaries from both `initrd.tar` and **`cairn-store` objects tagged `#bin`**.

1. **Compile your standalone `cairn.proc.v1` program** with the strict-W^X linker script (Tutorial 1 or Tutorial 2):
   ```bash
   cargo build -p my-tool --target aarch64-unknown-none --release
   ```
2. **Store the ELF64 binary in `cairn-store` tagged `#bin`** (for example, by saving it via `store.put_named("my-tool.elf", &[("tag", "bin")], &elf_bytes)` from a Rust tool/installer, or transferring it into `cairn-store` over `/ext4` or HTTP):
   ```rust
   // Inside a Cairn installer or storage client:
   let id = store.put_named("my-tool.elf", &[("tag", "bin"), ("ver", "0.1.0")], &elf_bytes)?;
   // Optional: seal the binary immutable so nothing can tamper with it on disk.
   store.seal(id)?;
   ```
3. **Run it directly by name from `cairn-sh`**:
   ```text
   cairn ▸ ls #bin
   cairn ▸ my-tool --flag value
   ```

`cairn-sh` loads the CRC32C-verified ELF bytes from `cairn-store`, verifies strict W^X segments, encodes `--flag value` into shared `BufferSlab` slot 15 (`LAUNCH_SLAB_SLOT_IDX`), spawns an isolated `TrustTier::User` domain with a bounded `MemoryQuota`, streams its `cairn.proc.v1` stdout/stdin over the SPSC ring, and tears down the domain cleanly on `proc.exit()`.

---

## 8. Essential Userland Software Roadmap

With the microkernel, `cairn-std`, `cairn-sys`, `cairn-store`, `cairn-net`, `cairn-svc`, `cairn-posix`, `cairn-sh`, out-of-process `brokerd` + `tty-svc`, and standalone `cairn.proc.v1` utilities (`dmesg.elf`, `lspci.elf`, `top.elf`, `edit.elf`) in place, here are the highest-leverage userland components Cairn needs next—designed natively for capabilities and zero-copy rings rather than blind POSIX ports:

1. **Pager & Richer Editor Extensions (`cairn-less`, `edit` CoW Safety Snapshots)**
   - Standalone `edit.elf` already edits `cairn-store` objects and `/ext4` files interactively and in batch mode over `cairn.proc.v1`; next steps include a standalone pager (`less.elf`), multi-slot large-file streaming, and automatic pre-save `cairn-store` snapshots.

2. **Full Capability-Wiring Policy in `brokerd`**
   - `brokerd.elf` (`cairn.broker.v1`) already runs out-of-process with `REGISTER`/`LOOKUP`/`LIST`/`UNREGISTER`/`SVC_OP_DESCRIBE`; next step is wiring declarative `needs=` and `caps=` edges from `boot.tree` using automated per-client `OP_CAP_SEND` / `OP_CAP_RECV` escrow.

3. **Package & Object Bundle Manager (`cairn-pkg`)**
   - Content-addressed ELF64 + manifest bundles stored as `seal()`ed `cairn-store` objects tagged `#pkg name=<pkg> ver=<semver>`.
   - Upgrades atomically via a single `cairn-store` transaction + pre-upgrade `snapshot()`, giving every package install O(1) instant rollback on failed health checks.

4. **TLS / Crypto Stack & Capability-Sandboxed `sshd`**
   - Pure-Rust TLS 1.3 + Ed25519/X25519 over `cairn-net::NetStack`.
   - Each authenticated SSH session spawns a fresh `TrustTier::User` domain carrying *only* the session's console ring and explicitly delegated `cairn-store` tag scopes—eliminating `setuid` root privilege escalation entirely.

5. **Async HTTP / DNS Client & Stub Resolver (`cairn-http`, `dns-svc`)**
   - `dns-svc` runs in `TrustTier::Untrusted` (parsing untrusted UDP packets with zero storage authority), serving resolved records over a tiny SPSC ring.
   - `cairn-http` drives concurrent non-blocking requests on `cairn_std::Executor` + `cairn-net::NetStack`.

6. **Structured System Log Daemon (`log-svc`)**
   - Ingests structured log records from domains over zero-copy SPSC slabs and tails kernel `FlightRecorderPage` rings asynchronously.
   - Persists queryable, append-only log streams in `cairn-store` (`#log svc=blk0 level=warn`) with automatic ring rotation and zero disk-full panics.

7. **Level-2 Linux ELF Compatibility Runner (`linux-compat`)**
   - A 100% userspace personality domain built atop `cairn-posix` and `cairn-std::elf`, intercepting Linux syscalls via `OP_FAULT` / trap redirection to run unmodified static Linux/musl ELF binaries inside an `Untrusted` capability sandbox—keeping Ring-0 permanently free of POSIX complexity.
