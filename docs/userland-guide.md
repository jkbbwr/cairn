# Cairn OS Userland Developer Guide

Welcome to Cairn OS userspace. You keep everything you love about modern systems programming — Rust `std`, `egui`, C11/C++20/Zig, async I/O, zero-copy rings — without fifty years of ambient `root` privileges, global PIDs, or Ring-0 POSIX bloat.

> Coming from Linux, macOS, or BSD? Start with [**Coming from Unix to Cairn OS**](coming-from-unix.md) for how `root`/`sudo`, `fork()`, pipes, signals, `/etc`, and drivers map onto Cairn's capability model.

This guide walks you step-by-step through every way to build software on Cairn:

1. [The Cairn Userland Mental Model](#1-the-cairn-userland-mental-model)
2. [Walkthrough 1: Standard Rust (`std`) Apps with `+cairn`](#2-walkthrough-1-standard-rust-std-apps-with-cairn)
3. [Walkthrough 2: Graphical Apps (`egui` & Low-Level `GuiWindow`)](#3-walkthrough-2-graphical-apps-egui--low-level-guiwindow)
4. [Walkthrough 3: Pure-Cairn `#![no_std]` Rust (`cairn` & `#[cairn::main]`)](#4-walkthrough-3-pure-cairn-no_std-rust-cairn--cairnmain)
5. [Walkthrough 4: C11, C++20 & Zig Apps (`<cairn_app.h>`, `cairn_printf`, Zero-Copy IPC)](#5-walkthrough-4-c11-c20--zig-apps-cairn_apph-cairn_printf-zero-copy-ipc)
6. [Walkthrough 5: Writing Out-of-Process Services (`RpcServer`, `cairn-svc`, `boot.tree`)](#6-walkthrough-5-writing-out-of-process-services-rpcserver-cairn-svc-boottree)
7. [Walkthrough 6: Fast Inner Loop, Testing, Debugging & `.stone` Packaging](#7-walkthrough-6-fast-inner-loop-testing-debugging--stone-packaging)

---

## 1. The Cairn Userland Mental Model

### Domains, Capabilities & Rings
Every program runs in an isolated **Domain** with:
- Its own page tables (ASID/PCID), mandatory PIE + ASLR (`-C relocation-model=pic`), and strict W^X enforcement.
- A 2-level capability table (**CSpace**, indexed by local `CapId`), a bounded `MemoryQuota`, and an immutable minimum `TrustTier` (`Kernel`, `System`, `User`, `Untrusted`).
- Lock-free asymmetric **SPSC rings** (Producer RW page + Consumer RW page) and zero-copy **Buffer Slabs**, driven by a single kernel trap (`ring_enter`) with Dekker wakeups and coalesced `ActiveBitmap` notifications.

### Choosing the Right Layer

| Layer | Best For | Entry Point | Toolchain |
| :--- | :--- | :--- | :--- |
| **Native Rust `std` (`+cairn`)** | Full Rust crates, `std::thread`, `std::net`, `std::fs`, **`egui` GUI apps** | Normal `fn main()` | `cargo +cairn` (`just install-rust-toolchain`) |
| **Pure-Cairn Rust (`cairn` crate)** | Slim system CLI/TUI/GUI utilities (`dmesg`, `top`, `shutdown`, `sak-ui`, `gtop`) | `#[cairn::main]` (`#![no_std]`) | Stable `cargo` (`*-unknown-none`) |
| **C11 / C++20 / Zig L0 SDK** | Native zero-POSIX C/C++/Zig tools & parent/child IPC (`<cairn_app.h>`, `<cairn.hpp>`, `sdk/zig`) | Normal `int main(int argc, char **argv)` | `zig cc` / `zig c++` / `zig build` |
| **Low-Level Services (`cairn-svc` / `cairn-rt`)** | Out-of-process `*-svc` daemons & hardware IOMMU drivers (`fb-svc`, `net-svc`, `store-svc`) | `_start(boot_ptr)` + `RpcServer` | Stable `cargo` (`*-unknown-none`) |
| **L1 / L2 Compat** | Porting legacy POSIX C apps (`cairn-libc`) or running unmodified Linux ELFs (`linux-emu`) | Standard POSIX `main()` | `zig cc` / upstream Linux toolchain |

### Declarative Capability Manifests (`[package.metadata.cairn]`)
Workspace binaries declare their trust tier, required capabilities, and optional Start Menu metadata directly in `Cargo.toml` (no hardcoded allowlists in `init` or `cairn-store-seed`!):

```toml
[package.metadata.cairn]
tier = "user"                  # "user" | "system" | "untrusted"
caps = "fs:r,store,net,gui"    # fs, fs:r, store, store:r, net, proc, sys, gui, audio
ui = "gui"                     # omit for CLI/TUI; "gui" seeds into Start Menu
label = "My App"               # Start Menu display label
desc = "Short description"
icon = "MA"                    # 2-char badge
```

If a user runs your binary from an unprivileged shell without all declared `caps`, Cairn refuses launch cleanly, prints every missing capability, and tells them to run `vouch <prog>`! For dynamic runtime elevation inside a running GUI/CLI app, call `cairn::perm::request(...)` (which lights up `[SAK:N]` and `sak-ui`).

---

## 2. Walkthrough 1: Standard Rust (`std`) Apps with `+cairn`

Cairn ships a non-invasive `library/std` Platform Abstraction Layer (PAL) in [`sdk/rust-std/`](../sdk/rust-std/) backed by `libcairn_c_rt.a` (`OP_FUTEX`, `OP_VCORE_CREATE`, hardware TLS, `OP_RANDOM`, vDSO clock, and `cairn.proc.v1` FS/Net/Env/Process/Stdio).

### Step 1: One-Time Sysroot Setup
Requires `nightly` + `rust-src` + `zig`:

```bash
rustup toolchain install nightly --component rust-src
just install-rust-toolchain aarch64   # or `all` for aarch64 + x86_64 + riscv64
```

This builds `build/cairn-std-sysroot/` (never mutating your existing `~/.rustup` toolchains) and links it as `+cairn`.

### Step 2: Write Normal Rust (`fn main()`)
Look at [`sdk/rust-std/examples/hello-std/src/main.rs`](../sdk/rust-std/examples/hello-std/src/main.rs) — zero `#![no_std]`, zero `#![no_main]`, standard `std::*` everywhere:

```rust
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

fn main() {
    let t0 = Instant::now();
    let shared = Arc::new(Mutex::new(0u64));

    let handles: Vec<_> = (1..=3u64)
        .map(|id| {
            let s = Arc::clone(&shared);
            thread::spawn(move || {
                *s.lock().unwrap() += id * 10;
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }

    let mut map = HashMap::new(); // seeded via Ring-0 OP_RANDOM
    map.insert("sum", *shared.lock().unwrap());
    thread::sleep(Duration::from_millis(5));
    println!("os={} sum={} elapsed={:?}", std::env::consts::OS, map["sum"], t0.elapsed());
}
```

### Step 3: Build & Run (~1s Loop)
```bash
cargo +cairn build --release \
  --manifest-path sdk/rust-std/examples/hello-std/Cargo.toml \
  --target targets/aarch64-unknown-cairn.json \
  -Z json-target-spec

# Direct-boot and assert output in QEMU (~1s on Apple Silicon HVF)
just test-app sdk/rust-std/examples/hello-std/target/aarch64-unknown-cairn/release/hello-std "ALL CHECKS PASSED"
```

---

## 3. Walkthrough 2: Graphical Apps (`egui` & Low-Level `GuiWindow`)

You have two great ways to build graphical apps on `fb-svc`:

### Option A: Native `egui` Apps (`sdk/cairn-egui`, Standard Rust `std`)
[`sdk/cairn-egui`](../sdk/cairn-egui/) bridges `egui` onto [`sdk/cairn-window`](../sdk/cairn-window/) (`cairn.fb.v1`), complete with:
- Automatic window resize handling (reallocating & reattaching the shared `MemoryObject` cleanly).
- Row-diffed dirty-rect blitting (`win.present(dx, dy, dw, dh)`) and event-driven `IdleScheduler` (~0% CPU at rest).
- Headless rasterization (`cairn_egui::render_headless`) for automated smoke testing!

Minimal `egui` app (see [`sdk/rust-std/examples/egui-demo`](../sdk/rust-std/examples/egui-demo/), [`cairn-files`](../sdk/rust-std/examples/cairn-files/), and [`cairn-edit`](../sdk/rust-std/examples/cairn-edit/)):

```rust
use cairn_egui::egui;

fn main() {
    let mut clicks = 0u32;
    let mut name = String::from("Cairn OS");

    cairn_egui::run("My egui App", 640, 420, |ctx| {
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading("Hello from native Rust std + egui!");
            if ui.button(format!("Clicked {clicks} times")).clicked() {
                clicks += 1;
            }
            ui.text_edit_singleline(&mut name);
        });
    })
    .expect("requires fb-svc desktop");
}
```

Build with `just build-egui-demo aarch64` (or `just build-cairn-files aarch64`), and seed into your desktop Start Menu via `just gui --reseed`.

### Option B: Slim `#![no_std]` Canvas Apps (`cairn::gui::GuiWindow`)
For ultra-small native GUI utilities (`gclock`, `gtop`, `gmixer`, `sak-ui`, `term`), use `cairn::gui::GuiWindow` with `cairn_gpu::Canvas`:

```rust
#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

use cairn::gui::{FbInputEvent, GuiWindow, GuiWindowConfig, fb_input_kind};
use cairn::prelude::*;
use cairn_abi::TrustTier;

#[cfg(not(test))]
#[cairn::main]
fn main() -> Result<()> {
    let cfg = GuiWindowConfig::new("Demo Window", 520, 320)
        .with_tier(TrustTier::User)
        .with_min_size(320, 200);
    let mut win = GuiWindow::open(cfg)?;
    let mut events = [FbInputEvent::default(); 16];
    let mut dirty = true;

    loop {
        if win.handle_lifecycle() {
            break;
        }
        if dirty {
            {
                let mut canvas = win.canvas();
                canvas.clear(0x000F_172A);
                canvas.draw_str_8x16(16, 16, "Pure-Cairn GuiWindow", 0x00F8_FAFC, None);
            }
            if !win.present() {
                break;
            }
            dirty = false;
        }
        let Ok(n) = win.poll_events(&mut events) else { break };
        for ev in &events[..n] {
            if ev.kind == fb_input_kind::RESIZE && ev.x > 0 && ev.y > 0 {
                if win.resize(ev.x as u32, ev.y as u32) {
                    dirty = true;
                }
            }
        }
        if !dirty {
            win.wait_timeout_ns(50_000_000);
        }
    }
    Ok(())
}
```

#### Requesting Extra Capabilities at Runtime (`cairn::perm`)
Any GUI or CLI app can request an elevated capability on demand without restarting — lighting up `[SAK:N]` and `sak-ui`:

```rust
use cairn::perm;
use cairn_svc::perm::{perm_cap, perm_scope, perm_state};

let (req_id, state) = perm::request(
    perm_cap::FS_WRITE,
    perm_scope::THIS_RUN,
    "/ext4/etc/net.conf",
    "Save edited network settings",
    &[0u8; 32],
)?;
// Poll non-blockingly in your UI event loop:
let (cur_state, _granted_scope) = perm::poll(req_id)?;
if cur_state == perm_state::APPROVED {
    // Write now succeeds!
}
```

---

## 4. Walkthrough 3: Pure-Cairn `#![no_std]` Rust (`cairn` & `#[cairn::main]`)

For small, fast workspace utilities compiled with stable Rust (`aarch64-unknown-none`), scaffold a crate with `just new-app`:

```bash
just new-app hello            # creates userspace/hello/{Cargo.toml,build.rs,src/main.rs}
```

Add `"userspace/hello"` to `[workspace].members` in `Cargo.toml`.

### `Cargo.toml` & `build.rs`
Every userspace Rust binary uses the shared [`cairn-build`](../crates/cairn-build/) helper so `build.rs` is literally 3 lines:

```rust
// userspace/hello/build.rs
fn main() {
    cairn_build::configure_userspace_linker();
}
```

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

[build-dependencies]
cairn-build.workspace = true

[package.metadata.cairn]
tier = "user"
caps = "fs:r,store"
```

### `src/main.rs` + Host Unit Testing (`cairn::mock`)
Use `#[cfg_attr(not(test), no_std)]` and `#[cfg_attr(not(test), no_main)]` so you can unit-test your entire app natively on macOS/Linux via `cargo test` using `cairn::mock::with_mock_runtime`!

```rust
#![cfg_attr(not(test), no_std)]
#![cfg_attr(not(test), no_main)]

extern crate alloc;

use cairn::prelude::*;
use cairn::std::{env, store, time};

fn run() -> Result<()> {
    let args = env::args();
    println!("Hello from Cairn! uptime={}ms args={args:?}", time::now_ns() / 1_000_000);
    store::put("hello-note", b"written via cairn::std::store\n")?;
    Ok(())
}

#[cfg(not(test))]
#[cairn::main]
fn main() -> Result<()> {
    run()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cairn::mock::{MockHost, with_mock_runtime};

    #[test]
    fn writes_store_note_and_prints_greeting() {
        let host = MockHost::new().with_args(&["--demo"]);
        let (final_host, res) = with_mock_runtime(host, run);
        assert!(res.is_ok());
        assert!(final_host.stdout_str().contains("Hello from Cairn!"));
        assert_eq!(
            final_host.store_get_bytes("hello-note").as_deref(),
            Some(&b"written via cairn::std::store\n"[..])
        );
    }
}
```

Available high-level modules in `cairn`:
- `cairn::std::{io, env, fs, store, net, process, random, refs, sync, sys, thread, time}`
- `cairn::gui` (`GuiWindow`, `GuiWindowConfig`, `Canvas`, clipboard)
- `cairn::perm` (`request`, `poll`, `sak_inbox_list`, `sak_inbox_decide`)
- `cairn::ipc` (direct zero-copy parent/child SPSC channels)
- `cairn::async_mod` (`Executor`, `join!`, `select!`, `channel`, `sleep_ms`)
- `cairn::lifecycle` (`Ctrl+C` / reload / shutdown mailbox)
- `cairn::lowlevel` (re-exports `cairn-std`: `Runtime`, `DemandZeroHeap`, `Cap<K, R>`, `SlabPool`)

---

## 5. Walkthrough 4: C11, C++20 & Zig Apps (`<cairn_app.h>`, `cairn_printf`, Zero-Copy IPC)

Cairn's native C runtime (`sdk/cairn-c-rt/`, compiled to `libcairn_c_rt.a`) includes `crt0.c` and `fmt.c` so C11 apps write a completely normal **`int main(int argc, char **argv)`** with **zero libc / POSIX tax** and automatic stdout flushing on return.

### Scaffold & Build
```bash
just new-app demo-c   --lang c     # apps/demo-c/
just new-app demo-cpp --lang cpp   # apps/demo-cpp/
just new-app demo-zig --lang zig   # apps/demo-zig/
```

### Pure-Cairn C11 (`<cairn_app.h>`)
See [`sdk/c/hello_c.c`](../sdk/c/hello_c.c) — uses `cairn_printf`, `cairn_snprintf`, typed `cairn_buf_t`, `cairn_env_*`, `cairn_clock_ns`, and `cairn_alloc`/`cairn_free`:

```c
#include <cairn_app.h>

int main(int argc, char **argv) {
    cairn_printf("hello from Cairn C11 (argc=%d, domain=%u, unix=%llu)\n",
                 argc, cairn_domain_id(), (unsigned long long)cairn_wall_clock_unix_secs());

    for (int i = 0; i < argc; ++i) {
        cairn_printf("  argv[%d] = %s\n", i, argv[i]);
    }
    return 0;
}
```

### Cairn-Style Parent/Child Zero-Copy IPC (No `fork()` or Pipes)
Instead of POSIX `fork()` + kernel-copied pipes, Cairn spawns isolated child domains connected by a direct SPSC ring + shared `BufferSlab` + Doorbell (`cairn_ipc_spawn`, `cairn_ipc_call`, `cairn_ipc_wait`).

From [`sdk/c/ipc_ping.c`](../sdk/c/ipc_ping.c):

```c
#include <cairn_app.h>

#define IPC_OP_PING 1U
#define IPC_OP_STOP 2U

int main(void) {
    cairn_ipc_channel_t ch;
    if (cairn_ipc_spawn("ipc-pong", NULL, 0U, &ch) < 0) {
        return 1;
    }

    uint8_t resp[256];
    int64_t n = cairn_ipc_call(&ch, IPC_OP_PING, (const uint8_t *)"PING #1", 7U, resp, sizeof(resp));
    if (n > 0) {
        cairn_printf("child replied: %.*s\n", (int)n, (const char *)resp);
    }

    (void)cairn_ipc_call(&ch, IPC_OP_STOP, (const uint8_t *)"STOP", 4U, resp, sizeof(resp));
    int32_t exit_code = -1;
    cairn_ipc_wait(&ch, 0U, &exit_code);
    return exit_code;
}
```

Check [`sdk/c/ipc_pong.c`](../sdk/c/ipc_pong.c) for the matching child loop (`cairn_ipc_parent_channel`, `cairn_ipc_recv`, `cairn_ipc_reply`), [`sdk/cpp/`](../sdk/cpp/) for C++20 (`<cairn.hpp>`), and [`sdk/zig/`](../sdk/zig/) for Zig. Build all SDK examples with `./scripts/build-sdk-examples.sh aarch64` and verify headers with `just check-c-header`.

---

## 6. Walkthrough 5: Writing Out-of-Process Services (`RpcServer`, `cairn-svc`, `boot.tree`)

All 18 Cairn system services (`broker-svc`, `tty-svc`, `blk-svc`, `fs-svc`, `store-svc`, `net-svc`, `fb-svc`, `audio-svc`, etc.) are standalone `TrustTier::System` domains using `cairn_svc::RpcServer`.

### Anatomy of a Cairn Service
1. **Protocol crate module** in `crates/cairn-svc/src/<name>.rs`:
   - Define a protocol name (`"cairn.myservice.v1"`), opcode constants, wire codecs (`WireWriter` / `WireReader`), and a typed client (`MyServiceClient` wrapping `RpcClient`).
   - Always support **`SVC_OP_DESCRIBE` (`0xFFFF`)** so `describe <svc>` works automatically from `cairn-sh`.
2. **Service binary** in `userspace/<name>-svc/src/main.rs`:
   - Bootstrap via `UserBootstrap::from_entry_arg(boot_ptr)` and `RpcServer::from_bootstrap(&boot, 0)`.
   - Use `ClientSlotTable` if serving multiple direct client rings concurrently (`fb-svc`, `net-svc`, `audio-svc` pattern), and never block the compositor/service on a stalled client CQ.
   - Park cleanly when idle using Dekker `SQ_NOTIFY_ON_EMPTY` arming + `OP_WAIT_ANY` (zero busy-spinning on Core 0).
   - Beat the lifecycle mailbox (`lifecycle_mailbox_from_slab`) each loop so `init`'s health watchdog knows the service is alive.
3. **Declare in [`userspace/boot.tree`](../userspace/boot.tree)**:
   ```text
   supervisor init tier=system {
       service mysvc elf=my-svc tier=system quota=8M restart=on-fault
   }
   ```
   `init` spawns the service at boot, registers it in `broker-svc` (`cairn.broker.v1`), monitors its health, and automatically restarts it if it faults.

For clean, real-world references, read [`userspace/time-svc/src/main.rs`](../userspace/time-svc/src/main.rs) (minimal single-client service) and [`userspace/fb-svc/src/main.rs`](../userspace/fb-svc/src/main.rs) (multi-client `ClientSlotTable` + PCIe/IOMMU hardware driver).

---

## 7. Walkthrough 6: Fast Inner Loop, Testing, Debugging & `.stone` Packaging

### ~1-Second Dev Loop (`just run-app` & `just test-app`)
Instead of rebuilding all 40+ binaries and formatting disks, build & direct-boot a single crate or `.elf` via ARM64 `booti` / OpenSBI:

```bash
just run-app cairn-dmesg --tail 5
just test-app cairn-dmesg "boot"
```

`just test-app` uses [`scripts/cairn-test-harness.py`](../scripts/cairn-test-harness.py) for structured execution, timeout handling, and output assertions.

### Side-Loading Into a Running VM (`just push`)
Start `httpd --allow-upload` inside Cairn, then push binaries or assets directly from your host without rebooting:

```bash
just push target/aarch64-unknown-none/cairn-slim/my-tool store/my-tool
just push notes.txt ext4/notes.txt
```

### Debugging & Crash Symbolization (`just debug` & `just sym`)
- **In-OS crash symbolizer**: when a domain faults, Ring-0 prints registers, `FAR_info`, `image` base/offset, and frame-pointer backtrace (`-C force-frame-pointers=yes`), and `crash-svc` automatically resolves ELF symbols + demangles Rust v0 names.
- **Host symbolizer**: resolve any PIE crash PCs against unstripped debug ELFs:
  ```bash
  just sym target/aarch64-unknown-none/debug/term 0x5d181000 0x5d18e80c 0x5d18e644
  ```
- **Live GDB / LLDB**:
  ```bash
  just debug aarch64   # starts QEMU with -s -S, kaslr: no, writes build/debug.gdb
  ```

### Packing & Signing `.stone` Bundles
Package any binary + manifest into an Ed25519-signed `.stone` bundle using the host CLI:

```bash
just stone-host pack --name my-tool --ver 0.1.0 --arch aarch64 \
  --caps "fs:r,store" --tier user \
  --bin target/aarch64-unknown-none/cairn-slim/my-tool \
  --out build/my-tool.stone

just stone-host inspect build/my-tool.stone
```

### Pre-Push Verification Checklist
```bash
just test                    # host unit & mock tests
just check-all               # -D warnings across host + all 3 bare-metal targets
just check-c-header          # C11 & C++20 headers under -Werror
just test-qemu aarch64       # 32/32 live QEMU integration suite
```
