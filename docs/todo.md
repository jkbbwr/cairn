# Cairn OS Master To-Do & Audit Backlog

Comprehensive backlog compiled from our full codebase audit (kernel, drivers, services, L0/L1/L2 compatibility, GUI/shell UX, and DevX), plus CPU vector/crypto extensions and custom Rust target support.

*(Note: Formal verification with Kani/Loom/GenMC remains deferred in [formal-verification.md](formal-verification.md) until requested.)*

---

## Wave 1 — Security, Memory Safety & Broken/Truncated Paths (Completed — 2 follow-ups noted)

### Kernel Security & Memory Safety
- [x] **Fix `MemoryObject` & `BufferSlab` revocation UAF** (`kernel/src/domain/syscalls/`, `kernel/src/domain/mod.rs`): track active `(domain_id, va, pages)` mappings on `MemoryObject` and `StandaloneSlab`, and unmap them from all `VSpace`s + shoot down TLBs before retiring physical frames to QSBR.
- [x] **Fix observer UAF on `telemetry_pa` / `flight_pa` mappings** (`kernel/src/domain/syscalls/`, `kernel/src/domain/mod.rs`): track and unmap observer mappings before freeing dead domain `owned_frames`.
- [x] **Close W^X dual-aliasing bypass** (`kernel/src/domain/mem.rs`): enforce per-domain `MemoryObject` write-or-exec exclusivity so a domain cannot map the same object `RW` at `VA1` and `RX` at `VA2` simultaneously.
- [x] **Fix unpinned DMA UAF & non-RAM frame free in `OP_IOMMU_MAP`** (`kernel/src/domain/mem.rs`, `frame.rs`): validate translated pages are allocator-managed RAM owned by a live `MemoryObject`/domain, pin `MemoryObject` (`dma_pin_count`) until DMA drain completes, and never pass MMIO/boot-module frames to `frame::free_frame()`.
- [ ] **Default hardware IOMMUs to Block-DMA (not Pass-Through)** (`kernel/src/arch/{x86_64,aarch64,riscv64}/iommu.rs`): block unattached PCIe devices by default, implement IOMMU domain destruction/SLPT reclamation, support >256 STEs on SMMUv3, and drain SMMUv3 `EVTQ` / RISC-V `FQ` fault queues.
- [x] **Fix `x86_64` IOAPIC IRQ vector collision** (`kernel/src/arch/x86_64/apic.rs`, `gdt_idt.rs`): moved `IPI_VECTOR` (`0xF0`) & `TLB_SHOOTDOWN_VECTOR` (`0xF1`) out of external GSI range `0x30..0x48`.
- [x] **Enforce trust-tier & capability rights checks**:
  - Gate `OP_SYS_TELEMETRY_MAP` behind `TrustTier <= User` (block `Untrusted` domains from reading full-res `uptime_ns` & per-CPU telemetry).
  - Require `cap_rights::GRANT` (or `SELF_DOMAIN`) on `OP_ANON_RANGE_ADD` and cap `anon_ranges.len() <= 64`.
  - Fix partial-failure leaks in `create_empty_domain`, `insert_cap_at`, and `alloc_cap`.

### Cryptography, TLS & Real Hardware Entropy
- [x] **Wire real hardware entropy everywhere**: exposed kernel ChaCha20 CSPRNG (`OP_RANDOM`, seeded from `RDSEED`/`RDRAND`/`RNDR` + boot/timer entropy) and wired into `net-svc` TLS, `cairn::std::random` + `tls_entropy`, `stone keygen`, `linux-emu` (`getrandom`, `/dev/urandom`, `AT_RANDOM`), and kernel ASLR.
- [x] **Fix `net-svc` silently disabling TLS certificate verification** (`userspace/net-svc/src/main.rs`, `userspace/init/src/sh_host/`): pass `HTTP_FLAG_INSECURE` over `cairn.net.v1` and default strictly to `https_get_default_strict` (never `InsecureNoVerify`).
- [x] **Harden X.509 & TLS 1.3** (`crates/cairn-crypto/src/x509.rs`, `crates/cairn-net/src/tls/`): reject unrecognized `critical` extensions per RFC 5280, verify `KeyUsage` / `ExtendedKeyUsage` (`serverAuth`) / `BasicConstraints.pathLenConstraint`, volatile-zeroize `Tls13Client`/`TrafficKeys`/`TlsSecret` on `Drop`, detect `HelloRetryRequest`, handle post-handshake `KeyUpdate`, validate TCP RST seqs & bound ARP.
- [ ] **Add RSA/RSA-PSS X.509 verification** (`crates/cairn-crypto/`) for broader WebPKI server compatibility alongside ECDSA P-256/P-384 and Ed25519.

### Silent Truncations, Concurrency & Correctness Bugs
- [x] **Eliminate 4 KiB single-slab truncation** across `store-svc` (`GET_CHUNK`/`PUT_BEGIN`/`PUT_CHUNK`/`PUT_COMMIT`), `net-svc` (`HTTP_READ_CHUNK`), `userspace/sh` (`RpcShellHost`), `proc_host`, and `userspace/edit`.
- [x] **Fix L0 multi-VCore `with_runtime` contention & threading** (`crates/cairn/src/rt.rs`, `std_mod/{sync,thread}.rs`): spin-with-yield lock in `with_runtime`, `cairn::std::sync::{Mutex, RwLock, Condvar, OnceLock}` backed by kernel `OP_FUTEX`, futex-backed `JoinHandle::join`, and leak-free `JoinHandle::drop`.
- [x] **Fix L0 async TCP blocking executor** (`crates/cairn/src/async_mod/{executor,io}.rs`, `userspace/init/src/proc_host/`): non-blocking `net_tcp_recv` (`max_polls = 0`) and rotating `collect_wait_caps` across >3 waiters.
- [x] **Fix `stone` uninstall & upgrade of sealed packages** (`userspace/stone/src/main.rs`): immutable sealed versioned content blobs (`stone.blob.<pkg>@<version>`) + mutable active `bin.<pkg>` / `stone.meta.<pkg>` pointers (with optional `--seal`).
- [x] **Fix `RpcClient` infinite spin on crashed service** (`crates/cairn-svc/src/rpc.rs`): bounded wait with `OP_WAIT_ANY` parking + `ERR_TIMEOUT` on dead peer and out-of-order CQE buffering.
- [x] **Fix swapped `src_port`/`dst_port`** in `init`'s UDP fallback (`userspace/init/src/proc_host/shell_io.rs`).
- [x] **Fix `DemandZeroHeap` non-LIFO >64 KiB leak** (`crates/cairn-std/src/alloc_heap.rs`): coalescing inline free-list for oversized blocks.
- [x] **Add read-only Clock vDSO page** (`OP_CLOCK_VDSO_MAP`, `ClockVdsoPage`): mapped read-only into `TrustTier <= User` domains, dropping `clock_syscall_10k` from ~1,880 ns → **2 ns** (L0) / **5 ns** (L1)!

---

## Wave 2 — Fancy CPU Extensions, Hardware Crypto & Kernel Scaling

### Vector / SIMD / ISA Extensions
- [ ] **`x86_64` `XSAVE` / AVX / AVX2 / FMA / AVX-512 support** (`kernel/src/arch/x86_64/`):
  - Probe `CPUID.01h` & `CPUID.0Dh` at boot; enable `CR4.OSXSAVE` and configure `XCR0` (x87 + SSE + AVX + optional AVX-512 opmask/ZMM_Hi256/Hi16_ZMM).
  - Replace fixed 512 B `fxsave64`/`fxrstor64` with dynamically sized 64-byte-aligned `xsaveopt64`/`xsavec`/`xrstor64` per VCore.
- [ ] **Lazy FPU/SIMD context switching** across `x86_64`, `aarch64`, and `riscv64`: stop eagerly saving/restoring 512 B+ of SIMD state on every single `ring_enter` syscall trap when the kernel doesn't touch vector registers.
- [ ] **CPU Feature / HWCAP Discovery ABI**: expose detected ISA capabilities (`SSE4.2`, `AVX2`, `AVX512`, `AES-NI`, `PCLMULQDQ`, `SHA-NI`, `NEON`, `ARMv8-AES/SHA2/PMULL`, `SVE`, `RVV`, `RDRAND`/`RNDR`) via `OP_SYS_INFO` and/or the read-only vDSO page (and wire into `linux-emu`'s `AT_HWCAP`).
- [ ] **Hardware-accelerated constant-time crypto** (`crates/cairn-crypto/`): runtime-dispatch AES-GCM & SHA-256 to **ARMv8 Crypto Extensions** (`aarch64`) and **AES-NI + PCLMULQDQ + SHA-NI** (`x86_64`), with constant-time bit-sliced fallback (eliminating cache-timing AES S-box lookups and boosting AES/SHA throughput >10×).
- [ ] **RISC-V Vector (`RVV`) support** (`kernel/src/arch/riscv64/`): detect `v` extension from FDT ISA string, enable `sstatus.VS`, and lazily save/restore `v0..v31` + `vtype`/`vl`/`vcsr`.
- [ ] **ARM64 `SVE` / `SVE2` support (optional/when host supports it)**: detect `ID_AA64PFR0_EL1.SVE`, enable `CPACR_EL1.ZEN`, lazily save/restore scalable vector state.

### Kernel Scaling & Hardening
- [ ] **Targeted ASID/VA TLB shootdowns + `x86_64` PCID / SMEP / SMAP** (`kernel/src/arch/`): replace global `tlb_shootdown_all()` with targeted ASID/VA invalidation, fix x86_64 shootdown ACK generation race, enable `CR4.SMEP`/`SMAP`/PCID, fix `aarch64` 8-bit ASID wraparound, and honor `MapFlags::DEVICE` (`Svpbmt`) on `riscv64`.
- [ ] **Make `SCHED` & `SQPOLL` truly scalable**: remove heap `Vec` allocation from `pick_next_vcore`, make CDT revocation genuinely preemptible across slices (release `SCHED` between 64-node quanta), let `SQPOLL` execute real SQEs (or release Core 1 back to the VCore pool when no domain enables `SQPOLL`), and calibrate `x86_64` APIC timers accurately from MADT/TSC.
- [ ] **Buddy physical frame allocator & growable IRQ-safe kernel heap** (`kernel/src/mm/`): replace unsorted LIFO `alloc_contiguous` scan with buddy allocation, make `frame`/`heap` locks IRQ-safe, fix `KernelHeap` alignment-prefix leak, and allow kernel heap growth beyond 2 MiB.
- [ ] **Enforce SMT trust-tier isolation & speculative barriers**: add `IBPB`/`VERW`/BHB mitigations on cross-tier transitions and hook `OP_WAIT_ANY` into `DagWatchdog`.

---

## Wave 3 — Live Framebuffer GUI, Status Bar, Widgets & Real `term`

### Wire Up Real End-to-End GUI (`just gui`)
- [ ] **Boot `fb-svc` automatically & use HVF**: add `fb-svc` to `userspace/boot.tree` (auto-starting when VirtIO-GPU is present), wire `init` to mint per-client `cairn.fb.v1` channels (`FB_*` grants), and enable Apple Silicon HVF + direct-boot in `scripts/run-gui.sh`.
- [ ] **Multi-client `fb-svc` compositor & unspoofable security**:
  - Support multiple independent GUI domains via per-client rings/broker registration (lift `MAX_SURFACES = 8` and `FB_MAX_BYTES = 4 MiB` proportionally).
  - Bind surface `TrustTier` from kernel/supervisor identity (never client-supplied struct field) and remove legacy raw-framebuffer overwrite RPCs (`CLEAR`/`FILL_RECT`/`DRAW_TEXT`).
  - Make `Ctrl+]` SAK genuinely suspend untrusted input delivery and summon/focus a red-bordered Trusted Admin Terminal.
- [ ] **IRQ-driven input & real windowing UX**:
  - Wake `fb-svc` on VirtIO-Input IRQs via `OP_WAIT_ANY` (instead of polling only during client RPCs).
  - Render a crisp **mouse cursor sprite**, handle `REL_WHEEL` scroll events, key repeat, and send **resize events** to clients when tiling changes.
  - Support keyboard tiling shortcuts (`Super+Enter`, `Super+Q`, `Super+H/J/K/L`, `Super+F`, workspaces `[1] [2] [3]`), mouse drag/resize/close controls, and a **compositor-mediated capability clipboard**.

### Typography, Rendering & Widget System
- [ ] **Upgrade font & compositor rendering** (`crates/cairn-gpu/`): replace tiny 8×8 ASCII-only font with crisp **8×16 / 10×20 anti-aliased bitmap or TTF/BDF glyphs** covering full Unicode box-drawing, arrows (`▸`), block elements, and sparklines; add **Porter-Duff alpha blending** and multi-rect damage tracking.
- [ ] **Compositor Top Status Bar (`32px`, unspoofable)**:
  - Left: launcher button + workspace pills + window tabs.
  - Center: focused domain title + color-coded `TrustTier` pill (`User` / `System` / `Untrusted L2` / `SAK Admin`).
  - Right: live **CPU sparkline + core bars** (zero-copy from `SystemTelemetryPage`), **RAM/quota bar**, **network RX/TX + IP**, **wall clock** (RTC/SNTP), and **SAK shield indicator**.
- [ ] **Dockable & Floating Widget Surfaces (`SURFACE_KIND_WIDGET` / `OVERLAY`)**:
  - Toggleable dashboard drawer (`Super+D` or status-bar click) hosting live widgets: System Monitor, `boot.tree` Service Health, Capability/Escrow Activity Feed, `cairn-store` Snapshot Quick-View, and Command Palette (`Super+Space`).
- [ ] **Make `userspace/term` a real graphical terminal**:
  - Connect `term` to `cairn-sh` (replacing the `echo:` demo loop).
  - Implement full VT100/ANSI emulation in `term/src/grid.rs` (`A`/`B`/`C`/`D` cursor arrows, `s`/`u`, `6n` DSR size probe, `?25l`/`?25h` cursor visibility, `?1049h` alternate screen, 256-color + truecolor SGR, dynamic resize, scrollback buffer, mouse selection) so `cairn-sh`, `top`, and `edit` work seamlessly inside GUI windows.

---

## Wave 4 — Userland Shell & Built-In Apps UX

### Shell (`crates/cairn-sh/`, `userspace/sh/`, `userspace/init/src/sh_host/`)
- [ ] **User-shell parity & friendly SAK guidance**: wire `date --sync`, `logs`, `https -k`, `sv`, and `ps` (scoped) through `RpcShellHost`, and print a helpful `Ctrl+]` Admin Console hint when `top`/`dmesg`/`lspci` are run in `User` tier instead of raw `ERR_PERM (-2)`.
- [ ] **Real job control & preemptive `Ctrl+C`**: implement `ShellHost::spawn_background` for standalone ELFs (so `httpd &` actually runs in the background), real `fg`/`bg` + `Ctrl+Z`, and intercept `0x03` (`Ctrl+C`) in `proc_host` to interrupt hung foreground domains.
- [ ] **Modern line editing & UTF-8**: accept UTF-8 multibyte input in `LineEditor`, add `Alt+B`/`Alt+F`/`Ctrl+Left`/`Ctrl+Right`/`Alt+D`/`Alt+Backspace`/`Ctrl+Y`/`Ctrl+_`, fix wrap-aware redraw using real terminal width, stop walking `/ext4` on every prompt iteration, bump history to 512 + debounce persistence + add `history` built-in, and support `NO_COLOR`/themes.
- [ ] **Real shell composition & utilities**:
  - Add `;`, `&&`, `||`, `$?` exit status, `${VAR:-default}`, globs (`*`, `?`), `/ext4` `cd`/`pwd`, and fix `$VAR` expanding inside single quotes `'...'`.
  - Streaming stdin/stdout pipes between real standalone ELFs, `<` stdin redirect, `2>` / `2>&1` stderr separation.
  - Add `less` pager, `sort`, `uniq`, `cut`, `tr`, `tee`, `find`, `cp`, `mv`, `stat`, `diff`, and regex `grep`.
  - Richer prompt (exit status badge, slow-command duration, `/ext4` cwd), `help <cmd>` per-command docs, "did you mean?" typo hints, and pipeline-aware interactive Tab completion.
  - Persistent `shell.rc` / `desktop.conf` in `cairn-store` loaded at startup.

### Built-In Apps Polish
- [ ] **`userspace/edit`**: preserve full UTF-8 (stop stripping non-ASCII), stream >4 KiB saves, prompt before discarding dirty buffer on `^Q`/`^C`, add undo/redo (`^Z`), search (`^F`), cut/copy/paste (`^K`/`^U`), word nav, resize handling, and optional pre-save `cairn-store` auto-snapshot.
- [ ] **`userspace/top`**: real `boot.tree` parent/child hierarchy in tree view, CSpace/flight-recorder view in inspector drawer, dynamic terminal resize re-probe.
- [ ] **`userspace/dmesg` & `userspace/lspci`**: add `--help`, `dmesg -f`/`--level`, and a PCI vendor/device name table in `lspci`.
- [ ] **`userspace/bench`**: human-readable interactive table mode + `--filter` (keep `BENCH|...` under `--machine`).
- [ ] **`userspace/httpd`**: serve `/ext4` static directories + MIME types + chunked/large request headers + optional authenticated `PUT` upload for DevX side-loading.
- [ ] **`userspace/stone`**: remote `stone fetch <url>` + repo index + `stone search`/`upgrade` + dependency metadata + `stone key import/revoke` + Tab completion for packages/snapshots.

---

## Wave 5 — Storage, Networking, Services & L1/L2 Depth

- [ ] **De-monolith `init` & multi-client services**: implement real capability brokering/ACLs in `broker-svc`, multi-client connection acceptance in `blk-svc`/`store-svc`/`net-svc`/`tty-svc`/`fb-svc`, lift single-level `SUB_EXEC_IN_USE` nesting limit, and move FAT/ext4/RNG out of `init`.
- [ ] **Storage robustness**:
  - `cairn-ext4`: validate `feature_incompat`/`feature_ro_compat` (reject unsafe Linux disks like `METADATA_CSUM`/`RECOVER` instead of corrupting), add block/bitmap caching, depth ≥ 2 extent writes, `rename`, and JBD2 crash journaling.
  - `cairn-store`: incremental catalog updates (stop rewriting whole catalog on every write), `delete_snapshot` + block GC, and indexed lookups.
  - `cairn-nvme`: enable PCIe Bus Master cleanly, add PRP lists (>2 pages), multi-queue async I/O, MSI-X interrupts, and TRIM/DSM.
- [ ] **Networking depth** (`crates/cairn-net/`): DHCP client, IPv6, TCP peer window & congestion control + real-time monotonic RTO + random ISNs + sequence-validated RST + `TIME_WAIT`/slot reuse, ARP anti-poisoning, and non-blocking multi-descriptor VirtIO-Net TX/RX.
- [ ] **L1 (`sdk/cairn-libc`) expansion**: `<pthread.h>` + per-thread `errno`, BSD `<sys/socket.h>`/`<netdb.h>`/`<poll.h>` (bridging `cairn-c-rt` TCP/UDP), `<signal.h>`, `<dirent.h>`, `<sys/mman.h>`, `.init_array`/`.fini_array` + `atexit` in `crt0.c`, buffered `fgetc()`, `%f/%e/%g` in `printf`, metadata-only `stat()`, and faster `malloc`/`realloc`/`qsort`.
- [ ] **L2 (`userspace/linux-emu`) expansion**:
  - Guest read-only **Linux vDSO** (`AT_SYSINFO_EHDR`) for fast `clock_gettime`.
  - Multi-threading (`clone(CLONE_THREAD)` + `futex` mapped onto `OP_VCORE_CREATE`), `pipe`/`poll`/`epoll`, BSD sockets, `mremap`, file-backed `mmap` + `pread64`, `getdents64`/`chdir`/`mkdirat`/`unlinkat`/`renameat`/`statx`, and shared-description `dup`/`dup2`.
  - Dynamic ELF / `glibc` support (`PT_INTERP` `ld-linux.so`, `AT_BASE`, `AT_HWCAP`, `rseq` → `-ENOSYS`).

---

## Wave 6 — Developer Experience (DevX) & CI

- [ ] **1-second inner dev loop**: enable Apple Silicon **HVF + direct-boot** in `just shell` and `just gui` (with auto-fallback to Limine/TCG and portable EDK2 discovery), stop rebuilding all 23 crates + MicroPython + Linux guest unconditionally, and add **`just run-app <pkg>`** + **`just push <file> <dest>`** (host-to-guest side-loading).
- [ ] **Real crash symbolization & debugging**:
  - Log PIE **ASLR load base**, full register dump, and frame-pointer **stack backtrace** on fault/panic, and symbolize `(pc - load_base)` using the `.symtab`/`.strtab` we already preserve in `initrd.tar`.
  - Add **`just debug`** (QEMU `-s -S` + `.gdbinit` symbol helper) and a host `cairn-sym` script.
- [ ] **App scaffolding & host tooling**:
  - Add **`just new-app <name> [--lang rust|c|cpp|zig]`** + a shared `cairn-build` crate (or auto-discovered app manifest) to eliminate the 4-file registration ceremony.
  - Build a **host-side `stone` CLI** so developers can `stone pack` & `stone sign` bundles on macOS/Linux/CI.
  - Complete standalone C/C++/Zig SDK toolchain files (`sdk/zig/build.zig` linking directly to `.elf`).
- [ ] **Testing, CI & Docs**:
  - Add a **mock `cairn` runtime backend** so `#[cairn::main]` L0 apps can run `cargo test` natively on the host, plus **`just test-app <name>`**.
  - Add **`.github/workflows/ci.yml`** running `just check-all`, `cargo test`, 3-arch QEMU CI (with KVM on `ubuntu-latest` / `ubuntu-24.04-arm`), direct-boot CI, and benchmark tracking.
  - Write root **`README.md`** and update [docs/getting-started.md](getting-started.md) and [docs/userland-guide.md](userland-guide.md) to match PIE, `-smp 6`, `*-svc`, `just bench`, and `just gui`.

---

## Wave 7 (Queued Last) — Custom Rust Native Target (`*-unknown-cairn`)

- [ ] **Tier 1 — Custom Target JSON (`targets/{aarch64,x86_64,riscv64gc}-unknown-cairn.json`)**:
  - Bake `relocation-model: "pic"`, `position-independent-executables: true`, Cairn linker scripts, and baseline SIMD/crypto target features into target specs.
  - Unlock `#[cfg(target_os = "cairn")]` across the workspace and delete all duplicated per-app `build.rs` files + manual `RUSTFLAGS`.
- [ ] **Tier 2 — Native Rust `std` Port (`library/std/src/sys/pal/cairn/`)**:
  - Built on top of Wave 1's multi-VCore runtime lock, futex/`Mutex`/`Condvar`, real `OP_RANDOM` entropy, and per-VCore TLS (`TPIDR_EL0` / `IA32_FS_BASE` / `tp`).
  - Implement `std::sys` PAL (`io`, `fs`, `net`, `env`, `process`, `thread`, `sync`, `time`, `alloc`, `random`) so standard `fn main()` Rust apps and crates.io libraries compile natively to Cairn Layer 0.
