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
- [x] **Default hardware IOMMUs to Block-DMA (not Pass-Through)** (`kernel/src/arch/{x86_64,aarch64,riscv64}/iommu.rs`): unattached PCIe devices blocked by default across all 3 arches, 2-level SMMUv3 stream table (up to 65,536 STEs), IOMMU domain destruction/SLPT reclamation, and SMMUv3 `EVTQ` / RISC-V `FQ` fault queue draining.
- [x] **Fix `x86_64` IOAPIC IRQ vector collision** (`kernel/src/arch/x86_64/apic.rs`, `gdt_idt.rs`): moved `IPI_VECTOR` (`0xF0`) & `TLB_SHOOTDOWN_VECTOR` (`0xF1`) out of external GSI range `0x30..0x48`.
- [x] **Enforce trust-tier & capability rights checks**:
  - Gate `OP_SYS_TELEMETRY_MAP` behind `TrustTier <= User` (block `Untrusted` domains from reading full-res `uptime_ns` & per-CPU telemetry).
  - Require `cap_rights::GRANT` (or `SELF_DOMAIN`) on `OP_ANON_RANGE_ADD` and cap `anon_ranges.len() <= 64`.
  - Fix partial-failure leaks in `create_empty_domain`, `insert_cap_at`, and `alloc_cap`.

### Cryptography, TLS & Real Hardware Entropy
- [x] **Wire real hardware entropy everywhere**: exposed kernel ChaCha20 CSPRNG (`OP_RANDOM`, seeded from `RDSEED`/`RDRAND`/`RNDR` + boot/timer entropy) and wired into `net-svc` TLS, `cairn::std::random` + `tls_entropy`, `stone keygen`, `linux-emu` (`getrandom`, `/dev/urandom`, `AT_RANDOM`), and kernel ASLR.
- [x] **Fix `net-svc` silently disabling TLS certificate verification** (`userspace/net-svc/src/main.rs`, `userspace/init/src/sh_host/`): pass `HTTP_FLAG_INSECURE` over `cairn.net.v1` and default strictly to `https_get_default_strict` (never `InsecureNoVerify`).
- [x] **Harden X.509 & TLS 1.3** (`crates/cairn-crypto/src/x509.rs`, `crates/cairn-net/src/tls/`): reject unrecognized `critical` extensions per RFC 5280, verify `KeyUsage` / `ExtendedKeyUsage` (`serverAuth`) / `BasicConstraints.pathLenConstraint`, volatile-zeroize `Tls13Client`/`TrafficKeys`/`TlsSecret` on `Drop`, detect `HelloRetryRequest`, handle post-handshake `KeyUpdate`, validate TCP RST seqs & bound ARP.
- [x] **Add RSA/RSA-PSS X.509 verification** (`crates/cairn-crypto/`) for broader WebPKI server compatibility alongside ECDSA P-256/P-384 and Ed25519.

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

## Wave 2 — Fancy CPU Extensions, Hardware Crypto & Kernel Scaling (Completed!)

### Vector / SIMD / ISA Extensions
- [x] **`x86_64` `XSAVE` / AVX / AVX2 / FMA support** (`kernel/src/arch/x86_64/`): probed `CPUID.01h`/`07h`/`0Dh`, enabled `CR4.OSXSAVE` + `XCR0` + `CR4.SMEP` on BSP+APs, upgraded `UserContext` to 64B-aligned 832 B `xsave64`/`xrstor64` (with `fxsave64` fallback). *(Optional follow-up: 2688 B AVX-512 `ZMM` state.)*
- [x] **Lazy FPU/SIMD context switching** across `x86_64` (`CR0.TS`/`#NM`), `aarch64` (`CPACR_EL1.FPEN=0b01`), and `riscv64` (`sstatus.FS` Dirty tracking): skips saving/restoring vector/FP registers on same-VCore syscalls and integer-only runs, with SMP-safe switch-out flush.
- [x] **CPU Feature / HWCAP Discovery ABI**: exposed `cairn_abi::hwcap::*` in `ClockVdsoPage.hwcap` across all 3 architectures + `cairn::std::sys::hwcap()`.
- [x] **Hardware-accelerated constant-time crypto** (`crates/cairn-crypto/`): runtime-dispatched **ARMv8 Crypto (`aes`/`pmull`/`sha2`)** and **`x86_64` (`aes`/`pclmul`/`sha`)** wired at L0 startup — boosted Apple Silicon HVF `sha256_4mib` **`183 → 2,239 MiB/s` (12.2×)** and `aes256_gcm_4mib` **`51 → 927 MiB/s` (18.2×)**!
- [x] **RISC-V Vector (`RVV`) & ARM64 `SVE` context switching**: `hwcap` FDT/ID-reg detection + lazy `sstatus.VS` / `CPACR_EL1.ZEN` / `x86_64` AVX-512 `ZMM` save/restore (completed in Wave 8).

### Kernel Scaling, 64-Bit Cache Locality, Sizings & Graceful Shutdown
- [x] **128-byte cache-line padding (`CachePadded`) for hot SMP state**: padded `CoreState`, `DomainAtomicMeta`, `PerCpu`/`CpuLocal`, `SCHED`, `IPC_STATE`, and hot global atomics to 128 B (zero false sharing on Apple Silicon & Intel/AMD spatial prefetchers).
- [x] **64-bit sizing lifts**: 1 MiB demand-zero auto-growing user stacks with 4 KiB unmapped guard page, raised `MAX_AUTO_VMAS` (4096) / `MAX_VCORES_PER_DOMAIN` (16) / `MAX_CONSOLE_RX_BUF` (1024), IRQ-safe MM locks, alignment-prefix fix, and 8 MiB initial kernel heap. *(Optional follow-up: 2 MiB transparent huge pages & growable heap.)*
- [x] **Graceful shutdown, disk cache flush & reboot**: `Ext4Volume::sync_and_unmount()`, pre-shutdown `flush()` in VirtIO-blk & NVMe, tracked user domain teardown, kernel SMP halt-IPI + DMA drain before PSCI/ACPI/SBI power-off, and `OP_SYSTEM_SHUTDOWN(SHUTDOWN_REBOOT)` + `reboot` shell command.
- [x] **Zero-alloc `pick_next_vcore()` & x86_64 TLB shootdown ACK generation fix** (`kernel/src/domain/scheduler.rs`, `kernel/src/arch/x86_64/smp.rs`).
- [x] **Targeted ASID/VA TLB shootdowns + `x86_64` PCID / SMAP + `aarch64` 8-bit ASID wraparound + buddy frame allocator + 2 MiB huge pages + adaptive `SQPOLL`**.

---

## Wave 3 — Live Framebuffer GUI, Status Bar, Widgets & Real `term` (Completed!)

### Wire Up Real End-to-End GUI (`just gui`)
- [x] **Boot `fb-svc` automatically & use HVF**: added `fb0` (`match=pci:1af4:1050`, `quota=32M`) to `userspace/boot.tree`, added `boot_mode == 3` (`gui`) in kernel & `init`, launched live `fb-svc` + graphical `term` over `FB_SVC_IPC_GROUP`, and enabled Apple Silicon HVF + portable EDK2 discovery in `scripts/run-gui.sh` & `scripts/run-shell.sh`.
- [x] **Unspoofable `fb-svc` chrome security & real SAK**: clamped client `SURFACE_CREATE` `TrustTier`, gated legacy raw framebuffer ops (`ERR_PERM` when surfaces are active / clipped below `TOP_BAR_HEIGHT`), and suspended non-admin input/clipboard delivery during `Ctrl+]` SAK mode.
- [x] **Periodic `50 ms` `OP_WAIT_ANY` wakeup, cursor sprite, resize & clipboard**: added save-under `12×18` mouse cursor sprite, click-to-focus + `[x]` titlebar close button, `INPUT_EVENT_RESIZE` + `SURFACE_RESIZE_INFO`, `POINTER_SCROLL` (`REL_WHEEL`), `MOD_SUPER`, and focus-gated `CLIPBOARD_SET`/`CLIPBOARD_GET`.

### Typography, Rendering & Widget System
- [x] **Crisp 8×16 Unicode font, Porter-Duff alpha & multi-rect damage** (`crates/cairn-gpu/`): VGA-proportioned 8×16 ASCII + full programmatic Unicode Box Drawing (`U+2500..=U+257F`), arrows (`▸`), block elements & sparklines (`▁..█`), Porter-Duff alpha blending, rounded rects, and 8-rect dirty damage tracking.
- [x] **Unspoofable `32px` Top Status Bar & `260px` Live Dashboard Drawer (`F12`/`Alt+D`)**: live `[CAIRN]` badge, clickable workspaces `[1] [2] [3]` (`Alt+1..3`), window tabs, color-coded `TrustTier` pill, live CPU/RAM meters from `SystemTelemetryPage`, live `HH:MM:SS` wall clock from `ClockVdsoPage`, `[SAK]` shield, and toggleable right-hand telemetry/surface/shortcut drawer.
- [x] **Real VT100/ANSI Graphical Terminal (`userspace/term`)**: dynamic resize, 200-line scrollback (`PgUp`/`PgDn`/mouse wheel), full CSI cursor movement/erase/16+256+truecolor SGR/`?25l`/`?1049h` alt screen/`6n` DSR, interactive line editor + history + built-ins + standalone program execution (`Command::new`).
- [x] **Multi-client `fb-svc` desktop & second native GUI app**: 8 concurrent isolated GUI domains, `[+ Term]` / `[+ Monitor]` status bar & drawer launchers, `Super+Enter` / `Super+M` spawning, master-stack tiling, and native graphical `top --gui` system monitor.

---

## Wave 4 — Userland Shell & Built-In Apps UX (Completed!)

### Shell (`crates/cairn-sh/`, `userspace/sh/`, `userspace/init/src/sh_host/`)
- [x] **User-shell parity & friendly SAK guidance**: wired `date --sync`, `logs`, `sv` (`boot_tree_source`), and `https -k` through `sh_rpc` / `RpcShellHost`, plus crisp `Ctrl+]` Admin Console hints on `ERR_PERM`.
- [x] **Real job control & preemptive `Ctrl+C`**: implemented 4-slot concurrent `spawn_background` in `InitShellHost` (so `httpd &` runs asynchronously), `wait_domain` in `fg`, and preemptive `Ctrl+C` (`exit_code = 130`, `^C`) in `proc_host/runner.rs`.
- [x] **Modern line editing & UTF-8**: full UTF-8 multibyte input in `LineEditor` & `Ctrl+R`, `Alt+B`/`Alt+F`/`Ctrl+Left`/`Ctrl+Right`/`Alt+D`/`Alt+Backspace`/`Ctrl+W`/`Ctrl+Y` yank/`Ctrl+_` undo, wrap-aware redraw, lazy `/ext4` Tab completion, 512-entry deduplicated history + `history` built-in, and `NO_COLOR`/enhanced syntax highlighting.
- [x] **Real shell composition & utilities**: `;`/`&&`/`||`, `$?`, `${VAR:-default}`, single-quote `$VAR` preservation fix, globs (`*`/`?`), `/ext4` `cd`/`pwd`, `<` / `2>` / `2>&1` redirects, `sort`/`uniq`/`cut`/`tr`/`tee`/`find`/`cp`/`mv`/`stat`/`diff`/`less`/`grep -cinv`, richer prompt, `help <cmd>`, Levenshtein "did you mean?" typo hints, and persistent `shell.rc` in `cairn-store`.

### Built-In Apps Polish
- [x] **`userspace/edit`**: UTF-8 preservation, streaming >4 KiB saves, dirty-quit prompt (`^Q`), 64-entry undo/redo (`^Z`/`^Y`), incremental search (`^F`), cut/paste line (`^K`/`^U`), goto line (`^G`), word navigation, and automatic pre-save `cairn-store` CoW snapshot.
- [x] **`userspace/dmesg` & `userspace/lspci`**: `--help`, `dmesg -f`/`--level`/`--tail`, and human-readable PCI vendor/device name table + `--class`/`--bdf` filters in `lspci`.
- [x] **`userspace/bench`**: `--pretty` interactive ANSI table showing `hwcap` + `--help` (keeping machine-readable `BENCH|...` default).
- [x] **`userspace/httpd`**: `--root /ext4` static files & directory listings, expanded MIME table, 16 KiB header buffering, `HEAD` support, and opt-in `--allow-upload` `PUT /ext4/...` & `PUT /store/...`.
- [x] **`userspace/stone`**: `stone fetch <http(s)://url>`, `stone key import`/`revoke`, and optional `depends=...` manifest validation.

---

## Wave 5 — Storage, Networking, Services & L1/L2 Depth (Completed!)

- [x] **Broker ACLs, capability brokering & HiDPI `fb-svc`**: 128-service dynamic registry in `broker-svc` with owner/tier ACLs + `GRANT_CONNECT` / `LIST_COUNT`; `fb-svc` raised to 16 surfaces / 16 MiB HiDPI with `Super+Enter`/`Alt+N`/`Super+H/J/K/L`/`Super+1..3` tiling.
- [x] **Kernel scaling leftovers**: binary **buddy physical frame allocator** (orders 0..=10, O(1) XOR coalescing), targeted **ASID TLB shootdowns** (`tlbi aside1is`, OpenSBI `RFNC FID=2`, x86_64 generational ACK), `aarch64` 8-bit ASID hardware-width rollover safety, `DagWatchdog` on `OP_WAIT_ANY`, adaptive Core-1 `SQPOLL` utilization, and hardware IOMMU `free_domain()` + `EVTQ`/`FQ` fault queue draining across all 3 arches.
- [x] **Storage robustness & RSA X.509**:
  - `cairn-ext4`: `feature_incompat` validation (rejecting unsupported Linux flags cleanly), 32-block write-through LRU cache, atomic `rename()`, and depth-2 extent tree splitting.
  - `cairn-store`: `delete_snapshot()` + mark-and-sweep block garbage collector.
  - `cairn-nvme`: 64 KiB 16-page PRP lists + `TRIM` (`DATASET_MANAGEMENT` deallocate).
  - `cairn-crypto`: pure `#![no_std]` 4096-bit RSA-PKCS1v15 & RSA-PSS (SHA-256/SHA-384) wired into X.509 verification.
- [x] **Networking depth** (`crates/cairn-net/`): RFC 2131 **DHCPv4 client** (`DISCOVER → OFFER → REQUEST → ACK`), TCP receive window flow control (`TCP_MAX_RX_WINDOW = 64 KiB`) + peer window throttling + RFC 6298 Jacobson/Karels RTO + `Closed`/`TimeWait` slot reuse, and IPv6 + ICMPv6 / NDP framing.
- [x] **L1 (`sdk/cairn-libc`) expansion**: buffered `fgetc`/`fgets`, zero-libm IEEE-754 `%f`/`%e`/`%g` `printf`, metadata-only `stat()`, introsort word-swap `qsort` + in-place shrinking `realloc`, BSD sockets (`<sys/socket.h>`, `<netinet/in.h>`, `<arpa/inet.h>`, `<netdb.h>`), `<dirent.h>`, `<signal.h>`, `.init_array` + `atexit`, `rand`/`srand`/`strtod`/`mkdir`/`unlink`/`rmdir`/`access`/`getcwd`/`chdir`/`getpid`.
- [x] **L2 (`userspace/linux-emu`) expansion**: `AT_HWCAP`, shared `Rc<RefCell<OpenFile>>` `dup`/`dup2`/`dup3`, `pipe`/`pipe2`, `poll`/`ppoll`/`select`/`pselect6`, BSD sockets (`socket`/`connect`/`bind`/`listen`/`accept4`/`sendto`/`recvfrom`/`setsockopt`/`getsockname`/`getpeername`/`shutdown`), `getdents64`/`chdir`/`mkdirat`/`unlinkat`/`renameat2`/`statx`/`pread64`/`pwrite64`/`ftruncate`/`readlinkat`, `mremap`, file-backed `mmap(MAP_PRIVATE)`, `futex`, `sched_yield`, `rseq → -ENOSYS`.

---

## Wave 6 — Developer Experience (DevX) & CI (Completed!)

- [x] **1-second inner dev loop**: Apple Silicon HVF + direct-boot in `just shell`/`just gui`/`just run-app`, single-crate **`just run-app <pkg>`** (`scripts/run-app.sh` + `run.cmd` in `initrd.tar`), **`just test-app <pkg> [substr]`**, and **`just push <file> <dest>`** (`scripts/push-file.sh`).
- [x] **Real crash symbolization & debugging**:
  - Kernel logs `SP`/`FP`/`LR` + safe 8-frame FP stack backtrace across all 3 arches on fault; `init` computes exact PIE ASLR `load_bias` and symbolizes `(pc - load_bias)` live from `.symtab`/`.strtab`.
  - Added **`just debug [arch]`** (`scripts/debug-qemu.sh`, `-s -S`, `kaslr: no`, `build/debug.gdb`) and **`just sym <elf> <load_base> <pc...>`** (`scripts/cairn-sym.py`).
- [x] **App scaffolding & host tooling**:
  - Added **`just new-app <name> [--lang rust|c|cpp|zig]`** (`scripts/new-app.sh`).
  - Built standalone host-side **`stone` CLI** (`tools/stone-cli/`, `just stone-host keygen|pack|inspect|verify`) emitting byte-for-byte compatible `STN1` signed bundles.
  - Upgraded `sdk/zig/build.zig` with `zig build link` producing standalone PIE `.elf` binaries.
- [x] **Testing, CI & Docs**:
  - Built thread-local **`cairn::mock::{MockHost, with_mock_runtime}`** so `#[cairn::main]` L0 apps run `cargo test` natively on macOS/Linux without QEMU.
  - Added **`.github/workflows/ci.yml`** running host checks/tests + 3-arch QEMU CI + direct-boot CI.
  - Created root [README.md](../README.md) and synced [docs/getting-started.md](getting-started.md) and [docs/userland-guide.md](userland-guide.md).

---

## Wave 7 — High-Throughput Networking, Capability Lifecycle & Per-VCore SMP Scaling (Completed!)

### Networking, HTTP Server & Zero-Copy Fast Paths
- [x] **RFC 9112 `httparse` `httpd` + macOS HVF benchmark**: zero-alloc HTTP/1.1 parsing with `httparse`, persistent keep-alive, `--profile` instrumentation, zero-copy `127.0.0.1` loopback, and reproducible host/in-guest benchmarks (**15.6k req/s & 55.7 MiB/s** over SLIRP; **20.8–57.5k req/s & 200 MiB/s** on loopback).
- [x] **VirtIO-net NAPI PCI IRQ, hardware CSUM & zero-alloc TX**: `OP_IRQ_CLAIM`/`OP_WATCH_ADD`/`OP_IRQ_ACK` interrupt-driven RX with NAPI suppression during active drain, 64-bit checksum + VirtIO-net `VIRTIO_NET_F_CSUM`/`GUEST_CSUM`, 32-slot pipelined zero-alloc TX/RX rings, RFC 7323 TCP Window Scaling, O(1)/O(log N) TCP tables, and 1 ms timer throttling.
- [x] **Shared `NetReadinessPage` & sharded `net-svc` `accept()`**: flat async reactor reading lock-free `NetReadinessPage` readiness bitmaps, decoupled per-VCore `NetChannel`s over direct 32 KiB `RING_CREATE_TARGET_CHILD` rings, and `NetAcceptRouter` sharding incoming connections cleanly across multi-VCore workers.

### Generic Capability-Native Lifecycle & SAK Security
- [x] **Capability-native `LifecycleMailbox` & `cairn::lifecycle`**: generic async lifecycle events (`Stop`, `Reload`, `Upgrade`) delivered via capability mailboxes, wired into `init`, `cairn-sh` (`stop`/`reload`/`upgrade`), and `httpd` graceful drain/reload.
- [x] **SAK Admin-only unseal** (`cairn-store`, `store-svc`, `init`, `cairn-sh`): sealed object mutation gated behind `Ctrl+]` Admin mode with live `MAP_SEALED` capability revocation.

### Full Per-VCore SMP Architecture & Kernel Correctness
- [x] **Per-VCore `SystemRing`, TLS, doorbells & lifecycle syscalls**: dedicated per-VCore `SystemRing`, architectural TLS (`OP_VCORE_SET_TLS`), VCore-bound doorbells (`OP_DOORBELL_BIND_VCORE`), clean worker exit/wakeup (`OP_VCORE_EXIT`, `OP_VCORE_WAKE`), and cross-VCore async channels/wakers.
- [x] **Lock-free `DemandZeroHeap` magazines**: per-VCore slab/size-class magazines eliminating allocator lock contention across multi-VCore L0 services and benchmarks.
- [x] **Per-CPU runqueues, targeted TLB shootdowns & SMP IRQ/idle fixes**: per-CPU runqueues + lock-free `YIELD`, targeted ASID/VA TLB shootdowns, atomic interrupt-masked `wfi` idle sleep (eliminating missed wakeup races), and GICv3/PLIC level-triggered IRQ mask-before-unmask ordering fixes.

---

## Wave 8 — Hardware Extensions, Security Services & Capability Hardening (Completed!)

### Hardware Extensions, Kernel Scaling & Native Services
- [x] **Vector / SIMD Context Extensions (`RVV`, `SVE`, `AVX-512`)**: full lazy save/restore for RISC-V Vector (`sstatus.VS`), ARM64 `SVE` (`CPACR_EL1.ZEN`), and `x86_64` `AVX-512` (`ZMM`/`opmask` 2688 B `XSAVE` state).
- [x] **3-Arch Feature Parity**: portable SIMD `mem_fast` (`memcpy`/`memmove`/`memset`) across `aarch64`, `x86_64`, and `riscv64`, plus `x86_64` VirtIO-net PCI IRQ delivery parity with `aarch64`/`riscv64`.
- [x] **Kernel Lock Split**: split remaining global `SCHED` contention into fine-grained per-CPU runqueues + per-Domain `VSpace` and `MemoryQuota` locks.
- [x] **Native `#![no_std]` `sshd`**: SSH-2 server over `cairn-crypto` + `cairn-net` (`curve25519-sha256` key exchange, `ssh-ed25519` host/user authentication, `chacha20-poly1305` / `aes256-gcm` AEAD transport).
- [x] **`Upgrade`-as-`SIGHUP` Semantics**: clean hitless config reload / binary handoff semantics via `cairn::lifecycle::LifecycleEvent::Upgrade` across supervised services.

### Security Services, USB/HID & Capability Attenuation
- [x] **Capability PTY (`pty-svc` / virtual terminal pairs)**: isolated capability-scoped master/slave PTY pairs unifying `sshd`, GUI `term`, and serial console I/O with resize (`SIGWINCH`-equivalent) and job-control signaling.
- [x] **Server-Side TLS 1.3 (`httpd --tls`) & Multi-VCore `net-svc`**: `#![no_std]` TLS 1.3 server handshake (`cairn-crypto` Ed25519/ECDSA certs + AEAD) wired into `httpd --tls`, paired with VirtIO-net multiqueue (`VIRTIO_NET_F_MQ`) + multi-VCore `net-svc` packet processing.
- [x] **At-Rest Encrypted `cairn-store` & Key Vault (`vault-svc`)**: AES-256-GCM DEK/KEK envelope encryption for `cairn-store` unlocked by SAK passphrase (`Argon2id`) + optional TPM 2.0 (`tpm-svc`) unseal, plus a capability-isolated `vault-svc` for signing/decryption without exposing raw private keys to caller domains.
- [x] **USB (`usb-svc` xHCI) & HID (`hid-svc`)**: userspace-only xHCI 1.2 host controller behind hardware IOMMU + per-interface capability attenuation via `broker-svc` + isolated `hid-svc` (boot keyboard/mouse + HID Report Descriptor tablet) feeding `cairn-input` / `fb-svc` / `tty-svc` — see [usb-hid.md](usb-hid.md).
- [x] **Capability Attenuation, `ProcCaps`, `broker-svc` Rename & Fine-Grained Kernel Root Caps**: per-program `ProcCaps` enforcement, canonical `userspace/broker-svc/` (`cairn-broker-svc`) rename across workspace/scripts/tests, PIE `build.rs` + 3-arch CI wiring for all new services (`vault-svc`, `pty-svc`, `usb-svc`, `hid-svc`), and fine-grained kernel root capability rights.

---

## Wave 9 — Pure Endpoint IPC, System Service Suite, Scoped Store & High-Level Userland (Completed!)

### Capability-Pure IPC & Network Scaling
- [x] **Eliminate static `IPC_GROUP` → Capability `Endpoint` IPC**: removed all ambient numeric `IPC_GROUP` IDs across kernel, ABI, runtime, `broker-svc`, `init`, and all services (`0` remaining matches); `OP_ENDPOINT_CREATE`, `OP_RING_CREATE`, `OP_DOMAIN_CREATE`, `OP_RING_TAP_*`, and `OP_CAP_REVOKE` operate exclusively on transferable `CapKind::CapEndpoint` capabilities.
- [x] **Multi-VCore `net-svc` (`VIRTIO_NET_F_MQ`), Attenuated `NetPolicy` & Full Dual-Stack IPv6**: VirtIO-net multiqueue (`receiveq1..N`/`transmitq1..N` + `controlq`), auxiliary VCore packet workers via `split_queues()`, monotonic per-client `NetPolicy` port/CIDR/protocol attenuation, and full IPv6 TCP/UDP/NDP/SLAAC/DNS AAAA/bracketed-URL HTTP/HTTPS support.

### Scoped Pathless `cairn-store`, Isolated `fs-svc` & Core System Services
- [x] **Pathless Scoped `cairn-store` (`(owner, space, kind, name)` + Open `kind` + Unspoofable Auto-KVs)**: non-unique human `name` labels with ambiguity reporting (`ERR_AMBIGUOUS`), `space` grouping tag, open `kind` vocabulary + magic-byte sniffer + policy-bearing OS kinds (`config`, `secret`, `audit`, `bin`, `pkg`), and unspoofable `owner`/`created_ns`/`updated_ns`/`sha256`/`tier`/`sealed` stamping in `store-svc`.
- [x] **Isolated `fs-svc` (`cairn.fs.v1`) + FAT32 + VirtIO-9p (`9P2000.L`) + `DirCap` + `mounts.conf`**: moved filesystem hosting (`ext4`, read/write VFAT `FAT32`, QEMU `9P2000.L` host-share via `CAIRN_HOST_SHARE_DIR`, and `TmpFs`) out of `init` into `fs-svc` behind cascading `DirCap` path confinement and declarative `mounts.conf`.
- [x] **6 New Core System Services**: implemented, wired into `boot.tree` & `init` supervision, and live-tested in 3-arch QEMU CI (`28/28 PASS`):
  - `time-svc` (`cairn.time.v1`: RFC 5905 NTP offset/delay, smooth slew vs step, timezone metadata)
  - `log-svc` (`cairn.log.v1`: structured logs + SHA-256 hash-chained tamper-evident audit trail & rotation)
  - `session-svc` (`cairn.session.v1`: non-Unix capability principals, idle auto-lock, monotonic cap attenuation, `space` scoping)
  - `crash-svc` (`cairn.crash.v1`: post-mortem relative-PC backtraces + `FlightRecorder` tail capture)
  - `dns-svc` (`cairn.dns.v1`: bounded LRU TTL cache, local hosts overrides, RFC 7858 DoT framing, `.local` mDNS)
  - `dev-svc` (`cairn.dev.v1`: PCI/USB hotplug topology, wildcard/class driver matching, power/thermal alerts)
- [x] **Live QEMU Integration of `vault-svc`, `pty-svc`, `usb-svc`, `hid-svc` & `sshd` PIE**: wired all into `boot.tree`, `initrd.tar`, and 3-arch `-device qemu-xhci -device usb-kbd -device usb-tablet` CI tests (`28/28 PASS`).

### Everyday Native CLI Tools & Shell UX
- [x] **Native `#![no_std]` SSH-2 Client (`userspace/ssh/`)**: full sans-I/O `SshClient` (`curve25519-sha256`, `ssh-ed25519` TOFU/pinned host-key verification, `chacha20-poly1305` / `aes256-gcm`, Ed25519 pubkey auth, PTY/exec channels) tested end-to-end against `SshServer`.
- [x] **Everyday Native L0 CLI Tools**: `curl` (HTTP/HTTPS/IPv6/chunked/redirects), `nc` (TCP/UDP client/listen/probe), `dig` (`A`/`AAAA`/`@server`/`+tcp`/`+short`), `tar` (ustar create/extract/list with traversal protection), and `hexdump` (`-C` canonical hex+ASCII with `*` dedup), all wired with least-privilege `ProcCaps`.
- [x] **Pathless Multi-Tag Shell UX (`cairn-sh`)**: `use space=<name> [kind=<k> ...]` + `+key=val`/`-key`/`use clear` active tag scope with prompt badge & automatic `store` filtering/stamping, `mounts`/`mount`/`umount`, and `audit`/`time`/`session`/`dns`/`dev`/`crash` commands.

---

## Deferred / Long-Term Backlog

- [ ] **TPM 2.0 Service (`tpm-svc`)**: architecture & `swtpm` CI plan complete in [docs/tpm.md](tpm.md) — implementation deferred until requested.
- [x] **Tier 1 — Custom Target JSON (`targets/{aarch64,x86_64,riscv64gc}-unknown-cairn.json` + `targets/README.md`)**:
  - Baked `os: "cairn"`, `relocation-model: "pic"`, `position-independent-executables: true`, Cairn linker scripts, and baseline SIMD/FP features into all 3 target specs.
- [ ] **Tier 2 — Native Rust `std` Port (`library/std/src/sys/pal/cairn/`)**: *(upstream / `rustc` fork milestone; all Cairn kernel & runtime prerequisites — `OP_FUTEX`, `OP_RANDOM`, `ClockVdsoPage`, `OP_VCORE_CREATE`, `cairn::std::*` — are now in place!)*
- [x] **Intel HDA Sound Stack (`crates/cairn-audio`, `audio-svc`, `cairn.audio.v1`, `play`, `audio` shell CLI)**: PCIe `ich9-intel-hda` + `hda-duplex` over native hardware IOMMU across all 3 architectures + macOS `coreaudio`, multi-stream software mixer & resampler (supporting 8–96 kHz `U8`/`S16LE`/`F32LE`, including 11.025 kHz U8 mono), full-duplex playback & capability-isolated capture (`PLAY` vs `CAPTURE`), RIFF/WAVE codec, and built-in synth.
- [ ] **USB Audio Class (`usb-audio` / UAC1 over `usb-svc` xHCI)**: deferred for later — pluggable second backend behind `audio-svc` once needed.
- [x] **Official Pure-C L0 `id-Software/DOOM` (`linuxdoom-1.10`) Port (`ports/doom/`)**: 100% pure native L0 C (`CAIRN_ABI\0N0`) using new `cairn_fb_*` / `cairn_audio_*` C SDK APIs (`sdk/cairn-c-rt`, `include/cairn_app.h`, enriched `sdk/cairn-libc`), 640×400 scaled framebuffer on `fb-svc`, 8-channel DMX SFX + real 18-voice OPL2/FM `.MUS` synthesizer reading `GENMIDI` from `DOOM.wad`, CoW savegames in `cairn-store`, and signed `doom.stone` + Paru-style `doom-src.stone` packages (bundling `DOOM.wad`).
- [x] **Paru-Style `stone -src` Packages, `cairn-sdk.stone` & Multi-Object Bundles (`tools/stone-cli`, `userspace/stone`)**: `STN1`+`STM1` multi-object bundles (`bin`/`sdk`/`src`), `STONEBUILD` parser, automatic `makedepends` resolution (`tcc` + `cairn-sdk`), on-device compilation + atomic store install (`stone install <pkg>-src`, `--no-build`, `stone fetch`, `stone build <dir>`), and 64 MiB default `cairn-store` image.
- [x] **Desktop UX, Resilience, `CairnError`, `man`-Style `describe` & Codebase Dedup**: declarative `net.conf`, file-backed `assets/audio/cairn-boot-jingle.wav`, dynamic store-driven `[ CAIRN ▾ ]` Start Menu & completion, 4-channel GUI MIDI tracker, `CAIRN TOPPLED` fatal screen, structured `CairnError` / slab `ErrorDetail`, `man`-style `describe <svc> <op>` / `describe protocol` / `describe caps` across all 22 Cairn protocols, and full arch/driver/service/supervisor/GUI/build-script deduplication (`crates/cairn-build`, `cairn::gui::GuiWindow`, `cairn_rt::{pci,clock,rng}`, `cairn_svc::server`, `kernel/src/arch/{common,pt_walk}`).
- [x] **Unified `PROC`-First App Launch, Real PTY-Backed `term`/`sh`/`sshd`, Store-First Shell, Graphical `CAIRN TOPPLED` & Idle/SAK/9P Hardening**: multi-client `pty-svc` (`ATTACH_CLIENT`/`DETACH_CLIENT`) unifying `term`, `sh`, and `sshd`; stripped `term` into a pure VT100/ANSI PTY frontend paired with real `cairn-sh` (User + System SAK); renamed `use` → `scope`, made `ls`/`cat`/`rm`/`stat` store-first with `which`/`ref` and shared `cairn::std::refs`; added `stone key import`/`repo add --pub|--key <file.pub>` auto-import + `virtio-9p-pci,iommu_platform=on`; immediate SAK Admin terminal revocation on SAK exit; idle CPU0 relief & round-robin SMP idle wakeups; responsive tiled `tracker` UI; full-screen graphical `CAIRN TOPPLED` (`fb_op::SHOW_TOPPLE`) with multi-color ANSI art and 3-arch Ring-0/init frame-pointer stack backtraces.
- [x] **Dynamic `CapId` Auto-Allocation, `RingVaPool` & Lifted Artificial Caps**: kernel `dst_slot == 0` auto-allocation on `OP_QUOTA_SPLIT`, `OP_CAP_MINT`, and `OP_CAP_RECV` (eliminating hardcoded CSpace slot guessing across `init`, `ClientSlotTable`, `fb-svc` surfaces, `cairn`, `cairn-c-rt`, and all apps); reusable O(1) 64 GiB `cairn_rt::RingVaPool` for SPSC client/child rings; 256 MiB demand-zero virtual heaps + RAM-scaled physical service quotas; and lifted kernel/service ceilings (`MAX_DOMAINS=1024`, 4 MiB demand-zero user stacks, 64 GiB auto-VMA window, `MAX_AUTO_VMAS=16384`, 32–64 client/surface/job tables, 128–256 MiB store/fetch buffers).
- [ ] **Additional Bare-Metal Drivers**: EFI GOP / SimpleFB display fallback, AHCI/SATA, SDHCI/eMMC, Intel `e1000e`/`igc` NICs.
