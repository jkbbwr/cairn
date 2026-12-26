# Cairn OS Queued Roadmap

Ordered queue of upcoming work.

## Completed Recently
- **6 Architecture Lifts** (`cairn-crypto`, `cairn-virtio`, `cairn_svc::{wire, rpc}`, full `cairn::std::store`, and monolith splits of `kernel/src/domain/`, `crates/cairn-sh/src/commands/`, `userspace/init/src/`)
- **Full Userspace PIE (`ET_DYN` + 16-bit Load-Base ASLR) & Kernel KASLR** (Limine `kaslr: yes` across `aarch64`, `x86_64`, `riscv64` for kernel + all Rust, C11, C++20, Zig, and MicroPython ELFs)

## Queued Userland & Subsystem Items
3. **Capability-Native `stone` Package Manager (`userspace/stone`)** — built on `cairn-crypto` + full `cairn::std::store` + `.rodata.cairn.abi`
4. **Live `boot.tree` Fault-Restart Supervision Loop** — continuous child watchdog & restart policy in `init`
5. **C `libc` ABI over `cairn-posix`** — reusable freestanding C/POSIX sysroot for Layer-1 ports
6. **NVMe PCIe Driver** — native NVMe queues over hardware IOMMU
7. **`virtio-gpu` + `fb-svc` Display Stack** — framebuffer service and graphical console foundation
8. **Shell Job Control & Completion Polish** — `&`, `jobs`, `fg`, `kill`, plus `/ext4`/alias/`$VAR` tab completion

## Queued Architectural Upgrades (The 8)
9. **Kernel VMA Allocator (`va == 0` auto-allocation)** — replace hardcoded VA constants (`INITRD_VA`, `*_RING_VA`) with kernel-chosen ASLR-randomized VAs
10. **De-Monolith `init` (Out-of-Process Services)** — split `store-svc` and `fs-svc` out of `init` over `blk-svc`, route interactive `sh` & `cairn.proc.v1` through `brokerd` + `net-svc`
11. **Multi-Source Wait-Set Primitive (`OP_WAIT_ANY`)** — epoll-style capability wait over doorbells, IRQs, timers, and console for true 0% idle CPU & zero poll jitter
12. **Break Up Global Kernel `SCHED` Lock** — per-CPU runqueues, per-domain locks (`vspace`, `caps`), and atomic domain table
13. **Zero-Copy Immutable Mappings for Sealed `cairn-store` Objects** — map sealed objects directly read-only via memory capability handles instead of 4 KiB RPC copies
14. **Unify Shell Storage UX (`cairn-store` vs `/ext4`)** — single set of path-dispatched verbs (`ls`, `cat`, `rm`) with `/ext4/...` as an explicit mounted namespace
15. **Strip DWARF Debug Info (`--strip-debug`) While Keeping `.symtab`** — shrink `initrd.tar` (~36 MiB → ~5 MiB) without losing crash symbolization
16. **Strict Verified TLS by Default** — bundle root CAs in `cairn-store`, sync wall clock with SNTP (`date --sync`), and default `https` to `TlsVerifyMode::Strict` (with explicit `--insecure` opt-out)
17. **Direct `booti` / OpenSBI `-kernel` Boot (`aarch64` & `riscv64`)** — split `kernel/src/boot.rs` into bootloader-neutral `BootInfo` + `boot/limine.rs` + direct `Image`/OpenSBI trampoline with PSCI `CPU_ON` / SBI HSM `hart_start` and DTB `-initrd` loading (sub-second QEMU boots & U-Boot SBC support alongside Limine)
