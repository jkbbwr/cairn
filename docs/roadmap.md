# Cairn OS Queued Roadmap

Ordered queue of upcoming work (reviewed after PIE + KASLR lands).

## In Progress
1. **Wave B Architecture Lifts**
   - Shared `cairn_svc::{wire, rpc}` (`RpcClient`, `RpcServer`, `WireWriter`/`WireReader`) across `cairn-svc` + daemons
   - Full `cairn::std::store` API (`query`, `tag`, `seal`, `delete`, `snap_create`, `snap_list`, `rollback`)
   - Split `userspace/init/src/main.rs` into `main.rs`, `proc_host.rs`, `sh_host.rs`, `supervisor.rs`, `tests/`

## Next Up (Before `stone`)
2. **Full Userspace PIE (`ET_DYN` + Load-Base ASLR) & Kernel KASLR**
   - Relocatable `ET_DYN` userspace ELFs (`aarch64`, `x86_64`, `riscv64`) with `R_*_RELATIVE` relocation in `cairn-std::elf` and randomized load base
   - Relocatable PIE kernel with Limine `kaslr: yes` across all 3 architectures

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
