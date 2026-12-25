# Cairn — Capability-Based SPSC Ring-Buffer OS (v1 Specification)

## 1. Scope & Non-Goals

**Cairn** is a minimalist, capability-based microkernel operating system organized around isolated **Domains**, **VCore workers**, **asymmetric SPSC ring pairs**, **shared buffer slabs**, and hierarchical **Supervisors**.

### In Scope (v1)

* Multi-architecture Rust (`no_std`) microkernel targeting **`aarch64`**, **`x86_64`**, and **`riscv64`** in QEMU via a unified **Limine** UEFI boot protocol (`aarch64` bring-up first, then `x86_64` and `riscv64` HAL parity).
* Per-VCore kernel-mapped System SQ/CQ ring pairs and a single `ring_enter` doorbell/park trap, plus capability-gated `SQPOLL`.
* Capability-scoped authority using a seL4-style Capability Derivation Tree (CDT) and per-domain 2-level (`L1 -> L2`) growable `CapId: u32` tables backed by a unified kernel QSBR/epoch reclamation engine.
* Zero-copy `BufferSlab` IPC with generational indices, anti-TOCTOU copying, and native per-architecture hardware IOMMU (`IommuDomain`: ARM SMMUv3, Intel VT-d, RISC-V IOMMU) DMA isolation.
* Unified System CQ with coalesced RW `ActiveBitmap` wakeups and reserved kernel control headroom, multishot event watches, two-part DAG-enforced `park_wait` with cycle detection, `OP_FAULT` pager bridging, trust-tier isolation, flight-recorder telemetry, and `OP_RING_TAP` interposition.
* Userspace VirtIO-PCI drivers (console/block) and a minimal interactive shell/demo bundled in a Limine initrd module.

### Non-Goals (v1)

* POSIX compatibility layer, global PID/UID tables, VFS/mount tables, or 1:1 kernel thread scheduling.
* `LINK`ed SQE chains or variable-length inline ring framing.
* Ambient namespaces, bearer cryptographic capability tokens, or unmediated raw-physical DMA without IOMMU/epoch quarantine.

---

## 2. Core Primitives

1. **Domain:** Isolated address space (page-table root + ASID/PCID), 2-level `CapId` table (CSpace), `MemoryQuota` lineage, CPU/core budget, per-domain flight-recorder ring, and immutable minimum trust tier (`Kernel`, `System`, `User`, `Untrusted`). Starts with zero ambient authority.
2. **VCore (Worker):** Kernel-scheduled execution context (`1..K` per Domain, bounded by CPU budget). Each VCore owns its own private SPSC System SQ/CQ ring pair and `ActiveBitmap` page. Kernel schedules VCores preemptively across physical cores (SMP-ready per-CPU runqueues); userspace implements N:M fibers/actors internally.
3. **SPSC Ring Pair:** Lock-free single-producer/single-consumer Submission Queue (SQ) and Completion Queue (CQ) split across asymmetrically mapped control pages. Serves as the uniform ABI for kernel control, user-to-user IPC, drivers, and mailboxes.
4. **Buffer Slab:** Page-aligned shared memory divided into fixed slots referenced by `(slab_slot, slab_gen, slot_idx, slab_offset, len)` rather than raw virtual pointers.
5. **Supervisor:** Ordinary userspace domain holding control capabilities and resource budgets for child domains. Forms a strict tree rooted at boot (`init`); handles spawning, connection brokering, telemetry, and teardown via revocation.
6. **Ring-0 Kernel:** Bootstrapper, DTB/ACPI/PCIe ECAM enumerator, page-table/IOMMU/capability wirer, `MemoryQuota` slab/buddy allocator, unified QSBR/epoch reclaimer, preemptive VCore scheduler and doorbell multiplexer, DAG cycle watchdog, trap-to-fault-ring bridge, and trust-tier enforcer.

---

## 3. Wire ABI & Memory Layout

All ABI types live in the shared `cairn-abi` (`no_std`) crate compiled into both kernel and userspace.

### 3.1 Asymmetric Control Pages

* **Producer Control Page (Producer RW, Consumer RO):** 64-byte aligned `ProducerControl` header (`sq_tail`, `cq_head`, `flags`), followed by power-of-two `Sqe` entries.
* **Consumer Control Page (Producer RO, Consumer RW):** 64-byte aligned `ConsumerControl` header (`sq_head`, `cq_tail`, `flags`: `SQ_NOTIFY_ON_EMPTY`, `CQ_OVERFLOW`, `RESYNC_COUNTERS`), followed by power-of-two `Cqe` entries.
* **Ring Masks:** Stored privately per peer at mapping time; never trusted from shared memory.
* **Shadow Indices:** Each side caches remote counters locally (`cached_sq_head`, `cached_sq_tail`) and re-reads shared state only on local full/empty transitions (or when `RESYNC_COUNTERS` is observed in explicit resync mode).

### 3.2 Descriptor Formats

```rust
#[repr(C, align(64))]
pub struct ProducerControl {
    pub sq_tail: u32,
    pub cq_head: u32,
    pub flags: u32,
    pub reserved: [u8; 52],
}

#[repr(C, align(64))]
pub struct ConsumerControl {
    pub sq_head: u32,
    pub cq_tail: u32,
    pub flags: u32,
    pub reserved: [u8; 52],
}

/// 64-byte Submission Queue Entry (1 cache line).
#[repr(C, align(64))]
pub struct Sqe {
    pub opcode: u16,
    pub flags: u16,
    /// Target CapId on System SQ; escrow grant_id on peer/transfer ops.
    pub cap_or_grant: u32,
    pub user_data: u64,
    pub slab_slot: u16,
    pub slab_gen: u16,
    pub slot_idx: u32,
    pub slab_offset: u32,
    pub len: u32,
    pub args: [u64; 4],
}

/// 32-byte Completion Queue Entry (2 per cache line, zero padding).
/// `flags` is invariant at byte offset 16 across all CQE kinds.
#[repr(C, align(32))]
pub struct Cqe {
    pub user_data: u64,
    pub result: i64,
    pub flags: u32,
    pub aux32: u32,
    pub aux64: u64,
}
```

#### `Cqe` Payload Conventions (Fixed Offset 16 `flags`)

| CQE Kind | `user_data` | `result` | `flags` | `aux32` | `aux64` |
|---|---|---|---|---|---|
| **Slab / IPC** | Caller cookie | Status / bytes | `CQE_F_SLAB` \| status bits | `(slab_gen << 16) \| slab_slot` | `(extra << 32) \| slot_idx` |
| **Multishot Watch** | Watch cookie | Watch ID / status | `CQE_F_MORE` \| kind | `bitmap_word_hint` | `watch_gen` |
| **`OP_FAULT`** | Pager cookie | `fault_addr as i64` | `CQE_F_FAULT` \| access bits | `(domain_badge << 16) \| vcore_id` | `fault_pc` |

### 3.3 Memory Ordering & Execution Semantics

* Completions are independent and correlated by `user_data` (no `LINK` chains).
* **Dekker Wakeup Protocol (Mandatory on Weak-Memory Arches `aarch64`/`riscv64`):**
  * **Producer:** Write `Sqe` → `store(sq_tail, Release)` → **`fence(SeqCst)`** (StoreLoad: `dmb ish` / `fence rw,rw` / `mfence`) → `load(consumer.flags, Acquire)` → invoke doorbell/`ring_enter` only if `SQ_NOTIFY_ON_EMPTY` is set or a wait/timeout is requested.
  * **Consumer (before parking):** `store(consumer.flags |= SQ_NOTIFY_ON_EMPTY, Release)` → **`fence(SeqCst)`** → `load(sq_tail, Acquire)` → park via `ring_enter` only if still empty.
* **Anti-TOCTOU:** Consumers copy each 64-byte `Sqe` by value into private memory after acquiring `sq_tail` so a rogue producer cannot mutate fields between validation and execution.
* **Slot Ownership:** Consumers maintain a private `inflight_slot_bitset` per slab and reject duplicate in-flight `slot_idx` submissions.

---

## 4. Syscall Trap, SQPOLL & Event Multiplexing

* **Single Trap:** `ring_enter(flags, min_complete, deadline_ns)` kicks the System SQ and optionally parks the calling VCore until `min_complete` CQEs arrive or `deadline_ns` expires.
  * `aarch64`: `svc #0` (`x0=flags`, `x1=min_complete`, `x2=deadline_ns`, return in `x0`).
  * `x86_64`: `syscall` (`rdi`, `rsi`, `rdx`, return in `rax`).
  * `riscv64`: `ecall` (`a0`, `a1`, `a2`, return in `a0`).
* **SQPOLL (Optional):** Capability-gated kernel poller draining rings with zero traps; CPU cycles are charged directly to the owning domain or supervisor budget.
* **Unified System CQ + Reserved Control Headroom:** Every VCore receives kernel control completions, fault/revocation notices, and coalesced watch wakeups on its System CQ. The kernel reserves guaranteed tail headroom for critical kernel/fault CQEs so peer traffic can never starve or overflow kernel control delivery.
* **RW `ActiveBitmap` Wakeup Path:** Each VCore has a **Kernel RW / Consumer RW** `ActiveBitmap` page.
  * When an idle peer ring (`SQ_NOTIFY_ON_EMPTY`) is kicked, the kernel performs an atomic `fetch_or` on the ring's bit in the consumer's `ActiveBitmap`, posts at most one coalesced wakeup notice (or directly wakes the parked VCore), and clears nothing on the fast path.
  * The consumer atomically claims pending rings via `swap(0)` in userspace with zero traps, clears `SQ_NOTIFY_ON_EMPTY` while draining bursts, and uses `trailing_zeros()` for O(1) dispatch.
  * Because `ActiveBitmap` is strictly the consumer's own wakeup hint page, a misbehaving consumer corrupting it can only lose its own wakeups.
* **Multishot Watches:** Doorbells, IRQs, and timers register onto the System CQ with a monotonic `watch_gen: u64` so revocation or unwatch never aliases a reused `CapId`.
* **Adaptive Spin:** Before parking via `ring_enter`, VCores may spin briefly within their quota when hardware wait hints (`WFE`/`WFET`/`UMWAIT`/`TPAUSE`) are unavailable or disabled.

---

## 5. Capabilities, CSpace, CDT & Transfer

* **CSpace:** Flat growable 2-level (`L1 -> L2` slab) table indexed by `CapId: u32`, using generation-stamped descriptors guarded by the unified kernel QSBR epoch for O(1) lock-free lookup and safe concurrent teardown.
* **Authority Derivation (CDT):** seL4-style Capability Derivation Tree for memory, IOMMU/DMA, `MemoryQuota`, and supervisor capabilities. Revoking a parent cascades to descendants.
* **Preemptible Revocation (Atomic Tombstone + Bounded Quantum):**
  1. `CAP_REVOKE` atomically transitions the subtree root to `REVOKING` (instant access denial on all subsequent checks).
  2. Cascade teardown proceeds in **preemptible work-quanta (default: 64 CDT nodes per kernel slice)** so large subtrees cannot starve IRQs or scheduling latency.
  3. The `CAP_REVOKE` CQE is posted once teardown and required TLB/IOTLB barriers complete.
* **User-to-User Transfer (`CAP_SEND` / `CAP_RECV`):** Two-phase escrow via System Ring using a `grant_id` bound to the sender's CDT derivation and sequence token. Receivers choose their own destination `CapId` slot. Pending escrows are bounded by a **per-endpoint count quota billed to the sender's `MemoryQuota`**, released on `CAP_RECV`, explicit `CAP_CANCEL_GRANT`, or endpoint/sender teardown (with an optional generous fallback TTL in seconds to prevent indefinite leaks).
* **Ephemeral Endpoints:** Ring endpoints may use non-cascading or epoch-checked derivations where full subtree lineage is unnecessary.

---

## 6. Memory Quotas, QSBR Reclamation, Slabs & IOMMU DMA

* **Kernel Allocation:** Internal kernel objects (L2 CSpace slabs, CDT nodes, ring metadata, IOMMU contexts, fault-ring state) allocate from kernel slab/buddy pools bounded by attenuated `MemoryQuota` capabilities.
  * Revoking a `MemoryQuota` immediately freezes new allocations and refunds budget as existing objects close (with an optional `FORCE_CASCADE` flag to tear down billed objects immediately).
* **Unified QSBR / Epoch Reclamation:** A single kernel Quiescent-State-Based Reclamation engine (quiescent state = every return-to-user or scheduler switch per physical core) safely reclaims L2 CSpace slabs, tombstoned CDT nodes, and quarantined physical frames.
* **Pipeline Sharing:** Supervisors map shared `BufferSlab` caps across multi-stage pipelines (`fs -> pipe -> net`) and pass `(slab_offset, len)` framing to avoid intermediate copies.
* **Native Hardware IOMMU (`IommuHal`):** All DMA uses `IommuDomain` IOVA mappings from v1 behind a clean `IommuHal` trait:
  * `aarch64`: **ARM SMMUv3** (`-M virt,iommu=smmuv3`)
  * `x86_64`: **Intel VT-d** (`-M q35 -device intel-iommu`)
  * `riscv64`: **RISC-V IOMMU** (`-M virt -device riscv-iommu-pci`)
  * An explicit identity-mapping fallback exists only for hardware physically lacking an IOMMU.
* **Revocation & Bounded Graceful DMA Drain:**
  1. `CAP_REVOKE` / `MEM_UNMAP` on DMA-mapped memory sends a `REVOKED` CQE to bound driver(s), opening a **bounded graceful drain window (default: ~5ms)** so well-behaved drivers can quiesce virtqueues cleanly without tripping hardware DMA faults.
  2. Upon driver drain confirmation **or** hard timeout expiry (whichever comes first), the kernel forcibly unmaps the CPU PTEs and IOMMU PTEs, executes synchronous CPU TLB shootdowns + hardware IOTLB invalidation (`CMD_TLBI` + `CMD_SYNC`), triggers optional PCIe FLR on faulted/non-responsive devices, and places frames into the QSBR epoch quarantine before returning them to the free pool. Physical RAM safety never depends on untrusted userspace liveness.

---

## 7. Boot, Multi-Arch HAL & Hardware Discovery

* **Bootloader:** Unified **Limine** UEFI boot across `aarch64`, `x86_64`, and `riscv64` via QEMU virtual FAT disk (`fat:rw:...`) + EDK2 firmware. Limine provides 64-bit higher-half kernel mapping, HHDM, memory map, DTB/RSDP, SMP startup, and initrd module loading.
* **Hardware Enumeration:** Kernel parses DTB/ACPI and PCIe ECAM at boot, binds each PCIe device's RequesterID/StreamID to its IOMMU context, and mints per-device `(PciDevice, MmioBar, Irq, IommuDomain)` capability bundles handed to the root supervisor (`init`).
* **Userspace Drivers & Packaging:** Single Cargo workspace (`cairn-abi`, `cairn-kernel`, `cairn-rt`, `init`, VirtIO-PCI console/block drivers, interactive shell) packaged into a tar/cpio initrd loaded as a Limine module.

---

## 8. Faults, Deadlocks & Trust Tiers

* **Hardware Traps & `OP_FAULT`:** Minimal ring-0 trap stub handles approved demand-zero anonymous page faults inline within `MemoryQuota`. All other faults freeze the faulting VCore (capped at 1 frozen context per VCore) and emit an `OP_FAULT` CQE (`fault_addr`, `fault_pc`, fault flags, VCore/Domain badge) to a pinned userspace pager ring; pager completion resumes or terminates the domain. Pagers keep pinned working sets.
* **Two-Part DAG Deadlock Prevention (`park_wait`):**
  1. **Static O(1) Trust-Inversion Check:** On `park_wait` entry, the kernel forbids any higher-trust tier from blocking on a lower-trust tier (`System` cannot block on `User` or `Untrusted`).
  2. **Off-Path Cycle Watchdog:** Inspects published wait-intent edges across same-tier peer services and injects `ERR_DEADLOCK` to break cycles without adding hot-path locking.
* **Trust Tiers:** Spawn-time immutable minimum tier (`Kernel`, `System`, `User`, `Untrusted`), inherited by children. One-way privilege narrowing is permitted; elevation is forbidden.
  * `Untrusted` domains are kept off SMT siblings of higher-tier cores, have high-resolution timers trapped/coarsened unless explicitly capped, and trigger branch/microarchitectural buffer flushes on cross-tier transitions.

---

## 9. Inspection, Telemetry & Live Interposition

* **Metrics (`htop` / `/proc` stats):** Kernel-updated read-only per-domain telemetry page plus read-only control-page views for queue depth and throughput.
* **Structural Queries:** `OP_INSPECT` on the supervisor control ring snapshots capability/slab metadata into a caller `BufferSlab`.
* **Flight Recorder:** Lock-free overwriting per-domain ring of compact tuples tailed asynchronously by tracers; cursor jumps report dropped records rather than stalling producers.
* **Live Interposition (`OP_RING_TAP`):** Kernel routes producer/consumer PTEs through an intermediate tap ring pair with read-only slab access.
  * **Default Mode (Strict 1:1 Transparent Detach):** Tap may observe, delay, or fail-closed (synthesizing an error CQE in place of forwarding), while strictly preserving 1:1 monotonic `u32` SQ/CQ counter advancement. On detach after in-flight entries drain (`head == tail`), the kernel pauses peers, copies counters, restores direct PTEs, and resumes with private shadow indices provably coherent.
  * **Optional Resync Mode:** For transforming/splitting proxies that break 1:1 counts, detach sets `RESYNC_COUNTERS` in `ProducerControl`/`ConsumerControl` so `cairn-rt` peers re-seed their private shadow indices before resuming.

---

## 10. Build Milestones

* **M0 — Spec & Boot Skeleton:** Finalized `docs/spec.md`, Cargo workspace + `cairn-abi` (host unit tests for layout, Dekker ordering, SPSC ring invariants), Limine `aarch64` QEMU boot harness with PL011 serial, HHDM, exception vectors, GICv3, arch timer, and per-CPU locals.
* **M1 — Core Microkernel & Zero-Copy Rings:** `MemoryQuota` slab/buddy allocator, unified QSBR engine, 2-level CSpace + CDT (tombstone + 64-node quantum revocation), `Domain`/`VCore` EL0 transition, `ring_enter` + System SQ/CQ + RW `ActiveBitmap`, `BufferSlab`, `CAP_SEND`/`CAP_RECV`, and two isolated userspace domains exchanging zero-copy SPSC IPC.
* **M2 — Multi-Arch HAL Parity & SMP:** `x86_64` and `riscv64` HAL backends passing the M1 ring-IPC smoke suite in QEMU; Limine SMP (2–4 vCPUs), IPIs, TLB shootdowns, and `SQPOLL`.
* **M3 — Native IOMMU, VirtIO-PCI Drivers & Showcase:** `IommuHal` (ARM SMMUv3 → Intel VT-d → RISC-V IOMMU), PCIe ECAM enumeration, userspace VirtIO-PCI console & block drivers, `OP_FAULT` pager, DAG `park_wait` watchdog, trust tiers, flight recorder, `OP_RING_TAP`, and interactive shell/demo.
