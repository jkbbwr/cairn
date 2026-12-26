#pragma once

/*
 * Cairn OS Pure-Cairn Userland ABI (v1.0)
 *
 * Clean, zero-POSIX alternative to libc for pure-Cairn C11, C++, and Zig
 * programs. Mirrors `crates/cairn-abi`, `crates/cairn-rt`, and the stable
 * `extern "C"` symbols exported by `crates/cairn-sys`.
 */

#include <stddef.h>
#include <stdint.h>

#if defined(__cplusplus)
#  define CAIRN_ALIGNAS(n) alignas(n)
#  define CAIRN_STATIC_ASSERT(cond, msg) static_assert(cond, msg)
#  define CAIRN_ALIGNOF(t) alignof(t)
extern "C" {
#else
#  define CAIRN_ALIGNAS(n) _Alignas(n)
#  define CAIRN_STATIC_ASSERT(cond, msg) _Static_assert(cond, msg)
#  define CAIRN_ALIGNOF(t) _Alignof(t)
#endif

/* -------------------------------------------------------------------------
 * ABI version, geometry & well-known capability slots
 * ------------------------------------------------------------------------- */

#define CAIRN_ABI_VERSION          0x00010000U
#define CAIRN_PAGE_SIZE            4096U
#define CAIRN_USER_BOOTSTRAP_VA    ((uintptr_t)0x0000000000200000ULL)

#define CAIRN_CAP_INVALID          0xFFFFFFFFU
#define CAIRN_CAP_SELF_DOMAIN      0U
#define CAIRN_CAP_SELF_CSPACE      1U
#define CAIRN_CAP_SELF_QUOTA       2U
#define CAIRN_CAP_SELF_SYSTEM_RING 3U

/* -------------------------------------------------------------------------
 * Single-trap ring_enter flags
 * ------------------------------------------------------------------------- */

#define CAIRN_ENTER_SUBMIT         (1ULL << 0)
#define CAIRN_ENTER_WAIT           (1ULL << 1)
#define CAIRN_ENTER_PARK_WAIT      (1ULL << 2)
#define CAIRN_ENTER_YIELD          (1ULL << 3)

/* -------------------------------------------------------------------------
 * Trust tiers (lower numeric value == higher privilege)
 * ------------------------------------------------------------------------- */

#define CAIRN_TRUST_KERNEL         0U
#define CAIRN_TRUST_SYSTEM         1U
#define CAIRN_TRUST_USER           2U
#define CAIRN_TRUST_UNTRUSTED      3U

/* -------------------------------------------------------------------------
 * Capability rights bitmask
 * ------------------------------------------------------------------------- */

#define CAIRN_RIGHT_READ           (1U << 0)
#define CAIRN_RIGHT_WRITE          (1U << 1)
#define CAIRN_RIGHT_EXEC           (1U << 2)
#define CAIRN_RIGHT_MAP            (1U << 3)
#define CAIRN_RIGHT_GRANT          (1U << 4)
#define CAIRN_RIGHT_REVOKE         (1U << 5)
#define CAIRN_RIGHT_SIGNAL         (1U << 6)
#define CAIRN_RIGHT_WAIT           (1U << 7)
#define CAIRN_RIGHT_DMA            (1U << 8)
#define CAIRN_RIGHT_INSPECT        (1U << 9)
#define CAIRN_RIGHT_TAP            (1U << 10)
#define CAIRN_RIGHT_SQPOLL         (1U << 11)
#define CAIRN_RIGHT_ALL            ((1U << 12) - 1U)

/* -------------------------------------------------------------------------
 * System SQ opcodes (fixed 16-bit namespace)
 * ------------------------------------------------------------------------- */

#define CAIRN_OP_NOP                   0x0000U

/* Memory & BufferSlab operations */
#define CAIRN_OP_MEM_ALLOC             0x0010U
#define CAIRN_OP_MEM_MAP               0x0011U
#define CAIRN_OP_MEM_UNMAP             0x0012U
#define CAIRN_OP_SLAB_CREATE           0x0013U
#define CAIRN_OP_SLAB_MAP              0x0014U
#define CAIRN_OP_SLAB_UNMAP            0x0015U

/* Capability, CSpace & transfer operations */
#define CAIRN_OP_CAP_MINT              0x0020U
#define CAIRN_OP_CAP_REVOKE            0x0021U
#define CAIRN_OP_CAP_CLOSE             0x0022U
#define CAIRN_OP_CAP_SEND              0x0023U
#define CAIRN_OP_CAP_RECV              0x0024U
#define CAIRN_OP_CAP_CANCEL_GRANT      0x0025U
#define CAIRN_OP_QUOTA_SPLIT           0x0026U

/* Rings, doorbells & multishot watches */
#define CAIRN_OP_RING_CREATE           0x0030U
#define CAIRN_OP_DOORBELL_RING         0x0031U
#define CAIRN_OP_WATCH_ADD             0x0032U
#define CAIRN_OP_WATCH_DEL             0x0033U
#define CAIRN_OP_TIMER_ARM             0x0034U
#define CAIRN_OP_DOORBELL_CREATE       0x0035U
#define CAIRN_OP_ENDPOINT_CREATE       0x0036U
#define CAIRN_OP_SQPOLL_ENABLE         0x0037U

/* Domain & VCore lifecycle */
#define CAIRN_OP_DOMAIN_CREATE         0x0040U
#define CAIRN_OP_VCORE_CREATE          0x0041U
#define CAIRN_OP_VCORE_START           0x0042U
#define CAIRN_OP_VCORE_STOP            0x0043U
#define CAIRN_OP_DOMAIN_SPAWN_ELF      0x0044U

/* Hardware, IRQ & IOMMU DMA */
#define CAIRN_OP_IOMMU_MAP             0x0050U
#define CAIRN_OP_IOMMU_UNMAP           0x0051U
#define CAIRN_OP_IRQ_ACK               0x0052U
#define CAIRN_OP_DMA_DRAIN_CONFIRM     0x0053U
#define CAIRN_OP_PCI_ENUM_INFO         0x0054U
#define CAIRN_OP_PCI_BAR_MAP           0x0055U
#define CAIRN_OP_IOMMU_DOMAIN_CREATE   0x0056U

/* Faults, inspection & live interposition */
#define CAIRN_OP_FAULT_REPLY           0x0060U
#define CAIRN_OP_INSPECT               0x0061U
#define CAIRN_OP_RING_TAP_ATTACH       0x0062U
#define CAIRN_OP_RING_TAP_DETACH       0x0063U
#define CAIRN_OP_PAGER_REGISTER        0x0064U
#define CAIRN_OP_ANON_RANGE_ADD        0x0065U
#define CAIRN_OP_TELEMETRY_MAP         0x0066U
#define CAIRN_OP_FLIGHT_RECORDER_MAP   0x0067U
#define CAIRN_OP_PARK_WAIT_TARGET      0x0068U
#define CAIRN_OP_CAP_INSPECT           0x0069U

/* Supervisor bootstrap & console */
#define CAIRN_OP_CONSOLE_WRITE         0x0070U
#define CAIRN_OP_SYSTEM_SHUTDOWN       0x0071U
#define CAIRN_OP_BOOT_MODULE_INFO      0x0072U
#define CAIRN_OP_SYS_INFO              0x0073U
#define CAIRN_OP_CONSOLE_READ          0x0074U
#define CAIRN_OP_BOOT_MODULE_MAP       0x0075U

/* -------------------------------------------------------------------------
 * SQE, CQE & control-header flags
 * ------------------------------------------------------------------------- */

#define CAIRN_SQE_FORCE_CASCADE        (1U << 0)
#define CAIRN_SQE_MULTISHOT            (1U << 1)
#define CAIRN_SQE_TAP_RESYNC_MODE      (1U << 2)
#define CAIRN_SQE_CONSOLE_INLINE       1U
#define CAIRN_SQE_TIMER_RELATIVE       1U

#define CAIRN_CQE_SLAB                 (1U << 0)
#define CAIRN_CQE_MORE                 (1U << 1)
#define CAIRN_CQE_FAULT                (1U << 2)
#define CAIRN_CQE_WATCH                (1U << 3)
#define CAIRN_CQE_REVOKED              (1U << 4)
#define CAIRN_CQE_FAULT_READ           (1U << 8)
#define CAIRN_CQE_FAULT_WRITE          (1U << 9)
#define CAIRN_CQE_FAULT_EXEC           (1U << 10)

#define CAIRN_CONSUMER_SQ_NOTIFY_ON_EMPTY (1U << 0)
#define CAIRN_CONSUMER_CQ_OVERFLOW        (1U << 1)
#define CAIRN_CTRL_RESYNC_COUNTERS        (1U << 2)

/* -------------------------------------------------------------------------
 * Negative error codes (Cqe.result / ring_enter)
 * ------------------------------------------------------------------------- */

#define CAIRN_OK                       0
#define CAIRN_ERR_INVAL               (-1)
#define CAIRN_ERR_PERM                (-2)
#define CAIRN_ERR_BADCAP              (-3)
#define CAIRN_ERR_REVOKED             (-4)
#define CAIRN_ERR_NOMEM               (-5)
#define CAIRN_ERR_QUOTA               (-6)
#define CAIRN_ERR_AGAIN               (-7)
#define CAIRN_ERR_BUSY                (-8)
#define CAIRN_ERR_DEADLOCK            (-9)
#define CAIRN_ERR_GRANT_EXPIRED       (-10)
#define CAIRN_ERR_DUP_SLOT            (-11)
#define CAIRN_ERR_TIMEOUT             (-12)
#define CAIRN_ERR_OVERFLOW            (-13)
#define CAIRN_ERR_NOSYS               (-14)

/* -------------------------------------------------------------------------
 * Wire ABI structures (exact cache-line & field-offset invariants)
 * ------------------------------------------------------------------------- */

typedef struct cairn_producer_ctrl {
    CAIRN_ALIGNAS(64) uint32_t sq_tail;
    uint32_t cq_head;
    uint32_t flags;
    uint8_t  reserved[52];
} cairn_producer_ctrl_t;

typedef struct cairn_consumer_ctrl {
    CAIRN_ALIGNAS(64) uint32_t sq_head;
    uint32_t cq_tail;
    uint32_t flags;
    uint8_t  reserved[52];
} cairn_consumer_ctrl_t;

typedef struct cairn_sqe {
    CAIRN_ALIGNAS(64) uint16_t opcode;
    uint16_t flags;
    uint32_t cap_or_grant;
    uint64_t user_data;
    uint16_t slab_slot;
    uint16_t slab_gen;
    uint32_t slot_idx;
    uint32_t slab_offset;
    uint32_t len;
    uint64_t args[4];
} cairn_sqe_t;

typedef struct cairn_cqe {
    CAIRN_ALIGNAS(32) uint64_t user_data;
    int64_t  result;
    uint32_t flags;
    uint32_t aux32;
    uint64_t aux64;
} cairn_cqe_t;

typedef struct cairn_bootstrap {
    uintptr_t sys_prod_va;
    uintptr_t sys_cons_va;
    uintptr_t sys_sq_va;
    uintptr_t sys_cq_va;
    uint32_t  sys_sq_len;
    uint32_t  sys_cq_len;
    uintptr_t active_bitmap_va;
    uintptr_t peer_prod_va;
    uintptr_t peer_cons_va;
    uintptr_t peer_sq_va;
    uintptr_t peer_cq_va;
    uint32_t  peer_ring_len;
    uintptr_t slab_va;
    uint16_t  slab_slot;
    uint16_t  slab_gen;
    uint32_t  slab_slot_size;
    uint32_t  slab_slot_count;
    uint32_t  peer_doorbell_cap;
    uint32_t  cap_endpoint_cap;
    uint32_t  peer_watch_idx;
    uint32_t  domain_id;
    uint32_t  is_producer;
} cairn_bootstrap_t;

CAIRN_STATIC_ASSERT(sizeof(cairn_producer_ctrl_t) == 64, "cairn_producer_ctrl_t must be 64 bytes");
CAIRN_STATIC_ASSERT(CAIRN_ALIGNOF(cairn_producer_ctrl_t) == 64, "cairn_producer_ctrl_t must be 64-byte aligned");
CAIRN_STATIC_ASSERT(sizeof(cairn_consumer_ctrl_t) == 64, "cairn_consumer_ctrl_t must be 64 bytes");
CAIRN_STATIC_ASSERT(CAIRN_ALIGNOF(cairn_consumer_ctrl_t) == 64, "cairn_consumer_ctrl_t must be 64-byte aligned");
CAIRN_STATIC_ASSERT(sizeof(cairn_sqe_t) == 64, "cairn_sqe_t must be 64 bytes");
CAIRN_STATIC_ASSERT(CAIRN_ALIGNOF(cairn_sqe_t) == 64, "cairn_sqe_t must be 64-byte aligned");
CAIRN_STATIC_ASSERT(sizeof(cairn_cqe_t) == 32, "cairn_cqe_t must be 32 bytes");
CAIRN_STATIC_ASSERT(CAIRN_ALIGNOF(cairn_cqe_t) == 32, "cairn_cqe_t must be 32-byte aligned");
CAIRN_STATIC_ASSERT(offsetof(cairn_cqe_t, flags) == 16, "cairn_cqe_t.flags must sit at offset 16");

/* -------------------------------------------------------------------------
 * Exported pure-Cairn ABI functions (implemented in crates/cairn-sys)
 * ------------------------------------------------------------------------- */

/* Core single-trap syscall & version */
int64_t  cairn_ring_enter(uint64_t flags, uint64_t min_complete, uint64_t deadline_ns);
int64_t  cairn_yield(void);
uint32_t cairn_abi_version(void);

/* Pure SQE constructors */
void     cairn_sqe_nop(cairn_sqe_t *out, uint64_t user_data);
void     cairn_sqe_cap_mint(cairn_sqe_t *out, uint32_t src_cap, uint32_t rights,
                            uint32_t dst_cap, uint64_t user_data);
void     cairn_sqe_cap_revoke(cairn_sqe_t *out, uint32_t cap, uint32_t force_cascade,
                              uint64_t user_data);
void     cairn_sqe_cap_close(cairn_sqe_t *out, uint32_t cap, uint64_t user_data);
void     cairn_sqe_doorbell_ring(cairn_sqe_t *out, uint32_t doorbell_cap, uint64_t user_data);
size_t   cairn_sqe_console_write_inline(cairn_sqe_t *out, const uint8_t *ptr, size_t len,
                                        uint64_t user_data);
void     cairn_sqe_timer_arm(cairn_sqe_t *out, uint64_t delay_ns, uint32_t relative,
                             uint64_t user_data);
void     cairn_sqe_anon_range_add(cairn_sqe_t *out, uint64_t start_va, uint64_t len,
                                  uint64_t user_data);

/* Per-domain runtime, console, clock, sleep & raw SQE submission */
int32_t  cairn_runtime_init(uintptr_t boot_ptr);
int64_t  cairn_heap_init(uintptr_t base_va, size_t size_bytes);
uint32_t cairn_domain_id(void);
int64_t  cairn_submit_sqe(const cairn_sqe_t *sqe, cairn_cqe_t *out_cqe);
int64_t  cairn_console_write(const uint8_t *ptr, size_t len);
int64_t  cairn_console_read(uint8_t *out, size_t max_len);
uint64_t cairn_time_ns(void);
void     cairn_sleep_ms(uint64_t ms);

/* Demand-zero heap allocator */
uint8_t *cairn_alloc(size_t size, size_t align);
void     cairn_free(uint8_t *ptr, size_t size, size_t align);

#if defined(__cplusplus)
}
#endif
