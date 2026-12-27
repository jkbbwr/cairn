#![no_std]
#![no_main]

//! Cairn OS isolated capability-scoped secret vault & signing oracle (`vault-svc`,
//! protocol `cairn.vault.v1`).
//!
//! Runs in its own isolated `VSpace` holding the unwrapped 256-bit `DEK` and decrypted
//! private key material strictly in private RAM. Clients (`sshd`, `httpd`, `stone`, `sh`,
//! `init`) never receive private key bytes; they invoke signing (`SIGN_ED25519`),
//! key-agreement (`ECDH_X25519`), and secret sealing (`SEAL_SECRET`/`UNSEAL_SECRET`)
//! oracles over SPSC rings and shared `BufferSlab`s.
//!
//! Entropy is drawn exclusively from Ring-0's hardware-backed CSPRNG (`OP_RANDOM` with
//! `sqe_flags::RANDOM_INLINE`). All in-RAM secrets are volatile-zeroized on `LOCK`,
//! `REVOKE_KEY`, and `SHUTDOWN`.

extern crate alloc;

use core::panic::PanicInfo;

use cairn_abi::{CLOCK_VDSO_MAGIC, ClockVdsoPage};
use cairn_rt::{Sqe, SystemRing, UserBootstrap, errno, opcode, sqe_flags};
use cairn_std::DemandZeroHeap;
use cairn_svc::vault::{VAULT_SVC_SHUTDOWN_MARKER, VaultEngine, vault_op};
use cairn_svc::{
    DEFAULT_DESCRIBE_MAX_LEN, DEFAULT_MAX_BATCH, RpcServer, SVC_OP_DESCRIBE, ServerAction,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 16 * 1024 * 1024;

const SYS_UD_DOORBELL_BASE: u64 = 0x564C_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0C00;

#[inline]
fn bump_ud(seq: &mut u64) -> u64 {
    *seq = seq.wrapping_add(1);
    if *seq == 0 {
        *seq = 1;
    }
    *seq
}

/// Activates hardware-accelerated AES-NI / ARMv8 Crypto / PMULL / PCLMULQDQ dispatch
/// in `cairn-crypto` when the kernel exposes a valid read-only `ClockVdsoPage`.
fn init_crypto_hwcap(sys: &mut SystemRing, next_ud: &mut u64) {
    let Ok(cqe) = sys.submit_sync(Sqe {
        opcode: opcode::OP_CLOCK_VDSO_MAP,
        user_data: bump_ud(next_ud),
        args: [0, 0, 0, 0],
        ..Sqe::default()
    }) else {
        return;
    };
    if cqe.result < 0 || cqe.aux64 == 0 {
        return;
    }
    // SAFETY: Ring-0 mapped a read-only, page-aligned `ClockVdsoPage` at `cqe.aux64`.
    let page = unsafe { &*(cqe.aux64 as *const ClockVdsoPage) };
    if page.magic == CLOCK_VDSO_MAGIC {
        cairn_crypto::set_hwcap(page.hwcap);
    }
}

/// Fills `dst` with cryptographically strong random bytes from Ring-0's `OP_RANDOM` CSPRNG.
///
/// Fails closed with the kernel error code if `OP_RANDOM` is unavailable or fails.
fn fill_random_csprng(sys: &mut SystemRing, next_ud: &mut u64, dst: &mut [u8]) -> Result<(), i64> {
    let mut offset = 0usize;
    while offset < dst.len() {
        let cqe = sys.submit_sync(Sqe {
            opcode: opcode::OP_RANDOM,
            flags: sqe_flags::RANDOM_INLINE,
            user_data: bump_ud(next_ud),
            ..Sqe::default()
        })?;
        if cqe.result < 0 {
            return Err(cqe.result);
        }
        let chunk = cqe.aux64.to_le_bytes();
        let take = (dst.len() - offset).min(8);
        dst[offset..offset + take].copy_from_slice(&chunk[..take]);
        offset += take;
    }
    Ok(())
}

/// Returns `true` if `op` acquires a shared `BufferSlab` slot in `prepare_sqe`.
#[inline]
const fn op_uses_slab(op: u16) -> bool {
    matches!(
        op,
        vault_op::STATUS
            | vault_op::INIT_PASSPHRASE
            | vault_op::UNLOCK_PASSPHRASE
            | vault_op::GENERATE_KEY
            | vault_op::PUBLIC_KEY
            | vault_op::SIGN_ED25519
            | vault_op::ECDH_X25519
            | vault_op::SEAL_SECRET
            | vault_op::UNSEAL_SECRET
            | vault_op::LIST_KEYS
            | vault_op::REVOKE_KEY
            | vault_op::EXPORT_ENVELOPE
            | vault_op::IMPORT_ENVELOPE
    )
}

struct VaultState {
    engine: VaultEngine,
    next_ud: u64,
}

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut server = unsafe { RpcServer::from_bootstrap(&boot, 0) }
        .with_doorbell_tag(SYS_UD_DOORBELL_BASE);

    let mut next_ud: u64 = 1;

    // 1. Initialize lazy demand-zero heap for Argon2id memory blocks and vault key tables.
    if HEAP
        .init_via_system_ring(
            &mut sys,
            HEAP_BASE_VA,
            HEAP_SIZE_BYTES,
            bump_ud(&mut next_ud),
        )
        .is_err()
    {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 1);
    }

    // 2. Enable hardware-accelerated AES-GCM / SHA-256 via ClockVdsoPage::hwcap if exposed.
    init_crypto_hwcap(&mut sys, &mut next_ud);

    let mut state = VaultState {
        engine: VaultEngine::new(),
        next_ud,
    };

    server.run_loop::<DEFAULT_MAX_BATCH, VaultState>(
        &mut sys,
        active_bitmap,
        &mut state,
        |_st, _idx| {},
        |_st, _sys| {},
        |sqe, slab, inflight| {
            if op_uses_slab(sqe.opcode) {
                RpcServer::acquire_slab_range(slab, inflight, sqe, true)
            } else {
                errno::OK
            }
        },
        |op| op == vault_op::SHUTDOWN,
        |st, srv, sys, sqe, err| {
            if sqe.opcode == SVC_OP_DESCRIBE {
                let engine = &st.engine;
                return ServerAction::Reply(srv.handle_describe(
                    &sqe,
                    err,
                    DEFAULT_DESCRIBE_MAX_LEN,
                    |dst| engine.write_describe(dst),
                ));
            }

            let uses_slab = op_uses_slab(sqe.opcode);
            let next_ud = &mut st.next_ud;
            let (cqe, is_shutdown) =
                st.engine
                    .handle_sqe(srv.slab_mut(), &sqe, err, &mut |buf| {
                        fill_random_csprng(sys, next_ud, buf)
                    });

            if uses_slab && err == errno::OK {
                let _ = srv.release_slot(sqe.slot_idx);
            }

            if is_shutdown {
                ServerAction::Shutdown(cqe)
            } else {
                ServerAction::Reply(cqe)
            }
        },
    );

    // Belt-and-suspenders volatile zeroization of all vault RAM before parking.
    state.engine.lock();
    RpcServer::shutdown_and_park(&mut sys, VAULT_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
