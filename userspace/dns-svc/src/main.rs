#![no_std]
#![no_main]

//! Cairn OS isolated Caching, DNS-over-TLS (DoT), and mDNS Resolver Service
//! (`dns-svc`, protocol `cairn.dns.v1`).
//!
//! Runs as an isolated PIE `#![no_std]` domain serving `cairn.dns.v1` SPSC RPCs:
//! - Bounded LRU TTL cache (256 entries, clamped `[5s, 86400s]`, 30s negative NXDOMAIN)
//! - Local hosts override table (`(owner:"dns", kind:"config", name:"hosts", schema:"cairn.hosts.v1")`)
//! - Configurable DoT (port `853`) / UDP (port `53`) upstream (`(owner:"dns", kind:"config",
//!   name:"config", schema:"cairn.dns.v1")`)
//! - Local `.local` mDNS host advertisements & RFC 6762 query/response support
//! - Zero-syscall monotonic timestamps via Ring-0's read-only [`ClockVdsoPage`]
//! - Race-free Dekker + `OP_WAIT_ANY` idle parking and universal `SVC_OP_DESCRIBE`.

extern crate alloc;

use core::panic::PanicInfo;

use cairn_abi::errno;
use cairn_rt::{ClockVdso, UserBootstrap, bump_ud};
use cairn_std::DemandZeroHeap;
use cairn_svc::dns::{DNS_SVC_SHUTDOWN_MARKER, DnsEngine, dns_op};
use cairn_svc::{
    DEFAULT_MAX_BATCH, RpcServer, ServerAction, attach_bootstrap_or_endpoint, park_with_wait_any,
};

#[global_allocator]
static HEAP: DemandZeroHeap = DemandZeroHeap::new();

const HEAP_BASE_VA: usize = 0x0000_0000_1000_0000;
const HEAP_SIZE_BYTES: usize = 256 * 1024 * 1024;

/// Virtual address used when attaching to `CapId::BOOTSTRAP_ENDPOINT` via `OP_RING_CREATE`.
const BOOTSTRAP_RING_VA: u64 = 0x0000_0000_0400_0000;

/// Idle `OP_WAIT_ANY` wakeup horizon (`100 ms`) for periodic TTL cache maintenance.
const IDLE_WAIT_ANY_TIMEOUT_NS: u64 = 100_000_000;

const SYS_UD_DOORBELL_BASE: u64 = 0xD450_0000_0000_0000;
const FAIL_MARKER_BASE: u64 = 0xDEAD_BEEF_0000_0D50;

#[unsafe(no_mangle)]
#[unsafe(link_section = ".text._start")]
pub extern "C" fn _start(boot_ptr: usize) -> ! {
    let boot = unsafe { UserBootstrap::from_entry_arg(boot_ptr) };
    let mut sys = unsafe { boot.system_ring() };
    let active_bitmap = unsafe { boot.active_bitmap() };
    let mut next_ud: u64 = 1;

    // 1. Initialize demand-zero heap before allocating resolver tables.
    if HEAP
        .init_via_system_ring(&mut sys, HEAP_BASE_VA, HEAP_SIZE_BYTES, bump_ud(&mut next_ud))
        .is_err()
    {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 1);
    }

    // 2. Attach bootstrap SPSC service ring (pre-mapped or via BOOTSTRAP_ENDPOINT).
    let Some(mut server) = attach_bootstrap_or_endpoint(
        &boot,
        &mut sys,
        &mut next_ud,
        BOOTSTRAP_RING_VA,
        SYS_UD_DOORBELL_BASE,
    ) else {
        RpcServer::shutdown_and_park(&mut sys, FAIL_MARKER_BASE | 2);
    };

    // 3. Map Ring-0 read-only ClockVdsoPage for zero-syscall TTL expiration timestamps.
    let mut clock = ClockVdso::map(&mut sys, &mut next_ud).with_fallback(1_000_000, 1_000);

    let mut engine = DnsEngine::new();
    engine.seed_default_hosts();

    // 4. Serve `cairn.dns.v1` SPSC requests with Dekker + `OP_WAIT_ANY` idle parking.
    let is_admin = true;
    loop {
        server.drain_wakeups(&mut sys, active_bitmap, |_| {});

        let (batch, batch_len) = server
            .poll_batch::<DEFAULT_MAX_BATCH>(|op| op == dns_op::SHUTDOWN, DnsEngine::prepare_sqe);

        if batch_len > 0 {
            let mut should_shutdown = false;
            for &(sqe, err) in &batch[..batch_len] {
                let now_ns = clock.mono_ns();
                // Upstream transport hook: when no external net-svc ring is attached yet,
                // unresolved cache/hosts/mDNS misses return ERR_AGAIN cleanly.
                let action = engine.handle_sqe(
                    &mut server,
                    &sqe,
                    err,
                    is_admin,
                    now_ns,
                    &mut |_host, _qtype, _upstream, _is_mdns| Err(errno::ERR_AGAIN),
                );
                let reply = match action {
                    ServerAction::Reply(cqe) => cqe,
                    ServerAction::Shutdown(cqe) => {
                        should_shutdown = true;
                        cqe
                    }
                };
                server.push_cqe_retry(reply);
            }

            server.commit_and_notify(&mut sys);
            if should_shutdown {
                break;
            }
            continue;
        }

        // Purge expired TTL entries on idle boundary before Dekker OP_WAIT_ANY park.
        let now_ns = clock.mono_ns();
        let _ = engine.purge_expired(now_ns);

        park_with_wait_any(
            &mut server,
            &mut sys,
            active_bitmap,
            &mut next_ud,
            IDLE_WAIT_ANY_TIMEOUT_NS,
        );
    }

    RpcServer::shutdown_and_park(&mut sys, DNS_SVC_SHUTDOWN_MARKER)
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    RpcServer::park_forever()
}
