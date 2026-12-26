#![no_std]
#![no_main]

extern crate alloc;

mod arch;
mod boot;
mod console;
mod domain;
mod elf;
mod mm;

use core::panic::PanicInfo;
use core::sync::atomic::Ordering;

use cairn_abi::{ActiveBitmap, ConsumerControl, Cqe, ProducerControl, Sqe, TrustTier};

#[unsafe(no_mangle)]
pub extern "C" fn kmain() -> ! {
    let info = boot::collect();
    arch::early_init(info.hhdm_offset, info.kernel_phys_base, info.kernel_virt_base);

    kprintln!("\n==========================================");
    kprintln!("  Cairn microkernel v0.1.0 ({})", arch::ARCH_NAME);
    kprintln!("==========================================");
    kprintln!(
        "[boot] Limine rev3={} HHDM={:#018x} modules={}",
        boot::BASE_REVISION.is_supported(),
        info.hhdm_offset,
        info.module_count
    );
    kprintln!(
        "[boot] Kernel phys={:#018x} virt={:#018x}",
        info.kernel_phys_base,
        info.kernel_virt_base
    );
    kprintln!(
        "[boot] Usable RAM: {} MiB across {} regions (DTB={:?}, RSDP={:?})",
        info.usable_bytes / (1024 * 1024),
        info.usable_regions,
        info.dtb_addr,
        info.rsdp_addr
    );

    // Initialize physical frame allocator & 2 MiB kernel heap.
    let memmap = boot::MEMMAP_REQUEST
        .response()
        .expect("Limine memmap missing");
    mm::frame::init(info.hhdm_offset, memmap);
    let heap_bytes = mm::heap::init(512);
    let (total_frames, free_frames) = mm::frame::stats();
    kprintln!(
        "[mm  ] FrameAllocator: {} / {} frames free ({} KiB kernel heap)",
        free_frames,
        total_frames,
        heap_bytes / 1024
    );

    kprintln!(
        "[abi ] Sqe={}B Cqe={}B Ctrl={}B ActiveBitmap={}B (DAG check: User->Sys={})",
        core::mem::size_of::<Sqe>(),
        core::mem::size_of::<Cqe>(),
        core::mem::size_of::<ProducerControl>() + core::mem::size_of::<ConsumerControl>(),
        core::mem::size_of::<ActiveBitmap>(),
        TrustTier::User.can_park_wait_on(TrustTier::System),
    );

    let cpu = arch::current_cpu();
    arch::init_irq_and_timer();
    arch::enable_interrupts();
    while cpu.tick_count.load(Ordering::Acquire) < 2 {
        arch::wait_for_interrupt();
    }
    arch::disable_interrupts();
    kprintln!(
        "[irq ] GICv3 + Generic Timer verified ({} Hz, ticks={})",
        arch::timer_freq_hz(),
        cpu.tick_count.load(Ordering::Acquire)
    );

    // Launch Milestone 1 isolated EL0 ping <-> pong zero-copy SPSC IPC showcase.
    let ping_elf = boot::find_module("ping.elf").expect("missing Limine module ping.elf");
    let pong_elf = boot::find_module("pong.elf").expect("missing Limine module pong.elf");
    domain::run_m1_demo(ping_elf, pong_elf);

    kprintln!("[ok  ] M1 complete — all isolated EL0 ring IPC, CAP_SEND/RECV, CDT & QSBR checks passed!");
    arch::shutdown();
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    arch::disable_interrupts();
    kprintln!("\n[KERNEL PANIC] {}", info);
    arch::shutdown();
}
