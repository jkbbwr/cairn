#![no_std]
#![no_main]

mod arch;
mod boot;
mod console;

use core::panic::PanicInfo;
use core::sync::atomic::Ordering;

use cairn_abi::{ActiveBitmap, ConsumerControl, Cqe, ProducerControl, Sqe, TrustTier};

#[unsafe(no_mangle)]
pub extern "C" fn kmain() -> ! {
    let info = boot::collect();
    arch::early_init(info.hhdm_offset, info.kernel_phys_base, info.kernel_virt_base);

    kprintln!("==========================================");
    kprintln!("  Cairn microkernel v0.1.0 ({})", arch::ARCH_NAME);
    kprintln!("==========================================");
    kprintln!(
        "[boot] Limine rev3={} HHDM={:#018x}",
        boot::BASE_REVISION.is_supported(),
        info.hhdm_offset
    );
    kprintln!(
        "[boot] Kernel phys={:#018x} virt={:#018x}",
        info.kernel_phys_base,
        info.kernel_virt_base
    );
    kprintln!(
        "[boot] Usable RAM: {} MiB across {} regions",
        info.usable_bytes / (1024 * 1024),
        info.usable_regions
    );
    kprintln!(
        "[boot] DTB={:?} RSDP={:?}",
        info.dtb_addr,
        info.rsdp_addr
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
    kprintln!(
        "[cpu ] BSP cpu_id={} timer_freq={} Hz",
        cpu.cpu_id,
        arch::timer_freq_hz()
    );

    arch::init_irq_and_timer();
    arch::enable_interrupts();
    kprintln!("[irq ] GICv3 + Generic Timer armed (10 ms tick); waiting for 5 ticks...");

    while cpu.tick_count.load(Ordering::Acquire) < 5 {
        arch::wait_for_interrupt();
    }

    kprintln!(
        "[ok  ] M0 boot self-test passed (ticks={}, qsbr_epoch={}) — powering off.",
        cpu.tick_count.load(Ordering::Acquire),
        cpu.qsbr_epoch.load(Ordering::Acquire)
    );

    arch::shutdown();
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    arch::disable_interrupts();
    kprintln!("\n[KERNEL PANIC] {}", info);
    arch::shutdown();
}
