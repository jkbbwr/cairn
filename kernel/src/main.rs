#![no_std]
#![no_main]

extern crate alloc;

mod arch;
mod boot;
mod console;
mod domain;
mod elf;
mod hw;
mod mm;
mod sqpoll;

use core::panic::PanicInfo;
use core::sync::atomic::Ordering;

/// Entry point executed on secondary SMP cores: continuously polls registered `SQPOLL` rings
/// with zero traps from userspace.
fn ap_sqpoll_loop(cpu_id: u32) -> ! {
    let cpu = arch::current_cpu();
    let _ = cpu_id;
    loop {
        let serviced = sqpoll::poll_once();
        cpu.qsbr_epoch.fetch_add(1, Ordering::Release);
        if serviced == 0 {
            core::hint::spin_loop();
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn kmain() -> ! {
    let info = boot::collect();
    arch::early_init(info.hhdm_offset, info.kernel_phys_base, info.kernel_virt_base);

    kprintln!("\n==========================================");
    kprintln!("  Cairn microkernel v{} ({})", env!("CARGO_PKG_VERSION"), arch::ARCH_NAME);
    kprintln!("==========================================");
    kprintln!(
        "[boot] Limine rev3={} HHDM={:#018x} RAM={}MiB modules={}",
        boot::BASE_REVISION.is_supported(),
        info.hhdm_offset,
        info.usable_bytes / (1024 * 1024),
        info.module_count
    );

    let memmap = boot::MEMMAP_REQUEST
        .response()
        .expect("Limine memmap missing");
    mm::frame::init(info.hhdm_offset, memmap);
    let _heap_bytes = mm::heap::init(512);

    arch::init_irq_and_timer();
    hw::init(info.dtb_addr, info.rsdp_addr);
    let started_aps = arch::start_secondary_cpus(ap_sqpoll_loop);
    kprintln!(
        "[smp ] online_cpus={} (secondary SQPOLL cores={})",
        arch::online_cpu_count(),
        started_aps
    );

    let init_elf = boot::find_module("init.elf").expect("missing Limine module init.elf");
    domain::boot_root_supervisor(init_elf);
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    arch::disable_interrupts();
    kprintln!("\n[KERNEL PANIC] {}", info);
    arch::shutdown_with_code(1);
}
