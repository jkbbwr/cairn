#![no_std]
#![no_main]

extern crate alloc;

mod arch;
mod boot;
mod console;
mod domain;
mod elf;
mod hw;
mod kmsg;
mod mm;
mod sqpoll;

use core::panic::PanicInfo;

#[unsafe(no_mangle)]
pub extern "C" fn kmain() -> ! {
    let info = boot::collect();
    arch::early_init(info.hhdm_offset, info.kernel_phys_base, info.kernel_virt_base);

    kprintln!("\n==========================================");
    kprintln!("  Cairn microkernel v{} ({})", env!("CARGO_PKG_VERSION"), arch::ARCH_NAME);
    kprintln!("==========================================");
    let kaslr_slide = info.kernel_virt_base.wrapping_sub(0xffff_ffff_8000_0000);
    kprintln!(
        "[boot] Limine rev3={} HHDM={:#018x} kbase={:#018x} kaslr_slide={:#x} RAM={}MiB modules={}",
        boot::BASE_REVISION.is_supported(),
        info.hhdm_offset,
        info.kernel_virt_base,
        kaslr_slide,
        info.usable_bytes / (1024 * 1024),
        info.module_count
    );

    let memmap = boot::MEMMAP_REQUEST
        .response()
        .expect("Limine memmap missing");
    mm::frame::init(info.hhdm_offset, memmap);
    kmsg::init();
    let _heap_bytes = mm::heap::init(512);

    arch::init_irq_and_timer();
    hw::init(info.dtb_addr, info.rsdp_addr);
    let started_aps = arch::start_secondary_cpus(domain::ap_main);
    let online = arch::online_cpu_count();
    let sched_cores = if online >= 2 { online - 1 } else { 1 };
    let sqpoll_cores = if online >= 2 { 1 } else { 0 };
    kprintln!(
        "[smp ] online_cpus={} (aps={}, vcore_sched_cores={}, sqpoll_cores={})",
        online,
        started_aps,
        sched_cores,
        sqpoll_cores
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
