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
mod rng;
mod sqpoll;
mod vdso;

use core::panic::PanicInfo;

fn boot_common(info: boot::BootInfo) -> ! {
    arch::early_init(info.hhdm_offset, info.kernel_phys_base, info.kernel_virt_base);

    kprintln!("\n==========================================");
    kprintln!("  Cairn microkernel v{} ({})", env!("CARGO_PKG_VERSION"), arch::ARCH_NAME);
    kprintln!("==========================================");

    #[cfg(not(feature = "direct-boot"))]
    {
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
    }

    #[cfg(feature = "direct-boot")]
    {
        kprintln!(
            "[boot] {} HHDM={:#018x} kbase={:#018x} kphys={:#x} RAM={}MiB modules={} cmdline=\"{}\"",
            info.bootloader,
            info.hhdm_offset,
            info.kernel_virt_base,
            info.kernel_phys_base,
            info.usable_bytes / (1024 * 1024),
            info.module_count,
            boot::init_cmdline()
        );
        mm::frame::init_regions(info.hhdm_offset, boot::direct::usable_regions());
    }

    kmsg::init();
    // Allocate 2048 pages (8 MiB) for the initial kernel heap, clamped safely on < 64 MiB RAM.
    let heap_pages = if info.usable_bytes < 64 * 1024 * 1024 {
        let (_, free_frames) = mm::frame::stats();
        (free_frames / 8).clamp(256, 512)
    } else {
        2048
    };
    let _heap_bytes = mm::heap::init(heap_pages);

    arch::init_irq_and_timer();
    hw::init(info.dtb_addr, info.rsdp_addr);
    let boot_seed = info.hhdm_offset
        ^ info.kernel_virt_base
        ^ info.kernel_phys_base
        ^ info.dtb_addr.unwrap_or(0)
        ^ info.rsdp_addr.unwrap_or(0)
        ^ info.usable_bytes
        ^ hw::rtc::read_wall_clock_unix_secs();
    rng::init(boot_seed);
    vdso::init();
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

    #[cfg(not(feature = "direct-boot"))]
    {
        let init_elf = boot::find_module("init.elf").expect("missing Limine module init.elf");
        domain::boot_root_supervisor(init_elf);
    }

    #[cfg(feature = "direct-boot")]
    {
        if let Some(init_elf) = boot::find_module("init.elf") {
            domain::boot_root_supervisor(init_elf);
        }
        kprintln!("[boot] no init.elf in -initrd; direct kernel bring-up complete");
        arch::shutdown_with_code(0);
    }
}

#[cfg(not(feature = "direct-boot"))]
#[unsafe(no_mangle)]
pub extern "C" fn kmain() -> ! {
    let info = boot::collect();
    boot_common(info)
}

#[cfg(feature = "direct-boot")]
#[unsafe(no_mangle)]
pub extern "C" fn kmain_direct(
    dtb_phys: u64,
    kernel_phys_base: u64,
    kernel_virt_base: u64,
    hhdm_offset: u64,
    boot_hw_id: u64,
) -> ! {
    boot::direct::init_early(
        dtb_phys,
        kernel_phys_base,
        kernel_virt_base,
        hhdm_offset,
        boot_hw_id,
    );
    let info = boot::collect();
    boot_common(info)
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    arch::disable_interrupts();
    kprintln!("\n[KERNEL PANIC] {}", info);
    arch::shutdown_with_code(1);
}
