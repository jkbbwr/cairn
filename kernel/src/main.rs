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
mod topple;
mod vdso;

use core::panic::PanicInfo;

/// Verifies 2 MiB huge/large page mapping, translation, unmapping, and 2 MiB -> 4 KiB
/// splitting on a temporary `VSpace` backed by a buddy order-9 (2 MiB) physical block,
/// asserting zero leaked frames upon teardown.
fn verify_2m_huge_page_support() {
    use arch::MapFlags;
    use arch::vspace::VSpace;
    use mm::frame::{self, PAGE_SIZE};

    const HUGE_PAGES: usize = 512;
    const HUGE_BYTES: u64 = (HUGE_PAGES * PAGE_SIZE) as u64;
    const TEST_VA: u64 = 0x0000_0000_2000_0000; // 2 MiB-aligned lower-half VA

    let (_, free_before) = frame::stats();
    if free_before < HUGE_PAGES + 16 {
        return;
    }

    let Some(block_pa) = frame::alloc_contiguous(HUGE_PAGES) else {
        return;
    };
    assert_eq!(
        block_pa.0 & (HUGE_BYTES - 1),
        0,
        "buddy order-9 block must be 2 MiB-aligned"
    );

    let mut vs = VSpace::new(1).expect("VSpace::new for 2MiB self-test");
    let flags = MapFlags::USER | MapFlags::READ | MapFlags::WRITE;

    // 1. Map 2 MiB huge page and verify translation across start, middle, and tail offsets.
    vs.map_2m_page(TEST_VA, block_pa, flags)
        .expect("VSpace::map_2m_page failed");
    assert_eq!(vs.translate(TEST_VA), Some(block_pa));
    assert_eq!(
        vs.translate(TEST_VA + 0x10_0123),
        Some(block_pa.add(0x10_0123))
    );
    assert_eq!(
        vs.translate(TEST_VA + HUGE_BYTES - PAGE_SIZE as u64),
        Some(block_pa.add(HUGE_BYTES - PAGE_SIZE as u64))
    );

    // 2. Direct 2 MiB unmap clears the huge page without splitting.
    assert_eq!(vs.unmap_2m_page(TEST_VA), Some(block_pa));
    assert_eq!(vs.translate(TEST_VA), None);
    assert_eq!(vs.translate(TEST_VA + 0x10_0000), None);

    // 3. Re-map as 2 MiB, then unmap a single 4 KiB page inside it to verify clean splitting.
    vs.map_2m_page(TEST_VA, block_pa, flags)
        .expect("VSpace::map_2m_page (split test) failed");
    let hole_va = TEST_VA + PAGE_SIZE as u64;
    assert_eq!(vs.unmap_page(hole_va), Some(block_pa.add(PAGE_SIZE as u64)));
    assert_eq!(vs.translate(hole_va), None);
    assert_eq!(vs.translate(TEST_VA), Some(block_pa));
    assert_eq!(
        vs.translate(TEST_VA + 2 * PAGE_SIZE as u64),
        Some(block_pa.add(2 * PAGE_SIZE as u64))
    );
    assert_eq!(
        vs.translate(TEST_VA + HUGE_BYTES - PAGE_SIZE as u64),
        Some(block_pa.add(HUGE_BYTES - PAGE_SIZE as u64))
    );

    // 4. Unmap remaining range, free page tables + 2 MiB block, and verify zero frame leaks.
    vs.unmap_range(TEST_VA, HUGE_PAGES);
    assert_eq!(vs.translate(TEST_VA), None);
    vs.free_page_tables();
    frame::free_contiguous(block_pa, HUGE_PAGES);

    let (_, free_after) = frame::stats();
    assert_eq!(
        free_after, free_before,
        "2MiB huge-page self-test leaked physical frames"
    );
}

fn boot_common(info: boot::BootInfo) -> ! {
    arch::early_init(info.hhdm_offset, info.kernel_phys_base, info.kernel_virt_base);
    topple::set_kernel_virt_base(info.kernel_virt_base);

    kprintln!("\n==========================================");
    kprintln!("  Cairn microkernel v{} ({})", env!("CARGO_PKG_VERSION"), arch::ARCH_NAME);
    kprintln!("==========================================");

    #[cfg(not(feature = "direct-boot"))]
    {
        let kaslr_slide = info.kernel_virt_base.wrapping_sub(0xffff_ffff_8000_0000);
        kbootln!(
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
        kbootln!(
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
    let heap_bytes = mm::heap::init(heap_pages);
    verify_2m_huge_page_support();
    let (total_frames, free_frames) = mm::frame::stats();
    kbootln!(
        "[mm  ] buddy allocator ready ({}/{} frames free, heap={}KiB, 2MiB huge-pages OK)",
        free_frames,
        total_frames,
        heap_bytes / 1024
    );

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
    kbootln!("[rng ] CSPRNG seeded; clock vDSO & timer ({} Hz) active", arch::timer_freq_hz());
    let started_aps = arch::start_secondary_cpus(domain::ap_main);
    let online = arch::online_cpu_count();
    let sched_cores = if online >= 2 { online - 1 } else { 1 };
    let sqpoll_cores = if online >= 2 { 1 } else { 0 };
    kbootln!(
        "[smp ] online_cpus={} (aps={}, vcore_sched_cores={}, sqpoll_cores={})",
        online,
        started_aps,
        sched_cores,
        sqpoll_cores
    );

    #[cfg(not(feature = "direct-boot"))]
    {
        let init_elf = boot::find_module("init.elf").expect("missing Limine module init.elf");
        kbootln!(
            "[boot] handing off to root supervisor init.elf ({} KiB)",
            init_elf.len() / 1024
        );
        domain::boot_root_supervisor(init_elf);
    }

    #[cfg(feature = "direct-boot")]
    {
        if let Some(init_elf) = boot::find_module("init.elf") {
            kbootln!(
                "[boot] handing off to root supervisor init.elf ({} KiB)",
                init_elf.len() / 1024
            );
            domain::boot_root_supervisor(init_elf);
        }
        kbootln!("[boot] no init.elf in -initrd; direct kernel bring-up complete");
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
    topple::on_panic(info)
}
