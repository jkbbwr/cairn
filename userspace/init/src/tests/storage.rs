//! Storage, IOMMU DMA, filesystem (FAT/ext4), `cairn-store`, POSIX shim,
//! out-of-process `blk-svc`, and VirtIO-net integration tests.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use cairn_ext4::{Ext4Stat, Ext4Volume};
use cairn_fs::{FatVolume, VirtioBlkDriver};
use cairn_net::{Ipv4Addr, NetConfig, NetStack, VirtioNetDriver};
use cairn_posix::{
    CLOCK_MONOTONIC, Dirent, EACCES, EINVAL, ENOENT, ENOTEMPTY, O_CREAT, O_DIRECTORY, O_RDONLY,
    O_RDWR, O_TRUNC, POLLIN, PROT_READ, PROT_WRITE, PollFd, PosixClock, PosixEnv, PosixMount,
    PosixResult, SEEK_CUR, SEEK_SET, Stat, from_cairn_errno,
};
use cairn_std::TarArchive;
use cairn_store::CairnStore;
use cairn_svc::BlkServiceClient;
use cairn_test::{
    CapId, SystemRing, TestCtx, TrustTier, cairn_check, cairn_check_eq, domain_state, enter_flags,
    errno, iommu_kind, pci_query, ring_enter, spawn_role, sqe_flags, sqe_sys_info, sys_info_query,
};

use super::spawn_elf_from_initrd;
use crate::supervisor::{create_producer_ring, ensure_dma_buffer_at, unmap_blk_svc_ring};
use crate::{
    BLK_SVC_RING_VA, BLK0_BAR_VA, BLK0_DMA_VA, BLK0_IOVA, BLK1_BAR_VA, BLK1_DMA_VA, BLK1_IOVA,
    BLK2_BAR_VA, BLK2_DMA_VA, BLK2_IOVA, CAP_BLK_SVC_QUOTA, CAP_VIRTIO_BLK_QUOTA,
    CHILD_DOMAIN_QUOTA_BYTES, FAIL_MARKER_MASK, FAIL_MARKER_PREFIX, HEAP, MAX_DRIVER_POLL_ITERS,
    NET_BAR_VA, NET_DMA_VA, NET_IOVA, VIRTIO_BLK_SUCCESS_MARKER, bump_ud, submit_checked,
};

pub(super) fn test_pcie_iommu_and_virtio_blk_dma(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    let pci0 = ctx
        .pci_enum_info(0, pci_query::IDENTITY, 0)
        .map_err(|_| "OP_PCI_ENUM_INFO(0, IDENTITY) failed")?;
    cairn_check!(pci0.result > 0, "expected >= 1 PCIe device from userspace");

    let bq = ctx
        .quota_split(
            CapId::SELF_QUOTA,
            CHILD_DOMAIN_QUOTA_BYTES,
            CAP_VIRTIO_BLK_QUOTA,
        )
        .map_err(|_| "splitting virtio-blk child quota failed")?;
    cairn_check_eq!(bq, CAP_VIRTIO_BLK_QUOTA, "unexpected virtio-blk quota slot");

    let blk_cap = match spawn_elf_from_initrd(
        ctx,
        archive,
        "virtio-blk.elf",
        CAP_VIRTIO_BLK_QUOTA,
        TrustTier::System,
        CapId::INVALID,
        spawn_role::STANDALONE,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(CAP_VIRTIO_BLK_QUOTA, sqe_flags::FORCE_CASCADE);
            return Err(e);
        }
    };

    let mut blk_done = false;
    let mut run_err: Option<&'static str> = None;

    for _ in 0..MAX_DRIVER_POLL_ITERS {
        match ctx.inspect_domain(blk_cap) {
            Ok(info) => {
                if info.state == domain_state::FAULTED {
                    run_err = Some("virtio-blk domain faulted");
                    break;
                }
                if (info.last_nop_user_data & FAIL_MARKER_MASK) == FAIL_MARKER_PREFIX {
                    run_err = Some("virtio-blk emitted failure marker");
                    break;
                }
                if info.last_nop_user_data == VIRTIO_BLK_SUCCESS_MARKER {
                    blk_done = true;
                    break;
                }
            }
            Err(_) => {
                run_err = Some("OP_INSPECT(virtio-blk) failed");
                break;
            }
        }
        let _ = ctx.sys().yield_now();
    }

    let r_blk = ctx.cap_revoke(blk_cap, sqe_flags::FORCE_CASCADE);
    let r_bq = ctx.cap_revoke(CAP_VIRTIO_BLK_QUOTA, sqe_flags::FORCE_CASCADE);

    if let Some(err) = run_err {
        return Err(err);
    }
    cairn_check!(blk_done, "timed out waiting for virtio-blk completion marker");
    cairn_check!(
        matches!(r_blk, Ok(n) if n >= 1),
        "revoking virtio-blk domain failed"
    );
    cairn_check!(
        matches!(r_bq, Ok(n) if n >= 1),
        "revoking virtio-blk quota failed"
    );
    Ok(())
}

pub(super) fn test_userspace_elf_loader_and_fat_fs_read(ctx: &mut TestCtx<'_>) -> Result<(), &'static str> {
    // 1. Verify DemandZeroHeap lazy growth + reclamation across multiple 4 KiB pages.
    let base_used = HEAP.bytes_used();
    {
        let mut words: Vec<u64> = Vec::with_capacity(1024);
        for i in 0..1024u64 {
            words.push(i.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        }
        let mut banner = String::from("cairn-");
        banner.push_str("demand-zero-heap-ok");
        cairn_check_eq!(banner.as_str(), "cairn-demand-zero-heap-ok");
        cairn_check_eq!(words[0], 0);
        cairn_check_eq!(words[1023], 1023u64.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        cairn_check!(
            HEAP.bytes_used() >= base_used + 8192,
            "expected DemandZeroHeap bytes_used >= +8192"
        );
        cairn_check!(
            HEAP.bytes_committed() >= 8192,
            "expected DemandZeroHeap bytes_committed >= 8192"
        );
    }
    cairn_check!(
        HEAP.bytes_used() <= base_used,
        "expected DemandZeroHeap bytes_used to drop after Vec/String free"
    );

    // 2. Verify OP_CAP_INSPECT on CapId::SELF_DOMAIN standard self slots (0, 2, 3).
    for slot in [
        CapId::SELF_DOMAIN.raw(),
        CapId::SELF_QUOTA.raw(),
        CapId::SELF_SYSTEM_RING.raw(),
    ] {
        let cqe = ctx
            .cap_inspect(CapId::SELF_DOMAIN, slot)
            .map_err(|_| "OP_CAP_INSPECT on SELF_DOMAIN failed")?;
        cairn_check!(cqe.result > 0, "expected occupied standard self capability slot");
        cairn_check!(cqe.aux32 != 0, "expected non-zero capability rights on self slot");
    }

    // 3. Mount the live QEMU ESP disk over the native hardware IOMMU & read limine.conf.
    let (sys, next_ud) = ctx.sys_and_next_ud();
    ensure_dma_buffer_at(sys, next_ud, BLK0_DMA_VA)
        .map_err(|_| "OP_ANON_RANGE_ADD for BLK0 DMA buffer failed")?;

    let mut drv =
        VirtioBlkDriver::probe_and_init(sys, next_ud, BLK0_BAR_VA, BLK0_DMA_VA, BLK0_IOVA)
            .map_err(|_| "VirtioBlkDriver::probe_and_init failed")?;

    let fs_res: Result<(), &'static str> = (|| {
        cairn_check!(drv.capacity_sectors() > 0, "virtio-blk capacity_sectors == 0");
        cairn_check!(
            drv.iommu_kind() >= iommu_kind::ARM_SMMUV3
                && drv.iommu_kind() <= iommu_kind::RISCV_IOMMU,
            "expected native hardware IOMMU for VirtioBlkDriver"
        );

        let vol = FatVolume::mount(&mut drv).map_err(|_| "FatVolume::mount failed")?;

        let mut saw_limine_conf = false;
        let listed = vol
            .list_dir(&mut drv, "/boot/limine", |entry| {
                if !entry.is_dir && entry.name_str().eq_ignore_ascii_case("limine.conf") {
                    saw_limine_conf = true;
                }
            })
            .map_err(|_| "FatVolume::list_dir(/boot/limine) failed")?;
        cairn_check!(listed >= 1, "expected >= 1 entry in /boot/limine");
        cairn_check!(saw_limine_conf, "limine.conf not listed in /boot/limine");

        let mut buf = vec![0u8; 4096];
        let n = vol
            .read_file(&mut drv, "/boot/limine/limine.conf", &mut buf)
            .map_err(|_| "FatVolume::read_file(/boot/limine/limine.conf) failed")?;
        cairn_check!(n > 0, "limine.conf read returned 0 bytes");
        let text = core::str::from_utf8(&buf[..n])
            .map_err(|_| "limine.conf is not valid UTF-8")?;
        cairn_check!(
            text.contains("protocol: limine"),
            "limine.conf missing expected 'protocol: limine'"
        );
        Ok(())
    })();

    let shutdown_res = drv.shutdown_and_unmap(sys, next_ud);
    fs_res?;
    shutdown_res.map_err(|_| "VirtioBlkDriver::shutdown_and_unmap failed")?;
    Ok(())
}

const EXT4_MOTD_BYTES: &[u8] = b"Hello from Cairn ext4 over hardware IOMMU!\n";

pub(super) fn test_ext4_rw_interop_over_hardware_iommu(ctx: &mut TestCtx<'_>) -> Result<(), &'static str> {
    let (sys, next_ud) = ctx.sys_and_next_ud();
    ensure_dma_buffer_at(sys, next_ud, BLK1_DMA_VA)
        .map_err(|_| "OP_ANON_RANGE_ADD for BLK1 DMA buffer failed")?;

    let drv = VirtioBlkDriver::probe_nth(sys, next_ud, 1, BLK1_BAR_VA, BLK1_DMA_VA, BLK1_IOVA)
        .map_err(|_| "VirtioBlkDriver::probe_nth(blk1) failed")?;
    if drv.capacity_sectors() == 0
        || drv.iommu_kind() < iommu_kind::ARM_SMMUV3
        || drv.iommu_kind() > iommu_kind::RISCV_IOMMU
    {
        let _ = drv.shutdown_and_unmap(sys, next_ud);
        return Err("blk1 missing capacity or native hardware IOMMU");
    }

    let mut vol = Ext4Volume::format(drv, "cairn-ext4").map_err(|_| "Ext4Volume::format failed")?;

    // 10 KiB multi-block payload spanning 3 x 4 KiB blocks.
    let mut big_payload = Vec::with_capacity(10 * 1024);
    for i in 0..(10 * 1024usize) {
        big_payload.push(((i.wrapping_mul(37).wrapping_add(13)) & 0xFF) as u8);
    }

    let write_res: Result<(), &'static str> = (|| {
        vol.mkdir("/etc").map_err(|_| "ext4 mkdir(/etc) failed")?;
        vol.write_file("/etc/motd", EXT4_MOTD_BYTES)
            .map_err(|_| "ext4 write_file(/etc/motd) failed")?;
        vol.write_file("/etc/big.bin", &big_payload)
            .map_err(|_| "ext4 write_file(/etc/big.bin) failed")?;
        vol.symlink("/etc/motd", "/etc/motd.lnk")
            .map_err(|_| "ext4 symlink(/etc/motd.lnk) failed")?;

        let target = vol
            .readlink("/etc/motd.lnk")
            .map_err(|_| "ext4 readlink(/etc/motd.lnk) failed")?;
        cairn_check_eq!(target.as_str(), "/etc/motd", "ext4 symlink target mismatch");

        let entries = vol
            .list_dir("/etc")
            .map_err(|_| "ext4 list_dir(/etc) failed")?;
        cairn_check!(
            entries.iter().any(|e| e.name == "motd" && !e.is_dir),
            "/etc/motd missing from list_dir"
        );
        cairn_check!(
            entries.iter().any(|e| e.name == "big.bin" && !e.is_dir),
            "/etc/big.bin missing from list_dir"
        );
        cairn_check!(
            entries.iter().any(|e| e.name == "motd.lnk" && e.is_symlink),
            "/etc/motd.lnk missing from list_dir"
        );
        Ok(())
    })();

    let drv = vol.into_inner();
    if let Err(e) = write_res {
        let _ = drv.shutdown_and_unmap(sys, next_ud);
        return Err(e);
    }

    // Remount fresh from raw VirtIO block device to verify full on-disk persistence.
    let mut vol = Ext4Volume::mount(drv).map_err(|_| "Ext4Volume::mount (remount) failed")?;
    let verify_res: Result<(), &'static str> = (|| {
        cairn_check_eq!(vol.label(), "cairn-ext4", "ext4 volume label mismatch");

        let motd = vol
            .read_file("/etc/motd")
            .map_err(|_| "ext4 read_file(/etc/motd) after remount failed")?;
        cairn_check_eq!(
            motd.as_slice(),
            EXT4_MOTD_BYTES,
            "ext4 /etc/motd mismatch after remount"
        );

        let via_lnk = vol
            .read_file("/etc/motd.lnk")
            .map_err(|_| "ext4 read_file(/etc/motd.lnk) after remount failed")?;
        cairn_check_eq!(
            via_lnk.as_slice(),
            EXT4_MOTD_BYTES,
            "ext4 symlink follow read mismatch after remount"
        );

        let big_read = vol
            .read_file("/etc/big.bin")
            .map_err(|_| "ext4 read_file(/etc/big.bin) after remount failed")?;
        cairn_check_eq!(
            big_read.len(),
            big_payload.len(),
            "ext4 /etc/big.bin length mismatch after remount"
        );
        cairn_check!(
            big_read == big_payload,
            "ext4 /etc/big.bin byte-for-byte mismatch after remount"
        );
        Ok(())
    })();

    let shutdown_res = vol.into_inner().shutdown_and_unmap(sys, next_ud);
    verify_res?;
    shutdown_res.map_err(|_| "blk1 shutdown_and_unmap failed")?;
    Ok(())
}

pub(super) fn test_cairn_store_cow_tags_and_snapshots(ctx: &mut TestCtx<'_>) -> Result<(), &'static str> {
    let (sys, next_ud) = ctx.sys_and_next_ud();
    ensure_dma_buffer_at(sys, next_ud, BLK2_DMA_VA)
        .map_err(|_| "OP_ANON_RANGE_ADD for BLK2 DMA buffer failed")?;

    let drv = VirtioBlkDriver::probe_nth(sys, next_ud, 2, BLK2_BAR_VA, BLK2_DMA_VA, BLK2_IOVA)
        .map_err(|_| "VirtioBlkDriver::probe_nth(blk2) failed")?;
    if drv.capacity_sectors() == 0
        || drv.iommu_kind() < iommu_kind::ARM_SMMUV3
        || drv.iommu_kind() > iommu_kind::RISCV_IOMMU
    {
        let _ = drv.shutdown_and_unmap(sys, next_ud);
        return Err("blk2 missing capacity or native hardware IOMMU");
    }

    let mut store = CairnStore::format(drv).map_err(|_| "CairnStore::format failed")?;

    let phase1: Result<(), &'static str> = (|| {
        let httpd_id = store
            .put_named(
                "httpd.conf",
                &[("tag", "config"), ("app", "httpd"), ("created_at", "100")],
                b"port = 8080\n",
            )
            .map_err(|_| "store.put_named(httpd.conf) failed")?;

        let secret_id = store
            .put_named("secret.key", &[("tag", "secret")], b"sealed-key")
            .map_err(|_| "store.put_named(secret.key) failed")?;
        store
            .seal(secret_id)
            .map_err(|_| "store.seal(secret.key) failed")?;

        cairn_check_eq!(
            store.write_all(secret_id, b"tampered"),
            Err(errno::ERR_PERM),
            "write_all on sealed object must fail with ERR_PERM"
        );
        cairn_check_eq!(
            store.delete(secret_id),
            Err(errno::ERR_PERM),
            "delete on sealed object must fail with ERR_PERM"
        );

        let hits = store.query(&[("tag", "config"), ("app", "httpd")]);
        cairn_check_eq!(hits.len(), 1, "expected exactly 1 tag query match");
        cairn_check_eq!(hits[0].id, httpd_id, "tag query returned wrong ObjId");
        cairn_check_eq!(hits[0].name(), Some("httpd.conf"), "tag query name mismatch");

        store
            .snapshot("v1")
            .map_err(|_| "store.snapshot(v1) failed")?;

        store
            .update(httpd_id, |b| {
                b.extend_from_slice(b"workers = 4\n");
                Ok(())
            })
            .map_err(|_| "store.update(httpd.conf) failed")?;

        let updated = store
            .read_all(httpd_id)
            .map_err(|_| "store.read_all after update failed")?;
        cairn_check_eq!(
            updated.as_slice(),
            b"port = 8080\nworkers = 4\n",
            "updated httpd.conf content mismatch"
        );

        let aborted = store.update(httpd_id, |b| {
            b.extend_from_slice(b"corrupt = true\n");
            Err(errno::ERR_INVAL)
        });
        cairn_check_eq!(
            aborted,
            Err(errno::ERR_INVAL),
            "aborted transactional update must propagate error"
        );
        let untouched = store
            .read_all(httpd_id)
            .map_err(|_| "store.read_all after aborted update failed")?;
        cairn_check_eq!(
            untouched.as_slice(),
            b"port = 8080\nworkers = 4\n",
            "aborted update mutated persisted object"
        );

        store
            .rollback("v1")
            .map_err(|_| "store.rollback(v1) failed")?;
        let reverted = store
            .read_all(httpd_id)
            .map_err(|_| "store.read_all after rollback failed")?;
        cairn_check_eq!(
            reverted.as_slice(),
            b"port = 8080\n",
            "rollback did not revert httpd.conf to v1"
        );
        Ok(())
    })();

    let drv = store.into_inner();
    if let Err(e) = phase1 {
        let _ = drv.shutdown_and_unmap(sys, next_ud);
        return Err(e);
    }

    // Remount fresh from raw VirtIO disk and verify CRC32C reads, seal, and snapshot persistence.
    let mut store = CairnStore::mount(drv).map_err(|_| "CairnStore::mount (remount) failed")?;
    let phase2: Result<(), &'static str> = (|| {
        let httpd = store
            .find_by_name("httpd.conf")
            .ok_or("httpd.conf missing after remount")?
            .id;
        let data = store
            .read_all(httpd)
            .map_err(|_| "CRC32C read_all(httpd.conf) after remount failed")?;
        cairn_check_eq!(
            data.as_slice(),
            b"port = 8080\n",
            "httpd.conf content mismatch after remount"
        );

        let secret = store
            .find_by_name("secret.key")
            .ok_or("secret.key missing after remount")?;
        cairn_check!(secret.sealed, "secret.key seal did not persist after remount");
        let secret_id = secret.id;
        cairn_check_eq!(
            store.delete(secret_id),
            Err(errno::ERR_PERM),
            "sealed secret.key deletable after remount"
        );

        let snaps = store.list_snapshots();
        cairn_check!(
            snaps.iter().any(|s| s.name == "v1"),
            "snapshot v1 did not persist after remount"
        );
        Ok(())
    })();

    let shutdown_res = store.into_inner().shutdown_and_unmap(sys, next_ud);
    phase2?;
    shutdown_res.map_err(|_| "blk2 shutdown_and_unmap failed")?;
    Ok(())
}

struct Ext4PosixMount<'a>(&'a mut Ext4Volume<VirtioBlkDriver>);

#[inline]
fn ext4_stat_to_posix(st: Ext4Stat) -> Stat {
    Stat {
        st_ino: st.ino as u64,
        st_mode: st.mode as u32,
        st_nlink: st.links as u32,
        st_size: st.size,
    }
}

#[inline]
fn map_ext4_path_err(e: i64) -> i32 {
    match e {
        errno::ERR_INVAL => ENOENT,
        errno::ERR_BUSY => ENOTEMPTY,
        other => from_cairn_errno(other),
    }
}

impl PosixMount for Ext4PosixMount<'_> {
    fn stat(&mut self, path: &str) -> PosixResult<Stat> {
        self.0
            .stat(path)
            .map(ext4_stat_to_posix)
            .map_err(map_ext4_path_err)
    }

    fn list_dir(&mut self, path: &str) -> PosixResult<Vec<Dirent>> {
        let entries = self.0.list_dir(path).map_err(map_ext4_path_err)?;
        Ok(entries
            .into_iter()
            .map(|e| Dirent {
                d_ino: e.ino as u64,
                d_name: e.name,
                is_dir: e.is_dir,
            })
            .collect())
    }

    fn create_file(&mut self, path: &str) -> PosixResult<u64> {
        self.0
            .create_file(path)
            .map(|ino| ino as u64)
            .map_err(map_ext4_path_err)
    }

    fn read_at(&mut self, ino: u64, offset: u64, dst: &mut [u8]) -> PosixResult<usize> {
        let ino32 = u32::try_from(ino).map_err(|_| EINVAL)?;
        self.0.read_at(ino32, offset, dst).map_err(from_cairn_errno)
    }

    fn write_at(&mut self, ino: u64, offset: u64, src: &[u8]) -> PosixResult<usize> {
        let ino32 = u32::try_from(ino).map_err(|_| EINVAL)?;
        self.0
            .write_at(ino32, offset, src)
            .map_err(from_cairn_errno)
    }

    fn truncate(&mut self, ino: u64, new_size: u64) -> PosixResult<()> {
        let ino32 = u32::try_from(ino).map_err(|_| EINVAL)?;
        self.0.truncate(ino32, new_size).map_err(from_cairn_errno)
    }

    fn stat_ino(&mut self, ino: u64) -> PosixResult<Stat> {
        let ino32 = u32::try_from(ino).map_err(|_| EINVAL)?;
        self.0
            .stat_ino(ino32)
            .map(ext4_stat_to_posix)
            .map_err(map_ext4_path_err)
    }

    fn mkdir(&mut self, path: &str) -> PosixResult<()> {
        self.0
            .mkdir(path)
            .map(|_| ())
            .map_err(map_ext4_path_err)
    }

    fn unlink(&mut self, path: &str) -> PosixResult<()> {
        self.0.unlink(path).map_err(map_ext4_path_err)
    }
}

struct SystemClock<'a> {
    sys: &'a mut SystemRing,
    next_ud: &'a mut u64,
}

impl PosixClock for SystemClock<'_> {
    fn monotonic_ns(&mut self) -> u64 {
        let sqe = sqe_sys_info(sys_info_query::BOOT_MODE_AND_CLOCK, bump_ud(self.next_ud));
        match submit_checked(self.sys, sqe) {
            Ok(cqe) => cqe.aux64,
            Err(_) => 0,
        }
    }
}

pub(super) fn test_posix_level1_shim_on_ext4_and_pipes(ctx: &mut TestCtx<'_>) -> Result<(), &'static str> {
    let (sys, next_ud) = ctx.sys_and_next_ud();
    ensure_dma_buffer_at(sys, next_ud, BLK1_DMA_VA)
        .map_err(|_| "OP_ANON_RANGE_ADD for BLK1 DMA buffer failed")?;

    let drv = VirtioBlkDriver::probe_nth(sys, next_ud, 1, BLK1_BAR_VA, BLK1_DMA_VA, BLK1_IOVA)
        .map_err(|_| "VirtioBlkDriver::probe_nth(blk1) failed")?;
    let mut vol = Ext4Volume::mount(drv).map_err(|_| "Ext4Volume::mount(blk1) failed")?;

    let posix_res: Result<(), &'static str> = {
        let mut posix = PosixEnv::new(
            Ext4PosixMount(&mut vol),
            SystemClock { sys, next_ud },
        );

        (|| {
            // 1. Read /etc/motd written by the ext4 persistence test through POSIX open + read.
            let motd_fd = posix
                .open("/etc/motd", O_RDONLY, 0)
                .map_err(|_| "posix open(/etc/motd) failed")?;
            let mut motd_buf = [0u8; 64];
            let n = posix
                .read(motd_fd, &mut motd_buf)
                .map_err(|_| "posix read(/etc/motd) failed")?;
            cairn_check_eq!(
                &motd_buf[..n],
                EXT4_MOTD_BYTES,
                "posix /etc/motd read content mismatch"
            );
            posix
                .close(motd_fd)
                .map_err(|_| "posix close(/etc/motd) failed")?;

            // 2. Strict capability confinement rejects escaping mount root with EACCES.
            cairn_check_eq!(
                posix.open("/etc/../../secret", O_RDONLY, 0),
                Err(EACCES),
                "capability confinement must reject /etc/../../secret with EACCES"
            );

            // 3. Full POSIX RW file + dir lifecycle on live ext4 over hardware IOMMU.
            posix
                .mkdir("/posix", 0o755)
                .map_err(|_| "posix mkdir(/posix) failed")?;
            let fd = posix
                .open("/posix/hello.txt", O_RDWR | O_CREAT | O_TRUNC, 0o644)
                .map_err(|_| "posix open(/posix/hello.txt, O_CREAT) failed")?;
            let payload = b"posix-on-ext4";
            let nw = posix
                .write(fd, payload)
                .map_err(|_| "posix write(/posix/hello.txt) failed")?;
            cairn_check_eq!(nw, payload.len(), "posix write short count");

            let off = posix
                .lseek(fd, 0, SEEK_SET)
                .map_err(|_| "posix lseek(0, SEEK_SET) failed")?;
            cairn_check_eq!(off, 0, "posix lseek(0) mismatch");

            let mut rbuf = [0u8; 32];
            let nr = posix
                .read(fd, &mut rbuf)
                .map_err(|_| "posix read(/posix/hello.txt) failed")?;
            cairn_check_eq!(&rbuf[..nr], payload, "posix read mismatch");

            let mut pbuf = [0u8; 7];
            let np = posix
                .pread(fd, &mut pbuf, 6)
                .map_err(|_| "posix pread failed")?;
            cairn_check_eq!(&pbuf[..np], b"on-ext4", "posix pread content mismatch");
            cairn_check_eq!(
                posix.lseek(fd, 0, SEEK_CUR),
                Ok(payload.len() as u64),
                "posix pread altered file cursor"
            );

            let st = posix.fstat(fd).map_err(|_| "posix fstat failed")?;
            cairn_check!(st.is_file(), "posix fstat expected regular file");
            cairn_check_eq!(st.st_size, payload.len() as u64, "posix fstat size mismatch");
            posix.close(fd).map_err(|_| "posix close(fd) failed")?;

            let dirfd = posix
                .open("/posix", O_RDONLY | O_DIRECTORY, 0)
                .map_err(|_| "posix open(/posix, O_DIRECTORY) failed")?;
            let entries = posix
                .readdir(dirfd)
                .map_err(|_| "posix readdir(/posix) failed")?;
            cairn_check!(
                entries.iter().any(|e| e.d_name == "hello.txt" && !e.is_dir),
                "posix readdir missing hello.txt"
            );
            posix
                .close(dirfd)
                .map_err(|_| "posix close(dirfd) failed")?;

            posix
                .unlink("/posix/hello.txt")
                .map_err(|_| "posix unlink(/posix/hello.txt) failed")?;
            cairn_check_eq!(
                posix.stat("/posix/hello.txt"),
                Err(ENOENT),
                "unlinked file still present"
            );
            posix
                .unlink("/posix")
                .map_err(|_| "posix unlink(/posix) failed")?;

            // 4. Userspace pipe + poll + mmap_anon + clock_gettime(CLOCK_MONOTONIC).
            let (rfd, wfd) = posix.pipe().map_err(|_| "posix pipe() failed")?;
            let pw = posix
                .write(wfd, b"ring-pipe")
                .map_err(|_| "posix pipe write failed")?;
            cairn_check_eq!(pw, 9, "posix pipe write count mismatch");

            let mut pfds = [PollFd {
                fd: rfd,
                events: POLLIN,
                revents: 0,
            }];
            let ready = posix
                .poll(&mut pfds, 0)
                .map_err(|_| "posix poll(POLLIN) failed")?;
            cairn_check_eq!(ready, 1, "posix poll expected 1 ready fd");
            cairn_check!(
                (pfds[0].revents & POLLIN) != 0,
                "posix poll missing POLLIN revent"
            );

            let mut pipe_out = [0u8; 16];
            let pr = posix
                .read(rfd, &mut pipe_out)
                .map_err(|_| "posix pipe read failed")?;
            cairn_check_eq!(&pipe_out[..pr], b"ring-pipe", "posix pipe read mismatch");
            posix.close(rfd).map_err(|_| "posix close(rfd) failed")?;
            posix.close(wfd).map_err(|_| "posix close(wfd) failed")?;

            let map_id = posix
                .mmap_anon(4096, PROT_READ | PROT_WRITE)
                .map_err(|_| "posix mmap_anon failed")?;
            posix
                .mmap_slice_mut(map_id)
                .map_err(|_| "posix mmap_slice_mut failed")?[..4]
                .copy_from_slice(b"M5OK");
            let mapped = posix
                .mmap_slice(map_id)
                .map_err(|_| "posix mmap_slice failed")?;
            cairn_check_eq!(&mapped[..4], b"M5OK", "posix mmap readback mismatch");
            posix.munmap(map_id).map_err(|_| "posix munmap failed")?;

            let ts = posix
                .clock_gettime(CLOCK_MONOTONIC)
                .map_err(|_| "posix clock_gettime(CLOCK_MONOTONIC) failed")?;
            cairn_check!(
                ts.tv_sec >= 0 && ts.tv_nsec >= 0 && ts.tv_nsec < 1_000_000_000,
                "invalid CLOCK_MONOTONIC timespec"
            );
            cairn_check!(
                ts.tv_sec > 0 || ts.tv_nsec > 0,
                "expected non-zero CLOCK_MONOTONIC uptime"
            );
            Ok(())
        })()
    };

    let shutdown_res = vol.into_inner().shutdown_and_unmap(sys, next_ud);
    posix_res?;
    shutdown_res.map_err(|_| "blk1 shutdown_and_unmap failed")?;
    Ok(())
}

pub(super) fn test_out_of_process_blk_svc_and_cairn_store_over_spsc_ring(
    ctx: &mut TestCtx<'_>,
    archive: TarArchive<'_>,
) -> Result<(), &'static str> {
    let (prod, slab, db_cap, ep_cap, _ep_id) = {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        create_producer_ring(sys, next_ud, BLK_SVC_RING_VA)
            .map_err(|_| "OP_RING_CREATE(blk-svc producer) failed")?
    };

    let bsq = match ctx.quota_split(CapId::SELF_QUOTA, CHILD_DOMAIN_QUOTA_BYTES, CAP_BLK_SVC_QUOTA) {
        Ok(cap) => cap,
        Err(_) => {
            let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_blk_svc_ring(sys, next_ud);
            return Err("splitting blk-svc child quota failed");
        }
    };
    cairn_check_eq!(bsq, CAP_BLK_SVC_QUOTA, "unexpected blk-svc quota slot");

    let blk_svc_cap = match spawn_elf_from_initrd(
        ctx,
        archive,
        "blk-svc.elf",
        CAP_BLK_SVC_QUOTA,
        TrustTier::System,
        ep_cap,
        spawn_role::IPC_CONSUMER,
    ) {
        Ok(cap) => cap,
        Err(e) => {
            let _ = ctx.cap_revoke(CAP_BLK_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
            let _ = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
            let (sys, next_ud) = ctx.sys_and_next_ud();
            unmap_blk_svc_ring(sys, next_ud);
            return Err(e);
        }
    };

    let mut client = BlkServiceClient::new(prod, slab, db_cap);
    let run_res: Result<(), &'static str> = (|| {
        let (cap_sectors, kind) = client
            .attach(ctx.sys(), 2)
            .map_err(|_| "blk-svc ATTACH(blk2) failed")?;
        cairn_check!(cap_sectors > 0, "blk-svc reported capacity_sectors == 0");
        cairn_check!(
            kind >= iommu_kind::ARM_SMMUV3 && kind <= iommu_kind::RISCV_IOMMU,
            "blk-svc did not attach behind native hardware IOMMU"
        );

        let (info_sectors, info_kind) = client
            .info(ctx.sys())
            .map_err(|_| "blk-svc INFO failed")?;
        cairn_check_eq!(info_sectors, cap_sectors, "blk-svc INFO capacity mismatch");
        cairn_check_eq!(info_kind, kind, "blk-svc INFO iommu_kind mismatch");

        let mut desc_buf = [0u8; 512];
        let desc_len = client
            .describe(ctx.sys(), &mut desc_buf)
            .map_err(|_| "blk-svc SVC_OP_DESCRIBE failed")?;
        let desc = core::str::from_utf8(&desc_buf[..desc_len])
            .map_err(|_| "blk-svc SVC_OP_DESCRIBE returned non-UTF-8")?;
        cairn_check!(
            desc.contains("blk-svc") && desc.contains("cairn.blk.v1"),
            "blk-svc SVC_OP_DESCRIBE missing expected service/protocol fields"
        );

        // Mount CairnStore out-of-process over zero-copy SPSC ring + shared BufferSlab.
        {
            let remote_dev = client.as_block_device(ctx.sys());
            let mut store = CairnStore::mount(remote_dev)
                .map_err(|_| "CairnStore::mount over out-of-process blk-svc failed")?;

            let httpd = store
                .find_by_name("httpd.conf")
                .ok_or("httpd.conf missing on out-of-process blk-svc store")?
                .id;
            let httpd_data = store
                .read_all(httpd)
                .map_err(|_| "out-of-process CRC32C read_all(httpd.conf) failed")?;
            cairn_check_eq!(
                httpd_data.as_slice(),
                b"port = 8080\n",
                "out-of-process httpd.conf content mismatch"
            );

            const IPC_OBJ_DATA: &[u8] = b"zero-copy spsc blk-svc!";
            let ipc_id = store
                .put_named("ipc_verified.txt", &[("tag", "ipc")], IPC_OBJ_DATA)
                .map_err(|_| "out-of-process store.put_named(ipc_verified.txt) failed")?;
            let ipc_readback = store
                .read_all(ipc_id)
                .map_err(|_| "out-of-process CRC32C read_all(ipc_verified.txt) failed")?;
            cairn_check_eq!(
                ipc_readback.as_slice(),
                IPC_OBJ_DATA,
                "out-of-process ipc_verified.txt content mismatch"
            );
        }

        client
            .shutdown_service(ctx.sys())
            .map_err(|_| "blk-svc SHUTDOWN failed")?;
        Ok(())
    })();

    let r_blk_svc = ctx.cap_revoke(blk_svc_cap, sqe_flags::FORCE_CASCADE);
    let r_ep = ctx.cap_revoke(ep_cap, sqe_flags::FORCE_CASCADE);
    let r_db = ctx.cap_revoke(db_cap, sqe_flags::FORCE_CASCADE);
    let r_quota = ctx.cap_revoke(CAP_BLK_SVC_QUOTA, sqe_flags::FORCE_CASCADE);
    {
        let (sys, next_ud) = ctx.sys_and_next_ud();
        unmap_blk_svc_ring(sys, next_ud);
    }

    run_res?;
    cairn_check!(
        matches!(r_blk_svc, Ok(n) if n >= 1),
        "revoking blk-svc domain failed"
    );
    cairn_check!(
        matches!(r_ep, Ok(n) if n >= 1),
        "revoking blk-svc endpoint cap failed"
    );
    cairn_check!(
        matches!(r_db, Ok(n) if n >= 1),
        "revoking blk-svc doorbell cap failed"
    );
    cairn_check!(
        matches!(r_quota, Ok(n) if n >= 1),
        "revoking blk-svc quota failed"
    );
    Ok(())
}

pub(super) fn test_virtio_net_iommu_arp_and_icmp_ping_gateway(
    ctx: &mut TestCtx<'_>,
) -> Result<(), &'static str> {
    let (sys, next_ud) = ctx.sys_and_next_ud();
    ensure_dma_buffer_at(sys, next_ud, NET_DMA_VA)
        .map_err(|_| "OP_ANON_RANGE_ADD for NET DMA buffer failed")?;

    let drv = VirtioNetDriver::probe_and_init(sys, next_ud, NET_BAR_VA, NET_DMA_VA, NET_IOVA)
        .map_err(|_| "VirtioNetDriver::probe_and_init failed")?;
    if drv.iommu_kind() < iommu_kind::ARM_SMMUV3 || drv.iommu_kind() > iommu_kind::RISCV_IOMMU {
        let _ = drv.shutdown_and_unmap(sys, next_ud);
        return Err("VirtioNetDriver missing native hardware IOMMU");
    }

    let mut stack = NetStack::new(drv, NetConfig::qemu_slirp());
    let ping_res: Result<(), &'static str> = (|| {
        let echoed = stack
            .ping(Ipv4Addr::QEMU_GATEWAY, 1, 200_000, || {
                let _ = ring_enter(enter_flags::YIELD, 0, 0);
            })
            .map_err(|_| "ICMP ping to QEMU gateway 10.0.2.2 failed")?;
        cairn_check_eq!(echoed, 1, "ICMP echo reply sequence mismatch");
        Ok(())
    })();

    let shutdown_res = stack.into_device().shutdown_and_unmap(sys, next_ud);
    ping_res?;
    shutdown_res.map_err(|_| "VirtioNetDriver::shutdown_and_unmap failed")?;
    Ok(())
}

