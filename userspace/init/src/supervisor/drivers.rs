//! Lazy in-process VirtIO-PCI device probing, mount helpers, and clean device shutdown.

use cairn_ext4::Ext4Volume;
use cairn_fs::{FatKind, FatVolume, VirtioBlkDriver, VirtioRngDriver};
use cairn_net::{NetConfig, NetStack, VirtioNetDriver};
use cairn_store::CairnStore;
use cairn_test::SystemRing;

use super::rings::ensure_dma_buffer_at;
use crate::sh_host::InitShellHost;
use crate::{
    BLK0_BAR_VA, BLK0_DMA_VA, BLK0_IOVA, BLK1_BAR_VA, BLK1_DMA_VA, BLK1_IOVA, BLK2_BAR_VA,
    BLK2_DMA_VA, BLK2_IOVA, NET_BAR_VA, NET_DMA_VA, NET_IOVA, RNG_BAR_VA, RNG_DMA_VA, RNG_IOVA,
};

pub(crate) fn ensure_blk_opt(
    blk: &mut Option<(VirtioBlkDriver, FatVolume)>,
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<(), i64> {
    if blk.is_some() {
        return Ok(());
    }
    ensure_dma_buffer_at(sys, next_ud, BLK0_DMA_VA)?;
    let mut drv =
        VirtioBlkDriver::probe_and_init(sys, next_ud, BLK0_BAR_VA, BLK0_DMA_VA, BLK0_IOVA)?;
    match FatVolume::mount(&mut drv) {
        Ok(vol) => {
            *blk = Some((drv, vol));
            Ok(())
        }
        Err(e) => {
            let _ = drv.shutdown_and_unmap(sys, next_ud);
            Err(e)
        }
    }
}

pub(crate) fn ensure_ext4_opt(
    ext4: &mut Option<Ext4Volume<VirtioBlkDriver>>,
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<(), i64> {
    if ext4.is_some() {
        return Ok(());
    }
    ensure_dma_buffer_at(sys, next_ud, BLK1_DMA_VA)?;
    let drv = VirtioBlkDriver::probe_nth(sys, next_ud, 1, BLK1_BAR_VA, BLK1_DMA_VA, BLK1_IOVA)?;
    let vol = Ext4Volume::open_or_format(drv, "cairn-ext4")?;
    *ext4 = Some(vol);
    Ok(())
}

pub(crate) fn ensure_store_opt(
    store: &mut Option<CairnStore<VirtioBlkDriver>>,
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<(), i64> {
    if store.is_some() {
        return Ok(());
    }
    ensure_dma_buffer_at(sys, next_ud, BLK2_DMA_VA)?;
    let drv = VirtioBlkDriver::probe_nth(sys, next_ud, 2, BLK2_BAR_VA, BLK2_DMA_VA, BLK2_IOVA)?;
    let opened = CairnStore::open_or_format(drv)?;
    *store = Some(opened);
    Ok(())
}

pub(crate) fn ensure_net_opt(
    net: &mut Option<NetStack<VirtioNetDriver>>,
    sys: &mut SystemRing,
    next_ud: &mut u64,
) -> Result<(), i64> {
    if net.is_some() {
        return Ok(());
    }
    ensure_dma_buffer_at(sys, next_ud, NET_DMA_VA)?;
    let drv = VirtioNetDriver::probe_and_init(sys, next_ud, NET_BAR_VA, NET_DMA_VA, NET_IOVA)?;
    *net = Some(NetStack::new(drv, NetConfig::qemu_slirp()));
    Ok(())
}

pub(crate) fn strip_ext4_prefix(path: &str) -> Option<&str> {
    if path == "/ext4" || path == "/ext4/" {
        Some("/")
    } else if path.starts_with("/ext4/") {
        Some(&path[5..])
    } else {
        None
    }
}

pub(crate) fn ext4_subpath(path: &str) -> &str {
    strip_ext4_prefix(path).unwrap_or(path)
}

pub(crate) fn fat_kind_name(kind: FatKind) -> &'static str {
    match kind {
        FatKind::Fat12 => "FAT12",
        FatKind::Fat16 => "FAT16",
        FatKind::Fat32 => "FAT32",
    }
}

impl InitShellHost {
    pub(crate) fn ensure_blk_mounted(&mut self) -> Result<(), i64> {
        let sys = self.sys.as_mut().expect("SystemRing missing");
        ensure_blk_opt(&mut self.blk, sys, &mut self.next_ud)
    }

    pub(crate) fn ensure_ext4(&mut self) -> Result<(), i64> {
        let sys = self.sys.as_mut().expect("SystemRing missing");
        ensure_ext4_opt(&mut self.ext4, sys, &mut self.next_ud)
    }

    pub(crate) fn ensure_store(&mut self) -> Result<(), i64> {
        let was_none = self.store.is_none();
        let sys = self.sys.as_mut().expect("SystemRing missing");
        ensure_store_opt(&mut self.store, sys, &mut self.next_ud)?;
        if was_none {
            if let Some(default_tree) = self.archive.find("boot.tree")
                && let Some(store) = self.store.as_mut()
                && store.find_by_name("boot.tree").is_none()
            {
                let _ = store.put_named(
                    "boot.tree",
                    &[("tag", "config"), ("tag", "system")],
                    default_tree,
                );
            }
            if let Some(store) = self.store.as_mut()
                && store.find_by_name(cairn_svc::NET_CONF_STORE_NAME).is_none()
            {
                let default_net_conf: alloc::vec::Vec<u8> =
                    match self.archive.find(cairn_svc::NET_CONF_STORE_NAME) {
                        Some(bytes) => bytes.to_vec(),
                        None => cairn_svc::NetConfig::default().format_conf().into_bytes(),
                    };
                let _ = store.put_named(
                    cairn_svc::NET_CONF_STORE_NAME,
                    &[
                        ("kind", cairn_svc::NET_CONF_STORE_KIND),
                        ("role", cairn_svc::NET_CONF_STORE_ROLE),
                        ("space", cairn_svc::NET_CONF_STORE_SPACE),
                        ("schema", cairn_svc::NET_CONF_STORE_SCHEMA),
                    ],
                    &default_net_conf,
                );
            }
        }
        Ok(())
    }

    pub(crate) fn ensure_net(&mut self) -> Result<(), i64> {
        if self.net.is_some() {
            return Ok(());
        }
        let sys = self.sys.as_mut().expect("SystemRing missing");
        ensure_dma_buffer_at(sys, &mut self.next_ud, NET_DMA_VA)?;
        let drv = VirtioNetDriver::probe_and_init(
            sys,
            &mut self.next_ud,
            NET_BAR_VA,
            NET_DMA_VA,
            NET_IOVA,
        )?;
        let net_cfg = self
            .load_net_conf_text()
            .and_then(|s| cairn_svc::NetConfig::parse(&s).ok())
            .map(|c| NetConfig {
                ip: cairn_net::Ipv4Addr(c.fallback_ip),
                mask: cairn_net::Ipv4Addr(c.fallback_netmask()),
                gateway: cairn_net::Ipv4Addr(c.fallback_gateway),
            })
            .unwrap_or_else(NetConfig::qemu_slirp);
        self.net = Some(NetStack::new(drv, net_cfg));
        Ok(())
    }

    pub(crate) fn ensure_rng(&mut self) -> Result<(), i64> {
        if self.rng.is_some() {
            return Ok(());
        }
        let sys = self.sys.as_mut().expect("SystemRing missing");
        ensure_dma_buffer_at(sys, &mut self.next_ud, RNG_DMA_VA)?;
        let drv = VirtioRngDriver::probe_and_init(
            sys,
            &mut self.next_ud,
            RNG_BAR_VA,
            RNG_DMA_VA,
            RNG_IOVA,
        )?;
        self.rng = Some(drv);
        Ok(())
    }

    pub(crate) fn shutdown_all_devices(&mut self) {
        if let Some(rng) = self.rng.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = rng.shutdown_and_unmap(sys, &mut self.next_ud);
        }
        if let Some((drv, _vol)) = self.blk.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = drv.shutdown_and_unmap(sys, &mut self.next_ud);
        }
        if let Some(mut vol) = self.ext4.take() {
            let _ = vol.sync_and_unmount();
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = vol.into_inner().shutdown_and_unmap(sys, &mut self.next_ud);
        }
        if let Some(store) = self.store.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = store.into_inner().shutdown_and_unmap(sys, &mut self.next_ud);
        }
        if let Some(net) = self.net.take() {
            let sys = self.sys.as_mut().expect("SystemRing missing");
            let _ = net.into_device().shutdown_and_unmap(sys, &mut self.next_ud);
        }
    }

    pub(crate) fn has_ext4_disk(&mut self) -> bool {
        if self.ext4.is_some() {
            return true;
        }
        let sys = self.sys.as_mut().expect("SystemRing missing");
        VirtioBlkDriver::count_blk_devices(sys, &mut self.next_ud) >= 2
    }
}
