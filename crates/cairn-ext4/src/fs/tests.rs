use ::alloc::vec;
use ::alloc::vec::Vec;

use cairn_abi::errno;
use cairn_fs::{BlockDevice, BlockReader, SECTOR_SIZE};

use crate::layout::{
    EXT4_FAST_SYMLINK_MAX, EXT4_FEATURE_INCOMPAT_EXTENTS, EXT4_FEATURE_INCOMPAT_FILETYPE,
    EXT4_FT_REG_FILE, EXT4_ROOT_INO, EXT4_SUPER_MAGIC, EXT4_VALID_FS, ExtentHeader, ExtentLeaf,
    read_le16, read_le32, write_le32,
};

use super::Ext4Volume;

/// In-memory 512-byte sector block device for host testing.
struct MemDisk {
    data: Vec<u8>,
    flush_count: usize,
}

impl MemDisk {
    fn new_mib(mib: usize) -> Self {
        Self {
            data: vec![0u8; mib * 1024 * 1024],
            flush_count: 0,
        }
    }
}

impl BlockReader for MemDisk {
    fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
        let off = (lba as usize)
            .checked_mul(SECTOR_SIZE)
            .ok_or(errno::ERR_OVERFLOW)?;
        if off + SECTOR_SIZE > self.data.len() {
            return Err(errno::ERR_INVAL);
        }
        buf.copy_from_slice(&self.data[off..off + SECTOR_SIZE]);
        Ok(())
    }
}

impl BlockDevice for MemDisk {
    fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
        let off = (lba as usize)
            .checked_mul(SECTOR_SIZE)
            .ok_or(errno::ERR_OVERFLOW)?;
        if off + SECTOR_SIZE > self.data.len() {
            return Err(errno::ERR_INVAL);
        }
        self.data[off..off + SECTOR_SIZE].copy_from_slice(buf);
        Ok(())
    }

    fn flush(&mut self) -> Result<(), i64> {
        self.flush_count += 1;
        Ok(())
    }

    fn sector_count(&self) -> u64 {
        (self.data.len() / SECTOR_SIZE) as u64
    }
}

#[test]
fn format_and_remount_superblock_invariants() {
    let disk = MemDisk::new_mib(4);
    let vol = Ext4Volume::format(disk, "CAIRN_EXT4").expect("format 4 MiB ext4");
    assert_eq!(vol.label(), "CAIRN_EXT4");
    assert_eq!(vol.block_size(), 4096);
    assert_eq!(vol.total_blocks(), 1024);
    assert!(vol.free_blocks() > 950 && vol.free_blocks() < 1024);
    assert!(vol.free_inodes() > 200);

    let fb = vol.free_blocks();
    let fi = vol.free_inodes();
    let disk = vol.into_inner();

    // Check raw on-disk superblock magic & fields at byte offset 1024.
    assert_eq!(read_le16(&disk.data, 1024 + 56), EXT4_SUPER_MAGIC);
    assert_eq!(read_le32(&disk.data, 1024 + 24), 2); // 4 KiB blocks
    assert_eq!(read_le16(&disk.data, 1024 + 88), 256); // 256B inodes
    assert_eq!(
        read_le32(&disk.data, 1024 + 96),
        EXT4_FEATURE_INCOMPAT_FILETYPE | EXT4_FEATURE_INCOMPAT_EXTENTS
    );

    let mut remounted = Ext4Volume::mount(disk).expect("remount ext4");
    assert_eq!(remounted.label(), "CAIRN_EXT4");
    assert_eq!(remounted.free_blocks(), fb);
    assert_eq!(remounted.free_inodes(), fi);

    let root_stat = remounted.stat("/").expect("stat root");
    assert_eq!(root_stat.ino, EXT4_ROOT_INO);
    assert!(root_stat.is_dir);
    assert!(!root_stat.is_symlink);
    assert_eq!(root_stat.links, 2);

    let entries = remounted.list_dir("/").expect("list root");
    let names: Vec<&str> = entries.iter().map(|e| e.name.as_str()).collect();
    assert_eq!(names, vec![".", ".."]);

    // open_or_format must mount existing volume without reformatting.
    let disk = remounted.into_inner();
    let opened = Ext4Volume::open_or_format(disk, "OTHER").expect("open existing");
    assert_eq!(opened.label(), "CAIRN_EXT4");
}

#[test]
fn mkdir_create_write_read_multiblock_extents_and_remount() {
    let disk = MemDisk::new_mib(4);
    let mut vol = Ext4Volume::format(disk, "DATA").unwrap();

    let etc_ino = vol.mkdir("/etc").unwrap();
    let sub_ino = vol.mkdir("/etc/cairn").unwrap();
    assert_ne!(etc_ino, sub_ino);
    assert_eq!(vol.stat("/etc").unwrap().links, 3); // root + . + cairn/..

    // Write a 48 KiB multi-block file spanning 12 contiguous blocks (single coalesced extent).
    let mut payload = Vec::with_capacity(48 * 1024 + 137);
    for i in 0..(48 * 1024 + 137) {
        payload.push(((i * 31 + 7) & 0xFF) as u8);
    }
    vol.write_file("/etc/cairn/config.bin", &payload).unwrap();

    let empty_ino = vol.create_file("/etc/empty.txt").unwrap();
    assert_eq!(vol.stat_ino(empty_ino).unwrap().size, 0);

    // Verify coalesced extent (single leaf entry covering 13 blocks).
    let cfg_ino = vol.resolve_path("/etc/cairn/config.bin").unwrap();
    let cfg_inode = vol.read_inode(cfg_ino).unwrap();
    let hdr = ExtentHeader::from_bytes(&cfg_inode.block).unwrap();
    assert_eq!(hdr.depth, 0);
    assert_eq!(hdr.entries, 1);
    let leaf = ExtentLeaf::from_bytes(&cfg_inode.block[12..24]);
    assert_eq!(leaf.ee_block, 0);
    assert_eq!(leaf.ee_len, 13);

    // Remount from raw disk and verify everything persisted.
    let disk = vol.into_inner();
    let mut vol2 = Ext4Volume::mount(disk).unwrap();
    assert_eq!(vol2.read_file("/etc/cairn/config.bin").unwrap(), payload);
    assert_eq!(vol2.read_file("/etc/empty.txt").unwrap(), Vec::<u8>::new());

    let dir_entries = vol2.list_dir("/etc/cairn").unwrap();
    assert!(dir_entries
        .iter()
        .any(|e| e.name == "config.bin" && !e.is_dir && e.file_type == EXT4_FT_REG_FILE));
}

#[test]
fn write_at_truncate_and_sparse_growth() {
    let disk = MemDisk::new_mib(4);
    let mut vol = Ext4Volume::format(disk, "SPARSE").unwrap();

    let ino = vol.create_file("/sparse.dat").unwrap();
    let fb_before = vol.free_blocks();

    // Write at offset 20000 (creates sparse hole for blocks 0..4, allocates only block 4..5).
    let msg = b"hello-sparse-ext4!";
    assert_eq!(vol.write_at(ino, 20000, msg).unwrap(), msg.len());
    assert_eq!(vol.stat_ino(ino).unwrap().size, 20000 + msg.len() as u64);
    // Only 1 data block should be allocated!
    assert_eq!(vol.free_blocks(), fb_before - 1);

    // Reading across the hole must return zeros followed by `msg`.
    let full = vol.read_file("/sparse.dat").unwrap();
    assert_eq!(full.len(), 20000 + msg.len());
    assert!(full[..20000].iter().all(|&b| b == 0));
    assert_eq!(&full[20000..], msg);

    // Truncate down into the middle of the written region, then sparsely grow back out.
    vol.truncate(ino, 20005).unwrap();
    assert_eq!(vol.stat_ino(ino).unwrap().size, 20005);
    vol.truncate(ino, 25000).unwrap();
    assert_eq!(vol.stat_ino(ino).unwrap().size, 25000);

    let mut slice = [0xAAu8; 32];
    let n = vol.read_at(ino, 20000, &mut slice).unwrap();
    assert_eq!(n, 32);
    assert_eq!(&slice[..5], b"hello");
    // Tail past the prior truncation point MUST be zeroed!
    assert!(slice[5..].iter().all(|&b| b == 0));

    // Truncate to 0 must reclaim the allocated data block.
    vol.truncate(ino, 0).unwrap();
    assert_eq!(vol.stat_ino(ino).unwrap().size, 0);
    assert_eq!(vol.free_blocks(), fb_before);
}

#[test]
fn unlink_reclaims_blocks_and_inodes() {
    let disk = MemDisk::new_mib(4);
    let mut vol = Ext4Volume::format(disk, "RECLAIM").unwrap();

    let fb0 = vol.free_blocks();
    let fi0 = vol.free_inodes();

    vol.mkdir("/work").unwrap();
    let data = vec![0x5Au8; 16 * 4096];
    vol.write_file("/work/a.bin", &data).unwrap();
    vol.write_file("/work/b.bin", &data).unwrap();
    vol.write_file("/work/c.bin", &data).unwrap();

    assert!(vol.free_blocks() < fb0 - 48);
    assert_eq!(vol.free_inodes(), fi0 - 4);

    // Cannot unlink non-empty directory.
    assert_eq!(vol.unlink("/work").unwrap_err(), errno::ERR_BUSY);

    // Remove middle entry, then first and last (exercises rec_len coalescing & inode=0 slot).
    vol.unlink("/work/b.bin").unwrap();
    vol.unlink("/work/a.bin").unwrap();
    vol.unlink("/work/c.bin").unwrap();
    vol.unlink("/work").unwrap();

    // All blocks and inodes must be completely reclaimed!
    assert_eq!(vol.free_blocks(), fb0);
    assert_eq!(vol.free_inodes(), fi0);
    assert!(vol.resolve_path("/work").is_err());

    // Directory entry coalescing allows reusing space in root dir cleanly.
    for i in 0..32 {
        let path = ::alloc::format!("/file_{i:02}.txt");
        vol.write_file(&path, b"ok").unwrap();
        vol.unlink(&path).unwrap();
    }
    assert_eq!(vol.free_blocks(), fb0);
    assert_eq!(vol.free_inodes(), fi0);
}

#[test]
fn symlink_fast_and_long_roundtrip() {
    let disk = MemDisk::new_mib(4);
    let mut vol = Ext4Volume::format(disk, "SYMLINK").unwrap();

    vol.mkdir("/dir").unwrap();
    vol.write_file("/dir/hello.txt", b"world").unwrap();

    let fb_before_fast = vol.free_blocks();
    let fast_ino = vol.symlink("/dir/hello.txt", "/fast_link").unwrap();
    // Fast symlink (<= 60B) consumes 0 data blocks!
    assert_eq!(vol.free_blocks(), fb_before_fast);

    let st = vol.stat("/fast_link").unwrap();
    assert_eq!(st.ino, fast_ino);
    assert!(st.is_symlink);
    assert!(!st.is_dir);
    assert_eq!(st.size, "/dir/hello.txt".len() as u64);
    assert_eq!(vol.readlink("/fast_link").unwrap(), "/dir/hello.txt");
    assert_eq!(vol.read_file("/fast_link").unwrap(), b"world");

    // Long symlink (> 60B) allocates an extent block.
    let long_target = "/very/long/symlink/target/path/that/exceeds/sixty/bytes/easily/hello.txt";
    assert!(long_target.len() > EXT4_FAST_SYMLINK_MAX);
    let fb_before_long = vol.free_blocks();
    let long_ino = vol.symlink(long_target, "/long_link").unwrap();
    assert_eq!(vol.free_blocks(), fb_before_long - 1);

    let long_st = vol.stat("/long_link").unwrap();
    assert_eq!(long_st.ino, long_ino);
    assert!(long_st.is_symlink);
    assert_eq!(long_st.size, long_target.len() as u64);
    assert_eq!(vol.readlink("/long_link").unwrap(), long_target);

    // Remount and verify both symlinks persist cleanly.
    let disk = vol.into_inner();
    let mut vol2 = Ext4Volume::mount(disk).unwrap();
    assert_eq!(vol2.readlink("/fast_link").unwrap(), "/dir/hello.txt");
    assert_eq!(vol2.readlink("/long_link").unwrap(), long_target);

    // Unlinking long symlink reclaims its extent block; fast symlink frees 0 blocks.
    let fb_now = vol2.free_blocks();
    vol2.unlink("/long_link").unwrap();
    assert_eq!(vol2.free_blocks(), fb_now + 1);
    vol2.unlink("/fast_link").unwrap();
    assert_eq!(vol2.free_blocks(), fb_now + 1);
}

#[test]
fn depth1_extent_tree_handles_fragmented_file() {
    let disk = MemDisk::new_mib(4);
    let mut vol = Ext4Volume::format(disk, "FRAG").unwrap();

    let fb0 = vol.free_blocks();
    let fi0 = vol.free_inodes();

    let a_ino = vol.create_file("/frag_a.bin").unwrap();
    let b_ino = vol.create_file("/frag_b.bin").unwrap();

    // Interleave 1-block writes between two files so `frag_a.bin` gets 12 disjoint
    // non-contiguous physical blocks, forcing automatic promotion from depth-0 -> depth-1!
    let mut expected_a = Vec::new();
    let mut expected_b = Vec::new();
    for blk_idx in 0u32..12 {
        let chunk_a = vec![(0x10 + blk_idx) as u8; 4096];
        let chunk_b = vec![(0xA0 + blk_idx) as u8; 4096];
        vol.write_at(a_ino, (blk_idx as u64) * 4096, &chunk_a).unwrap();
        vol.write_at(b_ino, (blk_idx as u64) * 4096, &chunk_b).unwrap();
        expected_a.extend_from_slice(&chunk_a);
        expected_b.extend_from_slice(&chunk_b);
    }

    // Confirm inode `frag_a.bin` promoted to depth-1 extent tree.
    let a_inode = vol.read_inode(a_ino).unwrap();
    let hdr = ExtentHeader::from_bytes(&a_inode.block).unwrap();
    assert_eq!(hdr.depth, 1);
    assert_eq!(hdr.entries, 1);

    // Remount and verify full fragmented read fidelity.
    let disk = vol.into_inner();
    let mut vol2 = Ext4Volume::mount(disk).unwrap();
    assert_eq!(vol2.read_file("/frag_a.bin").unwrap(), expected_a);
    assert_eq!(vol2.read_file("/frag_b.bin").unwrap(), expected_b);

    // Unlinking both must reclaim all data blocks AND both depth-1 extent leaf blocks!
    vol2.unlink("/frag_a.bin").unwrap();
    vol2.unlink("/frag_b.bin").unwrap();
    assert_eq!(vol2.free_blocks(), fb0);
    assert_eq!(vol2.free_inodes(), fi0);
}

#[test]
fn classic_indirect_block_read_fallback() {
    let disk = MemDisk::new_mib(4);
    let mut vol = Ext4Volume::format(disk, "CLASSIC").unwrap();

    // Manually craft a classic ext2/3 inode (without EXT4_EXTENTS_FL) using 12 direct
    // blocks + 1 single-indirect block pointing to block 12.
    let ino = vol.create_file("/legacy.bin").unwrap();
    let mut inode = vol.read_inode(ino).unwrap();
    inode.flags = 0; // Disable EXT4_EXTENTS_FL to exercise classic fallback.
    inode.block.fill(0);

    let mut expected = Vec::new();
    for i in 0..12usize {
        let pblk = vol.alloc_block(None).unwrap();
        let block_data = vec![(0x30 + i) as u8; 4096];
        vol.write_block(pblk, &block_data).unwrap();
        write_le32(&mut inode.block, i * 4, pblk as u32);
        expected.extend_from_slice(&block_data);
    }

    // Single indirect block for logical block 12 and 13.
    let ind_pblk = vol.alloc_block(None).unwrap();
    let mut ind_buf = vec![0u8; 4096];
    for j in 0..2usize {
        let pblk = vol.alloc_block(None).unwrap();
        let block_data = vec![(0x70 + j) as u8; 4096];
        vol.write_block(pblk, &block_data).unwrap();
        write_le32(&mut ind_buf, j * 4, pblk as u32);
        expected.extend_from_slice(&block_data);
    }
    vol.write_block(ind_pblk, &ind_buf).unwrap();
    write_le32(&mut inode.block, 12 * 4, ind_pblk as u32);

    inode.set_size((14 * 4096) as u64);
    inode.blocks_lo = 15 * 8;
    vol.write_inode(ino, &inode).unwrap();

    let read_back = vol.read_file("/legacy.bin").unwrap();
    assert_eq!(read_back, expected);
}

#[test]
fn open_or_format_1mib_and_multiblock_dir_growth() {
    let disk = MemDisk::new_mib(1);
    let mut vol = Ext4Volume::open_or_format(disk, "TINY1M").unwrap();
    assert_eq!(vol.label(), "TINY1M");
    assert_eq!(vol.total_blocks(), 256);

    // Create a directory and insert enough entries (each ~28B) to span > 1 directory block.
    // We only have ~54 inodes on 1 MiB, so test multi-block dir on 4 MiB below.
    vol.write_file("/hello.txt", b"small disk").unwrap();
    assert_eq!(vol.read_file("/hello.txt").unwrap(), b"small disk");

    let disk4 = MemDisk::new_mib(4);
    let mut vol4 = Ext4Volume::format(disk4, "BIGDIR").unwrap();
    vol4.mkdir("/many").unwrap();
    let fb0 = vol4.free_blocks();
    let fi0 = vol4.free_inodes();

    // 180 entries with 24-byte names (~32 bytes each -> ~5760 bytes > 4096B => 2 dir blocks).
    for i in 0..180 {
        let p = ::alloc::format!("/many/long_entry_name_{i:04}.txt");
        vol4.create_file(&p).unwrap();
    }
    assert_eq!(vol4.stat("/many").unwrap().size, 8192);
    let entries = vol4.list_dir("/many").unwrap();
    assert_eq!(entries.len(), 182); // 180 files + "." + ".."

    for i in 0..180 {
        let p = ::alloc::format!("/many/long_entry_name_{i:04}.txt");
        vol4.unlink(&p).unwrap();
    }
    assert_eq!(vol4.list_dir("/many").unwrap().len(), 2);
    vol4.unlink("/many").unwrap();
    // Removing `/many` reclaims BOTH directory data blocks + its inode!
    assert_eq!(vol4.free_blocks(), fb0 + 1); // +1 for `/many`'s original block before fb0
    assert_eq!(vol4.free_inodes(), fi0 + 1);
}

#[test]
fn sync_and_unmount_marks_valid_fs_and_flushes() {
    let disk = MemDisk::new_mib(4);
    let mut vol = Ext4Volume::format(disk, "UNMOUNT").unwrap();
    vol.write_file("/hello.txt", b"clean unmount").unwrap();

    // Simulate a dirty superblock state prior to clean unmount.
    vol.sb.state = 0;
    let flushes_before = vol.blk.flush_count;

    vol.sync_and_unmount().expect("sync_and_unmount succeeded");
    assert_eq!(vol.sb.state, EXT4_VALID_FS);
    assert_eq!(vol.blk.flush_count, flushes_before + 1);

    let disk = vol.into_inner();
    // Superblock s_state sits at byte offset 1024 + 58.
    assert_eq!(read_le16(&disk.data, 1024 + 58), EXT4_VALID_FS);

    let mut remounted = Ext4Volume::mount(disk).expect("remount after clean unmount");
    assert_eq!(remounted.read_file("/hello.txt").unwrap(), b"clean unmount");
}
