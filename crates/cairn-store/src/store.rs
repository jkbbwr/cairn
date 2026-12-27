//! CairnStore transactional Copy-on-Write Object / Tag / Snapshot storage engine.

use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use cairn_abi::errno;
use cairn_fs::{BlockDevice, SECTOR_SIZE};

use crate::crc32c::crc32c;
use crate::envelope::{Dek, NONCE_LEN, decrypt_object_payload, encrypt_object_payload};
use crate::format::{
    BLOCK_SIZE, BlockBitmap, Extent, FIRST_DATA_BLOCK, FORMAT_VERSION, MIN_VOLUME_BLOCKS,
    ObjectRecord, SECTORS_PER_BLOCK, SUPERBLOCK_MAGIC, SnapshotEntry, Superblock, decode_catalog,
    decode_snapshot_table, encode_catalog, encode_snapshot_table,
};

/// Monotonic unique object identifier within a `CairnStore` volume.
pub type ObjId = u64;

/// A `key:val` metadata tag attached to an object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Tag {
    pub key: String,
    pub val: String,
}

impl Tag {
    /// Creates a new tag from key and value strings.
    pub fn new(key: impl Into<String>, val: impl Into<String>) -> Self {
        Self {
            key: key.into(),
            val: val.into(),
        }
    }

    /// Parses a shell-friendly tag token:
    /// - `"#config"` -> `Tag { key: "tag", val: "config" }`
    /// - `"app:httpd"` or `"app=httpd"` -> `Tag { key: "app", val: "httpd" }`
    /// - `"foo"` -> `Tag { key: "tag", val: "foo" }`
    pub fn parse(token: &str) -> Self {
        if let Some(rest) = token.strip_prefix('#') {
            return Self {
                key: String::from("tag"),
                val: String::from(rest),
            };
        }

        let sep_idx = token.find([':', '=']);
        if let Some(idx) = sep_idx
            && idx > 0
        {
            return Self {
                key: String::from(&token[..idx]),
                val: String::from(&token[idx + 1..]),
            };
        }

        Self {
            key: String::from("tag"),
            val: String::from(token),
        }
    }
}

/// Public immutable metadata snapshot of a stored object.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObjMeta {
    pub id: ObjId,
    pub generation: u64,
    pub size: u64,
    pub sealed: bool,
    pub tags: Vec<Tag>,
}

impl ObjMeta {
    /// Returns the value of the `"name"` tag if present.
    pub fn name(&self) -> Option<&str> {
        self.tags
            .iter()
            .find(|t| t.key == "name")
            .map(|t| t.val.as_str())
    }

    /// Returns `true` if this object carries the exact `(key, val)` tag.
    pub fn has_tag(&self, key: &str, val: &str) -> bool {
        self.tags.iter().any(|t| t.key == key && t.val == val)
    }
}

/// Summary metadata for a named point-in-time CoW snapshot.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SnapshotInfo {
    pub name: String,
    pub txg: u64,
    pub object_count: usize,
}

/// Live storage utilization and integrity telemetry for a `CairnStore` volume.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StoreStats {
    pub txg: u64,
    pub total_blocks: u64,
    pub used_blocks: u64,
    pub object_count: usize,
    pub snapshot_count: usize,
    pub checksum_reads: u64,
}

/// Native, pathless, Copy-on-Write Object / Tag / Snapshot storage engine over any [`BlockDevice`].
pub struct CairnStore<B: BlockDevice> {
    blk: B,
    sb: Superblock,
    objects: Vec<ObjectRecord>,
    snapshots: Vec<SnapshotEntry>,
    /// Blocks permanently pinned by immutable snapshots (both snapshot catalog blocks and their
    /// referenced data extents). Never overwritten during CoW allocation.
    snapshot_pins: BlockBitmap,
    checksum_reads: u64,
}

impl<B: BlockDevice> CairnStore<B> {
    /// Formats a block device with a fresh empty CairnStore volume and commits `txg = 1`.
    pub fn format(mut blk: B) -> Result<Self, i64> {
        let total_blocks = blk.sector_count() / SECTORS_PER_BLOCK;
        if total_blocks < MIN_VOLUME_BLOCKS {
            return Err(errno::ERR_INVAL);
        }

        let (meta_bytes, meta_crc32c) = encode_catalog(&[])?;
        let meta_block_count = (meta_bytes.len() / BLOCK_SIZE) as u32;
        let meta_root_block = FIRST_DATA_BLOCK;

        let (snap_bytes, snap_crc32c) = encode_snapshot_table(&[])?;
        let snap_block_count = (snap_bytes.len() / BLOCK_SIZE) as u32;
        let snap_root_block = meta_root_block + meta_block_count as u64;
        let alloc_cursor = snap_root_block + snap_block_count as u64;
        if alloc_cursor >= total_blocks {
            return Err(errno::ERR_INVAL);
        }

        write_blocks(&mut blk, meta_root_block, &meta_bytes)?;
        write_blocks(&mut blk, snap_root_block, &snap_bytes)?;

        // Clear alternate superblock slot 0 so no stale superblock from a previous volume survives.
        let zero_block = [0u8; BLOCK_SIZE];
        write_block(&mut blk, 0, &zero_block)?;
        blk.flush()?;

        let mut sb = Superblock {
            magic: SUPERBLOCK_MAGIC,
            version: FORMAT_VERSION,
            flags: 0,
            txg: 1,
            total_blocks,
            alloc_cursor,
            meta_root_block,
            meta_block_count,
            snap_root_block,
            snap_block_count,
            next_obj_id: 1,
            meta_crc32c,
            snap_crc32c,
            header_crc32c: 0,
        };
        let sb_block = sb.encode();
        write_block(&mut blk, sb.txg % 2, &sb_block)?;
        blk.flush()?;

        Ok(Self {
            blk,
            sb,
            objects: Vec::new(),
            snapshots: Vec::new(),
            snapshot_pins: BlockBitmap::new(total_blocks),
            checksum_reads: 0,
        })
    }

    /// Mounts an existing CairnStore volume, performing dual-superblock crash recovery and
    /// verifying CRC32C checksums on the superblock, catalog, and snapshot table.
    pub fn mount(blk: B) -> Result<Self, i64> {
        Self::mount_inner(blk).map_err(|(_blk, err)| err)
    }

    /// Mounts an existing CairnStore volume if valid; otherwise formats the block device cleanly.
    pub fn open_or_format(blk: B) -> Result<Self, i64> {
        match Self::mount_inner(blk) {
            Ok(store) => Ok(store),
            Err((blk, _)) => Self::format(blk),
        }
    }

    fn mount_inner(mut blk: B) -> Result<Self, (B, i64)> {
        let device_blocks = blk.sector_count() / SECTORS_PER_BLOCK;
        if device_blocks < MIN_VOLUME_BLOCKS {
            return Err((blk, errno::ERR_INVAL));
        }

        let mut raw0 = [0u8; BLOCK_SIZE];
        let mut raw1 = [0u8; BLOCK_SIZE];
        let sb0 = read_block(&mut blk, 0, &mut raw0)
            .and_then(|()| Superblock::decode(&raw0, 0, device_blocks))
            .ok();
        let sb1 = read_block(&mut blk, 1, &mut raw1)
            .and_then(|()| Superblock::decode(&raw1, 1, device_blocks))
            .ok();

        // Try highest valid txg first, falling back to the older superblock if its metadata was torn.
        let mut candidates = Vec::with_capacity(2);
        if let Some(s) = sb0 {
            candidates.push(s);
        }
        if let Some(s) = sb1 {
            candidates.push(s);
        }
        candidates.sort_by_key(|a| core::cmp::Reverse(a.txg));

        if candidates.is_empty() {
            return Err((blk, errno::ERR_INVAL));
        }

        let mut last_err = errno::ERR_INVAL;
        for sb in candidates {
            match load_store_state(&mut blk, sb) {
                Ok((objects, snapshots, snapshot_pins, checksum_reads)) => {
                    return Ok(Self {
                        blk,
                        sb,
                        objects,
                        snapshots,
                        snapshot_pins,
                        checksum_reads,
                    });
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }

        Err((blk, last_err))
    }

    /// Consumes the store and returns the underlying block device.
    pub fn into_inner(self) -> B {
        self.blk
    }

    /// Returns a shared reference to the underlying block device.
    pub fn block_device(&self) -> &B {
        &self.blk
    }

    /// Creates an ergonomic mutable handle scoped to object `id`.
    pub fn handle(&mut self, id: ObjId) -> ObjectHandle<'_, B> {
        ObjectHandle { store: self, id }
    }

    // -------------------------------------------------------------------------
    // Ergonomic CRUD & Tag Queries
    // -------------------------------------------------------------------------

    /// Always creates a brand-new object with `tags` and `data`, committing atomically via CoW.
    pub fn create(&mut self, tags: &[(&str, &str)], data: &[u8]) -> Result<ObjId, i64> {
        let tag_vec = collect_dedup_tags(tags)?;
        let mut tx_used = self.build_pinned_bitmap();
        let mut cursor = self.sb.alloc_cursor;

        let extents = self.write_cow_data(data, &mut tx_used, &mut cursor)?;
        let id = self.sb.next_obj_id;
        let next_obj_id = id.checked_add(1).ok_or(errno::ERR_OVERFLOW)?;

        let mut new_objects = self.objects.clone();
        new_objects.push(ObjectRecord {
            meta: ObjMeta {
                id,
                generation: 1,
                size: data.len() as u64,
                sealed: false,
                tags: tag_vec,
            },
            extents,
        });

        self.commit_catalog(new_objects, next_obj_id, &mut tx_used, &mut cursor)?;
        Ok(id)
    }

    /// Writes an object identified by `tags`.
    ///
    /// If `tags` contains a `("name", name)` entry and an object with that name already exists,
    /// atomically updates that object's data and merges any additional tags; otherwise creates a
    /// fresh object.
    pub fn put(&mut self, tags: &[(&str, &str)], data: &[u8]) -> Result<ObjId, i64> {
        if let Some((_, name)) = tags.iter().find(|(k, _)| *k == "name")
            && let Some(existing_id) = self.find_by_name(name).map(|m| m.id)
        {
            return self.update_existing_with_tags(existing_id, tags, data);
        }
        self.create(tags, data)
    }

    /// Atomically updates an existing object named `name` (merging `extra_tags`) or creates a new
    /// object tagged `name:<name>` + `extra_tags`.
    pub fn put_named(
        &mut self,
        name: &str,
        extra_tags: &[(&str, &str)],
        data: &[u8],
    ) -> Result<ObjId, i64> {
        if name.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        if let Some(existing_id) = self.find_by_name(name).map(|m| m.id) {
            return self.update_existing_with_tags(existing_id, extra_tags, data);
        }

        let mut all_tags = Vec::with_capacity(extra_tags.len() + 1);
        all_tags.push(("name", name));
        for &(k, v) in extra_tags {
            if k != "name" {
                all_tags.push((k, v));
            }
        }
        self.create(&all_tags, data)
    }

    /// Atomically encrypts `plaintext` with `dek` (binding `(obj_id, generation)` in AES-256-GCM
    /// AAD) and stores it under `name` + `extra_tags`.
    pub fn put_named_encrypted(
        &mut self,
        name: &str,
        extra_tags: &[(&str, &str)],
        dek: &Dek,
        nonce: &[u8; NONCE_LEN],
        plaintext: &[u8],
    ) -> Result<ObjId, i64> {
        if name.is_empty() {
            return Err(errno::ERR_INVAL);
        }
        let (target_id, target_gen) = if let Some(existing) = self.find_by_name(name) {
            if existing.sealed {
                return Err(errno::ERR_PERM);
            }
            let next_gen = existing
                .generation
                .checked_add(1)
                .ok_or(errno::ERR_OVERFLOW)?;
            (existing.id, next_gen)
        } else {
            (self.sb.next_obj_id, 1)
        };

        let ciphertext = encrypt_object_payload(dek, target_id, target_gen, nonce, plaintext);
        self.put_named(name, extra_tags, &ciphertext)
    }

    /// Reads object `id`, verifies its CRC32C extents, and decrypts/authenticates its payload
    /// under `dek` using the object's stored `(id, generation)` as AES-256-GCM AAD.
    pub fn read_encrypted(&mut self, dek: &Dek, id: ObjId) -> Result<Vec<u8>, i64> {
        let generation = self.meta(id)?.generation;
        let ciphertext = self.read_all(id)?;
        decrypt_object_payload(dek, id, generation, &ciphertext)
    }

    /// Returns the ID of an existing object matching all `tags` (when non-empty), or creates a
    /// new empty object with `tags`.
    pub fn open_or_create(&mut self, tags: &[(&str, &str)]) -> Result<ObjId, i64> {
        if !tags.is_empty()
            && let Some(found) = self
                .objects
                .iter()
                .find(|obj| tags.iter().all(|&(k, v)| obj.meta.has_tag(k, v)))
        {
            return Ok(found.meta.id);
        }
        self.create(tags, &[])
    }

    /// Finds an object by its `"name"` tag.
    pub fn find_by_name(&self, name: &str) -> Option<&ObjMeta> {
        self.objects
            .iter()
            .find(|o| o.meta.name() == Some(name))
            .map(|o| &o.meta)
    }

    /// Returns immutable metadata for object `id`.
    pub fn meta(&self, id: ObjId) -> Result<&ObjMeta, i64> {
        self.objects
            .iter()
            .find(|o| o.meta.id == id)
            .map(|o| &o.meta)
            .ok_or(errno::ERR_INVAL)
    }

    /// Returns all objects matching every `(key, val)` filter. An empty filter returns all objects.
    pub fn query(&self, filters: &[(&str, &str)]) -> Vec<ObjMeta> {
        self.objects
            .iter()
            .filter(|obj| filters.iter().all(|&(k, v)| obj.meta.has_tag(k, v)))
            .map(|obj| obj.meta.clone())
            .collect()
    }

    /// Reads the entire contents of object `id`, verifying CRC32C checksums on every extent.
    pub fn read_all(&mut self, id: ObjId) -> Result<Vec<u8>, i64> {
        let (size, extents) = {
            let rec = self.find_record(id)?;
            (rec.meta.size as usize, rec.extents.clone())
        };

        let mut out = Vec::with_capacity(size);
        for ext in &extents {
            let ext_buf = self.read_and_verify_extent(ext)?;
            out.extend_from_slice(&ext_buf[..ext.byte_len as usize]);
        }
        Ok(out)
    }

    /// Reads object `id` as UTF-8 text, verifying CRC32C checksums on every extent.
    pub fn read_to_string(&mut self, id: ObjId) -> Result<String, i64> {
        let bytes = self.read_all(id)?;
        String::from_utf8(bytes).map_err(|_| errno::ERR_INVAL)
    }

    /// Reads up to `dst.len()` bytes from object `id` starting at `offset`, verifying CRC32C on
    /// every touched extent.
    pub fn read_at(&mut self, id: ObjId, offset: u64, dst: &mut [u8]) -> Result<usize, i64> {
        let (size, extents) = {
            let rec = self.find_record(id)?;
            (rec.meta.size, rec.extents.clone())
        };

        if dst.is_empty() || offset >= size {
            return Ok(0);
        }

        let want_end = offset.saturating_add(dst.len() as u64).min(size);
        let mut copied = 0usize;
        let mut ext_start_off = 0u64;

        for ext in &extents {
            let ext_len = ext.byte_len as u64;
            let ext_end_off = ext_start_off + ext_len;

            if ext_end_off > offset && ext_start_off < want_end {
                let ext_buf = self.read_and_verify_extent(ext)?;
                let copy_start = offset.max(ext_start_off);
                let copy_end = want_end.min(ext_end_off);
                let src_off = (copy_start - ext_start_off) as usize;
                let count = (copy_end - copy_start) as usize;
                let dst_off = (copy_start - offset) as usize;
                dst[dst_off..dst_off + count].copy_from_slice(&ext_buf[src_off..src_off + count]);
                copied += count;
            }

            ext_start_off = ext_end_off;
            if ext_start_off >= want_end {
                break;
            }
        }

        Ok(copied)
    }

    /// Atomically replaces the entire payload of object `id` with fresh CoW blocks.
    /// Rejects sealed objects with `errno::ERR_PERM`.
    pub fn write_all(&mut self, id: ObjId, data: &[u8]) -> Result<(), i64> {
        let idx = self.find_record_index(id)?;
        if self.objects[idx].meta.sealed {
            return Err(errno::ERR_PERM);
        }

        let mut tx_used = self.build_pinned_bitmap();
        let mut cursor = self.sb.alloc_cursor;
        let extents = self.write_cow_data(data, &mut tx_used, &mut cursor)?;

        let mut new_objects = self.objects.clone();
        let obj = &mut new_objects[idx];
        obj.extents = extents;
        obj.meta.size = data.len() as u64;
        obj.meta.generation = obj
            .meta
            .generation
            .checked_add(1)
            .ok_or(errno::ERR_OVERFLOW)?;

        self.commit_catalog(new_objects, self.sb.next_obj_id, &mut tx_used, &mut cursor)
    }

    /// Atomically overwrites bytes starting at `offset` (zero-filling any gap past EOF) via CoW.
    /// Rejects sealed objects with `errno::ERR_PERM`.
    pub fn write_at(&mut self, id: ObjId, offset: u64, src: &[u8]) -> Result<(), i64> {
        let idx = self.find_record_index(id)?;
        if self.objects[idx].meta.sealed {
            return Err(errno::ERR_PERM);
        }

        let end = offset
            .checked_add(src.len() as u64)
            .ok_or(errno::ERR_OVERFLOW)?;
        let end_usize = usize::try_from(end).map_err(|_| errno::ERR_OVERFLOW)?;
        let off_usize = usize::try_from(offset).map_err(|_| errno::ERR_OVERFLOW)?;

        let mut buf = self.read_all(id)?;
        if end_usize > buf.len() {
            buf.resize(end_usize, 0);
        }
        buf[off_usize..end_usize].copy_from_slice(src);
        self.write_all(id, &buf)
    }

    /// Atomically appends `data` to object `id` using CoW blocks.
    ///
    /// Preserves all earlier block-aligned extents without copying them, while coalescing
    /// a partial trailing extent via CoW so repeated small appends do not waste blocks.
    /// Rejects sealed objects with `errno::ERR_PERM`.
    pub fn append(&mut self, id: ObjId, data: &[u8]) -> Result<(), i64> {
        let idx = self.find_record_index(id)?;
        if self.objects[idx].meta.sealed {
            return Err(errno::ERR_PERM);
        }
        if data.is_empty() {
            return Ok(());
        }

        let existing_extents = self.objects[idx].extents.clone();
        let new_size = self.objects[idx]
            .meta
            .size
            .checked_add(data.len() as u64)
            .ok_or(errno::ERR_OVERFLOW)?;

        let mut tx_used = self.build_pinned_bitmap();
        let mut cursor = self.sb.alloc_cursor;

        // If the final extent ends mid-block, coalesce it with `data` into fresh CoW extent(s).
        let mut updated_extents = existing_extents;
        let payload_to_write: Vec<u8> = match updated_extents.last() {
            Some(last) if !(last.byte_len as usize).is_multiple_of(BLOCK_SIZE) => {
                let last_ext = updated_extents.pop().unwrap();
                let mut combined = self.read_and_verify_extent(&last_ext)?;
                combined.truncate(last_ext.byte_len as usize);
                combined.extend_from_slice(data);
                combined
            }
            _ => data.to_vec(),
        };

        let appended = self.write_cow_data(&payload_to_write, &mut tx_used, &mut cursor)?;
        updated_extents.extend(appended);

        let mut new_objects = self.objects.clone();
        let obj = &mut new_objects[idx];
        obj.extents = updated_extents;
        obj.meta.size = new_size;
        obj.meta.generation = obj
            .meta
            .generation
            .checked_add(1)
            .ok_or(errno::ERR_OVERFLOW)?;

        self.commit_catalog(new_objects, self.sb.next_obj_id, &mut tx_used, &mut cursor)
    }

    /// Transactional read-modify-write: reads `id`, invokes `f(&mut bytes)`, and commits
    /// atomically only if `f` returns `Ok(())`. If `f` returns `Err(e)`, disk state is untouched.
    pub fn update<F>(&mut self, id: ObjId, f: F) -> Result<(), i64>
    where
        F: FnOnce(&mut Vec<u8>) -> Result<(), i64>,
    {
        let idx = self.find_record_index(id)?;
        if self.objects[idx].meta.sealed {
            return Err(errno::ERR_PERM);
        }

        let mut buf = self.read_all(id)?;
        f(&mut buf)?;
        self.write_all(id, &buf)
    }

    /// Attaches tag `(key, val)` to object `id` (idempotent if already present).
    /// Rejects sealed objects with `errno::ERR_PERM`.
    pub fn add_tag(&mut self, id: ObjId, key: &str, val: &str) -> Result<(), i64> {
        validate_tag_kv(key, val)?;
        let idx = self.find_record_index(id)?;
        if self.objects[idx].meta.sealed {
            return Err(errno::ERR_PERM);
        }
        if self.objects[idx].meta.has_tag(key, val) {
            return Ok(());
        }

        let mut tx_used = self.build_pinned_bitmap();
        let mut cursor = self.sb.alloc_cursor;

        let mut new_objects = self.objects.clone();
        let obj = &mut new_objects[idx];
        obj.meta.tags.push(Tag::new(key, val));
        obj.meta.generation = obj
            .meta
            .generation
            .checked_add(1)
            .ok_or(errno::ERR_OVERFLOW)?;

        self.commit_catalog(new_objects, self.sb.next_obj_id, &mut tx_used, &mut cursor)
    }

    /// Removes tag `(key, val)` from object `id` (idempotent if absent).
    /// Rejects sealed objects with `errno::ERR_PERM`.
    pub fn remove_tag(&mut self, id: ObjId, key: &str, val: &str) -> Result<(), i64> {
        let idx = self.find_record_index(id)?;
        if self.objects[idx].meta.sealed {
            return Err(errno::ERR_PERM);
        }
        if !self.objects[idx].meta.has_tag(key, val) {
            return Ok(());
        }

        let mut tx_used = self.build_pinned_bitmap();
        let mut cursor = self.sb.alloc_cursor;

        let mut new_objects = self.objects.clone();
        let obj = &mut new_objects[idx];
        obj.meta.tags.retain(|t| !(t.key == key && t.val == val));
        obj.meta.generation = obj
            .meta
            .generation
            .checked_add(1)
            .ok_or(errno::ERR_OVERFLOW)?;

        self.commit_catalog(new_objects, self.sb.next_obj_id, &mut tx_used, &mut cursor)
    }

    /// Permanently freezes object `id` as immutable (forbids writes, tag mutations, and deletion).
    pub fn seal(&mut self, id: ObjId) -> Result<(), i64> {
        let idx = self.find_record_index(id)?;
        if self.objects[idx].meta.sealed {
            return Ok(());
        }

        let mut tx_used = self.build_pinned_bitmap();
        let mut cursor = self.sb.alloc_cursor;

        let mut new_objects = self.objects.clone();
        let obj = &mut new_objects[idx];
        obj.meta.sealed = true;
        obj.meta.generation = obj
            .meta
            .generation
            .checked_add(1)
            .ok_or(errno::ERR_OVERFLOW)?;

        self.commit_catalog(new_objects, self.sb.next_obj_id, &mut tx_used, &mut cursor)
    }

    /// Unseals a previously sealed object `id` (privileged Admin / System operation).
    ///
    /// Bumps `meta.generation` and commits via the CoW catalog ring so any existing
    /// snapshots preserve the older sealed state while the live object becomes mutable
    /// and deletable again. Callers serving zero-copy `MAP_SEALED` mappings MUST revoke
    /// cached read-only `MemoryObject` capabilities for `id` before calling `unseal`.
    pub fn unseal(&mut self, id: ObjId) -> Result<(), i64> {
        let idx = self.find_record_index(id)?;
        if !self.objects[idx].meta.sealed {
            return Ok(());
        }

        let mut tx_used = self.build_pinned_bitmap();
        let mut cursor = self.sb.alloc_cursor;

        let mut new_objects = self.objects.clone();
        let obj = &mut new_objects[idx];
        obj.meta.sealed = false;
        obj.meta.generation = obj
            .meta
            .generation
            .checked_add(1)
            .ok_or(errno::ERR_OVERFLOW)?;

        self.commit_catalog(new_objects, self.sb.next_obj_id, &mut tx_used, &mut cursor)
    }

    /// Deletes object `id` from the live catalog. Rejects sealed objects with `errno::ERR_PERM`.
    ///
    /// Freed blocks become reclaimable on subsequent transactions unless pinned by a snapshot.
    pub fn delete(&mut self, id: ObjId) -> Result<(), i64> {
        let idx = self.find_record_index(id)?;
        if self.objects[idx].meta.sealed {
            return Err(errno::ERR_PERM);
        }

        let mut tx_used = self.build_pinned_bitmap();
        let mut cursor = self.sb.alloc_cursor;

        let mut new_objects = self.objects.clone();
        new_objects.remove(idx);

        self.commit_catalog(new_objects, self.sb.next_obj_id, &mut tx_used, &mut cursor)
    }

    // -------------------------------------------------------------------------
    // O(1) CoW Snapshots & Rollback
    // -------------------------------------------------------------------------

    /// Takes an O(1) Copy-on-Write snapshot of the entire volume without copying any data or
    /// catalog blocks. Returns the committed snapshot transaction generation (`txg`).
    pub fn snapshot(&mut self, name: &str) -> Result<u64, i64> {
        if name.is_empty() || name.len() > u16::MAX as usize {
            return Err(errno::ERR_INVAL);
        }
        if self.snapshots.iter().any(|s| s.name == name) {
            return Err(errno::ERR_DUP_SLOT);
        }

        let new_txg = self.sb.txg.checked_add(1).ok_or(errno::ERR_OVERFLOW)?;
        let object_count = u32::try_from(self.objects.len()).map_err(|_| errno::ERR_OVERFLOW)?;

        let entry = SnapshotEntry {
            name: String::from(name),
            txg: new_txg,
            meta_root_block: self.sb.meta_root_block,
            meta_block_count: self.sb.meta_block_count,
            meta_crc32c: self.sb.meta_crc32c,
            next_obj_id: self.sb.next_obj_id,
            object_count,
        };

        let mut new_snapshots = self.snapshots.clone();
        new_snapshots.push(entry);

        let (snap_bytes, snap_crc32c) = encode_snapshot_table(&new_snapshots)?;
        let snap_block_count = (snap_bytes.len() / BLOCK_SIZE) as u32;

        let mut tx_used = self.build_pinned_bitmap();
        let mut cursor = self.sb.alloc_cursor;
        let snap_root_block = alloc_contiguous(
            &mut tx_used,
            &mut cursor,
            self.sb.total_blocks,
            snap_block_count as u64,
        )?;

        write_blocks(&mut self.blk, snap_root_block, &snap_bytes)?;
        self.blk.flush()?;

        let mut new_sb = self.sb;
        new_sb.txg = new_txg;
        new_sb.alloc_cursor = cursor;
        new_sb.snap_root_block = snap_root_block;
        new_sb.snap_block_count = snap_block_count;
        new_sb.snap_crc32c = snap_crc32c;

        let sb_block = new_sb.encode();
        write_block(&mut self.blk, new_sb.txg % 2, &sb_block)?;
        self.blk.flush()?;

        // Permanently pin this snapshot's catalog blocks and all live objects' data extents.
        self.snapshot_pins
            .set_range(self.sb.meta_root_block, self.sb.meta_block_count as u64);
        for obj in &self.objects {
            for ext in &obj.extents {
                self.snapshot_pins
                    .set_range(ext.start_block, ext.block_count as u64);
            }
        }

        self.sb = new_sb;
        self.snapshots = new_snapshots;
        Ok(new_txg)
    }

    /// Lists all named snapshots recorded in the volume.
    pub fn list_snapshots(&self) -> Vec<SnapshotInfo> {
        self.snapshots
            .iter()
            .map(|s| SnapshotInfo {
                name: s.name.clone(),
                txg: s.txg,
                object_count: s.object_count as usize,
            })
            .collect()
    }

    /// Rolls the volume back to snapshot `name` in O(1) by switching the superblock's catalog
    /// root back to the snapshot's immutable `meta_root_block` and committing atomically.
    pub fn rollback(&mut self, name: &str) -> Result<(), i64> {
        let snap = self
            .snapshots
            .iter()
            .find(|s| s.name == name)
            .cloned()
            .ok_or(errno::ERR_INVAL)?;

        let raw_meta = read_blocks(&mut self.blk, snap.meta_root_block, snap.meta_block_count)?;
        let restored_objects =
            decode_catalog(&raw_meta, snap.meta_crc32c, self.sb.total_blocks)?;
        self.checksum_reads = self.checksum_reads.saturating_add(1);

        let new_txg = self.sb.txg.checked_add(1).ok_or(errno::ERR_OVERFLOW)?;
        let mut new_sb = self.sb;
        new_sb.txg = new_txg;
        new_sb.meta_root_block = snap.meta_root_block;
        new_sb.meta_block_count = snap.meta_block_count;
        new_sb.meta_crc32c = snap.meta_crc32c;
        new_sb.next_obj_id = snap.next_obj_id;

        let sb_block = new_sb.encode();
        write_block(&mut self.blk, new_sb.txg % 2, &sb_block)?;
        self.blk.flush()?;

        self.sb = new_sb;
        self.objects = restored_objects;
        Ok(())
    }

    /// Removes snapshot `name`, executes mark-and-sweep garbage collection across all
    /// remaining live objects and snapshots, frees every unreferenced block back to the
    /// allocation bitmap, persists the updated catalog and snapshot table atomically, and
    /// returns the count of reclaimed 4 KiB blocks.
    pub fn delete_snapshot(&mut self, name: &str) -> Result<usize, i64> {
        let Some(snap_idx) = self.snapshots.iter().position(|s| s.name == name) else {
            return Err(errno::ERR_INVAL);
        };

        let before_used = self.build_pinned_bitmap().count_ones();

        let mut new_snapshots = self.snapshots.clone();
        new_snapshots.remove(snap_idx);

        // Mark phase: rebuild the snapshot-pin bitmap exclusively from remaining snapshots
        // (each remaining snapshot's catalog blocks plus all extents of its objects).
        let mut new_snapshot_pins = BlockBitmap::new(self.sb.total_blocks);
        let mut mark_reads = 0u64;
        for snap in &new_snapshots {
            new_snapshot_pins.set_range(snap.meta_root_block, snap.meta_block_count as u64);
            let snap_meta_raw =
                read_blocks(&mut self.blk, snap.meta_root_block, snap.meta_block_count)?;
            let snap_objects =
                decode_catalog(&snap_meta_raw, snap.meta_crc32c, self.sb.total_blocks)?;
            mark_reads = mark_reads.saturating_add(1);
            for obj in &snap_objects {
                for ext in &obj.extents {
                    new_snapshot_pins.set_range(ext.start_block, ext.block_count as u64);
                }
            }
        }

        // Persist updated live catalog and updated snapshot table to fresh CoW blocks so
        // crash recovery remains atomic against the previous superblock until commit completes.
        let (meta_bytes, meta_crc32c) = encode_catalog(&self.objects)?;
        let meta_block_count = (meta_bytes.len() / BLOCK_SIZE) as u32;
        let (snap_bytes, snap_crc32c) = encode_snapshot_table(&new_snapshots)?;
        let snap_block_count = (snap_bytes.len() / BLOCK_SIZE) as u32;

        let mut tx_used = self.build_pinned_bitmap();
        let mut cursor = self.sb.alloc_cursor;

        // Allocate fresh metadata blocks; if the disk is nearly full because the deleted
        // snapshot pinned almost all blocks, fall back to allocating outside the post-GC
        // live+remaining-snapshot pin set (still protecting active superblock metadata).
        let meta_root_block = match alloc_contiguous(
            &mut tx_used,
            &mut cursor,
            self.sb.total_blocks,
            meta_block_count as u64,
        ) {
            Ok(blk) => blk,
            Err(errno::ERR_NOMEM) => {
                tx_used = self.build_bitmap_with_pins(&new_snapshot_pins);
                alloc_contiguous(
                    &mut tx_used,
                    &mut cursor,
                    self.sb.total_blocks,
                    meta_block_count as u64,
                )?
            }
            Err(e) => return Err(e),
        };
        let snap_root_block = match alloc_contiguous(
            &mut tx_used,
            &mut cursor,
            self.sb.total_blocks,
            snap_block_count as u64,
        ) {
            Ok(blk) => blk,
            Err(errno::ERR_NOMEM) => {
                tx_used = self.build_bitmap_with_pins(&new_snapshot_pins);
                tx_used.set_range(meta_root_block, meta_block_count as u64);
                alloc_contiguous(
                    &mut tx_used,
                    &mut cursor,
                    self.sb.total_blocks,
                    snap_block_count as u64,
                )?
            }
            Err(e) => return Err(e),
        };

        write_blocks(&mut self.blk, meta_root_block, &meta_bytes)?;
        write_blocks(&mut self.blk, snap_root_block, &snap_bytes)?;
        self.blk.flush()?;

        let new_txg = self.sb.txg.checked_add(1).ok_or(errno::ERR_OVERFLOW)?;
        let mut new_sb = self.sb;
        new_sb.txg = new_txg;
        new_sb.alloc_cursor = cursor;
        new_sb.meta_root_block = meta_root_block;
        new_sb.meta_block_count = meta_block_count;
        new_sb.meta_crc32c = meta_crc32c;
        new_sb.snap_root_block = snap_root_block;
        new_sb.snap_block_count = snap_block_count;
        new_sb.snap_crc32c = snap_crc32c;

        let sb_block = new_sb.encode();
        write_block(&mut self.blk, new_sb.txg % 2, &sb_block)?;
        self.blk.flush()?;

        // Sweep phase: install the rebuilt pin bitmap so every unreferenced block is
        // immediately free for subsequent CoW allocations.
        self.sb = new_sb;
        self.snapshots = new_snapshots;
        self.snapshot_pins = new_snapshot_pins;
        self.checksum_reads = self.checksum_reads.saturating_add(mark_reads);

        let after_used = self.build_pinned_bitmap().count_ones();
        Ok(before_used.saturating_sub(after_used) as usize)
    }

    /// Returns live block utilization, transaction generation, and checksum telemetry.
    pub fn stats(&self) -> StoreStats {
        let used_blocks = self.build_pinned_bitmap().count_ones();
        StoreStats {
            txg: self.sb.txg,
            total_blocks: self.sb.total_blocks,
            used_blocks,
            object_count: self.objects.len(),
            snapshot_count: self.snapshots.len(),
            checksum_reads: self.checksum_reads,
        }
    }

    // -------------------------------------------------------------------------
    // Internal CoW Helpers
    // -------------------------------------------------------------------------

    fn update_existing_with_tags(
        &mut self,
        id: ObjId,
        extra_tags: &[(&str, &str)],
        data: &[u8],
    ) -> Result<ObjId, i64> {
        for &(k, v) in extra_tags {
            validate_tag_kv(k, v)?;
        }
        let idx = self.find_record_index(id)?;
        if self.objects[idx].meta.sealed {
            return Err(errno::ERR_PERM);
        }

        let mut tx_used = self.build_pinned_bitmap();
        let mut cursor = self.sb.alloc_cursor;
        let extents = self.write_cow_data(data, &mut tx_used, &mut cursor)?;

        let mut new_objects = self.objects.clone();
        let obj = &mut new_objects[idx];
        for &(k, v) in extra_tags {
            if k != "name" && !obj.meta.has_tag(k, v) {
                obj.meta.tags.push(Tag::new(k, v));
            }
        }
        obj.extents = extents;
        obj.meta.size = data.len() as u64;
        obj.meta.generation = obj
            .meta
            .generation
            .checked_add(1)
            .ok_or(errno::ERR_OVERFLOW)?;

        self.commit_catalog(new_objects, self.sb.next_obj_id, &mut tx_used, &mut cursor)?;
        Ok(id)
    }

    fn find_record(&self, id: ObjId) -> Result<&ObjectRecord, i64> {
        self.objects
            .iter()
            .find(|o| o.meta.id == id)
            .ok_or(errno::ERR_INVAL)
    }

    fn find_record_index(&self, id: ObjId) -> Result<usize, i64> {
        self.objects
            .iter()
            .position(|o| o.meta.id == id)
            .ok_or(errno::ERR_INVAL)
    }

    /// Builds a bitmap of every block that MUST NOT be overwritten during the next transaction:
    /// superblocks 0..2, all snapshot-pinned blocks, the current committed catalog & snapshot
    /// table, and all data extents of currently live objects.
    fn build_pinned_bitmap(&self) -> BlockBitmap {
        self.build_bitmap_with_pins(&self.snapshot_pins)
    }

    fn build_bitmap_with_pins(&self, snapshot_pins: &BlockBitmap) -> BlockBitmap {
        let mut map = snapshot_pins.clone();
        map.set(0);
        map.set(1);
        map.set_range(self.sb.meta_root_block, self.sb.meta_block_count as u64);
        map.set_range(self.sb.snap_root_block, self.sb.snap_block_count as u64);
        for obj in &self.objects {
            for ext in &obj.extents {
                map.set_range(ext.start_block, ext.block_count as u64);
            }
        }
        map
    }

    /// Allocates fresh CoW extents for `data`, writes padded 4 KiB blocks to disk, and computes
    /// CRC32C for each extent. Handles free-space fragmentation across multiple extents cleanly.
    fn write_cow_data(
        &mut self,
        data: &[u8],
        tx_used: &mut BlockBitmap,
        cursor: &mut u64,
    ) -> Result<Vec<Extent>, i64> {
        if data.is_empty() {
            return Ok(Vec::new());
        }

        let mut extents = Vec::new();
        let mut pos = 0usize;
        let total_blocks = self.sb.total_blocks;

        while pos < data.len() {
            let remaining_bytes = data.len() - pos;
            let needed_blocks = remaining_bytes.div_ceil(BLOCK_SIZE) as u64;
            let (start_block, run_blocks) =
                alloc_run(tx_used, cursor, total_blocks, needed_blocks)?;

            let chunk_bytes = (run_blocks as usize * BLOCK_SIZE).min(remaining_bytes);
            let padded_len = run_blocks as usize * BLOCK_SIZE;
            let mut buf = vec![0u8; padded_len];
            buf[..chunk_bytes].copy_from_slice(&data[pos..pos + chunk_bytes]);

            let data_crc32c = crc32c(&buf);
            write_blocks(&mut self.blk, start_block, &buf)?;

            extents.push(Extent {
                start_block,
                block_count: run_blocks as u32,
                byte_len: chunk_bytes as u32,
                data_crc32c,
            });
            pos += chunk_bytes;
        }

        Ok(extents)
    }

    fn read_and_verify_extent(&mut self, ext: &Extent) -> Result<Vec<u8>, i64> {
        let raw = read_blocks(&mut self.blk, ext.start_block, ext.block_count)?;
        self.checksum_reads = self.checksum_reads.saturating_add(1);
        if crc32c(&raw) != ext.data_crc32c {
            return Err(errno::ERR_INVAL);
        }
        Ok(raw)
    }

    /// Serializes `new_objects`, writes it to fresh CoW blocks, flushes data+metadata, and
    /// atomically commits the alternate superblock (`(txg + 1) % 2`).
    fn commit_catalog(
        &mut self,
        new_objects: Vec<ObjectRecord>,
        next_obj_id: u64,
        tx_used: &mut BlockBitmap,
        cursor: &mut u64,
    ) -> Result<(), i64> {
        let (meta_bytes, meta_crc32c) = encode_catalog(&new_objects)?;
        let meta_block_count = (meta_bytes.len() / BLOCK_SIZE) as u32;
        let meta_root_block = alloc_contiguous(
            tx_used,
            cursor,
            self.sb.total_blocks,
            meta_block_count as u64,
        )?;

        write_blocks(&mut self.blk, meta_root_block, &meta_bytes)?;
        self.blk.flush()?;

        let new_txg = self.sb.txg.checked_add(1).ok_or(errno::ERR_OVERFLOW)?;
        let mut new_sb = self.sb;
        new_sb.txg = new_txg;
        new_sb.alloc_cursor = *cursor;
        new_sb.meta_root_block = meta_root_block;
        new_sb.meta_block_count = meta_block_count;
        new_sb.meta_crc32c = meta_crc32c;
        new_sb.next_obj_id = next_obj_id;

        let sb_block = new_sb.encode();
        write_block(&mut self.blk, new_sb.txg % 2, &sb_block)?;
        self.blk.flush()?;

        self.sb = new_sb;
        self.objects = new_objects;
        Ok(())
    }
}

/// Thin ergonomic handle bound to a single object ID inside a [`CairnStore`].
pub struct ObjectHandle<'a, B: BlockDevice> {
    store: &'a mut CairnStore<B>,
    id: ObjId,
}

impl<'a, B: BlockDevice> ObjectHandle<'a, B> {
    /// Returns the object's unique ID.
    #[inline]
    pub fn id(&self) -> ObjId {
        self.id
    }

    /// Returns the object's current metadata.
    pub fn meta(&self) -> Result<&ObjMeta, i64> {
        self.store.meta(self.id)
    }

    /// Reads the object's full payload with CRC32C verification.
    pub fn read_all(&mut self) -> Result<Vec<u8>, i64> {
        self.store.read_all(self.id)
    }

    /// Reads the object's full payload as UTF-8 with CRC32C verification.
    pub fn read_to_string(&mut self) -> Result<String, i64> {
        self.store.read_to_string(self.id)
    }

    /// Reads bytes starting at `offset` into `dst` with CRC32C verification.
    pub fn read_at(&mut self, offset: u64, dst: &mut [u8]) -> Result<usize, i64> {
        self.store.read_at(self.id, offset, dst)
    }

    /// Atomically replaces the object's payload via CoW.
    pub fn write_all(&mut self, data: &[u8]) -> Result<(), i64> {
        self.store.write_all(self.id, data)
    }

    /// Atomically writes `src` at `offset` via CoW.
    pub fn write_at(&mut self, offset: u64, src: &[u8]) -> Result<(), i64> {
        self.store.write_at(self.id, offset, src)
    }

    /// Atomically appends `data` via CoW.
    pub fn append(&mut self, data: &[u8]) -> Result<(), i64> {
        self.store.append(self.id, data)
    }

    /// Transactionally reads, mutates via `f`, and commits atomically on `Ok(())`.
    pub fn update<F>(&mut self, f: F) -> Result<(), i64>
    where
        F: FnOnce(&mut Vec<u8>) -> Result<(), i64>,
    {
        self.store.update(self.id, f)
    }

    /// Attaches a `(key, val)` tag to this object.
    pub fn add_tag(&mut self, key: &str, val: &str) -> Result<(), i64> {
        self.store.add_tag(self.id, key, val)
    }

    /// Removes a `(key, val)` tag from this object.
    pub fn remove_tag(&mut self, key: &str, val: &str) -> Result<(), i64> {
        self.store.remove_tag(self.id, key, val)
    }

    /// Permanently seals this object as immutable.
    pub fn seal(&mut self) -> Result<(), i64> {
        self.store.seal(self.id)
    }

    /// Deletes this object (consuming the handle).
    pub fn delete(self) -> Result<(), i64> {
        self.store.delete(self.id)
    }
}

// =============================================================================
// Block I/O, Allocation & Recovery Helpers
// =============================================================================

fn load_store_state<B: BlockDevice>(
    blk: &mut B,
    sb: Superblock,
) -> Result<(Vec<ObjectRecord>, Vec<SnapshotEntry>, BlockBitmap, u64), i64> {
    let raw_meta = read_blocks(blk, sb.meta_root_block, sb.meta_block_count)?;
    let objects = decode_catalog(&raw_meta, sb.meta_crc32c, sb.total_blocks)?;

    let raw_snap = read_blocks(blk, sb.snap_root_block, sb.snap_block_count)?;
    let snapshots = decode_snapshot_table(&raw_snap, sb.snap_crc32c, sb.total_blocks)?;

    let mut checksum_reads = 2u64;
    let mut snapshot_pins = BlockBitmap::new(sb.total_blocks);

    for snap in &snapshots {
        snapshot_pins.set_range(snap.meta_root_block, snap.meta_block_count as u64);
        let snap_meta_raw = read_blocks(blk, snap.meta_root_block, snap.meta_block_count)?;
        let snap_objects = decode_catalog(&snap_meta_raw, snap.meta_crc32c, sb.total_blocks)?;
        checksum_reads = checksum_reads.saturating_add(1);
        for obj in &snap_objects {
            for ext in &obj.extents {
                snapshot_pins.set_range(ext.start_block, ext.block_count as u64);
            }
        }
    }

    Ok((objects, snapshots, snapshot_pins, checksum_reads))
}

fn validate_tag_kv(key: &str, val: &str) -> Result<(), i64> {
    if key.is_empty() || key.len() > u16::MAX as usize || val.len() > u16::MAX as usize {
        return Err(errno::ERR_INVAL);
    }
    Ok(())
}

fn collect_dedup_tags(tags: &[(&str, &str)]) -> Result<Vec<Tag>, i64> {
    let mut out: Vec<Tag> = Vec::with_capacity(tags.len());
    for &(k, v) in tags {
        validate_tag_kv(k, v)?;
        if !out.iter().any(|t| t.key == k && t.val == v) {
            out.push(Tag::new(k, v));
        }
    }
    Ok(out)
}

/// Finds a contiguous run of `needed` free blocks in `[2, total_blocks)` starting from `*cursor`
/// (wrapping around). Marks the blocks in `used` and advances `*cursor`.
fn alloc_contiguous(
    used: &mut BlockBitmap,
    cursor: &mut u64,
    total_blocks: u64,
    needed: u64,
) -> Result<u64, i64> {
    if needed == 0 {
        return Err(errno::ERR_INVAL);
    }
    let data_span = total_blocks - FIRST_DATA_BLOCK;
    if needed > data_span {
        return Err(errno::ERR_NOMEM);
    }

    let start_offset = (*cursor - FIRST_DATA_BLOCK) % data_span;
    for step in 0..data_span {
        let candidate = FIRST_DATA_BLOCK + ((start_offset + step) % data_span);
        if candidate + needed > total_blocks {
            continue;
        }
        let mut all_free = true;
        for b in candidate..candidate + needed {
            if used.get(b) {
                all_free = false;
                break;
            }
        }
        if all_free {
            used.set_range(candidate, needed);
            let next = candidate + needed;
            *cursor = if next >= total_blocks {
                FIRST_DATA_BLOCK
            } else {
                next
            };
            return Ok(candidate);
        }
    }

    Err(errno::ERR_NOMEM)
}

/// Allocates a contiguous free run of `1..=max_blocks` blocks starting from `*cursor` (wrapping
/// around) so multi-extent writes succeed even when free space is fragmented.
fn alloc_run(
    used: &mut BlockBitmap,
    cursor: &mut u64,
    total_blocks: u64,
    max_blocks: u64,
) -> Result<(u64, u64), i64> {
    let data_span = total_blocks - FIRST_DATA_BLOCK;
    let start_offset = (*cursor - FIRST_DATA_BLOCK) % data_span;

    for step in 0..data_span {
        let start = FIRST_DATA_BLOCK + ((start_offset + step) % data_span);
        if used.get(start) {
            continue;
        }
        let mut len = 1u64;
        while len < max_blocks && (start + len) < total_blocks && !used.get(start + len) {
            len += 1;
        }
        used.set_range(start, len);
        let next = start + len;
        *cursor = if next >= total_blocks {
            FIRST_DATA_BLOCK
        } else {
            next
        };
        return Ok((start, len));
    }

    Err(errno::ERR_NOMEM)
}

fn read_block<B: BlockDevice>(
    blk: &mut B,
    block_idx: u64,
    buf: &mut [u8; BLOCK_SIZE],
) -> Result<(), i64> {
    let base_lba = block_idx
        .checked_mul(SECTORS_PER_BLOCK)
        .ok_or(errno::ERR_OVERFLOW)?;
    for s in 0..SECTORS_PER_BLOCK {
        let off = (s as usize) * SECTOR_SIZE;
        let sector: &mut [u8; SECTOR_SIZE] = (&mut buf[off..off + SECTOR_SIZE])
            .try_into()
            .map_err(|_| errno::ERR_INVAL)?;
        blk.read_sector(base_lba + s, sector)?;
    }
    Ok(())
}

fn write_block<B: BlockDevice>(
    blk: &mut B,
    block_idx: u64,
    buf: &[u8; BLOCK_SIZE],
) -> Result<(), i64> {
    let base_lba = block_idx
        .checked_mul(SECTORS_PER_BLOCK)
        .ok_or(errno::ERR_OVERFLOW)?;
    for s in 0..SECTORS_PER_BLOCK {
        let off = (s as usize) * SECTOR_SIZE;
        let sector: &[u8; SECTOR_SIZE] = (&buf[off..off + SECTOR_SIZE])
            .try_into()
            .map_err(|_| errno::ERR_INVAL)?;
        blk.write_sector(base_lba + s, sector)?;
    }
    Ok(())
}

fn read_blocks<B: BlockDevice>(
    blk: &mut B,
    start_block: u64,
    block_count: u32,
) -> Result<Vec<u8>, i64> {
    let total_bytes = (block_count as usize)
        .checked_mul(BLOCK_SIZE)
        .ok_or(errno::ERR_OVERFLOW)?;
    let mut out = vec![0u8; total_bytes];
    for i in 0..block_count as u64 {
        let off = (i as usize) * BLOCK_SIZE;
        let page: &mut [u8; BLOCK_SIZE] = (&mut out[off..off + BLOCK_SIZE])
            .try_into()
            .map_err(|_| errno::ERR_INVAL)?;
        read_block(blk, start_block + i, page)?;
    }
    Ok(out)
}

fn write_blocks<B: BlockDevice>(blk: &mut B, start_block: u64, data: &[u8]) -> Result<(), i64> {
    if !data.len().is_multiple_of(BLOCK_SIZE) {
        return Err(errno::ERR_INVAL);
    }
    let count = (data.len() / BLOCK_SIZE) as u64;
    for i in 0..count {
        let off = (i as usize) * BLOCK_SIZE;
        let page: &[u8; BLOCK_SIZE] = (&data[off..off + BLOCK_SIZE])
            .try_into()
            .map_err(|_| errno::ERR_INVAL)?;
        write_block(blk, start_block + i, page)?;
    }
    Ok(())
}

// =============================================================================
// Host Unit Tests
// =============================================================================

#[cfg(test)]
mod tests {
    use super::*;
    use cairn_fs::BlockReader;

    /// In-memory 512-byte sector block device for host unit tests.
    struct MemBlockDevice {
        data: Vec<u8>,
        flushes: u64,
    }

    impl MemBlockDevice {
        fn with_blocks(blocks: usize) -> Self {
            Self {
                data: vec![0u8; blocks * BLOCK_SIZE],
                flushes: 0,
            }
        }

        fn flip_bit(&mut self, byte_offset: usize, bit: u8) {
            self.data[byte_offset] ^= 1u8 << bit;
        }
    }

    impl BlockReader for MemBlockDevice {
        fn read_sector(&mut self, lba: u64, buf: &mut [u8; SECTOR_SIZE]) -> Result<(), i64> {
            let off = (lba as usize)
                .checked_mul(SECTOR_SIZE)
                .ok_or(errno::ERR_INVAL)?;
            if off + SECTOR_SIZE > self.data.len() {
                return Err(errno::ERR_INVAL);
            }
            buf.copy_from_slice(&self.data[off..off + SECTOR_SIZE]);
            Ok(())
        }
    }

    impl BlockDevice for MemBlockDevice {
        fn write_sector(&mut self, lba: u64, buf: &[u8; SECTOR_SIZE]) -> Result<(), i64> {
            let off = (lba as usize)
                .checked_mul(SECTOR_SIZE)
                .ok_or(errno::ERR_INVAL)?;
            if off + SECTOR_SIZE > self.data.len() {
                return Err(errno::ERR_INVAL);
            }
            self.data[off..off + SECTOR_SIZE].copy_from_slice(buf);
            Ok(())
        }

        fn flush(&mut self) -> Result<(), i64> {
            self.flushes += 1;
            Ok(())
        }

        fn sector_count(&self) -> u64 {
            (self.data.len() / SECTOR_SIZE) as u64
        }
    }

    #[test]
    fn tag_parse_variants() {
        assert_eq!(Tag::parse("#config"), Tag::new("tag", "config"));
        assert_eq!(Tag::parse("app:httpd"), Tag::new("app", "httpd"));
        assert_eq!(Tag::parse("app=httpd"), Tag::new("app", "httpd"));
        assert_eq!(Tag::parse("foo"), Tag::new("tag", "foo"));
    }

    #[test]
    fn format_put_remount_persistence() {
        let dev = MemBlockDevice::with_blocks(128);
        let mut store = CairnStore::open_or_format(dev).expect("open_or_format");

        let id1 = store
            .put_named("httpd.conf", &[("tag", "config"), ("app", "httpd")], b"port = 8080\n")
            .expect("put_named");
        let id2 = store
            .create(&[("tag", "log")], b"boot ok\n")
            .expect("create");
        assert_ne!(id1, id2);

        // Append and partial write_at via ObjectHandle.
        {
            let mut h = store.handle(id1);
            h.append(b"workers = 4\n").expect("append");
            assert_eq!(h.read_to_string().unwrap(), "port = 8080\nworkers = 4\n");
        }
        store.write_at(id2, 5, b"OK!\n").expect("write_at");

        // Remount from raw block device.
        let dev = store.into_inner();
        let mut remounted = CairnStore::mount(dev).expect("remount");

        let meta = remounted.find_by_name("httpd.conf").expect("find_by_name");
        assert_eq!(meta.id, id1);
        assert_eq!(meta.name(), Some("httpd.conf"));
        assert_eq!(
            remounted.read_to_string(id1).unwrap(),
            "port = 8080\nworkers = 4\n"
        );
        assert_eq!(remounted.read_to_string(id2).unwrap(), "boot OK!\n");

        // Partial read_at check.
        let mut slice = [0u8; 4];
        let n = remounted.read_at(id1, 7, &mut slice).unwrap();
        assert_eq!(n, 4);
        assert_eq!(&slice, b"8080");

        let stats = remounted.stats();
        assert!(stats.txg >= 4);
        assert_eq!(stats.object_count, 2);
        assert!(stats.checksum_reads >= 3);
    }

    #[test]
    fn crc32c_detects_on_disk_bitflip() {
        let dev = MemBlockDevice::with_blocks(128);
        let mut store = CairnStore::format(dev).expect("format");
        let payload = b"critical-configuration-payload-must-verify-crc32c";
        let id = store
            .put_named("secret.cfg", &[("tag", "config")], payload)
            .expect("put_named");

        // Locate the object's first data block directly from internal record.
        let data_block = store.objects[0].extents[0].start_block as usize;
        let mut dev = store.into_inner();

        // Flip a single bit in the on-disk payload block.
        dev.flip_bit(data_block * BLOCK_SIZE + 5, 3);

        let mut store = CairnStore::mount(dev).expect("mount still succeeds");
        assert_eq!(store.read_all(id), Err(errno::ERR_INVAL));

        let mut buf = [0u8; 16];
        assert_eq!(store.read_at(id, 0, &mut buf), Err(errno::ERR_INVAL));

        // Also test superblock corruption recovery: corrupt the latest superblock, verify
        // mount transparently falls back to the previous valid txg superblock!
        let latest_slot = (store.sb.txg % 2) as usize;
        let mut dev = store.into_inner();
        dev.flip_bit(latest_slot * BLOCK_SIZE + 20, 0);

        let recovered = CairnStore::mount(dev).expect("recovers previous txg superblock");
        // Previous txg was format (txg = 1, 0 objects).
        assert_eq!(recovered.stats().txg, 1);
        assert_eq!(recovered.stats().object_count, 0);
    }

    #[test]
    fn tag_queries_and_add_remove_tags() {
        let dev = MemBlockDevice::with_blocks(128);
        let mut store = CairnStore::format(dev).expect("format");

        let a = store
            .put_named("httpd.conf", &[("tag", "config"), ("app", "httpd")], b"a")
            .unwrap();
        let b = store
            .put_named("sshd.conf", &[("tag", "config"), ("app", "sshd")], b"b")
            .unwrap();
        let c = store.create(&[("tag", "log"), ("app", "httpd")], b"c").unwrap();

        assert_eq!(store.query(&[]).len(), 3);
        assert_eq!(store.query(&[("tag", "config")]).len(), 2);
        assert_eq!(store.query(&[("app", "httpd")]).len(), 2);
        let exact = store.query(&[("tag", "config"), ("app", "httpd")]);
        assert_eq!(exact.len(), 1);
        assert_eq!(exact[0].id, a);

        // open_or_create finds existing object matching all tags, or creates new.
        assert_eq!(
            store
                .open_or_create(&[("tag", "config"), ("app", "sshd")])
                .unwrap(),
            b
        );
        let d = store.open_or_create(&[("name", "notes.txt")]).unwrap();
        assert_ne!(d, a);
        assert_ne!(d, b);
        assert_ne!(d, c);

        // Add & remove tags and verify persistence across remount.
        store.add_tag(c, "env", "prod").unwrap();
        store.remove_tag(a, "tag", "config").unwrap();

        let dev = store.into_inner();
        let store = CairnStore::mount(dev).unwrap();
        assert_eq!(store.query(&[("env", "prod")]).len(), 1);
        assert_eq!(store.query(&[("tag", "config")]).len(), 1);
        assert_eq!(store.query(&[("tag", "config")])[0].id, b);
    }

    #[test]
    fn transactional_update_aborts_cleanly_on_error() {
        let dev = MemBlockDevice::with_blocks(128);
        let mut store = CairnStore::format(dev).expect("format");

        let id = store
            .put_named("state.json", &[("tag", "state")], b"{\"v\":1}")
            .unwrap();
        let txg_before = store.stats().txg;
        let gen_before = store.meta(id).unwrap().generation;

        // Abort inside update closure: disk and metadata must remain completely untouched.
        let res = store.handle(id).update(|buf| {
            buf.clear();
            buf.extend_from_slice(b"CORRUPT_PARTIAL_WRITE");
            Err(errno::ERR_AGAIN)
        });
        assert_eq!(res, Err(errno::ERR_AGAIN));
        assert_eq!(store.stats().txg, txg_before);
        assert_eq!(store.meta(id).unwrap().generation, gen_before);
        assert_eq!(store.read_to_string(id).unwrap(), "{\"v\":1}");

        // Succeed inside update closure: commits atomically.
        store
            .handle(id)
            .update(|buf| {
                buf.clear();
                buf.extend_from_slice(b"{\"v\":2}");
                Ok(())
            })
            .unwrap();
        assert_eq!(store.stats().txg, txg_before + 1);
        assert_eq!(store.meta(id).unwrap().generation, gen_before + 1);
        assert_eq!(store.read_to_string(id).unwrap(), "{\"v\":2}");
    }

    #[test]
    fn seal_enforces_immutability() {
        let dev = MemBlockDevice::with_blocks(128);
        let mut store = CairnStore::format(dev).expect("format");

        let id = store
            .put_named("kernel.sig", &[("tag", "cert")], b"sha256:deadbeef")
            .unwrap();
        store.handle(id).seal().unwrap();
        assert!(store.meta(id).unwrap().sealed);

        // Every mutating operation must fail with ERR_PERM.
        assert_eq!(store.write_all(id, b"tampered"), Err(errno::ERR_PERM));
        assert_eq!(store.write_at(id, 0, b"x"), Err(errno::ERR_PERM));
        assert_eq!(store.append(id, b"!"), Err(errno::ERR_PERM));
        assert_eq!(
            store.update(id, |b| {
                b.push(0);
                Ok(())
            }),
            Err(errno::ERR_PERM)
        );
        assert_eq!(store.add_tag(id, "tag", "fake"), Err(errno::ERR_PERM));
        assert_eq!(store.remove_tag(id, "tag", "cert"), Err(errno::ERR_PERM));
        assert_eq!(store.delete(id), Err(errno::ERR_PERM));
        assert_eq!(
            store.put_named("kernel.sig", &[], b"tampered"),
            Err(errno::ERR_PERM)
        );

        // Sealed state persists across remount.
        let dev = store.into_inner();
        let mut store = CairnStore::mount(dev).unwrap();
        assert!(store.meta(id).unwrap().sealed);
        assert_eq!(store.delete(id), Err(errno::ERR_PERM));
        assert_eq!(store.read_to_string(id).unwrap(), "sha256:deadbeef");
    }

    #[test]
    fn cow_snapshot_mutate_and_o1_rollback_survives_remount() {
        let dev = MemBlockDevice::with_blocks(256);
        let mut store = CairnStore::format(dev).expect("format");

        let cfg = store
            .put_named("app.conf", &[("tag", "config")], b"mode = safe")
            .unwrap();
        let data = store.put_named("data.bin", &[], &[0xAB; 6000]).unwrap();

        let snap_txg = store.snapshot("baseline").expect("snapshot");
        let snaps = store.list_snapshots();
        assert_eq!(snaps.len(), 1);
        assert_eq!(snaps[0].name, "baseline");
        assert_eq!(snaps[0].txg, snap_txg);
        assert_eq!(snaps[0].object_count, 2);

        // Duplicate snapshot name rejected.
        assert_eq!(store.snapshot("baseline"), Err(errno::ERR_DUP_SLOT));

        // Heavily mutate live state: overwrite cfg, delete data, create extra object.
        store.write_all(cfg, b"mode = broken").unwrap();
        store.delete(data).unwrap();
        let extra = store.put_named("temp.log", &[], b"garbage").unwrap();
        assert_eq!(store.read_to_string(cfg).unwrap(), "mode = broken");
        assert!(store.meta(data).is_err());
        assert!(store.meta(extra).is_ok());

        // Rollback in O(1) to "baseline".
        store.rollback("baseline").expect("rollback");
        assert_eq!(store.read_to_string(cfg).unwrap(), "mode = safe");
        assert_eq!(store.read_all(data).unwrap(), vec![0xAB; 6000]);
        assert!(store.meta(extra).is_err());

        // Verify rollback survives remount and snapshot remains intact for future rollbacks!
        let dev = store.into_inner();
        let mut store = CairnStore::mount(dev).expect("remount after rollback");
        assert_eq!(store.read_to_string(cfg).unwrap(), "mode = safe");
        assert_eq!(store.read_all(data).unwrap(), vec![0xAB; 6000]);
        assert_eq!(store.list_snapshots().len(), 1);

        // Mutate again after rollback and roll back a second time to prove snapshot immutability.
        store.write_all(cfg, b"mode = second-mutation").unwrap();
        store.rollback("baseline").expect("second rollback");
        assert_eq!(store.read_to_string(cfg).unwrap(), "mode = safe");
    }

    #[test]
    fn block_reclamation_reuses_deleted_blocks_without_touching_snapshots() {
        // Minimal 64-block (256 KiB) volume so reclamation is forced many times over.
        let dev = MemBlockDevice::with_blocks(64);
        let mut store = CairnStore::format(dev).expect("format");

        // Pin a 12-block (48 KiB) object inside a snapshot.
        let pinned_payload: Vec<u8> = (0..(12 * BLOCK_SIZE)).map(|i| (i % 251) as u8).collect();
        let pinned_id = store
            .put_named("golden.img", &[("tag", "golden")], &pinned_payload)
            .expect("put golden");
        store.snapshot("golden").expect("snapshot golden");

        // Delete golden.img from live catalog — its 12 blocks MUST stay protected by the snapshot.
        store.delete(pinned_id).expect("delete golden from live");

        // Repeatedly allocate, overwrite, and delete 16-block (64 KiB) objects for 40 cycles
        // (total written = 2.5 MiB on a 256 KiB disk!). Must never run out of space.
        for round in 0u8..40 {
            let blob = vec![round.wrapping_add(1); 16 * BLOCK_SIZE];
            let id = store
                .put_named("ephemeral.bin", &[("tag", "tmp")], &blob)
                .expect("put ephemeral should reclaim freed blocks");
            assert_eq!(store.read_all(id).unwrap(), blob);
            store.delete(id).expect("delete ephemeral");
        }

        // Roll back to "golden" and verify every single byte & CRC32C is untouched!
        store.rollback("golden").expect("rollback golden");
        assert_eq!(store.read_all(pinned_id).unwrap(), pinned_payload);

        // Also verify remount integrity after heavy block cycling.
        let dev = store.into_inner();
        let mut store = CairnStore::mount(dev).expect("remount");
        assert_eq!(store.read_all(pinned_id).unwrap(), pinned_payload);
    }

    #[test]
    fn fragmented_multi_extent_and_append_coalescing() {
        // Create interleaved pinned snapshots to fragment free space, then write a multi-extent
        // object and verify read_at across extent boundaries and small-append coalescing.
        let dev = MemBlockDevice::with_blocks(64);
        let mut store = CairnStore::format(dev).expect("format");

        let mut blockers = Vec::new();
        for i in 0u8..26 {
            let id = store
                .create(&[("tag", "blk")], &vec![i; 2 * BLOCK_SIZE])
                .unwrap();
            blockers.push(id);
        }
        // Delete every other blocker to leave only small <=3-block holes across the whole disk.
        for &id in blockers.iter().step_by(2) {
            store.delete(id).unwrap();
        }

        // Write a 7-block (28 KiB) payload that MUST span multiple non-contiguous extents.
        let large: Vec<u8> = (0..(7 * BLOCK_SIZE + 137))
            .map(|i| ((i * 31) & 0xFF) as u8)
            .collect();
        let big_id = store.put_named("fragmented.bin", &[], &large).unwrap();
        assert!(store.find_record(big_id).unwrap().extents.len() >= 2);
        assert_eq!(store.read_all(big_id).unwrap(), large);

        // Read across extent boundaries with read_at.
        let mut window = [0u8; 512];
        let off = (2 * BLOCK_SIZE - 100) as u64;
        assert_eq!(store.read_at(big_id, off, &mut window).unwrap(), 512);
        assert_eq!(&window[..], &large[off as usize..off as usize + 512]);

        // Repeated small appends must coalesce into the tail block instead of wasting 1 block/append.
        let log_id = store.put_named("small.log", &[], b"").unwrap();
        for _ in 0..100 {
            store.append(log_id, b"line\n").unwrap();
        }
        assert_eq!(store.read_all(log_id).unwrap().len(), 500);
        assert_eq!(store.find_record(log_id).unwrap().extents.len(), 1);
    }

    #[test]
    fn delete_snapshot_mark_and_sweep_gc_reclaims_unreferenced_blocks() {
        // 64-block (256 KiB) volume makes reclaimed capacity immediately observable!
        let dev = MemBlockDevice::with_blocks(64);
        let mut store = CairnStore::format(dev).expect("format");

        // Create three distinct objects:
        // - `shared.bin` (8 blocks): untouched across snap1 & snap2, still live
        // - `mutated.bin` (10 blocks): overwritten after snap1, then overwritten again after snap2
        // - `ephemeral.bin` (12 blocks): exists ONLY in snap1, deleted before snap2
        let shared_data: Vec<u8> = (0..(8 * BLOCK_SIZE)).map(|i| ((i * 7 + 1) & 0xFF) as u8).collect();
        let mutated_v1: Vec<u8> = (0..(10 * BLOCK_SIZE)).map(|i| ((i * 11 + 3) & 0xFF) as u8).collect();
        let mutated_v2: Vec<u8> = (0..(10 * BLOCK_SIZE)).map(|i| ((i * 13 + 5) & 0xFF) as u8).collect();
        let mutated_v3: Vec<u8> = (0..(10 * BLOCK_SIZE)).map(|i| ((i * 19 + 9) & 0xFF) as u8).collect();
        let ephemeral_v1: Vec<u8> = (0..(12 * BLOCK_SIZE)).map(|i| ((i * 23 + 17) & 0xFF) as u8).collect();

        let shared_id = store.put_named("shared.bin", &[], &shared_data).unwrap();
        let mutated_id = store.put_named("mutated.bin", &[], &mutated_v1).unwrap();
        let eph_id = store.put_named("ephemeral.bin", &[], &ephemeral_v1).unwrap();

        // Snapshot 1 pins shared_data (8), mutated_v1 (10), ephemeral_v1 (12) + catalog (1).
        store.snapshot("snap1").unwrap();

        // Mutate & delete before Snapshot 2.
        store.write_all(mutated_id, &mutated_v2).unwrap();
        store.delete(eph_id).unwrap();

        // Snapshot 2 pins shared_data (8), mutated_v2 (10) + catalog (1).
        store.snapshot("snap2").unwrap();

        // Mutate again in live state so mutated_v2 is pinned only by snap2, and live holds mutated_v3.
        store.write_all(mutated_id, &mutated_v3).unwrap();

        let used_before = store.stats().used_blocks;

        // Deleting a missing snapshot returns ERR_INVAL.
        assert_eq!(store.delete_snapshot("nonexistent"), Err(errno::ERR_INVAL));

        // Delete snap1: MUST reclaim ephemeral_v1 (12) + mutated_v1 (10) + snap1 catalog (1) = 23 blocks,
        // while keeping shared_data (live + snap2), mutated_v2 (snap2), and mutated_v3 (live)!
        let reclaimed = store.delete_snapshot("snap1").expect("delete snap1");
        assert_eq!(reclaimed, 23);
        assert_eq!(store.stats().used_blocks, used_before - 23);
        assert_eq!(store.list_snapshots().len(), 1);
        assert_eq!(store.list_snapshots()[0].name, "snap2");

        // Live objects must be intact bit-for-bit.
        assert_eq!(store.read_all(shared_id).unwrap(), shared_data);
        assert_eq!(store.read_all(mutated_id).unwrap(), mutated_v3);

        // Allocate a large 20-block object that ONLY fits because snap1's 23 blocks were reclaimed!
        let big_new: Vec<u8> = (0..(20 * BLOCK_SIZE)).map(|i| ((i * 29 + 4) & 0xFF) as u8).collect();
        let big_id = store
            .put_named("reused.bin", &[], &big_new)
            .expect("allocation must succeed using GC-reclaimed blocks");
        assert_eq!(store.read_all(big_id).unwrap(), big_new);
        assert_eq!(store.read_all(shared_id).unwrap(), shared_data);
        assert_eq!(store.read_all(mutated_id).unwrap(), mutated_v3);

        // Remount and verify both live state and remaining snapshot "snap2" survive bit-for-bit!
        let dev = store.into_inner();
        let mut store = CairnStore::mount(dev).expect("remount after delete_snapshot");
        assert_eq!(store.list_snapshots().len(), 1);
        assert_eq!(store.list_snapshots()[0].name, "snap2");
        assert_eq!(store.read_all(shared_id).unwrap(), shared_data);
        assert_eq!(store.read_all(mutated_id).unwrap(), mutated_v3);
        assert_eq!(store.read_all(big_id).unwrap(), big_new);

        // Roll back to snap2: shared_data and mutated_v2 MUST be bit-for-bit untouched!
        store.rollback("snap2").expect("rollback snap2");
        assert_eq!(store.read_all(shared_id).unwrap(), shared_data);
        assert_eq!(store.read_all(mutated_id).unwrap(), mutated_v2);
        assert!(store.meta(big_id).is_err());

        // Delete snap2 right after rolling back to it: live catalog is freshly persisted and
        // live objects remain intact while snap2 is removed (0 data blocks reclaimed because
        // all of snap2's data blocks are currently live!).
        let reclaimed_after_rb = store.delete_snapshot("snap2").expect("delete snap2");
        assert_eq!(reclaimed_after_rb, 0);
        assert!(store.list_snapshots().is_empty());
        assert_eq!(store.read_all(shared_id).unwrap(), shared_data);
        assert_eq!(store.read_all(mutated_id).unwrap(), mutated_v2);
    }

    #[test]
    fn unseal_allows_mutation_and_delete_while_preserving_sealed_snapshot() {
        let mut store = CairnStore::format(MemBlockDevice::with_blocks(128)).expect("format");
        let id = store
            .put_named("config.toml", &[("kind", "cfg")], b"v1")
            .expect("put");
        store.seal(id).expect("seal");
        let gen_sealed = store.meta(id).unwrap().generation;
        assert!(store.meta(id).unwrap().sealed);
        assert_eq!(store.write_all(id, b"v2"), Err(errno::ERR_PERM));
        assert_eq!(store.delete(id), Err(errno::ERR_PERM));

        // Snapshot while sealed.
        store.snapshot("while-sealed").expect("snapshot");

        // Unseal bumps generation, flips sealed=false, and unlocks mutation + tags + delete.
        store.unseal(id).expect("unseal");
        let meta = store.meta(id).unwrap();
        assert!(!meta.sealed);
        assert_eq!(meta.generation, gen_sealed + 1);
        // Idempotent when already unsealed.
        store.unseal(id).expect("idempotent unseal");
        assert_eq!(store.meta(id).unwrap().generation, gen_sealed + 1);

        store.write_all(id, b"v2-edited").expect("write after unseal");
        store.add_tag(id, "edited", "yes").expect("tag after unseal");
        assert_eq!(store.read_all(id).unwrap(), b"v2-edited");

        store.delete(id).expect("delete after unseal");
        assert!(store.meta(id).is_err());

        // Rolling back to the pre-unseal snapshot restores the original sealed state!
        store.rollback("while-sealed").expect("rollback");
        let restored = store.meta(id).unwrap();
        assert!(restored.sealed);
        assert_eq!(store.read_all(id).unwrap(), b"v1");
    }
}
