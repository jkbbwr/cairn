//! Capability-attenuated Virtual Filesystem (VFS), [`DirCap`] path confinement,
//! multi-mount routing ([`MountTable`]), and an in-memory [`TmpFs`] backend.
//!
//! Pure `#![no_std]` + `alloc`, zero external dependencies.

use alloc::boxed::Box;
use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;
use core::ops::{BitAnd, BitAndAssign, BitOr, BitOrAssign, Not};

use cairn_abi::errno;

/// Capability rights bitmask controlling operations permitted through a [`DirCap`].
#[repr(transparent)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct DirRights(u32);

impl DirRights {
    /// Empty rights mask (no operations allowed).
    pub const NONE: Self = Self(0);
    /// Permission to read file contents and stat entries.
    pub const READ: Self = Self(1 << 0);
    /// Permission to modify existing file contents or rename entries.
    pub const WRITE: Self = Self(1 << 1);
    /// Permission to create new files and directories.
    pub const CREATE: Self = Self(1 << 2);
    /// Permission to remove files/directories or move entries out.
    pub const DELETE: Self = Self(1 << 3);
    /// Permission to enumerate directory contents and stat entries.
    pub const LIST: Self = Self(1 << 4);
    /// Permission to execute binaries under this directory capability.
    pub const EXEC: Self = Self(1 << 5);
    /// All defined directory capability rights.
    pub const ALL: Self = Self(
        Self::READ.0
            | Self::WRITE.0
            | Self::CREATE.0
            | Self::DELETE.0
            | Self::LIST.0
            | Self::EXEC.0,
    );

    /// Returns the raw underlying bitmask.
    #[inline]
    pub const fn bits(self) -> u32 {
        self.0
    }

    /// Constructs a [`DirRights`] mask, discarding any unknown bits.
    #[inline]
    pub const fn from_bits_truncate(bits: u32) -> Self {
        Self(bits & Self::ALL.0)
    }

    /// Returns `true` if no rights are set.
    #[inline]
    pub const fn is_empty(self) -> bool {
        self.0 == 0
    }

    /// Returns `true` if all bits in `other` are set in `self`.
    #[inline]
    pub const fn contains(self, other: Self) -> bool {
        (self.0 & other.0) == other.0
    }

    /// Returns `true` if any bit in `other` is set in `self`.
    #[inline]
    pub const fn intersects(self, other: Self) -> bool {
        (self.0 & other.0) != 0
    }

    /// Bitwise union of two rights masks.
    #[inline]
    pub const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }

    /// Bitwise intersection (attenuation) of two rights masks.
    #[inline]
    pub const fn intersection(self, other: Self) -> Self {
        Self(self.0 & other.0)
    }

    /// Returns bits set in `self` that are not set in `other`.
    #[inline]
    pub const fn difference(self, other: Self) -> Self {
        Self(self.0 & !other.0)
    }
}

impl BitOr for DirRights {
    type Output = Self;

    #[inline]
    fn bitor(self, rhs: Self) -> Self::Output {
        self.union(rhs)
    }
}

impl BitOrAssign for DirRights {
    #[inline]
    fn bitor_assign(&mut self, rhs: Self) {
        self.0 |= rhs.0;
    }
}

impl BitAnd for DirRights {
    type Output = Self;

    #[inline]
    fn bitand(self, rhs: Self) -> Self::Output {
        self.intersection(rhs)
    }
}

impl BitAndAssign for DirRights {
    #[inline]
    fn bitand_assign(&mut self, rhs: Self) {
        self.0 &= rhs.0;
    }
}

impl Not for DirRights {
    type Output = Self;

    #[inline]
    fn not(self) -> Self::Output {
        Self((!self.0) & Self::ALL.0)
    }
}

/// Validates and canonicalizes a relative path without allowing escape above root.
///
/// Security guarantees:
/// - Rejects NUL bytes (`ERR_INVAL`).
/// - Rejects backslashes / mixed path separators (`ERR_PERM`).
/// - Rejects absolute paths starting with `/` (`ERR_PERM`).
/// - Resolves `.` and `..` canonically using a component stack and immediately
///   rejects any `..` that would pop past depth 0 (`ERR_PERM`).
fn canonicalize_confined_rel<'a>(rel_path: &'a str) -> Result<Vec<&'a str>, i64> {
    if rel_path.contains('\0') {
        return Err(errno::ERR_INVAL);
    }
    if rel_path.contains('\\') || rel_path.starts_with('/') {
        return Err(errno::ERR_PERM);
    }

    let mut stack: Vec<&'a str> = Vec::new();
    for comp in rel_path.split('/') {
        match comp {
            "" | "." => {}
            ".." => {
                if stack.pop().is_none() {
                    return Err(errno::ERR_PERM);
                }
            }
            name => stack.push(name),
        }
    }
    Ok(stack)
}

/// Validates and canonicalizes an absolute path (e.g. a mount point or capability root).
///
/// Rejects NUL bytes, backslashes, relative paths, and any `..` component.
fn canonicalize_abs_root(path: &str) -> Result<String, i64> {
    if path.contains('\0') {
        return Err(errno::ERR_INVAL);
    }
    if path.contains('\\') || !path.starts_with('/') {
        return Err(errno::ERR_INVAL);
    }

    let mut parts: Vec<&str> = Vec::new();
    for comp in path.split('/') {
        match comp {
            "" | "." => {}
            ".." => return Err(errno::ERR_PERM),
            name => parts.push(name),
        }
    }

    if parts.is_empty() {
        Ok(String::from("/"))
    } else {
        let mut out = String::new();
        for p in parts {
            out.push('/');
            out.push_str(p);
        }
        Ok(out)
    }
}

/// Capability token representing a strictly confined, rights-attenuated directory view.
///
/// A [`DirCap`] roots all relative operations at a canonical absolute path (`mount` + `subpath`)
/// and enforces monotonic rights attenuation: derived capabilities can only narrow their
/// subtree and intersect their [`DirRights`], never escalate permissions or escape their root.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirCap {
    mount: String,
    subpath: String,
    rights: DirRights,
}

impl DirCap {
    /// Creates a new [`DirCap`] rooted at canonical absolute `root_path` with `rights`.
    ///
    /// For convenience, `mount` is set to the canonical `root_path` and `subpath` to `""`.
    /// Use [`DirCap::from_mount`] when separating the mount point from a subdirectory.
    pub fn new(root_path: &str, rights: DirRights) -> Result<Self, i64> {
        let canonical = canonicalize_abs_root(root_path)?;
        Ok(Self {
            mount: canonical,
            subpath: String::new(),
            rights: DirRights::from_bits_truncate(rights.bits()),
        })
    }

    /// Creates a new [`DirCap`] rooted at canonical `mount` + confined `subpath`.
    pub fn from_mount(mount: &str, subpath: &str, rights: DirRights) -> Result<Self, i64> {
        let canonical_mount = canonicalize_abs_root(mount)?;
        let rel_parts = canonicalize_confined_rel(subpath)?;
        let canonical_sub = rel_parts.join("/");
        Ok(Self {
            mount: canonical_mount,
            subpath: canonical_sub,
            rights: DirRights::from_bits_truncate(rights.bits()),
        })
    }

    /// Returns the canonical mount prefix of this capability (e.g. `"/ext4"` or `"/"`).
    #[inline]
    pub fn mount(&self) -> &str {
        &self.mount
    }

    /// Returns the canonical subpath relative to `mount` (empty string `""` for mount root).
    #[inline]
    pub fn subpath(&self) -> &str {
        &self.subpath
    }

    /// Returns the rights mask granted by this capability.
    #[inline]
    pub fn rights(&self) -> DirRights {
        self.rights
    }

    /// Returns the full canonical absolute root path of this capability
    /// (e.g. `"/ext4/var/www"` or `"/ext4"` or `"/"`).
    pub fn root_path(&self) -> String {
        if self.subpath.is_empty() {
            self.mount.clone()
        } else if self.mount == "/" {
            let mut s = String::with_capacity(1 + self.subpath.len());
            s.push('/');
            s.push_str(&self.subpath);
            s
        } else {
            let mut s = String::with_capacity(self.mount.len() + 1 + self.subpath.len());
            s.push_str(&self.mount);
            s.push('/');
            s.push_str(&self.subpath);
            s
        }
    }

    /// Checks that this capability holds all bits in `required`, returning `Err(ERR_PERM)` otherwise.
    #[inline]
    pub fn require(&self, required: DirRights) -> Result<(), i64> {
        if self.rights.contains(required) {
            Ok(())
        } else {
            Err(errno::ERR_PERM)
        }
    }

    /// Resolves `rel_path` strictly inside this capability's root, returning the full
    /// canonical absolute path (e.g. `"/ext4/var/www/index.html"`).
    ///
    /// Rejects NUL bytes (`ERR_INVAL`), absolute paths (`ERR_PERM`), backslashes / mixed
    /// slashes (`ERR_PERM`), and any `..` traversal that would escape this capability's root
    /// (`ERR_PERM`).
    pub fn resolve(&self, rel_path: &str) -> Result<String, i64> {
        let rel_parts = canonicalize_confined_rel(rel_path)?;
        let root = self.root_path();
        if rel_parts.is_empty() {
            return Ok(root);
        }

        let mut resolved = root.clone();
        for comp in rel_parts {
            if !resolved.ends_with('/') {
                resolved.push('/');
            }
            resolved.push_str(comp);
        }

        // Defense-in-depth containment verification.
        debug_assert!(
            resolved == root
                || (root == "/" && resolved.starts_with('/'))
                || (resolved.starts_with(&root)
                    && resolved.as_bytes().get(root.len()) == Some(&b'/'))
        );
        Ok(resolved)
    }

    /// Resolves `rel_path` relative to this capability's mount point, returning a canonical
    /// mount-local path starting with `/` (e.g. `"/var/www/index.html"`).
    pub fn resolve_mount_local(&self, rel_path: &str) -> Result<String, i64> {
        let rel_parts = canonicalize_confined_rel(rel_path)?;
        let mut combined: Vec<&str> = Vec::new();
        if !self.subpath.is_empty() {
            for comp in self.subpath.split('/') {
                if !comp.is_empty() {
                    combined.push(comp);
                }
            }
        }
        combined.extend(rel_parts);

        if combined.is_empty() {
            Ok(String::from("/"))
        } else {
            let mut out = String::new();
            for comp in combined {
                out.push('/');
                out.push_str(comp);
            }
            Ok(out)
        }
    }

    /// Monotonically derives a narrower [`DirCap`] rooted at `subpath` inside `self`
    /// with rights masked to `self.rights & rights_mask`.
    ///
    /// Because rights are intersected, the derived capability can NEVER hold rights
    /// absent from `self`, and `subpath` is strictly confined within `self`'s subtree.
    pub fn attenuate(&self, subpath: &str, rights_mask: DirRights) -> Result<Self, i64> {
        let rel_parts = canonicalize_confined_rel(subpath)?;
        let mut combined: Vec<&str> = Vec::new();
        if !self.subpath.is_empty() {
            for comp in self.subpath.split('/') {
                if !comp.is_empty() {
                    combined.push(comp);
                }
            }
        }
        combined.extend(rel_parts);

        Ok(Self {
            mount: self.mount.clone(),
            subpath: combined.join("/"),
            rights: self.rights.intersection(rights_mask),
        })
    }

    /// Like [`DirCap::attenuate`], but explicitly fails with `Err(ERR_PERM)` if
    /// `requested_rights` asks for any right not already present in `self`.
    pub fn attenuate_strict(
        &self,
        subpath: &str,
        requested_rights: DirRights,
    ) -> Result<Self, i64> {
        self.require(requested_rights)?;
        self.attenuate(subpath, requested_rights)
    }
}

/// Filesystem-agnostic metadata returned by [`MountFs::stat`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct VfsStat {
    /// File size in bytes (`0` for directories).
    pub size: u64,
    /// `true` if the entry is a directory.
    pub is_dir: bool,
    /// POSIX-style mode bits (e.g. `0o100644` for regular files, `0o040755` for dirs).
    pub mode: u32,
}

/// Filesystem-agnostic directory entry returned by [`MountFs::list_dir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VfsDirEntry {
    pub name: String,
    pub size: u64,
    pub is_dir: bool,
}

/// Joins a canonical mount-local confinement `root` (`"/"` or `"/a/b"`) with a confined
/// relative path `rel` (`""` or `"c/d"`) into a canonical mount-local path starting with `/`.
fn join_mount_local(root: &str, rel: &str) -> String {
    let r = rel.trim_start_matches('/');
    if r.is_empty() {
        if root.is_empty() {
            String::from("/")
        } else {
            root.to_string()
        }
    } else if root.is_empty() || root == "/" {
        let mut out = String::with_capacity(1 + r.len());
        out.push('/');
        out.push_str(r);
        out
    } else {
        let trimmed = root.trim_end_matches('/');
        let mut out = String::with_capacity(trimmed.len() + 1 + r.len());
        out.push_str(trimmed);
        out.push('/');
        out.push_str(r);
        out
    }
}

/// Unified filesystem backend interface mountable in a [`MountTable`].
///
/// All `path` arguments passed to [`MountFs`] methods are mount-local canonical
/// paths starting with `/` (e.g. `"/"`, `"/var/www/index.html"`).
///
/// Backends that support symbolic links MUST override the `*_confined` methods to
/// ensure symlink resolution cannot escape above `root`.
pub trait MountFs {
    fn list_dir(&mut self, path: &str) -> Result<Vec<VfsDirEntry>, i64>;
    fn stat(&mut self, path: &str) -> Result<VfsStat, i64>;
    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, i64>;
    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), i64>;
    fn mkdir(&mut self, path: &str) -> Result<(), i64>;
    fn remove(&mut self, path: &str) -> Result<(), i64>;
    fn rename(&mut self, old: &str, new: &str) -> Result<(), i64>;
    fn sync(&mut self) -> Result<(), i64> {
        Ok(())
    }

    fn list_dir_confined(&mut self, root: &str, rel: &str) -> Result<Vec<VfsDirEntry>, i64> {
        let full = join_mount_local(root, rel);
        self.list_dir(&full)
    }

    fn stat_confined(&mut self, root: &str, rel: &str) -> Result<VfsStat, i64> {
        let full = join_mount_local(root, rel);
        self.stat(&full)
    }

    fn read_file_confined(&mut self, root: &str, rel: &str) -> Result<Vec<u8>, i64> {
        let full = join_mount_local(root, rel);
        self.read_file(&full)
    }

    fn write_file_confined(&mut self, root: &str, rel: &str, data: &[u8]) -> Result<(), i64> {
        let full = join_mount_local(root, rel);
        self.write_file(&full, data)
    }

    fn mkdir_confined(&mut self, root: &str, rel: &str) -> Result<(), i64> {
        let full = join_mount_local(root, rel);
        self.mkdir(&full)
    }

    fn remove_confined(&mut self, root: &str, rel: &str) -> Result<(), i64> {
        let full = join_mount_local(root, rel);
        self.remove(&full)
    }

    fn rename_confined(&mut self, root: &str, old_rel: &str, new_rel: &str) -> Result<(), i64> {
        let old_full = join_mount_local(root, old_rel);
        let new_full = join_mount_local(root, new_rel);
        self.rename(&old_full, &new_full)
    }
}

struct MountEntry {
    prefix: String,
    fs: Box<dyn MountFs>,
}

/// Multi-mount VFS router enforcing [`DirCap`] confinement and capability rights.
pub struct MountTable {
    mounts: Vec<MountEntry>,
}

impl Default for MountTable {
    fn default() -> Self {
        Self::new()
    }
}

impl MountTable {
    /// Creates an empty [`MountTable`].
    pub const fn new() -> Self {
        Self { mounts: Vec::new() }
    }

    /// Mounts `fs` at canonical `mount_point` (e.g. `"/ext4"`, `"/fat"`, `"/host"`, `"/tmp"`)
    /// and returns a root [`DirCap`] with [`DirRights::ALL`] for that mount.
    pub fn mount(
        &mut self,
        mount_point: &str,
        fs: Box<dyn MountFs>,
    ) -> Result<DirCap, i64> {
        let prefix = canonicalize_abs_root(mount_point)?;
        if self.mounts.iter().any(|m| m.prefix == prefix) {
            return Err(errno::ERR_DUP_SLOT);
        }
        self.mounts.push(MountEntry {
            prefix: prefix.clone(),
            fs,
        });
        // Keep longest mount prefixes first for deterministic longest-prefix routing.
        self.mounts
            .sort_by(|a, b| b.prefix.len().cmp(&a.prefix.len()).then_with(|| a.prefix.cmp(&b.prefix)));

        Ok(DirCap {
            mount: prefix,
            subpath: String::new(),
            rights: DirRights::ALL,
        })
    }

    /// Unmounts the filesystem at `mount_point` and returns it.
    pub fn unmount(&mut self, mount_point: &str) -> Result<Box<dyn MountFs>, i64> {
        let prefix = canonicalize_abs_root(mount_point)?;
        let pos = self
            .mounts
            .iter()
            .position(|m| m.prefix == prefix)
            .ok_or(errno::ERR_INVAL)?;
        Ok(self.mounts.remove(pos).fs)
    }

    /// Lists all mounted canonical prefixes.
    pub fn mounts(&self) -> Vec<&str> {
        self.mounts.iter().map(|m| m.prefix.as_str()).collect()
    }

    /// Routes a canonical absolute path to `(mount_index, mount_local_path)`.
    fn route_path(&self, abs_path: &str) -> Result<(usize, String), i64> {
        for (idx, entry) in self.mounts.iter().enumerate() {
            if entry.prefix == "/" {
                return Ok((idx, abs_path.to_string()));
            }
            if abs_path == entry.prefix {
                return Ok((idx, String::from("/")));
            }
            if abs_path.starts_with(&entry.prefix)
                && abs_path.as_bytes().get(entry.prefix.len()) == Some(&b'/')
            {
                return Ok((idx, abs_path[entry.prefix.len()..].to_string()));
            }
        }
        Err(errno::ERR_INVAL)
    }

    /// Routes a canonical absolute path under `cap` to `(mount_index, root_local, rel_local)`
    /// so backends supporting symlinks can enforce confinement strictly within `root_local`.
    fn route_confined(&self, cap: &DirCap, abs_path: &str) -> Result<(usize, String, String), i64> {
        let (idx, local) = self.route_path(abs_path)?;
        let prefix = &self.mounts[idx].prefix;
        let cap_root = cap.root_path();
        let root_local = if prefix == "/" {
            cap_root
        } else if cap_root == *prefix {
            String::from("/")
        } else if cap_root.starts_with(prefix.as_str())
            && cap_root.as_bytes().get(prefix.len()) == Some(&b'/')
        {
            cap_root[prefix.len()..].to_string()
        } else {
            // `cap_root` is a strict ancestor of this nested mount point.
            String::from("/")
        };

        let rel_local = if root_local == "/" {
            local.trim_start_matches('/').to_string()
        } else if local == root_local {
            String::new()
        } else if local.starts_with(root_local.as_str())
            && local.as_bytes().get(root_local.len()) == Some(&b'/')
        {
            local[root_local.len() + 1..].to_string()
        } else {
            return Err(errno::ERR_PERM);
        };
        Ok((idx, root_local, rel_local))
    }

    /// Lists directory entries at `rel_path` under `cap` (requires [`DirRights::LIST`]).
    pub fn list_dir(&mut self, cap: &DirCap, rel_path: &str) -> Result<Vec<VfsDirEntry>, i64> {
        cap.require(DirRights::LIST)?;
        let abs = cap.resolve(rel_path)?;
        let (idx, root_local, rel_local) = self.route_confined(cap, &abs)?;
        self.mounts[idx].fs.list_dir_confined(&root_local, &rel_local)
    }

    /// Returns metadata for `rel_path` under `cap` (requires [`DirRights::READ`] or [`DirRights::LIST`]).
    pub fn stat(&mut self, cap: &DirCap, rel_path: &str) -> Result<VfsStat, i64> {
        if !cap.rights().intersects(DirRights::READ | DirRights::LIST) {
            return Err(errno::ERR_PERM);
        }
        let abs = cap.resolve(rel_path)?;
        let (idx, root_local, rel_local) = self.route_confined(cap, &abs)?;
        self.mounts[idx].fs.stat_confined(&root_local, &rel_local)
    }

    /// Reads file contents at `rel_path` under `cap` (requires [`DirRights::READ`]).
    pub fn read_file(&mut self, cap: &DirCap, rel_path: &str) -> Result<Vec<u8>, i64> {
        cap.require(DirRights::READ)?;
        let abs = cap.resolve(rel_path)?;
        let (idx, root_local, rel_local) = self.route_confined(cap, &abs)?;
        self.mounts[idx].fs.read_file_confined(&root_local, &rel_local)
    }

    /// Writes `data` to `rel_path` under `cap`.
    ///
    /// Overwriting an existing file requires [`DirRights::WRITE`].
    /// Creating a new file requires [`DirRights::WRITE`] | [`DirRights::CREATE`].
    /// Rejects mutations targeting `cap.root_path()` itself (`""` or `"."`).
    pub fn write_file(&mut self, cap: &DirCap, rel_path: &str, data: &[u8]) -> Result<(), i64> {
        cap.require(DirRights::WRITE)?;
        if canonicalize_confined_rel(rel_path)?.is_empty() {
            return Err(errno::ERR_PERM);
        }
        let abs = cap.resolve(rel_path)?;
        let (idx, root_local, rel_local) = self.route_confined(cap, &abs)?;
        let exists = self.mounts[idx].fs.stat_confined(&root_local, &rel_local).is_ok();
        if !exists {
            cap.require(DirRights::CREATE)?;
        }
        self.mounts[idx]
            .fs
            .write_file_confined(&root_local, &rel_local, data)
    }

    /// Creates a directory at `rel_path` under `cap` (requires [`DirRights::CREATE`]).
    /// Rejects mutations targeting `cap.root_path()` itself (`""` or `"."`).
    pub fn mkdir(&mut self, cap: &DirCap, rel_path: &str) -> Result<(), i64> {
        cap.require(DirRights::CREATE)?;
        if canonicalize_confined_rel(rel_path)?.is_empty() {
            return Err(errno::ERR_PERM);
        }
        let abs = cap.resolve(rel_path)?;
        let (idx, root_local, rel_local) = self.route_confined(cap, &abs)?;
        self.mounts[idx].fs.mkdir_confined(&root_local, &rel_local)
    }

    /// Removes a file or empty directory at `rel_path` under `cap` (requires [`DirRights::DELETE`]).
    /// Rejects mutations targeting `cap.root_path()` itself (`""` or `"."`).
    pub fn remove(&mut self, cap: &DirCap, rel_path: &str) -> Result<(), i64> {
        cap.require(DirRights::DELETE)?;
        if canonicalize_confined_rel(rel_path)?.is_empty() {
            return Err(errno::ERR_PERM);
        }
        let abs = cap.resolve(rel_path)?;
        let (idx, root_local, rel_local) = self.route_confined(cap, &abs)?;
        self.mounts[idx].fs.remove_confined(&root_local, &rel_local)
    }

    /// Renames `old_rel` to `new_rel` within `cap` (requires [`DirRights::WRITE`] | [`DirRights::DELETE`]).
    ///
    /// Both paths must resolve strictly inside `cap` and within the same mount.
    pub fn rename(&mut self, cap: &DirCap, old_rel: &str, new_rel: &str) -> Result<(), i64> {
        cap.require(DirRights::WRITE | DirRights::DELETE)?;
        if canonicalize_confined_rel(old_rel)?.is_empty()
            || canonicalize_confined_rel(new_rel)?.is_empty()
        {
            return Err(errno::ERR_PERM);
        }
        let old_abs = cap.resolve(old_rel)?;
        let new_abs = cap.resolve(new_rel)?;
        let (old_idx, old_root, old_local) = self.route_confined(cap, &old_abs)?;
        let (new_idx, new_root, new_local) = self.route_confined(cap, &new_abs)?;
        if old_idx != new_idx || old_root != new_root {
            return Err(errno::ERR_NOSYS);
        }
        self.mounts[old_idx]
            .fs
            .rename_confined(&old_root, &old_local, &new_local)
    }

    /// Synchronizes the mount backing `cap` (requires [`DirRights::WRITE`]).
    pub fn sync(&mut self, cap: &DirCap) -> Result<(), i64> {
        cap.require(DirRights::WRITE)?;
        let abs = cap.root_path();
        let (idx, _) = self.route_path(&abs)?;
        self.mounts[idx].fs.sync()
    }

    /// Synchronizes every mounted filesystem.
    pub fn sync_all(&mut self) -> Result<(), i64> {
        for entry in &mut self.mounts {
            entry.fs.sync()?;
        }
        Ok(())
    }
}

// ============================================================================
// Lightweight in-memory TmpFs backend (useful for /tmp and tests)
// ============================================================================

#[derive(Clone, Debug)]
enum TmpNode {
    File(Vec<u8>),
    Dir(BTreeMap<String, TmpNode>),
}

/// Lightweight hierarchical in-memory filesystem implementing [`MountFs`].
#[derive(Clone, Debug)]
pub struct TmpFs {
    root: TmpNode,
}

impl Default for TmpFs {
    fn default() -> Self {
        Self::new()
    }
}

impl TmpFs {
    /// Creates an empty in-memory [`TmpFs`] with a root directory.
    pub fn new() -> Self {
        Self {
            root: TmpNode::Dir(BTreeMap::new()),
        }
    }

    fn split_components(path: &str) -> Result<Vec<&str>, i64> {
        if path.contains('\0') || path.contains('\\') {
            return Err(errno::ERR_INVAL);
        }
        let mut parts = Vec::new();
        for comp in path.split('/') {
            match comp {
                "" | "." => {}
                ".." => return Err(errno::ERR_PERM),
                name => parts.push(name),
            }
        }
        Ok(parts)
    }

    fn get_node(&self, parts: &[&str]) -> Result<&TmpNode, i64> {
        let mut cur = &self.root;
        for &comp in parts {
            match cur {
                TmpNode::Dir(map) => {
                    cur = map.get(comp).ok_or(errno::ERR_INVAL)?;
                }
                TmpNode::File(_) => return Err(errno::ERR_INVAL),
            }
        }
        Ok(cur)
    }

    fn get_dir_mut(&mut self, parts: &[&str]) -> Result<&mut BTreeMap<String, TmpNode>, i64> {
        let mut cur = &mut self.root;
        for &comp in parts {
            match cur {
                TmpNode::Dir(map) => {
                    cur = map.get_mut(comp).ok_or(errno::ERR_INVAL)?;
                }
                TmpNode::File(_) => return Err(errno::ERR_INVAL),
            }
        }
        match cur {
            TmpNode::Dir(map) => Ok(map),
            TmpNode::File(_) => Err(errno::ERR_INVAL),
        }
    }
}

impl MountFs for TmpFs {
    fn list_dir(&mut self, path: &str) -> Result<Vec<VfsDirEntry>, i64> {
        let parts = Self::split_components(path)?;
        match self.get_node(&parts)? {
            TmpNode::Dir(map) => {
                let mut out = Vec::with_capacity(map.len());
                for (name, node) in map {
                    match node {
                        TmpNode::File(bytes) => out.push(VfsDirEntry {
                            name: name.clone(),
                            size: bytes.len() as u64,
                            is_dir: false,
                        }),
                        TmpNode::Dir(_) => out.push(VfsDirEntry {
                            name: name.clone(),
                            size: 0,
                            is_dir: true,
                        }),
                    }
                }
                Ok(out)
            }
            TmpNode::File(_) => Err(errno::ERR_INVAL),
        }
    }

    fn stat(&mut self, path: &str) -> Result<VfsStat, i64> {
        let parts = Self::split_components(path)?;
        match self.get_node(&parts)? {
            TmpNode::File(bytes) => Ok(VfsStat {
                size: bytes.len() as u64,
                is_dir: false,
                mode: 0o100644,
            }),
            TmpNode::Dir(_) => Ok(VfsStat {
                size: 0,
                is_dir: true,
                mode: 0o040755,
            }),
        }
    }

    fn read_file(&mut self, path: &str) -> Result<Vec<u8>, i64> {
        let parts = Self::split_components(path)?;
        match self.get_node(&parts)? {
            TmpNode::File(bytes) => Ok(bytes.clone()),
            TmpNode::Dir(_) => Err(errno::ERR_INVAL),
        }
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> Result<(), i64> {
        let parts = Self::split_components(path)?;
        let (name, parent) = parts.split_last().ok_or(errno::ERR_INVAL)?;
        let dir = self.get_dir_mut(parent)?;
        if let Some(TmpNode::Dir(_)) = dir.get(*name) {
            return Err(errno::ERR_INVAL);
        }
        dir.insert((*name).to_string(), TmpNode::File(data.to_vec()));
        Ok(())
    }

    fn mkdir(&mut self, path: &str) -> Result<(), i64> {
        let parts = Self::split_components(path)?;
        let (name, parent) = parts.split_last().ok_or(errno::ERR_INVAL)?;
        let dir = self.get_dir_mut(parent)?;
        if dir.contains_key(*name) {
            return Err(errno::ERR_DUP_SLOT);
        }
        dir.insert((*name).to_string(), TmpNode::Dir(BTreeMap::new()));
        Ok(())
    }

    fn remove(&mut self, path: &str) -> Result<(), i64> {
        let parts = Self::split_components(path)?;
        let (name, parent) = parts.split_last().ok_or(errno::ERR_INVAL)?;
        let dir = self.get_dir_mut(parent)?;
        match dir.get(*name) {
            None => return Err(errno::ERR_INVAL),
            Some(TmpNode::Dir(children)) if !children.is_empty() => return Err(errno::ERR_BUSY),
            Some(_) => {}
        }
        dir.remove(*name);
        Ok(())
    }

    fn rename(&mut self, old: &str, new: &str) -> Result<(), i64> {
        let old_parts = Self::split_components(old)?;
        let new_parts = Self::split_components(new)?;
        let (old_name, old_parent) = old_parts.split_last().ok_or(errno::ERR_INVAL)?;
        let (new_name, new_parent) = new_parts.split_last().ok_or(errno::ERR_INVAL)?;

        if old_parts == new_parts {
            // Verify source exists.
            let _ = self.get_node(&old_parts)?;
            return Ok(());
        }

        // Prevent moving a directory into itself or its own descendant.
        if new_parts.len() > old_parts.len() && new_parts[..old_parts.len()] == old_parts[..] {
            return Err(errno::ERR_INVAL);
        }

        // Verify source exists and destination parent exists as a directory.
        let src_is_dir = matches!(self.get_node(&old_parts)?, TmpNode::Dir(_));
        match self.get_node(new_parent)? {
            TmpNode::Dir(dst_parent_map) => {
                if let Some(existing) = dst_parent_map.get(*new_name) {
                    match (src_is_dir, existing) {
                        (true, TmpNode::File(_)) | (false, TmpNode::Dir(_)) => {
                            return Err(errno::ERR_INVAL);
                        }
                        (true, TmpNode::Dir(m)) if !m.is_empty() => {
                            return Err(errno::ERR_BUSY);
                        }
                        _ => {}
                    }
                }
            }
            TmpNode::File(_) => return Err(errno::ERR_INVAL),
        }

        let node = self
            .get_dir_mut(old_parent)?
            .remove(*old_name)
            .ok_or(errno::ERR_INVAL)?;
        let dst_dir = self.get_dir_mut(new_parent)?;
        dst_dir.insert((*new_name).to_string(), node);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dir_rights_bitops() {
        let rw = DirRights::READ | DirRights::WRITE;
        assert!(rw.contains(DirRights::READ));
        assert!(rw.contains(DirRights::WRITE));
        assert!(!rw.contains(DirRights::DELETE));
        assert_eq!(rw & DirRights::READ, DirRights::READ);
        assert_eq!(rw.difference(DirRights::WRITE), DirRights::READ);
        assert!(DirRights::ALL.contains(
            DirRights::READ
                | DirRights::WRITE
                | DirRights::CREATE
                | DirRights::DELETE
                | DirRights::LIST
                | DirRights::EXEC
        ));
        assert_eq!(DirRights::from_bits_truncate(0xFFFF_FFFF), DirRights::ALL);
    }

    #[test]
    fn dircap_confinement_rejects_traversal_and_escapes() {
        let cap = DirCap::from_mount("/ext4", "var/www", DirRights::READ | DirRights::LIST)
            .expect("valid cap");
        assert_eq!(cap.root_path(), "/ext4/var/www");

        // Benign relative resolutions stay strictly confined.
        assert_eq!(cap.resolve("").unwrap(), "/ext4/var/www");
        assert_eq!(cap.resolve(".").unwrap(), "/ext4/var/www");
        assert_eq!(cap.resolve("index.html").unwrap(), "/ext4/var/www/index.html");
        assert_eq!(
            cap.resolve("./assets//css/app.css").unwrap(),
            "/ext4/var/www/assets/css/app.css"
        );
        assert_eq!(
            cap.resolve("a/b/../c.txt").unwrap(),
            "/ext4/var/www/a/c.txt"
        );
        assert_eq!(
            cap.resolve_mount_local("a/b/../c.txt").unwrap(),
            "/var/www/a/c.txt"
        );

        // Traversal escape attacks are strictly rejected.
        assert_eq!(cap.resolve(".."), Err(errno::ERR_PERM));
        assert_eq!(cap.resolve("../secret"), Err(errno::ERR_PERM));
        assert_eq!(cap.resolve("../../etc/shadow"), Err(errno::ERR_PERM));
        assert_eq!(cap.resolve("a/../../b"), Err(errno::ERR_PERM));
        assert_eq!(cap.resolve("a/b/../../../c"), Err(errno::ERR_PERM));

        // Absolute path escape attempts are strictly rejected.
        assert_eq!(cap.resolve("/etc/shadow"), Err(errno::ERR_PERM));
        assert_eq!(cap.resolve("/ext4/var/www/index.html"), Err(errno::ERR_PERM));
        assert_eq!(cap.resolve("//etc/passwd"), Err(errno::ERR_PERM));

        // Mixed slashes / backslashes are strictly rejected.
        assert_eq!(cap.resolve("a\\b"), Err(errno::ERR_PERM));
        assert_eq!(cap.resolve("..\\..\\etc\\shadow"), Err(errno::ERR_PERM));
        assert_eq!(cap.resolve("a/..\\..\\b"), Err(errno::ERR_PERM));

        // Null bytes are strictly rejected.
        assert_eq!(cap.resolve("index.html\0.png"), Err(errno::ERR_INVAL));
        assert_eq!(cap.resolve("\0"), Err(errno::ERR_INVAL));
    }

    #[test]
    fn dircap_monotonic_attenuation_prevents_escalation_and_escape() {
        let var_cap =
            DirCap::from_mount("/ext4", "var", DirRights::READ | DirRights::WRITE).unwrap();
        assert_eq!(var_cap.root_path(), "/ext4/var");

        // Derive read-only cap for httpd under /ext4/var/www.
        let www_cap = var_cap
            .attenuate("www", DirRights::READ | DirRights::LIST)
            .unwrap();
        assert_eq!(www_cap.root_path(), "/ext4/var/www");
        // LIST was NOT in var_cap, so monotonic attenuation MUST NOT grant LIST!
        assert_eq!(www_cap.rights(), DirRights::READ);

        // Even requesting DirRights::ALL cannot escalate beyond READ.
        let child_cap = www_cap.attenuate("static", DirRights::ALL).unwrap();
        assert_eq!(child_cap.root_path(), "/ext4/var/www/static");
        assert_eq!(child_cap.rights(), DirRights::READ);

        // Strict attenuation explicitly rejects rights escalation with ERR_PERM.
        assert_eq!(
            www_cap.attenuate_strict("static", DirRights::READ | DirRights::WRITE),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            www_cap.attenuate_strict("static", DirRights::READ).unwrap().rights(),
            DirRights::READ
        );

        // Attenuating with an escape path fails immediately.
        assert_eq!(www_cap.attenuate("..", DirRights::READ), Err(errno::ERR_PERM));
        assert_eq!(
            www_cap.attenuate("../db", DirRights::READ),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            www_cap.attenuate("/etc", DirRights::READ),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            www_cap.attenuate("a\\..\\b", DirRights::READ),
            Err(errno::ERR_PERM)
        );
    }

    #[test]
    fn mount_table_multi_mount_routing_and_rights_enforcement() {
        let mut table = MountTable::new();
        let ext4_root = table.mount("/ext4", Box::new(TmpFs::new())).unwrap();
        let fat_root = table.mount("/fat", Box::new(TmpFs::new())).unwrap();
        let tmp_root = table.mount("/tmp", Box::new(TmpFs::new())).unwrap();
        let nested_root = table.mount("/tmp/sub", Box::new(TmpFs::new())).unwrap();

        // Duplicate mount rejected.
        assert_eq!(
            table.mount("/tmp", Box::new(TmpFs::new())),
            Err(errno::ERR_DUP_SLOT)
        );

        // Populate /ext4/var/www and /ext4/var/secret.
        table.mkdir(&ext4_root, "var").unwrap();
        table.mkdir(&ext4_root, "var/www").unwrap();
        table
            .write_file(&ext4_root, "var/www/index.html", b"<h1>hello</h1>")
            .unwrap();
        table
            .write_file(&ext4_root, "var/secret.key", b"top-secret")
            .unwrap();

        // Populate /fat and /tmp and /tmp/sub independently.
        table
            .write_file(&fat_root, "BOOT.CFG", b"kernel=cairn")
            .unwrap();
        table
            .write_file(&tmp_root, "scratch.txt", b"in-tmp")
            .unwrap();
        table
            .write_file(&nested_root, "inner.txt", b"in-sub-mount")
            .unwrap();

        // Longest-prefix mount routing: /tmp/sub/inner.txt goes to nested_root, not /tmp.
        assert_eq!(
            table.read_file(&tmp_root, "sub/inner.txt").unwrap(),
            b"in-sub-mount"
        );
        assert_eq!(table.read_file(&tmp_root, "scratch.txt").unwrap(), b"in-tmp");
        assert_eq!(
            table.read_file(&fat_root, "BOOT.CFG").unwrap(),
            b"kernel=cairn"
        );

        // Boundary check: /tmp2 must NOT match /tmp.
        let bogus_cap = DirCap::new("/tmp2", DirRights::ALL).unwrap();
        assert_eq!(table.stat(&bogus_cap, ""), Err(errno::ERR_INVAL));

        // Attenuated httpd capability confined to /ext4/var/www with READ | LIST only.
        let httpd_cap = ext4_root
            .attenuate("var/www", DirRights::READ | DirRights::LIST)
            .unwrap();
        assert_eq!(
            table.read_file(&httpd_cap, "index.html").unwrap(),
            b"<h1>hello</h1>"
        );
        let listing = table.list_dir(&httpd_cap, "").unwrap();
        assert_eq!(listing.len(), 1);
        assert_eq!(listing[0].name, "index.html");

        // httpd CANNOT escape to /ext4/var/secret.key or /fat/BOOT.CFG.
        assert_eq!(
            table.read_file(&httpd_cap, "../secret.key"),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            table.read_file(&httpd_cap, "../../../fat/BOOT.CFG"),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            table.read_file(&httpd_cap, "/ext4/var/secret.key"),
            Err(errno::ERR_PERM)
        );

        // httpd CANNOT write, create, delete, or rename.
        assert_eq!(
            table.write_file(&httpd_cap, "index.html", b"pwned"),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            table.write_file(&httpd_cap, "new.html", b"x"),
            Err(errno::ERR_PERM)
        );
        assert_eq!(table.mkdir(&httpd_cap, "dir"), Err(errno::ERR_PERM));
        assert_eq!(table.remove(&httpd_cap, "index.html"), Err(errno::ERR_PERM));
        assert_eq!(
            table.rename(&httpd_cap, "index.html", "old.html"),
            Err(errno::ERR_PERM)
        );

        // WRITE-only (without CREATE) can overwrite existing file, NOT create new file.
        let overwrite_only = ext4_root
            .attenuate("var/www", DirRights::WRITE)
            .unwrap();
        assert_eq!(
            table.write_file(&overwrite_only, "index.html", b"<h1>v2</h1>"),
            Ok(())
        );
        assert_eq!(
            table.write_file(&overwrite_only, "brand_new.html", b"nope"),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            table.stat(&overwrite_only, "index.html"),
            Err(errno::ERR_PERM)
        );
        assert_eq!(
            table.read_file(&httpd_cap, "index.html").unwrap(),
            b"<h1>v2</h1>"
        );

        // Rename & remove work with proper rights; cross-mount rename rejected.
        table.rename(&ext4_root, "var/www/index.html", "var/www/home.html").unwrap();
        assert_eq!(
            table.read_file(&httpd_cap, "home.html").unwrap(),
            b"<h1>v2</h1>"
        );
        let root_all = DirCap::new("/", DirRights::ALL).unwrap();
        assert_eq!(
            table.rename(&root_all, "ext4/var/www/home.html", "tmp/home.html"),
            Err(errno::ERR_NOSYS)
        );

        // Unmount works cleanly.
        assert!(table.unmount("/fat").is_ok());
        assert_eq!(table.stat(&fat_root, "BOOT.CFG"), Err(errno::ERR_INVAL));
    }

    #[test]
    fn root_mount_fallback_tricky_traversals_and_tmpfs_invariants() {
        let root_cap = DirCap::new("/", DirRights::ALL).unwrap();
        assert_eq!(root_cap.root_path(), "/");
        assert_eq!(root_cap.resolve("").unwrap(), "/");
        assert_eq!(root_cap.resolve("a/b").unwrap(), "/a/b");
        assert_eq!(root_cap.resolve(".."), Err(errno::ERR_PERM));

        let sub = root_cap.attenuate("var/www", DirRights::READ).unwrap();
        assert_eq!(sub.root_path(), "/var/www");
        assert_eq!(sub.resolve("./../secret"), Err(errno::ERR_PERM));
        assert_eq!(sub.resolve("a/./../../b"), Err(errno::ERR_PERM));
        assert_eq!(sub.resolve("foo//..//..//bar"), Err(errno::ERR_PERM));
        assert_eq!(sub.resolve("/."), Err(errno::ERR_PERM));
        assert_eq!(sub.resolve("a/b\\c"), Err(errno::ERR_PERM));
        assert_eq!(sub.resolve("ok\0bad"), Err(errno::ERR_INVAL));

        let mut table = MountTable::new();
        let root_mnt = table.mount("/", Box::new(TmpFs::new())).unwrap();
        table.mkdir(&root_mnt, "dir").unwrap();
        table.mkdir(&root_mnt, "dir/sub").unwrap();
        table.write_file(&root_mnt, "dir/sub/f.txt", b"hi").unwrap();
        assert_eq!(table.remove(&root_mnt, "dir/sub"), Err(errno::ERR_BUSY));
        assert_eq!(
            table.rename(&root_mnt, "dir", "dir/sub/loop"),
            Err(errno::ERR_INVAL)
        );
        table.remove(&root_mnt, "dir/sub/f.txt").unwrap();
        table.remove(&root_mnt, "dir/sub").unwrap();
        table.remove(&root_mnt, "dir").unwrap();
        assert!(table.sync_all().is_ok());
    }
}
