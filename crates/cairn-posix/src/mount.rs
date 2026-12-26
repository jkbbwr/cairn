//! Capability-scoped mount and clock traits, path confinement, and an in-memory `MemMount`.

use alloc::collections::BTreeMap;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::errno::{
    Dirent, EACCES, EEXIST, EINVAL, EISDIR, ENOENT, ENOSPC, ENOTDIR, ENOTEMPTY, EPERM,
    PosixResult, S_IFDIR, S_IFREG, Stat,
};

/// Capability-scoped filesystem mount delegated to a domain's `PosixEnv`.
pub trait PosixMount {
    fn stat(&mut self, path: &str) -> PosixResult<Stat>;
    fn list_dir(&mut self, path: &str) -> PosixResult<Vec<Dirent>>;
    fn create_file(&mut self, path: &str) -> PosixResult<u64>;
    fn read_at(&mut self, ino: u64, offset: u64, dst: &mut [u8]) -> PosixResult<usize>;
    fn write_at(&mut self, ino: u64, offset: u64, src: &[u8]) -> PosixResult<usize>;
    fn truncate(&mut self, ino: u64, new_size: u64) -> PosixResult<()>;
    fn stat_ino(&mut self, ino: u64) -> PosixResult<Stat>;
    fn mkdir(&mut self, path: &str) -> PosixResult<()>;
    fn unlink(&mut self, path: &str) -> PosixResult<()>;
}

/// Monotonic clock capability delegated to a domain's `PosixEnv`.
pub trait PosixClock {
    fn monotonic_ns(&mut self) -> u64;
}

/// Deterministic virtual monotonic clock for host tests and isolated sandboxes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct VirtualClock {
    now_ns: u64,
}

impl VirtualClock {
    #[inline]
    pub const fn new(start_ns: u64) -> Self {
        Self { now_ns: start_ns }
    }

    #[inline]
    pub fn advance(&mut self, delta_ns: u64) {
        self.now_ns = self.now_ns.saturating_add(delta_ns);
    }

    #[inline]
    pub fn set(&mut self, now_ns: u64) {
        self.now_ns = now_ns;
    }
}

impl PosixClock for VirtualClock {
    #[inline]
    fn monotonic_ns(&mut self) -> u64 {
        self.now_ns
    }
}

/// Normalize `rel_or_abs` relative to `base_dir` while strictly confining traversal
/// inside the capability root `"/"`.
///
/// - Collapses `.` and duplicate `/` into canonical `"/a/b"` or `"/"`.
/// - Returns `Err(ENOENT)` for an empty pathname and `Err(EINVAL)` if a NUL byte is present.
/// - Returns `Err(EACCES)` whenever any `..` step attempts to traverse above `"/"`.
pub fn confine_path(base_dir: &str, rel_or_abs: &str) -> PosixResult<String> {
    if rel_or_abs.is_empty() {
        return Err(ENOENT);
    }
    if base_dir.as_bytes().contains(&0) || rel_or_abs.as_bytes().contains(&0) {
        return Err(EINVAL);
    }

    let mut parts: Vec<&str> = Vec::new();

    if !rel_or_abs.starts_with('/') {
        for seg in base_dir.split('/') {
            match seg {
                "" | "." => {}
                ".." => {
                    if parts.pop().is_none() {
                        return Err(EACCES);
                    }
                }
                other => parts.push(other),
            }
        }
    }

    for seg in rel_or_abs.split('/') {
        match seg {
            "" | "." => {}
            ".." => {
                if parts.pop().is_none() {
                    return Err(EACCES);
                }
            }
            other => parts.push(other),
        }
    }

    if parts.is_empty() {
        Ok(String::from("/"))
    } else {
        let mut out = String::new();
        for seg in parts {
            out.push('/');
            out.push_str(seg);
        }
        Ok(out)
    }
}

/// Confine a path strictly within a specific directory capability root (`dir_root`).
///
/// Used by `openat(dirfd, ...)` when `dirfd != AT_FDCWD`: absolute paths and any `..`
/// traversal attempting to escape `dir_root` fail with `Err(EACCES)`.
pub(crate) fn confine_under_dirfd(dir_root: &str, path: &str) -> PosixResult<String> {
    if path.is_empty() {
        return Err(ENOENT);
    }
    if path.starts_with('/') {
        return Err(EACCES);
    }
    let rel = confine_path("/", path)?;
    let root = confine_path("/", dir_root)?;
    if root == "/" {
        Ok(rel)
    } else if rel == "/" {
        Ok(root)
    } else {
        let mut out = String::with_capacity(root.len() + rel.len());
        out.push_str(&root);
        out.push_str(&rel);
        Ok(out)
    }
}

enum MemNode {
    Dir { ino: u64 },
    File { ino: u64, data: Vec<u8> },
}

/// In-memory capability mount suitable for host tests and ephemeral `/tmp`-style scratch mounts.
pub struct MemMount {
    next_ino: u64,
    nodes: BTreeMap<u64, MemNode>,
    paths: BTreeMap<String, u64>,
}

impl Default for MemMount {
    fn default() -> Self {
        Self::new()
    }
}

impl MemMount {
    pub fn new() -> Self {
        let mut nodes = BTreeMap::new();
        let mut paths = BTreeMap::new();
        nodes.insert(1, MemNode::Dir { ino: 1 });
        paths.insert(String::from("/"), 1);
        Self {
            next_ino: 2,
            nodes,
            paths,
        }
    }

    fn alloc_ino(&mut self) -> u64 {
        let ino = self.next_ino;
        self.next_ino += 1;
        ino
    }

    fn split_parent(canonical: &str) -> Option<(&str, &str)> {
        if canonical == "/" {
            return None;
        }
        let slash = canonical.rfind('/')?;
        let parent = if slash == 0 { "/" } else { &canonical[..slash] };
        let name = &canonical[slash + 1..];
        Some((parent, name))
    }

    fn ensure_ancestors_are_dirs(&self, canonical: &str) -> PosixResult<()> {
        if canonical == "/" {
            return Ok(());
        }
        let mut prefix = String::new();
        let mut segs = canonical[1..].split('/').peekable();
        while let Some(seg) = segs.next() {
            if segs.peek().is_none() {
                break;
            }
            prefix.push('/');
            prefix.push_str(seg);
            let &ino = self.paths.get(&prefix).ok_or(ENOENT)?;
            match self.nodes.get(&ino) {
                Some(MemNode::Dir { .. }) => {}
                Some(MemNode::File { .. }) => return Err(ENOTDIR),
                None => return Err(ENOENT),
            }
        }
        Ok(())
    }

    fn verify_parent_dir(&self, canonical: &str) -> PosixResult<()> {
        self.ensure_ancestors_are_dirs(canonical)?;
        let (parent, _) = Self::split_parent(canonical).ok_or(EINVAL)?;
        let &parent_ino = self.paths.get(parent).ok_or(ENOENT)?;
        match self.nodes.get(&parent_ino) {
            Some(MemNode::Dir { .. }) => Ok(()),
            Some(MemNode::File { .. }) => Err(ENOTDIR),
            None => Err(ENOENT),
        }
    }

    fn dir_has_children(&self, canonical: &str) -> bool {
        let prefix = if canonical == "/" {
            String::from("/")
        } else {
            let mut p = String::with_capacity(canonical.len() + 1);
            p.push_str(canonical);
            p.push('/');
            p
        };
        self.paths
            .keys()
            .any(|k| k != canonical && k.starts_with(&prefix))
    }
}

impl PosixMount for MemMount {
    fn stat(&mut self, path: &str) -> PosixResult<Stat> {
        let canonical = confine_path("/", path)?;
        if let Some(&ino) = self.paths.get(&canonical) {
            self.stat_ino(ino)
        } else {
            self.ensure_ancestors_are_dirs(&canonical)?;
            Err(ENOENT)
        }
    }

    fn list_dir(&mut self, path: &str) -> PosixResult<Vec<Dirent>> {
        let canonical = confine_path("/", path)?;
        let &ino = match self.paths.get(&canonical) {
            Some(ino) => ino,
            None => {
                self.ensure_ancestors_are_dirs(&canonical)?;
                return Err(ENOENT);
            }
        };
        match self.nodes.get(&ino) {
            Some(MemNode::Dir { .. }) => {}
            Some(MemNode::File { .. }) => return Err(ENOTDIR),
            None => return Err(ENOENT),
        }

        let prefix = if canonical == "/" {
            String::from("/")
        } else {
            let mut p = String::with_capacity(canonical.len() + 1);
            p.push_str(&canonical);
            p.push('/');
            p
        };

        let mut entries = Vec::new();
        for (p, &child_ino) in &self.paths {
            if p == &canonical {
                continue;
            }
            if let Some(rest) = p.strip_prefix(&prefix)
                && !rest.is_empty()
                && !rest.contains('/')
            {
                let is_dir = matches!(self.nodes.get(&child_ino), Some(MemNode::Dir { .. }));
                entries.push(Dirent {
                    d_ino: child_ino,
                    d_name: rest.to_string(),
                    is_dir,
                });
            }
        }
        Ok(entries)
    }

    fn create_file(&mut self, path: &str) -> PosixResult<u64> {
        let canonical = confine_path("/", path)?;
        if canonical == "/" {
            return Err(EISDIR);
        }
        if let Some(&existing) = self.paths.get(&canonical) {
            return match self.nodes.get(&existing) {
                Some(MemNode::Dir { .. }) => Err(EISDIR),
                _ => Err(EEXIST),
            };
        }
        self.verify_parent_dir(&canonical)?;
        let ino = self.alloc_ino();
        self.nodes.insert(
            ino,
            MemNode::File {
                ino,
                data: Vec::new(),
            },
        );
        self.paths.insert(canonical, ino);
        Ok(ino)
    }

    fn read_at(&mut self, ino: u64, offset: u64, dst: &mut [u8]) -> PosixResult<usize> {
        match self.nodes.get(&ino) {
            Some(MemNode::File { data, .. }) => {
                let Ok(start) = usize::try_from(offset) else {
                    return Ok(0);
                };
                if start >= data.len() {
                    return Ok(0);
                }
                let avail = data.len() - start;
                let n = dst.len().min(avail);
                dst[..n].copy_from_slice(&data[start..start + n]);
                Ok(n)
            }
            Some(MemNode::Dir { .. }) => Err(EISDIR),
            None => Err(ENOENT),
        }
    }

    fn write_at(&mut self, ino: u64, offset: u64, src: &[u8]) -> PosixResult<usize> {
        match self.nodes.get_mut(&ino) {
            Some(MemNode::File { data, .. }) => {
                let start = usize::try_from(offset).map_err(|_| ENOSPC)?;
                let end = start.checked_add(src.len()).ok_or(ENOSPC)?;
                if end > data.len() {
                    data.resize(end, 0);
                }
                data[start..end].copy_from_slice(src);
                Ok(src.len())
            }
            Some(MemNode::Dir { .. }) => Err(EISDIR),
            None => Err(ENOENT),
        }
    }

    fn truncate(&mut self, ino: u64, new_size: u64) -> PosixResult<()> {
        match self.nodes.get_mut(&ino) {
            Some(MemNode::File { data, .. }) => {
                let len = usize::try_from(new_size).map_err(|_| ENOSPC)?;
                data.resize(len, 0);
                Ok(())
            }
            Some(MemNode::Dir { .. }) => Err(EISDIR),
            None => Err(ENOENT),
        }
    }

    fn stat_ino(&mut self, ino: u64) -> PosixResult<Stat> {
        match self.nodes.get(&ino) {
            Some(MemNode::Dir { ino }) => Ok(Stat {
                st_ino: *ino,
                st_mode: S_IFDIR | 0o755,
                st_nlink: 2,
                st_size: 0,
            }),
            Some(MemNode::File { ino, data }) => Ok(Stat {
                st_ino: *ino,
                st_mode: S_IFREG | 0o644,
                st_nlink: 1,
                st_size: data.len() as u64,
            }),
            None => Err(ENOENT),
        }
    }

    fn mkdir(&mut self, path: &str) -> PosixResult<()> {
        let canonical = confine_path("/", path)?;
        if canonical == "/" || self.paths.contains_key(&canonical) {
            return Err(EEXIST);
        }
        self.verify_parent_dir(&canonical)?;
        let ino = self.alloc_ino();
        self.nodes.insert(ino, MemNode::Dir { ino });
        self.paths.insert(canonical, ino);
        Ok(())
    }

    fn unlink(&mut self, path: &str) -> PosixResult<()> {
        let canonical = confine_path("/", path)?;
        if canonical == "/" {
            return Err(EPERM);
        }
        let &ino = match self.paths.get(&canonical) {
            Some(ino) => ino,
            None => {
                self.ensure_ancestors_are_dirs(&canonical)?;
                return Err(ENOENT);
            }
        };
        if matches!(self.nodes.get(&ino), Some(MemNode::Dir { .. }))
            && self.dir_has_children(&canonical)
        {
            return Err(ENOTEMPTY);
        }
        self.paths.remove(&canonical);
        self.nodes.remove(&ino);
        Ok(())
    }
}
