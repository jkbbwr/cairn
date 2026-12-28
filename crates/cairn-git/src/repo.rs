//! High-level Git repository operations over a generic [`GitFs`] trait,
//! plus an in-memory [`MemGitFs`] for 100% `#![no_std]` unit testing.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt::Write as _;

use crate::error::{GitError, GitResult};
use crate::index::{Index, IndexEntry, is_safe_worktree_path};
use crate::object::{
    Commit, GitObject, MODE_BLOB, MODE_TREE, ObjectKind, Signature, TreeEntry, encode_tree,
    is_safe_tree_entry_name, parse_tree,
};
use crate::pack::unpack_packfile_with_external;
use crate::sha1::Oid;

/// Validate a Git branch name (e.g. `main`, `feature/foo`) against path traversal and control bytes.
pub fn is_safe_branch_name(name: &str) -> bool {
    if name.is_empty()
        || name.starts_with('/')
        || name.ends_with('/')
        || name.contains('\\')
        || name.contains('\0')
        || name.contains("..")
        || name.bytes().any(|b| {
            b < 0x20
                || b == 0x7f
                || b == b' '
                || matches!(b, b'~' | b'^' | b':' | b'?' | b'*' | b'[')
        })
    {
        return false;
    }
    name.split('/').all(|seg| {
        !seg.is_empty()
            && seg != "."
            && seg != ".."
            && !seg.starts_with('.')
            && !seg.ends_with(".lock")
    })
}

/// Validate a Git reference path (e.g. `refs/heads/main`, `refs/tags/v1.0`, `HEAD`) against traversal.
pub fn is_safe_ref_name(ref_name: &str) -> bool {
    if ref_name == "HEAD" {
        return true;
    }
    if let Some(rest) = ref_name.strip_prefix("refs/") {
        is_safe_branch_name(rest)
    } else {
        false
    }
}

/// Directory entry returned by [`GitFs::list_dir`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FsDirEntry {
    pub name: String,
    pub is_dir: bool,
    pub size: u64,
}

/// Abstract filesystem backend for [`Repository`].
///
/// Implemented by [`MemGitFs`] for host/unit tests and by `cairn::std::fs` in `userspace/git`.
pub trait GitFs {
    fn read_file(&self, path: &str) -> GitResult<Vec<u8>>;
    fn write_file(&mut self, path: &str, data: &[u8]) -> GitResult<()>;
    fn remove_file(&mut self, path: &str) -> GitResult<()>;
    fn create_dir_all(&mut self, path: &str) -> GitResult<()>;
    fn exists(&self, path: &str) -> bool;
    fn is_dir(&self, path: &str) -> bool;
    fn list_dir(&self, path: &str) -> GitResult<Vec<FsDirEntry>>;
}

/// Normalize a path into a clean `/`-separated canonical string without `.` or duplicate slashes.
fn norm_path(path: &str) -> String {
    let leading_slash = path.starts_with('/');
    let mut parts: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            parts.pop();
        } else {
            parts.push(seg);
        }
    }
    let joined = parts.join("/");
    if leading_slash {
        if joined.is_empty() {
            String::from("/")
        } else {
            format!("/{joined}")
        }
    } else {
        joined
    }
}

fn join_path(base: &str, rel: &str) -> String {
    let b = base.trim_end_matches('/');
    let r = rel.trim_start_matches('/');
    if b.is_empty() {
        norm_path(r)
    } else if r.is_empty() {
        norm_path(b)
    } else {
        norm_path(&format!("{b}/{r}"))
    }
}

fn parent_dir(path: &str) -> Option<&str> {
    let trimmed = path.trim_end_matches('/');
    let idx = trimmed.rfind('/')?;
    if idx == 0 {
        Some("/")
    } else {
        Some(&trimmed[..idx])
    }
}

/// Pure in-memory [`GitFs`] implementation for `#![no_std]` and host testing.
#[derive(Clone, Debug, Default)]
pub struct MemGitFs {
    files: BTreeMap<String, Vec<u8>>,
    dirs: BTreeSet<String>,
}

impl MemGitFs {
    pub fn new() -> Self {
        let mut dirs = BTreeSet::new();
        dirs.insert(String::from(""));
        dirs.insert(String::from("/"));
        Self {
            files: BTreeMap::new(),
            dirs,
        }
    }
}

impl GitFs for MemGitFs {
    fn read_file(&self, path: &str) -> GitResult<Vec<u8>> {
        let p = norm_path(path);
        self.files
            .get(&p)
            .cloned()
            .ok_or_else(|| GitError::NotFound(p))
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> GitResult<()> {
        let p = norm_path(path);
        if let Some(parent) = parent_dir(&p) {
            self.create_dir_all(parent)?;
        }
        self.dirs.remove(&p);
        self.files.insert(p, data.to_vec());
        Ok(())
    }

    fn remove_file(&mut self, path: &str) -> GitResult<()> {
        let p = norm_path(path);
        if self.files.remove(&p).is_some() || self.dirs.remove(&p) {
            Ok(())
        } else {
            Err(GitError::NotFound(p))
        }
    }

    fn create_dir_all(&mut self, path: &str) -> GitResult<()> {
        let p = norm_path(path);
        if p.is_empty() || p == "/" {
            self.dirs.insert(p);
            return Ok(());
        }
        let leading = p.starts_with('/');
        let mut cur = String::new();
        for seg in p.split('/') {
            if seg.is_empty() {
                continue;
            }
            if leading || !cur.is_empty() {
                cur.push('/');
            }
            cur.push_str(seg);
            self.dirs.insert(cur.clone());
        }
        Ok(())
    }

    fn exists(&self, path: &str) -> bool {
        let p = norm_path(path);
        self.files.contains_key(&p) || self.dirs.contains(&p)
    }

    fn is_dir(&self, path: &str) -> bool {
        let p = norm_path(path);
        self.dirs.contains(&p)
    }

    fn list_dir(&self, path: &str) -> GitResult<Vec<FsDirEntry>> {
        let p = norm_path(path);
        if !self.dirs.contains(&p) {
            return Err(GitError::NotFound(p));
        }
        let prefix = if p.is_empty() {
            String::new()
        } else if p == "/" {
            String::from("/")
        } else {
            format!("{p}/")
        };

        let mut seen: BTreeMap<String, FsDirEntry> = BTreeMap::new();

        for (fp, data) in &self.files {
            if let Some(rest) = fp.strip_prefix(&prefix) {
                if rest.is_empty() {
                    continue;
                }
                if let Some((dir_name, _)) = rest.split_once('/') {
                    seen.entry(String::from(dir_name)).or_insert(FsDirEntry {
                        name: String::from(dir_name),
                        is_dir: true,
                        size: 0,
                    });
                } else {
                    seen.insert(
                        String::from(rest),
                        FsDirEntry {
                            name: String::from(rest),
                            is_dir: false,
                            size: data.len() as u64,
                        },
                    );
                }
            }
        }

        for dp in &self.dirs {
            if dp == &p {
                continue;
            }
            if let Some(rest) = dp.strip_prefix(&prefix) {
                if rest.is_empty() {
                    continue;
                }
                let child = rest.split('/').next().unwrap_or(rest);
                if !child.is_empty() {
                    seen.entry(String::from(child)).or_insert(FsDirEntry {
                        name: String::from(child),
                        is_dir: true,
                        size: 0,
                    });
                }
            }
        }

        Ok(seen.into_values().collect())
    }
}

/// Current state of `.git/HEAD`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum HeadState {
    Branch { name: String, oid: Option<Oid> },
    Detached(Oid),
}

/// Working tree + staging status summary returned by [`Repository::status`].
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RepoStatus {
    pub branch: Option<String>,
    pub head_oid: Option<Oid>,
    pub staged_added: Vec<String>,
    pub staged_modified: Vec<String>,
    pub staged_deleted: Vec<String>,
    pub unstaged_modified: Vec<String>,
    pub unstaged_deleted: Vec<String>,
    pub untracked: Vec<String>,
}

impl RepoStatus {
    pub fn is_clean(&self) -> bool {
        self.staged_added.is_empty()
            && self.staged_modified.is_empty()
            && self.staged_deleted.is_empty()
            && self.unstaged_modified.is_empty()
            && self.unstaged_deleted.is_empty()
            && self.untracked.is_empty()
    }
}

/// Diff entry for a single file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FileDiff {
    pub path: String,
    pub old_content: Option<Vec<u8>>,
    pub new_content: Option<Vec<u8>>,
}

/// Output returned by [`Repository::show`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ShowOutput {
    Commit {
        oid: Oid,
        commit: Commit,
        diffs: Vec<FileDiff>,
    },
    Tree {
        oid: Oid,
        entries: Vec<TreeEntry>,
    },
    Blob {
        oid: Oid,
        data: Vec<u8>,
    },
    Tag {
        oid: Oid,
        data: Vec<u8>,
    },
}

/// High-level Git repository handle parameterized over any [`GitFs`].
pub struct Repository<F: GitFs> {
    fs: F,
    root: String,
}

impl<F: GitFs> Repository<F> {
    /// Initialize a new Git repository at `root` (with default branch `main`).
    pub fn init(mut fs: F, root: &str) -> GitResult<Self> {
        let root_norm = norm_path(root);
        let git_dir = join_path(&root_norm, ".git");
        fs.create_dir_all(&join_path(&git_dir, "objects/info"))?;
        fs.create_dir_all(&join_path(&git_dir, "objects/pack"))?;
        fs.create_dir_all(&join_path(&git_dir, "refs/heads"))?;
        fs.create_dir_all(&join_path(&git_dir, "refs/tags"))?;

        let head_path = join_path(&git_dir, "HEAD");
        if !fs.exists(&head_path) {
            fs.write_file(&head_path, b"ref: refs/heads/main\n")?;
        }
        let cfg_path = join_path(&git_dir, "config");
        if !fs.exists(&cfg_path) {
            fs.write_file(
                &cfg_path,
                b"[core]\n\trepositoryformatversion = 0\n\tfilemode = false\n\tbare = false\n",
            )?;
        }

        Ok(Self {
            fs,
            root: root_norm,
        })
    }

    /// Open an existing Git repository at `root`.
    pub fn open(fs: F, root: &str) -> GitResult<Self> {
        let root_norm = norm_path(root);
        let head_path = join_path(&root_norm, ".git/HEAD");
        if !fs.exists(&head_path) {
            return Err(GitError::NotARepo);
        }
        Ok(Self {
            fs,
            root: root_norm,
        })
    }

    /// Borrow the underlying filesystem.
    pub fn fs(&self) -> &F {
        &self.fs
    }

    /// Mutably borrow the underlying filesystem.
    pub fn fs_mut(&mut self) -> &mut F {
        &mut self.fs
    }

    /// Repository working-tree root path.
    pub fn root(&self) -> &str {
        &self.root
    }

    fn git_path(&self, rel: &str) -> String {
        join_path(&join_path(&self.root, ".git"), rel)
    }

    fn work_path(&self, rel: &str) -> String {
        join_path(&self.root, rel)
    }

    fn safe_work_path(&self, rel: &str) -> GitResult<String> {
        if !is_safe_worktree_path(rel) {
            return Err(GitError::InvalidObject("unsafe working-tree path"));
        }
        let abs = self.work_path(rel);
        let suffix = if self.root.is_empty() {
            if abs.starts_with('/') {
                return Err(GitError::InvalidObject("path escapes repository root"));
            }
            abs.as_str()
        } else if self.root == "/" {
            match abs.strip_prefix('/') {
                Some(s) if !s.is_empty() => s,
                _ => return Err(GitError::InvalidObject("path escapes repository root")),
            }
        } else {
            let prefix = format!("{}/", self.root);
            match abs.strip_prefix(&prefix) {
                Some(s) if !s.is_empty() => s,
                _ => return Err(GitError::InvalidObject("path escapes repository root")),
            }
        };
        if suffix.split('/').any(|seg| seg.eq_ignore_ascii_case(".git")) {
            return Err(GitError::InvalidObject("path targets .git directory"));
        }
        Ok(abs)
    }

    fn safe_ref_path(&self, ref_name: &str, require_refs_namespace: bool) -> GitResult<String> {
        let valid = if require_refs_namespace {
            ref_name.starts_with("refs/") && is_safe_ref_name(ref_name)
        } else {
            is_safe_ref_name(ref_name)
        };
        if !valid {
            return Err(GitError::InvalidRef(String::from(ref_name)));
        }
        let path = self.git_path(ref_name);
        let expected_base = if require_refs_namespace {
            self.git_path("refs")
        } else {
            self.git_path("")
        };
        let prefix = if expected_base.is_empty() {
            String::new()
        } else if expected_base == "/" {
            String::from("/")
        } else {
            format!("{expected_base}/")
        };
        if !path.starts_with(&prefix) || path.len() <= prefix.len() {
            return Err(GitError::InvalidRef(String::from(ref_name)));
        }
        Ok(path)
    }

    fn object_path(&self, oid: &Oid) -> String {
        let hex = oid.to_hex();
        self.git_path(&format!("objects/{}/{}", &hex[..2], &hex[2..]))
    }

    /// Hash an object and optionally write it to `.git/objects/`.
    pub fn hash_object(&mut self, kind: ObjectKind, data: &[u8], write: bool) -> GitResult<Oid> {
        let obj = GitObject::new(kind, data.to_vec());
        let oid = obj.oid();
        if write {
            self.write_object(&obj)?;
        }
        Ok(oid)
    }

    /// Write a loose Git object to `.git/objects/xx/yyyy...` if not already present.
    pub fn write_object(&mut self, obj: &GitObject) -> GitResult<Oid> {
        let oid = obj.oid();
        let path = self.object_path(&oid);
        if !self.fs.exists(&path) {
            if let Some(parent) = parent_dir(&path) {
                self.fs.create_dir_all(parent)?;
            }
            let compressed = obj.encode_loose();
            self.fs.write_file(&path, &compressed)?;
        }
        Ok(oid)
    }

    /// Read a loose Git object by its full [`Oid`].
    pub fn read_object(&self, oid: &Oid) -> GitResult<GitObject> {
        let path = self.object_path(oid);
        let compressed = self
            .fs
            .read_file(&path)
            .map_err(|_| GitError::NotFound(format!("object {}", oid.to_hex())))?;
        let obj = GitObject::decode_loose(&compressed)?;
        if obj.oid() != *oid {
            return Err(GitError::InvalidObject("loose object SHA-1 mismatch"));
        }
        Ok(obj)
    }

    /// Read `.git/HEAD` and resolve branch/detached commit OID.
    pub fn head_state(&self) -> GitResult<HeadState> {
        let raw = self.fs.read_file(&self.git_path("HEAD"))?;
        let text = core::str::from_utf8(&raw)
            .map_err(|_| GitError::InvalidRef(String::from("HEAD")))?
            .trim();
        if let Some(target) = text.strip_prefix("ref:") {
            let ref_name = target.trim();
            let short = ref_name
                .strip_prefix("refs/heads/")
                .unwrap_or(ref_name);
            let oid = self.read_ref(ref_name)?;
            Ok(HeadState::Branch {
                name: String::from(short),
                oid,
            })
        } else {
            let oid = Oid::from_hex(text)?;
            Ok(HeadState::Detached(oid))
        }
    }

    /// Read a ref file like `"refs/heads/main"`. Returns `Ok(None)` if unborn.
    pub fn read_ref(&self, ref_name: &str) -> GitResult<Option<Oid>> {
        self.read_ref_depth(ref_name, 0)
    }

    fn read_ref_depth(&self, ref_name: &str, depth: usize) -> GitResult<Option<Oid>> {
        if depth >= 8 {
            return Err(GitError::InvalidRef(String::from(ref_name)));
        }
        let path = self.safe_ref_path(ref_name, false)?;
        if !self.fs.exists(&path) {
            return Ok(None);
        }
        let raw = self.fs.read_file(&path)?;
        let text = core::str::from_utf8(&raw)
            .map_err(|_| GitError::InvalidRef(String::from(ref_name)))?
            .trim();
        if let Some(sym) = text.strip_prefix("ref:") {
            return self.read_ref_depth(sym.trim(), depth + 1);
        }
        Ok(Some(Oid::from_hex(text)?))
    }

    /// Write a ref file like `"refs/heads/main"` to point to `oid`.
    pub fn write_ref(&mut self, ref_name: &str, oid: Oid) -> GitResult<()> {
        let path = self.safe_ref_path(ref_name, true)?;
        if let Some(parent) = parent_dir(&path) {
            self.fs.create_dir_all(parent)?;
        }
        let content = format!("{}\n", oid.to_hex());
        self.fs.write_file(&path, content.as_bytes())
    }

    /// Resolve a revision string (`HEAD`, `HEAD~N`, branch, tag, full OID, or unique OID prefix).
    pub fn resolve_rev(&self, rev: &str) -> GitResult<Oid> {
        let rev = rev.trim();
        if rev.is_empty() {
            return Err(GitError::InvalidRef(String::new()));
        }

        // Handle `<base>~<n>` or `<base>^` ancestry suffixes.
        if let Some((base, steps_str)) = rev.split_once('~') {
            let steps = if steps_str.is_empty() {
                1usize
            } else {
                steps_str
                    .parse::<usize>()
                    .map_err(|_| GitError::InvalidRef(String::from(rev)))?
            };
            let mut cur = self.resolve_rev(base)?;
            for _ in 0..steps {
                let obj = self.read_object(&cur)?;
                if obj.kind != ObjectKind::Commit {
                    return Err(GitError::InvalidRef(String::from(rev)));
                }
                let commit = Commit::parse(&obj.data)?;
                cur = *commit
                    .parents
                    .first()
                    .ok_or_else(|| GitError::NotFound(String::from(rev)))?;
            }
            return Ok(cur);
        }

        if let Some(base) = rev.strip_suffix('^') {
            let cur = self.resolve_rev(base)?;
            let obj = self.read_object(&cur)?;
            if obj.kind != ObjectKind::Commit {
                return Err(GitError::InvalidRef(String::from(rev)));
            }
            let commit = Commit::parse(&obj.data)?;
            return commit
                .parents
                .first()
                .copied()
                .ok_or_else(|| GitError::NotFound(String::from(rev)));
        }

        if rev == "HEAD" {
            return match self.head_state()? {
                HeadState::Branch { oid: Some(oid), .. } | HeadState::Detached(oid) => Ok(oid),
                HeadState::Branch { oid: None, .. } => {
                    Err(GitError::NotFound(String::from("HEAD (unborn branch)")))
                }
            };
        }

        // Exact ref paths: `refs/...`, `refs/heads/<rev>`, `refs/tags/<rev>`.
        if rev.starts_with("refs/")
            && is_safe_ref_name(rev)
            && let Some(oid) = self.read_ref(rev)?
        {
            return Ok(oid);
        }
        if is_safe_branch_name(rev) {
            if let Some(oid) = self.read_ref(&format!("refs/heads/{rev}"))? {
                return Ok(oid);
            }
            if let Some(oid) = self.read_ref(&format!("refs/tags/{rev}"))? {
                return Ok(oid);
            }
        }

        // Full 40-char hex OID.
        if rev.len() == 40
            && let Ok(oid) = Oid::from_hex(rev)
        {
            if self.fs.exists(&self.object_path(&oid)) {
                return Ok(oid);
            }
            return Err(GitError::NotFound(String::from(rev)));
        }

        // Abbreviated hex prefix (>= 4 hex digits).
        if rev.len() >= 4
            && rev.len() < 40
            && rev.bytes().all(|b| b.is_ascii_hexdigit())
        {
            let lower = rev.to_ascii_lowercase();
            let fanout = &lower[..2];
            let rest_prefix = &lower[2..];
            let dir = self.git_path(&format!("objects/{fanout}"));
            if self.fs.is_dir(&dir) {
                let mut matches = Vec::new();
                for entry in self.fs.list_dir(&dir)? {
                    if !entry.is_dir && entry.name.starts_with(rest_prefix) {
                        let full = format!("{fanout}{}", entry.name);
                        if let Ok(oid) = Oid::from_hex(&full) {
                            matches.push(oid);
                        }
                    }
                }
                if matches.len() == 1 {
                    return Ok(matches[0]);
                }
                if matches.len() > 1 {
                    return Err(GitError::InvalidRef(format!("ambiguous prefix '{rev}'")));
                }
            }
        }

        Err(GitError::NotFound(String::from(rev)))
    }

    /// Resolve `rev` and read its [`GitObject`] (`git cat-file`).
    pub fn cat_file(&self, rev: &str) -> GitResult<GitObject> {
        let oid = self.resolve_rev(rev)?;
        self.read_object(&oid)
    }

    /// Read `.git/index` (returns an empty index if the file doesn't exist yet).
    pub fn read_index(&self) -> GitResult<Index> {
        let path = self.git_path("index");
        if !self.fs.exists(&path) {
            return Ok(Index::new());
        }
        let bytes = self.fs.read_file(&path)?;
        Index::parse(&bytes)
    }

    /// Write `.git/index`.
    pub fn write_index(&mut self, index: &Index) -> GitResult<()> {
        let path = self.git_path("index");
        let bytes = index.encode();
        self.fs.write_file(&path, &bytes)
    }

    /// Normalize a working-tree path relative to the repository root.
    fn rel_work_path(&self, raw: &str) -> GitResult<String> {
        let stripped = raw.trim_start_matches("./");
        if stripped == "." || stripped.is_empty() {
            return Ok(String::new());
        }
        // Strip root prefix if caller passed an absolute path inside the repo.
        let rel = if !self.root.is_empty()
            && let Some(r) = norm_path(raw).strip_prefix(&format!("{}/", self.root.trim_end_matches('/')))
        {
            String::from(r)
        } else {
            norm_path(stripped)
        };
        if rel.starts_with('/') || rel.starts_with("..") {
            return Err(GitError::InvalidRef(format!("path outside repository: {raw}")));
        }
        Ok(rel)
    }

    /// Collect all working-tree files under relative directory `rel_dir` (skipping `.git`).
    fn collect_worktree_files(&self, rel_dir: &str, out: &mut Vec<String>) -> GitResult<()> {
        let abs = if rel_dir.is_empty() {
            if self.root.is_empty() {
                String::new()
            } else {
                self.root.clone()
            }
        } else {
            self.work_path(rel_dir)
        };
        let mut entries = self.fs.list_dir(&abs)?;
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        for entry in entries {
            if entry.name == "." || entry.name == ".." || entry.name == ".git" {
                continue;
            }
            let child_rel = if rel_dir.is_empty() {
                entry.name.clone()
            } else {
                format!("{rel_dir}/{}", entry.name)
            };
            if entry.is_dir {
                self.collect_worktree_files(&child_rel, out)?;
            } else {
                out.push(child_rel);
            }
        }
        Ok(())
    }

    /// Stage a file, directory, or `"."` into `.git/index` and `.git/objects/` (`git add`).
    ///
    /// Returns the list of staged relative paths.
    pub fn add(&mut self, path: &str) -> GitResult<Vec<String>> {
        let rel = self.rel_work_path(path)?;
        let mut index = self.read_index()?;
        let mut staged = Vec::new();

        if rel.is_empty() {
            let mut files = Vec::new();
            self.collect_worktree_files("", &mut files)?;
            let work_set: BTreeSet<String> = files.iter().cloned().collect();
            // Stage deletions of tracked files that no longer exist on disk.
            let deleted: Vec<String> = index
                .entries()
                .iter()
                .filter(|e| !work_set.contains(&e.path))
                .map(|e| e.path.clone())
                .collect();
            for d in deleted {
                index.remove(&d);
                staged.push(d);
            }
            for f in files {
                self.stage_single_file(&mut index, &f)?;
                staged.push(f);
            }
        } else {
            let abs = self.work_path(&rel);
            if self.fs.is_dir(&abs) {
                let mut files = Vec::new();
                self.collect_worktree_files(&rel, &mut files)?;
                for f in files {
                    self.stage_single_file(&mut index, &f)?;
                    staged.push(f);
                }
            } else if self.fs.exists(&abs) {
                self.stage_single_file(&mut index, &rel)?;
                staged.push(rel);
            } else if index.remove(&rel) {
                // Staging deletion of a removed tracked file.
                staged.push(rel);
            } else {
                return Err(GitError::NotFound(rel));
            }
        }

        self.write_index(&index)?;
        Ok(staged)
    }

    fn stage_single_file(&mut self, index: &mut Index, rel: &str) -> GitResult<()> {
        let data = self.fs.read_file(&self.work_path(rel))?;
        let oid = self.hash_object(ObjectKind::Blob, &data, true)?;
        let entry = IndexEntry::new(String::from(rel), oid, data.len() as u32, MODE_BLOB);
        index.add_or_update(entry);
        Ok(())
    }

    /// Flatten a tree OID recursively into `path -> (mode, blob_oid)`.
    pub fn flatten_tree(&self, tree_oid: &Oid) -> GitResult<BTreeMap<String, (u32, Oid)>> {
        let mut out = BTreeMap::new();
        self.flatten_tree_rec(tree_oid, "", &mut out)?;
        Ok(out)
    }

    fn flatten_tree_rec(
        &self,
        tree_oid: &Oid,
        prefix: &str,
        out: &mut BTreeMap<String, (u32, Oid)>,
    ) -> GitResult<()> {
        let obj = self.read_object(tree_oid)?;
        if obj.kind != ObjectKind::Tree {
            return Err(GitError::InvalidObject("expected tree object"));
        }
        for entry in parse_tree(&obj.data)? {
            if !is_safe_tree_entry_name(&entry.name) {
                return Err(GitError::InvalidObject("unsafe tree entry name"));
            }
            let full = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            if !is_safe_worktree_path(&full) {
                return Err(GitError::InvalidObject("unsafe tree entry path"));
            }
            if entry.is_tree() {
                self.flatten_tree_rec(&entry.oid, &full, out)?;
            } else {
                out.insert(full, (entry.mode, entry.oid));
            }
        }
        Ok(())
    }

    /// Return the flattened file map of `HEAD`'s tree (empty if unborn).
    fn head_tree_map(&self) -> GitResult<(Option<String>, Option<Oid>, BTreeMap<String, (u32, Oid)>)> {
        let (branch, head_oid) = match self.head_state()? {
            HeadState::Branch { name, oid } => (Some(name), oid),
            HeadState::Detached(oid) => (None, Some(oid)),
        };
        let tree_map = if let Some(cid) = head_oid {
            let obj = self.read_object(&cid)?;
            let commit = Commit::parse(&obj.data)?;
            self.flatten_tree(&commit.tree)?
        } else {
            BTreeMap::new()
        };
        Ok((branch, head_oid, tree_map))
    }

    /// Compute working tree & staging area status (`git status`).
    pub fn status(&self) -> GitResult<RepoStatus> {
        let (branch, head_oid, head_map) = self.head_tree_map()?;
        let index = self.read_index()?;
        let mut status = RepoStatus {
            branch,
            head_oid,
            ..RepoStatus::default()
        };

        let mut index_map: BTreeMap<&str, &IndexEntry> = BTreeMap::new();
        for e in index.entries() {
            index_map.insert(e.path.as_str(), e);
            match head_map.get(&e.path) {
                None => status.staged_added.push(e.path.clone()),
                Some((_, head_blob_oid)) if *head_blob_oid != e.oid => {
                    status.staged_modified.push(e.path.clone());
                }
                Some(_) => {}
            }
        }
        for head_path in head_map.keys() {
            if !index_map.contains_key(head_path.as_str()) {
                status.staged_deleted.push(head_path.clone());
            }
        }

        // Compare working tree against index.
        let mut work_files = Vec::new();
        self.collect_worktree_files("", &mut work_files)?;
        let work_set: BTreeSet<String> = work_files.iter().cloned().collect();

        for e in index.entries() {
            if !work_set.contains(&e.path) {
                status.unstaged_deleted.push(e.path.clone());
            } else {
                let bytes = self.fs.read_file(&self.work_path(&e.path))?;
                let cur_oid = Oid::hash_object("blob", &bytes);
                if cur_oid != e.oid {
                    status.unstaged_modified.push(e.path.clone());
                }
            }
        }

        for wf in work_files {
            if !index_map.contains_key(wf.as_str()) {
                status.untracked.push(wf);
            }
        }

        Ok(status)
    }

    /// Write nested Git `tree` objects from the current `.git/index` and return root tree [`Oid`].
    pub fn write_tree_from_index(&mut self, index: &Index) -> GitResult<Oid> {
        #[derive(Default)]
        struct TreeNode {
            files: Vec<TreeEntry>,
            dirs: BTreeMap<String, TreeNode>,
        }

        impl TreeNode {
            fn insert(&mut self, parts: &[&str], mode: u32, oid: Oid) {
                if parts.len() == 1 {
                    self.files.push(TreeEntry {
                        mode,
                        name: String::from(parts[0]),
                        oid,
                    });
                } else {
                    let child = self.dirs.entry(String::from(parts[0])).or_default();
                    child.insert(&parts[1..], mode, oid);
                }
            }
        }

        fn materialize<F: GitFs>(repo: &mut Repository<F>, node: &TreeNode) -> GitResult<Oid> {
            let mut entries = node.files.clone();
            for (dir_name, child) in &node.dirs {
                let child_oid = materialize(repo, child)?;
                entries.push(TreeEntry {
                    mode: MODE_TREE,
                    name: dir_name.clone(),
                    oid: child_oid,
                });
            }
            let payload = encode_tree(&entries);
            repo.hash_object(ObjectKind::Tree, &payload, true)
        }

        let mut root = TreeNode::default();
        for e in index.entries() {
            let parts: Vec<&str> = e.path.split('/').filter(|s| !s.is_empty()).collect();
            if !parts.is_empty() {
                root.insert(&parts, e.mode, e.oid);
            }
        }
        materialize(self, &root)
    }

    /// Create a new commit from the staged `.git/index` (`git commit`).
    pub fn commit(
        &mut self,
        author: &str,
        email: &str,
        timestamp: i64,
        message: &str,
    ) -> GitResult<Oid> {
        let index = self.read_index()?;
        let head = self.head_state()?;
        let parent_oid = match &head {
            HeadState::Branch { oid, .. } => *oid,
            HeadState::Detached(oid) => Some(*oid),
        };

        let tree_oid = self.write_tree_from_index(&index)?;

        // Guard against empty commit with no staged changes.
        if let Some(pid) = parent_oid {
            let parent_obj = self.read_object(&pid)?;
            let parent_commit = Commit::parse(&parent_obj.data)?;
            if parent_commit.tree == tree_oid {
                return Err(GitError::NothingToCommit);
            }
        } else if index.is_empty() {
            return Err(GitError::NothingToCommit);
        }

        let sig = Signature::new(author, email, timestamp, "+0000");
        let commit = Commit {
            tree: tree_oid,
            parents: parent_oid.into_iter().collect(),
            author: sig.clone(),
            committer: sig,
            message: String::from(message),
        };
        let commit_oid = self.hash_object(ObjectKind::Commit, &commit.encode(), true)?;

        match head {
            HeadState::Branch { name, .. } => {
                self.write_ref(&format!("refs/heads/{name}"), commit_oid)?;
            }
            HeadState::Detached(_) => {
                self.fs
                    .write_file(&self.git_path("HEAD"), format!("{}\n", commit_oid.to_hex()).as_bytes())?;
            }
        }

        Ok(commit_oid)
    }

    /// Walk commit history starting from `HEAD` (`git log`).
    pub fn log(&self, max: usize) -> GitResult<Vec<(Oid, Commit)>> {
        let Ok(mut cur) = self.resolve_rev("HEAD") else {
            return Ok(Vec::new());
        };
        let limit = if max == 0 { usize::MAX } else { max };
        let mut out = Vec::new();
        while out.len() < limit {
            let obj = self.read_object(&cur)?;
            if obj.kind != ObjectKind::Commit {
                break;
            }
            let commit = Commit::parse(&obj.data)?;
            let next = commit.parents.first().copied();
            out.push((cur, commit));
            match next {
                Some(p) => cur = p,
                None => break,
            }
        }
        Ok(out)
    }

    /// Diff working tree against `.git/index` (`git diff`).
    pub fn diff(&self) -> GitResult<Vec<FileDiff>> {
        let index = self.read_index()?;
        let mut diffs = Vec::new();
        for e in index.entries() {
            let abs = self.work_path(&e.path);
            let old_obj = self.read_object(&e.oid)?;
            if !self.fs.exists(&abs) {
                diffs.push(FileDiff {
                    path: e.path.clone(),
                    old_content: Some(old_obj.data),
                    new_content: None,
                });
            } else {
                let new_bytes = self.fs.read_file(&abs)?;
                if new_bytes != old_obj.data {
                    diffs.push(FileDiff {
                        path: e.path.clone(),
                        old_content: Some(old_obj.data),
                        new_content: Some(new_bytes),
                    });
                }
            }
        }
        Ok(diffs)
    }

    /// Diff staged `.git/index` against `HEAD` (`git diff --cached`).
    pub fn diff_staged(&self) -> GitResult<Vec<FileDiff>> {
        let (_, _, head_map) = self.head_tree_map()?;
        let index = self.read_index()?;
        let mut index_map: BTreeMap<String, Oid> = BTreeMap::new();
        for e in index.entries() {
            index_map.insert(e.path.clone(), e.oid);
        }
        self.diff_oid_maps(&head_map, &index_map)
    }

    fn diff_oid_maps(
        &self,
        old_map: &BTreeMap<String, (u32, Oid)>,
        new_map: &BTreeMap<String, Oid>,
    ) -> GitResult<Vec<FileDiff>> {
        let mut all_paths: BTreeSet<&str> = BTreeSet::new();
        for k in old_map.keys() {
            all_paths.insert(k.as_str());
        }
        for k in new_map.keys() {
            all_paths.insert(k.as_str());
        }
        let mut diffs = Vec::new();
        for path in all_paths {
            let old_oid = old_map.get(path).map(|(_, oid)| *oid);
            let new_oid = new_map.get(path).copied();
            if old_oid == new_oid {
                continue;
            }
            let old_content = match old_oid {
                Some(o) => Some(self.read_object(&o)?.data),
                None => None,
            };
            let new_content = match new_oid {
                Some(o) => Some(self.read_object(&o)?.data),
                None => None,
            };
            diffs.push(FileDiff {
                path: String::from(path),
                old_content,
                new_content,
            });
        }
        Ok(diffs)
    }

    /// List entries of a tree (or a commit's root tree) (`git ls-tree`).
    pub fn ls_tree(&self, rev: &str) -> GitResult<Vec<TreeEntry>> {
        let oid = self.resolve_rev(rev)?;
        let obj = self.read_object(&oid)?;
        let tree_data = match obj.kind {
            ObjectKind::Tree => obj.data,
            ObjectKind::Commit => {
                let commit = Commit::parse(&obj.data)?;
                self.read_object(&commit.tree)?.data
            }
            _ => return Err(GitError::InvalidObject("revision does not point to a tree")),
        };
        parse_tree(&tree_data)
    }

    /// Inspect a commit, tree, blob, or tag (`git show`).
    pub fn show(&self, rev: &str) -> GitResult<ShowOutput> {
        let oid = self.resolve_rev(rev)?;
        let obj = self.read_object(&oid)?;
        match obj.kind {
            ObjectKind::Commit => {
                let commit = Commit::parse(&obj.data)?;
                let parent_map = if let Some(parent_oid) = commit.parents.first() {
                    let pobj = self.read_object(parent_oid)?;
                    let pcommit = Commit::parse(&pobj.data)?;
                    self.flatten_tree(&pcommit.tree)?
                } else {
                    BTreeMap::new()
                };
                let cur_tree = self.flatten_tree(&commit.tree)?;
                let cur_oids: BTreeMap<String, Oid> =
                    cur_tree.into_iter().map(|(k, (_, o))| (k, o)).collect();
                let diffs = self.diff_oid_maps(&parent_map, &cur_oids)?;
                Ok(ShowOutput::Commit { oid, commit, diffs })
            }
            ObjectKind::Tree => {
                let entries = parse_tree(&obj.data)?;
                Ok(ShowOutput::Tree { oid, entries })
            }
            ObjectKind::Blob => Ok(ShowOutput::Blob {
                oid,
                data: obj.data,
            }),
            ObjectKind::Tag => Ok(ShowOutput::Tag {
                oid,
                data: obj.data,
            }),
        }
    }

    /// List all local branches in `.git/refs/heads/` (`git branch`).
    ///
    /// Returns `(branch_name, target_oid, is_current)`.
    pub fn branches(&self) -> GitResult<Vec<(String, Oid, bool)>> {
        let current = match self.head_state()? {
            HeadState::Branch { name, .. } => Some(name),
            HeadState::Detached(_) => None,
        };
        let mut out = Vec::new();
        self.collect_branches_rec("", &current, &mut out)?;
        out.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(out)
    }

    fn collect_branches_rec(
        &self,
        prefix: &str,
        current: &Option<String>,
        out: &mut Vec<(String, Oid, bool)>,
    ) -> GitResult<()> {
        let dir = if prefix.is_empty() {
            self.git_path("refs/heads")
        } else {
            self.git_path(&format!("refs/heads/{prefix}"))
        };
        if !self.fs.is_dir(&dir) {
            return Ok(());
        }
        for entry in self.fs.list_dir(&dir)? {
            if entry.name == "." || entry.name == ".." {
                continue;
            }
            let name = if prefix.is_empty() {
                entry.name.clone()
            } else {
                format!("{prefix}/{}", entry.name)
            };
            if entry.is_dir {
                self.collect_branches_rec(&name, current, out)?;
            } else if let Some(oid) = self.read_ref(&format!("refs/heads/{name}"))? {
                let is_cur = current.as_deref() == Some(name.as_str());
                out.push((name, oid, is_cur));
            }
        }
        Ok(())
    }

    /// Create a new branch pointing to current `HEAD` (`git branch <name>`).
    pub fn create_branch(&mut self, name: &str) -> GitResult<Oid> {
        if !is_safe_branch_name(name) {
            return Err(GitError::InvalidRef(String::from(name)));
        }
        let ref_name = format!("refs/heads/{name}");
        if self.fs.exists(&self.git_path(&ref_name)) {
            return Err(GitError::AlreadyExists(String::from(name)));
        }
        let head_oid = self.resolve_rev("HEAD")?;
        self.write_ref(&ref_name, head_oid)?;
        Ok(head_oid)
    }

    /// Switch branches or checkout a commit OID, updating working tree and `.git/index`.
    pub fn checkout(&mut self, target: &str) -> GitResult<Oid> {
        let branch_ref = format!("refs/heads/{target}");
        let (target_oid, new_head) = if is_safe_branch_name(target)
            && let Some(oid) = self.read_ref(&branch_ref)?
        {
            (oid, format!("ref: {branch_ref}\n"))
        } else {
            let oid = self.resolve_rev(target)?;
            (oid, format!("{}\n", oid.to_hex()))
        };

        self.checkout_commit_internal(target_oid, &new_head)?;
        Ok(target_oid)
    }

    /// Populate working tree, `.git/index`, optional branch ref, and `HEAD` for `commit_oid`.
    ///
    /// Used by `git clone` after unpacking a remote packfile.
    pub fn checkout_commit_tree(
        &mut self,
        commit_oid: Oid,
        branch_name: Option<&str>,
    ) -> GitResult<()> {
        let head_content = if let Some(branch) = branch_name {
            if !is_safe_branch_name(branch) {
                return Err(GitError::InvalidRef(String::from(branch)));
            }
            let ref_name = format!("refs/heads/{branch}");
            self.write_ref(&ref_name, commit_oid)?;
            format!("ref: {ref_name}\n")
        } else {
            format!("{}\n", commit_oid.to_hex())
        };
        self.checkout_commit_internal(commit_oid, &head_content)
    }

    fn checkout_commit_internal(&mut self, commit_oid: Oid, head_content: &str) -> GitResult<()> {
        let obj = self.read_object(&commit_oid)?;
        if obj.kind != ObjectKind::Commit {
            return Err(GitError::InvalidObject("checkout target is not a commit"));
        }
        let commit = Commit::parse(&obj.data)?;
        let new_tree = self.flatten_tree(&commit.tree)?;

        // Remove previously tracked files that do not exist in the target tree.
        let old_index = self.read_index()?;
        for old_entry in old_index.entries() {
            if !new_tree.contains_key(&old_entry.path) {
                let p = self.safe_work_path(&old_entry.path)?;
                if self.fs.exists(&p) {
                    let _ = self.fs.remove_file(&p);
                }
            }
        }

        // Write target tree blobs into working tree and rebuild `.git/index`.
        let mut new_index = Index::new();
        for (rel_path, (mode, blob_oid)) in &new_tree {
            let blob = self.read_object(blob_oid)?;
            let abs = self.safe_work_path(rel_path)?;
            if let Some(parent) = parent_dir(&abs) {
                self.fs.create_dir_all(parent)?;
            }
            self.fs.write_file(&abs, &blob.data)?;
            new_index.add_or_update(IndexEntry::new(
                rel_path.clone(),
                *blob_oid,
                blob.data.len() as u32,
                *mode,
            ));
        }

        self.write_index(&new_index)?;
        self.fs
            .write_file(&self.git_path("HEAD"), head_content.as_bytes())?;
        Ok(())
    }

    /// Unpack a Git Packfile v2 and store all reconstructed objects as loose objects.
    pub fn unpack_packfile(&mut self, pack_bytes: &[u8]) -> GitResult<Vec<Oid>> {
        let objects = unpack_packfile_with_external(pack_bytes, |oid| self.read_object(oid).ok())?;
        let mut oids = Vec::with_capacity(objects.len());
        for obj in objects {
            let oid = self.write_object(&obj)?;
            oids.push(oid);
        }
        Ok(oids)
    }
}

/// Format a [`FileDiff`] as a unified diff string (`--- a/...`, `+++ b/...`, `@@ ... @@`).
pub fn format_unified_diff(diff: &FileDiff) -> String {
    let mut out = String::new();
    let _ = writeln!(out, "diff --git a/{} b/{}", diff.path, diff.path);
    match (&diff.old_content, &diff.new_content) {
        (None, Some(_)) => {
            out.push_str("--- /dev/null\n");
            let _ = writeln!(out, "+++ b/{}", diff.path);
        }
        (Some(_), None) => {
            let _ = writeln!(out, "--- a/{}", diff.path);
            out.push_str("+++ /dev/null\n");
        }
        _ => {
            let _ = writeln!(out, "--- a/{}", diff.path);
            let _ = writeln!(out, "+++ b/{}", diff.path);
        }
    }

    let old_bytes = diff.old_content.as_deref().unwrap_or(&[]);
    let new_bytes = diff.new_content.as_deref().unwrap_or(&[]);
    let (Ok(old_str), Ok(new_str)) = (
        core::str::from_utf8(old_bytes),
        core::str::from_utf8(new_bytes),
    ) else {
        out.push_str("Binary files differ\n");
        return out;
    };

    let old_lines: Vec<&str> = old_str.lines().collect();
    let new_lines: Vec<&str> = new_str.lines().collect();

    #[derive(Clone, Copy)]
    enum Op<'a> {
        Equal(&'a str),
        Delete(&'a str),
        Insert(&'a str),
    }

    let ops = if old_lines.len().saturating_mul(new_lines.len()) <= 65_536 {
        // Classic DP LCS for exact minimal line diffs.
        let m = old_lines.len();
        let n = new_lines.len();
        let mut dp = vec![0u32; (m + 1) * (n + 1)];
        for i in (0..m).rev() {
            for j in (0..n).rev() {
                dp[i * (n + 1) + j] = if old_lines[i] == new_lines[j] {
                    dp[(i + 1) * (n + 1) + (j + 1)] + 1
                } else {
                    dp[(i + 1) * (n + 1) + j].max(dp[i * (n + 1) + (j + 1)])
                };
            }
        }
        let mut ops = Vec::with_capacity(m + n);
        let (mut i, mut j) = (0usize, 0usize);
        while i < m && j < n {
            if old_lines[i] == new_lines[j] {
                ops.push(Op::Equal(old_lines[i]));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * (n + 1) + j] >= dp[i * (n + 1) + (j + 1)] {
                ops.push(Op::Delete(old_lines[i]));
                i += 1;
            } else {
                ops.push(Op::Insert(new_lines[j]));
                j += 1;
            }
        }
        while i < m {
            ops.push(Op::Delete(old_lines[i]));
            i += 1;
        }
        while j < n {
            ops.push(Op::Insert(new_lines[j]));
            j += 1;
        }
        ops
    } else {
        // Fallback for very large files: full delete + insert.
        let mut ops = Vec::with_capacity(old_lines.len() + new_lines.len());
        for l in &old_lines {
            ops.push(Op::Delete(l));
        }
        for l in &new_lines {
            ops.push(Op::Insert(l));
        }
        ops
    };

    if ops.iter().all(|o| matches!(o, Op::Equal(_))) {
        return out;
    }

    let _ = writeln!(out, "@@ -1,{} +1,{} @@", old_lines.len(), new_lines.len());
    for op in ops {
        match op {
            Op::Equal(l) => {
                let _ = writeln!(out, " {l}");
            }
            Op::Delete(l) => {
                let _ = writeln!(out, "-{l}");
            }
            Op::Insert(l) => {
                let _ = writeln!(out, "+{l}");
            }
        }
    }
    out
}
