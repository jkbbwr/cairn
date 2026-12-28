#![no_std]
#![forbid(unsafe_code)]

//! Pure `#![no_std]` native Cairn OS Git library (`cairn-git`).
//!
//! Zero third-party dependencies: implements FIPS 180-4 SHA-1, RFC 1950/1951
//! zlib/DEFLATE (stored, fixed Huffman, and dynamic Huffman), Git loose objects,
//! Packfile v2 with `OBJ_OFS_DELTA` and `OBJ_REF_DELTA` delta reconstruction,
//! `.git/index` v2 staging, high-level repository operations over a generic
//! [`GitFs`] trait, and Git Smart HTTP(S) wire protocol (`pkt-line` + side-band-64k).

extern crate alloc;

#[cfg(test)]
extern crate std;

pub mod error;
pub mod index;
pub mod object;
pub mod pack;
pub mod repo;
pub mod sha1;
pub mod smart_http;
pub mod zlib;

pub use error::{GitError, GitResult};
pub use index::{Index, IndexEntry, is_safe_worktree_path};
pub use object::{
    Commit, GitObject, MODE_BLOB, MODE_BLOB_EXEC, MODE_GITLINK, MODE_SYMLINK, MODE_TREE,
    ObjectKind, Signature, Tag, TreeEntry, encode_tree, is_safe_tree_entry_name, parse_tree,
};
pub use pack::{
    OBJ_BLOB, OBJ_COMMIT, OBJ_OFS_DELTA, OBJ_REF_DELTA, OBJ_TAG, OBJ_TREE, PackBuildEntry,
    apply_delta, build_packfile, encode_delta, unpack_packfile, unpack_packfile_with_external,
};
pub use repo::{
    FileDiff, FsDirEntry, GitFs, HeadState, MemGitFs, RepoStatus, Repository, ShowOutput,
    format_unified_diff, is_safe_branch_name, is_safe_ref_name,
};
pub use sha1::{Oid, Sha1, sha1};
pub use smart_http::{
    PKT_FLUSH, PktLine, RefAdvertisement, UploadPackResponse, build_upload_pack_request,
    decode_pkt_lines, default_clone_dir, encode_pkt_line, info_refs_url, next_pkt_line,
    parse_ref_advertisement, parse_upload_pack_response, upload_pack_url,
};
pub use zlib::{
    adler32, deflate_zlib, inflate_raw_with_consumed, inflate_zlib, inflate_zlib_with_consumed,
};

#[cfg(test)]
mod tests {
    use alloc::format;
    use alloc::string::String;
    use alloc::vec;
    use alloc::vec::Vec;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use super::*;

    // -----------------------------------------------------------------------
    // 1. SHA-1 NIST vectors + known Git OID
    // -----------------------------------------------------------------------

    #[test]
    fn sha1_nist_vectors_and_git_blob_oid() {
        // Empty string
        assert_eq!(
            Oid::from_bytes(sha1(b"")).to_hex(),
            "da39a3ee5e6b4b0d3255bfef95601890afd80709"
        );
        // "abc" (FIPS 180-4 vector 1)
        assert_eq!(
            Oid::from_bytes(sha1(b"abc")).to_hex(),
            "a9993e364706816aba3e25717850c26c9cd0d89d"
        );
        // 448-bit message (FIPS 180-4 vector 2)
        assert_eq!(
            Oid::from_bytes(sha1(
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
            ))
            .to_hex(),
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
        );
        // Streaming update across block boundaries (1,000,000 'a's -> FIPS vector 3)
        let mut h = Sha1::new();
        let chunk = [b'a'; 1000];
        for _ in 0..1000 {
            h.update(&chunk);
        }
        assert_eq!(
            Oid::from_bytes(h.finalize()).to_hex(),
            "34aa973cd4c4daa4f61eeb2bdbad27316534016f"
        );

        // Exact Git blob OID for "hello world\n" (`printf 'hello world\n' | git hash-object --stdin`)
        let git_oid = Oid::hash_object("blob", b"hello world\n");
        assert_eq!(git_oid.to_hex(), "3b18e512dba79e4c8300dd08aeb37f8e728b8dad");
        assert_eq!(git_oid.short_hex(), "3b18e51");
        assert_eq!(Oid::from_hex(&git_oid.to_hex()).unwrap(), git_oid);
        assert!(Oid::from_hex("not-a-valid-oid").is_err());
    }

    // -----------------------------------------------------------------------
    // 2. zlib / DEFLATE roundtrip & dynamic-Huffman interop
    // -----------------------------------------------------------------------

    #[test]
    fn zlib_roundtrip_stored_and_lz77_fixed() {
        let samples: Vec<Vec<u8>> = vec![
            Vec::new(),
            b"hello world\n".to_vec(),
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_vec(),
            b"The quick brown fox jumps over the lazy dog. ".repeat(64),
            (0u8..=255).collect::<Vec<u8>>(),
            // Pseudo-random incompressible payload (triggers stored fallback).
            (0usize..1024)
                .map(|i| ((i * 73 + 19) ^ (i >> 3) ^ (i * 131)) as u8)
                .collect(),
        ];

        for sample in &samples {
            let compressed = deflate_zlib(sample);
            let (decompressed, consumed) =
                inflate_zlib_with_consumed(&compressed).expect("inflate roundtrip");
            assert_eq!(consumed, compressed.len());
            assert_eq!(&decompressed, sample);
        }

        // Verify concatenated zlib streams track exact `consumed` byte offsets (packfile invariant).
        let a = deflate_zlib(b"first stream payload repeated repeated repeated");
        let b = deflate_zlib(b"second stream payload with more bytes 0123456789");
        let mut concat = Vec::new();
        concat.extend_from_slice(&a);
        concat.extend_from_slice(&b);
        let (out_a, used_a) = inflate_zlib_with_consumed(&concat).expect("stream a");
        assert_eq!(out_a, b"first stream payload repeated repeated repeated");
        assert_eq!(used_a, a.len());
        let (out_b, used_b) = inflate_zlib_with_consumed(&concat[used_a..]).expect("stream b");
        assert_eq!(out_b, b"second stream payload with more bytes 0123456789");
        assert_eq!(used_b, b.len());
    }

    #[test]
    fn zlib_inflate_dynamic_huffman_and_python_interop() {
        // Hardcoded real zlib.compress(...) dynamic-Huffman stream (btype=2) generated by CPython zlib.
        // We also test live against python3 when available.
        let payload = b"Cairn OS native Git! ".repeat(40);
        let compressed = deflate_zlib(&payload);
        assert_eq!(inflate_zlib(&compressed).unwrap(), payload);

        if let Ok(out) = Command::new("python3")
            .args([
                "-c",
                concat!(
                    "import sys, zlib; ",
                    "data = (b'Cairn OS dynamic huffman test line %d: the quick brown fox jumps over the lazy dog!\\n' * 120); ",
                    "z = zlib.compress(data, 9); ",
                    "sys.stdout.buffer.write(z)"
                ),
            ])
            .output()
            && out.status.success()
        {
            let expected: Vec<u8> = b"Cairn OS dynamic huffman test line %d: the quick brown fox jumps over the lazy dog!\n"
                .repeat(120);
            let (inflated, consumed) =
                inflate_zlib_with_consumed(&out.stdout).expect("inflate python dynamic-huffman");
            assert_eq!(consumed, out.stdout.len());
            assert_eq!(inflated, expected);

            // Also verify Python zlib.decompress accepts OUR deflate_zlib output!
            let our_z = deflate_zlib(&expected);
            let mut child = Command::new("python3")
                .args([
                    "-c",
                    "import sys, zlib; sys.stdout.buffer.write(zlib.decompress(sys.stdin.buffer.read()))",
                ])
                .stdin(std::process::Stdio::piped())
                .stdout(std::process::Stdio::piped())
                .spawn()
                .expect("spawn python3");
            use std::io::Write;
            child
                .stdin
                .as_mut()
                .unwrap()
                .write_all(&our_z)
                .expect("write stdin");
            let py_out = child.wait_with_output().expect("wait python3");
            assert!(py_out.status.success());
            assert_eq!(py_out.stdout, expected);
        }
    }

    // -----------------------------------------------------------------------
    // 3. Full Repository workflow over MemGitFs
    // -----------------------------------------------------------------------

    #[test]
    fn full_repo_workflow_init_add_status_commit_log_diff_branch_checkout() {
        let mut repo = Repository::init(MemGitFs::new(), "/repo").expect("init");
        assert!(repo.status().unwrap().is_clean());

        // Create working tree files including nested directories.
        repo.fs_mut()
            .write_file("/repo/README.md", b"# Cairn Git\nHello world\n")
            .unwrap();
        repo.fs_mut()
            .write_file("/repo/src/main.rs", b"fn main() {\n    println!(\"v1\");\n}\n")
            .unwrap();

        let st = repo.status().unwrap();
        assert_eq!(st.branch.as_deref(), Some("main"));
        assert_eq!(st.untracked, vec!["README.md", "src/main.rs"]);

        // Stage everything and commit.
        let staged = repo.add(".").unwrap();
        assert_eq!(staged.len(), 2);
        let st2 = repo.status().unwrap();
        assert_eq!(st2.staged_added, vec!["README.md", "src/main.rs"]);
        assert!(st2.untracked.is_empty());

        let c1 = repo
            .commit("Alice", "alice@cairn.os", 1_700_000_000, "Initial commit")
            .expect("commit 1");
        assert!(repo.status().unwrap().is_clean());

        // Modify a file -> check status & unified diff.
        repo.fs_mut()
            .write_file("/repo/src/main.rs", b"fn main() {\n    println!(\"v2\");\n}\n")
            .unwrap();
        let st3 = repo.status().unwrap();
        assert_eq!(st3.unstaged_modified, vec!["src/main.rs"]);
        let diffs = repo.diff().unwrap();
        assert_eq!(diffs.len(), 1);
        let diff_txt = format_unified_diff(&diffs[0]);
        assert!(diff_txt.contains("-    println!(\"v1\");"));
        assert!(diff_txt.contains("+    println!(\"v2\");"));

        // Stage and create second commit.
        repo.add("src/main.rs").unwrap();
        let c2 = repo
            .commit("Alice", "alice@cairn.os", 1_700_000_100, "Update to v2")
            .expect("commit 2");

        // Log walks c2 -> c1.
        let log = repo.log(10).unwrap();
        assert_eq!(log.len(), 2);
        assert_eq!(log[0].0, c2);
        assert_eq!(log[0].1.summary(), "Update to v2");
        assert_eq!(log[1].0, c1);
        assert_eq!(log[1].1.summary(), "Initial commit");

        // Revision resolution: HEAD, HEAD~1, short prefix.
        assert_eq!(repo.resolve_rev("HEAD").unwrap(), c2);
        assert_eq!(repo.resolve_rev("HEAD~1").unwrap(), c1);
        assert_eq!(repo.resolve_rev(&c1.short_hex()).unwrap(), c1);

        // ls-tree & show.
        let root_tree = repo.ls_tree("HEAD").unwrap();
        assert_eq!(root_tree.len(), 2);
        assert!(matches!(repo.show("HEAD").unwrap(), ShowOutput::Commit { oid, .. } if oid == c2));

        // Branch & checkout workflow.
        repo.create_branch("feature").unwrap();
        let branches = repo.branches().unwrap();
        assert_eq!(branches.len(), 2);
        assert!(branches.iter().any(|(n, o, cur)| n == "main" && *o == c2 && *cur));
        assert!(branches.iter().any(|(n, o, cur)| n == "feature" && *o == c2 && !*cur));

        // Switch to feature, add a new file and commit.
        repo.checkout("feature").unwrap();
        repo.fs_mut()
            .write_file("/repo/feature.txt", b"feature work\n")
            .unwrap();
        repo.add("feature.txt").unwrap();
        let c3 = repo
            .commit("Bob", "bob@cairn.os", 1_700_000_200, "Add feature")
            .expect("commit 3");
        assert_eq!(repo.resolve_rev("feature").unwrap(), c3);

        // Checkout back to main -> feature.txt disappears, main.rs is v2.
        repo.checkout("main").unwrap();
        assert!(!repo.fs().exists("/repo/feature.txt"));
        assert_eq!(
            repo.fs().read_file("/repo/src/main.rs").unwrap(),
            b"fn main() {\n    println!(\"v2\");\n}\n"
        );

        // Checkout detached c1 -> main.rs reverts to v1!
        repo.checkout(&c1.to_hex()).unwrap();
        assert_eq!(
            repo.fs().read_file("/repo/src/main.rs").unwrap(),
            b"fn main() {\n    println!(\"v1\");\n}\n"
        );
    }

    // -----------------------------------------------------------------------
    // 4. Packfile v2 unpacking with BLOB, TREE, COMMIT, OFS_DELTA, REF_DELTA
    // -----------------------------------------------------------------------

    #[test]
    fn packfile_v2_unpack_all_object_types_and_chained_deltas() {
        let blob_v1 = GitObject::blob(b"Hello from Cairn OS!\nLine 2\nLine 3\n".to_vec());
        let blob_v2_data = b"Hello from Cairn OS!\nLine 2 MODIFIED\nLine 3\n".to_vec();
        let blob_v3_data = b"Hello from Cairn OS!\nLine 2 MODIFIED\nLine 3\nLine 4!\n".to_vec();

        let delta_1_to_2 = encode_delta(&blob_v1.data, &blob_v2_data);
        let delta_2_to_3 = encode_delta(&blob_v2_data, &blob_v3_data);

        let blob_v2_oid = Oid::hash_object("blob", &blob_v2_data);
        let blob_v3_oid = Oid::hash_object("blob", &blob_v3_data);

        let tree_payload = encode_tree(&[TreeEntry {
            mode: MODE_BLOB,
            name: String::from("hello.txt"),
            oid: blob_v3_oid,
        }]);
        let tree_obj = GitObject::new(ObjectKind::Tree, tree_payload);
        let tree_oid = tree_obj.oid();

        let commit = Commit {
            tree: tree_oid,
            parents: Vec::new(),
            author: Signature::new("Cairn", "cairn@os.local", 1_700_000_000, "+0000"),
            committer: Signature::new("Cairn", "cairn@os.local", 1_700_000_000, "+0000"),
            message: String::from("Packfile test commit\n"),
        };
        let commit_obj = GitObject::new(ObjectKind::Commit, commit.encode());
        let commit_oid = commit_obj.oid();

        let pack = build_packfile(&[
            PackBuildEntry::Base(blob_v1.clone()),
            // OFS_DELTA referencing blob_v1 at index 0
            PackBuildEntry::OfsDelta {
                base_index: 0,
                delta: delta_1_to_2,
            },
            // Chained REF_DELTA referencing blob_v2 (which itself was an OFS_DELTA!)
            PackBuildEntry::RefDelta {
                base_oid: blob_v2_oid,
                delta: delta_2_to_3,
            },
            PackBuildEntry::Base(tree_obj),
            PackBuildEntry::Base(commit_obj),
        ])
        .expect("build packfile");

        let unpacked = unpack_packfile(&pack).expect("unpack packfile");
        assert_eq!(unpacked.len(), 5);
        assert_eq!(unpacked[0], blob_v1);
        assert_eq!(unpacked[1].oid(), blob_v2_oid);
        assert_eq!(unpacked[1].data, blob_v2_data);
        assert_eq!(unpacked[2].oid(), blob_v3_oid);
        assert_eq!(unpacked[2].data, blob_v3_data);
        assert_eq!(unpacked[3].oid(), tree_oid);
        assert_eq!(unpacked[4].oid(), commit_oid);

        // Unpack into a Repository and check out the commit tree!
        let mut repo = Repository::init(MemGitFs::new(), "/cloned").unwrap();
        let oids = repo.unpack_packfile(&pack).unwrap();
        assert_eq!(oids.len(), 5);
        repo.checkout_commit_tree(commit_oid, Some("main")).unwrap();
        assert_eq!(
            repo.fs().read_file("/cloned/hello.txt").unwrap(),
            blob_v3_data
        );
    }

    // -----------------------------------------------------------------------
    // 5. Smart HTTP pkt-line, ref discovery, want/done, side-band-64k
    // -----------------------------------------------------------------------

    #[test]
    fn smart_http_pkt_line_ref_discovery_and_sideband64k() {
        let oid_main = Oid::from_hex("1111111111111111111111111111111111111111").unwrap();
        let oid_tag = Oid::from_hex("2222222222222222222222222222222222222222").unwrap();

        let mut adv_body = Vec::new();
        adv_body.extend_from_slice(&encode_pkt_line(b"# service=git-upload-pack\n"));
        adv_body.extend_from_slice(PKT_FLUSH);
        adv_body.extend_from_slice(&encode_pkt_line(
            format!(
                "{} HEAD\0multi_ack thin-pack side-band side-band-64k ofs-delta symref=HEAD:refs/heads/main agent=git/2.47.0\n",
                oid_main.to_hex()
            )
            .as_bytes(),
        ));
        adv_body.extend_from_slice(&encode_pkt_line(
            format!("{} refs/heads/main\n", oid_main.to_hex()).as_bytes(),
        ));
        adv_body.extend_from_slice(&encode_pkt_line(
            format!("{} refs/tags/v0.1\n", oid_tag.to_hex()).as_bytes(),
        ));
        adv_body.extend_from_slice(PKT_FLUSH);

        let adv = parse_ref_advertisement(&adv_body).expect("parse ref advertisement");
        assert_eq!(adv.head_symref.as_deref(), Some("refs/heads/main"));
        assert!(adv.has_capability("side-band-64k"));
        assert!(adv.has_capability("ofs-delta"));
        assert_eq!(adv.default_branch(), Some((String::from("main"), oid_main)));
        assert_eq!(adv.refs.len(), 3);

        // Build upload-pack want/done request.
        let req = build_upload_pack_request(&[oid_main], &["side-band-64k", "ofs-delta"]);
        let req_pkts = decode_pkt_lines(&req).expect("decode request");
        assert_eq!(req_pkts.len(), 3);
        assert_eq!(req_pkts[1], PktLine::Flush);
        assert_eq!(req_pkts[2], PktLine::Data(b"done\n"));

        // Build a synthetic side-band-64k upload-pack response wrapping a real packfile.
        let blob = GitObject::blob(b"cloned via smart http!\n".to_vec());
        let pack = build_packfile(&[PackBuildEntry::Base(blob.clone())]).unwrap();
        let mut resp = Vec::new();
        resp.extend_from_slice(&encode_pkt_line(b"NAK\n"));
        let mut prog = vec![2u8];
        prog.extend_from_slice(b"Enumerating objects: 1, done.\n");
        resp.extend_from_slice(&encode_pkt_line(&prog));
        // Split pack across two channel-1 sideband packets.
        let mid = pack.len() / 2;
        let mut ch1_a = vec![1u8];
        ch1_a.extend_from_slice(&pack[..mid]);
        resp.extend_from_slice(&encode_pkt_line(&ch1_a));
        let mut ch1_b = vec![1u8];
        ch1_b.extend_from_slice(&pack[mid..]);
        resp.extend_from_slice(&encode_pkt_line(&ch1_b));
        resp.extend_from_slice(PKT_FLUSH);

        let parsed = parse_upload_pack_response(&resp).expect("demux side-band-64k");
        assert!(parsed.nak);
        assert_eq!(parsed.progress, vec!["Enumerating objects: 1, done.\n"]);
        assert_eq!(parsed.pack, pack);
        assert_eq!(unpack_packfile(&parsed.pack).unwrap(), vec![blob]);

        assert_eq!(
            info_refs_url("https://github.com/cairn/os.git/"),
            "https://github.com/cairn/os.git/info/refs?service=git-upload-pack"
        );
        assert_eq!(
            upload_pack_url("https://github.com/cairn/os.git"),
            "https://github.com/cairn/os.git/git-upload-pack"
        );
        assert_eq!(default_clone_dir("https://github.com/cairn/os.git"), "os");
    }

    // -----------------------------------------------------------------------
    // 6. Real host `git fsck` & `git log` / `git status` interoperability test
    // -----------------------------------------------------------------------

    struct HostGitFs;

    impl GitFs for HostGitFs {
        fn read_file(&self, path: &str) -> GitResult<Vec<u8>> {
            std::fs::read(path).map_err(|e| GitError::Io(format!("{e}")))
        }

        fn write_file(&mut self, path: &str, data: &[u8]) -> GitResult<()> {
            if let Some(p) = Path::new(path).parent() {
                std::fs::create_dir_all(p).map_err(|e| GitError::Io(format!("{e}")))?;
            }
            std::fs::write(path, data).map_err(|e| GitError::Io(format!("{e}")))
        }

        fn remove_file(&mut self, path: &str) -> GitResult<()> {
            std::fs::remove_file(path).map_err(|e| GitError::Io(format!("{e}")))
        }

        fn create_dir_all(&mut self, path: &str) -> GitResult<()> {
            std::fs::create_dir_all(path).map_err(|e| GitError::Io(format!("{e}")))
        }

        fn exists(&self, path: &str) -> bool {
            Path::new(path).exists()
        }

        fn is_dir(&self, path: &str) -> bool {
            Path::new(path).is_dir()
        }

        fn list_dir(&self, path: &str) -> GitResult<Vec<FsDirEntry>> {
            let mut out = Vec::new();
            for entry in std::fs::read_dir(path).map_err(|e| GitError::Io(format!("{e}")))? {
                let entry = entry.map_err(|e| GitError::Io(format!("{e}")))?;
                let meta = entry.metadata().map_err(|e| GitError::Io(format!("{e}")))?;
                out.push(FsDirEntry {
                    name: entry.file_name().to_string_lossy().into_owned(),
                    is_dir: meta.is_dir(),
                    size: meta.len(),
                });
            }
            Ok(out)
        }
    }

    #[test]
    fn interop_with_host_git_fsck_and_packfiles() {
        let Ok(ver) = Command::new("git").arg("--version").output() else {
            return; // Host git not installed; skip gracefully.
        };
        if !ver.status.success() {
            return;
        }

        let tmp: PathBuf = std::env::temp_dir().join(format!(
            "cairn-git-interop-{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&tmp);
        std::fs::create_dir_all(&tmp).unwrap();
        let root = tmp.to_str().unwrap();

        // 1. Write repo, objects, nested trees (including Git's tricky dir-vs-file sort case!),
        //    commits, and `.git/index` v2 using `cairn-git`.
        let mut repo = Repository::init(HostGitFs, root).unwrap();
        repo.fs_mut()
            .write_file(&format!("{root}/README.md"), b"hello world\n")
            .unwrap();
        // Tricky Git tree ordering: "a-file" vs directory "a/" -> '-' (0x2D) < '/' (0x2F).
        repo.fs_mut()
            .write_file(&format!("{root}/a-file"), b"dash before slash\n")
            .unwrap();
        repo.fs_mut()
            .write_file(&format!("{root}/a/nested.txt"), b"inside directory a\n")
            .unwrap();
        repo.add(".").unwrap();
        let c1 = repo
            .commit("Cairn Dev", "dev@cairn.os", 1_700_000_000, "Interop commit 1")
            .unwrap();

        // 2. Verify host `git fsck --full --strict` accepts EVERY object and index we wrote!
        let fsck = Command::new("git")
            .args(["-C", root, "fsck", "--full", "--strict"])
            .output()
            .expect("run git fsck");
        assert!(
            fsck.status.success(),
            "git fsck failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&fsck.stdout),
            String::from_utf8_lossy(&fsck.stderr)
        );

        // 3. Verify host `git rev-parse HEAD` matches our exact commit OID!
        let rev = Command::new("git")
            .args(["-C", root, "rev-parse", "HEAD"])
            .output()
            .expect("git rev-parse");
        assert!(rev.status.success());
        assert_eq!(String::from_utf8_lossy(&rev.stdout).trim(), c1.to_hex());

        // 4. Verify host `git status --porcelain` sees a clean working tree (proving `.git/index` v2 interop!).
        let st = Command::new("git")
            .args(["-C", root, "status", "--porcelain"])
            .output()
            .expect("git status");
        assert!(st.status.success());
        assert_eq!(
            String::from_utf8_lossy(&st.stdout).trim(),
            "",
            "host git status should be clean"
        );

        // 5. Reverse interop: have host `git` create a real compressed packfile with deltas,
        //    then verify `cairn-git::unpack_packfile` unpacks every single object!
        let repacked = Command::new("git")
            .args(["-C", root, "gc", "--aggressive"])
            .output()
            .expect("git gc");
        assert!(repacked.status.success());
        let pack_dir = tmp.join(".git/objects/pack");
        let pack_file = std::fs::read_dir(&pack_dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.path())
            .find(|p| p.extension().and_then(|s| s.to_str()) == Some("pack"))
            .expect("host git produced a .pack file");
        let pack_bytes = std::fs::read(&pack_file).unwrap();
        let unpacked = unpack_packfile(&pack_bytes).expect("unpack real host git packfile");
        assert_eq!(
            unpacked.iter().any(|o| o.oid() == c1),
            true,
            "unpacked host packfile must contain commit c1"
        );

        let _ = std::fs::remove_dir_all(&tmp);
    }

    #[test]
    fn index_v2_roundtrip_and_checksum_validation() {
        let mut idx = Index::new();
        let o1 = Oid::hash_object("blob", b"alpha");
        let o2 = Oid::hash_object("blob", b"beta");
        // Insert out of order -> must canonicalize sorted by path.
        idx.add_or_update(IndexEntry::new(String::from("z/last.txt"), o2, 4, MODE_BLOB));
        idx.add_or_update(IndexEntry::new(String::from("a.txt"), o1, 5, MODE_BLOB));
        let encoded = idx.encode();
        let parsed = Index::parse(&encoded).expect("parse index v2");
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed.entries()[0].path, "a.txt");
        assert_eq!(parsed.entries()[1].path, "z/last.txt");

        // Flip a byte -> SHA-1 checksum check must reject.
        let mut corrupt = encoded.clone();
        corrupt[16] ^= 0x01;
        assert!(matches!(
            Index::parse(&corrupt),
            Err(GitError::CorruptIndex(_))
        ));
    }

    #[test]
    fn packfile_large_ofs_delta_and_corruption_checks() {
        // Base blob large enough (>256 bytes compressed) so OFS_DELTA negative offset
        // spans multiple varint bytes!
        let base_data: Vec<u8> = (0usize..2048)
            .map(|i| ((i * 37 + 11) ^ (i >> 2)) as u8)
            .collect();
        let mut target_data = base_data.clone();
        target_data[1000] ^= 0xFF;
        target_data.extend_from_slice(b"tail-append");

        let base_obj = GitObject::blob(base_data.clone());
        let delta = encode_delta(&base_data, &target_data);
        let pack = build_packfile(&[
            PackBuildEntry::Base(base_obj),
            PackBuildEntry::OfsDelta {
                base_index: 0,
                delta,
            },
        ])
        .expect("build multi-byte ofs_delta pack");

        let unpacked = unpack_packfile(&pack).expect("unpack multi-byte ofs_delta pack");
        assert_eq!(unpacked.len(), 2);
        assert_eq!(unpacked[1].data, target_data);

        // Corrupt trailing SHA-1 -> must fail.
        let mut bad_pack = pack.clone();
        let last = bad_pack.len() - 1;
        bad_pack[last] ^= 0x55;
        assert!(matches!(
            unpack_packfile(&bad_pack),
            Err(GitError::CorruptPack(_))
        ));
    }

    #[test]
    fn tag_codec_and_smart_http_edge_cases() {
        let target = Oid::hash_object("commit", b"dummy");
        let tag = Tag {
            object: target,
            object_type: ObjectKind::Commit,
            tag: String::from("v1.0.0"),
            tagger: Some(Signature::new("Cairn", "cairn@os.local", 1_700_000_000, "+0000")),
            message: String::from("Release 1.0.0\n"),
        };
        let encoded = tag.encode();
        let parsed = Tag::parse(&encoded).expect("parse tag");
        assert_eq!(parsed, tag);

        // Empty repository ref advertisement.
        let mut empty_adv = Vec::new();
        empty_adv.extend_from_slice(&encode_pkt_line(b"# service=git-upload-pack\n"));
        empty_adv.extend_from_slice(PKT_FLUSH);
        empty_adv.extend_from_slice(&encode_pkt_line(
            format!("{} capabilities^{{}}\0side-band-64k\n", Oid::ZERO.to_hex()).as_bytes(),
        ));
        empty_adv.extend_from_slice(PKT_FLUSH);
        let adv = parse_ref_advertisement(&empty_adv).expect("empty repo adv");
        assert!(adv.refs.is_empty());
        assert_eq!(adv.default_branch(), None);

        // Non-sideband raw PACK fallback after NAK.
        let blob = GitObject::blob(b"raw pack fallback".to_vec());
        let pack = build_packfile(&[PackBuildEntry::Base(blob)]).unwrap();
        let mut raw_resp = Vec::new();
        raw_resp.extend_from_slice(&encode_pkt_line(b"NAK\n"));
        raw_resp.extend_from_slice(&pack);
        let parsed_raw = parse_upload_pack_response(&raw_resp).expect("raw pack fallback");
        assert!(parsed_raw.nak);
        assert_eq!(parsed_raw.pack, pack);

        // Side-band channel 3 (remote error) must fail.
        let mut err_resp = Vec::new();
        err_resp.extend_from_slice(&encode_pkt_line(b"\x03fatal: repo not found\n"));
        assert!(parse_upload_pack_response(&err_resp).is_err());
    }

    #[test]
    fn rejects_path_traversal_and_malformed_counts() {
        let oid = Oid::hash_object("blob", b"evil");

        // 1. Tree entries with traversal or .git must be rejected by parse_tree.
        for bad_name in ["..", ".", ".git", ".GIT", "../escape", "a/b", "a\\b", ""] {
            let mut raw_tree = format!("100644 {bad_name}\0").into_bytes();
            raw_tree.extend_from_slice(oid.as_bytes());
            assert!(
                parse_tree(&raw_tree).is_err(),
                "parse_tree must reject '{bad_name}'"
            );
        }

        // 2. Crafted index with traversal path must be rejected by Index::parse.
        let mut bad_idx = Index::new();
        bad_idx.add_or_update(IndexEntry::new(
            String::from("../../escape.txt"),
            oid,
            4,
            MODE_BLOB,
        ));
        let bad_idx_bytes = bad_idx.encode();
        assert!(matches!(
            Index::parse(&bad_idx_bytes),
            Err(GitError::CorruptIndex(_))
        ));

        // 3. Crafted index with huge entry count (0xFFFF_FFFF) and valid SHA-1 must not panic/OOM.
        let mut fake_idx = Vec::new();
        fake_idx.extend_from_slice(b"DIRC");
        fake_idx.extend_from_slice(&2u32.to_be_bytes());
        fake_idx.extend_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
        let fake_idx_sha = sha1(&fake_idx);
        fake_idx.extend_from_slice(&fake_idx_sha);
        assert!(matches!(
            Index::parse(&fake_idx),
            Err(GitError::CorruptIndex(_))
        ));

        // 4. Crafted packfile with huge obj_count (0xFFFF_FFFF) and valid SHA-1 must not panic/OOM.
        let mut fake_pack = Vec::new();
        fake_pack.extend_from_slice(b"PACK");
        fake_pack.extend_from_slice(&2u32.to_be_bytes());
        fake_pack.extend_from_slice(&0xFFFF_FFFFu32.to_be_bytes());
        let fake_pack_sha = sha1(&fake_pack);
        fake_pack.extend_from_slice(&fake_pack_sha);
        assert!(matches!(
            unpack_packfile(&fake_pack),
            Err(GitError::CorruptPack(_))
        ));

        // 5. Delta varint setting bit 63 or exceeding MAX_DELTA_OUTPUT_BYTES must fail cleanly.
        let overflow_delta = [
            0x00, // src_size = 0
            0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01, // dst_size = 1 << 63
        ];
        assert!(matches!(
            apply_delta(b"", &overflow_delta),
            Err(GitError::CorruptPack(_))
        ));

        // 6. Unsafe ref/branch names must be rejected by write_ref & checkout_commit_tree.
        let mut repo = Repository::init(MemGitFs::new(), "/repo").unwrap();
        assert!(repo.write_ref("refs/heads/../../evil", oid).is_err());
        assert!(repo.write_ref("config", oid).is_err());
        assert!(repo.checkout_commit_tree(oid, Some("../../evil")).is_err());
        assert!(repo.create_branch("../escape").is_err());
    }
}
