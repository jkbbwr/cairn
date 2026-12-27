use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::error::{Error, Result};
use crate::rt::try_with_runtime;

const MAX_STREAM_READ_BYTES: usize = 128 * 1024 * 1024;

/// Read the bytes of a named `cairn-store` object, streaming across multiple slab chunks.
pub fn get(name: &str) -> Result<Vec<u8>> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| m.store_get(name)) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        let chunk_size = proc.slab().slot_size() as usize;
        if chunk_size == 0 {
            return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
        }
        let mut out = Vec::new();
        let mut chunk = vec![0u8; chunk_size];
        let mut offset = 0u64;
        loop {
            let n = proc.store_get_at(&mut rt.sys, name, offset, &mut chunk)?;
            let n = n.min(chunk_size);
            out.extend_from_slice(&chunk[..n]);
            offset += n as u64;
            if n < chunk_size || out.len() >= MAX_STREAM_READ_BYTES {
                break;
            }
        }
        Ok(out)
    })
}

/// Read a named `cairn-store` object as UTF-8 text.
pub fn get_string(name: &str) -> Result<String> {
    let bytes = get(name)?;
    Ok(String::from_utf8(bytes)
        .unwrap_or_else(|e| String::from_utf8_lossy(e.as_bytes()).into_owned()))
}

/// Create or update a named `cairn-store` object, streaming across multiple slab chunks.
pub fn put(name: &str, data: &[u8]) -> Result<()> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| m.store_put(name, data)) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        let chunk_size = proc.slab().slot_size() as usize;
        if chunk_size == 0 {
            return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
        }
        if data.is_empty() {
            proc.store_put_chunk(&mut rt.sys, name, &[], false)?;
            return Ok(());
        }
        for (idx, chunk) in data.chunks(chunk_size).enumerate() {
            proc.store_put_chunk(&mut rt.sys, name, chunk, idx > 0)?;
        }
        Ok(())
    })
}

/// Create or update a named `cairn-store` object across as many chunks as needed.
pub fn put_capped(name: &str, data: &[u8]) -> Result<(usize, bool)> {
    put(name, data)?;
    Ok((data.len(), false))
}

/// Metadata summary of a `cairn-store` object returned by [`query`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreObjectInfo {
    pub id: u64,
    pub name: String,
    pub size: u64,
    pub sealed: bool,
    pub tags: Vec<(String, String)>,
}

/// Metadata summary of a `cairn-store` O(1) CoW snapshot returned by [`snap_list`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StoreSnapshotInfo {
    pub id: u64,
    pub name: String,
    pub object_count: u64,
}

pub(crate) fn decode_query_response(raw: &[u8]) -> Result<Vec<StoreObjectInfo>> {
    let mut r = cairn_svc::WireReader::new(raw);
    let count = r
        .read_u16()
        .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let hdr = cairn_svc::decode_store_obj_summary(&mut r)
            .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
        let mut tags = Vec::with_capacity(hdr.tag_count as usize);
        for _ in 0..hdr.tag_count {
            let (k, v) = cairn_svc::decode_store_tag_pair(&mut r)
                .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
            tags.push((String::from(k), String::from(v)));
        }
        out.push(StoreObjectInfo {
            id: hdr.id,
            name: String::from(hdr.name),
            size: hdr.size,
            sealed: hdr.sealed,
            tags,
        });
    }
    Ok(out)
}

pub(crate) fn decode_snap_list_response(raw: &[u8]) -> Result<Vec<StoreSnapshotInfo>> {
    let mut r = cairn_svc::WireReader::new(raw);
    let count = r
        .read_u16()
        .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))? as usize;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let hdr = cairn_svc::decode_store_snap_summary(&mut r)
            .ok_or(Error::Errno(cairn_abi::errno::ERR_INVAL))?;
        out.push(StoreSnapshotInfo {
            id: hdr.id,
            name: String::from(hdr.name),
            object_count: hdr.object_count,
        });
    }
    Ok(out)
}

/// Query `cairn-store` objects matching an optional `"key=value"` filter (or all objects
/// when `filter` is `None`), transparently paging across slab windows with no 4 KiB cap.
pub fn query(filter: Option<&str>) -> Result<Vec<StoreObjectInfo>> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| m.store_query(filter)) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        let slot_size = proc.slab().slot_size() as usize;
        if slot_size == 0 {
            return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
        }
        let mut buf = vec![0u8; slot_size];
        let mut all = Vec::new();
        let mut cursor = 0usize;
        loop {
            let (n, next) = proc.store_query_page(&mut rt.sys, filter, cursor, &mut buf)?;
            let page = decode_query_response(&buf[..n])?;
            let got = page.len();
            all.extend(page);
            if next == 0 || next <= cursor || got == 0 {
                break;
            }
            cursor = next;
        }
        Ok(all)
    })
}

/// Fluent, type-safe query builder over `cairn-store` objects.
///
/// Example:
/// ```ignore
/// let docs = cairn::std::store::Query::new()
///     .tag("kind", "doc")
///     .has_tag("author")
///     .sealed(true)
///     .name_prefix("notes/")
///     .limit(10)
///     .run()?;
/// ```
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query {
    tags: Vec<(String, String)>,
    has_tags: Vec<String>,
    sealed: Option<bool>,
    name_prefix: Option<String>,
    limit: Option<usize>,
}

impl Query {
    /// Create an empty query matching all objects.
    #[inline]
    pub fn new() -> Self {
        Self::default()
    }

    /// Require that matching objects carry metadata tag `key = val`.
    pub fn tag(mut self, key: impl Into<String>, val: impl Into<String>) -> Self {
        self.tags.push((key.into(), val.into()));
        self
    }

    /// Require that matching objects carry metadata tag `key` (with any value).
    pub fn has_tag(mut self, key: impl Into<String>) -> Self {
        self.has_tags.push(key.into());
        self
    }

    /// Filter objects by their immutable `sealed` flag.
    pub fn sealed(mut self, sealed: bool) -> Self {
        self.sealed = Some(sealed);
        self
    }

    /// Require that matching object names start with `prefix`.
    pub fn name_prefix(mut self, prefix: impl Into<String>) -> Self {
        self.name_prefix = Some(prefix.into());
        self
    }

    /// Cap the number of returned objects to at most `max`.
    pub fn limit(mut self, max: usize) -> Self {
        self.limit = Some(max);
        self
    }

    /// Build a server-side wire filter string for pushdown when tokens are whitespace-safe.
    pub(crate) fn build_wire_filter(&self) -> Option<String> {
        let mut parts: Vec<String> = Vec::new();
        for (k, v) in &self.tags {
            if !k.is_empty()
                && !k.contains(char::is_whitespace)
                && !k.contains('=')
                && !v.contains(char::is_whitespace)
            {
                parts.push(alloc::format!("{k}={v}"));
            }
        }
        for k in &self.has_tags {
            if !k.is_empty() && !k.contains(char::is_whitespace) && !k.contains('=') {
                parts.push(k.clone());
            }
        }
        if parts.is_empty() {
            None
        } else {
            Some(parts.join(" "))
        }
    }

    /// Evaluate all configured predicates against a single [`StoreObjectInfo`].
    pub(crate) fn matches(&self, obj: &StoreObjectInfo) -> bool {
        if let Some(want_sealed) = self.sealed
            && obj.sealed != want_sealed
        {
            return false;
        }
        if let Some(prefix) = &self.name_prefix
            && !obj.name.starts_with(prefix.as_str())
        {
            return false;
        }
        for (k, v) in &self.tags {
            if !obj.tags.iter().any(|(tk, tv)| tk == k && tv == v) {
                return false;
            }
        }
        for k in &self.has_tags {
            if !obj.tags.iter().any(|(tk, _)| tk == k) {
                return false;
            }
        }
        true
    }

    /// Apply all predicates and the optional `limit` to an object list.
    pub(crate) fn apply(&self, objs: Vec<StoreObjectInfo>) -> Vec<StoreObjectInfo> {
        let iter = objs.into_iter().filter(|o| self.matches(o));
        match self.limit {
            Some(max) => iter.take(max).collect(),
            None => iter.collect(),
        }
    }

    /// Execute the query against `cairn-store`.
    pub fn run(self) -> Result<Vec<StoreObjectInfo>> {
        let wire_filter = self.build_wire_filter();
        let raw = query(wire_filter.as_deref())?;
        Ok(self.apply(raw))
    }
}

/// List all objects currently stored in `cairn-store`.
#[inline]
pub fn list() -> Result<Vec<StoreObjectInfo>> {
    query(None)
}

/// Query all `cairn-store` objects carrying metadata tag `key = val`.
#[inline]
pub fn by_tag(key: &str, val: &str) -> Result<Vec<StoreObjectInfo>> {
    Query::new().tag(key, val).run()
}

/// Return `true` if a named object `name` exists in `cairn-store`.
pub fn exists(name: &str) -> Result<bool> {
    if name.is_empty() {
        return Ok(false);
    }
    let filter = if !name.contains(char::is_whitespace) && !name.contains('=') {
        Some(name)
    } else {
        None
    };
    let objs = query(filter)?;
    Ok(objs.into_iter().any(|o| o.name == name))
}

/// Set (`Some(value)`) or remove (`None`) metadata tag `key` on named object `name`.
pub fn tag(name: &str, key: &str, value: Option<&str>) -> Result<()> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| m.store_tag(name, key, value)) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        proc.store_tag(&mut rt.sys, name, key, value)?;
        Ok(())
    })
}

/// Permanently seal named `cairn-store` object `name` immutable.
pub fn seal(name: &str) -> Result<()> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| m.store_seal(name)) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        proc.store_seal(&mut rt.sys, name)?;
        Ok(())
    })
}

/// Delete an unsealed named `cairn-store` object `name`.
pub fn delete(name: &str) -> Result<()> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| m.store_delete(name)) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        proc.store_delete(&mut rt.sys, name)?;
        Ok(())
    })
}

/// Create an O(1) CoW `cairn-store` snapshot named `label`, returning its snapshot ID.
pub fn snap_create(label: &str) -> Result<u64> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| m.store_snap_create(label)) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        Ok(proc.store_snap_create(&mut rt.sys, label)?)
    })
}

/// List all `cairn-store` snapshots, transparently paging across slab windows.
pub fn snap_list() -> Result<Vec<StoreSnapshotInfo>> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| m.store_snap_list()) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        let slot_size = proc.slab().slot_size() as usize;
        if slot_size == 0 {
            return Err(Error::Errno(cairn_abi::errno::ERR_INVAL));
        }
        let mut buf = vec![0u8; slot_size];
        let mut all = Vec::new();
        let mut cursor = 0usize;
        loop {
            let (n, next) = proc.store_snap_list_page(&mut rt.sys, cursor, &mut buf)?;
            let page = decode_snap_list_response(&buf[..n])?;
            let got = page.len();
            all.extend(page);
            if next == 0 || next <= cursor || got == 0 {
                break;
            }
            cursor = next;
        }
        Ok(all)
    })
}

/// Atomically roll back `cairn-store` to the named snapshot `label`.
pub fn rollback(label: &str) -> Result<()> {
    #[cfg(not(target_os = "none"))]
    if let Some(res) = crate::mock::with_active_mock(|m| m.store_rollback(label)) {
        return res;
    }
    try_with_runtime(|rt| {
        let proc = rt
            .proc
            .as_mut()
            .ok_or(Error::NotAvailable("proc channel"))?;
        proc.store_rollback(&mut rt.sys, label)?;
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decode_store_query_and_snap_responses() {
        let mut buf = [0u8; 256];
        let mut w = cairn_svc::WireWriter::new(&mut buf);
        assert!(w.write_u16(2));
        assert!(cairn_svc::encode_store_obj_summary(
            &mut w,
            1,
            "doc/readme",
            42,
            true,
            &[("lang", "en"), ("kind", "doc")],
        ));
        assert!(cairn_svc::encode_store_obj_summary(
            &mut w,
            2,
            "tmp/log",
            128,
            false,
            &[],
        ));
        let len = w.finish();

        let objs = decode_query_response(&buf[..len]).expect("decode_query_response");
        assert_eq!(
            objs,
            vec![
                StoreObjectInfo {
                    id: 1,
                    name: String::from("doc/readme"),
                    size: 42,
                    sealed: true,
                    tags: vec![
                        (String::from("lang"), String::from("en")),
                        (String::from("kind"), String::from("doc")),
                    ],
                },
                StoreObjectInfo {
                    id: 2,
                    name: String::from("tmp/log"),
                    size: 128,
                    sealed: false,
                    tags: Vec::new(),
                },
            ]
        );
        assert!(decode_query_response(&buf[..1]).is_err());

        let mut sbuf = [0u8; 128];
        let mut sw = cairn_svc::WireWriter::new(&mut sbuf);
        assert!(sw.write_u16(1));
        assert!(cairn_svc::encode_store_snap_summary(&mut sw, 7, "v1", 2));
        let slen = sw.finish();
        let snaps = decode_snap_list_response(&sbuf[..slen]).expect("decode_snap_list");
        assert_eq!(
            snaps,
            vec![StoreSnapshotInfo {
                id: 7,
                name: String::from("v1"),
                object_count: 2,
            }]
        );
        assert!(decode_snap_list_response(&sbuf[..1]).is_err());

        // Without initialized runtime, all store APIs fail cleanly with NotAvailable.
        assert!(matches!(query(None), Err(Error::NotAvailable(_))));
        assert!(matches!(list(), Err(Error::NotAvailable(_))));
        assert!(matches!(by_tag("k", "v"), Err(Error::NotAvailable(_))));
        assert!(matches!(exists("a"), Err(Error::NotAvailable(_))));
        assert!(matches!(
            Query::new().tag("kind", "doc").run(),
            Err(Error::NotAvailable(_))
        ));
        assert!(matches!(
            tag("a", "k", Some("v")),
            Err(Error::NotAvailable(_))
        ));
        assert!(matches!(seal("a"), Err(Error::NotAvailable(_))));
        assert!(matches!(delete("a"), Err(Error::NotAvailable(_))));
        assert!(matches!(snap_create("s"), Err(Error::NotAvailable(_))));
        assert!(matches!(snap_list(), Err(Error::NotAvailable(_))));
        assert!(matches!(rollback("s"), Err(Error::NotAvailable(_))));
    }

    #[test]
    fn query_builder_filters_tags_sealed_prefix_and_limit() {
        let sample = vec![
            StoreObjectInfo {
                id: 1,
                name: String::from("doc/readme"),
                size: 100,
                sealed: true,
                tags: vec![
                    (String::from("kind"), String::from("doc")),
                    (String::from("lang"), String::from("en")),
                ],
            },
            StoreObjectInfo {
                id: 2,
                name: String::from("doc/draft"),
                size: 50,
                sealed: false,
                tags: vec![
                    (String::from("kind"), String::from("doc")),
                    (String::from("author"), String::from("alice")),
                ],
            },
            StoreObjectInfo {
                id: 3,
                name: String::from("doc/spec"),
                size: 200,
                sealed: true,
                tags: vec![
                    (String::from("kind"), String::from("doc")),
                    (String::from("author"), String::from("bob")),
                ],
            },
            StoreObjectInfo {
                id: 4,
                name: String::from("bin/stone"),
                size: 8192,
                sealed: true,
                tags: vec![(String::from("tag"), String::from("bin"))],
            },
        ];

        // Tag key=val match
        let docs = Query::new().tag("kind", "doc").apply(sample.clone());
        assert_eq!(docs.len(), 3);

        // has_tag match
        let authored = Query::new().has_tag("author").apply(sample.clone());
        assert_eq!(authored.len(), 2);
        assert_eq!(authored[0].id, 2);
        assert_eq!(authored[1].id, 3);

        // sealed match (true and false)
        let unsealed = Query::new().sealed(false).apply(sample.clone());
        assert_eq!(unsealed.len(), 1);
        assert_eq!(unsealed[0].name, "doc/draft");

        let sealed_docs = Query::new()
            .tag("kind", "doc")
            .sealed(true)
            .apply(sample.clone());
        assert_eq!(sealed_docs.len(), 2);
        assert_eq!(sealed_docs[0].id, 1);
        assert_eq!(sealed_docs[1].id, 3);

        // name_prefix + limit
        let limited = Query::new()
            .name_prefix("doc/")
            .limit(2)
            .apply(sample.clone());
        assert_eq!(limited.len(), 2);
        assert_eq!(limited[0].name, "doc/readme");
        assert_eq!(limited[1].name, "doc/draft");

        // Combined chain
        let q = Query::new()
            .tag("kind", "doc")
            .has_tag("author")
            .sealed(true)
            .name_prefix("doc/")
            .limit(5);
        assert_eq!(q.build_wire_filter().as_deref(), Some("kind=doc author"));
        let res = q.apply(sample.clone());
        assert_eq!(res.len(), 1);
        assert_eq!(res[0].name, "doc/spec");

        // Limit 0 returns empty
        assert!(Query::new().limit(0).apply(sample).is_empty());
    }
}
