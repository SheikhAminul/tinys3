//! Multipart uploads on one node: parts are files under `parts/`, tracked in the index until the upload is
//! completed (the parts are joined into one ordinary object file) or aborted.
//!
//! Joining copies the parts. On Linux the copy runs inside the kernel (`copy_file_range`), and on file systems
//! with reflinks (XFS, Btrfs) it shares blocks instead of copying them. The disk needs room for the whole object
//! a second time while the copy runs; the byte count against capacity doesn't double.

use crate::checksum::{Algorithm, Hasher};
use crate::error::{S3Error, internal};
use crate::store::{
    Applied, Batch, Fatal, Meta, NewObject, PARTS, Reader, Reply, Store, TempFile, UPLOADS, Upload, create_temp, db_err, disk_free, footer, index_key, io_err,
    later, move_into_place, put, put_checksum, put_headers, put_str,
};
use crate::util::{hex, now_ms, random};
use hyper::StatusCode;
use md5::{Digest, Md5};
use redb::{ReadableDatabase, ReadableTable, WriteTransaction};
use std::io::{Read, Write};
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// S3's limits: parts are numbered 1 to 10,000, and every part but the last holds at least 5 MiB.
pub const MAX_PARTS: u16 = 10_000;
pub const MIN_PART_SIZE: u64 = 5 << 20;
/// How often, at most, starting an upload also clears expired ones.
const SWEEP_EVERY_MS: i64 = 3_600_000;

/// An unfinished upload: where it goes and the metadata it will have.
#[derive(Clone)]
pub struct UploadInfo {
    pub bucket: String,
    pub key: String,
    pub created: i64,
    pub new: NewObject,
    /// The final checksum covers the whole object (S3's FULL_OBJECT type) instead of the parts' checksums.
    pub full_object: bool,
}

impl UploadInfo {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut b = Vec::new();
        put_str(&mut b, &self.bucket);
        put_str(&mut b, &self.key);
        b.extend_from_slice(&self.created.to_le_bytes());
        put_str(&mut b, &self.new.content_type);
        b.push(self.new.checksum_algorithm.map_or(255, |a| a.id()));
        b.push(self.full_object as u8);
        put_headers(&mut b, &self.new.headers);
        b
    }

    pub(crate) fn decode(b: &[u8]) -> Option<UploadInfo> {
        let mut r = Reader(b);
        let bucket = r.str()?;
        let key = r.str()?;
        let created = i64::from_le_bytes(r.array()?);
        let content_type = r.str()?;
        let checksum_algorithm = match r.u8()? {
            255 => None,
            a => Some(Algorithm::from_id(a)?),
        };
        let full_object = r.u8()? == 1;
        let headers = r.headers()?;
        r.0.is_empty().then_some(UploadInfo { bucket, key, created, new: NewObject { content_type, checksum_algorithm, headers }, full_object })
    }
}

/// A stored part.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartInfo {
    pub file: [u8; 16],
    pub size: u64,
    pub md5: [u8; 16],
    pub mtime: i64,
    pub checksum: Option<(Algorithm, Vec<u8>)>,
}

impl PartInfo {
    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(64);
        b.extend_from_slice(&self.file);
        b.extend_from_slice(&self.size.to_le_bytes());
        b.extend_from_slice(&self.md5);
        b.extend_from_slice(&self.mtime.to_le_bytes());
        put_checksum(&mut b, &self.checksum);
        b
    }

    pub fn decode(b: &[u8]) -> Option<PartInfo> {
        let mut r = Reader(b);
        let file = r.array()?;
        let size = u64::from_le_bytes(r.array()?);
        let md5 = r.array()?;
        let mtime = i64::from_le_bytes(r.array()?);
        let checksum = r.checksum()?;
        r.0.is_empty().then_some(PartInfo { file, size, md5, mtime, checksum })
    }

    pub fn etag(&self) -> String {
        format!("\"{}\"", hex(&self.md5))
    }
}

fn part_key(upload: &[u8; 16], number: u16) -> [u8; 18] {
    let mut k = [0u8; 18];
    k[..16].copy_from_slice(upload);
    k[16..].copy_from_slice(&number.to_be_bytes());
    k
}

pub fn no_upload() -> S3Error {
    S3Error::new(
        StatusCode::NOT_FOUND,
        "NoSuchUpload",
        "The specified multipart upload does not exist. The upload ID might be invalid, or the multipart upload might have been aborted or completed.",
    )
}

pub fn invalid_part(msg: &str) -> S3Error {
    S3Error::new(StatusCode::BAD_REQUEST, "InvalidPart", msg)
}

/// Changes the writer applies for multipart uploads.
pub enum Op {
    Create { id: [u8; 16], info: Vec<u8>, reply: Reply<()> },
    Part { upload: [u8; 16], number: u16, part: PartInfo, reply: Reply<()> },
    Complete { upload: [u8; 16], key: Vec<u8>, meta: Meta, files: Vec<(u16, [u8; 16])>, reply: Reply<()> },
    Abort { upload: [u8; 16], reply: Reply<()> },
    Expire { cutoff: i64, reply: Reply<usize> },
}

impl Op {
    pub(crate) fn fail(self) -> crate::store::Pending {
        match self {
            Op::Create { reply, .. } | Op::Part { reply, .. } | Op::Complete { reply, .. } | Op::Abort { reply, .. } => later(reply, Err(S3Error::internal())),
            Op::Expire { reply, .. } => later(reply, Err(S3Error::internal())),
        }
    }
}

pub(crate) fn apply(w: &WriteTransaction, b: &mut Batch, op: Op) -> Applied {
    macro_rules! run {
        ($reply:expr, $body:expr) => {
            match $body {
                Ok(r) => Ok(later($reply, r)),
                Err(Fatal(e)) => Err((e, later($reply, Err(S3Error::internal())))),
            }
        };
    }
    match op {
        Op::Create { id, info, reply } => run!(reply, create(w, b, &id, &info)),
        Op::Part { upload, number, part, reply } => run!(reply, add_part(w, b, &upload, number, &part)),
        Op::Complete { upload, key, meta, files, reply } => run!(reply, complete(w, b, &upload, &key, &meta, &files)),
        Op::Abort { upload, reply } => run!(reply, abort(w, b, &upload).map(|found| if found { Ok(()) } else { Err(no_upload()) })),
        Op::Expire { cutoff, reply } => run!(reply, expire_tx(w, b, cutoff).map(Ok)),
    }
}

fn create(w: &WriteTransaction, b: &mut Batch, id: &[u8; 16], info: &[u8]) -> Result<Result<(), S3Error>, Fatal> {
    if b.uploads >= b.max_uploads {
        return Ok(Err(S3Error::new(StatusCode::SERVICE_UNAVAILABLE, "SlowDown", "This node has too many unfinished multipart uploads.")));
    }
    w.open_table(UPLOADS)?.insert(id.as_slice(), info)?;
    b.uploads += 1;
    Ok(Ok(()))
}

fn add_part(w: &WriteTransaction, b: &mut Batch, upload: &[u8; 16], number: u16, part: &PartInfo) -> Result<Result<(), S3Error>, Fatal> {
    if w.open_table(UPLOADS)?.get(upload.as_slice())?.is_none() {
        return Ok(Err(no_upload()));
    }
    let mut t = w.open_table(PARTS)?;
    if let Some(old) = t.insert(part_key(upload, number).as_slice(), part.encode().as_slice())? {
        let old = PartInfo::decode(old.value()).ok_or_else(|| Fatal(internal("index", "unreadable part")))?;
        b.used = b.used.saturating_sub(old.size);
        b.remove.push(b.shared.part_path(&old.file));
    }
    b.used = b.used.saturating_add(part.size);
    Ok(Ok(()))
}

/// Removes an upload and its parts, scheduling their files for removal. Returns whether it existed.
fn abort(w: &WriteTransaction, b: &mut Batch, upload: &[u8; 16]) -> Result<bool, Fatal> {
    if w.open_table(UPLOADS)?.remove(upload.as_slice())?.is_none() {
        return Ok(false);
    }
    b.uploads = b.uploads.saturating_sub(1);
    let mut t = w.open_table(PARTS)?;
    let mut removed = Vec::new();
    for item in t.range(part_key(upload, 0).as_slice()..=part_key(upload, u16::MAX).as_slice())? {
        let (k, v) = item?;
        let p = PartInfo::decode(v.value()).ok_or_else(|| Fatal(internal("index", "unreadable part")))?;
        removed.push((k.value().to_vec(), p));
    }
    for (k, p) in removed {
        t.remove(k.as_slice())?;
        b.used = b.used.saturating_sub(p.size);
        b.remove.push(b.shared.part_path(&p.file));
    }
    Ok(true)
}

fn complete(w: &WriteTransaction, b: &mut Batch, upload: &[u8; 16], key: &[u8], meta: &Meta, files: &[(u16, [u8; 16])]) -> Result<Result<(), S3Error>, Fatal> {
    // The parts joined must be the ones still recorded: a part re-uploaded during the join makes the result stale.
    {
        let t = w.open_table(PARTS)?;
        for (n, file) in files {
            match t.get(part_key(upload, *n).as_slice())? {
                Some(v) if PartInfo::decode(v.value()).is_some_and(|p| p.file == *file) => {}
                _ => return Ok(Err(invalid_part("A part changed while the upload was being completed. Try again."))),
            }
        }
    }
    if !abort(w, b, upload)? {
        return Ok(Err(no_upload()));
    }
    put(w, b, key, meta, false)
}

fn expire_tx(w: &WriteTransaction, b: &mut Batch, cutoff: i64) -> Result<usize, Fatal> {
    let mut old = Vec::new();
    for item in w.open_table(UPLOADS)?.iter()? {
        let (k, v) = item?;
        if UploadInfo::decode(v.value()).is_none_or(|u| u.created < cutoff)
            && let Ok(id) = <[u8; 16]>::try_from(k.value())
        {
            old.push(id);
        }
    }
    for id in &old {
        abort(w, b, id)?;
    }
    Ok(old.len())
}

pub(crate) fn expire(w: &WriteTransaction, b: &mut Batch, cutoff: i64) -> Result<usize, S3Error> {
    expire_tx(w, b, cutoff).map_err(|Fatal(e)| e)
}

/// An upload id as clients see it: the node's id and a dot, if it has one, then 32 hex digits.
pub fn format_id(node: Option<&str>, id: &[u8; 16]) -> String {
    match node {
        Some(n) => format!("{n}.{}", hex(id)),
        None => hex(id),
    }
}

pub fn parse_id(node: Option<&str>, s: &str) -> Result<[u8; 16], S3Error> {
    let raw = match node {
        Some(n) => s.strip_prefix(n).and_then(|r| r.strip_prefix('.')),
        None => Some(s),
    };
    raw.filter(|r| r.len() == 32).and_then(crate::util::unhex).and_then(|v| <[u8; 16]>::try_from(v).ok()).ok_or_else(no_upload)
}

/// A part named in a CompleteMultipartUpload request.
pub struct WantedPart {
    pub number: u16,
    pub etag: Option<String>,
    pub checksum: Option<(Algorithm, Vec<u8>)>,
}

impl Store {
    /// Starts an upload, clearing expired ones first now and then.
    pub async fn create_upload(self: &Arc<Self>, info: UploadInfo) -> Result<[u8; 16], S3Error> {
        let now = now_ms();
        let last = self.last_sweep.load(Ordering::Acquire);
        if now - last > SWEEP_EVERY_MS && self.last_sweep.compare_exchange(last, now, Ordering::AcqRel, Ordering::Acquire).is_ok() {
            let cutoff = now - self.upload_expiry_ms;
            let n = self.submit(|reply| crate::store::Op::Multipart(Op::Expire { cutoff, reply })).await?;
            if n > 0 {
                eprintln!("info: removed {n} expired multipart upload(s)");
            }
        }
        let mut id = [0u8; 16];
        random(&mut id);
        let info = info.encode();
        self.submit(|reply| crate::store::Op::Multipart(Op::Create { id, info, reply })).await?;
        Ok(id)
    }

    pub async fn upload_info(self: &Arc<Self>, id: [u8; 16]) -> Result<Option<UploadInfo>, S3Error> {
        let shared = self.shared.clone();
        tokio::task::spawn_blocking(move || -> Result<Option<UploadInfo>, S3Error> {
            let r = shared.db.begin_read().map_err(db_err("index"))?;
            let t = r.open_table(UPLOADS).map_err(db_err("index"))?;
            match t.get(id.as_slice()).map_err(db_err("index"))? {
                Some(v) => UploadInfo::decode(v.value()).map(Some).ok_or_else(|| internal("index", "unreadable upload")),
                None => Ok(None),
            }
        })
        .await
        .map_err(|e| internal("index task", e))?
    }

    /// Stores a received part, replacing any earlier part with the same number.
    pub async fn commit_part(self: &Arc<Self>, up: Upload, upload: [u8; 16], number: u16, checksum: Option<(Algorithm, Vec<u8>)>) -> Result<PartInfo, S3Error> {
        let part = PartInfo { file: up.id, size: up.written(), md5: up.md5(), mtime: now_ms(), checksum };
        let dest = self.shared.part_path(&part.file);
        // The room stays held until the index counts the part.
        let held = tokio::task::spawn_blocking(move || up.persist(&[], &dest)).await.map_err(|e| internal("commit task", e))??;
        let p = part.clone();
        let result = self.submit(|reply| crate::store::Op::Multipart(Op::Part { upload, number, part: p, reply })).await;
        drop(held);
        if result.is_err() {
            let (shared, path) = (self.shared.clone(), self.shared.part_path(&part.file));
            let _ = tokio::task::spawn_blocking(move || shared.remove_file(&path)).await;
        }
        result.map(|_| part)
    }

    pub async fn abort_upload(self: &Arc<Self>, upload: [u8; 16]) -> Result<(), S3Error> {
        self.submit(|reply| crate::store::Op::Multipart(Op::Abort { upload, reply })).await
    }

    /// Joins the named parts into one object. `expected` is a checksum of the whole result the client sent, if any.
    pub async fn complete_upload(
        self: &Arc<Self>,
        upload: [u8; 16],
        info: &UploadInfo,
        wanted: Vec<WantedPart>,
        expected: Option<(Algorithm, String)>,
        max_size: u64,
    ) -> Result<Meta, S3Error> {
        if wanted.is_empty() {
            return Err(S3Error::new(StatusCode::BAD_REQUEST, "MalformedXML", "You must specify at least one part."));
        }
        if wanted.windows(2).any(|w| w[0].number >= w[1].number) {
            return Err(S3Error::new(StatusCode::BAD_REQUEST, "InvalidPartOrder", "The list of parts was not in ascending order."));
        }
        let stored = self.parts_of(upload).await?;
        let mut chosen = Vec::with_capacity(wanted.len());
        for (i, w) in wanted.iter().enumerate() {
            let p = stored
                .binary_search_by_key(&w.number, |(n, _)| *n)
                .map(|i| stored[i].1.clone())
                .map_err(|_| invalid_part("One or more of the specified parts could not be found."))?;
            if let Some(e) = &w.etag
                && e.trim().trim_matches('"') != hex(&p.md5)
            {
                return Err(invalid_part("One or more of the specified parts could not be found."));
            }
            if let Some((a, v)) = &w.checksum {
                match &p.checksum {
                    Some((pa, pv)) if pa == a && pv == v => {}
                    _ => return Err(invalid_part("A part's checksum does not match the checksum stored for it.")),
                }
            }
            if i + 1 < wanted.len() && p.size < MIN_PART_SIZE {
                return Err(S3Error::new(StatusCode::BAD_REQUEST, "EntityTooSmall", "Your proposed upload is smaller than the minimum allowed object size."));
            }
            chosen.push((w.number, p));
        }
        let total: u64 = chosen.iter().map(|(_, p)| p.size).sum();
        if total > max_size {
            return Err(S3Error::new(StatusCode::BAD_REQUEST, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed size."));
        }
        let free = disk_free(&self.shared.root).map_err(io_err("checking free disk space"))?;
        if free.saturating_sub(total) < self.min_free() {
            return Err(S3Error::storage_full());
        }
        let mut md5 = Md5::new();
        for (_, p) in &chosen {
            md5.update(p.md5);
        }
        let algorithm = info.new.checksum_algorithm;
        let composite = algorithm.filter(|_| !info.full_object).map(|a| {
            let mut h = Hasher::new(a);
            for (_, p) in &chosen {
                if let Some((_, v)) = &p.checksum {
                    h.update(v);
                }
            }
            h.finish()
        });
        if algorithm.is_some() && chosen.iter().any(|(_, p)| p.checksum.as_ref().map(|(a, _)| Some(*a)) != Some(algorithm)) {
            return Err(invalid_part("Every part of this upload needs a checksum of the upload's algorithm."));
        }
        let mut id = [0u8; 16];
        random(&mut id);
        let mut meta = Meta {
            id,
            size: total,
            mtime: now_ms(),
            md5: md5.finalize().into(),
            content_type: info.new.content_type.clone(),
            checksum: None,
            headers: info.new.headers.clone(),
            parts: chosen.len() as u16,
            composite: composite.is_some(),
        };
        let full = algorithm.filter(|_| info.full_object);
        let shared = self.shared.clone();
        let sources: Vec<_> = chosen.iter().map(|(_, p)| (shared.part_path(&p.file), p.size)).collect();
        let tmp = TempFile(Some(shared.root.join("tmp").join(hex(&id))));
        let dest = shared.object_path(&id);
        let (bucket, key) = (info.bucket.clone(), info.key.clone());
        let mut m = meta.clone();
        meta = tokio::task::spawn_blocking(move || -> Result<Meta, S3Error> {
            let path = tmp.0.clone().expect("a temp path");
            let mut out = create_temp(&path)?;
            let mut hasher = full.map(Hasher::new);
            let mut buf = if hasher.is_some() { vec![0u8; 1 << 20] } else { Vec::new() };
            for (src, size) in &sources {
                let f = std::fs::File::open(src).map_err(io_err("opening a part"))?;
                let mut f = f.take(*size);
                let copied = match hasher.as_mut() {
                    // The whole object's checksum needs every byte read here.
                    Some(h) => {
                        let mut n = 0u64;
                        loop {
                            let r = f.read(&mut buf).map_err(io_err("reading a part"))?;
                            if r == 0 {
                                break;
                            }
                            h.update(&buf[..r]);
                            out.write_all(&buf[..r]).map_err(io_err("writing an object"))?;
                            n += r as u64;
                        }
                        n
                    }
                    // Otherwise std copies file to file inside the kernel.
                    None => std::io::copy(&mut f, &mut out).map_err(io_err("joining parts"))?,
                };
                if copied != *size {
                    return Err(internal("joining parts", "a part file is shorter than recorded"));
                }
            }
            m.checksum = match (algorithm, hasher, &composite) {
                (Some(a), Some(h), _) => Some((a, h.finish())),
                (Some(a), None, Some(c)) => Some((a, c.clone())),
                _ => None,
            };
            out.write_all(&footer(&bucket, &key, &m)).map_err(io_err("writing an object"))?;
            out.sync_all().map_err(io_err("syncing an object"))?;
            drop(out);
            move_into_place(&path, &dest)?;
            let mut tmp = tmp;
            tmp.0 = None;
            Ok(m)
        })
        .await
        .map_err(|e| internal("join task", e))??;
        let remove_new = |store: &Arc<Store>| {
            let (shared, path) = (store.shared.clone(), store.shared.object_path(&id));
            tokio::task::spawn_blocking(move || shared.remove_file(&path))
        };
        if let Some((a, value)) = &expected {
            let ok = meta.checksum_value().is_some_and(|(ma, mv)| ma == *a && mv == value.trim());
            if !ok {
                let _ = remove_new(self).await;
                return Err(S3Error::bad_digest(format!("The {} you specified did not match the calculated checksum.", a.header())));
            }
        }
        let files = chosen.iter().map(|(n, p)| (*n, p.file)).collect();
        let k = index_key(&info.bucket, &info.key);
        let m = meta.clone();
        let result = self.submit(|reply| crate::store::Op::Multipart(Op::Complete { upload, key: k, meta: m, files, reply })).await;
        if result.is_err() {
            let _ = remove_new(self).await;
        }
        result.map(|_| meta)
    }

    /// Every stored part of an upload, by number.
    pub async fn parts_of(self: &Arc<Self>, upload: [u8; 16]) -> Result<Vec<(u16, PartInfo)>, S3Error> {
        let shared = self.shared.clone();
        tokio::task::spawn_blocking(move || -> Result<Vec<(u16, PartInfo)>, S3Error> {
            let r = shared.db.begin_read().map_err(db_err("index"))?;
            let t = r.open_table(PARTS).map_err(db_err("index"))?;
            let mut out = Vec::new();
            for item in t.range(part_key(&upload, 0).as_slice()..=part_key(&upload, u16::MAX).as_slice()).map_err(db_err("index"))? {
                let (k, v) = item.map_err(db_err("index"))?;
                let n = u16::from_be_bytes([k.value()[16], k.value()[17]]);
                out.push((n, PartInfo::decode(v.value()).ok_or_else(|| internal("index", "unreadable part"))?));
            }
            Ok(out)
        })
        .await
        .map_err(|e| internal("index task", e))?
    }

    /// Unfinished uploads in `bucket` whose keys start with `prefix`, sorted by key, then id.
    pub async fn list_uploads(self: &Arc<Self>, bucket: &str, prefix: &str) -> Result<Vec<([u8; 16], UploadInfo)>, S3Error> {
        let shared = self.shared.clone();
        let (bucket, prefix) = (bucket.to_string(), prefix.to_string());
        tokio::task::spawn_blocking(move || -> Result<Vec<([u8; 16], UploadInfo)>, S3Error> {
            let r = shared.db.begin_read().map_err(db_err("index"))?;
            let t = r.open_table(UPLOADS).map_err(db_err("index"))?;
            let mut out = Vec::new();
            for item in t.iter().map_err(db_err("index"))? {
                let (k, v) = item.map_err(db_err("index"))?;
                let info = UploadInfo::decode(v.value()).ok_or_else(|| internal("index", "unreadable upload"))?;
                if info.bucket == bucket
                    && info.key.starts_with(&prefix)
                    && let Ok(id) = <[u8; 16]>::try_from(k.value())
                {
                    out.push((id, info));
                }
            }
            // Upload id order within a key, as upload-id-marker continues by id (and the gateway merges by id).
            out.sort_by(|a, b| a.1.key.cmp(&b.1.key).then(a.0.cmp(&b.0)));
            Ok(out)
        })
        .await
        .map_err(|e| internal("index task", e))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let u = UploadInfo {
            bucket: "b".into(),
            key: "k/é".into(),
            created: 5,
            new: NewObject { content_type: "x/y".into(), checksum_algorithm: Some(Algorithm::Crc32c), headers: vec![("x-amz-meta-a".into(), "1".into())] },
            full_object: true,
        };
        let d = UploadInfo::decode(&u.encode()).unwrap();
        assert_eq!((d.bucket, d.key, d.created, d.full_object, d.new.checksum_algorithm), (u.bucket, u.key, 5, true, Some(Algorithm::Crc32c)));
        let p = PartInfo { file: [3; 16], size: 9, md5: [4; 16], mtime: 7, checksum: Some((Algorithm::Sha256, vec![1; 32])) };
        assert_eq!(PartInfo::decode(&p.encode()), Some(p.clone()));
        assert_eq!(PartInfo::decode(&p.encode()[..20]), None);
    }

    #[test]
    fn ids() {
        let id = [0xab; 16];
        assert_eq!(parse_id(Some("n1"), &format_id(Some("n1"), &id)).unwrap(), id);
        assert_eq!(parse_id(None, &format_id(None, &id)).unwrap(), id);
        assert!(parse_id(Some("n2"), &format_id(Some("n1"), &id)).is_err());
        assert!(parse_id(None, "zz").is_err());
        assert!(parse_id(None, &format!("{}0", hex(&id))).is_err());
    }
}
