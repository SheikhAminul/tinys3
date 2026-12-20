//! Where objects live on this node.
//!
//! Each object's bytes are in one file named by a random 128-bit id (`objects/ab/cd/<id>`), so a key never becomes a
//! path. The file ends with a footer holding the object's bucket, key and metadata, so the index can be rebuilt from
//! the files alone. The index is a redb database (`index.redb`): bucket and key to metadata, plus a running byte total,
//! plus the state of unfinished multipart uploads, whose parts are files under `parts/`.
//!
//! Write order: data to a temp file, footer, fsync, rename into place, fsync the folder, then commit the index. An
//! overwrite or delete commits first and removes the old file after. A crash can leave only orphan files, which a
//! scan after an unclean shutdown removes; it can never leave an index entry without its file.
//!
//! Every index change goes through one writer thread, which applies all the changes waiting for it in one
//! transaction and one commit. Under concurrent uploads this turns many disk syncs into one.

use crate::checksum::Algorithm;
use crate::error::{S3Error, internal};
use crate::util::{hex, random};
use md5::{Digest, Md5};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition, WriteTransaction};
use std::fs;
use std::io;
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use tokio::sync::oneshot;

pub(crate) const OBJECTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("objects");
pub(crate) const STATS: TableDefinition<&str, u64> = TableDefinition::new("stats");
/// Upload id to the upload's bucket, key and metadata.
pub(crate) const UPLOADS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("uploads");
/// Upload id and big-endian part number to the part's file and digests.
pub(crate) const PARTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("parts");
const MAGIC: &[u8; 4] = b"FST1";
const META_V1: u8 = 1;
const META_V2: u8 = 2;
const CLEAN_MARKER: &str = "clean-shutdown";
/// The writer applies at most this many changes per commit, so one commit's work stays bounded.
const MAX_BATCH: usize = 512;

/// An object's metadata, as kept in the index and in its file's footer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    pub id: [u8; 16],
    pub size: u64,
    pub mtime: i64,
    /// The MD5 of the bytes, or for a multipart object the MD5 of its parts' MD5s.
    pub md5: [u8; 16],
    pub content_type: String,
    pub checksum: Option<(Algorithm, Vec<u8>)>,
    /// Stored response headers: `cache-control`, `content-disposition` and the like, and `x-amz-meta-*`.
    pub headers: Vec<(String, String)>,
    /// How many parts a multipart object was made from; 0 for a single upload.
    pub parts: u16,
    /// The checksum is of the parts' checksums (S3's COMPOSITE type), not of the whole object.
    pub composite: bool,
}

impl Meta {
    pub fn etag(&self) -> String {
        if self.parts > 0 { format!("\"{}-{}\"", hex(&self.md5), self.parts) } else { format!("\"{}\"", hex(&self.md5)) }
    }

    /// The checksum header value: base64, with `-N` for a composite checksum of N parts.
    pub fn checksum_value(&self) -> Option<(Algorithm, String)> {
        self.checksum.as_ref().map(|(a, v)| {
            let b = crate::checksum::encode(v);
            (*a, if self.composite { format!("{b}-{}", self.parts) } else { b })
        })
    }

    pub(crate) fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(72 + self.content_type.len());
        b.push(META_V2);
        b.extend_from_slice(&self.id);
        b.extend_from_slice(&self.size.to_le_bytes());
        b.extend_from_slice(&self.mtime.to_le_bytes());
        b.extend_from_slice(&self.md5);
        put_checksum(&mut b, &self.checksum);
        put_str(&mut b, &self.content_type);
        put_headers(&mut b, &self.headers);
        b.extend_from_slice(&self.parts.to_le_bytes());
        b.push(self.composite as u8);
        b
    }

    pub fn decode(b: &[u8]) -> Option<Meta> {
        let mut r = Reader(b);
        let version = r.u8()?;
        if version != META_V1 && version != META_V2 {
            return None;
        }
        let id = r.array()?;
        let size = u64::from_le_bytes(r.array()?);
        let mtime = i64::from_le_bytes(r.array()?);
        let md5 = r.array()?;
        let checksum = r.checksum()?;
        let content_type = r.str()?;
        let headers = r.headers()?;
        let (parts, composite) = if version == META_V2 {
            let parts = u16::from_le_bytes(r.array()?);
            let composite = match r.u8()? {
                0 => false,
                1 => true,
                _ => return None,
            };
            (parts, composite)
        } else {
            (0, false)
        };
        r.0.is_empty().then_some(Meta { id, size, mtime, md5, content_type, checksum, headers, parts, composite })
    }
}

pub(crate) fn put_str(b: &mut Vec<u8>, s: &str) {
    b.extend_from_slice(&(s.len() as u16).to_le_bytes());
    b.extend_from_slice(s.as_bytes());
}

pub(crate) fn put_checksum(b: &mut Vec<u8>, c: &Option<(Algorithm, Vec<u8>)>) {
    match c {
        Some((a, v)) => {
            b.push(a.id());
            b.push(v.len() as u8);
            b.extend_from_slice(v);
        }
        None => b.push(255),
    }
}

pub(crate) fn put_headers(b: &mut Vec<u8>, headers: &[(String, String)]) {
    b.extend_from_slice(&(headers.len() as u16).to_le_bytes());
    for (n, v) in headers {
        put_str(b, n);
        put_str(b, v);
    }
}

pub(crate) struct Reader<'a>(pub(crate) &'a [u8]);

impl<'a> Reader<'a> {
    pub(crate) fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    pub(crate) fn array<const N: usize>(&mut self) -> Option<[u8; N]> {
        self.take(N)?.try_into().ok()
    }
    pub(crate) fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    pub(crate) fn str(&mut self) -> Option<String> {
        let n = u16::from_le_bytes(self.array()?) as usize;
        String::from_utf8(self.take(n)?.to_vec()).ok()
    }
    pub(crate) fn checksum(&mut self) -> Option<Option<(Algorithm, Vec<u8>)>> {
        Some(match self.u8()? {
            255 => None,
            a => {
                let len = self.u8()? as usize;
                Some((Algorithm::from_id(a)?, self.take(len)?.to_vec()))
            }
        })
    }
    pub(crate) fn headers(&mut self) -> Option<Vec<(String, String)>> {
        let n = u16::from_le_bytes(self.array()?);
        let mut headers = Vec::with_capacity(n.min(64) as usize);
        for _ in 0..n {
            headers.push((self.str()?, self.str()?));
        }
        Some(headers)
    }
}

/// The index key: bucket, a zero byte (allowed in neither names nor keys), then the object key.
pub(crate) fn index_key(bucket: &str, key: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(bucket.len() + 1 + key.len());
    k.extend_from_slice(bucket.as_bytes());
    k.push(0);
    k.extend_from_slice(key.as_bytes());
    k
}

/// What an upload's metadata will be, short of what's known only once the bytes are in.
#[derive(Clone)]
pub struct NewObject {
    pub content_type: String,
    pub checksum_algorithm: Option<Algorithm>,
    pub headers: Vec<(String, String)>,
}

/// State shared with the writer thread.
pub(crate) struct Shared {
    pub(crate) db: Database,
    pub(crate) root: PathBuf,
    pub(crate) used: AtomicU64,
}

impl Shared {
    pub(crate) fn object_path(&self, id: &[u8; 16]) -> PathBuf {
        let h = hex(id);
        self.root.join("objects").join(&h[..2]).join(&h[2..4]).join(h)
    }

    pub(crate) fn part_path(&self, id: &[u8; 16]) -> PathBuf {
        let h = hex(id);
        self.root.join("parts").join(&h[..2]).join(h)
    }

    /// Removes a file the index no longer refers to. A failure leaves an orphan for the next scan.
    pub(crate) fn remove_file(&self, path: &Path) {
        if let Err(e) = fs::remove_file(path)
            && e.kind() != io::ErrorKind::NotFound
        {
            warn!("couldn't remove {}: {e}", path.display());
        }
    }
}

pub struct Store {
    pub(crate) shared: Arc<Shared>,
    tx: Mutex<Option<mpsc::Sender<Op>>>,
    writer: Mutex<Option<std::thread::JoinHandle<()>>>,
    reserved: AtomicU64,
    capacity: u64,
    min_free: u64,
    pub(crate) upload_expiry_ms: i64,
    pub(crate) last_sweep: AtomicI64,
}

pub struct Usage {
    pub used: u64,
    pub capacity: u64,
}

/// A failed disk operation. A full disk (or quota) answers 507 like a full node, so clients see why and retry
/// elsewhere, instead of a generic 500.
pub(crate) fn io_err(context: &str) -> impl FnOnce(io::Error) -> S3Error + '_ {
    move |e| match e.kind() {
        io::ErrorKind::StorageFull | io::ErrorKind::QuotaExceeded => {
            warn!("the disk is full while {context}: {e}");
            S3Error::storage_full()
        }
        _ => internal(context, e),
    }
}

pub(crate) fn db_err<E: Into<redb::Error>>(context: &str) -> impl FnOnce(E) -> S3Error + '_ {
    move |e| match e.into() {
        redb::Error::Io(io) => io_err(context)(io),
        e => internal(context, e),
    }
}

pub(crate) fn mkdir_private(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(path)
}

/// Settings for opening a store.
pub struct Options {
    pub capacity: u64,
    pub min_free: u64,
    pub index_cache: usize,
    pub max_uploads: usize,
    pub upload_expiry_ms: i64,
}

impl Store {
    pub fn open(root: &Path, o: Options) -> Result<Arc<Store>, String> {
        for d in ["objects", "parts"] {
            mkdir_private(&root.join(d)).map_err(|e| format!("can't create {}: {e}", root.join(d).display()))?;
        }
        let tmp = root.join("tmp");
        let _ = fs::remove_dir_all(&tmp);
        mkdir_private(&tmp).map_err(|e| format!("can't create {}: {e}", tmp.display()))?;
        let fresh = !root.join("index.redb").exists();
        let db = redb::Builder::new().set_cache_size(o.index_cache).create(root.join("index.redb")).map_err(|e| format!("can't open the index: {e}"))?;
        {
            let w = db.begin_write().map_err(|e| e.to_string())?;
            w.open_table(OBJECTS).map_err(|e| e.to_string())?;
            w.open_table(STATS).map_err(|e| e.to_string())?;
            w.open_table(UPLOADS).map_err(|e| e.to_string())?;
            w.open_table(PARTS).map_err(|e| e.to_string())?;
            w.commit().map_err(|e| e.to_string())?;
        }
        let used = {
            let r = db.begin_read().map_err(|e| e.to_string())?;
            let t = r.open_table(STATS).map_err(|e| e.to_string())?;
            t.get("used").map_err(|e| e.to_string())?.map(|v| v.value()).unwrap_or(0)
        };
        let shared = Arc::new(Shared { db, root: root.to_path_buf(), used: AtomicU64::new(used) });
        let marker = root.join(CLEAN_MARKER);
        if marker.exists() {
            fs::remove_file(&marker).map_err(|e| format!("can't remove {}: {e}", marker.display()))?;
        } else if !fresh {
            remove_orphans(&shared)?;
        }
        // Unfinished uploads past their expiry go now, so their space comes back.
        let mut writer = Writer::new(shared.clone(), o.max_uploads).map_err(|e| format!("can't read the index: {}", e.message))?;
        let expired = writer.run_one(|w, s| crate::multipart::expire(w, s, crate::util::now_ms() - o.upload_expiry_ms)).map_err(|e| e.message)?;
        if expired > 0 {
            info!("removed {expired} expired multipart upload(s)");
        }
        let (tx, rx) = mpsc::channel();
        let handle =
            std::thread::Builder::new().name("index-writer".into()).spawn(move || writer.run(rx)).map_err(|e| format!("can't start the index writer: {e}"))?;
        Ok(Arc::new(Store {
            shared,
            tx: Mutex::new(Some(tx)),
            writer: Mutex::new(Some(handle)),
            reserved: AtomicU64::new(0),
            capacity: o.capacity,
            min_free: o.min_free,
            upload_expiry_ms: o.upload_expiry_ms,
            last_sweep: AtomicI64::new(crate::util::now_ms()),
        }))
    }

    /// Stops the writer after it finishes what's queued, and records a clean shutdown so the next start skips the
    /// orphan scan.
    pub fn close(&self) {
        drop(self.tx.lock().unwrap_or_else(|e| e.into_inner()).take());
        if let Some(h) = self.writer.lock().unwrap_or_else(|e| e.into_inner()).take()
            && h.join().is_err()
        {
            warn!("the index writer stopped abnormally");
            return;
        }
        if let Err(e) = fs::write(self.shared.root.join(CLEAN_MARKER), b"") {
            warn!("couldn't record a clean shutdown: {e}");
        }
    }

    /// Hands a change to the writer and waits for its commit.
    pub(crate) async fn submit<T>(&self, make: impl FnOnce(oneshot::Sender<Result<T, S3Error>>) -> Op) -> Result<T, S3Error> {
        let (reply, rx) = oneshot::channel();
        {
            let tx = self.tx.lock().unwrap_or_else(|e| e.into_inner());
            let tx = tx.as_ref().ok_or_else(|| internal("index", "the server is shutting down"))?;
            tx.send(make(reply)).map_err(|_| internal("index", "the index writer stopped"))?;
        }
        rx.await.map_err(|_| internal("index", "the index writer dropped a change"))?
    }

    pub fn usage(&self) -> Usage {
        Usage { used: self.shared.used.load(Ordering::Acquire), capacity: self.capacity }
    }

    pub fn min_free(&self) -> u64 {
        self.min_free
    }

    /// Starts an upload of `size` bytes, holding room for it until it's committed or dropped.
    pub async fn begin_upload(self: &Arc<Self>, size: u64) -> Result<Upload, S3Error> {
        let free = disk_free(&self.shared.root).map_err(io_err("checking free disk space"))?;
        if free.saturating_sub(size) < self.min_free {
            return Err(S3Error::storage_full());
        }
        let mut reserved = self.reserved.load(Ordering::Acquire);
        loop {
            let total = self.shared.used.load(Ordering::Acquire).saturating_add(reserved).saturating_add(size);
            if total > self.capacity {
                return Err(S3Error::storage_full());
            }
            match self.reserved.compare_exchange_weak(reserved, reserved + size, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => break,
                Err(r) => reserved = r,
            }
        }
        let guard = Reservation { store: self.clone(), size };
        let mut id = [0u8; 16];
        random(&mut id);
        let tmp = self.shared.root.join("tmp").join(hex(&id));
        Ok(Upload { file: None, buf: Vec::new(), tmp: TempFile(Some(tmp)), id, written: 0, md5: Md5::new(), reservation: guard })
    }

    /// Commits a finished upload: the old copy, if any, is replaced. With `if_none_match`, fails if the key exists.
    pub async fn commit(
        self: &Arc<Self>,
        up: Upload,
        bucket: &str,
        key: &str,
        new: NewObject,
        checksum: Option<Vec<u8>>,
        if_none_match: bool,
    ) -> Result<Meta, S3Error> {
        let meta = Meta {
            id: up.id,
            size: up.written,
            mtime: crate::util::now_ms(),
            md5: up.md5.clone().finalize().into(),
            content_type: new.content_type,
            checksum: new.checksum_algorithm.zip(checksum),
            headers: new.headers,
            parts: 0,
            composite: false,
        };
        let footer = footer(bucket, key, &meta);
        let shared = self.shared.clone();
        let dest = shared.object_path(&meta.id);
        // Everything up to the index commit happens in one trip to the blocking pool.
        // The room stays held until the index counts the object.
        let held = tokio::task::spawn_blocking(move || up.persist(&footer, &dest)).await.map_err(|e| internal("commit task", e))??;
        let k = index_key(bucket, key);
        let m = meta.clone();
        let result = self.submit(|reply| Op::Put { key: k, meta: m, if_none_match, reply }).await;
        drop(held);
        if result.is_err() {
            let path = self.shared.object_path(&meta.id);
            let shared = self.shared.clone();
            let _ = tokio::task::spawn_blocking(move || shared.remove_file(&path)).await;
        }
        result.map(|_| meta)
    }

    pub async fn head(self: &Arc<Self>, bucket: &str, key: &str) -> Result<Option<Meta>, S3Error> {
        let shared = self.shared.clone();
        let k = index_key(bucket, key);
        tokio::task::spawn_blocking(move || -> Result<Option<Meta>, S3Error> {
            let r = shared.db.begin_read().map_err(db_err("index"))?;
            let t = r.open_table(OBJECTS).map_err(db_err("index"))?;
            match t.get(k.as_slice()).map_err(db_err("index"))? {
                Some(v) => Meta::decode(v.value()).map(Some).ok_or_else(|| internal("index", "unreadable entry")),
                None => Ok(None),
            }
        })
        .await
        .map_err(|e| internal("index task", e))?
    }

    /// Opens an object for reading, in one trip to the blocking pool. A concurrent overwrite may remove the file
    /// between lookup and open; then it looks again.
    pub async fn open_object(self: &Arc<Self>, bucket: &str, key: &str) -> Result<Option<(Meta, fs::File)>, S3Error> {
        let shared = self.shared.clone();
        let k = index_key(bucket, key);
        tokio::task::spawn_blocking(move || -> Result<Option<(Meta, fs::File)>, S3Error> {
            for _ in 0..3 {
                let meta = {
                    let r = shared.db.begin_read().map_err(db_err("index"))?;
                    let t = r.open_table(OBJECTS).map_err(db_err("index"))?;
                    match t.get(k.as_slice()).map_err(db_err("index"))? {
                        Some(v) => Meta::decode(v.value()).ok_or_else(|| internal("index", "unreadable entry"))?,
                        None => return Ok(None),
                    }
                };
                match fs::File::open(shared.object_path(&meta.id)) {
                    Ok(f) => return Ok(Some((meta, f))),
                    Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                    Err(e) => return Err(internal("opening an object", e)),
                }
            }
            Err(internal("opening an object", "its file kept disappearing"))
        })
        .await
        .map_err(|e| internal("index task", e))?
    }

    /// Deletes keys in one transaction, returning how many existed. Missing keys aren't an error, as in S3.
    /// With `if_mtime`, a key is deleted only if its copy was written at exactly that time: a gateway removing
    /// an old copy must never remove a newer one written since it looked.
    pub async fn delete(self: &Arc<Self>, bucket: &str, keys: Vec<String>, if_mtime: Option<i64>) -> Result<usize, S3Error> {
        let keys = keys.iter().map(|k| index_key(bucket, k)).collect();
        self.submit(|reply| Op::Delete { keys, if_mtime, reply }).await
    }

    /// Bytes a new upload could take now: the lower of the room under capacity and the disk's free space
    /// above `min_free`.
    pub fn available(&self) -> u64 {
        let used = self.shared.used.load(Ordering::Acquire).saturating_add(self.reserved.load(Ordering::Acquire));
        let room = self.capacity.saturating_sub(used);
        match disk_free(&self.shared.root) {
            Ok(free) => room.min(free.saturating_sub(self.min_free)),
            Err(_) => 0,
        }
    }

    /// Free space on the data folder's disk.
    pub fn disk_free_now(&self) -> io::Result<u64> {
        disk_free(&self.shared.root)
    }

    /// Whether this node can serve requests: the index answers, the index writer is running and the disk can be
    /// read. Used by `/-/ready`.
    pub async fn check(self: &Arc<Self>) -> Result<(), String> {
        if self.writer.lock().map_err(|_| "the index writer failed")?.as_ref().is_none_or(|w| w.is_finished()) {
            return Err("the index writer stopped".into());
        }
        let shared = self.shared.clone();
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            let r = shared.db.begin_read().map_err(|e| format!("the index can't be read: {e}"))?;
            r.open_table(STATS).map_err(|e| format!("the index can't be read: {e}"))?;
            disk_free(&shared.root).map_err(|e| format!("the data folder can't be checked: {e}"))?;
            Ok(())
        })
        .await
        .map_err(|e| format!("check task: {e}"))?
    }

    /// Lists keys in `bucket` in byte order, starting after `after`, keeping those with `prefix`, grouping by
    /// `delimiter`. Returns up to `max` entries (objects or common prefixes) and whether more remain.
    pub async fn list(self: &Arc<Self>, bucket: &str, prefix: &str, delimiter: &str, after: &str, max: usize) -> Result<Listing, S3Error> {
        let shared = self.shared.clone();
        let (bucket, prefix, delimiter, after) = (bucket.to_string(), prefix.to_string(), delimiter.to_string(), after.to_string());
        tokio::task::spawn_blocking(move || list_blocking(&shared, &bucket, &prefix, &delimiter, &after, max)).await.map_err(|e| internal("index task", e))?
    }
}

/// An object file's footer: bucket, key, metadata, the footer's length and the magic number.
pub(crate) fn footer(bucket: &str, key: &str, meta: &Meta) -> Vec<u8> {
    let mut f = Vec::new();
    put_str(&mut f, bucket);
    put_str(&mut f, key);
    f.extend_from_slice(&meta.encode());
    f.extend_from_slice(&(f.len() as u32).to_le_bytes());
    f.extend_from_slice(MAGIC);
    f
}

/// Moves a synced temp file into place, making the folder if needed, and syncs the folder.
pub(crate) fn move_into_place(tmp: &Path, dest: &Path) -> Result<(), S3Error> {
    let dir = dest.parent().expect("data paths have folders");
    let moved = match fs::rename(tmp, dest) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => mkdir_private(dir).and_then(|_| fs::rename(tmp, dest)),
        r => r,
    };
    moved.map_err(io_err("moving a file into place"))?;
    fs::File::open(dir).and_then(|d| d.sync_all()).map_err(io_err("syncing a data folder"))
}

fn list_blocking(shared: &Shared, bucket: &str, prefix: &str, delimiter: &str, after: &str, max: usize) -> Result<Listing, S3Error> {
    let r = shared.db.begin_read().map_err(db_err("index"))?;
    let t = r.open_table(OBJECTS).map_err(db_err("index"))?;
    let base = index_key(bucket, "");
    let mut out = Listing { objects: Vec::new(), prefixes: Vec::new(), truncated: false, last: None };
    // Start at the later of the prefix and just past `after`.
    let mut start = index_key(bucket, prefix);
    if after.as_bytes() >= prefix.as_bytes() {
        let mut a = index_key(bucket, after);
        a.push(0);
        if a > start {
            start = a;
        }
    }
    let mut end = base.clone();
    *end.last_mut().expect("index keys hold a zero byte") = 1; // Every key of this bucket sorts below bucket + 0x01.
    let mut range = t.range(start.as_slice()..end.as_slice()).map_err(db_err("index"))?;
    while let Some(item) = range.next() {
        let (k, v) = item.map_err(db_err("index"))?;
        let key = std::str::from_utf8(&k.value()[base.len()..]).map_err(|e| internal("index", e))?.to_string();
        if !key.starts_with(prefix) {
            break;
        }
        if !delimiter.is_empty()
            && let Some(pos) = key[prefix.len()..].find(delimiter)
        {
            let cp = key[..prefix.len() + pos + delimiter.len()].to_string();
            // Skip every key under this common prefix by seeking past it.
            let mut next = index_key(bucket, &cp);
            increment(&mut next);
            drop(range);
            range = t.range(next.as_slice()..end.as_slice()).map_err(db_err("index"))?;
            // A prefix at or before the marker was returned on an earlier page.
            if cp.as_str() <= after {
                continue;
            }
            if out.objects.len() + out.prefixes.len() >= max {
                out.truncated = true;
                break;
            }
            out.last = Some(cp.clone());
            out.prefixes.push(cp);
            continue;
        }
        if out.objects.len() + out.prefixes.len() >= max {
            out.truncated = true;
            break;
        }
        let meta = Meta::decode(v.value()).ok_or_else(|| internal("index", "unreadable entry"))?;
        out.last = Some(key.clone());
        out.objects.push((key, meta));
    }
    Ok(out)
}

/// The smallest byte string greater than every string starting with `b`.
pub(crate) fn increment(b: &mut Vec<u8>) {
    while let Some(last) = b.last_mut() {
        if *last < 255 {
            *last += 1;
            return;
        }
        b.pop();
    }
}

pub struct Listing {
    pub objects: Vec<(String, Meta)>,
    pub prefixes: Vec<String>,
    pub truncated: bool,
    /// The last key or common prefix returned, for continuation.
    pub last: Option<String>,
}

// ---- The writer thread ----

pub(crate) type Reply<T> = oneshot::Sender<Result<T, S3Error>>;

/// A change to the index. The writer applies waiting changes together and replies after the commit.
pub(crate) enum Op {
    Put { key: Vec<u8>, meta: Meta, if_none_match: bool, reply: Reply<()> },
    Delete { keys: Vec<Vec<u8>>, if_mtime: Option<i64>, reply: Reply<usize> },
    Multipart(crate::multipart::Op),
}

/// What one transaction has done so far: the running byte total, and files to remove once it commits.
pub(crate) struct Batch {
    pub(crate) shared: Arc<Shared>,
    pub(crate) used: u64,
    pub(crate) remove: Vec<PathBuf>,
    pub(crate) uploads: usize,
    pub(crate) max_uploads: usize,
}

pub(crate) struct Writer {
    shared: Arc<Shared>,
    uploads: usize,
    max_uploads: usize,
}

/// A reply that's sent only once the transaction has committed.
pub(crate) type Pending = Box<dyn FnOnce(Option<&S3Error>) + Send>;

impl Writer {
    fn new(shared: Arc<Shared>, max_uploads: usize) -> Result<Writer, S3Error> {
        let uploads = {
            let r = shared.db.begin_read().map_err(db_err("index"))?;
            let t = r.open_table(UPLOADS).map_err(db_err("index"))?;
            t.iter().map_err(db_err("index"))?.count()
        };
        Ok(Writer { shared, uploads, max_uploads })
    }

    /// Runs one change in its own transaction, outside the thread. Used at start-up.
    fn run_one<T>(&mut self, f: impl FnOnce(&WriteTransaction, &mut Batch) -> Result<T, S3Error>) -> Result<T, S3Error> {
        let w = self.shared.db.begin_write().map_err(db_err("index"))?;
        let mut batch = Batch {
            shared: self.shared.clone(),
            used: self.shared.used.load(Ordering::Acquire),
            remove: Vec::new(),
            uploads: self.uploads,
            max_uploads: self.max_uploads,
        };
        let out = f(&w, &mut batch)?;
        set_used(&w, batch.used)?;
        w.commit().map_err(db_err("index commit"))?;
        self.shared.used.store(batch.used, Ordering::Release);
        self.uploads = batch.uploads;
        for p in &batch.remove {
            self.shared.remove_file(p);
        }
        Ok(out)
    }

    fn run(mut self, rx: mpsc::Receiver<Op>) {
        let mut ops = Vec::with_capacity(MAX_BATCH);
        while let Ok(first) = rx.recv() {
            ops.push(first);
            while ops.len() < MAX_BATCH {
                match rx.try_recv() {
                    Ok(op) => ops.push(op),
                    Err(_) => break,
                }
            }
            self.apply(&mut ops);
        }
    }

    fn apply(&mut self, ops: &mut Vec<Op>) {
        let mut pending: Vec<Pending> = Vec::with_capacity(ops.len());
        let mut batch = Batch {
            shared: self.shared.clone(),
            used: self.shared.used.load(Ordering::Acquire),
            remove: Vec::new(),
            uploads: self.uploads,
            max_uploads: self.max_uploads,
        };
        let failed = match self.shared.db.begin_write() {
            Err(e) => Some(internal("index", e)),
            Ok(w) => {
                let mut fatal = None;
                for op in ops.drain(..) {
                    if fatal.is_some() {
                        pending.push(op.fail());
                        continue;
                    }
                    match apply_op(&w, &mut batch, op) {
                        Ok(p) => pending.push(p),
                        Err((e, p)) => {
                            fatal = Some(e);
                            pending.push(p);
                        }
                    }
                }
                match fatal {
                    Some(e) => Some(e),
                    None => set_used(&w, batch.used).and_then(|_| w.commit().map_err(db_err("index commit"))).err(),
                }
            }
        };
        // Ops left in the queue on a failed begin_write.
        for op in ops.drain(..) {
            pending.push(op.fail());
        }
        if failed.is_none() {
            self.shared.used.store(batch.used, Ordering::Release);
            self.uploads = batch.uploads;
        }
        // Old files go before the replies, so a finished delete or overwrite has already given its space back.
        if failed.is_none() {
            for path in &batch.remove {
                self.shared.remove_file(path);
            }
        }
        for p in pending {
            p(failed.as_ref());
        }
    }
}

fn set_used(w: &WriteTransaction, used: u64) -> Result<(), S3Error> {
    let mut s = w.open_table(STATS).map_err(db_err("index"))?;
    s.insert("used", used).map_err(db_err("index"))?;
    Ok(())
}

/// Wraps a result so it's sent after the commit, or replaced by the commit's error.
pub(crate) fn later<T: Send + 'static>(reply: Reply<T>, result: Result<T, S3Error>) -> Pending {
    Box::new(move |failed| {
        let _ = reply.send(match failed {
            Some(e) => Err(e.clone()),
            None => result,
        });
    })
}

impl Op {
    fn fail(self) -> Pending {
        match self {
            Op::Put { reply, .. } => later(reply, Err(S3Error::internal())),
            Op::Delete { reply, .. } => later(reply, Err(S3Error::internal())),
            Op::Multipart(op) => op.fail(),
        }
    }
}

/// An error from the database itself aborts the whole transaction; a refusal (such as a failed precondition)
/// affects only its own change, which then makes no change at all.
pub(crate) type Applied = Result<Pending, (S3Error, Pending)>;

fn apply_op(w: &WriteTransaction, b: &mut Batch, op: Op) -> Applied {
    match op {
        Op::Put { key, meta, if_none_match, reply } => match put(w, b, &key, &meta, if_none_match) {
            Ok(r) => Ok(later(reply, r)),
            Err(Fatal(e)) => Err((e, later(reply, Err(S3Error::internal())))),
        },
        Op::Delete { keys, if_mtime, reply } => match delete(w, b, &keys, if_mtime) {
            Ok(n) => Ok(later(reply, Ok(n))),
            Err(e) => Err((e, later(reply, Err(S3Error::internal())))),
        },
        Op::Multipart(op) => crate::multipart::apply(w, b, op),
    }
}

/// A database failure, which ends the transaction.
pub(crate) struct Fatal(pub(crate) S3Error);

impl From<redb::Error> for Fatal {
    fn from(e: redb::Error) -> Fatal {
        Fatal(internal("index", e))
    }
}

macro_rules! fatal_from {
    ($($t:ty),*) => {$(impl From<$t> for Fatal { fn from(e: $t) -> Fatal { Fatal(internal("index", redb::Error::from(e))) } })*};
}
fatal_from!(redb::TableError, redb::StorageError);

/// Installs an object under `key`, replacing and scheduling removal of any older copy. The outer result is the
/// transaction's; the inner one is this change's own.
pub(crate) fn put(w: &WriteTransaction, b: &mut Batch, key: &[u8], meta: &Meta, if_none_match: bool) -> Result<Result<(), S3Error>, Fatal> {
    let mut t = w.open_table(OBJECTS)?;
    let old = match t.get(key)? {
        Some(v) => match Meta::decode(v.value()) {
            Some(m) => Some(m),
            None => return Err(Fatal(internal("index", "unreadable entry"))),
        },
        None => None,
    };
    if if_none_match && old.is_some() {
        return Ok(Err(S3Error::new(
            hyper::StatusCode::PRECONDITION_FAILED,
            "PreconditionFailed",
            "At least one of the preconditions you specified did not hold.",
        )));
    }
    t.insert(key, meta.encode().as_slice())?;
    if let Some(old) = old {
        b.used = b.used.saturating_sub(old.size);
        b.remove.push(b.shared.object_path(&old.id));
    }
    b.used = b.used.saturating_add(meta.size);
    Ok(Ok(()))
}

fn delete(w: &WriteTransaction, b: &mut Batch, keys: &[Vec<u8>], if_mtime: Option<i64>) -> Result<usize, S3Error> {
    let mut t = w.open_table(OBJECTS).map_err(db_err("index"))?;
    let mut n = 0;
    for key in keys {
        if let Some(want) = if_mtime {
            let current = t.get(key.as_slice()).map_err(db_err("index"))?.and_then(|v| Meta::decode(v.value()));
            if current.is_none_or(|m| m.mtime != want) {
                continue;
            }
        }
        if let Some(v) = t.remove(key.as_slice()).map_err(db_err("index"))? {
            let m = Meta::decode(v.value()).ok_or_else(|| internal("index", "unreadable entry"))?;
            b.used = b.used.saturating_sub(m.size);
            b.remove.push(b.shared.object_path(&m.id));
            n += 1;
        }
    }
    Ok(n)
}

// ---- Orphans and recovery ----

/// After a crash: removes object and part files the index doesn't know, and reports entries whose file is missing.
fn remove_orphans(shared: &Shared) -> Result<(), String> {
    info!("the last shutdown wasn't clean; checking data files against the index");
    // Sorted lists take 16 bytes per file, about a third of a hash set's cost, which matters on big nodes.
    let (mut objects, mut parts) = (Vec::new(), Vec::new());
    {
        let r = shared.db.begin_read().map_err(|e| e.to_string())?;
        let t = r.open_table(OBJECTS).map_err(|e| e.to_string())?;
        for item in t.iter().map_err(|e| e.to_string())? {
            let (_, v) = item.map_err(|e| e.to_string())?;
            objects.push(Meta::decode(v.value()).ok_or("the index holds an unreadable entry")?.id);
        }
        let t = r.open_table(PARTS).map_err(|e| e.to_string())?;
        for item in t.iter().map_err(|e| e.to_string())? {
            let (_, v) = item.map_err(|e| e.to_string())?;
            parts.push(crate::multipart::PartInfo::decode(v.value()).ok_or("the index holds an unreadable part")?.file);
        }
    }
    let mut removed = 0u64;
    let mut missing = 0usize;
    for (dir, known) in [("objects", &mut objects), ("parts", &mut parts)] {
        known.sort_unstable();
        let mut seen = vec![false; known.len()];
        walk_files(&shared.root.join(dir), &mut |path| {
            let id = path.file_name().and_then(|n| n.to_str()).and_then(crate::util::unhex).and_then(|v| <[u8; 16]>::try_from(v).ok());
            match id.and_then(|id| known.binary_search(&id).ok()) {
                Some(i) => seen[i] = true,
                None => {
                    fs::remove_file(&path).map_err(|e| format!("can't remove orphan {}: {e}", path.display()))?;
                    removed += 1;
                }
            }
            Ok(())
        })?;
        missing += seen.iter().filter(|s| !**s).count();
    }
    info!("removed {removed} orphan file(s); {missing} indexed file(s) are missing");
    if missing > 0 {
        warn!("{missing} indexed object(s) or part(s) are missing their data file; reads of them will fail");
    }
    Ok(())
}

/// Calls `f` for every file under `dir`, without holding the whole list in memory.
pub(crate) fn walk_files(dir: &Path, f: &mut dyn FnMut(PathBuf) -> Result<(), String>) -> Result<(), String> {
    let err = |d: &Path, e: io::Error| format!("can't read {}: {e}", d.display());
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        let entries = match fs::read_dir(&d) {
            Err(e) if e.kind() == io::ErrorKind::NotFound && d == dir => return Ok(()),
            r => r.map_err(|e| err(&d, e))?,
        };
        for entry in entries {
            let entry = entry.map_err(|e| err(&d, e))?;
            let ft = entry.file_type().map_err(|e| err(&d, e))?;
            if ft.is_dir() {
                stack.push(entry.path());
            } else if ft.is_file() {
                f(entry.path())?;
            }
        }
    }
    Ok(())
}

pub(crate) fn disk_free(path: &Path) -> io::Result<u64> {
    let s = rustix::fs::statvfs(path)?;
    Ok(s.f_bavail.saturating_mul(s.f_frsize))
}

/// Room held for an upload against the node's capacity, given back when dropped.
pub(crate) struct Reservation {
    store: Arc<Store>,
    size: u64,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.store.reserved.fetch_sub(self.size, Ordering::AcqRel);
    }
}

/// Removes the temp file unless it was moved into place.
pub(crate) struct TempFile(pub(crate) Option<PathBuf>);

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

/// Uploads gather this much before each write to disk, so small objects reach the disk in one write at commit.
const UPLOAD_BUFFER: usize = 256 * 1024;

pub(crate) fn create_temp(path: &Path) -> Result<fs::File, S3Error> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(io_err("creating an upload file"))
}

/// An upload in progress. Dropping it without committing removes its temp file and frees its room.
pub struct Upload {
    file: Option<fs::File>,
    buf: Vec<u8>,
    tmp: TempFile,
    pub(crate) id: [u8; 16],
    written: u64,
    md5: Md5,
    reservation: Reservation,
}

impl Upload {
    pub async fn write(&mut self, data: &[u8]) -> Result<(), S3Error> {
        self.md5.update(data);
        self.written += data.len() as u64;
        self.buf.extend_from_slice(data);
        if self.buf.len() >= UPLOAD_BUFFER {
            let file = self.file.take();
            let mut buf = std::mem::take(&mut self.buf);
            let tmp = self.tmp.0.clone().expect("writes come before commit");
            let (file, buf) = tokio::task::spawn_blocking(move || -> Result<(fs::File, Vec<u8>), S3Error> {
                let mut f = match file {
                    Some(f) => f,
                    None => create_temp(&tmp)?,
                };
                f.write_all(&buf).map_err(io_err("writing an object"))?;
                buf.clear();
                Ok((f, buf))
            })
            .await
            .map_err(|e| internal("write task", e))??;
            self.file = Some(file);
            self.buf = buf;
        }
        Ok(())
    }

    pub fn written(&self) -> u64 {
        self.written
    }

    /// The MD5 of what's been written so far.
    pub fn md5(&self) -> [u8; 16] {
        self.md5.clone().finalize().into()
    }

    /// Writes what's buffered and `footer`, syncs, and moves the file to `dest`. Runs on the blocking pool.
    /// Returns the upload's room, which the caller holds until the index counts the file.
    pub(crate) fn persist(mut self, footer: &[u8], dest: &Path) -> Result<Reservation, S3Error> {
        let tmp = self.tmp.0.clone().expect("an upload has its temp file");
        let mut file = match self.file.take() {
            Some(f) => f,
            None => create_temp(&tmp)?,
        };
        self.buf.extend_from_slice(footer);
        file.write_all(&self.buf).map_err(io_err("writing an object"))?;
        file.sync_all().map_err(io_err("syncing an object"))?;
        drop(file);
        move_into_place(&tmp, dest)?;
        self.tmp.0 = None;
        Ok(self.reservation)
    }
}
/// Rebuilds the index from object files' footers, for recovery when the index is lost or damaged.
/// When two files claim the same key, the newer one wins and the older is left in place for the orphan scan.
pub fn rebuild_index(root: &Path) -> Result<(u64, u64), String> {
    let index = root.join("index.redb");
    if index.exists() {
        return Err(format!("{} exists; move it aside first so nothing is overwritten", index.display()));
    }
    let result = rebuild_into(root, &index);
    if result.is_err() {
        // A partial index would block the next attempt and could hide objects, so it goes.
        let _ = fs::remove_file(&index);
    } else {
        // Older duplicates and every part file are now orphans, so the next start must scan for them.
        let _ = fs::remove_file(root.join(CLEAN_MARKER));
    }
    result
}

fn rebuild_into(root: &Path, index: &Path) -> Result<(u64, u64), String> {
    use std::io::{Read, Seek, SeekFrom};
    let db = redb::Builder::new().set_cache_size(64 << 20).create(index).map_err(|e| e.to_string())?;
    let (mut count, mut used, mut skipped, mut pending) = (0u64, 0u64, 0u64, 0u32);
    let mut w = Some(db.begin_write().map_err(|e| e.to_string())?);
    walk_files(&root.join("objects"), &mut |path| {
        let read = || -> io::Result<Option<(String, String, Meta)>> {
            let mut f = fs::File::open(&path)?;
            let len = f.metadata()?.len();
            if len < 8 {
                return Ok(None);
            }
            let mut tail = [0u8; 8];
            f.seek(SeekFrom::End(-8))?;
            f.read_exact(&mut tail)?;
            if &tail[4..] != MAGIC {
                return Ok(None);
            }
            let flen = u32::from_le_bytes(tail[..4].try_into().unwrap()) as u64;
            if flen + 8 > len || flen > 1 << 20 {
                return Ok(None);
            }
            let mut footer = vec![0u8; flen as usize];
            f.seek(SeekFrom::End(-8 - flen as i64))?;
            f.read_exact(&mut footer)?;
            let mut r = Reader(&footer);
            let (Some(bucket), Some(key)) = (r.str(), r.str()) else { return Ok(None) };
            let Some(meta) = Meta::decode(r.0) else { return Ok(None) };
            let name_ok = path.file_name().and_then(|n| n.to_str()) == Some(hex(&meta.id).as_str());
            Ok((name_ok && meta.size.checked_add(flen + 8) == Some(len)).then_some((bucket, key, meta)))
        };
        let Some((bucket, key, meta)) = read().map_err(|e| format!("{}: {e}", path.display()))? else {
            skipped += 1;
            return Ok(());
        };
        let tx = w.as_ref().expect("a transaction is open");
        let mut t = tx.open_table(OBJECTS).map_err(|e| e.to_string())?;
        let k = index_key(&bucket, &key);
        let prev = t.get(k.as_slice()).map_err(|e| e.to_string())?.and_then(|v| Meta::decode(v.value()));
        if let Some(p) = &prev {
            if p.mtime >= meta.mtime {
                return Ok(());
            }
            used -= p.size;
            count -= 1;
        }
        t.insert(k.as_slice(), meta.encode().as_slice()).map_err(|e| e.to_string())?;
        drop(t);
        used = used.saturating_add(meta.size);
        count += 1;
        pending += 1;
        // Commit in batches so a big rebuild doesn't hold every change in memory.
        if pending == 10_000 {
            w.take().expect("a transaction is open").commit().map_err(|e| e.to_string())?;
            w = Some(db.begin_write().map_err(|e| e.to_string())?);
            pending = 0;
        }
        Ok(())
    })?;
    let w = w.expect("a transaction is open");
    {
        let mut s = w.open_table(STATS).map_err(|e| e.to_string())?;
        s.insert("used", used).map_err(|e| e.to_string())?;
    }
    w.commit().map_err(|e| e.to_string())?;
    if skipped > 0 {
        warn!("skipped {skipped} file(s) without a readable footer");
    }
    Ok((count, used))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::multipart::{UploadInfo, WantedPart};

    fn meta() -> Meta {
        Meta {
            id: [7; 16],
            size: 42,
            mtime: 1_700_000_000_123,
            md5: [9; 16],
            content_type: "image/webp".into(),
            checksum: Some((Algorithm::Crc32, vec![1, 2, 3, 4])),
            headers: vec![("x-amz-meta-a".into(), "b".into())],
            parts: 3,
            composite: true,
        }
    }

    #[test]
    fn meta_round_trip() {
        let m = meta();
        assert_eq!(Meta::decode(&m.encode()), Some(m.clone()));
        let mut bad = m.encode();
        bad.push(0);
        assert_eq!(Meta::decode(&bad), None);
        assert_eq!(Meta::decode(&m.encode()[..10]), None);
        // Version 1 entries, written before multipart support, still read.
        let mut v1 = m.encode();
        v1[0] = META_V1;
        v1.truncate(v1.len() - 3);
        assert_eq!(Meta::decode(&v1), Some(Meta { parts: 0, composite: false, ..m.clone() }));
        assert_eq!(m.etag(), format!("\"{}-3\"", hex(&[9; 16])));
        assert_eq!(m.checksum_value().unwrap().1, "AQIDBA==-3");
    }

    #[test]
    fn increments() {
        let mut v = vec![1, 255, 255];
        increment(&mut v);
        assert_eq!(v, vec![2]);
    }

    fn opts(capacity: u64) -> Options {
        Options { capacity, min_free: 0, index_cache: 1 << 20, max_uploads: 3, upload_expiry_ms: 86_400_000 }
    }

    async fn put(s: &Arc<Store>, key: &str, data: &[u8]) -> Result<Meta, S3Error> {
        let mut up = s.begin_upload(data.len() as u64).await?;
        up.write(data).await?;
        s.commit(up, "b", key, NewObject { content_type: String::new(), checksum_algorithm: None, headers: vec![] }, None, false).await
    }

    fn files(dir: &Path) -> usize {
        let mut n = 0;
        walk_files(dir, &mut |_| {
            n += 1;
            Ok(())
        })
        .unwrap();
        n
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn concurrent_writes_batch_and_account() {
        let dir = std::env::temp_dir().join(format!(
            "tinys3-test-{}",
            hex(&{
                let mut b = [0u8; 8];
                random(&mut b);
                b
            })
        ));
        let s = Store::open(&dir, opts(1 << 20)).unwrap();
        // 64 writers on 16 keys: every key ends with exactly one file, and the byte count matches.
        let mut tasks = Vec::new();
        for i in 0..64 {
            let s = s.clone();
            tasks.push(tokio::spawn(async move { put(&s, &format!("k{}", i % 16), &vec![i as u8; 100 + i]).await.unwrap() }));
        }
        for t in tasks {
            t.await.unwrap();
        }
        let mut total = 0;
        for i in 0..16 {
            total += s.head("b", &format!("k{i}")).await.unwrap().unwrap().size;
        }
        assert_eq!(s.usage().used, total);
        assert_eq!(files(&dir.join("objects")), 16);
        // A full node refuses before taking the body.
        assert!(s.begin_upload(2 << 20).await.is_err());
        // Precondition failures don't disturb the rest of a batch.
        let mut up = s.begin_upload(1).await.unwrap();
        up.write(b"x").await.unwrap();
        let r = s.commit(up, "b", "k0", NewObject { content_type: String::new(), checksum_algorithm: None, headers: vec![] }, None, true).await;
        assert_eq!(r.unwrap_err().code, "PreconditionFailed");
        let m = s.head("b", "k0").await.unwrap().unwrap();
        assert_eq!(s.delete("b", vec!["k0".into()], Some(m.mtime + 1)).await.unwrap(), 0);
        assert_eq!(s.delete("b", vec!["k0".into()], Some(m.mtime)).await.unwrap(), 1);
        assert_eq!(s.delete("b", (1..16).map(|i| format!("k{i}")).collect(), None).await.unwrap(), 15);
        assert_eq!(s.usage().used, 0);
        assert_eq!(files(&dir.join("objects")), 0);
        s.close();
        drop(s);
        let s = Store::open(&dir, opts(1 << 20)).unwrap();
        assert_eq!(s.usage().used, 0);
        s.close();
        let _ = fs::remove_dir_all(&dir);
    }

    /// Room held for an upload stays held until its index entry counts it, so concurrent uploads can't fill a node
    /// past its capacity in the moment between writing a file and committing it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn capacity_holds_under_concurrent_commits() {
        let mut r = [0u8; 8];
        random(&mut r);
        let dir = std::env::temp_dir().join(format!("tinys3-cap-{}", hex(&r)));
        let s = Store::open(&dir, opts(1 << 20)).unwrap();
        for round in 0..20 {
            let mut tasks = Vec::new();
            for i in 0..48 {
                let s = s.clone();
                tasks.push(tokio::spawn(async move {
                    let data = vec![i as u8; 64 << 10];
                    match s.begin_upload(data.len() as u64).await {
                        Ok(mut up) => {
                            up.write(&data).await.unwrap();
                            s.commit(
                                up,
                                "b",
                                &format!("r{round}k{i}"),
                                NewObject { content_type: String::new(), checksum_algorithm: None, headers: vec![] },
                                None,
                                false,
                            )
                            .await
                            .unwrap();
                        }
                        Err(e) => assert_eq!(e.code, "InsufficientStorage"),
                    }
                }));
            }
            for t in tasks {
                t.await.unwrap();
            }
            assert!(s.usage().used <= 1 << 20, "round {round}: {} bytes used of {}", s.usage().used, 1 << 20);
            let keys: Vec<String> = (0..48).map(|i| format!("r{round}k{i}")).collect();
            s.delete("b", keys, None).await.unwrap();
            assert_eq!(s.usage().used, 0);
        }
        s.close();
        let _ = fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn multipart_lifecycle() {
        let dir = std::env::temp_dir().join(format!(
            "tinys3-mp-{}",
            hex(&{
                let mut b = [0u8; 8];
                random(&mut b);
                b
            })
        ));
        let s = Store::open(&dir, opts(64 << 20)).unwrap();
        let info = UploadInfo {
            bucket: "b".into(),
            key: "big".into(),
            created: crate::util::now_ms(),
            new: NewObject { content_type: "a/b".into(), checksum_algorithm: None, headers: vec![] },
            full_object: false,
        };
        let id = s.create_upload(info.clone()).await.unwrap();
        let p1 = vec![1u8; crate::multipart::MIN_PART_SIZE as usize];
        let p2 = vec![2u8; 10];
        for (n, data) in [(1u16, &p1), (2, &p2), (3, &p2)] {
            let mut up = s.begin_upload(data.len() as u64).await.unwrap();
            up.write(data).await.unwrap();
            s.commit_part(up, id, n, None).await.unwrap();
        }
        // Re-uploading a part replaces it without leaking its space.
        let mut up = s.begin_upload(10).await.unwrap();
        up.write(&p2).await.unwrap();
        s.commit_part(up, id, 2, None).await.unwrap();
        assert_eq!(s.usage().used, p1.len() as u64 + 20);
        let wanted = vec![WantedPart { number: 1, etag: None, checksum: None }, WantedPart { number: 2, etag: None, checksum: None }];
        let m = s.complete_upload(id, &info, wanted, None, u64::MAX).await.unwrap();
        assert_eq!(m.size, p1.len() as u64 + 10);
        assert!(m.etag().ends_with("-2\""));
        // Part 3 wasn't named, so it's discarded with the rest.
        assert_eq!(s.usage().used, m.size);
        assert_eq!(files(&dir.join("parts")), 0);
        let (_, f) = s.open_object("b", "big").await.unwrap().unwrap();
        let data = crate::body::read_exact_at(&f, 0, m.size as usize).unwrap();
        assert_eq!(&data[..p1.len()], &p1[..]);
        assert_eq!(&data[p1.len()..], &p2[..]);
        assert_eq!(s.upload_info(id).await.unwrap().map(|_| ()), None);
        // Too-small parts other than the last are refused.
        let id = s.create_upload(info.clone()).await.unwrap();
        for n in [1u16, 2] {
            let mut up = s.begin_upload(10).await.unwrap();
            up.write(&p2).await.unwrap();
            s.commit_part(up, id, n, None).await.unwrap();
        }
        let wanted = vec![WantedPart { number: 1, etag: None, checksum: None }, WantedPart { number: 2, etag: None, checksum: None }];
        assert_eq!(s.complete_upload(id, &info, wanted, None, u64::MAX).await.unwrap_err().code, "EntityTooSmall");
        // The upload limit holds, and aborting frees everything.
        let a = s.create_upload(info.clone()).await.unwrap();
        let _b = s.create_upload(info.clone()).await.unwrap();
        assert_eq!(s.create_upload(info.clone()).await.unwrap_err().code, "SlowDown");
        s.abort_upload(a).await.unwrap();
        assert_eq!(s.abort_upload(a).await.unwrap_err().code, "NoSuchUpload");
        s.abort_upload(id).await.unwrap();
        assert_eq!(s.usage().used, m.size);
        s.close();
        drop(s);
        // Uploads past their expiry go at the next start.
        let s = Store::open(&dir, Options { upload_expiry_ms: -1, ..opts(64 << 20) }).unwrap();
        assert!(s.list_uploads("b", "").await.unwrap().is_empty());
        assert_eq!(s.usage().used, m.size);
        s.close();
        let _ = fs::remove_dir_all(&dir);
    }
}
