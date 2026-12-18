//! Where objects live on this node.
//!
//! Each object's bytes are in one file named by a random 128-bit id (`objects/ab/cd/<id>`), so a key never becomes a
//! path. The file ends with a footer holding the object's bucket, key and metadata, so the index can be rebuilt from
//! the files alone. The index is a redb database (`index.redb`): bucket and key to metadata, plus a running byte total.
//!
//! Write order: data to a temp file, footer, fsync, rename into place, fsync the folder, then commit the index. An
//! overwrite or delete commits first and removes the old file after. A crash can leave only orphan files, which a
//! scan after an unclean shutdown removes; it can never leave an index entry without its file.

use crate::checksum::Algorithm;
use crate::error::{S3Error, internal};
use crate::util::{hex, random};
use md5::{Digest, Md5};
use redb::{Database, ReadableDatabase, ReadableTable, TableDefinition};
use std::fs;
use std::io;
use std::io::Write;
use std::os::unix::fs::DirBuilderExt;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

const OBJECTS: TableDefinition<&[u8], &[u8]> = TableDefinition::new("objects");
const STATS: TableDefinition<&str, u64> = TableDefinition::new("stats");
const MAGIC: &[u8; 4] = b"FST1";
const META_VERSION: u8 = 1;
const CLEAN_MARKER: &str = "clean-shutdown";

/// An object's metadata, as kept in the index and in its file's footer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meta {
    pub id: [u8; 16],
    pub size: u64,
    pub mtime: i64,
    pub md5: [u8; 16],
    pub content_type: String,
    pub checksum: Option<(Algorithm, Vec<u8>)>,
    /// Stored response headers: `cache-control`, `content-disposition` and the like, and `x-amz-meta-*`.
    pub headers: Vec<(String, String)>,
}

impl Meta {
    pub fn etag(&self) -> String {
        format!("\"{}\"", hex(&self.md5))
    }

    fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(64 + self.content_type.len());
        b.push(META_VERSION);
        b.extend_from_slice(&self.id);
        b.extend_from_slice(&self.size.to_le_bytes());
        b.extend_from_slice(&self.mtime.to_le_bytes());
        b.extend_from_slice(&self.md5);
        match &self.checksum {
            Some((a, v)) => {
                b.push(a.id());
                b.push(v.len() as u8);
                b.extend_from_slice(v);
            }
            None => b.push(255),
        }
        put_str(&mut b, &self.content_type);
        b.extend_from_slice(&(self.headers.len() as u16).to_le_bytes());
        for (n, v) in &self.headers {
            put_str(&mut b, n);
            put_str(&mut b, v);
        }
        b
    }

    pub fn decode(b: &[u8]) -> Option<Meta> {
        let mut r = Reader(b);
        if r.u8()? != META_VERSION {
            return None;
        }
        let id = r.take(16)?.try_into().ok()?;
        let size = u64::from_le_bytes(r.take(8)?.try_into().ok()?);
        let mtime = i64::from_le_bytes(r.take(8)?.try_into().ok()?);
        let md5 = r.take(16)?.try_into().ok()?;
        let checksum = match r.u8()? {
            255 => None,
            a => {
                let len = r.u8()? as usize;
                Some((Algorithm::from_id(a)?, r.take(len)?.to_vec()))
            }
        };
        let content_type = r.str()?;
        let n = u16::from_le_bytes(r.take(2)?.try_into().ok()?);
        let mut headers = Vec::with_capacity(n as usize);
        for _ in 0..n {
            headers.push((r.str()?, r.str()?));
        }
        r.0.is_empty().then_some(Meta { id, size, mtime, md5, content_type, checksum, headers })
    }
}

fn put_str(b: &mut Vec<u8>, s: &str) {
    b.extend_from_slice(&(s.len() as u16).to_le_bytes());
    b.extend_from_slice(s.as_bytes());
}

struct Reader<'a>(&'a [u8]);

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        if self.0.len() < n {
            return None;
        }
        let (a, b) = self.0.split_at(n);
        self.0 = b;
        Some(a)
    }
    fn u8(&mut self) -> Option<u8> {
        Some(self.take(1)?[0])
    }
    fn str(&mut self) -> Option<String> {
        let n = u16::from_le_bytes(self.take(2)?.try_into().ok()?) as usize;
        String::from_utf8(self.take(n)?.to_vec()).ok()
    }
}

/// The index key: bucket, a zero byte (allowed in neither names nor keys), then the object key.
fn index_key(bucket: &str, key: &str) -> Vec<u8> {
    let mut k = Vec::with_capacity(bucket.len() + 1 + key.len());
    k.extend_from_slice(bucket.as_bytes());
    k.push(0);
    k.extend_from_slice(key.as_bytes());
    k
}

/// What an upload's metadata will be, short of what's known only once the bytes are in.
pub struct NewObject {
    pub content_type: String,
    pub checksum_algorithm: Option<Algorithm>,
    pub headers: Vec<(String, String)>,
}

pub struct Store {
    db: Database,
    root: PathBuf,
    used: AtomicU64,
    reserved: AtomicU64,
    capacity: u64,
    min_free: u64,
}

pub struct Usage {
    pub used: u64,
    pub capacity: u64,
}

fn io_err(context: &str) -> impl FnOnce(io::Error) -> S3Error + '_ {
    move |e| internal(context, e)
}

fn db_err(context: &str) -> impl FnOnce(redb::Error) -> S3Error + '_ {
    move |e| internal(context, e)
}

fn mkdir_private(path: &Path) -> io::Result<()> {
    fs::DirBuilder::new().recursive(true).mode(0o700).create(path)
}

impl Store {
    pub fn open(root: &Path, capacity: u64, min_free: u64, index_cache: usize) -> Result<Arc<Store>, String> {
        mkdir_private(&root.join("objects")).map_err(|e| format!("can't create {}: {e}", root.display()))?;
        let tmp = root.join("tmp");
        let _ = fs::remove_dir_all(&tmp);
        mkdir_private(&tmp).map_err(|e| format!("can't create {}: {e}", tmp.display()))?;
        let fresh = !root.join("index.redb").exists();
        let db = redb::Builder::new().set_cache_size(index_cache).create(root.join("index.redb")).map_err(|e| format!("can't open the index: {e}"))?;
        {
            let w = db.begin_write().map_err(|e| e.to_string())?;
            w.open_table(OBJECTS).map_err(|e| e.to_string())?;
            w.open_table(STATS).map_err(|e| e.to_string())?;
            w.commit().map_err(|e| e.to_string())?;
        }
        let used = {
            let r = db.begin_read().map_err(|e| e.to_string())?;
            let t = r.open_table(STATS).map_err(|e| e.to_string())?;
            t.get("used").map_err(|e| e.to_string())?.map(|v| v.value()).unwrap_or(0)
        };
        let store = Store { db, root: root.to_path_buf(), used: AtomicU64::new(used), reserved: AtomicU64::new(0), capacity, min_free };
        let marker = root.join(CLEAN_MARKER);
        if marker.exists() {
            fs::remove_file(&marker).map_err(|e| format!("can't remove {}: {e}", marker.display()))?;
        } else if !fresh {
            store.remove_orphans()?;
        }
        Ok(Arc::new(store))
    }

    /// Records a clean shutdown, so the next start skips the orphan scan.
    pub fn mark_clean(&self) {
        if let Err(e) = fs::write(self.root.join(CLEAN_MARKER), b"") {
            eprintln!("warning: couldn't record a clean shutdown: {e}");
        }
    }

    fn object_path(&self, id: &[u8; 16]) -> PathBuf {
        let h = hex(id);
        self.root.join("objects").join(&h[..2]).join(&h[2..4]).join(h)
    }

    /// After a crash: removes object files the index doesn't know, and reports entries whose file is missing.
    fn remove_orphans(&self) -> Result<(), String> {
        eprintln!("info: the last shutdown wasn't clean; checking object files against the index");
        // A sorted list takes 16 bytes per object, about a third of a hash set's cost, which matters on big nodes.
        let mut known = Vec::new();
        let r = self.db.begin_read().map_err(|e| e.to_string())?;
        let t = r.open_table(OBJECTS).map_err(|e| e.to_string())?;
        for item in t.iter().map_err(|e| e.to_string())? {
            let (_, v) = item.map_err(|e| e.to_string())?;
            let meta = Meta::decode(v.value()).ok_or("the index holds an unreadable entry")?;
            known.push(meta.id);
        }
        drop(t);
        drop(r);
        known.sort_unstable();
        let mut seen = vec![false; known.len()];
        let mut removed = 0u64;
        walk_files(&self.root.join("objects"), &mut |path| {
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
        let missing = seen.iter().filter(|s| !**s).count();
        eprintln!("info: removed {removed} orphan file(s); {missing} indexed object(s) have no file");
        if missing > 0 {
            eprintln!("warning: {missing} object(s) are missing their data file; reads of them will fail");
        }
        Ok(())
    }

    pub fn usage(&self) -> Usage {
        Usage { used: self.used.load(Ordering::Acquire), capacity: self.capacity }
    }

    /// Starts an upload of `size` bytes, holding room for it until it's committed or dropped.
    pub async fn begin_upload(self: &Arc<Self>, size: u64) -> Result<Upload, S3Error> {
        let free = disk_free(&self.root).map_err(io_err("checking free disk space"))?;
        if free.saturating_sub(size) < self.min_free {
            return Err(S3Error::storage_full());
        }
        let mut reserved = self.reserved.load(Ordering::Acquire);
        loop {
            let total = self.used.load(Ordering::Acquire).saturating_add(reserved).saturating_add(size);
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
        let tmp = self.root.join("tmp").join(hex(&id));
        Ok(Upload { file: None, buf: Vec::new(), tmp: TempFile(Some(tmp)), id, written: 0, md5: Md5::new(), _reservation: guard })
    }

    /// Commits a finished upload: the old copy, if any, is replaced. With `if_none_match`, fails if the key exists.
    pub async fn commit(
        self: &Arc<Self>,
        mut up: Upload,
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
        };
        let mut footer = Vec::new();
        put_str(&mut footer, bucket);
        put_str(&mut footer, key);
        footer.extend_from_slice(&meta.encode());
        footer.extend_from_slice(&(footer.len() as u32).to_le_bytes());
        footer.extend_from_slice(MAGIC);
        let store = self.clone();
        let (bucket, key) = (bucket.to_string(), key.to_string());
        let meta2 = meta.clone();
        // Everything from here to the index commit happens in one trip to the blocking pool.
        tokio::task::spawn_blocking(move || -> Result<(), S3Error> {
            let tmp = up.tmp.0.clone().expect("an upload has its temp file");
            let mut file = match up.file.take() {
                Some(f) => f,
                None => create_temp(&tmp)?,
            };
            up.buf.extend_from_slice(&footer);
            file.write_all(&up.buf).map_err(io_err("writing an object"))?;
            file.sync_all().map_err(io_err("syncing an object"))?;
            drop(file);
            let dest = store.object_path(&meta2.id);
            let dir = dest.parent().expect("object paths have folders");
            let moved = match fs::rename(&tmp, &dest) {
                Err(e) if e.kind() == io::ErrorKind::NotFound => mkdir_private(dir).and_then(|_| fs::rename(&tmp, &dest)),
                r => r,
            };
            moved.map_err(io_err("moving an object into place"))?;
            let _ = up.tmp.0.take();
            fs::File::open(dir).and_then(|d| d.sync_all()).map_err(io_err("syncing an object folder"))?;
            match store.index_put(&bucket, &key, &meta2, if_none_match) {
                Ok(Some(old)) => {
                    store.remove_object_file(&old.id);
                    Ok(())
                }
                Ok(None) => Ok(()),
                Err(e) => {
                    let _ = fs::remove_file(&dest);
                    Err(e)
                }
            }
        })
        .await
        .map_err(|e| internal("commit task", e))??;
        Ok(meta)
    }

    /// Removes the file of an object the index no longer holds. A failure leaves an orphan for the next scan.
    fn remove_object_file(&self, id: &[u8; 16]) {
        let path = self.object_path(id);
        if let Err(e) = fs::remove_file(&path)
            && e.kind() != io::ErrorKind::NotFound
        {
            eprintln!("warning: couldn't remove object file {}: {e}", path.display());
        }
    }

    fn index_put(&self, bucket: &str, key: &str, meta: &Meta, if_none_match: bool) -> Result<Option<Meta>, S3Error> {
        let w = self.db.begin_write().map_err(|e| db_err("index")(e.into()))?;
        let old = {
            let mut t = w.open_table(OBJECTS).map_err(|e| db_err("index")(e.into()))?;
            let k = index_key(bucket, key);
            let old = t.get(k.as_slice()).map_err(|e| db_err("index")(e.into()))?.map(|v| Meta::decode(v.value()));
            let old = match old {
                Some(Some(m)) => Some(m),
                Some(None) => return Err(internal("index", "unreadable entry")),
                None => None,
            };
            if if_none_match && old.is_some() {
                return Err(S3Error::new(
                    hyper::StatusCode::PRECONDITION_FAILED,
                    "PreconditionFailed",
                    "At least one of the preconditions you specified did not hold.",
                ));
            }
            t.insert(k.as_slice(), meta.encode().as_slice()).map_err(|e| db_err("index")(e.into()))?;
            old
        };
        let used = self.adjust_used(&w, meta.size, old.as_ref().map_or(0, |m| m.size))?;
        w.commit().map_err(|e| db_err("index commit")(e.into()))?;
        self.used.store(used, Ordering::Release);
        Ok(old)
    }

    fn adjust_used(&self, w: &redb::WriteTransaction, add: u64, sub: u64) -> Result<u64, S3Error> {
        let mut s = w.open_table(STATS).map_err(|e| db_err("index")(e.into()))?;
        let cur = s.get("used").map_err(|e| db_err("index")(e.into()))?.map(|v| v.value()).unwrap_or(0);
        let next = cur.saturating_sub(sub).saturating_add(add);
        s.insert("used", next).map_err(|e| db_err("index")(e.into()))?;
        Ok(next)
    }

    pub async fn head(self: &Arc<Self>, bucket: &str, key: &str) -> Result<Option<Meta>, S3Error> {
        let store = self.clone();
        let k = index_key(bucket, key);
        tokio::task::spawn_blocking(move || -> Result<Option<Meta>, S3Error> {
            let r = store.db.begin_read().map_err(|e| db_err("index")(e.into()))?;
            let t = r.open_table(OBJECTS).map_err(|e| db_err("index")(e.into()))?;
            match t.get(k.as_slice()).map_err(|e| db_err("index")(e.into()))? {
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
        let store = self.clone();
        let k = index_key(bucket, key);
        tokio::task::spawn_blocking(move || -> Result<Option<(Meta, fs::File)>, S3Error> {
            for _ in 0..3 {
                let meta = {
                    let r = store.db.begin_read().map_err(|e| db_err("index")(e.into()))?;
                    let t = r.open_table(OBJECTS).map_err(|e| db_err("index")(e.into()))?;
                    match t.get(k.as_slice()).map_err(|e| db_err("index")(e.into()))? {
                        Some(v) => Meta::decode(v.value()).ok_or_else(|| internal("index", "unreadable entry"))?,
                        None => return Ok(None),
                    }
                };
                match fs::File::open(store.object_path(&meta.id)) {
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
    pub async fn delete(self: &Arc<Self>, bucket: &str, keys: Vec<String>) -> Result<usize, S3Error> {
        let store = self.clone();
        let bucket = bucket.to_string();
        let removed = tokio::task::spawn_blocking(move || -> Result<Vec<Meta>, S3Error> {
            let w = store.db.begin_write().map_err(|e| db_err("index")(e.into()))?;
            let mut removed = Vec::new();
            {
                let mut t = w.open_table(OBJECTS).map_err(|e| db_err("index")(e.into()))?;
                for key in &keys {
                    if let Some(v) = t.remove(index_key(&bucket, key).as_slice()).map_err(|e| db_err("index")(e.into()))? {
                        removed.push(Meta::decode(v.value()).ok_or_else(|| internal("index", "unreadable entry"))?);
                    }
                }
            }
            if removed.is_empty() {
                return Ok(removed);
            }
            let freed = removed.iter().map(|m| m.size).sum();
            let used = store.adjust_used(&w, 0, freed)?;
            w.commit().map_err(|e| db_err("index commit")(e.into()))?;
            store.used.store(used, Ordering::Release);
            for m in &removed {
                store.remove_object_file(&m.id);
            }
            Ok(removed)
        })
        .await
        .map_err(|e| internal("index task", e))??;
        Ok(removed.len())
    }

    /// Lists keys in `bucket` in byte order, starting after `after`, keeping those with `prefix`, grouping by
    /// `delimiter`. Returns up to `max` entries (objects or common prefixes) and whether more remain.
    pub async fn list(self: &Arc<Self>, bucket: &str, prefix: &str, delimiter: &str, after: &str, max: usize) -> Result<Listing, S3Error> {
        let store = self.clone();
        let (bucket, prefix, delimiter, after) = (bucket.to_string(), prefix.to_string(), delimiter.to_string(), after.to_string());
        tokio::task::spawn_blocking(move || store.list_blocking(&bucket, &prefix, &delimiter, &after, max)).await.map_err(|e| internal("index task", e))?
    }

    fn list_blocking(&self, bucket: &str, prefix: &str, delimiter: &str, after: &str, max: usize) -> Result<Listing, S3Error> {
        let r = self.db.begin_read().map_err(|e| db_err("index")(e.into()))?;
        let t = r.open_table(OBJECTS).map_err(|e| db_err("index")(e.into()))?;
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
        *end.last_mut().unwrap() = 1; // Every key of this bucket sorts below bucket + 0x01.
        let mut range = t.range(start.as_slice()..end.as_slice()).map_err(|e| db_err("index")(e.into()))?;
        while let Some(item) = range.next() {
            let (k, v) = item.map_err(|e| db_err("index")(e.into()))?;
            let key = std::str::from_utf8(&k.value()[base.len()..]).map_err(|e| internal("index", e))?.to_string();
            if !key.starts_with(prefix) {
                break;
            }
            if out.objects.len() + out.prefixes.len() >= max {
                out.truncated = true;
                break;
            }
            if !delimiter.is_empty()
                && let Some(pos) = key[prefix.len()..].find(delimiter)
            {
                let cp = key[..prefix.len() + pos + delimiter.len()].to_string();
                // Skip every key under this common prefix by seeking past it.
                let mut next = index_key(bucket, &cp);
                increment(&mut next);
                out.last = Some(cp.clone());
                out.prefixes.push(cp);
                drop(range);
                range = t.range(next.as_slice()..end.as_slice()).map_err(|e| db_err("index")(e.into()))?;
                continue;
            }
            let meta = Meta::decode(v.value()).ok_or_else(|| internal("index", "unreadable entry"))?;
            out.last = Some(key.clone());
            out.objects.push((key, meta));
        }
        Ok(out)
    }
}

/// The smallest byte string greater than every string starting with `b`.
fn increment(b: &mut Vec<u8>) {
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

/// Calls `f` for every file under `dir`, without holding the whole list in memory.
fn walk_files(dir: &Path, f: &mut dyn FnMut(PathBuf) -> Result<(), String>) -> Result<(), String> {
    let err = |d: &Path, e: io::Error| format!("can't read {}: {e}", d.display());
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in fs::read_dir(&d).map_err(|e| err(&d, e))? {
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

fn disk_free(path: &Path) -> io::Result<u64> {
    let s = rustix::fs::statvfs(path)?;
    Ok(s.f_bavail.saturating_mul(s.f_frsize))
}

struct Reservation {
    store: Arc<Store>,
    size: u64,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.store.reserved.fetch_sub(self.size, Ordering::AcqRel);
    }
}

/// Removes the temp file unless it was moved into place.
struct TempFile(Option<PathBuf>);

impl Drop for TempFile {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

/// Uploads gather this much before each write to disk, so small objects reach the disk in one write at commit.
const UPLOAD_BUFFER: usize = 256 * 1024;

fn create_temp(path: &Path) -> Result<fs::File, S3Error> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path).map_err(io_err("creating an upload file"))
}

/// An upload in progress. Dropping it without committing removes its temp file and frees its room.
pub struct Upload {
    file: Option<fs::File>,
    buf: Vec<u8>,
    tmp: TempFile,
    id: [u8; 16],
    written: u64,
    md5: Md5,
    _reservation: Reservation,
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
            Ok((name_ok && meta.size + flen + 8 == len).then_some((bucket, key, meta)))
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
        used += meta.size;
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
        eprintln!("warning: skipped {skipped} file(s) without a readable footer");
    }
    Ok((count, used))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn meta_round_trip() {
        let m = Meta {
            id: [7; 16],
            size: 42,
            mtime: 1_700_000_000_123,
            md5: [9; 16],
            content_type: "image/webp".into(),
            checksum: Some((Algorithm::Crc32, vec![1, 2, 3, 4])),
            headers: vec![("x-amz-meta-a".into(), "b".into())],
        };
        assert_eq!(Meta::decode(&m.encode()), Some(m.clone()));
        let mut bad = m.encode();
        bad.push(0);
        assert_eq!(Meta::decode(&bad), None);
        assert_eq!(Meta::decode(&m.encode()[..10]), None);
    }

    #[test]
    fn increments() {
        let mut v = vec![1, 255, 255];
        increment(&mut v);
        assert_eq!(v, vec![2]);
    }
}
