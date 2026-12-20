//! S3 request handling: routing, access checks, and each supported operation.

use crate::auth::{self, Payload};
use crate::body::Body;
use crate::checksum::{self, Algorithm, Hasher};
use crate::chunked::ChunkDecoder;
use crate::config::{Access, Config};
use crate::error::{S3Error, internal};
use crate::multipart::{self, UploadInfo};
use crate::store::io_err;
use crate::store::{NewObject, Store};
use crate::util::{http_date, iso8601, now_ms, request_id, uri_decode, uri_encode, xml_escape};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use bytes::{Bytes, BytesMut};
use hyper::body::{Body as _, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode};
use md5::{Digest, Md5};
use sha2::Sha256;
use std::fmt::Write as _;
use std::sync::Arc;
use std::time::Duration;

/// A slow sender gets this long between body chunks before the request is dropped.
const BODY_IDLE: Duration = Duration::from_secs(60);
const MAX_KEY_BYTES: usize = 1024;
const MAX_USER_META: usize = 2048;
/// DeleteObjects and CompleteMultipartUpload bodies; 10,000 parts fit with room to spare.
pub(crate) const MAX_XML_BODY: usize = 2 << 20;
/// S3's largest part.
const MAX_PART_SIZE: u64 = 5 << 30;
const MAX_DELETE_KEYS: usize = 1000;
const XMLNS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

/// Headers stored with an object and returned on reads, as S3 does.
const STORED_HEADERS: [&str; 5] = ["cache-control", "content-disposition", "content-encoding", "content-language", "expires"];

/// Subresources and parameters that would change an operation's meaning; any not handled here is refused, never ignored.
const UNSUPPORTED_PARAMS: [&str; 19] = [
    "acl",
    "analytics",
    "attributes",
    "cors",
    "encryption",
    "intelligent-tiering",
    "inventory",
    "legal-hold",
    "lifecycle",
    "logging",
    "metrics",
    "notification",
    "object-lock",
    "policy",
    "replication",
    "restore",
    "retention",
    "select",
    "tagging",
];

pub struct App {
    pub config: Config,
    pub store: Arc<Store>,
    pub started_ms: i64,
    pub stats: crate::ops::Stats,
}

pub(crate) type Resp = Response<Body>;

pub(crate) struct Ctx<'a> {
    pub rid: String,
    pub path: &'a str,
    pub head: bool,
}

pub async fn handle(app: Arc<App>, req: Request<Incoming>) -> Resp {
    let rid = request_id();
    let method = req.method().clone();
    let raw_path = req.uri().path().to_string();
    let remote = req.extensions().get::<crate::Peer>().map(|p| p.0);
    let ctx = Ctx { rid: rid.clone(), path: &raw_path, head: method == Method::HEAD };
    let started = std::time::Instant::now();
    let mut resp = match crate::ops::endpoint(&raw_path) {
        Some(e) => operator(&app, &method, e).await,
        None => match route(&app, req, &ctx).await {
            Ok(r) => r,
            Err(e) => error_response(&e, &ctx),
        },
    };
    let h = resp.headers_mut();
    h.insert("x-amz-request-id", HeaderValue::from_str(&rid).expect("request ids are hex"));
    h.insert(header::SERVER, HeaderValue::from_static("tinys3"));
    finish(&app.stats, app.config.access_log, &rid, &method, &raw_path, resp.status(), resp.headers(), started, remote);
    resp
}

/// Counts a finished request and logs it if asked.
#[allow(clippy::too_many_arguments)]
pub(crate) fn finish(
    stats: &crate::ops::Stats,
    log: bool,
    rid: &str,
    method: &Method,
    path: &str,
    status: StatusCode,
    headers: &hyper::HeaderMap,
    started: std::time::Instant,
    remote: Option<std::net::IpAddr>,
) {
    let micros = started.elapsed().as_micros();
    stats.record(status.as_u16(), micros.min(u64::MAX as u128) as u64);
    if log {
        let bytes = headers.get(header::CONTENT_LENGTH).and_then(|v| v.to_str().ok()).and_then(|v| v.parse().ok());
        crate::log::access(&crate::log::Access { rid, method: method.as_str(), path, status: status.as_u16(), micros, bytes, remote });
    }
}

/// `/-/health`, `/-/ready` and `/-/metrics` on a node.
async fn operator(app: &Arc<App>, method: &Method, e: crate::ops::Endpoint) -> Resp {
    use crate::ops::{Endpoint, PLAIN, PROMETHEUS, gauge, text};
    match e {
        Endpoint::Health => text(method, StatusCode::OK, "ok\n".into(), PLAIN),
        Endpoint::Ready => match app.store.check().await {
            Ok(()) => text(method, StatusCode::OK, "ready\n".into(), PLAIN),
            Err(why) => text(method, StatusCode::SERVICE_UNAVAILABLE, format!("not ready: {why}\n"), PLAIN),
        },
        Endpoint::Metrics if app.config.metrics => {
            let u = app.store.usage();
            let mut extra = String::new();
            gauge(&mut extra, "tinys3_used_bytes", "Object bytes stored on this node.", u.used);
            gauge(&mut extra, "tinys3_capacity_bytes", "The node's configured capacity.", u.capacity);
            gauge(&mut extra, "tinys3_available_bytes", "Bytes a new object can still use, after capacity and min_free.", app.store.available());
            if let Ok(free) = app.store.disk_free_now() {
                gauge(&mut extra, "tinys3_disk_free_bytes", "Free space on the data folder's disk.", free);
            }
            text(method, StatusCode::OK, app.stats.render(&extra), PROMETHEUS)
        }
        Endpoint::Metrics | Endpoint::Unknown => crate::ops::not_found(method),
    }
}

pub(crate) fn error_response(e: &S3Error, ctx: &Ctx) -> Resp {
    if e.status.is_server_error() && e.status != StatusCode::INSUFFICIENT_STORAGE && e.status != StatusCode::NOT_IMPLEMENTED {
        error!("request {} failed: {} {}", ctx.rid, e.code, ctx.path);
    }
    let body = if ctx.head {
        Body::Empty
    } else {
        Body::full(format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<Error><Code>{}</Code><Message>{}</Message><Resource>{}</Resource><RequestId>{}</RequestId></Error>",
            e.code,
            xml_escape(&e.message),
            xml_escape(ctx.path),
            ctx.rid
        ))
    };
    let mut r = Response::new(body);
    *r.status_mut() = e.status;
    if !ctx.head {
        r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/xml"));
    }
    r
}

pub(crate) fn xml_response(body: String) -> Resp {
    let mut r = Response::new(Body::full(body));
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/xml"));
    r
}

pub(crate) fn empty(status: StatusCode) -> Resp {
    let mut r = Response::new(Body::Empty);
    *r.status_mut() = status;
    r
}

/// Query parameters, decoded. Repeated names keep the first value.
pub(crate) struct Query(Vec<(String, String)>);

impl Query {
    pub(crate) fn parse(raw: &str) -> Result<Query, S3Error> {
        let mut v = Vec::new();
        for part in raw.split('&').filter(|p| !p.is_empty()) {
            let (k, val) = part.split_once('=').unwrap_or((part, ""));
            let bad = || S3Error::invalid_argument("The query string is not valid.");
            v.push((uri_decode(k).ok_or_else(bad)?, uri_decode(val).ok_or_else(bad)?));
        }
        Ok(Query(v))
    }
    pub(crate) fn get(&self, name: &str) -> Option<&str> {
        self.0.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    pub(crate) fn has(&self, name: &str) -> bool {
        self.0.iter().any(|(k, _)| k == name)
    }
}

pub(crate) fn header_str<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

pub fn valid_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= MAX_KEY_BYTES && !key.chars().any(|c| c.is_control())
}

/// What a request asks for, once it has passed authentication and the access rules. Nodes and the gateway
/// classify requests with the same code, so both accept and refuse exactly the same things.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Op {
    ListBuckets,
    HeadBucket,
    Location,
    Versioning,
    ListUploads,
    ListObjects { v2: bool },
    DeleteObjects,
    GetObject,
    HeadObject,
    ListParts,
    UploadPart,
    PutObject,
    CopyObject,
    UploadPartCopy,
    CreateUpload,
    CompleteUpload,
    AbortUpload,
    DeleteObject,
}

pub(crate) struct Admitted {
    pub op: Op,
    pub auth: auth::Auth,
    pub query: Query,
    pub bucket: String,
    pub key: String,
    /// The key's access to the bucket (`Read` for ListBuckets, which has none).
    pub access: Access,
}

fn method_not_allowed() -> S3Error {
    S3Error::new(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", "The specified method is not allowed against this resource.")
}

/// Checks a request's signature and access, and works out which operation it is.
pub(crate) fn admit(config: &Config, method: &Method, raw_path: &str, raw_query: &str, headers: &HeaderMap, now: i64) -> Result<Admitted, S3Error> {
    let auth = auth::verify(config, method.as_str(), raw_path, raw_query, headers, now)?;
    let query = Query::parse(raw_query)?;
    if UNSUPPORTED_PARAMS.iter().any(|p| query.has(p)) {
        return Err(S3Error::not_implemented());
    }
    if query.get("versionId").is_some_and(|v| v != "null") {
        return Err(S3Error::not_implemented());
    }
    let key_cfg = &config.keys[&auth.access_key];

    let bad_uri = || S3Error::new(StatusCode::BAD_REQUEST, "InvalidURI", "Couldn't parse the specified URI.");
    let path = raw_path.strip_prefix('/').ok_or_else(bad_uri)?;
    let (bucket_raw, key_raw) = path.split_once('/').unwrap_or((path, ""));
    let bucket = uri_decode(bucket_raw).ok_or_else(bad_uri)?;
    let key = uri_decode(key_raw).ok_or_else(bad_uri)?;

    if bucket.is_empty() {
        return match *method {
            Method::GET => Ok(Admitted { op: Op::ListBuckets, auth, query, bucket, key, access: Access::Read }),
            _ => Err(method_not_allowed()),
        };
    }
    if key.is_empty() && matches!(*method, Method::PUT | Method::DELETE) {
        return Err(S3Error::new(StatusCode::FORBIDDEN, "AccessDenied", "Buckets are set in the server's configuration."));
    }
    if !config.buckets.contains(&bucket) {
        return Err(S3Error::no_bucket());
    }
    let access = key_cfg.access(&bucket).ok_or_else(S3Error::access_denied)?;
    // Unfinished uploads are visible only to keys that can write.
    let need_write = matches!(*method, Method::PUT | Method::POST | Method::DELETE) || query.has("uploads") || query.has("uploadId");
    if need_write && access != Access::ReadWrite {
        return Err(S3Error::access_denied());
    }
    // Presigned links may read and upload single objects (or their parts), nothing more.
    if auth.presigned && (key.is_empty() || !matches!(*method, Method::GET | Method::HEAD | Method::PUT) || (*method == Method::GET && query.has("uploadId"))) {
        return Err(S3Error::access_denied());
    }

    let op = if key.is_empty() {
        match *method {
            Method::HEAD => Op::HeadBucket,
            Method::GET if query.has("location") => Op::Location,
            Method::GET if query.has("versioning") => Op::Versioning,
            Method::GET if query.has("uploads") => Op::ListUploads,
            Method::GET if query.get("list-type") == Some("2") => Op::ListObjects { v2: true },
            Method::GET if query.get("list-type").is_none() => Op::ListObjects { v2: false },
            Method::POST if query.has("delete") => Op::DeleteObjects,
            Method::GET | Method::POST => return Err(S3Error::not_implemented()),
            _ => return Err(method_not_allowed()),
        }
    } else {
        if !valid_key(&key) {
            return Err(S3Error::new(StatusCode::BAD_REQUEST, "KeyTooLongError", "Keys must be 1 to 1024 bytes of UTF-8 without control characters."));
        }
        if headers.contains_key("x-amz-copy-source") {
            // Presigned links never copy.
            if *method != Method::PUT {
                return Err(method_not_allowed());
            }
            if auth.presigned {
                return Err(S3Error::access_denied());
            }
            let src = copy_source(headers)?;
            if !config.buckets.contains(&src.bucket) {
                return Err(S3Error::no_bucket());
            }
            key_cfg.access(&src.bucket).ok_or_else(S3Error::access_denied)?;
            if query.has("uploadId") || query.has("partNumber") {
                return Ok(Admitted { op: Op::UploadPartCopy, auth, query, bucket, key, access });
            }
            if src.bucket == bucket && src.key == key && !src.replace {
                return Err(S3Error::invalid_request(
                    "This copy request is illegal because it is trying to copy an object to itself without changing the object's metadata, storage class, website redirect location or encryption attributes.",
                ));
            }
            return Ok(Admitted { op: Op::CopyObject, auth, query, bucket, key, access });
        }
        let upload_id = query.has("uploadId");
        match *method {
            Method::GET | Method::HEAD if query.has("partNumber") => return Err(S3Error::not_implemented()),
            Method::GET if upload_id => Op::ListParts,
            Method::GET => Op::GetObject,
            Method::HEAD => Op::HeadObject,
            Method::PUT if upload_id || query.has("partNumber") => Op::UploadPart,
            Method::PUT => Op::PutObject,
            Method::POST if query.has("uploads") => Op::CreateUpload,
            Method::POST if upload_id => Op::CompleteUpload,
            Method::DELETE if upload_id => Op::AbortUpload,
            Method::DELETE => Op::DeleteObject,
            Method::POST => return Err(S3Error::not_implemented()),
            _ => return Err(method_not_allowed()),
        }
    };
    Ok(Admitted { op, auth, query, bucket, key, access })
}

async fn route(app: &Arc<App>, req: Request<Incoming>, ctx: &Ctx<'_>) -> Result<Resp, S3Error> {
    let raw_query = req.uri().query().unwrap_or("").to_string();
    let Admitted { op, auth, query, bucket, key, access } = admit(&app.config, req.method(), ctx.path, &raw_query, req.headers(), now_ms())?;
    match op {
        Op::ListBuckets => Ok(list_buckets(&app.config, app.started_ms, &auth.access_key)),
        Op::HeadBucket => Ok(head_bucket(app, access)),
        Op::Location => Ok(location()),
        Op::Versioning => Ok(versioning()),
        Op::ListUploads => list_uploads(app, &bucket, &query).await,
        Op::ListObjects { v2 } => list_objects(app, &bucket, &query, v2).await,
        Op::DeleteObjects => delete_objects(app, &bucket, req, &auth).await,
        Op::ListParts => list_parts(app, &bucket, &key, &query).await,
        // A writer's HEAD also reports the node's fill level, found or not: a gateway looks for a key on every
        // node before a write and learns where there's room from the same requests.
        Op::HeadObject if access == Access::ReadWrite => {
            let mut r = match get_object(app, &bucket, &key, req.headers(), &query, true).await {
                Ok(r) => r,
                Err(e) if e.status == StatusCode::NOT_FOUND => error_response(&e, ctx),
                Err(e) => return Err(e),
            };
            add_usage(app, &mut r);
            Ok(r)
        }
        Op::GetObject | Op::HeadObject => get_object(app, &bucket, &key, req.headers(), &query, op == Op::HeadObject).await,
        Op::UploadPart => upload_part(app, &bucket, &key, &query, req, auth).await,
        Op::PutObject => put_object(app, &bucket, &key, req, auth).await,
        Op::CopyObject => copy_object(app, &bucket, &key, req).await,
        Op::UploadPartCopy => upload_part_copy(app, &bucket, &key, &query, req).await,
        Op::CreateUpload => create_upload(app, &bucket, &key, req.headers()).await,
        Op::CompleteUpload => complete_upload(app, &bucket, &key, &query, req, &auth).await,
        Op::AbortUpload => {
            let id = find_upload(app, &bucket, &key, query.get("uploadId").unwrap_or("")).await?.0;
            app.store.abort_upload(id).await?;
            Ok(empty(StatusCode::NO_CONTENT))
        }
        Op::DeleteObject => {
            let if_mtime = match header_str(req.headers(), "x-tinys3-if-mtime") {
                Some(v) => Some(v.parse::<i64>().map_err(|_| S3Error::invalid_argument("x-tinys3-if-mtime must be a time in milliseconds."))?),
                None => None,
            };
            app.store.delete(&bucket, vec![key], if_mtime).await?;
            Ok(empty(StatusCode::NO_CONTENT))
        }
    }
}

pub(crate) fn location() -> Resp {
    xml_response(format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<LocationConstraint xmlns=\"{XMLNS}\"/>"))
}

pub(crate) fn versioning() -> Resp {
    xml_response(format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<VersioningConfiguration xmlns=\"{XMLNS}\"/>"))
}

pub(crate) fn list_buckets(config: &Config, started_ms: i64, access_key: &str) -> Resp {
    let key = &config.keys[access_key];
    let mut x = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListAllMyBucketsResult xmlns=\"{XMLNS}\"><Owner><ID>tinys3</ID><DisplayName>tinys3</DisplayName></Owner><Buckets>"
    );
    for b in config.buckets.iter().filter(|b| key.access(b).is_some()) {
        let _ = write!(x, "<Bucket><Name>{}</Name><CreationDate>{}</CreationDate></Bucket>", xml_escape(b), iso8601(started_ms));
    }
    x.push_str("</Buckets></ListAllMyBucketsResult>");
    xml_response(x)
}

fn head_bucket(app: &App, access: Access) -> Resp {
    let mut r = empty(StatusCode::OK);
    r.headers_mut().insert("x-amz-bucket-region", HeaderValue::from_static("us-east-1"));
    // Writers (such as a gateway) see this node's fill level, for placing new objects.
    if access == Access::ReadWrite {
        add_usage(app, &mut r);
    }
    r
}

/// The node's fill level, which a gateway uses to place new objects: bytes used, the capacity, and the bytes a
/// new upload could take now (room under capacity, less uploads in progress, within the disk's free space).
fn add_usage(app: &App, r: &mut Resp) {
    let u = app.store.usage();
    let h = r.headers_mut();
    h.insert("x-tinys3-used", HeaderValue::from(u.used));
    h.insert("x-tinys3-capacity", HeaderValue::from(u.capacity));
    h.insert("x-tinys3-available", HeaderValue::from(app.store.available()));
    if let Some(id) = &app.config.node_id {
        h.insert("x-tinys3-node", HeaderValue::from_str(id).expect("node ids are checked to be plain ASCII"));
    }
}

/// A ListObjects (V1 or V2) request's parameters, checked.
pub(crate) struct ListParams<'a> {
    pub v2: bool,
    pub prefix: &'a str,
    pub delimiter: &'a str,
    pub max: usize,
    pub url: bool,
    pub token: Option<&'a str>,
    pub start_after: Option<&'a str>,
    /// Where the listing starts: after this key or common prefix.
    pub after: String,
}

pub(crate) fn list_params(q: &Query, v2: bool) -> Result<ListParams<'_>, S3Error> {
    let prefix = q.get("prefix").unwrap_or("");
    let delimiter = q.get("delimiter").unwrap_or("");
    let max = max_param(q, "max-keys")?;
    let url = encoding_type(q)?;
    if prefix.len() > MAX_KEY_BYTES || delimiter.len() > MAX_KEY_BYTES {
        return Err(S3Error::invalid_argument("prefix and delimiter are limited to 1024 bytes."));
    }
    let token = q.get("continuation-token");
    let after = if v2 {
        let from_token = match token {
            Some(t) => Some(
                B64URL
                    .decode(t)
                    .ok()
                    .and_then(|b| String::from_utf8(b).ok())
                    .ok_or_else(|| S3Error::invalid_argument("The continuation token provided is incorrect"))?,
            ),
            None => None,
        };
        from_token.unwrap_or_else(|| q.get("start-after").unwrap_or("").to_string())
    } else {
        q.get("marker").unwrap_or("").to_string()
    };
    Ok(ListParams { v2, prefix, delimiter, max, url, token, start_after: q.get("start-after"), after })
}

fn encoding_type(q: &Query) -> Result<bool, S3Error> {
    match q.get("encoding-type") {
        None => Ok(false),
        Some("url") => Ok(true),
        Some(_) => Err(S3Error::invalid_argument("Invalid Encoding Method specified in Request")),
    }
}

/// One object in a listing.
pub(crate) struct ObjectRow<'a> {
    pub key: &'a str,
    pub mtime: i64,
    pub etag: String,
    pub size: u64,
}

/// Writes a ListObjects result. Nodes and the gateway both use this, so their output is identical.
pub(crate) fn list_xml(bucket: &str, p: &ListParams, objects: &[ObjectRow], prefixes: &[&str], truncated: bool, last: Option<&str>) -> Resp {
    let enc = |s: &str| if p.url { uri_encode(s, true) } else { xml_escape(s) };
    let mut x = String::with_capacity(256 + objects.len() * 200);
    let root = "ListBucketResult";
    let _ = write!(
        x,
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<{root} xmlns=\"{XMLNS}\"><Name>{}</Name><Prefix>{}</Prefix>",
        xml_escape(bucket),
        enc(p.prefix)
    );
    if p.v2 {
        let _ = write!(x, "<KeyCount>{}</KeyCount>", objects.len() + prefixes.len());
        if let Some(t) = p.token {
            let _ = write!(x, "<ContinuationToken>{}</ContinuationToken>", xml_escape(t));
        }
        if let Some(sa) = p.start_after {
            let _ = write!(x, "<StartAfter>{}</StartAfter>", enc(sa));
        }
    } else {
        let _ = write!(x, "<Marker>{}</Marker>", enc(&p.after));
    }
    let _ = write!(x, "<MaxKeys>{}</MaxKeys>", p.max);
    if !p.delimiter.is_empty() {
        let _ = write!(x, "<Delimiter>{}</Delimiter>", enc(p.delimiter));
    }
    if p.url {
        x.push_str("<EncodingType>url</EncodingType>");
    }
    let _ = write!(x, "<IsTruncated>{truncated}</IsTruncated>");
    if truncated && let Some(last) = last {
        if p.v2 {
            let _ = write!(x, "<NextContinuationToken>{}</NextContinuationToken>", B64URL.encode(last));
        } else {
            let _ = write!(x, "<NextMarker>{}</NextMarker>", enc(last));
        }
    }
    for o in objects {
        let _ = write!(
            x,
            "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>",
            enc(o.key),
            iso8601(o.mtime),
            xml_escape(&o.etag),
            o.size
        );
    }
    for p in prefixes {
        let _ = write!(x, "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>", enc(p));
    }
    let _ = write!(x, "</{root}>");
    xml_response(x)
}

async fn list_objects(app: &App, bucket: &str, q: &Query, v2: bool) -> Result<Resp, S3Error> {
    let p = list_params(q, v2)?;
    let listing = if p.max == 0 {
        crate::store::Listing { objects: vec![], prefixes: vec![], truncated: false, last: None }
    } else {
        app.store.list(bucket, p.prefix, p.delimiter, &p.after, p.max).await?
    };
    let objects: Vec<ObjectRow> = listing.objects.iter().map(|(k, m)| ObjectRow { key: k, mtime: m.mtime, etag: m.etag(), size: m.size }).collect();
    let prefixes: Vec<&str> = listing.prefixes.iter().map(String::as_str).collect();
    Ok(list_xml(bucket, &p, &objects, &prefixes, listing.truncated, listing.last.as_deref()))
}

/// A single `bytes=` range, resolved against the object size into an inclusive start and end.
pub(crate) fn parse_range(v: &str, size: u64) -> Result<Option<(u64, u64)>, ()> {
    let Some(spec) = v.trim().strip_prefix("bytes=") else { return Ok(None) };
    if spec.contains(',') {
        return Ok(None); // Multiple ranges: S3 ignores the header and returns the whole object.
    }
    let (a, b) = spec.split_once('-').ok_or(())?;
    let (a, b) = (a.trim(), b.trim());
    let range = if a.is_empty() {
        let n: u64 = b.parse().map_err(|_| ())?;
        if n == 0 || size == 0 {
            return Err(());
        }
        (size.saturating_sub(n), size - 1)
    } else {
        let start: u64 = a.parse().map_err(|_| ())?;
        let end = if b.is_empty() { size.saturating_sub(1) } else { b.parse::<u64>().map_err(|_| ())?.min(size.saturating_sub(1)) };
        if start >= size || (!b.is_empty() && b.parse::<u64>().map_err(|_| ())? < start) {
            return Err(());
        }
        (start, end)
    };
    Ok(Some(range))
}

fn etag_matches(list: &str, etag: &str) -> bool {
    list.split(',').map(str::trim).any(|t| t == "*" || t == etag || t.trim_start_matches("W/") == etag)
}

fn set(h: &mut HeaderMap, name: &str, value: &str) -> Result<(), S3Error> {
    let n = HeaderName::from_bytes(name.as_bytes()).map_err(|_| S3Error::invalid_argument("Invalid header name."))?;
    let v = HeaderValue::from_str(value).map_err(|_| S3Error::invalid_argument(format!("Invalid value for {name}.")))?;
    h.insert(n, v);
    Ok(())
}

async fn get_object(app: &App, bucket: &str, key: &str, req_h: &HeaderMap, q: &Query, head: bool) -> Result<Resp, S3Error> {
    let (meta, file) = if head {
        (app.store.head(bucket, key).await?.ok_or_else(S3Error::no_key)?, None)
    } else {
        let (m, f) = app.store.open_object(bucket, key).await?.ok_or_else(S3Error::no_key)?;
        (m, Some(f))
    };
    let etag = meta.etag();
    if let Some(im) = header_str(req_h, "if-match")
        && !etag_matches(im, &etag)
    {
        return Err(S3Error::new(StatusCode::PRECONDITION_FAILED, "PreconditionFailed", "At least one of the preconditions you specified did not hold."));
    }
    if let Some(inm) = header_str(req_h, "if-none-match")
        && etag_matches(inm, &etag)
    {
        let mut r = empty(StatusCode::NOT_MODIFIED);
        r.headers_mut().insert(header::ETAG, HeaderValue::from_str(&etag).expect("etags are hex"));
        return Ok(r);
    }
    let range = match header_str(req_h, "range") {
        Some(v) => {
            parse_range(v, meta.size).map_err(|_| S3Error::new(StatusCode::RANGE_NOT_SATISFIABLE, "InvalidRange", "The requested range is not satisfiable"))?
        }
        None => None,
    };
    let (start, len) = match range {
        Some((s, e)) => (s, e - s + 1),
        None => (0, meta.size),
    };
    let body = match file {
        // Small reads finish in one more trip to the blocking pool; larger ones stream.
        Some(f) if len <= crate::body::READ_SIZE as u64 => {
            let data = tokio::task::spawn_blocking(move || crate::body::read_exact_at(&f, start, len as usize))
                .await
                .map_err(|e| internal("reading an object", e))?
                .map_err(|e| internal("reading an object", e))?;
            Body::full(data)
        }
        Some(f) => Body::file(f, start, len),
        None => Body::Empty,
    };
    let mut r = Response::new(body);
    if let Some((s, e)) = range {
        *r.status_mut() = StatusCode::PARTIAL_CONTENT;
        set(r.headers_mut(), "content-range", &format!("bytes {s}-{e}/{}", meta.size))?;
    }
    let h = r.headers_mut();
    h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    h.insert(header::ETAG, HeaderValue::from_str(&etag).expect("etags are hex"));
    h.insert(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    set(h, "last-modified", &http_date(meta.mtime))?;
    // Last-Modified has whole seconds; a gateway picks the newest of two copies by this.
    h.insert("x-tinys3-mtime", HeaderValue::from(meta.mtime));
    set(h, "content-type", if meta.content_type.is_empty() { "binary/octet-stream" } else { &meta.content_type })?;
    for (n, v) in &meta.headers {
        set(h, n, v)?;
    }
    if range.is_none()
        && header_str(req_h, "x-amz-checksum-mode").is_some_and(|m| m.eq_ignore_ascii_case("enabled"))
        && let Some((a, v)) = meta.checksum_value()
    {
        set(h, a.header(), &v)?;
        h.insert("x-amz-checksum-type", HeaderValue::from_static(if meta.composite { "COMPOSITE" } else { "FULL_OBJECT" }));
    }
    for (param, name) in [
        ("response-content-type", "content-type"),
        ("response-content-disposition", "content-disposition"),
        ("response-content-encoding", "content-encoding"),
        ("response-content-language", "content-language"),
        ("response-cache-control", "cache-control"),
        ("response-expires", "expires"),
    ] {
        if let Some(v) = q.get(param) {
            set(h, name, v)?;
        }
    }
    Ok(r)
}

/// The checksum a PUT carries: its algorithm and, unless it arrives in a trailer, its expected value.
/// A checksum algorithm and, unless it comes in a trailer, the expected value.
type Requested = Option<(Algorithm, Option<Vec<u8>>)>;

fn requested_checksum(h: &HeaderMap, trailer: Option<&str>) -> Result<Requested, S3Error> {
    let mut found: Requested = None;
    let bad = || S3Error::invalid_request("Expecting a single x-amz-checksum- header.");
    for a in Algorithm::ALL {
        if let Some(v) = header_str(h, a.header()) {
            if found.is_some() {
                return Err(bad());
            }
            let v = a.decode(v).ok_or_else(|| S3Error::invalid_request(format!("Value for {} header is invalid.", a.header())))?;
            found = Some((a, Some(v)));
        }
    }
    if let Some(t) = trailer {
        let a = Algorithm::from_header(t).ok_or_else(|| S3Error::invalid_request("The value specified in the x-amz-trailer header is not supported."))?;
        if found.is_some() {
            return Err(bad());
        }
        found = Some((a, None));
    }
    if found.is_none()
        && let Some(name) = header_str(h, "x-amz-sdk-checksum-algorithm").or_else(|| header_str(h, "x-amz-checksum-algorithm"))
    {
        // An algorithm with no value anywhere can't be checked; S3 rejects it too.
        if Algorithm::from_name(name).is_none() {
            return Err(S3Error::invalid_request("Checksum algorithm provided is unsupported."));
        }
        return Err(S3Error::invalid_request("x-amz-sdk-checksum-algorithm was given without a checksum value."));
    }
    Ok(found)
}

fn content_md5(h: &HeaderMap) -> Result<Option<[u8; 16]>, S3Error> {
    match header_str(h, "content-md5") {
        None => Ok(None),
        Some(v) => base64::engine::general_purpose::STANDARD
            .decode(v.trim())
            .ok()
            .and_then(|b| <[u8; 16]>::try_from(b).ok())
            .map(Some)
            .ok_or_else(|| S3Error::new(StatusCode::BAD_REQUEST, "InvalidDigest", "The Content-MD5 you specified was invalid.")),
    }
}

fn declared_length(h: &HeaderMap, name: &str) -> Result<Option<u64>, S3Error> {
    match h.get(name) {
        None => Ok(None),
        Some(v) => v.to_str().ok().and_then(|s| s.parse::<u64>().ok()).map(Some).ok_or_else(|| S3Error::invalid_argument(format!("{name} is not valid."))),
    }
}

/// Reads the request body frame by frame, dropping a sender that stalls.
pub(crate) async fn next_chunk(body: &mut Incoming) -> Result<Option<Bytes>, S3Error> {
    loop {
        let frame = tokio::time::timeout(BODY_IDLE, std::future::poll_fn(|cx| std::pin::Pin::new(&mut *body).poll_frame(cx))).await.map_err(|_| {
            S3Error::new(
                StatusCode::BAD_REQUEST,
                "RequestTimeout",
                "Your socket connection to the server was not read from or written to within the timeout period.",
            )
        })?;
        match frame {
            None => return Ok(None),
            Some(Err(_)) => return Err(S3Error::incomplete_body()),
            Some(Ok(f)) => {
                if let Ok(data) = f.into_data()
                    && !data.is_empty()
                {
                    return Ok(Some(data));
                }
            }
        }
    }
}

/// The body's length as the client declared it: (bytes on the wire if known, bytes of content).
pub(crate) fn body_size(h: &HeaderMap, auth: &auth::Auth, max: u64) -> Result<(Option<u64>, u64), S3Error> {
    let chunked = matches!(auth.payload, Payload::Chunked { .. });
    // An aws-chunked body may come with HTTP chunked transfer and no Content-Length; its decoded length is what counts.
    let wire_len = declared_length(h, "content-length")?;
    if wire_len.is_none() && !chunked {
        return Err(S3Error::new(StatusCode::LENGTH_REQUIRED, "MissingContentLength", "You must provide the Content-Length HTTP header."));
    }
    let size = if chunked {
        declared_length(h, "x-amz-decoded-content-length")?
            .ok_or_else(|| S3Error::new(StatusCode::LENGTH_REQUIRED, "MissingContentLength", "You must provide the x-amz-decoded-content-length header."))?
    } else {
        wire_len.unwrap_or(0)
    };
    if size > max {
        return Err(S3Error::new(StatusCode::BAD_REQUEST, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed size."));
    }
    Ok((wire_len, size))
}

/// Headers kept with an object: its content type, and the stored and user metadata headers.
pub(crate) fn stored_headers(h: &HeaderMap) -> Result<(String, Vec<(String, String)>), S3Error> {
    let mut headers = Vec::new();
    let mut meta_bytes = 0;
    for (name, value) in h {
        let n = name.as_str();
        let v = value.to_str().map_err(|_| S3Error::invalid_argument("Header values must be ASCII."))?;
        if let Some(m) = n.strip_prefix("x-amz-meta-") {
            meta_bytes += m.len() + v.len();
            headers.push((n.to_string(), v.to_string()));
        } else if n == "content-encoding" {
            let kept: Vec<&str> = v.split(',').map(str::trim).filter(|e| !e.is_empty() && *e != "aws-chunked").collect();
            if !kept.is_empty() {
                headers.push((n.to_string(), kept.join(",")));
            }
        } else if STORED_HEADERS.contains(&n) {
            headers.push((n.to_string(), v.to_string()));
        }
    }
    if meta_bytes > MAX_USER_META {
        return Err(S3Error::new(StatusCode::BAD_REQUEST, "MetadataTooLarge", "Your metadata headers exceed the maximum allowed metadata size."));
    }
    let content_type = header_str(h, "content-type").unwrap_or("").to_string();
    if content_type.len() > 1024 || headers.iter().any(|(_, v)| v.len() > 8192) {
        return Err(S3Error::invalid_argument("A header value is too long."));
    }
    Ok((content_type, headers))
}

/// Receives an upload body into a new [`Upload`], checking every digest the client sent: the signed SHA-256,
/// chunk signatures, Content-MD5 and any `x-amz-checksum-*`. With `require`, that algorithm's checksum is
/// computed even if the client sent none. Returns the upload and the verified checksum, if any.
async fn receive(
    app: &App,
    h: &HeaderMap,
    body: &mut Incoming,
    auth: &auth::Auth,
    wire_len: Option<u64>,
    size: u64,
    require: Option<Algorithm>,
) -> Result<(crate::store::Upload, Option<(Algorithm, Vec<u8>)>), S3Error> {
    let trailer = header_str(h, "x-amz-trailer");
    if trailer.is_some() && !matches!(auth.payload, Payload::Chunked { trailer: true, .. }) {
        return Err(S3Error::invalid_request("x-amz-trailer requires a streaming trailer payload."));
    }
    let mut checksum = requested_checksum(h, trailer)?;
    if let Some(r) = require {
        match &checksum {
            Some((a, _)) if *a != r => {
                return Err(S3Error::invalid_request(format!("This upload uses {} checksums; parts must use the same algorithm.", r.header())));
            }
            Some(_) => {}
            None => checksum = Some((r, None)),
        }
    }
    let computed_only = require.is_some() && checksum.as_ref().is_some_and(|(_, v)| v.is_none()) && trailer.is_none();
    let md5_expected = content_md5(h)?;

    // Room is held before the body is read, so a full node refuses without taking the upload.
    let mut upload = app.store.begin_upload(size).await?;
    let mut sha = matches!(auth.payload, Payload::Sha256(_)).then(Sha256::new);
    let mut sum = checksum.as_ref().map(|(a, _)| Hasher::new(*a));
    let mut decoder = match auth.payload {
        Payload::Chunked { signed, trailer } => Some(ChunkDecoder::new(if signed { auth.chunks.clone() } else { None }, trailer, size)),
        _ => None,
    };
    let mut wire = 0u64;
    let mut out = Vec::new();
    while let Some(data) = next_chunk(body).await? {
        wire += data.len() as u64;
        if wire_len.is_some_and(|w| wire > w) {
            return Err(S3Error::incomplete_body());
        }
        match decoder.as_mut() {
            Some(d) => d.feed(data, &mut out)?,
            None => out.push(data),
        }
        for part in out.drain(..) {
            if upload.written() + part.len() as u64 > size {
                return Err(S3Error::incomplete_body());
            }
            if let Some(s) = sha.as_mut() {
                s.update(&part);
            }
            if let Some(s) = sum.as_mut() {
                s.update(&part);
            }
            upload.write(&part).await?;
        }
    }
    if wire_len.is_some_and(|w| wire != w) || upload.written() != size {
        return Err(S3Error::incomplete_body());
    }
    if let Some(d) = &decoder {
        d.finish()?;
    }
    if let (Payload::Sha256(expected), Some(s)) = (&auth.payload, sha)
        && s.finalize().as_slice() != expected
    {
        return Err(S3Error::new(
            StatusCode::BAD_REQUEST,
            "XAmzContentSHA256Mismatch",
            "The provided 'x-amz-content-sha256' header does not match what was computed.",
        ));
    }
    let mut verified = None;
    if let (Some((alg, expected)), Some(s)) = (checksum, sum) {
        let got = s.finish();
        if !computed_only {
            let expected = match expected {
                Some(e) => e,
                None => {
                    let t = decoder.as_ref().and_then(|d| d.trailers.iter().find(|(n, _)| n == alg.header())).map(|(_, v)| v.as_str());
                    t.and_then(|v| alg.decode(v)).ok_or_else(|| S3Error::invalid_request("The checksum trailer is missing or invalid."))?
                }
            };
            if got != expected {
                return Err(S3Error::bad_digest(format!("The {} you specified did not match the calculated checksum.", alg.header())));
            }
        }
        verified = Some((alg, got));
    }
    if let Some(expected) = md5_expected
        && upload.md5() != expected
    {
        return Err(S3Error::bad_digest("The Content-MD5 you specified did not match what we received."));
    }
    Ok((upload, verified))
}

async fn put_object(app: &App, bucket: &str, key: &str, req: Request<Incoming>, auth: auth::Auth) -> Result<Resp, S3Error> {
    let (parts, mut body) = req.into_parts();
    let h = &parts.headers;
    let (wire_len, size) = body_size(h, &auth, app.config.max_object_size)?;
    match header_str(h, "if-none-match") {
        None | Some("*") => {}
        Some(_) => return Err(S3Error::not_implemented()),
    }
    if h.contains_key("if-match") {
        return Err(S3Error::not_implemented());
    }
    let if_none_match = header_str(h, "if-none-match") == Some("*");
    let (content_type, headers) = stored_headers(h)?;
    let (upload, sum) = receive(app, h, &mut body, &auth, wire_len, size, None).await?;
    let new = NewObject { content_type, checksum_algorithm: sum.as_ref().map(|(a, _)| *a), headers };
    let meta = app.store.commit(upload, bucket, key, new, sum.map(|(_, v)| v), if_none_match).await?;
    let mut r = empty(StatusCode::OK);
    r.headers_mut().insert(header::ETAG, HeaderValue::from_str(&meta.etag()).expect("etags are hex"));
    r.headers_mut().insert("x-tinys3-mtime", HeaderValue::from(meta.mtime));
    if let Some((a, v)) = meta.checksum_value() {
        set(r.headers_mut(), a.header(), &v)?;
    }
    add_usage(app, &mut r);
    Ok(r)
}

/// Where a CopyObject reads from, and whether it replaces the metadata.
pub(crate) struct CopySource {
    pub bucket: String,
    pub key: String,
    pub replace: bool,
}

/// Reads `x-amz-copy-source` (`bucket/key`, URL-encoded, optionally with a leading `/` and `?versionId=null`)
/// and `x-amz-metadata-directive`, and refuses the copy options this server doesn't support.
pub(crate) fn copy_source(h: &HeaderMap) -> Result<CopySource, S3Error> {
    let raw = header_str(h, "x-amz-copy-source")
        .ok_or_else(|| S3Error::invalid_argument("Copy Source must mention the source bucket and key: sourcebucket/sourcekey."))?;
    let (path, version) = raw.split_once('?').unwrap_or((raw, ""));
    match version {
        "" | "versionId=null" => {}
        v if v.starts_with("versionId=") => return Err(S3Error::not_implemented()),
        _ => return Err(S3Error::invalid_argument("Copy Source must mention the source bucket and key: sourcebucket/sourcekey.")),
    }
    let path = path.strip_prefix('/').unwrap_or(path);
    let bad = || S3Error::invalid_argument("Copy Source must mention the source bucket and key: sourcebucket/sourcekey.");
    let (b, k) = path.split_once('/').ok_or_else(bad)?;
    let (bucket, key) = (uri_decode(b).ok_or_else(bad)?, uri_decode(k).ok_or_else(bad)?);
    if bucket.is_empty() || !valid_key(&key) {
        return Err(bad());
    }
    let replace = match header_str(h, "x-amz-metadata-directive") {
        None => false,
        Some(v) if v.eq_ignore_ascii_case("COPY") => false,
        Some(v) if v.eq_ignore_ascii_case("REPLACE") => true,
        Some(_) => return Err(S3Error::invalid_argument("Unknown metadata directive.")),
    };
    // Tags aren't stored, and date preconditions aren't supported: refuse rather than ignore them.
    let tagging = header_str(h, "x-amz-tagging-directive").is_some_and(|v| v.eq_ignore_ascii_case("REPLACE")) || h.contains_key("x-amz-tagging");
    if tagging || h.contains_key("x-amz-copy-source-if-modified-since") || h.contains_key("x-amz-copy-source-if-unmodified-since") {
        return Err(S3Error::not_implemented());
    }
    Ok(CopySource { bucket, key, replace })
}

/// `x-amz-copy-source-if-match` and `-if-none-match` against the source's ETag. Both fail with 412.
pub(crate) fn copy_preconditions(h: &HeaderMap, etag: &str) -> Result<(), S3Error> {
    let bare = etag.trim_matches('"');
    let matches = |list: &str| list.split(',').map(|t| t.trim().trim_matches('"')).any(|t| t == "*" || t == bare);
    let failed =
        header_str(h, "x-amz-copy-source-if-match").is_some_and(|l| !matches(l)) || header_str(h, "x-amz-copy-source-if-none-match").is_some_and(matches);
    if failed {
        return Err(S3Error::new(StatusCode::PRECONDITION_FAILED, "PreconditionFailed", "At least one of the preconditions you specified did not hold."));
    }
    Ok(())
}

/// The answer to a CopyObject.
pub(crate) fn copy_result(etag: &str, mtime: i64, checksum: Option<(Algorithm, String)>) -> Resp {
    let mut x = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<CopyObjectResult xmlns=\"{XMLNS}\"><ETag>{}</ETag><LastModified>{}</LastModified>",
        xml_escape(etag),
        iso8601(mtime)
    );
    if let Some((a, v)) = checksum {
        let tag = checksum_tag(a);
        let _ = write!(x, "<ChecksumType>FULL_OBJECT</ChecksumType><{tag}>{}</{tag}>", xml_escape(&v));
    }
    x.push_str("</CopyObjectResult>");
    xml_response(x)
}

/// CopyObject within this node: the source's bytes are read and written to a new object file, checked against the
/// source's checksum on the way, and committed like any upload.
async fn copy_object(app: &App, bucket: &str, key: &str, req: Request<Incoming>) -> Result<Resp, S3Error> {
    let (parts, mut body) = req.into_parts();
    let h = &parts.headers;
    if declared_length(h, "content-length")?.is_some_and(|l| l > 0) || next_chunk(&mut body).await?.is_some() {
        return Err(S3Error::invalid_request("A copy request has no body."));
    }
    let src = copy_source(h)?;
    let (meta, file) = app.store.open_object(&src.bucket, &src.key).await?.ok_or_else(S3Error::no_key)?;
    copy_preconditions(h, &meta.etag())?;
    if meta.size > app.config.max_object_size {
        return Err(S3Error::new(StatusCode::BAD_REQUEST, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed size."));
    }
    let (content_type, headers) = if src.replace { stored_headers(h)? } else { (meta.content_type.clone(), meta.headers.clone()) };
    // A full-object checksum is recomputed and must match, which also catches a damaged source file. A
    // multipart (composite) checksum can't carry over to a single object, so the same algorithm is computed fresh.
    let algorithm = meta.checksum.as_ref().map(|(a, _)| *a);
    let expected = meta.checksum.as_ref().filter(|_| !meta.composite).map(|(_, v)| v.clone());
    let (upload, sum) = copy_bytes(app, file, 0, meta.size, algorithm).await?;
    if let (Some(e), Some(s)) = (&expected, &sum)
        && e != s
    {
        return Err(internal("copying an object", format!("the source {}/{} doesn't match its stored checksum", src.bucket, src.key)));
    }
    let new = NewObject { content_type, checksum_algorithm: algorithm, headers };
    let copied = app.store.commit(upload, bucket, key, new, sum, false).await?;
    let mut r = copy_result(&copied.etag(), copied.mtime, copied.checksum_value());
    add_usage(app, &mut r);
    Ok(r)
}

/// Reads `len` bytes of an object file from `start` into a new upload, computing `algorithm`'s checksum.
async fn copy_bytes(
    app: &App,
    file: std::fs::File,
    start: u64,
    len: u64,
    algorithm: Option<Algorithm>,
) -> Result<(crate::store::Upload, Option<Vec<u8>>), S3Error> {
    let mut hasher = algorithm.map(Hasher::new);
    let mut upload = app.store.begin_upload(len).await?;
    let file = Arc::new(file);
    let mut done = 0u64;
    while done < len {
        let n = (len - done).min(crate::body::READ_SIZE as u64) as usize;
        let (f, at) = (file.clone(), start + done);
        let chunk = tokio::task::spawn_blocking(move || crate::body::read_exact_at(&f, at, n))
            .await
            .map_err(|e| internal("copy task", e))?
            .map_err(io_err("reading the copy source"))?;
        if let Some(s) = hasher.as_mut() {
            s.update(&chunk);
        }
        upload.write(&chunk).await?;
        done += n as u64;
    }
    Ok((upload, hasher.map(Hasher::finish)))
}

/// `x-amz-copy-source-range: bytes=first-last` within an object of `size` bytes, as (start, length).
pub(crate) fn copy_range(h: &HeaderMap, size: u64) -> Result<(u64, u64), S3Error> {
    let Some(v) = header_str(h, "x-amz-copy-source-range") else { return Ok((0, size)) };
    let bad = || {
        S3Error::invalid_argument(
            "The x-amz-copy-source-range value must be of the form bytes=first-last where first and last are the zero-based offsets of the first and last bytes to copy",
        )
    };
    let (a, b) = v.strip_prefix("bytes=").and_then(|r| r.split_once('-')).ok_or_else(bad)?;
    let (a, b): (u64, u64) = (a.parse().map_err(|_| bad())?, b.parse().map_err(|_| bad())?);
    if a > b {
        return Err(bad());
    }
    if b >= size {
        return Err(S3Error::new(StatusCode::RANGE_NOT_SATISFIABLE, "InvalidRange", "The requested range is not satisfiable"));
    }
    Ok((a, b - a + 1))
}

/// The answer to an UploadPartCopy.
pub(crate) fn copy_part_result(etag: &str, mtime: i64, checksum: Option<(Algorithm, String)>) -> Resp {
    let mut x = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<CopyPartResult xmlns=\"{XMLNS}\"><ETag>{}</ETag><LastModified>{}</LastModified>",
        xml_escape(etag),
        iso8601(mtime)
    );
    if let Some((a, v)) = checksum {
        let tag = checksum_tag(a);
        let _ = write!(x, "<{tag}>{}</{tag}>", xml_escape(&v));
    }
    x.push_str("</CopyPartResult>");
    xml_response(x)
}

/// UploadPartCopy within this node: a range of an object becomes a part of an unfinished upload.
async fn upload_part_copy(app: &App, bucket: &str, key: &str, q: &Query, req: Request<Incoming>) -> Result<Resp, S3Error> {
    let number = part_number(q)?;
    let id = q.get("uploadId").ok_or_else(|| S3Error::invalid_argument("This request needs an uploadId."))?;
    let (id, info) = find_upload(app, bucket, key, id).await?;
    let (parts, mut body) = req.into_parts();
    let h = &parts.headers;
    if declared_length(h, "content-length")?.is_some_and(|l| l > 0) || next_chunk(&mut body).await?.is_some() {
        return Err(S3Error::invalid_request("A copy request has no body."));
    }
    let src = copy_source(h)?;
    let (meta, file) = app.store.open_object(&src.bucket, &src.key).await?.ok_or_else(S3Error::no_key)?;
    copy_preconditions(h, &meta.etag())?;
    let (start, len) = copy_range(h, meta.size)?;
    if len > app.config.max_object_size.min(MAX_PART_SIZE) {
        return Err(S3Error::new(StatusCode::BAD_REQUEST, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed size."));
    }
    let (upload, sum) = copy_bytes(app, file, start, len, info.new.checksum_algorithm).await?;
    let part = app.store.commit_part(upload, id, number, info.new.checksum_algorithm.zip(sum)).await?;
    let mut r = copy_part_result(&part.etag(), part.mtime, part.checksum.as_ref().map(|(a, v)| (*a, checksum::encode(v))));
    add_usage(app, &mut r);
    Ok(r)
}

/// Reads a small XML request body (DeleteObjects, CompleteMultipartUpload) and checks its digests. With
/// `body_checksum`, an `x-amz-checksum-*` header is a checksum of this body; otherwise it means something else.
async fn read_xml_body(h: &HeaderMap, body: &mut Incoming, auth: &auth::Auth, body_checksum: bool) -> Result<BytesMut, S3Error> {
    if matches!(auth.payload, Payload::Chunked { .. }) {
        return Err(S3Error::not_implemented());
    }
    let len = declared_length(h, "content-length")?;
    if len.is_some_and(|l| l as usize > MAX_XML_BODY) {
        return Err(S3Error::new(StatusCode::BAD_REQUEST, "MalformedXML", "The XML you provided was too large."));
    }
    let mut buf = BytesMut::with_capacity(len.unwrap_or(4096).min(MAX_XML_BODY as u64) as usize);
    while let Some(d) = next_chunk(body).await? {
        if buf.len() + d.len() > len.map_or(MAX_XML_BODY, |l| l as usize) {
            return Err(match len {
                Some(_) => S3Error::incomplete_body(),
                None => S3Error::new(StatusCode::BAD_REQUEST, "MalformedXML", "The XML you provided was too large."),
            });
        }
        buf.extend_from_slice(&d);
    }
    if len.is_some_and(|l| buf.len() as u64 != l) {
        return Err(S3Error::incomplete_body());
    }
    if let Payload::Sha256(expected) = &auth.payload
        && sha2::Sha256::digest(&buf).as_slice() != expected
    {
        return Err(S3Error::new(
            StatusCode::BAD_REQUEST,
            "XAmzContentSHA256Mismatch",
            "The provided 'x-amz-content-sha256' header does not match what was computed.",
        ));
    }
    if let Some(expected) = content_md5(h)?
        && <[u8; 16]>::from(Md5::digest(&buf)) != expected
    {
        return Err(S3Error::bad_digest("The Content-MD5 you specified did not match what we received."));
    }
    if body_checksum && let Some((a, Some(expected))) = requested_checksum(h, None)? {
        let mut s = Hasher::new(a);
        s.update(&buf);
        if s.finish() != expected {
            return Err(S3Error::bad_digest(format!("The {} you specified did not match the calculated checksum.", a.header())));
        }
    }
    Ok(buf)
}

async fn delete_objects(app: &App, bucket: &str, req: Request<Incoming>, auth: &auth::Auth) -> Result<Resp, S3Error> {
    let (parts, mut body) = req.into_parts();
    if !parts.headers.contains_key(header::CONTENT_LENGTH) {
        return Err(S3Error::new(StatusCode::LENGTH_REQUIRED, "MissingContentLength", "You must provide the Content-Length HTTP header."));
    }
    let buf = read_xml_body(&parts.headers, &mut body, auth, true).await?;
    let (keys, quiet) = parse_delete(&buf)?;
    let (valid, invalid): (Vec<String>, Vec<String>) = keys.into_iter().partition(|k| valid_key(k));
    app.store.delete(bucket, valid.clone(), None).await?;
    let mut x = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<DeleteResult xmlns=\"{XMLNS}\">");
    if !quiet {
        for k in &valid {
            let _ = write!(x, "<Deleted><Key>{}</Key></Deleted>", xml_escape(k));
        }
    }
    for k in &invalid {
        let _ = write!(x, "<Error><Key>{}</Key><Code>InvalidArgument</Code><Message>Invalid key.</Message></Error>", xml_escape(k));
    }
    x.push_str("</DeleteResult>");
    Ok(xml_response(x))
}

// ---- Multipart uploads ----

/// Looks up an upload by the id a client sent, checking it belongs to this bucket and key.
async fn find_upload(app: &App, bucket: &str, key: &str, id: &str) -> Result<([u8; 16], UploadInfo), S3Error> {
    let id = multipart::parse_id(app.config.node_id.as_deref(), id)?;
    match app.store.upload_info(id).await? {
        Some(info) if info.bucket == bucket && info.key == key => Ok((id, info)),
        _ => Err(multipart::no_upload()),
    }
}

fn checksum_type_name(full: bool) -> &'static str {
    if full { "FULL_OBJECT" } else { "COMPOSITE" }
}

async fn create_upload(app: &App, bucket: &str, key: &str, h: &HeaderMap) -> Result<Resp, S3Error> {
    let (content_type, headers) = stored_headers(h)?;
    let algorithm = match header_str(h, "x-amz-checksum-algorithm") {
        Some(n) => Some(Algorithm::from_name(n).ok_or_else(|| S3Error::invalid_request("Checksum algorithm provided is unsupported."))?),
        None => None,
    };
    let full_object = match (header_str(h, "x-amz-checksum-type").map(str::to_ascii_uppercase).as_deref(), algorithm) {
        (None, Some(Algorithm::Crc64Nvme)) => true,
        (None, _) => false,
        (Some(_), None) => return Err(S3Error::invalid_request("x-amz-checksum-type needs x-amz-checksum-algorithm.")),
        (Some("COMPOSITE"), Some(Algorithm::Crc64Nvme)) => return Err(S3Error::invalid_request("CRC64NVME supports only the FULL_OBJECT checksum type.")),
        (Some("COMPOSITE"), Some(_)) => false,
        (Some("FULL_OBJECT"), Some(Algorithm::Sha1 | Algorithm::Sha256)) => {
            return Err(S3Error::invalid_request("SHA checksums support only the COMPOSITE checksum type."));
        }
        (Some("FULL_OBJECT"), Some(_)) => true,
        (Some(_), Some(_)) => return Err(S3Error::invalid_request("x-amz-checksum-type must be COMPOSITE or FULL_OBJECT.")),
    };
    let info = UploadInfo {
        bucket: bucket.to_string(),
        key: key.to_string(),
        created: now_ms(),
        new: NewObject { content_type, checksum_algorithm: algorithm, headers },
        full_object,
    };
    let id = app.store.create_upload(info).await?;
    let id = multipart::format_id(app.config.node_id.as_deref(), &id);
    let mut r = xml_response(format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<InitiateMultipartUploadResult xmlns=\"{XMLNS}\"><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId></InitiateMultipartUploadResult>",
        xml_escape(bucket),
        xml_escape(key),
        id
    ));
    if let Some(a) = algorithm {
        set(r.headers_mut(), "x-amz-checksum-algorithm", &a.header()["x-amz-checksum-".len()..].to_ascii_uppercase())?;
        r.headers_mut().insert("x-amz-checksum-type", HeaderValue::from_static(checksum_type_name(full_object)));
    }
    Ok(r)
}

pub(crate) fn part_number(q: &Query) -> Result<u16, S3Error> {
    q.get("partNumber")
        .and_then(|n| n.parse::<u16>().ok())
        .filter(|n| (1..=multipart::MAX_PARTS).contains(n))
        .ok_or_else(|| S3Error::invalid_argument("Part number must be an integer between 1 and 10000, inclusive."))
}

async fn upload_part(app: &App, bucket: &str, key: &str, q: &Query, req: Request<Incoming>, auth: auth::Auth) -> Result<Resp, S3Error> {
    let number = part_number(q)?;
    let id = q.get("uploadId").ok_or_else(|| S3Error::invalid_argument("This request needs an uploadId."))?;
    let (id, info) = find_upload(app, bucket, key, id).await?;
    let (parts, mut body) = req.into_parts();
    let (wire_len, size) = body_size(&parts.headers, &auth, app.config.max_object_size.min(MAX_PART_SIZE))?;
    let (upload, sum) = receive(app, &parts.headers, &mut body, &auth, wire_len, size, info.new.checksum_algorithm).await?;
    // Without an upload-wide algorithm, a part's own checksum is checked above but not kept.
    let sum = sum.filter(|_| info.new.checksum_algorithm.is_some());
    let part = app.store.commit_part(upload, id, number, sum).await?;
    let mut r = empty(StatusCode::OK);
    r.headers_mut().insert(header::ETAG, HeaderValue::from_str(&part.etag()).expect("etags are hex"));
    if let Some((a, v)) = &part.checksum {
        set(r.headers_mut(), a.header(), &checksum::encode(v))?;
    }
    add_usage(app, &mut r);
    Ok(r)
}

async fn complete_upload(app: &App, bucket: &str, key: &str, q: &Query, req: Request<Incoming>, auth: &auth::Auth) -> Result<Resp, S3Error> {
    let id = q.get("uploadId").unwrap_or("");
    let (id, info) = find_upload(app, bucket, key, id).await?;
    let (parts, mut body) = req.into_parts();
    let h = &parts.headers;
    if h.contains_key("if-match") || h.contains_key("if-none-match") {
        return Err(S3Error::not_implemented());
    }
    let buf = read_xml_body(h, &mut body, auth, false).await?;
    let wanted = parse_complete(&buf)?;
    // A checksum header here is of the whole object (or, with -N, of its parts' checksums).
    let mut expected = None;
    for a in Algorithm::ALL {
        if let Some(v) = header_str(h, a.header()) {
            if expected.is_some() || info.new.checksum_algorithm != Some(a) {
                return Err(S3Error::invalid_request(format!("The upload was created without a {} checksum.", a.header())));
            }
            expected = Some((a, v.to_string()));
        }
    }
    let meta = app.store.complete_upload(id, &info, wanted, expected, app.config.max_object_size).await?;
    let mut x = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<CompleteMultipartUploadResult xmlns=\"{XMLNS}\"><Location>/{}/{}</Location><Bucket>{}</Bucket><Key>{}</Key><ETag>{}</ETag>",
        uri_encode(bucket, false),
        uri_encode(key, true),
        xml_escape(bucket),
        xml_escape(key),
        xml_escape(&meta.etag())
    );
    let checksum = meta.checksum_value();
    if let Some((a, v)) = &checksum {
        let tag = checksum_tag(*a);
        let _ = write!(x, "<{tag}>{}</{tag}><ChecksumType>{}</ChecksumType>", xml_escape(v), checksum_type_name(!meta.composite));
    }
    x.push_str("</CompleteMultipartUploadResult>");
    let mut r = xml_response(x);
    r.headers_mut().insert(header::ETAG, HeaderValue::from_str(&meta.etag()).expect("etags are hex"));
    if let Some((a, v)) = &checksum {
        set(r.headers_mut(), a.header(), v)?;
        r.headers_mut().insert("x-amz-checksum-type", HeaderValue::from_static(checksum_type_name(!meta.composite)));
    }
    add_usage(app, &mut r);
    Ok(r)
}

/// The XML element S3 uses for a checksum, such as `ChecksumCRC32`.
fn checksum_tag(a: Algorithm) -> &'static str {
    match a {
        Algorithm::Crc32 => "ChecksumCRC32",
        Algorithm::Crc32c => "ChecksumCRC32C",
        Algorithm::Crc64Nvme => "ChecksumCRC64NVME",
        Algorithm::Sha1 => "ChecksumSHA1",
        Algorithm::Sha256 => "ChecksumSHA256",
    }
}

fn max_param(q: &Query, name: &str) -> Result<usize, S3Error> {
    match q.get(name) {
        Some(m) => {
            Ok(m.parse::<i64>().ok().filter(|m| *m >= 0).ok_or_else(|| S3Error::invalid_argument(format!("{name} must be a non-negative integer.")))?.min(1000)
                as usize)
        }
        None => Ok(1000),
    }
}

fn algorithm_name(a: Algorithm) -> String {
    a.header()["x-amz-checksum-".len()..].to_ascii_uppercase()
}

async fn list_parts(app: &App, bucket: &str, key: &str, q: &Query) -> Result<Resp, S3Error> {
    let raw_id = q.get("uploadId").unwrap_or("");
    let (id, info) = find_upload(app, bucket, key, raw_id).await?;
    let max = max_param(q, "max-parts")?;
    let marker: u16 = match q.get("part-number-marker") {
        Some(m) => m.parse().map_err(|_| S3Error::invalid_argument("part-number-marker must be an integer."))?,
        None => 0,
    };
    let all = app.store.parts_of(id).await?;
    let mut shown: Vec<&(u16, multipart::PartInfo)> = all.iter().filter(|(n, _)| *n > marker).collect();
    let truncated = shown.len() > max;
    shown.truncate(max);
    let mut x = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListPartsResult xmlns=\"{XMLNS}\"><Bucket>{}</Bucket><Key>{}</Key><UploadId>{}</UploadId><PartNumberMarker>{marker}</PartNumberMarker>",
        xml_escape(bucket),
        xml_escape(key),
        xml_escape(raw_id)
    );
    if let Some((n, _)) = shown.last() {
        let _ = write!(x, "<NextPartNumberMarker>{n}</NextPartNumberMarker>");
    }
    let _ = write!(x, "<MaxParts>{max}</MaxParts><IsTruncated>{truncated}</IsTruncated><StorageClass>STANDARD</StorageClass>");
    if let Some(a) = info.new.checksum_algorithm {
        let _ = write!(x, "<ChecksumAlgorithm>{}</ChecksumAlgorithm><ChecksumType>{}</ChecksumType>", algorithm_name(a), checksum_type_name(info.full_object));
    }
    x.push_str("<Initiator><ID>tinys3</ID><DisplayName>tinys3</DisplayName></Initiator><Owner><ID>tinys3</ID><DisplayName>tinys3</DisplayName></Owner>");
    for (n, p) in shown {
        let _ = write!(
            x,
            "<Part><PartNumber>{n}</PartNumber><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size>",
            iso8601(p.mtime),
            xml_escape(&p.etag()),
            p.size
        );
        if let Some((a, v)) = &p.checksum {
            let tag = checksum_tag(*a);
            let _ = write!(x, "<{tag}>{}</{tag}>", checksum::encode(v));
        }
        x.push_str("</Part>");
    }
    x.push_str("</ListPartsResult>");
    Ok(xml_response(x))
}

/// A ListMultipartUploads request's parameters, checked.
pub(crate) struct UploadsParams<'a> {
    pub prefix: &'a str,
    pub delimiter: &'a str,
    pub key_marker: &'a str,
    pub id_marker: &'a str,
    pub max: usize,
    pub url: bool,
}

pub(crate) fn uploads_params(q: &Query) -> Result<UploadsParams<'_>, S3Error> {
    let prefix = q.get("prefix").unwrap_or("");
    let delimiter = q.get("delimiter").unwrap_or("");
    let key_marker = q.get("key-marker").unwrap_or("");
    let id_marker = q.get("upload-id-marker").filter(|_| !key_marker.is_empty()).unwrap_or("");
    let max = max_param(q, "max-uploads")?;
    let url = encoding_type(q)?;
    if prefix.len() > MAX_KEY_BYTES || delimiter.len() > MAX_KEY_BYTES {
        return Err(S3Error::invalid_argument("prefix and delimiter are limited to 1024 bytes."));
    }
    Ok(UploadsParams { prefix, delimiter, key_marker, id_marker, max, url })
}

/// One unfinished upload in a listing.
pub(crate) struct UploadRow<'a> {
    pub key: &'a str,
    pub id: &'a str,
    pub initiated: i64,
    /// The checksum algorithm's name and the checksum type, if the upload has one.
    pub checksum: Option<(String, String)>,
}

/// Writes a ListMultipartUploads result. `next` is the key and upload id to continue after, when truncated.
pub(crate) fn uploads_xml(bucket: &str, p: &UploadsParams, uploads: &[UploadRow], prefixes: &[&str], truncated: bool, next: Option<(&str, &str)>) -> Resp {
    let enc = |s: &str| if p.url { uri_encode(s, true) } else { xml_escape(s) };
    let mut x = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListMultipartUploadsResult xmlns=\"{XMLNS}\"><Bucket>{}</Bucket><KeyMarker>{}</KeyMarker><UploadIdMarker>{}</UploadIdMarker>",
        xml_escape(bucket),
        enc(p.key_marker),
        xml_escape(p.id_marker)
    );
    if truncated && let Some((k, i)) = next {
        let _ = write!(x, "<NextKeyMarker>{}</NextKeyMarker><NextUploadIdMarker>{}</NextUploadIdMarker>", enc(k), xml_escape(i));
    }
    let _ = write!(x, "<Prefix>{}</Prefix>", enc(p.prefix));
    if !p.delimiter.is_empty() {
        let _ = write!(x, "<Delimiter>{}</Delimiter>", enc(p.delimiter));
    }
    if p.url {
        x.push_str("<EncodingType>url</EncodingType>");
    }
    let _ = write!(x, "<MaxUploads>{}</MaxUploads><IsTruncated>{truncated}</IsTruncated>", p.max);
    for u in uploads {
        let _ = write!(
            x,
            "<Upload><Key>{}</Key><UploadId>{}</UploadId><Initiator><ID>tinys3</ID><DisplayName>tinys3</DisplayName></Initiator><Owner><ID>tinys3</ID><DisplayName>tinys3</DisplayName></Owner><StorageClass>STANDARD</StorageClass><Initiated>{}</Initiated>",
            enc(u.key),
            xml_escape(u.id),
            iso8601(u.initiated)
        );
        if let Some((alg, kind)) = &u.checksum {
            let _ = write!(x, "<ChecksumAlgorithm>{}</ChecksumAlgorithm><ChecksumType>{}</ChecksumType>", xml_escape(alg), xml_escape(kind));
        }
        x.push_str("</Upload>");
    }
    for p in prefixes {
        let _ = write!(x, "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>", enc(p));
    }
    x.push_str("</ListMultipartUploadsResult>");
    xml_response(x)
}

pub(crate) async fn list_uploads(app: &App, bucket: &str, q: &Query) -> Result<Resp, S3Error> {
    let p = uploads_params(q)?;
    let (prefix, delimiter, key_marker, id_marker, max) = (p.prefix, p.delimiter, p.key_marker, p.id_marker, p.max);
    let node = app.config.node_id.as_deref();
    let all = app.store.list_uploads(bucket, prefix).await?;
    let (mut uploads, mut prefixes, mut truncated) = (Vec::new(), Vec::<String>::new(), false);
    let mut last: Option<(String, String)> = None;
    for (id, info) in &all {
        let sid = multipart::format_id(node, id);
        let after_marker = match info.key.as_str().cmp(key_marker) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Equal => !id_marker.is_empty() && sid.as_str() > id_marker,
            std::cmp::Ordering::Less => false,
        };
        if !after_marker && !key_marker.is_empty() {
            continue;
        }
        let group = (!delimiter.is_empty())
            .then(|| info.key[prefix.len()..].find(delimiter))
            .flatten()
            .map(|p| info.key[..prefix.len() + p + delimiter.len()].to_string());
        if let Some(g) = &group
            && (prefixes.last() == Some(g) || g.as_str() <= key_marker)
        {
            continue;
        }
        if uploads.len() + prefixes.len() >= max {
            truncated = true;
            break;
        }
        match group {
            Some(g) => {
                last = Some((g.clone(), String::new()));
                prefixes.push(g);
            }
            None => {
                last = Some((info.key.clone(), sid.clone()));
                uploads.push((sid, info));
            }
        }
    }
    let rows: Vec<UploadRow> = uploads
        .iter()
        .map(|(sid, info)| UploadRow {
            key: &info.key,
            id: sid,
            initiated: info.created,
            checksum: info.new.checksum_algorithm.map(|a| (algorithm_name(a), checksum_type_name(info.full_object).to_string())),
        })
        .collect();
    let prefixes: Vec<&str> = prefixes.iter().map(String::as_str).collect();
    Ok(uploads_xml(bucket, &p, &rows, &prefixes, truncated, last.as_ref().map(|(k, i)| (k.as_str(), i.as_str()))))
}

#[cfg(test)]
pub fn parse_delete_for_tests(body: &[u8]) -> Result<(Vec<String>, bool), S3Error> {
    parse_delete(body)
}

#[cfg(test)]
pub fn parse_complete_for_tests(body: &[u8]) -> bool {
    parse_complete(body).is_ok()
}

pub(crate) fn malformed() -> S3Error {
    S3Error::new(StatusCode::BAD_REQUEST, "MalformedXML", "The XML you provided was not well-formed or did not validate against our published schema.")
}

/// Walks a small XML document, calling `on_end` with the element path and text at each closing tag. quick-xml
/// never expands DTD entities, and a DOCTYPE is refused outright, so entity bombs and external entities can't apply.
pub(crate) fn walk_xml(body: &[u8], max_depth: usize, mut on_end: impl FnMut(&[&[u8]], &mut String) -> Result<(), S3Error>) -> Result<(), S3Error> {
    use quick_xml::Reader;
    use quick_xml::events::Event;
    let mut r = Reader::from_reader(body);
    r.config_mut().trim_text(false);
    let mut path: Vec<Vec<u8>> = Vec::new();
    let mut text = String::new();
    let mut buf = Vec::new();
    loop {
        match r.read_event_into(&mut buf).map_err(|_| malformed())? {
            Event::Start(e) => {
                if path.len() >= max_depth {
                    return Err(malformed());
                }
                path.push(e.local_name().as_ref().as_bytes().to_vec());
                text.clear();
            }
            Event::Text(t) => text.push_str(&t.xml10_content()),
            Event::GeneralRef(g) => {
                let name: &str = &g;
                let ch = match g.resolve_char_ref().map_err(|_| malformed())? {
                    Some(c) => c,
                    None => match name {
                        "amp" => '&',
                        "lt" => '<',
                        "gt" => '>',
                        "quot" => '"',
                        "apos" => '\'',
                        _ => return Err(malformed()),
                    },
                };
                text.push(ch);
            }
            Event::CData(c) => text.push_str(&c.xml10_content()),
            Event::End(_) => {
                let p: Vec<&[u8]> = path.iter().map(|v| v.as_slice()).collect();
                on_end(&p, &mut text)?;
                path.pop();
                text.clear();
            }
            Event::DocType(_) => return Err(malformed()),
            Event::Eof if path.is_empty() => return Ok(()),
            Event::Eof => return Err(malformed()),
            _ => {}
        }
        // An element's text is a key, an ETag or a checksum; text, references and CDATA all count.
        if text.len() > MAX_KEY_BYTES * 4 {
            return Err(malformed());
        }
        buf.clear();
    }
}

/// Parses a DeleteObjects body.
pub(crate) fn parse_delete(body: &[u8]) -> Result<(Vec<String>, bool), S3Error> {
    let (mut keys, mut quiet) = (Vec::new(), false);
    walk_xml(body, 5, |p, text| {
        match p {
            [b"Delete", b"Object", b"Key"] => {
                keys.push(std::mem::take(text));
                if keys.len() > MAX_DELETE_KEYS {
                    return Err(malformed());
                }
            }
            [b"Delete", b"Quiet"] => quiet = text.trim() == "true",
            _ => {}
        }
        Ok(())
    })?;
    if keys.is_empty() {
        return Err(malformed());
    }
    Ok((keys, quiet))
}

/// Parses a CompleteMultipartUpload body into the parts it names.
pub(crate) fn parse_complete(body: &[u8]) -> Result<Vec<multipart::WantedPart>, S3Error> {
    let mut parts = Vec::new();
    let mut cur: Option<multipart::WantedPart> = None;
    walk_xml(body, 4, |p, text| {
        match p {
            [b"CompleteMultipartUpload", b"Part", field] => {
                let part = cur.get_or_insert(multipart::WantedPart { number: 0, etag: None, checksum: None });
                match *field {
                    b"PartNumber" => {
                        part.number = text.trim().parse().ok().filter(|n| (1..=multipart::MAX_PARTS).contains(n)).ok_or_else(malformed)?;
                    }
                    b"ETag" => part.etag = Some(text.trim().to_string()),
                    f => {
                        if let Some(a) = Algorithm::ALL.into_iter().find(|a| checksum_tag(*a).as_bytes() == f) {
                            if part.checksum.is_some() {
                                return Err(malformed());
                            }
                            let v = a.decode(text).ok_or_else(|| multipart::invalid_part("A part's checksum is not valid."))?;
                            part.checksum = Some((a, v));
                        }
                    }
                }
            }
            [b"CompleteMultipartUpload", b"Part"] => {
                let part = cur.take().ok_or_else(malformed)?;
                if part.number == 0 || parts.len() >= multipart::MAX_PARTS as usize {
                    return Err(malformed());
                }
                parts.push(part);
            }
            _ => {}
        }
        Ok(())
    })?;
    Ok(parts)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranges() {
        assert_eq!(parse_range("bytes=0-9", 100), Ok(Some((0, 9))));
        assert_eq!(parse_range("bytes=90-200", 100), Ok(Some((90, 99))));
        assert_eq!(parse_range("bytes=-10", 100), Ok(Some((90, 99))));
        assert_eq!(parse_range("bytes=-200", 100), Ok(Some((0, 99))));
        assert_eq!(parse_range("bytes=50-", 100), Ok(Some((50, 99))));
        assert_eq!(parse_range("bytes=100-", 100), Err(()));
        assert_eq!(parse_range("bytes=5-4", 100), Err(()));
        assert_eq!(parse_range("bytes=0-0", 0), Err(()));
        assert_eq!(parse_range("bytes=0-1,4-5", 100), Ok(None));
        assert_eq!(parse_range("items=0-1", 100), Ok(None));
        assert_eq!(parse_range("bytes=x-1", 100), Err(()));
    }

    #[test]
    fn delete_xml() {
        let (k, q) = parse_delete(b"<Delete><Quiet>true</Quiet><Object><Key>a&amp;b</Key></Object><Object><Key>c &#x41;</Key></Object></Delete>").unwrap();
        assert_eq!(k, vec!["a&b", "c A"]);
        assert!(q);
        assert!(parse_delete(b"<!DOCTYPE x [<!ENTITY e \"boom\">]><Delete><Object><Key>&e;</Key></Object></Delete>").is_err());
        assert!(parse_delete(b"<Delete></Delete>").is_err());
        assert!(parse_delete(b"<Delete><Object><Key>a</Key>").is_err());
        assert!(parse_delete(b"not xml").is_err());
        // Element text is capped however it arrives: one run of text, CDATA or references.
        for body in [
            format!("<Delete><Object><Key>{}</Key></Object></Delete>", "a".repeat(5000)),
            format!("<Delete><Object><Key><![CDATA[{}]]></Key></Object></Delete>", "a".repeat(5000)),
            format!("<Delete><Object><Key>{}</Key></Object></Delete>", "&lt;".repeat(5000)),
        ] {
            assert!(parse_delete(body.as_bytes()).is_err());
        }
        assert!(parse_delete(format!("<Delete><Object><Key>{}</Key></Object></Delete>", "a".repeat(1024)).as_bytes()).is_ok());
    }

    /// Paging by key and upload id marker reaches every upload, whatever order the uploads were started in.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn upload_listing_pages_reach_every_upload() {
        let mut r = [0u8; 8];
        crate::util::random(&mut r);
        let dir = std::env::temp_dir().join(format!("tinys3-ul-{}", crate::util::hex(&r)));
        let config = Config::parse(&format!(
            "listen = \"127.0.0.1:1\"\ndata_dir = \"{}\"\ncapacity = \"1GB\"\nnode_id = \"n1\"\nbuckets = [\"bbb\"]\n[[keys]]\naccess_key = \"AKIAIOSFODNN7EXAMPLE\"\nsecret_key = \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"\nread_write = [\"bbb\"]\n",
            dir.display()
        ))
        .unwrap();
        let opts = crate::store::Options { capacity: 1 << 30, min_free: 0, index_cache: 1 << 20, max_uploads: 100, upload_expiry_ms: 86_400_000 };
        let store = Store::open(&dir, opts).unwrap();
        let app = App { config, store: store.clone(), started_ms: 0, stats: Default::default() };
        let mut ids = Vec::new();
        for i in 0..12 {
            let new = NewObject { content_type: String::new(), checksum_algorithm: None, headers: vec![] };
            let info = UploadInfo { bucket: "bbb".into(), key: if i < 10 { "k".into() } else { format!("k{i}") }, created: 1000 - i, new, full_object: false };
            ids.push(multipart::format_id(Some("n1"), &store.create_upload(info).await.unwrap()));
        }
        let mut seen = Vec::new();
        let mut q = "uploads&max-uploads=1".to_string();
        for _ in 0..20 {
            let resp = list_uploads(&app, "bbb", &Query::parse(&q).unwrap()).await.unwrap();
            let Body::Full(Some(xml)) = resp.into_body() else { panic!("no listing") };
            let l = crate::gateway::parse_uploads(&xml).unwrap();
            seen.extend(l.uploads.iter().map(|u| u.id.clone()));
            match l.next {
                Some((k, i)) if l.truncated => q = format!("uploads&max-uploads=1&key-marker={k}&upload-id-marker={i}"),
                _ => break,
            }
        }
        seen.sort();
        ids.sort();
        assert_eq!(seen, ids);
        store.close();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn keys() {
        assert!(valid_key("a/b/c.txt"));
        assert!(!valid_key(""));
        assert!(!valid_key("a\nb"));
        assert!(!valid_key(&"x".repeat(1025)));
    }
}
