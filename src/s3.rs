//! S3 request handling: routing, access checks, and each supported operation.

use crate::auth::{self, Payload};
use crate::body::Body;
use crate::checksum::{self, Algorithm, Hasher};
use crate::chunked::ChunkDecoder;
use crate::config::{Access, Config};
use crate::error::{S3Error, internal};
use crate::store::{Meta, NewObject, Store};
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
const MAX_DELETE_BODY: usize = 2 << 20;
const MAX_DELETE_KEYS: usize = 1000;
const XMLNS: &str = "http://s3.amazonaws.com/doc/2006-03-01/";

/// Headers stored with an object and returned on reads, as S3 does.
const STORED_HEADERS: [&str; 5] = ["cache-control", "content-disposition", "content-encoding", "content-language", "expires"];

/// Subresources and parameters that would change an operation's meaning; any not handled here is refused, never ignored.
const UNSUPPORTED_PARAMS: [&str; 22] = [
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
    "partNumber",
    "policy",
    "replication",
    "restore",
    "retention",
    "select",
    "tagging",
    "uploadId",
    "uploads",
];

pub struct App {
    pub config: Config,
    pub store: Arc<Store>,
    pub started_ms: i64,
}

type Resp = Response<Body>;

struct Ctx<'a> {
    rid: String,
    path: &'a str,
    head: bool,
}

pub async fn handle(app: Arc<App>, req: Request<Incoming>) -> Resp {
    let rid = request_id();
    let method = req.method().clone();
    let raw_path = req.uri().path().to_string();
    let ctx = Ctx { rid: rid.clone(), path: &raw_path, head: method == Method::HEAD };
    let started = std::time::Instant::now();
    let mut resp = match route(&app, req, &ctx).await {
        Ok(r) => r,
        Err(e) => error_response(&e, &ctx),
    };
    let h = resp.headers_mut();
    h.insert("x-amz-request-id", HeaderValue::from_str(&rid).expect("request ids are hex"));
    h.insert(header::SERVER, HeaderValue::from_static("fillstore"));
    if app.config.access_log {
        eprintln!("{} {} {} {} {}ms", rid, method, raw_path, resp.status().as_u16(), started.elapsed().as_millis());
    }
    resp
}

fn error_response(e: &S3Error, ctx: &Ctx) -> Resp {
    if e.status.is_server_error() && e.status != StatusCode::INSUFFICIENT_STORAGE && e.status != StatusCode::NOT_IMPLEMENTED {
        eprintln!("{} {} {}", ctx.rid, e.code, ctx.path);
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

fn xml_response(body: String) -> Resp {
    let mut r = Response::new(Body::full(body));
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static("application/xml"));
    r
}

fn empty(status: StatusCode) -> Resp {
    let mut r = Response::new(Body::Empty);
    *r.status_mut() = status;
    r
}

/// Query parameters, decoded. Repeated names keep the first value.
struct Query(Vec<(String, String)>);

impl Query {
    fn parse(raw: &str) -> Result<Query, S3Error> {
        let mut v = Vec::new();
        for part in raw.split('&').filter(|p| !p.is_empty()) {
            let (k, val) = part.split_once('=').unwrap_or((part, ""));
            let bad = || S3Error::invalid_argument("The query string is not valid.");
            v.push((uri_decode(k).ok_or_else(bad)?, uri_decode(val).ok_or_else(bad)?));
        }
        Ok(Query(v))
    }
    fn get(&self, name: &str) -> Option<&str> {
        self.0.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    fn has(&self, name: &str) -> bool {
        self.0.iter().any(|(k, _)| k == name)
    }
}

fn header_str<'a>(h: &'a HeaderMap, name: &str) -> Option<&'a str> {
    h.get(name).and_then(|v| v.to_str().ok())
}

pub fn valid_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= MAX_KEY_BYTES && !key.chars().any(|c| c.is_control())
}

async fn route(app: &Arc<App>, req: Request<Incoming>, ctx: &Ctx<'_>) -> Result<Resp, S3Error> {
    let raw_query = req.uri().query().unwrap_or("").to_string();
    let auth = auth::verify(&app.config, req.method().as_str(), ctx.path, &raw_query, req.headers(), now_ms())?;
    let query = Query::parse(&raw_query)?;
    if UNSUPPORTED_PARAMS.iter().any(|p| query.has(p)) {
        return Err(S3Error::not_implemented());
    }
    if query.get("versionId").is_some_and(|v| v != "null") {
        return Err(S3Error::not_implemented());
    }
    let key_cfg = &app.config.keys[&auth.access_key];

    let path = ctx.path.strip_prefix('/').ok_or_else(|| S3Error::new(StatusCode::BAD_REQUEST, "InvalidURI", "Couldn't parse the specified URI."))?;
    let (bucket_raw, key_raw) = path.split_once('/').unwrap_or((path, ""));
    let bad_uri = || S3Error::new(StatusCode::BAD_REQUEST, "InvalidURI", "Couldn't parse the specified URI.");
    let bucket = uri_decode(bucket_raw).ok_or_else(bad_uri)?;
    let key = uri_decode(key_raw).ok_or_else(bad_uri)?;
    let method = req.method().clone();

    if bucket.is_empty() {
        return match method {
            Method::GET => Ok(list_buckets(app, key_cfg)),
            _ => Err(S3Error::new(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", "The specified method is not allowed against this resource.")),
        };
    }
    if key.is_empty() && matches!(method, Method::PUT | Method::DELETE) {
        return Err(S3Error::new(StatusCode::FORBIDDEN, "AccessDenied", "Buckets are set in the server's configuration."));
    }
    if !app.config.buckets.contains(&bucket) {
        return Err(S3Error::no_bucket());
    }
    let access = key_cfg.access(&bucket).ok_or_else(S3Error::access_denied)?;
    let need_write = matches!(method, Method::PUT | Method::POST | Method::DELETE);
    if need_write && access != Access::ReadWrite {
        return Err(S3Error::access_denied());
    }
    // Presigned links may read and upload single objects, nothing more.
    if auth.presigned && (key.is_empty() || !matches!(method, Method::GET | Method::HEAD | Method::PUT)) {
        return Err(S3Error::access_denied());
    }

    if key.is_empty() {
        return match method {
            Method::HEAD => Ok(head_bucket(app, access)),
            Method::GET if query.has("location") => {
                Ok(xml_response(format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<LocationConstraint xmlns=\"{XMLNS}\"/>")))
            }
            Method::GET if query.has("versioning") => {
                Ok(xml_response(format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<VersioningConfiguration xmlns=\"{XMLNS}\"/>")))
            }
            Method::GET if query.get("list-type") == Some("2") => list_objects(app, &bucket, &query, true).await,
            Method::GET if query.get("list-type").is_none() => list_objects(app, &bucket, &query, false).await,
            Method::POST if query.has("delete") => delete_objects(app, &bucket, req, &auth).await,
            Method::GET | Method::POST => Err(S3Error::not_implemented()),
            _ => Err(S3Error::new(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", "The specified method is not allowed against this resource.")),
        };
    }
    if !valid_key(&key) {
        return Err(S3Error::new(StatusCode::BAD_REQUEST, "KeyTooLongError", "Keys must be 1 to 1024 bytes of UTF-8 without control characters."));
    }
    match method {
        Method::GET | Method::HEAD => get_object(app, &bucket, &key, req.headers(), &query, method == Method::HEAD).await,
        Method::PUT => {
            if req.headers().contains_key("x-amz-copy-source") {
                return Err(S3Error::not_implemented());
            }
            put_object(app, &bucket, &key, req, auth).await
        }
        Method::DELETE => {
            app.store.delete(&bucket, vec![key]).await?;
            Ok(empty(StatusCode::NO_CONTENT))
        }
        Method::POST => Err(S3Error::not_implemented()),
        _ => Err(S3Error::new(StatusCode::METHOD_NOT_ALLOWED, "MethodNotAllowed", "The specified method is not allowed against this resource.")),
    }
}

fn list_buckets(app: &App, key: &crate::config::Key) -> Resp {
    let mut x = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<ListAllMyBucketsResult xmlns=\"{XMLNS}\"><Owner><ID>fillstore</ID><DisplayName>fillstore</DisplayName></Owner><Buckets>"
    );
    for b in app.config.buckets.iter().filter(|b| key.access(b).is_some()) {
        let _ = write!(x, "<Bucket><Name>{}</Name><CreationDate>{}</CreationDate></Bucket>", xml_escape(b), iso8601(app.started_ms));
    }
    x.push_str("</Buckets></ListAllMyBucketsResult>");
    xml_response(x)
}

fn head_bucket(app: &App, access: Access) -> Resp {
    let mut r = empty(StatusCode::OK);
    r.headers_mut().insert("x-amz-bucket-region", HeaderValue::from_static("us-east-1"));
    // Writers (such as a gateway) see this node's fill level, for placing new objects.
    if access == Access::ReadWrite {
        let u = app.store.usage();
        r.headers_mut().insert("x-fillstore-used", HeaderValue::from(u.used));
        r.headers_mut().insert("x-fillstore-capacity", HeaderValue::from(u.capacity));
    }
    r
}

fn add_usage(app: &App, r: &mut Resp) {
    let u = app.store.usage();
    r.headers_mut().insert("x-fillstore-used", HeaderValue::from(u.used));
    r.headers_mut().insert("x-fillstore-capacity", HeaderValue::from(u.capacity));
}

async fn list_objects(app: &App, bucket: &str, q: &Query, v2: bool) -> Result<Resp, S3Error> {
    let prefix = q.get("prefix").unwrap_or("");
    let delimiter = q.get("delimiter").unwrap_or("");
    let max = match q.get("max-keys") {
        Some(m) => {
            m.parse::<i64>().ok().filter(|m| *m >= 0).ok_or_else(|| S3Error::invalid_argument("max-keys must be a non-negative integer."))?.min(1000) as usize
        }
        None => 1000,
    };
    let url = match q.get("encoding-type") {
        None => false,
        Some("url") => true,
        Some(_) => return Err(S3Error::invalid_argument("Invalid Encoding Method specified in Request")),
    };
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
    let listing = if max == 0 {
        crate::store::Listing { objects: vec![], prefixes: vec![], truncated: false, last: None }
    } else {
        app.store.list(bucket, prefix, delimiter, &after, max).await?
    };
    let enc = |s: &str| if url { uri_encode(s, true) } else { xml_escape(s) };
    let mut x = String::with_capacity(256 + listing.objects.len() * 200);
    let root = "ListBucketResult";
    let _ =
        write!(x, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<{root} xmlns=\"{XMLNS}\"><Name>{}</Name><Prefix>{}</Prefix>", xml_escape(bucket), enc(prefix));
    if v2 {
        let _ = write!(x, "<KeyCount>{}</KeyCount>", listing.objects.len() + listing.prefixes.len());
        if let Some(t) = token {
            let _ = write!(x, "<ContinuationToken>{}</ContinuationToken>", xml_escape(t));
        }
        if let Some(sa) = q.get("start-after") {
            let _ = write!(x, "<StartAfter>{}</StartAfter>", enc(sa));
        }
    } else {
        let _ = write!(x, "<Marker>{}</Marker>", enc(&after));
    }
    let _ = write!(x, "<MaxKeys>{max}</MaxKeys>");
    if !delimiter.is_empty() {
        let _ = write!(x, "<Delimiter>{}</Delimiter>", enc(delimiter));
    }
    if url {
        x.push_str("<EncodingType>url</EncodingType>");
    }
    let _ = write!(x, "<IsTruncated>{}</IsTruncated>", listing.truncated);
    if listing.truncated
        && let Some(last) = &listing.last
    {
        if v2 {
            let _ = write!(x, "<NextContinuationToken>{}</NextContinuationToken>", B64URL.encode(last));
        } else {
            let _ = write!(x, "<NextMarker>{}</NextMarker>", enc(last));
        }
    }
    for (key, m) in &listing.objects {
        let _ = write!(
            x,
            "<Contents><Key>{}</Key><LastModified>{}</LastModified><ETag>{}</ETag><Size>{}</Size><StorageClass>STANDARD</StorageClass></Contents>",
            enc(key),
            iso8601(m.mtime),
            xml_escape(&m.etag()),
            m.size
        );
    }
    for p in &listing.prefixes {
        let _ = write!(x, "<CommonPrefixes><Prefix>{}</Prefix></CommonPrefixes>", enc(p));
    }
    let _ = write!(x, "</{root}>");
    Ok(xml_response(x))
}

/// A single `bytes=` range, resolved against the object size into an inclusive start and end.
fn parse_range(v: &str, size: u64) -> Result<Option<(u64, u64)>, ()> {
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
    set(h, "content-type", if meta.content_type.is_empty() { "binary/octet-stream" } else { &meta.content_type })?;
    for (n, v) in &meta.headers {
        set(h, n, v)?;
    }
    if range.is_none()
        && header_str(req_h, "x-amz-checksum-mode").is_some_and(|m| m.eq_ignore_ascii_case("enabled"))
        && let Some((a, v)) = &meta.checksum
    {
        set(h, a.header(), &checksum::encode(v))?;
        h.insert("x-amz-checksum-type", HeaderValue::from_static("FULL_OBJECT"));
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
async fn next_chunk(body: &mut Incoming) -> Result<Option<Bytes>, S3Error> {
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
                if let Ok(data) = f.into_data() {
                    if !data.is_empty() {
                        return Ok(Some(data));
                    }
                }
            }
        }
    }
}

async fn put_object(app: &App, bucket: &str, key: &str, req: Request<Incoming>, auth: auth::Auth) -> Result<Resp, S3Error> {
    let (parts, mut body) = req.into_parts();
    let h = &parts.headers;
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
    if size > app.config.max_object_size {
        return Err(S3Error::new(StatusCode::BAD_REQUEST, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed size."));
    }
    match header_str(h, "if-none-match") {
        None | Some("*") => {}
        Some(_) => return Err(S3Error::not_implemented()),
    }
    if h.contains_key("if-match") {
        return Err(S3Error::not_implemented());
    }
    let trailer = header_str(h, "x-amz-trailer");
    if trailer.is_some() && !matches!(auth.payload, Payload::Chunked { trailer: true, .. }) {
        return Err(S3Error::invalid_request("x-amz-trailer requires a streaming trailer payload."));
    }
    let checksum = requested_checksum(h, trailer)?;
    let md5_expected = content_md5(h)?;

    // Stored metadata.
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
    let if_none_match = header_str(h, "if-none-match") == Some("*");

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
    while let Some(data) = next_chunk(&mut body).await? {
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
    if let (Payload::Sha256(expected), Some(s)) = (&auth.payload, sha) {
        if s.finalize().as_slice() != expected {
            return Err(S3Error::new(
                StatusCode::BAD_REQUEST,
                "XAmzContentSHA256Mismatch",
                "The provided 'x-amz-content-sha256' header does not match what was computed.",
            ));
        }
    }
    let mut stored_sum = None;
    if let (Some((alg, expected)), Some(s)) = (checksum, sum) {
        let got = s.finish();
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
        stored_sum = Some(got);
    }
    let algorithm = stored_sum.as_ref().and(requested_algorithm(&parts.headers, trailer));
    let new = NewObject { content_type, checksum_algorithm: algorithm, headers };
    let md5_check = md5_expected;
    let meta = commit_checked(app, upload, bucket, key, new, stored_sum, if_none_match, md5_check).await?;
    let mut r = empty(StatusCode::OK);
    r.headers_mut().insert(header::ETAG, HeaderValue::from_str(&meta.etag()).expect("etags are hex"));
    if let Some((a, v)) = &meta.checksum {
        set(r.headers_mut(), a.header(), &checksum::encode(v))?;
    }
    add_usage(app, &mut r);
    Ok(r)
}

fn requested_algorithm(h: &HeaderMap, trailer: Option<&str>) -> Option<Algorithm> {
    Algorithm::ALL.into_iter().find(|a| h.contains_key(a.header())).or_else(|| trailer.and_then(Algorithm::from_header))
}

#[allow(clippy::too_many_arguments)]
async fn commit_checked(
    app: &App,
    upload: crate::store::Upload,
    bucket: &str,
    key: &str,
    new: NewObject,
    sum: Option<Vec<u8>>,
    if_none_match: bool,
    md5_expected: Option<[u8; 16]>,
) -> Result<Meta, S3Error> {
    if let Some(expected) = md5_expected
        && upload.md5() != expected
    {
        return Err(S3Error::bad_digest("The Content-MD5 you specified did not match what we received."));
    }
    app.store.commit(upload, bucket, key, new, sum, if_none_match).await
}

async fn delete_objects(app: &App, bucket: &str, req: Request<Incoming>, auth: &auth::Auth) -> Result<Resp, S3Error> {
    let (parts, mut body) = req.into_parts();
    let len = declared_length(&parts.headers, "content-length")?
        .ok_or_else(|| S3Error::new(StatusCode::LENGTH_REQUIRED, "MissingContentLength", "You must provide the Content-Length HTTP header."))?;
    if len as usize > MAX_DELETE_BODY {
        return Err(S3Error::new(StatusCode::BAD_REQUEST, "MalformedXML", "The XML you provided was too large."));
    }
    if matches!(auth.payload, Payload::Chunked { .. }) {
        return Err(S3Error::not_implemented());
    }
    let mut buf = BytesMut::with_capacity(len as usize);
    while let Some(d) = next_chunk(&mut body).await? {
        if buf.len() + d.len() > len as usize {
            return Err(S3Error::incomplete_body());
        }
        buf.extend_from_slice(&d);
    }
    if buf.len() as u64 != len {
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
    if let Some(expected) = content_md5(&parts.headers)?
        && <[u8; 16]>::from(Md5::digest(&buf)) != expected
    {
        return Err(S3Error::bad_digest("The Content-MD5 you specified did not match what we received."));
    }
    if let Some((a, Some(expected))) = requested_checksum(&parts.headers, None)? {
        let mut s = Hasher::new(a);
        s.update(&buf);
        if s.finish() != expected {
            return Err(S3Error::bad_digest(format!("The {} you specified did not match the calculated checksum.", a.header())));
        }
    }
    let (keys, quiet) = parse_delete(&buf)?;
    let (valid, invalid): (Vec<String>, Vec<String>) = keys.into_iter().partition(|k| valid_key(k));
    app.store.delete(bucket, valid.clone()).await?;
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

#[cfg(test)]
pub fn parse_delete_for_tests(body: &[u8]) -> Result<(Vec<String>, bool), S3Error> {
    parse_delete(body)
}

/// Parses a DeleteObjects body. quick-xml never expands DTD entities, so entity bombs and external entities can't apply.
fn parse_delete(body: &[u8]) -> Result<(Vec<String>, bool), S3Error> {
    use quick_xml::Reader;
    use quick_xml::events::Event;
    let malformed =
        || S3Error::new(StatusCode::BAD_REQUEST, "MalformedXML", "The XML you provided was not well-formed or did not validate against our published schema.");
    let mut r = Reader::from_reader(body);
    r.config_mut().trim_text(false);
    let (mut keys, mut quiet) = (Vec::new(), false);
    let mut path: Vec<Vec<u8>> = Vec::new();
    let mut text = String::new();
    let mut buf = Vec::new();
    loop {
        match r.read_event_into(&mut buf).map_err(|_| malformed())? {
            Event::Start(e) => {
                if path.len() > 4 {
                    return Err(malformed());
                }
                path.push(e.local_name().as_ref().as_bytes().to_vec());
                text.clear();
            }
            Event::Text(t) => {
                text.push_str(&t.xml10_content());
            }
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
                match p.as_slice() {
                    [b"Delete", b"Object", b"Key"] => {
                        keys.push(std::mem::take(&mut text));
                        if keys.len() > MAX_DELETE_KEYS {
                            return Err(malformed());
                        }
                    }
                    [b"Delete", b"Quiet"] => quiet = text.trim() == "true",
                    _ => {}
                }
                path.pop();
                text.clear();
            }
            Event::DocType(_) => return Err(malformed()),
            Event::Eof if path.is_empty() => break,
            Event::Eof => return Err(malformed()),
            _ => {}
        }
        buf.clear();
    }
    if keys.is_empty() {
        return Err(malformed());
    }
    Ok((keys, quiet))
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
    }

    #[test]
    fn keys() {
        assert!(valid_key("a/b/c.txt"));
        assert!(!valid_key(""));
        assert!(!valid_key("a\nb"));
        assert!(!valid_key(&"x".repeat(1025)));
    }
}
