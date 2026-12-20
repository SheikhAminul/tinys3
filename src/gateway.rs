//! The gateway: one S3 endpoint in front of storage nodes that fill in order.
//!
//! The gateway checks every request's signature and access exactly as a node does (with the same code), then
//! forwards the client's own signed request to a node. Nodes share the client keys and check the request again,
//! body digests and chunk signatures included, so the gateway never needs to read or trust a body it streams.
//! For its own requests (looking a key up on every node, listing, removing stale copies) it signs with its own
//! key, which only nodes accept.
//!
//! An object lives on one node. A write goes to the node that already holds the key if it has room, otherwise to
//! the first node in the configured order with room. When a key ends up on two nodes (an overwrite that moved,
//! or a node that was down during a delete), the copy with the newest modification time wins and the others are
//! removed with deletes that only succeed if the copy is still the one that was seen.

use crate::auth::EMPTY_SHA256;
use crate::body::Body;
use crate::client::{Node, NodeBody, ReqBody, SendError};
use crate::config::{Access, Config};
use crate::error::S3Error;
use crate::s3::{self, Admitted, Ctx, Op, Query, header_str};
use crate::util::{now_ms, parse_iso8601, request_id, uri_decode, uri_encode};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64URL;
use bytes::{Bytes, BytesMut};
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::{Method, Request, Response, StatusCode, Uri};
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::task::{Context, Poll};
use std::time::Duration;

/// The gateway's own requests to nodes (lookups, listings, deletes) must finish within this.
const CALL_TIMEOUT: Duration = Duration::from_secs(30);
/// A forwarded request must get its response head within this once its body (if any) has been sent.
const HEAD_TIMEOUT: Duration = Duration::from_secs(if cfg!(test) { 1 } else { 30 });
/// The most the gateway reads of a node's answer to its own requests; 1000 long keys take a few MB.
const MAX_CALL_BODY: usize = 16 << 20;
/// A node deletes a key carrying this header only if its copy has exactly this modification time.
const IF_MTIME: &str = "x-tinys3-if-mtime";

pub struct Gateway {
    pub config: Config,
    nodes: Vec<Arc<Node>>,
    access_key: String,
    secret: String,
    headroom: u64,
    started_ms: i64,
    pub stats: crate::ops::Stats,
}

/// A response body: one the gateway wrote, or a node's, streamed through.
pub enum GwBody {
    Local(Body),
    Node(NodeBody),
}

impl HttpBody for GwBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        match self.get_mut() {
            GwBody::Local(b) => Pin::new(b).poll_frame(cx),
            GwBody::Node(b) => Pin::new(b).poll_frame(cx),
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            GwBody::Local(b) => b.is_end_stream(),
            GwBody::Node(b) => b.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            GwBody::Local(b) => b.size_hint(),
            GwBody::Node(b) => b.size_hint(),
        }
    }
}

type GResp = Response<GwBody>;

fn local(r: s3::Resp) -> GResp {
    r.map(GwBody::Local)
}

fn slow_down() -> S3Error {
    S3Error::new(StatusCode::SERVICE_UNAVAILABLE, "SlowDown", "Please reduce your request rate.")
}

fn no_room() -> S3Error {
    S3Error::new(StatusCode::INSUFFICIENT_STORAGE, "InsufficientStorage", "No storage node has room for the object.")
}

fn precondition_failed() -> S3Error {
    S3Error::new(StatusCode::PRECONDITION_FAILED, "PreconditionFailed", "At least one of the preconditions you specified did not hold.")
}

/// What one node said when the gateway looked a key up: its copy's modification time if it has one, and the
/// bytes a new upload could take there now.
#[derive(Debug, Clone, Copy)]
struct Probe {
    mtime: Option<i64>,
    available: u64,
    /// The copy's size, when there is one.
    size: Option<u64>,
}

/// A key looked up on every node. `None` marks a node that couldn't answer.
struct Located(Vec<Option<Probe>>);

impl Located {
    fn failed(&self) -> bool {
        self.0.iter().any(Option::is_none)
    }

    /// Every copy found: (node, modification time).
    fn copies(&self) -> impl Iterator<Item = (usize, i64)> + '_ {
        self.0.iter().enumerate().filter_map(|(i, p)| Some((i, p.as_ref()?.mtime?)))
    }

    /// The copy that counts: the newest, and the first node's on a tie.
    fn newest(&self) -> Option<(usize, i64)> {
        self.copies().fold(None, |best, c| match best {
            Some((_, m)) if m >= c.1 => best,
            _ => Some(c),
        })
    }

    fn available(&self, node: usize) -> Option<u64> {
        self.0[node].map(|p| p.available)
    }

    fn size(&self, node: usize) -> Option<u64> {
        self.0[node]?.size
    }
}

/// Room promised to an upload in flight to a node, given back when the forwarded request finishes.
struct Reservation {
    node: Arc<Node>,
    size: u64,
}

impl Drop for Reservation {
    fn drop(&mut self) {
        self.node.reserved.fetch_sub(self.size, Ordering::AcqRel);
    }
}

fn reserve(node: &Arc<Node>, available: u64, size: u64) -> Option<Reservation> {
    let before = node.reserved.fetch_add(size, Ordering::AcqRel);
    if before.saturating_add(size) <= available {
        Some(Reservation { node: node.clone(), size })
    } else {
        node.reserved.fetch_sub(size, Ordering::AcqRel);
        None
    }
}

/// A node's answer to one of the gateway's own requests.
struct Answer {
    status: StatusCode,
    headers: HeaderMap,
    body: Bytes,
}

/// The client's request as it goes on to a node.
struct Outgoing {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
}

impl Outgoing {
    fn new(parts: hyper::http::request::Parts) -> Outgoing {
        let keep_expect = signs_header(&parts.headers, parts.uri.query().unwrap_or(""), "expect");
        let mut headers = parts.headers;
        let hop: Vec<HeaderName> = headers
            .keys()
            .filter(|n| {
                let n = n.as_str();
                matches!(n, "connection" | "keep-alive" | "te" | "trailer" | "upgrade") || n.starts_with("proxy-") || (n == "expect" && !keep_expect)
            })
            .cloned()
            .collect();
        for n in hop {
            headers.remove(n);
        }
        // The path and query go on exactly as the client sent and signed them.
        let uri = parts.uri.path_and_query().cloned().map(Uri::from).unwrap_or_else(|| Uri::from_static("/"));
        Outgoing { method: parts.method, uri, headers }
    }

    fn request(&self, body: ReqBody) -> Request<ReqBody> {
        let mut r = Request::new(body);
        *r.method_mut() = self.method.clone();
        *r.uri_mut() = self.uri.clone();
        *r.headers_mut() = self.headers.clone();
        r
    }

    fn into_request(self, body: ReqBody) -> Request<ReqBody> {
        let mut r = Request::new(body);
        *r.method_mut() = self.method;
        *r.uri_mut() = self.uri;
        *r.headers_mut() = self.headers;
        r
    }
}

/// Whether the client's signature covers `name`. Expect is dropped unless signed: the gateway has already
/// answered it, and SDKs leave it unsigned.
fn signs_header(h: &HeaderMap, raw_query: &str, name: &str) -> bool {
    let list = match header_str(h, "authorization") {
        Some(a) => a.split(',').find_map(|p| p.trim().strip_prefix("SignedHeaders=")).map(str::to_string),
        None => raw_query.split('&').find_map(|p| p.strip_prefix("X-Amz-SignedHeaders=")).and_then(uri_decode),
    };
    list.is_some_and(|l| l.split(';').any(|n| n == name))
}

/// A node's response as it goes back to the client: without hop-by-hop headers or the node's own
/// `x-tinys3-*` headers, which describe one node, not the store.
fn relay(resp: Response<NodeBody>) -> GResp {
    let (mut parts, body) = resp.into_parts();
    strip_response_headers(&mut parts.headers);
    Response::from_parts(parts, GwBody::Node(body))
}

fn strip_response_headers(h: &mut HeaderMap) {
    let drop: Vec<HeaderName> = h
        .keys()
        .filter(|n| {
            let n = n.as_str();
            matches!(n, "connection" | "keep-alive" | "transfer-encoding" | "trailer" | "upgrade") || n.starts_with("proxy-") || n.starts_with("x-tinys3-")
        })
        .cloned()
        .collect();
    for n in drop {
        h.remove(n);
    }
}

fn header_num<T: std::str::FromStr>(h: &HeaderMap, name: &str) -> Option<T> {
    header_str(h, name)?.parse().ok()
}

/// Runs futures at once on this task and returns their results in order.
async fn join_all<F: Future>(futs: impl IntoIterator<Item = F>) -> Vec<F::Output> {
    let mut futs: Vec<Pin<Box<F>>> = futs.into_iter().map(Box::pin).collect();
    let mut out: Vec<Option<F::Output>> = futs.iter().map(|_| None).collect();
    std::future::poll_fn(|cx| {
        let mut done = true;
        for (f, o) in futs.iter_mut().zip(out.iter_mut()) {
            if o.is_none() {
                match f.as_mut().poll(cx) {
                    Poll::Ready(v) => *o = Some(v),
                    Poll::Pending => done = false,
                }
            }
        }
        if done { Poll::Ready(()) } else { Poll::Pending }
    })
    .await;
    out.into_iter().map(|o| o.expect("every future has finished")).collect()
}

/// Reads a small client body (normally empty) so it can go to several nodes or be sent twice.
async fn read_small(body: &mut Incoming, too_large: fn() -> S3Error) -> Result<Bytes, S3Error> {
    if body.is_end_stream() {
        return Ok(Bytes::new());
    }
    let mut buf = BytesMut::new();
    while let Some(d) = s3::next_chunk(body).await? {
        if buf.len() + d.len() > s3::MAX_XML_BODY {
            return Err(too_large());
        }
        buf.extend_from_slice(&d);
    }
    Ok(buf.freeze())
}

fn xml_too_large() -> S3Error {
    S3Error::new(StatusCode::BAD_REQUEST, "MalformedXML", "The XML you provided was too large.")
}

fn body_too_large() -> S3Error {
    S3Error::new(StatusCode::BAD_REQUEST, "MaxMessageLengthExceeded", "Your request was too big.")
}

impl Gateway {
    pub fn new(mut config: Config) -> Result<Gateway, String> {
        let g = config.gateway.take().ok_or("config: not a gateway configuration")?;
        let tls = match g.nodes.iter().any(|n| n.https) {
            true => Some(crate::client::tls_connector(g.ca_file.as_deref())?),
            false => None,
        };
        let nodes = g.nodes.into_iter().map(|a| Node::new(a, tls.clone()).map(Arc::new)).collect::<Result<Vec<_>, _>>()?;
        Ok(Gateway {
            config,
            nodes,
            access_key: g.access_key,
            secret: g.secret_key,
            headroom: g.multipart_headroom,
            started_ms: now_ms(),
            stats: Default::default(),
        })
    }

    pub fn describe(&self) -> String {
        let list: Vec<String> =
            self.nodes.iter().map(|n| format!("{} at {}://{}", n.addr.id, if n.addr.https { "https" } else { "http" }, n.addr.authority)).collect();
        format!("as a gateway to {}", list.join(", "))
    }

    /// Checks once, at startup, that every node answers, accepts the gateway's key and has the expected node id.
    pub async fn check_nodes(self: Arc<Self>) {
        let Some(bucket) = self.config.buckets.first() else { return };
        let path = format!("/{bucket}");
        let answers = join_all(self.nodes.iter().map(|n| self.call(n, Method::HEAD, &path, "", None))).await;
        for (n, a) in self.nodes.iter().zip(answers) {
            match a {
                Err(e) => warn!("node {}: {e}", n.addr.id),
                Ok(a) if a.status != StatusCode::OK => {
                    warn!("node {} answered {} to the gateway's key; give it the gateway key with read_write on every bucket", n.addr.id, a.status)
                }
                Ok(a) => {
                    if header_str(&a.headers, "x-tinys3-node") != Some(n.addr.id.as_str()) {
                        warn!(
                            "node {} reports node_id {:?}; set node_id = \"{}\" on it",
                            n.addr.id,
                            header_str(&a.headers, "x-tinys3-node").unwrap_or(""),
                            n.addr.id
                        );
                    }
                }
            }
        }
    }

    /// The node must call itself what the gateway calls it: upload ids are routed by that name.
    fn identity(&self, node: &Node, h: &HeaderMap) -> Result<(), ()> {
        if header_str(h, "x-tinys3-node") == Some(node.addr.id.as_str()) {
            Ok(())
        } else {
            node.warn(&format!("reports node_id {:?}, not {:?}; check its node_id", header_str(h, "x-tinys3-node").unwrap_or(""), node.addr.id));
            Err(())
        }
    }

    /// Sends the gateway's own signed request (no body) and reads the whole answer.
    async fn call(&self, node: &Arc<Node>, method: Method, path: &str, query: &str, if_mtime: Option<i64>) -> Result<Answer, String> {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, node.host.clone());
        if let Some(m) = if_mtime {
            h.insert(IF_MTIME, HeaderValue::from(m));
        }
        crate::auth::sign(&self.access_key, &self.secret, method.as_str(), path, query, &mut h, EMPTY_SHA256, now_ms());
        let uri: Uri = if query.is_empty() { path.parse() } else { format!("{path}?{query}").parse() }.map_err(|_| "an invalid request path".to_string())?;
        let mut req = Request::new(ReqBody::Empty);
        *req.method_mut() = method;
        *req.uri_mut() = uri;
        *req.headers_mut() = h;
        let exchange = async {
            let resp = node.send(req).await.map_err(|e| e.to_string())?;
            let (parts, body) = resp.into_parts();
            let body = body.collect(MAX_CALL_BODY).await.map_err(|e| e.to_string())?;
            Ok(Answer { status: parts.status, headers: parts.headers, body })
        };
        tokio::time::timeout(CALL_TIMEOUT, exchange).await.unwrap_or_else(|_| Err("timed out".into()))
    }

    async fn probe(&self, node: &Arc<Node>, path: &str) -> Option<Probe> {
        let a = match self.call(node, Method::HEAD, path, "", None).await {
            Ok(a) => a,
            Err(e) => {
                node.warn(&e);
                return None;
            }
        };
        let mtime = match a.status {
            StatusCode::OK => Some(header_num(&a.headers, "x-tinys3-mtime")?),
            StatusCode::NOT_FOUND => None,
            s => {
                node.warn(&format!("answered {s} to a lookup"));
                return None;
            }
        };
        // A 404 without usage headers means the node doesn't know the bucket, or didn't take the key as a writer.
        let Some(available) = header_num(&a.headers, "x-tinys3-available") else {
            node.warn("answered a lookup without its fill level; check its buckets and the gateway key");
            return None;
        };
        self.identity(node, &a.headers).ok()?;
        let size = if mtime.is_some() { header_num(&a.headers, "content-length") } else { None };
        Some(Probe { mtime, available, size })
    }

    /// Looks a key up on every node at once. `path` is the object's path as the client sent it.
    async fn locate(&self, path: &str) -> Located {
        Located(join_all(self.nodes.iter().map(|n| self.probe(n, path))).await)
    }

    /// Removes copies of a key, each only if it still has the modification time that was seen, so a newer
    /// write is never removed.
    async fn remove_copies(&self, path: &str, copies: &[(usize, i64)]) {
        let results = join_all(copies.iter().map(|&(i, m)| self.call(&self.nodes[i], Method::DELETE, path, "", Some(m)))).await;
        for (&(i, _), r) in copies.iter().zip(results) {
            match r {
                Ok(a) if a.status.is_success() => {}
                Ok(a) => self.nodes[i].warn(&format!("answered {} when removing an old copy of {path}", a.status)),
                Err(e) => self.nodes[i].warn(&format!("couldn't remove an old copy of {path}: {e}")),
            }
        }
    }

    fn remove_later(self: &Arc<Self>, path: &str, copies: Vec<(usize, i64)>) {
        if copies.is_empty() {
            return;
        }
        let (gw, path) = (self.clone(), path.to_string());
        tokio::spawn(async move { gw.remove_copies(&path, &copies).await });
    }

    /// Sends a client's request on to a node. The response head must come in time once the body has been sent,
    /// however long the client takes to send it.
    async fn forward(&self, node: usize, req: Request<ReqBody>) -> Result<Response<NodeBody>, S3Error> {
        let n = &self.nodes[node];
        let late = || Err(SendError::Connect(io::Error::new(io::ErrorKind::TimedOut, "no response in time")));
        let r = match req.body().sent() {
            Some(sent) if !req.body().is_end_stream() => {
                let send = n.send(req);
                tokio::pin!(send);
                tokio::select! {
                    r = &mut send => r,
                    _ = async {
                        sent.notified().await;
                        tokio::time::sleep(HEAD_TIMEOUT).await;
                    } => late(),
                }
            }
            _ => tokio::time::timeout(HEAD_TIMEOUT, n.send(req)).await.unwrap_or_else(|_| late()),
        };
        r.map_err(|e| {
            if e.client_body() {
                S3Error::incomplete_body()
            } else {
                n.warn(&e.to_string());
                slow_down()
            }
        })
    }

    // ---- Objects ----

    /// GET and HEAD: find the newest copy and pass the client's request to its node.
    async fn read(self: &Arc<Self>, req: Request<Incoming>) -> Result<GResp, S3Error> {
        let (parts, mut body) = req.into_parts();
        let data = read_small(&mut body, body_too_large).await?;
        let path = parts.uri.path().to_string();
        let out = Outgoing::new(parts);
        let loc = self.locate(&path).await;
        let Some(best) = loc.newest() else { return Err(if loc.failed() { slow_down() } else { S3Error::no_key() }) };
        self.remove_later(&path, loc.copies().filter(|c| *c != best).collect());
        let resp = self.forward(best.0, out.request(ReqBody::full(data.clone()))).await?;
        if resp.status() != StatusCode::NOT_FOUND {
            return Ok(relay(resp));
        }
        // The copy went away after the lookup: a newer write may have moved the key. Look once more.
        let again = self.locate(&path).await;
        match again.newest() {
            Some(b) if b != best => {
                drop(resp);
                self.remove_later(&path, again.copies().filter(|c| *c != b).collect());
                Ok(relay(self.forward(b.0, out.into_request(ReqBody::full(data))).await?))
            }
            _ => Ok(relay(resp)),
        }
    }

    /// Picks a node for `size` new bytes: `first` if it has room, else the first node in order with room.
    fn place(&self, loc: &Located, size: u64, first: Option<usize>) -> Option<(usize, Reservation)> {
        first.into_iter().chain(0..self.nodes.len()).find_map(|i| Some((i, reserve(&self.nodes[i], loc.available(i)?, size)?)))
    }

    async fn put(self: &Arc<Self>, req: Request<Incoming>, a: &Admitted) -> Result<GResp, S3Error> {
        let (parts, body) = req.into_parts();
        let (_, size) = s3::body_size(&parts.headers, &a.auth, self.config.max_object_size)?;
        let if_none_match = match header_str(&parts.headers, "if-none-match") {
            None => false,
            Some("*") => true,
            Some(_) => return Err(S3Error::not_implemented()),
        };
        if parts.headers.contains_key("if-match") {
            return Err(S3Error::not_implemented());
        }
        let path = parts.uri.path().to_string();
        let loc = self.locate(&path).await;
        let holder = loc.newest();
        // Checked here, across nodes, and again by the chosen node; not atomic across nodes (see the README).
        if if_none_match {
            if holder.is_some() {
                return Err(precondition_failed());
            }
            if loc.failed() {
                return Err(slow_down());
            }
        }
        let Some((target, reservation)) = self.place(&loc, size, holder.map(|h| h.0)) else {
            return Err(if loc.failed() { slow_down() } else { no_room() });
        };
        let resp = self.forward(target, Outgoing::new(parts).into_request(ReqBody::stream(body))).await?;
        drop(reservation);
        // Room ran out between the lookup and the write; a retry looks again and may pick another node.
        if resp.status() == StatusCode::INSUFFICIENT_STORAGE {
            return Err(slow_down());
        }
        if resp.status().is_success() {
            let old: Vec<_> = loc.copies().filter(|c| c.0 != target).collect();
            self.remove_copies(&path, &old).await;
        }
        Ok(relay(resp))
    }

    /// CopyObject. The copy goes to the source's node when it has room, so the node copies on its own disk and
    /// checks the client's request itself. Otherwise the gateway streams the source from its node to the first node
    /// with room, as a PUT signed with the gateway key. Either way, older copies of the destination are removed after.
    async fn copy(self: &Arc<Self>, req: Request<Incoming>) -> Result<GResp, S3Error> {
        let (parts, mut body) = req.into_parts();
        if !read_small(&mut body, body_too_large).await?.is_empty() {
            return Err(S3Error::invalid_request("A copy request has no body."));
        }
        let src = s3::copy_source(&parts.headers)?;
        let src_path = format!("/{}/{}", uri_encode(&src.bucket, false), uri_encode(&src.key, true));
        let dst_path = parts.uri.path().to_string();
        let (sloc, dloc) = tokio::join!(self.locate(&src_path), self.locate(&dst_path));
        let Some((from, _)) = sloc.newest() else { return Err(if sloc.failed() { slow_down() } else { S3Error::no_key() }) };
        let Some(size) = sloc.size(from) else { return Err(slow_down()) };
        if size > self.config.max_object_size {
            return Err(S3Error::new(StatusCode::BAD_REQUEST, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed size."));
        }
        let Some((target, reservation)) = self.place(&dloc, size, Some(from)) else {
            return Err(if dloc.failed() { slow_down() } else { no_room() });
        };
        let resp = if target == from {
            relay(self.forward(target, Outgoing::new(parts).into_request(ReqBody::Empty)).await?)
        } else {
            self.copy_between(from, target, &src_path, &dst_path, &parts.headers, src.replace).await?
        };
        drop(reservation);
        if resp.status() == StatusCode::INSUFFICIENT_STORAGE {
            return Err(slow_down());
        }
        if resp.status().is_success() {
            let old: Vec<_> = dloc.copies().filter(|c| c.0 != target).collect();
            self.remove_copies(&dst_path, &old).await;
        }
        Ok(resp)
    }

    /// Reads a copy source from its node with the gateway key, passing on the client's copy preconditions and a
    /// byte range. Answers with the response head and the body to stream on.
    async fn read_source(
        &self,
        from: usize,
        src_path: &str,
        client: &HeaderMap,
        range: Option<(u64, u64)>,
    ) -> Result<(hyper::http::response::Parts, NodeBody), S3Error> {
        let mut h = HeaderMap::new();
        h.insert(header::HOST, self.nodes[from].host.clone());
        h.insert("x-amz-checksum-mode", HeaderValue::from_static("ENABLED"));
        for (theirs, ours) in [("x-amz-copy-source-if-match", header::IF_MATCH), ("x-amz-copy-source-if-none-match", header::IF_NONE_MATCH)] {
            if let Some(v) = client.get(theirs) {
                h.insert(ours, v.clone());
            }
        }
        if let Some((start, len)) = range {
            let v = format!("bytes={start}-{}", start + len - 1);
            h.insert(header::RANGE, HeaderValue::from_str(&v).map_err(|_| S3Error::internal())?);
        }
        crate::auth::sign(&self.access_key, &self.secret, "GET", src_path, "", &mut h, EMPTY_SHA256, now_ms());
        let mut get = Request::new(ReqBody::Empty);
        *get.uri_mut() = Uri::try_from(src_path).map_err(|_| S3Error::internal())?;
        *get.headers_mut() = h;
        let source = self.forward(from, get).await?;
        match source.status() {
            StatusCode::OK | StatusCode::PARTIAL_CONTENT => Ok(source.into_parts()),
            StatusCode::PRECONDITION_FAILED | StatusCode::NOT_MODIFIED => Err(precondition_failed()),
            StatusCode::NOT_FOUND => Err(slow_down()),
            s => {
                self.nodes[from].warn(&format!("answered {s} when reading a copy source"));
                Err(slow_down())
            }
        }
    }

    /// Sends a streamed body to a node as a PUT signed with the gateway key.
    async fn put_stream(&self, to: usize, path: &str, query: &str, mut h: HeaderMap, body: NodeBody) -> Result<Response<NodeBody>, S3Error> {
        h.insert(header::HOST, self.nodes[to].host.clone());
        crate::auth::sign(&self.access_key, &self.secret, "PUT", path, query, &mut h, "UNSIGNED-PAYLOAD", now_ms());
        let mut put = Request::new(ReqBody::relay(body));
        *put.method_mut() = Method::PUT;
        let uri = if query.is_empty() { path.to_string() } else { format!("{path}?{query}") };
        *put.uri_mut() = Uri::try_from(uri).map_err(|_| S3Error::internal())?;
        *put.headers_mut() = h;
        let resp = self.forward(to, put).await?;
        let status = resp.status();
        if !status.is_success() && status != StatusCode::INSUFFICIENT_STORAGE {
            self.nodes[to].warn(&format!("answered {status} to a copy"));
        }
        Ok(resp)
    }

    /// Streams an object from one node into a PUT on another, keeping or replacing its metadata.
    async fn copy_between(&self, from: usize, to: usize, src_path: &str, dst_path: &str, client: &HeaderMap, replace: bool) -> Result<GResp, S3Error> {
        let (sp, sbody) = self.read_source(from, src_path, client, None).await?;
        let Some(len) = header_num::<u64>(&sp.headers, "content-length") else { return Err(slow_down()) };
        // The new object's headers: the source's, or the client's with REPLACE.
        let (content_type, stored) = s3::stored_headers(if replace { client } else { &sp.headers })?;
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        if !content_type.is_empty() {
            h.insert(header::CONTENT_TYPE, HeaderValue::from_str(&content_type).map_err(|_| S3Error::invalid_argument("Invalid content type."))?);
        }
        for (n, v) in stored {
            let name = HeaderName::from_bytes(n.as_bytes()).map_err(|_| S3Error::invalid_argument("Invalid header name."))?;
            h.append(name, HeaderValue::from_str(&v).map_err(|_| S3Error::invalid_argument("Invalid header value."))?);
        }
        // A full-object checksum travels with the bytes, so the receiving node verifies the copy end to end.
        if header_str(&sp.headers, "x-amz-checksum-type") != Some("COMPOSITE") {
            for a in crate::checksum::Algorithm::ALL {
                if let Some(v) = sp.headers.get(a.header()) {
                    h.insert(a.header(), v.clone());
                }
            }
        }
        let resp = self.put_stream(to, dst_path, "", h, sbody).await?;
        if !resp.status().is_success() {
            return Ok(relay(resp));
        }
        let etag = header_str(resp.headers(), "etag").unwrap_or("").to_string();
        let mtime = header_num(resp.headers(), "x-tinys3-mtime").unwrap_or_else(now_ms);
        let checksum = crate::checksum::Algorithm::ALL.into_iter().find_map(|a| Some((a, header_str(resp.headers(), a.header())?.to_string())));
        Ok(local(s3::copy_result(&etag, mtime, checksum)))
    }

    /// UploadPartCopy. The part goes to the upload's node; the source is copied there by that node when it holds
    /// it, else streamed from the source's node as an UploadPart signed with the gateway key.
    async fn copy_part(&self, req: Request<Incoming>, a: &Admitted) -> Result<GResp, S3Error> {
        let number = s3::part_number(&a.query)?;
        let upload_id = a.query.get("uploadId").ok_or_else(|| S3Error::invalid_argument("This request needs an uploadId."))?.to_string();
        let node = self.upload_node(&a.query)?;
        let (parts, mut body) = req.into_parts();
        if !read_small(&mut body, body_too_large).await?.is_empty() {
            return Err(S3Error::invalid_request("A copy request has no body."));
        }
        let src = s3::copy_source(&parts.headers)?;
        let src_path = format!("/{}/{}", uri_encode(&src.bucket, false), uri_encode(&src.key, true));
        let sloc = self.locate(&src_path).await;
        let Some((from, _)) = sloc.newest() else { return Err(if sloc.failed() { slow_down() } else { S3Error::no_key() }) };
        if from == node {
            return Ok(relay(self.forward(node, Outgoing::new(parts).into_request(ReqBody::Empty)).await?));
        }
        let Some(size) = sloc.size(from) else { return Err(slow_down()) };
        let (start, len) = s3::copy_range(&parts.headers, size)?;
        let (_, sbody) = self.read_source(from, &src_path, &parts.headers, Some((start, len))).await?;
        let mut h = HeaderMap::new();
        h.insert(header::CONTENT_LENGTH, HeaderValue::from(len));
        let query = format!("partNumber={number}&uploadId={}", uri_encode(&upload_id, false));
        let resp = self.put_stream(node, parts.uri.path(), &query, h, sbody).await?;
        if !resp.status().is_success() {
            return Ok(relay(resp));
        }
        let etag = header_str(resp.headers(), "etag").unwrap_or("").to_string();
        let checksum = crate::checksum::Algorithm::ALL.into_iter().find_map(|a| Some((a, header_str(resp.headers(), a.header())?.to_string())));
        Ok(local(s3::copy_part_result(&etag, now_ms(), checksum)))
    }

    /// DELETE and DeleteObjects go to every node: a key may have a copy anywhere. Both are idempotent, so a
    /// partial failure answers 503 and the client's retry finishes the job.
    async fn fan_out(&self, req: Request<Incoming>, a: &Admitted) -> Result<GResp, S3Error> {
        let (parts, mut body) = req.into_parts();
        let data = if a.op == Op::DeleteObjects {
            if matches!(a.auth.payload, crate::auth::Payload::Chunked { .. }) {
                return Err(S3Error::not_implemented());
            }
            match header_num::<u64>(&parts.headers, "content-length") {
                None => return Err(S3Error::new(StatusCode::LENGTH_REQUIRED, "MissingContentLength", "You must provide the Content-Length HTTP header.")),
                Some(l) if l > s3::MAX_XML_BODY as u64 => return Err(xml_too_large()),
                Some(_) => {}
            }
            read_small(&mut body, xml_too_large).await?
        } else {
            read_small(&mut body, body_too_large).await?
        };
        // Delete nowhere unless every node answers first. Otherwise a node that is down keeps an old copy that
        // reads would serve again once it's back, even one an acknowledged overwrite had replaced.
        let bucket_path = format!("/{}", a.bucket);
        let alive = join_all(self.nodes.iter().map(|n| self.call(n, Method::HEAD, &bucket_path, "", None))).await;
        for (n, r) in self.nodes.iter().zip(alive) {
            match r {
                Ok(ans) if ans.status.is_success() => {}
                Ok(ans) => {
                    n.warn(&format!("answered {} before a delete", ans.status));
                    return Err(slow_down());
                }
                Err(e) => {
                    n.warn(&e);
                    return Err(slow_down());
                }
            }
        }
        let out = Outgoing::new(parts);
        let answers = join_all(self.nodes.iter().map(|n| {
            let req = out.request(ReqBody::full(data.clone()));
            async move {
                let exchange = async {
                    let (p, b) = n.send(req).await.map_err(|e| e.to_string())?.into_parts();
                    Ok::<_, String>((p, b.collect(MAX_CALL_BODY).await.map_err(|e| e.to_string())?))
                };
                tokio::time::timeout(CALL_TIMEOUT, exchange).await.unwrap_or_else(|_| Err("timed out".into()))
            }
        }))
        .await;
        let mut ok = Vec::with_capacity(answers.len());
        for (n, a) in self.nodes.iter().zip(answers) {
            match a {
                Ok(a) => ok.push(a),
                Err(e) => {
                    n.warn(&e);
                    return Err(slow_down());
                }
            }
        }
        let (first, rest) = ok.split_first().ok_or_else(slow_down)?;
        let status = first.0.status;
        // Every node did it (and said the same), or every node refused the request the same way.
        let agreed = (status.is_success() && rest.iter().all(|(p, b)| p.status.is_success() && *b == first.1))
            || (status.is_client_error() && rest.iter().all(|(p, _)| p.status == status));
        if !agreed {
            for ((p, _), n) in ok.iter().zip(&self.nodes) {
                if !p.status.is_success() && !p.status.is_client_error() {
                    n.warn(&format!("answered {} to a delete", p.status));
                }
            }
            return Err(slow_down());
        }
        let (mut parts, body) = ok.swap_remove(0);
        strip_response_headers(&mut parts.headers);
        let body = if body.is_empty() { Body::Empty } else { Body::full(body) };
        Ok(Response::from_parts(parts, GwBody::Local(body)))
    }

    // ---- Multipart uploads ----

    /// The node an upload id belongs to: the node id before the dot.
    fn upload_node(&self, q: &Query) -> Result<usize, S3Error> {
        let id = q.get("uploadId").unwrap_or("");
        upload_node(self.nodes.iter().map(|n| n.addr.id.as_str()), id).ok_or_else(crate::multipart::no_upload)
    }

    /// An upload's parts can't move between nodes, so it starts on the first node with `multipart_headroom`
    /// free, or failing that the node with the most room.
    async fn create_upload(&self, req: Request<Incoming>) -> Result<GResp, S3Error> {
        let (parts, body) = req.into_parts();
        let loc = self.locate(parts.uri.path()).await;
        let room = |i: usize| Some(loc.available(i)?.saturating_sub(self.nodes[i].reserved.load(Ordering::Acquire)));
        let n = self.nodes.len();
        let target = (0..n)
            .find(|&i| room(i).is_some_and(|r| r >= self.headroom))
            .or_else(|| (0..n).rev().filter_map(|i| Some((i, room(i)?))).max_by_key(|&(_, r)| r).map(|(i, _)| i))
            .ok_or_else(slow_down)?;
        Ok(relay(self.forward(target, Outgoing::new(parts).into_request(ReqBody::stream(body))).await?))
    }

    async fn to_upload(&self, req: Request<Incoming>, a: &Admitted) -> Result<GResp, S3Error> {
        if a.op == Op::UploadPart {
            // The node checks these in this order too.
            s3::part_number(&a.query)?;
            a.query.get("uploadId").ok_or_else(|| S3Error::invalid_argument("This request needs an uploadId."))?;
        }
        let node = self.upload_node(&a.query)?;
        let (parts, body) = req.into_parts();
        Ok(relay(self.forward(node, Outgoing::new(parts).into_request(ReqBody::stream(body))).await?))
    }

    async fn complete(&self, req: Request<Incoming>, a: &Admitted) -> Result<GResp, S3Error> {
        let node = self.upload_node(&a.query)?;
        let (parts, body) = req.into_parts();
        let path = parts.uri.path().to_string();
        // Copies of the key on other nodes become stale once the upload completes.
        let loc = self.locate(&path).await;
        let resp = self.forward(node, Outgoing::new(parts).into_request(ReqBody::stream(body))).await?;
        if resp.status().is_success() {
            let old: Vec<_> = loc.copies().filter(|c| c.0 != node).collect();
            self.remove_copies(&path, &old).await;
        }
        Ok(relay(resp))
    }

    // ---- Buckets ----

    async fn head_bucket(&self, bucket: &str, access: Access) -> Result<GResp, S3Error> {
        let path = format!("/{bucket}");
        let answers = join_all(self.nodes.iter().map(|n| self.call(n, Method::HEAD, &path, "", None))).await;
        let (mut used, mut capacity, mut available) = (0u64, 0u64, 0u64);
        for (n, a) in self.nodes.iter().zip(answers) {
            let a = a.map_err(|e| {
                n.warn(&e);
                slow_down()
            })?;
            let usage = (a.status == StatusCode::OK)
                .then(|| {
                    Some((
                        header_num::<u64>(&a.headers, "x-tinys3-used")?,
                        header_num::<u64>(&a.headers, "x-tinys3-capacity")?,
                        header_num::<u64>(&a.headers, "x-tinys3-available")?,
                    ))
                })
                .flatten();
            let Some((u, c, av)) = usage else {
                n.warn(&format!("answered {} without its fill level to a bucket check", a.status));
                return Err(slow_down());
            };
            self.identity(n, &a.headers).map_err(|_| slow_down())?;
            used = used.saturating_add(u);
            capacity = capacity.saturating_add(c);
            available = available.saturating_add(av);
        }
        let mut r = s3::empty(StatusCode::OK);
        let h = r.headers_mut();
        h.insert("x-amz-bucket-region", HeaderValue::from_static("us-east-1"));
        if access == Access::ReadWrite {
            h.insert("x-tinys3-used", HeaderValue::from(used));
            h.insert("x-tinys3-capacity", HeaderValue::from(capacity));
            h.insert("x-tinys3-available", HeaderValue::from(available));
        }
        Ok(local(r))
    }

    /// Sends the same signed request to every node and returns each 200 body; any failure is a 503.
    async fn gather(&self, path: &str, query: &str) -> Result<Vec<Bytes>, S3Error> {
        let answers = join_all(self.nodes.iter().map(|n| self.call(n, Method::GET, path, query, None))).await;
        let mut out = Vec::with_capacity(answers.len());
        for (n, a) in self.nodes.iter().zip(answers) {
            match a {
                Ok(a) if a.status == StatusCode::OK => out.push(a.body),
                Ok(a) => {
                    n.warn(&format!("answered {} to a listing", a.status));
                    return Err(slow_down());
                }
                Err(e) => {
                    n.warn(&e);
                    return Err(slow_down());
                }
            }
        }
        Ok(out)
    }

    async fn list_objects(&self, bucket: &str, q: &Query, v2: bool) -> Result<GResp, S3Error> {
        let p = s3::list_params(q, v2)?;
        if p.max == 0 {
            return Ok(local(s3::list_xml(bucket, &p, &[], &[], false, None)));
        }
        let mut query = format!("list-type=2&encoding-type=url&max-keys={}", p.max);
        for (name, v) in [("prefix", p.prefix), ("delimiter", p.delimiter), ("start-after", p.after.as_str())] {
            if !v.is_empty() {
                query.push_str(&format!("&{name}={}", uri_encode(v, false)));
            }
        }
        let bodies = self.gather(&format!("/{bucket}"), &query).await?;
        let mut lists = Vec::with_capacity(bodies.len());
        for (n, b) in self.nodes.iter().zip(&bodies) {
            lists.push(parse_list(b).map_err(|_| {
                n.warn("sent a listing the gateway couldn't read");
                slow_down()
            })?);
        }
        let (entries, truncated) = merge_lists(lists, p.max);
        let mut objects = Vec::new();
        let mut prefixes = Vec::new();
        for e in &entries {
            match e {
                Entry::Obj(o) => objects.push(s3::ObjectRow { key: &o.key, mtime: o.mtime, etag: o.etag.clone(), size: o.size }),
                Entry::Prefix(p) => prefixes.push(p.as_str()),
            }
        }
        Ok(local(s3::list_xml(bucket, &p, &objects, &prefixes, truncated, entries.last().map(Entry::name))))
    }

    async fn list_uploads(&self, bucket: &str, q: &Query) -> Result<GResp, S3Error> {
        let p = s3::uploads_params(q)?;
        let mut query = format!("uploads&encoding-type=url&max-uploads={}", p.max);
        for (name, v) in [("prefix", p.prefix), ("delimiter", p.delimiter), ("key-marker", p.key_marker), ("upload-id-marker", p.id_marker)] {
            if !v.is_empty() {
                query.push_str(&format!("&{name}={}", uri_encode(v, false)));
            }
        }
        let (entries, truncated, next) = if p.max == 0 {
            (Vec::new(), false, None)
        } else {
            let bodies = self.gather(&format!("/{bucket}"), &query).await?;
            let mut lists = Vec::with_capacity(bodies.len());
            for (n, b) in self.nodes.iter().zip(&bodies) {
                lists.push(parse_uploads(b).map_err(|_| {
                    n.warn("sent an upload listing the gateway couldn't read");
                    slow_down()
                })?);
            }
            merge_uploads(lists, p.max)
        };
        let mut uploads = Vec::new();
        let mut prefixes = Vec::new();
        for e in &entries {
            match e {
                UpEntry::Up(u) => uploads.push(s3::UploadRow { key: &u.key, id: &u.id, initiated: u.initiated, checksum: u.checksum.clone() }),
                UpEntry::Prefix(p) => prefixes.push(p.as_str()),
            }
        }
        Ok(local(s3::uploads_xml(bucket, &p, &uploads, &prefixes, truncated, next.as_ref().map(|(k, i)| (k.as_str(), i.as_str())))))
    }
}

pub async fn handle(gw: Arc<Gateway>, req: Request<Incoming>) -> GResp {
    let rid = request_id();
    let method = req.method().clone();
    let raw_path = req.uri().path().to_string();
    let remote = req.extensions().get::<crate::Peer>().map(|p| p.0);
    let ctx = Ctx { rid: rid.clone(), path: &raw_path, head: method == Method::HEAD };
    let started = std::time::Instant::now();
    let mut resp = match crate::ops::endpoint(&raw_path) {
        Some(e) => local(gw.operator(&method, e).await),
        None => match route(&gw, req, &ctx).await {
            Ok(r) => r,
            Err(e) => local(s3::error_response(&e, &ctx)),
        },
    };
    let h = resp.headers_mut();
    // A node's response keeps the node's request id, which matches its log.
    if !h.contains_key("x-amz-request-id") {
        h.insert("x-amz-request-id", HeaderValue::from_str(&rid).expect("request ids are hex"));
    }
    h.insert(header::SERVER, HeaderValue::from_static("tinys3"));
    let id = header_str(resp.headers(), "x-amz-request-id").unwrap_or(&rid).to_string();
    s3::finish(&gw.stats, gw.config.access_log, &id, &method, &raw_path, resp.status(), resp.headers(), started, remote);
    resp
}

impl Gateway {
    /// Asks every node's `/-/health`, in parallel, each within a few seconds.
    async fn probe_nodes(&self) -> Vec<(String, bool)> {
        let probes = self.nodes.iter().map(|n| async move {
            let up = matches!(
                tokio::time::timeout(Duration::from_secs(3), self.call(n, Method::HEAD, "/-/health", "", None)).await,
                Ok(Ok(a)) if a.status == StatusCode::OK
            );
            (n.addr.id.clone(), up)
        });
        join_all(probes).await
    }

    /// `/-/health`, `/-/ready` (every node answers its health check) and `/-/metrics` on a gateway.
    async fn operator(&self, method: &Method, e: crate::ops::Endpoint) -> s3::Resp {
        use crate::ops::{Endpoint, PLAIN, PROMETHEUS, text};
        use std::fmt::Write;
        match e {
            Endpoint::Health => text(method, StatusCode::OK, "ok\n".into(), PLAIN),
            Endpoint::Ready => {
                let down: Vec<String> = self.probe_nodes().await.into_iter().filter(|(_, up)| !up).map(|(id, _)| id).collect();
                if down.is_empty() {
                    text(method, StatusCode::OK, "ready\n".into(), PLAIN)
                } else {
                    text(method, StatusCode::SERVICE_UNAVAILABLE, format!("not ready: no answer from node {}\n", down.join(", ")), PLAIN)
                }
            }
            Endpoint::Metrics if self.config.metrics => {
                let mut extra =
                    String::from("# HELP tinys3_node_up Whether a storage node answered its health check (1) or not (0).\n# TYPE tinys3_node_up gauge\n");
                for (id, up) in self.probe_nodes().await {
                    let _ = writeln!(extra, "tinys3_node_up{{node=\"{id}\"}} {}", up as u8);
                }
                text(method, StatusCode::OK, self.stats.render(&extra), PROMETHEUS)
            }
            Endpoint::Metrics | Endpoint::Unknown => crate::ops::not_found(method),
        }
    }
}

async fn route(gw: &Arc<Gateway>, req: Request<Incoming>, ctx: &Ctx<'_>) -> Result<GResp, S3Error> {
    let raw_query = req.uri().query().unwrap_or("").to_string();
    let a = s3::admit(&gw.config, req.method(), ctx.path, &raw_query, req.headers(), now_ms())?;
    match a.op {
        Op::ListBuckets => Ok(local(s3::list_buckets(&gw.config, gw.started_ms, &a.auth.access_key))),
        Op::Location => Ok(local(s3::location())),
        Op::Versioning => Ok(local(s3::versioning())),
        Op::HeadBucket => gw.head_bucket(&a.bucket, a.access).await,
        Op::ListObjects { v2 } => gw.list_objects(&a.bucket, &a.query, v2).await,
        Op::ListUploads => gw.list_uploads(&a.bucket, &a.query).await,
        Op::DeleteObjects | Op::DeleteObject => gw.fan_out(req, &a).await,
        Op::GetObject | Op::HeadObject => gw.read(req).await,
        Op::PutObject => gw.put(req, &a).await,
        Op::CopyObject => gw.copy(req).await,
        Op::UploadPartCopy => gw.copy_part(req, &a).await,
        Op::CreateUpload => gw.create_upload(req).await,
        Op::UploadPart | Op::ListParts | Op::AbortUpload => gw.to_upload(req, &a).await,
        Op::CompleteUpload => gw.complete(req, &a).await,
    }
}

/// The node, by position, whose id prefixes an upload id ("node1.0123...").
fn upload_node<'a>(ids: impl Iterator<Item = &'a str>, upload_id: &str) -> Option<usize> {
    let (prefix, _) = upload_id.split_once('.')?;
    ids.into_iter().position(|id| id == prefix)
}

// ---- Merging listings ----

#[derive(Debug, Default, Clone, PartialEq)]
pub(crate) struct Obj {
    pub key: String,
    pub mtime: i64,
    pub etag: String,
    pub size: u64,
}

/// One node's page of a listing.
#[derive(Debug, Default)]
pub(crate) struct NodeListing {
    pub objects: Vec<Obj>,
    pub prefixes: Vec<String>,
    pub truncated: bool,
    /// Where the node would continue: its last entry.
    pub next: Option<String>,
}

#[derive(Debug, PartialEq)]
pub(crate) enum Entry {
    Obj(Obj),
    Prefix(String),
}

impl Entry {
    pub(crate) fn name(&self) -> &str {
        match self {
            Entry::Obj(o) => &o.key,
            Entry::Prefix(p) => p,
        }
    }
}

/// Parses a node's ListObjectsV2 answer, which the gateway asks for with `encoding-type=url`.
pub(crate) fn parse_list(body: &[u8]) -> Result<NodeListing, S3Error> {
    let mut l = NodeListing::default();
    let mut cur = Obj::default();
    let decode = |t: &str| uri_decode(t).ok_or_else(s3::malformed);
    s3::walk_xml(body, 4, |p, text| {
        match p {
            [b"ListBucketResult", b"IsTruncated"] => l.truncated = text.trim() == "true",
            [b"ListBucketResult", b"NextContinuationToken"] => {
                l.next = Some(B64URL.decode(text.trim()).ok().and_then(|b| String::from_utf8(b).ok()).ok_or_else(s3::malformed)?)
            }
            [b"ListBucketResult", b"Contents", b"Key"] => cur.key = decode(text)?,
            [b"ListBucketResult", b"Contents", b"LastModified"] => cur.mtime = parse_iso8601(text.trim()).ok_or_else(s3::malformed)?,
            [b"ListBucketResult", b"Contents", b"ETag"] => cur.etag = std::mem::take(text),
            [b"ListBucketResult", b"Contents", b"Size"] => cur.size = text.trim().parse().map_err(|_| s3::malformed())?,
            [b"ListBucketResult", b"Contents"] => l.objects.push(std::mem::take(&mut cur)),
            [b"ListBucketResult", b"CommonPrefixes", b"Prefix"] => l.prefixes.push(decode(text)?),
            _ => {}
        }
        Ok(())
    })?;
    Ok(l)
}

/// Merges the nodes' pages into one page of at most `max` entries in key order. A key on two nodes appears once,
/// as its newest copy; a common prefix appears once. When a node's page was cut short, nothing past its last
/// entry is shown, since that node may hold more keys before the other nodes' later entries.
pub(crate) fn merge_lists(lists: Vec<NodeListing>, max: usize) -> (Vec<Entry>, bool) {
    let mut bound: Option<String> = None;
    let mut all = Vec::new();
    for l in lists {
        if l.truncated {
            let last = l.next.or_else(|| l.objects.last().map(|o| o.key.clone()).max(l.prefixes.last().cloned()));
            if let Some(n) = last
                && bound.as_ref().is_none_or(|b| n < *b)
            {
                bound = Some(n);
            }
        }
        all.extend(l.objects.into_iter().map(Entry::Obj));
        all.extend(l.prefixes.into_iter().map(Entry::Prefix));
    }
    // Stable, so of two equal names the earlier node's comes first.
    all.sort_by(|a, b| a.name().cmp(b.name()));
    let mut out: Vec<Entry> = Vec::with_capacity(all.len().min(max + 1));
    for e in all {
        if bound.as_deref().is_some_and(|b| e.name() > b) {
            break;
        }
        match (out.last_mut(), e) {
            (Some(Entry::Obj(kept)), Entry::Obj(o)) if kept.key == o.key => {
                if o.mtime > kept.mtime {
                    *kept = o;
                }
            }
            (Some(last), e) if last.name() == e.name() => {}
            (_, e) => out.push(e),
        }
    }
    let truncated = bound.is_some() || out.len() > max;
    out.truncate(max);
    (out, truncated)
}

#[derive(Debug, Default, Clone, PartialEq)]
pub(crate) struct Up {
    pub key: String,
    pub id: String,
    pub initiated: i64,
    pub checksum: Option<(String, String)>,
}

#[derive(Debug, Default)]
pub(crate) struct NodeUploads {
    pub uploads: Vec<Up>,
    pub prefixes: Vec<String>,
    pub truncated: bool,
    pub next: Option<(String, String)>,
}

#[derive(Debug, PartialEq)]
pub(crate) enum UpEntry {
    Up(Up),
    Prefix(String),
}

impl UpEntry {
    fn pos(&self) -> (&str, &str) {
        match self {
            UpEntry::Up(u) => (&u.key, &u.id),
            UpEntry::Prefix(p) => (p, ""),
        }
    }
}

pub(crate) fn parse_uploads(body: &[u8]) -> Result<NodeUploads, S3Error> {
    let mut l = NodeUploads::default();
    let mut cur = Up::default();
    let (mut alg, mut kind) = (None, None);
    let (mut next_key, mut next_id) = (None, String::new());
    let decode = |t: &str| uri_decode(t).ok_or_else(s3::malformed);
    s3::walk_xml(body, 4, |p, text| {
        match p {
            [b"ListMultipartUploadsResult", b"IsTruncated"] => l.truncated = text.trim() == "true",
            [b"ListMultipartUploadsResult", b"NextKeyMarker"] => next_key = Some(decode(text)?),
            [b"ListMultipartUploadsResult", b"NextUploadIdMarker"] => next_id = std::mem::take(text),
            [b"ListMultipartUploadsResult", b"Upload", b"Key"] => cur.key = decode(text)?,
            [b"ListMultipartUploadsResult", b"Upload", b"UploadId"] => cur.id = std::mem::take(text),
            [b"ListMultipartUploadsResult", b"Upload", b"Initiated"] => cur.initiated = parse_iso8601(text.trim()).ok_or_else(s3::malformed)?,
            [b"ListMultipartUploadsResult", b"Upload", b"ChecksumAlgorithm"] => alg = Some(std::mem::take(text)),
            [b"ListMultipartUploadsResult", b"Upload", b"ChecksumType"] => kind = Some(std::mem::take(text)),
            [b"ListMultipartUploadsResult", b"Upload"] => {
                cur.checksum = alg.take().zip(kind.take());
                l.uploads.push(std::mem::take(&mut cur));
            }
            [b"ListMultipartUploadsResult", b"CommonPrefixes", b"Prefix"] => l.prefixes.push(decode(text)?),
            _ => {}
        }
        Ok(())
    })?;
    l.next = next_key.map(|k| (k, next_id));
    Ok(l)
}

/// Merges the nodes' pages of unfinished uploads, in key and upload id order, as [`merge_lists`] does. A page
/// ends at a whole key: if more uploads of its last key may follow, that key moves to the next page (unless it
/// is the only key on the page, which then continues by upload id). Returns the entries, whether the listing is
/// truncated, and the key and upload id to continue after.
pub(crate) fn merge_uploads(lists: Vec<NodeUploads>, max: usize) -> (Vec<UpEntry>, bool, Option<(String, String)>) {
    if max == 0 {
        return (Vec::new(), false, None);
    }
    let mut bound: Option<(String, String)> = None;
    let mut all = Vec::new();
    for l in lists {
        if l.truncated {
            let last = l.next.or_else(|| {
                let u = l.uploads.last().map(|u| (u.key.clone(), u.id.clone()));
                u.max(l.prefixes.last().map(|p| (p.clone(), String::new())))
            });
            if let Some(n) = last
                && bound.as_ref().is_none_or(|b| n < *b)
            {
                bound = Some(n);
            }
        }
        all.extend(l.uploads.into_iter().map(UpEntry::Up));
        all.extend(l.prefixes.into_iter().map(UpEntry::Prefix));
    }
    all.sort_by(|a, b| a.pos().cmp(&b.pos()));
    all.dedup_by(|a, b| a.pos() == b.pos());
    if let Some((bk, bi)) = &bound {
        all.retain(|e| e.pos() <= (bk.as_str(), bi.as_str()));
    }
    let cut = bound.is_some() || all.len() > max;
    let mut whole_key = true;
    if cut && !all.is_empty() {
        let shown = all.len().min(max);
        if let UpEntry::Up(last) = &all[shown - 1] {
            let more_of_key = all.get(shown).is_some_and(|e| e.pos().0 == last.key) || bound.as_ref().is_some_and(|(k, _)| *k == last.key);
            if more_of_key {
                let key = last.key.clone();
                match all[..shown].iter().rposition(|e| e.pos().0 != key) {
                    Some(i) => all.truncate(i + 1),
                    None => whole_key = false,
                }
            }
        }
    }
    all.truncate(max);
    let next = if cut {
        all.last().map(|e| {
            let (k, i) = e.pos();
            (k.to_string(), if whole_key { String::new() } else { i.to_string() })
        })
    } else {
        None
    };
    (all, cut, next)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn obj(key: &str, mtime: i64) -> Obj {
        Obj { key: key.into(), mtime, etag: format!("\"{mtime}\""), size: mtime as u64 }
    }

    fn names(e: &[Entry]) -> Vec<&str> {
        e.iter().map(Entry::name).collect()
    }

    #[test]
    fn merges_listings() {
        // Duplicates keep the newest copy; a shared prefix appears once.
        let a = NodeListing { objects: vec![obj("a", 1), obj("c", 5)], prefixes: vec!["d/".into()], truncated: false, next: None };
        let b = NodeListing { objects: vec![obj("b", 1), obj("c", 7)], prefixes: vec!["d/".into(), "e/".into()], truncated: false, next: None };
        let (e, t) = merge_lists(vec![a, b], 10);
        assert_eq!(names(&e), ["a", "b", "c", "d/", "e/"]);
        assert_eq!(e[2], Entry::Obj(obj("c", 7)));
        assert!(!t);
        // Equal times: the first node's copy.
        let a = NodeListing { objects: vec![Obj { etag: "first".into(), ..obj("k", 3) }], ..Default::default() };
        let b = NodeListing { objects: vec![Obj { etag: "second".into(), ..obj("k", 3) }], ..Default::default() };
        let (e, _) = merge_lists(vec![a, b], 10);
        assert!(matches!(&e[0], Entry::Obj(o) if o.etag == "first"));
    }

    #[test]
    fn merge_truncation() {
        // More entries than max across nodes, none truncated: cut at max.
        let a = NodeListing { objects: vec![obj("a", 1), obj("c", 1)], ..Default::default() };
        let b = NodeListing { objects: vec![obj("b", 1), obj("d", 1)], ..Default::default() };
        let (e, t) = merge_lists(vec![a, b], 3);
        assert_eq!((names(&e), t), (vec!["a", "b", "c"], true));
        // Exactly max: not truncated.
        let a = NodeListing { objects: vec![obj("a", 1)], ..Default::default() };
        let b = NodeListing { objects: vec![obj("b", 1)], ..Default::default() };
        assert!(!merge_lists(vec![a, b], 2).1);
        // Node a stopped at "b" (it may hold "c"), so node b's "d" can't be shown yet, even with room.
        let a = NodeListing { objects: vec![obj("a", 1), obj("b", 1)], truncated: true, next: Some("b".into()), ..Default::default() };
        let b = NodeListing { objects: vec![obj("b", 2), obj("d", 1)], ..Default::default() };
        let (e, t) = merge_lists(vec![a, b], 2);
        assert_eq!((names(&e), t), (vec!["a", "b"], true));
        assert_eq!(e[1], Entry::Obj(obj("b", 2)));
        // Both truncated: the lower bound wins; a prefix can be the bound.
        let a = NodeListing { prefixes: vec!["p/".into(), "q/".into()], truncated: true, next: Some("q/".into()), ..Default::default() };
        let b = NodeListing { objects: vec![obj("p0", 1), obj("p1", 1)], truncated: true, next: Some("p1".into()), ..Default::default() };
        let (e, t) = merge_lists(vec![a, b], 2);
        assert_eq!((names(&e), t), (vec!["p/", "p0"], true));
        let a = NodeListing { prefixes: vec!["p/".into(), "q/".into()], truncated: true, next: Some("q/".into()), ..Default::default() };
        let b = NodeListing { objects: vec![obj("p0", 1), obj("p1", 1)], truncated: true, next: Some("p1".into()), ..Default::default() };
        let (e, t) = merge_lists(vec![a, b], 5);
        assert_eq!((names(&e), t), (vec!["p/", "p0", "p1"], true));
        // A truncated node with no token falls back to its last entry.
        let a = NodeListing { objects: vec![obj("m", 1)], truncated: true, ..Default::default() };
        let b = NodeListing { objects: vec![obj("n", 1)], ..Default::default() };
        assert_eq!(names(&merge_lists(vec![a, b], 5).0), ["m"]);
        // Nothing at all.
        let (e, t) = merge_lists(vec![NodeListing::default(), NodeListing::default()], 5);
        assert!(e.is_empty() && !t);
    }

    #[test]
    fn parses_node_listing() {
        let xml = br#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Name>b</Name><Prefix></Prefix><KeyCount>2</KeyCount><MaxKeys>2</MaxKeys><EncodingType>url</EncodingType><IsTruncated>true</IsTruncated><NextContinuationToken>ZC8</NextContinuationToken><Contents><Key>a%20%26b</Key><LastModified>2026-12-18T06:09:57.123Z</LastModified><ETag>&quot;abc&quot;</ETag><Size>42</Size><StorageClass>STANDARD</StorageClass></Contents><CommonPrefixes><Prefix>d/</Prefix></CommonPrefixes></ListBucketResult>"#;
        let l = parse_list(xml).unwrap();
        assert!(l.truncated);
        assert_eq!(l.next.as_deref(), Some("d/"));
        assert_eq!(l.objects, vec![Obj { key: "a &b".into(), mtime: parse_iso8601("2026-12-18T06:09:57.123Z").unwrap(), etag: "\"abc\"".into(), size: 42 }]);
        assert_eq!(l.prefixes, ["d/"]);
        assert!(parse_list(b"<ListBucketResult><Contents><Size>x</Size></Contents></ListBucketResult>").is_err());
        assert!(parse_list(b"<!DOCTYPE x><ListBucketResult/>").is_err());
    }

    fn up(key: &str, id: &str) -> Up {
        Up { key: key.into(), id: id.into(), initiated: 1, checksum: None }
    }

    fn poss(e: &[UpEntry]) -> Vec<(String, String)> {
        e.iter().map(|e| (e.pos().0.to_string(), e.pos().1.to_string())).collect()
    }

    fn pairs(v: &[(&str, &str)]) -> Vec<(String, String)> {
        v.iter().map(|(a, b)| (a.to_string(), b.to_string())).collect()
    }

    #[test]
    fn merges_upload_listings() {
        let a = NodeUploads { uploads: vec![up("a", "n1.1"), up("c", "n1.2")], ..Default::default() };
        let b = NodeUploads { uploads: vec![up("a", "n2.1"), up("b", "n2.2")], prefixes: vec!["p/".into()], ..Default::default() };
        let (e, t, n) = merge_uploads(vec![a, b], 10);
        assert_eq!(poss(&e), pairs(&[("a", "n1.1"), ("a", "n2.1"), ("b", "n2.2"), ("c", "n1.2"), ("p/", "")]));
        assert!(!t && n.is_none());
        // A page never splits a key: "a" has two uploads and max is 3, so the page ends after "b".
        let a = NodeUploads { uploads: vec![up("a", "n1.1"), up("b", "n1.2"), up("c", "n1.3")], ..Default::default() };
        let b = NodeUploads { uploads: vec![up("c", "n2.1")], ..Default::default() };
        let (e, t, n) = merge_uploads(vec![a, b], 3);
        assert_eq!(poss(&e), pairs(&[("a", "n1.1"), ("b", "n1.2")]));
        assert!(t);
        assert_eq!(n, Some(("b".into(), String::new())));
        // A node cut short inside key "c": "c" waits for the next page.
        let a = NodeUploads { uploads: vec![up("b", "n1.1"), up("c", "n1.2")], truncated: true, next: Some(("c".into(), "n1.2".into())), ..Default::default() };
        let b = NodeUploads { uploads: vec![up("a", "n2.1")], ..Default::default() };
        let (e, t, n) = merge_uploads(vec![a, b], 10);
        assert_eq!(poss(&e), pairs(&[("a", "n2.1"), ("b", "n1.1")]));
        assert_eq!((t, n), (true, Some(("b".into(), String::new()))));
        // One key with more uploads than fit: it has to continue by upload id.
        let a = NodeUploads { uploads: vec![up("k", "n1.1"), up("k", "n1.2")], ..Default::default() };
        let b = NodeUploads { uploads: vec![up("k", "n2.1")], ..Default::default() };
        let (e, t, n) = merge_uploads(vec![a, b], 2);
        assert_eq!(poss(&e), pairs(&[("k", "n1.1"), ("k", "n1.2")]));
        assert_eq!((t, n), (true, Some(("k".into(), "n1.2".into()))));
        // A last entry that is a prefix ends a page cleanly.
        let a = NodeUploads { prefixes: vec!["p/".into(), "q/".into()], ..Default::default() };
        let (e, t, n) = merge_uploads(vec![a], 1);
        assert_eq!((poss(&e), t, n), (pairs(&[("p/", "")]), true, Some(("p/".into(), String::new()))));
    }

    #[test]
    fn parses_upload_listing() {
        let xml = br#"<ListMultipartUploadsResult><Bucket>b</Bucket><KeyMarker></KeyMarker><UploadIdMarker></UploadIdMarker><NextKeyMarker>k%20</NextKeyMarker><NextUploadIdMarker>node1.ab</NextUploadIdMarker><IsTruncated>true</IsTruncated><Upload><Key>k%20</Key><UploadId>node1.ab</UploadId><Initiated>2026-12-18T06:09:57.000Z</Initiated><ChecksumAlgorithm>CRC32</ChecksumAlgorithm><ChecksumType>COMPOSITE</ChecksumType></Upload><Upload><Key>z</Key><UploadId>node1.cd</UploadId><Initiated>2026-12-18T06:09:57.000Z</Initiated></Upload></ListMultipartUploadsResult>"#;
        let l = parse_uploads(xml).unwrap();
        assert!(l.truncated);
        assert_eq!(l.next, Some(("k ".into(), "node1.ab".into())));
        assert_eq!(l.uploads[0].checksum, Some(("CRC32".into(), "COMPOSITE".into())));
        assert_eq!((l.uploads[1].key.as_str(), l.uploads[1].checksum.as_ref()), ("z", None));
    }

    #[test]
    fn routes_upload_ids() {
        let ids = ["node1", "node2", "n-3"];
        assert_eq!(upload_node(ids.into_iter(), "node2.0123456789abcdef0123456789abcdef"), Some(1));
        assert_eq!(upload_node(ids.into_iter(), "n-3.00"), Some(2));
        assert_eq!(upload_node(ids.into_iter(), "node9.00"), None);
        assert_eq!(upload_node(ids.into_iter(), "0123456789abcdef0123456789abcdef"), None);
        assert_eq!(upload_node(ids.into_iter(), "../../etc"), None);
        assert_eq!(upload_node(ids.into_iter(), ""), None);
        assert_eq!(upload_node(ids.into_iter(), ".node1"), None);
    }

    #[test]
    fn locates_newest() {
        let p = |m: Option<i64>| Some(Probe { mtime: m, available: 0, size: None });
        let l = Located(vec![p(Some(5)), None, p(Some(9)), p(Some(9))]);
        assert_eq!(l.newest(), Some((2, 9)));
        assert!(l.failed());
        assert_eq!(l.copies().count(), 3);
        let l = Located(vec![p(None), p(None)]);
        assert_eq!(l.newest(), None);
        assert!(!l.failed());
    }

    #[test]
    fn signed_header_detection() {
        let mut h = HeaderMap::new();
        h.insert(
            "authorization",
            HeaderValue::from_static("AWS4-HMAC-SHA256 Credential=a/b/c/s3/aws4_request, SignedHeaders=expect;host;x-amz-date, Signature=00"),
        );
        assert!(signs_header(&h, "", "expect"));
        assert!(!signs_header(&h, "", "range"));
        assert!(signs_header(&HeaderMap::new(), "X-Amz-SignedHeaders=expect%3Bhost&X-Amz-Signature=0", "expect"));
        assert!(!signs_header(&HeaderMap::new(), "X-Amz-SignedHeaders=host", "expect"));
    }

    /// A node that takes a forwarded body and then never answers must not hang the client's request: once the
    /// body is through, the response head has HEAD_TIMEOUT to come, as for requests without a body.
    #[tokio::test]
    async fn streamed_upload_to_a_silent_node_times_out() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let node = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let node_port = node.local_addr().unwrap().port();
        tokio::spawn(async move {
            loop {
                let (mut c, _) = node.accept().await.unwrap();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    loop {
                        let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") else {
                            match c.read(&mut chunk).await {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                            continue;
                        };
                        let head = String::from_utf8_lossy(&buf[..end]).to_ascii_lowercase();
                        buf.drain(..end + 4);
                        if head.starts_with("head ") {
                            let answer = "HTTP/1.1 404 Not Found\r\nx-tinys3-node: node1\r\nx-tinys3-available: 1000000\r\ncontent-length: 0\r\n\r\n";
                            c.write_all(answer.as_bytes()).await.unwrap();
                        } else {
                            // Read the body, then hold the connection without answering.
                            let mut rest = [0u8; 64];
                            while c.read(&mut rest).await.is_ok_and(|n| n > 0) {}
                            return;
                        }
                    }
                });
            }
        });
        let config = format!(
            "listen = \"127.0.0.1:1\"\nbuckets = [\"tare\"]\n[gateway_key]\naccess_key = \"GATEWAYKEY0000001\"\nsecret_key = \"gatewaysecret-0123456789abcdefghijk\"\n\
             [[nodes]]\nid = \"node1\"\nurl = \"http://127.0.0.1:{node_port}\"\n\
             [[keys]]\naccess_key = \"TESTACCESSKEY0001\"\nsecret_key = \"testsecretkey-0123456789abcdefghijklmn\"\nread_write = [\"tare\"]\n"
        );
        let gw = Arc::new(Gateway::new(Config::parse_as(&config, crate::config::Role::Gateway).unwrap()).unwrap());
        let front = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let front_port = front.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (c, _) = front.accept().await.unwrap();
            let svc = hyper::service::service_fn(move |req| {
                let gw = gw.clone();
                async move { Ok::<_, std::convert::Infallible>(handle(gw, req).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new().serve_connection(hyper_util::rt::TokioIo::new(c), svc).await;
        });
        let mut h = HeaderMap::new();
        h.insert(header::HOST, HeaderValue::from_str(&format!("127.0.0.1:{front_port}")).unwrap());
        crate::auth::sign("TESTACCESSKEY0001", "testsecretkey-0123456789abcdefghijklmn", "PUT", "/tare/k", "", &mut h, "UNSIGNED-PAYLOAD", now_ms());
        let mut req = String::from("PUT /tare/k HTTP/1.1\r\ncontent-length: 5\r\n");
        for (k, v) in &h {
            req += &format!("{k}: {}\r\n", v.to_str().unwrap());
        }
        req += "\r\nhello";
        let mut c = tokio::net::TcpStream::connect(("127.0.0.1", front_port)).await.unwrap();
        c.write_all(req.as_bytes()).await.unwrap();
        let mut answer = [0u8; 64];
        let n = tokio::time::timeout(HEAD_TIMEOUT * 3, c.read(&mut answer)).await.expect("the gateway answers in time").unwrap();
        assert!(answer[..n].starts_with(b"HTTP/1.1 503"), "{}", String::from_utf8_lossy(&answer[..n]));
    }
}
