//! The gateway's HTTP/1.1 client to its storage nodes: a small pool of kept-alive connections per node, over
//! plain TCP or TLS. A connection goes back to its pool only once the response body has been read to the end,
//! so a pooled connection is always idle; idle ones are dropped after 20 seconds, before nodes close them.

use crate::config::NodeAddr;
use bytes::{Bytes, BytesMut};
use hyper::body::{Body as HttpBody, Frame, Incoming, SizeHint};
use hyper::client::conn::http1::{self, SendRequest};
use hyper::header::HeaderValue;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use std::io;
use std::pin::Pin;
use std::sync::atomic::{AtomicI64, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::Notify;
use tokio::time::Sleep;
use tokio_rustls::TlsConnector;

/// Nodes close connections idle for 30 seconds; the gateway stops reusing them well before.
const IDLE_REUSE: Duration = Duration::from_secs(20);
/// Idle connections kept per node. More are opened under load and closed when they finish.
const MAX_IDLE: usize = 32;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// A node that stops sending a response body for this long is cut off.
const BODY_IDLE: Duration = Duration::from_secs(60);
/// Bound on hyper's read buffer per connection.
const MAX_BUF: usize = 64 * 1024;

/// A request body sent to a node: nothing, a buffer, or the client's body streamed through.
pub enum ReqBody {
    Empty,
    Full(Option<Bytes>),
    /// A client's body passed through, and a signal raised once it has all been read.
    Stream(Incoming, Arc<Notify>),
    /// Another node's response body passed through (a copy between nodes), with the same signal.
    Relay(Box<NodeBody>, Arc<Notify>),
}

impl ReqBody {
    pub fn full(b: Bytes) -> ReqBody {
        if b.is_empty() { ReqBody::Empty } else { ReqBody::Full(Some(b)) }
    }

    pub fn stream(b: Incoming) -> ReqBody {
        ReqBody::Stream(b, Arc::new(Notify::new()))
    }

    pub fn relay(b: NodeBody) -> ReqBody {
        ReqBody::Relay(Box::new(b), Arc::new(Notify::new()))
    }

    /// For a streamed body, what's notified once all of it has been sent on.
    pub fn sent(&self) -> Option<Arc<Notify>> {
        match self {
            ReqBody::Stream(_, done) | ReqBody::Relay(_, done) => Some(done.clone()),
            _ => None,
        }
    }

    /// A copy, if this body can be sent again.
    fn replay(&self) -> Option<ReqBody> {
        match self {
            ReqBody::Empty => Some(ReqBody::Empty),
            ReqBody::Full(b) => Some(ReqBody::Full(b.clone())),
            ReqBody::Stream(..) | ReqBody::Relay(..) => None,
        }
    }
}

impl HttpBody for ReqBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        match self.get_mut() {
            ReqBody::Empty => Poll::Ready(None),
            ReqBody::Full(b) => Poll::Ready(b.take().map(|b| Ok(Frame::data(b)))),
            ReqBody::Stream(s, done) => {
                let r = Pin::new(&mut *s).poll_frame(cx);
                // The sender may stop polling as soon as the body reports its end, so check that too.
                if matches!(r, Poll::Ready(None)) || (r.is_ready() && s.is_end_stream()) {
                    done.notify_one();
                }
                r.map_err(io::Error::other)
            }
            ReqBody::Relay(s, done) => {
                let r = Pin::new(&mut **s).poll_frame(cx);
                if matches!(r, Poll::Ready(None)) || (r.is_ready() && s.is_end_stream()) {
                    done.notify_one();
                }
                r
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            ReqBody::Empty => true,
            ReqBody::Full(b) => b.is_none(),
            ReqBody::Stream(s, _) => s.is_end_stream(),
            ReqBody::Relay(s, _) => s.is_end_stream(),
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            ReqBody::Empty => SizeHint::with_exact(0),
            ReqBody::Full(b) => SizeHint::with_exact(b.as_ref().map_or(0, |b| b.len() as u64)),
            ReqBody::Stream(s, _) => s.size_hint(),
            ReqBody::Relay(s, _) => s.size_hint(),
        }
    }
}

#[derive(Debug)]
pub enum SendError {
    Connect(io::Error),
    Http(hyper::Error),
}

impl SendError {
    /// The client's own request body failed (it disconnected or sent too little), not the node.
    pub fn client_body(&self) -> bool {
        matches!(self, SendError::Http(e) if e.is_user())
    }
}

impl std::fmt::Display for SendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SendError::Connect(e) => write!(f, "can't connect: {e}"),
            SendError::Http(e) => write!(f, "{e}"),
        }
    }
}

/// A storage node as the gateway sees it: where it is, idle connections to it, and the bytes the gateway has
/// promised to uploads now in flight to it.
pub struct Node {
    pub addr: NodeAddr,
    pub host: HeaderValue,
    tls: Option<(TlsConnector, ServerName<'static>)>,
    idle: Mutex<Vec<(SendRequest<ReqBody>, Instant)>>,
    pub reserved: AtomicU64,
    last_warning: AtomicI64,
}

impl Node {
    pub fn new(addr: NodeAddr, tls: Option<TlsConnector>) -> Result<Node, String> {
        let tls = match tls {
            Some(c) => {
                let name =
                    ServerName::try_from(addr.host.clone()).map_err(|_| format!("config: node `{}` host `{}` isn't a valid TLS name", addr.id, addr.host))?;
                Some((c, name))
            }
            None => None,
        };
        let host = HeaderValue::from_str(&addr.authority).map_err(|_| format!("config: node `{}` has an invalid address", addr.id))?;
        Ok(Node { addr, host, tls, idle: Mutex::new(Vec::new()), reserved: AtomicU64::new(0), last_warning: AtomicI64::new(i64::MIN) })
    }

    /// Logs a problem with this node, at most once every ten seconds so a down node doesn't flood the log.
    pub fn warn(&self, what: &str) {
        let now = crate::util::now_ms();
        let last = self.last_warning.load(Ordering::Relaxed);
        if now.saturating_sub(last) >= 10_000 && self.last_warning.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
            warn!("node {}: {what}", self.addr.id);
        }
    }

    fn checkout(&self) -> Option<SendRequest<ReqBody>> {
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        while let Some((tx, since)) = idle.pop() {
            if since.elapsed() < IDLE_REUSE && !tx.is_closed() {
                return Some(tx);
            }
        }
        None
    }

    fn checkin(&self, tx: SendRequest<ReqBody>) {
        if tx.is_closed() {
            return;
        }
        let mut idle = self.idle.lock().unwrap_or_else(|e| e.into_inner());
        idle.retain(|(t, since)| since.elapsed() < IDLE_REUSE && !t.is_closed());
        if idle.len() < MAX_IDLE {
            idle.push((tx, Instant::now()));
        }
    }

    async fn connect(&self) -> Result<SendRequest<ReqBody>, SendError> {
        let timeout = |what: &str| SendError::Connect(io::Error::new(io::ErrorKind::TimedOut, format!("{what} timed out")));
        let tcp = tokio::time::timeout(CONNECT_TIMEOUT, TcpStream::connect((self.addr.host.as_str(), self.addr.port)))
            .await
            .map_err(|_| timeout("connecting"))?
            .map_err(SendError::Connect)?;
        let _ = tcp.set_nodelay(true);
        let mut b = http1::Builder::new();
        // A node may return up to about 100 metadata headers on top of its own.
        b.max_buf_size(MAX_BUF).max_headers(256);
        match &self.tls {
            None => {
                let (tx, conn) = b.handshake(TokioIo::new(tcp)).await.map_err(SendError::Http)?;
                tokio::spawn(conn);
                Ok(tx)
            }
            Some((connector, name)) => {
                let tls = tokio::time::timeout(CONNECT_TIMEOUT, connector.connect(name.clone(), tcp))
                    .await
                    .map_err(|_| timeout("the TLS handshake"))?
                    .map_err(SendError::Connect)?;
                let (tx, conn) = b.handshake(TokioIo::new(tls)).await.map_err(SendError::Http)?;
                tokio::spawn(conn);
                Ok(tx)
            }
        }
    }

    /// Sends a request, on an idle connection if there is one. A request that never left goes again on another
    /// connection; one without a streamed body that failed on a reused connection before any response is sent
    /// once more on a fresh one (a node may close an idle connection just as it is reused). Every request the
    /// gateway can send again this way is idempotent.
    pub async fn send(self: &Arc<Self>, mut req: Request<ReqBody>) -> Result<Response<NodeBody>, SendError> {
        let mut fresh_only = false;
        loop {
            let pooled = if fresh_only { None } else { self.checkout() };
            let reused = pooled.is_some();
            let mut tx = match pooled {
                Some(tx) => tx,
                None => self.connect().await?,
            };
            if let Err(e) = tx.ready().await {
                if reused {
                    continue;
                }
                return Err(SendError::Http(e));
            }
            let backup = if reused { req.body().replay().map(|b| copy_request(&req, b)) } else { None };
            match tx.try_send_request(req).await {
                Ok(resp) => return Ok(self.wrap(resp, tx)),
                Err(mut e) => {
                    if let Some(r) = e.take_message()
                        && reused
                    {
                        req = r;
                        continue;
                    }
                    match backup {
                        Some(b) if !e.error().is_user() => {
                            req = b;
                            fresh_only = true;
                        }
                        _ => return Err(SendError::Http(e.into_error())),
                    }
                }
            }
        }
    }

    fn wrap(self: &Arc<Self>, resp: Response<Incoming>, tx: SendRequest<ReqBody>) -> Response<NodeBody> {
        resp.map(|inner| {
            let ret = if inner.is_end_stream() {
                self.checkin(tx);
                None
            } else {
                Some((self.clone(), tx))
            };
            NodeBody { inner, ret, idle: None, waiting: false }
        })
    }
}

fn copy_request(req: &Request<ReqBody>, body: ReqBody) -> Request<ReqBody> {
    let mut r = Request::new(body);
    *r.method_mut() = req.method().clone();
    *r.uri_mut() = req.uri().clone();
    *r.headers_mut() = req.headers().clone();
    r
}

/// A node's response body. When it has been read to the end, its connection goes back to the pool; if it is
/// dropped early, the connection is closed.
pub struct NodeBody {
    inner: Incoming,
    ret: Option<(Arc<Node>, SendRequest<ReqBody>)>,
    /// Runs while the gateway waits on the node, not while a slow client leaves the body unread.
    idle: Option<Pin<Box<Sleep>>>,
    waiting: bool,
}

impl NodeBody {
    fn finished(&mut self) {
        if let Some((node, tx)) = self.ret.take() {
            node.checkin(tx);
        }
    }

    /// Reads the whole body, refusing more than `limit` bytes.
    pub async fn collect(mut self, limit: usize) -> io::Result<Bytes> {
        let mut buf = BytesMut::new();
        while let Some(frame) = std::future::poll_fn(|cx| Pin::new(&mut self).poll_frame(cx)).await {
            if let Ok(d) = frame?.into_data() {
                if buf.len() + d.len() > limit {
                    return Err(io::Error::other("the node's response is too large"));
                }
                buf.extend_from_slice(&d);
            }
        }
        Ok(buf.freeze())
    }
}

impl HttpBody for NodeBody {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        let this = self.get_mut();
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(Some(Ok(f))) => {
                this.waiting = false;
                if this.inner.is_end_stream() {
                    this.finished();
                }
                Poll::Ready(Some(Ok(f)))
            }
            Poll::Ready(Some(Err(e))) => {
                this.ret = None;
                Poll::Ready(Some(Err(io::Error::other(e))))
            }
            Poll::Ready(None) => {
                this.finished();
                Poll::Ready(None)
            }
            Poll::Pending => {
                let deadline = tokio::time::Instant::now() + BODY_IDLE;
                let timer = this.idle.get_or_insert_with(|| Box::pin(tokio::time::sleep_until(deadline)));
                if !this.waiting {
                    timer.as_mut().reset(deadline);
                    this.waiting = true;
                }
                if timer.as_mut().poll(cx).is_ready() {
                    this.ret = None;
                    return Poll::Ready(Some(Err(io::Error::new(io::ErrorKind::TimedOut, "the node stopped sending"))));
                }
                Poll::Pending
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

use std::future::Future as _;

/// TLS settings for `https` nodes: the certificates in `ca_file`, or the system's trusted roots.
pub fn tls_connector(ca_file: Option<&std::path::Path>) -> Result<TlsConnector, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    match ca_file {
        Some(path) => {
            let certs = CertificateDer::pem_file_iter(path)
                .and_then(|it| it.collect::<Result<Vec<_>, _>>())
                .map_err(|e| format!("tls: can't read certificates from {}: {e}", path.display()))?;
            let (added, _) = roots.add_parsable_certificates(certs);
            if added == 0 {
                return Err(format!("tls: {} holds no usable CA certificate", path.display()));
            }
        }
        None => {
            let found = rustls_native_certs::load_native_certs();
            roots.add_parsable_certificates(found.certs);
            if roots.is_empty() {
                return Err("tls: found no trusted root certificates on this system; set ca_file".into());
            }
        }
    }
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(crate::tls::provider()))
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("tls: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(TlsConnector::from(Arc::new(config)))
}
