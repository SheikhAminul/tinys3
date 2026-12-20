//! tinys3: a small S3-compatible object store that fills one capped node before using the next.
#![forbid(unsafe_code)]

#[macro_use]
mod log;
mod auth;
mod body;
mod checksum;
mod chunked;
mod client;
mod config;
mod error;
mod gateway;
#[cfg(test)]
mod hardening;
mod multipart;
mod ops;
mod s3;
mod store;
mod tls;
mod util;

use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::future::Future;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::{Semaphore, watch};

/// The client's address, attached to each request for the access log.
#[derive(Clone, Copy)]
pub struct Peer(pub std::net::IpAddr);

/// A client has this long to send a request's headers.
const HEADER_TIMEOUT: Duration = Duration::from_secs(30);
/// Request heads above this size get 431. S3 requests need a few KiB; metadata is capped at 2 KiB.
const MAX_HEAD: usize = 32 * 1024;
/// Upper bound on hyper's read buffer per connection.
const MAX_BUF: usize = 64 * 1024;
/// How long open requests get to finish after a shutdown signal.
const DRAIN: Duration = Duration::from_secs(30);
/// A client has this long to finish the TLS handshake.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);

const USAGE: &str = "usage:
  tinys3 serve --config <file>          run a storage node
  tinys3 gateway --config <file>        run a gateway in front of storage nodes
  tinys3 rebuild-index --data <dir>     rebuild a lost index from the object files
  tinys3 --version";

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let arg = |flag: &str| args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1)).map(PathBuf::from);
    match args.first().map(String::as_str) {
        Some("serve") => match arg("--config") {
            Some(path) => serve(path),
            None => usage(),
        },
        Some("gateway") => match arg("--config") {
            Some(path) => gateway(path),
            None => usage(),
        },
        Some("rebuild-index") => match arg("--data") {
            Some(dir) => match store::rebuild_index(&dir) {
                Ok((n, used)) => {
                    println!("rebuilt the index: {n} object(s), {used} byte(s)");
                    ExitCode::SUCCESS
                }
                Err(e) => fail(&e),
            },
            None => usage(),
        },
        Some("--version") | Some("-V") => {
            println!("tinys3 {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        _ => usage(),
    }
}

fn usage() -> ExitCode {
    eprintln!("{USAGE}");
    ExitCode::from(2)
}

fn fail(msg: &str) -> ExitCode {
    error!("{msg}");
    ExitCode::FAILURE
}

fn serve(path: PathBuf) -> ExitCode {
    let config = match config::Config::load(&path, config::Role::Node) {
        Ok(c) => c,
        Err(e) => return fail(&e),
    };
    log::use_json(config.log_json);
    let opts = store::Options {
        capacity: config.capacity,
        min_free: config.min_free,
        index_cache: config.index_cache,
        max_uploads: config.max_uploads,
        upload_expiry_ms: config.upload_expiry_ms,
    };
    let store = match store::Store::open(&config.data_dir, opts) {
        Ok(s) => s,
        Err(e) => return fail(&e),
    };
    let rt = match runtime(16) {
        Ok(rt) => rt,
        Err(e) => return fail(&e),
    };
    let u = store.usage();
    let detail = format!("({} of {} bytes used)", u.used, u.capacity);
    let app = Arc::new(s3::App { config, store: store.clone(), started_ms: util::now_ms(), stats: Default::default() });
    let code = rt.block_on(run(app, detail));
    drop(rt);
    if code == ExitCode::SUCCESS {
        store.close();
    }
    code
}

fn gateway(path: PathBuf) -> ExitCode {
    let config = match config::Config::load(&path, config::Role::Gateway) {
        Ok(c) => c,
        Err(e) => return fail(&e),
    };
    log::use_json(config.log_json);
    let gw = match gateway::Gateway::new(config) {
        Ok(g) => Arc::new(g),
        Err(e) => return fail(&e),
    };
    // The gateway touches no disk; its blocking pool only resolves node host names.
    let rt = match runtime(4) {
        Ok(rt) => rt,
        Err(e) => return fail(&e),
    };
    let detail = gw.describe();
    rt.block_on(async {
        tokio::spawn(gw.clone().check_nodes());
        run(gw, detail).await
    })
}

/// A few worker threads are plenty: the work is I/O, and each thread costs memory.
fn runtime(blocking: usize) -> Result<tokio::runtime::Runtime, String> {
    let threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(2).min(4);
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(threads)
        .max_blocking_threads(blocking)
        .enable_all()
        .build()
        .map_err(|e| format!("can't start the runtime: {e}"))
}

/// What the listener serves: a storage node or a gateway. Both share the listener, TLS, limits and shutdown.
trait Handler: Send + Sync + 'static {
    type Body: hyper::body::Body<Data = bytes::Bytes, Error = std::io::Error> + Send + 'static;
    fn config(&self) -> &config::Config;
    fn stats(&self) -> &ops::Stats;
    fn call(self: Arc<Self>, req: Request<Incoming>) -> impl Future<Output = Response<Self::Body>> + Send;
}

impl Handler for s3::App {
    type Body = body::Body;
    fn config(&self) -> &config::Config {
        &self.config
    }
    fn stats(&self) -> &ops::Stats {
        &self.stats
    }
    fn call(self: Arc<Self>, req: Request<Incoming>) -> impl Future<Output = Response<body::Body>> + Send {
        s3::handle(self, req)
    }
}

impl Handler for gateway::Gateway {
    type Body = gateway::GwBody;
    fn config(&self) -> &config::Config {
        &self.config
    }
    fn stats(&self) -> &ops::Stats {
        &self.stats
    }
    fn call(self: Arc<Self>, req: Request<Incoming>) -> impl Future<Output = Response<gateway::GwBody>> + Send {
        gateway::handle(self, req)
    }
}

async fn run<H: Handler>(app: Arc<H>, detail: String) -> ExitCode {
    let config = app.config();
    let tls = match config.tls.clone().map(tls::Tls::new).transpose() {
        Ok(t) => t.map(Arc::new),
        Err(e) => return fail(&e),
    };
    let listener = match TcpListener::bind(config.listen).await {
        Ok(l) => l,
        Err(e) => return fail(&format!("can't listen on {}: {e}", config.listen)),
    };
    let scheme = if tls.is_some() { "https" } else { "http" };
    info!("tinys3 {} listening on {scheme}://{} {detail}", env!("CARGO_PKG_VERSION"), config.listen);
    if let Some(tls) = &tls {
        let tls = tls.clone();
        let mut hup = match tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()) {
            Ok(h) => h,
            Err(e) => return fail(&format!("can't install a SIGHUP handler: {e}")),
        };
        tokio::spawn(async move {
            while hup.recv().await.is_some() {
                let tls = tls.clone();
                let _ = tokio::task::spawn_blocking(move || tls.reload()).await;
            }
        });
    }
    let max_connections = config.max_connections;
    let slots = Arc::new(Semaphore::new(max_connections));
    let (stop_tx, stop_rx) = watch::channel(false);
    let shutdown = shutdown_signal();
    tokio::pin!(shutdown);
    loop {
        let permit = tokio::select! {
            _ = &mut shutdown => break,
            p = slots.clone().acquire_owned() => p.expect("the semaphore is never closed"),
        };
        let (stream, peer) = tokio::select! {
            _ = &mut shutdown => break,
            r = listener.accept() => match r {
                Ok(c) => c,
                Err(e) => {
                    // Usually out of file descriptors; back off instead of spinning.
                    warn!("accept failed: {e}");
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    continue;
                }
            },
        };
        let _ = stream.set_nodelay(true);
        let app = app.clone();
        let stop = stop_rx.clone();
        let tls = tls.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let _open = Open::new(app.clone());
            let peer = Peer(peer.ip().to_canonical());
            match tls {
                None => serve_connection(app, stream, stop, peer).await,
                Some(tls) => {
                    // Failed and slow handshakes are dropped quietly: they are scanners or broken clients.
                    if let Ok(Ok(stream)) = tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.acceptor.accept(stream)).await {
                        serve_connection(app, stream, stop, peer).await;
                    }
                }
            }
        });
    }
    info!("shutting down; letting open requests finish");
    drop(listener);
    let _ = stop_tx.send(true);
    let all = max_connections as u32;
    if tokio::time::timeout(DRAIN, slots.acquire_many(all)).await.is_err() {
        warn!("some requests were still running after {}s and were cut off", DRAIN.as_secs());
    }
    ExitCode::SUCCESS
}

/// Counts a connection as open for as long as it lives.
struct Open<H: Handler>(Arc<H>);

impl<H: Handler> Open<H> {
    fn new(app: Arc<H>) -> Self {
        app.stats().connections.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Open(app)
    }
}

impl<H: Handler> Drop for Open<H> {
    fn drop(&mut self) {
        self.0.stats().connections.fetch_sub(1, std::sync::atomic::Ordering::Relaxed);
    }
}

async fn serve_connection<H: Handler, S>(app: Arc<H>, stream: S, mut stop: watch::Receiver<bool>, peer: Peer)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    if *stop.borrow() {
        return;
    }
    let svc = service_fn(move |mut req: Request<Incoming>| {
        req.extensions_mut().insert(peer);
        let app = app.clone();
        let has_body = !hyper::body::Body::is_end_stream(req.body());
        async move {
            let mut resp = app.call(req).await;
            // A refusal may come before the body is read, and then the connection can't carry another request:
            // say so, or a client may send its next request on it and get no answer.
            if has_body && (resp.status().is_client_error() || resp.status().is_server_error()) {
                resp.headers_mut().insert(hyper::header::CONNECTION, hyper::header::HeaderValue::from_static("close"));
            }
            Ok::<_, std::convert::Infallible>(resp)
        }
    });
    let conn = http1::Builder::new()
        .timer(TokioTimer::new())
        .header_read_timeout(HEADER_TIMEOUT)
        .max_header_size(MAX_HEAD)
        .max_buf_size(MAX_BUF)
        .keep_alive(true)
        .serve_connection(TokioIo::new(stream), svc);
    tokio::pin!(conn);
    tokio::select! {
        _ = conn.as_mut() => {}
        _ = stop.changed() => {
            conn.as_mut().graceful_shutdown();
            let _ = conn.await;
        }
    }
}

async fn shutdown_signal() {
    use tokio::signal::unix::{SignalKind, signal};
    let mut term = signal(SignalKind::terminate()).expect("can install a SIGTERM handler");
    let mut int = signal(SignalKind::interrupt()).expect("can install a SIGINT handler");
    tokio::select! {
        _ = term.recv() => {}
        _ = int.recv() => {}
    }
}

#[cfg(test)]
mod robustness {
    //! Random and mutated input must never panic: with `panic = "abort"`, a panic would stop the whole server.
    use bytes::Bytes;

    struct Rng(u64);
    impl Rng {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }
        fn bytes(&mut self, n: usize, alphabet: &[u8]) -> Vec<u8> {
            (0..n).map(|_| alphabet[(self.next() % alphabet.len() as u64) as usize]).collect()
        }
    }

    const CHUNK_ALPHABET: &[u8] = b"0123456789abcdefABCDEF;=\r\n:xz-chunksignature";

    #[test]
    fn chunk_decoder_never_panics() {
        let valid = b"5\r\nhello\r\n3\r\nabc\r\n0\r\nx-amz-checksum-crc32:AAAAAA==\r\n\r\n".to_vec();
        let mut rng = Rng(0x9e3779b97f4a7c15);
        for round in 0..20_000 {
            let mut input = if round % 2 == 0 {
                valid.clone()
            } else {
                {
                    let n = (rng.next() % 200) as usize;
                    rng.bytes(n, CHUNK_ALPHABET)
                }
            };
            for _ in 0..(rng.next() % 4) {
                if !input.is_empty() {
                    let i = (rng.next() % input.len() as u64) as usize;
                    input[i] = CHUNK_ALPHABET[(rng.next() % CHUNK_ALPHABET.len() as u64) as usize];
                }
            }
            let trailer = rng.next().is_multiple_of(2);
            let mut d = crate::chunked::ChunkDecoder::new(None, trailer, 64);
            let mut out = Vec::new();
            let mut ok = true;
            let mut rest = &input[..];
            while ok && !rest.is_empty() {
                let n = 1 + (rng.next() % 17) as usize;
                let (a, b) = rest.split_at(n.min(rest.len()));
                ok = d.feed(Bytes::copy_from_slice(a), &mut out).is_ok();
                rest = b;
            }
            if ok {
                let _ = d.finish();
            }
        }
    }

    #[test]
    fn parsers_never_panic() {
        let mut rng = Rng(42);
        let xml_alphabet = b"<>/&;#x0123456789DeleteObjectKeyQuietPartNumberETagChecksumCRC!-[]CDATA \"'=?";
        for _ in 0..20_000 {
            let n = (rng.next() % 120) as usize;
            let xml = rng.bytes(n, xml_alphabet);
            let _ = crate::s3::parse_delete_for_tests(&xml);
            let _ = crate::s3::parse_complete_for_tests(&xml);
            let _ = crate::multipart::PartInfo::decode(&xml);
            let _ = crate::multipart::UploadInfo::decode(&xml);
            let raw = rng.bytes(n, b"%0123456789abcdefABCDEFgz+/ \xc3\xa9");
            if let Ok(s) = std::str::from_utf8(&raw) {
                let _ = crate::util::uri_decode(s);
                let _ = crate::util::parse_amz_date(s);
                let _ = crate::util::parse_size(s);
            }
            let _ = crate::store::Meta::decode(&rng.bytes(n, &(0..=255).collect::<Vec<u8>>()));
        }
    }

    #[test]
    fn auth_header_fuzz_never_panics() {
        let config = crate::config::Config::parse(
            "listen = \"127.0.0.1:1\"\ndata_dir = \"/tmp/x\"\ncapacity = \"1GB\"\nbuckets = [\"b\"]\n[[keys]]\naccess_key = \"AKIAIOSFODNN7EXAMPLE\"\nsecret_key = \"wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY\"\nread_write = [\"bbb\"]\n".replace("\"b\"]", "\"bbb\"]").as_str(),
        )
        .unwrap();
        let base = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature=0000000000000000000000000000000000000000000000000000000000000000";
        let mut rng = Rng(7);
        let alphabet = b"AWS4-HMAC-SHA256 Credential=/,;SignedHeaders=host0123456789abcdefSignature= \t\xc3\xa9";
        for round in 0..20_000 {
            let mut auth = base.as_bytes().to_vec();
            if round % 3 == 0 {
                let n = (rng.next() % 300) as usize;
                auth = rng.bytes(n, alphabet);
            } else {
                for _ in 0..(1 + rng.next() % 6) {
                    let i = (rng.next() % auth.len() as u64) as usize;
                    auth[i] = alphabet[(rng.next() % alphabet.len() as u64) as usize];
                }
            }
            let mut h = hyper::HeaderMap::new();
            if let Ok(v) = hyper::header::HeaderValue::from_bytes(&auth) {
                h.insert("authorization", v);
            }
            h.insert("host", hyper::header::HeaderValue::from_static("x"));
            h.insert("x-amz-date", hyper::header::HeaderValue::from_static("20130524T000000Z"));
            let payloads = ["UNSIGNED-PAYLOAD", "STREAMING-UNSIGNED-PAYLOAD-TRAILER", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD", "zz", "STREAMING-x"];
            h.insert("x-amz-content-sha256", hyper::header::HeaderValue::from_static(payloads[round % payloads.len()]));
            let n = (rng.next() % 80) as usize;
            let q = String::from_utf8_lossy(&rng.bytes(n, b"X-Amz-Signature=&%2F0aZ")).into_owned();
            let _ = crate::auth::verify(&config, "GET", "/bbb/k%2", &q, &h, 1_369_353_600_000);
            let _ = crate::auth::verify(&config, "GET", "/bbb/k", "", &h, 1_369_353_600_000);
        }
    }
}

#[cfg(test)]
mod connection {
    use super::*;

    /// Refuses every request at once, without reading its body, as a node does when it has no room.
    struct Refuser(config::Config, ops::Stats);

    impl Handler for Refuser {
        type Body = body::Body;
        fn config(&self) -> &config::Config {
            &self.0
        }
        fn stats(&self) -> &ops::Stats {
            &self.1
        }
        async fn call(self: Arc<Self>, req: Request<Incoming>) -> Response<body::Body> {
            let status = if req.uri().path() == "/fail" { hyper::StatusCode::INSUFFICIENT_STORAGE } else { hyper::StatusCode::OK };
            let mut r = Response::new(body::Body::full("refused"));
            *r.status_mut() = status;
            r
        }
    }

    /// The server can't keep a connection whose request body it never read, so it must say it closes it: a client
    /// that put the connection back in its pool would see its next request on it fail with no answer.
    #[tokio::test]
    async fn early_answer_to_a_body_says_the_connection_closes() {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let cfg = config::Config::parse(
            "listen = \"127.0.0.1:1\"\ndata_dir = \"/nonexistent\"\ncapacity = \"1MB\"\nbuckets = [\"tare\"]\n\
             [[keys]]\naccess_key = \"TESTACCESSKEY0001\"\nsecret_key = \"testsecretkey-0123456789abcdefghijklmn\"\nread_write = [\"tare\"]\n",
        )
        .unwrap();
        let app = Arc::new(Refuser(cfg, Default::default()));
        for (path, body, closes) in [("/fail", 1_000_000, true), ("/fail", 0, false), ("/ok", 1_000_000, false)] {
            let (mut client, server) = tokio::io::duplex(1 << 16);
            let (_stop_tx, stop_rx) = watch::channel(false);
            tokio::spawn(serve_connection(app.clone(), server, stop_rx, Peer(std::net::Ipv4Addr::LOCALHOST.into())));
            let head = format!("PUT {path} HTTP/1.1\r\nhost: a\r\ncontent-length: {body}\r\n\r\n");
            client.write_all(head.as_bytes()).await.unwrap();
            if body > 0 {
                client.write_all(&[b'x'; 1000]).await.unwrap();
            }
            let mut buf = vec![0u8; 4096];
            let n = tokio::time::timeout(Duration::from_secs(5), client.read(&mut buf)).await.unwrap().unwrap();
            let answer = String::from_utf8_lossy(&buf[..n]).to_ascii_lowercase();
            assert_eq!(answer.contains("connection: close"), closes, "{path} with {body} bytes: {answer}");
        }
    }
}
