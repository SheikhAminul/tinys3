//! Endpoints for operators under `/-/`, which can't clash with a bucket because bucket names never start with
//! `-`: `/-/health` (the process answers), `/-/ready` (it can serve requests) and, with `metrics = true`,
//! `/-/metrics` in the Prometheus text format. They need no signature and reveal nothing about stored objects.

use crate::body::Body;
use hyper::header::{self, HeaderValue};
use hyper::{Method, Response, StatusCode};
use std::fmt::Write;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

/// Counters shared by every connection.
pub struct Stats {
    started: Instant,
    /// Requests by status class: index 1 is 1xx through 5 for 5xx; 0 for anything else.
    requests: [AtomicU64; 6],
    micros: AtomicU64,
    pub connections: AtomicU64,
}

impl Default for Stats {
    fn default() -> Self {
        Stats { started: Instant::now(), requests: Default::default(), micros: AtomicU64::new(0), connections: AtomicU64::new(0) }
    }
}

impl Stats {
    pub fn record(&self, status: u16, micros: u64) {
        let class = (status / 100) as usize;
        self.requests[if (1..=5).contains(&class) { class } else { 0 }].fetch_add(1, Ordering::Relaxed);
        self.micros.fetch_add(micros, Ordering::Relaxed);
    }

    /// The metrics every role has, followed by `extra`.
    pub fn render(&self, extra: &str) -> String {
        let mut s = String::with_capacity(2048);
        let _ = writeln!(s, "# HELP tinys3_build_info The running version.\n# TYPE tinys3_build_info gauge");
        let _ = writeln!(s, "tinys3_build_info{{version=\"{}\"}} 1", env!("CARGO_PKG_VERSION"));
        gauge(&mut s, "tinys3_uptime_seconds", "Seconds since the process started.", self.started.elapsed().as_secs());
        gauge(&mut s, "tinys3_connections_open", "Client connections open now.", self.connections.load(Ordering::Relaxed));
        let _ = writeln!(s, "# HELP tinys3_requests_total Requests answered, by status class.\n# TYPE tinys3_requests_total counter");
        let mut count = 0;
        for (i, class) in ["other", "1xx", "2xx", "3xx", "4xx", "5xx"].iter().enumerate() {
            let n = self.requests[i].load(Ordering::Relaxed);
            count += n;
            let _ = writeln!(s, "tinys3_requests_total{{class=\"{class}\"}} {n}");
        }
        let _ = writeln!(s, "# HELP tinys3_request_duration_seconds Time to answer requests, up to the first byte of the body.");
        let _ = writeln!(s, "# TYPE tinys3_request_duration_seconds summary");
        let micros = self.micros.load(Ordering::Relaxed);
        let _ = writeln!(s, "tinys3_request_duration_seconds_sum {}.{:06}", micros / 1_000_000, micros % 1_000_000);
        let _ = writeln!(s, "tinys3_request_duration_seconds_count {count}");
        s.push_str(extra);
        s
    }
}

pub fn gauge(s: &mut String, name: &str, help: &str, value: u64) {
    let _ = writeln!(s, "# HELP {name} {help}\n# TYPE {name} gauge\n{name} {value}");
}

/// Which operator endpoint a path names, if any.
pub enum Endpoint {
    Health,
    Ready,
    Metrics,
    Unknown,
}

pub fn endpoint(path: &str) -> Option<Endpoint> {
    let rest = path.strip_prefix("/-/")?;
    Some(match rest {
        "health" => Endpoint::Health,
        "ready" => Endpoint::Ready,
        "metrics" => Endpoint::Metrics,
        _ => Endpoint::Unknown,
    })
}

/// A plain-text answer. Anything but GET and HEAD gets 405.
pub fn text(method: &Method, status: StatusCode, body: String, content_type: &'static str) -> Response<Body> {
    let (status, body) =
        if method == Method::GET || method == Method::HEAD { (status, body) } else { (StatusCode::METHOD_NOT_ALLOWED, "method not allowed\n".into()) };
    let len = body.len();
    let mut r = Response::new(if method == Method::HEAD { Body::Empty } else { Body::full(body) });
    *r.status_mut() = status;
    r.headers_mut().insert(header::CONTENT_TYPE, HeaderValue::from_static(content_type));
    r.headers_mut().insert(header::CONTENT_LENGTH, HeaderValue::from(len));
    r.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

pub const PLAIN: &str = "text/plain; charset=utf-8";
pub const PROMETHEUS: &str = "text/plain; version=0.0.4; charset=utf-8";

pub fn not_found(method: &Method) -> Response<Body> {
    text(method, StatusCode::NOT_FOUND, "not found\n".into(), PLAIN)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoints_are_only_under_the_dash_prefix() {
        assert!(matches!(endpoint("/-/health"), Some(Endpoint::Health)));
        assert!(matches!(endpoint("/-/ready"), Some(Endpoint::Ready)));
        assert!(matches!(endpoint("/-/metrics"), Some(Endpoint::Metrics)));
        assert!(matches!(endpoint("/-/x"), Some(Endpoint::Unknown)));
        assert!(endpoint("/health").is_none());
        assert!(endpoint("/bucket/-/health").is_none());
    }

    #[test]
    fn metrics_count_requests_by_class() {
        let s = Stats::default();
        s.record(200, 1500);
        s.record(404, 500);
        s.record(503, 0);
        let out = s.render("");
        assert!(out.contains("tinys3_requests_total{class=\"2xx\"} 1"));
        assert!(out.contains("tinys3_requests_total{class=\"4xx\"} 1"));
        assert!(out.contains("tinys3_requests_total{class=\"5xx\"} 1"));
        assert!(out.contains("tinys3_request_duration_seconds_count 3"));
        assert!(out.contains("tinys3_request_duration_seconds_sum 0.002000"));
    }
}
