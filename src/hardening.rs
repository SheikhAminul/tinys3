//! Long randomized tests. They are ignored by default; run them with `cargo test --release -- --ignored`.
//! `TINYS3_FUZZ_SCALE` multiplies every iteration count (default 1) and `TINYS3_FUZZ_SEED` changes the seed.
//!
//! With `panic = "abort"` in release builds, a panic on any input would stop the whole server, so every parser
//! here must turn bad input into an error. Where an input is valid, the tests also check the result.

use crate::auth::{self, EMPTY_SHA256};
use crate::chunked::ChunkDecoder;
use crate::config::Config;
use crate::gateway::{self, Entry, NodeListing, NodeUploads, UpEntry};
use crate::s3::{self, ListParams, ObjectRow, Query, UploadRow, UploadsParams};
use crate::util;
use bytes::Bytes;
use hmac::{Hmac, KeyInit, Mac};
use hyper::HeaderMap;
use hyper::header::{HeaderName, HeaderValue};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

struct Rng(u64);

impl Rng {
    fn new(salt: u64) -> Rng {
        let seed = std::env::var("TINYS3_FUZZ_SEED").ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(0x5eed_f111_5702_e000);
        Rng((seed ^ salt.wrapping_mul(0x9e37_79b9_7f4a_7c15)) | 1)
    }
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        if n == 0 { 0 } else { (self.next() % n as u64) as usize }
    }
    fn chance(&mut self, one_in: usize) -> bool {
        self.below(one_in) == 0
    }
    fn pick<'a, T>(&mut self, v: &'a [T]) -> &'a T {
        &v[self.below(v.len())]
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.next() as u8).collect()
    }
    fn pick_n(&mut self, n: usize, alphabet: &[u8]) -> Vec<u8> {
        (0..n).map(|_| *self.pick(alphabet)).collect()
    }
    fn string(&mut self, n: usize, alphabet: &[&str]) -> String {
        (0..n).map(|_| *self.pick(alphabet)).collect()
    }
    fn bytes_r(&mut self, lo: usize, n: usize) -> Vec<u8> {
        let n = lo + self.below(n);
        self.bytes(n)
    }
    fn pick_r(&mut self, lo: usize, n: usize, alphabet: &[u8]) -> Vec<u8> {
        let n = lo + self.below(n);
        self.pick_n(n, alphabet)
    }
    fn string_r(&mut self, lo: usize, n: usize, alphabet: &[&str]) -> String {
        let n = lo + self.below(n);
        self.string(n, alphabet)
    }
    /// One random change: a replaced, inserted or removed byte, or a cut.
    fn mutate(&mut self, v: &mut Vec<u8>, alphabet: &[u8]) {
        let i = self.below(v.len() + 1);
        match self.below(5) {
            0 | 1 if !v.is_empty() => {
                let i = i.min(v.len() - 1);
                v[i] = if self.chance(2) { *self.pick(alphabet) } else { self.next() as u8 };
            }
            2 => v.insert(i, *self.pick(alphabet)),
            3 if !v.is_empty() => {
                v.remove(i.min(v.len() - 1));
            }
            _ => v.truncate(i),
        }
    }
}

fn iterations(base: u64) -> u64 {
    let scale = std::env::var("TINYS3_FUZZ_SCALE").ok().and_then(|s| s.parse::<u64>().ok()).unwrap_or(1);
    base * scale.max(1)
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).unwrap();
    m.update(data);
    m.finalize().into_bytes().into()
}

const AK: &str = "AKIAIOSFODNN7EXAMPLE";
const SK: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
const RO: &str = "READONLYKEY000001";
const RO_SK: &str = "readonlysecret-0123456789abcdefghijklm";
/// 2013-05-24T00:00:00Z.
const T: i64 = 1_369_353_600_000;

fn config() -> Config {
    Config::parse(&format!(
        "listen = \"127.0.0.1:1\"\ndata_dir = \"/tmp/x\"\ncapacity = \"1GB\"\nbuckets = [\"bbb\", \"other\"]\n[[keys]]\naccess_key = \"{AK}\"\nsecret_key = \"{SK}\"\nread_write = [\"bbb\"]\n[[keys]]\naccess_key = \"{RO}\"\nsecret_key = \"{RO_SK}\"\nread = [\"*\"]\n"
    ))
    .unwrap()
}

/// SigV4's signing key, computed here independently of auth.rs.
fn signing_key(secret: &str, date: &str) -> [u8; 32] {
    let k = hmac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k = hmac(&k, b"us-east-1");
    let k = hmac(&k, b"s3");
    hmac(&k, b"aws4_request")
}

// ---- aws-chunked ----

struct Signing {
    key: [u8; 32],
    amz_date: String,
    scope: String,
    seed: String,
}

/// A chunk signer for a request signed with `payload`, and what's needed to sign chunks for it.
fn chunk_signer(payload: &str) -> (auth::ChunkSigner, Signing) {
    let mut h = HeaderMap::new();
    h.insert("host", HeaderValue::from_static("x"));
    auth::sign(AK, SK, "PUT", "/bbb/k", "", &mut h, payload, T);
    let a = auth::verify(&config(), "PUT", "/bbb/k", "", &h, T).unwrap();
    let auth = h.get("authorization").unwrap().to_str().unwrap();
    let seed = auth.rsplit_once("Signature=").unwrap().1.to_string();
    let amz_date = util::amz_date(T);
    let scope = format!("{}/us-east-1/s3/aws4_request", &amz_date[..8]);
    (a.chunks.unwrap(), Signing { key: signing_key(SK, &amz_date[..8]), amz_date, scope, seed })
}

/// Encodes `data` as an aws-chunked body cut at `cuts`, with optional chunk signatures and trailers.
fn encode_chunked(data: &[u8], cuts: &[usize], sign: Option<&Signing>, trailers: Option<&[(String, String)]>, rng: &mut Rng) -> Vec<u8> {
    let mut out = Vec::new();
    let mut prev = sign.map(|s| s.seed.clone());
    let chunk = |out: &mut Vec<u8>, piece: &[u8], prev: &mut Option<String>, rng: &mut Rng| {
        let size = if rng.chance(4) { format!("{:X}", piece.len()) } else { format!("{:x}", piece.len()) };
        out.extend_from_slice(size.as_bytes());
        if let (Some(s), Some(p)) = (sign, prev.as_mut()) {
            let sts = format!("AWS4-HMAC-SHA256-PAYLOAD\n{}\n{}\n{}\n{EMPTY_SHA256}\n{}", s.amz_date, s.scope, p, util::hex(&Sha256::digest(piece)));
            let sig = util::hex(&hmac(&s.key, sts.as_bytes()));
            out.extend_from_slice(format!(";chunk-signature={sig}").as_bytes());
            *p = sig;
        }
        out.extend_from_slice(b"\r\n");
        out.extend_from_slice(piece);
        if !piece.is_empty() {
            out.extend_from_slice(b"\r\n");
        }
    };
    let mut start = 0;
    for &c in cuts.iter().chain(std::iter::once(&data.len())) {
        if c > start {
            chunk(&mut out, &data[start..c], &mut prev, rng);
            start = c;
        }
    }
    chunk(&mut out, &[], &mut prev, rng);
    if let Some(t) = trailers {
        let mut canonical = String::new();
        for (n, v) in t {
            out.extend_from_slice(format!("{n}:{v}\r\n").as_bytes());
            canonical.push_str(&format!("{}:{}\n", n.trim().to_ascii_lowercase(), v.trim()));
        }
        if let (Some(s), Some(p)) = (sign, prev.as_ref()) {
            let sts = format!("AWS4-HMAC-SHA256-TRAILER\n{}\n{}\n{}\n{}", s.amz_date, s.scope, p, util::hex(&Sha256::digest(canonical.as_bytes())));
            out.extend_from_slice(format!("x-amz-trailer-signature:{}\r\n", util::hex(&hmac(&s.key, sts.as_bytes()))).as_bytes());
        }
    }
    out.extend_from_slice(b"\r\n");
    out
}

/// Decoded bytes, their count and the trailers.
type Decoded = (Vec<u8>, u64, Vec<(String, String)>);

/// Feeds `body` in random pieces; returns the decoded bytes, the decoded count and the trailers, or an error.
fn decode_chunked(body: &[u8], signer: Option<auth::ChunkSigner>, trailers: bool, limit: u64, rng: &mut Rng) -> Result<Decoded, ()> {
    let mut d = ChunkDecoder::new(signer, trailers, limit);
    let mut out = Vec::new();
    let mut rest = body;
    while !rest.is_empty() {
        let n = match rng.below(4) {
            0 => 1,
            1 => 1 + rng.below(8),
            2 => 1 + rng.below(200),
            _ => 1 + rng.below(5000),
        };
        let (a, b) = rest.split_at(n.min(rest.len()));
        d.feed(Bytes::copy_from_slice(a), &mut out).map_err(|_| ())?;
        if rng.chance(16) {
            d.feed(Bytes::new(), &mut out).map_err(|_| ())?;
        }
        rest = b;
    }
    let n = d.finish().map_err(|_| ())?;
    let data: Vec<u8> = out.concat();
    Ok((data, n, d.trailers.clone()))
}

#[test]
#[ignore]
fn chunked_decoder_random_and_mutated() {
    let mut rng = Rng::new(1);
    let (signed_plain, s_plain) = chunk_signer("STREAMING-AWS4-HMAC-SHA256-PAYLOAD");
    let (signed_trailer, s_trailer) = chunk_signer("STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER");
    let alphabet = b"0123456789abcdefABCDEF;=\r\n:xz-chunksignature \t";
    let (mut valid, mut accepted_mutations) = (0u64, 0u64);
    for round in 0..iterations(2_000_000) {
        let len = match rng.below(10) {
            0 => 0,
            1..=6 => rng.below(64),
            7 | 8 => rng.below(4096),
            _ => rng.below(70_000),
        };
        let data = rng.bytes(len);
        let mut cuts: Vec<usize> = (0..rng.below(6)).map(|_| rng.below(len + 1)).collect();
        cuts.sort_unstable();
        let mode = rng.below(4); // unsigned, unsigned+trailer, signed, signed+trailer
        let trailers: Option<Vec<(String, String)>> = (mode % 2 == 1).then(|| {
            (0..rng.below(3))
                .map(|i| {
                    let name = if rng.chance(2) { format!("x-amz-checksum-crc32{}", ["", "c"][i % 2]) } else { format!("X-Amz-Meta-{i}") };
                    (name, util::hex(&rng.bytes_r(0, 12)))
                })
                .collect()
        });
        let (signer, signing) = match mode {
            2 => (Some(signed_plain.clone()), Some(&s_plain)),
            3 => (Some(signed_trailer.clone()), Some(&s_trailer)),
            _ => (None, None),
        };
        let body = encode_chunked(&data, &cuts, signing, trailers.as_deref(), &mut rng);
        let limit = if rng.chance(8) { rng.below(len + 1) as u64 } else { len as u64 + rng.below(3) as u64 };
        let expect_trailers: Vec<(String, String)> =
            trailers.clone().unwrap_or_default().into_iter().map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string())).collect();

        if round % 2 == 0 {
            // A valid stream decodes to exactly its data, unless it is over the limit.
            let r = decode_chunked(&body, signer.clone(), trailers.is_some(), limit, &mut rng);
            if (len as u64) <= limit {
                let (got, n, t) = r.unwrap_or_else(|_| panic!("valid stream refused: mode {mode} len {len} cuts {cuts:?}"));
                assert_eq!(got, data);
                assert_eq!(n, len as u64);
                assert_eq!(t, expect_trailers);
                valid += 1;
            } else {
                assert!(r.is_err(), "a stream over the limit was accepted");
            }
        } else {
            let mut m = body.clone();
            for _ in 0..1 + rng.below(3) {
                rng.mutate(&mut m, alphabet);
            }
            if let Ok((got, n, t)) = decode_chunked(&m, signer.clone(), trailers.is_some(), limit, &mut rng) {
                assert_eq!(n, got.len() as u64, "the decoded count disagrees with the bytes decoded");
                assert!(n <= limit);
                // A signed stream that still verifies must carry exactly the signed data.
                if signer.is_some() {
                    assert_eq!(got, data, "a changed signed stream decoded to other data: mode {mode}");
                    assert_eq!(t, expect_trailers, "a changed signed stream had other trailers");
                }
                accepted_mutations += 1;
            }
        }
        // Pure noise.
        if round % 8 == 0 {
            let noise = rng.pick_r(0, 300, alphabet);
            let _ = decode_chunked(&noise, signer, rng.chance(2), rng.below(1000) as u64, &mut rng);
        }
    }
    eprintln!("chunked: {valid} valid streams decoded, {accepted_mutations} mutations accepted");
}

// ---- SigV4 ----

/// Decoded, sorted query pairs: two queries with the same pairs mean the same request.
fn query_pairs(raw: &str) -> Option<Vec<(String, String)>> {
    let mut v = Vec::new();
    for p in raw.split('&').filter(|p| !p.is_empty()) {
        let (k, val) = p.split_once('=').unwrap_or((p, ""));
        v.push((util::uri_decode(k)?, util::uri_decode(val)?));
    }
    v.sort();
    Some(v)
}

fn same_value(a: &str, b: &str) -> bool {
    a.split_whitespace().collect::<Vec<_>>() == b.split_whitespace().collect::<Vec<_>>()
}

fn random_path(rng: &mut Rng) -> String {
    let key = rng.string_r(1, 12, &["a", "Z", "0", "/", " ", "+", "%", "é", "~", ".", "-", "_", "&", "=", "?", "*", "😀"]);
    format!("/{}/{}", rng.pick(&["bbb", "other"]), util::uri_encode(&key, true))
}

fn random_query(rng: &mut Rng) -> String {
    let names = ["list-type", "prefix", "delimiter", "uploads", "partNumber", "uploadId", "max-keys", "a b", "é", "response-content-type"];
    let mut q: Vec<String> = Vec::new();
    for _ in 0..rng.below(5) {
        let n = util::uri_encode(rng.pick::<&str>(&names), false);
        let v = util::uri_encode(&rng.string_r(0, 6, &["a", "/", " ", "%", "=", "&", "é", "+"]), false);
        q.push(if v.is_empty() && rng.chance(2) { n } else { format!("{n}={v}") });
    }
    q.join("&")
}

#[test]
#[ignore]
fn sigv4_signed_requests_verify_and_any_change_fails() {
    let c = config();
    let mut rng = Rng::new(2);
    let methods = ["GET", "HEAD", "PUT", "POST", "DELETE"];
    let hdr_alphabet = b"abcxyzABC0123 \t,;:=/\"-";
    let (mut checked, mut equivalent) = (0u64, 0u64);
    for _ in 0..iterations(300_000) {
        let method = *rng.pick(&methods);
        let path = random_path(&mut rng);
        let query = random_query(&mut rng);
        let mut h = HeaderMap::new();
        h.insert("host", HeaderValue::from_static("gw.example:9000"));
        for _ in 0..rng.below(4) {
            let name = rng.pick(&["x-amz-meta-a", "x-amz-meta-b", "content-type", "range", "x-tinys3-if-mtime", "expect"]).to_string();
            let v = String::from_utf8(rng.pick_r(1, 20, b"abc 0123,;=/-")).unwrap();
            if let Ok(v) = HeaderValue::from_str(&v) {
                h.append(HeaderName::from_bytes(name.as_bytes()).unwrap(), v);
            }
        }
        let payload = if rng.chance(2) { "UNSIGNED-PAYLOAD".to_string() } else { util::hex(&Sha256::digest(rng.bytes(4))) };
        auth::sign(AK, SK, method, &path, &query, &mut h, &payload, T);
        let ok = auth::verify(&c, method, &path, &query, &h, T + rng.below(60_000) as i64);
        assert!(ok.is_ok(), "a signed request was refused: {method} {path}?{query}: {:?}", ok.err().map(|e| e.code));

        // Clock skew beyond 15 minutes fails.
        assert!(auth::verify(&c, method, &path, &query, &h, T + 15 * 60_000 + 1 + rng.below(1 << 30) as i64).is_err());

        match rng.below(7) {
            0 => {
                let mut m = method.as_bytes().to_vec();
                let i = rng.below(m.len());
                m[i] = loop {
                    let c = b'A' + rng.below(26) as u8;
                    if c != m[i] {
                        break c;
                    }
                };
                let m = String::from_utf8(m).unwrap();
                assert!(auth::verify(&c, &m, &path, &query, &h, T).is_err(), "method {method} -> {m} still verified");
            }
            1 => {
                let mut p = path.as_bytes().to_vec();
                rng.mutate(&mut p, b"aZ0/%2F+ .~");
                let Ok(p) = String::from_utf8(p) else { continue };
                if p == path {
                    continue;
                }
                if auth::verify(&c, method, &p, &query, &h, T).is_ok() {
                    assert_eq!(util::uri_decode(&p), util::uri_decode(&path), "path {path} -> {p} verified but names another object");
                    equivalent += 1;
                }
            }
            2 => {
                let mut q = query.as_bytes().to_vec();
                rng.mutate(&mut q, b"a=&%20/+X");
                let Ok(q) = String::from_utf8(q) else { continue };
                if q == query {
                    continue;
                }
                if auth::verify(&c, method, &path, &q, &h, T).is_ok() {
                    assert_eq!(query_pairs(&q), query_pairs(&query), "query {query} -> {q} verified but means something else");
                    equivalent += 1;
                }
            }
            3 => {
                // A changed signed header value.
                let names: Vec<HeaderName> = h.keys().filter(|n| *n != "authorization").cloned().collect();
                let name = rng.pick(&names).clone();
                let mut all: Vec<HeaderValue> = h.get_all(&name).iter().cloned().collect();
                let i = rng.below(all.len());
                let mut v = all[i].as_bytes().to_vec();
                rng.mutate(&mut v, hdr_alphabet);
                let Ok(nv) = HeaderValue::from_bytes(&v) else { continue };
                let old = all[i].to_str().unwrap().to_string();
                all[i] = nv.clone();
                let mut t = h.clone();
                t.remove(&name);
                for v in all {
                    t.append(name.clone(), v);
                }
                if auth::verify(&c, method, &path, &query, &t, T).is_ok() {
                    assert!(same_value(&old, nv.to_str().unwrap_or("\u{0}")), "signed header {name}: {old:?} -> {nv:?} still verified");
                    equivalent += 1;
                }
            }
            4 => {
                // A changed signature character.
                let a = h.get("authorization").unwrap().to_str().unwrap().to_string();
                let at = a.rfind("Signature=").unwrap() + "Signature=".len();
                let mut b = a.clone().into_bytes();
                let i = at + rng.below(64);
                b[i] = *rng.pick(b"0123456789abcdefABCDEFxg");
                let changed = String::from_utf8(b).unwrap();
                let mut t = h.clone();
                t.insert("authorization", HeaderValue::from_str(&changed).unwrap());
                if auth::verify(&c, method, &path, &query, &t, T).is_ok() {
                    assert!(changed.eq_ignore_ascii_case(&a), "signature {a} -> {changed} still verified");
                    equivalent += 1;
                }
            }
            5 => {
                // An x-amz header added after signing is refused; another unsigned header is tolerated.
                let mut t = h.clone();
                t.insert("x-amz-meta-smuggled", HeaderValue::from_static("1"));
                assert!(auth::verify(&c, method, &path, &query, &t, T).is_err());
                let mut t = h.clone();
                t.append("x-amz-date", HeaderValue::from_static("20130524T000000Z"));
                assert!(auth::verify(&c, method, &path, &query, &t, T).is_err(), "a second x-amz-date was accepted");
            }
            _ => {
                // Any byte of the Authorization header.
                let a = h.get("authorization").unwrap().as_bytes().to_vec();
                let mut b = a.clone();
                rng.mutate(&mut b, b"AWS4-HMAC-SHA256 Credential=/,;SignedHeaders=host0123456789abcdefSignature=");
                if let Ok(v) = HeaderValue::from_bytes(&b) {
                    let mut t = h.clone();
                    t.insert("authorization", v);
                    if b != a && auth::verify(&c, method, &path, &query, &t, T).is_ok() {
                        let (x, y) = (String::from_utf8_lossy(&a).to_string(), String::from_utf8_lossy(&b).to_string());
                        // Only the case of the signature's hex, or spaces around items, may differ.
                        let norm = |s: &str| s.split([',', ' ', '\t']).filter(|p| !p.is_empty()).collect::<Vec<_>>().join(",").to_ascii_lowercase();
                        assert_eq!(norm(&x), norm(&y), "authorization {x} -> {y} still verified");
                        equivalent += 1;
                    }
                }
            }
        }
        checked += 1;
    }
    eprintln!("sigv4: {checked} signed requests, {equivalent} changes that kept the same meaning");
}

/// Presigns a request with SigV4 query parameters, independently of auth.rs.
fn presign(secret: &str, ak: &str, method: &str, path: &str, extra_query: &str, amz_date: &str, expires: i64) -> String {
    let date = &amz_date[..8];
    let cred = format!("{ak}/{date}/us-east-1/s3/aws4_request");
    let mut q = format!(
        "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential={}&X-Amz-Date={amz_date}&X-Amz-Expires={expires}&X-Amz-SignedHeaders=host",
        util::uri_encode(&cred, false)
    );
    if !extra_query.is_empty() {
        q = format!("{extra_query}&{q}");
    }
    let mut pairs = query_pairs(&q).unwrap();
    pairs.iter_mut().for_each(|(k, v)| {
        *k = util::uri_encode(k, false);
        *v = util::uri_encode(v, false);
    });
    pairs.sort();
    let cq = pairs.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&");
    let canonical = format!("{method}\n{}\n{cq}\nhost:x\n\nhost\nUNSIGNED-PAYLOAD", util::uri_encode(&util::uri_decode(path).unwrap(), true));
    let sts = format!("AWS4-HMAC-SHA256\n{amz_date}\n{date}/us-east-1/s3/aws4_request\n{}", util::hex(&Sha256::digest(canonical.as_bytes())));
    let sig = util::hex(&hmac(&signing_key(secret, date), sts.as_bytes()));
    format!("{q}&X-Amz-Signature={sig}")
}

#[test]
#[ignore]
fn sigv4_presigned_limits_and_changes() {
    let c = config();
    let mut rng = Rng::new(3);
    let mut h = HeaderMap::new();
    h.insert("host", HeaderValue::from_static("x"));
    let (mut ok, mut equivalent) = (0u64, 0u64);
    for _ in 0..iterations(200_000) {
        let method = *rng.pick(&["GET", "HEAD", "PUT", "DELETE", "POST"]);
        let path = random_path(&mut rng);
        let extra = if rng.chance(3) { random_query(&mut rng).replace("X-Amz", "") } else { String::new() };
        let signed_at = T + rng.below(1 << 20) as i64 * 1000;
        let amz_date = util::amz_date(signed_at);
        let expires = match rng.below(4) {
            0 => 1 + rng.below(604_800) as i64,
            1 => *rng.pick(&[0, -1, 604_801, 1 << 40]),
            _ => 1 + rng.below(3600) as i64,
        };
        let q = presign(SK, AK, method, &path, &extra, &amz_date, expires);
        let now = signed_at + rng.below(4000) as i64 * 1000 - 1_000_000;
        let r = auth::verify(&c, method, &path, &q, &h, now);
        let valid_expiry = (1..=604_800).contains(&expires);
        let in_window = now >= signed_at - 15 * 60_000 && now <= signed_at + expires * 1000;
        match (&r, valid_expiry && in_window) {
            (Ok(a), true) => {
                assert!(a.presigned);
                ok += 1;
            }
            (Err(_), false) => {}
            (Ok(_), false) => panic!("presigned link accepted outside its limits: expires {expires}, signed {signed_at}, now {now}"),
            (Err(e), true) => panic!("valid presigned link refused: {} {} {path}?{q}", e.code, e.message),
        }
        // A presigned link is limited at admission too: no listing, no POST, no DELETE, no parts listing.
        if r.is_ok()
            && let Ok(adm) = s3::admit(&c, &method.parse().unwrap(), &path, &q, &h, now)
        {
            assert!(
                matches!(adm.op, s3::Op::GetObject | s3::Op::HeadObject | s3::Op::PutObject | s3::Op::UploadPart),
                "presigned {method} admitted as {:?}",
                adm.op
            );
        }
        if !r.is_ok() {
            continue;
        }
        // One changed byte anywhere in the query fails, unless the decoded parameters are the same.
        let mut m = q.as_bytes().to_vec();
        rng.mutate(&mut m, b"aZ09=&%2F-X.");
        let Ok(m) = String::from_utf8(m) else { continue };
        if m != q && auth::verify(&c, method, &path, &m, &h, now).is_ok() {
            let strip = |s: &str| query_pairs(s).map(|v| v.into_iter().filter(|(k, _)| k != "X-Amz-Signature").collect::<Vec<_>>());
            let first_sig = |s: &str| query_pairs(s).and_then(|v| v.into_iter().find(|(k, _)| k == "X-Amz-Signature").map(|(_, v)| v.to_ascii_lowercase()));
            assert_eq!(strip(&m), strip(&q), "presigned query {q} -> {m} still verified");
            assert_eq!(first_sig(&m), first_sig(&q));
            equivalent += 1;
        }
        // The read-only key's link can't write.
        let ro = presign(RO_SK, RO, "PUT", &path, "", &amz_date, 3600);
        if let Ok(a) = s3::admit(&c, &hyper::Method::PUT, &path, &ro, &h, signed_at) {
            panic!("a read-only key's presigned PUT was admitted as {:?}", a.op);
        }
    }
    eprintln!("presigned: {ok} accepted, {equivalent} equivalent changes");
}

#[test]
#[ignore]
fn sigv4_random_headers_and_dates_never_panic() {
    let c = config();
    let mut rng = Rng::new(4);
    let alphabet = b"AWS4-HMAC-SHA256 Credential=/,;SignedHeaders=host0123456789abcdefSignature= \t\x7f\xc3\xa9x-amz-date";
    let base = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;x-amz-content-sha256;x-amz-date,Signature=0000000000000000000000000000000000000000000000000000000000000000";
    let presigned = presign(SK, AK, "GET", "/bbb/k", "", "20130524T000000Z", 86400);
    for round in 0..iterations(2_000_000) {
        let mut h = HeaderMap::new();
        let mut a = base.as_bytes().to_vec();
        if round % 4 == 0 {
            a = rng.pick_r(0, 400, alphabet);
        } else {
            for _ in 0..1 + rng.below(6) {
                rng.mutate(&mut a, alphabet);
            }
        }
        if let Ok(v) = HeaderValue::from_bytes(&a) {
            h.insert("authorization", v);
        }
        h.insert("host", HeaderValue::from_static("x"));
        let date = String::from_utf8_lossy(&rng.pick_r(0, 20, b"20130524T000000Z9x\xc3")).to_string();
        if let Ok(v) = HeaderValue::from_str(if rng.chance(2) { "20130524T000000Z" } else { &date }) {
            h.insert("x-amz-date", v);
        }
        let payloads = [
            "UNSIGNED-PAYLOAD",
            "STREAMING-UNSIGNED-PAYLOAD-TRAILER",
            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD",
            "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER",
            "zz",
            "",
        ];
        if let Ok(v) = HeaderValue::from_str(rng.pick::<&str>(&payloads)) {
            h.insert("x-amz-content-sha256", v);
        }
        let path = String::from_utf8_lossy(&rng.pick_r(0, 30, b"/bbb%2Fk\xc3\xa9%zz%ff ")).to_string();
        let mut q = presigned.as_bytes().to_vec();
        for _ in 0..rng.below(4) {
            rng.mutate(&mut q, b"X-Amz-=&%0aZ");
        }
        let q = String::from_utf8_lossy(&q).to_string();
        let now = T + (rng.next() as i64 >> 20);
        let _ = auth::verify(&c, "GET", &path, &q, &h, now);
        let _ = auth::verify(&c, "GET", &path, "", &h, now);
        let mut hp = HeaderMap::new();
        hp.insert("host", HeaderValue::from_static("x"));
        let _ = s3::admit(&c, &hyper::Method::GET, &path, &q, &hp, now);
        let _ = util::parse_amz_date(&date);
    }
}

// ---- XML bodies ----

const KEY_CHARS: &[&str] = &["a", "Z", "/", " ", "&", "<", ">", "\"", "'", "é", "😀", "\t", ";", "]]", "%", "-->", "?"];

/// Writes text for an element in one of several equivalent XML forms.
fn xml_text(s: &str, rng: &mut Rng) -> String {
    match rng.below(4) {
        0 if !s.contains("]]>") => format!("<![CDATA[{s}]]>"),
        1 => s.chars().map(|c| if c.is_ascii_alphanumeric() && rng.chance(2) { c.to_string() } else { format!("&#{};", c as u32) }).collect(),
        2 => s.chars().map(|c| format!("&#x{:X};", c as u32)).collect(),
        _ => util::xml_escape(s),
    }
}

fn noise(rng: &mut Rng) -> &'static str {
    rng.pick::<&str>(&["", "", " ", "\n  ", "<!-- c -->", "<?pi x?>", "<Unknown>z</Unknown>", "<Empty/>"])
}

#[test]
#[ignore]
fn xml_delete_and_complete_bodies() {
    let mut rng = Rng::new(5);
    let alphabet = b"<>/&;#x0123456789DeleteObjectKeyQuietPartNumberETagChecksumCRC32!-[]CDATA \"'=?";
    let (mut parsed, mut mutated_ok) = (0u64, 0u64);
    for round in 0..iterations(500_000) {
        // DeleteObjects.
        let keys: Vec<String> = (0..1 + rng.below(6)).map(|_| rng.string_r(1, 20, KEY_CHARS)).collect();
        let quiet = rng.chance(2);
        let mut x = String::from(if rng.chance(2) { "<?xml version=\"1.0\" encoding=\"UTF-8\"?>" } else { "" });
        x.push_str(if rng.chance(2) { "<Delete xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">" } else { "<Delete>" });
        x.push_str(noise(&mut rng));
        if quiet {
            x.push_str("<Quiet>true</Quiet>");
        }
        for k in &keys {
            x.push_str(&format!("<Object>{}<Key>{}</Key>{}</Object>", noise(&mut rng), xml_text(k, &mut rng), noise(&mut rng)));
        }
        x.push_str("</Delete>");
        let (got, q) = s3::parse_delete(x.as_bytes()).unwrap_or_else(|e| panic!("valid delete body refused ({}): {x}", e.code));
        assert_eq!(got, keys, "{x}");
        assert_eq!(q, quiet);
        parsed += 1;

        // CompleteMultipartUpload.
        let n = 1 + rng.below(5);
        let parts: Vec<(u16, String, Option<Vec<u8>>)> =
            (0..n).map(|i| ((i * 3 + 1) as u16, format!("\"{}\"", util::hex(&rng.bytes(16))), rng.chance(2).then(|| rng.bytes(4)))).collect();
        let mut x = String::from("<CompleteMultipartUpload>");
        for (num, etag, crc) in &parts {
            x.push_str(&format!("<Part>{}<ETag>{}</ETag><PartNumber>{num}</PartNumber>", noise(&mut rng), xml_text(etag, &mut rng)));
            if let Some(c) = crc {
                x.push_str(&format!("<ChecksumCRC32>{}</ChecksumCRC32>", crate::checksum::encode(c)));
            }
            x.push_str("</Part>");
        }
        x.push_str("</CompleteMultipartUpload>");
        let got = s3::parse_complete(x.as_bytes()).unwrap_or_else(|e| panic!("valid complete body refused ({}): {x}", e.code));
        assert_eq!(got.len(), parts.len());
        for (g, (num, etag, crc)) in got.iter().zip(&parts) {
            assert_eq!((g.number, g.etag.as_deref()), (*num, Some(etag.as_str())));
            assert_eq!(g.checksum.as_ref().map(|(_, v)| v.clone()), crc.clone());
        }

        // Mutations of both never panic; a delete body that still parses yields only well-formed strings.
        for body in [x.into_bytes(), format!("<Delete><Object><Key>{}</Key></Object></Delete>", util::xml_escape(&keys[0])).into_bytes()] {
            let mut m = body.clone();
            for _ in 0..1 + rng.below(4) {
                rng.mutate(&mut m, alphabet);
            }
            if s3::parse_delete(&m).is_ok() {
                mutated_ok += 1;
            }
            let _ = s3::parse_complete(&m);
        }

        // Entities that aren't XML's five, DTDs, deep nesting and huge text are refused.
        if round % 16 == 0 {
            let depth = 1 + rng.below(200);
            let deep = format!("<Delete>{}<Key>k</Key>{}</Delete>", "<Object>".repeat(depth), "</Object>".repeat(depth));
            let r = s3::parse_delete(deep.as_bytes());
            assert_eq!(r.is_ok(), depth == 1, "nesting {depth}");
            let huge = format!("<Delete><Object><Key>{}</Key></Object></Delete>", "a".repeat(4097 + rng.below(1 << 20)));
            assert!(s3::parse_delete(huge.as_bytes()).is_err());
            let many_refs = format!("<Delete><Object><Key>{}</Key></Object></Delete>", "&amp;".repeat(2000 + rng.below(200_000)));
            let r = s3::parse_delete(many_refs.as_bytes());
            if let Ok((k, _)) = &r {
                assert!(k[0].len() <= 8192, "an entity-built key of {} bytes was accepted", k[0].len());
            }
            for bad in [
                "<!DOCTYPE d [<!ENTITY e \"x\">]><Delete><Object><Key>&e;</Key></Object></Delete>",
                "<Delete><Object><Key>&e;</Key></Object></Delete>",
                "<Delete><Object><Key>&#xD800;</Key></Object></Delete>",
                "<Delete><Object><Key>&#99999999999;</Key></Object></Delete>",
                "<Delete><Object><Key>a</Key></Object>",
                "<Delete><Object><Key>a</Object></Key></Delete>",
            ] {
                assert!(s3::parse_delete(bad.as_bytes()).is_err(), "{bad}");
            }
            let mut big = String::from("<CompleteMultipartUpload>");
            for i in 1..=10_001u32 {
                big.push_str(&format!("<Part><PartNumber>{}</PartNumber></Part>", (i - 1) % 10_000 + 1));
            }
            big.push_str("</CompleteMultipartUpload>");
            assert!(s3::parse_complete(big.as_bytes()).is_err(), "10,001 parts accepted");
        }
        // Random bytes.
        let raw = rng.pick_r(0, 200, alphabet);
        let _ = s3::parse_delete(&raw);
        let _ = s3::parse_complete(&raw);
    }
    eprintln!("xml: {parsed} valid bodies, {mutated_ok} mutated delete bodies still parsed");
}

// ---- The gateway's listing parsers and merges ----

/// One simulated node's objects: key to modification time.
type NodeKeys = BTreeMap<String, i64>;

/// Objects, common prefixes, whether cut short, and the last entry.
type ModelPage = (Vec<(String, i64)>, Vec<String>, bool, Option<String>);

/// What a node's store lists (the semantics of `store::list_blocking`): up to `max` objects and common prefixes
/// after `after`, and the last entry when cut short.
fn node_list(keys: &NodeKeys, prefix: &str, delim: &str, after: &str, max: usize) -> ModelPage {
    let (mut objs, mut prefixes, mut truncated, mut last) = (Vec::new(), Vec::new(), false, None);
    let mut skip: Option<String> = None;
    for (k, m) in keys {
        if !k.starts_with(prefix) || k.as_str() <= after || skip.as_ref().is_some_and(|s| k.starts_with(s.as_str())) {
            continue;
        }
        if !delim.is_empty()
            && let Some(pos) = k[prefix.len()..].find(delim)
        {
            let cp = k[..prefix.len() + pos + delim.len()].to_string();
            skip = Some(cp.clone());
            if cp.as_str() <= after {
                continue;
            }
            if objs.len() + prefixes.len() >= max {
                truncated = true;
                break;
            }
            last = Some(cp.clone());
            prefixes.push(cp);
            continue;
        }
        if objs.len() + prefixes.len() >= max {
            truncated = true;
            break;
        }
        last = Some(k.clone());
        objs.push((k.clone(), *m));
    }
    (objs, prefixes, truncated, last)
}

/// A node's ListObjectsV2 answer as the gateway asks for it (URL encoding), written by the node's own code.
fn node_list_xml(keys: &NodeKeys, prefix: &str, delim: &str, after: &str, max: usize) -> Vec<u8> {
    let (objs, prefixes, truncated, last) = node_list(keys, prefix, delim, after, max);
    let p = ListParams {
        v2: true,
        prefix,
        delimiter: delim,
        max,
        url: true,
        token: None,
        start_after: (!after.is_empty()).then_some(after),
        after: after.to_string(),
    };
    let rows: Vec<ObjectRow> = objs.iter().map(|(k, m)| ObjectRow { key: k, mtime: *m, etag: format!("\"{m}\""), size: *m as u64 }).collect();
    let pre: Vec<&str> = prefixes.iter().map(String::as_str).collect();
    let r = s3::list_xml("bbb", &p, &rows, &pre, truncated, last.as_deref());
    body_bytes(r)
}

fn body_bytes(r: s3::Resp) -> Vec<u8> {
    match r.into_body() {
        crate::body::Body::Full(Some(b)) => b.to_vec(),
        _ => Vec::new(),
    }
}

const LIST_KEY_CHARS: &[&str] = &["a", "b", "/", ".", "0", "é", "~", " ", "%", "+", "&", "<", "a/", "/b"];

#[test]
#[ignore]
fn gateway_list_merge_pages_every_key_once() {
    let mut rng = Rng::new(6);
    let mut pages_total = 0u64;
    for _ in 0..iterations(200_000) {
        let nodes = 1 + rng.below(4);
        let mut all: Vec<NodeKeys> = vec![BTreeMap::new(); nodes];
        let universe: Vec<String> = (0..rng.below(40)).map(|_| rng.string_r(1, 5, LIST_KEY_CHARS)).collect();
        for k in &universe {
            // Most keys live on one node; some on several (an overwrite that moved, a missed delete).
            let copies = if rng.chance(4) { 1 + rng.below(nodes) } else { 1 };
            for _ in 0..copies {
                all[rng.below(nodes)].insert(k.clone(), 1_600_000_000_000 + rng.below(1000) as i64);
            }
        }
        let prefix = if rng.chance(3) { rng.string_r(0, 2, LIST_KEY_CHARS) } else { String::new() };
        let delim = rng.pick(&["", "", "/", "a", "/b", "é"]).to_string();
        let max = if rng.chance(10) { 1000 } else { 1 + rng.below(6) };

        // The brute-force answer: every key once, with its newest time, grouped.
        let mut union: NodeKeys = BTreeMap::new();
        for n in &all {
            for (k, m) in n {
                let e = union.entry(k.clone()).or_insert(*m);
                *e = (*e).max(*m);
            }
        }
        let (eo, ep, _, _) = node_list(&union, &prefix, &delim, "", usize::MAX);
        let mut expected: Vec<(String, Option<i64>)> = eo.into_iter().map(|(k, m)| (k, Some(m))).chain(ep.into_iter().map(|p| (p, None))).collect();
        expected.sort();

        let mut got: Vec<(String, Option<i64>)> = Vec::new();
        let mut after = String::new();
        for page in 0.. {
            assert!(page <= expected.len() + 2, "paging doesn't end");
            let lists: Vec<NodeListing> = all.iter().map(|n| gateway::parse_list(&node_list_xml(n, &prefix, &delim, &after, max)).unwrap()).collect();
            let (entries, truncated) = gateway::merge_lists(lists, max);
            pages_total += 1;
            assert!(entries.len() <= max, "a page of {} entries for max {max}", entries.len());
            let names: Vec<&str> = entries.iter().map(Entry::name).collect();
            assert!(names.windows(2).all(|w| w[0] < w[1]), "a page is not sorted and unique: {names:?}");
            for e in &entries {
                got.push(match e {
                    Entry::Obj(o) => (o.key.clone(), Some(o.mtime)),
                    Entry::Prefix(p) => (p.clone(), None),
                });
            }
            if !truncated {
                break;
            }
            assert!(!entries.is_empty(), "a truncated page with no entries can't be continued");
            after = names.last().unwrap().to_string();
        }
        assert_eq!(got, expected, "nodes {all:?} prefix {prefix:?} delimiter {delim:?} max {max}");
    }
    eprintln!("list merge: {pages_total} pages");
}

/// One simulated node's unfinished uploads: (key, upload id).
type NodeUps = Vec<(String, String)>;

/// Uploads, common prefixes, whether cut short, and where to continue.
type ModelUploads = (Vec<(String, String)>, Vec<String>, bool, Option<(String, String)>);

/// What a node lists for ListMultipartUploads (the semantics of `s3::list_uploads`, uploads in key and id order).
fn node_uploads(ups: &NodeUps, prefix: &str, delim: &str, key_marker: &str, id_marker: &str, max: usize) -> ModelUploads {
    let id_marker = if key_marker.is_empty() { "" } else { id_marker };
    let mut sorted: Vec<&(String, String)> = ups.iter().filter(|(k, _)| k.starts_with(prefix)).collect();
    sorted.sort();
    let (mut uploads, mut prefixes, mut truncated, mut last) = (Vec::new(), Vec::<String>::new(), false, None);
    for (key, id) in sorted {
        let after_marker = match key.as_str().cmp(key_marker) {
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Equal => !id_marker.is_empty() && id.as_str() > id_marker,
            std::cmp::Ordering::Less => false,
        };
        if !after_marker && !key_marker.is_empty() {
            continue;
        }
        let group = (!delim.is_empty()).then(|| key[prefix.len()..].find(delim)).flatten().map(|p| key[..prefix.len() + p + delim.len()].to_string());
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
                last = Some((key.clone(), id.clone()));
                uploads.push((key.clone(), id.clone()));
            }
        }
    }
    (uploads, prefixes, truncated, last)
}

fn node_uploads_xml(ups: &NodeUps, prefix: &str, delim: &str, key_marker: &str, id_marker: &str, max: usize) -> Vec<u8> {
    let (uploads, prefixes, truncated, next) = node_uploads(ups, prefix, delim, key_marker, id_marker, max);
    let p = UploadsParams { prefix, delimiter: delim, key_marker, id_marker, max, url: true };
    let rows: Vec<UploadRow> = uploads.iter().map(|(k, i)| UploadRow { key: k, id: i, initiated: 1_600_000_000_000, checksum: None }).collect();
    let pre: Vec<&str> = prefixes.iter().map(String::as_str).collect();
    body_bytes(s3::uploads_xml("bbb", &p, &rows, &pre, truncated, next.as_ref().map(|(k, i)| (k.as_str(), i.as_str()))))
}

#[test]
#[ignore]
fn gateway_upload_merge_pages_every_upload_once() {
    let mut rng = Rng::new(7);
    let mut pages_total = 0u64;
    for _ in 0..iterations(200_000) {
        let nodes = 1 + rng.below(4);
        let mut all: Vec<NodeUps> = vec![Vec::new(); nodes];
        let keys: Vec<String> = (0..1 + rng.below(12)).map(|_| rng.string_r(1, 4, LIST_KEY_CHARS)).collect();
        for _ in 0..rng.below(30) {
            let n = rng.below(nodes);
            let id = format!("node{}.{}", n + 1, util::hex(&rng.bytes(16)));
            all[n].push((rng.pick(&keys).clone(), id));
        }
        let prefix = if rng.chance(3) { rng.string_r(0, 2, LIST_KEY_CHARS) } else { String::new() };
        let delim = rng.pick(&["", "", "/", "a", "é"]).to_string();
        let max = if rng.chance(10) { 1000 } else { 1 + rng.below(5) };

        let union: NodeUps = all.concat();
        let (eu, ep, _, _) = node_uploads(&union, &prefix, &delim, "", "", usize::MAX);
        let mut expected: Vec<(String, String)> = eu.into_iter().chain(ep.into_iter().map(|p| (p, String::new()))).collect();
        expected.sort();

        let mut got = Vec::new();
        let (mut km, mut im) = (String::new(), String::new());
        for page in 0.. {
            assert!(page <= expected.len() + 2, "paging doesn't end");
            let lists: Vec<NodeUploads> = all.iter().map(|n| gateway::parse_uploads(&node_uploads_xml(n, &prefix, &delim, &km, &im, max)).unwrap()).collect();
            let (entries, truncated, next) = gateway::merge_uploads(lists, max);
            pages_total += 1;
            assert!(entries.len() <= max);
            let pos: Vec<(String, String)> = entries
                .iter()
                .map(|e| match e {
                    UpEntry::Up(u) => (u.key.clone(), u.id.clone()),
                    UpEntry::Prefix(p) => (p.clone(), String::new()),
                })
                .collect();
            assert!(pos.windows(2).all(|w| w[0] < w[1]), "a page is not sorted and unique: {pos:?}");
            got.extend(pos);
            if !truncated {
                assert!(next.is_none());
                break;
            }
            let (k, i) = next.expect("a truncated page says where to continue");
            assert!(!entries.is_empty(), "a truncated page with no entries");
            km = k;
            im = i;
        }
        assert_eq!(got, expected, "nodes {all:?} prefix {prefix:?} delimiter {delim:?} max {max}");
    }
    eprintln!("upload merge: {pages_total} pages");
}

#[test]
#[ignore]
fn gateway_parsers_survive_broken_node_answers() {
    let mut rng = Rng::new(8);
    let mut keys = NodeKeys::new();
    for i in 0..20 {
        keys.insert(format!("k{i}/é &<x"), 1_600_000_000_000 + i);
    }
    let list = node_list_xml(&keys, "", "/", "", 5);
    let list2 = node_list_xml(&keys, "", "", "", 7);
    let ups: NodeUps = (0..10).map(|i| (format!("u{}", i % 4), format!("node1.{i:032x}"))).collect();
    let up = node_uploads_xml(&ups, "", "", "", "", 4);
    let alphabet = b"<>/&;#%0123456789aZ=\"' ListBucketResultContentsKeyIsTruncatedtrueNextContinuationTokenSizeLastModified-T:.Z";
    for round in 0..iterations(1_000_000) {
        let base = match round % 3 {
            0 => &list,
            1 => &list2,
            _ => &up,
        };
        let mut m = base.clone();
        for _ in 0..1 + rng.below(4) {
            rng.mutate(&mut m, alphabet);
        }
        let a = gateway::parse_list(&m);
        let b = gateway::parse_uploads(&m);
        // Whatever a broken node sends, merging what parsed must not panic and must keep its promises.
        let max = 1 + rng.below(10);
        if let Ok(l) = a {
            let (e, _) = gateway::merge_lists(vec![l, gateway::parse_list(&list).unwrap()], max);
            assert!(e.len() <= max);
            assert!(e.windows(2).all(|w| w[0].name() < w[1].name()));
        }
        if let Ok(u) = b {
            let (e, _, _) = gateway::merge_uploads(vec![u, gateway::parse_uploads(&up).unwrap()], max);
            assert!(e.len() <= max);
        }
    }
}

// ---- Small parsers ----

#[test]
#[ignore]
fn small_parsers() {
    let mut rng = Rng::new(9);
    let uri_alphabet = b"%0123456789abcdefABCDEFgz+/ ?&=\xc3\xa9\xff\x00";
    for _ in 0..iterations(3_000_000) {
        // uri_encode and uri_decode round-trip any string; decode never panics.
        let s = rng.string_r(0, 12, &["a", "/", " ", "%", "+", "é", "😀", "\u{0}", "~", "*"]);
        assert_eq!(util::uri_decode(&util::uri_encode(&s, rng.chance(2))).as_deref(), Some(s.as_str()));
        let raw = String::from_utf8_lossy(&rng.pick_r(0, 24, uri_alphabet)).to_string();
        let _ = util::uri_decode(&raw);
        if let Ok(q) = Query::parse(&raw) {
            let _ = (q.get("prefix"), q.has("uploads"));
            let _ = s3::list_params(&q, true);
            let _ = s3::list_params(&q, false);
            let _ = s3::uploads_params(&q);
            let _ = s3::part_number(&q);
        }

        // Ranges stay inside the object.
        let size = match rng.below(4) {
            0 => 0,
            1 => rng.below(10) as u64,
            2 => rng.next() >> rng.below(64),
            _ => u64::MAX - rng.below(3) as u64,
        };
        let num = |rng: &mut Rng| match rng.below(4) {
            0 => String::new(),
            1 => rng.below(20).to_string(),
            2 => (rng.next() >> rng.below(64)).to_string(),
            _ => String::from_utf8_lossy(&rng.pick_r(0, 25, b"0123456789- ,+x\xc3")).to_string(),
        };
        let spec = format!("{}{}-{}", rng.pick(&["bytes=", "bytes= ", "", "items=", " bytes="]), num(&mut rng), num(&mut rng));
        if let Ok(Some((a, b))) = s3::parse_range(&spec, size) {
            assert!(a <= b && b < size, "range {spec:?} of {size} gave {a}-{b}");
        }

        // Sizes, dates and the like.
        let t = String::from_utf8_lossy(&rng.pick_r(0, 20, b"0123456789 kKmMgGtTiIbB.-+\xc3\xa9")).to_string();
        let _ = util::parse_size(&t);
        let ms = (rng.next() >> 22) as i64; // up to ~139 years after 1970
        let d = util::amz_date(ms);
        assert_eq!(util::parse_amz_date(&d), Some(ms - ms % 1000), "{d}");
        assert_eq!(util::parse_iso8601(&util::iso8601(ms)), Some(ms));
        let mut db = d.into_bytes();
        rng.mutate(&mut db, b"0123456789TZ\xc3\xa9");
        let ds = String::from_utf8_lossy(&db).to_string();
        let _ = util::parse_amz_date(&ds);
        let _ = util::parse_iso8601(&ds);
        let mut ib = util::iso8601(ms).into_bytes();
        rng.mutate(&mut ib, b"0123456789TZ:-.\xc3\xa9");
        let _ = util::parse_iso8601(&String::from_utf8_lossy(&ib));
        let _ = util::unhex(&ds);

        // Copy sources and copy ranges never panic, and a range stays inside the object.
        let mut h = HeaderMap::new();
        let src = String::from_utf8_lossy(&rng.pick_r(0, 30, b"/abcbbb%2F%C3%A9?versionId=null&x ")).to_string();
        if let Ok(v) = HeaderValue::from_str(&src) {
            h.insert("x-amz-copy-source", v);
        }
        if rng.chance(3) {
            h.insert("x-amz-metadata-directive", HeaderValue::from_static("REPLACE"));
        }
        if let Ok(c) = s3::copy_source(&h) {
            assert!(!c.bucket.is_empty() && s3::valid_key(&c.key), "{src:?}");
        }
        let range = format!("{}{}-{}", rng.pick(&["bytes=", "bytes= ", "", "x="]), num(&mut rng), num(&mut rng));
        if let Ok(v) = HeaderValue::from_str(&range) {
            h.insert("x-amz-copy-source-range", v);
        }
        if let Ok((start, len)) = s3::copy_range(&h, size) {
            assert!(len > 0 || size == 0, "{range:?} of {size}");
            assert!(start.checked_add(len).is_some_and(|end| end <= size) || (size == 0 && len == 0), "{range:?} of {size} gave {start}+{len}");
        }

        // Node URLs in a gateway's config.
        let url =
            format!("{}{}", rng.pick(&["http://", "https://", "", "ftp://"]), String::from_utf8_lossy(&rng.pick_r(0, 24, b"h.e0123456789:[]/@?# \xc3\xa9")));
        if let Ok(n) = crate::config::parse_node_url("n", &url) {
            assert!(!n.host.is_empty() && !n.authority.is_empty());
            assert!(!n.authority.contains(['/', '@', '?', '#', ' ']), "{url}");
            let _ = HeaderValue::from_str(&n.authority);
        }
    }
}

// ---- Stored encodings ----

#[test]
#[ignore]
fn stored_encodings_decode_or_refuse() {
    use crate::checksum::Algorithm;
    use crate::multipart::{PartInfo, UploadInfo};
    use crate::store::{Meta, NewObject};
    let mut rng = Rng::new(10);
    let mut round_trips = 0u64;
    for _ in 0..iterations(2_000_000) {
        let checksum = rng.chance(2).then(|| {
            let a = *rng.pick(&Algorithm::ALL);
            (a, rng.bytes_r(0, 33))
        });
        let headers: Vec<(String, String)> = (0..rng.below(4)).map(|i| (format!("x-amz-meta-{i}"), rng.string_r(0, 10, KEY_CHARS))).collect();
        let m = Meta {
            id: rng.bytes(16).try_into().unwrap(),
            size: rng.next(),
            mtime: rng.next() as i64,
            md5: rng.bytes(16).try_into().unwrap(),
            content_type: rng.string_r(0, 10, KEY_CHARS),
            checksum: checksum.clone(),
            headers: headers.clone(),
            parts: rng.next() as u16,
            composite: rng.chance(2),
        };
        let e = m.encode();
        assert_eq!(Meta::decode(&e).as_ref(), Some(&m));
        let p =
            PartInfo { file: rng.bytes(16).try_into().unwrap(), size: rng.next(), md5: rng.bytes(16).try_into().unwrap(), mtime: rng.next() as i64, checksum };
        let pe = p.encode();
        assert_eq!(PartInfo::decode(&pe).as_ref(), Some(&p));
        let u = UploadInfo {
            bucket: "bbb".into(),
            key: rng.string_r(1, 10, KEY_CHARS),
            created: rng.next() as i64,
            new: NewObject { content_type: rng.string_r(0, 5, KEY_CHARS), checksum_algorithm: rng.chance(2).then(|| *rng.pick(&Algorithm::ALL)), headers },
            full_object: rng.chance(2),
        };
        let ue = u.encode();
        let d = UploadInfo::decode(&ue).unwrap();
        assert_eq!(
            (d.key, d.created, d.full_object, d.new.checksum_algorithm, d.new.headers),
            (u.key, u.created, u.full_object, u.new.checksum_algorithm, u.new.headers)
        );
        round_trips += 1;
        for base in [e, pe, ue] {
            let mut x = base.clone();
            for _ in 0..1 + rng.below(3) {
                rng.mutate(&mut x, &[0, 1, 2, 255, 254, b'a', 0xc3]);
            }
            if let Some(m) = Meta::decode(&x) {
                // What decodes re-encodes to the same bytes, or it was the version-1 layout.
                assert!(m.encode() == x || x[0] == 1);
                let _ = (m.etag(), m.checksum_value());
            }
            if let Some(p) = PartInfo::decode(&x) {
                assert_eq!(p.encode(), x);
                let _ = p.etag();
            }
            let _ = UploadInfo::decode(&x);
        }
        let noise = rng.bytes_r(0, 120);
        let _ = (Meta::decode(&noise), PartInfo::decode(&noise), UploadInfo::decode(&noise));
    }
    eprintln!("encodings: {round_trips} round trips");
}

/// The models above are only worth what they match: check them against a real node's store and listing code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore]
async fn listing_models_match_a_real_node() {
    use crate::multipart::UploadInfo;
    use crate::store::{NewObject, Options, Store};
    let mut rng = Rng::new(11);
    let dir = std::env::temp_dir().join(format!("tinys3-model-{}", util::hex(&rng.bytes(8))));
    let store = Store::open(&dir, Options { capacity: 1 << 30, min_free: 0, index_cache: 1 << 20, max_uploads: 10_000, upload_expiry_ms: 86_400_000 }).unwrap();
    let config = Config::parse(&format!(
        "listen = \"127.0.0.1:1\"\ndata_dir = \"{}\"\ncapacity = \"1GB\"\nnode_id = \"node1\"\nbuckets = [\"bbb\"]\n[[keys]]\naccess_key = \"{AK}\"\nsecret_key = \"{SK}\"\nread_write = [\"bbb\"]\n",
        dir.display()
    ))
    .unwrap();
    let app = s3::App { config, store: store.clone(), started_ms: 0, stats: Default::default() };
    let new = || NewObject { content_type: String::new(), checksum_algorithm: None, headers: vec![] };
    let (mut lists, mut upload_lists) = (0u64, 0u64);
    for _ in 0..iterations(300) {
        // Objects.
        let mut keys = NodeKeys::new();
        for _ in 0..rng.below(40) {
            let k = rng.string_r(1, 5, LIST_KEY_CHARS);
            let up = store.begin_upload(0).await.unwrap();
            let m = store.commit(up, "bbb", &k, new(), None, false).await.unwrap();
            keys.insert(k, m.mtime);
        }
        for _ in 0..10 {
            let prefix = if rng.chance(3) { rng.string_r(0, 2, LIST_KEY_CHARS) } else { String::new() };
            let delim = rng.pick(&["", "", "/", "a", "/b", "é"]).to_string();
            let after = if rng.chance(2) { rng.string_r(0, 4, LIST_KEY_CHARS) } else { String::new() };
            let max = 1 + rng.below(8);
            let real = store.list("bbb", &prefix, &delim, &after, max).await.unwrap();
            let (objs, prefixes, truncated, last) = node_list(&keys, &prefix, &delim, &after, max);
            let real_objs: Vec<(String, i64)> = real.objects.iter().map(|(k, m)| (k.clone(), m.mtime)).collect();
            assert_eq!(
                (real_objs, real.prefixes, real.truncated, real.last),
                (objs, prefixes, truncated, last),
                "{keys:?} {prefix:?} {delim:?} {after:?} {max}"
            );
            lists += 1;
        }
        store.delete("bbb", keys.keys().cloned().collect(), None).await.unwrap();

        // Unfinished uploads.
        let names: Vec<String> = (0..1 + rng.below(6)).map(|_| rng.string_r(1, 4, LIST_KEY_CHARS)).collect();
        let mut ups: NodeUps = Vec::new();
        let mut raw_ids = Vec::new();
        for _ in 0..rng.below(20) {
            let key = rng.pick(&names).clone();
            let info = UploadInfo { bucket: "bbb".into(), key: key.clone(), created: rng.below(1000) as i64, new: new(), full_object: false };
            let id = store.create_upload(info).await.unwrap();
            raw_ids.push(id);
            ups.push((key, crate::multipart::format_id(Some("node1"), &id)));
        }
        for _ in 0..10 {
            let prefix = if rng.chance(3) { rng.string_r(0, 2, LIST_KEY_CHARS) } else { String::new() };
            let delim = rng.pick(&["", "", "/", "a", "é"]).to_string();
            let (km, im) = match rng.below(3) {
                0 => (String::new(), String::new()),
                1 => (rng.pick(&names).clone(), String::new()),
                _ => ups.get(rng.below(ups.len().max(1))).cloned().unwrap_or_default(),
            };
            let max = 1 + rng.below(6);
            let mut q = format!("uploads&encoding-type=url&max-uploads={max}");
            for (n, v) in [("prefix", &prefix), ("delimiter", &delim), ("key-marker", &km), ("upload-id-marker", &im)] {
                if !v.is_empty() {
                    q.push_str(&format!("&{n}={}", util::uri_encode(v, false)));
                }
            }
            let real = gateway::parse_uploads(&body_bytes(s3::list_uploads(&app, "bbb", &Query::parse(&q).unwrap()).await.unwrap())).unwrap();
            let model = gateway::parse_uploads(&node_uploads_xml(&ups, &prefix, &delim, &km, &im, max)).unwrap();
            let pos = |l: &NodeUploads| {
                (l.uploads.iter().map(|u| (u.key.clone(), u.id.clone())).collect::<Vec<_>>(), l.prefixes.clone(), l.truncated, l.next.clone())
            };
            assert_eq!(pos(&real), pos(&model), "{ups:?} {q}");
            upload_lists += 1;
        }
        for id in raw_ids {
            store.abort_upload(id).await.unwrap();
        }
    }
    store.close();
    let _ = std::fs::remove_dir_all(&dir);
    eprintln!("models: {lists} object listings and {upload_lists} upload listings matched");
}
