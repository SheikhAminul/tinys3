//! AWS Signature Version 4: header signatures, presigned links and streaming chunk signatures.

use crate::config::Config;
use crate::error::S3Error;
use crate::util::{hex, parse_amz_date, unhex, uri_decode, uri_encode};
use hmac::{Hmac, KeyInit, Mac};
use hyper::HeaderMap;
use hyper::header::HeaderValue;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

const ALGORITHM: &str = "AWS4-HMAC-SHA256";
/// How far a signed time may drift from this server's clock.
const MAX_SKEW_MS: i64 = 15 * 60 * 1000;
/// S3's limit on presigned links: seven days.
const MAX_PRESIGN_SECS: i64 = 7 * 24 * 3600;
pub const EMPTY_SHA256: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// What the request says about its body, and so what must be checked as it arrives.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Payload {
    /// Not covered by the signature.
    Unsigned,
    /// The body's SHA-256 is signed and must match.
    Sha256([u8; 32]),
    /// An `aws-chunked` body. `signed` chunks carry signatures; `trailer` adds trailing headers (checksums).
    Chunked { signed: bool, trailer: bool },
}

/// What's needed to check a streaming body's chunk signatures, each chained to the one before.
#[derive(Clone)]
pub struct ChunkSigner {
    key: [u8; 32],
    amz_date: String,
    scope: String,
    pub prev: String,
}

pub struct Auth {
    pub access_key: String,
    pub payload: Payload,
    pub presigned: bool,
    pub chunks: Option<ChunkSigner>,
}

fn hmac(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut m = <Hmac<Sha256> as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    m.update(data);
    m.finalize().into_bytes().into()
}

fn signing_key(secret: &str, date: &str, region: &str) -> [u8; 32] {
    let k = hmac(format!("AWS4{secret}").as_bytes(), date.as_bytes());
    let k = hmac(&k, region.as_bytes());
    let k = hmac(&k, b"s3");
    hmac(&k, b"aws4_request")
}

pub fn sha256_hex(data: &[u8]) -> String {
    hex(&Sha256::digest(data))
}

fn equal_hex(computed: &[u8; 32], given: &str) -> bool {
    match unhex(given) {
        Some(g) if g.len() == 32 => bool::from(computed.as_slice().ct_eq(&g)),
        _ => false,
    }
}

impl ChunkSigner {
    /// Checks one chunk's signature and moves the chain on.
    pub fn verify_chunk(&mut self, data_sha256: &[u8], signature: &str) -> bool {
        let sts = format!("AWS4-HMAC-SHA256-PAYLOAD\n{}\n{}\n{}\n{}\n{}", self.amz_date, self.scope, self.prev, EMPTY_SHA256, hex(data_sha256));
        self.check(&sts, signature)
    }

    /// Checks the signature over the trailing headers, given in their canonical `name:value\n` form.
    pub fn verify_trailer(&mut self, canonical_trailers: &str, signature: &str) -> bool {
        let sts = format!("AWS4-HMAC-SHA256-TRAILER\n{}\n{}\n{}\n{}", self.amz_date, self.scope, self.prev, sha256_hex(canonical_trailers.as_bytes()));
        self.check(&sts, signature)
    }

    fn check(&mut self, string_to_sign: &str, signature: &str) -> bool {
        let sig = hmac(&self.key, string_to_sign.as_bytes());
        let ok = equal_hex(&sig, signature);
        if ok {
            self.prev = hex(&sig);
        }
        ok
    }
}

struct Parsed {
    access_key: String,
    date: String,
    region: String,
    signed_headers: Vec<String>,
    signature: String,
    amz_date: String,
}

fn parse_credential(cred: &str) -> Result<(&str, &str, &str), S3Error> {
    let mut parts = cred.split('/');
    let (Some(ak), Some(date), Some(region), Some("s3"), Some("aws4_request"), None) =
        (parts.next(), parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(S3Error::bad_auth("The credential is malformed; expecting \"<key>/<date>/<region>/s3/aws4_request\"."));
    };
    let region_ok = !region.is_empty() && region.len() <= 32 && region.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_');
    if date.len() != 8 || !date.bytes().all(|c| c.is_ascii_digit()) || !region_ok {
        return Err(S3Error::bad_auth("The credential is malformed."));
    }
    Ok((ak, date, region))
}

fn parse_signed_headers(s: &str) -> Result<Vec<String>, S3Error> {
    let list: Vec<String> = s.split(';').map(str::to_string).collect();
    let well_formed =
        !s.is_empty() && list.len() <= 64 && list.iter().all(|h| !h.is_empty() && h.bytes().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-'));
    if !well_formed {
        return Err(S3Error::bad_auth("SignedHeaders is malformed."));
    }
    if !list.iter().any(|h| h == "host") {
        return Err(S3Error::access_denied());
    }
    Ok(list)
}

fn canonical_query(raw: &str, skip_signature: bool) -> Result<String, S3Error> {
    let mut pairs = Vec::new();
    for part in raw.split('&').filter(|p| !p.is_empty()) {
        let (k, v) = part.split_once('=').unwrap_or((part, ""));
        let k = uri_decode(k).ok_or_else(|| S3Error::invalid_argument("The query string is not valid."))?;
        let v = uri_decode(v).ok_or_else(|| S3Error::invalid_argument("The query string is not valid."))?;
        if skip_signature && k == "X-Amz-Signature" {
            continue;
        }
        pairs.push((uri_encode(&k, false), uri_encode(&v, false)));
    }
    pairs.sort();
    Ok(pairs.iter().map(|(k, v)| format!("{k}={v}")).collect::<Vec<_>>().join("&"))
}

fn canonical_headers(headers: &HeaderMap, signed: &[String]) -> Result<String, S3Error> {
    let mut out = String::new();
    for name in signed {
        let values: Vec<String> = headers
            .get_all(name.as_str())
            .iter()
            .map(|v| {
                let v = v.to_str().map_err(|_| S3Error::access_denied())?;
                Ok(v.split_whitespace().collect::<Vec<_>>().join(" "))
            })
            .collect::<Result<_, S3Error>>()?;
        if values.is_empty() {
            return Err(S3Error::new(hyper::StatusCode::FORBIDDEN, "AccessDenied", format!("The signed header {name} is missing.")));
        }
        out.push_str(name);
        out.push(':');
        out.push_str(&values.join(","));
        out.push('\n');
    }
    Ok(out)
}

/// Every `x-amz-*` header the client sends must be covered by the signature, so none can be slipped in later.
fn check_amz_headers_signed(headers: &HeaderMap, signed: &[String]) -> Result<(), S3Error> {
    for name in headers.keys() {
        let n = name.as_str();
        if n.starts_with("x-amz-") && !signed.iter().any(|s| s == n) {
            return Err(S3Error::new(hyper::StatusCode::FORBIDDEN, "AccessDenied", "There were headers present in the request which were not signed."));
        }
    }
    Ok(())
}

fn query_param<'a>(raw: &'a str, name: &str) -> Option<&'a str> {
    raw.split('&').find_map(|p| p.split_once('=').filter(|(k, _)| *k == name).map(|(_, v)| v))
}

fn payload_from(value: &str) -> Result<Payload, S3Error> {
    Ok(match value {
        "UNSIGNED-PAYLOAD" => Payload::Unsigned,
        "STREAMING-UNSIGNED-PAYLOAD-TRAILER" => Payload::Chunked { signed: false, trailer: true },
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD" => Payload::Chunked { signed: true, trailer: false },
        "STREAMING-AWS4-HMAC-SHA256-PAYLOAD-TRAILER" => Payload::Chunked { signed: true, trailer: true },
        v => match unhex(v) {
            Some(h) if h.len() == 32 => Payload::Sha256(h.try_into().unwrap()),
            _ if v.starts_with("STREAMING-") => return Err(S3Error::not_implemented()),
            _ => return Err(S3Error::new(hyper::StatusCode::BAD_REQUEST, "InvalidArgument", "x-amz-content-sha256 is not valid.")),
        },
    })
}

/// Checks a request's signature. `raw_path` and `raw_query` are exactly as received, still percent-encoded.
pub fn verify(config: &Config, method: &str, raw_path: &str, raw_query: &str, headers: &HeaderMap, now_ms: i64) -> Result<Auth, S3Error> {
    let presigned = query_param(raw_query, "X-Amz-Algorithm").is_some();
    let (parsed, payload_value, presigned) = if let Some(h) = headers.get(hyper::header::AUTHORIZATION) {
        if presigned {
            return Err(S3Error::invalid_argument("Only one auth mechanism allowed."));
        }
        let h = h.to_str().map_err(|_| S3Error::bad_auth("The authorization header is malformed."))?;
        let rest = h
            .strip_prefix(ALGORITHM)
            .and_then(|r| r.strip_prefix(' '))
            .ok_or_else(|| S3Error::new(hyper::StatusCode::BAD_REQUEST, "InvalidArgument", "Only AWS Signature Version 4 is supported."))?;
        let (mut cred, mut sh, mut sig) = (None, None, None);
        for item in rest.split(',') {
            match item.trim().split_once('=') {
                Some(("Credential", v)) => cred = Some(v),
                Some(("SignedHeaders", v)) => sh = Some(v),
                Some(("Signature", v)) => sig = Some(v),
                _ => return Err(S3Error::bad_auth("The authorization header is malformed.")),
            }
        }
        let (Some(cred), Some(sh), Some(sig)) = (cred, sh, sig) else {
            return Err(S3Error::bad_auth("The authorization header is malformed."));
        };
        let (access_key, date, region) = parse_credential(cred)?;
        let signed_headers = parse_signed_headers(sh)?;
        let amz_date = headers.get("x-amz-date").and_then(|v| v.to_str().ok()).ok_or_else(S3Error::access_denied)?.to_string();
        if !signed_headers.iter().any(|h| h == "x-amz-date") || !signed_headers.iter().any(|h| h == "x-amz-content-sha256") {
            return Err(S3Error::access_denied());
        }
        let payload = headers
            .get("x-amz-content-sha256")
            .and_then(|v| v.to_str().ok())
            .ok_or_else(|| S3Error::invalid_request("Missing required header for this request: x-amz-content-sha256"))?
            .to_string();
        let parsed = Parsed { access_key: access_key.into(), date: date.into(), region: region.into(), signed_headers, signature: sig.into(), amz_date };
        (parsed, payload, false)
    } else if presigned {
        let q = |n: &str| query_param(raw_query, n).and_then(uri_decode);
        if q("X-Amz-Algorithm").as_deref() != Some(ALGORITHM) {
            return Err(S3Error::invalid_argument("Only AWS Signature Version 4 is supported."));
        }
        let (Some(cred), Some(amz_date), Some(expires), Some(_), Some(_)) = (
            query_param(raw_query, "X-Amz-Credential"),
            q("X-Amz-Date"),
            q("X-Amz-Expires"),
            query_param(raw_query, "X-Amz-SignedHeaders"),
            query_param(raw_query, "X-Amz-Signature"),
        ) else {
            return Err(S3Error::access_denied());
        };
        let cred = uri_decode(cred).ok_or_else(S3Error::access_denied)?;
        let (access_key, date, region) = parse_credential(&cred)?;
        let expires: i64 = expires
            .parse()
            .ok()
            .filter(|e| (1..=MAX_PRESIGN_SECS).contains(e))
            .ok_or_else(|| S3Error::invalid_argument("X-Amz-Expires must be between 1 and 604800 seconds."))?;
        let signed_ms = parse_amz_date(&amz_date).ok_or_else(S3Error::access_denied)?;
        if now_ms < signed_ms - MAX_SKEW_MS {
            return Err(S3Error::new(hyper::StatusCode::FORBIDDEN, "RequestNotValidYet", "Request is not valid yet."));
        }
        if now_ms > signed_ms + expires * 1000 {
            return Err(S3Error::new(hyper::StatusCode::FORBIDDEN, "AccessDenied", "Request has expired."));
        }
        let signed_headers = parse_signed_headers(&q("X-Amz-SignedHeaders").ok_or_else(S3Error::access_denied)?)?;
        let payload = q("X-Amz-Content-Sha256").unwrap_or_else(|| "UNSIGNED-PAYLOAD".into());
        let parsed = Parsed {
            access_key: access_key.into(),
            date: date.into(),
            region: region.into(),
            signed_headers,
            signature: q("X-Amz-Signature").ok_or_else(S3Error::access_denied)?,
            amz_date,
        };
        (parsed, payload, true)
    } else {
        return Err(S3Error::access_denied());
    };
    finish(config, method, raw_path, raw_query, headers, now_ms, parsed, &payload_value, presigned)
}

/// Signs a request this server sends itself (a gateway asking its nodes) with a SigV4 header signature over
/// every header in `headers`, which must already hold `host`. `payload` is the body's SHA-256 in hex, or
/// `UNSIGNED-PAYLOAD`. `raw_path` and `raw_query` are exactly as they will be sent.
#[allow(clippy::too_many_arguments)]
pub fn sign(access_key: &str, secret: &str, method: &str, raw_path: &str, raw_query: &str, headers: &mut HeaderMap, payload: &str, now_ms: i64) {
    let amz_date = crate::util::amz_date(now_ms);
    let date = &amz_date[..8];
    let region = "us-east-1";
    headers.insert("x-amz-date", HeaderValue::from_str(&amz_date).expect("dates are ASCII"));
    headers.insert("x-amz-content-sha256", HeaderValue::from_str(payload).expect("payload hashes are ASCII"));
    headers.remove(hyper::header::AUTHORIZATION);
    let mut signed: Vec<String> = headers.keys().map(|k| k.as_str().to_string()).collect();
    signed.sort();
    signed.dedup();
    let path = uri_decode(raw_path).unwrap_or_default();
    // The values are this server's own; canonical_headers fails only on non-ASCII values, which it never sets.
    let canonical = format!(
        "{method}\n{}\n{}\n{}\n{}\n{payload}",
        uri_encode(&path, true),
        canonical_query(raw_query, false).unwrap_or_default(),
        canonical_headers(headers, &signed).unwrap_or_default(),
        signed.join(";"),
    );
    let scope = format!("{date}/{region}/s3/aws4_request");
    let string_to_sign = format!("{ALGORITHM}\n{amz_date}\n{scope}\n{}", sha256_hex(canonical.as_bytes()));
    let sig = hmac(&signing_key(secret, date, region), string_to_sign.as_bytes());
    let value = format!("{ALGORITHM} Credential={access_key}/{scope},SignedHeaders={},Signature={}", signed.join(";"), hex(&sig));
    headers.insert(hyper::header::AUTHORIZATION, HeaderValue::from_str(&value).expect("the authorization header is ASCII"));
}

#[allow(clippy::too_many_arguments)]
fn finish(
    config: &Config,
    method: &str,
    raw_path: &str,
    raw_query: &str,
    headers: &HeaderMap,
    now_ms: i64,
    p: Parsed,
    payload_value: &str,
    presigned: bool,
) -> Result<Auth, S3Error> {
    let key = config
        .keys
        .get(&p.access_key)
        .ok_or_else(|| S3Error::new(hyper::StatusCode::FORBIDDEN, "InvalidAccessKeyId", "The AWS Access Key Id you provided does not exist in our records."))?;
    let signed_ms = parse_amz_date(&p.amz_date).ok_or_else(S3Error::access_denied)?;
    if p.amz_date[..8] != p.date {
        return Err(S3Error::bad_auth("The credential date does not match the request date."));
    }
    if !presigned && (now_ms - signed_ms).abs() > MAX_SKEW_MS {
        return Err(S3Error::new(
            hyper::StatusCode::FORBIDDEN,
            "RequestTimeTooSkewed",
            "The difference between the request time and the current time is too large.",
        ));
    }
    check_amz_headers_signed(headers, &p.signed_headers)?;
    let payload = payload_from(payload_value)?;
    if presigned && payload != Payload::Unsigned && !matches!(payload, Payload::Sha256(_)) {
        return Err(S3Error::not_implemented());
    }
    let path = uri_decode(raw_path).ok_or_else(|| S3Error::new(hyper::StatusCode::BAD_REQUEST, "InvalidURI", "Couldn't parse the specified URI."))?;
    let canonical = format!(
        "{method}\n{}\n{}\n{}\n{}\n{payload_value}",
        uri_encode(&path, true),
        canonical_query(raw_query, presigned)?,
        canonical_headers(headers, &p.signed_headers)?,
        p.signed_headers.join(";"),
    );
    let scope = format!("{}/{}/s3/aws4_request", p.date, p.region);
    let string_to_sign = format!("{ALGORITHM}\n{}\n{scope}\n{}", p.amz_date, sha256_hex(canonical.as_bytes()));
    let skey = signing_key(&key.secret, &p.date, &p.region);
    let sig = hmac(&skey, string_to_sign.as_bytes());
    if !equal_hex(&sig, &p.signature) {
        return Err(S3Error::signature());
    }
    let chunks = match payload {
        Payload::Chunked { signed: true, .. } => Some(ChunkSigner { key: skey, amz_date: p.amz_date.clone(), scope, prev: hex(&sig) }),
        _ => None,
    };
    Ok(Auth { access_key: p.access_key, payload, presigned, chunks })
}

#[cfg(test)]
mod tests {
    //! Checked against the worked examples in AWS's SigV4 documentation for S3.
    use super::*;
    use hyper::header::HeaderName;

    const AK: &str = "AKIAIOSFODNN7EXAMPLE";
    const SK: &str = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY";
    /// 2013-05-24T00:00:00Z, the examples' request time.
    const T: i64 = 1_369_353_600_000;

    fn config() -> Config {
        Config::parse(&format!(
            "listen = \"127.0.0.1:1\"\ndata_dir = \"/tmp/x\"\ncapacity = \"1GB\"\nbuckets = [\"examplebucket\"]\n[[keys]]\naccess_key = \"{AK}\"\nsecret_key = \"{SK}\"\nread_write = [\"examplebucket\"]\n"
        ))
        .unwrap()
    }

    fn headers(list: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in list {
            h.append(HeaderName::from_bytes(k.as_bytes()).unwrap(), HeaderValue::from_str(v).unwrap());
        }
        h
    }

    const GET_AUTH: &str = "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=host;range;x-amz-content-sha256;x-amz-date,Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41";

    fn get_headers(auth: &str) -> HeaderMap {
        headers(&[
            ("host", "examplebucket.s3.amazonaws.com"),
            ("range", "bytes=0-9"),
            ("x-amz-content-sha256", EMPTY_SHA256),
            ("x-amz-date", "20130524T000000Z"),
            ("authorization", auth),
        ])
    }

    #[test]
    fn header_get_example() {
        let a = verify(&config(), "GET", "/test.txt", "", &get_headers(GET_AUTH), T + 1000).unwrap();
        assert_eq!(a.access_key, AK);
        assert_eq!(a.payload, Payload::Sha256(<[u8; 32]>::try_from(crate::util::unhex(EMPTY_SHA256).unwrap()).unwrap()));
    }

    #[test]
    fn header_rejections() {
        let c = config();
        // Any change to what was signed breaks the signature.
        assert!(verify(&c, "GET", "/test2.txt", "", &get_headers(GET_AUTH), T).is_err());
        assert!(verify(&c, "HEAD", "/test.txt", "", &get_headers(GET_AUTH), T).is_err());
        assert!(verify(&c, "GET", "/test.txt", "a=b", &get_headers(GET_AUTH), T).is_err());
        let mut h = get_headers(GET_AUTH);
        h.insert("range", HeaderValue::from_static("bytes=0-10"));
        assert!(verify(&c, "GET", "/test.txt", "", &h, T).is_err());
        // An unsigned x-amz header is refused.
        let mut h = get_headers(GET_AUTH);
        h.insert("x-amz-meta-x", HeaderValue::from_static("1"));
        assert!(verify(&c, "GET", "/test.txt", "", &h, T).is_err());
        // Too far from the server's clock.
        assert!(verify(&c, "GET", "/test.txt", "", &get_headers(GET_AUTH), T + 16 * 60 * 1000).is_err());
        assert!(verify(&c, "GET", "/test.txt", "", &get_headers(GET_AUTH), T - 16 * 60 * 1000).is_err());
        // A one-character change in the signature.
        let bad = GET_AUTH.replace("db41", "db42");
        assert_eq!(verify(&c, "GET", "/test.txt", "", &get_headers(&bad), T).err().unwrap().code, "SignatureDoesNotMatch");
        // Unknown key; malformed header; missing signed host.
        let unk = GET_AUTH.replace(AK, "AKIAIOSFODNN7EXAMPLF");
        assert_eq!(verify(&c, "GET", "/test.txt", "", &get_headers(&unk), T).err().unwrap().code, "InvalidAccessKeyId");
        assert!(verify(&c, "GET", "/test.txt", "", &get_headers("AWS4-HMAC-SHA256 garbage"), T).is_err());
        let nohost = GET_AUTH.replace("host;", "");
        assert!(verify(&c, "GET", "/test.txt", "", &get_headers(&nohost), T).is_err());
        // No credentials at all.
        let mut h = get_headers(GET_AUTH);
        h.remove("authorization");
        assert_eq!(verify(&c, "GET", "/test.txt", "", &h, T).err().unwrap().code, "AccessDenied");
    }

    const PRESIGNED: &str = "X-Amz-Algorithm=AWS4-HMAC-SHA256&X-Amz-Credential=AKIAIOSFODNN7EXAMPLE%2F20130524%2Fus-east-1%2Fs3%2Faws4_request&X-Amz-Date=20130524T000000Z&X-Amz-Expires=86400&X-Amz-SignedHeaders=host&X-Amz-Signature=aeeed9bbccd4d02ee5c0109b86d86835f995330da4c265957d157751f604d404";

    #[test]
    fn presigned_example() {
        let c = config();
        let h = headers(&[("host", "examplebucket.s3.amazonaws.com")]);
        let a = verify(&c, "GET", "/test.txt", PRESIGNED, &h, T + 3_600_000).unwrap();
        assert!(a.presigned);
        assert_eq!(a.payload, Payload::Unsigned);
        // Expired, not yet valid, tampered, and mixed with a header signature.
        assert!(verify(&c, "GET", "/test.txt", PRESIGNED, &h, T + 86_401_000).is_err());
        assert!(verify(&c, "GET", "/test.txt", PRESIGNED, &h, T - 16 * 60 * 1000).is_err());
        assert!(verify(&c, "GET", "/test.txt", &PRESIGNED.replace("86400", "86401"), &h, T).is_err());
        assert!(verify(&c, "GET", "/other.txt", PRESIGNED, &h, T).is_err());
        let mut both = h.clone();
        both.insert("authorization", HeaderValue::from_str(GET_AUTH).unwrap());
        assert!(verify(&c, "GET", "/test.txt", PRESIGNED, &both, T).is_err());
        let long = PRESIGNED.replace("X-Amz-Expires=86400", "X-Amz-Expires=604801");
        assert!(verify(&c, "GET", "/test.txt", &long, &h, T).is_err());
    }

    #[test]
    fn signs_what_verify_accepts() {
        let c = config();
        for (method, path, query) in [
            ("HEAD", "/examplebucket/a%20b/c%2Bd", ""),
            ("GET", "/examplebucket", "list-type=2&prefix=a%2F&start-after=x%20y&max-keys=5&encoding-type=url"),
            ("DELETE", "/examplebucket/%C3%BCml%C3%A4ut", ""),
            ("GET", "/examplebucket", "uploads&key-marker=k"),
        ] {
            let mut h = headers(&[("host", "10.0.0.2:9000"), ("x-fillstore-if-mtime", "123")]);
            sign(AK, SK, method, path, query, &mut h, EMPTY_SHA256, T);
            let a = verify(&c, method, path, query, &h, T + 1000).unwrap();
            assert_eq!(a.access_key, AK);
            assert!(!a.presigned);
            // The signature covers the method, path, query and every header.
            assert!(verify(&c, "PUT", path, query, &h, T).is_err());
            assert!(verify(&c, method, "/examplebucket/other", query, &h, T).is_err());
            assert!(verify(&c, method, path, "max-keys=6", &h, T).is_err());
            let mut t = h.clone();
            t.insert("x-fillstore-if-mtime", HeaderValue::from_static("124"));
            assert_eq!(verify(&c, method, path, query, &t, T).err().unwrap().code, "SignatureDoesNotMatch");
        }
        let mut h = headers(&[("host", "x")]);
        sign(AK, "not-the-secret-0123456789abcdefghij", "GET", "/examplebucket", "", &mut h, "UNSIGNED-PAYLOAD", T);
        assert_eq!(verify(&c, "GET", "/examplebucket", "", &h, T).err().unwrap().code, "SignatureDoesNotMatch");
    }

    #[test]
    fn chunked_example() {
        let h = headers(&[
            ("host", "s3.amazonaws.com"),
            ("x-amz-date", "20130524T000000Z"),
            ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ("x-amz-content-sha256", "STREAMING-AWS4-HMAC-SHA256-PAYLOAD"),
            ("content-encoding", "aws-chunked"),
            ("x-amz-decoded-content-length", "66560"),
            ("content-length", "66824"),
            (
                "authorization",
                "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request,SignedHeaders=content-encoding;content-length;host;x-amz-content-sha256;x-amz-date;x-amz-decoded-content-length;x-amz-storage-class,Signature=4f232c4386841ef735655705268965c44a0e4690baa4adea153f7db9fa80a0a9",
            ),
        ]);
        let a = verify(&config(), "PUT", "/examplebucket/chunkObject.txt", "", &h, T).unwrap();
        assert_eq!(a.payload, Payload::Chunked { signed: true, trailer: false });

        // The example body, fed to the decoder in awkward pieces to exercise every boundary.
        let mut body = Vec::new();
        body.extend_from_slice(b"10000;chunk-signature=ad80c730a21e5b8d04586a2213dd63b9a0e99e0e2307b0ade35a65485a288648\r\n");
        body.extend(std::iter::repeat_n(b'a', 65536));
        body.extend_from_slice(b"\r\n400;chunk-signature=0055627c9e194cb4542bae2aa5492e3c1575bbb81b612b7d234b86a503ef5497\r\n");
        body.extend(std::iter::repeat_n(b'a', 1024));
        body.extend_from_slice(b"\r\n0;chunk-signature=b6c6ea8a5354eaf15b3cb7646744f4275b71ea724fed81ceb9323e279d449df9\r\n\r\n");
        assert_eq!(body.len(), 66824);
        for step in [1, 7, 100, 4096, body.len()] {
            let mut d = crate::chunked::ChunkDecoder::new(a.chunks.clone(), false, 66560);
            let mut out = Vec::new();
            for piece in body.chunks(step) {
                d.feed(bytes::Bytes::copy_from_slice(piece), &mut out).unwrap();
            }
            assert_eq!(d.finish().unwrap(), 66560);
            assert_eq!(out.iter().map(|b| b.len()).sum::<usize>(), 66560);
        }
        // A flipped data byte, a swapped signature, a dropped final chunk, and too much data all fail.
        let mut bad = body.clone();
        bad[100] = b'b';
        let feed = |b: &[u8], limit| {
            let mut d = crate::chunked::ChunkDecoder::new(a.chunks.clone(), false, limit);
            let mut out = Vec::new();
            d.feed(bytes::Bytes::copy_from_slice(b), &mut out).and_then(|_| d.finish().map(|_| ()))
        };
        assert!(feed(&bad, 66560).is_err());
        let swapped = String::from_utf8_lossy(&body).replace("ad80c730", "ad80c731");
        assert!(feed(swapped.as_bytes(), 66560).is_err());
        assert!(feed(&body[..body.len() - 88], 66560).is_err());
        assert!(feed(&body, 66000).is_err());
    }
}
