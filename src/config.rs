//! The configuration file: where to listen, where data lives, which keys may reach which buckets.

use crate::util::parse_size;
use serde::Deserialize;
use std::collections::HashMap;
use std::net::SocketAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Read,
    ReadWrite,
}

#[derive(Debug)]
pub struct Key {
    pub secret: String,
    /// Bucket name to access. `*` stands for every bucket.
    pub buckets: HashMap<String, Access>,
}

impl Key {
    pub fn access(&self, bucket: &str) -> Option<Access> {
        self.buckets.get(bucket).or_else(|| self.buckets.get("*")).copied()
    }
}

#[derive(Debug)]
pub struct Config {
    pub listen: SocketAddr,
    pub data_dir: PathBuf,
    /// The most this node may hold, in bytes.
    pub capacity: u64,
    /// Writes are refused once the disk's real free space would fall below this.
    pub min_free: u64,
    pub max_object_size: u64,
    pub max_connections: usize,
    /// Memory the index may use as cache. More helps listing and reads on nodes with many objects.
    pub index_cache: usize,
    /// Log one line per request to stderr.
    pub access_log: bool,
    /// This node's name in a gateway's list; it prefixes upload ids so the gateway can route parts.
    pub node_id: Option<String>,
    /// The most unfinished multipart uploads this node keeps at once.
    pub max_uploads: usize,
    /// Unfinished multipart uploads older than this are removed, in milliseconds.
    pub upload_expiry_ms: i64,
    /// Serve HTTPS with these files instead of plain HTTP.
    pub tls: Option<crate::tls::Files>,
    pub buckets: Vec<String>,
    pub keys: HashMap<String, Key>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    listen: String,
    data_dir: PathBuf,
    capacity: String,
    #[serde(default)]
    min_free: Option<String>,
    #[serde(default)]
    max_object_size: Option<String>,
    #[serde(default)]
    max_connections: Option<usize>,
    #[serde(default)]
    index_cache: Option<String>,
    #[serde(default)]
    access_log: bool,
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    max_uploads: Option<usize>,
    #[serde(default)]
    upload_expiry_days: Option<u32>,
    #[serde(default)]
    tls: Option<RawTls>,
    buckets: Vec<String>,
    keys: Vec<RawKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTls {
    cert: PathBuf,
    key: PathBuf,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKey {
    access_key: String,
    secret_key: String,
    #[serde(default)]
    read: Vec<String>,
    #[serde(default)]
    read_write: Vec<String>,
}

/// S3's rules for bucket names, without the legacy exceptions.
pub fn valid_bucket_name(name: &str) -> bool {
    let b = name.as_bytes();
    (3..=63).contains(&b.len())
        && b.iter().all(|&c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-' || c == b'.')
        && b[0].is_ascii_alphanumeric()
        && b[b.len() - 1].is_ascii_alphanumeric()
        && !name.contains("..")
        && !name.split('.').all(|p| p.parse::<u8>().is_ok())
}

impl Config {
    pub fn load(path: &std::path::Path) -> Result<Config, String> {
        let meta = std::fs::metadata(path).map_err(|e| format!("can't read {}: {e}", path.display()))?;
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(format!("{} holds secret keys but other users can read it; run `chmod 600 {}`", path.display(), path.display()));
            }
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("can't read {}: {e}", path.display()))?;
        Self::parse(&text)
    }

    pub fn parse(text: &str) -> Result<Config, String> {
        let raw: RawConfig = toml::from_str(text).map_err(|e| format!("config: {e}"))?;
        let listen: SocketAddr = raw.listen.parse().map_err(|_| format!("config: listen `{}` isn't an address like 0.0.0.0:9000", raw.listen))?;
        let size = |field: &str, v: &str| parse_size(v).ok_or_else(|| format!("config: {field} `{v}` isn't a size like 50GB"));
        let capacity = size("capacity", &raw.capacity)?;
        let min_free = raw.min_free.as_deref().map(|v| size("min_free", v)).transpose()?.unwrap_or(1_000_000_000);
        let max_object_size = raw.max_object_size.as_deref().map(|v| size("max_object_size", v)).transpose()?.unwrap_or(5 << 30);
        let max_connections = raw.max_connections.unwrap_or(256);
        let index_cache = raw.index_cache.as_deref().map(|v| size("index_cache", v)).transpose()?.unwrap_or(32 << 20) as usize;
        if max_connections == 0 || max_object_size == 0 || capacity == 0 {
            return Err("config: capacity, max_object_size and max_connections must be above zero".into());
        }
        if let Some(id) = &raw.node_id
            && (!(1..=16).contains(&id.len()) || !id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-'))
        {
            return Err(format!("config: node_id `{id}` must be 1 to 16 letters, digits or hyphens"));
        }
        let max_uploads = raw.max_uploads.unwrap_or(1000);
        let expiry_days = raw.upload_expiry_days.unwrap_or(7);
        if max_uploads == 0 || expiry_days == 0 {
            return Err("config: max_uploads and upload_expiry_days must be above zero".into());
        }
        if raw.buckets.is_empty() {
            return Err("config: list at least one bucket".into());
        }
        for b in &raw.buckets {
            if !valid_bucket_name(b) {
                return Err(format!("config: `{b}` isn't a valid bucket name"));
            }
        }
        if raw.keys.is_empty() {
            return Err("config: add at least one key".into());
        }
        let mut keys = HashMap::new();
        for k in raw.keys {
            if k.access_key.len() < 16 || k.access_key.len() > 128 || !k.access_key.bytes().all(|c| c.is_ascii_alphanumeric()) {
                return Err(format!("config: access key `{}` must be 16 to 128 letters and digits", k.access_key));
            }
            if k.secret_key.len() < 32 || k.secret_key.len() > 128 || !k.secret_key.bytes().all(|c| c.is_ascii_graphic()) {
                return Err(format!("config: the secret for `{}` must be 32 to 128 printable characters", k.access_key));
            }
            let mut buckets = HashMap::new();
            for (list, access) in [(&k.read, Access::Read), (&k.read_write, Access::ReadWrite)] {
                for b in list {
                    if b != "*" && !raw.buckets.contains(b) {
                        return Err(format!("config: key `{}` names unknown bucket `{b}`", k.access_key));
                    }
                    let e = buckets.entry(b.clone()).or_insert(access);
                    if access == Access::ReadWrite {
                        *e = Access::ReadWrite;
                    }
                }
            }
            if buckets.is_empty() {
                return Err(format!("config: key `{}` can reach no bucket", k.access_key));
            }
            if keys.insert(k.access_key.clone(), Key { secret: k.secret_key, buckets }).is_some() {
                return Err(format!("config: access key `{}` appears twice", k.access_key));
            }
        }
        Ok(Config {
            listen,
            data_dir: raw.data_dir,
            capacity,
            min_free,
            max_object_size,
            max_connections,
            index_cache,
            access_log: raw.access_log,
            node_id: raw.node_id,
            max_uploads,
            upload_expiry_ms: expiry_days as i64 * 86_400_000,
            tls: raw.tls.map(|t| crate::tls::Files { cert: t.cert, key: t.key }),
            buckets: raw.buckets,
            keys,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OK: &str = r#"
listen = "127.0.0.1:9000"
data_dir = "/tmp/x"
capacity = "50GB"
buckets = ["files", "media.bucket"]
[[keys]]
access_key = "AKIAEXAMPLE000001"
secret_key = "0123456789abcdef0123456789abcdef"
read = ["media.bucket"]
read_write = ["files"]
"#;

    #[test]
    fn parses() {
        let c = Config::parse(OK).unwrap();
        assert_eq!(c.capacity, 50_000_000_000);
        let k = &c.keys["AKIAEXAMPLE000001"];
        assert_eq!(k.access("files"), Some(Access::ReadWrite));
        assert_eq!(k.access("media.bucket"), Some(Access::Read));
        assert_eq!(k.access("other"), None);
    }

    #[test]
    fn rejects_bad_input() {
        assert!(Config::parse(&OK.replace("files\", \"media", "Files\", \"media")).is_err());
        assert!(Config::parse(&OK.replace("0123456789abcdef0123456789abcdef", "short")).is_err());
        assert!(Config::parse(&OK.replace("read = [\"media.bucket\"]", "read = [\"nope\"]")).is_err());
        assert!(Config::parse(&format!("{OK}\nunknown = 1")).is_err());
        assert!(!valid_bucket_name("192.168.1.1"));
        assert!(!valid_bucket_name("a..b"));
        assert!(valid_bucket_name("my-bucket.1"));
        assert!(Config::parse(&OK.replace("capacity", "node_id = \"bad id\"\ncapacity")).is_err());
        assert!(Config::parse(&OK.replace("[[keys]]", "[tls]\ncert = \"c.pem\"\n[[keys]]")).is_err());
    }

    #[test]
    fn parses_tls() {
        let c = Config::parse(&OK.replace("[[keys]]", "[tls]\ncert = \"c.pem\"\nkey = \"k.pem\"\n[[keys]]")).unwrap();
        let t = c.tls.unwrap();
        assert_eq!((t.cert.to_str(), t.key.to_str()), (Some("c.pem"), Some("k.pem")));
        assert!(Config::parse(OK).unwrap().tls.is_none());
    }
}
