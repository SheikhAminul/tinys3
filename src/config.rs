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
    /// Log one JSON object per line instead of plain text.
    pub log_json: bool,
    /// Serve Prometheus metrics at `/-/metrics`.
    pub metrics: bool,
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
    /// Set when this is a gateway's configuration.
    pub gateway: Option<Gateway>,
}

/// What the configuration file is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Node,
    Gateway,
}

#[derive(Debug)]
pub struct Gateway {
    /// Nodes in fill order: new objects go to the first with room.
    pub nodes: Vec<NodeAddr>,
    /// The key the gateway signs its own requests with. Every node must accept it with read and write access.
    pub access_key: String,
    pub secret_key: String,
    /// Certificates to trust for `https` nodes. Without it, the system's roots are used.
    pub ca_file: Option<PathBuf>,
    /// A multipart upload starts only on a node with at least this much room, since its parts can't move later.
    pub multipart_headroom: u64,
}

#[derive(Debug, Clone)]
pub struct NodeAddr {
    pub id: String,
    pub https: bool,
    /// `host:port`, as the URL gives it.
    pub authority: String,
    /// The host name alone, for TLS.
    pub host: String,
    pub port: u16,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    listen: String,
    #[serde(default)]
    data_dir: Option<PathBuf>,
    #[serde(default)]
    capacity: Option<String>,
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
    log_format: Option<String>,
    #[serde(default)]
    metrics: bool,
    #[serde(default)]
    node_id: Option<String>,
    #[serde(default)]
    max_uploads: Option<usize>,
    #[serde(default)]
    upload_expiry_days: Option<u32>,
    #[serde(default)]
    tls: Option<RawTls>,
    #[serde(default)]
    ca_file: Option<PathBuf>,
    #[serde(default)]
    multipart_headroom: Option<String>,
    #[serde(default)]
    gateway_key: Option<RawGatewayKey>,
    #[serde(default)]
    nodes: Vec<RawNode>,
    buckets: Vec<String>,
    keys: Vec<RawKey>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGatewayKey {
    access_key: String,
    secret_key: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawNode {
    id: String,
    url: String,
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
    pub fn load(path: &std::path::Path, role: Role) -> Result<Config, String> {
        let meta = std::fs::metadata(path).map_err(|e| format!("can't read {}: {e}", path.display()))?;
        {
            use std::os::unix::fs::PermissionsExt;
            if meta.permissions().mode() & 0o077 != 0 {
                return Err(format!("{} holds secret keys but other users can read it; run `chmod 600 {}`", path.display(), path.display()));
            }
        }
        let text = std::fs::read_to_string(path).map_err(|e| format!("can't read {}: {e}", path.display()))?;
        Self::parse_as(&text, role)
    }

    #[cfg(test)]
    pub fn parse(text: &str) -> Result<Config, String> {
        Self::parse_as(text, Role::Node)
    }

    pub fn parse_as(text: &str, role: Role) -> Result<Config, String> {
        let raw: RawConfig = toml::from_str(text).map_err(|e| format!("config: {e}"))?;
        let listen: SocketAddr = raw.listen.parse().map_err(|_| format!("config: listen `{}` isn't an address like 0.0.0.0:9000", raw.listen))?;
        let size = |field: &str, v: &str| parse_size(v).ok_or_else(|| format!("config: {field} `{v}` isn't a size like 50GB"));
        let gateway = match role {
            Role::Node => {
                if !raw.nodes.is_empty() || raw.gateway_key.is_some() || raw.ca_file.is_some() || raw.multipart_headroom.is_some() {
                    return Err("config: nodes, gateway_key, ca_file and multipart_headroom belong in a gateway's config; run `tinys3 gateway`".into());
                }
                None
            }
            Role::Gateway => {
                let node_only = [
                    ("data_dir", raw.data_dir.is_some()),
                    ("capacity", raw.capacity.is_some()),
                    ("min_free", raw.min_free.is_some()),
                    ("index_cache", raw.index_cache.is_some()),
                    ("node_id", raw.node_id.is_some()),
                    ("max_uploads", raw.max_uploads.is_some()),
                    ("upload_expiry_days", raw.upload_expiry_days.is_some()),
                ];
                if let Some((name, _)) = node_only.iter().find(|(_, set)| *set) {
                    return Err(format!("config: {name} is a storage node setting; a gateway doesn't use it"));
                }
                Some(parse_gateway(&raw, &size)?)
            }
        };
        let capacity = match (role, &raw.capacity) {
            (Role::Node, Some(c)) => size("capacity", c)?,
            (Role::Node, None) => return Err("config: set capacity, the most this node may hold, like \"50GB\"".into()),
            (Role::Gateway, _) => u64::MAX,
        };
        let data_dir = match (role, raw.data_dir) {
            (Role::Node, Some(d)) => d,
            (Role::Node, None) => return Err("config: set data_dir, where objects are stored".into()),
            (Role::Gateway, _) => PathBuf::new(),
        };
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
            if !valid_access_key(&k.access_key) {
                return Err(format!("config: access key `{}` must be 16 to 128 letters and digits", k.access_key));
            }
            if !valid_secret(&k.secret_key) {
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
        let log_json = match raw.log_format.as_deref() {
            None | Some("text") => false,
            Some("json") => true,
            Some(other) => return Err(format!("config: log_format must be \"text\" or \"json\", not {other:?}")),
        };
        Ok(Config {
            listen,
            data_dir,
            capacity,
            min_free,
            max_object_size,
            max_connections,
            index_cache,
            access_log: raw.access_log,
            log_json,
            metrics: raw.metrics,
            node_id: raw.node_id,
            max_uploads,
            upload_expiry_ms: expiry_days as i64 * 86_400_000,
            tls: raw.tls.map(|t| crate::tls::Files { cert: t.cert, key: t.key }),
            buckets: raw.buckets,
            keys,
            gateway,
        })
    }
}

fn parse_gateway(raw: &RawConfig, size: &dyn Fn(&str, &str) -> Result<u64, String>) -> Result<Gateway, String> {
    let Some(gk) = &raw.gateway_key else {
        return Err("config: set [gateway_key], the key this gateway signs its own requests with".into());
    };
    if !valid_access_key(&gk.access_key) || !valid_secret(&gk.secret_key) {
        return Err("config: the gateway key needs a 16 to 128 character access key and a 32 to 128 character secret".into());
    }
    if raw.keys.iter().any(|k| k.access_key == gk.access_key) {
        return Err("config: the gateway key must differ from every client key".into());
    }
    if raw.nodes.is_empty() {
        return Err("config: list the storage nodes under [[nodes]], in the order they should fill".into());
    }
    let mut nodes: Vec<NodeAddr> = Vec::new();
    for n in &raw.nodes {
        if !(1..=16).contains(&n.id.len()) || !n.id.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-') {
            return Err(format!("config: node id `{}` must be 1 to 16 letters, digits or hyphens", n.id));
        }
        if nodes.iter().any(|m| m.id == n.id) {
            return Err(format!("config: node id `{}` appears twice", n.id));
        }
        nodes.push(parse_node_url(&n.id, &n.url)?);
    }
    let multipart_headroom = raw.multipart_headroom.as_deref().map(|v| size("multipart_headroom", v)).transpose()?.unwrap_or(5 << 30);
    Ok(Gateway { nodes, access_key: gk.access_key.clone(), secret_key: gk.secret_key.clone(), ca_file: raw.ca_file.clone(), multipart_headroom })
}

/// `http://host:port` or `https://host:port`, with no path, user or query.
pub(crate) fn parse_node_url(id: &str, url: &str) -> Result<NodeAddr, String> {
    let bad = || format!("config: node `{id}` url `{url}` must look like http://10.0.0.2:9000 or https://node1.example.com:9000");
    let (https, rest) = if let Some(r) = url.strip_prefix("https://") {
        (true, r)
    } else if let Some(r) = url.strip_prefix("http://") {
        (false, r)
    } else {
        return Err(bad());
    };
    let authority = rest.strip_suffix('/').unwrap_or(rest);
    if authority.is_empty() || authority.contains(['/', '@', '?', '#', ' ']) {
        return Err(bad());
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || h.starts_with('[') => match p.parse::<u16>() {
            Ok(p) if !h.contains(':') || h.starts_with('[') => (h, p),
            _ => return Err(bad()),
        },
        _ => (authority, if https { 443 } else { 80 }),
    };
    let host = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')).unwrap_or(host);
    if host.is_empty() {
        return Err(bad());
    }
    Ok(NodeAddr { id: id.to_string(), https, authority: authority.to_string(), host: host.to_string(), port })
}

fn valid_access_key(k: &str) -> bool {
    (16..=128).contains(&k.len()) && k.bytes().all(|c| c.is_ascii_alphanumeric())
}

fn valid_secret(s: &str) -> bool {
    (32..=128).contains(&s.len()) && s.bytes().all(|c| c.is_ascii_graphic())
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

    const GW: &str = r#"
listen = "0.0.0.0:9000"
buckets = ["files"]
ca_file = "/etc/tinys3/ca.pem"
multipart_headroom = "1GB"
[gateway_key]
access_key = "GATEWAYKEY0000001"
secret_key = "gatewaysecret-0123456789abcdefghijk"
[[nodes]]
id = "node1"
url = "http://10.0.0.2:9000"
[[nodes]]
id = "node-2"
url = "https://store2.example.com:9443/"
[[keys]]
access_key = "AKIAEXAMPLE000001"
secret_key = "0123456789abcdef0123456789abcdef"
read_write = ["files"]
"#;

    #[test]
    fn parses_gateway() {
        let c = Config::parse_as(GW, Role::Gateway).unwrap();
        let g = c.gateway.unwrap();
        assert_eq!(g.access_key, "GATEWAYKEY0000001");
        assert_eq!(g.multipart_headroom, 1_000_000_000);
        assert_eq!(g.ca_file.as_deref(), Some(std::path::Path::new("/etc/tinys3/ca.pem")));
        let ids: Vec<&str> = g.nodes.iter().map(|n| n.id.as_str()).collect();
        assert_eq!(ids, ["node1", "node-2"]);
        let (a, b) = (&g.nodes[0], &g.nodes[1]);
        assert_eq!((a.https, a.authority.as_str(), a.host.as_str(), a.port), (false, "10.0.0.2:9000", "10.0.0.2", 9000));
        assert_eq!((b.https, b.authority.as_str(), b.host.as_str(), b.port), (true, "store2.example.com:9443", "store2.example.com", 9443));
        assert!(c.keys.contains_key("AKIAEXAMPLE000001") && !c.keys.contains_key("GATEWAYKEY0000001"));
        // Defaults: no ca_file, 5 GiB of headroom, the scheme's port.
        let c = Config::parse_as(&GW.replace("ca_file = \"/etc/tinys3/ca.pem\"\nmultipart_headroom = \"1GB\"\n", ""), Role::Gateway).unwrap();
        let g = c.gateway.unwrap();
        assert_eq!((g.ca_file, g.multipart_headroom), (None, 5 << 30));
        let n = |url: &str| parse_node_url("n", url);
        assert_eq!(n("http://h").unwrap().port, 80);
        assert_eq!(n("https://h").unwrap().port, 443);
        let v6 = n("http://[::1]:9000").unwrap();
        assert_eq!((v6.host.as_str(), v6.authority.as_str(), v6.port), ("::1", "[::1]:9000", 9000));
    }

    #[test]
    fn rejects_bad_gateway_config() {
        let bad = |text: &str| Config::parse_as(text, Role::Gateway).is_err();
        // A gateway config is not a node config, and the reverse.
        assert!(Config::parse_as(GW, Role::Node).is_err());
        assert!(bad(OK));
        for node_only in ["data_dir = \"/tmp/x\"", "capacity = \"1GB\"", "min_free = \"1GB\"", "node_id = \"a\"", "max_uploads = 5", "upload_expiry_days = 2"] {
            assert!(bad(&GW.replace("buckets =", &format!("{node_only}\nbuckets ="))), "{node_only}");
        }
        assert!(bad(&GW.replace("[gateway_key]\naccess_key = \"GATEWAYKEY0000001\"\nsecret_key = \"gatewaysecret-0123456789abcdefghijk\"\n", "")));
        assert!(bad(&GW.replace("gatewaysecret-0123456789abcdefghijk", "short")));
        assert!(bad(&GW.replace("GATEWAYKEY0000001", "AKIAEXAMPLE000001")));
        assert!(bad(&GW.replace("id = \"node-2\"", "id = \"node1\"")));
        assert!(bad(&GW.replace("id = \"node-2\"", "id = \"node 2\"")));
        assert!(bad(&GW.replace("id = \"node-2\"", "id = \"a-very-long-node-name\"")));
        assert!(bad(&GW.replace("multipart_headroom = \"1GB\"", "multipart_headroom = \"lots\"")));
        assert!(bad(&GW.replace("url = \"http://10.0.0.2:9000\"", "unknown = 1\nurl = \"http://10.0.0.2:9000\"")));
        let mut no_nodes = GW.to_string();
        while let Some(i) = no_nodes.find("[[nodes]]") {
            let end = no_nodes[i..].find("[[keys]]").map_or(no_nodes.len(), |e| i + e);
            let next = no_nodes[i + 1..].find("[[nodes]]").map_or(end, |e| i + 1 + e).min(end);
            no_nodes.replace_range(i..next, "");
        }
        assert!(bad(&no_nodes));
        for url in [
            "ftp://h:1",
            "http://",
            "http://user@h:1",
            "http://h:1/path",
            "http://h:1?x",
            "http://h:port",
            "http://h:99999",
            "10.0.0.2:9000",
            "http://h:1#f",
            "http://[::1]",
        ] {
            assert!(parse_node_url("n", url).is_err(), "{url}");
        }
    }

    #[test]
    fn parses_tls() {
        let c = Config::parse(&OK.replace("[[keys]]", "[tls]\ncert = \"c.pem\"\nkey = \"k.pem\"\n[[keys]]")).unwrap();
        let t = c.tls.unwrap();
        assert_eq!((t.cert.to_str(), t.key.to_str()), (Some("c.pem"), Some("k.pem")));
        assert!(Config::parse(OK).unwrap().tls.is_none());
    }
}
