//! The integrity checksums current AWS SDKs send with uploads: CRC32, CRC32C, CRC64NVME, SHA-1 and SHA-256.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as B64;
use sha1::Sha1;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Algorithm {
    Crc32,
    Crc32c,
    Crc64Nvme,
    Sha1,
    Sha256,
}

impl Algorithm {
    pub const ALL: [Algorithm; 5] = [Algorithm::Crc32, Algorithm::Crc32c, Algorithm::Crc64Nvme, Algorithm::Sha1, Algorithm::Sha256];

    pub fn header(self) -> &'static str {
        match self {
            Algorithm::Crc32 => "x-amz-checksum-crc32",
            Algorithm::Crc32c => "x-amz-checksum-crc32c",
            Algorithm::Crc64Nvme => "x-amz-checksum-crc64nvme",
            Algorithm::Sha1 => "x-amz-checksum-sha1",
            Algorithm::Sha256 => "x-amz-checksum-sha256",
        }
    }

    pub fn from_header(name: &str) -> Option<Algorithm> {
        Self::ALL.into_iter().find(|a| a.header().eq_ignore_ascii_case(name.trim()))
    }

    /// From `x-amz-sdk-checksum-algorithm` or `x-amz-checksum-algorithm` values such as `CRC32`.
    pub fn from_name(name: &str) -> Option<Algorithm> {
        Self::ALL.into_iter().find(|a| a.header()["x-amz-checksum-".len()..].eq_ignore_ascii_case(name.trim()))
    }

    pub fn id(self) -> u8 {
        self as u8
    }

    pub fn from_id(id: u8) -> Option<Algorithm> {
        Self::ALL.get(id as usize).copied()
    }

    fn len(self) -> usize {
        match self {
            Algorithm::Crc32 | Algorithm::Crc32c => 4,
            Algorithm::Crc64Nvme => 8,
            Algorithm::Sha1 => 20,
            Algorithm::Sha256 => 32,
        }
    }

    /// Decodes a header or trailer value, checking it has this algorithm's length.
    pub fn decode(self, value: &str) -> Option<Vec<u8>> {
        B64.decode(value.trim()).ok().filter(|v| v.len() == self.len())
    }
}

pub fn encode(bytes: &[u8]) -> String {
    B64.encode(bytes)
}

pub enum Hasher {
    Crc32(crc32fast::Hasher),
    Crc32c(u32),
    Crc64Nvme(crc64fast_nvme::Digest),
    Sha1(Sha1),
    Sha256(Sha256),
}

impl Hasher {
    pub fn new(a: Algorithm) -> Hasher {
        match a {
            Algorithm::Crc32 => Hasher::Crc32(crc32fast::Hasher::new()),
            Algorithm::Crc32c => Hasher::Crc32c(0),
            Algorithm::Crc64Nvme => Hasher::Crc64Nvme(crc64fast_nvme::Digest::new()),
            Algorithm::Sha1 => Hasher::Sha1(Sha1::new()),
            Algorithm::Sha256 => Hasher::Sha256(Sha256::new()),
        }
    }

    pub fn update(&mut self, data: &[u8]) {
        match self {
            Hasher::Crc32(h) => h.update(data),
            Hasher::Crc32c(c) => *c = crc32c::crc32c_append(*c, data),
            Hasher::Crc64Nvme(h) => h.write(data),
            Hasher::Sha1(h) => h.update(data),
            Hasher::Sha256(h) => h.update(data),
        }
    }

    pub fn finish(self) -> Vec<u8> {
        match self {
            Hasher::Crc32(h) => h.finalize().to_be_bytes().to_vec(),
            Hasher::Crc32c(c) => c.to_be_bytes().to_vec(),
            Hasher::Crc64Nvme(h) => h.sum64().to_be_bytes().to_vec(),
            Hasher::Sha1(h) => h.finalize().to_vec(),
            Hasher::Sha256(h) => h.finalize().to_vec(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sum(a: Algorithm, data: &[u8]) -> String {
        let mut h = Hasher::new(a);
        h.update(&data[..3]);
        h.update(&data[3..]);
        encode(&h.finish())
    }

    #[test]
    fn known_values() {
        // "123456789" check values from the CRC catalogue, base64 of the big-endian result.
        assert_eq!(sum(Algorithm::Crc32, b"123456789"), encode(&0xCBF43926u32.to_be_bytes()));
        assert_eq!(sum(Algorithm::Crc32c, b"123456789"), encode(&0xE3069283u32.to_be_bytes()));
        assert_eq!(sum(Algorithm::Crc64Nvme, b"123456789"), encode(&0xAE8B14860A799888u64.to_be_bytes()));
        assert_eq!(Algorithm::from_name("crc64nvme"), Some(Algorithm::Crc64Nvme));
        assert_eq!(Algorithm::from_header("X-Amz-Checksum-Sha256"), Some(Algorithm::Sha256));
        assert!(Algorithm::Crc32.decode("AAAA").is_none());
        assert!(Algorithm::Crc32.decode("AAAAAA==").is_some());
    }
}
