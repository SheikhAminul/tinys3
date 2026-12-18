//! Decodes `aws-chunked` upload bodies as they arrive, checking chunk signatures and collecting trailing checksums.
//!
//! Wire format: `<hex size>[;chunk-signature=<sig>]\r\n<data>\r\n` repeated, ending with a zero-size chunk, then
//! (with trailers) `name:value\r\n` lines and an empty line. Nothing is buffered beyond one header or trailer line.

use crate::auth::ChunkSigner;
use crate::error::S3Error;
use bytes::{Buf, Bytes, BytesMut};
use sha2::{Digest, Sha256};

const MAX_LINE: usize = 4096;
const MAX_TRAILER_BYTES: usize = 4096;
const MAX_TRAILERS: usize = 8;

enum State {
    SizeLine,
    Data(u64),
    DataEnd,
    FinalEnd,
    Trailers,
    Done,
}

pub struct ChunkDecoder {
    state: State,
    line: BytesMut,
    signer: Option<ChunkSigner>,
    chunk_hash: Option<Sha256>,
    chunk_sig: String,
    expect_trailers: bool,
    trailer_bytes: usize,
    pub trailers: Vec<(String, String)>,
    trailer_signature: Option<String>,
    /// Line-end bytes seen after the end of the body.
    after_end: usize,
    /// Decoded bytes so far, checked against `limit`.
    decoded: u64,
    limit: u64,
}

fn malformed() -> S3Error {
    S3Error::new(hyper::StatusCode::BAD_REQUEST, "InvalidChunkSizeError", "The chunked upload body is malformed.")
}

impl ChunkDecoder {
    pub fn new(signer: Option<ChunkSigner>, expect_trailers: bool, limit: u64) -> Self {
        ChunkDecoder {
            state: State::SizeLine,
            line: BytesMut::new(),
            signer,
            chunk_hash: None,
            chunk_sig: String::new(),
            expect_trailers,
            trailer_bytes: 0,
            trailers: Vec::new(),
            trailer_signature: None,
            after_end: 0,
            decoded: 0,
            limit,
        }
    }

    /// Takes one line (without its CRLF) from `input`, or returns None when more bytes are needed.
    fn take_line(&mut self, input: &mut Bytes) -> Result<Option<Bytes>, S3Error> {
        if let Some(pos) = input.iter().position(|&b| b == b'\n') {
            self.line.extend_from_slice(&input[..pos]);
            input.advance(pos + 1);
            let mut line = std::mem::take(&mut self.line).freeze();
            if line.last() != Some(&b'\r') {
                return Err(malformed());
            }
            line.truncate(line.len() - 1);
            if line.len() > MAX_LINE {
                return Err(malformed());
            }
            Ok(Some(line))
        } else {
            if self.line.len() + input.len() > MAX_LINE + 1 {
                return Err(malformed());
            }
            self.line.extend_from_slice(input);
            input.clear();
            Ok(None)
        }
    }

    fn end_chunk(&mut self) -> Result<(), S3Error> {
        if let Some(signer) = self.signer.as_mut() {
            let hash = self.chunk_hash.take().unwrap_or_default().finalize();
            if !signer.verify_chunk(&hash, &self.chunk_sig) {
                return Err(S3Error::signature());
            }
        }
        Ok(())
    }

    /// Feeds bytes from the wire; decoded data is pushed to `out` without copying.
    pub fn feed(&mut self, mut input: Bytes, out: &mut Vec<Bytes>) -> Result<(), S3Error> {
        while !input.is_empty() {
            match self.state {
                State::SizeLine => {
                    let Some(line) = self.take_line(&mut input)? else { return Ok(()) };
                    let line = std::str::from_utf8(&line).map_err(|_| malformed())?;
                    let (size, ext) = line.split_once(';').unwrap_or((line, ""));
                    if size.is_empty() || size.len() > 16 || !size.bytes().all(|c| c.is_ascii_hexdigit()) {
                        return Err(malformed());
                    }
                    let size = u64::from_str_radix(size, 16).map_err(|_| malformed())?;
                    if self.signer.is_some() {
                        let sig = ext.strip_prefix("chunk-signature=").ok_or_else(S3Error::signature)?;
                        if sig.len() != 64 {
                            return Err(S3Error::signature());
                        }
                        self.chunk_sig = sig.to_string();
                        self.chunk_hash = Some(Sha256::new());
                    } else if !ext.is_empty() {
                        return Err(malformed());
                    }
                    if size == 0 {
                        self.end_chunk()?;
                        self.state = if self.expect_trailers { State::Trailers } else { State::FinalEnd };
                    } else {
                        self.decoded = self.decoded.checked_add(size).filter(|d| *d <= self.limit).ok_or_else(|| {
                            S3Error::new(hyper::StatusCode::BAD_REQUEST, "EntityTooLarge", "Your proposed upload exceeds the maximum allowed size.")
                        })?;
                        self.state = State::Data(size);
                    }
                }
                State::Data(remaining) => {
                    let n = remaining.min(input.len() as u64) as usize;
                    let part = input.split_to(n);
                    if let Some(h) = self.chunk_hash.as_mut() {
                        h.update(&part);
                    }
                    out.push(part);
                    let left = remaining - n as u64;
                    self.state = if left == 0 { State::DataEnd } else { State::Data(left) };
                }
                State::DataEnd => {
                    let Some(line) = self.take_line(&mut input)? else { return Ok(()) };
                    if !line.is_empty() {
                        return Err(malformed());
                    }
                    if self.chunk_hash.is_some() {
                        self.end_chunk()?;
                    }
                    self.state = State::SizeLine;
                }
                State::FinalEnd => {
                    let Some(line) = self.take_line(&mut input)? else { return Ok(()) };
                    if !line.is_empty() {
                        return Err(malformed());
                    }
                    self.state = State::Done;
                }
                State::Trailers => {
                    let Some(line) = self.take_line(&mut input)? else { return Ok(()) };
                    if line.is_empty() {
                        self.finish_trailers()?;
                        self.state = State::Done;
                        continue;
                    }
                    self.trailer_bytes += line.len();
                    if self.trailer_bytes > MAX_TRAILER_BYTES || self.trailers.len() >= MAX_TRAILERS || self.trailer_signature.is_some() {
                        return Err(malformed());
                    }
                    let line = std::str::from_utf8(&line).map_err(|_| malformed())?;
                    let (name, value) = line.split_once(':').ok_or_else(malformed)?;
                    let (name, value) = (name.trim().to_ascii_lowercase(), value.trim().to_string());
                    if name == "x-amz-trailer-signature" {
                        self.trailer_signature = Some(value);
                    } else {
                        self.trailers.push((name, value));
                    }
                }
                State::Done => {
                    // Some clients end with an extra CRLF; anything else after the end is an error.
                    self.after_end += input.len();
                    if input.iter().all(|&b| b == b'\r' || b == b'\n') && self.after_end <= 4 {
                        input.clear();
                    } else {
                        return Err(malformed());
                    }
                }
            }
        }
        Ok(())
    }

    fn finish_trailers(&mut self) -> Result<(), S3Error> {
        if let Some(signer) = self.signer.as_mut() {
            let sig = self.trailer_signature.as_deref().ok_or_else(S3Error::signature)?;
            let canonical: String = self.trailers.iter().map(|(n, v)| format!("{n}:{v}\n")).collect();
            if !signer.verify_trailer(&canonical, sig) {
                return Err(S3Error::signature());
            }
        }
        Ok(())
    }

    /// Ends decoding: an error unless the whole body, final chunk included, arrived.
    pub fn finish(&self) -> Result<u64, S3Error> {
        match self.state {
            State::Done => Ok(self.decoded),
            _ => Err(S3Error::incomplete_body()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Bytes after the final chunk (some clients add a CRLF) must stay bounded, or a client could keep an upload
    /// open forever after its body ended.
    #[test]
    fn chunked_trailing_bytes_are_bounded() {
        let mut d = ChunkDecoder::new(None, false, 10);
        let mut out = Vec::new();
        d.feed(Bytes::from_static(b"1\r\na\r\n0\r\n\r\n"), &mut out).unwrap();
        let mut accepted = 0;
        for _ in 0..100 {
            if d.feed(Bytes::from_static(b"\r\n"), &mut out).is_err() {
                break;
            }
            accepted += 1;
        }
        assert!(accepted <= 2, "accepted {accepted} extra line ends after the final chunk");
    }
}
