//! The response body: empty, a buffer, or part of an object file streamed in bounded reads.

use bytes::Bytes;
use hyper::body::{Body as HttpBody, Frame, SizeHint};
use std::future::Future;
use std::io;
use std::os::unix::fs::FileExt;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::task::JoinHandle;

/// Each read from an object file is at most this large, which bounds memory per download.
pub const READ_SIZE: usize = 256 * 1024;

pub enum Body {
    Empty,
    Full(Option<Bytes>),
    /// Reads `remaining` bytes from `offset`, one positioned read at a time on the blocking pool, so each byte
    /// is copied once from the kernel into the buffer that goes to the socket.
    File {
        file: Arc<std::fs::File>,
        offset: u64,
        remaining: u64,
        pending: Option<JoinHandle<io::Result<Bytes>>>,
    },
}

impl Body {
    pub fn full(b: impl Into<Bytes>) -> Body {
        Body::Full(Some(b.into()))
    }
    pub fn file(file: std::fs::File, offset: u64, len: u64) -> Body {
        Body::File { file: Arc::new(file), offset, remaining: len, pending: None }
    }
}

/// Reads exactly `len` bytes at `offset`, failing if the file is shorter.
pub fn read_exact_at(file: &std::fs::File, offset: u64, len: usize) -> io::Result<Bytes> {
    let mut v = vec![0u8; len];
    let mut done = 0;
    while done < len {
        match file.read_at(&mut v[done..], offset + done as u64) {
            Ok(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "object file ended early")),
            Ok(n) => done += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(Bytes::from(v))
}

impl HttpBody for Body {
    type Data = Bytes;
    type Error = io::Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Bytes>, io::Error>>> {
        match self.get_mut() {
            Body::Empty => Poll::Ready(None),
            Body::Full(b) => Poll::Ready(b.take().map(|b| Ok(Frame::data(b)))),
            Body::File { file, offset, remaining, pending } => {
                if *remaining == 0 {
                    return Poll::Ready(None);
                }
                let task = pending.get_or_insert_with(|| {
                    let (f, off, n) = (file.clone(), *offset, (*remaining).min(READ_SIZE as u64) as usize);
                    tokio::task::spawn_blocking(move || read_exact_at(&f, off, n))
                });
                match Pin::new(task).poll(cx) {
                    Poll::Pending => Poll::Pending,
                    Poll::Ready(r) => {
                        *pending = None;
                        match r.map_err(io::Error::other).and_then(|r| r) {
                            Ok(chunk) => {
                                *offset += chunk.len() as u64;
                                *remaining -= chunk.len() as u64;
                                Poll::Ready(Some(Ok(Frame::data(chunk))))
                            }
                            Err(e) => {
                                *remaining = 0;
                                Poll::Ready(Some(Err(e)))
                            }
                        }
                    }
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        match self {
            Body::Empty => true,
            Body::Full(b) => b.is_none(),
            Body::File { remaining, .. } => *remaining == 0,
        }
    }

    fn size_hint(&self) -> SizeHint {
        match self {
            Body::Empty => SizeHint::with_exact(0),
            Body::Full(b) => SizeHint::with_exact(b.as_ref().map_or(0, |b| b.len() as u64)),
            Body::File { remaining, .. } => SizeHint::with_exact(*remaining),
        }
    }
}
