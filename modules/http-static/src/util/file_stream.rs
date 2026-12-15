//! Async file streaming utilities.
//!
//! Provides `FileStream` which wraps a `zincio::fs::File` and implements
//! `futures_core::Stream` for position-based async reads without spawning blocking threads.

use std::cell::Cell;
use std::io;
use std::rc::Rc;

use bytes::Bytes;
use ferron_http::file_descriptor::ReusedFile;
use futures_core::Stream;
use send_wrapper::SendWrapper;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio_util::sync::ReusableBoxFuture;

const MAX_BUFFER_SIZE: usize = 65536;
/// `MAX_BUFFER_SIZE` as a file offset; 65536 fits in every `u64`.
const MAX_BUFFER_SIZE_U64: u64 = 65536;

type ReadChunkResult = Option<Result<Bytes, io::Error>>;
type ReadChunkFuture = ReusableBoxFuture<'static, ReadChunkResult>;

/// A file shared by a stream and its clones (multipart byteranges read one
/// file through several streams).
struct SharedFile {
    file: ReusedFile,
    /// Set once any stream over the file has started reading.
    read_started: Cell<bool>,
}

impl Drop for SharedFile {
    #[inline]
    fn drop(&mut self) {
        // Streams read with `read_at` (pread), which does not move the file
        // cursor, so a handle that was read from needs no rewind. A handle
        // that was never read from keeps its rewind: the response may have
        // sent the file with zero-copy `splice`, which does move the cursor.
        if self.read_started.get() {
            self.file.dont_rewind();
        }
    }
}

/// A wrapper over `zincio::fs::File` that implements `futures_core::Stream`.
///
/// Uses `read_at` for position-based async reads without spawning blocking threads.
/// `SendWrapper` ensures the non-`Send` `zincio::fs::File` can safely cross thread boundaries
/// as long as it's only polled on the same thread (guaranteed by the single-threaded runtime).
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FileStream {
    file: SendWrapper<Rc<SharedFile>>,
    current_pos: u64,
    remaining: Option<u64>,
    finished: bool,
    read_future: Option<ReadChunkFuture>,
}

impl FileStream {
    /// Create a new `FileStream` reading from `start` to `end` (exclusive).
    /// If `end` is `None`, reads until EOF.
    #[inline]
    pub(crate) fn new(file: ReusedFile, start: u64, end: Option<u64>) -> Self {
        let remaining = remaining_from_bounds(start, end);
        let finished = matches!(remaining, Some(0));

        Self {
            file: SendWrapper::new(Rc::new(SharedFile {
                file,
                read_started: Cell::new(false),
            })),
            current_pos: start,
            remaining,
            finished,
            read_future: None,
        }
    }

    /// Clones the stream from `start` to `end`, sharing the file.
    #[inline]
    pub(super) fn clone_stream(&self, start: u64, end: Option<u64>) -> Self {
        let remaining = remaining_from_bounds(start, end);
        let finished = matches!(remaining, Some(0));

        Self {
            file: self.file.clone(),
            current_pos: start,
            remaining,
            finished,
            read_future: None,
        }
    }
}

/// A future that reads the chunk at `pos`.
fn chunk_read(
    file: &SendWrapper<Rc<SharedFile>>,
    pos: u64,
    remaining: Option<u64>,
) -> SendWrapper<impl Future<Output = ReadChunkResult> + use<>> {
    SendWrapper::new(read_chunk(file.clone(), pos, remaining))
}

impl Stream for FileStream {
    type Item = Result<Bytes, io::Error>;

    #[inline]
    fn poll_next(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Self::Item>> {
        let this = &mut *self;
        if this.finished {
            return Poll::Ready(None);
        }

        this.file.read_started.set(true);

        let read_future = this.read_future.get_or_insert_with(|| {
            ReusableBoxFuture::new(chunk_read(&this.file, this.current_pos, this.remaining))
        });

        match read_future.poll(cx) {
            Poll::Ready(Some(Ok(chunk))) => {
                let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
                this.current_pos = this.current_pos.saturating_add(chunk_len);
                if let Some(remaining) = &mut this.remaining {
                    *remaining = remaining.saturating_sub(chunk_len);
                    this.finished = *remaining == 0;
                }

                if this.finished {
                    this.read_future = None;
                } else {
                    read_future.set(chunk_read(&this.file, this.current_pos, this.remaining));
                }
                Poll::Ready(Some(Ok(chunk)))
            }
            Poll::Ready(option) => {
                if option.is_none() {
                    this.finished = true;
                }
                this.read_future = None;
                Poll::Ready(option)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    #[inline]
    fn size_hint(&self) -> (usize, Option<usize>) {
        if self.finished {
            return (0, Some(0));
        }
        let chunks = self.remaining.map_or(0, |r| {
            // Divide and add 1 if reminder > 0
            r.saturating_div(MAX_BUFFER_SIZE_U64) + u64::from(r % MAX_BUFFER_SIZE_U64 != 0)
        });
        // A lower bound may be smaller than the truth, so saturate.
        (usize::try_from(chunks).unwrap_or(usize::MAX), None)
    }
}

#[inline]
fn remaining_from_bounds(start: u64, end: Option<u64>) -> Option<u64> {
    end.map(|end| end.saturating_sub(start))
}

#[inline]
fn buffer_size_for_read(remaining: Option<u64>) -> usize {
    remaining.map_or(MAX_BUFFER_SIZE, |remaining| {
        // At most `MAX_BUFFER_SIZE`, so it always fits.
        usize::try_from(remaining.min(MAX_BUFFER_SIZE_U64)).unwrap_or(MAX_BUFFER_SIZE)
    })
}

/// Reads a single chunk from a zincio file at the given position.
#[expect(
    clippy::future_not_send,
    reason = "zincio files belong to one thread-per-core runtime; `SendWrapper` keeps the future on the thread that made it"
)]
async fn read_chunk(
    file: SendWrapper<Rc<SharedFile>>,
    pos: u64,
    remaining: Option<u64>,
) -> ReadChunkResult {
    let buffer_sz = buffer_size_for_read(remaining);
    if buffer_sz == 0 {
        return None;
    }
    let buffer = vec![0_u8; buffer_sz].into_boxed_slice();
    let result = file.file.read_at(buffer, pos).await;
    match result {
        (Ok(n), buffer) => {
            if n == 0 {
                None
            } else {
                let mut bytes = Bytes::from_owner(buffer);
                bytes.truncate(n);
                Some(Ok(bytes))
            }
        }
        (Err(e), _) => Some(Err(e)),
    }
}
