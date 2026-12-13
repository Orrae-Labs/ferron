//! Streaming body replacement utility.
//!
//! Provides `BodyReplacer` which wraps an HTTP body stream and performs
//! byte-level string replacement without buffering the entire body.

use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use http_body::{Body, Frame};
use memchr::memmem::Finder;
use pin_project_lite::pin_project;

/// A struct that can wrap a `Body` to replace contents.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct BodyReplacer {
    searched: Arc<Vec<u8>>,
    replacement: Arc<Vec<u8>>,
    once: bool,
}

impl BodyReplacer {
    /// Creates a new body replacer.
    pub(crate) fn new(searched: &[u8], replacement: &[u8], once: bool) -> Self {
        Self {
            searched: Arc::new(searched.to_vec()),
            replacement: Arc::new(replacement.to_vec()),
            once,
        }
    }

    /// Wraps a `Body` to replace contents.
    pub(crate) fn wrap<B>(&self, body: B) -> ReplaceBody<B>
    where
        B: Body,
    {
        ReplaceBody {
            searched: self.searched.clone(),
            replacement: self.replacement.clone(),
            once: self.once,
            replaced: false,
            buffer: None,
            pending_frame: None,
            inner: body,
        }
    }
}

pin_project! {
    /// A `Body` with replaced content.
    ///
    /// This struct wraps an inner body stream and performs byte-level
    /// string replacement on data frames as they are polled.
    pub struct ReplaceBody<B> {
        searched: Arc<Vec<u8>>,
        replacement: Arc<Vec<u8>>,
        once: bool,
        replaced: bool,
        buffer: Option<Vec<u8>>,
        // A non-data frame held back until the buffered bytes before it are sent.
        pending_frame: Option<Frame<Bytes>>,
        #[pin]
        inner: B,
    }
}

impl<B> Body for ReplaceBody<B>
where
    B: Body,
{
    type Data = Bytes;
    type Error = B::Error;

    #[inline]
    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.project();
        if let Some(frame) = this.pending_frame.take() {
            return Poll::Ready(Some(Ok(frame)));
        }
        let frame_raw = match this.inner.poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => frame,
            Poll::Ready(Some(Err(err))) => return Poll::Ready(Some(Err(err))),
            Poll::Ready(None) => {
                // Flush any remaining buffer
                if let Some(buffer) = this.buffer.take() {
                    return Poll::Ready(Some(Ok(Frame::data(Bytes::from(buffer)))));
                }
                return Poll::Ready(None);
            }
            Poll::Pending => return Poll::Pending,
        };

        let mut data = match frame_raw.into_data() {
            Ok(data) => data,
            Err(frame) => {
                // Trailers (and any other non-data frame) pass through unchanged, after the
                // buffered bytes that came before them.
                let frame = frame.map_data(|mut data| data.copy_to_bytes(data.remaining()));
                return match this.buffer.take() {
                    Some(buffer) if !buffer.is_empty() => {
                        *this.pending_frame = Some(frame);
                        Poll::Ready(Some(Ok(Frame::data(Bytes::from(buffer)))))
                    }
                    _ => Poll::Ready(Some(Ok(frame))),
                };
            }
        };
        let data_len = data.remaining();
        let data_bytes = data.copy_to_bytes(data_len);

        // If we've already replaced once and once=true, pass through, after any buffered bytes.
        if (*this.replaced && *this.once) || this.searched.is_empty() {
            return match this.buffer.take() {
                Some(buffer) if !buffer.is_empty() => {
                    let mut combined = BytesMut::with_capacity(buffer.len() + data_len);
                    combined.put_slice(&buffer);
                    combined.put_slice(&data_bytes);
                    Poll::Ready(Some(Ok(Frame::data(combined.freeze()))))
                }
                _ => Poll::Ready(Some(Ok(Frame::data(data_bytes)))),
            };
        }

        let mut replaced = Vec::with_capacity(data_len);
        let finder = Finder::new(this.searched.as_slice());

        // Combine buffer with current data
        let combined_bytes = if let Some(buffer) = this.buffer.take() {
            let mut combined_bytes = BytesMut::with_capacity(buffer.len() + data_len);
            combined_bytes.put_slice(&buffer);
            combined_bytes.put_slice(&data_bytes);
            combined_bytes.freeze()
        } else {
            data_bytes
        };

        // Find and replace all occurrences. `remaining` is the part of the input after the last
        // replaced match.
        let mut remaining: &[u8] = &combined_bytes;
        while let Some(index) = finder.find(remaining) {
            let Some((before_match, match_and_after)) = remaining.split_at_checked(index) else {
                break;
            };
            replaced.extend_from_slice(before_match);
            replaced.extend_from_slice(this.replacement.as_slice());

            remaining = match_and_after
                .get(this.searched.len()..)
                .unwrap_or_default();
            *this.replaced = true;
            if *this.once {
                break;
            }
        }

        // Output everything except the last `searched.len()` bytes, which are kept in the buffer
        // because they may be the start of a match that continues in the next frame. When fewer
        // bytes remain, all of them are kept. After the only replacement in `once` mode, no
        // further match is looked for, so nothing is kept.
        let keep_from = if *this.replaced && *this.once {
            remaining.len()
        } else {
            remaining.len().saturating_sub(this.searched.len())
        };
        let (output, tail) = remaining.split_at(keep_from);
        replaced.extend_from_slice(output);
        *this.buffer = Some(tail.to_vec());

        Poll::Ready(Some(Ok(Frame::data(Bytes::from(replaced)))))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Helper function to collect all data from a body
    async fn collect_body_bytes<B>(body: B) -> Result<Vec<u8>, B::Error>
    where
        B: Body + Unpin,
        B::Data: AsRef<[u8]>,
    {
        let mut result = Vec::new();
        let mut body = std::pin::pin!(body);
        while let Some(frame) =
            futures_util::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await
        {
            let frame = frame?;
            if let Ok(data) = frame.into_data() {
                result.extend_from_slice(data.as_ref());
            }
        }
        Ok(result)
    }

    // Simple test body that yields data in chunks
    struct TestBody {
        chunks: Vec<Bytes>,
        current: usize,
    }

    impl TestBody {
        fn new(chunks: Vec<Vec<u8>>) -> Self {
            Self {
                chunks: chunks.into_iter().map(Bytes::from).collect(),
                current: 0,
            }
        }
    }

    impl Body for TestBody {
        type Data = Bytes;
        type Error = std::convert::Infallible;

        fn poll_frame(
            mut self: Pin<&mut Self>,
            _cx: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
            if self.current < self.chunks.len() {
                let chunk = self.chunks[self.current].clone();
                self.current += 1;
                Poll::Ready(Some(Ok(Frame::data(chunk))))
            } else {
                Poll::Ready(None)
            }
        }
    }

    #[tokio::test]
    async fn test_multiple_replacements() {
        let replacer = BodyReplacer::new(b"foo", b"bar", false);
        let body = TestBody::new(vec![b"foo test foo end foo".to_vec()]);
        let replaced_body = replacer.wrap(body);

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"bar test bar end bar");
    }

    #[tokio::test]
    async fn test_single_replacement_with_once() {
        let replacer = BodyReplacer::new(b"foo", b"bar", true);
        let body = TestBody::new(vec![b"foo test foo end foo".to_vec()]);
        let replaced_body = replacer.wrap(body);

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"bar test foo end foo");
    }

    #[tokio::test]
    async fn test_no_matches() {
        let replacer = BodyReplacer::new(b"xyz", b"abc", false);
        let body = TestBody::new(vec![b"Hello world".to_vec()]);
        let replaced_body = replacer.wrap(body);

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"Hello world");
    }

    #[tokio::test]
    async fn test_empty_body() {
        let replacer = BodyReplacer::new(b"test", b"replaced", false);
        let body = TestBody::new(vec![]);
        let replaced_body = replacer.wrap(body);

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"");
    }

    #[tokio::test]
    async fn test_pattern_spanning_chunks() {
        let replacer = BodyReplacer::new(b"world", b"Rust", false);
        let body = TestBody::new(vec![b"Hello wo".to_vec(), b"rld test".to_vec()]);
        let replaced_body = replacer.wrap(body);

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"Hello Rust test");
    }

    #[tokio::test]
    async fn test_multiple_chunks_with_multiple_replacements() {
        let replacer = BodyReplacer::new(b"test", b"demo", false);
        let body = TestBody::new(vec![
            b"test one ".to_vec(),
            b"test two ".to_vec(),
            b"test three".to_vec(),
        ]);
        let replaced_body = replacer.wrap(body);

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"demo one demo two demo three");
    }

    #[tokio::test]
    async fn test_empty_replacement() {
        let replacer = BodyReplacer::new(b"remove", b"", false);
        let body = TestBody::new(vec![b"keep remove this remove text".to_vec()]);
        let replaced_body = replacer.wrap(body);

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"keep  this  text");
    }

    #[tokio::test]
    async fn test_empty_search_pattern() {
        let replacer = BodyReplacer::new(b"", b"X", false);
        let body = TestBody::new(vec![b"test".to_vec()]);
        let replaced_body = replacer.wrap(body);

        let result = collect_body_bytes(replaced_body).await.unwrap();
        // Empty search pattern should not match anything
        assert_eq!(result, b"test");
    }

    #[tokio::test]
    async fn once_mode_keeps_bytes_in_order_across_frames() {
        let replacer = BodyReplacer::new(b"ab", b"Z", true);
        let body = TestBody::new(vec![b"xabcd".to_vec(), b"ef".to_vec(), b"gh".to_vec()]);
        let replaced_body = replacer.wrap(body);

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"xZcdefgh");
    }

    #[tokio::test]
    async fn buffered_bytes_are_sent_before_trailers() {
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-check", http::HeaderValue::from_static("1"));
        let frames = vec![
            Ok::<_, std::convert::Infallible>(Frame::data(Bytes::from_static(b"xyz"))),
            Ok(Frame::trailers(trailers)),
        ];
        let body = http_body_util::StreamBody::new(futures_util::stream::iter(frames));
        let replacer = BodyReplacer::new(b"ab", b"Z", false);
        let mut body = std::pin::pin!(replacer.wrap(body));

        let mut order = Vec::new();
        while let Some(frame) =
            futures_util::future::poll_fn(|cx| body.as_mut().poll_frame(cx)).await
        {
            match frame.unwrap().into_data() {
                Ok(data) => order.push(String::from_utf8(data.to_vec()).unwrap()),
                Err(frame) => {
                    assert!(frame.is_trailers());
                    order.push("<trailers>".to_owned());
                }
            }
        }
        let data_before_trailers: String = order
            .iter()
            .take_while(|item| *item != "<trailers>")
            .map(String::as_str)
            .collect();
        assert_eq!(data_before_trailers, "xyz", "{order:?}");
        assert_eq!(order.last().map(String::as_str), Some("<trailers>"));
    }
}
