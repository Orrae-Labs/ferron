//! Streaming body replacement utility.
//!
//! Provides `ReplaceBody`, which wraps an HTTP body stream and performs
//! byte-level string replacement without buffering the entire body.

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::{Buf, BufMut, Bytes, BytesMut};
use http_body::{Body, Frame};
use memchr::memmem::Finder;
use pin_project_lite::pin_project;

use crate::config::ReplaceRule;

pin_project! {
    pub struct ReplaceBody<B> {
        finder: Finder<'static>,
        replacement: Vec<u8>,
        once: bool,
        replaced: bool,
        buffer: Option<Vec<u8>>,
        // A non-data frame held back until the buffered bytes before it are sent.
        pending_frame: Option<Frame<Bytes>>,
        #[pin]
        inner: B,
    }
}

impl<B> ReplaceBody<B> {
    pub(crate) fn new(inner: B, rule: ReplaceRule) -> Self {
        let ReplaceRule {
            searched,
            replacement,
            once,
        } = rule;
        Self {
            finder: Finder::new(&searched).into_owned(),
            replacement,
            once,
            replaced: false,
            buffer: None,
            pending_frame: None,
            inner,
        }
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

        if (*this.replaced && *this.once) || this.finder.needle().is_empty() {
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
        let needle_len = this.finder.needle().len();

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
        while let Some(index) = this.finder.find(remaining) {
            let Some((before_match, match_and_after)) = remaining.split_at_checked(index) else {
                break;
            };
            replaced.extend_from_slice(before_match);
            replaced.extend_from_slice(this.replacement);

            remaining = match_and_after.get(needle_len..).unwrap_or_default();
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
            remaining.len().saturating_sub(needle_len)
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

    fn rule(searched: &[u8], replacement: &[u8], once: bool) -> ReplaceRule {
        ReplaceRule {
            searched: searched.to_vec(),
            replacement: replacement.to_vec(),
            once,
        }
    }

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
        let body = TestBody::new(vec![b"foo test foo end foo".to_vec()]);
        let replaced_body = ReplaceBody::new(body, rule(b"foo", b"bar", false));

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"bar test bar end bar");
    }

    #[tokio::test]
    async fn test_single_replacement_with_once() {
        let body = TestBody::new(vec![b"foo test foo end foo".to_vec()]);
        let replaced_body = ReplaceBody::new(body, rule(b"foo", b"bar", true));

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"bar test foo end foo");
    }

    #[tokio::test]
    async fn test_no_matches() {
        let body = TestBody::new(vec![b"Hello world".to_vec()]);
        let replaced_body = ReplaceBody::new(body, rule(b"xyz", b"abc", false));

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"Hello world");
    }

    #[tokio::test]
    async fn test_empty_body() {
        let body = TestBody::new(vec![]);
        let replaced_body = ReplaceBody::new(body, rule(b"test", b"replaced", false));

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"");
    }

    #[tokio::test]
    async fn test_pattern_spanning_chunks() {
        let body = TestBody::new(vec![b"Hello wo".to_vec(), b"rld test".to_vec()]);
        let replaced_body = ReplaceBody::new(body, rule(b"world", b"Rust", false));

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"Hello Rust test");
    }

    #[tokio::test]
    async fn test_multiple_chunks_with_multiple_replacements() {
        let body = TestBody::new(vec![
            b"test one ".to_vec(),
            b"test two ".to_vec(),
            b"test three".to_vec(),
        ]);
        let replaced_body = ReplaceBody::new(body, rule(b"test", b"demo", false));

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"demo one demo two demo three");
    }

    #[tokio::test]
    async fn test_empty_replacement() {
        let body = TestBody::new(vec![b"keep remove this remove text".to_vec()]);
        let replaced_body = ReplaceBody::new(body, rule(b"remove", b"", false));

        let result = collect_body_bytes(replaced_body).await.unwrap();
        assert_eq!(result, b"keep  this  text");
    }

    #[tokio::test]
    async fn test_empty_search_pattern() {
        let body = TestBody::new(vec![b"test".to_vec()]);
        let replaced_body = ReplaceBody::new(body, rule(b"", b"X", false));

        let result = collect_body_bytes(replaced_body).await.unwrap();
        // Empty search pattern should not match anything
        assert_eq!(result, b"test");
    }

    #[tokio::test]
    async fn once_mode_keeps_bytes_in_order_across_frames() {
        let body = TestBody::new(vec![b"xabcd".to_vec(), b"ef".to_vec(), b"gh".to_vec()]);
        let replaced_body = ReplaceBody::new(body, rule(b"ab", b"Z", true));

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
        let mut body = std::pin::pin!(ReplaceBody::new(body, rule(b"ab", b"Z", false)));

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
