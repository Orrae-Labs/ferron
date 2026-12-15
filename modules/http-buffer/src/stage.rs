//! Pipeline stage for HTTP request and response buffering.
//!
//! Provides configurable buffering for incoming request bodies and outgoing
//! response bodies to protect backend servers and control memory usage.

use std::io;
use std::num::NonZeroUsize;

use async_trait::async_trait;
use bytes::Bytes;
use ferron_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferron_core::registry::StageConstraint;
use ferron_http::span::HttpContextSpanExt;
use ferron_http::{HttpContext, HttpResponse};
use ferron_observability::TraceAttributeValue;
use futures_util::stream::{self, StreamExt};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, BodyStream, StreamBody};
use typemap_rev::TypeMapKey;

/// `TypeMap` key for passing buffer configuration from `run()` to `run_inverse()`.
struct BufferStateKey;

impl TypeMapKey for BufferStateKey {
    type Value = BufferState;
}

/// State passed between `run()` and `run_inverse()` for response buffering.
struct BufferState {
    response_buffer_size: NonZeroUsize,
}

/// Which side of the exchange a body or header map belongs to.
#[derive(Clone, Copy)]
enum BodyDirection {
    Request,
    Response,
}

/// Pipeline stage for HTTP request and response buffering.
#[derive(Default)]
pub struct HttpBufferStage;

impl HttpBufferStage {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    async fn buffer_request_body(
        ctx: &mut HttpContext,
        max_size: usize,
    ) -> Result<(), PipelineError> {
        let Some(req) = ctx.req.take() else {
            return Ok(());
        };

        let (parts, body) = req.into_parts();
        let new_body = buffer_body(body, max_size).await?;
        ctx.req = Some(http::Request::from_parts(parts, new_body));
        Ok(())
    }

    async fn buffer_response_body(
        response: http::Response<UnsyncBoxBody<Bytes, io::Error>>,
        max_size: usize,
    ) -> Result<http::Response<UnsyncBoxBody<Bytes, io::Error>>, PipelineError> {
        let (parts, body) = response.into_parts();
        let new_body = buffer_body(body, max_size).await?;
        Ok(http::Response::from_parts(parts, new_body))
    }

    /// Checks if the request or response headers are configured to explicitly disable buffering.
    fn is_buffering_disabled(headers: &http::HeaderMap, direction: BodyDirection) -> bool {
        let accel_buffering_off = match direction {
            BodyDirection::Request => false,
            // X-Accel-Buffering (used by many NGINX setups)
            BodyDirection::Response => headers.get("x-accel-buffering").is_some_and(|v| v == "no"),
        };

        // Incremental (see RFC 10036)
        accel_buffering_off || headers.get("incremental").is_some_and(|v| v == "?1")
    }
}

/// Reads frames from `body` and returns a body that yields the read frames
/// followed by the rest of the stream.
///
/// Reading stops when:
/// - The data read so far exceeds `max_size` bytes. The frame that crosses
///   the limit is kept, so up to one frame more than `max_size` is held.
/// - The body is fully consumed
/// - A non-data frame (trailers) is encountered
async fn buffer_body(
    mut body: UnsyncBoxBody<Bytes, io::Error>,
    max_size: usize,
) -> Result<UnsyncBoxBody<Bytes, io::Error>, PipelineError> {
    let mut buffered_frames = Vec::new();
    let mut collected_size = 0usize;

    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|e| PipelineError::custom(e.to_string()))?;

        let within_limit = frame.data_ref().is_some_and(|data| {
            collected_size = collected_size.saturating_add(data.len());
            collected_size <= max_size
        });
        buffered_frames.push(frame);
        if !within_limit {
            break;
        }
    }

    let prefix_stream = stream::iter(buffered_frames.into_iter().map(Ok));
    let chained = prefix_stream.chain(BodyStream::new(body));
    Ok(StreamBody::new(chained).boxed_unsync())
}

/// Converts a directive value to a buffer size, where 0 means disabled.
///
/// # Errors
///
/// Returns `invalid_message` as a custom pipeline error when `value` is
/// negative or does not fit in `usize`.
fn parse_buffer_size(
    value: Option<i64>,
    invalid_message: &'static str,
) -> Result<Option<NonZeroUsize>, PipelineError> {
    value.map_or(Ok(None), |n| {
        usize::try_from(n)
            .map(NonZeroUsize::new)
            .map_err(|_| PipelineError::custom(invalid_message))
    })
}

#[async_trait(?Send)]
impl Stage<HttpContext> for HttpBufferStage {
    fn name(&self) -> &'static str {
        "buffer"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        vec![
            StageConstraint::After("rewrite".to_string()),
            StageConstraint::Before("rate_limit".to_string()),
            StageConstraint::Before("basicauth".to_string()),
            StageConstraint::Before("cache".to_string()),
            StageConstraint::Before("reverse_proxy".to_string()),
            StageConstraint::Before("forward_proxy".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferron_core::config::ServerConfigurationBlock>,
    ) -> bool {
        let Some(c) = config else { return false };
        c.has_directive("buffer_request") || c.has_directive("buffer_response")
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let request_directive = ctx
            .configuration
            .get_value("buffer_request", true)
            .and_then(ferron_core::config::ServerConfigurationValue::as_number);
        let response_directive = ctx
            .configuration
            .get_value("buffer_response", true)
            .and_then(ferron_core::config::ServerConfigurationValue::as_number);

        let request_buffer_size = parse_buffer_size(
            request_directive,
            "Invalid `buffer_request` directive value",
        )?;
        let response_buffer_size = parse_buffer_size(
            response_directive,
            "Invalid `buffer_response` directive value",
        )?;

        let capacity = request_directive
            .unwrap_or(0)
            .max(response_directive.unwrap_or(0));
        ctx.get_span_attributes()
            .insert("ferron.buffer.capacity", TraceAttributeValue::I64(capacity));

        if let Some(max_size) = request_buffer_size {
            if ctx.req.as_ref().is_some_and(|req| {
                Self::is_buffering_disabled(req.headers(), BodyDirection::Request)
            }) {
                // If request buffering would be disabled, client could be able to
                // do slow HTTP POST attacks, possibly defeating the protection
                // designed for pre-fork backends.
                //
                // Therefore, just return 501.
                ctx.res = Some(HttpResponse::BuiltinError(501, None));
                return Ok(StageOutcome::Stop);
            }

            Self::buffer_request_body(ctx, max_size.get()).await?;
        }

        if let Some(response_buffer_size) = response_buffer_size {
            ctx.extensions.insert::<BufferStateKey>(BufferState {
                response_buffer_size,
            });
        }

        Ok(StageOutcome::Continue)
    }

    async fn run_inverse(&self, ctx: &mut HttpContext) -> Result<(), PipelineError> {
        let Some(state) = ctx.extensions.remove::<BufferStateKey>() else {
            return Ok(());
        };

        let max_size = state.response_buffer_size.get();

        let response = match ctx.res.take() {
            Some(HttpResponse::Custom(resp)) => resp,
            Some(res) => {
                ctx.res = Some(res);
                return Ok(());
            }
            None => return Ok(()),
        };

        if Self::is_buffering_disabled(response.headers(), BodyDirection::Response) {
            ctx.res = Some(HttpResponse::Custom(response));
        } else {
            let buffered_response = Self::buffer_response_body(response, max_size).await?;
            ctx.res = Some(HttpResponse::Custom(buffered_response));
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use ferron_core::config::layer::LayeredConfiguration;
    use ferron_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };
    use ferron_http::HttpContext;
    use ferron_observability::CompositeEventSink;
    use http::Request;
    use http_body::Frame;
    use http_body_util::{BodyExt, Full};
    use rustc_hash::FxHashMap;
    use std::sync::Arc;

    fn make_layered_config(directives: Vec<(&str, i64)>) -> LayeredConfiguration {
        let mut d = FxHashMap::default();
        for (name, value) in directives {
            d.insert(
                name.to_string(),
                vec![ServerConfigurationDirectiveEntry {
                    args: vec![ServerConfigurationValue::Number(value, None)],
                    children: None,
                    span: None,
                }],
            );
        }
        let block = Arc::new(ServerConfigurationBlock {
            directives: Arc::new(d),
            matchers: FxHashMap::default(),
            span: None,
        });
        let mut config = LayeredConfiguration::new();
        config.add_layer(block);
        config
    }

    fn make_context(
        req: Option<http::Request<UnsyncBoxBody<Bytes, io::Error>>>,
        directives: Vec<(&str, i64)>,
    ) -> HttpContext {
        let mut ctx = HttpContext::default();
        ctx.req = req;
        ctx.events = CompositeEventSink::new(Vec::new());
        ctx.configuration = make_layered_config(directives);
        ctx.encrypted = false;
        ctx.local_address = Some("127.0.0.1:80".parse().unwrap());
        ctx.remote_address = Some("127.0.0.1:12345".parse().unwrap());
        ctx
    }

    fn make_request_with_body(body: Bytes) -> http::Request<UnsyncBoxBody<Bytes, io::Error>> {
        Request::builder()
            .uri("/test")
            .body(
                Full::new(body)
                    .map_err(|e: std::convert::Infallible| match e {})
                    .boxed_unsync(),
            )
            .unwrap()
    }

    fn take_custom_response(
        ctx: &mut HttpContext,
    ) -> http::Response<UnsyncBoxBody<Bytes, io::Error>> {
        match ctx.res.take() {
            Some(HttpResponse::Custom(response)) => response,
            Some(HttpResponse::BuiltinError(..) | HttpResponse::Abort) | None => {
                panic!("expected a custom response")
            }
        }
    }

    fn stream_body(
        frames: Vec<Result<Frame<Bytes>, io::Error>>,
    ) -> UnsyncBoxBody<Bytes, io::Error> {
        StreamBody::new(stream::iter(frames)).boxed_unsync()
    }

    fn data_frame(text: &str) -> Frame<Bytes> {
        Frame::data(Bytes::from(text.to_owned()))
    }

    fn error_frame() -> Result<Frame<Bytes>, io::Error> {
        Err(io::Error::other("body read failed"))
    }

    fn make_request_with_frames(
        frames: Vec<Result<Frame<Bytes>, io::Error>>,
        headers: &[(&str, &str)],
    ) -> http::Request<UnsyncBoxBody<Bytes, io::Error>> {
        let mut builder = Request::builder().uri("/test");
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(stream_body(frames)).unwrap()
    }

    fn make_response_with_frames(
        frames: Vec<Result<Frame<Bytes>, io::Error>>,
        headers: &[(&str, &str)],
    ) -> http::Response<UnsyncBoxBody<Bytes, io::Error>> {
        let mut builder = http::Response::builder().status(200);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        builder.body(stream_body(frames)).unwrap()
    }

    #[tokio::test]
    async fn test_request_buffering_within_limit() {
        let body_data = Bytes::from("Hello, World!");
        let req = make_request_with_body(body_data.clone());
        let mut ctx = make_context(Some(req), vec![("buffer_request", 1024)]);

        let stage = HttpBufferStage::new();
        let result = stage.run(&mut ctx).await;
        assert_eq!(result, Ok(StageOutcome::Continue));

        // Verify the request is still present
        assert!(ctx.req.is_some());

        // Collect the body to verify it's intact
        let req = ctx.req.take().unwrap();
        let (parts, body) = req.into_parts();
        assert_eq!(parts.uri, "/test");

        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(collected, body_data);
    }

    #[tokio::test]
    async fn test_request_buffering_exceeds_limit() {
        // Requirement (buffering.md): a body larger than the limit reaches
        // later stages as the buffered frames, then the remaining body.
        let a = "A".repeat(300);
        let b = "B".repeat(300);
        let c = "C".repeat(400);
        let req = make_request_with_frames(
            vec![Ok(data_frame(&a)), Ok(data_frame(&b)), Ok(data_frame(&c))],
            &[],
        );
        let mut ctx = make_context(Some(req), vec![("buffer_request", 500)]);

        let stage = HttpBufferStage::new();
        let result = stage.run(&mut ctx).await;
        assert_eq!(result, Ok(StageOutcome::Continue));

        let req = ctx.req.take().unwrap();
        let collected = req.into_body().collect().await.unwrap().to_bytes();
        assert_eq!(collected, Bytes::from(format!("{a}{b}{c}")));
    }

    #[tokio::test]
    async fn request_buffering_stops_reading_at_limit() {
        // Requirement (buffering.md): Ferron buffers up to the limit and then
        // streams the rest. The error frame after the limit must not be read
        // by the stage; it reaches the consumer of the remaining stream.
        let req = make_request_with_frames(
            vec![Ok(data_frame("aaa")), Ok(data_frame("bbb")), error_frame()],
            &[],
        );
        let mut ctx = make_context(Some(req), vec![("buffer_request", 4)]);

        let result = HttpBufferStage::new().run(&mut ctx).await;
        assert_eq!(result, Ok(StageOutcome::Continue));

        let mut body = ctx.req.take().unwrap().into_body();
        let first = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(first, Bytes::from("aaa"));
        let second = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(second, Bytes::from("bbb"));
        assert!(body.frame().await.unwrap().is_err());
        assert!(body.frame().await.is_none());
    }

    #[tokio::test]
    async fn request_buffering_stops_at_trailers() {
        // Requirement (buffering.md): Ferron keeps non-data frames such as
        // trailing headers and stops further collection.
        let mut trailers = http::HeaderMap::new();
        trailers.insert("x-checksum", http::HeaderValue::from_static("abc"));
        let req = make_request_with_frames(
            vec![
                Ok(data_frame("body")),
                Ok(Frame::trailers(trailers.clone())),
                error_frame(),
            ],
            &[],
        );
        let mut ctx = make_context(Some(req), vec![("buffer_request", 1024)]);

        let result = HttpBufferStage::new().run(&mut ctx).await;
        assert_eq!(result, Ok(StageOutcome::Continue));

        let mut body = ctx.req.take().unwrap().into_body();
        let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
        assert_eq!(data, Bytes::from("body"));
        let received = body
            .frame()
            .await
            .unwrap()
            .unwrap()
            .into_trailers()
            .unwrap();
        assert_eq!(received, trailers);
        assert!(body.frame().await.unwrap().is_err());
    }

    #[tokio::test]
    async fn request_body_error_while_buffering_fails_the_stage() {
        let req = make_request_with_frames(vec![Ok(data_frame("aaa")), error_frame()], &[]);
        let mut ctx = make_context(Some(req), vec![("buffer_request", 1024)]);

        let result = HttpBufferStage::new().run(&mut ctx).await;
        std::assert_matches!(
            result,
            Err(PipelineError::Custom(ref message)) if message == "body read failed"
        );
    }

    #[tokio::test]
    async fn incremental_request_is_refused_with_501() {
        // Requirement (buffering.md): if the request has an `Incremental: ?1`
        // header, Ferron returns `501 Not Implemented`.
        let req = make_request_with_frames(vec![Ok(data_frame("body"))], &[("incremental", "?1")]);
        let mut ctx = make_context(Some(req), vec![("buffer_request", 1024)]);

        let result = HttpBufferStage::new().run(&mut ctx).await;
        assert_eq!(result, Ok(StageOutcome::Stop));
        assert!(matches!(
            ctx.res,
            Some(HttpResponse::BuiltinError(501, None))
        ));
    }

    #[tokio::test]
    async fn request_without_incremental_header_is_not_refused() {
        let req = make_request_with_frames(vec![Ok(data_frame("body"))], &[("incremental", "?0")]);
        let mut ctx = make_context(Some(req), vec![("buffer_request", 1024)]);

        let result = HttpBufferStage::new().run(&mut ctx).await;
        assert_eq!(result, Ok(StageOutcome::Continue));
        assert!(ctx.res.is_none());
    }

    #[tokio::test]
    async fn accel_buffering_header_does_not_skip_request_buffering() {
        // Requirement (buffering.md): `X-Accel-Buffering: no` is listed only
        // for responses. The request body is still read, so the error frame
        // fails the stage.
        let req = make_request_with_frames(
            vec![Ok(data_frame("aaa")), error_frame()],
            &[("x-accel-buffering", "no")],
        );
        let mut ctx = make_context(Some(req), vec![("buffer_request", 1024)]);

        let result = HttpBufferStage::new().run(&mut ctx).await;
        std::assert_matches!(result, Err(PipelineError::Custom(_)));
    }

    #[tokio::test]
    async fn zero_request_buffer_size_disables_buffering() {
        // Requirement (buffering.md): set the directive to `0` to disable
        // buffering. The body is not read, so the error frame stays unread,
        // and `Incremental: ?1` is not refused.
        let req = make_request_with_frames(vec![error_frame()], &[("incremental", "?1")]);
        let mut ctx = make_context(Some(req), vec![("buffer_request", 0)]);

        let result = HttpBufferStage::new().run(&mut ctx).await;
        assert_eq!(result, Ok(StageOutcome::Continue));
        assert!(ctx.res.is_none());
        let mut body = ctx.req.take().unwrap().into_body();
        assert!(body.frame().await.unwrap().is_err());
    }

    #[tokio::test]
    async fn zero_response_buffer_size_disables_buffering() {
        let mut ctx = make_context(None, vec![("buffer_response", 0)]);
        let stage = HttpBufferStage::new();
        assert_eq!(stage.run(&mut ctx).await, Ok(StageOutcome::Continue));
        assert!(!ctx.extensions.contains_key::<BufferStateKey>());

        ctx.res = Some(HttpResponse::Custom(make_response_with_frames(
            vec![error_frame()],
            &[],
        )));
        assert_eq!(stage.run_inverse(&mut ctx).await, Ok(()));
        let mut body = take_custom_response(&mut ctx).into_body();
        assert!(body.frame().await.unwrap().is_err());
    }

    #[tokio::test]
    async fn response_buffering_runs_when_configured() {
        // Control for the skip-header tests below: without a skip header the
        // response body is read, so the error frame fails the stage.
        let mut ctx = make_context(None, vec![("buffer_response", 1024)]);
        let stage = HttpBufferStage::new();
        assert_eq!(stage.run(&mut ctx).await, Ok(StageOutcome::Continue));

        ctx.res = Some(HttpResponse::Custom(make_response_with_frames(
            vec![Ok(data_frame("aaa")), error_frame()],
            &[],
        )));
        std::assert_matches!(
            stage.run_inverse(&mut ctx).await,
            Err(PipelineError::Custom(_))
        );
    }

    #[tokio::test]
    async fn skip_headers_skip_response_buffering() {
        // Requirement (buffering.md): if the response has an `Incremental: ?1`
        // or `X-Accel-Buffering: no` header, Ferron skips buffering.
        for header in [("x-accel-buffering", "no"), ("incremental", "?1")] {
            let mut ctx = make_context(None, vec![("buffer_response", 1024)]);
            let stage = HttpBufferStage::new();
            assert_eq!(stage.run(&mut ctx).await, Ok(StageOutcome::Continue));

            ctx.res = Some(HttpResponse::Custom(make_response_with_frames(
                vec![Ok(data_frame("aaa")), error_frame()],
                &[header],
            )));
            assert_eq!(stage.run_inverse(&mut ctx).await, Ok(()), "{header:?}");
            let mut body = take_custom_response(&mut ctx).into_body();
            let data = body.frame().await.unwrap().unwrap().into_data().unwrap();
            assert_eq!(data, Bytes::from("aaa"));
            assert!(body.frame().await.unwrap().is_err(), "{header:?}");
        }
    }

    #[tokio::test]
    async fn response_buffering_keeps_the_custom_body() {
        // Requirement (buffering.md): buffering a custom response delays it
        // but does not change its body.
        let mut ctx = make_context(None, vec![("buffer_response", 1024)]);
        let stage = HttpBufferStage::new();
        assert_eq!(stage.run(&mut ctx).await, Ok(StageOutcome::Continue));

        ctx.res = Some(HttpResponse::Custom(make_response_with_frames(
            vec![Ok(data_frame("Response ")), Ok(data_frame("body"))],
            &[],
        )));
        assert_eq!(stage.run_inverse(&mut ctx).await, Ok(()));
        let body = take_custom_response(&mut ctx).into_body();
        let collected = body.collect().await.unwrap().to_bytes();
        assert_eq!(collected, Bytes::from("Response body"));
    }

    #[tokio::test]
    async fn builtin_error_response_is_not_buffered() {
        // Requirement (buffering.md): only custom responses from the pipeline
        // are buffered. Built-in error responses are not.
        let mut ctx = make_context(None, vec![("buffer_response", 1024)]);
        let stage = HttpBufferStage::new();
        assert_eq!(stage.run(&mut ctx).await, Ok(StageOutcome::Continue));

        ctx.res = Some(HttpResponse::BuiltinError(404, None));
        assert_eq!(stage.run_inverse(&mut ctx).await, Ok(()));
        assert!(matches!(
            ctx.res,
            Some(HttpResponse::BuiltinError(404, None))
        ));
    }
}
