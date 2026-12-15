//! Pipeline stage for HTTP response body string replacement.
//!
//! Provides the `replace`, `replace_last_modified`, and `replace_filter_types`
//! directives for modifying response bodies on the fly.

use std::io;

use async_trait::async_trait;
use bytes::Bytes;
use ferron_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferron_core::registry::StageConstraint;
use ferron_http::span::HttpContextSpanExt;
use ferron_http::trace_context::current_event_trace_context;
use ferron_http::{HttpContext, HttpResponse};
use ferron_observability::{Event, MetricEvent, MetricType, MetricValue, TraceAttributeValue};
use http::header::{CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, LAST_MODIFIED};
use http_body_util::BodyExt;
use http_body_util::combinators::UnsyncBoxBody;
use typemap_rev::TypeMapKey;

use crate::body_replacer::ReplaceBody;
use crate::config::{MimeFilter, ReplaceConfig, ReplaceRules};

/// Metric unit for counters that count responses (a UCUM annotation, not a format argument).
const RESPONSE_UNIT: &str = "{response}";

/// `TypeMap` key for passing replace configuration from `run()` to `run_inverse()`.
struct ReplaceStateKey;

impl TypeMapKey for ReplaceStateKey {
    type Value = ReplaceState;
}

/// State passed between `run()` and `run_inverse()` for replacement.
struct ReplaceState {
    config: ReplaceConfig,
}

#[derive(Clone, Copy)]
enum ReplaceOutcome {
    Applied,
    Skipped(SkipReason),
}

/// The counter an outcome increments.
struct OutcomeMetric {
    name: &'static str,
    description: &'static str,
}

#[derive(Clone, Copy)]
enum SkipReason {
    NoCustomResponse,
    Compressed,
    MimeType,
}

impl ReplaceOutcome {
    const fn is_applied(self) -> bool {
        match self {
            Self::Applied => true,
            Self::Skipped(_) => false,
        }
    }

    const fn metric(self) -> Option<OutcomeMetric> {
        match self {
            Self::Applied => Some(OutcomeMetric {
                name: "ferron.replace.replacements_applied",
                description: "Responses successfully modified.",
            }),
            Self::Skipped(SkipReason::Compressed) => Some(OutcomeMetric {
                name: "ferron.replace.skipped_compressed",
                description: "Responses skipped due to Content-Encoding header.",
            }),
            Self::Skipped(SkipReason::MimeType) => Some(OutcomeMetric {
                name: "ferron.replace.skipped_mime",
                description: "Responses skipped due to MIME type mismatch.",
            }),
            Self::Skipped(SkipReason::NoCustomResponse) => None,
        }
    }

    // FIXME: docs/configuration/content/response-replace.md names the values
    // `compressed_body` and `unsupported_mime`, but these are `compressed` and
    // `mime_type`. One of the two must change.
    const fn skip_reason(self) -> Option<&'static str> {
        match self {
            Self::Applied | Self::Skipped(SkipReason::NoCustomResponse) => None,
            Self::Skipped(SkipReason::Compressed) => Some("compressed"),
            Self::Skipped(SkipReason::MimeType) => Some("mime_type"),
        }
    }
}

#[derive(Default)]
pub struct HttpReplaceStage;

impl HttpReplaceStage {
    #[must_use]
    pub const fn new() -> Self {
        Self
    }

    fn apply_replacement(
        response: http::Response<UnsyncBoxBody<Bytes, io::Error>>,
        rules: ReplaceRules,
    ) -> http::Response<UnsyncBoxBody<Bytes, io::Error>> {
        let (mut parts, body) = response.into_parts();

        // Remove Content-Length since body size will change
        parts.headers.remove(CONTENT_LENGTH);

        // FIXME: the docs say rules apply in configuration order, each seeing the output of the
        // ones before it. Wrapping in reverse makes the last rule run first, so each rule sees the
        // output of the rules after it instead.
        let mut wrapped_body = body;
        for rule in rules.into_iter().rev() {
            wrapped_body = ReplaceBody::new(wrapped_body, rule).boxed_unsync();
        }

        http::Response::from_parts(parts, wrapped_body)
    }

    fn replace_response(ctx: &mut HttpContext, config: ReplaceConfig) -> ReplaceOutcome {
        let response = match ctx.res.take() {
            Some(HttpResponse::Custom(resp)) => resp,
            Some(other @ (HttpResponse::BuiltinError(..) | HttpResponse::Abort)) => {
                ctx.res = Some(other);
                return ReplaceOutcome::Skipped(SkipReason::NoCustomResponse);
            }
            None => return ReplaceOutcome::Skipped(SkipReason::NoCustomResponse),
        };

        if response.headers().contains_key(CONTENT_ENCODING) {
            ctx.res = Some(HttpResponse::Custom(response));
            return ReplaceOutcome::Skipped(SkipReason::Compressed);
        }

        let content_type = response.headers().get(CONTENT_TYPE);
        if !Self::matches_mime_type(content_type, &config.mime_filter) {
            ctx.res = Some(HttpResponse::Custom(response));
            return ReplaceOutcome::Skipped(SkipReason::MimeType);
        }

        let mut replaced_response = Self::apply_replacement(response, config.rules);

        if !config.preserve_last_modified {
            replaced_response.headers_mut().remove(LAST_MODIFIED);
        }

        // Clear the extensions for zerocopy to not interfere with the modified response body
        replaced_response.extensions_mut().clear();

        ctx.res = Some(HttpResponse::Custom(replaced_response));
        ReplaceOutcome::Applied
    }

    fn record_outcome(ctx: &mut HttpContext, outcome: ReplaceOutcome) {
        if let Some(OutcomeMetric { name, description }) = outcome.metric() {
            ctx.events.emit(Event::Metric(MetricEvent {
                name,
                attributes: vec![],
                ty: MetricType::Counter,
                value: MetricValue::U64(1),
                unit: Some(RESPONSE_UNIT),
                description: Some(description),
                trace_context: current_event_trace_context(ctx),
            }));
        }
        ctx.get_span_attributes().insert(
            "ferron.replace.applied",
            TraceAttributeValue::Bool(outcome.is_applied()),
        );
        if let Some(reason) = outcome.skip_reason() {
            ctx.get_span_attributes().insert(
                "ferron.replace.skip_reason",
                TraceAttributeValue::StaticStr(reason),
            );
        }
    }

    fn matches_mime_type(
        content_type: Option<&http::HeaderValue>,
        mime_filter: &MimeFilter,
    ) -> bool {
        let Some(ct) = content_type else {
            return false;
        };

        // Parse MIME type from Content-Type header (ignore parameters like charset)
        let ct_str = String::from_utf8_lossy(ct.as_bytes());
        let mime_type = ct_str.split(';').next().unwrap_or(&ct_str).trim();

        mime_filter.matches(mime_type)
    }
}

#[async_trait(?Send)]
impl Stage<HttpContext> for HttpReplaceStage {
    fn name(&self) -> &'static str {
        "replace"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        vec![
            // Run after compression to avoid corrupting compressed data
            StageConstraint::After("dynamic_compression".to_string()),
            StageConstraint::Before("cache".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferron_core::config::ServerConfigurationBlock>,
    ) -> bool {
        let Some(c) = config else {
            return false;
        };
        c.has_directive("replace")
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let Some(config) = ReplaceConfig::from_http_context(ctx) else {
            return Ok(StageOutcome::Continue);
        };

        ctx.extensions
            .insert::<ReplaceStateKey>(ReplaceState { config });

        Ok(StageOutcome::Continue)
    }

    async fn run_inverse(&self, ctx: &mut HttpContext) -> Result<(), PipelineError> {
        let Some(state) = ctx.extensions.remove::<ReplaceStateKey>() else {
            return Ok(());
        };

        let outcome = Self::replace_response(ctx, state.config);
        Self::record_outcome(ctx, outcome);

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::MimeTypes;
    use ferron_core::config::layer::LayeredConfiguration;
    use ferron_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };
    use ferron_observability::CompositeEventSink;
    use http::Request;
    use http_body_util::{BodyExt, Full};
    use rustc_hash::FxHashMap;
    use std::sync::Arc;

    fn make_value_string(s: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(s.to_string(), None)
    }

    fn make_value_bool(b: bool) -> ServerConfigurationValue {
        ServerConfigurationValue::Boolean(b, None)
    }

    fn make_layered_config(
        directives: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>>,
    ) -> LayeredConfiguration {
        let block = Arc::new(ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: FxHashMap::default(),
            span: None,
        });
        let mut config = LayeredConfiguration::new();
        config.add_layer(block);
        config
    }

    fn make_context(
        res: Option<HttpResponse>,
        directives: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>>,
    ) -> HttpContext {
        let req: ferron_http::HttpRequest = Request::builder()
            .uri("/test")
            .body(
                Full::new(Bytes::from(""))
                    .map_err(|e: std::convert::Infallible| match e {})
                    .boxed_unsync(),
            )
            .unwrap();

        let mut ctx = HttpContext::default();
        ctx.req = Some(req);
        ctx.res = res;
        ctx.events = CompositeEventSink::new(Vec::new());
        ctx.configuration = make_layered_config(directives);
        ctx.encrypted = false;
        ctx.local_address = Some("127.0.0.1:80".parse().unwrap());
        ctx.remote_address = Some("127.0.0.1:12345".parse().unwrap());
        ctx
    }

    fn make_response_with_body(
        body: &str,
        content_type: Option<&str>,
        content_encoding: Option<&str>,
    ) -> http::Response<UnsyncBoxBody<Bytes, io::Error>> {
        let mut builder = http::Response::builder().status(200);
        if let Some(ct) = content_type {
            builder = builder.header(CONTENT_TYPE, ct);
        }
        if let Some(ce) = content_encoding {
            builder = builder.header(CONTENT_ENCODING, ce);
        }
        let body_bytes = Bytes::from(body.to_string());
        builder
            .body(
                Full::new(body_bytes)
                    .map_err(|e: std::convert::Infallible| match e {})
                    .boxed_unsync(),
            )
            .unwrap()
    }

    #[tokio::test]
    async fn test_simple_replacement() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "replace".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("old"), make_value_string("new")],
                children: None,
                span: None,
            }],
        );

        let response = make_response_with_body("hello old world", Some("text/html"), None);
        let mut ctx = make_context(Some(HttpResponse::Custom(response)), directives);

        // Simulate run() storing state
        let config = ReplaceConfig::from_http_context(&ctx).unwrap();
        ctx.extensions
            .insert::<ReplaceStateKey>(ReplaceState { config });

        let stage = HttpReplaceStage::new();
        let result = stage.run_inverse(&mut ctx).await;
        assert!(result.is_ok());

        // Collect response body
        match ctx.res.take() {
            Some(HttpResponse::Custom(response)) => {
                let body = response.into_body().collect().await.unwrap().to_bytes();
                let body_str = String::from_utf8(body.to_vec()).unwrap();
                assert_eq!(body_str, "hello new world");
            }
            _ => {
                panic!("Expected Custom response");
            }
        }
    }

    #[tokio::test]
    async fn test_skips_compressed_responses() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "replace".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("old"), make_value_string("new")],
                children: None,
                span: None,
            }],
        );

        let response = make_response_with_body("compressed data", Some("text/html"), Some("gzip"));
        let mut ctx = make_context(Some(HttpResponse::Custom(response)), directives);

        let config = ReplaceConfig::from_http_context(&ctx).unwrap();
        ctx.extensions
            .insert::<ReplaceStateKey>(ReplaceState { config });

        let stage = HttpReplaceStage::new();
        let result = stage.run_inverse(&mut ctx).await;
        assert!(result.is_ok());

        // Response should be unchanged
        match ctx.res.take() {
            Some(HttpResponse::Custom(response)) => {
                let body = response.into_body().collect().await.unwrap().to_bytes();
                let body_str = String::from_utf8(body.to_vec()).unwrap();
                assert_eq!(body_str, "compressed data");
            }
            _ => {
                panic!("Expected Custom response");
            }
        }
    }

    #[tokio::test]
    async fn test_skips_non_matching_mime_type() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "replace".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("old"), make_value_string("new")],
                children: None,
                span: None,
            }],
        );

        let response = make_response_with_body("old data", Some("application/json"), None);
        let mut ctx = make_context(Some(HttpResponse::Custom(response)), directives.clone());

        let mut config = ReplaceConfig::from_config(&make_layered_config(directives)).unwrap();
        config.mime_filter = MimeFilter::Only(MimeTypes::new("text/html".to_string(), Vec::new()));
        ctx.extensions
            .insert::<ReplaceStateKey>(ReplaceState { config });

        let stage = HttpReplaceStage::new();
        let result = stage.run_inverse(&mut ctx).await;
        assert!(result.is_ok());

        match ctx.res.take() {
            Some(HttpResponse::Custom(response)) => {
                let body = response.into_body().collect().await.unwrap().to_bytes();
                let body_str = String::from_utf8(body.to_vec()).unwrap();
                assert_eq!(body_str, "old data");
            }
            _ => {
                panic!("Expected Custom response");
            }
        }
    }

    #[tokio::test]
    async fn test_removes_last_modified_by_default() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "replace".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("old"), make_value_string("new")],
                children: None,
                span: None,
            }],
        );
        // No replace_last_modified directive

        let mut response = make_response_with_body("old content", Some("text/html"), None);
        response.headers_mut().insert(
            LAST_MODIFIED,
            http::HeaderValue::from_static("Wed, 21 Oct 2024 07:28:00 GMT"),
        );
        let mut ctx = make_context(Some(HttpResponse::Custom(response)), directives);

        let config = ReplaceConfig::from_http_context(&ctx).unwrap();
        ctx.extensions
            .insert::<ReplaceStateKey>(ReplaceState { config });

        let stage = HttpReplaceStage::new();
        let result = stage.run_inverse(&mut ctx).await;
        assert!(result.is_ok());

        match ctx.res.take() {
            Some(HttpResponse::Custom(response)) => {
                assert!(!response.headers().contains_key(LAST_MODIFIED));
            }
            _ => {
                panic!("Expected Custom response");
            }
        }
    }

    #[tokio::test]
    async fn test_preserves_last_modified_when_configured() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "replace".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("old"), make_value_string("new")],
                children: None,
                span: None,
            }],
        );
        directives.insert(
            "replace_last_modified".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_bool(true)],
                children: None,
                span: None,
            }],
        );

        let mut response = make_response_with_body("old content", Some("text/html"), None);
        response.headers_mut().insert(
            LAST_MODIFIED,
            http::HeaderValue::from_static("Wed, 21 Oct 2024 07:28:00 GMT"),
        );
        let mut ctx = make_context(Some(HttpResponse::Custom(response)), directives);

        let config = ReplaceConfig::from_http_context(&ctx).unwrap();
        ctx.extensions
            .insert::<ReplaceStateKey>(ReplaceState { config });

        let stage = HttpReplaceStage::new();
        let result = stage.run_inverse(&mut ctx).await;
        assert!(result.is_ok());

        match ctx.res.take() {
            Some(HttpResponse::Custom(response)) => {
                assert!(response.headers().contains_key(LAST_MODIFIED));
                let body = response.into_body().collect().await.unwrap().to_bytes();
                let body_str = String::from_utf8(body.to_vec()).unwrap();
                assert_eq!(body_str, "new content");
            }
            _ => {
                panic!("Expected Custom response");
            }
        }
    }

    #[tokio::test]
    async fn test_multiple_replacements() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "replace".to_string(),
            vec![
                ServerConfigurationDirectiveEntry {
                    args: vec![make_value_string("foo"), make_value_string("bar")],
                    children: None,
                    span: None,
                },
                ServerConfigurationDirectiveEntry {
                    args: vec![make_value_string("baz"), make_value_string("qux")],
                    children: None,
                    span: None,
                },
            ],
        );

        let response = make_response_with_body("foo and baz", Some("text/html"), None);
        let mut ctx = make_context(Some(HttpResponse::Custom(response)), directives);

        let config = ReplaceConfig::from_http_context(&ctx).unwrap();
        ctx.extensions
            .insert::<ReplaceStateKey>(ReplaceState { config });

        let stage = HttpReplaceStage::new();
        let result = stage.run_inverse(&mut ctx).await;
        assert!(result.is_ok());

        match ctx.res.take() {
            Some(HttpResponse::Custom(response)) => {
                let body = response.into_body().collect().await.unwrap().to_bytes();
                let body_str = String::from_utf8(body.to_vec()).unwrap();
                assert_eq!(body_str, "bar and qux");
            }
            _ => {
                panic!("Expected Custom response");
            }
        }
    }

    fn replace_directives() -> FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>> {
        let mut directives = FxHashMap::default();
        directives.insert(
            "replace".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("old"), make_value_string("new")],
                children: None,
                span: None,
            }],
        );
        directives
    }

    fn context_with_state(res: Option<HttpResponse>) -> HttpContext {
        let mut ctx = make_context(res, replace_directives());
        let config = ReplaceConfig::from_http_context(&ctx).unwrap();
        ctx.extensions
            .insert::<ReplaceStateKey>(ReplaceState { config });
        ctx
    }

    // Requirement: each route records `ferron.replace.applied`, and only the compressed and
    // MIME-type skips record a `ferron.replace.skip_reason`.
    #[tokio::test]
    async fn span_attributes_record_each_outcome() {
        let cases: [(Option<HttpResponse>, bool, Option<&str>); 5] = [
            (
                Some(HttpResponse::Custom(make_response_with_body(
                    "old",
                    Some("text/html"),
                    None,
                ))),
                true,
                None,
            ),
            (
                Some(HttpResponse::Custom(make_response_with_body(
                    "old",
                    Some("text/html"),
                    Some("gzip"),
                ))),
                false,
                Some("compressed"),
            ),
            (
                Some(HttpResponse::Custom(make_response_with_body(
                    "old",
                    Some("application/json"),
                    None,
                ))),
                false,
                Some("mime_type"),
            ),
            (Some(HttpResponse::BuiltinError(404, None)), false, None),
            (None, false, None),
        ];
        let mut checked = 0;
        for (res, applied, skip_reason) in cases {
            let mut ctx = context_with_state(res);
            HttpReplaceStage::new().run_inverse(&mut ctx).await.unwrap();
            let attributes = ctx.get_span_attributes();
            assert_eq!(
                attributes.get("ferron.replace.applied"),
                Some(&TraceAttributeValue::Bool(applied))
            );
            assert_eq!(
                attributes.get("ferron.replace.skip_reason"),
                skip_reason.map(TraceAttributeValue::StaticStr).as_ref()
            );
            checked += 1;
        }
        assert_eq!(checked, 5);
    }

    #[tokio::test]
    async fn builtin_error_response_is_left_in_place() {
        let mut ctx = context_with_state(Some(HttpResponse::BuiltinError(404, None)));
        HttpReplaceStage::new().run_inverse(&mut ctx).await.unwrap();
        assert!(matches!(
            ctx.res,
            Some(HttpResponse::BuiltinError(404, None))
        ));
    }
}
