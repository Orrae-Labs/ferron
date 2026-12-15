//! HTTP response control pipeline stage.
//!
//! Evaluates `abort`, `block`/`allow`, and `status` directives
//! to short-circuit requests before content handling.

use std::borrow::Cow;
use std::ops::ControlFlow;
use std::sync::Arc;

use crate::config::{AbortConfig, EarlyHintsConfig, IpAccessConfig, RuleName, StatusRule};
use bytes::Bytes;
use dashmap::DashMap;
use ferron_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferron_core::registry::StageConstraint;
use ferron_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferron_http::span::HttpContextSpanExt;
use ferron_http::trace_context::current_event_trace_context;
use ferron_http::{HttpContext, HttpResponse};
use ferron_observability::{
    Event, LogAttributeValue, LogEvent, LogLevel, MetricAttributeValue, MetricEvent, MetricType,
    MetricValue, TraceAttributeValue,
};
use http::header::LOCATION;
use http::{HeaderMap, HeaderValue, Response};
use http_body_util::{BodyExt, Empty, Full};
use rustc_hash::FxBuildHasher;

const LOG_TARGET: &str = "ferron-http-response";

/// Shared state for the http-response module.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ResponseEngine {
    compiled_regexes: DashMap<String, Arc<regex::Regex>, FxBuildHasher>,
}

impl ResponseEngine {
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            compiled_regexes: DashMap::with_hasher(FxBuildHasher),
        }
    }

    /// Returns `pattern` compiled, from the cache or compiled and cached on first use, or
    /// `None` when `pattern` is not a valid regular expression.
    pub(crate) fn compiled_regex(&self, pattern: &str) -> Option<Arc<regex::Regex>> {
        if let Some(regex) = self.compiled_regexes.get(pattern) {
            return Some(Arc::clone(&regex));
        }
        let regex = Arc::new(regex::Regex::new(pattern).ok()?);
        self.compiled_regexes
            .insert(pattern.to_string(), Arc::clone(&regex));
        Some(regex)
    }
}

/// Pipeline stage that enforces abort, IP access control, and custom status codes.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct HttpResponseStage {
    engine: Arc<ResponseEngine>,
}

impl HttpResponseStage {
    #[must_use]
    pub(crate) const fn new(engine: Arc<ResponseEngine>) -> Self {
        Self { engine }
    }

    fn evaluate_abort(ctx: &mut HttpContext) -> ControlFlow<()> {
        if AbortConfig::from_config(&ctx.configuration).abort {
            ctx.res = Some(HttpResponse::Abort);
            ctx.events.emit(Event::Metric(MetricEvent {
                name: "ferron.response.aborted",
                attributes: vec![],
                ty: MetricType::Counter,
                value: MetricValue::U64(1),
                unit: Some("{request}"),
                description: Some("Connections aborted via the abort directive."),
                trace_context: current_event_trace_context(ctx),
            }));
            ctx.get_span_attributes().insert(
                "ferron.response.action",
                TraceAttributeValue::StaticStr("abort"),
            );
            custom_access_log_fields(ctx).insert(
                "ferron.response.action".into(),
                CustomAccessLogField::String("abort".into()),
            );
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }

    fn evaluate_ip_access(ctx: &mut HttpContext) -> ControlFlow<()> {
        let Some(remote) = ctx.remote_address else {
            return ControlFlow::Continue(());
        };
        if IpAccessConfig::from_config(&ctx.configuration).is_blocked(remote.ip()) {
            ctx.res = Some(HttpResponse::BuiltinError(403, None));
            ctx.events.emit(Event::Metric(MetricEvent {
                name: "ferron.response.ip_blocked",
                attributes: vec![],
                ty: MetricType::Counter,
                value: MetricValue::U64(1),
                unit: Some("{request}"),
                description: Some(
                    "Connections blocked via block/allow directives (raw IPs not included).",
                ),
                trace_context: current_event_trace_context(ctx),
            }));
            ctx.get_span_attributes().insert(
                "ferron.response.action",
                TraceAttributeValue::StaticStr("block"),
            );
            ctx.get_span_attributes()
                .insert("http.response.status_code", TraceAttributeValue::I64(403));
            custom_access_log_fields(ctx).insert(
                "ferron.response.action".into(),
                CustomAccessLogField::String("block".into()),
            );
            return ControlFlow::Break(());
        }
        ControlFlow::Continue(())
    }

    fn evaluate_status_rules(
        &self,
        ctx: &mut HttpContext,
    ) -> Result<ControlFlow<()>, PipelineError> {
        let status_rules = StatusRule::parse_all(ctx, &self.engine);
        if status_rules.is_empty() {
            return Ok(ControlFlow::Continue(()));
        }

        let request_path = match &ctx.routing_uri {
            Some(uri) => uri.path(),
            None => ctx.req.as_ref().map_or("", |req| req.uri().path()),
        };

        for (rule_index, rule) in status_rules.into_iter().enumerate() {
            let Some(path_match) = Self::rule_matches(&rule, request_path) else {
                continue;
            };

            let status_code = rule.status_code;
            let rule_id = Self::rule_id(&rule, rule_index);
            let response = Self::build_response(rule, path_match)?;
            ctx.res = Some(response);

            ctx.events.emit(Event::Metric(MetricEvent {
                name: "ferron.response.status_rule_matched",
                attributes: vec![
                    (
                        "http.response.status_code",
                        MetricAttributeValue::I64(i64::from(status_code.as_u16())),
                    ),
                    ("ferron.rule_id", MetricAttributeValue::String(rule_id)),
                ],
                ty: MetricType::Counter,
                value: MetricValue::U64(1),
                unit: Some("{request}"),
                description: Some("Custom status codes returned via status directives."),
                trace_context: current_event_trace_context(ctx),
            }));

            ctx.get_span_attributes().insert(
                "ferron.response.action",
                TraceAttributeValue::StaticStr("status"),
            );
            ctx.get_span_attributes().insert(
                "http.response.status_code",
                TraceAttributeValue::I64(i64::from(status_code.as_u16())),
            );
            custom_access_log_fields(ctx).insert(
                "ferron.response.action".into(),
                CustomAccessLogField::String("status".into()),
            );

            return Ok(ControlFlow::Break(()));
        }

        Ok(ControlFlow::Continue(()))
    }

    /// Stable identifier for a matched status rule, surfaced as `ferron.rule_id`.
    ///
    /// Prefers an explicit `name` when the rule sets one; otherwise falls back
    /// to the status code plus the 1-based position of the rule among the
    /// evaluated `status` directives. The fallback deliberately avoids request
    /// data (matched paths can vary per request), so metric labels stay
    /// bounded.
    fn rule_id(rule: &StatusRule, rule_index: usize) -> String {
        if let Some(name) = rule
            .name
            .as_ref()
            .map(RuleName::as_str)
            .filter(|name| !name.is_empty())
        {
            return name.to_string();
        }
        format!(
            "status-{}-rule-{}",
            rule.status_code.as_u16(),
            rule_index + 1
        )
    }

    /// Returns the part of `path` the rule matched, or `None` when it does not match.
    fn rule_matches<'a>(rule: &StatusRule, path: &'a str) -> Option<&'a str> {
        match (&rule.url, &rule.regex) {
            (None, None) => Some(path),
            (Some(url), None) => {
                if url == path {
                    Some(path)
                } else {
                    None
                }
            }
            (None, Some(regex)) => regex.find(path).map(|m| m.as_str()),
            (Some(url), Some(regex)) => {
                if url == path {
                    regex.find(path).map(|m| m.as_str())
                } else {
                    None
                }
            }
        }
    }

    fn build_response(rule: StatusRule, request_path: &str) -> Result<HttpResponse, PipelineError> {
        let status_code = rule.status_code;
        if status_code.is_redirection()
            && let Some(location) = &rule.location
        {
            let location = rule
                .regex
                .as_ref()
                .map_or(Cow::Borrowed(location.as_str()), |regex| {
                    regex.replace(request_path, location.as_str())
                });
            let mut headers = HeaderMap::new();
            headers.insert(
                LOCATION,
                HeaderValue::from_str(&location)
                    .map_err(|e| PipelineError::custom(e.to_string()))?,
            );

            if let Some(body) = rule.body {
                let body_bytes = Bytes::from(body);
                let content_length = body_bytes.len();
                headers.insert(
                    http::header::CONTENT_LENGTH,
                    HeaderValue::from(content_length),
                );

                let mut response = Response::builder()
                    .status(status_code)
                    .body(
                        Full::new(body_bytes)
                            .map_err(|e: std::convert::Infallible| match e {})
                            .boxed_unsync(),
                    )
                    .map_err(|e| PipelineError::custom(e.to_string()))?;
                *response.headers_mut() = headers;

                return Ok(HttpResponse::Custom(response));
            }
            let mut response = Response::builder()
                .status(status_code)
                .body(
                    Empty::new()
                        .map_err(|e: std::convert::Infallible| match e {})
                        .boxed_unsync(),
                )
                .map_err(|e| PipelineError::custom(e.to_string()))?;
            *response.headers_mut() = headers;

            return Ok(HttpResponse::Custom(response));
        }

        if let Some(body) = rule.body {
            let body_bytes = Bytes::from(body);
            let content_length = body_bytes.len();
            let mut headers = HeaderMap::new();
            headers.insert(
                http::header::CONTENT_LENGTH,
                HeaderValue::from(content_length),
            );

            let response = Response::builder()
                .status(status_code)
                .body(
                    Full::new(body_bytes)
                        .map_err(|e: std::convert::Infallible| match e {})
                        .boxed_unsync(),
                )
                .map_err(|e| PipelineError::custom(e.to_string()))?;

            Ok(HttpResponse::Custom(response))
        } else {
            Ok(HttpResponse::BuiltinError(status_code.as_u16(), None))
        }
    }
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for HttpResponseStage {
    fn name(&self) -> &'static str {
        "http_response"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        vec![
            StageConstraint::After("client_ip_from_header".to_string()),
            StageConstraint::After("https_redirect".to_string()),
            StageConstraint::Before("reverse_proxy".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferron_core::config::ServerConfigurationBlock>,
    ) -> bool {
        let Some(c) = config else { return false };
        c.has_directive("abort")
            || c.has_directive("block")
            || c.has_directive("allow")
            || c.has_directive("status")
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let every_rule_continues = Self::evaluate_abort(ctx).is_continue()
            && Self::evaluate_ip_access(ctx).is_continue()
            && self.evaluate_status_rules(ctx)?.is_continue();
        Ok(if every_rule_continues {
            StageOutcome::Continue
        } else {
            StageOutcome::Stop
        })
    }
}

/// Pipeline stage that sends 103 Early Hints responses.
///
/// This stage evaluates the `early_hints` directive and sends a 103 Early Hints
/// response with the configured `Link` headers before the final response is ready.
/// The stage never short-circuits the pipeline: it always returns `Ok(StageOutcome::Continue)`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct EarlyHintsStage;

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for EarlyHintsStage {
    fn name(&self) -> &'static str {
        "early_hints"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        vec![
            StageConstraint::After("http_response".to_string()),
            StageConstraint::Before("reverse_proxy".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferron_core::config::ServerConfigurationBlock>,
    ) -> bool {
        let Some(c) = config else { return false };
        c.has_directive("early_hints")
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let early_hints = EarlyHintsConfig::from_config(&ctx.configuration);
        if early_hints.links.is_empty() {
            return Ok(StageOutcome::Continue);
        }

        let mut headers = HeaderMap::new();
        for link in &early_hints.links {
            if let Ok(value) = HeaderValue::from_str(link) {
                headers.append(http::header::LINK, value);
            }
        }

        if headers.is_empty() {
            return Ok(StageOutcome::Continue);
        }

        // Attempt to send 103 Early Hints. If it fails (e.g., not supported on
        // this connection), log a warning and continue the pipeline normally.
        if let Some(req) = ctx.req.as_mut()
            && let Err(e) = zincio_http::send_early_hints(req, headers).await
        {
            ctx.events.emit(Event::Log(LogEvent {
                level: LogLevel::Warn,
                target: LOG_TARGET,
                message: format!("Failed to send 103 Early Hints: {e}"),
                summary: "Failed to send 103 Early Hints".into(),
                attributes: vec![("error.message", LogAttributeValue::String(e.to_string()))],
                trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
            }));
        }

        Ok(StageOutcome::Continue)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferron_core::config::layer::LayeredConfiguration;
    use ferron_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
        ServerConfigurationInterpolatedStringPart, ServerConfigurationValue,
    };
    use ferron_observability::CompositeEventSink;
    use http::{Request, StatusCode};
    use rustc_hash::FxHashMap;

    fn make_value_number(n: i64) -> ServerConfigurationValue {
        ServerConfigurationValue::Number(n, None)
    }

    fn make_value_string(s: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(s.to_string(), None)
    }

    fn make_value_bool(b: bool) -> ServerConfigurationValue {
        ServerConfigurationValue::Boolean(b, None)
    }

    fn make_test_context_with_request(path: &str) -> HttpContext {
        let req: ferron_http::HttpRequest = Request::builder()
            .uri(path)
            .body(
                Empty::<Bytes>::new()
                    .map_err(|e: std::convert::Infallible| match e {})
                    .boxed_unsync(),
            )
            .unwrap();

        let mut ctx = HttpContext::default();
        ctx.req = Some(req);
        ctx.events = CompositeEventSink::new(Vec::new());
        ctx.configuration = LayeredConfiguration::default();
        ctx.encrypted = false;
        ctx.local_address = Some("0.0.0.0:80".parse().unwrap());
        ctx.remote_address = Some("192.168.1.50:12345".parse().unwrap());
        ctx
    }

    fn make_config_with_layer(
        directives: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>>,
    ) -> LayeredConfiguration {
        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: FxHashMap::default(),
            span: None,
        }));
        config
    }

    fn make_child_block(
        directives: Vec<(&str, Vec<ServerConfigurationDirectiveEntry>)>,
    ) -> ServerConfigurationBlock {
        let mut d = FxHashMap::default();
        for (name, entries) in directives {
            d.insert(name.to_string(), entries);
        }
        ServerConfigurationBlock {
            directives: Arc::new(d),
            matchers: FxHashMap::default(),
            span: None,
        }
    }

    #[tokio::test]
    async fn abort_stops_pipeline() {
        let engine = Arc::new(ResponseEngine::new());
        let stage = HttpResponseStage::new(engine);

        let mut directives = FxHashMap::default();
        directives.insert(
            "abort".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_bool(true)],
                children: None,
                span: None,
            }],
        );

        let mut ctx = make_test_context_with_request("/");
        ctx.configuration = make_config_with_layer(directives);

        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Stop, "abort should stop the pipeline");
        assert!(matches!(ctx.res, Some(HttpResponse::Abort)));
    }

    #[tokio::test]
    async fn no_abort_passes_through() {
        let engine = Arc::new(ResponseEngine::new());
        let stage = HttpResponseStage::new(engine);

        let mut directives = FxHashMap::default();
        directives.insert(
            "abort".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_bool(false)],
                children: None,
                span: None,
            }],
        );

        let mut ctx = make_test_context_with_request("/");
        ctx.configuration = make_config_with_layer(directives);

        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(
            result,
            StageOutcome::Continue,
            "non-abort should continue the pipeline"
        );
        assert!(ctx.res.is_none());
    }

    #[tokio::test]
    async fn blocked_ip_gets_403() {
        let engine = Arc::new(ResponseEngine::new());
        let stage = HttpResponseStage::new(engine);

        let mut directives = FxHashMap::default();
        directives.insert(
            "block".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("192.168.1.0/24")],
                children: None,
                span: None,
            }],
        );

        let mut ctx = make_test_context_with_request("/");
        ctx.configuration = make_config_with_layer(directives);

        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(
            result,
            StageOutcome::Stop,
            "blocked IP should stop the pipeline"
        );
        assert!(matches!(
            ctx.res,
            Some(HttpResponse::BuiltinError(403, None))
        ));
    }

    #[tokio::test]
    async fn allowed_ip_passes() {
        let engine = Arc::new(ResponseEngine::new());
        let stage = HttpResponseStage::new(engine);

        let mut directives = FxHashMap::default();
        directives.insert(
            "allow".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("192.168.1.0/24")],
                children: None,
                span: None,
            }],
        );

        let mut ctx = make_test_context_with_request("/");
        ctx.configuration = make_config_with_layer(directives);

        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(
            result,
            StageOutcome::Continue,
            "allowed IP should continue the pipeline"
        );
        assert!(ctx.res.is_none());
    }

    // Requirement (docs/configuration/routing/response.md): an address that matches both an
    // `allow` and a `block` entry is denied; an address that matches only `allow` is admitted.
    #[tokio::test]
    async fn address_in_allow_and_block_is_denied() {
        let stage = HttpResponseStage::new(Arc::new(ResponseEngine::new()));

        let mut directives = FxHashMap::default();
        directives.insert(
            "allow".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("192.168.1.0/24")],
                children: None,
                span: None,
            }],
        );
        directives.insert(
            "block".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("192.168.1.100")],
                children: None,
                span: None,
            }],
        );

        let mut blocked_ctx = make_test_context_with_request("/");
        blocked_ctx.remote_address = Some("192.168.1.100:12345".parse().unwrap());
        blocked_ctx.configuration = make_config_with_layer(directives.clone());
        assert_eq!(
            stage.run(&mut blocked_ctx).await.unwrap(),
            StageOutcome::Stop
        );
        assert!(matches!(
            blocked_ctx.res,
            Some(HttpResponse::BuiltinError(403, None))
        ));

        let mut allowed_ctx = make_test_context_with_request("/");
        allowed_ctx.remote_address = Some("192.168.1.50:12345".parse().unwrap());
        allowed_ctx.configuration = make_config_with_layer(directives);
        assert_eq!(
            stage.run(&mut allowed_ctx).await.unwrap(),
            StageOutcome::Continue
        );
        assert!(allowed_ctx.res.is_none());
    }

    #[tokio::test]
    async fn status_without_body_returns_builtin_error() {
        let engine = Arc::new(ResponseEngine::new());
        let stage = HttpResponseStage::new(engine);

        let mut directives = FxHashMap::default();
        directives.insert(
            "status".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_number(503)],
                children: None,
                span: None,
            }],
        );

        let mut ctx = make_test_context_with_request("/");
        ctx.configuration = make_config_with_layer(directives);

        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(
            result,
            StageOutcome::Stop,
            "status rule should stop the pipeline"
        );
        assert!(matches!(
            ctx.res,
            Some(HttpResponse::BuiltinError(503, None))
        ));
    }

    #[tokio::test]
    async fn status_with_body_returns_custom_response() {
        let engine = Arc::new(ResponseEngine::new());
        let stage = HttpResponseStage::new(engine);

        let child = make_child_block(vec![(
            "body",
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("Service Unavailable")],
                children: None,
                span: None,
            }],
        )]);

        let mut directives = FxHashMap::default();
        directives.insert(
            "status".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_number(503)],
                children: Some(child),
                span: None,
            }],
        );

        let mut ctx = make_test_context_with_request("/");
        ctx.configuration = make_config_with_layer(directives);

        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Stop);
        if let Some(HttpResponse::Custom(response)) = ctx.res {
            assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
        } else {
            panic!("Expected custom response with body");
        }
    }

    #[tokio::test]
    async fn status_url_match_exact() {
        let engine = Arc::new(ResponseEngine::new());
        let stage = HttpResponseStage::new(engine);

        let child = make_child_block(vec![(
            "url",
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("/secret")],
                children: None,
                span: None,
            }],
        )]);

        let mut directives = FxHashMap::default();
        directives.insert(
            "status".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_number(403)],
                children: Some(child),
                span: None,
            }],
        );

        // Should match
        let mut ctx = make_test_context_with_request("/secret");
        ctx.configuration = make_config_with_layer(directives.clone());
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Stop);
        assert!(matches!(
            ctx.res,
            Some(HttpResponse::BuiltinError(403, None))
        ));

        // Should not match
        let mut ctx2 = make_test_context_with_request("/other");
        ctx2.configuration = make_config_with_layer(directives);
        assert_eq!(stage.run(&mut ctx2).await.unwrap(), StageOutcome::Continue);
        assert!(ctx2.res.is_none());
    }

    #[tokio::test]
    async fn status_url_match_uses_routing_uri_not_req_uri() {
        let engine = Arc::new(ResponseEngine::new());
        let stage = HttpResponseStage::new(engine);

        let child = make_child_block(vec![(
            "url",
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("/canonical/secret")],
                children: None,
                span: None,
            }],
        )]);

        let mut directives = FxHashMap::default();
        directives.insert(
            "status".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_number(403)],
                children: Some(child),
                span: None,
            }],
        );

        // req.uri() is "/rewritten/path" but routing_uri is "/canonical/secret"
        // The rule should match based on routing_uri.
        let mut ctx = make_test_context_with_request("/rewritten/path");
        ctx.routing_uri = Some("/canonical/secret".parse().unwrap());
        ctx.configuration = make_config_with_layer(directives);
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Stop);
    }

    #[tokio::test]
    async fn status_regex_match() {
        let engine = Arc::new(ResponseEngine::new());
        let stage = HttpResponseStage::new(engine);

        let child = make_child_block(vec![(
            "regex",
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("^/api/v[0-9]+")],
                children: None,
                span: None,
            }],
        )]);

        let mut directives = FxHashMap::default();
        directives.insert(
            "status".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_number(410)],
                children: Some(child),
                span: None,
            }],
        );

        // Should match
        let mut ctx = make_test_context_with_request("/api/v2/users");
        ctx.configuration = make_config_with_layer(directives.clone());
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Stop);
        assert!(matches!(
            ctx.res,
            Some(HttpResponse::BuiltinError(410, None))
        ));

        // Should not match
        let mut ctx2 = make_test_context_with_request("/api/users");
        ctx2.configuration = make_config_with_layer(directives);
        assert_eq!(stage.run(&mut ctx2).await.unwrap(), StageOutcome::Continue);
        assert!(ctx2.res.is_none());
    }

    #[test]
    fn rule_matches_without_url_or_regex() {
        let rule = StatusRule {
            status_code: StatusCode::FORBIDDEN,
            name: None,
            url: None,
            regex: None,
            location: None,
            body: None,
        };
        // Should match any path
        assert_eq!(
            HttpResponseStage::rule_matches(&rule, "/anything"),
            Some("/anything")
        );
    }

    #[test]
    fn rule_matches_url_exact() {
        let rule = StatusRule {
            status_code: StatusCode::NOT_FOUND,
            name: None,
            url: Some("/missing".to_string()),
            regex: None,
            location: None,
            body: None,
        };
        assert_eq!(
            HttpResponseStage::rule_matches(&rule, "/missing"),
            Some("/missing")
        );
        assert!(HttpResponseStage::rule_matches(&rule, "/other").is_none());
    }

    #[test]
    fn rule_matches_regex_returns_matched_text() {
        let rule = StatusRule {
            status_code: StatusCode::GONE,
            name: None,
            url: None,
            regex: Some(Arc::new(regex::Regex::new("^/api/v[0-9]+").unwrap())),
            location: None,
            body: None,
        };
        assert_eq!(
            HttpResponseStage::rule_matches(&rule, "/api/v2/users"),
            Some("/api/v2")
        );
        assert_eq!(HttpResponseStage::rule_matches(&rule, "/api/users"), None);
    }

    #[test]
    fn status_rule_name_is_parsed() {
        let engine = Arc::new(ResponseEngine::new());
        let child = make_child_block(vec![(
            "name",
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_string("gone")],
                children: None,
                span: None,
            }],
        )]);

        let mut directives = FxHashMap::default();
        directives.insert(
            "status".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![make_value_number(410)],
                children: Some(child),
                span: None,
            }],
        );

        let mut ctx = make_test_context_with_request("/");
        ctx.configuration = make_config_with_layer(directives);
        let status_rules = StatusRule::parse_all(&ctx, &engine);
        assert_eq!(status_rules.len(), 1);
        assert_eq!(
            status_rules[0].name.as_ref().map(RuleName::as_str),
            Some("gone")
        );
    }

    // Requirement: a rule name is a metric label, so a per-request (interpolated) value is refused.
    #[test]
    fn rule_name_refuses_interpolated_value() {
        let interpolated = ServerConfigurationValue::InterpolatedString(
            vec![ServerConfigurationInterpolatedStringPart::Variable(
                "path".to_string(),
            )],
            None,
        );
        assert!(RuleName::from_value(&interpolated).is_none());
        assert_eq!(
            RuleName::from_value(&make_value_string("gone"))
                .as_ref()
                .map(RuleName::as_str),
            Some("gone")
        );
    }

    #[test]
    fn rule_id_prefers_explicit_name() {
        let rule = StatusRule {
            status_code: StatusCode::GONE,
            name: RuleName::from_value(&make_value_string("api-v1-deprecated")),
            url: None,
            regex: None,
            location: None,
            body: None,
        };
        assert_eq!(HttpResponseStage::rule_id(&rule, 0), "api-v1-deprecated");
    }

    #[test]
    fn rule_id_falls_back_to_code_and_position() {
        let rule = StatusRule {
            status_code: StatusCode::GONE,
            name: None,
            url: Some("/old".to_string()),
            regex: None,
            location: None,
            body: None,
        };
        // 1-based position among evaluated rules; distinct per rule even when
        // the status code is the same.
        assert_eq!(HttpResponseStage::rule_id(&rule, 0), "status-410-rule-1");
        assert_eq!(HttpResponseStage::rule_id(&rule, 1), "status-410-rule-2");
    }

    #[test]
    fn rule_id_ignores_empty_name() {
        let rule = StatusRule {
            status_code: StatusCode::FORBIDDEN,
            name: RuleName::from_value(&make_value_string("")),
            url: None,
            regex: None,
            location: None,
            body: None,
        };
        assert_eq!(HttpResponseStage::rule_id(&rule, 2), "status-403-rule-3");
    }
}
