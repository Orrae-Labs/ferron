//! JSON error response pipeline stage.
//!
//! Generates RFC 9457 Problem Details or simple JSON error bodies
//! for HTTP 4xx/5xx error responses.

use bytes::Bytes;
use ferron_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferron_core::registry::StageConstraint;
use ferron_http::HttpErrorContext;
use http::{HeaderValue, Response, header};
use http_body_util::{BodyExt, Full};

use crate::config::{JsonErrorConfig, JsonErrorFormat};

/// Status code descriptions matching the built-in HTML error pages.
const fn status_description(status: u16) -> &'static str {
    match status {
        400 => "The request was invalid.",
        401 => "Authentication is required to access the resource.",
        402 => "Payment is required to access the resource.",
        403 => "You're not authorized to access this resource.",
        404 => "The requested resource wasn't found.",
        405 => "The request method is not allowed for this resource.",
        406 => "The server cannot provide a response in an acceptable format.",
        407 => "Proxy authentication is required.",
        408 => "The request took too long and timed out.",
        409 => "There's a conflict with the current state of the server.",
        410 => "The requested resource has been permanently removed.",
        411 => "The request must include a Content-Length header.",
        412 => "The request doesn't meet the server's preconditions.",
        413 => "The request is too large for the server to process.",
        414 => "The requested URL is too long.",
        415 => "The server doesn't support the request's media type.",
        416 => "The requested content range is invalid or unavailable.",
        417 => "The expectation in the Expect header couldn't be met.",
        418 => "This server refuses to make coffee!",
        421 => "The request was directed to the wrong server.",
        422 => "The server couldn't process the provided content.",
        423 => "The requested resource is locked.",
        424 => "The request failed due to a dependency on another failed request.",
        425 => "The server refuses to process a request that might be replayed.",
        426 => "The client must upgrade its protocol to proceed.",
        428 => "A precondition is required for this request.",
        429 => "Too many requests were sent in a short period.",
        431 => "The request headers are too large.",
        451 => "Access to this resource is restricted due to legal reasons.",
        500 => "The server encountered an unexpected error.",
        501 => "The server doesn't support the requested functionality.",
        502 => "The server, acting as a gateway, received an invalid response.",
        503 => "The server is temporarily unavailable. Try again later.",
        504 => "The server, acting as a gateway, timed out waiting for a response.",
        505 => "The HTTP version used in the request isn't supported.",
        506 => "The Variant header caused a content negotiation loop.",
        507 => "The server lacks sufficient storage to complete the request.",
        508 => "The server detected an infinite loop while processing the request.",
        509 => "Bandwidth limit exceeded on the server.",
        510 => "The server requires an extended HTTP request.",
        511 => "Authentication is required to access the network.",
        _ => "No description found for the status code.",
    }
}

/// Pipeline stage that generates JSON error responses.
pub struct JsonErrorStage;

impl Default for JsonErrorStage {
    #[inline]
    fn default() -> Self {
        Self
    }
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpErrorContext> for JsonErrorStage {
    #[inline]
    fn name(&self) -> &'static str {
        "json_error"
    }

    #[inline]
    fn constraints(&self) -> Vec<StageConstraint> {
        vec![StageConstraint::Before("error_page".to_string())]
    }

    #[inline]
    fn is_applicable(
        &self,
        config: Option<&ferron_core::config::ServerConfigurationBlock>,
    ) -> bool {
        let Some(c) = config else { return false };
        c.has_directive("json_errors")
    }

    async fn run(&self, ctx: &mut HttpErrorContext) -> Result<StageOutcome, PipelineError> {
        if ctx.res.is_some() {
            return Ok(StageOutcome::Continue);
        }

        let Some(config) = JsonErrorConfig::from_config(&ctx.configuration) else {
            return Ok(StageOutcome::Continue);
        };

        let status = ctx.error_code;
        let description = status_description(status);
        let trace_id = if config.trace_id {
            ctx.trace_context.as_ref().map(|tc| tc.trace_id.as_str())
        } else {
            None
        };

        let body = match config.format {
            JsonErrorFormat::Problem => build_problem_json(status, description, &config, trace_id),
            JsonErrorFormat::Simple => build_simple_json(status, description, trace_id),
        };

        let content_type = match config.format {
            JsonErrorFormat::Problem => "application/problem+json",
            JsonErrorFormat::Simple => "application/json",
        };

        let bytes = Bytes::from(body);
        let mut builder = Response::builder()
            .status(status)
            .header(header::CONTENT_TYPE, HeaderValue::from_static(content_type))
            .header(header::CONTENT_LENGTH, bytes.len());

        if let Some(ref headers) = ctx.headers {
            for (name, value) in headers {
                builder = builder.header(name.clone(), value.clone());
            }
        }

        let response = builder
            .body(Full::new(bytes).map_err(|e| match e {}).boxed_unsync())
            .map_err(|e| PipelineError::custom(e.to_string()))?;

        ctx.res = Some(response);
        Ok(StageOutcome::Stop)
    }
}

/// The canonical reason phrase for `status`, or `Unknown` when it has none.
fn status_title(status: u16) -> &'static str {
    http::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("Unknown")
}

#[inline]
fn build_problem_json(
    status: u16,
    description: &str,
    config: &JsonErrorConfig,
    trace_id: Option<&str>,
) -> String {
    #[expect(
        clippy::literal_string_with_formatting_args,
        reason = "`{status}` is the placeholder users write in `type_uri`, not a format argument"
    )]
    let type_uri = config.type_uri.replace("{status}", &status.to_string());

    let mut parts = serde_json::Map::default();
    parts.insert("type".into(), type_uri.into());
    parts.insert("title".into(), status_title(status).into());
    parts.insert("status".into(), status.into());
    parts.insert("detail".into(), description.into());

    if let Some(tid) = trace_id {
        parts.insert("trace_id".into(), tid.into());
    }

    serde_json::Value::Object(parts).to_string()
}

#[inline]
fn build_simple_json(status: u16, description: &str, trace_id: Option<&str>) -> String {
    let mut parts = serde_json::Map::default();
    parts.insert("error".into(), status_title(status).into());
    parts.insert("status".into(), status.into());
    parts.insert("detail".into(), description.into());

    if let Some(tid) = trace_id {
        parts.insert("trace_id".into(), tid.into());
    }

    serde_json::Value::Object(parts).to_string()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferron_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };
    use rustc_hash::FxHashMap;

    use super::*;
    use ferron_core::config::layer::LayeredConfiguration;

    fn block(
        directives: Vec<(&str, ServerConfigurationDirectiveEntry)>,
    ) -> ServerConfigurationBlock {
        let mut map: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>> =
            FxHashMap::default();
        for (name, entry) in directives {
            map.entry(name.to_string()).or_default().push(entry);
        }
        ServerConfigurationBlock {
            directives: Arc::new(map),
            matchers: FxHashMap::default(),
            span: None,
        }
    }

    fn entry(
        args: Vec<ServerConfigurationValue>,
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        }
    }

    fn string(value: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(value.to_string(), None)
    }

    const fn boolean(value: bool) -> ServerConfigurationValue {
        ServerConfigurationValue::Boolean(value, None)
    }

    /// A configuration with one layer holding one `json_errors` entry.
    fn json_errors(
        args: Vec<ServerConfigurationValue>,
        options: Vec<(&str, ServerConfigurationValue)>,
    ) -> LayeredConfiguration {
        let children = (!options.is_empty()).then(|| {
            block(
                options
                    .into_iter()
                    .map(|(name, value)| (name, entry(vec![value], None)))
                    .collect(),
            )
        });
        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(block(vec![(
            "json_errors",
            entry(args, children),
        )])));
        config
    }

    #[test]
    fn absent_directive_is_disabled() {
        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(block(vec![])));
        assert!(JsonErrorConfig::from_config(&config).is_none());
    }

    #[test]
    fn false_flag_is_disabled() {
        let config = json_errors(vec![boolean(false)], vec![]);
        assert!(JsonErrorConfig::from_config(&config).is_none());
    }

    #[test]
    fn bare_directive_uses_documented_defaults() {
        // Requirement (json-error.md): format "problem", type_uri
        // "about:blank" and trace_id true by default.
        for args in [vec![], vec![boolean(true)]] {
            let config = JsonErrorConfig::from_config(&json_errors(args, vec![])).unwrap();
            assert_eq!(config.format, JsonErrorFormat::Problem);
            assert_eq!(config.type_uri, "about:blank");
            assert!(config.trace_id);
        }
    }

    #[test]
    fn block_options_are_read() {
        let config = JsonErrorConfig::from_config(&json_errors(
            vec![],
            vec![
                ("format", string("simple")),
                (
                    "type_uri",
                    string("https://api.example.com/errors/{status}"),
                ),
                ("trace_id", boolean(false)),
            ],
        ))
        .unwrap();
        assert_eq!(config.format, JsonErrorFormat::Simple);
        assert_eq!(config.type_uri, "https://api.example.com/errors/{status}");
        assert!(!config.trace_id);
    }

    #[test]
    fn problem_format_option_is_read() {
        let config =
            JsonErrorConfig::from_config(&json_errors(vec![], vec![("format", string("problem"))]))
                .unwrap();
        assert_eq!(config.format, JsonErrorFormat::Problem);
    }

    const TRACE_ID: &str = "4bf92f3577b34da6a3ce929d0e0e4736";

    fn error_context(status: u16, configuration: LayeredConfiguration) -> HttpErrorContext {
        let mut ctx = HttpErrorContext::default();
        ctx.error_code = status;
        ctx.configuration = configuration;
        ctx.trace_context = Some(ferron_http::trace_context::TraceContext {
            trace_id: TRACE_ID.to_string(),
            span_id: "00f067aa0ba902b7".to_string(),
            sampled: true,
            baggage: None,
            tracestate: None,
        });
        ctx
    }

    /// Runs the stage and evaluates to its result, the content type and the
    /// parsed JSON body of the response it built. A macro, because the
    /// stage future is not `Send` and an async helper would trip
    /// `clippy::future_not_send`.
    macro_rules! run_stage {
        ($ctx:expr) => {{
            let ctx: &mut HttpErrorContext = $ctx;
            let proceed = JsonErrorStage.run(ctx).await.unwrap();
            let response = ctx.res.take().unwrap();
            assert_eq!(response.status().as_u16(), ctx.error_code);
            let content_type = response.headers()[header::CONTENT_TYPE]
                .to_str()
                .unwrap()
                .to_string();
            let content_length: usize = response.headers()[header::CONTENT_LENGTH]
                .to_str()
                .unwrap()
                .parse()
                .unwrap();
            let body = response.into_body().collect().await.unwrap().to_bytes();
            assert_eq!(content_length, body.len());
            let body: serde_json::Value = serde_json::from_slice(&body).unwrap();
            (proceed, content_type, body)
        }};
    }

    #[tokio::test]
    async fn problem_body_matches_documented_example() {
        // Requirement (json-error.md, "Problem Details format").
        let mut ctx = error_context(
            404,
            json_errors(
                vec![],
                vec![(
                    "type_uri",
                    string("https://api.example.com/errors/{status}"),
                )],
            ),
        );
        let (proceed, content_type, body) = run_stage!(&mut ctx);
        assert_eq!(proceed, StageOutcome::Stop);
        assert_eq!(content_type, "application/problem+json");
        assert_eq!(
            body,
            serde_json::json!({
                "type": "https://api.example.com/errors/404",
                "title": "Not Found",
                "status": 404,
                "detail": "The requested resource wasn't found.",
                "trace_id": TRACE_ID,
            })
        );
    }

    #[tokio::test]
    async fn problem_body_defaults_type_to_about_blank() {
        // Requirement (json-error.md): with the default `type_uri`, the
        // `type` field is `about:blank`.
        let mut ctx = error_context(500, json_errors(vec![], vec![]));
        let (_, content_type, body) = run_stage!(&mut ctx);
        assert_eq!(content_type, "application/problem+json");
        assert_eq!(
            body,
            serde_json::json!({
                "type": "about:blank",
                "title": "Internal Server Error",
                "status": 500,
                "detail": "The server encountered an unexpected error.",
                "trace_id": TRACE_ID,
            })
        );
    }

    #[tokio::test]
    async fn simple_body_matches_documented_example() {
        // Requirement (json-error.md, "Simple format").
        let mut ctx = error_context(404, json_errors(vec![], vec![("format", string("simple"))]));
        let (proceed, content_type, body) = run_stage!(&mut ctx);
        assert_eq!(proceed, StageOutcome::Stop);
        assert_eq!(content_type, "application/json");
        assert_eq!(
            body,
            serde_json::json!({
                "error": "Not Found",
                "status": 404,
                "detail": "The requested resource wasn't found.",
                "trace_id": TRACE_ID,
            })
        );
    }

    #[tokio::test]
    async fn trace_id_option_false_omits_trace_id() {
        for format in ["problem", "simple"] {
            let mut ctx = error_context(
                404,
                json_errors(
                    vec![],
                    vec![("format", string(format)), ("trace_id", boolean(false))],
                ),
            );
            let (_, _, body) = run_stage!(&mut ctx);
            assert!(body.get("trace_id").is_none(), "{format}");
        }
    }

    #[tokio::test]
    async fn missing_trace_context_omits_trace_id() {
        for format in ["problem", "simple"] {
            let mut ctx = error_context(404, json_errors(vec![], vec![("format", string(format))]));
            ctx.trace_context = None;
            let (_, _, body) = run_stage!(&mut ctx);
            assert!(body.get("trace_id").is_none(), "{format}");
        }
    }

    #[tokio::test]
    async fn disabled_directive_leaves_response_unset() {
        let mut ctx = error_context(404, json_errors(vec![boolean(false)], vec![]));
        assert_eq!(
            JsonErrorStage.run(&mut ctx).await.unwrap(),
            StageOutcome::Continue
        );
        assert!(ctx.res.is_none());
    }
}
