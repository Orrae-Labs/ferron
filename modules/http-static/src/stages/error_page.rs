//! Error page stage: serves static HTML files for HTTP error responses.

use std::io;
use std::path::Path;

use async_trait::async_trait;
use bytes::Bytes;
use ferron_core::config::ServerConfigurationValue;
use ferron_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferron_core::registry::StageConstraint;
use ferron_http::HttpErrorContext;
use ferron_http::file_descriptor::ReusedFile;
use futures_util::TryStreamExt;
use http::Response;
use http::header::{self, HeaderValue};
use http::response::Builder;
use http_body::Frame;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, StreamBody};

use crate::util::file_stream::FileStream;
use crate::util::zerocopy::{install_zerocopy, zerocopy_fd};

pub struct ErrorPageStage;

impl Default for ErrorPageStage {
    #[inline]
    fn default() -> Self {
        Self
    }
}

#[async_trait(?Send)]
impl Stage<HttpErrorContext> for ErrorPageStage {
    #[inline]
    fn name(&self) -> &'static str {
        "error_page"
    }

    #[inline]
    fn constraints(&self) -> Vec<StageConstraint> {
        vec![]
    }

    #[inline]
    async fn run(&self, ctx: &mut HttpErrorContext) -> Result<StageOutcome, PipelineError> {
        // Skip if a response has already been set
        if ctx.res.is_some() {
            return Ok(StageOutcome::Continue);
        }

        let error_code = ctx.error_code;
        let config = &ctx.configuration;

        // Check if placeholder substitution is enabled
        let placeholders_enabled = config.get_flag("error_page_placeholders", true);

        // Collect all error_page entries across layers
        let entries = config.get_entries("error_page", true);

        for entry in entries {
            // Need at least 2 args: one or more status codes + file path
            let Some((path_arg, code_args)) = entry.args.split_last() else {
                continue;
            };
            if code_args.is_empty() || !code_args.iter().any(|arg| names_code(arg, error_code)) {
                continue;
            }

            let Some(file_path) = path_arg.as_string_with_interpolations(ctx) else {
                continue;
            };
            let path = Path::new(&file_path);

            let Ok(file) = ReusedFile::open(path).await else {
                continue;
            };

            let Ok(meta) = file.metadata() else {
                continue;
            };

            if !meta.is_file() {
                continue;
            }

            if placeholders_enabled && let Some(response) = placeholder_response(ctx, path).await {
                ctx.res = Some(response?);
                return Ok(StageOutcome::Stop);
            }

            ctx.res = Some(file_response(ctx, file, meta.len())?);
            return Ok(StageOutcome::Stop);
        }

        Ok(StageOutcome::Continue)
    }
}

/// Whether an `error_page` status argument names `error_code`. Arguments
/// that are not a status code are ignored.
fn names_code(arg: &ServerConfigurationValue, error_code: u16) -> bool {
    let code = match arg {
        ServerConfigurationValue::Number(n, _) => u16::try_from(*n).ok(),
        ServerConfigurationValue::String(s, _) => s.parse::<u16>().ok(),
        ServerConfigurationValue::Float(..)
        | ServerConfigurationValue::Boolean(..)
        | ServerConfigurationValue::InterpolatedString(..) => None,
    };
    code == Some(error_code)
}

/// Starts an error response with the configured extra headers.
fn error_response_builder(
    ctx: &HttpErrorContext,
    content_length: impl Into<HeaderValue>,
) -> Builder {
    let mut builder = Response::builder()
        .status(ctx.error_code)
        .header(header::CONTENT_TYPE, HeaderValue::from_static("text/html"))
        .header(header::CONTENT_LENGTH, content_length);

    if let Some(ref headers) = ctx.headers {
        for (name, value) in headers {
            builder = builder.header(name.clone(), value.clone());
        }
    }
    builder
}

/// The error page with trace placeholders filled in, or `None` when there
/// is no trace context or the file cannot be read as text.
///
/// # Errors
///
/// The inner result is an error when a configured header is invalid.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn placeholder_response(
    ctx: &HttpErrorContext,
    path: &Path,
) -> Option<Result<Response<UnsyncBoxBody<Bytes, io::Error>>, PipelineError>> {
    let trace_context = ctx.trace_context.as_ref()?;
    let content = zincio::fs::read_to_string(path).await.ok()?;
    let content = content
        .replace("{{trace.id}}", &trace_context.trace_id)
        .replace("{{trace.spanid}}", &trace_context.span_id);
    let bytes = Bytes::from(content);

    let builder = error_response_builder(ctx, bytes.len());
    let body: UnsyncBoxBody<Bytes, io::Error> = http_body_util::Full::new(bytes)
        .map_err(|never| match never {})
        .boxed_unsync();

    Some(
        builder
            .body(body)
            .map_err(|e| PipelineError::custom(e.to_string())),
    )
}

/// The error page streamed from `file`, offered for zero-copy sending.
///
/// # Errors
///
/// Returns an error when a configured header is invalid.
fn file_response(
    ctx: &HttpErrorContext,
    file: ReusedFile,
    file_length: u64,
) -> Result<Response<UnsyncBoxBody<Bytes, io::Error>>, PipelineError> {
    let builder = error_response_builder(ctx, file_length);

    if file_length == 0 {
        return builder
            .body(Empty::new().map_err(|never| match never {}).boxed_unsync())
            .map_err(|e| PipelineError::custom(e.to_string()));
    }

    let send_fd = zerocopy_fd(&file);
    let body: UnsyncBoxBody<Bytes, io::Error> =
        StreamBody::new(FileStream::new(file, 0, Some(file_length)).map_ok(Frame::data))
            .boxed_unsync();

    let mut response = builder
        .body(body)
        .map_err(|e| PipelineError::custom(e.to_string()))?;
    install_zerocopy(&mut response, send_fd);
    Ok(response)
}
