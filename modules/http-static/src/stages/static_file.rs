//! Static file serving stage with streaming I/O and optional zerocopy.

use std::collections::BTreeSet;
use std::io;
use std::path::PathBuf;
use std::time::SystemTime;

use async_trait::async_trait;
use bytes::Bytes;
use ferron_core::config::ServerConfigurationValue;
use ferron_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferron_core::registry::StageConstraint;
use ferron_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferron_http::file_descriptor::{ReusedFile, SymlinkMode};
use ferron_http::span::HttpContextSpanExt;
use ferron_http::trace_context::current_event_trace_context;
use ferron_http::util::parse_q_value_header_grouped::parse_q_value_header_grouped;
use ferron_http::{HttpFileContext, HttpRequest, HttpResponse};
use ferron_observability::{
    Event, MetricAttributeValue, MetricEvent, MetricType, MetricValue, TraceAttributeValue,
};
use futures_util::TryStreamExt;
use http::header::{self, HeaderValue};
use http::response::Builder;
use http::{HeaderMap, Method, Response, StatusCode};
use http_body::Frame;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, StreamBody};

use crate::util::compression::{
    Compression, ContentCoding, NON_COMPRESSIBLE_FILE_EXTENSIONS, PREFERRED_CONTENT_ENCODING,
    compress_streaming_brotli, compress_streaming_deflate, compress_streaming_gzip,
    compress_streaming_zstd,
};
mod dictionary;

use ferron_compression_dictionary::{MatchPattern, USE_AS_DICTIONARY};

use self::dictionary::{SelectedDelta, SkipReason, delta_request, open_delta};
use crate::util::etag::{
    build_etag_header_map, build_last_modified_header_map, construct_etag, if_none_match_lists,
    not_modified_etag, split_etag_request,
};
use crate::util::file_stream::FileStream;
use crate::util::mime::get_content_type;
use crate::util::multipart_byterange::MultipartByterangeBody;
use crate::util::range::{RangeParseError, parse_range_header};
use crate::util::zerocopy::{ZerocopyFd, install_zerocopy, zerocopy_fd};

type ResponseBody = UnsyncBoxBody<Bytes, io::Error>;

pub struct StaticFileStage;

impl Default for StaticFileStage {
    #[inline]
    fn default() -> Self {
        Self
    }
}

fn emit_static_response_metric(ctx: &HttpFileContext, status_code: u16, outcome: &'static str) {
    ctx.http.events.emit(Event::Metric(MetricEvent {
        name: "ferron.static.responses",
        attributes: vec![
            (
                "http.response.status_code",
                MetricAttributeValue::I64(i64::from(status_code)),
            ),
            (
                "ferron.static.outcome",
                MetricAttributeValue::StaticStr(outcome),
            ),
        ],
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some("{response}"),
        description: Some("Number of static file responses by outcome."),
        trace_context: current_event_trace_context(&ctx.http),
    }));
}

/// A finished static file response, with the status and outcome that the
/// metric and the span record.
struct Reply {
    response: HttpResponse,
    status: u16,
    outcome: &'static str,
}

impl Reply {
    /// A built-in error page with optional extra headers.
    const fn builtin(status: u16, headers: Option<HeaderMap>, outcome: &'static str) -> Self {
        Self {
            response: HttpResponse::BuiltinError(status, headers),
            status,
            outcome,
        }
    }

    /// The answer for a response whose builder rejected a header.
    const fn build_failure() -> Self {
        Self::builtin(500, None, "internal_error")
    }

    /// Builds a custom response, or the 500 reply if a header is invalid.
    fn custom(builder: Builder, body: ResponseBody, status: u16, outcome: &'static str) -> Self {
        builder.body(body).map_or_else(
            |_| Self::build_failure(),
            |response| Self {
                response: HttpResponse::Custom(response),
                status,
                outcome,
            },
        )
    }
}

/// Stores the reply and the request in the context, emits the metric, and
/// sets the status span attribute.
#[inline]
fn respond(ctx: &mut HttpFileContext, request: HttpRequest, reply: Reply) {
    ctx.http.req = Some(request);
    ctx.http.res = Some(reply.response);
    emit_static_response_metric(ctx, reply.status, reply.outcome);
    ctx.get_span_attributes().insert(
        "http.response.status_code",
        TraceAttributeValue::I64(i64::from(reply.status)),
    );
}

/// An empty response body.
fn empty_body() -> ResponseBody {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

/// Adds the configured `Cache-Control` value; a value that is not a valid
/// header is sent empty.
fn with_cache_control(builder: Builder, cache_control: Option<&str>) -> Builder {
    match cache_control {
        Some(text) => builder.header(
            header::CACHE_CONTROL,
            HeaderValue::from_str(text).unwrap_or_else(|_| HeaderValue::from_static("")),
        ),
        None => builder,
    }
}

/// Adds `Last-Modified` when the modification time is known.
fn with_last_modified(builder: Builder, modified: Option<SystemTime>) -> Builder {
    match modified {
        Some(modified) => builder.header(header::LAST_MODIFIED, httpdate::fmt_http_date(modified)),
        None => builder,
    }
}

/// Configuration and file facts that every response branch reads.
struct Representation {
    content_type: Option<String>,
    cache_control: Option<String>,
    /// The file's opaque `ETag`, when `ETags` are enabled.
    etag: Option<String>,
    vary: HeaderValue,
    modified: Option<SystemTime>,
    /// The file's length on disk.
    length: u64,
    /// `None` when the file is never compressed: `compressed` is off, the
    /// file is too small, or its extension is not compressible.
    compression: Option<CompressionOptions>,
}

/// What a compressible file may be served as, besides on-the-fly
/// compression.
#[derive(Clone, Copy)]
struct CompressionOptions {
    precompressed: bool,
    dictionaries: bool,
}

impl Representation {
    fn read(ctx: &HttpFileContext, length: u64, modified: Option<SystemTime>) -> Self {
        let config = &ctx.http.configuration;

        let compressed = config
            .get_value("compressed", false)
            .and_then(ServerConfigurationValue::as_boolean)
            .unwrap_or(true);
        let precompressed = config.get_flag("precompressed", false);
        let dictionaries = config.get_flag("precompressed_dictionaries", false);
        let etag_enabled = config
            .get_value("etag", false)
            .and_then(ServerConfigurationValue::as_boolean)
            .unwrap_or(true);
        let cache_control = config
            .get_value("file_cache_control", false)
            .and_then(|value| value.as_str().map(std::string::ToString::to_string));

        let content_type = get_content_type(&ctx.file_path, config);

        let compression_possible = compressed && {
            let ext = ctx
                .file_path
                .extension()
                .map_or_default(|e| e.to_string_lossy().to_string());
            length > 256 && !NON_COMPRESSIBLE_FILE_EXTENSIONS.contains(ext.as_str())
        };

        let compression = compression_possible.then_some(CompressionOptions {
            precompressed,
            dictionaries,
        });

        Self {
            content_type,
            cache_control,
            etag: etag_enabled.then(|| ctx.etag.clone()),
            vary: HeaderValue::from_static(vary_value(
                etag_enabled,
                compression.is_some(),
                compression.is_some_and(|options| options.dictionaries),
            )),
            modified,
            length,
            compression,
        }
    }
}

#[async_trait(?Send)]
impl Stage<HttpFileContext> for StaticFileStage {
    #[inline]
    fn name(&self) -> &'static str {
        "static_file"
    }

    #[inline]
    fn constraints(&self) -> Vec<StageConstraint> {
        vec![StageConstraint::After("directory_listing".to_string())]
    }

    #[inline]
    async fn run(&self, ctx: &mut HttpFileContext) -> Result<StageOutcome, PipelineError> {
        if ctx.http.configuration.get_value("root", false).is_none() {
            return Ok(StageOutcome::Continue);
        }

        let Some(request) = ctx.http.req.take() else {
            return Ok(StageOutcome::Continue);
        };

        let Some(file) = ctx.file.take() else {
            ctx.http.req = Some(request);
            return Ok(StageOutcome::Continue);
        };
        let metadata = file
            .metadata()
            .map_err(|e| PipelineError::custom(format!("failed to get file metadata: {e}")))?;

        if ctx.path_info.is_some() || !metadata.is_file() {
            ctx.http.req = Some(request);
            ctx.file = Some(file);
            return Ok(StageOutcome::Continue);
        }

        record_file_path(ctx);

        let reply = serve(
            ctx,
            &request,
            file,
            metadata.len(),
            metadata.modified().ok(),
        )
        .await?;
        respond(ctx, request, reply);
        Ok(StageOutcome::Stop)
    }
}

/// Records the served file's path in the span and the access log.
fn record_file_path(ctx: &mut HttpFileContext) {
    let file_path_str = ctx.file_path.to_string_lossy().to_string();
    ctx.get_span_attributes().insert(
        "ferron.static.file_path",
        TraceAttributeValue::String(file_path_str.clone()),
    );
    custom_access_log_fields(&mut ctx.http).insert(
        "ferron.static.file_path".into(),
        CustomAccessLogField::String(file_path_str),
    );
}

/// Answers a request for a regular file.
///
/// # Errors
///
/// Returns an error when a precompressed variant chosen for the response
/// cannot be opened again.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn serve(
    ctx: &mut HttpFileContext,
    request: &HttpRequest,
    file: ReusedFile,
    length: u64,
    modified: Option<SystemTime>,
) -> Result<Reply, PipelineError> {
    let method = request.method();
    if method == Method::OPTIONS {
        let builder = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(header::ALLOW, "GET, HEAD, POST, OPTIONS");
        return Ok(Reply::custom(builder, empty_body(), 204, "options"));
    }

    if method != Method::GET && method != Method::HEAD && method != Method::POST {
        let mut allow_headers = HeaderMap::new();
        allow_headers.insert(
            header::ALLOW,
            HeaderValue::from_static("GET, HEAD, POST, OPTIONS"),
        );
        return Ok(Reply::builtin(
            405,
            Some(allow_headers),
            "method_not_allowed",
        ));
    }

    let rep = Representation::read(ctx, length, modified);
    let negotiated = negotiate_compression(request.headers(), &rep);

    // Chosen before the preconditions, which are evaluated against the
    // selected representation (RFC 9110 section 13.1). A range request is
    // served from the file itself, so it never selects a delta.
    let dictionaries = rep.compression.is_some_and(|options| options.dictionaries);
    let delta =
        if dictionaries && negotiated.allowed && !request.headers().contains_key(header::RANGE) {
            select_delta(ctx, request.headers(), file.symlink_mode(), modified).await
        } else {
            None
        };

    if let Some(reply) = precondition_reply(request, &rep, delta.as_ref()) {
        return Ok(reply);
    }

    let is_head = method == Method::HEAD;
    if let Some(plan) = plan_range(request.headers(), &rep) {
        return Ok(range_reply(plan, file, rep, is_head));
    }

    let variant = if let Some(selected) = delta {
        Variant::Delta(Box::new(selected))
    } else if rep.compression.is_some_and(|options| options.precompressed) {
        find_precompressed(
            ctx,
            file.symlink_mode(),
            &negotiated.precompressed_candidates,
        )
        .await
        .unwrap_or(Variant::Original(negotiated.compression))
    } else {
        Variant::Original(negotiated.compression)
    };

    ctx.get_span_attributes().insert(
        "ferron.static.precompressed",
        TraceAttributeValue::Bool(variant.is_precompressed()),
    );

    let builder = full_response_builder(ctx, request, &rep, &variant);

    if is_head {
        return Ok(Reply::custom(builder, empty_body(), 200, "head"));
    }

    full_body_reply(ctx, builder, file, variant, rep.length).await
}

/// The result of `Accept-Encoding` negotiation.
struct Negotiated {
    /// The coding used when the file is compressed on the fly.
    compression: Compression,
    /// Codings acceptable to the client, in preference order, for which a
    /// precompressed variant may exist. Collected only when precompressed
    /// variants are enabled.
    precompressed_candidates: Vec<Compression>,
    /// Whether the client may get any compressed response.
    allowed: bool,
}

/// Picks the response coding from `Accept-Encoding`, skipping clients known
/// to mishandle compressed responses.
fn negotiate_compression(headers: &HeaderMap, rep: &Representation) -> Negotiated {
    let mut negotiated = Negotiated {
        compression: Compression::Identity,
        precompressed_candidates: Vec::new(),
        allowed: false,
    };
    let Some(options) = rep.compression else {
        return negotiated;
    };

    let user_agent = headers
        .get(header::USER_AGENT)
        .and_then(|h| h.to_str().ok())
        .unwrap_or("");
    let is_text_html = rep.content_type.as_deref() == Some("text/html");
    if user_agent_breaks_compression(user_agent, is_text_html) {
        return negotiated;
    }
    negotiated.allowed = true;

    let Some(accept_enc) = headers
        .get(header::ACCEPT_ENCODING)
        .and_then(|h| h.to_str().ok())
    else {
        return negotiated;
    };

    let groups: Vec<BTreeSet<String>> = if accept_enc == "*" {
        vec![
            PREFERRED_CONTENT_ENCODING
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
        ]
    } else {
        parse_q_value_header_grouped(accept_enc)
    };
    for group in groups {
        let mut compression_found = false;
        for preferred in PREFERRED_CONTENT_ENCODING {
            if !group.contains(*preferred) {
                continue;
            }
            let Some(compression) = Compression::from_header_value(preferred) else {
                continue;
            };
            if !compression_found {
                negotiated.compression = compression;
                compression_found = true;
            }
            if options.precompressed {
                negotiated.precompressed_candidates.push(compression);
            } else {
                break;
            }
        }
        if !options.precompressed && compression_found {
            break;
        }
    }
    negotiated
}

/// Whether the `User-Agent` names a client that mishandles compressed
/// responses: Netscape 4 with HTML, Netscape 4.06 to 4.08 with anything,
/// and w3m with HTML. MSIE also sends `Mozilla/4.` and is not affected.
fn user_agent_breaks_compression(user_agent: &str, is_text_html: bool) -> bool {
    let netscape_4 = user_agent
        .strip_prefix("Mozilla/4.")
        .filter(|_| !user_agent.contains(" MSIE "));
    let broken_html = netscape_4.is_some();
    let broken_compression = netscape_4.is_some_and(|minor| {
        minor.starts_with("06") || minor.starts_with("07") || minor.starts_with("08")
    });
    (is_text_html && (broken_html || user_agent.starts_with("w3m/"))) || broken_compression
}

/// Looks for a dictionary delta the request offered, logging the choice or
/// why none was used.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn select_delta(
    ctx: &mut HttpFileContext,
    headers: &HeaderMap,
    symlink_mode: SymlinkMode,
    modified: Option<SystemTime>,
) -> Option<SelectedDelta> {
    let offer = delta_request(headers, ctx.http.encrypted)?;
    let selected = match offer {
        Ok(offer) => {
            log_dictionary_field(
                ctx,
                "ferron.static.dictionary_hash",
                offer.hash().to_string(),
            );
            open_delta(
                &ctx.file_path,
                &ctx.file_root,
                symlink_mode,
                modified,
                &offer,
            )
            .await
        }
        Err(reason) => Err(reason),
    };
    match selected {
        Ok(selected) => {
            log_dictionary_field(
                ctx,
                "ferron.static.dictionary_encoding",
                selected.coding.token().to_owned(),
            );
            log_dictionary_field(
                ctx,
                "ferron.static.file_path_precompressed",
                selected.path.to_string_lossy().to_string(),
            );
            Some(selected)
        }
        Err(reason) => {
            log_dictionary_skip(ctx, reason);
            None
        }
    }
}

/// Evaluates the conditional headers in RFC 9110 section 13.2.2 order:
/// If-Match, If-Unmodified-Since, If-None-Match, If-Modified-Since.
///
/// If-Match and If-None-Match count only when `ETags` are enabled; when one
/// counts, the date condition after it is not evaluated.
fn precondition_reply(
    request: &HttpRequest,
    rep: &Representation,
    delta: Option<&SelectedDelta>,
) -> Option<Reply> {
    let headers = request.headers();
    let is_get_or_head = matches!(request.method(), &Method::GET | &Method::HEAD);

    if let (Some(etag), Some(if_match)) = (&rep.etag, headers.get(header::IF_MATCH)) {
        if let Some(reply) = if_match_reply(if_match, etag, headers, rep) {
            return Some(reply);
        }
    } else if let Some(reply) = if_unmodified_since_reply(headers, rep) {
        return Some(reply);
    }

    match (&rep.etag, headers.get(header::IF_NONE_MATCH)) {
        (Some(etag), Some(if_none_match)) => delta.map_or_else(
            || if_none_match_reply(if_none_match, headers, etag, is_get_or_head, rep),
            |delta| delta_if_none_match_reply(headers, etag, delta, is_get_or_head, rep),
        ),
        _ => if_modified_since_reply(headers, rep),
    }
}

/// Evaluates If-Match. Ferron only emits weak `ETags`, and If-Match uses
/// strong comparison, so only `*` passes (RFC 9110 section 13.1.1).
fn if_match_reply(
    if_match: &HeaderValue,
    etag: &str,
    headers: &HeaderMap,
    rep: &Representation,
) -> Option<Reply> {
    let header_map = || {
        build_etag_header_map(
            (!headers.contains_key(header::RANGE)).then_some(etag),
            Some(rep.vary.clone()),
            None,
            rep.cache_control.as_deref(),
        )
    };
    let Ok(if_match) = if_match.to_str() else {
        return Some(Reply::builtin(400, Some(header_map()), "bad_request"));
    };
    if split_etag_request(if_match)
        .into_iter()
        .any(|tag| tag == "*")
    {
        return None;
    }
    Some(Reply::builtin(
        412,
        Some(header_map()),
        "precondition_failed",
    ))
}

/// Evaluates If-Unmodified-Since. A date that does not parse is ignored
/// (RFC 9110 section 13.1.4).
fn if_unmodified_since_reply(headers: &HeaderMap, rep: &Representation) -> Option<Reply> {
    let if_unmodified_since = headers
        .get(header::IF_UNMODIFIED_SINCE)?
        .to_str()
        .ok()
        .and_then(|text| httpdate::parse_http_date(text).ok())?;
    let modified = rep.modified?;
    if modified <= if_unmodified_since {
        return None;
    }
    let header_map = build_last_modified_header_map(
        Some(&modified),
        Some(rep.vary.clone()),
        None,
        rep.cache_control.as_deref(),
    );
    Some(Reply::builtin(412, Some(header_map), "precondition_failed"))
}

/// Evaluates If-None-Match against a selected delta's own `ETag` only: the
/// plain file's `ETag` or another coding's names a different representation.
fn delta_if_none_match_reply(
    headers: &HeaderMap,
    etag: &str,
    delta: &SelectedDelta,
    is_get_or_head: bool,
    rep: &Representation,
) -> Option<Reply> {
    let opaque = delta_etag_opaque(etag, delta);
    if !if_none_match_lists(headers.get_all(header::IF_NONE_MATCH), &opaque) {
        return None;
    }
    if !is_get_or_head {
        let header_map = build_etag_header_map(
            Some(&opaque),
            Some(rep.vary.clone()),
            None,
            rep.cache_control.as_deref(),
        );
        return Some(Reply::builtin(412, Some(header_map), "precondition_failed"));
    }
    let mut builder = Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(header::ETAG, construct_etag(&opaque, None, true))
        .header(header::VARY, rep.vary.clone());
    if let Some(cache_control_value) = rep
        .cache_control
        .as_deref()
        .and_then(|text| HeaderValue::from_str(text).ok())
    {
        builder = builder.header(header::CACHE_CONTROL, cache_control_value);
    }
    Some(Reply::custom(builder, empty_body(), 304, "not_modified"))
}

/// Evaluates If-None-Match against the file's `ETag`.
fn if_none_match_reply(
    if_none_match: &HeaderValue,
    headers: &HeaderMap,
    etag: &str,
    is_get_or_head: bool,
    rep: &Representation,
) -> Option<Reply> {
    let full_etag = not_modified_etag(if_none_match.to_str().ok()?, etag)?;
    let has_range = headers.contains_key(header::RANGE);
    if !is_get_or_head || has_range {
        let header_map = build_etag_header_map(
            (!has_range).then_some(etag),
            Some(rep.vary.clone()),
            None,
            rep.cache_control.as_deref(),
        );
        return Some(Reply::builtin(412, Some(header_map), "precondition_failed"));
    }
    let builder = Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(header::ETAG, &full_etag)
        .header(header::VARY, rep.vary.clone());
    let builder = with_cache_control(builder, rep.cache_control.as_deref());
    Some(Reply::custom(builder, empty_body(), 304, "not_modified"))
}

/// Evaluates If-Modified-Since. A date that does not parse is ignored
/// (RFC 9110 section 13.1.3).
fn if_modified_since_reply(headers: &HeaderMap, rep: &Representation) -> Option<Reply> {
    let if_modified_since = headers
        .get(header::IF_MODIFIED_SINCE)?
        .to_str()
        .ok()
        .and_then(|text| httpdate::parse_http_date(text).ok())?;
    if rep
        .modified
        .is_none_or(|modified| modified > if_modified_since)
    {
        return None;
    }
    let builder = Response::builder()
        .status(StatusCode::NOT_MODIFIED)
        .header(header::VARY, rep.vary.clone());
    let builder = with_last_modified(builder, rep.modified);
    let builder = with_cache_control(builder, rep.cache_control.as_deref());
    Some(Reply::custom(builder, empty_body(), 304, "not_modified"))
}

/// What a `Range` request gets.
#[derive(Debug, PartialEq, Eq)]
enum RangePlan {
    /// A 416 response.
    Unsatisfiable,
    /// One part, with inclusive bounds inside the file.
    Single { start: u64, end: u64 },
    /// A `multipart/byteranges` response.
    Multiple(Vec<crate::util::range::InFileRange>),
}

/// Plans the response to a `Range` header, or `None` to serve the whole
/// file: no header, a header that is not text or not valid syntax, or an
/// If-Range that does not match.
fn plan_range(headers: &HeaderMap, rep: &Representation) -> Option<RangePlan> {
    let range = headers.get(header::RANGE)?.to_str().ok()?;
    if !if_range_matches(headers, rep.modified) {
        return None;
    }
    let file_length = rep.length;
    match parse_range_header(range, file_length.saturating_sub(1)) {
        Ok(ranges) => {
            let Some(ranges) = ranges
                .into_iter()
                .map(|(start, end)| {
                    crate::util::range::InFileRange::clamped(start, end, file_length)
                })
                .collect::<Option<Vec<_>>>()
            else {
                return Some(RangePlan::Unsatisfiable);
            };
            match ranges.as_slice() {
                [range] => Some(RangePlan::Single {
                    start: range.start(),
                    end: range.end(),
                }),
                _ => Some(RangePlan::Multiple(ranges)),
            }
        }
        Err(RangeParseError::Unsatisfiable) => Some(RangePlan::Unsatisfiable),
        // Syntactically invalid: treat as absent, fall through to 200
        Err(RangeParseError::InvalidSyntax) => None,
    }
}

/// Whether a `Range` request may be served as a range under If-Range
/// (RFC 9110 section 13.1.5). If-Range is ignored when If-Match or
/// If-Unmodified-Since is present.
fn if_range_matches(headers: &HeaderMap, modified: Option<SystemTime>) -> bool {
    let Some(if_range) = headers.get(header::IF_RANGE) else {
        return true;
    };
    if headers.contains_key(header::IF_MATCH) || headers.contains_key(header::IF_UNMODIFIED_SINCE) {
        return true;
    }
    let Ok(if_range) = if_range.to_str() else {
        return true;
    };
    // Weak `ETags` are not permitted in If-Range, and Ferron's static file
    // serving only emits weak `ETags`, so an entity tag never matches.
    httpdate::parse_http_date(if_range).map_or_else(
        |_| if_range == "*",
        |if_range_date| modified.is_none_or(|modified| modified == if_range_date),
    )
}

/// Builds the response for a planned range request.
fn range_reply(plan: RangePlan, file: ReusedFile, rep: Representation, is_head: bool) -> Reply {
    let file_length = rep.length;
    match plan {
        RangePlan::Unsatisfiable => {
            let mut header_map = HeaderMap::new();
            if let Ok(content_range) = HeaderValue::from_str(&format!("bytes */{file_length}")) {
                header_map.insert(header::CONTENT_RANGE, content_range);
            }
            header_map.insert(header::VARY, rep.vary);
            Reply::builtin(416, Some(header_map), "range_not_satisfiable")
        }
        RangePlan::Multiple(ranges) => {
            let multipart_boundary = hex::encode(rand::random::<[u8; 12]>());
            let builder = Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(
                    header::CONTENT_TYPE,
                    format!("multipart/byteranges; boundary={multipart_boundary}"),
                );
            let builder = with_last_modified(builder, rep.modified);
            // According to RFC 7233 (HTTP/1.1: Range Requests), weak
            // validators cannot be used in a 206 Partial Content response.
            let builder = with_cache_control(builder, rep.cache_control.as_deref())
                .header(header::VARY, rep.vary);
            let body = if is_head {
                empty_body()
            } else {
                MultipartByterangeBody::new(
                    multipart_boundary,
                    file_length,
                    rep.content_type,
                    ranges,
                    FileStream::new(file, 0, Some(file_length)),
                )
                .boxed_unsync()
            };
            Reply::custom(builder, body, 206, "partial_content")
        }
        RangePlan::Single { start, end } => {
            let content_len = end - start + 1;
            let builder = Response::builder()
                .status(StatusCode::PARTIAL_CONTENT)
                .header(header::CONTENT_LENGTH, content_len)
                .header(
                    header::CONTENT_RANGE,
                    format!("bytes {start}-{end}/{file_length}"),
                );
            let mut builder = with_last_modified(builder, rep.modified);
            if let Some(content_type) = &rep.content_type {
                builder = builder.header(header::CONTENT_TYPE, content_type);
            }
            let builder = with_cache_control(builder, rep.cache_control.as_deref())
                .header(header::VARY, rep.vary);
            let body = if is_head {
                empty_body()
            } else {
                StreamBody::new(FileStream::new(file, start, Some(end + 1)).map_ok(Frame::data))
                    .boxed_unsync()
            };
            Reply::custom(builder, body, 206, "partial_content")
        }
    }
}

/// Which file a full response is sent from.
enum Variant {
    /// The requested file, compressed on the fly with this coding.
    Original(Compression),
    /// A precompressed file next to the requested one.
    Precompressed {
        path: PathBuf,
        length: u64,
        coding: ContentCoding,
    },
    /// A dictionary delta.
    Delta(Box<SelectedDelta>),
}

impl Variant {
    const fn is_precompressed(&self) -> bool {
        match self {
            Self::Original(_) => false,
            Self::Precompressed { .. } | Self::Delta(_) => true,
        }
    }
}

/// Looks for a precompressed variant for the client's acceptable codings,
/// in order. Returns `None` when no candidate file exists; identity among
/// the candidates stops the search with an uncompressed response.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn find_precompressed(
    ctx: &mut HttpFileContext,
    symlink_mode: SymlinkMode,
    candidates: &[Compression],
) -> Option<Variant> {
    for &compression in candidates {
        let Some(coding) = compression.coding() else {
            return Some(Variant::Original(Compression::Identity));
        };
        let ext = coding.precompressed_ext();
        let mut precomp_path = ctx.file_path.clone();
        if let Some(orig_ext) = ctx.file_path.extension() {
            let orig_ext_str = orig_ext.to_string_lossy();
            precomp_path.set_extension(format!("{orig_ext_str}.{ext}"));
        } else {
            precomp_path.set_extension(ext);
        }

        let Ok(file) =
            ReusedFile::open_with_symlink_mode(&precomp_path, &ctx.file_root, symlink_mode).await
        else {
            continue;
        };
        let Ok(meta) = file.metadata() else {
            continue;
        };
        if !meta.is_file() {
            continue;
        }
        let path_text = precomp_path.to_string_lossy().to_string();
        ctx.get_span_attributes().insert(
            "ferron.static.file_path_precompressed",
            TraceAttributeValue::String(path_text.clone()),
        );
        custom_access_log_fields(&mut ctx.http).insert(
            "ferron.static.file_path_precompressed".into(),
            CustomAccessLogField::String(path_text),
        );
        return Some(Variant::Precompressed {
            path: precomp_path,
            length: meta.len(),
            coding,
        });
    }
    None
}

/// Builds the head of a 200 response for `variant`.
fn full_response_builder(
    ctx: &HttpFileContext,
    request: &HttpRequest,
    rep: &Representation,
    variant: &Variant,
) -> Builder {
    let builder = Response::builder()
        .status(StatusCode::OK)
        .header(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));
    let mut builder = with_last_modified(builder, rep.modified);

    if let Some(etag) = &rep.etag {
        let full_etag = match variant {
            // Distinct per coding and dictionary, so a client holding another
            // representation does not get a 304 for this body.
            Variant::Delta(delta) => construct_etag(&delta_etag_opaque(etag, delta), None, true),
            Variant::Original(compression) => {
                let etag_suffix = compression.etag_suffix().unwrap_or("");
                format!("W/\"{etag}{etag_suffix}\"")
            }
            Variant::Precompressed { coding, .. } => {
                let coding = coding.token();
                format!("W/\"{etag}-precompress-{coding}\"")
            }
        };
        builder = builder.header(header::ETAG, full_etag);
    }

    builder = builder.header(header::VARY, rep.vary.clone());
    if let Some(content_type) = &rep.content_type {
        builder = builder.header(header::CONTENT_TYPE, content_type);
    }
    builder = with_cache_control(builder, rep.cache_control.as_deref());

    if rep.compression.is_some_and(|options| options.dictionaries) && ctx.http.encrypted {
        let request_path = ctx
            .http
            .original_uri
            .as_ref()
            .unwrap_or_else(|| request.uri())
            .path();
        if let Some(pattern) = MatchPattern::for_request_path(request_path) {
            builder = builder.header(USE_AS_DICTIONARY, pattern.use_as_dictionary_value());
        }
    }

    match variant {
        Variant::Delta(delta) => builder.header(header::CONTENT_LENGTH, delta.len).header(
            header::CONTENT_ENCODING,
            HeaderValue::from_static(delta.coding.token()),
        ),
        Variant::Original(compression) => match compression.header_value() {
            // Compressed on the fly: the length is not known in advance.
            Some(coding) => {
                builder.header(header::CONTENT_ENCODING, HeaderValue::from_static(coding))
            }
            None => builder.header(header::CONTENT_LENGTH, rep.length),
        },
        Variant::Precompressed { length, coding, .. } => {
            builder.header(header::CONTENT_LENGTH, *length).header(
                header::CONTENT_ENCODING,
                HeaderValue::from_static(coding.token()),
            )
        }
    }
}

/// Opens the body for `variant` and builds the 200 response. An
/// uncompressed original file is also offered to the connection for
/// zero-copy sending.
///
/// # Errors
///
/// Returns an error when the precompressed file cannot be opened again.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
async fn full_body_reply(
    ctx: &HttpFileContext,
    builder: Builder,
    mut file: ReusedFile,
    variant: Variant,
    original_length: u64,
) -> Result<Reply, PipelineError> {
    let (body, send_fd): (ResponseBody, Option<ZerocopyFd>) = match variant {
        Variant::Original(compression) => match compression {
            Compression::Brotli => (compress_streaming_brotli(file, Some(original_length)), None),
            Compression::Zstd => (compress_streaming_zstd(file, Some(original_length)), None),
            Compression::Deflate => (
                compress_streaming_deflate(file, Some(original_length)),
                None,
            ),
            Compression::Gzip => (compress_streaming_gzip(file, Some(original_length)), None),
            Compression::Identity => {
                let send_fd = zerocopy_fd(&file);
                (file_body(file, original_length), send_fd)
            }
        },
        Variant::Delta(delta) => {
            // The handle served the preconditions only; nothing read from it
            // moved its cursor.
            file.dont_rewind();
            (file_body(delta.file, delta.len), None)
        }
        Variant::Precompressed { path, length, .. } => {
            // The handle served the preconditions only; nothing read from it
            // moved its cursor.
            file.dont_rewind();
            let precompressed =
                ReusedFile::open_with_symlink_mode(&path, &ctx.file_root, file.symlink_mode())
                    .await
                    .map_err(|e| PipelineError::custom(format!("failed to open file: {e}")))?;
            (file_body(precompressed, length), None)
        }
    };

    let Ok(mut response) = builder.body(body) else {
        return Ok(Reply::build_failure());
    };
    // zincio-http's zerocopy bypasses the body entirely, using sendfile_exact.
    install_zerocopy(&mut response, send_fd);
    Ok(Reply {
        response: HttpResponse::Custom(response),
        status: 200,
        outcome: "full",
    })
}

/// A streaming body over the first `length` bytes of `file`.
fn file_body(file: ReusedFile, length: u64) -> ResponseBody {
    StreamBody::new(FileStream::new(file, 0, Some(length)).map_ok(Frame::data)).boxed_unsync()
}

/// The opaque tag of a dictionary delta's entity tag: the asset's tag plus
/// the coding and the dictionary hash, so each dictionary gets its own
/// validator.
fn delta_etag_opaque(etag: &str, delta: &SelectedDelta) -> String {
    format!("{etag}-precompress-{}-{}", delta.coding.token(), delta.hash)
}

/// The `Vary` value for a static file response.
///
/// `available_dictionary` adds `Available-Dictionary` (RFC 9842 section
/// 6.2), and `Sec-Fetch-Mode` and `Sec-Fetch-Site`, since the section 9.3.3
/// check also decides on them. `Origin` is not added: without the
/// response's `Access-Control-Allow-Origin`, the check refuses every
/// cross-origin `cors` request whatever its `Origin`.
const fn vary_value(etag: bool, accept_encoding: bool, available_dictionary: bool) -> &'static str {
    match (etag, accept_encoding, available_dictionary) {
        (true, true, true) => {
            "Accept-Encoding, Available-Dictionary, If-Match, If-Modified-Since, If-None-Match, If-Range, If-Unmodified-Since, Range, Sec-Fetch-Mode, Sec-Fetch-Site"
        }
        (true, true, false) => {
            "Accept-Encoding, If-Match, If-Modified-Since, If-None-Match, If-Range, If-Unmodified-Since, Range"
        }
        (true, false, _) => {
            "If-Match, If-Modified-Since, If-None-Match, If-Range, If-Unmodified-Since, Range"
        }
        (false, true, true) => {
            "Accept-Encoding, Available-Dictionary, If-Modified-Since, If-Range, If-Unmodified-Since, Range, Sec-Fetch-Mode, Sec-Fetch-Site"
        }
        (false, true, false) => {
            "Accept-Encoding, If-Modified-Since, If-Range, If-Unmodified-Since, Range"
        }
        (false, false, _) => "If-Modified-Since, If-Range, If-Unmodified-Since, Range",
    }
}

/// Records a dictionary field in the span and the access log.
fn log_dictionary_field(ctx: &mut HttpFileContext, name: &'static str, value: String) {
    ctx.get_span_attributes()
        .insert(name, TraceAttributeValue::String(value.clone()));
    custom_access_log_fields(&mut ctx.http)
        .insert(name.into(), CustomAccessLogField::String(value));
}

/// Records why a request that offered a dictionary got no delta.
fn log_dictionary_skip(ctx: &mut HttpFileContext, reason: SkipReason) {
    log_dictionary_field(
        ctx,
        "ferron.static.dictionary_skip",
        reason.as_str().to_owned(),
    );
}

#[cfg(test)]
mod tests {
    use super::{
        RangePlan, Representation, if_range_matches, plan_range, user_agent_breaks_compression,
        vary_value,
    };
    use crate::util::range::InFileRange;
    use http::HeaderMap;
    use http::header::{self, HeaderValue};
    use std::time::{Duration, SystemTime};

    // Requirement: every planned range lies inside the file, whether the
    // response has one part or several.
    #[test]
    fn planned_ranges_end_inside_the_file() {
        let rep = Representation {
            content_type: None,
            cache_control: None,
            etag: None,
            vary: HeaderValue::from_static(""),
            modified: None,
            length: 10,
            compression: None,
        };
        for (range, expected) in [
            ("bytes=5-100", RangePlan::Single { start: 5, end: 9 }),
            ("bytes=2-4", RangePlan::Single { start: 2, end: 4 }),
            (
                "bytes=0-1,5-100",
                RangePlan::Multiple(
                    [(0, 1), (5, 9)]
                        .into_iter()
                        .map(|(start, end)| InFileRange::clamped(start, end, 10).unwrap())
                        .collect(),
                ),
            ),
            ("bytes=10-20", RangePlan::Unsatisfiable),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert(header::RANGE, HeaderValue::from_static(range));
            assert_eq!(plan_range(&headers, &rep), Some(expected), "{range}");
        }
    }

    // Requirement: Netscape 4.06 to 4.08 get no compression at all, other
    // Netscape 4 versions and w3m get none for HTML only, and MSIE (which
    // also sends `Mozilla/4.`) is not affected.
    #[test]
    fn user_agents_that_mishandle_compression_are_skipped() {
        for (user_agent, html, other) in [
            ("Mozilla/4.06 [en] (Win98; I)", true, true),
            ("Mozilla/4.08 [en] (WinNT; U)", true, true),
            ("Mozilla/4.05 [en] (Win98; I)", true, false),
            (
                "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)",
                false,
                false,
            ),
            ("w3m/0.5.3", true, false),
            ("Mozilla/5.0 (X11; Linux x86_64)", false, false),
            ("", false, false),
        ] {
            assert_eq!(
                user_agent_breaks_compression(user_agent, true),
                html,
                "{user_agent} html"
            );
            assert_eq!(
                user_agent_breaks_compression(user_agent, false),
                other,
                "{user_agent} other"
            );
        }
    }

    // Requirement (RFC 9110 section 13.1.5): a date If-Range matches only
    // the exact modification time, `*` matches, an entity tag never
    // matches (only weak tags are emitted), and If-Range is ignored next to
    // If-Match or If-Unmodified-Since.
    #[test]
    fn if_range_matches_dates_exactly_and_never_entity_tags() {
        let modified = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        let date = httpdate::fmt_http_date(modified);
        let later = httpdate::fmt_http_date(modified + Duration::from_secs(1));
        let check = |if_range: &str, extra: Option<header::HeaderName>| {
            let mut headers = HeaderMap::new();
            headers.insert(header::IF_RANGE, HeaderValue::from_str(if_range).unwrap());
            if let Some(name) = extra {
                headers.insert(name, HeaderValue::from_static("x"));
            }
            if_range_matches(&headers, Some(modified))
        };
        assert!(if_range_matches(&HeaderMap::new(), Some(modified)));
        assert!(check(&date, None));
        assert!(!check(&later, None));
        assert!(check("*", None));
        assert!(!check("\"abc\"", None));
        assert!(check(&later, Some(header::IF_MATCH)));
        assert!(check(&later, Some(header::IF_UNMODIFIED_SINCE)));
    }

    #[test]
    fn available_dictionary_is_in_vary_only_with_accept_encoding() {
        for etag in [false, true] {
            for accept_encoding in [false, true] {
                for available_dictionary in [false, true] {
                    let vary = vary_value(etag, accept_encoding, available_dictionary);
                    let names: Vec<&str> = vary.split(", ").collect();
                    let case = format!("{etag} {accept_encoding} {available_dictionary}: {vary}");
                    assert_eq!(
                        names.contains(&"Accept-Encoding"),
                        accept_encoding,
                        "{case}"
                    );
                    let dictionaries = accept_encoding && available_dictionary;
                    for name in ["Available-Dictionary", "Sec-Fetch-Mode", "Sec-Fetch-Site"] {
                        assert_eq!(names.contains(&name), dictionaries, "{case} {name}");
                    }
                    assert!(!names.contains(&"Origin"), "{case}");
                    assert_eq!(names.contains(&"If-None-Match"), etag, "{case}");
                    assert_eq!(names.contains(&"If-Match"), etag, "{case}");
                    for always in [
                        "If-Modified-Since",
                        "If-Range",
                        "If-Unmodified-Since",
                        "Range",
                    ] {
                        assert!(names.contains(&always), "{case}");
                    }
                    let expected_len = 4
                        + 2 * usize::from(etag)
                        + usize::from(accept_encoding)
                        + 3 * usize::from(accept_encoding && available_dictionary);
                    assert_eq!(names.len(), expected_len, "{case}");
                }
            }
        }
    }
}
