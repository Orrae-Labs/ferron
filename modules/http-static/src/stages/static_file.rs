//! Static file serving stage with streaming I/O and optional zerocopy.

use std::io;

use async_trait::async_trait;
use bytes::Bytes;
use ferron_core::pipeline::{PipelineError, Stage};
use ferron_core::registry::StageConstraint;
use ferron_http::access_log::{custom_access_log_fields, CustomAccessLogField};
use ferron_http::file_descriptor::ReusedFile;
use ferron_http::span::HttpContextSpanExt;
use ferron_http::trace_context::current_event_trace_context;
use ferron_http::util::parse_q_value_header_grouped::parse_q_value_header_grouped;
use ferron_http::{HttpFileContext, HttpRequest, HttpResponse};
use ferron_observability::{
    Event, MetricAttributeValue, MetricEvent, MetricType, MetricValue, TraceAttributeValue,
};
use futures_util::TryStreamExt;
use http::header::{self, HeaderValue};
use http::{HeaderMap, Method, Response, StatusCode};
use http_body::Frame;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty, StreamBody};

use crate::util::compression::{
    compress_streaming_brotli, compress_streaming_deflate, compress_streaming_gzip,
    compress_streaming_zstd, Compression, COMP_SUFFIXES, NON_COMPRESSIBLE_FILE_EXTENSIONS,
    PREFERRED_CONTENT_ENCODING,
};
mod dictionary;

use ferron_compression_dictionary::{MatchPattern, USE_AS_DICTIONARY};

use self::dictionary::{delta_request, open_delta, SelectedDelta, SkipReason};
use crate::util::etag::{
    build_etag_header_map, build_last_modified_header_map, construct_etag, if_none_match_lists,
    matches_if_none_match, split_etag_request,
};
use crate::util::file_stream::FileStream;
use crate::util::mime::get_content_type;
use crate::util::multipart_byterange::MultipartByterangeBody;
use crate::util::range::{parse_range_header, RangeParseError};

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
                MetricAttributeValue::I64(status_code as i64),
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

/// Helper: set a builtin error response, emit metrics, and set span attribute.
#[inline]
fn respond_with_builtin(
    ctx: &mut HttpFileContext,
    request: HttpRequest,
    status_code: u16,
    headers: Option<HeaderMap>,
    outcome: &'static str,
) -> Result<bool, PipelineError> {
    respond_with_httpresponse(
        ctx,
        request,
        HttpResponse::BuiltinError(status_code, headers),
        status_code,
        outcome,
    )
}

/// Helper: set a pre-constructed HttpResponse (Custom or Builtin), emit metrics, and set span attribute.
#[inline]
fn respond_with_httpresponse(
    ctx: &mut HttpFileContext,
    request: HttpRequest,
    res: HttpResponse,
    status_code: u16,
    outcome: &'static str,
) -> Result<bool, PipelineError> {
    ctx.http.req = Some(request);
    ctx.http.res = Some(res);
    emit_static_response_metric(ctx, status_code, outcome);
    ctx.get_span_attributes().insert(
        "http.response.status_code",
        TraceAttributeValue::I64(status_code as i64),
    );
    Ok(false)
}

/// Answer a request whose static file response could not be built.
#[inline]
fn respond_with_build_failure(
    ctx: &mut HttpFileContext,
    request: HttpRequest,
) -> Result<bool, PipelineError> {
    respond_with_httpresponse(
        ctx,
        request,
        HttpResponse::BuiltinError(500, None),
        500,
        "internal_error",
    )
}

#[async_trait(?Send)]
impl Stage<HttpFileContext> for StaticFileStage {
    #[inline]
    fn name(&self) -> &str {
        "static_file"
    }

    #[inline]
    fn constraints(&self) -> Vec<StageConstraint> {
        vec![StageConstraint::After("directory_listing".to_string())]
    }

    #[inline]
    async fn run(&self, ctx: &mut HttpFileContext) -> Result<bool, PipelineError> {
        // Skip if root is not configured
        if ctx.http.configuration.get_value("root", false).is_none() {
            return Ok(true);
        }

        let Some(request) = ctx.http.req.take() else {
            return Ok(true);
        };

        let Some(mut file) = ctx.file.take() else {
            ctx.http.req = Some(request);
            return Ok(true);
        };
        let metadata = file
            .metadata()
            .map_err(|e| PipelineError::custom(format!("failed to get file metadata: {e}")))?;

        // How can static file serving serve FIFOs or sockets?
        if ctx.path_info.is_some() || !metadata.is_file() {
            ctx.http.req = Some(request);
            ctx.file = Some(file);
            return Ok(true);
        }

        let file_path_str = ctx.file_path.to_string_lossy().to_string();
        ctx.get_span_attributes().insert(
            "ferron.static.file_path",
            TraceAttributeValue::String(file_path_str.clone()),
        );
        custom_access_log_fields(&mut ctx.http).insert(
            "ferron.static.file_path".into(),
            CustomAccessLogField::String(file_path_str),
        );

        let method = request.method().clone();

        if method == Method::OPTIONS {
            let res = Response::builder()
                .status(StatusCode::NO_CONTENT)
                .header(header::ALLOW, "GET, HEAD, POST, OPTIONS")
                .body(Empty::new().map_err(|_| unreachable!()).boxed_unsync())
                .expect("failed to build OPTIONS response");
            ctx.http.req = Some(request);
            ctx.http.res = Some(HttpResponse::Custom(res));
            emit_static_response_metric(ctx, 204, "options");
            ctx.get_span_attributes()
                .insert("http.response.status_code", TraceAttributeValue::I64(204));
            return Ok(false);
        }

        if method != Method::GET && method != Method::HEAD && method != Method::POST {
            let mut allow_headers = http::HeaderMap::new();
            allow_headers.insert(
                header::ALLOW,
                HeaderValue::from_static("GET, HEAD, POST, OPTIONS"),
            );
            return respond_with_builtin(
                ctx,
                request,
                405,
                Some(allow_headers),
                "method_not_allowed",
            );
        }

        let config = &ctx.http.configuration;

        let compressed = config
            .get_value("compressed", false)
            .and_then(|v| v.as_boolean())
            .unwrap_or(true);
        let precompressed = config.get_flag("precompressed", false);
        let dictionaries = config.get_flag("precompressed_dictionaries", false);
        let etag_enabled = config
            .get_value("etag", false)
            .and_then(|v| v.as_boolean())
            .unwrap_or(true);
        let cache_control = config
            .get_value("file_cache_control", false)
            .and_then(|v| v.as_str().map(|s| s.to_string()));

        let content_type = get_content_type(&ctx.file_path, config);

        let compression_possible = compressed && {
            let file_len = metadata.len();
            let ext = ctx
                .file_path
                .extension()
                .map(|e| e.to_string_lossy().to_string())
                .unwrap_or_default();
            file_len > 256 && !NON_COMPRESSIBLE_FILE_EXTENSIONS.contains(ext.as_str())
        };

        let etag_value: Option<String> = etag_enabled.then(|| ctx.etag.clone());
        let vary_header = HeaderValue::from_static(vary_value(
            etag_enabled,
            compression_possible,
            dictionaries && compression_possible,
        ));

        let mdate = metadata.modified().ok();

        let mut used_compression = Compression::Identity;
        let mut precompressed_exts: Vec<&str> = Vec::new();
        let mut compression_allowed = false;

        if compression_possible {
            let user_agent = request
                .headers()
                .get(header::USER_AGENT)
                .and_then(|h| h.to_str().ok())
                .unwrap_or("");
            let (broken_html, broken_compression) =
                if let Some(rest) = user_agent.strip_prefix("Mozilla/4.") {
                    if user_agent.contains(" MSIE ") {
                        (false, false)
                    } else {
                        (
                            true,
                            matches!(rest.chars().nth(0), Some('0'))
                                && matches!(rest.chars().nth(1), Some('6') | Some('7') | Some('8')),
                        )
                    }
                } else {
                    (false, false)
                };

            let is_text_html = content_type.as_deref() == Some("text/html");
            let skip_compression = (is_text_html
                && (broken_html || user_agent.starts_with("w3m/")))
                || broken_compression;

            compression_allowed = !skip_compression;
            if !skip_compression {
                if let Some(accept_enc) = request
                    .headers()
                    .get(header::ACCEPT_ENCODING)
                    .and_then(|h| h.to_str().ok())
                {
                    // Had to use Box<dyn Iterator>, since impl Iterator wouldn't be allowed
                    // in value bindings...
                    let encs: Box<dyn Iterator<Item = std::collections::BTreeSet<String>>> =
                        if accept_enc == "*" {
                            Box::new(std::iter::once(std::collections::BTreeSet::from_iter(
                                PREFERRED_CONTENT_ENCODING.iter().map(|s| (*s).to_owned()),
                            )))
                        } else {
                            Box::new(parse_q_value_header_grouped(accept_enc).into_iter())
                        };
                    for enc in encs {
                        let mut compression_found = false;
                        for penc in PREFERRED_CONTENT_ENCODING {
                            if enc.contains(*penc) {
                                let compression = Compression::from_header_value(penc);
                                if let Some(compression) = compression {
                                    if !compression_found {
                                        used_compression = compression;
                                        compression_found = true;
                                    }
                                    if precompressed {
                                        precompressed_exts
                                            .push(compression.precompressed_ext().unwrap_or(""));
                                    } else {
                                        break;
                                    }
                                }
                            }
                        }
                        if !precompressed && compression_found {
                            break;
                        }
                    }
                }
            }
        }

        let mut delta: Option<SelectedDelta> = None;

        // Chosen before the preconditions, which are evaluated against the
        // selected representation (RFC 9110 section 13.1). A range request is
        // served from the file itself, so it never selects a delta.
        if dictionaries && compression_allowed && !request.headers().contains_key(header::RANGE) {
            if let Some(offer) = delta_request(request.headers(), ctx.http.encrypted) {
                let selected = match offer {
                    Ok(offer) => {
                        log_dictionary_field(
                            ctx,
                            "ferron.static.dictionary_hash",
                            offer.hash.to_string(),
                        );
                        open_delta(
                            &ctx.file_path,
                            &ctx.file_root,
                            file.symlink_mode(),
                            mdate,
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
                        delta = Some(selected);
                    }
                    Err(reason) => log_dictionary_skip(ctx, reason),
                }
            }
        }

        // If-Match -> If-Unmodified-Since -> If-None-Match -> If-Modified-Since
        // (RFC 7232 compliant order)

        let mut had_if_match = false;

        // Ferron only emits weak ETags, so strong If-Match won't match...
        if let Some(etag) = &etag_value {
            if let Some(if_match_value) = request.headers().get(header::IF_MATCH) {
                had_if_match = true;
                match if_match_value.to_str() {
                    Ok(if_match) => {
                        // "*" means any version is acceptable (RFC 7232 section 3.1)
                        // Check wildcard first, then method, then specific ETag
                        if !split_etag_request(if_match)
                            .into_iter()
                            .any(|tag| tag == "*")
                        {
                            if !matches!(request.method(), &Method::GET | &Method::HEAD) {
                                // Precondition failed when method is not GET or HEAD
                                let header_map = build_etag_header_map(
                                    (!request.headers().contains_key(header::RANGE))
                                        .then_some(etag),
                                    Some(vary_header),
                                    None,
                                    cache_control.as_deref(),
                                );
                                return respond_with_builtin(
                                    ctx,
                                    request,
                                    412,
                                    Some(header_map),
                                    "precondition_failed",
                                );
                            }

                            // Ferron only emits weak ETags, and strong comparison won't match
                            // for specific ETags
                            let header_map = build_etag_header_map(
                                (!request.headers().contains_key(header::RANGE)).then_some(etag),
                                Some(vary_header),
                                None,
                                cache_control.as_deref(),
                            );
                            return respond_with_builtin(
                                ctx,
                                request,
                                412,
                                Some(header_map),
                                "precondition_failed",
                            );
                        }
                    }
                    Err(_) => {
                        let header_map = build_etag_header_map(
                            (!request.headers().contains_key(header::RANGE)).then_some(etag),
                            Some(vary_header),
                            None,
                            cache_control.as_deref(),
                        );
                        return respond_with_builtin(
                            ctx,
                            request,
                            400,
                            Some(header_map),
                            "bad_request",
                        );
                    }
                }
            }
        }

        if !had_if_match {
            if let Some(if_unmodified_since) = request.headers().get(header::IF_UNMODIFIED_SINCE) {
                match if_unmodified_since
                    .to_str()
                    .ok()
                    .and_then(|ius| httpdate::parse_http_date(ius).ok())
                {
                    Some(if_unmodified_since)
                        if mdate
                            .as_ref()
                            .is_some_and(|mdate| mdate > &if_unmodified_since) =>
                    {
                        let header_map = build_last_modified_header_map(
                            mdate.as_ref(),
                            Some(vary_header),
                            None,
                            cache_control.as_deref(),
                        );
                        return respond_with_builtin(
                            ctx,
                            request,
                            412,
                            Some(header_map),
                            "precondition_failed",
                        );
                    }
                    // RFC 9110 13.1.4: ignore
                    _ => {}
                }
            }
        }

        let mut had_if_none_match = false;
        // With a delta selected, the condition is evaluated against the
        // delta's own ETag only: the plain file's ETag or another coding's
        // names a different representation.
        if let (Some(etag), Some(delta)) = (&etag_value, &delta) {
            if request.headers().contains_key(header::IF_NONE_MATCH) {
                had_if_none_match = true;
                let opaque = delta_etag_opaque(etag, delta);
                if if_none_match_lists(request.headers().get_all(header::IF_NONE_MATCH), &opaque) {
                    if !matches!(request.method(), &Method::GET | &Method::HEAD) {
                        let header_map = build_etag_header_map(
                            Some(etag),
                            Some(vary_header),
                            None,
                            cache_control.as_deref(),
                        );
                        return respond_with_builtin(
                            ctx,
                            request,
                            412,
                            Some(header_map),
                            "precondition_failed",
                        );
                    }
                    let mut builder = Response::builder()
                        .status(StatusCode::NOT_MODIFIED)
                        .header(header::ETAG, construct_etag(&opaque, None, true))
                        .header(header::VARY, vary_header);
                    if let Some(cc) = cache_control.as_deref() {
                        builder = builder.header(
                            header::CACHE_CONTROL,
                            HeaderValue::from_str(cc)
                                .unwrap_or_else(|_| HeaderValue::from_static("")),
                        );
                    }
                    let Ok(response) =
                        builder.body(Empty::new().map_err(|never| match never {}).boxed_unsync())
                    else {
                        return respond_with_build_failure(ctx, request);
                    };
                    ctx.http.req = Some(request);
                    ctx.http.res = Some(HttpResponse::Custom(response));
                    emit_static_response_metric(ctx, 304, "not_modified");
                    ctx.get_span_attributes()
                        .insert("http.response.status_code", TraceAttributeValue::I64(304));
                    return Ok(false);
                }
            }
        } else if let Some(etag) = &etag_value {
            if let Some(if_none_match) = request.headers().get(header::IF_NONE_MATCH) {
                had_if_none_match = true;
                if let Ok(val) = if_none_match.to_str() {
                    if let Some(suffix_opt) = matches_if_none_match(val, etag) {
                        if !matches!(request.method(), &Method::GET | &Method::HEAD)
                            || request.headers().contains_key(header::RANGE)
                        {
                            let header_map = build_etag_header_map(
                                (!request.headers().contains_key(header::RANGE)).then_some(etag),
                                Some(vary_header),
                                None,
                                cache_control.as_deref(),
                            );
                            return respond_with_builtin(
                                ctx,
                                request,
                                412,
                                Some(header_map),
                                "precondition_failed",
                            );
                        }
                        let suffix = suffix_opt
                            .and_then(|s| COMP_SUFFIXES.contains(&s.as_str()).then_some(s));
                        let full_etag = construct_etag(etag, suffix.as_deref(), true);
                        let mut builder = Response::builder()
                            .status(StatusCode::NOT_MODIFIED)
                            .header(header::ETAG, &full_etag)
                            .header(header::VARY, vary_header);
                        if let Some(cc) = cache_control.as_deref() {
                            builder = builder.header(
                                header::CACHE_CONTROL,
                                HeaderValue::from_str(cc)
                                    .unwrap_or_else(|_| HeaderValue::from_static("")),
                            );
                        }
                        let Ok(response) =
                            builder.body(Empty::new().map_err(|_| unreachable!()).boxed_unsync())
                        else {
                            return respond_with_build_failure(ctx, request);
                        };
                        ctx.http.req = Some(request);
                        ctx.http.res = Some(HttpResponse::Custom(response));
                        emit_static_response_metric(ctx, 304, "not_modified");
                        ctx.get_span_attributes()
                            .insert("http.response.status_code", TraceAttributeValue::I64(304));
                        return Ok(false);
                    }
                }
            }
        }

        if !had_if_none_match {
            if let Some(if_modified_since) = request.headers().get(header::IF_MODIFIED_SINCE) {
                match if_modified_since
                    .to_str()
                    .ok()
                    .and_then(|ims| httpdate::parse_http_date(ims).ok())
                {
                    Some(if_modified_since)
                        if metadata
                            .modified()
                            .is_ok_and(|mdate| mdate <= if_modified_since) =>
                    {
                        let mut builder = Response::builder()
                            .status(StatusCode::NOT_MODIFIED)
                            .header(header::VARY, vary_header);
                        if let Some(mdate) = &mdate {
                            builder = builder
                                .header(header::LAST_MODIFIED, httpdate::fmt_http_date(*mdate));
                        }
                        if let Some(cc) = cache_control.as_deref() {
                            builder = builder.header(
                                header::CACHE_CONTROL,
                                HeaderValue::from_str(cc)
                                    .unwrap_or_else(|_| HeaderValue::from_static("")),
                            );
                        }
                        let Ok(response) =
                            builder.body(Empty::new().map_err(|_| unreachable!()).boxed_unsync())
                        else {
                            return respond_with_build_failure(ctx, request);
                        };
                        ctx.http.req = Some(request);
                        ctx.http.res = Some(HttpResponse::Custom(response));
                        emit_static_response_metric(ctx, 304, "not_modified");
                        ctx.get_span_attributes()
                            .insert("http.response.status_code", TraceAttributeValue::I64(304));
                        return Ok(false);
                    }
                    // RFC 9110 13.1.3: ignore
                    _ => {}
                }
            }
        }

        let mut file_path = ctx.file_path.clone();
        let mut file_length = metadata.len();

        // Handle If-Range (RFC 7233 section 3.2)
        // If-Range is ignored when If-Match or If-Unmodified-Since is present
        let if_range_matches = if request.headers().contains_key(header::RANGE) {
            if let Some(if_range) = request.headers().get(header::IF_RANGE) {
                if request.headers().contains_key(header::IF_MATCH)
                    || request.headers().contains_key(header::IF_UNMODIFIED_SINCE)
                {
                    true
                } else if let Ok(if_range_str) = if_range.to_str() {
                    let is_valid =
                        if let Ok(if_range_date) = httpdate::parse_http_date(if_range_str) {
                            mdate.as_ref().is_none_or(|mdate| *mdate == if_range_date)
                        } else if if_range_str == "*" {
                            true
                        } else {
                            // From https://http.dev/if-range:
                            // "weak ETags prefixed with W/ are not permitted in If-Range."
                            //
                            // Since Ferron's static file serving only emits weak ETags,
                            // just reject the requests
                            false
                        };
                    is_valid
                } else {
                    true
                }
            } else {
                true
            }
        } else {
            true
        };

        if let Some(range_val) = request.headers().get(header::RANGE) {
            if let Ok(range_str) = range_val.to_str() {
                if if_range_matches {
                    match parse_range_header(range_str, file_length.saturating_sub(1)) {
                        Ok(ranges) => {
                            if file_length == 0
                                || ranges
                                    .iter()
                                    .any(|(start, end)| *start >= file_length || *start > *end)
                            {
                                let vary = vary_header;
                                let mut header_map = HeaderMap::new();
                                header_map.insert(
                                    header::CONTENT_RANGE,
                                    HeaderValue::from_str(&format!("bytes */{file_length}"))
                                        .expect("invalid content range header"),
                                );
                                header_map.insert(header::VARY, vary);
                                return respond_with_builtin(
                                    ctx,
                                    request,
                                    416,
                                    Some(header_map),
                                    "range_not_satisfiable",
                                );
                            }

                            if ranges.len() > 1 {
                                let multipart_boundary = hex::encode(rand::random::<[u8; 12]>());
                                let vary = vary_header;

                                let mut builder = Response::builder()
                                    .status(StatusCode::PARTIAL_CONTENT)
                                    .header(
                                        header::CONTENT_TYPE,
                                        format!(
                                            "multipart/byteranges; boundary={multipart_boundary}"
                                        ),
                                    );

                                if let Some(ref mdate) = mdate {
                                    builder = builder.header(
                                        header::LAST_MODIFIED,
                                        httpdate::fmt_http_date(*mdate),
                                    );
                                }

                                // According to RFC 7233 (HTTP/1.1: Range Requests), weak
                                // validators cannot be used in a 206 Partial Content response.

                                if let Some(cc) = cache_control.as_deref() {
                                    builder = builder.header(
                                        header::CACHE_CONTROL,
                                        HeaderValue::from_str(cc)
                                            .unwrap_or_else(|_| HeaderValue::from_static("")),
                                    );
                                }
                                builder = builder.header(header::VARY, vary);

                                if method == Method::HEAD {
                                    let Ok(response) = builder.body(
                                        Empty::new().map_err(|_| unreachable!()).boxed_unsync(),
                                    ) else {
                                        return respond_with_build_failure(ctx, request);
                                    };
                                    return respond_with_httpresponse(
                                        ctx,
                                        request,
                                        HttpResponse::Custom(response),
                                        206,
                                        "partial_content",
                                    );
                                } else {
                                    let body = MultipartByterangeBody::new(
                                        multipart_boundary,
                                        file_length,
                                        content_type,
                                        ranges,
                                        FileStream::new(file, 0, Some(file_length)),
                                    )
                                    .boxed_unsync();
                                    let Ok(response) = builder.body(body) else {
                                        return respond_with_build_failure(ctx, request);
                                    };
                                    return respond_with_httpresponse(
                                        ctx,
                                        request,
                                        HttpResponse::Custom(response),
                                        206,
                                        "partial_content",
                                    );
                                }
                            } else if let Some((start, end)) = ranges.first().map(|(s, e)| (*s, *e))
                            {
                                let end = end.min(file_length - 1);
                                let content_len = end - start + 1;
                                let vary = vary_header;

                                let mut builder = Response::builder()
                                    .status(StatusCode::PARTIAL_CONTENT)
                                    .header(header::CONTENT_LENGTH, content_len)
                                    .header(
                                        header::CONTENT_RANGE,
                                        format!("bytes {start}-{end}/{file_length}"),
                                    );

                                if let Some(ref mdate) = mdate {
                                    builder = builder.header(
                                        header::LAST_MODIFIED,
                                        httpdate::fmt_http_date(*mdate),
                                    );
                                }
                                if let Some(ref ct) = content_type {
                                    builder = builder.header(header::CONTENT_TYPE, ct);
                                }
                                if let Some(cc) = cache_control.as_deref() {
                                    builder = builder.header(
                                        header::CACHE_CONTROL,
                                        HeaderValue::from_str(cc)
                                            .unwrap_or_else(|_| HeaderValue::from_static("")),
                                    );
                                }
                                builder = builder.header(header::VARY, vary);

                                if method == Method::HEAD {
                                    let Ok(response) = builder.body(
                                        Empty::new().map_err(|_| unreachable!()).boxed_unsync(),
                                    ) else {
                                        return respond_with_build_failure(ctx, request);
                                    };
                                    return respond_with_httpresponse(
                                        ctx,
                                        request,
                                        HttpResponse::Custom(response),
                                        206,
                                        "partial_content",
                                    );
                                } else {
                                    let body = StreamBody::new(
                                        FileStream::new(file, start, Some(end + 1))
                                            .map_ok(Frame::data),
                                    )
                                    .boxed_unsync();
                                    let Ok(response) = builder.body(body) else {
                                        return respond_with_build_failure(ctx, request);
                                    };
                                    return respond_with_httpresponse(
                                        ctx,
                                        request,
                                        HttpResponse::Custom(response),
                                        206,
                                        "partial_content",
                                    );
                                }
                            } else {
                                let vary = vary_header;
                                let mut header_map = HeaderMap::new();
                                header_map.insert(
                                    header::CONTENT_RANGE,
                                    HeaderValue::from_str(&format!("bytes */{file_length}"))
                                        .expect("invalid content range header"),
                                );
                                header_map.insert(header::VARY, vary);
                                return respond_with_builtin(
                                    ctx,
                                    request,
                                    416,
                                    Some(header_map),
                                    "range_not_satisfiable",
                                );
                            }
                        }
                        Err(RangeParseError::Unsatisfiable) => {
                            let vary = vary_header;
                            let mut header_map = HeaderMap::new();
                            header_map.insert(
                                header::CONTENT_RANGE,
                                HeaderValue::from_str(&format!("bytes */{file_length}"))
                                    .expect("invalid content range header"),
                            );
                            header_map.insert(header::VARY, vary);
                            ctx.http.req = Some(request);
                            ctx.http.res = Some(HttpResponse::BuiltinError(416, Some(header_map)));
                            emit_static_response_metric(ctx, 416, "range_not_satisfiable");
                            ctx.get_span_attributes()
                                .insert("http.response.status_code", TraceAttributeValue::I64(416));
                            return Ok(false);
                        }
                        Err(RangeParseError::InvalidSyntax) => {
                            // Syntactically invalid: treat as absent, fall through to 200
                        }
                    }
                }
            }
        }

        let mut is_precompressed_file = false;
        if let Some(selected) = &delta {
            file_path.clone_from(&selected.path);
            file_length = selected.len;
            is_precompressed_file = true;
        }

        if precompressed && delta.is_none() {
            for ext in precompressed_exts {
                if !ext.is_empty() {
                    let mut precomp_path = ctx.file_path.clone();
                    if let Some(orig_ext) = ctx.file_path.extension() {
                        let orig_ext_str = orig_ext.to_string_lossy();
                        let new_ext = format!("{}.{}", orig_ext_str, ext);
                        precomp_path.set_extension(new_ext);
                    } else {
                        precomp_path.set_extension(ext);
                    }

                    if let Ok(file) = ReusedFile::open_with_symlink_mode(
                        &precomp_path,
                        &ctx.file_root,
                        file.symlink_mode(),
                    )
                    .await
                    {
                        if let Ok(meta) = file.metadata() {
                            if meta.is_file() {
                                ctx.get_span_attributes().insert(
                                    "ferron.static.file_path_precompressed",
                                    TraceAttributeValue::String(
                                        precomp_path.to_string_lossy().to_string(),
                                    ),
                                );
                                custom_access_log_fields(&mut ctx.http).insert(
                                    "ferron.static.file_path_precompressed".into(),
                                    CustomAccessLogField::String(
                                        precomp_path.to_string_lossy().to_string(),
                                    ),
                                );
                                file_path = precomp_path;
                                file_length = meta.len();
                                is_precompressed_file = true;
                                used_compression = Compression::from_precompressed_ext(ext);
                                break;
                            }
                        }
                    }
                } else {
                    used_compression = Compression::Identity;
                    break;
                }
            }
        }

        ctx.get_span_attributes().insert(
            "ferron.static.precompressed",
            TraceAttributeValue::Bool(is_precompressed_file),
        );

        let mut builder = Response::builder()
            .status(StatusCode::OK)
            .header(header::ACCEPT_RANGES, HeaderValue::from_static("bytes"));

        if let Some(ref mdate) = mdate {
            builder = builder.header(header::LAST_MODIFIED, httpdate::fmt_http_date(*mdate));
        }

        if let (Some(etag), Some(delta)) = (&etag_value, &delta) {
            // Distinct per coding and dictionary, so a client holding another
            // representation does not get a 304 for this body.
            builder = builder.header(
                header::ETAG,
                construct_etag(&delta_etag_opaque(etag, delta), None, true),
            );
        } else if let Some(ref etag) = etag_value {
            let etag_suffix = used_compression.etag_suffix().unwrap_or("");
            let precompressed_suffix = if is_precompressed_file {
                "-precompress"
            } else {
                ""
            };
            let full_etag = format!("W/\"{etag}{precompressed_suffix}{etag_suffix}\"");
            builder = builder.header(header::ETAG, full_etag);
        }

        builder = builder.header(header::VARY, vary_header);
        if let Some(ref ct) = content_type {
            builder = builder.header(header::CONTENT_TYPE, ct);
        }
        if let Some(cc) = cache_control.as_deref() {
            builder = builder.header(
                header::CACHE_CONTROL,
                HeaderValue::from_str(cc).unwrap_or_else(|_| HeaderValue::from_static("")),
            );
        }

        if dictionaries && compression_possible && ctx.http.encrypted {
            let request_path = ctx
                .http
                .original_uri
                .as_ref()
                .unwrap_or_else(|| request.uri())
                .path();
            if let Some(pattern) = MatchPattern::for_request_path(request_path) {
                if let Ok(value) = HeaderValue::from_str(&pattern.use_as_dictionary_value()) {
                    builder = builder.header(USE_AS_DICTIONARY, value);
                }
            }
        }

        if let Some(delta) = &delta {
            builder = builder.header(header::CONTENT_LENGTH, file_length).header(
                header::CONTENT_ENCODING,
                HeaderValue::from_static(delta.coding.token()),
            );
        } else {
            match used_compression {
                Compression::Identity => {
                    builder = builder.header(header::CONTENT_LENGTH, file_length);
                }
                c => {
                    if is_precompressed_file {
                        builder = builder.header(header::CONTENT_LENGTH, file_length);
                    }
                    if let Some(hv) = c.header_value() {
                        builder =
                            builder.header(header::CONTENT_ENCODING, HeaderValue::from_static(hv));
                    }
                }
            }
        }

        if method == Method::HEAD {
            let Ok(response) =
                builder.body(Empty::new().map_err(|_| unreachable!()).boxed_unsync())
            else {
                return respond_with_build_failure(ctx, request);
            };
            ctx.http.req = Some(request);
            ctx.http.res = Some(HttpResponse::Custom(response));
            emit_static_response_metric(ctx, 200, "head");
            ctx.get_span_attributes()
                .insert("http.response.status_code", TraceAttributeValue::I64(200));
            return Ok(false);
        }

        // Full file response: streaming I/O
        // Use the file handle from context (already opened during path resolution)
        // For precompressed files, the file_path may have changed, so we re-open
        let file = if let Some(delta) = delta {
            // SAFETY: this file is discarded after use.
            unsafe { file.dont_rewind() };
            delta.file
        } else if is_precompressed_file {
            // SAFETY: this file is discarded after use.
            unsafe { file.dont_rewind() };
            ReusedFile::open_with_symlink_mode(&file_path, &ctx.file_root, file.symlink_mode())
                .await
                .map_err(|e| PipelineError::custom(format!("failed to open file: {e}")))?
        } else {
            file
        };

        // Extract raw fd for zerocopy (from the zincio file via its std::fs::File inner)
        #[cfg(unix)]
        let raw_fd = {
            use std::os::fd::AsRawFd;
            let std_file = file.as_raw_fd();
            Some(std_file as i64)
        };
        #[cfg(windows)]
        let raw_fd = {
            use std::os::windows::io::AsRawHandle;
            let std_file = file.as_raw_handle();
            Some(std_file as i64)
        };

        let body: UnsyncBoxBody<Bytes, io::Error> = if is_precompressed_file {
            StreamBody::new(FileStream::new(file, 0, Some(file_length)).map_ok(Frame::data))
                .boxed_unsync()
        } else {
            match used_compression {
                Compression::Brotli => compress_streaming_brotli(file, Some(file_length)),
                Compression::Zstd => compress_streaming_zstd(file, Some(file_length)),
                Compression::Deflate => compress_streaming_deflate(file, Some(file_length)),
                Compression::Gzip => compress_streaming_gzip(file, Some(file_length)),
                Compression::Identity => {
                    StreamBody::new(FileStream::new(file, 0, Some(file_length)).map_ok(Frame::data))
                        .boxed_unsync()
                }
            }
        };

        let Ok(mut response) = builder.body(body) else {
            return respond_with_build_failure(ctx, request);
        };

        // Enable zerocopy for uncompressed responses on Linux
        // zincio-http's zerocopy bypasses the body entirely, using sendfile_exact
        if !is_precompressed_file && used_compression == Compression::Identity {
            if let Some(handle) = raw_fd {
                #[cfg(unix)]
                {
                    use std::os::fd::RawFd;
                    unsafe { zincio_http::install_zerocopy(&mut response, handle as RawFd) };
                }
                #[cfg(windows)]
                {
                    use std::os::windows::io::RawHandle;
                    unsafe { zincio_http::install_zerocopy(&mut response, handle as RawHandle) };
                }
            }
        }

        ctx.http.req = Some(request);
        ctx.http.res = Some(HttpResponse::Custom(response));
        emit_static_response_metric(ctx, 200, "full");
        ctx.get_span_attributes()
            .insert("http.response.status_code", TraceAttributeValue::I64(200));

        Ok(false)
    }
}

/// The opaque ETag of a dictionary delta: the asset's ETag plus the coding
/// and the dictionary hash, so each dictionary gets its own validator.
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
        (true, true, true) => "Accept-Encoding, Available-Dictionary, If-Match, If-Modified-Since, If-None-Match, If-Range, If-Unmodified-Since, Range, Sec-Fetch-Mode, Sec-Fetch-Site",
        (true, true, false) => "Accept-Encoding, If-Match, If-Modified-Since, If-None-Match, If-Range, If-Unmodified-Since, Range",
        (true, false, _) => "If-Match, If-Modified-Since, If-None-Match, If-Range, If-Unmodified-Since, Range",
        (false, true, true) => "Accept-Encoding, Available-Dictionary, If-Modified-Since, If-Range, If-Unmodified-Since, Range, Sec-Fetch-Mode, Sec-Fetch-Site",
        (false, true, false) => "Accept-Encoding, If-Modified-Since, If-Range, If-Unmodified-Since, Range",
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
    use super::vary_value;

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
