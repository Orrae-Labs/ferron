//! Dynamic content compression stage

use std::collections::BTreeSet;
use std::sync::LazyLock;

use async_compression::brotli::EncoderParams;
use async_compression::tokio::bufread::{BrotliEncoder, DeflateEncoder, GzipEncoder, ZstdEncoder};
use async_compression::zstd::CParameter;
use async_compression::Level;
use bytes::Bytes;
use ferron_core::pipeline::{PipelineError, Stage};
use ferron_core::registry::StageConstraint as CoreStageConstraint;
use ferron_http::access_log::{custom_access_log_fields, CustomAccessLogField};
use ferron_http::cache_control;
use ferron_http::field_list;
use ferron_http::span::HttpContextSpanExt;
use ferron_http::util::parse_q_value_header_grouped::parse_q_value_header_grouped;
use ferron_http::{HttpContext, HttpResponse};
use ferron_observability::TraceAttributeValue;
use futures_util::{StreamExt, TryStreamExt};
use http::header;
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, BodyStream, StreamBody};
use tokio_util::io::{ReaderStream, StreamReader};

const COMPRESSED_STREAM_READER_BUFFER_SIZE: usize = 16384;

/// MIME types that should not be compressed (already compressed formats).
static NON_COMPRESSIBLE_MIME_TYPES: LazyLock<BTreeSet<&'static str>> = LazyLock::new(|| {
    BTreeSet::from_iter(vec![
        "application/bdoc",
        "application/brotli",
        "application/epub+zip",
        "application/gzip",
        "application/java-archive",
        "application/java-serialized-object",
        "application/msword",
        "application/ogg",
        "application/pdf",
        "application/pgp-encrypted",
        "application/ubjson",
        "application/vnd.adobe.air-application-installer-package+zip",
        "application/vnd.adobe.flash.movie",
        "application/vnd.android.package-archive",
        "application/vnd.apple.pkpass",
        "application/vnd.google-apps.document",
        "application/vnd.google-apps.presentation",
        "application/vnd.google-apps.spreadsheet",
        "application/vnd.google-earth.kmz",
        "application/vnd.ms-excel",
        "application/vnd.ms-outlook",
        "application/vnd.ms-powerpoint",
        "application/vnd.ms-xpsdocument",
        "application/vnd.oasis.opendocument.graphics",
        "application/vnd.oasis.opendocument.presentation",
        "application/vnd.oasis.opendocument.spreadsheet",
        "application/vnd.oasis.opendocument.text",
        "application/vnd.openxmlformats-officedocument.presentationml.presentation",
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/x-7z-compressed",
        "application/x-arj",
        "application/x-bzip",
        "application/x-bzip2",
        "application/x-dvi",
        "application/x-java",
        "application/x-java-jnlp-file",
        "application/x-latex",
        "application/x-pkcs12",
        "application/x-stuffit",
        "application/x-virtualbox-vbox-extpack",
        "application/x-xpinstall",
        "application/zip",
        "application/zstd",
        "audio/basic",
        "audio/mp4",
        "audio/mpeg",
        "audio/ogg",
        "audio/wav",
        "audio/webm",
        "audio/x-caf",
        "image/apng",
        "image/avif",
        "image/gif",
        "image/jp2",
        "image/jpeg",
        "image/jpm",
        "image/jpx",
        "image/png",
        "image/tiff",
        "model/iges",
        "model/mesh",
        "model/vnd.usdz+zip",
        "model/vrml",
        "model/x3d+binary",
        "model/x3d+vrml",
        "video/jpm",
        "video/mp4",
        "video/mpeg",
        "video/ogg",
        "video/quicktime",
        "video/webm",
        "video/x-flv",
        "video/x-matroska",
        "video/x-ms-wmv",
    ])
});

/// Preferred content encoding order.
static PREFERRED_CONTENT_ENCODING: &[&str] = &["zstd", "br", "gzip", "deflate", "identity"];

/// Compression algorithm selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Compression {
    Gzip,
    Brotli,
    Deflate,
    Zstd,
    Identity,
}

impl Compression {
    #[inline]
    fn header_value(self) -> Option<&'static str> {
        match self {
            Compression::Gzip => Some("gzip"),
            Compression::Brotli => Some("br"),
            Compression::Deflate => Some("deflate"),
            Compression::Zstd => Some("zstd"),
            Compression::Identity => None,
        }
    }

    #[inline]
    fn etag_suffix(self) -> Option<&'static str> {
        match self {
            Compression::Gzip => Some("-dynamic-gzip"),
            Compression::Brotli => Some("-dynamic-br"),
            Compression::Deflate => Some("-dynamic-deflate"),
            Compression::Zstd => Some("-dynamic-zstd"),
            Compression::Identity => None,
        }
    }

    #[inline]
    fn from_header_value(value: &str) -> Option<Self> {
        match value {
            "br" => Some(Compression::Brotli),
            "zstd" => Some(Compression::Zstd),
            "gzip" => Some(Compression::Gzip),
            "deflate" => Some(Compression::Deflate),
            "identity" => Some(Compression::Identity),
            _ => None,
        }
    }
}

/// State captured during `run()` and used in `run_inverse()`.
pub(crate) struct CapturedState {
    pub(crate) accept_encoding: Option<String>,
    pub(crate) user_agent: Option<String>,
}

struct CapturedStateKey;
impl typemap_rev::TypeMapKey for CapturedStateKey {
    type Value = CapturedState;
}

/// Pipeline stage for dynamic response body compression.
///
/// This stage compresses response bodies on-the-fly based on the client's
/// `Accept-Encoding` header. It runs after response-generating stages
/// (static_file, reverse_proxy) and before header application stages.
#[derive(Default)]
pub struct DynamicCompressionStage {
    _private: (),
}

impl DynamicCompressionStage {
    pub fn new() -> Self {
        Self { _private: () }
    }
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for DynamicCompressionStage {
    fn name(&self) -> &str {
        "dynamic_compression"
    }

    fn constraints(&self) -> Vec<CoreStageConstraint> {
        vec![
            CoreStageConstraint::Before("reverse_proxy".to_string()),
            CoreStageConstraint::After("headers".to_string()),
            CoreStageConstraint::After("acme_http01".to_string()),
            CoreStageConstraint::After("rewrite".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferron_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|c| c.has_directive("dynamic_compressed"))
    }

    #[inline]
    async fn run(&self, ctx: &mut HttpContext) -> Result<bool, PipelineError> {
        let accept_encoding = ctx
            .req
            .as_ref()
            .and_then(|r| r.headers().get(header::ACCEPT_ENCODING))
            .and_then(|v| v.to_str().ok())
            .map(String::from);

        let user_agent = ctx
            .req
            .as_ref()
            .and_then(|r| r.headers().get(header::USER_AGENT))
            .and_then(|v| v.to_str().ok())
            .map(String::from);

        let compression_enabled = ctx.configuration.get_flag("dynamic_compressed", true);

        if compression_enabled {
            ctx.extensions.insert::<CapturedStateKey>(CapturedState {
                accept_encoding,
                user_agent,
            });
        }

        Ok(true)
    }

    #[inline]
    async fn run_inverse(&self, ctx: &mut HttpContext) -> Result<(), PipelineError> {
        let state = match ctx.extensions.remove::<CapturedStateKey>() {
            Some(s) => s,
            None => return Ok(()),
        };

        let response = match ctx.res {
            Some(HttpResponse::Custom(_)) => {
                // Take the response out temporarily
                let response = ctx.res.take();
                match response {
                    Some(HttpResponse::Custom(resp)) => resp,
                    _ => unreachable!(),
                }
            }
            _ => return Ok(()),
        };

        // Check if response is already encoded
        if response.headers().contains_key(header::CONTENT_ENCODING) {
            ctx.res = Some(HttpResponse::Custom(response));
            return Ok(());
        }

        // 101 Switching Protocols mean HTTP upgrade
        // (for example, WebSocket) and should not be compressed
        if response.status() == http::StatusCode::SWITCHING_PROTOCOLS {
            ctx.res = Some(HttpResponse::Custom(response));
            return Ok(());
        }

        // 304 means HTTP response is cached, and should not be compressed either
        if response.status() == http::StatusCode::NOT_MODIFIED {
            ctx.res = Some(HttpResponse::Custom(response));
            return Ok(());
        }

        // A 206 body is a byte range of the unencoded representation, and its
        // `Content-Range` counts those bytes. Encoding it would leave offsets
        // that match no representation the client can combine.
        if response.status() == http::StatusCode::PARTIAL_CONTENT {
            ctx.res = Some(HttpResponse::Custom(response));
            return Ok(());
        }

        // RFC 9111 section 5.2.2.6: an intermediary must not transform the
        // content of a response marked `no-transform`, and adding a content
        // coding is such a transformation (RFC 9110 section 7.7).
        if has_no_transform(response.headers()) {
            ctx.res = Some(HttpResponse::Custom(response));
            return Ok(());
        }

        let content_type = response
            .headers()
            .get(header::CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .map(|v| v.split_once(';').map_or(v, |s| s.0).trim());

        let is_compressible = content_type.is_none_or(|t| !NON_COMPRESSIBLE_MIME_TYPES.contains(t));

        if !is_compressible {
            ctx.res = Some(HttpResponse::Custom(response));
            return Ok(());
        }

        let user_agent = state.user_agent.as_deref().unwrap_or("");
        if has_broken_compression(user_agent, content_type) {
            ctx.res = Some(HttpResponse::Custom(response));
            return Ok(());
        }

        let compression = determine_compression(state.accept_encoding.as_deref());

        if compression == Compression::Identity {
            // `Accept-Encoding` chose the identity body as much as any other
            // coding (RFC 9110 section 12.5.5), so a cache must key on it
            // here too, or it could give this body to every client.
            let mut response = response;
            update_vary_header(response.headers_mut());
            ctx.res = Some(HttpResponse::Custom(response));
            ctx.get_span_attributes().insert(
                "ferron.compression.algorithm",
                TraceAttributeValue::String("identity".to_string()),
            );
            ctx.get_span_attributes().insert(
                "ferron.compression.precompressed",
                TraceAttributeValue::Bool(false),
            );
            custom_access_log_fields(ctx).insert(
                "ferron.compression.algorithm".into(),
                CustomAccessLogField::String("identity".into()),
            );
            return Ok(());
        }

        let (mut parts, body) = response.into_parts();

        // Prevent zerocopy from interfering with the module
        parts.extensions.clear();

        update_vary_header(&mut parts.headers);

        // Remove Content-Length (compressed size differs from original)
        parts.headers.remove(header::CONTENT_LENGTH);

        // Each coding needs its own validator. A value that cannot take the
        // suffix would give the encoded body the validator of another body, so
        // it is dropped. Bytes, not `to_str`: an entity tag may hold
        // `obs-text`.
        if let (Some(etag_suffix), Some(etag)) =
            (compression.etag_suffix(), parts.headers.get(header::ETAG))
        {
            match suffixed_etag(etag.as_bytes(), etag_suffix)
                .and_then(|etag| http::HeaderValue::from_bytes(&etag).ok())
            {
                Some(suffixed) => {
                    parts.headers.insert(header::ETAG, suffixed);
                }
                None => {
                    parts.headers.remove(header::ETAG);
                }
            }
        }

        if let Some(algo) = compression.header_value() {
            if let Ok(val) = http::HeaderValue::from_str(algo) {
                parts.headers.insert(header::CONTENT_ENCODING, val);
            }
        }

        let compressed_body = compress_body(body, compression);
        let new_response = http::Response::from_parts(parts, compressed_body);

        ctx.res = Some(HttpResponse::Custom(new_response));

        let algorithm = compression.header_value().unwrap_or("identity");
        ctx.get_span_attributes().insert(
            "ferron.compression.algorithm",
            TraceAttributeValue::String(algorithm.to_string()),
        );
        ctx.get_span_attributes().insert(
            "ferron.compression.precompressed",
            TraceAttributeValue::Bool(false),
        );
        custom_access_log_fields(ctx).insert(
            "ferron.compression.algorithm".into(),
            CustomAccessLogField::String(algorithm.to_string()),
        );

        Ok(())
    }
}

/// `etag` as a weak tag with `suffix` added inside its quotes, or `None` when
/// `etag` is not an entity-tag (RFC 9110 section 8.8.3).
///
/// A strong tag promises identical bytes (RFC 9110 section 8.8.1).
/// Compression on the fly cannot keep that promise across encoder versions
/// and levels, so the result is always weak, as for static files.
fn suffixed_etag(etag: &[u8], suffix: &str) -> Option<Vec<u8>> {
    let opaque = etag.strip_prefix(b"W/").unwrap_or(etag);
    let tag = opaque.strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    if !tag.iter().copied().all(is_etagc) {
        return None;
    }
    Some([b"W/\"", tag, suffix.as_bytes(), b"\""].concat())
}

/// RFC 9110 section 8.8.3: `etagc = %x21 / %x23-7E / obs-text`.
const fn is_etagc(byte: u8) -> bool {
    matches!(byte, 0x21 | 0x23..=0x7e | 0x80..=0xff)
}

/// Whether any `Cache-Control` field line of `headers` holds the
/// `no-transform` directive (RFC 9111 section 5.2.2.6), read with the RFC
/// 9111 section 5.2 grammar so a `no-transform` inside a quoted string does
/// not count and `obs-text` elsewhere on the line does not hide one.
///
/// The directive takes no argument. One sent with an argument anyway is
/// still honored: skipping compression is always allowed, while
/// compressing a response that forbids it is not.
fn has_no_transform(headers: &http::HeaderMap) -> bool {
    cache_control::parse_lines(headers.get_all(header::CACHE_CONTROL))
        .iter()
        .any(|directive| directive.is("no-transform"))
}

/// Check if the client has known broken HTTP compression handling.
fn has_broken_compression(user_agent: &str, content_type: Option<&str>) -> bool {
    // Netscape 4.x (non-IE) has broken compression for certain content types
    if let Some(stripped) = user_agent.strip_prefix("Mozilla/4.") {
        // Internet Explorer masquerading as Netscape 4.x is fine
        if user_agent.contains(" MSIE ") {
            return false;
        }
        let first_char = stripped.chars().next();
        if matches!(first_char, Some('0')) {
            let second_char = stripped.chars().nth(1);
            let is_broken = matches!(second_char, Some('6') | Some('7') | Some('8'));
            if is_broken {
                return true;
            }
        }
        // HTML compression is broken for all Netscape 4.x
        if content_type == Some("text/html") {
            return true;
        }
    }

    // w3m browser has broken HTML compression
    user_agent.starts_with("w3m/") && content_type == Some("text/html")
}

/// Determine the best compression algorithm based on Accept-Encoding header.
fn determine_compression(accept_encoding: Option<&str>) -> Compression {
    let Some(accept_encoding) = accept_encoding else {
        return Compression::Identity;
    };

    if accept_encoding == "*" {
        for penc in PREFERRED_CONTENT_ENCODING {
            if let Some(compression) = Compression::from_header_value(penc) {
                return compression;
            }
        }
    }

    for enc in parse_q_value_header_grouped(accept_encoding) {
        for penc in PREFERRED_CONTENT_ENCODING {
            if enc.contains(*penc) {
                if let Some(compression) = Compression::from_header_value(penc) {
                    return compression;
                }
            }
        }
    }

    Compression::Identity
}

/// Adds `Accept-Encoding` to `Vary` unless the field already names it or is
/// `*`. `Vary` is a token list (RFC 9110 section 12.5.5) read from every
/// line as bytes, so a second line or a non-UTF-8 element doesn't hide an
/// existing `Accept-Encoding` or stop Ferron from adding one. The name is
/// joined to the last line with a comma, which keeps the field one line
/// when it was one (section 5.3).
fn update_vary_header(headers: &mut http::HeaderMap) {
    const NAME: &str = "Accept-Encoding";
    let already_varies = field_list::token_list_of_lines(headers.get_all(header::VARY))
        .iter()
        .any(|element| *element == b"*" || element.eq_ignore_ascii_case(NAME.as_bytes()));
    if already_varies {
        return;
    }
    let mut lines: Vec<http::HeaderValue> = headers.get_all(header::VARY).iter().cloned().collect();
    let name = http::HeaderValue::from_static(NAME);
    match lines.pop() {
        None => lines.push(name),
        Some(last) => {
            match http::HeaderValue::from_bytes(&[last.as_bytes(), b", ", NAME.as_bytes()].concat())
            {
                Ok(joined) => lines.push(joined),
                // Not reachable for a valid `last`; a line of its own means
                // the same.
                Err(_) => lines.extend([last, name]),
            }
        }
    }
    headers.remove(header::VARY);
    for line in lines {
        headers.append(header::VARY, line);
    }
}

/// Compress a response body using the specified algorithm.
fn compress_body(
    body: UnsyncBoxBody<Bytes, std::io::Error>,
    compression: Compression,
) -> UnsyncBoxBody<Bytes, std::io::Error> {
    match compression {
        Compression::Brotli => compress_brotli(body),
        Compression::Zstd => compress_zstd(body),
        Compression::Deflate => compress_deflate(body),
        Compression::Gzip => compress_gzip(body),
        Compression::Identity => body,
    }
}

macro_rules! compress {
    ($fn_name:ident, $compression:expr) => {
        pub fn $fn_name(
            body: UnsyncBoxBody<Bytes, std::io::Error>,
        ) -> UnsyncBoxBody<Bytes, std::io::Error> {
            let stream = BodyStream::new(body);
            let data_stream =
                TryStreamExt::try_filter_map(stream, |frame: http_body::Frame<Bytes>| async {
                    Ok(frame.into_data().ok())
                });
            let reader = StreamReader::new(data_stream);
            let encoder = ($compression)(reader);
            let reader_stream =
                ReaderStream::with_capacity(encoder, COMPRESSED_STREAM_READER_BUFFER_SIZE);
            StreamBody::new(reader_stream.map(|result| result.map(http_body::Frame::data)))
                .boxed_unsync()
        }
    };
}

compress!(compress_gzip, |reader| {
    GzipEncoder::with_quality(reader, Level::Precise(4))
});
compress!(compress_deflate, |reader| {
    DeflateEncoder::with_quality(reader, Level::Precise(4))
});
compress!(compress_brotli, |reader| {
    BrotliEncoder::with_params(
        reader,
        EncoderParams::default()
            .quality(Level::Precise(4))
            .window_size(17)
            .block_size(18),
    )
});
compress!(compress_zstd, |reader| {
    ZstdEncoder::with_quality_and_params(
        reader,
        Level::Precise(4),
        &[CParameter::window_log(17), CParameter::hash_log(10)],
    )
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_transform_is_found_in_any_cache_control_line() {
        let mut headers = http::HeaderMap::new();
        assert!(!has_no_transform(&headers));
        headers.append(header::CACHE_CONTROL, "max-age=60".parse().unwrap());
        assert!(!has_no_transform(&headers));
        headers.append(
            header::CACHE_CONTROL,
            "no-transformed, private=\"x\"".parse().unwrap(),
        );
        assert!(!has_no_transform(&headers));
        headers.append(
            header::CACHE_CONTROL,
            "public,  NO-TRANSFORM ".parse().unwrap(),
        );
        assert!(has_no_transform(&headers));
    }

    #[test]
    fn no_transform_is_found_next_to_obs_text() {
        let mut headers = http::HeaderMap::new();
        headers.append(
            header::CACHE_CONTROL,
            http::HeaderValue::from_bytes(b"private=\"caf\xe9\", no-transform").unwrap(),
        );
        assert!(has_no_transform(&headers));
    }

    #[test]
    fn no_transform_inside_a_quoted_string_is_not_a_directive() {
        for value in [
            r#"private="no-transform""#,
            r#"private="x, no-transform""#,
            r#"no-cache="a, \"b, no-transform""#,
        ] {
            let mut headers = http::HeaderMap::new();
            headers.append(header::CACHE_CONTROL, value.parse().unwrap());
            assert!(!has_no_transform(&headers), "{value}");
        }
        let mut headers = http::HeaderMap::new();
        headers.append(
            header::CACHE_CONTROL,
            r#"private="x, y", no-transform"#.parse().unwrap(),
        );
        assert!(has_no_transform(&headers));
    }

    #[test]
    fn no_transform_with_an_argument_is_still_honored() {
        let mut headers = http::HeaderMap::new();
        headers.append(header::CACHE_CONTROL, "no-transform=1".parse().unwrap());
        assert!(has_no_transform(&headers));
    }

    #[test]
    fn accept_encoding_on_any_vary_line_is_not_added_again() {
        let mut headers = http::HeaderMap::new();
        headers.append(header::VARY, "Origin".parse().unwrap());
        headers.append(header::VARY, " ACCEPT-ENCODING ".parse().unwrap());
        update_vary_header(&mut headers);
        let lines: Vec<_> = headers.get_all(header::VARY).iter().collect();
        assert_eq!(lines, ["Origin", " ACCEPT-ENCODING "]);

        let mut headers = http::HeaderMap::new();
        update_vary_header(&mut headers);
        assert_eq!(headers[header::VARY], "Accept-Encoding");
    }

    #[test]
    fn test_has_broken_compression_netscape4_html() {
        assert!(has_broken_compression("Mozilla/4.08", Some("text/html")));
    }

    #[test]
    fn test_has_broken_compression_ie_masquerading() {
        assert!(!has_broken_compression(
            "Mozilla/4.0 (compatible; MSIE 6.0)",
            Some("text/html")
        ));
    }

    #[test]
    fn test_has_broken_compression_w3m_html() {
        assert!(has_broken_compression("w3m/0.5.3", Some("text/html")));
    }

    #[test]
    fn test_has_broken_compression_modern_browser() {
        assert!(!has_broken_compression(
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64)",
            Some("text/html")
        ));
    }
}

#[cfg(test)]
mod response_tests;
