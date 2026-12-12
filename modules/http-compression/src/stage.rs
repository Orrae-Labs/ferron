//! Dynamic content compression stage

mod delta;
mod negotiation;
#[expect(
    clippy::redundant_pub_crate,
    reason = "the crate root builds the serving stage; rustc's unreachable_pub rejects `pub` here"
)]
mod serve;

use std::collections::BTreeSet;
use std::sync::{Arc, LazyLock};

use async_compression::brotli::EncoderParams;
use async_compression::tokio::bufread::{BrotliEncoder, DeflateEncoder, GzipEncoder, ZstdEncoder};
use async_compression::zstd::CParameter;
use async_compression::Level;
use bytes::Bytes;
use ferron_compression_dictionary::{DictionaryCoding, HASH_LEN};
use ferron_core::pipeline::{PipelineError, Stage};
use ferron_core::registry::StageConstraint as CoreStageConstraint;
use ferron_http::access_log::{custom_access_log_fields, CustomAccessLogField};
use ferron_http::cache_control::CacheControl;
use ferron_http::entity_tag::{self, EntityTag, EntityTagCondition};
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

#[expect(
    clippy::redundant_pub_crate,
    reason = "re-exported for the crate root; rustc's unreachable_pub rejects `pub` here"
)]
pub(super) use self::serve::DictionaryServingStage;

use self::negotiation::{
    find_by_url, request_path, Delta, DeltaDecision, DeltaSkip, DictionaryRequest,
};
use crate::dictionary::SharedDictionaries;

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

/// The codings that change the body, each with its entity tag suffix.
const ENCODED: [Compression; 4] = [
    Compression::Zstd,
    Compression::Brotli,
    Compression::Gzip,
    Compression::Deflate,
];

/// A tag from `If-None-Match` that Ferron gave an encoded response, split
/// into the backend tag it was made from and the suffix Ferron added.
struct RevalidatedTag {
    backend_opaque: Vec<u8>,
    suffix: Vec<u8>,
}

/// State captured during `run()` and used in `run_inverse()`.
pub(crate) struct CapturedState {
    pub(crate) accept_encoding: Option<String>,
    pub(crate) user_agent: Option<String>,
    /// The tags `run()` mapped back in `If-None-Match`, so a 304 can carry
    /// the compressed tag again.
    revalidated: Vec<RevalidatedTag>,
    /// Present when a configured dictionary applies to the request.
    dictionaries: Option<DictionaryRequest>,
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
pub struct DynamicCompressionStage {
    /// Dictionaries from the current configuration (`compression_dictionary`).
    dictionaries: SharedDictionaries,
}

impl DynamicCompressionStage {
    pub(super) const fn new(dictionaries: SharedDictionaries) -> Self {
        Self { dictionaries }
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

        if !compression_enabled {
            return Ok(true);
        }

        let revalidated = ctx
            .req
            .as_mut()
            .map_or_else(Vec::new, |request| map_if_none_match(request.headers_mut()));

        let configured = self.dictionaries.load().for_request(&ctx.configuration);
        let dictionaries = if configured.is_empty() {
            None
        } else {
            ctx.req.as_ref().and_then(|request| {
                let path = request_path(ctx, request);
                // The dictionary itself, served by `DictionaryServingStage`,
                // gets only ordinary compression.
                if find_by_url(&configured, path).is_some() {
                    None
                } else {
                    DictionaryRequest::new(&configured, path, request.headers(), ctx.encrypted)
                }
            })
        };

        ctx.extensions.insert::<CapturedStateKey>(CapturedState {
            accept_encoding,
            user_agent,
            revalidated,
            dictionaries,
        });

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
            let mut response = response;
            let negotiated_on = if state.dictionaries.is_some() {
                NegotiatedOn::Dictionary
            } else {
                NegotiatedOn::AcceptEncoding
            };
            // The suffix a 200 would have had. A 304 without
            // `Access-Control-Allow-Origin` fails the RFC 9842 section
            // 9.3.3 check of a cross-origin cors request, as a 200 would.
            let delta_suffix = state.dictionaries.and_then(|dictionaries| {
                match dictionaries
                    .delta(response.headers().get(header::ACCESS_CONTROL_ALLOW_ORIGIN))
                {
                    DeltaDecision::Delta(delta) => Some(delta_etag_suffix(&delta)),
                    DeltaDecision::NoOffer | DeltaDecision::Skip(_) => None,
                }
            });
            let preferred = delta_suffix
                .as_deref()
                .or_else(|| determine_compression(state.accept_encoding.as_deref()).etag_suffix());
            restore_revalidated_tag(
                response.headers_mut(),
                &state.revalidated,
                preferred,
                negotiated_on,
            );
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
        // coding is such a transformation (RFC 9110 section 7.7). That covers
        // both the dictionary delta and the plain codings.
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

        let (mut parts, body) = response.into_parts();

        let negotiated_on = if let Some(dictionaries) = state.dictionaries {
            // RFC 9842 section 2.1: tell the browser where to fetch the
            // dictionaries for this URL.
            for link in dictionaries.links() {
                parts.headers.append(header::LINK, link.clone());
            }
            if let Some(hash) = dictionaries.offered_hash() {
                log_field(ctx, "ferron.compression.dictionary_hash", hash);
            }
            match dictionaries.delta(parts.headers.get(header::ACCESS_CONTROL_ALLOW_ORIGIN)) {
                DeltaDecision::Delta(delta) => {
                    // Unknown length: size the window for content as long
                    // as the dictionary, as for a page built from the same
                    // template.
                    let expected_content_len = content_length(&parts.headers)
                        .unwrap_or_else(|| delta.dictionary.dictionary().content_len());
                    let token = delta.coding.token();
                    let etag_suffix = delta_etag_suffix(&delta);
                    prepare_encoded_parts(
                        &mut parts,
                        &etag_suffix,
                        token,
                        NegotiatedOn::Dictionary,
                    );
                    let body = delta::compress_with_dictionary(
                        body,
                        Arc::clone(delta.dictionary.dictionary()),
                        delta.coding,
                        expected_content_len,
                    );
                    ctx.res = Some(HttpResponse::Custom(http::Response::from_parts(
                        parts, body,
                    )));
                    log_algorithm(ctx, token);
                    return Ok(());
                }
                DeltaDecision::Skip(skip) => log_dictionary_skip(ctx, skip),
                DeltaDecision::NoOffer => {}
            }
            NegotiatedOn::Dictionary
        } else {
            NegotiatedOn::AcceptEncoding
        };

        let compression = determine_compression(state.accept_encoding.as_deref());
        let (algorithm, etag_suffix) = match compression {
            Compression::Identity => {
                // The request headers chose the identity body as much as
                // any other, so a cache must key on them here too.
                add_negotiation_vary(&mut parts.headers, negotiated_on);
                ctx.res = Some(HttpResponse::Custom(http::Response::from_parts(
                    parts, body,
                )));
                log_algorithm(ctx, "identity");
                return Ok(());
            }
            Compression::Gzip | Compression::Brotli | Compression::Deflate | Compression::Zstd => {
                let (Some(algorithm), Some(etag_suffix)) =
                    (compression.header_value(), compression.etag_suffix())
                else {
                    // Both are `None` only for `Identity`. Hand the
                    // response back unencoded and report the broken
                    // invariant.
                    ctx.res = Some(HttpResponse::Custom(http::Response::from_parts(
                        parts, body,
                    )));
                    return Err(PipelineError::custom(format!(
                        "{compression:?} has no Content-Encoding token or entity-tag suffix"
                    )));
                };
                (algorithm, etag_suffix)
            }
        };
        prepare_encoded_parts(&mut parts, etag_suffix, algorithm, negotiated_on);
        let compressed_body = compress_body(body, compression);
        ctx.res = Some(HttpResponse::Custom(http::Response::from_parts(
            parts,
            compressed_body,
        )));
        log_algorithm(ctx, algorithm);

        Ok(())
    }
}

/// Maps each tag in `If-None-Match` that Ferron gave a compressed response,
/// such as `W/"v1-dynamic-gzip"`, back to the backend's tag, `W/"v1"`, and
/// returns what it mapped.
///
/// The backend only knows its own tag, so without this it never answers a
/// revalidation of a compressed response with 304. `If-None-Match` uses
/// weak comparison (RFC 9110 section 13.1.2), so `W/"v1"` matches the
/// backend's `"v1"`. Ferron's tags are always weak, so a strong tag is not
/// one of them and is left alone, as is a value that is not a tag list.
fn map_if_none_match(headers: &mut http::HeaderMap) -> Vec<RevalidatedTag> {
    let mut revalidated = Vec::new();
    let mapped = {
        let Ok(Some(EntityTagCondition::Tags(tags))) =
            EntityTagCondition::parse_lines(headers.get_all(header::IF_NONE_MATCH))
        else {
            return revalidated;
        };
        let mut elements = Vec::with_capacity(tags.len());
        for tag in &tags {
            let found = backend_tag(tag);
            elements.push(found.as_ref().map_or_else(
                || {
                    let weak: &[u8] = if tag.is_weak() { b"W/" } else { b"" };
                    [weak, b"\"", tag.opaque(), b"\""].concat()
                },
                |found| [b"W/\"", found.backend_opaque.as_slice(), b"\""].concat(),
            ));
            revalidated.extend(found);
        }
        elements.join(&b", "[..])
    };
    if revalidated.is_empty() {
        return revalidated;
    }
    // Every byte is `etagc` or one of `W/", `, all valid in a header value,
    // so this succeeds. If it did not, the field would stay as sent.
    http::HeaderValue::from_bytes(&mapped).map_or_else(
        |_invalid| Vec::new(),
        |value| {
            headers.insert(header::IF_NONE_MATCH, value);
            revalidated
        },
    )
}

/// The backend tag and suffix of `tag`, when `tag` is a weak tag Ferron
/// made by adding a coding's suffix or a delta's.
fn backend_tag(tag: &EntityTag<'_>) -> Option<RevalidatedTag> {
    if !tag.is_weak() {
        return None;
    }
    let opaque = tag.opaque();
    let suffix_len = ENCODED
        .into_iter()
        .filter_map(Compression::etag_suffix)
        .find(|suffix| opaque.ends_with(suffix.as_bytes()))
        .map_or_else(|| delta_suffix_len(opaque), |suffix| Some(suffix.len()))?;
    let (backend_opaque, suffix) = opaque.split_at(opaque.len().checked_sub(suffix_len)?);
    Some(RevalidatedTag {
        backend_opaque: backend_opaque.to_vec(),
        suffix: suffix.to_vec(),
    })
}

/// The length of the delta suffix [`delta_etag_suffix`] makes, when
/// `opaque` ends with one.
fn delta_suffix_len(opaque: &[u8]) -> Option<usize> {
    let hex_len = HASH_LEN * 2;
    let (head, hex) = opaque.split_at(opaque.len().checked_sub(hex_len)?);
    if !hex
        .iter()
        .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(byte))
    {
        return None;
    }
    DictionaryCoding::ALL.into_iter().find_map(|coding| {
        let prefix = format!("-dynamic-{}-", coding.token());
        head.ends_with(prefix.as_bytes())
            .then(|| prefix.len() + hex_len)
    })
}

/// The tag suffix of a delta. Deltas against different dictionaries are
/// different bodies, so the hash is part of the validator.
fn delta_etag_suffix(delta: &Delta) -> String {
    format!(
        "-dynamic-{}-{}",
        delta.coding.token(),
        delta.dictionary.dictionary().hash()
    )
}

/// Gives a backend 304 for a mapped tag the encoded tag and `Vary` a 200
/// would have had (RFC 9110 section 15.4.5). When the client sent tags for
/// several codings or dictionaries, the one with the `preferred` suffix,
/// the one Ferron would choose now, wins.
fn restore_revalidated_tag(
    headers: &mut http::HeaderMap,
    revalidated: &[RevalidatedTag],
    preferred: Option<&str>,
    negotiated_on: NegotiatedOn,
) {
    let restored = {
        let Some(current) = headers
            .get(header::ETAG)
            .and_then(|value| EntityTag::parse(value.as_bytes()))
        else {
            return;
        };
        let mut matching = revalidated
            .iter()
            .filter(|tag| tag.backend_opaque == current.opaque());
        let Some(first) = matching.next() else {
            return;
        };
        let chosen = std::iter::once(first)
            .chain(matching)
            .find(|tag| preferred.is_some_and(|suffix| tag.suffix == suffix.as_bytes()))
            .unwrap_or(first);
        let opaque = [current.opaque(), chosen.suffix.as_slice()].concat();
        http::HeaderValue::from_bytes(&[b"W/\"", opaque.as_slice(), b"\""].concat()).ok()
    };
    if let Some(restored) = restored {
        headers.insert(header::ETAG, restored);
        add_negotiation_vary(headers, negotiated_on);
    }
}

/// Whether any `Cache-Control` field line of `headers` holds the
/// `no-transform` directive (RFC 9111 section 5.2.2.6), read with the RFC
/// 9111 section 5.2 grammar so a `no-transform` inside a quoted string does
/// not count and `obs-text` elsewhere on the line does not hide one.
///
/// The directive takes no argument. One sent with an argument anyway is
/// still honored: skipping compression is always allowed, while
/// compressing a response that forbids it is not. For the same reason a
/// field with a malformed element counts as forbidding it: the element
/// that could not be read may have been `no-transform`.
fn has_no_transform(headers: &http::HeaderMap) -> bool {
    let field = CacheControl::parse_lines(headers.get_all(header::CACHE_CONTROL));
    field.has_malformed_element()
        || field
            .directives()
            .iter()
            .any(|directive| directive.is("no-transform"))
}

/// Request headers a response on a dictionary's path depends on, besides
/// `Accept-Encoding` (RFC 9842 sections 6.2 and 9.3.3). The section 9.3.3
/// check compares `Origin` with the response's
/// `Access-Control-Allow-Origin`.
const DICTIONARY_VARY: [&str; 4] = [
    "Available-Dictionary",
    "Sec-Fetch-Mode",
    "Sec-Fetch-Site",
    "Origin",
];

/// The request headers that chose a response's coding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum NegotiatedOn {
    /// `Accept-Encoding` alone.
    AcceptEncoding,
    /// `Accept-Encoding` and, because a configured dictionary applies to
    /// the request, [`DICTIONARY_VARY`].
    Dictionary,
}

/// Sets the headers of a response whose body is about to be encoded with
/// `encoding`.
fn prepare_encoded_parts(
    parts: &mut http::response::Parts,
    etag_suffix: &str,
    encoding: &'static str,
    negotiated_on: NegotiatedOn,
) {
    // Prevent zerocopy from interfering with the module
    parts.extensions.clear();

    add_negotiation_vary(&mut parts.headers, negotiated_on);

    // Remove Content-Length (compressed size differs from original)
    parts.headers.remove(header::CONTENT_LENGTH);

    // Each coding needs its own validator. A value that cannot take the
    // suffix would give the encoded body the validator of another body, so
    // it is dropped.
    if let Some(etag) = parts.headers.get(header::ETAG) {
        // Bytes, not `to_str`: an entity tag may hold `obs-text`.
        let suffixed = suffixed_etag(etag.as_bytes(), etag_suffix)
            .and_then(|suffixed_bytes| http::HeaderValue::from_bytes(&suffixed_bytes).ok());
        match suffixed {
            Some(suffixed) => {
                parts.headers.insert(header::ETAG, suffixed);
            }
            None => {
                parts.headers.remove(header::ETAG);
            }
        }
    }

    parts.headers.insert(
        header::CONTENT_ENCODING,
        http::HeaderValue::from_static(encoding),
    );
}

/// `etag` as a weak tag with `suffix` added inside its quotes, or `None` when
/// `etag` is not an entity-tag (RFC 9110 section 8.8.3).
///
/// A strong tag promises identical bytes (RFC 9110 section 8.8.1). Compression
/// on the fly cannot keep that promise across encoder versions, levels and
/// dictionary windows, so the result is always weak.
fn suffixed_etag(etag: &[u8], suffix: &str) -> Option<Vec<u8>> {
    let tag = EntityTag::parse(etag)?;
    if !suffix.bytes().all(entity_tag::is_etagc) {
        return None;
    }
    Some([b"W/\"", tag.opaque(), suffix.as_bytes(), b"\""].concat())
}

/// Adds the request headers that chose the response's coding to `Vary`.
fn add_negotiation_vary(headers: &mut http::HeaderMap, negotiated_on: NegotiatedOn) {
    update_vary_header(headers, "Accept-Encoding");
    match negotiated_on {
        NegotiatedOn::AcceptEncoding => {}
        NegotiatedOn::Dictionary => {
            for name in DICTIONARY_VARY {
                update_vary_header(headers, name);
            }
        }
    }
}

/// The response's `Content-Length`, when it has one valid value.
fn content_length(headers: &http::HeaderMap) -> Option<u64> {
    headers
        .get(header::CONTENT_LENGTH)?
        .to_str()
        .ok()?
        .parse()
        .ok()
}

/// Records the chosen encoding in the span and the access log.
fn log_algorithm(ctx: &mut HttpContext, algorithm: &str) {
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
}

/// Records a field in the span and the access log.
fn log_field(ctx: &mut HttpContext, name: &'static str, value: String) {
    ctx.get_span_attributes()
        .insert(name, TraceAttributeValue::String(value.clone()));
    custom_access_log_fields(ctx).insert(name.into(), CustomAccessLogField::String(value));
}

/// Records why a request that offered a dictionary got no delta.
fn log_dictionary_skip(ctx: &mut HttpContext, skip: DeltaSkip) {
    log_field(
        ctx,
        "ferron.compression.dictionary_skip",
        skip.as_str().to_owned(),
    );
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

/// Adds `name` to `Vary` unless the field already names it or is `*`.
/// `Vary` is a token list (RFC 9110 section 12.5.5) read from every line as
/// bytes, so a second line or a non-UTF-8 element doesn't hide an existing
/// name or stop Ferron from adding one.
///
/// The name is joined to the last line with a comma, as Ferron has always
/// joined `Accept-Encoding` to the existing field, so a one-line `Vary` stays
/// one line. A line of its own would mean the same (RFC 9110 section 5.3).
fn update_vary_header(headers: &mut http::HeaderMap, name: &'static str) {
    let already_varies = field_list::token_list_of_lines(headers.get_all(header::VARY))
        .iter()
        .any(|element| *element == b"*" || element.eq_ignore_ascii_case(name.as_bytes()));
    if already_varies {
        return;
    }
    match headers.entry(header::VARY) {
        http::header::Entry::Vacant(entry) => {
            entry.insert(http::HeaderValue::from_static(name));
        }
        http::header::Entry::Occupied(mut entry) => {
            if let Some(last) = entry.iter_mut().last() {
                // Joining two valid values with ", " gives a valid value, so
                // this holds; a line of its own below means the same.
                if let Ok(joined) = http::HeaderValue::from_bytes(
                    &[last.as_bytes(), b", ", name.as_bytes()].concat(),
                ) {
                    *last = joined;
                    return;
                }
            }
            entry.append(http::HeaderValue::from_static(name));
        }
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
    fn the_suffix_goes_inside_the_quotes_and_the_tag_is_weak() {
        // RFC 9110 section 8.8.1: a strong tag promises identical bytes, which
        // compression on the fly cannot, so a strong tag becomes weak.
        assert_eq!(
            suffixed_etag(b"\"v1\"", "-dynamic-gzip").as_deref(),
            Some(&b"W/\"v1-dynamic-gzip\""[..])
        );
        assert_eq!(
            suffixed_etag(b"W/\"v1\"", "-dynamic-zstd").as_deref(),
            Some(&b"W/\"v1-dynamic-zstd\""[..])
        );
        assert_eq!(
            suffixed_etag(b"\"\"", "-dynamic-br").as_deref(),
            Some(&b"W/\"-dynamic-br\""[..])
        );
        // `obs-text`: bytes from 0x80, here the UTF-8 of "é".
        assert_eq!(
            suffixed_etag("\"v\u{e9}1\"".as_bytes(), "-dynamic-gzip").as_deref(),
            Some("W/\"v\u{e9}1-dynamic-gzip\"".as_bytes())
        );
        // The ends of the `etagc` ranges.
        assert_eq!(
            suffixed_etag(b"\"!#~\"", "-dynamic-gzip").as_deref(),
            Some(&b"W/\"!#~-dynamic-gzip\""[..])
        );
    }

    #[test]
    fn a_value_that_is_not_an_entity_tag_gets_no_suffix() {
        for etag in [
            "v1",
            "\"",
            "W/v1",
            "W/\"v1",
            "v1\"",
            "\"v\"1\"",
            "w/\"v1\"",
            "",
            // RFC 9110 `etagc` excludes spaces and control characters.
            "\"release 1\"",
            "W/\"release 1\"",
            "\"v\t1\"",
            "\"v\u{7f}1\"",
        ] {
            assert_eq!(
                suffixed_etag(etag.as_bytes(), "-dynamic-gzip"),
                None,
                "{etag}"
            );
        }
    }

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
    fn a_name_on_any_vary_line_is_not_added_again() {
        let mut headers = http::HeaderMap::new();
        headers.append(header::VARY, "Origin".parse().unwrap());
        headers.append(header::VARY, " ACCEPT-ENCODING ".parse().unwrap());
        update_vary_header(&mut headers, "Accept-Encoding");
        let lines: Vec<_> = headers.get_all(header::VARY).iter().collect();
        assert_eq!(lines, ["Origin", " ACCEPT-ENCODING "]);

        update_vary_header(&mut headers, "Available-Dictionary");
        let lines: Vec<_> = headers.get_all(header::VARY).iter().collect();
        assert_eq!(lines, ["Origin", " ACCEPT-ENCODING , Available-Dictionary"]);

        let mut headers = http::HeaderMap::new();
        update_vary_header(&mut headers, "Accept-Encoding");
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
mod dictionary_tests;

#[cfg(test)]
mod response_tests;
