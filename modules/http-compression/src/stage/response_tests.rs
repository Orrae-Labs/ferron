//! The stage driven through `run` and `run_inverse` around a backend
//! response, as the pipeline drives it.

use std::io;
use std::sync::Arc;

use bytes::Bytes;
use ferron_core::config::layer::LayeredConfiguration;
use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationDirectiveEntry};
use ferron_core::pipeline::{Stage as _, StageOutcome};
use ferron_http::{HttpContext, HttpResponse};
use ferron_observability::CompositeEventSink;
use http::StatusCode;
use http::header::{self, HeaderName, HeaderValue};
use http_body_util::{BodyExt as _, Full};

use super::DynamicCompressionStage;

const PAGE: &[u8] = b"<!doctype html><html><body><main>First article</main></body></html>";

type Body = http_body_util::combinators::UnsyncBoxBody<Bytes, io::Error>;

/// Runs the request half of the stage, with `dynamic_compressed` on, for a
/// request with `request_headers`, and returns the stage and the context
/// as the next stage sees them.
fn request_through_stage(
    request_headers: &[(&str, &str)],
) -> (DynamicCompressionStage, HttpContext) {
    // No `compression_dictionary`: plain dynamic compression only.
    let stage = DynamicCompressionStage::new(Arc::new(arc_swap::ArcSwap::from_pointee(
        crate::dictionary::DictionaryTable::default(),
    )));
    let block = Arc::new(ServerConfigurationBlock {
        directives: Arc::new(
            std::iter::once((
                "dynamic_compressed".to_owned(),
                vec![ServerConfigurationDirectiveEntry::default()],
            ))
            .collect(),
        ),
        ..ServerConfigurationBlock::default()
    });
    let mut request = http::Request::builder().uri("/page");
    for (name, value) in request_headers {
        request = request.header(*name, *value);
    }
    let mut ctx = HttpContext::default();
    ctx.req = Some(request.body(empty_body()).unwrap());
    ctx.events = CompositeEventSink::new(Vec::new());
    let mut configuration = LayeredConfiguration::new();
    configuration.add_layer(block);
    ctx.configuration = configuration;
    assert_eq!(
        block_on(stage.run(&mut ctx)).unwrap(),
        StageOutcome::Continue
    );
    (stage, ctx)
}

/// The `If-None-Match` lines the backend receives for a request with
/// `request_headers`.
fn forwarded_if_none_match(request_headers: &[(&str, &str)]) -> Vec<Vec<u8>> {
    let (_stage, ctx) = request_through_stage(request_headers);
    ctx.req
        .unwrap()
        .headers()
        .get_all(header::IF_NONE_MATCH)
        .iter()
        .map(|value| value.as_bytes().to_vec())
        .collect()
}

/// Runs the stage for a request with `request_headers` around a `text/html`
/// response with `status`, the `"v1"` entity tag and `response_headers`.
fn respond(
    request_headers: &[(&str, &str)],
    status: StatusCode,
    response_headers: &[(&str, HeaderValue)],
) -> http::Response<Body> {
    let (stage, mut ctx) = request_through_stage(request_headers);

    let mut response = http::Response::new(
        Full::new(Bytes::from_static(PAGE))
            .map_err(|never| match never {})
            .boxed_unsync(),
    );
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
    headers.insert(header::ETAG, HeaderValue::from_static("\"v1\""));
    headers.insert(header::CONTENT_LENGTH, HeaderValue::from(PAGE.len()));
    // A name's first entry replaces the default above; later entries add
    // lines, so a test can send a field on several lines.
    let mut sent = Vec::new();
    for (name, value) in response_headers {
        let name = HeaderName::from_bytes(name.as_bytes()).unwrap();
        if sent.contains(&name) {
            headers.append(name, value.clone());
        } else {
            headers.insert(name.clone(), value.clone());
            sent.push(name);
        }
    }
    ctx.res = Some(HttpResponse::Custom(response));
    block_on(stage.run_inverse(&mut ctx)).unwrap();
    match ctx.res.take() {
        Some(HttpResponse::Custom(response)) => response,
        Some(_) | None => panic!("no custom response"),
    }
}

fn empty_body() -> Body {
    http_body_util::Empty::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    futures_executor::block_on(future)
}

fn etag(response: &http::Response<Body>) -> Option<&[u8]> {
    response
        .headers()
        .get(header::ETAG)
        .map(HeaderValue::as_bytes)
}

fn content_encoding(response: &http::Response<Body>) -> Option<&[u8]> {
    response
        .headers()
        .get(header::CONTENT_ENCODING)
        .map(HeaderValue::as_bytes)
}

#[test]
fn the_coding_suffix_goes_inside_the_etag_quotes() {
    // RFC 9110 section 8.8.3: entity-tag = [ "W/" ] DQUOTE *etagc DQUOTE.
    // The backend's tag is strong; the encoded one is weak (section 8.8.1:
    // compression on the fly can't promise identical bytes).
    for (coding, expected) in [
        ("gzip", &b"W/\"v1-dynamic-gzip\""[..]),
        ("br", &b"W/\"v1-dynamic-br\""[..]),
        ("zstd", &b"W/\"v1-dynamic-zstd\""[..]),
        ("deflate", &b"W/\"v1-dynamic-deflate\""[..]),
    ] {
        let response = respond(&[("accept-encoding", coding)], StatusCode::OK, &[]);
        assert_eq!(content_encoding(&response), Some(coding.as_bytes()));
        assert_eq!(etag(&response), Some(expected), "{coding}");
    }
    // A weak tag stays weak.
    let response = respond(
        &[("accept-encoding", "gzip")],
        StatusCode::OK,
        &[("etag", HeaderValue::from_static("W/\"v1\""))],
    );
    assert_eq!(etag(&response), Some(&b"W/\"v1-dynamic-gzip\""[..]));
}

#[test]
fn an_etag_with_obs_text_keeps_its_bytes() {
    // `obs-text` (bytes from 0x80) is valid in an entity tag; 0xE9 alone is
    // not UTF-8.
    let response = respond(
        &[("accept-encoding", "gzip")],
        StatusCode::OK,
        &[("etag", HeaderValue::from_bytes(b"\"v\xe91\"").unwrap())],
    );
    assert_eq!(etag(&response), Some(&b"W/\"v\xe91-dynamic-gzip\""[..]));
}

#[test]
fn each_coding_gets_its_own_entity_tag() {
    // RFC 9110 section 8.8.3: each content coding is a different
    // representation, so each needs its own entity tag, still quoted, and
    // weak (section 8.8.1) because the encoded bytes are not promised.
    let codings = ["gzip", "br", "deflate", "zstd"];
    let tags: Vec<Vec<u8>> = codings
        .iter()
        .map(|coding| {
            let response = respond(
                &[("accept-encoding", coding)],
                StatusCode::OK,
                &[("etag", HeaderValue::from_static("\"v1\""))],
            );
            assert_eq!(content_encoding(&response), Some(coding.as_bytes()));
            etag(&response).unwrap().to_vec()
        })
        .collect();
    for (coding, tag) in codings.iter().zip(&tags) {
        assert!(
            tag.starts_with(b"W/\"v1") && tag.ends_with(b"\""),
            "{coding}"
        );
        assert_ne!(tag.as_slice(), b"\"v1\"", "{coding}");
    }
    let distinct: std::collections::BTreeSet<&Vec<u8>> = tags.iter().collect();
    assert_eq!(distinct.len(), codings.len());
}

#[test]
fn an_etag_with_the_edge_etagc_bytes_is_kept() {
    // `etagc` starts at 0x21, skips 0x22 (`"`), runs to 0x7E, and takes all
    // of `obs-text` (0x80 to 0xFF).
    let response = respond(
        &[("accept-encoding", "gzip")],
        StatusCode::OK,
        &[("etag", HeaderValue::from_bytes(b"\"!#~\x80\xff\"").unwrap())],
    );
    assert_eq!(
        etag(&response),
        Some(&b"W/\"!#~\x80\xff-dynamic-gzip\""[..])
    );
}

#[test]
fn an_etag_that_is_not_an_entity_tag_is_dropped() {
    for value in [
        "v1",
        "\"release 1\"",
        "\"v\t1\"",
        "W/v1",
        "\"v1",
        "\"v\"1\"",
    ] {
        let response = respond(
            &[("accept-encoding", "gzip")],
            StatusCode::OK,
            &[("etag", HeaderValue::from_str(value).unwrap())],
        );
        assert_eq!(content_encoding(&response), Some(&b"gzip"[..]), "{value}");
        assert_eq!(etag(&response), None, "{value}");
    }
}

#[test]
fn an_identity_response_keeps_the_backend_etag() {
    // Control for the cases above: no coding, no change.
    let response = respond(&[("accept-encoding", "identity")], StatusCode::OK, &[]);
    assert_eq!(content_encoding(&response), None);
    assert_eq!(etag(&response), Some(&b"\"v1\""[..]));
}

#[test]
fn a_partial_response_is_passed_through_unencoded() {
    // RFC 9110 sections 14.4 and 15.3.7: `Content-Range` counts bytes of the
    // selected representation, which an added coding would change.
    let content_range = format!("bytes 0-{}/{}", PAGE.len() - 1, PAGE.len() * 2);
    let response = respond(
        &[("accept-encoding", "gzip, br, zstd"), ("range", "bytes=0-")],
        StatusCode::PARTIAL_CONTENT,
        &[(
            "content-range",
            HeaderValue::from_str(&content_range).unwrap(),
        )],
    );
    assert_eq!(response.status(), StatusCode::PARTIAL_CONTENT);
    assert_eq!(content_encoding(&response), None);
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_RANGE)
            .map(HeaderValue::as_bytes),
        Some(content_range.as_bytes())
    );
    assert_eq!(etag(&response), Some(&b"\"v1\""[..]));
    assert_eq!(
        response
            .headers()
            .get(header::CONTENT_LENGTH)
            .map(HeaderValue::as_bytes),
        Some(PAGE.len().to_string().as_bytes())
    );
    let body = block_on(response.into_body().collect()).unwrap().to_bytes();
    assert_eq!(body, PAGE);
}

#[test]
fn the_same_response_with_status_200_is_encoded() {
    // Control for the partial response: only the status differs. A server
    // may ignore `Range` and send 200, and that body is encoded as usual.
    let content_range = format!("bytes 0-{}/{}", PAGE.len() - 1, PAGE.len() * 2);
    let response = respond(
        &[("accept-encoding", "gzip, br, zstd"), ("range", "bytes=0-")],
        StatusCode::OK,
        &[(
            "content-range",
            HeaderValue::from_str(&content_range).unwrap(),
        )],
    );
    // Any of the offered codings satisfies the request (RFC 9110 section
    // 12.5.3); which one is Ferron's preference, not part of this rule.
    assert!(
        matches!(content_encoding(&response), Some(b"gzip" | b"br" | b"zstd")),
        "{:?}",
        content_encoding(&response)
    );
}

/// The body of `response`, decoded with its `Content-Encoding`.
fn decoded(response: http::Response<Body>) -> Vec<u8> {
    use async_compression::tokio::bufread::{BrotliDecoder, GzipDecoder, ZstdDecoder};
    use tokio_util::io::ReaderStream;

    let coding = content_encoding(&response).map(<[u8]>::to_vec);
    let body = block_on(response.into_body().collect()).unwrap().to_bytes();
    let reader = body.as_ref();
    match coding.as_deref() {
        Some(b"gzip") => read_all(ReaderStream::new(GzipDecoder::new(reader))),
        Some(b"br") => read_all(ReaderStream::new(BrotliDecoder::new(reader))),
        Some(b"zstd") => read_all(ReaderStream::new(ZstdDecoder::new(reader))),
        other => panic!("no decoder for {other:?}"),
    }
}

fn read_all(stream: impl futures_util::Stream<Item = io::Result<Bytes>>) -> Vec<u8> {
    use futures_util::TryStreamExt as _;

    block_on(
        stream.try_fold(Vec::new(), |mut decoded, chunk| async move {
            decoded.extend_from_slice(&chunk);
            Ok(decoded)
        }),
    )
    .unwrap()
}

/// Every coding a dictionary-aware client offers (RFC 9842 sections 4 and 5).
const DICTIONARY_CLIENT: [(&str, &str); 1] = [("accept-encoding", "gzip, br, zstd, dcb, dcz")];

#[test]
fn a_backend_encoded_response_passes_through_unchanged() {
    // RFC 9842 sections 4 and 5 define `dcb` and `dcz` as content codings.
    // The stage leaves any response that already has a `Content-Encoding`
    // alone, so a body a backend encoded reaches the client as sent.
    for coding in ["dcz", "dcb", "gzip"] {
        let response = respond(
            &DICTIONARY_CLIENT,
            StatusCode::OK,
            &[
                ("content-encoding", HeaderValue::from_static(coding)),
                (
                    "vary",
                    HeaderValue::from_static("Accept-Encoding, Available-Dictionary"),
                ),
            ],
        );
        assert_eq!(
            response
                .headers()
                .get_all(header::CONTENT_ENCODING)
                .iter()
                .count(),
            1
        );
        assert_eq!(content_encoding(&response), Some(coding.as_bytes()));
        assert_eq!(
            response
                .headers()
                .get_all(header::VARY)
                .iter()
                .map(HeaderValue::as_bytes)
                .collect::<Vec<_>>(),
            [&b"Accept-Encoding, Available-Dictionary"[..]]
        );
        assert_eq!(etag(&response), Some(&b"\"v1\""[..]));
        let body = block_on(response.into_body().collect()).unwrap().to_bytes();
        assert_eq!(body, PAGE);
    }
}

#[test]
fn the_same_response_without_a_content_encoding_is_encoded() {
    // Control for the pass-through test: the same request and response
    // without `Content-Encoding` reach the compression path. Which offered
    // coding Ferron picks is its preference, not part of this rule.
    let response = respond(
        &DICTIONARY_CLIENT,
        StatusCode::OK,
        &[(
            "vary",
            HeaderValue::from_static("Accept-Encoding, Available-Dictionary"),
        )],
    );
    assert!(
        matches!(content_encoding(&response), Some(b"gzip" | b"br" | b"zstd")),
        "{:?}",
        content_encoding(&response)
    );
    assert_eq!(decoded(response), PAGE);
}

#[test]
fn a_compressed_tag_reaches_the_backend_as_the_backend_tag() {
    // The client revalidates with the tag Ferron gave the compressed
    // response. The backend only knows its own tag, so it can answer 304
    // (RFC 9110 section 13.1.2) only if it gets that one, compared weakly.
    assert_eq!(
        forwarded_if_none_match(&[
            ("accept-encoding", "gzip"),
            ("if-none-match", "W/\"v1-dynamic-gzip\""),
        ]),
        [b"W/\"v1\"".to_vec()]
    );
    // Each coding's suffix, in a list with a tag Ferron did not make.
    assert_eq!(
        forwarded_if_none_match(&[
            ("accept-encoding", "gzip"),
            ("if-none-match", "W/\"a-dynamic-br\", \"b\""),
            (
                "if-none-match",
                "W/\"c-dynamic-zstd\", W/\"d-dynamic-deflate\""
            ),
        ]),
        [b"W/\"a\", \"b\", W/\"c\", W/\"d\"".to_vec()]
    );
}

#[test]
fn other_if_none_match_values_reach_the_backend_as_sent() {
    // Controls for the mapping above: tags Ferron did not make, `*`, a
    // strong tag that happens to end like a suffix (Ferron's are weak), and
    // a value that is not a tag list are all left alone.
    for value in [
        "\"v1\"",
        "W/\"v1\"",
        "*",
        "\"v1-dynamic-gzip\"",
        "W/\"v1-dynamic-lzma\"",
        "v1-dynamic-gzip",
    ] {
        assert_eq!(
            forwarded_if_none_match(&[("accept-encoding", "gzip"), ("if-none-match", value)]),
            [value.as_bytes().to_vec()],
            "{value}"
        );
    }
}

#[test]
fn a_backend_304_gets_the_compressed_tag_back() {
    // RFC 9110 section 15.4.5: a 304 carries the ETag and Vary a 200 would
    // have had, here the tag of the gzip representation the client holds.
    let response = respond(
        &[
            ("accept-encoding", "gzip"),
            ("if-none-match", "W/\"v1-dynamic-gzip\""),
        ],
        StatusCode::NOT_MODIFIED,
        &[],
    );
    assert_eq!(response.status(), StatusCode::NOT_MODIFIED);
    assert_eq!(etag(&response), Some(&b"W/\"v1-dynamic-gzip\""[..]));
    assert_eq!(
        response
            .headers()
            .get(header::VARY)
            .map(HeaderValue::as_bytes),
        Some(&b"Accept-Encoding"[..])
    );
    assert_eq!(content_encoding(&response), None);
}

#[test]
fn a_backend_304_for_the_backend_tag_is_passed_through() {
    // Control: the client revalidated with the backend's own tag, so the
    // 304 is about that representation and keeps its tag.
    let response = respond(
        &[("accept-encoding", "gzip"), ("if-none-match", "\"v1\"")],
        StatusCode::NOT_MODIFIED,
        &[],
    );
    assert_eq!(etag(&response), Some(&b"\"v1\""[..]));
    assert_eq!(response.headers().get(header::VARY), None);
}

#[test]
fn a_304_names_the_coding_the_client_would_get_now() {
    // The client holds both a br and a gzip copy and now prefers gzip only.
    let response = respond(
        &[
            ("accept-encoding", "gzip"),
            (
                "if-none-match",
                "W/\"v1-dynamic-br\", W/\"v1-dynamic-gzip\"",
            ),
        ],
        StatusCode::NOT_MODIFIED,
        &[],
    );
    assert_eq!(etag(&response), Some(&b"W/\"v1-dynamic-gzip\""[..]));
}

#[test]
fn a_no_transform_response_is_passed_through_unencoded() {
    // RFC 9111 section 5.2.2.6: an intermediary must not transform the
    // content of a response marked `no-transform`.
    for cache_control in [
        "no-transform",
        "max-age=60, NO-TRANSFORM",
        "private=\"a, b\", no-transform",
    ] {
        let response = respond(
            &[("accept-encoding", "gzip, br, zstd")],
            StatusCode::OK,
            &[("cache-control", HeaderValue::from_static(cache_control))],
        );
        assert_eq!(content_encoding(&response), None, "{cache_control}");
        assert_eq!(etag(&response), Some(&b"\"v1\""[..]), "{cache_control}");
        let body = block_on(response.into_body().collect()).unwrap().to_bytes();
        assert_eq!(body, PAGE, "{cache_control}");
    }
    // Inside a quoted string, `no-transform` is not a directive.
    let response = respond(
        &[("accept-encoding", "gzip")],
        StatusCode::OK,
        &[(
            "cache-control",
            HeaderValue::from_static("private=\"no-transform\""),
        )],
    );
    assert_eq!(content_encoding(&response), Some(&b"gzip"[..]));
}

#[test]
fn a_cache_control_field_that_cannot_be_read_whole_is_not_transformed() {
    // A malformed element may have been `no-transform` (here the quote is
    // never closed, so the rest of the line is unreadable). Skipping
    // compression is always allowed; compressing against `no-transform` is
    // not (RFC 9111 section 5.2.2.6).
    for cache_control in ["public, private=\"x, no-transform", "max age, public"] {
        let response = respond(
            &[("accept-encoding", "gzip")],
            StatusCode::OK,
            &[("cache-control", HeaderValue::from_static(cache_control))],
        );
        assert_eq!(content_encoding(&response), None, "{cache_control}");
    }
    // Control: the same directives, well formed, allow compression.
    let response = respond(
        &[("accept-encoding", "gzip")],
        StatusCode::OK,
        &[(
            "cache-control",
            HeaderValue::from_static("public, max-age=60"),
        )],
    );
    assert_eq!(content_encoding(&response), Some(&b"gzip"[..]));
}

fn vary(response: &http::Response<Body>) -> Vec<&[u8]> {
    response
        .headers()
        .get_all(header::VARY)
        .iter()
        .map(HeaderValue::as_bytes)
        .collect()
}

#[test]
fn an_identity_response_varies_on_accept_encoding() {
    // RFC 9110 section 12.5.5: `Accept-Encoding` chose this body too, so a
    // cache must not give it to clients that ask for a coding.
    for request_headers in [&[][..], &[("accept-encoding", "identity")]] {
        let response = respond(request_headers, StatusCode::OK, &[]);
        assert_eq!(content_encoding(&response), None);
        assert_eq!(vary(&response), [&b"Accept-Encoding"[..]]);
    }
}

#[test]
fn accept_encoding_is_added_to_vary_once() {
    // Already named, in any case and next to other names: not added again.
    let response = respond(
        &[("accept-encoding", "gzip")],
        StatusCode::OK,
        &[("vary", HeaderValue::from_static("Origin, accept-encoding"))],
    );
    assert_eq!(vary(&response), [&b"Origin, accept-encoding"[..]]);
    // `*` already varies on everything.
    let response = respond(
        &[("accept-encoding", "gzip")],
        StatusCode::OK,
        &[("vary", HeaderValue::from_static("*"))],
    );
    assert_eq!(vary(&response), [&b"*"[..]]);
    // A non-UTF-8 element doesn't stop Ferron from adding it.
    let response = respond(
        &[("accept-encoding", "gzip")],
        StatusCode::OK,
        &[("vary", HeaderValue::from_bytes(b"x-caf\xe9").unwrap())],
    );
    assert_eq!(content_encoding(&response), Some(&b"gzip"[..]));
    assert_eq!(vary(&response), [&b"x-caf\xe9, Accept-Encoding"[..]]);
}

#[test]
fn accept_encoding_joins_the_last_of_several_vary_lines() {
    // Ferron has always joined the name to the existing field. Every earlier
    // line is kept as sent and the name goes on the last one.
    let response = respond(
        &[("accept-encoding", "gzip")],
        StatusCode::OK,
        &[
            ("vary", HeaderValue::from_static("Origin")),
            ("vary", HeaderValue::from_static("Cookie")),
        ],
    );
    assert_eq!(
        vary(&response),
        [&b"Origin"[..], b"Cookie, Accept-Encoding"]
    );
}
