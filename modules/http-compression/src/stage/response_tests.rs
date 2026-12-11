//! The stage driven through `run` and `run_inverse` around a backend
//! response, as the pipeline drives it.

use std::io;
use std::sync::Arc;

use bytes::Bytes;
use ferron_core::config::layer::LayeredConfiguration;
use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationDirectiveEntry};
use ferron_core::pipeline::Stage as _;
use ferron_http::{HttpContext, HttpResponse};
use ferron_observability::CompositeEventSink;
use http::header::{self, HeaderName, HeaderValue};
use http::StatusCode;
use http_body_util::{BodyExt as _, Full};

use super::DynamicCompressionStage;

const PAGE: &[u8] = b"<!doctype html><html><body><main>First article</main></body></html>";

type Body = http_body_util::combinators::UnsyncBoxBody<Bytes, io::Error>;

/// Runs the stage for a request with `request_headers` around a `text/html`
/// response with `status`, the `"v1"` entity tag and `response_headers`.
fn respond(
    request_headers: &[(&str, &str)],
    status: StatusCode,
    response_headers: &[(&str, HeaderValue)],
) -> http::Response<Body> {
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
    assert!(block_on(stage.run(&mut ctx)).unwrap());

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
    for (name, value) in response_headers {
        headers.insert(
            HeaderName::from_bytes(name.as_bytes()).unwrap(),
            value.clone(),
        );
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
    // Control for the partial response: only the status differs.
    let response = respond(
        &[("accept-encoding", "gzip, br, zstd")],
        StatusCode::OK,
        &[],
    );
    assert_eq!(content_encoding(&response), Some(&b"zstd"[..]));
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
