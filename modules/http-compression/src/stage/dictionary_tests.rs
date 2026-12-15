//! The stage with configured dictionaries, driven through `run` and
//! `run_inverse` as the pipeline drives it.

use std::collections::BTreeMap;
use std::io::{self, Read as _};
use std::sync::Arc;

use arc_swap::ArcSwap;
use base64::Engine as _;
use bytes::Bytes;
use ferron_compression_dictionary::{DictionaryCoding, DictionaryHash};
use ferron_core::config::layer::LayeredConfiguration;
use ferron_core::config::{
    ServerConfiguration, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
    ServerConfigurationValue,
};
use ferron_core::pipeline::{Stage as _, StageOutcome};
use ferron_http::{HttpContext, HttpResponse};
use ferron_observability::{CompositeEventSink, TraceAttributeValue};
use http::header::{self, HeaderName, HeaderValue};
use http_body_util::{BodyExt as _, Full};

use super::{DictionaryServingStage, DynamicCompressionStage};
use crate::dictionary::{DIRECTIVE, DictionaryTable};

const TEMPLATE: &[u8] = b"<!doctype html><html><head><title>Articles</title>\
    <link rel=stylesheet href=/site.css></head><body><header>Site</header><main>";
const PAGE: &[u8] = b"<!doctype html><html><head><title>Articles</title>\
    <link rel=stylesheet href=/site.css></head><body><header>Site</header><main>\
    First article</main></body></html>";

struct Fixture {
    stage: DynamicCompressionStage,
    serving: DictionaryServingStage,
    block: Arc<ServerConfigurationBlock>,
    hash: DictionaryHash,
    _dir: tempfile::TempDir,
}

/// Whether the backend response states its length.
#[derive(Clone, Copy)]
enum BodyLength {
    Known,
    Unknown,
}

impl Fixture {
    fn new() -> Self {
        Self::with(TEMPLATE, true)
    }

    /// `dictionary` configured for `/articles/*`, with `dynamic_compressed`
    /// set to `compressed`.
    fn with(dictionary: &[u8], compressed: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("articles.dict");
        std::fs::write(&file, dictionary).unwrap();
        let string = |text: &str| ServerConfigurationValue::String(text.to_owned(), None);
        let block = Arc::new(ServerConfigurationBlock {
            directives: Arc::new(
                [
                    (
                        "dynamic_compressed".to_owned(),
                        vec![ServerConfigurationDirectiveEntry {
                            args: vec![ServerConfigurationValue::Boolean(compressed, None)],
                            ..ServerConfigurationDirectiveEntry::default()
                        }],
                    ),
                    (
                        DIRECTIVE.to_owned(),
                        vec![ServerConfigurationDirectiveEntry {
                            args: vec![string(file.to_str().unwrap()), string("/articles/*")],
                            ..ServerConfigurationDirectiveEntry::default()
                        }],
                    ),
                ]
                .into_iter()
                .collect(),
            ),
            ..ServerConfigurationBlock::default()
        });
        let config = ServerConfiguration {
            global_config: Arc::clone(&block),
            ports: BTreeMap::new(),
        };
        let table = Arc::new(ArcSwap::from_pointee(
            DictionaryTable::load(&config).unwrap(),
        ));
        Self {
            stage: DynamicCompressionStage::new(Arc::clone(&table)),
            serving: DictionaryServingStage::new(table),
            block,
            hash: DictionaryHash::of_content(dictionary),
            _dir: dir,
        }
    }

    /// `<directory>.dictionary/<content hash>-<first 16 hex digits of the
    /// pattern's SHA-256>`.
    fn url(&self) -> String {
        let pattern_hash = DictionaryHash::of_content(b"/articles/*").to_string();
        format!(
            "/articles/.dictionary/{}-{}",
            self.hash,
            &pattern_hash[..16]
        )
    }

    fn offer(&self) -> String {
        format!(
            ":{}:",
            base64::engine::general_purpose::STANDARD.encode(self.hash.as_bytes())
        )
    }

    fn context(&self, path: &str, headers: &[(&str, &str)], encrypted: bool) -> HttpContext {
        let mut builder = http::Request::builder().uri(path);
        for (name, value) in headers {
            builder = builder.header(*name, *value);
        }
        let mut ctx = HttpContext::default();
        ctx.req = Some(builder.body(empty_body()).unwrap());
        ctx.original_uri = Some(path.parse().unwrap());
        ctx.events = CompositeEventSink::new(Vec::new());
        let mut configuration = LayeredConfiguration::new();
        configuration.add_layer(Arc::clone(&self.block));
        ctx.configuration = configuration;
        ctx.encrypted = encrypted;
        ctx
    }

    /// Runs the stage around a backend response, as the pipeline does.
    fn respond(
        &self,
        ctx: &mut HttpContext,
        response_headers: &[(&str, &str)],
    ) -> http::Response<http_body_util::combinators::UnsyncBoxBody<Bytes, io::Error>> {
        let response_headers: Vec<(&str, HeaderValue)> = response_headers
            .iter()
            .map(|(name, value)| (*name, HeaderValue::from_str(value).unwrap()))
            .collect();
        self.respond_raw(ctx, http::StatusCode::OK, &response_headers)
    }

    /// [`Fixture::respond`] with header values that need not be text.
    fn respond_raw(
        &self,
        ctx: &mut HttpContext,
        status: http::StatusCode,
        response_headers: &[(&str, HeaderValue)],
    ) -> http::Response<http_body_util::combinators::UnsyncBoxBody<Bytes, io::Error>> {
        self.respond_with_length(ctx, status, response_headers, BodyLength::Known)
    }

    /// [`Fixture::respond_raw`], with or without `Content-Length`.
    fn respond_with_length(
        &self,
        ctx: &mut HttpContext,
        status: http::StatusCode,
        response_headers: &[(&str, HeaderValue)],
        length: BodyLength,
    ) -> http::Response<http_body_util::combinators::UnsyncBoxBody<Bytes, io::Error>> {
        assert_eq!(
            block_on(self.stage.run(ctx)).unwrap(),
            StageOutcome::Continue
        );
        let mut response = http::Response::new(
            Full::new(Bytes::from_static(PAGE))
                .map_err(|never| match never {})
                .boxed_unsync(),
        );
        *response.status_mut() = status;
        response
            .headers_mut()
            .insert(header::CONTENT_TYPE, HeaderValue::from_static("text/html"));
        response
            .headers_mut()
            .insert(header::ETAG, HeaderValue::from_static("\"v1\""));
        match length {
            BodyLength::Known => {
                response
                    .headers_mut()
                    .insert(header::CONTENT_LENGTH, HeaderValue::from(PAGE.len()));
            }
            BodyLength::Unknown => {}
        }
        for (name, value) in response_headers {
            response.headers_mut().insert(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                value.clone(),
            );
        }
        ctx.res = Some(HttpResponse::Custom(response));
        block_on(self.stage.run_inverse(ctx)).unwrap();
        match ctx.res.take() {
            Some(HttpResponse::Custom(response)) => response,
            Some(_) | None => panic!("no custom response"),
        }
    }
}

fn empty_body() -> http_body_util::combinators::UnsyncBoxBody<Bytes, io::Error> {
    http_body_util::Empty::new()
        .map_err(|never| match never {})
        .boxed_unsync()
}

fn block_on<F: std::future::Future>(future: F) -> F::Output {
    futures_executor::block_on(future)
}

fn body_bytes(
    response: http::Response<http_body_util::combinators::UnsyncBoxBody<Bytes, io::Error>>,
) -> Vec<u8> {
    block_on(response.into_body().collect())
        .unwrap()
        .to_bytes()
        .to_vec()
}

fn header_text(response: &http::Response<impl Sized>, name: HeaderName) -> Vec<String> {
    response
        .headers()
        .get_all(name)
        .iter()
        .map(|value| value.to_str().unwrap().to_owned())
        .collect()
}

fn vary_names(response: &http::Response<impl Sized>) -> Vec<String> {
    header_text(response, header::VARY)
        .iter()
        .flat_map(|vary| vary.split(',').map(|name| name.trim().to_ascii_lowercase()))
        .collect()
}

fn span_text(ctx: &mut HttpContext, name: &str) -> Option<String> {
    use ferron_http::span::HttpContextSpanExt as _;
    match ctx.get_span_attributes().get(name) {
        Some(TraceAttributeValue::String(value)) => Some(value.clone()),
        Some(_) | None => None,
    }
}

/// RFC 9842 section 6.2, plus the request headers the section 9.3.3 check
/// reads, `Origin` included.
const DICTIONARY_VARY: [&str; 5] = [
    "accept-encoding",
    "available-dictionary",
    "sec-fetch-mode",
    "sec-fetch-site",
    "origin",
];

#[test]
fn a_client_holding_the_dictionary_gets_dcz() {
    let fixture = Fixture::new();
    let offer = fixture.offer();
    let mut ctx = fixture.context(
        "/articles/1",
        &[
            ("available-dictionary", &offer),
            ("accept-encoding", "gzip, br, zstd, dcb, dcz"),
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "navigate"),
        ],
        true,
    );
    let response = fixture.respond(&mut ctx, &[]);
    assert_eq!(header_text(&response, header::CONTENT_ENCODING), ["dcz"]);
    // A distinct validator per coding and per dictionary.
    assert_eq!(
        header_text(&response, header::ETAG),
        [format!("W/\"v1-dynamic-dcz-{}\"", fixture.hash)]
    );
    assert!(response.headers().get(header::CONTENT_LENGTH).is_none());
    // RFC 9842 section 6.2, plus the headers section 9.3.3 reads.
    assert_eq!(vary_names(&response), DICTIONARY_VARY);
    assert_eq!(
        header_text(&response, header::LINK),
        [format!(
            "<{}>; rel=\"compression-dictionary\"",
            fixture.url()
        )]
    );
    assert_eq!(
        span_text(&mut ctx, "ferron.compression.algorithm").as_deref(),
        Some("dcz")
    );
    assert_eq!(
        span_text(&mut ctx, "ferron.compression.dictionary_hash"),
        Some(fixture.hash.to_string())
    );

    let stream = body_bytes(response);
    let header = DictionaryCoding::Zstandard.header(&fixture.hash);
    let compressed = stream.strip_prefix(header.as_slice()).expect("dcz header");
    let mut zstd_reader =
        zstd::stream::read::Decoder::with_ref_prefix(compressed, TEMPLATE).unwrap();
    let mut decoded = Vec::new();
    zstd_reader.read_to_end(&mut decoded).unwrap();
    assert_eq!(decoded, PAGE);
}

#[test]
fn the_client_weight_can_choose_dcb() {
    let fixture = Fixture::new();
    let offer = fixture.offer();
    let mut ctx = fixture.context(
        "/articles/1",
        &[
            ("available-dictionary", &offer),
            ("accept-encoding", "dcz;q=0.5, dcb"),
        ],
        true,
    );
    let response = fixture.respond(&mut ctx, &[]);
    assert_eq!(header_text(&response, header::CONTENT_ENCODING), ["dcb"]);
    assert_eq!(
        header_text(&response, header::ETAG),
        [format!("W/\"v1-dynamic-dcb-{}\"", fixture.hash)]
    );
}

#[test]
fn a_client_without_the_dictionary_gets_the_link_and_plain_compression() {
    let fixture = Fixture::new();
    let mut ctx = fixture.context(
        "/articles/1",
        &[("accept-encoding", "gzip, br, zstd")],
        true,
    );
    let response = fixture.respond(&mut ctx, &[]);
    assert_eq!(header_text(&response, header::CONTENT_ENCODING), ["zstd"]);
    assert_eq!(
        header_text(&response, header::ETAG),
        ["W/\"v1-dynamic-zstd\""]
    );
    assert_eq!(
        header_text(&response, header::LINK),
        [format!(
            "<{}>; rel=\"compression-dictionary\"",
            fixture.url()
        )]
    );
    assert_eq!(vary_names(&response), DICTIONARY_VARY);
    assert_eq!(
        span_text(&mut ctx, "ferron.compression.dictionary_skip"),
        None
    );
}

#[test]
fn an_etag_that_cannot_take_the_suffix_is_dropped() {
    let fixture = Fixture::new();
    let mut ctx = fixture.context("/articles/1", &[("accept-encoding", "gzip")], true);
    let response = fixture.respond(&mut ctx, &[("etag", "v1")]);
    assert_eq!(header_text(&response, header::CONTENT_ENCODING), ["gzip"]);
    assert!(response.headers().get(header::ETAG).is_none());
}

#[test]
fn an_etag_with_obs_text_keeps_its_bytes_and_gets_the_suffix() {
    let fixture = Fixture::new();
    let mut ctx = fixture.context("/articles/1", &[("accept-encoding", "gzip")], true);
    // 0xE9 alone: `obs-text`, valid in an entity tag, not UTF-8.
    let etag = HeaderValue::from_bytes(b"\"v\xe91\"").unwrap();
    let response = fixture.respond_raw(&mut ctx, http::StatusCode::OK, &[("etag", etag)]);
    assert_eq!(header_text(&response, header::CONTENT_ENCODING), ["gzip"]);
    assert_eq!(
        response
            .headers()
            .get(header::ETAG)
            .map(HeaderValue::as_bytes),
        Some(&b"W/\"v\xe91-dynamic-gzip\""[..])
    );
}

#[test]
fn a_partial_response_is_passed_through_unencoded() {
    // RFC 9110 sections 14.4 and 15.3.7: `Content-Range` counts bytes of the
    // selected representation, which an added coding would change.
    let fixture = Fixture::new();
    let offer = fixture.offer();
    let content_range = format!("bytes 0-{}/{}", PAGE.len() - 1, PAGE.len() * 2);
    // With a dictionary offer, and with plain codings only.
    for accept in ["gzip, br, zstd, dcb, dcz", "gzip"] {
        let mut ctx = fixture.context(
            "/articles/1",
            &[
                ("available-dictionary", &offer),
                ("accept-encoding", accept),
                ("range", "bytes=0-"),
            ],
            true,
        );
        let response = fixture.respond_raw(
            &mut ctx,
            http::StatusCode::PARTIAL_CONTENT,
            &[(
                "content-range",
                HeaderValue::from_str(&content_range).unwrap(),
            )],
        );
        assert_eq!(response.status(), http::StatusCode::PARTIAL_CONTENT);
        assert!(
            response.headers().get(header::CONTENT_ENCODING).is_none(),
            "{accept}"
        );
        assert_eq!(
            header_text(&response, header::CONTENT_RANGE),
            std::slice::from_ref(&content_range)
        );
        assert_eq!(header_text(&response, header::ETAG), ["\"v1\""]);
        assert_eq!(
            header_text(&response, header::CONTENT_LENGTH),
            [PAGE.len().to_string()]
        );
        assert_eq!(body_bytes(response), PAGE, "{accept}");
    }
}

#[test]
fn a_no_transform_response_is_passed_through_unencoded() {
    // RFC 9111 section 5.2.2.6: a proxy must not change the content of a
    // response that carries `Cache-Control: no-transform`.
    let fixture = Fixture::new();
    let offer = fixture.offer();
    for cache_control in ["no-transform", "public, max-age=60, No-Transform"] {
        // With a dictionary offer, and with plain codings only.
        for accept in ["gzip, br, zstd, dcb, dcz", "gzip"] {
            let mut ctx = fixture.context(
                "/articles/1",
                &[
                    ("available-dictionary", &offer),
                    ("accept-encoding", accept),
                ],
                true,
            );
            let response = fixture.respond_raw(
                &mut ctx,
                http::StatusCode::OK,
                &[("cache-control", HeaderValue::from_static(cache_control))],
            );
            assert!(
                response.headers().get(header::CONTENT_ENCODING).is_none(),
                "{cache_control} / {accept}"
            );
            assert_eq!(header_text(&response, header::ETAG), ["\"v1\""]);
            assert_eq!(
                header_text(&response, header::CONTENT_LENGTH),
                [PAGE.len().to_string()]
            );
            assert_eq!(body_bytes(response), PAGE, "{cache_control} / {accept}");
        }
    }
}

/// Request headers, response headers and the logged skip reason.
type RefusalCase<'a> = (&'a [(&'a str, &'a str)], &'a [(&'a str, &'a str)], &'a str);

#[test]
fn each_refused_offer_falls_back_and_logs_why() {
    let fixture = Fixture::new();
    let offer = fixture.offer();
    let other_offer = format!(
        ":{}:",
        base64::engine::general_purpose::STANDARD
            .encode(DictionaryHash::of_content(b"other").as_bytes())
    );
    let cases: [RefusalCase<'_>; 4] = [
        (
            // Not a 32-byte sf-binary (RFC 9842 section 2.2).
            &[
                ("available-dictionary", ":bad:"),
                ("accept-encoding", "zstd, dcz"),
            ],
            &[],
            "malformed",
        ),
        (
            &[
                ("available-dictionary", &other_offer),
                ("accept-encoding", "zstd, dcz"),
            ],
            &[],
            "unknown_dictionary",
        ),
        (
            &[
                ("available-dictionary", &offer),
                ("accept-encoding", "zstd, dcz"),
                ("sec-fetch-site", "cross-site"),
                ("sec-fetch-mode", "cors"),
                ("origin", "https://other.example"),
            ],
            &[],
            "cross_origin",
        ),
        (
            &[
                ("available-dictionary", &offer),
                ("accept-encoding", "zstd"),
            ],
            &[],
            "encoding_not_accepted",
        ),
    ];
    for (request, response_headers, reason) in cases {
        let mut ctx = fixture.context("/articles/1", request, true);
        let response = fixture.respond(&mut ctx, response_headers);
        assert_eq!(
            header_text(&response, header::CONTENT_ENCODING),
            ["zstd"],
            "{reason}"
        );
        assert_eq!(
            span_text(&mut ctx, "ferron.compression.dictionary_skip").as_deref(),
            Some(reason)
        );
    }
}

#[test]
fn a_cross_origin_cors_request_the_response_allows_gets_dcz() {
    // RFC 9842 section 9.3.3: the response's Access-Control-Allow-Origin
    // decides. Paired with the refusal in the test above.
    let fixture = Fixture::new();
    let offer = fixture.offer();
    let mut ctx = fixture.context(
        "/articles/1",
        &[
            ("available-dictionary", &offer),
            ("accept-encoding", "dcz"),
            ("sec-fetch-site", "cross-site"),
            ("sec-fetch-mode", "cors"),
            ("origin", "https://app.example"),
        ],
        true,
    );
    let response = fixture.respond(
        &mut ctx,
        &[("access-control-allow-origin", "https://app.example")],
    );
    assert_eq!(header_text(&response, header::CONTENT_ENCODING), ["dcz"]);
}

#[test]
fn other_paths_and_plain_http_get_nothing_from_the_dictionary() {
    let fixture = Fixture::new();
    let offer = fixture.offer();
    let request = [
        ("available-dictionary", offer.as_str()),
        ("accept-encoding", "zstd, dcz"),
    ];
    for (path, encrypted) in [("/shop/1", true), ("/articles/1", false)] {
        let mut ctx = fixture.context(path, &request, encrypted);
        let response = fixture.respond(&mut ctx, &[]);
        assert_eq!(
            header_text(&response, header::CONTENT_ENCODING),
            ["zstd"],
            "{path} {encrypted}"
        );
        assert!(response.headers().get(header::LINK).is_none(), "{path}");
        assert_eq!(vary_names(&response), ["accept-encoding"], "{path}");
    }
}

#[test]
fn an_already_encoded_response_is_left_alone() {
    let fixture = Fixture::new();
    let offer = fixture.offer();
    let mut ctx = fixture.context(
        "/articles/1",
        &[("available-dictionary", &offer), ("accept-encoding", "dcz")],
        true,
    );
    let response = fixture.respond(&mut ctx, &[("content-encoding", "br")]);
    assert_eq!(header_text(&response, header::CONTENT_ENCODING), ["br"]);
    assert!(response.headers().get(header::LINK).is_none());
}

#[test]
fn the_dictionary_is_served_at_its_url_over_https_only() {
    let fixture = Fixture::new();
    let mut ctx = fixture.context(&fixture.url(), &[("accept-encoding", "identity")], true);
    // The compression stage passes the request on; the serving stage
    // answers and stops the pipeline.
    assert_eq!(
        block_on(fixture.stage.run(&mut ctx)).unwrap(),
        StageOutcome::Continue
    );
    assert!(ctx.res.is_none());
    assert_eq!(
        block_on(fixture.serving.run(&mut ctx)).unwrap(),
        StageOutcome::Stop
    );
    block_on(fixture.stage.run_inverse(&mut ctx)).unwrap();
    let Some(HttpResponse::Custom(response)) = ctx.res.take() else {
        panic!("no dictionary response");
    };
    assert_eq!(response.status(), http::StatusCode::OK);
    assert_eq!(
        header_text(&response, HeaderName::from_static("use-as-dictionary")),
        [r#"match="/articles/*""#]
    );
    assert!(response.headers().get(header::LINK).is_none());
    assert_eq!(body_bytes(response), TEMPLATE);

    let mut plain = fixture.context(&fixture.url(), &[], false);
    assert_eq!(
        block_on(fixture.serving.run(&mut plain)).unwrap(),
        StageOutcome::Continue
    );
    assert!(plain.res.is_none());
}

#[test]
fn the_dictionary_response_itself_gets_plain_compression() {
    let fixture = Fixture::new();
    let mut ctx = fixture.context(&fixture.url(), &[("accept-encoding", "gzip")], true);
    assert_eq!(
        block_on(fixture.stage.run(&mut ctx)).unwrap(),
        StageOutcome::Continue
    );
    assert_eq!(
        block_on(fixture.serving.run(&mut ctx)).unwrap(),
        StageOutcome::Stop
    );
    block_on(fixture.stage.run_inverse(&mut ctx)).unwrap();
    let Some(HttpResponse::Custom(response)) = ctx.res.take() else {
        panic!("no dictionary response");
    };
    assert_eq!(header_text(&response, header::CONTENT_ENCODING), ["gzip"]);
    assert!(response.headers().get(header::LINK).is_none());
    let mut decoded = Vec::new();
    flate2::read::GzDecoder::new(body_bytes(response).as_slice())
        .read_to_end(&mut decoded)
        .unwrap();
    assert_eq!(decoded, TEMPLATE);
}

#[test]
fn the_serving_stage_runs_after_the_stages_that_refuse_requests() {
    use ferron_core::registry::StageConstraint;
    let fixture = Fixture::new();
    let constraints = fixture.serving.constraints();
    let has = |after: bool, stage: &str| {
        constraints.iter().any(|constraint| match constraint {
            StageConstraint::After(name) => after && name == stage,
            StageConstraint::Before(name) => !after && name == stage,
        })
    };
    for stage in [
        "abuse_protection",
        "rate_limit",
        "basicauth",
        "forwarded_auth",
        "dynamic_compression",
    ] {
        assert!(has(true, stage), "after {stage}");
    }
    for stage in ["reverse_proxy", "fcgi_pass", "scgi", "cgi_inject"] {
        assert!(has(false, stage), "before {stage}");
    }
}

#[test]
fn an_identity_response_on_a_matching_path_still_varies() {
    let fixture = Fixture::new();
    let offer = fixture.offer();
    // The client accepts no coding, so the body goes out as is; a cache
    // must still not give it to a client that would get dcz or zstd.
    let mut ctx = fixture.context(
        "/articles/1",
        &[
            ("available-dictionary", offer.as_str()),
            ("accept-encoding", "identity"),
        ],
        true,
    );
    let response = fixture.respond(&mut ctx, &[]);
    assert!(response.headers().get(header::CONTENT_ENCODING).is_none());
    assert_eq!(vary_names(&response), DICTIONARY_VARY);
    assert_eq!(body_bytes(response), PAGE);

    // Off the pattern, only Accept-Encoding chose the body.
    let mut ctx = fixture.context("/shop/1", &[("accept-encoding", "identity")], true);
    let response = fixture.respond(&mut ctx, &[]);
    assert!(response.headers().get(header::CONTENT_ENCODING).is_none());
    assert_eq!(vary_names(&response), ["accept-encoding"]);
}

#[test]
fn two_origins_get_different_codings_and_the_response_varies_on_origin() {
    let fixture = Fixture::new();
    let offer = fixture.offer();
    let allowed = [("access-control-allow-origin", "https://app.example")];
    let mut codings = Vec::new();
    for origin in ["https://app.example", "https://other.example"] {
        let mut ctx = fixture.context(
            "/articles/1",
            &[
                ("available-dictionary", offer.as_str()),
                ("accept-encoding", "zstd, dcz"),
                ("sec-fetch-site", "cross-site"),
                ("sec-fetch-mode", "cors"),
                ("origin", origin),
            ],
            true,
        );
        let response = fixture.respond(&mut ctx, &allowed);
        assert_eq!(vary_names(&response), DICTIONARY_VARY, "{origin}");
        codings.push(header_text(&response, header::CONTENT_ENCODING));
    }
    assert_eq!(codings, [["dcz"], ["zstd"]]);
}

#[test]
fn a_body_of_unknown_length_gets_a_window_for_the_dictionarys_length() {
    // A 630-byte dictionary. With the 160-byte page's Content-Length, the
    // window covers 790 bytes: 2^10, the smallest Zstandard window. Without
    // it, the stage assumes content as long as the dictionary: 1,260 bytes,
    // so 2^11.
    let dictionary = TEMPLATE.repeat(5);
    assert_eq!((dictionary.len(), PAGE.len()), (630, 160));
    let fixture = Fixture::with(&dictionary, true);
    let offer = fixture.offer();
    for (length, expected_window_log) in [(BodyLength::Known, 10), (BodyLength::Unknown, 11)] {
        let mut ctx = fixture.context(
            "/articles/1",
            &[("available-dictionary", &offer), ("accept-encoding", "dcz")],
            true,
        );
        let response = fixture.respond_with_length(&mut ctx, http::StatusCode::OK, &[], length);
        assert_eq!(header_text(&response, header::CONTENT_ENCODING), ["dcz"]);
        let stream = body_bytes(response);
        let header = DictionaryCoding::Zstandard.header(&fixture.hash);
        let frame = stream.strip_prefix(header.as_slice()).expect("dcz header");
        // RFC 8878 section 3.1.1.1: the magic number, the
        // Frame_Header_Descriptor and, with Single_Segment_flag (bit 5)
        // clear, the Window_Descriptor, whose upper 5 bits are the
        // exponent: windowLog = 10 + exponent.
        let [0x28, 0xb5, 0x2f, 0xfd, descriptor, window, ..] = *frame else {
            panic!("not a Zstandard frame: {frame:02x?}");
        };
        assert_eq!(descriptor & 0x20, 0, "single segment");
        assert_eq!(window & 0x07, 0, "a window that is a power of two");
        assert_eq!(10 + u32::from(window >> 3), expected_window_log);
        let mut decoded = Vec::new();
        zstd::stream::read::Decoder::with_ref_prefix(frame, dictionary.as_slice())
            .unwrap()
            .read_to_end(&mut decoded)
            .unwrap();
        assert_eq!(decoded, PAGE);
    }
}

#[test]
fn the_dictionary_is_not_served_while_dynamic_compression_is_off() {
    for (compressed, served) in [(true, true), (false, false)] {
        let fixture = Fixture::with(TEMPLATE, compressed);
        let mut ctx = fixture.context(&fixture.url(), &[], true);
        // The serving stage stops the pipeline only when it answers.
        assert_eq!(
            block_on(fixture.serving.run(&mut ctx)).unwrap(),
            if served {
                StageOutcome::Stop
            } else {
                StageOutcome::Continue
            },
            "dynamic_compressed {compressed}"
        );
        assert_eq!(ctx.res.is_some(), served, "dynamic_compressed {compressed}");
    }
}

#[test]
fn a_delta_tag_reaches_the_backend_as_the_backend_tag() {
    // The client revalidates a delta with the tag Ferron gave it. The
    // backend only knows its own tag (RFC 9110 section 13.1.2).
    let fixture = Fixture::new();
    for coding in DictionaryCoding::ALL {
        let sent = format!("W/\"v1-dynamic-{}-{}\"", coding.token(), fixture.hash);
        let mut ctx = fixture.context("/articles/1", &[("if-none-match", &sent)], true);
        assert_eq!(
            block_on(fixture.stage.run(&mut ctx)).unwrap(),
            StageOutcome::Continue
        );
        let request = ctx.req.as_ref().unwrap();
        assert_eq!(
            request.headers()[header::IF_NONE_MATCH],
            "W/\"v1\"",
            "{sent}"
        );
    }
    // A hash that is not 64 lowercase hexadecimal digits was not made by
    // Ferron.
    let short = format!("W/\"v1-dynamic-dcz-{}\"", &fixture.hash.to_string()[1..]);
    let upper = format!(
        "W/\"v1-dynamic-dcz-{}\"",
        fixture.hash.to_string().to_ascii_uppercase()
    );
    for sent in [short, upper] {
        let mut ctx = fixture.context("/articles/1", &[("if-none-match", &sent)], true);
        assert_eq!(
            block_on(fixture.stage.run(&mut ctx)).unwrap(),
            StageOutcome::Continue
        );
        let request = ctx.req.as_ref().unwrap();
        assert_eq!(request.headers()[header::IF_NONE_MATCH], sent.as_str());
    }
}

#[test]
fn a_backend_304_gets_the_delta_tag_back() {
    let fixture = Fixture::new();
    let offer = fixture.offer();
    let delta_tag = format!("W/\"v1-dynamic-dcz-{}\"", fixture.hash);
    // The client holds a zstd response too; it offers the dictionary, so a
    // 200 would be the delta.
    let tags = format!("W/\"v1-dynamic-zstd\", {delta_tag}");
    let mut ctx = fixture.context(
        "/articles/1",
        &[
            ("available-dictionary", &offer),
            ("accept-encoding", "gzip, br, zstd, dcb, dcz"),
            ("sec-fetch-site", "same-origin"),
            ("sec-fetch-mode", "navigate"),
            ("if-none-match", &tags),
        ],
        true,
    );
    let response = fixture.respond_raw(&mut ctx, http::StatusCode::NOT_MODIFIED, &[]);
    assert_eq!(response.status(), http::StatusCode::NOT_MODIFIED);
    assert_eq!(header_text(&response, header::ETAG), [delta_tag]);
    assert_eq!(vary_names(&response), DICTIONARY_VARY);
}

#[test]
fn a_304_names_the_plain_coding_when_the_request_gets_no_delta() {
    // The client holds both a delta and a zstd response, but no longer
    // offers the dictionary: a 200 would be zstd, so the 304 says so.
    let fixture = Fixture::new();
    let tags = format!(
        "W/\"v1-dynamic-dcz-{}\", W/\"v1-dynamic-zstd\"",
        fixture.hash
    );
    let mut ctx = fixture.context(
        "/articles/1",
        &[
            ("accept-encoding", "gzip, br, zstd, dcb, dcz"),
            ("if-none-match", &tags),
        ],
        true,
    );
    let response = fixture.respond_raw(&mut ctx, http::StatusCode::NOT_MODIFIED, &[]);
    assert_eq!(
        header_text(&response, header::ETAG),
        ["W/\"v1-dynamic-zstd\""]
    );
    assert_eq!(vary_names(&response), DICTIONARY_VARY);
}
