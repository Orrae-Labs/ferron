//! RFC 9842 dictionary compression of proxied responses by the dynamic
//! compression module, over HTTPS with HTTP/1.1, HTTP/2 and HTTP/3.
//!
//! The backend echoes a request header, so each test chooses the response
//! body. The dictionary is a page template and the body is the same template
//! with one edited span, as a server-rendered page would be.

use std::io::Write;

use base64::Engine;
use http::{HeaderMap, StatusCode, Version};
use sha2::{Digest, Sha256};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

use crate::client::{assert_dictionary_vary, client, decode, get, get_h3, header, hex, script};
use crate::common;

/// The backend route that answers with the value of the `x-page` header.
const PAGE_PATH: &str = "/echo-header?name=x-page";
const PATTERN: &str = "/echo-*";

/// Header-safe text: [`script`] output with its line breaks as spaces and
/// no trailing space, which a header value would lose.
fn template(seed: u64, len: usize) -> Vec<u8> {
    let mut text: Vec<u8> = script(seed, len)
        .into_iter()
        .map(|byte| if byte == b'\n' { b' ' } else { byte })
        .collect();
    while text.last() == Some(&b' ') {
        text.pop();
    }
    text
}

/// `<directory>.dictionary/<content hash>-<first 16 hex digits of the
/// pattern's SHA-256>`.
fn dictionary_path(directory: &str, hash: &[u8], pattern: &str) -> String {
    let pattern_hash = hex(&Sha256::digest(pattern.as_bytes()));
    format!(
        "{directory}.dictionary/{}-{}",
        hex(hash),
        &pattern_hash[..16]
    )
}

/// RFC 9842 section 6.2 and section 9.3.3 headers, plus `Origin`, which the
/// dynamic check compares with `Access-Control-Allow-Origin`.
fn assert_dynamic_vary(headers: &HeaderMap) {
    assert_dictionary_vary(headers);
    let vary = header(headers, "vary").to_ascii_lowercase();
    assert!(vary.split(", ").any(|name| name == "origin"), "{vary}");
}

struct Fixture {
    ferron: ContainerAsync<GenericImage>,
    _backend: ContainerAsync<GenericImage>,
    _config: tempfile::NamedTempFile,
    _dictionary_file: tempfile::NamedTempFile,
    _cert: tempfile::NamedTempFile,
    _key: tempfile::NamedTempFile,
    dictionary: Vec<u8>,
    page: Vec<u8>,
    /// SHA-256 of `dictionary`.
    hash: Vec<u8>,
}

impl Fixture {
    async fn new(test_name: &str) -> Self {
        Self::with_https_directives(test_name, "").await
    }

    /// Like [`Fixture::new`], with `extra` added to the HTTPS host block.
    async fn with_https_directives(test_name: &str, extra: &str) -> Self {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let dictionary = template(5, 6000);
        let mut page = dictionary.clone();
        page.splice(3000..3040, b"<h1>Second article</h1>".iter().copied());
        let hash = Sha256::digest(&dictionary).to_vec();
        let mut dictionary_file = common::create_temp_file();
        dictionary_file
            .as_file_mut()
            .write_all(&dictionary)
            .unwrap();

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let mut cert_file = common::create_temp_file();
        cert_file
            .as_file_mut()
            .write_all(cert.cert.pem().as_bytes())
            .unwrap();
        let mut key_file = common::create_temp_file();
        key_file
            .as_file_mut()
            .write_all(cert.signing_key.serialize_pem().as_bytes())
            .unwrap();

        let mut config = common::create_temp_file();
        config
            .as_file_mut()
            .write_all(
                format!(
                    r#"
*:80 {{
  dynamic_compressed
  compression_dictionary "/etc/ferron.dict" "{PATTERN}"
  proxy "http://backend:3000"
}}

*:443 {{
  tls {{
    provider manual
    cert "/etc/cert.pem"
    key "/etc/key.pem"
  }}
  http {{
    protocols "h1" "h2" "h3"
  }}
  dynamic_compressed
  compression_dictionary "/etc/ferron.dict" "{PATTERN}"
  proxy "http://backend:3000"
{extra}
}}
"#
                )
                .as_bytes(),
            )
            .unwrap();

        let network = format!("e2e-test-dictionary-dynamic-{test_name}");
        let backend = common::build_backend_image()
            .await
            .unwrap()
            .with_exposed_port(ContainerPort::Tcp(3000))
            .with_wait_for(WaitFor::Http(Box::new(
                HttpWaitStrategy::new("/")
                    .with_port(ContainerPort::Tcp(3000))
                    .with_response_matcher(|_| true),
            )))
            .with_network(&network)
            .with_hostname("backend")
            .start()
            .await
            .unwrap();

        let ferron = common::build_ferron_image()
            .await
            .unwrap()
            .with_exposed_port(ContainerPort::Tcp(80))
            .with_exposed_port(ContainerPort::Tcp(443))
            .with_exposed_port(ContainerPort::Udp(443))
            .with_wait_for(WaitFor::Http(Box::new(
                HttpWaitStrategy::new("/")
                    .with_port(ContainerPort::Tcp(80))
                    .with_response_matcher(|_| true),
            )))
            .with_network(&network)
            .with_mount(Mount::bind_mount(
                config.path().to_string_lossy(),
                "/etc/ferron.conf",
            ))
            .with_mount(Mount::bind_mount(
                dictionary_file.path().to_string_lossy(),
                "/etc/ferron.dict",
            ))
            .with_mount(Mount::bind_mount(
                cert_file.path().to_string_lossy(),
                "/etc/cert.pem",
            ))
            .with_mount(Mount::bind_mount(
                key_file.path().to_string_lossy(),
                "/etc/key.pem",
            ))
            .start()
            .await
            .unwrap();

        Self {
            ferron,
            _backend: backend,
            _config: config,
            _dictionary_file: dictionary_file,
            _cert: cert_file,
            _key: key_file,
            dictionary,
            page,
            hash,
        }
    }

    fn page_header(&self) -> (&'static str, String) {
        ("x-page", String::from_utf8(self.page.clone()).unwrap())
    }

    fn offer(&self) -> (&'static str, String) {
        (
            "available-dictionary",
            format!(
                ":{}:",
                base64::engine::general_purpose::STANDARD.encode(&self.hash)
            ),
        )
    }

    fn dictionary_path(&self) -> String {
        dictionary_path("/", &self.hash, PATTERN)
    }

    async fn base_url(&self, scheme: &str, port: u16) -> String {
        let port = self
            .ferron
            .get_host_port_ipv4(ContainerPort::Tcp(port))
            .await
            .unwrap();
        format!("{scheme}://localhost:{port}")
    }

    /// The backend's ETag for the page, from a response with no coding.
    async fn identity_etag(&self) -> String {
        let url = format!("{}{PAGE_PATH}", self.base_url("https", 443).await);
        let headers = [
            self.page_header(),
            ("accept-encoding", "identity".to_string()),
        ];
        let (status, _, response, _) = get(&client(Version::HTTP_11), url, &headers).await;
        assert_eq!(status, StatusCode::OK);
        assert!(response.get("content-encoding").is_none());
        let etag = header(&response, "etag").to_string();
        assert!(etag.starts_with("W/\"") && etag.ends_with('"'), "{etag}");
        etag
    }

    /// `identity_etag` with `suffix` inside its quotes.
    fn encoded_etag(identity_etag: &str, suffix: &str) -> String {
        let tag = identity_etag
            .strip_suffix('"')
            .unwrap_or_else(|| panic!("{identity_etag}"));
        format!("{tag}{suffix}\"")
    }

    /// Asserts a `dcz` or `dcb` response: the headers RFC 9842 requires,
    /// a streamed body, and that the body decodes to the page.
    fn assert_delta(&self, token: &str, identity_etag: &str, headers: &HeaderMap, body: &[u8]) {
        assert_eq!(header(headers, "content-encoding"), token);
        assert_dynamic_vary(headers);
        assert_eq!(
            header(headers, "link"),
            format!(
                "<{}>; rel=\"compression-dictionary\"",
                self.dictionary_path()
            )
        );
        // One validator per coding and dictionary, inside the quotes.
        assert_eq!(
            header(headers, "etag"),
            Self::encoded_etag(
                identity_etag,
                &format!("-dynamic-{token}-{}", hex(&self.hash))
            )
        );
        // Encoded while streaming, so the length is not known up front.
        assert!(headers.get("content-length").is_none());
        assert_eq!(decode(token, body, &self.dictionary, &self.hash), self.page);
        // The page differs from the dictionary in one short span.
        assert!(body.len() < 200, "{}", body.len());
    }
}

#[tokio::test]
async fn dcz_over_http_1_1_and_http_2() {
    let fixture = Fixture::new("dcz-h1-h2").await;
    let identity_etag = fixture.identity_etag().await;
    let url = format!("{}{PAGE_PATH}", fixture.base_url("https", 443).await);
    let headers = [
        fixture.page_header(),
        fixture.offer(),
        ("accept-encoding", "gzip, br, zstd, dcb, dcz".to_string()),
    ];
    for version in [Version::HTTP_11, Version::HTTP_2] {
        let (status, served_version, response, body) =
            get(&client(version), url.clone(), &headers).await;
        assert_eq!(status, StatusCode::OK, "{version:?}");
        assert_eq!(served_version, version);
        fixture.assert_delta("dcz", &identity_etag, &response, &body);
    }
}

#[tokio::test]
async fn dcz_over_http_3() {
    let fixture = Fixture::new("dcz-h3").await;
    let identity_etag = fixture.identity_etag().await;
    let port = fixture
        .ferron
        .get_host_port_ipv4(ContainerPort::Udp(443))
        .await
        .unwrap();
    let headers = [
        fixture.page_header(),
        fixture.offer(),
        ("accept-encoding", "gzip, br, zstd, dcb, dcz".to_string()),
    ];
    let (status, response, body) = get_h3(port, PAGE_PATH, &headers).await;
    assert_eq!(status, StatusCode::OK);
    fixture.assert_delta("dcz", &identity_etag, &response, &body);
}

#[tokio::test]
async fn dcb_when_only_brotli_is_accepted() {
    let fixture = Fixture::new("dcb").await;
    let identity_etag = fixture.identity_etag().await;
    let url = format!("{}{PAGE_PATH}", fixture.base_url("https", 443).await);
    let headers = [
        fixture.page_header(),
        fixture.offer(),
        ("accept-encoding", "br, dcb".to_string()),
    ];
    let (status, _, response, body) = get(&client(Version::HTTP_11), url, &headers).await;
    assert_eq!(status, StatusCode::OK);
    fixture.assert_delta("dcb", &identity_etag, &response, &body);
}

#[tokio::test]
async fn requests_that_must_not_get_dictionary_compression_fall_back_to_zstd() {
    let fixture = Fixture::new("fallback").await;
    let identity_etag = fixture.identity_etag().await;
    let zstd_etag = Fixture::encoded_etag(&identity_etag, "-dynamic-zstd");
    let https = format!("{}{PAGE_PATH}", fixture.base_url("https", 443).await);
    let client = client(Version::HTTP_11);
    let page = fixture.page_header();
    let offer = fixture.offer();
    let accept = ("accept-encoding", "zstd, dcz".to_string());
    let unknown = (
        "available-dictionary",
        format!(
            ":{}:",
            base64::engine::general_purpose::STANDARD.encode([7_u8; 32])
        ),
    );
    let cases: [(&str, Vec<(&str, String)>); 3] = [
        (
            "unknown dictionary",
            vec![page.clone(), unknown, accept.clone()],
        ),
        (
            "cross-origin cors",
            vec![
                page.clone(),
                offer.clone(),
                accept.clone(),
                ("sec-fetch-site", "cross-site".to_string()),
                ("sec-fetch-mode", "cors".to_string()),
                ("origin", "https://other.example".to_string()),
            ],
        ),
        (
            "dcz refused with q=0",
            vec![
                page.clone(),
                offer.clone(),
                ("accept-encoding", "zstd, dcz;q=0".to_string()),
            ],
        ),
    ];
    for (case, headers) in cases {
        let (status, _, response, body) = get(&client, https.clone(), &headers).await;
        assert_eq!(status, StatusCode::OK, "{case}");
        assert_eq!(header(&response, "content-encoding"), "zstd", "{case}");
        assert_eq!(header(&response, "etag"), zstd_etag, "{case}");
        assert_dynamic_vary(&response);
        assert!(response.get("link").is_some(), "{case}");
        assert_eq!(
            zstd::decode_all(body.as_slice()).unwrap(),
            fixture.page,
            "{case}"
        );
    }
    // A client that accepts no coding gets the page as is, still keyed on
    // the negotiation headers.
    let identity = [
        page.clone(),
        offer.clone(),
        ("accept-encoding", "identity".to_string()),
    ];
    let (status, _, response, body) = get(&client, https.clone(), &identity).await;
    assert_eq!(status, StatusCode::OK);
    assert!(response.get("content-encoding").is_none());
    assert_eq!(header(&response, "etag"), identity_etag);
    assert_dynamic_vary(&response);
    assert_eq!(body, fixture.page);

    // Control: the same client and URL get dcz with a valid offer.
    let valid = [page.clone(), offer.clone(), accept.clone()];
    let (_, _, response, _) = get(&client, https, &valid).await;
    assert_eq!(header(&response, "content-encoding"), "dcz");

    // Plain HTTP gets ordinary compression and no dictionary headers.
    let http = format!("{}{PAGE_PATH}", fixture.base_url("http", 80).await);
    let (status, _, response, body) = get(&client, http, &valid).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header(&response, "content-encoding"), "zstd");
    assert_eq!(header(&response, "etag"), zstd_etag);
    assert!(response.get("link").is_none());
    assert_eq!(
        header(&response, "vary").to_ascii_lowercase(),
        "accept-encoding"
    );
    assert_eq!(zstd::decode_all(body.as_slice()).unwrap(), fixture.page);
}

#[tokio::test]
async fn a_proxied_partial_response_keeps_its_bytes_and_range() {
    let fixture = Fixture::new("partial").await;
    let url = format!(
        "{}/echo-header-range?name=x-page",
        fixture.base_url("https", 443).await
    );
    let client = client(Version::HTTP_11);
    let offer = [
        fixture.page_header(),
        fixture.offer(),
        ("accept-encoding", "gzip, br, zstd, dcb, dcz".to_string()),
    ];

    // Control: the same route without `Range` is dictionary-compressed.
    let (status, _, response, _) = get(&client, url.clone(), &offer).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header(&response, "content-encoding"), "dcz");

    let mut ranged = offer.to_vec();
    ranged.push(("range", "bytes=100-199".to_string()));
    let (status, _, response, body) = get(&client, url, &ranged).await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert!(response.get("content-encoding").is_none());
    assert_eq!(
        header(&response, "content-range"),
        format!("bytes 100-199/{}", fixture.page.len())
    );
    assert_eq!(body, &fixture.page[100..200]);
}

#[tokio::test]
async fn a_proxied_no_transform_response_keeps_its_bytes() {
    // RFC 9111 section 5.2.2.6 and RFC 9110 section 7.7: a proxy must not
    // change the content coding of a response marked `no-transform`.
    let fixture = Fixture::new("no-transform").await;
    let base = fixture.base_url("https", 443).await;
    let client = client(Version::HTTP_11);
    let offer = [
        fixture.page_header(),
        fixture.offer(),
        ("accept-encoding", "gzip, br, zstd, dcb, dcz".to_string()),
    ];
    let url = |cache_control: &str| {
        format!("{base}/echo-header-cache-control?name=x-page&cache_control={cache_control}")
    };

    // Control: the same route with another directive is dictionary-compressed.
    let (status, _, response, _) = get(&client, url("max-age%3D60"), &offer).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header(&response, "content-encoding"), "dcz");

    for cache_control in [
        "no-transform",
        "max-age%3D60%2C%20No-Transform",
        // `no-transform` after a quoted string holding a comma.
        "private%3D%22x%2C%20y%22%2C%20no-transform",
    ] {
        let (status, _, response, body) = get(&client, url(cache_control), &offer).await;
        assert_eq!(status, StatusCode::OK, "{cache_control}");
        assert!(
            response.get("content-encoding").is_none(),
            "{cache_control}"
        );
        assert_eq!(body, fixture.page, "{cache_control}");
    }

    // Inside a quoted string, `no-transform` is not a directive.
    let (_, _, response, _) = get(&client, url("private%3D%22no-transform%22"), &offer).await;
    assert_eq!(header(&response, "content-encoding"), "dcz");
}

#[tokio::test]
async fn a_delta_is_revalidated_through_the_backend() {
    // The client revalidates with the delta's tag. The backend gets its own
    // tag, answers 304, and the 304 carries the delta's tag again.
    let fixture = Fixture::new("revalidate").await;
    let identity_etag = fixture.identity_etag().await;
    let delta_etag = Fixture::encoded_etag(
        &identity_etag,
        &format!("-dynamic-dcz-{}", hex(&fixture.hash)),
    );
    let url = format!("{}{PAGE_PATH}", fixture.base_url("https", 443).await);
    let client = client(Version::HTTP_11);
    let offer = [
        fixture.page_header(),
        fixture.offer(),
        ("accept-encoding", "gzip, br, zstd, dcb, dcz".to_string()),
    ];
    let (status, _, response, _) = get(&client, url.clone(), &offer).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header(&response, "etag"), delta_etag);

    let mut revalidate = offer.to_vec();
    revalidate.push(("if-none-match", delta_etag.clone()));
    let (status, _, response, body) = get(&client, url, &revalidate).await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert_eq!(header(&response, "etag"), delta_etag);
    assert_dynamic_vary(&response);
    assert!(body.is_empty());
}

#[tokio::test]
async fn a_path_outside_the_pattern_gets_no_dictionary_headers() {
    let fixture = Fixture::new("outside").await;
    let url = format!("{}/", fixture.base_url("https", 443).await);
    let headers = [
        fixture.offer(),
        ("accept-encoding", "zstd, dcz".to_string()),
    ];
    let (status, _, response, body) = get(&client(Version::HTTP_11), url, &headers).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header(&response, "content-encoding"), "zstd");
    assert!(response.get("link").is_none());
    assert_eq!(
        header(&response, "vary").to_ascii_lowercase(),
        "accept-encoding"
    );
    assert_eq!(zstd::decode_all(body.as_slice()).unwrap(), b"Hello, World!");
}

#[tokio::test]
async fn the_dictionary_is_served_at_its_link_url_over_https_only() {
    let fixture = Fixture::new("serve").await;
    let client = client(Version::HTTP_11);
    let https = format!(
        "{}{}",
        fixture.base_url("https", 443).await,
        fixture.dictionary_path()
    );
    let (status, _, response, body) = get(&client, https, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        header(&response, "use-as-dictionary"),
        format!("match=\"{PATTERN}\"")
    );
    assert_eq!(
        header(&response, "cache-control"),
        "private, max-age=31536000, immutable"
    );
    assert!(response.get("content-encoding").is_none());
    assert_eq!(body, fixture.dictionary);
    assert_eq!(hex(&Sha256::digest(&body)), hex(&fixture.hash));

    // Over plain HTTP the path goes to the backend, which has no such route.
    let http = format!(
        "{}{}",
        fixture.base_url("http", 80).await,
        fixture.dictionary_path()
    );
    let (status, _, response, _) = get(&client, http, &[]).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert!(response.get("use-as-dictionary").is_none());
}

#[tokio::test]
async fn the_dictionary_url_is_behind_the_same_authentication_as_its_location() {
    let password_hash = password_auth::generate_hash("secret");
    let fixture = Fixture::with_https_directives(
        "auth",
        &format!(
            r#"  location "/admin" {{
    basic_auth {{
      realm "admin"
      users {{
        admin "{password_hash}"
      }}
    }}
    compression_dictionary "/etc/ferron.dict" "/admin/*"
  }}"#
        ),
    )
    .await;
    let url = format!(
        "{}{}",
        fixture.base_url("https", 443).await,
        dictionary_path("/admin/", &fixture.hash, "/admin/*")
    );
    let client = client(Version::HTTP_11);

    let response = client.get(&url).send().await.unwrap();
    assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    assert!(response.headers().get("use-as-dictionary").is_none());
    assert_ne!(response.bytes().await.unwrap().as_ref(), fixture.dictionary);

    // Control: with credentials the same URL serves the dictionary.
    let response = client
        .get(&url)
        .basic_auth("admin", Some("secret"))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(
        header(response.headers(), "use-as-dictionary"),
        "match=\"/admin/*\""
    );
    assert_eq!(response.bytes().await.unwrap().as_ref(), fixture.dictionary);
}
