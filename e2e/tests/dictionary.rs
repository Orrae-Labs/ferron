//! RFC 9842 dictionary deltas served by the static file module, over
//! HTTPS with HTTP/1.1, HTTP/2 and HTTP/3.
//!
//! The deltas are built by the real `ferron-precompress` binary. Each
//! response body must equal the sidecar byte for byte and must decode, with
//! the `zstd` and `brotli-decompressor` crates, to the new file.

mod common;

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use base64::Engine;
use bytes::Buf;
use http::{HeaderMap, StatusCode, Version};
use rustls::DigitallySignedStruct;
use rustls::SignatureScheme;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls_pki_types::{CertificateDer, ServerName, UnixTime};
use sha2::{Digest, Sha256};
use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

const OLD_NAME: &str = "app.0c1d2e3f.js";
const NEW_NAME: &str = "app.3f9a1c2b.js";
const NEW_PATH: &str = "/js/app.3f9a1c2b.js";

#[derive(Debug)]
struct NoServerVerifier;

impl ServerCertVerifier for NoServerVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Text that compresses like source code: words from a fixed list, picked
/// by a linear congruential generator so every run gets the same bytes.
fn script(seed: u64, len: usize) -> Vec<u8> {
    const WORDS: [&str; 12] = [
        "const", "value", "return", "function", "render", "state", "props", "=>", "{", "}",
        "await", "fetch",
    ];
    let mut state = seed;
    let mut out = Vec::with_capacity(len + 16);
    while out.len() < len {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        let word = WORDS[usize::try_from(state >> 60).unwrap() % WORDS.len()];
        out.extend_from_slice(word.as_bytes());
        out.push(if state & 0x0f == 0 { b'\n' } else { b' ' });
    }
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

struct Fixture {
    container: ContainerAsync<GenericImage>,
    webroot: tempfile::TempDir,
    _config: tempfile::NamedTempFile,
    _cert: tempfile::NamedTempFile,
    _key: tempfile::NamedTempFile,
    old: Vec<u8>,
    new: Vec<u8>,
    /// SHA-256 of the old version, which the client holds as a dictionary.
    old_hash: Vec<u8>,
}

impl Fixture {
    async fn new() -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();

        let webroot = common::create_temp_dir();
        let js = webroot.path().join("js");
        common::create_dir(js.clone()).unwrap();
        let old = script(1, 64 * 1024);
        let mut new = old.clone();
        // One edited span and one appended line.
        new.splice(
            30_000..30_040,
            b"const release = 'second build';\n".iter().copied(),
        );
        new.extend_from_slice(b"console.log('new');\n");
        common::write_file(js.join(OLD_NAME), &old).unwrap();
        common::write_file(js.join(NEW_NAME), &new).unwrap();
        // The tool only uses an earlier version as a dictionary. Fixed
        // times in the past, so the outcome does not depend on the clock;
        // the deltas written after them are newer than the asset.
        let base = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
        set_modified(&js.join(OLD_NAME), base);
        set_modified(&js.join(NEW_NAME), base + Duration::from_secs(30));
        run_precompress(webroot.path());

        let old_hash = Sha256::digest(&old).to_vec();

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
                br#"
*:80 {
  root "/var/www/ferron"
  precompressed
  precompressed_dictionaries
}

*:443 {
  tls {
    provider manual
    cert "/etc/cert.pem"
    key "/etc/key.pem"
  }
  http {
    protocols "h1" "h2" "h3"
  }
  root "/var/www/ferron"
  precompressed
  precompressed_dictionaries
}
"#,
            )
            .unwrap();

        let container = common::build_ferron_image()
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
            .with_network("bridge")
            .with_mount(Mount::bind_mount(
                webroot.path().to_string_lossy(),
                "/var/www/ferron",
            ))
            .with_mount(Mount::bind_mount(
                config.path().to_string_lossy(),
                "/etc/ferron.conf",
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
            container,
            webroot,
            _config: config,
            _cert: cert_file,
            _key: key_file,
            old,
            new,
            old_hash,
        }
    }

    fn available_dictionary(&self) -> String {
        format!(
            ":{}:",
            base64::engine::general_purpose::STANDARD.encode(&self.old_hash)
        )
    }

    fn sidecar(&self, token: &str) -> Vec<u8> {
        let name = format!("{NEW_NAME}.{}.{token}", hex(&self.old_hash));
        std::fs::read(self.webroot.path().join("js").join(name)).unwrap()
    }

    async fn https_url(&self) -> String {
        let port = self
            .container
            .get_host_port_ipv4(ContainerPort::Tcp(443))
            .await
            .unwrap();
        format!("https://localhost:{port}")
    }

    async fn http_url(&self) -> String {
        let port = self
            .container
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap();
        format!("http://localhost:{port}")
    }

    /// Asserts a `dcz` or `dcb` response: headers, the exact sidecar bytes,
    /// and that the body decodes to the new file.
    fn assert_delta(&self, token: &str, headers: &HeaderMap, body: &[u8]) {
        assert_eq!(header(headers, "content-encoding"), token);
        assert_dictionary_vary(headers);
        let etag = header(headers, "etag");
        assert!(etag.starts_with("W/\""), "{etag}");
        assert!(
            etag.ends_with(&format!("-precompress-{token}-{}\"", hex(&self.old_hash))),
            "{etag}"
        );
        assert_eq!(
            header(headers, "use-as-dictionary"),
            "match=\"/js/app.*.js\""
        );
        assert_eq!(body, self.sidecar(token));
        assert_eq!(decode(token, body, &self.old, &self.old_hash), self.new);
    }
}

/// RFC 9842 section 6.2 and the request headers the section 9.3.3 check
/// reads.
fn assert_dictionary_vary(headers: &HeaderMap) {
    let vary = header(headers, "vary").to_ascii_lowercase();
    let vary: Vec<&str> = vary.split(", ").collect();
    for name in [
        "accept-encoding",
        "available-dictionary",
        "sec-fetch-mode",
        "sec-fetch-site",
    ] {
        assert!(vary.contains(&name), "{name} {vary:?}");
    }
}

fn set_modified(path: &Path, time: SystemTime) {
    std::fs::File::options()
        .write(true)
        .open(path)
        .unwrap()
        .set_modified(time)
        .unwrap();
}

fn run_precompress(webroot: &Path) {
    let manifest: PathBuf = [env!("CARGO_MANIFEST_DIR"), "..", "Cargo.toml"]
        .iter()
        .collect();
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let status = std::process::Command::new(cargo)
        .args(["run", "--quiet", "--manifest-path"])
        .arg(&manifest)
        .args(["-p", "ferron-precompress", "--", "--dictionaries"])
        .arg(webroot)
        .stdout(std::process::Stdio::null())
        .status()
        .unwrap();
    assert!(status.success());
    // The sidecars must be readable by the container user.
    for entry in std::fs::read_dir(webroot.join("js")).unwrap() {
        let path = entry.unwrap().path();
        let mut permissions = std::fs::metadata(&path).unwrap().permissions();
        std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o644);
        std::fs::set_permissions(&path, permissions).unwrap();
    }
}

fn header<'a>(headers: &'a HeaderMap, name: &str) -> &'a str {
    headers
        .get(name)
        .unwrap_or_else(|| panic!("missing {name}"))
        .to_str()
        .unwrap()
}

/// Decodes a delta with independent decoders after checking its RFC 9842
/// section 4 or 5 header.
fn decode(token: &str, body: &[u8], dictionary: &[u8], hash: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    match token {
        "dcz" => {
            let (magic, rest) = body.split_at(8);
            assert_eq!(magic, [0x5e, 0x2a, 0x4d, 0x18, 0x20, 0x00, 0x00, 0x00]);
            let (header_hash, stream) = rest.split_at(32);
            assert_eq!(header_hash, hash);
            let mut decoder =
                zstd::stream::read::Decoder::with_ref_prefix(stream, dictionary).unwrap();
            // RFC 9842 section 5: the window must be below 8 MB for a
            // dictionary of at most 6.4 MB, such as the 64 KiB one here.
            // 2^22 is the largest power of two below 8,000,000.
            assert!(dictionary.len() <= 6_400_000);
            decoder.window_log_max(22).unwrap();
            decoder.read_to_end(&mut out).unwrap();
        }
        "dcb" => {
            let (magic, rest) = body.split_at(4);
            assert_eq!(magic, [0xff, 0x44, 0x43, 0x42]);
            let (header_hash, stream) = rest.split_at(32);
            assert_eq!(header_hash, hash);
            let mut input = stream;
            let mut input_buffer = [0_u8; 4096];
            let mut output_buffer = [0_u8; 4096];
            brotli_decompressor::BrotliDecompressCustomDict(
                &mut input,
                &mut out,
                &mut input_buffer,
                &mut output_buffer,
                dictionary.to_vec(),
            )
            .unwrap();
        }
        other => panic!("unexpected coding {other}"),
    }
    out
}

fn client(version: Version) -> reqwest::Client {
    let builder = reqwest::Client::builder()
        .no_gzip()
        .no_brotli()
        .no_deflate()
        .tls_danger_accept_invalid_certs(true)
        .tls_danger_accept_invalid_hostnames(true);
    match version {
        Version::HTTP_2 => builder.http2_prior_knowledge(),
        _ => builder.http1_only(),
    }
    .build()
    .unwrap()
}

async fn get(
    client: &reqwest::Client,
    url: String,
    headers: &[(&str, String)],
) -> (StatusCode, Version, HeaderMap, Vec<u8>) {
    let mut request = client.get(url);
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let response = request.send().await.unwrap();
    let status = response.status();
    let version = response.version();
    let headers = response.headers().clone();
    let body = response.bytes().await.unwrap().to_vec();
    (status, version, headers, body)
}

async fn get_h3(
    port: u16,
    path: &str,
    headers: &[(&str, String)],
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut tls_config = rustls::ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(NoServerVerifier))
        .with_no_client_auth();
    tls_config.alpn_protocols = vec![b"h3".to_vec()];
    let mut endpoint = quinn::Endpoint::client("0.0.0.0:0".parse().unwrap()).unwrap();
    endpoint.set_default_client_config(quinn::ClientConfig::new(Arc::new(
        quinn::crypto::rustls::QuicClientConfig::try_from(tls_config).unwrap(),
    )));
    let connection = endpoint
        .connect(
            SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, port)),
            "localhost",
        )
        .unwrap()
        .await
        .unwrap();
    let (mut driver, mut send_request) = h3::client::new(h3_quinn::Connection::new(connection))
        .await
        .unwrap();
    let drive = tokio::spawn(async move { std::future::poll_fn(|cx| driver.poll_close(cx)).await });

    let mut request = http::Request::builder().uri(format!("https://localhost:{port}{path}"));
    for (name, value) in headers {
        request = request.header(*name, value);
    }
    let mut stream = send_request
        .send_request(request.body(()).unwrap())
        .await
        .unwrap();
    stream.finish().await.unwrap();
    let response = stream.recv_response().await.unwrap();
    let mut body = Vec::new();
    while let Some(mut chunk) = stream.recv_data().await.unwrap() {
        while chunk.has_remaining() {
            let part = chunk.chunk();
            body.extend_from_slice(part);
            let len = part.len();
            chunk.advance(len);
        }
    }
    drop(send_request);
    drive.abort();
    endpoint.close(0_u32.into(), b"done");
    (response.status(), response.headers().clone(), body)
}

#[tokio::test]
async fn dcz_delta_over_http_1_1_and_http_2() {
    let fixture = Fixture::new().await;
    let url = format!("{}{NEW_PATH}", fixture.https_url().await);
    let offer = [
        ("available-dictionary", fixture.available_dictionary()),
        ("accept-encoding", "gzip, br, zstd, dcb, dcz".to_string()),
    ];
    for version in [Version::HTTP_11, Version::HTTP_2] {
        let (status, served_version, headers, body) =
            get(&client(version), url.clone(), &offer).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(served_version, version);
        fixture.assert_delta("dcz", &headers, &body);
        assert_eq!(
            header(&headers, "content-length"),
            body.len().to_string(),
            "{version:?}"
        );
        // Far smaller than the 64 KiB file.
        assert!(body.len() < 1024, "{}", body.len());
    }
}

#[tokio::test]
async fn dcz_delta_over_http_3() {
    let fixture = Fixture::new().await;
    let port = fixture
        .container
        .get_host_port_ipv4(ContainerPort::Udp(443))
        .await
        .unwrap();
    let offer = [
        ("available-dictionary", fixture.available_dictionary()),
        ("accept-encoding", "gzip, br, zstd, dcb, dcz".to_string()),
    ];
    let (status, headers, body) = get_h3(port, NEW_PATH, &offer).await;
    assert_eq!(status, StatusCode::OK);
    fixture.assert_delta("dcz", &headers, &body);
}

#[tokio::test]
async fn dcb_delta_when_only_brotli_is_accepted() {
    let fixture = Fixture::new().await;
    let url = format!("{}{NEW_PATH}", fixture.https_url().await);
    let offer = [
        ("available-dictionary", fixture.available_dictionary()),
        ("accept-encoding", "br, dcb".to_string()),
    ];
    let (status, _, headers, body) = get(&client(Version::HTTP_11), url, &offer).await;
    assert_eq!(status, StatusCode::OK);
    fixture.assert_delta("dcb", &headers, &body);
}

#[tokio::test]
async fn requests_that_must_not_get_a_delta_fall_back_to_zstd() {
    let fixture = Fixture::new().await;
    let https = format!("{}{NEW_PATH}", fixture.https_url().await);
    let client = client(Version::HTTP_11);
    let accept = ("accept-encoding", "zstd, dcz".to_string());
    let offer = ("available-dictionary", fixture.available_dictionary());
    let unknown = (
        "available-dictionary",
        format!(
            ":{}:",
            base64::engine::general_purpose::STANDARD.encode([7_u8; 32])
        ),
    );
    let cross_origin = [
        offer.clone(),
        accept.clone(),
        ("sec-fetch-site", "cross-site".to_string()),
        ("sec-fetch-mode", "cors".to_string()),
        ("origin", "https://other.example".to_string()),
    ];
    let cases: [(&str, Vec<(&str, String)>); 3] = [
        ("unknown dictionary", vec![unknown, accept.clone()]),
        ("cross-origin cors", cross_origin.to_vec()),
        (
            "dcz refused with q=0",
            vec![
                offer.clone(),
                ("accept-encoding", "zstd, dcz;q=0".to_string()),
            ],
        ),
    ];
    for (case, headers) in cases {
        let (status, _, response, body) = get(&client, https.clone(), &headers).await;
        assert_eq!(status, StatusCode::OK, "{case}");
        assert_eq!(header(&response, "content-encoding"), "zstd", "{case}");
        assert_dictionary_vary(&response);
        assert_eq!(
            zstd::decode_all(body.as_slice()).unwrap(),
            fixture.new,
            "{case}"
        );
    }
    // Control: the same client and URL get the delta with a valid offer.
    let (_, _, response, _) = get(&client, https, &[offer.clone(), accept.clone()]).await;
    assert_eq!(header(&response, "content-encoding"), "dcz");

    // Plain HTTP gets neither a delta nor a Use-As-Dictionary header.
    let http = format!("{}{NEW_PATH}", fixture.http_url().await);
    let (status, _, response, _) = get(&client, http, &[offer, accept]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(header(&response, "content-encoding"), "zstd");
    assert!(response.get("use-as-dictionary").is_none());
}

#[tokio::test]
async fn a_range_request_gets_identity_bytes() {
    let fixture = Fixture::new().await;
    let url = format!("{}{NEW_PATH}", fixture.https_url().await);
    let headers = [
        ("available-dictionary", fixture.available_dictionary()),
        ("accept-encoding", "dcz".to_string()),
        ("range", "bytes=0-99".to_string()),
    ];
    let (status, _, response, body) = get(&client(Version::HTTP_11), url, &headers).await;
    assert_eq!(status, StatusCode::PARTIAL_CONTENT);
    assert!(response.get("content-encoding").is_none());
    assert_eq!(body, fixture.new[..100]);
}

/// RFC 9110 section 13.1.2: `If-None-Match` is evaluated against the
/// selected representation. With a usable offer that is the delta, so the
/// delta's own ETag matches and the plain file's does not.
///
/// This replaces a test that expected a full `200` for the delta's own ETag,
/// which pinned the bug: the precondition was checked before the delta was
/// chosen.
#[tokio::test]
async fn revalidation_compares_with_the_selected_delta() {
    let fixture = Fixture::new().await;
    let url = format!("{}{NEW_PATH}", fixture.https_url().await);
    let client = client(Version::HTTP_11);
    let offer = vec![
        ("available-dictionary", fixture.available_dictionary()),
        ("accept-encoding", "dcz".to_string()),
    ];
    let with = |etag: &str| {
        let mut headers = offer.clone();
        headers.push(("if-none-match", etag.to_string()));
        headers
    };

    let (_, _, first, _) = get(&client, url.clone(), &offer).await;
    let delta_etag = header(&first, "etag").to_string();
    let (_, _, plain, _) = get(&client, url.clone(), &[]).await;
    let plain_etag = header(&plain, "etag").to_string();
    assert_ne!(delta_etag, plain_etag);

    // The delta's own ETag, alone or in a list, and `*`: not modified, with
    // the delta's ETag.
    for if_none_match in [
        delta_etag.clone(),
        format!("W/\"other\", {delta_etag}"),
        "*".to_string(),
    ] {
        let (status, _, response, body) = get(&client, url.clone(), &with(&if_none_match)).await;
        assert_eq!(status, StatusCode::NOT_MODIFIED, "{if_none_match}");
        assert_eq!(header(&response, "etag"), delta_etag);
        assert_dictionary_vary(&response);
        assert!(body.is_empty());
    }

    // The same condition on POST fails, and the 412 names the delta.
    let post = |etag: &str| {
        let mut post = client.post(url.clone());
        for (name, value) in with(etag) {
            post = post.header(name, value);
        }
        post.send()
    };
    let refused = post(&delta_etag).await.unwrap();
    assert_eq!(refused.status(), StatusCode::PRECONDITION_FAILED);
    assert_eq!(header(refused.headers(), "etag"), delta_etag);
    // Control: a POST whose tag names nothing current is not refused.
    assert_ne!(
        post("W/\"other\"").await.unwrap().status(),
        StatusCode::PRECONDITION_FAILED
    );

    // The plain file's ETag does not name the delta, so the delta is sent.
    let (status, _, response, body) = get(&client, url.clone(), &with(&plain_etag)).await;
    assert_eq!(status, StatusCode::OK);
    fixture.assert_delta("dcz", &response, &body);

    // The dcz delta's ETag does not name the dcb delta, so a client that now
    // only accepts dcb gets the full dcb delta.
    let headers = [
        ("available-dictionary", fixture.available_dictionary()),
        ("accept-encoding", "dcb".to_string()),
        ("if-none-match", delta_etag.clone()),
    ];
    let (status, _, response, body) = get(&client, url.clone(), &headers).await;
    assert_eq!(status, StatusCode::OK);
    fixture.assert_delta("dcb", &response, &body);

    // Control: without an offer the plain file is selected, and its ETag
    // matches.
    let (status, _, response, _) =
        get(&client, url, &[("if-none-match", plain_etag.clone())]).await;
    assert_eq!(status, StatusCode::NOT_MODIFIED);
    assert_eq!(header(&response, "etag"), plain_etag);
}

#[tokio::test]
async fn the_dictionary_itself_carries_use_as_dictionary() {
    let fixture = Fixture::new().await;
    let url = format!("{}/js/{OLD_NAME}", fixture.https_url().await);
    let (status, _, headers, body) = get(&client(Version::HTTP_11), url, &[]).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        header(&headers, "use-as-dictionary"),
        "match=\"/js/app.*.js\""
    );
    assert!(headers.get("content-encoding").is_none());
    assert_eq!(body, fixture.old);
}

#[tokio::test]
async fn head_gets_the_delta_headers_without_a_body() {
    let fixture = Fixture::new().await;
    let url = format!("{}{NEW_PATH}", fixture.https_url().await);
    let response = client(Version::HTTP_11)
        .head(url)
        .header("available-dictionary", fixture.available_dictionary())
        .header("accept-encoding", "dcz")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::OK);
    assert_eq!(header(response.headers(), "content-encoding"), "dcz");
    assert_eq!(
        header(response.headers(), "content-length"),
        fixture.sidecar("dcz").len().to_string()
    );
    assert_dictionary_vary(response.headers());
    assert!(
        header(response.headers(), "etag")
            .ends_with(&format!("-precompress-dcz-{}\"", hex(&fixture.old_hash)))
    );
    assert!(response.bytes().await.unwrap().is_empty());
}
