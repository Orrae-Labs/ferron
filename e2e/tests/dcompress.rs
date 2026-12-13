use std::io::{Read, Write};

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

mod common;

#[tokio::test]
async fn test_dynamic_compression_gzip() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let webroot_dir = common::create_temp_dir();
    let config_file = common::create_temp_file();

    common::write_file(
        config_file.path().to_path_buf(),
        r#"
*:80 {
  root "/var/www/ferron"

  compressed false
  dynamic_compressed true
}
"#
        .as_bytes(),
    )
    .unwrap();

    common::write_file(webroot_dir.path().join("small.txt"), b"test content").unwrap();

    let container = common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let response = client
        .get(format!("http://localhost:{}/small.txt", port))
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let bytes = response.bytes().await.unwrap();
    let mut decompressed = Vec::new();
    let _ = flate2::read::GzDecoder::new(bytes.as_ref())
        .read_to_end(&mut decompressed)
        .unwrap();
    assert_eq!(decompressed, b"test content");

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_dynamic_compression_deflate() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let webroot_dir = common::create_temp_dir();
    let config_file = common::create_temp_file();

    common::write_file(
        config_file.path().to_path_buf(),
        r#"
*:80 {
  root "/var/www/ferron"

  compressed false
  dynamic_compressed true
}
"#
        .as_bytes(),
    )
    .unwrap();

    common::write_file(webroot_dir.path().join("small.txt"), b"test content").unwrap();

    let container = common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let response = client
        .get(format!("http://localhost:{}/small.txt", port))
        .header("Accept-Encoding", "deflate")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let bytes = response.bytes().await.unwrap();
    let mut decompressed = Vec::new();
    let _ = flate2::read::DeflateDecoder::new(bytes.as_ref())
        .read_to_end(&mut decompressed)
        .unwrap();
    assert_eq!(decompressed, b"test content");

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_dynamic_compression_brotli() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let webroot_dir = common::create_temp_dir();
    let config_file = common::create_temp_file();

    common::write_file(
        config_file.path().to_path_buf(),
        r#"
*:80 {
  root "/var/www/ferron"

  compressed false
  dynamic_compressed true
}
"#
        .as_bytes(),
    )
    .unwrap();

    common::write_file(webroot_dir.path().join("small.txt"), b"test content").unwrap();

    let container = common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let response = client
        .get(format!("http://localhost:{}/small.txt", port))
        .header("Accept-Encoding", "br")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let mut bytes = std::io::Cursor::new(response.bytes().await.unwrap());
    let mut decompressed = Vec::new();

    brotli::BrotliDecompress(&mut bytes, &mut decompressed).unwrap();
    assert_eq!(decompressed, b"test content");

    container.stop().await.unwrap();
}

#[tokio::test]
async fn test_dynamic_compression_zstd() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let webroot_dir = common::create_temp_dir();
    let config_file = common::create_temp_file();

    common::write_file(
        config_file.path().to_path_buf(),
        r#"
*:80 {
  root "/var/www/ferron"

  compressed false
  dynamic_compressed true
}
"#
        .as_bytes(),
    )
    .unwrap();

    common::write_file(webroot_dir.path().join("small.txt"), b"test content").unwrap();

    let container = common::create_ferron_container(webroot_dir.path(), config_file.path())
        .await
        .unwrap();

    let port = container
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let client = reqwest::Client::new();

    let response = client
        .get(format!("http://localhost:{}/small.txt", port))
        .header("Accept-Encoding", "zstd")
        .send()
        .await
        .unwrap();

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    let mut bytes = std::io::Cursor::new(response.bytes().await.unwrap());
    let mut decompressed = Vec::new();

    let mut decoder = zstd::Decoder::new(&mut bytes).unwrap();
    std::io::copy(&mut decoder, &mut decompressed).unwrap();

    assert_eq!(decompressed, b"test content");

    container.stop().await.unwrap();
}

/// A proxied backend that answers a `Range` request with `206 Partial
/// Content`: the partial body and its `Content-Range` pass through
/// unencoded, while the full response is compressed.
#[tokio::test]
async fn test_dynamic_compression_passes_partial_content_through() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let network = "e2e-test-dcompress-partial";
    let backend = common::build_backend_image()
        .await
        .unwrap()
        .with_exposed_port(ContainerPort::Tcp(3000))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(3000))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_hostname("backend")
        .start()
        .await
        .unwrap();

    let mut config_file = common::create_temp_file();
    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  dynamic_compressed
  proxy "http://backend:3000"
}
"#,
        )
        .unwrap();
    let ferron: ContainerAsync<GenericImage> = common::build_ferron_image()
        .await
        .unwrap()
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_mount(Mount::bind_mount(
            config_file.path().to_string_lossy(),
            "/etc/ferron.conf",
        ))
        .start()
        .await
        .unwrap();
    let port = ferron
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let url = format!("http://localhost:{port}/echo-header-range?name=x-page");
    let page = "<p>partial content test</p>".repeat(40);
    let client = reqwest::Client::new();

    // Control: the full response is compressed.
    let response = client
        .get(&url)
        .header("x-page", &page)
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.headers()["content-encoding"], "gzip");
    let bytes = response.bytes().await.unwrap();
    let mut decompressed = Vec::new();
    flate2::read::GzDecoder::new(bytes.as_ref())
        .read_to_end(&mut decompressed)
        .unwrap();
    assert_eq!(decompressed, page.as_bytes());

    let response = client
        .get(&url)
        .header("x-page", &page)
        .header("Accept-Encoding", "gzip")
        .header("Range", "bytes=100-199")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::PARTIAL_CONTENT);
    assert!(response.headers().get("content-encoding").is_none());
    assert_eq!(
        response.headers()["content-range"],
        format!("bytes 100-199/{}", page.len()).as_str()
    );
    let body = response.bytes().await.unwrap();
    assert_eq!(body.as_ref(), &page.as_bytes()[100..200]);

    ferron.stop().await.unwrap();
    backend.stop().await.unwrap();
}

/// A proxied response marked `Cache-Control: no-transform` passes through
/// unencoded (RFC 9111 section 5.2.2.6), including when the directive
/// follows a quoted string that holds a comma. `no-transform` inside a
/// quoted string is not a directive, so that response is compressed.
#[tokio::test]
async fn test_dynamic_compression_honors_no_transform() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let network = "e2e-test-dcompress-no-transform";
    let backend = common::build_backend_image()
        .await
        .unwrap()
        .with_exposed_port(ContainerPort::Tcp(3000))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(3000))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_hostname("backend")
        .start()
        .await
        .unwrap();

    let mut config_file = common::create_temp_file();
    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  dynamic_compressed
  proxy "http://backend:3000"
}
"#,
        )
        .unwrap();
    let ferron: ContainerAsync<GenericImage> = common::build_ferron_image()
        .await
        .unwrap()
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_mount(Mount::bind_mount(
            config_file.path().to_string_lossy(),
            "/etc/ferron.conf",
        ))
        .start()
        .await
        .unwrap();
    let port = ferron
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let page = "<p>no-transform test</p>".repeat(40);
    let client = reqwest::Client::new();
    let get = |cache_control: &str| {
        client
            .get(format!(
                "http://localhost:{port}/echo-header-cache-control?name=x-page&cache_control={cache_control}"
            ))
            .header("x-page", &page)
            .header("Accept-Encoding", "gzip")
            .send()
    };

    for cache_control in [
        "no-transform",
        // `max-age=60, NO-TRANSFORM`
        "max-age%3D60%2C%20NO-TRANSFORM",
        // `private="x, y", no-transform`
        "private%3D%22x%2C%20y%22%2C%20no-transform",
    ] {
        let response = get(cache_control).await.unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::OK);
        assert!(
            response.headers().get("content-encoding").is_none(),
            "{cache_control}"
        );
        let body = response.bytes().await.unwrap();
        assert_eq!(body.as_ref(), page.as_bytes(), "{cache_control}");
    }

    // `private="no-transform"`: inside a quoted string, so not a directive.
    let response = get("private%3D%22no-transform%22").await.unwrap();
    assert_eq!(response.headers()["content-encoding"], "gzip");
    let bytes = response.bytes().await.unwrap();
    let mut decompressed = Vec::new();
    flate2::read::GzDecoder::new(bytes.as_ref())
        .read_to_end(&mut decompressed)
        .unwrap();
    assert_eq!(decompressed, page.as_bytes());

    ferron.stop().await.unwrap();
    backend.stop().await.unwrap();
}

/// A client revalidating a compressed response from a proxied backend
/// sends the compressed ETag. The backend gets its own ETag back, answers
/// `304 Not Modified`, and the client gets the compressed ETag again.
#[tokio::test]
async fn test_dynamic_compression_revalidates_through_the_backend() {
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

    let network = "e2e-test-dcompress-revalidate";
    let backend = common::build_backend_image()
        .await
        .unwrap()
        .with_exposed_port(ContainerPort::Tcp(3000))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(3000))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_hostname("backend")
        .start()
        .await
        .unwrap();

    let mut config_file = common::create_temp_file();
    config_file
        .as_file_mut()
        .write_all(
            br#"
*:80 {
  dynamic_compressed
  proxy "http://backend:3000"
}
"#,
        )
        .unwrap();
    let ferron: ContainerAsync<GenericImage> = common::build_ferron_image()
        .await
        .unwrap()
        .with_exposed_port(ContainerPort::Tcp(80))
        .with_wait_for(WaitFor::Http(Box::new(
            HttpWaitStrategy::new("/")
                .with_port(ContainerPort::Tcp(80))
                .with_response_matcher(|_| true),
        )))
        .with_network(network)
        .with_mount(Mount::bind_mount(
            config_file.path().to_string_lossy(),
            "/etc/ferron.conf",
        ))
        .start()
        .await
        .unwrap();
    let port = ferron
        .get_host_port_ipv4(ContainerPort::Tcp(80))
        .await
        .unwrap();
    let url = format!("http://localhost:{port}/cache-etag?id=dcompress-revalidate");
    let client = reqwest::Client::new();

    let response = client
        .get(&url)
        .header("Accept-Encoding", "gzip")
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(response.headers()["content-encoding"], "gzip");
    let etag = response.headers()["etag"].clone();
    assert_eq!(etag, "W/\"v1-dynamic-gzip\"");

    let response = client
        .get(&url)
        .header("Accept-Encoding", "gzip")
        .header("If-None-Match", etag.clone())
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), reqwest::StatusCode::NOT_MODIFIED);
    assert_eq!(response.headers()["etag"], etag);
    let vary = response.headers()["vary"].to_str().unwrap();
    assert!(
        vary.split(',')
            .any(|name| name.trim().eq_ignore_ascii_case("accept-encoding")),
        "Vary: {vary}"
    );

    ferron.stop().await.unwrap();
    backend.stop().await.unwrap();
}
