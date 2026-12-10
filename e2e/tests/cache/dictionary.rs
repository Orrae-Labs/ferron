//! RFC 9842 (Compression Dictionary Transport) through the reverse proxy and
//! the cache: a backend's `dcz` response reaches the client unchanged, and a
//! cached delta is only served for the dictionary it was compressed against.

use std::io::Write;

use testcontainers::{
    ContainerAsync, GenericImage, ImageExt,
    core::{ContainerPort, Mount, WaitFor, wait::HttpWaitStrategy},
    runners::AsyncRunner,
};

use crate::common;

const DCZ_MAGIC: &[u8] = &[0x5e, 0x2a, 0x4d, 0x18, 0x20, 0x00, 0x00, 0x00];
const FIRST_HASH: &str = ":pZGm1Av0IEBKARczz7exkNYsZb8LzaMrV7J32a2fFG4=:";
const SECOND_HASH: &str = ":Ws0LCPQgfOMJoeXzeQgGEvgsrEDQhxXc4h6p51C3sbQ=:";
const ACCEPT_ENCODING: &str = "gzip, br, zstd, dcb, dcz";

struct DictionaryTestContext {
    _backend: ContainerAsync<GenericImage>,
    _ferron: ContainerAsync<GenericImage>,
    url: String,
    client: reqwest::Client,
}

impl DictionaryTestContext {
    async fn new(test_name: &str) -> Self {
        let _ = rustls::crypto::ring::default_provider().install_default();

        let network = format!("e2e-test-cache-dictionary-{test_name}");
        let backend = super::create_backend_container(&network).await.unwrap();

        let mut config_file = common::create_temp_file();
        config_file
            .as_file_mut()
            .write_all(
                br#"
      *:80 {
        proxy "http://backend:3000"
        dynamic_compressed true
        cache true
      }
      "#,
            )
            .unwrap();

        let ferron = common::build_ferron_image()
            .await
            .unwrap()
            .with_exposed_port(ContainerPort::Tcp(80))
            .with_wait_for(WaitFor::Http(Box::new(
                HttpWaitStrategy::new("/")
                    .with_port(ContainerPort::Tcp(80))
                    .with_response_matcher(|_| true),
            )))
            .with_network(&network)
            .with_hostname("ferron")
            .with_mount(Mount::bind_mount(
                config_file.path().to_string_lossy().to_string(),
                "/etc/ferron.conf",
            ))
            .start()
            .await
            .unwrap();

        let port = ferron
            .get_host_port_ipv4(ContainerPort::Tcp(80))
            .await
            .unwrap();

        Self {
            _backend: backend,
            _ferron: ferron,
            url: format!("http://localhost:{port}/dictionary-compressed"),
            client: reqwest::Client::new(),
        }
    }

    async fn get(&self, available_dictionary: Option<&str>) -> reqwest::Response {
        let mut request = self
            .client
            .get(&self.url)
            .header("Accept-Encoding", ACCEPT_ENCODING);
        if let Some(hash) = available_dictionary {
            request = request.header("Available-Dictionary", hash);
        }
        request.send().await.unwrap()
    }
}

fn delta_body(hash: &str) -> Vec<u8> {
    [DCZ_MAGIC, hash.as_bytes()].concat()
}

fn header_text<'a>(response: &'a reqwest::Response, name: &str) -> &'a str {
    response
        .headers()
        .get(name)
        .unwrap_or_else(|| panic!("{name} header missing"))
        .to_str()
        .unwrap()
}

fn is_cache_hit(response: &reqwest::Response) -> bool {
    header_text(response, "Cache-Status").contains("hit")
}

// RFC 9842 section 5: `dcz` is a content coding, so the proxy and the dynamic
// compression stage must not decode or re-encode it.
#[tokio::test]
async fn dcz_response_from_backend_reaches_client_unchanged() {
    let ctx = DictionaryTestContext::new("passthrough").await;

    let response = ctx.get(Some(FIRST_HASH)).await;

    assert_eq!(response.status(), reqwest::StatusCode::OK);
    assert_eq!(header_text(&response, "Content-Encoding"), "dcz");
    assert_eq!(
        header_text(&response, "Vary"),
        "Accept-Encoding, Available-Dictionary"
    );
    assert_eq!(
        response.bytes().await.unwrap().as_ref(),
        delta_body(FIRST_HASH).as_slice()
    );
}

// RFC 9842 section 6.2: a cached delta is only valid for a request that
// offers the same dictionary hash.
#[tokio::test]
async fn cached_delta_is_served_only_for_the_same_available_dictionary() {
    let ctx = DictionaryTestContext::new("vary").await;

    let first = ctx.get(Some(FIRST_HASH)).await;
    assert!(
        !is_cache_hit(&first),
        "first request must reach the backend"
    );
    assert_eq!(
        first.bytes().await.unwrap().as_ref(),
        delta_body(FIRST_HASH).as_slice()
    );

    let second = ctx.get(Some(SECOND_HASH)).await;
    assert!(
        !is_cache_hit(&second),
        "a delta against another dictionary must not be served"
    );
    assert_eq!(
        second.bytes().await.unwrap().as_ref(),
        delta_body(SECOND_HASH).as_slice()
    );

    let without_dictionary = ctx.get(None).await;
    assert!(
        !is_cache_hit(&without_dictionary),
        "a delta must not be served to a client that offered no dictionary"
    );
    assert!(
        without_dictionary
            .headers()
            .get("Content-Encoding")
            .is_none_or(|value| value != "dcz")
    );

    let repeat = ctx.get(Some(FIRST_HASH)).await;
    assert!(is_cache_hit(&repeat), "same dictionary must hit the cache");
    assert_eq!(header_text(&repeat, "Content-Encoding"), "dcz");
    assert_eq!(
        repeat.bytes().await.unwrap().as_ref(),
        delta_body(FIRST_HASH).as_slice()
    );
}
