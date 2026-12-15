//! Fixtures shared by the Redis backend and stage tests.
//!
//! Tests that need a live server are `#[ignore]`d and run only with
//! `cargo test -- --ignored` against a Redis/Valkey server at [`TEST_REDIS_URL`].

use std::hash::BuildHasher;

/// The server the ignored Redis tests run against.
pub(crate) const TEST_REDIS_URL: &str = "redis://127.0.0.1:6379/0";

/// A random value that keeps keys from different test runs apart.
pub(crate) fn unique_suffix() -> u64 {
    std::hash::RandomState::new().hash_one("ferron-http-ratelimit-test")
}

/// A Redis URL for a local port that was just bound and released, so nothing listens on it.
pub(crate) fn closed_port_url() -> String {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    drop(listener);
    format!("redis://127.0.0.1:{port}/0")
}
