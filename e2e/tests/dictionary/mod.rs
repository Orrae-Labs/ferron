//! RFC 9842 compression dictionaries over HTTPS.

#[path = "../common/mod.rs"]
mod common;

mod client;
mod dynamic;
mod static_delta;
