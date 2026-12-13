//! HTTP rate limiting module for Ferron.
//!
//! Provides the `rate_limit` directive for request rate control using token bucket
//! algorithms with configurable keys (IP, URI, custom headers).

#![forbid(unsafe_code)]

mod backends;
mod config;
mod key_extractor;
mod loader;
mod stage;
mod validator;

/// Items the fuzz targets in `fuzz/` reach. Built only with the `fuzz` feature; not a stable API.
#[cfg(feature = "fuzz")]
#[doc(hidden)]
pub mod fuzz {
    pub use crate::backends::memory::registry::TokenBucketRegistry;
}

pub use loader::{HttpRateLimitModule, HttpRateLimitModuleLoader};
