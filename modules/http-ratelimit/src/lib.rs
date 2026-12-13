//! HTTP rate limiting module for Ferron.
//!
//! Provides the `rate_limit` directive for request rate control using token bucket
//! algorithms with configurable keys (IP, URI, custom headers).

#![forbid(unsafe_code)]

pub mod backends;
pub mod config;
pub mod key_extractor;
mod loader;
pub mod stage;
pub mod validator;

pub use loader::{HttpRateLimitModule, HttpRateLimitModuleLoader};
