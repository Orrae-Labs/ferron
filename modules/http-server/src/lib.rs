//! HTTP server module for Ferron.
//!
//! Provides the core HTTP serving functionality including:
//! - TCP/TLS listener management
//! - Request handling with pipeline execution
//! - Configuration resolution via three-stage resolver
//! - Pipeline stages: `ClientIpFromHeaderStage`, `HttpsRedirectStage`

pub mod config;

pub mod handler;
mod loader;
pub mod server;
pub mod stages;
pub mod tls_auto;
pub mod util;
pub mod validator;

pub use loader::BasicHttpModuleLoader;
