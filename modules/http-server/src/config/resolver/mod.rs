//! Configuration Resolver

pub mod matcher;
#[cfg(test)]
mod tests;
mod three_stage;
pub mod tree;
mod types;

// Re-export public types and the main resolver
pub use three_stage::ThreeStageResolver;
pub use types::{ResolutionResult, ResolvedLocationPath};
