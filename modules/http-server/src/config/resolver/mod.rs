//! Configuration Resolver

mod matcher;
#[cfg(test)]
mod tests;
mod three_stage;
mod tree;
mod types;

// Re-export public types and the main resolver
#[cfg_attr(
    not(feature = "fuzz"),
    expect(
        unreachable_pub,
        reason = "public only for the `fuzz` facade, which non-fuzz builds leave out"
    )
)]
pub use three_stage::ThreeStageResolver;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) use types::ResolutionResult;
