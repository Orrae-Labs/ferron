use std::fmt;
use std::net::IpAddr;

use ferron_core::config::ServerConfigurationMatcherExpr;
use ferron_core::config::layer::LayeredConfiguration;

/// Represents a resolved location path through the configuration tree
#[derive(Debug, Clone, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ResolvedLocationPath {
    /// IP address filter (Stage 1)
    pub ip: Option<IpAddr>,
    /// Hostname segments from root to leaf (Stage 2)
    pub hostname_segments: Vec<String>,
    /// Path segments from root to leaf (Stage 2)
    pub path_segments: Vec<String>,
    /// Matched conditional expressions (Stage 2)
    pub conditionals: Vec<ServerConfigurationMatcherExpr>,
    /// Error configuration key (Stage 3)
    pub error_key: Option<u16>,
}

impl fmt::Display for ResolvedLocationPath {
    #[inline]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut parts = Vec::new();

        if let Some(ip) = self.ip {
            parts.push(format!("ip={ip}"));
        }

        if !self.hostname_segments.is_empty() {
            parts.push(format!("host={}", self.hostname_segments.join(".")));
        }

        if !self.path_segments.is_empty() {
            parts.push(format!("path=/{}", self.path_segments.join("/")));
        }

        if !self.conditionals.is_empty() {
            parts.push(format!("conditionals={}", self.conditionals.len()));
        }

        if let Some(error_key) = &self.error_key {
            parts.push(format!("error={error_key}"));
        }

        if parts.is_empty() {
            write!(f, "root")
        } else {
            write!(f, "{}", parts.join(" > "))
        }
    }
}

/// Result of a configuration resolution
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ResolutionResult {
    /// The layered configuration from all matched stages
    pub configuration: LayeredConfiguration,
    /// The resolved location path
    pub location_path: ResolvedLocationPath,
    /// Whether error configuration resolution is possible
    pub has_error_config: bool,
}

impl ResolutionResult {
    #[inline]
    #[must_use]
    pub(super) const fn new(
        configuration: LayeredConfiguration,
        location_path: ResolvedLocationPath,
        has_error_config: bool,
    ) -> Self {
        Self {
            configuration,
            location_path,
            has_error_config,
        }
    }
}
