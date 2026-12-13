//! Configuration parsing for the `json_errors` directive.

use ferron_core::config::layer::LayeredConfiguration;

/// Output format for JSON error responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum JsonErrorFormat {
    /// RFC 9457 `application/problem+json` with `type`, `title`, `status`, `detail` fields.
    #[default]
    Problem,
    /// Simple `application/json` with `error`, `status`, `detail` fields.
    Simple,
}

/// Parsed configuration for the `json_errors` directive.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct JsonErrorConfig {
    /// Whether JSON error responses are enabled.
    pub enabled: bool,
    /// Output format (RFC 9457 problem details or simple JSON).
    pub format: JsonErrorFormat,
    /// Base URI for the `type` field in RFC 9457 format. `{status}` is replaced with the HTTP status code.
    /// Default: `about:blank`
    pub type_uri: String,
    /// Whether to include `trace_id` when trace context is available.
    pub trace_id: bool,
}

impl Default for JsonErrorConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            format: JsonErrorFormat::default(),
            type_uri: "about:blank".to_string(),
            trace_id: true,
        }
    }
}

impl JsonErrorConfig {
    /// Parse `json_errors` configuration from the layered configuration.
    pub(crate) fn from_config(config: &LayeredConfiguration) -> Self {
        let mut result = Self::default();

        let entries = config.get_entries("json_errors", true);

        for entry in &entries {
            result.enabled = entry.get_flag();

            if let Some(children) = &entry.children {
                if let Some(format) = children.get_value("format").and_then(|v| v.as_str()) {
                    match format {
                        "problem" => result.format = JsonErrorFormat::Problem,
                        "simple" => result.format = JsonErrorFormat::Simple,
                        _ => {}
                    }
                }

                if let Some(type_uri) = children.get_value("type_uri").and_then(|v| v.as_str()) {
                    result.type_uri = type_uri.to_string();
                }

                if let Some(trace_id) = children
                    .get_value("trace_id")
                    .and_then(ferron_core::config::ServerConfigurationValue::as_boolean)
                {
                    result.trace_id = trace_id;
                }
            }
        }

        result
    }
}
