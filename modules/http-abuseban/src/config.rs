//! Configuration for abuse protection.

use cidr::IpCidr;
use ferron_core::config::ServerConfigurationBlock;
use ferron_http::abuse::AbuseEventType;

use crate::registry::{AbuseRegistryConfig, ErrorRateThresholdConfig, EventThreshold};

/// Directives inside `abuse_protection` that configure a per-event-type
/// threshold, with the event type each one counts.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) const EVENT_THRESHOLD_DIRECTIVES: [(&str, AbuseEventType); 3] = [
    ("rate_limit_threshold", AbuseEventType::RateLimitExceeded),
    ("brute_force_threshold", AbuseEventType::BruteForceFailure),
    ("custom_threshold", AbuseEventType::Custom),
];

/// The `abuse_protection` setting of a request's location.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum AbuseProtection {
    /// `abuse_protection false`: no ban checks and no event tracking.
    Disabled,
    Enabled {
        registry_config: AbuseRegistryConfig,
        /// Opt back into per-request ban rejection debug logs (for forensics).
        /// Defaults to `false`: ban lifecycle transitions (triggered / expired)
        /// are logged instead, since per-request logs can exhaust the
        /// observability pipeline under ban waves.
        log_rejections: bool,
    },
}

impl typemap_rev::TypeMapKey for AbuseProtection {
    type Value = Self;
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_abuse_protection_config(
    config: &ferron_core::config::layer::LayeredConfiguration,
) -> Option<AbuseProtection> {
    let entries = config.get_entries("abuse_protection", true);
    let entry = entries.first()?;
    if !entry.get_flag() {
        return Some(AbuseProtection::Disabled);
    }

    entry.children.as_ref().and_then(|children| {
        let log_rejections = children.get_flag("log_rejections");
        parse_abuse_protection_block(children)
            .ok()
            .map(|registry_config| AbuseProtection::Enabled {
                registry_config,
                log_rejections,
            })
    })
}

/// Why an `abuse_protection` block could not be parsed.
#[derive(Debug, PartialEq, Eq)]
enum ConfigParseError {
    /// A threshold's `events` is missing, not a number, or not positive.
    ThresholdEvents,
    /// A threshold's `window` is missing or not a duration.
    ThresholdWindow,
    /// A `status_codes` value is not a number.
    StatusCodeNotNumber { value: String },
    /// A `status_codes` value is outside 100 to 599.
    StatusCodeOutOfRange { value: String },
}

impl std::fmt::Display for ConfigParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ThresholdEvents => f.write_str("threshold: 'events' must be a positive number"),
            Self::ThresholdWindow => f.write_str("threshold: 'window' must be a duration"),
            Self::StatusCodeNotNumber { value } => {
                write!(f, "Invalid status code '{value}' — must be a number")
            }
            Self::StatusCodeOutOfRange { value } => {
                write!(
                    f,
                    "Invalid status code '{value}' — must be between 100 and 599"
                )
            }
        }
    }
}

impl std::error::Error for ConfigParseError {}

fn parse_abuse_protection_block(
    block: &ServerConfigurationBlock,
) -> Result<AbuseRegistryConfig, ConfigParseError> {
    let ban_duration_secs = block
        .get_value("ban_duration")
        .and_then(ferron_core::config::ServerConfigurationValue::as_duration)
        .unwrap_or(AbuseRegistryConfig::DEFAULT_BAN_DURATION)
        .as_secs();

    let mut thresholds = Vec::new();

    for (directive_name, event_type) in EVENT_THRESHOLD_DIRECTIVES {
        let Some(entries) = block.directives.get(directive_name) else {
            continue;
        };
        for entry in entries {
            if let Some(children) = &entry.children {
                thresholds.push(parse_threshold_block(event_type, children)?);
            }
        }
    }

    let mut error_rate_thresholds = Vec::new();
    if let Some(entries) = block.directives.get("error_rate_threshold") {
        for entry in entries {
            if let Some(children) = &entry.children {
                error_rate_thresholds.push(parse_error_rate_threshold_block(children)?);
            }
        }
    }

    if thresholds.is_empty() {
        thresholds = AbuseRegistryConfig::default_thresholds();
    }

    let mut allowlist = Vec::new();

    if let Some(entries) = block.directives.get("allowlist") {
        for entry in entries {
            for arg in &entry.args {
                if let Some(s) = arg.as_str()
                    && let Ok(cidr) = s.parse::<IpCidr>()
                {
                    allowlist.push(cidr);
                }
            }
        }
    }

    Ok(AbuseRegistryConfig {
        ban_duration_secs,
        thresholds,
        error_rate_thresholds,
        allowlist,
    })
}

fn parse_threshold_block(
    event_type: AbuseEventType,
    block: &ServerConfigurationBlock,
) -> Result<EventThreshold, ConfigParseError> {
    let events_count = block
        .get_value("events")
        .and_then(ferron_core::config::ServerConfigurationValue::as_number)
        .filter(|&n| n > 0)
        .and_then(|n| usize::try_from(n).ok())
        .ok_or(ConfigParseError::ThresholdEvents)?;

    let window_secs = block
        .get_value("window")
        .and_then(ferron_core::config::ServerConfigurationValue::as_duration)
        .map(|d| d.as_secs())
        .ok_or(ConfigParseError::ThresholdWindow)?;

    Ok(EventThreshold::new(event_type, events_count, window_secs))
}

fn parse_error_rate_threshold_block(
    block: &ServerConfigurationBlock,
) -> Result<ErrorRateThresholdConfig, ConfigParseError> {
    let events_count = block
        .get_value("events")
        .and_then(ferron_core::config::ServerConfigurationValue::as_number)
        .filter(|&n| n > 0)
        .and_then(|n| usize::try_from(n).ok())
        .unwrap_or(50);

    let window_secs = block
        .get_value("window")
        .and_then(ferron_core::config::ServerConfigurationValue::as_duration)
        .map_or(60, |d| d.as_secs());

    let mut status_codes = Vec::new();
    if let Some(entries) = block.directives.get("status_codes") {
        for entry in entries {
            for arg in &entry.args {
                if let Some(s) = arg.as_str() {
                    let code: u16 =
                        s.parse()
                            .map_err(|_| ConfigParseError::StatusCodeNotNumber {
                                value: s.to_string(),
                            })?;
                    if !(100..=599).contains(&code) {
                        return Err(ConfigParseError::StatusCodeOutOfRange {
                            value: s.to_string(),
                        });
                    }
                    status_codes.push(code);
                }
            }
        }
    }

    if status_codes.is_empty() {
        status_codes = vec![404];
    }

    Ok(ErrorRateThresholdConfig::new(
        events_count,
        window_secs,
        status_codes,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ferron_core::config::{ServerConfigurationDirectiveEntry, ServerConfigurationValue};
    use rustc_hash::FxHashMap;
    use std::sync::Arc;

    fn block(directives: &[(&str, Vec<ServerConfigurationValue>)]) -> ServerConfigurationBlock {
        let directives = directives
            .iter()
            .map(|(name, args)| {
                (
                    (*name).to_string(),
                    vec![ServerConfigurationDirectiveEntry {
                        args: args.clone(),
                        children: None,
                        span: None,
                    }],
                )
            })
            .collect::<FxHashMap<_, _>>();
        ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: FxHashMap::default(),
            span: None,
        }
    }

    fn status_codes(value: &str) -> ServerConfigurationBlock {
        block(&[(
            "status_codes",
            vec![ServerConfigurationValue::String(value.to_string(), None)],
        )])
    }

    #[test]
    fn status_code_errors_are_typed() {
        // Requirement: status codes are numbers between 100 and 599.
        assert_eq!(
            parse_error_rate_threshold_block(&status_codes("abc")).unwrap_err(),
            ConfigParseError::StatusCodeNotNumber {
                value: "abc".to_string()
            }
        );
        assert_eq!(
            parse_error_rate_threshold_block(&status_codes("600")).unwrap_err(),
            ConfigParseError::StatusCodeOutOfRange {
                value: "600".to_string()
            }
        );
        let threshold = parse_error_rate_threshold_block(&status_codes("599")).unwrap();
        assert_eq!(threshold.status_codes, [599]);
    }

    #[test]
    fn threshold_errors_are_typed() {
        // Requirement: a threshold needs a positive `events` and a `window` duration.
        assert_eq!(
            parse_threshold_block(AbuseEventType::Custom, &block(&[])).unwrap_err(),
            ConfigParseError::ThresholdEvents
        );
        assert_eq!(
            parse_threshold_block(
                AbuseEventType::Custom,
                &block(&[("events", vec![ServerConfigurationValue::Number(0, None)])])
            )
            .unwrap_err(),
            ConfigParseError::ThresholdEvents
        );
        assert_eq!(
            parse_threshold_block(
                AbuseEventType::Custom,
                &block(&[("events", vec![ServerConfigurationValue::Number(3, None)])])
            )
            .unwrap_err(),
            ConfigParseError::ThresholdWindow
        );
        let threshold = parse_threshold_block(
            AbuseEventType::Custom,
            &block(&[
                ("events", vec![ServerConfigurationValue::Number(3, None)]),
                (
                    "window",
                    vec![ServerConfigurationValue::String("2m".to_string(), None)],
                ),
            ]),
        )
        .unwrap();
        assert_eq!(threshold.events_count, 3);
        assert_eq!(threshold.window_secs, 120);
    }
}
