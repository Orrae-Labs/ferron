use std::num::NonZeroU16;

use ferron_core::config::ServerConfigurationBlock;
use ferron_observability::baggage::{BaggageKeyPromotion, SignalSet};

/// The `StatsD` default UDP port, 8125.
const DEFAULT_STATSD_PORT: NonZeroU16 = NonZeroU16::MIN.saturating_add(8124);

const DEFAULT_STATSD_HOST: &str = "127.0.0.1";

/// Shared configuration for a `StatsD` backend instance
#[derive(Clone, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct StatsdBackendConfig {
    /// Hostname or IP address of the `StatsD` server.
    pub host: String,
    pub port: NonZeroU16,
    /// Optional prefix prepended to every metric name with a `.` separator.
    pub prefix: Option<String>,
    pub dialect: Dialect,
}

/// The `StatsD` protocol variant a backend speaks.
#[derive(Clone, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Dialect {
    /// Plain `StatsD`: no tags, histograms are sent as `ms` timers.
    Vanilla,
    /// `DogStatsD` extensions: tags and the `h` histogram type.
    DogStatsd {
        /// Baggage key promotions turned into `DogStatsD` tags for metric events.
        baggage_promotions: Vec<BaggageKeyPromotion>,
    },
}

impl StatsdBackendConfig {
    pub(crate) fn parse_config(config: &ServerConfigurationBlock) -> Self {
        // FIXME: the validator accepts an interpolated `host` and `prefix`, but
        // `as_str` returns `None` for them, so the parser silently falls back
        // to the default host and to no prefix.
        let host = config
            .get_value("host")
            .and_then(|v| v.as_str())
            .unwrap_or(DEFAULT_STATSD_HOST)
            .to_string();

        let port = config
            .get_value("port")
            .and_then(ferron_core::config::ServerConfigurationValue::as_number)
            .and_then(port_from_number)
            .unwrap_or(DEFAULT_STATSD_PORT);

        let prefix = config
            .get_value("prefix")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(std::string::ToString::to_string);

        // FIXME: the docs enable DogStatsD with a bare `datadog` and the
        // validator accepts it, but a bare flag has no argument, so this reads
        // it as `false`. `get_flag` is the documented reading.
        let datadog = config
            .get_value("datadog")
            .and_then(ferron_core::config::ServerConfigurationValue::as_boolean)
            .unwrap_or(false);

        let dialect = if datadog {
            Dialect::DogStatsd {
                baggage_promotions: parse_baggage_promotions(config),
            }
        } else {
            Dialect::Vanilla
        };

        Self {
            host,
            port,
            prefix,
            dialect,
        }
    }
}

/// The `port` directive value as a UDP port, or `None` when it is outside
/// 1..=65535. The validator rejects `None`.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn port_from_number(n: i64) -> Option<NonZeroU16> {
    u16::try_from(n).ok().and_then(NonZeroU16::new)
}

/// Parse the `baggage` directive from the `StatsD` config block.
///
/// Each `key` entry promotes a W3C Baggage key into a `DogStatsD` tag. The
/// promoted key only applies to metrics, so the signal set is fixed to
/// `METRICS`.
fn parse_baggage_promotions(config: &ServerConfigurationBlock) -> Vec<BaggageKeyPromotion> {
    let Some(baggage_entries) = config.directives.get("baggage") else {
        return Vec::new();
    };
    // FIXME: only the first `baggage` entry is read, while the validator
    // checks every entry, so keys in a second `baggage` block are dropped.
    let Some(baggage_block) = baggage_entries.first().and_then(|e| e.children.as_ref()) else {
        return Vec::new();
    };

    let Some(key_entries) = baggage_block.directives.get("key") else {
        return Vec::new();
    };

    let mut promotions = Vec::new();
    for key_entry in key_entries {
        let Some(baggage_key) = key_entry.args.first().and_then(|v| v.as_str()) else {
            continue;
        };

        let children = key_entry.children.as_ref();

        let attribute_name = children
            .and_then(|c| c.get_value("attribute"))
            .and_then(|v| v.as_str())
            .map(std::string::ToString::to_string);

        // FIXME: the docs give `max_distinct` a default of 100, but an absent
        // `max_distinct` (or a `key` with no block) gives `None`, which is no
        // cap.
        let max_distinct = children
            .and_then(|c| c.get_value("max_distinct"))
            .and_then(|v| {
                if v.as_boolean().is_some_and(|v| !v) {
                    None
                } else {
                    Some(v.as_number().unwrap_or(100))
                }
            })
            // A negative limit saturates to `usize::MAX`, which is no practical limit.
            // FIXME: the validator accepts a negative `max_distinct`, which then
            // silently means no cap; it should be rejected.
            .map(|n| usize::try_from(n).unwrap_or(usize::MAX));

        promotions.push(BaggageKeyPromotion {
            baggage_key: baggage_key.to_string(),
            attribute_name,
            signals: Some(SignalSet::METRICS),
            max_distinct,
        });
    }

    promotions
}
