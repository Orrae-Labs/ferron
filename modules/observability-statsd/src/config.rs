use ferron_core::config::ServerConfigurationBlock;
use ferron_observability::baggage::{BaggageKeyPromotion, SignalSet};

const DEFAULT_STATSD_PORT: u16 = 8125;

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
    pub port: u16,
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
        let host = config
            .get_value("host")
            .and_then(|v| v.as_str())
            .unwrap_or(DEFAULT_STATSD_HOST)
            .to_string();

        let port = config
            .get_value("port")
            .and_then(ferron_core::config::ServerConfigurationValue::as_number)
            .map_or(DEFAULT_STATSD_PORT, |n| {
                // After the clamp the value always fits; the fallback is never taken.
                u16::try_from(n.clamp(1, i64::from(u16::MAX))).unwrap_or(u16::MAX)
            });

        let prefix = config
            .get_value("prefix")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(std::string::ToString::to_string);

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

/// Parse the `baggage` directive from the `StatsD` config block.
///
/// Each `key` entry promotes a W3C Baggage key into a `DogStatsD` tag. The
/// promoted key only applies to metrics, so the signal set is fixed to
/// `METRICS`.
fn parse_baggage_promotions(config: &ServerConfigurationBlock) -> Vec<BaggageKeyPromotion> {
    let Some(baggage_entries) = config.directives.get("baggage") else {
        return Vec::new();
    };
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
