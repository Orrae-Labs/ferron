use std::num::NonZeroUsize;
use std::str::FromStr;
use std::time::Duration;

use ferron_core::config::ServerConfigurationBlock;
use ferron_observability::baggage::{BaggageKeyPromotion, SignalSet};

/// Log style for OTLP log records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum LogStyle {
    /// Legacy behavior: emit `event.message` as the log body verbatim and do not
    /// publish per-event attributes to the OTLP record. The configured `format`
    /// directive (if any) is honored as before.
    Legacy,
    /// Modern (OTEL-friendly) behavior: emit a short `summary` plus typed
    /// `attributes` instead of the human-readable `message`. The `format`
    /// directive is ignored for log records in this mode.
    #[default]
    Modern,
}

/// A `log_style` value that names no [`LogStyle`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UnknownLogStyle;

impl FromStr for LogStyle {
    type Err = UnknownLogStyle;

    #[inline]
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value.to_ascii_lowercase().as_str() {
            "legacy" => Ok(Self::Legacy),
            "modern" => Ok(Self::Modern),
            _ => Err(UnknownLogStyle),
        }
    }
}

/// Per-host configuration for a single OTLP signal (logs, metrics, or traces)
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SignalConfig {
    pub endpoint: String,
    pub protocol: String,
    pub authorization: Option<String>,
    /// Batch flush interval override for logs/traces (`export_interval`).
    pub export_interval: Option<Duration>,
    /// Batch size override for logs/traces (`export_batch_size`).
    pub export_batch_size: Option<NonZeroUsize>,
    /// Metrics collection interval override (`read_interval`).
    pub read_interval: Option<Duration>,
    /// Compress export requests with gzip (`gzip`).
    pub gzip: bool,
    /// Attach the last sampled measurement per series as an exemplar
    /// (`exemplars`; default `true`).
    pub exemplars: Option<bool>,
    /// Aggregate histograms with the exponential (native) layout
    /// (`native_histograms`; default `true`). When `false`, histograms use
    /// explicit bucket boundaries.
    pub native_histograms: Option<bool>,
}

/// Shared configuration for an OTLP backend instance
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct OtlpBackendConfig {
    pub service_name: String,
    pub no_verify: bool,
    pub logs: Option<SignalConfig>,
    pub metrics: Option<SignalConfig>,
    pub traces: Option<SignalConfig>,
    pub baggage_promotions: Vec<BaggageKeyPromotion>,
    pub log_style: LogStyle,
    pub authorization: Option<String>,
}

impl OtlpBackendConfig {
    /// Parse the OTLP backend configuration from a `ServerConfigurationBlock`
    #[inline]
    pub(crate) fn parse_config(config: &ServerConfigurationBlock) -> Self {
        let service_name = config
            .get_value("service_name")
            .and_then(|v| v.as_str())
            .unwrap_or("ferron")
            .to_string();

        let no_verify = config.get_flag("no_verification");

        let logs = SignalConfig::parse_config(config, "logs");
        let metrics = SignalConfig::parse_config(config, "metrics");
        let traces = SignalConfig::parse_config(config, "traces");
        let baggage_promotions = parse_baggage_promotions(config);
        let log_style = config
            .get_value("log_style")
            .and_then(|v| v.as_str())
            .and_then(|v| v.parse().ok())
            .unwrap_or_default();
        let authorization = config
            .get_value("authorization")
            .and_then(|v| v.as_str())
            .map(std::string::ToString::to_string);

        Self {
            service_name,
            no_verify,
            logs,
            metrics,
            traces,
            baggage_promotions,
            log_style,
            authorization,
        }
    }
}

impl SignalConfig {
    /// Parse a single signal sub-block (logs, metrics, or traces)
    #[inline]
    fn parse_config(parent: &ServerConfigurationBlock, name: &str) -> Option<Self> {
        let entries = parent.directives.get(name)?;
        let entry = entries.first()?;
        let endpoint = entry.args.first().and_then(|v| v.as_str())?.to_string();

        let default_protocol =
            if hyper::Uri::from_str(&endpoint).is_ok_and(|uri| uri.port_u16() == Some(4317)) {
                "grpc"
            } else {
                "http/protobuf"
            };

        let Some(children) = entry.children.as_ref() else {
            return Some(Self {
                endpoint,
                protocol: default_protocol.to_string(),
                authorization: None,
                export_interval: None,
                export_batch_size: None,
                read_interval: None,
                gzip: false,
                exemplars: None,
                native_histograms: None,
            });
        };

        let protocol = children
            .get_value("protocol")
            .and_then(|v| v.as_str())
            .unwrap_or(default_protocol)
            .to_string();

        let authorization = children
            .get_value("authorization")
            .and_then(|v| v.as_str())
            .map(|s: &str| s.to_string());

        let export_interval = children
            .get_value("export_interval")
            .and_then(ferron_core::config::ServerConfigurationValue::as_duration);

        let export_batch_size = children
            .get_value("export_batch_size")
            .and_then(ferron_core::config::ServerConfigurationValue::as_number)
            // A negative size, or one beyond `usize` on this target, saturates.
            .and_then(|n| usize::try_from(n).map_or(Some(NonZeroUsize::MAX), NonZeroUsize::new));

        let read_interval = children
            .get_value("read_interval")
            .and_then(ferron_core::config::ServerConfigurationValue::as_duration);

        let gzip = children.get_flag("gzip");

        let exemplars = children
            .directives
            .get("exemplars")
            .and_then(|entries| entries.first())
            .map(ferron_core::config::ServerConfigurationDirectiveEntry::get_flag);

        let native_histograms = children
            .directives
            .get("native_histograms")
            .and_then(|entries| entries.first())
            .map(ferron_core::config::ServerConfigurationDirectiveEntry::get_flag);

        Some(Self {
            endpoint,
            protocol,
            authorization,
            export_interval,
            export_batch_size,
            read_interval,
            gzip,
            exemplars,
            native_histograms,
        })
    }
}

/// Parse the `baggage` directive from the OTLP config block.
///
/// Expected format:
/// ```text
/// baggage {
///     key "tenant.id" {
///         attribute "tenant.id"
///         signals traces logs
///         max_distinct 1000
///     }
/// }
/// ```
#[inline]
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

        let signals = children.and_then(parse_signal_set);

        let max_distinct = children
            .and_then(|c| c.get_value("max_distinct"))
            .and_then(|v| {
                if v.as_boolean().is_some_and(|v| !v) {
                    None
                } else {
                    Some(v.as_number().unwrap_or(100))
                }
            })
            // A negative limit used to wrap to a huge value, so it saturates to
            // `usize::MAX` (no practical limit) as before.
            .map(|n| usize::try_from(n).unwrap_or(usize::MAX));

        promotions.push(BaggageKeyPromotion {
            baggage_key: baggage_key.to_string(),
            attribute_name,
            signals,
            max_distinct,
        });
    }

    promotions
}

/// Parse a `signals` directive value into a `SignalSet`.
/// The value can be a single signal name or multiple args.
#[inline]
fn parse_signal_set(children: &ServerConfigurationBlock) -> Option<SignalSet> {
    let entries = children.directives.get("signals")?;
    let entry = entries.first()?;
    if entry.args.is_empty() {
        return None;
    }
    let mut set = SignalSet::empty();
    for arg in &entry.args {
        if let Some(name) = arg.as_str() {
            match name {
                "traces" => set = set.insert(SignalSet::TRACES),
                "logs" => set = set.insert(SignalSet::LOGS),
                "metrics" => set = set.insert(SignalSet::METRICS),
                _ => {}
            }
        }
    }
    if set == SignalSet::empty() {
        None
    } else {
        Some(set)
    }
}
