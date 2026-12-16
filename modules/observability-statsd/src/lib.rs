#![forbid(unsafe_code)]

mod config;
mod validator;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Once};

use ferron_core::config::ServerConfigurationBlock;
use ferron_core::loader::ModuleLoader;
use ferron_core::providers::Provider;
use ferron_core::registry::{Registry, RegistryBuilder};
use ferron_core::shutdown::RELOAD_TOKEN;
use ferron_core::{Module, config_validator_scoped_key};
use ferron_observability::baggage::{self, BaggageKeyPromotion, DistinctValueTracker, SignalSet};
use ferron_observability::module::{
    ConfiguredEvent, InitAccessEvent, SharedEventChannel, config_uses_provider, try_send_event,
};
use ferron_observability::{
    Event, EventSink, MetricAttributeValue, MetricEvent, MetricType, MetricValue,
    ObservabilityContext,
};

use crate::config::{Dialect, StatsdBackendConfig};

static FAILED_DATAGRAM_SEND: Once = Once::new();

/// Maximum length of a UDP datagram carrying `StatsD` metrics. 1432 bytes stays
/// safely below the typical 1500-byte MTU even with IP and UDP headers.
const MAX_DATAGRAM_LEN: usize = 1432;

struct StatsdEventSink {
    inner: async_channel::Sender<ConfiguredEvent>,
    log_config: Arc<ServerConfigurationBlock>,
    control_plane_metadata: Option<Arc<BTreeMap<String, String>>>,
}

impl EventSink for StatsdEventSink {
    #[inline]
    fn emit(&self, event: Event) {
        if matches!(event, Event::Metric(_)) {
            try_send_event(
                &self.inner,
                Arc::new(event),
                &self.log_config,
                &self.control_plane_metadata,
                "statsd",
            );
        }
    }

    #[inline]
    fn emit_arc(&self, event: std::sync::Arc<Event>) {
        if matches!(&*event, Event::Metric(_)) {
            try_send_event(
                &self.inner,
                event,
                &self.log_config,
                &self.control_plane_metadata,
                "statsd",
            );
        }
    }
}

fn format_metric_name(event: &MetricEvent, config: &StatsdBackendConfig) -> String {
    config.prefix.as_ref().map_or_else(
        || event.name.to_string(),
        |prefix| format!("{}.{}", prefix, event.name),
    )
}

/// Format a numeric metric value for the `StatsD` protocol.
///
/// Returns `None` when the value cannot be represented (NaN or infinity).
fn format_value(value: MetricValue, signed_delta: bool) -> Option<String> {
    let rendered = match value {
        MetricValue::U64(v) => v.to_string(),
        MetricValue::I64(v) => {
            if signed_delta && v > 0 {
                format!("+{v}")
            } else {
                v.to_string()
            }
        }
        MetricValue::F64(v) => {
            if !v.is_finite() {
                return None;
            }
            if signed_delta && v > 0.0 {
                format!("+{v}")
            } else {
                v.to_string()
            }
        }
    };
    Some(rendered)
}

/// Sanitize a tag value for the `DogStatsD` tag syntax.
///
/// Control characters and the `DogStatsD` reserved characters (`,`, `#`, `:`)
/// are replaced with `?`.
fn sanitize_tag_value(s: &str) -> String {
    let s = s.trim();
    let cleaned: String = s
        .chars()
        .map(|c| {
            if c.is_control() || matches!(c, ',' | '#' | ':') {
                '?'
            } else {
                c
            }
        })
        .collect();
    cleaned
}

/// Render the metric attributes as `DogStatsD` tags (`|#key:value,key:value`).
///
/// Returns `None` when there are no attributes. Control plane metadata is
/// included with the `ferron_control_plane_` key prefix. Promoted W3C Baggage
/// keys are added as tags using `tracker` to cap distinct values.
fn format_tags(
    event: &MetricEvent,
    control_plane_metadata: Option<&Arc<BTreeMap<String, String>>>,
    promotions: &[BaggageKeyPromotion],
    tracker: &mut DistinctValueTracker,
) -> Option<String> {
    let mut tags: Vec<(String, String)> = Vec::new();

    for (key, value) in &event.attributes {
        let rendered: Cow<'_, str> = match value {
            MetricAttributeValue::String(s) => Cow::Borrowed(s),
            MetricAttributeValue::StaticStr(s) => Cow::Borrowed(s),
            MetricAttributeValue::Bool(b) => Cow::Borrowed(if *b { "true" } else { "false" }),
            MetricAttributeValue::I64(i) => Cow::Owned(i.to_string()),
            MetricAttributeValue::F64(f) => Cow::Owned(f.to_string()),
        };
        tags.push((key.to_string(), sanitize_tag_value(&rendered)));
    }

    if let Some(baggage_str) = event
        .trace_context
        .as_ref()
        .and_then(|c| c.baggage.as_deref())
    {
        let extracted = baggage::extract_promoted_keys(baggage_str, promotions, SignalSet::METRICS);
        for attr in extracted {
            let max_distinct = promotions
                .iter()
                .find(|p| p.effective_attribute_name() == attr.attribute_name)
                .and_then(|p| p.max_distinct);
            let Some(value) = tracker.canonicalize(&attr.attribute_name, &attr.value, max_distinct)
            else {
                continue;
            };
            tags.push((attr.attribute_name, sanitize_tag_value(&value)));
        }
    }

    if let Some(metadata) = control_plane_metadata {
        for (key, value) in metadata.iter() {
            tags.push((
                format!("ferron_control_plane_{key}"),
                sanitize_tag_value(value),
            ));
        }
    }

    if tags.is_empty() {
        return None;
    }

    let mut out = String::from("|#");
    for (i, (key, value)) in tags.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(key);
        out.push(':');
        out.push_str(value);
    }
    Some(out)
}

/// Format a metric event as a `StatsD` datagram string.
///
/// Returns `None` when the event cannot be represented (for example, a
/// non-finite histogram or gauge value).
fn format_metric_datagram(
    event: &MetricEvent,
    config: &StatsdBackendConfig,
    control_plane_metadata: Option<&Arc<BTreeMap<String, String>>>,
    tracker: &mut DistinctValueTracker,
) -> Option<String> {
    let name = format_metric_name(event, config);

    let (type_suffix, signed_delta, scale) = match &event.ty {
        MetricType::Counter => ("c", false, 1.0),
        MetricType::Gauge => ("g", false, 1.0),
        MetricType::UpDownCounter => ("g", true, 1.0),
        MetricType::Histogram(_) => match &config.dialect {
            Dialect::Vanilla => {
                // Vanilla StatsD has no histogram type; timers use `ms`. Values
                // with a seconds unit are converted to milliseconds.
                let scale = if event.unit == Some("s") { 1000.0 } else { 1.0 };
                ("ms", false, scale)
            }
            Dialect::DogStatsd { .. } => {
                // DogStatsD histogram type. No unit conversion is applied.
                ("h", false, 1.0)
            }
        },
    };

    let scaled = match event.value {
        MetricValue::F64(v) => MetricValue::F64(v * scale),
        other @ (MetricValue::U64(_) | MetricValue::I64(_)) => other,
    };

    let value = format_value(scaled, signed_delta)?;

    let mut datagram = format!("{name}:{value}|{type_suffix}");

    match &config.dialect {
        Dialect::Vanilla => {}
        Dialect::DogStatsd { baggage_promotions } => {
            if let Some(tags) =
                format_tags(event, control_plane_metadata, baggage_promotions, tracker)
            {
                datagram.push_str(&tags);
            }
        }
    }

    Some(datagram)
}

struct StatsdObservabilityModule {
    inner: async_channel::Receiver<ConfiguredEvent>,
    cancel_token: tokio_util::sync::CancellationToken,
}

impl Module for StatsdObservabilityModule {
    fn name(&self) -> &'static str {
        "observability-statsd"
    }

    fn start(
        &self,
        runtime: &mut ferron_core::runtime::Runtime,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let cancel_token = self.cancel_token.clone();
        let rx = self.inner.clone();

        runtime.spawn_secondary_task(async move {
            run_statsd_consumer(rx, cancel_token).await;
        });

        Ok(())
    }
}

struct ConnectedTarget {
    host: String,
    port: NonZeroU16,
    socket: tokio::net::UdpSocket,
}

/// Consume metric events from the channel and send them to the `StatsD` server
/// as UDP datagrams. The UDP socket is recreated when the target address
/// changes (for example, after a configuration reload).
async fn run_statsd_consumer(
    rx: async_channel::Receiver<ConfiguredEvent>,
    cancel_token: tokio_util::sync::CancellationToken,
) {
    let reload_token = RELOAD_TOKEN.load_full();
    let mut target: Option<ConnectedTarget> = None;
    let mut baggage_tracker = DistinctValueTracker::new();

    while let Some(msg) = tokio::select! {
        result = async {
            let Some(result) = reload_token.run_until_cancelled(rx.recv()).await else {
                return std::future::pending().await;
            };
            result
        } => result.ok(),
        () = cancel_token.cancelled() => None,
    } {
        ferron_core::admin::ADMIN_METRICS
            .observability_event_queue_len
            .fetch_sub(1, Ordering::Relaxed);

        // FIXME: the whole config is parsed again for every metric event, and
        // the consumer keeps one socket and one distinct-value tracker for all
        // observability blocks. Two blocks with different targets rebind the
        // socket on alternating events and share `max_distinct` caps. Parse once
        // per config generation and keep a socket and tracker per target.
        let config = StatsdBackendConfig::parse_config(&msg.log_config);

        let needs_socket = match target.as_ref() {
            Some(connected) => connected.host != config.host || connected.port != config.port,
            None => true,
        };

        if needs_socket {
            let Some(addr) = resolve_target(&config.host, config.port).await else {
                ferron_core::log_warn!(
                    "Failed to resolve StatsD server address `{}:{}`, dropping metric event",
                    config.host,
                    config.port
                );
                continue;
            };
            match tokio::net::UdpSocket::bind("0.0.0.0:0").await {
                Ok(socket) => match socket.connect(addr).await {
                    Ok(()) => {
                        target = Some(ConnectedTarget {
                            host: config.host.clone(),
                            port: config.port,
                            socket,
                        });
                    }
                    Err(err) => {
                        ferron_core::log_warn!(
                            "Failed to connect to StatsD server at `{}`: {}",
                            addr,
                            err
                        );
                        continue;
                    }
                },
                Err(err) => {
                    ferron_core::log_warn!("Failed to create UDP socket for StatsD: {}", err);
                    continue;
                }
            }
        }

        let Some(ConnectedTarget { socket, .. }) = target.as_ref() else {
            continue;
        };

        let Event::Metric(metric_event) = &*msg.event else {
            continue;
        };

        let Some(datagram) = format_metric_datagram(
            metric_event,
            &config,
            msg.control_plane_metadata.as_ref(),
            &mut baggage_tracker,
        ) else {
            continue;
        };

        if datagram.len() > MAX_DATAGRAM_LEN {
            ferron_core::log_warn!(
                "StatsD datagram for metric `{}` exceeds {} bytes and was dropped",
                metric_event.name,
                MAX_DATAGRAM_LEN
            );
            continue;
        }

        if let Err(err) = socket.send(datagram.as_bytes()).await {
            FAILED_DATAGRAM_SEND.call_once(move || {
                ferron_core::log_warn!(
                    "Failed to send StatsD datagram to {} (further errors suppressed): {}",
                    socket
                        .peer_addr()
                        .map_or_else(|_| "<unknown address>".into(), |s| s.to_string()),
                    err
                );
            });
        }
    }
}

async fn resolve_target(host: &str, port: NonZeroU16) -> Option<SocketAddr> {
    tokio::net::lookup_host((host, port.get()))
        .await
        .map_or(None, |mut addrs| addrs.next())
}

struct StatsdObservabilityProvider {
    shared: Arc<SharedEventChannel>,
}

impl Provider<ObservabilityContext> for StatsdObservabilityProvider {
    fn name(&self) -> &'static str {
        "statsd"
    }

    fn execute(&self, ctx: &mut ObservabilityContext) -> Result<(), Box<dyn Error>> {
        let sender = self.shared.get_or_init().0.clone();
        try_send_event(
            &sender,
            Arc::new(Event::Access(Arc::new(InitAccessEvent))),
            &ctx.log_config,
            &ctx.control_plane_metadata,
            "statsd",
        );
        ctx.sink = Some(Arc::new(StatsdEventSink {
            inner: sender,
            log_config: ctx.log_config.clone(),
            control_plane_metadata: ctx.control_plane_metadata.clone(),
        }));
        Ok(())
    }
}

pub struct StatsdObservabilityModuleLoader {
    shared: Arc<SharedEventChannel>,
    cancel_token: tokio_util::sync::CancellationToken,
}

impl Default for StatsdObservabilityModuleLoader {
    fn default() -> Self {
        Self {
            // Allocated lazily once the backend is selected by the
            // configuration, avoiding ~4 MB of idle memory when unused.
            shared: Arc::new(SharedEventChannel::new()),
            cancel_token: tokio_util::sync::CancellationToken::new(),
        }
    }
}

impl ModuleLoader for StatsdObservabilityModuleLoader {
    fn register_providers(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        let shared = self.shared.clone();

        registry.with_provider::<ObservabilityContext, _>(move || {
            Arc::new(StatsdObservabilityProvider {
                shared: shared.clone(),
            })
        })
    }

    fn register_modules(
        &mut self,
        _registry: Arc<Registry>,
        modules: &mut Vec<Arc<dyn Module>>,
        config: Arc<ferron_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn Error>> {
        self.cancel_token.cancel();
        self.cancel_token = tokio_util::sync::CancellationToken::new();

        if !config_uses_provider(&config, "statsd") {
            return Ok(());
        }

        modules.push(Arc::new(StatsdObservabilityModule {
            inner: self.shared.get_or_init().1.clone(),
            cancel_token: self.cancel_token.clone(),
        }));

        Ok(())
    }

    fn register_directives(&mut self, registry: &mut ferron_core::directives::DirectiveRegistry) {
        use ferron_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "host",
                    usage: "host <hostname>",
                    description: "This directive specifies the hostname or IP address of the StatsD server.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "port",
                    usage: "port <number>",
                    description: "This directive specifies the UDP port of the StatsD server.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "prefix",
                    usage: "prefix <string>",
                    description: "This directive prepends a prefix to all StatsD metric names.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "datadog",
                    usage: "datadog [bool]",
                    description: "This directive enables DogStatsD extensions (tags and the histogram metric type).",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "baggage",
                    usage: "baggage { ... }",
                    description: "This directive configures baggage key promotion for StatsD. Contains key blocks with attribute and max_distinct. Promoted keys are rendered as DogStatsD tags.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            );
    }

    fn register_scoped_configuration_validators(
        &mut self,
        registry: &mut HashMap<
            ferron_core::config::validator::ConfigurationValidatorScopedKey,
            Box<dyn ferron_core::config::validator::ConfigurationValidator>,
        >,
    ) {
        registry.insert(
            config_validator_scoped_key!("observability", "statsd"),
            Box::new(validator::StatsdObservabilityConfigurationValidator),
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use ferron_observability::MetricAttributeValue;
    use rustc_hash::FxHashMap;

    use ferron_core::config::validator::ConfigurationValidatorDiagnosticKind;
    use ferron_observability::baggage::SignalSet;

    use super::*;
    use crate::config::StatsdBackendConfig;

    fn config(prefix: Option<&str>, dialect: Dialect) -> StatsdBackendConfig {
        StatsdBackendConfig {
            host: "127.0.0.1".to_string(),
            port: NonZeroU16::new(8125).unwrap(),
            prefix: prefix.map(std::string::ToString::to_string),
            dialect,
        }
    }

    fn dogstatsd() -> Dialect {
        Dialect::DogStatsd {
            baggage_promotions: Vec::new(),
        }
    }

    fn entry(
        args: Vec<ferron_core::config::ServerConfigurationValue>,
        children: Option<ServerConfigurationBlock>,
    ) -> ferron_core::config::ServerConfigurationDirectiveEntry {
        ferron_core::config::ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        }
    }

    fn block(
        directives: Vec<(&str, ferron_core::config::ServerConfigurationDirectiveEntry)>,
    ) -> ServerConfigurationBlock {
        let mut map: FxHashMap<String, Vec<_>> = FxHashMap::default();
        for (name, directive) in directives {
            map.entry(name.to_string()).or_default().push(directive);
        }
        ServerConfigurationBlock {
            directives: Arc::new(map),
            matchers: FxHashMap::default(),
            span: None,
        }
    }

    fn string(s: &str) -> ferron_core::config::ServerConfigurationValue {
        ferron_core::config::ServerConfigurationValue::String(s.to_string(), None)
    }

    fn metric(
        name: &'static str,
        ty: MetricType,
        value: MetricValue,
        unit: Option<&'static str>,
        attributes: Vec<(&'static str, MetricAttributeValue)>,
    ) -> MetricEvent {
        MetricEvent {
            name,
            attributes,
            ty,
            value,
            unit,
            description: None,
            trace_context: None,
        }
    }

    #[test]
    fn counter_formats_as_delta() {
        let event = metric(
            "ferron.http.server.request_count",
            MetricType::Counter,
            MetricValue::U64(1),
            Some("{request}"),
            vec![],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, Dialect::Vanilla),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "ferron.http.server.request_count:1|c");
    }

    #[test]
    fn counter_float_value() {
        let event = metric(
            "ferron.test.counter",
            MetricType::Counter,
            MetricValue::F64(1.5),
            None,
            vec![],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, Dialect::Vanilla),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "ferron.test.counter:1.5|c");
    }

    #[test]
    fn gauge_formats_absolute() {
        let event = metric(
            "ferron.admin.connections_active",
            MetricType::Gauge,
            MetricValue::I64(42),
            None,
            vec![],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, Dialect::Vanilla),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "ferron.admin.connections_active:42|g");
    }

    #[test]
    fn up_down_counter_uses_signed_delta() {
        let pos = metric(
            "ferron.test.updown",
            MetricType::UpDownCounter,
            MetricValue::I64(3),
            None,
            vec![],
        );
        let datagram = format_metric_datagram(
            &pos,
            &config(None, Dialect::Vanilla),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "ferron.test.updown:+3|g");

        let neg = metric(
            "ferron.test.updown",
            MetricType::UpDownCounter,
            MetricValue::I64(-3),
            None,
            vec![],
        );
        let datagram = format_metric_datagram(
            &neg,
            &config(None, Dialect::Vanilla),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "ferron.test.updown:-3|g");

        let zero = metric(
            "ferron.test.updown",
            MetricType::UpDownCounter,
            MetricValue::I64(0),
            None,
            vec![],
        );
        let datagram = format_metric_datagram(
            &zero,
            &config(None, Dialect::Vanilla),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "ferron.test.updown:0|g");
    }

    #[test]
    fn histogram_uses_ms_type_vanilla() {
        let event = metric(
            "http.server.request.duration",
            MetricType::Histogram(None),
            MetricValue::F64(0.25),
            Some("s"),
            vec![],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, Dialect::Vanilla),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "http.server.request.duration:250|ms");
    }

    #[test]
    fn histogram_without_seconds_unit_is_not_scaled() {
        let event = metric(
            "ferron.test.histogram",
            MetricType::Histogram(None),
            MetricValue::F64(12.5),
            None,
            vec![],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, Dialect::Vanilla),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "ferron.test.histogram:12.5|ms");
    }

    #[test]
    fn histogram_uses_h_type_in_datadog_mode() {
        let event = metric(
            "http.server.request.duration",
            MetricType::Histogram(None),
            MetricValue::F64(0.25),
            Some("s"),
            vec![],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, dogstatsd()),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "http.server.request.duration:0.25|h");
    }

    #[test]
    fn prefix_is_prepended() {
        let event = metric(
            "ferron.http.server.request_count",
            MetricType::Counter,
            MetricValue::U64(1),
            None,
            vec![],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(Some("myapp"), Dialect::Vanilla),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "myapp.ferron.http.server.request_count:1|c");
    }

    #[test]
    fn non_finite_values_are_skipped() {
        let nan = metric(
            "ferron.test.gauge",
            MetricType::Gauge,
            MetricValue::F64(f64::NAN),
            None,
            vec![],
        );
        assert!(
            format_metric_datagram(
                &nan,
                &config(None, Dialect::Vanilla),
                None,
                &mut DistinctValueTracker::new()
            )
            .is_none()
        );

        let inf = metric(
            "ferron.test.gauge",
            MetricType::Gauge,
            MetricValue::F64(f64::INFINITY),
            None,
            vec![],
        );
        assert!(
            format_metric_datagram(
                &inf,
                &config(None, Dialect::Vanilla),
                None,
                &mut DistinctValueTracker::new()
            )
            .is_none()
        );
    }

    #[test]
    fn no_tags_in_vanilla_mode() {
        let event = metric(
            "ferron.test.counter",
            MetricType::Counter,
            MetricValue::U64(1),
            None,
            vec![("ferron.host", MetricAttributeValue::StaticStr("localhost"))],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, Dialect::Vanilla),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "ferron.test.counter:1|c");
    }

    #[test]
    fn tags_rendered_in_datadog_mode() {
        let event = metric(
            "ferron.test.counter",
            MetricType::Counter,
            MetricValue::U64(1),
            None,
            vec![
                ("ferron.host", MetricAttributeValue::StaticStr("localhost")),
                ("http.response.status_code", MetricAttributeValue::I64(200)),
                ("ferron.upstream.is_tls", MetricAttributeValue::Bool(true)),
            ],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, dogstatsd()),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(
            datagram,
            "ferron.test.counter:1|c|#ferron.host:localhost,http.response.status_code:200,ferron.upstream.is_tls:true"
        );
    }

    #[test]
    fn control_plane_metadata_becomes_tags() {
        let event = metric(
            "ferron.test.counter",
            MetricType::Counter,
            MetricValue::U64(1),
            None,
            vec![],
        );
        let mut metadata = BTreeMap::new();
        metadata.insert("region".to_string(), "eu-west".to_string());
        let metadata = Some(Arc::new(metadata));
        let datagram = format_metric_datagram(
            &event,
            &config(None, dogstatsd()),
            metadata.as_ref(),
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(
            datagram,
            "ferron.test.counter:1|c|#ferron_control_plane_region:eu-west"
        );
    }

    #[test]
    fn tag_values_are_sanitized() {
        let event = metric(
            "ferron.test.counter",
            MetricType::Counter,
            MetricValue::U64(1),
            None,
            vec![(
                "ferron.host",
                MetricAttributeValue::String("a,b#c:d".to_string()),
            )],
        );
        let datagram = format_metric_datagram(
            &event,
            &config(None, dogstatsd()),
            None,
            &mut DistinctValueTracker::new(),
        )
        .unwrap();
        assert_eq!(datagram, "ferron.test.counter:1|c|#ferron.host:a?b?c?d");
    }

    #[test]
    fn baggage_keys_promoted_to_tags_in_datadog_mode() {
        use ferron_observability::baggage::{BaggageKeyPromotion, SignalSet};

        let cfg = StatsdBackendConfig {
            host: "127.0.0.1".to_string(),
            port: NonZeroU16::new(8125).unwrap(),
            prefix: None,
            dialect: Dialect::DogStatsd {
                baggage_promotions: vec![BaggageKeyPromotion {
                    baggage_key: "tenant.id".to_string(),
                    attribute_name: None,
                    signals: Some(SignalSet::METRICS),
                    max_distinct: None,
                }],
            },
        };

        let mut event = metric(
            "ferron.test.counter",
            MetricType::Counter,
            MetricValue::U64(1),
            None,
            vec![("ferron.host", MetricAttributeValue::StaticStr("localhost"))],
        );
        event.trace_context = Some(ferron_observability::EventTraceContext {
            trace_id: [0; 32],
            span_id: [0; 16],
            baggage: Some("tenant.id=acme,other=skip".to_string()),
            sampled: None,
            tracestate: None,
        });

        let mut tracker = DistinctValueTracker::new();
        let datagram = format_metric_datagram(&event, &cfg, None, &mut tracker).unwrap();
        assert_eq!(
            datagram,
            "ferron.test.counter:1|c|#ferron.host:localhost,tenant.id:acme"
        );
    }

    #[test]
    fn baggage_promotion_ignored_without_datadog() {
        let cfg = StatsdBackendConfig::parse_config(&block(vec![(
            "baggage",
            entry(
                vec![],
                Some(block(vec![("key", entry(vec![string("tenant.id")], None))])),
            ),
        )]));
        std::assert_matches!(cfg.dialect, Dialect::Vanilla);

        let mut event = metric(
            "ferron.test.counter",
            MetricType::Counter,
            MetricValue::U64(1),
            None,
            vec![],
        );
        event.trace_context = Some(ferron_observability::EventTraceContext {
            trace_id: [0; 32],
            span_id: [0; 16],
            baggage: Some("tenant.id=acme".to_string()),
            sampled: None,
            tracestate: None,
        });

        let mut tracker = DistinctValueTracker::new();
        let datagram = format_metric_datagram(&event, &cfg, None, &mut tracker).unwrap();
        assert_eq!(datagram, "ferron.test.counter:1|c");
    }

    #[tokio::test]
    async fn round_trip_sends_datagram_over_udp() {
        let receiver = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let target = receiver.local_addr().unwrap();

        let (tx, rx) = async_channel::bounded(16);
        let cancel = tokio_util::sync::CancellationToken::new();
        let consumer = tokio::spawn(run_statsd_consumer(rx, cancel.clone()));

        // Feed a metric event through the sink machinery. The consumer parses
        // the target address from the event's log configuration.
        let mut directives = FxHashMap::default();
        directives.insert(
            "host".to_string(),
            vec![ferron_core::config::ServerConfigurationDirectiveEntry {
                args: vec![ferron_core::config::ServerConfigurationValue::String(
                    "127.0.0.1".to_string(),
                    None,
                )],
                children: None,
                span: None,
            }],
        );
        directives.insert(
            "port".to_string(),
            vec![ferron_core::config::ServerConfigurationDirectiveEntry {
                args: vec![ferron_core::config::ServerConfigurationValue::Number(
                    i64::from(target.port()),
                    None,
                )],
                children: None,
                span: None,
            }],
        );
        directives.insert(
            "prefix".to_string(),
            vec![ferron_core::config::ServerConfigurationDirectiveEntry {
                args: vec![ferron_core::config::ServerConfigurationValue::String(
                    "e2e".to_string(),
                    None,
                )],
                children: None,
                span: None,
            }],
        );
        directives.insert(
            "datadog".to_string(),
            vec![ferron_core::config::ServerConfigurationDirectiveEntry {
                args: vec![ferron_core::config::ServerConfigurationValue::Boolean(
                    true, None,
                )],
                children: None,
                span: None,
            }],
        );
        let block = ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: FxHashMap::default(),
            span: None,
        };
        let sink = StatsdEventSink {
            inner: tx,
            log_config: Arc::new(block),
            control_plane_metadata: None,
        };

        sink.emit(Event::Metric(metric(
            "ferron.http.server.request_count",
            MetricType::Counter,
            MetricValue::U64(1),
            None,
            vec![("ferron.host", MetricAttributeValue::StaticStr("localhost"))],
        )));

        let mut buf = [0u8; 512];
        let (len, from) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            receiver.recv_from(&mut buf),
        )
        .await
        .expect("timed out waiting for datagram")
        .unwrap();
        assert_eq!(from.ip(), target.ip());
        assert_eq!(
            &buf[..len],
            b"e2e.ferron.http.server.request_count:1|c|#ferron.host:localhost"
        );

        cancel.cancel();
        consumer.await.unwrap();
    }

    fn number(n: i64) -> ferron_core::config::ServerConfigurationValue {
        ferron_core::config::ServerConfigurationValue::Number(n, None)
    }

    fn boolean(b: bool) -> ferron_core::config::ServerConfigurationValue {
        ferron_core::config::ServerConfigurationValue::Boolean(b, None)
    }

    fn validate(
        config: &ServerConfigurationBlock,
    ) -> Vec<ferron_core::config::validator::ConfigurationValidatorDiagnostic> {
        use ferron_core::config::validator::{
            ConfigurationValidator, ConfigurationValidatorContext,
        };

        let mut ctx = ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        };
        validator::StatsdObservabilityConfigurationValidator
            .validate_block(config, &mut ctx)
            .unwrap();
        ctx.diagnostics
    }

    #[test]
    fn parse_uses_documented_defaults() {
        let cfg = StatsdBackendConfig::parse_config(&block(vec![]));
        assert_eq!(cfg.host, "127.0.0.1");
        assert_eq!(cfg.port.get(), 8125);
        assert_eq!(cfg.prefix, None);
        std::assert_matches!(cfg.dialect, Dialect::Vanilla);
    }

    #[test]
    fn parse_reads_explicit_values() {
        let cfg = StatsdBackendConfig::parse_config(&block(vec![
            (
                "host",
                entry(vec![string("statsd.internal.example.com")], None),
            ),
            ("port", entry(vec![number(9125)], None)),
            ("prefix", entry(vec![string("web")], None)),
            ("datadog", entry(vec![boolean(true)], None)),
        ]));
        assert_eq!(cfg.host, "statsd.internal.example.com");
        assert_eq!(cfg.port.get(), 9125);
        assert_eq!(cfg.prefix.as_deref(), Some("web"));
        std::assert_matches!(
            cfg.dialect,
            Dialect::DogStatsd { baggage_promotions } if baggage_promotions.is_empty()
        );
    }

    #[test]
    fn parse_reads_baggage_promotions_in_dogstatsd_mode() {
        let cfg = StatsdBackendConfig::parse_config(&block(vec![
            ("datadog", entry(vec![boolean(true)], None)),
            (
                "baggage",
                entry(
                    vec![],
                    Some(block(vec![
                        (
                            "key",
                            entry(
                                vec![string("tenant.id")],
                                Some(block(vec![
                                    ("attribute", entry(vec![string("tenant")], None)),
                                    ("max_distinct", entry(vec![number(5)], None)),
                                ])),
                            ),
                        ),
                        (
                            "key",
                            entry(
                                vec![string("user.role")],
                                Some(block(vec![(
                                    "max_distinct",
                                    entry(vec![boolean(false)], None),
                                )])),
                            ),
                        ),
                    ])),
                ),
            ),
        ]));
        let baggage_promotions = match cfg.dialect {
            Dialect::DogStatsd { baggage_promotions } => baggage_promotions,
            Dialect::Vanilla => panic!("expected the DogStatsD dialect"),
        };
        let [tenant, role] = baggage_promotions.as_slice() else {
            panic!("expected 2 promotions, got {baggage_promotions:?}");
        };
        assert_eq!(tenant.baggage_key, "tenant.id");
        assert_eq!(tenant.attribute_name.as_deref(), Some("tenant"));
        assert_eq!(tenant.signals, Some(SignalSet::METRICS));
        assert_eq!(tenant.max_distinct, Some(5));
        assert_eq!(role.baggage_key, "user.role");
        assert_eq!(role.attribute_name, None);
        assert_eq!(role.signals, Some(SignalSet::METRICS));
        assert_eq!(role.max_distinct, None);
    }

    #[test]
    fn validate_accepts_explicit_datadog_with_baggage() {
        let diagnostics = validate(&block(vec![
            ("host", entry(vec![string("127.0.0.1")], None)),
            ("port", entry(vec![number(8125)], None)),
            ("prefix", entry(vec![string("myapp")], None)),
            ("datadog", entry(vec![boolean(true)], None)),
            (
                "baggage",
                entry(
                    vec![],
                    Some(block(vec![(
                        "key",
                        entry(
                            vec![string("tenant.id")],
                            Some(block(vec![
                                ("attribute", entry(vec![string("tenant.id")], None)),
                                ("max_distinct", entry(vec![number(100)], None)),
                            ])),
                        ),
                    )])),
                ),
            ),
        ]));
        assert!(diagnostics.is_empty(), "{diagnostics:?}");
    }

    #[test]
    fn validate_rejects_port_out_of_range() {
        for port in [0, 65536, -1] {
            let diagnostics = validate(&block(vec![("port", entry(vec![number(port)], None))]));
            let [diagnostic] = diagnostics.as_slice() else {
                panic!("expected 1 diagnostic for port {port}, got {diagnostics:?}");
            };
            std::assert_matches!(
                diagnostic.kind,
                ConfigurationValidatorDiagnosticKind::InvalidConfiguration
            );
        }
        for port in [1, 65535] {
            let diagnostics = validate(&block(vec![("port", entry(vec![number(port)], None))]));
            assert!(diagnostics.is_empty(), "port {port}: {diagnostics:?}");
        }
    }

    #[test]
    fn validate_rejects_reserved_prefix_characters() {
        for prefix in ["my:app", "my|app", "my#app", "my@app"] {
            let diagnostics = validate(&block(vec![("prefix", entry(vec![string(prefix)], None))]));
            let [diagnostic] = diagnostics.as_slice() else {
                panic!("expected 1 diagnostic for prefix {prefix}, got {diagnostics:?}");
            };
            std::assert_matches!(
                diagnostic.kind,
                ConfigurationValidatorDiagnosticKind::InvalidConfiguration
            );
        }
    }

    #[test]
    fn validate_warns_on_baggage_without_datadog() {
        let diagnostics = validate(&block(vec![(
            "baggage",
            entry(
                vec![],
                Some(block(vec![("key", entry(vec![string("tenant.id")], None))])),
            ),
        )]));
        let [diagnostic] = diagnostics.as_slice() else {
            panic!("expected 1 diagnostic, got {diagnostics:?}");
        };
        std::assert_matches!(
            diagnostic.kind,
            ConfigurationValidatorDiagnosticKind::BestPracticeViolation
        );
    }

    fn baggage_key_with(
        children: Vec<(&str, ferron_core::config::ServerConfigurationDirectiveEntry)>,
    ) -> ServerConfigurationBlock {
        block(vec![
            ("datadog", entry(vec![boolean(true)], None)),
            (
                "baggage",
                entry(
                    vec![],
                    Some(block(vec![(
                        "key",
                        entry(vec![string("tenant.id")], Some(block(children))),
                    )])),
                ),
            ),
        ])
    }

    #[test]
    fn validate_warns_on_max_distinct_false() {
        let diagnostics = validate(&baggage_key_with(vec![(
            "max_distinct",
            entry(vec![boolean(false)], None),
        )]));
        let [diagnostic] = diagnostics.as_slice() else {
            panic!("expected 1 diagnostic, got {diagnostics:?}");
        };
        std::assert_matches!(
            diagnostic.kind,
            ConfigurationValidatorDiagnosticKind::BestPracticeViolation
        );
    }

    #[test]
    fn validate_rejects_non_numeric_max_distinct() {
        let diagnostics = validate(&baggage_key_with(vec![(
            "max_distinct",
            entry(vec![string("many")], None),
        )]));
        let [diagnostic] = diagnostics.as_slice() else {
            panic!("expected 1 diagnostic, got {diagnostics:?}");
        };
        std::assert_matches!(
            diagnostic.kind,
            ConfigurationValidatorDiagnosticKind::InvalidConfiguration
        );
    }

    #[test]
    fn validate_reports_unknown_directive_in_baggage_key() {
        let diagnostics = validate(&baggage_key_with(vec![(
            "unknown",
            entry(vec![string("value")], None),
        )]));
        let [diagnostic] = diagnostics.as_slice() else {
            panic!("expected 1 diagnostic, got {diagnostics:?}");
        };
        std::assert_matches!(
            diagnostic.kind,
            ConfigurationValidatorDiagnosticKind::UnknownDirective
        );
    }

    #[test]
    fn validate_rejects_baggage_key_without_name() {
        let diagnostics = validate(&block(vec![
            ("datadog", entry(vec![boolean(true)], None)),
            (
                "baggage",
                entry(vec![], Some(block(vec![("key", entry(vec![], None))]))),
            ),
        ]));
        let [diagnostic] = diagnostics.as_slice() else {
            panic!("expected 1 diagnostic, got {diagnostics:?}");
        };
        std::assert_matches!(
            diagnostic.kind,
            ConfigurationValidatorDiagnosticKind::InvalidConfiguration
        );
    }
}
