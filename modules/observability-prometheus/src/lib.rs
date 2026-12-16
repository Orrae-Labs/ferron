#![forbid(unsafe_code)]

mod endpoint;
mod mutex;
mod validator;

use std::borrow::Cow;
use std::collections::{BTreeMap, HashMap};
use std::error::Error;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use ferron_core::cast::{f64_to_i64_saturating, f64_to_u64_saturating, u64_to_f64};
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
use prometheus_client::encoding::{EncodeLabelKey, EncodeLabelSet, EncodeLabelValue};
use prometheus_client::metrics::counter::Counter;
use prometheus_client::metrics::exemplar::{CounterWithExemplar, HistogramWithExemplars};
use prometheus_client::metrics::family::{Family, MetricConstructor};
use prometheus_client::metrics::gauge::Gauge;
use prometheus_client::metrics::histogram::{self, Histogram, NativeHistogramConfig};
use tokio_util::sync::CancellationToken;

use crate::endpoint::{EndpointState, endpoint_listener_fn};
use crate::mutex::ListenerMutexGuard;

const DEFAULT_BUCKETS: [f64; 11] = [
    0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0,
];

/// A dynamic label set for metrics with arbitrary key-value attributes.
#[derive(Clone, Debug, Hash, PartialEq, Eq)]
struct DynamicLabels(Vec<(String, String)>);

impl EncodeLabelSet for DynamicLabels {
    fn encode(
        &self,
        encoder: &mut prometheus_client::encoding::LabelSetEncoder,
    ) -> Result<(), fmt::Error> {
        for (key, value) in &self.0 {
            let mut label_encoder = encoder.encode_label();
            let mut label_key_encoder = label_encoder.encode_label_key()?;
            EncodeLabelKey::encode(key, &mut label_key_encoder)?;
            let mut label_value_encoder = label_key_encoder.encode_label_value()?;
            EncodeLabelValue::encode(value, &mut label_value_encoder)?;
            label_value_encoder.finish()?;
        }
        Ok(())
    }
}

/// Shared configuration for a Prometheus backend instance
struct PrometheusBackendConfig {
    listen: SocketAddr,
    format: String,
    auth_token: Option<String>,
    native_histograms: bool,
    baggage_promotions: Vec<BaggageKeyPromotion>,
}

/// The Prometheus event sink that emits events to a Prometheus collector
struct PrometheusEventSink {
    inner: async_channel::Sender<ConfiguredEvent>,
    log_config: Arc<ServerConfigurationBlock>,
    control_plane_metadata: Option<Arc<BTreeMap<String, String>>>,
}

impl EventSink for PrometheusEventSink {
    #[inline]
    fn emit(&self, event: Event) {
        if matches!(event, Event::Metric(_)) {
            try_send_event(
                &self.inner,
                Arc::new(event),
                &self.log_config,
                &self.control_plane_metadata,
                "prometheus",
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
                "prometheus",
            );
        }
    }
}

/// Parse the Prometheus backend configuration from a `ServerConfigurationBlock`
fn parse_prometheus_config(config: &ServerConfigurationBlock) -> PrometheusBackendConfig {
    let listen = config
        .get_value("endpoint_listen")
        .and_then(|v| v.as_str())
        .and_then(|s| s.parse::<SocketAddr>().ok())
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 8889)));

    let format = config
        .get_value("endpoint_format")
        .and_then(|v| v.as_str())
        .unwrap_or("text")
        .to_string();

    let auth_token = config
        .get_value("endpoint_auth_token")
        .and_then(|v| v.as_str())
        .map(std::string::ToString::to_string);

    let native_histograms = config
        .get_value("endpoint_native_histograms")
        .and_then(ferron_core::config::ServerConfigurationValue::as_boolean)
        .unwrap_or(false);

    let baggage_promotions = parse_baggage_promotions(config);

    PrometheusBackendConfig {
        listen,
        format,
        auth_token,
        native_histograms,
        baggage_promotions,
    }
}

/// Parse the `baggage` directive from the Prometheus config block.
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
            // A negative limit used to wrap to a huge value, so it saturates to
            // `usize::MAX` (no practical limit) as before.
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

struct PrometheusObservabilityModule {
    inner: async_channel::Receiver<ConfiguredEvent>,
    cancel_token: tokio_util::sync::CancellationToken,
}

impl Module for PrometheusObservabilityModule {
    fn name(&self) -> &'static str {
        "observability-prometheus"
    }

    fn start(
        &self,
        runtime: &mut ferron_core::runtime::Runtime,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let cancel_token = self.cancel_token.clone();
        let rx = self.inner.clone();

        runtime.spawn_secondary_task(async move {
            let mut providers: HashMap<String, PrometheusProviderCache> = HashMap::new();
            let reload_token = RELOAD_TOKEN.load_full();
            let listener_mutex = ListenerMutexGuard::acquire().await;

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

                let config = parse_prometheus_config(&msg.log_config);

                let cache_key = config_cache_key(&config);
                let entry = providers.entry(cache_key).or_insert_with(|| {
                    init_provider(
                        &config,
                        cancel_token.clone(),
                        msg.control_plane_metadata.clone(),
                        &listener_mutex,
                    )
                });

                if let Event::Metric(metric_event) = &*msg.event {
                    emit_metric(
                        &entry.registry,
                        metric_event,
                        &mut entry.metrics_cache,
                        &entry.baggage_promotions,
                        &mut entry.baggage_tracker,
                        entry.control_plane_metadata.as_ref(),
                        entry.native_histograms,
                    )
                    .await;
                }
            }
        });

        Ok(())
    }
}

/// Cached Prometheus providers for a given config
struct PrometheusProviderCache {
    registry: Arc<tokio::sync::RwLock<prometheus_client::registry::Registry>>,
    metrics_cache: MetricCache,
    baggage_promotions: Vec<BaggageKeyPromotion>,
    baggage_tracker: DistinctValueTracker,
    control_plane_metadata: Option<Arc<BTreeMap<String, String>>>,
    native_histograms: bool,
}

type MetricCache = HashMap<&'static str, CachedMetric>;

enum CachedMetric {
    BareCounter(CounterWithExemplar<Vec<(String, String)>>),
    BareGauge(Gauge),
    BareHistogram(Histogram),
    BareHistogramWithExemplars(HistogramWithExemplars<Vec<(String, String)>>),
    FamilyCounter(Family<DynamicLabels, CounterWithExemplar<Vec<(String, String)>>>),
    FamilyGauge(Family<DynamicLabels, Gauge>),
    FamilyHistogram(Family<DynamicLabels, Histogram, NativeHistogramConstructor>),
    FamilyHistogramWithExemplars(
        Family<
            DynamicLabels,
            HistogramWithExemplars<Vec<(String, String)>>,
            ExemplarHistogramConstructor,
        >,
    ),
}

fn config_cache_key(config: &PrometheusBackendConfig) -> String {
    format!("{}|{}", config.listen, config.format)
}

fn init_provider(
    config: &PrometheusBackendConfig,
    reload_token: CancellationToken,
    control_plane_metadata: Option<Arc<BTreeMap<String, String>>>,
    listener_mutex: &ListenerMutexGuard,
) -> PrometheusProviderCache {
    let mut registry = prometheus_client::registry::Registry::default();
    let baggage_promotions = config.baggage_promotions.clone();
    let native_histograms = config.native_histograms;

    // Register self-referential scrape metrics
    let scrape_duration = Histogram::new(histogram::exponential_buckets(0.001, 2.0, 14));
    registry.register(
        "ferron_prometheus_scrape_duration_seconds",
        "Duration of Prometheus scrape requests in seconds",
        scrape_duration.clone(),
    );

    let scrape_total = Counter::default();
    registry.register(
        "ferron_prometheus_scrape",
        "Total number of Prometheus scrape requests",
        scrape_total.clone(),
    );

    let scrape_errors = Counter::default();
    registry.register(
        "ferron_prometheus_scrape_errors",
        "Total number of failed Prometheus scrape requests",
        scrape_errors.clone(),
    );

    let registry = Arc::new(tokio::sync::RwLock::new(registry));

    let endpoint_state = EndpointState {
        registry: registry.clone(),
        format: config.format.clone(),
        scrape_duration,
        scrape_total,
        scrape_errors,
    };
    let socket_addr = config.listen;
    let auth_token = config.auth_token.as_deref().map(Arc::from);
    let listener_mutex = listener_mutex.clone();
    tokio::spawn(async move {
        if let Err(err) = endpoint_listener_fn(
            socket_addr,
            auth_token,
            reload_token,
            endpoint_state,
            listener_mutex,
        )
        .await
        {
            ferron_core::log_warn!("Prometheus endpoint listener at {socket_addr} failed: {err}");
        }
    });

    PrometheusProviderCache {
        registry,
        metrics_cache: HashMap::new(),
        baggage_promotions,
        baggage_tracker: DistinctValueTracker::new(),
        control_plane_metadata,
        native_histograms,
    }
}

fn classic_buckets(buckets: Option<&Cow<'static, [f64]>>) -> Vec<f64> {
    buckets.map_or_else(|| DEFAULT_BUCKETS.to_vec(), |buckets| buckets.to_vec())
}

#[derive(Clone)]
struct NativeHistogramConstructor {
    buckets: Option<Cow<'static, [f64]>>,
}

impl MetricConstructor<Histogram> for NativeHistogramConstructor {
    fn new_metric(&self) -> Histogram {
        Histogram::new_classic_and_native(
            classic_buckets(self.buckets.as_ref()),
            NativeHistogramConfig::new(1.1),
        )
    }
}

#[derive(Clone)]
struct ExemplarHistogramConstructor {
    buckets: Option<Cow<'static, [f64]>>,
}

impl MetricConstructor<HistogramWithExemplars<Vec<(String, String)>>>
    for ExemplarHistogramConstructor
{
    fn new_metric(&self) -> HistogramWithExemplars<Vec<(String, String)>> {
        HistogramWithExemplars::new(classic_buckets(self.buckets.as_ref()).into_iter())
    }
}

fn exemplar_labels(event: &MetricEvent) -> Option<Vec<(String, String)>> {
    // Trace and span IDs are already hex-encoded...
    event
        .trace_context
        .as_ref()
        .filter(|tc| tc.sampled != Some(false))
        .map(|tc| {
            vec![
                (
                    "trace_id".to_string(),
                    String::from_utf8_lossy(&tc.trace_id).to_string(),
                ),
                (
                    "span_id".to_string(),
                    String::from_utf8_lossy(&tc.span_id).to_string(),
                ),
            ]
        })
}

/// How one metric event changes its Prometheus metric.
#[derive(Clone, Copy)]
enum MetricUpdate {
    /// Add to a counter.
    CounterInc(u64),
    /// Add a signed delta to a gauge (up-down counters).
    GaugeInc(i64),
    /// Replace a gauge's value.
    GaugeSet(i64),
    /// Record one histogram observation.
    Observe(f64),
}

impl MetricUpdate {
    /// Map a metric type and value to the update it causes.
    ///
    /// Returns `None` for combinations the exporter does not record: a negative
    /// float counter increment, and value kinds a metric type does not accept.
    fn plan(ty: &MetricType, value: MetricValue) -> Option<Self> {
        match (ty, value) {
            (MetricType::Counter, MetricValue::F64(amount)) => {
                if amount < 0.0 {
                    None
                } else {
                    Some(Self::CounterInc(f64_to_u64_saturating(amount)))
                }
            }
            (MetricType::Counter, MetricValue::U64(amount)) => Some(Self::CounterInc(amount)),
            (MetricType::UpDownCounter, MetricValue::F64(delta)) => {
                Some(Self::GaugeInc(f64_to_i64_saturating(delta)))
            }
            (MetricType::UpDownCounter, MetricValue::I64(delta)) => Some(Self::GaugeInc(delta)),
            (MetricType::Gauge, MetricValue::F64(level)) => {
                Some(Self::GaugeSet(f64_to_i64_saturating(level)))
            }
            (MetricType::Gauge, MetricValue::I64(level)) => Some(Self::GaugeSet(level)),
            (MetricType::Gauge, MetricValue::U64(level)) => {
                Some(Self::GaugeSet(i64::try_from(level).unwrap_or(i64::MAX)))
            }
            (MetricType::Histogram(_), MetricValue::F64(sample)) => Some(Self::Observe(sample)),
            (MetricType::Histogram(_), MetricValue::U64(sample)) => {
                Some(Self::Observe(u64_to_f64(sample)))
            }
            (MetricType::Counter | MetricType::Histogram(_), MetricValue::I64(_))
            | (MetricType::UpDownCounter, MetricValue::U64(_)) => None,
        }
    }
}

fn sanitize_label_value(s: &str) -> String {
    let s = s.trim();
    s.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
}

/// Build the label set for one event: its own attributes, promoted W3C
/// Baggage keys (capped by `tracker`), and control plane metadata.
fn build_labels(
    event: &MetricEvent,
    promotions: &[BaggageKeyPromotion],
    tracker: &mut DistinctValueTracker,
    control_plane_metadata: Option<&Arc<BTreeMap<String, String>>>,
) -> DynamicLabels {
    let mut attrs: Vec<(String, String)> = event
        .attributes
        .iter()
        .map(|(k, v)| {
            let raw = match v {
                MetricAttributeValue::F64(number) => number.to_string(),
                MetricAttributeValue::I64(number) => number.to_string(),
                MetricAttributeValue::String(text) => text.to_owned(),
                MetricAttributeValue::StaticStr(text) => (*text).to_string(),
                MetricAttributeValue::Bool(flag) => {
                    if *flag {
                        "1".to_string()
                    } else {
                        "0".to_string()
                    }
                }
            };
            (k.replace('.', "_"), sanitize_label_value(&raw))
        })
        .collect();

    if let Some(baggage_str) = event
        .trace_context
        .as_ref()
        .and_then(|c| c.baggage.as_deref())
    {
        let extracted = baggage::extract_promoted_keys(baggage_str, promotions, SignalSet::METRICS);
        for attr in extracted {
            let Some(value) = tracker.canonicalize(
                &attr.attribute_name,
                &attr.value,
                promotions
                    .iter()
                    .find(|p| p.effective_attribute_name() == attr.attribute_name)
                    .and_then(|p| p.max_distinct),
            ) else {
                continue;
            };
            attrs.push((attr.attribute_name.replace('.', "_"), value));
        }
    }

    if let Some(metadata) = control_plane_metadata {
        for (key, value) in metadata.iter() {
            let attr_key = format!("ferron_control_plane_{key}");
            attrs.push((attr_key, value.clone()));
        }
    }

    DynamicLabels(attrs)
}

/// Create the Prometheus metric for a name seen for the first time.
///
/// `labelled` picks a `Family` over a bare metric. Histograms use the event's
/// classic buckets (or the defaults when it has none), with native buckets
/// added when `native_histograms` is set and exemplars otherwise.
fn new_cached_metric(ty: &MetricType, native_histograms: bool, labelled: bool) -> CachedMetric {
    match (ty, labelled) {
        (MetricType::Counter, false) => CachedMetric::BareCounter(CounterWithExemplar::default()),
        (MetricType::Counter, true) => CachedMetric::FamilyCounter(Family::default()),
        (MetricType::Gauge | MetricType::UpDownCounter, false) => {
            CachedMetric::BareGauge(Gauge::default())
        }
        (MetricType::Gauge | MetricType::UpDownCounter, true) => {
            CachedMetric::FamilyGauge(Family::default())
        }
        (MetricType::Histogram(buckets), labelled) => {
            if native_histograms {
                let constructor = NativeHistogramConstructor {
                    buckets: buckets.clone(),
                };
                if labelled {
                    CachedMetric::FamilyHistogram(Family::new_with_constructor(constructor))
                } else {
                    let metric: Histogram = constructor.new_metric();
                    CachedMetric::BareHistogram(metric)
                }
            } else {
                let constructor = ExemplarHistogramConstructor {
                    buckets: buckets.clone(),
                };
                if labelled {
                    CachedMetric::FamilyHistogramWithExemplars(Family::new_with_constructor(
                        constructor,
                    ))
                } else {
                    let metric: HistogramWithExemplars<Vec<(String, String)>> =
                        constructor.new_metric();
                    CachedMetric::BareHistogramWithExemplars(metric)
                }
            }
        }
    }
}

/// Register a newly created metric under the event's name and description.
fn register_cached_metric(
    registry: &mut prometheus_client::registry::Registry,
    event: &MetricEvent,
    metric: &CachedMetric,
) {
    let name = event.name.replace('.', "_");
    let help = format_description(event);
    match metric {
        CachedMetric::BareCounter(m) => registry.register(name, help, m.clone()),
        CachedMetric::BareGauge(m) => registry.register(name, help, m.clone()),
        CachedMetric::BareHistogram(m) => registry.register(name, help, m.clone()),
        CachedMetric::BareHistogramWithExemplars(m) => registry.register(name, help, m.clone()),
        CachedMetric::FamilyCounter(m) => registry.register(name, help, m.clone()),
        CachedMetric::FamilyGauge(m) => registry.register(name, help, m.clone()),
        CachedMetric::FamilyHistogram(m) => registry.register(name, help, m.clone()),
        CachedMetric::FamilyHistogramWithExemplars(m) => registry.register(name, help, m.clone()),
    }
}

/// Apply an update to the cached metric. An update whose kind does not match
/// the metric already registered under that name is dropped.
fn apply_update(
    cached: &CachedMetric,
    labels: &DynamicLabels,
    update: MetricUpdate,
    event: &MetricEvent,
) {
    match (cached, update) {
        (CachedMetric::BareCounter(c), MetricUpdate::CounterInc(amount)) => {
            c.inc_by(amount, exemplar_labels(event), None);
        }
        (CachedMetric::FamilyCounter(f), MetricUpdate::CounterInc(amount)) => {
            f.get_or_create(labels)
                .inc_by(amount, exemplar_labels(event), None);
        }
        (CachedMetric::BareGauge(g), MetricUpdate::GaugeInc(delta)) => {
            g.inc_by(delta);
        }
        (CachedMetric::FamilyGauge(f), MetricUpdate::GaugeInc(delta)) => {
            f.get_or_create(labels).inc_by(delta);
        }
        (CachedMetric::BareGauge(g), MetricUpdate::GaugeSet(level)) => {
            g.set(level);
        }
        (CachedMetric::FamilyGauge(f), MetricUpdate::GaugeSet(level)) => {
            f.get_or_create(labels).set(level);
        }
        (CachedMetric::BareHistogram(h), MetricUpdate::Observe(sample)) => {
            h.observe(sample);
        }
        (CachedMetric::FamilyHistogram(f), MetricUpdate::Observe(sample)) => {
            f.get_or_create(labels).observe(sample);
        }
        (CachedMetric::BareHistogramWithExemplars(h), MetricUpdate::Observe(sample)) => {
            h.observe(sample, exemplar_labels(event), None);
        }
        (CachedMetric::FamilyHistogramWithExemplars(f), MetricUpdate::Observe(sample)) => {
            f.get_or_create(labels)
                .observe(sample, exemplar_labels(event), None);
        }
        (
            CachedMetric::BareCounter(_) | CachedMetric::FamilyCounter(_),
            MetricUpdate::GaugeInc(_) | MetricUpdate::GaugeSet(_) | MetricUpdate::Observe(_),
        )
        | (
            CachedMetric::BareGauge(_) | CachedMetric::FamilyGauge(_),
            MetricUpdate::CounterInc(_) | MetricUpdate::Observe(_),
        )
        | (
            CachedMetric::BareHistogram(_)
            | CachedMetric::FamilyHistogram(_)
            | CachedMetric::BareHistogramWithExemplars(_)
            | CachedMetric::FamilyHistogramWithExemplars(_),
            MetricUpdate::CounterInc(_) | MetricUpdate::GaugeInc(_) | MetricUpdate::GaugeSet(_),
        ) => {}
    }
}

async fn emit_metric(
    registry: &tokio::sync::RwLock<prometheus_client::registry::Registry>,
    event: &MetricEvent,
    cache: &mut MetricCache,
    promotions: &[BaggageKeyPromotion],
    tracker: &mut DistinctValueTracker,
    control_plane_metadata: Option<&Arc<BTreeMap<String, String>>>,
    native_histograms: bool,
) {
    let labels = build_labels(event, promotions, tracker, control_plane_metadata);

    let Some(update) = MetricUpdate::plan(&event.ty, event.value) else {
        return;
    };

    let cached = match cache.entry(event.name) {
        std::collections::hash_map::Entry::Occupied(e) => e.into_mut(),
        std::collections::hash_map::Entry::Vacant(e) => {
            let metric = new_cached_metric(&event.ty, native_histograms, !labels.0.is_empty());
            register_cached_metric(&mut *registry.write().await, event, &metric);
            e.insert(metric)
        }
    };
    apply_update(cached, &labels, update, event);
}

fn format_description(event: &MetricEvent) -> String {
    let base = event.description.as_ref().map_or_else(
        || "No description provided".to_string(),
        |d| d.to_string().trim_end_matches('.').to_string(),
    );
    let unit_suffix = event
        .unit
        .as_ref()
        .map_or_else(String::new, |unit| format!(" (unit: {unit})"));
    format!("{base}{unit_suffix}")
}

struct PrometheusObservabilityProvider {
    shared: Arc<SharedEventChannel>,
}

impl Provider<ObservabilityContext> for PrometheusObservabilityProvider {
    fn name(&self) -> &'static str {
        "prometheus"
    }

    fn execute(&self, ctx: &mut ObservabilityContext) -> Result<(), Box<dyn Error>> {
        let sender = self.shared.get_or_init().0.clone();
        try_send_event(
            &sender,
            Arc::new(Event::Access(Arc::new(InitAccessEvent))),
            &ctx.log_config,
            &ctx.control_plane_metadata,
            "prometheus",
        );
        ctx.sink = Some(Arc::new(PrometheusEventSink {
            inner: sender,
            log_config: ctx.log_config.clone(),
            control_plane_metadata: ctx.control_plane_metadata.clone(),
        }));
        Ok(())
    }
}

pub struct PrometheusObservabilityModuleLoader {
    shared: Arc<SharedEventChannel>,
    cancel_token: tokio_util::sync::CancellationToken,
}

impl Default for PrometheusObservabilityModuleLoader {
    fn default() -> Self {
        Self {
            // Allocated lazily once the backend is selected by the
            // configuration, avoiding ~4 MB of idle memory when unused.
            shared: Arc::new(SharedEventChannel::new()),
            cancel_token: tokio_util::sync::CancellationToken::new(),
        }
    }
}

impl ModuleLoader for PrometheusObservabilityModuleLoader {
    fn register_providers(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        let shared = self.shared.clone();

        registry.with_provider::<ObservabilityContext, _>(move || {
            Arc::new(PrometheusObservabilityProvider {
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

        if !config_uses_provider(&config, "prometheus") {
            return Ok(());
        }

        modules.push(Arc::new(PrometheusObservabilityModule {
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
                    name: "endpoint_listen",
                    usage: "endpoint_listen <address>",
                    description: "This directive specifies the listen address for the Prometheus metrics endpoint.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "endpoint_format",
                    usage: "endpoint_format <format>",
                    description: "This directive specifies the format of the Prometheus metrics endpoint.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "endpoint_auth_token",
                    usage: "endpoint_auth_token <token>",
                    description: "This directive sets the authentication token for the Prometheus metrics endpoint.",
                    applicable_protocols: None,
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("observability"),
            )
            .register(
                Directive {
                    name: "endpoint_native_histograms",
                    usage: "endpoint_native_histograms [bool]",
                    description: "This directive enables native histograms on the Prometheus metrics endpoint.",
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
                    description: "This directive configures baggage key promotion for Prometheus. Contains key blocks with attribute and max_distinct.",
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
            config_validator_scoped_key!("observability", "prometheus"),
            Box::new(validator::PrometheusObservabilityConfigurationValidator),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn event(
        name: &'static str,
        ty: MetricType,
        value: MetricValue,
        attributes: Vec<(&'static str, MetricAttributeValue)>,
    ) -> MetricEvent {
        MetricEvent {
            name,
            attributes,
            ty,
            value,
            unit: None,
            description: None,
            trace_context: None,
        }
    }

    /// Feed events through `emit_metric` and return the text exposition.
    async fn render(events: &[MetricEvent]) -> String {
        render_with_native_histograms(events, false).await
    }

    async fn render_with_native_histograms(
        events: &[MetricEvent],
        native_histograms: bool,
    ) -> String {
        let registry = tokio::sync::RwLock::new(prometheus_client::registry::Registry::default());
        let mut cache = MetricCache::new();
        let mut tracker = DistinctValueTracker::new();
        for event in events {
            emit_metric(
                &registry,
                event,
                &mut cache,
                &[],
                &mut tracker,
                None,
                native_histograms,
            )
            .await;
        }
        let mut text = String::new();
        prometheus_client::encoding::text::encode(&mut text, &*registry.read().await).unwrap();
        text
    }

    #[tokio::test]
    async fn counter_adds_integer_and_float_increments() {
        let text = render(&[
            event(
                "req.count",
                MetricType::Counter,
                MetricValue::U64(2),
                vec![],
            ),
            event(
                "req.count",
                MetricType::Counter,
                MetricValue::F64(3.7),
                vec![],
            ),
        ])
        .await;
        // 3.7 truncates toward zero, as the `as` cast it replaces did.
        assert!(text.contains("req_count_total 5"), "{text}");
    }

    #[tokio::test]
    async fn negative_float_counter_is_not_registered() {
        let text = render(&[event(
            "neg.count",
            MetricType::Counter,
            MetricValue::F64(-1.0),
            vec![],
        )])
        .await;
        assert!(!text.contains("neg_count"), "{text}");
    }

    #[tokio::test]
    async fn gauge_set_saturates_large_unsigned_values() {
        let text = render(&[event(
            "big.gauge",
            MetricType::Gauge,
            MetricValue::U64(u64::MAX),
            vec![],
        )])
        .await;
        assert!(text.contains(&format!("big_gauge {}", i64::MAX)), "{text}");
    }

    #[tokio::test]
    async fn up_down_counter_accumulates_signed_deltas_per_label() {
        let label = || vec![("cpu.mode", MetricAttributeValue::StaticStr("user"))];
        let text = render(&[
            event(
                "mem.use",
                MetricType::UpDownCounter,
                MetricValue::I64(10),
                label(),
            ),
            event(
                "mem.use",
                MetricType::UpDownCounter,
                MetricValue::F64(-4.0),
                label(),
            ),
        ])
        .await;
        assert!(text.contains("mem_use{cpu_mode=\"user\"} 6"), "{text}");
    }

    #[tokio::test]
    async fn classic_histogram_uses_the_event_buckets() {
        for labels in [
            vec![],
            vec![("route", MetricAttributeValue::StaticStr("a"))],
        ] {
            let text = render(&[event(
                "custom.lat",
                MetricType::Histogram(Some(Cow::Borrowed(&[0.5, 7.0]))),
                MetricValue::F64(3.0),
                labels,
            )])
            .await;
            assert!(text.contains("le=\"7.0\""), "{text}");
            assert!(!text.contains("le=\"0.005\""), "{text}");
        }
    }

    #[tokio::test]
    async fn native_histogram_keeps_the_event_classic_buckets() {
        // Requirement: with native histograms on, a histogram still exports
        // the event's classic buckets, labelled or not.
        for labels in [
            vec![],
            vec![("route", MetricAttributeValue::StaticStr("a"))],
        ] {
            let text = render_with_native_histograms(
                &[event(
                    "custom.lat",
                    MetricType::Histogram(Some(Cow::Borrowed(&[0.5, 7.0]))),
                    MetricValue::F64(3.0),
                    labels,
                )],
                true,
            )
            .await;
            assert!(text.contains("le=\"7.0\""), "{text}");
            assert!(!text.contains("le=\"0.005\""), "{text}");
            assert!(text.contains("custom_lat_count"), "{text}");
        }
    }

    #[tokio::test]
    async fn histogram_records_and_mismatched_kind_is_dropped() {
        let text = render(&[
            event(
                "lat",
                MetricType::Histogram(None),
                MetricValue::U64(1),
                vec![],
            ),
            // Same name, different kind: dropped, the histogram stays.
            event("lat", MetricType::Gauge, MetricValue::I64(7), vec![]),
        ])
        .await;
        assert!(text.contains("lat_count 1"), "{text}");
        assert!(text.contains("lat_sum 1.0"), "{text}");
        assert!(!text.contains("lat 7"), "{text}");
    }
}
