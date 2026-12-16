//! Metric pipeline: per-series accumulation and periodic export.
//!
//! The [`MetricStore`] accumulates `MetricEvent`s into per-series aggregators
//! keyed by `(metric name, attributes)`. A `MetricReader` background task
//! collects all series once per read interval (the `read_interval`
//! directive, 30 s by default) and exports them as one
//! `ExportMetricsServiceRequest`.
//!
//! Aggregators:
//!
//! - counters: monotonic running sum, cumulative from the first observation.
//! - up-down counters: non-monotonic running sum (i64/f64).
//! - gauges: the last recorded value.
//! - histograms: Base2 exponential buckets (`max_scale 20`, `max_size 160`)
//!   by default, or explicit-boundary buckets with the
//!   `native_histograms false` directive. The exponential binning math lives
//!   in the [`bin`] module, proven by property tests.
//!
//! Exemplars: a ring buffer of capacity 1 per series keeps the last
//! measurement whose trace context is not marked unsampled. Its trace and
//! span IDs are decoded from hex to raw bytes and attached to the exported
//! sum or histogram data point.

mod bin;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod histogram;
mod tests;

use std::collections::HashMap;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Once};
use std::time::{Duration, SystemTime};

use dashmap::DashMap;
use ferron_core::cast::u64_to_f64;
use ferron_observability::baggage::{
    BaggageKeyPromotion, DistinctValueTracker, SignalSet, extract_promoted_keys,
};
use ferron_observability::{MetricEvent, MetricType, MetricValue};

use self::histogram::{ExplicitHistogram, ExpoHistogram};

use crate::convert::{
    any_string, build_resource, build_scope, decode_span_id, decode_trace_id, kv,
    metric_key_values, nanos,
};
use crate::proto::opentelemetry::proto::collector::metrics::v1::ExportMetricsServiceRequest;
use crate::proto::opentelemetry::proto::common::v1::{KeyValue, any_value};
use crate::proto::opentelemetry::proto::metrics::v1::{
    AggregationTemporality, ExponentialHistogram, ExponentialHistogramDataPoint, Gauge, Histogram,
    HistogramDataPoint, Metric, NumberDataPoint, ResourceMetrics, ScopeMetrics, Sum, exemplar,
    number_data_point,
};
use crate::proto::opentelemetry::proto::resource::v1::Resource;
use crate::transport::client::{ExportResult, OtlpTransport};

const METRIC_SCOPE: &str = "ferron";

/// The bucket layout of histogram series (`native_histograms` directive).
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum HistogramLayout {
    /// Base-2 exponential (native) buckets.
    Exponential,
    /// Explicit bucket boundaries.
    Explicit,
}

/// Whether series keep an exemplar sample (`exemplars` directive).
#[derive(Clone, Copy, Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ExemplarCapture {
    Enabled,
    Disabled,
}

/// A stored exemplar: one sample measurement that carried a trace context.
#[derive(Clone, Copy)]
struct StoredExemplar {
    trace_id: [u8; 16],
    span_id: [u8; 8],
    time: u64,
    value: Scalar,
}

/// A numeric value accumulated by a series. The variant is fixed by the
/// instrument type of the first observation.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Scalar {
    Double(f64),
    Int(i64),
    Uint(u64),
}

impl Scalar {
    #[inline]
    const fn of(value: MetricValue) -> Self {
        match value {
            MetricValue::F64(v) => Self::Double(v),
            MetricValue::I64(v) => Self::Int(v),
            MetricValue::U64(v) => Self::Uint(v),
        }
    }
}

/// The aggregate of one metric series.
#[derive(Debug)]
enum Aggregate {
    Sum { value: Scalar, monotonic: bool },
    Gauge { value: Scalar },
    Histogram(HistogramAgg),
}

/// The histogram layout selected for a series: the base-2 exponential
/// (native) layout, or explicit bucket boundaries.
#[derive(Debug)]
enum HistogramAgg {
    Expo(ExpoHistogram),
    Explicit(ExplicitHistogram),
}

impl HistogramAgg {
    #[inline]
    fn record(&mut self, value: f64) {
        match self {
            Self::Expo(histogram) => histogram.record(value),
            Self::Explicit(histogram) => histogram.record(value),
        }
    }
}

impl Aggregate {
    /// Returns `None` for the instrument and value pairs that have no
    /// aggregate (counter with `I64`, up-down counter with `U64`, histogram
    /// with `I64`); the event is then dropped.
    #[inline]
    fn for_event(ty: &MetricType, value: MetricValue, layout: HistogramLayout) -> Option<Self> {
        match (ty, value) {
            (MetricType::Counter, MetricValue::F64(_)) => Some(Self::Sum {
                value: Scalar::Double(0.0),
                monotonic: true,
            }),
            (MetricType::Counter, MetricValue::U64(_)) => Some(Self::Sum {
                value: Scalar::Uint(0),
                monotonic: true,
            }),
            (MetricType::UpDownCounter, MetricValue::F64(_)) => Some(Self::Sum {
                value: Scalar::Double(0.0),
                monotonic: false,
            }),
            (MetricType::UpDownCounter, MetricValue::I64(_)) => Some(Self::Sum {
                value: Scalar::Int(0),
                monotonic: false,
            }),
            (MetricType::Gauge, MetricValue::F64(_)) => Some(Self::Gauge {
                value: Scalar::Double(0.0),
            }),
            (MetricType::Gauge, MetricValue::I64(_)) => Some(Self::Gauge {
                value: Scalar::Int(0),
            }),
            (MetricType::Gauge, MetricValue::U64(_)) => Some(Self::Gauge {
                value: Scalar::Uint(0),
            }),
            (MetricType::Histogram(buckets), MetricValue::F64(_) | MetricValue::U64(_)) => {
                let aggregate = match layout {
                    HistogramLayout::Exponential => HistogramAgg::Expo(ExpoHistogram::new()),
                    HistogramLayout::Explicit => HistogramAgg::Explicit(
                        buckets
                            .to_owned()
                            .map_or_else(ExplicitHistogram::new, ExplicitHistogram::with_buckets),
                    ),
                };
                Some(Self::Histogram(aggregate))
            }
            (MetricType::Counter | MetricType::Histogram(_), MetricValue::I64(_))
            | (MetricType::UpDownCounter, MetricValue::U64(_)) => None,
        }
    }
}

/// Apply one measurement to a series aggregate. Returns `false`, leaving the
/// aggregate untouched, when the instrument type does not match the
/// aggregate, when the value kind has no aggregate for that type, or when
/// the sum refuses the delta (see [`add_to_counter`] and
/// [`add_to_up_down_counter`]). A gauge takes any value kind.
#[inline]
fn apply(aggregate: &mut Aggregate, ty: &MetricType, value: MetricValue) -> bool {
    match (ty, aggregate, value) {
        (MetricType::Counter, Aggregate::Sum { value: sum, .. }, delta) => {
            add_to_counter(sum, delta)
        }
        (MetricType::UpDownCounter, Aggregate::Sum { value: sum, .. }, delta) => {
            add_to_up_down_counter(sum, delta)
        }
        (MetricType::Gauge, Aggregate::Gauge { value: last }, value) => {
            *last = Scalar::of(value);
            true
        }
        (MetricType::Histogram(_), Aggregate::Histogram(histogram), MetricValue::F64(value)) => {
            histogram.record(value);
            true
        }
        (MetricType::Histogram(_), Aggregate::Histogram(histogram), MetricValue::U64(value)) => {
            histogram.record(u64_to_f64(value));
            true
        }
        (MetricType::Histogram(_), Aggregate::Histogram(_), MetricValue::I64(_))
        | (
            MetricType::Counter | MetricType::UpDownCounter,
            Aggregate::Gauge { .. } | Aggregate::Histogram(_),
            MetricValue::F64(_) | MetricValue::U64(_) | MetricValue::I64(_),
        )
        | (
            MetricType::Gauge,
            Aggregate::Sum { .. } | Aggregate::Histogram(_),
            MetricValue::F64(_) | MetricValue::U64(_) | MetricValue::I64(_),
        )
        | (
            MetricType::Histogram(_),
            Aggregate::Sum { .. } | Aggregate::Gauge { .. },
            MetricValue::F64(_) | MetricValue::U64(_) | MetricValue::I64(_),
        ) => false,
    }
}

/// Add a counter delta to a sum. Returns `false`, leaving the sum
/// untouched, for a negative delta, a value kind other than the one the sum
/// was created with, an `I64` value, or a `U64` overflow.
#[inline]
fn add_to_counter(sum: &mut Scalar, delta: MetricValue) -> bool {
    match (sum, delta) {
        (Scalar::Double(sum), MetricValue::F64(delta)) => {
            if delta < 0.0 {
                return false;
            }
            *sum += delta;
            true
        }
        (Scalar::Uint(sum), MetricValue::U64(delta)) => {
            let Some(total) = sum.checked_add(delta) else {
                return false;
            };
            *sum = total;
            true
        }
        (Scalar::Int(_) | Scalar::Uint(_), MetricValue::F64(_))
        | (Scalar::Double(_) | Scalar::Int(_), MetricValue::U64(_))
        | (Scalar::Double(_) | Scalar::Int(_) | Scalar::Uint(_), MetricValue::I64(_)) => false,
    }
}

/// Add an up-down counter delta to a sum. Returns `false`, leaving the sum
/// untouched, for a value kind other than the one the sum was created with,
/// a `U64` value, or an `I64` overflow.
// FIXME: the sum's own `monotonic` flag is not checked, so an up-down
// counter event that shares a counter series' name and attributes adds a
// negative delta to a monotonic sum.
#[inline]
fn add_to_up_down_counter(sum: &mut Scalar, delta: MetricValue) -> bool {
    match (sum, delta) {
        (Scalar::Double(sum), MetricValue::F64(delta)) => {
            *sum += delta;
            true
        }
        (Scalar::Int(sum), MetricValue::I64(delta)) => {
            let Some(total) = sum.checked_add(delta) else {
                return false;
            };
            *sum = total;
            true
        }
        (Scalar::Int(_) | Scalar::Uint(_), MetricValue::F64(_))
        | (Scalar::Double(_) | Scalar::Uint(_), MetricValue::I64(_))
        | (Scalar::Double(_) | Scalar::Int(_) | Scalar::Uint(_), MetricValue::U64(_)) => false,
    }
}

/// One metric series: a named aggregate over one attribute set.
struct Series {
    name: String,
    description: String,
    unit: String,
    attributes: Vec<KeyValue>,
    aggregate: Aggregate,
    /// UNIX epoch nanoseconds of the first recorded observation (cumulative
    /// temporality: this stays fixed for the life of the series).
    start_time: u64,
    /// The last exemplar sample (ring capacity 1).
    exemplar: Option<StoredExemplar>,
}

impl Series {
    /// Record one measurement, updating the aggregate and, when `capture` is
    /// enabled, the exemplar ring. Returns `false` when the measurement does not
    /// apply to the series aggregate (a type mismatch, or a negative delta on
    /// a monotonic counter); the series is left untouched.
    #[inline]
    fn record(&mut self, event: &MetricEvent, now: u64, capture: ExemplarCapture) -> bool {
        if !apply(&mut self.aggregate, &event.ty, event.value) {
            return false;
        }
        // FIXME: 0 is both "no start time yet" and a clock reading before the
        // UNIX epoch, so a series first recorded with such a clock takes its
        // start time from its next record. Give the start time its own type.
        if self.start_time == 0 {
            self.start_time = now;
        }
        match capture {
            ExemplarCapture::Enabled => self.capture_exemplar(event, now),
            ExemplarCapture::Disabled => {}
        }
        true
    }

    #[inline]
    fn capture_exemplar(&mut self, event: &MetricEvent, now: u64) {
        if let Some(ctx) = &event.trace_context
            && ctx.sampled != Some(false)
            && let (Some(trace_id), Some(span_id)) =
                (decode_trace_id(&ctx.trace_id), decode_span_id(&ctx.span_id))
        {
            self.exemplar = Some(StoredExemplar {
                trace_id,
                span_id,
                time: now,
                value: Scalar::of(event.value),
            });
        }
    }

    /// Export this series as one data point for the OTLP `Metric` grouping,
    /// with its name, description and unit.
    #[inline]
    fn export(&self, now: u64) -> (String, String, String, SeriesPoint) {
        let attributes = self.attributes.clone();
        let exemplars = self.exemplar.iter().copied().map(exemplar_proto).collect();
        let point = match &self.aggregate {
            Aggregate::Sum { value, monotonic } => SeriesPoint::Sum {
                monotonic: *monotonic,
                point: NumberDataPoint {
                    attributes,
                    start_time_unix_nano: self.start_time,
                    time_unix_nano: now,
                    exemplars,
                    flags: 0,
                    value: Some(number_value(*value)),
                },
            },
            Aggregate::Gauge { value } => SeriesPoint::Gauge(NumberDataPoint {
                attributes,
                start_time_unix_nano: self.start_time,
                time_unix_nano: now,
                exemplars: Vec::new(),
                flags: 0,
                value: Some(number_value(*value)),
            }),
            Aggregate::Histogram(HistogramAgg::Expo(histogram)) => SeriesPoint::Exponential(
                histogram.to_proto(attributes, self.start_time, now, exemplars),
            ),
            Aggregate::Histogram(HistogramAgg::Explicit(histogram)) => SeriesPoint::Explicit(
                histogram.to_proto(attributes, self.start_time, now, exemplars),
            ),
        };
        (
            self.name.clone(),
            self.description.clone(),
            self.unit.clone(),
            point,
        )
    }
}

#[inline]
const fn saturating_i64(value: u64) -> i64 {
    if value > i64::MAX.unsigned_abs() {
        i64::MAX
    } else {
        value.cast_signed()
    }
}

#[inline]
const fn number_value(
    value: Scalar,
) -> crate::proto::opentelemetry::proto::metrics::v1::number_data_point::Value {
    match value {
        Scalar::Double(v) => number_data_point::Value::AsDouble(v),
        Scalar::Int(v) => number_data_point::Value::AsInt(v),
        // OTLP has no unsigned number; values above `i64::MAX` saturate.
        Scalar::Uint(v) => number_data_point::Value::AsInt(saturating_i64(v)),
    }
}

#[inline]
fn exemplar_proto(
    exemplar: StoredExemplar,
) -> crate::proto::opentelemetry::proto::metrics::v1::Exemplar {
    crate::proto::opentelemetry::proto::metrics::v1::Exemplar {
        filtered_attributes: Vec::new(),
        time_unix_nano: exemplar.time,
        span_id: exemplar.span_id.to_vec(),
        trace_id: exemplar.trace_id.to_vec(),
        value: Some(match exemplar.value {
            Scalar::Double(v) => exemplar::Value::AsDouble(v),
            Scalar::Int(v) => exemplar::Value::AsInt(v),
            Scalar::Uint(v) => exemplar::Value::AsInt(saturating_i64(v)),
        }),
    }
}

/// The aggregation kind of a metric; distinguishes groups that cannot share
/// one `Metric` message.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum MetricKind {
    Gauge,
    Sum { monotonic: bool },
    ExponentialHistogram,
    Histogram,
}

/// The serialized form of one series' data point, tagged with the metric
/// kind it belongs to.
enum SeriesPoint {
    Gauge(NumberDataPoint),
    Sum {
        monotonic: bool,
        point: NumberDataPoint,
    },
    Exponential(ExponentialHistogramDataPoint),
    Explicit(HistogramDataPoint),
}

impl SeriesPoint {
    #[inline]
    const fn kind(&self) -> MetricKind {
        match self {
            Self::Gauge(_) => MetricKind::Gauge,
            Self::Sum { monotonic, .. } => MetricKind::Sum {
                monotonic: *monotonic,
            },
            Self::Exponential(_) => MetricKind::ExponentialHistogram,
            Self::Explicit(_) => MetricKind::Histogram,
        }
    }
}

/// The points of one metric group, typed by the group's kind so a group can
/// only hold points of one representation.
enum GroupPoints {
    Gauge(Vec<NumberDataPoint>),
    Sum {
        monotonic: bool,
        points: Vec<NumberDataPoint>,
    },
    Exponential(Vec<ExponentialHistogramDataPoint>),
    Explicit(Vec<HistogramDataPoint>),
}

impl GroupPoints {
    #[inline]
    fn new(point: SeriesPoint) -> Self {
        match point {
            SeriesPoint::Gauge(point) => Self::Gauge(vec![point]),
            SeriesPoint::Sum { monotonic, point } => Self::Sum {
                monotonic,
                points: vec![point],
            },
            SeriesPoint::Exponential(point) => Self::Exponential(vec![point]),
            SeriesPoint::Explicit(point) => Self::Explicit(vec![point]),
        }
    }

    /// Add a point of this group's kind. A point of another kind is handed
    /// back unchanged.
    #[inline]
    fn push(&mut self, point: SeriesPoint) -> Option<SeriesPoint> {
        match (&mut *self, point) {
            (Self::Gauge(points), SeriesPoint::Gauge(point))
            | (Self::Sum { points, .. }, SeriesPoint::Sum { point, .. }) => {
                points.push(point);
                None
            }
            (Self::Exponential(points), SeriesPoint::Exponential(point)) => {
                points.push(point);
                None
            }
            (Self::Explicit(points), SeriesPoint::Explicit(point)) => {
                points.push(point);
                None
            }
            (
                Self::Gauge(_) | Self::Sum { .. } | Self::Exponential(_) | Self::Explicit(_),
                other @ (SeriesPoint::Gauge(_)
                | SeriesPoint::Sum { .. }
                | SeriesPoint::Exponential(_)
                | SeriesPoint::Explicit(_)),
            ) => Some(other),
        }
    }
}

/// An in-progress group of points that share a metric name and representation.
struct MetricGroup {
    name: String,
    description: String,
    unit: String,
    points: GroupPoints,
}

impl MetricGroup {
    #[inline]
    fn finish(self) -> Metric {
        let data = match self.points {
            GroupPoints::Gauge(data_points) => {
                crate::proto::opentelemetry::proto::metrics::v1::metric::Data::Gauge(Gauge {
                    data_points,
                })
            }
            GroupPoints::Sum {
                monotonic,
                points: data_points,
            } => crate::proto::opentelemetry::proto::metrics::v1::metric::Data::Sum(Sum {
                data_points,
                aggregation_temporality: i32::from(AggregationTemporality::Cumulative),
                is_monotonic: monotonic,
            }),
            GroupPoints::Exponential(data_points) => {
                crate::proto::opentelemetry::proto::metrics::v1::metric::Data::ExponentialHistogram(
                    ExponentialHistogram {
                        data_points,
                        aggregation_temporality: i32::from(AggregationTemporality::Cumulative),
                    },
                )
            }
            GroupPoints::Explicit(data_points) => {
                crate::proto::opentelemetry::proto::metrics::v1::metric::Data::Histogram(
                    Histogram {
                        data_points,
                        aggregation_temporality: i32::from(AggregationTemporality::Cumulative),
                    },
                )
            }
        };
        Metric {
            name: self.name,
            description: self.description,
            unit: self.unit,
            metadata: Vec::new(),
            data: Some(data),
        }
    }
}

/// The per-series accumulator registry, shared by the event loop (recorder)
/// and the reader task (collector).
#[derive(Clone)]
pub(crate) struct MetricStore {
    inner: Arc<MetricStoreInner>,
}

struct MetricStoreInner {
    series: DashMap<String, Series, foldhash::fast::RandomState>,
    exemplar_capture: ExemplarCapture,
    histogram_layout: HistogramLayout,
}

impl MetricStore {
    #[inline]
    fn new(exemplar_capture: ExemplarCapture, histogram_layout: HistogramLayout) -> Self {
        Self {
            inner: Arc::new(MetricStoreInner {
                series: DashMap::default(),
                exemplar_capture,
                histogram_layout,
            }),
        }
    }

    /// Record one metric event into its series, creating the series on first
    /// observation. A first observation that does not apply to the aggregate
    /// (for example a negative delta on a monotonic counter) does not create
    /// the series; a phantom zero-valued series would otherwise be exported on
    /// every read interval forever.
    #[inline]
    pub(crate) fn record(
        &self,
        event: &MetricEvent,
        promotions: &[BaggageKeyPromotion],
        tracker: &mut DistinctValueTracker,
    ) {
        let Some(aggregate) =
            Aggregate::for_event(&event.ty, event.value, self.inner.histogram_layout)
        else {
            return;
        };
        let attributes = attributes_for(event, promotions, tracker);
        let key = series_key(event.name, &attributes);
        let now = nanos(SystemTime::now());
        match self.inner.series.entry(key) {
            dashmap::Entry::Occupied(mut occupied) => {
                occupied
                    .get_mut()
                    .record(event, now, self.inner.exemplar_capture);
            }
            dashmap::Entry::Vacant(vacant) => {
                let mut series = Series {
                    name: event.name.to_string(),
                    description: event.description.unwrap_or_default().to_string(),
                    unit: event.unit.unwrap_or_default().to_string(),
                    attributes,
                    aggregate,
                    start_time: now,
                    exemplar: None,
                };
                if series.record(event, now, self.inner.exemplar_capture) {
                    vacant.insert(series);
                }
            }
        }
    }

    /// Collect all series into per-name metric groups. Returns `None` when
    /// there is nothing to export yet, so the reader does not emit empty
    /// envelopes. `points` counts the metric data points collected.
    #[inline]
    fn collect(&self) -> Option<(Vec<Metric>, usize)> {
        let mut group_index: HashMap<(String, MetricKind), usize, foldhash::fast::RandomState> =
            HashMap::default();
        let mut groups: Vec<MetricGroup> = Vec::new();
        let mut points = 0;

        let now = nanos(SystemTime::now());
        let mut is_empty = true;

        for metric in &self.inner.series {
            is_empty = false;
            let (name, description, unit, point) = metric.export(now);
            let key = (name.clone(), point.kind());
            let new_group_point = match group_index
                .get(&key)
                .and_then(|&index| groups.get_mut(index))
            {
                Some(group) => group.points.push(point),
                None => Some(point),
            };
            // The kind is part of the key, so an existing group always takes
            // the point; a point it handed back would get its own group.
            if let Some(point) = new_group_point {
                group_index.insert(key, groups.len());
                groups.push(MetricGroup {
                    name,
                    description,
                    unit,
                    points: GroupPoints::new(point),
                });
            }
            points += 1;
        }

        if is_empty {
            return None;
        }

        Some((
            groups.into_iter().map(MetricGroup::finish).collect(),
            points,
        ))
    }
}

static FAILED_EXPORT_WARNED: Once = Once::new();

/// Warn once that an OTLP export failed. The metric store is cumulative, so
/// the collected points are retained and re-exported on the next read
/// interval; the warning exists so a failing receiver is noticed without
/// claiming the points were dropped.
#[inline]
fn warn_failed_export() {
    FAILED_EXPORT_WARNED.call_once(|| {
        ferron_core::log_warn!(
            "OTLP metric export failed (`otlp` observability backend). \
        The data is retained and retried on the next read interval. \
        This may be caused by a failing OTLP receiver."
        );
    });
}

/// Build the attribute set for a metric event: typed event attributes plus
/// promoted baggage keys, deduplicated by the series key this feeds into.
#[inline]
fn attributes_for(
    event: &MetricEvent,
    promotions: &[BaggageKeyPromotion],
    tracker: &mut DistinctValueTracker,
) -> Vec<KeyValue> {
    let mut attributes = metric_key_values(&event.attributes);
    if let Some(baggage_str) = event
        .trace_context
        .as_ref()
        .and_then(|ctx| ctx.baggage.as_deref())
    {
        let extracted = extract_promoted_keys(baggage_str, promotions, SignalSet::METRICS);
        for attribute in extracted {
            let Some(value) = tracker.canonicalize(
                &attribute.attribute_name,
                &attribute.value,
                promotions
                    .iter()
                    .find(|promotion| {
                        promotion.effective_attribute_name() == attribute.attribute_name
                    })
                    .and_then(|promotion| promotion.max_distinct),
            ) else {
                continue;
            };
            attributes.push(kv(attribute.attribute_name, any_string(value)));
        }
    }
    attributes.sort_unstable_by(|kv1, kv2| kv1.key.cmp(&kv2.key));
    attributes
}

/// Deterministic string key identifying one series: metric name plus a
/// canonical rendering of its attributes.
#[inline]
fn series_key(name: &str, attributes: &[KeyValue]) -> String {
    let mut key = String::with_capacity(64 + attributes.len() * 16);
    key.push_str(name);
    for attribute in attributes {
        key.push('\x00');
        key.push_str(&attribute.key);
        key.push('\x00');
        if let Some(value) = &attribute.value
            && let Some(value) = &value.value
        {
            match value {
                any_value::Value::StringValue(v) => {
                    key.push('s');
                    key.push_str(v);
                }
                any_value::Value::IntValue(v) => {
                    key.push('i');
                    key.push_str(&v.to_string());
                }
                any_value::Value::DoubleValue(v) => {
                    key.push('d');
                    key.push_str(&v.to_string());
                }
                any_value::Value::BoolValue(v) => {
                    key.push('b');
                    key.push_str(if *v { "true" } else { "false" });
                }
                any_value::Value::ArrayValue(v) => {
                    key.push('a');
                    key.push_str(&v.values.len().to_string());
                }
                any_value::Value::BytesValue(v) => {
                    key.push('B');
                    key.push_str(&v.len().to_string());
                }
                any_value::Value::KvlistValue(_) | any_value::Value::StringValueStrindex(_) => {}
            }
        }
    }
    key
}

/// Export one batch of metrics. Implemented by the real transport and by
/// mocks in tests.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) trait MetricExporter: Send + Sync {
    /// Export one collection round.
    fn export_metrics<'a>(
        &'a self,
        request: &'a ExportMetricsServiceRequest,
    ) -> ExportMetricsFuture<'a>;
}

/// A pending export of one metric collection.
type ExportMetricsFuture<'a> = Pin<Box<dyn Future<Output = ExportResult> + Send + 'a>>;

impl MetricExporter for OtlpTransport {
    #[inline]
    fn export_metrics<'a>(
        &'a self,
        request: &'a ExportMetricsServiceRequest,
    ) -> ExportMetricsFuture<'a> {
        Box::pin(Self::export_metrics(self, request))
    }
}

/// The reader task state: collects all series and exports them on the
/// configured interval, draining on shutdown.
struct MetricReader {
    store: MetricStore,
    exporter: Arc<dyn MetricExporter>,
    resource: Resource,
    interval: Duration,
    export_timeout: Duration,
}

impl MetricReader {
    /// Collect and export all series. Exports nothing when no series exist.
    #[inline]
    async fn flush(&self) {
        let Some((metrics, _)) = self.store.collect() else {
            return;
        };
        let request = ExportMetricsServiceRequest {
            resource_metrics: vec![ResourceMetrics {
                resource: Some(self.resource.clone()),
                scope_metrics: vec![ScopeMetrics {
                    scope: Some(build_scope(METRIC_SCOPE)),
                    metrics,
                    schema_url: String::new(),
                }],
                schema_url: String::new(),
            }],
        };
        let result =
            tokio::time::timeout(self.export_timeout, self.exporter.export_metrics(&request)).await;
        match result {
            Ok(ExportResult::Success | ExportResult::PartialSuccess { .. }) => {}
            Ok(ExportResult::Failure { .. }) | Err(_) => {
                // The store is cumulative: the collected points are retained
                // and re-exported on the next read interval, so nothing is
                // dropped here.
                warn_failed_export();
            }
        }
    }

    /// Run until cancellation, then perform a final flush before returning.
    #[inline]
    async fn run(self, cancel: tokio_util::sync::CancellationToken) {
        let mut interval = tokio::time::interval(self.interval);
        interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                () = cancel.cancelled() => break,
                _ = interval.tick() => self.flush().await,
            }
        }
        self.flush().await;
    }
}

/// Handle to a spawned metric reader: the shared store (for the event loop
/// to record into) and a completion signal for shutdown.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct MetricPipeline {
    pub(crate) store: MetricStore,
    done: tokio::sync::oneshot::Receiver<()>,
}

impl MetricPipeline {
    #[inline]
    pub(crate) fn spawn_with_config(
        exporter: Arc<dyn MetricExporter>,
        service_name: String,
        cancel: tokio_util::sync::CancellationToken,
        interval: Duration,
        export_timeout: Duration,
        exemplar_capture: ExemplarCapture,
        histogram_layout: HistogramLayout,
    ) -> Self {
        let store = MetricStore::new(exemplar_capture, histogram_layout);
        let (done_tx, done_rx) = tokio::sync::oneshot::channel();
        let reader = MetricReader {
            store: store.clone(),
            exporter,
            resource: build_resource(service_name),
            interval,
            export_timeout,
        };
        tokio::spawn(async move {
            reader.run(cancel).await;
            // The receiver is gone only when nobody waits for the drain.
            let _receiver_gone = done_tx.send(());
        });
        Self {
            store,
            done: done_rx,
        }
    }

    /// Wait for the reader task to finish its final collection.
    #[inline]
    pub(crate) async fn wait_done(self) {
        // An error means the task ended without signalling (it panicked or
        // was aborted); either way it is done.
        let _task_ended_without_signal = self.done.await;
    }
}
