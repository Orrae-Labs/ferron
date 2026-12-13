pub mod access_log;
pub mod context;
pub mod logs;
pub mod metrics;
pub mod resource;
pub mod traces;

use std::time::{SystemTime, UNIX_EPOCH};

use crate::proto::opentelemetry::proto::common::v1::{any_value, AnyValue, KeyValue};

pub use access_log::build_access_log_record;
#[cfg(test)]
pub(crate) use access_log::OtelAccessAttributeVisitor;
pub use context::{decode_span_id, decode_trace_id, CorrelationContext};
pub use logs::build_log_record;
pub use metrics::metric_key_values;
#[cfg(test)]
pub(crate) use metrics::sanitize_label_value;
pub use resource::{build_resource, build_scope};
pub use traces::{end_span, start_span};

/// Convert a [`SystemTime`] into UNIX epoch nanoseconds.
#[inline]
#[must_use]
pub fn nanos(t: SystemTime) -> u64 {
    t.duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX))
}

/// Build a typed OTLP key-value pair.
#[inline]
pub fn kv(key: impl Into<String>, value: AnyValue) -> KeyValue {
    KeyValue {
        key: key.into(),
        value: Some(value),
        ..Default::default()
    }
}

/// Wrap a string into an OTLP `AnyValue`.
#[inline]
pub fn any_string(value: impl Into<String>) -> AnyValue {
    AnyValue {
        value: Some(any_value::Value::StringValue(value.into())),
    }
}

/// Wrap a boolean into an OTLP `AnyValue`.
#[inline]
const fn any_bool(value: bool) -> AnyValue {
    AnyValue {
        value: Some(any_value::Value::BoolValue(value)),
    }
}

/// Wrap an integer into an OTLP `AnyValue`.
#[inline]
const fn any_int(value: i64) -> AnyValue {
    AnyValue {
        value: Some(any_value::Value::IntValue(value)),
    }
}

/// Wrap a float into an OTLP `AnyValue`.
#[inline]
const fn any_double(value: f64) -> AnyValue {
    AnyValue {
        value: Some(any_value::Value::DoubleValue(value)),
    }
}
