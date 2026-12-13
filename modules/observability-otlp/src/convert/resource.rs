use std::time::{SystemTime, UNIX_EPOCH};

use crate::proto::opentelemetry::proto::common::v1::InstrumentationScope;
use crate::proto::opentelemetry::proto::resource::v1::Resource;

use super::{any_int, any_string, kv};

/// Build the OTLP resource from the service name, including process identity
/// attributes to distinguish between concurrent and sequential process
/// lifetimes.
#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn build_resource(service_name: String) -> Resource {
    let pid = std::process::id();
    let start_time = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());

    Resource {
        attributes: vec![
            kv("service.name", any_string(service_name)),
            kv("process.pid", any_int(i64::from(pid))),
            kv(
                "process.start_time",
                any_int(i64::try_from(start_time).unwrap_or(i64::MAX)),
            ),
        ],
        dropped_attributes_count: 0,
        entity_refs: Vec::new(),
    }
}

/// Build the instrumentation scope for a signal (matches the SDK's `"ferron"`
/// and `"ferron.access"` logger and tracer names).
#[inline]
#[must_use]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn build_scope(name: &str) -> InstrumentationScope {
    InstrumentationScope {
        name: name.to_string(),
        version: String::new(),
        attributes: Vec::new(),
        dropped_attributes_count: 0,
    }
}
