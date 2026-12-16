use std::error::Error;
use std::time::Duration;

use ferron_core::cast::{f64_to_u64_saturating, u64_to_f64};

use crate::config::OtlpBackendConfig;
use crate::config::SignalConfig;
use crate::proto::opentelemetry::proto::collector::{
    logs::v1::{ExportLogsServiceRequest, ExportLogsServiceResponse},
    metrics::v1::{ExportMetricsServiceRequest, ExportMetricsServiceResponse},
    trace::v1::{ExportTraceServiceRequest, ExportTraceServiceResponse},
};

use super::grpc::GrpcSignal;
use super::grpc::SignalKind;
use super::http::HttpSignal;

/// Default cap on the exponential backoff delay between retries.
const DEFAULT_MAX_BACKOFF: Duration = Duration::from_secs(5);
/// Upper bound for a server-provided retry hint (`Retry-After` / `RetryInfo`).
const MAX_RETRY_AFTER: Duration = Duration::from_secs(60);
/// Max size of a request body sent to the OTLP receiver (spec recommendation).
pub(super) const MAX_REQUEST_SIZE: usize = 64 * 1024 * 1024;
/// Max size of a response body accepted from the OTLP receiver (spec
/// recommendation). Responses larger than this are discarded.
pub(super) const MAX_RESPONSE_SIZE: usize = 4 * 1024 * 1024;

/// Outcome of an OTLP export after all retries.
#[derive(Debug, Clone, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum ExportResult {
    /// The receiver accepted the whole request.
    Success,
    /// The receiver accepted the request partially and rejected some items.
    /// Per the OTLP specification, partial success is never retried.
    PartialSuccess { rejected: u64, message: String },
    /// The request failed. `retryable` is `true` when the failure may succeed
    /// on a later attempt (the export loop already exhausted its retries).
    /// `retry_after` carries a server-provided retry hint, if any.
    Failure {
        retryable: bool,
        retry_after: Option<Duration>,
        message: String,
    },
}

/// Classification of a successful OTLP export response, shared by the HTTP
/// and gRPC transports.
pub(super) trait ExportResponse {
    fn into_export_result(self) -> ExportResult;
}

/// A `partial_success` with a positive rejected count is a partial success.
/// A zero count means the whole request was accepted, and a negative count
/// is invalid and counts as nothing rejected.
#[inline]
fn partial_success_result(rejected: i64, message: String) -> ExportResult {
    match u64::try_from(rejected) {
        Ok(0) | Err(_) => ExportResult::Success,
        Ok(rejected) => ExportResult::PartialSuccess { rejected, message },
    }
}

impl ExportResponse for ExportLogsServiceResponse {
    #[inline]
    fn into_export_result(self) -> ExportResult {
        self.partial_success
            .map_or(ExportResult::Success, |partial| {
                partial_success_result(partial.rejected_log_records, partial.error_message)
            })
    }
}

impl ExportResponse for ExportMetricsServiceResponse {
    #[inline]
    fn into_export_result(self) -> ExportResult {
        self.partial_success
            .map_or(ExportResult::Success, |partial| {
                partial_success_result(partial.rejected_data_points, partial.error_message)
            })
    }
}

impl ExportResponse for ExportTraceServiceResponse {
    #[inline]
    fn into_export_result(self) -> ExportResult {
        self.partial_success
            .map_or(ExportResult::Success, |partial| {
                partial_success_result(partial.rejected_spans, partial.error_message)
            })
    }
}

/// Retry/backoff parameters for OTLP exports (see the OTLP specification,
/// "Retry" section).
#[derive(Debug, Clone)]
pub(super) struct RetryConfig {
    /// Total number of attempts, including the first one.
    pub max_attempts: u32,
    /// Backoff delay before the first retry.
    pub initial_backoff: Duration,
    /// Upper bound for the exponential backoff delay.
    pub max_backoff: Duration,
}

impl Default for RetryConfig {
    #[inline]
    fn default() -> Self {
        Self {
            max_attempts: 3,
            initial_backoff: Duration::from_secs(1),
            max_backoff: DEFAULT_MAX_BACKOFF,
        }
    }
}

/// Run a single export attempt up to `max_attempts` times.
///
/// Attempts are spaced according to the backoff policy. `attempt` returns the outcome of
/// one try; a server-provided retry hint (`Retry-After` for HTTP,
/// `RetryInfo.retry_delay` for gRPC) overrides the exponential backoff for
/// that attempt.
#[inline]
pub(super) async fn retry_with_backoff<F, Fut>(config: &RetryConfig, mut attempt: F) -> ExportResult
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = ExportResult>,
{
    let mut backoff = config.initial_backoff;
    let mut attempt_number = 0;
    loop {
        attempt_number += 1;
        let result = attempt().await;
        match &result {
            ExportResult::Success
            | ExportResult::PartialSuccess { .. }
            | ExportResult::Failure {
                retryable: false, ..
            } => return result,
            ExportResult::Failure {
                retryable: true,
                retry_after,
                ..
            } => {
                if attempt_number >= config.max_attempts {
                    return result;
                }
                let delay = retry_after.as_ref().map_or_else(
                    || jittered(backoff).min(config.max_backoff),
                    |delay| (*delay).min(MAX_RETRY_AFTER),
                );
                tokio::time::sleep(delay).await;
                backoff = (backoff * 2).min(config.max_backoff);
            }
        }
    }
}

/// Add a pseudo-random factor in the [0.5, 1.5) range to the base delay, to
/// avoid thundering-herd retries from many clients at once.
#[inline]
fn jittered(base: Duration) -> Duration {
    let nanos = u64::try_from(base.as_nanos()).unwrap_or(u64::MAX);
    if nanos == 0 {
        return base;
    }
    let seed = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(nanos, |d| u64::try_from(d.as_nanos()).unwrap_or(u64::MAX));
    let mut x = seed ^ nanos.rotate_left(17);
    // xorshift64 pass
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    let factor = 0.5 + u64_to_f64(x % 1000) / 1000.0;
    Duration::from_nanos(f64_to_u64_saturating(u64_to_f64(nanos) * factor))
}

/// One transport instance for all three configured OTLP signals. Each signal
/// selects its own protocol (`grpc`, `http/protobuf`, or `http/json`), so the
/// three signals may use different transports.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct OtlpTransport {
    logs: Option<SignalTransport>,
    metrics: Option<SignalTransport>,
    traces: Option<SignalTransport>,
    retry: RetryConfig,
}

/// Transport used by a single signal.
enum SignalTransport {
    Grpc(GrpcSignal),
    Http(HttpSignal),
}

impl OtlpTransport {
    /// Build transports for every configured signal from the OTLP backend
    /// configuration.
    ///
    /// # Errors
    ///
    /// Returns an error when a signal names an unsupported protocol, or when
    /// its gRPC channel or HTTP client cannot be built (for example an invalid
    /// endpoint URI, authorization header, or TLS setup).
    #[inline]
    pub(crate) fn from_config(
        config: &OtlpBackendConfig,
    ) -> Result<Self, Box<dyn Error + Send + Sync>> {
        let retry = RetryConfig::default();
        Ok(Self {
            logs: build_signal(
                SignalKind::Logs,
                config.logs.as_ref(),
                config.no_verify,
                config.authorization.as_deref(),
            )?,
            metrics: build_signal(
                SignalKind::Metrics,
                config.metrics.as_ref(),
                config.no_verify,
                config.authorization.as_deref(),
            )?,
            traces: build_signal(
                SignalKind::Traces,
                config.traces.as_ref(),
                config.no_verify,
                config.authorization.as_deref(),
            )?,
            retry,
        })
    }

    /// Export a batch of log records.
    #[inline]
    pub(crate) async fn export_logs(&self, request: &ExportLogsServiceRequest) -> ExportResult {
        match &self.logs {
            Some(SignalTransport::Grpc(t)) => t.export_logs(request, &self.retry).await,
            Some(SignalTransport::Http(t)) => t.export_logs(request, &self.retry).await,
            None => Self::signal_not_configured("logs"),
        }
    }

    /// Export a batch of metric data points.
    #[inline]
    pub(crate) async fn export_metrics(
        &self,
        request: &ExportMetricsServiceRequest,
    ) -> ExportResult {
        match &self.metrics {
            Some(SignalTransport::Grpc(t)) => t.export_metrics(request, &self.retry).await,
            Some(SignalTransport::Http(t)) => t.export_metrics(request, &self.retry).await,
            None => Self::signal_not_configured("metrics"),
        }
    }

    /// Export a batch of spans.
    #[inline]
    pub(crate) async fn export_traces(&self, request: &ExportTraceServiceRequest) -> ExportResult {
        match &self.traces {
            Some(SignalTransport::Grpc(t)) => t.export_traces(request, &self.retry).await,
            Some(SignalTransport::Http(t)) => t.export_traces(request, &self.retry).await,
            None => Self::signal_not_configured("traces"),
        }
    }

    #[inline]
    fn signal_not_configured(signal: &str) -> ExportResult {
        ExportResult::Failure {
            retryable: false,
            retry_after: None,
            message: format!("OTLP {signal} signal is not configured"),
        }
    }
}

#[inline]
fn build_signal(
    kind: SignalKind,
    sig: Option<&SignalConfig>,
    no_verify: bool,
    fallback_authorization: Option<&str>,
) -> Result<Option<SignalTransport>, Box<dyn Error + Send + Sync>> {
    let Some(sig) = sig else {
        return Ok(None);
    };
    let authorization = sig.authorization.as_deref().or(fallback_authorization);
    let transport = match sig.protocol.as_str() {
        "grpc" => SignalTransport::Grpc(GrpcSignal::new(
            kind,
            &sig.endpoint,
            no_verify,
            authorization,
            sig.gzip,
        )?),
        "http/protobuf" => SignalTransport::Http(HttpSignal::new(
            kind,
            sig.endpoint.clone(),
            false,
            no_verify,
            authorization,
            sig.gzip,
        )?),
        "http/json" => SignalTransport::Http(HttpSignal::new(
            kind,
            sig.endpoint.clone(),
            true,
            no_verify,
            authorization,
            sig.gzip,
        )?),
        other => return Err(format!("unsupported OTLP protocol: {other}").into()),
    };
    Ok(Some(transport))
}

#[cfg(test)]
mod tests {
    use crate::proto::opentelemetry::proto::collector::{
        logs::v1::ExportLogsPartialSuccess, metrics::v1::ExportMetricsPartialSuccess,
        trace::v1::ExportTracePartialSuccess,
    };

    use super::*;

    // Requirement (OTLP specification, "Partial Success"): a response whose
    // `partial_success` rejects a positive number of items is a partial
    // success; a missing `partial_success` or a zero count is full success.
    // A negative count is invalid and counts as nothing rejected.
    #[test]
    fn export_responses_classify_partial_success_by_rejected_count() {
        for (rejected, expected) in [
            (
                3,
                ExportResult::PartialSuccess {
                    rejected: 3,
                    message: "nope".to_string(),
                },
            ),
            (0, ExportResult::Success),
            (-1, ExportResult::Success),
        ] {
            let logs = ExportLogsServiceResponse {
                partial_success: Some(ExportLogsPartialSuccess {
                    rejected_log_records: rejected,
                    error_message: "nope".to_string(),
                }),
            };
            let metrics = ExportMetricsServiceResponse {
                partial_success: Some(ExportMetricsPartialSuccess {
                    rejected_data_points: rejected,
                    error_message: "nope".to_string(),
                }),
            };
            let traces = ExportTraceServiceResponse {
                partial_success: Some(ExportTracePartialSuccess {
                    rejected_spans: rejected,
                    error_message: "nope".to_string(),
                }),
            };
            assert_eq!(logs.into_export_result(), expected, "logs, {rejected}");
            assert_eq!(
                metrics.into_export_result(),
                expected,
                "metrics, {rejected}"
            );
            assert_eq!(traces.into_export_result(), expected, "traces, {rejected}");
        }

        assert_eq!(
            ExportLogsServiceResponse::default().into_export_result(),
            ExportResult::Success
        );
        assert_eq!(
            ExportMetricsServiceResponse::default().into_export_result(),
            ExportResult::Success
        );
        assert_eq!(
            ExportTraceServiceResponse::default().into_export_result(),
            ExportResult::Success
        );
    }
}
