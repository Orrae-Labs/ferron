//! Background OCSP fetching task owned by the ocsp-stapler module.
//!
//! This file contains the long-running task that periodically fetches and
//! refreshes OCSP responses. Keeping this code in the module crate keeps the
//! types crate lightweight and free of networking/parsing dependencies.

use std::collections::HashMap;
use std::sync::Arc;
use std::time::{Duration, SystemTime};

use ferron_observability::{
    CompositeEventSink, LogAttributeValue, LogLevel, MetricAttributeValue, MetricType, MetricValue,
};
use http_body_util::Full;
use hyper::body::Bytes;
use hyper_util::client::legacy::Client;
use hyper_util::rt::TokioExecutor;
use parking_lot::RwLock;
use rustls_pki_types::CertificateDer;
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::cert;
use crate::fetch::{OcspHttpClient, build_https_connector, fetch_ocsp_response};
use crate::telemetry::{emit_log, emit_metric};

/// Type alias for the OCSP cache to reduce type complexity.
type OcspCache = Arc<RwLock<HashMap<Vec<u8>, Option<Vec<u8>>>>>;

/// Maps certificate leaf bytes to hostname for per-host OCSP metrics.
type OcspHostMap = Arc<RwLock<HashMap<Vec<u8>, String>>>;

/// Logging target used by all events emitted from this module.
const LOG_TARGET: &str = "ferron-ocsp-stapler";

/// Resolve the metric label for a cert key, falling back to a global scope.
fn host_for_key(host_map: &OcspHostMap, key: &[u8]) -> String {
    host_map
        .read()
        .get(key)
        .cloned()
        .unwrap_or_else(|| "_global".to_string())
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) async fn background_ocsp_task(
    mut receiver: mpsc::UnboundedReceiver<Vec<CertificateDer<'static>>>,
    cache: OcspCache,
    host_map: OcspHostMap,
    cancel_token: CancellationToken,
    event_sink: Option<Arc<CompositeEventSink>>,
) {
    let event_sink = event_sink.as_ref();
    // Track next-update times per cert
    let mut next_updates: HashMap<Vec<u8>, SystemTime> = HashMap::new();
    // Track known cert chains
    let mut known_certs: HashMap<Vec<u8>, Vec<CertificateDer<'static>>> = HashMap::new();

    // The connector depends only on the build and the system roots, so a
    // failure here does not go away on retry.
    let https_connector = match build_https_connector() {
        Ok(connector) => connector,
        Err(error) => {
            emit_log(
                event_sink,
                LogLevel::Error,
                "OCSP HTTPS initialization failed",
                &format!(
                    "Failed to initialize HTTPS for OCSP fetching, so OCSP stapling is disabled: {error}"
                ),
                LOG_TARGET,
                Vec::new(),
            );
            return;
        }
    };

    let client: OcspHttpClient =
        Client::builder(TokioExecutor::new()).build::<_, Full<Bytes>>(https_connector);

    let sleep_duration = Duration::from_secs(60); // default check interval

    loop {
        let received_certified_key = tokio::select! {
            () = cancel_token.cancelled() => {
                return;
            }
            () = tokio::time::sleep(sleep_duration) => None,
            res = receiver.recv() => match res {
                Some(chain) => Some(chain),
                None => return, // channel closed
            },
        };

        if let Some(chain) = received_certified_key {
            register_chain(event_sink, chain, &mut known_certs, &mut next_updates);
        }

        let now = SystemTime::now();
        let updates_to_fetch: Vec<Vec<u8>> = next_updates
            .iter()
            .filter(|(_, next_update)| **next_update <= now)
            .map(|(key, _)| key.clone())
            .collect();

        for key in updates_to_fetch {
            let Some(cert) = known_certs.get(&key) else {
                continue;
            };
            let start = std::time::Instant::now();
            let fetch_result = fetch_ocsp_response(&client, cert).await;
            let duration = start.elapsed().as_secs_f64();
            let host = host_for_key(&host_map, &key);
            match fetch_result {
                Ok(Some((response_der, next_update_time, cert_status))) => {
                    report_fetch_success(
                        event_sink,
                        cert,
                        host,
                        duration,
                        next_update_time,
                        cert_status.as_ref(),
                    );
                    cache.write().insert(key.clone(), Some(response_der));
                    next_updates.insert(key, next_update_time);
                }
                Ok(None) => {
                    report_fetch_skipped(event_sink, cert, host);
                    // No OCSP possible (e.g. no OCSP URL in cert)
                    cache.write().insert(key.clone(), None);
                    next_updates.remove(&key);
                }
                Err(e) => {
                    report_fetch_error(event_sink, cert, host, duration, &e);
                    // Retry later with randomness to avoid refresh storms
                    let jitter = rand::random_range(100..=500);
                    next_updates.insert(key, now + Duration::from_secs(jitter));
                }
            }
        }

        let stapled_count = cache.read().iter().filter(|(_, v)| v.is_some()).count();
        emit_cache_gauges(event_sink, known_certs.len(), stapled_count);
    }
}

/// Starts tracking a certificate chain the first time it is seen and schedules
/// an immediate OCSP fetch for it.
fn register_chain(
    event_sink: Option<&Arc<CompositeEventSink>>,
    chain: Vec<CertificateDer<'static>>,
    known_certs: &mut HashMap<Vec<u8>, Vec<CertificateDer<'static>>>,
    next_updates: &mut HashMap<Vec<u8>, SystemTime>,
) {
    let Some(leaf) = chain.first() else {
        return;
    };
    let key: Vec<u8> = leaf.to_vec();
    if known_certs.contains_key(&key) {
        return;
    }
    let ident = cert::cert_identifier(&chain);
    emit_log(
        event_sink,
        LogLevel::Debug,
        "OCSP fetch triggered",
        &format!("OCSP fetch triggered for certificate {ident}"),
        LOG_TARGET,
        vec![("ferron.ocsp.cert.subject", LogAttributeValue::String(ident))],
    );
    known_certs.insert(key.clone(), chain);
    // Trigger immediate fetch (use time in the past to ensure it is fetched immediately)
    next_updates.insert(key, SystemTime::now() - std::time::Duration::from_secs(1));
}

/// Logs a cached OCSP response and records the fetch count and duration.
fn report_fetch_success(
    event_sink: Option<&Arc<CompositeEventSink>>,
    cert: &[CertificateDer<'static>],
    host: String,
    duration: f64,
    next_update_time: SystemTime,
    cert_status: Option<&rasn_ocsp::CertStatus>,
) {
    let cert_status_str = match cert_status {
        Some(rasn_ocsp::CertStatus::Good) => "good",
        Some(rasn_ocsp::CertStatus::Revoked(_)) => "revoked",
        Some(rasn_ocsp::CertStatus::Unknown(())) | None => "unknown",
    };
    let ident = cert::cert_identifier(cert);
    // Saturates for a next-update time past year 292 billion, which no real
    // OCSP response carries.
    let next_update_ts = i64::try_from(
        next_update_time
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs(),
    )
    .unwrap_or(i64::MAX);
    let primary_san = cert::primary_san(cert);
    let primary_san_formatted = primary_san
        .as_ref()
        .map_or_default(|san| format!(" ({san})"));

    let mut log_attributes = vec![
        (
            "ferron.ocsp.cert.subject",
            LogAttributeValue::String(ident.clone()),
        ),
        (
            "ferron.ocsp.next_update",
            LogAttributeValue::I64(next_update_ts),
        ),
        (
            "ferron.ocsp.cert.status",
            LogAttributeValue::StaticStr(cert_status_str),
        ),
    ];
    if let Some(san) = &primary_san {
        log_attributes.push((
            "ferron.ocsp.cert.primary_san",
            LogAttributeValue::String(san.clone()),
        ));
    }
    emit_log(
        event_sink,
        LogLevel::Info,
        "OCSP response cached",
        &format!(
            "OCSP response cached for {ident}{primary_san_formatted}, valid until {}",
            chrono::DateTime::<chrono::Utc>::from(next_update_time).format("%Y-%m-%d %H:%M:%S")
        ),
        LOG_TARGET,
        log_attributes,
    );
    emit_fetch_count(event_sink, "success", host.clone(), Some(cert_status_str));
    emit_fetch_duration(event_sink, duration, host);
}

/// Logs that a chain has no usable OCSP responder and records the skipped fetch.
fn report_fetch_skipped(
    event_sink: Option<&Arc<CompositeEventSink>>,
    cert: &[CertificateDer<'static>],
    host: String,
) {
    let ident = cert::cert_identifier(cert);
    emit_log(
        event_sink,
        LogLevel::Debug,
        "OCSP stapling skipped",
        &format!(
            "OCSP stapling skipped — \
             no OCSP URL or incomplete chain in certificate {ident}"
        ),
        LOG_TARGET,
        vec![
            ("ferron.ocsp.cert.subject", LogAttributeValue::String(ident)),
            (
                "ferron.ocsp.reason",
                LogAttributeValue::StaticStr("no_ocsp_url_or_incomplete_chain"),
            ),
        ],
    );
    emit_fetch_count(event_sink, "skipped", host, None);
}

/// Logs a failed OCSP fetch and records the fetch count and duration.
fn report_fetch_error(
    event_sink: Option<&Arc<CompositeEventSink>>,
    cert: &[CertificateDer<'static>],
    host: String,
    duration: f64,
    error: &anyhow::Error,
) {
    let ident = cert::cert_identifier(cert);
    emit_log(
        event_sink,
        LogLevel::Warn,
        "OCSP fetch failed",
        &format!("OCSP fetch failed for {ident}: {error}"),
        LOG_TARGET,
        vec![
            ("ferron.ocsp.cert.subject", LogAttributeValue::String(ident)),
            (
                "error.message",
                LogAttributeValue::String(error.to_string()),
            ),
        ],
    );
    emit_fetch_count(event_sink, "error", host.clone(), None);
    emit_fetch_duration(event_sink, duration, host);
}

/// Records one OCSP fetch attempt with its outcome.
fn emit_fetch_count(
    event_sink: Option<&Arc<CompositeEventSink>>,
    status: &'static str,
    host: String,
    cert_status: Option<&'static str>,
) {
    let mut attributes = vec![
        (
            "ferron.ocsp.status",
            MetricAttributeValue::StaticStr(status),
        ),
        ("ferron.host", MetricAttributeValue::String(host)),
    ];
    if let Some(cert_status) = cert_status {
        attributes.push((
            "ferron.ocsp.cert.status",
            MetricAttributeValue::StaticStr(cert_status),
        ));
    }
    emit_metric(
        event_sink,
        "ferron.ocsp.fetches_total",
        MetricValue::U64(1),
        MetricType::Counter,
        Some("{fetch}"),
        Some("Total OCSP fetch attempts"),
        attributes,
    );
}

/// Records how long an OCSP fetch took.
fn emit_fetch_duration(event_sink: Option<&Arc<CompositeEventSink>>, duration: f64, host: String) {
    emit_metric(
        event_sink,
        "ferron.ocsp.fetch_duration_seconds",
        MetricValue::F64(duration),
        MetricType::Histogram(None),
        Some("s"),
        Some("Time to fetch OCSP response"),
        vec![("ferron.host", MetricAttributeValue::String(host))],
    );
}

/// Records the number of tracked certificates and how many have a stapled response.
fn emit_cache_gauges(
    event_sink: Option<&Arc<CompositeEventSink>>,
    known_count: usize,
    stapled_count: usize,
) {
    emit_metric(
        event_sink,
        "ferron.ocsp.cached_certificates",
        MetricValue::U64(u64::try_from(known_count).unwrap_or(u64::MAX)),
        MetricType::Gauge,
        Some("{certificate}"),
        Some("Number of certificates in OCSP cache"),
        vec![],
    );
    emit_metric(
        event_sink,
        "ferron.ocsp.certificates_with_stapling",
        MetricValue::U64(u64::try_from(stapled_count).unwrap_or(u64::MAX)),
        MetricType::Gauge,
        Some("{certificate}"),
        Some("Number of certificates with valid OCSP stapling"),
        vec![],
    );
}
