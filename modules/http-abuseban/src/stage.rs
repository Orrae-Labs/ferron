//! HTTP request stage for abuse ban checks.

use ferron_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferron_core::registry::StageConstraint;
use ferron_http::abuse::{AbuseEvent, AbuseEventType, AbuseRecorder};
use ferron_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferron_http::span::HttpContextSpanExt;
use ferron_http::{HttpContext, HttpResponse};
use ferron_observability::{LogAttributeValue, TraceAttributeValue};
use http::HeaderMap;
use std::sync::Arc;
use typemap_rev::Entry;

use crate::config::{AbuseProtection, parse_abuse_protection_config};
use crate::registry::{AbuseRegistry, BanCheck};

/// HTTP pipeline stage that checks for IP bans and rejects banned clients.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AbuseProtectionStage {
    registry: Arc<AbuseRegistry>,
}

impl AbuseProtectionStage {
    pub(crate) const fn new(registry: Arc<AbuseRegistry>) -> Self {
        Self { registry }
    }

    fn run_abuse_protection(&self, context: &mut HttpContext) -> StageOutcome {
        let Some(parsed) = parse_abuse_protection_config(&context.configuration) else {
            return StageOutcome::Continue;
        };

        let protection: &AbuseProtection = match context.extensions.entry::<AbuseProtection>() {
            Entry::Occupied(mut slot) => {
                slot.insert(parsed);
                slot.into_mut()
            }
            Entry::Vacant(slot) => slot.insert(parsed),
        };

        let client_ip = context.remote_address.map(|a| a.ip().to_canonical());

        // Without a client IP (e.g. Unix socket listeners) we cannot apply
        // IP-based abuse bans; allow the request through.
        let Some(client_ip) = client_ip else {
            return StageOutcome::Continue;
        };

        match protection {
            AbuseProtection::Disabled => {}
            AbuseProtection::Enabled {
                registry_config,
                log_rejections,
            } => {
                let log_rejections = *log_rejections;
                match self.registry.check_ban(client_ip, registry_config) {
                    BanCheck::Banned { reason, remaining } => {
                        reject_banned(
                            context,
                            client_ip,
                            reason,
                            remaining.as_secs(),
                            log_rejections,
                        );
                        return StageOutcome::Stop;
                    }
                    BanCheck::Expired { reason } => {
                        // Only the first observer of an expiry sees this variant, so
                        // the transition is logged exactly once per ban lifecycle.
                        crate::registry::emit_ban_expired(
                            context,
                            client_ip,
                            &reason,
                            self.registry.active_ban_count(),
                        );
                    }
                    BanCheck::Clean => {}
                }
            }
        }

        {
            let sa = context.get_span_attributes();
            sa.insert(
                "ferron.abuseban.action",
                TraceAttributeValue::String("skip".to_string()),
            );
            let log_fields = custom_access_log_fields(context);
            log_fields.insert(
                "ferron.abuseban.action".into(),
                CustomAccessLogField::String("skip".into()),
            );
        }
        StageOutcome::Continue
    }

    /// Records the location's configured `abuse_event` for the client, if any.
    fn record_configured_abuse_event(&self, ctx: &HttpContext) {
        let Some(abuse_event_type) = ctx
            .configuration
            .get_value("abuse_event", true)
            .and_then(|v| v.as_str())
        else {
            return;
        };

        if let Some(ip) = ctx.remote_address.map(|a| a.ip()) {
            let abuse_event = AbuseEvent::new(
                AbuseEventType::Custom,
                ip,
                format!("Custom abuse event: {abuse_event_type}"),
                40,
            );
            self.registry.record_event(&abuse_event, ctx);
        }
    }

    /// Records an error-rate abuse event when the response status matches a configured threshold.
    fn record_error_rate_event(&self, ctx: &HttpContext) {
        let config = match ctx.extensions.get::<AbuseProtection>() {
            Some(AbuseProtection::Enabled {
                registry_config, ..
            }) => registry_config,
            Some(AbuseProtection::Disabled) | None => return,
        };

        if config.error_rate_thresholds.is_empty() {
            return;
        }

        let status_code = match &ctx.res {
            Some(HttpResponse::Custom(response)) => response.status().as_u16(),
            Some(HttpResponse::BuiltinError(status, _)) => *status,
            None => 404, // implicit 404 when no response is set
            Some(HttpResponse::Abort) => return,
        };

        let matches_any = config
            .error_rate_thresholds
            .iter()
            .any(|t| t.status_codes.contains(&status_code));

        if !matches_any {
            return;
        }

        if let Some(ip) = ctx.remote_address.map(|a| a.ip()) {
            let abuse_event = AbuseEvent::with_status_code(
                AbuseEventType::ErrorRate,
                ip,
                format!("Error rate: {status_code} responses"),
                40,
                status_code,
            );
            self.registry.record_event(&abuse_event, ctx);
        }
    }
}

/// Answers a banned client with a 403 and `Retry-After`, and records the rejection.
fn reject_banned(
    context: &mut HttpContext,
    client_ip: std::net::IpAddr,
    reason: String,
    remaining_secs: u64,
    log_rejections: bool,
) {
    // Log and trace attributes are `i64`; a ban longer than `i64::MAX` seconds saturates.
    let remaining_secs_i64 = i64::try_from(remaining_secs).unwrap_or(i64::MAX);

    let mut headers = HeaderMap::new();
    headers.insert(
        http::header::RETRY_AFTER,
        http::HeaderValue::from(remaining_secs),
    );

    context.res = Some(HttpResponse::BuiltinError(403, Some(headers)));

    // Per-request rejection logs would spam the observability
    // pipeline under ban waves; lifecycle transitions (triggered /
    // expired) are logged instead. Operators debugging a specific
    // client can opt back into per-request logs.
    if log_rejections {
        context.events.emit(ferron_observability::Event::Log(
            ferron_observability::LogEvent {
                level: ferron_observability::LogLevel::Debug,
                message: format!("Ban rejection: IP {client_ip} - {reason}"),
                summary: "Ban rejection".into(),
                target: "ferron-http-abuseban",
                attributes: vec![
                    (
                        "client.address",
                        LogAttributeValue::String(client_ip.to_string()),
                    ),
                    (
                        "ferron.abuseban.reason",
                        LogAttributeValue::String(reason.clone()),
                    ),
                    (
                        "ferron.abuseban.remaining_secs",
                        LogAttributeValue::I64(remaining_secs_i64),
                    ),
                ],
                trace_context: ferron_http::trace_context::current_event_trace_context(context),
            },
        ));
    }

    context.events.emit(ferron_observability::Event::Metric(
        ferron_observability::MetricEvent {
            name: "ferron.abuseban.rejected",
            attributes: vec![(
                "ferron.abuseban.reason",
                ferron_observability::MetricAttributeValue::String(reason.clone()),
            )],
            ty: ferron_observability::MetricType::Counter,
            value: ferron_observability::MetricValue::U64(1),
            unit: Some("{request}"),
            description: Some("Requests rejected due to IP ban."),
            trace_context: ferron_http::trace_context::current_event_trace_context(context),
        },
    ));

    let sa = context.get_span_attributes();
    sa.insert(
        "ferron.abuseban.action",
        TraceAttributeValue::String("rejected".to_string()),
    );
    sa.insert(
        "ferron.abuseban.reason",
        TraceAttributeValue::String(reason.clone()),
    );
    sa.insert(
        "ferron.abuseban.remaining_secs",
        TraceAttributeValue::I64(remaining_secs_i64),
    );
    sa.insert(
        "error.type",
        TraceAttributeValue::String("ip_banned".to_string()),
    );
    let log_fields = custom_access_log_fields(context);
    log_fields.insert(
        "ferron.abuseban.action".into(),
        CustomAccessLogField::String("rejected".into()),
    );
    log_fields.insert(
        "ferron.abuseban.reason".into(),
        CustomAccessLogField::String(reason),
    );
    log_fields.insert(
        "ferron.abuseban.remaining_secs".into(),
        CustomAccessLogField::U64(remaining_secs),
    );
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for AbuseProtectionStage {
    fn name(&self) -> &'static str {
        "abuse_protection"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        // Run early, after client IP is resolved but before rate limiting
        vec![
            StageConstraint::After("client_ip_from_header".to_string()),
            StageConstraint::Before("cache".to_string()),
            StageConstraint::Before("rate_limit".to_string()),
            StageConstraint::Before("basicauth".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferron_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config
            .is_some_and(|c| c.has_directive("abuse_protection") || c.has_directive("abuse_event"))
    }

    async fn run(&self, context: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let outcome = self.run_abuse_protection(context);
        match outcome {
            StageOutcome::Continue => self.record_configured_abuse_event(context),
            StageOutcome::Stop => {}
        }
        Ok(outcome)
    }

    async fn run_inverse(&self, ctx: &mut HttpContext) -> Result<(), PipelineError> {
        self.record_error_rate_event(ctx);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustc_hash::FxHashMap;
    use std::net::SocketAddr;

    use bytes::Bytes;
    use ferron_core::config::layer::LayeredConfiguration;
    use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationDirectiveEntry};
    use ferron_http::HttpRequest;
    use ferron_observability::CompositeEventSink;
    use http::Request;
    use http_body_util::{BodyExt, Empty};

    use crate::registry::{AbuseRegistry, AbuseRegistryConfig, BanCheck, EventThreshold};
    use ferron_http::abuse::{AbuseEvent, AbuseEventType};
    use ferron_observability::{Event, EventSink};

    fn is_banned(
        registry: &AbuseRegistry,
        ip: std::net::IpAddr,
        config: &AbuseRegistryConfig,
    ) -> bool {
        match registry.check_ban(ip, config) {
            BanCheck::Banned { .. } => true,
            BanCheck::Expired { .. } | BanCheck::Clean => false,
        }
    }

    fn make_context(remote_addr: SocketAddr, config: LayeredConfiguration) -> HttpContext {
        let req: HttpRequest = Request::builder()
            .uri("/test")
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();

        let mut ctx = HttpContext::default();
        ctx.req = Some(req);
        ctx.events = CompositeEventSink::new(Vec::new());
        ctx.configuration = config;
        ctx.hostname = Some("example.com".to_string());
        ctx.encrypted = false;
        ctx.local_address = Some("0.0.0.0:80".parse().unwrap());
        ctx.remote_address = Some(remote_addr);
        ctx
    }

    fn make_config_with_abuse() -> LayeredConfiguration {
        let inner = FxHashMap::default();
        let mut outer = FxHashMap::default();
        outer.insert(
            "abuse_protection".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![],
                children: Some(ServerConfigurationBlock {
                    directives: Arc::new(inner),
                    matchers: FxHashMap::default(),
                    span: None,
                }),
                span: None,
            }],
        );

        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(outer),
            matchers: FxHashMap::default(),
            span: None,
        }));
        config
    }

    #[tokio::test]
    async fn allows_request_when_not_banned() {
        let registry = Arc::new(AbuseRegistry::new());
        let stage = AbuseProtectionStage::new(registry);

        let config = make_config_with_abuse();
        let addr: SocketAddr = "192.0.2.1:12345".parse().unwrap();
        let mut ctx = make_context(addr, config);

        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(
            result,
            StageOutcome::Continue,
            "non-banned IP should pass through"
        );
        assert!(ctx.res.is_none(), "no response should be set");
    }

    #[tokio::test]
    async fn rejects_banned_ip_with_403() {
        let registry_config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![EventThreshold::new(
                AbuseEventType::RateLimitExceeded,
                1,
                10,
            )],
            error_rate_thresholds: Vec::new(),
            allowlist: Vec::new(),
        };
        let registry = Arc::new(AbuseRegistry::new());
        let stage = AbuseProtectionStage::new(registry.clone());

        let addr: SocketAddr = "192.0.2.1:12345".parse().unwrap();
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            addr.ip(),
            "Test ban".into(),
            50,
        );
        registry.record_event_with_config(&event, &registry_config);

        let config = make_config_with_abuse();
        let mut ctx = make_context(addr, config);

        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Stop, "banned IP should be rejected");
        let Some(HttpResponse::BuiltinError(status, _)) = &ctx.res else {
            panic!("expected a built-in error response");
        };
        assert_eq!(*status, 403);
    }

    #[tokio::test]
    async fn includes_retry_after_header() {
        let registry_config = AbuseRegistryConfig {
            ban_duration_secs: 3600,
            thresholds: vec![EventThreshold::new(
                AbuseEventType::RateLimitExceeded,
                1,
                10,
            )],
            error_rate_thresholds: Vec::new(),
            allowlist: Vec::new(),
        };
        let registry = Arc::new(AbuseRegistry::new());
        let stage = AbuseProtectionStage::new(registry.clone());

        let addr: SocketAddr = "192.0.2.1:12345".parse().unwrap();
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            addr.ip(),
            "Retry-After test".into(),
            50,
        );
        registry.record_event_with_config(&event, &registry_config);

        let config = make_config_with_abuse();
        let mut ctx = make_context(addr, config);

        stage.run(&mut ctx).await.unwrap();

        let Some(HttpResponse::BuiltinError(status, Some(headers))) = &ctx.res else {
            panic!("expected a built-in error response with headers");
        };
        assert_eq!(*status, 403);
        let retry_after = headers
            .get(http::header::RETRY_AFTER)
            .expect("should have Retry-After header");
        let secs: u64 = retry_after.to_str().unwrap().parse().unwrap();
        assert!(secs > 0, "Retry-After should be positive");
    }

    #[tokio::test]
    async fn multiple_ips_independent() {
        let registry_config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![EventThreshold::new(
                AbuseEventType::RateLimitExceeded,
                1,
                10,
            )],
            error_rate_thresholds: Vec::new(),
            allowlist: Vec::new(),
        };
        let registry = Arc::new(AbuseRegistry::new());
        let stage = AbuseProtectionStage::new(registry.clone());

        let banned_addr: SocketAddr = "192.0.2.1:12345".parse().unwrap();
        let allowed_addr: SocketAddr = "192.0.2.2:12345".parse().unwrap();

        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            banned_addr.ip(),
            "Ban this".into(),
            50,
        );
        registry.record_event_with_config(&event, &registry_config);

        let config = make_config_with_abuse();

        // Banned IP rejected
        let mut ctx1 = make_context(banned_addr, config.clone());
        let first_result = stage.run(&mut ctx1).await.unwrap();
        assert_eq!(first_result, StageOutcome::Stop);

        let mut ctx2 = make_context(allowed_addr, config);
        let second_result = stage.run(&mut ctx2).await.unwrap();
        assert_eq!(second_result, StageOutcome::Continue);
    }

    #[tokio::test]
    async fn run_inverse_records_error_rate_event() {
        let registry = Arc::new(AbuseRegistry::new());
        let stage = AbuseProtectionStage::new(registry.clone());

        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![],
            error_rate_thresholds: vec![crate::registry::ErrorRateThresholdConfig::new(
                2,
                60,
                vec![404],
            )],
            allowlist: Vec::new(),
        };

        let addr: SocketAddr = "192.0.2.1:12345".parse().unwrap();
        let mut ctx = make_context(addr, make_config_with_abuse());
        ctx.extensions
            .insert::<AbuseProtection>(AbuseProtection::Enabled {
                registry_config: config.clone(),
                log_rejections: false,
            });
        ctx.res = Some(ferron_http::HttpResponse::BuiltinError(404, None));

        // Requirement: two 404 responses within the window meet a threshold of
        // two and ban the client through the stage's own registry.
        stage.run_inverse(&mut ctx).await.unwrap();
        assert!(!is_banned(&registry, addr.ip(), &config));
        stage.run_inverse(&mut ctx).await.unwrap();
        assert!(is_banned(&registry, addr.ip(), &config));
    }

    #[tokio::test]
    async fn run_inverse_ignores_non_matching_status_code() {
        let registry = Arc::new(AbuseRegistry::new());
        let stage = AbuseProtectionStage::new(registry.clone());

        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![],
            error_rate_thresholds: vec![crate::registry::ErrorRateThresholdConfig::new(
                2,
                60,
                vec![404],
            )],
            allowlist: Vec::new(),
        };

        let addr: SocketAddr = "192.0.2.1:12345".parse().unwrap();
        let mut ctx = make_context(addr, make_config_with_abuse());
        ctx.extensions
            .insert::<AbuseProtection>(AbuseProtection::Enabled {
                registry_config: config.clone(),
                log_rejections: false,
            });
        ctx.res = Some(ferron_http::HttpResponse::BuiltinError(200, None));

        for _ in 0..5 {
            stage.run_inverse(&mut ctx).await.unwrap();
        }

        assert!(
            !is_banned(&registry, addr.ip(), &config),
            "should not be banned for non-matching status codes"
        );

        // Control: the same stage, client and threshold ban on a matching
        // status code, so the refusal above comes from the status filter.
        ctx.res = Some(ferron_http::HttpResponse::BuiltinError(404, None));
        for _ in 0..2 {
            stage.run_inverse(&mut ctx).await.unwrap();
        }
        assert!(is_banned(&registry, addr.ip(), &config));
    }

    /// Test sink that records every event for assertions.
    #[derive(Default)]
    struct RecordingSink {
        events: parking_lot::Mutex<Vec<Event>>,
    }

    impl EventSink for RecordingSink {
        fn emit(&self, event: Event) {
            self.events.lock().push(event);
        }
    }

    fn log_summaries(recorder: &RecordingSink) -> Vec<String> {
        recorder
            .events
            .lock()
            .iter()
            .filter_map(|event| match event {
                Event::Log(log) => Some(log.summary.to_string()),
                Event::Access(_) | Event::Metric(_) | Event::Trace(_) => None,
            })
            .collect()
    }

    fn ban_test_addr(registry: &AbuseRegistry, ban_duration_secs: u64) -> SocketAddr {
        let registry_config = AbuseRegistryConfig {
            ban_duration_secs,
            thresholds: vec![EventThreshold::new(
                AbuseEventType::RateLimitExceeded,
                1,
                10,
            )],
            error_rate_thresholds: Vec::new(),
            allowlist: Vec::new(),
        };
        let addr: SocketAddr = "192.0.2.1:12345".parse().unwrap();
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            addr.ip(),
            "Test ban".into(),
            50,
        );
        registry.record_event_with_config(&event, &registry_config);
        addr
    }

    fn make_config_with_log_rejections() -> LayeredConfiguration {
        let mut inner = FxHashMap::default();
        inner.insert(
            "log_rejections".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![],
                children: None,
                span: None,
            }],
        );
        let mut outer = FxHashMap::default();
        outer.insert(
            "abuse_protection".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![],
                children: Some(ServerConfigurationBlock {
                    directives: Arc::new(inner),
                    matchers: FxHashMap::default(),
                    span: None,
                }),
                span: None,
            }],
        );

        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(outer),
            matchers: FxHashMap::default(),
            span: None,
        }));
        config
    }

    #[tokio::test]
    async fn banned_ip_rejection_emits_no_log_by_default() {
        let registry = Arc::new(AbuseRegistry::new());
        let stage = AbuseProtectionStage::new(registry.clone());
        let addr = ban_test_addr(&registry, 60);

        let recorder = Arc::new(RecordingSink::default());
        let mut ctx = make_context(addr, make_config_with_abuse());
        ctx.events = CompositeEventSink::new(vec![recorder.clone()]);

        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Stop);
        let Some(HttpResponse::BuiltinError(status, _)) = &ctx.res else {
            panic!("expected a built-in error response");
        };
        assert_eq!(*status, 403);
        assert!(
            !log_summaries(&recorder).contains(&"Ban rejection".to_string()),
            "per-request ban rejection must not be logged by default"
        );
    }

    #[tokio::test]
    async fn banned_ip_rejection_logs_when_opted_in() {
        let registry = Arc::new(AbuseRegistry::new());
        let stage = AbuseProtectionStage::new(registry.clone());
        let addr = ban_test_addr(&registry, 60);

        let recorder = Arc::new(RecordingSink::default());
        let mut ctx = make_context(addr, make_config_with_log_rejections());
        ctx.events = CompositeEventSink::new(vec![recorder.clone()]);

        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Stop);
        assert_eq!(
            log_summaries(&recorder)
                .iter()
                .filter(|summary| *summary == "Ban rejection")
                .count(),
            1,
            "opted-in per-request ban rejection must be logged once"
        );
    }

    #[tokio::test]
    async fn expired_ban_logs_transition_once_and_allows_request() {
        let registry = Arc::new(AbuseRegistry::new());
        let stage = AbuseProtectionStage::new(registry.clone());
        let addr = ban_test_addr(&registry, 0);

        let recorder = Arc::new(RecordingSink::default());
        let mut ctx = make_context(addr, make_config_with_abuse());
        ctx.events = CompositeEventSink::new(vec![recorder.clone()]);

        // Expired bans no longer block the request...
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert!(ctx.res.is_none());
        // ...and the expiry transition is logged exactly once.
        assert_eq!(
            log_summaries(&recorder)
                .iter()
                .filter(|summary| *summary == "Ban expired")
                .count(),
            1
        );

        let mut ctx = make_context(addr, make_config_with_abuse());
        ctx.events = CompositeEventSink::new(vec![recorder.clone()]);
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert_eq!(
            log_summaries(&recorder)
                .iter()
                .filter(|summary| *summary == "Ban expired")
                .count(),
            1,
            "a second observation must not re-log the expiry"
        );
    }
}
