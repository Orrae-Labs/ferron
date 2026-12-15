//! Central abuse registry: tracks bans, records events, and enforces thresholds.

use cidr::IpCidr;
use dashmap::DashMap;
use dashmap::mapref::entry::Entry;
use ferron_http::HttpContext;
use rustc_hash::FxBuildHasher;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use ferron_http::abuse::{AbuseEvent, AbuseEventType, AbuseRecorder, EventResult};

use crate::config::AbuseProtection;

/// Configuration for a per-event-type threshold.
#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct EventThreshold {
    pub event_type: AbuseEventType,
    /// Number of events required to trigger a ban within the window.
    pub events_count: usize,
    /// Time window in seconds.
    pub window_secs: u64,
}

impl EventThreshold {
    pub(crate) const fn new(
        event_type: AbuseEventType,
        events_count: usize,
        window_secs: u64,
    ) -> Self {
        Self {
            event_type,
            events_count,
            window_secs,
        }
    }
}

/// Configuration for an error rate threshold.
#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ErrorRateThresholdConfig {
    /// The underlying event threshold (events count + window).
    pub event_threshold: EventThreshold,
    /// HTTP status codes that count as errors (e.g., 404, 403).
    pub status_codes: Vec<u16>,
}

impl ErrorRateThresholdConfig {
    pub(crate) const fn new(events_count: usize, window_secs: u64, status_codes: Vec<u16>) -> Self {
        Self {
            event_threshold: EventThreshold::new(
                AbuseEventType::ErrorRate,
                events_count,
                window_secs,
            ),
            status_codes,
        }
    }
}

/// Configuration for the abuse registry.
#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AbuseRegistryConfig {
    pub ban_duration_secs: u64,
    /// Per-event-type thresholds.
    pub thresholds: Vec<EventThreshold>,
    /// Error rate thresholds (track response status codes).
    pub error_rate_thresholds: Vec<ErrorRateThresholdConfig>,
    /// IPs or CIDR ranges that are exempt from bans.
    pub allowlist: Vec<IpCidr>,
}

impl AbuseRegistryConfig {
    pub(crate) const DEFAULT_BAN_DURATION: Duration = Duration::from_mins(15);

    pub(crate) fn default_thresholds() -> Vec<EventThreshold> {
        vec![
            EventThreshold::new(AbuseEventType::RateLimitExceeded, 5, 300),
            EventThreshold::new(AbuseEventType::BruteForceFailure, 3, 120),
        ]
    }
}

/// Metadata for a single ban entry.
#[derive(Debug, Clone)]
struct BanEntry {
    /// Reason for the ban.
    reason: String,
    /// When the ban expires.
    expires_at: Instant,
}

impl BanEntry {
    fn is_active(&self) -> bool {
        Instant::now() < self.expires_at
    }

    fn time_remaining(&self) -> Duration {
        self.expires_at
            .checked_duration_since(Instant::now())
            .unwrap_or_default()
    }
}

/// Per-event tracker: stores timestamps of recent events for a given IP + event type.
#[derive(Debug)]
struct EventTracker {
    /// Timestamps of events within the current window (per event type).
    events: Vec<Instant>,
}

impl EventTracker {
    const fn new() -> Self {
        Self { events: Vec::new() }
    }

    fn prune(&mut self, window: Duration) {
        let cutoff = Instant::now()
            .checked_sub(window)
            .unwrap_or_else(Instant::now);
        self.events.retain(|&t| t >= cutoff);
    }

    fn record(&mut self) {
        self.events.push(Instant::now());
    }

    const fn count(&self) -> usize {
        self.events.len()
    }
}

/// The client and threshold an [`EventTracker`] counts events for.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct TrackerKey {
    ip: IpAddr,
    threshold: TrackedThreshold,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum TrackedThreshold {
    Event(AbuseEventType),
    ErrorRate { status_codes: Box<[u16]> },
}

/// Central abuse registry: tracks bans and event thresholds.
///
/// Manages per-IP ban records with automatic TTL-based expiration,
/// and per-IP-per-event-type event tracking for threshold aggregation.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AbuseRegistry {
    /// Active bans by IP address.
    bans: DashMap<IpAddr, BanEntry, FxBuildHasher>,
    event_trackers: DashMap<TrackerKey, EventTracker, FxBuildHasher>,
    /// Current number of active (unexpired) bans. Maintained on every
    /// insert and every lazy eviction so transition logs and gauges stay
    /// exact without scanning the map.
    active_bans: AtomicU64,
}

/// Outcome of checking an IP against the ban list.
#[derive(Debug, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum BanCheck {
    /// The IP is currently banned.
    Banned {
        /// Reason recorded when the ban was triggered.
        reason: String,
        /// Remaining ban duration.
        remaining: Duration,
    },
    /// The IP had a ban that has just expired. The entry was evicted by
    /// this call; only the first observer sees this variant.
    Expired {
        /// Reason recorded when the ban was triggered.
        reason: String,
    },
    /// The IP is not (and was not) banned.
    Clean,
}

impl Default for AbuseRegistry {
    fn default() -> Self {
        Self::new()
    }
}

impl AbuseRegistry {
    pub(crate) fn new() -> Self {
        Self {
            bans: DashMap::with_hasher(FxBuildHasher),
            event_trackers: DashMap::with_hasher(FxBuildHasher),
            active_bans: AtomicU64::new(0),
        }
    }

    fn is_allowlisted(ip: IpAddr, config: &AbuseRegistryConfig) -> bool {
        config.allowlist.iter().any(|cidr| cidr.contains(&ip))
    }

    /// Check an IP against the ban list, evicting expired bans.
    ///
    /// Uses the entry API so observing an expiry and evicting it is atomic:
    /// concurrent observers either see the active ban or a clean map, and
    /// only the first observer of an expiry sees [`BanCheck::Expired`].
    pub(crate) fn check_ban(&self, ip: IpAddr, config: &AbuseRegistryConfig) -> BanCheck {
        let ip = ip.to_canonical();

        if Self::is_allowlisted(ip, config) {
            return BanCheck::Clean;
        }

        match self.bans.get(&ip) {
            Some(entry) => {
                if entry.is_active() {
                    return BanCheck::Banned {
                        reason: entry.reason.clone(),
                        remaining: entry.time_remaining(),
                    };
                }
            }
            _ => {
                return BanCheck::Clean;
            }
        }

        match self.bans.entry(ip) {
            Entry::Occupied(slot) => {
                if slot.get().is_active() {
                    BanCheck::Banned {
                        reason: slot.get().reason.clone(),
                        remaining: slot.get().time_remaining(),
                    }
                } else {
                    let entry = slot.remove();
                    self.active_bans.fetch_sub(1, Ordering::Relaxed);
                    BanCheck::Expired {
                        reason: entry.reason,
                    }
                }
            }
            Entry::Vacant(_) => BanCheck::Clean,
        }
    }

    pub(crate) fn active_ban_count(&self) -> u64 {
        self.active_bans.load(Ordering::Relaxed)
    }

    /// Insert or refresh a ban, maintaining the active-ban count.
    ///
    /// Refreshing an already-active ban keeps the counter exact by only
    /// counting transitions from inactive to active.
    fn insert_ban(&self, ip: IpAddr, entry: BanEntry) {
        match self.bans.entry(ip) {
            Entry::Occupied(mut slot) => {
                let was_active = slot.get().is_active();
                slot.insert(entry);
                if !was_active {
                    self.active_bans.fetch_add(1, Ordering::Relaxed);
                }
            }
            Entry::Vacant(slot) => {
                slot.insert(entry);
                self.active_bans.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Record an abuse event and check thresholds.
    ///
    /// Returns `EventResult::BanTriggered` if the event caused a threshold to be met,
    /// otherwise returns `EventResult::Recorded`.
    pub(crate) fn record_event_with_config(
        &self,
        event: &AbuseEvent,
        config: &AbuseRegistryConfig,
    ) -> EventResult {
        // Allowlisted IPs are never tracked or banned
        if Self::is_allowlisted(event.ip.to_canonical(), config) {
            return EventResult::Recorded;
        }

        match self.check_ban(event.ip.to_canonical(), config) {
            BanCheck::Banned { .. } => return EventResult::Recorded,
            // FIXME: this call evicts the expired ban, so the expiry log,
            // counter and gauge that `check_ban` reserves for its first
            // observer are never emitted when an event arrives first.
            BanCheck::Expired { .. } | BanCheck::Clean => {}
        }

        // Handle error rate events separately since they need status code matching
        if event.event_type == AbuseEventType::ErrorRate {
            return self.record_error_rate_event(event, config);
        }

        // Opportunistically evict trackers whose events are all older than the
        // largest configured window. Prevents unbounded memory growth from
        // many distinct IP+event_type combinations.
        let max_window_secs = config
            .thresholds
            .iter()
            .map(|t| t.window_secs)
            .max()
            .unwrap_or(3600);
        let eviction_window = Duration::from_secs(max_window_secs);
        self.evict_stale_trackers_with_window(eviction_window);

        let key = TrackerKey {
            ip: event.ip.to_canonical(),
            threshold: TrackedThreshold::Event(event.event_type),
        };

        let Some(threshold) = config
            .thresholds
            .iter()
            .find(|t| t.event_type == event.event_type)
        else {
            return EventResult::Recorded;
        };

        self.record_tracked_event(key, threshold, event, config)
    }

    /// Records one event in the tracker under `key` and bans the client once
    /// `threshold` is met.
    ///
    /// The tracker's shard lock is held from the count through the removal, so
    /// a concurrent event for the same key cannot land in a tracker that is
    /// about to be removed.
    fn record_tracked_event(
        &self,
        key: TrackerKey,
        threshold: &EventThreshold,
        event: &AbuseEvent,
        config: &AbuseRegistryConfig,
    ) -> EventResult {
        let mut tracker = match self.event_trackers.entry(key) {
            Entry::Occupied(tracker) => tracker,
            Entry::Vacant(slot) => slot.insert_entry(EventTracker::new()),
        };

        tracker
            .get_mut()
            .prune(Duration::from_secs(threshold.window_secs));
        tracker.get_mut().record();

        if tracker.get().count() < threshold.events_count {
            return EventResult::Recorded;
        }

        let ban_duration = Duration::from_secs(config.ban_duration_secs);
        let ban_entry = BanEntry {
            reason: event.reason.clone(),
            expires_at: Instant::now() + ban_duration,
        };
        self.insert_ban(event.ip.to_canonical(), ban_entry);
        tracker.remove();

        EventResult::BanTriggered
    }

    /// Record an error rate event, checking against configured error rate thresholds.
    fn record_error_rate_event(
        &self,
        event: &AbuseEvent,
        config: &AbuseRegistryConfig,
    ) -> EventResult {
        let Some(status_code) = event.status_code else {
            return EventResult::Recorded;
        };

        for error_threshold in &config.error_rate_thresholds {
            if !error_threshold.status_codes.contains(&status_code) {
                continue;
            }

            let eviction_window = Duration::from_secs(error_threshold.event_threshold.window_secs);
            self.evict_stale_trackers_with_window(eviction_window);

            // FIXME: two error-rate thresholds with the same status code list
            // share one tracker, so one response is recorded once per such
            // threshold and they ban after fewer responses than configured.
            let key = TrackerKey {
                ip: event.ip.to_canonical(),
                threshold: TrackedThreshold::ErrorRate {
                    status_codes: error_threshold.status_codes.as_slice().into(),
                },
            };
            match self.record_tracked_event(key, &error_threshold.event_threshold, event, config) {
                EventResult::BanTriggered => return EventResult::BanTriggered,
                EventResult::Recorded => {}
            }
        }

        EventResult::Recorded
    }

    /// Evict event trackers whose events are all older than `max_window`.
    /// Passing a conservative window ensures we keep at least as much
    /// state as any configured threshold needs.
    fn evict_stale_trackers_with_window(&self, max_window: Duration) {
        let cutoff = Instant::now()
            .checked_sub(max_window)
            .unwrap_or_else(Instant::now);
        self.event_trackers
            .retain(|_, tracker| tracker.events.iter().any(|&t| t >= cutoff));
    }
}

impl AbuseRecorder for AbuseRegistry {
    fn record_event(&self, event: &AbuseEvent, ctx: &HttpContext) -> EventResult {
        let result = match ctx.extensions.get::<AbuseProtection>() {
            Some(AbuseProtection::Enabled {
                registry_config, ..
            }) => self.record_event_with_config(event, registry_config),
            Some(AbuseProtection::Disabled) | None => EventResult::Recorded,
        };

        if result == EventResult::BanTriggered {
            ctx.events.emit(ferron_observability::Event::Log(
                ferron_observability::LogEvent {
                    level: ferron_observability::LogLevel::Warn,
                    message: format!("Ban triggered: IP {} - {}", event.ip, event.reason),
                    summary: "Ban triggered".into(),
                    target: "ferron-http-abuseban",
                    attributes: vec![
                        (
                            "client.address",
                            ferron_observability::LogAttributeValue::String(
                                event.ip.to_canonical().to_string(),
                            ),
                        ),
                        (
                            "ferron.abuseban.reason",
                            ferron_observability::LogAttributeValue::String(event.reason.clone()),
                        ),
                    ],
                    trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
                },
            ));

            ctx.events.emit(ferron_observability::Event::Metric(
                ferron_observability::MetricEvent {
                    name: "ferron.abuseban.triggered",
                    attributes: vec![(
                        "ferron.abuseban.reason",
                        ferron_observability::MetricAttributeValue::String(event.reason.clone()),
                    )],
                    ty: ferron_observability::MetricType::Counter,
                    value: ferron_observability::MetricValue::U64(1),
                    unit: Some("{request}"),
                    description: Some("Requests that triggered an IP ban."),
                    trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
                },
            ));

            emit_active_bans_gauge(ctx, self.active_ban_count());
        }

        result
    }

    fn is_banned(&self, ip: IpAddr, ctx: &HttpContext) -> bool {
        let registry_config = match ctx.extensions.get::<AbuseProtection>() {
            Some(AbuseProtection::Enabled {
                registry_config, ..
            }) => registry_config,
            Some(AbuseProtection::Disabled) | None => return false,
        };
        match self.check_ban(ip, registry_config) {
            BanCheck::Banned { .. } => true,
            // Only the first observer of an expiry sees this variant, so the
            // transition is logged exactly once per ban lifecycle.
            BanCheck::Expired { reason } => {
                emit_ban_expired(ctx, ip.to_canonical(), &reason, self.active_ban_count());
                false
            }
            BanCheck::Clean => false,
        }
    }
}

/// Emit the ban-expired transition log, expiry counter, and active-ban gauge.
///
/// Callers must only invoke this for bans they evicted themselves (see
/// [`AbuseRegistry::check_ban`]) so each expiry is reported exactly once.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn emit_ban_expired(ctx: &HttpContext, ip: IpAddr, reason: &str, active_bans: u64) {
    ctx.events.emit(ferron_observability::Event::Log(
        ferron_observability::LogEvent {
            level: ferron_observability::LogLevel::Info,
            message: format!("Ban expired: IP {ip} - {reason}"),
            summary: "Ban expired".into(),
            target: "ferron-http-abuseban",
            attributes: vec![
                (
                    "client.address",
                    ferron_observability::LogAttributeValue::String(ip.to_string()),
                ),
                (
                    "ferron.abuseban.reason",
                    ferron_observability::LogAttributeValue::String(reason.to_string()),
                ),
            ],
            trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
        },
    ));

    ctx.events.emit(ferron_observability::Event::Metric(
        ferron_observability::MetricEvent {
            name: "ferron.abuseban.expired",
            attributes: vec![(
                "ferron.abuseban.reason",
                ferron_observability::MetricAttributeValue::String(reason.to_string()),
            )],
            ty: ferron_observability::MetricType::Counter,
            value: ferron_observability::MetricValue::U64(1),
            unit: Some("{ban}"),
            description: Some("IP bans that expired."),
            trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
        },
    ));

    emit_active_bans_gauge(ctx, active_bans);
}

fn emit_active_bans_gauge(ctx: &HttpContext, active_bans: u64) {
    ctx.events.emit(ferron_observability::Event::Metric(
        ferron_observability::MetricEvent {
            name: "ferron.abuseban.active_bans",
            attributes: vec![],
            ty: ferron_observability::MetricType::Gauge,
            value: ferron_observability::MetricValue::U64(active_bans),
            unit: Some("{ban}"),
            description: Some("Current number of active IP bans."),
            trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
        },
    ));
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::IpAddr;
    use std::sync::Arc;
    use std::thread;

    use ferron_http::abuse::{AbuseEvent, AbuseEventType, EventResult};

    fn make_test_config() -> AbuseRegistryConfig {
        AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![EventThreshold::new(
                AbuseEventType::RateLimitExceeded,
                3,
                10,
            )],
            error_rate_thresholds: Vec::new(),
            allowlist: Vec::new(),
        }
    }

    fn is_banned(registry: &AbuseRegistry, ip: IpAddr, config: &AbuseRegistryConfig) -> bool {
        match registry.check_ban(ip, config) {
            BanCheck::Banned { .. } => true,
            BanCheck::Expired { .. } | BanCheck::Clean => false,
        }
    }

    fn enabled_protection(registry_config: AbuseRegistryConfig) -> AbuseProtection {
        AbuseProtection::Enabled {
            registry_config,
            log_rejections: false,
        }
    }

    fn context(protection: AbuseProtection) -> HttpContext {
        let mut ctx = HttpContext::default();
        ctx.extensions.insert::<AbuseProtection>(protection);
        ctx
    }

    fn test_ip() -> IpAddr {
        "192.168.1.1".parse().unwrap()
    }

    #[test]
    fn empty_registry_has_no_bans() {
        let registry = AbuseRegistry::new();
        assert!(!is_banned(&registry, test_ip(), &make_test_config()));
        assert_eq!(
            registry.check_ban(test_ip(), &make_test_config()),
            BanCheck::Clean
        );
    }

    #[test]
    fn events_below_threshold_not_banned() {
        let registry = AbuseRegistry::new();
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "Too fast".into(),
            50,
        );

        assert_eq!(
            registry.record_event_with_config(&event, &make_test_config()),
            EventResult::Recorded
        );
        assert!(!is_banned(&registry, test_ip(), &make_test_config()));
        assert_eq!(
            registry.record_event_with_config(&event, &make_test_config()),
            EventResult::Recorded
        );
        assert!(!is_banned(&registry, test_ip(), &make_test_config()));
    }

    #[test]
    fn threshold_reached_triggers_ban() {
        let registry = AbuseRegistry::new();
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "Too fast".into(),
            50,
        );

        let results: Vec<EventResult> = (0..3)
            .map(|_| registry.record_event_with_config(&event, &make_test_config()))
            .collect();

        assert_eq!(
            results,
            [
                EventResult::Recorded,
                EventResult::Recorded,
                EventResult::BanTriggered
            ]
        );
        assert!(is_banned(&registry, test_ip(), &make_test_config()));
        match registry.check_ban(test_ip(), &make_test_config()) {
            BanCheck::Banned { reason, .. } => assert_eq!(reason, "Too fast"),
            other @ (BanCheck::Expired { .. } | BanCheck::Clean) => {
                panic!("expected Banned, got {other:?}")
            }
        }
    }

    #[test]
    fn disabled_registry_never_bans() {
        let registry = AbuseRegistry::new();
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "Too fast".into(),
            50,
        );

        // Requirement: `abuse_protection false` records nothing and bans no one.
        let disabled = context(AbuseProtection::Disabled);
        for _ in 0..10 {
            assert_eq!(
                AbuseRecorder::record_event(&registry, &event, &disabled),
                EventResult::Recorded
            );
        }
        assert!(!AbuseRecorder::is_banned(&registry, test_ip(), &disabled));
        assert_eq!(registry.event_trackers.len(), 0);

        // Control: the same events ban the client when protection is enabled.
        let enabled = context(enabled_protection(make_test_config()));
        let results: Vec<EventResult> = (0..3)
            .map(|_| AbuseRecorder::record_event(&registry, &event, &enabled))
            .collect();
        assert_eq!(results.last(), Some(&EventResult::BanTriggered));
        assert!(AbuseRecorder::is_banned(&registry, test_ip(), &enabled));
    }

    #[test]
    fn different_ips_tracked_separately() {
        let registry = AbuseRegistry::new();
        let event1 = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            "192.168.1.1".parse().unwrap(),
            "Too fast".into(),
            50,
        );
        let event2 = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            "192.168.1.2".parse().unwrap(),
            "Too fast".into(),
            50,
        );

        registry.record_event_with_config(&event1, &make_test_config());
        registry.record_event_with_config(&event1, &make_test_config());
        registry.record_event_with_config(&event1, &make_test_config());

        assert!(is_banned(&registry, event1.ip, &make_test_config()));
        assert!(!is_banned(&registry, event2.ip, &make_test_config()));
    }

    #[test]
    fn different_event_types_tracked_separately() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![
                EventThreshold::new(AbuseEventType::RateLimitExceeded, 2, 10),
                EventThreshold::new(AbuseEventType::BruteForceFailure, 3, 10),
            ],
            error_rate_thresholds: Vec::new(),
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let ip = test_ip();
        let rate_limit_event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            ip,
            "Rate limited".into(),
            50,
        );
        let brute_force_event = AbuseEvent::new(
            AbuseEventType::BruteForceFailure,
            ip,
            "Brute force".into(),
            50,
        );

        // 2 rate limit events (at threshold)
        registry.record_event_with_config(&rate_limit_event, &config);
        assert_eq!(
            registry.record_event_with_config(&rate_limit_event, &config),
            EventResult::BanTriggered
        );
        assert!(is_banned(&registry, ip, &config));

        // After ban, new events shouldn't trigger further tracking
        assert_eq!(
            registry.record_event_with_config(&brute_force_event, &config),
            EventResult::Recorded
        );
    }

    #[test]
    fn concurrent_event_recording() {
        let registry = Arc::new(AbuseRegistry::new());
        let mut handles = Vec::new();

        for i in 0..4 {
            let reg = registry.clone();
            handles.push(thread::spawn(move || {
                let ip: IpAddr = format!("192.168.1.{}", i + 1).parse().unwrap();
                let event = AbuseEvent::new(
                    AbuseEventType::RateLimitExceeded,
                    ip,
                    "Concurrent".into(),
                    50,
                );
                for _ in 0..3 {
                    reg.record_event_with_config(&event, &make_test_config());
                }
                is_banned(&reg, ip, &make_test_config())
            }));
        }

        let results: Vec<bool> = handles
            .into_iter()
            .map(|h: std::thread::JoinHandle<bool>| h.join().unwrap())
            .collect();
        assert_eq!(results.len(), 4);
        assert!(results.iter().all(|&b| b), "all IPs should be banned");
    }

    #[test]
    fn empty_thresholds_list_no_ban() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![],
            error_rate_thresholds: Vec::new(),
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "No threshold".into(),
            50,
        );

        for _ in 0..10 {
            assert_eq!(
                registry.record_event_with_config(&event, &config),
                EventResult::Recorded
            );
        }
        assert!(!is_banned(&registry, test_ip(), &config));
    }

    #[test]
    fn no_matching_threshold_for_event_type() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![EventThreshold::new(
                AbuseEventType::RateLimitExceeded,
                2,
                10,
            )],
            error_rate_thresholds: Vec::new(),
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let event = AbuseEvent::new(
            AbuseEventType::BruteForceFailure,
            test_ip(),
            "No matching threshold".into(),
            50,
        );

        for _ in 0..10 {
            assert_eq!(
                registry.record_event_with_config(&event, &config),
                EventResult::Recorded
            );
        }
        assert!(!is_banned(&registry, test_ip(), &config));
    }

    #[test]
    fn evict_stale_trackers_cleans_up() {
        let registry = AbuseRegistry::new();
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "Tracker test".into(),
            50,
        );

        registry.record_event_with_config(&event, &make_test_config());
        assert_eq!(registry.event_trackers.len(), 1);

        // Requirement: a tracker is dropped once its threshold bans the client.
        registry.record_event_with_config(&event, &make_test_config());
        assert_eq!(
            registry.record_event_with_config(&event, &make_test_config()),
            EventResult::BanTriggered
        );
        assert_eq!(registry.event_trackers.len(), 0);

        // Requirement: eviction removes a tracker with no event inside the
        // window and keeps one with a recent event.
        let tracker_key = |ip: &str| TrackerKey {
            ip: ip.parse().unwrap(),
            threshold: TrackedThreshold::Event(AbuseEventType::RateLimitExceeded),
        };
        let recent_key = tracker_key("192.0.2.1");
        let stale_key = tracker_key("192.0.2.2");
        let mut recent = EventTracker::new();
        recent.record();
        registry.event_trackers.insert(recent_key.clone(), recent);
        registry
            .event_trackers
            .insert(stale_key.clone(), EventTracker::new());

        registry.evict_stale_trackers_with_window(Duration::from_secs(3600));

        assert!(registry.event_trackers.contains_key(&recent_key));
        assert!(!registry.event_trackers.contains_key(&stale_key));
        assert_eq!(registry.event_trackers.len(), 1);
    }

    #[test]
    fn record_event_on_already_banned_ip_returns_recorded() {
        let registry = AbuseRegistry::new();
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "Already banned".into(),
            50,
        );

        registry.record_event_with_config(&event, &make_test_config());
        registry.record_event_with_config(&event, &make_test_config());
        assert_eq!(
            registry.record_event_with_config(&event, &make_test_config()),
            EventResult::BanTriggered
        );

        // IP is now banned
        let result = registry.record_event_with_config(&event, &make_test_config());
        assert_eq!(result, EventResult::Recorded);
    }

    #[test]
    fn concurrent_same_ip_race_prevents_double_ban() {
        // Multiple threads racing on the same IP should still result in a ban,
        // but the number of BanTriggered results should not be inflated by
        // more than a small margin.
        let registry = Arc::new(AbuseRegistry::new());
        let config = make_test_config();
        let mut handles = Vec::new();

        // Launch 20 threads all hitting the same IP simultaneously.
        // Threshold is 3 events. Each thread records 3 events.
        for _ in 0..20 {
            let reg = registry.clone();
            let cfg = config.clone();
            handles.push(thread::spawn(move || {
                let ip = test_ip();
                let event = AbuseEvent::new(
                    AbuseEventType::RateLimitExceeded,
                    ip,
                    "Concurrent race".into(),
                    50,
                );
                (0..3)
                    .filter(|_| {
                        reg.record_event_with_config(&event, &cfg) == EventResult::BanTriggered
                    })
                    .count()
            }));
        }

        let triggered: usize = handles.into_iter().map(|h| h.join().unwrap()).sum();

        // The IP must be banned
        assert!(
            is_banned(&registry, test_ip(), &config),
            "IP should be banned after concurrent events"
        );
        // The ban count should be close to 1. Threads that passed the ban
        // check before the ban landed may trigger a few more, but far fewer
        // than 20.
        assert!(
            (1..=5).contains(&triggered),
            "BanTriggered count should be 1-5, got {triggered}"
        );
    }

    #[test]
    fn error_rate_threshold_triggers_ban_on_matching_status_code() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![],
            error_rate_thresholds: vec![ErrorRateThresholdConfig::new(3, 60, vec![404, 403])],
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let ip = test_ip();

        let event = AbuseEvent::with_status_code(
            AbuseEventType::ErrorRate,
            ip,
            "Error rate: 404 responses".into(),
            40,
            404,
        );

        assert_eq!(
            registry.record_event_with_config(&event, &config),
            EventResult::Recorded
        );
        assert_eq!(
            registry.record_event_with_config(&event, &config),
            EventResult::Recorded
        );
        assert_eq!(
            registry.record_event_with_config(&event, &config),
            EventResult::BanTriggered
        );
        assert!(is_banned(&registry, ip, &config));
    }

    #[test]
    fn error_rate_threshold_ignores_non_matching_status_code() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![],
            error_rate_thresholds: vec![ErrorRateThresholdConfig::new(3, 60, vec![404])],
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let ip = test_ip();

        // 500 doesn't match the configured 404
        let event = AbuseEvent::with_status_code(
            AbuseEventType::ErrorRate,
            ip,
            "Error rate: 500 responses".into(),
            40,
            500,
        );

        for _ in 0..10 {
            assert_eq!(
                registry.record_event_with_config(&event, &config),
                EventResult::Recorded
            );
        }
        assert!(!is_banned(&registry, ip, &config));
    }

    #[test]
    fn error_rate_threshold_no_status_code_returns_recorded() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![],
            error_rate_thresholds: vec![ErrorRateThresholdConfig::new(3, 60, vec![404])],
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let ip = test_ip();

        // Event without status_code
        let event = AbuseEvent::new(
            AbuseEventType::ErrorRate,
            ip,
            "Error rate: no status".into(),
            40,
        );

        for _ in 0..10 {
            assert_eq!(
                registry.record_event_with_config(&event, &config),
                EventResult::Recorded
            );
        }
        assert!(!is_banned(&registry, ip, &config));
    }

    #[test]
    fn error_rate_threshold_multiple_status_codes_count_together() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![],
            error_rate_thresholds: vec![ErrorRateThresholdConfig::new(3, 60, vec![404, 403])],
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let ip = test_ip();

        let event_404 = AbuseEvent::with_status_code(
            AbuseEventType::ErrorRate,
            ip,
            "Error rate: 404 responses".into(),
            40,
            404,
        );
        let event_403 = AbuseEvent::with_status_code(
            AbuseEventType::ErrorRate,
            ip,
            "Error rate: 403 responses".into(),
            40,
            403,
        );

        // Mix of 404 and 403 events
        assert_eq!(
            registry.record_event_with_config(&event_404, &config),
            EventResult::Recorded
        );
        assert_eq!(
            registry.record_event_with_config(&event_403, &config),
            EventResult::Recorded
        );
        assert_eq!(
            registry.record_event_with_config(&event_404, &config),
            EventResult::BanTriggered
        );
        assert!(is_banned(&registry, ip, &config));
    }

    #[test]
    fn error_rate_threshold_empty_config_no_ban() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![],
            error_rate_thresholds: Vec::new(),
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let ip = test_ip();

        let event = AbuseEvent::with_status_code(
            AbuseEventType::ErrorRate,
            ip,
            "Error rate: 404 responses".into(),
            40,
            404,
        );

        for _ in 0..10 {
            assert_eq!(
                registry.record_event_with_config(&event, &config),
                EventResult::Recorded
            );
        }
        assert!(!is_banned(&registry, ip, &config));
    }

    #[test]
    fn error_rate_threshold_disabled_never_bans() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            thresholds: vec![],
            error_rate_thresholds: vec![ErrorRateThresholdConfig::new(1, 60, vec![404])],
            allowlist: Vec::new(),
        };
        let registry = AbuseRegistry::new();
        let ip = test_ip();

        let event = AbuseEvent::with_status_code(
            AbuseEventType::ErrorRate,
            ip,
            "Error rate: 404 responses".into(),
            40,
            404,
        );

        let disabled = context(AbuseProtection::Disabled);
        for _ in 0..10 {
            assert_eq!(
                AbuseRecorder::record_event(&registry, &event, &disabled),
                EventResult::Recorded
            );
        }
        assert!(!AbuseRecorder::is_banned(&registry, ip, &disabled));

        // Control: one matching response bans when protection is enabled.
        let enabled = context(enabled_protection(config));
        assert_eq!(
            AbuseRecorder::record_event(&registry, &event, &enabled),
            EventResult::BanTriggered
        );
    }

    fn ban_test_ip(registry: &AbuseRegistry, config: &AbuseRegistryConfig) {
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "Too fast".into(),
            50,
        );
        for _ in 0..3 {
            registry.record_event_with_config(&event, config);
        }
        assert!(is_banned(registry, test_ip(), config));
    }

    #[test]
    fn check_ban_reports_active_ban() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 60,
            ..make_test_config()
        };
        let registry = AbuseRegistry::new();
        ban_test_ip(&registry, &config);

        match registry.check_ban(test_ip(), &config) {
            BanCheck::Banned { reason, remaining } => {
                assert_eq!(reason, "Too fast");
                assert!(remaining.as_secs() <= 60);
            }
            other @ (BanCheck::Expired { .. } | BanCheck::Clean) => {
                panic!("expected Banned, got {other:?}")
            }
        }
        // Observing an active ban must not evict it.
        assert!(is_banned(&registry, test_ip(), &config));
        assert_eq!(registry.active_ban_count(), 1);
    }

    #[test]
    fn check_ban_reports_expiry_exactly_once() {
        let config = AbuseRegistryConfig {
            ban_duration_secs: 0,
            ..make_test_config()
        };
        let registry = AbuseRegistry::new();
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "Too fast".into(),
            50,
        );
        for _ in 0..3 {
            registry.record_event_with_config(&event, &config);
        }

        // Zero-duration bans are already expired on first observation.
        match registry.check_ban(test_ip(), &config) {
            BanCheck::Expired { reason } => assert_eq!(reason, "Too fast"),
            other @ (BanCheck::Banned { .. } | BanCheck::Clean) => {
                panic!("expected Expired, got {other:?}")
            }
        }
        // The entry was evicted: later observers see a clean map, so an
        // expiry transition can only ever be reported once.
        assert_eq!(registry.check_ban(test_ip(), &config), BanCheck::Clean);
        assert!(!is_banned(&registry, test_ip(), &config));
        assert_eq!(registry.active_ban_count(), 0);
    }

    #[test]
    fn active_ban_count_tracks_lifecycle() {
        let config = make_test_config();
        let registry = AbuseRegistry::new();
        assert_eq!(registry.active_ban_count(), 0);

        ban_test_ip(&registry, &config);
        assert_eq!(registry.active_ban_count(), 1);

        // Recording further events while banned is a no-op for the ban
        // set, so the counter must stay exact.
        let event = AbuseEvent::new(
            AbuseEventType::RateLimitExceeded,
            test_ip(),
            "Too fast".into(),
            50,
        );
        registry.record_event_with_config(&event, &config);
        assert_eq!(registry.active_ban_count(), 1);
    }

    #[test]
    fn check_ban_respects_disabled_and_allowlist() {
        let registry = AbuseRegistry::new();
        ban_test_ip(&registry, &make_test_config());

        let disabled = context(AbuseProtection::Disabled);
        assert!(!AbuseRecorder::is_banned(&registry, test_ip(), &disabled));

        let allowlisted = AbuseRegistryConfig {
            allowlist: vec!["192.168.1.0/24".parse().unwrap()],
            ..make_test_config()
        };
        assert_eq!(registry.check_ban(test_ip(), &allowlisted), BanCheck::Clean);
        // Neither path may evict or report the still-active ban.
        assert_eq!(registry.active_ban_count(), 1);
    }
}
