//! Certificate provisioning using the ACME protocol.
//!
//! Handles account creation/loading, order placement, challenge solving,
//! certificate finalization, and caching.

mod account;
pub(crate) mod cert_install;
mod challenge;
mod csr;
pub mod dist_lock;
mod keyed_lock;
mod validity;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use instant_acme::{AuthorizationStatus, Identifier, NewOrder, OrderStatus, RetryPolicy};
use rustls_pki_types::pem::PemObject;
use rustls_pki_types::{CertificateDer, PrivateKeyDer};

use crate::cache::{CertificateCacheData, get_account_cache_key, get_certificate_cache_key};
use crate::challenge::tlsalpn01::{ChallengeCert, generate_challenge_cert};
use crate::challenge::{ConfiguredChallenge, Http01Challenge, TlsAlpn01Challenge};
use crate::config::{AcmeConfig, build_rustls_client_config};
use crate::errors::acme_error_to_string;
use crate::{emit_log, emit_metric};

use self::account::{
    AccountRequest, HttpsClientForAcme, cached_credentials_unless, create_new_account,
};
use self::cert_install::install_certified_key;
use self::challenge::{cleanup_challenge_data, wait_for_dns_propagation};
use self::csr::generate_csr;
use self::keyed_lock::{ACCOUNT_LOCKS, KeyedLockGuard, NAME_LOCKS};
use self::validity::check_certificate_validity_or_install_cached;

/// Emits a lock lifecycle counter (`ferron.acme.lock_*_total`).
fn emit_lock_metric(
    event_sink: &Arc<ferron_observability::CompositeEventSink>,
    name: &'static str,
    description: &'static str,
    domains: &str,
    lock_key: &str,
) {
    emit_metric(
        event_sink,
        name,
        ferron_observability::MetricValue::U64(1),
        ferron_observability::MetricType::Counter,
        Some("{lock}"),
        Some(description),
        vec![
            (
                "ferron.acme.domains",
                ferron_observability::MetricAttributeValue::String(domains.to_string()),
            ),
            (
                "ferron.acme.lock_key",
                ferron_observability::MetricAttributeValue::String(lock_key.to_string()),
            ),
        ],
    );
}

/// Provisions a TLS certificate using ACME for the given config.
///
/// Distributed coordination: when the cache is file-backed (shared
/// filesystem), only one node orders for a given domain set at a time (via
/// `lock_certificate_*`). Peers skip the cycle and pick up the resulting
/// `certificate_*` file on a later cycle, which damps thundering herds after
/// restarts/expiries. Dead holders self-heal via lock heartbeat + lease.
///
/// # Errors
///
/// Returns an error when checking or installing a cached certificate fails,
/// or when every configured ACME provider failed to issue a certificate.
pub async fn provision_certificate(
    config: &mut AcmeConfig,
    event_sink: &Arc<ferron_observability::CompositeEventSink>,
) -> Result<ProvisionOutcome, Box<dyn std::error::Error + Send + Sync>> {
    if check_certificate_validity_or_install_cached(config, event_sink).await? {
        return Ok(ProvisionOutcome::AlreadyValid);
    }

    // Orders run concurrently. Orders sharing a name would collide on its
    // challenge (a TLS-ALPN-01 certificate, a DNS-01 `_acme-challenge` record)
    // or on its lockfile, so they take turns; the re-check below then finds a
    // certificate the previous order obtained.
    let _name_guards = lock_names(&config.domains).await;

    // Fast path found nothing valid; serialize orders across nodes sharing the cache.
    let lock_dir = crate::challenge_sync::shared_cache_dir(config);
    let domains_label = config.domains.join(", ");
    let permit =
        match acquire_provisioning_lock(config, lock_dir.as_deref(), &domains_label, event_sink)
            .await
        {
            ProvisioningLock::Permit(permit) => permit,
            ProvisioningLock::PeerHolds => return Ok(ProvisionOutcome::LeftToPeer),
        };

    // Re-check after acquiring: a peer may have installed the cert while we waited.
    if check_certificate_validity_or_install_cached(config, event_sink).await? {
        permit.release().await;
        return Ok(ProvisionOutcome::AlreadyValid);
    }

    let outcome = provision_with_providers(config, &permit, event_sink).await;
    permit.release().await;
    outcome.map(|()| ProvisionOutcome::Issued)
}

/// What [`provision_certificate`] did for a configuration.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProvisionOutcome {
    /// A provider issued a certificate and it was installed.
    Issued,
    /// A valid certificate was already installed or cached, so no order was placed.
    AlreadyValid,
    /// A peer node sharing the cache holds the provisioning lock and is
    /// ordering; its certificate is picked up on a later cycle.
    LeftToPeer,
}

/// Outcome of trying to take the cross-node provisioning lock.
enum ProvisioningLock {
    /// This node may order.
    Permit(OrderPermit),
    /// A live peer holds the lock; skip this cycle.
    PeerHolds,
}

/// Why this node may place an order. Ordering requires one.
enum OrderPermit {
    /// This node holds the cross-node lock.
    Held(dist_lock::DistributedLockGuard),
    /// The cache is not file-backed, so there is no lock to take.
    NotShared,
    /// Taking the lock failed; ordering proceeds without it (fail open).
    Failed,
}

impl OrderPermit {
    async fn release(self) {
        match self {
            Self::Held(guard) => guard.release().await,
            Self::NotShared | Self::Failed => {}
        }
    }
}

/// Logs and counts a stale provisioning lock that was broken while waiting.
fn report_stale_lock_broken(
    event_sink: &Arc<ferron_observability::CompositeEventSink>,
    domains_label: &str,
    lock_key: &str,
) {
    emit_log(
        event_sink,
        ferron_observability::LogLevel::Warn,
        "ACME lock stale, broken",
        &format!(
            "Broke a stale ACME provisioning lock for {domains_label}; \
             a previous holder likely crashed"
        ),
        "ferron-tls-acme",
        vec![
            (
                "ferron.acme.domains",
                ferron_observability::LogAttributeValue::String(domains_label.to_string()),
            ),
            (
                "ferron.acme.lock_key",
                ferron_observability::LogAttributeValue::String(lock_key.to_string()),
            ),
        ],
    );
    emit_lock_metric(
        event_sink,
        "ferron.acme.lock_breaks_total",
        "Stale ACME provisioning locks broken",
        domains_label,
        lock_key,
    );
}

/// Takes the cross-node provisioning lock in the shared cache directory,
/// logging and counting the outcome.
async fn acquire_provisioning_lock(
    config: &AcmeConfig,
    lock_dir: Option<&std::path::Path>,
    domains_label: &str,
    event_sink: &Arc<ferron_observability::CompositeEventSink>,
) -> ProvisioningLock {
    let Some(dir) = lock_dir else {
        return ProvisioningLock::Permit(OrderPermit::NotShared);
    };
    let lock_key = crate::cache::get_cert_lock_key(config);
    match dist_lock::acquire_with_timeout(
        dir,
        &lock_key,
        domains_label,
        &config.directory,
        Duration::from_secs(5),
    )
    .await
    {
        Ok(dist_lock::LockAcquisition::Acquired {
            guard,
            stale_broken,
        }) => {
            if stale_broken {
                report_stale_lock_broken(event_sink, domains_label, &lock_key);
            }
            emit_lock_metric(
                event_sink,
                "ferron.acme.lock_acquired_total",
                "ACME provisioning locks acquired",
                domains_label,
                &lock_key,
            );
            ProvisioningLock::Permit(OrderPermit::Held(guard))
        }
        Ok(dist_lock::LockAcquisition::TimedOut { stale_broken }) => {
            if stale_broken {
                report_stale_lock_broken(event_sink, domains_label, &lock_key);
            }
            // A live peer is ordering; skip this cycle (thundering-herd
            // damping). The next 10s cycle re-checks the file cache.
            emit_log(
                event_sink,
                ferron_observability::LogLevel::Debug,
                "ACME provisioning skipped, peer holds lock",
                &format!(
                    "Skipping ACME provisioning for {domains_label}: \
                     a peer holds the provisioning lock"
                ),
                "ferron-tls-acme",
                vec![(
                    "ferron.acme.domains",
                    ferron_observability::LogAttributeValue::String(domains_label.to_string()),
                )],
            );
            emit_lock_metric(
                event_sink,
                "ferron.acme.lock_contention_total",
                "ACME provisioning cycles skipped due to peer-held locks",
                domains_label,
                &lock_key,
            );
            ProvisioningLock::PeerHolds
        }
        Err(e) => {
            // Fail open: a broken cache dir must not wedge issuance.
            emit_log(
                event_sink,
                ferron_observability::LogLevel::Warn,
                "ACME lock acquisition failed",
                &format!(
                    "Failed to acquire ACME provisioning lock for {domains_label}, \
                     proceeding without it: {e}"
                ),
                "ferron-tls-acme",
                vec![
                    (
                        "ferron.acme.domains",
                        ferron_observability::LogAttributeValue::String(domains_label.to_string()),
                    ),
                    (
                        "error.message",
                        ferron_observability::LogAttributeValue::String(e.to_string()),
                    ),
                ],
            );
            ProvisioningLock::Permit(OrderPermit::Failed)
        }
    }
}

/// Runs the provider (primary + fallbacks) ordering loop.
async fn provision_with_providers(
    config: &mut AcmeConfig,
    _permit: &OrderPermit,
    event_sink: &Arc<ferron_observability::CompositeEventSink>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let domains = config.domains.join(", ");

    let provider_list = config.provider_list.read().await;
    let mut providers = vec![provider_list.primary.clone()];
    providers.extend(provider_list.fallbacks.iter().cloned());
    drop(provider_list);

    let last_idx = providers.len() - 1;
    for (idx, provider) in providers.into_iter().enumerate() {
        let provider_name = if idx == 0 { "primary" } else { "fallback" };

        let crate::config::AcmeProviderConfig {
            directory,
            contact,
            eab_key,
            profile,
        } = provider;

        let client_config = config.rustls_client_config.clone();

        let account_cache_key = get_account_cache_key(&contact, &directory);
        let certificate_cache_key = get_certificate_cache_key(config);

        let account_builder = instant_acme::Account::builder_with_http(Box::new(
            HttpsClientForAcme::new(client_config),
        ));

        // Orders run concurrently; only one may create a missing account.
        let account_guard = ACCOUNT_LOCKS.lock(&account_cache_key).await;
        let account_result = load_or_create_account(
            config,
            AccountRequest {
                directory: &directory,
                contact: &contact,
                eab_key: eab_key.as_ref(),
                profile: profile.as_deref(),
            },
            account_builder,
            &account_cache_key,
            &domains,
            provider_name,
            event_sink,
        )
        .await;

        drop(account_guard);

        match account_result {
            Ok(account) => {
                config.account = Some(account);
                config.contact = contact;
                config.eab_key = eab_key;
                config.profile = profile;
                config.directory = directory;

                match provision_certificate_inner(
                    config,
                    &account_cache_key,
                    &certificate_cache_key,
                    event_sink,
                    provider_name,
                )
                .await
                {
                    Err(e) => {
                        // Try the next provider
                        if idx == last_idx {
                            return Err(anyhow::anyhow!(
                                "Error provisioning certificate from {provider_name} provider: {e}"
                            )
                            .into_boxed_dyn_error());
                        }
                    }
                    _ => {
                        break;
                    }
                }
            }
            Err(e) => {
                emit_log(
                    event_sink,
                    ferron_observability::LogLevel::Warn,
                    "ACME account creation failed",
                    &format!("Failed to create account on {provider_name} provider: {e}"),
                    "ferron-tls-acme",
                    vec![
                        (
                            "ferron.acme.domains",
                            ferron_observability::LogAttributeValue::String(domains.clone()),
                        ),
                        (
                            "ferron.acme.provider",
                            ferron_observability::LogAttributeValue::String(
                                provider_name.to_string(),
                            ),
                        ),
                        (
                            "error.message",
                            ferron_observability::LogAttributeValue::String(e.to_string()),
                        ),
                    ],
                );

                // Try the next provider
                if idx == last_idx {
                    return Err(e);
                }
            }
        }
    }

    Ok(())
}

/// Loads the ACME account from the account cache, or creates (and caches) a
/// new one when the cache has no usable credentials.
async fn load_or_create_account(
    config: &AcmeConfig,
    request: AccountRequest<'_>,
    account_builder: instant_acme::AccountBuilder,
    account_cache_key: &str,
    domains: &str,
    provider_name: &'static str,
    event_sink: &Arc<ferron_observability::CompositeEventSink>,
) -> Result<instant_acme::Account, Box<dyn std::error::Error + Send + Sync>> {
    let cached_credentials = config
        .account_cache
        .get(account_cache_key)
        .await
        .and_then(|bytes| serde_json::from_slice::<instant_acme::AccountCredentials>(&bytes).ok());
    let Some(credentials) = cached_credentials else {
        return create_new_account(
            config,
            request,
            account_builder,
            account_cache_key,
            event_sink,
        )
        .await;
    };
    emit_log(
        event_sink,
        ferron_observability::LogLevel::Debug,
        "ACME account loaded from cache",
        &format!("ACME account loaded from cache for {domains} (provider: {provider_name})"),
        "ferron-tls-acme",
        vec![
            (
                "ferron.acme.domains",
                ferron_observability::LogAttributeValue::String(domains.to_string()),
            ),
            (
                "ferron.acme.provider",
                ferron_observability::LogAttributeValue::String(provider_name.to_string()),
            ),
        ],
    );
    account_builder
        .from_credentials(credentials)
        .await
        .map_err(|e| Box::new(e) as Box<dyn std::error::Error + Send + Sync>)
}

/// Logging context for the steps of one ACME order.
struct OrderLog<'a> {
    event_sink: &'a Arc<ferron_observability::CompositeEventSink>,
    domains: &'a str,
    provider_name: &'static str,
}

impl OrderLog<'_> {
    /// Logs a failed order step with the domains, the error text and the provider.
    fn step_failed(&self, summary: &'static str, message: &str, error_message: String) {
        emit_log(
            self.event_sink,
            ferron_observability::LogLevel::Error,
            summary,
            message,
            "ferron-tls-acme",
            vec![
                (
                    "ferron.acme.domains",
                    ferron_observability::LogAttributeValue::String(self.domains.to_string()),
                ),
                (
                    "error.message",
                    ferron_observability::LogAttributeValue::String(error_message),
                ),
                (
                    "ferron.acme.provider",
                    ferron_observability::LogAttributeValue::StaticStr(self.provider_name),
                ),
            ],
        );
    }

    /// Logs a debug event about the challenge type for this order.
    fn challenge_event(&self, config: &AcmeConfig, summary: &'static str, message: &str) {
        emit_log(
            self.event_sink,
            ferron_observability::LogLevel::Debug,
            summary,
            message,
            "ferron-tls-acme",
            vec![
                (
                    "ferron.acme.domains",
                    ferron_observability::LogAttributeValue::String(self.domains.to_string()),
                ),
                (
                    "ferron.acme.challenge_type",
                    ferron_observability::LogAttributeValue::String(format!(
                        "{:?}",
                        config.challenge_type
                    )),
                ),
            ],
        );
    }
}

// FIXME: expected order failures (authorization invalid, challenge or
// identifier unsupported, order invalid or not ready, no DNS client) are
// anyhow strings, so the provider loop cannot tell a CA rejection from a
// local configuration error; they should be variants of a typed error.
async fn provision_certificate_inner(
    config: &AcmeConfig,
    account_cache_key: &str,
    certificate_cache_key: &str,
    event_sink: &Arc<ferron_observability::CompositeEventSink>,
    provider_name: &'static str,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let acme_account = config.account.as_ref().ok_or_else(|| {
        anyhow::anyhow!("No valid ACME account obtained after trying all providers")
    })?;
    let domains = config.domains.join(", ");
    let log = OrderLog {
        event_sink,
        domains: &domains,
        provider_name,
    };
    let acme_identifiers: Vec<Identifier> = config
        .domains
        .iter()
        .map(|s| {
            s.parse::<IpAddr>()
                .map_or_else(|_| Identifier::Dns(s.clone()), Identifier::Ip)
        })
        .collect();

    let mut new_order = NewOrder::new(&acme_identifiers);
    if let Some(profile) = &config.profile {
        new_order = new_order.profile(profile);
    }

    emit_log(
        event_sink,
        ferron_observability::LogLevel::Debug,
        "ACME order created",
        &format!("ACME order created for domains: {domains}"),
        "ferron-tls-acme",
        vec![(
            "ferron.acme.domains",
            ferron_observability::LogAttributeValue::String(domains.clone()),
        )],
    );
    let mut order = create_order(config, acme_account, account_cache_key, &new_order, &log).await?;

    let mut dns_01_domains = Vec::new();
    let order_result = async {
        complete_authorizations(config, &mut order, &mut dns_01_domains, &log).await?;
        wait_until_order_ready(&mut order, &log).await?;
        let (certificate_chain_pem, private_key_pem) =
            finalize_order(config, &mut order, &log).await?;
        store_and_install_certificate(
            config,
            certificate_cache_key,
            certificate_chain_pem,
            private_key_pem,
            event_sink,
        )
        .await
    }
    .await;

    // Remove published challenges whether or not the order succeeded.
    cleanup_challenge_data(config, &dns_01_domains, event_sink).await;

    order_result
}

/// Places a new order, recreating the ACME account once if the server no
/// longer knows it.
async fn create_order(
    config: &AcmeConfig,
    acme_account: &instant_acme::Account,
    account_cache_key: &str,
    new_order: &NewOrder<'_>,
    log: &OrderLog<'_>,
) -> Result<instant_acme::Order, Box<dyn std::error::Error + Send + Sync>> {
    let domains = log.domains;
    let event_sink = log.event_sink;
    match acme_account.new_order(new_order).await {
        Ok(o) => Ok(o),
        Err(instant_acme::Error::Api(ref problem))
            if problem.r#type.as_deref()
                == Some("urn:ietf:params:acme:error:accountDoesNotExist") =>
        {
            // Concurrent orders on this account all get here: the first one
            // recreates it, and the others use its replacement.
            let _account_guard = ACCOUNT_LOCKS.lock(account_cache_key).await;
            let client_config = build_rustls_client_config(false)?;
            let account_builder = instant_acme::Account::builder_with_http(Box::new(
                HttpsClientForAcme::new(client_config),
            ));
            let new_account = if let Some(credentials) =
                cached_credentials_unless(config, account_cache_key, acme_account.id()).await
            {
                account_builder.from_credentials(credentials).await?
            } else {
                emit_log(
                    event_sink,
                    ferron_observability::LogLevel::Warn,
                    "ACME account recreated",
                    &format!(
                        "ACME account not found on server for {directory}, recreating",
                        directory = config.directory
                    ),
                    "ferron-tls-acme",
                    vec![
                        (
                            "ferron.acme.domains",
                            ferron_observability::LogAttributeValue::String(domains.to_string()),
                        ),
                        (
                            "ferron.acme.directory",
                            ferron_observability::LogAttributeValue::String(
                                config.directory.clone(),
                            ),
                        ),
                    ],
                );
                config.account_cache.remove(account_cache_key).await;
                create_new_account(
                    config,
                    AccountRequest {
                        directory: &config.directory,
                        contact: &config.contact,
                        eab_key: config.eab_key.as_ref(),
                        profile: config.profile.as_deref(),
                    },
                    account_builder,
                    account_cache_key,
                    event_sink,
                )
                .await?
            };
            Ok(new_account.new_order(new_order).await?)
        }
        Err(e) => {
            log.step_failed(
                "ACME order creation failed",
                &format!(
                    "Failed to create ACME order for {domains} from {}: {}",
                    log.provider_name,
                    acme_error_to_string(&e)
                ),
                acme_error_to_string(&e),
            );
            Err(Box::new(e))
        }
    }
}

/// Solves the challenge of every pending authorization in the order.
///
/// Returns the identifiers whose DNS-01 records must be cleaned up afterwards.
async fn complete_authorizations(
    config: &AcmeConfig,
    order: &mut instant_acme::Order,
    dns_01_domains: &mut Vec<String>,
    log: &OrderLog<'_>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let domains = log.domains;
    let provider_name = log.provider_name;
    let event_sink = log.event_sink;
    let mut authorizations = order.authorizations();
    while let Some(auth) = authorizations.next().await {
        let mut auth = auth?;
        match auth.status {
            AuthorizationStatus::Pending => {}
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Invalid
            | AuthorizationStatus::Revoked
            | AuthorizationStatus::Expired
            | AuthorizationStatus::Deactivated => {
                emit_log(
                    event_sink,
                    ferron_observability::LogLevel::Error,
                    "ACME authorization failed",
                    &format!(
                        "ACME authorization failed — status: {:?}, domains: {domains}, provider: {provider_name}",
                        auth.status,
                    ),
                    "ferron-tls-acme",
                    vec![
                        (
                            "ferron.acme.domains",
                            ferron_observability::LogAttributeValue::String(domains.to_string()),
                        ),
                        (
                            "ferron.acme.auth_status",
                            ferron_observability::LogAttributeValue::String(format!(
                                "{:?}",
                                auth.status
                            )),
                        ),
                        (
                            "ferron.acme.provider",
                            ferron_observability::LogAttributeValue::StaticStr(provider_name),
                        ),
                    ],
                );
                return Err(anyhow::anyhow!("Invalid ACME authorization status").into());
            }
        }

        let mut challenge = auth
            .challenge(config.challenge_type.into())
            .ok_or_else(|| unsupported_challenge_type(config, log))?;

        let identifier = authorized_identifier(&challenge, log)?;
        let key_authorization = challenge.key_authorization();

        log.challenge_event(
            config,
            "ACME challenge initiated",
            &format!(
                "ACME {:?} challenge initiated for {domains}",
                config.challenge_type
            ),
        );

        if let Some(dns_domain) = publish_challenge(
            config,
            &challenge,
            identifier,
            &key_authorization,
            event_sink,
        )
        .await?
        {
            dns_01_domains.push(dns_domain);
        }

        if let Err(err) = challenge.set_ready().await {
            log.step_failed(
                "ACME challenge ready failed",
                &format!(
                    "Failed to set ACME challenge ready for {domains}, provider: {provider_name}: {}",
                    acme_error_to_string(&err)
                ),
                acme_error_to_string(&err),
            );
            return Err(Box::new(err));
        }
        log.challenge_event(
            config,
            "ACME challenge solved",
            &format!(
                "ACME {:?} challenge solved for {domains}",
                config.challenge_type
            ),
        );
    }
    Ok(())
}

/// Logs that the server offers no challenge of the configured type and
/// returns the matching error.
fn unsupported_challenge_type(config: &AcmeConfig, log: &OrderLog<'_>) -> anyhow::Error {
    let domains = log.domains;
    let provider_name = log.provider_name;
    emit_log(
        log.event_sink,
        ferron_observability::LogLevel::Error,
        "ACME challenge type unsupported",
        &format!(
            "ACME server doesn't support the requested challenge type {:?} for {domains}, provider: {provider_name}",
            config.challenge_type
        ),
        "ferron-tls-acme",
        vec![
            (
                "ferron.acme.domains",
                ferron_observability::LogAttributeValue::String(domains.to_string()),
            ),
            (
                "ferron.acme.challenge_type",
                ferron_observability::LogAttributeValue::String(format!(
                    "{:?}",
                    config.challenge_type
                )),
            ),
            (
                "ferron.acme.provider",
                ferron_observability::LogAttributeValue::StaticStr(provider_name),
            ),
        ],
    );
    anyhow::anyhow!("The ACME server doesn't support the requested challenge type")
}

/// Returns the DNS name or IP address the challenge is for.
///
/// # Errors
///
/// Returns an error (after logging it) for identifier types other than DNS
/// names and IP addresses.
fn authorized_identifier(
    challenge: &instant_acme::ChallengeHandle<'_>,
    log: &OrderLog<'_>,
) -> Result<String, Box<dyn std::error::Error + Send + Sync>> {
    let domains = log.domains;
    let provider_name = log.provider_name;
    match &challenge.identifier().identifier {
        Identifier::Dns(name) => Ok(name.clone()),
        Identifier::Ip(ip) => Ok(ip.to_string()),
        Identifier::PermanentIdentifier(_) | Identifier::HardwareModule(_) | _ => {
            emit_log(
                log.event_sink,
                ferron_observability::LogLevel::Error,
                "ACME identifier type unsupported",
                &format!(
                    "Unsupported ACME identifier type for {domains}, provider: {provider_name}: {:?}",
                    challenge.identifier().identifier
                ),
                "ferron-tls-acme",
                vec![
                    (
                        "ferron.acme.domains",
                        ferron_observability::LogAttributeValue::String(domains.to_string()),
                    ),
                    (
                        "ferron.acme.identifier_type",
                        ferron_observability::LogAttributeValue::String(format!(
                            "{:?}",
                            challenge.identifier().identifier
                        )),
                    ),
                    (
                        "ferron.acme.provider",
                        ferron_observability::LogAttributeValue::StaticStr(provider_name),
                    ),
                ],
            );
            Err(anyhow::anyhow!("Unsupported ACME identifier type").into())
        }
    }
}

/// Publishes the challenge response so this node (and peers sharing the cache)
/// can answer the CA's validation.
///
/// Returns the identifier when a DNS-01 record was created, so it can be
/// removed after the order.
async fn publish_challenge(
    config: &AcmeConfig,
    challenge: &instant_acme::ChallengeHandle<'_>,
    identifier: String,
    key_authorization: &instant_acme::KeyAuthorization,
    event_sink: &Arc<ferron_observability::CompositeEventSink>,
) -> Result<Option<String>, Box<dyn std::error::Error + Send + Sync>> {
    match config.challenge_type {
        ConfiguredChallenge::TlsAlpn01 => {
            let ChallengeCert {
                certified_key,
                certificate_chain_pem,
                private_key_pem,
            } = generate_challenge_cert(&identifier, key_authorization)?;
            *config.tls_alpn_01_data_lock.write().await = Some(TlsAlpn01Challenge {
                certified_key,
                identifier: identifier.clone(),
            });
            // Share with peers so any node can answer the CA validation.
            if let Some(dir) = crate::challenge_sync::shared_cache_dir(config) {
                crate::challenge_sync::publish_tlsalpn01_challenge(
                    &dir,
                    &identifier,
                    &certificate_chain_pem,
                    &private_key_pem,
                )
                .await;
            }
            Ok(None)
        }
        ConfiguredChallenge::Http01 => {
            *config.http_01_data_lock.write().await = Some(Http01Challenge {
                token: challenge.token.clone(),
                key_authorization: key_authorization.as_str().to_string(),
            });
            // Share with peers so any node can answer the CA validation.
            if let Some(dir) = crate::challenge_sync::shared_cache_dir(config) {
                crate::challenge_sync::publish_http01_challenge(
                    &dir,
                    &challenge.token,
                    key_authorization.as_str(),
                )
                .await;
            }
            Ok(None)
        }
        ConfiguredChallenge::Dns01 => {
            let Some(ref dns_client) = config.dns_client else {
                return Err(
                    anyhow::anyhow!("No DNS client configured for DNS-01 challenge").into(),
                );
            };
            let challenge_domain = format!("_acme-challenge.{identifier}");
            // Clear any stale record first; failing because none exists is expected.
            let _stale_record_removed = dns_client
                .delete_record(&challenge_domain, ferron_dns::DnsRecordType::TXT)
                .await;

            let dns_value = key_authorization.dns_value();
            let ttl = dns_client.minimum_ttl().max(60);
            let challenge_domain_log = challenge_domain.clone();
            dns_client
                .update_record(&ferron_dns::DnsRecord {
                    name: challenge_domain,
                    record_type: ferron_dns::DnsRecordType::TXT,
                    value: dns_value.clone(),
                    ttl,
                })
                .await?;

            emit_log(
                event_sink,
                ferron_observability::LogLevel::Debug,
                "ACME DNS-01 record created",
                &format!("DNS-01 record created for {challenge_domain_log}, TTL {ttl}"),
                "ferron-tls-acme",
                vec![
                    (
                        "ferron.acme.dns_challenge_domain",
                        ferron_observability::LogAttributeValue::String(
                            challenge_domain_log.clone(),
                        ),
                    ),
                    (
                        "ferron.acme.dns_ttl",
                        ferron_observability::LogAttributeValue::I64(i64::from(ttl)),
                    ),
                ],
            );

            wait_for_dns_propagation(&challenge_domain_log, &dns_value, event_sink).await;
            Ok(Some(identifier))
        }
    }
}

/// Waits until the order is ready for finalization.
///
/// # Errors
///
/// Returns an error (after logging it) when polling fails or the order ends in
/// any status other than `ready`.
async fn wait_until_order_ready(
    order: &mut instant_acme::Order,
    log: &OrderLog<'_>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let domains = log.domains;
    let provider_name = log.provider_name;
    let event_sink = log.event_sink;
    let order_status = match order.poll_ready(&RetryPolicy::default()).await {
        Ok(status) => status,
        Err(e) => {
            log.step_failed(
                "ACME order finalization failed",
                &format!(
                    "Failed to finalize ACME order for {domains}, provider: {provider_name}: {}",
                    acme_error_to_string(&e)
                ),
                acme_error_to_string(&e),
            );
            return Err(Box::new(e));
        }
    };
    match order_status {
        OrderStatus::Ready => Ok(()),
        OrderStatus::Invalid => {
            emit_log(
                event_sink,
                ferron_observability::LogLevel::Error,
                "ACME order invalid",
                &format!(
                    "ACME order failed — status: invalid, domains: {domains}, reason: {}",
                    order.refresh().await.map_or_else(
                        |e| e.to_string(),
                        |s| s.error.as_ref().map_or_else(
                            || "unknown (failed ACME challenge verification?)".to_string(),
                            |s| acme_error_to_string(&instant_acme::Error::Api(s.to_owned()))
                        )
                    )
                ),
                "ferron-tls-acme",
                vec![(
                    "ferron.acme.domains",
                    ferron_observability::LogAttributeValue::String(domains.to_string()),
                )],
            );
            Err(anyhow::anyhow!("ACME order is invalid").into())
        }
        OrderStatus::Pending | OrderStatus::Processing | OrderStatus::Valid => {
            emit_log(
                event_sink,
                ferron_observability::LogLevel::Error,
                "ACME order not ready",
                &format!("ACME order failed — status: {order_status:?}, domains: {domains}"),
                "ferron-tls-acme",
                vec![
                    (
                        "ferron.acme.domains",
                        ferron_observability::LogAttributeValue::String(domains.to_string()),
                    ),
                    (
                        "ferron.acme.order_status",
                        ferron_observability::LogAttributeValue::String(format!(
                            "{order_status:?}"
                        )),
                    ),
                ],
            );
            Err(anyhow::anyhow!("ACME order is not ready").into())
        }
    }
}

/// Sends the CSR and downloads the issued certificate.
///
/// Returns the PEM certificate chain and the PEM private key.
async fn finalize_order(
    config: &AcmeConfig,
    order: &mut instant_acme::Order,
    log: &OrderLog<'_>,
) -> Result<(String, String), Box<dyn std::error::Error + Send + Sync>> {
    let domains = log.domains;
    let provider_name = log.provider_name;
    let (private_key, csr) = match generate_csr(order.identifiers(), config.cert_key).await {
        Ok(csr) => csr,
        Err(e) => {
            log.step_failed(
                "ACME CSR generatation failed",
                &format!(
                    "Failed to generate a CSR for ACME order for {domains}, provider: {provider_name}: {e}",
                ),
                e.to_string(),
            );
            return Err(e);
        }
    };
    let private_key_pem = private_key.serialize_pem();

    if let Err(e) = order.finalize_csr(csr.der()).await {
        log.step_failed(
            "ACME finalize failed",
            &format!(
                "Failed to finalize ACME order for {domains}, provider: {provider_name}: {}",
                acme_error_to_string(&e)
            ),
            acme_error_to_string(&e),
        );
        return Err(Box::new(e));
    }
    match order.poll_certificate(&RetryPolicy::default()).await {
        Ok(certificate_chain_pem) => Ok((certificate_chain_pem, private_key_pem)),
        Err(e) => {
            log.step_failed(
                "ACME certificate obtain failed",
                &format!(
                    "Failed to obtain ACME certificate for {domains}, provider: {provider_name}: {}",
                    acme_error_to_string(&e)
                ),
                acme_error_to_string(&e),
            );
            Err(Box::new(e))
        }
    }
}

/// Caches the issued certificate (best-effort) and installs it.
async fn store_and_install_certificate(
    config: &AcmeConfig,
    certificate_cache_key: &str,
    certificate_chain_pem: String,
    private_key_pem: String,
    event_sink: &Arc<ferron_observability::CompositeEventSink>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let certs = CertificateDer::pem_slice_iter(certificate_chain_pem.as_bytes())
        .collect::<Result<Vec<_>, _>>()?;
    let private_key = PrivateKeyDer::from_pem_slice(private_key_pem.as_bytes())?;

    let cache_data = CertificateCacheData {
        certificate_chain_pem,
        private_key_pem,
    };

    if let Err(err) = config
        .certificate_cache
        .set(certificate_cache_key, serde_json::to_vec(&cache_data)?)
        .await
    {
        emit_log(
            event_sink,
            ferron_observability::LogLevel::Warn,
            "ACME certificate cache save failed",
            &format!("Failed to save ACME certificate cache: {err}"),
            "ferron-tls-acme",
            vec![(
                "error.message",
                ferron_observability::LogAttributeValue::String(err.to_string()),
            )],
        );
    }

    install_certified_key(config, certs, private_key, &cache_data, event_sink).await
}

/// Takes the locks for the names in `domains`, compared the way DNS compares
/// them and taken in a fixed order, so orders sharing names can't deadlock.
async fn lock_names(domains: &[String]) -> Vec<KeyedLockGuard<'static>> {
    let names: std::collections::BTreeSet<String> = domains
        .iter()
        .map(|domain| {
            domain
                .strip_prefix("*.")
                .unwrap_or(domain)
                .trim_end_matches('.')
                .to_ascii_lowercase()
        })
        .collect();
    let mut guards = Vec::with_capacity(names.len());
    for name in names {
        guards.push(NAME_LOCKS.lock(&name).await);
    }
    guards
}

#[cfg(test)]
mod tests {
    use super::*;

    use ferron_observability::{
        Event, EventSink, MetricAttributeValue, MetricEvent, MetricType, MetricValue,
    };

    /// Keeps every metric event it receives.
    #[derive(Default)]
    struct MetricRecorder(parking_lot::Mutex<Vec<MetricEvent>>);

    impl EventSink for MetricRecorder {
        fn emit(&self, event: Event) {
            match event {
                Event::Metric(metric) => self.0.lock().push(metric),
                Event::Access(_) | Event::Log(_) | Event::Trace(_) => {}
            }
        }
    }

    // Requirement: a lock lifecycle event is one counter increment named by
    // the caller, in `{lock}` units, attributed to the domains and lock key.
    #[test]
    fn test_emit_lock_metric_records_one_lock_counter() {
        let recorder = Arc::new(MetricRecorder::default());
        let sink = Arc::new(ferron_observability::CompositeEventSink::new(vec![
            recorder.clone(),
        ]));
        emit_lock_metric(
            &sink,
            "ferron.acme.lock_breaks_total",
            "Stale ACME provisioning locks broken",
            "example.com",
            "lock_certificate_test",
        );

        let metrics = std::mem::take(&mut *recorder.0.lock());
        assert_eq!(metrics.len(), 1);
        let metric = &metrics[0];
        assert_eq!(metric.name, "ferron.acme.lock_breaks_total");
        assert_eq!(metric.ty, MetricType::Counter);
        assert_eq!(metric.value, MetricValue::U64(1));
        assert_eq!(metric.unit, Some("{lock}"));
        assert_eq!(
            metric.description,
            Some("Stale ACME provisioning locks broken")
        );
        assert_eq!(
            metric.attributes,
            vec![
                (
                    "ferron.acme.domains",
                    MetricAttributeValue::String("example.com".to_string())
                ),
                (
                    "ferron.acme.lock_key",
                    MetricAttributeValue::String("lock_certificate_test".to_string())
                ),
            ]
        );
    }
}
