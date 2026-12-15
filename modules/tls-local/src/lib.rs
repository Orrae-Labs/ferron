#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use async_trait::async_trait;
use ferron_core::config_validator_scoped_key;
use ferron_core::loader::ModuleLoader;
use ferron_core::providers::Provider;
use ferron_core::registry::RegistryBuilder;
use ferron_observability::{CompositeEventSink, build_composite_sink};
use ferron_tls::builder::build_server_config_builder;
use ferron_tls::config::TlsServerConfig;
use ferron_tls::{TlsContext, TlsResolver};
use rustls::ServerConfig;
use rustls::server::ResolvesServerCert;
use rustls::sign::CertifiedKey;

pub mod cache;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches `provision` and the tests; `pub` would trip `unreachable_pub`"
)]
mod mldsa;
pub mod provision;
#[cfg(test)]
mod tests;
mod validator;

use crate::cache::LocalTlsCache;
use crate::provision::provision_local_cert;

/// Global event sink for the `tls-local` module, populated from
/// [`LocalTlsModuleLoader::register_modules`] and read by
/// [`TlsLocalProvider::execute`].
static EVENT_SINK: OnceLock<Arc<CompositeEventSink>> = OnceLock::new();

/// Set the event sink for the `tls-local` module. Call during module
/// initialization. Multiple calls are ignored; only the first one wins.
pub fn set_event_sink(event_sink: Arc<CompositeEventSink>) {
    // Only the first sink is kept; a later call changes nothing.
    let _first_sink_kept = EVENT_SINK.set(event_sink);
}

fn event_sink() -> Option<Arc<CompositeEventSink>> {
    EVENT_SINK.get().cloned()
}

#[derive(Debug)]
struct LocalSingleCertResolver(Arc<CertifiedKey>);

impl ResolvesServerCert for LocalSingleCertResolver {
    fn resolve(&self, _client_hello: rustls::server::ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.clone())
    }
}

pub struct TlsLocalResolver {
    config: Arc<ServerConfig>,
}

#[async_trait]
impl TlsResolver for TlsLocalResolver {
    #[inline]
    fn get_tls_config(&self) -> Arc<ServerConfig> {
        self.config.clone()
    }
}

pub struct TlsLocalProvider {
    cache: Arc<LocalTlsCache>,
}

impl TlsLocalProvider {
    #[must_use]
    pub fn new(cache_path: PathBuf) -> Self {
        Self {
            cache: Arc::new(LocalTlsCache::new(cache_path)),
        }
    }
}

impl Provider<TlsContext> for TlsLocalProvider {
    fn name(&self) -> &'static str {
        "local"
    }

    fn execute(&self, ctx: &mut TlsContext) -> Result<(), Box<dyn std::error::Error>> {
        // Parse TLS configuration from the config block
        // We reuse the standard TlsServerConfig for crypto/mTLS settings
        let tls_config = TlsServerConfig::from_config(&ctx.config);

        // Provision the local certificate (CA + leaf)
        let certified_key = provision_local_cert(&self.cache, &ctx.domain, event_sink().as_ref())?;

        let config_builder =
            build_server_config_builder(&tls_config.crypto, &tls_config.client_auth)?;

        let ticketer = ferron_tls::builder::build_ticketer(&ctx.config);

        // Install the certificate via a custom resolver since we have a CertifiedKey
        let mut config_with_tickets =
            config_builder.with_cert_resolver(Arc::new(LocalSingleCertResolver(certified_key)));

        // Attach the ticketer
        if let Some(ticketer) = ticketer {
            config_with_tickets.ticketer = ticketer;
        }

        if let Some(alpn_protocols) = ctx.alpn.as_ref() {
            config_with_tickets
                .alpn_protocols
                .clone_from(alpn_protocols);
        }

        // Wrap cert_resolver with OCSP stapler if enabled
        if tls_config.ocsp.enabled {
            let ocsp_handle = ferron_ocsp::get_service_handle();
            let inner_resolver = config_with_tickets.cert_resolver.clone();
            config_with_tickets.cert_resolver =
                Arc::new(ferron_ocsp::OcspStapler::new(inner_resolver, &ocsp_handle));
        }

        ctx.resolver = Some(Arc::new(TlsLocalResolver {
            config: Arc::new(config_with_tickets),
        }));

        Ok(())
    }
}

pub struct LocalTlsModuleLoader;

impl ModuleLoader for LocalTlsModuleLoader {
    fn register_providers(&mut self, mut registry: RegistryBuilder) -> RegistryBuilder {
        // Default cache path
        let cache_path = dirs::data_local_dir()
            .and_then(|mut p| {
                let metadata = std::fs::metadata(&p);
                if let Ok(metadata) = metadata {
                    if !metadata.is_dir() || metadata.permissions().readonly() {
                        return None;
                    }

                    p.push("ferron-local-tls");
                    Some(p)
                } else {
                    None
                }
            })
            .or_else(|| {
                // Create a temporary directory to avoid polluting the current working directory
                tempfile::tempdir().ok().map(|d| d.path().to_path_buf())
            })
            .unwrap_or_else(|| PathBuf::from(".ferron-local-tls"));

        registry = registry.with_provider::<TlsContext, _>(move || {
            Arc::new(TlsLocalProvider::new(cache_path.clone()))
        });
        registry
    }

    fn register_scoped_configuration_validators(
        &mut self,
        registry: &mut std::collections::HashMap<
            ferron_core::config::validator::ConfigurationValidatorScopedKey,
            Box<dyn ferron_core::config::validator::ConfigurationValidator>,
        >,
    ) {
        registry.insert(
            config_validator_scoped_key!("tls", "local"),
            Box::new(validator::TlsLocalConfigurationValidator),
        );
    }

    fn register_modules(
        &mut self,
        registry: Arc<ferron_core::registry::Registry>,
        _modules: &mut Vec<Arc<dyn ferron_core::Module>>,
        config: Arc<ferron_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let event_sink = build_composite_sink(&registry, &config.global_config, None)?;
        set_event_sink(event_sink);
        Ok(())
    }
}
