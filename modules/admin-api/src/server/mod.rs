//! Admin API server module.
//!
//! Spawns a standalone axum HTTP server on a secondary Tokio runtime
//! for administrative endpoints.

mod mutex;
mod router;

use std::sync::Arc;
use std::time::Duration;

use arc_swap::ArcSwap;
use ferron_core::Module;
use ferron_core::config::ServerConfiguration;
use ferron_core::registry::Registry;
use ferron_core::runtime::Runtime;
use ferron_observability::CompositeEventSink;
use hyper::service::service_fn;
use tokio_util::sync::CancellationToken;

use crate::config::AdminConfig;
use crate::handlers::AdminState;
use crate::server::router::request_fn;

/// First wait after a failed `accept`; doubles on each further failure.
const ACCEPT_BACKOFF_MIN: Duration = Duration::from_millis(10);
/// Longest wait between `accept` attempts while they keep failing.
const ACCEPT_BACKOFF_MAX: Duration = Duration::from_secs(1);

/// Admin API module implementing the `Module` trait.
///
/// Runs a separate axum HTTP server on a configurable port
/// using a secondary Tokio runtime (control plane isolation).
pub struct AdminApiModule {
    generation: ArcSwap<ListenerGeneration>,
}

/// One configuration generation of the admin listener, published as a whole
/// so `start` never mixes values from two reloads.
struct ListenerGeneration {
    admin_config: Arc<AdminConfig>,
    /// Served by the `/config` endpoint.
    full_config: Arc<ServerConfiguration>,
    events: Arc<CompositeEventSink>,
    /// Cancelled when `reload` replaces this generation, which shuts down the
    /// listener started from it.
    reload_token: CancellationToken,
}

impl AdminApiModule {
    /// Create a new admin API module.
    ///
    /// # Errors
    ///
    /// Returns an error when the observability sink for the admin API cannot be
    /// built from the global configuration.
    pub fn new(
        registry: &Arc<Registry>,
        admin_config: AdminConfig,
        full_config: Arc<ServerConfiguration>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let events =
            ferron_observability::build_composite_sink(registry, &full_config.global_config, None)?;

        Ok(Self {
            generation: ArcSwap::from_pointee(ListenerGeneration {
                admin_config: Arc::new(admin_config),
                full_config,
                events,
                reload_token: CancellationToken::new(),
            }),
        })
    }

    /// Reload the module with new admin configuration.
    ///
    /// Called during configuration reload (SIGHUP) when the `admin {}` block changes.
    /// Atomically replaces the config and cancels the old reload token to gracefully
    /// shut down the existing listener.
    ///
    /// # Errors
    ///
    /// Returns an error when the observability sink cannot be rebuilt from the
    /// new global configuration. The old listener has already been told to shut
    /// down at that point, and the stored configuration is left unchanged.
    pub fn reload(
        &self,
        registry: &Arc<Registry>,
        admin_config: AdminConfig,
        full_config: Arc<ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // Cancel the old reload token to trigger graceful shutdown
        self.generation.load().reload_token.cancel();

        // Rebuild the observability sink with the new config
        let events =
            ferron_observability::build_composite_sink(registry, &full_config.global_config, None)?;

        self.generation.store(Arc::new(ListenerGeneration {
            admin_config: Arc::new(admin_config),
            full_config,
            events,
            reload_token: CancellationToken::new(),
        }));

        Ok(())
    }
}

impl Module for AdminApiModule {
    fn name(&self) -> &'static str {
        "admin-api"
    }

    fn start(&self, runtime: &mut Runtime) -> Result<(), Box<dyn std::error::Error>> {
        let generation = self.generation.load_full();
        let config = Arc::clone(&generation.admin_config);
        let full_config = Arc::clone(&generation.full_config);
        let events = Arc::clone(&generation.events);
        let reload_token = generation.reload_token.clone();

        // Spawn on secondary runtime (control plane isolation)
        runtime.spawn_secondary_task(async move {
            let listener_mutex = mutex::ListenerMutexGuard::acquire().await;
            let state = AdminState {
                full_config,
                events,
            };

            match tokio::net::TcpListener::bind(config.listen).await {
                Ok(listener) => {
                    ferron_core::log_info!("Admin API listening on {}", config.listen);
                    let reload_tokenc = reload_token.clone();
                    let mut server = Box::pin(async move {
                        let mut accept_backoff = ACCEPT_BACKOFF_MIN;
                        loop {
                            let accepted = tokio::select! {
                                // Leaving the loop ends this future, which drops the
                                // listener before the listener mutex is released.
                                () = reload_tokenc.cancelled() => break,
                                r = listener.accept() => r,
                            };
                            let sock = match accepted {
                                Ok((sock, _)) => {
                                    accept_backoff = ACCEPT_BACKOFF_MIN;
                                    sock
                                }
                                Err(err) => {
                                    ferron_core::log_warn!(
                                        "Admin API failed to accept a connection: {err}"
                                    );
                                    // Errors such as EMFILE repeat until descriptors are
                                    // freed, so wait instead of spinning on them.
                                    tokio::select! {
                                        () = reload_tokenc.cancelled() => break,
                                        () = tokio::time::sleep(accept_backoff) => {}
                                    }
                                    accept_backoff =
                                        accept_backoff.saturating_mul(2).min(ACCEPT_BACKOFF_MAX);
                                    continue;
                                }
                            };

                            // Nagle only adds latency here; the connection works either way.
                            let _nodelay_is_best_effort = sock.set_nodelay(true);

                            let state = state.clone();
                            let config = config.clone();
                            let reload_token = reload_tokenc.clone();

                            tokio::spawn(async move {
                                let mut conn_fut = hyper::server::conn::http1::Builder::new()
                                    .timer(hyper_util::rt::TokioTimer::default())
                                    .serve_connection(
                                        hyper_util::rt::TokioIo::new(sock),
                                        service_fn(|request| {
                                            request_fn(request, state.clone(), config.clone())
                                        }),
                                    );
                                let mut conn_fut_pin = std::pin::Pin::new(&mut conn_fut);
                                tokio::select! {
                                    () = reload_token.cancelled() => {
                                        conn_fut_pin.graceful_shutdown();
                                        // The listener is reloading; a connection error at
                                        // this point has no one left to report to.
                                        let _connection_result_after_shutdown = conn_fut.await;
                                    }
                                    _ = &mut conn_fut_pin => {}
                                }
                            });
                        }
                    });
                    tokio::select! {
                        () = reload_token.cancelled() => {
                            ferron_core::log_info!("Admin API shutting down (reload)");
                            server.await;
                        }
                        () = &mut server => {}
                    }
                }
                Err(e) => {
                    ferron_core::log_error!(
                        "Failed to bind admin API listener on {}: {}",
                        config.listen,
                        e
                    );
                }
            }

            drop(listener_mutex);
        });

        Ok(())
    }
}

impl Drop for AdminApiModule {
    fn drop(&mut self) {
        self.generation.load().reload_token.cancel();
    }
}
