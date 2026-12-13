//! Admin API module loader implementation.

use std::sync::{Arc, LazyLock};

use ferron_core::admin::ADMIN_METRICS;
use ferron_core::loader::ModuleLoader;

use crate::config::AdminConfig;
use crate::server::AdminApiModule;
use crate::validator::AdminConfigurationValidator;

/// The per-endpoint on/off directives inside `admin { ... }`, as
/// `(name, usage, description)`.
const ENDPOINT_TOGGLE_DIRECTIVES: [(&str, &str, &str); 6] = [
    (
        "health",
        "health [bool]",
        "This directive enables the /health endpoint for the admin API.",
    ),
    (
        "status",
        "status [bool]",
        "This directive enables the /status endpoint for the admin API.",
    ),
    (
        "config",
        "config [bool]",
        "This directive enables the /config endpoint for the admin API.",
    ),
    (
        "reload",
        "reload [bool]",
        "This directive enables the POST /reload endpoint to trigger configuration reloads.",
    ),
    (
        "reload_get",
        "reload_get [bool]",
        "This directive enables the GET /reload endpoint to retrieve reload status.",
    ),
    (
        "runtime",
        "runtime [bool]",
        "This directive enables the /runtime endpoint for runtime variable inspection.",
    ),
];

/// Module loader for the admin API.
///
/// Reads the `admin {}` block from global configuration and creates
/// or reloads the `AdminApiModule`.
#[derive(Default)]
pub struct AdminApiModuleLoader {
    /// Cached admin module for hot-reload support.
    /// Only one admin module can exist (single listen port).
    cache: Option<Arc<AdminApiModule>>,
}

impl ModuleLoader for AdminApiModuleLoader {
    fn register_global_configuration_validators(
        &mut self,
        registry: &mut Vec<Box<dyn ferron_core::config::validator::ConfigurationValidator>>,
    ) {
        registry.push(Box::new(AdminConfigurationValidator));
    }

    fn register_directives(&mut self, registry: &mut ferron_core::directives::DirectiveRegistry) {
        use ferron_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "admin",
                    usage: "admin [bool] | admin { ... }",
                    description: "This directive enables or configures the admin API listener with endpoint-specific settings.",
                    applicable_protocols: None,
                    global_only: true,
                    subblock_link: Some(DirectiveSubblock::custom("admin")),
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "listen",
                    usage: "listen <address>",
                    description: "This directive specifies the listen address for the admin API.",
                    applicable_protocols: None,
                    global_only: true,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("admin"),
            )
            .register(
                Directive {
                    name: "auth_token",
                    usage: "auth_token <token>",
                    description: "This directive sets the authentication token for the admin API endpoints.",
                    applicable_protocols: None,
                    global_only: true,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("admin"),
            );

        for (name, usage, description) in ENDPOINT_TOGGLE_DIRECTIVES {
            registry.register(
                Directive {
                    name,
                    usage,
                    description,
                    applicable_protocols: None,
                    global_only: true,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("admin"),
            );
        }
    }

    fn register_modules(
        &mut self,
        registry: Arc<ferron_core::registry::Registry>,
        modules: &mut Vec<Arc<dyn ferron_core::Module>>,
        config: Arc<ferron_core::config::ServerConfiguration>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        LazyLock::force(&ADMIN_METRICS);

        let admin_config = AdminConfig::from_global(&config.global_config);

        match (self.cache.take(), admin_config) {
            // Admin was configured before and still configured now, reload
            (Some(cached), Some(new_config)) => {
                cached.reload(&registry, new_config, config)?;
                modules.push(cached.clone());
                self.cache = Some(cached);
            }
            // Admin was configured before but now removed, drop (don't re-add)
            (Some(_cached), None) => {
                self.cache = None;
            }
            // Admin is newly configured, create new module
            (None, Some(new_config)) => {
                let module = Arc::new(AdminApiModule::new(&registry, new_config, config)?);
                modules.push(module.clone());
                self.cache = Some(module);
            }
            // Admin was never configured and still isn't, nothing to do
            (None, None) => {}
        }

        Ok(())
    }
}
