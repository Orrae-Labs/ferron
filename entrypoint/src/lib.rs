//! The entry point for the Ferron web server.
//!
//! Custom Ferron binaries use that to start the web server.
//! The default Ferron binary calls it like this:
//!
//! ```rust,ignore
//! fn main() {
//!     ferron_entrypoint::init();
//!     ferron_entrypoint::main(ferron_entrypoint::default_profile());
//! }
//! ```

mod cli;
#[cfg(unix)]
mod daemon;
mod panic;
#[cfg(windows)]
mod service;

use std::collections::{HashMap, HashSet};
use std::sync::Arc;

use clap::Parser;
use ferron_core::config::ServerConfigurationSpan;
use ferron_core::config::adapter::ConfigurationAdapter;
use ferron_core::config::layer::LayeredConfiguration;
use ferron_core::config::validator::{
    ConfigurationValidatorContext, ConfigurationValidatorDiagnostic,
    ConfigurationValidatorDiagnosticKind,
};
use ferron_core::loader::ModuleLoader;
use ferron_core::logging::LogLevel;
use ferron_core::registry::{Registry, RegistryBuilder};
use ferron_core::runtime::{Runtime, RuntimeSettings};
use ferron_core::shutdown::{RELOAD_STATE, RELOAD_TOKEN, ReloadState, SHUTDOWN_TOKEN};
use ferron_core::{log_debug, log_info, log_warn};
use serde::Serialize;
use tokio_util::sync::CancellationToken;

#[cfg(windows)]
use mimalloc::MiMalloc;
#[cfg(unix)]
use tikv_jemallocator::Jemalloc;

#[cfg(windows)]
use crate::cli::WinServiceCommands;
use crate::cli::{Cli, Commands, ConfigSource, parse_config_params};
use crate::panic::install_panic_hook;

/// A configuration validator registered by a module loader.
type ConfigValidator = Box<dyn ferron_core::config::validator::ConfigurationValidator>;

/// Validators registered per protocol name.
type PerProtocolValidators = HashMap<&'static str, Vec<ConfigValidator>>;

/// Validators registered per scope, shared with each validator context.
type ScopedValidators =
    Arc<HashMap<ferron_core::config::validator::ConfigurationValidatorScopedKey, ConfigValidator>>;

/// What [`load_modules_config`] produces for one configuration load.
type LoadedConfiguration = (
    Arc<ferron_core::config::ServerConfiguration>,
    Box<dyn ferron_core::config::adapter::ConfigurationWatcher>,
    Vec<Arc<dyn ferron_core::Module>>,
    ferron_core::config::adapter::ConfigurationMetadata,
);

#[expect(
    clippy::arc_with_non_send_sync,
    reason = "`ConfigurationValidatorContext::scoped_validators` is an `Arc` in ferron-core; the map is only used on this thread"
)]
fn share_scoped_validators(
    validators: HashMap<
        ferron_core::config::validator::ConfigurationValidatorScopedKey,
        ConfigValidator,
    >,
) -> ScopedValidators {
    Arc::new(validators)
}

#[cfg(windows)]
#[global_allocator]
static GLOBAL: MiMalloc = MiMalloc;
#[cfg(unix)]
#[global_allocator]
static GLOBAL: Jemalloc = Jemalloc;

shadow_rs::shadow!(build);

/// Returns a vector of default module loaders to be used by the application.
/// This includes loaders for core functionality, HTTP server features, configuration adapters,
/// TLS, observability, and DNS.
#[cfg(feature = "profile-default")]
#[must_use]
pub fn default_profile() -> Vec<Box<dyn ModuleLoader>> {
    vec![
        Box::new(ferron_core::builtin::BuiltinModuleLoader),
        Box::new(ferron_http_server::BasicHttpModuleLoader::default()),
        Box::new(ferron_http_ratelimit::HttpRateLimitModuleLoader),
        Box::new(ferron_http_abuseban::HttpAbuseProtectionModuleLoader),
        Box::new(ferron_http_response::HttpResponseModuleLoader),
        Box::new(ferron_http_rewrite::HttpRewriteModuleLoader),
        Box::new(ferron_http_map::HttpMapModuleLoader),
        Box::new(ferron_http_variables::HttpVariablesModuleLoader),
        Box::new(ferron_http_canary::HttpCanaryModuleLoader::default()),
        Box::new(ferron_http_cache::HttpCacheModuleLoader::default()),
        Box::new(ferron_http_buffer::HttpBufferModuleLoader),
        Box::new(ferron_http_compression::HttpCompressionModuleLoader::default()),
        Box::new(ferron_http_replace::HttpReplaceModuleLoader),
        Box::new(ferron_http_fauth::ForwardedAuthenticationModuleLoader::default()),
        Box::new(ferron_http_cgi::CgiModuleLoader),
        Box::new(ferron_http_scgi::ScgiModuleLoader),
        Box::new(ferron_http_fcgi::FcgiModuleLoader::default()),
        Box::new(ferron_http_static::StaticFileModuleLoader),
        Box::new(ferron_http_jsonerror::HttpJsonErrorModuleLoader),
        Box::new(ferron_http_headers::HttpHeadersModuleLoader),
        Box::new(ferron_http_proxy::ReverseProxyModuleLoader::default()),
        Box::new(ferron_http_fproxy::ForwardProxyModuleLoader),
        Box::new(ferron_http_basicauth::HttpBasicAuthModuleLoader),
        Box::new(ferron_http_traceid::HttpTraceIdModuleLoader),
        Box::new(ferron_admin_api::AdminApiModuleLoader::default()),
        Box::new(ferron_config_json::JsonConfigurationAdapterModuleLoader),
        Box::new(ferron_config_ferronconf::FerronConfConfigurationAdapterModuleLoader),
        Box::new(ferron_ocsp_stapler::OcspStaplerModuleLoader),
        Box::new(ferron_tls_manual::TlsManualModuleLoader),
        Box::new(ferron_tls_acme::TlsAcmeModuleLoader),
        Box::new(ferron_tls_local::LocalTlsModuleLoader),
        Box::new(ferron_tls_http::TlsHttpModuleLoader::default()),
        Box::new(ferron_observability_consolelog::ConsoleObservabilityModuleLoader::default()),
        Box::new(ferron_observability_logfile::LogFileObservabilityModuleLoader::default()),
        Box::new(ferron_observability_otlp::OtlpObservabilityModuleLoader::default()),
        Box::new(ferron_observability_prometheus::PrometheusObservabilityModuleLoader::default()),
        Box::new(ferron_observability_statsd::StatsdObservabilityModuleLoader::default()),
        Box::new(ferron_logformat_json::JsonFormatObservabilityModuleLoader),
        Box::new(ferron_logformat_text::TextFormatObservabilityModuleLoader),
        Box::new(ferron_metrics_process::ProcessMetricsModuleLoader::default()),
        Box::new(ferron_metrics_admin::AdminMetricsModuleLoader::default()),
        Box::new(ferron_metrics_reload::ReloadMetricsModuleLoader::default()),
        Box::new(ferron_dns_stalwartlite::StalwartDnsModuleLoader),
        Box::new(ferron_dns_command::CommandDnsModuleLoader),
    ]
}

/// Installs the crash-reporting panic hook. Debug builds keep the default hook.
pub fn init() {
    install_panic_hook();
}

/// Runs the command given on the command line and exits the process: with
/// status 0 when the command succeeds, and with status 1 after reporting the
/// error when it fails.
///
/// Argument parsing exits on its own first: with status 2
/// after a usage error, and with status 0 after `--help` or `--version`.
pub fn main(loaders: Vec<Box<dyn ModuleLoader>>) -> ! {
    match main_inner(loaders) {
        Ok(()) => std::process::exit(0),
        Err(EntrypointError::ValidationReported) => std::process::exit(1),
        Err(
            error @ (EntrypointError::AdapterNotDetermined
            | EntrypointError::AdapterNotFound
            | EntrypointError::Failed(_)),
        ) => {
            report_failure(&error);
            std::process::exit(1)
        }
        #[cfg(unix)]
        Err(error @ EntrypointError::DaemonAlreadyRunning { .. }) => {
            report_failure(&error);
            std::process::exit(1)
        }
        #[cfg(windows)]
        Err(error @ EntrypointError::ServiceAlreadyStarting) => {
            report_failure(&error);
            std::process::exit(1)
        }
    }
}

fn report_failure(error: &EntrypointError) {
    if !ferron_core::logging::is_init() {
        // On failure the `eprintln!` fallback below reports the error.
        let _stdio_logger_failed = ferron_core::logging::init_stdio_logger(LogLevel::Error);
    }
    if ferron_core::logging::is_init() {
        ferron_core::log_error!("{}", error);
    } else {
        eprintln!("Error: {error}");
    }
}

/// Why a command failed.
#[derive(Debug)]
enum EntrypointError {
    /// The validation result, printed as JSON on stdout, already describes
    /// the failure.
    ValidationReported,
    /// `--pid-file` names a file that holds the PID of a running process.
    #[cfg(unix)]
    DaemonAlreadyRunning { pid_file: String },
    /// No `--config-adapter` was given and no adapter claims the
    /// configuration file's extension.
    AdapterNotDetermined,
    /// The adapter named by `--config-adapter` is not registered.
    AdapterNotFound,
    /// `run_service` was called again while an earlier launch is pending.
    #[cfg(windows)]
    ServiceAlreadyStarting,
    /// Any other failure; its message is the wrapped error's message.
    Failed(Box<dyn std::error::Error>),
}

impl std::fmt::Display for EntrypointError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::ValidationReported => f.write_str("configuration validation failed"),
            #[cfg(unix)]
            Self::DaemonAlreadyRunning { pid_file } => {
                write!(f, "Daemon is already running (PID file exists: {pid_file})")
            }
            Self::AdapterNotDetermined => f.write_str(
                "Configuration adapter not specified and could not be determined from file extension",
            ),
            Self::AdapterNotFound => f.write_str("Configuration adapter not found"),
            #[cfg(windows)]
            Self::ServiceAlreadyStarting => f.write_str("Windows service is already starting"),
            Self::Failed(error) => std::fmt::Display::fmt(error, f),
        }
    }
}

impl std::error::Error for EntrypointError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::ValidationReported | Self::AdapterNotDetermined | Self::AdapterNotFound => None,
            #[cfg(unix)]
            Self::DaemonAlreadyRunning { .. } => None,
            #[cfg(windows)]
            Self::ServiceAlreadyStarting => None,
            Self::Failed(error) => error.source(),
        }
    }
}

impl From<Box<dyn std::error::Error>> for EntrypointError {
    fn from(error: Box<dyn std::error::Error>) -> Self {
        Self::Failed(error)
    }
}

impl From<anyhow::Error> for EntrypointError {
    fn from(error: anyhow::Error) -> Self {
        Self::Failed(error.into())
    }
}

impl From<serde_json::Error> for EntrypointError {
    fn from(error: serde_json::Error) -> Self {
        Self::Failed(error.into())
    }
}

fn main_inner(loaders: Vec<Box<dyn ModuleLoader>>) -> Result<(), EntrypointError> {
    let cli = Cli::parse();

    match cli.command {
        Commands::Run {
            config,
            verbose,
            #[cfg(windows)]
            service,
        } => {
            #[cfg(windows)]
            if service {
                return service::run_service(config, verbose, loaders);
            }
            run(&config, verbose, loaders)?;
        }
        #[cfg(unix)]
        Commands::Daemon {
            config,
            verbose,
            pid_file,
        } => {
            run_daemon(&config, verbose, pid_file.as_deref(), loaders)?;
        }
        Commands::Validate { config, json } => {
            check_configuration(&config, loaders, Check::Validate, json)?;
        }
        Commands::Doctor { config, json } => {
            check_configuration(&config, loaders, Check::Doctor, json)?;
        }
        Commands::Adapt { config } => {
            adapt(&config, loaders)?;
        }
        #[cfg(windows)]
        Commands::WinService { subcommand } => {
            winservice(subcommand)?;
        }
        Commands::Version => {
            print_version();
        }
        Commands::Directives => {
            print_directives(loaders)?;
        }
    }

    Ok(())
}

#[cfg(unix)]
fn run_daemon(
    config: &ConfigSource,
    verbose: bool,
    pid_file: Option<&str>,
    loaders: Vec<Box<dyn ModuleLoader>>,
) -> Result<(), EntrypointError> {
    use ferron_core::log_info;
    use ferron_core::logging::LogLevel;

    let log_level = if verbose {
        LogLevel::Debug
    } else {
        LogLevel::Info
    };

    if !ferron_core::logging::is_init() {
        ferron_core::logging::init_stdio_logger(log_level)?;
    }

    log_info!("Validating configuration before daemonizing...");
    let loaders = validate(
        config,
        loaders,
        Check::Validate,
        Report::Log(CleanResult::Silent),
    )?;
    log_info!("Configuration validation successful");

    if let Some(pid_path) = pid_file
        && daemon::check_pid_file(pid_path)?
    {
        return Err(EntrypointError::DaemonAlreadyRunning {
            pid_file: pid_path.to_owned(),
        });
    }

    log_info!("Daemonizing process...");
    match daemon::daemonize()? {
        daemon::ForkRole::Parent => {
            log_info!("Parent process exiting, daemon started in background");
            return Ok(());
        }
        daemon::ForkRole::SessionLeader => return Ok(()),
        daemon::ForkRole::Daemon => {}
    }

    if let Some(pid_path) = pid_file {
        daemon::write_pid_file(pid_path)?;

        let pid_path = pid_path.to_owned();
        std::thread::spawn(move || {
            let Ok(rt) = tokio::runtime::Builder::new_current_thread().build() else {
                return;
            };
            rt.block_on(async {
                let shutdown_token = SHUTDOWN_TOKEN.load();
                shutdown_token.cancelled().await;
                if let Err(e) = daemon::remove_pid_file(&pid_path) {
                    ferron_core::log_warn!("{e:#}");
                }
            });
        });
    }

    daemon::setup_signal_handlers()?;
    log_info!("Signal handlers installed (SIGINT, SIGTERM -> shutdown, SIGHUP -> reload)");

    log_info!("Starting web server as daemon...");
    run(config, verbose, loaders)?;

    Ok(())
}

#[cfg(windows)]
fn winservice(subcommand: WinServiceCommands) -> Result<(), Box<dyn std::error::Error>> {
    match subcommand {
        WinServiceCommands::Install {
            config:
                ConfigSource {
                    path: config_path,
                    params: config_params,
                    adapter: config_adapter,
                },
            verbose,
        } => {
            let mut args = Vec::new();

            if let Some(path) = config_path {
                args.push("--config".to_string());
                args.push(path);
            }

            if let Some(params) = config_params {
                args.push("--config-params".to_string());
                args.push(params);
            }

            if let Some(adapter) = config_adapter {
                args.push("--config-adapter".to_string());
                args.push(adapter);
            }

            if verbose {
                args.push("--verbose".to_string());
            }

            service::install_service(args)?;
        }
        WinServiceCommands::Uninstall => {
            service::uninstall_service()?;
        }
    }

    Ok(())
}

/// Configuration adapters registered by module loaders, keyed by name.
type ConfigAdapterRegistry = HashMap<&'static str, Box<dyn ConfigurationAdapter>>;

struct ResolvedAdapter {
    adapter: Box<dyn ConfigurationAdapter>,
    params: HashMap<String, String>,
}

/// Takes the adapter named by `--config-adapter` out of `registry`, or else
/// the one that claims the configuration file's extension, and builds its
/// parameters: those from `--config-params`, or else only `file` set to the
/// configuration path.
///
/// When several adapters claim the extension, the one with the smallest name
/// is chosen.
///
/// # Errors
///
/// Fails when no adapter is named and none claims the extension, or when
/// the named adapter is not registered.
fn resolve_config_adapter(
    config: &ConfigSource,
    registry: &mut ConfigAdapterRegistry,
) -> Result<ResolvedAdapter, EntrypointError> {
    let path = config.path.as_deref().unwrap_or("./ferron.conf");

    let adapter_name = config.adapter.as_deref().or_else(|| {
        let extension = std::path::Path::new(path).extension()?.to_str()?;
        registry
            .iter()
            .filter(|(_, adapter)| adapter.file_extension().contains(&extension))
            .map(|(name, _)| *name)
            .min()
    });

    let mut params = config.params.as_deref().map_or_default(parse_config_params);
    if params.is_empty() {
        params.insert("file".to_string(), path.to_owned());
    }

    let adapter_name = adapter_name.ok_or(EntrypointError::AdapterNotDetermined)?;

    let adapter = registry
        .remove(adapter_name)
        .ok_or(EntrypointError::AdapterNotFound)?;

    Ok(ResolvedAdapter { adapter, params })
}

struct ConfigLoadResult {
    loaders: Vec<Box<dyn ModuleLoader>>,
    config_adapter: Box<dyn ConfigurationAdapter>,
    config_adapter_params: HashMap<String, String>,
}

fn load_config_adapters(
    config: &ConfigSource,
    mut loaders: Vec<Box<dyn ModuleLoader>>,
) -> Result<ConfigLoadResult, EntrypointError> {
    let mut config_registry = ConfigAdapterRegistry::new();
    for loader in &mut loaders {
        loader.register_configuration_adapters(&mut config_registry);
    }

    let ResolvedAdapter {
        adapter: config_adapter,
        params: adapter_params,
    } = resolve_config_adapter(config, &mut config_registry)?;

    Ok(ConfigLoadResult {
        loaders,
        config_adapter,
        config_adapter_params: adapter_params,
    })
}

#[derive(Serialize)]
pub struct ConfigurationValidationResult {
    valid: bool,
    diagnostics: Vec<ferron_core::config::validator::ConfigurationValidatorDiagnostic>,
}

impl ConfigurationValidationResult {
    fn drop_advisory_diagnostics(&mut self) {
        self.diagnostics.retain(|d| !d.kind.is_advisory());
    }
}

/// Add an `UnknownDirective` diagnostic for each directive in `block` that no
/// validator marked as used.
fn push_unused_directive_diagnostics(
    validator_ctx: &mut ConfigurationValidatorContext,
    block: &ferron_core::config::ServerConfigurationBlock,
) {
    let unused_directives: Vec<(String, Option<ServerConfigurationSpan>)> = block
        .directives
        .iter()
        .filter(|d| !validator_ctx.used_directives.contains(d.0))
        .flat_map(|d| d.1.iter().map(|s| (d.0.clone(), s.span.clone())))
        .collect();
    for (directive, span) in unused_directives {
        let diagnostic = validator_ctx.create_diagnostic(
            ConfigurationValidatorDiagnosticKind::UnknownDirective,
            format!("`{directive}` is unused in the block"),
            span.or_else(|| block.span.clone()),
        );
        validator_ctx.diagnostics.push(diagnostic);
    }
}

fn run_configuration_validators(
    loaders: &mut [Box<dyn ModuleLoader>],
    config: &ferron_core::config::ServerConfiguration,
    global_validator_registry: &[ConfigValidator],
    per_protocol_validator_registry: &PerProtocolValidators,
    scoped_validator_registry: &ScopedValidators,
) -> ConfigurationValidationResult {
    if config.ports.is_empty()
        && config.global_config.directives.is_empty()
        && config.global_config.matchers.is_empty()
    {
        return ConfigurationValidationResult {
            valid: false,
            diagnostics: vec![ConfigurationValidatorDiagnostic {
                kind: ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                message: "Empty configuration provided".to_string(),
                span: None,
                scope: None,
            }],
        };
    }

    let mut all_diagnostics = Vec::new();

    let mut validator_ctx = ConfigurationValidatorContext {
        used_directives: HashSet::new(),
        is_global: true,
        scoped_validators: scoped_validator_registry.clone(),
        diagnostics: Vec::new(),
        scope: None,
    };
    for validator in global_validator_registry {
        validator_ctx.is_global = true; // Reset validator ctx
        validator_ctx.scoped_validators = scoped_validator_registry.clone();
        validator_ctx.scope = None;
        let validator_result = validator.validate_block(&config.global_config, &mut validator_ctx);
        if let Err(err) = validator_result {
            let diagnostic = validator_ctx.create_diagnostic(
                ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                err.to_string(),
                err.span.or_else(|| config.global_config.span.clone()),
            );
            all_diagnostics.extend(validator_ctx.diagnostics);
            all_diagnostics.push(diagnostic);
            return ConfigurationValidationResult {
                valid: false,
                diagnostics: all_diagnostics,
            };
        }
    }
    push_unused_directive_diagnostics(&mut validator_ctx, &config.global_config);
    all_diagnostics.append(&mut validator_ctx.diagnostics);

    let mut config_blocks_registry = HashMap::new();
    for loader in loaders {
        loader.register_per_protocol_configuration_blocks(config, &mut config_blocks_registry);
    }
    for (protocol, blocks) in &config_blocks_registry {
        if let Some(validators) = per_protocol_validator_registry.get(protocol) {
            for block in blocks {
                validator_ctx.used_directives.clear();
                validator_ctx.diagnostics.clear();
                for validator in validators {
                    validator_ctx.is_global = false; // Reset validator ctx
                    validator_ctx.scoped_validators = scoped_validator_registry.clone();
                    validator_ctx.scope = Some(format!("{protocol} {}", block.0));
                    let validator_result = validator.validate_block(block.1, &mut validator_ctx);
                    if let Err(err) = validator_result {
                        let diagnostic = validator_ctx.create_diagnostic(
                            ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                            err.to_string(),
                            err.span.or_else(|| block.1.span.clone()),
                        );
                        all_diagnostics.extend(validator_ctx.diagnostics);
                        all_diagnostics.push(diagnostic);
                        return ConfigurationValidationResult {
                            valid: false,
                            diagnostics: all_diagnostics,
                        };
                    }
                }
                push_unused_directive_diagnostics(&mut validator_ctx, block.1);
                all_diagnostics.append(&mut validator_ctx.diagnostics);
            }
        }
    }

    ConfigurationValidationResult {
        valid: true,
        diagnostics: all_diagnostics,
    }
}

fn print_validation_result(
    validation_result: ConfigurationValidationResult,
    clean_result: CleanResult,
) -> Result<(), Box<dyn std::error::Error>> {
    let all_good = validation_result.diagnostics.is_empty() && validation_result.valid;

    for diagnostic in validation_result.diagnostics {
        log_warn!("{diagnostic}");
    }

    if !validation_result.valid {
        Err(anyhow::anyhow!(
            "The configuration validation failed. Check the configuration diagnostics above."
        ))?;
    }

    match clean_result {
        CleanResult::Announce if all_good => {
            log_info!("All good! Configuration check passed with no issues.");
        }
        CleanResult::Announce | CleanResult::Silent => {}
    }

    Ok(())
}

pub(crate) fn run(
    config: &ConfigSource,
    verbose: bool,
    mut loaders: Vec<Box<dyn ModuleLoader>>,
) -> Result<(), EntrypointError> {
    let log_level = if verbose {
        LogLevel::Debug
    } else {
        LogLevel::Info
    };

    if !ferron_core::logging::is_init() {
        ferron_core::logging::init_stdio_logger(log_level)?;
    }

    #[cfg(unix)]
    if let Err(e) = daemon::setup_signal_handlers() {
        ferron_core::log_warn!("{e:#}");
    }

    let mut config_registry = ConfigAdapterRegistry::new();
    let mut registry_builder = RegistryBuilder::new();
    let mut global_validator_registry = Vec::new();
    let mut per_protocol_validator_registry = HashMap::new();
    let mut scoped_validator_registry = HashMap::new();
    for loader in &mut loaders {
        loader.register_per_protocol_configuration_validators(&mut per_protocol_validator_registry);
        loader.register_global_configuration_validators(&mut global_validator_registry);
        loader.register_scoped_configuration_validators(&mut scoped_validator_registry);
        loader.register_configuration_adapters(&mut config_registry);
        registry_builder = loader.register_stages(registry_builder);
        registry_builder = loader.register_providers(registry_builder);
    }
    let registry = registry_builder.build();

    let ResolvedAdapter {
        adapter: config_adapter,
        params: config_adapter_params,
    } = resolve_config_adapter(config, &mut config_registry)?;

    load_modules(
        loaders,
        &registry,
        config_adapter.as_ref(),
        &config_adapter_params,
        &global_validator_registry,
        &per_protocol_validator_registry,
        &share_scoped_validators(scoped_validator_registry),
    )?;

    Ok(())
}

/// Which diagnostics a configuration check reports.
#[derive(Clone, Copy)]
enum Check {
    /// Everything except advisory diagnostics (`ferron validate`).
    Validate,
    /// Every diagnostic (`ferron doctor`).
    Doctor,
}

/// How a configuration check reports its result.
#[derive(Clone, Copy)]
enum Report {
    /// One JSON document on stdout.
    Json,
    /// One log line per diagnostic.
    Log(CleanResult),
}

/// What the log says about a check that found nothing.
#[derive(Clone, Copy)]
enum CleanResult {
    Announce,
    Silent,
}

fn check_configuration(
    config: &ConfigSource,
    loaders: Vec<Box<dyn ModuleLoader>>,
    check: Check,
    json: bool,
) -> Result<(), EntrypointError> {
    let report = if json {
        Report::Json
    } else {
        if !ferron_core::logging::is_init() {
            // Without a logger the validation result is still printed to stdout.
            let _stdio_logger_failed = ferron_core::logging::init_stdio_logger(LogLevel::Info);
        }
        Report::Log(CleanResult::Announce)
    };
    validate(config, loaders, check, report)?;
    Ok(())
}

fn validate(
    config: &ConfigSource,
    loaders: Vec<Box<dyn ModuleLoader>>,
    check: Check,
    report: Report,
) -> Result<Vec<Box<dyn ModuleLoader>>, EntrypointError> {
    let ConfigLoadResult {
        mut loaders,
        config_adapter,
        config_adapter_params,
    } = load_config_adapters(config, loaders)?;

    let mut global_validator_registry = Vec::new();
    let mut per_protocol_validator_registry = HashMap::new();
    let mut scoped_validator_registry = HashMap::new();
    for loader in &mut loaders {
        loader.register_per_protocol_configuration_validators(&mut per_protocol_validator_registry);
        loader.register_global_configuration_validators(&mut global_validator_registry);
        loader.register_scoped_configuration_validators(&mut scoped_validator_registry);
    }

    let (config, _, _) = {
        let result = config_adapter.adapt(&config_adapter_params);
        match report {
            Report::Json => match result {
                Ok(resultv) => resultv,
                Err(e) => {
                    let validation_result = ConfigurationValidationResult {
                        valid: false,
                        diagnostics: vec![ConfigurationValidatorDiagnostic {
                            kind: ConfigurationValidatorDiagnosticKind::InvalidConfiguration,
                            message: e.to_string(),
                            span: e.span,
                            scope: None,
                        }],
                    };
                    println!(
                        "{}",
                        serde_json::to_string_pretty(&validation_result).map_err(
                            |e| anyhow::anyhow!(
                                "Failed to prepare JSON configuration validation result {e}"
                            )
                        )?
                    );
                    return Err(EntrypointError::ValidationReported);
                }
            },
            Report::Log(_) => {
                result.map_err(|e| anyhow::anyhow!("Failed to load configuration: {e}"))?
            }
        }
    };

    let mut validation_result = run_configuration_validators(
        &mut loaders,
        &config,
        &global_validator_registry,
        &per_protocol_validator_registry,
        &share_scoped_validators(scoped_validator_registry),
    );

    match check {
        Check::Validate => validation_result.drop_advisory_diagnostics(),
        Check::Doctor => {}
    }

    match report {
        Report::Json => {
            println!(
                "{}",
                serde_json::to_string_pretty(&validation_result).map_err(|e| anyhow::anyhow!(
                    "Failed to prepare JSON configuration validation result {e}"
                ))?
            );
            if !validation_result.valid {
                return Err(EntrypointError::ValidationReported);
            }
        }
        Report::Log(clean_result) => print_validation_result(validation_result, clean_result)?,
    }

    Ok(loaders)
}

fn adapt(
    config: &ConfigSource,
    loaders: Vec<Box<dyn ModuleLoader>>,
) -> Result<(), EntrypointError> {
    let ConfigLoadResult {
        config_adapter,
        config_adapter_params,
        ..
    } = load_config_adapters(config, loaders)?;

    let (config, _, _) = config_adapter
        .adapt(&config_adapter_params)
        .map_err(|e| anyhow::anyhow!("Failed to load configuration: {e}"))?;
    let json = serde_json::to_string_pretty(&config)?;
    println!("{json}");

    Ok(())
}

/// Build the runtime settings from the global `runtime` block.
fn runtime_settings(config: &ferron_core::config::ServerConfiguration) -> RuntimeSettings {
    let mut layered_config = LayeredConfiguration::new();
    layered_config.add_layer(config.global_config.clone());
    let runtime_block = layered_config
        .get_entry("runtime", false)
        .and_then(|d| d.children.as_ref());

    let mut settings = RuntimeSettings::default();
    settings.io_uring_enabled = runtime_block.is_some_and(|c| c.get_flag("io_uring"));
    settings.cpu_affinity = runtime_block
        .and_then(|c| c.directives.get("cpu_affinity"))
        .and_then(|e| e.last())
        .map(|e| {
            e.args
                .iter()
                .filter_map(|v| v.as_number().and_then(|n| usize::try_from(n).ok()))
                .collect::<Vec<usize>>()
        });
    settings
}

/// Record a successful configuration load in the admin metrics: reload
/// counters (except on the first load) and the drift-detection metadata.
fn record_successful_load(
    metadata: ferron_core::config::adapter::ConfigurationMetadata,
    first_time: bool,
) {
    let metrics = &ferron_core::admin::ADMIN_METRICS;
    if !first_time {
        let mut reload_metrics = metrics.reload_metrics.write();
        reload_metrics.last_reload_error = None;
        reload_metrics.active_generation = reload_metrics.active_generation.saturating_add(1);
    }

    *metrics.config_hash.write() = metadata.config_hash;
    *metrics.config_mtime.write() = metadata.config_mtime;
    *metrics.config_drift_metadata.write() = Some(ferron_core::admin::ConfigurationDriftMetadata {
        config_files: metadata.config_files,
        config_mtime: metadata.config_mtime,
    });
    metrics
        .config_drift
        .store(false, std::sync::atomic::Ordering::Relaxed);
}

fn load_modules(
    mut loaders: Vec<Box<dyn ModuleLoader>>,
    registry: &Arc<Registry>,
    config_adapter: &dyn ConfigurationAdapter,
    config_adapter_params: &HashMap<String, String>,
    global_validator_registry: &[ConfigValidator],
    per_protocol_validator_registry: &PerProtocolValidators,
    scoped_validator_registry: &ScopedValidators,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut runtime = None;
    let watcher = std::rc::Rc::new(std::cell::RefCell::new(None));
    ferron_core::registry::GLOBAL_REGISTRY
        .set(registry.clone())
        .ok();

    let drift_hints_enabled = config_adapter_params
        .get("drift_hints")
        .is_none_or(|v| v != "false" && v != "0");
    ferron_core::admin::ADMIN_METRICS
        .config_drift_hints_enabled
        .store(drift_hints_enabled, std::sync::atomic::Ordering::Relaxed);

    loop {
        let reload_state: Arc<(CancellationToken, ReloadState)> = Arc::default();
        RELOAD_STATE.swap(reload_state.clone()).0.cancel();

        let (runtime, mut watcher_obtained) = match load_modules_config(
            config_adapter,
            config_adapter_params,
            &mut loaders,
            global_validator_registry,
            per_protocol_validator_registry,
            scoped_validator_registry,
            registry,
        ) {
            Ok((config, watcher, modules, metadata)) => {
                let first_time = runtime.is_none();
                let runtime = if let Some(existing) = runtime.as_mut() {
                    existing
                } else {
                    runtime.insert(Runtime::new(&runtime_settings(&config))?)
                };

                for module in modules {
                    log_debug!("Starting module: {}", module.name());
                    module.start(runtime)?;
                }

                record_successful_load(metadata, first_time);
                reload_state.1.set_state(None);

                (runtime, watcher)
            }
            Err(e) => match (runtime.as_mut(), watcher.borrow_mut().take()) {
                (Some(runtime), Some(watcher)) => {
                    {
                        let mut reload_metrics =
                            ferron_core::admin::ADMIN_METRICS.reload_metrics.write();
                        reload_metrics.last_reload_error = Some(e.to_string());
                    }

                    reload_state.1.set_state(Some(e.to_string()));

                    (runtime, watcher)
                }
                _ => {
                    return Err(e);
                }
            },
        };

        let watcher = watcher.clone();
        let shutdown = runtime.block_on(async move {
            let shutdown_token = SHUTDOWN_TOKEN.load();
            let reload_token = RELOAD_TOKEN.load();
            let response = tokio::select! {
                () = shutdown_token.cancelled() => {
                    Ok(true)
                }
                () = reload_token.cancelled() => {
                    Ok(false)
                }
                res = watcher_obtained.watch() => {
                    let res = res.map(|()| false);
                    if res.as_ref().is_ok_and(|r| !r) {
                        // Notify modules the configuration is reloaded
                        RELOAD_TOKEN
                            .swap(Arc::new(CancellationToken::new()))
                            .cancel();
                    }
                    res
                }
            };
            watcher.borrow_mut().replace(watcher_obtained);
            response
        })?;

        if shutdown {
            log_info!("Shutting down the server...");
            return Ok(());
        }
        ferron_core::admin::ADMIN_METRICS
            .reloads
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        {
            let mut reload_metrics = ferron_core::admin::ADMIN_METRICS.reload_metrics.write();
            reload_metrics.last_reload_time = std::time::SystemTime::now();
        }
    }
}

fn print_version() {
    println!("Ferron {}", build::PKG_VERSION);
    println!("  Compiled on: {}", build::BUILD_TIME);
    println!("  Git commit: {}", build::COMMIT_HASH);
    println!("  Build target: {}", build::BUILD_TARGET);
    println!("  Rust version: {}", build::RUST_VERSION);
    println!("  Build host: {}", build::BUILD_OS);
    if cfg!(feature = "fips") {
        println!("This build is configured to use FIPS-certified cryptography.");
    }
    if shadow_rs::is_debug() {
        println!("WARNING: This is a debug build. It is not recommended for production use.");
    }
}

fn print_directives(
    mut loaders: Vec<Box<dyn ModuleLoader>>,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut directive_registry = ferron_core::directives::DirectiveRegistry::new();
    for loader in &mut loaders {
        loader.register_directives(&mut directive_registry);
    }
    let json = serde_json::to_string_pretty(&directive_registry)?;
    println!("{json}");
    Ok(())
}

fn load_modules_config(
    config_adapter: &dyn ConfigurationAdapter,
    config_adapter_params: &HashMap<String, String>,
    loaders: &mut [Box<dyn ModuleLoader>],
    global_validator_registry: &[ConfigValidator],
    per_protocol_validator_registry: &PerProtocolValidators,
    scoped_validator_registry: &ScopedValidators,
    module_registry: &Arc<Registry>,
) -> Result<LoadedConfiguration, Box<dyn std::error::Error>> {
    let (config, watcher, metadata) = config_adapter
        .adapt(config_adapter_params)
        .map_err(|e| anyhow::anyhow!("Failed to load configuration: {e}"))?;
    let config = Arc::new(config);

    let mut modules = Vec::new();

    let mut validation_result = run_configuration_validators(
        loaders,
        &config,
        global_validator_registry,
        per_protocol_validator_registry,
        scoped_validator_registry,
    );
    validation_result.drop_advisory_diagnostics();
    print_validation_result(validation_result, CleanResult::Silent)?;

    for loader in loaders {
        loader.register_modules(module_registry.clone(), &mut modules, config.clone())?;
    }

    Ok((config, watcher, modules, metadata))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An adapter told apart from the others by the extensions it claims.
    struct ClaimsExtensions(&'static [&'static str]);

    impl ConfigurationAdapter for ClaimsExtensions {
        fn adapt(
            &self,
            _params: &HashMap<String, String>,
        ) -> ferron_core::config::adapter::AdaptResult {
            Err("test adapters read no configuration".into())
        }

        fn file_extension(&self) -> Vec<&'static str> {
            self.0.to_vec()
        }
    }

    fn registry(adapters: &[(&'static str, &'static [&'static str])]) -> ConfigAdapterRegistry {
        adapters
            .iter()
            .map(|&(name, extensions)| {
                (
                    name,
                    Box::new(ClaimsExtensions(extensions)) as Box<dyn ConfigurationAdapter>,
                )
            })
            .collect()
    }

    fn source(path: Option<&str>, params: Option<&str>, adapter: Option<&str>) -> ConfigSource {
        ConfigSource {
            path: path.map(str::to_owned),
            params: params.map(str::to_owned),
            adapter: adapter.map(str::to_owned),
        }
    }

    fn file_param(path: &str) -> HashMap<String, String> {
        HashMap::from([("file".to_string(), path.to_string())])
    }

    const JSON_AND_CONF: &[(&str, &[&str])] = &[("json", &["json"]), ("ferronconf", &["conf"])];

    #[test]
    fn extension_selects_adapter_and_path_becomes_file_param() {
        let mut registry = registry(JSON_AND_CONF);
        let resolved =
            resolve_config_adapter(&source(Some("site.json"), None, None), &mut registry).unwrap();
        assert_eq!(resolved.adapter.file_extension(), ["json"]);
        assert_eq!(resolved.params, file_param("site.json"));
    }

    #[test]
    fn default_path_is_ferron_conf() {
        let mut registry = registry(JSON_AND_CONF);
        let resolved = resolve_config_adapter(&source(None, None, None), &mut registry).unwrap();
        assert_eq!(resolved.adapter.file_extension(), ["conf"]);
        assert_eq!(resolved.params, file_param("./ferron.conf"));
    }

    #[test]
    fn named_adapter_overrides_extension() {
        let mut registry = registry(JSON_AND_CONF);
        let resolved = resolve_config_adapter(
            &source(Some("site.json"), None, Some("ferronconf")),
            &mut registry,
        )
        .unwrap();
        assert_eq!(resolved.adapter.file_extension(), ["conf"]);
        assert_eq!(resolved.params, file_param("site.json"));
    }

    #[test]
    fn config_params_replace_file_param() {
        let mut registry = registry(JSON_AND_CONF);
        let resolved = resolve_config_adapter(
            &source(Some("site.json"), Some("url = x ; mode=y"), None),
            &mut registry,
        )
        .unwrap();
        assert_eq!(resolved.adapter.file_extension(), ["json"]);
        assert_eq!(
            resolved.params,
            HashMap::from([
                ("url".to_string(), "x".to_string()),
                ("mode".to_string(), "y".to_string()),
            ])
        );
    }

    #[test]
    fn shared_extension_selects_smallest_adapter_name() {
        let mut registry = registry(&[
            ("zeta", &["shared", "zeta"]),
            ("alpha", &["shared", "alpha"]),
            ("mid", &["shared", "mid"]),
        ]);
        let resolved =
            resolve_config_adapter(&source(Some("site.shared"), None, None), &mut registry)
                .unwrap();
        assert_eq!(resolved.adapter.file_extension(), ["shared", "alpha"]);
    }

    #[test]
    fn unclaimed_extension_is_refused() {
        let mut registry = registry(JSON_AND_CONF);
        let Err(error) =
            resolve_config_adapter(&source(Some("site.yaml"), None, None), &mut registry)
        else {
            panic!("an unclaimed extension resolved to an adapter");
        };
        std::assert_matches!(error, EntrypointError::AdapterNotDetermined);
        assert_eq!(
            error.to_string(),
            "Configuration adapter not specified and could not be determined from file extension"
        );
    }

    #[cfg(unix)]
    #[test]
    fn daemon_already_running_names_the_pid_file() {
        let error = EntrypointError::DaemonAlreadyRunning {
            pid_file: "/run/ferron.pid".to_string(),
        };
        assert_eq!(
            error.to_string(),
            "Daemon is already running (PID file exists: /run/ferron.pid)"
        );
    }

    #[test]
    fn wrapped_failure_prints_its_message_once_in_the_chain() {
        let inner = anyhow::anyhow!("cause").context("outer");
        let error = EntrypointError::from(inner);
        assert_eq!(error.to_string(), "outer");
        let source = std::error::Error::source(&error).unwrap();
        assert_eq!(source.to_string(), "cause");
        assert!(source.source().is_none());
    }

    #[test]
    fn unregistered_named_adapter_is_refused() {
        let mut registry = registry(JSON_AND_CONF);
        let Err(error) = resolve_config_adapter(
            &source(Some("site.json"), None, Some("yaml")),
            &mut registry,
        ) else {
            panic!("an unregistered adapter name resolved to an adapter");
        };
        std::assert_matches!(error, EntrypointError::AdapterNotFound);
        assert_eq!(error.to_string(), "Configuration adapter not found");
    }
}
