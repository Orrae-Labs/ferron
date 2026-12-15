use std::collections::HashMap;

use clap::{Parser, Subcommand};

#[derive(Parser)]
#[command(name = "ferron")]
#[command(about = "A fast, modern web server built for production debugging", long_about = None)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct Cli {
    #[command(subcommand)]
    pub command: Commands,
}

/// Where the configuration comes from: a file, adapter parameters, and the
/// adapter that reads them.
#[derive(clap::Args)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ConfigSource {
    /// Path to the configuration file
    #[arg(short = 'c', long = "config", value_name = "CONFIG_PATH")]
    pub path: Option<String>,

    /// Configuration parameters in key=value;key2=value2 format
    #[arg(long = "config-params", value_name = "CONFIG_PARAMS")]
    pub params: Option<String>,

    /// Configuration adapter name
    #[arg(long = "config-adapter", value_name = "CONFIG_ADAPTER")]
    pub adapter: Option<String>,
}

#[derive(Subcommand)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Commands {
    /// Starts the web server
    Run {
        #[command(flatten)]
        config: ConfigSource,

        /// Enable verbose (debug) logging
        #[arg(long = "verbose", short = 'v')]
        verbose: bool,

        /// Run as a Windows service (Windows only)
        #[cfg(windows)]
        #[arg(long = "service")]
        service: bool,
    },
    /// Runs the web server as a Unix daemon (Unix only)
    #[cfg(unix)]
    Daemon {
        #[command(flatten)]
        config: ConfigSource,

        /// Enable verbose (debug) logging
        #[arg(long = "verbose", short = 'v')]
        verbose: bool,

        /// Path to the PID file
        #[arg(long = "pid-file")]
        pid_file: Option<String>,
    },
    /// Validates the web server configuration
    Validate {
        #[command(flatten)]
        config: ConfigSource,

        /// Output JSON representation of the configuration
        #[arg(long = "json", short = 'j')]
        json: bool,
    },
    /// Validates the web server configuration and checks for best practice violations
    Doctor {
        #[command(flatten)]
        config: ConfigSource,

        /// Output JSON representation of the configuration
        #[arg(long = "json", short = 'j')]
        json: bool,
    },
    /// Translates the web server configuration into JSON representation
    Adapt {
        #[command(flatten)]
        config: ConfigSource,
    },
    /// Windows service management (Windows only)
    #[cfg(windows)]
    #[command(name = "winservice")]
    WinService {
        #[command(subcommand)]
        subcommand: WinServiceCommands,
    },
    /// Prints version and build information
    #[command(name = "version")]
    Version,
    /// Prints available configuration directives in JSON
    #[command(name = "directives")]
    Directives,
}

#[cfg(windows)]
#[derive(Subcommand)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum WinServiceCommands {
    /// Install the Windows service
    Install {
        #[command(flatten)]
        config: ConfigSource,

        /// Enable verbose (debug) logging
        #[arg(long = "verbose", short = 'v')]
        verbose: bool,
    },
    /// Uninstall the Windows service
    Uninstall,
}

#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_config_params(params_str: &str) -> HashMap<String, String> {
    let mut params = HashMap::new();
    for pair in params_str.split(';') {
        if let Some((key, value)) = pair.split_once('=') {
            params.insert(key.trim().to_string(), value.trim().to_string());
        }
    }
    params
}
