use std::collections::HashMap;
use std::str::FromStr;
use std::time::Duration;

use ferron_core::config::ServerConfigurationBlock;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TlsHttpConfig {
    pub endpoint: CertEndpoint,
    pub mode: Mode,
}

#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CertEndpoint {
    pub url: hyper::Uri,
    pub verification: Verification,
    pub refresh_interval: Duration,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Mode {
    Polled,
    OnDemand { ask: Option<AskEndpoint> },
}

/// The approval endpoint asked before an on-demand certificate is fetched.
#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct AskEndpoint {
    pub url: String,
    pub auth: Option<String>,
    pub verification: Verification,
}

/// Whether the HTTPS client checks the server certificate of an endpoint.
#[derive(Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Verification {
    Enabled,
    Disabled,
}

impl Verification {
    fn from_no_verification_flag(config: &ServerConfigurationBlock, name: &str) -> Self {
        if config.get_flag(name) {
            Self::Disabled
        } else {
            Self::Enabled
        }
    }
}

impl TlsHttpConfig {
    pub(crate) fn from_config(config: &ServerConfigurationBlock) -> anyhow::Result<Self> {
        let url = config
            .get_value("url")
            .and_then(|v| v.as_string_with_interpolations(&HashMap::new()))
            .and_then(|v| hyper::Uri::from_str(v.as_str()).ok())
            .ok_or_else(|| {
                anyhow::anyhow!("`tls-http` module requires certificate URL endpoint")
            })?;
        let refresh_interval = config
            .get_value("refresh_interval")
            .and_then(ferron_core::config::ServerConfigurationValue::as_duration)
            .unwrap_or(Duration::from_hours(1));
        let verification = Verification::from_no_verification_flag(config, "no_verification");
        let mode = if config.get_flag("on_demand") {
            Mode::OnDemand {
                ask: first_value(config, "on_demand_ask").map(|url| AskEndpoint {
                    url,
                    auth: first_value(config, "on_demand_ask_auth"),
                    verification: Verification::from_no_verification_flag(
                        config,
                        "on_demand_ask_no_verification",
                    ),
                }),
            }
        } else {
            Mode::Polled
        };
        Ok(Self {
            endpoint: CertEndpoint {
                url,
                verification,
                refresh_interval,
            },
            mode,
        })
    }
}

#[derive(Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct TlsHttpOnDemandConfigData {
    pub endpoint: CertEndpoint,
    pub ask: Option<AskEndpoint>,
    pub port: u16,
}

fn first_value(config: &ServerConfigurationBlock, name: &str) -> Option<String> {
    config
        .get_value(name)
        .and_then(|v| v.as_string_with_interpolations(&HashMap::new()))
}
