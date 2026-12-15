use ferron_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, ConfigurationValidatorContext,
    entry_span, first_entry_span,
};
use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationValue};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct DnsStalwartConfigurationValidator;

#[derive(Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum DnsProviderKind {
    Bunny,
    Cloudflare,
    Desec,
    DigitalOcean,
    Dnsimple,
    GoogleCloud,
    Ovh,
    Porkbun,
    Rfc2136,
    Route53,
    Spaceship,
}

impl DnsProviderKind {
    pub(crate) const ALL: [Self; 11] = [
        Self::Bunny,
        Self::Cloudflare,
        Self::Desec,
        Self::DigitalOcean,
        Self::Dnsimple,
        Self::GoogleCloud,
        Self::Ovh,
        Self::Porkbun,
        Self::Rfc2136,
        Self::Route53,
        Self::Spaceship,
    ];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Bunny => "bunny",
            Self::Cloudflare => "cloudflare",
            Self::Desec => "desec",
            Self::DigitalOcean => "digitalocean",
            Self::Dnsimple => "dnsimple",
            Self::GoogleCloud => "googlecloud",
            Self::Ovh => "ovh",
            Self::Porkbun => "porkbun",
            Self::Rfc2136 => "rfc2136",
            Self::Route53 => "route53",
            Self::Spaceship => "spaceship",
        }
    }

    fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.name() == name)
    }
}

impl ConfigurationValidator for DnsStalwartConfigurationValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let provider = config
            .get_value("provider")
            .and_then(|v| v.as_str())
            .unwrap_or("");

        validate_provider(config, ctx, provider)?;

        Ok(())
    }
}

fn validate_provider(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    provider: &str,
) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
    ctx.used_directives.insert("provider".to_string());

    if let Some(kind) = DnsProviderKind::from_name(provider) {
        validate_provider_directives(config, ctx, kind)?;
    }

    add_dns_secret_best_practice_diagnostics(config, ctx);

    Ok(())
}

fn validate_provider_directives(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    kind: DnsProviderKind,
) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
    let provider = kind.name();
    match kind {
        DnsProviderKind::Bunny | DnsProviderKind::Cloudflare => {
            req_str(config, ctx, provider, "api_key")?;
        }
        DnsProviderKind::Desec | DnsProviderKind::DigitalOcean => {
            req_str(config, ctx, provider, "auth_token")?;
        }
        DnsProviderKind::Dnsimple => {
            req_str(config, ctx, provider, "oauth_token")?;
            req_str(config, ctx, provider, "account_id")?;
        }
        DnsProviderKind::Porkbun => {
            req_str(config, ctx, provider, "api_key")?;
            req_str(config, ctx, provider, "secret_key")?;
        }
        DnsProviderKind::Spaceship => {
            req_str(config, ctx, provider, "api_key")?;
            req_str(config, ctx, provider, "api_secret")?;
        }
        DnsProviderKind::GoogleCloud => {
            req_str(config, ctx, provider, "service_account_json")?;
            req_str(config, ctx, provider, "project_id")?;
            opt_str(ctx, "managed_zone");
            opt_bool(ctx, "private_zone");
            opt_str(ctx, "impersonate_service_account");
        }
        DnsProviderKind::Ovh => {
            req_str(config, ctx, provider, "application_key")?;
            req_str(config, ctx, provider, "application_secret")?;
            req_str(config, ctx, provider, "consumer_key")?;
            req_enum(
                config,
                ctx,
                provider,
                "endpoint",
                &[
                    "ovh-eu",
                    "ovh-ca",
                    "kimsufi-eu",
                    "kimsufi-ca",
                    "soyoustart-eu",
                    "soyoustart-ca",
                ],
            )?;
        }
        DnsProviderKind::Route53 => {
            req_str(config, ctx, provider, "access_key_id")?;
            req_str(config, ctx, provider, "secret_access_key")?;
            opt_str(ctx, "region");
            opt_str(ctx, "session_token");
            opt_str(ctx, "hosted_zone_id");
            opt_bool(ctx, "private_zone_only");
            opt_str(ctx, "endpoint");
        }
        DnsProviderKind::Rfc2136 => {
            req_str(config, ctx, provider, "server")?;
            req_str(config, ctx, provider, "key_name")?;
            req_str(config, ctx, provider, "key_secret")?;
            req_enum(
                config,
                ctx,
                provider,
                "key_algorithm",
                &[
                    "HMAC-MD5",
                    "GSS",
                    "HMAC-SHA1",
                    "HMAC-SHA224",
                    "HMAC-SHA256",
                    "HMAC-SHA256-128",
                    "HMAC-SHA384",
                    "HMAC-SHA384-192",
                    "HMAC-SHA512",
                    "HMAC-SHA512-256",
                ],
            )?;
        }
    }
    Ok(())
}

/// Validate that a required string directive is present and is a String or `InterpolatedString`.
fn req_str(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    provider: &str,
    key: &str,
) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
    ctx.used_directives.insert(key.to_string());
    match config.get_value(key) {
        Some(
            ServerConfigurationValue::String(_, _)
            | ServerConfigurationValue::InterpolatedString(_, _),
        ) => Ok(()),
        _ => Err(ConfigurationValidationError::from(format!(
            "Missing or invalid directive '{key}' for '{provider}' DNS provider"
        ))
        .with_span(first_entry_span(config, key))),
    }
}

/// Register an optional string directive (String or `InterpolatedString`).
fn opt_str(ctx: &mut ConfigurationValidatorContext, key: &str) {
    ctx.used_directives.insert(key.to_string());
}

/// Register an optional boolean directive.
fn opt_bool(ctx: &mut ConfigurationValidatorContext, key: &str) {
    ctx.used_directives.insert(key.to_string());
}

/*/// Register an optional numeric directive.
fn opt_num(ctx: &mut ConfigurationValidatorContext, key: &str) {
    ctx.used_directives.insert(key.to_string());
}*/

/// Validate that a required directive is present and its string value is one of the allowed values.
fn req_enum(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    provider: &str,
    key: &str,
    allowed: &[&str],
) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
    ctx.used_directives.insert(key.to_string());
    let value = match config.get_value(key) {
        Some(ServerConfigurationValue::String(s, _)) => s.as_str(),
        Some(ServerConfigurationValue::InterpolatedString(_, _)) => {
            // Interpolated strings are validated at runtime
            return Ok(());
        }
        _ => {
            return Err(ConfigurationValidationError::from(format!(
                "Missing or invalid directive '{key}' for '{provider}' DNS provider"
            ))
            .with_span(first_entry_span(config, key)));
        }
    };
    if !allowed.contains(&value) {
        return Err(ConfigurationValidationError::from(format!(
            "Invalid value '{value}' for directive '{key}' in '{provider}' DNS provider: must be one of {}",
            allowed
                .iter()
                .map(|v| format!("'{v}'"))
                .collect::<Vec<_>>()
                .join(", ")
        ))
        .with_span(first_entry_span(config, key)));
    }
    Ok(())
}

fn add_dns_secret_best_practice_diagnostics(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) {
    for (key, entries) in config.directives.iter() {
        if !is_sensitive_dns_key(key) {
            continue;
        }

        for entry in entries {
            if entry
                .args
                .iter()
                .any(|value| matches!(value, ServerConfigurationValue::String(_, _)))
            {
                ctx.add_best_practice_violation(
                    format!(
                        "`{key}` appears to contain a DNS provider secret directly in configuration; prefer environment variable interpolation or another secret-management path"
                    ),
                    entry_span(entry),
                );
            }
        }
    }
}

fn is_sensitive_dns_key(key: &str) -> bool {
    matches!(
        key,
        "access_key"
            | "access_key_id"
            | "access_key_secret"
            | "access_token"
            | "api_key"
            | "api_password"
            | "api_secret"
            | "api_token"
            | "application_key"
            | "application_secret"
            | "auth_token"
            | "client_secret"
            | "client_token"
            | "consumer_key"
            | "credentials"
            | "iam_token_b64"
            | "key"
            | "oauth_token"
            | "password"
            | "personal_access_token"
            | "private_key_password"
            | "private_key_pem"
            | "secret"
            | "secret_access_key"
            | "secret_key"
            | "security_token"
            | "session_token"
            | "token"
    )
}

#[cfg(test)]
mod tests {
    use super::DnsProviderKind;

    // Requirement: the validator covers the providers bunny, cloudflare, desec, digitalocean,
    // dnsimple, googlecloud, ovh, porkbun, rfc2136, route53 and spaceship, by exact name.
    #[test]
    fn provider_names_round_trip() {
        let names: Vec<&str> = DnsProviderKind::ALL
            .into_iter()
            .map(DnsProviderKind::name)
            .collect();
        assert_eq!(
            names,
            [
                "bunny",
                "cloudflare",
                "desec",
                "digitalocean",
                "dnsimple",
                "googlecloud",
                "ovh",
                "porkbun",
                "rfc2136",
                "route53",
                "spaceship",
            ]
        );
        for name in names {
            assert_eq!(
                DnsProviderKind::from_name(name).map(DnsProviderKind::name),
                Some(name)
            );
        }
        assert!(DnsProviderKind::from_name("").is_none());
        assert!(DnsProviderKind::from_name("Cloudflare").is_none());
    }
}
