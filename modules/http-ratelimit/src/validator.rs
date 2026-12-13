use ferron_core::config::validator::{
    entry_span, first_entry_span, ConfigurationValidationError, ConfigurationValidator,
};
use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationDirectiveEntry};

use crate::config::BackendType;
use crate::key_extractor::KeyExtractor;

/// Directives allowed inside a `rate_limit_backend { ... }` block.
const BACKEND_DIRECTIVES: &[&str] = &["type", "url", "key_prefix", "timeout", "fail_open"];

/// Directives allowed inside a global `rate_limit { ... }` block (no zone definitions).
const GLOBAL_RATE_LIMIT_DIRECTIVES: &[&str] = &[
    "rate",
    "burst",
    "key",
    "deny_status",
    "bucket_ttl",
    "max_buckets",
    "throttle",
    "log_rejections",
];

/// Directives allowed inside a host-level `rate_limit { ... }` block.
const HOST_RATE_LIMIT_DIRECTIVES: &[&str] = &[
    "rate",
    "burst",
    "key",
    "deny_status",
    "bucket_ttl",
    "max_buckets",
    "zone",
    "throttle",
    "log_rejections",
];

/// Validator for `rate_limit` configuration blocks.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RateLimitValidator;

impl ConfigurationValidator for RateLimitValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let is_global = ctx.is_global;

        if let Some(entries) = config.directives.get("rate_limit") {
            ctx.used_directives.insert("rate_limit".to_string());
            for entry in entries {
                if let Some(ref children) = entry.children {
                    if is_global {
                        Self::validate_global_rate_limit_block(children, ctx)?;
                    } else {
                        Self::validate_host_rate_limit_block(children, ctx)?;
                    }
                }
            }
        }

        if let Some(entries) = config.directives.get("rate_limit_backend") {
            ctx.used_directives.insert("rate_limit_backend".to_string());
            for entry in entries {
                let Some(ref children) = entry.children else {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `rate_limit_backend` — expected a block with `type`, `url`, `key_prefix`, `timeout` and `fail_open` directives",
                    )
                    .with_span(entry_span(entry)));
                };
                // `rate_limit_backend` as a flag without args or with no children is invalid;
                // an empty block means explicit memory defaults.
                if !entry.args.is_empty() {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `rate_limit_backend` — expected no arguments, only a block",
                    )
                    .with_span(entry_span(entry)));
                }
                Self::validate_backend_block(children, ctx)?;
            }
        }

        Ok(())
    }
}

/// Directive names seen in a block, for the unused-subdirective check.
type SeenDirectives = std::collections::HashSet<String>;

/// Backend block validation.
impl RateLimitValidator {
    /// Validate a `rate_limit_backend { ... }` block.
    fn validate_backend_block(
        block: &ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError> {
        let mut sub = SeenDirectives::new();

        for directive_name in block.directives.keys() {
            if !BACKEND_DIRECTIVES.contains(&directive_name.as_str()) {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `{directive_name}` — unknown directive in rate_limit_backend block"
                ))
                .with_span(first_entry_span(block, directive_name)));
            }
        }

        let backend_type = Self::validate_backend_type(block, &mut sub)?;
        Self::validate_backend_url(block, &mut sub)?;

        if backend_type == Some(BackendType::Redis) && !block.directives.contains_key("url") {
            return Err(ConfigurationValidationError::from(
                "Invalid `rate_limit_backend` — `url` is required when `type redis` is set",
            )
            .with_span(block.span.clone()));
        }

        if let Some(entries) = block.directives.get("key_prefix") {
            sub.insert("key_prefix".to_string());
            for entry in entries {
                if entry.args.len() != 1 || entry.args.first().and_then(|v| v.as_str()).is_none() {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `key_prefix` — expected exactly one string argument",
                    )
                    .with_span(entry_span(entry)));
                }
            }
        }

        Self::validate_backend_timeout(block, &mut sub)?;
        Self::validate_optional_boolean(block, &mut sub, "fail_open")?;

        ferron_core::check_unused_subdirectives!(
            block,
            sub,
            &mut ctx.diagnostics,
            ctx.scope.clone()
        );
        Ok(())
    }

    /// Validate the backend `type` directive and return the last valid type.
    ///
    /// # Errors
    ///
    /// Returns an error if a `type` entry has no argument, a non-string argument,
    /// an unknown backend name, or a nested block.
    fn validate_backend_type(
        block: &ServerConfigurationBlock,
        sub: &mut SeenDirectives,
    ) -> Result<Option<BackendType>, ConfigurationValidationError> {
        let mut backend_type: Option<BackendType> = None;
        if let Some(entries) = block.directives.get("type") {
            sub.insert("type".to_string());
            for entry in entries {
                let value = entry.args.first().ok_or_else(|| {
                    ConfigurationValidationError::from(
                        "Invalid `type` — must be one of: memory, redis",
                    )
                    .with_span(entry_span(entry))
                })?;
                let type_name = value.as_str().ok_or_else(|| {
                    ConfigurationValidationError::from("Invalid `type` — must be a string value")
                        .with_span(entry_span(entry))
                })?;
                backend_type = Some(BackendType::parse(type_name).ok_or_else(|| {
                    ConfigurationValidationError::from(format!(
                        "Invalid `type` — must be one of: memory, redis (got '{type_name}')"
                    ))
                    .with_span(entry_span(entry))
                })?);
                if entry.children.is_some() {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `type` — expected a string argument, not a block",
                    )
                    .with_span(entry_span(entry)));
                }
            }
        }
        Ok(backend_type)
    }

    /// Validate the backend `url` directive.
    ///
    /// # Errors
    ///
    /// Returns an error if a `url` entry is not exactly one string, has a nested block,
    /// or does not use the `redis://`, `rediss://` or `valkey://` scheme.
    fn validate_backend_url(
        block: &ServerConfigurationBlock,
        sub: &mut SeenDirectives,
    ) -> Result<(), ConfigurationValidationError> {
        let Some(entries) = block.directives.get("url") else {
            return Ok(());
        };
        sub.insert("url".to_string());
        for entry in entries {
            if entry.args.len() != 1 || entry.args.first().and_then(|v| v.as_str()).is_none() {
                return Err(ConfigurationValidationError::from(
                    "Invalid `url` — expected exactly one string argument (the Redis/Valkey URL)",
                )
                .with_span(entry_span(entry)));
            }
            if entry.children.is_some() {
                return Err(ConfigurationValidationError::from(
                    "Invalid `url` — expected a string argument, not a block",
                )
                .with_span(entry_span(entry)));
            }
            if let Some(url) = entry.args.first().and_then(|v| v.as_str()) {
                let lower = url.to_ascii_lowercase();
                if !(lower.starts_with("redis://")
                    || lower.starts_with("rediss://")
                    || lower.starts_with("valkey://"))
                {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `url` — must start with redis://, rediss:// or valkey://",
                    )
                    .with_span(entry_span(entry)));
                }
            }
        }
        Ok(())
    }

    /// Validate the backend `timeout` directive.
    ///
    /// # Errors
    ///
    /// Returns an error if a `timeout` entry is neither a non-negative number of
    /// milliseconds nor a duration.
    fn validate_backend_timeout(
        block: &ServerConfigurationBlock,
        sub: &mut SeenDirectives,
    ) -> Result<(), ConfigurationValidationError> {
        let Some(entries) = block.directives.get("timeout") else {
            return Ok(());
        };
        sub.insert("timeout".to_string());
        for entry in entries {
            let value = entry.args.first().ok_or_else(|| {
                ConfigurationValidationError::from(
                    "Invalid `timeout` — must be milliseconds (like 200) or a duration (like \"2s\")",
                )
                .with_span(entry_span(entry))
            })?;
            // Plain numbers are milliseconds; otherwise use shared duration parser.
            let valid = value
                .as_number()
                .map_or_else(|| value.as_duration().is_some(), |n| n >= 0);
            if !valid {
                return Err(ConfigurationValidationError::from(
                    "Invalid `timeout` — must be milliseconds (like 200) or a duration (like \"2s\")",
                )
                .with_span(entry_span(entry)));
            }
        }
        Ok(())
    }

    /// Validate a directive that takes no argument or one boolean argument.
    ///
    /// # Errors
    ///
    /// Returns an error if an entry has a first argument that is not a boolean.
    fn validate_optional_boolean(
        block: &ServerConfigurationBlock,
        sub: &mut SeenDirectives,
        name: &str,
    ) -> Result<(), ConfigurationValidationError> {
        let Some(entries) = block.directives.get(name) else {
            return Ok(());
        };
        sub.insert(name.to_string());
        for entry in entries {
            if !entry.args.is_empty()
                && entry
                    .args
                    .first()
                    .and_then(ferron_core::config::ServerConfigurationValue::as_boolean)
                    .is_none()
            {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `{name}` — expected a boolean value"
                ))
                .with_span(entry_span(entry)));
            }
        }
        Ok(())
    }
}

impl RateLimitValidator {
    /// Validate a global `rate_limit` block.
    ///
    /// Global blocks can either:
    /// 1. Define rate limit rules (all hosts share a global zone)
    /// 2. Define named zones (hosts reference them with `zone "name"`)
    fn validate_global_rate_limit_block(
        block: &ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError> {
        if let Some(entries) = block.directives.get("zone") {
            for entry in entries {
                if entry.args.len() != 1 {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `zone` — expected exactly one string argument (the zone name)",
                    )
                    .with_span(entry_span(entry)));
                }
                if entry.args.first().and_then(|v| v.as_str()).is_none() {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `zone` — expected a string value",
                    )
                    .with_span(entry_span(entry)));
                }
                if entry.children.is_some() {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `zone` — zone definition should not have a nested block",
                    )
                    .with_span(entry_span(entry)));
                }
            }
        } else {
            // Global rate limit rules: validate like a host block
            Self::validate_rate_limit_block(block, ctx, GLOBAL_RATE_LIMIT_DIRECTIVES)?;
        }

        Ok(())
    }

    /// Validate a host-level `rate_limit` block.
    fn validate_host_rate_limit_block(
        block: &ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError> {
        Self::validate_rate_limit_block(block, ctx, HOST_RATE_LIMIT_DIRECTIVES)
    }

    /// Validate a `rate_limit` block with the given allowed directives.
    fn validate_rate_limit_block(
        block: &ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
        allowed_directives: &[&str],
    ) -> Result<(), ConfigurationValidationError> {
        let mut sub = SeenDirectives::new();

        for directive_name in block.directives.keys() {
            if !allowed_directives.contains(&directive_name.as_str()) {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `{directive_name}` — unknown directive in rate_limit block"
                ))
                .with_span(first_entry_span(block, directive_name)));
            }
        }

        let Some(rate_entries) = block.directives.get("rate") else {
            return Err(ConfigurationValidationError::from(
                "Invalid `rate_limit` — missing required `rate` directive",
            )
            .with_span(block.span.clone()));
        };
        for entry in rate_entries {
            Self::validate_number_entry(entry, "rate", 1)?;
        }
        sub.insert("rate".to_string());

        Self::validate_number_directive(block, &mut sub, "burst", 0)?;
        Self::validate_key(block, &mut sub)?;
        Self::validate_deny_status(block, &mut sub)?;
        Self::validate_number_directive(block, &mut sub, "bucket_ttl", 1)?;
        Self::validate_number_directive(block, &mut sub, "max_buckets", 1)?;
        Self::validate_optional_boolean(block, &mut sub, "throttle")?;
        Self::validate_optional_boolean(block, &mut sub, "log_rejections")?;
        Self::validate_zone_reference(block, &mut sub)?;

        ferron_core::check_unused_subdirectives!(
            block,
            sub,
            &mut ctx.diagnostics,
            ctx.scope.clone()
        );
        Ok(())
    }

    /// Validate the `key` directive of a `rate_limit` block.
    ///
    /// # Errors
    ///
    /// Returns an error if a `key` argument is not a string or not a known key type.
    fn validate_key(
        block: &ServerConfigurationBlock,
        sub: &mut SeenDirectives,
    ) -> Result<(), ConfigurationValidationError> {
        let Some(entries) = block.directives.get("key") else {
            return Ok(());
        };
        sub.insert("key".to_string());
        for entry in entries {
            if let Some(value) = entry.args.first() {
                let key_str = value.as_str().ok_or_else(|| {
                    ConfigurationValidationError::from("Invalid `key` — must be a string value")
                        .with_span(entry_span(entry))
                })?;
                if KeyExtractor::parse(key_str).is_none() {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `key` — must be one of: remote_address, uri, request.header.<name> (got '{key_str}')"
                    ))
                    .with_span(entry_span(entry)));
                }
            }
        }
        Ok(())
    }

    /// Validate the `deny_status` directive of a `rate_limit` block.
    ///
    /// # Errors
    ///
    /// Returns an error if a `deny_status` argument is not an integer in 100-599.
    fn validate_deny_status(
        block: &ServerConfigurationBlock,
        sub: &mut SeenDirectives,
    ) -> Result<(), ConfigurationValidationError> {
        let Some(entries) = block.directives.get("deny_status") else {
            return Ok(());
        };
        sub.insert("deny_status".to_string());
        for entry in entries {
            if let Some(value) = entry.args.first() {
                let n = value.as_number().ok_or_else(|| {
                    ConfigurationValidationError::from(
                        "Invalid `deny_status` — must be an integer value",
                    )
                    .with_span(entry_span(entry))
                })?;
                if !(100..=599).contains(&n) {
                    return Err(ConfigurationValidationError::from(
                        "Invalid `deny_status` — must be a valid HTTP status code (100-599)",
                    )
                    .with_span(entry_span(entry)));
                }
            }
        }
        Ok(())
    }

    /// Validate a host-level `zone` reference.
    ///
    /// # Errors
    ///
    /// Returns an error if a `zone` entry has a nested block or is not exactly one string.
    fn validate_zone_reference(
        block: &ServerConfigurationBlock,
        sub: &mut SeenDirectives,
    ) -> Result<(), ConfigurationValidationError> {
        let Some(entries) = block.directives.get("zone") else {
            return Ok(());
        };
        sub.insert("zone".to_string());
        for entry in entries {
            if entry.children.is_some() {
                return Err(ConfigurationValidationError::from(
                    "Invalid `zone` — expected a string argument, not a block",
                )
                .with_span(entry_span(entry)));
            }
            if entry.args.len() != 1 {
                return Err(ConfigurationValidationError::from(
                    "Invalid `zone` — expected exactly one string argument (the zone name)",
                )
                .with_span(entry_span(entry)));
            }
            if entry.args.first().and_then(|v| v.as_str()).is_none() {
                return Err(ConfigurationValidationError::from(
                    "Invalid `zone` — expected a string value",
                )
                .with_span(entry_span(entry)));
            }
        }
        Ok(())
    }

    /// Validate every entry of an optional number directive with [`Self::validate_number_entry`].
    ///
    /// # Errors
    ///
    /// Returns the first entry error.
    fn validate_number_directive(
        block: &ServerConfigurationBlock,
        sub: &mut SeenDirectives,
        name: &str,
        min: i64,
    ) -> Result<(), ConfigurationValidationError> {
        let Some(entries) = block.directives.get(name) else {
            return Ok(());
        };
        sub.insert(name.to_string());
        for entry in entries {
            Self::validate_number_entry(entry, name, min)?;
        }
        Ok(())
    }

    /// Validate that an entry has exactly one number argument >= `min_value`.
    fn validate_number_entry(
        entry: &ServerConfigurationDirectiveEntry,
        name: &str,
        min: i64,
    ) -> Result<(), ConfigurationValidationError> {
        let value = entry.args.first().ok_or_else(|| {
            ConfigurationValidationError::from(format!(
                "Invalid `{name}` — must be an integer value"
            ))
            .with_span(entry_span(entry))
        })?;
        let n = value.as_number().ok_or_else(|| {
            ConfigurationValidationError::from(format!(
                "Invalid `{name}` — must be an integer value"
            ))
            .with_span(entry_span(entry))
        })?;
        if n < min {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `{name}` — must be >= {min}"
            ))
            .with_span(entry_span(entry)));
        }
        Ok(())
    }
}
