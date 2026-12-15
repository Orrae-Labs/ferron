use cidr::IpCidr;
use ferron_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, entry_span,
};
use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};

#[inline]
fn validate_ip_directive(
    config: &ServerConfigurationBlock,
    used_directives: &mut std::collections::HashSet<String>,
    directive: &str,
) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
    if let Some(entries) = config.directives.get(directive) {
        for entry in entries {
            if entry.args.is_empty() {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `{directive}` — directive requires at least one IP or CIDR argument"
                ))
                .with_span(entry_span(entry)));
            }
            for arg in &entry.args {
                if let Some(s) = arg.as_str() {
                    if s.parse::<IpCidr>().is_err() {
                        return Err(ConfigurationValidationError::from(format!(
                            "Invalid `{directive}` — invalid IP or CIDR: {s}"
                        ))
                        .with_span(entry_span(entry)));
                    }
                } else {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `{directive}` — values must be strings (IP or CIDR)"
                    ))
                    .with_span(entry_span(entry)));
                }
            }
        }
        used_directives.insert(directive.to_string());
    }

    Ok(())
}

/// Validates one `status` directive entry and its child block.
///
/// # Errors
///
/// Returns an error when the status code is missing, not an integer or outside 100-599, or when
/// a child directive fails [`validate_status_children`].
fn validate_status_entry(
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<(), ConfigurationValidationError> {
    let Some(first_arg) = entry.args.first() else {
        return Err(ConfigurationValidationError::from(
            "Invalid `status` — directive requires a status code as its first argument",
        )
        .with_span(entry_span(entry)));
    };

    let status_code = first_arg.as_number().ok_or_else(|| {
        ConfigurationValidationError::from("Invalid `status` — code must be an integer")
            .with_span(entry_span(entry))
    })?;

    if !(100..=599).contains(&status_code) {
        return Err(ConfigurationValidationError::from(format!(
            "Invalid `status` — must be a valid HTTP status code (100-599), got {status_code}"
        ))
        .with_span(entry_span(entry)));
    }

    if let Some(children) = &entry.children {
        validate_status_children(children)?;
    }
    Ok(())
}

/// Validates the directives inside a `status` block.
///
/// # Errors
///
/// Returns an error when `url`, `regex`, `location` or `body` has no string value (`regex` must
/// be a plain string, the others may be interpolated), when `name` is not a plain string, or when
/// a `regex` value is not a valid regular expression.
fn validate_status_children(
    children: &ServerConfigurationBlock,
) -> Result<(), ConfigurationValidationError> {
    for (child_name, child_entries) in children.directives.iter() {
        match child_name.as_str() {
            "url" | "regex" | "location" | "body" => {
                for child_entry in child_entries {
                    let Some(first_arg) = child_entry.args.first() else {
                        return Err(ConfigurationValidationError::from(format!(
                            "Invalid `{child_name}` — requires a string value"
                        ))
                        .with_span(entry_span(child_entry)));
                    };
                    if first_arg.as_str().is_none()
                        && (child_name.as_str() == "regex"
                            || !matches!(
                                first_arg,
                                ServerConfigurationValue::InterpolatedString(_, _),
                            ))
                    {
                        return Err(ConfigurationValidationError::from(format!(
                            "Invalid `{child_name}` — value must be a string"
                        ))
                        .with_span(entry_span(child_entry)));
                    }
                }
            }
            "name" => {
                // Rule names are reused as metric labels, so only plain strings are allowed
                // here: interpolated values could vary per request.
                for child_entry in child_entries {
                    if child_entry
                        .args
                        .first()
                        .and_then(ServerConfigurationValue::as_str)
                        .is_none()
                    {
                        return Err(ConfigurationValidationError::from(format!(
                            "Invalid `{child_name}` — value must be a plain string"
                        ))
                        .with_span(entry_span(child_entry)));
                    }
                }
            }
            _ => (),
        }
    }

    if let Some(regex_entries) = children.directives.get("regex") {
        for regex_entry in regex_entries {
            let Some(regex_str) = regex_entry
                .args
                .first()
                .and_then(ServerConfigurationValue::as_str)
            else {
                continue;
            };
            if regex::Regex::new(regex_str).is_err() {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `regex` — invalid regular expression: {regex_str}"
                ))
                .with_span(entry_span(regex_entry)));
            }
        }
    }
    Ok(())
}

/// Validator for http-response related directives.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct HttpResponseValidator;

impl ConfigurationValidator for HttpResponseValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let used_directives = &mut ctx.used_directives;
        ferron_core::validate_directive!(config, used_directives, abort, optional args(1) => [ServerConfigurationValue::Boolean(_, _)], {});

        validate_ip_directive(config, used_directives, "block")?;
        validate_ip_directive(config, used_directives, "allow")?;

        if let Some(entries) = config.directives.get("status") {
            used_directives.insert("status".to_string());
            for entry in entries {
                validate_status_entry(entry)?;
            }
        }

        ferron_core::validate_directive!(config, used_directives, early_hints, optional args(1) => [ServerConfigurationValue::Boolean(_, _)], {
            let mut sub = std::collections::HashSet::new();
            ferron_core::validate_nested!(early_hints, used(sub), link, args(*) => [ServerConfigurationValue::String(_, _)]);
            ferron_core::check_unused_subdirectives!(early_hints, sub, &mut ctx.diagnostics, ctx.scope.clone());
        });

        Ok(())
    }
}
