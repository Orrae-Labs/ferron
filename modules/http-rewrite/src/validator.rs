use ferron_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, entry_span,
};
use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationValue};

const RECOGNIZED_OPTIONS: &[&str] = &["last", "directory", "file", "allow_double_slashes", "name"];

#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct RewriteValidator;

impl ConfigurationValidator for RewriteValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        if let Some(entries) = config.directives.get("rewrite") {
            ctx.used_directives.insert("rewrite".to_string());
            for entry in entries {
                Self::validate_rewrite_entry(entry, ctx)?;
            }
        }

        if let Some(entries) = config.directives.get("rewrite_log") {
            ctx.used_directives.insert("rewrite_log".to_string());
            for entry in entries {
                Self::validate_rewrite_log_entry(entry)?;
            }
        }

        Ok(())
    }
}

impl RewriteValidator {
    fn validate_rewrite_entry(
        entry: &ferron_core::config::ServerConfigurationDirectiveEntry,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let [regex, replacement] = entry.args.as_slice() else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `rewrite` — must have exactly two arguments (regex and replacement), got {}",
                entry.args.len()
            ))
            .with_span(entry_span(entry)));
        };

        // Compiling full regex just to validate it... :')
        if regex
            .as_string_with_interpolations(&std::collections::HashMap::new())
            .is_none_or(|ref re| regex::Regex::new(re).is_err())
        {
            return Err(ConfigurationValidationError::from(
                "Invalid `rewrite` — the regular expression must be a valid regular expression string",
            )
            .with_span(entry_span(entry)));
        }

        if !matches!(
            replacement,
            ServerConfigurationValue::String(_, _)
                | ServerConfigurationValue::InterpolatedString(_, _)
        ) {
            return Err(ConfigurationValidationError::from(
                "Invalid `rewrite` — the replacement must be a string",
            )
            .with_span(entry_span(entry)));
        }

        if let Some(ref children) = entry.children {
            Self::validate_rewrite_block_options(children, ctx)?;
        }

        Ok(())
    }

    fn validate_rewrite_block_options(
        children: &ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let mut sub = std::collections::HashSet::new();
        for (key, nested_entries) in children.directives.iter() {
            if !RECOGNIZED_OPTIONS.contains(&key.as_str()) {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `rewrite` — unknown option `{key}` in rewrite block (recognized options: {})",
                    RECOGNIZED_OPTIONS.join(", ")
                ))
                .with_span(nested_entries.first().and_then(entry_span)));
            }
            sub.insert(key.clone());
            for nested_entry in nested_entries {
                let option_value = match nested_entry.args.as_slice() {
                    [] => continue,
                    [option_value] => option_value,
                    [_, _, ..] => {
                        return Err(ConfigurationValidationError::from(format!(
                            "Invalid `{key}` — must have at most one value"
                        ))
                        .with_span(entry_span(nested_entry)));
                    }
                };
                let valid = if key == "name" {
                    // Rule names are reused as metric labels, so only
                    // plain strings are allowed: interpolated values could
                    // vary per request.
                    matches!(option_value, ServerConfigurationValue::String(_, _))
                } else {
                    matches!(option_value, ServerConfigurationValue::Boolean(_, _))
                };
                if !valid {
                    let expected = if key == "name" {
                        "a plain string"
                    } else {
                        "a boolean"
                    };
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `{key}` — must be {expected}"
                    ))
                    .with_span(entry_span(nested_entry)));
                }
            }
        }
        ferron_core::check_unused_subdirectives!(
            children,
            sub,
            &mut ctx.diagnostics,
            ctx.scope.clone()
        );
        Ok(())
    }

    fn validate_rewrite_log_entry(
        entry: &ferron_core::config::ServerConfigurationDirectiveEntry,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        match entry.args.as_slice() {
            [] | [ServerConfigurationValue::Boolean(_, _)] => Ok(()),
            [_] => Err(ConfigurationValidationError::from(
                "Invalid `rewrite_log` — must be a boolean",
            )
            .with_span(entry_span(entry))),
            [_, _, ..] => Err(ConfigurationValidationError::from(format!(
                "Invalid `rewrite_log` — must have zero or one value, got {}",
                entry.args.len()
            ))
            .with_span(entry_span(entry))),
        }
    }
}
