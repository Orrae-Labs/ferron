use ferron_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, entry_span,
};
use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationValue};
use regex::Regex;

use crate::config::{MapBlockDirective, UnknownMapBlockDirective};

/// Recognized options inside a `regex { ... }` block.
const REGEX_OPTIONS: &[&str] = &["case_insensitive"];

/// Validator for `map` configuration.
#[derive(Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct MapValidator;

impl ConfigurationValidator for MapValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        if let Some(entries) = config.directives.get("map") {
            ctx.used_directives.insert("map".to_string());
            for entry in entries {
                Self::validate_map_entry(entry, ctx)?;
            }
        }

        Ok(())
    }
}

impl MapValidator {
    fn validate_map_entry(
        entry: &ferron_core::config::ServerConfigurationDirectiveEntry,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let [source, destination] = entry.args.as_slice() else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `map` — must have exactly two arguments (source variable and destination variable), got {}",
                entry.args.len()
            ))
            .with_span(entry_span(entry)));
        };

        if !matches!(
            source,
            ServerConfigurationValue::String(_, _)
                | ServerConfigurationValue::InterpolatedString(_, _)
        ) {
            return Err(ConfigurationValidationError::from(
                "Invalid `map` — the source must be a plain string or interpolated string",
            )
            .with_span(entry_span(entry)));
        }

        if !matches!(
            destination,
            ServerConfigurationValue::String(_, _)
                | ServerConfigurationValue::InterpolatedString(_, _)
        ) {
            return Err(ConfigurationValidationError::from(
                "Invalid `map` — the destination variable name must be a string",
            )
            .with_span(entry_span(entry)));
        }

        let Some(children) = &entry.children else {
            return Err(ConfigurationValidationError::from(
                "Invalid `map` — a nested block with mapping entries is required",
            )
            .with_span(entry_span(entry)));
        };

        Self::validate_map_block(children, ctx)?;

        Ok(())
    }

    fn validate_map_block(
        block: &ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let mut sub = std::collections::HashSet::new();
        for (key, entries) in block.directives.iter() {
            match MapBlockDirective::try_from(key.as_str()) {
                Ok(MapBlockDirective::Default) => {
                    for entry in entries {
                        Self::validate_default_entry(entry)?;
                    }
                }
                Ok(MapBlockDirective::Exact) => {
                    for entry in entries {
                        Self::validate_exact_entry(entry)?;
                    }
                }
                Ok(MapBlockDirective::Regex) => {
                    for entry in entries {
                        Self::validate_regex_entry(entry, ctx)?;
                    }
                }
                Err(UnknownMapBlockDirective) => {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `map` — unknown sub-directive `{key}` inside map block (recognized: {})",
                        MapBlockDirective::ALL.map(MapBlockDirective::name).join(", ")
                    ))
                    .with_span(entries.first().and_then(entry_span)));
                }
            }
            sub.insert(key.clone());
        }
        ferron_core::check_unused_subdirectives!(
            block,
            sub,
            &mut ctx.diagnostics,
            ctx.scope.clone()
        );
        Ok(())
    }

    fn validate_default_entry(
        entry: &ferron_core::config::ServerConfigurationDirectiveEntry,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let [default_value] = entry.args.as_slice() else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `default` inside map block — must have exactly one argument (the default value), got {}",
                entry.args.len()
            ))
            .with_span(entry_span(entry)));
        };

        if !matches!(
            default_value,
            ServerConfigurationValue::String(_, _)
                | ServerConfigurationValue::InterpolatedString(_, _)
        ) {
            return Err(ConfigurationValidationError::from(
                "Invalid `default` inside map block — the value must be a string",
            )
            .with_span(entry_span(entry)));
        }

        Ok(())
    }

    fn validate_exact_entry(
        entry: &ferron_core::config::ServerConfigurationDirectiveEntry,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let [pattern, result] = entry.args.as_slice() else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `exact` inside map block — must have exactly two arguments (pattern and result), got {}",
                entry.args.len()
            ))
            .with_span(entry_span(entry)));
        };

        if !matches!(
            pattern,
            ServerConfigurationValue::String(_, _)
                | ServerConfigurationValue::InterpolatedString(_, _)
        ) {
            return Err(ConfigurationValidationError::from(
                "Invalid `exact` inside map block — the pattern must be a string",
            )
            .with_span(entry_span(entry)));
        }

        if !matches!(
            result,
            ServerConfigurationValue::String(_, _)
                | ServerConfigurationValue::InterpolatedString(_, _)
        ) {
            return Err(ConfigurationValidationError::from(
                "Invalid `exact` inside map block — the result must be a string",
            )
            .with_span(entry_span(entry)));
        }

        Ok(())
    }

    fn validate_regex_entry(
        entry: &ferron_core::config::ServerConfigurationDirectiveEntry,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let [pattern, result] = entry.args.as_slice() else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `regex` inside map block — must have exactly two arguments (pattern and result), got {}",
                entry.args.len()
            ))
            .with_span(entry_span(entry)));
        };

        if !matches!(
            pattern,
            ServerConfigurationValue::String(_, _)
                | ServerConfigurationValue::InterpolatedString(_, _)
        ) {
            return Err(ConfigurationValidationError::from(
                "Invalid `regex` inside map block — the pattern must be a string",
            )
            .with_span(entry_span(entry)));
        }

        if !matches!(
            result,
            ServerConfigurationValue::String(_, _)
                | ServerConfigurationValue::InterpolatedString(_, _)
        ) {
            return Err(ConfigurationValidationError::from(
                "Invalid `regex` inside map block — the result must be a string",
            )
            .with_span(entry_span(entry)));
        }

        if let ServerConfigurationValue::String(pattern, span) = pattern
            && let Err(e) = Regex::new(pattern)
        {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `regex` inside map block — failed to compile regular expression: {e}"
            ))
            .with_span(span.clone()));
        }

        if let Some(ref children) = entry.children {
            Self::validate_regex_block_options(children, ctx)?;
        }

        Ok(())
    }

    fn validate_regex_block_options(
        children: &ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let mut sub = std::collections::HashSet::new();
        for (key, nested_entries) in children.directives.iter() {
            if !REGEX_OPTIONS.contains(&key.as_str()) {
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `regex` inside map block — unknown option `{key}` (recognized options: {})",
                    REGEX_OPTIONS.join(", ")
                ))
                .with_span(nested_entries.first().and_then(entry_span)));
            }
            sub.insert(key.clone());
            for nested_entry in nested_entries {
                let [option_value, other_args @ ..] = nested_entry.args.as_slice() else {
                    continue;
                };
                if !other_args.is_empty() {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `{key}` inside regex block — must have zero or one argument"
                    ))
                    .with_span(entry_span(nested_entry)));
                }
                if !matches!(option_value, ServerConfigurationValue::Boolean(_, _)) {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `{key}` inside regex block — must be a boolean"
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
}
