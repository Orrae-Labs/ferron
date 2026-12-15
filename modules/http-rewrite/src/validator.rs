use ferron_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, entry_span,
};
use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationValue};

/// The value each option of a `rewrite` block takes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum OptionKind {
    Boolean,
    /// Rule names are reused as metric labels, so only plain strings are
    /// allowed: interpolated values could vary per request.
    PlainString,
}

impl OptionKind {
    const fn accepts(self, value: &ServerConfigurationValue) -> bool {
        match self {
            Self::Boolean => matches!(value, ServerConfigurationValue::Boolean(..)),
            Self::PlainString => matches!(value, ServerConfigurationValue::String(..)),
        }
    }

    const fn expected(self) -> &'static str {
        match self {
            Self::Boolean => "a boolean",
            Self::PlainString => "a plain string",
        }
    }
}

const RECOGNIZED_OPTIONS: &[(&str, OptionKind)] = &[
    ("last", OptionKind::Boolean),
    ("directory", OptionKind::Boolean),
    ("file", OptionKind::Boolean),
    ("allow_double_slashes", OptionKind::Boolean),
    ("name", OptionKind::PlainString),
];

fn option_kind(name: &str) -> Option<OptionKind> {
    RECOGNIZED_OPTIONS
        .iter()
        .find_map(|&(option, kind)| (option == name).then_some(kind))
}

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
                Self::validate_rewrite_entry(entry)?;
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
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        let [regex, replacement] = entry.args.as_slice() else {
            return Err(ConfigurationValidationError::from(format!(
                "Invalid `rewrite` — must have exactly two arguments (regex and replacement), got {}",
                entry.args.len()
            ))
            .with_span(entry_span(entry)));
        };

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
            Self::validate_rewrite_block_options(children)?;
        }

        Ok(())
    }

    fn validate_rewrite_block_options(
        children: &ServerConfigurationBlock,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        for (key, nested_entries) in children.directives.iter() {
            let Some(kind) = option_kind(key) else {
                let recognized: Vec<&str> =
                    RECOGNIZED_OPTIONS.iter().map(|&(name, _)| name).collect();
                return Err(ConfigurationValidationError::from(format!(
                    "Invalid `rewrite` — unknown option `{key}` in rewrite block (recognized options: {})",
                    recognized.join(", ")
                ))
                .with_span(nested_entries.first().and_then(entry_span)));
            };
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
                if !kind.accepts(option_value) {
                    return Err(ConfigurationValidationError::from(format!(
                        "Invalid `{key}` — must be {}",
                        kind.expected()
                    ))
                    .with_span(entry_span(nested_entry)));
                }
            }
        }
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

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferron_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };
    use rustc_hash::FxHashMap;

    use super::RewriteValidator;

    fn options_block(key: &str, value: ServerConfigurationValue) -> ServerConfigurationBlock {
        let mut directives = FxHashMap::default();
        directives.insert(
            key.to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![value],
                children: None,
                span: None,
            }],
        );
        ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: FxHashMap::default(),
            span: None,
        }
    }

    fn validate_option(key: &str, value: ServerConfigurationValue) -> Result<(), String> {
        RewriteValidator::validate_rewrite_block_options(&options_block(key, value))
            .map_err(|error| error.to_string())
    }

    #[test]
    fn boolean_options_take_booleans() {
        for key in ["last", "directory", "file", "allow_double_slashes"] {
            assert_eq!(
                validate_option(key, ServerConfigurationValue::Boolean(true, None)),
                Ok(())
            );
            assert_eq!(
                validate_option(key, ServerConfigurationValue::String("yes".into(), None)),
                Err(format!("Invalid `{key}` — must be a boolean"))
            );
        }
    }

    #[test]
    fn name_takes_a_plain_string() {
        assert_eq!(
            validate_option(
                "name",
                ServerConfigurationValue::String("legacy".into(), None)
            ),
            Ok(())
        );
        assert_eq!(
            validate_option("name", ServerConfigurationValue::Boolean(true, None)),
            Err("Invalid `name` — must be a plain string".to_string())
        );
    }

    #[test]
    fn unknown_option_lists_the_recognized_options() {
        assert_eq!(
            validate_option("redirect", ServerConfigurationValue::Boolean(true, None)),
            Err(
                "Invalid `rewrite` — unknown option `redirect` in rewrite block (recognized options: last, directory, file, allow_double_slashes, name)"
                    .to_string()
            )
        );
    }
}
