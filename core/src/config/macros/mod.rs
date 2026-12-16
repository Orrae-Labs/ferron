//! Macros for configuration validation and building.
//!
//! These macros reduce boilerplate in [`ConfigurationValidator`](crate::config::validator::ConfigurationValidator)
//! implementations by providing declarative syntax for checking directive
//! structure, argument counts, and argument types.
//!
//! # Key macros
//!
//! | Macro | Purpose |
//! |---|---|
//! | [`validate_directive!`] | Validate a top-level directive (required or optional) |
//! | [`validate_nested!`] | Validate subdirectives within a block |
//! | [`validate_args!`] | Check argument types within a directive |
//! | [`check_unused_subdirectives!`] | Emit diagnostics for unrecognized subdirectives |

#[macro_use]
mod args;
#[macro_use]
mod nested;

/// Validate a top-level directive in a configuration block.
///
/// # Usage
///
/// ```ignore
/// // Directive with no arguments
/// validate_directive!(config, used, runtime, no_args, {
///     // body runs for each directive instance
///     // `directive` variable is bound to ServerConfigurationDirectiveEntry
///     // `runtime` variable is bound to the children block (&ServerConfigurationBlock)
/// });
///
/// // Directive with exact argument count and argument type patterns
/// validate_directive!(config, used, port, args(1) => [ServerConfigurationValue::Number(_, _)], {
///     // validates arg count and types
/// });
///
/// // Optional directive (no error if missing)
/// validate_directive!(config, used, debug, optional, {
///     // only runs if directive exists
/// });
///
/// // Optional directive with any number of arguments, unchecked
/// validate_directive!(config, used, flags, optional args(?), {
///     // any number of arguments including 0
/// });
///
/// // Optional directive with argument validation
/// validate_directive!(config, used, timeout, optional args(1) => [ServerConfigurationValue::Number(_, _)], {
///     // only runs if directive exists and has correct arg type
/// });
///
/// // Optional directive with any number of arguments of a specific type
/// validate_directive!(config, used, tags, optional args(*) => [ServerConfigurationValue::String(_, _)], {
///     // only runs if directive exists, validates all args are strings
/// });
///
/// // "Or" operator with optional directive
/// validate_directive!(config, used, setting, optional
///     args(1) => [ServerConfigurationValue::Boolean(_, _)]
///     | args(2) => [ServerConfigurationValue::String(_, _), ServerConfigurationValue::Number(_, _)]
/// , {
///     // only runs if directive exists and matches one of the signatures
/// });
/// ```
#[macro_export]
macro_rules! validate_directive {
    // No arguments expected
    ($config:expr_2021, $used:expr_2021, $name:ident, no_args, $body:block) => {
        $crate::validate_directive!(@inner $config, $used, $name, exact 0, $body)
    };

    // Optional directive with any number of arguments and type pattern validation - must come before optional args($count:expr)
    ($config:expr_2021, $used:expr_2021, $name:ident, optional args(*) => [$pattern:pat], $body:block) => {
        if let Some(directives) = $config.directives.get(stringify!($name)) {
            $used.insert(stringify!($name).to_string());
            for directive in directives {
                for (idx, arg) in directive.args.iter().enumerate() {
                    if !matches!(arg, $pattern) {
                        return Err($crate::config::validator::ConfigurationValidationError {
                inner: format!(
                            "Invalid directive '{}': argument type mismatch at position {}",
                            stringify!($name), idx
                        ).into(),
                span: directive.span.clone(),
            });
                    }
                }
                let $name = directive.children.as_ref();
                $body
            }
        }
    };

    // Exact argument count with type patterns
    ($config:expr_2021, $used:expr_2021, $name:ident, args($count:expr_2021) => [$($pattern:pat),+], $body:block) => {
        $crate::validate_directive!(@inner $config, $used, $name, exact $count, [$($pattern),+], $body)
    };

    // Optional directive with exact arg count and type patterns
    ($config:expr_2021, $used:expr_2021, $name:ident, optional args($count:expr_2021) => [$($pattern:pat),+], $body:block) => {
        $crate::validate_directive!(@inner_optional $config, $used, $name, exact $count, [$($pattern),+], $body)
    };

    // Optional directive (no error if missing) - no args
    ($config:expr_2021, $used:expr_2021, $name:ident, optional, $body:block) => {
        $crate::validate_directive!(@inner_optional $config, $used, $name, none, $body)
    };

    // Optional directive with optional args
    ($config:expr_2021, $used:expr_2021, $name:ident, optional args(?), $body:block) => {
        $crate::validate_directive!(@inner_optional $config, $used, $name, any, $body)
    };

    // Multiple variations with "or" operator - optional directive
    ($config:expr_2021, $used:expr_2021, $name:ident, optional args($count1:expr_2021) => [$($pattern1:pat),+] $(| args($countN:expr_2021) => [$($patternN:pat),+])+ , $body:block) => {
        if let Some(directives) = $config.directives.get(stringify!($name)) {
            $used.insert(stringify!($name).to_string());
            for directive in directives {
                let mut matched = false;
                if directive.args.len() == $count1 {
                    if $crate::validate_args!(@check directive, [$($pattern1),+]) {
                        matched = true;
                    }
                }
                $(
                    if !matched && directive.args.len() == $countN {
                        if $crate::validate_args!(@check directive, [$($patternN),+]) {
                            matched = true;
                        }
                    }
                )+
                if !matched && !directive.args.is_empty() {
                    return Err($crate::config::validator::ConfigurationValidationError {
                inner: format!(
                        "Invalid directive '{}': argument count or type mismatch (expected one of the valid signatures)",
                        stringify!($name)
                    ).into(),
                span: directive.span.clone(),
            });
                }
                let __empty = Default::default();
                let $name = directive.children.as_ref().unwrap_or(&__empty);
                $body
            }
        }
    };

    // Internal implementation for required directives - exact count without patterns
    (@inner $config:expr_2021, $used:expr_2021, $name:ident, exact $count:expr_2021, $body:block) => {
        if let Some(directives) = $config.directives.get(stringify!($name)) {
            $used.insert(stringify!($name).to_string());
            for directive in directives {
                if directive.args.len() != $count {
                    return Err($crate::config::validator::ConfigurationValidationError {
                inner: format!(
                        "Invalid directive '{}': expected {} argument(s), got {}",
                        stringify!($name), $count, directive.args.len()
                    ).into(),
                span: directive.span.clone(),
            });
                }
                let __empty = Default::default();
                let $name = directive.children.as_ref().unwrap_or(&__empty);
                $body
            }
        }
    };

    // Internal implementation for required directives - exact count with patterns
    (@inner $config:expr_2021, $used:expr_2021, $name:ident, exact $count:expr_2021, [$($pattern:pat),+], $body:block) => {
        if let Some(directives) = $config.directives.get(stringify!($name)) {
            $used.insert(stringify!($name).to_string());
            for directive in directives {
                if directive.args.len() != $count {
                    return Err($crate::config::validator::ConfigurationValidationError {
                inner: format!(
                        "Invalid directive '{}': expected {} argument(s), got {}",
                        stringify!($name), $count, directive.args.len()
                    ).into(),
                span: directive.span.clone(),
            });
                }
                $crate::validate_args!(directive, [$($pattern),+]);
                let __empty = Default::default();
                let $name = directive.children.as_ref().unwrap_or(&__empty);
                $body
            }
        }
    };

    // Internal implementation for optional directives - none
    (@inner_optional $config:expr_2021, $used:expr_2021, $name:ident, none, $body:block) => {
        if let Some(directives) = $config.directives.get(stringify!($name)) {
            $used.insert(stringify!($name).to_string());
            for directive in directives {
                let $name = directive.children.as_ref();
                $body
            }
        }
    };

    // Internal implementation for optional directives - exact count with patterns
    (@inner_optional $config:expr_2021, $used:expr_2021, $name:ident, exact $count:expr_2021, [$($pattern:pat),+], $body:block) => {
        if let Some(directives) = $config.directives.get(stringify!($name)) {
            $used.insert(stringify!($name).to_string());
            for directive in directives {
                if directive.args.len() != 0 {
                    if directive.args.len() != $count {
                        return Err($crate::config::validator::ConfigurationValidationError {
                inner: format!(
                            "Invalid directive '{}': expected {} argument(s), got {}",
                            stringify!($name), $count, directive.args.len()
                        ).into(),
                span: directive.span.clone(),
            });
                    }
                    $crate::validate_args!(directive, [$($pattern),+]);
                }
                let __empty = Default::default();
                let $name = directive.children.as_ref().unwrap_or(&__empty);
                $body
            }
        }
    };

    // Internal implementation for optional directives - any
    (@inner_optional $config:expr_2021, $used:expr_2021, $name:ident, any, $body:block) => {
        if let Some(directives) = $config.directives.get(stringify!($name)) {
            $used.insert(stringify!($name).to_string());
            for directive in directives {
                let $name = directive.children.as_ref();
                $body
            }
        }
    };

}

/// Emit `UnknownDirective` diagnostics for directives in a block that were not tracked as used.
///
/// Use after validating all known subdirectives in a nested block to catch unrecognized ones.
///
/// # Usage
///
/// ```ignore
/// let mut local = std::collections::HashSet::new();
/// validate_nested!(block, used(local), known_directive, args(1) => [Type]);
/// // ... more validate_nested! calls
/// check_unused_subdirectives!(block, local, diagnostics, scope);
/// ```
///
/// `diagnostics` must be `&mut Vec<ConfigurationValidatorDiagnostic>`, `scope` is `Option<String>`.
#[macro_export]
macro_rules! check_unused_subdirectives {
    ($block:expr_2021, $used:expr_2021, $diagnostics:expr_2021, $scope:expr_2021) => {
        for (directive_name, span) in $block.directives
            .iter()
            .filter(|d| !$used.contains(d.0))
            .flat_map(|d| d.1.iter().map(|s| (d.0.clone(), s.span.clone()))) {
            $diagnostics.push(
                $crate::config::validator::ConfigurationValidatorDiagnostic {
                    kind: $crate::config::validator::ConfigurationValidatorDiagnosticKind::UnknownDirective,
                    message: format!("`{directive_name}` is unused in the block"),
                    span: span.or($block.span.clone()),
                    scope: $scope.clone(),
                }
            );
        }
    };
}

#[cfg(test)]
mod tests;
