//! Configuration parsing for the `set_var` and `log_field` directives.

use ferron_core::config::layer::LayeredConfiguration;
use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    Variables,
};
use regex::{Regex, RegexBuilder};

const DEFAULT_SET_VAR_VALUE: &str = "1";

#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SetVarRule {
    /// The source variable name (e.g., `request.uri.path`).
    pub source: String,
    pub pattern: Regex,
    pub variable: String,
    pub value: String,
    pub polarity: MatchPolarity,
}

/// Whether a `set_var` rule sets its variable when the pattern matches or when it does not
/// (`negate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum MatchPolarity {
    OnMatch,
    OnNoMatch,
}

impl MatchPolarity {
    const fn from_negate(negate: bool) -> Self {
        if negate {
            Self::OnNoMatch
        } else {
            Self::OnMatch
        }
    }

    const fn applies(self, matched: bool) -> bool {
        match self {
            Self::OnMatch => matched,
            Self::OnNoMatch => !matched,
        }
    }
}

struct SetVarOptions {
    value: String,
    case_insensitive: bool,
    polarity: MatchPolarity,
}

impl Default for SetVarOptions {
    fn default() -> Self {
        Self {
            value: DEFAULT_SET_VAR_VALUE.to_string(),
            case_insensitive: false,
            polarity: MatchPolarity::OnMatch,
        }
    }
}

/// A parsed `log_field` rule from configuration.
#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct LogFieldRule {
    pub field_name: String,
    /// The source value: either a plain variable name or an interpolated string.
    pub source: LogFieldSource,
}

/// How the source value for a `log_field` directive is resolved.
#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum LogFieldSource {
    /// Resolve a variable by name (e.g., `network_type`).
    Variable(String),
    /// Resolve an interpolated string at runtime (e.g., `"{{request.header.x_custom_header}}"`).
    Interpolated(Vec<ferron_core::config::ServerConfigurationInterpolatedStringPart>),
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_set_var_rules(config: &LayeredConfiguration) -> Vec<SetVarRule> {
    let mut rules = Vec::new();
    for entry in config.get_entries("set_var", true) {
        if let Some(rule) = parse_set_var_entry(entry) {
            rules.push(rule);
        }
    }
    rules
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn parse_log_field_rules(config: &LayeredConfiguration) -> Vec<LogFieldRule> {
    let mut rules = Vec::new();
    for entry in config.get_entries("log_field", true) {
        if let Some(rule) = parse_log_field_entry(entry) {
            rules.push(rule);
        }
    }
    rules
}

fn parse_log_field_entry(entry: &ServerConfigurationDirectiveEntry) -> Option<LogFieldRule> {
    let [field_name, source] = entry.args.as_slice() else {
        return None;
    };

    // FIXME: the validator accepts an interpolated field name, but `as_str` drops the whole
    // rule here without a diagnostic.
    let field_name = field_name.as_str()?.to_string();
    let source = match source {
        ServerConfigurationValue::String(s, _) => LogFieldSource::Variable(s.clone()),
        ServerConfigurationValue::InterpolatedString(parts, _) => {
            LogFieldSource::Interpolated(parts.clone())
        }
        ServerConfigurationValue::Number(..)
        | ServerConfigurationValue::Float(..)
        | ServerConfigurationValue::Boolean(..) => return None,
    };

    Some(LogFieldRule { field_name, source })
}

fn parse_set_var_entry(entry: &ServerConfigurationDirectiveEntry) -> Option<SetVarRule> {
    // Inline form: set_var source regex variable
    // Block form:  set_var source regex variable { ... }
    let [source, pattern_str, variable] = entry.args.as_slice() else {
        return None;
    };

    // FIXME: the validator accepts interpolated source, regex and variable arguments, but
    // `as_str` drops the whole rule here without a diagnostic.
    let source = source.as_str()?.to_string();
    let pattern_str = pattern_str.as_str()?.to_string();
    let variable = variable.as_str()?.to_string();

    let SetVarOptions {
        value,
        case_insensitive,
        polarity,
    } = entry
        .children
        .as_ref()
        .map_or_else(SetVarOptions::default, parse_set_var_block);

    let pattern = RegexBuilder::new(&pattern_str)
        .case_insensitive(case_insensitive)
        .build()
        .ok()?;

    Some(SetVarRule {
        source,
        pattern,
        variable,
        value,
        polarity,
    })
}

fn parse_set_var_block(block: &ServerConfigurationBlock) -> SetVarOptions {
    let first_entry = |name: &str| {
        block
            .directives
            .get(name)
            .and_then(|entries| entries.first())
    };
    let defaults = SetVarOptions::default();
    SetVarOptions {
        // FIXME: the validator accepts an interpolated `value`, but `as_str` ignores it here and
        // the rule sets DEFAULT_SET_VAR_VALUE instead.
        value: first_entry("value")
            .and_then(|entry| entry.args.first())
            .and_then(ServerConfigurationValue::as_str)
            .map_or(defaults.value, str::to_string),
        case_insensitive: first_entry("case_insensitive").map_or(
            defaults.case_insensitive,
            ServerConfigurationDirectiveEntry::get_flag,
        ),
        polarity: first_entry("negate").map_or(defaults.polarity, |entry| {
            MatchPolarity::from_negate(entry.get_flag())
        }),
    }
}

/// Evaluate all `set_var` rules against the given context, returning
/// `(variable_name, value)` pairs for variables that should be set.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn evaluate_set_var_rules(
    rules: Vec<SetVarRule>,
    variables: &impl Variables,
) -> Vec<(String, String)> {
    rules
        .into_iter()
        .filter_map(|rule| {
            let source_value = variables.resolve(&rule.source).unwrap_or_default();
            let matched = rule.pattern.is_match(&source_value);
            rule.polarity
                .applies(matched)
                .then_some((rule.variable, rule.value))
        })
        .collect()
}
