//! Configuration parsing and evaluation for the `map` directive.
//!
//! Parses `map <source> <destination> { ... }` entries from layered
//! configuration into typed `MapRule` structures and evaluates them
//! at request time to set destination variables.

use ferron_core::config::layer::LayeredConfiguration;
use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationDirectiveEntry, Variables};
use regex::{Regex, RegexBuilder};

/// A compiled mapping rule from configuration.
#[derive(Debug)]
struct MapRule<'a> {
    pub source: SourceString<'a>,
    /// The destination variable name (e.g., `category`).
    pub destination: String,
    /// Ordered mapping entries: evaluated in priority order at runtime.
    pub entries: Vec<MapEntry>,
    /// Fallback value when no entry matches.
    pub default: Option<String>,
}

/// A single mapping entry within a `map` block.
#[derive(Debug)]
enum MapEntry {
    /// Exact string match (no wildcards).
    Exact { key: String, value: String },
    /// Wildcard match: the pattern contains `*` converted to regex.
    Wildcard { regex: Regex, value: String },
    /// Regex match: compiled at parse time.
    Regex { regex: Regex, value: String },
}

#[derive(Clone, Copy)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum MapBlockDirective {
    Default,
    Exact,
    Regex,
}

impl MapBlockDirective {
    pub(crate) const ALL: [Self; 3] = [Self::Default, Self::Exact, Self::Regex];

    pub(crate) const fn name(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::Exact => "exact",
            Self::Regex => "regex",
        }
    }
}

#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct UnknownMapBlockDirective;

impl TryFrom<&str> for MapBlockDirective {
    type Error = UnknownMapBlockDirective;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        Self::ALL
            .into_iter()
            .find(|directive| directive.name() == name)
            .ok_or(UnknownMapBlockDirective)
    }
}

#[derive(Debug)]
enum SourceString<'a> {
    // A variable name (e.g., `request.uri.path`)
    VariableName(&'a str),
    // An interpolated string (e.g., `"{{request.method}} {{request.uri.path}}"`)
    Interpolated(&'a ferron_core::config::ServerConfigurationValue),
}

impl<'a> SourceString<'a> {
    #[inline]
    fn from_value(value: &'a ferron_core::config::ServerConfigurationValue) -> Option<Self> {
        match value {
            s @ ferron_core::config::ServerConfigurationValue::InterpolatedString(_, _) => {
                Some(Self::Interpolated(s))
            }
            ferron_core::config::ServerConfigurationValue::String(s, _) => {
                Some(Self::VariableName(s))
            }
            ferron_core::config::ServerConfigurationValue::Number(..)
            | ferron_core::config::ServerConfigurationValue::Float(..)
            | ferron_core::config::ServerConfigurationValue::Boolean(..) => None,
        }
    }

    #[inline]
    fn resolve(&self, variables: &impl Variables) -> String {
        match self {
            Self::VariableName(name) => variables.resolve(name).unwrap_or_default(),
            Self::Interpolated(value) => value
                .as_string_with_interpolations(variables)
                .unwrap_or_default(),
        }
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn evaluate_map_directives(
    config: &LayeredConfiguration,
    variables: &impl Variables,
) -> Vec<(String, String)> {
    let rules = parse_map_config(config, variables);
    if rules.is_empty() {
        return Vec::new();
    }

    let mut results = Vec::new();

    for rule in rules {
        let source_value: String = rule.source.resolve(variables);

        let result_value = evaluate_entries(&source_value, &rule.entries, rule.default.as_deref());
        results.push((rule.destination, result_value));
    }

    results
}

/// Evaluate mapping entries against a source value, returning the matched result.
///
/// Priority order: exact match -> wildcard match -> regex match -> default.
fn evaluate_entries(source: &str, entries: &[MapEntry], default: Option<&str>) -> String {
    for entry in entries {
        if let MapEntry::Exact { key, value } = entry
            && source == key
        {
            return value.clone();
        }
    }

    let mut best_wildcard: Option<&str> = None;
    let mut best_wildcard_len = 0usize;
    for entry in entries {
        if let MapEntry::Wildcard { regex, .. } = entry
            && regex.is_match(source)
        {
            let pattern_str = regex.as_str();
            // Approximate: use regex pattern length as proxy for specificity
            // FIXME: the docs say the longest matching wildcard wins, but this compares the
            // length of the escaped regex, so each `*` and each escaped metacharacter counts twice.
            if pattern_str.len() > best_wildcard_len {
                best_wildcard_len = pattern_str.len();
                if let MapEntry::Wildcard { value, .. } = entry {
                    best_wildcard = Some(value);
                }
            }
        }
    }
    if let Some(value) = best_wildcard {
        return value.to_string();
    }

    for entry in entries {
        if let MapEntry::Regex { regex, value } = entry
            && let Some(captures) = regex.captures(source)
        {
            let resolved = resolve_captures(value, &captures);
            return resolved;
        }
    }

    default.map_or_else(String::new, str::to_string)
}

/// Resolve capture group references ($1, $2, etc.) in the result value.
fn resolve_captures(value: &str, captures: &regex::Captures) -> String {
    let mut result = String::new();
    let mut chars = value.chars().peekable();

    while let Some(c) = chars.next() {
        if c == '$' {
            let mut num_str = String::new();
            while let Some(&d) = chars.peek() {
                if d.is_ascii_digit() {
                    num_str.push(d);
                    chars.next();
                } else {
                    break;
                }
            }
            if let Ok(idx) = num_str.parse::<usize>() {
                if let Some(m) = captures.get(idx) {
                    result.push_str(m.as_str());
                } else {
                    // Capture group doesn't exist, keep reference literally
                    result.push('$');
                    result.push_str(&num_str);
                }
            } else {
                result.push('$');
                result.push_str(&num_str);
            }
        } else {
            result.push(c);
        }
    }

    result
}

fn parse_map_config<'a>(
    config: &'a LayeredConfiguration,
    ctx: &impl Variables,
) -> Vec<MapRule<'a>> {
    let mut rules = Vec::new();
    let entries = config.get_entries("map", true);

    for entry in entries {
        if let Some(rule) = parse_map_entry(entry, ctx) {
            rules.push(rule);
        }
    }

    rules
}

fn parse_map_entry<'a>(
    entry: &'a ServerConfigurationDirectiveEntry,
    ctx: &impl Variables,
) -> Option<MapRule<'a>> {
    let [source, destination] = entry.args.as_slice() else {
        return None;
    };

    let source = SourceString::from_value(source)?;
    let destination = destination.as_str()?.to_string();

    let block = entry.children.as_ref()?;
    let (entries, default) = parse_map_block(block, ctx);

    Some(MapRule {
        source,
        destination,
        entries,
        default,
    })
}

fn parse_map_block(
    block: &ServerConfigurationBlock,
    ctx: &impl Variables,
) -> (Vec<MapEntry>, Option<String>) {
    let mut entries = Vec::new();
    let default = block
        .directives
        .get(MapBlockDirective::Default.name())
        .and_then(|default_entries| default_entries.first())
        .and_then(|entry| entry.args.first())
        .and_then(|v| v.as_string_with_interpolations(ctx));

    // FIXME: the validator accepts interpolated `exact` and `regex` patterns and results, and the
    // docs say values may be interpolated, but `as_str` returns `None` for them, so such entries
    // are dropped silently.
    if let Some(exact_entries) = block.directives.get(MapBlockDirective::Exact.name()) {
        for entry in exact_entries {
            if let [key, value] = entry.args.as_slice()
                && let (Some(key), Some(value)) = (key.as_str(), value.as_str())
            {
                if key.contains('*') {
                    if let Ok(regex) = Regex::new(&wildcard_to_regex(key)) {
                        entries.push(MapEntry::Wildcard {
                            regex,
                            value: value.to_string(),
                        });
                    }
                } else {
                    entries.push(MapEntry::Exact {
                        key: key.to_string(),
                        value: value.to_string(),
                    });
                }
            }
        }
    }

    if let Some(regex_entries) = block.directives.get(MapBlockDirective::Regex.name()) {
        for entry in regex_entries {
            if let [pattern, value, ..] = entry.args.as_slice()
                && let (Some(pattern), Some(value)) = (pattern.as_str(), value.as_str())
            {
                let case_insensitive = entry
                    .children
                    .as_ref()
                    .is_some_and(|children| children.get_flag("case_insensitive"));

                let regex_result = RegexBuilder::new(pattern)
                    .case_insensitive(case_insensitive)
                    .build();

                if let Ok(regex) = regex_result {
                    entries.push(MapEntry::Regex {
                        regex,
                        value: value.to_string(),
                    });
                }
            }
        }
    }

    (entries, default)
}

/// `*` matches any characters (`.*`), every other character matches itself, and the regex is
/// anchored to the whole input.
fn wildcard_to_regex(pattern: &str) -> String {
    let mut result = String::new();
    for c in pattern.chars() {
        match c {
            '*' => result.push_str(".*"),
            '\\' | '.' | '+' | '?' | '^' | '$' | '(' | ')' | '[' | ']' | '{' | '}' | '|' => {
                result.push('\\');
                result.push(c);
            }
            _ => result.push(c),
        }
    }

    format!("^{result}$")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard_matches_whole_input_with_literal_metacharacters() {
        let regex = Regex::new(&wildcard_to_regex("/a.b/*")).unwrap();
        assert!(regex.is_match("/a.b/c/d"));
        assert!(!regex.is_match("/axb/c"));
        assert!(!regex.is_match("x/a.b/c"));
    }

    #[test]
    fn map_block_directive_names_round_trip() {
        assert_eq!(
            MapBlockDirective::ALL
                .map(MapBlockDirective::name)
                .join(", "),
            "default, exact, regex"
        );
        for directive in MapBlockDirective::ALL {
            assert_eq!(
                MapBlockDirective::try_from(directive.name())
                    .map(MapBlockDirective::name)
                    .ok(),
                Some(directive.name())
            );
        }
        std::assert_matches!(
            MapBlockDirective::try_from("prefix").map(MapBlockDirective::name),
            Err(UnknownMapBlockDirective)
        );
    }
}
