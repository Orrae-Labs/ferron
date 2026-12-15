//! Configuration parsing for `replace`, `replace_last_modified`, and `replace_filter_types` directives.

use ferron_core::config::layer::LayeredConfiguration;
use ferron_http::HttpContext;

const DEFAULT_FILTER_TYPE: &str = "text/html";
const ANY_FILTER_TYPE: &str = "*";

/// A single replace rule for string replacement in response bodies.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ReplaceRule {
    pub searched: Vec<u8>,
    pub replacement: Vec<u8>,
    pub once: bool,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ReplaceConfig {
    pub rules: ReplaceRules,
    pub preserve_last_modified: bool,
    pub mime_filter: MimeFilter,
}

/// At least one rule.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ReplaceRules(Vec<ReplaceRule>);

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[derive(Debug)]
pub(crate) struct NoReplaceRules;

impl TryFrom<Vec<ReplaceRule>> for ReplaceRules {
    type Error = NoReplaceRules;

    fn try_from(rules: Vec<ReplaceRule>) -> Result<Self, Self::Error> {
        if rules.is_empty() {
            Err(NoReplaceRules)
        } else {
            Ok(Self(rules))
        }
    }
}

impl IntoIterator for ReplaceRules {
    type Item = ReplaceRule;
    type IntoIter = std::vec::IntoIter<ReplaceRule>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.into_iter()
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MimeFilter {
    Any,
    Only(MimeTypes),
}

impl MimeFilter {
    pub(crate) fn matches(&self, mime_type: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Only(mime_types) => mime_types.contains(mime_type),
        }
    }
}

/// At least one MIME type.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct MimeTypes {
    first: String,
    rest: Vec<String>,
}

impl MimeTypes {
    pub(crate) const fn new(first: String, rest: Vec<String>) -> Self {
        Self { first, rest }
    }

    fn contains(&self, mime_type: &str) -> bool {
        self.first == mime_type || self.rest.iter().any(|filter| filter == mime_type)
    }
}

impl ReplaceConfig {
    /// Returns `None` when the configuration has no usable `replace` rule.
    pub(crate) fn from_config(config: &LayeredConfiguration) -> Option<Self> {
        let rules = ReplaceRules::try_from(parse_replace_rules(config)).ok()?;
        let preserve_last_modified = config.get_flag("replace_last_modified", true);
        let mime_filter = parse_replace_filter_types(config);

        Some(Self {
            rules,
            preserve_last_modified,
            mime_filter,
        })
    }

    pub(crate) fn from_http_context(ctx: &HttpContext) -> Option<Self> {
        Self::from_config(&ctx.configuration)
    }
}

fn parse_replace_rules(config: &LayeredConfiguration) -> Vec<ReplaceRule> {
    let mut rules = Vec::new();
    let entries = config.get_entries("replace", true);

    for entry in &entries {
        let [searched, replacement, ..] = entry.args.as_slice() else {
            continue;
        };
        let (Some(searched), Some(replacement)) = (searched.as_str(), replacement.as_str()) else {
            continue;
        };

        let once = entry
            .children
            .as_ref()
            .is_some_and(|children| children.get_flag("once"));

        rules.push(ReplaceRule {
            searched: searched.as_bytes().to_vec(),
            replacement: replacement.as_bytes().to_vec(),
            once,
        });
    }

    rules
}

fn parse_replace_filter_types(config: &LayeredConfiguration) -> MimeFilter {
    let entries = config.get_entries("replace_filter_types", true);
    let filter_types: Vec<&str> = entries
        .iter()
        .flat_map(|entry| entry.args.iter().filter_map(|arg| arg.as_str()))
        .collect();

    if filter_types.contains(&ANY_FILTER_TYPE) {
        MimeFilter::Any
    } else {
        let mut types = filter_types.into_iter().map(str::to_string);
        let first = types
            .next()
            .unwrap_or_else(|| DEFAULT_FILTER_TYPE.to_string());
        MimeFilter::Only(MimeTypes::new(first, types.collect()))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferron_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };
    use rustc_hash::FxHashMap;

    use super::*;

    fn mime_filter_for(filter_types: &[&[&str]]) -> MimeFilter {
        let mut directives = FxHashMap::default();
        if !filter_types.is_empty() {
            let entries = filter_types
                .iter()
                .map(|args| ServerConfigurationDirectiveEntry {
                    args: args
                        .iter()
                        .map(|arg| ServerConfigurationValue::String((*arg).to_string(), None))
                        .collect(),
                    children: None,
                    span: None,
                })
                .collect();
            directives.insert("replace_filter_types".to_string(), entries);
        }
        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: FxHashMap::default(),
            span: None,
        }));
        parse_replace_filter_types(&config)
    }

    #[test]
    fn replace_rules_refuse_an_empty_list() {
        std::assert_matches!(
            ReplaceRules::try_from(Vec::new()).err(),
            Some(NoReplaceRules)
        );
        let rules = ReplaceRules::try_from(vec![ReplaceRule {
            searched: b"a".to_vec(),
            replacement: b"b".to_vec(),
            once: false,
        }])
        .unwrap();
        assert_eq!(rules.into_iter().count(), 1);
    }

    // Requirement: a `replace` entry without a string search and replacement yields no rule, so
    // the stage stores no state for the request.
    #[test]
    fn config_without_a_usable_rule_is_none() {
        let mut directives = FxHashMap::default();
        directives.insert(
            "replace".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![ServerConfigurationValue::String("only".to_string(), None)],
                children: None,
                span: None,
            }],
        );
        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: FxHashMap::default(),
            span: None,
        }));
        assert!(ReplaceConfig::from_config(&config).is_none());
    }

    // Requirement (docs): with no `replace_filter_types`, only `text/html` is modified.
    #[test]
    fn filter_types_default_to_text_html() {
        let mime_filter = mime_filter_for(&[]);
        assert_eq!(
            mime_filter,
            MimeFilter::Only(MimeTypes::new("text/html".to_string(), Vec::new()))
        );
        assert!(mime_filter.matches("text/html"));
        assert!(!mime_filter.matches("application/json"));
    }

    // Requirement (docs): `*` processes every response, also when listed beside other types.
    #[test]
    fn star_filter_type_matches_every_type() {
        let mime_filter = mime_filter_for(&[&["text/css"], &["*"]]);
        assert_eq!(mime_filter, MimeFilter::Any);
        assert!(mime_filter.matches("application/json"));
    }

    // Requirement (docs): replacement is limited to the listed types, across all directives.
    #[test]
    fn listed_filter_types_match_only_those_types() {
        let mime_filter =
            mime_filter_for(&[&["text/html", "text/css"], &["application/javascript"]]);
        assert_eq!(
            mime_filter,
            MimeFilter::Only(MimeTypes::new(
                "text/html".to_string(),
                vec!["text/css".to_string(), "application/javascript".to_string(),]
            ))
        );
        assert!(mime_filter.matches("text/css"));
        assert!(mime_filter.matches("application/javascript"));
        assert!(!mime_filter.matches("application/json"));
    }
}
