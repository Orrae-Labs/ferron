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
    pub rules: Vec<ReplaceRule>,
    pub preserve_last_modified: bool,
    pub mime_filter: MimeFilter,
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum MimeFilter {
    Any,
    Only(Vec<String>),
}

impl MimeFilter {
    pub(crate) fn matches(&self, mime_type: &str) -> bool {
        match self {
            Self::Any => true,
            Self::Only(mime_types) => mime_types.iter().any(|filter| filter == mime_type),
        }
    }
}

impl ReplaceConfig {
    pub(crate) fn from_config(config: &LayeredConfiguration) -> Self {
        let rules = parse_replace_rules(config);
        let preserve_last_modified = config.get_flag("replace_last_modified", true);
        let mime_filter = parse_replace_filter_types(config);

        Self {
            rules,
            preserve_last_modified,
            mime_filter,
        }
    }

    pub(crate) fn from_http_context(ctx: &HttpContext) -> Self {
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
    } else if filter_types.is_empty() {
        MimeFilter::Only(vec![DEFAULT_FILTER_TYPE.to_string()])
    } else {
        MimeFilter::Only(filter_types.into_iter().map(str::to_string).collect())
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
        ReplaceConfig::from_config(&config).mime_filter
    }

    // Requirement (docs): with no `replace_filter_types`, only `text/html` is modified.
    #[test]
    fn filter_types_default_to_text_html() {
        let mime_filter = mime_filter_for(&[]);
        assert_eq!(mime_filter, MimeFilter::Only(vec!["text/html".to_string()]));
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
            MimeFilter::Only(vec![
                "text/html".to_string(),
                "text/css".to_string(),
                "application/javascript".to_string(),
            ])
        );
        assert!(mime_filter.matches("text/css"));
        assert!(mime_filter.matches("application/javascript"));
        assert!(!mime_filter.matches("application/json"));
    }
}
