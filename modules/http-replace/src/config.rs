//! Configuration parsing for `replace`, `replace_last_modified`, and `replace_filter_types` directives.

use ferron_core::config::layer::LayeredConfiguration;
use ferron_http::HttpContext;

const DEFAULT_FILTER_TYPE: &str = "text/html";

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
    pub filter_types: Vec<String>,
}

impl ReplaceConfig {
    pub(crate) fn from_config(config: &LayeredConfiguration) -> Self {
        let rules = parse_replace_rules(config);
        let preserve_last_modified = config.get_flag("replace_last_modified", true);
        let filter_types = parse_replace_filter_types(config);

        Self {
            rules,
            preserve_last_modified,
            filter_types,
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
        if entry.args.len() < 2 {
            continue;
        }

        let searched = match entry.args.first().and_then(|v| v.as_str()) {
            Some(s) => s.as_bytes().to_vec(),
            None => continue,
        };

        let replacement = match entry.args.get(1).and_then(|v| v.as_str()) {
            Some(s) => s.as_bytes().to_vec(),
            None => continue,
        };

        let once = entry
            .children
            .as_ref()
            .is_some_and(|children| children.get_flag("once"));

        rules.push(ReplaceRule {
            searched,
            replacement,
            once,
        });
    }

    rules
}

fn parse_replace_filter_types(config: &LayeredConfiguration) -> Vec<String> {
    let mut filter_types = Vec::new();
    let entries = config.get_entries("replace_filter_types", true);

    for entry in &entries {
        for arg in &entry.args {
            if let Some(mime_type) = arg.as_str() {
                filter_types.push(mime_type.to_string());
            }
        }
    }

    if filter_types.is_empty() {
        filter_types.push(DEFAULT_FILTER_TYPE.to_string());
    }

    filter_types
}
