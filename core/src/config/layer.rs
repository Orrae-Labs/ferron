//! Layered configuration support for hierarchical configuration inheritance.
//!
//! A [`LayeredConfiguration`] merges multiple
//! [`ServerConfigurationBlock`](crate::config::ServerConfigurationBlock)s with override semantics: the last added
//! layer has the highest priority. This supports the configuration
//! hierarchy where:
//!
//! - Global directives provide defaults.
//! - Protocol-level directives override globals.
//! - Host-level directives override protocol-level.
//!
//! # Example
//!
//! ```ignore
//! use std::sync::Arc;
//! use ferron_core::config::layer::LayeredConfiguration;
//!
//! let mut layered = LayeredConfiguration::new();
//! layered.add_layer(Arc::new(global_block));   // lowest priority
//! layered.add_layer(Arc::new(host_block));     // highest priority
//!
//! // "root" resolves from host_block if present, otherwise global_block
//! let root = layered.get_value("root", true)
//!     .and_then(|v| v.as_str());
//! ```

use std::sync::{Arc, LazyLock};

static EMPTY_LAYERS: LazyLock<Arc<Vec<Arc<crate::config::ServerConfigurationBlock>>>> =
    LazyLock::new(|| Arc::new(Vec::new()));

/// A configuration composed of multiple layers for inheritance.
///
/// Layers are stored in order and searched in reverse (last added first) to
/// implement override semantics. This supports configuration hierarchies
/// where more specific layers override less specific ones.
///
/// # Example
///
/// ```ignore
/// use std::sync::Arc;
/// use ferron_core::config::layer::LayeredConfiguration;
///
/// let mut layered = LayeredConfiguration::new();
/// layered.add_layer(Arc::new(global_block));
/// layered.add_layer(Arc::new(host_block));
///
/// let root = layered.get_value("root", true)
///     .and_then(|v| v.as_str());
/// ```
// FIXME: the build order (global layers, `mark_end_of_global_layers`, host
// layers, `mark_current_skip_noinherit`, nested layers) is an implicit state
// machine kept by call order, with `usize::MAX` as the "not marked" value,
// and `layers` is public, so modules read `.first()` and `.last()` past the
// inherit rules. Build it through a typestate builder and make `layers`
// private.
#[derive(Clone)]
pub struct LayeredConfiguration {
    /// Configuration layers, searched in reverse order
    pub layers: Arc<Vec<Arc<crate::config::ServerConfigurationBlock>>>,
    /// Layer index to start skipping no-inherit rules.
    skip_noinherit_from: usize,
    /// Number of leading layers that belong to global scope.
    ///
    /// Global layers stay inheritable even when `inherit` is `false`; that
    /// flag only cuts less-specific *host* layers (for example the wildcard
    /// `*` host underneath a named host).
    global_layer_count: usize,
}

impl Default for LayeredConfiguration {
    #[inline]
    fn default() -> Self {
        Self {
            layers: EMPTY_LAYERS.clone(),
            skip_noinherit_from: usize::MAX,
            global_layer_count: 0,
        }
    }
}

impl LayeredConfiguration {
    #[inline]
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark the current layer index to skip no-inherit rules.
    #[inline]
    pub fn mark_current_skip_noinherit(&mut self) {
        self.skip_noinherit_from = self.layers.len();
    }

    /// Mark the layers added so far as global-scope layers.
    ///
    /// The resolver calls this after adding the global configuration block
    /// and before adding host layers, so that `inherit = false` lookups still
    /// fall back to global defaults while skipping less-specific host layers.
    #[inline]
    pub fn mark_end_of_global_layers(&mut self) {
        self.global_layer_count = self.layers.len();
    }

    /// Add a configuration layer.
    ///
    /// New layers are appended to the end and have higher priority than
    /// previously added layers when `inherit` is `true`.
    #[inline]
    pub fn add_layer(&mut self, layer: Arc<crate::config::ServerConfigurationBlock>) {
        Arc::make_mut(&mut self.layers).push(layer);
    }

    /// Get all entries for a directive across layers.
    ///
    /// # Arguments
    ///
    /// * `directive` -- The directive name to search for.
    /// * `inherit` -- If `true`, search all layers in reverse order (highest
    ///   priority first). If `false`, search the host chain (the matched host
    ///   plus nested `location`/`if` layers) and then global-scope layers,
    ///   skipping less-specific host layers such as the wildcard `*` host.
    ///
    /// # Returns
    ///
    /// A vector of all matching entries, with higher-priority (more recent) layers first.
    #[inline]
    #[must_use]
    pub fn get_entries<'a>(
        &'a self,
        directive: &str,
        inherit: bool,
    ) -> Vec<&'a crate::config::ServerConfigurationDirectiveEntry> {
        self.effective_layers(inherit)
            .filter_map(|layer| layer.directives.get(directive))
            .flatten()
            .collect()
    }

    /// Get entries for a directive from the host chain only.
    ///
    /// This covers the matched host plus nested `location`/`if` layers,
    /// excluding both less-specific host layers and global-scope layers.
    /// It mirrors the layers a `get_*` call with `inherit = false` checks,
    /// minus the global-scope fallback.
    #[inline]
    #[must_use]
    pub fn get_host_chain_entries<'a>(
        &'a self,
        directive: &str,
    ) -> Vec<&'a crate::config::ServerConfigurationDirectiveEntry> {
        self.layers
            .iter()
            .skip(self.host_chain_start().unwrap_or(0))
            .rev()
            .filter_map(|layer| layer.directives.get(directive))
            .flatten()
            .collect()
    }

    /// Get the first entry for a directive across layers.
    ///
    /// Returns the highest-priority matching entry, or `None` if not found.
    /// When `inherit` is `false`, only the host chain (matched host plus
    /// nested layers) and global-scope layers are checked; less-specific
    /// host layers are skipped.
    #[inline]
    #[must_use]
    pub fn get_entry<'a>(
        &'a self,
        directive: &str,
        inherit: bool,
    ) -> Option<&'a crate::config::ServerConfigurationDirectiveEntry> {
        self.effective_layers(inherit).find_map(|layer| {
            layer
                .directives
                .get(directive)
                .and_then(|entries| entries.last())
        })
    }

    /// Get the first value for a directive across layers.
    ///
    /// Returns the first argument of the highest-priority matching entry.
    /// When `inherit` is `false`, only the host chain (matched host plus
    /// nested layers) and global-scope layers are checked; less-specific
    /// host layers are skipped.
    #[inline]
    #[must_use]
    pub fn get_value(
        &self,
        directive: &str,
        inherit: bool,
    ) -> Option<&crate::config::ServerConfigurationValue> {
        self.effective_layers(inherit).find_map(|layer| {
            layer
                .directives
                .get(directive)
                .and_then(|entries| entries.last())
                .and_then(|entry| entry.args.first())
        })
    }

    /// Get the first value for a directive nested inside a named sub-block.
    ///
    /// Each layer stores its directives as a flat map, so a directive written
    /// inside a block (for example `http { options_allowed_methods }`) is not
    /// visible to [`get_value`](Self::get_value). This helper looks inside
    /// `sub_block` while keeping the same layer precedence and inheritance
    /// rules as `get_value`.
    ///
    /// # Arguments
    ///
    /// * `sub_block` -- Name of the block that holds the directive, for example `http`.
    /// * `directive` -- The directive name to search for inside that block.
    /// * `inherit` -- Same meaning as in [`get_value`](Self::get_value).
    #[inline]
    #[must_use]
    pub fn get_nested_value(
        &self,
        sub_block: &str,
        directive: &str,
        inherit: bool,
    ) -> Option<&crate::config::ServerConfigurationValue> {
        fn nested<'a>(
            layer: &'a Arc<crate::config::ServerConfigurationBlock>,
            sub_block: &str,
            directive: &str,
        ) -> Option<&'a crate::config::ServerConfigurationValue> {
            layer
                .directives
                .get(sub_block)
                .and_then(|entries| entries.last())
                .and_then(|entry| entry.children.as_ref())
                .and_then(|children| children.directives.get(directive))
                .and_then(|entries| entries.last())
                .and_then(|entry| entry.args.first())
        }

        self.effective_layers(inherit)
            .find_map(|layer| nested(layer, sub_block, directive))
    }

    /// Get a directive as a boolean flag across layers.
    ///
    /// Returns `true` if the directive is present and its first argument is
    /// a boolean with value `true`, or if the directive is present with no
    /// arguments. Returns `false` if the directive is absent.
    /// When `inherit` is `false`, only the host chain (matched host plus
    /// nested layers) and global-scope layers are checked; less-specific
    /// host layers are skipped.
    #[inline]
    #[must_use]
    pub fn get_flag(&self, directive: &str, inherit: bool) -> bool {
        self.get_entry(directive, inherit)
            .is_some_and(crate::config::ServerConfigurationDirectiveEntry::get_flag)
    }

    /// The layers a lookup visits, highest priority first.
    ///
    /// With `inherit`, that is every layer. Without it, the walk stops at
    /// the matched host layer (the one below the `mark_current_skip_noinherit`
    /// index) and then continues with the global-scope layers.
    // FIXME: when both marks are set with no host layer between them (no
    // host matched), the host chain starts at the last global layer, which
    // the global fallback then yields again, so `get_entries(_, false)`
    // returns that layer's entries twice.
    fn effective_layers(
        &self,
        inherit: bool,
    ) -> impl Iterator<Item = &Arc<crate::config::ServerConfigurationBlock>> {
        let (chain_start, global_fallback_count) = match (inherit, self.host_chain_start()) {
            (false, Some(host_layer)) => (host_layer, self.global_layer_count),
            (true, _) | (false, None) => (0, 0),
        };
        self.layers
            .iter()
            .skip(chain_start)
            .rev()
            .chain(self.layers.iter().take(global_fallback_count).rev())
    }

    /// Index of the matched host layer, where a lookup without inheritance
    /// stops walking down. `None` when no layer sits below the
    /// `mark_current_skip_noinherit` index.
    fn host_chain_start(&self) -> Option<usize> {
        self.skip_noinherit_from
            .min(self.layers.len())
            .checked_sub(1)
    }
}

#[cfg(test)]
mod tests {
    use super::LayeredConfiguration;
    use crate::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };
    use rustc_hash::FxHashMap;
    use std::sync::Arc;

    fn make_block(directives: Vec<(&str, Vec<&str>)>) -> ServerConfigurationBlock {
        let mut map = FxHashMap::default();
        for (name, args) in directives {
            let entry = ServerConfigurationDirectiveEntry {
                args: args
                    .into_iter()
                    .map(|s| ServerConfigurationValue::String(s.into(), None))
                    .collect(),
                children: None,
                span: None,
            };
            map.entry(name.to_string())
                .or_insert_with(Vec::new)
                .push(entry);
        }
        ServerConfigurationBlock {
            directives: Arc::new(map),
            matchers: FxHashMap::default(),
            span: None,
        }
    }

    fn make_nested_block(
        sub_block: &str,
        directives: Vec<(&str, &str)>,
    ) -> ServerConfigurationBlock {
        let children = make_block(
            directives
                .into_iter()
                .map(|(name, value)| (name, vec![value]))
                .collect(),
        );
        let entry = ServerConfigurationDirectiveEntry {
            args: Vec::new(),
            children: Some(children),
            span: None,
        };
        let mut map = FxHashMap::default();
        map.insert(sub_block.to_string(), vec![entry]);
        ServerConfigurationBlock {
            directives: Arc::new(map),
            matchers: FxHashMap::default(),
            span: None,
        }
    }

    fn first_args<'a>(entries: &[&'a ServerConfigurationDirectiveEntry]) -> Vec<&'a str> {
        entries
            .iter()
            .filter_map(|entry| {
                entry
                    .args
                    .first()
                    .and_then(ServerConfigurationValue::as_str)
            })
            .collect()
    }

    fn flag_block(name: &str, value: Option<bool>) -> ServerConfigurationBlock {
        let mut map = FxHashMap::default();
        map.insert(
            name.to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: value
                    .map(|value| ServerConfigurationValue::Boolean(value, None))
                    .into_iter()
                    .collect(),
                children: None,
                span: None,
            }],
        );
        ServerConfigurationBlock {
            directives: Arc::new(map),
            matchers: FxHashMap::default(),
            span: None,
        }
    }

    /// Resolver layers: [global, wildcard `*`, specific host, location].
    fn resolver_layers(
        global: ServerConfigurationBlock,
        wildcard: ServerConfigurationBlock,
        host: ServerConfigurationBlock,
        location: ServerConfigurationBlock,
    ) -> LayeredConfiguration {
        let mut layered = LayeredConfiguration::new();
        layered.add_layer(Arc::new(global));
        layered.mark_end_of_global_layers();
        layered.add_layer(Arc::new(wildcard));
        layered.add_layer(Arc::new(host));
        layered.mark_current_skip_noinherit();
        layered.add_layer(Arc::new(location));
        layered
    }

    // Requirement: a repeated directive is listed from every layer a lookup
    // visits, highest priority first, each entry once; without inheritance
    // the wildcard host is skipped and the global layer still applies.
    #[test]
    fn repeated_directive_lists_each_visited_layer_once() {
        let layered = resolver_layers(
            make_block(vec![("header", vec!["global"])]),
            make_block(vec![("header", vec!["wildcard"])]),
            make_block(vec![("header", vec!["host"])]),
            make_block(vec![("header", vec!["location"])]),
        );

        assert_eq!(
            first_args(&layered.get_entries("header", false)),
            ["location", "host", "global"]
        );
        assert_eq!(
            first_args(&layered.get_entries("header", true)),
            ["location", "host", "wildcard", "global"]
        );
    }

    // Requirement: `get_entry` returns the last entry of the highest-priority
    // layer that has the directive, under the same layer rules as `get_entries`.
    #[test]
    fn get_entry_follows_the_inheritance_rules() {
        let layered = resolver_layers(
            make_block(vec![("root", vec!["/global"])]),
            make_block(vec![("proxy", vec!["http://wildcard/"])]),
            make_block(vec![("root", vec!["/first"]), ("root", vec!["/second"])]),
            make_block(vec![]),
        );

        assert_eq!(
            layered
                .get_entry("root", false)
                .and_then(|entry| entry.args.first())
                .and_then(ServerConfigurationValue::as_str),
            Some("/second")
        );
        assert!(layered.get_entry("proxy", false).is_none());
        assert_eq!(
            layered
                .get_entry("proxy", true)
                .and_then(|entry| entry.args.first())
                .and_then(ServerConfigurationValue::as_str),
            Some("http://wildcard/")
        );
        assert!(layered.get_entry("missing", true).is_none());
    }

    // Requirement: a flag is the boolean argument of the entry `get_entry`
    // finds, `true` when that entry has no argument, `false` when absent.
    #[test]
    fn get_flag_reads_the_entry_get_entry_finds() {
        let layered = resolver_layers(
            flag_block("global_flag", Some(true)),
            flag_block("wildcard_flag", Some(true)),
            flag_block("host_flag", Some(false)),
            flag_block("bare_flag", None),
        );

        assert!(layered.get_flag("global_flag", false));
        assert!(!layered.get_flag("wildcard_flag", false));
        assert!(layered.get_flag("wildcard_flag", true));
        assert!(!layered.get_flag("host_flag", false));
        assert!(layered.get_flag("bare_flag", false));
        assert!(!layered.get_flag("missing", true));
    }

    #[test]
    fn get_nested_value_finds_directive_inside_sub_block() {
        let block = make_nested_block("http", vec![("timeout", "42s")]);

        let mut layered = LayeredConfiguration::new();
        layered.add_layer(Arc::new(block));

        assert_eq!(
            layered
                .get_nested_value("http", "timeout", true)
                .and_then(|value| value.as_str()),
            Some("42s")
        );
        // A flat lookup cannot see nested directives.
        assert!(layered.get_value("timeout", true).is_none());
    }

    #[test]
    fn get_nested_value_prefers_highest_priority_layer() {
        let global = make_nested_block("http", vec![("timeout", "42s")]);
        let host = make_nested_block("http", vec![("protocols", "h1")]);

        let mut layered = LayeredConfiguration::new();
        layered.add_layer(Arc::new(global));
        layered.mark_end_of_global_layers();
        layered.add_layer(Arc::new(host));
        layered.mark_current_skip_noinherit();

        // The host does not set `timeout`, so the global value applies.
        assert_eq!(
            layered
                .get_nested_value("http", "timeout", false)
                .and_then(|value| value.as_str()),
            Some("42s")
        );
        assert_eq!(
            layered
                .get_nested_value("http", "protocols", false)
                .and_then(|value| value.as_str()),
            Some("h1")
        );
        assert!(layered.get_nested_value("http", "missing", false).is_none());
    }

    #[test]
    fn get_nested_value_higher_priority_layer_overrides() {
        let global = make_nested_block("http", vec![("timeout", "42s")]);
        let host = make_nested_block("http", vec![("timeout", "5s")]);

        let mut layered = LayeredConfiguration::new();
        layered.add_layer(Arc::new(global));
        layered.mark_end_of_global_layers();
        layered.add_layer(Arc::new(host));
        layered.mark_current_skip_noinherit();

        assert_eq!(
            layered
                .get_nested_value("http", "timeout", false)
                .and_then(|value| value.as_str()),
            Some("5s")
        );
    }

    #[test]
    fn get_value_prefers_last_entry_in_highest_priority_layer() {
        let low = make_block(vec![("root", vec!["/srv/low"])]);
        let high = make_block(vec![
            ("root", vec!["/srv/high-initial"]),
            ("root", vec!["/srv/high-final"]),
        ]);

        let mut layered = LayeredConfiguration::new();
        layered.add_layer(Arc::new(low));
        layered.add_layer(Arc::new(high));

        assert_eq!(
            layered
                .get_value("root", true)
                .and_then(|value| value.as_str()),
            Some("/srv/high-final")
        );
    }

    #[test]
    fn get_value_without_inheritance_only_checks_highest_priority_layer() {
        let low = make_block(vec![("root", vec!["/srv/low"])]);
        let high = make_block(vec![]);

        let mut layered = LayeredConfiguration::new();
        layered.add_layer(Arc::new(low));
        layered.add_layer(Arc::new(high));

        assert!(layered.get_value("root", false).is_none());
        assert_eq!(
            layered
                .get_value("root", true)
                .and_then(|value| value.as_str()),
            Some("/srv/low")
        );
    }

    #[test]
    fn noinherit_false_skips_generic_hosts_but_keeps_host_chain() {
        // Simulates resolver layers: [global, wildcard `*`, specific host, location].
        let global = make_block(vec![("global_only", vec!["yes"])]);
        let wildcard = make_block(vec![("proxy", vec!["http://127.0.0.1:3001/"])]);
        let host = make_block(vec![("root", vec!["wwwroot"])]);
        let location = make_block(vec![("index", vec!["index.html"])]);

        let mut layered = LayeredConfiguration::new();
        layered.add_layer(Arc::new(global));
        layered.mark_end_of_global_layers();
        layered.add_layer(Arc::new(wildcard));
        layered.add_layer(Arc::new(host));
        layered.mark_current_skip_noinherit();
        layered.add_layer(Arc::new(location));

        // Host-isolated lookups must not leak the wildcard `proxy` into the named host.
        assert!(layered.get_entries("proxy", false).is_empty());
        assert_eq!(
            first_args(&layered.get_entries("proxy", true)),
            ["http://127.0.0.1:3001/"]
        );
        // Host-chain lookups still see the specific host and its locations.
        assert_eq!(first_args(&layered.get_entries("root", false)), ["wwwroot"]);
        assert_eq!(
            first_args(&layered.get_entries("index", false)),
            ["index.html"]
        );
        // Global-scope defaults still apply when `inherit` is `false`.
        assert_eq!(
            first_args(&layered.get_entries("global_only", false)),
            ["yes"]
        );
        assert_eq!(
            first_args(&layered.get_host_chain_entries("root")),
            ["wwwroot"]
        );
        assert!(layered.get_host_chain_entries("global_only").is_empty());
        assert!(layered.get_host_chain_entries("proxy").is_empty());
    }
}
