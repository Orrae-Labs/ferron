use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationMatcherExpr,
};
use rustc_hash::FxHashMap;

/// Named and default host configurations for a given IP scope.
///
/// Separating the default host from named hosts enables:
/// - Zero-allocation lookups via `HashMap::get(hostname)` using `&str` (Borrow)
/// - Cheap `Arc::clone` instead of deep cloning on every request
#[derive(Debug, Clone, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct HostConfigs {
    /// Default host config (for `host None` / `_` block)
    pub default_host: Option<Arc<PreparedHostConfigurationBlock>>,
    /// Named host configs, keyed by hostname
    pub named_hosts: HashMap<String, Arc<PreparedHostConfigurationBlock>>,
}

impl HostConfigs {
    #[cfg(test)]
    #[inline]
    pub(super) fn new() -> Self {
        Self::default()
    }

    /// Insert a host configuration (None hostname = default)
    #[inline]
    pub(super) fn insert(
        &mut self,
        hostname: Option<String>,
        config: Arc<PreparedHostConfigurationBlock>,
    ) {
        match hostname {
            Some(name) => {
                self.named_hosts.insert(name, config);
            }
            None => {
                self.default_host = Some(config);
            }
        }
    }
}

pub(super) type PreparedConfiguration = HashMap<Option<IpAddr>, HostConfigs>;

#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PreparedHostConfigurationBlock {
    pub directives: Arc<FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>>>,
    pub matches: Vec<PreparedHostConfigurationMatch>,
    pub error_config: Vec<PreparedHostConfigurationErrorConfig>,
}

impl TryFrom<ServerConfigurationBlock> for PreparedHostConfigurationBlock {
    type Error = Box<dyn std::error::Error>;

    #[inline]
    fn try_from(value: ServerConfigurationBlock) -> Result<Self, Self::Error> {
        prepare_host_block(value)
    }
}

#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PreparedHostConfigurationMatch {
    pub matcher: PreparedHostConfigurationMatcher,
    pub config: Arc<PreparedHostConfigurationBlock>,
}

#[derive(Eq, PartialEq, Ord, PartialOrd, Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum PreparedHostConfigurationMatcher {
    Location(String),
    IfConditional(Vec<ServerConfigurationMatcherExpr>),
    IfNotConditional(Vec<ServerConfigurationMatcherExpr>),
}

/// Builds a conditional matcher from the expressions of a named matcher.
type MakeConditionalMatcher =
    fn(Vec<ServerConfigurationMatcherExpr>) -> PreparedHostConfigurationMatcher;

#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct PreparedHostConfigurationErrorConfig {
    pub error_code: Option<u16>,
    pub config: PreparedHostConfigurationBlock,
}

/// Prepares every host block of a port, grouped by IP scope and hostname.
///
/// # Errors
///
/// Returns an error if a `location`, `if`, `if_not` or `handle_error`
/// directive has no block, an `if`/`if_not` names an undefined matcher, or a
/// `handle_error` code is outside `0..=65535`.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn prepare_host_config(
    port: ferron_core::config::ServerConfigurationPort,
) -> Result<PreparedConfiguration, Box<dyn std::error::Error>> {
    let mut result: PreparedConfiguration = PreparedConfiguration::new();
    for host in port.hosts {
        let ip = host.0.ip;
        let hostname = host.0.host;
        let config = host.1;

        let prepared_config = Arc::new(prepare_host_block(config)?);

        result
            .entry(ip)
            .or_default()
            .insert(hostname, prepared_config);
    }
    Ok(result)
}

/// Merges `other` into `target`: directive entries are appended per name,
/// nested matches and error configurations are appended.
fn merge_block_into(
    target: &mut PreparedHostConfigurationBlock,
    other: &PreparedHostConfigurationBlock,
) {
    let mut new_directives = (*target.directives).clone();
    for (k, v) in other.directives.iter() {
        new_directives
            .entry(k.clone())
            .or_default()
            .extend(v.iter().cloned());
    }
    target.matches.extend(other.matches.iter().cloned());
    target
        .error_config
        .extend(other.error_config.iter().cloned());
    target.directives = Arc::new(new_directives);
}

/// Adds a match block, merging it into an earlier block with the same
/// matcher (duplicate `location`, `if` or `if_not` blocks).
fn push_or_merge_match(
    matches: &mut Vec<PreparedHostConfigurationMatch>,
    new_match: PreparedHostConfigurationMatch,
) {
    if let Some(existing) = matches.iter_mut().find(|m| m.matcher == new_match.matcher) {
        let mut merged = (*existing.config).clone();
        merge_block_into(&mut merged, &new_match.config);
        existing.config = Arc::new(merged);
    } else {
        matches.push(new_match);
    }
}

/// Prepares the child block of a `location`, `if`, `if_not` or
/// `handle_error` directive.
///
/// # Errors
///
/// Returns an error naming `directive` if the entry has no block, or the
/// error of preparing the block.
fn prepare_child_block(
    entry: ServerConfigurationDirectiveEntry,
    directive: &str,
) -> Result<PreparedHostConfigurationBlock, Box<dyn std::error::Error>> {
    prepare_host_block(
        entry
            .children
            .ok_or_else(|| anyhow::anyhow!("{directive} directive must have a block"))?,
    )
}

/// The error code a `handle_error` entry applies to, or `None` for all codes.
///
/// # Errors
///
/// Returns an error if the code is outside `0..=65535`.
fn handle_error_code(
    entry: &ServerConfigurationDirectiveEntry,
) -> Result<Option<u16>, Box<dyn std::error::Error>> {
    let Some(ferron_core::config::ServerConfigurationValue::Number(code, _)) = entry.args.first()
    else {
        return Ok(None);
    };
    let code = u16::try_from(*code)
        .map_err(|_| anyhow::anyhow!("Invalid error code {code} in `handle_error` directive"))?;
    Ok(Some(code))
}

#[inline]
fn prepare_host_block(
    config: ferron_core::config::ServerConfigurationBlock,
) -> Result<PreparedHostConfigurationBlock, Box<dyn std::error::Error>> {
    // Unwrap the Arc or clone if shared
    let mut directives = Arc::try_unwrap(config.directives).unwrap_or_else(|arc| (*arc).clone());

    let mut block = PreparedHostConfigurationBlock {
        directives: Arc::new(FxHashMap::default()), // Placeholder, will be set at the end
        matches: Vec::new(),
        error_config: Vec::new(),
    };

    // Matches (locations)
    for entry in directives.remove("location").unwrap_or_default() {
        if let Some(ferron_core::config::ServerConfigurationValue::String(location, _)) =
            entry.args.first()
        {
            let matcher = PreparedHostConfigurationMatcher::Location(location.clone());
            let config = Arc::new(prepare_child_block(entry, "Location")?);
            push_or_merge_match(
                &mut block.matches,
                PreparedHostConfigurationMatch { matcher, config },
            );
        }
    }

    // Matches (if and if_not conditionals)
    let conditionals: [(&str, MakeConditionalMatcher); 2] = [
        ("if", PreparedHostConfigurationMatcher::IfConditional),
        ("if_not", PreparedHostConfigurationMatcher::IfNotConditional),
    ];
    for (directive, make_matcher) in conditionals {
        for entry in directives.remove(directive).unwrap_or_default() {
            if let Some(ferron_core::config::ServerConfigurationValue::String(matcher_name, _)) =
                entry.args.first()
            {
                let exprs = config
                    .matchers
                    .get(matcher_name)
                    .cloned()
                    .ok_or_else(|| anyhow::anyhow!("Undefined matcher '{matcher_name}'"))?
                    .exprs;
                let matcher = make_matcher(exprs);
                let config = Arc::new(prepare_child_block(entry, &format!("`{directive}`"))?);
                push_or_merge_match(
                    &mut block.matches,
                    PreparedHostConfigurationMatch { matcher, config },
                );
            }
        }
    }

    // Error configs
    for entry in directives.remove("handle_error").unwrap_or_default() {
        let error_code = handle_error_code(&entry)?;
        let error_config = PreparedHostConfigurationErrorConfig {
            error_code,
            config: prepare_child_block(entry, "Error")?,
        };
        if let Some(existing) = block
            .error_config
            .iter_mut()
            .find(|e| e.error_code == error_code)
        {
            // Merge duplicate error configs
            merge_block_into(&mut existing.config, &error_config.config);
        } else {
            block.error_config.push(error_config);
        }
    }

    block.directives = Arc::new(directives);

    Ok(block)
}

#[cfg(test)]
mod tests;
