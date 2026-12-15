use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use anyhow::Context;
use ferron_core::config::adapter::ConfigurationAdapterError;
use ferron_core::config::{
    ServerConfiguration, ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
    ServerConfigurationHostFilters, ServerConfigurationInterpolatedStringPart,
    ServerConfigurationMatcher, ServerConfigurationMatcherExpr, ServerConfigurationMatcherOperand,
    ServerConfigurationMatcherOperator, ServerConfigurationPort, ServerConfigurationSpan,
    ServerConfigurationValue,
};
use ferronconf::{
    Block, Config, Directive, HostLabels, MatchBlock, Operand, Operator, SnippetBlock, Statement,
    StringPart, Value,
};

type GroupedPorts = BTreeMap<
    String,
    BTreeMap<Option<u16>, Vec<(ServerConfigurationHostFilters, ServerConfigurationBlock)>>,
>;

#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SourceStatement {
    statement: Statement,
    file: PathBuf,
}

#[derive(Clone, Copy)]
struct SnippetDefinition<'a> {
    name: &'a str,
    block: &'a Block,
    file: &'a Path,
}

#[derive(Default)]
struct ScopeDefinitions<'a> {
    matchers: FxHashMap<String, ServerConfigurationMatcher>,
    snippets: FxHashMap<&'a str, SnippetDefinition<'a>>,
}

struct TranslationScope<'p, 'a> {
    definitions: ScopeDefinitions<'a>,
    parent: Option<&'p Self>,
}

impl<'a> TranslationScope<'_, 'a> {
    fn snippet(&self, name: &str) -> Option<SnippetDefinition<'a>> {
        self.definitions
            .snippets
            .get(name)
            .copied()
            .or_else(|| self.parent.and_then(|parent| parent.snippet(name)))
    }

    fn visible_matchers(&self) -> FxHashMap<String, ServerConfigurationMatcher> {
        let mut matchers = self
            .parent
            .map_or_else(FxHashMap::default, Self::visible_matchers);
        matchers.extend(
            self.definitions
                .matchers
                .iter()
                .map(|(name, matcher)| (name.clone(), matcher.clone())),
        );
        matchers
    }
}

#[derive(Debug, Clone, Default)]
struct MergedBlock {
    directives: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>>,
    matchers: FxHashMap<String, ServerConfigurationMatcher>,
    span: Option<ServerConfigurationSpan>,
}

impl MergedBlock {
    #[inline]
    fn new(span: Option<ServerConfigurationSpan>) -> Self {
        Self {
            directives: FxHashMap::default(),
            matchers: FxHashMap::default(),
            span,
        }
    }

    #[inline]
    fn push_directive(
        &mut self,
        name: impl Into<String>,
        entry: ServerConfigurationDirectiveEntry,
    ) {
        self.directives.entry(name.into()).or_default().push(entry);
    }

    fn merge(&mut self, other: Self) {
        for (name, mut entries) in other.directives {
            self.directives
                .entry(name)
                .or_default()
                .append(&mut entries);
        }

        self.matchers.extend(other.matchers);

        if self.span.is_none() {
            self.span = other.span;
        }
    }

    #[inline]
    fn into_block(self) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(self.directives),
            matchers: self.matchers,
            span: self.span,
        }
    }
}

impl From<ServerConfigurationBlock> for MergedBlock {
    #[inline]
    fn from(block: ServerConfigurationBlock) -> Self {
        Self {
            directives: Arc::try_unwrap(block.directives).unwrap_or_else(|arc| (*arc).clone()),
            matchers: block.matchers,
            span: block.span,
        }
    }
}

#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd)]
struct HostMergeKey {
    protocol: String,
    port: Option<u16>,
    label: HostLabel,
}

/// Variant order is the merged hosts' output order within a port.
#[derive(Debug, Clone, Eq, PartialEq, Ord, PartialOrd)]
enum HostLabel {
    Wildcard,
    Name(String),
    Ip(IpAddr),
}

impl From<HostLabel> for ServerConfigurationHostFilters {
    fn from(label: HostLabel) -> Self {
        match label {
            HostLabel::Wildcard => Self {
                ip: None,
                host: None,
            },
            HostLabel::Name(host) => Self {
                ip: None,
                host: Some(host),
            },
            HostLabel::Ip(ip) => Self {
                ip: Some(ip),
                host: None,
            },
        }
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn load_configuration(path: &Path) -> Result<LoadedSource, ConfigurationAdapterError> {
    let mut loader = SourceLoader::default();
    let statements = loader.load(path)?;
    Ok(LoadedSource {
        statements,
        files: loader.loaded_files,
    })
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct LoadedSource {
    pub(crate) statements: Vec<SourceStatement>,
    /// Every file read, main file first, each listed once.
    pub(crate) files: Vec<PathBuf>,
}

#[derive(Default)]
struct SourceLoader {
    include_stack: Vec<PathBuf>,
    loaded_files: Vec<PathBuf>,
}

impl SourceLoader {
    fn load(&mut self, path: &Path) -> Result<Vec<SourceStatement>, ConfigurationAdapterError> {
        let path = fs::canonicalize(path).with_context(|| {
            format!("Failed to resolve configuration file '{}'", path.display())
        })?;

        if let Some(existing) = self
            .include_stack
            .iter()
            .position(|included| included == &path)
        {
            let mut cycle = self
                .include_stack
                .iter()
                .skip(existing)
                .map(|entry| entry.display().to_string())
                .collect::<Vec<_>>();
            cycle.push(path.display().to_string());
            Err(anyhow::anyhow!(
                "Include cycle detected: {}",
                cycle.join(" -> ")
            ))?;
        }

        if !self.loaded_files.iter().any(|loaded| loaded == &path) {
            self.loaded_files.push(path.clone());
        }

        let source = fs::read_to_string(&path)
            .with_context(|| format!("Failed to read configuration file '{}'", path.display()))?;
        let config = Config::from_str(&source).map_err(|e| ConfigurationAdapterError {
            inner: anyhow::anyhow!(
                "Failed to parse configuration file '{}': {e}",
                path.display()
            )
            .into_boxed_dyn_error(),
            span: Some(ServerConfigurationSpan {
                line: e.span.line,
                column: e.span.column,
                file: Some(path.display().to_string()),
            }),
        })?;

        self.include_stack.push(path.clone());

        let mut statements = Vec::new();
        for statement in config.statements {
            match statement {
                Statement::Directive(directive) if directive.name == "include" => {
                    let mut include_glob = extract_top_level_include_path(&directive, &path)?;
                    if PathBuf::from_str(&include_glob).is_ok_and(|s| !s.has_root()) {
                        include_glob = path
                            .parent()
                            .unwrap_or_else(|| Path::new("."))
                            .join(include_glob)
                            .to_string_lossy()
                            .to_string();
                    }
                    let mut include_paths = glob::glob(&include_glob)
                        .map_err(|e| {
                            anyhow::anyhow!(
                                "Failed to expand top-level include path \"{include_glob}\": {e}"
                            )
                        })?
                        .collect::<Result<Vec<_>, _>>()
                        .map_err(|e| {
                            anyhow::anyhow!(
                                "Failed to expand top-level include path \"{include_glob}\": {e}"
                            )
                        })?;
                    include_paths.sort_unstable();
                    for include_pathbuf in include_paths {
                        statements.extend(self.load(include_pathbuf.as_path())?);

                        if let Some(block) = directive.block.clone() {
                            statements.push(SourceStatement {
                                statement: Statement::GlobalBlock(block),
                                file: path.clone(),
                            });
                        }
                    }
                }
                statement @ (Statement::Directive(_)
                | Statement::HostBlock(_)
                | Statement::MatchBlock(_)
                | Statement::GlobalBlock(_)
                | Statement::SnippetBlock(_)
                | Statement::Comment(..)) => statements.push(SourceStatement {
                    statement,
                    file: path.clone(),
                }),
            }
        }

        self.include_stack.pop();
        Ok(statements)
    }
}

fn extract_top_level_include_path(directive: &Directive, file: &Path) -> anyhow::Result<String> {
    let [include_path] = directive.args.as_slice() else {
        anyhow::bail!(
            "Top-level include directives require exactly one string argument ({})",
            format_source_location(file, directive.span.line, directive.span.column)
        );
    };

    value_to_plain_string(include_path, file, "Top-level include directives")
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn translate_configuration(
    statements: &[SourceStatement],
) -> anyhow::Result<ServerConfiguration> {
    let top_scope = TranslationScope {
        definitions: collect_top_level_scope(statements)?,
        parent: None,
    };
    let mut global = MergedBlock {
        matchers: top_scope.visible_matchers(),
        ..Default::default()
    };

    let mut hosts = HostCollector::default();

    for statement in statements {
        match &statement.statement {
            Statement::Directive(directive) => {
                merge_directive_into_block(
                    directive,
                    &statement.file,
                    &top_scope,
                    &mut global,
                    &mut Vec::new(),
                )?;
            }
            Statement::GlobalBlock(block) => {
                global.merge(MergedBlock::from(translate_block(
                    block,
                    &statement.file,
                    &top_scope,
                    &mut Vec::new(),
                )?));
            }
            Statement::HostBlock(host_block) => {
                let host_config = MergedBlock::from(translate_block(
                    &host_block.block,
                    &statement.file,
                    &top_scope,
                    &mut Vec::new(),
                )?);
                hosts.add_host_block(host_block, &statement.file, host_config);
            }
            Statement::MatchBlock(_) | Statement::SnippetBlock(_) | Statement::Comment(..) => {}
        }
    }

    let global = global.into_block();
    if global.get_flag("strict_hosts") && !hosts.cross_file_duplicates.is_empty() {
        anyhow::bail!(
            "{} (`strict_hosts` is enabled)",
            hosts.cross_file_duplicates.join("; ")
        );
    }

    Ok(ServerConfiguration {
        global_config: Arc::new(global),
        ports: group_hosts_by_port(hosts.hosts),
    })
}

/// Host blocks merged by host key, plus what is needed to report a host that is
/// defined in more than one file.
#[derive(Default)]
struct HostCollector<'a> {
    hosts: BTreeMap<HostMergeKey, HostEntry<'a>>,
    cross_file_duplicates: Vec<String>,
}

struct HostEntry<'a> {
    /// Where the first host block for this host starts.
    origin: SourceLocation<'a>,
    block: MergedBlock,
}

#[derive(Clone, Copy)]
struct SourceLocation<'a> {
    file: &'a Path,
    line: usize,
    column: usize,
}

impl<'a> HostCollector<'a> {
    fn add_host_block(
        &mut self,
        host_block: &ferronconf::HostBlock,
        file: &'a Path,
        host_config: MergedBlock,
    ) {
        let origin = SourceLocation {
            file,
            line: host_block.span.line,
            column: host_block.span.column,
        };

        let keys = host_block
            .hosts
            .iter()
            .map(translate_host_pattern)
            .collect::<Vec<_>>();
        let mut seen_keys = BTreeSet::new();
        let first_occurrences = keys
            .iter()
            .map(|key| seen_keys.insert(key))
            .collect::<Vec<_>>();
        let mut unique_keys = keys
            .into_iter()
            .zip(first_occurrences)
            .filter_map(|(key, first)| first.then_some(key))
            .collect::<Vec<_>>();

        let Some(last_key) = unique_keys.pop() else {
            return;
        };
        for key in unique_keys {
            self.add_host(key, origin, host_config.clone());
        }
        self.add_host(last_key, origin, host_config);
    }

    fn add_host(&mut self, key: HostMergeKey, origin: SourceLocation<'a>, block: MergedBlock) {
        match self.hosts.entry(key) {
            std::collections::btree_map::Entry::Occupied(mut entry) => {
                let first = entry.get().origin;
                if first.file != origin.file {
                    self.cross_file_duplicates.push(format!(
                        "Host '{}' is defined in more than one file: first in {}, again in {}",
                        describe_host_key(entry.key()),
                        format_source_location(first.file, first.line, first.column),
                        format_source_location(origin.file, origin.line, origin.column)
                    ));
                }
                entry.get_mut().block.merge(block);
            }
            std::collections::btree_map::Entry::Vacant(entry) => {
                entry.insert(HostEntry { origin, block });
            }
        }
    }
}

fn group_hosts_by_port(
    hosts: BTreeMap<HostMergeKey, HostEntry<'_>>,
) -> BTreeMap<String, Vec<ServerConfigurationPort>> {
    let mut grouped_ports: GroupedPorts = BTreeMap::new();

    for (key, HostEntry { block, .. }) in hosts {
        grouped_ports
            .entry(key.protocol)
            .or_default()
            .entry(key.port)
            .or_default()
            .push((key.label.into(), block.into_block()));
    }

    grouped_ports
        .into_iter()
        .map(|(protocol, port_groups)| {
            let ports = port_groups
                .into_iter()
                .map(|(port, hosts)| ServerConfigurationPort { port, hosts })
                .collect::<Vec<_>>();
            (protocol, ports)
        })
        .collect::<BTreeMap<_, _>>()
}

fn collect_top_level_scope(statements: &[SourceStatement]) -> anyhow::Result<ScopeDefinitions<'_>> {
    let mut scope = ScopeDefinitions::default();

    for statement in statements {
        collect_global_scope_from_statement(&statement.statement, &statement.file, &mut scope)?;
    }

    Ok(scope)
}

fn collect_global_scope_from_statement<'a>(
    statement: &'a Statement,
    file: &'a Path,
    scope: &mut ScopeDefinitions<'a>,
) -> anyhow::Result<()> {
    match statement {
        Statement::MatchBlock(match_block) => register_matcher(scope, match_block, file)?,
        Statement::SnippetBlock(snippet_block) => register_snippet(scope, snippet_block, file)?,
        Statement::GlobalBlock(block) => {
            for nested in &block.statements {
                collect_global_scope_from_statement(nested, file, scope)?;
            }
        }
        Statement::Directive(_) | Statement::HostBlock(_) | Statement::Comment(..) => {}
    }

    Ok(())
}

fn collect_block_scope<'a>(
    statements: &'a [Statement],
    file: &'a Path,
) -> anyhow::Result<ScopeDefinitions<'a>> {
    let mut scope = ScopeDefinitions::default();

    for statement in statements {
        match statement {
            Statement::MatchBlock(match_block) => register_matcher(&mut scope, match_block, file)?,
            Statement::SnippetBlock(snippet_block) => {
                register_snippet(&mut scope, snippet_block, file)?;
            }
            Statement::Directive(_)
            | Statement::HostBlock(_)
            | Statement::GlobalBlock(_)
            | Statement::Comment(..) => {}
        }
    }

    Ok(scope)
}

fn register_matcher(
    scope: &mut ScopeDefinitions<'_>,
    match_block: &MatchBlock,
    file: &Path,
) -> anyhow::Result<()> {
    let matcher = translate_match_block(match_block, file);
    if scope
        .matchers
        .insert(match_block.matcher.clone(), matcher)
        .is_some()
    {
        anyhow::bail!(
            "Duplicate matcher '{}' ({})",
            match_block.matcher,
            format_source_location(file, match_block.span.line, match_block.span.column)
        );
    }

    Ok(())
}

fn register_snippet<'a>(
    scope: &mut ScopeDefinitions<'a>,
    snippet_block: &'a SnippetBlock,
    file: &'a Path,
) -> anyhow::Result<()> {
    let snippet = SnippetDefinition {
        name: &snippet_block.name,
        block: &snippet_block.block,
        file,
    };

    if scope
        .snippets
        .insert(&snippet_block.name, snippet)
        .is_some()
    {
        anyhow::bail!(
            "Duplicate snippet '{}' ({})",
            snippet_block.name,
            format_source_location(file, snippet_block.span.line, snippet_block.span.column)
        );
    }

    Ok(())
}

fn translate_block<'a>(
    block: &'a Block,
    file: &'a Path,
    inherited_scope: &TranslationScope<'_, 'a>,
    snippet_stack: &mut Vec<&'a str>,
) -> anyhow::Result<ServerConfigurationBlock> {
    let scope = TranslationScope {
        definitions: collect_block_scope(&block.statements, file)?,
        parent: Some(inherited_scope),
    };
    let mut translated =
        MergedBlock::new(Some(span_from(file, block.span.line, block.span.column)));
    translated.matchers = scope.visible_matchers();

    for statement in &block.statements {
        match statement {
            Statement::Directive(directive) => {
                merge_directive_into_block(
                    directive,
                    file,
                    &scope,
                    &mut translated,
                    snippet_stack,
                )?;
            }
            Statement::GlobalBlock(nested) => {
                translated.merge(MergedBlock::from(translate_block(
                    nested,
                    file,
                    &scope,
                    snippet_stack,
                )?));
            }
            Statement::HostBlock(_) => {
                anyhow::bail!(
                    "Host blocks are only supported at the top level ({})",
                    format_source_location(file, block.span.line, block.span.column)
                );
            }
            Statement::MatchBlock(_) | Statement::SnippetBlock(_) | Statement::Comment(..) => {}
        }
    }

    Ok(translated.into_block())
}

fn merge_directive_into_block<'a>(
    directive: &'a Directive,
    file: &'a Path,
    scope: &TranslationScope<'_, 'a>,
    block: &mut MergedBlock,
    snippet_stack: &mut Vec<&'a str>,
) -> anyhow::Result<()> {
    if let Some(snippet) = resolve_snippet_directive(directive, scope, file)? {
        if snippet_stack.contains(&snippet.name) {
            let mut cycle = snippet_stack.clone();
            cycle.push(snippet.name);
            anyhow::bail!("Snippet cycle detected: {}", cycle.join(" -> "));
        }

        snippet_stack.push(snippet.name);
        block.merge(MergedBlock::from(translate_block(
            snippet.block,
            snippet.file,
            scope,
            snippet_stack,
        )?));
        snippet_stack.pop();
        return Ok(());
    }

    let children = directive
        .block
        .as_ref()
        .map(|child| translate_block(child, file, scope, snippet_stack))
        .transpose()?;

    let entry = ServerConfigurationDirectiveEntry {
        args: directive
            .args
            .iter()
            .map(|value| translate_value(value, file))
            .collect(),
        children,
        span: Some(span_from(file, directive.span.line, directive.span.column)),
    };

    block.push_directive(directive.name.clone(), entry);

    Ok(())
}

fn resolve_snippet_directive<'a>(
    directive: &Directive,
    scope: &TranslationScope<'_, 'a>,
    file: &Path,
) -> anyhow::Result<Option<SnippetDefinition<'a>>> {
    if directive.block.is_some() {
        return Ok(None);
    }

    if directive.name != "include" && directive.name != "use" {
        return Ok(None);
    }

    let [snippet_arg] = directive.args.as_slice() else {
        return Ok(None);
    };

    let snippet_name = value_to_plain_string(snippet_arg, file, "Snippet references")?;

    Ok(scope.snippet(&snippet_name))
}

fn translate_host_pattern(host_pattern: &ferronconf::HostPattern) -> HostMergeKey {
    let protocol = host_pattern
        .protocol
        .clone()
        .unwrap_or_else(|| "http".to_string());

    let label = match &host_pattern.labels {
        HostLabels::IpAddr(ip) => HostLabel::Ip(*ip),
        HostLabels::Hostname(labels) => HostLabel::Name(labels.join(".")),
        HostLabels::Wildcard => HostLabel::Wildcard,
    };

    HostMergeKey {
        protocol,
        port: host_pattern.port,
        label,
    }
}

/// Human-readable form of a host key, e.g. `http example.com:8080`.
fn describe_host_key(key: &HostMergeKey) -> String {
    let host = match &key.label {
        HostLabel::Name(host) => host.clone(),
        HostLabel::Ip(IpAddr::V6(ip)) => format!("[{ip}]"),
        HostLabel::Ip(IpAddr::V4(ip)) => ip.to_string(),
        HostLabel::Wildcard => "*".to_string(),
    };
    key.port.map_or_else(
        || format!("{} {host}", key.protocol),
        |port| format!("{} {host}:{port}", key.protocol),
    )
}

fn translate_match_block(match_block: &MatchBlock, file: &Path) -> ServerConfigurationMatcher {
    ServerConfigurationMatcher {
        exprs: match_block
            .expr
            .iter()
            .map(translate_match_expression)
            .collect(),
        span: Some(span_from(
            file,
            match_block.span.line,
            match_block.span.column,
        )),
    }
}

fn translate_match_expression(
    expression: &ferronconf::MatcherExpression,
) -> ServerConfigurationMatcherExpr {
    ServerConfigurationMatcherExpr {
        left: translate_operand(&expression.left),
        right: translate_operand(&expression.right),
        op: match expression.op {
            Operator::Eq => ServerConfigurationMatcherOperator::Eq,
            Operator::NotEq => ServerConfigurationMatcherOperator::NotEq,
            Operator::Regex => ServerConfigurationMatcherOperator::Regex,
            Operator::NotRegex => ServerConfigurationMatcherOperator::NotRegex,
            Operator::In => ServerConfigurationMatcherOperator::In,
        },
    }
}

fn translate_operand(operand: &Operand) -> ServerConfigurationMatcherOperand {
    match operand {
        Operand::Identifier(parts, _) => {
            ServerConfigurationMatcherOperand::Identifier(parts.join("."))
        }
        Operand::String(value, _) => ServerConfigurationMatcherOperand::String(value.clone()),
        Operand::Integer(value, _) => ServerConfigurationMatcherOperand::Integer(*value),
        Operand::Float(value, _) => ServerConfigurationMatcherOperand::Float(*value),
    }
}

fn translate_value(value: &Value, file: &Path) -> ServerConfigurationValue {
    match value {
        Value::String(value, span) => ServerConfigurationValue::String(
            value.clone(),
            Some(span_from(file, span.line, span.column)),
        ),
        Value::Integer(value, span) => {
            ServerConfigurationValue::Number(*value, Some(span_from(file, span.line, span.column)))
        }
        Value::Float(value, span) => {
            ServerConfigurationValue::Float(*value, Some(span_from(file, span.line, span.column)))
        }
        Value::Boolean(value, span) => {
            ServerConfigurationValue::Boolean(*value, Some(span_from(file, span.line, span.column)))
        }
        Value::InterpolatedString(parts, span) => ServerConfigurationValue::InterpolatedString(
            parts.iter().map(translate_string_part).collect(),
            Some(span_from(file, span.line, span.column)),
        ),
    }
}

fn translate_string_part(part: &StringPart) -> ServerConfigurationInterpolatedStringPart {
    match part {
        StringPart::Literal(value) => {
            ServerConfigurationInterpolatedStringPart::String(value.clone())
        }
        StringPart::Expression(path) => {
            ServerConfigurationInterpolatedStringPart::Variable(path.join("."))
        }
    }
}

fn value_to_plain_string(value: &Value, file: &Path, context: &str) -> anyhow::Result<String> {
    let plain = match value {
        Value::String(value, _) => Some(value.clone()),
        // An interpolated string is plain only when every part is a literal.
        Value::InterpolatedString(parts, _span) => parts
            .iter()
            .map(|part| match part {
                StringPart::Literal(literal) => Some(literal.as_str()),
                StringPart::Expression(_) => None,
            })
            .collect::<Option<String>>(),
        Value::Integer(..) | Value::Float(..) | Value::Boolean(..) => None,
    };
    plain.ok_or_else(|| {
        anyhow::anyhow!(
            "{} must use a plain string literal ({})",
            context,
            format_source_location(file, value.span().line, value.span().column)
        )
    })
}

#[inline]
fn span_from(file: &Path, line: usize, column: usize) -> ServerConfigurationSpan {
    ServerConfigurationSpan {
        line,
        column,
        file: Some(file.display().to_string()),
    }
}

#[inline]
fn format_source_location(file: &Path, line: usize, column: usize) -> String {
    format!(
        "file '{}' at line {}, column {}",
        file.display(),
        line,
        column
    )
}
