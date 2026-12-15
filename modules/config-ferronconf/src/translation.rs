use rustc_hash::FxHashMap;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::Arc;

use crate::error::{CrossFileHost, PlainStringUse, SourcePosition, TranslationError};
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
pub(crate) fn load_configuration(path: &Path) -> Result<LoadedSource, TranslationError> {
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
    fn load(&mut self, path: &Path) -> Result<Vec<SourceStatement>, TranslationError> {
        let path = fs::canonicalize(path).map_err(|source| TranslationError::ResolveFile {
            path: path.to_path_buf(),
            source,
        })?;

        if let Some(existing) = self
            .include_stack
            .iter()
            .position(|included| included == &path)
        {
            let mut chain = self.include_stack.split_off(existing);
            chain.push(path);
            return Err(TranslationError::IncludeCycle { chain });
        }

        if !self.loaded_files.iter().any(|loaded| loaded == &path) {
            self.loaded_files.push(path.clone());
        }

        let text = match fs::read_to_string(&path) {
            Ok(text) => text,
            Err(source) => return Err(TranslationError::ReadFile { path, source }),
        };
        let config = match Config::from_str(&text) {
            Ok(config) => config,
            Err(source) => return Err(TranslationError::Parse { path, source }),
        };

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
                    let mut include_paths = match glob::glob(&include_glob) {
                        Ok(paths) => paths,
                        Err(source) => {
                            return Err(TranslationError::IncludePattern {
                                pattern: include_glob,
                                source,
                            });
                        }
                    }
                    .collect::<Result<Vec<_>, _>>()
                    .map_err(|source| TranslationError::IncludeEntry {
                        pattern: include_glob,
                        source,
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

fn extract_top_level_include_path(
    directive: &Directive,
    file: &Path,
) -> Result<String, TranslationError> {
    let [include_path] = directive.args.as_slice() else {
        return Err(TranslationError::IncludeArgumentCount {
            at: position(file, directive.span.line, directive.span.column),
        });
    };

    value_to_plain_string(include_path, file, PlainStringUse::TopLevelInclude)
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn translate_configuration(
    statements: &[SourceStatement],
) -> Result<ServerConfiguration, TranslationError> {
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
        return Err(TranslationError::HostsInSeveralFiles {
            duplicates: hosts.cross_file_duplicates,
        });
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
    cross_file_duplicates: Vec<CrossFileHost>,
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

impl SourceLocation<'_> {
    fn to_position(self) -> SourcePosition {
        position(self.file, self.line, self.column)
    }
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
                    self.cross_file_duplicates.push(CrossFileHost {
                        host: describe_host_key(entry.key()),
                        first: first.to_position(),
                        again: origin.to_position(),
                    });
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

fn collect_top_level_scope(
    statements: &[SourceStatement],
) -> Result<ScopeDefinitions<'_>, TranslationError> {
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
) -> Result<(), TranslationError> {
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
) -> Result<ScopeDefinitions<'a>, TranslationError> {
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
) -> Result<(), TranslationError> {
    let matcher = translate_match_block(match_block, file);
    if scope
        .matchers
        .insert(match_block.matcher.clone(), matcher)
        .is_some()
    {
        return Err(TranslationError::DuplicateMatcher {
            name: match_block.matcher.clone(),
            at: position(file, match_block.span.line, match_block.span.column),
        });
    }

    Ok(())
}

fn register_snippet<'a>(
    scope: &mut ScopeDefinitions<'a>,
    snippet_block: &'a SnippetBlock,
    file: &'a Path,
) -> Result<(), TranslationError> {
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
        return Err(TranslationError::DuplicateSnippet {
            name: snippet_block.name.clone(),
            at: position(file, snippet_block.span.line, snippet_block.span.column),
        });
    }

    Ok(())
}

fn translate_block<'a>(
    block: &'a Block,
    file: &'a Path,
    inherited_scope: &TranslationScope<'_, 'a>,
    snippet_stack: &mut Vec<&'a str>,
) -> Result<ServerConfigurationBlock, TranslationError> {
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
                return Err(TranslationError::NestedHostBlock {
                    at: position(file, block.span.line, block.span.column),
                });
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
) -> Result<(), TranslationError> {
    if let Some(snippet) = resolve_snippet_directive(directive, scope, file)? {
        if snippet_stack.contains(&snippet.name) {
            let mut chain = snippet_stack
                .iter()
                .map(|name| (*name).to_string())
                .collect::<Vec<_>>();
            chain.push(snippet.name.to_string());
            return Err(TranslationError::SnippetCycle { chain });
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
) -> Result<Option<SnippetDefinition<'a>>, TranslationError> {
    if directive.block.is_some() {
        return Ok(None);
    }

    if directive.name != "include" && directive.name != "use" {
        return Ok(None);
    }

    let [snippet_arg] = directive.args.as_slice() else {
        return Ok(None);
    };

    let snippet_name = value_to_plain_string(snippet_arg, file, PlainStringUse::SnippetReference)?;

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

fn value_to_plain_string(
    value: &Value,
    file: &Path,
    usage: PlainStringUse,
) -> Result<String, TranslationError> {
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
    plain.ok_or_else(|| TranslationError::NotPlainString {
        usage,
        at: position(file, value.span().line, value.span().column),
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
fn position(file: &Path, line: usize, column: usize) -> SourcePosition {
    SourcePosition {
        file: file.to_path_buf(),
        line,
        column,
    }
}
