use clap::ValueEnum;

#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FormatConfig {
    pub indent: Indent,
    pub quote_style: QuoteStyle,
    /// Whether to normalize quoting (use bare when possible).
    pub normalize_quotes: bool,
    /// Maximum number of consecutive blank lines to preserve.
    pub max_blank_lines: usize,
    pub trailing_newline: bool,
    pub sort_directives: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum Indent {
    Spaces { width: usize },
    Tabs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum IndentStyle {
    /// Use spaces for indentation.
    Spaces,
    /// Use tabs for indentation.
    Tabs,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) enum QuoteStyle {
    /// Use bare strings when possible, quoted when necessary.
    Auto,
    /// Always use double-quoted strings.
    AlwaysDouble,
}

impl FormatConfig {
    pub(crate) fn indent_at(&self, depth: usize) -> String {
        match self.indent {
            Indent::Spaces { width } => " ".repeat(width * depth),
            Indent::Tabs => "\t".repeat(depth),
        }
    }
}
