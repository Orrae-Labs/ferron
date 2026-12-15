use clap::ValueEnum;

/// Configuration for the formatter.
#[derive(Debug, Clone)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FormatConfig {
    pub indent: Indent,
    /// Quote style for string values.
    pub quote_style: QuoteStyle,
    /// Whether to normalize quoting (use bare when possible).
    pub normalize_quotes: bool,
    /// Maximum number of consecutive blank lines to preserve.
    pub max_blank_lines: usize,
    /// Whether to add a trailing newline.
    pub trailing_newline: bool,
    /// Whether to sort directives alphabetically within blocks.
    pub sort_directives: bool,
}

impl Default for FormatConfig {
    fn default() -> Self {
        Self {
            indent: Indent::Spaces { width: 4 },
            quote_style: QuoteStyle::Auto,
            normalize_quotes: true,
            max_blank_lines: 2,
            trailing_newline: true,
            sort_directives: false,
        }
    }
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

/// Indentation style.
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

/// Quote style for string values.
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
    /// Returns the indentation string for a given nesting depth.
    pub(crate) fn indent_at(&self, depth: usize) -> String {
        match self.indent {
            Indent::Spaces { width } => " ".repeat(width * depth),
            Indent::Tabs => "\t".repeat(depth),
        }
    }
}
