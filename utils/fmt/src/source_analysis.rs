use std::collections::HashSet;

use ferronconf::{Lexer, TokenKind};

/// Results of analyzing the original source text.
#[derive(Debug)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct SourceAnalysis<'a> {
    text: &'a str,
    /// Positions `(line, column)` of `StringRaw` token starts (1-indexed).
    raw_positions: HashSet<(usize, usize)>,
}

impl<'a> SourceAnalysis<'a> {
    pub(crate) const fn text(&self) -> &'a str {
        self.text
    }

    /// Returns `true` if the token at the given span was a raw string.
    pub(crate) fn is_raw(&self, line: usize, column: usize) -> bool {
        self.raw_positions.contains(&(line, column))
    }
}

/// Analyzes the input text to identify raw string positions.
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn analyze_input(input: &str) -> SourceAnalysis<'_> {
    SourceAnalysis {
        text: input,
        raw_positions: analyze_raw_positions(input),
    }
}

/// Scans the input with the lexer to find all `StringRaw` token positions.
fn analyze_raw_positions(input: &str) -> HashSet<(usize, usize)> {
    let mut positions = HashSet::new();
    let mut lexer = Lexer::new(input);

    // A lexer error ends the scan; the parser reports it separately.
    while let Ok(Some(token)) = lexer.next_or_error() {
        if token.kind == TokenKind::StringRaw {
            positions.insert((token.span.line, token.span.column));
        }
        if token.kind == TokenKind::EOF {
            break;
        }
    }

    positions
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_analyze_raw_positions() {
        let input = "root \"/var/www\"\nproxy ~ r\"^/api/v1$\"\n";
        let analysis = analyze_input(input);
        // proxy is on line 2, "r" of r"..." starts at column 9
        assert!(analysis.is_raw(2, 9));
        assert!(!analysis.is_raw(1, 6));
    }
}
