#![forbid(unsafe_code)]

mod config;
mod formatter;
mod quoting;
mod source_analysis;

use std::io::{self, Read, Write};
use std::path::{Path, PathBuf};
use std::process;
use std::str::FromStr;

use clap::Parser as ClapParser;

use crate::config::{FormatConfig, Indent, IndentStyle, QuoteStyle};

#[derive(ClapParser)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each bool is an independent command-line flag parsed by clap; grouping them into enums would change the CLI"
)]
#[command(name = "ferron-fmt", about = "A formatter for ferron.conf files")]
struct Cli {
    /// File to format (reads from stdin if not provided)
    file: Option<PathBuf>,

    /// Indentation width
    #[arg(long, default_value_t = 4)]
    indent_width: usize,

    /// Indentation style
    #[arg(long, value_enum, default_value_t = IndentStyle::Spaces)]
    indent_style: IndentStyle,

    /// Quote style for string values
    #[arg(long, value_enum, default_value_t = QuoteStyle::Auto)]
    quote_style: QuoteStyle,

    /// Don't normalize quoting
    #[arg(long)]
    no_normalize_quotes: bool,

    /// Maximum number of consecutive blank lines to preserve
    #[arg(long, default_value_t = 2)]
    max_blank_lines: usize,

    /// Don't add trailing newline
    #[arg(long)]
    no_trailing_newline: bool,

    /// Sort directives alphabetically within blocks
    #[arg(long)]
    sort_directives: bool,

    /// Check if input is already formatted (exit 1 if not)
    #[arg(long)]
    check: bool,

    /// Edit file in place
    #[arg(short, long)]
    in_place: bool,

    /// Write output to file (default: stdout)
    #[arg(short, long)]
    output: Option<PathBuf>,
}

impl Cli {
    const fn format_config(&self) -> FormatConfig {
        FormatConfig {
            indent: match self.indent_style {
                IndentStyle::Spaces => Indent::Spaces {
                    width: self.indent_width,
                },
                IndentStyle::Tabs => Indent::Tabs,
            },
            quote_style: self.quote_style,
            normalize_quotes: !self.no_normalize_quotes,
            max_blank_lines: self.max_blank_lines,
            trailing_newline: !self.no_trailing_newline,
            sort_directives: self.sort_directives,
        }
    }
}

fn main() {
    let cli = Cli::parse();

    let fmt_config = cli.format_config();

    let input = match read_input(cli.file.as_deref()) {
        Ok(input) => input,
        Err(message) => {
            eprintln!("{message}");
            process::exit(1);
        }
    };

    let config = match ferronconf::Config::from_str(&input) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("Parse error: {e}");
            process::exit(1);
        }
    };

    let analysis = source_analysis::analyze_input(&input);
    let formatted = formatter::format_config_with_analysis(&config, &fmt_config, Some(&analysis));

    if cli.check {
        if input == formatted {
            process::exit(0);
        }
        process::exit(1);
    }

    if cli.in_place {
        if let Some(path) = &cli.file {
            if let Err(e) = std::fs::write(path, &formatted) {
                eprintln!("Error writing {}: {}", path.display(), e);
                process::exit(1);
            }
        } else {
            eprintln!("--in-place requires a file argument");
            process::exit(1);
        }
    } else if let Some(path) = &cli.output {
        if let Err(e) = std::fs::write(path, &formatted) {
            eprintln!("Error writing {}: {}", path.display(), e);
            process::exit(1);
        }
    } else if let Err(e) = io::stdout().write_all(formatted.as_bytes()) {
        eprintln!("Error writing output: {e}");
        process::exit(1);
    }
}

/// Reads the configuration text from `file`, or from stdin when no file is given.
///
/// # Errors
///
/// Returns an error message naming the source when the file or stdin cannot
/// be read as UTF-8 text.
fn read_input(file: Option<&Path>) -> Result<String, String> {
    if let Some(path) = file {
        return std::fs::read_to_string(path)
            .map_err(|e| format!("Error reading {}: {}", path.display(), e));
    }
    let mut buf = String::new();
    io::stdin()
        .read_to_string(&mut buf)
        .map_err(|e| format!("Error reading stdin: {e}"))?;
    Ok(buf)
}
