//! Configuration validator for the HTTP dynamic compression module.

use ferron_compression_dictionary::MatchPattern;
use ferron_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, ConfigurationValidatorContext,
};
use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationValue};
use ferron_core::validate_directive;

use crate::dictionary::{check_len, DictionarySource, LoadError, DIRECTIVE};

pub struct DynamicCompressionConfigurationValidator;

impl ConfigurationValidator for DynamicCompressionConfigurationValidator {
    fn validate_block(
        &self,
        config: &ServerConfigurationBlock,
        ctx: &mut ConfigurationValidatorContext,
    ) -> Result<(), ConfigurationValidationError> {
        let used_directives = &mut ctx.used_directives;
        // Dynamic content compression (on-the-fly)
        validate_directive!(config, used_directives, dynamic_compressed, optional
            args(1) => [ferron_core::config::ServerConfigurationValue::Boolean(_, _)], {});

        validate_dictionaries(config, ctx)?;
        check_dictionaries_in_locations(config, ctx);

        Ok(())
    }
}

/// Each `compression_dictionary` entry has a file Ferron can read and a
/// supported pattern.
fn validate_dictionaries(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) -> Result<(), ConfigurationValidationError> {
    let Some(entries) = config.directives.get(DIRECTIVE) else {
        return Ok(());
    };
    ctx.used_directives.insert(DIRECTIVE.to_owned());
    for entry in entries {
        let error = |message: String| ConfigurationValidationError {
            inner: message.into(),
            span: entry.span.clone(),
        };
        let Some(source) = DictionarySource::of_entry(entry) else {
            return Err(error(format!(
                "Invalid directive '{DIRECTIVE}': expected two strings, `<file> <match>`"
            )));
        };
        MatchPattern::parse(source.pattern).map_err(|pattern_error| {
            error(
                LoadError::Pattern {
                    pattern: source.pattern.to_owned(),
                    source: pattern_error,
                }
                .to_string(),
            )
        })?;
        // The file may not exist where the configuration is checked, such
        // as when documentation examples are validated. Ferron refuses it
        // when it loads the configuration; `ferron doctor` reports it here.
        if let Some(problem) = file_problem(source.file) {
            ctx.add_best_practice_violation(problem, entry.span.clone());
        }
    }
    Ok(())
}

/// Why Ferron could not load `file` as a dictionary, if it could not.
fn file_problem(file: &str) -> Option<String> {
    let read_error = |io_error| {
        LoadError::Read {
            file: file.to_owned(),
            source: io_error,
        }
        .to_string()
    };
    // `metadata` before `File::open`: opening a FIFO blocks until a writer
    // appears, so only a regular file is opened.
    let metadata = match std::fs::metadata(file) {
        Ok(metadata) => metadata,
        Err(io_error) => return Some(read_error(io_error)),
    };
    if !metadata.is_file() {
        return Some(
            LoadError::NotAFile {
                file: file.to_owned(),
            }
            .to_string(),
        );
    }
    // The metadata can be read without permission to read the file, which
    // loading needs.
    if let Err(io_error) = std::fs::File::open(file) {
        return Some(read_error(io_error));
    }
    check_len(file, metadata.len())
        .err()
        .map(|len_error| len_error.to_string())
}

/// `ferron doctor`: a dictionary configured inside `location <path>` works
/// only for request paths under `<path>`. When the pattern also matches
/// paths outside it, those requests never see the dictionary, and when the
/// dictionary's own URL is outside it, the dictionary is never served.
fn check_dictionaries_in_locations(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
) {
    let Some(locations) = config.directives.get("location") else {
        return;
    };
    for location in locations {
        let (Some(ServerConfigurationValue::String(location_path, _)), Some(children)) =
            (location.args.first(), location.children.as_ref())
        else {
            continue;
        };
        for entry in children.directives.get(DIRECTIVE).into_iter().flatten() {
            let Some(pattern) = DictionarySource::of_entry(entry)
                .and_then(|source| MatchPattern::parse(source.pattern).ok())
            else {
                continue;
            };
            if !pattern_within_location(&pattern, location_path) {
                ctx.add_best_practice_violation(
                    format!(
                        "The `{DIRECTIVE}` pattern `{}` reaches outside `location {location_path}`. Requests outside the location do not see this dictionary, and its URL may not be served. Start the pattern with `{}/`.",
                        pattern.as_str(),
                        location_path.trim_end_matches('/'),
                    ),
                    entry.span.clone(),
                );
            }
        }
    }
}

/// True when every path the pattern matches, and the dictionary's URL, is
/// under `location`. Location matching is by whole path segments, so the
/// directory part of the pattern's literal prefix must start with the
/// location's segments.
fn pattern_within_location(pattern: &MatchPattern, location: &str) -> bool {
    let mut directory_segments = pattern
        .literal_directory()
        .split('/')
        .filter(|segment| !segment.is_empty());
    location
        .split('/')
        .filter(|segment| !segment.is_empty())
        .all(|segment| directory_segments.next() == Some(segment))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferron_core::config::ServerConfigurationDirectiveEntry;

    use super::*;

    fn string(text: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(text.to_owned(), None)
    }

    fn block(
        directives: Vec<(&str, Vec<ServerConfigurationDirectiveEntry>)>,
    ) -> ServerConfigurationBlock {
        ServerConfigurationBlock {
            directives: Arc::new(
                directives
                    .into_iter()
                    .map(|(name, entries)| (name.to_owned(), entries))
                    .collect(),
            ),
            ..ServerConfigurationBlock::default()
        }
    }

    fn dictionary_entry(file: &str, pattern: &str) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args: vec![string(file), string(pattern)],
            ..ServerConfigurationDirectiveEntry::default()
        }
    }

    fn context() -> ConfigurationValidatorContext {
        ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: Arc::default(),
            diagnostics: Vec::new(),
            scope: None,
        }
    }

    fn validate(config: &ServerConfigurationBlock) -> Result<Vec<String>, String> {
        let mut ctx = context();
        DynamicCompressionConfigurationValidator
            .validate_block(config, &mut ctx)
            .map_err(|error| error.to_string())?;
        Ok(ctx
            .diagnostics
            .into_iter()
            .map(|diagnostic| diagnostic.message)
            .collect())
    }

    fn dictionary_file(dir: &tempfile::TempDir, content: &[u8]) -> String {
        let path = dir.path().join("template.dict");
        std::fs::write(&path, content).unwrap();
        path.to_str().unwrap().to_owned()
    }

    #[test]
    fn a_readable_file_and_supported_pattern_pass() {
        let dir = tempfile::tempdir().unwrap();
        let file = dictionary_file(&dir, b"<html>");
        let config = block(vec![(
            DIRECTIVE,
            vec![dictionary_entry(&file, "/articles/*")],
        )]);
        assert_eq!(validate(&config), Ok(Vec::new()));
    }

    #[test]
    fn each_bad_entry_is_refused_with_its_reason() {
        let dir = tempfile::tempdir().unwrap();
        let file = dictionary_file(&dir, b"<html>");
        let empty = dir.path().join("empty.dict");
        std::fs::write(&empty, b"").unwrap();
        let empty = empty.to_str().unwrap().to_owned();
        let missing = dir.path().join("missing.dict").to_str().unwrap().to_owned();
        let directory = dir.path().to_str().unwrap().to_owned();
        let one_argument = ServerConfigurationDirectiveEntry {
            args: vec![string(&file)],
            ..ServerConfigurationDirectiveEntry::default()
        };
        let cases = [
            (one_argument, "expected two strings"),
            (dictionary_entry(&file, "articles/*"), "must start with `/`"),
            (dictionary_entry(&file, "/:id"), "is not allowed"),
        ];
        for (entry, expected) in cases {
            let config = block(vec![(DIRECTIVE, vec![entry])]);
            let message = validate(&config).unwrap_err();
            assert!(message.contains(expected), "{message:?} lacks {expected:?}");
        }

        // File problems are for `ferron doctor`: the file may not exist
        // where the configuration is checked. Loading refuses them.
        let file_cases = [
            (missing, "cannot read compression dictionary"),
            (empty, "is empty"),
            (directory, "is not a regular file"),
        ];
        for (path, expected) in file_cases {
            let config = block(vec![(DIRECTIVE, vec![dictionary_entry(&path, "/*")])]);
            let diagnostics = validate(&config).unwrap();
            assert_eq!(diagnostics.len(), 1, "{path}");
            assert!(
                diagnostics[0].contains(expected),
                "{diagnostics:?} lacks {expected:?}"
            );
        }
    }

    #[cfg(unix)]
    #[test]
    fn doctor_reports_a_file_it_cannot_read() {
        use std::os::unix::fs::PermissionsExt as _;

        let dir = tempfile::tempdir().unwrap();
        let file = dictionary_file(&dir, b"<html>");
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o000)).unwrap();
        if std::fs::File::open(&file).is_ok() {
            // Running as root or with CAP_DAC_OVERRIDE: nothing to check.
            return;
        }
        let config = block(vec![(DIRECTIVE, vec![dictionary_entry(&file, "/*")])]);
        let diagnostics = validate(&config).unwrap();
        assert_eq!(diagnostics.len(), 1);
        assert!(
            diagnostics[0].contains("cannot read compression dictionary"),
            "{diagnostics:?}"
        );
    }

    #[cfg(unix)]
    #[test]
    fn doctor_reports_a_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo.dict");
        assert!(std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap()
            .success());
        let config = block(vec![(
            DIRECTIVE,
            vec![dictionary_entry(fifo.to_str().unwrap(), "/*")],
        )]);
        let diagnostics = validate(&config).unwrap();
        assert_eq!(diagnostics.len(), 1);
        assert!(
            diagnostics[0].contains("is not a regular file"),
            "{diagnostics:?}"
        );
    }

    #[test]
    fn doctor_flags_a_pattern_outside_its_location() {
        let dir = tempfile::tempdir().unwrap();
        let file = dictionary_file(&dir, b"<html>");
        let location = |path: &str, pattern: &str| ServerConfigurationDirectiveEntry {
            args: vec![string(path)],
            children: Some(block(vec![(
                DIRECTIVE,
                vec![dictionary_entry(&file, pattern)],
            )])),
            ..ServerConfigurationDirectiveEntry::default()
        };
        let inside = [
            ("/articles", "/articles/*"),
            ("/articles/", "/articles/*"),
            ("/articles", "/articles/2026/*.html"),
            // The directory of `/articles/2026*` is `/articles/`.
            ("/articles", "/articles/2026*"),
            ("/", "/*"),
        ];
        for (path, pattern) in inside {
            let config = block(vec![("location", vec![location(path, pattern)])]);
            assert_eq!(validate(&config), Ok(Vec::new()), "{path} {pattern}");
        }
        let outside = [
            ("/articles", "/blog/*"),
            ("/articles", "/articles*"),
            ("/articles", "/*"),
            ("/articles", "/articles-old/*"),
            // `/articles/2026*` also matches `/articles/2026-old/`.
            ("/articles/2026", "/articles/2026*"),
        ];
        for (path, pattern) in outside {
            let config = block(vec![("location", vec![location(path, pattern)])]);
            let diagnostics = validate(&config).unwrap();
            assert_eq!(diagnostics.len(), 1, "{path} {pattern}");
            assert!(
                diagnostics[0].contains("reaches outside"),
                "{path} {pattern}"
            );
        }
    }
}
