//! Configuration validator for the HTTP dynamic compression module.

use ferron_compression_dictionary::MatchPattern;
use ferron_core::config::validator::{
    ConfigurationValidationError, ConfigurationValidator, ConfigurationValidatorContext,
};
use ferron_core::config::{ServerConfigurationBlock, ServerConfigurationValue};
use ferron_core::validate_directive;

use crate::dictionary::{DIRECTIVE, DictionarySource, LoadError, open_dictionary, open_file};

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct DynamicCompressionConfigurationValidator;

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

        validate_dictionaries(config, ctx, open_file)?;
        check_dictionaries_in_locations(config, ctx);

        Ok(())
    }
}

/// Each `compression_dictionary` entry has a file Ferron can read and a
/// supported pattern. `open` opens each file, as in [`open_dictionary`].
fn validate_dictionaries(
    config: &ServerConfigurationBlock,
    ctx: &mut ConfigurationValidatorContext,
    open: impl Fn(&str) -> std::io::Result<std::fs::File>,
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
        if let Err(problem) = open_dictionary(source.file, &open) {
            ctx.add_best_practice_violation(problem.to_string(), entry.span.clone());
        }
    }
    Ok(())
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
            scoped_validators: std::rc::Rc::default(),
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

    #[test]
    fn doctor_reports_a_file_it_cannot_open() {
        let dir = tempfile::tempdir().unwrap();
        let file = dictionary_file(&dir, b"<html>");
        let config = block(vec![(DIRECTIVE, vec![dictionary_entry(&file, "/*")])]);
        // Permission bits do not stop root, so the refusal is injected.
        let diagnostics = |open: fn(&str) -> std::io::Result<std::fs::File>| {
            let mut ctx = context();
            validate_dictionaries(&config, &mut ctx, open).unwrap();
            ctx.diagnostics
                .into_iter()
                .map(|diagnostic| diagnostic.message)
                .collect::<Vec<_>>()
        };
        let denied = diagnostics(|_file| Err(std::io::ErrorKind::PermissionDenied.into()));
        assert_eq!(denied.len(), 1);
        assert!(
            denied[0].contains("cannot read compression dictionary"),
            "{denied:?}"
        );
        // The same file, opened for real, passes.
        assert_eq!(diagnostics(open_file), Vec::<String>::new());
    }

    #[cfg(unix)]
    #[test]
    fn doctor_reports_a_fifo_without_blocking() {
        let dir = tempfile::tempdir().unwrap();
        let fifo = dir.path().join("fifo.dict");
        crate::test_support::make_fifo(&fifo);
        let config = block(vec![(
            DIRECTIVE,
            vec![dictionary_entry(fifo.to_str().unwrap(), "/*")],
        )]);
        let diagnostics = crate::test_support::without_blocking(move || validate(&config)).unwrap();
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
