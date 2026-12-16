//! Expands every arm of the validation macros, so an arm that no longer
//! compiles fails the build, and pins the messages each arm reports.

use std::collections::HashSet;
use std::sync::Arc;

use rustc_hash::FxHashMap;

use crate::config::validator::{
    ConfigurationValidationError, ConfigurationValidatorDiagnostic,
    ConfigurationValidatorDiagnosticKind,
};
use crate::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};

type Validation = Result<(), ConfigurationValidationError>;

fn string(text: &str) -> ServerConfigurationValue {
    ServerConfigurationValue::String(text.to_string(), None)
}

const fn number(value: i64) -> ServerConfigurationValue {
    ServerConfigurationValue::Number(value, None)
}

const fn boolean(value: bool) -> ServerConfigurationValue {
    ServerConfigurationValue::Boolean(value, None)
}

/// One entry per tuple, so a name given twice holds two entries.
fn block(directives: Vec<(&str, Vec<ServerConfigurationValue>)>) -> ServerConfigurationBlock {
    let mut map: FxHashMap<String, Vec<ServerConfigurationDirectiveEntry>> = FxHashMap::default();
    for (name, args) in directives {
        map.entry(name.to_string())
            .or_default()
            .push(ServerConfigurationDirectiveEntry {
                args,
                children: None,
                span: None,
            });
    }
    ServerConfigurationBlock {
        directives: Arc::new(map),
        matchers: FxHashMap::default(),
        span: None,
    }
}

fn with_children(name: &str, children: ServerConfigurationBlock) -> ServerConfigurationBlock {
    let mut map = FxHashMap::default();
    map.insert(
        name.to_string(),
        vec![ServerConfigurationDirectiveEntry {
            args: Vec::new(),
            children: Some(children),
            span: None,
        }],
    );
    ServerConfigurationBlock {
        directives: Arc::new(map),
        matchers: FxHashMap::default(),
        span: None,
    }
}

fn message(result: Validation) -> String {
    result.unwrap_err().to_string()
}

fn directive_no_args(config: &ServerConfigurationBlock, used: &mut HashSet<String>) -> Validation {
    crate::validate_directive!(config, used, runtime, no_args, {
        assert!(runtime.directives.is_empty());
    });
    Ok(())
}

#[test]
fn directive_no_args_rejects_arguments_and_marks_use() {
    let mut used = HashSet::new();
    directive_no_args(&block(vec![("runtime", vec![])]), &mut used).unwrap();
    assert_eq!(used, HashSet::from(["runtime".to_string()]));

    assert_eq!(
        message(directive_no_args(
            &block(vec![("runtime", vec![boolean(true)])]),
            &mut HashSet::new()
        )),
        "Invalid directive 'runtime': expected 0 argument(s), got 1"
    );
}

#[test]
fn directive_without_the_name_is_not_marked_used() {
    let mut used = HashSet::new();
    directive_no_args(&block(vec![]), &mut used).unwrap();
    assert!(used.is_empty());
}

fn directive_exact(config: &ServerConfigurationBlock) -> Validation {
    crate::validate_directive!(config, HashSet::<String>::new(), port, args(1) => [ServerConfigurationValue::Number(_, _)], {
        assert!(port.directives.is_empty());
    });
    Ok(())
}

#[test]
fn directive_exact_count_checks_count_then_type() {
    directive_exact(&block(vec![("port", vec![number(80)])])).unwrap();
    assert_eq!(
        message(directive_exact(&block(vec![(
            "port",
            vec![number(80), number(81)]
        )]))),
        "Invalid directive 'port': expected 1 argument(s), got 2"
    );
    assert_eq!(
        message(directive_exact(&block(vec![("port", vec![string("80")])]))),
        "Invalid directive: argument type mismatch at position 0"
    );
}

fn directive_exact_two(config: &ServerConfigurationBlock) -> Validation {
    crate::validate_directive!(config, HashSet::<String>::new(), pair, args(2) => [
        ServerConfigurationValue::String(_, _),
        ServerConfigurationValue::Number(_, _)
    ], {
        assert!(pair.directives.is_empty());
    });
    Ok(())
}

#[test]
fn directive_exact_count_checks_each_position() {
    directive_exact_two(&block(vec![("pair", vec![string("a"), number(1)])])).unwrap();
    assert_eq!(
        message(directive_exact_two(&block(vec![(
            "pair",
            vec![string("a"), string("b")]
        )]))),
        "Invalid directive: argument type mismatch at position 1"
    );
}

fn directive_optional(config: &ServerConfigurationBlock) -> usize {
    let mut runs = 0;
    crate::validate_directive!(config, HashSet::<String>::new(), debug, optional, {
        assert!(debug.is_none());
        runs += 1;
    });
    runs
}

#[test]
fn directive_optional_runs_once_per_entry() {
    assert_eq!(directive_optional(&block(vec![])), 0);
    assert_eq!(
        directive_optional(&block(vec![
            ("debug", vec![]),
            ("debug", vec![string("anything"), number(1)])
        ])),
        2
    );
}

fn directive_optional_any(config: &ServerConfigurationBlock) -> usize {
    let mut runs = 0;
    crate::validate_directive!(config, HashSet::<String>::new(), flags, optional args(?), {
        assert!(flags.is_none());
        runs += 1;
    });
    runs
}

#[test]
fn directive_optional_any_accepts_any_arguments() {
    assert_eq!(directive_optional_any(&block(vec![("flags", vec![])])), 1);
    assert_eq!(
        directive_optional_any(&block(vec![("flags", vec![boolean(true), string("x")])])),
        1
    );
}

fn directive_optional_exact(config: &ServerConfigurationBlock) -> Validation {
    crate::validate_directive!(config, HashSet::<String>::new(), enabled, optional args(1) => [ServerConfigurationValue::Boolean(_, _)], {
        assert!(enabled.directives.is_empty());
    });
    Ok(())
}

#[test]
fn directive_optional_exact_allows_no_arguments() {
    directive_optional_exact(&block(vec![("enabled", vec![])])).unwrap();
    directive_optional_exact(&block(vec![("enabled", vec![boolean(false)])])).unwrap();
    assert_eq!(
        message(directive_optional_exact(&block(vec![(
            "enabled",
            vec![boolean(true), boolean(false)]
        )]))),
        "Invalid directive 'enabled': expected 1 argument(s), got 2"
    );
    assert_eq!(
        message(directive_optional_exact(&block(vec![(
            "enabled",
            vec![string("yes")]
        )]))),
        "Invalid directive: argument type mismatch at position 0"
    );
}

fn directive_optional_all(config: &ServerConfigurationBlock) -> Validation {
    crate::validate_directive!(config, HashSet::<String>::new(), tags, optional args(*) => [ServerConfigurationValue::String(_, _)], {
        assert!(tags.is_none());
    });
    Ok(())
}

#[test]
fn directive_optional_all_checks_every_argument() {
    directive_optional_all(&block(vec![("tags", vec![])])).unwrap();
    directive_optional_all(&block(vec![("tags", vec![string("a"), string("b")])])).unwrap();
    assert_eq!(
        message(directive_optional_all(&block(vec![(
            "tags",
            vec![string("a"), number(1)]
        )]))),
        "Invalid directive 'tags': argument type mismatch at position 1"
    );
}

fn directive_optional_or(config: &ServerConfigurationBlock) -> Validation {
    crate::validate_directive!(config, HashSet::<String>::new(), setting, optional
        args(1) => [ServerConfigurationValue::Boolean(_, _)]
        | args(2) => [ServerConfigurationValue::String(_, _), ServerConfigurationValue::Number(_, _)]
    , {
        assert!(setting.directives.is_empty());
    });
    Ok(())
}

#[test]
fn directive_optional_or_accepts_any_listed_signature() {
    directive_optional_or(&block(vec![("setting", vec![])])).unwrap();
    directive_optional_or(&block(vec![("setting", vec![boolean(true)])])).unwrap();
    directive_optional_or(&block(vec![("setting", vec![string("a"), number(1)])])).unwrap();
    assert_eq!(
        message(directive_optional_or(&block(vec![(
            "setting",
            vec![string("a")]
        )]))),
        "Invalid directive 'setting': argument count or type mismatch (expected one of the valid signatures)"
    );
}

fn nested_exact(block: &ServerConfigurationBlock, used: &mut HashSet<String>) -> Validation {
    crate::validate_nested!(block, used(used), io_uring, args(1) => [ServerConfigurationValue::Boolean(_, _)]);
    Ok(())
}

#[test]
fn nested_exact_count_checks_count_then_type_and_marks_use() {
    let mut used = HashSet::new();
    nested_exact(&block(vec![("io_uring", vec![boolean(true)])]), &mut used).unwrap();
    assert_eq!(used, HashSet::from(["io_uring".to_string()]));

    assert_eq!(
        message(nested_exact(
            &block(vec![("io_uring", vec![])]),
            &mut HashSet::new()
        )),
        "Invalid directive 'block': expected 1 argument(s) in 'io_uring' subdirective, got 0"
    );
    assert_eq!(
        message(nested_exact(
            &block(vec![("io_uring", vec![string("yes")])]),
            &mut HashSet::new()
        )),
        "Invalid directive 'block': invalid type for 'io_uring' subdirective at position 0"
    );
}

fn nested_exact_two(block: &ServerConfigurationBlock) -> Validation {
    crate::validate_nested!(block, options, args(2) => [
        ServerConfigurationValue::String(_, _),
        ServerConfigurationValue::Number(_, _)
    ]);
    Ok(())
}

#[test]
fn nested_exact_count_checks_each_position() {
    nested_exact_two(&block(vec![("options", vec![string("a"), number(1)])])).unwrap();
    assert_eq!(
        message(nested_exact_two(&block(vec![(
            "options",
            vec![string("a"), string("b")]
        )]))),
        "Invalid directive 'block': invalid type for 'options' subdirective at position 1"
    );
}

fn nested_all(block: &ServerConfigurationBlock) -> Validation {
    crate::validate_nested!(block, tags, args(*) => [ServerConfigurationValue::String(_, _)]);
    Ok(())
}

#[test]
fn nested_all_checks_every_argument() {
    nested_all(&block(vec![("tags", vec![])])).unwrap();
    nested_all(&block(vec![("tags", vec![string("a"), string("b")])])).unwrap();
    assert_eq!(
        message(nested_all(&block(vec![(
            "tags",
            vec![string("a"), number(1)]
        )]))),
        "Invalid directive 'block': invalid type for 'tags' subdirective at position 1"
    );
}

fn nested_children(block: &ServerConfigurationBlock) -> Validation {
    crate::validate_nested!(block, pool, {
        crate::validate_nested!(pool, size, args(1) => [ServerConfigurationValue::Number(_, _)]);
    });
    Ok(())
}

#[test]
fn nested_children_validates_the_child_block() {
    nested_children(&with_children(
        "pool",
        block(vec![("size", vec![number(4)])]),
    ))
    .unwrap();
    assert_eq!(
        message(nested_children(&with_children(
            "pool",
            block(vec![("size", vec![string("4")])])
        ))),
        "Invalid directive 'pool': invalid type for 'size' subdirective at position 0"
    );
}

fn nested_optional(block: &ServerConfigurationBlock, used: &mut HashSet<String>) {
    crate::validate_nested!(block, used(used), debug, optional);
}

#[test]
fn nested_optional_only_marks_use() {
    let mut used = HashSet::new();
    nested_optional(
        &block(vec![("debug", vec![number(1), string("x")])]),
        &mut used,
    );
    assert_eq!(used, HashSet::from(["debug".to_string()]));
}

fn nested_optional_exact(block: &ServerConfigurationBlock) -> Validation {
    crate::validate_nested!(block, setting, optional args(1) => [ServerConfigurationValue::Boolean(_, _)]);
    Ok(())
}

#[test]
fn nested_optional_exact_checks_type() {
    nested_optional_exact(&block(vec![])).unwrap();
    nested_optional_exact(&block(vec![("setting", vec![boolean(true)])])).unwrap();
    assert_eq!(
        message(nested_optional_exact(&block(vec![(
            "setting",
            vec![number(1)]
        )]))),
        "Invalid directive 'block': invalid type for 'setting' subdirective at position 0"
    );
}

fn nested_optional_any(block: &ServerConfigurationBlock) -> Validation {
    crate::validate_nested!(block, items, optional args(?) => [ServerConfigurationValue::String(_, _)]);
    Ok(())
}

#[test]
fn nested_optional_any_checks_the_listed_position() {
    nested_optional_any(&block(vec![("items", vec![])])).unwrap();
    nested_optional_any(&block(vec![("items", vec![string("a")])])).unwrap();
    assert_eq!(
        message(nested_optional_any(&block(vec![(
            "items",
            vec![number(1)]
        )]))),
        "Invalid directive 'block': invalid type for 'items' subdirective at position 0"
    );
}

fn nested_optional_or(block: &ServerConfigurationBlock) -> Validation {
    crate::validate_nested!(block, pass, optional
        args(1) => [ServerConfigurationValue::Boolean(_, _)]
        | args(0) => [ServerConfigurationValue::Boolean(_, _)]);
    Ok(())
}

#[test]
fn nested_optional_or_accepts_any_listed_signature() {
    nested_optional_or(&block(vec![("pass", vec![])])).unwrap();
    nested_optional_or(&block(vec![("pass", vec![boolean(false)])])).unwrap();
    assert_eq!(
        message(nested_optional_or(&block(vec![(
            "pass",
            vec![string("no")]
        )]))),
        "Invalid directive 'block': argument count or type mismatch in 'pass' subdirective (expected one of the valid signatures)"
    );
}

fn nested_or(block: &ServerConfigurationBlock) -> Validation {
    crate::validate_nested!(block, value,
        args(1) => [ServerConfigurationValue::Number(_, _)]
        | args(2) => [ServerConfigurationValue::String(_, _), ServerConfigurationValue::Number(_, _)]);
    Ok(())
}

#[test]
fn nested_or_rejects_a_signature_not_listed() {
    nested_or(&block(vec![("value", vec![number(1)])])).unwrap();
    nested_or(&block(vec![("value", vec![string("a"), number(1)])])).unwrap();
    assert_eq!(
        message(nested_or(&block(vec![("value", vec![])]))),
        "Invalid directive 'block': argument count or type mismatch in 'value' subdirective (expected one of the valid signatures)"
    );
}

#[test]
fn unused_subdirectives_are_reported_once_per_entry() {
    let block = block(vec![
        ("known", vec![]),
        ("unknown", vec![]),
        ("unknown", vec![number(1)]),
    ]);
    let used = HashSet::from(["known".to_string()]);
    let mut diagnostics: Vec<ConfigurationValidatorDiagnostic> = Vec::new();
    let scope = Some("example.com".to_string());
    crate::check_unused_subdirectives!(block, used, diagnostics, scope);

    assert_eq!(diagnostics.len(), 2);
    for diagnostic in &diagnostics {
        std::assert_matches!(
            diagnostic.kind,
            ConfigurationValidatorDiagnosticKind::UnknownDirective
        );
        assert_eq!(diagnostic.message, "`unknown` is unused in the block");
        assert_eq!(diagnostic.scope.as_deref(), Some("example.com"));
    }
}

fn nested_optional_any_pair(block: &ServerConfigurationBlock) -> Validation {
    crate::validate_nested!(block, items, optional args(?) => [
        ServerConfigurationValue::String(_, _),
        ServerConfigurationValue::Number(_, _)
    ]);
    Ok(())
}

// Requirement: positions past the last argument are not checked, so a
// directive with fewer arguments than patterns is validated, not indexed
// out of bounds.
#[test]
fn nested_patterns_past_the_last_argument_are_not_checked() {
    nested_optional_any_pair(&block(vec![("items", vec![string("a")])])).unwrap();
    assert_eq!(
        message(nested_optional_any_pair(&block(vec![(
            "items",
            vec![number(1)]
        )]))),
        "Invalid directive 'block': invalid type for 'items' subdirective at position 0"
    );
}

fn directive_optional_or_empty(config: &ServerConfigurationBlock) -> Validation {
    crate::validate_directive!(config, HashSet::<String>::new(), no_verification, optional
        args(1) => [ServerConfigurationValue::Boolean(_, _)]
        | args(0) => [ServerConfigurationValue::Boolean(_, _)]
    , {
        assert!(no_verification.directives.is_empty());
    });
    Ok(())
}

// Requirement: an `args(0)` signature matches a directive with no
// arguments whatever its patterns, in both macros.
#[test]
fn empty_signature_matches_no_arguments_in_both_macros() {
    directive_optional_or_empty(&block(vec![("no_verification", vec![])])).unwrap();
    directive_optional_or_empty(&block(vec![("no_verification", vec![boolean(true)])])).unwrap();
    nested_optional_or(&block(vec![("pass", vec![])])).unwrap();
}
