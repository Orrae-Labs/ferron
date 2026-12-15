use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

use super::*;
use crate::error::{CrossFileHost, PlainStringUse, SourcePosition, TranslationError};
use ferron_core::config::ServerConfigurationHostFilters;

struct TestDir {
    dir: tempfile::TempDir,
}

impl TestDir {
    fn new() -> Self {
        let dir = tempfile::Builder::new()
            .prefix("ferron-config-ferronconf-")
            .tempdir()
            .expect("failed to create test directory");

        Self { dir }
    }

    fn path(&self) -> &Path {
        self.dir.path()
    }

    fn write(&self, name: &str, contents: &str) -> PathBuf {
        let path = self.path().join(name);
        fs::write(&path, contents).expect("failed to write configuration file");
        path
    }
}

fn adapt_file(path: &Path) -> ServerConfiguration {
    let mut params = HashMap::new();
    params.insert("file".to_string(), path.display().to_string());

    FerronConfConfigurationAdapter::new()
        .adapt(&params)
        .expect("configuration should adapt successfully")
        .0
}

#[test]
fn adapt_loads_includes_and_merges_global_and_host_blocks() {
    let dir = TestDir::new();
    let shared = dir.write(
        "shared.conf",
        r#"
{
    runtime {
        workers 4
    }
}

match is_cli {
    request.header.user_agent ~ "curl"
}

example.com {
    header X-Shared 1
}
"#,
    );

    let main = dir.write(
        "main.conf",
        r#"
include "shared.conf"

{
    runtime {
        io_uring true
    }
}

match is_api {
    request.path ~ "^/api"
}

example.com {
    root /srv/www
    if is_api {
        header X-Api 1
    }
}

http example.com {
    header X-Explicit 1
}

example.com {
    header X-Test 2
}

http example.com:8080 {
    header X-Port 8080
}
"#,
    );

    let config = adapt_file(&main);
    let shared_path = shared.display().to_string();

    let runtime = config
        .global_config
        .directives
        .get("runtime")
        .expect("runtime directives should exist");
    assert_eq!(runtime.len(), 2);
    assert_eq!(
        runtime[0]
            .span
            .as_ref()
            .and_then(|span| span.file.as_deref()),
        Some(shared_path.as_str())
    );

    let http_ports = config.ports.get("http").expect("http ports should exist");
    let default_port = http_ports
        .iter()
        .find(|port| port.port.is_none())
        .expect("default http port should exist");
    assert_eq!(default_port.hosts.len(), 1);

    let (filters, block) = &default_port.hosts[0];
    assert_eq!(filters.host.as_deref(), Some("example.com"));
    assert_eq!(block.directives.get("root").map(Vec::len), Some(1));
    assert_eq!(block.directives.get("header").map(Vec::len), Some(3));
    assert!(block.matchers.contains_key("is_api"));
    assert!(block.matchers.contains_key("is_cli"));

    let if_entry = block
        .directives
        .get("if")
        .and_then(|entries| entries.first())
        .expect("if directive should exist");
    let if_block = if_entry
        .children
        .as_ref()
        .expect("if directive should have a child block");
    assert!(if_block.matchers.contains_key("is_api"));
    assert!(if_block.matchers.contains_key("is_cli"));

    let port_8080 = http_ports
        .iter()
        .find(|port| port.port == Some(8080))
        .expect("http:8080 config should exist");
    assert_eq!(port_8080.hosts.len(), 1);
    assert_eq!(port_8080.hosts[0].0.host.as_deref(), Some("example.com"));
}

#[test]
fn adapt_expands_snippets_inside_blocks() {
    let dir = TestDir::new();
    dir.write(
        "shared.conf",
        r"
snippet shared_defaults {
    header X-Shared 1
}
",
    );

    let main = dir.write(
        "main.conf",
        r#"
include "shared.conf"

snippet local_defaults {
    header X-Local 1
}

example.com {
    include shared_defaults
    use local_defaults
    header X-Direct 1
}
"#,
    );

    let config = adapt_file(&main);

    let http_ports = config.ports.get("http").expect("http ports should exist");
    let host = &http_ports
        .iter()
        .find(|port| port.port.is_none())
        .expect("default http port should exist")
        .hosts[0]
        .1;

    assert_eq!(host.directives.get("header").map(Vec::len), Some(3));
}

#[test]
fn adapt_rejects_include_cycles() {
    let dir = TestDir::new();
    let main = dir.write("main.conf", "include \"other.conf\"\n");
    dir.write("other.conf", "include \"main.conf\"\n");

    let main = fs::canonicalize(main).expect("main.conf should resolve");
    let other = fs::canonicalize(dir.path().join("other.conf")).expect("other.conf should resolve");

    let error = adapt_file_error(&main);

    std::assert_matches!(
        translation_error(&error),
        TranslationError::IncludeCycle { chain } if *chain == [main.clone(), other.clone(), main.clone()]
    );
    assert_eq!(
        error.to_string(),
        format!(
            "Include cycle detected: {} -> {} -> {}",
            main.display(),
            other.display(),
            main.display()
        )
    );
    assert!(error.span.is_none());
}

fn adapt_file_error(path: &Path) -> ConfigurationAdapterError {
    let mut params = HashMap::new();
    params.insert("file".to_string(), path.display().to_string());

    match FerronConfConfigurationAdapter::new().adapt(&params) {
        Ok(_) => panic!("configuration should fail to adapt"),
        Err(error) => error,
    }
}

fn translation_error(error: &ConfigurationAdapterError) -> &TranslationError {
    error
        .inner
        .downcast_ref::<TranslationError>()
        .expect("error should be a translation error")
}

fn cross_file_hosts(error: &TranslationError) -> &[CrossFileHost] {
    match error {
        TranslationError::HostsInSeveralFiles { duplicates } => duplicates,
        TranslationError::ResolveFile { .. }
        | TranslationError::ReadFile { .. }
        | TranslationError::Parse { .. }
        | TranslationError::IncludeCycle { .. }
        | TranslationError::IncludeArgumentCount { .. }
        | TranslationError::IncludePattern { .. }
        | TranslationError::IncludeEntry { .. }
        | TranslationError::NotPlainString { .. }
        | TranslationError::DuplicateMatcher { .. }
        | TranslationError::DuplicateSnippet { .. }
        | TranslationError::NestedHostBlock { .. }
        | TranslationError::SnippetCycle { .. } => {
            panic!("expected a cross-file host error, got: {error}")
        }
    }
}

fn canonical(path: &Path) -> PathBuf {
    fs::canonicalize(path).expect("path should resolve")
}

/// Write a main config that includes `sites/*.ferron` plus two site files
/// that both claim `shop.example.com`, on line 2 of `org-a.ferron` and on
/// line 3 of `org-b.ferron`.
fn write_two_sites_claiming_same_host(dir: &TestDir, global: &str) -> PathBuf {
    fs::create_dir_all(dir.path().join("sites")).expect("failed to create sites directory");
    dir.write(
        "sites/org-a.ferron",
        r"
shop.example.com {
    root /srv/org-a
}
",
    );
    dir.write(
        "sites/org-b.ferron",
        r"

shop.example.com {
    root /srv/org-b
}
",
    );
    dir.write(
        "main.conf",
        &format!("{global}\ninclude \"sites/*.ferron\"\n"),
    )
}

#[test]
fn adapt_merges_same_host_across_files_by_default() {
    let dir = TestDir::new();
    let main = write_two_sites_claiming_same_host(&dir, "");

    let config = adapt_file(&main);
    let http_ports = config.ports.get("http").expect("http ports should exist");
    let hosts = &http_ports
        .iter()
        .find(|port| port.port.is_none())
        .expect("default http port should exist")
        .hosts;

    assert_eq!(hosts.len(), 1);
    assert_eq!(hosts[0].1.directives.get("root").map(Vec::len), Some(2));
}

#[test]
fn adapt_strict_hosts_rejects_same_host_across_files() {
    let dir = TestDir::new();
    let main = write_two_sites_claiming_same_host(&dir, "{\n    strict_hosts\n}\n");

    let error = adapt_file_error(&main);

    let duplicates = cross_file_hosts(translation_error(&error));
    let [duplicate] = duplicates else {
        panic!("expected one duplicate host, got: {duplicates:?}");
    };
    assert_eq!(duplicate.host, "http shop.example.com");
    assert_eq!(
        duplicate.first.file,
        canonical(&dir.path().join("sites/org-a.ferron"))
    );
    assert_eq!(
        duplicate.again.file,
        canonical(&dir.path().join("sites/org-b.ferron"))
    );

    let error = error.to_string();
    assert!(
        error.contains("Host 'http shop.example.com' is defined in more than one file"),
        "unexpected error: {error}"
    );
    assert!(
        error.ends_with(" (`strict_hosts` is enabled)"),
        "unexpected error: {error}"
    );
}

#[test]
fn adapt_strict_hosts_reports_first_definition_location() {
    let dir = TestDir::new();
    let main = write_two_sites_claiming_same_host(&dir, "strict_hosts true\n");

    let first = SourcePosition {
        file: canonical(&dir.path().join("sites/org-a.ferron")),
        line: 2,
        column: 1,
    };
    let again = SourcePosition {
        file: canonical(&dir.path().join("sites/org-b.ferron")),
        line: 3,
        column: 1,
    };

    let error = adapt_file_error(&main);

    assert_eq!(
        cross_file_hosts(translation_error(&error)),
        [CrossFileHost {
            host: "http shop.example.com".to_string(),
            first: first.clone(),
            again: again.clone(),
        }]
    );
    assert_eq!(
        error.to_string(),
        format!(
            "Host 'http shop.example.com' is defined in more than one file: \
             first in file '{}' at line 2, column 1, \
             again in file '{}' at line 3, column 1 (`strict_hosts` is enabled)",
            first.file.display(),
            again.file.display()
        )
    );
}

#[test]
fn adapt_strict_hosts_false_keeps_merging() {
    let dir = TestDir::new();
    let main = write_two_sites_claiming_same_host(&dir, "{\n    strict_hosts false\n}\n");

    let config = adapt_file(&main);
    let http_ports = config.ports.get("http").expect("http ports should exist");
    assert_eq!(http_ports[0].hosts.len(), 1);
}

#[test]
fn adapt_strict_hosts_allows_same_host_twice_in_one_file() {
    let dir = TestDir::new();
    let main = dir.write(
        "main.conf",
        r"
{
    strict_hosts
}

example.com {
    root /srv/www
}

example.com {
    header X-Test 1
}
",
    );

    let config = adapt_file(&main);
    let http_ports = config.ports.get("http").expect("http ports should exist");
    let host = &http_ports[0].hosts[0].1;

    assert!(host.directives.contains_key("root"));
    assert!(host.directives.contains_key("header"));
}

#[test]
fn adapt_strict_hosts_allows_same_hostname_on_different_ports() {
    let dir = TestDir::new();
    fs::create_dir_all(dir.path().join("sites")).expect("failed to create sites directory");
    dir.write("sites/a.ferron", "example.com:8080 {\n    root /srv/a\n}\n");
    dir.write("sites/b.ferron", "example.com:8081 {\n    root /srv/b\n}\n");
    let main = dir.write(
        "main.conf",
        "{\n    strict_hosts\n}\ninclude \"sites/*.ferron\"\n",
    );

    let config = adapt_file(&main);
    let http_ports = config.ports.get("http").expect("http ports should exist");
    assert_eq!(http_ports.len(), 2);
}

#[test]
fn adapt_strict_hosts_rejects_wildcard_host_across_files() {
    let dir = TestDir::new();
    dir.write("other.conf", "*:8080 {\n    root /srv/b\n}\n");
    let main = dir.write(
        "main.conf",
        "{\n    strict_hosts\n}\n*:8080 {\n    root /srv/a\n}\ninclude \"other.conf\"\n",
    );

    let error = adapt_file_error(&main);
    let duplicates = cross_file_hosts(translation_error(&error));
    let hosts = duplicates
        .iter()
        .map(|duplicate| duplicate.host.as_str())
        .collect::<Vec<_>>();
    assert_eq!(hosts, ["http *:8080"]);

    let error = error.to_string();
    assert!(
        error.contains("Host 'http *:8080'"),
        "unexpected error: {error}"
    );
}

#[test]
fn adapt_orders_hosts_wildcard_then_names_then_ips() {
    // Requirement: within one port, merged hosts come out wildcard first, then
    // hostnames in name order, then IP addresses in address order.
    let dir = TestDir::new();
    let main = dir.write(
        "main.conf",
        "10.0.0.1 {\n    root /a\n}\nb.example.com {\n    root /b\n}\n* {\n    root /c\n}\na.example.com {\n    root /d\n}\n",
    );

    let config = adapt_file(&main);
    let http_ports = config.ports.get("http").expect("http ports should exist");
    assert_eq!(http_ports.len(), 1);
    let filters = http_ports[0]
        .hosts
        .iter()
        .map(|(filters, _)| filters.clone())
        .collect::<Vec<_>>();

    let ip = "10.0.0.1".parse().expect("valid IP address");
    assert_eq!(
        filters,
        [
            ServerConfigurationHostFilters {
                ip: None,
                host: None
            },
            ServerConfigurationHostFilters {
                ip: None,
                host: Some("a.example.com".to_string()),
            },
            ServerConfigurationHostFilters {
                ip: None,
                host: Some("b.example.com".to_string()),
            },
            ServerConfigurationHostFilters {
                ip: Some(ip),
                host: None
            },
        ]
    );
}

#[test]
fn adapt_block_snippet_shadows_top_level_snippet() {
    // Requirement: a snippet defined inside a block shadows a top-level
    // snippet with the same name for uses inside that block, and the
    // top-level snippet still applies elsewhere.
    let dir = TestDir::new();
    let main = dir.write(
        "main.conf",
        r"
snippet defaults {
    header X-Outer 1
}

inner.example.com {
    snippet defaults {
        header X-Inner 1
    }
    use defaults
}

outer.example.com {
    use defaults
}
",
    );

    let config = adapt_file(&main);
    let http_ports = config.ports.get("http").expect("http ports should exist");
    let header_name_of = |host: &str| {
        let (_, block) = http_ports[0]
            .hosts
            .iter()
            .find(|(filters, _)| filters.host.as_deref() == Some(host))
            .expect("host should exist");
        let headers = block.directives.get("header").expect("header should exist");
        assert_eq!(headers.len(), 1);
        headers[0].args[0].as_str().map(str::to_string)
    };

    assert_eq!(
        header_name_of("inner.example.com").as_deref(),
        Some("X-Inner")
    );
    assert_eq!(
        header_name_of("outer.example.com").as_deref(),
        Some("X-Outer")
    );
}

#[test]
fn adapt_rejects_snippet_cycles() {
    let dir = TestDir::new();
    let main = dir.write(
        "main.conf",
        "snippet a {\n    use b\n}\nsnippet b {\n    use a\n}\nexample.com {\n    use a\n}\n",
    );

    let error = adapt_file_error(&main);

    std::assert_matches!(
        translation_error(&error),
        TranslationError::SnippetCycle { chain } if *chain == ["a", "b", "a"]
    );
    assert_eq!(error.to_string(), "Snippet cycle detected: a -> b -> a");
}

#[test]
fn adapt_rejects_duplicate_matchers() {
    let dir = TestDir::new();
    let main = dir.write(
        "main.conf",
        "match api {\n    request.path ~ \"^/api\"\n}\nmatch api {\n    request.path ~ \"^/v2\"\n}\n",
    );
    let at = SourcePosition {
        file: canonical(&main),
        line: 4,
        column: 1,
    };

    let error = adapt_file_error(&main);

    std::assert_matches!(
        translation_error(&error),
        TranslationError::DuplicateMatcher { name, at: reported } if name == "api" && *reported == at
    );
    assert_eq!(error.to_string(), format!("Duplicate matcher 'api' ({at})"));
}

#[test]
fn adapt_rejects_duplicate_snippets() {
    let dir = TestDir::new();
    let main = dir.write(
        "main.conf",
        "snippet common {\n    header X-A 1\n}\nsnippet common {\n    header X-B 1\n}\n",
    );
    let at = SourcePosition {
        file: canonical(&main),
        line: 4,
        column: 1,
    };

    let error = adapt_file_error(&main);

    std::assert_matches!(
        translation_error(&error),
        TranslationError::DuplicateSnippet { name, at: reported } if name == "common" && *reported == at
    );
    assert_eq!(
        error.to_string(),
        format!("Duplicate snippet 'common' ({at})")
    );
}

#[test]
fn adapt_rejects_non_string_snippet_reference() {
    let dir = TestDir::new();
    let main = dir.write("main.conf", "example.com {\n    use 5\n}\n");
    let at = SourcePosition {
        file: canonical(&main),
        line: 2,
        column: 9,
    };

    let error = adapt_file_error(&main);

    std::assert_matches!(
        translation_error(&error),
        TranslationError::NotPlainString { usage: PlainStringUse::SnippetReference, at: reported } if *reported == at
    );
    assert_eq!(
        error.to_string(),
        format!("Snippet references must use a plain string literal ({at})")
    );
}

#[test]
fn adapt_rejects_top_level_include_with_two_arguments() {
    let dir = TestDir::new();
    let main = dir.write("main.conf", "include \"a.conf\" \"b.conf\"\n");
    let at = SourcePosition {
        file: canonical(&main),
        line: 1,
        column: 1,
    };

    let error = adapt_file_error(&main);

    std::assert_matches!(
        translation_error(&error),
        TranslationError::IncludeArgumentCount { at: reported } if *reported == at
    );
    assert_eq!(
        error.to_string(),
        format!("Top-level include directives require exactly one string argument ({at})")
    );
}

#[test]
fn adapt_parse_error_carries_its_span() {
    let dir = TestDir::new();
    let main = dir.write("main.conf", "example.com {\n    root /srv\n");
    let main = canonical(&main);

    let error = adapt_file_error(&main);

    std::assert_matches!(
        translation_error(&error),
        TranslationError::Parse { path, .. } if *path == main
    );
    let span = error.span.as_ref().expect("parse errors carry a span");
    assert_eq!(
        span.file.as_deref(),
        Some(main.display().to_string().as_str())
    );
    let prefix = format!(
        "Failed to parse configuration file '{}': Parse error at line {}, column {}: ",
        main.display(),
        span.line,
        span.column
    );
    let error = error.to_string();
    assert!(error.starts_with(&prefix), "unexpected error: {error}");
}

#[test]
fn adapt_reports_missing_file() {
    let dir = TestDir::new();
    let missing = dir.path().join("missing.conf");

    let error = adapt_file_error(&missing);

    std::assert_matches!(
        translation_error(&error),
        TranslationError::ResolveFile { path, .. } if *path == missing
    );
    assert_eq!(
        error.to_string(),
        format!(
            "Failed to resolve configuration file '{}'",
            missing.display()
        )
    );
    assert!(std::error::Error::source(&*error.inner).is_some());
}
