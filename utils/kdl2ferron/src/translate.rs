use std::collections::{BTreeMap, HashMap, VecDeque};

use crate::read_kdl::read_kdl_file;

const LETS_ENCRYPT_PRODUCTION: &str = "https://acme-v02.api.letsencrypt.org/directory";
const LETS_ENCRYPT_STAGING: &str = "https://acme-staging-v02.api.letsencrypt.org/directory";

/// Migration diagnostics for Ferron 2 to Ferron 3 conversion
#[derive(Debug, Clone, Default)]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct MigrationDiagnostics {
    pub warnings: Vec<String>,
    pub todos: Vec<String>,
}

impl MigrationDiagnostics {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    fn warn(&mut self, msg: impl Into<String>) {
        self.warnings.push(msg.into());
    }

    fn todo(&mut self, msg: impl Into<String>) {
        self.todos.push(msg.into());
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn translate(
    doc: &kdlite::dom::Document<'static>,
    snippets: &mut HashMap<String, kdlite::dom::Document<'static>>,
    diagnostics: &mut MigrationDiagnostics,
) -> Result<ferronconf::Config, anyhow::Error> {
    let mut config = ferronconf::Config {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements: vec![],
    };

    for node in &doc.nodes {
        match node.name() {
            "include" => {
                let value = node
                    .entries
                    .first()
                    .and_then(|e| kdl_str(&e.value))
                    .ok_or_else(|| anyhow::anyhow!("include node must have a value"))?;
                let glob_found = glob::glob(value)
                    .map_err(|e| anyhow::anyhow!("can't parse glob pattern: {e}"))?;
                for path in glob_found {
                    let kdl_document = read_kdl_file(
                        path.map_err(|e| anyhow::anyhow!("can't read file: {e}"))?
                            .as_path(),
                    )
                    .map_err(|e| anyhow::anyhow!("can't parse kdl file: {e}"))?;
                    config
                        .statements
                        .extend(translate(&kdl_document, snippets, diagnostics)?.statements);
                }
            }
            "snippet" => {
                let value = node
                    .entries
                    .first()
                    .and_then(|e| kdl_str(&e.value))
                    .ok_or_else(|| anyhow::anyhow!("snippet node must have a value"))?;
                if let Some(kdl_document) = node.children.clone() {
                    snippets.insert(value.to_string(), kdl_document);
                }
            }
            "use" => {
                let value = node
                    .entries
                    .first()
                    .and_then(|e| kdl_str(&e.value))
                    .ok_or_else(|| anyhow::anyhow!("snippet node must have a value"))?;
                if let Some(snippet) = snippets.get(&value.to_string()).cloned() {
                    config
                        .statements
                        .extend(translate(&snippet, snippets, diagnostics)?.statements);
                } else {
                    return Err(anyhow::anyhow!("snippet not found: {value}"));
                }
            }
            block_scope => {
                let block = process_block(
                    node.children
                        .as_ref()
                        .ok_or_else(|| anyhow::anyhow!("block node must have children"))?,
                    snippets,
                    diagnostics,
                )?;

                let stmt = if block_scope == "globals" {
                    ferronconf::Statement::GlobalBlock(block)
                } else {
                    ferronconf::Statement::HostBlock(ferronconf::HostBlock {
                        trailing_comment: None,
                        hosts: block_scope
                            .split(',')
                            .map(|scope| {
                                let host_port = scope.rsplit_once(':').and_then(|(host, port)| {
                                    port.parse::<u16>().ok().map(|port| (host, port))
                                });
                                ferronconf::HostPattern {
                                    labels: {
                                        let host = host_port.map_or(scope, |(host, _)| host);
                                        if host == "*" || host.is_empty() {
                                            ferronconf::HostLabels::Wildcard
                                        } else if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                                            ferronconf::HostLabels::IpAddr(ip)
                                        } else {
                                            ferronconf::HostLabels::Hostname(
                                                host.trim_matches('.')
                                                    .split('.')
                                                    .map(ToString::to_string)
                                                    .collect::<Vec<_>>(),
                                            )
                                        }
                                    },
                                    port: host_port.map(|(_, port)| port),
                                    protocol: None, // Implicit default "http"
                                    span: ferronconf::Span { line: 0, column: 0 },
                                }
                            })
                            .collect::<Vec<_>>(),
                        block,
                        span: ferronconf::Span { line: 0, column: 0 },
                    })
                };
                config.statements.push(stmt);
            }
        }
    }

    Ok(config)
}

/// A per-directive translator used by [`process_block`].
#[derive(Clone, Copy)]
enum DirectiveTranslator {
    /// A translator that cannot fail.
    Infallible(fn(&kdlite::dom::Node<'static>, &mut BlockContext<'_>)),
    /// A translator that rejects some inputs with an error.
    Fallible(fn(&kdlite::dom::Node<'static>, &mut BlockContext<'_>) -> Result<(), anyhow::Error>),
}

impl DirectiveTranslator {
    /// Runs the translator on `node`.
    ///
    /// # Errors
    ///
    /// Returns the error of a fallible translator.
    fn run(
        self,
        node: &kdlite::dom::Node<'static>,
        ctx: &mut BlockContext<'_>,
    ) -> Result<(), anyhow::Error> {
        match self {
            Self::Infallible(translate) => {
                translate(node, ctx);
                Ok(())
            }
            Self::Fallible(translate) => translate(node, ctx),
        }
    }
}

/// State shared by the directive translators while one block is processed.
struct BlockContext<'ctx> {
    snippets: &'ctx HashMap<String, kdlite::dom::Document<'static>>,
    diagnostics: &'ctx mut MigrationDiagnostics,
    statements: Vec<ferronconf::Statement>,
    /// Blocks such as `basic_auth` that several directives add to. Sorted, so
    /// the output is the same on every run.
    nested_directives: BTreeMap<String, ferronconf::Block>,
    /// Value of `log_date_format`.
    date_format: Option<String>,
    /// Collects the `log` directives.
    observability_log: ferronconf::Block,
    /// Collects the `error_log` directives.
    observability_error_log: ferronconf::Block,
    /// Collects the `otlp_*` directives.
    observability_otlp: ferronconf::Block,
}

/// Appends `option` to the block of the first `circuit_breaker` directive in
/// `proxy_statements`, adding that directive (and its block) when missing.
fn push_circuit_breaker_option(
    proxy_statements: &mut Vec<ferronconf::Statement>,
    option: ferronconf::Statement,
) {
    let existing = proxy_statements
        .iter_mut()
        .find_map(|statement| match statement {
            ferronconf::Statement::Directive(directive) if directive.name == "circuit_breaker" => {
                Some(directive)
            }
            ferronconf::Statement::Directive(_)
            | ferronconf::Statement::HostBlock(_)
            | ferronconf::Statement::MatchBlock(_)
            | ferronconf::Statement::GlobalBlock(_)
            | ferronconf::Statement::SnippetBlock(_)
            | ferronconf::Statement::Comment(_, _) => None,
        });
    if let Some(circuit_breaker) = existing {
        circuit_breaker
            .block
            .get_or_insert_with(empty_block)
            .statements
            .push(option);
    } else {
        let mut block = empty_block();
        block.statements.push(option);
        proxy_statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "circuit_breaker".to_string(),
            args: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
            block: Some(block),
        }));
    }
}

/// Returns `true` for a `provider` directive.
fn is_provider_directive(statement: &ferronconf::Statement) -> bool {
    match statement {
        ferronconf::Statement::Directive(directive) => directive.name == "provider",
        ferronconf::Statement::HostBlock(_)
        | ferronconf::Statement::MatchBlock(_)
        | ferronconf::Statement::GlobalBlock(_)
        | ferronconf::Statement::SnippetBlock(_)
        | ferronconf::Statement::Comment(_, _) => false,
    }
}

/// Returns an empty block with no position information.
fn empty_block() -> ferronconf::Block {
    ferronconf::Block {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements: vec![],
        span: ferronconf::Span { line: 0, column: 0 },
    }
}

/// Process a block and translate to Ferron 3 configuration
fn process_block(
    block: &kdlite::dom::Document<'static>,
    snippets: &HashMap<String, kdlite::dom::Document<'static>>,
    diagnostics: &mut MigrationDiagnostics,
) -> Result<ferronconf::Block, anyhow::Error> {
    let mut ctx = BlockContext {
        snippets,
        diagnostics,
        statements: Vec::new(),
        nested_directives: BTreeMap::new(),
        date_format: None,
        observability_log: empty_block(),
        observability_error_log: empty_block(),
        observability_otlp: empty_block(),
    };

    for node in &block.nodes {
        let name = node.name();
        let translator = tls_directive_translator(name)
            .or_else(|| backend_directive_translator(name))
            .or_else(|| proxy_directive_translator(name))
            .or_else(|| conditional_directive_translator(name))
            .or_else(|| snippet_directive_translator(name))
            .or_else(|| http_protocol_directive_translator(name))
            .or_else(|| networking_directive_translator(name))
            .or_else(|| routing_directive_translator(name));
        if let Some(translate_directive) = translator {
            translate_directive.run(node, &mut ctx)?;
        } else {
            ctx.diagnostics
                .todo(format!("Unsupported directive: {name}"));
            ctx.diagnostics.warn(format!(
                "Directive '{name}' is not supported and was ignored."
            ));
        }
    }

    let BlockContext {
        mut statements,
        nested_directives,
        observability_log,
        observability_error_log,
        observability_otlp,
        ..
    } = ctx;

    for (key, block) in nested_directives {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: key,
            args: vec![],
            block: Some(block),
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }

    if observability_log
        .statements
        .iter()
        .any(is_provider_directive)
    {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "observability".to_string(),
            args: vec![],
            block: Some(observability_log),
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
    if observability_error_log
        .statements
        .iter()
        .any(is_provider_directive)
    {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "observability".to_string(),
            args: vec![],
            block: Some(observability_error_log),
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
    if observability_otlp
        .statements
        .iter()
        .any(is_provider_directive)
    {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "observability".to_string(),
            args: vec![],
            block: Some(observability_otlp),
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }

    Ok(ferronconf::Block {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements,
        span: ferronconf::Span { line: 0, column: 0 },
    })
}

/// Returns the translator for a directive in the tls group, if `name` is one.
fn tls_directive_translator(name: &str) -> Option<DirectiveTranslator> {
    let translator: DirectiveTranslator = match name {
        "tls" => DirectiveTranslator::Infallible(translate_tls),
        "auto_tls" => DirectiveTranslator::Infallible(translate_auto_tls),
        "auto_tls_contact" => DirectiveTranslator::Infallible(translate_auto_tls_contact),
        "auto_tls_cache" => DirectiveTranslator::Infallible(translate_auto_tls_cache),
        "auto_tls_letsencrypt_production" | "auto_tls_directory" => {
            DirectiveTranslator::Infallible(translate_auto_tls_directory)
        }
        "auto_tls_challenge" => DirectiveTranslator::Infallible(translate_auto_tls_challenge),
        "auto_tls_no_verification" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_auto_tls_flags(node, ctx, "no_verification");
        }),
        "auto_tls_profile" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_auto_tls_flags(node, ctx, "profile");
        }),
        "auto_tls_on_demand" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_auto_tls_flags(node, ctx, "on_demand");
        }),
        "auto_tls_on_demand_ask" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_auto_tls_flags(node, ctx, "on_demand_ask");
        }),
        "auto_tls_on_demand_ask_no_verification" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_auto_tls_flags(node, ctx, "on_demand_ask_no_verification");
        }),
        "auto_tls_eab" => DirectiveTranslator::Infallible(translate_auto_tls_eab),
        "auto_tls_save_data" => DirectiveTranslator::Infallible(translate_auto_tls_save_data),
        "auto_tls_post_obtain_command" => {
            DirectiveTranslator::Infallible(translate_auto_tls_post_obtain_command)
        }
        "tls_cipher_suite" | "tls_ecdh_curve" | "tls_min_version" | "tls_max_version" => {
            DirectiveTranslator::Infallible(translate_tls_parameters)
        }
        "tls_client_certificate" => {
            DirectiveTranslator::Infallible(translate_tls_client_certificate)
        }
        "ocsp_stapling" => DirectiveTranslator::Infallible(translate_ocsp_stapling),
        "session_tickets" => DirectiveTranslator::Infallible(translate_session_tickets),
        _ => return None,
    };
    Some(translator)
}

/// Returns the translator for a directive in the backend group, if `name` is one.
fn backend_directive_translator(name: &str) -> Option<DirectiveTranslator> {
    let translator: DirectiveTranslator = match name {
        "cgi" => DirectiveTranslator::Infallible(translate_cgi),
        "cgi_extension" => DirectiveTranslator::Infallible(translate_cgi_extension),
        "cgi_interpreter" => DirectiveTranslator::Infallible(translate_cgi_interpreter),
        "cgi_environment" => DirectiveTranslator::Infallible(translate_cgi_environment),
        "scgi" => DirectiveTranslator::Infallible(translate_scgi),
        "scgi_environment" => DirectiveTranslator::Infallible(translate_scgi_environment),
        "fcgi" => DirectiveTranslator::Infallible(translate_fcgi),
        "fcgi_php" => DirectiveTranslator::Infallible(translate_fcgi_php),
        "fcgi_extension" => DirectiveTranslator::Infallible(translate_fcgi_extension),
        "fcgi_environment" => DirectiveTranslator::Infallible(translate_fcgi_environment),
        "trust_x_forwarded_for" => DirectiveTranslator::Infallible(translate_trust_x_forwarded_for),
        "status" => DirectiveTranslator::Fallible(translate_status),
        "user" => DirectiveTranslator::Infallible(translate_user),
        "block" => DirectiveTranslator::Infallible(translate_block),
        "allow" => DirectiveTranslator::Infallible(translate_allow),
        "abort" => DirectiveTranslator::Infallible(translate_abort),
        "limit" => DirectiveTranslator::Infallible(translate_limit),
        "log" => DirectiveTranslator::Infallible(translate_log),
        "error_log" => DirectiveTranslator::Infallible(translate_error_log),
        "otlp_logs" | "otlp_metrics" | "otlp_traces" => {
            DirectiveTranslator::Infallible(translate_otlp_endpoints)
        }
        "log_date_format" => DirectiveTranslator::Infallible(translate_log_date_format),
        "log_format" => DirectiveTranslator::Infallible(translate_log_format),
        "log_json" => DirectiveTranslator::Infallible(translate_log_json),
        "otlp_service_name" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_otlp_options(node, ctx, "service_name");
        }),
        "otlp_no_verification" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_otlp_options(node, ctx, "no_verification");
        }),
        "log_rotate_size"
        | "log_rotate_keep"
        | "error_log_rotate_size"
        | "error_log_rotate_keep" => DirectiveTranslator::Infallible(translate_log_rotation),
        _ => return None,
    };
    Some(translator)
}

/// Returns the translator for a directive in the proxy group, if `name` is one.
fn proxy_directive_translator(name: &str) -> Option<DirectiveTranslator> {
    let translator: DirectiveTranslator = match name {
        "proxy" => DirectiveTranslator::Infallible(translate_proxy),
        "lb_health_check" => DirectiveTranslator::Infallible(translate_lb_health_check),
        "lb_health_check_max_fails" => {
            DirectiveTranslator::Infallible(translate_lb_health_check_max_fails)
        }
        "proxy_no_verification"
        | "proxy_intercept_errors"
        | "proxy_keepalive"
        | "proxy_http2"
        | "lb_retry_connection"
        | "proxy_http2_only" => DirectiveTranslator::Infallible(translate_proxy_flags),
        "lb_algorithm" => DirectiveTranslator::Infallible(translate_lb_algorithm),
        "lb_health_check_window" => {
            DirectiveTranslator::Infallible(translate_lb_health_check_window)
        }
        "proxy_proxy_header" => DirectiveTranslator::Infallible(translate_proxy_proxy_header),
        "proxy_srv" => DirectiveTranslator::Infallible(translate_proxy_srv),
        "forward_proxy" => DirectiveTranslator::Infallible(translate_forward_proxy),
        "auth_to" => DirectiveTranslator::Infallible(translate_auth_to),
        "auth_to_no_verification" => {
            DirectiveTranslator::Infallible(translate_auth_to_no_verification)
        }
        "auth_to_copy" => DirectiveTranslator::Infallible(translate_auth_to_copy),
        "proxy_request_header" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_proxy_request_headers(node, ctx, RequestHeaderEdit::Add);
        }),
        "proxy_request_header_remove" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_proxy_request_headers(node, ctx, RequestHeaderEdit::Remove);
        }),
        "proxy_request_header_replace" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_proxy_request_headers(node, ctx, RequestHeaderEdit::Replace);
        }),
        "proxy_concurrent_conns" | "auth_to_concurrent_conns" => {
            DirectiveTranslator::Infallible(translate_concurrent_conns)
        }
        "forward_proxy_auth" => DirectiveTranslator::Infallible(translate_forward_proxy_auth),
        "root" => DirectiveTranslator::Infallible(translate_root),
        "etag" | "compressed" | "precompressed" | "directory_listing" | "dynamic_compressed" => {
            DirectiveTranslator::Infallible(translate_static_file_flags)
        }
        "mime_type" => DirectiveTranslator::Infallible(translate_mime_type),
        "index" => DirectiveTranslator::Infallible(translate_index),
        "cache" => DirectiveTranslator::Infallible(translate_cache),
        "cache_max_entries" => DirectiveTranslator::Infallible(translate_cache_max_entries),
        "cache_max_response_size" => {
            DirectiveTranslator::Infallible(translate_cache_max_response_size)
        }
        "cache_vary" => DirectiveTranslator::Infallible(translate_cache_vary),
        "cache_ignore" => DirectiveTranslator::Infallible(translate_cache_ignore),
        "file_cache_control" => DirectiveTranslator::Infallible(translate_file_cache_control),
        "replace" => DirectiveTranslator::Infallible(translate_replace),
        "replace_last_modified" => DirectiveTranslator::Infallible(translate_replace_last_modified),
        "replace_filter_types" => DirectiveTranslator::Infallible(translate_replace_filter_types),
        _ => return None,
    };
    Some(translator)
}

/// Returns the translator for a directive in the conditional group, if `name` is one.
fn conditional_directive_translator(name: &str) -> Option<DirectiveTranslator> {
    let translator: DirectiveTranslator = match name {
        "if" => DirectiveTranslator::Fallible(translate_if),
        "if_not" => DirectiveTranslator::Fallible(translate_if_not),
        "error_config" => DirectiveTranslator::Fallible(translate_error_config),
        "condition" => DirectiveTranslator::Fallible(translate_condition),
        "location" => DirectiveTranslator::Fallible(translate_location),
        _ => return None,
    };
    Some(translator)
}

/// Returns the translator for a directive in the snippet group, if `name` is one.
fn snippet_directive_translator(name: &str) -> Option<DirectiveTranslator> {
    let translator: DirectiveTranslator = match name {
        "use" => DirectiveTranslator::Fallible(translate_use),
        _ => return None,
    };
    Some(translator)
}

/// Returns the translator for a directive in the http protocol group, if `name` is one.
fn http_protocol_directive_translator(name: &str) -> Option<DirectiveTranslator> {
    let translator: DirectiveTranslator = match name {
        "default_http_port" => DirectiveTranslator::Infallible(translate_default_http_port),
        "default_https_port" => DirectiveTranslator::Infallible(translate_default_https_port),
        "protocols" => DirectiveTranslator::Infallible(translate_protocols),
        "timeout" => DirectiveTranslator::Fallible(translate_timeout),
        "h2_initial_window_size"
        | "h2_max_frame_size"
        | "h2_max_concurrent_streams"
        | "h2_max_header_list_size" => DirectiveTranslator::Fallible(translate_h2_settings),
        "h2_enable_connect_protocol" | "protocol_proxy" => {
            DirectiveTranslator::Infallible(translate_protocol_flags)
        }
        "buffer_request" | "buffer_response" => {
            DirectiveTranslator::Fallible(translate_buffer_sizes)
        }
        _ => return None,
    };
    Some(translator)
}

/// Returns the translator for a directive in the networking group, if `name` is one.
fn networking_directive_translator(name: &str) -> Option<DirectiveTranslator> {
    let translator: DirectiveTranslator = match name {
        "listen_ip" => DirectiveTranslator::Fallible(translate_listen_ip),
        "io_uring" => DirectiveTranslator::Infallible(translate_io_uring),
        "tcp_send_buffer" => DirectiveTranslator::Fallible(translate_tcp_send_buffer),
        "tcp_recv_buffer" => DirectiveTranslator::Fallible(translate_tcp_recv_buffer),
        _ => return None,
    };
    Some(translator)
}

/// Returns the translator for a directive in the routing group, if `name` is one.
fn routing_directive_translator(name: &str) -> Option<DirectiveTranslator> {
    let translator: DirectiveTranslator = match name {
        "header" => DirectiveTranslator::Infallible(translate_header),
        "header_remove" => DirectiveTranslator::Infallible(translate_header_remove),
        "header_replace" => DirectiveTranslator::Infallible(translate_header_replace),
        "server_administrator_email" => {
            DirectiveTranslator::Infallible(translate_server_administrator_email)
        }
        "error_page" => DirectiveTranslator::Infallible(translate_error_page),
        "wwwredirect" => DirectiveTranslator::Infallible(translate_wwwredirect),
        "allow_double_slashes" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_url_flags(node, ctx, "allow_double_slashes");
        }),
        "no_redirect_to_https" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_url_flags(node, ctx, "https_redirect");
        }),
        "rewrite_log" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_url_flags(node, ctx, "rewrite_log");
        }),
        "no_trailing_redirect" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_url_flags(node, ctx, "trailing_slash_redirect");
        }),
        "disable_url_sanitizer" => DirectiveTranslator::Infallible(|node, ctx| {
            translate_url_flags(node, ctx, "url_sanitize");
        }),
        "rewrite" => DirectiveTranslator::Infallible(translate_rewrite),
        _ => return None,
    };
    Some(translator)
}

/// Translates the `tls` directive.
fn translate_tls(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let cert = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let key = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));

    let mut tls_block = ferronconf::Block {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements: vec![],
        span: ferronconf::Span { line: 0, column: 0 },
    };
    if let (Some(cert), Some(key)) = (cert, key) {
        tls_block
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "provider".to_string(),
                args: vec![ferronconf::Value::String(
                    "manual".to_string(),
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
        tls_block
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "cert".to_string(),
                args: vec![ferronconf::Value::String(
                    cert,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
        tls_block
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "key".to_string(),
                args: vec![ferronconf::Value::String(
                    key,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
    statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
        trailing_comment: None,
        name: "tls".to_string(),
        args: vec![],
        block: Some(tls_block),
        span: ferronconf::Span { line: 0, column: 0 },
    }));
}

/// Translates the `auto_tls` directive.
fn translate_auto_tls(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    if enabled {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "provider".to_string(),
                args: vec![ferronconf::Value::String(
                    "acme".to_string(),
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `auto_tls_contact` directive.
fn translate_auto_tls_contact(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let contact = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(contact) = contact {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "contact".to_string(),
                args: vec![ferronconf::Value::String(
                    contact,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `auto_tls_cache` directive.
fn translate_auto_tls_cache(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let cache = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(cache) = cache {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "cache".to_string(),
                args: vec![ferronconf::Value::String(
                    cache,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `auto_tls_letsencrypt_production`, `auto_tls_directory` directives.
fn translate_auto_tls_directory(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let value = node.entries.first().and_then(|e| match &e.value {
        kdlite::dom::Value::String(s) => Some(s.to_string()),
        kdlite::dom::Value::Bool(b) => Some(if *b {
            LETS_ENCRYPT_PRODUCTION.to_string()
        } else {
            LETS_ENCRYPT_STAGING.to_string()
        }),
        kdlite::dom::Value::Integer(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Null => None,
    });
    if let Some(value) = value {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "directory".to_string(),
                args: vec![ferronconf::Value::String(
                    value,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `auto_tls_challenge` directive.
fn translate_auto_tls_challenge(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let challenge = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(challenge) = challenge {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "challenge".to_string(),
                args: vec![ferronconf::Value::String(
                    challenge,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `auto_tls_no_verification`, `auto_tls_profile`, `auto_tls_on_demand`, `auto_tls_on_demand_ask`, `auto_tls_on_demand_ask_no_verification` directives.
///
/// `name` is the Ferron 3 `tls` block option the directive maps to.
fn translate_auto_tls_flags(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
    name: &str,
) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let value = node.entries.first().map(|e| match &e.value {
        kdlite::dom::Value::String(s) => {
            ferronconf::Value::String(s.to_string(), ferronconf::Span { line: 0, column: 0 })
        }
        kdlite::dom::Value::Bool(b) => {
            ferronconf::Value::Boolean(*b, ferronconf::Span { line: 0, column: 0 })
        }
        kdlite::dom::Value::Integer(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Null => {
            ferronconf::Value::Boolean(true, ferronconf::Span { line: 0, column: 0 })
        }
    });
    if let Some(value) = value {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: name.to_string(),
                args: vec![value],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `auto_tls_eab` directive.
fn translate_auto_tls_eab(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let key_id = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let hmac = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let (Some(key_id), Some(hmac)) = (key_id, hmac) {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "eab".to_string(),
                args: vec![
                    ferronconf::Value::String(key_id, ferronconf::Span { line: 0, column: 0 }),
                    ferronconf::Value::String(hmac, ferronconf::Span { line: 0, column: 0 }),
                ],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `auto_tls_save_data` directive.
fn translate_auto_tls_save_data(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let cert = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let key = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let (Some(cert), Some(key)) = (cert, key) {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "save".to_string(),
                args: vec![
                    ferronconf::Value::String(cert, ferronconf::Span { line: 0, column: 0 }),
                    ferronconf::Value::String(key, ferronconf::Span { line: 0, column: 0 }),
                ],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `auto_tls_post_obtain_command` directive.
fn translate_auto_tls_post_obtain_command(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let cmd = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(cmd) = cmd {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "post_obtain_command".to_string(),
                args: vec![ferronconf::Value::String(
                    cmd,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `tls_cipher_suite`, `tls_ecdh_curve`, `tls_min_version`, `tls_max_version` directives.
///
/// Ferron 3 negotiates TLS 1.3 with post-quantum key exchange only, so a
/// classical curve, a TLS 1.2 cipher suite or `TLSv1.2` is left out with a
/// warning instead of being written into a configuration that would fail
/// validation.
fn translate_tls_parameters(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives,
        diagnostics,
        ..
    } = ctx;
    let value = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(value) = value {
        let name = node
            .name()
            .strip_prefix("tls_")
            .unwrap_or_else(|| node.name())
            .to_string();
        if !tls_parameter_allowed(&name, &value) {
            diagnostics.warn(format!(
                "Directive '{} {value}' was dropped: Ferron 3 uses TLS 1.3 with post-quantum key exchange only.",
                node.name()
            ));
            return;
        }
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name,
                args: vec![ferronconf::Value::String(
                    value,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Whether Ferron 3 accepts `value` for the TLS directive `name`
/// (`cipher_suite`, `ecdh_curve`, `min_version` or `max_version`).
fn tls_parameter_allowed(name: &str, value: &str) -> bool {
    match name {
        "ecdh_curve" => matches!(
            value,
            "x25519mlkem768"
                | "secp256r1mlkem768"
                | "secp384r1mlkem1024"
                | "mlkem768"
                | "mlkem1024"
        ),
        "cipher_suite" => matches!(
            value,
            "TLS_AES_128_GCM_SHA256" | "TLS_AES_256_GCM_SHA384" | "TLS_CHACHA20_POLY1305_SHA256"
        ),
        "min_version" | "max_version" => value == "TLSv1.3",
        _ => true,
    }
}

/// Translates the `tls_client_certificate` directive.
fn translate_tls_client_certificate(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let value = node.entries.first();
    if let Some(e) = value {
        match &e.value {
            kdlite::dom::Value::Bool(b) => {
                nested_directives
                    .entry("tls".to_string())
                    .or_insert_with(|| ferronconf::Block {
                        trailing_comments: HashMap::new(),
                        blank_lines_before: HashMap::new(),
                        statements: vec![],
                        span: ferronconf::Span { line: 0, column: 0 },
                    })
                    .statements
                    .push(ferronconf::Statement::Directive(ferronconf::Directive {
                        trailing_comment: None,
                        name: "client_auth".to_string(),
                        args: vec![ferronconf::Value::Boolean(
                            *b,
                            ferronconf::Span { line: 0, column: 0 },
                        )],
                        block: None,
                        span: ferronconf::Span { line: 0, column: 0 },
                    }));
            }
            kdlite::dom::Value::String(s) => {
                nested_directives
                    .entry("tls".to_string())
                    .or_insert_with(|| ferronconf::Block {
                        trailing_comments: HashMap::new(),
                        blank_lines_before: HashMap::new(),
                        statements: vec![],
                        span: ferronconf::Span { line: 0, column: 0 },
                    })
                    .statements
                    .push(ferronconf::Statement::Directive(ferronconf::Directive {
                        trailing_comment: None,
                        name: "client_auth_ca".to_string(),
                        args: vec![ferronconf::Value::String(
                            s.to_string(),
                            ferronconf::Span { line: 0, column: 0 },
                        )],
                        block: None,
                        span: ferronconf::Span { line: 0, column: 0 },
                    }));
            }
            kdlite::dom::Value::Integer(_)
            | kdlite::dom::Value::Float(_)
            | kdlite::dom::Value::Null => {}
        }
    }
}

/// Translates the `ocsp_stapling` directive.
fn translate_ocsp_stapling(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    let mut ocsp_block = ferronconf::Block {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements: vec![],
        span: ferronconf::Span { line: 0, column: 0 },
    };
    ocsp_block
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "enabled".to_string(),
            args: vec![ferronconf::Value::Boolean(
                enabled,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    nested_directives
        .entry("tls".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "ocsp".to_string(),
            args: vec![],
            block: Some(ocsp_block),
            span: ferronconf::Span { line: 0, column: 0 },
        }));
}

/// Translates the `session_tickets` directive.
fn translate_session_tickets(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    if enabled {
        nested_directives
            .entry("tls".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "ticket_keys".to_string(),
                args: vec![],
                block: Some(ferronconf::Block {
                    trailing_comments: HashMap::new(),
                    blank_lines_before: HashMap::new(),
                    statements: vec![],
                    span: ferronconf::Span { line: 0, column: 0 },
                }),
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `cgi` directive.
fn translate_cgi(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    if enabled {
        let cgi_block = ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        };
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "cgi".to_string(),
            args: vec![],
            block: Some(cgi_block),
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `cgi_extension` directive.
fn translate_cgi_extension(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let extensions = node
        .entries
        .iter()
        .filter_map(|e| kdl_str(&e.value).map(str::to_string))
        .collect::<Vec<_>>();
    for ext in extensions {
        nested_directives
            .entry("cgi".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "extension".to_string(),
                args: vec![ferronconf::Value::String(
                    ext,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `cgi_interpreter` directive.
fn translate_cgi_interpreter(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let args = node
        .entries
        .iter()
        .map(|e| match &e.value {
            kdlite::dom::Value::String(s) => {
                ferronconf::Value::String(s.to_string(), ferronconf::Span { line: 0, column: 0 })
            }
            kdlite::dom::Value::Integer(_)
            | kdlite::dom::Value::Float(_)
            | kdlite::dom::Value::Bool(_)
            | kdlite::dom::Value::Null => {
                ferronconf::Value::Boolean(false, ferronconf::Span { line: 0, column: 0 })
            }
        })
        .collect::<Vec<_>>();
    nested_directives
        .entry("cgi".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "interpreter".to_string(),
            args,
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
}

/// Translates the `cgi_environment` directive.
fn translate_cgi_environment(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives,
        diagnostics,
        ..
    } = ctx;
    let name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let value = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let (Some(name), Some(value)) = (name, value) {
        nested_directives
            .entry(
                node.name()
                    .strip_suffix("_environment")
                    .unwrap_or_else(|| node.name())
                    .to_string(),
            )
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "environment".to_string(),
                args: vec![
                    ferronconf::Value::String(name, ferronconf::Span { line: 0, column: 0 }),
                    ferronconf::Value::String(value, ferronconf::Span { line: 0, column: 0 }),
                ],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    } else {
        diagnostics.warn(format!(
            "Directive '{}' was ignored because it is missing a name or value.",
            node.name()
        ));
    }
}

/// Translates the `scgi` directive.
fn translate_scgi(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let to = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(to) = to {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "scgi".to_string(),
            args: vec![ferronconf::Value::String(
                to,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `scgi_environment` directive.
fn translate_scgi_environment(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives,
        diagnostics,
        ..
    } = ctx;
    let name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let value = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let (Some(name), Some(value)) = (name, value) {
        nested_directives
            .entry(
                node.name()
                    .strip_suffix("_environment")
                    .unwrap_or_else(|| node.name())
                    .to_string(),
            )
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "environment".to_string(),
                args: vec![
                    ferronconf::Value::String(name, ferronconf::Span { line: 0, column: 0 }),
                    ferronconf::Value::String(value, ferronconf::Span { line: 0, column: 0 }),
                ],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    } else {
        diagnostics.warn(format!(
            "Directive '{}' was ignored because it is missing a name or value.",
            node.name()
        ));
    }
}

/// Translates the `fcgi` directive.
fn translate_fcgi(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let to = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let pass = node
        .entries
        .iter()
        .find(|e| e.key() == Some("pass"))
        .is_none_or(|e| match &e.value {
            kdlite::dom::Value::Bool(b) => *b,
            kdlite::dom::Value::String(_)
            | kdlite::dom::Value::Integer(_)
            | kdlite::dom::Value::Float(_)
            | kdlite::dom::Value::Null => true,
        });

    let mut fcgi_block = ferronconf::Block {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements: vec![],
        span: ferronconf::Span { line: 0, column: 0 },
    };
    if let Some(to) = to {
        fcgi_block
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "backend".to_string(),
                args: vec![ferronconf::Value::String(
                    to,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
    fcgi_block
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "pass".to_string(),
            args: vec![ferronconf::Value::Boolean(
                pass,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));

    statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
        trailing_comment: None,
        name: "fcgi".to_string(),
        args: vec![],
        block: Some(fcgi_block),
        span: ferronconf::Span { line: 0, column: 0 },
    }));
}

/// Translates the `fcgi_php` directive.
fn translate_fcgi_php(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let to = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(to) = to {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "fcgi_php".to_string(),
            args: vec![ferronconf::Value::String(
                to,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `fcgi_extension` directive.
fn translate_fcgi_extension(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let extensions = node
        .entries
        .iter()
        .filter_map(|e| kdl_str(&e.value).map(str::to_string))
        .collect::<Vec<_>>();
    for ext in extensions {
        nested_directives
            .entry("fcgi".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "extension".to_string(),
                args: vec![ferronconf::Value::String(
                    ext,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `fcgi_environment` directive.
fn translate_fcgi_environment(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives,
        diagnostics,
        ..
    } = ctx;
    let name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let value = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let (Some(name), Some(value)) = (name, value) {
        nested_directives
            .entry(
                node.name()
                    .strip_suffix("_environment")
                    .unwrap_or_else(|| node.name())
                    .to_string(),
            )
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "environment".to_string(),
                args: vec![
                    ferronconf::Value::String(name, ferronconf::Span { line: 0, column: 0 }),
                    ferronconf::Value::String(value, ferronconf::Span { line: 0, column: 0 }),
                ],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    } else {
        diagnostics.warn(format!(
            "Directive '{}' was ignored because it is missing a name or value.",
            node.name()
        ));
    }
}

/// Translates the `trust_x_forwarded_for` directive.
fn translate_trust_x_forwarded_for(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    if enabled {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "client_ip_from_header".to_string(),
            args: vec![ferronconf::Value::String(
                "x-forwarded-for".to_string(),
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: Some(ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![ferronconf::Statement::Directive(ferronconf::Directive {
                    trailing_comment: None,
                    name: "trusted_proxy".to_string(),
                    args: vec![ferronconf::Value::String(
                        "0.0.0.0/0".to_string(),
                        ferronconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferronconf::Span { line: 0, column: 0 },
                })],
                span: ferronconf::Span { line: 0, column: 0 },
            }),
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `status` directive.
fn translate_status(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        statements,
        diagnostics,
        nested_directives,
        ..
    } = ctx;
    let code = node
        .entries
        .first()
        .and_then(|e| kdl_i64(&e.value))
        .ok_or_else(|| anyhow::anyhow!("status code must be an integer"))?;
    if code == 401 {
        translate_basic_auth_status(node, diagnostics, nested_directives);
    } else {
        let status_block = status_options_block(node, diagnostics);
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "status".to_string(),
            args: vec![ferronconf::Value::Integer(
                code,
                ferronconf::Span { line: 0, column: 0 },
            )],
            // A status with no options is written as `status 403`, not `status 403 { }`.
            block: (!status_block.statements.is_empty()).then_some(status_block),
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
    Ok(())
}

/// Reports a Ferron 2 `status 401` (HTTP basic authentication) directive as
/// needing manual conversion, and carries its `realm` and `brute_protection`
/// properties into the host's `basic_auth` block, where `user` puts the users.
fn translate_basic_auth_status(
    node: &kdlite::dom::Node<'static>,
    diagnostics: &mut MigrationDiagnostics,
    nested_directives: &mut BTreeMap<String, ferronconf::Block>,
) {
    diagnostics.todo("Manual review recommended for 'status 401' (Basic Auth). Ferron 3 uses a different approach for authentication.");
    diagnostics.warn("Directive 'status 401' was detected but automatic conversion is incomplete. Manual configuration is required.");
    let mut options = Vec::new();
    for entry in node.entries.iter().skip(1) {
        let directive = match (entry.key(), &entry.value) {
            (Some("realm"), kdlite::dom::Value::String(realm)) => (
                "realm",
                ferronconf::Value::String(
                    realm.to_string(),
                    ferronconf::Span { line: 0, column: 0 },
                ),
            ),
            // Brute-force protection is on by default in Ferron 3, which
            // takes a settings block or `false`, so only `false` is written.
            (Some("brute_protection"), kdlite::dom::Value::Bool(false)) => (
                "brute_force_protection",
                ferronconf::Value::Boolean(false, ferronconf::Span { line: 0, column: 0 }),
            ),
            _ => continue,
        };
        options.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: directive.0.to_string(),
            args: vec![directive.1],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
    if options.is_empty() {
        return;
    }
    nested_directives
        .entry("basic_auth".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        })
        .statements
        .extend(options);
}

/// Builds the block of a Ferron 3 `status` directive from the `url`, `regex`,
/// `body` and `location` properties of a Ferron 2 `status` directive.
fn status_options_block(
    node: &kdlite::dom::Node<'static>,
    diagnostics: &mut MigrationDiagnostics,
) -> ferronconf::Block {
    let mut status_block = ferronconf::Block {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements: vec![],
        span: ferronconf::Span { line: 0, column: 0 },
    };

    for entry in node.entries.iter().skip(1) {
        if let Some(key) = entry.key() {
            match key {
                "url" => {
                    if let kdlite::dom::Value::String(s) = &entry.value {
                        status_block
                            .statements
                            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                                trailing_comment: None,
                                name: "url".to_string(),
                                args: vec![ferronconf::Value::String(
                                    s.to_string(),
                                    ferronconf::Span { line: 0, column: 0 },
                                )],
                                block: None,
                                span: ferronconf::Span { line: 0, column: 0 },
                            }));
                    }
                }
                "regex" => {
                    if let kdlite::dom::Value::String(s) = &entry.value {
                        if is_backtracking_regex(s) {
                            diagnostics.todo(
                                "Directive 'status' may not work correctly, \
                                as it uses backtracking regex syntax."
                                    .to_string(),
                            );
                        }
                        status_block
                            .statements
                            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                                trailing_comment: None,
                                name: "regex".to_string(),
                                args: vec![ferronconf::Value::String(
                                    s.to_string(),
                                    ferronconf::Span { line: 0, column: 0 },
                                )],
                                block: None,
                                span: ferronconf::Span { line: 0, column: 0 },
                            }));
                    }
                }
                "body" => {
                    if let kdlite::dom::Value::String(s) = &entry.value {
                        status_block
                            .statements
                            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                                trailing_comment: None,
                                name: "body".to_string(),
                                args: vec![ferronconf::Value::String(
                                    s.to_string(),
                                    ferronconf::Span { line: 0, column: 0 },
                                )],
                                block: None,
                                span: ferronconf::Span { line: 0, column: 0 },
                            }));
                    }
                }
                "location" => {
                    if let kdlite::dom::Value::String(s) = &entry.value {
                        status_block
                            .statements
                            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                                trailing_comment: None,
                                name: "location".to_string(),
                                args: vec![convert_placeholders_into_interpolated_strings(
                                    s,
                                    diagnostics,
                                )],
                                block: None,
                                span: ferronconf::Span { line: 0, column: 0 },
                            }));
                    }
                }
                _ => {}
            }
        }
    }

    status_block
}

/// Translates the `user` directive.
fn translate_user(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let hash = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let (Some(name), Some(hash)) = (name, hash) {
        nested_directives
            .entry("basic_auth".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "users".to_string(),
                args: vec![],
                block: Some(ferronconf::Block {
                    trailing_comments: HashMap::new(),
                    blank_lines_before: HashMap::new(),
                    statements: vec![ferronconf::Statement::Directive(ferronconf::Directive {
                        trailing_comment: None,
                        name,
                        args: vec![ferronconf::Value::String(
                            hash,
                            ferronconf::Span { line: 0, column: 0 },
                        )],
                        block: None,
                        span: ferronconf::Span { line: 0, column: 0 },
                    })],
                    span: ferronconf::Span { line: 0, column: 0 },
                }),
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `block` directive.
fn translate_block(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let ips = node
        .entries
        .iter()
        .filter_map(|e| kdl_str(&e.value).map(str::to_string))
        .collect::<Vec<_>>();
    for ip in ips {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "block".to_string(),
            args: vec![ferronconf::Value::String(
                ip,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `allow` directive.
fn translate_allow(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let ips = node
        .entries
        .iter()
        .filter_map(|e| kdl_str(&e.value).map(str::to_string))
        .collect::<Vec<_>>();
    for ip in ips {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "allow".to_string(),
            args: vec![ferronconf::Value::String(
                ip,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `abort` directive.
fn translate_abort(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
        trailing_comment: None,
        name: "abort".to_string(),
        args: vec![ferronconf::Value::Boolean(
            enabled,
            ferronconf::Span { line: 0, column: 0 },
        )],
        block: None,
        span: ferronconf::Span { line: 0, column: 0 },
    }));
}

/// Translates the `limit` directive.
fn translate_limit(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    if enabled {
        let rate: Option<f64> = node
            .entries
            .iter()
            .find(|e| e.key() == Some("rate"))
            .and_then(|e| kdl_f64(&e.value));
        let burst: Option<f64> = node
            .entries
            .iter()
            .find(|e| e.key() == Some("burst"))
            .and_then(|e| kdl_f64(&e.value));

        let mut rl_block = ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        };
        if let Some(rate) = rate {
            rl_block
                .statements
                .push(ferronconf::Statement::Directive(ferronconf::Directive {
                    trailing_comment: None,
                    name: "rate".to_string(),
                    args: vec![ferronconf::Value::Float(
                        rate,
                        ferronconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferronconf::Span { line: 0, column: 0 },
                }));
        }
        if let Some(burst) = burst {
            rl_block
                .statements
                .push(ferronconf::Statement::Directive(ferronconf::Directive {
                    trailing_comment: None,
                    name: "burst".to_string(),
                    args: vec![ferronconf::Value::Float(
                        burst,
                        ferronconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferronconf::Span { line: 0, column: 0 },
                }));
        }
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "rate_limit".to_string(),
            args: vec![],
            block: Some(rl_block),
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    } else {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "rate_limit".to_string(),
            args: vec![ferronconf::Value::Boolean(
                false,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `log` directive.
fn translate_log(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        observability_log, ..
    } = ctx;
    let path = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(path) = path {
        let mut log_block = ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        };
        log_block
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "access_log".to_string(),
                args: vec![ferronconf::Value::String(
                    path,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
        let statements = &mut observability_log.statements;
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "provider".to_string(),
            args: vec![ferronconf::Value::String(
                "file".to_string(),
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
        statements.extend(log_block.statements);
    }
}

/// Translates the `error_log` directive.
fn translate_error_log(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        observability_error_log,
        ..
    } = ctx;
    let path = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(path) = path {
        let statements = &mut observability_error_log.statements;
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "provider".to_string(),
            args: vec![ferronconf::Value::String(
                "file".to_string(),
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "error_log".to_string(),
            args: vec![ferronconf::Value::String(
                path,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `otlp_logs`, `otlp_metrics`, `otlp_traces` directives.
fn translate_otlp_endpoints(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        observability_otlp, ..
    } = ctx;
    let endpoint = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(endpoint) = endpoint {
        let mut signal_block = ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        };
        if let Some(proto) = node
            .entries
            .iter()
            .find(|e| e.key() == Some("protocol"))
            .and_then(|e| kdl_str(&e.value).map(str::to_string))
        {
            signal_block
                .statements
                .push(ferronconf::Statement::Directive(ferronconf::Directive {
                    trailing_comment: None,
                    name: "protocol".to_string(),
                    args: vec![ferronconf::Value::String(
                        proto,
                        ferronconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferronconf::Span { line: 0, column: 0 },
                }));
        }
        if let Some(auth) = node
            .entries
            .iter()
            .find(|e| e.key() == Some("authorization"))
            .and_then(|e| kdl_str(&e.value).map(str::to_string))
        {
            signal_block
                .statements
                .push(ferronconf::Statement::Directive(ferronconf::Directive {
                    trailing_comment: None,
                    name: "authorization".to_string(),
                    args: vec![ferronconf::Value::String(
                        auth,
                        ferronconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferronconf::Span { line: 0, column: 0 },
                }));
        }
        if !observability_otlp
            .statements
            .iter()
            .any(is_provider_directive)
        {
            observability_otlp
                .statements
                .push(ferronconf::Statement::Directive(ferronconf::Directive {
                    trailing_comment: None,
                    name: "provider".to_string(),
                    args: vec![ferronconf::Value::String(
                        "otlp".to_string(),
                        ferronconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferronconf::Span { line: 0, column: 0 },
                }));
        }
        observability_otlp
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: node.name().replace("otlp_", ""),
                args: vec![ferronconf::Value::String(
                    endpoint,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: Some(signal_block),
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `log_date_format` directive.
fn translate_log_date_format(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        date_format,
        observability_log,
        observability_otlp,
        ..
    } = ctx;
    let value = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(value) = value {
        observability_log.statements.iter_mut().for_each(|s| {
            if let ferronconf::Statement::Directive(d) = s {
                if d.name == "access_pattern" {
                    d.args.iter_mut().for_each(|a| {
                        if let ferronconf::Value::String(s, _) = a {
                            *s = s.replace("%t", &format!("%{{{value}}}t"));
                        }
                    });
                }
            }
        });
        observability_otlp.statements.iter_mut().for_each(|s| {
            if let ferronconf::Statement::Directive(d) = s {
                if d.name == "access_pattern" {
                    d.args.iter_mut().for_each(|a| {
                        if let ferronconf::Value::String(s, _) = a {
                            *s = s.replace("%t", &format!("%{{{value}}}t"));
                        }
                    });
                }
            }
        });
        *date_format = Some(value);
    }
}

/// Converts the `{name}` placeholders of a Ferron 2 log format into
/// Ferron 3 `%` fields. Unknown placeholders are removed, and text after an
/// unclosed `{` is kept as written.
fn convert_log_placeholders(format: &str, date_format: Option<&str>) -> String {
    let mut converted = String::with_capacity(format.len());
    let mut rest = format;
    while let Some((before, after_open)) = rest.split_once('{') {
        let Some((name, after_close)) = after_open.split_once('}') else {
            break;
        };
        converted.push_str(before);
        match name {
            "path"
            | "path_and_query"
            | "method"
            | "version"
            | "scheme"
            | "client_ip"
            | "client_port"
            | "client_ip_canonical"
            | "server_ip"
            | "server_port"
            | "server_ip_canonical"
            | "auth_user"
            | "content_length" => {
                converted.push('%');
                converted.push_str(name);
            }
            "status_code" => converted.push_str("%status"),
            "timestamp" => match date_format {
                Some(date_format) => {
                    converted.push_str("%{");
                    converted.push_str(date_format);
                    converted.push_str("}t");
                }
                None => converted.push_str("%t"),
            },
            _ => {
                if let Some(header) = name.strip_prefix("header:") {
                    converted.push_str("%{");
                    converted.push_str(header);
                    converted.push_str("}i");
                }
            }
        }
        rest = after_close;
    }
    converted.push_str(rest);
    converted
}

/// Translates the `log_format` directive.
fn translate_log_format(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        date_format,
        observability_log,
        observability_otlp,
        ..
    } = ctx;
    let value = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string))
        .map(|value| convert_log_placeholders(&value, date_format.as_deref()));
    if let Some(value) = value {
        observability_log
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "format".to_string(),
                args: vec![ferronconf::Value::String(
                    value.clone(),
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
        observability_otlp
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "format".to_string(),
                args: vec![ferronconf::Value::String(
                    value,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `log_json` directive.
fn translate_log_json(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        observability_log,
        observability_otlp,
        ..
    } = ctx;
    let mut log_block = ferronconf::Block {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements: vec![],
        span: ferronconf::Span { line: 0, column: 0 },
    };
    log_block
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "format".to_string(),
            args: vec![ferronconf::Value::String(
                "json".to_string(),
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    for entry in &node.entries {
        if let Some(key) = entry.key() {
            if let kdlite::dom::Value::String(s) = &entry.value {
                log_block.statements.push(ferronconf::Statement::Directive(
                    ferronconf::Directive {
                        trailing_comment: None,
                        name: "field".to_string(),
                        args: vec![
                            ferronconf::Value::String(
                                key.to_string(),
                                ferronconf::Span { line: 0, column: 0 },
                            ),
                            ferronconf::Value::String(
                                s.to_string(),
                                ferronconf::Span { line: 0, column: 0 },
                            ),
                        ],
                        block: None,
                        span: ferronconf::Span { line: 0, column: 0 },
                    },
                ));
            }
        }
    }
    observability_log
        .statements
        .extend(log_block.statements.clone());
    observability_otlp
        .statements
        .extend(log_block.statements.clone());
}

/// Translates the `otlp_service_name`, `otlp_no_verification` directives.
///
/// `name` is the Ferron 3 `observability` block option the directive maps to.
fn translate_otlp_options(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
    name: &str,
) {
    let BlockContext {
        observability_otlp, ..
    } = ctx;
    let value = node.entries.first().map(|e| match &e.value {
        kdlite::dom::Value::String(s) => {
            ferronconf::Value::String(s.to_string(), ferronconf::Span { line: 0, column: 0 })
        }
        kdlite::dom::Value::Bool(b) => {
            ferronconf::Value::Boolean(*b, ferronconf::Span { line: 0, column: 0 })
        }
        kdlite::dom::Value::Integer(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Null => {
            ferronconf::Value::Boolean(true, ferronconf::Span { line: 0, column: 0 })
        }
    });
    if let Some(value) = value {
        observability_otlp
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: name.to_string(),
                args: vec![value],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `log_rotate_size`, `log_rotate_keep`, `error_log_rotate_size`, `error_log_rotate_keep` directives.
fn translate_log_rotation(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        observability_log,
        observability_error_log,
        ..
    } = ctx;
    let value = node.entries.first().and_then(|e| kdl_i64(&e.value));
    if let Some(value) = value {
        let name = match (
            node.name().strip_prefix("error_log_"),
            node.name().strip_prefix("log_"),
        ) {
            (Some(option), _) => format!("error_log_{option}"),
            (None, Some(option)) => format!("access_log_{option}"),
            (None, None) => node.name().to_owned(),
        };
        if node.name().starts_with("error_log") {
            observability_error_log
                .statements
                .push(ferronconf::Statement::Directive(ferronconf::Directive {
                    trailing_comment: None,
                    name,
                    args: vec![ferronconf::Value::Integer(
                        value,
                        ferronconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferronconf::Span { line: 0, column: 0 },
                }));
        } else {
            observability_log
                .statements
                .push(ferronconf::Statement::Directive(ferronconf::Directive {
                    trailing_comment: None,
                    name,
                    args: vec![ferronconf::Value::Integer(
                        value,
                        ferronconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferronconf::Span { line: 0, column: 0 },
                }));
        }
    }
}

/// Translates the `proxy` directive.
fn translate_proxy(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives,
        diagnostics,
        ..
    } = ctx;
    let to = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let proxy_block = nested_directives
        .entry("proxy".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        });
    if let Some(to) = to {
        proxy_block
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "upstream".to_string(),
                args: vec![ferronconf::Value::String(
                    to,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    } else {
        diagnostics.warn("Directive 'proxy' was ignored because it is missing a target.");
    }
    for entry in node.entries.iter().skip(1) {
        if let Some(option) = entry
            .key()
            .and_then(|key| proxy_entry_option(key, &entry.value))
        {
            proxy_block.statements.push(option);
        }
    }
}

/// Translates a `unix`, `limit` or `idle_timeout` property of a Ferron 2
/// `proxy` directive into a statement of the Ferron 3 `proxy` block. Returns
/// `None` for other keys and for values of the wrong kind.
fn proxy_entry_option(key: &str, value: &kdlite::dom::Value<'_>) -> Option<ferronconf::Statement> {
    let directive = match key {
        "unix" => ferronconf::Directive {
            trailing_comment: None,
            name: "upstream".to_string(),
            args: vec![ferronconf::Value::String(
                "http://backend".to_string(),
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: Some(ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![ferronconf::Statement::Directive(ferronconf::Directive {
                    trailing_comment: None,
                    name: "unix".to_string(),
                    args: vec![ferronconf::Value::String(
                        kdl_str(value)?.to_string(),
                        ferronconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferronconf::Span { line: 0, column: 0 },
                })],
                span: ferronconf::Span { line: 0, column: 0 },
            }),
            span: ferronconf::Span { line: 0, column: 0 },
        },
        "limit" => ferronconf::Directive {
            trailing_comment: None,
            name: "limit".to_string(),
            args: vec![ferronconf::Value::Integer(
                kdl_i64(value)?,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        },
        "idle_timeout" => ferronconf::Directive {
            trailing_comment: None,
            name: "idle_timeout".to_string(),
            args: vec![ferronconf::Value::String(
                format!("{}ms", kdl_integer(value)?),
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        },
        _ => return None,
    };
    Some(ferronconf::Statement::Directive(directive))
}

/// Translates the `lb_health_check` directive.
fn translate_lb_health_check(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    nested_directives
        .entry("proxy".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "circuit_breaker".to_string(),
            args: vec![ferronconf::Value::Boolean(
                enabled,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
}

/// Translates the `lb_health_check_max_fails` directive.
fn translate_lb_health_check_max_fails(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    if let Some(e) = node.entries.first() {
        if let kdlite::dom::Value::Integer(i) = &e.value {
            let proxy_statements = &mut nested_directives
                .entry("proxy".to_string())
                .or_insert_with(|| ferronconf::Block {
                    trailing_comments: HashMap::new(),
                    blank_lines_before: HashMap::new(),
                    statements: vec![],
                    span: ferronconf::Span { line: 0, column: 0 },
                })
                .statements;
            push_circuit_breaker_option(
                proxy_statements,
                ferronconf::Statement::Directive(ferronconf::Directive {
                    trailing_comment: None,
                    name: "max_fails".to_string(),
                    args: vec![ferronconf::Value::Integer(
                        i128_to_i64_saturating(*i),
                        ferronconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferronconf::Span { line: 0, column: 0 },
                }),
            );
        }
    }
}

/// Translates the `proxy_no_verification`, `proxy_intercept_errors`, `proxy_keepalive`, `proxy_http2`, `lb_retry_connection`, `proxy_http2_only` directives.
fn translate_proxy_flags(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    nested_directives
        .entry("proxy".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            // Strip "proxy_" and "lb_" prefixes from directive names
            name: node
                .name()
                .to_string()
                .strip_prefix("proxy_")
                .unwrap_or_else(|| {
                    node.name()
                        .strip_prefix("lb_")
                        .unwrap_or_else(|| node.name())
                })
                .to_string(),
            args: vec![ferronconf::Value::Boolean(
                enabled,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
}

/// Translates the `lb_algorithm` directive.
fn translate_lb_algorithm(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let alg = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(alg) = alg {
        nested_directives
            .entry("proxy".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "algorithm".to_string(),
                args: vec![ferronconf::Value::String(
                    alg,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `lb_health_check_window` directive.
fn translate_lb_health_check_window(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    if let Some(e) = node.entries.first() {
        if let kdlite::dom::Value::Integer(i) = &e.value {
            let proxy_statements = &mut nested_directives
                .entry("proxy".to_string())
                .or_insert_with(|| ferronconf::Block {
                    trailing_comments: HashMap::new(),
                    blank_lines_before: HashMap::new(),
                    statements: vec![],
                    span: ferronconf::Span { line: 0, column: 0 },
                })
                .statements;
            push_circuit_breaker_option(
                proxy_statements,
                ferronconf::Statement::Directive(ferronconf::Directive {
                    trailing_comment: None,
                    name: "window".to_string(),
                    args: vec![ferronconf::Value::String(
                        format!("{i}ms"),
                        ferronconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferronconf::Span { line: 0, column: 0 },
                }),
            );
        }
    }
}

/// Translates the `proxy_proxy_header` directive.
fn translate_proxy_proxy_header(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let ver = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(ver) = ver {
        nested_directives
            .entry("proxy".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "proxy_header".to_string(),
                args: vec![ferronconf::Value::String(
                    ver,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `proxy_srv` directive.
fn translate_proxy_srv(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let to = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(to) = to {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "proxy".to_string(),
            args: vec![],
            block: Some(ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![ferronconf::Statement::Directive(ferronconf::Directive {
                    trailing_comment: None,
                    name: "srv".to_string(),
                    args: vec![ferronconf::Value::String(
                        to,
                        ferronconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferronconf::Span { line: 0, column: 0 },
                })],
                span: ferronconf::Span { line: 0, column: 0 },
            }),
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `forward_proxy` directive.
fn translate_forward_proxy(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    let mut fp_block = ferronconf::Block {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements: vec![],
        span: ferronconf::Span { line: 0, column: 0 },
    };
    if let Some(children) = &node.children {
        for child in &children.nodes {
            match child.name() {
                "allow_domains" => {
                    let domains = child
                        .entries
                        .iter()
                        .filter_map(|e| match &e.value {
                            kdlite::dom::Value::String(s) => Some(ferronconf::Value::String(
                                s.to_string(),
                                ferronconf::Span { line: 0, column: 0 },
                            )),
                            kdlite::dom::Value::Integer(_)
                            | kdlite::dom::Value::Float(_)
                            | kdlite::dom::Value::Bool(_)
                            | kdlite::dom::Value::Null => None,
                        })
                        .collect::<Vec<_>>();
                    fp_block.statements.push(ferronconf::Statement::Directive(
                        ferronconf::Directive {
                            trailing_comment: None,
                            name: "allow_domains".to_string(),
                            args: domains,
                            block: None,
                            span: ferronconf::Span { line: 0, column: 0 },
                        },
                    ));
                }
                "allow_ports" => {
                    let ports = child
                        .entries
                        .iter()
                        .filter_map(|e| match &e.value {
                            kdlite::dom::Value::Integer(i) => Some(ferronconf::Value::Integer(
                                i128_to_i64_saturating(*i),
                                ferronconf::Span { line: 0, column: 0 },
                            )),
                            kdlite::dom::Value::String(_)
                            | kdlite::dom::Value::Float(_)
                            | kdlite::dom::Value::Bool(_)
                            | kdlite::dom::Value::Null => None,
                        })
                        .collect::<Vec<_>>();
                    fp_block.statements.push(ferronconf::Statement::Directive(
                        ferronconf::Directive {
                            trailing_comment: None,
                            name: "allow_ports".to_string(),
                            args: ports,
                            block: None,
                            span: ferronconf::Span { line: 0, column: 0 },
                        },
                    ));
                }
                _ => {}
            }
        }
    }
    statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
        trailing_comment: None,
        name: "forward_proxy".to_string(),
        args: vec![],
        block: if enabled { Some(fp_block) } else { None },
        span: ferronconf::Span { line: 0, column: 0 },
    }));
}

/// Translates the `auth_to` directive.
fn translate_auth_to(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let to = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(to) = to {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "auth_to".to_string(),
            args: vec![ferronconf::Value::String(
                to,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `auth_to_no_verification` directive.
fn translate_auth_to_no_verification(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) {
    let BlockContext { statements, .. } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
        trailing_comment: None,
        name: "auth_to".to_string(),
        args: vec![],
        block: Some(ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "no_verification".to_string(),
                args: vec![ferronconf::Value::Boolean(
                    enabled,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            })],
            span: ferronconf::Span { line: 0, column: 0 },
        }),
        span: ferronconf::Span { line: 0, column: 0 },
    }));
}

/// Translates the `auth_to_copy` directive.
fn translate_auth_to_copy(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let headers = node
        .entries
        .iter()
        .filter_map(|e| match &e.value {
            kdlite::dom::Value::String(s) => Some(ferronconf::Value::String(
                s.to_string(),
                ferronconf::Span { line: 0, column: 0 },
            )),
            kdlite::dom::Value::Integer(_)
            | kdlite::dom::Value::Float(_)
            | kdlite::dom::Value::Bool(_)
            | kdlite::dom::Value::Null => None,
        })
        .collect::<Vec<_>>();
    statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
        trailing_comment: None,
        name: "auth_to".to_string(),
        args: vec![],
        block: Some(ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "copy".to_string(),
                args: headers,
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            })],
            span: ferronconf::Span { line: 0, column: 0 },
        }),
        span: ferronconf::Span { line: 0, column: 0 },
    }));
}

/// The edit a Ferron 2 `proxy_request_header*` directive makes.
#[derive(Clone, Copy)]
enum RequestHeaderEdit {
    /// `proxy_request_header`: add a header value.
    Add,
    /// `proxy_request_header_remove`: remove a header.
    Remove,
    /// `proxy_request_header_replace`: replace a header value.
    Replace,
}

/// Translates the `proxy_request_header`, `proxy_request_header_remove`, `proxy_request_header_replace` directives.
fn translate_proxy_request_headers(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
    edit: RequestHeaderEdit,
) {
    let BlockContext {
        nested_directives,
        diagnostics,
        ..
    } = ctx;
    let name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let value = node.entries.get(1).and_then(|e| match &e.value {
        kdlite::dom::Value::String(s) => Some(convert_placeholders_into_interpolated_strings(
            s,
            diagnostics,
        )),
        kdlite::dom::Value::Integer(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Bool(_)
        | kdlite::dom::Value::Null => None,
    });

    let directive = match edit {
        RequestHeaderEdit::Add => {
            if let (Some(name), Some(value)) = (name, value) {
                ferronconf::Statement::Directive(ferronconf::Directive {
                    trailing_comment: None,
                    name: "request_header".to_string(),
                    args: vec![
                        ferronconf::Value::String(
                            format!("+{name}"),
                            ferronconf::Span { line: 0, column: 0 },
                        ),
                        value,
                    ],
                    block: None,
                    span: ferronconf::Span { line: 0, column: 0 },
                })
            } else {
                return;
            }
        }
        RequestHeaderEdit::Remove => {
            if let Some(name) = name {
                ferronconf::Statement::Directive(ferronconf::Directive {
                    trailing_comment: None,
                    name: "request_header".to_string(),
                    args: vec![ferronconf::Value::String(
                        format!("-{name}"),
                        ferronconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferronconf::Span { line: 0, column: 0 },
                })
            } else {
                return;
            }
        }
        RequestHeaderEdit::Replace => {
            if let (Some(name), Some(value)) = (name, value) {
                ferronconf::Statement::Directive(ferronconf::Directive {
                    trailing_comment: None,
                    name: "request_header".to_string(),
                    args: vec![
                        ferronconf::Value::String(name, ferronconf::Span { line: 0, column: 0 }),
                        value,
                    ],
                    block: None,
                    span: ferronconf::Span { line: 0, column: 0 },
                })
            } else {
                return;
            }
        }
    };
    nested_directives
        .entry("proxy".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(directive);
}

/// Translates the `proxy_concurrent_conns`, `auth_to_concurrent_conns` directives.
fn translate_concurrent_conns(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let value = node.entries.first().and_then(|e| kdl_i64(&e.value));
    if let Some(value) = value {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: node.name().to_string(),
            args: vec![ferronconf::Value::Integer(
                value,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `forward_proxy_auth` directive.
fn translate_forward_proxy_auth(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let mut auth_block = ferronconf::Block {
        trailing_comments: HashMap::new(),
        blank_lines_before: HashMap::new(),
        statements: vec![],
        span: ferronconf::Span { line: 0, column: 0 },
    };
    for entry in node.entries.iter().skip(1) {
        if let Some(key) = entry.key() {
            if let kdlite::dom::Value::String(s) = &entry.value {
                auth_block.statements.push(ferronconf::Statement::Directive(
                    ferronconf::Directive {
                        trailing_comment: None,
                        name: key.to_string(),
                        args: vec![ferronconf::Value::String(
                            s.to_string(),
                            ferronconf::Span { line: 0, column: 0 },
                        )],
                        block: None,
                        span: ferronconf::Span { line: 0, column: 0 },
                    },
                ));
            }
        }
    }
    statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
        trailing_comment: None,
        name: "basic_auth".to_string(),
        args: vec![],
        block: Some(auth_block),
        span: ferronconf::Span { line: 0, column: 0 },
    }));
}

/// Translates the `root` directive.
fn translate_root(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        statements,
        diagnostics,
        ..
    } = ctx;
    let path = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(path) = path {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "root".to_string(),
            args: vec![ferronconf::Value::String(
                path,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    } else {
        diagnostics.warn("Directive 'root' was ignored because it is missing a path.");
    }
}

/// Translates the `etag`, `compressed`, `precompressed`, `directory_listing`, `dynamic_compressed` directives.
fn translate_static_file_flags(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
        trailing_comment: None,
        name: node.name().to_string(),
        args: vec![ferronconf::Value::Boolean(
            enabled,
            ferronconf::Span { line: 0, column: 0 },
        )],
        block: None,
        span: ferronconf::Span { line: 0, column: 0 },
    }));
}

/// Translates the `mime_type` directive.
fn translate_mime_type(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let ext = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let mime = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let (Some(ext), Some(mime)) = (ext, mime) {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "mime_type".to_string(),
            args: vec![
                ferronconf::Value::String(ext, ferronconf::Span { line: 0, column: 0 }),
                ferronconf::Value::String(mime, ferronconf::Span { line: 0, column: 0 }),
            ],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `index` directive.
fn translate_index(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let files = node
        .entries
        .iter()
        .filter_map(|e| match &e.value {
            kdlite::dom::Value::String(s) => Some(ferronconf::Value::String(
                s.to_string(),
                ferronconf::Span { line: 0, column: 0 },
            )),
            kdlite::dom::Value::Integer(_)
            | kdlite::dom::Value::Float(_)
            | kdlite::dom::Value::Bool(_)
            | kdlite::dom::Value::Null => None,
        })
        .collect::<Vec<_>>();
    statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
        trailing_comment: None,
        name: "index".to_string(),
        args: files,
        block: None,
        span: ferronconf::Span { line: 0, column: 0 },
    }));
}

/// Translates the `cache` directive.
fn translate_cache(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        statements,
        nested_directives,
        ..
    } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    if enabled {
        nested_directives
            .entry("cache".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            });
    } else {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "cache".to_string(),
            args: vec![ferronconf::Value::Boolean(
                enabled,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `cache_max_entries` directive.
fn translate_cache_max_entries(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let value = node.entries.first().and_then(|e| kdl_i64(&e.value));
    if let Some(value) = value {
        nested_directives
            .entry("cache".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "max_entries".to_string(),
                args: vec![ferronconf::Value::Integer(
                    value,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `cache_max_response_size` directive.
fn translate_cache_max_response_size(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let value = node.entries.first().and_then(|e| kdl_i64(&e.value));
    if let Some(value) = value {
        nested_directives
            .entry("cache".to_string())
            .or_insert_with(|| ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![],
                span: ferronconf::Span { line: 0, column: 0 },
            })
            .statements
            .push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "max_response_size".to_string(),
                args: vec![ferronconf::Value::Integer(
                    value,
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
    }
}

/// Translates the `cache_vary` directive.
fn translate_cache_vary(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let headers = node
        .entries
        .iter()
        .filter_map(|e| match &e.value {
            kdlite::dom::Value::String(s) => Some(ferronconf::Value::String(
                s.to_string(),
                ferronconf::Span { line: 0, column: 0 },
            )),
            kdlite::dom::Value::Integer(_)
            | kdlite::dom::Value::Float(_)
            | kdlite::dom::Value::Bool(_)
            | kdlite::dom::Value::Null => None,
        })
        .collect::<Vec<_>>();
    nested_directives
        .entry("cache".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "vary".to_string(),
            args: headers,
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
}

/// Translates the `cache_ignore` directive.
fn translate_cache_ignore(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let headers = node
        .entries
        .iter()
        .filter_map(|e| match &e.value {
            kdlite::dom::Value::String(s) => Some(ferronconf::Value::String(
                s.to_string(),
                ferronconf::Span { line: 0, column: 0 },
            )),
            kdlite::dom::Value::Integer(_)
            | kdlite::dom::Value::Float(_)
            | kdlite::dom::Value::Bool(_)
            | kdlite::dom::Value::Null => None,
        })
        .collect::<Vec<_>>();
    nested_directives
        .entry("cache".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "ignore".to_string(),
            args: headers,
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
}

/// Translates the `file_cache_control` directive.
fn translate_file_cache_control(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let value = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(value) = value {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "file_cache_control".to_string(),
            args: vec![ferronconf::Value::String(
                value,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `replace` directive.
fn translate_replace(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let search = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let replace = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let once = node
        .entries
        .iter()
        .find(|e| e.key() == Some("once"))
        .and_then(|e| kdl_bool(&e.value))
        .unwrap_or(true);

    if let (Some(search), Some(replace)) = (search, replace) {
        let mut replace_block = ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        };
        if !once {
            replace_block
                .statements
                .push(ferronconf::Statement::Directive(ferronconf::Directive {
                    trailing_comment: None,
                    name: "once".to_string(),
                    args: vec![ferronconf::Value::Boolean(
                        false,
                        ferronconf::Span { line: 0, column: 0 },
                    )],
                    block: None,
                    span: ferronconf::Span { line: 0, column: 0 },
                }));
        }
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "replace".to_string(),
            args: vec![
                ferronconf::Value::String(search, ferronconf::Span { line: 0, column: 0 }),
                ferronconf::Value::String(replace, ferronconf::Span { line: 0, column: 0 }),
            ],
            block: (!once).then_some(replace_block),
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `replace_last_modified` directive.
fn translate_replace_last_modified(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let value = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
        trailing_comment: None,
        name: "replace_last_modified".to_string(),
        args: vec![ferronconf::Value::Boolean(
            value,
            ferronconf::Span { line: 0, column: 0 },
        )],
        block: None,
        span: ferronconf::Span { line: 0, column: 0 },
    }));
}

/// Translates the `replace_filter_types` directive.
fn translate_replace_filter_types(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let types = node
        .entries
        .iter()
        .filter_map(|e| match &e.value {
            kdlite::dom::Value::String(s) => Some(ferronconf::Value::String(
                s.to_string(),
                ferronconf::Span { line: 0, column: 0 },
            )),
            kdlite::dom::Value::Integer(_)
            | kdlite::dom::Value::Float(_)
            | kdlite::dom::Value::Bool(_)
            | kdlite::dom::Value::Null => None,
        })
        .collect::<Vec<_>>();
    statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
        trailing_comment: None,
        name: "replace_filter_types".to_string(),
        args: types,
        block: None,
        span: ferronconf::Span { line: 0, column: 0 },
    }));
}

/// Translates the `if` directive.
fn translate_if(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        statements,
        snippets,
        diagnostics,
        ..
    } = ctx;
    let condition_name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value))
        .ok_or_else(|| anyhow::anyhow!("if condition must be a string name"))?;
    statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
        trailing_comment: None,
        name: "if".to_string(),
        args: vec![ferronconf::Value::String(
            condition_name.to_string(),
            ferronconf::Span { line: 0, column: 0 },
        )],
        block: Some(process_block(
            node.children
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("if block must have children"))?,
            snippets,
            diagnostics,
        )?),
        span: ferronconf::Span { line: 0, column: 0 },
    }));
    Ok(())
}

/// Translates the `if_not` directive.
fn translate_if_not(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        statements,
        snippets,
        diagnostics,
        ..
    } = ctx;
    let condition_name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value))
        .ok_or_else(|| anyhow::anyhow!("if_not condition must be a string name"))?;
    statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
        trailing_comment: None,
        name: "if_not".to_string(),
        args: vec![ferronconf::Value::String(
            condition_name.to_string(),
            ferronconf::Span { line: 0, column: 0 },
        )],
        block: Some(process_block(
            node.children
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("if_not block must have children"))?,
            snippets,
            diagnostics,
        )?),
        span: ferronconf::Span { line: 0, column: 0 },
    }));
    Ok(())
}

/// Translates the `error_config` directive.
fn translate_error_config(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        statements,
        snippets,
        diagnostics,
        ..
    } = ctx;
    let condition_name = node.entries.first().and_then(|e| match &e.value {
        kdlite::dom::Value::Integer(v) => Some(*v),
        kdlite::dom::Value::String(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Bool(_)
        | kdlite::dom::Value::Null => None,
    });
    statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
        trailing_comment: None,
        name: "handle_error".to_string(),
        args: condition_name
            .into_iter()
            .map(|condition_name| {
                ferronconf::Value::Integer(
                    i128_to_i64_saturating(condition_name),
                    ferronconf::Span { line: 0, column: 0 },
                )
            })
            .collect(),
        block: Some(process_block(
            node.children
                .as_ref()
                .ok_or_else(|| anyhow::anyhow!("error_config block must have children"))?,
            snippets,
            diagnostics,
        )?),
        span: ferronconf::Span { line: 0, column: 0 },
    }));
    Ok(())
}

/// Translates the `condition` directive.
fn translate_condition(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        statements,
        snippets,
        diagnostics,
        ..
    } = ctx;
    let condition_name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value))
        .ok_or_else(|| anyhow::anyhow!("condition must be a string name"))?;
    let mut ferron3_conditions: Vec<ferronconf::MatcherExpression> = vec![];
    if let Some(children) = &node.children {
        let mut nodes = children.nodes.iter().cloned().collect::<VecDeque<_>>();
        while let Some(child) = nodes.pop_front() {
            // Snippets
            if child.name() == "use" {
                let snippet_name = child
                    .entries
                    .first()
                    .and_then(|e| kdl_str(&e.value))
                    .ok_or_else(|| anyhow::anyhow!("use directive must have a snippet name"))?;
                if let Some(snippet) = snippets.get(&snippet_name.to_string()).cloned() {
                    let mut new_nodes = snippet.nodes.iter().cloned().collect::<VecDeque<_>>();
                    new_nodes.extend(nodes);
                    nodes = new_nodes;
                } else {
                    return Err(anyhow::anyhow!("snippet not found: {snippet_name}"));
                }
            } else if let Some(expression) = translate_subcondition(&child, diagnostics)? {
                ferron3_conditions.push(expression);
            }
        }
    }
    statements.push(ferronconf::Statement::MatchBlock(ferronconf::MatchBlock {
        trailing_comment: None,
        matcher: condition_name.to_string(),
        expr: ferron3_conditions,
        span: ferronconf::Span { line: 0, column: 0 },
    }));
    Ok(())
}

/// Identifier of the client IP address in Ferron 3 matchers.
const REMOTE_IP: [&str; 2] = ["remote", "ip"];
/// Identifier of the `X-Forwarded-For` request header in Ferron 3 matchers.
const X_FORWARDED_FOR: [&str; 3] = ["request", "header", "x_forwarded_for"];

/// Translates one subcondition of a Ferron 2 `condition` block into a Ferron 3
/// matcher expression. Returns `None` for a subcondition that has no Ferron 3
/// expression (a no-op or an unsupported one).
///
/// # Errors
///
/// Returns an error when an operand of `is_equal`, `is_not_equal`,
/// `is_regex`, `is_not_regex` or `is_language` is missing or not a string.
fn translate_subcondition(
    child: &kdlite::dom::Node<'static>,
    diagnostics: &mut MigrationDiagnostics,
) -> Result<Option<ferronconf::MatcherExpression>, anyhow::Error> {
    let expression = match child.name() {
        "is_remote_ip" => ip_condition(child, &REMOTE_IP, ferronconf::Operator::Regex),
        "is_forwarded_for" => ip_condition(child, &X_FORWARDED_FOR, ferronconf::Operator::Regex),
        "is_not_remote_ip" => ip_condition(child, &REMOTE_IP, ferronconf::Operator::NotRegex),
        "is_not_forwarded_for" => {
            ip_condition(child, &X_FORWARDED_FOR, ferronconf::Operator::NotRegex)
        }
        "is_equal" => {
            let left = condition_operand(child.entries.first(), diagnostics)
                .ok_or_else(|| anyhow::anyhow!("left operand is not a string"))?;
            let right = condition_operand(child.entries.get(1), diagnostics)
                .ok_or_else(|| anyhow::anyhow!("right operand is not a string"))?;
            matcher_expression(left, right, ferronconf::Operator::Eq)
        }
        "is_not_equal" => {
            let left = condition_operand(child.entries.first(), diagnostics)
                .ok_or_else(|| anyhow::anyhow!("left operand is not a string"))?;
            let right = condition_operand(child.entries.get(1), diagnostics)
                .ok_or_else(|| anyhow::anyhow!("right operand is not a string"))?;
            matcher_expression(left, right, ferronconf::Operator::NotEq)
        }
        "is_regex" => regex_condition(child, ferronconf::Operator::Regex, "if_regex", diagnostics)?,
        "is_not_regex" => regex_condition(
            child,
            ferronconf::Operator::NotRegex,
            "if_not_regex",
            diagnostics,
        )?,
        "is_rego" | "set_constant" => {
            // No-ops in Ferron 3
            // - is_rego is deprecated in Ferron 2
            // - set_constant would be unused aside `is_language` in Ferron 2
            diagnostics.todo(format!(
                "Directive '{}' was ignored as it is a no-op in Ferron 3.",
                child.name()
            ));
            return Ok(None);
        }
        "is_language" => {
            let language = child
                .entries
                .first()
                .and_then(|e| kdl_str(&e.value))
                .map(|language| {
                    ferronconf::Operand::String(
                        language.to_string(),
                        ferronconf::Span { line: 0, column: 0 },
                    )
                })
                .ok_or_else(|| anyhow::anyhow!("right operand is not a string"))?;
            matcher_expression(
                language,
                identifier_operand(&["request", "header", "accept_language"]),
                ferronconf::Operator::In,
            )
        }
        _ => return Ok(None), // Unsupported subcondition
    };
    Ok(Some(expression))
}

/// Builds a matcher expression with no position information.
const fn matcher_expression(
    left: ferronconf::Operand,
    right: ferronconf::Operand,
    op: ferronconf::Operator,
) -> ferronconf::MatcherExpression {
    ferronconf::MatcherExpression {
        left,
        right,
        op,
        span: ferronconf::Span { line: 0, column: 0 },
    }
}

/// Builds an identifier operand such as `remote.ip` from its path segments.
fn identifier_operand(path: &[&str]) -> ferronconf::Operand {
    ferronconf::Operand::Identifier(
        path.iter().map(ToString::to_string).collect(),
        ferronconf::Span { line: 0, column: 0 },
    )
}

/// Translates `is_remote_ip`, `is_forwarded_for` and their negations: the
/// identifier at `path` is matched against any of the string entries of
/// `child`, each as a whole word.
fn ip_condition(
    child: &kdlite::dom::Node<'static>,
    path: &[&str],
    op: ferronconf::Operator,
) -> ferronconf::MatcherExpression {
    let ips = child
        .entries
        .iter()
        .filter_map(|e| kdl_str(&e.value))
        .map(regex_syntax::escape)
        .collect::<Vec<_>>()
        .join("|");
    matcher_expression(
        identifier_operand(path),
        ferronconf::Operand::String(
            format!("\\b(?:{ips})\\b"),
            ferronconf::Span { line: 0, column: 0 },
        ),
        op,
    )
}

/// Translates `is_regex` and `is_not_regex`. `directive` names the condition
/// in the backtracking-regex diagnostic.
///
/// # Errors
///
/// Returns an error when the first or the second entry of `child` is missing
/// or not a string.
fn regex_condition(
    child: &kdlite::dom::Node<'static>,
    op: ferronconf::Operator,
    directive: &str,
    diagnostics: &mut MigrationDiagnostics,
) -> Result<ferronconf::MatcherExpression, anyhow::Error> {
    let left = condition_operand(child.entries.first(), diagnostics)
        .ok_or_else(|| anyhow::anyhow!("left operand is not a string"))?;
    let case_insensitive = child
        .entries
        .iter()
        .find(|e| e.key() == Some("case_insensitive"))
        .and_then(|e| kdl_bool(&e.value))
        .unwrap_or(false);
    let regex = child
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value))
        .map(|regex| {
            if case_insensitive {
                format!("(?i){regex}")
            } else {
                regex.to_string()
            }
        })
        .ok_or_else(|| anyhow::anyhow!("right operand is not a string"))?;
    if is_backtracking_regex(&regex) {
        diagnostics.todo(format!(
            "Condition '{directive}' may not work correctly, \
            as it uses backtracking regex syntax."
        ));
    }
    Ok(matcher_expression(
        left,
        ferronconf::Operand::String(regex, ferronconf::Span { line: 0, column: 0 }),
        op,
    ))
}

/// Converts a string entry of a subcondition into a matcher operand. A string
/// that is a single `{placeholder}` becomes an identifier; any other string
/// becomes a string operand. Returns `None` when `entry` is missing or not a
/// string.
fn condition_operand(
    entry: Option<&kdlite::dom::Entry<'static>>,
    diagnostics: &mut MigrationDiagnostics,
) -> Option<ferronconf::Operand> {
    let text = kdl_str(&entry?.value)?;
    match convert_placeholders_into_interpolated_strings(text, diagnostics) {
        ferronconf::Value::String(text, span) => Some(ferronconf::Operand::String(text, span)),
        ferronconf::Value::InterpolatedString(parts, span) => {
            Some(match <[ferronconf::StringPart; 1]>::try_from(parts) {
                Ok([ferronconf::StringPart::Expression(path)]) => {
                    ferronconf::Operand::Identifier(path, span)
                }
                Ok([ferronconf::StringPart::Literal(text)]) => {
                    ferronconf::Operand::String(text, span)
                }
                Err(parts) => ferronconf::Operand::String(
                    parts.into_iter().map(|p| p.as_str()).collect::<String>(),
                    span,
                ),
            })
        }
        ferronconf::Value::Integer(..)
        | ferronconf::Value::Float(..)
        | ferronconf::Value::Boolean(..) => None,
    }
}

/// Translates the `location` directive.
fn translate_location(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        statements,
        snippets,
        diagnostics,
        ..
    } = ctx;
    let location_path = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value))
        .ok_or_else(|| anyhow::anyhow!("location condition must be a string name"))?;
    let remove_base = node
        .entries
        .iter()
        .find(|e| e.key() == Some("remove_base"))
        .and_then(|e| kdl_bool(&e.value))
        .unwrap_or(false);
    if remove_base {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "location".to_string(),
            args: vec![ferronconf::Value::String(
                location_path.to_string(),
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: Some(process_block(
                node.children
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("location block must have children"))?,
                snippets,
                diagnostics,
            )?),
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    } else {
        // Since in Ferron 3 "location" blocks always strip base paths,
        // we have to use "if" with custom "match" block.
        diagnostics.todo(format!("'location {location_path}' (with remove_base: false) is simulated using 'if' and 'match' blocks in Ferron 3."));
        let match_id = rand::random::<u64>();
        let match_id_str = format!("ferron2__location_{match_id:x}");
        statements.push(ferronconf::Statement::MatchBlock(ferronconf::MatchBlock {
            trailing_comment: None,
            matcher: match_id_str.clone(),
            expr: vec![ferronconf::MatcherExpression {
                left: ferronconf::Operand::Identifier(
                    vec!["request".to_string(), "uri".to_string(), "path".to_string()],
                    ferronconf::Span { line: 0, column: 0 },
                ),
                right: ferronconf::Operand::String(
                    format!(
                        "^{}(?:$|/)",
                        regex_syntax::escape(location_path.trim_end_matches('/'))
                    ),
                    ferronconf::Span { line: 0, column: 0 },
                ),
                op: ferronconf::Operator::Regex,
                span: ferronconf::Span { line: 0, column: 0 },
            }],
            span: ferronconf::Span { line: 0, column: 0 },
        }));
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "if".to_string(),
            args: vec![ferronconf::Value::String(
                match_id_str,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: Some(process_block(
                node.children
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("location block must have children"))?,
                snippets,
                diagnostics,
            )?),
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
    Ok(())
}

/// Translates the `use` directive.
fn translate_use(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        statements,
        snippets,
        diagnostics,
        ..
    } = ctx;
    let value = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value))
        .ok_or_else(|| anyhow::anyhow!("snippet node must have a value"))?;
    if let Some(snippet) = snippets.get(&value.to_string()).cloned() {
        statements.extend(process_block(&snippet, snippets, diagnostics)?.statements);
    } else {
        return Err(anyhow::anyhow!("snippet not found: {value}"));
    }
    Ok(())
}

/// Translates the `default_http_port` directive.
fn translate_default_http_port(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let default_http_port = node.entries.first().and_then(|e| kdl_i64(&e.value));
    statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
        trailing_comment: None,
        name: "default_http_port".to_string(),
        args: vec![default_http_port.map_or(
            ferronconf::Value::Boolean(false, ferronconf::Span { line: 0, column: 0 }),
            |port| ferronconf::Value::Integer(port, ferronconf::Span { line: 0, column: 0 }),
        )],
        block: None,
        span: ferronconf::Span { line: 0, column: 0 },
    }));
}

/// Translates the `default_https_port` directive.
fn translate_default_https_port(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let default_https_port = node.entries.first().and_then(|e| kdl_i64(&e.value));
    statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
        trailing_comment: None,
        name: "default_https_port".to_string(),
        args: vec![default_https_port.map_or(
            ferronconf::Value::Boolean(false, ferronconf::Span { line: 0, column: 0 }),
            |port| ferronconf::Value::Integer(port, ferronconf::Span { line: 0, column: 0 }),
        )],
        block: None,
        span: ferronconf::Span { line: 0, column: 0 },
    }));
}

/// Translates the `protocols` directive.
fn translate_protocols(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let protocols = node
        .entries
        .iter()
        .filter_map(|e| kdl_str(&e.value).map(str::to_string))
        .collect::<Vec<_>>();
    nested_directives
        .entry("http".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "protocols".to_string(),
            args: protocols
                .iter()
                .map(|p| {
                    ferronconf::Value::String(p.clone(), ferronconf::Span { line: 0, column: 0 })
                })
                .collect::<Vec<_>>(),
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
}

/// Translates the `timeout` directive.
fn translate_timeout(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let timeout = node
        .entries
        .first()
        .and_then(|e| duration_kdl_to_ferron(&e.value))
        .ok_or_else(|| anyhow::anyhow!("timeout directive must have timeout duration"))?;
    nested_directives
        .entry("http".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "timeout".to_string(),
            args: vec![timeout],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    Ok(())
}

/// Translates the `h2_initial_window_size`, `h2_max_frame_size`, `h2_max_concurrent_streams`, `h2_max_header_list_size` directives.
fn translate_h2_settings(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let value = node
        .entries
        .first()
        .and_then(|e| duration_kdl_to_ferron(&e.value))
        .ok_or_else(|| anyhow::anyhow!("HTTP/2 integer directive must have integer value"))?;
    nested_directives
        .entry("http".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: node.name().to_string(),
            args: vec![value],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    Ok(())
}

/// Translates the `h2_enable_connect_protocol`, `protocol_proxy` directives.
fn translate_protocol_flags(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let value = node
        .entries
        .first()
        .is_some_and(|e| kdl_bool(&e.value).unwrap_or(true));
    nested_directives
        .entry("http".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: node.name().to_string(),
            args: vec![ferronconf::Value::Boolean(
                value,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
}

/// Translates the `buffer_request`, `buffer_response` directives.
fn translate_buffer_sizes(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let value = node
        .entries
        .first()
        .and_then(|e| match e.value {
            kdlite::dom::Value::Integer(i) => Some(i),
            kdlite::dom::Value::String(_)
            | kdlite::dom::Value::Float(_)
            | kdlite::dom::Value::Bool(_)
            | kdlite::dom::Value::Null => None,
        })
        .ok_or_else(|| anyhow::anyhow!("Invalid value for buffer size"))?;
    nested_directives
        .entry("http".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: node.name().to_string(),
            args: vec![ferronconf::Value::Integer(
                i128_to_i64_saturating(value),
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    Ok(())
}

/// Translates the `listen_ip` directive.
fn translate_listen_ip(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let timeout = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string))
        .ok_or_else(|| anyhow::anyhow!("listen_ip directive must have a string value"))?;
    nested_directives
        .entry("tcp".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "listen_ip".to_string(),
            args: vec![ferronconf::Value::String(
                timeout,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    Ok(())
}

/// Translates the `io_uring` directive.
fn translate_io_uring(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let value = node
        .entries
        .first()
        .is_some_and(|e| kdl_bool(&e.value).unwrap_or(true));
    nested_directives
        .entry("runtime".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "io_uring".to_string(),
            args: vec![ferronconf::Value::Boolean(
                value,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
}

/// Translates the `tcp_send_buffer` directive.
fn translate_tcp_send_buffer(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let default_http_port = node
        .entries
        .first()
        .and_then(|e| kdl_i64(&e.value))
        .ok_or_else(|| anyhow::anyhow!("tcp_send_buffer directive must have a buffer size"))?;
    nested_directives
        .entry("tcp".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "send_buf".to_string(),
            args: vec![ferronconf::Value::Integer(
                default_http_port,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    Ok(())
}

/// Translates the `tcp_recv_buffer` directive.
fn translate_tcp_recv_buffer(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) -> Result<(), anyhow::Error> {
    let BlockContext {
        nested_directives, ..
    } = ctx;
    let default_http_port = node
        .entries
        .first()
        .and_then(|e| kdl_i64(&e.value))
        .ok_or_else(|| anyhow::anyhow!("tcp_recv_buffer directive must have a buffer size"))?;
    nested_directives
        .entry("tcp".to_string())
        .or_insert_with(|| ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        })
        .statements
        .push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "recv_buf".to_string(),
            args: vec![ferronconf::Value::Integer(
                default_http_port,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    Ok(())
}

/// Translates the `header` directive.
fn translate_header(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        statements,
        diagnostics,
        ..
    } = ctx;
    let name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let value = node.entries.get(1).and_then(|e| match &e.value {
        kdlite::dom::Value::String(s) => Some(convert_placeholders_into_interpolated_strings(
            s,
            diagnostics,
        )),
        kdlite::dom::Value::Integer(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Bool(_)
        | kdlite::dom::Value::Null => None,
    });
    if let (Some(name), Some(value)) = (name, value) {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "header".to_string(),
            args: vec![
                ferronconf::Value::String(name, ferronconf::Span { line: 0, column: 0 }),
                value,
            ],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    } else {
        diagnostics.warn(format!(
            "Directive '{}' was ignored because it is missing a name or value.",
            node.name()
        ));
    }
}

/// Translates the `header_remove` directive.
fn translate_header_remove(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let Some(name) = name {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "header".to_string(),
            args: vec![ferronconf::Value::String(
                format!("-{name}"),
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `header_replace` directive.
fn translate_header_replace(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        statements,
        diagnostics,
        ..
    } = ctx;
    let name = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let value = node.entries.get(1).and_then(|e| match &e.value {
        kdlite::dom::Value::String(s) => Some(convert_placeholders_into_interpolated_strings(
            s,
            diagnostics,
        )),
        kdlite::dom::Value::Integer(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Bool(_)
        | kdlite::dom::Value::Null => None,
    });
    if let (Some(name), Some(value)) = (name, value) {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "header".to_string(),
            args: vec![
                ferronconf::Value::String(name, ferronconf::Span { line: 0, column: 0 }),
                value,
            ],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    } else {
        diagnostics.warn(format!(
            "Directive '{}' was ignored because it is missing a name or value.",
            node.name()
        ));
    }
}

/// Translates the `server_administrator_email` directive.
fn translate_server_administrator_email(
    node: &kdlite::dom::Node<'static>,
    ctx: &mut BlockContext<'_>,
) {
    let BlockContext { statements, .. } = ctx;
    if let Some(e) = node.entries.first() {
        if let kdlite::dom::Value::String(s) = &e.value {
            statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
                trailing_comment: None,
                name: "admin_email".to_string(),
                args: vec![ferronconf::Value::String(
                    s.to_string(),
                    ferronconf::Span { line: 0, column: 0 },
                )],
                block: None,
                span: ferronconf::Span { line: 0, column: 0 },
            }));
        }
    }
}

/// Translates the `error_page` directive.
fn translate_error_page(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext { statements, .. } = ctx;
    let code = node.entries.first().and_then(|e| kdl_i64(&e.value));
    let path = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    if let (Some(code), Some(path)) = (code, path) {
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "error_page".to_string(),
            args: vec![
                ferronconf::Value::Integer(code, ferronconf::Span { line: 0, column: 0 }),
                ferronconf::Value::String(path, ferronconf::Span { line: 0, column: 0 }),
            ],
            block: None,
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `wwwredirect` directive.
fn translate_wwwredirect(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        statements,
        diagnostics,
        ..
    } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    if enabled {
        // There isn't a direct replacement for "wwwredirect",
        // so let's simulate it using "status" and "if"
        diagnostics
            .todo("'wwwredirect' is simulated using 'if' and 'status 301' blocks in Ferron 3.");
        let match_id = rand::random::<u64>();
        let match_id_str = format!("ferron2__wwwredirect_{match_id:x}");

        // match <match_id_str> {
        //   request.host !~ "^www\\."
        // }
        statements.push(ferronconf::Statement::MatchBlock(ferronconf::MatchBlock {
            trailing_comment: None,
            matcher: match_id_str.clone(),
            expr: vec![ferronconf::MatcherExpression {
                left: ferronconf::Operand::Identifier(
                    vec!["request".to_string(), "host".to_string()],
                    ferronconf::Span { line: 0, column: 0 },
                ),
                op: ferronconf::Operator::NotRegex,
                right: ferronconf::Operand::String(
                    "^www\\.".to_string(),
                    ferronconf::Span { line: 0, column: 0 },
                ),
                span: ferronconf::Span { line: 0, column: 0 },
            }],
            span: ferronconf::Span { line: 0, column: 0 },
        }));

        // if <match_id_str> {
        //   status 301 {
        //     location "{{request.scheme}}://www.{{request.host}}{{request.uri}}"
        //   }
        // }
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "if".to_string(),
            args: vec![ferronconf::Value::String(
                match_id_str,
                ferronconf::Span { line: 0, column: 0 },
            )],
            block: Some(ferronconf::Block {
                trailing_comments: HashMap::new(),
                blank_lines_before: HashMap::new(),
                statements: vec![ferronconf::Statement::Directive(ferronconf::Directive {
                    trailing_comment: None,
                    name: "status".to_string(),
                    args: vec![ferronconf::Value::Integer(
                        301,
                        ferronconf::Span { line: 0, column: 0 },
                    )],
                    block: Some(ferronconf::Block {
                        trailing_comments: HashMap::new(),
                        blank_lines_before: HashMap::new(),
                        statements: vec![ferronconf::Statement::Directive(ferronconf::Directive {
                            trailing_comment: None,
                            name: "location".to_string(),
                            args: vec![ferronconf::Value::InterpolatedString(
                                vec![
                                    ferronconf::StringPart::Expression(vec![
                                        "request".to_string(),
                                        "scheme".to_string(),
                                    ]),
                                    ferronconf::StringPart::Literal("://www.".to_string()),
                                    ferronconf::StringPart::Expression(vec![
                                        "request".to_string(),
                                        "host".to_string(),
                                    ]),
                                    ferronconf::StringPart::Expression(vec![
                                        "request".to_string(),
                                        "uri".to_string(),
                                    ]),
                                ],
                                ferronconf::Span { line: 0, column: 0 },
                            )],
                            block: None,
                            span: ferronconf::Span { line: 0, column: 0 },
                        })],
                        span: ferronconf::Span { line: 0, column: 0 },
                    }),
                    span: ferronconf::Span { line: 0, column: 0 },
                })],
                span: ferronconf::Span { line: 0, column: 0 },
            }),
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

/// Translates the `allow_double_slashes`, `no_redirect_to_https`, `rewrite_log`, `no_trailing_redirect`, `disable_url_sanitizer` directives.
///
/// `name` is the Ferron 3 directive the flag maps to.
fn translate_url_flags(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>, name: &str) {
    let BlockContext { statements, .. } = ctx;
    let enabled = node
        .entries
        .first()
        .is_none_or(|e| kdl_bool(&e.value).unwrap_or(true));
    let value = if node.name() == "no_redirect_to_https"
        || node.name() == "no_trailing_redirect"
        || node.name() == "disable_url_sanitizer"
    {
        !enabled
    } else {
        enabled
    };
    statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
        trailing_comment: None,
        name: name.to_string(),
        args: vec![ferronconf::Value::Boolean(
            value,
            ferronconf::Span { line: 0, column: 0 },
        )],
        block: None,
        span: ferronconf::Span { line: 0, column: 0 },
    }));
}

/// Translates the `rewrite` directive.
fn translate_rewrite(node: &kdlite::dom::Node<'static>, ctx: &mut BlockContext<'_>) {
    let BlockContext {
        statements,
        diagnostics,
        ..
    } = ctx;
    let regex = node
        .entries
        .first()
        .and_then(|e| kdl_str(&e.value).map(str::to_string));
    let replacement = node
        .entries
        .get(1)
        .and_then(|e| kdl_str(&e.value).map(str::to_string));

    if let (Some(regex), Some(replacement)) = (regex, replacement) {
        if is_backtracking_regex(&regex) {
            diagnostics.todo(
                "Directive 'rewrite' may not work correctly, \
                as it uses backtracking regex syntax."
                    .to_string(),
            );
        }
        let mut block = ferronconf::Block {
            trailing_comments: HashMap::new(),
            blank_lines_before: HashMap::new(),
            statements: vec![],
            span: ferronconf::Span { line: 0, column: 0 },
        };
        for entry in node.entries.iter().skip(2) {
            if let Some(key) = entry.key() {
                if let kdlite::dom::Value::Bool(b) = &entry.value {
                    block.statements.push(ferronconf::Statement::Directive(
                        ferronconf::Directive {
                            trailing_comment: None,
                            name: key.to_string(),
                            args: vec![ferronconf::Value::Boolean(
                                *b,
                                ferronconf::Span { line: 0, column: 0 },
                            )],
                            block: None,
                            span: ferronconf::Span { line: 0, column: 0 },
                        },
                    ));
                }
            }
        }
        statements.push(ferronconf::Statement::Directive(ferronconf::Directive {
            trailing_comment: None,
            name: "rewrite".to_string(),
            args: vec![
                ferronconf::Value::String(regex, ferronconf::Span { line: 0, column: 0 }),
                ferronconf::Value::String(replacement, ferronconf::Span { line: 0, column: 0 }),
            ],
            block: if block.statements.is_empty() {
                None
            } else {
                Some(block)
            },
            span: ferronconf::Span { line: 0, column: 0 },
        }));
    }
}

fn is_backtracking_regex(regex_str: &str) -> bool {
    regex_str.contains("(?=")
        || regex_str.contains("(?<")
        || regex_str.contains("(?!")
        || regex_str
            .chars()
            .zip(regex_str.chars().skip(1))
            .any(|(ch1, ch2)| ch1 == '\\' && ch2.is_ascii_digit())
}

fn duration_kdl_to_ferron(duration: &kdlite::dom::Value) -> Option<ferronconf::Value> {
    match duration {
        kdlite::dom::Value::Integer(i) => Some(ferronconf::Value::String(
            {
                // Ferron 3 support "h" (hours), "m" (minutes), "s" (seconds) and "d" (days) suffixes
                // Ferron 2 durations are in milliseconds
                format!("{}s", i / 1000)
            },
            ferronconf::Span { line: 0, column: 0 },
        )),
        kdlite::dom::Value::String(s) => Some(ferronconf::Value::String(
            s.to_string(),
            ferronconf::Span { line: 0, column: 0 },
        )),
        kdlite::dom::Value::Float(_) | kdlite::dom::Value::Bool(_) | kdlite::dom::Value::Null => {
            None
        }
    }
}

fn convert_placeholders_into_interpolated_strings(
    templated: &str,
    diagnostics: &mut MigrationDiagnostics,
) -> ferronconf::Value {
    let mut parts: Vec<ferronconf::StringPart> = Vec::new();
    let mut remaining = templated.to_string();
    while let Some(start) = remaining.find('{') {
        if let Some(end) = remaining[start + 1..].find('}') {
            let placeholder = &remaining[(start + 1)..=(start + end)];
            if start > 0 {
                parts.push(ferronconf::StringPart::Literal(
                    remaining[..start].to_string(),
                ));
            }
            let resolved: Option<String> = match placeholder {
                "path" => Some("request.uri.path".to_string()),
                "path_and_query" => Some("request.uri".to_string()),
                "method" => Some("request.method".to_string()),
                "version" => Some("request.version".to_string()),
                "scheme" => Some("request.scheme".to_string()),
                // The canonical forms are canonicalized automatically in Ferron 3.
                "client_ip" | "client_ip_canonical" => Some("remote.ip".to_string()),
                "client_port" => Some("remote.port".to_string()),
                "server_ip" | "server_ip_canonical" => Some("server.ip".to_string()),
                "server_port" => Some("server.port".to_string()),
                s if s.starts_with("header:") => Some(format!(
                    "request.header.{}",
                    s[7..].to_lowercase().replace('-', "_")
                )),
                _ => None,
            };
            if let Some(resolved) = resolved {
                parts.push(ferronconf::StringPart::Expression(
                    resolved.split('.').map(String::from).collect::<Vec<_>>(),
                ));
            } else {
                diagnostics.todo(format!("Unknown placeholder {{{placeholder}}} was ignored or kept as-is. Please verify manual conversion."));
                parts.push(ferronconf::StringPart::Literal(format!(
                    "{{{placeholder}}}",
                )));
            }
            remaining = remaining.split_off(start + end + 2);
        } else {
            break;
        }
    }
    if !remaining.is_empty() {
        parts.push(ferronconf::StringPart::Literal(remaining));
    }
    if parts.is_empty() {
        return ferronconf::Value::String(String::new(), ferronconf::Span { line: 0, column: 0 });
    } else if let [ferronconf::StringPart::Literal(literal)] = parts.as_slice() {
        return ferronconf::Value::String(literal.clone(), ferronconf::Span { line: 0, column: 0 });
    }

    ferronconf::Value::InterpolatedString(parts, ferronconf::Span { line: 0, column: 0 })
}

/// Returns the text of a KDL string value, or `None` for any other kind.
fn kdl_str<'value>(value: &'value kdlite::dom::Value<'_>) -> Option<&'value str> {
    match value {
        kdlite::dom::Value::String(text) => Some(text),
        kdlite::dom::Value::Integer(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Bool(_)
        | kdlite::dom::Value::Null => None,
    }
}

/// Returns a KDL boolean value, or `None` for any other kind.
const fn kdl_bool(value: &kdlite::dom::Value<'_>) -> Option<bool> {
    match value {
        kdlite::dom::Value::Bool(flag) => Some(*flag),
        kdlite::dom::Value::String(_)
        | kdlite::dom::Value::Integer(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Null => None,
    }
}

/// Returns a KDL integer value as parsed (`i128`), or `None` for any other kind.
const fn kdl_integer(value: &kdlite::dom::Value<'_>) -> Option<i128> {
    match value {
        kdlite::dom::Value::Integer(integer) => Some(*integer),
        kdlite::dom::Value::String(_)
        | kdlite::dom::Value::Float(_)
        | kdlite::dom::Value::Bool(_)
        | kdlite::dom::Value::Null => None,
    }
}

/// Returns a KDL integer value as `i64`, the integer type of Ferron 3
/// configuration, or `None` for any other kind. An integer outside the `i64`
/// range saturates to `i64::MIN` or `i64::MAX`.
fn kdl_i64(value: &kdlite::dom::Value<'_>) -> Option<i64> {
    kdl_integer(value).map(i128_to_i64_saturating)
}

/// Converts an `i128` to `i64`, saturating at the bounds of `i64`.
fn i128_to_i64_saturating(integer: i128) -> i64 {
    i64::try_from(integer).unwrap_or(if integer < 0 { i64::MIN } else { i64::MAX })
}

/// Returns a KDL integer or float value as `f64`, or `None` for any other kind.
#[expect(
    clippy::cast_precision_loss,
    reason = "the value becomes a Ferron 3 float directive argument; an integer past 2^53 rounds to the nearest f64, the same as if it had been written as a float"
)]
const fn kdl_f64(value: &kdlite::dom::Value<'_>) -> Option<f64> {
    match value {
        kdlite::dom::Value::Integer(integer) => Some(*integer as f64),
        kdlite::dom::Value::Float(float) => Some(*float),
        kdlite::dom::Value::String(_) | kdlite::dom::Value::Bool(_) | kdlite::dom::Value::Null => {
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Translates `source`, a Ferron 2 KDL configuration, and returns the
    /// Ferron 3 configuration text.
    fn translate_source(source: &str) -> String {
        let document = kdlite::dom::Document::parse(source).unwrap().into_owned();
        let mut diagnostics = MigrationDiagnostics::new();
        translate(&document, &mut HashMap::new(), &mut diagnostics)
            .unwrap()
            .to_string()
    }

    #[test]
    fn i128_to_i64_saturates_at_both_bounds() {
        // Requirement: an out-of-range KDL integer becomes the nearest i64.
        assert_eq!(i128_to_i64_saturating(42), 42);
        assert_eq!(i128_to_i64_saturating(i128::from(i64::MAX)), i64::MAX);
        assert_eq!(i128_to_i64_saturating(i128::from(i64::MAX) + 1), i64::MAX);
        assert_eq!(i128_to_i64_saturating(i128::from(i64::MIN)), i64::MIN);
        assert_eq!(i128_to_i64_saturating(i128::from(i64::MIN) - 1), i64::MIN);
    }

    #[test]
    fn out_of_range_integer_saturates_in_output() {
        let output = translate_source("example.com {\n  tcp_send_buffer 99999999999999999999\n}\n");
        assert!(output.contains("send_buf 9223372036854775807"), "{output}");
    }

    #[test]
    fn proxy_without_entries_does_not_panic() {
        // Before the lint pass, `proxy` with no entries panicked on `entries[1..]`.
        let output = translate_source("example.com {\n  proxy\n}\n");
        assert!(output.contains("proxy {"), "{output}");
        let output = translate_source("example.com {\n  forward_proxy_auth\n}\n");
        assert!(output.contains("basic_auth {"), "{output}");
    }

    #[test]
    fn proxy_entry_options_keep_their_values() {
        let output = translate_source(
            "example.com {\n  proxy \"http://a:1\" unix=\"/run/a.sock\" limit=5 idle_timeout=60000\n}\n",
        );
        assert!(output.contains("upstream \"http://a:1\""), "{output}");
        assert!(output.contains("unix \"/run/a.sock\""), "{output}");
        assert!(output.contains("limit 5"), "{output}");
        assert!(output.contains("idle_timeout \"60000ms\""), "{output}");
    }

    #[test]
    fn default_ports_keep_their_own_names() {
        let output =
            translate_source("globals {\n  default_http_port 8080\n  default_https_port 8443\n}\n");
        assert!(output.contains("default_http_port 8080"), "{output}");
        assert!(output.contains("default_https_port 8443"), "{output}");
    }

    #[test]
    fn is_not_equal_compares_both_operands() {
        let output = translate_source(
            "example.com {\n  condition \"NOT_ADMIN\" {\n    is_not_equal \"{path}\" \"/admin\"\n  }\n  if \"NOT_ADMIN\" {\n    status 403\n  }\n}\n",
        );
        assert!(output.contains("!= \"/admin\""), "{output}");
        assert!(!output.contains("\"/admin\" != \"/admin\""), "{output}");
    }

    #[test]
    fn tls_parameters_keep_only_post_quantum_tls13_values() {
        let output = translate_source(
            "example.com {\n  tls_ecdh_curve \"x25519\"\n  tls_ecdh_curve \"x25519mlkem768\"\n  tls_cipher_suite \"TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256\"\n  tls_cipher_suite \"TLS_AES_256_GCM_SHA384\"\n  tls_min_version \"TLSv1.2\"\n}\n",
        );
        assert!(output.contains("ecdh_curve \"x25519mlkem768\""), "{output}");
        assert!(
            output.contains("cipher_suite \"TLS_AES_256_GCM_SHA384\""),
            "{output}"
        );
        assert!(!output.contains("\"x25519\""), "{output}");
        assert!(!output.contains("ECDHE"), "{output}");
        assert!(!output.contains("TLSv1.2"), "{output}");
    }

    #[test]
    fn status_without_options_has_no_block() {
        let output = translate_source("example.com {\n  status 403\n}\n");
        assert!(output.contains("status 403\n"), "{output}");
        assert!(!output.contains("status 403 {"), "{output}");
    }

    #[test]
    fn basic_auth_status_keeps_realm_and_disabled_brute_protection() {
        let output = translate_source(
            "example.com {\n  status 401 realm=\"Admins\" brute_protection=#false\n  user \"alice\" \"$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA\"\n}\n",
        );
        assert_eq!(output.matches("basic_auth").count(), 1, "{output}");
        assert!(output.contains("realm \"Admins\""), "{output}");
        assert!(output.contains("brute_force_protection false"), "{output}");
        assert!(output.contains("alice"), "{output}");
    }

    #[test]
    fn log_placeholders_convert_in_place() {
        assert_eq!(
            convert_log_placeholders("{client_ip} {method} {path} {status_code}", None),
            "%client_ip %method %path %status"
        );
        assert_eq!(
            convert_log_placeholders("[{timestamp}] {header:User-Agent}", Some("%Y-%m-%d")),
            "[%{%Y-%m-%d}t] %{User-Agent}i"
        );
        assert_eq!(convert_log_placeholders("a {unknown} b", None), "a  b");
        assert_eq!(convert_log_placeholders("x}{path", None), "x}{path");
    }

    #[test]
    fn nested_blocks_come_out_in_a_fixed_order() {
        let source = "example.com {\n  user \"alice\" \"$argon2id$v=19$m=19456,t=2,p=1$c2FsdA$aGFzaA\"\n  proxy \"http://a:1\"\n  lb_health_check\n}\n";
        let first = translate_source(source);
        for _ in 0..8 {
            assert_eq!(translate_source(source), first);
        }
    }

    #[test]
    fn circuit_breaker_options_share_one_directive() {
        let output = translate_source(
            "example.com {\n  lb_health_check\n  lb_health_check_max_fails 3\n  lb_health_check_window 5000\n}\n",
        );
        assert_eq!(output.matches("circuit_breaker").count(), 1, "{output}");
        assert!(output.contains("max_fails 3"), "{output}");
        assert!(output.contains("window \"5000ms\""), "{output}");
    }
}
