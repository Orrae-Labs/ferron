//! HTTP variables module for Ferron.
//!
//! Provides the `set_var` directive for setting interpolation variables based
//! on request conditions, and the `log_field` directive for mapping variables
//! to custom access log fields after the response is generated.

#![forbid(unsafe_code)]

mod config;
mod validator;

use std::collections::HashMap;
use std::sync::Arc;

use ferron_core::config::Variables;
use ferron_core::config::validator::ConfigurationValidator;
use ferron_core::loader::ModuleLoader;
use ferron_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferron_core::registry::RegistryBuilder;
use ferron_core::registry::StageConstraint;
use ferron_http::HttpContext;
use ferron_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferron_http::span::HttpContextSpanExt;
use ferron_observability::TraceAttributeValue;

use crate::config::{LogFieldSource, parse_log_field_rules, parse_set_var_rules};
use crate::validator::VariablesValidator;

#[derive(Default)]
pub struct HttpVariablesModuleLoader;

impl ModuleLoader for HttpVariablesModuleLoader {
    fn register_directives(&mut self, registry: &mut ferron_core::directives::DirectiveRegistry) {
        use ferron_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "set_var",
                    usage: "set_var <source> <regex> <variable> { ... }",
                    description: "This directive extracts values from request fields using regex and assigns them to custom variables with optional value, case_insensitive, and negate options.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: Some(DirectiveSubblock::custom("http_set_var")),
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "log_field",
                    usage: "log_field <name> <source>",
                    description: "This directive defines a custom log field by extracting data from request or response sources.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "value",
                    usage: "value <string>",
                    description: "This directive sets the variable value returned when set_var matches.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_set_var"),
            )
            .register(
                Directive {
                    name: "case_insensitive",
                    usage: "case_insensitive [bool]",
                    description: "This directive enables case-insensitive regex matching for set_var.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_set_var"),
            )
            .register(
                Directive {
                    name: "negate",
                    usage: "negate [bool]",
                    description: "This directive inverts the set_var match condition.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_set_var"),
            );
    }

    fn register_per_protocol_configuration_validators(
        &mut self,
        registry: &mut HashMap<&'static str, Vec<Box<dyn ConfigurationValidator>>>,
    ) {
        registry
            .entry("http")
            .or_default()
            .push(Box::new(VariablesValidator));
    }

    fn register_stages(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        registry.with_stage::<HttpContext, _>(|| Arc::new(VariablesStage))
    }
}

/// Pipeline stage that evaluates `set_var` and `log_field` directives.
struct VariablesStage;

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for VariablesStage {
    fn name(&self) -> &'static str {
        "variables"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        vec![
            StageConstraint::After("client_ip_from_header".to_string()),
            StageConstraint::Before("map".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferron_core::config::ServerConfigurationBlock>,
    ) -> bool {
        let Some(c) = config else {
            return false;
        };
        c.has_directive("set_var") || c.has_directive("log_field")
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let rules = parse_set_var_rules(&ctx.configuration);
        let mappings = config::evaluate_set_var_rules(rules, ctx);
        let set_count = mappings.len();
        for (name, value) in mappings {
            ctx.variables.insert(name, value);
        }
        ctx.get_span_attributes().insert(
            "ferron.variables.set",
            TraceAttributeValue::I64(i64::try_from(set_count).unwrap_or(i64::MAX)),
        );
        Ok(StageOutcome::Continue)
    }

    async fn run_inverse(&self, ctx: &mut HttpContext) -> Result<(), PipelineError> {
        let rules = parse_log_field_rules(&ctx.configuration);
        if rules.is_empty() {
            return Ok(());
        }

        let resolved: Vec<(String, String)> = rules
            .into_iter()
            .filter_map(|rule| {
                let value = match rule.source {
                    LogFieldSource::Variable(name) => Variables::resolve(ctx, &name),
                    LogFieldSource::Interpolated(parts) => {
                        ferron_core::config::ServerConfigurationValue::InterpolatedString(
                            parts, None,
                        )
                        .as_string_with_interpolations(ctx)
                    }
                };
                value.map(|v| (rule.field_name, v))
            })
            .collect();

        let log_fields = custom_access_log_fields(ctx);
        for (field_name, value) in resolved {
            log_fields.insert(field_name, CustomAccessLogField::String(value));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use ferron_core::config::layer::LayeredConfiguration;
    use ferron_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry,
        ServerConfigurationInterpolatedStringPart, ServerConfigurationValue,
    };
    use ferron_http::HttpRequest;
    use ferron_observability::CompositeEventSink;
    use http::Request;
    use http_body_util::{BodyExt, Empty};
    use rustc_hash::FxHashMap as StdHashMap;

    fn make_test_context(path: &str, config: Option<LayeredConfiguration>) -> HttpContext {
        let req: HttpRequest = Request::builder()
            .uri(path)
            .body(Empty::<Bytes>::new().map_err(|e| match e {}).boxed_unsync())
            .unwrap();

        let mut ctx = HttpContext::default();
        ctx.req = Some(req);
        ctx.events = CompositeEventSink::new(Vec::new());
        ctx.configuration = config.unwrap_or_default();
        ctx.encrypted = false;
        ctx.local_address = Some("0.0.0.0:80".parse().unwrap());
        ctx.remote_address = Some("192.0.2.1:12345".parse().unwrap());
        ctx
    }

    fn make_value_string(s: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(s.to_string(), None)
    }

    fn make_entry(
        args: Vec<ServerConfigurationValue>,
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        }
    }

    fn make_set_var_config(
        source: &str,
        regex: &str,
        variable: &str,
        block: Option<ServerConfigurationBlock>,
    ) -> LayeredConfiguration {
        let mut top_directives = StdHashMap::default();
        top_directives.insert(
            "set_var".to_string(),
            vec![make_entry(
                vec![
                    make_value_string(source),
                    make_value_string(regex),
                    make_value_string(variable),
                ],
                block,
            )],
        );

        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(top_directives),
            matchers: StdHashMap::default(),
            span: None,
        }));
        config
    }

    fn make_set_var_block(
        value: Option<&str>,
        ci: Option<bool>,
        negate: Option<bool>,
    ) -> ServerConfigurationBlock {
        let mut directives = StdHashMap::default();

        if let Some(v) = value {
            directives.insert(
                "value".to_string(),
                vec![make_entry(vec![make_value_string(v)], None)],
            );
        }
        if let Some(ci) = ci {
            directives.insert(
                "case_insensitive".to_string(),
                vec![make_entry(
                    vec![ServerConfigurationValue::Boolean(ci, None)],
                    None,
                )],
            );
        }
        if let Some(n) = negate {
            directives.insert(
                "negate".to_string(),
                vec![make_entry(
                    vec![ServerConfigurationValue::Boolean(n, None)],
                    None,
                )],
            );
        }

        ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: StdHashMap::default(),
            span: None,
        }
    }

    #[tokio::test]
    async fn sets_variable_on_match() {
        let config = make_set_var_config("request.uri.path", r"\.pdf$", "is_pdf", None);
        let mut ctx = make_test_context("/doc.pdf", Some(config));
        let stage = VariablesStage;
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert_eq!(ctx.variables.get("is_pdf"), Some(&"1".to_string()));
    }

    #[tokio::test]
    async fn does_not_set_variable_on_no_match() {
        let config = make_set_var_config("request.uri.path", r"\.pdf$", "is_pdf", None);
        let mut ctx = make_test_context("/doc.txt", Some(config));
        let stage = VariablesStage;
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert!(!ctx.variables.contains_key("is_pdf"));
    }

    #[tokio::test]
    async fn sets_custom_value() {
        let block = make_set_var_block(Some("document"), None, None);
        let config = make_set_var_config("request.uri.path", r"\.pdf$", "file_type", Some(block));
        let mut ctx = make_test_context("/file.pdf", Some(config));
        let stage = VariablesStage;
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert_eq!(
            ctx.variables.get("file_type"),
            Some(&"document".to_string())
        );
    }

    #[tokio::test]
    async fn case_insensitive_match() {
        let block = make_set_var_block(None, Some(true), None);
        let config = make_set_var_config("request.uri.path", r"\.PDF$", "is_pdf", Some(block));
        let mut ctx = make_test_context("/doc.pdf", Some(config));
        let stage = VariablesStage;
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert_eq!(ctx.variables.get("is_pdf"), Some(&"1".to_string()));
    }

    #[tokio::test]
    async fn case_sensitive_no_match() {
        let config = make_set_var_config("request.uri.path", r"\.PDF$", "is_pdf", None);
        let mut ctx = make_test_context("/doc.pdf", Some(config));
        let stage = VariablesStage;
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert!(!ctx.variables.contains_key("is_pdf"));
    }

    #[tokio::test]
    async fn negate_sets_on_no_match() {
        let block = make_set_var_block(None, None, Some(true));
        let config = make_set_var_config("request.uri.path", r"\.pdf$", "not_pdf", Some(block));
        let mut ctx = make_test_context("/doc.txt", Some(config));
        let stage = VariablesStage;
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert_eq!(ctx.variables.get("not_pdf"), Some(&"1".to_string()));
    }

    #[tokio::test]
    async fn negate_does_not_set_on_match() {
        let block = make_set_var_block(None, None, Some(true));
        let config = make_set_var_config("request.uri.path", r"\.pdf$", "not_pdf", Some(block));
        let mut ctx = make_test_context("/doc.pdf", Some(config));
        let stage = VariablesStage;
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert!(!ctx.variables.contains_key("not_pdf"));
    }

    #[tokio::test]
    async fn remote_ip_match() {
        let config = make_set_var_config("remote.ip", r"^192\.168\.", "is_local", None);
        let mut ctx = make_test_context("/any", Some(config));
        ctx.remote_address = Some("192.168.1.100:12345".parse().unwrap());
        let stage = VariablesStage;
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert_eq!(ctx.variables.get("is_local"), Some(&"1".to_string()));
    }

    #[tokio::test]
    async fn header_match() {
        let config =
            make_set_var_config("request.header.user_agent", r"Mozilla", "is_browser", None);
        let mut ctx = make_test_context("/any", Some(config));
        if let Some(req) = &mut ctx.req {
            req.headers_mut()
                .insert("user-agent", "Mozilla/5.0".parse().unwrap());
        }
        let stage = VariablesStage;
        assert_eq!(stage.run(&mut ctx).await.unwrap(), StageOutcome::Continue);
        assert_eq!(ctx.variables.get("is_browser"), Some(&"1".to_string()));
    }

    fn make_log_field_config(
        entries: Vec<ServerConfigurationDirectiveEntry>,
    ) -> LayeredConfiguration {
        let mut top_directives = StdHashMap::default();
        top_directives.insert("log_field".to_string(), entries);
        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(top_directives),
            matchers: StdHashMap::default(),
            span: None,
        }));
        config
    }

    fn string_log_field<'a>(ctx: &'a mut HttpContext, name: &str) -> Option<&'a str> {
        match custom_access_log_fields(ctx).get(name)? {
            CustomAccessLogField::String(value) => Some(value),
            CustomAccessLogField::U64(_)
            | CustomAccessLogField::F64(_)
            | CustomAccessLogField::Bool(_) => None,
        }
    }

    // Requirement: `log_field <name> <variable>` logs the variable's value under that name.
    #[tokio::test]
    async fn log_field_logs_a_variable() {
        let config = make_log_field_config(vec![make_entry(
            vec![
                make_value_string("path"),
                make_value_string("request.uri.path"),
            ],
            None,
        )]);
        let mut ctx = make_test_context("/doc.pdf", Some(config));
        VariablesStage.run_inverse(&mut ctx).await.unwrap();
        assert_eq!(string_log_field(&mut ctx, "path"), Some("/doc.pdf"));
    }

    // Requirement: an interpolated source is expanded with the request's variables.
    #[tokio::test]
    async fn log_field_logs_an_interpolated_string() {
        let source = ServerConfigurationValue::InterpolatedString(
            vec![
                ServerConfigurationInterpolatedStringPart::String("path=".to_string()),
                ServerConfigurationInterpolatedStringPart::Variable("request.uri.path".to_string()),
            ],
            None,
        );
        let config = make_log_field_config(vec![make_entry(
            vec![make_value_string("path"), source],
            None,
        )]);
        let mut ctx = make_test_context("/doc.pdf", Some(config));
        VariablesStage.run_inverse(&mut ctx).await.unwrap();
        assert_eq!(string_log_field(&mut ctx, "path"), Some("path=/doc.pdf"));
    }

    // Requirement: a variable that does not resolve adds no field; the resolved field beside
    // it is the control.
    #[tokio::test]
    async fn log_field_skips_an_unresolved_variable() {
        let config = make_log_field_config(vec![
            make_entry(
                vec![
                    make_value_string("missing"),
                    make_value_string("no_such_variable"),
                ],
                None,
            ),
            make_entry(
                vec![
                    make_value_string("path"),
                    make_value_string("request.uri.path"),
                ],
                None,
            ),
        ]);
        let mut ctx = make_test_context("/doc.pdf", Some(config));
        VariablesStage.run_inverse(&mut ctx).await.unwrap();
        assert!(!custom_access_log_fields(&mut ctx).contains_key("missing"));
        assert_eq!(string_log_field(&mut ctx, "path"), Some("/doc.pdf"));
    }

    fn validator_context() -> ferron_core::config::validator::ConfigurationValidatorContext {
        ferron_core::config::validator::ConfigurationValidatorContext {
            used_directives: std::collections::HashSet::new(),
            is_global: false,
            scoped_validators: std::rc::Rc::default(),
            diagnostics: Vec::new(),
            scope: None,
        }
    }

    fn validate(directive: &str, entry: ServerConfigurationDirectiveEntry) -> Result<(), String> {
        let mut directives = StdHashMap::default();
        directives.insert(directive.to_string(), vec![entry]);
        let block = ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: StdHashMap::default(),
            span: None,
        };
        VariablesValidator
            .validate_block(&block, &mut validator_context())
            .map_err(|error| error.to_string())
    }

    fn set_var_args() -> Vec<ServerConfigurationValue> {
        vec![
            make_value_string("request.uri.path"),
            make_value_string(r"\.pdf$"),
            make_value_string("is_pdf"),
        ]
    }

    #[test]
    fn validator_accepts_set_var_and_its_block() {
        let block = make_set_var_block(Some("document"), Some(true), Some(false));
        assert_eq!(
            validate("set_var", make_entry(set_var_args(), None)),
            Ok(())
        );
        assert_eq!(
            validate("set_var", make_entry(set_var_args(), Some(block))),
            Ok(())
        );
    }

    #[test]
    fn validator_refuses_set_var_without_three_arguments() {
        let mut args = set_var_args();
        args.pop();
        assert_eq!(
            validate("set_var", make_entry(args, None)),
            Err("Invalid `set_var` — must have exactly three arguments (source, regex, variable), got 2".to_string())
        );
    }

    #[test]
    fn validator_refuses_set_var_with_an_invalid_regex() {
        let mut args = set_var_args();
        args[1] = make_value_string("(");
        let error = validate("set_var", make_entry(args, None)).unwrap_err();
        assert!(
            error.starts_with("Invalid `set_var` — failed to compile regular expression: "),
            "{error}"
        );
    }

    #[test]
    fn validator_refuses_unknown_set_var_sub_directive() {
        let mut block = make_set_var_block(None, None, None);
        Arc::make_mut(&mut block.directives).insert(
            "unknown".to_string(),
            vec![make_entry(vec![make_value_string("x")], None)],
        );
        assert_eq!(
            validate("set_var", make_entry(set_var_args(), Some(block))),
            Err("Invalid `set_var` — unknown sub-directive `unknown` inside set_var block (recognized: value, case_insensitive, negate)".to_string())
        );
    }

    #[test]
    fn validator_refuses_non_boolean_negate() {
        let mut block = make_set_var_block(None, None, None);
        Arc::make_mut(&mut block.directives).insert(
            "negate".to_string(),
            vec![make_entry(vec![make_value_string("yes")], None)],
        );
        assert_eq!(
            validate("set_var", make_entry(set_var_args(), Some(block))),
            Err("Invalid `negate` inside set_var block — must be a boolean".to_string())
        );
    }

    #[test]
    fn validator_accepts_log_field() {
        assert_eq!(
            validate(
                "log_field",
                make_entry(
                    vec![
                        make_value_string("path"),
                        make_value_string("request.uri.path")
                    ],
                    None,
                ),
            ),
            Ok(())
        );
    }

    #[test]
    fn validator_refuses_log_field_without_two_arguments() {
        assert_eq!(
            validate("log_field", make_entry(vec![make_value_string("path")], None)),
            Err("Invalid `log_field` — must have exactly two arguments (field name and source), got 1".to_string())
        );
    }

    #[test]
    fn validator_refuses_non_string_log_field_source() {
        assert_eq!(
            validate(
                "log_field",
                make_entry(
                    vec![
                        make_value_string("path"),
                        ServerConfigurationValue::Number(1, None),
                    ],
                    None,
                ),
            ),
            Err(
                "Invalid `log_field` — the source must be a string or interpolated string"
                    .to_string()
            )
        );
    }
}
