//! HTTP map module for Ferron.
//!
//! Provides the `map` directive for creating variables whose values depend
//! on values of other variables.

#![forbid(unsafe_code)]

mod config;
mod validator;

use std::collections::HashMap;
use std::sync::Arc;

use ferron_core::loader::ModuleLoader;
use ferron_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferron_core::registry::RegistryBuilder;
use ferron_core::registry::StageConstraint;
use ferron_http::HttpContext;
use ferron_http::span::HttpContextSpanExt;
use ferron_observability::TraceAttributeValue;

use crate::config::evaluate_map_directives;
use crate::validator::MapValidator;

#[derive(Default)]
pub struct HttpMapModuleLoader;

impl ModuleLoader for HttpMapModuleLoader {
    fn register_directives(&mut self, registry: &mut ferron_core::directives::DirectiveRegistry) {
        use ferron_core::directives::{Directive, DirectiveSubblock};
        registry
            .register(
                Directive {
                    name: "map",
                    usage: "map <source> <destination> { ... }",
                    description: "This directive maps a source variable (string without \
                    interpolations) or an interpolated string to a destination variable using \
                    match rules with default value support.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: Some(DirectiveSubblock::custom("http_map")),
                },
                DirectiveSubblock::default(),
            )
            .register(
                Directive {
                    name: "default",
                    usage: "default <value>",
                    description: "This directive sets the default value for a map block when no pattern matches.",
                    applicable_protocols: Some(&["http"]),
                    global_only: false,
                    subblock_link: None,
                },
                DirectiveSubblock::custom("http_map"),
            );
    }

    fn register_per_protocol_configuration_validators(
        &mut self,
        registry: &mut HashMap<
            &'static str,
            Vec<Box<dyn ferron_core::config::validator::ConfigurationValidator>>,
        >,
    ) {
        registry
            .entry("http")
            .or_default()
            .push(Box::new(MapValidator));
    }

    fn register_stages(&mut self, registry: RegistryBuilder) -> RegistryBuilder {
        registry.with_stage::<HttpContext, _>(|| Arc::new(MapStage))
    }
}

/// Pipeline stage that evaluates `map` directives and populates destination variables.
struct MapStage;

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for MapStage {
    fn name(&self) -> &'static str {
        "map"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        vec![
            StageConstraint::After("client_ip_from_header".to_string()),
            StageConstraint::Before("headers".to_string()),
            StageConstraint::Before("rewrite".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferron_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|c| c.has_directive("map"))
    }

    #[inline]
    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        // FIXME: `get_entries` yields the innermost layer first, so a later, outer map for the
        // same destination overwrites it here; the docs say the innermost scope wins.
        let mappings = evaluate_map_directives(&ctx.configuration, ctx);
        let edited = !mappings.is_empty();
        for (name, value) in mappings {
            ctx.variables.insert(name.clone(), value);
            ctx.get_span_attributes()
                .insert("ferron.map.variable", TraceAttributeValue::String(name));
        }
        ctx.get_span_attributes()
            .insert("ferron.map.edited", TraceAttributeValue::Bool(edited));
        Ok(StageOutcome::Continue)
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
    use rustc_hash::FxHashMap;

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

    fn make_value_bool(b: bool) -> ServerConfigurationValue {
        ServerConfigurationValue::Boolean(b, None)
    }

    fn make_map_entry(
        args: Vec<ServerConfigurationValue>,
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        }
    }

    fn make_map_layer(
        source: ServerConfigurationValue,
        destination: &str,
        default: Option<ServerConfigurationValue>,
        exact_entries: Vec<ServerConfigurationDirectiveEntry>,
        regex_entries: Vec<ServerConfigurationDirectiveEntry>,
    ) -> Arc<ServerConfigurationBlock> {
        let mut directives = FxHashMap::default();

        if let Some(d) = default {
            directives.insert("default".to_string(), vec![make_map_entry(vec![d], None)]);
        }

        if !exact_entries.is_empty() {
            directives.insert("exact".to_string(), exact_entries);
        }

        if !regex_entries.is_empty() {
            directives.insert("regex".to_string(), regex_entries);
        }

        let map_block = ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: FxHashMap::default(),
            span: None,
        };

        let mut top_directives = FxHashMap::default();
        top_directives.insert(
            "map".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![source, make_value_string(destination)],
                children: Some(map_block),
                span: None,
            }],
        );

        Arc::new(ServerConfigurationBlock {
            directives: Arc::new(top_directives),
            matchers: FxHashMap::default(),
            span: None,
        })
    }

    fn make_map_config(
        source: &str,
        destination: &str,
        default: Option<&str>,
        exact_entries: Vec<ServerConfigurationDirectiveEntry>,
        regex_entries: Vec<ServerConfigurationDirectiveEntry>,
    ) -> LayeredConfiguration {
        let mut config = LayeredConfiguration::new();
        config.add_layer(make_map_layer(
            make_value_string(source),
            destination,
            default.map(make_value_string),
            exact_entries,
            regex_entries,
        ));
        config
    }

    fn make_interpolated(parts: &[(&str, bool)]) -> ServerConfigurationValue {
        ServerConfigurationValue::InterpolatedString(
            parts
                .iter()
                .map(|(text, is_variable)| {
                    if *is_variable {
                        ServerConfigurationInterpolatedStringPart::Variable((*text).to_string())
                    } else {
                        ServerConfigurationInterpolatedStringPart::String((*text).to_string())
                    }
                })
                .collect(),
            None,
        )
    }

    fn exact(pattern: &str, result: &str) -> ServerConfigurationDirectiveEntry {
        make_map_entry(
            vec![make_value_string(pattern), make_value_string(result)],
            None,
        )
    }

    #[tokio::test]
    async fn evaluates_map_with_exact_match() {
        let config = make_map_config(
            "request.uri.path",
            "category",
            Some("default"),
            vec![make_map_entry(
                vec![make_value_string("/api"), make_value_string("api")],
                None,
            )],
            vec![],
        );
        let mut ctx = make_test_context("/api", Some(config));
        let stage = MapStage;
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Continue);
        assert_eq!(ctx.variables.get("category"), Some(&"api".to_string()));
    }

    #[tokio::test]
    async fn evaluates_map_with_wildcard() {
        let config = make_map_config(
            "request.uri.path",
            "category",
            Some("default"),
            vec![make_map_entry(
                vec![make_value_string("/api/*"), make_value_string("api")],
                None,
            )],
            vec![],
        );
        let mut ctx = make_test_context("/api/users", Some(config));
        let stage = MapStage;
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Continue);
        assert_eq!(ctx.variables.get("category"), Some(&"api".to_string()));
    }

    #[tokio::test]
    async fn evaluates_map_with_regex_captures() {
        let config = make_map_config(
            "request.uri.path",
            "user_id",
            Some(""),
            vec![],
            vec![make_map_entry(
                vec![
                    make_value_string("^/users/([0-9]+)"),
                    make_value_string("$1"),
                ],
                None,
            )],
        );
        let mut ctx = make_test_context("/users/42", Some(config));
        let stage = MapStage;
        let result = stage.run(&mut ctx).await.unwrap();
        assert_eq!(result, StageOutcome::Continue);
        assert_eq!(ctx.variables.get("user_id"), Some(&"42".to_string()));
    }

    #[tokio::test]
    async fn map_sets_default_when_no_match() {
        let config = make_map_config(
            "request.uri.path",
            "category",
            Some("uncategorized"),
            vec![make_map_entry(
                vec![make_value_string("/api"), make_value_string("api")],
                None,
            )],
            vec![],
        );
        let mut ctx = make_test_context("/blog", Some(config));
        let stage = MapStage;
        let _ = stage.run(&mut ctx).await.unwrap();
        assert_eq!(
            ctx.variables.get("category"),
            Some(&"uncategorized".to_string())
        );
    }

    #[tokio::test]
    async fn map_sets_empty_string_when_no_default() {
        let config = make_map_config(
            "request.uri.path",
            "category",
            None,
            vec![make_map_entry(
                vec![make_value_string("/api"), make_value_string("api")],
                None,
            )],
            vec![],
        );
        let mut ctx = make_test_context("/blog", Some(config));
        let stage = MapStage;
        let _ = stage.run(&mut ctx).await.unwrap();
        assert_eq!(ctx.variables.get("category"), Some(&String::new()));
    }

    #[tokio::test]
    async fn map_case_insensitive_regex() {
        let mut opts = FxHashMap::default();
        opts.insert(
            "case_insensitive".to_string(),
            vec![make_map_entry(vec![make_value_bool(true)], None)],
        );
        let regex_entry = make_map_entry(
            vec![make_value_string("^/api/.*"), make_value_string("api")],
            Some(ServerConfigurationBlock {
                directives: Arc::new(opts),
                matchers: FxHashMap::default(),
                span: None,
            }),
        );

        let mut directives = FxHashMap::default();
        directives.insert("regex".to_string(), vec![regex_entry]);

        let map_block = ServerConfigurationBlock {
            directives: Arc::new(directives),
            matchers: FxHashMap::default(),
            span: None,
        };

        let mut top_directives = FxHashMap::default();
        top_directives.insert(
            "map".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: vec![
                    make_value_string("request.uri.path"),
                    make_value_string("category"),
                ],
                children: Some(map_block),
                span: None,
            }],
        );

        let mut config = LayeredConfiguration::new();
        config.add_layer(Arc::new(ServerConfigurationBlock {
            directives: Arc::new(top_directives),
            matchers: FxHashMap::default(),
            span: None,
        }));

        let mut ctx = make_test_context("/API/USERS", Some(config));
        let stage = MapStage;
        let _ = stage.run(&mut ctx).await.unwrap();
        assert_eq!(ctx.variables.get("category"), Some(&"api".to_string()));
    }

    #[tokio::test]
    async fn interpolated_source_is_resolved_before_matching() {
        let mut config = LayeredConfiguration::new();
        config.add_layer(make_map_layer(
            make_interpolated(&[("path=", false), ("request.uri.path", true)]),
            "category",
            None,
            vec![exact("path=/api", "api")],
            vec![],
        ));
        let mut ctx = make_test_context("/api", Some(config));
        assert_eq!(
            MapStage.run(&mut ctx).await.unwrap(),
            StageOutcome::Continue
        );
        assert_eq!(
            ctx.variables.get("category").map(String::as_str),
            Some("api")
        );
    }

    #[tokio::test]
    async fn interpolated_default_is_resolved() {
        let mut config = LayeredConfiguration::new();
        config.add_layer(make_map_layer(
            make_value_string("request.uri.path"),
            "category",
            Some(make_interpolated(&[
                ("other:", false),
                ("request.uri.path", true),
            ])),
            vec![exact("/api", "api")],
            vec![],
        ));
        let mut ctx = make_test_context("/blog", Some(config));
        assert_eq!(
            MapStage.run(&mut ctx).await.unwrap(),
            StageOutcome::Continue
        );
        assert_eq!(
            ctx.variables.get("category").map(String::as_str),
            Some("other:/blog")
        );
    }

    #[tokio::test]
    async fn exact_match_wins_over_wildcard() {
        let config = make_map_config(
            "request.uri.path",
            "category",
            None,
            vec![exact("/api/*", "wildcard"), exact("/api/users", "exact")],
            vec![],
        );
        let mut ctx = make_test_context("/api/users", Some(config));
        assert_eq!(
            MapStage.run(&mut ctx).await.unwrap(),
            StageOutcome::Continue
        );
        assert_eq!(
            ctx.variables.get("category").map(String::as_str),
            Some("exact")
        );
    }

    #[tokio::test]
    async fn longest_matching_wildcard_wins() {
        let config = make_map_config(
            "request.uri.path",
            "category",
            None,
            vec![exact("/api/*", "api"), exact("/api/v2/*", "v2")],
            vec![],
        );
        let mut ctx = make_test_context("/api/v2/users", Some(config));
        assert_eq!(
            MapStage.run(&mut ctx).await.unwrap(),
            StageOutcome::Continue
        );
        assert_eq!(
            ctx.variables.get("category").map(String::as_str),
            Some("v2")
        );
    }

    #[tokio::test]
    async fn wildcard_wins_over_regex() {
        let config = make_map_config(
            "request.uri.path",
            "category",
            None,
            vec![exact("/api/*", "wildcard")],
            vec![make_map_entry(
                vec![make_value_string("^/api/"), make_value_string("regex")],
                None,
            )],
        );
        let mut ctx = make_test_context("/api/users", Some(config));
        assert_eq!(
            MapStage.run(&mut ctx).await.unwrap(),
            StageOutcome::Continue
        );
        assert_eq!(
            ctx.variables.get("category").map(String::as_str),
            Some("wildcard")
        );
    }

    #[tokio::test]
    async fn missing_capture_group_is_kept_literally() {
        let config = make_map_config(
            "request.uri.path",
            "user_id",
            None,
            vec![],
            vec![make_map_entry(
                vec![
                    make_value_string("^/users/([0-9]+)"),
                    make_value_string("$1-$2"),
                ],
                None,
            )],
        );
        let mut ctx = make_test_context("/users/42", Some(config));
        assert_eq!(
            MapStage.run(&mut ctx).await.unwrap(),
            StageOutcome::Continue
        );
        assert_eq!(
            ctx.variables.get("user_id").map(String::as_str),
            Some("42-$2")
        );
    }
}
