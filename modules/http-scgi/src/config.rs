use std::collections::HashMap;

use ferron_http::HttpContext;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct ScgiConfiguration {
    pub backend_server: String,
    pub environment: HashMap<String, String>,
}

impl ScgiConfiguration {
    pub(crate) fn from_http_ctx(ctx: &HttpContext) -> Option<Self> {
        let scgi_entry = ctx.configuration.get_entry("scgi", false)?;
        let direct_backend_server = scgi_entry
            .get_value()
            .and_then(|v| v.as_string_with_interpolations(ctx));
        if direct_backend_server.is_none() && !scgi_entry.get_flag() {
            return None;
        }
        let scgi_children = scgi_entry.children.as_ref();
        let backend_server = direct_backend_server.or_else(|| {
            scgi_children?
                .get_value("backend")
                .and_then(|v| v.as_string_with_interpolations(ctx))
        })?;
        let environment = scgi_children.map_or_else(HashMap::new, |children| {
            environment_variables(children, ctx)
        });

        Some(Self {
            backend_server,
            environment,
        })
    }
}

fn environment_variables(
    scgi_children: &ferron_core::config::ServerConfigurationBlock,
    ctx: &HttpContext,
) -> HashMap<String, String> {
    scgi_children
        .directives
        .get("environment")
        .into_iter()
        .flatten()
        .filter_map(|entry| {
            let mut args_iter = entry.args.iter();
            let name = args_iter.next()?.as_str()?;
            let value = args_iter.next()?.as_string_with_interpolations(ctx)?;
            Some((name.to_string(), value))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use ferron_core::config::layer::LayeredConfiguration;
    use ferron_core::config::{
        ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
    };

    use super::*;

    fn string(value: &str) -> ServerConfigurationValue {
        ServerConfigurationValue::String(value.to_string(), None)
    }

    fn block(
        directives: Vec<(&str, ServerConfigurationDirectiveEntry)>,
    ) -> ServerConfigurationBlock {
        let mut block = ServerConfigurationBlock::default();
        let map = Arc::make_mut(&mut block.directives);
        for (name, entry) in directives {
            map.entry(name.to_string()).or_default().push(entry);
        }
        block
    }

    fn entry(
        args: Vec<ServerConfigurationValue>,
        children: Option<ServerConfigurationBlock>,
    ) -> ServerConfigurationDirectiveEntry {
        ServerConfigurationDirectiveEntry {
            args,
            children,
            span: None,
        }
    }

    fn context_with_scgi(scgi: ServerConfigurationDirectiveEntry) -> HttpContext {
        let mut configuration = LayeredConfiguration::new();
        configuration.add_layer(Arc::new(block(vec![("scgi", scgi)])));
        let mut ctx = HttpContext::default();
        ctx.configuration = configuration;
        ctx
    }

    // Requirement: `scgi <url>` proxies to that URL with no extra environment.
    #[test]
    fn url_argument_is_the_backend() {
        let ctx = context_with_scgi(entry(vec![string("tcp://127.0.0.1:4000/")], None));
        let config = ScgiConfiguration::from_http_ctx(&ctx).unwrap();
        assert_eq!(config.backend_server, "tcp://127.0.0.1:4000/");
        assert!(config.environment.is_empty());
    }

    // Requirement: `scgi { backend <url>; environment <name> <value> }` proxies to the
    // block's backend and passes each environment variable.
    #[test]
    fn block_sets_backend_and_environment() {
        let children = block(vec![
            ("backend", entry(vec![string("unix:///run/app.sock")], None)),
            ("environment", entry(vec![string("A"), string("B")], None)),
            ("environment", entry(vec![string("C"), string("D")], None)),
        ]);
        let ctx = context_with_scgi(entry(vec![], Some(children)));
        let config = ScgiConfiguration::from_http_ctx(&ctx).unwrap();
        assert_eq!(config.backend_server, "unix:///run/app.sock");
        assert_eq!(
            config.environment,
            HashMap::from([
                ("A".to_string(), "B".to_string()),
                ("C".to_string(), "D".to_string()),
            ])
        );
    }

    #[test]
    fn url_argument_takes_precedence_over_block_backend() {
        let children = block(vec![(
            "backend",
            entry(vec![string("tcp://127.0.0.1:5000/")], None),
        )]);
        let ctx = context_with_scgi(entry(vec![string("tcp://127.0.0.1:4000/")], Some(children)));
        let config = ScgiConfiguration::from_http_ctx(&ctx).unwrap();
        assert_eq!(config.backend_server, "tcp://127.0.0.1:4000/");
    }

    // Requirement: SCGI is off without a backend, and `scgi false` turns it off even when
    // the block names one. Each refusal is paired with the enabled control above.
    #[test]
    fn block_without_backend_is_not_configured() {
        let children = block(vec![(
            "environment",
            entry(vec![string("A"), string("B")], None),
        )]);
        let ctx = context_with_scgi(entry(vec![], Some(children)));
        assert!(ScgiConfiguration::from_http_ctx(&ctx).is_none());
    }

    #[test]
    fn scgi_false_is_not_configured() {
        let children = block(vec![(
            "backend",
            entry(vec![string("tcp://127.0.0.1:4000/")], None),
        )]);
        let ctx = context_with_scgi(entry(
            vec![ServerConfigurationValue::Boolean(false, None)],
            Some(children),
        ));
        assert!(ScgiConfiguration::from_http_ctx(&ctx).is_none());
    }

    #[test]
    fn missing_scgi_directive_is_not_configured() {
        assert!(ScgiConfiguration::from_http_ctx(&HttpContext::default()).is_none());
    }
}
