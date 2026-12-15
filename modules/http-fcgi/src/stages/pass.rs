use std::sync::Arc;

use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use ferron_core::pipeline::{PipelineError, Stage};
use ferron_http::HttpContext;
use rustc_hash::FxHashMap;

use super::common::{Backend, base_environment, execute, finish_environment};
use crate::client::FcgiClient;
use crate::config::FcgiConfiguration;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FcgiPassStage {
    client: Arc<FcgiClient>,
}

impl FcgiPassStage {
    pub(crate) const fn new(client: Arc<FcgiClient>) -> Self {
        Self { client }
    }

    #[inline]
    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
    )]
    async fn run_once(
        &self,
        ctx: &mut HttpContext,
        config: FcgiConfiguration,
    ) -> Result<bool, PipelineError> {
        if !config.pass {
            // Not pass

            if ctx.configuration.get_entry("index", false).is_none() {
                // Inject default index extensions
                let mut index_inject_ext = vec![
                    "index.html".to_string(),
                    "index.htm".to_string(),
                    "index.xhtml".to_string(),
                ];
                if config.extensions.contains(".cgi") {
                    index_inject_ext.insert(0, "index.cgi".to_string());
                }
                if config.extensions.contains(".php") {
                    index_inject_ext.insert(0, "index.php".to_string());
                }
                if index_inject_ext.len() > 3 {
                    let mut directives = FxHashMap::default();
                    directives.insert(
                        "index".to_string(),
                        vec![ServerConfigurationDirectiveEntry {
                            args: index_inject_ext
                                .into_iter()
                                .map(|s| ServerConfigurationValue::String(s, None))
                                .collect(),
                            children: None,
                            span: None,
                        }],
                    );
                    let block = ServerConfigurationBlock {
                        directives: Arc::new(directives),
                        matchers: FxHashMap::default(),
                        span: None,
                    };
                    ctx.configuration.add_layer(Arc::new(block));
                }
            }

            return Ok(true);
        }

        let Some(mut request) = ctx.req.take() else {
            // Request struct not found
            return Ok(true);
        };

        // -- set environment variables --

        // Remove "Proxy" header from the request to prevent "httpoxy" vulnerability
        request
            .headers_mut()
            .remove(http::header::HeaderName::from_static("proxy"));

        // Inject trace context into the request environment
        if let Some(tc) = ctx.get::<ferron_http::trace_context::TraceContextKey>() {
            ferron_http::trace_context::inject_trace_headers(request.headers_mut(), tc);
        }

        let original_request_uri = ctx.original_uri.as_ref().unwrap_or_else(|| request.uri());
        let env_builder = base_environment(ctx, &request)
            .server("Ferron".to_string())
            .request_uri(original_request_uri);
        let env_builder = finish_environment(env_builder, ctx, config.environment);

        // -- execute FastCGI --
        let backend = Backend {
            server: &config.backend_server,
            keepalive: config.keepalive,
            local_limit: config.local_limit,
            script_filename: None,
        };
        execute(&self.client, ctx, request, env_builder, backend).await
    }
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for FcgiPassStage {
    fn name(&self) -> &'static str {
        "fcgi_pass"
    }

    fn constraints(&self) -> Vec<ferron_core::registry::StageConstraint> {
        vec![
            ferron_core::registry::StageConstraint::Before("reverse_proxy".to_string()),
            ferron_core::registry::StageConstraint::After("forward_proxy".to_string()),
        ]
    }

    fn is_applicable(
        &self,
        config: Option<&ferron_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|b| b.has_directive("fcgi") || b.has_directive("fcgi_php"))
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<bool, PipelineError> {
        let configs = FcgiConfiguration::from_http_ctx(ctx);
        if configs.is_empty() {
            return Ok(true);
        }
        for config in configs {
            if !self.run_once(ctx, config).await? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
