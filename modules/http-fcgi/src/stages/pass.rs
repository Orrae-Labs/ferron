use std::collections::HashSet;
use std::sync::Arc;

use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use ferron_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferron_http::HttpContext;
use rustc_hash::FxHashMap;

use super::common::{Backend, base_environment, execute, finish_environment};
use crate::client::FcgiClient;
use crate::config::{FcgiConfiguration, Mode};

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

    #[expect(
        clippy::future_not_send,
        reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
    )]
    async fn run_once(
        &self,
        ctx: &mut HttpContext,
        config: FcgiConfiguration,
    ) -> Result<StageOutcome, PipelineError> {
        match &config.mode {
            Mode::Pass => {}
            Mode::Scripts { extensions } => {
                if ctx.configuration.get_entry("index", false).is_none() {
                    let index_files = default_index_files(extensions);
                    if !index_files.is_empty() {
                        let mut directives = FxHashMap::default();
                        directives.insert(
                            "index".to_string(),
                            vec![ServerConfigurationDirectiveEntry {
                                args: index_files
                                    .into_iter()
                                    .map(|index_file| {
                                        ServerConfigurationValue::String(
                                            index_file.to_string(),
                                            None,
                                        )
                                    })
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
                return Ok(StageOutcome::Continue);
            }
        }

        let Some(mut request) = ctx.req.take() else {
            return Ok(StageOutcome::Continue);
        };

        // Remove "Proxy" header from the request to prevent "httpoxy" vulnerability
        request
            .headers_mut()
            .remove(http::header::HeaderName::from_static("proxy"));

        if let Some(tc) = ctx.get::<ferron_http::trace_context::TraceContextKey>() {
            ferron_http::trace_context::inject_trace_headers(request.headers_mut(), tc);
        }

        let original_request_uri = ctx.original_uri.as_ref().unwrap_or_else(|| request.uri());
        let env_builder = base_environment(ctx, &request)
            .server("Ferron".to_string())
            .request_uri(original_request_uri);
        let env_builder = finish_environment(env_builder, ctx, config.environment);

        let backend = Backend {
            url: &config.backend_server,
            keepalive: config.keepalive,
            local_limit: config.local_limit,
            script_filename: None,
        };
        execute(&self.client, ctx, request, env_builder, backend).await
    }
}

/// Index files to inject when no `index` directive is set: the script index files for the
/// configured extensions, then the static ones. Empty when no extension has a script index.
fn default_index_files(extensions: &HashSet<String>) -> Vec<&'static str> {
    let mut index_files: Vec<&'static str> = [(".php", "index.php"), (".cgi", "index.cgi")]
        .into_iter()
        .filter(|(extension, _)| extensions.contains(*extension))
        .map(|(_, index_file)| index_file)
        .collect();
    if !index_files.is_empty() {
        index_files.extend(["index.html", "index.htm", "index.xhtml"]);
    }
    index_files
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

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let configs = FcgiConfiguration::from_http_ctx(ctx);
        if configs.is_empty() {
            return Ok(StageOutcome::Continue);
        }
        for config in configs {
            match self.run_once(ctx, config).await? {
                StageOutcome::Continue => {}
                StageOutcome::Stop => return Ok(StageOutcome::Stop),
            }
        }
        Ok(StageOutcome::Continue)
    }
}

#[cfg(test)]
mod tests {
    use std::collections::HashSet;

    use super::default_index_files;

    fn extensions(list: &[&str]) -> HashSet<String> {
        list.iter()
            .map(|extension| (*extension).to_string())
            .collect()
    }

    #[test]
    fn php_and_cgi_put_their_index_files_first() {
        assert_eq!(
            default_index_files(&extensions(&[".cgi", ".php"])),
            [
                "index.php",
                "index.cgi",
                "index.html",
                "index.htm",
                "index.xhtml"
            ]
        );
    }

    #[test]
    fn cgi_alone_adds_only_its_index_file() {
        assert_eq!(
            default_index_files(&extensions(&[".cgi"])),
            ["index.cgi", "index.html", "index.htm", "index.xhtml"]
        );
    }

    #[test]
    fn no_script_extension_injects_nothing() {
        assert_eq!(
            default_index_files(&extensions(&[".py"])),
            Vec::<&str>::new()
        );
    }
}
