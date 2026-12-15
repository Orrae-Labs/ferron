use std::sync::Arc;

use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationValue,
};
use ferron_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferron_http::HttpContext;
use rustc_hash::FxHashMap;

use crate::config::CgiConfiguration;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CgiInjectStage;

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for CgiInjectStage {
    fn name(&self) -> &'static str {
        "cgi_inject"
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
        config.is_some_and(|b| b.has_directive("cgi"))
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let Some(config) = CgiConfiguration::from_http_ctx(ctx) else {
            return Ok(StageOutcome::Continue);
        };

        if ctx.configuration.get_entry("index", false).is_some() {
            return Ok(StageOutcome::Continue);
        }

        let cgi_index_names: Vec<&str> = [(".php", "index.php"), (".cgi", "index.cgi")]
            .into_iter()
            .filter(|(extension, _)| config.additional_extensions.contains(*extension))
            .map(|(_, index_name)| index_name)
            .collect();
        if cgi_index_names.is_empty() {
            return Ok(StageOutcome::Continue);
        }

        let mut directives = FxHashMap::default();
        directives.insert(
            "index".to_string(),
            vec![ServerConfigurationDirectiveEntry {
                args: cgi_index_names
                    .into_iter()
                    .chain(["index.html", "index.htm", "index.xhtml"])
                    .map(|index_name| {
                        ServerConfigurationValue::String(index_name.to_string(), None)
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

        Ok(StageOutcome::Continue)
    }
}
