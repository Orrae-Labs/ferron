//! Serves configured dictionaries at their URLs (RFC 9842 section 2.1).

use ferron_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferron_core::registry::StageConstraint;
use ferron_http::{HttpContext, HttpResponse};

use super::negotiation::{dictionary_response, request_path};
use crate::dictionary::{DIRECTIVE, SharedDictionaries};

/// Answers a `GET` or `HEAD` over HTTPS for a dictionary's URL.
///
/// This is a stage of its own, rather than part of the compression stage,
/// so that it runs after the stages that can refuse a request. A dictionary
/// is often a template of pages behind the same authentication, and its URL
/// appears in the `Link` header of those pages.
pub(crate) struct DictionaryServingStage {
    dictionaries: SharedDictionaries,
}

impl DictionaryServingStage {
    pub(crate) const fn new(dictionaries: SharedDictionaries) -> Self {
        Self { dictionaries }
    }
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpContext> for DictionaryServingStage {
    fn name(&self) -> &'static str {
        "compression_dictionary"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        let after = [
            // Its response gets ordinary compression on the way out.
            "dynamic_compression",
            "https_redirect",
            "rewrite",
            "abuse_protection",
            "rate_limit",
            "basicauth",
            "cache",
            "forwarded_auth",
        ];
        let before = [
            "reverse_proxy",
            "forward_proxy",
            "http-fproxy",
            "fcgi_pass",
            "scgi",
            "cgi_inject",
        ];
        after
            .into_iter()
            .map(|name| StageConstraint::After(name.to_owned()))
            .chain(
                before
                    .into_iter()
                    .map(|name| StageConstraint::Before(name.to_owned())),
            )
            .collect()
    }

    fn is_applicable(
        &self,
        config: Option<&ferron_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|c| c.has_directive(DIRECTIVE))
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        if !ctx.configuration.get_flag("dynamic_compressed", true) {
            return Ok(StageOutcome::Continue);
        }
        let Some(request) = ctx.req.as_ref() else {
            return Ok(StageOutcome::Continue);
        };
        let configured = self.dictionaries.load().for_request(&ctx.configuration);
        let response = dictionary_response(
            &configured,
            request.method(),
            request_path(ctx, request),
            ctx.encrypted,
        );
        match response {
            Some(response) => {
                ctx.res = Some(HttpResponse::Custom(response));
                Ok(StageOutcome::Stop)
            }
            None => Ok(StageOutcome::Continue),
        }
    }
}
