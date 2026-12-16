//! HTTP-01 ACME challenge stage.
//!
//! Intercepts requests to `/.well-known/acme-challenge/<token>` and serves
//! the corresponding key authorization from the shared ACME challenge locks.

use std::sync::Arc;

use async_trait::async_trait;
use bytes::Bytes;
use ferron_core::pipeline::{PipelineError, Stage, StageOutcome};
use ferron_core::registry::StageConstraint;
use ferron_http::{HttpContext, HttpResponse};
use http::Response;
use http_body_util::{BodyExt, Full};

use crate::AcmeTaskState;
use crate::challenge::http01::{ACME_CHALLENGE_PATH_PREFIX, find_key_authorization};

/// Stage that handles HTTP-01 ACME challenge requests.
pub struct AcmeHttp01ChallengeStage {
    task_state: Arc<AcmeTaskState>,
}

impl AcmeHttp01ChallengeStage {
    pub(crate) const fn new(task_state: Arc<AcmeTaskState>) -> Self {
        Self { task_state }
    }
}

#[async_trait(?Send)]
impl Stage<HttpContext> for AcmeHttp01ChallengeStage {
    #[inline]
    fn name(&self) -> &'static str {
        "acme_http01"
    }

    fn constraints(&self) -> Vec<StageConstraint> {
        // Run very early in the pipeline, before other request handlers
        vec![
            StageConstraint::Before("https_redirect".to_string()),
            StageConstraint::Before("client_ip_from_header".to_string()),
        ]
    }

    async fn run(&self, ctx: &mut HttpContext) -> Result<StageOutcome, PipelineError> {
        let Some(req) = ctx.req.as_ref() else {
            return Ok(StageOutcome::Continue);
        };

        let Some(token) = req.uri().path().strip_prefix(ACME_CHALLENGE_PATH_PREFIX) else {
            return Ok(StageOutcome::Continue);
        };

        // Look up the key authorization from the shared ACME state:
        // first in-memory locks, then challenge files published by peers.
        let in_memory = {
            let resolvers = self.task_state.http_01_resolvers.read().await;
            find_key_authorization(token, &resolvers)
        };
        let key_authorization = if in_memory.is_some() {
            in_memory
        } else {
            let dirs = self.task_state.active_challenge_cache_dirs().await;
            load_published_key_authorization(&dirs, token).await
        };

        if let Some(key_authorization) = key_authorization {
            ctx.res = Some(HttpResponse::Custom(
                Response::builder()
                    .status(200)
                    .header("Content-Type", "text/plain")
                    .header("Content-Length", key_authorization.len())
                    .body(
                        Full::new(Bytes::from(key_authorization))
                            .map_err(|e| match e {})
                            .boxed_unsync(),
                    )
                    .map_err(|e| {
                        PipelineError::custom(format!(
                            "Failed to build ACME challenge response: {e}"
                        ))
                    })?,
            ));
            return Ok(StageOutcome::Stop);
        }

        // No matching token found, let the pipeline continue (could eventually 404)
        Ok(StageOutcome::Continue)
    }
}

/// Returns the key authorization for `token` from the first challenge cache
/// directory in `dirs` that has a challenge file published for it.
#[expect(
    clippy::future_not_send,
    reason = "zincio filesystem calls run on one thread-per-core runtime and never move between threads"
)]
async fn load_published_key_authorization(
    dirs: &[std::path::PathBuf],
    token: &str,
) -> Option<String> {
    for dir in dirs {
        if let Some(key_authorization) =
            crate::challenge_sync::load_http01_challenge(dir, token).await
        {
            return Some(key_authorization);
        }
    }
    None
}
