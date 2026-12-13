use std::path::{Path, PathBuf};
use std::sync::Arc;

use ferron_core::pipeline::{PipelineError, Stage};
use ferron_http::HttpFileContext;

use super::common::{base_environment, execute, finish_environment, Backend};
use crate::client::FcgiClient;
use crate::config::FcgiConfiguration;

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct FcgiFileStage {
    client: Arc<FcgiClient>,
}

impl FcgiFileStage {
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
        ctx: &mut HttpFileContext,
        config: FcgiConfiguration,
    ) -> Result<bool, PipelineError> {
        if config.pass {
            // Pass
            return Ok(true);
        }

        if !ctx
            .file_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| {
                config
                    .extensions
                    .contains(&format!(".{}", e.to_lowercase()))
            })
        {
            // FastCGI not applicable for this file extension
            return Ok(true);
        }

        let Some(mut request) = ctx.http.req.take() else {
            // Request struct not found
            return Ok(true);
        };

        // -- set environment variables --

        // Remove "Proxy" header from the request to prevent "httpoxy" vulnerability
        request
            .headers_mut()
            .remove(http::header::HeaderName::from_static("proxy"));

        // Inject trace context into the request environment
        if let Some(tc) = ctx
            .http
            .get::<ferron_http::trace_context::TraceContextKey>()
        {
            ferron_http::trace_context::inject_trace_headers(request.headers_mut(), tc);
        }

        let original_request_uri = ctx
            .http
            .original_uri
            .as_ref()
            .unwrap_or_else(|| request.uri());
        let env_builder = base_environment(&ctx.http, &request);

        let script_filename = ctx.file_path.to_string_lossy().into_owned();

        // Canonicalize the file path and root if they are relative paths.
        // FIXME: the root check uses `file_path.has_root()`, not `file_root.has_root()`.
        let file_path = absolute_path(&ctx.file_path, ctx.file_path.has_root()).await;
        let file_root = absolute_path(&ctx.file_root, ctx.file_path.has_root()).await;

        // `cegla` automatically adds leading `/` to `PATH_INFO` env variable name,
        // so strip it here to avoid double slashes in the env var value.
        let path_info = ctx
            .path_info
            .clone()
            .and_then(|p| p.strip_prefix('/').map(std::borrow::ToOwned::to_owned));
        let env_builder = env_builder
            .server("Ferron".to_string())
            .script_path(file_path, file_root, path_info)
            .request_uri(original_request_uri);
        let env_builder = finish_environment(env_builder, &ctx.http, config.environment);

        // -- execute FastCGI --
        let backend = Backend {
            server: &config.backend_server,
            keepalive: config.keepalive,
            local_limit: config.local_limit,
            script_filename: Some(script_filename),
        };
        execute(&self.client, &mut ctx.http, request, env_builder, backend).await
    }
}

/// Returns `path` as is when `has_root` is set and `path` has no `.` or `..` components,
/// otherwise its canonical form (or `path` itself if canonicalization fails).
#[expect(
    clippy::future_not_send,
    reason = "zincio filesystem calls run on one thread-per-core runtime and never move between threads"
)]
async fn absolute_path(path: &Path, has_root: bool) -> PathBuf {
    if has_root
        && !path.components().any(|c| {
            matches!(
                c,
                std::path::Component::CurDir | std::path::Component::ParentDir
            )
        })
    {
        path.to_path_buf()
    } else {
        zincio::fs::canonicalize(path)
            .await
            .unwrap_or_else(|_| path.to_path_buf())
    }
}

#[async_trait::async_trait(?Send)]
impl Stage<HttpFileContext> for FcgiFileStage {
    fn name(&self) -> &'static str {
        "fcgi"
    }

    fn constraints(&self) -> Vec<ferron_core::registry::StageConstraint> {
        vec![ferron_core::registry::StageConstraint::Before(
            "static_file".to_string(),
        )]
    }

    fn is_applicable(
        &self,
        config: Option<&ferron_core::config::ServerConfigurationBlock>,
    ) -> bool {
        config.is_some_and(|b| b.has_directive("fcgi") || b.has_directive("fcgi_php"))
    }

    async fn run(&self, ctx: &mut HttpFileContext) -> Result<bool, PipelineError> {
        let configs = FcgiConfiguration::from_http_ctx(&ctx.http);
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
