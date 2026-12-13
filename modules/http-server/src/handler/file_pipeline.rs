use std::borrow::Cow;
use std::hash::{Hash, Hasher};
use std::io;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use ferron_core::config::ServerConfigurationValue;
use ferron_core::pipeline::{Pipeline, PipelineError};
use ferron_http::access_log::{custom_access_log_fields, CustomAccessLogField};
use ferron_http::file_descriptor::{ReusedFile, SymlinkMode};
use ferron_http::{HttpContext, HttpFileContext, HttpResponse};
use ferron_observability::{
    Event, MetricAttributeValue, MetricEvent, MetricType, MetricValue, Parent, TraceAttributeValue,
    TraceEvent,
};
use http_body_util::BodyExt;

use super::observability::PerStageSpanHooks;

struct ResolvedHttpFile {
    metadata: zincio::fs::Metadata,
    file_path: PathBuf,
    path_info: Option<String>,
    etag: String,
    file: ReusedFile,
    is_index_file: bool,
}

impl std::fmt::Debug for ResolvedHttpFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ResolvedHttpFile")
            .field("metadata", &self.metadata)
            .field("file_path", &self.file_path)
            .field("path_info", &self.path_info)
            .field("etag", &self.etag)
            .finish_non_exhaustive()
    }
}

impl ResolvedHttpFile {
    #[inline]
    fn compute_etag(&self) -> String {
        let mtime_secs = self
            .metadata
            .modified()
            .ok()
            .and_then(|m| m.duration_since(std::time::UNIX_EPOCH).ok())
            .map_or(0, |d| d.as_secs());
        let mut hasher = xxhash_rust::xxh3::Xxh3::new();
        self.file_path.hash(&mut hasher);
        self.metadata.len().hash(&mut hasher);
        mtime_secs.hash(&mut hasher);
        let hash = hasher.finish();
        hex::encode(hash.to_be_bytes())
    }
}

#[derive(Debug)]
pub(super) enum FilePipelineExecutionError {
    Forbidden {
        request_path: String,
        last_candidate_path: Option<String>,
    },
    BadRequest {
        request_path: String,
    },
    Timeout,
    Io(io::Error),
    Pipeline(PipelineError),
}

impl std::fmt::Display for FilePipelineExecutionError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Forbidden {
                request_path,
                last_candidate_path,
                ..
            } => {
                write!(f, "forbidden: {request_path}")?;
                if let Some(candidate) = last_candidate_path {
                    write!(f, " (last candidate: {candidate})")?;
                }
                Ok(())
            }
            Self::BadRequest { request_path } => {
                write!(f, "bad request: {request_path}")
            }
            Self::Timeout => write!(f, "file resolution timeout"),
            Self::Io(e) => write!(f, "file resolution I/O error: {e}"),
            Self::Pipeline(e) => write!(f, "file pipeline error: {e}"),
        }
    }
}

/// Resolves the request path against the webroot and, when a file matches,
/// runs the file pipeline on it. A directory or index file reached without a
/// trailing slash gets a 301 redirect instead, when that is enabled.
///
/// # Errors
///
/// Returns the resolution error (forbidden path, bad request path, I/O error)
/// or the file pipeline's error or timeout.
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime, so the future never crosses threads"
)]
pub(super) async fn execute_http_file_pipeline(
    ctx: &mut HttpContext,
    file_pipeline: &Pipeline<HttpFileContext>,
    timeout: Option<std::time::Duration>,
    parent_span_key: Option<&str>,
    control_plane_metadata: Option<Arc<std::collections::BTreeMap<String, String>>>,
) -> Result<(), FilePipelineExecutionError> {
    let request_path = {
        let Some(request) = ctx.req.as_ref() else {
            return Ok(());
        };
        let request_path_encoded = request.uri().path();
        let cow = urlencoding::decode(request_path_encoded).map_err(|_| {
            FilePipelineExecutionError::BadRequest {
                request_path: request_path_encoded.to_string(),
            }
        })?;
        cow.into_owned()
    };
    let Some(root_path) = resolve_webroot(ctx)? else {
        return Ok(());
    };

    let index_files = resolve_index_files(ctx);
    let disable_symlinks = resolve_disable_symlinks(ctx)?;

    let has_traces = parent_span_key.is_some() && ctx.events.has_trace_sinks();
    let file_resolve_span = has_traces.then(|| FileResolveSpan {
        key: start_file_resolve_span(
            ctx,
            parent_span_key,
            &request_path,
            &root_path,
            control_plane_metadata.clone(),
        ),
        control_plane_metadata: control_plane_metadata.clone(),
    });

    let resolution_result = resolve_http_file_target(
        &root_path,
        &request_path,
        Some(&index_files),
        disable_symlinks,
    )
    .await;

    match resolution_result {
        Ok(Some(resolved_file)) => {
            // End file resolution span with success attributes
            if let Some(span) = file_resolve_span {
                span.end(
                    ctx,
                    None,
                    vec![
                        (
                            "ferron.file_resolve.outcome",
                            TraceAttributeValue::StaticStr("resolved"),
                        ),
                        (
                            "ferron.file_resolve.resolved_path",
                            TraceAttributeValue::String(
                                resolved_file.file_path.to_string_lossy().into_owned(),
                            ),
                        ),
                    ],
                );
            }

            // Check trailing slash redirection if resolved file is a directory,
            // or if it's an index file (which would be in a directory, just not in the URL)
            if (resolved_file.metadata.is_dir() || resolved_file.is_index_file)
                && redirect_to_trailing_slash(ctx, &request_path)
            {
                return Ok(());
            }

            apply_resolved_file_to_context(
                ctx,
                resolved_file,
                file_pipeline,
                timeout,
                root_path,
                parent_span_key,
                control_plane_metadata,
            )
            .await
        }
        Ok(None) => {
            // File not found...
            if let Some(span) = file_resolve_span {
                span.end(
                    ctx,
                    None,
                    vec![(
                        "ferron.file_resolve.outcome",
                        TraceAttributeValue::StaticStr("not_found"),
                    )],
                );
            }
            Ok(())
        }
        Err(error) => {
            if let Some(span) = file_resolve_span {
                span.end(
                    ctx,
                    Some(error.to_string()),
                    resolution_error_span_attributes(&error),
                );
            }

            // Inject access log fields for the resolution error
            inject_resolution_error_fields(ctx, &error, &request_path, &root_path);

            Err(error)
        }
    }
}

/// End attributes of the `ferron.pipeline.file_resolve` span for a failed
/// resolution.
fn resolution_error_span_attributes(
    error: &FilePipelineExecutionError,
) -> Vec<(&'static str, TraceAttributeValue)> {
    let (outcome, last_candidate) = match error {
        FilePipelineExecutionError::Forbidden {
            last_candidate_path,
            ..
        } => ("forbidden", last_candidate_path.clone()),
        FilePipelineExecutionError::BadRequest { .. } => ("bad_request", None),
        FilePipelineExecutionError::Io(_)
        | FilePipelineExecutionError::Timeout
        | FilePipelineExecutionError::Pipeline(_) => ("error", None),
    };
    let mut attrs = vec![(
        "ferron.file_resolve.outcome",
        TraceAttributeValue::StaticStr(outcome),
    )];
    if let Some(candidate) = last_candidate {
        attrs.push((
            "ferron.file_resolve.last_candidate_path",
            TraceAttributeValue::String(candidate),
        ));
    }
    attrs
}

/// An open `ferron.pipeline.file_resolve` span.
struct FileResolveSpan {
    key: String,
    control_plane_metadata: Option<Arc<std::collections::BTreeMap<String, String>>>,
}

impl FileResolveSpan {
    fn end(
        self,
        ctx: &HttpContext,
        error: Option<String>,
        attributes: Vec<(&'static str, TraceAttributeValue)>,
    ) {
        ctx.events.emit(Event::Trace(TraceEvent::EndSpan {
            key: Cow::Owned(self.key),
            name: Cow::Borrowed("ferron.pipeline.file_resolve"),
            error,
            attributes,
            control_plane_metadata: self.control_plane_metadata,
        }));
    }
}

/// Starts the `ferron.pipeline.file_resolve` span and returns its key.
fn start_file_resolve_span(
    ctx: &HttpContext,
    parent_span_key: Option<&str>,
    request_path: &str,
    root_path: &Path,
    control_plane_metadata: Option<Arc<std::collections::BTreeMap<String, String>>>,
) -> String {
    let key = super::observability::next_span_key("file_resolve");
    ctx.events.emit(Event::Trace(TraceEvent::StartSpan {
        key: Cow::Owned(key.clone()),
        name: Cow::Borrowed("ferron.pipeline.file_resolve"),
        parent: parent_span_key.map(|k| Parent::ByKey(k.to_string())),
        trace_context: None,
        builder_attributes: vec![],
        attributes: vec![
            (
                "ferron.file_resolve.request_path",
                TraceAttributeValue::String(request_path.to_string()),
            ),
            (
                "ferron.file_resolve.root_path",
                TraceAttributeValue::String(root_path.to_string_lossy().into_owned()),
            ),
        ],
        links: vec![],
        control_plane_metadata,
    }));
    key
}

/// Sets a 301 redirect to `request_path` with a trailing slash, keeping the
/// query, when `trailing_slash_redirect` is enabled (the default) and the
/// path has no trailing slash. Returns whether the redirect was set.
fn redirect_to_trailing_slash(ctx: &mut HttpContext, request_path: &str) -> bool {
    let trailing_slash_redirect_enabled = ctx
        .configuration
        .get_value("trailing_slash_redirect", false)
        .map_or(
            Some(true),
            ferron_core::config::ServerConfigurationValue::as_boolean,
        )
        .unwrap_or(true);

    if !trailing_slash_redirect_enabled || request_path.ends_with('/') {
        return false;
    }
    let redirect_path = format!("{request_path}/");
    let uri = ctx.req.as_ref().and_then(|req| {
        let mut uri_parts = req.uri().clone().into_parts();
        if let Some(path_and_query) = &uri_parts.path_and_query {
            let new_path_and_query = format!(
                "{redirect_path}{}",
                path_and_query
                    .query()
                    .map_or_else(String::new, |q| format!("?{q}"))
            );
            uri_parts.path_and_query = new_path_and_query.try_into().ok();
        }
        if uri_parts.path_and_query.is_some() {
            http::Uri::from_parts(uri_parts).ok()
        } else {
            None
        }
    });

    let Some(redirect_uri) = uri else {
        return false;
    };
    let Ok(response) = http::Response::builder()
        .status(http::StatusCode::MOVED_PERMANENTLY)
        .header(http::header::LOCATION, redirect_uri.to_string())
        .body(
            http_body_util::Empty::<bytes::Bytes>::new()
                .map_err(|e| match e {})
                .boxed_unsync(),
        )
    else {
        // The status and a `Uri` rendered as `Location` are always valid, so
        // this is not reached; without a response the request is served as is.
        return false;
    };
    ctx.res = Some(HttpResponse::Custom(response));
    ctx.events.emit(Event::Metric(MetricEvent {
        name: "ferron.http.server.redirects",
        attributes: vec![
            ("http.response.status_code", MetricAttributeValue::I64(301)),
            (
                "ferron.http.redirect.reason",
                MetricAttributeValue::StaticStr("trailing_slash"),
            ),
        ],
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some("{redirect}"),
        description: Some("Number of HTTP redirects emitted by the server."),
        trace_context: ferron_http::trace_context::current_event_trace_context(ctx),
    }));
    true
}

fn inject_resolution_error_fields(
    ctx: &mut HttpContext,
    error: &FilePipelineExecutionError,
    request_path: &str,
    root_path: &Path,
) {
    match error {
        FilePipelineExecutionError::Forbidden {
            request_path: _,
            last_candidate_path,
        } => {
            custom_access_log_fields(ctx).insert(
                "ferron.file_resolve.request_path".into(),
                CustomAccessLogField::String(request_path.to_string()),
            );
            custom_access_log_fields(ctx).insert(
                "ferron.file_resolve.root_path".into(),
                CustomAccessLogField::String(root_path.to_string_lossy().into_owned()),
            );
            custom_access_log_fields(ctx).insert(
                "ferron.file_resolve.outcome".into(),
                CustomAccessLogField::String("forbidden".into()),
            );
            if let Some(candidate) = last_candidate_path {
                custom_access_log_fields(ctx).insert(
                    "ferron.file_resolve.last_candidate_path".into(),
                    CustomAccessLogField::String(candidate.clone()),
                );
            }
        }
        FilePipelineExecutionError::BadRequest { .. } => {
            custom_access_log_fields(ctx).insert(
                "ferron.file_resolve.request_path".into(),
                CustomAccessLogField::String(request_path.to_string()),
            );
            custom_access_log_fields(ctx).insert(
                "ferron.file_resolve.root_path".into(),
                CustomAccessLogField::String(root_path.to_string_lossy().into_owned()),
            );
            custom_access_log_fields(ctx).insert(
                "ferron.file_resolve.outcome".into(),
                CustomAccessLogField::String("bad_request".into()),
            );
        }
        FilePipelineExecutionError::Io(_) => {
            custom_access_log_fields(ctx).insert(
                "ferron.file_resolve.request_path".into(),
                CustomAccessLogField::String(request_path.to_string()),
            );
            custom_access_log_fields(ctx).insert(
                "ferron.file_resolve.root_path".into(),
                CustomAccessLogField::String(root_path.to_string_lossy().into_owned()),
            );
            custom_access_log_fields(ctx).insert(
                "ferron.file_resolve.outcome".into(),
                CustomAccessLogField::String("error".into()),
            );
        }
        FilePipelineExecutionError::Timeout | FilePipelineExecutionError::Pipeline(_) => {}
    }
}

#[expect(
    clippy::future_not_send,
    reason = "zincio files belong to one thread-per-core runtime and never move between threads"
)]
async fn apply_resolved_file_to_context(
    ctx: &mut HttpContext,
    resolved_file: ResolvedHttpFile,
    file_pipeline: &Pipeline<HttpFileContext>,
    timeout: Option<std::time::Duration>,
    root_path: PathBuf,
    parent_span_key: Option<&str>,
    control_plane_metadata: Option<Arc<std::collections::BTreeMap<String, String>>>,
) -> Result<(), FilePipelineExecutionError> {
    if let Some(path_info) = resolved_file.path_info.as_ref() {
        ctx.variables.insert(
            ferron_http::variables::var::REQUEST_PATH_INFO.into(),
            path_info.clone(),
        );
    } else {
        ctx.variables.insert(
            ferron_http::variables::var::REQUEST_PATH_INFO.into(),
            String::new(),
        );
    }

    // Avoid cloning configuration/hostname for placeholder (saves 1 Arc inc + String clone per request)
    let has_traces = parent_span_key.is_some() && ctx.events.has_trace_sinks();
    let mut placeholder = HttpContext::default();
    placeholder.events = ctx.events.clone();
    let http_ctx = std::mem::replace(ctx, placeholder);
    let mut file_ctx = HttpFileContext::default();
    file_ctx.http = http_ctx;
    file_ctx.file_path = resolved_file.file_path.clone();
    file_ctx.path_info = resolved_file.path_info.clone();
    file_ctx.file_root = root_path;
    file_ctx.etag = resolved_file.etag.clone();
    file_ctx.file = Some(resolved_file.file);

    let mut stage_hooks = PerStageSpanHooks::new(
        &ctx.events,
        has_traces,
        parent_span_key.unwrap_or(""),
        "file",
        control_plane_metadata,
    );
    let pipeline_result = if let Some(timeout) = timeout {
        if has_traces {
            zincio::time::timeout(timeout, async {
                let executed_stages = file_pipeline
                    .execute_without_inverse_with_hooks(&mut file_ctx, &mut stage_hooks)
                    .await?;
                file_pipeline
                    .execute_inverse_with_hooks(&mut file_ctx, executed_stages, &mut stage_hooks)
                    .await
            })
            .await
        } else {
            zincio::time::timeout(timeout, file_pipeline.execute(&mut file_ctx)).await
        }
    } else if has_traces {
        Ok(async {
            let executed_stages = file_pipeline
                .execute_without_inverse_with_hooks(&mut file_ctx, &mut stage_hooks)
                .await?;
            file_pipeline
                .execute_inverse_with_hooks(&mut file_ctx, executed_stages, &mut stage_hooks)
                .await
        }
        .await)
    } else {
        Ok(file_pipeline.execute(&mut file_ctx).await)
    };

    drop(stage_hooks);

    *ctx = file_ctx.http;

    match pipeline_result {
        Ok(Ok(v)) => Ok(v),
        Ok(Err(e)) => Err(FilePipelineExecutionError::Pipeline(e)),
        Err(_) => Err(FilePipelineExecutionError::Timeout),
    }
}

#[inline]
fn resolve_webroot(ctx: &HttpContext) -> Result<Option<PathBuf>, FilePipelineExecutionError> {
    let root_entries = ctx.configuration.get_entries("root", false);
    let Some(root_entry) = root_entries.first() else {
        return Ok(None);
    };
    let Some(root_path) = root_entry
        .get_value()
        .and_then(|value| value.as_string_with_interpolations(ctx))
    else {
        return Err(FilePipelineExecutionError::Io(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTP root must be a string",
        )));
    };

    Ok(Some(PathBuf::from(root_path)))
}

#[inline]
fn resolve_index_files(ctx: &HttpContext) -> Vec<String> {
    let entries = ctx.configuration.get_entries("index", false);
    if entries.is_empty() {
        vec![
            "index.html".into(),
            "index.htm".into(),
            "index.xhtml".into(),
        ]
    } else {
        entries
            .iter()
            .flat_map(|entry| {
                entry
                    .args
                    .iter()
                    .filter_map(|v| v.as_str().map(String::from))
            })
            .collect()
    }
}

#[inline]
fn resolve_disable_symlinks(ctx: &HttpContext) -> Result<SymlinkMode, FilePipelineExecutionError> {
    let value = ctx.configuration.get_entry("disable_symlinks", false);

    value
        .map(|v| {
            v.args
                .first()
                .unwrap_or(&ServerConfigurationValue::Boolean(true, None))
        })
        .map_or(Ok(SymlinkMode::On), |s| {
            SymlinkMode::from_config_value(s).map_err(|e| {
                FilePipelineExecutionError::Io(io::Error::new(io::ErrorKind::InvalidInput, e))
            })
        })
}

/// Maps an error from opening or inspecting `candidate_path` to the
/// resolution result: not found is no file, permission denied is forbidden,
/// an invalid file name is a bad request, anything else is an I/O error.
fn candidate_error(
    error: io::Error,
    request_path: &str,
    candidate_path: &Path,
) -> Result<Option<ResolvedHttpFile>, FilePipelineExecutionError> {
    let kind = error.kind();
    if kind == io::ErrorKind::NotFound {
        Ok(None)
    } else if kind == io::ErrorKind::PermissionDenied {
        Err(FilePipelineExecutionError::Forbidden {
            request_path: request_path.to_string(),
            last_candidate_path: Some(candidate_path.to_string_lossy().into_owned()),
        })
    } else if kind == io::ErrorKind::InvalidFilename {
        Err(FilePipelineExecutionError::BadRequest {
            request_path: request_path.to_string(),
        })
    } else {
        Err(FilePipelineExecutionError::Io(error))
    }
}

/// Resolves `request_path` under `root_path` to a file, trying shorter
/// prefixes of the path while a component is not a directory (the rest
/// becomes `PATH_INFO`), and the index files for a directory.
///
/// # Errors
///
/// Returns [`FilePipelineExecutionError::Forbidden`] for a path that escapes
/// the root or is not readable, [`FilePipelineExecutionError::BadRequest`]
/// for an invalid file name, and [`FilePipelineExecutionError::Io`] for other
/// I/O errors.
#[expect(
    clippy::future_not_send,
    reason = "zincio files belong to one thread-per-core runtime and never move between threads"
)]
async fn resolve_http_file_target(
    root_path: &Path,
    request_path: &str,
    index_files: Option<&[String]>,
    disable_symlinks: SymlinkMode,
) -> Result<Option<ResolvedHttpFile>, FilePipelineExecutionError> {
    if !request_path.starts_with('/') {
        return Ok(None);
    }

    let request_segments = request_path_segments(request_path)?;
    let mut candidate_depth = request_segments.len();
    let trailing_slash = request_path.ends_with('/') && request_path != "/";

    loop {
        // `candidate_depth` only decreases from the segment count, so the
        // split always succeeds.
        let (candidate_segments, path_info_segments) = request_segments
            .split_at_checked(candidate_depth)
            .unwrap_or((&request_segments, &[]));
        let candidate_path =
            build_candidate_path(root_path, candidate_segments).ok_or_else(|| {
                FilePipelineExecutionError::Forbidden {
                    request_path: request_path.to_string(),
                    last_candidate_path: None,
                }
            })?;

        // Optimization inspired by NGINX (kernel caching data)
        if let Some(idx) = index_files.and_then(|idf| idf.first()) {
            if let Some(index_file) = try_resolve_index_files(
                &candidate_path,
                std::slice::from_ref(idx),
                root_path,
                disable_symlinks,
                request_path,
            )
            .await?
            {
                let mut resolved_file = index_file;
                resolved_file.etag = resolved_file.compute_etag();
                return Ok(Some(resolved_file));
            }
        }

        let opened =
            ReusedFile::open_with_symlink_mode(&candidate_path, root_path, disable_symlinks)
                .await
                .and_then(|file| file.metadata().map(|metadata| (file, metadata)));
        let (reused_file, metadata) = match opened {
            Ok(opened) => opened,
            Err(error) if is_not_directory_like(&error) && candidate_depth > 0 => {
                candidate_depth -= 1;
                continue;
            }
            Err(error) => return candidate_error(error, request_path, &candidate_path),
        };

        if metadata.is_dir() {
            if let Some(index_files) = index_files {
                if let Some(index_file) = try_resolve_index_files(
                    &candidate_path,
                    index_files.get(1..).unwrap_or_default(),
                    root_path,
                    disable_symlinks,
                    request_path,
                )
                .await?
                {
                    let mut resolved_file = index_file;
                    resolved_file.etag = resolved_file.compute_etag();
                    return Ok(Some(resolved_file));
                }
            }
        }

        let mut resolved = ResolvedHttpFile {
            metadata,
            file_path: candidate_path,
            path_info: build_path_info(path_info_segments, trailing_slash),
            etag: String::new(),
            file: reused_file,
            is_index_file: false,
        };
        resolved.etag = resolved.compute_etag();
        return Ok(Some(resolved));
    }
}

#[expect(
    clippy::future_not_send,
    reason = "zincio files belong to one thread-per-core runtime and never move between threads"
)]
async fn try_resolve_index_files(
    directory: &Path,
    index_files: &[String],
    root: &Path,
    disable_symlinks: SymlinkMode,
    request_path: &str,
) -> Result<Option<ResolvedHttpFile>, FilePipelineExecutionError> {
    for index in index_files {
        let index_path = directory.join(index);

        let reused_file =
            match ReusedFile::open_with_symlink_mode(&index_path, root, disable_symlinks).await {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) if error.kind() == io::ErrorKind::NotADirectory => continue,
                Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                    return Err(FilePipelineExecutionError::Forbidden {
                        request_path: request_path.to_string(),
                        last_candidate_path: Some(index_path.to_string_lossy().into_owned()),
                    });
                }
                Err(error) if error.kind() == io::ErrorKind::InvalidFilename => {
                    return Err(FilePipelineExecutionError::BadRequest {
                        request_path: request_path.to_string(),
                    })
                }
                Err(error) => {
                    return Err(FilePipelineExecutionError::Io(error));
                }
            };
        let metadata = match reused_file.metadata() {
            Ok(metadata) => metadata,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
                ) =>
            {
                continue;
            }
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                return Err(FilePipelineExecutionError::Forbidden {
                    request_path: request_path.to_string(),
                    last_candidate_path: Some(index_path.to_string_lossy().into_owned()),
                });
            }
            Err(error) => {
                return Err(FilePipelineExecutionError::Io(error));
            }
        };
        if metadata.is_file() {
            return Ok(Some(ResolvedHttpFile {
                metadata,
                file_path: index_path,
                path_info: None,
                etag: String::new(),
                file: reused_file,
                is_index_file: true,
            }));
        }
    }

    Ok(None)
}

fn request_path_segments(request_path: &str) -> Result<Vec<String>, FilePipelineExecutionError> {
    let mut segments = Vec::new();

    for component in Path::new(request_path).components() {
        match component {
            Component::RootDir => {}
            Component::Normal(segment) => {
                let segment_str = segment.to_string_lossy().into_owned();
                // Reject segments containing ':' to prevent Windows Alternate Data Stream
                // (ADS) access (e.g., /file.txt::$DATA) and scheme injection.
                if segment_str.contains(':') {
                    return Err(FilePipelineExecutionError::Forbidden {
                        request_path: request_path.to_string(),
                        last_candidate_path: None,
                    });
                }
                segments.push(segment_str);
            }
            Component::CurDir | Component::ParentDir | Component::Prefix(_) => {
                return Err(FilePipelineExecutionError::Forbidden {
                    request_path: request_path.to_string(),
                    last_candidate_path: None,
                });
            }
        }
    }

    Ok(segments)
}

#[inline]
fn build_candidate_path(root_path: &Path, request_segments: &[String]) -> Option<PathBuf> {
    let mut candidate_path = root_path.to_path_buf();
    for segment in request_segments {
        let segment_path: &Path = segment.as_ref();
        if segment_path.is_absolute() {
            // Prevent absolute path component path traversal, just in case
            return None;
        }
        candidate_path.push(segment_path);
    }
    Some(candidate_path)
}

#[inline]
fn build_path_info(request_segments: &[String], trailing_slash: bool) -> Option<String> {
    if request_segments.is_empty() {
        return None;
    }

    let mut path_info = String::new();
    for segment in request_segments {
        path_info.push('/');
        path_info.push_str(segment);
    }
    if trailing_slash {
        path_info.push('/');
    }

    Some(path_info)
}

pub(super) fn strip_matched_path_prefix(
    path_and_query: &http::uri::PathAndQuery,
    matched_segments: usize,
) -> Option<http::uri::PathAndQuery> {
    if matched_segments == 0 {
        return Some(path_and_query.clone());
    }

    // `rest` is the path after the segments stripped so far; it is empty or
    // starts with `/`.
    let mut rest = path_and_query.path();
    for _ in 0..matched_segments {
        let after_slash = rest.strip_prefix('/')?;
        rest = after_slash
            .find('/')
            .and_then(|next_slash| after_slash.get(next_slash..))
            .unwrap_or("");
    }

    let stripped_path = if rest.is_empty() { "/" } else { rest };
    let stripped_path_and_query = path_and_query.query().map_or_else(
        || stripped_path.to_string(),
        |query| format!("{stripped_path}?{query}"),
    );

    stripped_path_and_query.try_into().ok()
}

#[inline]
fn is_not_directory_like(error: &io::Error) -> bool {
    // `ENOTDIR` on Unix, `ERROR_DIRECTORY` on Windows.
    #[cfg(unix)]
    let code = Some(20);
    #[cfg(windows)]
    let code = Some(267);
    #[cfg(not(any(unix, windows)))]
    let code = None;

    code.is_some() && error.raw_os_error() == code
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;
    use std::time::{SystemTime, UNIX_EPOCH};

    use super::*;

    struct TestDir {
        path: PathBuf,
    }

    impl TestDir {
        fn new(name: &str) -> Self {
            let unique = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .expect("system time before UNIX epoch")
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "ferron-http-server-{name}-{}-{unique}",
                std::process::id()
            ));
            std::fs::create_dir_all(&path).expect("failed to create test directory");
            Self { path }
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            // Best-effort cleanup; a leftover temp directory does not fail a test.
            let _cleanup_result = std::fs::remove_dir_all(&self.path);
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn resolves_path_info_when_request_descends_below_a_file() {
        let root = TestDir::new("path-info");
        std::fs::write(root.path.join("index.html"), b"hello").expect("failed to write file");

        let resolved =
            resolve_http_file_target(&root.path, "/index.html/test", None, SymlinkMode::Off)
                .await
                .expect("resolution should succeed")
                .expect("file should resolve");

        assert!(resolved.metadata.is_file());
        assert_eq!(
            resolved.file_path,
            root.path
                .join("index.html")
                .canonicalize()
                .expect("failed to canonicalize file"),
        );
        assert_eq!(resolved.path_info.as_deref(), Some("/test"));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn returns_none_for_missing_files() {
        let root = TestDir::new("missing-file");

        let resolved = resolve_http_file_target(&root.path, "/missing.txt", None, SymlinkMode::Off)
            .await
            .expect("resolution should succeed");

        assert!(resolved.is_none());
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rejects_parent_directory_traversal() {
        let root = TestDir::new("parent-traversal");

        let error = resolve_http_file_target(&root.path, "/../secret.txt", None, SymlinkMode::Off)
            .await
            .expect_err("traversal should be rejected");

        assert!(matches!(
            error,
            FilePipelineExecutionError::Forbidden { .. }
        ));
    }

    #[cfg(unix)]
    #[tokio::test(flavor = "current_thread")]
    async fn rejects_symlink_targets_outside_the_webroot() {
        let base = TestDir::new("symlink-traversal");
        let root = base.path.join("root");
        std::fs::create_dir_all(&root).expect("failed to create webroot");

        let outside = base.path.join("outside.txt");
        std::fs::write(&outside, b"secret").expect("failed to write outside file");
        std::os::unix::fs::symlink(&outside, root.join("escape.txt"))
            .expect("failed to create symlink");

        // With symlink protection enabled, it should reject
        let error = resolve_http_file_target(&root, "/escape.txt", None, SymlinkMode::On)
            .await
            .expect_err("symlink escape should be rejected");

        assert!(matches!(
            error,
            FilePipelineExecutionError::Forbidden { .. }
        ));
    }

    #[tokio::test(flavor = "current_thread")]
    async fn rejects_alternate_data_stream_access() {
        let root = TestDir::new("ads-rejection");
        std::fs::write(root.path.join("file.txt"), b"content").expect("failed to write file");

        // Windows ADS-style path: /file.txt::$DATA
        let error =
            resolve_http_file_target(&root.path, "/file.txt::$DATA", None, SymlinkMode::Off)
                .await
                .expect_err("ADS access should be rejected");

        assert!(matches!(
            error,
            FilePipelineExecutionError::Forbidden { .. }
        ));
    }

    #[test]
    fn strip_matched_path_prefix_preserves_root_when_location_matches_entire_path() {
        let path_and_query = "/api/users?expand=true"
            .parse()
            .expect("valid path and query");

        let stripped = strip_matched_path_prefix(&path_and_query, 2)
            .expect("matched prefix should strip cleanly");

        assert_eq!(stripped.as_str(), "/?expand=true");
    }

    #[test]
    fn strip_matched_path_prefix_preserves_remaining_suffix() {
        let path_and_query = "/api/users/profile/avatar"
            .parse()
            .expect("valid path and query");

        let stripped = strip_matched_path_prefix(&path_and_query, 2)
            .expect("matched prefix should strip cleanly");

        assert_eq!(stripped.as_str(), "/profile/avatar");
    }
}
