use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::time::Instant;

use ferron_core::pipeline::{PipelineError, Stage};
use ferron_http::access_log::{CustomAccessLogField, custom_access_log_fields};
use ferron_http::span::HttpContextSpanExt;
use ferron_http::{HttpFileContext, HttpResponse};
use ferron_observability::{
    CompositeEventSink, Event, EventTraceContext, LogAttributeValue, LogEvent,
    MetricAttributeValue, MetricEvent, MetricType, MetricValue, TraceAttributeValue,
};
use http::Response;
use http_body_util::BodyExt;
use tokio::io::AsyncReadExt;
use zincio_cegla::ZincioCgiRuntime;

use crate::config::{CgiConfiguration, InterpreterSetting};
use crate::util::{SendWrapBody, get_executable};

fn default_interpreter(extension: &str) -> Option<&'static [&'static str]> {
    match extension {
        ".pl" => Some(&["perl"]),
        ".py" => Some(&["python"]),
        ".sh" => Some(&["bash"]),
        ".ksh" => Some(&["ksh"]),
        ".csh" => Some(&["csh"]),
        ".rb" => Some(&["ruby"]),
        ".php" => Some(&["php-cgi"]),
        ".exe" if cfg!(windows) => Some(&[]),
        ".bat" if cfg!(windows) => Some(&["cmd", "/c"]),
        ".vbs" if cfg!(windows) => Some(&["cscript"]),
        _ => None,
    }
}

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) struct CgiStage;

#[async_trait::async_trait(?Send)]
impl Stage<HttpFileContext> for CgiStage {
    fn name(&self) -> &'static str {
        "cgi"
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
        config.is_some_and(|b| b.has_directive("cgi"))
    }

    async fn run(&self, ctx: &mut HttpFileContext) -> Result<bool, PipelineError> {
        // -- check if CGI is applicable
        let Some(config) = CgiConfiguration::from_http_ctx(&ctx.http) else {
            // CGI not configured
            return Ok(true);
        };

        if !is_cgi_target(ctx, &config) {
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

        let env_builder = build_environment(ctx, &request, config.environment).await;

        // -- execute CGI --
        let process_start = Instant::now();
        let executable_params = resolve_executable(&ctx.file_path, &config.interpreters).await?;

        let mut execute_dir_pathbuf = ctx.file_path.clone();
        execute_dir_pathbuf.pop();

        let Some((executable_name, executable_args)) = executable_params.split_first() else {
            return Err(PipelineError::custom("Cannot determine the executable"));
        };
        let cmd = std::ffi::OsStr::new(executable_name);
        let args: Vec<_> = executable_args.iter().map(std::ffi::OsStr::new).collect();

        // The CGI client future is large, so it lives on the heap instead of in this stage's future.
        let (response, stderr, exit_code_option) = Box::pin(cegla_cgi::client::execute_cgi(
            request,
            ZincioCgiRuntime,
            cmd,
            &args,
            env_builder,
            Some(execute_dir_pathbuf),
        ))
        .await
        .map_err(|e| PipelineError::custom(e.to_string()))?;

        let process_duration = process_start.elapsed().as_secs_f64();

        let (parts, body) = response.into_parts();
        let response = Response::from_parts(parts, SendWrapBody::new(body).boxed_unsync());

        if let Some(exit_code) = exit_code_option.filter(|code| !code.success()) {
            let exit_code_str = exit_code_label(exit_code);
            emit_failure_metric(ctx, exit_code_str.clone());
            if let Some(mut stderr) = stderr {
                let mut stderr_string = String::new();
                stderr
                    .read_to_string(&mut stderr_string)
                    .await
                    .unwrap_or_default();
                let trace_context =
                    ferron_http::trace_context::current_event_trace_context(&ctx.http);
                emit_stderr_events(&ctx.http.events, &stderr_string, trace_context);
                respond_with_failed_exit(ctx, exit_code_str);
                return Ok(false);
            }
        }

        let events = ctx.http.events.clone();
        zincio::spawn_detached(async move {
            if let Some(mut stderr) = stderr {
                let mut stderr_string = String::new();
                stderr
                    .read_to_string(&mut stderr_string)
                    .await
                    .unwrap_or_default();
                emit_stderr_events(&events, &stderr_string, None);
            }
        });

        // CGI response
        let status_code = response.status().as_u16();
        ctx.http.res = Some(HttpResponse::Custom(response));

        record_success(ctx, status_code, process_duration, exit_code_option);

        Ok(false)
    }
}

/// Unit of the request counters, kept out of `run` because a literal `{request}` next to a
/// `request` binding looks like a missed format argument.
const REQUEST_UNIT: &str = "{request}";

/// Returns whether the file is a CGI program: a regular file inside `cgi-bin`, or one with a
/// configured additional extension.
fn is_cgi_target(ctx: &HttpFileContext, config: &CgiConfiguration) -> bool {
    // Get metadata from file handle (CGI doesn't need the handle for streaming)
    let is_file = ctx
        .file
        .as_ref()
        .is_some_and(|file| file.metadata().is_ok_and(|m| m.is_file()));
    if !is_file {
        // Not a file, skip
        return false;
    }

    // CGI applies in "cgi-bin" or for an additional extension
    ctx.file_path.starts_with(ctx.file_root.join("cgi-bin"))
        || ctx
            .file_path
            .extension()
            .and_then(|e| e.to_str())
            .is_some_and(|e| {
                config
                    .additional_extensions
                    .contains(&format!(".{}", e.to_lowercase()))
            })
}

/// Returns `path` as is when it is absolute and has no `.` or `..` components,
/// otherwise its canonical form (or `path` itself if canonicalization fails).
#[expect(
    clippy::future_not_send,
    reason = "zincio filesystem calls run on one thread-per-core runtime and never move between threads"
)]
async fn absolute_path(path: &Path) -> PathBuf {
    if path.has_root()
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

/// Builds the CGI environment (auth, server, script path and address variables, then the
/// configured extra variables).
#[expect(
    clippy::future_not_send,
    reason = "stages are `async_trait(?Send)`; pipelines run on the thread-per-core runtime and never move between threads"
)]
async fn build_environment<B>(
    ctx: &HttpFileContext,
    request: &http::Request<B>,
    environment: HashMap<String, String>,
) -> cegla_cgi::client::CgiBuilder {
    let original_request_uri = ctx
        .http
        .original_uri
        .as_ref()
        .unwrap_or_else(|| request.uri());
    let mut env_builder = cegla_cgi::client::CgiBuilder::new();

    if let Some(auth_user) = ctx.http.auth_user.as_deref() {
        let authorization_type = request
            .headers()
            .get(http::header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|authorization_value| {
                let mut authorization_value_split = authorization_value.split_whitespace();
                authorization_value_split
                    .next()
                    .map(std::string::ToString::to_string)
            });
        env_builder = env_builder.auth(authorization_type, auth_user.to_string());
    }

    if let Some(server_administrator_email) = ctx
        .http
        .configuration
        .get_value("admin_email", true)
        .and_then(|v| v.as_string_with_interpolations(&ctx.http))
    {
        env_builder = env_builder.server_admin(server_administrator_email);
    }

    if ctx.http.encrypted {
        env_builder = env_builder.https();
    }

    // Canonicalize the file path and root if they are relative paths.
    let file_path = absolute_path(&ctx.file_path).await;
    let file_root = absolute_path(&ctx.file_root).await;

    // `cegla` automatically adds leading `/` to `PATH_INFO` env variable name,
    // so strip it here to avoid double slashes in the env var value.
    let path_info = ctx
        .path_info
        .as_deref()
        .and_then(|path_info| path_info.strip_prefix('/'))
        .map(str::to_owned);
    env_builder = env_builder
        .server("Ferron".to_string())
        .script_path(file_path, file_root, path_info)
        .request_uri(original_request_uri);

    if let Some(addr) = ctx.http.local_address {
        env_builder = env_builder.server_address(std::net::SocketAddr::new(
            addr.ip().to_canonical(),
            addr.port(),
        ));
    }
    if let Some(addr) = ctx.http.remote_address {
        env_builder = env_builder.client_address(std::net::SocketAddr::new(
            addr.ip().to_canonical(),
            addr.port(),
        ));
    }

    if let Some(hostname) = ctx.http.hostname.clone() {
        env_builder = env_builder.server(hostname);
    }

    for (env_var_key, env_var_value) in environment {
        env_builder = env_builder.var(env_var_key, env_var_value);
    }

    env_builder
}

/// Returns the command line for the CGI program: the program itself if it is executable,
/// otherwise the configured or default interpreter for its extension followed by its path.
///
/// # Errors
///
/// Returns an error when the program is not executable and no interpreter is known for its
/// extension, or when the configured interpreter for the extension is disabled.
#[expect(
    clippy::future_not_send,
    reason = "zincio filesystem calls run on one thread-per-core runtime and never move between threads"
)]
async fn resolve_executable(
    file_path: &PathBuf,
    interpreters: &HashMap<String, InterpreterSetting>,
) -> Result<Vec<String>, PipelineError> {
    let err = match get_executable(file_path).await {
        Ok(params) => return Ok(params),
        Err(err) => err,
    };
    let cannot_determine =
        || PipelineError::custom(format!("Cannot determine the executable {err}"));
    let Some(contained_extension) = file_path
        .extension()
        .map(|a| format!(".{}", a.to_string_lossy()))
    else {
        return Err(cannot_determine());
    };
    // FIXME: is_cgi_target lower-cases the extension before it checks
    // `additional_extensions`, but this lookup and default_interpreter use
    // the raw extension. `index.PHP` with `extension ".php"` is treated as a
    // CGI target and then fails here with "Cannot determine the executable".
    let mut params = match interpreters.get(&contained_extension) {
        Some(InterpreterSetting::Command(command)) => command.clone(),
        Some(InterpreterSetting::Disabled) => return Err(cannot_determine()),
        None => default_interpreter(&contained_extension)
            .ok_or_else(cannot_determine)?
            .iter()
            .map(|param| (*param).to_owned())
            .collect(),
    };
    params.push(file_path.to_string_lossy().to_string());
    Ok(params)
}

/// Returns the exit code as text, or `unknown` when the process was ended by a signal.
fn exit_code_label(exit_code: std::process::ExitStatus) -> String {
    exit_code
        .code()
        .map_or_else(|| "unknown".to_string(), |c| c.to_string())
}

/// Counts a CGI request whose program exited with a non-zero code.
fn emit_failure_metric(ctx: &HttpFileContext, exit_code_str: String) {
    ctx.http.events.emit(Event::Metric(MetricEvent {
        name: "ferron.cgi.failures",
        attributes: vec![
            (
                "error.type",
                MetricAttributeValue::StaticStr("non_zero_exit_code"),
            ),
            (
                "ferron.cgi.exit_code",
                MetricAttributeValue::String(exit_code_str),
            ),
        ],
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some(REQUEST_UNIT),
        description: Some("Number of CGI requests that failed with a non-zero exit code."),
        trace_context: ferron_http::trace_context::current_event_trace_context(&ctx.http),
    }));
}

/// Logs and counts the CGI program's stderr output, if it is not blank.
fn emit_stderr_events(
    events: &CompositeEventSink,
    stderr_string: &str,
    trace_context: Option<EventTraceContext>,
) {
    let stderr_string_trimmed = stderr_string.trim();
    if stderr_string_trimmed.is_empty() {
        return;
    }
    events.emit(Event::Log(LogEvent {
        level: ferron_observability::LogLevel::Warn,
        message: format!("There were CGI errors: {stderr_string_trimmed}"),
        summary: "CGI errors on stderr".into(),
        target: "ferron-http-cgi",
        attributes: vec![(
            "error.message",
            LogAttributeValue::String(stderr_string_trimmed.to_string()),
        )],
        trace_context: trace_context.clone(),
    }));
    events.emit(Event::Metric(MetricEvent {
        name: "ferron.cgi.stderr_errors",
        attributes: vec![],
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some("{error}"),
        description: Some("Number of CGI requests that produced non-empty stderr output."),
        trace_context,
    }));
}

/// Answers with a 500 error and records the failed exit on the span and access log.
fn respond_with_failed_exit(ctx: &mut HttpFileContext, exit_code_str: String) {
    let script_path = ctx.file_path.to_string_lossy().to_string();
    ctx.http.res = Some(HttpResponse::BuiltinError(500, None));
    ctx.get_span_attributes().insert(
        "error.type",
        TraceAttributeValue::StaticStr("non_zero_exit_code"),
    );
    ctx.get_span_attributes()
        .insert("http.response.status_code", TraceAttributeValue::I64(500));
    ctx.get_span_attributes().insert(
        "ferron.cgi.script_path",
        TraceAttributeValue::String(script_path.clone()),
    );
    ctx.get_span_attributes().insert(
        "ferron.cgi.exit_code",
        TraceAttributeValue::String(exit_code_str.clone()),
    );
    let log_fields = custom_access_log_fields(&mut ctx.http);
    log_fields.insert(
        "ferron.cgi.script_path".into(),
        CustomAccessLogField::String(script_path),
    );
    log_fields.insert(
        "ferron.cgi.exit_code".into(),
        CustomAccessLogField::String(exit_code_str),
    );
}

/// Emits the duration and request metrics and records the response on the span and access log.
fn record_success(
    ctx: &mut HttpFileContext,
    status_code: u16,
    process_duration: f64,
    exit_code_option: Option<std::process::ExitStatus>,
) {
    ctx.http.events.emit(Event::Metric(MetricEvent {
        name: "ferron.cgi.process.duration",
        attributes: vec![],
        ty: MetricType::Histogram(None),
        value: MetricValue::F64(process_duration),
        unit: Some("s"),
        description: Some("Duration of CGI process execution."),
        trace_context: ferron_http::trace_context::current_event_trace_context(&ctx.http),
    }));
    ctx.http.events.emit(Event::Metric(MetricEvent {
        name: "ferron.cgi.requests",
        attributes: vec![],
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some(REQUEST_UNIT),
        description: Some("Number of CGI requests processed."),
        trace_context: ferron_http::trace_context::current_event_trace_context(&ctx.http),
    }));

    let script_path = ctx.file_path.to_string_lossy().to_string();
    ctx.get_span_attributes().insert(
        "http.response.status_code",
        TraceAttributeValue::I64(i64::from(status_code)),
    );
    ctx.get_span_attributes().insert(
        "ferron.cgi.script_path",
        TraceAttributeValue::String(script_path.clone()),
    );
    if let Some(exit_code) = exit_code_option {
        let exit_code_str = exit_code_label(exit_code);
        ctx.get_span_attributes().insert(
            "ferron.cgi.exit_code",
            TraceAttributeValue::String(exit_code_str.clone()),
        );
        let log_fields = custom_access_log_fields(&mut ctx.http);
        log_fields.insert(
            "ferron.cgi.exit_code".into(),
            CustomAccessLogField::String(exit_code_str),
        );
    }
    custom_access_log_fields(&mut ctx.http).insert(
        "ferron.cgi.script_path".into(),
        CustomAccessLogField::String(script_path),
    );
}

#[cfg(test)]
mod tests {
    use super::default_interpreter;

    // Requirement: scripts with a known extension run through their usual interpreter, and an
    // unknown extension has no default.
    #[test]
    fn default_interpreter_maps_known_script_extensions() {
        assert_eq!(default_interpreter(".pl"), Some(&["perl"][..]));
        assert_eq!(default_interpreter(".py"), Some(&["python"][..]));
        assert_eq!(default_interpreter(".sh"), Some(&["bash"][..]));
        assert_eq!(default_interpreter(".ksh"), Some(&["ksh"][..]));
        assert_eq!(default_interpreter(".csh"), Some(&["csh"][..]));
        assert_eq!(default_interpreter(".rb"), Some(&["ruby"][..]));
        assert_eq!(default_interpreter(".php"), Some(&["php-cgi"][..]));
        assert_eq!(default_interpreter(".txt"), None);
    }

    // Requirement: Windows executables run directly, and batch and VBScript files run through
    // their Windows hosts; none of these have a default elsewhere.
    #[test]
    fn default_interpreter_maps_windows_extensions_only_on_windows() {
        let empty: &[&str] = &[];
        let expected =
            |windows_value: &'static [&'static str]| cfg!(windows).then_some(windows_value);
        assert_eq!(default_interpreter(".exe"), expected(empty));
        assert_eq!(default_interpreter(".bat"), expected(&["cmd", "/c"]));
        assert_eq!(default_interpreter(".vbs"), expected(&["cscript"]));
    }
}
