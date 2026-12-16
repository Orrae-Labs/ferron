//! Configuration validator for the HTTP static file module

use ferron_core::config::validator::{ConfigurationValidationError, entry_span};
use ferron_core::config::{
    ServerConfigurationBlock, ServerConfigurationDirectiveEntry, ServerConfigurationSpan,
    ServerConfigurationValue,
};
use ferron_core::validate_directive;

pub struct HttpStaticConfigurationValidator;

impl ferron_core::config::validator::ConfigurationValidator for HttpStaticConfigurationValidator {
    fn validate_block(
        &self,
        config: &ferron_core::config::ServerConfigurationBlock,
        ctx: &mut ferron_core::config::validator::ConfigurationValidatorContext,
    ) -> Result<(), ferron_core::config::validator::ConfigurationValidationError> {
        {
            let used_directives = &mut ctx.used_directives;
            validate_directive!(config, used_directives, compressed, optional
                args(1) => [ServerConfigurationValue::Boolean(_, _)], {});

            validate_directive!(config, used_directives, precompressed, optional
                args(1) => [ServerConfigurationValue::Boolean(_, _)], {});

            validate_directive!(config, used_directives, precompressed_dictionaries, optional
                args(1) => [ServerConfigurationValue::Boolean(_, _)], {});

            validate_directive!(config, used_directives, etag, optional
                args(1) => [ServerConfigurationValue::Boolean(_, _)], {});

            validate_directive!(config, used_directives, directory_listing, optional
                args(1) => [ServerConfigurationValue::Boolean(_, _)], {});

            validate_directive!(config, used_directives, file_cache_control, optional
                args(1) => [
                    ServerConfigurationValue::String(_, _)
                        | ServerConfigurationValue::InterpolatedString(_, _)
                        | ServerConfigurationValue::Boolean(false, _)
                ], {});

            validate_directive!(config, used_directives, mime_type, optional
                args(2) => [
                    ServerConfigurationValue::String(_, _),
                    ServerConfigurationValue::String(_, _)
                ], {});

            // FIXME: an `error_page` entry with fewer than 2 arguments passes
            // validation, and `ErrorPageStage` skips it at runtime without a
            // diagnostic.
            validate_directive!(config, used_directives, error_page, optional args(*) => [
                ServerConfigurationValue::Number(_, _) | ServerConfigurationValue::String(_, _) | ServerConfigurationValue::InterpolatedString(_, _)
            ], {});

            validate_directive!(config, used_directives, error_page_placeholders, optional
                args(1) => [ServerConfigurationValue::Boolean(_, _)], {});
        }

        if let Some(entries) = config.directives.get("file_cache_control")
            && let Some(entry) = entries.first()
            && let Some(ServerConfigurationValue::String(cache_control, span)) = entry.args.first()
        {
            check_header_value(
                "`file_cache_control`",
                cache_control,
                span.clone(),
                "Cache-Control",
            )?;
        }

        // A `mime_type` value is sent as a `Content-Type` response header and is
        // written verbatim into `multipart/byteranges` part headers, so a value
        // that cannot be serialized as a header would otherwise break every
        // response for the matching extension.
        if let Some(entries) = config.directives.get("mime_type") {
            for entry in entries {
                if let Some(ServerConfigurationValue::String(mime_type, span)) = entry.args.get(1) {
                    check_header_value("`mime_type`", mime_type, span.clone(), "Content-Type")?;
                }
            }
        }

        if first_flag(config, "directory_listing") == Some(true) {
            ctx.add_best_practice_violation(
                "`directory_listing` exposes generated indexes for directories without index files; enable it only for intentionally public file listings",
                first_entry_span(config, "directory_listing"),
            );
        }

        Ok(())
    }
}

/// Report a directive value that cannot be sent as the given response header.
///
/// The value reaches a response header verbatim, and the HTTP crate rejects
/// control bytes and line breaks. Treat that as a configuration error so the
/// server refuses to start instead of failing every matching request.
fn check_header_value(
    directive: &str,
    value: &str,
    span: Option<ServerConfigurationSpan>,
    header_name: &str,
) -> Result<(), ConfigurationValidationError> {
    if http::HeaderValue::from_str(value).is_ok() {
        return Ok(());
    }
    Err(ConfigurationValidationError::from(format!(
        "{directive} value is not a valid {header_name} header value; it must not contain \
             control bytes or line breaks"
    ))
    .with_span(span))
}

fn first_flag(block: &ServerConfigurationBlock, directive: &str) -> Option<bool> {
    block
        .directives
        .get(directive)
        .and_then(|entries| entries.first())
        .map(ServerConfigurationDirectiveEntry::get_flag)
}

fn first_entry_span(
    block: &ServerConfigurationBlock,
    directive: &str,
) -> Option<ServerConfigurationSpan> {
    block
        .directives
        .get(directive)
        .and_then(|entries| entries.first())
        .and_then(entry_span)
}
