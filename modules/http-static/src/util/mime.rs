//! MIME type detection utilities.

use ferron_core::config::layer::LayeredConfiguration;

/// Get content type for a file path, respecting custom MIME type overrides.
///
/// A `mime_type` mapping whose value cannot be serialized as an HTTP header is
/// skipped, so the lookup falls through to the next mapping and then to the
/// built-in database. The configuration validator rejects such a mapping when
/// Ferron loads the configuration, so skipping it here is a fallback rather
/// than the normal path.
#[inline]
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) fn get_content_type(
    path: &std::path::Path,
    config: &LayeredConfiguration,
) -> Option<String> {
    for entry in config.get_entries("mime_type", false) {
        if let [key_arg, type_arg, ..] = entry.args.as_slice() {
            if let (Some(key), Some(mime_type)) = (key_arg.as_str(), type_arg.as_str()) {
                let ext_match = path
                    .extension()
                    .map(|e| e.to_string_lossy())
                    .map_or_default(|s| s.to_string());
                if key == ext_match || key == format!(".{ext_match}") {
                    if http::HeaderValue::from_str(mime_type).is_ok() {
                        return Some(mime_type.to_string());
                    }
                    ferron_core::log_warn!(
                        "Ignoring `mime_type` mapping for `.{ext_match}`: the value is not a valid \
                         HTTP header value"
                    );
                }
            }
        }
    }

    // Fall back to multi-mime-guess
    let ext = path
        .extension()
        .map(|e| e.to_string_lossy())
        .map_or_default(|s| s.to_string());
    multi_mime_guess::lookup(&ext).map(std::string::ToString::to_string)
}
