use std::collections::BTreeMap;

/// Prefix of the access log field names that carry request headers.
pub const REQUEST_HEADER_FIELD_PREFIX: &str = "header_";
/// Prefix of the access log field names that carry response headers.
pub const RESPONSE_HEADER_FIELD_PREFIX: &str = "res_header_";

/// Access log field name for request header `name`:
/// [`REQUEST_HEADER_FIELD_PREFIX`], then `name` in ASCII lowercase with
/// `-` replaced by `_`.
#[must_use]
pub fn request_header_field(name: &str) -> String {
    header_field(REQUEST_HEADER_FIELD_PREFIX, name)
}

/// Access log field name for response header `name`:
/// [`RESPONSE_HEADER_FIELD_PREFIX`], then `name` in ASCII lowercase with
/// `-` replaced by `_`.
#[must_use]
pub fn response_header_field(name: &str) -> String {
    header_field(RESPONSE_HEADER_FIELD_PREFIX, name)
}

fn header_field(prefix: &str, name: &str) -> String {
    let mut field = String::with_capacity(prefix.len() + name.len());
    field.push_str(prefix);
    field.extend(name.chars().map(|c| match c {
        '-' => '_',
        other => other.to_ascii_lowercase(),
    }));
    field
}

/// A structured access log event.
///
/// Implement this trait to provide protocol-specific access log fields
/// (HTTP, DNS, TLS, etc.) to access log sinks. The visitor pattern
/// allows sinks to consume fields without allocating a `HashMap`.
pub trait AccessEvent: Send + Sync {
    /// The protocol name (e.g. `"http"`, `"dns"`).
    fn protocol(&self) -> &'static str;
    /// Visit each field of this access event using the visitor pattern.
    fn visit(&self, visitor: &mut dyn AccessVisitor);

    /// W3C trace context attached to this access event, if any.
    #[inline]
    fn trace_context(&self) -> Option<&crate::EventTraceContext> {
        None
    }

    /// The time at which the event occurred. Used by OTLP `log_style modern` to
    /// set the log record timestamp. Defaults to `None` (the SDK uses the
    /// current time when unset).
    #[inline]
    fn event_time(&self) -> Option<std::time::SystemTime> {
        None
    }

    /// Control plane metadata to include as `ferron.control_plane.*` attributes.
    #[inline]
    fn control_plane_metadata(&self) -> Option<&BTreeMap<String, String>> {
        None
    }
}

/// A visitor that receives individual access log fields.
///
/// Sinks implement this trait to consume access log fields without
/// allocating intermediate data structures.
pub trait AccessVisitor {
    /// Record a string field.
    fn field_string(&mut self, name: &str, value: &str);
    /// Record an unsigned integer field.
    fn field_u64(&mut self, name: &str, value: u64);
    /// Record a floating-point field.
    fn field_f64(&mut self, name: &str, value: f64);
    /// Record a boolean field.
    fn field_bool(&mut self, name: &str, value: bool);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn header_field_names_are_lowercase_with_underscores() {
        assert_eq!(request_header_field("User-Agent"), "header_user_agent");
        assert_eq!(request_header_field("referer"), "header_referer");
        assert_eq!(
            response_header_field("X-Request-ID"),
            "res_header_x_request_id"
        );
    }
}
