//! The response a static stage stores, with the metric and the span
//! attribute that record it.

use std::io;

use bytes::Bytes;
use ferron_http::span::HttpContextSpanExt;
use ferron_http::trace_context::current_event_trace_context;
use ferron_http::{HttpFileContext, HttpRequest, HttpResponse};
use ferron_observability::{
    Event, MetricAttributeValue, MetricEvent, MetricType, MetricValue, TraceAttributeValue,
};
use http::header::{self, HeaderValue};
use http::response::Builder;
use http::{HeaderMap, Method, Response, StatusCode};
use http_body_util::combinators::UnsyncBoxBody;
use http_body_util::{BodyExt, Empty};

pub(super) type ResponseBody = UnsyncBoxBody<Bytes, io::Error>;

/// The methods a static file or a directory listing answers.
const ALLOWED_METHODS: &str = "GET, HEAD, POST, OPTIONS";

/// A finished response, with the status and outcome that the metric and
/// the span record. The status is taken from the response itself.
pub(super) struct Reply {
    response: HttpResponse,
    status: u16,
    outcome: &'static str,
}

impl Reply {
    /// A built-in error page with optional extra headers.
    pub(super) const fn builtin(
        status: u16,
        headers: Option<HeaderMap>,
        outcome: &'static str,
    ) -> Self {
        Self {
            response: HttpResponse::BuiltinError(status, headers),
            status,
            outcome,
        }
    }

    /// The answer for a response whose builder rejected a header.
    pub(super) const fn build_failure() -> Self {
        Self::builtin(500, None, "internal_error")
    }

    /// Builds a custom response, or the 500 reply if a header is invalid.
    pub(super) fn custom(builder: Builder, body: ResponseBody, outcome: &'static str) -> Self {
        builder.body(body).map_or_else(
            |_| Self::build_failure(),
            |response| Self::from_response(response, outcome),
        )
    }

    pub(super) fn from_response(response: Response<ResponseBody>, outcome: &'static str) -> Self {
        Self {
            status: response.status().as_u16(),
            response: HttpResponse::Custom(response),
            outcome,
        }
    }
}

/// The reply to a method other than GET, HEAD and POST: 204 with `Allow`
/// for OPTIONS, 405 for the rest. `None` for GET, HEAD and POST.
pub(super) fn method_reply(method: &Method) -> Option<Reply> {
    if method == Method::OPTIONS {
        let builder = Response::builder()
            .status(StatusCode::NO_CONTENT)
            .header(header::ALLOW, ALLOWED_METHODS);
        return Some(Reply::custom(builder, empty_body(), "options"));
    }

    if method != Method::GET && method != Method::HEAD && method != Method::POST {
        let mut allow_headers = HeaderMap::new();
        allow_headers.insert(header::ALLOW, HeaderValue::from_static(ALLOWED_METHODS));
        return Some(Reply::builtin(
            405,
            Some(allow_headers),
            "method_not_allowed",
        ));
    }

    None
}

/// Stores the reply and the request in the context, emits the metric, and
/// sets the status span attribute.
#[inline]
pub(super) fn respond(ctx: &mut HttpFileContext, request: HttpRequest, reply: Reply) {
    ctx.http.req = Some(request);
    ctx.http.res = Some(reply.response);
    emit_static_response_metric(ctx, reply.status, reply.outcome);
    ctx.get_span_attributes().insert(
        "http.response.status_code",
        TraceAttributeValue::I64(i64::from(reply.status)),
    );
}

pub(super) fn empty_body() -> ResponseBody {
    Empty::new().map_err(|never| match never {}).boxed_unsync()
}

fn emit_static_response_metric(ctx: &HttpFileContext, status_code: u16, outcome: &'static str) {
    ctx.http.events.emit(Event::Metric(MetricEvent {
        name: "ferron.static.responses",
        attributes: vec![
            (
                "http.response.status_code",
                MetricAttributeValue::I64(i64::from(status_code)),
            ),
            (
                "ferron.static.outcome",
                MetricAttributeValue::StaticStr(outcome),
            ),
        ],
        ty: MetricType::Counter,
        value: MetricValue::U64(1),
        unit: Some("{response}"),
        description: Some("Number of static file responses by outcome."),
        trace_context: current_event_trace_context(&ctx.http),
    }));
}

#[cfg(test)]
mod tests {
    use super::{Reply, empty_body, method_reply};
    use ferron_http::HttpResponse;
    use http::{Method, Response, StatusCode, header};

    /// The status the stored response sends, and whether it is the
    /// built-in error page.
    fn sent_status(reply: &Reply) -> Option<(u16, bool)> {
        match &reply.response {
            HttpResponse::Custom(response) => Some((response.status().as_u16(), false)),
            HttpResponse::BuiltinError(status, _) => Some((*status, true)),
            HttpResponse::Abort => None,
        }
    }

    fn allow_header(reply: &Reply) -> Option<&str> {
        let headers = match &reply.response {
            HttpResponse::Custom(response) => Some(response.headers()),
            HttpResponse::BuiltinError(_, headers) => headers.as_ref(),
            HttpResponse::Abort => None,
        };
        headers?.get(header::ALLOW)?.to_str().ok()
    }

    // Requirement: OPTIONS gets 204 and any method other than GET, HEAD,
    // POST and OPTIONS gets 405, both with `Allow: GET, HEAD, POST,
    // OPTIONS`; GET, HEAD and POST go on to be served.
    #[test]
    fn methods_other_than_get_head_post_are_answered() {
        let allow = Some("GET, HEAD, POST, OPTIONS");

        let options = method_reply(&Method::OPTIONS).unwrap();
        assert_eq!((options.status, options.outcome), (204, "options"));
        assert_eq!(sent_status(&options), Some((204, false)));
        assert_eq!(allow_header(&options), allow);

        for method in [Method::PUT, Method::DELETE, Method::PATCH] {
            let reply = method_reply(&method).unwrap();
            assert_eq!((reply.status, reply.outcome), (405, "method_not_allowed"));
            assert_eq!(sent_status(&reply), Some((405, true)), "{method}");
            assert_eq!(allow_header(&reply), allow, "{method}");
        }

        for method in [Method::GET, Method::HEAD, Method::POST] {
            assert!(method_reply(&method).is_none(), "{method}");
        }
    }

    // Requirement: the recorded status is the one the response carries.
    #[test]
    fn custom_reply_records_the_built_status() {
        let builder = Response::builder().status(StatusCode::PARTIAL_CONTENT);
        let reply = Reply::custom(builder, empty_body(), "partial_content");
        assert_eq!(reply.status, 206);
        assert_eq!(sent_status(&reply), Some((206, false)));

        let invalid = Response::builder()
            .status(StatusCode::OK)
            .header(header::CONTENT_TYPE, "bad\nvalue");
        let reply = Reply::custom(invalid, empty_body(), "full");
        assert_eq!((reply.status, reply.outcome), (500, "internal_error"));
        assert_eq!(sent_status(&reply), Some((500, true)));
    }
}
