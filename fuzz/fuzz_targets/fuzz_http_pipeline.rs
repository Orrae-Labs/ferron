#![no_main]

use std::net::SocketAddr;
use std::sync::Arc;

use ferron_core::pipeline::Pipeline;
use ferron_http::{HttpContext, HttpErrorContext, HttpFileContext};
use ferron_http_server::fuzz::{
    ClientIpFromHeaderStage, HttpsRedirectStage, ThreeStageResolver, request_handler,
};
use ferron_observability::CompositeEventSink;
use libfuzzer_sys::fuzz_target;

#[path = "common/http_request.rs"]
mod http_request;

use http_request::parse_http_request;

fuzz_target!(|input: &[u8]| {
    let Some(request) = parse_http_request(input) else {
        return;
    };

    let pipeline: Pipeline<HttpContext> = Pipeline::new()
        .add_stage(Arc::new(ClientIpFromHeaderStage))
        .add_stage(Arc::new(HttpsRedirectStage));
    let file_pipeline: Pipeline<HttpFileContext> = Pipeline::new();
    let error_pipeline: Pipeline<HttpErrorContext> = Pipeline::new();
    let resolver: ThreeStageResolver = ThreeStageResolver::new();
    let events = CompositeEventSink::new(vec![]);

    let local_address: SocketAddr = "127.0.0.1:80".parse().expect("hardcoded local address");
    let remote_address: SocketAddr = "127.0.0.1:12345".parse().expect("hardcoded remote address");

    // Use a tokio runtime to execute the async handler
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("tokio runtime should build");

    rt.block_on(async {
        let _result = request_handler(
            request,
            &pipeline,
            &file_pipeline,
            &error_pipeline,
            &resolver,
            Some(local_address),
            Some(remote_address),
            None,
            Some("localhost".to_string()),
            false, // encrypted
            false, // http3_alt_svc
            None,  // https_port
            events,
            None, // timeout_duration
            None, // peer_identity
            None, // tls_params
            None, // host_control_plane_metadata
            None, // host_control_plane_span_links
            Arc::new(ferron_http_server::fuzz::HttpTraceSettings::default()),
        )
        .await;

        // The handler must not panic for any valid HTTP request.
        // Errors (400, 404, 500, etc.) are expected and returned as responses.
    });
});
