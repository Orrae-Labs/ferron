//! OTLP wire transports: encoding to OTLP JSON/Protobuf and sending via gRPC
//! (tonic) or HTTP (hyper).

#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod client;
mod grpc;
mod http;
mod http_client;
#[expect(
    clippy::redundant_pub_crate,
    reason = "`pub(crate)` is the narrowest scope that reaches its callers in other modules; `pub` would trip `unreachable_pub`"
)]
pub(crate) mod json;
mod signal;
