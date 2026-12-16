use std::future::Future;

use prost::Message;
use tonic::codec::CompressionEncoding;
use tonic::codegen::InterceptedService;
use tonic::transport::Channel;

use super::client::{ExportResponse, MAX_REQUEST_SIZE, MAX_RESPONSE_SIZE, RequestCompression};
use super::grpc::AuthInterceptor;
use crate::proto::opentelemetry::proto::collector::{
    logs::v1::{
        ExportLogsServiceRequest, ExportLogsServiceResponse, logs_service_client::LogsServiceClient,
    },
    metrics::v1::{
        ExportMetricsServiceRequest, ExportMetricsServiceResponse,
        metrics_service_client::MetricsServiceClient,
    },
    trace::v1::{
        ExportTraceServiceRequest, ExportTraceServiceResponse,
        trace_service_client::TraceServiceClient,
    },
};

/// The channel every generated gRPC client is built over.
pub(super) type GrpcService = InterceptedService<Channel, AuthInterceptor>;

/// An OTLP signal: its export request and response types and its generated
/// gRPC service client. A transport generic over the signal can only export
/// that signal's request.
pub(super) trait Signal {
    /// Signal name used in messages (`logs`, `metrics`, `traces`).
    const NAME: &'static str;
    type Request: Message + Default + Clone + serde::Serialize + Send + Sync + 'static;
    type Response: Message + Default + serde::de::DeserializeOwned + ExportResponse + Send;
    type GrpcClient: Clone + Send + Sync;

    /// The generated client with the OTLP message size caps and the given
    /// request compression.
    fn grpc_client(
        channel: Channel,
        interceptor: AuthInterceptor,
        compression: RequestCompression,
    ) -> Self::GrpcClient;

    fn grpc_export(
        client: Self::GrpcClient,
        request: Self::Request,
    ) -> impl Future<Output = Result<tonic::Response<Self::Response>, tonic::Status>> + Send;
}

pub(super) struct LogsSignal(!);
pub(super) struct MetricsSignal(!);
pub(super) struct TracesSignal(!);

macro_rules! impl_signal {
    ($signal:ty, $name:literal, $request:ty, $response:ty, $client:ident) => {
        impl Signal for $signal {
            const NAME: &'static str = $name;
            type Request = $request;
            type Response = $response;
            type GrpcClient = $client<GrpcService>;

            #[inline]
            fn grpc_client(
                channel: Channel,
                interceptor: AuthInterceptor,
                compression: RequestCompression,
            ) -> Self::GrpcClient {
                let client = $client::with_interceptor(channel, interceptor)
                    .max_decoding_message_size(MAX_RESPONSE_SIZE)
                    .max_encoding_message_size(MAX_REQUEST_SIZE);
                match compression {
                    RequestCompression::Identity => client,
                    RequestCompression::Gzip => client.send_compressed(CompressionEncoding::Gzip),
                }
            }

            #[inline]
            fn grpc_export(
                mut client: Self::GrpcClient,
                request: Self::Request,
            ) -> impl Future<Output = Result<tonic::Response<Self::Response>, tonic::Status>> + Send
            {
                async move { client.export(request).await }
            }
        }
    };
}

impl_signal!(
    LogsSignal,
    "logs",
    ExportLogsServiceRequest,
    ExportLogsServiceResponse,
    LogsServiceClient
);
impl_signal!(
    MetricsSignal,
    "metrics",
    ExportMetricsServiceRequest,
    ExportMetricsServiceResponse,
    MetricsServiceClient
);
impl_signal!(
    TracesSignal,
    "traces",
    ExportTraceServiceRequest,
    ExportTraceServiceResponse,
    TraceServiceClient
);
