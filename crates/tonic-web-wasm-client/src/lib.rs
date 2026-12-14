//! Compatibility wrapper for browser gRPC-Web responses.

use std::{
    future::{Future, poll_fn},
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use http_body::{Body as HttpBody, Frame, SizeHint};
use tonic::{
    body::Body,
    codegen::{Bytes, Service, http},
};
use tonic_web_wasm_client_upstream as upstream;

mod lightwalletd_rpc;

pub use lightwalletd_rpc::LightwalletdRpc;
use lightwalletd_rpc::SyncRpcTiming;
pub use upstream::{Error, options};

/// A browser gRPC-Web client that accepts successful, explicitly empty responses.
#[derive(Debug, Clone)]
pub struct Client {
    inner: upstream::Client,
    base_url: Arc<str>,
    fetch_options: options::FetchOptions,
    stream_timeouts: Option<StreamTimeouts>,
}

#[derive(Debug, Clone, Copy)]
struct StreamTimeouts {
    first_message: Duration,
    total: Duration,
}

impl Client {
    /// Creates a new client.
    pub fn new(base_url: String) -> Self {
        Self::new_with_options(base_url, options::FetchOptions::default())
    }

    /// Creates a new client with fetch options.
    pub fn new_with_options(base_url: String, options: options::FetchOptions) -> Self {
        Self {
            inner: upstream::Client::new_with_options(base_url.clone(), options.clone()),
            base_url: base_url.into(),
            fetch_options: options,
            stream_timeouts: None,
        }
    }

    /// Sets the options for the underlying fetch call.
    pub fn with_options(&mut self, options: options::FetchOptions) -> &mut Self {
        self.inner.with_options(options.clone());
        self.fetch_options = options;
        self
    }

    /// Applies separate first-message and total timeouts to Lightwalletd server streams.
    pub fn with_lightwalletd_stream_timeouts(mut self, first_message: Duration, total: Duration) -> Self {
        self.stream_timeouts = Some(StreamTimeouts { first_message, total });
        self
    }
}

impl Service<http::Request<Body>> for Client {
    type Response = http::Response<ResponseBody>;
    type Error = Error;
    type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>>>>;

    fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        self.inner.poll_ready(cx)
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        let rpc_path = request.uri().path();
        let mut timing = SyncRpcTiming::new(
            self.stream_timeouts
                .and_then(|_| rpc_path.strip_prefix(LIGHTWALLETD_SERVICE_PATH))
                .map(|rpc| LightwalletdRpc::record(&self.base_url, rpc)),
        );
        let stream = self.stream_timeouts.filter(|_| is_lightwalletd_server_stream(rpc_path));
        let response = match stream {
            Some(timeouts) => self
                .inner
                .clone()
                .with_options(self.fetch_options.clone().timeout(timeouts.total))
                .call(request),
            None => self.inner.call(request),
        };

        let read_response = async move {
            let response = response.await?;
            let allow_empty_response = is_explicit_successful_empty_response(&response);
            let grpc_code = tonic::Status::from_header_map(response.headers()).map(|status| status.code());
            let has_error_status = grpc_code.is_some_and(|code| code != tonic::Code::Ok);
            let read_first_message = stream.is_some() && response.status().is_success() && !has_error_status && !allow_empty_response;
            let mut response = response.map(|body| ResponseBody {
                inner: Box::pin(body),
                buffered: None,
                allow_empty_response,
                emitted_frame: false,
                completed: false,
                timing: SyncRpcTiming::default(),
            });

            // Include the time before response headers in the first-message budget. Buffer the
            // first parsed frame so tonic still consumes exactly the original response.
            if read_first_message {
                let body = response.body_mut();
                match poll_fn(|cx| Pin::new(&mut *body).poll_frame(cx)).await {
                    Some(Ok(frame)) => body.buffered = Some(frame),
                    Some(Err(error)) => return Err(error),
                    None => body.completed = true,
                }
            }
            Ok((response, grpc_code))
        };
        Box::pin(async move {
            let result = match stream {
                Some(timeouts) => tokio_with_wasm::alias::time::timeout(timeouts.first_message, read_response)
                    .await
                    .unwrap_or_else(|_| Err(tonic::Status::deadline_exceeded("Lightwalletd stream did not return its first message").into())),
                None => read_response.await,
            };
            match result {
                Ok((mut response, grpc_code)) => {
                    if let Some(code) = grpc_code.filter(|&code| code != tonic::Code::Ok) {
                        timing.finish(code);
                    } else if !response.status().is_success() {
                        timing.finish(tonic::Code::Unknown);
                    } else if response.body().allow_empty_response {
                        timing.finish(tonic::Code::Ok);
                    } else if response.body().completed {
                        timing.complete_body();
                    }
                    response.body_mut().timing = timing;
                    Ok(response)
                }
                Err(error) => {
                    timing.fail(&error);
                    Err(error)
                }
            }
        })
    }
}

const LIGHTWALLETD_SERVICE_PATH: &str = "/cash.z.wallet.sdk.rpc.CompactTxStreamer/";

fn is_lightwalletd_server_stream(path: &str) -> bool {
    let Some(method) = path.strip_prefix(LIGHTWALLETD_SERVICE_PATH) else {
        return false;
    };
    matches!(
        method,
        "GetBlockRange"
            | "GetBlockRangeNullifiers"
            | "GetTaddressTxids"
            | "GetTaddressTransactions"
            | "GetMempoolTx"
            | "GetMempoolStream"
            | "GetSubtreeRoots"
            | "GetAddressUtxosStream"
    )
}

fn is_explicit_successful_empty_response<B>(response: &http::Response<B>) -> bool {
    // Some gRPC-Web servers send trailers-only status as response headers. Requiring an
    // explicit zero content length keeps truncated or partially framed streams fail-closed.
    response.status() == http::StatusCode::OK
        && response
            .headers()
            .get(http::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(is_grpc_web_content_type)
        && response.headers().get("grpc-status").is_some_and(|value| value.as_bytes() == b"0")
        && response
            .headers()
            .get(http::header::CONTENT_LENGTH)
            .is_some_and(|value| value.as_bytes() == b"0")
}

fn is_grpc_web_content_type(value: &str) -> bool {
    value.split(';').map(str::trim).any(|media_type| {
        matches!(
            media_type,
            "application/grpc-web" | "application/grpc-web+proto" | "application/grpc-web-text" | "application/grpc-web-text+proto"
        )
    })
}

/// Response body returned by [`Client`].
pub struct ResponseBody {
    inner: Pin<Box<upstream::ResponseBody>>,
    buffered: Option<Frame<Bytes>>,
    allow_empty_response: bool,
    emitted_frame: bool,
    completed: bool,
    timing: SyncRpcTiming,
}

impl HttpBody for ResponseBody {
    type Data = Bytes;
    type Error = Error;

    fn poll_frame(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<Result<Frame<Self::Data>, Self::Error>>> {
        let this = self.get_mut();

        if let Some(frame) = this.buffered.take() {
            return Poll::Ready(Some(Ok(frame)));
        }
        if this.completed {
            return Poll::Ready(None);
        }

        match this.inner.as_mut().poll_frame(cx) {
            Poll::Ready(Some(Ok(frame))) => {
                this.emitted_frame = true;
                Poll::Ready(Some(Ok(frame)))
            }
            Poll::Ready(Some(Err(error))) if should_complete_empty_response(this.allow_empty_response, this.emitted_frame, &error) => {
                this.completed = true;
                this.timing.finish(tonic::Code::Ok);
                Poll::Ready(None)
            }
            Poll::Ready(Some(Err(error))) => {
                this.timing.fail(&error);
                Poll::Ready(Some(Err(error)))
            }
            Poll::Ready(None) => {
                this.timing.complete_body();
                Poll::Ready(None)
            }
            Poll::Pending => Poll::Pending,
        }
    }

    fn is_end_stream(&self) -> bool {
        self.buffered.is_none() && (self.completed || self.inner.is_end_stream())
    }

    fn size_hint(&self) -> SizeHint {
        if self.buffered.is_some() {
            SizeHint::default()
        } else if self.completed {
            SizeHint::with_exact(0)
        } else {
            self.inner.size_hint()
        }
    }
}

fn should_complete_empty_response(allow_empty_response: bool, emitted_frame: bool, error: &Error) -> bool {
    allow_empty_response && !emitted_frame && matches!(error, Error::MalformedResponse)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(status: http::StatusCode, content_type: Option<&str>, grpc_status: Option<&str>, content_length: Option<&str>) -> http::Response<()> {
        let mut response = http::Response::builder().status(status);

        if let Some(content_type) = content_type {
            response = response.header(http::header::CONTENT_TYPE, content_type);
        }
        if let Some(grpc_status) = grpc_status {
            response = response.header("grpc-status", grpc_status);
        }
        if let Some(content_length) = content_length {
            response = response.header(http::header::CONTENT_LENGTH, content_length);
        }

        response.body(()).unwrap()
    }

    #[test]
    fn accepts_zjs_successful_empty_response() {
        let response = response(http::StatusCode::OK, Some("application/grpc-web+proto"), Some("0"), Some("0"));

        assert!(is_explicit_successful_empty_response(&response));
    }

    #[test]
    fn rejects_responses_without_every_empty_success_signal() {
        let cases = [
            response(http::StatusCode::BAD_GATEWAY, Some("application/grpc-web+proto"), Some("0"), Some("0")),
            response(http::StatusCode::OK, Some("application/octet-stream"), Some("0"), Some("0")),
            response(http::StatusCode::OK, Some("application/grpc-web-invalid"), Some("0"), Some("0")),
            response(http::StatusCode::OK, Some("application/grpc-web+proto"), None, Some("0")),
            response(http::StatusCode::OK, Some("application/grpc-web+proto"), Some("13"), Some("0")),
            response(http::StatusCode::OK, Some("application/grpc-web+proto"), Some("0"), None),
            response(http::StatusCode::OK, Some("application/grpc-web+proto"), Some("0"), Some("1")),
        ];

        for response in cases {
            assert!(!is_explicit_successful_empty_response(&response));
        }
    }

    #[test]
    fn only_suppresses_the_empty_body_parse_error_before_any_frame() {
        assert!(should_complete_empty_response(true, false, &Error::MalformedResponse,));
        assert!(!should_complete_empty_response(false, false, &Error::MalformedResponse,));
        assert!(!should_complete_empty_response(true, true, &Error::MalformedResponse,));
        assert!(!should_complete_empty_response(true, false, &Error::HeaderParsingError,));
    }
}
