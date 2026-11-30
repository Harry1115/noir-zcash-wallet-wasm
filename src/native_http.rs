use http_body_util::{BodyExt, Full};
use hyper::{Request, body::Bytes};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use std::{sync::OnceLock, time::Duration};
use zcash_voting::platform::{HttpTransport, OwnedHttpRequest, OwnedHttpResponse, TransportError, TransportFuture};

#[derive(Clone, Copy, Default)]
pub(crate) struct NativeHttp;

pub(crate) type HttpsClient<B> = Client<HttpsConnector<HttpConnector>, B>;

pub(crate) fn https_client<B>() -> HttpsClient<B>
where
    B: hyper::body::Body + Send,
    B::Data: Send,
{
    let connector = HttpsConnectorBuilder::new()
        .with_webpki_roots()
        .https_or_http()
        .enable_http1()
        .enable_http2()
        .build();
    Client::builder(TokioExecutor::new()).retry_canceled_requests(false).build(connector)
}

fn client() -> &'static HttpsClient<Full<Bytes>> {
    static CLIENT: OnceLock<HttpsClient<Full<Bytes>>> = OnceLock::new();
    CLIENT.get_or_init(https_client)
}

impl HttpTransport for NativeHttp {
    fn execute(&self, mut request: OwnedHttpRequest) -> TransportFuture {
        Box::pin(async move {
            request.validate()?;
            let failure = || TransportError::after_dispatch(request.kind);
            let timeout = Duration::from_millis(u64::from(request.timeout_ms));
            let mut builder = Request::builder().method(request.method.as_str()).uri(&request.url);
            for (name, value) in &request.headers {
                builder = builder.header(name, value);
            }
            let message = builder
                .body(Full::new(std::mem::take(&mut request.body).into()))
                .map_err(|_| TransportError::Definite)?;
            tokio::time::timeout(timeout, async {
                let response = client().request(message).await.map_err(|_| failure())?;
                let status = response.status().as_u16();
                let content_type = response
                    .headers()
                    .get(hyper::header::CONTENT_TYPE)
                    .and_then(|value| value.to_str().ok())
                    .map(str::to_owned);
                request.check_content_length(response.headers().get(hyper::header::CONTENT_LENGTH).and_then(|value| value.to_str().ok()))?;
                let mut response_body = response.into_body();
                let mut body = Vec::new();
                while let Some(frame) = response_body.frame().await {
                    let frame = frame.map_err(|_| failure())?;
                    if let Some(bytes) = frame.data_ref() {
                        request.check_response_size(body.len().saturating_add(bytes.len()))?;
                        body.extend_from_slice(bytes);
                    }
                }
                Ok(OwnedHttpResponse { status, body, content_type })
            })
            .await
            .map_err(|_| failure())?
        })
    }
}
