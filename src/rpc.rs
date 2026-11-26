#[cfg(not(all(feature = "native-sdk", not(target_arch = "wasm32"))))]
pub(crate) use tonic_web_wasm_client::Client;

#[cfg(not(all(feature = "native-sdk", not(target_arch = "wasm32"))))]
pub(crate) fn connect(url: String) -> Result<Client, crate::Error> {
    Ok(Client::new(url))
}

#[cfg(all(feature = "native-sdk", not(target_arch = "wasm32")))]
pub(crate) use native::{Client, connect};

#[cfg(all(feature = "native-sdk", not(target_arch = "wasm32")))]
mod native {
    use crate::Error;
    use std::{
        future::Future,
        pin::Pin,
        task::{Context, Poll},
    };
    use tonic::{
        body::Body,
        codegen::{
            Service, StdError,
            http::{Request, Response},
        },
        transport::{Channel, ClientTlsConfig, Endpoint},
    };
    use tonic_web::{GrpcWebCall, GrpcWebClientService};

    type WebClient = GrpcWebClientService<crate::native_http::HttpsClient<GrpcWebCall<Body>>>;

    #[derive(Clone)]
    pub(crate) enum Client {
        Grpc(Channel),
        Web { base_url: String, inner: WebClient },
    }

    pub(crate) fn connect(url: String) -> Result<Client, Error> {
        let (url, web) = match url.strip_prefix("grpc-web+") {
            Some(url) => (url.to_owned(), true),
            None => (url, false),
        };
        let endpoint = Endpoint::from_shared(url.clone()).map_err(|err| Error::Generic(err.to_string()))?;
        if endpoint.uri().host().is_none() || endpoint.uri().authority().is_some_and(|auth| auth.as_str().contains('@')) {
            return Err(Error::Generic("Invalid RPC endpoint".into()));
        }
        let endpoint = match endpoint.uri().scheme_str() {
            Some("https") => endpoint
                .tls_config(ClientTlsConfig::new().with_webpki_roots())
                .map_err(|err| Error::Generic(err.to_string()))?,
            Some("http") => endpoint,
            _ => return Err(Error::Generic("Expected an HTTP or HTTPS endpoint".into())),
        };
        if web {
            if endpoint.uri().query().is_some() {
                return Err(Error::Generic("The gRPC-Web endpoint must not contain a query".into()));
            }
            return Ok(Client::Web {
                base_url: url.trim_end_matches('/').to_owned(),
                inner: GrpcWebClientService::new(crate::native_http::https_client()),
            });
        }
        Ok(Client::Grpc(endpoint.connect_lazy()))
    }

    impl Service<Request<Body>> for Client {
        type Response = Response<Body>;
        type Error = StdError;
        type Future = Pin<Box<dyn Future<Output = Result<Self::Response, Self::Error>> + Send>>;

        fn poll_ready(&mut self, cx: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
            match self {
                Self::Grpc(channel) => channel.poll_ready(cx).map_err(Into::into),
                Self::Web { inner, .. } => inner.poll_ready(cx).map_err(Into::into),
            }
        }

        fn call(&mut self, mut request: Request<Body>) -> Self::Future {
            match self {
                Self::Grpc(channel) => {
                    let response = channel.call(request);
                    Box::pin(async move { Ok(response.await?) })
                }
                Self::Web { base_url, inner } => {
                    let uri = format!("{base_url}{}", request.uri().path());
                    match uri.parse() {
                        Ok(uri) => *request.uri_mut() = uri,
                        Err(error) => return Box::pin(async move { Err(error.into()) }),
                    }
                    let response = inner.call(request);
                    Box::pin(async move { Ok(response.await?.map(Body::new)) })
                }
            }
        }
    }
}
