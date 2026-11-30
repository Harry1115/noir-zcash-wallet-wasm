pub(crate) mod config;
pub mod constants;
pub(crate) mod network;
pub(crate) mod persistence;
#[cfg(any(target_arch = "wasm32", feature = "native-sdk"))]
mod pir_transport;
#[cfg(any(feature = "wasm-parallel", feature = "native-sdk"))]
pub(crate) mod proof_executor;
pub(crate) mod session;
mod timer;
#[cfg(target_arch = "wasm32")]
pub mod transport;
#[cfg(any(target_arch = "wasm32", feature = "native-sdk"))]
mod tree_transport;
pub(crate) mod types;
pub(crate) mod wallet_adapter;

#[cfg(all(feature = "native-sdk", not(target_arch = "wasm32")))]
use crate::native_http::NativeHttp as PlatformTransport;
#[cfg(target_arch = "wasm32")]
use transport::BrowserFetchTransport as PlatformTransport;
