//! Associates a wallet attempt with the Lightwalletd RPC dispatched by the transport.

use std::{borrow::Cow, cell::Cell, future::Future, sync::Arc};

tokio::task_local! {
    static LAST_RPC: Cell<Option<LightwalletdRpc>>;
}

/// The endpoint and method of the most recent RPC in a wallet attempt.
#[derive(Clone)]
pub struct LightwalletdRpc {
    url: Arc<str>,
    method: String,
}

impl LightwalletdRpc {
    /// Tracks the RPC dispatched by this future independently of concurrent attempts.
    pub async fn track<T>(attempt: impl Future<Output = T>) -> (T, Option<Self>) {
        // A nested attempt owns its own failure. The enclosing attempt must not reuse the
        // method of an earlier successful RPC if the nested attempt returns an error.
        let _ = LAST_RPC.try_with(|rpc| rpc.set(None));
        LAST_RPC
            .scope(Cell::new(None), async {
                let result = attempt.await;
                (result, LAST_RPC.with(Cell::take))
            })
            .await
    }

    pub(crate) fn record(url: &Arc<str>, method: &str) {
        let _ = LAST_RPC.try_with(|rpc| {
            rpc.set(Some(Self {
                url: url.clone(),
                method: method.to_owned(),
            }));
        });
    }

    /// Associates a saved RPC with the attempt consuming a resumed download.
    pub fn restore(self) {
        let _ = LAST_RPC.try_with(|rpc| rpc.set(Some(self)));
    }

    /// Logs a rejection returned in the response to the current RPC.
    pub fn log_current_failure(status: &tonic::Status) {
        let _ = LAST_RPC.try_with(|rpc| {
            let context = rpc.take();
            if let Some(context) = &context {
                context.log_failure(status);
            }
            rpc.set(context);
        });
    }

    /// Logs the failed attempt to the wallet's tracing subscriber.
    pub fn log_failure(&self, status: &tonic::Status) {
        let url = log_url(&self.url);
        let error = if url != self.url.as_ref() {
            Cow::Owned(status.message().replace(self.url.as_ref(), &url))
        } else {
            Cow::Borrowed(status.message())
        };
        tracing::error!(url = %url, rpc = %self.method, code = ?status.code(), error = %error, "Lightwalletd RPC failed");
    }
}

fn log_url(url: &str) -> Cow<'_, str> {
    let url = url.split(['?', '#']).next().unwrap_or_default();
    // Preserve the path so deployments with several endpoints on one host remain distinguishable.
    let authority_start = url.find("://").map(|index| index + 3).or_else(|| url.starts_with("//").then_some(2));
    if let Some(start) = authority_start {
        let authority = url[start..].split('/').next().unwrap_or_default();
        if let Some(userinfo_end) = authority.rfind('@') {
            return Cow::Owned(format!("{}{}", &url[..start], &url[start + userinfo_end + 1..]));
        }
    }
    Cow::Borrowed(url)
}
