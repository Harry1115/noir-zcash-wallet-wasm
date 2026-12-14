//! Associates a wallet attempt with the Lightwalletd RPC dispatched by the transport.

use std::{
    borrow::Cow,
    cell::Cell,
    future::Future,
    sync::{
        Arc,
        atomic::{AtomicU32, Ordering},
    },
};
use web_time::{Instant, SystemTime, UNIX_EPOCH};

tokio::task_local! {
    static LAST_RPC: Cell<Option<LightwalletdRpc>>;
}

/// The endpoint and method of the most recent RPC in a wallet attempt.
#[derive(Clone)]
pub struct LightwalletdRpc {
    url: Arc<str>,
    method: Arc<str>,
    started: Instant,
    id: u32,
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

    pub(crate) fn record(url: &Arc<str>, method: &str) -> Self {
        static NEXT_ID: AtomicU32 = AtomicU32::new(1);
        let rpc = Self {
            url: url.clone(),
            method: method.into(),
            started: Instant::now(),
            id: NEXT_ID.fetch_add(1, Ordering::Relaxed),
        };
        let _ = LAST_RPC.try_with(|last| last.set(Some(rpc.clone())));
        rpc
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
        tracing::error!(
            url = %url,
            rpc = %self.method,
            code = ?status.code(),
            error = %error,
            request_id = self.id,
            elapsed_ms = self.started.elapsed().as_millis() as u64,
            "Lightwalletd RPC failed"
        );
    }
}

/// Logs a single outcome for the transport attempt, including a dropped future or response body.
#[derive(Default)]
pub(crate) struct SyncRpcTiming(Option<LightwalletdRpc>);

impl SyncRpcTiming {
    pub(crate) fn new(rpc: Option<LightwalletdRpc>) -> Self {
        Self(rpc.filter(|rpc| {
            matches!(
                rpc.method.as_ref(),
                "GetLatestBlock"
                    | "GetLightdInfo"
                    | "GetBlock"
                    | "GetTreeState"
                    | "GetBlockRange"
                    | "GetBlockRangeNullifiers"
                    | "GetSubtreeRoots"
                    | "GetAddressUtxosStream"
                    | "GetTaddressTxids"
                    | "GetTaddressTransactions"
                    | "GetTransaction"
            )
        }))
    }

    pub(crate) fn finish(&mut self, code: tonic::Code) {
        let outcome = match code {
            tonic::Code::Ok => "success",
            tonic::Code::DeadlineExceeded => "timeout",
            tonic::Code::Cancelled => "cancelled",
            _ => "error",
        };
        self.log(outcome, Some(code));
    }

    pub(crate) fn fail(&mut self, error: &crate::Error) {
        let code = match error {
            crate::Error::TonicStatusError(status) => status.code(),
            _ => tonic::Code::Unknown,
        };
        self.finish(code);
    }

    pub(crate) fn complete_body(&mut self) {
        // The upstream body consumes gRPC-Web trailers internally. EOF records that the
        // transport finished reading; the wallet stage records the decoded RPC result.
        self.log("body_complete", None);
    }

    fn log(&mut self, outcome: &str, code: Option<tonic::Code>) {
        if let Some(rpc) = self.0.take() {
            tracing::info!(
                target: "zcash_sync_timing",
                request_id = rpc.id,
                url = %log_url(&rpc.url),
                rpc = %rpc.method,
                outcome,
                code = ?code,
                elapsed_ms = rpc.started.elapsed().as_millis() as u64,
                end_unix_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
                "[SYNC RPC TIMING]"
            );
        }
    }
}

impl Drop for SyncRpcTiming {
    fn drop(&mut self) {
        // The caller may have cancelled the request or enforced its own deadline.
        self.log("dropped", None);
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
