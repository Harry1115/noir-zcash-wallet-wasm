use std::future::Future;

#[derive(Default)]
pub(crate) struct SubmissionProgress {
    #[cfg(target_arch = "wasm32")]
    listener: std::cell::RefCell<Option<js_sys::Function>>,
}

impl SubmissionProgress {
    #[cfg(target_arch = "wasm32")]
    pub(crate) fn set_listener(&self, listener: Option<js_sys::Function>) {
        self.listener.replace(listener);
    }

    fn emit(&self, stage: &str, elapsed_ms: f64, completed: u32, total: u32) {
        #[cfg(target_arch = "wasm32")]
        if let Some(listener) = self.listener.borrow().clone() {
            use wasm_bindgen::JsValue;
            let _ = listener.call4(&JsValue::UNDEFINED, &stage.into(), &elapsed_ms.into(), &completed.into(), &total.into());
        }
        #[cfg(not(target_arch = "wasm32"))]
        let _ = (stage, elapsed_ms, completed, total);
    }

    pub(crate) async fn measure<T>(&self, stage: &str, work: impl Future<Output = T>) -> T {
        #[cfg(target_arch = "wasm32")]
        if self.listener.borrow().is_none() {
            return work.await;
        }
        let started = web_time::Instant::now();
        self.emit(stage, -1.0, 0, 0);
        let result = work.await;
        self.emit(stage, started.elapsed().as_secs_f64() * 1000.0, 0, 0);
        result
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) async fn prove_votes<T, R, E>(
        &self,
        executor: &E,
        job: T,
        total: u32,
        prove: impl FnOnce(T, &dyn zcash_voting::VoteCommitStageReporter) -> Result<R, zcash_voting::VotingError> + Send + 'static,
    ) -> Result<R, zcash_voting::VotingError>
    where
        T: Send + 'static,
        R: Send + 'static,
        E: zcash_voting::proof_executor::ProofExecutor,
    {
        use futures_util::StreamExt;
        use zcash_voting::{VoteCommitStageBridge, vote::VoteCommitStage};

        if self.listener.borrow().is_none() {
            return executor.prove(job, |job| prove(job, &zcash_voting::types::NoopProgressReporter)).await;
        }
        let (sender, mut receiver) = futures_channel::mpsc::unbounded();
        let task = executor.prove(job, move |job| {
            let stages = VoteCommitStageBridge::new(move |stage| {
                if matches!(stage, VoteCommitStage::ProofStarting { .. }) {
                    let _ = sender.unbounded_send(());
                }
            });
            prove(job, &stages)
        });
        let report = async {
            let mut current = 0;
            while receiver.next().await.is_some() {
                current += 1;
                self.emit("vote-proof", -1.0, current, total);
            }
        };
        self.measure("vote-proof", async {
            let (result, ()) = futures_util::future::join(task, report).await;
            result
        })
        .await
    }
}
