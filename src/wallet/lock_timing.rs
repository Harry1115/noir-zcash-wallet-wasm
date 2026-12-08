use std::ops::{Deref, DerefMut};
use std::time::Duration;

use web_time::{Instant, SystemTime, UNIX_EPOCH};

pub(super) struct SyncLockWait {
    lock: &'static str,
    mode: &'static str,
    operation: &'static str,
    started: Option<Instant>,
}

impl SyncLockWait {
    pub(super) fn new(lock: &'static str, mode: &'static str, operation: &'static str) -> Self {
        Self {
            lock,
            mode,
            operation,
            started: tracing::enabled!(target: "zcash_sync_timing", tracing::Level::INFO).then(Instant::now),
        }
    }

    pub(super) fn acquired<G>(mut self, guard: G) -> SyncLockGuard<G> {
        let timing = self.started.take().map(|started| {
            let acquired = Instant::now();
            (self, acquired - started, acquired)
        });
        SyncLockGuard { guard: Some(guard), timing }
    }

    fn log(&self, outcome: &str, wait: Duration, hold: Duration) {
        tracing::info!(
            target: "zcash_sync_timing",
            lock = self.lock,
            mode = self.mode,
            operation = self.operation,
            outcome,
            wait_us = wait.as_micros() as u64,
            hold_us = hold.as_micros() as u64,
            end_unix_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
            "[SYNC LOCK TIMING]"
        );
    }
}

impl Drop for SyncLockWait {
    fn drop(&mut self) {
        if let Some(started) = self.started {
            self.log("cancelled", started.elapsed(), Duration::ZERO);
        }
    }
}

pub(crate) struct SyncLockGuard<G> {
    guard: Option<G>,
    timing: Option<(SyncLockWait, Duration, Instant)>,
}

impl<G: Deref> Deref for SyncLockGuard<G> {
    type Target = G::Target;

    fn deref(&self) -> &Self::Target {
        self.guard.as_deref().unwrap()
    }
}

impl<G: DerefMut> DerefMut for SyncLockGuard<G> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        self.guard.as_deref_mut().unwrap()
    }
}

impl<G> Drop for SyncLockGuard<G> {
    fn drop(&mut self) {
        if let Some((timing, wait, acquired)) = self.timing.take() {
            let hold = acquired.elapsed();
            // Release the lock before the event is written to the console.
            drop(self.guard.take());
            timing.log("released", wait, hold);
        }
    }
}
