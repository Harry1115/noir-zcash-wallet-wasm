use async_trait::async_trait;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::ops::Deref;
use wasm_sync::RwLock;
use web_time::{Instant, SystemTime, UNIX_EPOCH};
use zcash_client_backend::data_api::chain::{BlockCache, BlockSource};
use zcash_client_backend::data_api::scanning::ScanRange;
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_protocol::consensus::BlockHeight;

/// A block cache that just holds blocks in a map in memory
#[derive(Default)]
pub struct MemBlockCache(pub(crate) RwLock<BTreeMap<BlockHeight, CompactBlock>>);

fn with_cache_lock<G, R>(
    mode: &str,
    operation: &str,
    acquire: impl FnOnce() -> G,
    access: impl FnOnce(G) -> R,
) -> R
where
    G: Deref<Target = BTreeMap<BlockHeight, CompactBlock>>,
{
    if !tracing::enabled!(target: "zcash_sync_timing", tracing::Level::INFO) {
        return access(acquire());
    }
    let started = Instant::now();
    let guard = acquire();
    let acquired = Instant::now();
    let result = access(guard);
    tracing::info!(
        target: "zcash_sync_timing",
        lock = "block_cache",
        mode,
        operation,
        outcome = "released",
        wait_us = (acquired - started).as_micros() as u64,
        hold_us = acquired.elapsed().as_micros() as u64,
        end_unix_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
        "[SYNC LOCK TIMING]"
    );
    result
}

impl MemBlockCache {
    /// Constructs a new empty [`MemBlockCache`].
    pub fn new() -> Self {
        Default::default()
    }

    /// Returns the [`CompactBlock`] at the given height, if it exists in the cache.
    pub fn find_block(&self, block_height: BlockHeight) -> Option<CompactBlock> {
        with_cache_lock("read", "find_block", || self.0.read().unwrap(), |inner| {
            inner.get(&block_height).cloned()
        })
    }
}

impl BlockSource for MemBlockCache {
    type Error = Infallible;

    fn with_blocks<F, WalletErrT>(
        &self,
        from_height: Option<zcash_protocol::consensus::BlockHeight>,
        limit: Option<usize>,
        mut with_block: F,
    ) -> Result<(), zcash_client_backend::data_api::chain::error::Error<WalletErrT, Self::Error>>
    where
        F: FnMut(
            CompactBlock,
        ) -> Result<
            (),
            zcash_client_backend::data_api::chain::error::Error<WalletErrT, Self::Error>,
        >,
    {
        with_cache_lock("read", "with_blocks", || self.0.read().unwrap(), |inner| {
            let block_iter = inner
                .iter()
                .filter(|(_, cb)| {
                    if let Some(from_height) = from_height {
                        cb.height() >= from_height
                    } else {
                        true
                    }
                })
                .take(limit.unwrap_or(usize::MAX));

            for (_, cb) in block_iter {
                with_block(cb.clone())?;
            }
            Ok(())
        })
    }
}

#[async_trait]
impl BlockCache for MemBlockCache {
    fn get_tip_height(
        &self,
        range: Option<&ScanRange>,
    ) -> Result<Option<BlockHeight>, Self::Error> {
        with_cache_lock("read", "get_tip_height", || self.0.read().unwrap(), |inner| {
            if let Some(range) = range {
                let range = range.block_range();
                for h in (u32::from(range.start)..u32::from(range.end)).rev() {
                    if let Some(cb) = inner.get(&h.into()) {
                        return Ok(Some(cb.height()));
                    }
                }
            } else {
                return Ok(inner.last_key_value().map(|(h, _)| *h));
            }

            Ok(None)
        })
    }

    async fn read(&self, range: &ScanRange) -> Result<Vec<CompactBlock>, Self::Error> {
        with_cache_lock("read", "read_blocks", || self.0.read().unwrap(), |inner| {
            let mut ret = Vec::with_capacity(range.len());
            let range = range.block_range();
            for height in u32::from(range.start)..u32::from(range.end) {
                if let Some(cb) = inner.get(&height.into()) {
                    ret.push(cb.clone());
                }
            }

            Ok(ret)
        })
    }

    async fn insert(&self, compact_blocks: Vec<CompactBlock>) -> Result<(), Self::Error> {
        with_cache_lock("write", "insert_blocks", || self.0.write().unwrap(), |mut inner| {
            compact_blocks.into_iter().for_each(|compact_block| {
                inner.insert(compact_block.height(), compact_block);
            });
            Ok(())
        })
    }

    async fn delete(&self, range: ScanRange) -> Result<(), Self::Error> {
        with_cache_lock("write", "delete_blocks", || self.0.write().unwrap(), |mut inner| {
            let range = range.block_range();
            for height in u32::from(range.start)..u32::from(range.end) {
                inner.remove(&height.into());
            }
            Ok(())
        })
    }
}
