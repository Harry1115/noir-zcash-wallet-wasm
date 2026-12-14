#![allow(clippy::needless_doctest_main)]
//! Tools for blockchain validation & scanning
//!
//! # Examples
//!
//! ```
//! # #[cfg(feature = "test-dependencies")]
//! # {
//! use zcash_protocol::{
//!     consensus::{BlockHeight, Network, Parameters},
//! };
//!
//! use zcash_client_backend::{
//!     data_api::{
//!         WalletRead, WalletWrite, WalletCommitmentTrees,
//!         chain::{
//!             BlockSource,
//!             CommitmentTreeRoot,
//!             error::Error,
//!             scan_cached_blocks,
//!             testing as chain_testing,
//!         },
//!         scanning::ScanPriority,
//!         testing,
//!     },
//! };
//!
//! # use std::convert::Infallible;
//!
//! # fn main() {
//! #   test();
//! # }
//! #
//! # fn test() -> Result<(), Error<(), Infallible>> {
//! let network = Network::TestNetwork;
//! let block_source = chain_testing::MockBlockSource;
//! let mut wallet_db = testing::MockWalletDb::new(Network::TestNetwork);
//!
//! // 1) Download note commitment tree data from lightwalletd
//! let roots: Vec<CommitmentTreeRoot<sapling::Node>> = unimplemented!();
//!
//! // 2) Pass the commitment tree data to the database.
//! wallet_db.put_sapling_subtree_roots(0, &roots).unwrap();
//!
//! // 3) Download chain tip metadata from lightwalletd
//! let tip_height: BlockHeight = unimplemented!();
//!
//! // 4) Notify the wallet of the updated chain tip.
//! wallet_db.update_chain_tip(tip_height).map_err(Error::Wallet)?;
//!
//! // 5) Get the suggested scan ranges from the wallet database
//! let mut scan_ranges = wallet_db.suggest_scan_ranges().map_err(Error::Wallet)?;
//!
//! // 6) Run the following loop until the wallet's view of the chain tip as of the previous wallet
//! //    session is valid.
//! loop {
//!     // If there is a range of blocks that needs to be verified, it will always be returned as
//!     // the first element of the vector of suggested ranges.
//!     match scan_ranges.first() {
//!         Some(scan_range) if scan_range.priority() == ScanPriority::Verify => {
//!             // Download the chain state for the block prior to the start of the range you want
//!             // to scan.
//!             let chain_state = unimplemented!("get_chain_state(scan_range.block_range().start - 1)?;");
//!             // Download the blocks in `scan_range` into the block source, overwriting any
//!             // existing blocks in this range.
//!             unimplemented!("cache_blocks(scan_range)?;");
//!
//!             // Scan the downloaded blocks
//!             let scan_result = scan_cached_blocks(
//!                 &network,
//!                 &block_source,
//!                 &mut wallet_db,
//!                 scan_range.block_range().start,
//!                 chain_state,
//!                 scan_range.len()
//!             );
//!
//!             // Check for scanning errors that indicate that the wallet's chain tip is out of
//!             // sync with blockchain history.
//!             match scan_result {
//!                 Ok(_) => {
//!                     // At this point, the cache and scanned data are locally consistent (though
//!                     // not necessarily consistent with the latest chain tip - this would be
//!                     // discovered the next time this codepath is executed after new blocks are
//!                     // received) so we can break out of the loop.
//!                     break;
//!                 }
//!                 Err(Error::Scan(err)) if err.is_continuity_error() => {
//!                     // Pick a height to rewind to, which must be at least one block before
//!                     // the height at which the error occurred, but may be an earlier height
//!                     // determined based on heuristics such as the platform, available bandwidth,
//!                     // size of recent CompactBlocks, etc.
//!                     let rewind_height = err.at_height().saturating_sub(10);
//!
//!                     // Rewind to the chosen height.
//!                     wallet_db.truncate_to_height(rewind_height).map_err(Error::Wallet)?;
//!
//!                     // Delete cached blocks from rewind_height onwards.
//!                     //
//!                     // This does imply that assumed-valid blocks will be re-downloaded, but it
//!                     // is also possible that in the intervening time, a chain reorg has
//!                     // occurred that orphaned some of those blocks.
//!                     unimplemented!();
//!                 }
//!                 Err(other) => {
//!                     // Handle or return other errors
//!                 }
//!             }
//!
//!             // In case we updated the suggested scan ranges, now re-request.
//!             scan_ranges = wallet_db.suggest_scan_ranges().map_err(Error::Wallet)?;
//!         }
//!         _ => {
//!             // Nothing to verify; break out of the loop
//!             break;
//!         }
//!     }
//! }
//!
//! // 7) Loop over the remaining suggested scan ranges, retrieving the requested data and calling
//! //    `scan_cached_blocks` on each range. Periodically, or if a continuity error is
//! //    encountered, this process should be repeated starting at step (3).
//! let scan_ranges = wallet_db.suggest_scan_ranges().map_err(Error::Wallet)?;
//! for scan_range in scan_ranges {
//!     // Download the chain state for the block prior to the start of the range you want
//!     // to scan.
//!     let chain_state = unimplemented!("get_chain_state(scan_range.block_range().start - 1)?;");
//!     // Download the blocks in `scan_range` into the block source. While in this example this
//!     // step is performed in-line, it's fine for the download of scan ranges to be asynchronous
//!     // and for the scanner to process the downloaded ranges as they become available in a
//!     // separate thread. The scan ranges should also be broken down into smaller chunks as
//!     // appropriate, and for ranges with priority `Historic` it can be useful to download and
//!     // scan the range in reverse order (to discover more recent unspent notes sooner), or from
//!     // the start and end of the range inwards.
//!     unimplemented!("cache_blocks(scan_range)?;");
//!
//!     // Scan the downloaded blocks.
//!     let scan_result = scan_cached_blocks(
//!         &network,
//!         &block_source,
//!         &mut wallet_db,
//!         scan_range.block_range().start,
//!         chain_state,
//!         scan_range.len()
//!     )?;
//!
//!     // Handle scan errors, etc.
//! }
//! # Ok(())
//! # }
//! # }
//! ```

use std::{
    collections::HashMap,
    ops::Range,
    sync::{Arc, atomic::Ordering},
};

use incrementalmerkletree::frontier::Frontier;
use subtle::ConditionallySelectable;
#[cfg(feature = "transparent-inputs")]
use transparent::address::TransparentAddress;
#[cfg(feature = "transparent-inputs")]
use zcash_keys::keys::transparent::TransparentKeyScope;
use zcash_keys::keys::UnifiedFullViewingKey;
use web_time::Instant;
use zcash_primitives::block::BlockHash;
use zcash_protocol::consensus::{self, BlockHeight};
use zip32::Scope;

use crate::{
    data_api::{BlockMetadata, NullifierQuery, ScannedBlock, WalletWrite},
    proto::compact_formats::CompactBlock,
    scan::TrialDecryptionTiming,
    scanning::{
        Nullifiers, ScanBlockError, ScanningKeys, SpendIdentifiers,
        compact::{BatchRunners, scan_block_with_runners},
    },
};

#[cfg(feature = "sync")]
use {
    super::scanning::ScanPriority, crate::data_api::scanning::ScanRange, async_trait::async_trait,
};

pub mod error;
use error::Error;

use super::WalletRead;

const SYNC_TIMING_TARGET: &str = "zcash_sync_timing";

struct ScanTiming {
    started: Instant,
    trial_decryption: Arc<TrialDecryptionTiming>,
}

impl ScanTiming {
    fn start() -> Option<Self> {
        tracing::enabled!(target: SYNC_TIMING_TARGET, tracing::Level::INFO).then(|| Self {
            started: Instant::now(),
            trial_decryption: Arc::new(TrialDecryptionTiming::new()),
        })
    }

    fn log(
        &self,
        range: &Range<BlockHeight>,
        queued: Instant,
        matched: Instant,
        put_blocks_started: Instant,
    ) {
        let finished = Instant::now();
        let put_blocks = finished.duration_since(put_blocks_started);
        tracing::info!(
            target: SYNC_TIMING_TARGET,
            from_height = u32::from(range.start),
            end_height_exclusive = u32::from(range.end),
            scan_ms = (matched.duration_since(self.started) + put_blocks).as_millis() as u64,
            queue_ms = queued.duration_since(self.started).as_millis() as u64,
            match_ms = matched.duration_since(queued).as_millis() as u64,
            pre_apply_gap_ms = put_blocks_started.duration_since(matched).as_millis() as u64,
            put_blocks_ms = put_blocks.as_millis() as u64,
            // Worker time sums parallel work. Wait time is already included in match_ms.
            decrypt_worker_ms = self.trial_decryption.worker_us.load(Ordering::Relaxed) as f64 / 1_000.0,
            decrypt_wait_ms = self.trial_decryption.wait_us.load(Ordering::Relaxed) as f64 / 1_000.0,
            decrypt_outputs = self.trial_decryption.outputs.load(Ordering::Relaxed),
            decrypt_workers = self.trial_decryption.workers.iter().filter(|worker| worker.load(Ordering::Relaxed)).count(),
            rayon_threads = self.trial_decryption.workers.len(),
            "[SYNC SCAN TIMING]"
        );
    }
}

/// A struct containing metadata about a subtree root of the note commitment tree.
///
/// This stores the block height at which the leaf that completed the subtree was
/// added, and the root hash of the complete subtree.
#[derive(Debug)]
pub struct CommitmentTreeRoot<H> {
    subtree_end_height: BlockHeight,
    root_hash: H,
}

impl<H> CommitmentTreeRoot<H> {
    /// Construct a new `CommitmentTreeRoot` from its constituent parts.
    ///
    /// - `subtree_end_height`: The height of the block containing the note commitment that
    ///   completed the subtree.
    /// - `root_hash`: The Merkle root of the completed subtree.
    pub fn from_parts(subtree_end_height: BlockHeight, root_hash: H) -> Self {
        Self {
            subtree_end_height,
            root_hash,
        }
    }

    /// Returns the block height at which the leaf that completed the subtree was added.
    pub fn subtree_end_height(&self) -> BlockHeight {
        self.subtree_end_height
    }

    /// Returns the root of the complete subtree.
    pub fn root_hash(&self) -> &H {
        &self.root_hash
    }
}

/// This trait provides sequential access to raw blockchain data via a callback-oriented
/// API.
pub trait BlockSource {
    type Error;

    /// Scan the specified `limit` number of blocks from the blockchain, starting at
    /// `from_height`, applying the provided callback to each block. If `from_height`
    /// is `None` then scanning will begin at the first available block.
    ///
    /// * `WalletErrT`: the types of errors produced by the wallet operations performed
    ///   as part of processing each row.
    /// * `NoteRefT`: the type of note identifiers in the wallet data store, for use in
    ///   reporting errors related to specific notes.
    fn with_blocks<F, WalletErrT>(
        &self,
        from_height: Option<BlockHeight>,
        limit: Option<usize>,
        with_block: F,
    ) -> Result<(), error::Error<WalletErrT, Self::Error>>
    where
        F: FnMut(CompactBlock) -> Result<(), error::Error<WalletErrT, Self::Error>>;
}

/// `BlockCache` is a trait that extends `BlockSource` and defines methods for managing
/// a cache of compact blocks.
///
/// # Examples
///
/// ```
///    use async_trait::async_trait;
///    use std::sync::{Arc, Mutex};
///    use zcash_client_backend::data_api::{
///        chain::{error, BlockCache, BlockSource},
///        scanning::{ScanPriority, ScanRange},
///    };
///    use zcash_client_backend::proto::compact_formats::CompactBlock;
///    use zcash_protocol::consensus::BlockHeight;
///
///    struct ExampleBlockCache {
///        cached_blocks: Arc<Mutex<Vec<CompactBlock>>>,
///    }
///
/// #    impl BlockSource for ExampleBlockCache {
/// #        type Error = ();
/// #
/// #        fn with_blocks<F, WalletErrT>(
/// #            &self,
/// #            _from_height: Option<BlockHeight>,
/// #            _limit: Option<usize>,
/// #            _with_block: F,
/// #        ) -> Result<(), error::Error<WalletErrT, Self::Error>>
/// #        where
/// #            F: FnMut(CompactBlock) -> Result<(), error::Error<WalletErrT, Self::Error>>,
/// #        {
/// #            Ok(())
/// #        }
/// #    }
/// #
///    #[async_trait]
///    impl BlockCache for ExampleBlockCache {
///        fn get_tip_height(&self, range: Option<&ScanRange>) -> Result<Option<BlockHeight>, Self::Error> {
///            let cached_blocks = self.cached_blocks.lock().unwrap();
///            let blocks: Vec<&CompactBlock> = match range {
///                Some(range) => cached_blocks
///                    .iter()
///                    .filter(|&block| {
///                        let block_height = BlockHeight::from_u32(block.height as u32);
///                        range.block_range().contains(&block_height)
///                    })
///                    .collect(),
///                None => cached_blocks.iter().collect(),
///            };
///            let highest_block = blocks.iter().max_by_key(|&&block| block.height);
///            Ok(highest_block.map(|&block| BlockHeight::from_u32(block.height as u32)))
///        }
///
///        async fn read(&self, range: &ScanRange) -> Result<Vec<CompactBlock>, Self::Error> {
///            Ok(self
///                .cached_blocks
///                .lock()
///                .unwrap()
///                .iter()
///                .filter(|block| {
///                    let block_height = BlockHeight::from_u32(block.height as u32);
///                    range.block_range().contains(&block_height)
///                })
///                .cloned()
///                .collect())
///        }
///
///        async fn insert(&self, mut compact_blocks: Vec<CompactBlock>) -> Result<(), Self::Error> {
///            self.cached_blocks
///                .lock()
///                .unwrap()
///                .append(&mut compact_blocks);
///            Ok(())
///        }
///
///        async fn delete(&self, range: ScanRange) -> Result<(), Self::Error> {
///            self.cached_blocks
///                .lock()
///                .unwrap()
///                .retain(|block| !range.block_range().contains(&BlockHeight::from_u32(block.height as u32)));
///            Ok(())
///        }
///    }
///
///    // Example usage
///    let rt = tokio::runtime::Runtime::new().unwrap();
///    let mut block_cache = ExampleBlockCache {
///        cached_blocks: Arc::new(Mutex::new(Vec::new())),
///    };
///    let range = ScanRange::from_parts(
///        BlockHeight::from_u32(1)..BlockHeight::from_u32(3),
///        ScanPriority::Historic,
///    );
/// #    let extsk = sapling::zip32::ExtendedSpendingKey::master(&[]).expect("the derivation path yields a valid key");
/// #    let dfvk = extsk.to_diversifiable_full_viewing_key();
/// #    let compact_block1 = zcash_client_backend::scanning::testing::fake_compact_block(
/// #        1u32.into(),
/// #        zcash_primitives::block::BlockHash([0; 32]),
/// #        sapling::Nullifier([0; 32]),
/// #        &dfvk,
/// #        zcash_protocol::value::Zatoshis::const_from_u64(5),
/// #        false,
/// #        None,
/// #    );
/// #    let compact_block2 = zcash_client_backend::scanning::testing::fake_compact_block(
/// #        2u32.into(),
/// #        zcash_primitives::block::BlockHash([0; 32]),
/// #        sapling::Nullifier([0; 32]),
/// #        &dfvk,
/// #        zcash_protocol::value::Zatoshis::const_from_u64(5),
/// #        false,
/// #        None,
/// #    );
///    let compact_blocks = vec![compact_block1, compact_block2];
///
///    // Insert blocks into the block cache
///    rt.block_on(async {
///        block_cache.insert(compact_blocks.clone()).await.unwrap();
///    });
///    assert_eq!(block_cache.cached_blocks.lock().unwrap().len(), 2);
///
///    // Find highest block in the block cache
///    let get_tip_height = block_cache.get_tip_height(None).unwrap();
///    assert_eq!(get_tip_height, Some(BlockHeight::from_u32(2)));
///
///    // Read from the block cache
///    rt.block_on(async {
///        let blocks_from_cache = block_cache.read(&range).await.unwrap();
///        assert_eq!(blocks_from_cache, compact_blocks);
///    });
///
///    // Truncate the block cache
///    rt.block_on(async {
///        block_cache.truncate(BlockHeight::from_u32(1)).await.unwrap();
///    });
///    assert_eq!(block_cache.cached_blocks.lock().unwrap().len(), 1);
///    assert_eq!(
///        block_cache.get_tip_height(None).unwrap(),
///        Some(BlockHeight::from_u32(1))
///    );
///
///    // Delete blocks from the block cache
///    rt.block_on(async {
///        block_cache.delete(range).await.unwrap();
///    });
///    assert_eq!(block_cache.cached_blocks.lock().unwrap().len(), 0);
///    assert_eq!(block_cache.get_tip_height(None).unwrap(), None);
/// ```
#[cfg(feature = "sync")]
#[async_trait]
pub trait BlockCache: BlockSource + Send + Sync
where
    Self::Error: Send,
{
    /// Finds the height of the highest block known to the block cache within a specified range.
    ///
    /// If `range` is `None`, returns the tip of the entire cache.
    /// If no blocks are found in the cache, returns Ok(`None`).
    fn get_tip_height(&self, range: Option<&ScanRange>)
    -> Result<Option<BlockHeight>, Self::Error>;

    /// Retrieves contiguous compact blocks specified by the given `range` from the block cache.
    ///
    /// Short reads are allowed, meaning that this method may return fewer blocks than requested
    /// provided that all returned blocks are contiguous and start from `range.block_range().start`.
    ///
    /// # Errors
    ///
    /// This method should return an error if contiguous blocks cannot be read from the cache,
    /// indicating there are blocks missing.
    async fn read(&self, range: &ScanRange) -> Result<Vec<CompactBlock>, Self::Error>;

    /// Inserts a vec of compact blocks into the block cache.
    ///
    /// This method permits insertion of non-contiguous compact blocks.
    async fn insert(&self, compact_blocks: Vec<CompactBlock>) -> Result<(), Self::Error>;

    /// Removes all cached blocks above a specified block height.
    async fn truncate(&self, block_height: BlockHeight) -> Result<(), Self::Error> {
        if let Some(latest) = self.get_tip_height(None)? {
            self.delete(ScanRange::from_parts(
                Range {
                    start: block_height + 1,
                    end: latest + 1,
                },
                ScanPriority::Ignored,
            ))
            .await?;
        }
        Ok(())
    }

    /// Deletes a range of compact blocks from the block cache.
    ///
    /// # Errors
    ///
    /// In the case of an error, some blocks requested for deletion may remain in the block cache.
    async fn delete(&self, range: ScanRange) -> Result<(), Self::Error>;
}

/// Metadata about modifications to the wallet state made in the course of scanning a set of
/// blocks.
#[derive(Clone, Debug)]
pub struct ScanSummary {
    pub(crate) scanned_range: Range<BlockHeight>,
    pub(crate) spent_sapling_note_count: usize,
    pub(crate) received_sapling_note_count: usize,
    #[cfg(feature = "orchard")]
    pub(crate) spent_orchard_note_count: usize,
    #[cfg(feature = "orchard")]
    pub(crate) received_orchard_note_count: usize,
}

impl ScanSummary {
    /// Constructs a new [`ScanSummary`] for the provided block range.
    pub(crate) fn for_range(scanned_range: Range<BlockHeight>) -> Self {
        Self {
            scanned_range,
            spent_sapling_note_count: 0,
            received_sapling_note_count: 0,
            #[cfg(feature = "orchard")]
            spent_orchard_note_count: 0,
            #[cfg(feature = "orchard")]
            received_orchard_note_count: 0,
        }
    }

    /// Returns the range of blocks successfully scanned.
    pub fn scanned_range(&self) -> Range<BlockHeight> {
        self.scanned_range.clone()
    }

    /// Returns the number of our previously-detected Sapling notes that were spent in transactions
    /// in blocks in the scanned range. If we have not yet detected a particular note as ours, for
    /// example because we are scanning the chain in reverse height order, we will not detect it
    /// being spent at this time.
    pub fn spent_sapling_note_count(&self) -> usize {
        self.spent_sapling_note_count
    }

    /// Returns the number of Sapling notes belonging to the wallet that were received in blocks in
    /// the scanned range. Note that depending upon the scanning order, it is possible that some of
    /// the received notes counted here may already have been spent in later blocks closer to the
    /// chain tip.
    pub fn received_sapling_note_count(&self) -> usize {
        self.received_sapling_note_count
    }

    /// Returns the number of our previously-detected Orchard notes that were spent in transactions
    /// in blocks in the scanned range. If we have not yet detected a particular note as ours, for
    /// example because we are scanning the chain in reverse height order, we will not detect it
    /// being spent at this time.
    #[cfg(feature = "orchard")]
    pub fn spent_orchard_note_count(&self) -> usize {
        self.spent_orchard_note_count
    }

    /// Returns the number of Orchard notes belonging to the wallet that were received in blocks in
    /// the scanned range. Note that depending upon the scanning order, it is possible that some of
    /// the received notes counted here may already have been spent in later blocks closer to the
    /// chain tip.
    #[cfg(feature = "orchard")]
    pub fn received_orchard_note_count(&self) -> usize {
        self.received_orchard_note_count
    }
}

/// The final note commitment tree state for each shielded pool, as of a particular block height.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChainState {
    block_height: BlockHeight,
    block_hash: BlockHash,
    final_sapling_tree: Frontier<sapling::Node, { sapling::NOTE_COMMITMENT_TREE_DEPTH }>,
    #[cfg(feature = "orchard")]
    final_orchard_tree:
        Frontier<orchard::tree::MerkleHashOrchard, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }>,
    // The Ironwood note commitment tree is Orchard-shaped, but Ironwood is a distinct pool with
    // its own tree, tracked separately from Orchard.
    #[cfg(feature = "orchard")]
    final_ironwood_tree:
        Frontier<orchard::tree::MerkleHashOrchard, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }>,
}

impl ChainState {
    /// Construct a new empty chain state.
    pub fn empty(block_height: BlockHeight, block_hash: BlockHash) -> Self {
        Self {
            block_height,
            block_hash,
            final_sapling_tree: Frontier::empty(),
            #[cfg(feature = "orchard")]
            final_orchard_tree: Frontier::empty(),
            #[cfg(feature = "orchard")]
            final_ironwood_tree: Frontier::empty(),
        }
    }

    /// Construct a new [`ChainState`] from its constituent parts.
    pub fn new(
        block_height: BlockHeight,
        block_hash: BlockHash,
        final_sapling_tree: Frontier<sapling::Node, { sapling::NOTE_COMMITMENT_TREE_DEPTH }>,
        #[cfg(feature = "orchard")] final_orchard_tree: Frontier<
            orchard::tree::MerkleHashOrchard,
            { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
        >,
        #[cfg(feature = "orchard")] final_ironwood_tree: Frontier<
            orchard::tree::MerkleHashOrchard,
            { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 },
        >,
    ) -> Self {
        Self {
            block_height,
            block_hash,
            final_sapling_tree,
            #[cfg(feature = "orchard")]
            final_orchard_tree,
            #[cfg(feature = "orchard")]
            final_ironwood_tree,
        }
    }

    /// Returns the block height to which this chain state applies.
    pub fn block_height(&self) -> BlockHeight {
        self.block_height
    }

    /// Return the hash of the block.
    pub fn block_hash(&self) -> BlockHash {
        self.block_hash
    }

    /// Returns the frontier of the Sapling note commitment tree as of the end of the block at
    /// [`Self::block_height`].
    pub fn final_sapling_tree(
        &self,
    ) -> &Frontier<sapling::Node, { sapling::NOTE_COMMITMENT_TREE_DEPTH }> {
        &self.final_sapling_tree
    }

    /// Returns the frontier of the Orchard note commitment tree as of the end of the block at
    /// [`Self::block_height`].
    #[cfg(feature = "orchard")]
    pub fn final_orchard_tree(
        &self,
    ) -> &Frontier<orchard::tree::MerkleHashOrchard, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }>
    {
        &self.final_orchard_tree
    }

    /// Returns the frontier of the Ironwood note commitment tree as of the end of the block at
    /// [`Self::block_height`].
    #[cfg(feature = "orchard")]
    pub fn final_ironwood_tree(
        &self,
    ) -> &Frontier<orchard::tree::MerkleHashOrchard, { orchard::NOTE_COMMITMENT_TREE_DEPTH as u8 }>
    {
        &self.final_ironwood_tree
    }
}

/// Scans at most `limit` blocks from the provided block source in order to find transactions
/// received by the accounts tracked in the provided wallet database.
///
/// This function will return after scanning at most `limit` new blocks, to enable the caller to
/// update their UI with scanning progress.
///
/// ## Errors
///
/// - [`Error::BlockSource`] if the requested blocks cannot be read from `block_source`.
/// - [`Error::Scan`] if a scanned block violates chain-continuity rules, or if the scanned note
///   commitment data (or `from_state`) conflicts with the wallet's note commitment tree(s). The
///   latter is reported by [`WalletWrite::put_blocks`] as
///   [`PutBlocksError::Continuity`](crate::data_api::PutBlocksError::Continuity) and is a
///   continuity error at the first block of the batch.
/// - [`Error::Wallet`] if a wallet-database operation fails. This covers reading the tracked
///   viewing keys, block metadata, and nullifiers, as well as persisting the scanned blocks via
///   [`WalletWrite::put_blocks`].
///
/// ## Panics
///
/// This method will panic if `from_height != from_state.block_height() + 1`.
#[tracing::instrument(skip(params, block_source, data_db, from_state))]
#[allow(clippy::type_complexity)]
pub fn scan_cached_blocks<ParamsT, DbT, BlockSourceT>(
    params: &ParamsT,
    block_source: &BlockSourceT,
    data_db: &mut DbT,
    from_height: BlockHeight,
    from_state: &ChainState,
    limit: usize,
) -> Result<ScanSummary, Error<<DbT as WalletRead>::Error, BlockSourceT::Error>>
where
    ParamsT: consensus::Parameters + Send + 'static,
    BlockSourceT: BlockSource,
    DbT: WalletWrite,
    <DbT as WalletRead>::AccountId: ConditionallySelectable + Default + Send + Sync + 'static,
{
    let inputs = ScanInputs::read(data_db, from_height, false).map_err(Error::Wallet)?;
    scan_blocks_from_inputs(params, block_source, &inputs, from_state, limit)?
        .apply(data_db, from_state)
        .map_err(Error::from)
}

/// Optimized variant of [`scan_cached_blocks`] that scans internal keys only for
/// transactions with a relevant spend, external output, or shielding pattern.
///
/// Non-contiguous ranges scan both scopes to preserve backfill and reorg behavior.
#[tracing::instrument(skip(params, block_source, data_db, from_state))]
#[allow(clippy::type_complexity)]
pub fn scan_cached_blocks_optimized<ParamsT, DbT, BlockSourceT>(
    params: &ParamsT,
    block_source: &BlockSourceT,
    data_db: &mut DbT,
    from_height: BlockHeight,
    from_state: &ChainState,
    limit: usize,
) -> Result<ScanSummary, Error<<DbT as WalletRead>::Error, BlockSourceT::Error>>
where
    ParamsT: consensus::Parameters + Send + 'static,
    BlockSourceT: BlockSource,
    DbT: WalletWrite,
    <DbT as WalletRead>::AccountId: ConditionallySelectable + Default + Send + Sync + 'static,
{
    let inputs = ScanInputs::read(data_db, from_height, true).map_err(Error::Wallet)?;
    scan_blocks_from_inputs(params, block_source, &inputs, from_state, limit)?
        .apply(data_db, from_state)
        .map_err(Error::from)
}

/// The wallet data needed to scan a batch without accessing the database.
pub struct ScanInputs<AccountId> {
    from_height: BlockHeight,
    history_account: Option<AccountId>,
    complete_history: bool,
    account_ufvks: HashMap<AccountId, UnifiedFullViewingKey>,
    prior_block_metadata: Option<BlockMetadata>,
    spend_ids: SpendIdentifiers<AccountId>,
    is_contiguous: bool,
    #[cfg(feature = "transparent-inputs")]
    transparent_receivers: HashMap<TransparentAddress, (AccountId, Option<TransparentKeyScope>)>,
}

impl<AccountId: Copy + Eq + std::hash::Hash> ScanInputs<AccountId> {
    /// Captures a consistent set of inputs from the wallet.
    pub fn read<DbT: WalletRead<AccountId = AccountId>>(
        db: &DbT,
        from_height: BlockHeight,
        optimized: bool,
    ) -> Result<Self, DbT::Error> {
        Ok(Self {
            from_height,
            history_account: None,
            complete_history: db.requires_complete_history_index(),
            account_ufvks: db.get_unified_full_viewing_keys()?,
            prior_block_metadata: if from_height > BlockHeight::from_u32(0) {
                db.block_metadata(from_height - 1)?
            } else {
                None
            },
            spend_ids: SpendIdentifiers::unspent(db)?,
            is_contiguous: optimized && !db.requires_complete_history_index()
                && db.block_fully_scanned()?.is_some_and(|meta| from_height == meta.block_height() + 1),
            #[cfg(feature = "transparent-inputs")]
            transparent_receivers: db.get_transparent_receiver_accounts()?,
        })
    }

    /// Captures both shielded viewing scopes and known spent nullifiers for one account.
    pub fn read_for_account<DbT: WalletRead<AccountId = AccountId>>(
        db: &DbT,
        from_height: BlockHeight,
        account: AccountId,
    ) -> Result<Self, DbT::Error> {
        let mut account_ufvks = db.get_unified_full_viewing_keys()?;
        account_ufvks.retain(|id, _| *id == account);
        let nullifiers = Nullifiers::new(
            db.get_sapling_nullifiers(NullifierQuery::All)?.into_iter().filter(|(id, _)| *id == account).collect(),
            #[cfg(feature = "orchard")]
            db.get_orchard_nullifiers(NullifierQuery::All)?.into_iter().filter(|(id, _)| *id == account).collect(),
            #[cfg(feature = "orchard")]
            db.get_ironwood_nullifiers(NullifierQuery::All)?.into_iter().filter(|(id, _)| *id == account).collect(),
        );
        Ok(Self {
            from_height,
            history_account: Some(account),
            complete_history: true,
            account_ufvks,
            prior_block_metadata: if from_height > BlockHeight::from_u32(0) { db.block_metadata(from_height - 1)? } else { None },
            spend_ids: SpendIdentifiers::new(
                nullifiers,
                #[cfg(feature = "transparent-inputs")]
                Default::default(),
            ),
            is_contiguous: false,
            #[cfg(feature = "transparent-inputs")]
            transparent_receivers: Default::default(),
        })
    }

    /// Checks whether changes since capture would affect the scan. Call while
    /// holding the same database guard that will be used to apply the batch.
    pub fn is_current<DbT: WalletRead<AccountId = AccountId>>(
        &self,
        db: &DbT,
        params: &impl consensus::Parameters,
    ) -> Result<bool, DbT::Error> {
        let current = match self.history_account {
            Some(account) => Self::read_for_account(db, self.from_height, account)?,
            None => Self::read(db, self.from_height, self.is_contiguous)?,
        };
        #[cfg(feature = "transparent-inputs")]
        if self.transparent_receivers != current.transparent_receivers {
            return Ok(false);
        }
        Ok(self.complete_history == current.complete_history
            && self.prior_block_metadata == current.prior_block_metadata
            && self.is_contiguous == current.is_contiguous
            && self.spend_ids == current.spend_ids
            && self.account_ufvks.len() == current.account_ufvks.len()
            && self.account_ufvks.iter().all(|(id, key)| {
                current.account_ufvks.get(id).is_some_and(|other| {
                    key.encode(params).is_ok_and(|key| other.encode(params).is_ok_and(|other| key == other))
                })
            }))
    }
}

/// Compact blocks that have been scanned and are ready to apply to the wallet.
pub struct ScannedBatch<AccountId> {
    blocks: Vec<ScannedBlock<AccountId>>,
    summary: ScanSummary,
    timing: Option<ScanTiming>,
    queued: Option<Instant>,
    matched: Option<Instant>,
}

impl<AccountId: Copy + Eq + std::hash::Hash> ScannedBatch<AccountId> {
    /// The heights covered by the batch.
    pub fn scanned_range(&self) -> Range<BlockHeight> {
        self.summary.scanned_range()
    }

    /// Verifies that this complete scan connects to the retained chain checkpoint before applying it.
    pub fn verify_history_checkpoint(
        &self,
        from_state: &ChainState,
        expected: &ChainState,
    ) -> Result<(), crate::scanning::ScanError> {
        let mut sapling = from_state.final_sapling_tree().clone();
        #[cfg(feature = "orchard")]
        let mut orchard = from_state.final_orchard_tree().clone();
        #[cfg(feature = "orchard")]
        let mut ironwood = from_state.final_ironwood_tree().clone();
        let invalid = || crate::scanning::ScanError::HistoryCheckpointMismatch { at_height: expected.block_height() };
        for block in &self.blocks {
            if block.history_index_accounts().is_empty() {
                return Err(invalid());
            }
            for (node, _) in block.sapling().commitments() {
                if !sapling.append(*node) {
                    return Err(invalid());
                }
            }
            #[cfg(feature = "orchard")]
            for (node, _) in block.orchard().commitments() {
                if !orchard.append(*node) {
                    return Err(invalid());
                }
            }
            #[cfg(feature = "orchard")]
            for (node, _) in block.ironwood().commitments() {
                if !ironwood.append(*node) {
                    return Err(invalid());
                }
            }
        }
        if self.blocks.last().is_none_or(|block| {
            block.height() != expected.block_height() || block.block_hash() != expected.block_hash()
        }) || &sapling != expected.final_sapling_tree()
        {
            return Err(invalid());
        }
        #[cfg(feature = "orchard")]
        if &orchard != expected.final_orchard_tree() || &ironwood != expected.final_ironwood_tree() {
            return Err(invalid());
        }
        Ok(())
    }

    /// Applies this batch to the wallet using the chain state it was scanned against.
    pub fn apply<DbT: WalletRead<AccountId = AccountId> + WalletWrite>(
        self,
        db: &mut DbT,
        from_state: &ChainState,
    ) -> Result<ScanSummary, crate::data_api::PutBlocksError<<DbT as WalletRead>::Error>> {
        let put_blocks_started = self.timing.as_ref().map(|_| Instant::now());
        db.put_blocks(from_state, self.blocks)?;
        if let (Some(timing), Some(queued), Some(matched), Some(put_blocks_started)) =
            (self.timing, self.queued, self.matched, put_blocks_started)
        {
            timing.log(
                &self.summary.scanned_range,
                queued,
                matched,
                put_blocks_started,
            );
        }
        Ok(self.summary)
    }
}

/// Scans the blocks against previously captured wallet data without applying them.
pub fn scan_blocks_from_inputs<ParamsT, AccountId, BlockSourceT, WalletErr>(
    params: &ParamsT,
    block_source: &BlockSourceT,
    inputs: &ScanInputs<AccountId>,
    from_state: &ChainState,
    limit: usize,
) -> Result<ScannedBatch<AccountId>, Error<WalletErr, BlockSourceT::Error>>
where
    ParamsT: consensus::Parameters + Send + 'static,
    AccountId: ConditionallySelectable + Default + Send + Sync + 'static + Copy + Eq + std::hash::Hash,
    BlockSourceT: BlockSource,
{
    let from_height = inputs.from_height;
    assert_eq!(from_height, from_state.block_height + 1);
    let mut prior_block_metadata = inputs.prior_block_metadata.or_else(|| inputs.complete_history.then(|| {
        BlockMetadata::from_parts(
            from_state.block_height(),
            from_state.block_hash(),
            from_state.final_sapling_tree().tree_size().try_into().ok(),
            #[cfg(feature = "orchard")]
            from_state.final_orchard_tree().tree_size().try_into().ok(),
            #[cfg(feature = "orchard")]
            from_state.final_ironwood_tree().tree_size().try_into().ok(),
        )
    }));
    let mut spend_ids = inputs.spend_ids.clone();
    let account_ufvks = || inputs.account_ufvks.iter().map(|(id, ufvk)| (*id, ufvk.clone()));
    let indexed_accounts: Arc<[_]> = if inputs.complete_history {
        inputs.account_ufvks.keys().copied().collect()
    } else {
        Arc::default()
    };
    let timing = ScanTiming::start();
    let scanning_keys = if inputs.is_contiguous {
        ScanningKeys::from_account_ufvks_with_scopes(
            account_ufvks(),
            &[Scope::External],
        )
    } else {
        ScanningKeys::from_account_ufvks(account_ufvks())
    };
    let internal_keys = if inputs.is_contiguous {
        ScanningKeys::from_account_ufvks_with_scopes(account_ufvks(), &[Scope::Internal])
    } else {
        ScanningKeys::empty()
    };
    let mut runners = BatchRunners::<_, (), (), ()>::for_keys(100, &scanning_keys);
    if let Some(timing) = &timing {
        runners.set_timing(&timing.trial_decryption);
    }

    block_source.with_blocks::<_, WalletErr>(
        Some(from_height),
        Some(limit),
        |block| runners.add_block(params, block).map_err(|e| e.into()),
    )?;
    runners.flush();
    let queued = timing.as_ref().map(|_| Instant::now());

    let mut scanned_blocks = vec![];
    let mut scan_summary = ScanSummary::for_range(from_height..from_height);
    block_source.with_blocks::<_, WalletErr>(
        Some(from_height),
        Some(limit),
        |block: CompactBlock| {
            scan_summary.scanned_range.end = block.height() + 1;
            let history_prev_hash = (!indexed_accounts.is_empty() && block.chain_metadata.is_some()).then(|| block.prev_hash());
            let mut scanned_block = scan_block_with_runners::<_, _, _, (), (), (), _>(
                params,
                block,
                &scanning_keys,
                &internal_keys,
                &spend_ids,
                prior_block_metadata.as_ref(),
                Some(&mut runners),
                #[cfg(feature = "transparent-inputs")]
                |address| {
                    Ok::<_, WalletErr>(inputs.transparent_receivers.get(address).copied())
                },
            )
            .map_err(|e| match e {
                ScanBlockError::Scan(e) => Error::Scan(e),
                ScanBlockError::AddressLookup(e) => Error::Wallet(e),
            })?;
            if let Some(prev_hash) = history_prev_hash {
                scanned_block.history_index_accounts = indexed_accounts.clone();
                scanned_block.history_prev_hash = Some(prev_hash);
            }

            for wtx in &scanned_block.transactions {
                scan_summary.spent_sapling_note_count += wtx.sapling_spends().len();
                scan_summary.received_sapling_note_count += wtx.sapling_outputs().len();
                #[cfg(feature = "orchard")]
                {
                    scan_summary.spent_orchard_note_count += wtx.orchard_spends().len();
                    scan_summary.received_orchard_note_count += wtx.orchard_outputs().len();
                }
            }

            spend_ids.update_with(&scanned_block);
            prior_block_metadata = Some(scanned_block.to_block_metadata());
            scanned_blocks.push(scanned_block);
            Ok(())
        },
    )?;

    let matched = timing.as_ref().map(|_| Instant::now());
    Ok(ScannedBatch {
        blocks: scanned_blocks,
        summary: scan_summary,
        timing,
        queued,
        matched,
    })
}

#[cfg(feature = "test-dependencies")]
pub mod testing {
    use std::convert::Infallible;
    use zcash_protocol::consensus::BlockHeight;

    use crate::proto::compact_formats::CompactBlock;

    use super::{BlockSource, error::Error};

    pub struct MockBlockSource;

    impl BlockSource for MockBlockSource {
        type Error = Infallible;

        fn with_blocks<F, DbErrT>(
            &self,
            _from_height: Option<BlockHeight>,
            _limit: Option<usize>,
            _with_row: F,
        ) -> Result<(), Error<DbErrT, Infallible>>
        where
            F: FnMut(CompactBlock) -> Result<(), Error<DbErrT, Infallible>>,
        {
            Ok(())
        }
    }
}
