#![allow(dead_code)]

mod serialization;

use std::{
    collections::{BTreeMap, BTreeSet, btree_map::Entry},
    num::NonZeroU32,
    ops::{Range, RangeInclusive},
    sync::Arc,
};
use crate::wallet_commitment_trees::ValidatedSubtreeRoots;

use ::transparent::bundle::OutPoint;
#[cfg(feature = "transparent-inputs")]
use zcash_keys::keys::transparent::{IncomingViewingKey, NonHardenedChildIndex, TransparentKeyScope};
use incrementalmerkletree::{Address, Level, Marking, Position, Retention};
use scanning::ScanQueue;
use shardtree::{
    ShardTree,
    store::{ShardStore, memory::MemoryShardStore},
};
#[cfg(feature = "transparent-inputs")]
use zcash_client_backend::wallet::TransparentAddressMetadata;
use zcash_client_backend::{
    data_api::{
        Account as _, AccountBirthday, AccountSource, InputSource, Ratio, SAPLING_SHARD_HEIGHT,
        TransactionStatus, WalletRead,
        scanning::{ScanPriority, ScanRange},
        wallet::{ConfirmationsPolicy, TargetHeight},
    },
    wallet::{NoteId, OutputRef, WalletSaplingOutput},
};
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::transaction::{Transaction, fees::zip317};
use zcash_protocol::{
    ShieldedPool, TxId,
    consensus::{self, BlockHeight, NetworkUpgrade, TxIndex},
    value::Zatoshis,
};
use zip32::{Scope, fingerprint::SeedFingerprint};

#[cfg(feature = "orchard")]
use zcash_client_backend::{
    data_api::ORCHARD_SHARD_HEIGHT,
    wallet::{WalletIronwoodOutput, WalletOrchardOutput},
};

#[cfg(feature = "transparent-inputs")]
use {
    ::transparent::address::TransparentAddress,
    zcash_client_backend::wallet::WalletTransparentOutput,
};

use crate::error::Error;
use crate::types::transparent::{
    TransparentReceivedOutputSpends, TransparentReceivedOutputs, TransparentSpendCache,
};
use crate::types::*;

/// An opaque, process-local revision of a wallet's chain state.
///
/// Retain a revision before releasing a database lock for a network query, then
/// compare it under the same lock used to apply the reply. Rewinds and database
/// replacement invalidate earlier revisions, even if the chain height returns
/// to its original value. Revisions are deliberately not serialized.
#[derive(Clone, Debug)]
pub struct ChainStateRevision(Arc<()>);

impl ChainStateRevision {
    pub(crate) fn new() -> Self {
        Self(Arc::new(()))
    }
}

impl PartialEq for ChainStateRevision {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl Eq for ChainStateRevision {}

/// The main in-memory wallet database. Implements all the traits needed to be used as a backend.
#[derive(Debug)]
pub struct MemoryWalletDb<P: consensus::Parameters> {
    /// Runtime-only invalidation of outstanding network queries; not wallet data.
    pub(crate) chain_state_revision: ChainStateRevision,
    /// Zcash network parameters for wallet
    pub(crate) params: P,
    /// The accounts in the wallet
    pub(crate) accounts: Accounts,
    /// The wallet that have been scanned and cached that contain relevant wallet data
    pub(crate) blocks: BTreeMap<BlockHeight, MemoryWalletBlock>,
    /// Scanned transactions relevant to accounts in this wallet
    pub(crate) tx_table: TransactionTable,
    /// Notes that an account has received
    pub(crate) received_notes: ReceivedNoteTable,
    /// Notes that have been spent
    pub(crate) received_note_spends: ReceievedNoteSpends,
    /// Nullifiers for notes that have been spent
    pub(crate) nullifiers: NullifierMap,
    /// Stores the outputs of transactions created by the wallet.
    pub(crate) sent_notes: SentNoteTable,
    /// Maps transaction ids to their block height and index
    pub(crate) tx_locator: TxLocatorMap,
    /// Sapling commitment tree
    pub(crate) sapling_tree: ShardTree<
        MemoryShardStore<sapling::Node, BlockHeight>,
        { SAPLING_SHARD_HEIGHT * 2 },
        SAPLING_SHARD_HEIGHT,
    >,
    /// Stores the block height corresponding to the last note commitment in a shard
    pub(crate) sapling_tree_shard_end_heights: BTreeMap<Address, BlockHeight>,
    pub(crate) sapling_validated_subtree_roots: Option<Arc<ValidatedSubtreeRoots<sapling::Node>>>,
    /// Orchard commitment tree
    #[cfg(feature = "orchard")]
    pub(crate) orchard_tree: ShardTree<
        MemoryShardStore<orchard::tree::MerkleHashOrchard, BlockHeight>,
        { ORCHARD_SHARD_HEIGHT * 2 },
        ORCHARD_SHARD_HEIGHT,
    >,
    #[cfg(feature = "orchard")]
    /// Stores the block height corresponding to the last note commitment in a shard
    pub(crate) orchard_tree_shard_end_heights: BTreeMap<Address, BlockHeight>,
    #[cfg(feature = "orchard")]
    pub(crate) orchard_validated_subtree_roots: Option<Arc<ValidatedSubtreeRoots<orchard::tree::MerkleHashOrchard>>>,
    /// Ironwood commitment tree.
    #[cfg(feature = "orchard")]
    pub(crate) ironwood_tree: ShardTree<
        MemoryShardStore<orchard::tree::MerkleHashOrchard, BlockHeight>,
        { ORCHARD_SHARD_HEIGHT * 2 },
        ORCHARD_SHARD_HEIGHT,
    >,
    /// Stores the block height corresponding to the last Ironwood note commitment in a shard.
    #[cfg(feature = "orchard")]
    pub(crate) ironwood_tree_shard_end_heights: BTreeMap<Address, BlockHeight>,
    #[cfg(feature = "orchard")]
    pub(crate) ironwood_validated_subtree_roots: Option<Arc<ValidatedSubtreeRoots<orchard::tree::MerkleHashOrchard>>>,

    /// Transparent outputs received by the wallet
    pub(crate) transparent_received_outputs: TransparentReceivedOutputs,
    /// Transparent outputs received by the wallet that have been spent
    pub(crate) transparent_received_output_spends: TransparentReceivedOutputSpends,
    /// Map between transparent outpoints and their spend transactions
    pub(crate) transparent_spend_map: TransparentSpendCache,

    /// Pending requests to the external data provider to enhance transaction data
    pub(crate) transaction_data_request_queue: TransactionDataRequestQueue,
    /// Queue of block ranges that should be scanned along with their priority
    pub(crate) scan_queue: ScanQueue,
    pub(crate) output_locks: BTreeMap<OutputRef, crate::output_locks::OutputLock>,
}

impl<P: consensus::Parameters> Clone for MemoryWalletDb<P> {
    fn clone(&self) -> Self {
        Self {
            chain_state_revision: self.chain_state_revision.clone(),
            params: self.params.clone(),
            accounts: self.accounts.clone(),
            blocks: self.blocks.clone(),
            tx_table: self.tx_table.clone(),
            received_notes: self.received_notes.clone(),
            received_note_spends: self.received_note_spends.clone(),
            nullifiers: self.nullifiers.clone(),
            sent_notes: self.sent_notes.clone(),
            tx_locator: self.tx_locator.clone(),
            sapling_tree: clone_tree(&self.sapling_tree),
            sapling_tree_shard_end_heights: self.sapling_tree_shard_end_heights.clone(),
            sapling_validated_subtree_roots: self.sapling_validated_subtree_roots.clone(),
            #[cfg(feature = "orchard")]
            orchard_tree: clone_tree(&self.orchard_tree),
            #[cfg(feature = "orchard")]
            orchard_tree_shard_end_heights: self.orchard_tree_shard_end_heights.clone(),
            #[cfg(feature = "orchard")]
            orchard_validated_subtree_roots: self.orchard_validated_subtree_roots.clone(),
            #[cfg(feature = "orchard")]
            ironwood_tree: clone_tree(&self.ironwood_tree),
            #[cfg(feature = "orchard")]
            ironwood_tree_shard_end_heights: self.ironwood_tree_shard_end_heights.clone(),
            #[cfg(feature = "orchard")]
            ironwood_validated_subtree_roots: self.ironwood_validated_subtree_roots.clone(),
            transparent_received_outputs: self.transparent_received_outputs.clone(),
            transparent_received_output_spends: self.transparent_received_output_spends.clone(),
            transparent_spend_map: self.transparent_spend_map.clone(),
            transaction_data_request_queue: self.transaction_data_request_queue.clone(),
            scan_queue: self.scan_queue.clone(),
            output_locks: self.output_locks.clone(),
        }
    }
}

fn clone_tree<H: incrementalmerkletree::Hashable + Clone + PartialEq, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: &ShardTree<MemoryShardStore<H, BlockHeight>, DEPTH, SHARD_HEIGHT>,
) -> ShardTree<MemoryShardStore<H, BlockHeight>, DEPTH, SHARD_HEIGHT> {
    let source = tree.store();
    let mut store = MemoryShardStore::empty();
    store.put_cap(source.get_cap().unwrap()).unwrap();
    for address in source.get_shard_roots().unwrap() {
        if let Some(shard) = source.get_shard(address).unwrap() {
            store.put_shard(shard).unwrap();
        }
    }
    source
        .for_each_checkpoint(usize::MAX, |height, checkpoint| {
            store.add_checkpoint(*height, checkpoint.clone())
        })
        .unwrap();
    for height in source.retained_checkpoints().unwrap() {
        store.add_retained_checkpoint(height).unwrap();
    }
    ShardTree::new(store, tree.max_checkpoints())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpendabilityDiagnostics {
    incomplete_note_count: usize,
    incomplete_value: Zatoshis,
}

impl Default for SpendabilityDiagnostics {
    fn default() -> Self {
        Self {
            incomplete_note_count: 0,
            incomplete_value: Zatoshis::ZERO,
        }
    }
}

impl SpendabilityDiagnostics {
    pub fn incomplete_note_count(&self) -> usize {
        self.incomplete_note_count
    }

    pub fn incomplete_value(&self) -> Zatoshis {
        self.incomplete_value
    }
}

impl<P: consensus::Parameters + PartialEq> PartialEq for MemoryWalletDb<P> {
    /// Tests for equality between two `MemoryWalletDb` instances.
    /// but does NOT compare the sapling_tree and orchard_tree fields.
    fn eq(&self, other: &Self) -> bool {
        #[cfg(feature = "orchard")]
        let orchard_comparisons = self.orchard_tree_shard_end_heights
            == other.orchard_tree_shard_end_heights
            && self.ironwood_tree_shard_end_heights == other.ironwood_tree_shard_end_heights;
        #[cfg(not(feature = "orchard"))]
        let orchard_comparisons = true;

        #[cfg(feature = "transparent-inputs")]
        let transparent_comparisons = {
            self.transparent_received_outputs == other.transparent_received_outputs
                && self.transparent_received_output_spends
                    == other.transparent_received_output_spends
                && self.transparent_spend_map == other.transparent_spend_map
        };
        #[cfg(not(feature = "transparent-inputs"))]
        let transparent_comparisons = true;

        self.params == other.params
            && self.accounts == other.accounts
            && self.blocks == other.blocks
            && self.tx_table == other.tx_table
            && self.received_notes == other.received_notes
            && self.received_note_spends == other.received_note_spends
            && self.nullifiers == other.nullifiers
            && self.sent_notes == other.sent_notes
            && self.tx_locator == other.tx_locator
            && self.scan_queue == other.scan_queue
            && self.output_locks == other.output_locks
            && self.sapling_tree_shard_end_heights == other.sapling_tree_shard_end_heights
            && orchard_comparisons
            && transparent_comparisons
            && self.transaction_data_request_queue == other.transaction_data_request_queue
    }
}

fn classify_transaction_history_entry(
    received_zatoshis: i64,
    sent_zatoshis: i64,
    change_zatoshis: i64,
    spent_input_zatoshis: i64,
    transparent_spent_zatoshis: i64,
    fee_zatoshis: Option<i64>,
) -> (&'static str, i64) {
    let shielded_output_zatoshis = received_zatoshis + change_zatoshis;

    if transparent_spent_zatoshis > 0 && shielded_output_zatoshis > 0 {
        ("shield", shielded_output_zatoshis)
    } else if received_zatoshis > 0 && sent_zatoshis > 0 {
        ("shield", received_zatoshis)
    } else if sent_zatoshis > 0 {
        ("send", sent_zatoshis - change_zatoshis)
    } else if spent_input_zatoshis > 0 && received_zatoshis == 0 {
        let net_send = spent_input_zatoshis - change_zatoshis - fee_zatoshis.unwrap_or(0);
        ("send", net_send.max(0))
    } else if change_zatoshis > 0 && received_zatoshis == 0 {
        ("send", 0)
    } else {
        ("receive", received_zatoshis)
    }
}

fn transparent_spent_zatoshis_for_account(
    outputs: &TransparentReceivedOutputs,
    spends: &TransparentReceivedOutputSpends,
    txid: TxId,
    account_id: AccountId,
) -> i64 {
    spends
        .iter()
        .filter(|(_, spend_txid)| **spend_txid == txid)
        .filter_map(|(outpoint, _)| {
            outputs
                .get(outpoint)
                .filter(|output| output.account_id == account_id)
                .map(|output| u64::from(output.txout.value()) as i64)
        })
        .sum()
}

impl<P: consensus::Parameters> MemoryWalletDb<P> {
    pub fn new(params: P, max_checkpoints: usize) -> Self {
        Self {
            chain_state_revision: ChainStateRevision::new(),
            accounts: Accounts::new(),
            params,
            blocks: BTreeMap::new(),
            sapling_tree: ShardTree::new(MemoryShardStore::empty(), max_checkpoints),
            sapling_tree_shard_end_heights: BTreeMap::new(),
            sapling_validated_subtree_roots: None,
            #[cfg(feature = "orchard")]
            orchard_tree: ShardTree::new(MemoryShardStore::empty(), max_checkpoints),
            #[cfg(feature = "orchard")]
            orchard_tree_shard_end_heights: BTreeMap::new(),
            #[cfg(feature = "orchard")]
            orchard_validated_subtree_roots: None,
            #[cfg(feature = "orchard")]
            ironwood_tree: ShardTree::new(MemoryShardStore::empty(), max_checkpoints),
            #[cfg(feature = "orchard")]
            ironwood_tree_shard_end_heights: BTreeMap::new(),
            #[cfg(feature = "orchard")]
            ironwood_validated_subtree_roots: None,
            tx_table: TransactionTable::new(),
            received_notes: ReceivedNoteTable::new(),
            sent_notes: SentNoteTable::new(),
            nullifiers: NullifierMap::new(),
            tx_locator: TxLocatorMap::new(),
            received_note_spends: ReceievedNoteSpends::new(),
            scan_queue: ScanQueue::new(),
            output_locks: BTreeMap::new(),
            transparent_received_outputs: TransparentReceivedOutputs::new(),
            transparent_received_output_spends: TransparentReceivedOutputSpends::new(),
            transparent_spend_map: TransparentSpendCache::new(),
            transaction_data_request_queue: TransactionDataRequestQueue::new(),
        }
    }

    pub fn params(&self) -> &P {
        &self.params
    }

    /// Returns the current process-local chain revision.
    ///
    /// A retained revision remains valid across forward synchronization and local
    /// transaction creation, but not across a rewind or replacement of this database.
    /// Callers must compare revisions while holding the lock used to apply a reply.
    pub fn chain_state_revision(&self) -> ChainStateRevision {
        self.chain_state_revision.clone()
    }

    /// Returns half-open ranges with a complete spend index and both shielded viewing scopes for
    /// this account. An older snapshot may have recorded scans without this evidence.
    pub fn account_history_coverage(
        &self,
        account: AccountId,
    ) -> Result<Vec<Range<BlockHeight>>, Error> {
        let start = self.get_account_birthday(account)?;
        let mut ranges: Vec<Range<BlockHeight>> = Vec::new();
        let mut queue: Vec<_> = self.scan_queue.iter().collect();
        queue.sort_unstable_by_key(|(start, _, _)| *start);
        let mut previous_hash = None;
        for &(range_start, range_end, priority) in queue {
            let start = start.max(range_start);
            if start >= range_end || priority != ScanPriority::Scanned {
                continue;
            }
            for (&height, block) in self.blocks.range(start..range_end)
                .filter(|(_, block)| block.history_prev_hash.is_some() && block.history_index_accounts.contains(&account))
            {
                if let Some(last) = ranges.last_mut().filter(|last| last.end == height && block.history_prev_hash == previous_hash) {
                    last.end = height + 1;
                } else {
                    ranges.push(height..height + 1);
                }
                previous_hash = Some(block.hash);
            }
        }
        Ok(ranges)
    }

    /// Checks whether the first indexed block extends the stored account checkpoint.
    pub fn account_history_checkpoint_matches(&self, account: AccountId) -> Result<bool, Error> {
        let checkpoint = self.account_history_checkpoint(account)?;
        Ok(self.blocks.get(&(checkpoint.block_height() + 1)).is_some_and(|block| {
            block.history_prev_hash == Some(checkpoint.block_hash())
                && block.history_index_accounts.contains(&account)
        }))
    }

    /// Returns the chain state immediately preceding the account's current recovery birthday.
    pub fn account_history_checkpoint(&self, account: AccountId) -> Result<&zcash_client_backend::data_api::chain::ChainState, Error> {
        Ok(self.accounts.get(account).ok_or(Error::AccountUnknown(account))?.birthday().prior_chain_state())
    }

    /// Returns the local receivers and known outpoints needed to rule out transparent prefix activity.
    /// Returns `None` for unsupported keys or if the receiver search would exceed `limit`.
    #[cfg(feature = "transparent-inputs")]
    pub fn transparent_history_targets(
        &self,
        account_id: AccountId,
        limit: usize,
    ) -> Option<(BTreeSet<TransparentAddress>, BTreeSet<OutPoint>)> {
        const EXTERNAL_GAP_LIMIT: u32 = 20;
        let account = self.accounts.get(account_id)?;
        let key = account.ufvk()?.p2pkh()?;
        let mut receivers = BTreeSet::new();
        let mut outpoints = BTreeSet::new();
        let mut external_next = 0;
        for (index, address) in account.addresses() {
            if let Some(address) = address.transparent() {
                receivers.insert(*address.legacy()?);
                external_next = external_next.max(u32::try_from(*index).ok()?.checked_add(1)?);
            }
        }
        let internal_next = account.internal_addresses.keys().next_back().map_or(0, |index| index + 1);
        let internal_end = internal_next.max(self.first_internal_gap_index(account_id).ok()?)
            .checked_add(account::INTERNAL_GAP_LIMIT)?
            .max(account.internal_address_discovery.keys().next_back().map_or(0, |index| index + 1));
        let ephemeral_next = account.ephemeral_addresses.keys().next_back().map_or(0, |index| index + 1);
        let ephemeral_end = ephemeral_next.checked_add(account::EPHEMERAL_GAP_LIMIT)?;
        let external_end = external_next.checked_add(EXTERNAL_GAP_LIMIT)?;
        let derivation_count = external_end.checked_add(internal_end)?.checked_add(ephemeral_end)?;
        if usize::try_from(derivation_count).ok()? > limit {
            return None;
        }

        let external = key.derive_external_ivk().ok()?;
        let internal = key.derive_internal_ivk().ok()?;
        let ephemeral = key.derive_ephemeral_ivk().ok()?;
        for index in 0..external_end {
            receivers.insert(external.derive_address(NonHardenedChildIndex::from_index(index)?).ok()?);
        }
        for index in 0..internal_end {
            receivers.insert(internal.derive_address(NonHardenedChildIndex::from_index(index)?).ok()?);
        }
        for index in 0..ephemeral_end {
            receivers.insert(ephemeral.derive_ephemeral_address(NonHardenedChildIndex::from_index(index)?).ok()?);
        }
        receivers.extend(account.internal_addresses.values().map(|entry| entry.address));
        receivers.extend(account.internal_address_discovery.values().map(|entry| entry.address));
        receivers.extend(account.ephemeral_addresses.values().map(|entry| entry.address));
        for (outpoint, output) in self.transparent_received_outputs.iter() {
            if output.account_id == account_id {
                receivers.insert(output.address);
                outpoints.insert(outpoint.clone());
            }
        }
        (receivers.len() <= limit).then_some((receivers, outpoints))
    }

    /// Returns whether these exact bounds were previously committed as a history batch.
    pub fn recorded_history_batch(&self, account: AccountId, range: &Range<BlockHeight>) -> Result<bool, Error> {
        Ok(self.accounts.get(account).ok_or(Error::AccountUnknown(account))?.recorded_history_batch(range))
    }

    /// Returns whether every block in the range is recorded as scanned.
    pub fn has_contiguous_scanned_range(&self, range: Range<BlockHeight>) -> bool {
        !range.is_empty() && self.contiguous_scan_end(range.start) >= range.end
    }

    /// Records an earlier recovery birthday after a verified shielded prefix scan. Callers must
    /// stage the scan and this change together, and establish any required transparent history
    /// before committing. On error this method makes no changes.
    pub fn record_account_history_extension(
        &mut self,
        account_id: AccountId,
        prior_state: zcash_client_backend::data_api::chain::ChainState,
        end: BlockHeight,
    ) -> Result<(), Error> {
        let birthday = self
            .accounts
            .get(account_id)
            .ok_or(Error::AccountUnknown(account_id))?
            .birthday();
        let start = prior_state.block_height() + 1;
        if start >= end || end != birthday.height()
            || !self.has_account_index_for(account_id, start..end)
        {
            return Err(Error::InvalidScanRange(
                start,
                end,
                "Account history extension is not fully scanned".into(),
            ));
        }
        let birthday = AccountBirthday::from_parts(prior_state, birthday.recover_until());
        self.accounts
            .get_mut(account_id)
            .ok_or(Error::AccountUnknown(account_id))?
            .extend_history(birthday);
        self.chain_state_revision = ChainStateRevision::new();
        Ok(())
    }

    fn has_account_index_for(&self, account: AccountId, range: Range<BlockHeight>) -> bool {
        self.has_contiguous_scanned_range(range.clone()) && self.blocks.range(range)
            .all(|(_, block)| block.history_index_accounts.contains(&account))
    }

    fn contiguous_scan_end(&self, start: BlockHeight) -> BlockHeight {
        let mut ranges: Vec<_> = self.scan_queue.iter().collect();
        ranges.sort_unstable_by_key(|(start, _, _)| *start);
        let mut end = start;
        for &(range_start, range_end, priority) in ranges {
            if range_end <= end {
                continue;
            }
            if range_start > end || priority != ScanPriority::Scanned {
                break;
            }
            end = range_end;
        }
        let mut expected = start;
        for (&height, _) in self.blocks.range(start..end) {
            if height != expected {
                break;
            }
            expected = height + 1;
        }
        expected
    }

    pub(crate) fn add_account(
        &mut self,
        account_name: &str,
        kind: AccountSource,
        viewing_key: UnifiedFullViewingKey,
        birthday: AccountBirthday,
    ) -> Result<(AccountId, Account), Error> {
        let (id, account) = self.accounts.new_account(
            account_name,
            kind,
            viewing_key.to_owned(),
            birthday.clone(),
        )?;

        // If a birthday frontier is available, insert it into the note commitment tree. If the
        // birthday frontier is the empty frontier, we don't need to do anything.
        if let Some(frontier) = birthday.sapling_frontier().value() {
            tracing::debug!("Inserting Sapling frontier into ShardTree: {:?}", frontier);
            self.sapling_tree.insert_frontier_nodes(
                frontier.clone(),
                Retention::Checkpoint {
                    // This subtraction is safe, because all leaves in the tree appear in blocks, and
                    // the invariant that birthday.height() always corresponds to the block for which
                    // `frontier` is the tree state at the start of the block. Together, this means
                    // there exists a prior block for which frontier is the tree state at the end of
                    // the block.
                    id: birthday.height() - 1,
                    marking: Marking::Reference,
                },
            )?;
        }

        #[cfg(feature = "orchard")]
        if let Some(frontier) = birthday.orchard_frontier().value() {
            tracing::debug!("Inserting Orchard frontier into ShardTree: {:?}", frontier);
            self.orchard_tree.insert_frontier_nodes(
                frontier.clone(),
                Retention::Checkpoint {
                    // This subtraction is safe, because all leaves in the tree appear in blocks, and
                    // the invariant that birthday.height() always corresponds to the block for which
                    // `frontier` is the tree state at the start of the block. Together, this means
                    // there exists a prior block for which frontier is the tree state at the end of
                    // the block.
                    id: birthday.height() - 1,
                    marking: Marking::Reference,
                },
            )?;
        }

        #[cfg(feature = "orchard")]
        if let Some(frontier) = birthday.prior_chain_state().final_ironwood_tree().value() {
            tracing::debug!("Inserting Ironwood frontier into ShardTree: {:?}", frontier);
            self.ironwood_tree.insert_frontier_nodes(
                frontier.clone(),
                Retention::Checkpoint {
                    id: birthday.height() - 1,
                    marking: Marking::Reference,
                },
            )?;
        }

        // The ignored range always starts at Sapling activation
        let sapling_activation_height = self
            .params
            .activation_height(NetworkUpgrade::Sapling)
            .expect("Sapling activation height must be available.");

        // Add the ignored range up to the birthday height.
        if sapling_activation_height < birthday.height() {
            let ignored_range = sapling_activation_height..birthday.height();
            self.scan_queue.replace_queue_entries(
                &ignored_range,
                Some(ScanRange::from_parts(
                    ignored_range.clone(),
                    ScanPriority::Ignored,
                ))
                .into_iter(),
                false,
            )?;
        };

        // Rewrite the scan ranges from the birthday height up to the chain tip so that we'll ensure we
        // re-scan to find any notes that might belong to the newly added account.
        if let Some(t) = self.chain_height()? {
            let rescan_range = birthday.height()..(t + 1);
            self.scan_queue.replace_queue_entries(
                &rescan_range,
                Some(ScanRange::from_parts(
                    rescan_range.clone(),
                    ScanPriority::Historic,
                ))
                .into_iter(),
                true, // force rescan
            )?;
        }

        Ok((id, account))
    }

    #[cfg(feature = "transparent-inputs")]
    pub(crate) fn first_unsafe_index(&self, account_id: AccountId) -> Result<u32, Error> {
        let first_unmined_index = if let Some(account) = self.accounts.get(account_id) {
            let mut idx = 0;
            for (tidx, eph_addr) in account.ephemeral_addresses.iter().rev() {
                if eph_addr
                    .seen
                    .and_then(|txid| self.tx_table.get(&txid))
                    .and_then(|tx| tx.mined_height())
                    .is_some()
                {
                    idx = tidx.checked_add(1).unwrap();
                    break;
                }
            }
            idx
        } else {
            0
        };

        Ok(core::cmp::min(
            1 << 31,
            first_unmined_index
                .checked_add(account::EPHEMERAL_GAP_LIMIT)
                .unwrap(),
        ))
    }

    #[cfg(feature = "transparent-inputs")]
    pub(crate) fn first_internal_gap_index(&self, account_id: AccountId) -> Result<u32, Error> {
        let account = self
            .accounts
            .get(account_id)
            .ok_or(Error::AccountUnknown(account_id))?;

        Ok(self
            .transparent_received_outputs
            .values()
            .filter(|output| {
                output.account_id == account_id
                    && output.key_scope == TransparentKeyScope::INTERNAL
                    && self
                        .tx_table
                        .get(&output.transaction_id)
                        .and_then(|tx| tx.mined_height())
                        .is_some()
            })
            .filter_map(|output| account.internal_address_index(&output.address))
            .max()
            .map_or(0, |index| {
                index
                    .checked_add(1)
                    .expect("internal address index is non-hardened")
            }))
    }

    #[cfg(feature = "transparent-inputs")]
    pub(crate) fn first_internal_unsafe_index(&self, account_id: AccountId) -> Result<u32, Error> {
        Ok(core::cmp::min(
            1 << 31,
            self.first_internal_gap_index(account_id)?
                .checked_add(account::INTERNAL_GAP_LIMIT)
                .expect("internal gap limit fits in the non-hardened index range"),
        ))
    }

    #[cfg(feature = "transparent-inputs")]
    pub(crate) fn ensure_internal_address_gaps(&mut self) -> Result<(), Error> {
        let gaps = self
            .accounts
            .account_ids()
            .map(|id| self.first_internal_gap_index(*id).map(|gap| (*id, gap)))
            .collect::<Result<Vec<_>, _>>()?;
        for (id, gap) in gaps {
            self.accounts
                .get_mut(id)
                .ok_or(Error::AccountUnknown(id))?
                .ensure_internal_gap(gap)?;
        }
        Ok(())
    }

    pub(crate) fn get_funding_accounts(
        &self,
        tx: &Transaction,
    ) -> Result<BTreeSet<AccountId>, Error> {
        let mut funding_accounts = BTreeSet::new();
        #[cfg(feature = "transparent-inputs")]
        funding_accounts.extend(
            self.transparent_received_outputs.detect_spending_accounts(
                tx.transparent_bundle()
                    .iter()
                    .flat_map(|bundle| bundle.vin().iter().map(|txin| txin.prevout())),
            )?,
        );

        funding_accounts.extend(self.received_notes.detect_sapling_spending_accounts(
            tx.sapling_bundle().iter().flat_map(|bundle| {
                bundle
                    .shielded_spends()
                    .iter()
                    .map(|spend| spend.nullifier())
            }),
        )?);

        #[cfg(feature = "orchard")]
        funding_accounts.extend(
            self.received_notes.detect_orchard_spending_accounts(
                tx.orchard_bundle()
                    .iter()
                    .flat_map(|bundle| bundle.actions().iter().map(|action| action.nullifier())),
            )?,
        );
        #[cfg(feature = "orchard")]
        funding_accounts.extend(
            self.received_notes.detect_orchard_spending_accounts(
                tx.ironwood_bundle()
                    .iter()
                    .flat_map(|bundle| bundle.actions().iter().map(|action| action.nullifier())),
            )?,
        );

        Ok(funding_accounts)
    }

    pub(crate) fn get_received_notes(&self) -> &ReceivedNoteTable {
        &self.received_notes
    }

    /// Returns the memo bytes stored for `note_id`, exactly as they were received.
    ///
    /// Nothing here decodes the memo: ZIP 302 tags the leading byte, but a sender can still
    /// write a "text" memo whose body is not valid UTF-8, and such a memo must cost its display
    /// text and nothing more.
    pub(crate) fn get_stored_memo(&self, note_id: NoteId) -> Option<zcash_protocol::memo::MemoBytes> {
        self.get_received_note(note_id)
            .map(|note| note.memo.clone())
            .or_else(|| {
                self.sent_notes
                    .get_sent_note(&note_id)
                    .map(|note| note.memo.clone())
            })
    }

    // TODO: Update this if we switch from using a vec to store received notes to
    // someething with more efficient lookups
    pub(crate) fn get_received_note(&self, note_id: NoteId) -> Option<&ReceivedNote> {
        self.received_notes.get(&note_id)
    }

    pub(crate) fn mark_sapling_note_spent(
        &mut self,
        nf: sapling::Nullifier,
        txid: TxId,
    ) -> Result<(), Error> {
        let note_id = self
            .received_notes
            .iter()
            .filter(|v| v.nullifier() == Some(&Nullifier::Sapling(nf)))
            .map(|v| v.note_id())
            .next()
            .ok_or(Error::NoteNotFound)?;
        self.received_note_spends.insert_spend(note_id, txid);
        self.output_locks.remove(&note_id.into());
        Ok(())
    }

    /// Returns true if the note is in the spent notes table and the transaction that spent it is
    /// in the transaction table and has either been mined or can be mined in the future
    /// (i.e. it hasn't or will not expire)
    pub(crate) fn note_is_spent(
        &self,
        note: &ReceivedNote,
        target_height: TargetHeight,
    ) -> Result<bool, Error> {
        if let Some((height, _)) = note.nullifier().and_then(|nf| self.nullifiers.get(nf))
            && self.blocks.get(height).is_some_and(|block| !block.history_index_accounts.is_empty())
        {
            return Ok(true);
        }
        let spend = self.received_note_spends.get(&note.note_id());

        let spent = match spend {
            Some(txid) => {
                let spending_tx = self
                    .tx_table
                    .get(txid)
                    .ok_or(Error::TransactionNotFound(*txid))?;
                match spending_tx.status() {
                    TransactionStatus::Mined(_height) => true,
                    TransactionStatus::TxidNotRecognized | TransactionStatus::NotInMainChain => {
                        // transaction either never expires, or expires in the future.
                        spending_tx
                            .expiry_height()
                            .iter()
                            .all(|h| *h >= BlockHeight::from(target_height))
                    }
                }
            }
            None => false,
        };
        Ok(spent)
    }

    /// To be spendable a note must be:
    /// - unspent (obviously)
    /// - not dust (value greater than the ZIP 317 marginal fee)
    /// - be associated with an account with a ufvk
    /// - have a recipient key scope
    /// - We know the nullifier
    /// - We know the commitment tree position
    /// - be in a block less than or equal to the anchor height
    /// - not be in the given exclude list
    ///
    /// Additionally the tree shard containing the node must not be in an unscanned range
    /// excluding ranges that start above the anchor height or end below the wallet birthday.
    /// This is determined by looking at the scan queue
    pub(crate) fn note_is_spendable(
        &self,
        note: &ReceivedNote,
        birthday_height: BlockHeight,
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
        exclude: &[<MemoryWalletDb<P> as InputSource>::NoteRef],
    ) -> Result<bool, Error> {
        let note_account = self
            .get_account(note.account_id())?
            .ok_or(Error::AccountUnknown(note.account_id))?;
        let note_txn = self
            .tx_table
            .get(&note.txid())
            .ok_or_else(|| Error::TransactionNotFound(note.txid()))?;

        let unscanned_ranges = self.unscanned_ranges(note.note.pool());
        let anchor_height = target_height - u32::from(confirmations_policy.trusted());

        let note_in_unscanned_range =
            unscanned_ranges
                .iter()
                .any(|(start_height, end_height, start, end_exclusive)| {
                    let in_range = note.commitment_tree_position.is_some_and(|pos| {
                        if let (Some(start), Some(end_exclusive)) = (start, end_exclusive) {
                            pos >= *start && pos < *end_exclusive
                        } else {
                            true
                        }
                    });
                    in_range && *end_height > birthday_height && *start_height <= anchor_height
                });

        Ok(!self.note_is_spent(note, target_height)?
            && !note_in_unscanned_range
            && note.note.value() > zip317::MARGINAL_FEE
            && note_account.ufvk().is_some()
            && note.nullifier().is_some()
            && note.commitment_tree_position.is_some()
            && note_txn.mined_height().is_some()
            && match note.recipient_key_scope {
                Some(Scope::External) => {
                    target_height.saturating_sub(u32::from(confirmations_policy.untrusted()))
                        >= note_txn.mined_height().unwrap()
                }
                Some(Scope::Internal) => {
                    target_height.saturating_sub(u32::from(confirmations_policy.trusted()))
                        >= note_txn.mined_height().unwrap()
                }
                None => false,
            }
            && !exclude.contains(&note.note_id()))
    }

    pub fn spendability_diagnostics(
        &self,
        account_id: AccountId,
        confirmations_policy: ConfirmationsPolicy,
    ) -> Result<SpendabilityDiagnostics, Error> {
        let chain_tip_height = match self.chain_height()? {
            Some(height) => height,
            None => return Ok(SpendabilityDiagnostics::default()),
        };
        let target_height = TargetHeight::from(chain_tip_height + 1);
        let birthday_height = match self.get_wallet_birthday()? {
            Some(height) => height,
            None => return Ok(SpendabilityDiagnostics::default()),
        };
        let mut diagnostics = SpendabilityDiagnostics::default();

        for note in self
            .received_notes
            .iter()
            .filter(|note| note.account_id() == account_id)
        {
            let transaction = self
                .tx_table
                .get(&note.txid())
                .ok_or_else(|| Error::TransactionNotFound(note.txid()))?;
            if transaction.mined_height().is_none()
                && transaction
                    .expiry_height()
                    .is_some_and(|expiry| expiry < BlockHeight::from(target_height))
            {
                continue;
            }
            if note.note.value() <= zip317::MARGINAL_FEE
                || self.note_is_spent(note, target_height)?
                || self.note_is_pending(note, target_height, confirmations_policy)?
                || self.note_is_spendable(
                    note,
                    birthday_height,
                    target_height,
                    confirmations_policy,
                    &[],
                )?
            {
                continue;
            }

            let account = self
                .get_account(note.account_id())?
                .ok_or(Error::AccountUnknown(note.account_id()))?;
            let ufvk_present = account.ufvk().is_some();
            let nullifier_present = note.nullifier().is_some();
            let position_present = note.commitment_tree_position.is_some();
            let mined_height_present = transaction.mined_height().is_some();
            let key_scope_present = note.recipient_key_scope.is_some();
            let metadata_incomplete = !ufvk_present
                || !nullifier_present
                || !position_present
                || !mined_height_present
                || !key_scope_present;

            if metadata_incomplete {
                // Support logs omit note identifiers and amounts to avoid linking wallet activity.
                tracing::warn!(
                    account_id = *account_id,
                    diagnostic_note_index = diagnostics.incomplete_note_count + 1,
                    pool = %note.pool(),
                    is_change = note.is_change,
                    ufvk_present,
                    nullifier_present,
                    position_present,
                    mined_height_present,
                    key_scope_present,
                    "WALLET_SPENDABILITY_INCONSISTENT note diagnosis"
                );
                diagnostics.incomplete_note_count += 1;
                diagnostics.incomplete_value =
                    (diagnostics.incomplete_value + note.note.value())
                        .ok_or(zcash_protocol::value::BalanceError::Overflow)?;
            }
        }

        Ok(diagnostics)
    }

    /// To be pending a note must be:
    /// - mined, but without sufficient confirmations to be spent; or
    /// - unmined and unexpired
    pub(crate) fn note_is_pending(
        &self,
        note: &ReceivedNote,
        target_height: TargetHeight,
        confirmations_policy: ConfirmationsPolicy,
    ) -> Result<bool, Error> {
        let tx = self
            .tx_table
            .get(&note.txid())
            .ok_or_else(|| Error::TransactionNotFound(note.txid()))?;

        Ok(tx.mined_height().map_or_else(
            || {
                tx.expiry_height()
                    .iter()
                    .all(|h| *h >= BlockHeight::from(target_height))
            },
            |h| match note.recipient_key_scope {
                // If we don't know the recipient key scope, we treat the note as untrusted.
                Some(Scope::External) | None => {
                    BlockHeight::from(target_height) - h
                        < u32::from(confirmations_policy.untrusted())
                }
                Some(Scope::Internal) => {
                    BlockHeight::from(target_height) - h < u32::from(confirmations_policy.trusted())
                }
            },
        ))
    }

    pub(crate) fn summary_height(
        &self,
        min_confirmations: u32,
    ) -> Result<Option<BlockHeight>, Error> {
        let chain_tip_height = match self.chain_height()? {
            Some(height) => height,
            None => return Ok(None),
        };
        let summary_height =
            (chain_tip_height + 1).saturating_sub(std::cmp::max(min_confirmations, 1));
        Ok(Some(summary_height))
    }

    #[cfg(feature = "orchard")]
    pub(crate) fn mark_orchard_note_spent(
        &mut self,
        nf: orchard::note::Nullifier,
        txid: TxId,
    ) -> Result<(), Error> {
        let note_id = self
            .received_notes
            .iter()
            .filter(|v| v.nullifier() == Some(&Nullifier::Orchard(nf)))
            .map(|v| v.note_id())
            .next()
            .ok_or(Error::NoteNotFound)?;
        self.received_note_spends.insert_spend(note_id, txid);
        self.output_locks.remove(&note_id.into());
        Ok(())
    }

    #[cfg(feature = "orchard")]
    pub(crate) fn mark_ironwood_note_spent(
        &mut self,
        nf: orchard::note::Nullifier,
        txid: TxId,
    ) -> Result<(), Error> {
        let note_id = self
            .received_notes
            .iter()
            .find(|v| v.nullifier() == Some(&Nullifier::Ironwood(nf)))
            .map(|v| v.note_id())
            .ok_or(Error::NoteNotFound)?;
        self.received_note_spends.insert_spend(note_id, txid);
        self.output_locks.remove(&note_id.into());
        Ok(())
    }

    pub(crate) fn max_zip32_account_index(
        &self,
        seed_fingerprint: &SeedFingerprint,
    ) -> Result<Option<zip32::AccountId>, Error> {
        Ok(self
            .accounts
            .values()
            .filter_map(|a| match a.source() {
                AccountSource::Derived { derivation, .. } => {
                    if derivation.seed_fingerprint() == seed_fingerprint {
                        Some(derivation.account_index())
                    } else {
                        None
                    }
                }
                _ => None,
            })
            .max())
    }
    pub(crate) fn reconcile_indexed_spend(
        &mut self,
        nullifier: Option<Nullifier>,
        account: &AccountId,
    ) -> Result<Option<TxId>, Error> {
        let Some(&(height, index)) = nullifier.as_ref().and_then(|nf| self.nullifiers.get(nf)) else {
            return Ok(None);
        };
        let txid = *self.tx_locator.get(height, index).ok_or_else(|| Error::CorruptedData("Missing indexed shielded spend transaction".into()))?;
        self.tx_table.put_mined(txid, height, index);
        if self.tx_table.get_transaction(&txid).is_some_and(|entry| entry.raw().is_none()) {
            self.transaction_data_request_queue.queue_enhancement(&txid);
        }
        for note in &mut self.received_notes.notes {
            if note.txid == txid && note.account_id == *account {
                note.is_change = true;
            }
        }
        Ok(Some(txid))
    }

    pub(crate) fn insert_received_sapling_note(
        &mut self,
        note_id: NoteId,
        output: &WalletSaplingOutput<AccountId>,
        spent_in: Option<TxId>,
    ) {
        self.received_notes
            .insert_received_note(ReceivedNote::from_wallet_sapling_output(note_id, output));
        if let Some(spent_in) = spent_in {
            self.received_note_spends.insert_spend(note_id, spent_in);
            self.output_locks.remove(&note_id.into());
        }
    }
    #[cfg(feature = "orchard")]
    pub(crate) fn insert_received_orchard_note(
        &mut self,
        note_id: NoteId,
        output: &WalletOrchardOutput<AccountId>,
        spent_in: Option<TxId>,
    ) {
        self.received_notes
            .insert_received_note(ReceivedNote::from_wallet_orchard_output(note_id, output));
        if let Some(spent_in) = spent_in {
            self.received_note_spends.insert_spend(note_id, spent_in);
            self.output_locks.remove(&note_id.into());
        }
    }
    #[cfg(feature = "orchard")]
    pub(crate) fn insert_received_ironwood_note(
        &mut self,
        note_id: NoteId,
        output: &WalletIronwoodOutput<AccountId>,
        spent_in: Option<TxId>,
    ) {
        self.received_notes
            .insert_received_note(ReceivedNote::from_wallet_ironwood_output(note_id, output));
        if let Some(spent_in) = spent_in {
            self.received_note_spends.insert_spend(note_id, spent_in);
            self.output_locks.remove(&note_id.into());
        }
    }
    pub(crate) fn insert_sapling_nullifier_map(
        &mut self,
        block_height: BlockHeight,
        new_entries: &[(TxIndex, TxId, Vec<sapling::Nullifier>)],
    ) -> Result<(), Error> {
        for (tx_index, txid, nullifiers) in new_entries {
            for nf in nullifiers.iter() {
                self.nullifiers
                    .insert(block_height, u32::from(*tx_index), Nullifier::Sapling(*nf));
            }
            match self.tx_locator.entry((block_height, u32::from(*tx_index))) {
                Entry::Occupied(x) => {
                    if txid == x.get() {
                        // This is a duplicate entry
                        continue;
                    } else {
                        return Err(Error::ConflictingTxLocator);
                    }
                }
                Entry::Vacant(entry) => {
                    entry.insert(*txid);
                }
            }
        }
        Ok(())
    }

    #[cfg(feature = "orchard")]
    pub(crate) fn insert_orchard_nullifier_map(
        &mut self,
        block_height: BlockHeight,
        new_entries: &[(TxIndex, TxId, Vec<orchard::note::Nullifier>)],
    ) -> Result<(), Error> {
        for (tx_index, txid, nullifiers) in new_entries {
            for nf in nullifiers.iter() {
                self.nullifiers
                    .insert(block_height, u32::from(*tx_index), Nullifier::Orchard(*nf));
            }
            match self.tx_locator.entry((block_height, u32::from(*tx_index))) {
                Entry::Occupied(x) => {
                    if txid == x.get() {
                        // This is a duplicate entry
                        continue;
                    } else {
                        return Err(Error::ConflictingTxLocator);
                    }
                }
                Entry::Vacant(entry) => {
                    entry.insert(*txid);
                }
            }
        }
        Ok(())
    }

    #[cfg(feature = "orchard")]
    pub(crate) fn insert_ironwood_nullifier_map(
        &mut self,
        block_height: BlockHeight,
        new_entries: &[(TxIndex, TxId, Vec<orchard::note::Nullifier>)],
    ) -> Result<(), Error> {
        for (tx_index, txid, nullifiers) in new_entries {
            for nf in nullifiers {
                self.nullifiers.insert(
                    block_height,
                    u32::from(*tx_index),
                    Nullifier::Ironwood(*nf),
                );
            }
            match self.tx_locator.entry((block_height, u32::from(*tx_index))) {
                Entry::Occupied(x) if txid == x.get() => {}
                Entry::Occupied(_) => return Err(Error::ConflictingTxLocator),
                Entry::Vacant(entry) => {
                    entry.insert(*txid);
                }
            }
        }
        Ok(())
    }

    pub(crate) fn block_height_extrema(&self) -> Option<RangeInclusive<BlockHeight>> {
        let (min, max) = self.blocks.keys().fold((None, None), |(min, max), height| {
            (
                Some(min.map_or(height, |min| std::cmp::min(min, height))),
                Some(max.map_or(height, |max| std::cmp::max(max, height))),
            )
        });
        if let (Some(min), Some(max)) = (min, max) {
            Some(*min..=*max)
        } else {
            None
        }
    }

    pub(crate) fn sapling_tip_shard_end_height(&self) -> Option<BlockHeight> {
        self.sapling_tree_shard_end_heights.values().max().copied()
    }

    #[cfg(feature = "orchard")]
    pub(crate) fn orchard_tip_shard_end_height(&self) -> Option<BlockHeight> {
        self.orchard_tree_shard_end_heights.values().max().copied()
    }

    #[cfg(feature = "orchard")]
    pub(crate) fn ironwood_tip_shard_end_height(&self) -> Option<BlockHeight> {
        self.ironwood_tree_shard_end_heights.values().max().copied()
    }

    pub(crate) fn get_sapling_max_checkpointed_height(
        &self,
        chain_tip_height: BlockHeight,
        min_confirmations: NonZeroU32,
    ) -> Result<Option<BlockHeight>, Error> {
        let max_checkpoint_height =
            u32::from(chain_tip_height).saturating_sub(u32::from(min_confirmations) - 1);
        // scan backward and find the first checkpoint that matches a blockheight prior to max_checkpoint_height
        for height in (0..=max_checkpoint_height).rev() {
            let height = BlockHeight::from_u32(height);
            if self.sapling_tree.store().get_checkpoint(&height)?.is_some() {
                return Ok(Some(height));
            }
        }
        Ok(None)
    }

    #[cfg(feature = "orchard")]
    pub(crate) fn get_orchard_max_checkpointed_height(
        &self,
        chain_tip_height: BlockHeight,
        min_confirmations: NonZeroU32,
    ) -> Result<Option<BlockHeight>, Error> {
        let max_checkpoint_height =
            u32::from(chain_tip_height).saturating_sub(u32::from(min_confirmations) - 1);
        // scan backward and find the first checkpoint that matches a blockheight prior to max_checkpoint_height
        for height in (0..=max_checkpoint_height).rev() {
            let height = BlockHeight::from_u32(height);
            if self.orchard_tree.store().get_checkpoint(&height)?.is_some() {
                return Ok(Some(height));
            }
        }
        Ok(None)
    }

    #[cfg(feature = "orchard")]
    pub(crate) fn get_ironwood_max_checkpointed_height(
        &self,
        chain_tip_height: BlockHeight,
        min_confirmations: NonZeroU32,
    ) -> Result<Option<BlockHeight>, Error> {
        let max_checkpoint_height =
            u32::from(chain_tip_height).saturating_sub(u32::from(min_confirmations) - 1);
        for height in (0..=max_checkpoint_height).rev() {
            let height = BlockHeight::from_u32(height);
            if self
                .ironwood_tree
                .store()
                .get_checkpoint(&height)?
                .is_some()
            {
                return Ok(Some(height));
            }
        }
        Ok(None)
    }

    /// Returns a recent Ironwood anchor for an output-only transaction.
    #[cfg(feature = "orchard")]
    pub fn ironwood_output_anchor(&self, tip: BlockHeight) -> Result<Option<[u8; 32]>, Error> {
        let Some(scanned) = self.block_max_scanned()? else {
            return Ok(None);
        };
        let height = scanned.block_height();
        if height > tip {
            return Ok(None);
        }
        Ok(self.ironwood_tree.root_at_checkpoint_id(&height)?.map(|root| root.to_bytes()))
    }

    /// Returns the public Bonsai receivers provisioned for this account.
    pub fn bonsai_receivers(&self, account: AccountId) -> Result<&BTreeMap<u32, String>, Error> {
        Ok(&self.accounts.get(account).ok_or(Error::AccountUnknown(account))?.bonsai_receivers)
    }

    /// Stores public Bonsai receivers without changing an already-issued index.
    pub fn put_bonsai_receivers(&mut self, account: AccountId, receivers: BTreeMap<u32, String>) -> Result<(), Error> {
        let account = self.accounts.get_mut(account).ok_or(Error::AccountUnknown(account))?;
        if receivers.iter().any(|(index, address)| account.bonsai_receivers.get(index).is_some_and(|stored| stored != address)) {
            return Err(Error::CorruptedData("Bonsai receiver changed for an issued key index".into()));
        }
        account.bonsai_receivers.extend(receivers);
        Ok(())
    }

    /// Whether a PQ output is change from a payment created by this wallet.
    ///
    /// Requires a local transaction with PQ inputs and a recorded recipient.
    /// Explicit payments, including payments to another wallet receiver, are
    /// excluded. Transactions recovered from chain history alone are untrusted.
    ///
    /// Returns an error if the stored transaction cannot be decoded.
    #[cfg(feature = "transparent-inputs")]
    pub fn is_local_pq_change(&self, outpoint: &OutPoint) -> Result<bool, Error> {
        use crate::types::notes::SentNoteId;

        let txid = TxId::from_bytes(*outpoint.hash());
        if !self.tx_table.get(&txid).is_some_and(|entry| entry.created_locally())
            || self.sent_notes.contains_key(&SentNoteId::Transparent {
                txid,
                output_index: outpoint.n(),
            })
            || !self.sent_notes.keys().any(|id| id.txid() == &txid)
        {
            return Ok(false);
        }

        let Some(tx) = self.get_transaction(txid)? else {
            return Ok(false);
        };
        Ok(tx.transparent_bundle().is_some_and(|bundle| {
            !bundle.pq_inputs().is_empty()
                && (outpoint.n() as usize)
                    .checked_sub(bundle.vout().len())
                    .is_some_and(|index| index < bundle.pq_outputs().len())
        }))
    }

    /// Returns PQ outpoints reserved by locally created transactions at the target height.
    #[cfg(feature = "transparent-inputs")]
    pub fn occupied_pq_outpoints(
        &self,
        target: BlockHeight,
    ) -> Result<std::collections::HashSet<OutPoint>, Error> {
        use zcash_primitives::transaction::{Transaction, TxVersion};
        use zcash_protocol::consensus::BranchId;

        let mut occupied = std::collections::HashSet::new();
        for entry in self.tx_table.values().filter(|entry| entry.created_locally()) {
            if entry.mined_height().is_none()
                && (entry.pq_submission == PqSubmission::Rejected
                    || entry.expiry_height().is_some_and(|expiry| expiry < target))
            {
                continue;
            }
            let Some(raw) = entry.raw() else { continue };
            // Only v7 transactions can spend these inputs.
            if TxVersion::read(raw).map_err(Error::Io)? != TxVersion::V7 {
                continue;
            }
            let tx = Transaction::read(raw, BranchId::Nu8).map_err(Error::Io)?;
            if let Some(bundle) = tx.transparent_bundle() {
                occupied.extend(bundle.pq_inputs().iter().map(|input| input.prevout().clone()));
            }
        }
        Ok(occupied)
    }

    /// Checks the persisted transaction table before reusing a Bonsai input.
    #[cfg(feature = "transparent-inputs")]
    pub fn ensure_pq_inputs_available(
        &self,
        inputs: &std::collections::HashSet<OutPoint>,
        target: BlockHeight,
    ) -> Result<(), Error> {
        if !self.occupied_pq_outpoints(target)?.is_disjoint(inputs) {
            return Err(Error::Other("Bonsai input is already spent by a wallet transaction".into()));
        }
        Ok(())
    }

    /// Claims a PQ transaction's first submission in this process. A recovered or overlapping
    /// submission cannot establish that no earlier attempt reached the network.
    pub fn begin_pq_submission(&mut self, txid: TxId) -> Result<bool, Error> {
        let entry = self.tx_table._get_mut(&txid).ok_or(Error::TransactionNotFound(txid))?;
        match entry.pq_submission {
            PqSubmission::Unattempted => {
                entry.pq_submission = PqSubmission::FirstInFlight;
                Ok(true)
            }
            PqSubmission::FirstInFlight => {
                entry.pq_submission = PqSubmission::Retained;
                Ok(false)
            }
            PqSubmission::Retained => Ok(false),
            PqSubmission::Rejected => Err(Error::Other("The Bonsai transaction was rejected; request a new quote".into())),
        }
    }

    /// Records whether the first submission was definitively rejected, provided no other
    /// submission or positive chain observation superseded it.
    pub fn finish_pq_submission(&mut self, txid: TxId, rejected: bool) {
        if let Some(entry) = self.tx_table._get_mut(&txid)
            && entry.pq_submission == PqSubmission::FirstInFlight
        {
            entry.pq_submission = if rejected { PqSubmission::Rejected } else { PqSubmission::Retained };
        }
    }

    /// Get the unscanned ranges from the scan queue and their corresponding tree indices.
    /// This can be used to determine if a note is in an unscanned range and therefore not spendable
    pub(crate) fn unscanned_ranges(
        &self,
        pool: ShieldedPool,
    ) -> Vec<(BlockHeight, BlockHeight, Option<Position>, Option<Position>)> {
        self.scan_queue
            .iter()
            .filter(|(_, _, priority)| priority > &ScanPriority::Scanned)
            .map(|(start, end, _)| {
                (
                    *start,
                    *end,
                    self.first_subtree_for_height(pool, start)
                        .map(|a| a.position_range_start()),
                    self.last_subtree_for_height(pool, end)
                        .map(|a| a.position_range_end()),
                )
            })
            .collect()
    }

    /// Return the last subtree in the selected tree that ended at the given block height.
    pub(crate) fn last_subtree_for_height(
        &self,
        pool: ShieldedPool,
        height: &BlockHeight,
    ) -> Option<Address> {
        let shard_end_heights = match pool {
            ShieldedPool::Sapling => &self.sapling_tree_shard_end_heights,
            #[cfg(feature = "orchard")]
            ShieldedPool::Orchard => &self.orchard_tree_shard_end_heights,
            #[cfg(feature = "orchard")]
            ShieldedPool::Ironwood => &self.ironwood_tree_shard_end_heights,
            #[cfg(not(feature = "orchard"))]
            ShieldedPool::Orchard | ShieldedPool::Ironwood => return None,
        };

        shard_end_heights
            .iter()
            .filter(|(_, h)| *h == height)
            .map(|(a, _)| *a)
            .max()
    }

    /// Return the first subtree in the selected tree for the given block height.
    pub(crate) fn first_subtree_for_height(
        &self,
        pool: ShieldedPool,
        height: &BlockHeight,
    ) -> Option<Address> {
        // The first subtree is the last subtree for the previous height
        self.last_subtree_for_height(pool, &height.saturating_sub(1))
    }

    /// Makes the required changes to the scan queue to reflect the completion of a scan
    pub(crate) fn scan_complete(
        &mut self,
        range: Range<BlockHeight>,
        wallet_note_positions: &[(ShieldedPool, Position)],
    ) -> Result<(), Error> {
        let wallet_birthday = self.get_wallet_birthday()?;

        // Determine the range of block heights for which we will be updating the scan queue.
        let extended_range = {
            // If notes have been detected in the scan, we need to extend any adjacent un-scanned
            // ranges starting from the wallet birthday to include the blocks needed to complete
            // the note commitment tree subtrees containing the positions of the discovered notes.
            // We will query by subtree index to find these bounds.
            let mut required_sapling_subtrees = BTreeSet::new();
            #[cfg(feature = "orchard")]
            let mut required_orchard_subtrees = BTreeSet::new();
            #[cfg(feature = "orchard")]
            let mut required_ironwood_subtrees = BTreeSet::new();
            for (protocol, position) in wallet_note_positions {
                match protocol {
                    ShieldedPool::Sapling => {
                        required_sapling_subtrees.insert(
                            Address::above_position(SAPLING_SHARD_HEIGHT.into(), *position).index(),
                        );
                    }
                    ShieldedPool::Orchard => {
                        #[cfg(feature = "orchard")]
                        required_orchard_subtrees.insert(
                            Address::above_position(ORCHARD_SHARD_HEIGHT.into(), *position).index(),
                        );

                        #[cfg(not(feature = "orchard"))]
                        return Err(Error::OrchardNotEnabled);
                    }
                    ShieldedPool::Ironwood => {
                        #[cfg(feature = "orchard")]
                        required_ironwood_subtrees.insert(
                            Address::above_position(ORCHARD_SHARD_HEIGHT.into(), *position).index(),
                        );

                        #[cfg(not(feature = "orchard"))]
                        return Err(Error::OrchardNotEnabled);
                    }
                }
            }

            let extended_range = self.extend_range(
                &ShieldedPool::Sapling,
                &range,
                required_sapling_subtrees,
                self.params.activation_height(NetworkUpgrade::Sapling),
                wallet_birthday,
            )?;

            #[cfg(feature = "orchard")]
            let extended_range = self
                .extend_range(
                    &ShieldedPool::Orchard,
                    extended_range.as_ref().unwrap_or(&range),
                    required_orchard_subtrees,
                    self.params.activation_height(NetworkUpgrade::Nu5),
                    wallet_birthday,
                )?
                .or(extended_range);

            #[cfg(feature = "orchard")]
            let extended_range = self
                .extend_range(
                    &ShieldedPool::Ironwood,
                    extended_range.as_ref().unwrap_or(&range),
                    required_ironwood_subtrees,
                    self.params.activation_height(NetworkUpgrade::Nu6_3),
                    wallet_birthday,
                )?
                .or(extended_range);

            #[allow(clippy::let_and_return)]
            extended_range
        };

        let query_range = extended_range.clone().unwrap_or_else(|| range.clone());

        let scanned = ScanRange::from_parts(range.clone(), ScanPriority::Scanned);

        // If any of the extended range actually extends beyond the scanned range, we need to
        // scan that extension in order to make the found note(s) spendable. We need to avoid
        // creating empty ranges here, as that acts as an optimization barrier preventing
        // `SpanningTree` from merging non-empty scanned ranges on either side.
        let extended_before = extended_range
            .as_ref()
            .map(|extended| {
                ScanRange::from_parts(extended.start..range.start, ScanPriority::FoundNote)
            })
            .filter(|range| !range.is_empty());
        let extended_after = extended_range
            .map(|extended| ScanRange::from_parts(range.end..extended.end, ScanPriority::FoundNote))
            .filter(|range| !range.is_empty());

        let replacement = Some(scanned)
            .into_iter()
            .chain(extended_before)
            .chain(extended_after);

        self.scan_queue
            .replace_queue_entries(&query_range, replacement, false)
    }

    // Given a range of block heights, extend the range to include the subtrees containing the
    // given subtree indices, bounded by the wallet birthday and the fallback start height.
    fn extend_range(
        &self,
        pool: &ShieldedPool,
        range: &Range<BlockHeight>,
        required_subtree_indices: BTreeSet<u64>,
        fallback_start_height: Option<BlockHeight>,
        birthday_height: Option<BlockHeight>,
    ) -> Result<Option<Range<BlockHeight>>, Error> {
        // we'll either have both min and max bounds, or we'll have neither
        let subtree_index_bounds = required_subtree_indices
            .iter()
            .min()
            .zip(required_subtree_indices.iter().max());

        let shard_end = |index| -> Result<_, Error> {
            match pool {
                ShieldedPool::Sapling => Ok(self
                    .sapling_tree_shard_end_heights
                    .get(&Address::from_parts(SAPLING_SHARD_HEIGHT.into(), index))
                    .cloned()),
                ShieldedPool::Orchard => {
                    #[cfg(feature = "orchard")]
                    {
                        Ok(self
                            .orchard_tree_shard_end_heights
                            .get(&Address::from_parts(ORCHARD_SHARD_HEIGHT.into(), index))
                            .cloned())
                    }
                    #[cfg(not(feature = "orchard"))]
                    panic!("Unsupported pool")
                }
                ShieldedPool::Ironwood => {
                    #[cfg(feature = "orchard")]
                    {
                        Ok(self
                            .ironwood_tree_shard_end_heights
                            .get(&Address::from_parts(ORCHARD_SHARD_HEIGHT.into(), index))
                            .cloned())
                    }
                    #[cfg(not(feature = "orchard"))]
                    panic!("Unsupported pool")
                }
            }
        };

        // If no notes belonging to the wallet were found, we don't need to extend the scanning
        // range suggestions to include the associated subtrees, and our bounds are just the
        // scanned range. Otherwise, ensure that all shard ranges starting from the wallet
        // birthday are included.
        subtree_index_bounds
            .map(|(min_idx, max_idx)| {
                let range_min = if *min_idx > 0 {
                    // get the block height of the end of the previous shard
                    shard_end(*min_idx - 1)?
                } else {
                    // our lower bound is going to be the fallback height
                    fallback_start_height
                };

                // bound the minimum to the wallet birthday
                let range_min =
                    range_min.map(|h| birthday_height.map_or(h, |b| std::cmp::max(b, h)));

                // Get the block height for the end of the current shard, and make it an
                // exclusive end bound.
                let range_max = shard_end(*max_idx)?.map(|end| end + 1);

                Ok(Range {
                    start: range.start.min(range_min.unwrap_or(range.start)),
                    end: range.end.max(range_max.unwrap_or(range.end)),
                })
            })
            .transpose()
    }

    pub(crate) fn get_sent_notes(&self) -> &SentNoteTable {
        &self.sent_notes
    }

    pub(crate) fn sapling_scan_progress(
        &self,
        birthday_height: &BlockHeight,
        fully_scanned_height: &BlockHeight,
        chain_tip_height: &BlockHeight,
    ) -> Result<Option<Ratio<u64>>, Error> {
        if fully_scanned_height == chain_tip_height {
            let outputs_sum = self
                .blocks
                .iter()
                .filter(|(height, _)| height >= &birthday_height)
                .fold(0, |sum, (_, block)| {
                    sum + block.sapling_output_count.unwrap_or(0)
                });
            Ok(Some(Ratio::new(outputs_sum as u64, outputs_sum as u64)))
        } else {
            // Get the starting note commitment tree size from the wallet birthday, or failing that
            // from the blocks table.
            let start_size = self
                .accounts
                .values()
                .filter_map(|account| {
                    if account.birthday().height() == *birthday_height {
                        Some(account.birthday().sapling_frontier().tree_size())
                    } else {
                        None
                    }
                })
                .next()
                .or_else(|| {
                    self.blocks
                        .iter()
                        .filter(|(height, _)| height <= &birthday_height)
                        .map(|(_, block)| {
                            (block.sapling_commitment_tree_size.unwrap_or(0)
                                - block.sapling_output_count.unwrap_or(0))
                                as u64
                        })
                        .max()
                });

            // Compute the total blocks scanned so far above the starting height
            let scanned_count = self
                .blocks
                .iter()
                .filter(|(height, _)| height > &birthday_height)
                .fold(0_u64, |acc, (_, block)| {
                    acc + block.sapling_output_count.unwrap_or(0) as u64
                });

            // We don't have complete information on how many outputs will exist in the shard at
            // the chain tip without having scanned the chain tip block, so we overestimate by
            // computing the maximum possible number of notes directly from the shard indices.
            //
            // TODO: it would be nice to be able to reliably have the size of the commitment tree
            // at the chain tip without having to have scanned that block.

            let shard_index_iter = self
                .sapling_tree_shard_end_heights
                .iter()
                .filter(|(_, height)| height > &birthday_height)
                .map(|(address, _)| address.index());

            let min_idx = shard_index_iter.clone().min().unwrap_or(0);
            let max_idx = shard_index_iter.max().unwrap_or(0);

            let min_tree_size = Some(min_idx << SAPLING_SHARD_HEIGHT);
            let max_tree_size = Some((max_idx + 1) << SAPLING_SHARD_HEIGHT);

            Ok(start_size.or(min_tree_size).zip(max_tree_size).and_then(
                |(min_tree_size, max_tree_size)| {
                    max_tree_size
                        .checked_sub(min_tree_size)
                        .map(|tree_size| Ratio::new(scanned_count, tree_size))
                },
            ))
        }
    }

    #[cfg(feature = "orchard")]
    pub(crate) fn orchard_scan_progress(
        &self,
        birthday_height: &BlockHeight,
        fully_scanned_height: &BlockHeight,
        chain_tip_height: &BlockHeight,
    ) -> Result<Option<Ratio<u64>>, Error> {
        if fully_scanned_height == chain_tip_height {
            let outputs_sum = self
                .blocks
                .iter()
                .filter(|(height, _)| height >= &birthday_height)
                .fold(0, |sum, (_, block)| {
                    sum + block.orchard_action_count.unwrap_or(0)
                });
            Ok(Some(Ratio::new(outputs_sum as u64, outputs_sum as u64)))
        } else {
            // Get the starting note commitment tree size from the wallet birthday, or failing that
            // from the blocks table.
            let start_size = self
                .accounts
                .values()
                .filter_map(|account| {
                    if account.birthday().height() == *birthday_height {
                        Some(account.birthday().orchard_frontier().tree_size())
                    } else {
                        None
                    }
                })
                .next()
                .or_else(|| {
                    self.blocks
                        .iter()
                        .filter(|(height, _)| height <= &birthday_height)
                        .map(|(_, block)| {
                            (block.orchard_commitment_tree_size.unwrap_or(0)
                                - block.orchard_action_count.unwrap_or(0))
                                as u64
                        })
                        .max()
                });

            // Compute the total blocks scanned so far above the starting height
            let scanned_count = self
                .blocks
                .iter()
                .filter(|(height, _)| height > &birthday_height)
                .fold(0_u64, |acc, (_, block)| {
                    acc + block.orchard_action_count.unwrap_or(0) as u64
                });

            // We don't have complete information on how many outputs will exist in the shard at
            // the chain tip without having scanned the chain tip block, so we overestimate by
            // computing the maximum possible number of notes directly from the shard indices.
            //
            // TODO: it would be nice to be able to reliably have the size of the commitment tree
            // at the chain tip without having to have scanned that block.

            let shard_index_iter = self
                .orchard_tree_shard_end_heights
                .iter()
                .filter(|(_, height)| height > &birthday_height)
                .map(|(address, _)| address.index());

            let min_idx = shard_index_iter.clone().min().unwrap_or(0);
            let max_idx = shard_index_iter.max().unwrap_or(0);

            let min_tree_size = Some(min_idx << ORCHARD_SHARD_HEIGHT);
            let max_tree_size = Some((max_idx + 1) << ORCHARD_SHARD_HEIGHT);

            Ok(start_size.or(min_tree_size).zip(max_tree_size).and_then(
                |(min_tree_size, max_tree_size)| {
                    max_tree_size
                        .checked_sub(min_tree_size)
                        .map(|tree_size| Ratio::new(scanned_count, tree_size))
                },
            ))
        }
    }

    #[cfg(feature = "orchard")]
    pub(crate) fn ironwood_scan_progress(
        &self,
        birthday_height: &BlockHeight,
        fully_scanned_height: &BlockHeight,
        chain_tip_height: &BlockHeight,
    ) -> Result<Option<Ratio<u64>>, Error> {
        if fully_scanned_height == chain_tip_height {
            let actions_sum = self
                .blocks
                .iter()
                .filter(|(height, _)| height >= &birthday_height)
                .fold(0, |sum, (_, block)| {
                    sum + block.ironwood_action_count.unwrap_or(0)
                });
            Ok(Some(Ratio::new(actions_sum as u64, actions_sum as u64)))
        } else {
            let start_size = self
                .accounts
                .values()
                .find_map(|account| {
                    (account.birthday().height() == *birthday_height).then(|| {
                        account
                            .birthday()
                            .prior_chain_state()
                            .final_ironwood_tree()
                            .tree_size()
                    })
                })
                .or_else(|| {
                    self.blocks
                        .iter()
                        .filter(|(height, _)| height <= &birthday_height)
                        .map(|(_, block)| {
                            (block.ironwood_commitment_tree_size.unwrap_or(0)
                                - block.ironwood_action_count.unwrap_or(0))
                                as u64
                        })
                        .max()
                });

            let scanned_count = self
                .blocks
                .iter()
                .filter(|(height, _)| height > &birthday_height)
                .fold(0_u64, |acc, (_, block)| {
                    acc + block.ironwood_action_count.unwrap_or(0) as u64
                });

            let shard_index_iter = self
                .ironwood_tree_shard_end_heights
                .iter()
                .filter(|(_, height)| height > &birthday_height)
                .map(|(address, _)| address.index());
            let min_idx = shard_index_iter.clone().min().unwrap_or(0);
            let max_idx = shard_index_iter.max().unwrap_or(0);
            let min_tree_size = Some(min_idx << ORCHARD_SHARD_HEIGHT);
            let max_tree_size = Some((max_idx + 1) << ORCHARD_SHARD_HEIGHT);

            Ok(start_size.or(min_tree_size).zip(max_tree_size).and_then(
                |(min_tree_size, max_tree_size)| {
                    max_tree_size
                        .checked_sub(min_tree_size)
                        .map(|tree_size| Ratio::new(scanned_count, tree_size))
                },
            ))
        }
    }

    #[cfg(feature = "transparent-inputs")]
    pub(crate) fn find_account_for_transparent_address(
        &self,
        address: &TransparentAddress,
    ) -> Result<Option<AccountId>, Error> {
        self.accounts.find_account_for_transparent_address(address)
    }

    pub(crate) fn mark_transparent_output_spent(
        &mut self,
        spent_in_tx: &TxId,
        outpoint: &OutPoint,
    ) -> Result<bool, Error> {
        // TODO: Remove it from the search queue

        let known_output = self.transparent_received_outputs.contains_key(outpoint);

        if known_output {
            self.output_locks.remove(&OutputRef::new(
                TxId::from_bytes(*outpoint.hash()),
                zcash_protocol::PoolType::Transparent,
                outpoint.n(),
            ));
            self.transparent_received_output_spends
                .insert(outpoint.clone(), *spent_in_tx);
            self.transparent_spend_map.remove(spent_in_tx, outpoint);
        } else {
            self.transparent_spend_map
                .insert(*spent_in_tx, outpoint.clone());
        }

        Ok(known_output)
    }

    #[cfg(feature = "transparent-inputs")]
    pub(crate) fn put_transparent_output(
        &mut self,
        output: &WalletTransparentOutput<AccountId>,
        receiving_account: &AccountId,
        known_unspent: bool,
    ) -> Result<OutPoint, Error> {
        use crate::types::transparent::ReceivedTransparentOutput;

        let address = output.recipient_address();
        let key_scope = self
            .accounts
            .get(*receiving_account)
            .ok_or(Error::AccountUnknown(*receiving_account))?
            .transparent_key_scope_for_address(address)?
            .ok_or(Error::AddressNotRecognized(*address))?;
        if key_scope == TransparentKeyScope::INTERNAL {
            let height = output
                .mined_height()
                .or(self.chain_height()?)
                .unwrap_or(self.get_account_birthday(*receiving_account)?);
            self.accounts
                .get_mut(*receiving_account)
                .ok_or(Error::AccountUnknown(*receiving_account))?
                .mark_internal_address_seen(address, height);
        }
        // get the block height of the block that mined the output only if we have it in the block table
        // otherwise return None
        let block = output
            .mined_height()
            .and_then(|h| self.blocks.get(&h).map(|b| b.height));
        let txid = TxId::from_bytes(output.outpoint().hash().to_vec().try_into().unwrap());

        // insert a new tx into the transactions table for the one that spent this output. If there is already one then do an update
        self.tx_table
            .put_tx_partial(&txid, &block, output.mined_height());
        // A transaction discovered this way has no data of its own yet, so its enhancement is
        // queued here rather than derived from "raw data is missing" at read time: a request that
        // only exists as a derivation disappears the moment a half-finished store writes the raw
        // data, and then nothing retries it.
        if self
            .tx_table
            .get(&txid)
            .is_none_or(|entry| entry.raw().is_none())
        {
            self.transaction_data_request_queue.queue_enhancement(&txid);
        }

        // look for a spent_height for this output by querying transparent_received_output_spends.
        // If there isn't one then return None (this is an unspent output)
        // otherwise return the height found by joining on the tx table
        let spent_height = self
            .transparent_received_output_spends
            .get(output.outpoint())
            .and_then(|txid| {
                self.tx_table
                    .tx_status(txid)
                    .and_then(|status| match status {
                        TransactionStatus::Mined(height) => Some(height),
                        _ => None,
                    })
            });

        // The max observed unspent height is either the spending transaction's mined height - 1, or
        // the current chain tip height if the UTXO was received via a path that confirmed that it was
        // unspent, such as by querying the UTXO set of the network.
        let max_observed_unspent = match spent_height {
            Some(h) => Some(h - 1),
            None => {
                if known_unspent {
                    self.chain_height()?
                } else {
                    None
                }
            }
        };

        // insert into transparent_received_outputs table. Update if it exists
        #[allow(clippy::diverging_sub_expression)] // FIXME
        match self
            .transparent_received_outputs
            .entry(output.outpoint().clone())
        {
            Entry::Occupied(mut entry) => {
                entry.get_mut().transaction_id = txid;
                entry.get_mut().address = *address;
                entry.get_mut().account_id = *receiving_account;
                entry.get_mut().txout = output.txout().clone();
            }
            Entry::Vacant(entry) => {
                entry.insert(ReceivedTransparentOutput::new(
                    txid,
                    *receiving_account,
                    *address,
                    key_scope,
                    output.txout().clone(),
                    max_observed_unspent.unwrap_or(BlockHeight::from(0)),
                ));
            }
        }

        // look in transparent_spend_map for a record of the output already having been spent, then mark it as spent using the
        // stored reference to the spending transaction.
        if let Some(spending_txid) = self
            .transparent_spend_map
            .spending_txid_for_outpoint(output.outpoint())
        {
            self.transparent_received_output_spends
                .insert(output.outpoint().clone(), spending_txid);
            self.transparent_spend_map
                .remove(&spending_txid, output.outpoint());
        }

        self.ensure_internal_address_gaps()?;
        Ok(output.outpoint().clone())
    }

    pub fn get_transaction_history(&self, account_id: AccountId) -> Vec<TransactionHistoryEntry> {
        let mut entries: Vec<TransactionHistoryEntry> = Vec::new();
        let chain_height = self.chain_height().ok().flatten();

        for (txid, tx_entry) in self.tx_table.iter() {
            let mined_height = tx_entry.mined_height();
            let block_time = mined_height
                .and_then(|h| self.blocks.get(&h))
                .map(|b| b.block_time);

            let received_zatoshis: i64 = self
                .received_notes
                .iter()
                .filter(|n| n.txid() == *txid && n.account_id() == account_id && !n.is_change)
                .map(|n| n.note.value().into_u64() as i64)
                .sum();

            let sent_zatoshis: i64 = self
                .sent_notes
                .iter()
                .filter(|(note_id, note)| {
                    *note_id.txid() == *txid && note.from_account_id == account_id
                })
                .map(|(_, note)| note.value.into_u64() as i64)
                .sum();

            let change_zatoshis: i64 = self
                .received_notes
                .iter()
                .filter(|n| n.txid() == *txid && n.account_id() == account_id && n.is_change)
                .map(|n| n.note.value().into_u64() as i64)
                .sum();

            let spent_input_zatoshis: i64 = self
                .received_note_spends
                .iter()
                .filter(|(_, spend_txid)| **spend_txid == *txid)
                .filter_map(|(note_id, _)| {
                    self.received_notes
                        .iter()
                        .find(|n| n.note_id() == *note_id && n.account_id() == account_id)
                        .map(|n| n.note.value().into_u64() as i64)
                })
                .sum();

            let transparent_spent_zatoshis = transparent_spent_zatoshis_for_account(
                &self.transparent_received_outputs,
                &self.transparent_received_output_spends,
                *txid,
                account_id,
            );

            if received_zatoshis == 0
                && sent_zatoshis == 0
                && change_zatoshis == 0
                && spent_input_zatoshis == 0
            {
                continue;
            }

            let fee_zatoshis = tx_entry.fee().map(|f| f.into_u64() as i64);

            let (kind, amount_zatoshis) = classify_transaction_history_entry(
                received_zatoshis,
                sent_zatoshis,
                change_zatoshis,
                spent_input_zatoshis,
                transparent_spent_zatoshis,
                fee_zatoshis,
            );

            let status = match tx_entry.status() {
                TransactionStatus::Mined(_) => "mined".to_string(),
                TransactionStatus::NotInMainChain => match (tx_entry.expiry_height(), chain_height)
                {
                    (Some(expiry_height), Some(chain_height)) if expiry_height <= chain_height => {
                        "expired".to_string()
                    }
                    _ => "pending".to_string(),
                },
                TransactionStatus::TxidNotRecognized => "unknown".to_string(),
            };

            let memo = self
                .received_notes
                .iter()
                .filter(|n| n.txid() == *txid && n.account_id() == account_id && !n.is_change)
                .find_map(|n| crate::memo::memo_text(&n.memo))
                .or_else(|| {
                    self.sent_notes
                        .iter()
                        .filter(|(note_id, note)| {
                            note_id.txid() == txid && note.from_account_id == account_id
                        })
                        .find_map(|(_, note)| crate::memo::memo_text(&note.memo))
                });

            entries.push(TransactionHistoryEntry {
                txid: txid.as_ref().to_vec(),
                kind: kind.to_string(),
                amount_zatoshis: amount_zatoshis.unsigned_abs(),
                fee_zatoshis: fee_zatoshis.map(|f| f.unsigned_abs()),
                mined_height: mined_height.map(u32::from),
                expiry_height: tx_entry.expiry_height().map(u32::from),
                status,
                timestamp: block_time.map(u64::from),
                memo,
            });
        }

        entries.sort_by(|a, b| {
            b.mined_height
                .unwrap_or(u32::MAX)
                .cmp(&a.mined_height.unwrap_or(u32::MAX))
        });

        entries
    }

    #[cfg(feature = "transparent-inputs")]
    pub(crate) fn get_known_ephemeral_addresses(
        &self,
        account_id: AccountId,
        index_range: Option<Range<NonHardenedChildIndex>>,
    ) -> Result<Vec<(TransparentAddress, TransparentAddressMetadata)>, Error> {
        Ok(self
            .accounts
            .get(account_id)
            .map(Account::ephemeral_addresses)
            .unwrap_or_else(|| Ok(vec![]))?
            .into_iter()
            .filter(|(_addr, meta)| {
                index_range
                    .as_ref()
                    .is_none_or(|range| meta.address_index().is_some_and(|i| range.contains(&i)))
            })
            .collect::<Vec<_>>())
    }
}

#[derive(Debug, Clone, serde::Serialize)]
pub struct TransactionHistoryEntry {
    pub txid: Vec<u8>,
    pub kind: String,
    pub amount_zatoshis: u64,
    pub fee_zatoshis: Option<u64>,
    pub mined_height: Option<u32>,
    pub expiry_height: Option<u32>,
    pub status: String,
    pub timestamp: Option<u64>,
    pub memo: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::transparent::ReceivedTransparentOutput;
    use zcash_address::ZcashAddress;
    use zcash_client_backend::wallet::{Recipient, WalletTx};
    use zcash_protocol::{PoolType, memo::Memo, value::Zatoshis};

    #[cfg(feature = "orchard")]
    #[test]
    fn spendability_diagnostics_exclude_expired_notes_but_never_select_incomplete_notes() {
        use crate::{MemBlockCache, testing::TestMemDbFactory};
        use zcash_client_backend::data_api::testing::{
            TestBuilder, orchard::OrchardPoolTester, pool::dsl::TestDsl,
        };
        use zcash_primitives::block::BlockHash;

        let mut state = TestDsl::from(
            TestBuilder::new()
                .with_data_store_factory(TestMemDbFactory)
                .with_block_cache(MemBlockCache::new())
                .with_account_from_sapling_activation(BlockHash([0; 32])),
        )
        .build::<OrchardPoolTester>();
        for _ in 0..12 {
            state.add_a_single_note_checking_balance(Zatoshis::const_from_u64(100_000));
        }
        let account_id = state.get_account().id();
        let network = *state.wallet().params();
        let mut bytes = Vec::new();
        state.wallet().encode(&mut bytes).unwrap();
        let mut wallet = MemoryWalletDb::decode_new(bytes.as_slice(), network, 100).unwrap();
        let target_height = TargetHeight::from(wallet.chain_height().unwrap().unwrap() + 1);
        let birthday_height = wallet.get_wallet_birthday().unwrap().unwrap();
        let policy = ConfirmationsPolicy::default();
        wallet.received_notes.notes[0].commitment_tree_position = None;
        assert_eq!(
            wallet
                .spendability_diagnostics(account_id, policy)
                .unwrap()
                .incomplete_note_count,
            1
        );
        assert!(
            !wallet
                .note_is_spendable(
                    &wallet.received_notes.notes[0],
                    birthday_height,
                    target_height,
                    policy,
                    &[]
                )
                .unwrap()
        );
        assert!(
            wallet
                .note_is_spendable(
                    &wallet.received_notes.notes[1],
                    birthday_height,
                    target_height,
                    policy,
                    &[]
                )
                .unwrap()
        );
        let selected = wallet
            .select_spendable_notes(
                account_id,
                zcash_client_backend::data_api::TargetValue::AtLeast(Zatoshis::const_from_u64(
                    100_000,
                )),
                &[ShieldedPool::Orchard],
                target_height,
                policy,
                &[],
                zcash_client_backend::data_api::locking::LockFilter::Unfiltered,
            )
            .unwrap();
        assert!(!selected.orchard().is_empty());
        assert!(
            selected
                .orchard()
                .iter()
                .all(|note| *note.txid() != wallet.received_notes.notes[0].txid())
        );

        let txid = wallet.received_notes.notes[0].txid;
        let mut transaction: crate::proto::memwallet::TransactionEntry =
            wallet.tx_table.0[&txid].clone().into();
        transaction.tx_status = crate::proto::memwallet::TransactionStatus::NotInMainChain as i32;
        transaction.mined_height = None;
        transaction.expiry_height = Some(u32::from(BlockHeight::from(target_height)) - 1);
        wallet
            .tx_table
            .0
            .insert(txid, transaction.try_into().unwrap());
        assert_eq!(
            wallet
                .spendability_diagnostics(account_id, policy)
                .unwrap()
                .incomplete_note_count,
            0
        );
        assert!(
            !wallet
                .note_is_spendable(
                    &wallet.received_notes.notes[0],
                    birthday_height,
                    target_height,
                    policy,
                    &[]
                )
                .unwrap()
        );
    }

    #[test]
    fn transaction_history_uses_outgoing_memo() {
        let account_id = AccountId::from(0);
        let txid = TxId::from_bytes([9; 32]);
        let mut wallet = MemoryWalletDb::new(consensus::Network::TestNetwork, 100);
        wallet.tx_table.put_tx_meta(
            WalletTx::new(
                txid,
                TxIndex::from(0u16),
                vec![],
                vec![],
                vec![],
                vec![],
                #[cfg(feature = "orchard")]
                vec![],
                #[cfg(feature = "orchard")]
                vec![],
                #[cfg(feature = "orchard")]
                vec![],
                #[cfg(feature = "orchard")]
                vec![],
            ),
            BlockHeight::from(1_000_000),
        );
        wallet.sent_notes.0.insert(
            SentNoteId::Shielded(NoteId::new(txid, ShieldedPool::Sapling, 0)),
            SentNote {
                from_account_id: account_id,
                to: Recipient::External {
                    recipient_address: ZcashAddress::try_from_encoded("uregtest1a7mkafdn9c87xywjnyup65uker8tx3y72r9f6elcfm6uh263c9s6smcw6xm5m8k8eythcreuyqktp9z7mtpcd6jsm5xw7skgdcfjx84z").unwrap(),
                    output_pool: PoolType::Shielded(ShieldedPool::Sapling),
                },
                value: Zatoshis::from_u64(260_000).unwrap(),
                memo: "ZNS:CLAIM:test".parse::<Memo>().unwrap().into(),
            },
        );

        let history = wallet.get_transaction_history(account_id);

        assert_eq!(history.len(), 1);
        assert_eq!(history[0].kind, "send");
        assert_eq!(history[0].memo.as_deref(), Some("ZNS:CLAIM:test"));
    }

    #[test]
    fn transaction_history_classifies_transparent_to_shielded_as_shield() {
        let account_id = AccountId::from(0);
        let funding_txid = TxId::from_bytes([7; 32]);
        let shielding_txid = TxId::from_bytes([8; 32]);
        let outpoint = OutPoint::new(*funding_txid.as_ref(), 0);
        let value = Zatoshis::const_from_u64(4_000_000);
        let address = TransparentAddress::PublicKeyHash([1; 20]);
        let txout = ::transparent::bundle::TxOut::new(value, address.script().into());

        let mut wallet = MemoryWalletDb::new(consensus::Network::TestNetwork, 100);
        wallet.transparent_received_outputs.insert(
            outpoint.clone(),
            ReceivedTransparentOutput::new(
                funding_txid,
                account_id,
                address,
                zcash_keys::keys::transparent::TransparentKeyScope::EXTERNAL,
                txout,
                BlockHeight::from(999_999),
            ),
        );
        wallet
            .transparent_received_output_spends
            .insert(outpoint, shielding_txid);

        let transparent_spent_zatoshis = transparent_spent_zatoshis_for_account(
            &wallet.transparent_received_outputs,
            &wallet.transparent_received_output_spends,
            shielding_txid,
            account_id,
        );

        assert_eq!(transparent_spent_zatoshis, 4_000_000);
        assert_eq!(
            classify_transaction_history_entry(
                3_980_000,
                0,
                0,
                0,
                transparent_spent_zatoshis,
                Some(20_000),
            ),
            ("shield", 3_980_000)
        );
        assert_eq!(
            classify_transaction_history_entry(
                0,
                0,
                3_980_000,
                0,
                transparent_spent_zatoshis,
                Some(20_000),
            ),
            ("shield", 3_980_000)
        );
    }
}
