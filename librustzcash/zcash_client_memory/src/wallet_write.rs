use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    ops::Range,
};

use rayon::prelude::*;
use secrecy::{ExposeSecret, SecretVec};

use ::transparent::bundle::OutPoint;
use incrementalmerkletree::{Address, Hashable, Marking, Position, Retention, frontier::Frontier};
use shardtree::{
    LocatedPrunableTree, RetentionFlags, ShardTree, Tree,
    store::{Checkpoint, ShardStore, TreeState, memory::MemoryShardStore},
};
use web_time::Instant;
use zcash_client_backend::{
    TransferType,
    address::UnifiedAddress,
    data_api::{
        AccountBirthday, DecryptedTransaction, ScannedBlock, ScannedBundles, SentTransaction,
        SentTransactionOutput, WalletRead, WalletWrite, error::RewindError,
    },
    data_api::{
        AccountPurpose, AccountSource, SAPLING_SHARD_HEIGHT, TransactionStatus,
        WalletCommitmentTrees as _, Zip32Derivation,
        chain::ChainState,
        scanning::{ScanPriority, ScanRange},
    },
    keys::{UnifiedAddressRequest, UnifiedFullViewingKey, UnifiedSpendingKey},
    wallet::{Note, NoteId, Recipient, WalletTransparentOutput},
};
use zcash_primitives::transaction::Transaction;
use zcash_protocol::{
    PoolType, ShieldedPool, TxId,
    consensus::{self, BlockHeight, NetworkUpgrade},
    value::Zatoshis,
};
use zip32::{DiversifierIndex, fingerprint::SeedFingerprint};

use crate::{
    AccountId, MemoryWalletBlock, MemoryWalletDb, Nullifier, PRUNING_DEPTH, ReceivedNote,
    VERIFY_LOOKAHEAD, error::Error,
};

const SYNC_TIMING_TARGET: &str = "zcash_sync_timing";

type ScannedSubtree<H> = (LocatedPrunableTree<H>, BTreeMap<BlockHeight, Position>);

struct ScannedTree<H> {
    subtrees: Vec<ScannedSubtree<H>>,
    frontier_checkpoints: Vec<(BlockHeight, Checkpoint)>,
}

fn build_pool_tree<H, N>(
    blocks: &[ScannedBlock<AccountId>],
    bundle: fn(&ScannedBlock<AccountId>) -> &ScannedBundles<H, N>,
    shard_height: u8,
    checkpoints: &[&ScannedBlock<AccountId>],
) -> ScannedTree<H>
where
    H: Hashable + Clone + PartialEq + Send + Sync,
{
    let first = bundle(&blocks[0]);
    let start = u64::from(first.final_tree_size()) - first.commitments().len() as u64;
    let mut leaves = Vec::with_capacity(blocks.iter().map(|b| bundle(b).commitments().len()).sum());
    for block in blocks {
        leaves.extend(bundle(block).commitments().iter().cloned().map(Some));
    }
    let sizes = checkpoints
        .iter()
        .map(|block| (block.height(), bundle(block).final_tree_size()))
        .collect();
    build_scanned_tree(leaves, Position::from(start), shard_height, sizes)
}

fn build_scanned_tree<H: Hashable + Clone + PartialEq + Send + Sync>(
    mut commitments: Vec<Option<(H, Retention<BlockHeight>)>>,
    start: Position,
    shard_height: u8,
    checkpoints: BTreeMap<BlockHeight, u32>,
) -> ScannedTree<H> {
    let mut by_position: BTreeMap<_, Vec<_>> = BTreeMap::new();
    let mut frontier_checkpoints = Vec::new();
    for (height, size) in checkpoints {
        match size
            .checked_sub(1)
            .map(|position| Position::from(u64::from(position)))
        {
            Some(position) if position >= start => {
                by_position.entry(position).or_default().push(height);
            }
            position => frontier_checkpoints.push((
                height,
                position.map_or_else(Checkpoint::tree_empty, Checkpoint::at_position),
            )),
        }
    }

    // Align complete chunks to tree addresses even when a scan starts mid-shard.
    const CHUNK_HEIGHT: u8 = 10;
    const CHUNK_SIZE: usize = 1 << CHUNK_HEIGHT;
    let misalignment = u64::from(start) as usize % CHUNK_SIZE;
    let prefix = ((CHUNK_SIZE - misalignment) % CHUNK_SIZE).min(commitments.len());
    let (head, rest) = commitments.split_at_mut(prefix);
    let aligned = rest
        .par_chunks_mut(CHUNK_SIZE)
        .enumerate()
        .map(|(i, chunk)| (start + (prefix + i * CHUNK_SIZE) as u64, chunk));
    let subtrees = rayon::iter::once((start, head))
        .chain(aligned)
        .filter_map(|(chunk_start, chunk)| {
            let chunk_end = chunk_start + chunk.len() as u64;
            let mut additional = BTreeMap::new();
            let leaves = chunk.iter_mut().enumerate().map(|(index, commitment)| {
                let (node, retention) = commitment.take().expect("unconsumed commitment");
                let position = chunk_start + index as u64;
                let Retention::Checkpoint { marking, .. } = retention else {
                    return (node, retention);
                };
                let retention = match by_position.get(&position) {
                    Some(heights) => {
                        // Blocks without commitments share the last leaf of an earlier block.
                        // Keep that leaf so each of those heights can refer to the same state.
                        let (first, remaining) =
                            heights.split_first().expect("checkpoint at this position");
                        additional.extend(remaining.iter().map(|height| (*height, position)));
                        Retention::Checkpoint {
                            id: *first,
                            marking,
                        }
                    }
                    None => match marking {
                        Marking::Marked => Retention::Marked,
                        Marking::Reference => Retention::Reference,
                        Marking::None => Retention::Ephemeral,
                    },
                };
                (node, retention)
            }).collect::<Vec<_>>();

            // Hash public commitments by level only when pruning would leave a
            // single root. The normal insertion still checks it against the cap.
            if leaves.len() == CHUNK_SIZE
                && CHUNK_HEIGHT <= shard_height
                && leaves.iter().all(|(_, r)| matches!(r, Retention::Ephemeral))
            {
                let mut nodes = H::combine_pairs(
                    0.into(),
                    leaves.chunks_exact(2).map(|pair| (&pair[0].0, &pair[1].0)),
                );
                for level in 1..CHUNK_HEIGHT {
                    nodes = H::combine_pairs(level.into(), nodes.chunks_exact(2).map(|pair| (&pair[0], &pair[1])));
                }
                let addr = Address::above_position(CHUNK_HEIGHT.into(), chunk_start);
                let root = Tree::leaf((nodes.pop().expect("complete subtree"), RetentionFlags::EPHEMERAL));
                let subtree = LocatedPrunableTree::from_parts(addr, root).expect("leaf fits its subtree");
                return Some((subtree, BTreeMap::new()));
            }
            let (subtree, mut checkpoints) =
                shardtree::LocatedTree::from_iter(chunk_start..chunk_end, shard_height.into(), leaves.into_iter())
                    .map(|built| (built.subtree, built.checkpoints))?;
            checkpoints.append(&mut additional);
            Some((subtree, checkpoints))
        })
        .collect();

    ScannedTree {
        subtrees,
        frontier_checkpoints,
    }
}

// Combine ephemeral siblings only where a rescan has no stored descendants
// to compare against. The final insert still checks the shard and cap roots.
fn coalesce_scanned_subtrees<H: Hashable + Clone + PartialEq, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: &ShardTree<MemoryShardStore<H, BlockHeight>, DEPTH, SHARD_HEIGHT>,
    subtrees: Vec<ScannedSubtree<H>>,
) -> Result<Vec<ScannedSubtree<H>>, Error> {
    fn ephemeral<H>(subtree: &LocatedPrunableTree<H>) -> Option<&H> {
        match &**subtree.root() {
            shardtree::Node::Leaf { value: (hash, flags) } if *flags == RetentionFlags::EPHEMERAL => Some(hash),
            _ => None,
        }
    }

    let mut pending: Vec<ScannedSubtree<H>> = Vec::new();
    for (mut subtree, checkpoints) in subtrees {
        while checkpoints.is_empty() && subtree.root_addr().is_right_child() {
            let Some((left, ids)) = pending.last() else { break };
            let addr = subtree.root_addr();
            if !ids.is_empty() || addr.level() >= SHARD_HEIGHT.into() || left.root_addr() != addr.sibling() {
                break;
            }
            let Some((l, r)) = ephemeral(left).zip(ephemeral(&subtree)) else { break };
            let shard = Address::above_position(SHARD_HEIGHT.into(), addr.position_range_start());
            if tree.store().get_shard(shard)?
                .and_then(|stored| stored.subtree(addr.parent()))
                .is_some_and(|stored| !stored.root().is_empty())
            {
                break;
            }
            let parent = H::combine(addr.level(), l, r);
            pending.pop();
            subtree = LocatedPrunableTree::from_parts(
                addr.parent(),
                Tree::leaf((parent, RetentionFlags::EPHEMERAL)),
            ).expect("paired subtrees fit their parent");
        }
        pending.push((subtree, checkpoints));
    }
    Ok(pending)
}

fn apply_scanned_tree<H: Hashable + Clone + PartialEq, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: &mut ShardTree<MemoryShardStore<H, BlockHeight>, DEPTH, SHARD_HEIGHT>,
    frontier: &Frontier<H, DEPTH>,
    frontier_height: BlockHeight,
    retained: &BTreeSet<BlockHeight>,
    scanned: ScannedTree<H>,
) -> Result<(), Error> {
    if retained.contains(&frontier_height) {
        tree.ensure_retained(frontier_height)?;
    }
    tree.insert_frontier(
        frontier.clone(),
        Retention::Checkpoint {
            id: frontier_height,
            marking: Marking::Reference,
        },
    )?;

    for (height, checkpoint) in scanned.frontier_checkpoints {
        if retained.contains(&height) {
            tree.ensure_retained(height)?;
        }
        tree.store_mut().add_checkpoint(height, checkpoint)?;
    }
    if scanned.subtrees.is_empty() {
        // Empty blocks still add checkpoints. An empty insertion runs the same budget
        // enforcement as an insertion that appends commitments.
        let root = Address::from_parts(SHARD_HEIGHT.into(), 0);
        tree.insert_tree(LocatedPrunableTree::empty(root), BTreeMap::new())?;
    }
    for (subtree, checkpoints) in coalesce_scanned_subtrees(tree, scanned.subtrees)? {
        for height in checkpoints.keys().filter(|height| retained.contains(height)) {
            tree.ensure_retained(*height)?;
        }
        tree.insert_tree(subtree, checkpoints)?;
    }
    Ok(())
}

/// Carries earlier transaction and memo associations for the same block into the new record.
///
/// A re-scan of a block does not necessarily report everything the first scan did, so whatever an
/// earlier pass associated with the block is kept unless the new pass provides a better answer.
fn merge_block_associations(existing: &MemoryWalletBlock, mut refreshed: MemoryWalletBlock) -> MemoryWalletBlock {
    if existing.hash == refreshed.hash {
        refreshed._transactions.extend(existing._transactions.iter().copied());
        for (note_id, memo) in &existing._memos {
            refreshed._memos.entry(*note_id).or_insert_with(|| memo.clone());
        }
    }
    refreshed
}

fn checkpoint_can_be_truncated<H, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: &ShardTree<MemoryShardStore<H, BlockHeight>, DEPTH, SHARD_HEIGHT>,
    height: BlockHeight,
) -> Result<bool, Error>
where
    H: Hashable + Clone + PartialEq,
{
    let Some(checkpoint) = tree.store().get_checkpoint(&height)? else {
        return Ok(false);
    };
    Ok(match checkpoint.tree_state() {
        TreeState::Empty => true,
        TreeState::AtPosition(position) => tree
            .store()
            .get_shard(ShardTree::<
                MemoryShardStore<H, BlockHeight>,
                DEPTH,
                SHARD_HEIGHT,
            >::subtree_addr(position))?
            .and_then(|shard| shard.truncate_to_position(position))
            .is_some(),
    })
}

#[cfg(feature = "orchard")]
use zcash_client_backend::data_api::ORCHARD_SHARD_HEIGHT;

#[cfg(feature = "transparent-inputs")]
use {
    ::transparent::{address::TransparentAddress, bundle::TxOut},
    zcash_keys::keys::transparent::TransparentKeyScope,
    zcash_client_backend::{
        data_api::TransactionsInvolvingAddress, wallet::TransparentAddressMetadata,
    },
};

impl<P: consensus::Parameters> MemoryWalletDb<P> {
    /// Adds a sequence of blocks to the data store.
    ///
    /// Assumes blocks will be here in order.
    fn put_scanned_blocks(
        &mut self,
        from_state: &ChainState,
        blocks: Vec<ScannedBlock<AccountId>>,
    ) -> Result<(), Error> {
        tracing::debug!("put_blocks");
        let started = tracing::enabled!(target: SYNC_TIMING_TARGET, tracing::Level::INFO)
            .then(Instant::now);
        let Some(batch_end) = blocks.last().map(ScannedBlock::height) else {
            return Ok(());
        };
        let checkpoint_depth = u32::try_from(self.sapling_tree.max_checkpoints()).unwrap_or(u32::MAX);
        let checkpoint_floor = self
            .chain_height()?
            .unwrap_or(batch_end)
            .max(batch_end)
            .saturating_sub(checkpoint_depth);
        let retained = self.sapling_tree.store().retained_checkpoints()?;
        #[cfg(feature = "orchard")]
        let retained = {
            let mut retained = retained;
            retained.extend(self.orchard_tree.store().retained_checkpoints()?);
            retained.extend(self.ironwood_tree.store().retained_checkpoints()?);
            retained
        };
        let batch_start = blocks[0].height();
        if blocks.windows(2).any(|pair| pair[1].height() != pair[0].height() + 1) {
            return Err(Error::NonSequentialBlocks);
        }

        // Keep batch boundaries in deep history and exact pool sizes near the tip.
        let checkpoints: Vec<_> = blocks
            .iter()
            .filter(|block| {
                let height = block.height();
                height > checkpoint_floor || height == batch_end || retained.contains(&height)
            })
            .collect();
        let checkpoint_heights = checkpoints.len() + 1; // Include the batch-start frontier.

        // Workers only read the scanned blocks. Keep wallet mutations on the caller
        // and merge the trees in order once the block writes have succeeded.
        let mut sapling = None;
        #[cfg(feature = "orchard")]
        let (mut orchard, mut ironwood) = (None, None);
        let (note_positions, state_finished) = rayon::in_place_scope(|scope| {
            scope.spawn(|_| {
                sapling = Some(build_pool_tree(
                    &blocks, ScannedBlock::sapling, SAPLING_SHARD_HEIGHT, &checkpoints,
                ));
            });
            #[cfg(feature = "orchard")]
            {
                scope.spawn(|_| {
                    orchard = Some(build_pool_tree(
                        &blocks, ScannedBlock::orchard, ORCHARD_SHARD_HEIGHT, &checkpoints,
                    ));
                });
                scope.spawn(|_| {
                    ironwood = Some(build_pool_tree(
                        &blocks, ScannedBlock::ironwood, ORCHARD_SHARD_HEIGHT, &checkpoints,
                    ));
                });
            }
            self.store_scanned_blocks(&blocks)
                .map(|positions| (positions, started.map(|_| Instant::now())))
        })?;

        let merge_started = started.map(|_| Instant::now());
        let merge_span = tracing::info_span!(
            target: SYNC_TIMING_TARGET,
            "put_blocks_tree_merge",
            from_height = u32::from(batch_start),
            end_height_exclusive = u32::from(batch_end + 1),
            complete = tracing::field::Empty,
        );
        let merge_scope = merge_span.enter();
        let frontier_height = from_state.block_height();
        apply_scanned_tree(
            &mut self.sapling_tree,
            from_state.final_sapling_tree(),
            frontier_height,
            &retained,
            sapling.expect("scoped tree build completed"),
        )?;
        #[cfg(feature = "orchard")]
        {
            apply_scanned_tree(
                &mut self.ironwood_tree,
                from_state.final_ironwood_tree(),
                frontier_height,
                &retained,
                ironwood.expect("scoped tree build completed"),
            )?;
            apply_scanned_tree(
                &mut self.orchard_tree,
                from_state.final_orchard_tree(),
                frontier_height,
                &retained,
                orchard.expect("scoped tree build completed"),
            )?;
        }

        self.scan_complete(
            Range {
                start: batch_start,
                end: batch_end + 1,
            },
            &note_positions,
        )?;
        merge_span.record("complete", true);
        drop(merge_scope);
        drop(blocks);

        if let (Some(started), Some(state_finished), Some(merge_started)) =
            (started, state_finished, merge_started)
        {
            let finished = Instant::now();
            tracing::info!(
                target: SYNC_TIMING_TARGET,
                from_height = u32::from(batch_start),
                end_height_exclusive = u32::from(batch_end + 1),
                block_state_ms = state_finished.duration_since(started).as_millis() as u64,
                subtree_wait_ms = merge_started.duration_since(state_finished).as_millis() as u64,
                checkpoint_floor = u32::from(checkpoint_floor),
                checkpoint_heights,
                merge_and_checkpoint_ms = finished.duration_since(merge_started).as_millis() as u64,
                total_ms = finished.duration_since(started).as_millis() as u64,
                "[SYNC PUT BLOCKS TIMING]"
            );
        }

        Ok(())
    }

    fn store_scanned_blocks(
        &mut self,
        blocks: &[ScannedBlock<AccountId>],
    ) -> Result<Vec<(ShieldedPool, Position)>, Error> {
        let mut note_positions = vec![];
        for block in blocks {
            let mut transactions = HashMap::new();
            let mut memos = HashMap::new();
            for transaction in block.transactions().iter() {
                let txid = transaction.txid();

                if self
                    .tx_table
                    .get_transaction(&txid)
                    .is_none_or(|entry| entry.raw().is_none())
                {
                    self.transaction_data_request_queue.queue_enhancement(&txid);
                }

                // Mark the Sapling nullifiers of the spent notes as spent in the `sapling_spends` map.
                for spend in transaction.sapling_spends() {
                    println!(
                        "marking note {:?} as spent in transaction {:?}",
                        spend.nf(),
                        txid
                    );
                    self.mark_sapling_note_spent(*spend.nf(), txid)?;
                }

                // Mark the Orchard nullifiers of the spent notes as spent in the `orchard_spends` map.
                #[cfg(feature = "orchard")]
                for spend in transaction.orchard_spends() {
                    self.mark_orchard_note_spent(*spend.nf(), txid)?;
                }
                #[cfg(feature = "orchard")]
                for spend in transaction.ironwood_spends() {
                    self.mark_ironwood_note_spent(*spend.nf(), txid)?;
                }

                for output in transaction.sapling_outputs() {
                    // Insert the memo into the `memos` map.
                    let note_id = NoteId::new(
                        txid,
                        ShieldedPool::Sapling,
                        u16::try_from(output.index())
                            .expect("output indices are representable as u16"),
                    );
                    if let Some(memo) = self.get_stored_memo(note_id) {
                        memos.insert(note_id, memo);
                    }
                    // Check whether this note was spent in a later block range that
                    // we previously scanned.
                    let spent_in = output
                        .nf()
                        .and_then(|nf| self.nullifiers.get(&Nullifier::Sapling(*nf)))
                        .and_then(|(height, tx_idx)| self.tx_locator.get(*height, *tx_idx))
                        .copied();

                    self.insert_received_sapling_note(note_id, output, spent_in);
                }

                #[cfg(feature = "orchard")]
                for output in transaction.orchard_outputs().iter() {
                    // Insert the memo into the `memos` map.
                    let note_id = NoteId::new(
                        txid,
                        ShieldedPool::Orchard,
                        u16::try_from(output.index())
                            .expect("output indices are representable as u16"),
                    );
                    if let Some(memo) = self.get_stored_memo(note_id) {
                        memos.insert(note_id, memo);
                    }
                    // Check whether this note was spent in a later block range that
                    // we previously scanned.
                    let spent_in = output
                        .nf()
                        .and_then(|nf| self.nullifiers.get(&Nullifier::Orchard(*nf)))
                        .and_then(|(height, tx_idx)| self.tx_locator.get(*height, *tx_idx))
                        .copied();

                    self.insert_received_orchard_note(note_id, output, spent_in)
                }

                #[cfg(feature = "orchard")]
                for output in transaction.ironwood_outputs() {
                    let note_id = NoteId::new(
                        txid,
                        ShieldedPool::Ironwood,
                        u16::try_from(output.index())
                            .expect("output indices are representable as u16"),
                    );
                    if let Some(memo) = self.get_stored_memo(note_id) {
                        memos.insert(note_id, memo);
                    }
                    let spent_in = output
                        .nf()
                        .and_then(|nf| self.nullifiers.get(&Nullifier::Ironwood(*nf)))
                        .and_then(|(height, tx_idx)| self.tx_locator.get(*height, *tx_idx))
                        .copied();

                    self.insert_received_ironwood_note(note_id, output, spent_in)
                }

                transactions.insert(txid, transaction.clone());
            }

            // Insert the new nullifiers from this block into the nullifier map
            self.insert_sapling_nullifier_map(block.height(), block.sapling().nullifier_map())?;
            #[cfg(feature = "orchard")]
            self.insert_orchard_nullifier_map(block.height(), block.orchard().nullifier_map())?;
            #[cfg(feature = "orchard")]
            self.insert_ironwood_nullifier_map(block.height(), block.ironwood().nullifier_map())?;
            note_positions.extend(block.transactions().iter().flat_map(|wtx| {
                let iter = wtx
                    .sapling_outputs()
                    .iter()
                    .map(|out| (ShieldedPool::Sapling, out.note_commitment_tree_position()));
                #[cfg(feature = "orchard")]
                let iter = iter.chain(
                    wtx.orchard_outputs()
                        .iter()
                        .map(|out| (ShieldedPool::Orchard, out.note_commitment_tree_position())),
                );
                #[cfg(feature = "orchard")]
                let iter = iter.chain(
                    wtx.ironwood_outputs()
                        .iter()
                        .map(|out| (ShieldedPool::Ironwood, out.note_commitment_tree_position())),
                );

                iter
            }));

            let memory_block = MemoryWalletBlock {
                height: block.height(),
                hash: block.block_hash(),
                block_time: block.block_time(),
                _transactions: transactions.keys().cloned().collect(),
                _memos: memos,
                sapling_commitment_tree_size: Some(block.sapling().final_tree_size()),
                sapling_output_count: Some(block.sapling().commitments().len().try_into().unwrap()),
                #[cfg(feature = "orchard")]
                orchard_commitment_tree_size: Some(block.orchard().final_tree_size()),
                #[cfg(feature = "orchard")]
                orchard_action_count: Some(block.orchard().commitments().len().try_into().unwrap()),
                #[cfg(feature = "orchard")]
                ironwood_commitment_tree_size: Some(block.ironwood().final_tree_size()),
                #[cfg(feature = "orchard")]
                ironwood_action_count: Some(
                    block.ironwood().commitments().len().try_into().unwrap(),
                ),
            };

            // Insert transaction metadata into the transaction table
            transactions
                .into_iter()
                .for_each(|(_id, tx)| self.tx_table.put_tx_meta(tx, block.height()));

            // Preserve associations an earlier pass recorded for the same block.
            let memory_block = match self.blocks.get(&block.height()) {
                Some(existing) => merge_block_associations(existing, memory_block),
                None => memory_block,
            };
            self.blocks.insert(block.height(), memory_block);
        }
        Ok(note_positions)
    }
}

impl<P: consensus::Parameters> WalletWrite for MemoryWalletDb<P> {
    type UtxoRef = OutPoint;

    fn create_account(
        &mut self,
        account_name: &str,
        seed: &SecretVec<u8>,
        birthday: &AccountBirthday,
        key_source: Option<&str>,
    ) -> Result<(AccountId, UnifiedSpendingKey), Error> {
        if cfg!(not(test)) {
            unimplemented!(
                "Memwallet does not support adding accounts from seed phrases.
    Instead derive the ufvk in the calling code and import it using `import_account_ufvk`"
            )
        } else {
            let seed_fingerprint =
                SeedFingerprint::from_seed(seed.expose_secret()).ok_or(Error::InvalidSeedLength)?;
            let account_index = self
                .max_zip32_account_index(&seed_fingerprint)?
                .map(|a| a.next().ok_or(Error::AccountOutOfRange))
                .transpose()?
                .unwrap_or(zip32::AccountId::ZERO);

            let usk =
                UnifiedSpendingKey::from_seed(&self.params, seed.expose_secret(), account_index)?;
            let ufvk = usk.to_unified_full_viewing_key();

            let (id, _account) = self.add_account(
                account_name,
                AccountSource::Derived {
                    derivation: Zip32Derivation::new(
                        seed_fingerprint,
                        account_index,
                        #[cfg(feature = "zcashd-compat")]
                        None,
                    ),
                    key_source: key_source.map(|s| s.to_string()),
                },
                ufvk,
                birthday.clone(),
            )?;

            Ok((id, usk))
        }
    }

    fn delete_account(&mut self, account: AccountId) -> Result<(), Error> {
        self.accounts.accounts.remove(&account);
        todo!("remove all transactions associated with the account")
    }

    fn set_account_name(&mut self, account: AccountId, name: &str) -> Result<(), Error> {
        self.accounts
            .get_mut(account)
            .ok_or(Error::AccountUnknown(account))?
            .set_name(name);
        Ok(())
    }

    fn get_next_available_address(
        &mut self,
        account: AccountId,
        request: UnifiedAddressRequest,
    ) -> Result<Option<(UnifiedAddress, DiversifierIndex)>, Error> {
        tracing::debug!("get_next_available_address");
        self.accounts
            .get_mut(account)
            .map(|account| account.next_available_address(request))
            .transpose()
            .map(|a| a.flatten())
    }

    fn update_chain_tip(&mut self, tip_height: BlockHeight) -> Result<(), Error> {
        tracing::debug!("update_chain_tip");
        // If the caller provided a chain tip that is before Sapling activation, do nothing.
        let sapling_activation = match self.params.activation_height(NetworkUpgrade::Sapling) {
            Some(h) if h <= tip_height => h,
            _ => return Ok(()),
        };

        let max_scanned = self.block_height_extrema().map(|range| *range.end());
        let wallet_birthday = self.get_wallet_birthday()?;

        // If the chain tip is below the prior max scanned height, then the caller has caught
        // the chain in the middle of a reorg. Do nothing; the caller will continue using the
        // old scan ranges and either:
        // - encounter an error trying to fetch the blocks (and thus trigger the same handling
        //   logic as if this happened with the old linear scanning code); or
        // - encounter a discontinuity error in `scan_cached_blocks`, at which point they will
        //   call `WalletDb::truncate_to_height` as part of their reorg handling which will
        //   resolve the problem.
        //
        // We don't check the shard height, as normal usage would have the caller update the
        // shard state prior to this call, so it is possible and expected to be in a situation
        // where we should update the tip-related scan ranges but not the shard-related ones.
        match max_scanned {
            Some(h) if tip_height < h => return Ok(()),
            _ => (),
        };

        // `ScanRange` uses an exclusive upper bound.
        let chain_end = tip_height + 1;

        let sapling_shard_tip = self.sapling_tip_shard_end_height();
        // TODO: Handle orchard case as well. See zcash_client_sqlite scanning.rs update_chain_tip
        let min_shard_tip = sapling_shard_tip;

        // Create a scanning range for the fragment of the last shard leading up to new tip.
        // We set a lower bound at the wallet birthday (if known), because account creation
        // requires specifying a tree frontier that ensures we don't need tree information
        // prior to the birthday.
        let tip_shard_entry = min_shard_tip.filter(|h| h < &chain_end).map(|h| {
            let min_to_scan = wallet_birthday.filter(|b| b > &h).unwrap_or(h);
            ScanRange::from_parts(min_to_scan..chain_end, ScanPriority::ChainTip)
        });

        // Create scan ranges to either validate potentially invalid blocks at the wallet's
        // view of the chain tip, or connect the prior tip to the new tip.
        let tip_entry = max_scanned.map_or_else(
            || {
                // No blocks have been scanned, so we need to anchor the start of the new scan
                // range to something else.
                wallet_birthday.map_or_else(
                    // We don't have a wallet birthday, which means we have no accounts yet.
                    // We can therefore ignore all blocks up to the chain tip.
                    || ScanRange::from_parts(sapling_activation..chain_end, ScanPriority::Ignored),
                    // We have a wallet birthday, so mark all blocks between that and the
                    // chain tip as `Historic` (performing wallet recovery).
                    |wallet_birthday| {
                        ScanRange::from_parts(wallet_birthday..chain_end, ScanPriority::Historic)
                    },
                )
            },
            |max_scanned| {
                // The scan range starts at the block after the max scanned height. Since
                // `scan_cached_blocks` retrieves the metadata for the block being connected to
                // (if it exists), the connectivity of the scan range to the max scanned block
                // will always be checked if relevant.
                let min_unscanned = max_scanned + 1;

                // If we don't have shard metadata, this means we're doing linear scanning, so
                // create a scan range from the prior tip to the current tip with `Historic`
                // priority.
                if tip_shard_entry.is_none() {
                    ScanRange::from_parts(min_unscanned..chain_end, ScanPriority::Historic)
                } else {
                    // Determine the height to which we expect new blocks retrieved from the
                    // block source to be stable and not subject to being reorg'ed.
                    let stable_height = tip_height.saturating_sub(PRUNING_DEPTH);

                    // If the wallet's max scanned height is above the stable height,
                    // prioritize the range between it and the new tip as `ChainTip`.
                    if max_scanned > stable_height {
                        // We are in the steady-state case, where a wallet is close to the
                        // chain tip and just needs to catch up.
                        //
                        // This overlaps the `tip_shard_entry` range and so will be coalesced
                        // with it.
                        ScanRange::from_parts(min_unscanned..chain_end, ScanPriority::ChainTip)
                    } else {
                        // In this case, the max scanned height is considered stable relative
                        // to the chain tip. However, it may be stable or unstable relative to
                        // the prior chain tip, which we could determine by looking up the
                        // prior chain tip height from the scan queue. For simplicity we merge
                        // these two cases together, and proceed as though the max scanned
                        // block is unstable relative to the prior chain tip.
                        //
                        // To confirm its stability, prioritize the `VERIFY_LOOKAHEAD` blocks
                        // above the max scanned height as `Verify`:
                        //
                        // - We use `Verify` to ensure that a connectivity check is performed,
                        //   along with any required rewinds, before any `ChainTip` ranges
                        //   (from this or any prior `update_chain_tip` call) are scanned.
                        //
                        // - We prioritize `VERIFY_LOOKAHEAD` blocks because this is expected
                        //   to be 12.5 minutes, within which it is reasonable for a user to
                        //   have potentially received a transaction (if they opened their
                        //   wallet to provide an address to someone else, or spent their own
                        //   funds creating a change output), without necessarily having left
                        //   their wallet open long enough for the transaction to be mined and
                        //   the corresponding block to be scanned.
                        //
                        // - We limit the range to at most the stable region, to prevent any
                        //   `Verify` ranges from being susceptible to reorgs, and potentially
                        //   interfering with subsequent `Verify` ranges defined by future
                        //   calls to `update_chain_tip`. Any gap between `stable_height` and
                        //   `shard_start_height` will be filled by the scan range merging
                        //   logic with a `Historic` range.
                        //
                        // If `max_scanned == stable_height` then this is a zero-length range.
                        // In this case, any non-empty `(stable_height+1)..shard_start_height`
                        // will be marked `Historic`, minimising the prioritised blocks at the
                        // chain tip and allowing for other ranges (for example, `FoundNote`)
                        // to take priority.
                        ScanRange::from_parts(
                            min_unscanned
                                ..std::cmp::min(
                                    stable_height + 1,
                                    min_unscanned + VERIFY_LOOKAHEAD,
                                ),
                            ScanPriority::Verify,
                        )
                    }
                }
            },
        );
        if let Some(entry) = &tip_shard_entry {
            tracing::debug!("{} will update latest shard", entry);
        }
        tracing::debug!("{} will connect prior scanned state to new tip", tip_entry);

        let query_range = match tip_shard_entry.as_ref() {
            Some(se) => Range {
                start: std::cmp::min(se.block_range().start, tip_entry.block_range().start),
                end: std::cmp::max(se.block_range().end, tip_entry.block_range().end),
            },
            None => tip_entry.block_range().clone(),
        };

        self.scan_queue.replace_queue_entries(
            &query_range,
            tip_shard_entry.into_iter().chain(Some(tip_entry)),
            false,
        )?;
        Ok(())
    }

    fn prune_scan_queue_below(
        &mut self,
        height: BlockHeight,
        retain_with_priority: Option<ScanPriority>,
    ) -> Result<u64, Error> {
        let is_retained = |priority| {
            retain_with_priority
                .is_some_and(|retain| priority <= ScanPriority::Scanned || priority >= retain)
        };
        let (existing, untouched): (Vec<_>, Vec<_>) = self
            .scan_queue
            .iter()
            .copied()
            .partition(|(start, _, _)| *start < height);
        let fill_from = existing
            .iter()
            .find(|(_, _, priority)| is_retained(*priority))
            .map(|(start, _, _)| *start);
        let mut ranges: Vec<(BlockHeight, BlockHeight, ScanPriority)> = Vec::new();
        for &(start, end, priority) in &existing {
            let replacements = if is_retained(priority) {
                vec![(start, end, priority)]
            } else {
                let mut replacements = Vec::new();
                if fill_from.is_some_and(|floor| end.min(height) > floor) {
                    replacements.push((start, end.min(height), ScanPriority::Ignored));
                }
                if height < end {
                    replacements.push((height, end, priority));
                }
                replacements
            };
            for range in replacements {
                match ranges.last_mut() {
                    Some(previous) if previous.1 == range.0 && previous.2 == range.2 => {
                        previous.1 = range.1;
                    }
                    _ => ranges.push(range),
                }
            }
        }
        let changed = existing
            .iter()
            .filter(|entry| !ranges.contains(entry))
            .count() as u64;
        ranges.extend(untouched);
        self.scan_queue.0 = ranges;
        Ok(changed)
    }

    fn queue_rescan(&mut self, range: Range<BlockHeight>) -> Result<(), Error> {
        if !range.is_empty() {
            self.scan_queue.replace_queue_entries(
                &range,
                Some(ScanRange::from_parts(range.clone(), ScanPriority::Historic)).into_iter(),
                true,
            )?;
        }
        Ok(())
    }

    fn put_blocks(
        &mut self,
        from_state: &ChainState,
        blocks: Vec<ScannedBlock<AccountId>>,
    ) -> Result<(), zcash_client_backend::data_api::PutBlocksError<Error>> {
        self.put_scanned_blocks(from_state, blocks)
            .map_err(zcash_client_backend::data_api::PutBlocksError::Wallet)
    }

    /// Adds a transparent UTXO received by the wallet to the data store.
    fn put_received_transparent_utxo(
        &mut self,
        _output: &WalletTransparentOutput<AccountId>,
    ) -> Result<Self::UtxoRef, Error> {
        tracing::debug!("put_received_transparent_utxo");
        #[cfg(feature = "transparent-inputs")]
        {
            let address = _output.recipient_address();
            if let Some(account_id) = self.find_account_for_transparent_address(address)? {
                self.put_transparent_output(_output, &account_id, false)
            } else {
                Err(Error::AddressNotRecognized(*address))
            }
        }
        #[cfg(not(feature = "transparent-inputs"))]
        panic!(
            "The wallet must be compiled with the transparent-inputs feature to use this method."
        );
    }

    fn store_decrypted_tx(
        &mut self,
        d_tx: DecryptedTransaction<Transaction, AccountId>,
    ) -> Result<(), Error> {
        tracing::debug!("store_decrypted_tx");
        // Storing is not atomic: the raw transaction is written before its outputs, and a request
        // for a transaction without raw data is otherwise only derived at read time. Writing the
        // raw data first would therefore hide a half-finished store from the next round, so the
        // request is made durable here - before anything is written - and removed again by the
        // successful path below. A transaction whose data is already known needs nothing: its
        // queue entry, if any, may be a status observation this store has no business clearing.
        if self
            .tx_table
            .get(&d_tx.tx().txid())
            .is_none_or(|entry| entry.raw().is_none())
        {
            self.transaction_data_request_queue
                .queue_enhancement(&d_tx.tx().txid());
        }
        let fee = d_tx.tx().fee_paid(|outpoint| {
            Ok::<_, Error>(
                self.transparent_received_outputs
                    .get(outpoint)
                    .map(|output| output.txout.value()),
            )
        })?;
        self.tx_table.put_tx_data(d_tx.tx(), fee, None);
        if let Some(height) = d_tx.mined_height() {
            self.set_transaction_status(d_tx.tx().txid(), TransactionStatus::Mined(height))?
        }

        let funding_accounts = self.get_funding_accounts(d_tx.tx())?;
        // TODO(#1305): Correctly track accounts that fund each transaction output.
        let funding_account = funding_accounts.iter().next().copied();
        if funding_accounts.len() > 1 {
            tracing::warn!(
                "More than one wallet account detected as funding transaction {:?}, selecting {:?}",
                d_tx.tx().txid(),
                funding_account.unwrap()
            )
        }

        // A flag used to determine whether it is necessary to query for transactions that
        // provided transparent inputs to this transaction, in order to be able to correctly
        // recover transparent transaction history.
        #[cfg(feature = "transparent-inputs")]
        let mut tx_has_wallet_outputs = false;

        for output in d_tx.sapling_outputs() {
            #[cfg(feature = "transparent-inputs")]
            {
                tx_has_wallet_outputs = true;
            }

            match output.transfer_type() {
                TransferType::Outgoing => {
                    let recipient = {
                        let receiver = Receiver::Sapling(output.note().recipient());
                        let wallet_address = self
                            .accounts
                            .get(*output.account())
                            .map(|acc| {
                                acc.select_receiving_address(self.params.network_type(), &receiver)
                            })
                            .transpose()?
                            .flatten()
                            .unwrap_or_else(|| {
                                receiver.to_zcash_address(self.params.network_type())
                            });

                        Recipient::External {
                            recipient_address: wallet_address,
                            output_pool: PoolType::SAPLING,
                        }
                    };

                    let sent_tx_output = SentTransactionOutput::from_parts(
                        output.index(),
                        recipient,
                        output.note_value(),
                        Some(output.memo().clone()),
                    );
                    self.sent_notes.put_sent_output(
                        d_tx.tx().txid(),
                        *output.account(),
                        &sent_tx_output,
                    );
                }
                TransferType::WalletInternal | TransferType::AccountInternal => {
                    let recipient = Recipient::InternalShielded {
                        receiving_account: *output.account(),
                        external_address: None,
                        note: Box::new(Note::Sapling(output.note().clone())),
                    };
                    let sent_tx_output = SentTransactionOutput::from_parts(
                        output.index(),
                        recipient,
                        output.note_value(),
                        Some(output.memo().clone()),
                    );

                    self.received_notes
                        .insert_received_note(ReceivedNote::from_sent_tx_output(
                            d_tx.tx().txid(),
                            &sent_tx_output,
                        )?);

                    self.sent_notes.put_sent_output(
                        d_tx.tx().txid(),
                        *output.account(),
                        &sent_tx_output,
                    );
                }
                TransferType::Incoming => {
                    self.received_notes.insert_received_note(ReceivedNote {
                        note_id: NoteId::new(
                            d_tx.tx().txid(),
                            ShieldedPool::Sapling,
                            output.index().try_into()?,
                        ),
                        txid: d_tx.tx().txid(),
                        output_index: output.index().try_into()?,
                        account_id: *output.account(),
                        note: Note::Sapling(output.note().clone()),
                        nf: None,
                        is_change: false,
                        // Stored as received: a memo the wallet cannot decode is a display
                        // concern (see `get_memo`), never a reason to lose the note.
                        memo: output.memo().clone(),
                        commitment_tree_position: None,
                        recipient_key_scope: Some(zip32::Scope::External),
                    });
                }
            }
        }

        #[cfg(feature = "orchard")]
        for output in d_tx.orchard_outputs().iter().chain(d_tx.ironwood_outputs()) {
            #[cfg(feature = "transparent-inputs")]
            {
                tx_has_wallet_outputs = true;
            }
            match output.transfer_type() {
                TransferType::Outgoing => {
                    let recipient = {
                        let receiver = Receiver::Orchard(output.note().0.recipient());
                        let wallet_address = self
                            .accounts
                            .get(*output.account())
                            .map(|acc| {
                                acc.select_receiving_address(self.params.network_type(), &receiver)
                            })
                            .transpose()?
                            .flatten()
                            .unwrap_or_else(|| {
                                receiver.to_zcash_address(self.params.network_type())
                            });

                        Recipient::External {
                            recipient_address: wallet_address,
                            output_pool: PoolType::Shielded(output.value_pool()),
                        }
                    };

                    let sent_tx_output = SentTransactionOutput::from_parts(
                        output.index(),
                        recipient,
                        Zatoshis::from_u64(output.note().0.value().inner())
                            .expect("Orchard-family note value is valid"),
                        Some(output.memo().clone()),
                    );
                    self.sent_notes.put_sent_output(
                        d_tx.tx().txid(),
                        *output.account(),
                        &sent_tx_output,
                    );
                }
                TransferType::WalletInternal | TransferType::AccountInternal => {
                    let recipient = Recipient::InternalShielded {
                        receiving_account: *output.account(),
                        external_address: None,
                        note: Box::new(Note::Orchard {
                            note: output.note().0,
                            pool: output.note().1,
                        }),
                    };
                    let sent_tx_output = SentTransactionOutput::from_parts(
                        output.index(),
                        recipient,
                        Zatoshis::from_u64(output.note().0.value().inner())
                            .expect("Orchard-family note value is valid"),
                        Some(output.memo().clone()),
                    );

                    self.received_notes
                        .insert_received_note(ReceivedNote::from_sent_tx_output(
                            d_tx.tx().txid(),
                            &sent_tx_output,
                        )?);

                    self.sent_notes.put_sent_output(
                        d_tx.tx().txid(),
                        *output.account(),
                        &sent_tx_output,
                    );
                }
                TransferType::Incoming => {
                    self.received_notes.insert_received_note(ReceivedNote {
                        note_id: NoteId::new(
                            d_tx.tx().txid(),
                            output.value_pool(),
                            output.index().try_into()?,
                        ),
                        txid: d_tx.tx().txid(),
                        output_index: output.index().try_into()?,
                        account_id: *output.account(),
                        note: Note::Orchard {
                            note: output.note().0,
                            pool: output.note().1,
                        },
                        nf: None,
                        is_change: false,
                        memo: output.memo().clone(),
                        commitment_tree_position: None,
                        recipient_key_scope: Some(zip32::Scope::External),
                    });
                }
            }
        }

        // If any of the utxos spent in the transaction are ours, mark them as spent.
        #[cfg(feature = "transparent-inputs")]
        for txin in d_tx
            .tx()
            .transparent_bundle()
            .iter()
            .flat_map(|b| b.vin().iter())
        {
            self.mark_transparent_output_spent(&d_tx.tx().txid(), txin.prevout())?;
        }

        // This `if` is just an optimization for cases where we would do nothing in the loop.
        if funding_account.is_some() || cfg!(feature = "transparent-inputs") {
            for (output_index, txout) in d_tx
                .tx()
                .transparent_bundle()
                .iter()
                .flat_map(|b| b.vout().iter())
                .enumerate()
            {
                if let Some(address) = txout.recipient_address() {
                    tracing::debug!(
                        "{:?} output {} has recipient {}",
                        d_tx.tx().txid(),
                        output_index,
                        address.encode(self.params())
                    );

                    // The transaction is not necessarily mined yet, but we want to record
                    // that an output to the address was seen in this tx anyway. This will
                    // advance the gap regardless of whether it is mined, but an output in
                    // an unmined transaction won't advance the range of safe indices.
                    #[cfg(feature = "transparent-inputs")]
                    self.accounts
                        .mark_ephemeral_address_as_seen(&address, d_tx.tx().txid())?;

                    // If the output belongs to the wallet, add it to `transparent_received_outputs`.
                    #[cfg(feature = "transparent-inputs")]
                    if let Some(account_id) = self
                        .accounts
                        .find_account_for_transparent_address(&address)?
                    {
                        tracing::debug!(
                            "{:?} output {} belongs to account {:?}",
                            d_tx.tx().txid(),
                            output_index,
                            account_id
                        );
                        let recipient_key_scope = self
                            .accounts
                            .get(account_id)
                            .ok_or(Error::AccountUnknown(account_id))?
                            .transparent_key_scope_for_address(&address)?;
                        let wallet_transparent_output = WalletTransparentOutput::from_parts(
                            OutPoint::new(
                                d_tx.tx().txid().into(),
                                u32::try_from(output_index).unwrap(),
                            ),
                            txout.clone(),
                            d_tx.mined_height(),
                            Some(account_id),
                            recipient_key_scope,
                            funding_account,
                        )
                        .unwrap();
                        self.put_transparent_output(
                            &wallet_transparent_output,
                            &account_id,
                            false,
                        )?;

                        // Since the wallet created the transparent output, we need to ensure
                        // that any transparent inputs belonging to the wallet will be
                        // discovered.
                        tx_has_wallet_outputs = true;
                    } else {
                        tracing::debug!(
                            "Address {} is not recognized as belonging to any of our accounts.",
                            address.encode(self.params())
                        );
                    }

                    // If a transaction we observe contains spends from our wallet, we will
                    // store its transparent outputs in the same way they would be stored by
                    // create_spend_to_address.
                    if let Some(account_id) = funding_account {
                        let receiver = Receiver::Transparent(address);

                        #[cfg(feature = "transparent-inputs")]
                        let recipient_addr = self
                            .accounts
                            .get(account_id)
                            .map(|acc| {
                                acc.select_receiving_address(self.params.network_type(), &receiver)
                            })
                            .transpose()?
                            .flatten()
                            .unwrap_or_else(|| {
                                receiver.to_zcash_address(self.params.network_type())
                            });

                        #[cfg(not(feature = "transparent-inputs"))]
                        let recipient_addr = receiver.to_zcash_address(self.params.network_type());

                        let recipient = Recipient::External {
                            recipient_address: recipient_addr,
                            output_pool: PoolType::TRANSPARENT,
                        };

                        let sent_tx_output = SentTransactionOutput::from_parts(
                            output_index,
                            recipient,
                            txout.value(),
                            None,
                        );
                        self.sent_notes.put_sent_output(
                            d_tx.tx().txid(),
                            account_id,
                            &sent_tx_output,
                        );
                        // Even though we know the funding account, we don't know that we have
                        // information for all of the transparent inputs to the transaction.
                        #[cfg(feature = "transparent-inputs")]
                        {
                            tx_has_wallet_outputs = true;
                        }
                    }
                } else {
                    tracing::warn!(
                        "Unable to determine recipient address for tx {:?} output {}",
                        d_tx.tx().txid(),
                        output_index
                    );
                }
            }
        }

        // If the transaction has outputs that belong to the wallet as well as transparent
        // inputs, we may need to download the transactions corresponding to the transparent
        // prevout references to determine whether the transaction was created (at least in
        // part) by this wallet.
        #[cfg(feature = "transparent-inputs")]
        if tx_has_wallet_outputs && d_tx.tx().transparent_bundle().is_some() {
            // queue the transparent inputs for enhancement
            self.transaction_data_request_queue
                .queue_status_retrieval(&d_tx.tx().txid());
        }

        #[cfg(feature = "transparent-inputs")]
        {
            let detectable_via_scanning = d_tx.tx().sapling_bundle().is_some();
            #[cfg(feature = "orchard")]
            let detectable_via_scanning = detectable_via_scanning
                | d_tx.tx().orchard_bundle().is_some()
                | d_tx.tx().ironwood_bundle().is_some();

            if d_tx.mined_height().is_none() && !detectable_via_scanning {
                self.transaction_data_request_queue
                    .queue_status_retrieval(&d_tx.tx().txid());
            }
        }
        self.transaction_data_request_queue
            .remove_enhancement(&d_tx.tx().txid());
        Ok(())
    }

    fn set_tx_trust(&mut self, _txid: TxId, _trusted: bool) -> Result<(), Error> {
        todo!()
    }

    /// Truncates the database to the given height.
    ///
    /// If the requested height is greater than or equal to the height of the last scanned
    /// block, this function does nothing.
    ///
    /// This should only be executed inside a transactional context.
    fn truncate_to_height(&mut self, max_height: BlockHeight) -> Result<BlockHeight, Error> {
        let truncation_height = {
            // This is the intersection of all the checkpoint heights from the sapling and orchard tree.
            let mut checkpoint_heights = BTreeSet::new();
            self.sapling_tree.store().for_each_checkpoint(
                self.sapling_tree.store().checkpoint_count()?,
                |height, _| {
                    checkpoint_heights.insert(u32::from(*height));
                    Ok(())
                },
            )?;
            #[cfg(feature = "orchard")]
            {
                let mut orchard_checkpoint_heights = BTreeSet::new();
                self.orchard_tree.store().for_each_checkpoint(
                    self.orchard_tree.store().checkpoint_count()?,
                    |height, _| {
                        orchard_checkpoint_heights.insert(u32::from(*height));
                        Ok(())
                    },
                )?;

                checkpoint_heights = checkpoint_heights
                    .intersection(&orchard_checkpoint_heights)
                    .copied()
                    .collect();

                let mut ironwood_checkpoint_heights = BTreeSet::new();
                self.ironwood_tree.store().for_each_checkpoint(
                    self.ironwood_tree.store().checkpoint_count()?,
                    |height, _| {
                        ironwood_checkpoint_heights.insert(u32::from(*height));
                        Ok(())
                    },
                )?;
                checkpoint_heights = checkpoint_heights
                    .intersection(&ironwood_checkpoint_heights)
                    .copied()
                    .collect();
            }
            // All the checkpoints that are greater than the truncation height
            let over = checkpoint_heights.split_off(&(u32::from(max_height + 1)));
            let mut rewindable_height = None;
            for height in checkpoint_heights.iter().rev().copied() {
                let height = BlockHeight::from(height);
                if !checkpoint_can_be_truncated(&self.sapling_tree, height)? {
                    continue;
                }
                #[cfg(feature = "orchard")]
                if !checkpoint_can_be_truncated(&self.orchard_tree, height)?
                    || !checkpoint_can_be_truncated(&self.ironwood_tree, height)?
                {
                    continue;
                }
                rewindable_height = Some(height);
                break;
            }
            rewindable_height.ok_or(Error::RequestedRewindInvalid(
                over.first().copied().map(Into::into),
                max_height,
            ))
        }?;

        // Recall where we synced up to previously.
        let last_scanned_height = self.blocks.keys().max().copied().unwrap_or_else(|| {
            self.params
                .activation_height(NetworkUpgrade::Sapling)
                .expect("Sapling activation height must be available.")
                - 1
        });

        // Invalidate outstanding network replies before the first mutation. This
        // also covers rewinds of transparent history above the last scanned block,
        // and partial failure of a subsequent tree truncation.
        self.chain_state_revision = crate::ChainStateRevision::new();

        // Delete from the scanning queue any range with a start height greater than the
        // truncation height, and then truncate any remaining range by setting the end
        // equal to the truncation height + 1. This sets our view of the chain tip back
        // to the retained height.
        self.scan_queue
            .delete_starts_greater_than_equal_to(truncation_height + 1);
        self.scan_queue.truncate_ends_to(truncation_height + 1);

        #[cfg(feature = "transparent-inputs")]
        for account in self.accounts.values_mut() {
            for candidate in account.internal_address_discovery.values_mut() {
                candidate.checked_height = candidate
                    .checked_height
                    .map(|height| height.min(truncation_height));
            }
        }

        // Mark transparent utxos as un-mined. Since the TXO is now not mined, it would ideally be
        // considered to have been returned to the mempool; it _might_ be spendable in this state, but
        // we must also set its max_observed_unspent_height field to NULL because the transaction may
        // be rendered entirely invalid by a reorg that alters anchor(s) used in constructing shielded
        // spends in the transaction.
        self.transparent_received_outputs
            .iter_mut()
            .for_each(|(_, txo)| {
                if let Some(mined_height) = self
                    .tx_table
                    .get(&txo.transaction_id)
                    .and_then(|tx| tx.mined_height())
                {
                    if mined_height <= truncation_height {
                        txo.max_observed_unspent_height = Some(truncation_height)
                    } else {
                        txo.max_observed_unspent_height = None
                    }
                }
            });

        // Un-mine transactions. This must be done outside of the last_scanned_height check because
        // transaction entries may be created as a consequence of receiving transparent TXOs.
        self.tx_table
            .unmine_transactions_greater_than(truncation_height);

        // Sync can import subtree roots beyond the last scanned block. Discard those roots
        // and their completion heights when they belong to the rewound chain.
        let has_rewound_roots = self.sapling_tip_shard_end_height() > Some(truncation_height);
        #[cfg(feature = "orchard")]
        let has_rewound_roots = has_rewound_roots
            || self.orchard_tip_shard_end_height() > Some(truncation_height)
            || self.ironwood_tip_shard_end_height() > Some(truncation_height);
        if truncation_height < last_scanned_height || has_rewound_roots {
            self.with_sapling_tree_mut(|tree| {
                tree.truncate_to_checkpoint(&truncation_height).map(|_| ())
            })?;
            #[cfg(feature = "orchard")]
            self.with_orchard_tree_mut(|tree| {
                tree.truncate_to_checkpoint(&truncation_height).map(|_| ())
            })?;
            #[cfg(feature = "orchard")]
            self.with_ironwood_tree_mut(|tree| {
                tree.truncate_to_checkpoint(&truncation_height).map(|_| ())
            })?;
            self.sapling_tree_shard_end_heights
                .retain(|_, height| *height <= truncation_height);
            #[cfg(feature = "orchard")]
            {
                self.orchard_tree_shard_end_heights
                    .retain(|_, height| *height <= truncation_height);
                self.ironwood_tree_shard_end_heights
                    .retain(|_, height| *height <= truncation_height);
            }
        }

        if truncation_height < last_scanned_height {
            // Do not delete sent notes; this can contain data that is not recoverable
            // from the chain. Wallets must continue to operate correctly in the
            // presence of stale sent notes that link to unmined transactions.
            // Also, do not delete received notes; they may contain memo data that is
            // not recoverable; balance APIs must ensure that un-mined received notes
            // do not count towards spendability or transaction balalnce.

            // Now that they aren't depended on, delete un-mined blocks.
            self.blocks.retain(|height, _| *height <= truncation_height);

            // These maps can contain entries above the scanned block range to support
            // non-linear scanning. They must follow the selected chain across a rewind.
            self.tx_locator.truncate_to_height(truncation_height);
            self.nullifiers.truncate_to_height(truncation_height);
        }
        Ok(truncation_height)
    }

    fn truncate_to_chain_state(&mut self, _chain_state: ChainState) -> Result<(), Error> {
        todo!()
    }

    fn rewind_to_chain_state(
        &mut self,
        _chain_state: ChainState,
        _reset_account_birthdays: HashSet<AccountId>,
    ) -> Result<(), RewindError<AccountId, Error>> {
        todo!()
    }

    fn import_account_hd(
        &mut self,
        _account_name: &str,
        _seed: &SecretVec<u8>,
        _account_index: zip32::AccountId,
        _birthday: &AccountBirthday,
        _key_source: Option<&str>,
    ) -> Result<(Self::Account, UnifiedSpendingKey), Error> {
        unimplemented!(
            "Memwallet does not support adding accounts from seed phrases.
Instead derive the ufvk in the calling code and import it using `import_account_ufvk`"
        )
    }

    fn import_account_ufvk(
        &mut self,
        account_name: &str,
        unified_key: &UnifiedFullViewingKey,
        birthday: &AccountBirthday,
        purpose: AccountPurpose,
        key_source: Option<&str>,
    ) -> Result<Self::Account, Error> {
        tracing::debug!("import_account_ufvk");
        let (_id, account) = self.add_account(
            account_name,
            AccountSource::Imported {
                purpose,
                key_source: key_source.map(str::to_owned),
            },
            unified_key.to_owned(),
            birthday.clone(),
        )?;
        Ok(account)
    }

    fn store_transactions_to_be_sent(
        &mut self,
        transactions: &[SentTransaction<AccountId>],
    ) -> Result<(), Error> {
        tracing::debug!("store_transactions_to_be_sent");
        for sent_tx in transactions {
            self.tx_table.put_tx_data(
                sent_tx.tx(),
                Some(sent_tx.fee_amount()),
                Some(sent_tx.target_height()),
            );
            let mut detectable_via_scanning = false;
            // Mark sapling notes as spent
            if let Some(bundle) = sent_tx.tx().sapling_bundle() {
                detectable_via_scanning = true;
                for spend in bundle.shielded_spends() {
                    self.mark_sapling_note_spent(*spend.nullifier(), sent_tx.tx().txid())?;
                }
            }
            // Mark orchard notes as spent
            if let Some(_bundle) = sent_tx.tx().orchard_bundle() {
                #[cfg(feature = "orchard")]
                {
                    detectable_via_scanning = true;
                    for action in _bundle.actions() {
                        match self.mark_orchard_note_spent(*action.nullifier(), sent_tx.tx().txid())
                        {
                            Ok(()) => {}
                            Err(Error::NoteNotFound) => {
                                // This is expected as some of the actions will be new outputs we don't have notes for
                                // The ones we do recognize will be marked as spent
                            }
                            Err(e) => return Err(e),
                        }
                    }
                }

                #[cfg(not(feature = "orchard"))]
                panic!("Sent a transaction with Orchard Actions without `orchard` enabled?");
            }
            if let Some(_bundle) = sent_tx.tx().ironwood_bundle() {
                #[cfg(feature = "orchard")]
                {
                    detectable_via_scanning = true;
                    for action in _bundle.actions() {
                        match self
                            .mark_ironwood_note_spent(*action.nullifier(), sent_tx.tx().txid())
                        {
                            Ok(()) | Err(Error::NoteNotFound) => {}
                            Err(e) => return Err(e),
                        }
                    }
                }

                #[cfg(not(feature = "orchard"))]
                panic!("Sent a transaction with Ironwood Actions without `orchard` enabled?");
            }
            // Mark transparent UTXOs as spent
            #[cfg(feature = "transparent-inputs")]
            for utxo_outpoint in sent_tx.utxos_spent() {
                self.mark_transparent_output_spent(&sent_tx.tx().txid(), utxo_outpoint)?;
            }

            for output in sent_tx.outputs() {
                self.sent_notes.insert_sent_output(sent_tx, output);

                match output.recipient() {
                    Recipient::InternalShielded { .. } => {
                        self.received_notes.insert_received_note(
                            ReceivedNote::from_sent_tx_output(sent_tx.tx().txid(), output)?,
                        );
                    }
                    #[cfg(feature = "transparent-inputs")]
                    Recipient::EphemeralTransparent {
                        receiving_account,
                        ephemeral_address,
                        outpoint,
                    } => {
                        let txo = WalletTransparentOutput::from_parts(
                            outpoint.clone(),
                            TxOut::new(output.value(), ephemeral_address.script().into()),
                            None,
                            Some(*receiving_account),
                            Some(TransparentKeyScope::EPHEMERAL),
                            Some(*sent_tx.funding_account()),
                        )
                        .unwrap();
                        self.put_transparent_output(&txo, receiving_account, true)?;
                        if let Some(account) = self.accounts.get_mut(*receiving_account) {
                            account.mark_ephemeral_address_as_used(
                                ephemeral_address,
                                sent_tx.tx().txid(),
                            )?
                        }
                    }
                    #[cfg(feature = "transparent-inputs")]
                    Recipient::InternalTransparent {
                        receiving_account,
                        recipient_address,
                    } => {
                        let txo = WalletTransparentOutput::from_parts(
                            OutPoint::new(
                                sent_tx.tx().txid().into(),
                                u32::try_from(output.output_index())
                                    .expect("transparent output index fits into a u32"),
                            ),
                            TxOut::new(output.value(), recipient_address.script().into()),
                            None,
                            Some(*receiving_account),
                            None,
                            Some(*sent_tx.funding_account()),
                        )
                        .expect("transparent internal recipient has a standard address script");
                        self.put_transparent_output(&txo, receiving_account, true)?;
                    }
                    _ => {}
                }
            }

            // Orchard transactions may be broadcast through zero-indexer before the
            // ordinary chain scanner sees them, so query their status as well.
            if !detectable_via_scanning || sent_tx.tx().orchard_bundle().is_some() {
                self.transaction_data_request_queue
                    .queue_status_retrieval(&sent_tx.tx().txid());
            }
        }

        Ok(())
    }

    fn set_transaction_status(
        &mut self,
        txid: TxId,
        status: TransactionStatus,
    ) -> Result<(), Error> {
        tracing::debug!("set_transaction_status");
        // These statuses describe the chain data source's own view, which can lag what scanning
        // observed. An observation from a block wins, as it does in the sqlite backend, whose
        // update carries the same `mined_height IS NULL` guard. Keeping it also keeps the
        // transaction's notes spendable, since spendability counts confirmations from its height.
        if matches!(
            status,
            TransactionStatus::TxidNotRecognized | TransactionStatus::NotInMainChain
        ) && matches!(
            self.tx_table.tx_status(&txid),
            Some(TransactionStatus::Mined(_))
        ) {
            tracing::warn!(
                "Ignoring {status:?} for {txid:?}, which the wallet has seen mined"
            );
            return Ok(());
        }
        // A transaction the server cannot provide, or reports as no longer on the main chain, is
        // terminal for enhancement: retrying cannot succeed. The request is dropped even when no
        // row matches, matching the sqlite backend, whose deletion does not depend on the update.
        if matches!(
            status,
            TransactionStatus::TxidNotRecognized | TransactionStatus::NotInMainChain
        ) {
            self.transaction_data_request_queue
                .remove_enhancement(&txid);
        }
        self.tx_table.set_transaction_status(&txid, status)?;
        #[cfg(feature = "transparent-inputs")]
        self.ensure_internal_address_gaps()?;
        let request_resolved = match status {
            // A mined height came from a block, so the observation has its answer, but the request
            // stays queued: the request query does not offer it while the height is known, and a
            // rewind that unmines the transaction makes it active again. The sqlite backend keeps
            // the same intent for the same reason.
            TransactionStatus::Mined(_) => false,
            TransactionStatus::TxidNotRecognized | TransactionStatus::NotInMainChain => {
                match (
                    self.tx_table.get(&txid).and_then(|tx| tx.expiry_height()),
                    self.chain_height()?,
                ) {
                    (Some(expiry_height), Some(chain_height)) => chain_height > expiry_height,
                    _ => false,
                }
            }
        };
        if request_resolved {
            self.transaction_data_request_queue
                .remove_status_retrieval(&txid);
        }
        Ok(())
    }

    #[cfg(feature = "transparent-inputs")]
    fn reserve_next_n_ephemeral_addresses(
        &mut self,
        account_id: AccountId,
        n: usize,
    ) -> Result<Vec<(TransparentAddress, TransparentAddressMetadata)>, Error> {
        use zcash_keys::keys::AddressGenerationError;
        // TODO: We need to implement first_unsafe_index to make sure we dont violate gap invarient

        use zcash_keys::keys::transparent::NonHardenedChildIndex;
        let first_unsafe = self.first_unsafe_index(account_id)?;
        if let Some(account) = self.accounts.get_mut(account_id) {
            let first_unreserved = account.first_unreserved_index()?;

            let allocation = range_from(first_unreserved, u32::try_from(n).unwrap());

            if allocation.len() < n {
                return Err(AddressGenerationError::DiversifierSpaceExhausted.into());
            }
            if allocation.end > first_unsafe {
                return Err(Error::ReachedGapLimit(
                    account_id,
                    core::cmp::max(first_unreserved, first_unsafe),
                ));
            }
            let _reserved = account.reserve_until(allocation.end)?;
            self.get_known_ephemeral_addresses(
                account_id,
                Some(
                    NonHardenedChildIndex::from_index(allocation.start).expect("Bad Index")
                        ..NonHardenedChildIndex::from_index(allocation.end).expect("Bad Index"),
                ),
            )
        } else {
            Err(Error::AccountUnknown(account_id))
        }
    }

    #[cfg(feature = "transparent-inputs")]
    fn reserve_next_n_internal_addresses(
        &mut self,
        account_id: AccountId,
        n: usize,
    ) -> Result<Vec<(TransparentAddress, TransparentAddressMetadata)>, Error> {
        use zcash_keys::keys::AddressGenerationError;

        if n == 0 {
            return Ok(vec![]);
        }

        let exposed_at_height = self.chain_height()?.ok_or(Error::ChainHeightUnknown)?;
        let first_gap_index = self.first_internal_gap_index(account_id)?;
        let first_unsafe = self.first_internal_unsafe_index(account_id)?;
        let account = self
            .accounts
            .get_mut(account_id)
            .ok_or(Error::AccountUnknown(account_id))?;
        let first_unreserved = account.next_internal_address_index()?;
        let allocation = range_from(first_unreserved, u32::try_from(n)?);

        if allocation.len() < n {
            return Err(AddressGenerationError::DiversifierSpaceExhausted.into());
        }
        if allocation.end > first_unsafe {
            return Err(Error::ReachedGapLimit(
                account_id,
                core::cmp::max(first_unreserved, first_unsafe),
            ));
        }

        account.reserve_internal_addresses(allocation.start, n, exposed_at_height, first_gap_index)
    }

    fn get_address_for_index(
        &mut self,
        account: AccountId,
        diversifier_index: DiversifierIndex,
        request: UnifiedAddressRequest,
    ) -> Result<Option<UnifiedAddress>, Error> {
        if let Some(account) = self.accounts.get_mut(account) {
            Ok(Some(account.address_at(diversifier_index, request)?))
        } else {
            Ok(None)
        }
    }

    #[cfg(feature = "transparent-inputs")]
    fn notify_address_checked(
        &mut self,
        request: TransactionsInvolvingAddress,
        as_of_height: BlockHeight,
    ) -> Result<(), Error> {
        use zcash_client_backend::data_api::{OutputStatusFilter, TransactionStatusFilter};

        // Only complete mined history proves the absence of historical uses or
        // spends. UTXO-only and mempool-only responses cannot advance this cursor.
        let full_history = request.output_status_filter() == &OutputStatusFilter::All
            && request.tx_status_filter() != &TransactionStatusFilter::Mempool;
        for account in self.accounts.values_mut() {
            let birthday = account.birthday().height();
            for candidate in account.internal_address_discovery.values_mut() {
                if full_history && candidate.address == request.address() {
                    let next = candidate
                        .checked_height
                        .map_or(birthday, |height| height + 1);
                    // Only contiguous, fully completed history ranges advance
                    // discovery. An out-of-order suffix cannot skip older use.
                    if request.block_range_start() <= next && as_of_height >= next {
                        candidate.checked_height = Some(as_of_height);
                    }
                }
            }
        }
        self.transaction_data_request_queue.0.retain(|pending| {
            !matches!(pending, zcash_client_backend::data_api::TransactionDataRequest::TransactionsInvolvingAddress(queued)
                if queued == &request && queued.block_range_end().is_some_and(|end| as_of_height >= end - 1))
        });
        for (outpoint, output) in self.transparent_received_outputs.iter_mut() {
            if full_history
                && output.address == request.address()
                && !self
                    .transparent_received_output_spends
                    .contains_key(outpoint)
            {
                output.max_observed_unspent_height = Some(
                    output
                        .max_observed_unspent_height
                        .map_or(as_of_height, |height| height.max(as_of_height)),
                );
            }
        }
        Ok(())
    }

    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_pubkey(
        &mut self,
        _account: AccountId,
        _pubkey: secp256k1::PublicKey,
    ) -> Result<(), Error> {
        todo!()
    }

    #[cfg(feature = "transparent-key-import")]
    fn import_standalone_transparent_script(
        &mut self,
        _account: AccountId,
        _script: zcash_script::script::Redeem,
    ) -> Result<(), Error> {
        todo!()
    }
}

#[cfg(feature = "transparent-inputs")]
fn range_from(i: u32, n: u32) -> Range<u32> {
    let first = core::cmp::min(1 << 31, i);
    let last = core::cmp::min(1 << 31, i.saturating_add(n));
    first..last
}

use zcash_keys::address::Receiver;
use zcash_keys::encoding::AddressCodec;
#[cfg(test)]
mod tests {
    use shardtree::store::{Checkpoint, ShardStore};
    use zcash_primitives::block::BlockHash;
    use zcash_protocol::consensus::{Parameters, TxIndex};

    use super::*;

    #[cfg(feature = "orchard")]
    #[test]
    fn aligned_subtree_preserves_witnesses_and_checks_the_stored_root() {
        use orchard::tree::MerkleHashOrchard as Node;

        type TestTree = ShardTree<MemoryShardStore<Node, BlockHeight>, 13, 11>;
        let leaf = |i: u32| {
            let mut bytes = [0; 32];
            bytes[..4].copy_from_slice(&i.to_le_bytes());
            Node::from_bytes(&bytes).unwrap()
        };
        let before = BlockHeight::from_u32(100);
        let marked = Position::from(1023);
        let mut initial = Frontier::<Node, 13>::empty();
        assert!(initial.append_batch(&(0..1023).map(leaf).collect::<Vec<_>>()));
        let mut expected = initial.clone();
        expected.append(leaf(1023));
        let at_note = expected.root();
        for i in 1024..4097 {
            expected.append(leaf(i));
        }

        let apply = |tree: &mut TestTree| {
            let leaves = (1023..4097)
                .map(|i| {
                    let retention = Retention::Checkpoint {
                        id: before + (i - 1022),
                        marking: if i == 1023 { Marking::Marked } else { Marking::None },
                    };
                    Some((leaf(i), retention))
                })
                .collect();
            let heights = BTreeMap::from([(before + 1, 1024), (before + 3074, 4097)]);
            let scanned = build_scanned_tree(leaves, marked, 11, heights);
            apply_scanned_tree(tree, &initial, before, &BTreeSet::new(), scanned)
        };
        let mut tree = TestTree::new(MemoryShardStore::empty(), 10);
        apply(&mut tree).unwrap();
        let witness = tree.witness_at_checkpoint_id(marked, &(before + 3074)).unwrap().unwrap();
        assert_eq!(witness.root(leaf(1023)), expected.root());
        tree.truncate_to_checkpoint(&(before + 1)).unwrap();
        let witness = tree.witness_at_checkpoint_id(marked, &(before + 1)).unwrap().unwrap();
        assert_eq!(witness.root(leaf(1023)), at_note);

        let mut conflicting = TestTree::new(MemoryShardStore::empty(), 10);
        conflicting.insert(Address::from_parts(11.into(), 0), leaf(0)).unwrap();
        assert!(apply(&mut conflicting).is_err());

        // The next shard is incomplete, so a parent hash alone cannot reveal
        // the conflict with its stored left child.
        let mut partial = TestTree::new(MemoryShardStore::empty(), 10);
        partial.insert(Address::from_parts(10.into(), 2), leaf(0)).unwrap();
        assert!(apply(&mut partial).is_err());
    }

    #[test]
    fn scanned_checkpoint_window_preserves_notes_and_sparse_anchors() {
        use zcash_client_backend::{
            data_api::chain::scan_cached_blocks,
            proto::compact_formats::{ChainMetadata, CompactBlock},
            scanning::testing::fake_compact_block,
        };

        let network = consensus::Network::TestNetwork;
        let birthday = BlockHeight::from_u32(3_000_000);
        let mut db = MemoryWalletDb::new(network, PRUNING_DEPTH as usize);
        let ufvk = UnifiedSpendingKey::from_seed(&network, &[42; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        let anchor = ChainState::empty(birthday - 1, BlockHash([0; 32]));
        db.import_account_ufvk(
            "checkpoint window test",
            &ufvk,
            &AccountBirthday::from_parts(anchor.clone(), None),
            AccountPurpose::ViewOnly,
            None,
        )
        .unwrap();
        db.update_chain_tip(birthday + PRUNING_DEPTH + 2).unwrap();
        let retained_height = birthday + 2;
        db.sapling_tree.ensure_retained(retained_height).unwrap();

        let note_block = fake_compact_block(
            birthday,
            anchor.block_hash(),
            sapling::Nullifier([0; 32]),
            ufvk.sapling().unwrap(),
            Zatoshis::const_from_u64(50_000),
            false,
            Some((0, 0)),
        );
        let note_tree_size = note_block
            .chain_metadata
            .as_ref()
            .unwrap()
            .sapling_commitment_tree_size;
        let note_position = Position::from(u64::from(note_tree_size) - 1);
        let other_ufvk = UnifiedSpendingKey::from_seed(&network, &[43; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        let next_block = fake_compact_block(
            birthday + 1,
            BlockHash(note_block.hash.as_slice().try_into().unwrap()),
            sapling::Nullifier([1; 32]),
            other_ufvk.sapling().unwrap(),
            Zatoshis::const_from_u64(50_000),
            false,
            Some((note_tree_size, 0)),
        );
        let sapling_tree_size = next_block
            .chain_metadata
            .as_ref()
            .unwrap()
            .sapling_commitment_tree_size;
        let checkpoint_position = Position::from(u64::from(sapling_tree_size) - 1);
        let mut previous_hash = next_block.hash.clone();
        let mut blocks = BTreeMap::from([(birthday, note_block), (birthday + 1, next_block)]);
        for offset in 2..=4 {
            let hash = vec![offset as u8; 32];
            let height = birthday + offset;
            blocks.insert(
                height,
                CompactBlock {
                    height: height.into(),
                    hash: hash.clone(),
                    prev_hash: previous_hash,
                    chain_metadata: Some(ChainMetadata {
                        sapling_commitment_tree_size: sapling_tree_size,
                        ..Default::default()
                    }),
                    ..Default::default()
                },
            );
            previous_hash = hash;
        }
        let cache = crate::MemBlockCache::new();
        *cache.0.write().unwrap() = blocks;
        scan_cached_blocks(&network, &cache, &mut db, birthday, &anchor, 5).unwrap();

        let checkpoints = db.sapling_tree.store();
        assert!(checkpoints.get_checkpoint(&birthday).unwrap().is_none());
        assert!(checkpoints.get_checkpoint(&(birthday + 1)).unwrap().is_none());
        assert_eq!(db.get_received_notes().iter().count(), 1);
        for height in [retained_height, birthday + 3, birthday + 4] {
            assert_eq!(
                checkpoints.get_checkpoint(&height).unwrap().unwrap().position(),
                Some(checkpoint_position)
            );
            assert!(
                db.sapling_tree
                    .witness_at_checkpoint_id(note_position, &height)
                    .unwrap()
                    .is_some()
            );
            #[cfg(feature = "orchard")]
            {
                assert!(db.orchard_tree.store().get_checkpoint(&height).unwrap().is_some());
                assert!(db.ironwood_tree.store().get_checkpoint(&height).unwrap().is_some());
            }
        }
        let mut snapshot = Vec::new();
        db.encode(&mut snapshot).unwrap();
        let mut restored = MemoryWalletDb::decode_new(snapshot.as_slice(), network, 100).unwrap();
        assert_eq!(restored.truncate_to_height(birthday + 3).unwrap(), birthday + 3);
        assert!(
            restored.sapling_tree
                .witness_at_checkpoint_id(note_position, &(birthday + 3))
                .unwrap()
                .is_some()
        );

        assert_eq!(db.truncate_to_height(birthday + 3).unwrap(), birthday + 3);
        assert!(db.get_block_hash(birthday + 4).unwrap().is_none());
        assert!(
            db.sapling_tree
                .witness_at_checkpoint_id(note_position, &(birthday + 3))
                .unwrap()
                .is_some()
        );
    }

    #[test]
    fn wallet_summary_is_none_when_the_chain_tip_is_known_but_no_account_exists() {
        use zcash_client_backend::data_api::wallet::ConfirmationsPolicy;

        let mut wallet = MemoryWalletDb::new(consensus::Network::TestNetwork, 100);
        wallet.update_chain_tip(3_000_000.into()).unwrap();
        assert!(!wallet.scan_queue.0.is_empty());
        assert_eq!(wallet.get_wallet_birthday().unwrap(), None);

        assert!(wallet.get_wallet_summary(ConfirmationsPolicy::default()).unwrap().is_none());
    }

    #[test]
    fn queue_rescan_reopens_scanned_range_without_touching_neighbors() {
        let mut wallet = MemoryWalletDb::new(consensus::Network::TestNetwork, 100);
        wallet.scan_queue.0 = vec![(10.into(), 30.into(), ScanPriority::Scanned)];

        wallet.queue_rescan(15.into()..25.into()).unwrap();
        assert_eq!(
            wallet.scan_queue.0,
            vec![
                (10.into(), 15.into(), ScanPriority::Scanned),
                (15.into(), 25.into(), ScanPriority::Historic),
                (25.into(), 30.into(), ScanPriority::Scanned),
            ]
        );
        let before = wallet.scan_queue.clone();
        wallet.queue_rescan(20.into()..20.into()).unwrap();
        assert_eq!(wallet.scan_queue, before);
    }

    #[test]
    fn prune_scan_queue_preserves_bookkeeping_and_counts_ranges() {
        let mut wallet = MemoryWalletDb::new(consensus::Network::TestNetwork, 100);
        let range = |start: u32, end: u32, priority| (start.into(), end.into(), priority);
        wallet.scan_queue.0 = vec![
            range(1, 10, ScanPriority::Ignored),
            range(10, 20, ScanPriority::FoundNote),
            range(20, 30, ScanPriority::Scanned),
            range(30, 50, ScanPriority::Historic),
            range(50, 60, ScanPriority::ChainTip),
        ];
        assert_eq!(
            wallet
                .prune_scan_queue_below(40.into(), Some(ScanPriority::OpenAdjacent))
                .unwrap(),
            1
        );
        assert_eq!(
            wallet.scan_queue.0,
            vec![
                range(1, 10, ScanPriority::Ignored),
                range(10, 20, ScanPriority::FoundNote),
                range(20, 30, ScanPriority::Scanned),
                range(30, 40, ScanPriority::Ignored),
                range(40, 50, ScanPriority::Historic),
                range(50, 60, ScanPriority::ChainTip),
            ]
        );
        assert_eq!(
            wallet
                .prune_scan_queue_below(40.into(), Some(ScanPriority::OpenAdjacent))
                .unwrap(),
            0
        );
        assert_eq!(wallet.prune_scan_queue_below(40.into(), None).unwrap(), 4);
        assert_eq!(
            wallet.scan_queue.0,
            vec![
                range(40, 50, ScanPriority::Historic),
                range(50, 60, ScanPriority::ChainTip),
            ]
        );
    }

    #[test]
    fn prune_scan_queue_coalesces_ignored_ranges_and_raises_unretained_floor() {
        let mut wallet = MemoryWalletDb::new(consensus::Network::TestNetwork, 100);
        wallet.scan_queue.0 = vec![
            (1.into(), 10.into(), ScanPriority::Ignored),
            (10.into(), 30.into(), ScanPriority::Historic),
        ];
        assert_eq!(
            wallet
                .prune_scan_queue_below(20.into(), Some(ScanPriority::OpenAdjacent))
                .unwrap(),
            2
        );
        assert_eq!(
            wallet.scan_queue.0,
            vec![
                (1.into(), 20.into(), ScanPriority::Ignored),
                (20.into(), 30.into(), ScanPriority::Historic),
            ]
        );
        assert_eq!(wallet.prune_scan_queue_below(20.into(), None).unwrap(), 1);
        assert_eq!(
            wallet
                .prune_scan_queue_below(30.into(), Some(ScanPriority::OpenAdjacent))
                .unwrap(),
            1
        );
        assert!(wallet.scan_queue.0.is_empty());
    }

    fn empty_block(height: BlockHeight) -> MemoryWalletBlock {
        MemoryWalletBlock {
            height,
            hash: BlockHash([0; 32]),
            block_time: 0,
            _transactions: HashSet::new(),
            _memos: HashMap::new(),
            sapling_commitment_tree_size: Some(0),
            sapling_output_count: Some(0),
            #[cfg(feature = "orchard")]
            orchard_commitment_tree_size: Some(0),
            #[cfg(feature = "orchard")]
            orchard_action_count: Some(0),
            #[cfg(feature = "orchard")]
            ironwood_commitment_tree_size: Some(0),
            #[cfg(feature = "orchard")]
            ironwood_action_count: Some(0),
        }
    }

    #[test]
    fn truncate_removes_nullifier_locators_from_the_rewound_chain() {
        let mut wallet = MemoryWalletDb::new(consensus::Network::TestNetwork, 100);
        let retained_height = wallet
            .params
            .activation_height(NetworkUpgrade::Sapling)
            .expect("testnet has a Sapling activation height");
        let rewound_height = retained_height + 1;

        for height in [retained_height, rewound_height] {
            wallet
                .sapling_tree
                .store_mut()
                .add_checkpoint(height, Checkpoint::tree_empty())
                .expect("Sapling checkpoint insertion succeeds");
            #[cfg(feature = "orchard")]
            wallet
                .orchard_tree
                .store_mut()
                .add_checkpoint(height, Checkpoint::tree_empty())
                .expect("Orchard checkpoint insertion succeeds");
            #[cfg(feature = "orchard")]
            wallet
                .ironwood_tree
                .store_mut()
                .add_checkpoint(height, Checkpoint::tree_empty())
                .expect("Ironwood checkpoint insertion succeeds");
            wallet.blocks.insert(height, empty_block(height));
        }

        let retained_txid = TxId::from_bytes([1; 32]);
        let orphaned_txid = TxId::from_bytes([2; 32]);
        let replacement_txid = TxId::from_bytes([3; 32]);
        let retained_nullifier = sapling::Nullifier::from_slice(&[1; 32]).unwrap();
        let orphaned_nullifier = sapling::Nullifier::from_slice(&[2; 32]).unwrap();
        let replacement_nullifier = sapling::Nullifier::from_slice(&[3; 32]).unwrap();

        wallet
            .insert_sapling_nullifier_map(
                retained_height,
                &[(TxIndex::from(0u16), retained_txid, vec![retained_nullifier])],
            )
            .unwrap();
        wallet
            .insert_sapling_nullifier_map(
                rewound_height,
                &[(TxIndex::from(0u16), orphaned_txid, vec![orphaned_nullifier])],
            )
            .unwrap();

        assert_eq!(
            wallet.truncate_to_height(retained_height).unwrap(),
            retained_height
        );

        wallet
            .insert_sapling_nullifier_map(
                rewound_height,
                &[(
                    TxIndex::from(0u16),
                    replacement_txid,
                    vec![replacement_nullifier],
                )],
            )
            .expect("the replacement chain locator does not conflict after rewind");

        assert_eq!(
            wallet.tx_locator.get(retained_height, 0),
            Some(&retained_txid)
        );
        assert_eq!(
            wallet.tx_locator.get(rewound_height, 0),
            Some(&replacement_txid)
        );
        assert_eq!(
            wallet
                .nullifiers
                .get(&Nullifier::Sapling(retained_nullifier)),
            Some(&(retained_height, 0))
        );
        assert!(
            wallet
                .nullifiers
                .get(&Nullifier::Sapling(orphaned_nullifier))
                .is_none()
        );
    }

    /// Re-saving a block keeps the transactions and memos an earlier scan associated with it: a
    /// re-scan of a block whose only wallet relevance is a spend may report fewer of them.
    #[test]
    fn a_re_saved_block_keeps_its_transactions_and_memos() {
        use zcash_protocol::memo::MemoBytes;

        let height = BlockHeight::from_u32(10);
        let block = |transactions: Vec<TxId>, memos: Vec<(NoteId, MemoBytes)>| MemoryWalletBlock {
            height,
            hash: zcash_primitives::block::BlockHash([1; 32]),
            block_time: 0,
            _transactions: transactions.into_iter().collect(),
            _memos: memos.into_iter().collect(),
            sapling_commitment_tree_size: Some(1),
            sapling_output_count: Some(1),
            #[cfg(feature = "orchard")]
            orchard_commitment_tree_size: Some(0),
            #[cfg(feature = "orchard")]
            orchard_action_count: Some(0),
            #[cfg(feature = "orchard")]
            ironwood_commitment_tree_size: Some(0),
            #[cfg(feature = "orchard")]
            ironwood_action_count: Some(0),
        };
        let spend_only = TxId::from_bytes([1; 32]);
        let known_note = NoteId::new(TxId::from_bytes([2; 32]), ShieldedPool::Sapling, 0);
        let memo = MemoBytes::from_bytes(&[0x00, 0x41]).unwrap();
        let existing = block(vec![spend_only], vec![(known_note, memo.clone())]);

        // The re-scan reports nothing about this block.
        let merged = merge_block_associations(&existing, block(vec![], vec![]));

        assert!(merged._transactions.contains(&spend_only));
        assert_eq!(merged._memos.get(&known_note), Some(&memo));

        let mut replacement = block(vec![], vec![]);
        replacement.hash = zcash_primitives::block::BlockHash([2; 32]);
        assert_eq!(merge_block_associations(&existing, replacement.clone()), replacement);
    }

    /// A snapshot written before requests were queued at discovery carries transactions whose
    /// data is missing but no request for them. Loading it must recover those requests, or the
    /// upgrade would silently stop enhancing them.
    #[test]
    fn a_snapshot_without_queued_enhancements_recovers_them() {
        use zcash_client_backend::data_api::{TransactionDataRequest, TransactionStatus, WalletRead};
        use zcash_primitives::transaction::{TransactionData, TxVersion};

        let params = consensus::Network::TestNetwork;
        let mut wallet = MemoryWalletDb::new(params, 100);
        let tx = TransactionData::from_parts(
            TxVersion::V5,
            consensus::BranchId::Nu6,
            0,
            BlockHeight::from_u32(1_000),
            None,
            None,
            None,
            None,
        )
        .freeze()
        .unwrap();
        let pending_txid = tx.txid();
        // The shape an older snapshot has: a transaction row without raw data, and no queue entry.
        wallet.tx_table.put_tx_partial(&pending_txid, &None, None);
        let settled_txid = TxId::from_bytes([6; 32]);
        wallet.tx_table.put_tx_partial(&settled_txid, &None, None);
        wallet
            .tx_table
            .set_transaction_status(&settled_txid, TransactionStatus::TxidNotRecognized)
            .unwrap();
        assert!(
            wallet.transaction_data_request_queue.is_empty(),
            "the fixture must carry the shape of an older snapshot: no queue entry at all"
        );

        let mut snapshot = Vec::new();
        wallet.encode(&mut snapshot).unwrap();
        let restored = MemoryWalletDb::decode_new(snapshot.as_slice(), params, 100).unwrap();

        let requests = restored.transaction_data_requests().unwrap();
        assert!(
            requests
                .iter()
                .any(|request| matches!(request, TransactionDataRequest::Enhancement(id) if *id == pending_txid)),
            "loading must recover the request for a transaction without data"
        );
        assert!(
            !requests
                .iter()
                .any(|request| matches!(request, TransactionDataRequest::Enhancement(id) if *id == settled_txid)),
            "a terminal answer must still end the request"
        );
    }

    /// A status observation is offered only while the transaction is unmined, and it survives
    /// both the write that records a mined height and a rewind that unmines it. The test drives
    /// the real entry points: `set_transaction_status` for the observation and `truncate_to_height`
    /// for the rewind.
    #[test]
    fn a_mined_transaction_keeps_its_status_observation_dormant() {
        use zcash_client_backend::data_api::{
            TransactionDataRequest, TransactionStatus, WalletRead, WalletWrite,
        };
        use zcash_primitives::transaction::{TransactionData, TxVersion};

        let params = consensus::Network::TestNetwork;
        let mut wallet = MemoryWalletDb::new(params, 100);
        let activation = params
            .activation_height(NetworkUpgrade::Sapling)
            .expect("testnet has a Sapling activation height");
        let height = activation + 100;
        for checkpoint_height in [activation, height - 1, height] {
            wallet
                .sapling_tree
                .store_mut()
                .add_checkpoint(checkpoint_height, Checkpoint::tree_empty())
                .expect("Sapling checkpoint insertion succeeds");
            #[cfg(feature = "orchard")]
            wallet
                .orchard_tree
                .store_mut()
                .add_checkpoint(checkpoint_height, Checkpoint::tree_empty())
                .expect("Orchard checkpoint insertion succeeds");
            #[cfg(feature = "orchard")]
            wallet
                .ironwood_tree
                .store_mut()
                .add_checkpoint(checkpoint_height, Checkpoint::tree_empty())
                .expect("Ironwood checkpoint insertion succeeds");
            wallet.blocks.insert(checkpoint_height, empty_block(checkpoint_height));
        }

        let tx = TransactionData::from_parts(
            TxVersion::V5,
            consensus::BranchId::Nu6,
            0,
            height + 10,
            None,
            None,
            None,
            None,
        )
        .freeze()
        .unwrap();
        let txid = tx.txid();
        wallet.tx_table.put_tx_data(&tx, None, None);
        wallet
            .transaction_data_request_queue
            .queue_status_retrieval(&txid);

        let offered = |wallet: &MemoryWalletDb<consensus::Network>| {
            wallet
                .transaction_data_requests()
                .unwrap()
                .iter()
                .any(|request| matches!(request, TransactionDataRequest::GetStatus(id) if *id == txid))
        };
        assert!(offered(&wallet), "an unmined transaction is polled for its status");

        wallet
            .set_transaction_status(txid, TransactionStatus::Mined(height))
            .unwrap();
        assert!(
            !offered(&wallet),
            "a mined transaction must not be polled for its status"
        );

        // The real rewind entry point: it unmines the transaction, which must reactivate the
        // observation rather than require a new one to be queued.
        wallet.truncate_to_height(height - 1).unwrap();
        assert!(
            matches!(
                wallet.tx_table.tx_status(&txid),
                Some(TransactionStatus::NotInMainChain)
            ),
            "the rewind must un-mine the transaction"
        );
        assert!(
            offered(&wallet),
            "the observation must survive the mined write and come back after a rewind"
        );
    }

    /// Storing a decrypted transaction is not atomic: the transaction row and its status are
    /// written before its outputs are. A caller therefore cannot treat a failed store as "nothing
    /// happened", which is why the wallet reports those failures instead of deferring them.
    ///
    /// The transaction here starts in the shape an older snapshot has: a row without raw data and
    /// no queue entry, so its request exists only by derivation. The store must make that request
    /// durable before it writes anything, or the failure would hide it from the next round.
    #[test]
    fn a_failed_store_keeps_a_request_that_only_existed_by_derivation() {
        use ::transparent::{
            bundle::{Authorized, Bundle, TxIn, TxOut},
            keys::TransparentKeyScope,
        };
        use zcash_client_backend::{
            DecryptedOutput, TransferType,
            data_api::{TransactionDataRequest, WalletWrite},
            wallet::WalletTransparentOutput,
        };
        use zcash_primitives::transaction::{TransactionData, TxVersion};
        use zcash_protocol::memo::MemoBytes;

        let params = consensus::Network::TestNetwork;
        let mut wallet = MemoryWalletDb::new(params, 100);
        let ufvk = UnifiedSpendingKey::from_seed(&params, &[42; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        let birthday = AccountBirthday::from_sapling_activation(
            &params,
            zcash_primitives::block::BlockHash::from_slice(&[0; 32]),
        );
        let account_id = wallet
            .import_account_ufvk(
                "store",
                &ufvk,
                &birthday,
                AccountPurpose::Spending { derivation: None },
                None,
            )
            .expect("importing the account")
            .account_id();

        let height = params
            .activation_height(NetworkUpgrade::Sapling)
            .expect("Sapling activation")
            + 100;
        let internal_ivk = {
            use zcash_keys::keys::transparent::IncomingViewingKey as _;
            ufvk.transparent()
                .expect("the fixture account has a transparent key")
                .derive_internal_ivk()
                .expect("internal ivk")
        };
        let internal_address = {
            use zcash_keys::keys::transparent::IncomingViewingKey as _;
            internal_ivk
                .derive_address(zcash_keys::keys::transparent::NonHardenedChildIndex::from_index(0).unwrap())
                .expect("internal address")
        };
        let tx = TransactionData::from_parts(
            TxVersion::V5,
            consensus::BranchId::Nu6,
            0,
            height + 10,
            Some(Bundle {
                vin: vec![TxIn::from_parts(
                    transparent::bundle::OutPoint::new([7; 32], 0),
                    transparent::address::Script::default(),
                    u32::MAX,
                )],
                vout: vec![TxOut::new(
                    Zatoshis::const_from_u64(70_000),
                    internal_address.script().into(),
                )],
                authorization: Authorized,
            }),
            None,
            None,
            None,
        )
        .freeze()
        .unwrap();
        let txid = tx.txid();

        // Discovery recorded the transaction row and the transparent output, but this snapshot
        // predates requests being queued at discovery: no queue entry, and the request is only
        // visible through the read-side backstop.
        wallet.put_transparent_output(
            &WalletTransparentOutput::from_parts(
                transparent::bundle::OutPoint::new(txid.into(), 0),
                tx.transparent_bundle().unwrap().vout[0].clone(),
                Some(height),
                Some(account_id),
                Some(TransparentKeyScope::INTERNAL),
                None,
            )
            .unwrap(),
            &account_id,
            false,
        )
        .unwrap();
        wallet.transaction_data_request_queue = crate::TransactionDataRequestQueue::new();
        let offered = |wallet: &MemoryWalletDb<consensus::Network>| {
            wallet
                .transaction_data_requests()
                .unwrap()
                .iter()
                .any(|request| matches!(request, TransactionDataRequest::Enhancement(id) if *id == txid))
        };
        assert!(offered(&wallet), "the legacy snapshot shape offers the request");
        assert!(
            wallet.transaction_data_request_queue.is_empty(),
            "but it is not durable yet"
        );

        let note = sapling::Note::from_parts(
            sapling::PaymentAddress::from_bytes(&[
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x8e, 0x11, 0x9d, 0x72, 0x99, 0x2b, 0x56, 0x0d, 0x26, 0x50, 0xff, 0xe0,
                0xbe, 0x7f, 0x35, 0x42, 0xfd, 0x97, 0x00, 0x3c, 0xb7, 0xcc, 0x3a, 0xbf, 0xf8, 0x1a, 0x7f, 0x90, 0x37, 0xf3, 0xea,
            ])
            .unwrap(),
            sapling::value::NoteValue::from_raw(10_000),
            sapling::Rseed::AfterZip212([0; 32]),
        );
        let result = wallet.store_decrypted_tx(DecryptedTransaction::new(
            Some(height),
            &tx,
            // An output index that does not fit a note id fails after the raw data was written.
            vec![DecryptedOutput::new(
                usize::from(u16::MAX) + 1,
                note,
                ShieldedPool::Sapling,
                account_id,
                MemoBytes::empty(),
                TransferType::Incoming,
            )],
            vec![],
            vec![],
        ));

        assert!(result.is_err(), "the fixture must fail to store");
        assert!(
            wallet
                .tx_table
                .get(&txid)
                .and_then(|entry| entry.raw())
                .is_some(),
            "the raw data was written before the failure"
        );
        assert!(
            wallet
                .transaction_data_request_queue
                .iter()
                .any(|request| matches!(request, TransactionDataRequest::Enhancement(id) if *id == txid)),
            "the request must be durable before the write, or the failure would hide it"
        );
        assert!(offered(&wallet), "so the next sync retries the store");
    }

    /// A status derived from the chain data source's view must not replace an observation from a
    /// block: doing so would unmine the transaction, and its notes would look unspendable.
    #[cfg(feature = "transparent-inputs")]
    #[test]
    fn unrecognized_status_does_not_unmine_a_scanned_transaction() {
        use zcash_client_backend::data_api::testing::{
            TestBuilder, pool::dsl::TestDsl, sapling::SaplingPoolTester,
        };
        use zcash_client_backend::data_api::{
            Account as _, TransactionDataRequest, TransactionStatus, WalletRead,
            wallet::ConfirmationsPolicy,
        };
        use zcash_primitives::block::BlockHash;
        use zcash_protocol::value::Zatoshis;

        use crate::{MemBlockCache, testing::TestMemDbFactory};

        let mut st = TestDsl::from(
            TestBuilder::new()
                .with_data_store_factory(TestMemDbFactory::new())
                .with_block_cache(MemBlockCache::new())
                .with_account_from_sapling_activation(BlockHash([0; 32])),
        )
        .build::<SaplingPoolTester>();
        let account_id = st.get_account().account().id();
        st.add_a_single_note_checking_balance(Zatoshis::const_from_u64(100_000));
        st.add_empty_blocks(3);

        let spendable_before = st
            .wallet()
            .get_wallet_summary(ConfirmationsPolicy::MIN)
            .unwrap()
            .expect("the scanned wallet has a summary")
            .account_balances()
            .get(&account_id)
            .expect("the account has a balance")
            .spendable_value();
        assert!(
            spendable_before > Zatoshis::ZERO,
            "the fixture note must be spendable"
        );

        let txid = *st
            .wallet()
            .tx_table
            .iter()
            .find(|(_, entry)| {
                entry.raw().is_none() && matches!(entry.status(), TransactionStatus::Mined(_))
            })
            .expect("the scanned note has a mined transaction without raw data")
            .0;

        st.wallet_mut()
            .set_transaction_status(txid, TransactionStatus::TxidNotRecognized)
            .unwrap();

        assert!(
            matches!(
                st.wallet().tx_table.tx_status(&txid),
                Some(TransactionStatus::Mined(_))
            ),
            "a scanned mined transaction must keep its height"
        );
        assert!(
            st.wallet()
                .transaction_data_requests()
                .unwrap()
                .iter()
                .any(|request| matches!(request, TransactionDataRequest::Enhancement(id) if *id == txid)),
            "the transaction's data is still missing, so its request stays"
        );
        assert_eq!(
            st.wallet()
                .get_wallet_summary(ConfirmationsPolicy::MIN)
                .unwrap()
                .expect("the scanned wallet has a summary")
                .account_balances()
                .get(&account_id)
                .expect("the account has a balance")
                .spendable_value(),
            spendable_before,
            "the note must stay spendable"
        );
    }

    /// Recording a status that says the transaction cannot be provided ends its enhancement
    /// request, so the request is not retried forever (the sqlite backend does the same).
    #[test]
    fn unrecognized_transaction_ends_its_enhancement_request() {
        use zcash_client_backend::data_api::{TransactionDataRequest, TransactionStatus, WalletWrite};
        use zcash_primitives::transaction::{TransactionData, TxVersion};

        let params = consensus::Network::TestNetwork;
        let mut wallet = MemoryWalletDb::new(params, 100);
        let tx = TransactionData::from_parts(
            TxVersion::V5,
            consensus::BranchId::Nu6,
            0,
            BlockHeight::from_u32(1_000),
            None,
            None,
            None,
            None,
        )
        .freeze()
        .unwrap();
        let txid = tx.txid();

        wallet.transaction_data_request_queue.queue_enhancement(&txid);
        wallet.tx_table.put_tx_data(&tx, None, None);
        wallet.set_transaction_status(txid, TransactionStatus::TxidNotRecognized).unwrap();

        assert!(
            !wallet
                .transaction_data_requests()
                .unwrap()
                .iter()
                .any(|request| matches!(request, TransactionDataRequest::Enhancement(id) if *id == txid)),
            "a transaction the server cannot provide must not keep its enhancement request"
        );
    }

    /// A shielded output whose memo bytes are not valid UTF-8 must not cost the wallet the note,
    /// nor leave the transaction permanently waiting for enhancement.
    #[test]
    fn an_undecodable_memo_does_not_block_note_storage() {
        use zcash_client_backend::{
            DecryptedOutput, TransferType,
            data_api::{TransactionDataRequest, wallet::ConfirmationsPolicy},
            wallet::NoteId,
        };
        use zcash_primitives::transaction::{TransactionData, TxVersion};
        use zcash_protocol::memo::{Memo, MemoBytes};

        let params = consensus::Network::TestNetwork;
        let mut wallet = MemoryWalletDb::new(params, 100);
        let ufvk = UnifiedSpendingKey::from_seed(&params, &[42; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        let birthday = AccountBirthday::from_sapling_activation(
            &params,
            zcash_primitives::block::BlockHash::from_slice(&[0; 32]),
        );
        let account_id = wallet
            .import_account_ufvk(
                "memo",
                &ufvk,
                &birthday,
                AccountPurpose::Spending { derivation: None },
                None,
            )
            .expect("importing the account")
            .account_id();

        // A mined note is only counted once the chain tip is past Sapling activation.
        let height = params
            .activation_height(NetworkUpgrade::Sapling)
            .expect("the test network activates Sapling")
            + 100;
        let tx = TransactionData::from_parts(
            TxVersion::V5,
            consensus::BranchId::Nu6,
            0,
            height + 10,
            None,
            None,
            None,
            None,
        )
        .freeze()
        .unwrap();

        // A "text" memo (`0x00` tag) whose body is not valid UTF-8, as any sender may write.
        let memo = MemoBytes::from_bytes(&[0x00, 0xff, 0xfe, 0x41]).unwrap();
        assert!(
            Memo::try_from(&memo).is_err(),
            "the fixture must be one that plain ZIP 302 decoding rejects"
        );
        let note = sapling::Note::from_parts(
            sapling::PaymentAddress::from_bytes(&[
                0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x8e,
                0x11, 0x9d, 0x72, 0x99, 0x2b, 0x56, 0x0d, 0x26, 0x50, 0xff, 0xe0, 0xbe, 0x7f,
                0x35, 0x42, 0xfd, 0x97, 0x00, 0x3c, 0xb7, 0xcc, 0x3a, 0xbf, 0xf8, 0x1a, 0x7f,
                0x90, 0x37, 0xf3, 0xea,
            ])
            .unwrap(),
            sapling::value::NoteValue::from_raw(10_000),
            sapling::Rseed::AfterZip212([0; 32]),
        );

        wallet
            .transaction_data_request_queue
            .queue_enhancement(&tx.txid());
        wallet
            .store_decrypted_tx(DecryptedTransaction::new(
                Some(height),
                &tx,
                vec![DecryptedOutput::new(
                    0,
                    note,
                    ShieldedPool::Sapling,
                    account_id,
                    memo.clone(),
                    TransferType::Incoming,
                )],
                vec![],
                vec![],
            ))
            .expect("a memo the wallet cannot decode must not fail note storage");

        let note_id = NoteId::new(tx.txid(), ShieldedPool::Sapling, 0);
        let stored = wallet
            .received_notes
            .iter()
            .find(|note| note.note_id == note_id)
            .expect("the note must be recorded despite its memo");
        assert_eq!(stored.memo, memo, "the raw memo bytes must be preserved");
        assert!(
            !wallet
                .transaction_data_requests()
                .unwrap()
                .iter()
                .any(|request| matches!(request, TransactionDataRequest::Enhancement(id) if *id == tx.txid())),
            "a stored note must clear its enhancement request"
        );

        // The note's value, its history entry and the stored memo must all be independent of
        // whether the memo text could be decoded.
        wallet.update_chain_tip(height).unwrap();
        let summary = wallet
            .get_wallet_summary(ConfirmationsPolicy::MIN)
            .unwrap()
            .expect("the wallet has a chain tip");
        let balance = summary
            .account_balances()
            .get(&account_id)
            .expect("the account has a balance");
        assert_eq!(
            balance.total(),
            Zatoshis::const_from_u64(10_000),
            "the note's value must reach the balance"
        );
        let entry = wallet
            .get_transaction_history(account_id)
            .into_iter()
            .find(|entry| entry.txid == tx.txid().as_ref().to_vec())
            .expect("the transaction must appear in the history");
        assert_eq!(entry.amount_zatoshis, 10_000);
        assert!(
            entry.memo.is_none(),
            "undecodable memo bytes are not a history memo string"
        );
        // Reading the memo is where decoding happens, so this is the one place that reports the
        // malformed text - like the sqlite backend - and it costs nothing else.
        assert!(matches!(
            wallet.get_memo(note_id),
            Err(Error::MemoDecryption(zcash_protocol::memo::Error::InvalidUtf8(_)))
        ));

        let mut snapshot = Vec::new();
        wallet.encode(&mut snapshot).unwrap();
        let reopened = MemoryWalletDb::decode_new(snapshot.as_slice(), params, 100)
            .expect("a snapshot holding the note must still load");
        let stored = reopened
            .received_notes
            .iter()
            .find(|note| note.note_id == note_id)
            .expect("the note must survive the snapshot");
        assert_eq!(stored.memo, memo, "the raw memo bytes must survive the snapshot");
    }
}
