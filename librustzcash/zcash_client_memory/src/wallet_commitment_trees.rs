use std::{collections::BTreeMap, convert::Infallible, io, sync::Arc};

use incrementalmerkletree::{Address, Hashable, Level, Position, Retention};
use shardtree::{
    LocatedPrunableTree, LocatedTree, PrunableTree, ShardTree,
    error::{InsertionError, ShardTreeError},
    store::{ShardStore, memory::MemoryShardStore},
};
#[cfg(feature = "orchard")]
use zcash_client_backend::data_api::ORCHARD_SHARD_HEIGHT;
use zcash_client_backend::data_api::{
    SAPLING_SHARD_HEIGHT, WalletCommitmentTrees, chain::CommitmentTreeRoot,
};
use zcash_client_backend::serialization::shardtree::{read_shard, write_shard};
use zcash_primitives::merkle_tree::HashSer;
use zcash_protocol::{
    ShieldedPool,
    consensus::{self, BlockHeight},
};
use web_time::Instant;

use crate::MemoryWalletDb;

#[derive(Clone, Debug, PartialEq, Eq)]
struct ShiftedRoot<H, const SHARD_HEIGHT: u8>(H);

impl<H: Hashable, const SHARD_HEIGHT: u8> Hashable for ShiftedRoot<H, SHARD_HEIGHT> {
    fn empty_leaf() -> Self {
        Self(H::empty_root(SHARD_HEIGHT.into()))
    }

    fn combine(level: Level, left: &Self, right: &Self) -> Self {
        Self(H::combine(level + SHARD_HEIGHT, &left.0, &right.0))
    }

    fn empty_root(level: Level) -> Self {
        Self(H::empty_root(level + SHARD_HEIGHT))
    }
}

impl<H: HashSer, const SHARD_HEIGHT: u8> HashSer for ShiftedRoot<H, SHARD_HEIGHT> {
    fn read<R: io::Read>(reader: R) -> io::Result<Self> {
        H::read(reader).map(Self)
    }

    fn write<W: io::Write>(&self, writer: W) -> io::Result<()> {
        self.0.write(writer)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidatedSubtreeRoots<H> {
    cap: PrunableTree<H>,
    known_roots: BTreeMap<u64, H>,
    levels: Option<Arc<[Vec<H>]>>,
}

// A dense prefix of complete shard roots can independently account for every
// stored cap claim below its tip. Keep the levels only while all inputs match.
fn dense_root_levels<H: Hashable + Clone>(
    roots: &BTreeMap<u64, H>,
    shard_height: u8,
) -> Option<Arc<[Vec<H>]>> {
    if roots.last_key_value()?.0.checked_add(1)? != roots.len() as u64 {
        return None;
    }
    let mut levels = vec![roots.values().cloned().collect::<Vec<_>>()];
    while let Some(nodes) = levels.last().filter(|level| level.len() > 1) {
        let level = Level::from(shard_height + levels.len() as u8 - 1);
        levels.push(H::combine_pairs(
            level,
            nodes.chunks_exact(2).map(|pair| (&pair[0], &pair[1])),
        ));
    }
    Some(levels.into())
}

fn cap_covered<H: Hashable + Clone + Eq>(
    node: &PrunableTree<H>,
    address: Address,
    levels: &[Vec<H>],
) -> bool {
    if let Some(value) = node.node_value() {
        let level = usize::from(u8::from(address.level()));
        if levels.get(level).and_then(|nodes| nodes.get(address.index() as usize)) != Some(value) {
            return false;
        }
    }
    match &**node {
        shardtree::Node::Parent { left, right, .. } => address.children().is_some_and(|(l, r)| {
            cap_covered(left, l, levels) && cap_covered(right, r, levels)
        }),
        _ => true,
    }
}

fn cap_validation_inputs<H, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: &ShardTree<MemoryShardStore<H, BlockHeight>, DEPTH, SHARD_HEIGHT>,
    start_index: u64,
    roots: &[CommitmentTreeRoot<H>],
) -> Result<ValidatedSubtreeRoots<H>, ShardTreeError<Infallible>>
where
    H: Hashable + Clone + Eq,
{
    // Include completed local shards outside the supplied range so that a
    // partial update can still verify cached ancestors spanning both ranges.
    let mut known_roots = BTreeMap::new();
    for address in tree
        .store()
        .get_shard_roots()
        .map_err(ShardTreeError::Storage)?
    {
        if let Some(hash) = tree
            .store()
            .get_shard(address)
            .map_err(ShardTreeError::Storage)?
            .and_then(|shard| shard.root_hash(address.position_range_end()).ok())
        {
            known_roots.insert(address.index(), hash);
        }
    }
    for (root, index) in roots.iter().zip(start_index..) {
        known_roots.insert(index, root.root_hash().clone());
    }
    Ok(ValidatedSubtreeRoots {
        cap: tree.store().get_cap().map_err(ShardTreeError::Storage)?,
        known_roots,
        levels: None,
    })
}

fn validate_cap_roots<H, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    inputs: &ValidatedSubtreeRoots<H>,
) -> Result<(), ShardTreeError<Infallible>>
where
    H: Hashable + HashSer + Clone + Eq,
{
    // Validate the complete known shard set against cached cap annotations in
    // bulk instead of repeating ancestor hashing for every existing shard.
    let cap_address = Address::from_parts((DEPTH - SHARD_HEIGHT).into(), 0);
    let malformed = || ShardTreeError::Insert(InsertionError::InputMalformed(cap_address));
    let mut cap_bytes = Vec::new();
    write_shard(&mut cap_bytes, &inputs.cap).map_err(|_| malformed())?;
    let mut cap = LocatedTree::from_parts(
        cap_address,
        read_shard::<ShiftedRoot<H, SHARD_HEIGHT>, _>(cap_bytes.as_slice())
            .map_err(|_| malformed())?,
    )
    .map_err(|_| malformed())?;
    let mut run_start = None;
    let mut previous = None;
    let mut run_roots = Vec::new();
    for (&index, hash) in &inputs.known_roots {
        if previous.is_some_and(|last: u64| last.checked_add(1) != Some(index)) {
            cap = merge_cap_roots(cap, run_start.unwrap(), std::mem::take(&mut run_roots))?;
            run_start = None;
        }
        run_start.get_or_insert(index);
        run_roots.push(ShiftedRoot(hash.clone()));
        previous = Some(index);
    }
    if let Some(start) = run_start {
        merge_cap_roots(cap, start, run_roots)?;
    }
    Ok(())
}

fn merge_cap_roots<H, const SHARD_HEIGHT: u8>(
    cap: LocatedPrunableTree<ShiftedRoot<H, SHARD_HEIGHT>>,
    start_index: u64,
    roots: Vec<ShiftedRoot<H, SHARD_HEIGHT>>,
) -> Result<LocatedPrunableTree<ShiftedRoot<H, SHARD_HEIGHT>>, ShardTreeError<Infallible>>
where
    H: Hashable + Clone + Eq,
{
    Ok(cap
        .batch_insert::<(), _>(
            Position::from(start_index),
            roots.into_iter().map(|root| (root, Retention::Reference)),
        )
        .map_err(ShardTreeError::Insert)?
        .expect("each cap run contains a root")
        .subtree)
}

fn put_subtree_roots<H, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: &mut ShardTree<MemoryShardStore<H, BlockHeight>, DEPTH, SHARD_HEIGHT>,
    end_heights: &mut BTreeMap<Address, BlockHeight>,
    validated_roots: &mut Option<Arc<ValidatedSubtreeRoots<H>>>,
    pool: &'static str,
    start_index: u64,
    roots: &[CommitmentTreeRoot<H>],
) -> Result<(), ShardTreeError<Infallible>>
where
    H: Hashable + HashSer + Clone + Eq,
{
    if roots.is_empty() {
        return Ok(());
    }

    let started = Instant::now();
    let mut missing = Vec::new();
    for (root, index) in roots.iter().zip(start_index..) {
        let address = Address::from_parts(SHARD_HEIGHT.into(), index);
        let stored = tree
            .store()
            .get_shard(address)
            .map_err(ShardTreeError::Storage)?
            .and_then(|shard| shard.root_hash(address.position_range_end()).ok());
        match stored {
            Some(hash) if hash == *root.root_hash() => {}
            Some(_) => return Err(InsertionError::Conflict(address).into()),
            None => missing.push((address, root.root_hash().clone())),
        }
    }
    // Compare all inputs to the cap check. Forward scanning and rewinds can change
    // either the cap or the roots independently of the slice supplied by the caller.
    let mut inputs = cap_validation_inputs(tree, start_index, roots)?;
    let previous = validated_roots.as_deref().filter(|old| old.known_roots == inputs.known_roots);
    let cached = previous.is_some_and(|old| old.cap == inputs.cap);
    let validation_started = Instant::now();
    if !cached {
        if let Some(old) = previous {
            inputs.levels = old.levels.clone()
                .or_else(|| dense_root_levels(&inputs.known_roots, SHARD_HEIGHT));
        }
        let address = Address::from_parts((DEPTH - SHARD_HEIGHT).into(), 0);
        if !inputs.levels.as_deref().is_some_and(|levels| cap_covered(&inputs.cap, address, levels)) {
            validate_cap_roots::<H, DEPTH, SHARD_HEIGHT>(&inputs)?;
        }
    }

    let insert_started = Instant::now();
    let inserted = missing.len();
    for (address, hash) in missing {
        tree.insert(address, hash)?;
    }

    for (root, index) in roots.iter().zip(start_index..) {
        let address = Address::from_parts(SHARD_HEIGHT.into(), index);
        if end_heights.get(&address) != Some(&root.subtree_end_height()) {
            end_heights.insert(address, root.subtree_end_height());
        }
    }
    if !cached {
        *validated_roots = Some(Arc::new(inputs));
    }
    tracing::info!(
        target: "zcash_sync_timing",
        pool,
        start_index,
        roots = roots.len(),
        inserted,
        cached,
        prepare_us = validation_started.duration_since(started).as_micros() as u64,
        cap_validate_us = insert_started.duration_since(validation_started).as_micros() as u64,
        insert_us = insert_started.elapsed().as_micros() as u64,
        "[SYNC APPLY ROOTS TIMING]"
    );
    Ok(())
}

fn subtree_root_start_index<H, const DEPTH: u8, const SHARD_HEIGHT: u8>(
    tree: &ShardTree<MemoryShardStore<H, BlockHeight>, DEPTH, SHARD_HEIGHT>,
    end_heights: &BTreeMap<Address, BlockHeight>,
    tip_height: BlockHeight,
) -> Result<u32, ShardTreeError<Infallible>>
where
    H: Hashable + Clone + Eq,
{
    let mut next_index = 0u32;
    for (address, height) in end_heights {
        let expected = Address::from_parts(SHARD_HEIGHT.into(), u64::from(next_index));
        if *address != expected || *height > tip_height {
            break;
        }
        // A saved completion height may outlive the shard in older wallet snapshots.
        let shard = tree.store().get_shard(*address).map_err(ShardTreeError::Storage)?;
        if !shard.is_some_and(|shard| shard.root_hash(address.position_range_end()).is_ok()) {
            break;
        }
        next_index += 1;
    }
    Ok(next_index.saturating_sub(1))
}

impl<P: consensus::Parameters> WalletCommitmentTrees for MemoryWalletDb<P> {
    type Error = Infallible;
    type SaplingShardStore<'a> = MemoryShardStore<sapling::Node, BlockHeight>;

    fn subtree_root_start_index(
        &self,
        pool: ShieldedPool,
        tip_height: BlockHeight,
    ) -> Result<u32, ShardTreeError<Self::Error>> {
        match pool {
            ShieldedPool::Sapling => subtree_root_start_index(
                &self.sapling_tree,
                &self.sapling_tree_shard_end_heights,
                tip_height,
            ),
            #[cfg(feature = "orchard")]
            ShieldedPool::Orchard => subtree_root_start_index(
                &self.orchard_tree,
                &self.orchard_tree_shard_end_heights,
                tip_height,
            ),
            #[cfg(feature = "orchard")]
            ShieldedPool::Ironwood => subtree_root_start_index(
                &self.ironwood_tree,
                &self.ironwood_tree_shard_end_heights,
                tip_height,
            ),
            #[cfg(not(feature = "orchard"))]
            ShieldedPool::Orchard | ShieldedPool::Ironwood => Ok(0),
        }
    }

    fn get_sapling_subtree_root(
        &mut self,
        index: u64,
    ) -> Result<Option<sapling::Node>, ShardTreeError<Self::Error>> {
        let address = Address::from_parts(SAPLING_SHARD_HEIGHT.into(), index);
        Ok(self
            .sapling_tree
            .store()
            .get_shard(address)
            .map_err(ShardTreeError::Storage)?
            .and_then(|shard| shard.root_hash(address.position_range_end()).ok()))
    }

    #[cfg(feature = "orchard")]
    fn get_orchard_subtree_root(
        &mut self,
        index: u64,
    ) -> Result<Option<orchard::tree::MerkleHashOrchard>, ShardTreeError<Self::Error>> {
        let address = Address::from_parts(ORCHARD_SHARD_HEIGHT.into(), index);
        Ok(self
            .orchard_tree
            .store()
            .get_shard(address)
            .map_err(ShardTreeError::Storage)?
            .and_then(|shard| shard.root_hash(address.position_range_end()).ok()))
    }

    #[cfg(feature = "orchard")]
    fn get_ironwood_subtree_root(
        &mut self,
        index: u64,
    ) -> Result<Option<orchard::tree::MerkleHashOrchard>, ShardTreeError<Self::Error>> {
        let address = Address::from_parts(ORCHARD_SHARD_HEIGHT.into(), index);
        Ok(self
            .ironwood_tree
            .store()
            .get_shard(address)
            .map_err(ShardTreeError::Storage)?
            .and_then(|shard| shard.root_hash(address.position_range_end()).ok()))
    }

    fn with_sapling_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<A, E>
    where
        for<'a> F: FnMut(
            &'a mut ShardTree<
                Self::SaplingShardStore<'a>,
                { sapling::NOTE_COMMITMENT_TREE_DEPTH },
                SAPLING_SHARD_HEIGHT,
            >,
        ) -> Result<A, E>,
        E: From<ShardTreeError<Infallible>>,
    {
        tracing::debug!("with_sapling_tree_mut");
        callback(&mut self.sapling_tree)
    }

    fn put_sapling_subtree_roots(
        &mut self,
        start_index: u64,
        roots: &[CommitmentTreeRoot<sapling::Node>],
    ) -> Result<(), ShardTreeError<Self::Error>> {
        tracing::debug!("put_sapling_subtree_roots");
        put_subtree_roots(
            &mut self.sapling_tree,
            &mut self.sapling_tree_shard_end_heights,
            &mut self.sapling_validated_subtree_roots,
            "sapling",
            start_index,
            roots,
        )
    }

    #[cfg(feature = "orchard")]
    type OrchardShardStore<'a> = MemoryShardStore<orchard::tree::MerkleHashOrchard, BlockHeight>;

    #[cfg(feature = "orchard")]
    fn with_orchard_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<A, E>
    where
        for<'a> F: FnMut(
            &'a mut ShardTree<
                Self::OrchardShardStore<'a>,
                { ORCHARD_SHARD_HEIGHT * 2 },
                ORCHARD_SHARD_HEIGHT,
            >,
        ) -> Result<A, E>,
        E: From<ShardTreeError<Self::Error>>,
    {
        tracing::debug!("with_orchard_tree_mut");
        callback(&mut self.orchard_tree)
    }

    /// Adds a sequence of note commitment tree subtree roots to the data store.
    #[cfg(feature = "orchard")]
    fn put_orchard_subtree_roots(
        &mut self,
        start_index: u64,
        roots: &[CommitmentTreeRoot<orchard::tree::MerkleHashOrchard>],
    ) -> Result<(), ShardTreeError<Self::Error>> {
        tracing::debug!("put_orchard_subtree_roots");
        put_subtree_roots(
            &mut self.orchard_tree,
            &mut self.orchard_tree_shard_end_heights,
            &mut self.orchard_validated_subtree_roots,
            "orchard",
            start_index,
            roots,
        )
    }

    #[cfg(feature = "orchard")]
    fn with_ironwood_tree_mut<F, A, E>(&mut self, mut callback: F) -> Result<Option<A>, E>
    where
        for<'a> F: FnMut(
            &'a mut ShardTree<
                Self::OrchardShardStore<'a>,
                { ORCHARD_SHARD_HEIGHT * 2 },
                ORCHARD_SHARD_HEIGHT,
            >,
        ) -> Result<A, E>,
        E: From<ShardTreeError<Self::Error>>,
    {
        tracing::debug!("with_ironwood_tree_mut");
        callback(&mut self.ironwood_tree).map(Some)
    }

    #[cfg(feature = "orchard")]
    fn put_ironwood_subtree_roots(
        &mut self,
        start_index: u64,
        roots: &[CommitmentTreeRoot<orchard::tree::MerkleHashOrchard>],
    ) -> Result<(), ShardTreeError<Self::Error>> {
        tracing::debug!("put_ironwood_subtree_roots");
        put_subtree_roots(
            &mut self.ironwood_tree,
            &mut self.ironwood_tree_shard_end_heights,
            &mut self.ironwood_validated_subtree_roots,
            "ironwood",
            start_index,
            roots,
        )
    }
}

pub(crate) mod serialization {
    use std::io::Cursor;

    use incrementalmerkletree::{Address, Level};
    use shardtree::{
        LocatedPrunableTree, ShardTree,
        store::{Checkpoint, ShardStore, memory::MemoryShardStore},
    };
    use zcash_client_backend::serialization::shardtree::{read_shard, write_shard};
    use zcash_protocol::consensus::BlockHeight;

    use crate::{Error, proto::memwallet as proto};

    pub(crate) fn tree_to_protobuf<
        H: Clone
            + incrementalmerkletree::Hashable
            + PartialEq
            + zcash_primitives::merkle_tree::HashSer,
        const DEPTH: u8,
        const SHARD_HEIGHT: u8,
    >(
        tree: &ShardTree<MemoryShardStore<H, BlockHeight>, DEPTH, SHARD_HEIGHT>,
    ) -> Result<Option<crate::proto::memwallet::ShardTree>, Error> {
        use crate::proto::memwallet::{ShardTree, TreeCheckpoint, TreeShard};

        let mut cap_bytes = Vec::new();
        write_shard(&mut cap_bytes, &tree.store().get_cap()?)?;

        let shards = tree
            .store()
            .get_shard_roots()?
            .iter()
            .map(|shard_root| {
                let shard = tree.store().get_shard(*shard_root)?.unwrap();

                let mut shard_data = Vec::new();
                write_shard(&mut shard_data, shard.root())?;

                Ok(TreeShard {
                    shard_index: shard_root.index(),
                    shard_data,
                })
            })
            .collect::<Result<Vec<TreeShard>, Error>>()?;

        let mut checkpoints = Vec::new();
        tree.store()
            .for_each_checkpoint(usize::MAX, |id, checkpoint| {
                checkpoints.push(TreeCheckpoint {
                    checkpoint_id: (*id).into(),
                    position: match checkpoint.tree_state() {
                        shardtree::store::TreeState::Empty => 0,
                        shardtree::store::TreeState::AtPosition(position) => position.into(),
                    },
                });
                Ok(())
            })
            .ok();

        Ok(Some(ShardTree {
            cap: cap_bytes,
            shards,
            checkpoints,
        }))
    }

    pub(crate) fn tree_from_protobuf<
        H: Clone
            + incrementalmerkletree::Hashable
            + PartialEq
            + zcash_primitives::merkle_tree::HashSer,
        const DEPTH: u8,
        const SHARD_HEIGHT: u8,
    >(
        proto_tree: proto::ShardTree,
        max_checkpoints: usize,
        shard_root_level: Level,
        tree_size_at: impl Fn(BlockHeight) -> Option<u32>,
    ) -> Result<ShardTree<MemoryShardStore<H, BlockHeight>, DEPTH, SHARD_HEIGHT>, Error> {
        let mut tree = ShardTree::new(MemoryShardStore::empty(), max_checkpoints);

        let cap = read_shard(Cursor::new(&proto_tree.cap))?;
        tree.store_mut().put_cap(cap)?;

        for proto_shard in proto_tree.shards {
            let shard_root = Address::from_parts(shard_root_level, proto_shard.shard_index);
            let shard_tree = read_shard(&mut Cursor::new(proto_shard.shard_data))?;
            let shard = LocatedPrunableTree::from_parts(shard_root, shard_tree)
                .map_err(|_| Error::Other("shard persistence invalid".to_string()))?;
            tree.store_mut().put_shard(shard)?;
        }

        for proto_checkpoint in proto_tree.checkpoints {
            let height = BlockHeight::from(proto_checkpoint.checkpoint_id);
            // Snapshots encode both an empty tree and its first leaf at position zero.
            let checkpoint = if proto_checkpoint.position == 0 && tree_size_at(height) == Some(0) {
                Checkpoint::tree_empty()
            } else {
                Checkpoint::at_position(proto_checkpoint.position.into())
            };
            tree.store_mut().add_checkpoint(height, checkpoint)?;
        }

        Ok(tree)
    }
}
