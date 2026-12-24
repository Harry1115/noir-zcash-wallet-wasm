use super::*;
use futures_util::{
    TryStreamExt as _,
    future::{AbortHandle, Abortable, MaybeDone, maybe_done},
};
use incrementalmerkletree::{
    Address, Hashable, Level, Position, Source,
    frontier::{CommitmentTree, Frontier},
};
use rayon::prelude::*;
use std::{future::Future, ops::Range, task::Poll};
use tokio::sync::oneshot;
use web_time::Instant;
use zcash_client_backend::data_api::{WalletCommitmentTrees, chain::CommitmentTreeRoot};
use zcash_primitives::merkle_tree::{HashSer, write_commitment_tree};
use zcash_protocol::{ShieldedPool, consensus::BlockHeight};

const MAX_TREE_BYTES: usize = 64 * 1024;
const MAX_ROOTS_BYTES: usize = 128 * 1024;
const MAX_ROOT_DIRECTORY_BYTES: usize = 64 * 1024;
const ROOTS_PER_PAGE: usize = 1024;
const MAX_SUBTREE_ROOTS: usize = 65_536;
const POOLS: [ShieldedPool; 3] = [ShieldedPool::Sapling, ShieldedPool::Orchard, ShieldedPool::Ironwood];
const PARALLEL_SUBTREE_LEAVES: usize = 1024;
const MAX_PREFETCH_BYTES: usize = 64 * 1024 * 1024;

fn invalid(message: impl Into<String>) -> CdnError {
    CdnError::Invalid(message.into())
}

#[derive(Deserialize)]
struct RootPage {
    start_index: u32,
    count: u32,
    object: ObjectRef,
}

#[derive(Clone, PartialEq, Message)]
struct RootList {
    #[prost(message, repeated, tag = "1")]
    roots: Vec<service::SubtreeRoot>,
}

#[derive(Clone, PartialEq, Message)]
pub(crate) struct HistoricalRoots {
    #[prost(message, repeated, tag = "1")]
    pools: Vec<PoolRoots>,
}

#[derive(Clone, PartialEq, Message)]
struct PoolRoots {
    #[prost(uint32, tag = "1")]
    pool: u32,
    #[prost(uint32, tag = "2")]
    start_index: u32,
    #[prost(message, repeated, tag = "3")]
    roots: Vec<service::SubtreeRoot>,
}

pub(crate) struct HistoricalSource {
    source: CdnFallbackBlockSource,
    roots: Option<[Vec<service::SubtreeRoot>; 3]>,
    // Retain only state derived from verified chunk data. A subsequent request uses it
    // when it starts at the next height and otherwise reloads the appropriate checkpoint.
    predecessor: Option<service::TreeState>,
    last_chunk: Option<Arc<(CompactBlockChunk, ObjectRef)>>,
}

struct HistoricalBlocks {
    first_chunk: u64,
    end: u64,
    checkpoint: ObjectRef,
    blocks: Vec<CompactBlock>,
    last_chunk: Option<Arc<(CompactBlockChunk, ObjectRef)>>,
}

struct PrefetchedBlocks {
    blocks: HistoricalBlocks,
    indexes: BTreeMap<String, Arc<ChunkIndex>>,
    elapsed: Duration,
}

pub(crate) struct HistoricalPrefetch {
    range: Range<BlockHeight>,
    target_bytes: Option<usize>,
    predecessor: BlockHash,
    result: MaybeDone<oneshot::Receiver<Result<Option<PrefetchedBlocks>, CdnError>>>,
    abort: AbortHandle,
}

impl HistoricalPrefetch {
    pub(crate) fn matches(&self, range: &Range<BlockHeight>, target_bytes: Option<usize>, predecessor: Option<BlockHash>) -> bool {
        &self.range == range && self.target_bytes == target_bytes && predecessor == Some(self.predecessor)
    }

    #[cfg(all(target_arch = "wasm32", feature = "wasm-parallel"))]
    pub(crate) async fn progress_during_scan(&mut self) {
        if rayon::current_num_threads() <= 1 || rayon::current_thread_index().is_some() {
            return;
        }
        // Let the browser process fetch callbacks while workers decrypt this batch.
        // The FIFO marker is only a scheduling hint. The scanner still collects
        // every result, even when the marker runs before a decryption finishes.
        let (send, ready) = oneshot::channel();
        rayon::spawn_fifo(move || {
            let _ = send.send(());
        });
        let _ = futures_util::future::select(&mut self.result, ready).await;
    }
}

impl Drop for HistoricalPrefetch {
    fn drop(&mut self) {
        self.abort.abort();
    }
}

impl HistoricalSource {
    pub(crate) async fn load(network: Network, mut config: CompactBlockCdnConfig) -> Result<Self, CdnError> {
        config.history = None;
        let mut source = CdnFallbackBlockSource::new(network, Some(config), BlockDownloadOptions::default());
        source.load_manifest().await?;
        let manifest = source.manifest.as_ref().expect("manifest was loaded");
        if manifest.format_version < INDEX_FORMAT_VERSION {
            return Err(CdnError::Unsupported(format!("history requires a v2 or newer manifest, got {}", manifest.format_version)));
        }
        if manifest.published_through >= u64::from(u32::MAX) {
            return Err(invalid("history coverage exceeds the height limit"));
        }
        Ok(Self { source, roots: None, predecessor: None, last_chunk: None })
    }

    pub(crate) fn timing_path(&self) -> &'static str {
        match self.source.manifest.as_ref().expect("manifest was loaded").format_version {
            MULTI_SIZE_FORMAT_VERSION => "cdn_v3",
            _ => "cdn_v2",
        }
    }

    pub(crate) fn coverage_end(&self, start: BlockHeight) -> Option<BlockHeight> {
        let manifest = self.source.manifest.as_ref().expect("manifest was loaded");
        let height = u64::from(start);
        (height > 0 && height >= manifest.first_height && height <= manifest.published_through)
            .then(|| BlockHeight::from_u32((manifest.published_through + 1) as u32))
    }

    pub(crate) fn set_predecessor(&mut self, tree: service::TreeState) {
        self.predecessor = Some(tree);
    }

    async fn object(&self, object: &ObjectRef, limit: usize) -> Result<Vec<u8>, CdnError> {
        let config = self.source.config.as_ref().unwrap();
        let url = join_object_url(&config.base_url, self.source.network, &object.path)?;
        let bytes = fetch_bytes(&url, config.request_timeout, limit).await?;
        verify_sha256(&bytes, &object.sha256, "history object")?;
        Ok(bytes)
    }

    pub(crate) async fn load_roots(&mut self) -> Result<(), CdnError> {
        if self.roots.is_none() {
            let mut roots = [vec![], vec![], vec![]];
            let manifest = self.source.manifest.as_ref().expect("manifest was loaded");
            let directories = manifest.subtree_roots.as_ref().expect("history manifest has root directories");
            let source = &*self;
            let concurrency = source.source.config.as_ref().unwrap().max_concurrent_chunk_requests;
            let downloads = directories.iter().zip(&mut roots).map(|(directory, roots)| async move {
                let Some(directory) = directory else {
                    return Ok(());
                };
                let bytes = source.object(directory, MAX_ROOT_DIRECTORY_BYTES).await?;
                let pages: Vec<RootPage> = serde_json::from_slice(&bytes).map_err(|error| invalid(error.to_string()))?;
                if pages.is_empty() || pages.len() > MAX_SUBTREE_ROOTS / ROOTS_PER_PAGE {
                    return Err(invalid("invalid subtree root directory length"));
                }
                let mut previous_height = 0;
                for (index, page) in pages.iter().enumerate() {
                    let count = page.count as usize;
                    if page.start_index as usize != index * ROOTS_PER_PAGE
                        || !(1..=ROOTS_PER_PAGE).contains(&count)
                        || (index + 1 < pages.len() && count != ROOTS_PER_PAGE)
                    {
                        return Err(invalid("invalid subtree root page range"));
                    }
                    let bytes = source.object(&page.object, MAX_ROOTS_BYTES).await?;
                    let list = RootList::decode(bytes.as_slice()).map_err(|error| invalid(error.to_string()))?;
                    if list.roots.len() != page.count as usize {
                        return Err(invalid("history subtree root count mismatch"));
                    }
                    for root in list.roots {
                        let height = root.completing_block_height;
                        if height < previous_height
                            || height > manifest.published_through
                            || root.root_hash.len() != 32
                            || root.completing_block_hash.len() != 32
                        {
                            return Err(invalid("invalid history subtree root sequence"));
                        }
                        previous_height = height;
                        roots.push(root);
                    }
                }
                Ok(())
            });
            stream::iter(downloads).buffer_unordered(concurrency).try_collect::<()>().await?;
            self.roots = Some(roots);
        }
        Ok(())
    }

    pub(crate) fn roots<W: WalletCommitmentTrees>(&self, db: &W, tip: BlockHeight) -> Result<HistoricalRoots, CdnError> {
        let mut pools = Vec::new();
        for (index, (pool, roots)) in POOLS.into_iter().zip(self.roots.as_ref().unwrap()).enumerate() {
            let start_index = db.subtree_root_start_index(pool, tip).map_err(|error| invalid(format!("{error:?}")))?;
            let end = roots.partition_point(|root| root.completing_block_height <= u64::from(tip));
            if (start_index as usize) < end {
                pools.push(PoolRoots {
                    pool: index as u32,
                    start_index,
                    roots: roots[start_index as usize..end].to_vec(),
                });
            }
        }
        Ok(HistoricalRoots { pools })
    }

    pub(crate) async fn start_prefetch(&self, range: Range<BlockHeight>, target_bytes: Option<usize>, predecessor: BlockHash) -> Option<HistoricalPrefetch> {
        #[cfg(not(target_arch = "wasm32"))]
        let runtime = tokio::runtime::Handle::try_current().ok()?;
        let mut source = self.source.clone();
        let cached_chunk = self.last_chunk.clone();
        let requested = range.clone();
        let (send, result) = oneshot::channel();
        let (abort, registration) = AbortHandle::new_pair();
        let work = async move {
            let started = Instant::now();
            let blocks = Self::fetch_blocks(&mut source, cached_chunk.as_deref(), requested, target_bytes, Some(MAX_PREFETCH_BYTES)).await?;
            Ok(blocks.map(|blocks| PrefetchedBlocks {
                blocks,
                indexes: source.indexes,
                elapsed: started.elapsed(),
            }))
        };
        let mut work = Box::pin(Abortable::new(work, registration));
        // Start the browser requests before the caller enters synchronous WASM scanning.
        match std::future::poll_fn(|cx| Poll::Ready(work.as_mut().poll(cx))).await {
            Poll::Ready(Ok(result)) => {
                let _ = send.send(result);
            }
            Poll::Ready(Err(_)) => return None,
            Poll::Pending => {
                let task = async move {
                    if let Ok(result) = work.await {
                        let _ = send.send(result);
                    }
                };
                #[cfg(target_arch = "wasm32")]
                wasm_bindgen_futures::spawn_local(task);
                #[cfg(not(target_arch = "wasm32"))]
                runtime.spawn(task);
            }
        }
        Some(HistoricalPrefetch {
            range,
            target_bytes,
            predecessor,
            result: maybe_done(result),
            abort,
        })
    }

    async fn fetch_blocks(
        source: &mut CdnFallbackBlockSource,
        cached_chunk: Option<&(CompactBlockChunk, ObjectRef)>,
        range: Range<BlockHeight>,
        target_bytes: Option<usize>,
        byte_limit: Option<usize>,
    ) -> Result<Option<HistoricalBlocks>, CdnError> {
        let start = u64::from(range.start);
        let mut end = u64::from(range.end);
        let manifest = source.manifest.as_ref().expect("manifest was loaded");
        if start >= end || start == 0 || start < manifest.first_height || end - 1 > manifest.published_through {
            return Err(invalid("requested range is outside verified history"));
        }
        let mut chunk_refs = Vec::new();
        let mut bytes = 0usize;
        for segment in manifest.plan(start, end)? {
            let SourceSegment::Cdn {
                start,
                end_exclusive,
                chunk_start,
                chunk_end_exclusive,
            } = segment
            else {
                return Err(invalid("history plan contains a gap"));
            };
            let (chunk_ref, size) = if let Some((chunk, _)) =
                cached_chunk.filter(|(chunk, _)| chunk.start_height == chunk_start && chunk.end_height_exclusive == chunk_end_exclusive)
            {
                (None, byte_limit.or(target_bytes).map_or(0, |_| chunk.encoded_len()))
            } else {
                let chunk_ref = source.prepare_chunk(chunk_start, chunk_end_exclusive).await?;
                let size = chunk_ref.uncompressed_size;
                (Some(chunk_ref), size)
            };
            bytes = bytes.saturating_add(size);
            // Stop at a chunk boundary before scheduling downloads. Always take the
            // first chunk so a single dense chunk cannot stall a forward scan.
            if !chunk_refs.is_empty() && target_bytes.is_some_and(|target| bytes > target) {
                end = start;
                break;
            }
            if byte_limit.is_some_and(|limit| bytes > limit) {
                return Ok(None);
            }
            chunk_refs.push((start, end_exclusive, chunk_ref));
        }

        let config = source.config.as_ref().expect("historical source has CDN config");
        let network = source.network;
        let genesis = source.expected_genesis_hash()?;
        let downloads = stream::iter(chunk_refs)
            .map(|(start, end, chunk_ref)| {
                let genesis = &genesis;
                async move {
                    let (chunk, tree_state) = match chunk_ref {
                        Some(chunk_ref) => {
                            let chunk = fetch_prepared_chunk(config, network, genesis, &chunk_ref).await?;
                            (chunk, chunk_ref.tree_state.expect("history index has a TreeState"))
                        }
                        None => cached_chunk.expect("chunk is cached").clone(),
                    };
                    Ok::<_, CdnError>((start, end, chunk, tree_state))
                }
            })
            .buffered(config.max_concurrent_chunk_requests);

        let mut blocks = Vec::new();
        let mut checkpoint = None;
        let mut last_chunk = None;
        {
            // The buffer yields chunks in height order even when responses arrive out of order.
            futures_util::pin_mut!(downloads);
            while let Some(result) = downloads.next().await {
                let (segment_start, segment_end, mut chunk, tree_state) = result?;
                let from = if checkpoint.is_none() {
                    checkpoint = Some((chunk.start_height, tree_state.clone()));
                    0
                } else {
                    (segment_start - chunk.start_height) as usize
                };
                let to = (segment_end - chunk.start_height) as usize;
                if segment_end == end && chunk.end_height_exclusive > end {
                    blocks.extend_from_slice(&chunk.blocks[from..to]);
                    last_chunk = Some(Arc::new((chunk, tree_state)));
                } else {
                    blocks.extend(chunk.blocks.drain(from..to));
                }
            }
        }
        let (first_chunk, checkpoint) = checkpoint.ok_or_else(|| invalid("history plan contains no chunks"))?;
        validate_sequence(&blocks, first_chunk, end, None)?;
        Ok(Some(HistoricalBlocks {
            first_chunk,
            end,
            checkpoint,
            blocks,
            last_chunk,
        }))
    }

    pub(crate) async fn download(
        &mut self,
        range: Range<BlockHeight>,
        target_bytes: Option<usize>,
        prefetch: Option<HistoricalPrefetch>,
    ) -> Result<(service::TreeState, Vec<CompactBlock>, Duration), CdnError> {
        let download = if let Some(mut prefetch) = prefetch {
            let waiting = Instant::now();
            let mut pending = std::pin::Pin::new(&mut prefetch.result);
            pending.as_mut().await;
            let result = pending.take_output().expect("prefetch is consumed only once");
            let requested_end = u64::from(range.end);
            let (outcome, elapsed, end) = match &result {
                Ok(Ok(Some(batch))) => ("used", batch.elapsed, batch.blocks.end),
                Ok(Ok(None)) => ("byte_limit", Duration::ZERO, requested_end),
                Ok(Err(_)) => ("failed", Duration::ZERO, requested_end),
                Err(_) => ("cancelled", Duration::ZERO, requested_end),
            };
            tracing::info!(
                target: "zcash_sync_timing",
                from_height = u32::from(range.start),
                end_height_exclusive = end,
                outcome,
                prefetch_wait_ms = waiting.elapsed().as_millis() as u64,
                prefetch_elapsed_ms = elapsed.as_millis() as u64,
                "[SYNC CDN PREFETCH TIMING]"
            );
            if let Ok(Ok(Some(batch))) = result {
                self.source.indexes.extend(batch.indexes);
                Some(batch.blocks)
            } else {
                None
            }
        } else {
            None
        };
        let HistoricalBlocks {
            first_chunk,
            end,
            checkpoint,
            mut blocks,
            last_chunk,
        } = match download {
            Some(blocks) => blocks,
            None => Self::fetch_blocks(&mut self.source, self.last_chunk.as_deref(), range.clone(), target_bytes, None)
                .await?
                .expect("on-demand fetch has no prefetch byte limit"),
        };
        let start = u64::from(range.start);
        let offset = (start - first_chunk) as usize;
        let mut frontier_time = Duration::ZERO;
        let tree = match &self.predecessor {
            Some(tree) if tree.height == start - 1 => tree.clone(),
            _ => {
                let bytes = self.object(&checkpoint, MAX_TREE_BYTES).await?;
                let tree = service::TreeState::decode(bytes.as_slice()).map_err(|error| invalid(error.to_string()))?;
                let state = tree.to_chain_state().map_err(|error| invalid(error.to_string()))?;
                let expected = if first_chunk == 0 { &blocks[0].hash } else { &blocks[0].prev_hash };
                if tree.network != self.source.network || tree.height != first_chunk.saturating_sub(1) || &state.block_hash().0 != expected.as_slice() {
                    return Err(invalid("history checkpoint does not connect to compact blocks"));
                }
                let started = Instant::now();
                let tree = advance_tree(tree, &blocks[usize::from(first_chunk == 0)..offset])?;
                frontier_time = started.elapsed();
                tree
            }
        };
        blocks.drain(..offset);
        let state = tree.to_chain_state().map_err(|error| invalid(error.to_string()))?;
        validate_sequence(&blocks, start, end, Some(state.block_hash()))?;
        self.last_chunk = last_chunk;
        Ok((tree, blocks, frontier_time))
    }
}

impl HistoricalRoots {
    pub(crate) fn apply<W: WalletCommitmentTrees>(&self, db: &mut W) -> Result<(), CdnError> {
        for pool in &self.pools {
            let start = u64::from(pool.start_index);
            match pool.pool {
                0 => db.put_sapling_subtree_roots(start, &decode_roots(&pool.roots)?),
                1 => db.put_orchard_subtree_roots(start, &decode_roots(&pool.roots)?),
                2 => db.put_ironwood_subtree_roots(start, &decode_roots(&pool.roots)?),
                _ => return Err(invalid("invalid historical subtree pool")),
            }
            .map_err(|error| invalid(format!("{error:?}")))?;
        }
        Ok(())
    }
}

fn decode_roots<H: HashSer>(roots: &[service::SubtreeRoot]) -> Result<Vec<CommitmentTreeRoot<H>>, CdnError> {
    roots
        .iter()
        .map(|root| {
            let height = BlockHeight::try_from(root.completing_block_height).map_err(|_| invalid("invalid subtree root height"))?;
            let hash = H::read(root.root_hash.as_slice()).map_err(|error| invalid(error.to_string()))?;
            Ok(CommitmentTreeRoot::from_parts(height, hash))
        })
        .collect()
}

fn advance_tree(tree: service::TreeState, blocks: &[CompactBlock]) -> Result<service::TreeState, CdnError> {
    if blocks.is_empty() {
        return Ok(tree);
    }
    FrontierUpdate::new(&tree, blocks)?.finish()
}

type SaplingFrontierUpdate = PoolFrontierUpdate<sapling::Node, { sapling::NOTE_COMMITMENT_TREE_DEPTH }>;
type OrchardFrontierUpdate = PoolFrontierUpdate<orchard::tree::MerkleHashOrchard, { zcash_client_backend::data_api::ORCHARD_SHARD_HEIGHT * 2 }>;

pub(crate) struct FrontierUpdate {
    tree: service::TreeState,
    sapling: SaplingFrontierUpdate,
    orchard: OrchardFrontierUpdate,
    ironwood: OrchardFrontierUpdate,
}

struct PoolFrontierUpdate<H, const DEPTH: u8> {
    prior: CommitmentTree<H, DEPTH>,
    leaves: Vec<H>,
    roots: BTreeMap<Address, H>,
}

impl FrontierUpdate {
    pub(crate) fn new(tree: &service::TreeState, blocks: &[CompactBlock]) -> Result<Self, CdnError> {
        let last = blocks.last().ok_or_else(|| invalid("empty history frontier update"))?;
        let mut sapling = PoolFrontierUpdate::new(tree.sapling_tree().map_err(|error| invalid(error.to_string()))?);
        let mut orchard = PoolFrontierUpdate::new(tree.orchard_tree().map_err(|error| invalid(error.to_string()))?);
        let mut ironwood = PoolFrontierUpdate::new(tree.ironwood_tree().map_err(|error| invalid(error.to_string()))?);
        let prior_sizes = [sapling.prior.size() as u64, orchard.prior.size() as u64, ironwood.prior.size() as u64];
        for block in blocks {
            for tx in &block.vtx {
                for output in &tx.outputs {
                    let cmu = sapling::Node::read(output.cmu.as_slice()).map_err(|error| invalid(error.to_string()))?;
                    sapling.leaves.push(cmu);
                }
                for (actions, leaves) in [(&tx.actions, &mut orchard.leaves), (&tx.ironwood_actions, &mut ironwood.leaves)] {
                    for action in actions {
                        let cmx = orchard::tree::MerkleHashOrchard::read(action.cmx.as_slice()).map_err(|error| invalid(error.to_string()))?;
                        leaves.push(cmx);
                    }
                }
            }
            if let Some(metadata) = &block.chain_metadata {
                let [sapling_size, orchard_size, ironwood_size] = prior_sizes;
                if sapling_size + sapling.leaves.len() as u64 != u64::from(metadata.sapling_commitment_tree_size)
                    || orchard_size + orchard.leaves.len() as u64 != u64::from(metadata.orchard_commitment_tree_size)
                    || ironwood_size + ironwood.leaves.len() as u64 != u64::from(metadata.ironwood_commitment_tree_size)
                {
                    return Err(invalid("history commitment tree sizes do not match compact block metadata"));
                }
            }
        }
        let mut tree = tree.clone();
        let mut hash = last.hash.clone();
        hash.reverse();
        tree.hash = hex::encode(hash);
        tree.height = last.height;
        tree.time = last.time;
        Ok(Self {
            tree,
            sapling,
            orchard,
            ironwood,
        })
    }

    pub(crate) fn reuse_scanned_subtrees<W: WalletCommitmentTrees>(&mut self, db: &mut W) {
        let _ = db.with_sapling_tree_mut(|tree| self.sapling.reuse_roots(|address| tree.root(address, address.position_range_end())));
        let _ = db.with_orchard_tree_mut(|tree| self.orchard.reuse_roots(|address| tree.root(address, address.position_range_end())));
        let _ = db.with_ironwood_tree_mut(|tree| self.ironwood.reuse_roots(|address| tree.root(address, address.position_range_end())));
    }

    pub(crate) fn finish(self) -> Result<service::TreeState, CdnError> {
        let mut tree = self.tree;
        let sapling = self.sapling.finish()?;
        let orchard = self.orchard.finish()?;
        let ironwood = self.ironwood.finish()?;
        let mut bytes = Vec::new();
        write_commitment_tree(&sapling, &mut bytes).map_err(|error| invalid(error.to_string()))?;
        tree.sapling_tree = hex::encode(&bytes);
        bytes.clear();
        write_commitment_tree(&orchard, &mut bytes).map_err(|error| invalid(error.to_string()))?;
        tree.orchard_tree = hex::encode(&bytes);
        bytes.clear();
        write_commitment_tree(&ironwood, &mut bytes).map_err(|error| invalid(error.to_string()))?;
        tree.ironwood_tree = hex::encode(bytes);
        Ok(tree)
    }
}

impl<H: Hashable + Clone + Send + Sync, const DEPTH: u8> PoolFrontierUpdate<H, DEPTH> {
    fn new(prior: CommitmentTree<H, DEPTH>) -> Self {
        Self {
            prior,
            leaves: Vec::new(),
            roots: BTreeMap::new(),
        }
    }

    fn reuse_roots<E>(&mut self, mut root: impl FnMut(Address) -> Result<H, E>) -> Result<(), E> {
        let prior_size = self.prior.size() as u64;
        let size = prior_size + self.leaves.len() as u64;
        if self.leaves.is_empty() || size > 1u64 << DEPTH {
            return Ok(());
        }
        let position = Position::from(size - 1);
        for (address, source) in position.witness_addrs(DEPTH.into()) {
            if matches!(source, Source::Past(_)) {
                reuse_subtree_root(address, prior_size, &mut self.roots, &mut root);
            }
        }
        Ok(())
    }

    fn finish(self) -> Result<CommitmentTree<H, DEPTH>, CdnError> {
        append_leaves(self.prior, self.leaves, self.roots)
    }
}

fn reuse_subtree_root<H, E>(address: Address, prior_size: u64, roots: &mut BTreeMap<Address, H>, root: &mut impl FnMut(Address) -> Result<H, E>) {
    if u64::from(address.position_range_start()) >= prior_size {
        // Only reuse complete subtrees covered by this scan. A pruned tree may
        // no longer have this address, so fall back to the compact block leaves.
        if let Ok(hash) = root(address) {
            roots.insert(address, hash);
        }
    } else if u64::from(address.position_range_end()) > prior_size {
        let (left, right) = address.children().expect("a subtree crossing the start has children");
        reuse_subtree_root(left, prior_size, roots, root);
        reuse_subtree_root(right, prior_size, roots, root);
    }
}

fn append_leaves<H: Hashable + Clone + Send + Sync, const DEPTH: u8>(
    mut tree: CommitmentTree<H, DEPTH>,
    leaves: Vec<H>,
    roots: BTreeMap<Address, H>,
) -> Result<CommitmentTree<H, DEPTH>, CdnError> {
    if roots.is_empty() && (leaves.len() < PARALLEL_SUBTREE_LEAVES || rayon::current_num_threads() == 1) {
        for leaf in leaves {
            tree.append(leaf).map_err(|()| invalid("history commitment tree is full"))?;
        }
        return Ok(tree);
    }

    let prior_size = tree.size() as u64;
    let size = prior_size + leaves.len() as u64;
    if size > 1u64 << DEPTH {
        return Err(invalid("history commitment tree is full"));
    }
    let prior = tree.to_frontier();
    let mut known_roots: BTreeMap<_, _> = roots.iter().map(|(&address, root)| (address, root)).collect();
    if let Some(prior) = prior.value() {
        known_roots.insert(Address::above_position(0.into(), prior.position()), prior.leaf());
        for (address, source) in prior.position().witness_addrs(DEPTH.into()) {
            if let Source::Past(index) = source {
                known_roots.insert(address, &prior.ommers()[usize::from(index)]);
            }
        }
    }

    // Each past sibling of the final leaf is an independent complete subtree.
    // Its root either comes from the prior frontier or can be built from it and the new leaves.
    let position = Position::from(size - 1);
    let siblings: Vec<_> = position
        .witness_addrs(DEPTH.into())
        .filter_map(|(address, source)| matches!(source, Source::Past(_)).then_some(address))
        .collect();
    let ommers = siblings
        .into_par_iter()
        .map(|address| frontier_subtree_root(address, prior_size, &known_roots, &leaves))
        .collect();
    let frontier = Frontier::<H, DEPTH>::from_parts(position, leaves.last().expect("batch has leaves").clone(), ommers)
        .map_err(|error| invalid(format!("invalid history frontier: {error:?}")))?;

    // from_frontier pads the parent vector to the tree depth. Keep the legacy append encoding.
    let parents_len = tree.parents().len().max(u8::from(position.root_level()).saturating_sub(1) as usize);
    let tree = CommitmentTree::from_frontier(&frontier);
    CommitmentTree::from_parts(tree.left().clone(), tree.right().clone(), tree.parents()[..parents_len].to_vec())
        .map_err(|()| invalid("invalid history commitment tree"))
}

fn frontier_subtree_root<H: Hashable + Clone + Send + Sync>(address: Address, prior_size: u64, known_roots: &BTreeMap<Address, &H>, leaves: &[H]) -> H {
    if let Some(&root) = known_roots.get(&address) {
        return root.clone();
    }
    let start = u64::from(address.position_range_start());
    if start >= prior_size {
        let end = u64::from(address.position_range_end());
        return hash_complete_subtree(address.level(), &leaves[(start - prior_size) as usize..(end - prior_size) as usize]);
    }
    // A subtree spanning the prior frontier can be split until its old children match
    // the stored frontier and its new children contain only leaves from this batch.
    let (left, right) = address.children().expect("old frontier contains every required prior leaf");
    let left = frontier_subtree_root(left, prior_size, known_roots, leaves);
    let right = frontier_subtree_root(right, prior_size, known_roots, leaves);
    H::combine(address.level() - 1, &left, &right)
}

fn hash_complete_subtree<H: Hashable + Clone + Send + Sync>(level: Level, leaves: &[H]) -> H {
    if let [leaf] = leaves {
        return leaf.clone();
    }
    let (left, right) = leaves.split_at(leaves.len() / 2);
    let child_level = level - 1;
    let (left, right) = if leaves.len() >= PARALLEL_SUBTREE_LEAVES {
        rayon::join(|| hash_complete_subtree(child_level, left), || hash_complete_subtree(child_level, right))
    } else {
        (hash_complete_subtree(child_level, left), hash_complete_subtree(child_level, right))
    };
    H::combine(child_level, &left, &right)
}

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;

    #[test]
    fn parallel_frontier_matches_serial_append_at_batch_boundaries() {
        let threads = rayon::ThreadPoolBuilder::new().num_threads(4).build().unwrap();
        let leaves: Vec<_> = (1u32..=4097)
            .map(|value| {
                let mut encoded = [0; 32];
                encoded[..4].copy_from_slice(&value.to_le_bytes());
                orchard::tree::MerkleHashOrchard::read(&encoded[..]).unwrap()
            })
            .collect();
        let mut serial = CommitmentTree::<_, 12>::empty();
        let mut parallel = serial.clone();
        for range in [0..1025, 1025..3072, 3072..4096] {
            for leaf in &leaves[range.clone()] {
                serial.append(*leaf).unwrap();
            }
            parallel = threads.install(|| append_leaves(parallel, leaves[range].to_vec(), BTreeMap::new())).unwrap();
            let mut serial_bytes = Vec::new();
            let mut parallel_bytes = Vec::new();
            write_commitment_tree(&serial, &mut serial_bytes).unwrap();
            write_commitment_tree(&parallel, &mut parallel_bytes).unwrap();
            assert_eq!(serial_bytes, parallel_bytes);
        }
        assert!(threads.install(|| append_leaves(parallel, leaves[4096..].to_vec(), BTreeMap::new())).is_err());
    }

    #[test]
    fn frontier_reuses_scanned_roots_with_fallback_for_pruned_nodes() {
        let leaf = |value: u8| {
            let mut encoded = [0; 32];
            encoded[0] = value;
            orchard::tree::MerkleHashOrchard::read(&encoded[..]).unwrap()
        };
        let mut prior = CommitmentTree::<_, 5>::empty();
        for value in 1..=5 {
            prior.append(leaf(value)).unwrap();
        }
        let leaves: Vec<_> = (6..=17).map(leaf).collect();
        let mut expected = prior.clone();
        for &leaf in &leaves {
            expected.append(leaf).unwrap();
        }

        let mut update = PoolFrontierUpdate::new(prior);
        update.leaves = leaves;
        let mut looked_up = Vec::new();
        update
            .reuse_roots(|address| {
                let start = u64::from(address.position_range_start()) as usize;
                let end = u64::from(address.position_range_end()) as usize;
                looked_up.push(start..end);
                if start == 8 {
                    let mut shard = CommitmentTree::<_, 3>::empty();
                    for value in 9..=16 {
                        shard.append(leaf(value)).unwrap();
                    }
                    Ok(shard.root())
                } else {
                    Err(())
                }
            })
            .unwrap();
        assert_eq!(looked_up, vec![5..6, 6..8, 8..16]);

        let actual = update.finish().unwrap();
        let mut expected_bytes = Vec::new();
        let mut actual_bytes = Vec::new();
        write_commitment_tree(&expected, &mut expected_bytes).unwrap();
        write_commitment_tree(&actual, &mut actual_bytes).unwrap();
        assert_eq!(actual_bytes, expected_bytes);
    }
}
