use super::*;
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
    last_chunk: Option<(CompactBlockChunk, ObjectRef)>,
}

impl HistoricalSource {
    pub(crate) async fn load(network: Network, mut config: CompactBlockCdnConfig) -> Result<Self, CdnError> {
        config.history = None;
        let mut source = CdnFallbackBlockSource::new(network, Some(config), BlockDownloadOptions::default());
        source.load_manifest().await?;
        let manifest = source.manifest.as_ref().expect("manifest was loaded");
        if manifest.format_version != INDEX_FORMAT_VERSION {
            return Err(CdnError::Unsupported(format!("history requires v2 manifest, got {}", manifest.format_version)));
        }
        if manifest.published_through >= u64::from(u32::MAX) {
            return Err(invalid("history coverage exceeds the height limit"));
        }
        Ok(Self { source, roots: None, predecessor: None, last_chunk: None })
    }

    pub(crate) fn coverage_end(&self, start: BlockHeight) -> Option<BlockHeight> {
        let manifest = self.source.manifest.as_ref().expect("manifest was loaded");
        let height = u64::from(start);
        (height > 0 && height >= manifest.first_height && height <= manifest.published_through)
            .then(|| BlockHeight::from_u32((manifest.published_through + 1) as u32))
    }

    async fn object(&self, object: &ObjectRef, limit: usize) -> Result<Vec<u8>, CdnError> {
        let config = self.source.config.as_ref().unwrap();
        let url = join_object_url(&config.base_url, self.source.network, &object.path)?;
        let bytes = fetch_bytes(&url, config.request_timeout, limit).await?;
        verify_sha256(&bytes, &object.sha256, "history object")?;
        Ok(bytes)
    }

    pub(crate) async fn roots<W: WalletCommitmentTrees>(&mut self, db: &W, tip: BlockHeight) -> Result<HistoricalRoots, CdnError> {
        if self.roots.is_none() {
            let mut roots = [vec![], vec![], vec![]];
            let manifest = self.source.manifest.as_ref().expect("manifest was loaded");
            let directories = manifest.subtree_roots.as_ref().expect("v2 manifest has root directories");
            for (directory, roots) in directories.iter().zip(&mut roots) {
                let Some(directory) = directory else {
                    continue;
                };
                let bytes = self.object(directory, MAX_ROOT_DIRECTORY_BYTES).await?;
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
                    let bytes = self.object(&page.object, MAX_ROOTS_BYTES).await?;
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
            }
            self.roots = Some(roots);
        }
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

    pub(crate) async fn download(&mut self, start: BlockHeight, end: BlockHeight) -> Result<(service::TreeState, Vec<CompactBlock>, Duration), CdnError> {
        let start = u64::from(start);
        let end = u64::from(end);
        let manifest = self.source.manifest.as_ref().expect("manifest was loaded");
        if start >= end || start == 0 || start < manifest.first_height || end - 1 > manifest.published_through {
            return Err(invalid("requested range is outside verified history"));
        }
        let size = manifest.chunk_size;
        let first_chunk = start / size * size;
        let cached_chunk = self.last_chunk.as_ref();
        let mut chunk_refs = Vec::new();
        for chunk_start in (first_chunk..end).step_by(size as usize) {
            // A partial last chunk can also contain the start of the next range.
            let chunk_ref = if cached_chunk.is_some_and(|(chunk, _)| chunk.start_height == chunk_start) {
                None
            } else {
                Some(self.source.prepare_chunk(chunk_start, chunk_start + size).await?)
            };
            chunk_refs.push(chunk_ref);
        }

        let config = self.source.config.as_ref().expect("historical source has CDN config");
        let network = self.source.network;
        let genesis = self.source.expected_genesis_hash()?;
        let downloads = stream::iter(chunk_refs)
            .map(|chunk_ref| {
                let genesis = &genesis;
                async move {
                    let Some(chunk_ref) = chunk_ref else {
                        return Ok::<_, CdnError>(cached_chunk.expect("chunk is cached").clone());
                    };
                    let chunk = fetch_prepared_chunk(config, network, genesis, &chunk_ref).await?;
                    let tree_state = chunk_ref.tree_state.expect("v2 index has a TreeState for every chunk");
                    Ok((chunk, tree_state))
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
                let (chunk, tree_state) = result?;
                if chunk.start_height == first_chunk {
                    checkpoint = Some(tree_state.clone());
                }
                if chunk.end_height_exclusive >= end {
                    blocks.extend(chunk.blocks.iter().cloned());
                    last_chunk = Some((chunk, tree_state));
                } else {
                    blocks.extend(chunk.blocks);
                }
            }
        }
        validate_sequence(&blocks, first_chunk, first_chunk + blocks.len() as u64, None)?;
        let offset = (start - first_chunk) as usize;
        let mut frontier_time = Duration::ZERO;
        let tree = match &self.predecessor {
            Some(tree) if tree.height == start - 1 => tree.clone(),
            _ => {
                let checkpoint = checkpoint.expect("first chunk was loaded");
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
        blocks.truncate((end - first_chunk) as usize);
        blocks.drain(..offset);
        let state = tree.to_chain_state().map_err(|error| invalid(error.to_string()))?;
        validate_sequence(&blocks, start, end, Some(state.block_hash()))?;
        let started = Instant::now();
        self.predecessor = Some(advance_tree(tree.clone(), &blocks)?);
        self.last_chunk = last_chunk;
        Ok((tree, blocks, frontier_time + started.elapsed()))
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

fn advance_tree(mut tree: service::TreeState, blocks: &[CompactBlock]) -> Result<service::TreeState, CdnError> {
    let Some(last) = blocks.last() else {
        return Ok(tree);
    };
    let mut sapling = tree.sapling_tree().map_err(|error| invalid(error.to_string()))?;
    let mut orchard = tree.orchard_tree().map_err(|error| invalid(error.to_string()))?;
    let mut ironwood = tree.ironwood_tree().map_err(|error| invalid(error.to_string()))?;
    for block in blocks {
        for tx in &block.vtx {
            for output in &tx.outputs {
                let cmu = sapling::Node::read(output.cmu.as_slice()).map_err(|error| invalid(error.to_string()))?;
                sapling.append(cmu).map_err(|()| invalid("Sapling tree is full"))?;
            }
            for (actions, tree) in [(&tx.actions, &mut orchard), (&tx.ironwood_actions, &mut ironwood)] {
                for action in actions {
                    let cmx = orchard::tree::MerkleHashOrchard::read(action.cmx.as_slice()).map_err(|error| invalid(error.to_string()))?;
                    tree.append(cmx).map_err(|()| invalid("Orchard or Ironwood tree is full"))?;
                }
            }
        }
        if let Some(metadata) = &block.chain_metadata
            && (sapling.size() != metadata.sapling_commitment_tree_size as usize
                || orchard.size() != metadata.orchard_commitment_tree_size as usize
                || ironwood.size() != metadata.ironwood_commitment_tree_size as usize)
        {
            return Err(invalid("history commitment tree sizes do not match compact block metadata"));
        }
    }
    let mut hash = last.hash.clone();
    hash.reverse();
    tree.hash = hex::encode(hash);
    tree.height = last.height;
    tree.time = last.time;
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
