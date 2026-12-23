use std::{
    collections::BTreeMap,
    fmt,
    future::{Future, ready},
    sync::Arc,
    time::Duration,
};

use futures_util::{StreamExt as _, future::join_all, stream};
use prost::Message;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tonic::{
    body::Body as TonicBody,
    client::GrpcService,
    codegen::{Body, Bytes, StdError},
};
use zcash_client_backend::{
    proto::{
        compact_formats::CompactBlock,
        service::{self, compact_tx_streamer_client::CompactTxStreamerClient},
    },
    sync::CompactBlockSource,
};
use zcash_primitives::block::BlockHash;

use crate::Network;

#[path = "compact_block_history.rs"]
mod history;
pub(crate) use history::{FrontierUpdate, HistoricalPrefetch, HistoricalRoots, HistoricalSource};

#[derive(Default)]
pub(crate) struct HistoricalSession {
    pub(crate) source: Option<HistoricalSource>,
    pub(crate) prefetch: Option<HistoricalPrefetch>,
    pub(crate) disabled: bool,
    pub(crate) refresh_after_history: bool,
}

impl fmt::Debug for HistoricalSession {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HistoricalSession")
            .field("loaded", &self.source.is_some())
            .field("disabled", &self.disabled)
            .finish_non_exhaustive()
    }
}

const FORMAT_VERSION: u32 = 1;
const INDEX_FORMAT_VERSION: u32 = 2;
const MULTI_SIZE_FORMAT_VERSION: u32 = 3;
const PROFILE: &str = "shielded-default";
const DEFAULT_TIMEOUT_MS: u32 = 30_000;
const DEFAULT_MAX_CHUNK_BYTES: usize = 128 * 1024 * 1024;
const DEFAULT_MAX_CONCURRENT_CHUNK_REQUESTS: usize = 25;
const MAX_CONCURRENT_CHUNK_REQUESTS: usize = 25;
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const MAX_INDEX_BYTES: usize = 4 * 1024 * 1024;

#[derive(Clone, Debug)]
pub struct CompactBlockCdnConfig {
    base_url: String,
    request_timeout: Duration,
    max_chunk_bytes: usize,
    max_concurrent_chunk_requests: usize,
    pub(crate) history: Option<std::sync::Arc<tokio::sync::Mutex<HistoricalSession>>>,
}

impl CompactBlockCdnConfig {
    pub fn new(
        base_url: String,
        request_timeout_ms: Option<u32>,
        max_chunk_bytes: Option<usize>,
        max_concurrent_chunk_requests: Option<usize>,
    ) -> Result<Self, String> {
        let base_url = base_url.trim_end_matches('/').to_owned();
        if !(base_url.starts_with("https://") || base_url.starts_with("http://")) {
            return Err("compact block CDN baseUrl must use http:// or https://".to_owned());
        }
        if base_url.contains('#') || base_url.contains('?') {
            return Err("compact block CDN baseUrl cannot contain a query or fragment".to_owned());
        }

        let request_timeout_ms = request_timeout_ms.unwrap_or(DEFAULT_TIMEOUT_MS);
        if request_timeout_ms == 0 {
            return Err("compact block CDN requestTimeoutMs must be positive".to_owned());
        }
        let max_chunk_bytes = max_chunk_bytes.unwrap_or(DEFAULT_MAX_CHUNK_BYTES);
        if max_chunk_bytes == 0 {
            return Err("compact block CDN maxChunkBytes must be positive".to_owned());
        }
        let max_concurrent_chunk_requests = max_concurrent_chunk_requests.unwrap_or(DEFAULT_MAX_CONCURRENT_CHUNK_REQUESTS);
        if !(1..=MAX_CONCURRENT_CHUNK_REQUESTS).contains(&max_concurrent_chunk_requests) {
            return Err(format!(
                "compact block CDN maxConcurrentChunkRequests must be between 1 and {MAX_CONCURRENT_CHUNK_REQUESTS}"
            ));
        }

        let history = base_url
            .split_once("://")
            .and_then(|(_, authority_and_path)| authority_and_path.split_once('/'))
            .and_then(|(_, path)| {
                path.strip_prefix("compact-blocks/v2").or_else(|| path.strip_prefix("compact-blocks/v3"))
            })
            .filter(|rest| rest.is_empty() || rest.starts_with('/'))
            .map(|_| Default::default());

        Ok(Self {
            base_url,
            request_timeout: Duration::from_millis(u64::from(request_timeout_ms)),
            max_chunk_bytes,
            max_concurrent_chunk_requests,
            history,
        })
    }
}

#[derive(Clone, PartialEq, Message)]
pub struct CompactBlockChunk {
    #[prost(uint32, tag = "1")]
    pub format_version: u32,
    #[prost(string, tag = "2")]
    pub network: String,
    #[prost(bytes = "vec", tag = "3")]
    pub genesis_hash: Vec<u8>,
    #[prost(string, tag = "4")]
    pub profile: String,
    #[prost(uint64, tag = "5")]
    pub start_height: u64,
    #[prost(uint64, tag = "6")]
    pub end_height_exclusive: u64,
    #[prost(bytes = "vec", tag = "7")]
    pub first_block_hash: Vec<u8>,
    #[prost(bytes = "vec", tag = "8")]
    pub last_block_hash: Vec<u8>,
    #[prost(message, repeated, tag = "9")]
    pub blocks: Vec<CompactBlock>,
}

#[derive(Clone, Debug, Deserialize)]
struct Manifest {
    format_version: u32,
    network: String,
    genesis_hash: String,
    profile: String,
    pool_types: Vec<i32>,
    #[serde(default)]
    chunk_size: u64,
    #[serde(default)]
    chunk_sets: Vec<ChunkSet>,
    first_height: u64,
    published_through: u64,
    #[serde(default)]
    indexes: Vec<IndexRef>,
    subtree_roots: Option<[Option<ObjectRef>; 3]>,
}

#[derive(Clone, Debug, Deserialize)]
struct ChunkSet {
    chunk_size: u64,
    indexes: Vec<IndexRef>,
}

impl Manifest {
    fn plan(&self, start: u64, end: u64) -> Result<Vec<SourceSegment>, CdnError> {
        if self.format_version < MULTI_SIZE_FORMAT_VERSION {
            return plan_source_segments(start, end, self.first_height, self.published_through + 1, self.chunk_size);
        }

        let mut segments = Vec::new();
        let mut cursor = start;
        while cursor < end {
            let mut next_start = end;
            let mut selected = None;
            for set in &self.chunk_sets {
                let index = set.indexes.partition_point(|index| index.end_height_exclusive <= cursor);
                let Some(page) = set.indexes.get(index) else { continue };
                if cursor < page.start_height {
                    next_start = next_start.min(page.start_height);
                } else if selected.is_none_or(|(size, _): (u64, u64)| size < set.chunk_size) {
                    let chunk_start = cursor - (cursor - page.start_height) % set.chunk_size;
                    selected = Some((set.chunk_size, chunk_start));
                }
            }
            let segment = match selected {
                Some((size, chunk_start)) => SourceSegment::Cdn {
                    start: cursor,
                    end_exclusive: end.min(chunk_start + size),
                    chunk_start,
                    chunk_end_exclusive: chunk_start + size,
                },
                None => SourceSegment::Lightwalletd { start: cursor, end_exclusive: next_start },
            };
            cursor = match segment {
                SourceSegment::Cdn { end_exclusive, .. } | SourceSegment::Lightwalletd { end_exclusive, .. } => end_exclusive,
            };
            segments.push(segment);
        }
        Ok(segments)
    }

    fn index_for_chunk(&self, start: u64, end: u64) -> Option<&IndexRef> {
        let indexes = if self.format_version == MULTI_SIZE_FORMAT_VERSION {
            &self.chunk_sets.iter().find(|set| set.chunk_size == end - start)?.indexes
        } else {
            &self.indexes
        };
        indexes.iter().find(|index| index.start_height <= start && index.end_height_exclusive >= end)
    }
}

#[derive(Clone, Debug, Deserialize)]
struct ObjectRef {
    path: String,
    sha256: String,
}

#[derive(Clone, Debug, Deserialize)]
struct IndexRef {
    start_height: u64,
    end_height_exclusive: u64,
    path: String,
    sha256: String,
}

#[derive(Debug, Deserialize)]
struct ChunkIndex {
    format_version: u32,
    network: String,
    profile: String,
    start_height: u64,
    end_height_exclusive: u64,
    chunks: Vec<ChunkRef>,
}

#[derive(Clone, Debug, Deserialize)]
struct ChunkRef {
    start_height: u64,
    end_height_exclusive: u64,
    path: String,
    sha256: String,
    uncompressed_size: usize,
    first_block_hash: String,
    last_block_hash: String,
    tree_state: Option<ObjectRef>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SourceSegment {
    Lightwalletd {
        start: u64,
        end_exclusive: u64,
    },
    Cdn {
        start: u64,
        end_exclusive: u64,
        chunk_start: u64,
        chunk_end_exclusive: u64,
    },
}

#[derive(Debug)]
pub(crate) enum CdnError {
    Http(String),
    Invalid(String),
    Unsupported(String),
    Lightwalletd(tonic::Status),
}

impl fmt::Display for CdnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Http(message) => write!(f, "HTTP error: {message}"),
            Self::Invalid(message) => write!(f, "invalid CDN data: {message}"),
            Self::Unsupported(message) => write!(f, "unsupported CDN data: {message}"),
            Self::Lightwalletd(status) => write!(f, "Lightwalletd error: {status}"),
        }
    }
}

#[derive(Clone, Copy)]
pub(crate) struct BlockDownloadOptions {
    pub(crate) idle_timeout: Duration,
    pub(crate) failover: bool,
}

impl Default for BlockDownloadOptions {
    fn default() -> Self {
        Self {
            idle_timeout: DEFAULT_BLOCK_STREAM_IDLE_TIMEOUT,
            failover: false,
        }
    }
}

#[derive(Clone)]
pub struct CdnFallbackBlockSource {
    network: &'static str,
    config: Option<CompactBlockCdnConfig>,
    manifest: Option<Arc<Manifest>>,
    indexes: BTreeMap<String, Arc<ChunkIndex>>,
    disabled: bool,
    failures: u8,
    lightwalletd: BlockDownloadOptions,
}

impl CdnFallbackBlockSource {
    pub fn new(network: Network, config: Option<CompactBlockCdnConfig>, lightwalletd: BlockDownloadOptions) -> Self {
        let network = match network {
            Network::MainNetwork => "main",
            Network::TestNetwork => "test",
        };
        Self {
            network,
            config,
            manifest: None,
            indexes: BTreeMap::new(),
            disabled: false,
            failures: 0,
            lightwalletd,
        }
    }

    pub(crate) async fn fetch_range<ChT>(
        &mut self,
        client: &mut CompactTxStreamerClient<ChT>,
        range: service::BlockRange,
        expected_prev_hash: impl Future<Output = Result<Option<BlockHash>, tonic::Status>> + Clone,
    ) -> Result<Vec<CompactBlock>, tonic::Status>
    where
        ChT: GrpcService<TonicBody> + Clone,
        ChT::Error: Into<StdError>,
        ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
        <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    {
        let (start, end_exclusive) = range_bounds(&range)?;
        if self.config.is_none() || self.disabled || !range.pool_types.is_empty() || start >= end_exclusive {
            return fetch_lightwalletd(client, range, expected_prev_hash, self.lightwalletd).await;
        }

        if self.manifest.is_none()
            && let Err(error) = self.load_manifest().await
        {
            tracing::warn!("Compact block CDN disabled for this sync: {error}");
            self.disabled = true;
            return fetch_lightwalletd(client, range, expected_prev_hash, self.lightwalletd).await;
        }

        let result = self.fetch_mixed(client, start, end_exclusive).await;
        let previous = expected_prev_hash.clone().await?;
        let result = result.and_then(|blocks| {
            validate_sequence(&blocks, start, end_exclusive, previous)?;
            Ok(blocks)
        });

        match result {
            Ok(blocks) => Ok(blocks),
            Err(CdnError::Lightwalletd(status)) if self.lightwalletd.failover => Err(status),
            Err(error) => {
                tracing::warn!("Compact block CDN batch rejected; retrying from lightwalletd: {error}");
                self.record_failure();
                fetch_lightwalletd(client, range, expected_prev_hash, self.lightwalletd).await
            }
        }
    }

    async fn fetch_mixed<ChT>(&mut self, client: &mut CompactTxStreamerClient<ChT>, start: u64, end_exclusive: u64) -> Result<Vec<CompactBlock>, CdnError>
    where
        ChT: GrpcService<TonicBody> + Clone,
        ChT::Error: Into<StdError>,
        ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
        <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
    {
        let manifest = self.manifest.as_ref().ok_or_else(|| CdnError::Invalid("manifest was not loaded".to_owned()))?;
        let segments = manifest.plan(start, end_exclusive)?;
        let capacity = usize::try_from(end_exclusive - start).map_err(|_| CdnError::Invalid("requested range is too large".to_owned()))?;
        let mut blocks = Vec::with_capacity(capacity);
        let mut segment_index = 0;
        while segment_index < segments.len() {
            match segments[segment_index] {
                SourceSegment::Lightwalletd { start, end_exclusive } => {
                    blocks.extend(
                        fetch_lightwalletd_bounds(client, start, end_exclusive, self.lightwalletd)
                            .await
                            .map_err(CdnError::Lightwalletd)?,
                    );
                    segment_index += 1;
                }
                SourceSegment::Cdn { .. } if self.disabled => {
                    let (start, end_exclusive, consumed) = contiguous_cdn_range(&segments[segment_index..]);
                    blocks.extend(
                        fetch_lightwalletd_bounds(client, start, end_exclusive, self.lightwalletd)
                            .await
                            .map_err(CdnError::Lightwalletd)?,
                    );
                    segment_index += consumed;
                }
                SourceSegment::Cdn { .. } => {
                    let concurrency = self.config.as_ref().expect("checked by caller").max_concurrent_chunk_requests;
                    let tentative_end = (segment_index + concurrency).min(segments.len());
                    let group_end = segments[segment_index..tentative_end]
                        .iter()
                        .position(|segment| matches!(segment, SourceSegment::Lightwalletd { .. }))
                        .map_or(tentative_end, |offset| segment_index + offset);

                    let mut prepared = Vec::with_capacity(group_end - segment_index);
                    for segment in &segments[segment_index..group_end] {
                        let SourceSegment::Cdn {
                            start,
                            end_exclusive,
                            chunk_start,
                            chunk_end_exclusive,
                        } = *segment
                        else {
                            unreachable!("CDN group contains a lightwalletd segment");
                        };
                        prepared.push((
                            start,
                            end_exclusive,
                            chunk_start,
                            chunk_end_exclusive,
                            self.prepare_chunk(chunk_start, chunk_end_exclusive).await,
                        ));
                    }

                    let config = self.config.as_ref().expect("checked by caller").clone();
                    let network = self.network;
                    let expected_genesis_hash = self.expected_genesis_hash()?;
                    let results = join_all(prepared.into_iter().map(|(start, end_exclusive, chunk_start, chunk_end_exclusive, prepared)| {
                        let config = &config;
                        let expected_genesis_hash = &expected_genesis_hash;
                        async move {
                            let result = match prepared {
                                Ok(chunk_ref) => fetch_prepared_chunk(config, network, expected_genesis_hash, &chunk_ref).await,
                                Err(error) => Err(error),
                            };
                            (start, end_exclusive, chunk_start, chunk_end_exclusive, result)
                        }
                    }))
                    .await;

                    for (start, end_exclusive, chunk_start, chunk_end_exclusive, result) in results {
                        match result {
                            Ok(chunk) => blocks.extend(chunk.blocks.into_iter().filter(|block| block.height >= start && block.height < end_exclusive)),
                            Err(error) => {
                                tracing::warn!(
                                    "Compact block CDN chunk [{chunk_start}, \
                                     {chunk_end_exclusive}) unavailable; using lightwalletd for \
                                     [{start}, {end_exclusive}): {error}"
                                );
                                self.record_failure();
                                blocks.extend(
                                    fetch_lightwalletd_bounds(client, start, end_exclusive, self.lightwalletd)
                                        .await
                                        .map_err(CdnError::Lightwalletd)?,
                                );
                            }
                        }
                    }
                    segment_index = group_end;
                }
            }
        }

        Ok(blocks)
    }

    async fn load_manifest(&mut self) -> Result<(), CdnError> {
        let config = self.config.as_ref().expect("checked by caller");
        let url = format!("{}/{}/{}/manifest.json", config.base_url, self.network, PROFILE);
        let bytes = fetch_bytes(&url, config.request_timeout, MAX_MANIFEST_BYTES).await?;
        let manifest: Manifest = serde_json::from_slice(&bytes).map_err(|error| CdnError::Invalid(format!("manifest JSON: {error}")))?;
        validate_manifest(&manifest, self.network)?;
        self.manifest = Some(Arc::new(manifest));
        Ok(())
    }

    fn expected_genesis_hash(&self) -> Result<Vec<u8>, CdnError> {
        let manifest = self.manifest.as_ref().ok_or_else(|| CdnError::Invalid("manifest was not loaded".to_owned()))?;
        hex::decode(&manifest.genesis_hash).map_err(|_| CdnError::Invalid("invalid manifest genesis hash".to_owned()))
    }

    async fn prepare_chunk(&mut self, chunk_start: u64, chunk_end: u64) -> Result<ChunkRef, CdnError> {
        let index_ref = self.manifest.as_ref()
            .ok_or_else(|| CdnError::Invalid("manifest was not loaded".to_owned()))?
            .index_for_chunk(chunk_start, chunk_end)
            .ok_or_else(|| CdnError::Invalid(format!("no index covers chunk [{chunk_start}, {chunk_end})")))?;
        let index_path = index_ref.path.clone();
        if !self.indexes.contains_key(&index_path) {
            let index = self.load_index(index_ref, chunk_end - chunk_start).await?;
            self.indexes.insert(index_path.clone(), Arc::new(index));
        }

        self.indexes
            .get(&index_path)
            .and_then(|index| {
                index
                    .chunks
                    .iter()
                    .find(|chunk| chunk.start_height == chunk_start && chunk.end_height_exclusive == chunk_end)
            })
            .cloned()
            .ok_or_else(|| CdnError::Invalid(format!("index has no chunk [{chunk_start}, {chunk_end})")))
    }

    async fn load_index(&self, index_ref: &IndexRef, chunk_size: u64) -> Result<ChunkIndex, CdnError> {
        let config = self.config.as_ref().expect("checked by caller");
        let manifest = self.manifest.as_ref().ok_or_else(|| CdnError::Invalid("manifest was not loaded".to_owned()))?;
        let url = join_object_url(&config.base_url, self.network, &index_ref.path)?;
        let bytes = fetch_bytes(&url, config.request_timeout, MAX_INDEX_BYTES).await?;
        verify_sha256(&bytes, &index_ref.sha256, "index")?;
        let index: ChunkIndex = serde_json::from_slice(&bytes).map_err(|error| CdnError::Invalid(format!("index JSON: {error}")))?;
        validate_index(&index, index_ref, manifest, chunk_size)?;
        Ok(index)
    }

    fn record_failure(&mut self) {
        self.failures = self.failures.saturating_add(1);
        if self.failures >= 2 {
            self.disabled = true;
            tracing::warn!("Compact block CDN circuit opened for this sync");
        }
    }
}

fn plan_source_segments(start: u64, end_exclusive: u64, first_height: u64, published_end: u64, chunk_size: u64) -> Result<Vec<SourceSegment>, CdnError> {
    if chunk_size == 0 {
        return Err(CdnError::Invalid("manifest chunk size is zero".to_owned()));
    }

    let mut segments = Vec::new();
    let mut cursor = start;
    while cursor < end_exclusive {
        if cursor < first_height {
            let segment_end = end_exclusive.min(first_height);
            segments.push(SourceSegment::Lightwalletd {
                start: cursor,
                end_exclusive: segment_end,
            });
            cursor = segment_end;
        } else if cursor >= published_end {
            segments.push(SourceSegment::Lightwalletd { start: cursor, end_exclusive });
            break;
        } else {
            let chunk_start = (cursor / chunk_size) * chunk_size;
            let chunk_end_exclusive = chunk_start
                .checked_add(chunk_size)
                .ok_or_else(|| CdnError::Invalid("chunk range overflows".to_owned()))?;
            let segment_end = end_exclusive.min(chunk_end_exclusive).min(published_end);
            segments.push(SourceSegment::Cdn {
                start: cursor,
                end_exclusive: segment_end,
                chunk_start,
                chunk_end_exclusive,
            });
            cursor = segment_end;
        }
    }
    Ok(segments)
}

fn contiguous_cdn_range(segments: &[SourceSegment]) -> (u64, u64, usize) {
    let SourceSegment::Cdn { start, mut end_exclusive, .. } = segments[0] else {
        unreachable!("range must start with a CDN segment");
    };
    let mut consumed = 1;
    for segment in &segments[1..] {
        let SourceSegment::Cdn {
            start: next_start,
            end_exclusive: next_end,
            ..
        } = *segment
        else {
            break;
        };
        if next_start != end_exclusive {
            break;
        }
        end_exclusive = next_end;
        consumed += 1;
    }
    (start, end_exclusive, consumed)
}

async fn fetch_prepared_chunk(
    config: &CompactBlockCdnConfig,
    network: &str,
    expected_genesis_hash: &[u8],
    chunk_ref: &ChunkRef,
) -> Result<CompactBlockChunk, CdnError> {
    if chunk_ref.uncompressed_size > config.max_chunk_bytes {
        return Err(CdnError::Invalid(format!(
            "chunk declares {} bytes, exceeding limit {}",
            chunk_ref.uncompressed_size, config.max_chunk_bytes
        )));
    }
    let url = join_object_url(&config.base_url, network, &chunk_ref.path)?;
    let bytes = fetch_bytes(&url, config.request_timeout, config.max_chunk_bytes).await?;
    if bytes.len() != chunk_ref.uncompressed_size {
        return Err(CdnError::Invalid(format!(
            "chunk size mismatch: expected {}, received {}",
            chunk_ref.uncompressed_size,
            bytes.len()
        )));
    }
    verify_sha256(&bytes, &chunk_ref.sha256, "chunk")?;
    let chunk = CompactBlockChunk::decode(bytes.as_slice()).map_err(|error| CdnError::Invalid(format!("chunk protobuf: {error}")))?;
    validate_chunk(&chunk, chunk_ref, network, expected_genesis_hash)?;
    Ok(chunk)
}

#[async_trait::async_trait(?Send)]
impl<ChT> CompactBlockSource<ChT> for CdnFallbackBlockSource
where
    ChT: GrpcService<TonicBody> + Clone,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    async fn get_block_range(
        &mut self,
        client: &mut CompactTxStreamerClient<ChT>,
        range: service::BlockRange,
        expected_prev_hash: Option<BlockHash>,
    ) -> Result<Vec<CompactBlock>, tonic::Status> {
        self.fetch_range(client, range, ready(Ok(expected_prev_hash))).await
    }
}

fn range_bounds(range: &service::BlockRange) -> Result<(u64, u64), tonic::Status> {
    let start = range
        .start
        .as_ref()
        .ok_or_else(|| tonic::Status::invalid_argument("block range start is missing"))?;
    let end = range
        .end
        .as_ref()
        .ok_or_else(|| tonic::Status::invalid_argument("block range end is missing"))?;
    if !start.hash.is_empty() || !end.hash.is_empty() {
        return Err(tonic::Status::invalid_argument("compact block source only supports height ranges"));
    }
    let end_exclusive = end
        .height
        .checked_add(1)
        .ok_or_else(|| tonic::Status::invalid_argument("block range end overflows"))?;
    Ok((start.height, end_exclusive))
}

/// The longest silence tolerated while a block range is streaming.
///
/// A range is bounded by the gap between messages rather than by its total duration: a slow link
/// that keeps delivering must be allowed to finish, since an abandoned range is downloaded again
/// by the next sync. A server that stops sending is a different matter, and is cut here.
pub(crate) const DEFAULT_BLOCK_STREAM_IDLE_TIMEOUT: Duration = Duration::from_secs(30);

/// The largest span asked for in a single block range call.
///
/// Every call also carries a total budget (the transport's own deadline), and the scanner may ask
/// for a batch far larger than a slow link can deliver within it. Splitting the download keeps
/// each call well inside that budget, so the time a batch takes is bounded by the link rather than
/// by the batch size, and a slow transfer makes progress instead of being restarted.
const MAX_BLOCKS_PER_BLOCK_RANGE_REQUEST: usize = 500;
const MAX_CONCURRENT_BLOCK_RANGE_REQUESTS: usize = 4;
const PREFERRED_STREAM_MIN_BLOCKS: u64 = 2_500;
const PREFERRED_STREAM_MAX_BLOCKS: u64 = 5_000;
const PREFERRED_STREAM_FIRST_BLOCK_BUDGET: Duration = Duration::from_secs(8);

/// Attempts per chunk before the whole download is given up.
///
/// A retry keeps the chunks that already arrived and asks only for the one that failed, so a
/// transient failure does not throw away the rest of the batch.
const BLOCK_RANGE_CHUNK_ATTEMPTS: usize = 2;

/// Builds the request for one chunk of `range`, preserving everything the caller asked for.
fn chunk_range(range: &service::BlockRange, start: u64, end_exclusive: u64) -> service::BlockRange {
    service::BlockRange {
        start: Some(service::BlockId {
            height: start,
            hash: range.start.as_ref().map(|id| id.hash.clone()).unwrap_or_default(),
        }),
        end: Some(service::BlockId {
            height: end_exclusive - 1,
            hash: range.end.as_ref().map(|id| id.hash.clone()).unwrap_or_default(),
        }),
        pool_types: range.pool_types.clone(),
    }
}

async fn fetch_lightwalletd<ChT>(
    client: &CompactTxStreamerClient<ChT>,
    range: service::BlockRange,
    expected_prev_hash: impl Future<Output = Result<Option<BlockHash>, tonic::Status>> + Clone,
    options: BlockDownloadOptions,
) -> Result<Vec<CompactBlock>, tonic::Status>
where
    ChT: GrpcService<TonicBody> + Clone,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    let (start, end_exclusive) = range_bounds(&range)?;
    let span = end_exclusive - start;
    let validate = |blocks: Vec<CompactBlock>, expected_prev_hash| {
        validate_sequence(&blocks, start, end_exclusive, expected_prev_hash)
            .map_err(|error| tonic::Status::unavailable(format!("Invalid Lightwalletd block range: {error}")))?;
        Ok(blocks)
    };
    if (PREFERRED_STREAM_MIN_BLOCKS..=PREFERRED_STREAM_MAX_BLOCKS).contains(&span) {
        let mut preferred_client = client.clone();
        let start_stream = async {
            let mut stream = preferred_client.get_block_range(range.clone()).await?.into_inner();
            let first = stream.message().await?;
            Ok::<_, tonic::Status>((stream, first))
        };
        let first_block = if options.failover {
            Some(start_stream.await)
        } else {
            tokio_with_wasm::alias::time::timeout(PREFERRED_STREAM_FIRST_BLOCK_BUDGET, start_stream)
                .await
                .ok()
        };
        let result = match first_block {
            Some(Ok((stream, Some(first)))) => collect_block_stream(stream, vec![first], options.idle_timeout).await,
            Some(Ok((_, None))) => Ok(Vec::new()),
            Some(Err(error)) => Err(error),
            None => Err(tonic::Status::deadline_exceeded("Lightwalletd block stream did not start")),
        };
        let previous = expected_prev_hash.clone().await?;
        match result.and_then(|blocks| validate(blocks, previous)) {
            Ok(blocks) => return Ok(blocks),
            Err(error) if options.failover || matches!(error.code(), tonic::Code::Unauthenticated | tonic::Code::PermissionDenied) => return Err(error),
            Err(_) => {}
        }
    }
    let chunks = stream::iter((start..end_exclusive).step_by(MAX_BLOCKS_PER_BLOCK_RANGE_REQUEST))
        .map(|chunk_start| {
            let chunk_end = chunk_start.saturating_add(MAX_BLOCKS_PER_BLOCK_RANGE_REQUEST as u64).min(end_exclusive);
            let chunk = chunk_range(&range, chunk_start, chunk_end);
            fetch_lightwalletd_chunk_with_retry(client.clone(), chunk, chunk_start, chunk_end, options)
        })
        .buffered(MAX_CONCURRENT_BLOCK_RANGE_REQUESTS);
    futures_util::pin_mut!(chunks);

    let mut collected = Vec::new();
    while let Some(chunk) = chunks.next().await {
        collected.extend(chunk?);
    }
    validate(collected, expected_prev_hash.await?)
}

async fn fetch_lightwalletd_chunk_with_retry<ChT>(
    mut client: CompactTxStreamerClient<ChT>,
    chunk: service::BlockRange,
    chunk_start: u64,
    chunk_end: u64,
    options: BlockDownloadOptions,
) -> Result<Vec<CompactBlock>, tonic::Status>
where
    ChT: GrpcService<TonicBody>,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    let mut remaining_attempts = BLOCK_RANGE_CHUNK_ATTEMPTS;
    loop {
        match fetch_lightwalletd_chunk(&mut client, chunk.clone(), options.idle_timeout).await {
            Ok(blocks) => return Ok(blocks),
            Err(error) => {
                remaining_attempts -= 1;
                if options.failover || remaining_attempts == 0 {
                    return Err(error);
                }
                tracing::warn!("Retrying block range {chunk_start}..{chunk_end} after: {error}");
            }
        }
    }
}

pub(crate) async fn fetch_lightwalletd_chunk<ChT>(
    client: &mut CompactTxStreamerClient<ChT>,
    range: service::BlockRange,
    idle_timeout: Duration,
) -> Result<Vec<CompactBlock>, tonic::Status>
where
    ChT: GrpcService<TonicBody>,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    let blocks = client.get_block_range(range).await?.into_inner();
    collect_block_stream(blocks, Vec::new(), idle_timeout).await
}

async fn collect_block_stream(
    mut blocks: tonic::Streaming<CompactBlock>,
    mut collected: Vec<CompactBlock>,
    idle_timeout: Duration,
) -> Result<Vec<CompactBlock>, tonic::Status> {
    loop {
        match tokio_with_wasm::alias::time::timeout(idle_timeout, blocks.message()).await {
            Ok(Ok(Some(block))) => collected.push(block),
            Ok(Ok(None)) => break,
            Ok(Err(error)) => return Err(error),
            Err(_) => {
                return Err(tonic::Status::deadline_exceeded("block range stream went silent"));
            }
        }
    }
    Ok(collected)
}

async fn fetch_lightwalletd_bounds<ChT>(
    client: &CompactTxStreamerClient<ChT>,
    start: u64,
    end_exclusive: u64,
    options: BlockDownloadOptions,
) -> Result<Vec<CompactBlock>, tonic::Status>
where
    ChT: GrpcService<TonicBody> + Clone,
    ChT::Error: Into<StdError>,
    ChT::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <ChT::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    fetch_lightwalletd(
        client,
        service::BlockRange {
            start: Some(service::BlockId { height: start, hash: vec![] }),
            end: Some(service::BlockId {
                height: end_exclusive - 1,
                hash: vec![],
            }),
            pool_types: vec![],
        },
        ready(Ok(None)),
        options,
    )
    .await
}

fn validate_manifest(manifest: &Manifest, network: &str) -> Result<(), CdnError> {
    if !matches!(manifest.format_version, FORMAT_VERSION | INDEX_FORMAT_VERSION | MULTI_SIZE_FORMAT_VERSION) {
        return Err(CdnError::Unsupported(format!("manifest format version {}", manifest.format_version)));
    }
    if manifest.network != network {
        return Err(CdnError::Invalid(format!("manifest network {} does not match {network}", manifest.network)));
    }
    if manifest.profile != PROFILE || !manifest.pool_types.is_empty() {
        return Err(CdnError::Unsupported("manifest does not provide the shielded-default profile".to_owned()));
    }
    validate_hash_text(&manifest.genesis_hash, "manifest genesis")?;
    if manifest.first_height > manifest.published_through {
        return Err(CdnError::Invalid("manifest published range is empty".to_owned()));
    }
    let published_end = manifest
        .published_through
        .checked_add(1)
        .ok_or_else(|| CdnError::Invalid("manifest published range overflows".to_owned()))?;
    if manifest.format_version < MULTI_SIZE_FORMAT_VERSION
        && (manifest.chunk_size == 0
            || !manifest.first_height.is_multiple_of(manifest.chunk_size)
            || !published_end.is_multiple_of(manifest.chunk_size))
    {
        return Err(CdnError::Invalid("manifest published range is not chunk-aligned".to_owned()));
    }
    if manifest.format_version >= INDEX_FORMAT_VERSION {
        let directories = manifest.subtree_roots.as_ref().ok_or_else(|| CdnError::Invalid("missing subtree root directories".to_owned()))?;
        for directory in directories.iter().flatten() {
            validate_object_path(&directory.path)?;
            validate_sha256_text(&directory.sha256, "subtree root directory")?;
        }
    }
    if manifest.format_version == MULTI_SIZE_FORMAT_VERSION {
        let mut sizes = std::collections::BTreeSet::new();
        let mut ranges = Vec::new();
        for set in &manifest.chunk_sets {
            if set.chunk_size == 0 || !sizes.insert(set.chunk_size) {
                return Err(CdnError::Invalid("invalid or duplicate chunk size".to_owned()));
            }
            let mut previous_end = manifest.first_height;
            for index in &set.indexes {
                validate_object_path(&index.path)?;
                validate_sha256_text(&index.sha256, "index")?;
                if index.start_height < previous_end
                    || index.start_height >= index.end_height_exclusive
                    || index.end_height_exclusive > published_end
                    || !(index.end_height_exclusive - index.start_height).is_multiple_of(set.chunk_size)
                    || !index.path.starts_with(&format!("indexes/{}/", set.chunk_size))
                {
                    return Err(CdnError::Invalid("invalid v3 index range or path".to_owned()));
                }
                previous_end = index.end_height_exclusive;
                ranges.push((index.start_height, index.end_height_exclusive));
            }
        }
        ranges.sort_unstable();
        let mut covered = manifest.first_height;
        for (start, end) in ranges {
            if start > covered {
                break;
            }
            covered = covered.max(end);
        }
        if covered != published_end {
            return Err(CdnError::Invalid("v3 indexes do not cover the published range".to_owned()));
        }
        return Ok(());
    }
    let mut next = manifest.first_height;
    for index in &manifest.indexes {
        validate_object_path(&index.path)?;
        validate_sha256_text(&index.sha256, "index")?;
        if index.start_height >= index.end_height_exclusive {
            return Err(CdnError::Invalid("manifest contains an empty index".to_owned()));
        }
        if index.start_height < manifest.first_height || index.end_height_exclusive > published_end {
            return Err(CdnError::Invalid("manifest index lies outside the published range".to_owned()));
        }
        if manifest.format_version == INDEX_FORMAT_VERSION && index.start_height != next {
            return Err(CdnError::Invalid("manifest index ranges are not contiguous".to_owned()));
        }
        next = index.end_height_exclusive;
    }
    if manifest.format_version == INDEX_FORMAT_VERSION && next != published_end {
        return Err(CdnError::Invalid("manifest indexes do not cover the published range".to_owned()));
    }
    Ok(())
}

fn validate_index(index: &ChunkIndex, index_ref: &IndexRef, manifest: &Manifest, chunk_size: u64) -> Result<(), CdnError> {
    if index.format_version != manifest.format_version || index.network != manifest.network || index.profile != PROFILE {
        return Err(CdnError::Invalid("index metadata mismatch".to_owned()));
    }
    if index.start_height != index_ref.start_height || index.end_height_exclusive != index_ref.end_height_exclusive {
        return Err(CdnError::Invalid("index range mismatch".to_owned()));
    }
    let mut next = index.start_height;
    for chunk in &index.chunks {
        validate_object_path(&chunk.path)?;
        validate_sha256_text(&chunk.sha256, "chunk")?;
        validate_hash_text(&chunk.first_block_hash, "first block")?;
        validate_hash_text(&chunk.last_block_hash, "last block")?;
        if chunk.start_height >= chunk.end_height_exclusive
            || chunk.start_height < index.start_height
            || chunk.end_height_exclusive > index.end_height_exclusive
        {
            return Err(CdnError::Invalid("index contains an invalid chunk range".to_owned()));
        }
        if index.format_version >= INDEX_FORMAT_VERSION {
            if chunk.start_height != next || chunk.end_height_exclusive - chunk.start_height != chunk_size {
                return Err(CdnError::Invalid("index chunk ranges do not match the manifest".to_owned()));
            }
            if index.format_version == MULTI_SIZE_FORMAT_VERSION
                && !chunk.path.starts_with(&format!("chunks/{chunk_size}/"))
            {
                return Err(CdnError::Invalid("v3 chunk path does not match its size".to_owned()));
            }
            let tree_state = chunk.tree_state.as_ref().ok_or_else(|| CdnError::Invalid("index chunk is missing its TreeState".to_owned()))?;
            validate_object_path(&tree_state.path)?;
            validate_sha256_text(&tree_state.sha256, "TreeState")?;
        }
        next = chunk.end_height_exclusive;
    }
    if index.format_version >= INDEX_FORMAT_VERSION && next != index.end_height_exclusive {
        return Err(CdnError::Invalid("chunks do not cover the index range".to_owned()));
    }
    Ok(())
}

fn validate_chunk(chunk: &CompactBlockChunk, chunk_ref: &ChunkRef, network: &str, expected_genesis_hash: &[u8]) -> Result<(), CdnError> {
    if chunk.format_version != FORMAT_VERSION || chunk.network != network || chunk.profile != PROFILE {
        return Err(CdnError::Invalid("chunk metadata mismatch".to_owned()));
    }
    if chunk.genesis_hash != expected_genesis_hash {
        return Err(CdnError::Invalid("chunk genesis hash does not match manifest".to_owned()));
    }
    if chunk.start_height != chunk_ref.start_height || chunk.end_height_exclusive != chunk_ref.end_height_exclusive {
        return Err(CdnError::Invalid("chunk range mismatch".to_owned()));
    }
    validate_sequence(&chunk.blocks, chunk.start_height, chunk.end_height_exclusive, None)?;
    let first = chunk.blocks.first().ok_or_else(|| CdnError::Invalid("chunk has no blocks".to_owned()))?;
    let last = chunk.blocks.last().ok_or_else(|| CdnError::Invalid("chunk has no blocks".to_owned()))?;
    if chunk.first_block_hash != first.hash
        || chunk.last_block_hash != last.hash
        || hex::encode(&chunk.first_block_hash) != chunk_ref.first_block_hash.to_lowercase()
        || hex::encode(&chunk.last_block_hash) != chunk_ref.last_block_hash.to_lowercase()
    {
        return Err(CdnError::Invalid("chunk boundary hash mismatch".to_owned()));
    }
    Ok(())
}

pub(crate) fn validate_sequence(blocks: &[CompactBlock], start: u64, end_exclusive: u64, expected_prev_hash: Option<BlockHash>) -> Result<(), CdnError> {
    let expected_len = end_exclusive
        .checked_sub(start)
        .ok_or_else(|| CdnError::Invalid("descending block range".to_owned()))?;
    if blocks.len() as u64 != expected_len {
        return Err(CdnError::Invalid(format!("expected {expected_len} blocks, received {}", blocks.len())));
    }

    for (offset, block) in blocks.iter().enumerate() {
        let expected_height = start + offset as u64;
        if block.height != expected_height {
            return Err(CdnError::Invalid(format!("expected height {expected_height}, received {}", block.height)));
        }
        if block.hash.len() != 32 || block.prev_hash.len() != 32 {
            return Err(CdnError::Invalid(format!("block {expected_height} has an invalid hash length")));
        }
        if offset == 0 {
            if let Some(expected) = expected_prev_hash
                && block.prev_hash.as_slice() != expected.0
            {
                return Err(CdnError::Invalid(format!(
                    "block {expected_height} does not connect to lightwalletd tree state"
                )));
            }
        } else if block.prev_hash != blocks[offset - 1].hash {
            return Err(CdnError::Invalid(format!("block {expected_height} has a discontinuous previous hash")));
        }
    }
    Ok(())
}

fn join_object_url(base_url: &str, network: &str, path: &str) -> Result<String, CdnError> {
    validate_object_path(path)?;
    Ok(format!("{base_url}/{network}/{PROFILE}/{path}"))
}

fn validate_object_path(path: &str) -> Result<(), CdnError> {
    if path.is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path.contains('?')
        || path.contains('#')
        || path.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(CdnError::Invalid(format!("unsafe object path {path:?}")));
    }
    Ok(())
}

fn verify_sha256(bytes: &[u8], expected: &str, kind: &str) -> Result<(), CdnError> {
    validate_sha256_text(expected, kind)?;
    let actual = hex::encode(Sha256::digest(bytes));
    if actual != expected.to_lowercase() {
        return Err(CdnError::Invalid(format!("{kind} SHA-256 mismatch")));
    }
    Ok(())
}

fn validate_sha256_text(value: &str, kind: &str) -> Result<(), CdnError> {
    if value.len() != 64 || hex::decode(value).is_err() {
        return Err(CdnError::Invalid(format!("invalid {kind} SHA-256")));
    }
    Ok(())
}

fn validate_hash_text(value: &str, kind: &str) -> Result<(), CdnError> {
    if value.len() != 64 || hex::decode(value).is_err() {
        return Err(CdnError::Invalid(format!("invalid {kind} hash")));
    }
    Ok(())
}

#[cfg(target_arch = "wasm32")]
async fn fetch_bytes(url: &str, timeout: Duration, max_bytes: usize) -> Result<Vec<u8>, CdnError> {
    use js_sys::{Function, Promise, Reflect, Uint8Array};
    use wasm_bindgen::{JsCast, JsValue};
    use wasm_bindgen_futures::JsFuture;

    struct FetchAbort(Option<web_sys::AbortController>);
    impl Drop for FetchAbort {
        fn drop(&mut self) {
            if let Some(controller) = &self.0 {
                controller.abort();
            }
        }
    }

    let global = js_sys::global();
    let fetch = Reflect::get(&global, &JsValue::from_str("fetch"))
        .map_err(|error| CdnError::Http(format!("fetch lookup failed: {error:?}")))?
        .dyn_into::<Function>()
        .map_err(|_| CdnError::Http("global fetch is unavailable".to_owned()))?;
    let controller = web_sys::AbortController::new().map_err(|error| CdnError::Http(format!("fetch controller failed: {error:?}")))?;
    let request = web_sys::RequestInit::new();
    request.set_signal(Some(&controller.signal()));
    let mut abort = FetchAbort(Some(controller));
    let promise = fetch
        .call2(&global, &JsValue::from_str(url), request.as_ref())
        .map_err(|error| CdnError::Http(format!("fetch call failed: {error:?}")))?
        .dyn_into::<Promise>()
        .map_err(|_| CdnError::Http("fetch did not return a Promise".to_owned()))?;
    let response = tokio_with_wasm::alias::time::timeout(timeout, JsFuture::from(promise))
        .await
        .map_err(|_| CdnError::Http("request timed out".to_owned()))?
        .map_err(|error| CdnError::Http(format!("request rejected: {error:?}")))?;
    let status = Reflect::get(&response, &JsValue::from_str("status"))
        .map_err(|error| CdnError::Http(format!("status lookup failed: {error:?}")))?
        .as_f64()
        .ok_or_else(|| CdnError::Http("response status is not numeric".to_owned()))? as u16;
    if status != 200 {
        return Err(CdnError::Http(format!("GET {url} returned {status}")));
    }

    let array_buffer = Reflect::get(&response, &JsValue::from_str("arrayBuffer"))
        .map_err(|error| CdnError::Http(format!("arrayBuffer lookup failed: {error:?}")))?
        .dyn_into::<Function>()
        .map_err(|_| CdnError::Http("response.arrayBuffer is unavailable".to_owned()))?;
    let promise = array_buffer
        .call0(&response)
        .map_err(|error| CdnError::Http(format!("arrayBuffer call failed: {error:?}")))?
        .dyn_into::<Promise>()
        .map_err(|_| CdnError::Http("arrayBuffer did not return a Promise".to_owned()))?;
    let buffer = tokio_with_wasm::alias::time::timeout(timeout, JsFuture::from(promise))
        .await
        .map_err(|_| CdnError::Http("response body timed out".to_owned()))?
        .map_err(|error| CdnError::Http(format!("response body failed: {error:?}")))?;
    abort.0 = None;
    let bytes = Uint8Array::new(&buffer);
    if bytes.length() as usize > max_bytes {
        return Err(CdnError::Invalid(format!(
            "response contains {} bytes, exceeding limit {max_bytes}",
            bytes.length()
        )));
    }
    Ok(bytes.to_vec())
}

#[cfg(all(test, not(target_arch = "wasm32")))]
pub(crate) static HISTORY_FIXTURE: std::sync::OnceLock<BTreeMap<String, Vec<u8>>> = std::sync::OnceLock::new();

#[cfg(not(target_arch = "wasm32"))]
async fn fetch_bytes(_url: &str, _timeout: Duration, _max_bytes: usize) -> Result<Vec<u8>, CdnError> {
    #[cfg(test)]
    if let Some(path) = _url.strip_prefix("https://history.fixture.invalid/compact-blocks/") {
        return HISTORY_FIXTURE
            .get()
            .and_then(|objects| objects.get(path))
            .filter(|body| body.len() <= _max_bytes)
            .cloned()
            .ok_or_else(|| CdnError::Http(format!("missing history fixture {path}")));
    }
    Err(CdnError::Unsupported("CDN HTTP fetch is only available in WASM builds".to_owned()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};
    use tokio::sync::Notify;
    use tonic::{
        Streaming,
        body::Body,
        codec::{DecodeBuf, Decoder, EncodeBody},
        codegen::BoxFuture,
    };

    fn block(height: u64, hash_byte: u8, prev_hash_byte: u8) -> CompactBlock {
        CompactBlock {
            height,
            hash: vec![hash_byte; 32],
            prev_hash: vec![prev_hash_byte; 32],
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn downloads_chunks_in_a_bounded_window_and_returns_them_in_height_order() {
        let release_first = Arc::new(Notify::new());
        let rpc = ChunkRpc {
            hold_first: Some(release_first.clone()),
            ..Default::default()
        };
        let client = CompactTxStreamerClient::new(rpc.clone());
        let download = fetch_lightwalletd(&client, range(1_000, 3_200), ready(Ok(None)), BlockDownloadOptions::default());
        futures_util::pin_mut!(download);

        assert!(futures_util::poll!(download.as_mut()).is_pending());
        {
            let state = rpc.state.lock().unwrap();
            assert_eq!(
                state.attempts,
                BTreeMap::from([((1_000, 1_500), 1), ((1_500, 2_000), 1), ((2_000, 2_500), 1), ((2_500, 3_000), 1)])
            );
            assert_eq!(state.responses, vec![1_500, 2_000, 2_500]);
        }

        release_first.notify_one();
        let blocks = download.await.unwrap();
        assert_eq!(rpc.state.lock().unwrap().attempts.get(&(3_000, 3_200)), Some(&1));
        validate_sequence(&blocks, 1_000, 3_200, Some(BlockHash([999u64 as u8; 32]))).unwrap();
    }

    #[tokio::test]
    async fn a_failed_chunk_is_retried_without_restarting_the_download() {
        let rpc = ChunkRpc {
            fail_first_range: Some((1_500, 2_000)),
            ..Default::default()
        };
        let client = CompactTxStreamerClient::new(rpc.clone());

        let blocks = fetch_lightwalletd(&client, range(1_000, 2_200), ready(Ok(None)), BlockDownloadOptions::default())
            .await
            .expect("a chunk that fails once must be retried");

        validate_sequence(&blocks, 1_000, 2_200, None).unwrap();
        assert_eq!(
            rpc.state.lock().unwrap().attempts,
            BTreeMap::from([((1_000, 1_500), 1), ((1_500, 2_000), 2), ((2_000, 2_200), 1)])
        );
    }

    #[tokio::test]
    async fn a_failed_chunk_is_returned_to_wallet_failover_after_one_attempt() {
        let rpc = ChunkRpc {
            fail_first_range: Some((1_000, 1_500)),
            ..Default::default()
        };
        let client = CompactTxStreamerClient::new(rpc.clone());
        let options = BlockDownloadOptions {
            failover: true,
            ..Default::default()
        };

        let error = fetch_lightwalletd(&client, range(1_000, 1_500), ready(Ok(None)), options).await.unwrap_err();

        assert_eq!(error.code(), tonic::Code::Unavailable);
        assert_eq!(rpc.state.lock().unwrap().attempts, BTreeMap::from([((1_000, 1_500), 1)]));
    }

    #[tokio::test]
    async fn a_short_rpc_range_is_returned_to_wallet_failover() {
        for end_exclusive in [1_500, 3_500] {
            let requested = (1_000, end_exclusive);
            let rpc = ChunkRpc {
                short_range: Some(requested),
                ..Default::default()
            };
            let mut client = CompactTxStreamerClient::new(rpc.clone());
            let mut source = CdnFallbackBlockSource::new(
                Network::MainNetwork,
                None,
                BlockDownloadOptions {
                    failover: true,
                    ..Default::default()
                },
            );

            let error = source.fetch_range(&mut client, range(1_000, end_exclusive), ready(Ok(None))).await.unwrap_err();

            assert_eq!(error.code(), tonic::Code::Unavailable);
            assert!(error.message().contains("received 1"));
            assert_eq!(rpc.state.lock().unwrap().attempts, BTreeMap::from([(requested, 1)]));
        }
    }

    #[tokio::test]
    async fn a_healthy_large_range_uses_a_single_stream() {
        let rpc = ChunkRpc::default();
        let client = CompactTxStreamerClient::new(rpc.clone());
        let blocks = fetch_lightwalletd(&client, range(1_000, 6_000), ready(Ok(None)), BlockDownloadOptions::default())
            .await
            .unwrap();
        validate_sequence(&blocks, 1_000, 6_000, None).unwrap();
        assert_eq!(rpc.state.lock().unwrap().attempts, BTreeMap::from([((1_000, 6_000), 1)]));
    }

    #[tokio::test]
    async fn a_failed_large_stream_falls_back_to_bounded_chunks() {
        let rpc = ChunkRpc {
            fail_first_range: Some((1_000, 3_500)),
            ..Default::default()
        };
        let client = CompactTxStreamerClient::new(rpc.clone());
        let blocks = fetch_lightwalletd(&client, range(1_000, 3_500), ready(Ok(None)), BlockDownloadOptions::default())
            .await
            .unwrap();
        validate_sequence(&blocks, 1_000, 3_500, None).unwrap();
        assert_eq!(
            rpc.state.lock().unwrap().attempts,
            BTreeMap::from([
                ((1_000, 3_500), 1),
                ((1_000, 1_500), 1),
                ((1_500, 2_000), 1),
                ((2_000, 2_500), 1),
                ((2_500, 3_000), 1),
                ((3_000, 3_500), 1)
            ])
        );
    }

    /// Splitting a download must keep every field of the request the caller made.
    #[test]
    fn a_chunk_preserves_the_callers_request() {
        let mut original = range(1_000, 5_000);
        original.pool_types = vec![service::PoolType::Sapling as i32];

        let chunk = chunk_range(&original, 1_500, 2_000);

        assert_eq!(chunk.start.as_ref().map(|id| id.height), Some(1_500));
        assert_eq!(chunk.end.as_ref().map(|id| id.height), Some(1_999));
        assert_eq!(chunk.pool_types, original.pool_types);
    }

    fn range(start: u64, end_exclusive: u64) -> service::BlockRange {
        service::BlockRange {
            start: Some(service::BlockId { height: start, hash: vec![] }),
            end: Some(service::BlockId {
                height: end_exclusive - 1,
                hash: vec![],
            }),
            pool_types: vec![],
        }
    }

    #[derive(Clone, Default)]
    struct ChunkRpc {
        state: Arc<Mutex<ChunkRpcState>>,
        hold_first: Option<Arc<Notify>>,
        fail_first_range: Option<(u64, u64)>,
        short_range: Option<(u64, u64)>,
    }

    #[derive(Default)]
    struct ChunkRpcState {
        attempts: BTreeMap<(u64, u64), usize>,
        responses: Vec<u64>,
    }

    struct RangeDecoder;

    impl Decoder for RangeDecoder {
        type Item = service::BlockRange;
        type Error = tonic::Status;

        fn decode(&mut self, src: &mut DecodeBuf<'_>) -> Result<Option<Self::Item>, Self::Error> {
            service::BlockRange::decode(src)
                .map(Some)
                .map_err(|error| tonic::Status::internal(error.to_string()))
        }
    }

    struct BlockEncoder;

    impl tonic::codec::Encoder for BlockEncoder {
        type Item = CompactBlock;
        type Error = tonic::Status;

        fn encode(&mut self, item: Self::Item, dst: &mut tonic::codec::EncodeBuf<'_>) -> Result<(), Self::Error> {
            prost::Message::encode(&item, dst).map_err(|error| tonic::Status::internal(error.to_string()))
        }
    }

    impl tonic::client::GrpcService<Body> for ChunkRpc {
        type ResponseBody = Body;
        type Error = std::io::Error;
        type Future = BoxFuture<tonic::codegen::http::Response<Body>, Self::Error>;

        fn poll_ready(&mut self, _: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), Self::Error>> {
            std::task::Poll::Ready(Ok(()))
        }

        fn call(&mut self, request: tonic::codegen::http::Request<Body>) -> Self::Future {
            let rpc = self.clone();
            Box::pin(async move {
                let mut request = Streaming::new_request(RangeDecoder, request.into_body(), None, None);
                let (start, end_exclusive) = range_bounds(&request.message().await.unwrap().unwrap()).unwrap();
                let attempt = {
                    let mut state = rpc.state.lock().unwrap();
                    let attempts = state.attempts.entry((start, end_exclusive)).or_default();
                    *attempts += 1;
                    *attempts
                };
                if start == 1_000
                    && let Some(release_first) = rpc.hold_first
                {
                    release_first.notified().await;
                }
                rpc.state.lock().unwrap().responses.push(start);
                let make_block = |height: u64| block(height, height as u8, (height - 1) as u8);
                let blocks = if rpc.fail_first_range == Some((start, end_exclusive)) && attempt == 1 {
                    stream::iter([Ok(make_block(start)), Err(tonic::Status::unavailable("synthetic chunk failure"))]).boxed()
                } else if rpc.short_range == Some((start, end_exclusive)) {
                    stream::iter([Ok(make_block(start))]).boxed()
                } else {
                    stream::iter((start..end_exclusive).map(move |height| Ok(make_block(height)))).boxed()
                };
                let body = Body::new(EncodeBody::new_server(BlockEncoder, blocks, None, Default::default(), None));
                Ok(tonic::codegen::http::Response::builder()
                    .header("content-type", "application/grpc")
                    .body(body)
                    .unwrap())
            })
        }
    }

    #[test]
    fn validates_a_contiguous_range_anchored_to_tree_state() {
        let blocks = vec![block(10, 2, 1), block(11, 3, 2)];
        assert!(validate_sequence(&blocks, 10, 12, Some(BlockHash([1; 32]))).is_ok());
    }

    #[test]
    fn plans_lightwalletd_and_cdn_segments_across_coverage_boundaries() {
        let segments = plan_source_segments(2_750, 4_250, 3_000, 4_000, 500).unwrap();
        assert_eq!(
            segments,
            vec![
                SourceSegment::Lightwalletd {
                    start: 2_750,
                    end_exclusive: 3_000,
                },
                SourceSegment::Cdn {
                    start: 3_000,
                    end_exclusive: 3_500,
                    chunk_start: 3_000,
                    chunk_end_exclusive: 3_500,
                },
                SourceSegment::Cdn {
                    start: 3_500,
                    end_exclusive: 4_000,
                    chunk_start: 3_500,
                    chunk_end_exclusive: 4_000,
                },
                SourceSegment::Lightwalletd {
                    start: 4_000,
                    end_exclusive: 4_250,
                },
            ]
        );
    }

    #[test]
    fn plans_partial_first_and_last_cdn_chunks() {
        let segments = plan_source_segments(3_250, 3_750, 3_000, 4_000, 500).unwrap();
        assert_eq!(
            segments,
            vec![
                SourceSegment::Cdn {
                    start: 3_250,
                    end_exclusive: 3_500,
                    chunk_start: 3_000,
                    chunk_end_exclusive: 3_500,
                },
                SourceSegment::Cdn {
                    start: 3_500,
                    end_exclusive: 3_750,
                    chunk_start: 3_500,
                    chunk_end_exclusive: 4_000,
                },
            ]
        );
    }

    #[test]
    fn validates_chunk_request_concurrency() {
        let config = CompactBlockCdnConfig::new("https://cdn.example/compact-blocks/v1".to_owned(), None, None, None).unwrap();
        assert_eq!(config.max_concurrent_chunk_requests, 25);

        for valid in [1, 16, 25] {
            let config = CompactBlockCdnConfig::new("https://cdn.example/compact-blocks/v1".to_owned(), None, None, Some(valid)).unwrap();
            assert_eq!(config.max_concurrent_chunk_requests, valid);
        }

        for invalid in [0, 26] {
            let error = CompactBlockCdnConfig::new("https://cdn.example/compact-blocks/v1".to_owned(), None, None, Some(invalid))
                .expect_err("out-of-range concurrency must fail");
            assert!(error.contains("between 1 and 25"));
        }
    }

    #[test]
    fn rejects_wrong_tree_state_boundary() {
        let blocks = vec![block(10, 2, 1), block(11, 3, 2)];
        let error = validate_sequence(&blocks, 10, 12, Some(BlockHash([9; 32]))).expect_err("boundary mismatch must fail");
        assert!(error.to_string().contains("tree state"));
    }

    #[test]
    fn rejects_internal_hash_discontinuity() {
        let blocks = vec![block(10, 2, 1), block(11, 3, 7)];
        let error = validate_sequence(&blocks, 10, 12, None).expect_err("hash discontinuity must fail");
        assert!(error.to_string().contains("discontinuous"));
    }

    #[test]
    fn rejects_unsafe_object_paths() {
        for path in ["/chunk.pb", "../chunk.pb", "chunks/../chunk.pb", "chunk.pb?x=1"] {
            assert!(validate_object_path(path).is_err(), "accepted {path}");
        }
        assert!(validate_object_path("chunks/1000-2000-deadbeef.pb").is_ok());
    }

    #[test]
    fn plans_v3_from_actual_page_boundaries() {
        let first = 99_700;
        let boundary = 100_300;
        let cutoff = 100_800;
        let page = |size, start, end| IndexRef {
            start_height: start,
            end_height_exclusive: end,
            path: format!("indexes/{size}/{start}-{end}.json"),
            sha256: "00".repeat(32),
        };
        let manifest = Manifest {
            format_version: MULTI_SIZE_FORMAT_VERSION,
            network: "main".into(),
            genesis_hash: "00".repeat(32),
            profile: PROFILE.into(),
            pool_types: vec![],
            chunk_size: 0,
            chunk_sets: vec![
                ChunkSet { chunk_size: 100, indexes: vec![page(100, cutoff - 200, cutoff)] },
                ChunkSet { chunk_size: 300, indexes: vec![page(300, first, boundary), page(300, boundary, cutoff - 200)] },
            ],
            first_height: first,
            published_through: cutoff - 1,
            indexes: vec![],
            subtree_roots: Some([None, None, None]),
        };
        validate_manifest(&manifest, "main").unwrap();
        assert_eq!(
            manifest.plan(100_250, 100_850).unwrap(),
            [
                SourceSegment::Cdn { start: 100_250, end_exclusive: 100_300, chunk_start: 100_000, chunk_end_exclusive: 100_300 },
                SourceSegment::Cdn { start: 100_300, end_exclusive: 100_600, chunk_start: 100_300, chunk_end_exclusive: 100_600 },
                SourceSegment::Cdn { start: 100_600, end_exclusive: 100_700, chunk_start: 100_600, chunk_end_exclusive: 100_700 },
                SourceSegment::Cdn { start: 100_700, end_exclusive: 100_800, chunk_start: 100_700, chunk_end_exclusive: 100_800 },
                SourceSegment::Lightwalletd { start: 100_800, end_exclusive: 100_850 },
            ],
        );

        let mut missing_page = manifest;
        missing_page.chunk_sets[1].indexes.remove(1);
        assert!(validate_manifest(&missing_page, "main").is_err());
    }

    #[test]
    fn rejects_manifest_height_overflow() {
        let manifest = Manifest {
            format_version: FORMAT_VERSION,
            network: "test".to_owned(),
            genesis_hash: hex::encode([9; 32]),
            profile: PROFILE.to_owned(),
            pool_types: vec![],
            chunk_size: 1,
            chunk_sets: vec![],
            first_height: 0,
            published_through: u64::MAX,
            indexes: vec![],
            subtree_roots: None,
        };
        assert!(validate_manifest(&manifest, "test").is_err());
    }

    #[test]
    fn parses_the_flat_manifest_shape() {
        let flat = serde_json::json!({
            "format_version": FORMAT_VERSION,
            "network": "test",
            "genesis_hash": hex::encode([9; 32]),
            "profile": PROFILE,
            "pool_types": [],
            "chunk_size": 500,
            "index_span": 100000,
            "first_height": 1000,
            "published_through": 1499,
            "publication_lag": 100,
            "generated_at_unix_seconds": 0,
            "indexes": []
        });
        let manifest = serde_json::from_value::<Manifest>(flat).unwrap();
        assert_eq!(manifest.first_height, 1000);
        assert_eq!(manifest.published_through, 1499);
    }

    #[test]
    fn rejects_chunk_from_another_genesis() {
        let chunk = CompactBlockChunk {
            format_version: FORMAT_VERSION,
            network: "test".to_owned(),
            genesis_hash: vec![8; 32],
            profile: PROFILE.to_owned(),
            start_height: 10,
            end_height_exclusive: 12,
            first_block_hash: vec![2; 32],
            last_block_hash: vec![3; 32],
            blocks: vec![block(10, 2, 1), block(11, 3, 2)],
        };
        let chunk_ref = ChunkRef {
            start_height: 10,
            end_height_exclusive: 12,
            path: "chunks/10-12-hash.pb".to_owned(),
            sha256: hex::encode([0; 32]),
            uncompressed_size: chunk.encoded_len(),
            first_block_hash: hex::encode([2; 32]),
            last_block_hash: hex::encode([3; 32]),
            tree_state: None,
        };

        let error = validate_chunk(&chunk, &chunk_ref, "test", &[9; 32]).expect_err("genesis mismatch must fail");
        assert!(error.to_string().contains("genesis"));
    }

    #[test]
    fn chunk_wire_format_round_trips() {
        let chunk = CompactBlockChunk {
            format_version: FORMAT_VERSION,
            network: "test".to_owned(),
            genesis_hash: vec![9; 32],
            profile: PROFILE.to_owned(),
            start_height: 10,
            end_height_exclusive: 12,
            first_block_hash: vec![2; 32],
            last_block_hash: vec![3; 32],
            blocks: vec![block(10, 2, 1), block(11, 3, 2)],
        };
        let decoded = CompactBlockChunk::decode(chunk.encode_to_vec().as_slice()).unwrap();
        assert_eq!(decoded, chunk);
    }
}
