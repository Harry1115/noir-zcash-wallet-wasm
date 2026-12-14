use super::*;

use zcash_client_backend::{
    data_api::chain::{ChainState, ScanInputs, ScannedBatch, scan_blocks_from_inputs},
    proto::compact_formats::CompactBlock,
};

mod transparent;

pub(crate) use self::transparent::MAX_EVIDENCE_BYTES;
use self::transparent::prefix_is_transparent_free;

const MAX_HISTORY_RECEIVERS: usize = 256;
const TRANSPARENT_EVIDENCE_TIMEOUT: Duration = Duration::from_secs(60);

type AccountId = <MemoryWalletDb<Network> as WalletRead>::AccountId;

#[derive(Debug, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "camelCase", rename_all_fields = "camelCase")]
pub enum AccountHistoryEvidenceRequest {
    Block { height: u32 },
    Transaction { tx_id: String },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum AccountHistoryCompatibility {
    Compatible,
    NeedsSync,
    UnverifiedSpendIndex,
    UnverifiedTransparentHistory,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountHistoryRange {
    pub start_height: u32,
    pub end_height_exclusive: u32,
}

impl From<Range<BlockHeight>> for AccountHistoryRange {
    fn from(range: Range<BlockHeight>) -> Self {
        Self { start_height: range.start.into(), end_height_exclusive: range.end.into() }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct AccountHistoryCoverage {
    pub birthday_height: u32,
    pub start_height: Option<u32>,
    pub end_height_exclusive: Option<u32>,
    pub compatibility: AccountHistoryCompatibility,
    pub ranges: Vec<AccountHistoryRange>,
}

impl AccountHistoryCoverage {
    fn read(db: &MemoryWalletDb<Network>, account_id: AccountId) -> Result<Self, Error> {
        let birthday = db.get_account_birthday(account_id)?;
        let ranges = db.account_history_coverage(account_id)?;
        let contiguous = ranges.first().filter(|range| range.start == birthday);
        let account = db.get_account(account_id)?.ok_or(zcash_client_memory::Error::AccountUnknown(account_id))?;
        let compatibility = if account.uivk().has_transparent() && account.ufvk().and_then(UnifiedFullViewingKey::p2pkh).is_none() {
            AccountHistoryCompatibility::UnverifiedTransparentHistory
        } else {
            match db.chain_height()?.map(|tip| tip + 1) {
                Some(end) if birthday < end && db.has_contiguous_scanned_range(birthday..end) => {
                    if contiguous.is_some_and(|range| range.end == end) && db.account_history_checkpoint_matches(account_id)? {
                        AccountHistoryCompatibility::Compatible
                    } else {
                        AccountHistoryCompatibility::UnverifiedSpendIndex
                    }
                }
                _ => AccountHistoryCompatibility::NeedsSync,
            }
        };
        Ok(Self {
            birthday_height: birthday.into(),
            start_height: contiguous.map(|range| range.start.into()),
            end_height_exclusive: contiguous.map(|range| range.end.into()),
            compatibility,
            ranges: ranges.into_iter().map(Into::into).collect(),
        })
    }

    fn transparent_refusal(mut self) -> Self {
        self.compatibility = AccountHistoryCompatibility::UnverifiedTransparentHistory;
        self
    }
}

impl<T> Wallet<MemoryWalletDb<Network>, T>
where
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    pub async fn get_account_history_coverage(&self, account_id: AccountId) -> Result<AccountHistoryCoverage, Error> {
        let db = self.db.read().await;
        AccountHistoryCoverage::read(&db, account_id)
    }

    /// Prepends exactly `start..end` to one account's shielded history. The retained suffix is
    /// indexed already. Scan results and the new birthday are committed together, or the previous
    /// database is kept. Exact committed retries return current coverage without a download.
    pub async fn extend_account_history_batch(&self, account_id: AccountId, start: BlockHeight, end: BlockHeight) -> Result<AccountHistoryCoverage, Error> {
        self.extend_account_history_batch_with_evidence(account_id, start, end, None::<fn(AccountHistoryEvidenceRequest) -> std::future::Ready<Result<Option<Vec<u8>>, Error>>>).await
    }

    pub async fn extend_account_history_batch_with_evidence(
        &self,
        account_id: AccountId,
        start: BlockHeight,
        end: BlockHeight,
        load_evidence: Option<impl AsyncFn(AccountHistoryEvidenceRequest) -> Result<Option<Vec<u8>>, Error>>,
    ) -> Result<AccountHistoryCoverage, Error> {
        let activation = self.network.activation_height(NetworkUpgrade::Sapling).ok_or(Error::Birthday)?;
        if start < activation || start == BlockHeight::from_u32(0) || start >= end || end - start > RESCAN_CHUNK_BLOCKS {
            return Err(Error::Generic(format!("History batch must contain 1–{RESCAN_CHUNK_BLOCKS} blocks at or after Sapling activation")));
        }

        let (coverage, tip, revision, checkpoint, inputs, transparent_targets) = {
            let db = self.sync_db_read("plan_account_history_batch").await;
            let coverage = AccountHistoryCoverage::read(&db, account_id)?;
            match coverage.compatibility {
                AccountHistoryCompatibility::Compatible => (),
                AccountHistoryCompatibility::NeedsSync => return Err(Error::Generic("Finish wallet synchronization before extending account history".into())),
                AccountHistoryCompatibility::UnverifiedSpendIndex => return Err(Error::Generic("Account history requires a verified spend index for the retained range".into())),
                AccountHistoryCompatibility::UnverifiedTransparentHistory => return Ok(coverage),
            }
            if db.recorded_history_batch(account_id, &(start..end))? {
                return Ok(coverage);
            }
            if u32::from(end) != coverage.birthday_height {
                return Err(Error::Generic("History batch must end at the current account birthday".into()));
            }
            Self::check_history_overlap(&db, start, end)?;
            let checkpoint = db.account_history_checkpoint(account_id)?.clone();
            Self::check_history_anchor(&db, &checkpoint)?;
            let account = db.get_account(account_id)?.ok_or(zcash_client_memory::Error::AccountUnknown(account_id))?;
            let ufvk = account.ufvk().ok_or_else(|| Error::Generic("Account needs a full viewing key".into()))?;
            let targets = if ufvk.p2pkh().is_some() {
                match db.transparent_history_targets(account_id, MAX_HISTORY_RECEIVERS) {
                    Some(targets) if load_evidence.is_some() => Some(targets),
                    _ => return Ok(coverage.transparent_refusal()),
                }
            } else {
                None
            };
            (coverage, db.chain_height()?.ok_or(Error::Birthday)?, db.chain_state_revision(), checkpoint, ScanInputs::read_for_account(&*db, start, account_id)?, targets)
        };

        let cdn = match self.download_historical_rescan(start, end, tip, false).await? {
            Some((state, blocks, roots)) => match self.scan_history_prefix(start..end, &inputs, &state, &blocks, &checkpoint).await {
                Ok(scanned) => Some((state, blocks, Some(roots), scanned)),
                Err(error) => {
                    tracing::warn!("Historical CDN account prefix rejected; retrying from lightwalletd: {error}");
                    None
                }
            },
            None => None,
        };
        let (state, blocks, roots, scanned) = if let Some(batch) = cdn {
            batch
        } else {
            let download = self.with_lightwalletd(async |client, _, _| {
                let source = CdnFallbackBlockSource::new(self.network, None, self.block_download_options());
                download_sync_batch(client, source, self.network, start..end, self.chain_data_timeout()).await
            }).await?;
            let scanned = self.scan_history_prefix(start..end, &inputs, &download.chain_state, &download.blocks, &checkpoint).await?;
            (download.chain_state, download.blocks, None, scanned)
        };

        let transparent_verified = if let (Some(load), Some((receivers, outpoints))) = (load_evidence, &transparent_targets) {
            tokio_with_wasm::alias::time::timeout(
                TRANSPARENT_EVIDENCE_TIMEOUT,
                prefix_is_transparent_free(self.network, &blocks, state.block_hash(), receivers, outpoints, &load),
            ).await.map_err(|_| chain_data_call_timed_out("transparent history evidence"))??
        } else {
            true
        };

        let mut db = self.checked_history_write(&revision, "commit_account_history_batch").await?;
        if AccountHistoryCoverage::read(&db, account_id)? != coverage
            || db.account_history_checkpoint(account_id)? != &checkpoint
            || !inputs.is_current(&*db, &self.network)?
            || transparent_targets.as_ref().is_some_and(|targets| db.transparent_history_targets(account_id, MAX_HISTORY_RECEIVERS).as_ref() != Some(targets))
        {
            return Err(Error::HistoryQueryStale);
        }
        if !transparent_verified {
            return Ok(coverage.transparent_refusal());
        }
        Self::check_history_overlap(&db, start, end)?;
        Self::check_history_anchor(&db, &state)?;
        Self::check_history_blocks(&db, &blocks)?;

        let mut staged = db.clone();
        if let Some(roots) = roots {
            roots.apply(&mut staged).map_err(historical_data_error)?;
        }
        scanned.apply(&mut staged, &state).map_err(map_put_blocks_error)?;
        staged.record_account_history_extension(account_id, state, end)?;
        let coverage = AccountHistoryCoverage::read(&staged, account_id)?;
        if coverage.compatibility != AccountHistoryCompatibility::Compatible || coverage.start_height != Some(start.into()) {
            return Err(Error::Generic("Account history scan did not establish contiguous indexed coverage".into()));
        }
        *db = staged;
        Ok(coverage)
    }

    async fn scan_history_prefix(
        &self,
        range: Range<BlockHeight>,
        inputs: &ScanInputs<AccountId>,
        state: &ChainState,
        blocks: &[CompactBlock],
        checkpoint: &ChainState,
    ) -> Result<ScannedBatch<AccountId>, Error> {
        let anchor = range.start - 1;
        if state.block_height() != anchor {
            return Err(Error::Generic(format!("History tree state does not match requested height {anchor}")));
        }
        validate_sequence(blocks, range.start.into(), range.end.into(), Some(state.block_hash()))
            .map_err(|error| Error::Generic(format!("Invalid account history range: {error}")))?;
        if blocks.last().is_none_or(|block| block.hash() != checkpoint.block_hash()) {
            return Err(Error::Generic("History batch does not reach the stored account checkpoint".into()));
        }
        let cache = MemBlockCache::new();
        cache.insert(blocks.to_vec()).await.unwrap();
        let scanned = scan_blocks_from_inputs::<_, _, _, Error>(&self.network, &cache, inputs, state, blocks.len())
            .map_err(|error| Error::Generic(format!("Account history scan failed: {error}")))?;
        if scanned.scanned_range() != range {
            return Err(Error::Generic("Account history scan returned an incomplete range".into()));
        }
        scanned.verify_history_checkpoint(state, checkpoint)
            .map_err(|error| Error::Generic(format!("Account history scan failed: {error}")))?;
        Ok(scanned)
    }

    fn check_history_overlap(db: &MemoryWalletDb<Network>, start: BlockHeight, end: BlockHeight) -> Result<(), Error> {
        let existing_start = db.get_wallet_birthday()?.ok_or(Error::Birthday)?.max(start);
        if existing_start < end && !db.has_contiguous_scanned_range(existing_start..end) {
            return Err(Error::Generic("History batch overlaps pending wallet scans".into()));
        }
        Ok(())
    }

    fn check_history_anchor(db: &MemoryWalletDb<Network>, state: &ChainState) -> Result<(), Error> {
        if let Some(stored) = db.block_metadata(state.block_height())? {
            let mismatched_size = |size: Option<u32>, actual| size.is_some_and(|expected| u64::from(expected) != actual);
            if stored.block_hash() != state.block_hash()
                || mismatched_size(stored.sapling_tree_size(), state.final_sapling_tree().tree_size())
                || mismatched_size(stored.orchard_tree_size(), state.final_orchard_tree().tree_size())
                || mismatched_size(stored.ironwood_tree_size(), state.final_ironwood_tree().tree_size())
            {
                return Err(Error::Generic(format!("History tree state does not match the stored block at {}", state.block_height())));
            }
        }
        Ok(())
    }

    fn check_history_blocks(db: &MemoryWalletDb<Network>, blocks: &[CompactBlock]) -> Result<(), Error> {
        for block in blocks {
            if let Some(stored) = db.block_metadata(block.height())? {
                let metadata = block.chain_metadata.as_ref();
                let mismatched_size = |size: Option<u32>, received| size.is_some_and(|expected| Some(expected) != received);
                if stored.block_hash() != block.hash()
                    || mismatched_size(stored.sapling_tree_size(), metadata.map(|metadata| metadata.sapling_commitment_tree_size))
                    || mismatched_size(stored.orchard_tree_size(), metadata.map(|metadata| metadata.orchard_commitment_tree_size))
                    || mismatched_size(stored.ironwood_tree_size(), metadata.map(|metadata| metadata.ironwood_commitment_tree_size))
                {
                    return Err(Error::Generic(format!("History range does not match the stored block at {}", block.height())));
                }
            }
        }
        Ok(())
    }
}
