// Portions derived from ChainSafe WebZjs.
// Copyright 2024 ChainSafe Systems
// Modified by NoirWallet; see THIRD_PARTY_NOTICES.md for licensing.

use crate::compact_block_source::{
    BlockDownloadOptions, CdnFallbackBlockSource, CompactBlockCdnConfig, DEFAULT_BLOCK_STREAM_IDLE_TIMEOUT, FrontierUpdate, HistoricalRoots, HistoricalSource,
    fetch_lightwalletd_chunk, validate_sequence,
};
use crate::*;

use bip0039::{English, Mnemonic};
use futures_util::{StreamExt, TryStreamExt};
use nonempty::NonEmpty;
use pczt::Pczt;
use pczt::roles::prover::Prover;
use pczt::roles::updater::Updater;
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use sapling::ProofGenerationKey;
use secrecy::{ExposeSecret, SecretVec, Zeroize};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Debug;
use std::future::Future;
use std::hash::Hash;
use std::num::NonZeroUsize;
use std::ops::Range;
use std::str::FromStr;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;
use subtle::ConditionallySelectable;
use tokio::sync::RwLock;
use tonic::{
    client::GrpcService,
    codegen::{Body, Bytes, StdError},
};
use tonic_web_wasm_client::LightwalletdRpc;
use transparent::address::TransparentAddress;
use web_time::{Instant, SystemTime, UNIX_EPOCH};
use zcash_address::ZcashAddress;
use zcash_client_backend::data_api::error::Error as WalletError;
use zcash_client_backend::data_api::scanning::{ScanPriority, ScanRange};
use zcash_client_backend::data_api::wallet::decrypt_and_store_transaction;
use zcash_client_backend::data_api::wallet::input_selection::{GreedyInputSelector, SpendPolicy, TransparentSpendPolicy};
use zcash_client_backend::data_api::wallet::{
    ConfirmationsPolicy, SpendingKeys, TargetHeight, create_pczt_from_proposal, create_proposed_transactions, extract_and_store_transaction_from_pczt,
    ordinary, propose_send_max_transfer, propose_send_max_transparent_transfer, propose_shielding, propose_transfer,
};
use zcash_client_backend::data_api::{
    Account, AccountBirthday, AccountPurpose, CoinbaseFilter, MaxSpendMode, TransactionDataRequest, TransactionStatus, WalletSummary, Zip32Derivation,
};
use zcash_client_backend::fees::standard::MultiOutputChangeStrategy;
use zcash_client_backend::fees::{DustOutputPolicy, SplitPolicy, StandardFeeRule, TransparentChangePolicy};
use zcash_client_backend::sync::CompactBlockSource;
use zcash_client_backend::util::Clock;
use zcash_client_backend::wallet::OvkPolicy;
use zcash_client_backend::zip321::{Payment, TransactionRequest};
use zcash_client_backend::{
    data_api::{InputSource, WalletCommitmentTrees, WalletRead, WalletWrite},
    proto::service::{self, compact_tx_streamer_client::CompactTxStreamerClient},
};
use zcash_primitives::block::BlockHash;
use zcash_primitives::transaction::fees::{FeeRule, zip317 as prim_zip317};
use zcash_primitives::transaction::{Transaction, TxId, TxVersion};
use zcash_proofs::prover::LocalTxProver;

use zcash_keys::{
    encoding::AddressCodec,
    keys::{UnifiedFullViewingKey, UnifiedSpendingKey},
};
use zcash_protocol::ShieldedPool;
use zcash_protocol::consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters};
use zcash_protocol::memo::MemoBytes;
use zcash_protocol::value::Zatoshis;
use zip32::fingerprint::SeedFingerprint;

use zcash_client_backend::data_api::chain::{
    BlockCache, ChainState, ScanInputs, ScannedBatch, error::Error as ChainError, scan_blocks_from_inputs, scan_downloaded_blocks,
};
use zcash_client_memory::{MemBlockCache, MemoryWalletDb, TransparentHistoryRequestKind};

// Measure in the caller so instrumentation does not wrap the sync futures in another future.
macro_rules! time_sync_stage {
    ($scope:literal, $stage:literal, $work:expr) => {{
        let started = Instant::now();
        let result = $work;
        log_sync_stage(
            $scope,
            $stage,
            started,
            result.as_ref().err().map_or("success", |_| "error"),
            result.as_ref().err(),
        );
        result
    }};
    (interruptible $scope:literal, $stage:literal, $work:expr) => {{
        let started = Instant::now();
        let result = $work;
        let outcome = match &result {
            Ok(Some(_)) => "success",
            Ok(None) => "interrupted",
            Err(_) => "error",
        };
        log_sync_stage($scope, $stage, started, outcome, result.as_ref().err());
        result
    }};
}

#[cfg(all(target_arch = "wasm32", debug_assertions))]
mod browser_fixture;
pub(crate) mod lock_timing;
use lock_timing::{SyncLockGuard, SyncLockWait};

#[cfg(test)]
mod confirmations_tests;
#[cfg(test)]
mod fee_tests;
const BATCH_SIZE: u32 = 10000;
const MAX_HISTORY_BATCH_SIZE: u32 = 40_000;
const HISTORY_BYTES_PER_WORKER: usize = 3 * 1024 * 1024;

/// How many blocks a re-scan of a caller-chosen range reads in one pass.
const RESCAN_CHUNK_BLOCKS: u32 = 500;
pub(crate) const DEFAULT_ZERO_INDEXER_SEND_TIMEOUT: Duration = Duration::from_secs(30);
const STANDARD_FEE_QUERY_TIMEOUT: Duration = Duration::from_secs(5);

struct WalletClock;

fn map_put_blocks_error<E: Into<Error> + std::fmt::Display>(error: zcash_client_backend::data_api::PutBlocksError<E>) -> Error {
    use zcash_client_backend::data_api::PutBlocksError;
    match error {
        PutBlocksError::Continuity(error) => Error::Scan(error),
        PutBlocksError::Wallet(error) => error.into(),
        error => Error::Generic(error.to_string()),
    }
}

mod fund_core;
mod nu8;
#[cfg(feature = "bonsai")]
pub(crate) use nu8::BonsaiStatus;
use nu8::{Nu8Consensus, Nu8Report};
pub(crate) use nu8::{group_lightwalletd_endpoints, nu8_activation_height};

#[cfg(feature = "bonsai")]
pub(crate) use fund_core::validate_expiry_delta_blocks;
use fund_core::*;

impl Clock for WalletClock {
    fn now(&self) -> std::time::SystemTime {
        // The time crate uses the JavaScript clock on browser WASM.
        time::OffsetDateTime::now_utc().into()
    }
}

fn consume_transparent_history_budget(remaining: &mut usize) -> Result<(), Error> {
    *remaining = remaining
        .checked_sub(1)
        .ok_or_else(|| Error::Generic("Transparent history query budget exhausted; retry synchronization to continue from recorded progress".to_owned()))?;
    Ok(())
}

/// constant that signals what's the minimum transparent balance for proposing a
/// shielding transaction
const SHIELDING_THRESHOLD: Zatoshis = Zatoshis::const_from_u64(100000);

fn transaction_request_is_due(request_at: Option<std::time::SystemTime>) -> bool {
    request_at.is_none_or(|request_at| time::OffsetDateTime::from(request_at) <= time::OffsetDateTime::now_utc())
}

fn transaction_status_from_raw_height(txid: TxId, raw_height: u64) -> Result<TransactionStatus, Error> {
    match raw_height {
        0 | u64::MAX => Ok(TransactionStatus::NotInMainChain),
        height => {
            Ok(TransactionStatus::Mined(BlockHeight::from_u32(u32::try_from(height).map_err(|_| {
                Error::Generic(format!("Invalid mined height {height} for transaction {txid}"))
            })?)))
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum TransferFundingSource {
    Shielded,
    Transparent,
}

impl FromStr for TransferFundingSource {
    type Err = Error;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        match value {
            "shielded" => Ok(Self::Shielded),
            "transparent" => Ok(Self::Transparent),
            other => Err(Error::InvalidTransferFundingSource(other.to_owned())),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferOverallStatus {
    Success,
    Partial,
    Unknown,
    Failed,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TransferSubmissionStatus {
    Submitted,
    Rejected,
    Unknown,
    NotAttempted,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferTransactionResult {
    pub tx_id: String,
    pub status: TransferSubmissionStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_code: Option<i32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TransferResult {
    pub status: TransferOverallStatus,
    pub tx_ids: Vec<String>,
    pub final_tx_id: String,
    pub transactions: Vec<TransferTransactionResult>,
}

impl TransferResult {
    fn from_transactions(transactions: Vec<TransferTransactionResult>) -> Self {
        let final_tx_id = transactions.last().expect("transfer transactions must be non-empty").tx_id.clone();
        let tx_ids = transactions.iter().map(|tx| tx.tx_id.clone()).collect();
        let submitted = transactions.iter().filter(|tx| tx.status == TransferSubmissionStatus::Submitted).count();
        let has_unknown = transactions.iter().any(|tx| tx.status == TransferSubmissionStatus::Unknown);
        let status = if submitted == transactions.len() {
            TransferOverallStatus::Success
        } else if has_unknown {
            TransferOverallStatus::Unknown
        } else if submitted > 0 {
            TransferOverallStatus::Partial
        } else {
            TransferOverallStatus::Failed
        };

        Self {
            status,
            tx_ids,
            final_tx_id,
            transactions,
        }
    }
}

struct TransactionToSubmit {
    txid: TxId,
    raw: service::RawTransaction,
    requires_zero_indexer: bool,
    has_pq_inputs: bool,
}

fn requires_zero_indexer(transaction: &Transaction) -> bool {
    transaction.orchard_bundle().is_some()
}

fn chain_data_call_timed_out(what: &str) -> Error {
    tonic::Status::deadline_exceeded(format!("Timed out waiting for {what}")).into()
}

fn is_retryable_transport_error(status: &tonic::Status) -> bool {
    // Same-endpoint enhancement retries only cover quick transport failures. A timeout can
    // trigger a retry against a different Lightwalletd endpoint.
    matches!(status.code(), tonic::Code::Unavailable | tonic::Code::Unknown | tonic::Code::ResourceExhausted)
}

fn lightwalletd_can_retry(status: &tonic::Status) -> bool {
    is_retryable_transport_error(status) || status.code() == tonic::Code::DeadlineExceeded
}

#[cfg(feature = "bonsai")]
fn bonsai_read_can_retry(status: &tonic::Status) -> bool {
    lightwalletd_can_retry(status) || (status.code() == tonic::Code::Internal && status.message() == "Missing response message.")
}

async fn log_lightwalletd_failure<R>(attempt: impl Future<Output = Result<R, Error>>) -> Result<R, Error> {
    let (result, rpc) = LightwalletdRpc::track(attempt).await;
    if let (Err(Error::Grpc(status)), Some(rpc)) = (&result, rpc) {
        rpc.log_failure(status);
    }
    result
}

fn lightwalletd_status(error: Error) -> tonic::Status {
    match error {
        Error::Grpc(status) => status,
        other => tonic::Status::unknown(other.to_string()),
    }
}

fn classify_send_response(response: service::SendResponse, has_pq_inputs: bool) -> Result<service::SendResponse, tonic::Status> {
    if has_pq_inputs && response.error_code != 0 {
        let message = response.error_message.to_ascii_lowercase();
        let ambiguous = [
            "already", "duplicate", "known transaction", "queued", "pending", "timeout", "timed out", "unavailable", "unknown",
            "mempool conflict", "mempool-conflict", "missing inputs", "inputs-missingorspent",
        ]
        .iter()
        .any(|marker| message.contains(marker));
        if ambiguous || !matches!(response.error_code, 1 | -22 | -25 | -26) {
            return Err(tonic::Status::unknown(format!(
                "Transaction submission is uncertain (code {}): {}",
                response.error_code, response.error_message
            )));
        }
    }
    Ok(response)
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct BroadcastPolicy {
    max_endpoints: NonZeroUsize,
}

type SendResult = Result<service::SendResponse, tonic::Status>;

async fn timed_submission(request_timeout: Duration, request: impl Future<Output = SendResult>) -> SendResult {
    tokio_with_wasm::alias::time::timeout(request_timeout, request)
        .await
        .unwrap_or_else(|_| Err(tonic::Status::deadline_exceeded(format!("timed out after {} ms", request_timeout.as_millis()))))
}

async fn submit_to_first_accepting_endpoint(
    pool: &str,
    policy: Option<BroadcastPolicy>,
    attempts: impl Iterator<Item = impl Future<Output = Option<SendResult>>>,
) -> SendResult {
    let limit = policy.map_or(usize::MAX, |policy| policy.max_endpoints.get());
    let active = futures_util::stream::iter(attempts.take(limit).enumerate())
        .map(|(index, attempt)| async move { (index + 1, attempt.await) })
        .buffer_unordered(if policy.is_some() { limit } else { 1 });
    futures_util::pin_mut!(active);
    let mut failures = Vec::new();
    let mut last_rejection = None;
    let mut ambiguous = false;
    while let Some((number, outcome)) = active.next().await {
        match outcome {
            Some(Ok(response)) if response.error_code == 0 => return Ok(response),
            Some(Ok(response)) => {
                failures.push(format!(
                    "endpoint {number} rejected with code {}: {}",
                    response.error_code, response.error_message
                ));
                last_rejection = Some(response);
            }
            Some(Err(status)) => {
                ambiguous = true;
                failures.push(format!("endpoint {number}: {status}"));
            }
            None => continue,
        }
    }
    let details = failures.join("; ");
    if ambiguous {
        Err(tonic::Status::unavailable(format!("All {pool} endpoints failed: {details}")))
    } else if let Some(response) = last_rejection {
        Ok(service::SendResponse {
            error_code: response.error_code,
            error_message: format!("All {pool} endpoints rejected the transaction: {details}"),
        })
    } else {
        Err(tonic::Status::failed_precondition(format!("No usable {pool} endpoints")))
    }
}

async fn submit_to_zero_indexers_with_fallback<ZF, ZFut, LF, LFut>(
    endpoint_count: usize,
    raw: service::RawTransaction,
    request_timeout: Duration,
    policy: Option<BroadcastPolicy>,
    mut submit_to_zero_indexer: ZF,
    submit_to_lightwalletd: LF,
) -> Result<service::SendResponse, tonic::Status>
where
    ZF: FnMut(usize, service::RawTransaction) -> ZFut,
    ZFut: Future<Output = Result<service::SendResponse, tonic::Status>>,
    LF: FnOnce(service::RawTransaction) -> LFut,
    LFut: Future<Output = Result<service::SendResponse, tonic::Status>>,
{
    let attempts = (0..endpoint_count).map(|index| {
        let request = submit_to_zero_indexer(index, raw.clone());
        async move { Some(timed_submission(request_timeout, request).await) }
    });
    let zero_result = submit_to_first_accepting_endpoint("zero-indexer", policy, attempts).await;
    if matches!(&zero_result, Ok(response) if response.error_code == 0) {
        return zero_result;
    }
    let lightwalletd_result = submit_to_lightwalletd(raw).await;
    match (zero_result, lightwalletd_result) {
        (_, Ok(response)) if response.error_code == 0 => Ok(response),
        (Ok(_), Ok(response)) => Ok(response),
        (Err(zero_status), Ok(response)) => Err(tonic::Status::unavailable(format!(
            "Transaction submission is uncertain: zero-indexer failed ambiguously ({zero_status}); lightwalletd rejected with code {}: {}",
            response.error_code, response.error_message
        ))),
        (Ok(zero_response), Err(lightwalletd_status)) => Err(tonic::Status::unavailable(format!(
            "Transaction submission is uncertain: zero-indexer rejected with code {}; lightwalletd failed: {lightwalletd_status}",
            zero_response.error_code
        ))),
        (Err(zero_status), Err(lightwalletd_status)) => Err(tonic::Status::unavailable(format!(
            "Transaction submission is uncertain: zero-indexer failed ambiguously ({zero_status}); lightwalletd failed: {lightwalletd_status}"
        ))),
    }
}

async fn get_from_zero_indexers_with_fallback<ZF, ZFut, LF, LFut>(
    endpoint_count: usize,
    filter: service::TxFilter,
    request_timeout: Duration,
    mut get_from_zero_indexer: ZF,
    get_from_lightwalletd: LF,
) -> Result<service::RawTransaction, tonic::Status>
where
    ZF: FnMut(usize, service::TxFilter) -> ZFut,
    ZFut: Future<Output = Result<service::RawTransaction, tonic::Status>>,
    LF: FnOnce(service::TxFilter) -> LFut,
    LFut: Future<Output = Result<service::RawTransaction, tonic::Status>>,
{
    for index in 0..endpoint_count {
        match tokio_with_wasm::alias::time::timeout(request_timeout, get_from_zero_indexer(index, filter.clone())).await {
            Ok(Ok(transaction)) => return Ok(transaction),
            Ok(Err(status)) if status.code() == tonic::Code::NotFound => {
                tracing::debug!("zero-indexer endpoint {} has not indexed transaction", index + 1);
            }
            Ok(Err(status)) => {
                tracing::warn!("zero-indexer endpoint {} GetTransaction failed: {status}", index + 1);
            }
            Err(_) => {
                tracing::warn!("zero-indexer endpoint {} GetTransaction timed out", index + 1);
            }
        }
    }
    get_from_lightwalletd(filter).await
}

/// The answer a lookup gives when the chain data source never answered in time.
///
/// It is reported like any other transport failure, so the request is deferred and backed off
/// instead of holding the queue: a server that keeps a request open must not stall a sync.
fn transaction_lookup_timed_out() -> tonic::Status {
    tonic::Status::deadline_exceeded("timed out waiting for transaction data")
}

async fn submit_transfer_transactions_with<F, Fut>(transactions: NonEmpty<TransactionToSubmit>, mut submit: F) -> TransferResult
where
    F: FnMut(TransactionToSubmit) -> Fut,
    Fut: Future<Output = Result<service::SendResponse, tonic::Status>>,
{
    let mut stopped = false;
    let mut results = Vec::with_capacity(transactions.len());

    for transaction in transactions {
        let tx_id = transaction.txid.to_string();
        let result = if stopped {
            TransferTransactionResult {
                tx_id,
                status: TransferSubmissionStatus::NotAttempted,
                error_code: None,
                error_message: None,
            }
        } else {
            match submit(transaction).await {
                Ok(response) if response.error_code == 0 => TransferTransactionResult {
                    tx_id,
                    status: TransferSubmissionStatus::Submitted,
                    error_code: None,
                    error_message: None,
                },
                Ok(response) => {
                    stopped = true;
                    TransferTransactionResult {
                        tx_id,
                        status: TransferSubmissionStatus::Rejected,
                        error_code: Some(response.error_code),
                        error_message: Some(response.error_message),
                    }
                }
                Err(status) => {
                    stopped = true;
                    TransferTransactionResult {
                        tx_id,
                        status: TransferSubmissionStatus::Unknown,
                        error_code: None,
                        error_message: Some(status.to_string()),
                    }
                }
            }
        };
        results.push(result);
    }

    TransferResult::from_transactions(results)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TransferEstimate {
    amount_zats: String,
    fee_zats: String,
    marginal_fee_zats: String,
    transaction_count: usize,
    step_fees_zats: Vec<String>,
    quote_id: String,
}

/// Global prover instance, initialized once on first use
/// This avoids repeatedly loading the expensive Sapling parameters
static PROVER: OnceLock<LocalTxProver> = OnceLock::new();

/// Get or initialize the global prover instance
fn get_prover() -> &'static LocalTxProver {
    PROVER.get_or_init(|| {
        tracing::info!("🔧 Initializing LocalTxProver (loading Sapling parameters)...");
        LocalTxProver::bundled()
    })
}

/// Global Orchard proving key instances, initialized once on first use.
/// This avoids repeatedly building the expensive Orchard proving keys.
static ORCHARD_PROVING_KEY_INSECURE_PRE_NU6_2: OnceLock<orchard::circuit::ProvingKey> = OnceLock::new();
static ORCHARD_PROVING_KEY_FIXED_POST_NU6_2: OnceLock<orchard::circuit::ProvingKey> = OnceLock::new();
static ORCHARD_PROVING_KEY_POST_NU6_3: OnceLock<orchard::circuit::ProvingKey> = OnceLock::new();

/// Global Orchard verifying key instances, initialized once on first use.
/// This avoids repeatedly building the expensive Orchard verifying keys.
static ORCHARD_VERIFYING_KEY_INSECURE_PRE_NU6_2: OnceLock<orchard::circuit::VerifyingKey> = OnceLock::new();
static ORCHARD_VERIFYING_KEY_FIXED_POST_NU6_2: OnceLock<orchard::circuit::VerifyingKey> = OnceLock::new();
static ORCHARD_VERIFYING_KEY_POST_NU6_3: OnceLock<orchard::circuit::VerifyingKey> = OnceLock::new();

fn orchard_circuit_version_for_branch(branch_id: BranchId) -> orchard::circuit::OrchardCircuitVersion {
    match branch_id {
        BranchId::Nu6_3 | BranchId::Nu7 | BranchId::Nu8 => orchard::circuit::OrchardCircuitVersion::PostNu6_3,
        BranchId::Nu6_2 => orchard::circuit::OrchardCircuitVersion::FixedPostNu6_2,
        _ => orchard::circuit::OrchardCircuitVersion::InsecurePreNu6_2,
    }
}

fn orchard_circuit_version_for_pczt(pczt: &Pczt) -> Result<orchard::circuit::OrchardCircuitVersion, Error> {
    let consensus_branch_id = *pczt.global().consensus_branch_id();
    BranchId::try_from(consensus_branch_id)
        .map(orchard_circuit_version_for_branch)
        .map_err(|_| Error::Generic(format!("Unsupported consensus branch ID in PCZT: 0x{consensus_branch_id:08x}")))
}

fn orchard_proving_key_lock(circuit_version: orchard::circuit::OrchardCircuitVersion) -> &'static OnceLock<orchard::circuit::ProvingKey> {
    match circuit_version {
        orchard::circuit::OrchardCircuitVersion::InsecurePreNu6_2 => &ORCHARD_PROVING_KEY_INSECURE_PRE_NU6_2,
        orchard::circuit::OrchardCircuitVersion::FixedPostNu6_2 => &ORCHARD_PROVING_KEY_FIXED_POST_NU6_2,
        orchard::circuit::OrchardCircuitVersion::PostNu6_3 => &ORCHARD_PROVING_KEY_POST_NU6_3,
    }
}

fn orchard_verifying_key_lock(circuit_version: orchard::circuit::OrchardCircuitVersion) -> &'static OnceLock<orchard::circuit::VerifyingKey> {
    match circuit_version {
        orchard::circuit::OrchardCircuitVersion::InsecurePreNu6_2 => &ORCHARD_VERIFYING_KEY_INSECURE_PRE_NU6_2,
        orchard::circuit::OrchardCircuitVersion::FixedPostNu6_2 => &ORCHARD_VERIFYING_KEY_FIXED_POST_NU6_2,
        orchard::circuit::OrchardCircuitVersion::PostNu6_3 => &ORCHARD_VERIFYING_KEY_POST_NU6_3,
    }
}

/// Get or initialize the global Orchard proving key for the given circuit version.
fn get_orchard_proving_key(circuit_version: orchard::circuit::OrchardCircuitVersion) -> &'static orchard::circuit::ProvingKey {
    orchard_proving_key_lock(circuit_version).get_or_init(|| {
        tracing::info!("🔧 Initializing Orchard ProvingKey for {:?}...", circuit_version);
        orchard::circuit::ProvingKey::build(circuit_version)
    })
}

/// Get or initialize the global Orchard verifying key for the given circuit version.
fn get_orchard_verifying_key(circuit_version: orchard::circuit::OrchardCircuitVersion) -> &'static orchard::circuit::VerifyingKey {
    orchard_verifying_key_lock(circuit_version).get_or_init(|| {
        tracing::info!("🔧 Initializing Orchard VerifyingKey for {:?}...", circuit_version);
        orchard::circuit::VerifyingKey::build(circuit_version)
    })
}

/// Database capability required by synchronization that releases locks during RPCs.
///
/// Revisions must change before any rewind mutation, including partial rewinds,
/// and must not be reused while an earlier revision can still be held by a query.
/// Replacing a database must also invalidate outstanding revisions. Ordinary
/// forward synchronization and local transaction writes need not invalidate them.
pub trait WalletChainRevision {
    /// An owned revision that can be compared after a network await.
    type Revision: Clone + Eq;

    /// Captures the current revision while the caller holds the database lock.
    fn chain_state_revision(&self) -> Self::Revision;

    /// Returns pending transaction requests and any address history priorities the backend knows.
    fn transaction_data_requests_with_history_kinds(
        &self,
    ) -> Result<(Vec<TransactionDataRequest>, BTreeMap<TransparentAddress, TransparentHistoryRequestKind>), <Self as WalletRead>::Error>
    where
        Self: WalletRead,
    {
        Ok((self.transaction_data_requests()?, BTreeMap::new()))
    }

    /// Creates a staged database for applying a verified historical batch atomically.
    fn stage_historical_batch(&self) -> Option<Self>
    where
        Self: Sized,
    {
        None
    }
}

#[derive(Clone)]
struct SyncBatchDownload {
    tree_state: zcash_client_backend::proto::service::TreeState,
    chain_state: zcash_client_backend::data_api::chain::ChainState,
    blocks: Vec<zcash_client_backend::proto::compact_formats::CompactBlock>,
}

const HISTORICAL_JOURNAL_FLAG: u32 = 1 << 31;

fn encode_sync_journal(
    range: &std::ops::Range<BlockHeight>,
    tree: &service::TreeState,
    blocks: &[zcash_client_backend::proto::compact_formats::CompactBlock],
    roots: Option<&HistoricalRoots>,
) -> Result<Vec<u8>, Error> {
    use prost::Message;

    let tree = tree.encode_to_vec();
    let mut length = u32::try_from(tree.len()).map_err(|_| Error::Generic("Journal tree state exceeds the length limit".into()))?;
    if length & HISTORICAL_JOURNAL_FLAG != 0 {
        return Err(Error::Generic("Journal tree state exceeds the length limit".into()));
    }
    if roots.is_some() {
        length |= HISTORICAL_JOURNAL_FLAG;
    }
    let mut data = Vec::new();
    data.extend_from_slice(&u32::from(range.start).to_le_bytes());
    data.extend_from_slice(&u32::from(range.end).to_le_bytes());
    data.extend_from_slice(&length.to_le_bytes());
    data.extend_from_slice(&tree);
    if let Some(roots) = roots {
        let length = u32::try_from(roots.encoded_len()).map_err(|_| Error::Generic("Journal subtree roots exceed the length limit".into()))?;
        data.extend_from_slice(&length.to_le_bytes());
        roots
            .encode(&mut data)
            .map_err(|e| Error::Generic(format!("Failed to encode journal roots: {e}")))?;
    }
    for block in blocks {
        let length = u32::try_from(block.encoded_len()).map_err(|_| Error::Generic("Journal compact block exceeds the length limit".into()))?;
        data.extend_from_slice(&length.to_le_bytes());
        block
            .encode(&mut data)
            .map_err(|e| Error::Generic(format!("Failed to encode compact block: {e}")))?;
    }
    Ok(data)
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum SyncMode {
    Full,
    Batch,
    Journal,
}

pub(crate) enum PreparedSyncBatch {
    Complete,
    Scanned {
        rewound: bool,
    },
    #[cfg(target_arch = "wasm32")]
    Interrupted,
    #[cfg(target_arch = "wasm32")]
    RefreshInterrupted,
    #[cfg(target_arch = "wasm32")]
    CheckpointRequired,
    #[cfg(target_arch = "wasm32")]
    Rewound,
    Journal(Vec<u8>),
}

impl PreparedSyncBatch {
    fn into_journal(self) -> Option<Vec<u8>> {
        match self {
            Self::Journal(entry) => Some(entry),
            _ => None,
        }
    }
}

#[cfg(target_arch = "wasm32")]
fn interrupted_batch(has_unjournaled_changes: bool) -> PreparedSyncBatch {
    if has_unjournaled_changes {
        PreparedSyncBatch::CheckpointRequired
    } else {
        PreparedSyncBatch::Interrupted
    }
}

#[derive(Default)]
struct SyncBatchTiming {
    setup: Duration,
    subtree_roots: Duration,
    fetch: Duration,
    frontier: Duration,
    verify: Duration,
    commit_lock: Duration,
    commit_verify: Duration,
    wallet_clone: Duration,
    root_plan: Duration,
    apply_roots: Duration,
    journal: Duration,
    scan: Duration,
    enhance: Duration,
}

impl SyncBatchTiming {
    fn benchmark_stages(&self) -> [f64; 4] {
        [
            self.subtree_roots.as_secs_f64() * 1_000.0,
            self.setup.as_secs_f64() * 1_000.0,
            (self.fetch
                + self.frontier
                + self.verify
                + self.commit_lock
                + self.commit_verify
                + self.wallet_clone
                + self.root_plan
                + self.apply_roots
                + self.journal)
                .as_secs_f64()
                * 1_000.0,
            self.scan.as_secs_f64() * 1_000.0,
        ]
    }

    fn log(&self, path: &str, range: &Range<BlockHeight>, started: Instant) {
        tracing::info!(
            target: "zcash_sync_timing",
            path,
            from_height = u32::from(range.start),
            end_height_exclusive = u32::from(range.end),
            blocks = range.end - range.start,
            setup_ms = self.setup.as_millis() as u64,
            subtree_roots_ms = self.subtree_roots.as_millis() as u64,
            // Fetch includes decoding and validation performed by the block source.
            fetch_ms = self.fetch.as_millis() as u64,
            frontier_ms = self.frontier.as_millis() as u64,
            verify_ms = self.verify.as_millis() as u64,
            commit_lock_ms = self.commit_lock.as_millis() as u64,
            commit_verify_ms = self.commit_verify.as_millis() as u64,
            wallet_clone_ms = self.wallet_clone.as_millis() as u64,
            root_plan_ms = self.root_plan.as_millis() as u64,
            apply_roots_ms = self.apply_roots.as_millis() as u64,
            journal_ms = self.journal.as_millis() as u64,
            scan_ms = self.scan.as_millis() as u64,
            enhance_ms = self.enhance.as_millis() as u64,
            total_ms = started.elapsed().as_millis() as u64,
            end_unix_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
            "[SYNC TIMING]"
        );
    }
}

fn log_sync_stage(scope: &str, stage: &str, started: Instant, outcome: &str, error: Option<&Error>) {
    let rpc_code = match error {
        Some(Error::Grpc(status)) => Some(status.code()),
        _ => None,
    };
    tracing::info!(
        target: "zcash_sync_timing",
        scope,
        stage,
        success = outcome == "success",
        outcome,
        rpc_code = ?rpc_code,
        elapsed_ms = started.elapsed().as_millis() as u64,
        end_unix_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
        "[SYNC STAGE TIMING]"
    );
}

struct TransparentHistoryTiming {
    range: Range<BlockHeight>,
    endpoint_index: usize,
    started: Instant,
    open: Duration,
    read: Duration,
    decode: Duration,
    lock_wait: Duration,
    apply: Duration,
    transactions: usize,
    outcome: &'static str,
    rpc_code: Option<tonic::Code>,
}

impl TransparentHistoryTiming {
    fn new(range: Range<BlockHeight>, endpoint_index: usize) -> Self {
        Self {
            range,
            endpoint_index,
            started: Instant::now(),
            open: Duration::ZERO,
            read: Duration::ZERO,
            decode: Duration::ZERO,
            lock_wait: Duration::ZERO,
            apply: Duration::ZERO,
            transactions: 0,
            outcome: "cancelled",
            rpc_code: None,
        }
    }

    fn finish(&mut self, result: &Result<(), Error>) {
        if let Err(Error::Grpc(status)) = result {
            self.rpc_code = Some(status.code());
        }
        self.outcome = match result {
            Ok(()) => "success",
            Err(Error::HistoryQueryStale) => "stale",
            Err(_) if self.rpc_code == Some(tonic::Code::DeadlineExceeded) => "timeout",
            Err(_) if self.rpc_code == Some(tonic::Code::Cancelled) => "cancelled",
            Err(_) => "error",
        };
    }
}

impl Drop for TransparentHistoryTiming {
    fn drop(&mut self) {
        tracing::info!(
            target: "zcash_sync_timing",
            from_height = u32::from(self.range.start),
            end_height_exclusive = u32::from(self.range.end),
            endpoint_index = self.endpoint_index,
            transactions = self.transactions,
            outcome = self.outcome,
            rpc_code = ?self.rpc_code,
            rpc_open_ms = self.open.as_millis() as u64,
            stream_read_ms = self.read.as_millis() as u64,
            decode_us = self.decode.as_micros() as u64,
            db_wait_us = self.lock_wait.as_micros() as u64,
            db_apply_us = self.apply.as_micros() as u64,
            elapsed_ms = self.started.elapsed().as_millis() as u64,
            end_unix_ms = SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_millis() as u64,
            "[SYNC TRANSPARENT HISTORY TIMING]"
        );
    }
}

async fn fetch_tree_state<T>(
    client: &mut CompactTxStreamerClient<T>,
    network: Network,
    height: BlockHeight,
    timeout: Duration,
) -> Result<service::TreeState, Error>
where
    T: GrpcService<tonic::body::Body>,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    let fetch = async {
        if let Some(activation) = network.activation_height(NetworkUpgrade::Sapling)
            && height == activation - 1
        {
            let block = client
                .get_block(service::BlockId {
                    height: activation.into(),
                    ..Default::default()
                })
                .await?
                .into_inner();
            if block.height != u64::from(activation) {
                return Err(Error::Generic(format!(
                    "Expected Sapling activation block at {activation}, received {}",
                    block.height
                )));
            }
            let parent_hash =
                BlockHash::try_from_slice(&block.prev_hash).ok_or_else(|| Error::Generic("Sapling activation block has an invalid parent hash".into()))?;
            return Ok(service::TreeState {
                network: match network {
                    Network::MainNetwork => "main",
                    Network::TestNetwork => "test",
                }
                .into(),
                height: height.into(),
                hash: parent_hash.to_string(),
                ..Default::default()
            });
        }

        Ok(client
            .get_tree_state(service::BlockId {
                height: height.into(),
                ..Default::default()
            })
            .await?
            .into_inner())
    };
    match tokio_with_wasm::alias::time::timeout(timeout, fetch).await {
        Ok(result) => result,
        Err(_) => Err(chain_data_call_timed_out("the tree state")),
    }
}

async fn download_sync_batch<T>(
    mut client: CompactTxStreamerClient<T>,
    mut block_source: CdnFallbackBlockSource,
    network: Network,
    range: Range<BlockHeight>,
    timeout: Duration,
) -> Result<SyncBatchDownload, Error>
where
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    use futures_util::FutureExt;
    use zcash_client_backend::proto::service::BlockId;

    let mut tree_client = client.clone();
    let (send_hash, hash) = tokio::sync::oneshot::channel();
    let tree = async {
        let height = range.start - 1;
        let tree_state = time_sync_stage!("regular", "tree_state", fetch_tree_state(&mut tree_client, network, height, timeout).await)?;
        if tree_state.height != u64::from(height) {
            return Err(Error::Grpc(tonic::Status::unavailable("Unexpected tree state height")));
        }
        let chain_state = tree_state
            .to_chain_state()
            .map_err(|error| Error::Generic(format!("Failed to parse ChainState: {error}")))?;
        let _ = send_hash.send(chain_state.block_hash());
        Ok((tree_state, chain_state))
    };
    let request = service::BlockRange {
        start: Some(BlockId {
            height: range.start.into(),
            ..Default::default()
        }),
        end: Some(BlockId {
            height: (range.end - 1).into(),
            ..Default::default()
        }),
        pool_types: vec![],
    };
    // Fetch immediately, but require the same anchor for every validation and retry.
    let anchor = hash
        .map(|result| result.map(Some).map_err(|_| tonic::Status::cancelled("Tree state request cancelled")))
        .shared();
    let download = async {
        time_sync_stage!(
            "regular",
            "block_range",
            block_source.fetch_range(&mut client, request, anchor).await.map_err(Error::from)
        )
    };
    let ((tree_state, chain_state), blocks) = futures_util::try_join!(tree, download)?;
    Ok(SyncBatchDownload {
        tree_state,
        chain_state,
        blocks,
    })
}

#[cfg(target_arch = "wasm32")]
mod sync_download {
    use super::*;
    use futures_util::future::{AbortHandle, Abortable, FutureExt, LocalBoxFuture, Shared};
    use std::{cell::RefCell, rc::Rc};
    use wasm_bindgen::{JsCast, closure::Closure};
    use web_sys::AbortSignal;

    type DownloadResult = Result<Rc<SyncBatchDownload>, (Rc<Error>, Option<LightwalletdRpc>)>;
    type DownloadFuture = Shared<LocalBoxFuture<'static, DownloadResult>>;

    pub(crate) struct SyncDownloadCache<Revision>(RefCell<Option<(Revision, Range<BlockHeight>, usize, DownloadFuture)>>);

    impl<Revision> Default for SyncDownloadCache<Revision> {
        fn default() -> Self {
            Self(RefCell::new(None))
        }
    }

    pub(super) struct InterruptibleDownload<'a, Revision> {
        pub(super) cache: &'a SyncDownloadCache<Revision>,
        pub(super) signal: &'a AbortSignal,
    }

    pub(super) async fn wait_for<Value>(signal: &AbortSignal, stage: impl Future<Output = Result<Value, Error>>) -> Result<Option<Value>, Error> {
        if signal.aborted() {
            return Ok(None);
        }
        let (handle, registration) = AbortHandle::new_pair();
        let callback = Closure::<dyn FnMut()>::new(move || handle.abort());
        signal
            .add_event_listener_with_callback("abort", callback.as_ref().unchecked_ref())
            .map_err(Error::Js)?;
        let result = Abortable::new(stage, registration).await;
        let _ = signal.remove_event_listener_with_callback("abort", callback.as_ref().unchecked_ref());
        match result {
            Ok(result) => result.map(Some),
            Err(_) => Ok(None),
        }
    }

    impl<Revision: Eq> InterruptibleDownload<'_, Revision> {
        pub(super) async fn run(
            &self,
            revision: Revision,
            range: Range<BlockHeight>,
            endpoint: usize,
            download: impl Future<Output = Result<SyncBatchDownload, Error>> + 'static,
        ) -> Result<Option<SyncBatchDownload>, Error> {
            if self.signal.aborted() {
                return Ok(None);
            }

            let (handle, registration) = AbortHandle::new_pair();
            let callback = Closure::<dyn FnMut()>::new(move || handle.abort());
            self.signal
                .add_event_listener_with_callback("abort", callback.as_ref().unchecked_ref())
                .map_err(Error::Js)?;

            let shared = {
                let mut pending = self.cache.0.borrow_mut();
                match pending.as_ref() {
                    Some((pending_revision, pending_range, pending_endpoint, future))
                        if pending_revision == &revision && pending_range == &range && *pending_endpoint == endpoint =>
                    {
                        future.clone()
                    }
                    _ => {
                        let future = async move {
                            let (result, rpc) = LightwalletdRpc::track(download).await;
                            result.map(Rc::new).map_err(|error| (Rc::new(error), rpc))
                        }
                        .boxed_local()
                        .shared();
                        *pending = Some((revision, range, endpoint, future.clone()));
                        future
                    }
                }
            };

            let result = Abortable::new(shared, registration).await;
            let _ = self.signal.remove_event_listener_with_callback("abort", callback.as_ref().unchecked_ref());
            if self.signal.aborted() || result.is_err() {
                return Ok(None);
            }

            self.cache.0.borrow_mut().take();
            match result {
                Ok(Ok(download)) => Ok(Some(Rc::unwrap_or_clone(download))),
                Ok(Err((error, rpc))) => {
                    if let Some(rpc) = rpc {
                        rpc.restore();
                    }
                    Err(Rc::try_unwrap(error).unwrap_or_else(|error| match error.as_ref() {
                        Error::Grpc(status) => Error::Grpc(status.clone()),
                        other => Error::Generic(other.to_string()),
                    }))
                }
                Err(_) => Ok(None),
            }
        }
    }
}

async fn await_sync_stage<Value>(
    stage: impl Future<Output = Result<Value, Error>>,
    #[cfg(target_arch = "wasm32")] signal: Option<&web_sys::AbortSignal>,
) -> Result<Option<Value>, Error> {
    #[cfg(target_arch = "wasm32")]
    if let Some(signal) = signal {
        return sync_download::wait_for(signal, stage).await;
    }
    stage.await.map(Some)
}

#[cfg(target_arch = "wasm32")]
pub(crate) use sync_download::SyncDownloadCache;

impl<P: Parameters> WalletChainRevision for MemoryWalletDb<P> {
    type Revision = zcash_client_memory::ChainStateRevision;

    fn chain_state_revision(&self) -> Self::Revision {
        MemoryWalletDb::chain_state_revision(self)
    }

    fn transaction_data_requests_with_history_kinds(
        &self,
    ) -> Result<(Vec<TransactionDataRequest>, BTreeMap<TransparentAddress, TransparentHistoryRequestKind>), <Self as WalletRead>::Error> {
        MemoryWalletDb::transaction_data_requests_with_history_kinds(self)
    }

    fn stage_historical_batch(&self) -> Option<Self> {
        Some(self.clone())
    }
}

fn historical_data_error(error: crate::compact_block_source::CdnError) -> Error {
    Error::Sync(error.to_string())
}

fn ensure_chain_revision<W: WalletChainRevision>(db: &W, expected: &W::Revision) -> Result<(), Error> {
    if &db.chain_state_revision() == expected {
        Ok(())
    } else {
        Err(Error::HistoryQueryStale)
    }
}

/// Why a transaction's enhancement has not completed, in the coarsest terms a caller needs.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum EnhancementFailureKind {
    /// The transaction could not be fetched from the chain data source.
    Fetch,
    /// The transaction bytes could not be decoded, or did not match the requested txid.
    Decode,
}

/// A transaction whose enhancement has not completed yet.
#[derive(Clone, Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DeferredEnhancement {
    /// The transaction id, in the canonical (byte-reversed) hexadecimal form.
    pub txid: String,
    /// Why the most recent attempt failed, absent when the request has not been attempted by this
    /// instance yet (for example immediately after a snapshot restore).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kind: Option<EnhancementFailureKind>,
    /// How many attempts this instance has made and seen fail.
    pub attempts: u32,
}

/// The transactions that still need enhancement, as of the latest sync.
#[derive(Clone, Debug, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct SyncDiagnostics {
    pub deferred_enhancements: Vec<DeferredEnhancement>,
    /// Whether the wallet knows of transparent address history it has not read yet.
    ///
    /// Transparent outputs that were spent while the wallet was not looking are only discovered by
    /// the address history query, so an output on an unread address may still look spendable. This
    /// is a statement about the wallet, not about any one payment: only a transaction that draws
    /// on such an address is refused, while one funded entirely from addresses whose history is
    /// current, or from shielded funds, is built as usual.
    pub transparent_history_incomplete: bool,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub(crate) enum TransparentHistoryMode {
    #[default]
    Inline,
    Background,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum TransparentHistoryState {
    Drained,
    More,
    Retry,
    Cancelled,
    Busy,
}

#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct TransparentHistorySliceResult {
    state: TransparentHistoryState,
    pending: bool,
    wallet_changed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    next_eligible_height: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    retry_after_ms: Option<u32>,
}

impl TransparentHistorySliceResult {
    fn pending(state: TransparentHistoryState, retry_after_ms: Option<u32>) -> Self {
        Self {
            state,
            pending: true,
            wallet_changed: false,
            next_eligible_height: None,
            retry_after_ms,
        }
    }
}

/// Bookkeeping for a request this instance has seen fail.
#[derive(Clone)]
struct TrackedEnhancementFailure {
    kind: EnhancementFailureKind,
    attempts: u32,
}

/// What a request achieved when it completed without a failure.
enum RequestOutcome {
    /// The request's data was fetched and applied, or its status was recorded.
    Applied,
    /// The chain data source could not provide the transaction and the wallet has no mined
    /// observation of it, so the request was settled without any data.
    NotFound,
}

/// The outcome of attempting one transaction request.
enum RequestFailure {
    /// The chain moved underneath the snapshot the request came from: every request in the batch
    /// is unusable, not just this one.
    Stale,
    /// The request's data could not be fetched or decoded. Nothing was written to the wallet, so
    /// the request stays queued and a later sync retries it.
    Deferred { kind: EnhancementFailureKind, error: Error },
    /// Applying the request failed while writing to the wallet. The wallet may hold a partial
    /// update, so this must reach the caller instead of being reported as a deferred request.
    Fatal(Error),
}

impl RequestFailure {
    fn deferred(kind: EnhancementFailureKind, error: impl Into<Error>) -> Self {
        Self::Deferred { kind, error: error.into() }
    }

    fn fatal(error: impl Into<Error>) -> Self {
        Self::Fatal(error.into())
    }
}

#[derive(Clone, Copy)]
struct LightwalletdTimeouts {
    request: Duration,
    stream_idle: Duration,
}

const TRANSPARENT_HISTORY_ENDPOINT_COOLDOWN: Duration = Duration::from_secs(30);
const TRANSACTION_REQUEST_CONCURRENCY: usize = 4;
const TRANSPARENT_HISTORY_RETRY_DELAY_MS: u32 = 1_000;
const TRANSPARENT_HISTORY_NETWORK_CHECK_TTL: Duration = Duration::from_secs(300);
const TRANSPARENT_HISTORY_PREFERENCE_TTL: Duration = Duration::from_secs(300);
pub(crate) const DEFAULT_TRANSPARENT_HISTORY_CONCURRENCY: usize = 6;
pub(crate) const MAX_TRANSPARENT_HISTORY_CONCURRENCY: usize = 6;
const RECURRING_CHANGE_DISCOVERY_INTERVAL: u32 = 20;
const MAX_CONCURRENT_UTXO_ACCOUNTS: usize = 4;

#[derive(Default)]
struct TransparentHistoryEndpoint {
    cooldown_until: std::sync::Mutex<Option<Instant>>,
    network_check: tokio::sync::Mutex<Option<(Instant, bool)>>,
}

struct LightwalletdFallback<T> {
    clients: Vec<CompactTxStreamerClient<T>>,
    nu8_rpc_groups: Vec<Vec<usize>>,
    preferred: AtomicUsize,
    transparent_history: Vec<TransparentHistoryEndpoint>,
    transparent_history_preferred: std::sync::Mutex<Option<(usize, Instant)>>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct VerifiedEndpoint(usize);

enum EndpointCheck<C> {
    Ready(C),
    #[cfg(feature = "bonsai")]
    Defer(C),
    Skip,
}

#[cfg(feature = "bonsai")]
type BonsaiCheckpoint = (BlockHeight, [u8; 32]);

#[cfg(feature = "bonsai")]
#[derive(Clone, Copy)]
enum BonsaiAnchor {
    Scanned(BlockHeight),
    FirstReceiver,
}

pub struct Wallet<W, T> {
    /// Internal database used to maintain wallet data (e.g. accounts, transactions, cached blocks)
    pub(crate) db: Arc<RwLock<W>>,
    // Serialize sync refreshes and batch selection without excluding other wallet operations.
    sync_lock: Arc<tokio::sync::Mutex<()>>,
    // gRPC client used to connect to a lightwalletd instance for network data
    pub(crate) client: CompactTxStreamerClient<T>,
    lightwalletd_fallback: Option<Arc<LightwalletdFallback<T>>>,
    #[cfg(feature = "bonsai")]
    bonsai_checkpoint: Arc<std::sync::Mutex<Option<BonsaiCheckpoint>>>,
    lightwalletd_timeouts: Option<LightwalletdTimeouts>,
    transparent_history_concurrency: usize,
    transparent_history_mode: TransparentHistoryMode,
    transparent_history_lock: Arc<tokio::sync::Mutex<()>>,
    zero_indexer_clients: Vec<CompactTxStreamerClient<T>>,
    zero_indexer_send_timeout: Duration,
    pub(crate) broadcast_policy: Arc<std::sync::Mutex<Option<BroadcastPolicy>>>,
    pub(crate) network: Network,
    /// The policy used for balance and status queries. Input selection derives a symmetrical
    /// policy from its minimum confirmation count.
    confirmations_policy: ConfirmationsPolicy,
    compact_block_cdn: Option<CompactBlockCdnConfig>,
    /// Note management: the number of notes to maintain in the wallet
    pub(crate) target_note_count: usize,
    /// Note management: the minimum allowed value for split change amounts
    pub(crate) min_split_output_value: u64,
    /// Enhancement requests this instance has seen fail. This is presentation state only: the
    /// requests themselves live in the wallet database, which is what drives retries.
    enhancement_failures: std::sync::Mutex<BTreeMap<TxId, TrackedEnhancementFailure>>,
    /// How many times this instance has processed its request queue. Used to space out requests
    /// that keep failing, so a broken transaction costs one attempt every few syncs instead of one
    /// per sync.
    request_cycles: std::sync::atomic::AtomicU64,
}

impl<W, T> Wallet<W, T> {
    pub(crate) async fn sync_db_read(&self, operation: &'static str) -> SyncLockGuard<tokio::sync::RwLockReadGuard<'_, W>> {
        let timing = SyncLockWait::new("wallet_db", "read", operation);
        timing.acquired(self.db.read().await)
    }

    /// Records that enhancing `txid` failed, keeping the attempt count for reporting.
    fn record_enhancement_failure(&self, txid: TxId, kind: EnhancementFailureKind) {
        let mut failures = self.lock_enhancement_failures();
        let entry = failures.entry(txid).or_insert(TrackedEnhancementFailure { kind, attempts: 0 });
        entry.kind = kind;
        entry.attempts = entry.attempts.saturating_add(1);
    }

    /// Forgets the recorded failure for `txid`, once its enhancement has completed.
    fn clear_enhancement_failure(&self, txid: TxId) {
        self.lock_enhancement_failures().remove(&txid);
    }

    fn lock_enhancement_failures(&self) -> SyncLockGuard<std::sync::MutexGuard<'_, BTreeMap<TxId, TrackedEnhancementFailure>>> {
        // The map is presentation state updated from a single critical section, so a poisoned
        // lock carries no corrupted wallet data behind it.
        let timing = SyncLockWait::new("enhancement_failures", "mutex", "access_enhancement_failures");
        timing.acquired(self.enhancement_failures.lock().unwrap_or_else(|poisoned| poisoned.into_inner()))
    }

    /// Counts one pass over the request queue.
    fn begin_request_cycle(&self) -> u64 {
        self.request_cycles.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1
    }

    /// Whether a request that keeps failing should be left for a later cycle.
    ///
    /// A transaction whose data cannot be obtained yet would otherwise cost an attempt on every
    /// sync, including the sync that precedes building a transaction. The request is never
    /// dropped; it is only spaced out, and the spacing doubles with each failure up to a cap.
    /// The state driving it lives with the failure report, so it resets with the wallet instance
    /// and the next cycle tries again rather than skipping.
    fn request_backoff_hit(&self, txid: TxId, cycle: u64) -> bool {
        /// Attempts are made freely up to this count, so an intermittent failure still recovers
        /// within a sync or two.
        const ATTEMPTS_BEFORE_BACKOFF: u32 = 2;
        /// The spacing between attempts doubles with each further failure, up to this exponent
        /// (a window of eight request cycles).
        const MAX_BACKOFF_EXPONENT: u32 = 3;

        match self.lock_enhancement_failures().get(&txid) {
            Some(failure) if failure.attempts >= ATTEMPTS_BEFORE_BACKOFF => {
                let window = 1u64 << u32::min(failure.attempts - 1, MAX_BACKOFF_EXPONENT);
                cycle % window != 0
            }
            _ => false,
        }
    }

    pub(crate) fn query_confirmations_policy(&self) -> ConfirmationsPolicy {
        self.confirmations_policy
    }

    fn selection_confirmations_policy(&self) -> ConfirmationsPolicy {
        let min_confirmations = self.confirmations_policy.trusted().min(self.confirmations_policy.untrusted());

        ConfirmationsPolicy::new_symmetrical(min_confirmations, self.confirmations_policy.allow_zero_conf_shielding())
    }
}

impl<W, T: Clone> Clone for Wallet<W, T> {
    fn clone(&self) -> Self {
        Self {
            db: self.db.clone(),
            sync_lock: self.sync_lock.clone(),
            client: self.client.clone(),
            lightwalletd_fallback: self.lightwalletd_fallback.clone(),
            #[cfg(feature = "bonsai")]
            bonsai_checkpoint: self.bonsai_checkpoint.clone(),
            lightwalletd_timeouts: self.lightwalletd_timeouts,
            transparent_history_concurrency: self.transparent_history_concurrency,
            transparent_history_mode: self.transparent_history_mode,
            transparent_history_lock: self.transparent_history_lock.clone(),
            zero_indexer_clients: self.zero_indexer_clients.clone(),
            zero_indexer_send_timeout: self.zero_indexer_send_timeout,
            broadcast_policy: self.broadcast_policy.clone(),
            network: self.network,
            confirmations_policy: self.confirmations_policy,
            compact_block_cdn: self.compact_block_cdn.clone(),
            target_note_count: self.target_note_count,
            min_split_output_value: self.min_split_output_value,
            enhancement_failures: std::sync::Mutex::new(self.lock_enhancement_failures().clone()),
            request_cycles: std::sync::atomic::AtomicU64::new(self.request_cycles.load(std::sync::atomic::Ordering::Relaxed)),
        }
    }
}

impl<P, T> Wallet<MemoryWalletDb<P>, T>
where
    P: Parameters,
{
    #[cfg(feature = "bonsai")]
    pub(crate) async fn bonsai_ironwood_anchor(&self, tip: BlockHeight, block_hash: &str) -> Result<zakura_bonsai_orchard::Anchor, Error> {
        let mut db = self.db.write().await;
        if db.block_metadata(tip)?.is_none_or(|block| hex::encode(block.block_hash().0) != block_hash) {
            return Err(Error::BonsaiQuoteChanged);
        }
        let scanned = db.block_max_scanned()?.ok_or(Error::IronwoodAnchorUnavailable)?.block_height();
        if scanned > tip + 1 {
            return Err(Error::IronwoodAnchorUnavailable);
        }
        let activation = nu8_activation_height(self.network).unwrap_or(tip);
        let oldest = activation.max(scanned.max(tip).saturating_sub(PRUNING_DEPTH as u32 - 1));
        for candidate in (u32::from(oldest)..=u32::from(scanned.min(tip))).rev() {
            let checkpoint = BlockHeight::from_u32(candidate);
            if db.block_metadata(checkpoint)?.is_none() {
                break;
            }
            if let Some(root) = db
                .with_ironwood_tree_mut(|tree| tree.root_at_checkpoint_id(&checkpoint))
                .map_err(|_| Error::IronwoodAnchorUnavailable)?
                .flatten()
            {
                return Option::from(zakura_bonsai_orchard::Anchor::from_bytes(root.to_bytes())).ok_or(Error::IronwoodAnchorUnavailable);
            }
        }
        Err(Error::IronwoodAnchorUnavailable)
    }

    pub async fn spendability_diagnostics(
        &self,
        account_id: <MemoryWalletDb<P> as WalletRead>::AccountId,
    ) -> Result<zcash_client_memory::SpendabilityDiagnostics, Error> {
        Ok(self
            .db
            .read()
            .await
            .spendability_diagnostics(account_id, self.selection_confirmations_policy())?)
    }

    // Encodes the MemoryWallet into protobuf bytes
    pub async fn db_to_bytes(&self) -> Result<Vec<u8>, Error> {
        let mut memory_wallet_bytes = Vec::new();
        let db = self.sync_db_read("export_snapshot").await;
        let encoded_len = db.encoded_len()?;
        memory_wallet_bytes
            .try_reserve_exact(encoded_len)
            .map_err(|e| Error::Generic(format!("Failed to allocate {encoded_len} bytes for wallet database serialization: {e}")))?;
        db.encode(&mut memory_wallet_bytes)?;
        Ok(memory_wallet_bytes)
    }

    pub async fn db_to_bytes_chunked<F: FnMut(&[u8])>(&self, flush_fn: F) -> Result<(), Error> {
        let db = self.sync_db_read("export_snapshot_chunked").await;
        db.encode_chunked(flush_fn)?;
        Ok(())
    }
}

impl<P, T> Wallet<MemoryWalletDb<P>, T>
where
    P: Parameters,
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + Send,
{
    pub async fn send_authorized_transactions(&self, txids: &NonEmpty<TxId>) -> Result<TransferResult, Error> {
        self.send_authorized_transactions_from(txids, None).await
    }

    pub(crate) async fn send_authorized_transactions_from(&self, txids: &NonEmpty<TxId>, first: Option<VerifiedEndpoint>) -> Result<TransferResult, Error> {
        let (transactions, first_submissions, revision) = {
            let mut db = self.db.write().await;
            let transactions = Self::load_stored_transfer_transactions(&db, txids)?;
            let mut first_submissions = Vec::new();
            for transaction in transactions.iter().filter(|transaction| transaction.has_pq_inputs) {
                match db.begin_pq_submission(transaction.txid) {
                    Ok(true) => first_submissions.push(transaction.txid),
                    Ok(false) => {}
                    Err(error) => {
                        for txid in first_submissions {
                            db.finish_pq_submission(txid, false);
                        }
                        return Err(error.into());
                    }
                }
            }
            (transactions, first_submissions, db.chain_state_revision())
        };
        let result = self.submit_loaded_transfer_transactions(transactions, first).await;
        if !first_submissions.is_empty() {
            let mut db = self.db.write().await;
            if db.chain_state_revision() == revision {
                for (txid, outcome) in txids.iter().zip(&result.transactions) {
                    if first_submissions.contains(txid) {
                        db.finish_pq_submission(*txid, outcome.status == TransferSubmissionStatus::Rejected);
                    }
                }
            }
        }
        Ok(result)
    }
}

impl<W, T, AccountId, NoteRef> Wallet<W, T>
where
    W: WalletRead<AccountId = AccountId>
        + WalletWrite
        + InputSource<AccountId = <W as WalletRead>::AccountId, Error = <W as WalletRead>::Error, NoteRef = NoteRef>
        + WalletCommitmentTrees,
    AccountId: Copy + Debug + Eq + Hash + Default + Send + Sync + ConditionallySelectable + Serialize + DeserializeOwned + 'static,
    NoteRef: Copy + Eq + Ord + Debug,
    Error: From<<W as WalletRead>::Error>,
    <W as WalletRead>::Error: std::error::Error + Send + Sync + 'static,
    <W as WalletCommitmentTrees>::Error: std::error::Error + Send + Sync + 'static,
    // GRPC connection Trait Bounds
    T: GrpcService<tonic::body::Body> + Clone,
    T::Error: Into<StdError>,
    T::ResponseBody: Body<Data = Bytes> + std::marker::Send + 'static,
    <T::ResponseBody as Body>::Error: Into<StdError> + std::marker::Send,
{
    pub fn set_zero_indexer_options(&mut self, clients: Vec<T>, send_timeout: Duration) {
        self.zero_indexer_clients = clients.into_iter().map(CompactTxStreamerClient::new).collect();
        self.zero_indexer_send_timeout = send_timeout;
    }

    pub(crate) fn set_lightwalletd_options(&mut self, clients: Vec<T>, request: Duration, stream_idle: Duration, nu8_rpc_groups: Vec<Vec<usize>>) {
        #[cfg(feature = "bonsai")]
        {
            self.bonsai_checkpoint = Default::default();
        }
        self.lightwalletd_timeouts = Some(LightwalletdTimeouts { request, stream_idle });
        self.lightwalletd_fallback = (!clients.is_empty()).then(|| {
            Arc::new(LightwalletdFallback {
                transparent_history: (0..=clients.len()).map(|_| TransparentHistoryEndpoint::default()).collect(),
                clients: clients.into_iter().map(CompactTxStreamerClient::new).collect(),
                nu8_rpc_groups,
                preferred: AtomicUsize::new(0),
                transparent_history_preferred: Default::default(),
            })
        });
    }

    pub(crate) fn set_transparent_history_concurrency(&mut self, concurrency: usize) -> Result<(), Error> {
        if !(1..=MAX_TRANSPARENT_HISTORY_CONCURRENCY).contains(&concurrency) {
            return Err(Error::Generic(format!(
                "Lightwalletd transparentHistoryConcurrency must be between 1 and {MAX_TRANSPARENT_HISTORY_CONCURRENCY}"
            )));
        }
        self.transparent_history_concurrency = concurrency;
        Ok(())
    }

    pub(crate) fn set_transparent_history_mode(&mut self, mode: TransparentHistoryMode) {
        self.transparent_history_mode = mode;
    }

    pub(crate) fn chain_data_timeout(&self) -> Duration {
        self.lightwalletd_timeouts.map_or(self.zero_indexer_send_timeout, |timeouts| timeouts.request)
    }

    fn block_source(&self) -> CdnFallbackBlockSource {
        let idle_timeout = self
            .lightwalletd_timeouts
            .map_or(DEFAULT_BLOCK_STREAM_IDLE_TIMEOUT, |timeouts| timeouts.stream_idle);
        let options = BlockDownloadOptions {
            idle_timeout,
            failover: self.lightwalletd_fallback.is_some(),
        };
        CdnFallbackBlockSource::new(self.network, self.compact_block_cdn.clone(), options)
    }

    fn lightwalletd_candidates(&self, first: usize, preferred: usize) -> impl Iterator<Item = (usize, CompactTxStreamerClient<T>)> {
        let backups = self.lightwalletd_fallback.as_ref().map_or(&[][..], |fallback| fallback.clients.as_slice());
        std::iter::once(first)
            .chain((preferred != first).then_some(preferred))
            .chain((0..=backups.len()).filter(move |&index| index != preferred && index != first))
            .map(move |index| (index, if index == 0 { self.client.clone() } else { backups[index - 1].clone() }))
    }

    #[cfg(feature = "voting")]
    pub(crate) async fn voting_tree_state(&self, height: BlockHeight) -> Result<service::TreeState, Error> {
        self.with_lightwalletd(async |mut client, _, _| fetch_tree_state(&mut client, self.network, height, self.chain_data_timeout()).await)
            .await
    }

    async fn with_lightwalletd<R>(&self, request: impl AsyncFnMut(CompactTxStreamerClient<T>, usize, bool) -> Result<R, Error>) -> Result<R, Error> {
        self.with_lightwalletd_interruptible(
            None,
            request,
            #[cfg(target_arch = "wasm32")]
            None,
        )
        .await
    }

    async fn with_lightwalletd_interruptible<R>(
        &self,
        first: Option<VerifiedEndpoint>,
        mut request: impl AsyncFnMut(CompactTxStreamerClient<T>, usize, bool) -> Result<R, Error>,
        #[cfg(target_arch = "wasm32")] signal: Option<&web_sys::AbortSignal>,
    ) -> Result<R, Error> {
        self.with_lightwalletd_candidates(
            first,
            async |client, index, retry| {
                if retry && index != 0 {
                    match await_sync_stage(
                        self.check_lightwalletd_network(client),
                        #[cfg(target_arch = "wasm32")]
                        signal,
                    )
                    .await
                    {
                        Ok(Some(())) => {}
                        Ok(None) => return Err(tonic::Status::cancelled("Synchronization interrupted").into()),
                        Err(_) => return Ok(EndpointCheck::Skip),
                    }
                }
                Ok(EndpointCheck::Ready(()))
            },
            lightwalletd_can_retry,
            async |client, index, retry, ()| request(client, index, retry).await,
        )
        .await?
        .map(|(value, _)| value)
        .ok_or_else(|| tonic::Status::unavailable("No matching Lightwalletd endpoint").into())
    }

    // A read may need a verified checkpoint from the same endpoint. Never reuse
    // that context when a transport error moves the request to another server.
    async fn with_lightwalletd_candidates<R, C>(
        &self,
        first: Option<VerifiedEndpoint>,
        mut check: impl AsyncFnMut(CompactTxStreamerClient<T>, usize, bool) -> Result<EndpointCheck<C>, Error>,
        can_retry: fn(&tonic::Status) -> bool,
        mut request: impl AsyncFnMut(CompactTxStreamerClient<T>, usize, bool, C) -> Result<R, Error>,
    ) -> Result<Option<(R, VerifiedEndpoint)>, Error> {
        let preference = self.lightwalletd_fallback.as_ref().map(|fallback| &fallback.preferred);
        let preferred = preference.map_or(0, |index| index.load(Ordering::Relaxed));
        let first = first.map_or(preferred, |endpoint| endpoint.0);
        let mut candidates = self.lightwalletd_candidates(first, preferred);
        let mut deferred = std::collections::VecDeque::new();
        let mut last_error = None;
        loop {
            let (index, client, context) = if let Some((index, client)) = candidates.next() {
                match check(client.clone(), index, index != first).await? {
                    EndpointCheck::Ready(context) => (index, client, context),
                    #[cfg(feature = "bonsai")]
                    EndpointCheck::Defer(context) => {
                        deferred.push_back((index, client, context));
                        continue;
                    }
                    EndpointCheck::Skip => continue,
                }
            } else if let Some(candidate) = deferred.pop_front() {
                candidate
            } else {
                return match last_error {
                    Some(error) => Err(error),
                    None => Ok(None),
                };
            };
            match log_lightwalletd_failure(request(client, index, index != first, context)).await {
                Err(Error::Grpc(status)) if can_retry(&status) => last_error = Some(Error::Grpc(status)),
                Err(error) => return Err(error),
                Ok(value) => {
                    if index != first
                        && let Some(preference) = preference
                    {
                        let _ = preference.compare_exchange(preferred, index, Ordering::Relaxed, Ordering::Relaxed);
                    }
                    return Ok(Some((value, VerifiedEndpoint(index))));
                }
            }
        }
    }

    async fn lightwalletd_info(&self, mut client: CompactTxStreamerClient<T>) -> Result<service::LightdInfo, Error> {
        let expected = match self.network {
            Network::MainNetwork => "main",
            Network::TestNetwork => "test",
        };
        log_lightwalletd_failure(async {
            let response = tokio_with_wasm::alias::time::timeout(self.chain_data_timeout(), client.get_lightd_info(service::Empty {}))
                .await
                .map_err(|_| chain_data_call_timed_out("Lightwalletd network information"))??;
            let actual = &response.get_ref().chain_name;
            if actual != expected {
                return Err(tonic::Status::failed_precondition(format!("Expected Lightwalletd network {expected}, received {actual}")).into());
            }
            Ok(response.into_inner())
        })
        .await
    }

    async fn check_lightwalletd_network(&self, client: CompactTxStreamerClient<T>) -> Result<(), Error> {
        self.lightwalletd_info(client).await.map(|_| ())
    }

    fn nu8_rpc_clients(&self) -> Vec<Vec<CompactTxStreamerClient<T>>> {
        let Some(fallback) = self.lightwalletd_fallback.as_ref().filter(|fallback| !fallback.nu8_rpc_groups.is_empty()) else {
            return vec![vec![self.client.clone()]];
        };
        fallback
            .nu8_rpc_groups
            .iter()
            .map(|group| {
                group
                    .iter()
                    .map(|&index| {
                        if index == 0 {
                            self.client.clone()
                        } else {
                            fallback.clients[index - 1].clone()
                        }
                    })
                    .collect()
            })
            .collect()
    }

    async fn nu8_consensus(&self) -> Result<Nu8Consensus, Error> {
        if nu8_activation_height(self.network).is_some() {
            return Ok(Nu8Consensus::default());
        }
        let nu7_height = self.network.activation_height(NetworkUpgrade::Nu7);
        let tip = self.db.read().await.chain_height()?;
        if tip.zip(nu7_height).is_none_or(|(tip, nu7)| tip < nu7) {
            return Ok(Nu8Consensus::default());
        }
        Ok(self.collect_nu8_reports().await)
    }

    async fn collect_nu8_reports(&self) -> Nu8Consensus {
        let groups = self.nu8_rpc_clients();
        let reports = futures_util::future::join_all(groups.iter().map(|group| async {
            let requests = group.iter().cloned().map(|client| {
                Box::pin(async move {
                    self.lightwalletd_info(client)
                        .await
                        .ok()
                        .and_then(|info| Nu8Report::from_lightd_info(self.network, info))
                        .ok_or(())
                })
            });
            futures_util::future::select_ok(requests).await.ok().map(|(report, _)| report)
        }))
        .await;
        Nu8Consensus {
            reports: reports.into_iter().flatten().collect(),
            operator_count: groups.len(),
        }
    }

    #[cfg(feature = "bonsai")]
    async fn bonsai_checkpoint_hash(&self, mut client: CompactTxStreamerClient<T>, height: BlockHeight, anchor: BonsaiAnchor) -> Result<[u8; 32], ()> {
        let local = self.db.read().await.block_metadata(height).map_err(|_| ())?;
        if matches!(anchor, BonsaiAnchor::Scanned(_)) && local.is_none() {
            return Err(());
        }
        let request = service::BlockId {
            height: u64::from(u32::from(height)),
            hash: vec![],
        };
        let block = tokio_with_wasm::alias::time::timeout(self.chain_data_timeout(), client.get_block(request))
            .await
            .map_err(|_| ())?
            .map_err(|_| ())?
            .into_inner();
        let hash: [u8; 32] = block.hash.try_into().map_err(|_| ())?;
        if hash == [0; 32] || local.is_some_and(|b| b.block_hash().0 != hash) || block.height != u64::from(u32::from(height)) {
            return Err(());
        }
        Ok(hash)
    }

    #[cfg(feature = "bonsai")]
    pub(crate) async fn bonsai_status(&self) -> BonsaiStatus {
        match self.with_bonsai_read(async |_, height| Ok(height)).await {
            Ok(height) => BonsaiStatus::Ready(height.into()),
            Err(Error::BonsaiInactive) => BonsaiStatus::Inactive,
            Err(Error::BonsaiPqUnavailable) => BonsaiStatus::PqUnavailable,
            Err(_) => BonsaiStatus::Unknown,
        }
    }

    #[cfg(all(feature = "bonsai", target_arch = "wasm32"))]
    pub(crate) async fn bonsai_receive_ready_interruptible(&self, signal: &web_sys::AbortSignal) -> Result<Option<bool>, Error> {
        sync_download::wait_for(signal, async { Ok(self.bonsai_receive_height(0).await.is_ok()) }).await
    }

    #[cfg(feature = "bonsai")]
    pub(crate) async fn bonsai_receive_height(&self, receiver_index: u32) -> Result<BlockHeight, Error> {
        // Only the default receiver is independent of prior receiver usage.
        if receiver_index == 0 {
            self.with_bonsai_anchor(BonsaiAnchor::FirstReceiver, false, async |_, height| Ok(height.into()))
                .await
                .map(|(height, _)| height)
        } else {
            self.bonsai_status().await.height()
        }
    }

    #[cfg(feature = "bonsai")]
    pub(crate) async fn with_bonsai_read<R>(&self, request: impl AsyncFnMut(CompactTxStreamerClient<T>, u32) -> Result<R, Error>) -> Result<R, Error> {
        self.with_bonsai_scanned_read(false, request).await.map(|(result, _)| result)
    }

    #[cfg(feature = "bonsai")]
    pub(crate) async fn with_bonsai_scanned_read<R>(
        &self,
        ironwood: bool,
        request: impl AsyncFnMut(CompactTxStreamerClient<T>, u32) -> Result<R, Error>,
    ) -> Result<(R, VerifiedEndpoint), Error> {
        let tip = self.db.read().await.chain_height().ok().flatten().ok_or(Error::BonsaiActivationUnknown)?;
        self.with_bonsai_anchor(BonsaiAnchor::Scanned(tip), ironwood, request).await
    }

    #[cfg(feature = "bonsai")]
    async fn with_bonsai_anchor<R>(
        &self,
        anchor: BonsaiAnchor,
        ironwood: bool,
        mut request: impl AsyncFnMut(CompactTxStreamerClient<T>, u32) -> Result<R, Error>,
    ) -> Result<(R, VerifiedEndpoint), Error> {
        let activation = nu8_activation_height(self.network);
        if let BonsaiAnchor::Scanned(tip) = anchor
            && activation.is_some_and(|height| tip < height)
        {
            return Err(Error::BonsaiInactive);
        }
        let mut failure = Error::BonsaiActivationUnknown;
        self.with_lightwalletd_candidates(
            None,
            async |client, _, _| {
                let height = match self.check_bonsai_anchor(anchor, client).await {
                    BonsaiStatus::Ready(height) => height,
                    BonsaiStatus::Inactive => return Err(Error::BonsaiInactive),
                    BonsaiStatus::Unknown => return Ok(EndpointCheck::Skip),
                    BonsaiStatus::PqUnavailable => {
                        if matches!(failure, Error::BonsaiActivationUnknown) {
                            failure = Error::BonsaiPqUnavailable;
                        }
                        return Ok(EndpointCheck::Skip);
                    }
                };
                if ironwood
                    && let BonsaiAnchor::Scanned(tip) = anchor
                    && height < tip
                {
                    if height + 1 == tip {
                        return Ok(EndpointCheck::Defer(height));
                    }
                    failure = Error::IronwoodAnchorUnavailable;
                    return Ok(EndpointCheck::Skip);
                }
                Ok(EndpointCheck::Ready(height))
            },
            bonsai_read_can_retry,
            async |client, _, _, height| request(client, height.into()).await,
        )
        .await?
        .ok_or(failure)
    }

    #[cfg(feature = "bonsai")]
    async fn check_bonsai_anchor(&self, anchor: BonsaiAnchor, mut primary: CompactTxStreamerClient<T>) -> BonsaiStatus {
        let activation = nu8_activation_height(self.network);
        let groups = activation.is_none().then(|| self.nu8_rpc_clients());
        if groups.as_ref().is_some_and(|groups| groups.len() < nu8::operator_quorum(groups.len())) {
            return BonsaiStatus::Unknown;
        }
        let Ok(info) = self.lightwalletd_info(primary.clone()).await else {
            return BonsaiStatus::Unknown;
        };
        let pq_support = info.pq_transparent_support;
        let Ok(primary_tip) = BlockHeight::try_from(info.block_height) else {
            return BonsaiStatus::Unknown;
        };
        let tip = match anchor {
            BonsaiAnchor::Scanned(tip) => tip,
            BonsaiAnchor::FirstReceiver => primary_tip,
        };
        let Some(report) = Nu8Report::from_lightd_info(self.network, info) else {
            return BonsaiStatus::Unknown;
        };
        let Nu8Report::ActiveBy(_) = report else {
            if let Some(activation) = activation {
                return if tip < activation { BonsaiStatus::Inactive } else { BonsaiStatus::Unknown };
            }
            return if self.collect_nu8_reports().await.confirms_inactive_at(tip) {
                BonsaiStatus::Inactive
            } else {
                BonsaiStatus::Unknown
            };
        };
        let height = tip.min(primary_tip);
        if height >= zcash_protocol::consensus::MAX_TX_EXPIRY_HEIGHT
            || match activation {
                Some(activation) => height < activation,
                None => primary_tip > height + 1,
            }
        {
            return BonsaiStatus::Unknown;
        }
        let Ok(hash) = self.bonsai_checkpoint_hash(primary.clone(), height, anchor).await else {
            return BonsaiStatus::Unknown;
        };
        if let Some(groups) = groups
            && !self.confirm_bonsai_quorum(groups, (height, hash), anchor).await
        {
            return BonsaiStatus::Unknown;
        }
        let pq_available = pq_support && self.probe_bonsai_queries(&mut primary, height).await.is_ok();
        if matches!(anchor, BonsaiAnchor::FirstReceiver) {
            // A remote checkpoint must never populate the cache used to authorize spending.
            if self.bonsai_checkpoint_hash(primary, height, anchor).await != Ok(hash) {
                return BonsaiStatus::Unknown;
            }
            return if pq_available {
                BonsaiStatus::Ready(height)
            } else {
                BonsaiStatus::PqUnavailable
            };
        }
        let db = self.db.read().await;
        if db.chain_height().ok().flatten() != Some(tip) || db.block_metadata(height).ok().flatten().map(|b| b.block_hash().0) != Some(hash) {
            return BonsaiStatus::Unknown;
        }
        if !pq_available {
            return BonsaiStatus::PqUnavailable;
        }
        if activation.is_none()
            && let Ok(mut checkpoint) = self.bonsai_checkpoint.lock()
        {
            *checkpoint = Some((height, hash));
        }
        BonsaiStatus::Ready(height)
    }

    #[cfg(feature = "bonsai")]
    async fn confirm_bonsai_quorum(&self, groups: Vec<Vec<CompactTxStreamerClient<T>>>, (height, hash): BonsaiCheckpoint, anchor: BonsaiAnchor) -> bool {
        let quorum = nu8::operator_quorum(groups.len());
        let verified_tip = matches!(anchor, BonsaiAnchor::Scanned(tip) if height == tip)
            && self.bonsai_checkpoint.lock().is_ok_and(|checkpoint| *checkpoint == Some((height, hash)));
        let votes = futures_util::future::join_all(groups.into_iter().map(|clients| async move {
            let checks = clients.into_iter().map(|client| {
                Box::pin(async move {
                    let info = self.lightwalletd_info(client.clone()).await.map_err(|_| ())?;
                    let Some(Nu8Report::ActiveBy(active_tip)) = Nu8Report::from_lightd_info(self.network, info) else {
                        return Err(());
                    };
                    if matches!(anchor, BonsaiAnchor::FirstReceiver) {
                        if active_tip != height {
                            return Err(());
                        }
                    } else if active_tip <= height {
                        return self.bonsai_checkpoint_hash(client, active_tip, anchor).await;
                    } else if !verified_tip || active_tip != height + 1 {
                        return Err(());
                    }
                    let confirmed = self.bonsai_checkpoint_hash(client, height, anchor).await?;
                    (confirmed == hash).then_some(hash).ok_or(())
                })
            });
            futures_util::future::select_ok(checks).await.is_ok()
        }))
        .await;
        votes.into_iter().filter(|vote| *vote).count() >= quorum
    }

    #[cfg(feature = "bonsai")]
    async fn probe_bonsai_queries(&self, client: &mut CompactTxStreamerClient<T>, height: BlockHeight) -> Result<(), Error> {
        use zcash_address::unified::{PqP2shReceiver, PqScheme, Revision};
        use zcash_keys::address::UnifiedAddress;

        // This receiver has no wallet key and discloses no account information.
        let receiver = PqP2shReceiver::from_parts(PqScheme::BONSAI, [0; 32]);
        let address = UnifiedAddress::from_pq_p2sh_receiver(None, receiver, None, None)
            .encode_revision(&self.network, Revision::R2)
            .map_err(|_| Error::BonsaiPqUnavailable)?;
        let mut utxo_client = client.clone();
        let block = service::BlockId {
            height: u64::from(u32::from(height)),
            hash: vec![],
        };
        tokio_with_wasm::alias::time::timeout(self.chain_data_timeout(), async {
            let utxos = utxo_client.get_address_utxos(service::GetAddressUtxosArg {
                addresses: vec![address.clone()],
                start_height: block.height,
                max_entries: 1,
            });
            let history = client.get_taddress_transactions(service::TransparentAddressBlockFilter {
                address,
                range: Some(service::BlockRange {
                    start: Some(block.clone()),
                    end: Some(block),
                    pool_types: vec![],
                }),
            });
            let (utxos, history) = futures_util::try_join!(utxos, history)?;
            if !utxos.into_inner().address_utxos.is_empty() || history.into_inner().message().await?.is_some() {
                return Err(Error::BonsaiPqUnavailable);
            }
            Ok(())
        })
        .await
        .map_err(|_| Error::BonsaiPqUnavailable)?
    }

    async fn transparent_history_network_matches(&self, endpoint: &TransparentHistoryEndpoint, client: CompactTxStreamerClient<T>) -> bool {
        // The check may await network I/O. Only callers selecting this endpoint wait on it.
        let mut check = endpoint.network_check.lock().await;
        if let Some((_, matches)) = check.filter(|(expires_at, _)| *expires_at > Instant::now()) {
            return matches;
        }
        let matches = self.check_lightwalletd_network(client).await.is_ok();
        let ttl = if matches {
            TRANSPARENT_HISTORY_NETWORK_CHECK_TTL
        } else {
            TRANSPARENT_HISTORY_ENDPOINT_COOLDOWN
        };
        *check = Some((Instant::now() + ttl, matches));
        matches
    }

    fn transfer_confirmations_policy(&self, db: &W, expiry_delta_blocks: Option<u32>) -> Result<ConfirmationsPolicy, Error> {
        expiry_delta_blocks.map(validate_expiry_delta_blocks).transpose()?;
        if expiry_delta_blocks.is_some() {
            ordinary::confirmations_policy(db, &self.network, self.selection_confirmations_policy())?
                .ok_or_else(|| Error::Generic("Wallet must be synced to an ordinary anchor for custom expiry".into()))
        } else {
            Ok(self.selection_confirmations_policy())
        }
    }

    pub fn new(db: W, client: T, network: Network) -> Result<Self, Error> {
        Self::new_with_confirmations_policy(db, client, network, ConfirmationsPolicy::default())
    }

    /// Creates a wallet with a runtime confirmations policy, not persisted in the database.
    /// Balance and status queries use this policy as-is; input selection uses a symmetrical policy
    /// whose trusted and untrusted values are both the minimum of this policy's values.
    pub fn new_with_confirmations_policy(db: W, client: T, network: Network, confirmations_policy: ConfirmationsPolicy) -> Result<Self, Error> {
        Self::new_with_runtime_config(db, client, vec![], network, confirmations_policy, None, DEFAULT_ZERO_INDEXER_SEND_TIMEOUT)
    }

    pub(crate) fn new_with_runtime_config(
        db: W,
        client: T,
        zero_indexer_clients: Vec<T>,
        network: Network,
        confirmations_policy: ConfirmationsPolicy,
        compact_block_cdn: Option<CompactBlockCdnConfig>,
        zero_indexer_send_timeout: Duration,
    ) -> Result<Self, Error> {
        get_prover();
        Ok(Wallet {
            db: Arc::new(RwLock::new(db)),
            sync_lock: Default::default(),
            client: CompactTxStreamerClient::new(client),
            lightwalletd_fallback: None,
            #[cfg(feature = "bonsai")]
            bonsai_checkpoint: Default::default(),
            lightwalletd_timeouts: None,
            transparent_history_concurrency: DEFAULT_TRANSPARENT_HISTORY_CONCURRENCY,
            transparent_history_mode: TransparentHistoryMode::default(),
            transparent_history_lock: Default::default(),
            zero_indexer_clients: zero_indexer_clients.into_iter().map(CompactTxStreamerClient::new).collect(),
            zero_indexer_send_timeout,
            broadcast_policy: Default::default(),
            network,
            confirmations_policy,
            compact_block_cdn,
            target_note_count: 4,
            min_split_output_value: 10000000,
            enhancement_failures: std::sync::Mutex::new(BTreeMap::new()),
            request_cycles: std::sync::atomic::AtomicU64::new(0),
        })
    }

    fn history_config(&self) -> Option<(&CompactBlockCdnConfig, &tokio::sync::Mutex<crate::compact_block_source::HistoricalSession>)> {
        let config = self.compact_block_cdn.as_ref()?;
        Some((config, config.history.as_deref()?))
    }

    fn next_sync_range(db: &W) -> Result<Option<ScanRange>, Error> {
        // Verify chain continuity before processing the remaining ranges by height.
        Ok(db
            .suggest_scan_ranges()?
            .into_iter()
            .filter(|range| !range.is_empty())
            .min_by_key(|range| (range.priority() != ScanPriority::Verify, range.block_range().start)))
    }

    async fn load_historical_source(&self, config: &CompactBlockCdnConfig, session: &mut crate::compact_block_source::HistoricalSession) -> bool {
        if session.disabled {
            return false;
        }
        if session.source.is_none() {
            match HistoricalSource::load(self.network, config.clone()).await {
                Ok(source) => session.source = Some(source),
                Err(error) => {
                    tracing::warn!("Historical CDN unavailable: {error}");
                    session.disabled = true;
                    return false;
                }
            }
        }
        true
    }

    async fn prepare_historical_batch(
        &self,
        batch_size: Option<u32>,
        optimized: bool,
        journal: bool,
        timings: Option<&mut [f64; 4]>,
    ) -> Result<Option<PreparedSyncBatch>, Error>
    where
        W: WalletChainRevision,
    {
        let Some((config, history)) = self.history_config() else {
            return Ok(None);
        };
        let started = Instant::now();
        let mut session = SyncLockWait::new("cdn_session", "mutex", "prepare_historical_batch").acquired(history.lock().await);
        if !self.load_historical_source(config, &mut session).await {
            return Ok(None);
        }
        let prefetch = session.prefetch.take();
        if self.sync_db_read("check_historical_tip").await.chain_height()?.is_none() {
            self.with_lightwalletd(async |mut client, _, _| {
                let revision = self.sync_db_read("read_historical_revision").await.chain_state_revision();
                self.refresh_chain_tip(&mut client, &revision).await?;
                self.refresh_transparent_utxos_for_all_accounts(&mut client, &revision).await
            })
            .await?;
            session.refresh_after_history = true;
        }
        let (tip, suggested, revision, predecessor_hash) = {
            let db = self.sync_db_read("plan_historical_batch").await;
            let Some(tip) = db.chain_height()? else {
                return Ok(None);
            };
            let Some(suggested) = Self::next_sync_range(&*db)? else {
                return Ok(None);
            };
            let predecessor = if prefetch.is_some() {
                db.get_block_hash(suggested.block_range().start.saturating_sub(1))?
            } else {
                None
            };
            (tip, suggested, db.chain_state_revision(), predecessor)
        };
        let start = suggested.block_range().start;
        let source = session.source.as_mut().expect("history source was initialized");
        let timing_path = source.timing_path();
        let Some(coverage_end) = source.coverage_end(start) else {
            return Ok(None);
        };
        let available_end = suggested.block_range().end.min(coverage_end);
        // Indexed payload size tracks trial decryption work more closely than height.
        // Keep caller-specified ranges and verification scans on their original limits.
        let target_bytes =
            (batch_size.is_none() && suggested.priority() != ScanPriority::Verify).then(|| rayon::current_num_threads().min(8) * HISTORY_BYTES_PER_WORKER);
        let batch_size = batch_size.unwrap_or(if target_bytes.is_some() { MAX_HISTORY_BATCH_SIZE } else { BATCH_SIZE });
        let range = start..start + (available_end - start).min(batch_size);
        if range.is_empty() {
            return Ok(None);
        }

        let result = async {
            let roots_started = Instant::now();
            source.load_roots().await.map_err(historical_data_error)?;
            let fetch_started = Instant::now();
            let prefetch = prefetch.filter(|prefetch| suggested.priority() != ScanPriority::Verify && prefetch.matches(&range, target_bytes, predecessor_hash));
            let (tree, blocks, initial_frontier) = source.download(range, target_bytes, prefetch).await.map_err(historical_data_error)?;
            let range = start..start + blocks.len() as u32;
            let next_prefetch = if range.end < available_end && suggested.priority() != ScanPriority::Verify {
                let next_end = range.end + (available_end - range.end).min(batch_size);
                let last_hash = blocks.last().expect("download validated a non-empty range").hash();
                source.start_prefetch(range.end..next_end, target_bytes, last_hash).await
            } else {
                None
            };
            let frontier_started = Instant::now();
            let mut frontier_update = FrontierUpdate::new(&tree, &blocks).map_err(historical_data_error)?;
            let downloaded = Instant::now();
            let initial_frontier = initial_frontier + downloaded.duration_since(frontier_started);
            let verify_started = Instant::now();
            let state = tree.to_chain_state()?;

            let (roots, inputs, initial_root_plan) = {
                let db = self.sync_db_read("verify_historical_batch").await;
                ensure_chain_revision(&*db, &revision)?;
                if db.get_block_hash(state.block_height())?.is_some_and(|hash| hash != state.block_hash()) {
                    return Err(Error::Sync("Historical checkpoint differs from the stored blockchain".into()));
                }
                for block in &blocks {
                    if db.get_block_hash(block.height())?.is_some_and(|hash| hash != block.hash()) {
                        return Err(Error::Sync("Historical compact block differs from the stored blockchain".into()));
                    }
                }
                let started = Instant::now();
                let roots = source.roots(&*db, tip).map_err(historical_data_error)?;
                let root_plan = started.elapsed();
                (roots, ScanInputs::read(&*db, start, optimized)?, root_plan)
            };
            let journal_started = Instant::now();
            let journal_data = journal.then(|| encode_sync_journal(&range, &tree, &blocks, Some(&roots))).transpose()?;
            let scan_started = Instant::now();
            #[cfg(all(target_arch = "wasm32", feature = "wasm-parallel"))]
            let mut next_prefetch = next_prefetch;
            let scanned = scan_downloaded_blocks::<_, _, <W as WalletRead>::Error>(&self.network, blocks, &inputs, &state, async {
                #[cfg(all(target_arch = "wasm32", feature = "wasm-parallel"))]
                if let Some(prefetch) = &mut next_prefetch {
                    prefetch.progress_during_scan().await;
                }
            })
            .await
            .map_err(|error| Error::Sync(error.to_string()))?;
            if scanned.scanned_range() != range {
                return Err(Error::Sync("Historical scan did not complete its full range".into()));
            }
            let scan_finished = Instant::now();

            let mut db = self.checked_history_write(&revision, "commit_historical_batch").await?;
            let commit_lock_acquired = Instant::now();
            self.ensure_sync_range_current(&*db, &suggested, &inputs)?;
            if db.chain_height()? != Some(tip) {
                return Err(Error::HistoryQueryStale);
            }
            let root_plan_started = Instant::now();
            if roots != source.roots(&*db, tip).map_err(historical_data_error)? {
                return Err(Error::HistoryQueryStale);
            }
            let clone_started = Instant::now();
            let root_plan = initial_root_plan + clone_started.duration_since(root_plan_started);
            // Stage the commit from the current wallet so writes during the download are preserved.
            let Some(mut staged) = db.stage_historical_batch() else {
                return Ok(None);
            };
            let apply_roots_started = Instant::now();
            roots.apply(&mut staged).map_err(historical_data_error)?;
            let apply_roots_finished = Instant::now();
            scanned.apply(&mut staged, &state).map_err(map_put_blocks_error)?;
            let scanned_at = Instant::now();
            frontier_update.reuse_scanned_subtrees(&mut staged);
            let predecessor = frontier_update.finish().map_err(historical_data_error)?;
            let frontier = initial_frontier + scanned_at.elapsed();
            *db = staged;
            drop(db);
            source.set_predecessor(predecessor);
            let timing = SyncBatchTiming {
                setup: roots_started.duration_since(started),
                subtree_roots: fetch_started.duration_since(roots_started),
                fetch: downloaded.duration_since(fetch_started).saturating_sub(initial_frontier),
                frontier,
                verify: journal_started.duration_since(verify_started).saturating_sub(initial_root_plan),
                commit_lock: commit_lock_acquired.duration_since(scan_finished),
                commit_verify: root_plan_started.duration_since(commit_lock_acquired),
                wallet_clone: apply_roots_started.duration_since(clone_started),
                root_plan,
                apply_roots: apply_roots_finished.duration_since(apply_roots_started),
                journal: scan_started.duration_since(journal_started),
                scan: scan_finished.duration_since(scan_started) + scanned_at.duration_since(apply_roots_finished),
                enhance: Duration::ZERO,
            };
            let batch = journal_data.map_or(PreparedSyncBatch::Scanned { rewound: false }, PreparedSyncBatch::Journal);
            Ok(Some((batch, timing, next_prefetch, range)))
        }
        .await;
        match result {
            Ok(Some((batch, timing, next_prefetch, range))) => {
                session.refresh_after_history = true;
                session.prefetch = next_prefetch;
                if let Some(t) = timings {
                    *t = timing.benchmark_stages();
                }
                timing.log(timing_path, &range, started);
                Ok(Some(batch))
            }
            Ok(None) => Ok(None),
            Err(Error::HistoryQueryStale) => Err(Error::HistoryQueryStale),
            Err(error) => {
                tracing::warn!(elapsed_ms = started.elapsed().as_millis() as u64, "Ending historical CDN scan: {error}");
                session.disabled = true;
                session.refresh_after_history = true;
                Ok(None)
            }
        }
    }

    pub async fn sync(&self) -> Result<(), Error>
    where
        W: WalletChainRevision,
        T: 'static,
    {
        let mut refresh = true;
        loop {
            match self.sync_batch(None, false, refresh, SyncMode::Full).await? {
                PreparedSyncBatch::Complete => return Ok(()),
                PreparedSyncBatch::Scanned { rewound } => refresh = rewound,
                _ => unreachable!("A non-journal batch can only finish or scan blocks"),
            }
        }
    }

    /// Runs one synchronization batch and reports whether it processed any blocks.
    pub async fn sync_next_batch(&self, batch_size: Option<u32>) -> Result<bool, Error>
    where
        W: WalletChainRevision,
        T: 'static,
    {
        Ok(matches!(
            self.sync_batch(batch_size, false, true, SyncMode::Batch).await?,
            PreparedSyncBatch::Scanned { .. }
        ))
    }

    pub async fn sync_next_batch_optimized(&self, batch_size: Option<u32>) -> Result<bool, Error>
    where
        W: WalletChainRevision,
        T: 'static,
    {
        Ok(matches!(
            self.sync_batch(batch_size, true, true, SyncMode::Batch).await?,
            PreparedSyncBatch::Scanned { .. }
        ))
    }

    async fn sync_batch(&self, batch_size: Option<u32>, optimized: bool, refresh: bool, mode: SyncMode) -> Result<PreparedSyncBatch, Error>
    where
        W: WalletChainRevision,
        T: 'static,
    {
        self.prepare_sync_batch_impl(
            batch_size,
            optimized,
            refresh,
            mode,
            None,
            #[cfg(target_arch = "wasm32")]
            None,
        )
        .await
    }

    // The check and mutation must use the same guard: checking before acquiring
    // the write lock would leave a race with a concurrent chain rewind.
    async fn checked_history_write(&self, revision: &W::Revision, operation: &'static str) -> Result<SyncLockGuard<tokio::sync::RwLockWriteGuard<'_, W>>, Error>
    where
        W: WalletChainRevision,
    {
        let timing = SyncLockWait::new("wallet_db", "write", operation);
        let db = timing.acquired(self.db.write().await);
        ensure_chain_revision(&*db, revision)?;
        Ok(db)
    }

    async fn get_transaction_with_fallback(&self, filter: service::TxFilter, prefer_zero_indexer: bool) -> Result<service::RawTransaction, tonic::Status> {
        let get_from_lightwalletd = |filter: service::TxFilter| async move {
            self.with_lightwalletd(async |mut client, _, _| {
                match tokio_with_wasm::alias::time::timeout(self.chain_data_timeout(), client.get_transaction(filter.clone())).await {
                    Ok(result) => Ok(result?.into_inner()),
                    Err(_) => Err(transaction_lookup_timed_out().into()),
                }
            })
            .await
            .map_err(lightwalletd_status)
        };
        if prefer_zero_indexer && !self.zero_indexer_clients.is_empty() {
            let clients = &self.zero_indexer_clients;
            get_from_zero_indexers_with_fallback(
                clients.len(),
                filter,
                self.zero_indexer_send_timeout,
                |index, filter| {
                    let mut client = clients[index].clone();
                    async move { client.get_transaction(filter).await.map(tonic::Response::into_inner) }
                },
                get_from_lightwalletd,
            )
            .await
        } else {
            get_from_lightwalletd(filter).await
        }
    }

    /// Applies the response to one transaction request.
    ///
    /// A failure is classified before it reaches the caller: only [`RequestFailure::Stale`]
    /// invalidates the batch the request came from, because every other failure is about this
    /// transaction's own data and leaves its request queued for a later attempt.
    async fn apply_transaction_request(
        &self,
        requested_txid: TxId,
        needs_enhancement: bool,
        revision: &W::Revision,
        response: Result<service::RawTransaction, tonic::Status>,
    ) -> Result<RequestOutcome, RequestFailure>
    where
        W: WalletChainRevision,
    {
        let mut db = self
            .checked_history_write(revision, "apply_transaction_request")
            .await
            .map_err(|error| match error {
                // The chain moved underneath the snapshot: nothing in this batch can be trusted.
                Error::HistoryQueryStale => RequestFailure::Stale,
                // The wallet could not even be opened for writing.
                other => RequestFailure::fatal(other),
            })?;
        let raw = match response {
            Ok(raw) => raw,
            Err(status) if status.code() == tonic::Code::NotFound => {
                // The chain data source cannot provide this transaction. Recording the answer ends
                // enhancement, which is right for a transaction no wallet observation vouches for.
                // For one the wallet has seen mined, the backend keeps the mined status instead:
                // the transaction must exist, so the answer describes the server's lagging view and
                // the request is retried rather than dropped.
                if let Err(error) = db.set_transaction_status(requested_txid, TransactionStatus::TxidNotRecognized) {
                    let error = Error::from(error);
                    // A transaction the wallet never recorded has no status to write. The answer
                    // still settles the request, and a caller asking by hand is told the
                    // transaction was not found rather than shown a local bookkeeping error.
                    if !matches!(&error, Error::MemoryClient(zcash_client_memory::Error::TransactionNotFound(_))) {
                        // Any other failure may have written part of the status, so the caller
                        // must not be told the sync completed.
                        return Err(RequestFailure::fatal(error));
                    }
                }
                let still_pending = db
                    .transaction_data_requests()
                    .map_err(RequestFailure::fatal)?
                    .into_iter()
                    .any(|request| matches!(request, TransactionDataRequest::Enhancement(id) if id == requested_txid));
                if still_pending {
                    return Err(RequestFailure::deferred(
                        EnhancementFailureKind::Fetch,
                        Error::Generic(format!(
                            "The chain data source cannot provide transaction {requested_txid}, which the wallet has seen mined"
                        )),
                    ));
                }
                return Ok(RequestOutcome::NotFound);
            }
            Err(status) => return Err(RequestFailure::deferred(EnhancementFailureKind::Fetch, status)),
        };

        let status =
            transaction_status_from_raw_height(requested_txid, raw.height).map_err(|error| RequestFailure::deferred(EnhancementFailureKind::Decode, error))?;
        if !needs_enhancement {
            // A status write is this request's only effect, and it can fail part-way through.
            db.set_transaction_status(requested_txid, status).map_err(RequestFailure::fatal)?;
            return Ok(RequestOutcome::Applied);
        }

        let mined_height = match status {
            TransactionStatus::Mined(height) => Some(height),
            TransactionStatus::NotInMainChain => None,
            TransactionStatus::TxidNotRecognized => unreachable!(),
        };
        let parse_height = match mined_height {
            Some(height) => height,
            None => db
                .chain_height()
                .map_err(|error| RequestFailure::deferred(EnhancementFailureKind::Decode, error))?
                .map(|height| height + 1)
                .or_else(|| self.network.activation_height(NetworkUpgrade::Sapling))
                .ok_or_else(|| {
                    RequestFailure::deferred(
                        EnhancementFailureKind::Decode,
                        Error::Generic(format!("Unable to determine consensus branch for transaction {requested_txid}")),
                    )
                })?,
        };
        let tx = zcash_primitives::transaction::Transaction::read(raw.data.as_slice(), BranchId::for_height(&self.network, parse_height))
            .map_err(|error| RequestFailure::deferred(EnhancementFailureKind::Decode, error))?;
        if tx.txid() != requested_txid {
            return Err(RequestFailure::deferred(
                EnhancementFailureKind::Decode,
                Error::Generic(format!("Transaction data mismatch: requested {requested_txid}, received {}", tx.txid())),
            ));
        }

        // Storing is not atomic in this backend: the transaction row and its status are written
        // before the outputs are. A failure here therefore leaves a partial update, which must be
        // reported rather than deferred, so that no caller builds on a half-applied transaction.
        decrypt_and_store_transaction(&self.network, &mut *db, &tx, mined_height).map_err(RequestFailure::fatal)?;
        Ok(RequestOutcome::Applied)
    }

    /// Fetches the raw data for a request, retrying once when the transport itself failed.
    ///
    /// A single failed round-trip is not evidence that the transaction cannot be enhanced, and
    /// deferring the request for it would cost a whole sync cycle.
    async fn fetch_transaction_for_request(&self, requested_txid: TxId, needs_enhancement: bool) -> Result<service::RawTransaction, tonic::Status> {
        let prefer_zero_indexer = if needs_enhancement {
            false
        } else {
            let db = self.sync_db_read("inspect_transaction_request").await;
            matches!(db.get_transaction(requested_txid), Ok(Some(tx)) if requires_zero_indexer(&tx))
        };
        let filter = || service::TxFilter {
            block: None,
            index: 0,
            hash: requested_txid.as_ref().to_vec(),
        };
        match self.get_transaction_with_fallback(filter(), prefer_zero_indexer).await {
            Err(error) if self.lightwalletd_fallback.is_none() && is_retryable_transport_error(&error) => {
                tracing::warn!("Retrying transaction fetch for {requested_txid} after transport error: {error}");
                self.get_transaction_with_fallback(filter(), prefer_zero_indexer).await
            }
            other => other,
        }
    }

    pub(crate) async fn process_pending_transaction_requests(&self) -> Result<(), Error>
    where
        W: WalletChainRevision,
    {
        // Snapshot requests and their chain revision together. Never keep a
        // database guard across an RPC or stream await. Each reply is checked
        // under its write guard so a rewind cannot be undone by an old reply.
        let (revision, transaction_requests) = {
            let db = self.sync_db_read("read_transaction_requests").await;
            let requests = db.transaction_data_requests()?.into_iter().fold(BTreeMap::new(), |mut requests, request| {
                match request {
                    TransactionDataRequest::GetStatus(txid) => {
                        requests.entry(txid).or_insert(false);
                    }
                    TransactionDataRequest::Enhancement(txid) => {
                        requests.insert(txid, true);
                    }
                    _ => {}
                }
                requests
            });
            (db.chain_state_revision(), requests)
        };

        // One transaction must not be able to stall the rest of the queue: a request whose data
        // the wallet cannot fetch, decode or store stays queued for a later sync, while the
        // requests after it are still handled. Only a chain that moved underneath the snapshot
        // invalidates the batch, since then no reply can be trusted.
        let transaction_started = Instant::now();
        let cycle = self.begin_request_cycle();
        let responses = futures_util::stream::iter(transaction_requests)
            .filter(|(txid, _)| {
                let backed_off = self.request_backoff_hit(*txid, cycle);
                if backed_off {
                    tracing::debug!("Leaving transaction request {txid} for a later sync");
                }
                std::future::ready(!backed_off)
            })
            .map(|(txid, needs_enhancement)| async move {
                let response = self.fetch_transaction_for_request(txid, needs_enhancement).await;
                (txid, needs_enhancement, response)
            })
            .buffered(TRANSACTION_REQUEST_CONCURRENCY);
        futures_util::pin_mut!(responses);
        while let Some((requested_txid, needs_enhancement, response)) = responses.next().await {
            match self.apply_transaction_request(requested_txid, needs_enhancement, &revision, response).await {
                Ok(_) => {
                    if needs_enhancement {
                        self.clear_enhancement_failure(requested_txid);
                    }
                }
                Err(RequestFailure::Stale) => return Err(Error::HistoryQueryStale),
                Err(RequestFailure::Fatal(error)) => return Err(error),
                Err(RequestFailure::Deferred { kind, error }) => {
                    tracing::warn!("Deferring transaction request {requested_txid}: {error}");
                    // A status query that keeps failing is spaced out like any other request; only
                    // enhancement failures are reported, since that is what leaves a transaction
                    // short of data.
                    self.record_enhancement_failure(requested_txid, kind);
                }
            }
        }
        log_sync_stage("transaction_requests", "transaction_status_and_data", transaction_started, "success", None);
        if self.transparent_history_mode == TransparentHistoryMode::Background {
            return Ok(());
        }

        let started = Instant::now();
        let result = self.process_transparent_history(&revision, None, &AtomicBool::new(false)).await;
        let outcome = match &result {
            Ok(result) if result.state == TransparentHistoryState::Drained => "success",
            Ok(_) => "deferred",
            Err(_) => "error",
        };
        log_sync_stage("transaction_requests", "transparent_history", started, outcome, result.as_ref().err());
        result.map(|_| ())
    }

    #[cfg(any(test, target_arch = "wasm32"))]
    pub(crate) async fn process_transparent_history_slice(
        &self,
        budget: Duration,
        #[cfg(target_arch = "wasm32")] signal: &web_sys::AbortSignal,
    ) -> Result<TransparentHistorySliceResult, Error>
    where
        W: WalletChainRevision,
    {
        use TransparentHistoryState::*;
        if self.transparent_history_mode != TransparentHistoryMode::Background {
            return Err(Error::Generic("Background transparent history mode must be enabled".into()));
        }
        if budget.is_zero() {
            return Err(Error::Generic("Transparent history budget must be positive".into()));
        }
        let Ok(_guard) = self.transparent_history_lock.try_lock() else {
            return Ok(TransparentHistorySliceResult::pending(Busy, None));
        };
        let started = Instant::now();
        let wallet_changed = AtomicBool::new(false);
        let result = await_sync_stage(
            async {
                let revision = self.sync_db_read("read_address_history_revision").await.chain_state_revision();
                self.process_transparent_history(&revision, Some(budget), &wallet_changed).await
            },
            #[cfg(target_arch = "wasm32")]
            Some(signal),
        )
        .await;
        let mut result = match result {
            Ok(Some(result)) => result,
            Ok(None) => TransparentHistorySliceResult::pending(Cancelled, None),
            Err(Error::HistoryQueryStale) => TransparentHistorySliceResult::pending(Retry, Some(TRANSPARENT_HISTORY_RETRY_DELAY_MS)),
            Err(error) => {
                log_sync_stage("transparent_history", "background_slice", started, "error", Some(&error));
                return Err(error);
            }
        };
        result.wallet_changed = wallet_changed.load(Ordering::Relaxed);
        tracing::info!(
            target: "zcash_sync_timing",
            state = ?result.state,
            pending = result.pending,
            wallet_changed = result.wallet_changed,
            budget_ms = budget.as_millis() as u64,
            elapsed_ms = started.elapsed().as_millis() as u64,
            "[SYNC TRANSPARENT HISTORY SLICE]"
        );
        Ok(result)
    }

    async fn process_transparent_history(
        &self,
        revision: &W::Revision,
        dispatch_budget: Option<Duration>,
        wallet_changed: &AtomicBool,
    ) -> Result<TransparentHistorySliceResult, Error>
    where
        W: WalletChainRevision,
    {
        let started = Instant::now();
        let budget_expired = || dispatch_budget.is_some_and(|budget| started.elapsed() >= budget);
        // Processing change history can discover another recovery window.
        let mut completed_address_requests = BTreeSet::new();
        // This limits one invocation, not the account's address space. A peer
        // must not be able to grow the recovery window indefinitely in one call.
        // On exhaustion, retry with this same wallet instance to retain progress;
        // reloading an older snapshot also restores its older recovery cursors.
        let mut remaining_address_requests = 4096;
        loop {
            let planning_started = Instant::now();
            let (chain_tip, address_requests, history_kinds) = {
                let db = self.sync_db_read("plan_address_history").await;
                ensure_chain_revision(&*db, revision)?;
                let (requests, history_kinds) = db.transaction_data_requests_with_history_kinds()?;
                let requests = requests
                    .into_iter()
                    .filter_map(|request| match request {
                        TransactionDataRequest::TransactionsInvolvingAddress(request) => Some(request),
                        _ => None,
                    })
                    .filter(|request| !completed_address_requests.contains(request))
                    .collect::<BTreeSet<_>>();
                (db.chain_height()?, requests, history_kinds)
            };

            // Run only the first due range for each address in this round.
            let mut scheduled_addresses = BTreeSet::new();
            let mut due = Vec::new();
            let mut demand = BTreeMap::new();
            let mut deferred_change_addresses = 0;
            let pending = !address_requests.is_empty();
            let mut next_eligible_height = None;
            let mut retry_after_ms = None;
            for request in address_requests {
                if let Some(at) = request.request_at().filter(|at| !transaction_request_is_due(Some(*at))) {
                    let delay = (time::OffsetDateTime::from(at) - time::OffsetDateTime::now_utc()).whole_milliseconds();
                    let delay_ms = delay.clamp(1, u32::MAX.into()) as u32;
                    retry_after_ms = Some(retry_after_ms.map_or(delay_ms, |ms: u32| ms.min(delay_ms)));
                    continue;
                }
                let tip = chain_tip.ok_or_else(|| Error::Generic("Unable to process transparent transaction request without chain height".to_owned()))?;
                let start = request.block_range_start();
                let end = request.block_range_end().unwrap_or(tip + 1).min(tip + 1);
                if start > tip {
                    let height = u32::from(start);
                    next_eligible_height = Some(next_eligible_height.map_or(height, |previous: u32| previous.min(height)));
                }
                if start < end && scheduled_addresses.insert(request.address()) {
                    let blocks = u32::from(end) - u32::from(start);
                    let kind = history_kinds.get(&request.address()).copied();
                    let kind_for_log = if kind == Some(TransparentHistoryRequestKind::RecurringChangeDiscovery) {
                        if blocks < RECURRING_CHANGE_DISCOVERY_INTERVAL {
                            let height = u32::from(start).saturating_add(RECURRING_CHANGE_DISCOVERY_INTERVAL - 1);
                            next_eligible_height = Some(next_eligible_height.map_or(height, |previous| previous.min(height)));
                            deferred_change_addresses += 1;
                            continue;
                        }
                        Some(TransparentHistoryRequestKind::ChangeDiscovery)
                    } else {
                        kind
                    };
                    let (addresses, from, through, address_blocks) = demand.entry(kind_for_log).or_insert((0, start, end, 0u64));
                    *addresses += 1;
                    *from = (*from).min(start);
                    *through = (*through).max(end);
                    *address_blocks += u64::from(blocks);
                    due.push((kind, request, start..end));
                }
            }

            if !due.is_empty() || deferred_change_addresses > 0 {
                tracing::info!(
                    target: "zcash_sync_timing",
                    due_addresses = due.len(),
                    deferred_change_addresses,
                    change_discovery_interval_blocks = RECURRING_CHANGE_DISCOVERY_INTERVAL,
                    concurrency = self.transparent_history_concurrency,
                    planning_ms = planning_started.elapsed().as_millis() as u64,
                    remaining_budget = remaining_address_requests,
                    "[SYNC TRANSPARENT HISTORY PLAN]"
                );
            }
            if due.is_empty() {
                return Ok(TransparentHistorySliceResult {
                    state: TransparentHistoryState::Drained,
                    pending,
                    wallet_changed: false,
                    next_eligible_height,
                    retry_after_ms,
                });
            }
            if dispatch_budget.is_some() && (budget_expired() || remaining_address_requests == 0) {
                return Ok(TransparentHistorySliceResult::pending(TransparentHistoryState::More, None));
            }
            for (kind, (addresses, from, end, address_blocks)) in demand {
                let kind = match kind {
                    Some(TransparentHistoryRequestKind::ChangeDiscovery | TransparentHistoryRequestKind::RecurringChangeDiscovery) => "change_discovery",
                    Some(TransparentHistoryRequestKind::SpendCheck) => "spend_check",
                    Some(TransparentHistoryRequestKind::ChangeAndSpend) => "change_and_spend",
                    None => "other",
                };
                tracing::info!(
                    target: "zcash_sync_timing",
                    kind,
                    addresses,
                    from_height = u32::from(from),
                    end_height_exclusive = u32::from(end),
                    address_blocks,
                    "[SYNC TRANSPARENT HISTORY DEMAND]"
                );
            }
            due.sort_by_key(|(kind, _, _)| match kind {
                Some(TransparentHistoryRequestKind::SpendCheck | TransparentHistoryRequestKind::ChangeAndSpend) => 0,
                Some(TransparentHistoryRequestKind::RecurringChangeDiscovery) if dispatch_budget.is_some() => 2,
                _ => 1,
            });

            let retry_after = std::sync::atomic::AtomicU32::new(0);
            let address_limit = if dispatch_budget.is_some() { remaining_address_requests } else { usize::MAX };
            let replies = futures_util::stream::iter(due)
                .take(address_limit)
                .take_while(|_| std::future::ready(retry_after.load(Ordering::Relaxed) == 0 && !budget_expired()))
                .map(|(_, request, range)| {
                    let budget = consume_transparent_history_budget(&mut remaining_address_requests);
                    async move {
                        budget?;
                        let as_of_height = range.end - 1;
                        self.fetch_transparent_address_history(request.address(), range, revision, wallet_changed)
                            .await?;
                        Ok((request, as_of_height))
                    }
                })
                .buffer_unordered(self.transparent_history_concurrency);

            futures_util::pin_mut!(replies);
            while let Some(result) = replies.next().await {
                match result {
                    Ok((request, as_of_height)) => {
                        let started = Instant::now();
                        let mut db = self.checked_history_write(revision, "advance_address_history").await?;
                        let updated = db.notify_address_checked(request.clone(), as_of_height).map_err(Error::from);
                        drop(db);
                        log_sync_stage(
                            "transparent_history",
                            "advance_cursor",
                            started,
                            if updated.is_ok() { "success" } else { "error" },
                            updated.as_ref().err(),
                        );
                        updated?;
                        wallet_changed.store(true, Ordering::Relaxed);
                        completed_address_requests.insert(request);
                    }
                    Err(Error::Grpc(status))
                        if status.code() == tonic::Code::DeadlineExceeded || (dispatch_budget.is_some() && lightwalletd_can_retry(&status)) =>
                    {
                        // Drain the other in-flight streams before retrying the unfinished ranges.
                        let delay = if status.code() == tonic::Code::DeadlineExceeded {
                            TRANSPARENT_HISTORY_ENDPOINT_COOLDOWN.as_millis() as u32
                        } else {
                            TRANSPARENT_HISTORY_RETRY_DELAY_MS
                        };
                        if retry_after.fetch_max(delay, Ordering::Relaxed) == 0 {
                            tracing::warn!(code = ?status.code(), "Deferring remaining transparent history requests");
                        }
                    }
                    Err(error) => return Err(error),
                }
            }
            let retry_ms = retry_after.load(Ordering::Relaxed);
            if retry_ms > 0 {
                return Ok(TransparentHistorySliceResult::pending(TransparentHistoryState::Retry, Some(retry_ms)));
            }
        }
    }

    async fn fetch_transparent_address_history(
        &self,
        address: TransparentAddress,
        range: Range<BlockHeight>,
        revision: &W::Revision,
        wallet_changed: &AtomicBool,
    ) -> Result<(), Error>
    where
        W: WalletChainRevision,
    {
        let filter = service::TransparentAddressBlockFilter {
            address: address.encode(&self.network),
            range: Some(service::BlockRange {
                start: Some(service::BlockId {
                    height: range.start.into(),
                    hash: vec![],
                }),
                end: Some(service::BlockId {
                    height: u64::from(range.end) - 1,
                    hash: vec![],
                }),
                pool_types: vec![],
            }),
        };
        let attempt = async |client, endpoint_index| {
            let mut timing = TransparentHistoryTiming::new(range.clone(), endpoint_index);
            let result = self
                .read_transparent_address_history(client, filter.clone(), revision, &mut timing, wallet_changed)
                .await;
            timing.finish(&result);
            result
        };
        let Some(fallback) = &self.lightwalletd_fallback else {
            return attempt(self.client.clone(), 0).await;
        };
        let preferred = fallback
            .transparent_history_preferred
            .lock()
            .unwrap()
            .filter(|(_, expires_at)| *expires_at > Instant::now())
            .map_or_else(|| fallback.preferred.load(Ordering::Relaxed), |(index, _)| index);
        let order = std::iter::once(preferred).chain((0..=fallback.clients.len()).filter(|index| *index != preferred));
        let mut last_error = None;
        for index in order {
            let endpoint = &fallback.transparent_history[index];
            if endpoint.cooldown_until.lock().unwrap().is_some_and(|until| until > Instant::now()) {
                continue;
            }
            let client = if index == 0 {
                self.client.clone()
            } else {
                let client = fallback.clients[index - 1].clone();
                if !self.transparent_history_network_matches(endpoint, client.clone()).await {
                    continue;
                }
                client
            };
            match log_lightwalletd_failure(attempt(client, index)).await {
                Ok(()) => {
                    // A completed stream is a better signal for this RPC than a response to a
                    // different method. An older in-flight success must not undo a cooldown.
                    let cooldown = endpoint.cooldown_until.lock().unwrap();
                    let now = Instant::now();
                    if cooldown.is_none_or(|until| until <= now) {
                        *fallback.transparent_history_preferred.lock().unwrap() = Some((index, now + TRANSPARENT_HISTORY_PREFERENCE_TTL));
                    }
                    return Ok(());
                }
                Err(Error::Grpc(status)) if lightwalletd_can_retry(&status) => {
                    if status.code() == tonic::Code::DeadlineExceeded {
                        *endpoint.cooldown_until.lock().unwrap() = Some(Instant::now() + TRANSPARENT_HISTORY_ENDPOINT_COOLDOWN);
                        tracing::info!(
                            target: "zcash_sync_timing",
                            endpoint_index = index,
                            cooldown_ms = TRANSPARENT_HISTORY_ENDPOINT_COOLDOWN.as_millis() as u64,
                            "[SYNC TRANSPARENT HISTORY COOLDOWN]"
                        );
                    }
                    last_error = Some(status);
                }
                result => return result,
            }
        }
        Err(last_error
            .unwrap_or_else(|| tonic::Status::deadline_exceeded("No eligible Lightwalletd endpoint for transparent history"))
            .into())
    }

    async fn read_transparent_address_history(
        &self,
        mut client: CompactTxStreamerClient<T>,
        filter: service::TransparentAddressBlockFilter,
        revision: &W::Revision,
        timing: &mut TransparentHistoryTiming,
        wallet_changed: &AtomicBool,
    ) -> Result<(), Error>
    where
        W: WalletChainRevision,
    {
        let response = tokio_with_wasm::alias::time::timeout(self.chain_data_timeout(), client.get_taddress_txids(filter)).await;
        timing.open = timing.started.elapsed();
        let mut transactions = response.map_err(|_| chain_data_call_timed_out("transparent history"))??.into_inner();
        let idle_timeout = self
            .lightwalletd_timeouts
            .map_or(self.zero_indexer_send_timeout, |timeouts| timeouts.stream_idle);
        loop {
            let started = Instant::now();
            let item = tokio_with_wasm::alias::time::timeout(idle_timeout, transactions.try_next()).await;
            timing.read += started.elapsed();
            let Some(raw) = item.map_err(|_| chain_data_call_timed_out("the transparent history stream"))?? else {
                return Ok(());
            };
            timing.transactions += 1;

            let started = Instant::now();
            let decoded = (|| -> Result<_, Error> {
                if matches!(raw.height, 0 | u64::MAX) {
                    return Err(Error::Generic(format!(
                        "Transparent transaction query returned unmined transaction at height {}",
                        raw.height
                    )));
                }
                let mined_height = BlockHeight::from_u32(
                    u32::try_from(raw.height)
                        .map_err(|_| Error::Generic(format!("Invalid mined height {} returned for transparent transaction", raw.height)))?,
                );
                let tx = Transaction::read(raw.data.as_slice(), BranchId::for_height(&self.network, mined_height))?;
                Ok((mined_height, tx))
            })();
            timing.decode += started.elapsed();

            let started = Instant::now();
            let locked = self.checked_history_write(revision, "store_address_history_transaction").await;
            timing.lock_wait += started.elapsed();
            let mut db = locked?;
            let (mined_height, tx) = decoded?;
            let started = Instant::now();
            let applied = decrypt_and_store_transaction(&self.network, &mut *db, &tx, Some(mined_height));
            timing.apply += started.elapsed();
            applied?;
            wallet_changed.store(true, Ordering::Relaxed);
        }
    }

    /// Fills pending scan ranges within `start..end` and commits them together on success.
    pub async fn rescan_range(&self, start: BlockHeight, end: BlockHeight) -> Result<(), Error>
    where
        W: WalletChainRevision + Clone,
    {
        let (bounds, revision, ranges, chain_tip) = {
            let db = self.sync_db_read("plan_rescan").await;
            let birthday = db
                .get_wallet_birthday()?
                .ok_or_else(|| Error::Generic("Range sync needs an account".to_owned()))?;
            let chain_tip = db
                .chain_height()?
                .ok_or_else(|| Error::Generic("Sync the wallet once before requesting a range".to_owned()))?;
            let bounds = start.max(birthday)..end.min(chain_tip + 1);
            let ranges = Self::pending_ranges_with_successors(&*db, &bounds)?;
            (bounds, db.chain_state_revision(), ranges, chain_tip)
        };
        if ranges.is_empty() {
            return Ok(());
        }

        let mut block_source = self.block_source();
        let mut downloaded = Vec::new();
        for (range, successor_hash) in &ranges {
            let mut chunk_start = range.start;
            while chunk_start < range.end {
                let chunk_end = chunk_start + (range.end - chunk_start).min(RESCAN_CHUNK_BLOCKS);
                let anchor_height = chunk_start - 1;
                let expected_successor = successor_hash.filter(|_| chunk_end == range.end);
                let download_end = chunk_end + u32::from(expected_successor.is_some());
                let historical = self.download_historical_rescan(chunk_start, download_end, chain_tip).await?;
                let (chain_state, mut blocks, roots) = if let Some((state, blocks, roots)) = historical {
                    (state, blocks, Some(roots))
                } else {
                    let (state, blocks) = self
                        .with_lightwalletd(async |mut client, _, _| {
                            let chain_state = self.fetch_chain_state(&mut client, anchor_height).await?;
                            if chain_state.block_height() != anchor_height {
                                return Err(Error::Generic(format!(
                                    "Expected tree state at {anchor_height}, received {}",
                                    chain_state.block_height()
                                )));
                            }

                            // A stored successor anchors the other side of a gap. Fetch it for verification
                            // and exclude it from the scan.
                            let request = service::BlockRange {
                                start: Some(service::BlockId {
                                    height: chunk_start.into(),
                                    hash: vec![],
                                }),
                                end: Some(service::BlockId {
                                    height: u64::from(download_end) - 1,
                                    hash: vec![],
                                }),
                                pool_types: vec![],
                            };
                            let blocks = block_source.get_block_range(&mut client, request, Some(chain_state.block_hash())).await?;
                            validate_sequence(&blocks, chunk_start.into(), download_end.into(), Some(chain_state.block_hash()))
                                .map_err(|e| Error::Generic(format!("Invalid block range: {e}")))?;
                            Ok((chain_state, blocks))
                        })
                        .await?;
                    (state, blocks, None)
                };
                if let Some(expected_hash) = expected_successor
                    && blocks.pop().is_none_or(|block| block.hash() != expected_hash)
                {
                    return Err(Error::Generic(format!("Downloaded range does not match the stored block at {chunk_end}")));
                }
                downloaded.push((chunk_start..chunk_end, chain_state, blocks, roots));
                chunk_start = chunk_end;
            }
        }

        let mut db = self.checked_history_write(&revision, "commit_rescan").await?;
        if Self::pending_ranges_with_successors(&*db, &bounds)? != ranges {
            return Err(Error::HistoryQueryStale);
        }

        // The scanner can write before reporting a tree or storage error. Stage the changes on
        // the current wallet under the write lock so concurrent wallet updates are preserved.
        let mut staged = db.clone();
        for (chunk, chain_state, blocks, roots) in downloaded {
            if let Some(roots) = roots {
                roots.apply(&mut staged).map_err(historical_data_error)?;
            }
            if staged
                .block_metadata(chain_state.block_height())?
                .is_some_and(|anchor| anchor.block_hash() != chain_state.block_hash())
            {
                return Err(Error::Generic(format!(
                    "Downloaded range does not match the stored block at {}",
                    chain_state.block_height()
                )));
            }
            for block in &blocks {
                if staged.block_metadata(block.height())?.is_some_and(|stored| stored.block_hash() != block.hash()) {
                    return Err(Error::Generic(format!(
                        "Downloaded block does not match the stored block at {}",
                        block.height()
                    )));
                }
            }
            let block_count = blocks.len();
            let cache = MemBlockCache::new();
            cache.insert(blocks).await.map_err(|e| Error::Generic(format!("{e}")))?;
            let scanned = zcash_client_backend::data_api::chain::scan_cached_blocks(&self.network, &cache, &mut staged, chunk.start, &chain_state, block_count)
                .map_err(|e| Error::Generic(format!("Scan error: {e}")))?;
            if scanned.scanned_range() != chunk {
                return Err(Error::Generic(format!("Could not scan the full range {}..{}", chunk.start, chunk.end)));
            }
        }
        *db = staged;
        Ok(())
    }

    async fn download_historical_rescan(
        &self,
        start: BlockHeight,
        end: BlockHeight,
        tip: BlockHeight,
    ) -> Result<
        Option<(
            zcash_client_backend::data_api::chain::ChainState,
            Vec<zcash_client_backend::proto::compact_formats::CompactBlock>,
            HistoricalRoots,
        )>,
        Error,
    > {
        let Some((config, history)) = self.history_config() else {
            return Ok(None);
        };
        let mut session = SyncLockWait::new("cdn_session", "mutex", "download_historical_rescan").acquired(history.lock().await);
        session.prefetch = None;
        if !self.load_historical_source(config, &mut session).await {
            return Ok(None);
        }
        let source = session.source.as_mut().expect("history source was initialized");
        if source.coverage_end(start).is_none_or(|coverage| coverage < end) {
            return Ok(None);
        }
        let result = async {
            source.load_roots().await.map_err(historical_data_error)?;
            let roots = source
                .roots(&*self.sync_db_read("read_rescan_roots").await, tip)
                .map_err(historical_data_error)?;
            let (tree, blocks, _) = source.download(start..end, None, None).await.map_err(historical_data_error)?;
            let state = tree.to_chain_state()?;
            source.set_predecessor(
                FrontierUpdate::new(&tree, &blocks)
                    .and_then(FrontierUpdate::finish)
                    .map_err(historical_data_error)?,
            );
            Ok::<_, Error>((state, blocks, roots))
        }
        .await;
        match result {
            Ok(batch) => Ok(Some(batch)),
            Err(error) => {
                tracing::warn!("Ending historical CDN range download: {error}");
                session.disabled = true;
                Ok(None)
            }
        }
    }

    fn pending_ranges_with_successors(db: &W, bounds: &Range<BlockHeight>) -> Result<Vec<(Range<BlockHeight>, Option<BlockHash>)>, Error> {
        let mut ranges = Vec::new();
        for pending in db.suggest_scan_ranges()? {
            let range = pending.block_range().start.max(bounds.start)..pending.block_range().end.min(bounds.end);
            if !range.is_empty() {
                let successor_hash = db.block_metadata(range.end)?.map(|block| block.block_hash());
                ranges.push((range, successor_hash));
            }
        }
        ranges.sort_unstable_by_key(|(range, _)| range.start);
        Ok(ranges)
    }

    /// Refuses to fund a transaction from transparent inputs whose address history is unread.
    ///
    /// A transparent output spent in an unread part of its address's history still looks unspent
    /// to the wallet, so selecting it produces a transaction the network rejects. The answer comes
    /// from the database rather than from this instance, so it holds for every handle on the same
    /// wallet and survives a snapshot restore. Only the addresses this transaction draws on are
    /// consulted: another account's unread history has no bearing on these inputs.
    fn ensure_transparent_addresses_checked(&self, db: &W, addresses: &[TransparentAddress]) -> Result<(), Error> {
        if addresses.is_empty() {
            return Ok(());
        }
        let history_pending = db.transaction_data_requests()?.into_iter().any(|request| match request {
            TransactionDataRequest::TransactionsInvolvingAddress(request) => addresses.contains(&request.address()),
            _ => false,
        });
        if history_pending { Err(Error::TransparentHistoryIncomplete) } else { Ok(()) }
    }

    /// Applies [`Self::ensure_transparent_addresses_checked`] to the inputs a proposal selected.
    fn ensure_transparent_proposal_allowed<FeeRuleT, ProposalNoteRef>(
        &self,
        db: &W,
        proposal: &zcash_client_backend::proposal::Proposal<FeeRuleT, ProposalNoteRef>,
    ) -> Result<(), Error> {
        let selected = proposal
            .steps()
            .iter()
            .flat_map(|step| step.transparent_inputs().iter())
            .map(|input| *input.recipient_address())
            .collect::<Vec<_>>();
        self.ensure_transparent_addresses_checked(db, &selected)
    }

    /// Reports the transactions whose enhancement has not completed.
    ///
    /// The persistent request queue is the source of truth, so this list survives a snapshot
    /// restore even though the failure details recorded here do not; the next sync repopulates
    /// them. Requests are retried by this queue, not by this report.
    pub async fn sync_diagnostics(&self) -> Result<SyncDiagnostics, Error>
    where
        W: WalletChainRevision,
    {
        let requests = {
            let db = self.db.read().await;
            db.transaction_data_requests()?
        };
        let pending = requests
            .iter()
            .filter_map(|request| match request {
                TransactionDataRequest::Enhancement(txid) => Some(*txid),
                _ => None,
            })
            .collect::<BTreeSet<_>>();

        let transparent_history_incomplete = requests
            .iter()
            .any(|request| matches!(request, TransactionDataRequest::TransactionsInvolvingAddress(_)));

        let mut failures = self.lock_enhancement_failures();
        // Only what is still queued is still deferred: a request also disappears from here when it
        // was resolved through another path, such as a manual retry or a snapshot restore. Both
        // kinds count here, because both are backed off using these attempt counts.
        let pending_any = requests
            .iter()
            .filter_map(|request| match request {
                TransactionDataRequest::Enhancement(txid) | TransactionDataRequest::GetStatus(txid) => Some(*txid),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        failures.retain(|txid, _| pending_any.contains(txid));

        Ok(SyncDiagnostics {
            deferred_enhancements: pending
                .into_iter()
                .map(|txid| {
                    let failure = failures.get(&txid);
                    DeferredEnhancement {
                        txid: txid.as_hex(),
                        kind: failure.map(|failure| failure.kind),
                        attempts: failure.map_or(0, |failure| failure.attempts),
                    }
                })
                .collect(),
            transparent_history_incomplete,
        })
    }

    /// Attempts to enhance `txid` immediately and reports the outcome to the caller.
    ///
    /// This is the manual counterpart of the automatic retry a later sync performs, for a user
    /// who knows about a transaction the wallet has not picked up yet.
    pub async fn enhance_transaction(&self, txid: TxId) -> Result<(), Error>
    where
        W: WalletChainRevision,
    {
        let revision = {
            let db = self.sync_db_read("read_enhancement_revision").await;
            db.chain_state_revision()
        };
        let response = self.fetch_transaction_for_request(txid, true).await;
        match self.apply_transaction_request(txid, true, &revision, response).await {
            // A caller asking by hand is told when the transaction could not be found, rather than
            // being told the call succeeded with nothing to show for it.
            Ok(RequestOutcome::NotFound) => {
                self.clear_enhancement_failure(txid);
                Err(Error::TransactionNotFound(txid))
            }
            Ok(RequestOutcome::Applied) => {
                self.clear_enhancement_failure(txid);
                Ok(())
            }
            Err(RequestFailure::Stale) => Err(Error::HistoryQueryStale),
            Err(RequestFailure::Fatal(error)) => Err(error),
            Err(RequestFailure::Deferred { kind, error }) => {
                self.record_enhancement_failure(txid, kind);
                Err(error)
            }
        }
    }

    /// Benchmark helper: download a contiguous block range over gRPC-web and
    /// discard it (no DB write, no scan). Returns the number of blocks fetched.
    /// Used to measure raw download throughput and concurrency scaling.
    pub async fn bench_download_range(&self, start_height: u32, count: u32) -> Result<u32, Error> {
        use zcash_client_backend::proto::service;

        let range = service::BlockRange {
            start: Some(service::BlockId {
                height: start_height.into(),
                ..Default::default()
            }),
            end: Some(service::BlockId {
                height: (start_height + count - 1).into(),
                ..Default::default()
            }),
            pool_types: vec![],
        };
        let idle_timeout = self
            .lightwalletd_timeouts
            .map_or(DEFAULT_BLOCK_STREAM_IDLE_TIMEOUT, |timeouts| timeouts.stream_idle);
        self.with_lightwalletd(async |mut client, _, _| {
            let blocks = fetch_lightwalletd_chunk(&mut client, range.clone(), idle_timeout).await?;
            Ok(blocks.len() as u32)
        })
        .await
    }

    fn handle_scan_result<S, E: std::fmt::Display>(db: &mut W, scan_result: Result<S, ChainError<<W as WalletRead>::Error, E>>) -> Result<bool, Error> {
        match scan_result {
            Ok(_) => Ok(false),
            Err(ChainError::Scan(ref scan_err)) if scan_err.is_continuity_error() => {
                let rewind_height = scan_err.at_height().saturating_sub(10);
                tracing::warn!("Chain reorg detected at {}, rewinding to {}", scan_err.at_height(), rewind_height,);
                db.truncate_to_height(rewind_height)
                    .map_err(|e| Error::Generic(format!("Truncate failed: {e}")))?;
                Ok(true)
            }
            Err(e) => Err(Error::Generic(format!("Scan error: {e}"))),
        }
    }

    async fn checked_sync_range_write(
        &self,
        revision: &W::Revision,
        pending_range: &ScanRange,
        inputs: &ScanInputs<AccountId>,
        operation: &'static str,
    ) -> Result<SyncLockGuard<tokio::sync::RwLockWriteGuard<'_, W>>, Error>
    where
        W: WalletChainRevision,
    {
        let db = self.checked_history_write(revision, operation).await?;
        self.ensure_sync_range_current(&*db, pending_range, inputs)?;
        Ok(db)
    }

    fn ensure_sync_range_current(&self, db: &W, pending_range: &ScanRange, inputs: &ScanInputs<AccountId>) -> Result<(), Error> {
        if Self::next_sync_range(db)?.as_ref() != Some(pending_range) || !inputs.is_current(db, &self.network)? {
            return Err(Error::HistoryQueryStale);
        }
        Ok(())
    }

    async fn scan_sync_range(
        &self,
        cache: &MemBlockCache,
        revision: &W::Revision,
        pending_range: &ScanRange,
        range: &ScanRange,
        chain_state: &ChainState,
        optimized: bool,
    ) -> Result<bool, Error>
    where
        W: WalletChainRevision,
    {
        let inputs = {
            let db = self.sync_db_read("read_scan_inputs").await;
            ensure_chain_revision(&*db, revision)?;
            ScanInputs::read(&*db, range.block_range().start, optimized)?
        };
        let scanned = scan_blocks_from_inputs(&self.network, cache, &inputs, chain_state, range.len());

        let operation = if range.priority() == ScanPriority::Verify {
            "commit_inline_verify"
        } else {
            "commit_regular_batch"
        };
        let mut db = self.checked_sync_range_write(revision, pending_range, &inputs, operation).await?;
        let result = scanned.and_then(|scanned: ScannedBatch<AccountId>| scanned.apply(&mut *db, chain_state).map_err(ChainError::from));
        Self::handle_scan_result(&mut *db, result)
    }

    /// Prepare one journal batch. When `refresh` is false the caller must have
    /// run [`Self::sync_session_setup`] once for this catch-up session; the
    /// per-batch subtree-root / chain-tip / transparent-UTXO round-trips are then
    /// skipped, which is the dominant fixed per-batch cost.
    pub async fn prepare_sync_batch(&self, batch_size: Option<u32>, refresh: bool) -> Result<Option<Vec<u8>>, Error>
    where
        W: WalletChainRevision,
        T: 'static,
    {
        self.prepare_sync_batch_impl(
            batch_size,
            false,
            refresh,
            SyncMode::Journal,
            None,
            #[cfg(target_arch = "wasm32")]
            None,
        )
        .await
        .map(PreparedSyncBatch::into_journal)
    }

    #[cfg(target_arch = "wasm32")]
    pub(crate) async fn prepare_sync_batch_interruptible(
        &self,
        batch_size: Option<u32>,
        refresh: bool,
        signal: &web_sys::AbortSignal,
        cache: &SyncDownloadCache<W::Revision>,
    ) -> Result<PreparedSyncBatch, Error>
    where
        W: WalletChainRevision,
        T: 'static,
    {
        let interruption = sync_download::InterruptibleDownload { cache, signal };
        self.prepare_sync_batch_impl(batch_size, false, refresh, SyncMode::Journal, None, Some(interruption))
            .await
    }

    /// Run the session-level setup (subtree roots, chain tip, transparent UTXOs)
    /// once before a multi-batch catch-up. Subsequent batches can then be called
    /// with `refresh = false` to skip these fixed per-batch network round-trips.
    pub async fn sync_session_setup(&self) -> Result<(), Error>
    where
        W: WalletChainRevision,
    {
        let _sync = SyncLockWait::new("sync", "mutex", "sync_session_setup").acquired(self.sync_lock.lock().await);
        let mut historical_session = if let Some((config, history)) = self.history_config() {
            let mut session = SyncLockWait::new("cdn_session", "mutex", "setup_cdn_session").acquired(history.lock().await);
            *session = Default::default();
            if self.load_historical_source(config, &mut session).await {
                Some(session)
            } else {
                None
            }
        } else {
            None
        };
        let historical_source = historical_session.as_ref().and_then(|session| session.source.as_ref());
        let result = self
            .with_lightwalletd(async |mut client, _, _| {
                let revision = self.sync_db_read("read_setup_revision").await.chain_state_revision();
                let tip_height = time_sync_stage!("session", "chain_tip", self.fetch_chain_tip(&mut client).await)?;
                let using_history = if let Some(source) = historical_source {
                    let mut db = self.checked_history_write(&revision, "update_historical_tip").await?;
                    db.update_chain_tip(tip_height)?;
                    Self::next_sync_range(&*db)?.is_some_and(|range| source.coverage_end(range.block_range().start).is_some())
                } else {
                    false
                };
                if !using_history {
                    time_sync_stage!("session", "subtree_roots", self.refresh_roots_and_tip(&mut client, &revision, tip_height).await)?;
                }
                time_sync_stage!(
                    "session",
                    "transparent_utxos",
                    self.refresh_transparent_utxos_for_all_accounts(&mut client, &revision).await
                )?;
                Ok(using_history)
            })
            .await;
        if let Some(session) = historical_session.as_mut() {
            match result {
                Ok(using_history) => session.refresh_after_history = using_history,
                Err(_) => **session = Default::default(),
            }
        }
        result.map(|_| ())
    }

    async fn refresh_chain_tip(&self, client: &mut CompactTxStreamerClient<T>, revision: &W::Revision) -> Result<BlockHeight, Error>
    where
        W: WalletChainRevision,
    {
        let tip_height = self.fetch_chain_tip(client).await?;
        self.checked_history_write(revision, "update_chain_tip").await?.update_chain_tip(tip_height)?;
        Ok(tip_height)
    }

    async fn fetch_chain_tip(&self, client: &mut CompactTxStreamerClient<T>) -> Result<BlockHeight, Error> {
        let response = tokio_with_wasm::alias::time::timeout(self.chain_data_timeout(), client.get_latest_block(service::ChainSpec::default()))
            .await
            .map_err(|_| chain_data_call_timed_out("the chain tip"))??;
        response.get_ref().height.try_into().map_err(|_| Error::Generic("Invalid tip height".into()))
    }

    /// Optimized journal-aware batch: identical to [`prepare_sync_batch`] but uses
    /// External-only IVK scanning (with targeted Internal fallback) for contiguous
    /// forward ranges. Non-contiguous ranges fall back to full scanning internally.
    pub async fn prepare_sync_batch_optimized(&self, batch_size: Option<u32>) -> Result<Option<Vec<u8>>, Error>
    where
        W: WalletChainRevision,
        T: 'static,
    {
        self.prepare_sync_batch_impl(
            batch_size,
            true,
            true,
            SyncMode::Journal,
            None,
            #[cfg(target_arch = "wasm32")]
            None,
        )
        .await
        .map(PreparedSyncBatch::into_journal)
    }

    /// Benchmark helper: run one baseline journal batch and return per-stage
    /// timings (ms) as JSON `{"subtree","setup","download","scan"}`, or None when
    /// synced. When `refresh` is false the session-level setup is skipped (caller
    /// must have invoked `sync_session_setup` first).
    pub async fn bench_prepare_sync_batch_timed(&self, batch_size: Option<u32>, refresh: bool) -> Result<Option<String>, Error>
    where
        W: WalletChainRevision,
        T: 'static,
    {
        let mut t = [0.0f64; 4];
        let r = self
            .prepare_sync_batch_impl(
                batch_size,
                false,
                refresh,
                SyncMode::Journal,
                Some(&mut t),
                #[cfg(target_arch = "wasm32")]
                None,
            )
            .await?;
        Ok(r.into_journal().map(|_| {
            format!(
                "{{\"subtree\":{:.0},\"setup\":{:.0},\"download\":{:.0},\"scan\":{:.0}}}",
                t[0], t[1], t[2], t[3]
            )
        }))
    }

    async fn prepare_sync_batch_impl(
        &self,
        batch_size: Option<u32>,
        optimized: bool,
        refresh: bool,
        mode: SyncMode,
        mut timings: Option<&mut [f64; 4]>,
        #[cfg(target_arch = "wasm32")] interruption: Option<sync_download::InterruptibleDownload<'_, W::Revision>>,
    ) -> Result<PreparedSyncBatch, Error>
    where
        W: WalletChainRevision,
        T: 'static,
    {
        let Some(_sync) = await_sync_stage(
            async { Ok(SyncLockWait::new("sync", "mutex", "prepare_sync_batch").acquired(self.sync_lock.lock().await)) },
            #[cfg(target_arch = "wasm32")]
            interruption.as_ref().map(|context| context.signal),
        )
        .await?
        else {
            #[cfg(target_arch = "wasm32")]
            return Ok(PreparedSyncBatch::Interrupted);
            #[cfg(not(target_arch = "wasm32"))]
            unreachable!();
        };
        let mut refresh = refresh;
        if let Some((_, history)) = self.history_config() {
            // Interruptible batches can use the history byte budget while scanning both key scopes.
            let adaptive_history = optimized;
            #[cfg(target_arch = "wasm32")]
            let adaptive_history = adaptive_history || interruption.is_some();
            let history_batch_size = if adaptive_history {
                batch_size
            } else {
                Some(batch_size.unwrap_or(BATCH_SIZE))
            };
            let historical = await_sync_stage(
                self.prepare_historical_batch(history_batch_size, optimized, mode == SyncMode::Journal, timings.as_deref_mut()),
                #[cfg(target_arch = "wasm32")]
                interruption.as_ref().map(|context| context.signal),
            )
            .await?;
            match historical {
                Some(Some(batch)) => return Ok(batch),
                #[cfg(target_arch = "wasm32")]
                None => return Ok(PreparedSyncBatch::RefreshInterrupted),
                _ => {}
            }
            let timing = SyncLockWait::new("cdn_session", "mutex", "read_cdn_refresh_flag");
            refresh |= timing.acquired(history.lock().await).refresh_after_history;
        }
        let result = self
            .with_lightwalletd_interruptible(
                None,
                async |client, _endpoint, switched| {
                    let result = self
                        .prepare_sync_batch_on(
                            client,
                            #[cfg(target_arch = "wasm32")]
                            _endpoint,
                            batch_size,
                            optimized,
                            refresh || switched,
                            mode,
                            timings.as_deref_mut(),
                            #[cfg(target_arch = "wasm32")]
                            interruption.as_ref(),
                        )
                        .await;
                    #[cfg(target_arch = "wasm32")]
                    if switched && matches!(result, Ok(PreparedSyncBatch::Interrupted)) {
                        return Ok(PreparedSyncBatch::RefreshInterrupted);
                    }
                    result
                },
                #[cfg(target_arch = "wasm32")]
                interruption.as_ref().map(|context| context.signal),
            )
            .await;
        #[cfg(target_arch = "wasm32")]
        if matches!(&result, Err(Error::Grpc(status)) if status.code() == tonic::Code::Cancelled)
            && interruption.as_ref().is_some_and(|context| context.signal.aborted())
        {
            // The previous endpoint could have completed some of the refresh before failing.
            return Ok(PreparedSyncBatch::RefreshInterrupted);
        }
        if matches!(
            result,
            Ok(PreparedSyncBatch::Complete | PreparedSyncBatch::Scanned { .. } | PreparedSyncBatch::Journal(_))
        ) && let Some((_, history)) = self.history_config()
        {
            let timing = SyncLockWait::new("cdn_session", "mutex", "clear_cdn_refresh_flag");
            timing.acquired(history.lock().await).refresh_after_history = false;
        }
        result
    }

    async fn prepare_sync_batch_on(
        &self,
        mut client: CompactTxStreamerClient<T>,
        #[cfg(target_arch = "wasm32")] endpoint: usize,
        batch_size: Option<u32>,
        optimized: bool,
        refresh: bool,
        mode: SyncMode,
        timings: Option<&mut [f64; 4]>,
        #[cfg(target_arch = "wasm32")] interruption: Option<&sync_download::InterruptibleDownload<'_, W::Revision>>,
    ) -> Result<PreparedSyncBatch, Error>
    where
        W: WalletChainRevision,
        T: 'static,
    {
        #[cfg(target_arch = "wasm32")]
        let signal = interruption.as_ref().map(|context| context.signal);
        #[cfg(target_arch = "wasm32")]
        if signal.is_some_and(web_sys::AbortSignal::aborted) {
            return Ok(PreparedSyncBatch::Interrupted);
        }

        let batch_size = batch_size.unwrap_or(BATCH_SIZE);
        let mut block_source = self.block_source();

        let started = Instant::now();
        let revision = self.sync_db_read("read_regular_revision").await.chain_state_revision();

        #[cfg(target_arch = "wasm32")]
        let mut has_unjournaled_changes = refresh;

        let tip_height = if refresh {
            let tip = time_sync_stage!(
                interruptible "regular",
                "chain_tip",
                await_sync_stage(
                    self.fetch_chain_tip(&mut client),
                    #[cfg(target_arch = "wasm32")]
                    signal,
                )
                .await
            )?;
            #[cfg(target_arch = "wasm32")]
            if tip.is_none() {
                return Ok(PreparedSyncBatch::Interrupted);
            }
            tip
        } else {
            None
        };
        let roots_started = Instant::now();

        // Steps 1/2/2.5 are session-level state (subtree roots, chain tip,
        // transparent UTXOs) that do not change while replaying a bounded scan
        // window. When `refresh` is false the caller has run them once via
        // `sync_session_setup`, so we skip the per-batch network round-trips.
        if let Some(tip_height) = tip_height {
            let roots = time_sync_stage!(
                interruptible "regular",
                "subtree_roots",
                await_sync_stage(
                    self.refresh_roots_and_tip(&mut client, &revision, tip_height),
                    #[cfg(target_arch = "wasm32")]
                    signal,
                )
                .await
            )?;
            #[cfg(target_arch = "wasm32")]
            if roots.is_none() {
                return Ok(PreparedSyncBatch::RefreshInterrupted);
            }
            let _ = roots;
        }

        let roots_finished = Instant::now();

        if tip_height.is_some() {
            // Refresh transparent UTXOs against the updated tip.
            let utxos = time_sync_stage!(
                interruptible "regular",
                "transparent_utxos",
                await_sync_stage(
                    self.refresh_transparent_utxos_for_all_accounts(&mut client, &revision),
                    #[cfg(target_arch = "wasm32")]
                    signal,
                )
                .await
            )?;
            #[cfg(target_arch = "wasm32")]
            if utxos.is_none() {
                return Ok(PreparedSyncBatch::RefreshInterrupted);
            }
            let _ = utxos;
        }

        // 3. Handle verify-priority ranges inline (not journaled, they're small)
        let verify_started = Instant::now();
        let mut did_verify = false;
        {
            let db_cache = MemBlockCache::new();
            loop {
                let (revision, next_range) = {
                    let db = self.sync_db_read("plan_inline_verify").await;
                    (db.chain_state_revision(), Self::next_sync_range(&*db)?)
                };
                match next_range.as_ref() {
                    Some(scan_range) if scan_range.priority() == ScanPriority::Verify => {
                        let chain_state = await_sync_stage(
                            async {
                                let chain_state = self.fetch_chain_state(&mut client, scan_range.block_range().start - 1).await?;
                                Self::download_and_insert_blocks(&mut client, &mut block_source, &db_cache, scan_range, chain_state.block_hash()).await?;
                                Ok(chain_state)
                            },
                            #[cfg(target_arch = "wasm32")]
                            signal,
                        )
                        .await
                        .inspect_err(|error| log_sync_stage("regular", "inline_verify", verify_started, "error", Some(error)))?;
                        let Some(chain_state) = chain_state else {
                            #[cfg(target_arch = "wasm32")]
                            {
                                log_sync_stage("regular", "inline_verify", verify_started, "interrupted", None);
                                return Ok(interrupted_batch(has_unjournaled_changes));
                            }
                            #[cfg(not(target_arch = "wasm32"))]
                            unreachable!();
                        };
                        let rewound = await_sync_stage(
                            self.scan_sync_range(&db_cache, &revision, scan_range, scan_range, &chain_state, optimized),
                            #[cfg(target_arch = "wasm32")]
                            signal,
                        )
                        .await
                        .inspect_err(|error| log_sync_stage("regular", "inline_verify", verify_started, "error", Some(error)))?;
                        let Some(rewound) = rewound else {
                            #[cfg(target_arch = "wasm32")]
                            return Ok(interrupted_batch(has_unjournaled_changes));
                            #[cfg(not(target_arch = "wasm32"))]
                            unreachable!();
                        };
                        did_verify = true;
                        #[cfg(target_arch = "wasm32")]
                        if interruption.is_some() {
                            if rewound {
                                log_sync_stage("regular", "inline_verify", verify_started, "rewound", None);
                                return Ok(PreparedSyncBatch::Rewound);
                            }
                            has_unjournaled_changes = true;
                        }
                        db_cache.delete(scan_range.clone()).await.map_err(|e| Error::Generic(format!("{e}")))?;
                        if rewound {
                            continue;
                        }
                    }
                    _ => break,
                }
            }
        }
        log_sync_stage("regular", "inline_verify", verify_started, "success", None);

        // 4. Get next scan range
        let (revision, pending_range) = {
            let db = self.sync_db_read("plan_regular_batch").await;
            (db.chain_state_revision(), Self::next_sync_range(&*db)?)
        };
        let pending_range = match pending_range {
            Some(range) => range,
            None => {
                let pending = time_sync_stage!(
                    interruptible "regular",
                    "enhance",
                    await_sync_stage(
                        self.process_pending_transaction_requests(),
                        #[cfg(target_arch = "wasm32")]
                        signal,
                    )
                    .await
                )?;
                #[cfg(target_arch = "wasm32")]
                if pending.is_none() {
                    return Ok(PreparedSyncBatch::CheckpointRequired);
                }
                let _ = pending;
                return Ok(if did_verify && mode == SyncMode::Batch {
                    PreparedSyncBatch::Scanned { rewound: false }
                } else {
                    PreparedSyncBatch::Complete
                });
            }
        };

        let scan_range = pending_range
            .split_at(pending_range.block_range().start + batch_size)
            .map_or_else(|| pending_range.clone(), |(first, _)| first);
        let range = scan_range.block_range().clone();
        let fetch_started = Instant::now();
        let download = download_sync_batch(client, block_source, self.network, range.clone(), self.chain_data_timeout());
        #[cfg(target_arch = "wasm32")]
        let prepared = match interruption.as_ref() {
            Some(context) => match context.run(revision.clone(), range, endpoint, download).await? {
                Some(prepared) => prepared,
                None => {
                    return Ok(interrupted_batch(has_unjournaled_changes));
                }
            },
            None => download.await?,
        };
        #[cfg(not(target_arch = "wasm32"))]
        let prepared = download.await?;
        let SyncBatchDownload {
            tree_state: tree_state_proto,
            chain_state,
            blocks: compact_blocks,
        } = prepared;

        let journal_started = Instant::now();
        let journal_data = (mode == SyncMode::Journal)
            .then(|| encode_sync_journal(scan_range.block_range(), &tree_state_proto, &compact_blocks, None))
            .transpose()?;

        let scan_started = Instant::now();
        let db_cache = MemBlockCache::new();
        db_cache.insert(compact_blocks).await.map_err(|e| Error::Generic(format!("{e}")))?;
        let rewound = await_sync_stage(
            self.scan_sync_range(&db_cache, &revision, &pending_range, &scan_range, &chain_state, optimized),
            #[cfg(target_arch = "wasm32")]
            signal,
        )
        .await?;
        let Some(rewound) = rewound else {
            #[cfg(target_arch = "wasm32")]
            return Ok(interrupted_batch(has_unjournaled_changes));
            #[cfg(not(target_arch = "wasm32"))]
            unreachable!();
        };
        if rewound {
            #[cfg(target_arch = "wasm32")]
            if interruption.is_some() {
                return Ok(PreparedSyncBatch::Rewound);
            }
            if mode != SyncMode::Full {
                time_sync_stage!("regular", "enhance", self.process_pending_transaction_requests().await)?;
            }
            return Ok(if mode == SyncMode::Journal {
                PreparedSyncBatch::Complete
            } else {
                PreparedSyncBatch::Scanned { rewound: true }
            });
        }

        let scan_finished = Instant::now();
        if mode != SyncMode::Full {
            time_sync_stage!(
                interruptible "regular",
                "enhance",
                await_sync_stage(
                    self.process_pending_transaction_requests(),
                    #[cfg(target_arch = "wasm32")]
                    signal,
                )
                .await
            )?;
        }
        let timing = SyncBatchTiming {
            setup: roots_started.duration_since(started) + fetch_started.duration_since(roots_finished),
            subtree_roots: roots_finished.duration_since(roots_started),
            fetch: journal_started.duration_since(fetch_started),
            journal: scan_started.duration_since(journal_started),
            scan: scan_finished.duration_since(scan_started),
            enhance: scan_finished.elapsed(),
            ..Default::default()
        };
        if let Some(t) = timings {
            *t = timing.benchmark_stages();
        }
        timing.log("regular", scan_range.block_range(), started);
        Ok(journal_data.map_or(PreparedSyncBatch::Scanned { rewound: false }, PreparedSyncBatch::Journal))
    }

    /// Scan a journal entry (for recovery from base snapshot + journal).
    /// This consumes the raw journal entry bytes and applies the scan to the wallet DB.
    pub async fn scan_journal_entry(&self, journal_data: &[u8]) -> Result<bool, Error>
    where
        W: WalletChainRevision,
    {
        use prost::Message;
        use zcash_client_backend::proto::compact_formats::CompactBlock;
        use zcash_client_backend::proto::service;

        if journal_data.len() < 12 {
            return Err(Error::Generic("Journal data too short".into()));
        }

        let range_start = u32::from_le_bytes(journal_data[0..4].try_into().unwrap());
        let range_end = u32::from_le_bytes(journal_data[4..8].try_into().unwrap());
        let encoded_len = u32::from_le_bytes(journal_data[8..12].try_into().unwrap());
        let historical = encoded_len & HISTORICAL_JOURNAL_FLAG != 0;
        let ts_len = (encoded_len & !HISTORICAL_JOURNAL_FLAG) as usize;

        if journal_data.len() < 12 + ts_len {
            return Err(Error::Generic("Journal data truncated (tree state)".into()));
        }

        let tree_state_bytes = &journal_data[12..12 + ts_len];
        let mut blocks_data = &journal_data[12 + ts_len..];
        let roots = if historical {
            let (length, rest) = blocks_data
                .split_first_chunk::<4>()
                .ok_or_else(|| Error::Sync("Journal is missing historical roots".into()))?;
            let length = u32::from_le_bytes(*length) as usize;
            let (roots, remaining) = rest
                .split_at_checked(length)
                .ok_or_else(|| Error::Sync("Journal historical roots are truncated".into()))?;
            blocks_data = remaining;
            Some(HistoricalRoots::decode(roots).map_err(|error| Error::Sync(format!("Invalid journal roots: {error}")))?)
        } else {
            None
        };

        let tree_state_proto = service::TreeState::decode(tree_state_bytes).map_err(|e| Error::Generic(format!("Failed to decode TreeState: {e}")))?;
        let chain_state = tree_state_proto
            .to_chain_state()
            .map_err(|e| Error::Generic(format!("Failed to parse ChainState: {e}")))?;

        // Deserialize compact blocks
        let mut compact_blocks = Vec::new();
        let mut offset = 0;
        while offset + 4 <= blocks_data.len() {
            let block_len = u32::from_le_bytes(blocks_data[offset..offset + 4].try_into().unwrap()) as usize;
            offset += 4;
            if offset + block_len > blocks_data.len() {
                return Err(Error::Generic("Journal data truncated (block)".into()));
            }
            let cb =
                CompactBlock::decode(&blocks_data[offset..offset + block_len]).map_err(|e| Error::Generic(format!("Failed to decode CompactBlock: {e}")))?;
            compact_blocks.push(cb);
            offset += block_len;
        }

        let from_height = BlockHeight::from_u32(range_start);
        let block_count = range_end
            .checked_sub(range_start)
            .ok_or_else(|| Error::Sync("Journal has a reversed scan range".into()))? as usize;
        if historical {
            if from_height == BlockHeight::from_u32(0) || chain_state.block_height() != from_height - 1 || offset != blocks_data.len() {
                return Err(Error::Sync("Journal has an invalid historical checkpoint or block frame".into()));
            }
            validate_sequence(&compact_blocks, u64::from(range_start), u64::from(range_end), Some(chain_state.block_hash())).map_err(historical_data_error)?;
        }

        let db_cache = MemBlockCache::new();
        db_cache.insert(compact_blocks).await.map_err(|e| Error::Generic(format!("{e}")))?;

        let (revision, inputs) = {
            let db = self.sync_db_read("read_journal_inputs").await;
            (db.chain_state_revision(), ScanInputs::read(&*db, from_height, false)?)
        };
        let scanned = scan_blocks_from_inputs(&self.network, &db_cache, &inputs, &chain_state, block_count);

        let mut db = self.checked_history_write(&revision, "commit_journal").await?;
        if !inputs.is_current(&*db, &self.network)? {
            return Err(Error::HistoryQueryStale);
        }
        if let Some(roots) = roots {
            let scanned = scanned.map_err(|error: ChainError<<W as WalletRead>::Error, _>| Error::Sync(error.to_string()))?;
            if scanned.scanned_range() != (from_height..BlockHeight::from_u32(range_end)) {
                return Err(Error::Sync("Journal did not restore its full historical range".into()));
            }
            let mut staged = db
                .stage_historical_batch()
                .ok_or_else(|| Error::Sync("Wallet cannot restore historical journals".into()))?;
            roots.apply(&mut staged).map_err(historical_data_error)?;
            scanned.apply(&mut staged, &chain_state).map_err(map_put_blocks_error)?;
            *db = staged;
        } else {
            let result = scanned.and_then(|scanned| scanned.apply(&mut *db, &chain_state).map_err(ChainError::from));
            if Self::handle_scan_result(&mut *db, result)? {
                return Ok(true);
            }
        }

        // Check if more work remains
        let remaining = db.suggest_scan_ranges().map_err(|e| Error::Generic(format!("{e}")))?;
        let has_more = remaining.iter().any(|r| !r.is_empty());

        drop(db);
        if !historical {
            self.process_pending_transaction_requests().await?;
        }
        Ok(has_more)
    }

    /// Replay multiple journal entries in sequence (for recovery from base snapshot + journal).
    pub async fn replay_journal_entries(&self, entries: Vec<Vec<u8>>) -> Result<(), Error>
    where
        W: WalletChainRevision,
    {
        for (i, entry) in entries.iter().enumerate() {
            tracing::info!("Replaying journal entry {}/{}", i + 1, entries.len());
            self.scan_journal_entry(entry).await?;
        }
        Ok(())
    }

    // Internal helper: download blocks and insert into cache
    async fn download_and_insert_blocks(
        client: &mut CompactTxStreamerClient<T>,
        block_source: &mut CdnFallbackBlockSource,
        db_cache: &MemBlockCache,
        scan_range: &zcash_client_backend::data_api::scanning::ScanRange,
        expected_prev_hash: zcash_primitives::block::BlockHash,
    ) -> Result<(), Error> {
        use zcash_client_backend::proto::service;

        let mut start = service::BlockId::default();
        start.height = scan_range.block_range().start.into();
        let mut end = service::BlockId::default();
        end.height = (scan_range.block_range().end - 1).into();
        let range = service::BlockRange {
            start: Some(start),
            end: Some(end),
            pool_types: vec![],
        };
        let compact_blocks = block_source.get_block_range(client, range, Some(expected_prev_hash)).await?;
        db_cache.insert(compact_blocks).await.map_err(|e| Error::Generic(format!("{e}")))?;
        Ok(())
    }

    // Internal helper: fetch chain state at a given height
    async fn fetch_chain_state(
        &self,
        client: &mut CompactTxStreamerClient<T>,
        height: zcash_protocol::consensus::BlockHeight,
    ) -> Result<zcash_client_backend::data_api::chain::ChainState, Error> {
        fetch_tree_state(client, self.network, height, self.chain_data_timeout())
            .await?
            .to_chain_state()
            .map_err(|e| Error::Generic(format!("Failed to parse ChainState: {e}")))
    }

    async fn fetch_subtree_roots<H: zcash_primitives::merkle_tree::HashSer>(
        &self,
        client: &mut CompactTxStreamerClient<T>,
        protocol: service::ShieldedProtocol,
        start_index: u32,
        stage: &'static str,
    ) -> Result<Vec<zcash_client_backend::data_api::chain::CommitmentTreeRoot<H>>, Error> {
        use zcash_client_backend::data_api::chain::CommitmentTreeRoot;

        let request = service::GetSubtreeRootsArg {
            start_index,
            shielded_protocol: protocol.into(),
            ..Default::default()
        };
        match tokio_with_wasm::alias::time::timeout(self.chain_data_timeout(), client.get_subtree_roots(request)).await {
            Ok(response) => response?,
            Err(_) => return Err(chain_data_call_timed_out(stage)),
        }
        .into_inner()
        .map_err(Error::Grpc)
        .and_then(|root| async move {
            Ok(CommitmentTreeRoot::from_parts(
                BlockHeight::try_from(root.completing_block_height).map_err(|_| Error::Sync("Invalid subtree root height".into()))?,
                H::read(&root.root_hash[..])?,
            ))
        })
        .try_collect()
        .await
    }

    async fn refresh_roots_and_tip(&self, client: &mut CompactTxStreamerClient<T>, revision: &W::Revision, tip_height: BlockHeight) -> Result<(), Error>
    where
        W: WalletChainRevision,
    {
        let ironwood_active = self.network.is_nu_active(NetworkUpgrade::Nu6_3, tip_height);
        let starts = |db: &W| {
            let start = |pool| {
                db.subtree_root_start_index(pool, tip_height)
                    .map_err(|e| Error::Generic(format!("DB error: {e}")))
            };
            Ok::<_, Error>((
                start(ShieldedPool::Sapling)?,
                start(ShieldedPool::Orchard)?,
                ironwood_active.then(|| start(ShieldedPool::Ironwood)).transpose()?,
            ))
        };
        let (sapling_start, orchard_start, ironwood_start) = {
            let db = self.sync_db_read("plan_subtree_roots").await;
            ensure_chain_revision(&*db, revision)?;
            starts(&db)?
        };
        let mut sapling_client = client.clone();
        let mut orchard_client = client.clone();
        let (sapling_roots, orchard_roots, ironwood_roots) = Box::pin(async {
            futures_util::try_join!(
                self.fetch_subtree_roots(
                    &mut sapling_client,
                    service::ShieldedProtocol::Sapling,
                    sapling_start,
                    "the Sapling subtree roots"
                ),
                self.fetch_subtree_roots(
                    &mut orchard_client,
                    service::ShieldedProtocol::Orchard,
                    orchard_start,
                    "the Orchard subtree roots"
                ),
                async {
                    if let Some(start) = ironwood_start {
                        self.fetch_subtree_roots(client, service::ShieldedProtocol::Ironwood, start, "the Ironwood subtree roots")
                            .await
                            .map(|roots| Some((start, roots)))
                    } else {
                        Ok(None)
                    }
                },
            )
        })
        .await?;

        let mut db = self.checked_history_write(revision, "commit_subtree_roots").await?;
        if starts(&db)? != (sapling_start, orchard_start, ironwood_start) {
            return Err(Error::HistoryQueryStale);
        }
        db.put_sapling_subtree_roots(u64::from(sapling_start), &sapling_roots)
            .map_err(|e| Error::Generic(format!("DB error: {e}")))?;
        db.put_orchard_subtree_roots(u64::from(orchard_start), &orchard_roots)
            .map_err(|e| Error::Generic(format!("DB error: {e}")))?;
        if let Some((start, roots)) = ironwood_roots {
            db.put_ironwood_subtree_roots(u64::from(start), &roots)
                .map_err(|e| Error::Generic(format!("DB error: {e}")))?;
        }
        db.update_chain_tip(tip_height)?;
        Ok(())
    }

    async fn refresh_transparent_utxos_for_all_accounts(&self, client: &mut CompactTxStreamerClient<T>, revision: &W::Revision) -> Result<(), Error>
    where
        W: WalletChainRevision,
    {
        let account_ids = {
            let db = self.sync_db_read("list_utxo_accounts").await;
            ensure_chain_revision(&*db, revision)?;
            db.get_account_ids()?
        };
        let rpc_error = |error: zcash_client_backend::sync::Error<(), <W as WalletRead>::Error, ()>| match error {
            zcash_client_backend::sync::Error::Server(status) => status.into(),
            other => Error::Generic(format!("Failed to refresh UTXOs: {other:?}")),
        };
        let client = &*client;
        let refresh_account = |account_id| async move {
            let mut client = client.clone();
            let request = {
                let db = self.sync_db_read("plan_utxo_query").await;
                ensure_chain_revision(&*db, revision)?;
                service::GetAddressUtxosArg {
                    start_height: db.utxo_query_height(account_id)?.into(),
                    addresses: db
                        .get_transparent_receivers(account_id, true, true)?
                        .into_keys()
                        .map(|address| address.encode(&self.network))
                        .collect(),
                    max_entries: 0,
                }
            };
            let mut outputs = std::pin::pin!(
                zcash_client_backend::sync::stream_utxos(&mut client, request, account_id)
                    .await
                    .map_err(rpc_error)?
            );
            while let Some(output) = outputs.try_next().await.map_err(rpc_error)? {
                self.checked_history_write(revision, "store_utxo")
                    .await?
                    .put_received_transparent_utxo(&output)?;
            }
            Ok(())
        };
        futures_util::stream::iter(account_ids.into_iter().map(Ok))
            .try_for_each_concurrent(MAX_CONCURRENT_UTXO_ACCOUNTS, refresh_account)
            .await
    }

    pub async fn get_wallet_summary(&self) -> Result<Option<WalletSummary<AccountId>>, Error> {
        Ok(self
            .sync_db_read("read_wallet_summary")
            .await
            .get_wallet_summary(self.query_confirmations_policy())?)
    }

    pub(crate) async fn get_wallet_summary_with_shieldable_balances(&self) -> Result<Option<(WalletSummary<AccountId>, HashMap<AccountId, Zatoshis>)>, Error> {
        let db = self.sync_db_read("read_wallet_summary").await;
        let Some(summary) = db.get_wallet_summary(self.query_confirmations_policy())? else {
            return Ok(None);
        };
        let target_height = TargetHeight::from(summary.chain_tip_height() + 1);
        let mut shieldable_balances = HashMap::new();
        for account_id in summary.account_balances().keys() {
            let balances = db.get_transparent_balances(*account_id, target_height, self.selection_confirmations_policy())?;
            let value = balances.values().try_fold(Zatoshis::ZERO, |total, (_, balance)| {
                (total + balance.spendable_value()).ok_or(zcash_protocol::value::BalanceError::Overflow)
            })?;
            shieldable_balances.insert(*account_id, value);
        }
        Ok(Some((summary, shieldable_balances)))
    }

    /// Get account ID by account name
    ///
    /// # Arguments
    ///
    /// * `account_name` - The name of the account to find
    ///
    /// # Returns
    ///
    /// Returns the AccountId if an account with the given name exists, or an error if not found
    pub async fn get_account_id_by_name(&self, account_name: &str) -> Result<AccountId, Error> {
        let db = self.db.read().await;

        // Get all account IDs
        let account_ids = db.get_account_ids()?;

        // Find the account with matching name
        for account_id in account_ids {
            if let Some(account) = db.get_account(account_id)?
                && let Some(name) = account.name()
                && name == account_name
            {
                return Ok(account_id);
            }
        }

        Err(Error::AccountNameNotFound)
    }

    pub async fn get_account_birthday(&self, account_id: AccountId) -> Result<u32, Error> {
        let db = self.db.read().await;
        let birthday_height = db.get_account_birthday(account_id)?;
        Ok(birthday_height.into())
    }

    pub fn ironwood_activation_height(&self) -> Option<u32> {
        self.network.activation_height(zcash_protocol::consensus::NetworkUpgrade::Nu6_3).map(Into::into)
    }

    /// Get the timestamp (Unix time) of a block at a given height
    pub async fn get_block_time(&self, height: u32) -> Result<u32, Error> {
        use tonic::Request;
        use zcash_client_backend::proto::service::BlockId;

        self.with_lightwalletd(async |mut client, _, _| {
            let block = client
                .get_block(Request::new(BlockId {
                    height: height.into(),
                    hash: vec![],
                }))
                .await?
                .into_inner();
            Ok(block.time)
        })
        .await
    }

    /// Get the latest block height from the chain
    pub async fn get_latest_height(&self) -> Result<u32, Error> {
        self.get_latest_block_height().await.map(|height| height as u32)
    }

    pub(crate) async fn get_latest_block_height(&self) -> Result<u64, Error> {
        self.with_lightwalletd(async |mut client, _, _| Ok(client.get_latest_block(service::ChainSpec {}).await?.into_inner().height))
            .await
    }

    /// Find the block height closest to a given Unix timestamp using binary search
    ///
    /// # Arguments
    ///
    /// * `time` - Unix timestamp (seconds since epoch)
    ///
    /// # Returns
    ///
    /// The block height closest to the given timestamp
    ///
    /// # Algorithm
    ///
    /// Uses binary search to efficiently find the block height:
    /// - If time is before Sapling activation, returns 0
    /// - If time is after the latest block, returns latest height
    /// - Otherwise, performs binary search with ~1000 block precision
    pub async fn get_block_by_time(&self, time: u32) -> Result<u32, Error> {
        use zcash_protocol::consensus::{NetworkUpgrade, Parameters};

        // Get Sapling activation height as the starting point
        let start_height = self
            .network
            .activation_height(NetworkUpgrade::Sapling)
            .ok_or(Error::Generic("Sapling activation height not found".to_string()))?;
        let mut start = u32::from(start_height);
        let mut end = self.get_latest_height().await?;

        // Check boundary conditions
        let start_time = self.get_block_time(start).await?;
        if time <= start_time {
            return Ok(0);
        }

        let end_time = self.get_block_time(end).await?;
        if time >= end_time {
            return Ok(end);
        }

        // Binary search with ~1000 block precision
        while end - start >= 1000 {
            let block_mid = (start + end) / 2;
            let mid_time = self.get_block_time(block_mid).await?;

            match time.cmp(&mid_time) {
                std::cmp::Ordering::Less => {
                    end = block_mid - 1;
                }
                std::cmp::Ordering::Equal => {
                    return Ok(block_mid);
                }
                std::cmp::Ordering::Greater => {
                    start = block_mid + 1;
                }
            }
        }

        Ok(start)
    }

    fn load_stored_transfer_transactions(db: &W, txids: &NonEmpty<TxId>) -> Result<NonEmpty<TransactionToSubmit>, Error> {
        let mut transactions = Vec::with_capacity(txids.len());
        for requested_txid in txids {
            let tx = db.get_transaction(*requested_txid)?.ok_or(Error::TransactionNotFound(*requested_txid))?;
            let mut raw_tx = service::RawTransaction::default();
            tx.write(&mut raw_tx.data)?;
            transactions.push(TransactionToSubmit {
                txid: tx.txid(),
                raw: raw_tx,
                requires_zero_indexer: requires_zero_indexer(&tx),
                has_pq_inputs: tx.transparent_bundle().is_some_and(|bundle| !bundle.pq_inputs().is_empty()),
            });
        }
        Ok(NonEmpty::from_vec(transactions).expect("txids is non-empty"))
    }

    async fn submit_raw_transaction(&self, transaction: TransactionToSubmit, first: Option<VerifiedEndpoint>, policy: Option<BroadcastPolicy>) -> SendResult {
        let TransactionToSubmit {
            raw,
            requires_zero_indexer,
            has_pq_inputs,
            ..
        } = transaction;
        if requires_zero_indexer && !self.zero_indexer_clients.is_empty() {
            submit_to_zero_indexers_with_fallback(
                self.zero_indexer_clients.len(),
                raw,
                self.zero_indexer_send_timeout,
                policy,
                move |index, raw| {
                    let mut client = self.zero_indexer_clients[index].clone();
                    async move { classify_send_response(client.send_transaction(raw).await?.into_inner(), has_pq_inputs) }
                },
                |raw| self.submit_to_lightwalletd(raw, has_pq_inputs, first, policy),
            )
            .await
        } else {
            self.submit_to_lightwalletd(raw, has_pq_inputs, first, policy).await
        }
    }

    async fn send_to_lightwalletd(mut client: CompactTxStreamerClient<T>, raw: service::RawTransaction, has_pq_inputs: bool) -> SendResult {
        let response = classify_send_response(client.send_transaction(raw).await?.into_inner(), has_pq_inputs)?;
        if response.error_code != 0 {
            LightwalletdRpc::log_current_failure(&tonic::Status::failed_precondition(format!(
                "Transaction rejected (code {}): {}",
                response.error_code, response.error_message
            )));
        }
        Ok(response)
    }

    async fn submit_to_lightwalletd(
        &self,
        raw: service::RawTransaction,
        has_pq_inputs: bool,
        first: Option<VerifiedEndpoint>,
        policy: Option<BroadcastPolicy>,
    ) -> SendResult {
        if let Some(policy) = policy {
            let fallback = self.lightwalletd_fallback.as_ref();
            let preferred = fallback.map_or(0, |fallback| fallback.preferred.load(Ordering::Relaxed));
            let first = first.map_or(preferred, |endpoint| endpoint.0);
            let groups = fallback.map_or(&[][..], |fallback| fallback.nu8_rpc_groups.as_slice());
            let mut seen = BTreeSet::new();
            let (distinct, remaining): (Vec<_>, Vec<_>) = self.lightwalletd_candidates(first, preferred).partition(|(index, _)| {
                groups
                    .iter()
                    .position(|group| group.contains(index))
                    .is_none_or(|provider| seen.insert(provider))
            });
            let attempts = distinct.into_iter().chain(remaining).map(|(index, client)| {
                let raw = &raw;
                async move {
                    if index != 0 && self.check_lightwalletd_network(client.clone()).await.is_err() {
                        return None;
                    }
                    let request = Self::send_to_lightwalletd(client, raw.clone(), has_pq_inputs);
                    let result = log_lightwalletd_failure(async { timed_submission(self.chain_data_timeout(), request).await.map_err(Error::Grpc) }).await;
                    Some(result.map_err(lightwalletd_status))
                }
            });
            return submit_to_first_accepting_endpoint("lightwalletd", Some(policy), attempts).await;
        }
        let mut uncertain = None;
        let result = self
            .with_lightwalletd_interruptible(
                first,
                async |client, _, _| {
                    Self::send_to_lightwalletd(client, raw.clone(), has_pq_inputs).await.map_err(|status| {
                        uncertain = Some(status.clone());
                        Error::Grpc(status)
                    })
                },
                #[cfg(target_arch = "wasm32")]
                None,
            )
            .await;
        match (result, uncertain) {
            (Ok(response), _) if response.error_code == 0 => Ok(response),
            (_, Some(status)) => Err(status),
            (result, None) => result.map_err(lightwalletd_status),
        }
    }

    async fn submit_stored_transfer_transactions(&self, txids: &NonEmpty<TxId>, first: Option<VerifiedEndpoint>) -> Result<TransferResult, Error> {
        let transactions = Self::load_stored_transfer_transactions(&*self.db.read().await, txids)?;
        Ok(self.submit_loaded_transfer_transactions(transactions, first).await)
    }

    async fn submit_loaded_transfer_transactions(&self, transactions: NonEmpty<TransactionToSubmit>, first: Option<VerifiedEndpoint>) -> TransferResult {
        let policy = *self.broadcast_policy.lock().unwrap();
        submit_transfer_transactions_with(transactions, |transaction| self.submit_raw_transaction(transaction, first, policy)).await
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn estimate_transfer(
        &self,
        account_id: AccountId,
        to_address: ZcashAddress,
        value: u64,
        funding_source: TransferFundingSource,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: Option<u64>,
        expiry_delta_blocks: Option<u32>,
    ) -> Result<TransferEstimate, Error> {
        expiry_delta_blocks.map(validate_expiry_delta_blocks).transpose()?;

        match self.resolve_transfer_fee(marginal_fee_zats).await? {
            Some(marginal_fee_zats) => {
                let (proposal, branch) = self
                    .propose_unified_transfer(
                        account_id,
                        to_address,
                        value,
                        memo,
                        dynamic_zip317_fee_rule(marginal_fee_zats)?,
                        funding_source,
                        allow_exact_send_max_fallback(funding_source, true),
                        expiry_delta_blocks,
                    )
                    .await?;
                transfer_expiry_height(proposal.min_target_height(), expiry_delta_blocks)?;
                transfer_estimate_from_proposal(&proposal, marginal_fee_zats, transfer_quote_id(self.network, branch, &proposal))
            }
            None => {
                let (proposal, branch) = self
                    .propose_unified_transfer(
                        account_id,
                        to_address,
                        value,
                        memo,
                        StandardFeeRule::Zip317,
                        funding_source,
                        false,
                        expiry_delta_blocks,
                    )
                    .await?;
                transfer_expiry_height(proposal.min_target_height(), expiry_delta_blocks)?;
                let marginal_fee_zats = prim_zip317::marginal_fee(&self.network, BlockHeight::from(proposal.min_target_height()));
                transfer_estimate_from_proposal(&proposal, marginal_fee_zats.into(), transfer_quote_id(self.network, branch, &proposal))
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) async fn oneclick_transfer(
        &self,
        account_id: AccountId,
        to_address: ZcashAddress,
        value: u64,
        usk: UnifiedSpendingKey,
        funding_source: TransferFundingSource,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
        approved_fee_zats: u64,
        expiry_delta_blocks: Option<u32>,
        approved_quote_id: Option<String>,
    ) -> Result<TransferResult, Error> {
        let (proposal, branch) = self
            .propose_unified_transfer(
                account_id,
                to_address,
                value,
                memo,
                dynamic_zip317_fee_rule(marginal_fee_zats)?,
                funding_source,
                allow_exact_send_max_fallback(funding_source, true),
                expiry_delta_blocks,
            )
            .await?;
        if proposal_fee_required_zats(&proposal)? != approved_fee_zats {
            return Err(Error::TransferFeeChanged);
        }
        if matches!(self.network, Network::MainNetwork) && proposal.proposed_version() == Some(TxVersion::V7) && approved_quote_id.is_none() {
            return Err(Error::TransferQuoteChanged);
        }
        if approved_quote_id.is_some_and(|id| id != transfer_quote_id(self.network, branch, &proposal)) {
            return Err(Error::TransferQuoteChanged);
        }
        self.execute_unified_transfer(usk, proposal, branch, expiry_delta_blocks).await
    }
}

#[cfg(test)]
#[path = "wallet/transparent_history_tests.rs"]
mod transparent_history_tests;

#[cfg(test)]
mod tests {
    use super::{
        OvkPolicy, TransferEstimate, TransferFundingSource, TransferOverallStatus, TransferSubmissionStatus, UnifiedSpendingKey, allow_exact_send_max_fallback,
        dynamic_zip317_fee_rule, get_from_zero_indexers_with_fallback, hardware_orchard_ovk_policy, orchard_circuit_version_for_branch,
        submit_to_zero_indexers_with_fallback, submit_transfer_transactions_with, transaction_request_is_due, transaction_status_from_raw_height,
        transfer_expiry_height, transfer_policies, usk_from_seed_str, validate_expiry_delta_blocks,
    };
    use crate::Network;
    use nonempty::NonEmpty;
    use std::collections::VecDeque;
    use std::time::Duration;
    use zcash_client_backend::data_api::wallet::input_selection::{CoinbasePolicy, TransparentSource};
    use zcash_client_backend::data_api::{TransactionStatus, wallet::TargetHeight};
    use zcash_client_backend::fees::TransparentChangePolicy;
    use zcash_client_backend::proto::service;
    use zcash_primitives::transaction::TxId;
    use zcash_protocol::ShieldedPool;
    use zcash_protocol::consensus::{BlockHeight, MAX_TX_EXPIRY_HEIGHT};
    use zcash_protocol::value::Zatoshis;

    fn txid(value: u8) -> TxId {
        TxId::from_bytes([value; 32])
    }

    #[test]
    fn nu7_uses_the_ironwood_orchard_circuit() {
        assert_eq!(
            orchard_circuit_version_for_branch(zcash_protocol::consensus::BranchId::Nu7),
            orchard::circuit::OrchardCircuitVersion::PostNu6_3
        );
    }

    #[test]
    fn only_transactions_with_orchard_bundle_use_zero_indexer() {
        // ZIP 244 vector 0 covers an authorized Orchard bundle in serialized form.
        let orchard_bytes = hex::decode(include_str!("wallet/zip244_orchard.hex").trim()).unwrap();
        let orchard_tx = super::Transaction::read(orchard_bytes.as_slice(), zcash_protocol::consensus::BranchId::Nu5).unwrap();
        assert!(super::requires_zero_indexer(&orchard_tx));

        let transparent_tx = zcash_primitives::transaction::TransactionData::from_parts(
            super::TxVersion::V5,
            zcash_protocol::consensus::BranchId::Nu5,
            0,
            zcash_protocol::consensus::BlockHeight::from_u32(0),
            Some(transparent::bundle::Bundle::from_legacy_parts(
                vec![transparent::bundle::TxIn::from_parts(
                    transparent::bundle::OutPoint::new([7; 32], 0),
                    transparent::address::Script::default(),
                    u32::MAX,
                )],
                vec![transparent::bundle::TxOut::new(
                    Zatoshis::const_from_u64(70_000),
                    transparent::address::Script::default(),
                )],
                transparent::bundle::Authorized,
            )),
            None,
            None,
            None,
        )
        .unwrap()
        .freeze()
        .unwrap();
        let mut transparent_bytes = vec![];
        transparent_tx.write(&mut transparent_bytes).unwrap();
        let parsed_transparent = super::Transaction::read(transparent_bytes.as_slice(), zcash_protocol::consensus::BranchId::Nu5).unwrap();
        assert!(!super::requires_zero_indexer(&parsed_transparent));
    }

    #[test]
    fn snapshot_restore_preserves_spends_across_interleaved_history_records() {
        use prost::Message;
        use zcash_client_memory::proto::memwallet as proto;

        let network = Network::MainNetwork;
        let mut snapshot = proto::MemoryWallet::from(&super::MemoryWalletDb::new(network, 100));
        for index in 0..4200u32 {
            let mut hash = vec![0; 32];
            hash[..4].copy_from_slice(&index.to_le_bytes());
            snapshot.nullifiers.push(proto::NullifierRecord {
                nullifier: Some(proto::Nullifier {
                    protocol: proto::ShieldedProtocol::Orchard.into(),
                    nullifier: hash.clone(),
                }),
                block_height: 3_000_000,
                tx_index: index,
            });
            snapshot.tx_locator.push(proto::TxLocatorRecord {
                tx_id: Some(proto::TxId { hash }),
                block_height: 3_000_000,
                tx_index: index,
            });
        }

        let canonical = snapshot.encode_to_vec();
        let mut tail = proto::MemoryWallet {
            nullifiers: snapshot.nullifiers.split_off(3000),
            tx_locator: snapshot.tx_locator.split_off(3000),
            ..Default::default()
        };
        let mut bytes = snapshot.encode_to_vec();
        tail.encode(&mut bytes).unwrap();
        let db = super::MemoryWalletDb::decode_new(bytes.as_slice(), network, 100).unwrap();
        let mut exported = Vec::new();
        db.encode_chunked(|chunk| exported.extend_from_slice(chunk)).unwrap();
        assert_eq!(db.encoded_len().unwrap(), canonical.len());
        assert!(exported == canonical);

        tail.tx_locator.last_mut().unwrap().tx_id = None;
        let mut damaged = snapshot.encode_to_vec();
        tail.encode(&mut damaged).unwrap();
        assert!(super::MemoryWalletDb::decode_new(damaged.as_slice(), network, 100).is_err());
    }

    #[test]
    fn orchard_status_request_survives_wallet_restore() {
        use zcash_client_backend::data_api::{SentTransaction, TransactionDataRequest, WalletRead, WalletWrite};

        let network = Network::MainNetwork;
        let orchard_bytes = hex::decode(include_str!("wallet/zip244_orchard.hex").trim()).unwrap();
        let vector = super::Transaction::read(orchard_bytes.as_slice(), zcash_protocol::consensus::BranchId::Nu5).unwrap();
        let tx = zcash_primitives::transaction::TransactionData::from_parts(
            super::TxVersion::V5,
            zcash_protocol::consensus::BranchId::Nu5,
            0,
            vector.expiry_height(),
            None,
            None,
            None,
            vector.orchard_bundle().cloned(),
        )
        .unwrap()
        .freeze()
        .unwrap();
        let mut db = super::MemoryWalletDb::new(network, 100);
        db.store_transactions_to_be_sent(&[SentTransaction::new(
            &tx,
            time::OffsetDateTime::now_utc(),
            TargetHeight::from(BlockHeight::from_u32(2_000_000)),
            Default::default(),
            &[],
            Zatoshis::ZERO,
            &[],
        )])
        .unwrap();

        let mut bytes = Vec::new();
        db.encode(&mut bytes).unwrap();
        let restored = super::MemoryWalletDb::decode_new(bytes.as_slice(), network, 100).unwrap();
        assert!(
            restored
                .transaction_data_requests()
                .unwrap()
                .contains(&TransactionDataRequest::GetStatus(tx.txid()))
        );
        assert!(super::requires_zero_indexer(&restored.get_transaction(tx.txid()).unwrap().unwrap()));

        let mut old_snapshot = <zcash_client_memory::proto::memwallet::MemoryWallet as prost::Message>::decode(bytes.as_slice()).unwrap();
        old_snapshot.transaction_data_requests.clear();
        let restored_legacy = super::MemoryWalletDb::decode_new(
            <zcash_client_memory::proto::memwallet::MemoryWallet as prost::Message>::encode_to_vec(&old_snapshot).as_slice(),
            network,
            100,
        )
        .unwrap();
        assert!(
            restored_legacy
                .transaction_data_requests()
                .unwrap()
                .contains(&TransactionDataRequest::GetStatus(tx.txid()))
        );
    }

    #[tokio::test]
    async fn transparent_history_rpc_does_not_hold_the_wallet_database_lock() {
        use std::sync::Arc;
        use tonic::codegen::http;
        use zcash_client_backend::data_api::{AccountBirthday, AccountPurpose, WalletWrite, chain::ChainState};

        #[derive(Clone)]
        struct PendingHistory(Arc<tokio::sync::Notify>);

        impl tonic::client::GrpcService<tonic::body::Body> for PendingHistory {
            type ResponseBody = tonic::body::Body;
            type Error = std::io::Error;
            type Future = std::future::Pending<Result<http::Response<Self::ResponseBody>, Self::Error>>;

            fn poll_ready(&mut self, _: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), Self::Error>> {
                std::task::Poll::Ready(Ok(()))
            }

            fn call(&mut self, request: http::Request<tonic::body::Body>) -> Self::Future {
                assert!(request.uri().path().ends_with("/GetTaddressTxids"));
                self.0.notify_one();
                std::future::pending()
            }
        }

        let network = Network::MainNetwork;
        let height = BlockHeight::from_u32(3_000_000);
        let ufvk = super::UnifiedSpendingKey::from_seed(&network, &[42; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        let mut db = super::MemoryWalletDb::new(network, 100);
        db.import_account_ufvk(
            "synthetic recovery test",
            &ufvk,
            &AccountBirthday::from_parts(ChainState::empty(height - 1, zcash_primitives::block::BlockHash([0; 32])), None),
            AccountPurpose::ViewOnly,
            None,
        )
        .unwrap();
        db.update_chain_tip(height + 10).unwrap();
        let request_started = Arc::new(tokio::sync::Notify::new());
        let mut wallet = super::Wallet {
            db: Arc::new(tokio::sync::RwLock::new(db)),
            sync_lock: Default::default(),
            client: super::CompactTxStreamerClient::new(PendingHistory(request_started.clone())),
            lightwalletd_fallback: None,
            #[cfg(feature = "bonsai")]
            bonsai_checkpoint: Default::default(),
            lightwalletd_timeouts: None,
            transparent_history_concurrency: crate::wallet::DEFAULT_TRANSPARENT_HISTORY_CONCURRENCY,
            transparent_history_mode: Default::default(),
            transparent_history_lock: Default::default(),
            zero_indexer_clients: vec![],
            zero_indexer_send_timeout: super::DEFAULT_ZERO_INDEXER_SEND_TIMEOUT,
            broadcast_policy: Default::default(),
            network,
            confirmations_policy: zcash_client_backend::data_api::wallet::ConfirmationsPolicy::default(),
            compact_block_cdn: None,
            target_note_count: 4,
            min_split_output_value: 10_000_000,
            enhancement_failures: Default::default(),
            request_cycles: Default::default(),
        };
        let zero_request_started = Arc::new(tokio::sync::Notify::new());
        wallet.set_zero_indexer_options(vec![PendingHistory(zero_request_started.clone())], std::time::Duration::from_millis(50));
        let processing = wallet.process_pending_transaction_requests();
        tokio::pin!(processing);
        tokio::select! {
            result = &mut processing => panic!("history RPC should remain pending: {result:?}"),
            () = request_started.notified() => {},
        }
        assert!(wallet.db.try_read().is_ok(), "a stalled history RPC must not block balance reads");
        assert!(wallet.db.try_write().is_ok(), "a stalled history RPC must not block transaction creation");
        use futures_util::FutureExt;
        assert!(
            zero_request_started.notified().now_or_never().is_none(),
            "broadcast settings must not redirect history RPCs"
        );
    }

    #[test]
    fn transparent_recovery_budget_stops_runaway_queries_and_allows_retry() {
        let mut remaining = 2;
        super::consume_transparent_history_budget(&mut remaining).unwrap();
        super::consume_transparent_history_budget(&mut remaining).unwrap();
        assert!(super::consume_transparent_history_budget(&mut remaining).is_err());
        assert_eq!(remaining, 0, "exhaustion must not wrap the counter");
        let mut retry_budget = 2;
        super::consume_transparent_history_budget(&mut retry_budget).unwrap();
    }

    #[test]
    fn transparent_recovery_request_timing() {
        let future = std::time::SystemTime::from(time::OffsetDateTime::now_utc()) + std::time::Duration::from_secs(60);
        assert!(transaction_request_is_due(None));
        assert!(transaction_request_is_due(Some(std::time::SystemTime::UNIX_EPOCH)));
        assert!(!transaction_request_is_due(Some(future)));
    }
    #[test]
    fn raw_transaction_height_maps_to_wallet_status() {
        let txid = txid(9);

        assert_eq!(transaction_status_from_raw_height(txid, 0).unwrap(), TransactionStatus::NotInMainChain);
        assert_eq!(transaction_status_from_raw_height(txid, u64::MAX).unwrap(), TransactionStatus::NotInMainChain);
        assert_eq!(
            transaction_status_from_raw_height(txid, 3_472_762).unwrap(),
            TransactionStatus::Mined(BlockHeight::from_u32(3_472_762))
        );
        assert!(transaction_status_from_raw_height(txid, u64::from(u32::MAX) + 1).is_err());
    }

    fn two_raw_transactions() -> NonEmpty<super::TransactionToSubmit> {
        NonEmpty {
            head: super::TransactionToSubmit {
                txid: txid(1),
                raw: service::RawTransaction {
                    data: vec![1],
                    ..Default::default()
                },
                requires_zero_indexer: false,
                has_pq_inputs: false,
            },
            tail: vec![super::TransactionToSubmit {
                txid: txid(2),
                raw: service::RawTransaction {
                    data: vec![2],
                    ..Default::default()
                },
                requires_zero_indexer: true,
                has_pq_inputs: false,
            }],
        }
    }

    #[tokio::test]
    async fn transfer_submission_reports_all_successes_in_order() {
        let mut routes = vec![];
        let result = submit_transfer_transactions_with(two_raw_transactions(), |transaction| {
            routes.push(transaction.requires_zero_indexer);
            async { Ok(service::SendResponse::default()) }
        })
        .await;

        assert_eq!(result.status, TransferOverallStatus::Success);
        assert_eq!(result.tx_ids, vec![txid(1).to_string(), txid(2).to_string()]);
        assert_eq!(result.final_tx_id, txid(2).to_string());
        assert!(result.transactions.iter().all(|tx| tx.status == TransferSubmissionStatus::Submitted));
        assert_eq!(routes, vec![false, true]);
    }

    #[tokio::test]
    async fn zero_indexer_tries_ordered_endpoints_until_acceptance() {
        let mut attempts = vec![];
        let raw = service::RawTransaction {
            data: vec![42],
            ..Default::default()
        };
        let submit = |index, raw: service::RawTransaction| {
            attempts.push((index, raw.data));
            async move {
                if index == 0 {
                    Err(tonic::Status::unavailable("offline"))
                } else if index == 1 {
                    Ok(service::SendResponse {
                        error_code: -25,
                        error_message: "rejected".into(),
                    })
                } else {
                    Ok(service::SendResponse::default())
                }
            }
        };
        let response = submit_to_zero_indexers_with_fallback(3, raw, Duration::from_secs(1), None, submit, |_| async { panic!("accepted by zero-indexer") })
            .await
            .unwrap();
        assert_eq!(response.error_code, 0);
        assert_eq!(attempts, vec![(0, vec![42]), (1, vec![42]), (2, vec![42])]);
    }

    #[tokio::test]
    async fn get_transaction_uses_next_zero_indexer_after_not_found() {
        let filter = service::TxFilter {
            hash: txid(3).as_ref().to_vec(),
            ..Default::default()
        };
        let mut attempts = Vec::new();
        let mut fallback_called = false;
        let raw = get_from_zero_indexers_with_fallback(
            2,
            filter.clone(),
            Duration::from_secs(1),
            |index, candidate| {
                attempts.push((index, candidate.hash));
                async move {
                    if index == 0 {
                        Err(tonic::Status::not_found("not indexed"))
                    } else {
                        Ok(service::RawTransaction {
                            data: vec![3],
                            ..Default::default()
                        })
                    }
                }
            },
            |_| {
                fallback_called = true;
                async { Err(tonic::Status::internal("unexpected fallback")) }
            },
        )
        .await
        .unwrap();
        assert_eq!(raw.data, vec![3]);
        assert_eq!(attempts, vec![(0, filter.hash.clone()), (1, filter.hash)]);
        assert!(!fallback_called);
    }

    #[tokio::test]
    async fn get_transaction_falls_back_after_zero_indexer_timeout_and_error() {
        let filter = service::TxFilter {
            hash: txid(4).as_ref().to_vec(),
            ..Default::default()
        };
        let attempts = std::cell::RefCell::new(Vec::new());
        let raw = get_from_zero_indexers_with_fallback(
            2,
            filter.clone(),
            Duration::from_millis(1),
            |index, candidate| {
                attempts.borrow_mut().push((index, candidate.hash));
                async move {
                    if index == 0 {
                        std::future::pending::<()>().await;
                    }
                    Err(tonic::Status::unavailable("offline"))
                }
            },
            |candidate| {
                attempts.borrow_mut().push((2, candidate.hash));
                async {
                    Ok(service::RawTransaction {
                        data: vec![4],
                        ..Default::default()
                    })
                }
            },
        )
        .await
        .unwrap();
        assert_eq!(raw.data, vec![4]);
        assert_eq!(
            attempts.into_inner(),
            vec![(0, filter.hash.clone()), (1, filter.hash.clone()), (2, filter.hash)]
        );
    }

    #[tokio::test]
    async fn zero_indexer_timeout_advances_and_acceptance_skips_fallback() {
        let mut attempts = vec![];
        let mut fallback_called = false;
        let response = submit_to_zero_indexers_with_fallback(
            2,
            service::RawTransaction::default(),
            Duration::from_millis(1),
            None,
            |index, _| {
                attempts.push(index);
                async move {
                    if index == 0 {
                        std::future::pending::<()>().await;
                    }
                    Ok(service::SendResponse::default())
                }
            },
            |_| {
                fallback_called = true;
                async { Ok(service::SendResponse::default()) }
            },
        )
        .await
        .unwrap();
        assert_eq!(response.error_code, 0);
        assert_eq!(attempts, vec![0, 1]);
        assert!(!fallback_called);
    }

    #[tokio::test]
    async fn zero_indexer_failures_fall_back_with_same_raw_transaction() {
        let attempts = std::cell::RefCell::new(vec![]);
        let raw = service::RawTransaction {
            data: vec![42],
            ..Default::default()
        };
        let response = submit_to_zero_indexers_with_fallback(
            2,
            raw,
            Duration::from_secs(1),
            None,
            |index, raw| {
                attempts.borrow_mut().push((index, raw.data));
                async {
                    Ok(service::SendResponse {
                        error_code: -25,
                        error_message: "rejected".into(),
                    })
                }
            },
            |raw| {
                attempts.borrow_mut().push((2, raw.data));
                async { Ok(service::SendResponse::default()) }
            },
        )
        .await
        .unwrap();
        assert_eq!(response.error_code, 0);
        assert_eq!(attempts.into_inner(), vec![(0, vec![42]), (1, vec![42]), (2, vec![42])]);
    }

    #[tokio::test]
    async fn ambiguous_zero_indexer_outcome_is_not_reclassified_as_rejection() {
        let status = submit_to_zero_indexers_with_fallback(
            1,
            service::RawTransaction::default(),
            Duration::from_secs(1),
            None,
            |_, _| async { Err(tonic::Status::unavailable("offline")) },
            |_| async {
                Ok(service::SendResponse {
                    error_code: -26,
                    error_message: "rejected".into(),
                })
            },
        )
        .await
        .unwrap_err();
        assert_eq!(status.code(), tonic::Code::Unavailable);
        assert!(status.message().contains("endpoint 1"));
        assert!(status.message().contains("offline"));
        assert!(status.message().contains("code -26"));
    }

    #[tokio::test]
    async fn transfer_submission_stops_after_first_rejection() {
        let mut responses = VecDeque::from([
            Ok(service::SendResponse {
                error_code: -25,
                error_message: "rejected by server".to_string(),
            }),
            Ok(service::SendResponse::default()),
        ]);

        let result = submit_transfer_transactions_with(two_raw_transactions(), |_| {
            let response = responses.pop_front().unwrap();
            async move { response }
        })
        .await;

        assert_eq!(result.status, TransferOverallStatus::Failed);
        assert_eq!(result.transactions[0].status, TransferSubmissionStatus::Rejected);
        assert_eq!(result.transactions[0].error_code, Some(-25));
        assert_eq!(result.transactions[0].error_message.as_deref(), Some("rejected by server"));
        assert_eq!(result.transactions[1].status, TransferSubmissionStatus::NotAttempted);
        assert_eq!(responses.len(), 1);
    }

    #[tokio::test]
    async fn transfer_submission_reports_partial_after_later_rejection() {
        let mut responses = VecDeque::from([
            Ok(service::SendResponse::default()),
            Ok(service::SendResponse {
                error_code: -26,
                error_message: "later transaction rejected".to_string(),
            }),
        ]);

        let result = submit_transfer_transactions_with(two_raw_transactions(), |_| {
            let response = responses.pop_front().unwrap();
            async move { response }
        })
        .await;

        assert_eq!(result.status, TransferOverallStatus::Partial);
        assert_eq!(result.transactions[0].status, TransferSubmissionStatus::Submitted);
        assert_eq!(result.transactions[1].status, TransferSubmissionStatus::Rejected);
        assert_eq!(result.transactions[1].error_code, Some(-26));
        assert_eq!(result.transactions[1].error_message.as_deref(), Some("later transaction rejected"));
    }

    #[tokio::test]
    async fn transfer_submission_stops_after_transport_uncertainty() {
        let mut responses = VecDeque::from([Err(tonic::Status::unavailable("offline")), Ok(service::SendResponse::default())]);

        let result = submit_transfer_transactions_with(two_raw_transactions(), |_| {
            let response = responses.pop_front().unwrap();
            async move { response }
        })
        .await;

        assert_eq!(result.status, TransferOverallStatus::Unknown);
        assert_eq!(result.transactions[0].status, TransferSubmissionStatus::Unknown);
        assert_eq!(result.transactions[0].error_code, None);
        assert!(result.transactions[0].error_message.as_deref().unwrap().contains("offline"));
        assert_eq!(result.transactions[1].status, TransferSubmissionStatus::NotAttempted);
        assert_eq!(responses.len(), 1);
    }

    #[test]
    fn unified_transfer_optional_values_use_existing_validation() {
        assert!(dynamic_zip317_fee_rule(0).is_err());
        assert!(dynamic_zip317_fee_rule(5_000).is_ok());
        assert!(validate_expiry_delta_blocks(0).is_err());
        assert_eq!(validate_expiry_delta_blocks(12).unwrap(), 12);
        assert!(validate_expiry_delta_blocks(u32::from(MAX_TX_EXPIRY_HEIGHT) + 1).is_err());
    }

    #[test]
    fn transfer_expiry_uses_the_proposal_target() {
        let min_target = TargetHeight::from(BlockHeight::from_u32(2_000_000));
        assert_eq!(transfer_expiry_height(min_target, Some(12)).unwrap(), Some(BlockHeight::from_u32(2_000_012)),);
        assert_eq!(transfer_expiry_height(min_target, None).unwrap(), None);

        let target_before_limit = TargetHeight::from(MAX_TX_EXPIRY_HEIGHT - 1);
        assert_eq!(transfer_expiry_height(target_before_limit, Some(1)).unwrap(), Some(MAX_TX_EXPIRY_HEIGHT));
        assert!(transfer_expiry_height(target_before_limit, Some(2)).is_err());

        let max_target = TargetHeight::from(BlockHeight::from_u32(u32::MAX));
        assert!(transfer_expiry_height(max_target, Some(1)).is_err());
    }

    #[test]
    fn send_max_fallback_is_only_enabled_for_dynamic_shielded_transfers() {
        assert!(!allow_exact_send_max_fallback(TransferFundingSource::Shielded, false,));
        assert!(allow_exact_send_max_fallback(TransferFundingSource::Shielded, true,));
        assert!(!allow_exact_send_max_fallback(TransferFundingSource::Transparent, true,));
    }

    #[test]
    fn transparent_transfer_policies_exclude_shielded_funds_and_allow_transparent_change() {
        let (spend_policy, change_policy) = transfer_policies(TransferFundingSource::Transparent);

        assert!(!spend_policy.permits_shielded(ShieldedPool::Sapling));
        assert!(!spend_policy.permits_shielded(ShieldedPool::Orchard));
        assert!(!spend_policy.permits_shielded(ShieldedPool::Ironwood));
        let transparent = spend_policy.transparent().unwrap();
        assert!(matches!(transparent.source(), TransparentSource::AnyAccountAddr));
        assert_eq!(transparent.coinbase(), CoinbasePolicy::NonCoinbase);
        assert_eq!(change_policy, TransparentChangePolicy::TransparentChangeAllowed);
    }

    #[test]
    fn transfer_funding_source_accepts_only_documented_values() {
        assert_eq!("shielded".parse::<TransferFundingSource>().unwrap(), TransferFundingSource::Shielded);
        assert_eq!("transparent".parse::<TransferFundingSource>().unwrap(), TransferFundingSource::Transparent);
        assert!("mixed".parse::<TransferFundingSource>().is_err());
        assert!("Shielded".parse::<TransferFundingSource>().is_err());
    }

    #[test]
    fn hardware_review_policy_uses_orchard_ovks() {
        let ufvk = UnifiedSpendingKey::from_seed(&Network::MainNetwork, &[17; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        let orchard_fvk = ufvk.orchard().unwrap();

        match hardware_orchard_ovk_policy(&ufvk).unwrap() {
            OvkPolicy::Custom { external_ovk, internal_ovk } => {
                assert_eq!(external_ovk.as_ref(), orchard_fvk.to_ovk(orchard::keys::Scope::External).as_ref());
                assert_eq!(internal_ovk.unwrap().as_ref(), orchard_fvk.to_ovk(orchard::keys::Scope::Internal).as_ref());
            }
            policy => panic!("unexpected hardware review policy: {policy:?}"),
        }
    }

    #[test]
    fn shielded_transfer_policy_excludes_transparent_inputs() {
        let (spend, change) = transfer_policies(TransferFundingSource::Shielded);
        assert!(spend.permits_shielded(ShieldedPool::Sapling));
        assert!(spend.permits_shielded(ShieldedPool::Orchard));
        assert!(spend.permits_shielded(ShieldedPool::Ironwood));
        assert!(spend.transparent().is_none());
        assert_eq!(change, TransparentChangePolicy::ShieldChange);
    }

    #[test]
    fn transfer_estimate_preserves_step_fee_order_and_total() {
        let estimate = TransferEstimate::from_amount_and_step_fees(
            Zatoshis::const_from_u64(50_000),
            [Zatoshis::const_from_u64(15_000), Zatoshis::const_from_u64(10_000)],
            5_000,
        )
        .unwrap();
        assert_eq!(estimate.amount_zats, "50000");
        assert_eq!(estimate.fee_zats, "25000");
        assert_eq!(estimate.marginal_fee_zats, "5000");
        assert_eq!(estimate.transaction_count, 2);
        assert_eq!(estimate.step_fees_zats, ["15000", "10000"]);
    }

    #[test]
    fn usk_from_seed_str_uses_bip39_passphrase() {
        let phrase = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

        let (_, empty_passphrase_fingerprint) = usk_from_seed_str(phrase, "", 0, &Network::MainNetwork).unwrap();
        let (_, protected_fingerprint) = usk_from_seed_str(phrase, "correct horse battery staple", 0, &Network::MainNetwork).unwrap();

        assert_ne!(empty_passphrase_fingerprint.to_bytes(), protected_fingerprint.to_bytes());
    }
}
