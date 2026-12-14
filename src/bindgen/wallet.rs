// Portions derived from ChainSafe WebZjs.
// Copyright 2024 ChainSafe Systems
// Modified by NoirWallet; see THIRD_PARTY_NOTICES.md for licensing.

use std::cell::RefCell;
#[cfg(target_arch = "wasm32")]
use std::collections::VecDeque;
use std::num::NonZeroU32;
use std::rc::Rc;
use std::str::FromStr;
use std::time::Duration;

use crate::bindgen::sign::pczt_sign_inner;
use crate::bindgen::{Pczt as WasmPczt, ProofGenerationKey, SeedFingerprint};
use crate::compact_block_source::{CompactBlockCdnConfig, DEFAULT_BLOCK_STREAM_IDLE_TIMEOUT};
use crate::wallet::{AccountHistoryEvidenceRequest, DEFAULT_ZERO_INDEXER_SEND_TIMEOUT, MAX_ACCOUNT_HISTORY_EVIDENCE_BYTES, TransferFundingSource, TransparentHistoryMode};
use crate::{Error, Network, PRUNING_DEPTH, Wallet};

use nonempty::NonEmpty;
use serde::{Deserialize, Serialize};
use tonic_web_wasm_client::{Client, options::FetchOptions};
use wasm_bindgen::prelude::*;

mod fund_core;
pub(super) mod mempool;

use fund_core::*;
use zcash_address::ZcashAddress;
use zcash_client_backend::data_api::wallet::ConfirmationsPolicy;
use zcash_client_backend::fees::StandardFeeRule;
use zcash_client_backend::{
    data_api::{InputSource, WalletRead, WalletWrite},
    proto::service::compact_tx_streamer_client::CompactTxStreamerClient,
};
use zcash_client_memory::MemoryWalletDb;
use zcash_primitives::transaction::TxId;

#[cfg(target_arch = "wasm32")]
type AppliedSyncJournal = (zcash_client_memory::ChainStateRevision, [u8; 32]);

#[cfg(target_arch = "wasm32")]
#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(typescript_type = "Uint8Array | 'interrupted' | 'refresh-interrupted' | 'checkpoint-required' | 'rewound' | undefined")]
    pub type InterruptibleSyncBatchResult;
    #[wasm_bindgen(typescript_type = "TransparentHistorySliceResult")]
    pub type JsTransparentHistorySliceResult;
}

#[cfg(target_arch = "wasm32")]
fn sync_journal_digest(entry: &[u8]) -> [u8; 32] {
    use sha2::Digest;
    sha2::Sha256::digest(entry).into()
}

// Backstop for the ZeroIndexer fetch client. Wallet operations bound its individual attempts.
const ZERO_INDEXER_FETCH_TIMEOUT: Duration = Duration::from_secs(600);
const DEFAULT_LIGHTWALLETD_REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
const DEFAULT_LIGHTWALLETD_STREAM_TOTAL_TIMEOUT: Duration = Duration::from_secs(600);

pub type MemoryWallet<T> = Wallet<MemoryWalletDb<Network>, T>;
pub type AccountId = <MemoryWalletDb<Network> as WalletRead>::AccountId;
pub type NoteRef = <MemoryWalletDb<Network> as InputSource>::NoteRef;

#[derive(Serialize)]
struct HistoryRow<T> {
    #[serde(flatten)]
    entry: T,
    #[serde(skip_serializing_if = "Option::is_none")]
    funding_source: Option<&'static str>,
}

pub(crate) fn native_pq_payment(db: &MemoryWalletDb<Network>, account: AccountId, txid: TxId) -> Option<(&'static str, u64)> {
    let tx = db.get_transaction(txid).ok()??;
    let bundle = tx.transparent_bundle()?;
    let [payment] = bundle.pq_outputs() else { return None };
    if !bundle.pq_inputs().is_empty() {
        return None;
    }
    let source = if bundle.vin().is_empty() {
        if !bundle.vout().is_empty() {
            return None;
        }
        "shielded"
    } else {
        if tx.sapling_bundle().is_some() || tx.orchard_bundle().is_some() || tx.ironwood_bundle().is_some() {
            return None;
        }
        for output in bundle.vout() {
            db.get_transparent_address_metadata(account, &output.recipient_address()?).ok()??;
        }
        "transparent"
    };
    Some((source, u64::from(payment.value())))
}

#[cfg(feature = "bonsai")]
fn bonsai_input_error(error: zcash_client_memory::Error) -> Error {
    match error {
        // The availability check uses this variant when a locally stored transaction spent an input.
        zcash_client_memory::Error::Other(_) => Error::BonsaiQuoteChanged,
        other => other.into(),
    }
}

#[cfg(feature = "bonsai")]
fn bonsai_requote_if_insufficient(error: Error) -> Error {
    match error {
        Error::InsufficientTransferFunds(_) => Error::BonsaiQuoteChanged,
        other => other,
    }
}

fn history_uint32(value: f64) -> Result<u32, Error> {
    if !(0.0..=f64::from(u32::MAX)).contains(&value) || value.fract() != 0.0 {
        return Err(Error::Generic("Account history heights and IDs must be unsigned 32-bit integers".into()));
    }
    Ok(value as u32)
}

async fn load_account_history_evidence(loader: &js_sys::Function, request: AccountHistoryEvidenceRequest) -> Result<Option<Vec<u8>>, Error> {
    let argument = serde_wasm_bindgen::to_value(&request)?;
    let retry = |_| Error::Generic("Transparent history evidence download failed. Retry this batch.".into());
    let result = loader.call1(&JsValue::UNDEFINED, &argument).map_err(retry)?;
    let result = wasm_bindgen_futures::JsFuture::from(js_sys::Promise::resolve(&result)).await.map_err(retry)?;
    if result.is_null() {
        return Ok(None);
    }
    let bytes = result.dyn_into::<js_sys::Uint8Array>().map_err(retry)?;
    Ok((bytes.length() as usize <= MAX_ACCOUNT_HISTORY_EVIDENCE_BYTES).then(|| bytes.to_vec()))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfirmationsPolicyOptions {
    trusted: NonZeroU32,
    untrusted: NonZeroU32,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct CompactBlockCdnOptions {
    base_url: String,
    request_timeout_ms: Option<u32>,
    max_chunk_bytes: Option<usize>,
    max_concurrent_chunk_requests: Option<usize>,
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct ZeroIndexerOptions {
    urls: Vec<String>,
    send_timeout_ms: Option<NonZeroU32>,
}

#[derive(Default, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct LightwalletdOptions {
    #[serde(default)]
    fallback_urls: Vec<String>,
    transparent_history_concurrency: Option<usize>,
    #[serde(default)]
    transparent_history_mode: TransparentHistoryMode,
    request_timeout_ms: Option<NonZeroU32>,
    stream_idle_timeout_ms: Option<NonZeroU32>,
    stream_total_timeout_ms: Option<NonZeroU32>,
}

impl TryFrom<CompactBlockCdnOptions> for CompactBlockCdnConfig {
    type Error = Error;

    fn try_from(options: CompactBlockCdnOptions) -> Result<Self, Self::Error> {
        Self::new(
            options.base_url,
            options.request_timeout_ms,
            options.max_chunk_bytes,
            options.max_concurrent_chunk_requests,
        )
        .map_err(|error| Error::Generic(format!("Invalid compact block CDN config: {error}")))
    }
}

impl TryFrom<ConfirmationsPolicyOptions> for ConfirmationsPolicy {
    type Error = Error;

    fn try_from(options: ConfirmationsPolicyOptions) -> Result<Self, Self::Error> {
        Self::new(options.trusted, options.untrusted, Self::default().allow_zero_conf_shielding())
            .map_err(|error| Error::Generic(format!("Invalid confirmations policy: {error}")))
    }
}

#[wasm_bindgen(typescript_custom_section)]
const CONFIRMATIONS_POLICY_TYPES: &str = r#"
/**
 * Configure confirmation counts for balance and status queries.
 * Bonsai uses trusted for local change and untrusted for other receipts, including for input selection.
 * Other input selection uses the smaller count for both trusted and untrusted funds.
 * Shielding retains the default zero-confirmation setting.
 */
export interface ConfirmationsPolicy {
    /** Positive uint32; must not exceed untrusted. */
    trusted: number;
    /** Positive uint32. */
    untrusted: number;
}

export interface CompactBlockCdnOptions {
    /** Dataset root. WASM appends /{network}/shielded-default/manifest.json. */
    baseUrl: string;
    /** Per-request timeout. Defaults to 30000. */
    requestTimeoutMs?: number;
    /** Maximum decompressed chunk size. Defaults to 128 MiB. */
    maxChunkBytes?: number;
    /** Maximum concurrent CDN chunk requests. Defaults to 25 and accepts 1 through 25. */
    maxConcurrentChunkRequests?: number;
}

/** Runtime Orchard broadcast and transaction lookup endpoints; supply again when restoring wallet bytes. */
export interface ZeroIndexerOptions {
    /** Ordered endpoints for Orchard transaction broadcast and status lookup. */
    urls: string[];
    /**
     * Positive per-endpoint timeout for send and GetTransaction, in milliseconds. Defaults to 30000.
     * It also bounds transaction lookups that go straight to lightwalletd, so a server that never
     * answers cannot hold a sync.
     */
    sendTimeoutMs?: number;
}

/** Runtime Lightwalletd settings. Supply them again when restoring wallet bytes. */
export interface LightwalletdOptions {
    /** Ordered fallback gRPC-Web endpoints for the wallet's network. */
    fallbackUrls?: string[];
    /** Concurrent transparent address history requests. Defaults to 6 and accepts 1 through 6. */
    transparentHistoryConcurrency?: number;
    /** Defaults to inline. Background callers must schedule process_transparent_history_slice. */
    transparentHistoryMode?: "inline" | "background";
    /** Timeout for unary requests and for the first message of a stream, in milliseconds. Defaults to 10000. */
    requestTimeoutMs?: number;
    /** Timeout between messages in a block or transparent history stream, in milliseconds. Defaults to 30000. */
    streamIdleTimeoutMs?: number;
    /** Total timeout per streaming RPC, in milliseconds. Defaults to 600000. */
    streamTotalTimeoutMs?: number;
}

export interface TransparentHistorySliceResult {
    /** Drained means no work is eligible now. Busy means this instance already has a slice running. */
    state: "drained" | "more" | "retry" | "cancelled" | "busy";
    pending: boolean;
    /** Includes progress made before a retry or cancellation. Persist it with the wallet snapshot. */
    walletChanged: boolean;
    /** Earliest known height at which work deferred by block height can start. */
    nextEligibleHeight?: number;
    /** Earliest known retry time, expressed as a delay in milliseconds. */
    retryAfterMs?: number;
}
"#;

#[wasm_bindgen(typescript_custom_section)]
const TRANSFER_TYPES: &str = r#"
export interface MempoolReceive {
    txid: string;
    accountId: number;
    amountZatoshis: string;
    expiryHeight?: number;
    bonsaiAddress?: string;
    outputIndex?: number;
}

export type TransferOverallStatus = "success" | "partial" | "unknown" | "failed";
export type TransferSubmissionStatus =
    | "submitted"
    | "rejected"
    | "unknown"
    | "not_attempted";

export interface TransferTransactionResult {
    txId: string;
    status: TransferSubmissionStatus;
    errorCode?: number;
    errorMessage?: string;
}

export interface TransferResult {
    status: TransferOverallStatus;
    txIds: string[];
    finalTxId: string;
    transactions: TransferTransactionResult[];
}

export interface TransferEstimate {
    amountZats: string;
    feeZats: string;
    marginalFeeZats: string;
    transactionCount: number;
    stepFeesZats: string[];
    quoteId: string;
}
"#;

#[cfg(feature = "bonsai")]
#[wasm_bindgen(typescript_custom_section)]
const BONSAI_TYPES: &str = r#"
export interface BonsaiUtxo {
    txid: string;
    outputIndex: number;
    valueZats: string;
    minedHeight: number;
    /** First valid spend block for coinbase outputs identified during discovery. */
    maturityHeight?: number;
}

export interface BonsaiHistoryEntry {
    txid: string;
    minedHeight: number;
    feeZats?: string;
    received: BonsaiUtxo[];
    spent: BonsaiUtxo[];
}

/** Zatoshi amounts at the indexed height, excluding inputs reserved by wallet transactions. */
export interface BonsaiBalance {
    totalBalance: string;
    spendableBalance: string;
    pendingBalance: string;
}

export interface BonsaiDiscoveredReceiver {
    index: number;
    address: string;
    balance: BonsaiBalance;
    utxos: BonsaiUtxo[];
    history: BonsaiHistoryEntry[];
}

export interface BonsaiDiscovery {
    receivers: BonsaiDiscoveredReceiver[];
    nextReceiverIndex: number | undefined;
    height: number;
    blockHash: string;
}

export type BonsaiStatus = "inactive" | "unknown" | "pq_unavailable" | "ready";

export interface BonsaiTransferQuote {
    amountZats: string;
    feeZats: string;
    quoteId: string;
}
"#;

#[wasm_bindgen]
#[derive(Clone)]
pub struct WebWallet {
    inner: MemoryWallet<tonic_web_wasm_client::Client>,
    #[cfg(target_arch = "wasm32")]
    sync_download: Rc<crate::wallet::SyncDownloadCache<zcash_client_memory::ChainStateRevision>>,
    #[cfg(target_arch = "wasm32")]
    applied_sync_journal: Rc<RefCell<VecDeque<AppliedSyncJournal>>>,
}

#[wasm_bindgen(typescript_custom_section)]
const ACCOUNT_HISTORY_TYPES: &str = r#"
export interface AccountHistoryRange {
    startHeight: number;
    endHeightExclusive: number;
}

export type AccountHistoryEvidenceRequest =
    | { kind: "block"; height: number }
    | { kind: "transaction"; txId: string };

/** Resolve null when evidence is definitively unavailable. Reject transient failures to allow retry. */
export type AccountHistoryEvidenceLoader = (request: AccountHistoryEvidenceRequest) => Promise<Uint8Array | null>;

export interface AccountHistoryCoverage {
    birthdayHeight: number;
    /** Beginning of contiguous verified shielded coverage, when present. */
    startHeight: number | null;
    endHeightExclusive: number | null;
    compatibility: "compatible" | "needsSync" | "unverifiedSpendIndex" | "unverifiedTransparentHistory";
    /** Verified shielded ranges. Check compatibility before attempting history extension. */
    ranges: AccountHistoryRange[];
}
"#;

impl WebWallet {
    #[cfg(feature = "bonsai")]
    async fn bonsai_account_seed(&self, account_id: u32, phrase: &str, passphrase: &str) -> Result<(secrecy::SecretVec<u8>, zip32::AccountId), Error> {
        use secrecy::ExposeSecret;
        use zcash_client_backend::data_api::Account;

        let seed = crate::bindgen::bonsai::mnemonic_seed(phrase, passphrase)?;
        let db = self.inner.db.read().await;
        let account = db.get_account(account_id.into())?.ok_or(Error::AccountNotFound(account_id))?;
        let derivation = account
            .source()
            .key_derivation()
            .ok_or_else(|| Error::Generic("Bonsai requires a software spending account".into()))?;
        let hd_index = derivation.account_index();
        let key = zcash_keys::keys::UnifiedSpendingKey::from_seed(&self.inner.network, seed.expose_secret(), hd_index)?;
        let ufvk = key.to_unified_full_viewing_key().encode(&self.inner.network);
        if account.ufvk().is_none_or(|stored_key| stored_key.encode(&self.inner.network) != ufvk) {
            return Err(Error::Generic("Seed does not match the wallet account".into()));
        }
        Ok((seed, hd_index))
    }

    #[cfg(feature = "bonsai")]
    async fn bonsai_fetch_utxos(
        &self,
        client: &mut CompactTxStreamerClient<Client>,
        receiver: &crate::bindgen::bonsai::read_utxos::ReceiverAddress,
        height: u32,
    ) -> Result<Vec<crate::bindgen::bonsai::read_utxos::BonsaiUtxo>, Error> {
        use crate::bindgen::bonsai::read_utxos;
        use zcash_client_backend::proto::service::GetAddressUtxosArg;

        let response = tokio_with_wasm::alias::time::timeout(
            self.inner.chain_data_timeout(),
            client.get_address_utxos(GetAddressUtxosArg {
                addresses: vec![receiver.address.clone()],
                start_height: 0,
                max_entries: 0,
            }),
        )
        .await
        .map_err(|_| tonic::Status::deadline_exceeded("Bonsai UTXO request timed out"))??;
        read_utxos::validate_replies(receiver, height, response.into_inner().address_utxos)
    }

    #[cfg(feature = "bonsai")]
    async fn bonsai_block_hash(&self, client: &mut CompactTxStreamerClient<Client>, height: u32) -> Result<String, Error> {
        use zcash_client_backend::proto::service::BlockId;

        let block = tokio_with_wasm::alias::time::timeout(
            self.inner.chain_data_timeout(),
            client.get_block(BlockId {
                height: height.into(),
                hash: vec![],
            }),
        )
        .await
        .map_err(|_| tonic::Status::deadline_exceeded("Bonsai chain checkpoint request timed out"))??
        .into_inner();
        if block.height != u64::from(height) || block.hash.len() != 32 {
            return Err(Error::Generic("Invalid Bonsai chain checkpoint".into()));
        }
        Ok(hex::encode(block.hash))
    }

    #[cfg(feature = "bonsai")]
    async fn bonsai_receiver_funds(
        &self,
        client: &mut CompactTxStreamerClient<Client>,
        receiver: &crate::bindgen::bonsai::read_utxos::ReceiverAddress,
        height: u32,
    ) -> Result<crate::bindgen::bonsai::read_utxos::ReceiverFunds, Error> {
        use crate::bindgen::bonsai::read_utxos;
        use zcash_client_backend::proto::service::TxFilter;
        use zcash_primitives::transaction::Transaction;

        let mut coins = self.bonsai_fetch_utxos(client, receiver, height).await?;
        for coin in &mut coins {
            let raw = tokio_with_wasm::alias::time::timeout(
                self.inner.chain_data_timeout(),
                client.get_transaction(TxFilter {
                    hash: coin.outpoint.hash().to_vec(),
                    ..Default::default()
                }),
            )
            .await
            .map_err(|_| tonic::Status::deadline_exceeded("Bonsai funding transaction request timed out"))??
            .into_inner();
            let mut bytes = raw.data.as_slice();
            let tx = Transaction::read_and_validate_v7(&mut bytes).map_err(|_| tonic::Status::data_loss("Invalid Bonsai funding transaction"))?;
            if !bytes.is_empty() {
                return Err(Error::FailedToCreateTransaction);
            }
            read_utxos::validate_prevout(coin, receiver, &tx, raw.height)?;
        }
        let db = self.inner.db.read().await;
        read_utxos::receiver_funds(&db, self.inner.query_confirmations_policy(), height, &coins)
    }

    #[cfg(feature = "bonsai")]
    async fn bonsai_source_address(&self, account_id: u32, receiver_index: u32) -> Result<String, Error> {
        self.inner
            .db
            .read()
            .await
            .bonsai_receivers(account_id.into())?
            .get(&receiver_index)
            .cloned()
            .ok_or_else(|| Error::Generic("Derive or discover the Bonsai receiver before quoting".into()))
    }

    #[cfg(feature = "bonsai")]
    async fn bonsai_prepare_transfer(
        &self,
        account_id: u32,
        source: &str,
        recipient: &str,
        value_zats: Option<u64>,
        expiry_delta_blocks: Option<u32>,
        previous: Option<(u32, &str)>,
    ) -> Result<crate::bindgen::bonsai::spend::PreparedTransfer, Error> {
        use crate::bindgen::bonsai::{read_utxos, spend};
        use zcash_protocol::value::Zatoshis;

        let amount = value_zats.map(Zatoshis::from_u64).transpose()?;
        let payment_recipient = spend::PaymentRecipient::parse(self.inner.network, recipient, expiry_delta_blocks)?;
        let receiver = read_utxos::parse_receiver(self.inner.network, source)?;
        let ironwood = matches!(payment_recipient.destination, spend::Destination::Ironwood(_));
        let (height, block_hash, coins, amounts, ironwood_anchor) = self
            .inner
            .with_bonsai_scanned_read(ironwood, async |mut client, height| {
                let block_hash = self.bonsai_block_hash(&mut client, height).await?;
                let ironwood_anchor = if ironwood && previous.is_none() {
                    Some(self.inner.bonsai_ironwood_anchor(height.into(), &block_hash).await?)
                } else {
                    None
                };
                let mut coins = self.bonsai_receiver_funds(&mut client, &receiver, height).await?.spendable;
                let amounts = spend::select_payment_inputs(self.inner.network, &mut coins, height, &payment_recipient, amount)?;
                if self.bonsai_block_hash(&mut client, height).await? != block_hash {
                    return Err(Error::BonsaiQuoteChanged);
                }
                if let Some((prior_height, prior_hash)) = previous
                    && (height < prior_height
                        || (height == prior_height && block_hash != prior_hash)
                        || (height > prior_height && self.bonsai_block_hash(&mut client, prior_height).await? != prior_hash))
                {
                    return Err(Error::BonsaiQuoteChanged);
                }
                Ok((height, block_hash, coins, amounts, ironwood_anchor))
            })
            .await?;
        let quote = spend::TransferQuote::new(account_id, source, recipient, amount, &coins, &amounts, expiry_delta_blocks);
        Ok(spend::PreparedTransfer {
            recipient: payment_recipient,
            amounts,
            quote,
            receiver,
            coins,
            ironwood_anchor,
            height,
            block_hash,
        })
    }

    #[cfg(feature = "bonsai")]
    async fn bonsai_receiver_history(
        &self,
        client: &mut CompactTxStreamerClient<Client>,
        receiver: &crate::bindgen::bonsai::read_utxos::ReceiverAddress,
        start: u32,
        end: u32,
    ) -> Result<crate::bindgen::bonsai::read_utxos::ReceiverHistory, Error> {
        use crate::bindgen::bonsai::read_utxos;
        use zcash_client_backend::proto::service::{BlockId, BlockRange, TransparentAddressBlockFilter};
        use zcash_primitives::transaction::Transaction;

        let mut history = read_utxos::ReceiverHistory::default();
        if start > end {
            return Ok(history);
        }
        let block = |height: u32| BlockId {
            height: height.into(),
            hash: vec![],
        };
        let request = TransparentAddressBlockFilter {
            address: receiver.address.clone(),
            range: Some(BlockRange {
                start: Some(block(start)),
                end: Some(block(end)),
                pool_types: vec![],
            }),
        };
        let response = tokio_with_wasm::alias::time::timeout(self.inner.chain_data_timeout(), async {
            let mut stream = client.get_taddress_transactions(request).await?.into_inner();
            while let Some(raw) = stream.message().await? {
                if !(u64::from(start)..=u64::from(end)).contains(&raw.height) {
                    return Err(tonic::Status::data_loss("Bonsai transaction outside its requested range").into());
                }
                // Only V7 transactions can contain Bonsai receivers.
                let mut bytes = raw.data.as_slice();
                let tx = Transaction::read_and_validate_v7(&mut bytes).map_err(|_| tonic::Status::data_loss("Invalid Bonsai history transaction"))?;
                if !bytes.is_empty() {
                    return Err(tonic::Status::data_loss("Trailing bytes in Bonsai history transaction").into());
                }
                history.record(&tx, receiver, raw.height as u32)?;
            }
            Ok::<_, Error>(history)
        })
        .await
        .map_err(|_| tonic::Status::deadline_exceeded("Bonsai history request timed out"))?;
        response
    }

    #[cfg(target_arch = "wasm32")]
    async fn has_applied_sync_journal(&self, entry: &[u8]) -> Result<bool, Error> {
        use zcash_protocol::consensus::BlockHeight;

        if self.applied_sync_journal.borrow().is_empty() || entry.len() < 12 {
            return Ok(false);
        }
        let db = self.inner.sync_db_read("check_applied_journal").await;
        let revision = db.chain_state_revision();
        let digest = sync_journal_digest(entry);
        if !self
            .applied_sync_journal
            .borrow()
            .iter()
            .any(|(applied_revision, applied_digest)| applied_revision == &revision && *applied_digest == digest)
        {
            return Ok(false);
        }
        let start = BlockHeight::from_u32(u32::from_le_bytes(entry[..4].try_into().unwrap()));
        let end = BlockHeight::from_u32(u32::from_le_bytes(entry[4..8].try_into().unwrap()));
        Ok(!db
            .suggest_scan_ranges()?
            .iter()
            .any(|pending| start < pending.block_range().end && pending.block_range().start < end))
    }

    fn parse_zero_indexer_options(value: JsValue) -> Result<(Vec<Client>, Duration), Error> {
        if value.is_null_or_undefined() {
            return Ok((vec![], DEFAULT_ZERO_INDEXER_SEND_TIMEOUT));
        }
        // serde-wasm-bindgen does not reject unknown object keys on its own.
        for key in js_sys::Reflect::own_keys(&value).map_err(Error::Js)? {
            if !matches!(key.as_string().as_deref(), Some("urls" | "sendTimeoutMs")) {
                return Err(Error::Generic("Zero-indexer options contain an unsupported key".into()));
            }
        }
        let options: ZeroIndexerOptions = serde_wasm_bindgen::from_value(value)?;
        let mut urls = Vec::with_capacity(options.urls.len());
        for url in options.urls {
            let url = url.trim();
            if url.is_empty() {
                return Err(Error::Generic("Zero-indexer URL must not be empty".into()));
            }
            if !urls.iter().any(|existing| existing == url) {
                urls.push(url.to_string());
            }
        }
        let timeout = options
            .send_timeout_ms
            .map(|value| Duration::from_millis(u64::from(value.get())))
            .unwrap_or(DEFAULT_ZERO_INDEXER_SEND_TIMEOUT);
        let options = FetchOptions::default().timeout(ZERO_INDEXER_FETCH_TIMEOUT);
        Ok((urls.into_iter().map(|url| Client::new_with_options(url, options.clone())).collect(), timeout))
    }

    fn parse_lightwalletd_options(
        primary_url: &str,
        value: JsValue,
    ) -> Result<(Client, Vec<Client>, Duration, Duration, usize, TransparentHistoryMode, Vec<Vec<usize>>), Error> {
        let options: LightwalletdOptions = if value.is_null_or_undefined() {
            LightwalletdOptions::default()
        } else {
            for key in js_sys::Reflect::own_keys(&value).map_err(Error::Js)? {
                if !matches!(
                    key.as_string().as_deref(),
                    Some(
                        "fallbackUrls"
                            | "requestTimeoutMs"
                            | "streamIdleTimeoutMs"
                            | "streamTotalTimeoutMs"
                            | "transparentHistoryConcurrency"
                            | "transparentHistoryMode"
                    )
                ) {
                    return Err(Error::Generic("Lightwalletd options contain an unsupported key".into()));
                }
            }
            serde_wasm_bindgen::from_value(value)?
        };
        let parse_timeout = |name, timeout_ms: Option<NonZeroU32>, default| -> Result<Duration, Error> {
            if let Some(timeout_ms) = timeout_ms {
                // Browser timers use signed 32-bit milliseconds.
                i32::try_from(timeout_ms.get()).map_err(|_| Error::Generic(format!("Lightwalletd {name} must fit in a signed 32-bit integer")))?;
                Ok(Duration::from_millis(timeout_ms.get().into()))
            } else {
                Ok(default)
            }
        };
        let request_timeout = parse_timeout("requestTimeoutMs", options.request_timeout_ms, DEFAULT_LIGHTWALLETD_REQUEST_TIMEOUT)?;
        let stream_idle_timeout = parse_timeout("streamIdleTimeoutMs", options.stream_idle_timeout_ms, DEFAULT_BLOCK_STREAM_IDLE_TIMEOUT)?;
        let stream_total_timeout = parse_timeout(
            "streamTotalTimeoutMs",
            options.stream_total_timeout_ms,
            DEFAULT_LIGHTWALLETD_STREAM_TOTAL_TIMEOUT,
        )?;
        let primary_url = primary_url.trim().trim_end_matches('/');
        let mut urls = vec![primary_url.to_owned()];
        for url in &options.fallback_urls {
            let url = url.trim().trim_end_matches('/');
            if url.is_empty() {
                return Err(Error::Generic("Lightwalletd fallback URL must not be empty".into()));
            }
            if !urls.iter().any(|existing| existing == url) {
                urls.push(url.to_owned());
            }
        }
        let make_client = |url| {
            Client::new_with_options(url, FetchOptions::default().timeout(request_timeout))
                .with_lightwalletd_stream_timeouts(request_timeout, stream_total_timeout)
        };
        let nu8_rpc_groups = crate::wallet::group_lightwalletd_endpoints(&urls);
        let mut urls = urls.into_iter();
        let primary = make_client(urls.next().expect("primary URL"));
        Ok((
            primary,
            urls.map(make_client).collect(),
            request_timeout,
            stream_idle_timeout,
            options
                .transparent_history_concurrency
                .unwrap_or(crate::wallet::DEFAULT_TRANSPARENT_HISTORY_CONCURRENCY),
            options.transparent_history_mode,
            nu8_rpc_groups,
        ))
    }

    #[cfg(feature = "voting")]
    #[allow(dead_code)]
    pub(crate) fn shared_inner(&self) -> MemoryWallet<tonic_web_wasm_client::Client> {
        self.inner.clone()
    }

    pub fn client(&self) -> CompactTxStreamerClient<tonic_web_wasm_client::Client> {
        self.inner.client.clone()
    }

    pub fn inner_mut(&mut self) -> &mut MemoryWallet<tonic_web_wasm_client::Client> {
        &mut self.inner
    }

    async fn ensure_spendability_consistent(&self, account_id: AccountId) -> Result<(), Error> {
        let diagnostics = self.inner.spendability_diagnostics(account_id).await?;
        if diagnostics.incomplete_note_count() > 0 {
            Err(Error::SpendabilityMetadataIncomplete {
                account_id: *account_id,
                note_count: diagnostics.incomplete_note_count(),
                value_zats: diagnostics.incomplete_value().into(),
            })
        } else {
            Ok(())
        }
    }

    async fn diagnose_transfer_result<T>(&self, account_id: AccountId, result: Result<T, Error>) -> Result<T, Error> {
        if matches!(&result, Err(Error::InsufficientTransferFunds(_))) {
            self.ensure_spendability_consistent(account_id).await?;
        }
        result
    }
}

#[wasm_bindgen]
impl WebWallet {
    /// The policy is runtime configuration. Supply it again when restoring db_bytes.
    /// Omitting it or passing null uses ConfirmationsPolicy::default().
    #[wasm_bindgen(constructor)]
    pub fn new(
        network: &str,
        lightwalletd_url: &str,
        #[wasm_bindgen(unchecked_optional_param_type = "Uint8Array | null")] db_bytes: Option<Box<[u8]>>,
        #[wasm_bindgen(unchecked_optional_param_type = "ConfirmationsPolicy | null")] confirmations_policy: JsValue,
        #[wasm_bindgen(unchecked_optional_param_type = "CompactBlockCdnOptions | null")] compact_block_cdn: JsValue,
        #[wasm_bindgen(unchecked_optional_param_type = "ZeroIndexerOptions | null")] zero_indexer_options: JsValue,
        #[wasm_bindgen(unchecked_optional_param_type = "LightwalletdOptions | null")] lightwalletd_options: JsValue,
    ) -> Result<WebWallet, Error> {
        let network = Network::from_str(network)?;
        let confirmations_policy = if confirmations_policy.is_null_or_undefined() {
            ConfirmationsPolicy::default()
        } else {
            // serde-wasm-bindgen's struct deserializer does not visit unknown keys.
            for key in js_sys::Reflect::own_keys(&confirmations_policy).map_err(Error::Js)? {
                if !matches!(key.as_string().as_deref(), Some("trusted" | "untrusted")) {
                    return Err(Error::Generic("Confirmations policy only accepts trusted and untrusted".into()));
                }
            }
            let options: ConfirmationsPolicyOptions = serde_wasm_bindgen::from_value(confirmations_policy)?;
            options.try_into()?
        };
        let (client, fallback_clients, request_timeout, stream_idle_timeout, transparent_history_concurrency, transparent_history_mode, nu8_rpc_groups) =
            Self::parse_lightwalletd_options(lightwalletd_url, lightwalletd_options)?;
        let compact_block_cdn = if compact_block_cdn.is_null_or_undefined() {
            None
        } else {
            Some(serde_wasm_bindgen::from_value::<CompactBlockCdnOptions>(compact_block_cdn)?.try_into()?)
        };
        let (zero_indexer_clients, zero_indexer_send_timeout) = Self::parse_zero_indexer_options(zero_indexer_options)?;

        let db = match db_bytes {
            Some(bytes) => {
                tracing::info!("Serialized db was provided to constructor. Attempting to deserialize");
                MemoryWalletDb::decode_new(bytes.as_ref(), network, PRUNING_DEPTH)?
            }
            None => MemoryWalletDb::new(network, PRUNING_DEPTH),
        };

        let mut inner = Wallet::new_with_runtime_config(
            db,
            client,
            zero_indexer_clients,
            network,
            confirmations_policy,
            compact_block_cdn,
            zero_indexer_send_timeout,
        )?;
        inner.set_lightwalletd_options(fallback_clients, request_timeout, stream_idle_timeout, nu8_rpc_groups);
        inner.set_transparent_history_concurrency(transparent_history_concurrency)?;
        inner.set_transparent_history_mode(transparent_history_mode);
        Ok(Self {
            inner,
            #[cfg(target_arch = "wasm32")]
            sync_download: Rc::default(),
            #[cfg(target_arch = "wasm32")]
            applied_sync_journal: Rc::default(),
        })
    }

    pub fn set_zero_indexer_options(&mut self, #[wasm_bindgen(unchecked_param_type = "ZeroIndexerOptions | null")] options: JsValue) -> Result<(), Error> {
        let (clients, timeout) = Self::parse_zero_indexer_options(options)?;
        self.inner.set_zero_indexer_options(clients, timeout);
        Ok(())
    }

    pub async fn create_account(
        &self,
        account_name: &str,
        seed_phrase: &str,
        account_hd_index: u32,
        birthday_height: Option<u32>,
        passphrase: Option<String>,
    ) -> Result<u32, Error> {
        tracing::info!("Create account called");
        self.inner
            .create_account(
                account_name,
                seed_phrase,
                passphrase.as_deref().unwrap_or(""),
                account_hd_index,
                birthday_height,
                None,
            )
            .await
            .map(|id| *id)
    }

    /// Reports the transactions whose enhancement has not completed, so that a caller can tell the
    /// user that some transaction data still needs refreshing instead of showing a stale history.
    ///
    /// The list is derived from the wallet's persistent request queue, so it survives a snapshot
    /// restore; the per-transaction failure details are remembered only for this instance.
    ///
    /// # Returns
    ///
    /// `{ deferredEnhancements: [{ txid, kind?, attempts }] }`, where `txid` is canonical
    /// (byte-reversed) hexadecimal and `kind` is `"fetch"` when the transaction could not be
    /// downloaded or `"decode"` when its bytes were unusable.
    ///
    /// A failure while writing the wallet is reported by the sync itself, not here, because the
    /// wallet may hold a partial update that a caller must not build on.
    ///
    /// `transparentHistoryIncomplete` is set while the wallet knows of transparent address history
    /// it has not read yet, so an output on one of those addresses may already have been spent.
    /// It does not mean transparent payments are unavailable: a build is only refused when it
    /// would draw on one of the addresses still being read, and it succeeds again once that
    /// history is read.
    ///
    /// That refusal is thrown as an `Error` whose `name` is `"TransparentHistoryIncomplete"`; the
    /// message carries the reason. Only errors a caller is expected to handle carry a name this
    /// way (`"TransparentHistoryIncomplete"`, `"TransactionNotFound"` with a `txId` property, and
    /// `"TransactionSubmissionUnknown"`); everything else arrives as a plain `Error` whose message
    /// describes what went wrong.
    ///
    /// A transaction that keeps failing is retried less often as `attempts` grows, so a stuck
    /// request cannot cost an attempt on every sync; it is never dropped, and
    /// `enhance_transaction` retries it immediately on request.
    pub async fn get_sync_diagnostics(&self) -> Result<JsValue, Error> {
        let diagnostics = self.inner.sync_diagnostics().await?;
        serde_wasm_bindgen::to_value(&diagnostics).map_err(|error| Error::Generic(format!("Unable to serialize sync diagnostics: {error}")))
    }

    /// Processes due transparent address history when background mode is enabled.
    ///
    /// A positive budget limits when new address queries may start. Active streams can finish
    /// after the budget expires. Aborting drops active work and preserves cursors for unfinished
    /// ranges. Callers persist completed work by saving the wallet snapshot.
    #[cfg(target_arch = "wasm32")]
    pub async fn process_transparent_history_slice(&self, budget_ms: u32, signal: &web_sys::AbortSignal) -> Result<JsTransparentHistorySliceResult, Error> {
        use wasm_bindgen::JsCast;

        let result = self
            .inner
            .process_transparent_history_slice(Duration::from_millis(budget_ms.into()), signal)
            .await?;
        Ok(serde_wasm_bindgen::to_value(&result)?.unchecked_into())
    }

    /// Attempts to enhance the given transaction immediately, and reports any failure to the
    /// caller.
    ///
    /// Ordinary syncing retries a queued request by itself; this is for a user who knows about a
    /// transaction (for example from an exchange) that the wallet has not picked up yet.
    ///
    /// # Arguments
    ///
    /// * `txid` - The transaction id in canonical (byte-reversed) hexadecimal.
    pub async fn enhance_transaction(&self, txid: String) -> Result<(), Error> {
        let txid = TxId::from_hex(&txid).map_err(|_| Error::InvalidTransactionId(txid.clone()))?;
        self.inner.enhance_transaction(txid).await
    }

    pub async fn sync(&self) -> Result<(), Error> {
        // Record start time
        let start_time = js_sys::Date::now();

        self.inner.sync().await?;

        // Calculate elapsed time in seconds
        let end_time = js_sys::Date::now();
        let elapsed_seconds = (end_time - start_time) / 1000.0;
        tracing::info!("⏱️ Sync completed in {:.2} seconds", elapsed_seconds);

        Ok(())
    }

    /// Runs a single batch of the sync process without looping.
    /// Returns `true` if a scan range was processed, `false` if no scan ranges were suggested.
    pub async fn sync_next_batch(&self, batch_size: Option<u32>) -> Result<bool, Error> {
        let start_time = js_sys::Date::now();

        let processed_batch = self.inner.sync_next_batch(batch_size).await?;

        let end_time = js_sys::Date::now();
        let elapsed_seconds = (end_time - start_time) / 1000.0;
        tracing::info!(
            "⏱️ Sync next batch completed in {:.2} seconds, processed_batch: {}",
            elapsed_seconds,
            processed_batch
        );

        Ok(processed_batch)
    }

    /// Runs a single batch using the optimized scanning strategy.
    /// Returns `true` if a scan range was processed, `false` if no scan ranges were suggested.
    pub async fn sync_next_batch_optimized(&self, batch_size: Option<u32>) -> Result<bool, Error> {
        let start_time = js_sys::Date::now();

        let processed_batch = self.inner.sync_next_batch_optimized(batch_size).await?;

        let end_time = js_sys::Date::now();
        let elapsed_seconds = (end_time - start_time) / 1000.0;
        tracing::info!(
            "⏱️ Optimized sync next batch completed in {:.2} seconds, processed_batch: {}",
            elapsed_seconds,
            processed_batch
        );

        Ok(processed_batch)
    }

    /// Return balances tracked by wallet sync. Bonsai outputs are queried separately
    /// and are excluded from the unshielded balance and account total.
    pub async fn get_wallet_summary(&self) -> Result<Option<WalletSummary>, Error> {
        let Some((summary, shieldable_balances)) = self.inner.get_wallet_summary_with_shieldable_balances().await? else {
            return Ok(None);
        };
        let mut summary = WalletSummary::try_from(summary)?;
        for (account_id, balance) in &mut summary.account_balances {
            balance.unshielded_shieldable_balance = shieldable_balances
                .get(&AccountId::from(*account_id))
                .copied()
                .unwrap_or(zcash_protocol::value::Zatoshis::ZERO)
                .into();
        }
        Ok(Some(summary))
    }

    /// Get the birthday height for a specific account
    ///
    /// # Arguments
    ///
    /// * `account_id` - The account ID to get the birthday height for
    ///
    /// # Returns
    ///
    /// The birthday height (block height) for the specified account
    ///
    /// # Example
    ///
    /// ```javascript
    /// const accountId = 0;
    /// const birthdayHeight = await wallet.get_account_birthday(accountId);
    /// console.log(`Account ${accountId} birthday height: ${birthdayHeight}`);
    /// ```
    pub async fn get_account_birthday(&self, account_id: u32) -> Result<u32, Error> {
        self.inner.get_account_birthday(AccountId::from(account_id)).await
    }

    /// Get the Unix timestamp of a block at a given height
    ///
    /// # Arguments
    ///
    /// * `height` - The block height
    ///
    /// # Returns
    ///
    /// Unix timestamp (seconds since epoch) when the block was mined
    ///
    /// # Example
    ///
    /// ```javascript
    /// const height = 2855000;
    /// const timestamp = await wallet.get_block_time(height);
    /// const date = new Date(timestamp * 1000);
    /// console.log(`Block ${height} was mined at: ${date}`);
    /// ```
    pub async fn get_block_time(&self, height: u32) -> Result<u32, Error> {
        self.inner.get_block_time(height).await
    }

    /// Get the latest block height from the blockchain
    ///
    /// # Returns
    ///
    /// The current chain tip height
    ///
    /// # Example
    ///
    /// ```javascript
    /// const latestHeight = await wallet.get_latest_height();
    /// console.log(`Current blockchain height: ${latestHeight}`);
    /// ```
    pub async fn get_latest_height(&self) -> Result<u32, Error> {
        self.inner.get_latest_height().await
    }

    /// Returns the configured NU6.3 activation height for the selected network.
    pub fn get_ironwood_activation_height(&self) -> Option<u32> {
        self.inner.ironwood_activation_height()
    }

    /// Scans the pending blocks within the requested range and commits the results together.
    ///
    /// The range is half-open and is clamped to the wallet birthday and known chain tip.
    /// The wallet needs an account and a known chain tip. An already scanned or empty range
    /// requires no sync. If the call fails, the wallet keeps its prior scan results.
    pub async fn rescan_range(&self, start_height: u32, end_height: u32) -> Result<(), Error> {
        self.inner
            .rescan_range(
                zcash_protocol::consensus::BlockHeight::from_u32(start_height),
                zcash_protocol::consensus::BlockHeight::from_u32(end_height),
            )
            .await
    }

    /// Returns half-open, account-specific shielded coverage and eligibility to extend it.
    #[wasm_bindgen(unchecked_return_type = "AccountHistoryCoverage")]
    pub async fn get_account_history_coverage(&self, account_id: f64) -> Result<JsValue, Error> {
        let coverage = self.inner.get_account_history_coverage(AccountId::from(history_uint32(account_id)?)).await?;
        serde::Serialize::serialize(&coverage, &serde_wasm_bindgen::Serializer::new().serialize_missing_as_null(true))
            .map_err(|error| Error::Generic(error.to_string()))
    }

    /// Prepends a half-open batch of at most 500 blocks, ending at the account's current birthday.
    /// Transparent accounts need raw blocks and parent transactions from a public chain-data source.
    /// If the transparent prefix cannot be proven empty, returns `unverifiedTransparentHistory`
    /// with the original coverage. The loader must not call wallet methods during the batch.
    /// Persist the resulting wallet snapshot before requesting the next adjacent batch.
    #[wasm_bindgen(unchecked_return_type = "AccountHistoryCoverage")]
    pub async fn extend_account_history_batch(
        &self,
        account_id: f64,
        start_height: f64,
        end_exclusive: f64,
        #[wasm_bindgen(unchecked_optional_param_type = "AccountHistoryEvidenceLoader")] load_evidence: Option<js_sys::Function>,
    ) -> Result<JsValue, Error> {
        use zcash_protocol::consensus::BlockHeight;
        let account = AccountId::from(history_uint32(account_id)?);
        let start = BlockHeight::from_u32(history_uint32(start_height)?);
        let end = BlockHeight::from_u32(history_uint32(end_exclusive)?);
        let coverage = if let Some(loader) = load_evidence {
            self.inner.extend_account_history_batch_with_evidence(
                account, start, end,
                Some(async |request| load_account_history_evidence(&loader, request).await),
            ).await?
        } else {
            self.inner.extend_account_history_batch(account, start, end).await?
        };
        serde::Serialize::serialize(&coverage, &serde_wasm_bindgen::Serializer::new().serialize_missing_as_null(true))
            .map_err(|error| Error::Generic(error.to_string()))
    }

    /// Find the block height closest to a given Unix timestamp
    ///
    /// Uses binary search to efficiently locate the block height corresponding
    /// to a specific time. Useful for determining wallet birthday heights based
    /// on dates.
    ///
    /// # Arguments
    ///
    /// * `time` - Unix timestamp (seconds since epoch)
    ///
    /// # Returns
    ///
    /// Block height closest to the given timestamp (within ~1000 blocks precision)
    ///
    /// # Example
    ///
    /// ```javascript
    /// // Find block height for January 1, 2024
    /// const timestamp = Math.floor(new Date('2024-01-01').getTime() / 1000);
    /// const height = await wallet.get_block_by_time(timestamp);
    /// console.log(`Block height at 2024-01-01: ${height}`);
    ///
    /// // Use as birthday height when importing a wallet
    /// const birthdayTimestamp = Math.floor(new Date('2023-06-15').getTime() / 1000);
    /// const birthdayHeight = await wallet.get_block_by_time(birthdayTimestamp);
    /// ```
    pub async fn get_block_by_time(&self, time: u32) -> Result<u32, Error> {
        self.inner.get_block_by_time(time).await
    }

    #[wasm_bindgen(unchecked_return_type = "MempoolReceive[]")]
    pub async fn scan_mempool_transactions(
        &self,
        #[wasm_bindgen(unchecked_param_type = "Uint8Array[]")] transactions: js_sys::Array,
        bonsai_defaults: Option<js_sys::Map<js_sys::Number, js_sys::JsString>>,
    ) -> Result<JsValue, Error> {
        if !js_sys::Array::is_array(&transactions) {
            return Err(Error::Generic("Expected an array of raw transactions".into()));
        }
        let raw = transactions.iter().filter_map(|value| {
            let bytes = value.dyn_into::<js_sys::Uint8Array>().ok()?;
            (bytes.length() as usize <= zcash_protocol::constants::MAX_BLOCK_BYTES).then(|| bytes.to_vec())
        });
        let defaults = bonsai_defaults
            .map(|map| serde_wasm_bindgen::from_value(map.into()))
            .transpose()?
            .unwrap_or_default();
        let receives = mempool::scan(&self.inner.db, raw, &defaults).await?;
        serde_wasm_bindgen::to_value(&receives).map_err(Error::from)
    }

    pub async fn get_transaction_history(&self, account_id: u32) -> Result<JsValue, Error> {
        if let Err(error) = self.inner.process_pending_transaction_requests().await {
            tracing::warn!("Unable to enhance transaction history: {error}");
        }
        let db = self.inner.sync_db_read("read_transaction_history").await;
        let account = AccountId::from(account_id);
        let rows = db.get_transaction_history(account).into_iter().map(|mut entry| {
            let mut funding_source = None;
            if entry.kind == "send"
                && let Ok(bytes) = entry.txid.as_slice().try_into()
                && let Some((source, amount)) = native_pq_payment(&db, account, TxId::from_bytes(bytes))
            {
                entry.amount_zatoshis = amount;
                funding_source = Some(source);
            }
            HistoryRow { entry, funding_source }
        });
        serde::Serializer::collect_seq(&serde_wasm_bindgen::Serializer::new().serialize_maps_as_objects(true), rows).map_err(Error::from)
    }

    /// Journal-aware sync: download + scan one batch, return journal data for persistence.
    /// Returns null if fully synced, or Uint8Array with journal entry data.
    /// When `refresh` is false, session setup is skipped (call `sync_session_setup`
    /// once at the start of the catch-up session first).
    pub async fn prepare_sync_batch(&self, batch_size: Option<u32>, refresh: bool) -> Result<Option<Box<[u8]>>, Error> {
        let start_time = js_sys::Date::now();

        let result = self.inner.prepare_sync_batch(batch_size, refresh).await?;

        let elapsed_seconds = (js_sys::Date::now() - start_time) / 1000.0;
        match &result {
            Some(data) => {
                tracing::info!(
                    "⏱️ prepare_sync_batch completed in {:.2}s, journal entry: {} bytes",
                    elapsed_seconds,
                    data.len()
                );
            }
            None => {
                tracing::info!("⏱️ prepare_sync_batch: fully synced ({:.2}s)", elapsed_seconds);
            }
        }

        Ok(result.map(|v| v.into_boxed_slice()))
    }

    #[cfg(target_arch = "wasm32")]
    pub async fn prepare_sync_batch_interruptible(
        &self,
        batch_size: Option<u32>,
        refresh: bool,
        signal: &web_sys::AbortSignal,
    ) -> Result<InterruptibleSyncBatchResult, Error> {
        use crate::wallet::PreparedSyncBatch;
        use wasm_bindgen::JsCast;

        let result = self
            .inner
            .prepare_sync_batch_interruptible(batch_size, refresh, signal, &self.sync_download)
            .await?;
        let value = match result {
            PreparedSyncBatch::Complete => JsValue::UNDEFINED,
            PreparedSyncBatch::Scanned { .. } => unreachable!("A journal batch returns its journal"),
            PreparedSyncBatch::Interrupted => JsValue::from_str("interrupted"),
            PreparedSyncBatch::RefreshInterrupted => JsValue::from_str("refresh-interrupted"),
            PreparedSyncBatch::CheckpointRequired => JsValue::from_str("checkpoint-required"),
            PreparedSyncBatch::Rewound => JsValue::from_str("rewound"),
            PreparedSyncBatch::Journal(entry) => {
                let revision = self.inner.sync_db_read("read_applied_journal_revision").await.chain_state_revision();
                let mut applied = self.applied_sync_journal.borrow_mut();
                if applied.len() == 32 {
                    applied.pop_front();
                }
                applied.push_back((revision, sync_journal_digest(&entry)));
                js_sys::Uint8Array::from(entry.as_slice()).into()
            }
        };
        Ok(value.unchecked_into())
    }

    /// Benchmark helper: download a block range over gRPC-web without scanning.
    /// Returns the number of blocks fetched. Used to probe download throughput.
    pub async fn bench_download_range(&self, start_height: u32, count: u32) -> Result<u32, Error> {
        self.inner.bench_download_range(start_height, count).await
    }

    /// Run session-level setup (subtree roots, chain tip, transparent UTXOs)
    /// once before a multi-batch catch-up so subsequent batches can skip it.
    pub async fn sync_session_setup(&self) -> Result<(), Error> {
        self.inner.sync_session_setup().await
    }

    /// Benchmark helper: one baseline journal batch with per-stage timings (ms)
    /// as JSON `{"subtree","setup","download","scan"}`, or undefined when synced.
    /// When `refresh` is false, session setup is skipped (call
    /// `sync_session_setup` once first).
    pub async fn bench_prepare_sync_batch_timed(&self, batch_size: Option<u32>, refresh: bool) -> Result<Option<String>, Error> {
        self.inner.bench_prepare_sync_batch_timed(batch_size, refresh).await
    }

    /// Optimized journal-aware sync: same as [`prepare_sync_batch`] but uses
    /// External-only IVK scanning for contiguous forward ranges.
    pub async fn prepare_sync_batch_optimized(&self, batch_size: Option<u32>) -> Result<Option<Box<[u8]>>, Error> {
        let start_time = js_sys::Date::now();

        let result = self.inner.prepare_sync_batch_optimized(batch_size).await?;

        let elapsed_seconds = (js_sys::Date::now() - start_time) / 1000.0;
        match &result {
            Some(data) => {
                tracing::info!(
                    "⏱️ prepare_sync_batch_optimized completed in {:.2}s, journal entry: {} bytes",
                    elapsed_seconds,
                    data.len()
                );
            }
            None => {
                tracing::info!("⏱️ prepare_sync_batch_optimized: fully synced ({:.2}s)", elapsed_seconds);
            }
        }

        Ok(result.map(|v| v.into_boxed_slice()))
    }

    /// Scan a journal entry for recovery (replay from base snapshot + journal).
    /// Returns true if more scan ranges remain.
    pub async fn scan_journal_entry(&self, journal_data: &[u8]) -> Result<bool, Error> {
        let start_time = js_sys::Date::now();

        let has_more = self.inner.scan_journal_entry(journal_data).await?;

        let elapsed_seconds = (js_sys::Date::now() - start_time) / 1000.0;
        tracing::info!("⏱️ scan_journal_entry completed in {:.2}s, has_more: {}", elapsed_seconds, has_more);

        Ok(has_more)
    }

    /// Replay multiple journal entries in sequence (for recovery).
    pub async fn replay_journal_entries(&self, entries: Vec<js_sys::Uint8Array>) -> Result<(), Error> {
        let entries: Vec<Vec<u8>> = entries.iter().map(|e| e.to_vec()).collect();

        let start_time = js_sys::Date::now();
        tracing::info!("Replaying {} journal entries...", entries.len());

        #[cfg(not(target_arch = "wasm32"))]
        self.inner.replay_journal_entries(entries).await?;
        #[cfg(target_arch = "wasm32")]
        for entry in entries {
            if !self.has_applied_sync_journal(&entry).await? {
                self.inner.scan_journal_entry(&entry).await?;
            }
        }

        let elapsed_seconds = (js_sys::Date::now() - start_time) / 1000.0;
        tracing::info!("⏱️ Journal replay completed in {:.2}s", elapsed_seconds);

        Ok(())
    }

    pub async fn db_to_bytes(&self) -> Result<Box<[u8]>, Error> {
        let bytes = self.inner.db_to_bytes().await?;
        Ok(bytes.into_boxed_slice())
    }

    /// The callback must complete synchronously; returned Promises are not awaited.
    /// A thrown value rejects this call unchanged.
    pub async fn db_to_bytes_chunked(&self, callback: &js_sys::Function) -> Result<(), JsValue> {
        let cb = callback.clone();
        let callback_error = Rc::new(RefCell::new(None));
        let error_in_callback = Rc::clone(&callback_error);
        let result = self
            .inner
            .db_to_bytes_chunked(move |chunk: &[u8]| {
                if error_in_callback.borrow().is_some() {
                    return;
                }
                let arr = js_sys::Uint8Array::from(chunk);
                if let Err(error) = cb.call1(&JsValue::NULL, &arr) {
                    *error_in_callback.borrow_mut() = Some(error);
                }
            })
            .await;
        if let Some(error) = callback_error.borrow_mut().take() {
            Err(error)
        } else {
            result.map_err(Into::into)
        }
    }

    #[wasm_bindgen(unchecked_return_type = "TransferResult")]
    pub async fn send_authorized_transactions(&self, txids: Vec<u8>) -> Result<JsValue, Error> {
        let txids = txids
            .chunks(32)
            .map(|txid| {
                let txid_arr: [u8; 32] = txid.try_into().map_err(|_| Error::TxIdParse)?;
                Ok(TxId::from_bytes(txid_arr))
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let txids = NonEmpty::from_vec(txids).ok_or(Error::TxIdParse)?;
        let result = self.inner.send_authorized_transactions(&txids).await?;
        Ok(serde_wasm_bindgen::to_value(&result)?)
    }

    /// Get account ID by account name
    ///
    /// # Arguments
    ///
    /// * `account_name` - The name of the account to find
    ///
    /// # Returns
    ///
    /// Returns the account ID as u32 if found
    ///
    /// # Example
    ///
    /// ```javascript
    /// const accountId = await wallet.get_account_id_by_name("MyAccount");
    /// console.log("Account ID:", accountId);
    /// ```
    pub async fn get_account_id_by_name(&self, account_name: &str) -> Result<u32, Error> {
        let account_id = self.inner.get_account_id_by_name(account_name).await?;
        Ok(*account_id)
    }

    /// Get the HD account index for an account.
    ///
    /// This returns the ZIP-32 account index that was used to derive this account's keys.
    /// Returns None if the account was imported and doesn't have derivation info.
    ///
    /// # Arguments
    ///
    /// * `account_id` - The account ID
    ///
    /// # Returns
    ///
    /// The HD account index (u32), or None if not available
    pub async fn get_account_hd_index(&self, account_id: u32) -> Result<Option<u32>, Error> {
        use zcash_client_backend::data_api::{Account, AccountPurpose, AccountSource};

        let db = self.inner.db.read().await;
        let account = db.get_account(account_id.into())?.ok_or(Error::AccountNotFound(account_id))?;

        // Get the derivation info from the account
        match account.source() {
            AccountSource::Derived { derivation, .. } => Ok(Some(u32::from(derivation.account_index()))),
            AccountSource::Imported { purpose, .. } => {
                // Imported accounts can also have derivation info in their purpose
                match purpose {
                    AccountPurpose::Spending { derivation } => Ok(derivation.as_ref().map(|d| u32::from(d.account_index()))),
                    AccountPurpose::ViewOnly => Ok(None),
                }
            }
        }
    }

    /// Read the current chain and PQ service readiness without account credentials.
    #[cfg(feature = "bonsai")]
    #[wasm_bindgen(unchecked_return_type = "BonsaiStatus")]
    pub async fn bonsai_status(&self) -> JsValue {
        use crate::wallet::BonsaiStatus;

        let status = match self.inner.bonsai_status().await {
            BonsaiStatus::Inactive => "inactive",
            BonsaiStatus::Unknown => "unknown",
            BonsaiStatus::PqUnavailable => "pq_unavailable",
            BonsaiStatus::Ready(_) => "ready",
        };
        JsValue::from_str(status)
    }

    #[cfg(feature = "bonsai")]
    pub async fn bonsai_receive_ready(&self) -> bool {
        self.inner.bonsai_receive_height(0).await.is_ok()
    }

    /// Derive and record a Bonsai receiver for a software account on an activated NU8 network.
    /// Index zero can be verified against RPC checkpoints while historical scanning is in progress.
    #[cfg(feature = "bonsai")]
    pub async fn bonsai_receive_address(&self, account_id: u32, phrase: &str, passphrase: &str, receiver_index: u32) -> Result<String, Error> {
        use crate::bindgen::bonsai;

        let height = u32::from(self.inner.bonsai_receive_height(receiver_index).await?);
        let (seed, hd_index) = self.bonsai_account_seed(account_id, phrase, passphrase).await?;
        let address = bonsai::receive_address(self.inner.network, &seed, hd_index, receiver_index, height)?;
        self.inner
            .db
            .write()
            .await
            .put_bonsai_receivers(account_id.into(), [(receiver_index, address.clone())].into())?;
        Ok(address)
    }

    /// Read the balance of one receiver using this wallet's confirmation policy.
    #[cfg(feature = "bonsai")]
    #[wasm_bindgen(unchecked_return_type = "BonsaiBalance")]
    pub async fn bonsai_get_balance(&self, address: &str) -> Result<JsValue, Error> {
        let receiver = crate::bindgen::bonsai::read_utxos::parse_receiver(self.inner.network, address)?;
        let funds = self
            .inner
            .with_bonsai_read(async |mut client, height| self.bonsai_receiver_funds(&mut client, &receiver, height).await)
            .await?;
        Ok(serde_wasm_bindgen::to_value(&funds.balance)?)
    }

    /// Read raw mined UTXOs. Use bonsai_get_balance for spendable and pending totals.
    #[cfg(feature = "bonsai")]
    #[wasm_bindgen(unchecked_return_type = "BonsaiUtxo[]")]
    pub async fn bonsai_get_utxos(&self, address: &str) -> Result<JsValue, Error> {
        use crate::bindgen::bonsai::read_utxos;

        let receiver = read_utxos::parse_receiver(self.inner.network, address)?;
        let utxos = self
            .inner
            .with_bonsai_read(async |mut client, height| self.bonsai_fetch_utxos(&mut client, &receiver, height).await)
            .await?;
        Ok(serde_wasm_bindgen::to_value(&utxos)?)
    }

    /// Recover Bonsai history and unspent outputs as of a single indexed block.
    /// Resume with the previous page's next receiver index, height and block hash.
    /// On `BonsaiDiscoveryReorg`, discard the earlier pages and restart from index zero.
    #[cfg(feature = "bonsai")]
    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(unchecked_return_type = "BonsaiDiscovery")]
    pub async fn bonsai_discover_account(
        &self,
        account_id: u32,
        phrase: &str,
        passphrase: &str,
        start_index: u32,
        limit: u32,
        checkpoint_height: Option<u32>,
        checkpoint_hash: Option<String>,
    ) -> Result<JsValue, Error> {
        use crate::bindgen::bonsai::{self, read_utxos};
        use std::collections::BTreeMap;

        if !(1..=16).contains(&limit) {
            return Err(Error::Generic("Bonsai discovery limit must be between 1 and 16".into()));
        }
        let (seed, hd_index) = self.bonsai_account_seed(account_id, phrase, passphrase).await?;
        let account = AccountId::from(account_id);
        let (birthday, stored) = {
            let db = self.inner.db.read().await;
            (u32::from(db.get_account_birthday(account)?), db.bonsai_receivers(account)?.clone())
        };
        if start_index > 0 && !stored.contains_key(&(start_index - 1)) {
            return Err(Error::Generic("Resume Bonsai discovery from a previously checked receiver".into()));
        }
        let min_confirmations = match self.inner.network {
            Network::MainNetwork => 100, // ZIP 333 recovery settlement depth.
            Network::TestNetwork => u32::from(self.inner.query_confirmations_policy().untrusted()),
        };
        let (provisioned, discovery) = self
            .inner
            .with_bonsai_read(async |mut client, tip| {
                let (height, block_hash) = match (start_index, checkpoint_height, checkpoint_hash.clone()) {
                    (0, None, None) => (tip, self.bonsai_block_hash(&mut client, tip).await?),
                    (1.., Some(height), Some(hash)) => {
                        if height == 0 || height > tip || self.bonsai_block_hash(&mut client, height).await? != hash {
                            return Err(Error::BonsaiDiscoveryReorg);
                        }
                        (height, hash)
                    }
                    _ => return Err(Error::Generic("Bonsai discovery requires the previous page's checkpoint to resume".into())),
                };
                let settled_height = (height + 1).saturating_sub(min_confirmations);
                if let Some(previous) = start_index.checked_sub(1).and_then(|index| stored.get(&index)) {
                    let receiver = read_utxos::parse_receiver(self.inner.network, previous)?;
                    let history = self.bonsai_receiver_history(&mut client, &receiver, birthday, settled_height).await?;
                    if !history.was_paid(settled_height) {
                        return Err(Error::BonsaiDiscoveryReorg);
                    }
                }
                let mut provisioned = BTreeMap::new();
                let mut receivers = Vec::new();
                let mut next_receiver_index = None;
                for index in start_index..start_index.saturating_add(limit) {
                    let address = match stored.get(&index) {
                        Some(address) => address.clone(),
                        None => bonsai::receive_address(self.inner.network, &seed, hd_index, index, height)?,
                    };
                    let receiver = read_utxos::parse_receiver(self.inner.network, &address)?;
                    let history = self.bonsai_receiver_history(&mut client, &receiver, birthday, height).await?;
                    let (discovered, was_paid) = {
                        let db = self.inner.db.read().await;
                        history.into_receiver(index, address.clone(), settled_height, &db, self.inner.query_confirmations_policy(), height)?
                    };
                    provisioned.insert(index, address);
                    receivers.push(discovered);
                    next_receiver_index = was_paid.then(|| index + 1);
                    if !was_paid {
                        break;
                    }
                }
                if self.bonsai_block_hash(&mut client, height).await? != block_hash {
                    return Err(Error::BonsaiDiscoveryReorg);
                }
                Ok((
                    provisioned,
                    read_utxos::Discovery {
                        receivers,
                        next_receiver_index,
                        height,
                        block_hash,
                    },
                ))
            })
            .await?;
        self.inner.db.write().await.put_bonsai_receivers(account, provisioned)?;
        Ok(serde_wasm_bindgen::to_value(&discovery)?)
    }

    /// Quote a fixed payment or Max from a receiver already derived or discovered for this account.
    /// `account_id` and `receiver_index` select the source. Pass the destination as `recipient` for both fixed payments and Max.
    /// Omit the amount for Max. Insufficient funds raise `InsufficientTransferFunds`.
    #[cfg(feature = "bonsai")]
    #[wasm_bindgen(unchecked_return_type = "BonsaiTransferQuote")]
    pub async fn bonsai_estimate_transfer(
        &self,
        account_id: u32,
        receiver_index: u32,
        recipient: &str,
        value_zats: Option<u64>,
        expiry_delta_blocks: Option<u32>,
    ) -> Result<JsValue, Error> {
        let source = self.bonsai_source_address(account_id, receiver_index).await?;
        let prepared = self
            .bonsai_prepare_transfer(account_id, &source, recipient, value_zats, expiry_delta_blocks, None)
            .await?;
        Ok(serde_wasm_bindgen::to_value(&prepared.quote)?)
    }

    /// Spend the confirmed funds of one Bonsai receiver using an approved Max quote.
    #[cfg(feature = "bonsai")]
    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(unchecked_return_type = "TransferResult")]
    pub async fn bonsai_send_all(
        &self,
        account_id: u32,
        phrase: &str,
        passphrase: &str,
        receiver_index: u32,
        recipient: &str,
        approved_quote_id: &str,
        expiry_delta_blocks: Option<u32>,
    ) -> Result<JsValue, Error> {
        self.bonsai_transfer(
            account_id,
            phrase,
            passphrase,
            receiver_index,
            recipient,
            approved_quote_id,
            None,
            expiry_delta_blocks,
        )
        .await
    }

    /// Pay from one Bonsai receiver after verifying the approved quote. Omit the amount for Max.
    /// Throws `BonsaiQuoteChanged` before submission when the quote can no longer be honored.
    #[cfg(feature = "bonsai")]
    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(unchecked_return_type = "TransferResult")]
    pub async fn bonsai_transfer(
        &self,
        account_id: u32,
        phrase: &str,
        passphrase: &str,
        receiver_index: u32,
        recipient: &str,
        approved_quote_id: &str,
        value_zats: Option<u64>,
        expiry_delta_blocks: Option<u32>,
    ) -> Result<JsValue, Error> {
        use crate::bindgen::bonsai::spend;
        use zcash_client_backend::{
            data_api::{SentTransaction, SentTransactionOutput},
            wallet::Recipient,
        };

        let recipient_address = ZcashAddress::try_from_encoded(recipient)?;
        let source = self.bonsai_source_address(account_id, receiver_index).await?;
        let (seed, hd_index) = self.bonsai_account_seed(account_id, phrase, passphrase).await?;
        let prepared = self
            .bonsai_prepare_transfer(account_id, &source, recipient, value_zats, expiry_delta_blocks, None)
            .await
            .map_err(bonsai_requote_if_insufficient)?;
        prepared.quote.require_approval(approved_quote_id)?;
        let expiry_time = prepared.recipient.expiry_time;
        let payment = spend::prepare_payment(
            self.inner.network,
            &seed,
            hd_index,
            receiver_index,
            &prepared.receiver,
            &prepared.coins,
            prepared.height,
            prepared.recipient,
            prepared.ironwood_anchor,
            prepared.amounts,
        )?
        .sign()?;
        let refreshed = self
            .bonsai_prepare_transfer(
                account_id,
                &source,
                recipient,
                value_zats,
                expiry_delta_blocks,
                Some((prepared.height, &prepared.block_hash)),
            )
            .await
            .map_err(bonsai_requote_if_insufficient)?;
        refreshed.quote.require_approval(approved_quote_id)?;
        let target = refreshed.height + 1;
        if payment.tx.expiry_height() < target.into() {
            return Err(Error::BonsaiQuoteChanged);
        }
        let inputs = prepared.coins.into_iter().map(|coin| coin.outpoint).collect();
        let outputs = [SentTransactionOutput::from_parts(
            payment.output_index,
            Recipient::External {
                recipient_address,
                output_pool: payment.output_pool,
            },
            payment.value,
            None,
        )];
        {
            let mut db = self.inner.db.write().await;
            db.ensure_pq_inputs_available(&inputs, target.into()).map_err(bonsai_input_error)?;
            spend::check_expiry_time(expiry_time)?;
            db.store_transactions_to_be_sent(&[SentTransaction::new(
                &payment.tx,
                time::OffsetDateTime::now_utc(),
                target.into(),
                account_id.into(),
                &outputs,
                payment.fee,
                &[],
            )])?;
        }
        let result = self.inner.send_authorized_transactions(&NonEmpty::new(payment.tx.txid())).await?;
        Ok(serde_wasm_bindgen::to_value(&result)?)
    }

    /// List the user-facing shielded receiving addresses generated for an account.
    ///
    /// The wallet database also stores Unified Addresses used to discover transparent
    /// receivers. Those internal records are excluded unless they are the account's default
    /// address. Results are ordered by diversifier index from oldest to newest.
    pub async fn list_shielded_addresses(&self, account_id: u32) -> Result<JsValue, Error> {
        use std::collections::HashSet;
        use zcash_client_backend::data_api::Account;
        use zcash_keys::address::Address;
        use zcash_keys::keys::UnifiedAddressRequest;

        let account_ref = AccountId::from(account_id);
        let (account, address_infos) = {
            let db = self.inner.db.read().await;
            let account = db.get_account(account_ref)?.ok_or(Error::AccountNotFound(account_id))?;
            (account, db.list_addresses(account_ref)?)
        };
        let (default_address, _) = account.uivk().default_address(UnifiedAddressRequest::AllAvailableKeys)?;

        let mut seen = HashSet::new();
        let mut addresses = Vec::new();
        for info in address_infos {
            if let Address::Unified(address) = info.address()
                && is_user_facing_shielded_address(address, &default_address)
            {
                let result = crate::bindgen::mnemonic::unified_addresses_from_full(address, &self.inner.network, None)?;
                if seen.insert(result.unified.clone()) {
                    addresses.push(result);
                }
            }
        }

        Ok(serde_wasm_bindgen::to_value(&addresses)?)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn oneclick_pczt_transfer(
        &self,
        account_id: u32,
        to_address: String,
        value: u64,
        usk: super::UnifiedSpendingKey,
        seed_fp: SeedFingerprint,
        sapling_proof_gen_key: Option<ProofGenerationKey>,
        memo: Option<Vec<u8>>,
    ) -> Result<String, Error> {
        let to_address = ZcashAddress::try_from_encoded(&to_address)?;
        let pczt = self.inner.pczt_create(AccountId::from(account_id), to_address, value, memo).await?;

        self.sign_prove_and_send_pczt(pczt, usk, seed_fp, sapling_proof_gen_key).await
    }

    /// Use the marginal fee from the estimate and the total fee approved by the user, in zatoshis.
    /// Throws `TransferFeeChanged` if the new proposal requires a different total fee.
    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(unchecked_return_type = "TransferResult")]
    pub async fn oneclick_transfer(
        &self,
        account_id: u32,
        to_address: String,
        value: u64,
        usk: super::UnifiedSpendingKey,
        #[wasm_bindgen(unchecked_param_type = "\"shielded\" | \"transparent\"")] funding_source: String,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
        approved_fee_zats: u64,
        expiry_delta_blocks: Option<u32>,
        approved_quote_id: Option<String>,
    ) -> Result<JsValue, Error> {
        let account_id = AccountId::from(account_id);
        let funding_source = funding_source.parse::<TransferFundingSource>()?;
        let result = self
            .inner
            .oneclick_transfer(
                account_id,
                ZcashAddress::try_from_encoded(&to_address)?,
                value,
                usk.into(),
                funding_source,
                memo,
                marginal_fee_zats,
                approved_fee_zats,
                expiry_delta_blocks,
                approved_quote_id,
            )
            .await;
        let result = if funding_source == TransferFundingSource::Shielded {
            self.diagnose_transfer_result(account_id, result).await?
        } else {
            result?
        };
        Ok(serde_wasm_bindgen::to_value(&result)?)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn oneclick_pczt_transparent_transfer(
        &self,
        account_id: u32,
        to_address: String,
        value: u64,
        usk: super::UnifiedSpendingKey,
        seed_fp: SeedFingerprint,
        sapling_proof_gen_key: Option<ProofGenerationKey>,
        memo: Option<Vec<u8>>,
    ) -> Result<String, Error> {
        let to_address = ZcashAddress::try_from_encoded(&to_address)?;
        let pczt = self.inner.pczt_create_transparent(AccountId::from(account_id), to_address, value, memo).await?;

        self.sign_prove_and_send_pczt(pczt, usk, seed_fp, sapling_proof_gen_key).await
    }

    pub async fn oneclick_pczt_shield(
        &self,
        account_id: u32,
        usk: super::UnifiedSpendingKey,
        seed_fp: SeedFingerprint,
        sapling_proof_gen_key: Option<ProofGenerationKey>,
    ) -> Result<String, Error> {
        let pczt = self.inner.pczt_shield(account_id.into()).await?;

        self.sign_prove_and_send_pczt(pczt, usk, seed_fp, sapling_proof_gen_key).await
    }

    /// Create an unsigned, unproven PCZT for a transfer (hardware wallet flow).
    ///
    /// The returned PCZT carries ZIP-32 derivation metadata so an external signer
    /// (e.g. Keystone) can locate its keys. Serialize it with `Pczt.serialize()`
    /// before transporting via QR. `marginal_fee_zats` selects the ZIP-317 fee
    /// tier so hardware sends honor the same dynamic-fee tiers as software sends.
    pub async fn pczt_create(&self, account_id: u32, to_address: String, value: u64, memo: Option<Vec<u8>>, marginal_fee_zats: u64) -> Result<WasmPczt, Error> {
        let to_address = ZcashAddress::try_from_encoded(&to_address)?;
        let account_id = AccountId::from(account_id);
        let result = self.inner.pczt_create_dynamic_fee(account_id, to_address, value, memo, marginal_fee_zats).await;
        self.diagnose_transfer_result(account_id, result).await.map(Into::into)
    }

    /// Create an unsigned, unproven PCZT funded only by transparent inputs.
    /// `marginal_fee_zats` selects the ZIP-317 fee tier, matching software sends.
    pub async fn pczt_create_transparent(
        &self,
        account_id: u32,
        to_address: String,
        value: u64,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
    ) -> Result<WasmPczt, Error> {
        let to_address = ZcashAddress::try_from_encoded(&to_address)?;
        self.inner
            .pczt_create_transparent_hardware_dynamic_fee(AccountId::from(account_id), to_address, value, memo, marginal_fee_zats)
            .await
            .map(Into::into)
    }

    /// Create an unsigned, unproven shielding PCZT (transparent -> Orchard) for
    /// external signing (hardware wallet flow). `marginal_fee_zats` selects the
    /// ZIP-317 fee tier so hardware shields honor the dynamic-fee tiers too.
    pub async fn pczt_shield_create(&self, account_id: u32, marginal_fee_zats: u64) -> Result<WasmPczt, Error> {
        self.inner.pczt_shield_dynamic_fee(account_id.into(), marginal_fee_zats).await.map(Into::into)
    }

    /// Prove and broadcast an externally signed PCZT (hardware wallet flow).
    ///
    /// Hardware-wallet accounts never hold Sapling notes (Keystone supports
    /// transparent + Orchard only), so no Sapling proof generation key is needed.
    ///
    /// # Returns
    /// Transaction ID string on success
    pub async fn pczt_prove_and_send(&self, pczt: WasmPczt) -> Result<String, Error> {
        self.inner.pczt_prove_and_send(pczt.into(), None).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn oneclick_pczt_transfer_dynamic_fee(
        &self,
        account_id: u32,
        to_address: String,
        value: u64,
        usk: super::UnifiedSpendingKey,
        seed_fp: SeedFingerprint,
        sapling_proof_gen_key: Option<ProofGenerationKey>,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
        expiry_delta_blocks: Option<u32>,
    ) -> Result<String, Error> {
        let to_address = ZcashAddress::try_from_encoded(&to_address)?;
        let pczt = match expiry_delta_blocks {
            Some(expiry_delta_blocks) => {
                self.inner
                    .pczt_create_dynamic_fee_with_expiry_delta(AccountId::from(account_id), to_address, value, memo, marginal_fee_zats, expiry_delta_blocks)
                    .await
            }
            None => {
                self.inner
                    .pczt_create_dynamic_fee(AccountId::from(account_id), to_address, value, memo, marginal_fee_zats)
                    .await
            }
        };

        let pczt = self.diagnose_transfer_result(AccountId::from(account_id), pczt).await?;

        self.sign_prove_and_send_pczt(pczt, usk, seed_fp, sapling_proof_gen_key).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn oneclick_pczt_transparent_transfer_dynamic_fee(
        &self,
        account_id: u32,
        to_address: String,
        value: u64,
        usk: super::UnifiedSpendingKey,
        seed_fp: SeedFingerprint,
        sapling_proof_gen_key: Option<ProofGenerationKey>,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
        expiry_delta_blocks: Option<u32>,
    ) -> Result<String, Error> {
        let to_address = ZcashAddress::try_from_encoded(&to_address)?;
        let pczt = match expiry_delta_blocks {
            Some(expiry_delta_blocks) => {
                self.inner
                    .pczt_create_transparent_dynamic_fee_with_expiry_delta(
                        AccountId::from(account_id),
                        to_address,
                        value,
                        memo,
                        marginal_fee_zats,
                        expiry_delta_blocks,
                    )
                    .await?
            }
            None => {
                self.inner
                    .pczt_create_transparent_dynamic_fee(AccountId::from(account_id), to_address, value, memo, marginal_fee_zats)
                    .await?
            }
        };

        self.sign_prove_and_send_pczt(pczt, usk, seed_fp, sapling_proof_gen_key).await
    }

    pub async fn oneclick_pczt_shield_dynamic_fee(
        &self,
        account_id: u32,
        usk: super::UnifiedSpendingKey,
        seed_fp: SeedFingerprint,
        sapling_proof_gen_key: Option<ProofGenerationKey>,
        marginal_fee_zats: u64,
        expiry_delta_blocks: Option<u32>,
    ) -> Result<String, Error> {
        let pczt = match expiry_delta_blocks {
            Some(expiry_delta_blocks) => {
                self.inner
                    .pczt_shield_dynamic_fee_with_expiry_delta(account_id.into(), marginal_fee_zats, expiry_delta_blocks)
                    .await?
            }
            None => self.inner.pczt_shield_dynamic_fee(account_id.into(), marginal_fee_zats).await?,
        };

        self.sign_prove_and_send_pczt(pczt, usk, seed_fp, sapling_proof_gen_key).await
    }

    #[allow(clippy::too_many_arguments)]
    #[wasm_bindgen(unchecked_return_type = "TransferEstimate")]
    pub async fn estimate_transfer(
        &self,
        account_id: u32,
        to_address: String,
        value: u64,
        #[wasm_bindgen(unchecked_param_type = "\"shielded\" | \"transparent\"")] funding_source: String,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: Option<u64>,
        expiry_delta_blocks: Option<u32>,
    ) -> Result<JsValue, Error> {
        let account_id = AccountId::from(account_id);
        let funding_source = funding_source.parse::<TransferFundingSource>()?;
        let estimate = self
            .inner
            .estimate_transfer(
                account_id,
                ZcashAddress::try_from_encoded(&to_address)?,
                value,
                funding_source,
                memo,
                marginal_fee_zats,
                expiry_delta_blocks,
            )
            .await;
        let estimate = if funding_source == TransferFundingSource::Shielded {
            self.diagnose_transfer_result(account_id, estimate).await?
        } else {
            estimate?
        };
        Ok(serde_wasm_bindgen::to_value(&estimate)?)
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn estimate_pczt_transfer_fee(
        &self,
        account_id: u32,
        to_address: String,
        value: u64,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
    ) -> Result<u64, Error> {
        let account_id = AccountId::from(account_id);
        let to_address = ZcashAddress::try_from_encoded(&to_address)?;
        let result = self
            .inner
            .estimate_pczt_transfer_fee(account_id, to_address, value, memo, marginal_fee_zats)
            .await;
        self.diagnose_transfer_result(account_id, result).await
    }

    #[allow(clippy::too_many_arguments)]
    pub async fn estimate_pczt_transparent_transfer_fee(
        &self,
        account_id: u32,
        to_address: String,
        value: u64,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
    ) -> Result<u64, Error> {
        let to_address = ZcashAddress::try_from_encoded(&to_address)?;
        self.inner
            .estimate_pczt_transparent_transfer_fee(AccountId::from(account_id), to_address, value, memo, marginal_fee_zats)
            .await
    }

    pub async fn estimate_pczt_max_transfer(
        &self,
        account_id: u32,
        to_address: String,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
    ) -> Result<JsValue, Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct MaxTransferEstimate {
            max_amount_zats: String,
            fee_zats: String,
        }

        let account_id = AccountId::from(account_id);
        let to_address = ZcashAddress::try_from_encoded(&to_address)?;
        let result = self.inner.estimate_pczt_max_transfer(account_id, to_address, memo, marginal_fee_zats).await;
        let (max_amount_zats, fee_zats) = self.diagnose_transfer_result(account_id, result).await?;

        serde_wasm_bindgen::to_value(&MaxTransferEstimate {
            max_amount_zats: max_amount_zats.to_string(),
            fee_zats: fee_zats.to_string(),
        })
        .map_err(Error::from)
    }

    pub async fn estimate_pczt_max_transparent_transfer(
        &self,
        account_id: u32,
        to_address: String,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
    ) -> Result<JsValue, Error> {
        #[derive(Serialize)]
        #[serde(rename_all = "camelCase")]
        struct MaxTransferEstimate {
            max_amount_zats: String,
            fee_zats: String,
        }

        let to_address = ZcashAddress::try_from_encoded(&to_address)?;
        let (max_amount_zats, fee_zats) = self
            .inner
            .estimate_pczt_max_transparent_transfer(AccountId::from(account_id), to_address, memo, marginal_fee_zats)
            .await?;

        serde_wasm_bindgen::to_value(&MaxTransferEstimate {
            max_amount_zats: max_amount_zats.to_string(),
            fee_zats: fee_zats.to_string(),
        })
        .map_err(Error::from)
    }

    pub async fn estimate_pczt_shield_fee(&self, account_id: u32, marginal_fee_zats: u64) -> Result<u64, Error> {
        self.inner.estimate_pczt_shield_fee(account_id.into(), marginal_fee_zats).await
    }

    /// Sign, prove locally, and send a PCZT transaction.
    ///
    /// This helper method encapsulates the common workflow of:
    /// 1. Signing a PCZT with the provided spending key
    /// 2. Proving the PCZT locally
    /// 3. Sending the proven PCZT to the network
    ///
    /// # Arguments
    /// * `pczt` - The PCZT to process
    /// * `usk` - Unified spending key for signing
    /// * `seed_fp` - Seed fingerprint for signing
    /// * `sapling_proof_gen_key` - Optional Sapling proof generation key
    ///
    /// # Returns
    /// Transaction ID string on success
    async fn sign_prove_and_send_pczt(
        &self,
        pczt: pczt::Pczt,
        usk: super::UnifiedSpendingKey,
        seed_fp: SeedFingerprint,
        sapling_proof_gen_key: Option<ProofGenerationKey>,
    ) -> Result<String, Error> {
        let proof_gen_key = sapling_proof_gen_key.map(Into::into);

        // Sign the PCZT
        let signed_pczt = pczt_sign_inner(self.inner.network, pczt, usk.into(), seed_fp.into()).await?;

        // Prove the PCZT locally.
        let proved_pczt = self.inner.pczt_prove(signed_pczt, proof_gen_key).await?;

        // Send the proven PCZT
        let txid = self.inner.pczt_send(proved_pczt).await?;
        Ok(txid)
    }

    pub async fn get_latest_block(&self) -> Result<u64, Error> {
        self.inner.get_latest_block_height().await
    }
}

#[wasm_bindgen]
pub struct Proposal {
    inner: zcash_client_backend::proposal::Proposal<StandardFeeRule, NoteRef>,
}

impl From<zcash_client_backend::proposal::Proposal<StandardFeeRule, NoteRef>> for Proposal {
    fn from(inner: zcash_client_backend::proposal::Proposal<StandardFeeRule, NoteRef>) -> Self {
        Self { inner }
    }
}

impl From<Proposal> for zcash_client_backend::proposal::Proposal<StandardFeeRule, NoteRef> {
    fn from(proposal: Proposal) -> Self {
        proposal.inner
    }
}

#[derive(Debug, Serialize, Deserialize)]
#[wasm_bindgen(inspectable)]
pub struct WalletSummary {
    account_balances: Vec<(u32, AccountBalance)>,
    pub chain_tip_height: u32,
    pub fully_scanned_height: u32,
    // scan_progress: Option<Ratio<u64>>,
    pub next_sapling_subtree_index: u64,
    pub next_orchard_subtree_index: u64,
    pub next_ironwood_subtree_index: u64,
}

#[wasm_bindgen]
impl WalletSummary {
    #[wasm_bindgen(getter)]
    pub fn account_balances(&self) -> Result<JsValue, Error> {
        serde_wasm_bindgen::to_value(&self.account_balances).map_err(Error::from)
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct AccountBalance {
    pub sapling_balance: u64,
    pub orchard_balance: u64,
    pub ironwood_balance: u64,
    pub unshielded_balance: u64,
    pub unshielded_shieldable_balance: u64,
    pub sapling_pending_balance: u64,
    pub orchard_pending_balance: u64,
    pub ironwood_pending_balance: u64,
    pub unshielded_pending_balance: u64,
    pub sapling_total_balance: u64,
    pub orchard_total_balance: u64,
    pub ironwood_total_balance: u64,
    pub unshielded_total_balance: u64,
    pub spendable_balance: u64,
    pub pending_balance: u64,
    pub total_balance: u64,
}

impl TryFrom<zcash_client_backend::data_api::AccountBalance> for AccountBalance {
    type Error = Error;

    fn try_from(balance: zcash_client_backend::data_api::AccountBalance) -> Result<Self, Error> {
        use zcash_protocol::value::Zatoshis;

        fn pending_value(balance: &zcash_client_backend::data_api::Balance) -> Result<Zatoshis, Error> {
            (balance.change_pending_confirmation() + balance.value_pending_spendability())
                .ok_or(zcash_protocol::value::BalanceError::Overflow)
                .map_err(Error::from)
        }

        let sapling_pending_balance = pending_value(balance.sapling_balance())?;
        let orchard_pending_balance = pending_value(balance.orchard_balance())?;
        let ironwood_pending_balance = pending_value(balance.ironwood_balance())?;
        let unshielded_pending_balance = pending_value(&balance.unshielded_balance())?;
        let pending_balance = (balance.change_pending_confirmation() + balance.value_pending_spendability())
            .ok_or(zcash_protocol::value::BalanceError::Overflow)
            .map_err(Error::from)?;

        Ok(AccountBalance {
            sapling_balance: balance.sapling_balance().spendable_value().into(),
            orchard_balance: balance.orchard_balance().spendable_value().into(),
            ironwood_balance: balance.ironwood_balance().spendable_value().into(),
            unshielded_balance: balance.unshielded_balance().spendable_value().into(),
            unshielded_shieldable_balance: balance.unshielded_balance().spendable_value().into(),
            sapling_pending_balance: sapling_pending_balance.into(),
            orchard_pending_balance: orchard_pending_balance.into(),
            ironwood_pending_balance: ironwood_pending_balance.into(),
            unshielded_pending_balance: unshielded_pending_balance.into(),
            sapling_total_balance: balance.sapling_balance().total().into(),
            orchard_total_balance: balance.orchard_balance().total().into(),
            ironwood_total_balance: balance.ironwood_balance().total().into(),
            unshielded_total_balance: balance.unshielded_balance().total().into(),
            spendable_balance: balance.spendable_value().into(),
            pending_balance: pending_balance.into(),
            total_balance: balance.total().into(),
        })
    }
}

impl<T> TryFrom<zcash_client_backend::data_api::WalletSummary<T>> for WalletSummary
where
    T: std::cmp::Eq + std::hash::Hash + std::ops::Deref<Target = u32> + Clone,
{
    type Error = Error;

    fn try_from(summary: zcash_client_backend::data_api::WalletSummary<T>) -> Result<Self, Error> {
        let mut account_balances: Vec<_> = summary
            .account_balances()
            .iter()
            .map(|(k, v)| AccountBalance::try_from(*v).map(|balance| (*(*k).clone().deref(), balance)))
            .collect::<Result<_, _>>()?;

        account_balances.sort_by(|a, b| a.0.cmp(&b.0));

        Ok(WalletSummary {
            account_balances,
            chain_tip_height: summary.chain_tip_height().into(),
            fully_scanned_height: summary.fully_scanned_height().into(),
            next_sapling_subtree_index: summary.next_sapling_subtree_index(),
            next_orchard_subtree_index: summary.next_orchard_subtree_index(),
            next_ironwood_subtree_index: summary.next_ironwood_subtree_index(),
        })
    }
}

#[cfg(test)]
mod confirmations_policy_tests {
    use super::{ConfirmationsPolicy, ConfirmationsPolicyOptions, is_user_facing_shielded_address};
    use crate::bindgen::UnifiedSpendingKey;
    use zcash_keys::keys::{ReceiverRequirement, UnifiedAddressRequest};
    use zip32::DiversifierIndex;

    #[test]
    fn custom_confirmation_counts_retain_the_default_shielding_policy() {
        for (trusted, untrusted) in [(1, 2), (3, 10), (u32::MAX, u32::MAX)] {
            let policy = ConfirmationsPolicy::try_from(ConfirmationsPolicyOptions {
                trusted: trusted.try_into().unwrap(),
                untrusted: untrusted.try_into().unwrap(),
            })
            .unwrap();
            assert_eq!(u32::from(policy.trusted()), trusted);
            assert_eq!(u32::from(policy.untrusted()), untrusted);
            assert_eq!(policy.allow_zero_conf_shielding(), ConfirmationsPolicy::default().allow_zero_conf_shielding());
        }
    }

    #[test]
    fn confirmation_counts_reject_trusted_greater_than_untrusted() {
        assert!(
            ConfirmationsPolicy::try_from(ConfirmationsPolicyOptions {
                trusted: 3.try_into().unwrap(),
                untrusted: 2.try_into().unwrap(),
            })
            .is_err()
        );
    }

    #[test]
    fn shielded_address_history_excludes_transparent_discovery_records() {
        let spending_key = UnifiedSpendingKey::new("main", vec![0; 32].into_boxed_slice(), 0).expect("test spending key should be valid");
        let viewing_key = spending_key.to_unified_full_viewing_key();
        let incoming_viewing_key = viewing_key.as_inner().to_unified_incoming_viewing_key();
        let (default_address, _) = incoming_viewing_key
            .default_address(UnifiedAddressRequest::AllAvailableKeys)
            .expect("default address should be available");

        let shielded_request = UnifiedAddressRequest::custom(ReceiverRequirement::Require, ReceiverRequirement::Require, ReceiverRequirement::Omit)
            .expect("shielded-only request should be valid");
        let (rotated_address, _) = incoming_viewing_key
            .find_address(DiversifierIndex::new(), shielded_request)
            .expect("shielded-only address should be available");

        let mut index = DiversifierIndex::new();
        let transparent_discovery_address = loop {
            if let Ok(address) = incoming_viewing_key.address(index, UnifiedAddressRequest::ALLOW_ALL)
                && address != default_address
                && address.transparent().is_some()
            {
                break address;
            }
            index.increment().expect("test should find a transparent discovery address");
        };

        assert!(is_user_facing_shielded_address(&default_address, &default_address));
        assert!(is_user_facing_shielded_address(&rotated_address, &default_address));
        assert!(!is_user_facing_shielded_address(&transparent_discovery_address, &default_address));
    }
}
