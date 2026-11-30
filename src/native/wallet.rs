use super::{Failure, SpendingKey, encode};
use crate::bindgen::{Pczt, SeedFingerprint, wallet::WebWallet};
use serde::Deserialize;
use serde_json::Value;
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
pub(super) enum WalletCall {
    SetZeroIndexerOptions {
        options: Value,
    },
    CreateAccount {
        account_name: String,
        seed_phrase: Zeroizing<String>,
        account_hd_index: u32,
        birthday_height: Option<u32>,
        passphrase: Option<Zeroizing<String>>,
    },
    Sync,
    SyncNextBatch {
        batch_size: Option<u32>,
    },
    SyncNextBatchOptimized {
        batch_size: Option<u32>,
    },
    GetWalletSummary,
    GetAccountBirthday {
        account_id: u32,
    },
    GetBlockTime {
        height: u32,
    },
    GetLatestHeight,
    GetIronwoodActivationHeight,
    GetBlockByTime {
        time: u32,
    },
    GetTransactionHistory {
        account_id: u32,
    },
    PrepareSyncBatch {
        batch_size: Option<u32>,
        refresh: bool,
    },
    SyncSessionSetup,
    PrepareSyncBatchOptimized {
        batch_size: Option<u32>,
    },
    ScanJournalEntry {
        journal_data: Vec<u8>,
    },
    ReplayJournalEntries {
        entries: Vec<Vec<u8>>,
    },
    DbToBytes,
    DbToBytesChunked,
    GetAccountIdByName {
        account_name: String,
    },
    GetAccountHdIndex {
        account_id: u32,
    },
    ListShieldedAddresses {
        account_id: u32,
    },
    OneclickPcztTransfer {
        account_id: u32,
        to_address: String,
        value: u64,
        usk: SpendingKey,
        seed_fp: Vec<u8>,
        sapling_proof_gen_key: Option<SpendingKey>,
        memo: Option<Vec<u8>>,
    },
    OneclickTransfer {
        account_id: u32,
        to_address: String,
        value: u64,
        usk: SpendingKey,
        funding_source: String,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: Option<u64>,
        expiry_delta_blocks: Option<u32>,
    },
    OneclickPcztTransparentTransfer {
        account_id: u32,
        to_address: String,
        value: u64,
        usk: SpendingKey,
        seed_fp: Vec<u8>,
        sapling_proof_gen_key: Option<SpendingKey>,
        memo: Option<Vec<u8>>,
    },
    OneclickPcztShield {
        account_id: u32,
        usk: SpendingKey,
        seed_fp: Vec<u8>,
        sapling_proof_gen_key: Option<SpendingKey>,
    },
    PcztCreate {
        account_id: u32,
        to_address: String,
        value: u64,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
    },
    PcztCreateTransparent {
        account_id: u32,
        to_address: String,
        value: u64,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
    },
    PcztShieldCreate {
        account_id: u32,
        marginal_fee_zats: u64,
    },
    PcztOrchardMigrationCreate {
        account_id: u32,
        to_address: String,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
        expiry_delta_blocks: Option<u32>,
    },
    OneclickPcztOrchardMigration {
        account_id: u32,
        to_address: String,
        usk: SpendingKey,
        seed_fp: Vec<u8>,
        sapling_proof_gen_key: Option<SpendingKey>,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
        expiry_delta_blocks: Option<u32>,
    },
    EstimateOrchardMigrationFee {
        account_id: u32,
        to_address: String,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
    },
    PcztProveAndSend {
        pczt: Vec<u8>,
    },
    OneclickPcztTransferDynamicFee {
        account_id: u32,
        to_address: String,
        value: u64,
        usk: SpendingKey,
        seed_fp: Vec<u8>,
        sapling_proof_gen_key: Option<SpendingKey>,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
        expiry_delta_blocks: Option<u32>,
    },
    OneclickPcztTransparentTransferDynamicFee {
        account_id: u32,
        to_address: String,
        value: u64,
        usk: SpendingKey,
        seed_fp: Vec<u8>,
        sapling_proof_gen_key: Option<SpendingKey>,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
        expiry_delta_blocks: Option<u32>,
    },
    OneclickPcztShieldDynamicFee {
        account_id: u32,
        usk: SpendingKey,
        seed_fp: Vec<u8>,
        sapling_proof_gen_key: Option<SpendingKey>,
        marginal_fee_zats: u64,
        expiry_delta_blocks: Option<u32>,
    },
    EstimateTransfer {
        account_id: u32,
        to_address: String,
        value: u64,
        funding_source: String,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: Option<u64>,
        expiry_delta_blocks: Option<u32>,
    },
    EstimatePcztTransferFee {
        account_id: u32,
        to_address: String,
        value: u64,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
    },
    EstimatePcztTransparentTransferFee {
        account_id: u32,
        to_address: String,
        value: u64,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
    },
    EstimatePcztMaxTransfer {
        account_id: u32,
        to_address: String,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
    },
    EstimatePcztMaxTransparentTransfer {
        account_id: u32,
        to_address: String,
        memo: Option<Vec<u8>>,
        marginal_fee_zats: u64,
    },
    EstimatePcztShieldFee {
        account_id: u32,
        marginal_fee_zats: u64,
    },
    GetLatestBlock,
    GetUnifiedAddresses {
        account_id: u32,
    },
    GetNextShieldedAddress {
        account_id: u32,
    },
    CreateAccountUfvk {
        account_name: String,
        ufvk: String,
        seed_fingerprint: Vec<u8>,
        account_hd_index: u32,
        birthday_height: Option<u32>,
        key_source: Option<String>,
    },
    /// Import a FROST vault account: a UFVK with no ZIP-32 derivation.
    CreateAccountUfvkExternal {
        account_name: String,
        ufvk: String,
        birthday_height: Option<u32>,
        key_source: Option<String>,
    },
    /// Prove a signed PCZT without broadcasting it.
    PcztProve {
        pczt: Vec<u8>,
    },
    /// Finalize and store a proved PCZT without broadcasting it; returns the txid.
    PcztStore {
        pczt: Vec<u8>,
    },
    /// The stored transaction's raw bytes, or null when the wallet has no record of the txid.
    GetStoredTransactionBytes {
        txid: String,
    },
    /// Store a proved PCZT and return `{ txId, rawTxSha256, rawTxLen, network }`.
    PcztStoreDetailed {
        pczt: Vec<u8>,
    },
}

impl WalletCall {
    pub(super) async fn run(self, wallet: &mut WebWallet) -> Result<Value, Failure> {
        match self {
            Self::SetZeroIndexerOptions { options } => encode(wallet.set_zero_indexer_options(options)?),
            Self::CreateAccount {
                account_name,
                seed_phrase,
                account_hd_index,
                birthday_height,
                passphrase,
            } => encode(
                wallet
                    .create_account(&account_name, &seed_phrase, account_hd_index, birthday_height, passphrase.as_deref().cloned())
                    .await?,
            ),
            Self::Sync => encode(wallet.sync().await?),
            Self::SyncNextBatch { batch_size } => encode(wallet.sync_next_batch(batch_size).await?),
            Self::SyncNextBatchOptimized { batch_size } => encode(wallet.sync_next_batch_optimized(batch_size).await?),
            Self::GetWalletSummary => encode(wallet.get_wallet_summary().await?),
            Self::GetAccountBirthday { account_id } => encode(wallet.get_account_birthday(account_id).await?),
            Self::GetBlockTime { height } => encode(wallet.get_block_time(height).await?),
            Self::GetLatestHeight => encode(wallet.get_latest_height().await?),
            Self::GetIronwoodActivationHeight => encode(wallet.get_ironwood_activation_height()),
            Self::GetBlockByTime { time } => encode(wallet.get_block_by_time(time).await?),
            Self::GetTransactionHistory { account_id } => encode(wallet.get_transaction_history(account_id).await?),
            Self::PrepareSyncBatch { batch_size, refresh } => encode(wallet.prepare_sync_batch(batch_size, refresh).await?),
            Self::SyncSessionSetup => encode(wallet.sync_session_setup().await?),
            Self::PrepareSyncBatchOptimized { batch_size } => encode(wallet.prepare_sync_batch_optimized(batch_size).await?),
            Self::ScanJournalEntry { journal_data } => encode(wallet.scan_journal_entry(&journal_data).await?),
            Self::ReplayJournalEntries { entries } => encode(wallet.replay_journal_entries(entries).await?),
            Self::DbToBytes => encode(wallet.db_to_bytes().await?),
            Self::DbToBytesChunked => {
                if wallet.write_snapshot(|bytes| super::persist_checkpoint(bytes, 0)).await? {
                    Ok(Value::Null)
                } else {
                    Err(Failure::new("PERSISTENCE_FAILED", "Could not write the wallet snapshot"))
                }
            }
            Self::GetAccountIdByName { account_name } => encode(wallet.get_account_id_by_name(&account_name).await?),
            Self::GetAccountHdIndex { account_id } => encode(wallet.get_account_hd_index(account_id).await?),
            Self::ListShieldedAddresses { account_id } => encode(wallet.list_shielded_addresses(account_id).await?),
            Self::OneclickPcztTransfer {
                account_id,
                to_address,
                value,
                usk,
                seed_fp,
                sapling_proof_gen_key,
                memo,
            } => encode(
                wallet
                    .oneclick_pczt_transfer(
                        account_id,
                        to_address,
                        value,
                        usk.derive()?,
                        SeedFingerprint::from_bytes(&seed_fp)?,
                        sapling_proof_gen_key.map(SpendingKey::proof_key).transpose()?,
                        memo,
                    )
                    .await?,
            ),
            Self::OneclickTransfer {
                account_id,
                to_address,
                value,
                usk,
                funding_source,
                memo,
                marginal_fee_zats,
                expiry_delta_blocks,
            } => encode(
                wallet
                    .oneclick_transfer(
                        account_id,
                        to_address,
                        value,
                        usk.derive()?,
                        funding_source,
                        memo,
                        marginal_fee_zats,
                        expiry_delta_blocks,
                    )
                    .await?,
            ),
            Self::OneclickPcztTransparentTransfer {
                account_id,
                to_address,
                value,
                usk,
                seed_fp,
                sapling_proof_gen_key,
                memo,
            } => encode(
                wallet
                    .oneclick_pczt_transparent_transfer(
                        account_id,
                        to_address,
                        value,
                        usk.derive()?,
                        SeedFingerprint::from_bytes(&seed_fp)?,
                        sapling_proof_gen_key.map(SpendingKey::proof_key).transpose()?,
                        memo,
                    )
                    .await?,
            ),
            Self::OneclickPcztShield {
                account_id,
                usk,
                seed_fp,
                sapling_proof_gen_key,
            } => encode(
                wallet
                    .oneclick_pczt_shield(
                        account_id,
                        usk.derive()?,
                        SeedFingerprint::from_bytes(&seed_fp)?,
                        sapling_proof_gen_key.map(SpendingKey::proof_key).transpose()?,
                    )
                    .await?,
            ),
            Self::PcztCreate {
                account_id,
                to_address,
                value,
                memo,
                marginal_fee_zats,
            } => encode(wallet.pczt_create(account_id, to_address, value, memo, marginal_fee_zats).await?.serialize()?),
            Self::PcztCreateTransparent {
                account_id,
                to_address,
                value,
                memo,
                marginal_fee_zats,
            } => encode(
                wallet
                    .pczt_create_transparent(account_id, to_address, value, memo, marginal_fee_zats)
                    .await?
                    .serialize()?,
            ),
            Self::PcztShieldCreate { account_id, marginal_fee_zats } => encode(wallet.pczt_shield_create(account_id, marginal_fee_zats).await?.serialize()?),
            Self::PcztOrchardMigrationCreate {
                account_id,
                to_address,
                memo,
                marginal_fee_zats,
                expiry_delta_blocks,
            } => encode(
                wallet
                    .pczt_orchard_migration_create(account_id, to_address, memo, marginal_fee_zats, expiry_delta_blocks)
                    .await?
                    .serialize()?,
            ),
            Self::OneclickPcztOrchardMigration {
                account_id,
                to_address,
                usk,
                seed_fp,
                sapling_proof_gen_key,
                memo,
                marginal_fee_zats,
                expiry_delta_blocks,
            } => encode(
                wallet
                    .oneclick_pczt_orchard_migration(
                        account_id,
                        to_address,
                        usk.derive()?,
                        SeedFingerprint::from_bytes(&seed_fp)?,
                        sapling_proof_gen_key.map(SpendingKey::proof_key).transpose()?,
                        memo,
                        marginal_fee_zats,
                        expiry_delta_blocks,
                    )
                    .await?,
            ),
            Self::EstimateOrchardMigrationFee {
                account_id,
                to_address,
                memo,
                marginal_fee_zats,
            } => encode(wallet.estimate_orchard_migration_fee(account_id, to_address, memo, marginal_fee_zats).await?),
            Self::PcztProveAndSend { pczt } => encode(wallet.pczt_prove_and_send(Pczt::from_bytes(&pczt)?).await?),
            Self::OneclickPcztTransferDynamicFee {
                account_id,
                to_address,
                value,
                usk,
                seed_fp,
                sapling_proof_gen_key,
                memo,
                marginal_fee_zats,
                expiry_delta_blocks,
            } => encode(
                wallet
                    .oneclick_pczt_transfer_dynamic_fee(
                        account_id,
                        to_address,
                        value,
                        usk.derive()?,
                        SeedFingerprint::from_bytes(&seed_fp)?,
                        sapling_proof_gen_key.map(SpendingKey::proof_key).transpose()?,
                        memo,
                        marginal_fee_zats,
                        expiry_delta_blocks,
                    )
                    .await?,
            ),
            Self::OneclickPcztTransparentTransferDynamicFee {
                account_id,
                to_address,
                value,
                usk,
                seed_fp,
                sapling_proof_gen_key,
                memo,
                marginal_fee_zats,
                expiry_delta_blocks,
            } => encode(
                wallet
                    .oneclick_pczt_transparent_transfer_dynamic_fee(
                        account_id,
                        to_address,
                        value,
                        usk.derive()?,
                        SeedFingerprint::from_bytes(&seed_fp)?,
                        sapling_proof_gen_key.map(SpendingKey::proof_key).transpose()?,
                        memo,
                        marginal_fee_zats,
                        expiry_delta_blocks,
                    )
                    .await?,
            ),
            Self::OneclickPcztShieldDynamicFee {
                account_id,
                usk,
                seed_fp,
                sapling_proof_gen_key,
                marginal_fee_zats,
                expiry_delta_blocks,
            } => encode(
                wallet
                    .oneclick_pczt_shield_dynamic_fee(
                        account_id,
                        usk.derive()?,
                        SeedFingerprint::from_bytes(&seed_fp)?,
                        sapling_proof_gen_key.map(SpendingKey::proof_key).transpose()?,
                        marginal_fee_zats,
                        expiry_delta_blocks,
                    )
                    .await?,
            ),
            Self::EstimateTransfer {
                account_id,
                to_address,
                value,
                funding_source,
                memo,
                marginal_fee_zats,
                expiry_delta_blocks,
            } => encode(
                wallet
                    .estimate_transfer(account_id, to_address, value, funding_source, memo, marginal_fee_zats, expiry_delta_blocks)
                    .await?,
            ),
            Self::EstimatePcztTransferFee {
                account_id,
                to_address,
                value,
                memo,
                marginal_fee_zats,
            } => encode(
                wallet
                    .estimate_pczt_transfer_fee(account_id, to_address, value, memo, marginal_fee_zats)
                    .await?,
            ),
            Self::EstimatePcztTransparentTransferFee {
                account_id,
                to_address,
                value,
                memo,
                marginal_fee_zats,
            } => encode(
                wallet
                    .estimate_pczt_transparent_transfer_fee(account_id, to_address, value, memo, marginal_fee_zats)
                    .await?,
            ),
            Self::EstimatePcztMaxTransfer {
                account_id,
                to_address,
                memo,
                marginal_fee_zats,
            } => encode(wallet.estimate_pczt_max_transfer(account_id, to_address, memo, marginal_fee_zats).await?),
            Self::EstimatePcztMaxTransparentTransfer {
                account_id,
                to_address,
                memo,
                marginal_fee_zats,
            } => encode(
                wallet
                    .estimate_pczt_max_transparent_transfer(account_id, to_address, memo, marginal_fee_zats)
                    .await?,
            ),
            Self::EstimatePcztShieldFee { account_id, marginal_fee_zats } => encode(wallet.estimate_pczt_shield_fee(account_id, marginal_fee_zats).await?),
            Self::GetLatestBlock => encode(wallet.get_latest_block().await?),
            Self::GetUnifiedAddresses { account_id } => encode(wallet.get_unified_addresses(account_id).await?),
            Self::GetNextShieldedAddress { account_id } => encode(wallet.get_next_shielded_address(account_id).await?),
            Self::CreateAccountUfvk {
                account_name,
                ufvk,
                seed_fingerprint,
                account_hd_index,
                birthday_height,
                key_source,
            } => encode(
                wallet
                    .create_account_ufvk(&account_name, &ufvk, &seed_fingerprint, account_hd_index, birthday_height, key_source)
                    .await?,
            ),
            Self::CreateAccountUfvkExternal {
                account_name,
                ufvk,
                birthday_height,
                key_source,
            } => encode(wallet.create_account_ufvk_external(&account_name, &ufvk, birthday_height, key_source).await?),
            Self::PcztProve { pczt } => encode(wallet.pczt_prove(Pczt::from_bytes(&pczt)?).await?.serialize()?),
            Self::PcztStore { pczt } => encode(wallet.pczt_store(Pczt::from_bytes(&pczt)?).await?),
            Self::GetStoredTransactionBytes { txid } => encode(wallet.get_stored_transaction_bytes(txid).await?),
            Self::PcztStoreDetailed { pczt } => encode(wallet.pczt_store_detailed(Pczt::from_bytes(&pczt)?).await?),
        }
    }
}
