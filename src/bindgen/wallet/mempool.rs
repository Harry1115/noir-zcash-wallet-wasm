use std::collections::{BTreeMap, HashMap, HashSet};

use nonempty::NonEmpty;
use serde::Serialize;
use tokio::sync::RwLock;
use zcash_client_backend::data_api::{NullifierQuery, WalletRead, ll::TxMeta};
use zcash_client_backend::{TransferType, decrypt_transaction};
use zcash_client_memory::MemoryWalletDb;
use zcash_keys::keys::UnifiedFullViewingKey;
use zcash_primitives::transaction::{Transaction, TxVersion, coinbase::is_coinbase, components::sapling::zip212_enforcement};
use zcash_protocol::PoolType;
use zcash_protocol::consensus::{BlockHeight, BranchId, MAX_TX_EXPIRY_HEIGHT};
use zcash_protocol::value::Zatoshis;
use zip32::Scope;

use super::AccountId;
use crate::{Error, Network};

#[cfg(test)]
mod tests;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct MempoolReceive {
    txid: String,
    account_id: u32,
    amount_zatoshis: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    expiry_height: Option<u32>,
}

pub(super) async fn scan(db: &RwLock<MemoryWalletDb<Network>>, transactions: impl Iterator<Item = Vec<u8>>) -> Result<Vec<MempoolReceive>, Error> {
    let (network, tip, keys) = {
        let wallet = db.read().await;
        let Some(tip) = wallet.chain_height()? else { return Ok(vec![]) };
        (*wallet.params(), tip, wallet.get_unified_full_viewing_keys()?)
    };
    let mut results = vec![];
    let mut seen = HashSet::new();
    let branch = BranchId::for_height(&network, tip + 1);
    for raw in transactions {
        let Some(tx) = parse_transaction(&raw, branch, tip) else { continue };
        if seen.contains(&tx.txid()) {
            continue;
        }
        let Some(amounts) = incoming_amounts(&network, tip, &tx, &keys) else {
            continue;
        };
        if amounts.is_empty() || !is_external(&*db.read().await, &tx)? {
            continue;
        }
        seen.insert(tx.txid());
        let expiry = u32::from(tx.expiry_height());
        results.extend(amounts.into_iter().map(|(account, amount)| MempoolReceive {
            txid: tx.txid().to_string(),
            account_id: *account,
            amount_zatoshis: amount.into_u64().to_string(),
            expiry_height: (expiry != 0).then_some(expiry),
        }));
    }
    Ok(results)
}

fn parse_transaction(mut raw: &[u8], branch: BranchId, tip: BlockHeight) -> Option<Transaction> {
    let version = TxVersion::read(raw).ok()?;
    if !version.valid_in_branch(branch) {
        return None;
    }
    let tx = match version {
        TxVersion::V7 => Transaction::read_and_validate_v7(&mut raw).ok()?,
        TxVersion::V4 | TxVersion::V5 | TxVersion::V6 => Transaction::read(&mut raw, branch).ok()?,
        _ => return None,
    };
    let expiry = tx.expiry_height();
    if !raw.is_empty()
        || tx.consensus_branch_id() != branch
        || !tx.uninterpreted_bundles().is_empty()
        || is_coinbase(&tx)
        || expiry > MAX_TX_EXPIRY_HEIGHT
        || (u32::from(expiry) != 0 && expiry <= tip)
    {
        return None;
    }
    Some(tx)
}

fn incoming_amounts(
    network: &Network,
    tip: BlockHeight,
    tx: &Transaction,
    keys: &HashMap<AccountId, UnifiedFullViewingKey>,
) -> Option<BTreeMap<AccountId, Zatoshis>> {
    let decrypted = decrypt_transaction(network, None, Some(tip), tx, keys);
    let mut amounts = BTreeMap::new();
    let mut add = |account: AccountId, kind: TransferType, value: u64| {
        if kind != TransferType::Incoming {
            return None;
        }
        if value != 0 {
            let total = amounts.entry(account).or_insert(Zatoshis::ZERO);
            *total = (*total + Zatoshis::from_u64(value).ok()?)?;
        }
        Some(())
    };
    for output in decrypted.sapling_outputs() {
        add(*output.account(), output.transfer_type(), output.note().value().inner())?;
    }
    for (bundle, outputs) in [
        (tx.orchard_bundle(), decrypted.orchard_outputs()),
        (tx.ironwood_bundle(), decrypted.ironwood_outputs()),
    ] {
        if !outputs.is_empty() && !bundle?.flags().cross_address_enabled() {
            return None;
        }
        for output in outputs {
            add(*output.account(), output.transfer_type(), output.note().0.value().inner())?;
        }
    }
    // Incoming decryption takes precedence over outgoing recovery for a payment to our own external address.
    for account in amounts.keys() {
        let key = keys.get(account)?;
        let ovks = [PoolType::ORCHARD, PoolType::SAPLING, PoolType::Transparent]
            .into_iter()
            .flat_map(|pool| [Scope::External, Scope::Internal].map(|scope| key.select_ovk(scope, &NonEmpty::new(pool))))
            .flatten();
        for ovk in ovks {
            if let Some(bundle) = tx.sapling_bundle() {
                let enforcement = zip212_enforcement(network, tip + 1);
                let sapling_key = ovk.clone().into();
                if decrypted.sapling_outputs().iter().any(|output| {
                    sapling::note_encryption::try_sapling_output_recovery(&sapling_key, &bundle.shielded_outputs()[output.index()], enforcement).is_some()
                }) {
                    return None;
                }
            }
            let orchard_key = ovk.into();
            for (bundle, outputs) in [
                (tx.orchard_bundle(), decrypted.orchard_outputs()),
                (tx.ironwood_bundle(), decrypted.ironwood_outputs()),
            ] {
                if let Some(bundle) = bundle
                    && outputs
                        .iter()
                        .any(|output| bundle.recover_output_with_ovk(output.index(), &orchard_key).is_some())
                {
                    return None;
                }
            }
        }
    }
    Some(amounts)
}

fn is_external(db: &MemoryWalletDb<Network>, tx: &Transaction) -> Result<bool, Error> {
    if db.get_tx_height(tx.txid())?.is_some() {
        return Ok(false);
    }
    if tx.transparent_bundle().is_some() {
        let owned = db.get_unspent_transparent_outpoints()?;
        if tx.transparent_spends().any(|input| owned.contains_key(input)) {
            return Ok(false);
        }
    }
    let sapling: HashSet<_> = tx.sapling_spent_note_nullifiers().map(|nf| nf.0).collect();
    let orchard: HashSet<_> = tx.orchard_spent_note_nullifiers().map(|nf| nf.to_bytes()).collect();
    let ironwood: HashSet<_> = tx.ironwood_spent_note_nullifiers().map(|nf| nf.to_bytes()).collect();
    let spends_owned = (!sapling.is_empty() && db.get_sapling_nullifiers(NullifierQuery::All)?.iter().any(|(_, nf)| sapling.contains(&nf.0)))
        || (!orchard.is_empty()
            && db
                .get_orchard_nullifiers(NullifierQuery::All)?
                .iter()
                .any(|(_, nf)| orchard.contains(&nf.to_bytes())))
        || (!ironwood.is_empty()
            && db
                .get_ironwood_nullifiers(NullifierQuery::All)?
                .iter()
                .any(|(_, nf)| ironwood.contains(&nf.to_bytes())));
    Ok(!spends_owned)
}
