use std::collections::{BTreeMap, BTreeSet};

use futures_util::{StreamExt, TryStreamExt, stream};
use sha2::{Digest, Sha256};
use transparent::{address::TransparentAddress, bundle::OutPoint};
use zcash_client_backend::proto::compact_formats::CompactBlock;
use zcash_primitives::{
    block::{Block, BlockHash},
    transaction::{Transaction, TxId, TxVersion, coinbase::is_coinbase},
};
use zcash_protocol::consensus::BranchId;

use super::{AccountHistoryEvidenceRequest, Error, Network};

pub(crate) const MAX_EVIDENCE_BYTES: usize = 2_000_000;
const MAX_PARENT_TRANSACTIONS: usize = 512;
const MAX_TRANSPARENT_ITEMS: usize = 32_768;
const EVIDENCE_CONCURRENCY: usize = 8;

enum EvidenceFailure {
    Incomplete,
    Retry(Error),
}

pub(super) async fn prefix_is_transparent_free(
    network: Network,
    blocks: &[CompactBlock],
    anchor: BlockHash,
    receivers: &BTreeSet<TransparentAddress>,
    known_outpoints: &BTreeSet<OutPoint>,
    load: &impl AsyncFn(AccountHistoryEvidenceRequest) -> Result<Option<Vec<u8>>, Error>,
) -> Result<bool, Error> {
    use EvidenceFailure::Incomplete;

    let evidence = async {
        let mut prefix_outputs = BTreeMap::new();
        let mut spent = BTreeSet::new();
        let mut raw_blocks = stream::iter(blocks.iter())
            .map(|compact| async {
                let height = compact.height();
                let bytes = load(AccountHistoryEvidenceRequest::Block { height: height.into() })
                    .await
                    .map_err(EvidenceFailure::Retry)?
                    .ok_or(Incomplete)?;
                let mut remaining = bounded_bytes(&bytes)?;
                let block = Block::read(&mut remaining, &network).map_err(|_| Incomplete)?;
                if !remaining.is_empty() || block.claimed_height() != height || block.header().hash() != compact.hash() {
                    return Err(Incomplete);
                }
                let (header, transactions) = block.into_parts();
                if transaction_merkle_root(transactions.iter().map(Transaction::txid)) != Some(header.merkle_root) {
                    return Err(Incomplete);
                }
                Ok((header, transactions))
            })
            .buffered(EVIDENCE_CONCURRENCY);
        let mut previous_hash = anchor;
        let mut output_count = 0;
        let mut serialized_transaction = Vec::new();
        while let Some((header, transactions)) = raw_blocks.try_next().await? {
            if header.prev_block != previous_hash {
                return Err(Incomplete);
            }
            previous_hash = header.hash();
            for transaction in transactions {
                if matches!(transaction.version(), TxVersion::Sprout(_) | TxVersion::V3 | TxVersion::V4) {
                    serialized_transaction.clear();
                    transaction.write(&mut serialized_transaction).map_err(|_| Incomplete)?;
                    if serialized_transaction.len() == 64 {
                        return Err(Incomplete);
                    }
                }
                let mut outputs = Vec::new();
                if let Some(bundle) = transaction.transparent_bundle() {
                    outputs.extend(bundle.vout().iter().map(|output| output.recipient_address()));
                    if !is_coinbase(&transaction) {
                        spent.extend(bundle.vin().iter().map(|input| input.prevout().clone()));
                    }
                }
                output_count += outputs.len().max(1);
                if prefix_outputs.insert(transaction.txid(), outputs).is_some() || spent.len() > MAX_TRANSPARENT_ITEMS || output_count > MAX_TRANSPARENT_ITEMS {
                    return Err(Incomplete);
                }
            }
        }

        let mut parents = BTreeMap::<TxId, Vec<u32>>::new();
        for outpoint in &spent {
            let txid = TxId::from_bytes(*outpoint.hash());
            if let Some(outputs) = prefix_outputs.get(&txid) {
                outputs.get(outpoint.n() as usize).ok_or(Incomplete)?;
            } else {
                parents.entry(txid).or_default().push(outpoint.n());
                if parents.len() > MAX_PARENT_TRANSACTIONS {
                    return Err(Incomplete);
                }
            }
        }

        let mut parent_recipients = BTreeSet::new();
        let mut parent_transactions = stream::iter(parents)
            .map(|(expected_id, indices)| async move {
                let bytes = load(AccountHistoryEvidenceRequest::Transaction { tx_id: expected_id.as_hex() })
                    .await
                    .map_err(EvidenceFailure::Retry)?
                    .ok_or(Incomplete)?;
                let mut remaining = bounded_bytes(&bytes)?;
                let transaction = Transaction::read(&mut remaining, BranchId::Sprout).map_err(|_| Incomplete)?;
                if !remaining.is_empty() || transaction.txid() != expected_id {
                    return Err(Incomplete);
                }
                let outputs = transaction.transparent_bundle().ok_or(Incomplete)?.vout();
                indices
                    .into_iter()
                    .map(|index| outputs.get(index as usize).map(|output| output.recipient_address()).ok_or(Incomplete))
                    .collect::<Result<Vec<_>, _>>()
            })
            .buffered(EVIDENCE_CONCURRENCY);
        while let Some(recipients) = parent_transactions.try_next().await? {
            parent_recipients.extend(recipients.into_iter().flatten());
        }

        Ok(spent.is_disjoint(known_outpoints)
            && parent_recipients.is_disjoint(receivers)
            && !prefix_outputs.values().flatten().flatten().any(|address| receivers.contains(address)))
    };
    match evidence.await {
        Ok(verified) => Ok(verified),
        Err(Incomplete) => Ok(false),
        Err(EvidenceFailure::Retry(error)) => Err(error),
    }
}

fn bounded_bytes(bytes: &[u8]) -> Result<&[u8], EvidenceFailure> {
    if bytes.is_empty() || bytes.len() > MAX_EVIDENCE_BYTES {
        return Err(EvidenceFailure::Incomplete);
    }
    Ok(bytes)
}

pub(super) fn transaction_merkle_root(txids: impl Iterator<Item = TxId>) -> Option<[u8; 32]> {
    let mut distinct = BTreeSet::new();
    let mut layer = txids.map(|txid| distinct.insert(txid).then_some(*txid.as_ref())).collect::<Option<Vec<_>>>()?;
    while layer.len() > 1 {
        layer = layer
            .chunks(2)
            .map(|pair| {
                let mut hasher = Sha256::new();
                hasher.update(pair[0]);
                hasher.update(pair.get(1).unwrap_or(&pair[0]));
                Sha256::digest(hasher.finalize()).into()
            })
            .collect();
    }
    layer.pop()
}
