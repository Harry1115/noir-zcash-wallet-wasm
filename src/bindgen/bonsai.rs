use super::sign::{MessageSignature, message_digest};
use crate::{Error, Network};
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use bip0039::{English, Mnemonic};
use secrecy::{SecretVec, Zeroize};
use wasm_bindgen::prelude::wasm_bindgen;
use zakura_bonsai_protocol::consensus::{BlockHeight as BonsaiHeight, MAIN_NETWORK, NetworkType, NetworkUpgrade, Parameters, TEST_NETWORK};
use zakura_bonsai_transparent::pq::{ParameterSet, bonsai, single_key};
use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, PqPublicKeyRecord, PqSignRequest, PqSigner, SeedPqSigner};
use zcash_address::unified::{PqP2shReceiver, PqScheme, Revision};
use zcash_keys::address::UnifiedAddress;

#[derive(Clone)]
struct BonsaiParameters(Network, BonsaiHeight);

impl Parameters for BonsaiParameters {
    fn network_type(&self) -> NetworkType {
        match self.0 {
            Network::MainNetwork => NetworkType::Main,
            Network::TestNetwork => NetworkType::Test,
        }
    }

    fn activation_height(&self, upgrade: NetworkUpgrade) -> Option<BonsaiHeight> {
        match upgrade {
            NetworkUpgrade::Nu8 => crate::wallet::nu8_activation_height(self.0)
                .map(|height| BonsaiHeight::from_u32(height.into()))
                .or(Some(self.1)),
            _ => match self.0 {
                Network::MainNetwork => MAIN_NETWORK.activation_height(upgrade),
                Network::TestNetwork => TEST_NETWORK.activation_height(upgrade),
            },
        }
    }
}

pub(super) fn receive_address(network: Network, seed: &SecretVec<u8>, account: zip32::AccountId, index: u32, active_height: u32) -> Result<String, Error> {
    let (_, key) = signer_for_receiver(network, seed, account, index, active_height)?;
    address_for_key(network, &key.public_key)
}

fn address_for_key(network: Network, public_key: &[u8]) -> Result<String, Error> {
    let receiver = receiver_for_key(public_key)?;
    UnifiedAddress::from_pq_p2sh_receiver(None, receiver, None, None)
        .encode_revision(&network, Revision::R2)
        .map_err(|error| Error::Generic(error.to_string()))
}

fn signer_for_receiver(
    network: Network,
    seed: &SecretVec<u8>,
    account: zip32::AccountId,
    index: u32,
    active_height: u32,
) -> Result<(SeedPqSigner<'_>, PqPublicKeyRecord), Error> {
    let index = PqKeyIndex::try_from(index).map_err(|error| Error::Generic(error.to_string()))?;
    let end = index.saturating_add(1);
    if end == index {
        return Err(Error::InvalidAddress);
    }
    let height = BonsaiHeight::from_u32(active_height);
    let mut signer = SeedPqSigner::new(seed, &BonsaiParameters(network, height), height).map_err(|error| Error::Generic(error.to_string()))?;
    let keys = signer
        .keygen_public(
            u32::from(account)
                .try_into()
                .map_err(|_| Error::Generic("Invalid Bonsai account index".into()))?,
            PqKeyPolicy::first_slice(),
            index..end,
        )
        .map_err(|error| Error::Generic(error.to_string()))?;
    let key = keys
        .into_iter()
        .next()
        .ok_or_else(|| Error::Generic("Bonsai receiver key unavailable".into()))?;
    Ok((signer, key))
}

fn receiver_for_key(public_key: &[u8]) -> Result<PqP2shReceiver, Error> {
    let commitment = single_key::commitment(ParameterSet::Bonsai, public_key).map_err(|error| Error::Generic(error.to_string()))?;
    Ok(PqP2shReceiver::from_parts(PqScheme::BONSAI, commitment))
}

pub(super) fn mnemonic_seed(phrase: &str, passphrase: &str) -> Result<SecretVec<u8>, Error> {
    let mnemonic = Mnemonic::<English>::from_phrase(phrase).map_err(|_| Error::InvalidSeedPhrase)?;
    let mut seed = mnemonic.to_seed(passphrase);
    let secret = SecretVec::new(seed.to_vec());
    seed.zeroize();
    Ok(secret)
}

// Wallet-specific domain for off-chain messages. ZIP 273 reserves ZcashT for spends.
const MESSAGE_CONTEXT: &[u8] = b"ZcashMsg";

/// Sign the same UTF-8 message digest as sign_message_with_transparent using
/// Bonsai and the wallet-specific ZcashMsg context. The account is a ZIP 32
/// index and the external receiver index defaults to zero.
/// Returns a Bonsai-only address, hex public key (40 bytes) and standard Base64 signature (7812 bytes).
#[wasm_bindgen(unchecked_return_type = "MessageSignature")]
pub fn sign_message_with_bonsai(
    network: &str,
    phrase: &str,
    passphrase: &str,
    account_index: u32,
    message: &str,
    receiver_index: Option<u32>,
) -> Result<wasm_bindgen::JsValue, Error> {
    let network = network.parse()?;
    let account = zip32::AccountId::try_from(account_index)?;
    let seed = mnemonic_seed(phrase, passphrase)?;
    let result = sign_message(network, &seed, account, receiver_index.unwrap_or(0), message)?;
    Ok(serde_wasm_bindgen::to_value(&result)?)
}

fn sign_message(network: Network, seed: &SecretVec<u8>, account: zip32::AccountId, index: u32, message: &str) -> Result<MessageSignature, Error> {
    // Offline messages have no transaction height. Use the network's NU8 parameters for key derivation.
    let height = crate::wallet::nu8_activation_height(network).ok_or(Error::BonsaiActivationUnknown)?;
    let (mut signer, key) = signer_for_receiver(network, seed, account, index, height.into())?;
    let request = PqSignRequest {
        origin: key.origin,
        message: message_digest(message).to_vec(),
        ctx: MESSAGE_CONTEXT.to_vec(),
    };
    let signature = signer
        .sign(&[request])
        .map_err(|error| Error::Generic(error.to_string()))?
        .pop()
        .ok_or_else(|| Error::Generic("Bonsai message signature unavailable".into()))?;
    Ok(MessageSignature {
        address: address_for_key(network, &key.public_key)?,
        pubkey: hex::encode(key.public_key),
        signature: BASE64.encode(signature.0),
    })
}

/// Verify a standard Base64 ZcashMsg signature and hex public key against the expected
/// network and single-key Bonsai address. Malformed inputs and mismatches return false.
#[wasm_bindgen]
pub fn verify_message_with_bonsai(network: &str, address: &str, message: &str, pubkey: &str, signature: &str) -> bool {
    if pubkey.len() != 2 * bonsai::PUBLIC_KEY_BYTES || Some(signature.len()) != base64::encoded_len(bonsai::SIGNATURE_BYTES, true) {
        return false;
    }
    let (Ok(network), Ok(public_key)) = (network.parse(), hex::decode(pubkey)) else {
        return false;
    };
    let (Ok(expected), Ok(receiver)) = (read_utxos::parse_receiver(network, address), receiver_for_key(&public_key)) else {
        return false;
    };
    expected.receiver == receiver
        && BASE64
            .decode(signature)
            .is_ok_and(|sig| bonsai::verify(&public_key, &message_digest(message), MESSAGE_CONTEXT, &sig).is_ok())
}

pub(super) mod read_utxos {
    use super::*;
    use serde::Serialize;
    use std::collections::BTreeSet;
    use zcash_address::unified::{Address, Container, Encoding, Receiver};
    use zcash_client_backend::{
        data_api::{Balance, wallet::ConfirmationsPolicy},
        proto::service::GetAddressUtxosReply,
    };
    use zcash_client_memory::MemoryWalletDb;
    use zcash_primitives::transaction::{Transaction, TxId, coinbase};
    use zcash_protocol::{
        consensus::{COINBASE_MATURITY_BLOCKS, Parameters as _},
        value::{BalanceError, Zatoshis},
    };

    pub(crate) struct ReceiverAddress {
        pub(crate) address: String,
        pub(crate) receiver: PqP2shReceiver,
    }

    pub(crate) fn parse_receiver(network: Network, address: &str) -> Result<ReceiverAddress, Error> {
        let (encoded_network, revision, decoded) = Address::decode(address).map_err(|_| Error::InvalidAddress)?;
        let items = decoded.items();
        let [Receiver::PqP2sh(receiver)] = items.as_slice() else {
            return Err(Error::InvalidAddress);
        };
        if encoded_network != network.network_type() || revision != Revision::R2 || receiver.scheme() != PqScheme::BONSAI {
            return Err(Error::InvalidAddress);
        }
        let canonical = UnifiedAddress::from_pq_p2sh_receiver(None, *receiver, None, None)
            .encode_revision(&network, Revision::R2)
            .map_err(|_| Error::InvalidAddress)?;
        if !canonical.eq_ignore_ascii_case(address) {
            return Err(Error::InvalidAddress);
        }
        Ok(ReceiverAddress {
            address: canonical,
            receiver: *receiver,
        })
    }

    #[derive(Clone, Serialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct BonsaiUtxo {
        pub(super) txid: String,
        pub(crate) output_index: u32,
        pub(super) value_zats: String,
        pub(crate) mined_height: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        maturity_height: Option<u32>,
        #[serde(skip)]
        pub(crate) outpoint: transparent::bundle::OutPoint,
        #[serde(skip)]
        pub(super) value: Zatoshis,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct BonsaiBalance {
        total_balance: String,
        spendable_balance: String,
        pending_balance: String,
    }

    pub(crate) struct ReceiverFunds {
        pub(crate) balance: BonsaiBalance,
        pub(crate) spendable: Vec<BonsaiUtxo>,
    }

    /// Use the same snapshot and confirmation rules for display and input selection.
    pub(crate) fn receiver_funds(db: &MemoryWalletDb<Network>, policy: ConfirmationsPolicy, height: u32, coins: &[BonsaiUtxo]) -> Result<ReceiverFunds, Error> {
        let target = height + 1;
        let occupied = db.occupied_pq_outpoints(target.into())?;
        let mut balance = Balance::ZERO;
        let mut spendable = Vec::new();
        for coin in coins {
            if occupied.contains(&coin.outpoint) {
                continue;
            }
            let confirmations = target.saturating_sub(coin.mined_height);
            let confirmed =
                confirmations >= u32::from(policy.untrusted()) || (confirmations >= u32::from(policy.trusted()) && db.is_local_pq_change(&coin.outpoint)?);
            if confirmed && coin.maturity_height.is_none_or(|first| target >= first) {
                balance.add_spendable_value(coin.value)?;
                spendable.push(coin.clone());
            } else {
                balance.add_pending_spendable_value(coin.value)?;
            }
        }
        Ok(ReceiverFunds {
            balance: BonsaiBalance {
                total_balance: u64::from(balance.total()).to_string(),
                spendable_balance: u64::from(balance.spendable_value()).to_string(),
                pending_balance: u64::from(balance.value_pending_spendability()).to_string(),
            },
            spendable,
        })
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct Discovery {
        pub(crate) receivers: Vec<DiscoveredReceiver>,
        pub(crate) next_receiver_index: Option<u32>,
        pub(crate) height: u32,
        pub(crate) block_hash: String,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct DiscoveredReceiver {
        pub(crate) index: u32,
        pub(crate) address: String,
        pub(crate) balance: BonsaiBalance,
        pub(crate) utxos: Vec<BonsaiUtxo>,
        pub(crate) history: Vec<HistoryEntry>,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct HistoryEntry {
        txid: String,
        mined_height: u32,
        #[serde(skip_serializing_if = "Option::is_none")]
        fee_zats: Option<String>,
        received: Vec<BonsaiUtxo>,
        spent: Vec<BonsaiUtxo>,
    }

    struct HistoryTransaction {
        height: u32,
        inputs: Vec<transparent::bundle::OutPoint>,
        fee: Option<Zatoshis>,
    }

    #[derive(Default)]
    pub(crate) struct ReceiverHistory {
        outpoints: std::collections::HashMap<transparent::bundle::OutPoint, BonsaiUtxo>,
        transactions: std::collections::BTreeMap<TxId, HistoryTransaction>,
    }

    impl ReceiverHistory {
        pub(crate) fn record(&mut self, tx: &Transaction, receiver: &ReceiverAddress, height: u32) -> Result<(), Error> {
            let txid = tx.txid();
            if let Some(seen) = self.transactions.get(&txid) {
                if seen.height != height {
                    return Err(tonic::Status::data_loss("Bonsai transaction indexed at two heights").into());
                }
                return Ok(());
            }
            let Some(bundle) = tx.transparent_bundle() else {
                return Ok(());
            };
            for (index, output) in bundle.pq_outputs().iter().enumerate() {
                if output.scheme() == transparent::bundle::pq::Scheme::BONSAI
                    && output.commitment().as_bytes() == receiver.receiver.commitment()
                    && output.value() > Zatoshis::ZERO
                {
                    let index = u32::try_from(bundle.vout().len() + index).map_err(|_| tonic::Status::data_loss("Invalid Bonsai history output index"))?;
                    let mut coin = BonsaiUtxo::new(txid, index, output.value(), height);
                    coin.maturity_height = maturity_height(tx, height);
                    self.outpoints.insert(coin.outpoint.clone(), coin);
                }
            }
            let inputs = bundle.pq_inputs().iter().map(|input| input.prevout().clone()).collect();
            let fee = if bundle.vin().is_empty() && !bundle.pq_inputs().is_empty() {
                tx.fee_paid::<BalanceError, _>(|_| Ok(None))
                    .map_err(|_| tonic::Status::data_loss("Invalid Bonsai transaction fee"))?
            } else {
                None
            };
            self.transactions.insert(txid, HistoryTransaction { height, inputs, fee });
            Ok(())
        }

        pub(crate) fn was_paid(&self, settled_height: u32) -> bool {
            self.outpoints.values().any(|coin| coin.mined_height <= settled_height)
        }

        pub(crate) fn into_receiver(
            self,
            index: u32,
            address: String,
            settled_height: u32,
            db: &MemoryWalletDb<Network>,
            policy: ConfirmationsPolicy,
            height: u32,
        ) -> Result<(DiscoveredReceiver, bool), Error> {
            let was_paid = self.was_paid(settled_height);
            let mut transactions = std::collections::BTreeMap::new();
            let mut spent_outpoints = std::collections::HashSet::new();
            for coin in self.outpoints.values() {
                transactions
                    .entry((coin.mined_height, coin.txid.clone()))
                    .or_insert_with(|| (vec![], vec![], None))
                    .0
                    .push(coin.clone());
            }
            for (txid, HistoryTransaction { height, inputs, fee }) in self.transactions {
                let owned_fee = fee.filter(|_| inputs.iter().all(|input| self.outpoints.contains_key(input)));
                for outpoint in inputs {
                    if let Some(coin) = self.outpoints.get(&outpoint) {
                        if height < coin.mined_height || !spent_outpoints.insert(outpoint) {
                            return Err(tonic::Status::data_loss("Invalid mined spend in Bonsai history").into());
                        }
                        let payment = transactions.entry((height, txid.to_string())).or_insert_with(|| (vec![], vec![], None));
                        payment.1.push(coin.clone());
                        payment.2 = owned_fee.map(|value| u64::from(value).to_string());
                    }
                }
            }
            let mut utxos: Vec<_> = self.outpoints.into_values().filter(|coin| !spent_outpoints.contains(&coin.outpoint)).collect();
            let balance = receiver_funds(db, policy, height, &utxos)?.balance;
            let sort = |coins: &mut Vec<BonsaiUtxo>| coins.sort_unstable_by(|a, b| (&a.txid, a.output_index).cmp(&(&b.txid, b.output_index)));
            sort(&mut utxos);
            let history = transactions
                .into_iter()
                .map(|((mined_height, txid), (mut received, mut spent, fee_zats))| {
                    sort(&mut received);
                    sort(&mut spent);
                    HistoryEntry {
                        txid,
                        mined_height,
                        fee_zats,
                        received,
                        spent,
                    }
                })
                .collect();
            Ok((
                DiscoveredReceiver {
                    index,
                    address,
                    balance,
                    utxos,
                    history,
                },
                was_paid,
            ))
        }
    }

    impl BonsaiUtxo {
        fn new(txid: TxId, output_index: u32, value: Zatoshis, mined_height: u32) -> Self {
            Self {
                txid: txid.to_string(),
                output_index,
                value_zats: u64::from(value).to_string(),
                mined_height,
                maturity_height: None,
                outpoint: transparent::bundle::OutPoint::new(txid.into(), output_index),
                value,
            }
        }
    }

    fn maturity_height(tx: &Transaction, height: u32) -> Option<u32> {
        coinbase::is_coinbase(tx).then(|| height.saturating_add(COINBASE_MATURITY_BLOCKS))
    }

    pub(crate) fn validate_prevout(coin: &mut BonsaiUtxo, receiver: &ReceiverAddress, tx: &Transaction, mined_height: u64) -> Result<(), Error> {
        let invalid = || Error::Generic("Bonsai UTXO does not match its funding transaction".into());
        if tx.txid().as_ref() != coin.outpoint.hash() || mined_height != u64::from(coin.mined_height) {
            return Err(invalid());
        }
        let bundle = tx.transparent_bundle().ok_or_else(invalid)?;
        let index = (coin.output_index as usize).checked_sub(bundle.vout().len()).ok_or_else(invalid)?;
        let output = bundle.pq_outputs().get(index).ok_or_else(invalid)?;
        if output.value() != coin.value
            || output.scheme() != transparent::bundle::pq::Scheme::BONSAI
            || output.commitment().as_bytes() != receiver.receiver.commitment()
        {
            return Err(invalid());
        }
        coin.maturity_height = maturity_height(tx, coin.mined_height);
        Ok(())
    }

    pub(crate) fn validate_replies(receiver: &ReceiverAddress, tip: u32, replies: Vec<GetAddressUtxosReply>) -> Result<Vec<BonsaiUtxo>, Error> {
        let mut seen = BTreeSet::new();
        replies
            .into_iter()
            .map(|reply| {
                let invalid = || Error::Generic("Invalid Bonsai UTXO from the configured server".into());
                let pq = reply.pq.ok_or_else(invalid)?;
                let txid = TxId::from_bytes(reply.txid.try_into().map_err(|_| invalid())?);
                let output_index = u32::try_from(reply.index).map_err(|_| invalid())?;
                let mined_height = u32::try_from(reply.height).map_err(|_| invalid())?;
                let value = Zatoshis::from_nonnegative_i64(reply.value_zat).map_err(|_| invalid())?;
                if pq.format != 0
                    || pq.scheme != u32::from(ParameterSet::Bonsai.scheme())
                    || pq.commitment.as_slice() != receiver.receiver.commitment()
                    || reply.address != receiver.address
                    || !reply.script.is_empty()
                    || !(1..=tip).contains(&mined_height)
                    || !seen.insert((txid, output_index))
                {
                    return Err(invalid());
                }
                Ok(BonsaiUtxo::new(txid, output_index, value, mined_height))
            })
            .collect()
    }
}

pub(super) mod spend {
    use super::*;
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use serde::Serialize;
    use sha2::{Digest, Sha256};
    use std::sync::OnceLock;
    use zakura_bonsai_primitives::transaction::{
        builder::{BuildConfig, Builder, BundlePadding, NU8_DEFAULT_TX_EXPIRY_DELTA},
        fees::{
            FeeRule as _,
            transparent::{InputSize, OutputView},
            zip317::{FeeRule, GRACE_ACTIONS, P2PKH_STANDARD_INPUT_SIZE, P2PKH_STANDARD_OUTPUT_SIZE},
        },
        v7::{PqTxOut, SIGHASH_INFO_V0},
    };
    use zakura_bonsai_proofs::prover::LocalTxProver;
    use zakura_bonsai_protocol::{encoding::CompactSize, memo::MemoBytes, value::Zatoshis as BonsaiZatoshis};
    use zakura_bonsai_transparent::{
        address::TransparentAddress as BonsaiTransparentAddress,
        builder::TransparentSigningSet,
        bundle::{OutPoint as BonsaiOutPoint, TxOut},
    };
    use zcash_keys::address::Address;
    use zcash_primitives::transaction::Transaction;
    use zcash_protocol::value::Zatoshis;

    static PROVER: OnceLock<LocalTxProver> = OnceLock::new();

    pub(crate) struct Spend {
        pub(crate) tx: Transaction,
        pub(crate) fee: Zatoshis,
        pub(crate) value: Zatoshis,
        pub(crate) output_index: usize,
        pub(crate) output_pool: zcash_protocol::PoolType,
    }

    pub(crate) struct PreparedPayment<'seed> {
        builder: Builder<BonsaiParameters, ()>,
        fee_rule: FeeRule,
        signer: SeedPqSigner<'seed>,
        key: PqPublicKeyRecord,
        pub(crate) fee: Zatoshis,
        pub(crate) value: Zatoshis,
        ironwood: bool,
        expiry_time: Option<u64>,
    }

    pub(crate) struct PreparedTransfer {
        pub(crate) recipient: PaymentRecipient,
        pub(crate) amounts: PaymentAmounts,
        pub(crate) quote: TransferQuote,
        pub(crate) receiver: read_utxos::ReceiverAddress,
        pub(crate) coins: Vec<read_utxos::BonsaiUtxo>,
        pub(crate) height: u32,
        pub(crate) block_hash: String,
    }

    pub(crate) struct PaymentAmounts {
        value: Zatoshis,
        fee: Zatoshis,
        change: Option<Zatoshis>,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct TransferQuote {
        amount_zats: String,
        fee_zats: String,
        quote_id: String,
    }

    impl TransferQuote {
        pub(crate) fn new(
            account_id: u32,
            source: &str,
            recipient: &str,
            requested_amount: Option<Zatoshis>,
            coins: &[read_utxos::BonsaiUtxo],
            payment: &PaymentAmounts,
            expiry_delta_blocks: Option<u32>,
        ) -> Self {
            let mut hash = Sha256::new();
            hash.update(b"noir-bonsai-transfer-v2");
            hash.update(u32::from(zcash_protocol::consensus::BranchId::Nu8).to_le_bytes());
            hash.update(account_id.to_le_bytes());
            for address in [source, recipient] {
                hash.update((address.len() as u64).to_le_bytes());
                hash.update(address.as_bytes());
            }
            hash.update([u8::from(requested_amount.is_some())]);
            hash.update(u64::from(payment.value).to_le_bytes());
            hash.update(u64::from(payment.fee).to_le_bytes());
            if let Some(delta) = expiry_delta_blocks {
                hash.update(delta.to_le_bytes());
            }
            for coin in coins {
                hash.update(coin.outpoint.hash());
                hash.update(coin.output_index.to_le_bytes());
                hash.update(u64::from(coin.value).to_le_bytes());
            }
            Self {
                amount_zats: u64::from(payment.value).to_string(),
                fee_zats: u64::from(payment.fee).to_string(),
                quote_id: hex::encode(hash.finalize()),
            }
        }

        pub(crate) fn require_approval(&self, approved_quote_id: &str) -> Result<(), Error> {
            if self.quote_id != approved_quote_id {
                return Err(Error::BonsaiQuoteChanged);
            }
            Ok(())
        }
    }

    pub(crate) enum Destination {
        Ironwood(zakura_bonsai_orchard::Address),
        Legacy(BonsaiTransparentAddress),
        Bonsai([u8; 32]),
    }

    pub(crate) struct PaymentRecipient {
        pub(crate) destination: Destination,
        expiry_height: Option<u32>,
        expiry_delta_blocks: u32,
        pub(crate) expiry_time: Option<u64>,
    }

    impl PaymentRecipient {
        pub(crate) fn parse(network: Network, recipient: &str, expiry_delta_blocks: Option<u32>) -> Result<Self, Error> {
            use Destination::{Bonsai, Ironwood, Legacy};
            use zcash_address::unified::{MetadataTypecode, Typecode};
            let parse_transparent = |address: transparent::address::TransparentAddress| match address {
                transparent::address::TransparentAddress::PublicKeyHash(bytes) => BonsaiTransparentAddress::PublicKeyHash(bytes),
                transparent::address::TransparentAddress::ScriptHash(bytes) => BonsaiTransparentAddress::ScriptHash(bytes),
            };
            let (destination, expiry_height, expiry_time) = match Address::decode(&network, recipient).ok_or(Error::InvalidAddress)? {
                Address::Unified(address) => {
                    // Pruning fails if the wallet does not recognize required address metadata.
                    let address = address
                        .prune_retaining(&[
                            Typecode::ORCHARD,
                            Typecode::SAPLING,
                            Typecode::P2PKH,
                            Typecode::P2SH,
                            Typecode::PQ_P2SH,
                            MetadataTypecode::ExpiryHeight.into(),
                            MetadataTypecode::ExpiryTime.into(),
                        ])
                        .map_err(|_| Error::InvalidAddress)?
                        .ok_or(Error::InvalidAddress)?;
                    let destination = if let Some(orchard) = address.orchard() {
                        let orchard = Option::from(zakura_bonsai_orchard::Address::from_raw_address_bytes(&orchard.to_raw_address_bytes()));
                        orchard.map(Ironwood)
                    } else if let Some(pq) = address.pq_p2sh()
                        && pq.scheme() == PqScheme::BONSAI
                    {
                        Some(Bonsai(*pq.commitment()))
                    } else {
                        address
                            .transparent()
                            .and_then(|receiver| receiver.legacy())
                            .copied()
                            .map(parse_transparent)
                            .map(Legacy)
                    };
                    (
                        destination.ok_or(Error::InvalidAddress)?,
                        address.expiry_height().map(u32::from),
                        address.expiry_time(),
                    )
                }
                Address::Transparent(address) => (Legacy(parse_transparent(address)), None, None),
                Address::Tex(bytes) => (Legacy(BonsaiTransparentAddress::PublicKeyHash(bytes)), None, None),
                Address::Sapling(_) => return Err(Error::InvalidAddress),
            };
            Ok(Self {
                destination,
                expiry_height,
                expiry_delta_blocks: crate::wallet::validate_expiry_delta_blocks(expiry_delta_blocks.unwrap_or(NU8_DEFAULT_TX_EXPIRY_DELTA))?,
                expiry_time,
            })
        }

        fn transaction_expiry(&self, tip: u32) -> Result<u32, Error> {
            check_expiry_time(self.expiry_time)?;
            let target = tip + 1;
            let expiry = self
                .expiry_height
                .unwrap_or(u32::MAX)
                .min(target.saturating_add(self.expiry_delta_blocks))
                .min(u32::from(zcash_protocol::consensus::MAX_TX_EXPIRY_HEIGHT));
            if expiry < target {
                return Err(Error::InvalidAddress);
            }
            Ok(expiry)
        }
    }

    impl Destination {
        fn add_output(&self, builder: &mut Builder<BonsaiParameters, ()>, amount: BonsaiZatoshis) -> Result<(), Error> {
            match self {
                Self::Ironwood(address) => builder
                    .add_ironwood_output::<core::convert::Infallible>(None, *address, amount, MemoBytes::empty())
                    .map_err(failed),
                Self::Legacy(address) => builder.add_transparent_output(address, amount).map_err(failed),
                Self::Bonsai(commitment) => builder
                    .add_transparent_pq_output::<core::convert::Infallible>(ParameterSet::Bonsai, commitment, amount)
                    .map_err(failed),
            }
        }
    }

    fn failed(error: impl core::fmt::Debug) -> Error {
        Error::Generic(format!("Bonsai transaction: {error:?}"))
    }

    pub(crate) fn check_expiry_time(expiry: Option<u64>) -> Result<(), Error> {
        if expiry.is_some_and(|expiry| time::OffsetDateTime::now_utc().unix_timestamp().max(0) as u64 > expiry) {
            return Err(Error::InvalidAddress);
        }
        Ok(())
    }

    fn fee_rule(network: Network, tip: u32) -> FeeRule {
        let marginal_fee = zcash_primitives::transaction::fees::zip317::marginal_fee(&network, (tip + 1).into());
        FeeRule::non_standard(
            BonsaiZatoshis::from_u64(u64::from(marginal_fee)).expect("marginal fee fits in the monetary range"),
            GRACE_ACTIONS,
            P2PKH_STANDARD_INPUT_SIZE,
            P2PKH_STANDARD_OUTPUT_SIZE,
        )
        .expect("standard action sizes are nonzero")
    }

    pub(crate) fn select_payment_inputs(
        network: Network,
        coins: &mut Vec<read_utxos::BonsaiUtxo>,
        tip: u32,
        recipient: &PaymentRecipient,
        amount: Option<Zatoshis>,
    ) -> Result<PaymentAmounts, Error> {
        recipient.transaction_expiry(tip)?;
        coins.sort_unstable_by_key(|coin| (std::cmp::Reverse(amount.map(|_| coin.value)), *coin.outpoint.hash(), coin.output_index));

        // ZIP 317 counts the V7 single-key input using its fixed-size signature and script.
        let parameters = ParameterSet::Bonsai;
        let body_len = parameters.public_key_bytes() + 2;
        let push_size = |len: usize| {
            len + if len < 0x4c {
                1
            } else if len < 0x100 {
                2
            } else {
                3
            }
        };
        let script_sig_len = push_size(body_len) + push_size(parameters.signature_bytes());
        let input_size = 36 + 4 + SIGHASH_INFO_V0.len() + CompactSize::serialized_size(script_sig_len) + script_sig_len;
        let (output_size, ironwood_actions) = match &recipient.destination {
            Destination::Legacy(address) => (Some(TxOut::new(BonsaiZatoshis::ZERO, address.script().into()).serialized_size()), 0),
            Destination::Bonsai(_) => (Some(PqTxOut::SERIALIZED_SIZE), 0),
            Destination::Ironwood(_) => (
                None,
                BundlePadding::DEFAULT
                    .bundle_type()
                    .num_actions(zakura_bonsai_orchard::bundle::Flags::ENABLED, 0, 1)
                    .map_err(failed)?,
            ),
        };
        let active = BonsaiHeight::from_u32(tip);
        let fee_rule = fee_rule(network, tip);
        let fee = |count: usize, with_change: bool| {
            let bytes = input_size.checked_mul(count).ok_or(Error::FailedToCreateTransaction)?;
            let fee = fee_rule
                .fee_required(
                    &BonsaiParameters(network, active),
                    active + 1,
                    [InputSize::Known(bytes)],
                    output_size.into_iter().chain(with_change.then_some(PqTxOut::SERIALIZED_SIZE)),
                    0,
                    0,
                    0,
                    ironwood_actions,
                )
                .map_err(failed)?;
            Ok::<_, Error>(Zatoshis::from_u64(u64::from(fee))?)
        };

        let mut total = Zatoshis::ZERO;
        for (index, coin) in coins.iter().enumerate() {
            let count = index + 1;
            total = (total + coin.value).ok_or_else(|| Error::Generic("Bonsai balance exceeds the monetary range".into()))?;
            if amount.is_none() && count < coins.len() {
                continue;
            }
            let exact_fee = fee(count, false)?;
            let Some(maximum) = total - exact_fee else { continue };
            let value = amount.unwrap_or(maximum);
            if value == Zatoshis::ZERO || value > maximum {
                continue;
            }
            let (fee, change) = if value == maximum {
                (exact_fee, None)
            } else {
                let change_fee = fee(count, true)?;
                let change = (total - value).and_then(|available| available - change_fee);
                if change.is_none_or(|value| value < Zatoshis::const_from_u64(57)) {
                    continue;
                }
                (change_fee, change)
            };
            coins.truncate(count);
            return Ok(PaymentAmounts { value, fee, change });
        }
        Err(Error::InsufficientTransferFunds("Bonsai balance does not cover the payment and fee".into()))
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn prepare_payment<'seed>(
        network: Network,
        seed: &'seed SecretVec<u8>,
        account: zip32::AccountId,
        index: u32,
        source: &read_utxos::ReceiverAddress,
        coins: &[read_utxos::BonsaiUtxo],
        tip: u32,
        recipient: PaymentRecipient,
        ironwood_anchor: Option<zakura_bonsai_orchard::Anchor>,
        amounts: PaymentAmounts,
    ) -> Result<PreparedPayment<'seed>, Error> {
        let expiry = recipient.transaction_expiry(tip)?;
        let (signer, key) = signer_for_receiver(network, seed, account, index, tip)?;
        let receiver = receiver_for_key(&key.public_key)?;
        if source.receiver != receiver {
            return Err(Error::InvalidAddress);
        }
        let active = BonsaiHeight::from_u32(tip);
        let mut builder = Builder::new(
            BonsaiParameters(network, active),
            active + 1,
            BuildConfig::Standard {
                sapling_anchor: None,
                orchard_anchor: None,
                ironwood_anchor,
                orchard_padding: BundlePadding::DEFAULT,
                ironwood_padding: BundlePadding::DEFAULT,
            },
        )
        .with_expiry_height(BonsaiHeight::from_u32(expiry));
        for coin in coins {
            let value = BonsaiZatoshis::from_u64(u64::from(coin.value)).map_err(failed)?;
            builder
                .add_transparent_pq_input_external::<core::convert::Infallible>(
                    &key.public_key,
                    BonsaiOutPoint::new(*coin.outpoint.hash(), coin.output_index),
                    PqTxOut::new(value, ParameterSet::Bonsai, *receiver.commitment()),
                )
                .map_err(failed)?;
        }
        let PaymentAmounts { fee, value, change } = amounts;
        let destination = recipient.destination;
        destination.add_output(&mut builder, BonsaiZatoshis::from_u64(u64::from(value)).map_err(failed)?)?;
        if let Some(change) = change {
            Destination::Bonsai(*receiver.commitment()).add_output(&mut builder, BonsaiZatoshis::from_u64(u64::from(change)).map_err(failed)?)?;
        }
        let fee_rule = fee_rule(network, tip);
        if u64::from(builder.get_fee(&fee_rule).map_err(failed)?) != u64::from(fee) {
            return Err(Error::BonsaiQuoteChanged);
        }
        Ok(PreparedPayment {
            builder,
            fee_rule,
            signer,
            key,
            fee,
            value,
            ironwood: matches!(destination, Destination::Ironwood(_)),
            expiry_time: recipient.expiry_time,
        })
    }

    impl PreparedPayment<'_> {
        pub(crate) fn sign(self) -> Result<Spend, Error> {
            let Self {
                builder,
                fee_rule,
                mut signer,
                key,
                fee,
                value,
                ironwood,
                expiry_time,
            } = self;
            check_expiry_time(expiry_time)?;
            let prover = PROVER.get_or_init(LocalTxProver::bundled);
            let mut unsigned = builder
                .build_for_pq_signing(&TransparentSigningSet::new(), &[], &[], UnwrapErr(SysRng), prover, prover, &fee_rule)
                .map_err(failed)?;
            let requests = unsigned.pq_signing_requests();
            let ids: Vec<_> = requests.iter().map(|request| request.id()).collect();
            let requests: Vec<_> = requests
                .iter()
                .map(|request| PqSignRequest {
                    origin: key.origin,
                    message: request.digest().to_vec(),
                    ctx: request.signing_context().to_vec(),
                })
                .collect();
            let signatures = signer.sign(&requests).map_err(failed)?;
            unsigned
                .apply_pq_signatures(ids.into_iter().zip(signatures.into_iter().map(|sig| sig.0)))
                .map_err(failed)?;
            let built = unsigned.finish().map_err(failed)?;
            let (output_pool, output_index) = if ironwood {
                (
                    zcash_protocol::PoolType::IRONWOOD,
                    built.ironwood_meta().output_action_index(0).ok_or(Error::FailedToCreateTransaction)?,
                )
            } else {
                (zcash_protocol::PoolType::TRANSPARENT, 0)
            };
            let mut bytes = Vec::new();
            built.transaction().write(&mut bytes)?;
            let tx = Transaction::read_and_validate_v7(bytes.as_slice()).map_err(failed)?;
            if tx.txid().as_ref() != built.transaction().txid().as_ref() {
                return Err(Error::FailedToCreateTransaction);
            }
            Ok(Spend {
                tx,
                fee,
                value,
                output_index,
                output_pool,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{read_utxos, spend, *};
    use secrecy::ExposeSecret;
    use zcash_address::ZcashAddress;
    use zcash_client_backend::{
        data_api::{
            Account, AccountBirthday, AccountPurpose, SentTransaction, SentTransactionOutput, WalletRead, WalletWrite, Zip32Derivation, chain::ChainState,
            wallet::ConfirmationsPolicy,
        },
        encoding::AddressCodec,
        proto::service::{GetAddressUtxosReply, PqOutputData},
        wallet::{Recipient, WalletTransparentOutput},
    };
    use zcash_keys::keys::{UnifiedAddressRequest, UnifiedSpendingKey, transparent::TransparentKeyScope};
    use zcash_primitives::{
        block::BlockHash,
        transaction::{Transaction, TxVersion},
    };
    use zcash_protocol::{
        PoolType,
        consensus::{BlockHeight, BranchId},
        value::Zatoshis,
    };

    #[test]
    fn bonsai_message_signature_binds_receiver_digest_and_context() {
        let seed = SecretVec::new(vec![0x42; 32]);
        let network = Network::TestNetwork;
        let account = zip32::AccountId::try_from(1).unwrap();
        // 255 UTF-8 bytes require a three-byte CompactSize length.
        let message = "\u{96ea}".repeat(85);
        let MessageSignature { address, pubkey, signature } = sign_message(network, &seed, account, 2, &message).unwrap();
        let height = crate::wallet::nu8_activation_height(network).unwrap().into();
        assert_eq!(address, receive_address(network, &seed, account, 2, height).unwrap());
        assert!(verify_message_with_bonsai("test", &address, &message, &pubkey, &signature));

        // Independently computed double SHA-256 of the framed message.
        let digest = hex::decode("4669259d395c07086e91be0f3a0f48ff31640e76200b4b41c77c0bc2ff088a59").unwrap();
        let pk = hex::decode(&pubkey).unwrap();
        let mut sig = BASE64.decode(&signature).unwrap();
        assert!(bonsai::verify(&pk, &digest, b"ZcashMsg", &sig).is_ok());
        assert!(bonsai::verify(&pk, &digest, b"ZcashT", &sig).is_err());

        let other_address = receive_address(network, &seed, account, 0, height).unwrap();
        assert!(!verify_message_with_bonsai("test", &other_address, &message, &pubkey, &signature));
        assert!(!verify_message_with_bonsai("main", &address, &message, &pubkey, &signature));
        assert!(!verify_message_with_bonsai("test", &address, "changed", &pubkey, &signature));
        sig[0] ^= 1;
        assert!(!verify_message_with_bonsai("test", &address, &message, &pubkey, &BASE64.encode(sig)));
    }

    #[test]
    fn bonsai_key_and_signed_v7_payment_round_trip() {
        for network in [Network::MainNetwork, Network::TestNetwork] {
            signed_v7_payment_round_trip(network);
        }
    }

    fn signed_v7_payment_round_trip(network: Network) {
        let seed = SecretVec::new(vec![0x42; 32]);
        let account = zip32::AccountId::ZERO;
        let height = 4_726_200;
        let address = receive_address(network, &seed, account, 0, height).unwrap();
        assert_eq!(address, receive_address(network, &seed, account, 0, height + 1).unwrap());
        assert_ne!(address, receive_address(network, &seed, account, 1, height).unwrap());
        let other_network = match network {
            Network::MainNetwork => Network::TestNetwork,
            Network::TestNetwork => Network::MainNetwork,
        };
        assert!(read_utxos::parse_receiver(other_network, &address).is_err());
        let receiver = read_utxos::parse_receiver(network, &address).unwrap();
        let reply = GetAddressUtxosReply {
            address,
            txid: vec![5; 32],
            index: 2,
            value_zat: 250_000,
            height: u64::from(height - 10),
            pq: Some(PqOutputData {
                format: 0,
                scheme: u32::from(ParameterSet::Bonsai.scheme()),
                commitment: receiver.receiver.commitment().to_vec(),
            }),
            ..Default::default()
        };
        assert!(read_utxos::validate_replies(&receiver, height, vec![reply.clone(), reply.clone()]).is_err());
        let dust = GetAddressUtxosReply {
            index: 3,
            value_zat: 1,
            ..reply.clone()
        };
        let mut coins = read_utxos::validate_replies(&receiver, height, vec![dust, reply.clone()]).unwrap();
        let mut db = zcash_client_memory::MemoryWalletDb::new(network, crate::PRUNING_DEPTH);
        let birthday = AccountBirthday::from_parts(ChainState::empty(BlockHeight::from_u32(height - 100), BlockHash([0; 32])), None);
        let viewing_key = UnifiedSpendingKey::from_seed(&network, seed.expose_secret(), account)
            .unwrap()
            .to_unified_full_viewing_key();
        let derivation = Zip32Derivation::new(zip32::fingerprint::SeedFingerprint::from_seed(seed.expose_secret()).unwrap(), account);
        let account_id = db
            .import_account_ufvk(
                "fixture",
                &viewing_key,
                &birthday,
                AccountPurpose::Spending { derivation: Some(derivation) },
                None,
            )
            .unwrap()
            .id();
        let legacy = *db
            .get_last_generated_address_matching(account_id, UnifiedAddressRequest::AllAvailableKeys)
            .unwrap()
            .unwrap()
            .transparent()
            .unwrap()
            .legacy()
            .unwrap();
        let destination = ZcashAddress::try_from_encoded(&legacy.encode(&network)).unwrap();
        let recipient = destination.encode();
        let destination = spend::PaymentRecipient::parse(network, &recipient, Some(5)).unwrap();
        let second = GetAddressUtxosReply { index: 1, ..reply.clone() };
        let combined = Some(Zatoshis::const_from_u64(300_000));
        let mut inputs = read_utxos::validate_replies(&receiver, height, vec![reply, second]).unwrap();
        let quote_for_inputs = |inputs: &mut Vec<_>| {
            let amounts = spend::select_payment_inputs(network, inputs, height, &destination, combined).unwrap();
            assert_eq!(inputs.len(), 2);
            serde_json::to_value(spend::TransferQuote::new(0, &receiver.address, &recipient, combined, inputs, &amounts, Some(5))).unwrap()
        };
        let combined_quote = quote_for_inputs(&mut inputs);
        inputs.reverse();
        assert_eq!(combined_quote, quote_for_inputs(&mut inputs));
        let mut sweep = coins.clone();
        spend::select_payment_inputs(network, &mut sweep, height, &destination, None).unwrap();
        assert_eq!(sweep.len(), 2);
        let amounts = spend::select_payment_inputs(network, &mut coins, height, &destination, Some(Zatoshis::const_from_u64(100_000))).unwrap();
        assert_eq!(coins.len(), 1);
        assert_eq!(coins[0].output_index, 2);
        let fixed = Some(Zatoshis::const_from_u64(100_000));
        let quote = spend::TransferQuote::new(0, &receiver.address, &recipient, fixed, &coins, &amounts, Some(5));
        let quote = serde_json::to_value(&quote).unwrap();
        let changed = spend::TransferQuote::new(0, &receiver.address, &recipient, fixed, &coins, &amounts, None);
        assert!(matches!(
            changed.require_approval(quote["quoteId"].as_str().unwrap()),
            Err(Error::BonsaiQuoteChanged)
        ));
        let payment = spend::prepare_payment(network, &seed, account, 0, &receiver, &coins, height, destination, None, amounts)
            .unwrap()
            .sign()
            .unwrap();
        assert_eq!(payment.output_pool, PoolType::TRANSPARENT);
        assert_eq!(payment.tx.version(), TxVersion::V7);
        assert_eq!(u32::from(payment.tx.expiry_height()), height + 1 + 5);
        assert_eq!(payment.tx.consensus_branch_id(), BranchId::Nu8);
        let bundle = payment.tx.transparent_bundle().unwrap();
        assert_eq!(bundle.pq_inputs()[0].prevout(), &coins[0].outpoint);
        assert_eq!(bundle.vout()[0].value(), payment.value);
        assert_eq!(payment.value, Zatoshis::const_from_u64(100_000));
        assert_eq!(quote["amountZats"], u64::from(payment.value).to_string());
        assert_eq!(quote["feeZats"], u64::from(payment.fee).to_string());
        assert_eq!(bundle.pq_outputs()[0].commitment().as_bytes(), receiver.receiver.commitment());
        let owned = [(*receiver.receiver.commitment(), (account_id, receiver.address.clone()))].into();
        assert!(crate::bindgen::wallet::mempool::bonsai_payments(bundle, &owned).is_none());
        assert_eq!(
            [payment.value, payment.fee, bundle.pq_outputs()[0].value()]
                .into_iter()
                .sum::<Option<Zatoshis>>(),
            Some(Zatoshis::const_from_u64(250_000)),
        );
        let mut bytes = Vec::new();
        payment.tx.write(&mut bytes).unwrap();
        assert_eq!(Transaction::read_and_validate_v7(bytes.as_slice()).unwrap().txid(), payment.tx.txid());

        let mut max_coins = read_utxos::validate_replies(
            &receiver,
            height + 10,
            vec![GetAddressUtxosReply {
                address: receiver.address.clone(),
                txid: payment.tx.txid().as_ref().to_vec(),
                index: 1,
                value_zat: i64::try_from(u64::from(bundle.pq_outputs()[0].value())).unwrap(),
                height: u64::from(height + 1),
                pq: Some(PqOutputData {
                    format: 0,
                    scheme: u32::from(ParameterSet::Bonsai.scheme()),
                    commitment: receiver.receiver.commitment().to_vec(),
                }),
                ..Default::default()
            }],
        )
        .unwrap();
        let destination = spend::PaymentRecipient::parse(network, &recipient, None).unwrap();
        let amounts = spend::select_payment_inputs(network, &mut max_coins, height + 10, &destination, None).unwrap();
        let max_quote = spend::TransferQuote::new(0, &receiver.address, &recipient, None, &max_coins, &amounts, None);
        assert!(matches!(
            max_quote.require_approval(quote["quoteId"].as_str().unwrap()),
            Err(Error::BonsaiQuoteChanged)
        ));
        let max_quote = serde_json::to_value(&max_quote).unwrap();
        let max = spend::prepare_payment(network, &seed, account, 0, &receiver, &max_coins, height + 10, destination, None, amounts)
            .unwrap()
            .sign()
            .unwrap();
        assert_eq!(
            u32::from(max.tx.expiry_height()),
            height + 11 + zakura_bonsai_primitives::transaction::builder::NU8_DEFAULT_TX_EXPIRY_DELTA
        );
        assert_eq!(max_quote["amountZats"], u64::from(max.value).to_string());
        assert_eq!(max_quote["feeZats"], u64::from(max.fee).to_string());
        assert_eq!(max.value + max.fee, Some(bundle.pq_outputs()[0].value()));

        let mut history = read_utxos::ReceiverHistory::default();
        history.record(&payment.tx, &receiver, height + 1).unwrap();
        let policy = ConfirmationsPolicy::new(2.try_into().unwrap(), 4.try_into().unwrap(), false).unwrap();
        let (restored, settled) = history.into_receiver(0, receiver.address.clone(), height, &db, policy, height + 2).unwrap();
        assert!(!settled);
        let change = u64::from(bundle.pq_outputs()[0].value()).to_string();
        let pending = serde_json::json!({"totalBalance": change, "spendableBalance": "0", "pendingBalance": change});
        let available = serde_json::json!({"totalBalance": change, "spendableBalance": change, "pendingBalance": "0"});
        assert_eq!(serde_json::to_value(&restored.balance).unwrap(), pending);
        let funds = |db: &zcash_client_memory::MemoryWalletDb<Network>, confirmations| {
            read_utxos::receiver_funds(db, policy, height + confirmations, &restored.utxos).unwrap()
        };
        assert!(funds(&db, 3).spendable.is_empty());
        assert_eq!(serde_json::to_value(funds(&db, 4).balance).unwrap(), available);

        // Only the locally recorded payment identifies the remaining output as change.
        let outputs = [SentTransactionOutput::from_parts(
            payment.output_index,
            Recipient::External {
                recipient_address: ZcashAddress::try_from_encoded(&recipient).unwrap(),
                output_pool: payment.output_pool,
            },
            payment.value,
            None,
        )];
        db.store_transactions_to_be_sent(&[SentTransaction::new(
            &payment.tx,
            time::OffsetDateTime::now_utc(),
            (height + 1).into(),
            account_id,
            &outputs,
            payment.fee,
            &[],
        )])
        .unwrap();
        let mut encoded = Vec::new();
        db.encode(&mut encoded).unwrap();
        let mut db = zcash_client_memory::MemoryWalletDb::decode_new(&encoded[..], network, crate::PRUNING_DEPTH).unwrap();
        assert!(funds(&db, 1).spendable.is_empty());
        let confirmed = funds(&db, 2);
        assert_eq!(serde_json::to_value(confirmed.balance).unwrap(), available);
        assert_eq!(confirmed.spendable[0].outpoint, max_coins[0].outpoint);
        let reserved = read_utxos::receiver_funds(&db, policy, height, &coins).unwrap();
        assert!(reserved.spendable.is_empty());
        assert_eq!(serde_json::to_value(reserved.balance).unwrap()["totalBalance"], "0");
        db.update_chain_tip((height + 10).into()).unwrap();
        db.put_bonsai_receivers(account_id, [(0, receiver.address.clone())].into()).unwrap();
        let legacy_coin = WalletTransparentOutput::from_parts(
            transparent::bundle::OutPoint::new(payment.tx.txid().into(), 0),
            bundle.vout()[0].clone(),
            Some((height + 1).into()),
            Some(account_id),
            Some(TransparentKeyScope::EXTERNAL),
            None,
        )
        .unwrap();
        db.put_received_transparent_utxo(&legacy_coin).unwrap();
        let summary = db.get_wallet_summary(ConfirmationsPolicy::default()).unwrap().unwrap();
        let balance = crate::bindgen::wallet::AccountBalance::try_from(summary.account_balances()[&account_id]).unwrap();
        assert_eq!(balance.unshielded_total_balance, u64::from(payment.value));
        assert_eq!(balance.total_balance, balance.unshielded_total_balance);
        assert_eq!(
            serde_json::to_value(restored.utxos).unwrap()[0]["valueZats"],
            u64::from(bundle.pq_outputs()[0].value()).to_string()
        );

        let mut history = read_utxos::ReceiverHistory::default();
        history.record(&max.tx, &receiver, height + 11).unwrap();
        history.record(&payment.tx, &receiver, height + 1).unwrap();
        let (restored, was_paid) = history.into_receiver(0, receiver.address, height + 11, &db, policy, height + 11).unwrap();
        assert!(was_paid);
        assert!(restored.utxos.is_empty());
        let restored = serde_json::to_value(restored).unwrap();
        assert_eq!(restored["history"][0]["received"][0]["outputIndex"], 1);
        assert_eq!(restored["history"][1]["spent"][0]["txid"], payment.tx.txid().to_string());
        assert_eq!(restored["history"][1]["feeZats"], u64::from(max.fee).to_string());
    }
}
