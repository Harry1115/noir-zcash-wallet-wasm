use crate::{Error, Network};
use bip0039::{English, Mnemonic};
use secrecy::{SecretVec, Zeroize};
use zakura_bonsai_protocol::consensus::{BlockHeight as BonsaiHeight, NetworkType, NetworkUpgrade, Parameters, TEST_NETWORK};
use zakura_bonsai_transparent::pq::{ParameterSet, single_key};
use zakura_pq_keys::{PqKeyIndex, PqKeyPolicy, PqPublicKeyRecord, PqSigner, SeedPqSigner};
use zcash_address::unified::{PqP2shReceiver, PqScheme, Revision};
use zcash_keys::address::UnifiedAddress;

#[derive(Clone)]
struct BonsaiTestnet(BonsaiHeight);

impl Parameters for BonsaiTestnet {
    fn network_type(&self) -> NetworkType {
        NetworkType::Test
    }

    fn activation_height(&self, upgrade: NetworkUpgrade) -> Option<BonsaiHeight> {
        match upgrade {
            NetworkUpgrade::Nu8 => Some(self.0),
            _ => TEST_NETWORK.activation_height(upgrade),
        }
    }
}

pub(super) fn receive_address(seed: &SecretVec<u8>, account: zip32::AccountId, index: u32, active_height: u32) -> Result<String, Error> {
    let (_, key) = signer_for_receiver(seed, account, index, active_height)?;
    let receiver = receiver_for_key(&key)?;
    UnifiedAddress::from_pq_p2sh_receiver(None, receiver, None, None)
        .encode_revision(&Network::TestNetwork, Revision::R2)
        .map_err(|error| Error::Generic(error.to_string()))
}

fn signer_for_receiver(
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
    let mut signer = SeedPqSigner::new(seed, &BonsaiTestnet(height), height).map_err(|error| Error::Generic(error.to_string()))?;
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

fn receiver_for_key(key: &PqPublicKeyRecord) -> Result<PqP2shReceiver, Error> {
    let commitment = single_key::commitment(ParameterSet::Bonsai, &key.public_key).map_err(|error| Error::Generic(error.to_string()))?;
    Ok(PqP2shReceiver::from_parts(PqScheme::BONSAI, commitment))
}

pub(super) fn mnemonic_seed(phrase: &str, passphrase: &str) -> Result<SecretVec<u8>, Error> {
    let mnemonic = Mnemonic::<English>::from_phrase(phrase).map_err(|_| Error::InvalidSeedPhrase)?;
    let mut seed = mnemonic.to_seed(passphrase);
    let secret = SecretVec::new(seed.to_vec());
    seed.zeroize();
    Ok(secret)
}

pub(super) mod read_utxos {
    use super::*;
    use serde::Serialize;
    use std::collections::BTreeSet;
    use zcash_address::unified::{Address, Container, Encoding, Receiver};
    use zcash_client_backend::proto::service::GetAddressUtxosReply;
    use zcash_primitives::transaction::{Transaction, TxId, coinbase};
    use zcash_protocol::{
        consensus::{COINBASE_MATURITY_BLOCKS, NetworkType as NoirNetworkType},
        value::Zatoshis,
    };

    pub(crate) struct ReceiverAddress {
        pub(crate) address: String,
        pub(crate) receiver: PqP2shReceiver,
    }

    pub(crate) fn parse_receiver(address: &str) -> Result<ReceiverAddress, Error> {
        let (network, revision, decoded) = Address::decode(address).map_err(|_| Error::InvalidAddress)?;
        let items = decoded.items();
        let [Receiver::PqP2sh(receiver)] = items.as_slice() else {
            return Err(Error::InvalidAddress);
        };
        if network != NoirNetworkType::Test || revision != Revision::R2 || receiver.scheme() != PqScheme::BONSAI {
            return Err(Error::InvalidAddress);
        }
        let canonical = UnifiedAddress::from_pq_p2sh_receiver(None, *receiver, None, None)
            .encode_revision(&Network::TestNetwork, Revision::R2)
            .map_err(|_| Error::InvalidAddress)?;
        if !canonical.eq_ignore_ascii_case(address) {
            return Err(Error::InvalidAddress);
        }
        Ok(ReceiverAddress {
            address: canonical,
            receiver: *receiver,
        })
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct BonsaiUtxo {
        pub(super) txid: String,
        pub(super) output_index: u32,
        pub(super) value_zats: String,
        pub(crate) mined_height: u32,
        #[serde(skip)]
        pub(crate) outpoint: transparent::bundle::OutPoint,
        #[serde(skip)]
        pub(super) value: Zatoshis,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct Discovery {
        pub(crate) receivers: Vec<DiscoveredReceiver>,
        pub(crate) next_receiver_index: Option<u32>,
        pub(crate) height: u32,
    }

    #[derive(Serialize)]
    #[serde(rename_all = "camelCase")]
    pub(crate) struct DiscoveredReceiver {
        pub(crate) index: u32,
        pub(crate) address: String,
        pub(crate) utxos: Vec<BonsaiUtxo>,
    }

    pub(crate) fn received_payment(tx: &Transaction, receiver: &ReceiverAddress) -> bool {
        tx.transparent_bundle().is_some_and(|bundle| {
            bundle.pq_outputs().iter().any(|output| {
                output.value() > Zatoshis::ZERO
                    && output.scheme() == transparent::bundle::pq::Scheme::BONSAI
                    && output.commitment().as_bytes() == receiver.receiver.commitment()
            })
        })
    }

    pub(crate) fn verify_prevout(coin: &BonsaiUtxo, receiver: &ReceiverAddress, tx: &Transaction, mined_height: u64, target: u32) -> Result<(), Error> {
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
        if coinbase::is_coinbase(tx) && target.saturating_sub(coin.mined_height) < COINBASE_MATURITY_BLOCKS {
            return Err(Error::InsufficientTransferFunds("Bonsai coinbase output is immature".into()));
        }
        Ok(())
    }

    pub(crate) fn validate_replies(receiver: &ReceiverAddress, tip: u32, replies: Vec<GetAddressUtxosReply>) -> Result<Vec<BonsaiUtxo>, Error> {
        let mut seen = BTreeSet::new();
        replies
            .into_iter()
            .map(|reply| {
                let invalid = || Error::Generic("Invalid Bonsai UTXO from the configured test server".into());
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
                Ok(BonsaiUtxo {
                    txid: txid.to_string(),
                    output_index,
                    value_zats: u64::from(value).to_string(),
                    mined_height,
                    outpoint: transparent::bundle::OutPoint::new(txid.into(), output_index),
                    value,
                })
            })
            .collect()
    }
}

pub(super) mod spend {
    use super::*;
    use rand::{rand_core::UnwrapErr, rngs::SysRng};
    use std::sync::OnceLock;
    use zakura_bonsai_primitives::transaction::{
        builder::{BuildConfig, Builder, BundlePadding},
        fees::zip317::{FeeRule, GRACE_ACTIONS, P2PKH_STANDARD_INPUT_SIZE, P2PKH_STANDARD_OUTPUT_SIZE},
        v7::PqTxOut,
    };
    use zakura_bonsai_proofs::prover::LocalTxProver;
    use zakura_bonsai_protocol::{memo::MemoBytes, value::Zatoshis as BonsaiZatoshis};
    use zakura_bonsai_transparent::{
        address::TransparentAddress as BonsaiTransparentAddress, builder::TransparentSigningSet, bundle::OutPoint as BonsaiOutPoint,
    };
    use zakura_pq_keys::PqSignRequest;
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

    pub(crate) enum Destination {
        Ironwood(zakura_bonsai_orchard::Address),
        Legacy(BonsaiTransparentAddress),
        Bonsai([u8; 32]),
    }

    impl Destination {
        pub(crate) fn parse(recipient: &str) -> Result<Self, Error> {
            let parse_transparent = |address: transparent::address::TransparentAddress| match address {
                transparent::address::TransparentAddress::PublicKeyHash(bytes) => BonsaiTransparentAddress::PublicKeyHash(bytes),
                transparent::address::TransparentAddress::ScriptHash(bytes) => BonsaiTransparentAddress::ScriptHash(bytes),
            };
            match Address::decode(&Network::TestNetwork, recipient).ok_or(Error::InvalidAddress)? {
                Address::Unified(address) => {
                    if address.expiry_height().is_some() || address.expiry_time().is_some() {
                        return Err(Error::InvalidAddress);
                    }
                    if let Some(orchard) = address.orchard() {
                        let orchard = Option::from(zakura_bonsai_orchard::Address::from_raw_address_bytes(&orchard.to_raw_address_bytes()));
                        return orchard.map(Self::Ironwood).ok_or(Error::InvalidAddress);
                    }
                    if let Some(pq) = address.pq_p2sh()
                        && pq.scheme() == PqScheme::BONSAI
                    {
                        return Ok(Self::Bonsai(*pq.commitment()));
                    }
                    address
                        .transparent()
                        .and_then(|receiver| receiver.legacy())
                        .copied()
                        .map(parse_transparent)
                        .map(Self::Legacy)
                        .ok_or(Error::InvalidAddress)
                }
                Address::Transparent(address) => Ok(Self::Legacy(parse_transparent(address))),
                Address::Tex(bytes) => Ok(Self::Legacy(BonsaiTransparentAddress::PublicKeyHash(bytes))),
                Address::Sapling(_) => Err(Error::InvalidAddress),
            }
        }

        fn add_output(&self, builder: &mut Builder<BonsaiTestnet, ()>, amount: BonsaiZatoshis) -> Result<(), Error> {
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

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn build_payment(
        seed: &SecretVec<u8>,
        account: zip32::AccountId,
        index: u32,
        source: &read_utxos::ReceiverAddress,
        coins: &[read_utxos::BonsaiUtxo],
        tip: u32,
        destination: Destination,
        ironwood_anchor: Option<zakura_bonsai_orchard::Anchor>,
        amount: Option<Zatoshis>,
    ) -> Result<Spend, Error> {
        let (mut signer, key) = signer_for_receiver(seed, account, index, tip)?;
        let receiver = receiver_for_key(&key)?;
        if source.receiver != receiver {
            return Err(Error::InvalidAddress);
        }
        let active = BonsaiHeight::from_u32(tip);
        let target = active + 1;
        let config = BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor,
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding::DEFAULT,
        };

        let total = coins
            .iter()
            .map(|coin| coin.value)
            .sum::<Option<Zatoshis>>()
            .ok_or_else(|| Error::Generic("Bonsai balance exceeds the monetary range".into()))?;
        let build_with_inputs = || {
            let mut builder = Builder::new(BonsaiTestnet(active), target, config.clone());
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
            Ok::<_, Error>(builder)
        };

        // Quote with the final output shape so that the input and padded output fees
        // are included before deciding the maximum amount.
        let mut builder = build_with_inputs()?;
        destination.add_output(&mut builder, BonsaiZatoshis::ZERO)?;
        let marginal_fee = zcash_primitives::transaction::fees::zip317::marginal_fee(&Network::TestNetwork, (tip + 1).into());
        let fee_rule = FeeRule::non_standard(
            BonsaiZatoshis::from_u64(u64::from(marginal_fee)).map_err(failed)?,
            GRACE_ACTIONS,
            P2PKH_STANDARD_INPUT_SIZE,
            P2PKH_STANDARD_OUTPUT_SIZE,
        )
        .expect("standard action sizes are nonzero");
        let insufficient = || Error::InsufficientTransferFunds("Bonsai balance does not cover the payment and fee".into());
        let fee_without_change = Zatoshis::from_u64(u64::from(builder.get_fee(&fee_rule).map_err(failed)?))?;
        let maximum = (total - fee_without_change).filter(|value| *value > Zatoshis::ZERO).ok_or_else(insufficient)?;
        let value = amount.unwrap_or(maximum);
        if value == Zatoshis::ZERO || value > maximum {
            return Err(insufficient());
        }
        let change_destination = Destination::Bonsai(*receiver.commitment());
        let (fee, change) = if value < maximum {
            change_destination.add_output(&mut builder, BonsaiZatoshis::ZERO)?;
            let fee = Zatoshis::from_u64(u64::from(builder.get_fee(&fee_rule).map_err(failed)?))?;
            let change = ((total - value).ok_or_else(insufficient)? - fee).ok_or_else(insufficient)?;
            if change < Zatoshis::const_from_u64(57) {
                return Err(Error::Generic("Bonsai change is below the test network relay minimum".into()));
            }
            (fee, Some(change))
        } else {
            (fee_without_change, None)
        };

        let mut funded = build_with_inputs()?;
        destination.add_output(&mut funded, BonsaiZatoshis::from_u64(u64::from(value)).map_err(failed)?)?;
        if let Some(change) = change {
            change_destination.add_output(&mut funded, BonsaiZatoshis::from_u64(u64::from(change)).map_err(failed)?)?;
        }
        let prover = PROVER.get_or_init(LocalTxProver::bundled);
        let mut unsigned = funded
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
        let (output_pool, output_index) = if matches!(destination, Destination::Ironwood(_)) {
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

#[cfg(test)]
mod tests {
    use super::{read_utxos, spend, *};
    use zcash_address::{ToAddress, ZcashAddress};
    use zcash_client_backend::proto::service::{GetAddressUtxosReply, PqOutputData};
    use zcash_primitives::transaction::{Transaction, TxVersion};
    use zcash_protocol::{PoolType, consensus::BranchId, value::Zatoshis};

    #[test]
    fn bonsai_key_and_signed_v7_payment_round_trip() {
        let seed = SecretVec::new(vec![0x42; 32]);
        let account = zip32::AccountId::ZERO;
        let height = 4_720_200;
        let address = receive_address(&seed, account, 0, height).unwrap();
        assert_eq!(address, receive_address(&seed, account, 0, height + 1).unwrap());
        assert_ne!(address, receive_address(&seed, account, 1, height).unwrap());
        let receiver = read_utxos::parse_receiver(&address).unwrap();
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
        let coins = read_utxos::validate_replies(&receiver, height, vec![reply]).unwrap();
        let destination = ZcashAddress::from_transparent_p2pkh(zcash_protocol::consensus::NetworkType::Test, [7; 20]);
        let destination = spend::Destination::parse(&destination.encode()).unwrap();
        let payment = spend::build_payment(
            &seed,
            account,
            0,
            &receiver,
            &coins,
            height,
            destination,
            None,
            Some(Zatoshis::const_from_u64(100_000)),
        )
        .unwrap();
        assert_eq!(payment.output_pool, PoolType::TRANSPARENT);
        assert_eq!(payment.tx.version(), TxVersion::V7);
        assert_eq!(payment.tx.consensus_branch_id(), BranchId::Nu8);
        let bundle = payment.tx.transparent_bundle().unwrap();
        assert_eq!(bundle.pq_inputs()[0].prevout(), &coins[0].outpoint);
        assert_eq!(bundle.vout()[0].value(), payment.value);
        assert_eq!(payment.value, Zatoshis::const_from_u64(100_000));
        assert_eq!(bundle.pq_outputs()[0].commitment().as_bytes(), receiver.receiver.commitment());
        assert_eq!(
            [payment.value, payment.fee, bundle.pq_outputs()[0].value()]
                .into_iter()
                .sum::<Option<Zatoshis>>(),
            Some(Zatoshis::const_from_u64(250_000)),
        );
        let mut bytes = Vec::new();
        payment.tx.write(&mut bytes).unwrap();
        assert_eq!(Transaction::read_and_validate_v7(bytes.as_slice()).unwrap().txid(), payment.tx.txid());
    }
}
