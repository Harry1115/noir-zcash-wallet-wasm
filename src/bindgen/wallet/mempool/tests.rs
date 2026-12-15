use super::*;
use orchard::builder::{Builder, BundleType};
use orchard::bundle::{Authorized, BundleVersion};
use rand::{rand_core::UnwrapErr, rngs::SysRng};
use transparent::address::Script;
use transparent::bundle::{Bundle, OutPoint, TxIn};
use zcash_client_backend::data_api::chain::ChainState;
use zcash_client_backend::data_api::wallet::{ConfirmationsPolicy, decrypt_and_store_transaction};
use zcash_client_backend::data_api::{Account, AccountBirthday, AccountPurpose, WalletWrite};
use zcash_client_backend::wallet::WalletTransparentOutput;
use zcash_keys::keys::UnifiedSpendingKey;
use zcash_keys::keys::transparent::TransparentKeyScope;
use zcash_primitives::block::BlockHash;
use zcash_primitives::transaction::{Authorized as TxAuthorized, TransactionData};
use zcash_protocol::value::ZatBalance;

const NETWORK: Network = Network::TestNetwork;
const TIP: BlockHeight = BlockHeight::from_u32(4_726_000);
const EARLY_TIP: BlockHeight = BlockHeight::from_u32(4_000_000);

fn account(db: &mut MemoryWalletDb<Network>, index: u32) -> (AccountId, UnifiedFullViewingKey) {
    let key = UnifiedSpendingKey::from_seed(&NETWORK, &[31; 32], zip32::AccountId::try_from(index).unwrap())
        .unwrap()
        .to_unified_full_viewing_key();
    let birthday = AccountBirthday::from_parts(ChainState::empty(EARLY_TIP - 10, BlockHash([0; 32])), None);
    let account = db.import_account_ufvk("fixture", &key, &birthday, AccountPurpose::ViewOnly, None).unwrap();
    (account.id(), key)
}

fn orchard_outputs(version: BundleVersion, keys: &[&UnifiedFullViewingKey], scope: Scope, recoverable: bool) -> orchard::Bundle<Authorized, ZatBalance> {
    let mut builder = Builder::new(BundleType::DEFAULT, version, version.default_flags(), orchard::Anchor::empty_tree()).unwrap();
    for key in keys {
        let fvk = key.orchard().unwrap();
        let ovk = recoverable.then(|| fvk.to_ovk(Scope::External));
        builder
            .add_output(ovk, fvk.address_at(0u32, scope), orchard::value::NoteValue::from_raw(90_000), [0; 512])
            .unwrap();
    }
    let (bundle, _) = builder.build::<ZatBalance>(UnwrapErr(SysRng)).unwrap().unwrap();
    let proof = orchard::Proof::new(vec![0; orchard::Proof::expected_proof_size(bundle.actions().len())]);
    bundle.map_authorization(&mut (), |_, _, _| [0; 64].into(), |_, _| Authorized::from_parts(proof, [0; 64].into()))
}

fn sapling_output(key: &UnifiedFullViewingKey) -> sapling::Bundle<sapling::bundle::Authorized, ZatBalance> {
    use sapling::builder::{Builder, BundleType};
    let mut builder = Builder::new(zip212_enforcement(&NETWORK, TIP), BundleType::DEFAULT, sapling::Anchor::empty_tree());
    let recipient = key.sapling().unwrap().default_address().1;
    builder
        .add_output(None, recipient, sapling::value::NoteValue::from_raw(35_000), [0; 512])
        .unwrap();
    let (bundle, _) = builder.build_for_pczt(UnwrapErr(SysRng)).unwrap();
    let outputs = bundle.outputs().iter().map(|output| {
        sapling::bundle::OutputDescription::from_parts(
            output.cv().clone(),
            *output.cmu(),
            output.ephemeral_key().clone(),
            *output.enc_ciphertext(),
            *output.out_ciphertext(),
            [0; 192],
        )
    });
    let auth = sapling::bundle::Authorized { binding_sig: [0; 64].into() };
    sapling::Bundle::from_parts(vec![], outputs.collect(), ZatBalance::const_from_i64(-35_000), auth).unwrap()
}

fn input(outpoint: OutPoint) -> Bundle<transparent::bundle::Authorized, Zatoshis> {
    Bundle::from_legacy_parts(
        vec![TxIn::from_parts(outpoint, Script::default(), u32::MAX)],
        vec![],
        transparent::bundle::Authorized,
    )
}

fn bytes(tx: &Transaction) -> Vec<u8> {
    let mut raw = vec![];
    tx.write(&mut raw).unwrap();
    raw
}

fn state(db: &MemoryWalletDb<Network>) -> (Vec<u8>, Vec<(AccountId, Zatoshis, Zatoshis)>) {
    let mut snapshot = vec![];
    db.encode(&mut snapshot).unwrap();
    let summary = db.get_wallet_summary(ConfirmationsPolicy::default()).unwrap().unwrap();
    let mut balances: Vec<_> = summary
        .account_balances()
        .iter()
        .map(|(account, balance)| (*account, balance.total(), balance.spendable_value()))
        .collect();
    balances.sort_by_key(|row| row.0);
    (snapshot, balances)
}

#[tokio::test]
async fn all_pools_match_history_account_ids_without_writing_wallet_state() {
    let mut db = MemoryWalletDb::new(NETWORK, 100);
    let (first, first_key) = account(&mut db, 9);
    let (second, second_key) = account(&mut db, 5);
    db.update_chain_tip(EARLY_TIP).unwrap();
    let legacy = TransactionData::<TxAuthorized>::from_parts(
        TxVersion::V5,
        BranchId::for_height(&NETWORK, EARLY_TIP),
        0,
        EARLY_TIP + 20,
        Some(input(OutPoint::new([5; 32], 0))),
        None,
        None,
        Some(orchard_outputs(BundleVersion::orchard_v2(), &[&first_key], Scope::External, false)),
    )
    .unwrap()
    .freeze()
    .unwrap();
    let mut wallet = RwLock::new(db);
    let rows = scan(&wallet, [bytes(&legacy)].into_iter()).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].account_id, *first);
    assert_eq!(rows[0].amount_zatoshis, "90000");
    let db = wallet.get_mut();
    db.update_chain_tip(TIP).unwrap();
    let tx = TransactionData::<TxAuthorized>::from_parts_v6(
        BranchId::Nu8,
        0,
        TIP + 20,
        Some(input(OutPoint::new([3; 32], 0))),
        Some(sapling_output(&first_key)),
        None,
        Some(orchard_outputs(
            BundleVersion::ironwood_v3(),
            &[&first_key, &second_key],
            Scope::External,
            false,
        )),
    )
    .freeze()
    .unwrap();
    let raw = bytes(&tx);
    let mut trailing = raw.clone();
    trailing.push(0);
    let before = state(db);
    let rows = scan(&wallet, [vec![], trailing, raw.clone(), raw].into_iter()).await.unwrap();
    let db = wallet.get_mut();
    assert_eq!(state(db), before);
    assert_eq!(rows.len(), 2);
    assert_ne!(*first, 9);
    assert_ne!(*second, 5);
    decrypt_and_store_transaction(&NETWORK, db, &tx, Some(TIP)).unwrap();
    for (id, expected) in [(first, 125_000), (second, 90_000)] {
        let row = rows.iter().find(|row| row.account_id == *id).unwrap();
        let history = db.get_transaction_history(AccountId::from(row.account_id));
        assert_eq!(history.len(), 1);
        assert_eq!(history[0].amount_zatoshis, expected);
        let display_id = hex::encode(history[0].txid.iter().rev().copied().collect::<Vec<_>>());
        assert_eq!(
            serde_json::to_value(row).unwrap(),
            serde_json::json!({
                "txid": display_id, "accountId": *id, "amountZatoshis": expected.to_string(), "expiryHeight": u32::from(TIP + 20)
            })
        );
    }
    assert!(scan(&wallet, [bytes(&tx)].into_iter()).await.unwrap().is_empty());
}

#[tokio::test]
async fn external_only_excludes_change_recoverable_self_payments_and_shielding() {
    let mut db = MemoryWalletDb::new(NETWORK, 100);
    let (id, key) = account(&mut db, 7);
    db.update_chain_tip(TIP).unwrap();
    let own_input = OutPoint::new([41; 32], 0);
    let foreign_input = OutPoint::new([42; 32], 0);
    let address = key.default_address(zcash_keys::keys::UnifiedAddressRequest::AllAvailableKeys).unwrap().0;
    let script = address.transparent().unwrap().legacy().unwrap().script();
    let utxo = WalletTransparentOutput::from_parts(
        own_input.clone(),
        transparent::bundle::TxOut::new(Zatoshis::const_from_u64(100_000), script.into()),
        Some(TIP),
        Some(id),
        Some(TransparentKeyScope::EXTERNAL),
        None,
    )
    .unwrap();
    db.put_received_transparent_utxo(&utxo).unwrap();
    let payment = |outpoint, scope, recoverable, expiry| {
        TransactionData::<TxAuthorized>::from_parts_v6(
            BranchId::Nu8,
            0,
            expiry,
            Some(input(outpoint)),
            None,
            None,
            Some(orchard_outputs(BundleVersion::ironwood_v3(), &[&key], scope, recoverable)),
        )
        .freeze()
        .unwrap()
    };
    let external = payment(foreign_input.clone(), Scope::External, false, BlockHeight::from_u32(0));
    let batch = [
        bytes(&payment(foreign_input.clone(), Scope::Internal, false, TIP + 20)),
        bytes(&payment(foreign_input.clone(), Scope::External, true, TIP + 20)),
        bytes(&payment(own_input, Scope::External, false, TIP + 20)),
        bytes(&payment(foreign_input, Scope::External, false, TIP)),
        bytes(&external),
    ];
    let rows = scan(&RwLock::new(db), batch.into_iter()).await.unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].txid, external.txid().to_string());
    assert!(serde_json::to_value(&rows[0]).unwrap().get("expiryHeight").is_none());
}
