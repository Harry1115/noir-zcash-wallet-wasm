use secrecy::Secret;
use zcash_client_backend::{
    data_api::{
        AccountBirthday, WalletRead, WalletWrite,
        chain::{ChainState, ScanInputs, scan_blocks_from_inputs, scan_cached_blocks},
        testing::{AddressType, CacheInsertionResult, TestBuilder, TestCache},
        wallet::ConfirmationsPolicy,
    },
    wallet::NoteId,
};
use zcash_primitives::block::BlockHash;
use zcash_protocol::{
    ShieldedPool,
    consensus::{BlockHeight, NetworkUpgrade, Parameters},
    local_consensus::LocalNetwork,
    value::Zatoshis,
};

use super::{AccountId, MemBlockCache, MemoryWalletDb, TestMemDbFactory};
use crate::Error;

fn funds(wallet: &MemoryWalletDb<LocalNetwork>, account: AccountId) -> (u64, u64) {
    let summary = wallet
        .get_wallet_summary(ConfirmationsPolicy::MIN)
        .unwrap()
        .unwrap();
    let balance = &summary.account_balances()[&account];
    (balance.total().into_u64(), balance.spendable_value().into_u64())
}

fn copy_blocks(source: &MemBlockCache, range: std::ops::Range<BlockHeight>) -> MemBlockCache {
    let mut copy = MemBlockCache::new();
    for height in u32::from(range.start)..u32::from(range.end) {
        copy.insert(&source.find_block(height.into()).unwrap());
    }
    copy
}

#[test]
fn prefix_only_history_extension_matches_full_scan() {
    let mut fixture = TestBuilder::new()
        .with_data_store_factory(TestMemDbFactory::new())
        .with_block_cache(MemBlockCache::new())
        .build();
    let network = *fixture.network();
    let prefix_start = network.activation_height(NetworkUpgrade::Sapling).unwrap();
    let prefix_anchor = ChainState::empty(prefix_start - 1, BlockHash([0; 32]));
    let early_birthday = AccountBirthday::from_parts(prefix_anchor.clone(), None);
    let owner_seed = Secret::new(vec![71; 32]);
    let neighbor_seed = Secret::new(vec![72; 32]);
    let mut full = MemoryWalletDb::new(network, 100);
    let (full_owner, owner_sk) = full
        .create_account("owner", &owner_seed, &early_birthday, None)
        .unwrap();
    let mut neighbor_fixture = MemoryWalletDb::new(network, 100);
    let (_, neighbor_sk) = neighbor_fixture
        .create_account("neighbor", &neighbor_seed, &early_birthday, None)
        .unwrap();
    let owner_ufvk = owner_sk.to_unified_full_viewing_key();
    let neighbor_ufvk = neighbor_sk.to_unified_full_viewing_key();
    let owner_fvk = owner_ufvk.sapling().unwrap();
    let neighbor_fvk = neighbor_ufvk.sapling().unwrap();
    let spent_amount = Zatoshis::const_from_u64(75_000);
    let unspent_amount = Zatoshis::const_from_u64(125_000);
    let (_, spent_receive, spent_nf) =
        fixture.generate_next_block(owner_fvk, AddressType::DefaultExternal, spent_amount);
    let (_, unspent_receive, _) =
        fixture.generate_next_block(owner_fvk, AddressType::DefaultExternal, unspent_amount);
    let (_, neighbor_old_receive, _) = fixture.generate_next_block(
        neighbor_fvk,
        AddressType::DefaultExternal,
        Zatoshis::const_from_u64(200_000),
    );
    let suffix_anchor = fixture.latest_cached_block().unwrap().chain_state().clone();
    let suffix_start = suffix_anchor.block_height() + 1;
    let late_birthday = AccountBirthday::from_parts(suffix_anchor.clone(), None);
    let (spend_height, spend) = fixture.generate_next_block_spending(
        owner_fvk,
        (spent_nf, spent_amount),
        neighbor_fvk.default_address().1,
        spent_amount,
    );
    assert_eq!(spend_height, suffix_start);
    let (tip, _) = fixture.generate_empty_block();
    let end = tip + 1;

    let mut extended = MemoryWalletDb::new(network, 100);
    let (owner, _) = extended
        .create_account("owner", &owner_seed, &late_birthday, None)
        .unwrap();
    let (neighbor, _) = extended
        .create_account("neighbor", &neighbor_seed, &late_birthday, None)
        .unwrap();
    full.update_chain_tip(tip).unwrap();
    extended.update_chain_tip(tip).unwrap();
    let prefix = copy_blocks(fixture.cache(), prefix_start..suffix_start);
    let suffix = copy_blocks(fixture.cache(), suffix_start..end);

    scan_cached_blocks(
        &network,
        fixture.cache(),
        &mut full,
        prefix_start,
        &prefix_anchor,
        (end - prefix_start) as usize,
    )
    .unwrap();
    let suffix_scan = scan_cached_blocks(
        &network,
        &suffix,
        &mut extended,
        suffix_start,
        &suffix_anchor,
        (end - suffix_start) as usize,
    )
    .unwrap();
    assert_eq!(suffix_scan.scanned_range(), suffix_start..end);
    assert_eq!(suffix_scan.spent_sapling_note_count(), 0);
    assert_eq!(funds(&extended, owner), (0, 0));
    assert!(extended.get_transaction_history(owner).is_empty());
    assert_eq!(extended.account_history_coverage(owner).unwrap(), [suffix_start..end]);
    let neighbor_funds = funds(&extended, neighbor);
    let neighbor_history = serde_json::to_value(extended.get_transaction_history(neighbor)).unwrap();

    let mut snapshot = Vec::new();
    extended.encode(&mut snapshot).unwrap();
    let mut extended = MemoryWalletDb::decode_new(snapshot.as_slice(), network, 100).unwrap();

    assert!(prefix.find_block(suffix_start).is_none());
    let inputs = ScanInputs::read_for_account(&extended, prefix_start, owner).unwrap();
    let batch = scan_blocks_from_inputs::<_, _, _, Error>(
        &network,
        &prefix,
        &inputs,
        &prefix_anchor,
        (suffix_start - prefix_start) as usize,
    )
    .unwrap();
    assert!(batch.matches_history_checkpoint(&prefix_anchor, &suffix_anchor));
    let extension_scan = batch.apply(&mut extended, &prefix_anchor).unwrap();
    assert_eq!(extension_scan.scanned_range(), prefix_start..suffix_start);
    assert_eq!(extension_scan.received_sapling_note_count(), 2);
    assert_eq!(extension_scan.spent_sapling_note_count(), 0);
    extended
        .record_account_history_extension(owner, prefix_anchor, suffix_start)
        .unwrap();

    let expected_funds = (unspent_amount.into_u64(), unspent_amount.into_u64());
    assert_eq!(funds(&full, full_owner), expected_funds);
    assert_eq!(funds(&extended, owner), expected_funds);
    let spent_note = NoteId::new(spent_receive.txids()[0], ShieldedPool::Sapling, 0);
    let unspent_note = NoteId::new(unspent_receive.txids()[0], ShieldedPool::Sapling, 0);
    for wallet in [&full, &extended] {
        assert_eq!(wallet.received_note_spends.get(&spent_note), Some(&spend.txids()[0]));
        assert_eq!(wallet.received_note_spends.get(&unspent_note), None);
    }
    let history = extended.get_transaction_history(owner);
    for txid in [spent_receive.txids()[0], unspent_receive.txids()[0], spend.txids()[0]] {
        assert!(history.iter().any(|entry| entry.txid == txid.as_ref()));
    }
    assert_eq!(history.len(), 3);
    assert_eq!(
        serde_json::to_value(history).unwrap(),
        serde_json::to_value(full.get_transaction_history(full_owner)).unwrap()
    );
    assert_eq!(extended.account_history_coverage(owner).unwrap(), [prefix_start..end]);
    assert_eq!(extended.account_history_coverage(neighbor).unwrap(), [suffix_start..end]);
    assert_eq!(extended.get_account_birthday(neighbor).unwrap(), suffix_start);
    assert_eq!(neighbor_funds, (spent_amount.into_u64(), spent_amount.into_u64()));
    assert_eq!(funds(&extended, neighbor), neighbor_funds);
    let extended_neighbor_history = extended.get_transaction_history(neighbor);
    assert_eq!(extended_neighbor_history.len(), 1);
    assert_ne!(extended_neighbor_history[0].txid, neighbor_old_receive.txids()[0].as_ref());
    assert_eq!(serde_json::to_value(extended_neighbor_history).unwrap(), neighbor_history);
}
