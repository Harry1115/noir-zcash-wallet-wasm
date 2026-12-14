//! Synthetic, offline regression tests for history RPC / database interleavings.

use std::{
    collections::VecDeque,
    future::poll_fn,
    marker::PhantomData,
    pin::Pin,
    sync::{Arc, Mutex},
    time::Duration,
};

use futures_util::{FutureExt, poll};
use prost::Message;
use tonic::{
    body::Body,
    codec::{EncodeBody, EncodeBuf, Encoder},
    codegen::{Body as HttpBody, BoxFuture, http},
};
use transparent::{
    address::Script,
    bundle::{Authorized, Bundle, OutPoint, TxIn, TxOut},
};
use zcash_address::unified::{Container, Encoding, Fvk, Ufvk, Uitem};
use zcash_client_backend::{
    data_api::{
        Account, AccountBirthday, AccountPurpose, TransactionDataRequest, WalletCommitmentTrees, WalletRead, WalletWrite,
        chain::{ChainState, CommitmentTreeRoot},
        scanning::ScanPriority,
    },
    proto::{
        compact_formats::{ChainMetadata, CompactBlock},
        service,
    },
};
use zcash_client_memory::MemoryWalletDb;
use zcash_keys::keys::{UnifiedFullViewingKey, UnifiedSpendingKey, transparent::{IncomingViewingKey, NonHardenedChildIndex}};
use zcash_primitives::{
    block::{BlockHash, BlockHeaderData},
    transaction::{Transaction, TransactionData, TxVersion},
};
use zcash_protocol::{
    consensus::{BlockHeight, BranchId, NetworkUpgrade, Parameters},
    value::Zatoshis,
};

use super::{AccountHistoryEvidenceRequest, TransparentHistoryMode, TransparentHistoryState, Wallet};
use crate::Network;

const BIRTHDAY: BlockHeight = BlockHeight::from_u32(3_000_000);
const TIP: BlockHeight = BlockHeight::from_u32(3_000_010);

struct MessageEncoder<M>(PhantomData<M>);

impl<M: Message + Send + 'static> Encoder for MessageEncoder<M> {
    type Item = M;
    type Error = tonic::Status;

    fn encode(&mut self, item: Self::Item, dst: &mut EncodeBuf<'_>) -> Result<(), Self::Error> {
        item.encode(dst).map_err(|e| tonic::Status::internal(e.to_string()))
    }
}

type Replies = Arc<Mutex<VecDeque<(&'static str, Body, Option<service::BlockRange>)>>>;

#[derive(Clone, Default)]
pub(super) struct HistoryRpc(Replies, Arc<Mutex<Vec<service::GetSubtreeRootsArg>>>, Arc<std::sync::atomic::AtomicUsize>);

fn response_body<M: Message + Send + 'static>(stream: impl futures_util::Stream<Item = Result<M, tonic::Status>> + Send + 'static) -> Body {
    Body::new(EncodeBody::new_server(MessageEncoder(PhantomData), stream, None, Default::default(), None))
}

impl HistoryRpc {
    pub(super) fn reply<M: Message + Send + 'static>(&self, path: &'static str, messages: Vec<M>) {
        let body = response_body(futures_util::stream::iter(messages.into_iter().map(Ok)));
        self.0.lock().unwrap().push_back((path, body, None));
    }

    fn reply_exact_block_range(&self, start: BlockHeight, end_exclusive: BlockHeight, blocks: Vec<CompactBlock>) {
        let range = service::BlockRange {
            start: Some(service::BlockId { height: start.into(), hash: vec![] }),
            end: Some(service::BlockId { height: (end_exclusive - 1).into(), hash: vec![] }),
            pool_types: vec![],
        };
        let body = response_body(futures_util::stream::iter(blocks.into_iter().map(Ok)));
        self.0.lock().unwrap().push_back(("/GetBlockRange", body, Some(range)));
    }

    fn fail<M: Message + Send + 'static>(&self, path: &'static str, status: tonic::Status) {
        let body = response_body(futures_util::stream::iter([Err::<M, _>(status)]));
        self.0.lock().unwrap().push_back((path, body, None));
    }

    fn pending(&self, path: &'static str) -> tokio::sync::mpsc::Sender<Result<service::RawTransaction, tonic::Status>> {
        self.pending_reply(path)
    }

    fn pending_reply<M: Message + Send + 'static>(&self, path: &'static str) -> tokio::sync::mpsc::Sender<Result<M, tonic::Status>> {
        let (sender, receiver) = tokio::sync::mpsc::channel(2);
        self.0
            .lock()
            .unwrap()
            .push_back((path, response_body(tonic::codegen::tokio_stream::wrappers::ReceiverStream::new(receiver)), None));
        sender
    }
}

impl tonic::client::GrpcService<Body> for HistoryRpc {
    type ResponseBody = Body;
    type Error = std::io::Error;
    type Future = BoxFuture<http::Response<Body>, Self::Error>;

    fn poll_ready(&mut self, _: &mut std::task::Context<'_>) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: http::Request<Body>) -> Self::Future {
        self.2.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (path, body, expected_range) = self
            .0
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| ("/GetTaddressTxids", response_body::<service::RawTransaction>(futures_util::stream::empty()), None));
        assert!(request.uri().path().ends_with(path), "unexpected RPC: {}", request.uri());
        let subtree_requests = Arc::clone(&self.1);
        Box::pin(async move {
            if path == "/GetSubtreeRoots" {
                let mut request_body = request.into_body();
                let mut message = Vec::new();
                while let Some(frame) = poll_fn(|cx| tonic::codegen::Body::poll_frame(Pin::new(&mut request_body), cx)).await {
                    if let Ok(data) = frame.unwrap().into_data() {
                        message.extend_from_slice(&data);
                    }
                }
                // A single uncompressed unary request follows the five-byte gRPC header.
                let args = service::GetSubtreeRootsArg::decode(&message[5..]).unwrap();
                subtree_requests.lock().unwrap().push(args);
            } else if let Some(expected_range) = expected_range {
                let mut body = std::pin::pin!(request.into_body());
                let frame = std::future::poll_fn(|context| body.as_mut().poll_frame(context)).await
                    .unwrap().unwrap().into_data().unwrap();
                assert_eq!(frame[0], 0);
                assert_eq!(u32::from_be_bytes(frame[1..5].try_into().unwrap()) as usize, frame.len() - 5);
                assert_eq!(service::BlockRange::decode(&frame[5..]).unwrap(), expected_range);
            }
            Ok(http::Response::builder().header("content-type", "application/grpc").body(body).unwrap())
        })
    }
}

fn fixture() -> (Wallet<MemoryWalletDb<Network>, HistoryRpc>, Transaction, service::RawTransaction) {
    let network = Network::MainNetwork;
    // Public deterministic fixture, unrelated to any user's seed or keys.
    let ufvk = UnifiedSpendingKey::from_seed(&network, &[42; 32], zip32::AccountId::ZERO)
        .unwrap()
        .to_unified_full_viewing_key();
    let internal = ufvk
        .transparent()
        .unwrap()
        .derive_internal_ivk()
        .unwrap()
        .derive_address(NonHardenedChildIndex::from_index(0).unwrap())
        .unwrap();
    let mut db = MemoryWalletDb::new(network, 100);
    db.import_account_ufvk(
        "synthetic history test",
        &ufvk,
        &AccountBirthday::from_parts(ChainState::empty(BIRTHDAY - 1, BlockHash([0; 32])), None),
        AccountPurpose::ViewOnly,
        None,
    )
    .unwrap();
    for height in [BIRTHDAY - 1, TIP] {
        db.with_sapling_tree_mut(|tree| tree.checkpoint(height)).unwrap();
        db.with_orchard_tree_mut(|tree| tree.checkpoint(height)).unwrap();
        db.with_ironwood_tree_mut(|tree| tree.checkpoint(height)).unwrap();
    }
    db.update_chain_tip(TIP).unwrap();
    let tx = TransactionData::from_parts(
        TxVersion::V5,
        BranchId::Nu6,
        0,
        TIP + 20,
        Some(Bundle::from_legacy_parts(
            vec![TxIn::from_parts(OutPoint::new([7; 32], 0), Script::default(), u32::MAX)],
            vec![TxOut::new(Zatoshis::const_from_u64(70_000), internal.script().into())],
            Authorized,
        )),
        None,
        None,
        None,
    )
    .unwrap()
    .freeze()
    .unwrap();
    let mut data = Vec::new();
    tx.write(&mut data).unwrap();
    let raw = service::RawTransaction { data, height: u64::from(TIP) };
    let wallet = Wallet {
        db: Arc::new(tokio::sync::RwLock::new(db)),
        sync_lock: Default::default(),
        client: super::CompactTxStreamerClient::new(HistoryRpc::default()),
        lightwalletd_fallback: None,
        #[cfg(feature = "bonsai")]
        bonsai_checkpoint: Default::default(),
        lightwalletd_timeouts: None,
        transparent_history_concurrency: crate::wallet::DEFAULT_TRANSPARENT_HISTORY_CONCURRENCY,
        transparent_history_mode: Default::default(),
        transparent_history_lock: Default::default(),
        zero_indexer_clients: vec![],
        zero_indexer_send_timeout: super::DEFAULT_ZERO_INDEXER_SEND_TIMEOUT,
        network,
        confirmations_policy: zcash_client_backend::data_api::wallet::ConfirmationsPolicy::default(),
        compact_block_cdn: None,
        target_note_count: 4,
        min_split_output_value: 10_000_000,
        enhancement_failures: Default::default(),
        request_cycles: Default::default(),
    };
    (wallet, tx, raw)
}

fn import_second_account(db: &mut MemoryWalletDb<Network>, network: &Network) {
    let ufvk = UnifiedSpendingKey::from_seed(network, &[43; 32], zip32::AccountId::ZERO)
        .unwrap()
        .to_unified_full_viewing_key();
    db.import_account_ufvk(
        "second synthetic account",
        &ufvk,
        &AccountBirthday::from_parts(ChainState::empty(BIRTHDAY - 1, BlockHash([0; 32])), None),
        AccountPurpose::ViewOnly,
        None,
    )
    .unwrap();
}

fn first_history_start(db: &MemoryWalletDb<Network>) -> Option<BlockHeight> {
    db.transaction_data_requests()
        .unwrap()
        .iter()
        .filter_map(|request| match request {
            TransactionDataRequest::TransactionsInvolvingAddress(request) => Some(request.block_range_start()),
            _ => None,
        })
        .min()
}

fn bytes(db: &MemoryWalletDb<Network>) -> Vec<u8> {
    let mut bytes = Vec::new();
    db.encode(&mut bytes).unwrap();
    bytes
}

fn rewind_and_restore_tip(db: &mut MemoryWalletDb<Network>) {
    assert_eq!(db.truncate_to_height(BIRTHDAY - 1).unwrap(), BIRTHDAY - 1);
    // Detect ABA: height alone looks unchanged by the time the old reply arrives.
    db.update_chain_tip(TIP).unwrap();
    assert_eq!(db.chain_height().unwrap(), Some(TIP));
}

#[tokio::test]
async fn sync_setup_requests_and_stores_subtree_roots_at_the_same_index() {
    let (mut wallet, _, _) = fixture();
    let rpc = HistoryRpc::default();
    wallet.client = super::CompactTxStreamerClient::new(rpc.clone());

    let roots: Vec<_> = [1u8, 2, 3, 4]
        .into_iter()
        .map(|value| {
            let mut root_hash = vec![0; 32];
            root_hash[0] = value;
            service::SubtreeRoot {
                root_hash,
                completing_block_height: u64::from(BIRTHDAY) + u64::from(value),
                completing_block_hash: vec![],
            }
        })
        .collect();

    for range in [0..3, 2..4] {
        rpc.reply(
            "/GetLatestBlock",
            vec![service::BlockId {
                height: u64::from(TIP),
                ..Default::default()
            }],
        );
        rpc.reply("/GetSubtreeRoots", roots[range].to_vec());
        rpc.reply::<service::SubtreeRoot>("/GetSubtreeRoots", vec![]);
        rpc.reply::<service::GetAddressUtxosReply>("/GetAddressUtxosStream", vec![]);
        wallet.sync_session_setup().await.unwrap();
    }

    let requests = rpc
        .1
        .lock()
        .unwrap()
        .iter()
        .map(|request| (request.shielded_protocol(), request.start_index))
        .collect::<Vec<_>>();
    assert_eq!(
        requests,
        [
            (service::ShieldedProtocol::Sapling, 0),
            (service::ShieldedProtocol::Orchard, 0),
            (service::ShieldedProtocol::Sapling, 2),
            (service::ShieldedProtocol::Orchard, 0),
        ]
    );
    let mut db = wallet.db.write().await;
    let expected = sapling::Node::from_bytes(roots[3].root_hash.as_slice().try_into().unwrap()).unwrap();
    assert_eq!(db.get_sapling_subtree_root(3).unwrap(), Some(expected));
}

#[tokio::test]
async fn concurrent_utxo_refresh_rejects_replies_from_before_a_rewind() {
    let (wallet, tx, _) = fixture();
    let revision = {
        let mut db = wallet.db.write().await;
        import_second_account(&mut db, &wallet.network);
        db.chain_state_revision()
    };
    let rpc = HistoryRpc::default();
    let first = rpc.pending_reply::<service::GetAddressUtxosReply>("/GetAddressUtxosStream");
    let second = rpc.pending_reply::<service::GetAddressUtxosReply>("/GetAddressUtxosStream");
    let mut client = super::CompactTxStreamerClient::new(rpc.clone());
    let mut refresh = Box::pin(wallet.refresh_transparent_utxos_for_all_accounts(&mut client, &revision));
    assert!(poll!(refresh.as_mut()).is_pending());
    assert_eq!(rpc.2.load(std::sync::atomic::Ordering::Relaxed), 2);
    let after_rewind = {
        let mut db = wallet.db.try_write().expect("waiting UTXO streams release the wallet database lock");
        rewind_and_restore_tip(&mut db);
        bytes(&db)
    };
    let tx_out = &tx.transparent_bundle().unwrap().vout()[0];
    second
        .send(Ok(service::GetAddressUtxosReply {
            txid: tx.txid().as_ref().to_vec(),
            index: 0,
            script: tx_out.script_pubkey().0.0.clone(),
            value_zat: i64::from_le_bytes(tx_out.value().to_i64_le_bytes()),
            height: u64::from(TIP),
            ..Default::default()
        }))
        .await
        .unwrap();
    drop(first);
    drop(second);
    assert!(matches!(refresh.await, Err(crate::Error::HistoryQueryStale)));
    assert_eq!(wallet.db_to_bytes().await.unwrap(), after_rewind);
}

#[tokio::test]
async fn lightwalletd_failover_retries_a_sync_on_the_matching_network() {
    let (mut wallet, _, _) = fixture();
    let main = HistoryRpc::default();
    main.reply(
        "/GetLatestBlock",
        vec![service::BlockId {
            height: u64::from(TIP + 1),
            ..Default::default()
        }],
    );
    main.reply(
        "/GetSubtreeRoots",
        vec![service::SubtreeRoot {
            root_hash: vec![1; 32],
            completing_block_height: u64::from(BIRTHDAY),
            completing_block_hash: vec![],
        }],
    );
    main.fail::<service::SubtreeRoot>("/GetSubtreeRoots", tonic::Status::deadline_exceeded("primary unavailable"));
    let wrong_network = HistoryRpc::default();
    wrong_network.reply(
        "/GetLightdInfo",
        vec![service::LightdInfo {
            chain_name: "test".into(),
            ..Default::default()
        }],
    );
    let backup = HistoryRpc::default();
    backup.reply(
        "/GetLightdInfo",
        vec![service::LightdInfo {
            chain_name: "main".into(),
            ..Default::default()
        }],
    );
    backup.reply(
        "/GetLatestBlock",
        vec![service::BlockId {
            height: u64::from(TIP + 2),
            ..Default::default()
        }],
    );
    for _ in 0..2 {
        backup.reply::<service::SubtreeRoot>("/GetSubtreeRoots", vec![]);
    }
    backup.reply::<service::GetAddressUtxosReply>("/GetAddressUtxosStream", vec![]);
    backup.reply(
        "/GetLatestBlock",
        vec![service::BlockId {
            height: u64::from(TIP + 3),
            ..Default::default()
        }],
    );

    wallet.client = super::CompactTxStreamerClient::new(main);
    wallet.set_lightwalletd_options(
        vec![wrong_network, backup],
        std::time::Duration::from_secs(1),
        super::DEFAULT_BLOCK_STREAM_IDLE_TIMEOUT,
        vec![],
    );
    wallet.sync_session_setup().await.unwrap();
    {
        let mut db = wallet.db.write().await;
        assert_eq!(db.chain_height().unwrap(), Some(TIP + 2));
        assert_eq!(db.get_sapling_subtree_root(0).unwrap(), None);
    }
    assert_eq!(wallet.get_latest_block_height().await.unwrap(), u64::from(TIP + 3));
}

#[tokio::test]
async fn lightwalletd_broadcast_stays_uncertain_after_a_fallback_rejection() {
    let (mut wallet, _, raw) = fixture();
    let main = HistoryRpc::default();
    main.fail::<service::SendResponse>("/SendTransaction", tonic::Status::deadline_exceeded("no acknowledgement"));
    let backup = HistoryRpc::default();
    backup.reply(
        "/GetLightdInfo",
        vec![service::LightdInfo {
            chain_name: "main".into(),
            ..Default::default()
        }],
    );
    backup.reply(
        "/SendTransaction",
        vec![service::SendResponse {
            error_code: -1,
            error_message: "rejected".into(),
        }],
    );

    wallet.client = super::CompactTxStreamerClient::new(main.clone());
    wallet.set_lightwalletd_options(
        vec![backup.clone()],
        std::time::Duration::from_secs(1),
        super::DEFAULT_BLOCK_STREAM_IDLE_TIMEOUT,
        vec![],
    );
    let status = wallet.submit_to_lightwalletd(raw, false).await.unwrap_err();
    assert_eq!(status.code(), tonic::Code::DeadlineExceeded);
    assert!(main.0.lock().unwrap().is_empty());
    assert!(backup.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn pq_broadcast_reservations_survive_recovery_except_after_a_definitive_first_rejection() {
    use super::TransferSubmissionStatus::{Rejected, Submitted, Unknown};
    use zcash_client_backend::data_api::SentTransaction;
    use zcash_protocol::value::ZatBalance;

    let outpoint = OutPoint::new([7; 32], 0);
    let fee = Zatoshis::const_from_u64(10_000);
    let tx = TransactionData::from_parts_v7_balanced(
        BranchId::Nu8,
        0,
        TIP + 20,
        ZatBalance::const_from_i64(10_000),
        |_| Some(Zatoshis::const_from_u64(80_000)),
        Zatoshis::ZERO,
        Some(Bundle::from_parts(
            vec![],
            vec![TxOut::new(Zatoshis::const_from_u64(70_000), Script::default())],
            vec![transparent::bundle::pq::Input::new(outpoint.clone(), Script::default(), u32::MAX).unwrap()],
            vec![],
            Authorized,
        )),
        None,
        None,
        None,
    )
    .unwrap()
    .freeze()
    .unwrap();
    let target = TIP + 1;
    let stage = |db: &mut MemoryWalletDb<Network>| {
        db.store_transactions_to_be_sent(&[SentTransaction::new(
            &tx,
            time::OffsetDateTime::now_utc(),
            target.into(),
            Default::default(),
            &[],
            fee,
            &[],
        )])
        .unwrap();
    };
    let rejected = service::SendResponse { error_code: 1, ..Default::default() };
    let txids = nonempty::NonEmpty::new(tx.txid());

    let cases = [
        (Some(rejected.clone()), Rejected),
        (None, Unknown),
        (Some(service::SendResponse::default()), Submitted),
        (Some(service::SendResponse { error_code: -27, ..Default::default() }), Unknown),
        (Some(service::SendResponse { error_code: -26, error_message: "txn-already-in-mempool".into() }), Unknown),
        (Some(service::SendResponse { error_code: -1, error_message: "internal error".into() }), Unknown),
    ];
    for (response, initial_status) in cases {
        let (mut wallet, _, _) = fixture();
        let rpc = HistoryRpc::default();
        match response {
            Some(response) => rpc.reply("/SendTransaction", vec![response]),
            None => rpc.fail::<service::SendResponse>("/SendTransaction", tonic::Status::deadline_exceeded("no acknowledgement")),
        }
        wallet.client = super::CompactTxStreamerClient::new(rpc.clone());
        stage(&mut *wallet.db.write().await);
        assert!(wallet.db.read().await.ensure_pq_inputs_available(&[outpoint.clone()].into(), target).is_err());
        assert_eq!(wallet.send_authorized_transactions(&txids).await.unwrap().transactions[0].status, initial_status);
        assert_eq!(wallet.db.read().await.occupied_pq_outpoints(target).unwrap().contains(&outpoint), initial_status != Rejected);

        let snapshot = wallet.db_to_bytes().await.unwrap();
        *wallet.db.write().await = MemoryWalletDb::decode_new(snapshot.as_slice(), wallet.network, 100).unwrap();
        assert_eq!(wallet.db.read().await.occupied_pq_outpoints(target).unwrap().contains(&outpoint), initial_status != Rejected);
        if initial_status == Rejected {
            assert!(wallet.send_authorized_transactions(&txids).await.is_err());
            stage(&mut *wallet.db.write().await);
            rpc.reply("/SendTransaction", vec![service::SendResponse::default()]);
        } else {
            rpc.reply("/SendTransaction", vec![rejected.clone()]);
        }
        let expected = if initial_status == Rejected { Submitted } else { Rejected };
        assert_eq!(wallet.send_authorized_transactions(&txids).await.unwrap().transactions[0].status, expected);
        assert!(wallet.db.read().await.occupied_pq_outpoints(target).unwrap().contains(&outpoint));
        assert!(rpc.0.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn transparent_history_fallback_shares_network_check_and_skips_a_timed_out_endpoint() {
    let (mut wallet, _, _) = fixture();
    let primary = HistoryRpc::default();
    let fallback = HistoryRpc::default();
    let network_info = fallback.pending_reply::<service::LightdInfo>("/GetLightdInfo");
    let revision = wallet.db.read().await.chain_state_revision();
    let first_rpc = primary.pending("/GetTaddressTxids");
    let second_rpc = primary.pending("/GetTaddressTxids");
    primary.reply(
        "/GetLatestBlock",
        vec![service::BlockId {
            height: u64::from(TIP),
            ..Default::default()
        }],
    );
    wallet.client = super::CompactTxStreamerClient::new(primary.clone());
    wallet.set_lightwalletd_options(
        vec![fallback.clone()],
        std::time::Duration::from_secs(1),
        super::DEFAULT_BLOCK_STREAM_IDLE_TIMEOUT,
        vec![],
    );

    let wallet_changed = std::sync::atomic::AtomicBool::new(false);
    let history = |address| {
        wallet.fetch_transparent_address_history(
            transparent::address::TransparentAddress::PublicKeyHash([address; 20]),
            BIRTHDAY..TIP,
            &revision,
            &wallet_changed,
        )
    };
    let mut first = Box::pin(async { tokio::join!(history(1), history(2)) });
    assert!(poll!(first.as_mut()).is_pending());
    for rpc in [first_rpc, second_rpc] {
        rpc.send(Err(tonic::Status::deadline_exceeded("no history response"))).await.unwrap();
    }
    assert!(poll!(first.as_mut()).is_pending());
    assert_eq!(fallback.2.load(std::sync::atomic::Ordering::Relaxed), 1);
    network_info
        .send(Ok(service::LightdInfo {
            chain_name: "main".into(),
            ..Default::default()
        }))
        .await
        .unwrap();
    drop(network_info);
    let (left, right) = first.await;
    left.unwrap();
    right.unwrap();
    // Expiring the primary's cooldown should not erase the healthy history route.
    let routes = wallet.lightwalletd_fallback.as_ref().unwrap();
    *routes.transparent_history[0].cooldown_until.lock().unwrap() = None;
    history(3).await.unwrap();
    assert_eq!(wallet.get_latest_block_height().await.unwrap(), u64::from(TIP));
    assert_eq!(fallback.2.load(std::sync::atomic::Ordering::Relaxed), 4);
}

#[tokio::test]
async fn history_stream_allows_wallet_access_and_cancelled_work_can_retry() {
    let (mut wallet, tx, raw) = fixture();
    wallet.set_transparent_history_concurrency(4).unwrap();
    let rpc = HistoryRpc::default();
    let sender = rpc.pending("/GetTaddressTxids");
    wallet.client = super::CompactTxStreamerClient::new(rpc.clone());
    let pending_addresses = |db: &MemoryWalletDb<Network>| {
        db.transaction_data_requests()
            .unwrap()
            .into_iter()
            .filter_map(|request| match request {
                TransactionDataRequest::TransactionsInvolvingAddress(request) => Some(request.address()),
                _ => None,
            })
            .collect::<std::collections::BTreeSet<_>>()
    };
    let initial_addresses = pending_addresses(&*wallet.db.read().await);
    assert!(initial_addresses.len() > 4, "the fixture needs work beyond the four configured slots");
    let mut processing = Box::pin(wallet.process_pending_transaction_requests());
    assert!(poll!(&mut processing).is_pending());
    assert!(wallet.db.try_read().is_ok(), "stream waiting must not block wallet reads");
    assert!(wallet.db.try_write().is_ok(), "stream waiting must not block wallet writes");
    assert!(wallet.db_to_bytes().now_or_never().unwrap().is_ok());
    assert_eq!(
        pending_addresses(&*wallet.db.read().await),
        initial_addresses.into_iter().take(1).collect(),
        "independent address ranges should finish while the first stream waits"
    );

    sender.send(Ok(raw.clone())).await.unwrap();
    assert!(poll!(&mut processing).is_pending());
    {
        let db = wallet.db.try_read().unwrap();
        assert!(db.get_transaction(tx.txid()).unwrap().is_some());
        assert_eq!(first_history_start(&db), Some(BIRTHDAY), "partial stream must not advance history progress");
    }
    drop(processing);
    drop(sender);
    // The transaction is known to be mined, so no status observation for it is offered: the height
    // came from a block, and a query could not improve on it.
    wallet.process_pending_transaction_requests().await.unwrap();
    let db = wallet.db.read().await;
    assert!(db.get_transaction(tx.txid()).unwrap().is_some());
    assert_eq!(first_history_start(&db), None, "retry completes the interrupted ranges");
}

#[tokio::test]
async fn history_item_from_before_rewind_cannot_restore_orphaned_transaction() {
    let (mut wallet, tx, raw) = fixture();
    {
        let mut db = wallet.db.write().await;
        import_second_account(&mut db, &wallet.network);
    }
    let rpc = HistoryRpc::default();
    let streams: Vec<_> = (0..6).map(|_| rpc.pending("/GetTaddressTxids")).collect();
    wallet.client = super::CompactTxStreamerClient::new(rpc.clone());
    let mut processing = Box::pin(wallet.process_pending_transaction_requests());
    assert!(poll!(&mut processing).is_pending());
    assert_eq!(rpc.2.load(std::sync::atomic::Ordering::Relaxed), 6);
    let after_rewind = {
        let mut db = wallet.db.try_write().expect("history RPC must release the database lock");
        rewind_and_restore_tip(&mut db);
        bytes(&db)
    };
    for stream in streams {
        stream.send(Ok(raw.clone())).await.unwrap();
    }
    assert!(
        matches!(processing.await, Err(crate::Error::HistoryQueryStale)),
        "an old-chain reply must require a fresh sync"
    );
    let db = wallet.db.read().await;
    assert!(db.get_transaction(tx.txid()).unwrap().is_none());
    assert_eq!(bytes(&db), after_rewind, "stale reply must not mutate any wallet data");
}

#[tokio::test]
async fn history_eof_from_before_rewind_cannot_advance_recovery_progress() {
    let (mut wallet, _, raw) = fixture();
    let rpc = HistoryRpc::default();
    let sender = rpc.pending("/GetTaddressTxids");
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    sender.send(Ok(raw)).await.unwrap();
    let mut processing = Box::pin(wallet.process_pending_transaction_requests());
    assert!(poll!(&mut processing).is_pending());
    let after_rewind = {
        let mut db = wallet.db.try_write().expect("history stream must release the database lock");
        rewind_and_restore_tip(&mut db);
        bytes(&db)
    };
    drop(sender);
    assert!(
        matches!(processing.await, Err(crate::Error::HistoryQueryStale)),
        "EOF cannot complete a range from a previous chain revision"
    );
    let db = wallet.db.read().await;
    assert_eq!(first_history_start(&db), Some(BIRTHDAY));
    assert_eq!(bytes(&db), after_rewind);
}

#[tokio::test]
async fn history_reply_from_before_snapshot_reload_cannot_write_to_replacement_database() {
    let (mut wallet, _, _) = fixture();
    let rpc = HistoryRpc::default();
    let sender = rpc.pending("/GetTaddressTxids");
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    let mut processing = Box::pin(wallet.process_pending_transaction_requests());
    assert!(poll!(&mut processing).is_pending());
    let snapshot = {
        let mut db = wallet.db.try_write().expect("history RPC must release the database lock");
        let snapshot = bytes(&db);
        *db = MemoryWalletDb::decode_new(snapshot.as_slice(), Network::MainNetwork, 100).unwrap();
        snapshot
    };
    drop(sender);
    assert!(
        matches!(processing.await, Err(crate::Error::HistoryQueryStale)),
        "replacing the DB invalidates all outstanding queries"
    );
    assert_eq!(wallet.db_to_bytes().await.unwrap(), snapshot);
}

enum TransactionQuery {
    Status,
    Enhancement,
}

#[tokio::test]
async fn history_query_remains_valid_during_forward_sync_and_address_allocation() {
    let (mut wallet, _, _) = fixture();
    let rpc = HistoryRpc::default();
    let sender = rpc.pending("/GetTaddressTxids");
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    let mut processing = Box::pin(wallet.process_pending_transaction_requests());
    assert!(poll!(&mut processing).is_pending());
    {
        let mut db = wallet.db.try_write().unwrap();
        db.update_chain_tip(TIP + 1).unwrap();
        let account_id = db.get_account_ids().unwrap()[0];
        db.get_next_available_address(account_id, zcash_keys::keys::UnifiedAddressRequest::ALLOW_ALL)
            .unwrap()
            .unwrap();
    }
    drop(sender);
    processing.await.unwrap();
    {
        let mut db = wallet.db.write().await;
        assert_eq!(db.chain_height().unwrap(), Some(TIP + 1));
        assert_eq!(first_history_start(&db), Some(TIP + 1));
        db.update_chain_tip(TIP + super::RECURRING_CHANGE_DISCOVERY_INTERVAL).unwrap();
    }
    wallet.process_pending_transaction_requests().await.unwrap();
    assert_eq!(first_history_start(&*wallet.db.read().await), None);
}

#[tokio::test]
async fn known_funds_trigger_a_spend_check_before_the_discovery_interval() {
    let (mut wallet, tx, raw) = fixture();
    wallet.process_pending_transaction_requests().await.unwrap();
    wallet.db.write().await.update_chain_tip(TIP + 1).unwrap();
    queue_enhancement_for_fixture(&mut wallet, &tx, Some(TIP)).await;

    let rpc = HistoryRpc::default();
    rpc.reply("/GetTransaction", vec![raw]);
    wallet.client = super::CompactTxStreamerClient::new(rpc.clone());
    wallet.process_pending_transaction_requests().await.unwrap();

    // Transaction enhancement, the spend check, and first discovery of the new gap address.
    assert_eq!(rpc.2.load(std::sync::atomic::Ordering::Relaxed), 3);
    let funded = tx.transparent_bundle().unwrap().vout()[0].recipient_address().unwrap();
    let db = wallet.db.read().await;
    assert!(wallet.ensure_transparent_addresses_checked(&*db, &[funded]).is_ok());
    assert_eq!(first_history_start(&db), Some(TIP + 1));
}

async fn stale_transaction_reply_is_rejected(query: TransactionQuery, not_found: bool) {
    let (mut wallet, tx, raw) = fixture();
    {
        let mut db = wallet.db.write().await;
        match query {
            TransactionQuery::Status => {
                zcash_client_backend::data_api::wallet::decrypt_and_store_transaction(&wallet.network, &mut *db, &tx, None).unwrap();
                assert!(
                    db.transaction_data_requests()
                        .unwrap()
                        .iter()
                        .any(|r| matches!(r, TransactionDataRequest::GetStatus(id) if *id == tx.txid()))
                );
            }
            TransactionQuery::Enhancement => {
                let account_id = db.get_account_ids().unwrap()[0];
                let output = zcash_client_backend::wallet::WalletTransparentOutput::from_parts(
                    OutPoint::new(tx.txid().into(), 0),
                    tx.transparent_bundle().unwrap().vout()[0].clone(),
                    Some(TIP),
                    Some(account_id),
                    Some(zcash_keys::keys::transparent::TransparentKeyScope::INTERNAL),
                    None,
                )
                .unwrap();
                db.put_received_transparent_utxo(&output).unwrap();
                assert!(
                    db.transaction_data_requests()
                        .unwrap()
                        .iter()
                        .any(|r| matches!(r, TransactionDataRequest::Enhancement(id) if *id == tx.txid()))
                );
            }
        }
    }
    let rpc = HistoryRpc::default();
    let sender = rpc.pending("/GetTransaction");
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    let mut processing = Box::pin(wallet.process_pending_transaction_requests());
    assert!(poll!(&mut processing).is_pending());
    assert!(wallet.db.try_read().is_ok(), "GetTransaction must not block balance reads");
    let after_rewind = {
        let mut db = wallet.db.try_write().expect("GetTransaction must not block wallet writes");
        rewind_and_restore_tip(&mut db);
        bytes(&db)
    };
    sender
        .send(if not_found {
            Err(tonic::Status::not_found("synthetic missing transaction"))
        } else {
            Ok(raw)
        })
        .await
        .unwrap();
    drop(sender);
    assert!(matches!(processing.await, Err(crate::Error::HistoryQueryStale)));
    assert_eq!(
        wallet.db_to_bytes().await.unwrap(),
        after_rewind,
        "neither status nor full transaction data may overwrite a rewind"
    );
}

#[tokio::test]
async fn get_transaction_mined_status_from_before_rewind_is_rejected() {
    stale_transaction_reply_is_rejected(TransactionQuery::Status, false).await;
}

#[tokio::test]
async fn get_transaction_not_found_from_before_rewind_is_rejected() {
    stale_transaction_reply_is_rejected(TransactionQuery::Status, true).await;
}

#[tokio::test]
async fn get_transaction_enhancement_from_before_rewind_is_rejected() {
    stale_transaction_reply_is_rejected(TransactionQuery::Enhancement, false).await;
}

/// A transaction whose data the wallet cannot decode must not make sync fail for the whole
/// wallet: its own request stays queued and is retried, and the retry completes normally.
#[tokio::test]
async fn undecodable_transaction_data_defers_only_its_own_request() {
    let (mut wallet, tx, raw) = fixture();
    {
        let mut db = wallet.db.write().await;
        let account_id = db.get_account_ids().unwrap()[0];
        let output = zcash_client_backend::wallet::WalletTransparentOutput::from_parts(
            OutPoint::new(tx.txid().into(), 0),
            tx.transparent_bundle().unwrap().vout()[0].clone(),
            Some(TIP),
            Some(account_id),
            Some(zcash_keys::keys::transparent::TransparentKeyScope::INTERNAL),
            None,
        )
        .unwrap();
        db.put_received_transparent_utxo(&output).unwrap();
        assert!(
            db.transaction_data_requests()
                .unwrap()
                .iter()
                .any(|request| matches!(request, TransactionDataRequest::Enhancement(id) if *id == tx.txid())),
            "the fixture must queue an enhancement request"
        );
    }

    let rpc = HistoryRpc::default();
    let sender = rpc.pending("/GetTransaction");
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    // Chain state names a transaction the wallet cannot decode.
    sender
        .send(Ok(service::RawTransaction {
            data: vec![0x05, 0xff, 0x00],
            height: u64::from(TIP),
        }))
        .await
        .unwrap();
    drop(sender);
    wallet
        .process_pending_transaction_requests()
        .await
        .expect("one undecodable transaction must not fail the sync");

    let enhancement_queued = |db: &MemoryWalletDb<Network>| {
        db.transaction_data_requests()
            .unwrap()
            .iter()
            .any(|request| matches!(request, TransactionDataRequest::Enhancement(id) if *id == tx.txid()))
    };
    assert!(
        enhancement_queued(&*wallet.db.read().await),
        "a deferred request must stay queued for a later attempt"
    );
    let diagnostics = wallet.sync_diagnostics().await.unwrap();
    let deferred = diagnostics
        .deferred_enhancements
        .iter()
        .find(|deferred| deferred.txid == tx.txid().as_hex())
        .expect("the deferred transaction must be reported");
    assert_eq!(deferred.kind, Some(super::EnhancementFailureKind::Decode));
    assert_eq!(deferred.attempts, 1);

    let rpc = HistoryRpc::default();
    let sender = rpc.pending("/GetTransaction");
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    sender.send(Ok(raw)).await.unwrap();
    drop(sender);
    wallet.process_pending_transaction_requests().await.unwrap();

    let db = wallet.db.read().await;
    assert!(!enhancement_queued(&db), "a retry must clear the request once the data is usable");
    assert!(db.get_transaction(tx.txid()).unwrap().is_some());
    drop(db);
    assert!(
        wallet.sync_diagnostics().await.unwrap().deferred_enhancements.is_empty(),
        "a request that completed must leave the report"
    );
}

#[tokio::test]
async fn transaction_request_downloads_are_bounded_and_apply_in_order() {
    let (mut wallet, fixture_tx, _) = fixture();
    wallet.set_transparent_history_mode(TransparentHistoryMode::Background);
    let window = super::TRANSACTION_REQUEST_CONCURRENCY;
    let outputs = fixture_tx.transparent_bundle().unwrap().vout();
    let mut requests = Vec::new();
    for i in 0..=window {
        let input = TxIn::from_parts(OutPoint::new([i as u8 + 20; 32], 0), Script::default(), u32::MAX);
        let bundle = Bundle::from_legacy_parts(vec![input], outputs.to_vec(), Authorized);
        let tx = TransactionData::from_parts(TxVersion::V5, BranchId::Nu6, 0, TIP + 20, Some(bundle), None, None, None)
            .unwrap()
            .freeze()
            .unwrap();
        queue_enhancement_for_fixture(&mut wallet, &tx, Some(TIP)).await;
        let mut data = Vec::new();
        tx.write(&mut data).unwrap();
        requests.push((tx.txid(), service::RawTransaction { data, height: u64::from(TIP) }));
    }
    requests.sort_by_key(|(txid, _)| *txid);

    let rpc = HistoryRpc::default();
    let mut replies = requests
        .into_iter()
        .map(|(txid, raw)| (txid, raw, rpc.pending("/GetTransaction")))
        .collect::<VecDeque<_>>();
    wallet.client = super::CompactTxStreamerClient::new(rpc.clone());
    let mut run = Box::pin(wallet.process_pending_transaction_requests());
    assert!(poll!(&mut run).is_pending());
    assert_eq!(rpc.2.load(std::sync::atomic::Ordering::Relaxed), window);

    let (_, second_response, second) = replies.remove(1).unwrap();
    second.send(Ok(second_response)).await.unwrap();
    drop(second);
    assert!(poll!(&mut run).is_pending());
    assert_eq!(wallet.sync_diagnostics().await.unwrap().deferred_enhancements.len(), window + 1);
    assert_eq!(rpc.2.load(std::sync::atomic::Ordering::Relaxed), window);
    for (_, response, sender) in replies {
        sender.send(Ok(response)).await.unwrap();
    }
    run.await.unwrap();
    assert_eq!(rpc.2.load(std::sync::atomic::Ordering::Relaxed), window + 1);
    assert!(wallet.sync_diagnostics().await.unwrap().deferred_enhancements.is_empty());
}

#[tokio::test]
async fn history_stream_error_does_not_mark_partial_history_complete() {
    let (mut wallet, tx, raw) = fixture();
    let rpc = HistoryRpc::default();
    let sender = rpc.pending("/GetTaddressTxids");
    wallet.client = super::CompactTxStreamerClient::new(rpc.clone());
    let mut processing = Box::pin(wallet.process_pending_transaction_requests());
    sender.send(Ok(raw.clone())).await.unwrap();
    assert!(poll!(&mut processing).is_pending());
    assert!(wallet.db.try_read().unwrap().get_transaction(tx.txid()).unwrap().is_some());
    sender.send(Err(tonic::Status::unavailable("synthetic interrupted stream"))).await.unwrap();
    drop(sender);
    assert!(matches!(processing.await, Err(crate::Error::Grpc(_))));
    assert_eq!(first_history_start(&*wallet.db.read().await), Some(BIRTHDAY));
    wallet.process_pending_transaction_requests().await.unwrap();
    assert_eq!(first_history_start(&*wallet.db.read().await), None);
}

/// A status query that keeps failing is spaced out like any other request, so it cannot cost a
/// lookup on every sync; the observation itself is never dropped.
#[tokio::test]
async fn failing_status_query_backs_off_without_being_dropped() {
    let (mut wallet, tx, _) = fixture();
    {
        let mut db = wallet.db.write().await;
        // Storing a transparent-only, unmined transaction leaves its mined status to be learned
        // from a status query.
        zcash_client_backend::data_api::wallet::decrypt_and_store_transaction(&wallet.network, &mut *db, &tx, None).unwrap();
        assert!(
            db.transaction_data_requests()
                .unwrap()
                .iter()
                .any(|request| matches!(request, TransactionDataRequest::GetStatus(id) if *id == tx.txid())),
            "the fixture must queue a status observation"
        );
    }

    // Attempted on cycles 1, 2 and 4 and skipped in between; a cycle without a queued reply fails
    // the test if the wallet queries anyway.
    for cycle in 1..=4 {
        if cycle != 3 {
            let rpc = HistoryRpc::default();
            let sender = rpc.pending("/GetTransaction");
            wallet.client = super::CompactTxStreamerClient::new(rpc);
            sender.send(Err(tonic::Status::internal("synthetic lookup failure"))).await.unwrap();
            drop(sender);
        } else {
            wallet.client = super::CompactTxStreamerClient::new(HistoryRpc::default());
        }
        wallet
            .process_pending_transaction_requests()
            .await
            .unwrap_or_else(|error| panic!("cycle {cycle} must not fail the sync: {error:?}"));
    }

    let db = wallet.db.read().await;
    assert!(
        db.transaction_data_requests()
            .unwrap()
            .iter()
            .any(|request| matches!(request, TransactionDataRequest::GetStatus(id) if *id == tx.txid())),
        "a backed-off status observation must stay queued"
    );
}

/// A history stream that keeps delivering, however slowly, must be read to its end: the bound is
/// on the gap between messages, not on the total time, so a slow transfer is not abandoned and
/// then repeated.
#[tokio::test]
async fn a_slow_but_progressing_history_stream_is_read_to_the_end() {
    let (mut wallet, tx, raw) = fixture();
    queue_enhancement_for_fixture(&mut wallet, &tx, Some(TIP)).await;
    // The gap bound; each delivery below stays well inside it.
    wallet.set_zero_indexer_options(vec![], std::time::Duration::from_millis(200));

    let rpc = HistoryRpc::default();
    let enhancement = rpc.pending("/GetTransaction");
    let history = rpc.pending("/GetTaddressTxids");
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    enhancement.send(Ok(raw.clone())).await.unwrap();
    drop(enhancement);
    // Feed the stream a message at a time while the request is processed, so the gaps are real
    // rather than buffered.
    let feed = async move {
        for _ in 0..3 {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            history.send(Ok(raw.clone())).await.unwrap();
        }
        // End of stream: the range was read completely, so the cursor may advance.
        drop(history);
    };
    let (result, ()) = tokio::join!(wallet.process_pending_transaction_requests(), feed);
    result.expect("a slow stream must not be treated as a failure");
    assert_eq!(
        first_history_start(&*wallet.db.read().await),
        None,
        "a fully read range must be marked as checked"
    );
}

/// A unary chain-data call that never answers must fail its setup within the configured bound
/// rather than holding the sync.
#[tokio::test]
async fn unresponsive_chain_tip_lookup_fails_the_session_setup() {
    let (mut wallet, _, _) = fixture();
    wallet.set_zero_indexer_options(vec![], std::time::Duration::from_millis(50));

    let rpc = HistoryRpc::default();
    // The server accepts the call and never answers.
    let stalled = rpc.pending("/GetLatestBlock");
    wallet.client = super::CompactTxStreamerClient::new(rpc);

    let mut setup = Box::pin(wallet.sync_session_setup());
    assert!(poll!(&mut setup).is_pending());
    assert!(wallet.db.try_read().is_ok(), "the chain tip RPC must leave the wallet readable");
    let setup = tokio::time::timeout(std::time::Duration::from_secs(5), setup).await;
    let result = setup.expect("a chain tip lookup that never answers must not hold the setup");
    assert!(result.is_err(), "the lookup must report its deadline");
    drop(stalled);
}

fn empty_range_block(height: BlockHeight, hash: u8, prev_hash: u8) -> CompactBlock {
    CompactBlock {
        height: height.into(),
        hash: vec![hash; 32],
        prev_hash: vec![prev_hash; 32],
        chain_metadata: Some(ChainMetadata::default()),
        ..Default::default()
    }
}

fn empty_range_anchor(height: BlockHeight, hash: u8) -> service::TreeState {
    service::TreeState {
        height: height.into(),
        hash: hex::encode([hash; 32]),
        ..Default::default()
    }
}

fn queue_chain_tip_ahead_of_history(db: &mut MemoryWalletDb<Network>) {
    let shard_end = BIRTHDAY + 5;
    let root = sapling::Node::from_bytes([1; 32]).unwrap();
    db.put_sapling_subtree_roots(0, &[CommitmentTreeRoot::from_parts(shard_end, root)]).unwrap();
    db.update_chain_tip(TIP).unwrap();
    let ranges = db.suggest_scan_ranges().unwrap();
    assert_eq!(ranges[0].priority(), ScanPriority::ChainTip);
    assert_eq!(ranges[0].block_range().start, shard_end);
    assert!(
        ranges
            .iter()
            .any(|range| range.block_range().start == BIRTHDAY && range.priority() == ScanPriority::Historic)
    );
}

#[tokio::test]
async fn journal_batch_releases_wallet_during_download_and_checks_chain_before_commit() {
    for rewind in [false, true] {
        let (mut wallet, _, _) = fixture();
        queue_chain_tip_ahead_of_history(Arc::get_mut(&mut wallet.db).unwrap().get_mut());
        let rpc = HistoryRpc::default();
        rpc.reply("/GetTreeState", vec![empty_range_anchor(BIRTHDAY - 1, 0)]);
        let blocks = rpc.pending_reply("/GetBlockRange");
        wallet.client = super::CompactTxStreamerClient::new(rpc.clone());

        let mut batch = Box::pin(wallet.prepare_sync_batch(Some(1), false));
        assert!(poll!(&mut batch).is_pending());
        assert_eq!(rpc.2.load(std::sync::atomic::Ordering::Relaxed), 2);
        let expected = {
            let mut db = wallet.db.try_write().expect("the pending block download must release the wallet database");
            if rewind {
                rewind_and_restore_tip(&mut db);
            }
            bytes(&db)
        };

        blocks.send(Ok(empty_range_block(BIRTHDAY, 1, 0))).await.unwrap();
        drop(blocks);
        let result = batch.await;
        let db = wallet.db.read().await;
        if rewind {
            assert!(matches!(result, Err(crate::Error::HistoryQueryStale)));
            assert_eq!(bytes(&db), expected);
        } else {
            assert!(result.unwrap().is_some());
            assert_eq!(db.get_block_hash(BIRTHDAY).unwrap(), Some(BlockHash([1; 32])));
        }
    }
}

#[tokio::test]
async fn background_history_does_not_hold_up_block_sync_or_journal_replay() {
    let (mut wallet, _, _) = fixture();
    wallet.set_transparent_history_mode(TransparentHistoryMode::Background);
    wallet.set_transparent_history_concurrency(1).unwrap();
    let rpc = HistoryRpc::default();
    let history = rpc.pending("/GetTaddressTxids");
    let snapshot = wallet.db_to_bytes().await.unwrap();
    rpc.reply("/GetTreeState", vec![empty_range_anchor(BIRTHDAY - 1, 0)]);
    let blocks = (0..=u32::from(TIP - BIRTHDAY))
        .map(|offset| empty_range_block(BIRTHDAY + offset, (offset + 1) as u8, offset as u8))
        .collect();
    rpc.reply("/GetBlockRange", blocks);
    wallet.client = super::CompactTxStreamerClient::new(rpc.clone());

    let mut slice = Box::pin(wallet.process_transparent_history_slice(Duration::from_secs(5)));
    assert!(poll!(&mut slice).is_pending());
    assert_eq!(
        wallet.clone().process_transparent_history_slice(Duration::from_secs(5)).await.unwrap().state,
        TransparentHistoryState::Busy
    );

    let batch = wallet
        .prepare_sync_batch(Some(100), false)
        .now_or_never()
        .expect("unfinished history must not hold the batch")
        .unwrap()
        .unwrap();
    assert_eq!(wallet.db.read().await.get_block_hash(TIP).unwrap(), Some(BlockHash([11; 32])));
    assert!(
        wallet
            .prepare_sync_batch(Some(100), false)
            .now_or_never()
            .expect("terminal batch must not wait for the stream")
            .unwrap()
            .is_none()
    );
    assert_eq!(
        rpc.2.load(std::sync::atomic::Ordering::Relaxed),
        3,
        "only the background stream and the two block RPCs should have started"
    );
    assert!(wallet.sync_diagnostics().await.unwrap().transparent_history_incomplete);

    let restored = Wallet {
        db: Arc::new(tokio::sync::RwLock::new(
            MemoryWalletDb::decode_new(snapshot.as_slice(), wallet.network, 100).unwrap(),
        )),
        ..wallet.clone()
    };
    restored
        .scan_journal_entry(&batch)
        .now_or_never()
        .expect("journal recovery must not wait for history")
        .unwrap();
    assert_eq!(restored.db.read().await.get_block_hash(TIP).unwrap(), Some(BlockHash([11; 32])));
    assert!(restored.sync_diagnostics().await.unwrap().transparent_history_incomplete);
    assert_eq!(rpc.2.load(std::sync::atomic::Ordering::Relaxed), 3);

    drop(history);
    let finished = slice.await.unwrap();
    assert_eq!(finished.state, TransparentHistoryState::Drained);
    assert!(!finished.pending);
    assert!(finished.wallet_changed);
    assert!(!wallet.sync_diagnostics().await.unwrap().transparent_history_incomplete);
}

#[tokio::test]
async fn background_history_budget_drains_started_streams_and_resumes_from_completed_cursors() {
    let (mut wallet, _, _) = fixture();
    wallet.set_transparent_history_mode(TransparentHistoryMode::Background);
    wallet.set_transparent_history_concurrency(1).unwrap();
    let rpc = HistoryRpc::default();
    let history = rpc.pending("/GetTaddressTxids");
    wallet.client = super::CompactTxStreamerClient::new(rpc.clone());

    let mut slice = Box::pin(wallet.process_transparent_history_slice(Duration::from_millis(250)));
    assert!(poll!(&mut slice).is_pending());
    assert_eq!(rpc.2.load(std::sync::atomic::Ordering::Relaxed), 1);
    tokio::time::sleep(Duration::from_millis(275)).await;
    assert!(poll!(&mut slice).is_pending(), "budget expiry lets a started stream finish");
    drop(history);
    let finished = slice.await.unwrap();
    assert_eq!(finished.state, TransparentHistoryState::More);
    assert!(finished.pending && finished.wallet_changed);
    assert_eq!(
        rpc.2.load(std::sync::atomic::Ordering::Relaxed),
        1,
        "no new stream may start after the dispatch budget"
    );

    let (mut restored, _, _) = fixture();
    let snapshot = wallet.db_to_bytes().await.unwrap();
    *restored.db.write().await = MemoryWalletDb::decode_new(snapshot.as_slice(), wallet.network, 100).unwrap();
    restored.set_transparent_history_mode(TransparentHistoryMode::Background);
    restored.client = super::CompactTxStreamerClient::new(rpc.clone());
    let restored_requests = restored.db.read().await.transaction_data_requests().unwrap();
    let remaining = restored_requests
        .iter()
        .filter(|request| matches!(request, TransactionDataRequest::TransactionsInvolvingAddress(_)))
        .count();
    assert!(remaining > 0);
    let resumed = restored.process_transparent_history_slice(Duration::from_secs(5)).await.unwrap();
    assert_eq!(resumed.state, TransparentHistoryState::Drained);
    assert!(!resumed.pending);
    assert_eq!(
        rpc.2.load(std::sync::atomic::Ordering::Relaxed),
        1 + remaining,
        "already snapshotted cursors should not be queried again"
    );

    restored.db.write().await.update_chain_tip(TIP + 1).unwrap();
    let deferred = restored.process_transparent_history_slice(Duration::from_secs(5)).await.unwrap();
    assert_eq!(deferred.state, TransparentHistoryState::Drained);
    assert!(deferred.pending && !deferred.wallet_changed);
    assert_eq!(deferred.next_eligible_height, Some(u32::from(TIP + super::RECURRING_CHANGE_DISCOVERY_INTERVAL)));
}

#[tokio::test]
async fn verifies_the_scanned_chain_before_filling_an_earlier_gap() {
    let (mut wallet, _, _) = fixture();
    queue_chain_tip_ahead_of_history(Arc::get_mut(&mut wallet.db).unwrap().get_mut());
    let rpc = HistoryRpc::default();
    wallet.client = super::CompactTxStreamerClient::new(rpc.clone());

    let scanned = BIRTHDAY + 5;
    rpc.reply("/GetTreeState", vec![empty_range_anchor(scanned - 1, 5)]);
    rpc.reply("/GetBlockRange", vec![empty_range_block(scanned, 6, 5)]);
    wallet.rescan_range(scanned, scanned + 1).await.unwrap();
    let verification_end = {
        let mut db = wallet.db.write().await;
        db.update_chain_tip(TIP + 200).unwrap();
        let verification = db.suggest_scan_ranges().unwrap().into_iter().next().unwrap();
        assert_eq!(verification.priority(), ScanPriority::Verify);
        assert_eq!(verification.block_range().start, scanned + 1);
        assert_eq!(db.get_block_hash(BIRTHDAY).unwrap(), None);
        verification.block_range().end
    };

    rpc.reply("/GetTreeState", vec![empty_range_anchor(scanned, 6)]);
    rpc.reply(
        "/GetBlockRange",
        (u32::from(scanned + 1)..u32::from(verification_end))
            .map(|height| {
                let offset = u8::try_from(height - u32::from(BIRTHDAY)).unwrap();
                empty_range_block(height.into(), offset + 1, offset)
            })
            .collect(),
    );
    rpc.reply("/GetTreeState", vec![empty_range_anchor(BIRTHDAY - 1, 0)]);
    rpc.reply("/GetBlockRange", vec![empty_range_block(BIRTHDAY, 1, 0)]);
    let journal = Box::pin(wallet.prepare_sync_batch(Some(1), false)).await.unwrap().unwrap();
    assert_eq!(u32::from_le_bytes(journal[..4].try_into().unwrap()), u32::from(BIRTHDAY));
    let db = wallet.db.read().await;
    assert_eq!(db.get_block_hash(BIRTHDAY).unwrap(), Some(BlockHash([1; 32])));
    assert!(db.get_block_hash(verification_end - 1).unwrap().is_some());
}

#[cfg(not(target_arch = "wasm32"))]
#[test]
fn cdn_history_scans_and_replays_then_syncs_the_rpc_tail() {
    use crate::compact_block_source::HISTORY_FIXTURE;

    // The unoptimized native sync futures exceed the test harness's default stack.
    std::thread::Builder::new()
        .stack_size(4 * 1024 * 1024)
        .spawn(|| {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    HISTORY_FIXTURE.get_or_init(|| {
                        let mut objects = history_fixture(2);
                        objects.extend(history_fixture(3));
                        objects
                    });
                    for version in [2, 3] {
                        check_cdn_history_and_rpc_tail(version).await;
                    }
                    check_account_history_cdn_v3_and_fallback().await;
                });
        })
        .unwrap()
        .join()
        .unwrap();
}

#[cfg(not(target_arch = "wasm32"))]
fn history_fixture(version: u8) -> std::collections::BTreeMap<String, Vec<u8>> {
    use crate::compact_block_source::CompactBlockChunk;
    use serde_json::json;
    use sha2::{Digest, Sha256};
    use std::collections::BTreeMap;

    let start = u64::from(BIRTHDAY);
    let end = start + 6;
    let mut objects = BTreeMap::new();
    let object = |objects: &mut BTreeMap<String, Vec<u8>>, path: &str, bytes: Vec<u8>| {
        let sha = hex::encode(Sha256::digest(&bytes));
        objects.insert(format!("v{version}/main/shielded-default/{path}"), bytes);
        json!({"path":path, "sha256":sha})
    };
    let sizes: &[(u8, &[u8])] = if version == 2 {
        &[(2, &[0, 2, 4])]
    } else {
        // Include smaller chunks that overlap the large chunk. Corrupt them below
        // so that the scan can succeed only if it selects the large chunk.
        &[(4, &[0]), (2, &[0, 2, 4])]
    };
    let mut sets = Vec::new();
    for &(size, offsets) in sizes {
        let mut chunks = Vec::new();
        for &offset in offsets {
            let chunk_start = start + u64::from(offset);
            let chunk_end = chunk_start + u64::from(size);
            let first_hash = vec![offset + 1; 32];
            let last_hash = vec![offset + size; 32];
            let chunk = CompactBlockChunk {
                format_version: 1,
                network: "main".into(),
                profile: "shielded-default".into(),
                genesis_hash: vec![0; 32],
                start_height: chunk_start,
                end_height_exclusive: chunk_end,
                first_block_hash: first_hash.clone(),
                last_block_hash: last_hash.clone(),
                blocks: (offset..offset + size)
                    .map(|i| empty_range_block(BIRTHDAY + u32::from(i), i + 1, i))
                    .collect(),
            }
            .encode_to_vec();
            let length = chunk.len();
            let path = if version == 2 { format!("chunks/{offset}.pb") } else { format!("chunks/{size}/{offset}.pb") };
            let block_ref = object(&mut objects, &path, chunk);
            let mut tree = empty_range_anchor(BIRTHDAY + u32::from(offset) - 1, offset);
            tree.network = "main".into();
            let state = object(&mut objects, &format!("tree-states/{offset}.pb"), tree.encode_to_vec());
            chunks.push(json!({
                "start_height":chunk_start, "end_height_exclusive":chunk_end,
                "path":block_ref["path"], "sha256":block_ref["sha256"], "uncompressed_size":length,
                "first_block_hash":hex::encode(first_hash), "last_block_hash":hex::encode(last_hash),
                "tree_state":state
            }));
            if version == 3 && size == 2 && offset < 4 {
                objects.get_mut(&format!("v3/main/shielded-default/{path}")).unwrap()[0] ^= 1;
            }
        }
        let index_start = start + u64::from(offsets[0]);
        let index_end = start + u64::from(offsets.last().unwrap() + size);
        let index = serde_json::to_vec(&json!({
            "format_version":version, "network":"main", "profile":"shielded-default",
            "start_height":index_start, "end_height_exclusive":index_end, "chunks":chunks
        }))
        .unwrap();
        let index_path = if version == 2 { "indexes/index.json".into() } else { format!("indexes/{size}/index.json") };
        let mut index_ref = object(&mut objects, &index_path, index);
        index_ref["start_height"] = json!(index_start);
        index_ref["end_height_exclusive"] = json!(index_end);
        sets.push(json!({"chunk_size":size, "indexes":[index_ref]}));
    }
    let mut manifest = json!({
        "format_version":version,"network":"main","genesis_hash":hex::encode([0;32]),
        "profile":"shielded-default","pool_types":[],"first_height":start,
        "published_through":end-1,"subtree_roots":[null,null,null]
    });
    if version == 2 {
        manifest["chunk_size"] = json!(2);
        manifest["indexes"] = sets.remove(0)["indexes"].clone();
    } else {
        manifest["chunk_sets"] = json!(sets);
    }
    objects.insert(format!("v{version}/main/shielded-default/manifest.json"), serde_json::to_vec(&manifest).unwrap());
    let mut broken: BTreeMap<_, _> = objects.iter().map(|(path, bytes)| {
        let (version, path) = path.split_once('/').unwrap();
        (format!("{version}/corrupt/{path}"), bytes.clone())
    }).collect();
    let corrupt_path = if version == 2 { "chunks/2.pb" } else { "chunks/4/0.pb" };
    broken.get_mut(&format!("v{version}/corrupt/main/shielded-default/{corrupt_path}")).unwrap()[0] ^= 1;
    objects.append(&mut broken);
    objects
}

#[cfg(not(target_arch = "wasm32"))]
async fn check_cdn_history_and_rpc_tail(version: u8) {
    use crate::compact_block_source::CompactBlockCdnConfig;

    let (mut wallet, _, _) = fixture();
    queue_chain_tip_ahead_of_history(Arc::get_mut(&mut wallet.db).unwrap().get_mut());
    let initial = bytes(&*wallet.db.read().await);
    let end = u64::from(BIRTHDAY) + 6;
    let base_url = format!("https://history.fixture.invalid/compact-blocks/v{version}");
    wallet.compact_block_cdn = Some(CompactBlockCdnConfig::new(base_url.clone(), None, None, None).unwrap());

    let rpc = HistoryRpc::default();
    wallet.client = super::CompactTxStreamerClient::new(rpc.clone());
    let first = Box::pin(wallet.prepare_sync_batch(Some(3), false))
        .await
        .unwrap()
        .expect("first historical batch");
    assert_eq!(wallet.db.read().await.get_block_hash(BIRTHDAY + 2).unwrap(), Some(BlockHash([3; 32])));
    let second = Box::pin(wallet.prepare_sync_batch(Some(2), false))
        .await
        .unwrap()
        .expect("second historical batch");
    assert_eq!(wallet.db.read().await.get_block_hash(BIRTHDAY + 4).unwrap(), Some(BlockHash([5; 32])));
    let third = Box::pin(wallet.prepare_sync_batch(Some(3), false))
        .await
        .unwrap()
        .expect("last historical batch");
    assert_eq!(wallet.db.read().await.get_block_hash(BIRTHDAY + 5).unwrap(), Some(BlockHash([6; 32])));
    assert_eq!(rpc.2.load(std::sync::atomic::Ordering::Relaxed), 0);

    let restored = MemoryWalletDb::decode_new(initial.as_slice(), Network::MainNetwork, 100).unwrap();
    *wallet.db.write().await = restored;
    Box::pin(wallet.replay_journal_entries(vec![first, second, third])).await.unwrap();
    assert_eq!(wallet.db.read().await.get_block_hash(BIRTHDAY + 5).unwrap(), Some(BlockHash([6; 32])));

    rpc.reply(
        "/GetLatestBlock",
        vec![service::BlockId {
            height: end,
            ..Default::default()
        }],
    );
    for _ in 0..2 {
        rpc.reply::<service::SubtreeRoot>("/GetSubtreeRoots", vec![]);
    }
    rpc.reply::<service::GetAddressUtxosReply>("/GetAddressUtxosStream", vec![]);
    Box::pin(wallet.sync_session_setup()).await.unwrap();
    rpc.reply("/GetTreeState", vec![empty_range_anchor(BIRTHDAY + 5, 6)]);
    rpc.reply("/GetBlockRange", vec![empty_range_block(BIRTHDAY + 6, 7, 6)]);
    Box::pin(wallet.prepare_sync_batch(Some(1), false))
        .await
        .unwrap()
        .expect("one block beyond CDN coverage");
    assert_eq!(wallet.db.read().await.get_block_hash(BIRTHDAY + 6).unwrap(), Some(BlockHash([7; 32])));

    let restored = MemoryWalletDb::decode_new(initial.as_slice(), Network::MainNetwork, 100).unwrap();
    *wallet.db.write().await = restored;
    wallet.compact_block_cdn = Some(CompactBlockCdnConfig::new(format!("{base_url}/corrupt"), None, None, None).unwrap());
    let requests_before_corrupt_chunk = rpc.2.load(std::sync::atomic::Ordering::Relaxed);
    assert!(Box::pin(wallet.prepare_historical_batch(3, false, true, None)).await.unwrap().is_none());
    assert_eq!(wallet.db.read().await.get_block_hash(BIRTHDAY).unwrap(), None);
    assert_eq!(rpc.2.load(std::sync::atomic::Ordering::Relaxed), requests_before_corrupt_chunk);

    if version == 2 {
        wallet.compact_block_cdn = Some(CompactBlockCdnConfig::new(format!("{base_url}/corrupt"), None, None, None).unwrap());
        Box::pin(wallet.prepare_historical_batch(2, false, true, None))
            .await
            .unwrap()
            .expect("the first batch can commit while prefetching a corrupt successor");
        assert_eq!(wallet.db.read().await.get_block_hash(BIRTHDAY + 1).unwrap(), Some(BlockHash([2; 32])));
        assert!(Box::pin(wallet.prepare_historical_batch(2, false, true, None)).await.unwrap().is_none());
        assert_eq!(wallet.db.read().await.get_block_hash(BIRTHDAY + 2).unwrap(), None);
        assert_eq!(rpc.2.load(std::sync::atomic::Ordering::Relaxed), requests_before_corrupt_chunk);
    }
}

fn shielded_history_key(network: &Network, seed_byte: u8) -> UnifiedFullViewingKey {
    let key = UnifiedSpendingKey::from_seed(network, &[seed_byte; 32], zip32::AccountId::ZERO)
        .unwrap()
        .to_unified_full_viewing_key();
    let (network_type, revision, key) = Ufvk::decode(&key.encode(network).unwrap()).unwrap();
    let shielded_items = key.items().into_iter()
        .filter(|item| matches!(item, Fvk::Sapling(_) | Fvk::Orchard(_)))
        .map(Uitem::Data)
        .collect();
    let encoded = Ufvk::try_from_items(revision, shielded_items).unwrap().encode(&network_type);
    UnifiedFullViewingKey::decode(network, &encoded).unwrap()
}

fn import_shielded_history_account(db: &mut MemoryWalletDb<Network>, network: &Network, seed_byte: u8) -> <MemoryWalletDb<Network> as WalletRead>::AccountId {
    db.import_account_ufvk(
        "synthetic shielded history test",
        &shielded_history_key(network, seed_byte),
        &AccountBirthday::from_parts(ChainState::empty(BIRTHDAY - 1, BlockHash([0; 32])), None),
        AccountPurpose::ViewOnly,
        None,
    ).unwrap().id()
}

async fn shielded_history_fixture() -> (Wallet<MemoryWalletDb<Network>, HistoryRpc>, <MemoryWalletDb<Network> as WalletRead>::AccountId) {
    let (wallet, _, _) = fixture();
    let mut db = MemoryWalletDb::new(wallet.network, 100);
    let account = import_shielded_history_account(&mut db, &wallet.network, 42);
    db.update_chain_tip(TIP).unwrap();
    *wallet.db.write().await = db;
    (wallet, account)
}

#[cfg(not(target_arch = "wasm32"))]
async fn check_account_history_cdn_v3_and_fallback() {
    use crate::compact_block_source::CompactBlockCdnConfig;

    for corrupt in [false, true] {
        let (mut wallet, _, _) = fixture();
        let rpc = HistoryRpc::default();
        wallet.client = super::CompactTxStreamerClient::new(rpc.clone());
        let birthday = BIRTHDAY + 4;
        let checkpoint = birthday - 1;
        let anchor_for = |height: BlockHeight| empty_range_anchor(height, (height - BIRTHDAY + 1) as u8);
        let blocks_for = |range: std::ops::Range<u32>| range.map(|offset| empty_range_block(BIRTHDAY + offset, offset as u8 + 1, offset as u8)).collect();
        let mut db = MemoryWalletDb::new(wallet.network, 100);
        let account = db.import_account_ufvk(
            "synthetic checkpoint account",
            &shielded_history_key(&wallet.network, 42),
            &AccountBirthday::from_parts(ChainState::empty(checkpoint, BlockHash([4; 32])), None),
            AccountPurpose::ViewOnly,
            None,
        ).unwrap().id();
        db.update_chain_tip(TIP).unwrap();
        *wallet.db.write().await = db;
        rpc.reply("/GetTreeState", vec![anchor_for(checkpoint)]);
        rpc.reply("/GetBlockRange", blocks_for(4..TIP - BIRTHDAY + 1));
        wallet.rescan_range(birthday, TIP + 1).await.unwrap();

        let dataset = if corrupt { "v3/corrupt" } else { "v3" };
        wallet.compact_block_cdn = Some(CompactBlockCdnConfig::new(
            format!("https://history.fixture.invalid/compact-blocks/{dataset}"), None, None, None,
        ).unwrap());
        if corrupt {
            rpc.reply("/GetTreeState", vec![anchor_for(BIRTHDAY)]);
            rpc.reply_exact_block_range(BIRTHDAY + 1, birthday, blocks_for(1..4));
        }
        let requests = rpc.2.load(std::sync::atomic::Ordering::Relaxed);
        let result = wallet.extend_account_history_batch(account, BIRTHDAY + 1, birthday).await.unwrap();
        assert_eq!(result.start_height, Some((BIRTHDAY + 1).into()));
        assert_eq!(result.end_height_exclusive, Some((TIP + 1).into()));
        assert_eq!(rpc.2.load(std::sync::atomic::Ordering::Relaxed) - requests, if corrupt { 2 } else { 0 });
        assert!(rpc.0.lock().unwrap().is_empty());
    }
}

#[tokio::test]
async fn account_history_batches_preserve_other_accounts_and_commit_only_verified_prefixes() {
    use super::account_history::AccountHistoryCompatibility::{Compatible, NeedsSync};

    let (mut wallet, selected) = shielded_history_fixture().await;
    let rpc = HistoryRpc::default();
    wallet.client = super::CompactTxStreamerClient::new(rpc.clone());
    let other = import_shielded_history_account(&mut *wallet.db.write().await, &wallet.network, 43);
    let receivers = std::collections::BTreeMap::from([(7, String::from("bonsai-fixture"))]);
    wallet.db.write().await.put_bonsai_receivers(selected, receivers.clone()).unwrap();
    assert_eq!(wallet.get_account_history_coverage(selected).await.unwrap().compatibility, NeedsSync);
    assert!(wallet.extend_account_history_batch(selected, BIRTHDAY - 2, BIRTHDAY).await.is_err());

    rpc.reply("/GetTreeState", vec![empty_range_anchor(BIRTHDAY - 1, 0)]);
    let suffix = (0..=(TIP - BIRTHDAY)).map(|offset| {
        let parent = u8::try_from(offset).unwrap();
        empty_range_block(BIRTHDAY + offset, parent + 1, parent)
    }).collect();
    rpc.reply("/GetBlockRange", suffix);
    wallet.rescan_range(BIRTHDAY, TIP + 1).await.unwrap();
    let other_coverage = wallet.get_account_history_coverage(other).await.unwrap();
    assert_eq!(other_coverage.compatibility, Compatible);
    assert!(wallet.extend_account_history_batch(selected, BIRTHDAY - 2, BIRTHDAY - 1).await.is_err());

    rpc.reply("/GetTreeState", vec![empty_range_anchor(BIRTHDAY - 3, 20)]);
    rpc.reply_exact_block_range(BIRTHDAY - 2, BIRTHDAY, vec![empty_range_block(BIRTHDAY - 2, 21, 20), empty_range_block(BIRTHDAY - 1, 0, 21)]);
    let first = wallet.extend_account_history_batch(selected, BIRTHDAY - 2, BIRTHDAY).await.unwrap();
    assert_eq!(first.start_height, Some((BIRTHDAY - 2).into()));
    assert_eq!(first.end_height_exclusive, Some((TIP + 1).into()));

    let before = wallet.db_to_bytes().await.unwrap();
    let earlier_block = empty_range_block(BIRTHDAY - 4, 18, 17);
    let mut invalid = empty_range_block(BIRTHDAY - 3, 20, 18);
    invalid.chain_metadata.as_mut().unwrap().sapling_commitment_tree_size = 1;
    rpc.reply("/GetTreeState", vec![empty_range_anchor(BIRTHDAY - 5, 17)]);
    rpc.reply_exact_block_range(BIRTHDAY - 4, BIRTHDAY - 2, vec![earlier_block.clone(), invalid]);
    assert!(wallet.extend_account_history_batch(selected, BIRTHDAY - 4, BIRTHDAY - 2).await.is_err());
    assert_eq!(wallet.db_to_bytes().await.unwrap(), before);

    rpc.reply("/GetTreeState", vec![empty_range_anchor(BIRTHDAY - 5, 17)]);
    rpc.reply_exact_block_range(BIRTHDAY - 4, BIRTHDAY - 2, vec![earlier_block, empty_range_block(BIRTHDAY - 3, 20, 18)]);
    let second = wallet.extend_account_history_batch(selected, BIRTHDAY - 4, BIRTHDAY - 2).await.unwrap();
    assert_eq!(second.start_height, Some((BIRTHDAY - 4).into()));
    assert_eq!(wallet.get_account_history_coverage(other).await.unwrap(), other_coverage);
    assert!(rpc.0.lock().unwrap().is_empty());

    let bytes = wallet.db_to_bytes().await.unwrap();
    *wallet.db.write().await = MemoryWalletDb::decode_new(bytes.as_slice(), wallet.network, 100).unwrap();
    assert_eq!(wallet.get_account_history_coverage(selected).await.unwrap(), second);
    assert_eq!(wallet.db.read().await.bonsai_receivers(selected).unwrap(), &receivers);
    assert_eq!(wallet.extend_account_history_batch(selected, BIRTHDAY - 2, BIRTHDAY).await.unwrap(), second);
    assert_eq!(wallet.db_to_bytes().await.unwrap(), bytes);
}

#[tokio::test]
async fn account_history_rejects_snapshots_without_spend_index_evidence() {
    use super::account_history::AccountHistoryCompatibility::UnverifiedSpendIndex;

    let (mut wallet, account) = shielded_history_fixture().await;
    let rpc = HistoryRpc::default();
    wallet.client = super::CompactTxStreamerClient::new(rpc.clone());
    let suffix = (0..=(TIP - BIRTHDAY))
        .map(|offset| {
            let parent = u8::try_from(offset).unwrap();
            let mut block = empty_range_block(BIRTHDAY + offset, parent + 1, parent);
            block.chain_metadata = None;
            block
        })
        .collect();
    rpc.reply("/GetTreeState", vec![empty_range_anchor(BIRTHDAY - 1, 0)]);
    rpc.reply("/GetBlockRange", suffix);
    wallet.rescan_range(BIRTHDAY, TIP + 1).await.unwrap();
    assert!(wallet.db.read().await.suggest_scan_ranges().unwrap().is_empty());

    let bytes = wallet.db_to_bytes().await.unwrap();
    *wallet.db.write().await = MemoryWalletDb::decode_new(bytes.as_slice(), wallet.network, 100).unwrap();
    let coverage = wallet.get_account_history_coverage(account).await.unwrap();
    assert_eq!(coverage.compatibility, UnverifiedSpendIndex);
    assert_eq!(coverage.start_height, None);
    assert!(coverage.ranges.is_empty());
    let error = wallet.extend_account_history_batch(account, BIRTHDAY - 1, BIRTHDAY).await.unwrap_err();
    assert!(error.to_string().contains("verified spend index"));
    assert_eq!(wallet.db_to_bytes().await.unwrap(), bytes);
}

const HISTORY_SEED_PHRASE: &str = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";

fn history_evidence_transaction(input: OutPoint, script_sig: Script, recipient: transparent::address::TransparentAddress) -> Transaction {
    TransactionData::from_parts(
        TxVersion::V5,
        BranchId::for_height(&Network::MainNetwork, BIRTHDAY - 1),
        0,
        BIRTHDAY - 1,
        Some(Bundle::from_legacy_parts(
            vec![TxIn::from_parts(input, script_sig, u32::MAX)],
            vec![TxOut::new(Zatoshis::const_from_u64(70_000), recipient.script().into())],
            Authorized,
        )),
        None, None, None,
    ).unwrap().freeze().unwrap()
}

fn history_evidence_block(recipient: transparent::address::TransparentAddress, spend: Option<Transaction>, parent: u8) -> (CompactBlock, Vec<u8>) {
    use sha2::{Digest, Sha256};

    let height = BIRTHDAY - 1;
    let mut script = vec![3];
    script.extend_from_slice(&u32::from(height).to_le_bytes()[..3]);
    let coinbase = history_evidence_transaction(OutPoint::NULL, Script(zcash_script::script::Code(script)), recipient);
    let merkle_root = if let Some(spend) = &spend {
        let leaf_pair = [coinbase.txid().as_ref().as_slice(), spend.txid().as_ref().as_slice()].concat();
        Sha256::digest(Sha256::digest(leaf_pair)).into()
    } else {
        *coinbase.txid().as_ref()
    };
    let header = BlockHeaderData {
        version: 4,
        prev_block: BlockHash([parent; 32]),
        merkle_root,
        final_sapling_root: [0; 32],
        time: 0,
        bits: 0,
        nonce: [0; 32],
        solution: vec![],
    }.freeze().unwrap();
    let mut raw = Vec::new();
    header.write(&mut raw).unwrap();
    raw.push(if spend.is_some() { 2 } else { 1 });
    coinbase.write(&mut raw).unwrap();
    if let Some(spend) = spend {
        spend.write(&mut raw).unwrap();
    }
    let mut compact = empty_range_block(height, 0, 20);
    compact.hash = header.hash().0.to_vec();
    (compact, raw)
}

async fn unified_history_suffix(prefix: &CompactBlock) -> (Wallet<MemoryWalletDb<Network>, HistoryRpc>, HistoryRpc, <MemoryWalletDb<Network> as WalletRead>::AccountId) {
    let (mut wallet, _, _) = fixture();
    *wallet.db.write().await = MemoryWalletDb::new(wallet.network, 100);
    let rpc = HistoryRpc::default();
    wallet.client = super::CompactTxStreamerClient::new(rpc.clone());
    let mut anchor = empty_range_anchor(BIRTHDAY - 1, 0);
    anchor.hash = prefix.hash().to_string();
    rpc.reply("/GetTreeState", vec![anchor.clone()]);
    let account = wallet.create_account("synthetic unified history", HISTORY_SEED_PHRASE, "", 0, Some(BIRTHDAY.into()), None).await.unwrap();
    wallet.db.write().await.update_chain_tip(TIP).unwrap();
    let suffix = (0..=(TIP - BIRTHDAY)).map(|offset| {
        let parent = u8::try_from(offset).unwrap();
        let mut block = empty_range_block(BIRTHDAY + offset, parent + 1, parent);
        if offset == 0 {
            block.prev_hash = prefix.hash.clone();
        }
        block
    }).collect();
    rpc.reply("/GetTreeState", vec![anchor]);
    rpc.reply("/GetBlockRange", suffix);
    wallet.rescan_range(BIRTHDAY, TIP + 1).await.unwrap();
    (wallet, rpc, account)
}

fn unified_prefix_reply(rpc: &HistoryRpc, prefix: &CompactBlock) {
    rpc.reply("/GetTreeState", vec![empty_range_anchor(BIRTHDAY - 2, 20)]);
    rpc.reply_exact_block_range(BIRTHDAY - 1, BIRTHDAY, vec![prefix.clone()]);
}

#[tokio::test]
async fn account_history_accepts_seed_derived_unified_account_with_verified_empty_transparent_prefix() {
    use super::account_history::AccountHistoryCompatibility::{Compatible, UnverifiedTransparentHistory};

    let unrelated = transparent::address::TransparentAddress::PublicKeyHash([91; 20]);
    let (prefix, raw) = history_evidence_block(unrelated, None, 20);
    let (wallet, rpc, account) = unified_history_suffix(&prefix).await;
    let before = wallet.db_to_bytes().await.unwrap();
    assert_eq!(wallet.get_account_history_coverage(account).await.unwrap().compatibility, Compatible);
    let refusal = wallet.extend_account_history_batch(account, BIRTHDAY - 1, BIRTHDAY).await.unwrap();
    assert_eq!(refusal.compatibility, UnverifiedTransparentHistory);
    assert_eq!(wallet.db_to_bytes().await.unwrap(), before);

    unified_prefix_reply(&rpc, &prefix);
    let transient = wallet.extend_account_history_batch_with_evidence(account, BIRTHDAY - 1, BIRTHDAY,
        Some(async |_| Err(crate::Error::Grpc(tonic::Status::unavailable("synthetic outage"))))).await;
    assert!(matches!(transient, Err(crate::Error::Grpc(status)) if status.code() == tonic::Code::Unavailable));
    assert_eq!(wallet.db_to_bytes().await.unwrap(), before);

    unified_prefix_reply(&rpc, &prefix);
    let absent = wallet.extend_account_history_batch_with_evidence(account, BIRTHDAY - 1, BIRTHDAY, Some(async |_| Ok(None))).await.unwrap();
    assert_eq!(absent, refusal);
    assert_eq!(wallet.db_to_bytes().await.unwrap(), before);

    unified_prefix_reply(&rpc, &prefix);
    let result = wallet.extend_account_history_batch_with_evidence(account, BIRTHDAY - 1, BIRTHDAY, Some(async |request| {
        assert_eq!(request, AccountHistoryEvidenceRequest::Block { height: (BIRTHDAY - 1).into() });
        Ok(Some(raw.clone()))
    })).await.unwrap();
    assert_eq!(result.compatibility, Compatible);
    assert_eq!(result.birthday_height, u32::from(BIRTHDAY - 1));
    assert_eq!(result.end_height_exclusive, Some((TIP + 1).into()));
    assert_eq!(wallet.extend_account_history_batch(account, BIRTHDAY - 1, BIRTHDAY).await.unwrap(), result);
    assert!(rpc.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn account_history_rejects_staged_scan_when_chain_or_transparent_receivers_change() {
    for rewind in [false, true] {
        let unrelated = transparent::address::TransparentAddress::PublicKeyHash([91; 20]);
        let (prefix, raw) = history_evidence_block(unrelated, None, 20);
        let (wallet, rpc, account) = unified_history_suffix(&prefix).await;
        unified_prefix_reply(&rpc, &prefix);

        let evidence = tokio::sync::Notify::new();
        let mut batch = Box::pin(wallet.extend_account_history_batch_with_evidence(account, BIRTHDAY - 1, BIRTHDAY, Some(async |request| {
            assert_eq!(request, AccountHistoryEvidenceRequest::Block { height: (BIRTHDAY - 1).into() });
            evidence.notified().await;
            Ok(Some(raw.clone()))
        })));
        assert!(poll!(&mut batch).is_pending());
        assert!(rpc.0.lock().unwrap().is_empty());
        let expected = {
            let mut db = wallet.db.try_write().expect("pending evidence must release the wallet database");
            if rewind {
                rewind_and_restore_tip(&mut db);
            } else {
                db.get_next_available_address(account, zcash_keys::keys::UnifiedAddressRequest::ALLOW_ALL).unwrap().unwrap();
            }
            bytes(&db)
        };
        evidence.notify_one();
        assert!(matches!(batch.await, Err(crate::Error::HistoryQueryStale)));
        assert_eq!(wallet.db_to_bytes().await.unwrap(), expected);
    }
}

#[tokio::test]
async fn account_history_refuses_discovery_receipts_and_spends_of_outpoints_before_the_prefix() {
    use super::account_history::AccountHistoryCompatibility::UnverifiedTransparentHistory;
    let (key, _) = super::fund_core::usk_from_seed_str(HISTORY_SEED_PHRASE, "", 0, &Network::MainNetwork).unwrap();
    let key = key.to_unified_full_viewing_key();
    let gap_receiver = key.p2pkh().unwrap().derive_internal_ivk().unwrap().derive_address(NonHardenedChildIndex::from_index(4).unwrap()).unwrap();
    let unrelated = transparent::address::TransparentAddress::PublicKeyHash([91; 20]);
    let parent = history_evidence_transaction(OutPoint::new([7; 32], 0), Script::default(), gap_receiver);
    let mut parent_bytes = Vec::new();
    parent.write(&mut parent_bytes).unwrap();
    let spend = history_evidence_transaction(OutPoint::new(*parent.txid().as_ref(), 0), Script::default(), unrelated);
    for (prefix, raw) in [history_evidence_block(gap_receiver, None, 20), history_evidence_block(unrelated, Some(spend), 20)] {
        let (wallet, rpc, account) = unified_history_suffix(&prefix).await;
        let before = wallet.db_to_bytes().await.unwrap();
        unified_prefix_reply(&rpc, &prefix);
        let result = wallet.extend_account_history_batch_with_evidence(account, BIRTHDAY - 1, BIRTHDAY, Some(async |request| {
            match request {
                AccountHistoryEvidenceRequest::Block { height } => {
                    assert_eq!(height, u32::from(BIRTHDAY - 1));
                    Ok(Some(raw.clone()))
                }
                AccountHistoryEvidenceRequest::Transaction { tx_id } => {
                    assert_eq!(tx_id, parent.txid().as_hex());
                    Ok(Some(parent_bytes.clone()))
                }
            }
        })).await.unwrap();
        assert_eq!(result.compatibility, UnverifiedTransparentHistory);
        assert_eq!(result.birthday_height, u32::from(BIRTHDAY));
        assert_eq!(wallet.db_to_bytes().await.unwrap(), before);
    }
}

#[tokio::test]
async fn restores_and_scans_from_sapling_activation() {
    for network in [Network::MainNetwork, Network::TestNetwork] {
        let activation = network.activation_height(NetworkUpgrade::Sapling).unwrap();
        let rpc = HistoryRpc::default();
        let wallet = Wallet::new(MemoryWalletDb::new(network, 100), rpc.clone(), network).unwrap();
        let ufvk = UnifiedSpendingKey::from_seed(&network, &[42; 32], zip32::AccountId::ZERO)
            .unwrap()
            .to_unified_full_viewing_key();
        let block = empty_range_block(activation, 2, 1);

        rpc.reply("/GetBlock", vec![block.clone()]);
        wallet
            .import_account_ufvk("activation test", &ufvk, Some(activation.into()), AccountPurpose::ViewOnly, None)
            .await
            .unwrap();
        {
            let mut db = wallet.db.write().await;
            assert_eq!(db.get_wallet_birthday().unwrap(), Some(activation));
            db.update_chain_tip(activation).unwrap();
        }

        rpc.reply("/GetBlock", vec![block.clone()]);
        rpc.reply("/GetBlockRange", vec![block]);
        wallet.rescan_range(activation, activation + 1).await.unwrap();

        assert_eq!(wallet.db.read().await.block_fully_scanned().unwrap().unwrap().block_height(), activation);
        assert!(rpc.0.lock().unwrap().is_empty());
    }
}

#[cfg(feature = "bonsai")]
#[tokio::test]
async fn bonsai_status_follows_network_activation_and_pq_service() {
    check_bonsai_status(Network::MainNetwork, "main").await;
    check_bonsai_status(Network::TestNetwork, "test").await;
}

#[cfg(feature = "bonsai")]
#[tokio::test]
async fn ironwood_payment_uses_only_retained_checkpoints_on_the_verified_chain() {
    use incrementalmerkletree::frontier::Frontier;
    use zcash_client_backend::data_api::chain::{BlockCache, scan_cached_blocks};

    let network = Network::TestNetwork;
    let start = super::nu8_activation_height(network).unwrap();
    let mut tree = Frontier::empty();
    tree.append(orchard::tree::MerkleHashOrchard::from_bytes(&[42; 32]).unwrap());
    let expected = tree.root().to_bytes();
    let chain = ChainState::new(start, BlockHash([1; 32]), Frontier::empty(), Frontier::empty(), tree);
    let birthday = AccountBirthday::from_parts(chain.clone(), None);
    let mut db = MemoryWalletDb::new(network, super::PRUNING_DEPTH);
    let ufvk = UnifiedSpendingKey::from_seed(&network, &[42; 32], zip32::AccountId::ZERO)
        .unwrap()
        .to_unified_full_viewing_key();
    db.import_account_ufvk("anchor", &ufvk, &birthday, AccountPurpose::ViewOnly, None).unwrap();
    db.update_chain_tip(start + 2).unwrap();
    let cache = super::MemBlockCache::new();
    let mut blocks = vec![empty_range_block(start + 1, 2, 1), empty_range_block(start + 2, 3, 2)];
    for block in &mut blocks {
        block.chain_metadata.as_mut().unwrap().ironwood_commitment_tree_size = 1;
    }
    cache.insert(blocks).await.unwrap();
    scan_cached_blocks(&network, &cache, &mut db, start + 1, &chain, 2).unwrap();
    let primary = HistoryRpc::default();
    let backup = HistoryRpc::default();
    let mut wallet = Wallet::new(db, primary.clone(), network).unwrap();
    wallet.set_lightwalletd_options(vec![backup.clone()], Duration::from_secs(1), Duration::from_secs(1), vec![]);
    let ready = |rpc: &HistoryRpc, offset: u8| {
        let height = start + u32::from(offset);
        let info = service::LightdInfo {
            chain_name: "test".into(),
            block_height: height.into(),
            consensus_branch_id: format!("{:08x}", u32::from(BranchId::Nu8)),
            pq_transparent_support: true,
            ..Default::default()
        };
        rpc.reply("/GetLightdInfo", vec![info]);
        rpc.reply("/GetBlock", vec![empty_range_block(height, offset + 1, offset)]);
        rpc.reply("/GetAddressUtxos", vec![service::GetAddressUtxosReplyList::default()]);
        rpc.reply::<service::RawTransaction>("/GetTaddressTransactions", vec![]);
    };
    ready(&primary, 1);
    ready(&backup, 2);
    let height = wallet.with_bonsai_scanned_read(true, async |_, height| Ok(height)).await.unwrap();
    assert_eq!(height, u32::from(start + 2));

    ready(&backup, 1);
    backup.fail::<service::GetAddressUtxosReplyList>("/GetAddressUtxos", tonic::Status::deadline_exceeded("timeout"));
    ready(&primary, 1);
    primary.reply("/GetAddressUtxos", vec![service::GetAddressUtxosReplyList::default()]);
    let height = wallet
        .with_bonsai_scanned_read(true, async |mut client, height| {
            client.get_address_utxos(service::GetAddressUtxosArg::default()).await?;
            Ok(height)
        })
        .await
        .unwrap();
    assert_eq!(height, u32::from(start + 1));
    assert!(backup.0.lock().unwrap().is_empty());
    assert!(primary.0.lock().unwrap().is_empty());

    wallet.db.write().await.update_chain_tip(start + 3).unwrap();
    ready(&primary, 1);
    ready(&backup, 1);
    let result = wallet.with_bonsai_scanned_read(true, async |_, height| Ok(height)).await;
    assert!(matches!(result, Err(super::Error::IronwoodAnchorUnavailable)));

    let anchor = async |height, hash: u8| wallet.bonsai_ironwood_anchor(height, &hex::encode([hash; 32])).await;
    assert_eq!(anchor(start + 1, 2).await.unwrap().to_bytes(), expected);
    assert!(matches!(anchor(start + 1, 99).await, Err(super::Error::BonsaiQuoteChanged)));
    let truncate = async |height| {
        let mut db = wallet.db.write().await;
        assert_eq!(db.with_ironwood_tree_mut(|tree| tree.truncate_to_checkpoint(&height)).unwrap(), Some(true));
    };
    truncate(start + 1).await;
    assert_eq!(anchor(start + 2, 3).await.unwrap().to_bytes(), expected);
    truncate(start).await;
    assert!(matches!(anchor(start + 2, 3).await, Err(super::Error::IronwoodAnchorUnavailable)));
}

#[cfg(feature = "bonsai")]
async fn check_bonsai_status(network: Network, chain_name: &str) {
    use super::BonsaiStatus;
    use zcash_client_backend::data_api::chain::BlockCache;

    let activation = match network {
        Network::TestNetwork => BlockHeight::from_u32(4_726_000),
        Network::MainNetwork => BlockHeight::from_u32(3_685_000),
    };
    let primary = HistoryRpc::default();
    let mut wallet = Wallet::new(MemoryWalletDb::new(network, 100), primary.clone(), network).unwrap();
    let ufvk = UnifiedSpendingKey::from_seed(&network, &[42; 32], zip32::AccountId::ZERO)
        .unwrap()
        .to_unified_full_viewing_key();
    let before = empty_range_block(activation - 1, 2, 1);
    let after = empty_range_block(activation, 3, 2);
    primary.reply(
        "/GetTreeState",
        vec![service::TreeState {
            network: chain_name.into(),
            ..empty_range_anchor(activation - 2, 1)
        }],
    );
    wallet
        .import_account_ufvk("activation test", &ufvk, Some((activation - 1).into()), AccountPurpose::ViewOnly, None)
        .await
        .unwrap();
    wallet.db.write().await.update_chain_tip(activation - 1).unwrap();

    let info = |height: BlockHeight, branch, pq| service::LightdInfo {
        chain_name: chain_name.into(),
        block_height: height.into(),
        consensus_branch_id: format!("{:08x}", u32::from(branch)),
        upgrade_name: if branch == BranchId::Nu8 { "" } else { "NU8" }.into(),
        upgrade_height: activation.into(),
        pq_transparent_support: pq,
        ..Default::default()
    };
    assert_eq!(wallet.bonsai_status().await, BonsaiStatus::Inactive);

    // The account exists but no blocks have been scanned yet.
    primary.reply("/GetLightdInfo", vec![info(activation - 1, BranchId::Nu7, true)]);
    assert!(matches!(wallet.bonsai_receive_height(0).await, Err(super::Error::BonsaiInactive)));
    for (pq, matches) in [(true, false), (false, true), (true, true)] {
        primary.reply("/GetLightdInfo", vec![info(activation, BranchId::Nu8, pq)]);
        primary.reply("/GetBlock", vec![after.clone()]);
        let checkpoint = if matches { after.clone() } else { empty_range_block(activation, 99, 2) };
        if pq {
            primary.reply("/GetAddressUtxos", vec![service::GetAddressUtxosReplyList::default()]);
            primary.reply::<service::RawTransaction>("/GetTaddressTransactions", vec![]);
        }
        primary.reply("/GetBlock", vec![checkpoint]);
        let result = wallet.bonsai_receive_height(0).await;
        if !matches {
            assert!(matches!(result, Err(super::Error::BonsaiActivationUnknown)));
        } else if !pq {
            assert!(matches!(result, Err(super::Error::BonsaiPqUnavailable)));
        } else {
            assert_eq!(result.unwrap(), activation);
        }
    }
    assert!(wallet.bonsai_checkpoint.lock().unwrap().is_none());
    assert!(matches!(wallet.bonsai_receive_height(1).await, Err(super::Error::BonsaiInactive)));

    {
        let mut db = wallet.db.write().await;
        db.update_chain_tip(activation).unwrap();
        let cache = super::MemBlockCache::new();
        cache.insert(vec![before, after.clone()]).await.unwrap();
        let anchor = ChainState::empty(activation - 2, BlockHash([1; 32]));
        zcash_client_backend::data_api::chain::scan_cached_blocks(&network, &cache, &mut *db, activation - 1, &anchor, 2).unwrap();
    }
    let mut wrong_network = info(activation, BranchId::Nu8, true);
    wrong_network.chain_name = match network {
        Network::MainNetwork => "test",
        Network::TestNetwork => "main",
    }
    .into();
    primary.reply("/GetLightdInfo", vec![wrong_network.clone()]);
    assert_eq!(wallet.bonsai_status().await, BonsaiStatus::Unknown);
    primary.reply("/GetLightdInfo", vec![info(activation - 1, BranchId::Nu7, true)]);
    assert_eq!(wallet.bonsai_status().await, BonsaiStatus::Unknown);

    for (lead, pq, matches, expected) in [
        (0, true, true, BonsaiStatus::Ready(activation)),
        (5, true, true, BonsaiStatus::Ready(activation)),
        (0, false, true, BonsaiStatus::PqUnavailable),
        (0, true, false, BonsaiStatus::Unknown),
        (1, true, true, BonsaiStatus::Ready(activation)),
        (1, true, false, BonsaiStatus::Unknown),
        (1, false, true, BonsaiStatus::PqUnavailable),
    ] {
        let primary_info = info(activation + lead, BranchId::Nu8, pq);
        primary.reply("/GetLightdInfo", vec![primary_info]);
        let checkpoint = if matches { after.clone() } else { empty_range_block(activation, 99, 2) };
        primary.reply("/GetBlock", vec![checkpoint]);
        if matches && pq {
            primary.reply("/GetAddressUtxos", vec![service::GetAddressUtxosReplyList::default()]);
            primary.reply::<service::RawTransaction>("/GetTaddressTransactions", vec![]);
        }
        assert_eq!(wallet.bonsai_status().await, expected);
    }
    let secondary = HistoryRpc::default();
    let fork = HistoryRpc::default();
    let backup = HistoryRpc::default();
    wallet.set_lightwalletd_options(
        vec![secondary.clone(), fork.clone(), backup.clone()],
        Duration::from_secs(1),
        Duration::from_secs(1),
        vec![],
    );
    primary.reply("/GetLightdInfo", vec![info(activation, BranchId::Nu8, false)]);
    primary.reply("/GetBlock", vec![after.clone()]);
    secondary.reply("/GetLightdInfo", vec![wrong_network]);
    fork.reply("/GetLightdInfo", vec![info(activation, BranchId::Nu8, true)]);
    fork.reply("/GetBlock", vec![empty_range_block(activation, 99, 2)]);
    let ready = |rpc: &HistoryRpc| {
        rpc.reply("/GetLightdInfo", vec![info(activation, BranchId::Nu8, true)]);
        rpc.reply("/GetBlock", vec![after.clone()]);
        rpc.reply("/GetAddressUtxos", vec![service::GetAddressUtxosReplyList::default()]);
        rpc.reply::<service::RawTransaction>("/GetTaddressTransactions", vec![]);
    };
    ready(&backup);
    assert_eq!(wallet.bonsai_status().await, BonsaiStatus::Ready(activation));
    assert!(secondary.0.lock().unwrap().is_empty());
    assert!(fork.0.lock().unwrap().is_empty());
    assert!(backup.0.lock().unwrap().is_empty());

    ready(&backup);
    backup.fail::<service::GetAddressUtxosReplyList>("/GetAddressUtxos", tonic::Status::deadline_exceeded("UTXO read timed out"));
    ready(&primary);
    primary.reply("/GetAddressUtxos", vec![service::GetAddressUtxosReplyList::default()]);
    let read = async || {
        wallet
            .with_bonsai_read(async |mut client, height| {
                client.get_address_utxos(service::GetAddressUtxosArg::default()).await?;
                Ok(height)
            })
            .await
    };
    assert_eq!(read().await.unwrap(), u32::from(activation));
    assert!(backup.0.lock().unwrap().is_empty());
    assert!(primary.0.lock().unwrap().is_empty());

    ready(&primary);
    let result = wallet.with_bonsai_read(async |_, _| Err::<(), _>(super::Error::BonsaiQuoteChanged)).await;
    assert!(matches!(result, Err(super::Error::BonsaiQuoteChanged)));
    assert!(primary.0.lock().unwrap().is_empty());

    ready(&primary);
    let result = wallet
        .with_bonsai_read(async |_, _| Err::<(), _>(tonic::Status::internal("invalid response").into()))
        .await;
    assert!(matches!(result, Err(super::Error::Grpc(status)) if status.code() == tonic::Code::Internal));

    ready(&primary);
    primary.reply::<service::GetAddressUtxosReplyList>("/GetAddressUtxos", vec![]);
    ready(&secondary);
    secondary.reply("/GetAddressUtxos", vec![service::GetAddressUtxosReplyList::default()]);
    assert_eq!(read().await.unwrap(), u32::from(activation));
    assert!(secondary.0.lock().unwrap().is_empty());
}

#[tokio::test]
async fn account_history_refuses_raw_parent_hash_inconsistent_with_compact_anchor() {
    let unrelated = transparent::address::TransparentAddress::PublicKeyHash([91; 20]);
    let (prefix, raw) = history_evidence_block(unrelated, None, 21);
    let (wallet, rpc, account) = unified_history_suffix(&prefix).await;
    let before = wallet.db_to_bytes().await.unwrap();
    unified_prefix_reply(&rpc, &prefix);
    let result = wallet.extend_account_history_batch_with_evidence(account, BIRTHDAY - 1, BIRTHDAY, Some(async |request| {
        assert_eq!(request, AccountHistoryEvidenceRequest::Block { height: (BIRTHDAY - 1).into() });
        Ok(Some(raw.clone()))
    })).await.unwrap();
    assert_eq!(result.compatibility, super::account_history::AccountHistoryCompatibility::UnverifiedTransparentHistory);
    assert_eq!(result.birthday_height, u32::from(BIRTHDAY));
    assert_eq!(wallet.db_to_bytes().await.unwrap(), before);
}

#[tokio::test]
async fn range_sync_commits_only_complete_ranges_and_skips_covered_blocks() {
    let (mut wallet, _, _) = fixture();
    let rpc = HistoryRpc::default();
    wallet.client = super::CompactTxStreamerClient::new(rpc.clone());

    let middle = empty_range_block(BIRTHDAY + 1, 2, 1);
    rpc.reply("/GetTreeState", vec![empty_range_anchor(BIRTHDAY, 1)]);
    rpc.reply("/GetBlockRange", vec![middle.clone()]);
    wallet.rescan_range(BIRTHDAY + 1, BIRTHDAY + 2).await.unwrap();
    let before = wallet.db_to_bytes().await.unwrap();

    let first = empty_range_block(BIRTHDAY, 1, 0);
    rpc.reply("/GetTreeState", vec![empty_range_anchor(BIRTHDAY - 1, 0)]);
    rpc.reply("/GetBlockRange", vec![first.clone(), middle.clone()]);
    rpc.reply("/GetTreeState", vec![empty_range_anchor(BIRTHDAY + 1, 2)]);
    rpc.reply("/GetBlockRange", Vec::<CompactBlock>::new());

    wallet
        .rescan_range(BIRTHDAY, BIRTHDAY + 3)
        .await
        .expect_err("a short download must fail the range sync");
    assert_eq!(wallet.db_to_bytes().await.unwrap(), before);

    // Full downloads can still fail during scanning. The first gap must stay uncommitted.
    let mut inconsistent = empty_range_block(BIRTHDAY + 2, 3, 2);
    inconsistent.chain_metadata.as_mut().unwrap().sapling_commitment_tree_size = 1;
    rpc.reply("/GetTreeState", vec![empty_range_anchor(BIRTHDAY - 1, 0)]);
    rpc.reply("/GetBlockRange", vec![first.clone(), middle.clone()]);
    rpc.reply("/GetTreeState", vec![empty_range_anchor(BIRTHDAY + 1, 2)]);
    rpc.reply("/GetBlockRange", vec![inconsistent]);
    let error = wallet.rescan_range(BIRTHDAY, BIRTHDAY + 3).await.expect_err("scan must fail");
    assert!(error.to_string().contains("Sapling note commitment tree size"), "{error}");
    assert_eq!(wallet.db_to_bytes().await.unwrap(), before);

    rpc.reply("/GetTreeState", vec![empty_range_anchor(BIRTHDAY - 1, 0)]);
    rpc.reply("/GetBlockRange", vec![first, middle]);
    rpc.reply("/GetTreeState", vec![empty_range_anchor(BIRTHDAY + 1, 2)]);
    rpc.reply("/GetBlockRange", vec![empty_range_block(BIRTHDAY + 2, 3, 2)]);
    wallet.rescan_range(BIRTHDAY, BIRTHDAY + 3).await.unwrap();
    let after = wallet.db_to_bytes().await.unwrap();
    {
        let db = wallet.db.read().await;
        assert_eq!(db.block_fully_scanned().unwrap().unwrap().block_height(), BIRTHDAY + 2);
        assert!(db.block_metadata(BIRTHDAY + 3).unwrap().is_none());
    }

    // The mock rejects any further range RPC.
    wallet.rescan_range(BIRTHDAY, BIRTHDAY + 3).await.unwrap();
    assert_eq!(wallet.db_to_bytes().await.unwrap(), after);
}

/// A wallet that cannot say what the range means refuses the call instead of putting itself in a
/// state its readers do not expect.
#[tokio::test]
async fn rescan_range_needs_an_account_and_a_chain_tip() {
    // No account at all: there is no birthday to clamp to.
    let empty = MemoryWalletDb::<Network>::new(Network::MainNetwork, 100);
    let no_birthday = Wallet {
        db: Arc::new(tokio::sync::RwLock::new(empty)),
        sync_lock: Default::default(),
        client: super::CompactTxStreamerClient::new(HistoryRpc::default()),
        lightwalletd_fallback: None,
        #[cfg(feature = "bonsai")]
        bonsai_checkpoint: Default::default(),
        lightwalletd_timeouts: None,
        transparent_history_concurrency: crate::wallet::DEFAULT_TRANSPARENT_HISTORY_CONCURRENCY,
        transparent_history_mode: Default::default(),
        transparent_history_lock: Default::default(),
        zero_indexer_clients: vec![],
        zero_indexer_send_timeout: super::DEFAULT_ZERO_INDEXER_SEND_TIMEOUT,
        network: Network::MainNetwork,
        confirmations_policy: zcash_client_backend::data_api::wallet::ConfirmationsPolicy::default(),
        compact_block_cdn: None,
        target_note_count: 4,
        min_split_output_value: 10_000_000,
        enhancement_failures: Default::default(),
        request_cycles: Default::default(),
    };
    assert!(
        no_birthday.rescan_range(BIRTHDAY, BIRTHDAY + 10).await.is_err(),
        "a wallet without an account cannot re-scan"
    );

    // An account, but nothing scanned yet: there is no chain to read against.
    let network = Network::MainNetwork;
    let ufvk = UnifiedSpendingKey::from_seed(&network, &[42; 32], zip32::AccountId::ZERO)
        .unwrap()
        .to_unified_full_viewing_key();
    let mut unsynced = MemoryWalletDb::<Network>::new(network, 100);
    unsynced
        .import_account_ufvk(
            "rescan",
            &ufvk,
            &AccountBirthday::from_parts(ChainState::empty(BIRTHDAY - 1, BlockHash([0; 32])), None),
            AccountPurpose::ViewOnly,
            None,
        )
        .unwrap();
    let no_tip = Wallet {
        db: Arc::new(tokio::sync::RwLock::new(unsynced)),
        sync_lock: Default::default(),
        client: super::CompactTxStreamerClient::new(HistoryRpc::default()),
        lightwalletd_fallback: None,
        #[cfg(feature = "bonsai")]
        bonsai_checkpoint: Default::default(),
        lightwalletd_timeouts: None,
        transparent_history_concurrency: crate::wallet::DEFAULT_TRANSPARENT_HISTORY_CONCURRENCY,
        transparent_history_mode: Default::default(),
        transparent_history_lock: Default::default(),
        zero_indexer_clients: vec![],
        zero_indexer_send_timeout: super::DEFAULT_ZERO_INDEXER_SEND_TIMEOUT,
        network,
        confirmations_policy: zcash_client_backend::data_api::wallet::ConfirmationsPolicy::default(),
        compact_block_cdn: None,
        target_note_count: 4,
        min_split_output_value: 10_000_000,
        enhancement_failures: Default::default(),
        request_cycles: Default::default(),
    };
    // Importing an account records a scan range, so the tip is its birthday; the window then
    // clamps to nothing and the call is a no-op rather than an error.
    assert!(
        no_tip.rescan_range(BIRTHDAY, BIRTHDAY + 10).await.is_ok(),
        "a window that the wallet has not reached yet is simply empty"
    );
    assert!(
        no_tip
            .db
            .try_read()
            .unwrap()
            .suggest_scan_ranges()
            .unwrap()
            .iter()
            .all(|range| range.priority() != zcash_client_backend::data_api::scanning::ScanPriority::Historic),
        "and it must not leave a historic entry behind"
    );
}

/// The requested window is clamped to what the wallet can scan, and a window that survives that
/// clamping as nothing queues nothing.
#[tokio::test]
async fn rescan_range_is_clamped_to_the_wallet() {
    let (wallet, _, _) = fixture();
    let ranges = |wallet: &Wallet<MemoryWalletDb<Network>, HistoryRpc>| {
        let db = wallet.db.try_read().unwrap();
        db.suggest_scan_ranges()
            .unwrap()
            .into_iter()
            .map(|range| (range.block_range().start, range.block_range().end, range.priority()))
            .collect::<Vec<_>>()
    };
    let before = ranges(&wallet);

    // Above the chain tip, and below the wallet birthday.
    wallet.rescan_range(TIP + 5, TIP + 10).await.unwrap();
    wallet.rescan_range(BlockHeight::from_u32(0), BIRTHDAY).await.unwrap();

    assert_eq!(ranges(&wallet), before, "a window that is empty after clamping queues nothing");
}

/// A history stream that stops answering part-way through must not mark the range as checked:
/// the cursor may only advance over blocks that were actually read.
#[tokio::test]
async fn a_timed_out_history_stream_does_not_advance_the_address_cursor() {
    let (mut wallet, tx, raw) = fixture();
    queue_enhancement_for_fixture(&mut wallet, &tx, Some(TIP)).await;
    wallet.set_zero_indexer_options(vec![], std::time::Duration::from_millis(50));

    let rpc = HistoryRpc::default();
    // The enhancement request for the fixture transaction is answered, leaving the address
    // history as the only work.
    let enhancement = rpc.pending("/GetTransaction");
    // The history stream yields one transaction and then never answers again.
    let history = rpc.pending("/GetTaddressTxids");
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    enhancement.send(Ok(raw.clone())).await.unwrap();
    drop(enhancement);
    history.send(Ok(raw)).await.unwrap();

    let synced = tokio::time::timeout(std::time::Duration::from_secs(5), wallet.process_pending_transaction_requests()).await;
    let result = synced.expect("a stalled history stream must not hold the sync");
    result.expect("a stalled history stream is deferred, not a sync failure");

    assert_eq!(
        first_history_start(&*wallet.db.read().await),
        Some(BIRTHDAY),
        "the unread remainder of the range must stay un-checked"
    );
    drop(history);
}

/// While the transparent history is unfinished the wallet may still believe a spent output is
/// spendable, so it must not fund a transaction from transparent inputs.
#[tokio::test]
async fn an_unfinished_history_refuses_transparent_inputs() {
    let (mut wallet, tx, raw) = fixture();
    queue_enhancement_for_fixture(&mut wallet, &tx, Some(TIP)).await;
    wallet.set_zero_indexer_options(vec![], std::time::Duration::from_millis(50));

    // The history query stalls after one transaction, leaving the range unread.
    let rpc = HistoryRpc::default();
    let enhancement = rpc.pending("/GetTransaction");
    let history = rpc.pending("/GetTaddressTxids");
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    enhancement.send(Ok(raw.clone())).await.unwrap();
    drop(enhancement);
    history.send(Ok(raw)).await.unwrap();
    wallet
        .process_pending_transaction_requests()
        .await
        .expect("a stalled history must not fail the sync");

    let diagnostics = wallet.sync_diagnostics().await.unwrap();
    assert!(diagnostics.transparent_history_incomplete, "a deferred range leaves the history unfinished");

    let pending_address = {
        let db = wallet.db.read().await;
        db.transaction_data_requests()
            .unwrap()
            .into_iter()
            .find_map(|request| match request {
                TransactionDataRequest::TransactionsInvolvingAddress(request) => Some(request.address()),
                _ => None,
            })
            .expect("the fixture has unread address history")
    };
    assert_eq!(
        Some(pending_address),
        tx.transparent_bundle().unwrap().vout()[0].recipient_address(),
        "spentness checks for known funds should start ahead of discovery-only requests"
    );
    // A build that would spend transparent inputs is refused rather than producing a transaction
    // the network would reject.
    {
        let db = wallet.db.read().await;
        assert!(matches!(
            wallet.ensure_transparent_addresses_checked(&*db, &[pending_address]),
            Err(crate::Error::TransparentHistoryIncomplete)
        ));
        // Only the addresses the transaction draws on matter: unread history elsewhere does not
        // block it, and a build with no transparent inputs is never blocked.
        assert!(
            wallet
                .ensure_transparent_addresses_checked(&*db, &[transparent::address::TransparentAddress::PublicKeyHash([9; 20])])
                .is_ok()
        );
        assert!(wallet.ensure_transparent_addresses_checked(&*db, &[]).is_ok());
    }
    // The answer comes from the database, so it is the same for every handle on this wallet.
    let other_handle = wallet.clone();
    {
        let db = other_handle.db.read().await;
        assert!(matches!(
            other_handle.ensure_transparent_addresses_checked(&*db, &[pending_address]),
            Err(crate::Error::TransparentHistoryIncomplete)
        ));
    }
    // ... and it follows a snapshot, which still carries the unread history.
    let snapshot = wallet.db_to_bytes().await.unwrap();
    let restored_db = MemoryWalletDb::<Network>::decode_new(snapshot.as_slice(), wallet.network, 100).unwrap();
    let restored = Wallet {
        db: Arc::new(tokio::sync::RwLock::new(restored_db)),
        sync_lock: Default::default(),
        client: super::CompactTxStreamerClient::new(HistoryRpc::default()),
        lightwalletd_fallback: None,
        #[cfg(feature = "bonsai")]
        bonsai_checkpoint: Default::default(),
        lightwalletd_timeouts: None,
        transparent_history_concurrency: crate::wallet::DEFAULT_TRANSPARENT_HISTORY_CONCURRENCY,
        transparent_history_mode: Default::default(),
        transparent_history_lock: Default::default(),
        zero_indexer_clients: vec![],
        zero_indexer_send_timeout: super::DEFAULT_ZERO_INDEXER_SEND_TIMEOUT,
        network: wallet.network,
        confirmations_policy: zcash_client_backend::data_api::wallet::ConfirmationsPolicy::default(),
        compact_block_cdn: None,
        target_note_count: 4,
        min_split_output_value: 10_000_000,
        enhancement_failures: Default::default(),
        request_cycles: Default::default(),
    };
    assert!(
        restored.sync_diagnostics().await.unwrap().transparent_history_incomplete,
        "a restored wallet must still know its history is unfinished"
    );
    drop(history);

    // Once a pass reads the history to its end, the state clears and transparent inputs are
    // allowed again.
    let rpc = HistoryRpc::default();
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    wallet.process_pending_transaction_requests().await.unwrap();
    assert!(!wallet.sync_diagnostics().await.unwrap().transparent_history_incomplete);
    {
        let db = wallet.db.read().await;
        assert!(
            wallet.ensure_transparent_addresses_checked(&*db, &[pending_address]).is_ok(),
            "a completed history allows its addresses again"
        );
    }
}

/// Asking for one transaction by hand reports that it could not be found, rather than reporting
/// success after settling the request without any data.
#[tokio::test]
async fn manual_enhancement_reports_a_missing_transaction() {
    let (mut wallet, tx, _) = fixture();
    // A recorded but unmined transaction: an answer of "not found" settles its request.
    queue_enhancement_for_fixture(&mut wallet, &tx, None).await;

    let rpc = HistoryRpc::default();
    let sender = rpc.pending("/GetTransaction");
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    sender.send(Err(tonic::Status::not_found("synthetic missing transaction"))).await.unwrap();
    drop(sender);

    assert!(matches!(
        wallet.enhance_transaction(tx.txid()).await,
        Err(crate::Error::TransactionNotFound(id)) if id == tx.txid()
    ));

    // The same answer for a transaction the wallet has never recorded must reach the caller as a
    // named error too, not as a local bookkeeping failure.
    use zcash_primitives::transaction::TxId;
    let unrecorded = TxId::from_bytes([9; 32]);
    let rpc = HistoryRpc::default();
    let sender = rpc.pending("/GetTransaction");
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    sender.send(Err(tonic::Status::not_found("synthetic missing transaction"))).await.unwrap();
    drop(sender);
    assert!(matches!(
        wallet.enhance_transaction(unrecorded).await,
        Err(crate::Error::TransactionNotFound(id)) if id == unrecorded
    ));
}

/// A chain data source that never answers must not hold the request queue: the lookup is bounded,
/// so the sync returns and the request is reported and retried later instead of blocking every
/// send and shield behind it.
#[tokio::test]
async fn unresponsive_transaction_lookup_defers_instead_of_stalling_the_sync() {
    let (mut wallet, tx, _) = fixture();
    queue_enhancement_for_fixture(&mut wallet, &tx, Some(TIP)).await;
    // The lookup deadline is the configured per-endpoint timeout; keep it short for the test.
    wallet.set_zero_indexer_options(vec![], std::time::Duration::from_millis(50));

    let rpc = HistoryRpc::default();
    // A sender that is never written to: the server accepts the call and never answers.
    let stalled = rpc.pending("/GetTransaction");
    wallet.client = super::CompactTxStreamerClient::new(rpc);

    let synced = tokio::time::timeout(std::time::Duration::from_secs(5), wallet.process_pending_transaction_requests()).await;
    let result = synced.expect("a lookup that never answers must not hold the sync");
    result.expect("an unresponsive lookup is deferred, not a sync failure");

    let deferred = wallet
        .sync_diagnostics()
        .await
        .unwrap()
        .deferred_enhancements
        .into_iter()
        .find(|deferred| deferred.txid == tx.txid().as_hex())
        .expect("the transaction whose lookup stalled must be reported");
    assert_eq!(deferred.kind, Some(super::EnhancementFailureKind::Fetch));
    assert_eq!(deferred.attempts, 1);
    drop(stalled);
}

/// A request that keeps failing is retried less and less often, so it cannot cost an attempt on
/// every sync - in particular on the sync that precedes building a transaction. It is never
/// dropped, and the schedule is driven by the attempt count the diagnostics report.
#[tokio::test]
async fn persistently_failing_request_backs_off_without_being_dropped() {
    let (mut wallet, tx, _) = fixture();
    queue_enhancement_for_fixture(&mut wallet, &tx, Some(TIP)).await;

    // Attempts are made on cycles 1 and 2, then spaced out: the window doubles with each further
    // failure, so the request is attempted on cycles 2, 4 and 8 and skipped in between. A skipped
    // cycle has no reply queued, so an unexpected fetch fails the test rather than hanging.
    let expected_attempts = [1u32, 2, 2, 3, 3, 3, 3, 4];
    for (index, expected) in expected_attempts.iter().enumerate() {
        let cycle = index + 1;
        let attempts_before = wallet
            .sync_diagnostics()
            .await
            .unwrap()
            .deferred_enhancements
            .first()
            .map_or(0, |deferred| deferred.attempts);
        if *expected > attempts_before {
            let rpc = HistoryRpc::default();
            let sender = rpc.pending("/GetTransaction");
            wallet.client = super::CompactTxStreamerClient::new(rpc);
            sender
                .send(Ok(service::RawTransaction {
                    data: vec![0x05, 0xff, 0x00],
                    height: u64::from(TIP),
                }))
                .await
                .unwrap();
            drop(sender);
        }
        wallet
            .process_pending_transaction_requests()
            .await
            .unwrap_or_else(|error| panic!("cycle {cycle} must not fail the sync: {error:?}"));

        let attempts = wallet
            .sync_diagnostics()
            .await
            .unwrap()
            .deferred_enhancements
            .first()
            .map_or(0, |deferred| deferred.attempts);
        assert_eq!(attempts, *expected, "cycle {cycle}");
    }

    // Spacing never becomes dropping: the request is still queued and still reported.
    let db = wallet.db.read().await;
    assert!(
        db.transaction_data_requests()
            .unwrap()
            .iter()
            .any(|request| matches!(request, TransactionDataRequest::Enhancement(id) if *id == tx.txid())),
        "a backed-off request must stay queued"
    );
}

/// A transaction the wallet has seen mined must keep that observation when the chain data source
/// does not recognize it: the server's view can lag the block the wallet scanned, and dropping the
/// height would make the transaction and its notes look unmined.
#[tokio::test]
async fn mined_transaction_survives_a_missing_transaction_answer() {
    let (mut wallet, tx, _) = fixture();
    queue_enhancement_for_fixture(&mut wallet, &tx, Some(TIP)).await;

    let rpc = HistoryRpc::default();
    let sender = rpc.pending("/GetTransaction");
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    sender.send(Err(tonic::Status::not_found("synthetic missing transaction"))).await.unwrap();
    drop(sender);
    wallet
        .process_pending_transaction_requests()
        .await
        .expect("a transaction the server cannot provide must not fail the sync");

    {
        let db = wallet.db.read().await;
        assert!(
            db.transaction_data_requests()
                .unwrap()
                .iter()
                .any(|request| matches!(request, TransactionDataRequest::Enhancement(id) if *id == tx.txid())),
            "the request must survive an answer that contradicts the wallet's own observation"
        );
    }
    let diagnostics = wallet.sync_diagnostics().await.unwrap();
    let deferred = diagnostics
        .deferred_enhancements
        .iter()
        .find(|deferred| deferred.txid == tx.txid().as_hex())
        .expect("the retried transaction must be reported");
    assert_eq!(deferred.kind, Some(super::EnhancementFailureKind::Fetch));
    assert_eq!(deferred.attempts, 1);
}

/// A transaction nothing in the wallet vouches for is different: the answer is the answer, and the
/// request ends instead of being retried on every later sync.
#[tokio::test]
async fn unknown_transaction_the_server_cannot_provide_ends_its_request() {
    let (mut wallet, tx, _) = fixture();
    queue_enhancement_for_fixture(&mut wallet, &tx, None).await;

    let rpc = HistoryRpc::default();
    let sender = rpc.pending("/GetTransaction");
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    sender.send(Err(tonic::Status::not_found("synthetic missing transaction"))).await.unwrap();
    drop(sender);
    wallet
        .process_pending_transaction_requests()
        .await
        .expect("a transaction the server cannot provide must not fail the sync");

    let db = wallet.db.read().await;
    assert!(
        !db.transaction_data_requests()
            .unwrap()
            .iter()
            .any(|request| matches!(request, TransactionDataRequest::Enhancement(id) if *id == tx.txid())),
        "the request must not survive an answer that it cannot be provided"
    );
    drop(db);
    assert!(
        wallet.sync_diagnostics().await.unwrap().deferred_enhancements.is_empty(),
        "a resolved request must not stay in the report"
    );
}

/// The failure details are held in memory, but the request itself is persisted: a snapshot
/// restore must still retry it, only losing the "why" until the next attempt.
#[tokio::test]
async fn snapshot_restore_keeps_pending_requests_retryable() {
    let (mut wallet, tx, raw) = fixture();
    queue_enhancement_for_fixture(&mut wallet, &tx, Some(TIP)).await;

    let rpc = HistoryRpc::default();
    let sender = rpc.pending("/GetTransaction");
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    sender
        .send(Ok(service::RawTransaction {
            data: vec![0x05, 0xff, 0x00],
            height: u64::from(TIP),
        }))
        .await
        .unwrap();
    drop(sender);
    wallet.process_pending_transaction_requests().await.unwrap();
    assert_eq!(wallet.sync_diagnostics().await.unwrap().deferred_enhancements.len(), 1);

    // A snapshot carries the request but not the failure details, which belong to an instance.
    let snapshot = wallet.db_to_bytes().await.unwrap();
    let restored_db = MemoryWalletDb::<Network>::decode_new(snapshot.as_slice(), wallet.network, 100).unwrap();
    wallet = Wallet {
        db: Arc::new(tokio::sync::RwLock::new(restored_db)),
        sync_lock: Default::default(),
        client: super::CompactTxStreamerClient::new(HistoryRpc::default()),
        lightwalletd_fallback: None,
        #[cfg(feature = "bonsai")]
        bonsai_checkpoint: Default::default(),
        lightwalletd_timeouts: None,
        transparent_history_concurrency: crate::wallet::DEFAULT_TRANSPARENT_HISTORY_CONCURRENCY,
        transparent_history_mode: Default::default(),
        transparent_history_lock: Default::default(),
        zero_indexer_clients: vec![],
        zero_indexer_send_timeout: super::DEFAULT_ZERO_INDEXER_SEND_TIMEOUT,
        network: wallet.network,
        confirmations_policy: zcash_client_backend::data_api::wallet::ConfirmationsPolicy::default(),
        compact_block_cdn: None,
        target_note_count: 4,
        min_split_output_value: 10_000_000,
        enhancement_failures: Default::default(),
        request_cycles: Default::default(),
    };
    let restored = wallet.sync_diagnostics().await.unwrap();
    let deferred = restored
        .deferred_enhancements
        .iter()
        .find(|deferred| deferred.txid == tx.txid().as_hex())
        .expect("a restored wallet must still report the pending request");
    assert_eq!(deferred.kind, None, "the failure reason is not persisted");
    assert_eq!(deferred.attempts, 0);

    let rpc = HistoryRpc::default();
    let sender = rpc.pending("/GetTransaction");
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    sender.send(Ok(raw)).await.unwrap();
    drop(sender);
    wallet
        .process_pending_transaction_requests()
        .await
        .expect("a restored wallet must retry the request");
    assert!(wallet.sync_diagnostics().await.unwrap().deferred_enhancements.is_empty());
}

/// A caller can retry one transaction by hand and gets the failure back, rather than having to
/// wait for the next sync.
#[tokio::test]
async fn manual_enhancement_reports_its_outcome() {
    let (mut wallet, tx, raw) = fixture();
    queue_enhancement_for_fixture(&mut wallet, &tx, Some(TIP)).await;

    let rpc = HistoryRpc::default();
    let sender = rpc.pending("/GetTransaction");
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    sender
        .send(Ok(service::RawTransaction {
            data: vec![0x05, 0xff, 0x00],
            height: u64::from(TIP),
        }))
        .await
        .unwrap();
    drop(sender);
    assert!(
        wallet.enhance_transaction(tx.txid()).await.is_err(),
        "a manual attempt must report the failure to its caller"
    );
    assert_eq!(wallet.sync_diagnostics().await.unwrap().deferred_enhancements.len(), 1);

    let rpc = HistoryRpc::default();
    let sender = rpc.pending("/GetTransaction");
    wallet.client = super::CompactTxStreamerClient::new(rpc);
    sender.send(Ok(raw)).await.unwrap();
    drop(sender);
    wallet
        .enhance_transaction(tx.txid())
        .await
        .expect("a manual attempt must succeed once the data is usable");
    assert!(wallet.sync_diagnostics().await.unwrap().deferred_enhancements.is_empty());
}

/// Queues an enhancement request for the fixture transaction, as scanning a transaction with a
/// shielded output for the wallet does.
async fn queue_enhancement_for_fixture(wallet: &mut Wallet<MemoryWalletDb<Network>, HistoryRpc>, tx: &Transaction, mined_height: Option<BlockHeight>) {
    let mut db = wallet.db.write().await;
    let account_id = db.get_account_ids().unwrap()[0];
    let output = zcash_client_backend::wallet::WalletTransparentOutput::from_parts(
        OutPoint::new(tx.txid().into(), 0),
        tx.transparent_bundle().unwrap().vout()[0].clone(),
        mined_height,
        Some(account_id),
        Some(zcash_keys::keys::transparent::TransparentKeyScope::INTERNAL),
        None,
    )
    .unwrap();
    db.put_received_transparent_utxo(&output).unwrap();
    assert!(
        db.transaction_data_requests()
            .unwrap()
            .iter()
            .any(|request| matches!(request, TransactionDataRequest::Enhancement(id) if *id == tx.txid())),
        "the fixture must queue an enhancement request"
    );
}
