//! 端到端测试:用 noir-core 的封装接口扮演手机(Signer),用 frost-vault-core 原生类型扮演 Extension(Coordinator)。
//!
//! 覆盖:三设备 DKG(含 Noise 加密的 round 2)→ keyset 一致 → 构造 Ironwood PCZT → 手机验证 → 签名 → 聚合 → 回填 → 验签,
//! 以及各类应当被拒绝的输入。

use std::collections::BTreeMap;

use frost_vault_core::protocol::Envelope;
use frost_vault_core::session::{CoordinatorSession, SessionConfig};
use frost_vault_core::state::SignPhase;
use frost_vault_core::threshold::{self, Identifier, PublicKeyPackage};
use pczt::Pczt;
use rand::{rand_core::UnwrapErr, rngs::SysRng};

use crate::*;

struct Device {
    slot: u8,
    key_package: Vec<u8>,
    static_secret: Vec<u8>,
    static_public: Vec<u8>,
}

struct Ceremony {
    devices: Vec<Device>,
    public_key_package: Vec<u8>,
    ak: Vec<u8>,
}

/// 三台(或两台)设备跑完整 DKG,只通过公开的封装接口交换字节
fn run_ceremony(participants: u16, threshold: u16) -> Ceremony {
    let r1: Vec<DkgRound1Output> = (0..participants).map(|s| dkg_part1(session_id_for_test(), participants, threshold, s as u8).unwrap()).collect();
    let broadcasts: Vec<SlotBytes> = r1.iter().enumerate().map(|(s, o)| SlotBytes { slot: s as u8, data: o.broadcast.clone() }).collect();

    let r2: Vec<DkgRound2Output> = (0..participants)
        .map(|s| dkg_part2(participants, s as u8, r1[s as usize].secret.clone(), broadcasts.clone()).unwrap())
        .collect();

    let mut devices = Vec::new();
    let mut public_key_package = None;
    let mut ak = None;
    for s in 0..participants {
        // 发给 s 的包:来自每个其他设备的 outgoing 里 slot == s 的那一条,以发送者 slot 为索引
        let incoming: Vec<SlotBytes> = (0..participants)
            .filter(|from| *from != s)
            .map(|from| {
                let data = r2[from as usize].outgoing.iter().find(|o| o.slot == s as u8).unwrap().data.clone();
                SlotBytes { slot: from as u8, data }
            })
            .collect();
        let out = dkg_part3(participants, s as u8, r2[s as usize].secret.clone(), broadcasts.clone(), incoming).unwrap();
        match &ak {
            None => ak = Some(out.group_verifying_key.clone()),
            Some(expected) => assert_eq!(expected, &out.group_verifying_key, "所有设备必须得到同一个 ak"),
        }
        public_key_package.get_or_insert(out.public_key_package.clone());
        devices.push(Device { slot: s as u8, key_package: out.key_package, static_secret: out.static_secret, static_public: out.static_public });
    }
    Ceremony { devices, public_key_package: public_key_package.unwrap(), ak: ak.unwrap() }
}

const SESSION: [u8; 16] = [0xC7; 16];
const SPEND: u64 = 1_000_000;
const PAY: u64 = 990_000;

fn fvk_for(ceremony: &Ceremony, qsk: &[u8]) -> VaultKeysetInfo {
    keyset_derive(ceremony.ak.clone(), qsk.to_vec(), VaultNetwork::Testnet, 0).unwrap()
}

/// 构造一笔未证明、未签名的 Ironwood PCZT(花费 vault 自己的地址)
fn build_pczt(fvk: &[u8], pool: orchard::ValuePool) -> Pczt {
    let fvk: [u8; 96] = fvk.try_into().unwrap();
    vault_fixtures::ironwood_pczt(&fvk, pool, SPEND, PAY, UnwrapErr(SysRng)).expect("构造测试交易")
}

fn identifiers(participants: u16) -> BTreeMap<u8, Identifier> {
    (0..participants).map(|s| (s as u8, threshold::slot_identifier(s as u8).unwrap())).collect()
}

// ---------------------------------------------------------------------------

#[test]
fn dkg_keyset_and_signing_round_trip_for_every_mode() {
    // 每种模式下,每一种合法的签名者组合都要走通(2-of-3 的 [0,1]、[0,2]、[1,2] 各一次)
    let cases: [(u16, u16, &[u8]); 5] = [(2, 2, &[0, 1]), (3, 2, &[0, 1]), (3, 2, &[0, 2]), (3, 2, &[1, 2]), (3, 3, &[0, 1, 2])];
    for (participants, threshold, chosen) in cases {
        let c = run_ceremony(participants, threshold);

        // 所有设备用同一个 qsk 派生,必须得到完全相同的 keyset
        let qsk = keyset_generate_qsk();
        let a = fvk_for(&c, &qsk);
        let b = keyset_derive(c.ak.clone(), qsk.clone(), VaultNetwork::Testnet, 0).unwrap();
        assert_eq!(a.fvk, b.fvk);
        assert_eq!(a.fingerprint, b.fingerprint);
        assert!(keyset_address_is_shielded_only(a.address.clone()));
        assert_eq!(a.fvk.len(), 96);
        assert_eq!(&a.fvk[..32], c.ak.as_slice(), "FVK 的前 32 字节就是 ak");

        let pczt = build_pczt(&a.fvk, orchard::ValuePool::Ironwood);
        let pczt_bytes = pczt.clone().serialize().unwrap();

        // Coordinator 侧(Extension):读出 sighash 与 alpha
        let alphas = pczt_signer_core::material::extract_alphas(&pczt).unwrap();
        let sighash = pczt_signer_core::sighash::shielded_sighash(pczt.clone()).unwrap();
        // 手机重算的 sighash 与之相同
        assert_eq!(pczt_sighash(pczt_bytes.clone()).unwrap(), sighash.to_vec());

        // 按本用例选定的设备签名(协调者内部按 slot 排序)
        let mut signers: Vec<u8> = chosen.to_vec();
        signers.sort_unstable();
        assert_eq!(signers.len(), threshold as usize);
        let by_slot = identifiers(participants);
        let mut coordinator = CoordinatorSession::new(
            SessionConfig { session_id: SESSION, participants, threshold, signers: signers.clone(), identifiers: by_slot.clone() },
            PublicKeyPackage::deserialize(&c.public_key_package).unwrap(),
            alphas.len(),
        )
        .unwrap();

        // 手机侧:每台设备先把 Key Share 存成记录再恢复(走一遍存储路径)
        let phones: BTreeMap<u8, SignerSession> = signers
            .iter()
            .map(|slot| {
                let d = &c.devices[*slot as usize];
                let record = share_backup_encode(d.key_package.clone(), d.slot, vec![d.slot; 8], vec![9; 16], c.ak.clone()).unwrap();
                let restored = share_backup_decode(record, c.ak.clone(), d.slot).unwrap();
                (*slot, SignerSession::new(SESSION.to_vec(), d.slot, participants, restored.key_package).unwrap())
            })
            .collect();

        for env in coordinator.init().unwrap() {
            let phone = &phones[&env.recipient];
            let reply = phone.init(env.encode()).unwrap();
            coordinator.on_commitments(&Envelope::decode(&reply).unwrap()).unwrap();
        }
        coordinator.prepare_payload(sighash, alphas.clone()).unwrap();

        for env in coordinator.payloads().unwrap() {
            let phone = &phones[&env.recipient];
            let material = phone.payload(env.encode()).unwrap();
            assert_eq!(material.sighash, sighash.to_vec());

            // 手机必须先验证再批准
            let summary = pczt_verify_signing_request(pczt_bytes.clone(), c.ak.clone(), material.sighash.clone(), material.alphas.clone()).unwrap();
            assert_eq!(summary.actions.len(), alphas.len());

            // 批准前不能产生份额
            assert!(phone.share().is_err(), "未批准不得签名");
            phone.approve().unwrap();
            let share = phone.share().unwrap();
            coordinator.on_share(&Envelope::decode(&share).unwrap()).unwrap();

            // nonce 用过即销毁,不能第二次签
            assert!(phone.share().is_err(), "nonce 只能用一次");
            assert!(phone.nonce_states().unwrap().iter().all(|s| *s >= 2));
        }

        assert_eq!(coordinator.phase(), SignPhase::SharesCollected);
        let signatures = coordinator.aggregate().unwrap();

        // 聚合签名对 rk 有效,并能回填进 PCZT
        for (sig, alpha) in signatures.iter().zip(alphas.iter()) {
            threshold::verify_with_group_key_and_alpha(&c.ak.clone().try_into().unwrap(), alpha, &sighash, sig).expect("聚合签名必须验证通过");
        }
        let pairs: Vec<(u32, [u8; 64])> = signatures.iter().enumerate().map(|(i, s)| (i as u32, *s)).collect();
        let signed = pczt_signer_core::apply::apply_all(pczt, &pairs).expect("回填");
        assert!(signed.ironwood().actions()[0].spend().spend_auth_sig().is_some());
    }
}

#[test]
fn the_phone_refuses_a_doctored_request() {
    let c = run_ceremony(2, 2);
    let qsk = keyset_generate_qsk();
    let k = fvk_for(&c, &qsk);
    let pczt = build_pczt(&k.fvk, orchard::ValuePool::Ironwood);
    let bytes = pczt.clone().serialize().unwrap();
    let alphas: Vec<Vec<u8>> = pczt_signer_core::material::extract_alphas(&pczt).unwrap().iter().map(|a| a.to_vec()).collect();
    let sighash = pczt_sighash(bytes.clone()).unwrap();

    // 基线:合法请求通过
    pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), alphas.clone()).unwrap();

    let code = |r: Result<PcztRequestSummary, NoirError>| match r {
        Err(NoirError::PcztRejected { code, .. }) => code,
        other => panic!("应当被拒绝,实际 {:?}", other.map(|_| ())),
    };

    // 协调者换了 alpha
    let mut bad_alphas = alphas.clone();
    bad_alphas[0][0] ^= 0xff;
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), bad_alphas)), "rk_mismatch");

    // 协调者给了别的交易的 sighash
    let mut bad_sighash = sighash.clone();
    bad_sighash[0] ^= 0xff;
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), c.ak.clone(), bad_sighash, alphas.clone())), "sighash_mismatch");

    // rk 属于别的金库:非零花费不属于本群,不能当作填充放过
    let other = run_ceremony(2, 2);
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), other.ak.clone(), sighash.clone(), alphas.clone())), "foreign_spend");

    // alpha 个数不对
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), vec![])), "alpha_count");

    // 注:Orchard/Sapling/transparent 的按名字拒绝由上游 gate 的单元测试覆盖(测试夹具无法构造 Orchard-pool 交易)

    // 垃圾输入是错误而不是崩溃
    assert!(pczt_check(vec![1, 2, 3]).is_err());
}

#[test]
fn share_records_are_bound_to_their_group_and_slot() {
    let c = run_ceremony(3, 2);
    let d = &c.devices[1];
    let record = share_backup_encode(d.key_package.clone(), d.slot, vec![1; 8], vec![2; 16], c.ak.clone()).unwrap();

    assert!(share_backup_decode(record.clone(), c.ak.clone(), 1).is_ok());
    assert!(share_backup_decode(record.clone(), c.ak.clone(), 0).is_err(), "slot 不符必须拒绝");
    let other = run_ceremony(3, 2);
    assert!(share_backup_decode(record.clone(), other.ak.clone(), 1).is_err(), "群密钥不符必须拒绝");
    let mut damaged = record.clone();
    let n = damaged.len();
    damaged[n / 2] ^= 1;
    assert!(share_backup_decode(damaged, c.ak.clone(), 1).is_err(), "被改动的记录必须拒绝");
    // 把别的群的密钥声称为本群
    assert!(share_backup_encode(d.key_package.clone(), d.slot, vec![1; 8], vec![2; 16], other.ak.clone()).is_err());
}

#[test]
fn sealed_messages_only_open_for_the_right_pair_and_roster() {
    let c = run_ceremony(3, 2);
    let statics: Vec<SlotBytes> = c.devices.iter().map(|d| SlotBytes { slot: d.slot, data: d.static_public.clone() }).collect();
    let prologue = sealed_prologue(statics.clone()).unwrap();
    let qsk = keyset_generate_qsk();

    let (a, b, third) = (&c.devices[0], &c.devices[1], &c.devices[2]);
    let sealed = sealed_seal(a.static_secret.clone(), b.static_public.clone(), prologue.clone(), qsk.clone()).unwrap();
    assert_ne!(sealed, qsk);
    assert_eq!(sealed_open(b.static_secret.clone(), a.static_public.clone(), prologue.clone(), sealed.clone()).unwrap(), qsk);

    assert!(sealed_open(third.static_secret.clone(), a.static_public.clone(), prologue.clone(), sealed.clone()).is_err(), "第三方不能读");
    assert!(sealed_open(b.static_secret.clone(), third.static_public.clone(), prologue.clone(), sealed.clone()).is_err(), "发送者不对不能读");
    let other_roster = sealed_prologue(statics[..2].to_vec()).unwrap();
    assert!(sealed_open(b.static_secret.clone(), a.static_public.clone(), other_roster, sealed).is_err(), "名单不同不能读");
}

#[test]
fn session_markers_decide_what_to_do_after_a_crash() {
    let id = new_session_id();
    assert_eq!(id.len(), 16);
    assert_ne!(id, new_session_id());

    assert_eq!(session_marker_recover(None).unwrap(), "clean");
    assert_eq!(session_marker_session_id(None).unwrap(), None);
    let created = session_marker_created(id.clone()).unwrap();
    assert_eq!(session_marker_recover(Some(created.clone())).unwrap(), "discardable");
    assert_eq!(session_marker_session_id(Some(created)).unwrap(), Some(id.clone()));
    let committed = session_marker_committed(id).unwrap();
    assert_eq!(session_marker_recover(Some(committed)).unwrap(), "burned", "承诺发出后不能恢复继续");
    let consumed = session_marker_consumed(session_id_for_test()).unwrap();
    assert_eq!(session_marker_recover(Some(consumed.clone())).unwrap(), "burned");
    assert_eq!(session_marker_progress(consumed).unwrap(), "consumed");
    assert_eq!(session_marker_progress(session_marker_created(session_id_for_test()).unwrap()).unwrap(), "created");
    assert!(session_marker_progress(vec![1, 2, 3]).is_err());
    assert!(session_marker_recover(Some(vec![1, 2, 3])).is_err());
}

#[test]
fn envelopes_and_batches_are_strict() {
    let session = new_session_id();
    let t = msg_type_code("signInit".into()).unwrap();
    let bytes = envelope_build(t, 1, coordinator_slot(), 0, 1, session.clone(), vec![1, 2, 3]).unwrap();
    let info = envelope_decode(bytes.clone()).unwrap();
    assert_eq!((info.msg_type, info.sender, info.recipient, info.sequence), (t, coordinator_slot(), 0, 1));
    assert_eq!(info.payload, vec![1, 2, 3]);

    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(envelope_decode(trailing).is_err());
    assert!(envelope_decode(vec![0; 5]).is_err());
    assert!(msg_type_code("keysetSetup".into()).is_err(), "未定义载荷的类型不得使用");
    assert!(envelope_build(t, 1, 0, 0, 1, vec![0; 3], vec![]).is_err());

    let items = vec![SlotBytes { slot: 0, data: vec![1] }, SlotBytes { slot: 2, data: vec![] }];
    let packed = batch_pack(items.clone()).unwrap();
    let back = batch_unpack(packed).unwrap();
    assert_eq!(back.len(), 2);
    assert!(batch_pack(vec![SlotBytes { slot: 0, data: vec![] }, SlotBytes { slot: 0, data: vec![] }]).is_err(), "同一 slot 重复必须拒绝");
}

#[test]
fn unsupported_modes_and_bad_slots_are_errors() {
    assert!(dkg_part1(session_id_for_test(), 4, 2, 0).is_err());
    assert!(dkg_part1(session_id_for_test(), 2, 1, 0).is_err());
    assert!(dkg_part1(session_id_for_test(), 3, 2, 3).is_err(), "slot 超出名单");
    assert!(SignerSession::new(vec![0; 16], 0, 2, vec![1, 2, 3]).is_err());
    assert_eq!(fingerprint_display(vec![0xAB; 32]).unwrap().split(' ').count(), 10);
    assert!(fingerprint_display(vec![0; 5]).is_err());
}

// ---------------------------------------------------------------------------
// 输出审查(Ironwood)
// ---------------------------------------------------------------------------

fn redact(p: Pczt, what: &str) -> Pczt {
    use pczt::roles::redactor::Redactor;
    Redactor::new(p)
        .redact_ironwood_with(|mut o| {
            o.redact_actions(|mut a| match what {
                "alpha" => a.clear_spend_alpha(),
                "output_rseed" => a.clear_output_rseed(),
                "output_value" => a.clear_output_value(),
                "spend_value" => a.clear_spend_value(),
                "rcv" => a.clear_rcv(),
                "output_recipient" => a.clear_output_recipient(),
                "spend_rseed" => a.clear_spend_rseed(),
                "spend_rho" => a.clear_spend_rho(),
                "spend_recipient" => a.clear_spend_recipient(),
                other => panic!("unknown field {other}"),
            })
        })
        .finish()
}

fn review_code(r: Result<PcztReview, NoirError>) -> String {
    match r {
        Err(NoirError::PcztRejected { code, .. }) => code,
        Err(e) => format!("other:{e}"),
        Ok(_) => "ok".into(),
    }
}

#[test]
fn the_review_shows_what_will_be_signed_and_refuses_what_it_cannot_verify() {
    let c = run_ceremony(2, 2);
    let qsk = keyset_generate_qsk();
    let k = fvk_for(&c, &qsk);
    let pczt = build_pczt(&k.fvk, orchard::ValuePool::Ironwood);
    let bytes = pczt.clone().serialize().unwrap();

    // 基线:金额、收款方、手续费、sighash 都由手机自己算出
    let review = pczt_review(bytes.clone(), k.fvk.clone(), VaultNetwork::Testnet).expect("合法交易应通过审查");
    assert_eq!(review.total_spent_zat, SPEND);
    assert_eq!(review.sighash, pczt_sighash(bytes.clone()).unwrap());
    assert_eq!(review.spends.len(), 1);
    assert!(review.outputs.iter().any(|o| o.amount_zat == PAY && o.is_change && o.address == k.address));
    assert_eq!(review.total_spent_zat, review.total_to_others_zat + review.total_change_zat + review.fee_zat);
    assert!(review.fee_zat > 0 && review.fee_zat < SPEND - PAY + 1);
    assert!(review.outputs.iter().all(|o| o.memo == MemoState::Empty));
    println!("review: fee={} outputs={:?}", review.fee_zat, review.outputs.iter().map(|o| o.amount_zat).collect::<Vec<_>>());

    // 审查出的 rk/alpha 与协调者给的 alpha 能互相印证
    let alphas: Vec<Vec<u8>> = review.spends.iter().map(|s| s.alpha.clone()).collect();
    pczt_verify_signing_request(bytes.clone(), c.ak.clone(), review.sighash.clone(), alphas).unwrap();

    // 别的钱包的 FVK:花费不属于它
    let other = run_ceremony(2, 2);
    let other_fvk = keyset_derive(other.ak.clone(), qsk.clone(), VaultNetwork::Testnet, 0).unwrap().fvk;
    let code = review_code(pczt_review(bytes.clone(), other_fvk, VaultNetwork::Testnet));
    assert!(["spend_not_ours", "rk", "note_commitment", "memo_unverifiable", "cv_net"].contains(&code.as_str()), "got {code}");

    // 网络不符
    assert_eq!(review_code(pczt_review(bytes.clone(), k.fvk.clone(), VaultNetwork::Mainnet)), "wrong_network");

    // 信息被抹掉(Extension 想少给数据):必须拒绝,绝不退化成"确认一个 Hash 就签"
    for what in ["alpha", "output_rseed", "output_value", "spend_value", "rcv", "output_recipient", "spend_rseed", "spend_rho", "spend_recipient"] {
        let redacted = redact(pczt.clone(), what).serialize().unwrap();
        let code = review_code(pczt_review(redacted, k.fvk.clone(), VaultNetwork::Testnet));
        println!("redact {what:>16} -> {code}");
        assert_ne!(code, "ok", "抹掉 {what} 后不得通过审查");
    }

    // 垃圾输入
    assert_eq!(review_code(pczt_review(vec![1, 2, 3], k.fvk.clone(), VaultNetwork::Testnet)), "parse");
    assert!(pczt_review(bytes, vec![0; 5], VaultNetwork::Testnet).is_err());
}

fn session_id_for_test() -> Vec<u8> {
    vec![5u8; 16]
}

fn identity(n: u8) -> Vec<u8> {
    let mut k = vec![4u8];
    k.extend(std::iter::repeat(n).take(64));
    k
}

fn roster(participants: u8) -> Vec<SlotBytes> {
    (0..participants).map(|s| SlotBytes { slot: s, data: identity(s + 1) }).collect()
}

/// 用 DkgSession 驱动全部设备走完九个阶段;`restart` 为真时每一步之后都"杀掉 App"并从快照恢复
fn drive_sessions(participants: u16, threshold: u16, restart: bool) -> Vec<(Vec<u8>, VaultKeysetInfo)> {
    let sid = session_id_for_test();
    let mut sessions: Vec<DkgSession> = (0..participants).map(|s| DkgSession::new(sid.clone(), participants, threshold, s as u8).unwrap()).collect();
    let reboot = |sessions: &mut Vec<DkgSession>| {
        if restart {
            for s in sessions.iter_mut() {
                *s = DkgSession::restore(s.snapshot().unwrap()).unwrap();
            }
        }
    };
    for s in &sessions {
        s.begin_pairing().unwrap();
        s.lock_roster(roster(participants as u8)).unwrap();
    }
    reboot(&mut sessions);
    let r1: Vec<Vec<u8>> = sessions.iter().map(|s| s.start_round1().unwrap()).collect();
    reboot(&mut sessions);
    for (me, s) in sessions.iter().enumerate() {
        assert_eq!(s.missing_round1().unwrap().len(), participants as usize - 1);
        for (from, data) in r1.iter().enumerate() {
            if from != me {
                s.receive_round1(from as u8, data.clone()).unwrap();
            }
        }
        assert!(s.missing_round1().unwrap().is_empty());
        s.verify_round1().unwrap();
    }
    reboot(&mut sessions);
    let r2: Vec<Vec<SlotBytes>> = sessions.iter().map(|s| s.start_round2().unwrap()).collect();
    reboot(&mut sessions);
    let mut finals = Vec::new();
    for (me, s) in sessions.iter().enumerate() {
        for (from, out) in r2.iter().enumerate() {
            if from != me {
                s.receive_round2(from as u8, out.iter().find(|o| o.slot == me as u8).unwrap().data.clone()).unwrap();
            }
        }
        finals.push(s.finalize().unwrap());
    }
    reboot(&mut sessions);
    let qsk = keyset_generate_qsk();
    let mut results = Vec::new();
    for (s, fin) in sessions.iter().zip(&finals) {
        assert_eq!(s.stage().unwrap(), DkgStage::Finalized);
        let info = s.verify_keyset(qsk.clone(), VaultNetwork::Testnet).unwrap();
        assert_eq!(info.fingerprint.len(), 32);
        s.activate(info.fingerprint.clone()).unwrap();
        assert_eq!(s.stage().unwrap(), DkgStage::Activated);
        results.push((fin.key_package.clone(), info));
    }
    results
}

#[test]
fn dkg_sessions_reach_activated_in_every_mode_even_across_restarts() {
    for (n, m) in [(2u16, 2u16), (3, 2), (3, 3)] {
        for restart in [false, true] {
            let results = drive_sessions(n, m, restart);
            let first = &results[0].1;
            assert!(results.iter().all(|(_, i)| i.fingerprint == first.fingerprint && i.address == first.address), "所有设备的 Keyset 必须一致");
        }
    }
}

#[test]
fn dkg_session_refuses_out_of_order_calls_and_wrong_rosters() {
    let sid = session_id_for_test();
    let s = DkgSession::new(sid.clone(), 3, 2, 0).unwrap();
    assert!(s.start_round1().is_err(), "没锁名单不能开始");
    s.begin_pairing().unwrap();
    assert!(s.begin_pairing().is_err());
    assert!(s.lock_roster(roster(2)).is_err(), "名单人数不对");
    let mut dup = roster(3);
    dup[2].data = dup[1].data.clone();
    assert!(s.lock_roster(dup).is_err(), "两个 slot 共用一把身份公钥");
    let mut short = roster(3);
    short[1].data.truncate(10);
    assert!(s.lock_roster(short).is_err());
    assert_eq!(s.stage().unwrap(), DkgStage::Pairing, "失败的调用不改变状态");
    assert!(DkgSession::new(sid.clone(), 4, 2, 0).is_err());
    assert!(DkgSession::new(sid, 3, 2, 3).is_err());
}

#[test]
fn dkg_session_aborts_on_a_bad_peer_and_on_equivocation() {
    let sid = session_id_for_test();
    let mk = |slot| {
        let s = DkgSession::new(sid.clone(), 2, 2, slot).unwrap();
        s.begin_pairing().unwrap();
        s.lock_roster(roster(2)).unwrap();
        s
    };
    let (a, b) = (mk(0), mk(1));
    a.start_round1().unwrap();
    let b1 = b.start_round1().unwrap();
    a.receive_round1(1, b1.clone()).unwrap();
    a.receive_round1(1, b1.clone()).unwrap();
    let mut other = b1.clone();
    *other.last_mut().unwrap() ^= 1;
    assert!(a.receive_round1(1, other).is_err());
    assert_eq!(a.stage().unwrap(), DkgStage::Aborted, "同一 slot 发两份不同广播要作废");
    assert!(a.verify_round1().is_err());
    assert!(a.snapshot().is_ok());

    // 垃圾数据在第 2 轮暴露,同样作废
    let (c, d) = (mk(0), mk(1));
    let c1 = c.start_round1().unwrap();
    let d1 = d.start_round1().unwrap();
    c.receive_round1(1, d1).unwrap();
    d.receive_round1(0, c1).unwrap();
    c.verify_round1().unwrap();
    d.verify_round1().unwrap();
    c.start_round2().unwrap();
    d.start_round2().unwrap();
    c.receive_round2(1, vec![1, 2, 3]).unwrap();
    assert!(c.finalize().is_err());
    assert_eq!(c.stage().unwrap(), DkgStage::Aborted);
}

#[test]
fn dkg_session_needs_the_matching_fingerprint_to_activate_and_rejects_bad_snapshots() {
    let sid = session_id_for_test();
    let sessions: Vec<DkgSession> = (0..2u8).map(|s| {
        let d = DkgSession::new(sid.clone(), 2, 2, s).unwrap();
        d.begin_pairing().unwrap();
        d.lock_roster(roster(2)).unwrap();
        d
    }).collect();
    let r1: Vec<Vec<u8>> = sessions.iter().map(|s| s.start_round1().unwrap()).collect();
    for (me, s) in sessions.iter().enumerate() {
        s.receive_round1(1 - me as u8, r1[1 - me].clone()).unwrap();
        s.verify_round1().unwrap();
    }
    let r2: Vec<Vec<SlotBytes>> = sessions.iter().map(|s| s.start_round2().unwrap()).collect();
    for (me, s) in sessions.iter().enumerate() {
        s.receive_round2(1 - me as u8, r2[1 - me][0].data.clone()).unwrap();
        s.finalize().unwrap();
    }
    let qsk = keyset_generate_qsk();
    let info = sessions[0].verify_keyset(qsk, VaultNetwork::Mainnet).unwrap();
    assert!(sessions[0].activate(vec![0u8; 32]).is_err());
    assert_eq!(sessions[0].stage().unwrap(), DkgStage::KeysetVerified, "指纹不符时保持原阶段,用户可重试");
    sessions[0].activate(info.fingerprint).unwrap();

    // 快照被截断、被改版本、被改阶段(声称有数据实则没有)都必须拒绝
    let snap = sessions[1].snapshot().unwrap();
    assert!(DkgSession::restore(snap[..snap.len() - 1].to_vec()).is_err());
    let mut bad = snap.clone();
    bad[0] = 9;
    assert!(DkgSession::restore(bad).is_err());
    let mut forged = snap.clone();
    forged[1] = DkgStage::Activated as u8;
    assert!(DkgSession::restore(forged).is_err());
    assert!(DkgSession::restore(Vec::new()).is_err());
}

fn xx_pair(prologue_a: &[u8], prologue_b: &[u8]) -> (NoiseChannel, NoiseChannel, NoiseStaticKeypair, NoiseStaticKeypair) {
    let ka = noise_generate_static().unwrap();
    let kb = noise_generate_static().unwrap();
    let a = NoiseChannel::new(true, ka.secret.clone(), prologue_a.to_vec()).unwrap();
    let b = NoiseChannel::new(false, kb.secret.clone(), prologue_b.to_vec()).unwrap();
    (a, b, ka, kb)
}

fn xx_handshake(a: &NoiseChannel, b: &NoiseChannel) -> Result<(), NoirError> {
    let m1 = a.write_handshake(vec![])?;
    b.read_handshake(m1)?;
    let m2 = b.write_handshake(b"from-b".to_vec())?;
    assert_eq!(a.read_handshake(m2)?, b"from-b");
    let m3 = a.write_handshake(b"from-a".to_vec())?;
    assert_eq!(b.read_handshake(m3)?, b"from-a");
    Ok(())
}

#[test]
fn noise_xx_channel_establishes_and_carries_ordered_messages() {
    let (a, b, ka, kb) = xx_pair(b"noir/pair", b"noir/pair");
    xx_handshake(&a, &b).unwrap();
    assert!(a.is_established().unwrap() && b.is_established().unwrap());
    // 双方互相看到对方的静态公钥,握手哈希一致(SAS 的来源)
    assert_eq!(a.remote_static().unwrap(), kb.public);
    assert_eq!(b.remote_static().unwrap(), ka.public);
    assert_eq!(a.handshake_hash().unwrap(), b.handshake_hash().unwrap());
    assert_eq!(a.handshake_hash().unwrap().len(), 32);

    let c1 = a.encrypt(b"one".to_vec()).unwrap();
    let c2 = a.encrypt(b"two".to_vec()).unwrap();
    assert_ne!(c1, c2);
    // 乱序失败,且失败不推进计数:之后按正确顺序仍可解
    assert!(b.decrypt(c2.clone()).is_err());
    assert_eq!(b.decrypt(c1.clone()).unwrap(), b"one");
    // 重放同一条失败
    assert!(b.decrypt(c1).is_err());
    assert_eq!(b.decrypt(c2).unwrap(), b"two");
    // 反方向
    assert_eq!(a.decrypt(b.encrypt(b"back".to_vec()).unwrap()).unwrap(), b"back");
    // 被改动的密文失败
    let mut bad = a.encrypt(b"x".to_vec()).unwrap();
    bad[0] ^= 1;
    assert!(b.decrypt(bad).is_err());
}

#[test]
fn noise_xx_refuses_out_of_turn_calls_mismatched_prologue_and_garbage() {
    let (a, b, ..) = xx_pair(b"noir/pair", b"noir/pair");
    assert!(a.read_handshake(vec![0; 48]).is_err(), "发起方先写");
    assert!(b.write_handshake(vec![]).is_err(), "响应方先读");
    assert!(a.encrypt(b"too early".to_vec()).is_err());
    assert!(a.remote_static().is_err() && a.handshake_hash().is_err());

    // prologue 不一致:握手失败,通道作废
    let (a, b, ..) = xx_pair(b"noir/pair", b"something-else");
    let m1 = a.write_handshake(vec![]).unwrap();
    b.read_handshake(m1).unwrap();
    let m2 = b.write_handshake(vec![]).unwrap();
    assert!(a.read_handshake(m2).is_err());
    assert!(a.write_handshake(vec![]).is_err(), "作废后不可再用");

    // 垃圾握手消息
    let (_, b, ..) = xx_pair(b"p", b"p");
    assert!(b.read_handshake(vec![7; 10]).is_err());
    assert!(NoiseChannel::new(true, vec![1; 31], vec![]).is_err());
}

#[test]
fn noise_xx_sessions_get_fresh_keys_each_time() {
    let ka = noise_generate_static().unwrap();
    let kb = noise_generate_static().unwrap();
    let run = || {
        let a = NoiseChannel::new(true, ka.secret.clone(), vec![]).unwrap();
        let b = NoiseChannel::new(false, kb.secret.clone(), vec![]).unwrap();
        xx_handshake(&a, &b).unwrap();
        (a.handshake_hash().unwrap(), a.encrypt(b"same".to_vec()).unwrap())
    };
    let (h1, c1) = run();
    let (h2, c2) = run();
    assert_ne!(h1, h2, "同一对设备每次握手都要得到新的会话密钥");
    assert_ne!(c1, c2);
}

#[test]
fn ur_round_trips_with_lost_reordered_and_duplicated_parts() {
    for size in [1usize, 30, 250, 5000, 40_000] {
        let message: Vec<u8> = (0..size).map(|i| (i * 7 % 256) as u8).collect();
        let encoder = UrEncoder::new(message.clone(), 200).unwrap();
        let decoder = UrDecoder::new();
        assert!(decoder.message().unwrap().is_none());
        // 丢掉一半的分片、重复发、乱序:喷泉码补偿
        let mut seen = 0usize;
        while !decoder.is_complete().unwrap() {
            let part = encoder.next_part().unwrap();
            assert!(part.starts_with("ur:bytes/"));
            seen += 1;
            assert!(seen < encoder.fragment_count() as usize * 4 + 20, "收不齐");
            if seen % 2 == 0 {
                continue; // 丢帧
            }
            decoder.receive(part.clone()).unwrap();
            decoder.receive(part).unwrap(); // 重复
        }
        assert_eq!(decoder.message().unwrap().unwrap(), message);
    }
}

#[test]
fn ur_solved_fragments_track_the_real_decoder_and_finish_exactly_with_it() {
    let mut cases = vec![(150usize, 1000usize)];
    for size in [700usize, 2000, 5700, 20_000] {
        for lose_every in 2..=7usize {
            cases.push((size, lose_every));
        }
    }
    for (size, lose_every) in cases {
        let message: Vec<u8> = (0..size).map(|i| (i * 11 % 251) as u8).collect();
        let encoder = UrEncoder::new(message.clone(), 150).unwrap();
        let total = encoder.fragment_count();
        let decoder = UrDecoder::new();
        assert_eq!((decoder.solved_fragments(), decoder.total_fragments()), (0, 0));
        let (mut last, mut index) = (0u32, 0usize);
        while !decoder.is_complete().unwrap() {
            let part = encoder.next_part().unwrap();
            index += 1;
            assert!(index < total as usize * 10 + 20, "收不齐");
            if index % lose_every == 0 {
                continue; // 摄像头漏掉的帧
            }
            decoder.receive(part).unwrap();
            let solved = decoder.solved_fragments();
            assert_eq!(decoder.total_fragments(), total);
            assert!(solved >= last && solved <= total, "只增不减,不超过总数");
            // 还没收齐时不能提前走满,收齐时恰好走满
            assert_eq!(solved == total, decoder.is_complete().unwrap(), "size {size}, frame {index}");
            last = solved;
        }
        assert_eq!(decoder.solved_fragments(), total);
        assert_eq!(decoder.message().unwrap().unwrap(), message);
    }
}

#[test]
fn ur_solved_fragments_ignore_duplicates_and_rejected_frames() {
    let encoder = UrEncoder::new(vec![5; 3000], 150).unwrap();
    let decoder = UrDecoder::new();
    let first = encoder.next_part().unwrap();
    decoder.receive(first.clone()).unwrap();
    decoder.receive(first).unwrap();
    assert_eq!(decoder.solved_fragments(), 1);
    assert!(decoder.receive("ur:bytes/1-3/notbytewords!".into()).is_err());
    assert_eq!(decoder.solved_fragments(), 1);
}

#[test]
fn ur_rejects_bad_input_and_foreign_payloads() {
    assert!(UrEncoder::new(vec![], 100).is_err());
    assert!(UrEncoder::new(vec![1], 0).is_err());
    assert!(UrEncoder::new(vec![0; (1 << 20) + 1], 100).is_err());
    let d = UrDecoder::new();
    assert!(d.receive("ur:crypto-psbt/1-2/lpadaxcfax".into()).is_err(), "只接受 ur:bytes");
    assert!(d.receive("not a ur".into()).is_err());
    assert!(d.receive("ur:bytes/1-3/notbytewords!".into()).is_err());

    // 两条不同消息的分片不能混在一个解码器里
    let a = UrEncoder::new(vec![1; 500], 100).unwrap();
    let b = UrEncoder::new(vec![2; 900], 100).unwrap();
    let d = UrDecoder::new();
    d.receive(a.next_part().unwrap()).unwrap();
    assert!(d.receive(b.next_part().unwrap()).is_err());
}

#[test]
fn cbor_wrapping_is_strict() {
    let wrap = crate::qr_ur::test_support::wrap;
    let unwrap = crate::qr_ur::test_support::unwrap;
    for n in [0usize, 1, 23, 24, 255, 256, 65_535, 65_536] {
        let data = vec![9u8; n];
        assert_eq!(unwrap(&wrap(&data)).unwrap(), data);
    }
    let mut extra = wrap(&[1, 2, 3]);
    extra.push(0);
    assert!(unwrap(&extra).is_err(), "多余字节");
    assert!(unwrap(&[0x43, 1, 2]).is_err(), "长度不足");
    assert!(unwrap(&[0x63, b'a', b'b', b'c']).is_err(), "不是字节串");
    assert!(unwrap(&[0x5f, 0xff]).is_err(), "不定长不接受");
    assert!(unwrap(&[]).is_err());
}

#[test]
fn broadcast_static_public_matches_the_final_output_and_seals_a_qsk_between_devices() {
    let r1: Vec<_> = (0..2u8).map(|slot| dkg_part1(session_id_for_test(), 2, 2, slot).unwrap()).collect();
    let pubs: Vec<Vec<u8>> = r1.iter().map(|r| dkg_broadcast_static_public(r.broadcast.clone()).unwrap()).collect();
    assert!(dkg_broadcast_static_public(vec![]).is_err());
    assert!(dkg_broadcast_static_public(vec![3; 80]).is_err(), "未知版本字节");
    assert!(dkg_broadcast_static_public(vec![2; 10]).is_err(), "广播被截断");
    assert!(dkg_broadcast_static_public(vec![1; 32]).is_err(), "短于 33 字节拒绝;更细的校验由合约端负责");

    let broadcasts: Vec<SlotBytes> = r1.iter().enumerate().map(|(i, r)| SlotBytes { slot: i as u8, data: r.broadcast.clone() }).collect();
    let r2: Vec<_> = (0..2u8).map(|s| dkg_part2(2, s, r1[s as usize].secret.clone(), broadcasts.clone()).unwrap()).collect();
    for o in &r2 {
        let got: Vec<(u8, Vec<u8>)> = o.statics.iter().map(|x| (x.slot, x.data.clone())).collect();
        let want: Vec<(u8, Vec<u8>)> = pubs.iter().enumerate().map(|(i, p)| (i as u8, p.clone())).collect();
        assert_eq!(got, want, "part2 的 statics 与广播里的静态公钥一致");
    }
    let finals: Vec<_> = (0..2usize)
        .map(|me| {
            let incoming = vec![SlotBytes { slot: (1 - me) as u8, data: r2[1 - me].outgoing[0].data.clone() }];
            dkg_part3(2, me as u8, r2[me].secret.clone(), broadcasts.clone(), incoming).unwrap()
        })
        .collect();
    // 第 3 轮产出的静态密钥对,就是第 1 轮广播里公布的那一对
    assert_eq!(finals[0].static_public, pubs[0]);
    assert_eq!(finals[1].static_public, pubs[1]);

    // 用它在两台设备之间分发 qsk
    let prologue = sealed_prologue(vec![SlotBytes { slot: 0, data: pubs[0].clone() }, SlotBytes { slot: 1, data: pubs[1].clone() }]).unwrap();
    let qsk = keyset_generate_qsk();
    let sealed = sealed_seal(finals[0].static_secret.clone(), pubs[1].clone(), prologue.clone(), qsk.clone()).unwrap();
    assert_eq!(sealed_open(finals[1].static_secret.clone(), pubs[0].clone(), prologue, sealed).unwrap(), qsk);
}

/// 分片 → 标量 → 分片:往返后逐字节一致,且能自动认出 slot;别的金库、被改动的标量必须拒绝
#[test]
fn share_scalar_round_trip() {
    for (participants, threshold) in [(2u16, 2u16), (3, 2), (3, 3)] {
        let c = run_ceremony(participants, threshold);
        for d in &c.devices {
            let scalar = share_scalar_extract(d.key_package.clone()).unwrap();
            assert_eq!(scalar.len(), 32);
            let restored = share_scalar_restore(scalar, c.public_key_package.clone()).unwrap();
            assert_eq!(restored.slot, d.slot);
            assert_eq!(restored.key_package, d.key_package, "重建的 KeyPackage 必须与原来逐字节一致");
            assert_eq!(restored.group_verifying_key, c.ak);
        }
    }
}

#[test]
fn share_scalar_rejects_foreign_or_bad_input() {
    let c = run_ceremony(3, 2);
    let other = run_ceremony(3, 2);
    let scalar = share_scalar_extract(c.devices[1].key_package.clone()).unwrap();
    assert!(share_scalar_restore(scalar.clone(), other.public_key_package.clone()).is_err(), "别的金库的公开包必须拒绝");

    let mut flipped = scalar.clone();
    flipped[0] ^= 1;
    assert!(share_scalar_restore(flipped, c.public_key_package.clone()).is_err(), "被改动的标量必须拒绝");

    assert!(share_scalar_restore(vec![0xff; 32], c.public_key_package.clone()).is_err(), "非规范编码必须拒绝");
    assert!(share_scalar_restore(scalar[..31].to_vec(), c.public_key_package.clone()).is_err(), "长度不对必须拒绝");
}

/// 只有 FVK(没有 qsk)也能得到与 `keyset_derive` 逐字节相同的 ufvk、地址、指纹
#[test]
fn keyset_from_fvk_matches_derive() {
    let c = run_ceremony(3, 2);
    for network in [VaultNetwork::Mainnet, VaultNetwork::Testnet] {
        let derived = keyset_derive(c.ak.clone(), keyset_generate_qsk(), network, 0).unwrap();
        let from_fvk = keyset_from_fvk(derived.fvk.clone(), network, 0).unwrap();
        assert_eq!(from_fvk.fvk, derived.fvk);
        assert_eq!(from_fvk.ufvk, derived.ufvk);
        assert_eq!(from_fvk.address, derived.address);
        assert_eq!(from_fvk.raw_address, derived.raw_address);
        assert_eq!(from_fvk.fingerprint, derived.fingerprint);

        assert_eq!(keyset_fvk_from_ufvk(derived.ufvk.clone()).unwrap(), derived.fvk);
        assert_eq!(keyset_fingerprint_from_fvk(derived.fvk.clone(), network).unwrap(), derived.fingerprint);
        assert_eq!(keyset_fingerprint_from_ufvk(derived.ufvk.clone(), network).unwrap(), derived.fingerprint);
    }
    assert!(keyset_from_fvk(vec![0; 95], VaultNetwork::Mainnet, 0).is_err(), "长度不对必须拒绝");
    assert!(keyset_from_fvk(vec![0; 96], VaultNetwork::Mainnet, 0).is_err(), "非法 FVK 必须拒绝");
}

/// 网络标记在指纹里:同一个 FVK 在主网与测试网指纹不同,且不是 FVK 的裸 SHA-256
#[test]
fn fingerprint_binds_network_and_domain() {
    let c = run_ceremony(2, 2);
    let k = keyset_derive(c.ak.clone(), keyset_generate_qsk(), VaultNetwork::Mainnet, 0).unwrap();
    let main = keyset_fingerprint_from_fvk(k.fvk.clone(), VaultNetwork::Mainnet).unwrap();
    let test = keyset_fingerprint_from_fvk(k.fvk.clone(), VaultNetwork::Testnet).unwrap();
    assert_ne!(main, test);
}

#[test]
fn ufvk_ak_check_rejects_another_group() {
    let mine = run_ceremony(2, 2);
    let other = run_ceremony(2, 2);
    let k = keyset_derive(mine.ak.clone(), keyset_generate_qsk(), VaultNetwork::Mainnet, 0).unwrap();
    assert!(keyset_ufvk_matches_ak(k.ufvk.clone(), mine.ak.clone()).unwrap());
    assert!(!keyset_ufvk_matches_ak(k.ufvk.clone(), other.ak.clone()).unwrap());
    assert!(keyset_ufvk_matches_ak(k.ufvk, vec![0; 31]).is_err());
}

/// 与合约侧 `ShareBackup::from_scalar` 交叉核对:同一个标量,两边重建出的 KeyPackage 必须逐字节相同
#[test]
fn share_scalar_restore_matches_contract_side_from_scalar() {
    use frost_vault_core::custody::{ShareBackup, ShareIdentity};
    for (participants, threshold) in [(2u16, 2u16), (3, 2), (3, 3)] {
        let c = run_ceremony(participants, threshold);
        let pkp = PublicKeyPackage::deserialize(&c.public_key_package).unwrap();
        let ak: [u8; 32] = c.ak.clone().try_into().unwrap();
        for d in &c.devices {
            let scalar = share_scalar_extract(d.key_package.clone()).unwrap();
            let ours = share_scalar_restore(scalar.clone(), c.public_key_package.clone()).unwrap();
            assert_eq!((ours.threshold, ours.participants), (threshold, participants));

            let identity = ShareIdentity { slot: d.slot, device_id: vec![d.slot; 8], vault_id: vec![9; 16] };
            let theirs = ShareBackup::from_scalar(&scalar.clone().try_into().unwrap(), &ak, d.slot, threshold, identity, Some(&pkp)).unwrap();
            assert_eq!(ours.key_package, theirs.key_package().unwrap().serialize().unwrap(), "两边重建的 KeyPackage 必须逐字节一致");
            assert_eq!(ours.key_package, d.key_package);
        }
    }
}


#[test]
fn the_phone_refuses_with_the_contract_encoding_and_reads_results() {
    use frost_vault_core::protocol::{encode_sign_result, MsgType, ResultStatus};

    let c = run_ceremony(2, 2);
    let by_slot = identifiers(2);
    let mut coordinator = CoordinatorSession::new(
        SessionConfig { session_id: SESSION, participants: 2, threshold: 2, signers: vec![0, 1], identifiers: by_slot },
        PublicKeyPackage::deserialize(&c.public_key_package).unwrap(),
        1,
    )
    .unwrap();
    let d = &c.devices[1];
    let phone = SignerSession::new(SESSION.to_vec(), d.slot, 2, d.key_package.clone()).unwrap();

    assert!(phone.reject(1, String::new()).is_err(), "还没收到 SIGN_INIT,不能拒绝");
    let init = coordinator.init().unwrap().into_iter().find(|e| e.recipient == 1).unwrap();
    phone.init(init.encode()).unwrap();

    assert!(phone.reject(9, String::new()).is_err(), "未知的拒绝码");
    let refused = Envelope::decode(&phone.reject(1, String::new()).unwrap()).unwrap();
    assert_eq!(refused.msg_type, MsgType::SignReject);
    assert_eq!(refused.round, 3);
    assert_eq!(refused.sender, 1);
    assert_eq!(refused.session_id, SESSION);
    assert!(phone.reject(1, String::new()).is_err(), "拒绝之后会话已经结束");

    // SIGN_RESULT:成功带 txid,失败不带
    let ok = encode_sign_result(SESSION, 0xFE, 1, 5, ResultStatus::Broadcasted, Some([7u8; 32]), "").unwrap();
    let info = sign_result_decode(ok).unwrap();
    assert_eq!((info.status, info.sender, info.sequence), (0, 0xFE, 5));
    assert_eq!(info.txid, Some(vec![7u8; 32]));
    assert_eq!(info.session_id, SESSION.to_vec());
    let failed = encode_sign_result(SESSION, 0xFE, 1, 6, ResultStatus::Failed, None, "").unwrap();
    assert_eq!(sign_result_decode(failed).unwrap().txid, None);
    assert!(sign_result_decode(refused.encode()).is_err(), "SIGN_REJECT 不是 SIGN_RESULT");
    assert!(sign_result_decode(vec![1, 2, 3]).is_err());
}


/// 与合约侧 `frost-vault-core` 的固定握手向量逐字节比对(`tests/noise_vectors.rs`,合约侧第五轮回复里的 A、B 两组)。
/// 密钥:发起方静态 0x11、响应方静态 0x22、发起方临时 0x33、响应方临时 0x44;prologue `noir/pair/v1`;扩展是发起方。
#[test]
fn the_noise_channel_reproduces_the_contract_side_handshake_vectors() {
    fn unhex(s: &str) -> Vec<u8> {
        let s: String = s.split_whitespace().collect();
        (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
    }
    const PROLOGUE: &[u8] = b"noir/pair/v1";
    let msg1 = unhex("7b0d47d93427f8311160781c7c733fd89f88970aef490d8aa0ee19a4cb8a1b14");

    let cases: [(&str, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>, &str); 2] = [
        (
            "A:载荷全空",
            vec![],
            vec![],
            unhex("ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6b e4b2ed560b9e34baa5e6b14cf3867fb15797dcfc422f9fd1cc48da4363ae2805 dc9eead879e14b5242925c8b9368db182ce37c186a61eefc94102e20486c0627"),
            unhex("e96c1d31e3e3342fd97aaa674b61e3ecd778cfa8814c6b65dceca56e8b154edc 5669683dc77c683f2b42ccdaad41a30e8838d27c5d777f34849644b5a7d7e905"),
            vec![],
            "1cf33b992be421257ba9213c0b5a2d1015611f4203cea5355601c5ed1bc5a55a",
        ),
        (
            "B:msg2、msg3 带 65 字节身份载荷",
            unhex("0152525252525252525252525252525252525252525252525252525252525252 520faa684ed28867b97f4a6a2dee5df8ce974e76b7018e3f22a1c4cf2678570f20"),
            unhex("0151515151515151515151515151515151515151515151515151515151515151 517b4e909bbe7ffe44c465a220037d608ee35897d31ef972f07f74892cb0f73f13"),
            unhex("ff2ee45601ec1b67310c7790404585ae697331eee1c1f8cf2419731c1fff3e6b e4b2ed560b9e34baa5e6b14cf3867fb15797dcfc422f9fd1cc48da4363ae2805 dc9eead879e14b5242925c8b9368db18098c92d6f07567432d61cba339f42b3a 4ef9b449826e3e55a9b3b39204d00f6b434cb38d7c4f2be6b36b8f23780db9f3 88de6e17360590ecdab1791042ba70e474964f36d3223056f5885936de0c23a72a"),
            unhex("e96c1d31e3e3342fd97aaa674b61e3ecd778cfa8814c6b65dceca56e8b154edc 74e86c79cf6c804b5a7716526fd8affcd6835378012d8fbe371ad32aa96f964f 49c2183f7f625ed84cee4b3f7d2796988d1867de46594d2e8d8265f688477d54 a79e3efbd91b273ad30d39310203655247a7ecdf1a99036b12da111d37e61843 9e"),
            vec![],
            "bb3bf8bedc1a90ac0d5dfe2066e5e32f804de5ad6dd20f75f9754fc0faf8a9fe",
        ),
    ];

    for (name, resp_payload, init_payload, msg2, msg3, _, hash) in cases {
        // 1. 两端都用我们的实现:整次握手必须与合约侧的字节完全一致
        let init = NoiseChannel::with_fixed_ephemeral(true, &[0x11; 32], &[0x33; 32], PROLOGUE).unwrap();
        let resp = NoiseChannel::with_fixed_ephemeral(false, &[0x22; 32], &[0x44; 32], PROLOGUE).unwrap();
        assert_eq!(init.write_handshake(vec![]).unwrap(), msg1, "{name}: msg1");
        assert_eq!(resp.read_handshake(msg1.clone()).unwrap(), Vec::<u8>::new(), "{name}: msg1 没有载荷");
        assert_eq!(resp.write_handshake(resp_payload.clone()).unwrap(), msg2, "{name}: msg2");
        assert_eq!(init.read_handshake(msg2.clone()).unwrap(), resp_payload, "{name}: msg2 载荷");
        assert_eq!(init.write_handshake(init_payload.clone()).unwrap(), msg3, "{name}: msg3");
        assert_eq!(resp.read_handshake(msg3.clone()).unwrap(), init_payload, "{name}: msg3 载荷");
        assert_eq!(init.handshake_hash().unwrap(), unhex(hash), "{name}: 发起方 handshake_hash");
        assert_eq!(resp.handshake_hash().unwrap(), unhex(hash), "{name}: 响应方 handshake_hash");

        // 2. 手机的真实角色:只做响应方,回放扩展(发起方)录下来的 msg1、msg3
        let phone = NoiseChannel::with_fixed_ephemeral(false, &[0x22; 32], &[0x44; 32], PROLOGUE).unwrap();
        phone.read_handshake(msg1.clone()).unwrap();
        assert_eq!(phone.write_handshake(resp_payload.clone()).unwrap(), msg2, "{name}: 手机作响应方的 msg2");
        assert_eq!(phone.read_handshake(msg3.clone()).unwrap(), init_payload);
        assert_eq!(phone.handshake_hash().unwrap(), unhex(hash));

        // 3. 握手之后的传输消息:两个方向的密文与合约侧的固定向量一致(两组向量相同)
        assert_eq!(init.encrypt(b"commitments".to_vec()).unwrap(), unhex("858e215a985e12972c11b001a4a2b83299184e898a41898f375ab9"), "{name}: 发起方密文");
        assert_eq!(resp.encrypt(b"share".to_vec()).unwrap(), unhex("029c2c1690434fa1094cc3fac9cdd11fdbb2f30f27"), "{name}: 响应方密文");

        // 4. 握手完成后手机知道对端(发起方)的静态公钥,与发起方自己的公钥一致
        assert_eq!(phone.remote_static().unwrap(), resp.remote_static().unwrap());
    }

    // 不同的 prologue 必须无法回放同一份转录
    let wrong = NoiseChannel::with_fixed_ephemeral(false, &[0x22; 32], &[0x44; 32], b"noir/pair/v2").unwrap();
    wrong.read_handshake(msg1.clone()).unwrap();
    let msg3_a = unhex("e96c1d31e3e3342fd97aaa674b61e3ecd778cfa8814c6b65dceca56e8b154edc 5669683dc77c683f2b42ccdaad41a30e8838d27c5d777f34849644b5a7d7e905");
    wrong.write_handshake(vec![]).unwrap();
    assert!(wrong.read_handshake(msg3_a).is_err(), "prologue 不一致必须失败");
}

/// 持有分片证明:验证值就是公钥包里本 slot 的验证份额;签名能验过,改动消息、验证值、签名任何一处都验不过
#[test]
fn share_proof_signs_and_verifies() {
    let c = run_ceremony(2, 2);
    for d in &c.devices {
        let scalar = share_scalar_extract(d.key_package.clone()).unwrap();
        let verifying = share_scalar_verifying_share(scalar.clone()).unwrap();
        // 与公钥包里这个 slot 的验证份额一致:扩展就是靠它反查 slot
        let pkp = PublicKeyPackage::deserialize(&c.public_key_package).unwrap();
        let id = Identifier::try_from(d.slot as u16 + 1).unwrap();
        assert_eq!(verifying, pkp.verifying_shares().get(&id).unwrap().serialize().unwrap());

        let message = b"identity-and-context".to_vec();
        let signature = share_scalar_prove(scalar.clone(), message.clone()).unwrap();
        assert_eq!(signature.len(), 64);
        assert!(share_proof_verify(verifying.clone(), message.clone(), signature.clone()));

        assert!(!share_proof_verify(verifying.clone(), b"other".to_vec(), signature.clone()), "改了消息必须验不过");
        let mut bad = signature.clone();
        bad[40] ^= 1;
        assert!(!share_proof_verify(verifying.clone(), message.clone(), bad), "改了签名必须验不过");
        let other = share_scalar_verifying_share(share_scalar_extract(c.devices[1 - d.slot as usize].key_package.clone()).unwrap()).unwrap();
        assert!(!share_proof_verify(other, message.clone(), signature.clone()), "别的 slot 的验证值必须验不过");
        assert!(!share_proof_verify(vec![0xff; 32], message, signature), "不是曲线点的验证值必须验不过");
    }
    assert!(share_scalar_prove(vec![0xff; 32], vec![1]).is_err(), "非规范标量必须拒绝");
    assert!(share_scalar_prove(vec![1; 31], vec![1]).is_err(), "长度不对必须拒绝");
}

/// 生成给扩展(JS 验签)对拍的向量。`cargo test share_proof_vector -- --nocapture --ignored` 打印一份
#[test]
#[ignore]
fn share_proof_vector() {
    let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
    let mut one = vec![0u8; 32];
    one[0] = 1;
    // 标量 1 的验证值就是 SpendAuth 基点 G
    println!("BASEPOINT {}", hex(&share_scalar_verifying_share(one).unwrap()));
    let c = run_ceremony(2, 2);
    for d in &c.devices {
        let scalar = share_scalar_extract(d.key_package.clone()).unwrap();
        let message = format!("vector-{}", d.slot).into_bytes();
        println!("VECTOR slot={} v={} msg={} sig={}", d.slot, hex(&share_scalar_verifying_share(scalar.clone()).unwrap()), hex(&message), hex(&share_scalar_prove(scalar, message.clone()).unwrap()));
    }
    println!("PKP {}", hex(&c.public_key_package));

    // 完整的"恢复请求"(手机 → 扩展):version ‖ V ‖ 身份 ‖ 临时公钥 ‖ 时间 ‖ 签名,签名内容见 docs/恢复设备协议设计.md
    let phone = &c.devices[1];
    let scalar = share_scalar_extract(phone.key_package.clone()).unwrap();
    let verifying = share_scalar_verifying_share(scalar.clone()).unwrap();
    let mut identity = vec![0x01u8];
    identity.extend(std::iter::repeat(0x22u8).take(64));
    let ephemeral = vec![0x33u8; 32];
    let issued_at = 1_700_000_000u64.to_be_bytes().to_vec();
    let mut signed = b"noir/recover-request/v1".to_vec();
    signed.push(1);
    signed.extend(&identity);
    signed.extend(&ephemeral);
    signed.extend(&issued_at);
    let signature = share_scalar_prove(scalar, signed).unwrap();
    let mut request = vec![1u8];
    request.extend(&verifying);
    request.extend(&identity);
    request.extend(&ephemeral);
    request.extend(&issued_at);
    request.extend(&signature);
    println!("REQUEST {}", hex(&request));
}

/// 付款加找零:一个真实花费 + 两个输出,构造器补一个填充花费(其 rk 不属于任何人,且已被构造者签名)
fn build_payment_plus_change(fvk_bytes: &[u8]) -> Pczt {
    build_payment(fvk_bytes, true, b"")
}

/// `ours`:付款输出是否用本钱包的 OVK 构造(正常钱包路径);`memo`:付款的 memo
fn build_payment(fvk_bytes: &[u8], ours: bool, memo: &[u8]) -> Pczt {
    use orchard::keys::{FullViewingKey, Scope};
    use orchard::note::{NoteVersion, RandomSeed, Rho};
    use orchard::tree::{MerkleHashOrchard, MerklePath};
    use pczt::roles::creator::Creator;
    use pczt::roles::io_finalizer::IoFinalizer;
    use zcash_primitives::transaction::builder::{BuildConfig, Builder, BundlePadding};
    use zcash_primitives::transaction::fees::zip317;
    use zcash_protocol::consensus::{Network, NetworkUpgrade, Parameters};
    use zcash_protocol::memo::MemoBytes;
    use zcash_protocol::value::Zatoshis;

    let fvk = FullViewingKey::from_bytes(&fvk_bytes.try_into().unwrap()).unwrap();
    let network = Network::TestNetwork;
    let target_height = network.activation_height(NetworkUpgrade::Nu6_3).expect("NU6_3") + 1;
    let own = fvk.address_at(0u32, Scope::External);
    // 第三方收款方:另一把密钥的地址
    let sk = orchard::keys::SpendingKey::from_bytes([0x22; 32]).into_option().unwrap();
    let payee = FullViewingKey::from(&sk).address_at(0u32, Scope::External);

    let rho = Rho::from_bytes(&[1u8; 32]).unwrap();
    let rseed = (0u8..=255).find_map(|b| RandomSeed::from_bytes([b; 32], &rho).into_option()).unwrap();
    let note = orchard::Note::from_parts(own, orchard::value::NoteValue::from_raw(1_000_000), rho, rseed, NoteVersion::V3).unwrap();
    let zero = MerkleHashOrchard::from_bytes(&[0; 32]).unwrap();
    let path = MerklePath::from_parts(0, [zero; 32]);
    let anchor = path.root(note.commitment().into());

    let mut builder = Builder::new(
        network,
        target_height,
        BuildConfig::Standard {
            sapling_anchor: None,
            orchard_anchor: None,
            ironwood_anchor: Some(anchor),
            orchard_padding: BundlePadding::DEFAULT,
            ironwood_padding: BundlePadding { bundle_required: true, pad_to_minimum: Some(2) },
        },
    );
    builder.add_ironwood_spend::<zip317::FeeRule>(fvk.clone(), note, path).unwrap();
    builder
        .add_ironwood_output::<zip317::FeeRule>(ours.then(|| fvk.to_ovk(Scope::External)), payee, Zatoshis::const_from_u64(100_000), MemoBytes::from_bytes(memo).unwrap())
        .unwrap();
    builder
        .add_ironwood_output::<zip317::FeeRule>(Some(fvk.to_ovk(Scope::External)), own, Zatoshis::const_from_u64(890_000), MemoBytes::empty())
        .unwrap();
    let result = builder.build_for_pczt(UnwrapErr(SysRng), &zip317::FeeRule::standard()).unwrap();
    IoFinalizer::new(Creator::build_from_parts(result.pczt_parts).unwrap())
        .finalize_io(UnwrapErr(SysRng))
        .unwrap()
        .clone()
        .into()
}

#[test]
fn payment_plus_change_with_a_filler_spend_passes_the_phone_check() {
    let c = run_ceremony(2, 2);
    let qsk = keyset_generate_qsk();
    let k = fvk_for(&c, &qsk);
    let pczt = build_payment_plus_change(&k.fvk);
    let bytes = pczt.clone().serialize().unwrap();
    let ak: [u8; 32] = c.ak.clone().try_into().unwrap();
    let set = pczt_signer_core::material::select_signing_set(&pczt, &ak).unwrap();
    // 夹具必须真的带填充 action,否则这条测试不能证明修复
    assert_eq!(set.padding.len(), 1, "fixture has no filler action: real={:?}", set.real_indices());

    // 协调者按协议只给本群要签的 action 的 alpha(这里就是真实花费那一个)
    let all_alphas = pczt_signer_core::material::extract_alphas(&pczt).unwrap();
    assert_eq!(all_alphas.len(), 2, "两个 action:一个真实、一个填充");
    let alphas: Vec<Vec<u8>> = set.real.iter().map(|m| m.alpha.to_vec()).collect();
    let filler_alpha = all_alphas[set.padding[0] as usize].to_vec();
    let sighash = pczt_sighash(bytes.clone()).unwrap();

    // 旧逻辑(对全部 action 校验 rk)在这里必然失败:填充的 rk 不是群密钥
    let rks = pczt_signer_core::material::ironwood_action_rks(&pczt).unwrap();
    let all = pczt_signer_core::material::bind_alphas(&rks, &all_alphas).unwrap();
    assert!(all.iter().any(|m| m.verify_rk(&ak).is_err()));

    let summary = pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), alphas.clone()).unwrap();
    // 摘要只含本群要签的 action,索引是原 bundle 位置
    assert_eq!(summary.actions.iter().map(|a| a.index).collect::<Vec<_>>(), set.real_indices());
    assert_eq!(summary.actions.len(), 1);

    let code = |r: Result<PcztRequestSummary, NoirError>| match r {
        Err(NoirError::PcztRejected { code, .. }) => code,
        other => panic!("应当被拒绝,实际 {:?}", other.map(|_| ())),
    };
    // 遗漏:一个 alpha 都没给
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), vec![])), "alpha_count");
    // 多给:把填充的 alpha 也塞进来(协调者想让手机对填充也出份额)
    let both: Vec<Vec<u8>> = all_alphas.iter().map(|a| a.to_vec()).collect();
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), both)), "alpha_count");
    // 重复
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), vec![alphas[0].clone(), alphas[0].clone()])), "alpha_count");
    // 张冠李戴:给了填充的 alpha 而不是真实花费的
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), vec![filler_alpha])), "rk_mismatch");
    // 真实花费的 alpha 被换掉
    let mut bad = alphas.clone();
    bad[0][0] ^= 0xff;
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), c.ak.clone(), sighash.clone(), bad)), "rk_mismatch");
    // 换成另一个群:非零花费不属于本群,不能当作填充
    let other = run_ceremony(2, 2);
    assert_eq!(code(pczt_verify_signing_request(bytes.clone(), other.ak.clone(), sighash.clone(), alphas.clone())), "foreign_spend");
    // 完整审核也能通过(两个输出:一笔付款、一笔找零)
    let review = pczt_review(bytes, k.fvk.clone(), VaultNetwork::Testnet).unwrap();
    assert_eq!(review.outputs.len(), 2);
    assert_eq!(review.outputs.iter().filter(|o| o.is_change).count(), 1);
    assert_eq!(review.spends.len(), 1);
}

#[test]
fn the_phone_reads_a_payment_memo_only_through_this_wallets_keys() {
    let c = run_ceremony(2, 2);
    let k = fvk_for(&c, &keyset_generate_qsk());
    let code = |r: Result<PcztReview, NoirError>| match r {
        Err(NoirError::PcztRejected { code, .. }) => code,
        Ok(_) => "ok".to_string(),
        Err(e) => panic!("{e:?}"),
    };

    // 正常路径:付款用本钱包 OVK 构造,文本 memo 能读出,并原样展示
    let pczt = build_payment(&k.fvk, true, b"invoice 7");
    let review = pczt_review(pczt.serialize().unwrap(), k.fvk.clone(), VaultNetwork::Testnet).unwrap();
    let payment = review.outputs.iter().find(|o| !o.is_change).unwrap();
    assert_eq!(payment.memo, MemoState::Text { text: "invoice 7".into() });
    assert!(review.outputs.iter().find(|o| o.is_change).unwrap().memo == MemoState::Empty);

    // 付款不是用本钱包 OVK 构造:手机无法恢复 memo,即使收款方的 esk 路径能读出,首版也拒绝
    let pczt = build_payment(&k.fvk, false, b"invoice 7");
    assert_eq!(code(pczt_review(pczt.serialize().unwrap(), k.fvk.clone(), VaultNetwork::Testnet)), "memo_unverifiable");
    // 空 memo 也不例外:不能验证"确认为空"就不批准
    let pczt = build_payment(&k.fvk, false, b"");
    assert_eq!(code(pczt_review(pczt.serialize().unwrap(), k.fvk.clone(), VaultNetwork::Testnet)), "memo_unverifiable");

    // 密文被改一个字节:仍能解析,但 memo 解不开,必须拒绝
    let pczt = build_payment(&k.fvk, true, b"invoice 7");
    let ciphertext = pczt
        .ironwood()
        .actions()
        .iter()
        .filter_map(|a| match a.output().enc_ciphertext() {
            pczt::orchard::EncCiphertext::Encrypted(b) => Some(b.clone()),
            _ => None,
        })
        .find(|b| b.len() == 580)
        .expect("密文");
    let mut bytes = pczt.serialize().unwrap();
    let at = bytes.windows(ciphertext.len()).position(|w| w == ciphertext.as_slice()).expect("密文原样出现在序列化里");
    bytes[at + 200] ^= 0x01;
    assert_eq!(code(pczt_review(bytes, k.fvk.clone(), VaultNetwork::Testnet)), "memo_unverifiable");
}

/// 与扩展共用的合成样本(SHA-256 2a387348…fc30):付款 100000、手续费 10000,填充在 action 0,真实花费在 action 1
#[test]
fn the_shared_payment_plus_change_sample_is_reviewed_and_signed_the_same_way() {
    let pczt_bytes = include_bytes!("../fixtures/ironwood_payment_change.pczt").to_vec();
    let fvk = hex_to_bytes(concat!(
        "1111111111111111111111111111111111111111111111111111111111111111",
        "f226a3f879ebe21abfafccb6c521ca749e63ac17fd2cd17870aa72de12d8330d",
        "047c00ab5e0feca61a461858bb0b15d55f29763a0a282825acebd58698937d24"
    ));
    let payee = hex_to_bytes("cee87779926d17b1d3de99a6386bb76677b45939ede36b5e253314c1da24b9642d8474b8de3764accdb63b");
    let ak = fvk[..32].to_vec();

    let pczt = Pczt::parse(&pczt_bytes).unwrap();
    let set = pczt_signer_core::material::select_signing_set(&pczt, &ak.clone().try_into().unwrap()).unwrap();
    assert_eq!(set.real_indices(), vec![1], "真实花费在 action 1");
    assert_eq!(set.padding, vec![0], "填充在 action 0");

    // 只有真实花费的 alpha(一个)
    let alphas: Vec<Vec<u8>> = set.real.iter().map(|m| m.alpha.to_vec()).collect();
    let sighash = pczt_sighash(pczt_bytes.clone()).unwrap();
    let summary = pczt_verify_signing_request(pczt_bytes.clone(), ak.clone(), sighash.clone(), alphas).unwrap();
    assert_eq!(summary.actions.iter().map(|a| a.index).collect::<Vec<_>>(), vec![1]);

    // 审核:付款 100000 给固定收款方,手续费 10000,空 memo
    let review = pczt_review(pczt_bytes, fvk, VaultNetwork::Testnet).unwrap();
    assert_eq!(review.sighash, sighash);
    assert_eq!(review.fee_zat, 10_000);
    assert_eq!(review.total_to_others_zat, 100_000);
    assert_eq!(review.expiry_height, 4_134_041);
    assert_eq!(review.spends.iter().map(|s| s.action_index).collect::<Vec<_>>(), vec![1]);
    let payment = review.outputs.iter().find(|o| !o.is_change).unwrap();
    assert_eq!(payment.recipient, payee);
    assert_eq!(payment.memo, MemoState::Empty);
    println!("shared sample: sighash={} change={}", hex_of(&review.sighash), review.total_change_zat);
}

fn hex_to_bytes(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}

fn hex_of(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// 直接用 OVK 从 PCZT 恢复出每个输出的准确 512 字节 memo(与审核用的是同一条恢复路径,独立于 `parse_memo`)
fn raw_memos(pczt: &Pczt, fvk_bytes: &[u8]) -> Vec<(u32, [u8; 512])> {
    use orchard::keys::{FullViewingKey, Scope};
    use pczt::roles::verifier::Verifier;
    let fvk = FullViewingKey::from_bytes(&fvk_bytes.try_into().unwrap()).unwrap();
    let ovk = fvk.to_ovk(Scope::External);
    let mut out = Vec::new();
    Verifier::new(pczt.clone())
        .with_ironwood::<(), _>(|bundle| {
            let bv = *bundle.bundle_version();
            for (i, action) in bundle.actions().iter().enumerate() {
                if let Ok(Some((_, _, memo))) = action.recover_output_with_ovk(&ovk, bv) {
                    out.push((i as u32, memo));
                }
            }
            Ok(())
        })
        .unwrap();
    out
}

#[test]
fn memo_display_state_never_hides_what_the_raw_512_bytes_say() {
    use crate::pczt_review::parse_memo;
    let pad = |head: &[u8]| {
        let mut m = [0u8; 512];
        m[..head.len()].copy_from_slice(head);
        m
    };

    // ZIP-302:F6 加全零是标准"无 memo";全零是空文本。两者展示都是"无备注",但原始字节不同,核对必须看原始字节
    assert_eq!(parse_memo(&pad(&[0xF6])), MemoState::Empty);
    assert_eq!(parse_memo(&[0u8; 512]), MemoState::Empty);
    assert_ne!(pad(&[0xF6]), [0u8; 512]);

    // 文本:去补零后展示,UTF-8 多字节照常
    assert_eq!(parse_memo(&pad(b"invoice 7")), MemoState::Text { text: "invoice 7".into() });
    assert_eq!(parse_memo(&pad("付款 7".as_bytes())), MemoState::Text { text: "付款 7".into() });
    let full = [b'a'; 512];
    assert_eq!(parse_memo(&full), MemoState::Text { text: "a".repeat(512) });

    // 其余一律是非文本,并带着准确的 512 字节(首版会因此拒签)
    let f6_dirty = pad(&[0xF6, 0, 0, 1]);
    assert_eq!(parse_memo(&f6_dirty), MemoState::Binary { bytes: f6_dirty.to_vec() });
    let reserved = pad(&[0xF5, b'x']);
    assert_eq!(parse_memo(&reserved), MemoState::Binary { bytes: reserved.to_vec() });
    let arbitrary = pad(&[0xFF, 1, 2, 3]);
    assert_eq!(parse_memo(&arbitrary), MemoState::Binary { bytes: arbitrary.to_vec() });
    let bad_utf8 = pad(&[0x41, 0xC3, 0x28]);
    assert_eq!(parse_memo(&bad_utf8), MemoState::Binary { bytes: bad_utf8.to_vec() });
}

#[test]
fn the_reviewed_memo_matches_the_exact_bytes_recovered_from_the_pczt() {
    let c = run_ceremony(2, 2);
    let k = fvk_for(&c, &keyset_generate_qsk());
    for text in [&b""[..], b"invoice 7", "付款 7".as_bytes()] {
        let pczt = build_payment(&k.fvk, true, text);
        let raw = raw_memos(&pczt, &k.fvk);
        let review = pczt_review(pczt.clone().serialize().unwrap(), k.fvk.clone(), VaultNetwork::Testnet).unwrap();
        let payment = review.outputs.iter().find(|o| !o.is_change).unwrap();
        let (_, bytes) = raw.iter().find(|(i, _)| *i == payment.action_index).expect("付款输出能恢复");

        // 准确字节:构造器把文本补零到 512。空文本是全零,**不是**标准"无 memo"标记 F6(那个由 `MemoBytes::empty()` 产生,
        // 见下面的共享样本);两者展示都是"无备注",原始字节不同
        let mut expect = [0u8; 512];
        expect[..text.len()].copy_from_slice(text);
        assert_eq!(bytes, &expect, "原始 512 字节");
        // 展示状态由同一份字节得出,没有第二条路径
        assert_eq!(payment.memo, crate::pczt_review::parse_memo(bytes));
    }

    // 共享样本的付款是标准"无 memo"(F6 加全零),不是全零空文本
    let sample = Pczt::parse(include_bytes!("../fixtures/ironwood_payment_change.pczt")).unwrap();
    let fvk = hex_to_bytes(concat!(
        "1111111111111111111111111111111111111111111111111111111111111111",
        "f226a3f879ebe21abfafccb6c521ca749e63ac17fd2cd17870aa72de12d8330d",
        "047c00ab5e0feca61a461858bb0b15d55f29763a0a282825acebd58698937d24"
    ));
    let memos = raw_memos(&sample, &fvk);
    assert!(!memos.is_empty());
    for (_, m) in &memos {
        let mut expect = [0u8; 512];
        expect[0] = 0xF6;
        assert_eq!(m, &expect);
    }
}
