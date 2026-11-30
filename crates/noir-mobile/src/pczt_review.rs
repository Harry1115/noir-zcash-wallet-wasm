//! 手机端对 Ironwood 交易的输出审查:金额、收款方、Memo、手续费。
//!
//! 原则:不相信 Extension 给的摘要或 Hash;自己解析、自己重算;验证所需数据不足一律拒签。
//! 与 `pczt_check`(形态、sighash、rk)配合使用:先 `pczt_review` 给用户看,再 `pczt_verify_signing_request`,最后才能批准。
//!
//! 要求 PCZT 带齐:花费与输出的金额、接收地址、`rseed`、`rcv`、`alpha`;所有输出都能被本钱包的 ivk 或 ovk 解密
//! (Extension 构造交易时必须使用本钱包的 OVK),否则按 D7 拒签。

use orchard::keys::{FullViewingKey, PreparedIncomingViewingKey, Scope};
use pczt::roles::verifier::{OrchardError, Verifier};
use pczt::Pczt;
use pczt_signer_core::gate::{self, PcztShape};
use pczt_signer_core::material;
use pczt_signer_core::sighash;
use zcash_address::unified::{Address as UnifiedAddress, Container, Encoding, Receiver, Revision, Uitem};
use zcash_protocol::consensus::Parameters;

use crate::error::rejected;
use crate::keyset::VaultNetwork;
use crate::NoirError;

/// Memo 状态
#[derive(uniffi::Enum, Clone, Debug, PartialEq, Eq)]
pub enum MemoState {
    /// 无 Memo
    Empty,
    /// UTF-8 文本
    Text { text: String },
    /// 非文本(二进制/保留类型),原样给出 512 字节
    Binary { bytes: Vec<u8> },
}

/// 一个经验证的输出
#[derive(uniffi::Record, Clone, Debug)]
pub struct ReviewedOutput {
    pub action_index: u32,
    /// 43 字节 Orchard 协议原始地址
    pub recipient: Vec<u8>,
    /// 只含 Orchard 接收者的 Unified Address
    pub address: String,
    pub amount_zat: u64,
    /// 收款方是本钱包(找零或自付)
    pub is_change: bool,
    pub memo: MemoState,
}

/// 需要本机签名的真实花费
#[derive(uniffi::Record, Clone, Debug)]
pub struct ReviewedSpend {
    pub action_index: u32,
    pub amount_zat: u64,
    pub nullifier: Vec<u8>,
    /// `rk = ak + alpha·G`,已验证
    pub rk: Vec<u8>,
    /// PCZT 里的 `alpha`
    pub alpha: Vec<u8>,
}

/// 审查结果
#[derive(uniffi::Record, Clone, Debug)]
pub struct PcztReview {
    /// 本地重算的 sighash
    pub sighash: Vec<u8>,
    pub tx_version: u32,
    pub consensus_branch_id: u32,
    pub expiry_height: u32,
    pub spends: Vec<ReviewedSpend>,
    /// 非零值的输出(零值填充不展示)
    pub outputs: Vec<ReviewedOutput>,
    pub total_spent_zat: u64,
    pub total_to_others_zat: u64,
    pub total_change_zat: u64,
    pub fee_zat: u64,
}

pub(crate) fn parse_memo(memo: &[u8; 512]) -> MemoState {
    // ZIP-302:首字节 0xF6 且其余全 0 为"无 Memo";0x00..=0xF4 为 UTF-8 文本;其余为保留/二进制
    if memo[0] == 0xF6 && memo[1..].iter().all(|b| *b == 0) {
        return MemoState::Empty;
    }
    if memo[0] <= 0xF4 {
        let end = memo.iter().rposition(|b| *b != 0).map(|i| i + 1).unwrap_or(0);
        if end == 0 {
            return MemoState::Empty;
        }
        if let Ok(t) = core::str::from_utf8(&memo[..end]) {
            return MemoState::Text { text: t.to_string() };
        }
    }
    MemoState::Binary { bytes: memo.to_vec() }
}

fn ua_for(raw: &[u8; 43], network: VaultNetwork) -> Result<String, NoirError> {
    let ua = UnifiedAddress::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard(*raw))])
        .map_err(|e| rejected("address_encode", format!("{e:?}")))?;
    Ok(ua.encode(&crate::keyset::consensus_network(network).network_type()))
}

/// 对 PCZT 做完整的输出审查。任何一项失败都返回 `PcztRejected`,调用方不得继续
#[uniffi::export]
pub fn pczt_review(pczt_bytes: Vec<u8>, fvk: Vec<u8>, network: VaultNetwork) -> Result<PcztReview, NoirError> {
    let fvk_arr: [u8; 96] = fvk.try_into().map_err(|_| NoirError::InvalidInput { message: "fvk must be 96 bytes".into() })?;
    let fvk = FullViewingKey::from_bytes(&fvk_arr).ok_or(NoirError::InvalidInput { message: "invalid fvk".into() })?;
    let pczt = Pczt::parse(&pczt_bytes).map_err(|e| rejected("parse", format!("{e:?}")))?;

    // ── 范围门禁(形态、版本、池)与网络 ──
    gate::check(&PcztShape::of(&pczt)).map_err(|r| crate::pczt_check::refusal_error(&r))?;
    let g = pczt.global();
    let expected_coin = match network {
        VaultNetwork::Mainnet => 133,
        VaultNetwork::Testnet => 1,
    };
    if *g.coin_type() != expected_coin {
        return Err(rejected("wrong_network", format!("coin type {} != {}", g.coin_type(), expected_coin)));
    }
    let (tx_version, branch, expiry) = (*g.tx_version(), *g.consensus_branch_id(), *g.expiry_height());
    let declared_sum = *pczt.ironwood().value_sum();

    // ── 本地重算 sighash ──
    let digest = sighash::shielded_sighash(pczt.clone()).map_err(|e| rejected("sighash_uncomputable", e.to_string()))?;

    // PCZT 自带的 alpha(按 action 顺序),用于展示;与协调者给的 alpha 的一致性由 pczt_verify_signing_request 保证
    let pczt_alphas = material::extract_alphas(&pczt).map_err(|e| rejected("missing_alpha", e.to_string()))?;

    let ivks = [PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::External)), PreparedIncomingViewingKey::new(&fvk.to_ivk(Scope::Internal))];
    let ovks = [fvk.to_ovk(Scope::External), fvk.to_ovk(Scope::Internal)];

    let mut spends = Vec::new();
    let mut outputs = Vec::new();
    let (mut total_in, mut total_out, mut to_others, mut change) = (0u64, 0u64, 0u64, 0u64);

    let verified = Verifier::new(pczt.clone()).with_ironwood::<NoirError, _>(|bundle| {
        let bv = *bundle.bundle_version();
        for (i, action) in bundle.actions().iter().enumerate() {
            let idx = i as u32;
            let spend = action.spend();
            let output = action.output();
            let bad = |code: &str, m: String| OrchardError::Custom(rejected(code, format!("action {i}: {m}")));

            if spend.dummy_sk().is_some() {
                return Err(bad("dummy_sk_present", "PCZT must not carry dummy_sk".into()));
            }
            action.verify_cv_net().map_err(|e| bad("cv_net", format!("{e:?}")))?;

            let spend_value = spend.value().ok_or_else(|| bad("missing_spend_value", "spend value withheld".into()))?.inner();
            let out_value = output.value().ok_or_else(|| bad("missing_output_value", "output value withheld".into()))?.inner();
            let addr = output.recipient().ok_or_else(|| bad("missing_recipient", "output recipient withheld".into()))?;
            let recipient_raw = addr.to_raw_address_bytes();

            output.verify_note_commitment(spend).map_err(|e| bad("note_commitment", format!("{e:?}")))?;

            // 零值且已被 IO Finalizer 签名的花费是填充;其余必须属于本钱包
            let is_dummy_spend = spend_value == 0 && spend.spend_auth_sig().is_some();
            if !is_dummy_spend {
                spend.verify_nullifier(Some(&fvk)).map_err(|e| bad("spend_not_ours", format!("{e:?}")))?;
                spend.verify_rk(Some(&fvk)).map_err(|e| bad("rk", format!("{e:?}")))?;
                if spend.spend_auth_sig().is_some() {
                    return Err(bad("spend_already_signed", "real spend already carries a signature".into()));
                }
                let alpha = pczt_alphas.get(i).ok_or_else(|| bad("missing_alpha", "alpha withheld".into()))?;
                total_in = total_in.checked_add(spend_value).ok_or_else(|| bad("overflow", "input overflow".into()))?;
                spends.push(ReviewedSpend {
                    action_index: idx,
                    amount_zat: spend_value,
                    nullifier: spend.nullifier().to_bytes().to_vec(),
                    rk: <[u8; 32]>::from(spend.rk()).to_vec(),
                    alpha: alpha.to_vec(),
                });
            }
            total_out = total_out.checked_add(out_value).ok_or_else(|| bad("overflow", "output overflow".into()))?;

            if out_value == 0 {
                continue;
            }
            let is_ours = fvk.scope_for_address(&addr).is_some();
            let address = ua_for(&recipient_raw, network).map_err(OrchardError::Custom)?;
            if let Some(user) = output.user_address() {
                let (_, _, parsed) = UnifiedAddress::decode(user).map_err(|e| bad("user_address", format!("cannot parse: {e:?}")))?;
                let has = parsed.items().iter().any(|r| matches!(r, Receiver::Orchard(b) if *b == recipient_raw));
                if !has {
                    return Err(bad("user_address_mismatch", "user_address does not contain recipient".into()));
                }
            }

            // Memo 必须能解密验证(D7):依次尝试 ivk、ovk,并核对解出的 note 与声称一致
            let mut memo = None;
            for ivk in &ivks {
                if let Ok(Some((note, a, m))) = action.decrypt_output_with_ivk(ivk, bv) {
                    if a == addr && note.value().inner() == out_value {
                        memo = Some(m);
                        break;
                    }
                }
            }
            if memo.is_none() {
                for ovk in &ovks {
                    if let Ok(Some((note, a, m))) = action.recover_output_with_ovk(ovk, bv) {
                        if a == addr && note.value().inner() == out_value {
                            memo = Some(m);
                            break;
                        }
                    }
                }
            }
            let memo = memo.ok_or_else(|| bad("memo_unverifiable", "cannot decrypt output with this wallet's ivk/ovk, memo is unverifiable".into()))?;

            if is_ours {
                change = change.saturating_add(out_value);
            } else {
                to_others = to_others.saturating_add(out_value);
            }
            outputs.push(ReviewedOutput { action_index: idx, recipient: recipient_raw.to_vec(), address, amount_zat: out_value, is_change: is_ours, memo: parse_memo(&memo) });
        }
        Ok(())
    });
    match verified {
        Ok(_) => {}
        Err(OrchardError::Custom(e)) => return Err(e),
        Err(e) => return Err(rejected("ironwood_parse", format!("{e:?}"))),
    }

    if spends.is_empty() {
        return Err(rejected("no_spend", "no spend of this wallet to sign"));
    }
    if total_in < total_out {
        return Err(rejected("negative_fee", "outputs exceed inputs"));
    }
    let fee = total_in - total_out;
    // 申报的 value_sum 必须等于逐项算出的净值,防止被篡改的手续费展示
    if declared_sum != (fee, false) && !(fee == 0 && declared_sum.0 == 0) {
        return Err(rejected("value_sum_mismatch", format!("declared {declared_sum:?}, computed fee {fee}")));
    }

    Ok(PcztReview {
        sighash: digest.to_vec(),
        tx_version,
        consensus_branch_id: branch,
        expiry_height: expiry,
        spends,
        outputs,
        total_spent_zat: total_in,
        total_to_others_zat: to_others,
        total_change_zat: change,
        fee_zat: fee,
    })
}
