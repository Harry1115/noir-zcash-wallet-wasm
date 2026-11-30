//! 签名前对 PCZT 的独立检查(Signer 一侧)。
//!
//! 现状:验证的是**交易形态、sighash、每个 action 的 rk**。输出金额/收款方/Memo 的审查
//! (旧版 Orchard 实现在 `attic/orchard_v1/pczt_review.rs`)尚未移植到 Ironwood,因此界面不能
//! 把"检查通过"当作"金额已核实"。

use pczt::Pczt;
use pczt_signer_core::gate::{self, PcztShape, Refusal};
use pczt_signer_core::material::{self, MaterialError};
use pczt_signer_core::sighash::{self, SighashError};

use crate::error::{bad_input, rejected};
use crate::{array32, NoirError};

/// 一个 action 的公开信息
#[derive(uniffi::Record)]
pub struct ActionInfo {
    pub index: u32,
    pub rk: Vec<u8>,
}

/// 通过检查后的交易概要,供界面展示
#[derive(uniffi::Record)]
pub struct PcztRequestSummary {
    /// 手机自己从 PCZT 重算的 sighash
    pub sighash: Vec<u8>,
    pub actions: Vec<ActionInfo>,
}

fn parse(bytes: &[u8]) -> Result<Pczt, NoirError> {
    Pczt::parse(bytes).map_err(|e| bad_input(format!("{e:?}")))
}

pub(crate) fn refusal_error(r: &Refusal) -> NoirError {
    rejected(refusal_code(r), r.to_string())
}

fn refusal_code(r: &Refusal) -> &'static str {
    match r {
        Refusal::TxVersion(_) => "unsupported_tx_version",
        Refusal::Branch(_) => "unsupported_branch",
        Refusal::NoSpends => "no_spend",
        Refusal::OrchardActions(_) => "unsupported_orchard",
        Refusal::Sapling { .. } => "unsupported_sapling",
        Refusal::TransparentInputs(_) => "unsupported_transparent_input",
        Refusal::TransparentOutputs(_) => "unsupported_transparent_output",
    }
}

fn material_error(e: MaterialError) -> NoirError {
    let code = match e {
        MaterialError::RkMismatch { .. } => "rk_mismatch",
        MaterialError::AlphaCount { .. } => "alpha_count",
        MaterialError::MissingRk { .. } => "missing_rk",
        MaterialError::Unreadable => "unreadable",
        MaterialError::ForeignSpend { .. } => "foreign_spend",
        MaterialError::UnsignedFiller { .. } => "unsigned_filler",
        MaterialError::NoRealSpends => "no_real_spend",
        // 该花费已经带有本组的签名:要么是重放,要么是已经收集过这一次份额。
        MaterialError::AlreadySigned { .. } => "already_signed",
    };
    rejected(code, e.to_string())
}

/// 准入检查:只允许 V6、Ironwood-only、无 transparent/Sapling/Orchard。不通过即拒签
#[uniffi::export]
pub fn pczt_check(pczt_bytes: Vec<u8>) -> Result<(), NoirError> {
    let pczt = parse(&pczt_bytes)?;
    gate::check(&PcztShape::of(&pczt)).map_err(|r| rejected(refusal_code(&r), r.to_string()))
}

/// 手机自己从 PCZT 重算 sighash(绝不使用协调者给的值)
#[uniffi::export]
pub fn pczt_sighash(pczt_bytes: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    let pczt = parse(&pczt_bytes)?;
    gate::check(&PcztShape::of(&pczt)).map_err(|r| rejected(refusal_code(&r), r.to_string()))?;
    let digest = sighash::shielded_sighash(pczt).map_err(|_| rejected("sighash_uncomputable", "cannot compute a shielded sighash"))?;
    Ok(digest.to_vec())
}

/// 对一个签名请求做完整检查:准入 → sighash 一致 → 本群要签的每个 action 的 `rk == ak + alpha·G`(填充 action 按规则放过)。
/// 任何一步失败都返回 `PcztRejected`,调用方必须拒签。通过后才可以 `approve`
#[uniffi::export]
pub fn pczt_verify_signing_request(
    pczt_bytes: Vec<u8>,
    group_verifying_key: Vec<u8>,
    claimed_sighash: Vec<u8>,
    alphas: Vec<Vec<u8>>,
) -> Result<PcztRequestSummary, NoirError> {
    let ak = array32(&group_verifying_key, "group_verifying_key")?;
    let claimed = array32(&claimed_sighash, "sighash")?;
    let alphas: Vec<[u8; 32]> = alphas.iter().map(|a| array32(a, "alpha")).collect::<Result<_, _>>()?;

    let pczt = parse(&pczt_bytes)?;
    gate::check(&PcztShape::of(&pczt)).map_err(|r| rejected(refusal_code(&r), r.to_string()))?;

    let recomputed = sighash::verify_shielded_sighash(pczt.clone(), &claimed).map_err(|e| match e {
        SighashError::Mismatch { .. } => rejected("sighash_mismatch", e.to_string()),
        SighashError::Uncomputable => rejected("sighash_uncomputable", e.to_string()),
    })?;

    // 只有 rk 确为 ak + alpha·G 的 action 才由本群签名;其余必须是"零值且已签名"的填充,否则拒签。
    // 集合由手机从 PCZT 自己推导,不信任协调者。alphas 只给集合内的 action,按 bundle 顺序一一对应
    // (nonce、承诺、份额也只有这么多);写回签名用的是原始 action 索引。
    let set = material::select_signing_set(&pczt, &ak).map_err(material_error)?;
    if alphas.len() != set.real.len() {
        return Err(material_error(MaterialError::AlphaCount { actions: set.real.len(), alphas: alphas.len() }));
    }
    for (m, alpha) in set.real.iter().zip(alphas.iter()) {
        // 用协调者给的 alpha 重新校验 rk:alpha 被换、重复或乱序时这里报 rk_mismatch
        let supplied = material::SpendMaterial { action_index: m.action_index, alpha: *alpha, rk: m.rk };
        supplied.verify_rk(&ak).map_err(material_error)?;
    }
    Ok(PcztRequestSummary {
        sighash: recomputed.to_vec(),
        actions: set.real.iter().map(|m| ActionInfo { index: m.action_index, rk: m.rk.to_vec() }).collect(),
    })
}
