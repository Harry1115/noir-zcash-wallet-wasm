//! 签名会话(Signer 一侧)。持有 Key Share 与 nonce;nonce 用过即销毁,不能重用。
//!
//! 流程:`init`(收 SIGN_INIT,回 SIGN_COMMITMENTS)→ `payload`(收 SIGN_PAYLOAD,得到待验证的材料)
//! → 调用方用 `pczt_verify_signing_request` 验证并经用户确认 → `approve` → `share`(回 SIGN_SHARE)。

use frost_vault_core::protocol::{decode_sign_result, Envelope, RejectCode};
use frost_vault_core::session::SignerSession as CoreSession;
use frost_vault_core::state::NonceState;
use frost_vault_core::threshold::{self, KeyPackage};
use rand_core::OsRng;
use std::collections::BTreeMap;
use std::sync::Mutex;

use crate::error::{bad_input, proto};
use crate::{session_id16, NoirError};

/// SIGN_PAYLOAD 里需要验证的材料
#[derive(uniffi::Record)]
pub struct SignPayloadMaterial {
    /// 协调者声称的 sighash(32 字节),必须与手机从 PCZT 重算的值一致
    pub sighash: Vec<u8>,
    /// 每个 action 的 alpha(各 32 字节)
    pub alphas: Vec<Vec<u8>>,
}

/// nonce 状态:0 创建 1 已承诺 2 已消耗 3 已销毁
#[derive(uniffi::Object)]
pub struct SignerSession {
    inner: Mutex<Inner>,
}

struct Inner {
    session: CoreSession,
    key_package: KeyPackage,
}

#[uniffi::export]
impl SignerSession {
    /// `my_slot` 是本设备在名单里的 slot(0 起),`participants` 是名单总人数
    #[uniffi::constructor]
    pub fn new(session_id: Vec<u8>, my_slot: u8, participants: u16, key_package: Vec<u8>) -> Result<Self, NoirError> {
        let session_id = session_id16(&session_id)?;
        let mut identifiers = BTreeMap::new();
        for slot in 0..participants {
            identifiers.insert(slot as u8, threshold::slot_identifier(slot as u8).map_err(proto)?);
        }
        let key_package = KeyPackage::deserialize(&key_package).map_err(proto)?;
        Ok(Self { inner: Mutex::new(Inner { session: CoreSession::new(session_id, my_slot, identifiers), key_package }) })
    }

    /// 收 SIGN_INIT,返回要发回的 SIGN_COMMITMENTS 信封
    pub fn init(&self, envelope: Vec<u8>) -> Result<Vec<u8>, NoirError> {
        let env = Envelope::decode(&envelope).map_err(bad_input)?;
        let mut guard = self.inner.lock().map_err(|_| poisoned())?;
        let Inner { session, key_package } = &mut *guard;
        let out = session.on_init(&env, key_package, &mut OsRng).map_err(proto)?;
        Ok(out.encode())
    }

    /// 收 SIGN_PAYLOAD。返回的材料必须先验证(见 `pczt_verify_signing_request`)再 `approve`
    pub fn payload(&self, envelope: Vec<u8>) -> Result<SignPayloadMaterial, NoirError> {
        let env = Envelope::decode(&envelope).map_err(bad_input)?;
        let material = self.inner.lock().map_err(|_| poisoned())?.session.on_payload(&env).map_err(proto)?;
        Ok(SignPayloadMaterial { sighash: material.sighash.to_vec(), alphas: material.alphas.iter().map(|a| a.to_vec()).collect() })
    }

    /// 记录用户已确认。只有此后才能产生签名份额
    pub fn approve(&self) -> Result<(), NoirError> {
        self.inner.lock().map_err(|_| poisoned())?.session.approve().map_err(proto)
    }

    /// 产生 SIGN_SHARE 信封,同时销毁 nonce
    pub fn share(&self) -> Result<Vec<u8>, NoirError> {
        let mut guard = self.inner.lock().map_err(|_| poisoned())?;
        let Inner { session, key_package } = &mut *guard;
        Ok(session.share(key_package).map_err(proto)?.encode())
    }

    /// 不产生签名份额,结束会话:返回 `SIGN_REJECT` 信封(合约端的编码,round 与序号由会话决定)。
    /// `code`:1 用户拒绝,2 本机验证未通过,3 载荷无法解析,4 会话已过期。`note` 留空,不要放交易内容。
    /// 已经产生份额之后不能再拒绝
    pub fn reject(&self, code: u8, note: String) -> Result<Vec<u8>, NoirError> {
        let code = RejectCode::from_byte(code).ok_or_else(|| crate::bad_input_msg("unknown reject code"))?;
        let mut guard = self.inner.lock().map_err(|_| poisoned())?;
        Ok(guard.session.reject(code, &note).map_err(proto)?.encode())
    }

    /// 当前阶段名,用于日志
    pub fn phase(&self) -> Result<String, NoirError> {
        Ok(format!("{:?}", self.inner.lock().map_err(|_| poisoned())?.session.phase()))
    }

    /// 每个 action 的 nonce 状态:0 创建 1 已承诺 2 已消耗 3 已销毁
    pub fn nonce_states(&self) -> Result<Vec<u8>, NoirError> {
        let guard = self.inner.lock().map_err(|_| poisoned())?;
        Ok(guard
            .session
            .nonce_states()
            .iter()
            .map(|s| match s {
                NonceState::Created => 0,
                NonceState::Committed => 1,
                NonceState::Consumed => 2,
                NonceState::Destroyed => 3,
            })
            .collect())
    }
}

fn poisoned() -> NoirError {
    NoirError::Protocol { message: "signer session state is poisoned".into() }
}

/// 扩展发来的 `SIGN_RESULT`(已解析)
#[derive(uniffi::Record)]
pub struct SignResultInfo {
    /// 内层信封的发件 slot,调用方必须核对它是协调者
    pub sender: u8,
    /// 内层信封的序号,调用方按发件人要求严格递增
    pub sequence: u32,
    /// 内层信封的会话 ID(16 字节),调用方必须核对它是本次签名会话
    pub session_id: Vec<u8>,
    /// 0 已聚合并广播,1 聚合或广播失败
    pub status: u8,
    /// 交易 ID(32 字节),只有 `status == 0` 时有值
    pub txid: Option<Vec<u8>>,
    /// 说明文字
    pub note: String,
}

/// 解析 `SIGN_RESULT` 信封:合约端的解码(含 round 与载荷形状的校验)。
/// 不检查发件人、会话与序号,那些属于调用方的会话状态
#[uniffi::export]
pub fn sign_result_decode(envelope: Vec<u8>) -> Result<SignResultInfo, NoirError> {
    let (env, status, txid, note) = decode_sign_result(&envelope).map_err(proto)?;
    Ok(SignResultInfo {
        sender: env.sender,
        sequence: env.sequence,
        session_id: env.session_id.to_vec(),
        status: status.to_byte(),
        txid: txid.map(|t| t.to_vec()),
        note,
    })
}
