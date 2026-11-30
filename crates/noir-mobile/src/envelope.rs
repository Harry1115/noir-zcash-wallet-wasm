//! 信封与批量消息的编解码(格式由 frost-vault-core 定义,29 字节定长头)。

use frost_vault_core::custody;
use frost_vault_core::protocol::{self, Envelope, MsgType, COORDINATOR_SLOT};
use rand_core::OsRng;

use crate::error::bad_input;
use crate::{from_map, session_id16, to_map, NoirError, SlotBytes};

/// 解码后的信封
#[derive(uniffi::Record, Clone)]
pub struct EnvelopeInfo {
    pub msg_type: u8,
    pub round: u8,
    pub sender: u8,
    pub recipient: u8,
    pub sequence: u32,
    pub session_id: Vec<u8>,
    pub payload: Vec<u8>,
}

/// 严格解码一个信封(未知类型、长度不符、多余字节都会拒绝)
#[uniffi::export]
pub fn envelope_decode(bytes: Vec<u8>) -> Result<EnvelopeInfo, NoirError> {
    let env = Envelope::decode(&bytes).map_err(bad_input)?;
    Ok(EnvelopeInfo {
        msg_type: env.msg_type.to_byte(),
        round: env.round,
        sender: env.sender,
        recipient: env.recipient,
        sequence: env.sequence,
        session_id: env.session_id.to_vec(),
        payload: env.payload,
    })
}

/// 构造信封。`msg_type` 必须是协议表中已存在的类型
#[uniffi::export]
pub fn envelope_build(
    msg_type: u8,
    round: u8,
    sender: u8,
    recipient: u8,
    sequence: u32,
    session_id: Vec<u8>,
    payload: Vec<u8>,
) -> Result<Vec<u8>, NoirError> {
    let msg_type = MsgType::from_byte(msg_type).ok_or_else(|| NoirError::InvalidInput { message: "unknown msg_type".into() })?;
    let env = Envelope::new(msg_type, round, sender, recipient, sequence, session_id16(&session_id)?, payload).map_err(bad_input)?;
    Ok(env.encode())
}

/// Coordinator 保留槽位(0xFE)
#[uniffi::export]
pub fn coordinator_slot() -> u8 {
    COORDINATOR_SLOT
}

/// 协议表中的消息类型编号(按名字)。已定义载荷的类型:dkgR1 dkgR1Bundle dkgR2Batch dkgR2Inbox signInit signCommitments signPayload signShare。
/// 其余(pairInvite、rosterLock、keysetSetup 等)在合约端尚无载荷格式,这里一律拒绝,避免形成事实上的约定。
#[uniffi::export]
pub fn msg_type_code(name: String) -> Result<u8, NoirError> {
    let t = match name.as_str() {
        "dkgR1" => MsgType::DkgR1,
        "dkgR1Bundle" => MsgType::DkgR1Bundle,
        "dkgR2Batch" => MsgType::DkgR2Batch,
        "dkgR2Inbox" => MsgType::DkgR2Inbox,
        "signInit" => MsgType::SignInit,
        "signCommitments" => MsgType::SignCommitments,
        "signPayload" => MsgType::SignPayload,
        "signShare" => MsgType::SignShare,
        "signReject" => MsgType::SignReject,
        "signResult" => MsgType::SignResult,
        other => return Err(NoirError::InvalidInput { message: format!("{other} is unknown or has no defined payload yet") }),
    };
    Ok(t.to_byte())
}

/// 把一组按 slot 索引的消息打包为一个信封载荷
#[uniffi::export]
pub fn batch_pack(items: Vec<SlotBytes>) -> Result<Vec<u8>, NoirError> {
    protocol::pack_batch(&to_map(&items)?).map_err(bad_input)
}

/// `batch_pack` 的严格逆操作
#[uniffi::export]
pub fn batch_unpack(bytes: Vec<u8>) -> Result<Vec<SlotBytes>, NoirError> {
    Ok(from_map(&protocol::unpack_batch(&bytes).map_err(bad_input)?))
}

/// 新的 16 字节会话 ID(系统熵)。不要用计数器或时间戳:重复的 ID 会让过期的会话标记看起来像当前会话
#[uniffi::export]
pub fn new_session_id() -> Vec<u8> {
    custody::new_session_id(&mut OsRng).to_vec()
}
