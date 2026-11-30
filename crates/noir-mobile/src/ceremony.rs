//! DKG 分轮接口(本设备作为一个参与者)与参与者间的加密封装(Noise_KK)。
//!
//! 每轮的秘密状态(`secret`)只应保存在本设备的钥匙串里;广播与封装后的包可以经任何中继转发。

use frost_vault_core::seal;
use frost_vault_core::threshold::{self, PublicKeyPackage};
use rand_core::OsRng;
use std::collections::BTreeMap;

use crate::error::proto;
use crate::{from_map, to_map, NoirError, SlotBytes};

/// 第 1 轮输出
#[derive(uniffi::Record)]
pub struct DkgRound1Output {
    /// 本设备第 2 轮要用的秘密状态,绝不外传
    pub secret: Vec<u8>,
    /// 广播给所有其他参与者(含本次仪式的静态 X25519 公钥)
    pub broadcast: Vec<u8>,
}

/// 第 2 轮输出
#[derive(uniffi::Record)]
pub struct DkgRound2Output {
    pub secret: Vec<u8>,
    /// 发给各个 peer 的、已按接收者加密的包,按接收者 slot 索引
    pub outgoing: Vec<SlotBytes>,
    /// 全体参与者(含自己)的静态公钥,由第 1 轮广播得出,按 slot 索引
    pub statics: Vec<SlotBytes>,
}

/// 第 3 轮输出
#[derive(uniffi::Record)]
pub struct DkgFinalOutput {
    /// 本设备的 Key Share(KeyPackage),只能存入安全存储
    pub key_package: Vec<u8>,
    pub public_key_package: Vec<u8>,
    /// 群验证密钥 ak(32 字节)
    pub group_verifying_key: Vec<u8>,
    /// 本次仪式的静态 X25519 私钥,用于后续 KEYSET_SETUP 的加密消息;不能花费资金
    pub static_secret: Vec<u8>,
    pub static_public: Vec<u8>,
    /// 全体参与者(含自己)的静态公钥,按 slot 索引
    pub statics: Vec<SlotBytes>,
}

fn check_slot(participants: u16, slot: u8) -> Result<(), NoirError> {
    if slot as u16 >= participants {
        return Err(NoirError::InvalidInput { message: "slot is outside the roster".into() });
    }
    threshold::slot_identifier(slot).map_err(proto)?;
    Ok(())
}

fn without_self(all: BTreeMap<u8, Vec<u8>>, me: u8) -> BTreeMap<u8, Vec<u8>> {
    all.into_iter().filter(|(slot, _)| *slot != me).collect()
}

/// 第 1 轮。仅支持 2-of-2、2-of-3、3-of-3。
/// `session_id`(16 字节)是本次仪式的会话 ID:第 1 轮的秘密与广播都绑定到它,第 2、3 轮拒绝名为别的仪式的广播,
/// 同一份秘密不能用于两场仪式
#[uniffi::export]
pub fn dkg_part1(session_id: Vec<u8>, participants: u16, threshold: u16, slot: u8) -> Result<DkgRound1Output, NoirError> {
    check_slot(participants, slot)?;
    let session_id = crate::session_id16(&session_id)?;
    let out = threshold::dkg_part1(session_id, participants, threshold, slot, &mut OsRng).map_err(proto)?;
    Ok(DkgRound1Output { secret: out.secret, broadcast: out.broadcast })
}

/// 第 2 轮。`broadcasts` 是所有参与者(可含自己)的第 1 轮广播,按 slot 索引
#[uniffi::export]
pub fn dkg_part2(participants: u16, slot: u8, secret: Vec<u8>, broadcasts: Vec<SlotBytes>) -> Result<DkgRound2Output, NoirError> {
    check_slot(participants, slot)?;
    let peers = without_self(to_map(&broadcasts)?, slot);
    let out = threshold::dkg_part2(&secret, &peers).map_err(proto)?;
    Ok(DkgRound2Output { secret: out.secret, outgoing: from_map(&out.outgoing), statics: from_map(&out.statics) })
}

/// 第 3 轮。`incoming` 是发给本设备的第 2 轮包
#[uniffi::export]
pub fn dkg_part3(
    participants: u16,
    slot: u8,
    secret: Vec<u8>,
    broadcasts: Vec<SlotBytes>,
    incoming: Vec<SlotBytes>,
) -> Result<DkgFinalOutput, NoirError> {
    check_slot(participants, slot)?;
    let peers = without_self(to_map(&broadcasts)?, slot);
    let out = threshold::dkg_part3(&secret, &peers, &to_map(&incoming)?).map_err(proto)?;
    let package = PublicKeyPackage::deserialize(&out.public_key_package).map_err(proto)?;
    let ak = package.verifying_key().serialize().map_err(proto)?;
    Ok(DkgFinalOutput {
        key_package: out.key_package,
        public_key_package: out.public_key_package,
        group_verifying_key: ak,
        static_secret: out.static_secret,
        static_public: out.static_public,
        statics: from_map(&out.statics),
    })
}

/// 从某个设备的第 1 轮广播里取出它的静态公钥(32 字节)。解析交给合约端的 `static_public_of_broadcast`,这里不碰广播格式
#[uniffi::export]
pub fn dkg_broadcast_static_public(broadcast: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    threshold::static_public_of_broadcast(&broadcast).map_err(proto)
}

/// 参与者集合的 prologue:绑定全体参与者的 slot 与静态公钥。看到不同名单的设备打不开消息
#[uniffi::export]
pub fn sealed_prologue(statics: Vec<SlotBytes>) -> Result<Vec<u8>, NoirError> {
    if statics.is_empty() {
        return Err(NoirError::InvalidInput { message: "prologue needs at least one participant".into() });
    }
    let pairs: Vec<(u8, Vec<u8>)> = to_map(&statics)?.into_iter().collect();
    Ok(seal::ceremony_prologue(&pairs))
}

/// 加密给 `recipient_public`,只有对方能读(单条消息,无需往返)。用于 KEYSET_SETUP 分发 qsk
#[uniffi::export]
pub fn sealed_seal(sender_secret: Vec<u8>, recipient_public: Vec<u8>, prologue: Vec<u8>, plaintext: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    seal::seal(&sender_secret, &recipient_public, &prologue, &plaintext).map_err(proto)
}

/// 打开来自 `sender_public` 的加密消息;发送者、接收者、仪式或字节任一不对都会失败
#[uniffi::export]
pub fn sealed_open(recipient_secret: Vec<u8>, sender_public: Vec<u8>, prologue: Vec<u8>, ciphertext: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    seal::open(&recipient_secret, &sender_public, &prologue, &ciphertext).map_err(proto)
}
