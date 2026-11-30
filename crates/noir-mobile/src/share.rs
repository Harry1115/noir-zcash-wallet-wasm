//! Key Share 的存储记录与"会话进行中"标记。
//!
//! 记录本身是明文结构(带完整性校验与归属绑定),**加密由宿主负责**:Swift 侧存进 Keychain 前必须保护好。

use frost_vault_core::custody::{self, ShareIdentity};
use frost_vault_core::threshold::{Identifier, KeyPackage, PublicKeyPackage};
use reddsa::frost::redpallas::frost::keys::{SigningShare, VerifyingShare};
use zeroize::Zeroize;

use crate::error::proto;
use crate::{array32, session_id16, NoirError};

/// 恢复出来的分片记录
#[derive(uniffi::Record)]
pub struct ShareBackupInfo {
    pub slot: u8,
    pub device_id: Vec<u8>,
    pub vault_id: Vec<u8>,
    pub group_verifying_key: Vec<u8>,
    /// Key Share 本体,只交给 `SignerSession`
    pub key_package: Vec<u8>,
}

/// 把 Key Share 连同归属(群密钥、slot、设备、金库)封成一条记录。群密钥与 KeyPackage 不一致会拒绝
#[uniffi::export]
pub fn share_backup_encode(
    key_package: Vec<u8>,
    slot: u8,
    device_id: Vec<u8>,
    vault_id: Vec<u8>,
    group_verifying_key: Vec<u8>,
) -> Result<Vec<u8>, NoirError> {
    let kp = KeyPackage::deserialize(&key_package).map_err(proto)?;
    let group = array32(&group_verifying_key, "group_verifying_key")?;
    let actual = kp.verifying_key().serialize().map_err(proto)?;
    if actual.as_slice() != group {
        return Err(NoirError::InvalidInput { message: "key package belongs to another group".into() });
    }
    let backup = custody::ShareBackup::new(&kp, ShareIdentity { slot, device_id, vault_id }).map_err(proto)?;
    backup.to_bytes().map_err(proto)
}

/// 读取并校验记录。群密钥与 slot 由调用方给出,而不是从记录里读,防止恢复了别的金库的分片
#[uniffi::export]
pub fn share_backup_decode(bytes: Vec<u8>, group_verifying_key: Vec<u8>, expected_slot: u8) -> Result<ShareBackupInfo, NoirError> {
    let group = array32(&group_verifying_key, "group_verifying_key")?;
    let backup = custody::ShareBackup::from_bytes(&bytes, &group, expected_slot).map_err(proto)?;
    let key_package = backup.key_package().map_err(proto)?.serialize().map_err(proto)?;
    Ok(ShareBackupInfo {
        slot: backup.identity().slot,
        device_id: backup.identity().device_id.clone(),
        vault_id: backup.identity().vault_id.clone(),
        group_verifying_key: backup.group_verifying_key().to_vec(),
        key_package,
    })
}

/// 会话开始后立刻持久化的标记
#[uniffi::export]
pub fn session_marker_created(session_id: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    Ok(custody::marker_bytes(session_id16(&session_id)?, custody::SessionProgress::Created))
}

/// 承诺已发出后推进标记。此后 nonce 可能已在外部,该会话不能再恢复继续
#[uniffi::export]
pub fn session_marker_committed(session_id: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    Ok(custody::marker_bytes(session_id16(&session_id)?, custody::SessionProgress::Committed))
}

/// 份额已产生后推进标记
#[uniffi::export]
pub fn session_marker_consumed(session_id: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    Ok(custody::marker_bytes(session_id16(&session_id)?, custody::SessionProgress::Consumed))
}

/// 标记记录的进度:"created" / "committed" / "consumed"
#[uniffi::export]
pub fn session_marker_progress(marker: Vec<u8>) -> Result<String, NoirError> {
    let (_, progress) = custody::parse_marker(&marker).map_err(proto)?;
    Ok(match progress {
        custody::SessionProgress::Created => "created",
        custody::SessionProgress::Committed => "committed",
        custody::SessionProgress::Consumed => "consumed",
    }
    .to_string())
}

/// 对遗留标记的处置:"clean"(无遗留)、"discardable"(可直接丢弃)、"burned"(nonce 可能已泄露,必须放弃该会话)
#[uniffi::export]
pub fn session_marker_recover(marker: Option<Vec<u8>>) -> Result<String, NoirError> {
    Ok(match custody::recover_from_marker(marker.as_deref()).map_err(proto)? {
        custody::Recovery::Clean => "clean",
        custody::Recovery::Discardable { .. } => "discardable",
        custody::Recovery::Burned { .. } => "burned",
    }
    .to_string())
}

/// 标记所指的会话 ID;无遗留时为空
#[uniffi::export]
pub fn session_marker_session_id(marker: Option<Vec<u8>>) -> Result<Option<Vec<u8>>, NoirError> {
    Ok(custody::recover_from_marker(marker.as_deref()).map_err(proto)?.session_id().map(|id| id.to_vec()))
}

/// 由签名标量重建出的分片
#[derive(uniffi::Record)]
pub struct ShareScalarRestored {
    /// 这份分片属于哪个 slot(由公开的验证份额反查得出)
    pub slot: u8,
    /// 门限 M(`PublicKeyPackage` 里的 min_signers)
    pub threshold: u16,
    /// 参与者总数 N
    pub participants: u16,
    /// 可直接交给 `SignerSession` 与 `share_backup_encode` 的 KeyPackage
    pub key_package: Vec<u8>,
    pub group_verifying_key: Vec<u8>,
}

/// 取出 KeyPackage 里的签名标量:32 字节,Pallas 标量的规范编码。**这就是分片里全部的秘密**,调用方用完要清零。
#[uniffi::export]
pub fn share_scalar_extract(key_package: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    let kp = KeyPackage::deserialize(&key_package).map_err(proto)?;
    Ok(kp.signing_share().serialize())
}

/// 由签名标量与公开的 PublicKeyPackage 重建 KeyPackage。
///
/// slot、门限、群密钥都不由调用方给出,而是从 PublicKeyPackage 里取:标量对应的验证份额必须正好出现在其中,
/// 否则说明这个标量不属于这个金库,拒绝。标量不是规范编码(≥ 群阶)同样拒绝。
#[uniffi::export]
pub fn share_scalar_restore(scalar: Vec<u8>, public_key_package: Vec<u8>) -> Result<ShareScalarRestored, NoirError> {
    let mut scalar = scalar;
    let result = restore_from_scalar(&scalar, &public_key_package);
    scalar.zeroize();
    result
}

fn restore_from_scalar(scalar: &[u8], public_key_package: &[u8]) -> Result<ShareScalarRestored, NoirError> {
    let pkp = PublicKeyPackage::deserialize(public_key_package).map_err(proto)?;
    let threshold = pkp
        .min_signers()
        .ok_or_else(|| NoirError::InvalidInput { message: "public key package carries no threshold".into() })?;
    let signing_share = SigningShare::deserialize(scalar).map_err(proto)?;
    let verifying_share = VerifyingShare::from(signing_share.clone());

    let slot = (0..pkp.max_signers())
        .find(|slot| {
            Identifier::try_from(slot + 1).ok().and_then(|id| pkp.verifying_shares().get(&id)).is_some_and(|v| *v == verifying_share)
        })
        .ok_or_else(|| NoirError::InvalidInput { message: "this share does not belong to this vault".into() })?;
    let slot = u8::try_from(slot).map_err(|_| NoirError::InvalidInput { message: "slot out of range".into() })?;

    let identifier = Identifier::try_from(slot as u16 + 1).map_err(proto)?;
    let group = *pkp.verifying_key();
    let kp = KeyPackage::new(identifier, signing_share, verifying_share, group, threshold);
    Ok(ShareScalarRestored {
        slot,
        threshold,
        participants: pkp.max_signers(),
        key_package: kp.serialize().map_err(proto)?,
        group_verifying_key: group.serialize().map_err(proto)?,
    })
}

/// 持有分片证明的域分隔前缀:签名内容 = 前缀 ‖ 调用方的消息,避免这把密钥的签名被挪作他用
const SHARE_PROOF_DOMAIN: &[u8] = b"noir/share-proof/v1";

/// 本机分片的验证值 V = s·G(32 字节压缩点,RedPallas SpendAuth 基点)。
///
/// 这是公开值:它就是 `PublicKeyPackage` 里本 slot 的验证份额,可以在不知道其他任何信息的情况下由标量算出,
/// 所以扩展可以拿它在自己的公钥包里反查 slot。
#[uniffi::export]
pub fn share_scalar_verifying_share(scalar: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    let mut scalar = scalar;
    let result = verifying_share_of(&scalar);
    scalar.zeroize();
    result
}

fn verifying_share_of(scalar: &[u8]) -> Result<Vec<u8>, NoirError> {
    use reddsa::orchard::SpendAuth;
    use reddsa::{SigningKey, VerificationKey};
    let mut bytes: [u8; 32] = scalar.try_into().map_err(|_| NoirError::InvalidInput { message: "share scalar must be 32 bytes".into() })?;
    let key = SigningKey::<SpendAuth>::try_from(bytes).map_err(|_| NoirError::InvalidInput { message: "share scalar is not canonical".into() });
    bytes.zeroize();
    let encoded: [u8; 32] = VerificationKey::from(&key?).into();
    Ok(encoded.to_vec())
}

/// 用分片标量对 `message` 签名,证明"持有这份分片"。签名为 64 字节(R ‖ s),用 `share_scalar_verifying_share` 的结果验。
///
/// 这是普通的 RedPallas(SpendAuth)签名,不是 FROST 的一轮;签名内容前面加了域分隔前缀。
/// 用的是随机数,同一条消息每次签名都不同。
#[uniffi::export]
pub fn share_scalar_prove(scalar: Vec<u8>, message: Vec<u8>) -> Result<Vec<u8>, NoirError> {
    use reddsa::orchard::SpendAuth;
    use reddsa::SigningKey;
    let mut scalar = scalar;
    let bytes: Result<[u8; 32], _> = scalar.as_slice().try_into();
    scalar.zeroize();
    let mut bytes = bytes.map_err(|_| NoirError::InvalidInput { message: "share scalar must be 32 bytes".into() })?;
    let key = SigningKey::<SpendAuth>::try_from(bytes).map_err(|_| NoirError::InvalidInput { message: "share scalar is not canonical".into() });
    bytes.zeroize();
    let key = key?;
    let signature = key.sign(rand_core::OsRng, &[SHARE_PROOF_DOMAIN, &message].concat());
    let encoded: [u8; 64] = signature.into();
    Ok(encoded.to_vec())
}

/// 验证 `share_scalar_prove` 的签名。验证值不是曲线上的点、签名格式不对、或不匹配都返回 false
#[uniffi::export]
pub fn share_proof_verify(verifying_share: Vec<u8>, message: Vec<u8>, signature: Vec<u8>) -> bool {
    use reddsa::orchard::SpendAuth;
    use reddsa::{Signature, VerificationKey};
    let (Ok(vk), Ok(sig)) = (<[u8; 32]>::try_from(verifying_share.as_slice()), <[u8; 64]>::try_from(signature.as_slice())) else { return false };
    let Ok(key) = VerificationKey::<SpendAuth>::try_from(vk) else { return false };
    key.verify(&[SHARE_PROOF_DOMAIN, &message].concat(), &Signature::<SpendAuth>::from(sig)).is_ok()
}
