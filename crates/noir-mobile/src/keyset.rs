//! Keyset:`ak`(群验证密钥)+ `qsk` → FVK、地址、指纹。
//!
//! 所有设备必须用同一个 `qsk`,否则地址不同。`qsk` 由一台设备生成一次,经加密通道(`sealed_*`)分发。
//! 注意:这里的 `qsk` 只提供 nk/rivk,不能花费;花费权限只在 FROST 分片里。

use vault_keyset::VaultKeyset;
use zcash_protocol::consensus::Network;

use crate::error::proto;
use crate::{array32, NoirError};
use rand_core::{OsRng, RngCore};

#[derive(uniffi::Enum, Clone, Copy)]
pub enum VaultNetwork {
    Mainnet,
    Testnet,
}

/// 派生结果。所有设备必须得到逐字节相同的值
#[derive(uniffi::Record)]
pub struct VaultKeysetInfo {
    /// 96 字节 Orchard FVK:`ak ‖ nk ‖ rivk`
    pub fvk: Vec<u8>,
    /// `uview1…`,只含 Orchard
    pub ufvk: String,
    /// `u1…`,只含 Orchard 接收者
    pub address: String,
    /// 43 字节原始 Orchard 地址
    pub raw_address: Vec<u8>,
    /// `SHA256("noir-frost-vault/keyset-fingerprint/v1" ‖ 网络(0主网/1其他) ‖ fvk)`,供设备间人工核对
    pub fingerprint: Vec<u8>,
    pub diversifier_index: u32,
}

pub(crate) fn consensus_network(n: VaultNetwork) -> Network {
    match n {
        VaultNetwork::Mainnet => Network::MainNetwork,
        VaultNetwork::Testnet => Network::TestNetwork,
    }
}

/// 从 `ak` 与 `qsk` 派生 keyset
#[uniffi::export]
pub fn keyset_derive(group_verifying_key: Vec<u8>, qsk: Vec<u8>, network_kind: VaultNetwork, diversifier_index: u32) -> Result<VaultKeysetInfo, NoirError> {
    let ak = array32(&group_verifying_key, "group_verifying_key")?;
    let qsk = array32(&qsk, "qsk")?;
    let k = VaultKeyset::derive(&ak, &qsk, consensus_network(network_kind), diversifier_index).map_err(proto)?;
    Ok(VaultKeysetInfo {
        fvk: k.fvk.to_vec(),
        ufvk: k.ufvk,
        address: k.address,
        raw_address: k.raw_address.to_vec(),
        fingerprint: k.fingerprint.to_vec(),
        diversifier_index: k.diversifier_index,
    })
}

/// 生成新的 `qsk`。只在一台设备上生成一次,然后加密分发给其他设备
#[uniffi::export]
pub fn keyset_generate_qsk() -> Vec<u8> {
    let mut bytes = [0u8; 32];
    loop {
        OsRng.fill_bytes(&mut bytes);
        if orchard::keys::SpendingKey::from_bytes(bytes).into_option().is_some() {
            return bytes.to_vec();
        }
    }
}

/// 地址是否只含 Orchard 接收者。必须恒为真;不是就不要展示该地址
#[uniffi::export]
pub fn keyset_address_is_shielded_only(address: String) -> bool {
    use zcash_address::unified::{Address as UnifiedAddress, Encoding};
    match UnifiedAddress::decode(&address) {
        Ok((_, _, ua)) => {
            ua.has_receiver_of_type(zcash_protocol::PoolType::ORCHARD)
                && !ua.has_receiver_of_type(zcash_protocol::PoolType::TRANSPARENT)
                && !ua.has_receiver_of_type(zcash_protocol::PoolType::SAPLING)
        }
        Err(_) => false,
    }
}

/// 从 FVK 派生 keyset(设备只保留 FVK、不保留 `qsk` 时用)。得到的 ufvk、地址、指纹必须与 `keyset_derive` 对同一个钱包给出的逐字节相同。
/// FVK 必须是合法的 Orchard 查看密钥;`ak` 是否属于某个群,由调用方另行核对(见 `keyset_ufvk_matches_ak`)。
#[uniffi::export]
pub fn keyset_from_fvk(fvk: Vec<u8>, network_kind: VaultNetwork, diversifier_index: u32) -> Result<VaultKeysetInfo, NoirError> {
    use orchard::keys::{FullViewingKey, Scope};
    use zcash_address::unified::{Address as UnifiedAddress, Encoding, Fvk, Receiver, Revision, Ufvk, Uitem};
    use zcash_protocol::consensus::Parameters;

    let bytes = fvk96(&fvk)?;
    let key = FullViewingKey::from_bytes(&bytes).ok_or_else(|| NoirError::InvalidInput { message: "invalid fvk".into() })?;
    let network = consensus_network(network_kind);
    let raw_address = key.address_at(diversifier_index, Scope::External).to_raw_address_bytes();
    // 与 `VaultKeyset::derive` 同样的构造:只含 Orchard 接收者的 R0 形式
    let ua = UnifiedAddress::try_from_items(Revision::R0, vec![Uitem::Data(Receiver::Orchard(raw_address))]).map_err(proto)?;
    let ufvk = Ufvk::try_from_items(Revision::R0, vec![Uitem::Data(Fvk::Orchard(bytes))]).map_err(proto)?;
    Ok(VaultKeysetInfo {
        fvk: bytes.to_vec(),
        ufvk: ufvk.encode(&network.network_type()),
        address: ua.encode(&network.network_type()),
        raw_address: raw_address.to_vec(),
        fingerprint: vault_keyset::fingerprint_from_fvk(&bytes, network).to_vec(),
        diversifier_index,
    })
}

/// UFVK 里的 96 字节 Orchard FVK
#[uniffi::export]
pub fn keyset_fvk_from_ufvk(ufvk: String) -> Result<Vec<u8>, NoirError> {
    Ok(vault_keyset::fvk_from_ufvk(&ufvk).map_err(proto)?.to_vec())
}

/// 指纹:`SHA-256(域 ‖ 网络 ‖ fvk)`。**请用这个函数,不要另写**,域和网络标记差一个字节两端就永远对不上
#[uniffi::export]
pub fn keyset_fingerprint_from_fvk(fvk: Vec<u8>, network_kind: VaultNetwork) -> Result<Vec<u8>, NoirError> {
    Ok(vault_keyset::fingerprint_from_fvk(&fvk96(&fvk)?, consensus_network(network_kind)).to_vec())
}

/// 同上,输入是 UFVK 字符串
#[uniffi::export]
pub fn keyset_fingerprint_from_ufvk(ufvk: String, network_kind: VaultNetwork) -> Result<Vec<u8>, NoirError> {
    Ok(vault_keyset::fingerprint_from_ufvk(&ufvk, consensus_network(network_kind)).map_err(proto)?.to_vec())
}

/// UFVK 的 `ak` 是否等于这个群密钥。**只比较 `ak`**:防不住"`ak` 对、`nk`/`rivk` 是假的",所以恢复时仍必须让用户核对指纹
#[uniffi::export]
pub fn keyset_ufvk_matches_ak(ufvk: String, group_verifying_key: Vec<u8>) -> Result<bool, NoirError> {
    let ak = array32(&group_verifying_key, "group_verifying_key")?;
    vault_keyset::ufvk_matches_ak(&ufvk, &ak).map_err(proto)
}

fn fvk96(bytes: &[u8]) -> Result<[u8; 96], NoirError> {
    bytes.try_into().map_err(|_| NoirError::InvalidInput { message: "fvk must be 96 bytes".into() })
}
