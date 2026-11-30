//! NoirWallet 移动端签名器的 Rust 核心,通过 uniffi 暴露给 Swift。
//!
//! 本库不再自己实现协议,而是对合约端(Extension 同源)的三个 crate 做薄封装:
//! - `frost-vault-core`:信封、DKG 分轮(round 2 用 Noise 加密)、签名会话状态机、分片备份、会话标记
//! - `vault-keyset`:`ak + qsk` → FVK / 地址 / 指纹
//! - `pczt-signer-core`:交易准入检查(Ironwood V6)、sighash 重算、`rk` 校验
//!
//! 约定:跨 FFI 的数据都是字节;参与者用 **slot(0 起)**,FROST Identifier = slot + 1,由 crate 内部换算。
//! 手机只做 Signer,不做 Coordinator,因此没有聚合与广播接口。

mod backup;
mod ceremony;
mod display;
mod dkg_session;
mod envelope;
mod error;
mod keyset;
mod noise_channel;
mod pczt_check;
mod pczt_review;
mod qr_ur;
mod share;
mod signer;
mod zeroizing_alloc;

pub use backup::*;
pub use ceremony::*;
pub use display::*;
pub use dkg_session::*;
pub use envelope::*;
pub use error::NoirError;
pub(crate) use error::bad_input_msg;
pub use keyset::*;
pub use noise_channel::*;
pub use pczt_check::*;
pub use pczt_review::*;
pub use qr_ur::*;
pub use share::*;
pub use signer::*;

uniffi::setup_scaffolding!();

/// 释放时清零所有 Rust 侧堆内存(见 `zeroizing_alloc` 的说明与局限)
#[global_allocator]
static ALLOCATOR: zeroizing_alloc::ZeroizingAlloc<std::alloc::System> = zeroizing_alloc::ZeroizingAlloc(std::alloc::System);

/// 核心库版本
#[uniffi::export]
pub fn core_version() -> String {
    env!("CARGO_PKG_VERSION").to_string()
}

/// 按参与者 slot 索引的一段字节(DKG 广播、round-2 包、静态公钥等)
#[derive(uniffi::Record, Clone)]
pub struct SlotBytes {
    pub slot: u8,
    pub data: Vec<u8>,
}

pub(crate) fn to_map(items: &[SlotBytes]) -> Result<std::collections::BTreeMap<u8, Vec<u8>>, NoirError> {
    let mut map = std::collections::BTreeMap::new();
    for item in items {
        if map.insert(item.slot, item.data.clone()).is_some() {
            return Err(NoirError::InvalidInput { message: format!("slot {} appears twice", item.slot) });
        }
    }
    Ok(map)
}

pub(crate) fn from_map(map: &std::collections::BTreeMap<u8, Vec<u8>>) -> Vec<SlotBytes> {
    map.iter().map(|(slot, data)| SlotBytes { slot: *slot, data: data.clone() }).collect()
}

pub(crate) fn array32(bytes: &[u8], what: &str) -> Result<[u8; 32], NoirError> {
    bytes.try_into().map_err(|_| NoirError::InvalidInput { message: format!("{what} must be 32 bytes") })
}

pub(crate) fn session_id16(bytes: &[u8]) -> Result<[u8; 16], NoirError> {
    bytes.try_into().map_err(|_| NoirError::InvalidInput { message: "session_id must be 16 bytes".into() })
}

#[cfg(test)]
mod tests;
