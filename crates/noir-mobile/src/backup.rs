//! 加密备份:**单台设备**的 Key Share 记录 + `qsk` + 公共信息,用强密码加密成一个文件。
//!
//! 设计要点(需求文档 16.1):
//! - 一个文件只装一台设备的一份分片,从结构上就放不下"足以达到门限的多份分片";
//! - 绑定 Vault ID 与 slot:二者以明文写在文件头(不保密,方便界面提示"这是哪个金库的备份"),
//!   同时作为 AEAD 的关联数据,改动文件头会导致解密失败;
//! - 密码经 Argon2id 拉伸,再用 XChaCha20-Poly1305 加密。盐与 nonce 每次随机;
//! - 密码错误与文件被改动无法区分,统一返回 `AuthenticationFailed`。
//!
//! 局限:备份的安全上限就是密码强度。Swift 的 `String` 无法清零,密码在内存里会残留到被回收。
//!
//! 文件格式(小端):
//! `"NOIRBAK1"(8) ‖ version(1)=1 ‖ kdf(1)=1 即 Argon2id ‖ m_kib(4) ‖ t(4) ‖ lanes(1) ‖ salt(16) ‖ nonce(24)
//!  ‖ vault_id_len(1) ‖ vault_id ‖ slot(1) ‖ 密文(含 16 字节认证标签)`

use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand_core::{OsRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

use crate::NoirError;

const MAGIC: &[u8; 8] = b"NOIRBAK1";
const VERSION: u8 = 1;
const KDF_ARGON2ID: u8 = 1;

/// 生产参数:64 MiB、3 轮、单线程。手机上约零点几秒
const PROD_M_KIB: u32 = 64 * 1024;
const PROD_T: u32 = 3;
const PROD_LANES: u8 = 1;

/// 打开文件时接受的参数上限,防止恶意文件用巨大参数耗尽内存
const MAX_M_KIB: u32 = 256 * 1024;
const MAX_T: u32 = 10;
const MAX_LANES: u8 = 4;

/// 密码最少字符数
pub const MIN_PASSWORD_CHARS: usize = 12;

const MAX_PAYLOAD: usize = 1 << 20;
const MAX_VAULT_ID: usize = 64;

/// 不解密就能读到的文件头信息
#[derive(uniffi::Record, Clone, Debug, PartialEq, Eq)]
pub struct BackupHeader {
    pub vault_id: Vec<u8>,
    pub slot: u8,
}

/// 解密后的内容
#[derive(uniffi::Record, Clone)]
pub struct BackupContents {
    pub vault_id: Vec<u8>,
    pub slot: u8,
    /// Key Share 记录(ShareBackup 格式)
    pub share_record: Vec<u8>,
    /// `qsk`;空表示这份备份来自没有保存 qsk 的设备
    pub qsk: Vec<u8>,
    /// 公共信息(由宿主序列化,对本库不透明)
    pub public_info: Vec<u8>,
}

struct Parsed {
    m_kib: u32,
    t: u32,
    lanes: u8,
    salt: [u8; 16],
    nonce: [u8; 24],
    header: BackupHeader,
    /// 文件头长度(同时也是 AAD 的长度)
    header_len: usize,
}

fn invalid(msg: &str) -> NoirError {
    NoirError::InvalidInput { message: msg.into() }
}

fn derive_key(password: &str, salt: &[u8; 16], m_kib: u32, t: u32, lanes: u8) -> Result<Zeroizing<[u8; 32]>, NoirError> {
    let params = Params::new(m_kib, t, lanes as u32, Some(32)).map_err(|_| invalid("invalid kdf parameters"))?;
    let mut key = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(password.as_bytes(), salt, key.as_mut())
        .map_err(|_| invalid("key derivation failed"))?;
    Ok(key)
}

fn put_block(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn take_block<'a>(buf: &'a [u8], pos: &mut usize) -> Result<&'a [u8], NoirError> {
    let end = pos.checked_add(4).filter(|e| *e <= buf.len()).ok_or_else(|| invalid("malformed backup payload"))?;
    let len = u32::from_le_bytes(buf[*pos..end].try_into().unwrap()) as usize;
    *pos = end;
    let end = pos.checked_add(len).filter(|e| *e <= buf.len()).ok_or_else(|| invalid("malformed backup payload"))?;
    let out = &buf[*pos..end];
    *pos = end;
    Ok(out)
}

fn parse_header(bytes: &[u8]) -> Result<Parsed, NoirError> {
    let mut pos = 0usize;
    let mut take = |n: usize| -> Result<&[u8], NoirError> {
        let end = pos.checked_add(n).filter(|e| *e <= bytes.len()).ok_or_else(|| invalid("not a backup file"))?;
        let s = &bytes[pos..end];
        pos = end;
        Ok(s)
    };
    if take(8)? != MAGIC {
        return Err(invalid("not a backup file"));
    }
    let version = take(1)?[0];
    if version != VERSION {
        return Err(invalid("unsupported backup version"));
    }
    if take(1)?[0] != KDF_ARGON2ID {
        return Err(invalid("unsupported kdf"));
    }
    let m_kib = u32::from_le_bytes(take(4)?.try_into().unwrap());
    let t = u32::from_le_bytes(take(4)?.try_into().unwrap());
    let lanes = take(1)?[0];
    if lanes == 0 || lanes > MAX_LANES || t == 0 || t > MAX_T || m_kib > MAX_M_KIB || m_kib < 8 * lanes as u32 {
        return Err(invalid("kdf parameters out of range"));
    }
    let salt: [u8; 16] = take(16)?.try_into().unwrap();
    let nonce: [u8; 24] = take(24)?.try_into().unwrap();
    let id_len = take(1)?[0] as usize;
    if id_len == 0 || id_len > MAX_VAULT_ID {
        return Err(invalid("bad vault id length"));
    }
    let vault_id = take(id_len)?.to_vec();
    let slot = take(1)?[0];
    Ok(Parsed { m_kib, t, lanes, salt, nonce, header: BackupHeader { vault_id, slot }, header_len: pos })
}

fn seal_with(
    vault_id: &[u8],
    slot: u8,
    share_record: &[u8],
    qsk: &[u8],
    public_info: &[u8],
    password: &str,
    (m_kib, t, lanes): (u32, u32, u8),
) -> Result<Vec<u8>, NoirError> {
    if password.chars().count() < MIN_PASSWORD_CHARS {
        return Err(invalid("password is too short"));
    }
    if vault_id.is_empty() || vault_id.len() > MAX_VAULT_ID {
        return Err(invalid("bad vault id length"));
    }
    // 空表示本设备没有保存 qsk(由助记词恢复的设备);有的话必须是 32 字节
    if !qsk.is_empty() && qsk.len() != 32 {
        return Err(invalid("qsk must be empty or 32 bytes"));
    }
    if share_record.is_empty() || public_info.is_empty() {
        return Err(invalid("share record and public info are required"));
    }

    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 24];
    OsRng.fill_bytes(&mut salt);
    OsRng.fill_bytes(&mut nonce);

    let mut header = Vec::new();
    header.extend_from_slice(MAGIC);
    header.push(VERSION);
    header.push(KDF_ARGON2ID);
    header.extend_from_slice(&m_kib.to_le_bytes());
    header.extend_from_slice(&t.to_le_bytes());
    header.push(lanes);
    header.extend_from_slice(&salt);
    header.extend_from_slice(&nonce);
    header.push(vault_id.len() as u8);
    header.extend_from_slice(vault_id);
    header.push(slot);

    let mut plaintext = Zeroizing::new(Vec::new());
    put_block(&mut plaintext, share_record);
    put_block(&mut plaintext, qsk);
    put_block(&mut plaintext, public_info);
    if plaintext.len() > MAX_PAYLOAD {
        return Err(invalid("backup payload too large"));
    }

    let key = derive_key(password, &salt, m_kib, t, lanes)?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let ciphertext = cipher
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: &plaintext, aad: &header })
        .map_err(|_| invalid("encryption failed"))?;
    header.extend_from_slice(&ciphertext);
    Ok(header)
}

/// 生成一台设备的加密备份。`password` 至少 12 个字符
#[uniffi::export]
pub fn backup_seal(
    vault_id: Vec<u8>,
    slot: u8,
    share_record: Vec<u8>,
    qsk: Vec<u8>,
    public_info: Vec<u8>,
    password: String,
) -> Result<Vec<u8>, NoirError> {
    let mut password = password;
    let out = seal_with(&vault_id, slot, &share_record, &qsk, &public_info, &password, (PROD_M_KIB, PROD_T, PROD_LANES));
    password.zeroize();
    out
}

/// 不需要密码就能读出的文件头:用来提示"这是哪个金库、第几号设备的备份"。文件头未经验证,只用于展示
#[uniffi::export]
pub fn backup_peek(bytes: Vec<u8>) -> Result<BackupHeader, NoirError> {
    Ok(parse_header(&bytes)?.header)
}

/// 解密备份。密码错误或文件被改动统一返回 `AuthenticationFailed`
#[uniffi::export]
pub fn backup_open(bytes: Vec<u8>, password: String) -> Result<BackupContents, NoirError> {
    let mut password = password;
    let result = open_inner(&bytes, &password);
    password.zeroize();
    result
}

fn open_inner(bytes: &[u8], password: &str) -> Result<BackupContents, NoirError> {
    let p = parse_header(bytes)?;
    let (aad, ciphertext) = bytes.split_at(p.header_len);
    let key = derive_key(password, &p.salt, p.m_kib, p.t, p.lanes)?;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let plaintext = Zeroizing::new(
        cipher.decrypt(XNonce::from_slice(&p.nonce), Payload { msg: ciphertext, aad }).map_err(|_| NoirError::AuthenticationFailed)?,
    );
    let mut pos = 0usize;
    let share_record = take_block(&plaintext, &mut pos)?.to_vec();
    let qsk = take_block(&plaintext, &mut pos)?.to_vec();
    let public_info = take_block(&plaintext, &mut pos)?.to_vec();
    if pos != plaintext.len() || (!qsk.is_empty() && qsk.len() != 32) {
        return Err(invalid("malformed backup payload"));
    }
    Ok(BackupContents { vault_id: p.header.vault_id, slot: p.header.slot, share_record, qsk, public_info })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 测试用的低成本参数(调试构建下生产参数太慢)
    const FAST: (u32, u32, u8) = (64, 1, 1);
    const PASSWORD: &str = "correct horse battery";

    fn sample() -> Vec<u8> {
        seal_with(b"vault-0001", 2, &[7u8; 300], &[9u8; 32], b"{\"public\":true}", PASSWORD, FAST).unwrap()
    }

    #[test]
    fn round_trips_and_binds_vault_and_slot() {
        let file = sample();
        assert_eq!(backup_peek(file.clone()).unwrap(), BackupHeader { vault_id: b"vault-0001".to_vec(), slot: 2 });
        let c = backup_open(file, PASSWORD.into()).unwrap();
        assert_eq!((c.vault_id.as_slice(), c.slot), (b"vault-0001".as_slice(), 2));
        assert_eq!(c.share_record, vec![7u8; 300]);
        assert_eq!(c.qsk, vec![9u8; 32]);
        assert_eq!(c.public_info, b"{\"public\":true}");
    }

    #[test]
    fn secrets_are_not_visible_in_the_file() {
        let file = sample();
        assert!(!file.windows(32).any(|w| w == [9u8; 32]), "qsk 不能以明文出现");
        assert!(!file.windows(64).any(|w| w == [7u8; 64]), "份额不能以明文出现");
    }

    #[test]
    fn wrong_password_and_any_tampering_fail_the_same_way() {
        let file = sample();
        let fail = |bytes: Vec<u8>, pw: &str| matches!(backup_open(bytes, pw.into()), Err(NoirError::AuthenticationFailed));
        assert!(fail(file.clone(), "correct horse batterY"));
        assert!(fail(file.clone(), "completely different"));
        // 改文件头里的 vault id / slot:AAD 不符
        let header = parse_header(&file).unwrap();
        let id_pos = header.header_len - 1 - header.header.vault_id.len();
        let mut bad = file.clone();
        bad[id_pos] ^= 1;
        assert!(fail(bad, PASSWORD));
        let mut bad = file.clone();
        bad[header.header_len - 1] ^= 1; // slot
        assert!(fail(bad, PASSWORD));
        // 改密文、改标签
        let mut bad = file.clone();
        let n = bad.len();
        bad[n - 1] ^= 1;
        assert!(fail(bad, PASSWORD));
        let mut bad = file.clone();
        bad[header.header_len] ^= 1;
        assert!(fail(bad, PASSWORD));
        // 改 salt / nonce
        let mut bad = file.clone();
        bad[8 + 1 + 1 + 4 + 4 + 1] ^= 1;
        assert!(fail(bad, PASSWORD));
    }

    #[test]
    fn malformed_files_are_errors_not_crashes() {
        let file = sample();
        assert!(backup_peek(vec![]).is_err());
        assert!(backup_peek(b"NOTABACKUPFILE".to_vec()).is_err());
        assert!(backup_open(file[..20].to_vec(), PASSWORD.into()).is_err());
        assert!(backup_open(file[..file.len() - 1].to_vec(), PASSWORD.into()).is_err());
        let mut v2 = file.clone();
        v2[8] = 2;
        assert!(backup_open(v2, PASSWORD.into()).is_err(), "未知版本拒绝");
        // 恶意文件用巨大 KDF 参数:必须在派生前拒绝
        let mut huge = file.clone();
        huge[10..14].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(matches!(backup_open(huge, PASSWORD.into()), Err(NoirError::InvalidInput { .. })));
    }

    #[test]
    fn sealing_is_randomized_and_validates_inputs() {
        assert_ne!(sample(), sample(), "盐与 nonce 每次随机");
        let ok = |pw: &str, qsk: &[u8], id: &[u8], share: &[u8]| seal_with(id, 0, share, qsk, b"x", pw, FAST).is_ok();
        assert!(ok(PASSWORD, &[1u8; 32], b"v", b"s"));
        assert!(!ok("short", &[1u8; 32], b"v", b"s"), "密码太短");
        assert!(!ok(PASSWORD, &[1u8; 31], b"v", b"s"), "qsk 长度");
        assert!(ok(PASSWORD, &[], b"v", b"s"), "没有保存 qsk 的设备(助记词恢复)也能备份");
        assert!(!ok(PASSWORD, &[1u8; 32], b"", b"s"), "vault id 为空");
        assert!(!ok(PASSWORD, &[1u8; 32], &[b'a'; 65], b"s"), "vault id 过长");
        assert!(!ok(PASSWORD, &[1u8; 32], b"v", b""), "没有份额");
        assert!(matches!(backup_seal(b"v".to_vec(), 0, b"s".to_vec(), vec![1; 32], b"x".to_vec(), "short".into()), Err(NoirError::InvalidInput { .. })));
    }
}
