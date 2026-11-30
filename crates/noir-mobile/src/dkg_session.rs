//! DKG 会话状态机(本设备作为一个参与者)。
//!
//! 阶段与合约端 `frost-vault-core::state::DkgPhase` 一致:
//! `Created → Pairing → RosterLocked → DkgR1 → R1Verified → DkgR2 → Finalized → KeysetVerified → Activated`,
//! 任何失败进入 `Aborted`(终态)。每一步只能走下一步,乱序调用返回错误而不改变状态。
//!
//! 会话持有第 1、2 轮的秘密状态。App 可能在仪式中途被杀,所以提供 `snapshot` / `restore`:
//! 快照含秘密,调用方必须存进钥匙串,仪式结束(Activated 或 Aborted)后立即删除。
//! 与签名 nonce 不同,DKG 的轮秘密可以安全地持久化并恢复。

use std::collections::BTreeMap;
use std::sync::Mutex;

use frost_vault_core::state::DkgPhase;
use zeroize::Zeroize;

use crate::ceremony::{dkg_part1, dkg_part2, dkg_part3, DkgFinalOutput};
use crate::{bad_input_msg, keyset_derive, session_id16, NoirError, SlotBytes, VaultKeysetInfo, VaultNetwork};

/// 设备身份公钥长度(P-256 未压缩点,见 `KGDeviceIdentity`)
const IDENTITY_KEY_LEN: usize = 65;
const SNAPSHOT_VERSION: u8 = 1;

/// DKG 阶段
#[derive(uniffi::Enum, Clone, Copy, Debug, PartialEq, Eq)]
pub enum DkgStage {
    Created,
    Pairing,
    RosterLocked,
    DkgR1,
    R1Verified,
    DkgR2,
    Finalized,
    KeysetVerified,
    Activated,
    Aborted,
}

fn stage_of(phase: DkgPhase) -> DkgStage {
    match phase {
        DkgPhase::Created => DkgStage::Created,
        DkgPhase::Pairing => DkgStage::Pairing,
        DkgPhase::RosterLocked => DkgStage::RosterLocked,
        DkgPhase::DkgR1 => DkgStage::DkgR1,
        DkgPhase::R1Verified => DkgStage::R1Verified,
        DkgPhase::DkgR2 => DkgStage::DkgR2,
        DkgPhase::Finalized => DkgStage::Finalized,
        DkgPhase::KeysetVerified => DkgStage::KeysetVerified,
        DkgPhase::Activated => DkgStage::Activated,
        DkgPhase::Aborted => DkgStage::Aborted,
    }
}

fn phase_code(phase: DkgPhase) -> u8 {
    stage_of(phase) as u8
}

fn phase_from_code(code: u8) -> Option<DkgPhase> {
    use DkgPhase::*;
    Some(match code {
        0 => Created,
        1 => Pairing,
        2 => RosterLocked,
        3 => DkgR1,
        4 => R1Verified,
        5 => DkgR2,
        6 => Finalized,
        7 => KeysetVerified,
        8 => Activated,
        9 => Aborted,
        _ => return None,
    })
}

#[derive(uniffi::Object)]
pub struct DkgSession {
    inner: Mutex<State>,
}

struct State {
    phase: DkgPhase,
    session_id: [u8; 16],
    participants: u16,
    threshold: u16,
    slot: u8,
    /// 名单:slot → 设备身份公钥
    roster: BTreeMap<u8, Vec<u8>>,
    /// 当前这一轮的本机秘密(第 1 轮后是 round1 秘密,第 2 轮后是 round2 秘密)
    secret: Vec<u8>,
    /// 第 1 轮广播(含本机)
    round1: BTreeMap<u8, Vec<u8>>,
    /// 发给本机的第 2 轮包
    round2_in: BTreeMap<u8, Vec<u8>>,
    /// 群公钥 ak,Finalized 后才有
    group_key: Vec<u8>,
    /// Keyset 指纹,KeysetVerified 后才有
    fingerprint: Vec<u8>,
}

impl Drop for State {
    fn drop(&mut self) {
        self.secret.zeroize();
    }
}

impl State {
    fn require(&self, expected: DkgPhase) -> Result<(), NoirError> {
        if self.phase == DkgPhase::Aborted {
            return Err(bad_input_msg("the DKG session was aborted"));
        }
        if self.phase != expected {
            return Err(bad_input_msg(format!("expected stage {:?}, but the session is at {:?}", stage_of(expected), stage_of(self.phase))));
        }
        Ok(())
    }

    fn peers(&self) -> Vec<u8> {
        (0..self.participants as u8).filter(|s| *s != self.slot).collect()
    }

    fn abort(&mut self) {
        self.phase = DkgPhase::Aborted;
        self.secret.zeroize();
        self.secret.clear();
        self.round1.clear();
        self.round2_in.clear();
    }

    /// 上游协议错误意味着有参与者发来了坏数据:整个仪式作废
    fn abort_on<T>(&mut self, r: Result<T, NoirError>) -> Result<T, NoirError> {
        if r.is_err() {
            self.abort();
        }
        r
    }

    fn slot_data(map: &BTreeMap<u8, Vec<u8>>) -> Vec<SlotBytes> {
        map.iter().map(|(slot, data)| SlotBytes { slot: *slot, data: data.clone() }).collect()
    }
}

#[uniffi::export]
impl DkgSession {
    /// 创建会话。仅支持 2-of-2、2-of-3、3-of-3;`session_id` 16 字节,各设备必须一致
    #[uniffi::constructor]
    pub fn new(session_id: Vec<u8>, participants: u16, threshold: u16, slot: u8) -> Result<Self, NoirError> {
        let session_id = session_id16(&session_id)?;
        if !matches!((threshold, participants), (2, 2) | (2, 3) | (3, 3)) {
            return Err(bad_input_msg("only 2-of-2, 2-of-3 and 3-of-3 are supported"));
        }
        if slot as u16 >= participants {
            return Err(bad_input_msg("slot is outside the roster"));
        }
        Ok(Self {
            inner: Mutex::new(State {
                phase: DkgPhase::Created,
                session_id,
                participants,
                threshold,
                slot,
                roster: BTreeMap::new(),
                secret: Vec::new(),
                round1: BTreeMap::new(),
                round2_in: BTreeMap::new(),
                group_key: Vec::new(),
                fingerprint: Vec::new(),
            }),
        })
    }

    /// 从快照恢复(App 被杀后继续仪式)。快照不可信时返回错误
    #[uniffi::constructor]
    pub fn restore(snapshot: Vec<u8>) -> Result<Self, NoirError> {
        decode_snapshot(&snapshot).map(|state| Self { inner: Mutex::new(state) })
    }

    /// 序列化当前状态。**含秘密**:只能写入钥匙串,仪式结束后删除
    pub fn snapshot(&self) -> Result<Vec<u8>, NoirError> {
        let s = self.lock()?;
        Ok(encode_snapshot(&s))
    }

    pub fn stage(&self) -> Result<DkgStage, NoirError> {
        Ok(stage_of(self.lock()?.phase))
    }

    pub fn session_id(&self) -> Result<Vec<u8>, NoirError> {
        Ok(self.lock()?.session_id.to_vec())
    }

    /// Created → Pairing:开始与其他设备配对
    pub fn begin_pairing(&self) -> Result<(), NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::Created)?;
        s.phase = DkgPhase::Pairing;
        Ok(())
    }

    /// Pairing → RosterLocked:锁定名单。必须恰好包含每个 slot 的身份公钥,且互不相同
    pub fn lock_roster(&self, identities: Vec<SlotBytes>) -> Result<(), NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::Pairing)?;
        let roster = crate::to_map(&identities)?;
        if roster.len() != s.participants as usize || (0..s.participants as u8).any(|slot| !roster.contains_key(&slot)) {
            return Err(bad_input_msg("the roster must contain exactly one identity key for every slot"));
        }
        if roster.values().any(|k| k.len() != IDENTITY_KEY_LEN) {
            return Err(bad_input_msg("identity keys must be 65-byte uncompressed points"));
        }
        let mut seen: Vec<&Vec<u8>> = roster.values().collect();
        seen.sort();
        seen.dedup();
        if seen.len() != roster.len() {
            return Err(bad_input_msg("two slots share one identity key"));
        }
        s.roster = roster;
        s.phase = DkgPhase::RosterLocked;
        Ok(())
    }

    /// RosterLocked → DkgR1:生成第 1 轮广播(含本次仪式的静态 X25519 公钥),需发给所有其他设备
    pub fn start_round1(&self) -> Result<Vec<u8>, NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::RosterLocked)?;
        let out = dkg_part1(s.session_id.to_vec(), s.participants, s.threshold, s.slot);
        let out = s.abort_on(out)?;
        s.secret = out.secret.clone();
        let me = s.slot;
        s.round1.insert(me, out.broadcast.clone());
        s.phase = DkgPhase::DkgR1;
        Ok(out.broadcast)
    }

    /// DkgR1 中收到 `slot` 的第 1 轮广播。重复收到不同内容视为对方作恶,仪式作废
    pub fn receive_round1(&self, slot: u8, data: Vec<u8>) -> Result<(), NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::DkgR1)?;
        if slot == s.slot || slot as u16 >= s.participants {
            return Err(bad_input_msg("round-1 message is not from a peer in this roster"));
        }
        if data.is_empty() {
            return Err(bad_input_msg("empty round-1 message"));
        }
        match s.round1.get(&slot) {
            Some(existing) if *existing == data => Ok(()),
            Some(_) => {
                s.abort();
                Err(NoirError::Protocol { message: format!("slot {slot} sent two different round-1 messages") })
            }
            None => {
                s.round1.insert(slot, data);
                Ok(())
            }
        }
    }

    /// 还没收到第 1 轮广播的 slot
    pub fn missing_round1(&self) -> Result<Vec<u8>, NoirError> {
        let s = self.lock()?;
        Ok(s.peers().into_iter().filter(|p| !s.round1.contains_key(p)).collect())
    }

    /// DkgR1 → R1Verified:确认全员广播到齐。
    /// 注意:合约端尚未定义 Echo/Cert 载荷,这里只能确认"到齐",不能防协调者对不同设备发不同广播
    pub fn verify_round1(&self) -> Result<(), NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::DkgR1)?;
        if !s.peers().into_iter().all(|p| s.round1.contains_key(&p)) {
            return Err(bad_input_msg("round-1 messages are still missing"));
        }
        s.phase = DkgPhase::R1Verified;
        Ok(())
    }

    /// R1Verified → DkgR2:生成发给各 peer 的第 2 轮包(已按接收者加密)
    pub fn start_round2(&self) -> Result<Vec<SlotBytes>, NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::R1Verified)?;
        let out = dkg_part2(s.participants, s.slot, s.secret.clone(), State::slot_data(&s.round1));
        let out = s.abort_on(out)?;
        s.secret.zeroize();
        s.secret = out.secret.clone();
        s.phase = DkgPhase::DkgR2;
        Ok(out.outgoing)
    }

    /// DkgR2 中收到 `slot` 发给本机的第 2 轮包
    pub fn receive_round2(&self, slot: u8, data: Vec<u8>) -> Result<(), NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::DkgR2)?;
        if slot == s.slot || slot as u16 >= s.participants {
            return Err(bad_input_msg("round-2 message is not from a peer in this roster"));
        }
        if data.is_empty() {
            return Err(bad_input_msg("empty round-2 message"));
        }
        match s.round2_in.get(&slot) {
            Some(existing) if *existing == data => Ok(()),
            Some(_) => {
                s.abort();
                Err(NoirError::Protocol { message: format!("slot {slot} sent two different round-2 messages") })
            }
            None => {
                s.round2_in.insert(slot, data);
                Ok(())
            }
        }
    }

    pub fn missing_round2(&self) -> Result<Vec<u8>, NoirError> {
        let s = self.lock()?;
        Ok(s.peers().into_iter().filter(|p| !s.round2_in.contains_key(p)).collect())
    }

    /// DkgR2 → Finalized:得到 Key Share 与群公钥。返回值里的秘密必须立刻存入安全存储。
    /// 任何一个包校验失败都会让整个仪式作废
    pub fn finalize(&self) -> Result<DkgFinalOutput, NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::DkgR2)?;
        if !s.peers().into_iter().all(|p| s.round2_in.contains_key(&p)) {
            return Err(bad_input_msg("round-2 messages are still missing"));
        }
        let out = dkg_part3(s.participants, s.slot, s.secret.clone(), State::slot_data(&s.round1), State::slot_data(&s.round2_in));
        let out = s.abort_on(out)?;
        s.secret.zeroize();
        s.secret.clear();
        s.round2_in.clear();
        s.group_key = out.group_verifying_key.clone();
        s.phase = DkgPhase::Finalized;
        Ok(out)
    }

    /// Finalized → KeysetVerified:用收到的 `qsk` 与本仪式的群公钥推导 Keyset,
    /// 返回的指纹要和其他设备人工核对。推导失败(qsk 与群公钥不匹配等)让仪式作废
    pub fn verify_keyset(&self, qsk: Vec<u8>, network: VaultNetwork) -> Result<VaultKeysetInfo, NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::Finalized)?;
        let info = keyset_derive(s.group_key.clone(), qsk, network, 0);
        let info = s.abort_on(info)?;
        s.fingerprint = info.fingerprint.clone();
        s.phase = DkgPhase::KeysetVerified;
        Ok(info)
    }

    /// KeysetVerified → Activated:用户已与其他设备核对指纹。`confirmed_fingerprint`
    /// 必须等于本机推导出的指纹,否则返回错误并保持在 KeysetVerified(用户可以重试或放弃)
    pub fn activate(&self, confirmed_fingerprint: Vec<u8>) -> Result<(), NoirError> {
        let mut s = self.lock()?;
        s.require(DkgPhase::KeysetVerified)?;
        if confirmed_fingerprint != s.fingerprint {
            return Err(NoirError::Protocol { message: "the confirmed fingerprint does not match this device's keyset".into() });
        }
        s.phase = DkgPhase::Activated;
        Ok(())
    }

    /// 任何阶段都可以放弃。放弃后清零轮秘密,会话不可再用
    pub fn abort(&self) -> Result<(), NoirError> {
        self.lock()?.abort();
        Ok(())
    }
}

impl DkgSession {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, State>, NoirError> {
        self.inner.lock().map_err(|_| NoirError::Protocol { message: "session state is unavailable".into() })
    }
}

// ---- 快照编码:版本 ‖ 阶段 ‖ 会话 ID ‖ participants ‖ threshold ‖ slot ‖ 各字段(长度前缀) ----

fn put_bytes(out: &mut Vec<u8>, data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_le_bytes());
    out.extend_from_slice(data);
}

fn put_map(out: &mut Vec<u8>, map: &BTreeMap<u8, Vec<u8>>) {
    out.push(map.len() as u8);
    for (slot, data) in map {
        out.push(*slot);
        put_bytes(out, data);
    }
}

fn encode_snapshot(s: &State) -> Vec<u8> {
    let mut out = vec![SNAPSHOT_VERSION, phase_code(s.phase)];
    out.extend_from_slice(&s.session_id);
    out.extend_from_slice(&s.participants.to_le_bytes());
    out.extend_from_slice(&s.threshold.to_le_bytes());
    out.push(s.slot);
    put_map(&mut out, &s.roster);
    put_bytes(&mut out, &s.secret);
    put_map(&mut out, &s.round1);
    put_map(&mut out, &s.round2_in);
    put_bytes(&mut out, &s.group_key);
    put_bytes(&mut out, &s.fingerprint);
    out
}

struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], NoirError> {
        if self.data.len() < n {
            return Err(bad_input_msg("the snapshot is truncated"));
        }
        let (head, tail) = self.data.split_at(n);
        self.data = tail;
        Ok(head)
    }

    fn u8(&mut self) -> Result<u8, NoirError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, NoirError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn bytes(&mut self) -> Result<Vec<u8>, NoirError> {
        let len = u32::from_le_bytes(self.take(4)?.try_into().unwrap()) as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn map(&mut self) -> Result<BTreeMap<u8, Vec<u8>>, NoirError> {
        let count = self.u8()?;
        let mut map = BTreeMap::new();
        for _ in 0..count {
            let slot = self.u8()?;
            let data = self.bytes()?;
            if map.insert(slot, data).is_some() {
                return Err(bad_input_msg("the snapshot repeats a slot"));
            }
        }
        Ok(map)
    }
}

fn decode_snapshot(bytes: &[u8]) -> Result<State, NoirError> {
    let mut r = Reader { data: bytes };
    if r.u8()? != SNAPSHOT_VERSION {
        return Err(bad_input_msg("unsupported snapshot version"));
    }
    let phase = phase_from_code(r.u8()?).ok_or_else(|| bad_input_msg("unknown stage in snapshot"))?;
    let session_id: [u8; 16] = r.take(16)?.try_into().unwrap();
    let participants = r.u16()?;
    let threshold = r.u16()?;
    let slot = r.u8()?;
    if !matches!((threshold, participants), (2, 2) | (2, 3) | (3, 3)) || slot as u16 >= participants {
        return Err(bad_input_msg("the snapshot describes an unsupported mode or slot"));
    }
    let state = State {
        phase,
        session_id,
        participants,
        threshold,
        slot,
        roster: r.map()?,
        secret: r.bytes()?,
        round1: r.map()?,
        round2_in: r.map()?,
        group_key: r.bytes()?,
        fingerprint: r.bytes()?,
    };
    if !r.data.is_empty() {
        return Err(bad_input_msg("trailing bytes after the snapshot"));
    }
    // 快照可能被篡改:阶段要求的数据必须齐全,slot 必须在名单内
    let in_roster = |m: &BTreeMap<u8, Vec<u8>>| m.keys().all(|k| (*k as u16) < participants);
    if !in_roster(&state.roster) || !in_roster(&state.round1) || !in_roster(&state.round2_in) {
        return Err(bad_input_msg("the snapshot references a slot outside the roster"));
    }
    let needs_secret = matches!(phase, DkgPhase::DkgR1 | DkgPhase::R1Verified | DkgPhase::DkgR2);
    let needs_roster = phase >= DkgPhase::RosterLocked && phase != DkgPhase::Aborted;
    let needs_group = matches!(phase, DkgPhase::Finalized | DkgPhase::KeysetVerified | DkgPhase::Activated);
    let needs_fingerprint = matches!(phase, DkgPhase::KeysetVerified | DkgPhase::Activated);
    if (needs_secret && state.secret.is_empty())
        || (needs_roster && state.roster.len() != participants as usize)
        || (needs_group && state.group_key.len() != 32)
        || (needs_fingerprint && state.fingerprint.len() != 32)
    {
        return Err(bad_input_msg("the snapshot is missing data for its stage"));
    }
    Ok(state)
}
