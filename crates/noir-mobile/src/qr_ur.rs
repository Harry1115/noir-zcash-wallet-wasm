//! 动态二维码的编码(第 5.4 项):Blockchain Commons **Multipart UR**(`ur:bytes`)+ Fountain 编码。
//!
//! 一条消息被封成 CBOR 字节串,再切成片并用喷泉码生成无限多个二维码文本。接收方收到足够多的**任意**分片
//! (丢帧、乱序、重复都没关系)即可还原,不需要请求重发。
//!
//! 与 `ur:bytes` 的约定一致:载荷是一个 CBOR byte string(这里手工封装与严格解封,不接受多余字节)。
//! 这一层**只负责搬运**,没有保密与认证:消息本身必须已经被 `NoiseChannel` 加密、由上层认证。

use std::collections::BTreeSet;
use std::sync::Mutex;

use crate::error::bad_input_msg;
use crate::NoirError;

/// 单条消息上限,防止恶意或损坏的二维码让接收端无限占内存
const MAX_MESSAGE: usize = 1 << 20;

fn ur_err(e: impl core::fmt::Display) -> NoirError {
    NoirError::Protocol { message: e.to_string() }
}

/// 把字节封成 CBOR byte string(主类型 2,定长)
fn cbor_wrap(data: &[u8]) -> Vec<u8> {
    let len = data.len();
    let mut out = Vec::with_capacity(len + 9);
    match len {
        0..=23 => out.push(0x40 | len as u8),
        24..=0xff => out.extend_from_slice(&[0x58, len as u8]),
        0x100..=0xffff => {
            out.push(0x59);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        _ => {
            out.push(0x5a);
            out.extend_from_slice(&(len as u32).to_be_bytes());
        }
    }
    out.extend_from_slice(data);
    out
}

/// 严格解封:必须恰好是一个定长 byte string,长度与实际吻合,无多余字节
fn cbor_unwrap(bytes: &[u8]) -> Result<Vec<u8>, NoirError> {
    let bad = || bad_input_msg("payload is not exactly one CBOR byte string");
    let first = *bytes.first().ok_or_else(bad)?;
    if first >> 5 != 2 {
        return Err(bad());
    }
    let (len, header) = match first & 0x1f {
        n @ 0..=23 => (n as usize, 1),
        24 => (*bytes.get(1).ok_or_else(bad)? as usize, 2),
        25 => (u16::from_be_bytes(bytes.get(1..3).ok_or_else(bad)?.try_into().unwrap()) as usize, 3),
        26 => (u32::from_be_bytes(bytes.get(1..5).ok_or_else(bad)?.try_into().unwrap()) as usize, 5),
        _ => return Err(bad()),
    };
    if bytes.len() != header + len {
        return Err(bad());
    }
    Ok(bytes[header..].to_vec())
}

/// 二维码文本的生成端(展示方)
#[derive(uniffi::Object)]
pub struct UrEncoder {
    inner: Mutex<ur::Encoder<'static>>,
    fragments: u32,
}

#[uniffi::export]
impl UrEncoder {
    /// `max_fragment_len` 是每个分片携带的字节数(建议 150–300),不是二维码文本总长
    #[uniffi::constructor]
    pub fn new(message: Vec<u8>, max_fragment_len: u32) -> Result<Self, NoirError> {
        if message.is_empty() || message.len() > MAX_MESSAGE {
            return Err(bad_input_msg("message must be 1..=1 MiB"));
        }
        if max_fragment_len == 0 {
            return Err(bad_input_msg("max_fragment_len must be positive"));
        }
        let encoder = ur::Encoder::bytes(&cbor_wrap(&message), max_fragment_len as usize).map_err(ur_err)?;
        let fragments = encoder.fragment_count() as u32;
        Ok(Self { inner: Mutex::new(encoder), fragments })
    }

    /// 下一个二维码文本(`ur:bytes/序号-总数/…`)。前 `fragment_count` 个是原始分片,之后是喷泉码混合分片,可无限生成
    pub fn next_part(&self) -> Result<String, NoirError> {
        self.inner.lock().map_err(|_| ur_err("encoder state is unavailable"))?.next_part().map_err(ur_err)
    }

    /// 原始分片数:收到任意略多于这个数量的分片就很可能还原
    pub fn fragment_count(&self) -> u32 {
        self.fragments
    }
}

/// 还原进度的旁路统计。`ur` 库不公开已还原的原始分片数,这里逐步照抄它的还原过程单独算,
/// 所以结果与库内部的还原集合一致,收齐时恰好等于总数。
/// 注意要和库保持同样的细节:混合帧减到只剩一个分片时只入队,等下一个原始帧到来才向其它混合帧传播;
/// 如果传播得比库积极,进度会在库还没还原出消息时就走满
#[derive(Default)]
struct Progress {
    total: usize,
    solved: BTreeSet<usize>,
    /// 还没还原出来的混合帧,以各自剩下的原始分片序号为键
    pending: BTreeSet<Vec<usize>>,
    /// 已还原、等待向混合帧传播的分片
    queue: Vec<usize>,
    /// 已处理过的帧组成,重复帧不再处理
    seen: BTreeSet<Vec<usize>>,
}

impl Progress {
    fn add(&mut self, total: usize, indexes: Vec<usize>) {
        if self.total != total {
            *self = Self { total, ..Self::default() };
        }
        if !self.seen.insert(indexes.clone()) {
            return;
        }
        if indexes.len() == 1 {
            self.solved.insert(indexes[0]);
            self.queue.push(indexes[0]);
            self.process_queue();
        } else {
            let remaining: Vec<usize> = indexes.into_iter().filter(|i| !self.solved.contains(i)).collect();
            match remaining.len() {
                0 => {}
                1 => {
                    self.solved.insert(remaining[0]);
                    self.queue.push(remaining[0]);
                }
                _ => {
                    self.pending.insert(remaining);
                }
            }
        }
    }

    fn process_queue(&mut self) {
        while let Some(index) = self.queue.pop() {
            let touched: Vec<Vec<usize>> = self.pending.iter().filter(|key| key.contains(&index)).cloned().collect();
            for key in touched {
                self.pending.remove(&key);
                let reduced: Vec<usize> = key.into_iter().filter(|i| *i != index).collect();
                if reduced.len() == 1 {
                    self.solved.insert(reduced[0]);
                    self.queue.push(reduced[0]);
                } else {
                    self.pending.insert(reduced);
                }
            }
        }
    }
}

/// 从 `ur:bytes/序号-总数/…` 里读出总数和这一帧由哪几个原始分片组成
fn fragment_indexes(part: &str) -> Option<(usize, Vec<usize>)> {
    let total: usize = part.split('/').nth(1)?.split('-').nth(1)?.parse().ok()?;
    let (kind, bytes) = ur::decode(part).ok()?;
    if kind != ur::ur::Kind::MultiPart {
        return None;
    }
    let fragment: ur::fountain::Part = minicbor::decode(&bytes).ok()?;
    Some((total, fragment.indexes()))
}

/// 二维码文本的接收端(扫描方)
#[derive(uniffi::Object)]
pub struct UrDecoder {
    inner: Mutex<ur::Decoder>,
    progress: Mutex<Progress>,
}

#[uniffi::export]
impl UrDecoder {
    #[uniffi::constructor]
    pub fn new() -> Self {
        Self { inner: Mutex::new(ur::Decoder::default()), progress: Mutex::new(Progress::default()) }
    }

    /// 喂入扫到的文本。非 `ur:bytes`、格式损坏、与之前分片矛盾都返回错误(调用方应忽略该帧或重新开始)。
    /// 重复的分片是无害的
    pub fn receive(&self, part: String) -> Result<(), NoirError> {
        if !part.to_ascii_lowercase().starts_with("ur:bytes/") {
            return Err(bad_input_msg("not a ur:bytes part"));
        }
        self.inner.lock().map_err(|_| ur_err("decoder state is unavailable"))?.receive(&part).map_err(ur_err)?;
        // 库收下了这一帧才统计;统计失败不影响还原
        if let Some((total, indexes)) = fragment_indexes(&part.to_ascii_lowercase()) {
            if let Ok(mut progress) = self.progress.lock() {
                progress.add(total, indexes);
            }
        }
        Ok(())
    }

    /// 已经还原出的原始分片数(只增不减,收齐时等于总数)。用来显示真实的接收进度:
    /// 每收到一帧不一定增加它,但它不会像"已收帧数÷总数"那样在还原之前就提前走满
    pub fn solved_fragments(&self) -> u32 {
        self.progress.lock().map(|p| p.solved.len() as u32).unwrap_or(0)
    }

    /// 消息被切成的原始分片总数;还没收到任何帧时为 0
    pub fn total_fragments(&self) -> u32 {
        self.progress.lock().map(|p| p.total as u32).unwrap_or(0)
    }

    pub fn is_complete(&self) -> Result<bool, NoirError> {
        Ok(self.inner.lock().map_err(|_| ur_err("decoder state is unavailable"))?.complete())
    }

    /// 收齐后返回还原的消息;未收齐返回 `None`。载荷不是恰好一个 CBOR 字节串则报错
    pub fn message(&self) -> Result<Option<Vec<u8>>, NoirError> {
        let guard = self.inner.lock().map_err(|_| ur_err("decoder state is unavailable"))?;
        match guard.message().map_err(ur_err)? {
            None => Ok(None),
            Some(bytes) => {
                let message = cbor_unwrap(&bytes)?;
                if message.len() > MAX_MESSAGE {
                    return Err(bad_input_msg("message is too large"));
                }
                Ok(Some(message))
            }
        }
    }
}

/// 仅供测试访问内部的封装/解封
#[cfg(test)]
pub(crate) mod test_support {
    pub fn wrap(data: &[u8]) -> Vec<u8> {
        super::cbor_wrap(data)
    }
    pub fn unwrap(bytes: &[u8]) -> Result<Vec<u8>, crate::NoirError> {
        super::cbor_unwrap(bytes)
    }
}
