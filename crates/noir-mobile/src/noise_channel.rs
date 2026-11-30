//! 传输层的端到端加密通道:`Noise_XX_25519_ChaChaPoly_BLAKE2s`(第 5.2 项)。
//!
//! XX 三条握手消息互相交换静态公钥,适合首次配对(双方事先互不认识)。握手完成后:
//! - `handshake_hash` 双方一致,用于 SAS 配对验证码(5.3)与设备身份绑定;
//! - `remote_static` 是对端的 X25519 静态公钥;
//! - 之后的消息用独立的发送/接收密钥加密,每条消息有隐含计数,丢失、重放、乱序都会解密失败。
//!
//! Noise 静态密钥只认证"这条通道",**不是设备身份**:设备身份(P-256)由 Swift 侧在握手之后对 `handshake_hash` 签名来绑定。
//! 单条 Noise 消息上限 65535 字节,分包由上层(`KGFrameCodec`)负责。

use rand_core::{OsRng, RngCore};
use snow::{Builder, HandshakeState, TransportState};
use std::sync::Mutex;

use crate::error::bad_input_msg;
use crate::NoirError;

const PATTERN: &str = "Noise_XX_25519_ChaChaPoly_BLAKE2s";
const MAX_NOISE_MESSAGE: usize = 65535;

/// X25519 静态密钥对
#[derive(uniffi::Record)]
pub struct NoiseStaticKeypair {
    /// 私钥,必须存入钥匙串,不能记录日志
    pub secret: Vec<u8>,
    pub public: Vec<u8>,
}

/// 生成传输层静态密钥对
#[uniffi::export]
pub fn noise_generate_static() -> Result<NoiseStaticKeypair, NoirError> {
    let keypair = builder()?.generate_keypair().map_err(|e| proto_msg(e.to_string()))?;
    Ok(NoiseStaticKeypair { secret: keypair.private, public: keypair.public })
}

fn builder<'a>() -> Result<Builder<'a>, NoirError> {
    let params = PATTERN.parse().map_err(|_| proto_msg("bad noise pattern".into()))?;
    Ok(Builder::new(params))
}

fn proto_msg(message: String) -> NoirError {
    NoirError::Protocol { message }
}

enum Stage {
    Handshake(Box<HandshakeState>),
    Transport(Box<TransportState>),
    /// 握手出错或被放弃,通道不可再用
    Dead,
}

struct Inner {
    stage: Stage,
    remote_static: Option<Vec<u8>>,
    hash: Option<Vec<u8>>,
}

/// 一条 Noise 通道。握手期间轮流 `write_handshake` / `read_handshake`;完成后 `encrypt` / `decrypt`
#[derive(uniffi::Object)]
pub struct NoiseChannel {
    inner: Mutex<Inner>,
}

impl NoiseChannel {
    /// 仅测试:指定握手的临时密钥,使整次握手成为输入的纯函数,用于与扩展端的固定向量逐字节比对
    #[cfg(test)]
    pub(crate) fn with_fixed_ephemeral(initiator: bool, static_secret: &[u8], ephemeral: &[u8], prologue: &[u8]) -> Result<Self, NoirError> {
        let builder = builder()?.local_private_key(static_secret).prologue(prologue).fixed_ephemeral_key_for_testing_only(ephemeral);
        let state = if initiator { builder.build_initiator() } else { builder.build_responder() }.map_err(|e| proto_msg(e.to_string()))?;
        Ok(Self { inner: Mutex::new(Inner { stage: Stage::Handshake(Box::new(state)), remote_static: None, hash: None }) })
    }
}

#[uniffi::export]
impl NoiseChannel {
    /// `initiator`:发起握手的一方(Extension 连入时由连接方发起,Peripheral 端为响应方)。
    /// `prologue` 双方必须一致,建议放会话/用途标识,防止握手被挪作他用
    #[uniffi::constructor]
    pub fn new(initiator: bool, static_secret: Vec<u8>, prologue: Vec<u8>) -> Result<Self, NoirError> {
        if static_secret.len() != 32 {
            return Err(bad_input_msg("static secret must be 32 bytes"));
        }
        let builder = builder()?.local_private_key(&static_secret).prologue(&prologue);
        let state = if initiator { builder.build_initiator() } else { builder.build_responder() }.map_err(|e| proto_msg(e.to_string()))?;
        Ok(Self { inner: Mutex::new(Inner { stage: Stage::Handshake(Box::new(state)), remote_static: None, hash: None }) })
    }

    /// 轮到本方时写出下一条握手消息。`payload` 可为空(握手第 2、3 条可以带载荷)
    pub fn write_handshake(&self, payload: Vec<u8>) -> Result<Vec<u8>, NoirError> {
        let mut guard = self.lock()?;
        let Stage::Handshake(hs) = &mut guard.stage else { return Err(bad_input_msg("handshake is not in progress")) };
        if !hs.is_my_turn() {
            return Err(bad_input_msg("not this side's turn to write"));
        }
        let mut out = vec![0u8; MAX_NOISE_MESSAGE];
        let n = match hs.write_message(&payload, &mut out) {
            Ok(n) => n,
            Err(e) => {
                guard.stage = Stage::Dead;
                return Err(proto_msg(e.to_string()));
            }
        };
        out.truncate(n);
        Self::finish_if_done(&mut guard)?;
        Ok(out)
    }

    /// 收对端的握手消息,返回其携带的载荷。任何校验失败都使通道作废
    pub fn read_handshake(&self, message: Vec<u8>) -> Result<Vec<u8>, NoirError> {
        let mut guard = self.lock()?;
        let Stage::Handshake(hs) = &mut guard.stage else { return Err(bad_input_msg("handshake is not in progress")) };
        if hs.is_my_turn() {
            return Err(bad_input_msg("not this side's turn to read"));
        }
        let mut out = vec![0u8; MAX_NOISE_MESSAGE];
        let n = match hs.read_message(&message, &mut out) {
            Ok(n) => n,
            Err(e) => {
                guard.stage = Stage::Dead;
                return Err(proto_msg(e.to_string()));
            }
        };
        out.truncate(n);
        Self::finish_if_done(&mut guard)?;
        Ok(out)
    }

    /// 握手是否已完成(可以收发加密消息)
    pub fn is_established(&self) -> Result<bool, NoirError> {
        Ok(matches!(self.lock()?.stage, Stage::Transport(_)))
    }

    /// 握手完成后:对端的 X25519 静态公钥
    pub fn remote_static(&self) -> Result<Vec<u8>, NoirError> {
        self.lock()?.remote_static.clone().ok_or_else(|| bad_input_msg("handshake is not finished"))
    }

    /// 握手完成后:握手哈希(32 字节),双方一致,用于 SAS 与身份绑定
    pub fn handshake_hash(&self) -> Result<Vec<u8>, NoirError> {
        self.lock()?.hash.clone().ok_or_else(|| bad_input_msg("handshake is not finished"))
    }

    /// 加密一条应用消息(最长 65519 字节明文)
    pub fn encrypt(&self, plaintext: Vec<u8>) -> Result<Vec<u8>, NoirError> {
        let mut guard = self.lock()?;
        let Stage::Transport(t) = &mut guard.stage else { return Err(bad_input_msg("channel is not established")) };
        let mut out = vec![0u8; plaintext.len() + 16];
        if out.len() > MAX_NOISE_MESSAGE {
            return Err(bad_input_msg("message is too long for one noise message"));
        }
        let n = t.write_message(&plaintext, &mut out).map_err(|e| proto_msg(e.to_string()))?;
        out.truncate(n);
        Ok(out)
    }

    /// 解密一条应用消息。必须按发送顺序、不丢不重;否则失败(失败不会推进计数)
    pub fn decrypt(&self, ciphertext: Vec<u8>) -> Result<Vec<u8>, NoirError> {
        let mut guard = self.lock()?;
        let Stage::Transport(t) = &mut guard.stage else { return Err(bad_input_msg("channel is not established")) };
        let mut out = vec![0u8; ciphertext.len()];
        let n = t.read_message(&ciphertext, &mut out).map_err(|e| proto_msg(e.to_string()))?;
        out.truncate(n);
        Ok(out)
    }

    /// 放弃通道,清除密钥
    pub fn close(&self) -> Result<(), NoirError> {
        let mut guard = self.lock()?;
        guard.stage = Stage::Dead;
        Ok(())
    }
}

impl NoiseChannel {
    fn lock(&self) -> Result<std::sync::MutexGuard<'_, Inner>, NoirError> {
        self.inner.lock().map_err(|_| proto_msg("channel state is unavailable".into()))
    }

    /// 握手的最后一条消息处理完后,记下对端公钥与握手哈希并转入传输模式
    fn finish_if_done(inner: &mut Inner) -> Result<(), NoirError> {
        let done = matches!(&inner.stage, Stage::Handshake(hs) if hs.is_handshake_finished());
        if !done {
            return Ok(());
        }
        let Stage::Handshake(hs) = std::mem::replace(&mut inner.stage, Stage::Dead) else { return Ok(()) };
        inner.remote_static = hs.get_remote_static().map(|k| k.to_vec());
        inner.hash = Some(hs.get_handshake_hash().to_vec());
        inner.stage = Stage::Transport(Box::new(hs.into_transport_mode().map_err(|e| proto_msg(e.to_string()))?));
        Ok(())
    }
}

/// 新的随机字节(用于需要熵的上层逻辑,如盐);系统熵
#[uniffi::export]
pub fn random_bytes(len: u32) -> Result<Vec<u8>, NoirError> {
    if len == 0 || len > 1024 {
        return Err(bad_input_msg("length must be 1..=1024"));
    }
    let mut out = vec![0u8; len as usize];
    OsRng.fill_bytes(&mut out);
    Ok(out)
}
