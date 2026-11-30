/// 错误类型
#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum NoirError {
    /// 输入字节无法解析,或参与者编号非法
    #[error("invalid input: {message}")]
    InvalidInput { message: String },
    /// FROST 协议校验失败(承诺/证明/份额不匹配等)
    #[error("protocol error: {message}")]
    Protocol { message: String },
    /// 密码错误或加密文件被改动(两者无法区分,也不应区分)
    #[error("authentication failed: wrong password or damaged file")]
    AuthenticationFailed,
    /// PCZT 未通过独立验证,必须拒绝签名。`code` 为稳定的机器可读原因,`message` 为说明
    #[error("pczt rejected [{code}]: {message}")]
    PcztRejected { code: String, message: String },
}

pub(crate) fn rejected(code: &str, message: impl Into<String>) -> NoirError {
    NoirError::PcztRejected { code: code.into(), message: message.into() }
}

/// 上游 crate 的错误统一按协议错误上报(它们都实现了 Display)
pub(crate) fn proto(e: impl core::fmt::Display) -> NoirError {
    NoirError::Protocol { message: e.to_string() }
}

/// 上游 crate 的输入类错误
pub(crate) fn bad_input(e: impl core::fmt::Display) -> NoirError {
    NoirError::InvalidInput { message: e.to_string() }
}

/// 调用方的输入或调用顺序有误
pub(crate) fn bad_input_msg(message: impl Into<String>) -> NoirError {
    NoirError::InvalidInput { message: message.into() }
}
