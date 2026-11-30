use crate::NoirError;

/// 供人工核对的展示格式:取指纹前 160 位,大写十六进制,每 4 个字符一组(共 10 组),空格分隔。
#[uniffi::export]
pub fn fingerprint_display(fingerprint: Vec<u8>) -> Result<String, NoirError> {
    if fingerprint.len() != 32 {
        return Err(NoirError::InvalidInput { message: "fingerprint must be 32 bytes".into() });
    }
    let hex: String = fingerprint[..20].iter().map(|b| format!("{b:02X}")).collect();
    Ok(hex.as_bytes().chunks(4).map(|c| core::str::from_utf8(c).unwrap()).collect::<Vec<_>>().join(" "))
}
