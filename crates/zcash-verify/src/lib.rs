use bitcoin_hashes::{Hash, HashEngine, sha256d};

#[cfg(feature = "bonsai")]
mod bonsai;
#[cfg(feature = "bonsai")]
pub use bonsai::{MESSAGE_CONTEXT, verify_message_with_bonsai};

fn encode_compact_size(size: usize) -> Vec<u8> {
    let mut result = Vec::new();
    match size {
        0x00..=0xfc => {
            result.push(size as u8);
        }
        0x00fd..=0xffff => {
            result.push(0xfd);
            result.extend_from_slice(&(size as u16).to_le_bytes());
        }
        0x0001_0000..=0xffff_ffff => {
            result.push(0xfe);
            result.extend_from_slice(&(size as u32).to_le_bytes());
        }
        _ => {
            result.push(0xff);
            result.extend_from_slice(&(size as u64).to_le_bytes());
        }
    }
    result
}

pub fn message_digest(message: &str) -> [u8; 32] {
    let prefix = b"Zcash Signed Message:\n";
    let mut engine = sha256d::Hash::engine();
    engine.input(&encode_compact_size(prefix.len()));
    engine.input(prefix);
    engine.input(&encode_compact_size(message.len()));
    engine.input(message.as_bytes());
    sha256d::Hash::from_engine(engine).to_byte_array()
}
