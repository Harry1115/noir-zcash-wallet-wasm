use crate::message_digest;
use base64::{Engine, engine::general_purpose::STANDARD as BASE64};
use zcash_address::unified::{Address, Encoding, PqP2shReceiver, PqScheme, Receiver, Revision, Uitem};
use zcash_protocol::consensus::NetworkType;
use zcash_script::pq::{OP_CHECKPQSIG, script_commitment};
use zpq_blake2_160::{PUBLIC_KEY_BYTES, SIGNATURE_BYTES, verify};

pub const MESSAGE_CONTEXT: &[u8] = b"ZcashMsg";

fn single_key_address(network: NetworkType, public_key: &[u8; PUBLIC_KEY_BYTES]) -> Option<String> {
    let mut body = [0; PUBLIC_KEY_BYTES + 2];
    body[0] = PUBLIC_KEY_BYTES as u8;
    body[1..=PUBLIC_KEY_BYTES].copy_from_slice(public_key);
    body[PUBLIC_KEY_BYTES + 1] = OP_CHECKPQSIG;
    let receiver = PqP2shReceiver::from_parts(PqScheme::BONSAI, script_commitment(&body));
    let address = Address::try_from_items(Revision::R2, vec![Uitem::Data(Receiver::PqP2sh(receiver))]).ok()?;
    Some(address.encode(&network))
}

#[cfg_attr(feature = "web", wasm_bindgen::prelude::wasm_bindgen)]
pub fn verify_message_with_bonsai(network: &str, address: &str, message: &str, pubkey: &str, signature: &str) -> bool {
    let network = match network {
        "main" => NetworkType::Main,
        "test" => NetworkType::Test,
        _ => return false,
    };
    let mut public_key = [0; PUBLIC_KEY_BYTES];
    if Some(signature.len()) != base64::encoded_len(SIGNATURE_BYTES, true)
        || hex::decode_to_slice(pubkey, &mut public_key).is_err()
        || single_key_address(network, &public_key).as_deref() != Some(address)
    {
        return false;
    }
    BASE64
        .decode(signature)
        .is_ok_and(|bytes| verify(&public_key, &message_digest(message), MESSAGE_CONTEXT, &bytes))
}
