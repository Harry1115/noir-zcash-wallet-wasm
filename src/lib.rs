// Portions derived from ChainSafe WebZjs.
// Copyright 2024 ChainSafe Systems
// Modified by NoirWallet; see THIRD_PARTY_NOTICES.md for licensing.

use wasm_bindgen::prelude::*;

pub mod bindgen;
mod clock;
mod compact_block_source;
mod error;
#[cfg(not(all(feature = "native-sdk", not(target_arch = "wasm32"))))]
mod init;
mod ledger_pczt;
#[cfg(all(feature = "native-sdk", not(target_arch = "wasm32")))]
mod native;
#[cfg(all(feature = "native-sdk", not(target_arch = "wasm32")))]
mod native_http;
mod network;
mod rpc;
mod wallet;

#[cfg(all(feature = "voting", target_arch = "wasm32"))]
pub use bindgen::voting::WebVotingSession;
pub use error::*;
pub use network::*;
pub use wallet::*;

#[cfg(feature = "voting")]
pub use zcash_voting;

#[cfg(feature = "voting")]
pub mod voting;

/// The maximum number of checkpoints to store in each shard-tree
pub const PRUNING_DEPTH: usize = 100;

// Requires atomics and SharedArrayBuffer support - see .cargo/config.toml
// Enable with feature: wasm-parallel
#[cfg(feature = "wasm-parallel")]
pub use wasm_bindgen_rayon::init_thread_pool;

/// FROST Secure Vault JS API: `Dkg`, `Coordinator`, `Signer`, `Keyset`, `ShareBackup`, `Canary`,
/// `Deposit`, `Verification`, `MessageSet`, `SessionMarker`, `EnvelopeCodec`.
///
/// Re-exported rather than shipped as a second wasm module, so the frontend instantiates one package.
/// Enable with `--features frost-vault`.
#[cfg(feature = "frost-vault")]
pub use vault_wasm::*;

#[wasm_bindgen]
pub struct BlockRange(pub u32, pub u32);
