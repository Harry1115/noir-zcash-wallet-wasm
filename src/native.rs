//! Versioned C interface shared by the native applications.
use crate::{
    Error,
    bindgen::{
        Pczt, SeedFingerprint, UnifiedSpendingKey,
        mnemonic::{generate_mnemonic, mnemonic_to_seed, validate_mnemonic},
        mnemonic_core::{
            mnemonic_to_addresses, mnemonic_to_seed_fingerprint, mnemonic_to_spending_key, mnemonic_to_transparent_address, parse_unified_address,
        },
        sign::sign_message_with_transparent,
        voting::WebVotingSession,
        wallet::WebWallet,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    cell::{Cell, RefCell},
    collections::BTreeMap,
    ffi::c_void,
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
};
use zeroize::{Zeroize, Zeroizing};

mod wallet;
use wallet::WalletCall;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpendingKey {
    network: String,
    phrase: Zeroizing<String>,
    #[serde(default)]
    passphrase: Zeroizing<String>,
    account_index: u32,
}

impl SpendingKey {
    fn derive(&self) -> Result<UnifiedSpendingKey, Error> {
        mnemonic_to_spending_key(&self.network, &self.phrase, &self.passphrase, self.account_index)
    }

    fn proof_key(self) -> Result<crate::bindgen::ProofGenerationKey, Error> {
        Ok(self.derive()?.to_sapling_proof_generation_key())
    }
}

#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
enum Call {
    WalletOpen {
        network: String,
        lightwalletd_url: String,
        db_bytes: Option<Vec<u8>>,
        #[serde(default)]
        confirmations_policy: Value,
        #[serde(default)]
        compact_block_cdn: Value,
        #[serde(default)]
        zero_indexer_options: Value,
    },
    WalletClose,
    Wallet {
        call: WalletCall,
    },
    VotingOpen {
        account_id: u32,
        db_bytes: Option<Vec<u8>>,
    },
    VotingClose {
        account_id: u32,
    },
    Voting {
        account_id: u32,
        call: VotingCall,
    },
    GenerateMnemonic {
        word_count: u32,
    },
    ValidateMnemonic {
        phrase: Zeroizing<String>,
    },
    MnemonicToSeed {
        phrase: Zeroizing<String>,
        #[serde(default)]
        passphrase: Zeroizing<String>,
    },
    MnemonicToSeedFingerprint {
        phrase: Zeroizing<String>,
        #[serde(default)]
        passphrase: Zeroizing<String>,
    },
    MnemonicToAddresses {
        key: SpendingKey,
    },
    MnemonicToTransparentAddress {
        key: SpendingKey,
        address_index: u32,
    },
    MnemonicToUfvk {
        key: SpendingKey,
    },
    ParseUnifiedAddress {
        network: String,
        unified_address: String,
    },
    SignMessageWithTransparent {
        key: SpendingKey,
        message: String,
        address_index: Option<u32>,
    },
    PcztRedactForSigner {
        pczt: Vec<u8>,
    },
    PcztCombine {
        pczt: Vec<u8>,
        other: Vec<u8>,
    },
    PcztToLedgerSigningPayload {
        pczt: Vec<u8>,
        account_index: u32,
    },
    PcztApplyLedgerSignatures {
        pczt: Vec<u8>,
        account_index: u32,
        signatures: Value,
    },
    ParsePaymentUri {
        uri: String,
    },
    MakePaymentUri {
        payments: Vec<Payment>,
    },
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Payment {
    recipient_address: String,
    amount: u64,
    memo: Option<Vec<u8>>,
    label: Option<String>,
    message: Option<String>,
    #[serde(default)]
    other_params: Vec<(String, String)>,
}

#[derive(Deserialize)]
#[serde(tag = "method", rename_all = "snake_case", deny_unknown_fields)]
enum VotingCall {
    StorageKey,
    ExportState,
    DiscoverRounds,
    CheckEligibility {
        round_id: String,
    },
    RoundStatus {
        round_id: String,
    },
    PrepareRound {
        round_id: String,
    },
    SubmitDelegation {
        round_id: String,
        key: SpendingKey,
        seed_fingerprint: Vec<u8>,
    },
    SubmitBallot {
        round_id: String,
        decisions: Value,
    },
    ResumeRound {
        round_id: String,
    },
    RoundProposals {
        round_id: String,
    },
    ClearRound {
        round_id: String,
    },
}

impl VotingCall {
    async fn run(self, session: &WebVotingSession) -> Result<Value, Failure> {
        let result = match self {
            Self::StorageKey => return encode(session.storage_key()),
            Self::ExportState => return encode(session.export_state().map_err(Failure)?),
            Self::DiscoverRounds => session.discover_rounds().await,
            Self::CheckEligibility { round_id } => session.check_eligibility(round_id).await,
            Self::RoundStatus { round_id } => session.round_status(round_id).await,
            Self::PrepareRound { round_id } => session.prepare_round(round_id).await,
            Self::SubmitDelegation {
                round_id,
                key,
                seed_fingerprint,
            } => {
                session
                    .submit_delegation(round_id, key.derive()?, SeedFingerprint::from_bytes(&seed_fingerprint)?)
                    .await
            }
            Self::SubmitBallot { round_id, decisions } => session.submit_ballot(round_id, decisions).await,
            Self::ResumeRound { round_id } => session.resume_round(round_id).await,
            Self::RoundProposals { round_id } => session.round_proposals(round_id).await,
            Self::ClearRound { round_id } => return encode(session.clear_round(round_id).await.map_err(Failure)?),
        };
        result.map_err(Failure)
    }
}

struct Failure(Value);

impl Failure {
    fn new(code: &str, message: &str) -> Self {
        Self(json!({ "code": code, "message": message }))
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        match &error {
            Error::TransactionSubmissionUnknown { txid, .. } => Self(json!({
                "code": "TRANSACTION_SUBMISSION_UNKNOWN", "txId": txid, "message": error.to_string()
            })),
            Error::HistoryQueryStale => Self::new("HISTORY_QUERY_STALE", &error.to_string()),
            Error::SpendabilityMetadataIncomplete { .. } => Self::new("WALLET_SPENDABILITY_INCONSISTENT", &error.to_string()),
            Error::InsufficientTransferFunds(_) => Self::new("INSUFFICIENT_TRANSFER_FUNDS", &error.to_string()),
            _ => Self::new("WALLET_ERROR", &error.to_string()),
        }
    }
}

fn encode(value: impl Serialize) -> Result<Value, Failure> {
    serde_json::to_value(value).map_err(|_| Failure::new("INTERNAL_ERROR", "Could not encode the response"))
}

struct Session {
    wallet: WebWallet,
    voting: BTreeMap<u32, WebVotingSession>,
}

fn session(sessions: &mut BTreeMap<u64, Session>, handle: u64) -> Result<&mut Session, Failure> {
    sessions
        .get_mut(&handle)
        .ok_or_else(|| Failure::new("INVALID_HANDLE", "Wallet is closed or belongs to another thread"))
}

async fn dispatch(sessions: &mut BTreeMap<u64, Session>, handle: u64, call: Call) -> Result<Value, Failure> {
    match call {
        Call::WalletOpen {
            network,
            lightwalletd_url,
            db_bytes,
            confirmations_policy,
            compact_block_cdn,
            zero_indexer_options,
        } => {
            let wallet = WebWallet::new(
                &network,
                &lightwalletd_url,
                db_bytes.map(Vec::into_boxed_slice),
                confirmations_policy,
                compact_block_cdn,
                zero_indexer_options,
            )?;
            static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);
            let id = NEXT_HANDLE
                .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
                .map_err(|_| Failure::new("INTERNAL_ERROR", "Wallet handles exhausted"))?;
            sessions.insert(
                id,
                Session {
                    wallet,
                    voting: BTreeMap::new(),
                },
            );
            encode(id)
        }
        Call::WalletClose => {
            session(sessions, handle)?;
            sessions.remove(&handle);
            Ok(Value::Null)
        }
        Call::Wallet { call } => call.run(&mut session(sessions, handle)?.wallet).await,
        Call::VotingOpen { account_id, db_bytes } => {
            let session = session(sessions, handle)?;
            if session.voting.contains_key(&account_id) {
                return Err(Failure::new("OPERATION_IN_PROGRESS", "A voting session is already open for this account"));
            }
            let voting =
                WebVotingSession::new(&session.wallet, account_id, db_bytes.map(Vec::into_boxed_slice), Box::new(persist_checkpoint)).map_err(Failure)?;
            let key = voting.storage_key();
            session.voting.insert(account_id, voting);
            encode(key)
        }
        Call::VotingClose { account_id } => {
            session(sessions, handle)?.voting.remove(&account_id);
            Ok(Value::Null)
        }
        Call::Voting { account_id, call } => {
            let voting = session(sessions, handle)?
                .voting
                .get(&account_id)
                .ok_or_else(|| Failure::new("INVALID_HANDLE", "Voting session is closed"))?;
            call.run(voting).await
        }
        Call::GenerateMnemonic { word_count } => encode(generate_mnemonic(word_count)?),
        Call::ValidateMnemonic { phrase } => encode(validate_mnemonic(&phrase)?),
        Call::MnemonicToSeed { phrase, passphrase } => encode(Zeroizing::new(mnemonic_to_seed(&phrase, &passphrase)?).as_slice()),
        Call::MnemonicToSeedFingerprint { phrase, passphrase } => encode(mnemonic_to_seed_fingerprint(&phrase, &passphrase)?.to_bytes()),
        Call::MnemonicToAddresses { key } => encode(mnemonic_to_addresses(&key.network, &key.phrase, &key.passphrase, key.account_index)?),
        Call::MnemonicToTransparentAddress { key, address_index } => encode(mnemonic_to_transparent_address(
            &key.network,
            &key.phrase,
            &key.passphrase,
            key.account_index,
            address_index,
        )?),
        Call::MnemonicToUfvk { key } => encode(key.derive()?.to_unified_full_viewing_key().encode(&key.network)?),
        Call::ParseUnifiedAddress { network, unified_address } => encode(parse_unified_address(&network, &unified_address)?),
        Call::SignMessageWithTransparent { key, message, address_index } => {
            encode(sign_message_with_transparent(&key.network, key.derive()?, &message, address_index)?)
        }
        Call::PcztRedactForSigner { pczt } => encode(Pczt::from_bytes(&pczt)?.redact_for_signer().serialize()?),
        Call::PcztCombine { pczt, other } => encode(Pczt::from_bytes(&pczt)?.combine(&Pczt::from_bytes(&other)?)?.serialize()?),
        Call::PcztToLedgerSigningPayload { pczt, account_index } => encode(Pczt::from_bytes(&pczt)?.to_ledger_signing_payload(account_index)?),
        Call::PcztApplyLedgerSignatures {
            pczt,
            account_index,
            signatures,
        } => encode(Pczt::from_bytes(&pczt)?.apply_ledger_signatures(signatures, account_index)?.serialize()?),
        Call::ParsePaymentUri { uri } => {
            use crate::bindgen::requests::TransactionRequest;
            let request = TransactionRequest::from_uri(&uri)?;
            let mut payments = Vec::new();
            for payment in request.payment_requests() {
                payments.push(Payment {
                    recipient_address: payment.recipient_address(),
                    amount: payment.amount(),
                    memo: payment.memo(),
                    label: payment.label(),
                    message: payment.message(),
                    other_params: serde_json::from_value(payment.other_params()?).map_err(Error::from)?,
                });
            }
            encode(json!({ "payments": payments, "total": request.total()? }))
        }
        Call::MakePaymentUri { payments } => {
            use crate::bindgen::requests::{PaymentRequest, TransactionRequest};
            let payments = payments
                .into_iter()
                .map(|payment| {
                    PaymentRequest::new(
                        &payment.recipient_address,
                        payment.amount,
                        payment.memo,
                        payment.label,
                        payment.message,
                        json!(payment.other_params),
                    )
                })
                .collect::<Result<_, _>>()?;
            encode(TransactionRequest::new(payments)?.to_uri())
        }
    }
}

type Checkpoint = unsafe extern "C" fn(*const u8, usize, u64, *mut c_void) -> i32;
thread_local! {
    static SESSIONS: RefCell<BTreeMap<u64, Session>> = const { RefCell::new(BTreeMap::new()) };
    static CHECKPOINT: Cell<Option<(Checkpoint, *mut c_void)>> = const { Cell::new(None) };
}

fn persist_checkpoint(bytes: &[u8], revision: u64) -> bool {
    CHECKPOINT.with(|current| {
        current.get().is_some_and(|(callback, context)| {
            // The host keeps the callback and its context valid until zcash_wallet_call returns.
            unsafe { callback(bytes.as_ptr(), bytes.len(), revision, context) == 0 }
        })
    })
}

#[repr(C)]
pub struct NativeBuffer {
    ptr: *mut u8,
    len: usize,
}

impl NativeBuffer {
    fn response(result: Result<Value, Failure>) -> Self {
        let envelope = match result {
            Ok(value) => json!({ "result": value }),
            Err(Failure(error)) => json!({ "error": error }),
        };
        let mut bytes = serde_json::to_vec(&envelope).expect("JSON values are serializable").into_boxed_slice();
        let result = Self {
            ptr: bytes.as_mut_ptr(),
            len: bytes.len(),
        };
        let _ = Box::into_raw(bytes);
        result
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn zcash_wallet_abi_version() -> u32 {
    1
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcash_wallet_call(handle: u64, json: *const u8, len: usize, checkpoint: Option<Checkpoint>, context: *mut c_void) -> NativeBuffer {
    let outcome = SESSIONS.with(|sessions| {
        if json.is_null() || len == 0 || len > isize::MAX as usize {
            return Err(Failure::new("INVALID_REQUEST", "Expected a UTF-8 JSON request"));
        }
        let mut sessions = sessions
            .try_borrow_mut()
            .map_err(|_| Failure::new("OPERATION_IN_PROGRESS", "Wallet calls cannot be reentered"))?;
        // The caller owns the input bytes and keeps them valid throughout this call.
        let bytes = unsafe { std::slice::from_raw_parts(json, len) };
        let call = serde_json::from_slice(bytes).map_err(|_| Failure::new("INVALID_REQUEST", "Invalid wallet method or arguments"))?;
        static RUNTIME: OnceLock<Result<tokio::runtime::Runtime, std::io::Error>> = OnceLock::new();
        let runtime = RUNTIME
            .get_or_init(|| tokio::runtime::Builder::new_multi_thread().worker_threads(1).enable_all().build())
            .as_ref()
            .map_err(|_| Failure::new("INTERNAL_ERROR", "Could not start the wallet runtime"))?;
        CHECKPOINT.with(|current| {
            current.set(checkpoint.map(|callback| (callback, context)));
            struct ClearCheckpoint<'a>(&'a Cell<Option<(Checkpoint, *mut c_void)>>);
            impl Drop for ClearCheckpoint<'_> {
                fn drop(&mut self) {
                    self.0.set(None);
                }
            }
            let _guard = ClearCheckpoint(current);
            runtime.block_on(dispatch(&mut sessions, handle, call))
        })
    });
    NativeBuffer::response(outcome)
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn zcash_wallet_buffer_free(buffer: NativeBuffer) {
    if !buffer.ptr.is_null() {
        // The pointer and length come from NativeBuffer::response and are returned exactly once.
        let mut bytes = unsafe { Box::from_raw(std::ptr::slice_from_raw_parts_mut(buffer.ptr, buffer.len)) };
        bytes.zeroize();
    }
}
