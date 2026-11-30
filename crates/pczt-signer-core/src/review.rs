//! The signer's own reading of the transaction.
//!
//! The coordinator builds the PCZT and decides what to put in its plaintext fields, so those fields are
//! a claim, not a fact. This module turns them into facts or refuses:
//!
//! * every output's `(recipient, value)` is checked against the note commitment the signature covers, by
//!   rebuilding the note and recomputing `cmx`. The output's `rho` is the action's spend nullifier (that
//!   is how Orchard derives it), so the reconstruction needs nothing the PCZT does not already carry;
//! * every spend's note must belong to this vault, and its nullifier must be the one that note produces,
//!   which pins *which* notes are being spent;
//! * the values must balance against the bundle's value balance, which the signature also covers.
//!
//! What this cannot do is invent facts it was not given: a field that is absent is an error, not a zero.
//! That is deliberate — "could not verify" must never read as "nothing to object to".

use orchard::keys::{FullViewingKey, Scope};
use orchard::note::{ExtractedNoteCommitment, NoteVersion, RandomSeed, Rho};
use orchard::value::NoteValue;
use orchard::{Address, Note};
use pczt::roles::verifier::Verifier;
use pczt::Pczt;

/// What this signer could learn about an output's memo.
///
/// A memo is not confined to the recipient. Every shielded output is encrypted to the recipient's incoming
/// view key *and* to the sender's outgoing view key, and a signer that holds the output's note plaintext can
/// additionally derive the ephemeral secret and decrypt it directly. This review takes the last route,
/// because it already rebuilds each output note to check its commitment.
///
/// `NotReadable` therefore means "could not verify" — never "there is none". An output whose memo cannot be
/// recovered must not be presented as having no memo.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum MemoReview {
    /// The exact 512 bytes the recipient will read, uninterpreted.
    ///
    /// ZIP-302 decides what they mean, and the cases are not interchangeable: `0xF6` followed by all zeros is
    /// [`Memo::Empty`](zcash_protocol::memo::Memo::Empty); a first byte of `0x00`–`0xF4` that parses as UTF-8
    /// is text padded with zeros; `0xFF` is arbitrary bytes; anything else is a future memo type. An all-zero
    /// buffer is *not* `0xF6`-style empty, and neither is the same thing as "no memo at all" — the caller must
    /// keep raw-byte comparison and UI text rendering separate.
    Read(Vec<u8>),
    /// The memo could not be recovered: the output note could not be rebuilt, or decryption failed.
    NotReadable,
}

/// One output, as verified from the PCZT itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewedOutput {
    /// Raw 43-byte Orchard address.
    pub recipient: [u8; 43],
    pub value: u64,
    /// Whether the recipient is in this vault's scope, i.e. change rather than a payment.
    pub is_change: bool,
    /// The memo, as far as this signer could check it.
    pub memo: MemoReview,
}

/// One spend, as verified from the PCZT itself.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewedSpend {
    /// Position of this spend inside the Ironwood bundle. Signing must use this index, not the position in
    /// `Review::spends`, because filler actions shift it.
    pub action_index: u32,
    /// The identifier the transaction will be judged by, recomputed from the note rather than trusted.
    ///
    /// This is the handle to look up in the wallet's own note set: a nullifier that is not in it means the
    /// transaction spends a note this device has never seen, whatever the plaintext fields say.
    pub nullifier: [u8; 32],
    pub value: u64,
}

/// Transaction-level facts a caller needs to decide whether this is the transaction it meant to approve.
///
/// These are read from the PCZT's global section, so they describe what the transaction *claims*; they are not
/// a proof about the network. The consensus branch id is the one the signature commits to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReviewHeader {
    pub tx_version: u32,
    pub version_group_id: u32,
    pub consensus_branch_id: u32,
    pub expiry_height: u32,
    /// SLIP-44 coin type: `0` mainnet, `1` testnet. A claim by the builder, to be compared against the
    /// wallet's configured network.
    pub coin_type: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Review {
    pub header: ReviewHeader,
    pub outputs: Vec<ReviewedOutput>,
    pub spends: Vec<ReviewedSpend>,
    pub sent_total: u64,
    pub change_total: u64,
    /// Fee implied by the bundle's value balance. Negative value balances are the fee.
    pub fee: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ReviewError {
    /// The viewing key bytes did not parse.
    InvalidViewingKey,
    /// A field the check needs is absent. A redacted PCZT cannot be verified, so it cannot be signed.
    MissingField { action_index: u32, field: &'static str },
    /// An address or commitment did not parse.
    Malformed { action_index: u32, field: &'static str },
    /// The spend's note does not belong to this vault.
    SpendNotOurs { action_index: u32 },
    /// The declared nullifier is not the one the note the PCZT describes produces.
    NullifierMismatch { action_index: u32 },
    /// An action's `cv_net` does not open to its own values and trapdoor.
    ValueCommitmentMismatch { action_index: u32 },
    /// A declared `user_address` does not contain the output's actual receiver.
    UserAddressMismatch { action_index: u32 },
    /// A spend carries `dummy_sk`, the key for a fabricated note.
    ///
    /// The PCZT specification tells signers to reject such transactions: the field exists only between the
    /// creator and the IO finalizer, and a finalized PCZT never has it.
    DummySpendKey { action_index: u32 },
    /// A non-zero output's memo could not be recovered.
    ///
    /// The review cannot show what the recipient will read, so it is not a result anyone can approve. Padding
    /// outputs (`value == 0`) are exempt: they carry no funds, so an unreadable memo there cannot hide a
    /// payment.
    MemoUnreadable { action_index: u32 },
    /// The output's `(recipient, value)` does not match the commitment the signature covers.
    OutputMismatch { action_index: u32 },
    /// The declared values do not balance against the bundle's value balance.
    BalanceMismatch { declared: i128, committed: i128 },
    /// A negative fee, or a transaction with no outputs at all.
    Impossible { reason: &'static str },
}

impl core::fmt::Display for ReviewError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::InvalidViewingKey => f.write_str("full viewing key did not parse"),
            Self::MissingField { action_index, field } => write!(f, "action {action_index}: {field} is missing"),
            Self::Malformed { action_index, field } => write!(f, "action {action_index}: {field} is malformed"),
            Self::SpendNotOurs { action_index } => {
                write!(f, "action {action_index}: the spent note is not in this vault")
            }
            Self::NullifierMismatch { action_index } => write!(f, "action {action_index}: the declared nullifier is not the one this note produces"),
            Self::ValueCommitmentMismatch { action_index } => write!(f, "action {action_index}: cv_net does not match the action's values and trapdoor"),
            Self::UserAddressMismatch { action_index } => write!(f, "action {action_index}: the declared user address does not contain the actual receiver"),
            Self::DummySpendKey { action_index } => write!(f, "action {action_index}: the PCZT still carries dummy_sk, so it has not been finalized"),
            Self::MemoUnreadable { action_index } => write!(f, "action {action_index}: the output's memo could not be recovered, so it cannot be approved"),
            Self::OutputMismatch { action_index } => write!(f, "action {action_index}: the displayed recipient and amount do not match the commitment"),
            Self::BalanceMismatch { declared, committed } => write!(f, "declared values balance to {declared}, the bundle's value balance is {committed}"),
            Self::Impossible { reason } => write!(f, "{reason}"),
        }
    }
}

impl std::error::Error for ReviewError {}

/// One spend's plaintext, read through the Orchard oracle.
struct SpendFacts {
    nullifier: [u8; 32],
    /// The action's randomizer, needed to check that our key authorized this spend.
    alpha: [u8; 32],
    /// Whether a spend authorization signature is already present.
    signed: bool,
    value: u64,
    recipient: [u8; 43],
    rho: Rho,
    rseed: RandomSeed,
    /// The plaintext version of the note being spent, as the PCZT states it.
    spend_version: NoteVersion,
    /// The plaintext version of the note being created.
    output_version: NoteVersion,
}

/// Read the transaction the way the signer must: from the PCZT, checking every plaintext field against
/// the commitment that actually gets signed.
pub fn review(pczt: &Pczt, fvk_bytes: &[u8; 96]) -> Result<Review, ReviewError> {
    let fvk = FullViewingKey::from_bytes(fvk_bytes).ok_or(ReviewError::InvalidViewingKey)?;
    // The group key this viewing key belongs to; every "is this action ours" check below derives from it.
    let mut fvk_ak = [0u8; 32];
    fvk_ak.copy_from_slice(&fvk_bytes[..32]);

    // Spends are read through the Verifier role because that is the only public path to the Orchard
    // protocol types carrying the note fields. It is the same oracle the coordinator uses for `alpha`.
    let mut spend_facts: Vec<SpendFacts> = Vec::new();
    use ff::PrimeField;
    let mut memos: Vec<MemoReview> = vec![MemoReview::NotReadable; pczt.ironwood().actions().len()];
    let mut spend_error: Option<ReviewError> = None;
    Verifier::new(pczt.clone())
        .with_ironwood::<(), _>(|bundle| {
            for (index, action) in bundle.actions().iter().enumerate() {
                // The per-action value commitment must open to this action's own values. Without this a
                // coordinator could show one amount while committing to another. Missing inputs are reported
                // as missing fields rather than as mismatches: an unverifiable PCZT is a different complaint
                // from a lying one.
                let missing = if action.output().value().is_none() {
                    Some(("output value", action.output().value().is_none()))
                } else if action.spend().value().is_none() {
                    Some(("spend value", true))
                } else if action.rcv().is_none() {
                    Some(("spend rcv", true))
                } else {
                    None
                };
                if let Some((field, _)) = missing {
                    spend_error = Some(ReviewError::MissingField {
                        action_index: index as u32,
                        field,
                    });
                    return Ok(());
                }
                if action.verify_cv_net().is_err() {
                    spend_error = Some(ReviewError::ValueCommitmentMismatch { action_index: index as u32 });
                    return Ok(());
                }
                memos[index] = recover_memo(action);
                let index = index as u32;
                let spend = action.spend();
                let (Some(value), Some(recipient), Some(rho), Some(rseed)) = (spend.value(), spend.recipient(), spend.rho(), spend.rseed()) else {
                    spend_error = Some(ReviewError::MissingField {
                        action_index: index,
                        field: "spend note fields",
                    });
                    return Ok(());
                };
                let Some(alpha) = spend.alpha() else {
                    spend_error = Some(ReviewError::MissingField {
                        action_index: index,
                        field: "spend alpha",
                    });
                    return Ok(());
                };
                let mut alpha_bytes = [0u8; 32];
                alpha_bytes.copy_from_slice(&alpha.to_repr());
                spend_facts.push(SpendFacts {
                    nullifier: spend.nullifier().to_bytes(),
                    alpha: alpha_bytes,
                    signed: spend.spend_auth_sig().is_some(),
                    value: value.inner(),
                    recipient: recipient.to_raw_address_bytes(),
                    rho: *rho,
                    rseed: *rseed,
                    spend_version: *spend.note_version(),
                    output_version: *action.output().note_version(),
                });
            }
            Ok(())
        })
        .map_err(|_| ReviewError::Impossible {
            reason: "the PCZT could not be read by the verifier role",
        })?;
    if let Some(error) = spend_error {
        return Err(error);
    }

    let bundle = pczt.ironwood();
    if bundle.actions().len() != spend_facts.len() {
        return Err(ReviewError::Impossible {
            reason: "the bundle's action count disagrees with the verifier's view",
        });
    }

    let global = pczt.global();
    let header = ReviewHeader {
        tx_version: *global.tx_version(),
        version_group_id: *global.version_group_id(),
        consensus_branch_id: *global.consensus_branch_id(),
        expiry_height: *global.expiry_height(),
        coin_type: *global.coin_type(),
    };

    let mut outputs = Vec::with_capacity(spend_facts.len());
    let mut spends = Vec::with_capacity(spend_facts.len());
    let mut declared_net: i128 = 0;

    for (index, (action, facts)) in bundle.actions().iter().zip(spend_facts).enumerate() {
        let index = index as u32;
        // Set when this action's spend is filler rather than a note of ours.
        let mut padding = false;

        let spend_address = Option::<Address>::from(Address::from_raw_address_bytes(&facts.recipient)).ok_or(ReviewError::Malformed {
            action_index: index,
            field: "spend recipient",
        })?;
        // The PCZT must not still carry a fabricated note's key: that only exists before finalization.
        if action.spend().dummy_sk().is_some() {
            return Err(ReviewError::DummySpendKey { action_index: index });
        }

        // "Ours" is decided by the key, not by the plaintext fields: this action is ours only if its `rk`
        // really is the viewing key's `ak` randomized by the action's own alpha. A PCZT built for another
        // group cannot pass this even when its plaintext fields look plausible.
        let expected_rk = frost_vault_core::threshold::randomized_verifying_key(&fvk_ak, &facts.alpha).map_err(|_| ReviewError::Malformed {
            action_index: index,
            field: "spend alpha",
        })?;
        let in_scope = fvk.scope_for_address(&spend_address).is_some();
        if expected_rk != *action.spend().rk() {
            // Not our key. It may only be an inert filler: no value moved, already signed by whoever built it.
            // That exception cannot extend to a non-zero spend, which would be a spend we cannot account for.
            if facts.value != 0 {
                return Err(ReviewError::SpendNotOurs { action_index: index });
            }
            if !facts.signed {
                return Err(ReviewError::SpendNotOurs { action_index: index });
            }
            padding = true;
        } else if !in_scope {
            // Our key authorized a spend whose note address is outside this viewing key. That is a
            // contradiction no legitimate builder produces, so it is refused rather than displayed.
            return Err(ReviewError::SpendNotOurs { action_index: index });
        }

        if !padding {
            // The nullifier is what consensus checks against the chain, and it is derived from the note's own
            // commitment — which covers the amount and the recipient. Rebuilding the note and recomputing the
            // nullifier therefore ties the plaintext fields we are about to display to the identifier the
            // transaction will be judged by: a PCZT that showed one note in its fields and spent another
            // cannot pass both.
            let spend_note = Note::from_parts(spend_address, NoteValue::from_raw(facts.value), facts.rho, facts.rseed, facts.spend_version)
                .into_option()
                .ok_or(ReviewError::Malformed {
                    action_index: index,
                    field: "spend note",
                })?;
            let recomputed = spend_note.nullifier(&fvk).to_bytes();
            if recomputed != facts.nullifier {
                return Err(ReviewError::NullifierMismatch { action_index: index });
            }
        }
        if !padding {
            spends.push(ReviewedSpend {
                action_index: index,
                nullifier: facts.nullifier,
                value: facts.value,
            });
        }

        // Rebuild the output note. Its rho is the spend's nullifier, which is how Orchard derives it, so
        // the reconstruction needs nothing beyond the PCZT.
        let out = action.output();
        let out_value = out.value().ok_or(ReviewError::MissingField {
            action_index: index,
            field: "output value",
        })?;
        let out_recipient = out.recipient().ok_or(ReviewError::MissingField {
            action_index: index,
            field: "output recipient",
        })?;
        let out_rseed_bytes = out.rseed().ok_or(ReviewError::MissingField {
            action_index: index,
            field: "output rseed",
        })?;
        let out_cmx = out.cmx().ok_or(ReviewError::MissingField {
            action_index: index,
            field: "output cmx",
        })?;

        let out_address = Option::<Address>::from(Address::from_raw_address_bytes(&out_recipient)).ok_or(ReviewError::Malformed {
            action_index: index,
            field: "output recipient",
        })?;
        let out_rho = Rho::from_bytes(&facts.nullifier).into_option().ok_or(ReviewError::Malformed {
            action_index: index,
            field: "output rho",
        })?;
        let out_rseed = RandomSeed::from_bytes(out_rseed_bytes, &out_rho).into_option().ok_or(ReviewError::Malformed {
            action_index: index,
            field: "output rseed",
        })?;
        // Use the version the PCZT states rather than assuming one: the version participates in the note
        // commitment, so a mismatch here would silently make every output unverifiable.
        let out_note = Note::from_parts(out_address, NoteValue::from_raw(out_value), out_rho, out_rseed, facts.output_version)
            .into_option()
            .ok_or(ReviewError::Malformed {
                action_index: index,
                field: "output note",
            })?;

        // The check that matters: the displayed recipient and amount must reproduce the commitment the
        // signature covers. A coordinator that lies about either fails here.
        let committed = ExtractedNoteCommitment::from_bytes(&out_cmx).into_option().ok_or(ReviewError::Malformed {
            action_index: index,
            field: "output cmx",
        })?;
        if ExtractedNoteCommitment::from(out_note.commitment()) != committed {
            return Err(ReviewError::OutputMismatch { action_index: index });
        }

        // A declared user address must name the output's actual receiver. Absent is allowed: a PCZT that
        // was not produced by the wallet's creator carries none, and the receiver is bound by `cmx` anyway.
        if let Some(declared) = out.user_address() {
            if !user_address_names(declared, &out_recipient) {
                return Err(ReviewError::UserAddressMismatch { action_index: index });
            }
        }

        let is_change = fvk.scope_for_address(&out_address).is_some();
        let memo = memos.get(index as usize).cloned().unwrap_or(MemoReview::NotReadable);
        // A payment whose memo cannot be read is not something a user can approve: they would be shown an
        // output stripped of text the recipient will see. Zero-value padding is exempt because it moves no
        // funds — an unreadable memo there cannot conceal a payment.
        if matches!(memo, MemoReview::NotReadable) && out_value != 0 {
            return Err(ReviewError::MemoUnreadable { action_index: index });
        }
        outputs.push(ReviewedOutput {
            recipient: out_recipient,
            value: out_value,
            is_change,
            // The memo reaches a signer already encrypted to the recipient; see `MemoReview`.
            memo: memos.get(index as usize).cloned().unwrap_or(MemoReview::NotReadable),
        });
        // A padding spend contributes nothing; counting it would break the balance for no reason.
        if !padding {
            declared_net += facts.value as i128;
        }
        declared_net -= out_value as i128;
    }

    if outputs.is_empty() {
        return Err(ReviewError::Impossible {
            reason: "the transaction has no shielded outputs",
        });
    }

    // Shielded-only transaction, so the fee is whatever the bundle says left the wallet.
    let (magnitude, negative) = *bundle.value_sum();
    let value_balance = if negative { -(magnitude as i128) } else { magnitude as i128 };
    if declared_net != value_balance {
        return Err(ReviewError::BalanceMismatch {
            declared: declared_net,
            committed: value_balance,
        });
    }
    // A vault spend moves value out of the pool: a negative balance would mean value was added.
    if value_balance < 0 {
        return Err(ReviewError::Impossible {
            reason: "a spend cannot add value to the shielded pool",
        });
    }
    let fee = value_balance as u64;

    let change_total = outputs.iter().filter(|o| o.is_change).fold(0u64, |acc, o| acc.saturating_add(o.value));
    let sent_total = outputs.iter().filter(|o| !o.is_change).fold(0u64, |acc, o| acc.saturating_add(o.value));

    Ok(Review {
        header,
        outputs,
        spends,
        sent_total,
        change_total,
        fee,
    })
}

/// Whether an output's `(recipient, value)` reproduces the commitment it was given.
///
/// Factored out so the mismatch branch can be tested directly: the standard creator derives `cmx` from
/// the same fields, so a disagreeing PCZT cannot be produced through the supported API — only by a
/// hand-crafted one, which is exactly the case a signer has to survive.
pub fn output_matches(note: &Note, committed: &[u8; 32]) -> bool {
    match ExtractedNoteCommitment::from_bytes(committed).into_option() {
        Some(expected) => ExtractedNoteCommitment::from(note.commitment()) == expected,
        None => false,
    }
}

/// The `Scope` an address falls into, if it belongs to this vault.
pub fn scope_of(fvk_bytes: &[u8; 96], recipient: &[u8; 43]) -> Option<Scope> {
    let fvk = FullViewingKey::from_bytes(fvk_bytes)?;
    let address = Option::<Address>::from(Address::from_raw_address_bytes(recipient))?;
    fvk.scope_for_address(&address)
}

/// Whether a declared unified address names this raw Orchard receiver.
///
/// Exposed so the parser can be tested directly: a PCZT only carries `user_address` when the wallet's own
/// creator wrote it, so a hand-built fixture cannot exercise the branch end to end.
pub fn user_address_names(declared: &str, raw_receiver: &[u8; 43]) -> bool {
    use zcash_address::unified::{Address as UnifiedAddress, Encoding, Receiver};
    let Ok((_, _, parsed)) = UnifiedAddress::decode(declared) else {
        return false;
    };
    parsed.contains_receiver(&Receiver::Orchard(*raw_receiver))
}

/// Decrypt an output's memo from the parsed action.
///
/// Every shielded output is encrypted twice: to the recipient's incoming view key and to the sender's
/// outgoing view key. Holding the note plaintext — which this review has, because it rebuilds the note to
/// check the commitment — gives a third route that needs no viewing key at all: re-derive the ephemeral
/// secret and decrypt directly. If the fields needed for that are absent, or decryption fails, the memo is
/// reported as unreadable rather than assumed empty.
fn recover_memo(action: &orchard::pczt::Action) -> MemoReview {
    use orchard::note_encryption::IronwoodDomain;
    use zcash_note_encryption::{try_output_recovery_with_pkd_esk, Domain};

    let Some(note) = output_note(action) else {
        return MemoReview::NotReadable;
    };
    let domain = IronwoodDomain::for_pczt_action(action);
    let pk_d = IronwoodDomain::get_pk_d(&note);
    let Some(esk) = IronwoodDomain::derive_esk(&note) else {
        return MemoReview::NotReadable;
    };
    match try_output_recovery_with_pkd_esk(&domain, pk_d, esk, action) {
        Some((_, _, memo)) => MemoReview::Read(memo.to_vec()),
        None => MemoReview::NotReadable,
    }
}

/// Rebuild an output note from the action's own fields.
///
/// The parsed action exposes the protocol types directly, so unlike the PCZT-format fields this needs no
/// re-encoding: `recipient` is already an `Address`, `rseed` a `RandomSeed`.
fn output_note(action: &orchard::pczt::Action) -> Option<Note> {
    let out = action.output();
    let recipient = *out.recipient().as_ref()?;
    let rho = Rho::from_bytes(&action.spend().nullifier().to_bytes()).into_option()?;
    let rseed = *out.rseed().as_ref()?;
    let value = *out.value().as_ref()?;
    Note::from_parts(recipient, value, rho, rseed, *out.note_version()).into_option()
}

#[cfg(test)]
mod tests {
    use super::output_matches;
    use orchard::keys::{FullViewingKey, Scope, SpendingKey};
    use orchard::note::{NoteVersion, RandomSeed, Rho};
    use orchard::{Address, Note};

    fn a_note(value: u64) -> Note {
        let sk = SpendingKey::from_bytes([7u8; 32]).into_option().unwrap();
        let fvk = FullViewingKey::from(&sk);
        let address: Address = fvk.address_at(0u32, Scope::External);
        let rho = Rho::from_bytes(&[1u8; 32]).into_option().unwrap();
        let rseed = (0u8..=255).find_map(|b| RandomSeed::from_bytes([b; 32], &rho).into_option()).unwrap();
        Note::from_parts(address, orchard::value::NoteValue::from_raw(value), rho, rseed, NoteVersion::V3)
            .into_option()
            .unwrap()
    }

    #[test]
    fn the_output_check_accepts_the_matching_commitment() {
        let note = a_note(1_000);
        let cmx: [u8; 32] = orchard::note::ExtractedNoteCommitment::from(note.commitment()).to_bytes();
        assert!(output_matches(&note, &cmx));
    }

    #[test]
    fn the_output_check_rejects_a_mismatched_amount() {
        // The attack this exists for: a coordinator claims one amount, the commitment encodes another.
        // The standard creator cannot produce this, so the check is exercised here directly.
        let real = a_note(1_000);
        let claimed = a_note(1_001);
        use orchard::note::ExtractedNoteCommitment;
        assert_ne!(
            ExtractedNoteCommitment::from(real.commitment()),
            ExtractedNoteCommitment::from(claimed.commitment())
        );
        let real_cmx: [u8; 32] = orchard::note::ExtractedNoteCommitment::from(real.commitment()).to_bytes();
        assert!(!output_matches(&claimed, &real_cmx));
    }

    #[test]
    fn the_output_check_rejects_a_malformed_commitment() {
        let note = a_note(1_000);
        assert!(!output_matches(&note, &[0u8; 32]));
    }
}
