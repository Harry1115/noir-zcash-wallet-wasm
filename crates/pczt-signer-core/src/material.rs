//! Per-spend signature material, and the check that makes a lying coordinator detectable.
//!
//! A signer is handed `alpha` for each action, together with the PCZT. `alpha` is the randomizer
//! the transaction was built with, so the action's `rk` must equal `ak + alpha·G`. Recomputing
//! that from the group verifying key is the whole verification: it turns "the coordinator told me
//! this is the transaction" into "this `rk` is my group key, randomized by this `alpha`".
//!
//! Note what this does *not* need: the PCZT's own `alpha`. Comparing the coordinator's `alpha`
//! against `rk` already binds the two, so a coordinator that ships an `alpha` the PCZT was not
//! built with fails the check. That matters because the PCZT's `alpha` is not part of its public
//! accessors — the check is complete without it.
//!
//! This replaces the design doc's §8.6, which proposed deriving the randomizer from the round-1
//! commitments. Orchard fixes `alpha` when the transaction is built — before any commitment
//! exists — so there is nothing to derive; what a signer can and must do is check the relation.

use frost_vault_core::threshold::randomized_verifying_key;
use pczt::roles::verifier::Verifier;
use pczt::Pczt;

/// One Ironwood action's randomized verification key, as carried by the PCZT.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ActionRk {
    /// Index of the action inside the Ironwood bundle.
    pub action_index: u32,
    /// The action's randomized verification key (`rk`).
    pub rk: [u8; 32],
}

/// One action's signing material: the PCZT's `rk` plus the coordinator's `alpha`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SpendMaterial {
    pub action_index: u32,
    pub alpha: [u8; 32],
    pub rk: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MaterialError {
    /// `rk` is not `ak + alpha·G`. Either the coordinator lied about `alpha`, or the PCZT was
    /// swapped after the material was prepared.
    RkMismatch { action_index: u32 },
    /// The number of alphas does not match the number of actions.
    AlphaCount { actions: usize, alphas: usize },
    /// An action carries no `rk`, so nothing can be verified for it.
    MissingRk { action_index: u32 },
    /// The PCZT could not be read by the verifier role.
    Unreadable,
    /// An action is neither ours nor a valid filler: a non-zero spend whose `rk` is not our group key.
    ForeignSpend { action_index: u32 },
    /// An action's filler spend carries no signature, so someone must produce one — but its key is not ours.
    UnsignedFiller { action_index: u32 },
    /// No action spends a note of this group, so there is nothing for this signer to sign.
    NoRealSpends,
    /// An action of ours already carries a spend authorization signature.
    ///
    /// A signer that is asked to sign a transaction that is already signed for its own key is being asked
    /// twice — either a replay, or a coordinator that has already collected this share.
    AlreadySigned { action_index: u32 },
}

impl core::fmt::Display for MaterialError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Self::RkMismatch { action_index } => write!(f, "action {action_index}: rk is not the group key randomized by the supplied alpha"),
            Self::AlphaCount { actions, alphas } => write!(f, "{alphas} alpha value(s) supplied for {actions} ironwood action(s)"),
            Self::MissingRk { action_index } => write!(f, "action {action_index}: no rk present"),
            Self::Unreadable => f.write_str("PCZT could not be read by the verifier role"),
            Self::ForeignSpend { action_index } => write!(f, "action {action_index}: the spend is not ours and is not a zero-value filler"),
            Self::UnsignedFiller { action_index } => write!(f, "action {action_index}: a zero-value spend that is not ours carries no signature"),
            Self::NoRealSpends => f.write_str("no action spends a note of this group"),
            Self::AlreadySigned { action_index } => write!(f, "action {action_index}: this spend already carries a signature from our key"),
        }
    }
}

impl std::error::Error for MaterialError {}

impl SpendMaterial {
    /// Check `rk == ak + alpha·G`, using the FROST group verifying key as `ak`.
    ///
    /// The value is computed, never trusted: `rk` from the PCZT is compared against the key derived
    /// from the group key and the supplied `alpha`.
    pub fn verify_rk(&self, group_verifying_key: &[u8; 32]) -> Result<(), MaterialError> {
        let expected = randomized_verifying_key(group_verifying_key, &self.alpha).map_err(|_| MaterialError::RkMismatch {
            action_index: self.action_index,
        })?;
        if expected != self.rk {
            return Err(MaterialError::RkMismatch {
                action_index: self.action_index,
            });
        }
        Ok(())
    }
}

/// The actions this signer must produce signatures for, and the ones it must leave alone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningSet {
    /// Actions whose `rk` is this group key randomized by the action's own `alpha`, in bundle order, each
    /// keeping its original `action_index`. Signature shares, nonces, commitments, aggregation and write-back
    /// all use exactly this list.
    pub real: Vec<SpendMaterial>,
    /// Filler actions: zero value, not our key, already signed. They keep the signature the builder gave them
    /// and must never be re-signed with the group key.
    pub padding: Vec<u32>,
}

impl SigningSet {
    pub fn real_indices(&self) -> Vec<u32> {
        self.real.iter().map(|m| m.action_index).collect()
    }
}

/// Decide which actions need this group's signatures.
///
/// An Ironwood bundle has one spend and one output per action, so a transaction that pays two addresses
/// needs a filler spend that belongs to nobody. The rule cannot be "value is zero": a foreign non-zero spend
/// hides value, and a zero-value spend with no signature cannot be broadcast. So an action counts as ours
/// only when its `rk` really is `ak + alpha·G`; anything else has to prove it is inert — zero value *and*
/// already signed.
pub fn select_signing_set(pczt: &Pczt, group_verifying_key: &[u8; 32]) -> Result<SigningSet, MaterialError> {
    use ff::PrimeField;
    use pczt::roles::verifier::Verifier;

    struct Facts {
        index: u32,
        alpha: [u8; 32],
        rk: [u8; 32],
        value: u64,
        signed: bool,
    }

    // `rk` is read from the PCZT-format bundle: the verifier role hands back the parsed protocol type, whose
    // verification key does not expose the original bytes.
    let rks: Vec<[u8; 32]> = pczt.ironwood().actions().iter().map(|action| *action.spend().rk()).collect();

    let mut facts: Vec<Facts> = Vec::new();
    let mut read_error = false;
    Verifier::new(pczt.clone())
        .with_ironwood::<(), _>(|bundle| {
            for (index, action) in bundle.actions().iter().enumerate() {
                let spend = action.spend();
                let (Some(alpha), Some(value)) = (spend.alpha(), spend.value()) else {
                    read_error = true;
                    return Ok(());
                };
                let Some(rk_bytes) = rks.get(index).copied() else {
                    read_error = true;
                    return Ok(());
                };
                let mut alpha_bytes = [0u8; 32];
                alpha_bytes.copy_from_slice(&alpha.to_repr());
                facts.push(Facts {
                    index: index as u32,
                    alpha: alpha_bytes,
                    rk: rk_bytes,
                    value: value.inner(),
                    signed: spend.spend_auth_sig().is_some(),
                });
            }
            Ok(())
        })
        .map_err(|_| MaterialError::Unreadable)?;
    if read_error {
        return Err(MaterialError::Unreadable);
    }

    let mut set = SigningSet {
        real: Vec::new(),
        padding: Vec::new(),
    };
    for fact in facts {
        let expected = randomized_verifying_key(group_verifying_key, &fact.alpha).map_err(|_| MaterialError::RkMismatch { action_index: fact.index })?;
        if expected == fact.rk {
            if fact.signed {
                return Err(MaterialError::AlreadySigned { action_index: fact.index });
            }
            set.real.push(SpendMaterial {
                action_index: fact.index,
                alpha: fact.alpha,
                rk: fact.rk,
            });
            continue;
        }
        // Not ours. It may only be an inert filler: no value moved, and already signed by whoever built it.
        if fact.value != 0 {
            return Err(MaterialError::ForeignSpend { action_index: fact.index });
        }
        if !fact.signed {
            return Err(MaterialError::UnsignedFiller { action_index: fact.index });
        }
        set.padding.push(fact.index);
    }
    if set.real.is_empty() {
        return Err(MaterialError::NoRealSpends);
    }
    Ok(set)
}

/// Read every Ironwood action's `rk` from a PCZT.
///
/// The caller must have run [`crate::gate::check`] first; this function reads what the policy
/// already admitted and does not re-apply it.
pub fn ironwood_action_rks(pczt: &Pczt) -> Result<Vec<ActionRk>, MaterialError> {
    let actions = pczt.ironwood().actions();
    let mut out = Vec::with_capacity(actions.len());
    for (index, action) in actions.iter().enumerate() {
        let action_index = index as u32;
        let spend = action.spend();
        // `rk` is a non-optional field of a finalizable spend; if it is absent the PCZT is not a
        // signing request this build understands.
        let rk = *spend.rk();
        if rk == [0u8; 32] {
            return Err(MaterialError::MissingRk { action_index });
        }
        out.push(ActionRk { action_index, rk });
    }
    Ok(out)
}

/// Read each Ironwood action's randomizer from the PCZT.
///
/// This is the coordinator's half of the §8.6 correction: `alpha` is not derived from commitments, it
/// is read from the transaction that was already built. The only way `pczt` exposes it is through the
/// Verifier role's bundle accessor, which is why this lives here rather than next to the gate.
pub fn extract_alphas(pczt: &Pczt) -> Result<Vec<[u8; 32]>, MaterialError> {
    use ff::PrimeField;
    let verifier = Verifier::new(pczt.clone());
    let mut alphas = Vec::new();
    verifier
        .with_ironwood::<(), _>(|bundle| {
            for action in bundle.actions() {
                let alpha = action.spend().alpha().ok_or(pczt::roles::verifier::OrchardError::Custom(()))?;
                alphas.push(alpha.to_repr());
            }
            Ok(())
        })
        .map_err(|_| MaterialError::Unreadable)?;
    Ok(alphas)
}

/// Drop every zk proof, producing the transport copy.
///
/// A one-action Ironwood proof is 4992 bytes — larger than the rest of the PCZT — and a signer that
/// verifies displayed amounts against note commitments does not need it.
pub fn strip_proofs(pczt: Pczt) -> Pczt {
    use pczt::roles::redactor::Redactor;
    Redactor::new(pczt)
        .redact_ironwood_with(|mut bundle| bundle.clear_zkproof())
        .redact_orchard_with(|mut bundle| bundle.clear_zkproof())
        .finish()
}

/// Pair coordinator-supplied `alpha` values with the PCZT's action `rk`s.
///
/// Ordering is positional and must match the Ironwood bundle exactly: an off-by-one here would
/// authorize a different action than the one the user was shown, so a count mismatch is an error
/// rather than a zip.
pub fn bind_alphas(rks: &[ActionRk], alphas: &[[u8; 32]]) -> Result<Vec<SpendMaterial>, MaterialError> {
    if rks.len() != alphas.len() {
        return Err(MaterialError::AlphaCount {
            actions: rks.len(),
            alphas: alphas.len(),
        });
    }
    Ok(rks
        .iter()
        .zip(alphas.iter())
        .map(|(rk, alpha)| SpendMaterial {
            action_index: rk.action_index,
            alpha: *alpha,
            rk: rk.rk,
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use frost_vault_core::threshold::run_dkg;
    use rand08::rngs::OsRng;

    fn alpha(tag: u8) -> [u8; 32] {
        let mut a = [0u8; 32];
        a[0] = tag;
        a[31] = 0x01;
        a
    }

    #[test]
    fn accepts_matching_rk() {
        let mut rng = OsRng;
        let dkg = run_dkg(2, 2, &mut rng).unwrap();
        let ak = dkg.group_verifying_key().unwrap();
        let alpha = alpha(0x11);
        let rk = randomized_verifying_key(&ak, &alpha).unwrap();

        let material = SpendMaterial { action_index: 0, alpha, rk };
        assert_eq!(material.verify_rk(&ak), Ok(()));
    }

    #[test]
    fn rejects_swapped_alpha() {
        let mut rng = OsRng;
        let dkg = run_dkg(2, 2, &mut rng).unwrap();
        let ak = dkg.group_verifying_key().unwrap();
        let rk = randomized_verifying_key(&ak, &alpha(0x11)).unwrap();

        let material = SpendMaterial {
            action_index: 3,
            alpha: alpha(0x22), // coordinator swapped the alpha
            rk,
        };
        assert_eq!(material.verify_rk(&ak), Err(MaterialError::RkMismatch { action_index: 3 }));
    }

    #[test]
    fn rejects_rk_from_another_group() {
        // The classic substitution: a valid rk, but for a different vault's group key.
        let mut rng = OsRng;
        let mine = run_dkg(2, 2, &mut rng).unwrap();
        let theirs = run_dkg(2, 2, &mut rng).unwrap();
        let their_ak = theirs.group_verifying_key().unwrap();
        let alpha = alpha(0x33);
        let their_rk = randomized_verifying_key(&their_ak, &alpha).unwrap();

        let material = SpendMaterial {
            action_index: 0,
            alpha,
            rk: their_rk,
        };
        assert_eq!(
            material.verify_rk(&mine.group_verifying_key().unwrap()),
            Err(MaterialError::RkMismatch { action_index: 0 })
        );
    }

    #[test]
    fn bind_refuses_count_mismatch() {
        let rks = vec![
            ActionRk {
                action_index: 0,
                rk: [1u8; 32],
            },
            ActionRk {
                action_index: 1,
                rk: [2u8; 32],
            },
        ];
        assert_eq!(bind_alphas(&rks, &[alpha(1)]), Err(MaterialError::AlphaCount { actions: 2, alphas: 1 }));
    }

    #[test]
    fn bind_preserves_action_order() {
        let rks = vec![
            ActionRk {
                action_index: 0,
                rk: [1u8; 32],
            },
            ActionRk {
                action_index: 1,
                rk: [2u8; 32],
            },
        ];
        let bound = bind_alphas(&rks, &[alpha(7), alpha(8)]).unwrap();
        assert_eq!(bound[0].action_index, 0);
        assert_eq!(bound[0].rk, [1u8; 32]);
        assert_eq!(bound[0].alpha, alpha(7));
        assert_eq!(bound[1].action_index, 1);
        assert_eq!(bound[1].alpha, alpha(8));
    }
}
