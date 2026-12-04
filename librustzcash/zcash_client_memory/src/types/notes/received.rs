use incrementalmerkletree::Position;

use std::collections::BTreeSet;
use std::{
    collections::BTreeMap,
    ops::{Deref, DerefMut},
};
use zip32::Scope;

use zcash_primitives::transaction::TxId;
use zcash_protocol::{PoolType, ShieldedPool, consensus::BlockHeight, memo::MemoBytes};

use zcash_client_backend::{
    data_api::{ReceivedNotes, SentTransactionOutput},
    wallet::{Note, NoteId, Recipient, WalletSaplingOutput},
};

use crate::AccountId;

#[cfg(feature = "orchard")]
use zcash_client_backend::wallet::{WalletIronwoodOutput, WalletOrchardOutput};

use crate::{Nullifier, error::Error};

/// Keeps track of notes that are spent in which transaction
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ReceievedNoteSpends(pub(crate) BTreeMap<NoteId, TxId>);

impl ReceievedNoteSpends {
    pub fn new() -> Self {
        Self(BTreeMap::new())
    }
    pub fn insert_spend(&mut self, note_id: NoteId, txid: TxId) -> Option<TxId> {
        self.0.insert(note_id, txid)
    }
    pub fn get(&self, note_id: &NoteId) -> Option<&TxId> {
        self.0.get(note_id)
    }
}

impl Deref for ReceievedNoteSpends {
    type Target = BTreeMap<NoteId, TxId>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

/// A note that has been received by the wallet.
///
/// Notes are kept in the order they were first seen, with a position index so that recording a
/// note that is already known - as re-scanning a block range does for every note in it - costs a
/// lookup instead of a walk over the table.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ReceivedNoteTable {
    pub(crate) notes: Vec<ReceivedNote>,
    positions: BTreeMap<NoteId, usize>,
}

#[derive(Debug, Clone, PartialEq)]
pub(crate) struct ReceivedNote {
    // Uniquely identifies this note
    pub(crate) note_id: NoteId,
    pub(crate) txid: TxId,
    // output_index: sapling, action_index: orchard
    pub(crate) output_index: u32,
    pub(crate) account_id: AccountId,
    //sapling: (diversifier, value, rcm) orchard: (diversifier, value, rho, rseed)
    pub(crate) note: Note,
    pub(crate) nf: Option<Nullifier>,
    pub(crate) is_change: bool,
    pub(crate) memo: MemoBytes,
    pub(crate) commitment_tree_position: Option<Position>,
    pub(crate) recipient_key_scope: Option<Scope>,
}
impl ReceivedNote {
    pub fn pool(&self) -> PoolType {
        PoolType::Shielded(self.note.pool())
    }
    pub fn account_id(&self) -> AccountId {
        self.account_id
    }
    pub fn nullifier(&self) -> Option<&Nullifier> {
        self.nf.as_ref()
    }
    pub fn txid(&self) -> TxId {
        self.txid
    }
    pub fn note_id(&self) -> NoteId {
        self.note_id
    }
    pub fn from_sent_tx_output(
        txid: TxId,
        output: &SentTransactionOutput<AccountId>,
    ) -> Result<Self, Error> {
        match output.recipient() {
            Recipient::InternalShielded {
                receiving_account,
                note,
                ..
            } => match note.as_ref() {
                Note::Sapling(note) => Ok(ReceivedNote {
                    note_id: NoteId::new(txid, ShieldedPool::Sapling, output.output_index() as u16),
                    txid,
                    output_index: output.output_index() as u32,
                    account_id: *receiving_account,
                    note: Note::Sapling(note.clone()),
                    nf: None,
                    is_change: true,
                    memo: output
                        .memo()
                        .cloned()
                        .expect("expected a memo for a non-transparent output"),
                    commitment_tree_position: None,
                    recipient_key_scope: Some(Scope::Internal),
                }),
                #[cfg(feature = "orchard")]
                Note::Orchard { note, pool } => Ok(ReceivedNote {
                    note_id: NoteId::new(
                        txid,
                        match pool {
                            orchard::ValuePool::Orchard => ShieldedPool::Orchard,
                            orchard::ValuePool::Ironwood => ShieldedPool::Ironwood,
                        },
                        output.output_index() as u16,
                    ),
                    txid,
                    output_index: output.output_index() as u32,
                    account_id: *receiving_account,
                    note: Note::Orchard {
                        note: *note,
                        pool: *pool,
                    },
                    nf: None,
                    is_change: true,
                    memo: output
                        .memo()
                        .cloned()
                        .expect("expected a memo for a non-transparent output"),
                    commitment_tree_position: None,
                    recipient_key_scope: Some(Scope::Internal),
                }),
            },
            _ => Err(Error::Other(
                "Recipient is not an internal shielded account".to_owned(),
            )),
        }
    }
    pub fn from_wallet_sapling_output(
        note_id: NoteId,
        output: &WalletSaplingOutput<AccountId>,
    ) -> Self {
        ReceivedNote {
            note_id,
            txid: *note_id.txid(),
            output_index: output.index() as u32,
            account_id: *output.account_id(),
            note: Note::Sapling(output.note().clone()),
            nf: output.nf().map(|nf| Nullifier::Sapling(*nf)),
            is_change: output.is_change(),
            memo: MemoBytes::empty(),
            commitment_tree_position: Some(output.note_commitment_tree_position()),
            recipient_key_scope: output.recipient_key_scope(),
        }
    }
    #[cfg(feature = "orchard")]
    pub fn from_wallet_orchard_output(
        note_id: NoteId,
        output: &WalletOrchardOutput<AccountId>,
    ) -> Self {
        ReceivedNote {
            note_id,
            txid: *note_id.txid(),
            output_index: output.index() as u32,
            account_id: *output.account_id(),
            note: Note::Orchard {
                note: output.note().0,
                pool: output.note().1,
            },
            nf: output.nf().map(|nf| Nullifier::Orchard(*nf)),
            is_change: output.is_change(),
            memo: MemoBytes::empty(),
            commitment_tree_position: Some(output.note_commitment_tree_position()),
            recipient_key_scope: output.recipient_key_scope(),
        }
    }

    #[cfg(feature = "orchard")]
    pub fn from_wallet_ironwood_output(
        note_id: NoteId,
        output: &WalletIronwoodOutput<AccountId>,
    ) -> Self {
        ReceivedNote {
            note_id,
            txid: *note_id.txid(),
            output_index: output.index() as u32,
            account_id: *output.account_id(),
            note: Note::Orchard {
                note: output.note().0,
                pool: output.note().1,
            },
            nf: output.nf().map(|nf| Nullifier::Ironwood(*nf)),
            is_change: output.is_change(),
            memo: MemoBytes::empty(),
            commitment_tree_position: Some(output.note_commitment_tree_position()),
            recipient_key_scope: output.recipient_key_scope(),
        }
    }
}

impl From<ReceivedNote>
    for zcash_client_backend::wallet::ReceivedNote<NoteId, zcash_client_backend::wallet::Note>
{
    fn from(value: ReceivedNote) -> Self {
        zcash_client_backend::wallet::ReceivedNote::from_parts(
            value.note_id,
            value.txid,
            value.output_index.try_into().unwrap(),
            value.note,
            value.recipient_key_scope.unwrap(),
            value.commitment_tree_position.unwrap(),
            None,
            None,
        )
    }
}

impl ReceivedNoteTable {
    pub fn new() -> Self {
        Self {
            notes: Vec::new(),
            positions: BTreeMap::new(),
        }
    }

    pub fn from_notes(notes: Vec<ReceivedNote>) -> Self {
        let mut table = Self::new();
        for note in notes {
            table.insert_received_note(note);
        }
        table
    }

    pub fn get(&self, note_id: &NoteId) -> Option<&ReceivedNote> {
        self.positions.get(note_id).map(|index| &self.notes[*index])
    }

    /// Allows a caller to adjust the notes it already holds. A note's id must not change.
    pub fn notes_mut(&mut self) -> &mut [ReceivedNote] {
        &mut self.notes
    }

    pub fn truncate(&mut self, len: usize) {
        self.notes.truncate(len);
        self.reindex();
    }

    pub fn clear(&mut self) {
        self.notes.clear();
        self.positions.clear();
    }

    fn reindex(&mut self) {
        self.positions = self
            .notes
            .iter()
            .enumerate()
            .map(|(index, note)| (note.note_id, index))
            .collect();
    }

    pub fn get_sapling_nullifiers(
        &self,
    ) -> impl Iterator<Item = (AccountId, TxId, sapling::Nullifier)> + '_ {
        self.notes.iter().filter_map(|entry| {
            if let Some(Nullifier::Sapling(nf)) = entry.nullifier() {
                Some((entry.account_id(), entry.txid(), *nf))
            } else {
                None
            }
        })
    }
    #[cfg(feature = "orchard")]
    pub fn get_orchard_nullifiers(
        &self,
    ) -> impl Iterator<Item = (AccountId, TxId, orchard::note::Nullifier)> + '_ {
        self.notes.iter().filter_map(|entry| {
            if let Some(Nullifier::Orchard(nf)) = entry.nullifier() {
                Some((entry.account_id(), entry.txid(), *nf))
            } else {
                None
            }
        })
    }
    #[cfg(feature = "orchard")]
    pub fn get_ironwood_nullifiers(
        &self,
    ) -> impl Iterator<Item = (AccountId, TxId, orchard::note::Nullifier)> + '_ {
        self.notes.iter().filter_map(|entry| {
            if let Some(Nullifier::Ironwood(nf)) = entry.nullifier() {
                Some((entry.account_id(), entry.txid(), *nf))
            } else {
                None
            }
        })
    }

    pub fn insert_received_note(&mut self, note: ReceivedNote) {
        if let Some(index) = self.positions.get(&note.note_id).copied() {
            let existing = &mut self.notes[index];
            existing.nf = note.nf.or(existing.nf);
            existing.is_change = note.is_change || existing.is_change;
            existing.commitment_tree_position = note
                .commitment_tree_position
                .or(existing.commitment_tree_position);
            existing.recipient_key_scope =
                note.recipient_key_scope.or(existing.recipient_key_scope);
            if note.memo != MemoBytes::empty() {
                existing.memo = note.memo;
            }
        } else {
            self.positions.insert(note.note_id, self.notes.len());
            self.notes.push(note);
        }
    }

    #[cfg(feature = "orchard")]
    pub fn detect_orchard_spending_accounts<'a>(
        &self,
        nfs: impl Iterator<Item = &'a orchard::note::Nullifier>,
    ) -> Result<BTreeSet<AccountId>, Error> {
        let mut acc = BTreeSet::new();
        let nfs = nfs.collect::<Vec<_>>();
        for (nf, id) in self.notes.iter().filter_map(|n| match (n.nf, n.account_id) {
            (Some(Nullifier::Orchard(nf) | Nullifier::Ironwood(nf)), account_id) => {
                Some((nf, account_id))
            }
            _ => None,
        }) {
            if nfs.contains(&&nf) {
                acc.insert(id);
            }
        }
        Ok(acc)
    }

    pub fn detect_sapling_spending_accounts<'a>(
        &self,
        nfs: impl Iterator<Item = &'a sapling::Nullifier>,
    ) -> Result<BTreeSet<AccountId>, Error> {
        let mut acc = BTreeSet::new();
        let nfs = nfs.collect::<Vec<_>>();
        for (nf, id) in self.notes.iter().filter_map(|n| match (n.nf, n.account_id) {
            (Some(Nullifier::Sapling(nf)), account_id) => Some((nf, account_id)),
            _ => None,
        }) {
            if nfs.contains(&&nf) {
                acc.insert(id);
            }
        }
        Ok(acc)
    }
}

// We deref to slice so that we can reuse the slice impls
#[cfg(test)]
mod table_tests {
    use super::*;

    fn note(txid_byte: u8, output_index: u16, value: u64) -> ReceivedNote {
        let note_id = NoteId::new(TxId::from_bytes([txid_byte; 32]), ShieldedPool::Sapling, output_index);
        ReceivedNote {
            note_id,
            txid: *note_id.txid(),
            output_index: u32::from(output_index),
            account_id: 1.into(),
            note: Note::Sapling(::sapling::Note::from_parts(
                ::sapling::PaymentAddress::from_bytes(&[
                    0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x30, 0x8e, 0x11, 0x9d, 0x72, 0x99, 0x2b, 0x56, 0x0d, 0x26, 0x50, 0xff, 0xe0,
                    0xbe, 0x7f, 0x35, 0x42, 0xfd, 0x97, 0x00, 0x3c, 0xb7, 0xcc, 0x3a, 0xbf, 0xf8, 0x1a, 0x7f, 0x90, 0x37, 0xf3, 0xea,
                ])
                .unwrap(),
                ::sapling::value::NoteValue::from_raw(value),
                ::sapling::Rseed::AfterZip212([0; 32]),
            )),
            nf: None,
            is_change: false,
            memo: MemoBytes::empty(),
            commitment_tree_position: None,
            recipient_key_scope: Some(zip32::Scope::External),
        }
    }

    /// Recording a note the table already holds updates it in place, which is what re-scanning a
    /// block range does for every note in it: the table must not grow and must not search by
    /// walking. The position index is checked from both directions.
    #[test]
    fn reinserting_a_known_note_updates_it_in_place() {
        let mut table = ReceivedNoteTable::new();
        let first = note(1, 0, 10);
        let second = note(2, 0, 20);
        table.insert_received_note(first.clone());
        table.insert_received_note(second.clone());
        assert_eq!(table.len(), 2);
        assert_eq!(table.get(&second.note_id).map(|note| note.note_id), Some(second.note_id));

        let mut seen_again = first;
        seen_again.nf = Some(Nullifier::Sapling(::sapling::Nullifier::from_slice(&[3; 32]).unwrap()));
        table.insert_received_note(seen_again.clone());

        assert_eq!(table.len(), 2, "a known note must not be inserted twice");
        assert_eq!(
            table.get(&seen_again.note_id).and_then(|note| note.nf),
            seen_again.nf,
            "the reinserted metadata must be merged into the existing note"
        );
        assert_eq!(table.notes[0].note_id, seen_again.note_id, "order is preserved");
    }
}

impl Deref for ReceivedNoteTable {
    type Target = [ReceivedNote];

    fn deref(&self) -> &Self::Target {
        &self.notes[..]
    }
}
impl DerefMut for ReceivedNoteTable {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.notes[..]
    }
}

pub(crate) fn to_spendable_notes(
    sapling_received_notes: &[&ReceivedNote],
    #[cfg(feature = "orchard")] orchard_received_notes: &[&ReceivedNote],
    #[cfg(feature = "orchard")] ironwood_received_notes: &[&ReceivedNote],
    transaction_heights: impl Fn(&ReceivedNote) -> (Option<BlockHeight>, Option<BlockHeight>),
) -> Result<ReceivedNotes<NoteId>, Error> {
    let sapling = sapling_received_notes
        .iter()
        .map(|note| {
            #[allow(irrefutable_let_patterns)]
            if let Note::Sapling(inner) = &note.note {
                Ok(zcash_client_backend::wallet::ReceivedNote::from_parts(
                    note.note_id,
                    note.txid(),
                    note.output_index.try_into().unwrap(), // this overflow can never happen or else the chain is broken
                    inner.clone(),
                    note.recipient_key_scope
                        .ok_or(Error::Missing("recipient key scope".into()))?,
                    note.commitment_tree_position
                        .ok_or(Error::Missing("commitment tree position".into()))?,
                    transaction_heights(note).0,
                    transaction_heights(note).1,
                ))
            } else {
                Err(Error::Other("Note is not a sapling note".to_owned()))
            }
        })
        .collect::<Result<Vec<_>, _>>()?;

    #[cfg(feature = "orchard")]
    let orchard = orchard_received_notes
        .iter()
        .map(|note| {
            if let Note::Orchard {
                note: inner,
                pool: orchard::ValuePool::Orchard,
            } = &note.note
            {
                Ok(zcash_client_backend::wallet::ReceivedNote::from_parts(
                    note.note_id,
                    note.txid(),
                    note.output_index.try_into().unwrap(), // this overflow can never happen or else the chain is broken
                    *inner,
                    note.recipient_key_scope
                        .ok_or(Error::Missing("recipient key scope".into()))?,
                    note.commitment_tree_position
                        .ok_or(Error::Missing("commitment tree position".into()))?,
                    transaction_heights(note).0,
                    transaction_heights(note).1,
                ))
            } else {
                Err(Error::Other("Note is not an orchard note".to_owned()))
            }
        })
        .collect::<Result<Vec<_>, _>>()?;

    #[cfg(feature = "orchard")]
    let ironwood = ironwood_received_notes
        .iter()
        .map(|note| {
            if let Note::Orchard {
                note: inner,
                pool: orchard::ValuePool::Ironwood,
            } = &note.note
            {
                Ok(zcash_client_backend::wallet::ReceivedNote::from_parts(
                    note.note_id,
                    note.txid(),
                    note.output_index.try_into().unwrap(),
                    *inner,
                    note.recipient_key_scope
                        .ok_or(Error::Missing("recipient key scope".into()))?,
                    note.commitment_tree_position
                        .ok_or(Error::Missing("commitment tree position".into()))?,
                    transaction_heights(note).0,
                    transaction_heights(note).1,
                ))
            } else {
                Err(Error::Other("Note is not an Ironwood note".to_owned()))
            }
        })
        .collect::<Result<Vec<_>, _>>()?;

    Ok(ReceivedNotes::new(
        sapling,
        #[cfg(feature = "orchard")]
        orchard,
        #[cfg(feature = "orchard")]
        ironwood,
    ))
}

mod serialization {
    use super::*;
    use crate::{proto::memwallet as proto, read_optional};

    impl From<ReceivedNote> for proto::ReceivedNote {
        fn from(value: ReceivedNote) -> Self {
            Self {
                note_id: Some(value.note_id.into()),
                tx_id: Some(value.txid.into()),
                output_index: value.output_index,
                account_id: *value.account_id,
                note: Some(value.note.into()),
                nullifier: value.nf.map(|nf| nf.into()),
                is_change: value.is_change,
                memo: value.memo.as_array().to_vec(),
                commitment_tree_position: value.commitment_tree_position.map(|pos| pos.into()),
                recipient_key_scope: match value.recipient_key_scope {
                    Some(Scope::Internal) => Some(proto::Scope::Internal as i32),
                    Some(Scope::External) => Some(proto::Scope::External as i32),
                    None => None,
                },
            }
        }
    }

    impl TryFrom<proto::ReceivedNote> for ReceivedNote {
        type Error = Error;

        fn try_from(value: proto::ReceivedNote) -> Result<ReceivedNote, Error> {
            let txid = read_optional!(value, tx_id)?.try_into()?;
            let note: Note = read_optional!(value, note)?.into();
            let serialized_note_id: NoteId = read_optional!(value, note_id)?.try_into()?;
            let note_id = NoteId::new(
                *serialized_note_id.txid(),
                note.pool(),
                serialized_note_id.output_index(),
            );
            let nf = value.nullifier.map(|nf| nf.try_into()).transpose()?;
            #[cfg(feature = "orchard")]
            let nf = match (note.pool(), nf) {
                // Compatibility with wallets produced by the previous Ironwood branch, where
                // V3 notes and nullifiers were serialized under the Orchard pool identifier.
                (ShieldedPool::Ironwood, Some(Nullifier::Orchard(nf))) => {
                    Some(Nullifier::Ironwood(nf))
                }
                (_, nf) => nf,
            };

            Ok(Self {
                note_id,
                txid,
                output_index: value.output_index,
                account_id: value.account_id.into(),
                note,
                nf,
                is_change: value.is_change,
                memo: MemoBytes::from_bytes(&value.memo)?,
                commitment_tree_position: value.commitment_tree_position.map(|pos| pos.into()),
                recipient_key_scope: match value.recipient_key_scope {
                    Some(0) => Some(Scope::Internal),
                    Some(1) => Some(Scope::External),
                    _ => None,
                },
            })
        }
    }
}
