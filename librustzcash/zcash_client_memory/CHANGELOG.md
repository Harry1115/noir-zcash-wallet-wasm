# Changelog

## [Unreleased]

### Added

- `zcash_client_memory::MemoryWalletDb::is_local_pq_change`.
- `MemoryWalletDb::{account_history_coverage, has_contiguous_scanned_range, record_account_history_extension}`.
- `zcash_client_memory::voting::{VotingSnapshotNote, VotingSnapshotNotes, VotingSnapshot}`.
- `MemoryWalletDb::{voting_snapshot_notes, voting_snapshot}` with the `orchard` feature.
- `MemoryWalletDb::transaction_data_requests_with_history_kinds` identifies the
  initial change discovery, recurring change discovery, and spend checks behind
  pending transparent history requests.

### Changed

- Subtree-root refreshes resume at the last known root in the contiguous prefix.

### Fixed

- Exclude notes from expired, unmined transactions from spendability diagnostics.
- Discover spends of expired ephemeral transparent outputs and advance their
  checked heights after successful address queries.
- Voting snapshots consult canonical Ironwood nullifier spends even when a local
  conflicting transaction overwrites the received-note spend association.
- Wallet rewinds discard subtree roots completed above the retained height.
