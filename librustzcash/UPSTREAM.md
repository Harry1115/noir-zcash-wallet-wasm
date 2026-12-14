# Upstream Source

- Repository: https://github.com/zcash/librustzcash
- Release: `zcash_client_backend 0.25.0` (release commit; no final tag found)
- Commit: 08d86a53156f3cc6a59c486b9760932110ecbf07
- Imported: 2026-10-31

The NU8 v7 transaction, address, and wallet crates incorporate changes from
[`e4fa7bc857b792fa6ca15af37ec5ae6b78b2c881`](https://github.com/zcash/librustzcash/commit/e4fa7bc857b792fa6ca15af37ec5ae6b78b2c881).

## Local patches

- `zcash_client_memory` in-memory wallet and protobuf persistence.
- Browser sync batching and WASM compatibility.
- Ironwood account, note, tree, and recovery support.
- PCZT and transparent/TEX transfer integration required by the root WASM API.
- Feature-gated read-only voting snapshot adapter added by this branch.
