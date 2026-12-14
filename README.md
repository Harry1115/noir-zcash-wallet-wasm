# Zcash wallet WASM

This repository contains the Rust/WebAssembly wallet core used by the Noir
Wallet browser extension. It exposes wallet and voting APIs to a JavaScript
host. It is not a standalone extension, a key store, or a complete privacy
policy for the host application.

The wallet handles Zcash account import, scanning, balances, addresses, PCZT
creation and signing, and transaction submission. The `voting` feature adds
`WebVotingSession`. The release package enables `wasm-parallel,voting` and
exports `WebWallet`, `WebVotingSession`, and `initThreadPool`. The generated
`pkg/zcash_wallet_wasm.d.ts` describes the exact JavaScript API of a built
package.

## Build and verification

Use [BUILDING.md](BUILDING.md) to build the release package from a specific
source commit in the pinned Linux/amd64 Docker environment. The release
command inside the container is `make build-voting-wasm`; other Makefile
targets may enable different features or test fixtures. Do not mix files from
different `pkg/` builds. A source commit alone does not identify the binary
deployed by an extension; verify the entire package against its `SHA256SUMS`.
The current source tree does not track `pkg/`. Older generated packages remain
in Git history; they are not verified release artifacts.

The parallel WASM package uses shared memory. Its browser host must provide
cross-origin isolation and `SharedArrayBuffer`, and correctly serve the WASM,
JavaScript, and worker files. The extension's permissions, Content Security
Policy, storage, and update mechanism are outside this repository.

## Compact block CDN

Pass `{ baseUrl: "https://cdn.example.com/compact-blocks/v3" }` as the fifth
argument to `WebWallet`, including when restoring a wallet from serialized
bytes. Supply the dataset root. WASM appends
`/{network}/shielded-default/manifest.json`, where `{network}` is `main` or
`test`.

Use a v3 dataset for multiple chunk sizes. WASM reads the available sizes from
the manifest and prefers the largest chunk covering the next height. Existing
v2 datasets remain supported. Keep a lightwalletd endpoint configured for
heights outside CDN coverage, CDN failures, and other wallet RPCs.

## Security boundaries

The JavaScript host supplies wallet secrets, serialized wallet state, and
network endpoints. It is responsible for user authorization before signing,
protecting data at rest, choosing trusted HTTPS services, and reviewing what
is displayed to the user. See [PRIVACY.md](PRIVACY.md) for the data flows and
network trust limits visible in this code. Passing data into WASM does not
hide it from the host or automatically erase its JavaScript copies.

For private vulnerability reports and the published audit report, see
[SECURITY.md](SECURITY.md). No audit claim applies to a release unless its
exact source commit, enabled features, dependencies, and scope are covered by
the report.

## License

Copyright © 2026 NoirWallet. NoirWallet-owned code and modifications are
licensed under the [Apache License, Version 2.0](LICENSE.md). Separately licensed
third-party code retains its own notices and terms.
See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for the identified
upstream code and test materials; the source-provenance review is still open.
