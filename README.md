# DefiSpace TSS Cryptography (`defispace-tss-crypto`)

[![CI](https://github.com/radianceteam/defispace-tss-crypto/actions/workflows/ci.yml/badge.svg)](https://github.com/radianceteam/defispace-tss-crypto/actions/workflows/ci.yml)
[![License: MIT OR Apache-2.0](https://img.shields.io/badge/license-MIT%20OR%20Apache--2.0-blue.svg)](#license)

Open-source, auditable client-side cryptography powering **[DefiSpace Non-Custodial 2-of-3 MPC Escrow](https://escrow.defispace.com)**, built and maintained by **[Radiance Team](https://radianceteam.com)**.

This repository publishes the exact pure-Rust 2-of-3 threshold ECDSA core (`tss-core`), browser WebAssembly bindings (`tss-wasm` + `wasm-worker.js`), and browser key-custody/backup encryption module (`browser/tss-key-crypto.js`) so independent security auditors, escrow counterparties, and autonomous AI agents can inspect the client-side cryptography and verify that **no private key share ever leaves the user's device in plaintext**.

---

## Cryptographic Architecture

| Component | Path | Purpose |
| :--- | :--- | :--- |
| **Pure-Rust MPC Core** | [`crates/tss-core`](crates/tss-core) | 2-of-3 `secp256k1` OT-ECDSA keygen and signing via MIT/Apache-2.0 [`0xCarbon/dkls23`](https://crates.io/crates/dkls23-secp256k1) (`0.6.2`). Zero Paillier safe primes; `<1s` keygen and `<300ms` signing. |
| **WebAssembly Worker** | [`crates/tss-wasm`](crates/tss-wasm) | `wasm-bindgen` bindings + dedicated Web Worker (`js/wasm-worker.js`) isolating MPC execution off the browser main thread. |
| **Device & Backup Crypto** | [`browser/tss-key-crypto.js`](browser/tss-key-crypto.js) | IndexedDB keyshare storage encrypted with AES-256-GCM under a non-extractable WebCrypto `CryptoKey` (`extractable: false`) + wallet-signed `TSS-BACKUP-KEK-v1` (HKDF-SHA256) and PBKDF2-SHA256 (`600,000` iterations) encrypted server backups. |

### Key Security Invariants

1. **2-of-3 Non-Custodial Threshold:** Party 1 (Buyer browser), Party 2 (Seller browser), and Party 3 (24/7 policy-gated Arbitrator Daemon) each hold 1 of 3 shares. Neither DefiSpace nor any single party can move funds alone.
2. **End-to-End Encrypted Relay (`e2ee.rs`):** Every MPC round message between parties is encrypted peer-to-peer using ephemeral X25519 key agreement (`x25519-dalek`), HKDF-SHA256 domain separation, and AES-256-GCM with AAD bound to `(room_id, session_id, round, from_party, to_party)` plus wallet-signed session key delegation certificates.
3. **EIP-2 Low-S & Exact Recovery ID (`signing.rs`):** All threshold ECDSA signatures normalize `s <= secp256k1::n / 2` and recover `v` deterministically against the joint Ethereum address.
4. **AES-256-GCM Share Storage & Zeroization (`storage.rs`):** Key shares are encrypted at rest with random 96-bit nonces and AAD binding `(party_index, eth_address)`, with plaintext buffers wrapped in `zeroize`.
5. **Cheating Counterparty Ban Enforcement:** Protocol abort / cheating-party detections from `dkls23` propagate structured ban signals so compromised peers cannot run repeated key-extraction sessions.

---

## Running Tests & Audits Locally

Requires Rust `1.88+` (tested with `rustc 1.94.1`):

```bash
# 1. Run full Rust unit & integration test suite (keygen, 2-of-3 signing, E2EE, storage, ban signals)
cargo test --workspace --release

# 2. Run strict Clippy lints
cargo clippy --workspace --all-targets -- -D warnings
```

---

## Building & Verifying the Live Browser WASM Binary

You can compile `tss-wasm` locally or inside a pinned Docker container (`rust:1.94.1-bookworm` + `wasm-bindgen-cli 0.2.129`) and compare checksums against the live artifacts served by `https://escrow.defispace.com`:

```bash
# Local WASM build (requires wasm32-unknown-unknown target & wasm-bindgen-cli 0.2.129)
./scripts/build-reproducible-wasm.sh

# Or pinned Docker build
docker build -f Dockerfile.reproducible -t defispace-tss-wasm-verify .
docker run --rm -v "$PWD/dist-wasm:/out" defispace-tss-wasm-verify
```

### Verify Live Production Artifacts

Compare the published checksums in [`CHECKSUMS.sha256`](CHECKSUMS.sha256) against live files served by `escrow.defispace.com`:

```bash
curl -fsSL https://escrow.defispace.com/wasm/tss_rust_bg.wasm | shasum -a 256
curl -fsSL https://escrow.defispace.com/wasm/wasm-worker.js   | shasum -a 256
curl -fsSL https://escrow.defispace.com/js/tss-key-crypto.js  | shasum -a 256
```

Reference checksums (release `v0.2.0`):
- `tss_rust_bg.wasm` (deployed binary built without `--remap-path-prefix`): `6dc6ee54df29b6b35960a53afc47adc214873ee577ca28189216914a428d019c`
- `tss_rust_bg.wasm` (standalone reproducible build with `--remap-path-prefix=$ROOT_DIR=/src`): `f7cba75bac898509080789b27b304ee0571897f727141fcae4ba2f023245e588`
- `wasm-worker.js`: `f6e1ef3450ccd3c43667480434587e24f21963c6c8f24311e9471246d7fc9332`
- `tss-key-crypto.js`: `13038fcec092cd44e7c5ec0f1df5c33924bf0eaa6a3fb6c4a535486b35ac8e6e`

*(Note: Both `tss_rust_bg.wasm` hashes are 921 KB builds from the identical locked crate graph; only embedded Rust panic source-path strings differ because the initial deployed binary was compiled without `--remap-path-prefix`. Future releases deploy directly from the path-remapped output.)*

---

## Scope

- **Published here (Open Source):** Pure-Rust DKLs23 MPC engine (`tss-core`), WebAssembly bindings & worker (`tss-wasm`), and client-side IndexedDB/backup encryption (`tss-key-crypto.js`).
- **Private Operations:** Backend coordination API, automated RDAP/RPKI/DNS/Git delivery oracles, 24/7 Arbitrator Daemon deployment, and human dispute resolution console remain operated privately by Radiance Team.

---

## Production Deployment & Machine-Readable Docs

- **Live App & Deal Guides:** [DefiSpace Escrow](https://escrow.defispace.com/) (8 languages, zero KYC)
- **LLM Index:** [`llms.txt`](https://escrow.defispace.com/llms.txt) · [`llms-full.txt`](https://escrow.defispace.com/llms-full.txt)
- **Agent API Docs:** [`agent-api.md`](https://escrow.defispace.com/agent-api.md) · [OpenAPI 3.1.0](https://api.escrow.defispace.com/api/openapi.json)
- **Privacy Policy:** [Zero-KYC Privacy Policy](https://escrow.defispace.com/privacy)

---

## Security & Disclosure

See [`SECURITY.md`](SECURITY.md) for our vulnerability disclosure policy and security contact (`info@radianceteam.com`).

## License

Dual-licensed under either **MIT** ([`LICENSE-MIT`](LICENSE-MIT)) or **Apache License, Version 2.0** ([`LICENSE-APACHE`](LICENSE-APACHE)), at your option.
