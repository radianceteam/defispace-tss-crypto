# Security Policy

## Reporting a Vulnerability

DefiSpace Escrow is built and operated by **Radiance Team**. If you discover a cryptographic bug, key-extraction vector, E2EE flaw, or client-side custody vulnerability in `tss-core`, `tss-wasm`, `wasm-worker.js`, or `tss-key-crypto.js`, please report it privately before public disclosure:

- **Email:** [info@radianceteam.com](mailto:info@radianceteam.com) (Subject: `[SECURITY] defispace-tss-crypto`)
- **Response SLA:** We acknowledge reports within 24 hours and provide a remediation timeline within 72 hours.

Please include:
1. Affected crate/file and exact commit SHA.
2. Minimal reproduction steps or unit test demonstrating the flaw.
3. Estimated impact (e.g., key-share recovery, signature forgery, E2EE downgrade, DoS/ban abuse).

## Cryptographic Audit Checklist

Auditors reviewing this repository may focus on:
- `crates/tss-core/src/keygen.rs` — 3-party DKLs23 OT-ECDSA keygen, party-index binding, session IDs.
- `crates/tss-core/src/signing.rs` — 2-of-3 signing, EIP-2 low-S enforcement, deterministic Ethereum recovery ID (`v`), and `dkls23` cheating-party ban propagation.
- `crates/tss-core/src/e2ee.rs` — Ephemeral X25519 session keys, wallet-signed delegation certificates (`EIP-191`), expiry validation, and AES-256-GCM AAD binding.
- `crates/tss-core/src/storage.rs` — AES-256-GCM share encryption, random nonces, and `zeroize` memory scrubbing.
- `browser/tss-key-crypto.js` — Non-extractable WebCrypto device key in IndexedDB (`extractable: false`), zero `localStorage` key persistence, `TSS-BACKUP-KEK-v1` HKDF-SHA256 derivation, and 600k-iteration PBKDF2 passphrase wrapping.
