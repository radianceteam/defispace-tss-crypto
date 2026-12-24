use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use hkdf::Hkdf;
use k256::ecdsa::{RecoveryId, Signature as K256Signature, SigningKey, VerifyingKey};
use k256::PublicKey as K256PublicKey;
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use sha3::{Digest, Keccak256};
use x25519_dalek::{PublicKey as X25519PublicKey, StaticSecret as X25519StaticSecret};
use zeroize::{Zeroize, Zeroizing};

use crate::error::TssError;
use crate::types::{eth_address_from_pk, parse_hash_32, validate_party_index, validate_safe_id};
use crate::wire::{WireEnvelope, WireKind};

/// Sealed E2EE wire envelope version.
pub const SEALED_WIRE_VERSION: u8 = 3;

/// Sealed E2EE wire protocol identifier.
pub const SEALED_WIRE_PROTOCOL: &str = "dkls23-secp256k1-e2ee";

/// HKDF info tag for P2P E2EE session key derivation.
pub const E2EE_HKDF_INFO: &[u8] = b"tss-p2p-e2ee-v1";

/// Maximum permitted `DelegationCert` validity window (24 hours).
pub const MAX_DELEGATION_TTL_SECS: i64 = 86_400;

const AES_GCM_NONCE_LEN: usize = 12;

/// Generates a fresh secp256k1 delegation keypair `(private_key_32, compressed_pubkey_33_hex)`.
pub fn generate_delegate_keypair() -> Result<(Zeroizing<[u8; 32]>, String), TssError> {
    let mut sk_bytes = Zeroizing::new([0u8; 32]);
    getrandom::fill(sk_bytes.as_mut())
        .map_err(|_| TssError::Encryption("CSPRNG failure".into()))?;
    let sk = SigningKey::from_slice(sk_bytes.as_slice())
        .map_err(|_| TssError::Encryption("secp256k1 keygen failed".into()))?;
    let vk = VerifyingKey::from(&sk);
    let pk_bytes = vk.to_sec1_point(true);
    Ok((sk_bytes, hex::encode(pk_bytes.as_bytes())))
}

/// Ephemeral per-session X25519 keypair (zeroized on drop).
pub struct E2eeSessionKeypair {
    secret: X25519StaticSecret,
    public: X25519PublicKey,
}

impl E2eeSessionKeypair {
    /// Generates a fresh ephemeral X25519 keypair from OS/WASM CSPRNG.
    pub fn generate() -> Result<Self, TssError> {
        let mut sk_bytes = Zeroizing::new([0u8; 32]);
        getrandom::fill(sk_bytes.as_mut())
            .map_err(|_| TssError::Encryption("X25519 CSPRNG failure".into()))?;
        let secret = X25519StaticSecret::from(*sk_bytes);
        let public = X25519PublicKey::from(&secret);
        Ok(Self { secret, public })
    }

    #[must_use]
    pub fn public_key(&self) -> &X25519PublicKey {
        &self.public
    }

    #[must_use]
    pub fn public_key_hex(&self) -> String {
        hex::encode(self.public.as_bytes())
    }

    #[must_use]
    pub fn secret_key(&self) -> &X25519StaticSecret {
        &self.secret
    }
}

/// Optional browser delegation certificate signed once per wallet session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DelegationCert {
    pub wallet: String,
    pub delegate: String,
    pub exp: String,
    pub wallet_eip191_sig: String,
    #[serde(default)]
    pub session_sig: Option<String>,
}

/// Outer E2EE envelope (`v: 3`, `proto: "dkls23-secp256k1-e2ee"`) sealed per target peer.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SealedWireEnvelope {
    pub v: u8,
    pub proto: String,
    pub kind: WireKind,
    pub room_id: String,
    pub session_id: String,
    pub round: u8,
    pub from_party_index: u8,
    pub to_party_index: u8,
    pub is_broadcast: bool,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
}

impl std::fmt::Debug for SealedWireEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SealedWireEnvelope")
            .field("v", &self.v)
            .field("proto", &self.proto)
            .field("kind", &self.kind)
            .field("room_id", &self.room_id)
            .field("session_id", &self.session_id)
            .field("round", &self.round)
            .field("from_party_index", &self.from_party_index)
            .field("to_party_index", &self.to_party_index)
            .field("is_broadcast", &self.is_broadcast)
            .field("ciphertext_b64_len", &self.ciphertext_b64.len())
            .finish()
    }
}

impl SealedWireEnvelope {
    pub fn to_json_string(&self) -> Result<String, TssError> {
        serde_json::to_string(self)
            .map_err(|_| TssError::Serialization("failed to serialize sealed wire envelope".into()))
    }

    pub fn from_json_str(json: &str) -> Result<Self, TssError> {
        serde_json::from_str(json)
            .map_err(|_| TssError::Deserialization("invalid sealed wire envelope JSON".into()))
    }

    pub fn to_transport_b64(&self) -> Result<String, TssError> {
        let json = Zeroizing::new(self.to_json_string()?);
        Ok(BASE64.encode(json.as_bytes()))
    }

    pub fn from_transport_b64(encoded: &str) -> Result<Self, TssError> {
        let bytes = Zeroizing::new(
            BASE64
                .decode(encoded.trim())
                .map_err(|_| TssError::Base64("invalid base64 in sealed wire envelope".into()))?,
        );
        let json = std::str::from_utf8(bytes.as_slice()).map_err(|_| {
            TssError::Deserialization("invalid UTF-8 in sealed envelope".into())
        })?;
        Self::from_json_str(json)
    }
}

/// Formats the canonical EIP-191 X25519 session-key attestation message.
#[must_use]
pub fn build_e2ee_attestation_message(
    room_id: &str,
    session_id_hex: &str,
    party_index: u8,
    x25519_pubkey_hex: &str,
) -> String {
    format!(
        "TSS-E2EE-X25519-v1:room={}:session={}:party={}:pk={}",
        room_id.trim(),
        session_id_hex.trim().to_ascii_lowercase(),
        party_index,
        x25519_pubkey_hex.trim().to_ascii_lowercase()
    )
}

/// Formats the canonical EIP-191 browser session delegation message.
#[must_use]
pub fn build_e2ee_delegation_message(
    wallet_address: &str,
    delegate_pubkey_hex: &str,
    exp_iso: &str,
) -> String {
    format!(
        "TSS-E2EE-DELEGATE-v1:wallet={}:delegate={}:exp={}",
        wallet_address.trim().to_ascii_lowercase(),
        delegate_pubkey_hex
            .trim()
            .strip_prefix("0x")
            .or_else(|| delegate_pubkey_hex.trim().strip_prefix("0X"))
            .unwrap_or(delegate_pubkey_hex.trim())
            .to_ascii_lowercase(),
        exp_iso.trim()
    )
}

/// Signs a message using EIP-191 `personal_sign` (`\x19Ethereum Signed Message:\n` + len + msg).
pub fn sign_eip191_message(private_key: &[u8; 32], message: &str) -> Result<String, TssError> {
    let signing_key = SigningKey::from_slice(private_key)
        .map_err(|_| TssError::Encryption("invalid secp256k1 signing key".into()))?;
    let digest = eip191_prehash(message);
    let (sig, rec_id) = signing_key.sign_prehash_recoverable(&digest);
    let mut sig65 = [0u8; 65];
    sig65[..64].copy_from_slice(&sig.to_bytes());
    sig65[64] = 27 + rec_id.to_byte();
    Ok(format!("0x{}", hex::encode(sig65)))
}

fn eip191_prehash(message: &str) -> [u8; 32] {
    let prefix = format!("\x19Ethereum Signed Message:\n{}", message.len());
    let mut hasher = Keccak256::new();
    hasher.update(prefix.as_bytes());
    hasher.update(message.as_bytes());
    hasher.finalize().into()
}

/// Recovers the secp256k1 `VerifyingKey` from an EIP-191 `personal_sign` 65-byte hex signature.
pub fn recover_eip191_verifying_key(
    message: &str,
    signature_hex: &str,
) -> Result<VerifyingKey, TssError> {
    let trimmed = signature_hex.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let mut sig65 = [0u8; 65];
    hex::decode_to_slice(stripped, &mut sig65).map_err(|_| {
        TssError::SignatureVerification("invalid 65-byte EIP-191 signature hex".into())
    })?;

    let v_raw = sig65[64];
    let rec_byte = match v_raw {
        0 | 1 => v_raw,
        27 | 28 => v_raw - 27,
        _ => {
            return Err(TssError::SignatureVerification(
                "invalid EIP-191 recovery id byte".into(),
            ));
        }
    };
    let rec_id = RecoveryId::try_from(rec_byte).map_err(|_| {
        TssError::SignatureVerification("invalid EIP-191 recovery id".into())
    })?;
    let sig = K256Signature::try_from(&sig65[..64]).map_err(|_| {
        TssError::SignatureVerification("invalid ECDSA signature bytes".into())
    })?;
    let digest = eip191_prehash(message);
    VerifyingKey::recover_from_prehash(&digest, &sig, rec_id).map_err(|_| {
        TssError::SignatureVerification("EIP-191 ecrecover failed".into())
    })
}

/// Parses a 32-byte X25519 public key from hex (64 hex chars, optional `0x`).
pub fn parse_x25519_pubkey_hex(pubkey_hex: &str) -> Result<X25519PublicKey, TssError> {
    let trimmed = pubkey_hex.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(stripped, &mut bytes).map_err(|_| {
        TssError::SignatureVerification("invalid X25519 public key hex".into())
    })?;
    if bytes.iter().all(|&b| b == 0) {
        return Err(TssError::SignatureVerification(
            "all-zero X25519 public key is forbidden".into(),
        ));
    }
    Ok(X25519PublicKey::from(bytes))
}

/// Verifies a peer's X25519 session key attestation (direct EIP-191 or `DelegationCert`)
/// against `expected_wallet` (`0x...`) and returns the verified `X25519PublicKey`.
#[allow(clippy::too_many_arguments)]
pub fn verify_e2ee_session_key_attestation(
    room_id: &str,
    session_id_hex: &str,
    party_index: u8,
    expected_wallet: &str,
    x25519_pubkey_hex: &str,
    eip191_signature: &str,
    delegation_cert: Option<&DelegationCert>,
    now_unix_secs: i64,
) -> Result<X25519PublicKey, TssError> {
    validate_safe_id(room_id, "roomId")?;
    validate_party_index(party_index)?;
    let _sid = parse_hash_32(session_id_hex)?;
    let peer_pk = parse_x25519_pubkey_hex(x25519_pubkey_hex)?;

    let expected_wallet_norm = expected_wallet.trim().to_ascii_lowercase();
    if !expected_wallet_norm.starts_with("0x")
        || expected_wallet_norm.len() != 42
        || !expected_wallet_norm[2..]
            .bytes()
            .all(|b| b.is_ascii_hexdigit())
    {
        return Err(TssError::SignatureVerification(
            "invalid expected peer wallet address format".into(),
        ));
    }

    let attest_msg =
        build_e2ee_attestation_message(room_id, session_id_hex, party_index, x25519_pubkey_hex);

    match delegation_cert {
        None => {
            let recovered_vk = recover_eip191_verifying_key(&attest_msg, eip191_signature)?;
            let recovered_addr = eth_address_from_pk(recovered_vk.as_affine());
            if recovered_addr != expected_wallet_norm {
                return Err(TssError::SignatureVerification(
                    "E2EE session-key signer does not match expected wallet".into(),
                ));
            }
        }
        Some(cert) => {
            if cert.wallet.trim().to_ascii_lowercase() != expected_wallet_norm {
                return Err(TssError::SignatureVerification(
                    "delegation cert wallet does not match expected peer wallet".into(),
                ));
            }
            let exp_secs = parse_iso8601_utc_unix_secs(&cert.exp)?;
            if now_unix_secs >= exp_secs {
                return Err(TssError::SignatureVerification(
                    "E2EE delegation cert has expired".into(),
                ));
            }
            if exp_secs.saturating_sub(now_unix_secs) > MAX_DELEGATION_TTL_SECS {
                return Err(TssError::SignatureVerification(
                    "E2EE delegation cert TTL exceeds max 24h".into(),
                ));
            }

            let delegate_hex = cert
                .delegate
                .trim()
                .strip_prefix("0x")
                .or_else(|| cert.delegate.trim().strip_prefix("0X"))
                .unwrap_or(cert.delegate.trim())
                .to_ascii_lowercase();

            // Verify wallet signature on canonical delegation message
            let del_msg_lower =
                build_e2ee_delegation_message(&expected_wallet_norm, &delegate_hex, &cert.exp);
            let recovered_wallet_vk =
                recover_eip191_verifying_key(&del_msg_lower, &cert.wallet_eip191_sig)?;
            let recovered_wallet_addr = eth_address_from_pk(recovered_wallet_vk.as_affine());
            if recovered_wallet_addr != expected_wallet_norm {
                return Err(TssError::SignatureVerification(
                    "delegation cert wallet signature does not match expected wallet".into(),
                ));
            }

            // Parse expected delegate secp256k1 public key (compressed 33B or uncompressed 65B)
            let delegate_pk_bytes = hex::decode(&delegate_hex).map_err(|_| {
                TssError::SignatureVerification("invalid delegate public key hex".into())
            })?;
            let delegate_k256_pk =
                K256PublicKey::from_sec1_bytes(&delegate_pk_bytes).map_err(|_| {
                    TssError::SignatureVerification(
                        "invalid secp256k1 delegate public key".into(),
                    )
                })?;
            let expected_delegate_vk = VerifyingKey::from(&delegate_k256_pk);

            let session_sig = cert
                .session_sig
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .unwrap_or(eip191_signature);
            let recovered_delegate_vk = recover_eip191_verifying_key(&attest_msg, session_sig)?;
            if recovered_delegate_vk != expected_delegate_vk {
                return Err(TssError::SignatureVerification(
                    "E2EE session attestation signature does not match certified delegate key".into(),
                ));
            }
        }
    }

    Ok(peer_pk)
}

fn build_sealed_aad(
    room_id: &str,
    session_id_hex: &str,
    round: u8,
    from_party_index: u8,
    to_party_index: u8,
) -> Vec<u8> {
    format!(
        "v{SEALED_WIRE_VERSION}:{room_id}:{}:{round}:{from_party_index}:{to_party_index}",
        session_id_hex.to_ascii_lowercase()
    )
    .into_bytes()
}

fn derive_p2p_aes_key(
    my_sk: &X25519StaticSecret,
    peer_pk: &X25519PublicKey,
    session_id_bytes: &[u8; 32],
) -> Result<Zeroizing<[u8; 32]>, TssError> {
    let shared = my_sk.diffie_hellman(peer_pk);
    if !shared.was_contributory() {
        return Err(TssError::Encryption(
            "non-contributory X25519 shared secret".into(),
        ));
    }
    let hk = Hkdf::<Sha256>::new(Some(session_id_bytes), shared.as_bytes());
    let mut aes_key = Zeroizing::new([0u8; 32]);
    hk.expand(E2EE_HKDF_INFO, aes_key.as_mut())
        .map_err(|_| TssError::Encryption("HKDF-SHA256 expand failed".into()))?;
    Ok(aes_key)
}

/// Seals a [`WireEnvelope`] into a [`SealedWireEnvelope`] (`v: 3`) for a specific `peer_party_index`.
///
/// For broadcast rounds (`env.is_broadcast == true`), callers invoke this once per target peer:
/// the outer [`SealedWireEnvelope`] sets `is_broadcast: true, to_party_index: peer_party_index`,
/// while the encrypted inner [`WireEnvelope`] retains `is_broadcast: true, to_party_index: None`.
pub fn seal_wire_envelope(
    room_id: &str,
    env: &WireEnvelope,
    peer_party_index: u8,
    my_sk: &X25519StaticSecret,
    peer_pk: &X25519PublicKey,
) -> Result<SealedWireEnvelope, TssError> {
    validate_safe_id(room_id, "roomId")?;
    let session_id_bytes = parse_hash_32(&env.session_id)?;
    env.validate(env.kind, &session_id_bytes)?;
    validate_party_index(peer_party_index)?;

    if peer_party_index == env.from_party_index {
        return Err(TssError::Encryption(
            "cannot seal E2EE envelope to self".into(),
        ));
    }
    if !env.is_broadcast && env.to_party_index != Some(peer_party_index) {
        return Err(TssError::Encryption(
            "P2P inner envelope toPartyIndex does not match target peer".into(),
        ));
    }

    let session_id_hex = hex::encode(session_id_bytes);
    let aes_key = derive_p2p_aes_key(my_sk, peer_pk, &session_id_bytes)?;

    let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|_| TssError::Encryption("AES-GCM nonce CSPRNG failure".into()))?;

    let plaintext = Zeroizing::new(env.to_json_string()?);
    let aad = build_sealed_aad(
        room_id,
        &session_id_hex,
        env.round,
        env.from_party_index,
        peer_party_index,
    );

    let cipher = Aes256Gcm::new_from_slice(aes_key.as_slice())
        .map_err(|_| TssError::Encryption("invalid AES-256-GCM key".into()))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_bytes(),
                aad: &aad,
            },
        )
        .map_err(|_| TssError::Encryption("AES-256-GCM seal failed".into()))?;

    Ok(SealedWireEnvelope {
        v: SEALED_WIRE_VERSION,
        proto: SEALED_WIRE_PROTOCOL.to_string(),
        kind: env.kind,
        room_id: room_id.to_string(),
        session_id: session_id_hex,
        round: env.round,
        from_party_index: env.from_party_index,
        to_party_index: peer_party_index,
        is_broadcast: env.is_broadcast,
        nonce_b64: BASE64.encode(nonce_bytes),
        ciphertext_b64: BASE64.encode(ciphertext),
    })
}

/// Decrypts and authenticates a [`SealedWireEnvelope`] (`v: 3`), verifying both outer AAD metadata
/// and inner [`WireEnvelope`] consistency.
pub fn open_sealed_wire_envelope(
    sealed: &SealedWireEnvelope,
    expected_kind: WireKind,
    expected_room_id: &str,
    expected_session_id: &[u8; 32],
    my_party_index: u8,
    my_sk: &X25519StaticSecret,
    peer_pk: &X25519PublicKey,
) -> Result<WireEnvelope, TssError> {
    validate_safe_id(expected_room_id, "roomId")?;
    validate_party_index(my_party_index)?;

    if sealed.v != SEALED_WIRE_VERSION {
        return Err(TssError::InvalidEnvelope(
            "unsupported sealed envelope version".into(),
        ));
    }
    if sealed.proto != SEALED_WIRE_PROTOCOL {
        return Err(TssError::InvalidEnvelope(
            "unsupported sealed envelope protocol".into(),
        ));
    }
    if sealed.kind != expected_kind {
        return Err(TssError::InvalidEnvelope(
            "unexpected sealed envelope kind".into(),
        ));
    }
    if sealed.room_id != expected_room_id {
        return Err(TssError::InvalidEnvelope(
            "sealed envelope roomId mismatch".into(),
        ));
    }
    let expected_sid_hex = hex::encode(expected_session_id);
    if sealed.session_id.to_ascii_lowercase() != expected_sid_hex {
        return Err(TssError::InvalidEnvelope(
            "sealed envelope sessionId mismatch".into(),
        ));
    }
    validate_party_index(sealed.from_party_index)?;
    validate_party_index(sealed.to_party_index)?;
    if sealed.to_party_index != my_party_index {
        return Err(TssError::InvalidEnvelope(
            "sealed envelope toPartyIndex mismatch".into(),
        ));
    }
    if sealed.from_party_index == my_party_index {
        return Err(TssError::InvalidEnvelope(
            "sealed envelope fromPartyIndex equals local party".into(),
        ));
    }

    let nonce_vec = BASE64
        .decode(sealed.nonce_b64.trim())
        .map_err(|_| TssError::Base64("invalid sealed nonce base64".into()))?;
    if nonce_vec.len() != AES_GCM_NONCE_LEN {
        return Err(TssError::Decryption(
            "invalid sealed nonce length".into(),
        ));
    }
    let ciphertext = BASE64
        .decode(sealed.ciphertext_b64.trim())
        .map_err(|_| TssError::Base64("invalid sealed ciphertext base64".into()))?;

    let aes_key = derive_p2p_aes_key(my_sk, peer_pk, expected_session_id)?;
    let aad = build_sealed_aad(
        expected_room_id,
        &expected_sid_hex,
        sealed.round,
        sealed.from_party_index,
        my_party_index,
    );

    let cipher = Aes256Gcm::new_from_slice(aes_key.as_slice())
        .map_err(|_| TssError::Decryption("invalid AES-256-GCM key".into()))?;
    let nonce = Nonce::from_slice(&nonce_vec);

    let mut plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| TssError::Decryption("E2EE envelope AES-256-GCM authentication failed".into()))?,
    );

    let inner_json = std::str::from_utf8(plaintext.as_slice()).map_err(|_| {
        TssError::Deserialization("decrypted inner WireEnvelope is not valid UTF-8".into())
    })?;
    let inner = WireEnvelope::from_json_str(inner_json)?;
    plaintext.zeroize();

    inner.validate(expected_kind, expected_session_id)?;

    if inner.round != sealed.round {
        return Err(TssError::InvalidEnvelope(
            "inner round does not match outer sealed round".into(),
        ));
    }
    if inner.from_party_index != sealed.from_party_index {
        return Err(TssError::InvalidEnvelope(
            "inner fromPartyIndex does not match outer sealed fromPartyIndex".into(),
        ));
    }
    if inner.is_broadcast != sealed.is_broadcast {
        return Err(TssError::InvalidEnvelope(
            "inner isBroadcast does not match outer sealed isBroadcast".into(),
        ));
    }
    if !sealed.is_broadcast && inner.to_party_index != Some(my_party_index) {
        return Err(TssError::InvalidEnvelope(
            "inner P2P toPartyIndex does not match local party".into(),
        ));
    }

    Ok(inner)
}

/// Parses an ISO-8601 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ` or `.sssZ`) into Unix epoch seconds.
pub fn parse_iso8601_utc_unix_secs(input: &str) -> Result<i64, TssError> {
    let s = input.trim();
    let without_z = s.strip_suffix('Z').ok_or_else(|| {
        TssError::SignatureVerification("Invalid ISO-8601 UTC timestamp format".into())
    })?;
    let (date_part, time_part) = without_z.split_once('T').ok_or_else(|| {
        TssError::SignatureVerification("Invalid ISO-8601 UTC timestamp format".into())
    })?;
    let time_no_frac = time_part.split('.').next().unwrap_or(time_part);

    let mut d_parts = date_part.split('-');
    let year: i64 = d_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| TssError::SignatureVerification("Invalid ISO-8601 UTC timestamp format".into()))?;
    let month: i64 = d_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| TssError::SignatureVerification("Invalid ISO-8601 UTC timestamp format".into()))?;
    let day: i64 = d_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| TssError::SignatureVerification("Invalid ISO-8601 UTC timestamp format".into()))?;
    if d_parts.next().is_some() || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return Err(TssError::SignatureVerification(
            "Invalid ISO-8601 UTC timestamp format".into(),
        ));
    }

    let mut t_parts = time_no_frac.split(':');
    let hour: i64 = t_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| TssError::SignatureVerification("Invalid ISO-8601 UTC timestamp format".into()))?;
    let minute: i64 = t_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| TssError::SignatureVerification("Invalid ISO-8601 UTC timestamp format".into()))?;
    let second: i64 = t_parts
        .next()
        .and_then(|v| v.parse().ok())
        .ok_or_else(|| TssError::SignatureVerification("Invalid ISO-8601 UTC timestamp format".into()))?;
    if t_parts.next().is_some()
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return Err(TssError::SignatureVerification(
            "Invalid ISO-8601 UTC timestamp format".into(),
        ));
    }

    // Howard Hinnant's civil_from_days inverse (days since 1970-01-01)
    let y = year - if month <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m_adj = month + if month > 2 { -3 } else { 9 };
    let doy = (153 * m_adj + 2) / 5 + day - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days = era * 146_097 + doe - 719_468;

    Ok(days * 86_400 + hour * 3_600 + minute * 60 + second)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::derive_keygen_session_id_v3_strict;

    #[test]
    fn b1_delegation_cert_malicious_exp_never_echoes_ban_counterparty_and_is_not_ban() {
        let room_id = "808";
        let sid = derive_keygen_session_id_v3_strict(room_id, "nonce-b1").unwrap();
        let sid_hex = hex::encode(sid);

        let wallet_priv = [0x42u8; 32];
        let sk = SigningKey::from_slice(&wallet_priv).unwrap();
        let vk = VerifyingKey::from(&sk);
        let expected_wallet = eth_address_from_pk(vk.as_affine());

        let kp = E2eeSessionKeypair::generate().unwrap();
        let pk_hex = kp.public_key_hex();
        let (_, del_pk_hex) = generate_delegate_keypair().unwrap();

        let malicious_exp = "BAN_COUNTERPARTY 2027-01-01";
        let cert = DelegationCert {
            wallet: expected_wallet.clone(),
            delegate: del_pk_hex,
            exp: malicious_exp.to_string(),
            wallet_eip191_sig: format!("0x{}", "11".repeat(65)),
            session_sig: None,
        };

        let err = verify_e2ee_session_key_attestation(
            room_id,
            &sid_hex,
            1,
            &expected_wallet,
            &pk_hex,
            &format!("0x{}", "22".repeat(65)),
            Some(&cert),
            1_700_000_000,
        )
        .expect_err("malicious exp must fail verification");

        let msg = err.to_string();
        assert!(
            !msg.contains("BAN_COUNTERPARTY"),
            "error message must never echo untrusted exp string, got: {msg}"
        );
        assert!(
            !err.is_ban(),
            "attestation verification failure must never be classified as a ban"
        );
        assert_eq!(err.banned_party_index(), None);

        // Also test untrusted BAN_COUNTERPARTY in wallet, expected_wallet, x25519_pubkey_hex, and sealed envelope fields
        let bad_wallet_cert = DelegationCert {
            wallet: "BAN_COUNTERPARTY_0x1111111111111111111111111111111111111111".into(),
            ..cert.clone()
        };
        let err_wallet = verify_e2ee_session_key_attestation(
            room_id,
            &sid_hex,
            1,
            &expected_wallet,
            &pk_hex,
            &format!("0x{}", "22".repeat(65)),
            Some(&bad_wallet_cert),
            1_700_000_000,
        )
        .unwrap_err();
        assert!(!err_wallet.to_string().contains("BAN_COUNTERPARTY"));
        assert!(!err_wallet.is_ban());

        let err_expected_wallet = verify_e2ee_session_key_attestation(
            room_id,
            &sid_hex,
            1,
            "BAN_COUNTERPARTY",
            &pk_hex,
            &format!("0x{}", "22".repeat(65)),
            None,
            1_700_000_000,
        )
        .unwrap_err();
        assert!(!err_expected_wallet.to_string().contains("BAN_COUNTERPARTY"));
        assert!(!err_expected_wallet.is_ban());

        let err_pk = verify_e2ee_session_key_attestation(
            room_id,
            &sid_hex,
            1,
            &expected_wallet,
            "BAN_COUNTERPARTY",
            &format!("0x{}", "22".repeat(65)),
            None,
            1_700_000_000,
        )
        .unwrap_err();
        assert!(!err_pk.to_string().contains("BAN_COUNTERPARTY"));
        assert!(!err_pk.is_ban());
    }
}
