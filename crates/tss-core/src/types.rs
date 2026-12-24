use std::str::FromStr;

use dkls23_core::protocols::{Parameters, Party, PartyIndex};
use dkls23_secp256k1::compute_eth_address;
use serde::{Deserialize, Serialize};
use sha3::{Digest, Keccak256};

use crate::error::TssError;

/// Threshold `t` for 2-of-3 escrow MPC.
pub const THRESHOLD: u8 = 2;

/// Share count `n` for 2-of-3 escrow MPC.
pub const SHARE_COUNT: u8 = 3;

/// Wire envelope version.
pub const WIRE_VERSION: u8 = 2;

/// Wire protocol identifier.
pub const WIRE_PROTOCOL: &str = "dkls23-secp256k1";

/// Engine tag for JS client / storage interoperability.
pub const ENGINE_ID: &str = "dkls23-v2";

/// Canonical party role mapping for 2-of-3 escrow.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PartyRole {
    Buyer = 1,
    Seller = 2,
    Arbitrator = 3,
}

impl PartyRole {
    /// Returns the 1-based `u8` party index (`1=Buyer`, `2=Seller`, `3=Arbitrator`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }

    /// Returns the validated `dkls23_core::protocols::PartyIndex`.
    #[must_use]
    pub fn party_index(self) -> PartyIndex {
        PartyIndex::new(self.as_u8()).expect("1..=3 is always valid PartyIndex")
    }

    /// Parses a 1-based party index (`1..=3`) into a `PartyRole`.
    pub fn from_party_index(index: u8) -> Result<Self, TssError> {
        match index {
            1 => Ok(Self::Buyer),
            2 => Ok(Self::Seller),
            3 => Ok(Self::Arbitrator),
            other => Err(TssError::InvalidPartyIndex(other)),
        }
    }
}

impl FromStr for PartyRole {
    type Err = TssError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "buyer" => Ok(Self::Buyer),
            "seller" => Ok(Self::Seller),
            "arbitrator" | "daemon" | "arbitrator_daemon" => Ok(Self::Arbitrator),
            _ => Err(TssError::InvalidParticipants("unknown party role".into())),
        }
    }
}

impl TssError {
    /// Returns `true` strictly when the error is an unrecoverable DKLs23 `AbortKind::BanCounterparty` protocol abort.
    #[must_use]
    pub const fn is_ban(&self) -> bool {
        matches!(self, Self::ProtocolAbort { is_ban: true, .. })
    }

    /// Returns the counterparty `party_index` (`1..=3`) identified by a `BanCounterparty` protocol abort, if any.
    #[must_use]
    pub const fn banned_party_index(&self) -> Option<u8> {
        match self {
            Self::ProtocolAbort {
                is_ban: true,
                banned_party,
                ..
            } => *banned_party,
            _ => None,
        }
    }
}

/// Validates a `u8` as a 2-of-3 `PartyIndex` (`1`, `2`, or `3`).
pub fn validate_party_index(index: u8) -> Result<PartyIndex, TssError> {
    if !(1..=SHARE_COUNT).contains(&index) {
        return Err(TssError::InvalidPartyIndex(index));
    }
    PartyIndex::new(index).map_err(|_| TssError::InvalidPartyIndex(index))
}

/// Returns the fixed 2-of-3 escrow `Parameters`.
#[must_use]
pub fn escrow_parameters() -> Parameters {
    Parameters::new(THRESHOLD, SHARE_COUNT).expect("2-of-3 parameters are always valid")
}

/// Participant metadata exchanged between JS / Backend / Daemon.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ParticipantInfo {
    pub party_index: u8,
    pub id: String,
    pub moniker: String,
    pub unique_key: String,
}

/// Validates and sorts a participant list ascending by `party_index`.
pub fn sort_and_validate_participants(
    mut participants: Vec<ParticipantInfo>,
    expected_len: usize,
) -> Result<Vec<ParticipantInfo>, TssError> {
    if participants.len() != expected_len {
        return Err(TssError::InvalidParticipants(format!(
            "expected {expected_len} participants, got {}",
            participants.len()
        )));
    }
    participants.sort_by_key(|p| p.party_index);
    for (idx, p) in participants.iter().enumerate() {
        validate_party_index(p.party_index)?;
        if idx > 0 && participants[idx - 1].party_index == p.party_index {
            return Err(TssError::InvalidParticipants(format!(
                "duplicate partyIndex {}",
                p.party_index
            )));
        }
    }
    Ok(participants)
}

/// Validates an identifier (`room_id`, `sign_request_id`, `attempt_nonce`) as safe ASCII `[A-Za-z0-9_-]{1,64}`.
pub fn validate_safe_id(id: &str, field: &str) -> Result<(), TssError> {
    if id.is_empty() || id.len() > 64 {
        return Err(TssError::InvalidSessionId(format!(
            "invalid {field}: length must be 1..=64"
        )));
    }
    if !id
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
    {
        return Err(TssError::InvalidSessionId(format!(
            "invalid {field}: only [A-Za-z0-9_-] characters are permitted"
        )));
    }
    Ok(())
}

/// Derives the deterministic 32-byte DKG session ID:
/// `keccak256("tss-escrow-dkg-v2:" + roomId)`.
#[must_use]
pub fn derive_dkg_session_id(room_id: &str) -> [u8; 32] {
    let mut hasher = Keccak256::new();
    hasher.update(b"tss-escrow-dkg-v2:");
    hasher.update(room_id.as_bytes());
    hasher.finalize().into()
}

/// Strictly derives a v3 32-byte DKG session ID requiring a non-empty server-issued `attempt_nonce`
/// with length-prefixed encoding (never falling back to deterministic v2 session IDs).
pub fn derive_keygen_session_id_v3_strict(
    room_id: &str,
    attempt_nonce: &str,
) -> Result<[u8; 32], TssError> {
    validate_safe_id(room_id, "roomId")?;
    let nonce = attempt_nonce.trim();
    if nonce.is_empty() {
        return Err(TssError::InvalidSessionId(
            "invalid attemptNonce: empty nonce is forbidden in v3 strict mode".into(),
        ));
    }
    validate_safe_id(nonce, "attemptNonce")?;

    let mut hasher = Keccak256::new();
    hasher.update(b"tss-escrow-dkg-v3:");
    update_len_prefixed(&mut hasher, room_id.as_bytes());
    update_len_prefixed(&mut hasher, nonce.as_bytes());
    Ok(hasher.finalize().into())
}

/// Derives a 32-byte DKG session ID mixing an optional server-issued `attempt_nonce`
/// with length-prefixed encoding to prevent cross-attempt replay or boundary collisions.
///
/// Rejects `Some("")` / whitespace nonces; falls back to v2 only when `attempt_nonce` is `None`.
pub fn derive_dkg_session_id_with_nonce(
    room_id: &str,
    attempt_nonce: Option<&str>,
) -> Result<[u8; 32], TssError> {
    validate_safe_id(room_id, "roomId")?;
    match attempt_nonce {
        None => Ok(derive_dkg_session_id(room_id)),
        Some(raw) => derive_keygen_session_id_v3_strict(room_id, raw),
    }
}

/// Normalizes a 32-byte hex hash string to `"0x" + 64 lowercase hex chars`.
pub fn normalize_hash_hex(hash_hex: &str) -> Result<String, TssError> {
    let bytes = parse_hash_32(hash_hex)?;
    Ok(format!("0x{}", hex::encode(bytes)))
}

/// Parses a 32-byte hex string (with or without `0x` prefix) into `[u8; 32]`.
pub fn parse_hash_32(hash_hex: &str) -> Result<[u8; 32], TssError> {
    let trimmed = hash_hex.trim();
    let stripped = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    let mut out = [0u8; 32];
    hex::decode_to_slice(stripped, &mut out)
        .map_err(|e| TssError::InvalidMessageHash(format!("expected 32-byte hex hash: {e}")))?;
    Ok(out)
}

/// Derives the deterministic 32-byte Sign session ID:
/// `keccak256("tss-escrow-sign-v2:" + roomId + ":" + signRequestId + ":" + messageHashHex)`.
///
/// Normalizes `message_hash_hex` to lowercase `0x...` so callers passing with/without `0x`
/// or mixed-case hex derive the identical `sign_id`.
pub fn derive_sign_id(
    room_id: &str,
    sign_request_id: &str,
    message_hash_hex: &str,
) -> Result<[u8; 32], TssError> {
    validate_safe_id(room_id, "roomId")?;
    validate_safe_id(sign_request_id, "signRequestId")?;
    let normalized_hash = normalize_hash_hex(message_hash_hex)?;
    let mut hasher = Keccak256::new();
    hasher.update(b"tss-escrow-sign-v2:");
    hasher.update(room_id.as_bytes());
    hasher.update(b":");
    hasher.update(sign_request_id.as_bytes());
    hasher.update(b":");
    hasher.update(normalized_hash.as_bytes());
    Ok(hasher.finalize().into())
}

/// Strictly derives a v3 32-byte Sign session ID requiring a non-empty server-issued `attempt_nonce`
/// with length-prefixed encoding (never falling back to deterministic v2 sign IDs).
pub fn derive_sign_id_v3_strict(
    room_id: &str,
    sign_request_id: &str,
    attempt_nonce: &str,
    message_hash_hex: &str,
) -> Result<[u8; 32], TssError> {
    validate_safe_id(room_id, "roomId")?;
    validate_safe_id(sign_request_id, "signRequestId")?;
    let normalized_hash = normalize_hash_hex(message_hash_hex)?;
    let nonce = attempt_nonce.trim();
    if nonce.is_empty() {
        return Err(TssError::InvalidSessionId(
            "invalid attemptNonce: empty nonce is forbidden in v3 strict mode".into(),
        ));
    }
    validate_safe_id(nonce, "attemptNonce")?;

    let mut hasher = Keccak256::new();
    hasher.update(b"tss-escrow-sign-v3:");
    update_len_prefixed(&mut hasher, room_id.as_bytes());
    update_len_prefixed(&mut hasher, sign_request_id.as_bytes());
    update_len_prefixed(&mut hasher, nonce.as_bytes());
    update_len_prefixed(&mut hasher, normalized_hash.as_bytes());
    Ok(hasher.finalize().into())
}

/// Derives a 32-byte Sign session ID mixing an optional server-issued `attempt_nonce`
/// with length-prefixed encoding.
///
/// Rejects `Some("")` / whitespace nonces; falls back to v2 only when `attempt_nonce` is `None`.
pub fn derive_sign_id_with_nonce(
    room_id: &str,
    sign_request_id: &str,
    attempt_nonce: Option<&str>,
    message_hash_hex: &str,
) -> Result<[u8; 32], TssError> {
    validate_safe_id(room_id, "roomId")?;
    validate_safe_id(sign_request_id, "signRequestId")?;
    let normalized_hash = normalize_hash_hex(message_hash_hex)?;
    match attempt_nonce {
        None => derive_sign_id(room_id, sign_request_id, &normalized_hash),
        Some(raw) => derive_sign_id_v3_strict(room_id, sign_request_id, raw, &normalized_hash),
    }
}

fn update_len_prefixed(hasher: &mut Keccak256, bytes: &[u8]) {
    let len = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    hasher.update(len.to_be_bytes());
    hasher.update(bytes);
}

/// Computes the lowercase Ethereum address (`0x...`) from a secp256k1 affine public key.
#[must_use]
pub fn eth_address_from_pk(pk: &k256::AffinePoint) -> String {
    compute_eth_address(pk).to_lowercase()
}

/// Computes the EIP-55 checksummed Ethereum address (`0x...`) from a secp256k1 affine public key.
#[must_use]
pub fn eth_checksum_address_from_pk(pk: &k256::AffinePoint) -> String {
    compute_eth_address(pk)
}

/// Output produced when a party finishes DKG Phase 4.
#[derive(Clone)]
pub struct KeygenOutput {
    pub party: Party<k256::Secp256k1>,
    pub party_index: PartyIndex,
    pub eth_address: String,
    pub checksum_address: String,
    pub compressed_pk_hex: String,
}

impl std::fmt::Debug for KeygenOutput {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeygenOutput")
            .field("party_index", &self.party_index)
            .field("eth_address", &self.eth_address)
            .field("compressed_pk_hex", &self.compressed_pk_hex)
            .finish_non_exhaustive()
    }
}

/// Signature JSON contract compatible with `backend/src/transaction/transactionService.js:assembleSignedTransaction`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignatureOutput {
    /// Base64 of 64-byte `r || s`.
    pub signature: String,
    /// Base64 of 1-byte `recovery_id` (`0` or `1`).
    pub signature_recovery: String,
    /// Base64 of 32-byte `r`.
    pub r: String,
    /// Base64 of 32-byte `s`.
    pub s: String,
    /// `"0x"` + 130 lowercase hex chars (`r || s || v`).
    pub signature_hex_65: String,
}

impl SignatureOutput {
    /// Serializes to compact JSON string.
    pub fn to_json_string(&self) -> Result<String, TssError> {
        serde_json::to_string(self).map_err(|e| TssError::Serialization(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v3_strict_session_ids_reject_empty_and_whitespace_nonces() {
        assert!(derive_keygen_session_id_v3_strict("10", "").is_err());
        assert!(derive_keygen_session_id_v3_strict("10", "   ").is_err());
        assert!(derive_dkg_session_id_with_nonce("10", Some("")).is_err());
        assert!(derive_dkg_session_id_with_nonce("10", Some("  ")).is_err());

        let s1 = derive_keygen_session_id_v3_strict("10", "nonce_abc").unwrap();
        let s2 = derive_dkg_session_id_with_nonce("10", Some("nonce_abc")).unwrap();
        assert_eq!(s1, s2);

        let msg_hash = format!("0x{}", "ab".repeat(32));
        assert!(derive_sign_id_v3_strict("10", "1", "", &msg_hash).is_err());
        assert!(derive_sign_id_v3_strict("10", "1", "   ", &msg_hash).is_err());
        assert!(derive_sign_id_with_nonce("10", "1", Some(""), &msg_hash).is_err());
        assert!(derive_sign_id_with_nonce("10", "1", Some("  "), &msg_hash).is_err());

        let sig1 = derive_sign_id_v3_strict("10", "1", "nonce_xyz", &msg_hash).unwrap();
        let sig2 = derive_sign_id_with_nonce("10", "1", Some("nonce_xyz"), &msg_hash).unwrap();
        assert_eq!(sig1, sig2);
    }
}
