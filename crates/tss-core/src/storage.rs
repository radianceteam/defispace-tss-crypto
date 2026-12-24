use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use dkls23_core::protocols::Party;
use k256::Secp256k1;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::TssError;
use crate::types::{eth_address_from_pk, validate_party_index, validate_safe_id};

/// Version of the legacy encrypted keyshare format (v2, unbound).
pub const KEYSHARE_ENVELOPE_VERSION: u8 = 2;

/// Version of the room- & session-bound encrypted keyshare format (v3).
pub const KEYSHARE_ENVELOPE_VERSION_V3: u8 = 3;

/// Algorithm identifier stored in [`EncryptedKeyShare`].
pub const KEYSHARE_ENCRYPTION_ALG: &str = "AES-256-GCM";

const AES_GCM_NONCE_LEN: usize = 12;

/// Encrypted party keyshare envelope (`AES-256-GCM`, v2/v3).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedKeyShare {
    pub version: u8,
    pub algorithm: String,
    pub nonce_b64: String,
    pub ciphertext_b64: String,
    pub eth_address: String,
    pub party_index: u8,
    #[serde(default)]
    pub room_id: String,
    #[serde(default)]
    pub dkg_session_id_hex: String,
}

impl std::fmt::Debug for EncryptedKeyShare {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("EncryptedKeyShare")
            .field("version", &self.version)
            .field("algorithm", &self.algorithm)
            .field("eth_address", &self.eth_address)
            .field("party_index", &self.party_index)
            .field("room_id", &self.room_id)
            .field("dkg_session_id_hex", &self.dkg_session_id_hex)
            .field("ciphertext_b64_len", &self.ciphertext_b64.len())
            .finish_non_exhaustive()
    }
}

fn build_aad(version: u8, party_index: u8, eth_address: &str) -> Vec<u8> {
    format!(
        "tss-keyshare-v{version}:{party_index}:{}",
        eth_address.to_ascii_lowercase()
    )
    .into_bytes()
}

fn build_aad_v3(
    version: u8,
    party_index: u8,
    eth_address: &str,
    room_id: &str,
    dkg_session_id_hex: &str,
) -> Vec<u8> {
    format!(
        "tss-keyshare-v{version}:{party_index}:{}:{}:{}",
        eth_address.to_ascii_lowercase(),
        room_id,
        dkg_session_id_hex.to_ascii_lowercase()
    )
    .into_bytes()
}

/// Serializes `Party<Secp256k1>` to base64-encoded `postcard` bytes (caller should handle securely).
pub fn encode_party_b64(party: &Party<Secp256k1>) -> Result<String, TssError> {
    let raw = Zeroizing::new(
        postcard::to_allocvec(party).map_err(|e| TssError::Serialization(e.to_string()))?,
    );
    Ok(BASE64.encode(raw.as_slice()))
}

/// Deserializes `Party<Secp256k1>` from base64-encoded `postcard` bytes.
pub fn decode_party_b64(encoded: &str) -> Result<Party<Secp256k1>, TssError> {
    let raw = Zeroizing::new(
        BASE64
            .decode(encoded.trim())
            .map_err(|e| TssError::Base64(e.to_string()))?,
    );
    let (party, rest) = postcard::take_from_bytes::<Party<Secp256k1>>(raw.as_slice())
        .map_err(|e| TssError::Deserialization(e.to_string()))?;
    if !rest.is_empty() {
        return Err(TssError::Deserialization(format!(
            "{} trailing bytes in keyshare payload",
            rest.len()
        )));
    }
    validate_party_index(party.party_index.as_u8())?;
    Ok(party)
}

/// Encrypts a `Party<Secp256k1>` key share using `AES-256-GCM` with a 32-byte key and random 96-bit nonce.
///
/// Metadata (`version`, `party_index`, `eth_address`) is bound via AEAD associated data (AAD)
/// so tampering with metadata invalidates the authentication tag.
pub fn encrypt_key_share(
    party: &Party<Secp256k1>,
    key_32: &[u8; 32],
) -> Result<EncryptedKeyShare, TssError> {
    let party_index = party.party_index.as_u8();
    validate_party_index(party_index)?;
    let eth_address = eth_address_from_pk(&party.pk);

    let plaintext = Zeroizing::new(
        postcard::to_allocvec(party).map_err(|e| TssError::Serialization(e.to_string()))?,
    );

    let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| TssError::Encryption(format!("CSPRNG failure: {e}")))?;

    let cipher = Aes256Gcm::new_from_slice(key_32)
        .map_err(|e| TssError::Encryption(format!("invalid AES-256 key: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = build_aad(KEYSHARE_ENVELOPE_VERSION, party_index, &eth_address);

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|e| TssError::Encryption(format!("AES-256-GCM encrypt failed: {e}")))?;

    Ok(EncryptedKeyShare {
        version: KEYSHARE_ENVELOPE_VERSION,
        algorithm: KEYSHARE_ENCRYPTION_ALG.to_string(),
        nonce_b64: BASE64.encode(nonce_bytes),
        ciphertext_b64: BASE64.encode(ciphertext),
        eth_address,
        party_index,
        room_id: String::new(),
        dkg_session_id_hex: String::new(),
    })
}

/// Encrypts a `Party<Secp256k1>` key share bound to `room_id` and `party.session_id` (v3).
///
/// Metadata (`version`, `party_index`, `eth_address`, `room_id`, `dkg_session_id_hex`)
/// is bound via AEAD associated data (AAD) so cross-room share transplant is impossible.
pub fn encrypt_key_share_for_room(
    party: &Party<Secp256k1>,
    key_32: &[u8; 32],
    room_id: &str,
) -> Result<EncryptedKeyShare, TssError> {
    validate_safe_id(room_id, "roomId")?;
    let party_index = party.party_index.as_u8();
    validate_party_index(party_index)?;
    let eth_address = eth_address_from_pk(&party.pk);
    let dkg_session_id_hex = hex::encode(&party.session_id);

    let plaintext = Zeroizing::new(
        postcard::to_allocvec(party).map_err(|e| TssError::Serialization(e.to_string()))?,
    );

    let mut nonce_bytes = [0u8; AES_GCM_NONCE_LEN];
    getrandom::fill(&mut nonce_bytes)
        .map_err(|e| TssError::Encryption(format!("CSPRNG failure: {e}")))?;

    let cipher = Aes256Gcm::new_from_slice(key_32)
        .map_err(|e| TssError::Encryption(format!("invalid AES-256 key: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_bytes);
    let aad = build_aad_v3(
        KEYSHARE_ENVELOPE_VERSION_V3,
        party_index,
        &eth_address,
        room_id,
        &dkg_session_id_hex,
    );

    let ciphertext = cipher
        .encrypt(
            nonce,
            Payload {
                msg: plaintext.as_slice(),
                aad: &aad,
            },
        )
        .map_err(|e| TssError::Encryption(format!("AES-256-GCM encrypt failed: {e}")))?;

    Ok(EncryptedKeyShare {
        version: KEYSHARE_ENVELOPE_VERSION_V3,
        algorithm: KEYSHARE_ENCRYPTION_ALG.to_string(),
        nonce_b64: BASE64.encode(nonce_bytes),
        ciphertext_b64: BASE64.encode(ciphertext),
        eth_address,
        party_index,
        room_id: room_id.to_string(),
        dkg_session_id_hex,
    })
}

/// Decrypts and verifies a room- & session-bound v3 [`EncryptedKeyShare`].
pub fn decrypt_key_share_for_room(
    encrypted: &EncryptedKeyShare,
    key_32: &[u8; 32],
    expected_room_id: &str,
    expected_dkg_session_id: Option<&[u8; 32]>,
) -> Result<Party<Secp256k1>, TssError> {
    validate_safe_id(expected_room_id, "roomId")?;
    if encrypted.version != KEYSHARE_ENVELOPE_VERSION_V3 {
        return Err(TssError::Decryption(format!(
            "unsupported room-bound keyshare version {}, expected {}",
            encrypted.version, KEYSHARE_ENVELOPE_VERSION_V3
        )));
    }
    if encrypted.algorithm != KEYSHARE_ENCRYPTION_ALG {
        return Err(TssError::Decryption(format!(
            "unsupported keyshare algorithm {}, expected {}",
            encrypted.algorithm, KEYSHARE_ENCRYPTION_ALG
        )));
    }
    if encrypted.room_id != expected_room_id {
        return Err(TssError::Decryption(format!(
            "keyshare room_id mismatch: got '{}', expected '{expected_room_id}'",
            encrypted.room_id
        )));
    }
    validate_party_index(encrypted.party_index)?;

    let nonce_vec = BASE64
        .decode(&encrypted.nonce_b64)
        .map_err(|e| TssError::Base64(e.to_string()))?;
    if nonce_vec.len() != AES_GCM_NONCE_LEN {
        return Err(TssError::Decryption(format!(
            "invalid nonce length {}, expected {}",
            nonce_vec.len(),
            AES_GCM_NONCE_LEN
        )));
    }

    let ciphertext = BASE64
        .decode(&encrypted.ciphertext_b64)
        .map_err(|e| TssError::Base64(e.to_string()))?;

    let cipher = Aes256Gcm::new_from_slice(key_32)
        .map_err(|e| TssError::Decryption(format!("invalid AES-256 key: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_vec);
    let aad = build_aad_v3(
        encrypted.version,
        encrypted.party_index,
        &encrypted.eth_address,
        expected_room_id,
        &encrypted.dkg_session_id_hex,
    );

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| TssError::Decryption("AES-256-GCM authentication failed".into()))?,
    );

    let (party, rest) = postcard::take_from_bytes::<Party<Secp256k1>>(plaintext.as_slice())
        .map_err(|e| TssError::Deserialization(e.to_string()))?;
    if !rest.is_empty() {
        return Err(TssError::Deserialization(format!(
            "{} trailing bytes in decrypted keyshare",
            rest.len()
        )));
    }

    if party.party_index.as_u8() != encrypted.party_index {
        return Err(TssError::Decryption(
            "decrypted party_index does not match envelope metadata".into(),
        ));
    }
    let derived_addr = eth_address_from_pk(&party.pk);
    if derived_addr != encrypted.eth_address.to_ascii_lowercase() {
        return Err(TssError::Decryption(
            "decrypted public key ETH address does not match envelope metadata".into(),
        ));
    }
    let actual_sid_hex = hex::encode(&party.session_id);
    if actual_sid_hex != encrypted.dkg_session_id_hex.to_ascii_lowercase() {
        return Err(TssError::Decryption(
            "decrypted party.session_id does not match envelope dkg_session_id_hex".into(),
        ));
    }
    if let Some(expected_sid) = expected_dkg_session_id {
        if party.session_id.as_slice() != expected_sid.as_slice() {
            return Err(TssError::Decryption(
                "decrypted party.session_id does not match expected DKG session_id".into(),
            ));
        }
    }

    Ok(party)
}

/// Decrypts and verifies an [`EncryptedKeyShare`] using `AES-256-GCM` and zeroizes plaintext buffers.
pub fn decrypt_key_share(
    encrypted: &EncryptedKeyShare,
    key_32: &[u8; 32],
) -> Result<Party<Secp256k1>, TssError> {
    if encrypted.version != KEYSHARE_ENVELOPE_VERSION {
        return Err(TssError::Decryption(format!(
            "unsupported keyshare version {}, expected {}",
            encrypted.version, KEYSHARE_ENVELOPE_VERSION
        )));
    }
    if encrypted.algorithm != KEYSHARE_ENCRYPTION_ALG {
        return Err(TssError::Decryption(format!(
            "unsupported keyshare algorithm {}, expected {}",
            encrypted.algorithm, KEYSHARE_ENCRYPTION_ALG
        )));
    }
    validate_party_index(encrypted.party_index)?;

    let nonce_vec = BASE64
        .decode(&encrypted.nonce_b64)
        .map_err(|e| TssError::Base64(e.to_string()))?;
    if nonce_vec.len() != AES_GCM_NONCE_LEN {
        return Err(TssError::Decryption(format!(
            "invalid nonce length {}, expected {}",
            nonce_vec.len(),
            AES_GCM_NONCE_LEN
        )));
    }

    let ciphertext = BASE64
        .decode(&encrypted.ciphertext_b64)
        .map_err(|e| TssError::Base64(e.to_string()))?;

    let cipher = Aes256Gcm::new_from_slice(key_32)
        .map_err(|e| TssError::Decryption(format!("invalid AES-256 key: {e}")))?;
    let nonce = Nonce::from_slice(&nonce_vec);
    let aad = build_aad(
        encrypted.version,
        encrypted.party_index,
        &encrypted.eth_address,
    );

    let plaintext = Zeroizing::new(
        cipher
            .decrypt(
                nonce,
                Payload {
                    msg: ciphertext.as_slice(),
                    aad: &aad,
                },
            )
            .map_err(|_| TssError::Decryption("AES-256-GCM authentication failed".into()))?,
    );

    let (party, rest) = postcard::take_from_bytes::<Party<Secp256k1>>(plaintext.as_slice())
        .map_err(|e| TssError::Deserialization(e.to_string()))?;
    if !rest.is_empty() {
        return Err(TssError::Deserialization(format!(
            "{} trailing bytes in decrypted keyshare",
            rest.len()
        )));
    }

    if party.party_index.as_u8() != encrypted.party_index {
        return Err(TssError::Decryption(
            "decrypted party_index does not match envelope metadata".into(),
        ));
    }
    let derived_addr = eth_address_from_pk(&party.pk);
    if derived_addr != encrypted.eth_address.to_ascii_lowercase() {
        return Err(TssError::Decryption(
            "decrypted public key ETH address does not match envelope metadata".into(),
        ));
    }

    Ok(party)
}
