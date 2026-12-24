pub mod e2ee;
pub mod error;
pub mod keygen;
pub mod signing;
pub mod storage;
pub mod types;
pub mod wire;

pub use dkls23_core::protocols::{Parameters, Party, PartyIndex};
pub use dkls23_secp256k1::{self, compute_eth_address};
pub use k256;
pub use x25519_dalek;

pub use e2ee::{
    build_e2ee_attestation_message, build_e2ee_delegation_message, generate_delegate_keypair,
    open_sealed_wire_envelope, parse_iso8601_utc_unix_secs, parse_x25519_pubkey_hex,
    recover_eip191_verifying_key, seal_wire_envelope, sign_eip191_message,
    verify_e2ee_session_key_attestation, DelegationCert, E2eeSessionKeypair, SealedWireEnvelope,
    E2EE_HKDF_INFO, SEALED_WIRE_PROTOCOL, SEALED_WIRE_VERSION,
};
pub use error::TssError;
pub use keygen::{DkgPhase, DkgProgress, DkgStateMachine};
pub use signing::{build_and_verify_signature_output, SignPhase, SignProgress, SignStateMachine};
pub use storage::{
    decode_party_b64, decrypt_key_share, decrypt_key_share_for_room, encode_party_b64,
    encrypt_key_share, encrypt_key_share_for_room, EncryptedKeyShare, KEYSHARE_ENCRYPTION_ALG,
    KEYSHARE_ENVELOPE_VERSION, KEYSHARE_ENVELOPE_VERSION_V3,
};
pub use types::{
    derive_dkg_session_id, derive_dkg_session_id_with_nonce, derive_sign_id,
    derive_sign_id_with_nonce, escrow_parameters, eth_address_from_pk,
    eth_checksum_address_from_pk, normalize_hash_hex, parse_hash_32,
    sort_and_validate_participants, validate_party_index, validate_safe_id, KeygenOutput,
    ParticipantInfo, PartyRole, SignatureOutput, ENGINE_ID, SHARE_COUNT, THRESHOLD,
    WIRE_PROTOCOL, WIRE_VERSION,
};
pub use wire::{
    DkgRound1Payload, DkgRound2BroadcastPayload, DkgRound2P2pPayload, DkgRound3BroadcastPayload,
    DkgRound3P2pPayload, WireEnvelope, WireKind,
};
