use dkls23_core::protocols::Abort;
use thiserror::Error;

/// Errors returned by `tss-core` operations.
#[derive(Debug, Error)]
pub enum TssError {
    #[error("invalid party index {0}: expected 1, 2, or 3")]
    InvalidPartyIndex(u8),

    #[error("invalid threshold parameters: {0}")]
    InvalidParameters(String),

    #[error("invalid session or sign id: {0}")]
    InvalidSessionId(String),

    #[error("invalid 32-byte message hash: {0}")]
    InvalidMessageHash(String),

    #[error("invalid participant set: {0}")]
    InvalidParticipants(String),

    #[error("invalid wire envelope: {0}")]
    InvalidEnvelope(String),

    #[error("protocol called out of state order: {0}")]
    InvalidState(String),

    #[error("duplicate message from party {party_index} in round {round}")]
    DuplicateMessage { party_index: u8, round: u8 },

    #[error("serialization error: {0}")]
    Serialization(String),

    #[error("deserialization error: {0}")]
    Deserialization(String),

    #[error("base64 decode error: {0}")]
    Base64(String),

    #[error("hex decode error: {0}")]
    Hex(String),

    #[error("DKLs23 protocol abort from party {party_index}: {description}")]
    ProtocolAbort {
        party_index: u8,
        is_ban: bool,
        banned_party: Option<u8>,
        description: String,
    },

    #[error("signature verification or ecrecover mismatch: {0}")]
    SignatureVerification(String),

    #[error("encryption error: {0}")]
    Encryption(String),

    #[error("decryption or authentication error: {0}")]
    Decryption(String),
}

impl From<Abort> for TssError {
    fn from(abort: Abort) -> Self {
        use dkls23_core::protocols::AbortKind;
        let (is_ban, banned_party) = match abort.kind {
            AbortKind::Recoverable => (false, None),
            AbortKind::BanCounterparty(p) => (true, Some(p.as_u8())),
        };
        Self::ProtocolAbort {
            party_index: abort.index.as_u8(),
            is_ban,
            banned_party,
            description: abort.description(),
        }
    }
}
