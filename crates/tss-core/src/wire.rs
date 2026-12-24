use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use dkls23_core::protocols::dkg::{
    BroadcastDerivationPhase2to4, BroadcastDerivationPhase3to4,
    TransmitInitMulPhase3to4, TransmitInitZeroSharePhase2to4, TransmitInitZeroSharePhase3to4,
};
use dkls23_core::utilities::proofs::DLogProof;
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::TssError;
use crate::types::{validate_party_index, WIRE_PROTOCOL, WIRE_VERSION};

/// Protocol family carried in a [`WireEnvelope`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum WireKind {
    Keygen,
    Sign,
}

/// Canonical wire envelope for `tss-wasm` <-> `tss-daemon` byte-for-byte interoperability.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct WireEnvelope {
    pub v: u8,
    pub proto: String,
    pub kind: WireKind,
    pub session_id: String,
    pub round: u8,
    pub from_party_index: u8,
    pub to_party_index: Option<u8>,
    pub is_broadcast: bool,
    pub payload_b64: String,
}

impl std::fmt::Debug for WireEnvelope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WireEnvelope")
            .field("v", &self.v)
            .field("proto", &self.proto)
            .field("kind", &self.kind)
            .field("session_id", &self.session_id)
            .field("round", &self.round)
            .field("from_party_index", &self.from_party_index)
            .field("to_party_index", &self.to_party_index)
            .field("is_broadcast", &self.is_broadcast)
            .field("payload_b64_len", &self.payload_b64.len())
            .finish()
    }
}

impl WireEnvelope {
    /// Constructs a new v2 envelope by serializing `payload` with `postcard` and base64-encoding it.
    pub fn new<T: Serialize>(
        kind: WireKind,
        session_id: &[u8; 32],
        round: u8,
        from_party_index: u8,
        to_party_index: Option<u8>,
        is_broadcast: bool,
        payload: &T,
    ) -> Result<Self, TssError> {
        validate_party_index(from_party_index)?;
        if let Some(to) = to_party_index {
            validate_party_index(to)?;
        }
        if is_broadcast && to_party_index.is_some() {
            return Err(TssError::InvalidEnvelope(
                "broadcast envelope must have toPartyIndex = null".into(),
            ));
        }
        if !is_broadcast && to_party_index.is_none() {
            return Err(TssError::InvalidEnvelope(
                "P2P envelope must specify toPartyIndex".into(),
            ));
        }
        if !(1..=4).contains(&round) {
            return Err(TssError::InvalidEnvelope(format!(
                "invalid round {round}: expected 1..=4"
            )));
        }

        let raw = Zeroizing::new(
            postcard::to_allocvec(payload).map_err(|e| TssError::Serialization(e.to_string()))?,
        );

        Ok(Self {
            v: WIRE_VERSION,
            proto: WIRE_PROTOCOL.to_string(),
            kind,
            session_id: hex::encode(session_id),
            round,
            from_party_index,
            to_party_index,
            is_broadcast,
            payload_b64: BASE64.encode(raw.as_slice()),
        })
    }

    /// Validates header fields against expected protocol version, kind, and session ID.
    pub fn validate(&self, expected_kind: WireKind, expected_session_id: &[u8; 32]) -> Result<(), TssError> {
        if self.v != WIRE_VERSION {
            return Err(TssError::InvalidEnvelope(format!(
                "unsupported wire version {}, expected {}",
                self.v, WIRE_VERSION
            )));
        }
        if self.proto != WIRE_PROTOCOL {
            return Err(TssError::InvalidEnvelope(format!(
                "unsupported protocol {}, expected {}",
                self.proto, WIRE_PROTOCOL
            )));
        }
        if self.kind != expected_kind {
            return Err(TssError::InvalidEnvelope(format!(
                "unexpected message kind {:?}, expected {:?}",
                self.kind, expected_kind
            )));
        }
        let expected_hex = hex::encode(expected_session_id);
        if self.session_id.to_ascii_lowercase() != expected_hex {
            return Err(TssError::InvalidEnvelope(format!(
                "sessionId mismatch: got {}, expected {}",
                self.session_id, expected_hex
            )));
        }
        validate_party_index(self.from_party_index)?;
        if let Some(to) = self.to_party_index {
            validate_party_index(to)?;
        }
        if self.is_broadcast && self.to_party_index.is_some() {
            return Err(TssError::InvalidEnvelope(
                "broadcast envelope cannot set toPartyIndex".into(),
            ));
        }
        if !self.is_broadcast && self.to_party_index.is_none() {
            return Err(TssError::InvalidEnvelope(
                "P2P envelope must set toPartyIndex".into(),
            ));
        }
        Ok(())
    }

    /// Decodes the base64 `payloadB64` and deserializes it with `postcard`.
    pub fn decode_payload<T: DeserializeOwned>(&self) -> Result<T, TssError> {
        let bytes = Zeroizing::new(
            BASE64
                .decode(&self.payload_b64)
                .map_err(|e| TssError::Base64(e.to_string()))?,
        );
        let (value, rest) = postcard::take_from_bytes::<T>(bytes.as_slice())
            .map_err(|e| TssError::Deserialization(e.to_string()))?;
        if !rest.is_empty() {
            return Err(TssError::Deserialization(format!(
                "{} trailing bytes in postcard payload",
                rest.len()
            )));
        }
        Ok(value)
    }

    /// Serializes this envelope to a JSON string.
    pub fn to_json_string(&self) -> Result<String, TssError> {
        serde_json::to_string(self).map_err(|e| TssError::Serialization(e.to_string()))
    }

    /// Parses a `WireEnvelope` from a JSON string.
    pub fn from_json_str(json: &str) -> Result<Self, TssError> {
        serde_json::from_str(json).map_err(|e| TssError::Deserialization(e.to_string()))
    }

    /// Encodes this envelope as base64-encoded UTF-8 JSON (transport format for `payloadEncrypted`).
    pub fn to_transport_b64(&self) -> Result<String, TssError> {
        let json = Zeroizing::new(self.to_json_string()?);
        Ok(BASE64.encode(json.as_bytes()))
    }

    /// Decodes a `WireEnvelope` from base64-encoded UTF-8 JSON.
    pub fn from_transport_b64(encoded: &str) -> Result<Self, TssError> {
        let bytes = Zeroizing::new(
            BASE64
                .decode(encoded.trim())
                .map_err(|e| TssError::Base64(e.to_string()))?,
        );
        let json = std::str::from_utf8(bytes.as_slice())
            .map_err(|e| TssError::Deserialization(format!("invalid UTF-8 in envelope: {e}")))?;
        Self::from_json_str(json)
    }
}

/// DKG Round 1 P2P payload (`dkg_1[j]` scalar fragment for party `j + 1`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DkgRound1Payload {
    pub fragment: k256::Scalar,
}

/// DKG Round 2 Broadcast payload (ONLY `partyIndex` + `proofCommitmentHash` + `bipBroadcastPhase2`).
///
/// The `DLogProof` opening is withheld until Round 3 to prevent adaptive/rogue-key bias.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DkgRound2BroadcastPayload {
    pub party_index: u8,
    pub proof_commitment_hash: [u8; 32],
    pub bip_broadcast_phase2: BroadcastDerivationPhase2to4,
}

/// DKG Round 2 P2P payload (`zeroTransmitPhase2`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DkgRound2P2pPayload {
    pub zero_transmit_phase2: TransmitInitZeroSharePhase2to4,
}

/// DKG Round 3 Broadcast payload (`proof` opening + `bipBroadcastPhase3`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DkgRound3BroadcastPayload {
    pub proof: DLogProof<k256::Secp256k1>,
    pub bip_broadcast_phase3: BroadcastDerivationPhase3to4,
}

/// DKG Round 3 P2P payload (`zeroTransmitPhase3` + `mulTransmitPhase3`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DkgRound3P2pPayload {
    pub zero_transmit_phase3: TransmitInitZeroSharePhase3to4,
    pub mul_transmit_phase3: TransmitInitMulPhase3to4<k256::Secp256k1>,
}
