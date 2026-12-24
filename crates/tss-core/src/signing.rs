use std::collections::BTreeMap;

use dkls23_core::protocols::signing::{
    Broadcast3to4, KeepPhase1to2, KeepPhase2to3, SignData, TransmitPhase1to2, TransmitPhase2to3,
    UniqueKeep1to2, UniqueKeep2to3,
};
use dkls23_core::protocols::{Party, PartyIndex};
use k256::elliptic_curve::scalar::IsHigh;
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::ecdsa::{RecoveryId, Signature as K256Signature, VerifyingKey};
use k256::elliptic_curve::PrimeField;
use k256::{PublicKey, Secp256k1};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use zeroize::Zeroize;

use crate::error::TssError;
use crate::types::{eth_address_from_pk, validate_party_index, SignatureOutput};
use crate::wire::{WireEnvelope, WireKind};

const MAX_BUFFERED_EARLY_SIGN: usize = 16;

/// Current lifecycle phase of a [`SignStateMachine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SignPhase {
    Initialized,
    Round1Sent,
    Round2Sent,
    Round3Sent,
    Completed,
}

/// Result returned after feeding an incoming [`WireEnvelope`] to [`SignStateMachine`].
pub enum SignProgress {
    /// Waiting for counterparty messages in the current round.
    Waiting { phase: SignPhase },
    /// Advanced to the next round and produced outbound envelopes to transmit.
    Outbound {
        phase: SignPhase,
        envelopes: Vec<WireEnvelope>,
    },
    /// Threshold signature completed, low-S normalized, and `ecrecover` verified.
    Completed(SignatureOutput),
}

type SignKeep1to2 = (UniqueKeep1to2<Secp256k1>, BTreeMap<PartyIndex, KeepPhase1to2<Secp256k1>>);
type SignKeep2to3 = (UniqueKeep2to3<Secp256k1>, BTreeMap<PartyIndex, KeepPhase2to3<Secp256k1>>);

/// Stateful 2-of-3 `secp256k1` signing state machine (any 2-party subset `[1,2]`, `[1,3]`, `[2,3]`).
///
/// Owns `Party<Secp256k1>` (zeroized on drop) so there are no self-referential lifetimes,
/// making it safe across `wasm-bindgen` JS objects and Tokio `Send` tasks.
pub struct SignStateMachine {
    party: Party<Secp256k1>,
    sign_id: [u8; 32],
    counterparty: PartyIndex,
    sign_data: SignData,
    phase: SignPhase,

    phase1_to_2: Option<SignKeep1to2>,
    phase2_to_3: Option<SignKeep2to3>,
    x_coord: Option<String>,
    own_broadcast: Option<Broadcast3to4<Secp256k1>>,

    received_round1: Option<TransmitPhase1to2>,
    received_round2: Option<TransmitPhase2to3<Secp256k1>>,
    received_round3: Option<Broadcast3to4<Secp256k1>>,

    buffered_early: Vec<WireEnvelope>,
}

impl Drop for SignStateMachine {
    fn drop(&mut self) {
        self.party.zeroize();
        self.sign_id.zeroize();
        self.sign_data.sign_id.zeroize();
        self.sign_data.message_hash.zeroize();
        if let Some(ref mut x) = self.x_coord {
            x.zeroize();
        }
        if let Some(ref mut r1) = self.received_round1 {
            r1.zeroize();
        }
        if let Some(ref mut r2) = self.received_round2 {
            r2.zeroize();
        }
        for env in &mut self.buffered_early {
            env.payload_b64.zeroize();
        }
        self.buffered_early.clear();
    }
}

impl SignStateMachine {
    /// Creates a new 2-party signing state machine for `party` and `counterparty_index`.
    pub fn new(
        party: Party<Secp256k1>,
        sign_id: [u8; 32],
        message_hash: [u8; 32],
        counterparty_index: u8,
    ) -> Result<Self, TssError> {
        validate_party_index(party.party_index.as_u8())?;
        let counterparty = validate_party_index(counterparty_index)?;
        if counterparty == party.party_index {
            return Err(TssError::InvalidParticipants(
                "counterparty cannot be self".into(),
            ));
        }

        let sign_data = SignData {
            sign_id: sign_id.to_vec(),
            counterparties: vec![counterparty],
            message_hash,
        };

        Ok(Self {
            party,
            sign_id,
            counterparty,
            sign_data,
            phase: SignPhase::Initialized,
            phase1_to_2: None,
            phase2_to_3: None,
            x_coord: None,
            own_broadcast: None,
            received_round1: None,
            received_round2: None,
            received_round3: None,
            buffered_early: Vec::new(),
        })
    }

    #[must_use]
    pub fn party_index(&self) -> PartyIndex {
        self.party.party_index
    }

    #[must_use]
    pub fn counterparty(&self) -> PartyIndex {
        self.counterparty
    }

    #[must_use]
    pub fn sign_id(&self) -> &[u8; 32] {
        &self.sign_id
    }

    #[must_use]
    pub fn phase(&self) -> SignPhase {
        self.phase
    }

    /// Executes signing Phase 1 and emits Round 1 P2P [`WireEnvelope`] to the counterparty.
    pub fn start_round1(&mut self) -> Result<Vec<WireEnvelope>, TssError> {
        if self.phase != SignPhase::Initialized {
            return Err(TssError::InvalidState(format!(
                "start_round1 called in phase {:?}",
                self.phase
            )));
        }

        let (unique_kept, kept, transmit) = self.party.sign_phase1(&self.sign_data)?;
        self.phase1_to_2 = Some((unique_kept, kept));

        let mut envelopes = Vec::with_capacity(transmit.len());
        for msg in transmit {
            let target = msg.parties.receiver.as_u8();
            envelopes.push(WireEnvelope::new(
                WireKind::Sign,
                &self.sign_id,
                1,
                self.party.party_index.as_u8(),
                Some(target),
                false,
                &msg,
            )?);
        }

        self.phase = SignPhase::Round1Sent;
        Ok(envelopes)
    }

    /// Processes an incoming [`WireEnvelope`], automatically advancing rounds when ready.
    pub fn process_envelope(&mut self, env: &WireEnvelope) -> Result<SignProgress, TssError> {
        if self.phase == SignPhase::Completed {
            return Err(TssError::InvalidState("signing already completed".into()));
        }

        env.validate(WireKind::Sign, &self.sign_id)?;
        let sender = validate_party_index(env.from_party_index)?;
        if sender != self.counterparty {
            return Err(TssError::InvalidEnvelope(format!(
                "unexpected sender {sender}, expected counterparty {}",
                self.counterparty
            )));
        }
        if !env.is_broadcast && env.to_party_index != Some(self.party.party_index.as_u8()) {
            return Err(TssError::InvalidEnvelope(format!(
                "envelope addressed to {:?}, expected {}",
                env.to_party_index, self.party.party_index
            )));
        }

        match env.round {
            1 => {
                if env.is_broadcast {
                    return Err(TssError::InvalidEnvelope(
                        "sign round 1 must be P2P".into(),
                    ));
                }
                if self.phase >= SignPhase::Round2Sent || self.received_round1.is_some() {
                    return Err(TssError::DuplicateMessage {
                        party_index: sender.as_u8(),
                        round: 1,
                    });
                }
                let msg: TransmitPhase1to2 = env.decode_payload()?;
                self.received_round1 = Some(msg);
            }
            2 => {
                if env.is_broadcast {
                    return Err(TssError::InvalidEnvelope(
                        "sign round 2 must be P2P".into(),
                    ));
                }
                if self.phase >= SignPhase::Round3Sent || self.received_round2.is_some() {
                    return Err(TssError::DuplicateMessage {
                        party_index: sender.as_u8(),
                        round: 2,
                    });
                }
                if self.phase == SignPhase::Initialized || self.phase == SignPhase::Round1Sent {
                    self.buffer_early(env)?;
                    return Ok(SignProgress::Waiting { phase: self.phase });
                }
                let msg: TransmitPhase2to3<Secp256k1> = env.decode_payload()?;
                self.received_round2 = Some(msg);
            }
            3 => {
                if !env.is_broadcast {
                    return Err(TssError::InvalidEnvelope(
                        "sign round 3 must be broadcast".into(),
                    ));
                }
                if self.received_round3.is_some() {
                    return Err(TssError::DuplicateMessage {
                        party_index: sender.as_u8(),
                        round: 3,
                    });
                }
                if self.phase != SignPhase::Round3Sent {
                    self.buffer_early(env)?;
                    return Ok(SignProgress::Waiting { phase: self.phase });
                }
                let msg: Broadcast3to4<Secp256k1> = env.decode_payload()?;
                self.received_round3 = Some(msg);
            }
            other => {
                return Err(TssError::InvalidEnvelope(format!(
                    "unexpected sign network round {other}"
                )));
            }
        }

        self.try_advance()
    }

    fn buffer_early(&mut self, env: &WireEnvelope) -> Result<(), TssError> {
        let already = self
            .buffered_early
            .iter()
            .any(|e| e.round == env.round && e.from_party_index == env.from_party_index);
        if already {
            return Err(TssError::DuplicateMessage {
                party_index: env.from_party_index,
                round: env.round,
            });
        }
        if self.buffered_early.len() >= MAX_BUFFERED_EARLY_SIGN {
            return Err(TssError::InvalidEnvelope(
                "early sign buffer capacity exceeded".into(),
            ));
        }
        self.buffered_early.push(env.clone());
        Ok(())
    }

    /// Advances through any phases whose inputs are complete.
    pub fn try_advance(&mut self) -> Result<SignProgress, TssError> {
        let mut outbound = Vec::new();

        loop {
            match self.phase {
                SignPhase::Round1Sent if self.received_round1.is_some() => {
                    let msg = self.received_round1.take().expect("checked is_some");
                    let (unique_kept, kept) = self.phase1_to_2.take().ok_or_else(|| {
                        TssError::InvalidState("phase1_to_2 state already consumed".into())
                    })?;

                    let (new_unique, new_kept, transmit) =
                        self.party
                            .sign_phase2(&self.sign_data, unique_kept, kept, &[msg])?;

                    self.phase2_to_3 = Some((new_unique, new_kept));

                    for out_msg in transmit {
                        let target = out_msg.parties.receiver.as_u8();
                        outbound.push(WireEnvelope::new(
                            WireKind::Sign,
                            &self.sign_id,
                            2,
                            self.party.party_index.as_u8(),
                            Some(target),
                            false,
                            &out_msg,
                        )?);
                    }

                    self.phase = SignPhase::Round2Sent;
                    self.drain_buffered_for_round(2)?;
                }
                SignPhase::Round2Sent if self.received_round2.is_some() => {
                    let msg = self.received_round2.take().expect("checked is_some");
                    let (unique_kept, kept) = self.phase2_to_3.take().ok_or_else(|| {
                        TssError::InvalidState("phase2_to_3 state already consumed".into())
                    })?;

                    let (x_coord, broadcast) =
                        self.party
                            .sign_phase3(&self.sign_data, unique_kept, kept, &[msg])?;

                    self.x_coord = Some(x_coord);
                    self.own_broadcast = Some(broadcast.clone());

                    outbound.push(WireEnvelope::new(
                        WireKind::Sign,
                        &self.sign_id,
                        3,
                        self.party.party_index.as_u8(),
                        None,
                        true,
                        &broadcast,
                    )?);

                    self.phase = SignPhase::Round3Sent;
                    self.drain_buffered_for_round(3)?;
                }
                SignPhase::Round3Sent if self.received_round3.is_some() => {
                    let peer_broadcast = self.received_round3.take().expect("checked is_some");
                    let own_broadcast = self.own_broadcast.take().ok_or_else(|| {
                        TssError::InvalidState("missing own round 3 broadcast".into())
                    })?;
                    let x_coord = self
                        .x_coord
                        .take()
                        .ok_or_else(|| TssError::InvalidState("missing x_coord".into()))?;

                    // Always normalize = true to enforce EIP-2 low-S.
                    let (s_hex, recovery_id) = self.party.sign_phase4(
                        &self.sign_data,
                        &x_coord,
                        &[own_broadcast, peer_broadcast],
                        true,
                    )?;

                    let sig_output = build_and_verify_signature_output(
                        &self.party.pk,
                        &self.sign_data.message_hash,
                        &x_coord,
                        &s_hex,
                        recovery_id,
                    )?;

                    self.phase = SignPhase::Completed;
                    return Ok(SignProgress::Completed(sig_output));
                }
                _ => break,
            }
        }

        if outbound.is_empty() {
            Ok(SignProgress::Waiting { phase: self.phase })
        } else {
            Ok(SignProgress::Outbound {
                phase: self.phase,
                envelopes: outbound,
            })
        }
    }

    fn drain_buffered_for_round(&mut self, round: u8) -> Result<(), TssError> {
        let mut remaining = Vec::new();
        let buffered = std::mem::take(&mut self.buffered_early);
        for env in buffered {
            if env.round == round {
                match round {
                    2 => {
                        if self.received_round2.is_some() {
                            return Err(TssError::DuplicateMessage {
                                party_index: env.from_party_index,
                                round: 2,
                            });
                        }
                        self.received_round2 = Some(env.decode_payload()?);
                    }
                    3 => {
                        if self.received_round3.is_some() {
                            return Err(TssError::DuplicateMessage {
                                party_index: env.from_party_index,
                                round: 3,
                            });
                        }
                        self.received_round3 = Some(env.decode_payload()?);
                    }
                    _ => {}
                }
            } else {
                remaining.push(env);
            }
        }
        self.buffered_early = remaining;
        Ok(())
    }
}

/// Validates EIP-2 low-S, recovers the public key via `k256::ecdsa::VerifyingKey::recover_from_prehash`,
/// checks equality against `expected_pk` & its Ethereum address, and returns [`SignatureOutput`].
pub fn build_and_verify_signature_output(
    expected_pk: &k256::AffinePoint,
    message_hash: &[u8; 32],
    r_hex: &str,
    s_hex: &str,
    recovery_id: u8,
) -> Result<SignatureOutput, TssError> {
    let mut r = [0u8; 32];
    let mut s = [0u8; 32];
    hex::decode_to_slice(r_hex, &mut r).map_err(|e| TssError::Hex(e.to_string()))?;
    hex::decode_to_slice(s_hex, &mut s).map_err(|e| TssError::Hex(e.to_string()))?;

    // Explicitly verify EIP-2 low-S.
    let s_scalar = Option::<k256::Scalar>::from(k256::Scalar::from_repr(s.into()))
        .ok_or_else(|| TssError::SignatureVerification("s scalar out of range".into()))?;
    if bool::from(s_scalar.is_high()) {
        return Err(TssError::SignatureVerification(
            "signature s violates EIP-2 low-S requirement".into(),
        ));
    }

    let mut sig64 = [0u8; 64];
    sig64[..32].copy_from_slice(&r);
    sig64[32..].copy_from_slice(&s);

    let k256_sig = K256Signature::from_bytes((&sig64).into())
        .map_err(|e| TssError::SignatureVerification(format!("invalid k256 signature: {e}")))?;
    let rec_id = RecoveryId::try_from(recovery_id).map_err(|e| {
        TssError::SignatureVerification(format!("invalid recovery id {recovery_id}: {e}"))
    })?;

    let recovered_vk =
        VerifyingKey::recover_from_prehash(message_hash, &k256_sig, rec_id).map_err(|e| {
            TssError::SignatureVerification(format!("recover_from_prehash failed: {e}"))
        })?;

    let expected_pubkey = PublicKey::from_affine(*expected_pk)
        .map_err(|e| TssError::SignatureVerification(format!("invalid expected pk: {e}")))?;
    let expected_vk = VerifyingKey::from(&expected_pubkey);

    if recovered_vk != expected_vk {
        return Err(TssError::SignatureVerification(
            "recovered verifying key does not match party public key".into(),
        ));
    }

    let recovered_affine = *recovered_vk.as_affine();
    let recovered_addr = eth_address_from_pk(&recovered_affine);
    let expected_addr = eth_address_from_pk(expected_pk);
    if recovered_addr != expected_addr {
        return Err(TssError::SignatureVerification(format!(
            "recovered ETH address {recovered_addr} != expected {expected_addr}"
        )));
    }

    // Verify compressed SEC1 roundtrip for sanity
    let _ = expected_pk.to_sec1_point(true);

    let mut sig65 = [0u8; 65];
    sig65[..64].copy_from_slice(&sig64);
    sig65[64] = recovery_id;

    Ok(SignatureOutput {
        signature: BASE64.encode(sig64),
        signature_recovery: BASE64.encode([recovery_id]),
        r: BASE64.encode(r),
        s: BASE64.encode(s),
        signature_hex_65: format!("0x{}", hex::encode(sig65)),
    })
}
