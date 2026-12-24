use std::collections::BTreeMap;

use dkls23_core::protocols::dkg::{
    BroadcastDerivationPhase2to4, BroadcastDerivationPhase3to4, ProofCommitment,
    TransmitInitMulPhase3to4, TransmitInitZeroSharePhase2to4, TransmitInitZeroSharePhase3to4,
};
use dkls23_core::protocols::dkg_session::DkgSession;
use dkls23_core::protocols::PartyIndex;
use dkls23_core::utilities::proofs::DLogProof;
use k256::elliptic_curve::group::GroupEncoding;
use k256::Secp256k1;
use zeroize::Zeroize;

use crate::error::TssError;
use crate::types::{
    escrow_parameters, eth_address_from_pk, eth_checksum_address_from_pk, validate_party_index,
    KeygenOutput, SHARE_COUNT,
};
use crate::wire::{
    DkgRound1Payload, DkgRound2BroadcastPayload, DkgRound2P2pPayload, DkgRound3BroadcastPayload,
    DkgRound3P2pPayload, WireEnvelope, WireKind,
};

const MAX_BUFFERED_EARLY: usize = 64;

/// Current lifecycle phase of a [`DkgStateMachine`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DkgPhase {
    Initialized,
    Round1Sent,
    Round2Sent,
    Round3Sent,
    Completed,
}

/// Result returned after feeding an incoming [`WireEnvelope`] to [`DkgStateMachine`].
pub enum DkgProgress {
    /// Still waiting for more peer messages in the current round.
    Waiting { phase: DkgPhase },
    /// Advanced to the next round and produced outbound envelopes to transmit.
    Outbound {
        phase: DkgPhase,
        envelopes: Vec<WireEnvelope>,
    },
    /// DKG completed and produced the party's key share + Ethereum address.
    Completed(Box<KeygenOutput>),
}

/// Stateful 2-of-3 `secp256k1` DKG driver wrapping `dkls23_core::protocols::dkg_session::DkgSession`.
///
/// Handles out-of-order round delivery across async peers (browser WASM + 24/7 daemon)
/// by buffering early messages and advancing automatically once all peer inputs for
/// a round have arrived.
pub struct DkgStateMachine {
    party_index: PartyIndex,
    session_id: [u8; 32],
    phase: DkgPhase,
    session: Option<DkgSession<Secp256k1>>,

    // Round 1 fragments indexed by sender party (1..=3), including self.
    round1_fragments: BTreeMap<PartyIndex, k256::Scalar>,

    // Round 2 accumulated inputs (including self).
    // Only commitment hashes are exchanged in Round 2; DLogProof openings are withheld until Round 3.
    proof_commitment_hashes: BTreeMap<PartyIndex, [u8; 32]>,
    own_proof_commitment: Option<ProofCommitment<Secp256k1>>,
    bip_phase2: BTreeMap<PartyIndex, BroadcastDerivationPhase2to4>,
    zero_phase2_received: BTreeMap<PartyIndex, TransmitInitZeroSharePhase2to4>,

    // Round 3 accumulated inputs (including self).
    dlog_proofs: BTreeMap<PartyIndex, DLogProof<Secp256k1>>,
    bip_phase3: BTreeMap<PartyIndex, BroadcastDerivationPhase3to4>,
    zero_phase3_received: BTreeMap<PartyIndex, TransmitInitZeroSharePhase3to4>,
    mul_phase3_received: BTreeMap<PartyIndex, TransmitInitMulPhase3to4<Secp256k1>>,

    // Early messages that arrived before local state entered that round.
    buffered_early: Vec<WireEnvelope>,
}

impl Drop for DkgStateMachine {
    fn drop(&mut self) {
        self.session_id.zeroize();
        if let Some(ref mut s) = self.session {
            s.zeroize();
        }
        for frag in self.round1_fragments.values_mut() {
            frag.zeroize();
        }
        self.round1_fragments.clear();
        for z in self.zero_phase3_received.values_mut() {
            z.seed.zeroize();
            z.salt.zeroize();
        }
        self.zero_phase3_received.clear();
        for m in self.mul_phase3_received.values_mut() {
            m.nonce.zeroize();
            m.seed.zeroize();
        }
        self.mul_phase3_received.clear();
        for env in &mut self.buffered_early {
            env.payload_b64.zeroize();
        }
        self.buffered_early.clear();
    }
}

impl DkgStateMachine {
    /// Creates a new 2-of-3 DKG state machine for `party_index` (`1..=3`) and 32-byte `session_id`.
    pub fn new(party_index: u8, session_id: [u8; 32]) -> Result<Self, TssError> {
        let pi = validate_party_index(party_index)?;
        let params = escrow_parameters();
        let session = DkgSession::new(params, pi, session_id.to_vec());

        Ok(Self {
            party_index: pi,
            session_id,
            phase: DkgPhase::Initialized,
            session: Some(session),
            round1_fragments: BTreeMap::new(),
            proof_commitment_hashes: BTreeMap::new(),
            own_proof_commitment: None,
            bip_phase2: BTreeMap::new(),
            zero_phase2_received: BTreeMap::new(),
            dlog_proofs: BTreeMap::new(),
            bip_phase3: BTreeMap::new(),
            zero_phase3_received: BTreeMap::new(),
            mul_phase3_received: BTreeMap::new(),
            buffered_early: Vec::new(),
        })
    }

    #[must_use]
    pub fn party_index(&self) -> PartyIndex {
        self.party_index
    }

    #[must_use]
    pub fn session_id(&self) -> &[u8; 32] {
        &self.session_id
    }

    #[must_use]
    pub fn phase(&self) -> DkgPhase {
        self.phase
    }

    fn peer_indices(&self) -> impl Iterator<Item = PartyIndex> + '_ {
        (1..=SHARE_COUNT)
            .map(|i| PartyIndex::new(i).expect("1..=3 valid"))
            .filter(|&pi| pi != self.party_index)
    }

    /// Executes local Phase 1 and emits Round 1 P2P [`WireEnvelope`]s for the 2 peers.
    pub fn start_round1(&mut self) -> Result<Vec<WireEnvelope>, TssError> {
        if self.phase != DkgPhase::Initialized {
            return Err(TssError::InvalidState(format!(
                "start_round1 called in phase {:?}",
                self.phase
            )));
        }
        let session = self
            .session
            .as_ref()
            .ok_or_else(|| TssError::InvalidState("missing DKG session".into()))?;

        let fragments = session.phase1();
        if fragments.len() != SHARE_COUNT as usize {
            return Err(TssError::InvalidState(format!(
                "expected {} phase1 fragments, got {}",
                SHARE_COUNT,
                fragments.len()
            )));
        }

        let mut envelopes = Vec::with_capacity((SHARE_COUNT - 1) as usize);
        for (j, fragment) in fragments.into_iter().enumerate() {
            let target_idx = u8::try_from(j + 1).expect("1..=3");
            let target_pi = PartyIndex::new(target_idx).expect("1..=3 valid");
            if target_pi == self.party_index {
                self.round1_fragments.insert(self.party_index, fragment);
            } else {
                let payload = DkgRound1Payload { fragment };
                envelopes.push(WireEnvelope::new(
                    WireKind::Keygen,
                    &self.session_id,
                    1,
                    self.party_index.as_u8(),
                    Some(target_idx),
                    false,
                    &payload,
                )?);
            }
        }

        self.phase = DkgPhase::Round1Sent;
        Ok(envelopes)
    }

    /// Processes an incoming [`WireEnvelope`], automatically advancing rounds when ready.
    ///
    /// Note: if `start_round1()` was not yet called, messages are buffered until Round 1 starts.
    /// If Round 2 or Round 3 messages arrive before earlier rounds finish, they are buffered and
    /// drained automatically once the state machine advances.
    pub fn process_envelope(&mut self, env: &WireEnvelope) -> Result<DkgProgress, TssError> {
        if self.phase == DkgPhase::Completed {
            return Err(TssError::InvalidState(
                "DKG already completed".into(),
            ));
        }

        env.validate(WireKind::Keygen, &self.session_id)?;
        let sender = validate_party_index(env.from_party_index)?;
        if sender == self.party_index {
            return Err(TssError::InvalidEnvelope(
                "ignoring/rejecting self-addressed incoming envelope".into(),
            ));
        }
        if !env.is_broadcast && env.to_party_index != Some(self.party_index.as_u8()) {
            return Err(TssError::InvalidEnvelope(format!(
                "envelope addressed to {:?}, expected {}",
                env.to_party_index, self.party_index
            )));
        }

        match env.round {
            1 => {
                if env.is_broadcast {
                    return Err(TssError::InvalidEnvelope(
                        "DKG round 1 messages must be P2P".into(),
                    ));
                }
                if self.round1_fragments.contains_key(&sender) {
                    return Err(TssError::DuplicateMessage {
                        party_index: sender.as_u8(),
                        round: 1,
                    });
                }
                let payload: DkgRound1Payload = env.decode_payload()?;
                self.round1_fragments.insert(sender, payload.fragment);
            }
            2 => {
                if self.phase == DkgPhase::Initialized || self.phase == DkgPhase::Round1Sent {
                    self.buffer_early(env)?;
                    return Ok(DkgProgress::Waiting { phase: self.phase });
                }
                self.ingest_round2(sender, env)?;
            }
            3 => {
                if self.phase != DkgPhase::Round3Sent {
                    self.buffer_early(env)?;
                    return Ok(DkgProgress::Waiting { phase: self.phase });
                }
                self.ingest_round3(sender, env)?;
            }
            other => {
                return Err(TssError::InvalidEnvelope(format!(
                    "unexpected DKG network round {other}"
                )));
            }
        }

        self.try_advance()
    }

    fn buffer_early(&mut self, env: &WireEnvelope) -> Result<(), TssError> {
        let already = self.buffered_early.iter().any(|e| {
            e.round == env.round
                && e.from_party_index == env.from_party_index
                && e.is_broadcast == env.is_broadcast
        });
        if already {
            return Err(TssError::DuplicateMessage {
                party_index: env.from_party_index,
                round: env.round,
            });
        }
        if self.buffered_early.len() >= MAX_BUFFERED_EARLY {
            return Err(TssError::InvalidEnvelope(
                "early DKG buffer capacity exceeded".into(),
            ));
        }
        self.buffered_early.push(env.clone());
        Ok(())
    }

    fn ingest_round2(&mut self, sender: PartyIndex, env: &WireEnvelope) -> Result<(), TssError> {
        if env.is_broadcast {
            if self.proof_commitment_hashes.contains_key(&sender) {
                return Err(TssError::DuplicateMessage {
                    party_index: sender.as_u8(),
                    round: 2,
                });
            }
            let payload: DkgRound2BroadcastPayload = env.decode_payload()?;
            if payload.party_index != sender.as_u8() {
                return Err(TssError::InvalidEnvelope(format!(
                    "proofCommitment party_index {} != sender {}",
                    payload.party_index, sender
                )));
            }
            if payload.bip_broadcast_phase2.sender_index != sender {
                return Err(TssError::InvalidEnvelope(format!(
                    "bipBroadcastPhase2 sender_index {} != sender {}",
                    payload.bip_broadcast_phase2.sender_index, sender
                )));
            }
            self.proof_commitment_hashes
                .insert(sender, payload.proof_commitment_hash);
            self.bip_phase2.insert(sender, payload.bip_broadcast_phase2);
        } else {
            if self.zero_phase2_received.contains_key(&sender) {
                return Err(TssError::DuplicateMessage {
                    party_index: sender.as_u8(),
                    round: 2,
                });
            }
            let payload: DkgRound2P2pPayload = env.decode_payload()?;
            if payload.zero_transmit_phase2.parties.sender != sender
                || payload.zero_transmit_phase2.parties.receiver != self.party_index
            {
                return Err(TssError::InvalidEnvelope(
                    "zeroTransmitPhase2 party mismatch".into(),
                ));
            }
            self.zero_phase2_received
                .insert(sender, payload.zero_transmit_phase2);
        }
        Ok(())
    }

    fn ingest_round3(&mut self, sender: PartyIndex, env: &WireEnvelope) -> Result<(), TssError> {
        if env.is_broadcast {
            if self.bip_phase3.contains_key(&sender) {
                return Err(TssError::DuplicateMessage {
                    party_index: sender.as_u8(),
                    round: 3,
                });
            }
            let payload: DkgRound3BroadcastPayload = env.decode_payload()?;
            if payload.bip_broadcast_phase3.sender_index != sender {
                return Err(TssError::InvalidEnvelope(format!(
                    "bipBroadcastPhase3 sender_index {} != sender {}",
                    payload.bip_broadcast_phase3.sender_index, sender
                )));
            }
            self.dlog_proofs.insert(sender, payload.proof);
            self.bip_phase3.insert(sender, payload.bip_broadcast_phase3);
        } else {
            if self.zero_phase3_received.contains_key(&sender) {
                return Err(TssError::DuplicateMessage {
                    party_index: sender.as_u8(),
                    round: 3,
                });
            }
            let payload: DkgRound3P2pPayload = env.decode_payload()?;
            if payload.zero_transmit_phase3.parties.sender != sender
                || payload.zero_transmit_phase3.parties.receiver != self.party_index
            {
                return Err(TssError::InvalidEnvelope(
                    "zeroTransmitPhase3 party mismatch".into(),
                ));
            }
            if payload.mul_transmit_phase3.parties.sender != sender
                || payload.mul_transmit_phase3.parties.receiver != self.party_index
            {
                return Err(TssError::InvalidEnvelope(
                    "mulTransmitPhase3 party mismatch".into(),
                ));
            }
            self.zero_phase3_received
                .insert(sender, payload.zero_transmit_phase3);
            self.mul_phase3_received
                .insert(sender, payload.mul_transmit_phase3);
        }
        Ok(())
    }

    fn has_all_round2(&self) -> bool {
        self.proof_commitment_hashes.len() == SHARE_COUNT as usize
            && self.bip_phase2.len() == SHARE_COUNT as usize
            && self.zero_phase2_received.len() == (SHARE_COUNT - 1) as usize
    }

    fn has_all_round3(&self) -> bool {
        self.dlog_proofs.len() == SHARE_COUNT as usize
            && self.bip_phase3.len() == SHARE_COUNT as usize
            && self.zero_phase3_received.len() == (SHARE_COUNT - 1) as usize
            && self.mul_phase3_received.len() == (SHARE_COUNT - 1) as usize
    }

    /// Attempts to advance through any phases whose inputs are complete, collecting
    /// all newly emitted outbound envelopes or returning [`DkgProgress::Completed`].
    pub fn try_advance(&mut self) -> Result<DkgProgress, TssError> {
        let mut outbound = Vec::new();

        loop {
            match self.phase {
                DkgPhase::Round1Sent if self.round1_fragments.len() == SHARE_COUNT as usize => {
                    let ordered_fragments: Vec<k256::Scalar> = (1..=SHARE_COUNT)
                        .map(|i| {
                            let pi = PartyIndex::new(i).expect("1..=3 valid");
                            self.round1_fragments[&pi]
                        })
                        .collect();

                    let session = self
                        .session
                        .as_mut()
                        .ok_or_else(|| TssError::InvalidState("missing DKG session".into()))?;

                    let (proof_commitment, zero_transmit, bip_broadcast) =
                        session.phase2(&ordered_fragments)?;

                    self.proof_commitment_hashes
                        .insert(self.party_index, proof_commitment.commitment);
                    self.own_proof_commitment = Some(proof_commitment.clone());
                    self.bip_phase2
                        .insert(self.party_index, bip_broadcast.clone());

                    let bcast_payload = DkgRound2BroadcastPayload {
                        party_index: self.party_index.as_u8(),
                        proof_commitment_hash: proof_commitment.commitment,
                        bip_broadcast_phase2: bip_broadcast,
                    };
                    outbound.push(WireEnvelope::new(
                        WireKind::Keygen,
                        &self.session_id,
                        2,
                        self.party_index.as_u8(),
                        None,
                        true,
                        &bcast_payload,
                    )?);

                    for msg in zero_transmit {
                        let target = msg.parties.receiver.as_u8();
                        let p2p_payload = DkgRound2P2pPayload {
                            zero_transmit_phase2: msg,
                        };
                        outbound.push(WireEnvelope::new(
                            WireKind::Keygen,
                            &self.session_id,
                            2,
                            self.party_index.as_u8(),
                            Some(target),
                            false,
                            &p2p_payload,
                        )?);
                    }

                    self.phase = DkgPhase::Round2Sent;
                    self.drain_buffered_for_round(2)?;
                }
                DkgPhase::Round2Sent if self.has_all_round2() => {
                    let session = self
                        .session
                        .as_mut()
                        .ok_or_else(|| TssError::InvalidState("missing DKG session".into()))?;

                    let (zero_transmit, mul_transmit, bip_broadcast) = session.phase3()?;
                    let own_proof = self
                        .own_proof_commitment
                        .take()
                        .ok_or_else(|| TssError::InvalidState("missing own proof commitment".into()))?
                        .proof;
                    self.dlog_proofs.insert(self.party_index, own_proof.clone());
                    self.bip_phase3
                        .insert(self.party_index, bip_broadcast.clone());

                    let bcast_payload = DkgRound3BroadcastPayload {
                        proof: own_proof,
                        bip_broadcast_phase3: bip_broadcast,
                    };
                    outbound.push(WireEnvelope::new(
                        WireKind::Keygen,
                        &self.session_id,
                        3,
                        self.party_index.as_u8(),
                        None,
                        true,
                        &bcast_payload,
                    )?);

                    let mut zero_by_target: BTreeMap<PartyIndex, TransmitInitZeroSharePhase3to4> =
                        zero_transmit
                            .into_iter()
                            .map(|m| (m.parties.receiver, m))
                            .collect();
                    let mut mul_by_target: BTreeMap<PartyIndex, TransmitInitMulPhase3to4<Secp256k1>> =
                        mul_transmit
                            .into_iter()
                            .map(|m| (m.parties.receiver, m))
                            .collect();

                    let peers: Vec<PartyIndex> = self.peer_indices().collect();
                    for peer in peers {
                        let zero_msg = zero_by_target.remove(&peer).ok_or_else(|| {
                            TssError::InvalidState(format!("missing phase3 zero msg for {peer}"))
                        })?;
                        let mul_msg = mul_by_target.remove(&peer).ok_or_else(|| {
                            TssError::InvalidState(format!("missing phase3 mul msg for {peer}"))
                        })?;
                        let p2p_payload = DkgRound3P2pPayload {
                            zero_transmit_phase3: zero_msg,
                            mul_transmit_phase3: mul_msg,
                        };
                        outbound.push(WireEnvelope::new(
                            WireKind::Keygen,
                            &self.session_id,
                            3,
                            self.party_index.as_u8(),
                            Some(peer.as_u8()),
                            false,
                            &p2p_payload,
                        )?);
                    }

                    self.phase = DkgPhase::Round3Sent;
                    self.drain_buffered_for_round(3)?;
                }
                DkgPhase::Round3Sent if self.has_all_round3() => {
                    let session = self
                        .session
                        .take()
                        .ok_or_else(|| TssError::InvalidState("missing DKG session".into()))?;

                    let mut proofs: Vec<ProofCommitment<Secp256k1>> =
                        Vec::with_capacity(SHARE_COUNT as usize);
                    for i in 1..=SHARE_COUNT {
                        let pi = PartyIndex::new(i).expect("1..=3 valid");
                        let commitment = *self.proof_commitment_hashes.get(&pi).ok_or_else(|| {
                            TssError::InvalidState(format!("missing commitment hash for {pi}"))
                        })?;
                        let proof = self.dlog_proofs.get(&pi).cloned().ok_or_else(|| {
                            TssError::InvalidState(format!("missing DLogProof for {pi}"))
                        })?;
                        proofs.push(ProofCommitment {
                            index: pi,
                            proof,
                            commitment,
                        });
                    }
                    let zero_2: Vec<TransmitInitZeroSharePhase2to4> =
                        self.zero_phase2_received.values().cloned().collect();
                    let zero_3: Vec<TransmitInitZeroSharePhase3to4> =
                        self.zero_phase3_received.values().cloned().collect();
                    let mul_3: Vec<TransmitInitMulPhase3to4<Secp256k1>> =
                        self.mul_phase3_received.values().cloned().collect();

                    let (party, _pkg) = session.phase4(
                        &proofs,
                        &zero_2,
                        &zero_3,
                        &mul_3,
                        &self.bip_phase2,
                        &self.bip_phase3,
                        eth_address_from_pk,
                    )?;

                    let eth_address = eth_address_from_pk(&party.pk);
                    let checksum_address = eth_checksum_address_from_pk(&party.pk);
                    let compressed_pk_hex = hex::encode(party.pk.to_bytes());
                    let party_index = party.party_index;

                    self.phase = DkgPhase::Completed;
                    return Ok(DkgProgress::Completed(Box::new(KeygenOutput {
                        party,
                        party_index,
                        eth_address,
                        checksum_address,
                        compressed_pk_hex,
                    })));
                }
                _ => break,
            }
        }

        if outbound.is_empty() {
            Ok(DkgProgress::Waiting { phase: self.phase })
        } else {
            Ok(DkgProgress::Outbound {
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
                let sender = validate_party_index(env.from_party_index)?;
                match round {
                    2 => self.ingest_round2(sender, &env)?,
                    3 => self.ingest_round3(sender, &env)?,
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
