use std::collections::{BTreeMap, VecDeque};

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use dkls23_core::protocols::Party;
use k256::Secp256k1;
use sha3::{Digest, Keccak256};
use tss_core::{
    build_e2ee_attestation_message, build_e2ee_delegation_message, decrypt_key_share_for_room,
    derive_dkg_session_id_with_nonce, derive_sign_id_with_nonce, encrypt_key_share_for_room,
    eth_address_from_pk, generate_delegate_keypair, open_sealed_wire_envelope,
    seal_wire_envelope, sign_eip191_message, verify_e2ee_session_key_attestation,
    DelegationCert, DkgProgress, DkgRound2BroadcastPayload, DkgRound3BroadcastPayload,
    DkgStateMachine, E2eeSessionKeypair, KeygenOutput, WireEnvelope, WireKind,
};

fn run_dkg(room_id: &str, attempt_nonce: Option<&str>) -> BTreeMap<u8, KeygenOutput> {
    let session_id = derive_dkg_session_id_with_nonce(room_id, attempt_nonce).expect("dkg sid");
    let mut machines = BTreeMap::new();
    let mut queue = VecDeque::new();

    for idx in 1..=3u8 {
        let mut m = DkgStateMachine::new(idx, session_id).expect("new dkg");
        queue.extend(m.start_round1().expect("start round1"));
        machines.insert(idx, m);
    }

    let mut outputs = BTreeMap::new();
    while let Some(env) = queue.pop_front() {
        let targets: Vec<u8> = if env.is_broadcast {
            vec![1, 2, 3]
                .into_iter()
                .filter(|&i| i != env.from_party_index)
                .collect()
        } else {
            vec![env.to_party_index.expect("p2p target")]
        };
        for target in targets {
            match machines
                .get_mut(&target)
                .unwrap()
                .process_envelope(&env)
                .unwrap()
            {
                DkgProgress::Waiting { .. } => {}
                DkgProgress::Outbound { envelopes, .. } => queue.extend(envelopes),
                DkgProgress::Completed(out) => {
                    outputs.insert(target, *out);
                }
            }
        }
    }
    assert_eq!(outputs.len(), 3);
    outputs
}

fn priv_to_wallet(privkey: &[u8; 32]) -> String {
    let sk = tss_core::k256::ecdsa::SigningKey::from_slice(privkey).unwrap();
    let vk = tss_core::k256::ecdsa::VerifyingKey::from(&sk);
    eth_address_from_pk(vk.as_affine())
}

// ============================================================================
// C-01: P2P E2EE (SealedWireEnvelope tamper, wrong AAD, wrong X25519, forged EIP-191/Delegation)
// ============================================================================

#[test]
fn c01_sealed_envelope_rejects_ciphertext_tamper_wrong_aad_and_wrong_recipient() {
    let room_id = "101";
    let session_id = derive_dkg_session_id_with_nonce(room_id, Some("nonce-a")).unwrap();

    let mut m1 = DkgStateMachine::new(1, session_id).unwrap();
    let r1 = m1.start_round1().unwrap();
    let p2p_for_2 = r1
        .iter()
        .find(|e| e.to_party_index == Some(2))
        .expect("p2p envelope for party 2")
        .clone();

    let kp1 = E2eeSessionKeypair::generate().unwrap();
    let kp2 = E2eeSessionKeypair::generate().unwrap();
    let kp3 = E2eeSessionKeypair::generate().unwrap();

    let sealed = seal_wire_envelope(room_id, &p2p_for_2, 2, kp1.secret_key(), kp2.public_key())
        .expect("seal succeeds");

    // Sanity check: valid recipient + matching AAD decrypts cleanly
    let opened = open_sealed_wire_envelope(
        &sealed,
        WireKind::Keygen,
        room_id,
        &session_id,
        2,
        kp2.secret_key(),
        kp1.public_key(),
    )
    .expect("valid open succeeds");
    assert_eq!(opened, p2p_for_2);

    // 1. Ciphertext bit-flip tamper rejected
    let mut ct_tampered = sealed.clone();
    let mut ct_bytes = BASE64.decode(&ct_tampered.ciphertext_b64).unwrap();
    ct_bytes[0] ^= 0x01;
    ct_tampered.ciphertext_b64 = BASE64.encode(ct_bytes);
    assert!(open_sealed_wire_envelope(
        &ct_tampered,
        WireKind::Keygen,
        room_id,
        &session_id,
        2,
        kp2.secret_key(),
        kp1.public_key(),
    )
    .is_err());

    // 2. Wrong recipient X25519 key (Party 3 tries to open Party 2's envelope) rejected
    assert!(open_sealed_wire_envelope(
        &sealed,
        WireKind::Keygen,
        room_id,
        &session_id,
        2,
        kp3.secret_key(),
        kp1.public_key(),
    )
    .is_err());
    assert!(open_sealed_wire_envelope(
        &sealed,
        WireKind::Keygen,
        room_id,
        &session_id,
        3,
        kp3.secret_key(),
        kp1.public_key(),
    )
    .is_err());

    // 3. Wrong sender X25519 public key rejected
    assert!(open_sealed_wire_envelope(
        &sealed,
        WireKind::Keygen,
        room_id,
        &session_id,
        2,
        kp2.secret_key(),
        kp3.public_key(),
    )
    .is_err());

    // 4. Wrong AAD parameters: room_id, session_id, round, from_party_index, to_party_index
    let other_sid = derive_dkg_session_id_with_nonce(room_id, Some("nonce-b")).unwrap();
    assert!(open_sealed_wire_envelope(
        &sealed,
        WireKind::Keygen,
        "999",
        &session_id,
        2,
        kp2.secret_key(),
        kp1.public_key(),
    )
    .is_err());
    assert!(open_sealed_wire_envelope(
        &sealed,
        WireKind::Keygen,
        room_id,
        &other_sid,
        2,
        kp2.secret_key(),
        kp1.public_key(),
    )
    .is_err());

    // Even if outer metadata is rewritten to match the verifier's expectation, AAD mismatch fails GCM auth
    let mut forged_room = sealed.clone();
    forged_room.room_id = "999".to_string();
    assert!(open_sealed_wire_envelope(
        &forged_room,
        WireKind::Keygen,
        "999",
        &session_id,
        2,
        kp2.secret_key(),
        kp1.public_key(),
    )
    .is_err());

    let mut forged_round = sealed.clone();
    forged_round.round = 2;
    assert!(open_sealed_wire_envelope(
        &forged_round,
        WireKind::Keygen,
        room_id,
        &session_id,
        2,
        kp2.secret_key(),
        kp1.public_key(),
    )
    .is_err());

    let mut forged_from = sealed.clone();
    forged_from.from_party_index = 3;
    assert!(open_sealed_wire_envelope(
        &forged_from,
        WireKind::Keygen,
        room_id,
        &session_id,
        2,
        kp2.secret_key(),
        kp1.public_key(),
    )
    .is_err());

    let mut forged_to = sealed.clone();
    forged_to.to_party_index = 3;
    assert!(open_sealed_wire_envelope(
        &forged_to,
        WireKind::Keygen,
        room_id,
        &session_id,
        3,
        kp2.secret_key(),
        kp1.public_key(),
    )
    .is_err());

    // 5. All-zero X25519 public key rejected as non-contributory
    let zero_pk = tss_core::x25519_dalek::PublicKey::from([0u8; 32]);
    assert!(seal_wire_envelope(room_id, &p2p_for_2, 2, kp1.secret_key(), &zero_pk).is_err());
    assert!(tss_core::parse_x25519_pubkey_hex(&"00".repeat(32)).is_err());
}

#[test]
fn c01_eip191_attestation_and_delegation_cert_rejects_forgeries() {
    let room_id = "202";
    let session_id = derive_dkg_session_id_with_nonce(room_id, Some("attempt-1")).unwrap();
    let sid_hex = hex::encode(session_id);

    let wallet_priv = [0x11u8; 32];
    let attacker_priv = [0x99u8; 32];
    let expected_wallet = priv_to_wallet(&wallet_priv);

    let kp = E2eeSessionKeypair::generate().unwrap();
    let pk_hex = kp.public_key_hex();
    let attest_msg = build_e2ee_attestation_message(room_id, &sid_hex, 1, &pk_hex);

    // Direct EIP-191 attestation: valid succeeds, attacker signature / wrong party / wrong room fail
    let valid_sig = sign_eip191_message(&wallet_priv, &attest_msg).unwrap();
    verify_e2ee_session_key_attestation(
        room_id,
        &sid_hex,
        1,
        &expected_wallet,
        &pk_hex,
        &valid_sig,
        None,
        1_700_000_000,
    )
    .expect("valid direct EIP-191 attestation succeeds");

    let forged_sig = sign_eip191_message(&attacker_priv, &attest_msg).unwrap();
    assert!(verify_e2ee_session_key_attestation(
        room_id,
        &sid_hex,
        1,
        &expected_wallet,
        &pk_hex,
        &forged_sig,
        None,
        1_700_000_000,
    )
    .is_err());

    // Wrong party index rejected
    assert!(verify_e2ee_session_key_attestation(
        room_id,
        &sid_hex,
        2,
        &expected_wallet,
        &pk_hex,
        &valid_sig,
        None,
        1_700_000_000,
    )
    .is_err());

    // Wrong room rejected
    assert!(verify_e2ee_session_key_attestation(
        "203",
        &sid_hex,
        1,
        &expected_wallet,
        &pk_hex,
        &valid_sig,
        None,
        1_700_000_000,
    )
    .is_err());

    // DelegationCert tests
    let (del_sk, del_pk_hex) = generate_delegate_keypair().unwrap();
    let (other_del_sk, _) = generate_delegate_keypair().unwrap();
    let exp_iso = "2030-01-01T00:00:00Z";
    let del_msg = build_e2ee_delegation_message(&expected_wallet, &del_pk_hex, exp_iso);
    let wallet_del_sig = sign_eip191_message(&wallet_priv, &del_msg).unwrap();
    let attacker_del_sig = sign_eip191_message(&attacker_priv, &del_msg).unwrap();
    let session_sig = sign_eip191_message(&del_sk, &attest_msg).unwrap();
    let wrong_session_sig = sign_eip191_message(&other_del_sk, &attest_msg).unwrap();

    let valid_cert = DelegationCert {
        wallet: expected_wallet.clone(),
        delegate: del_pk_hex.clone(),
        exp: exp_iso.to_string(),
        wallet_eip191_sig: wallet_del_sig.clone(),
        session_sig: Some(session_sig.clone()),
    };
    // 2030-01-01T00:00:00Z == 1_893_456_000; test 1h before expiry (within 24h max TTL)
    let valid_now = 1_893_456_000 - 3_600;
    verify_e2ee_session_key_attestation(
        room_id,
        &sid_hex,
        1,
        &expected_wallet,
        &pk_hex,
        &session_sig,
        Some(&valid_cert),
        valid_now,
    )
    .expect("valid delegated attestation succeeds");

    // Expired delegation cert rejected (now >= exp)
    assert!(verify_e2ee_session_key_attestation(
        room_id,
        &sid_hex,
        1,
        &expected_wallet,
        &pk_hex,
        &session_sig,
        Some(&valid_cert),
        2_000_000_000,
    )
    .is_err());

    // Forged wallet signature on delegation cert rejected
    let mut forged_wallet_cert = valid_cert.clone();
    forged_wallet_cert.wallet_eip191_sig = attacker_del_sig;
    assert!(verify_e2ee_session_key_attestation(
        room_id,
        &sid_hex,
        1,
        &expected_wallet,
        &pk_hex,
        &session_sig,
        Some(&forged_wallet_cert),
        valid_now,
    )
    .is_err());

    // Session signature from non-certified delegate key rejected
    let mut wrong_session_cert = valid_cert.clone();
    wrong_session_cert.session_sig = Some(wrong_session_sig.clone());
    assert!(verify_e2ee_session_key_attestation(
        room_id,
        &sid_hex,
        1,
        &expected_wallet,
        &pk_hex,
        &wrong_session_sig,
        Some(&wrong_session_cert),
        valid_now,
    )
    .is_err());
}

// ============================================================================
// H-02: EncryptedKeyShare AAD binding (cross-room & session transplant rejected)
// ============================================================================

#[test]
fn h02_cross_room_and_session_share_transplant_rejected() {
    let outputs_a = run_dkg("room-A", Some("nonce-a"));
    let party3_a: &Party<Secp256k1> = &outputs_a[&3].party;
    let master_key = [0x5Au8; 32];

    let encrypted_a = encrypt_key_share_for_room(party3_a, &master_key, "room-A")
        .expect("encrypt v3 room-bound");
    assert_eq!(encrypted_a.version, 3);
    assert_eq!(encrypted_a.room_id, "room-A");

    let expected_sid_a: [u8; 32] = party3_a.session_id.as_slice().try_into().unwrap();
    let decrypted_a =
        decrypt_key_share_for_room(&encrypted_a, &master_key, "room-A", Some(&expected_sid_a))
            .expect("decrypt for room-A succeeds");
    assert_eq!(decrypted_a.pk, party3_a.pk);

    // 1. Cross-room transplant: decrypt room-A share expecting room-B -> fails closed
    assert!(decrypt_key_share_for_room(&encrypted_a, &master_key, "room-B", None).is_err());

    // 2. Even if an attacker mutates envelope.room_id to "room-B", AAD check fails closed
    let mut transplanted = encrypted_a.clone();
    transplanted.room_id = "room-B".to_string();
    assert!(decrypt_key_share_for_room(&transplanted, &master_key, "room-B", None).is_err());

    // 3. Mismatched expected DKG session_id fails closed
    let wrong_sid = [0xBBu8; 32];
    assert!(
        decrypt_key_share_for_room(&encrypted_a, &master_key, "room-A", Some(&wrong_sid)).is_err()
    );

    // 4. Mutated dkg_session_id_hex fails AAD check
    let mut tampered_sid_meta = encrypted_a.clone();
    tampered_sid_meta.dkg_session_id_hex = "bb".repeat(32);
    assert!(decrypt_key_share_for_room(&tampered_sid_meta, &master_key, "room-A", None).is_err());
}

// ============================================================================
// MED: Round-2 DLogProof withheld until Round 3
// ============================================================================

#[test]
fn med_dkg_round2_withholds_dlog_proof_until_round3() {
    let session_id = derive_dkg_session_id_with_nonce("round2-commit-check", None).unwrap();
    let mut m1 = DkgStateMachine::new(1, session_id).unwrap();
    let mut m2 = DkgStateMachine::new(2, session_id).unwrap();
    let mut m3 = DkgStateMachine::new(3, session_id).unwrap();

    let r1_1 = m1.start_round1().unwrap();
    let r1_2 = m2.start_round1().unwrap();
    let r1_3 = m3.start_round1().unwrap();

    // Feed Party 1 all Round 1 messages to produce Round 2 envelopes
    let mut r2_from_1 = Vec::new();
    for env in r1_2.iter().chain(r1_3.iter()) {
        if env.to_party_index == Some(1) {
            if let DkgProgress::Outbound { envelopes, .. } = m1.process_envelope(env).unwrap() {
                r2_from_1.extend(envelopes);
            }
        }
    }
    let r2_bcast = r2_from_1
        .iter()
        .find(|e| e.round == 2 && e.is_broadcast)
        .expect("Round 2 broadcast envelope");

    // Round 2 broadcast MUST decode as DkgRound2BroadcastPayload (commitment hash only)
    let r2_payload: DkgRound2BroadcastPayload = r2_bcast
        .decode_payload()
        .expect("Round 2 broadcast decodes as commitment payload");
    assert_eq!(r2_payload.party_index, 1);
    assert_ne!(r2_payload.proof_commitment_hash, [0u8; 32]);

    // Round 2 broadcast MUST NOT contain/decode as DkgRound3BroadcastPayload (no DLogProof yet)
    assert!(
        r2_bcast.decode_payload::<DkgRound3BroadcastPayload>().is_err(),
        "Round 2 broadcast must NOT contain DLogProof opening"
    );

    // Advance all parties through Round 2 to verify Round 3 carries DLogProof opening
    let mut r2_from_2 = Vec::new();
    for env in r1_1.iter().chain(r1_3.iter()) {
        if env.to_party_index == Some(2) {
            if let DkgProgress::Outbound { envelopes, .. } = m2.process_envelope(env).unwrap() {
                r2_from_2.extend(envelopes);
            }
        }
    }
    let mut r2_from_3 = Vec::new();
    for env in r1_1.iter().chain(r1_2.iter()) {
        if env.to_party_index == Some(3) {
            if let DkgProgress::Outbound { envelopes, .. } = m3.process_envelope(env).unwrap() {
                r2_from_3.extend(envelopes);
            }
        }
    }

    let mut r3_from_1 = Vec::new();
    for env in r2_from_2.iter().chain(r2_from_3.iter()) {
        if env.is_broadcast || env.to_party_index == Some(1) {
            if let DkgProgress::Outbound { envelopes, .. } = m1.process_envelope(env).unwrap() {
                r3_from_1.extend(envelopes);
            }
        }
    }
    let r3_bcast = r3_from_1
        .iter()
        .find(|e| e.round == 3 && e.is_broadcast)
        .expect("Round 3 broadcast envelope");
    let r3_payload: DkgRound3BroadcastPayload = r3_bcast
        .decode_payload()
        .expect("Round 3 broadcast carries DLogProof opening");
    assert_eq!(r3_payload.bip_broadcast_phase3.sender_index.as_u8(), 1);
}

// ============================================================================
// Opus M5: attempt_nonce domain separation & length-prefixed collision resistance
// ============================================================================

#[test]
fn opus_m5_attempt_nonce_prevents_reuse_and_boundary_collisions() {
    let dkg_a = derive_dkg_session_id_with_nonce("10", Some("nonce-1")).unwrap();
    let dkg_b = derive_dkg_session_id_with_nonce("10", Some("nonce-2")).unwrap();
    let dkg_none = derive_dkg_session_id_with_nonce("10", None).unwrap();
    assert_ne!(dkg_a, dkg_b);
    assert_ne!(dkg_a, dkg_none);

    // Length-prefixing prevents concatenation boundary collisions:
    // ("12", "34") vs ("123", "4")
    let dkg_split_1 = derive_dkg_session_id_with_nonce("12", Some("34")).unwrap();
    let dkg_split_2 = derive_dkg_session_id_with_nonce("123", Some("4")).unwrap();
    assert_ne!(dkg_split_1, dkg_split_2);

    let msg_hash = format!("0x{}", hex::encode(Keccak256::digest(b"tx")));
    let sign_a = derive_sign_id_with_nonce("10", "5", Some("nonce-1"), &msg_hash).unwrap();
    let sign_b = derive_sign_id_with_nonce("10", "5", Some("nonce-2"), &msg_hash).unwrap();
    let sign_none = derive_sign_id_with_nonce("10", "5", None, &msg_hash).unwrap();
    assert_ne!(sign_a, sign_b);
    assert_ne!(sign_a, sign_none);

    let sign_split_1 = derive_sign_id_with_nonce("12", "34", Some("56"), &msg_hash).unwrap();
    let sign_split_2 = derive_sign_id_with_nonce("123", "45", Some("6"), &msg_hash).unwrap();
    assert_ne!(sign_split_1, sign_split_2);

    // Unsafe characters in room_id / sign_request_id / attempt_nonce rejected
    assert!(derive_dkg_session_id_with_nonce("../etc", Some("a")).is_err());
    assert!(derive_dkg_session_id_with_nonce("10", Some("a/b")).is_err());
    assert!(derive_sign_id_with_nonce("10", "5%2F6", Some("a"), &msg_hash).is_err());
    assert!(derive_sign_id_with_nonce("10", "5", Some("bad nonce"), &msg_hash).is_err());
}

// ============================================================================
// Zeroization & Debug Redaction
// ============================================================================

#[test]
fn debug_output_redacts_secret_share_and_envelope_payloads() {
    let outputs = run_dkg("debug-redaction-room", Some("dbg-1"));
    let out3 = &outputs[&3];
    let master_key = [0xAAu8; 32];
    let enc = encrypt_key_share_for_room(&out3.party, &master_key, "debug-redaction-room").unwrap();

    let out_dbg = format!("{out3:?}");
    let poly_hex = hex::encode(out3.party.poly_point.to_bytes());
    assert!(
        !out_dbg.contains(&poly_hex),
        "KeygenOutput Debug must redact poly_point secret"
    );
    assert!(
        !out_dbg.contains("poly_point"),
        "KeygenOutput Debug must not expose Party fields"
    );

    let enc_dbg = format!("{enc:?}");
    assert!(
        !enc_dbg.contains(&enc.ciphertext_b64),
        "EncryptedKeyShare Debug must redact ciphertext_b64"
    );
    assert!(
        !enc_dbg.contains(&enc.nonce_b64),
        "EncryptedKeyShare Debug must redact nonce_b64"
    );

    let session_id = derive_dkg_session_id_with_nonce("debug-redaction-room", Some("dbg-1")).unwrap();
    let mut m1 = DkgStateMachine::new(1, session_id).unwrap();
    let env: WireEnvelope = m1.start_round1().unwrap().into_iter().next().unwrap();
    let env_dbg = format!("{env:?}");
    assert!(
        !env_dbg.contains(&env.payload_b64),
        "WireEnvelope Debug must redact payload_b64"
    );

    let kp1 = E2eeSessionKeypair::generate().unwrap();
    let kp2 = E2eeSessionKeypair::generate().unwrap();
    let target_pi = env.to_party_index.unwrap();
    let sealed = seal_wire_envelope(
        "debug-redaction-room",
        &env,
        target_pi,
        kp1.secret_key(),
        kp2.public_key(),
    )
    .unwrap();
    let sealed_dbg = format!("{sealed:?}");
    assert!(
        !sealed_dbg.contains(&sealed.ciphertext_b64),
        "SealedWireEnvelope Debug must redact ciphertext_b64"
    );
    assert!(
        !sealed_dbg.contains(&sealed.nonce_b64),
        "SealedWireEnvelope Debug must redact nonce_b64"
    );
}

// ============================================================================
// S1-F08: DelegationCert > 24h (86_400s) TTL rejected
// ============================================================================

#[test]
fn s1_f08_delegation_cert_rejects_ttl_over_24h() {
    let room_id = "808";
    let session_id = derive_dkg_session_id_with_nonce(room_id, Some("ttl-check")).unwrap();
    let sid_hex = hex::encode(session_id);

    let wallet_priv = [0x31u8; 32];
    let expected_wallet = priv_to_wallet(&wallet_priv);
    let kp = E2eeSessionKeypair::generate().unwrap();
    let pk_hex = kp.public_key_hex();
    let attest_msg = build_e2ee_attestation_message(room_id, &sid_hex, 1, &pk_hex);

    let (del_sk, del_pk_hex) = generate_delegate_keypair().unwrap();
    // 2030-01-01T00:00:00Z == 1_893_456_000
    let exp_iso = "2030-01-01T00:00:00Z";
    let exp_secs = tss_core::parse_iso8601_utc_unix_secs(exp_iso).unwrap();
    let del_msg = build_e2ee_delegation_message(&expected_wallet, &del_pk_hex, exp_iso);
    let wallet_del_sig = sign_eip191_message(&wallet_priv, &del_msg).unwrap();
    let session_sig = sign_eip191_message(&del_sk, &attest_msg).unwrap();

    let cert = DelegationCert {
        wallet: expected_wallet.clone(),
        delegate: del_pk_hex,
        exp: exp_iso.to_string(),
        wallet_eip191_sig: wallet_del_sig,
        session_sig: Some(session_sig.clone()),
    };

    // Exact 24h TTL (exp_secs - now == 86_400) is accepted
    verify_e2ee_session_key_attestation(
        room_id,
        &sid_hex,
        1,
        &expected_wallet,
        &pk_hex,
        &session_sig,
        Some(&cert),
        exp_secs - 86_400,
    )
    .expect("exact 24h TTL must be accepted");

    // 24h + 1s TTL (exp_secs - now == 86_401) is rejected
    let err = verify_e2ee_session_key_attestation(
        room_id,
        &sid_hex,
        1,
        &expected_wallet,
        &pk_hex,
        &session_sig,
        Some(&cert),
        exp_secs - 86_401,
    )
    .expect_err("TTL > 86_400s must be rejected");
    assert!(
        err.to_string().contains("24h"),
        "expected >24h TTL error message, got: {err}"
    );
}
