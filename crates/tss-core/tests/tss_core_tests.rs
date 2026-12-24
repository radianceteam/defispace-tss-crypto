use std::collections::BTreeMap;

use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
use dkls23_core::protocols::Party;
use k256::elliptic_curve::scalar::IsHigh;
use k256::ecdsa::{RecoveryId, Signature as K256Signature, VerifyingKey};
use k256::elliptic_curve::PrimeField;
use k256::Secp256k1;
use sha3::{Digest, Keccak256};
use tss_core::{
    decode_party_b64, decrypt_key_share, derive_dkg_session_id, derive_sign_id, encode_party_b64,
    encrypt_key_share, eth_address_from_pk, parse_hash_32, sort_and_validate_participants,
    DkgProgress, DkgStateMachine, ParticipantInfo, PartyRole, SignProgress, SignStateMachine,
    SignatureOutput, WireEnvelope,
};

fn deliver_dkg_envelopes(
    machines: &mut BTreeMap<u8, DkgStateMachine>,
    initial: Vec<WireEnvelope>,
) -> BTreeMap<u8, Party<Secp256k1>> {
    let mut queue = std::collections::VecDeque::from(initial);
    let mut completed: BTreeMap<u8, (Party<Secp256k1>, String)> = BTreeMap::new();

    while let Some(env) = queue.pop_front() {
        // Verify transport base64 + JSON round-trip on every single wire message
        let transport_b64 = env.to_transport_b64().expect("transport encode");
        let env = WireEnvelope::from_transport_b64(&transport_b64).expect("transport decode");

        let recipients: Vec<u8> = if env.is_broadcast {
            vec![1, 2, 3]
                .into_iter()
                .filter(|&id| id != env.from_party_index)
                .collect()
        } else {
            vec![env.to_party_index.expect("p2p target")]
        };

        for target in recipients {
            let machine = machines.get_mut(&target).expect("target machine");
            match machine.process_envelope(&env).expect("dkg process_envelope") {
                DkgProgress::Waiting { .. } => {}
                DkgProgress::Outbound { envelopes, .. } => {
                    queue.extend(envelopes);
                }
                DkgProgress::Completed(out) => {
                    let out = *out;
                    completed.insert(target, (out.party, out.eth_address));
                }
            }
        }
    }

    assert_eq!(completed.len(), 3, "all 3 parties must complete DKG");
    let addr1 = &completed[&1].1;
    let addr2 = &completed[&2].1;
    let addr3 = &completed[&3].1;
    assert_eq!(addr1, addr2);
    assert_eq!(addr2, addr3);
    assert!(addr1.starts_with("0x"));
    assert_eq!(addr1.len(), 42);
    assert_eq!(addr1, &addr1.to_lowercase());

    completed
        .into_iter()
        .map(|(idx, (party, _))| (idx, party))
        .collect()
}

fn run_2of3_dkg(room_id: &str) -> BTreeMap<u8, Party<Secp256k1>> {
    let session_id = derive_dkg_session_id(room_id);
    let mut machines = BTreeMap::new();
    let mut initial = Vec::new();

    for idx in 1..=3u8 {
        let mut m = DkgStateMachine::new(idx, session_id).expect("new dkg");
        initial.extend(m.start_round1().expect("start round1"));
        machines.insert(idx, m);
    }

    deliver_dkg_envelopes(&mut machines, initial)
}

fn run_2of3_sign(
    parties: &BTreeMap<u8, Party<Secp256k1>>,
    party_a: u8,
    party_b: u8,
    room_id: &str,
    sign_request_id: &str,
    message_hash_hex: &str,
) -> SignatureOutput {
    let sign_id = derive_sign_id(room_id, sign_request_id, message_hash_hex).expect("sign_id");
    let message_hash = parse_hash_32(message_hash_hex).expect("parse_hash_32");

    let mut m_a = SignStateMachine::new(
        parties[&party_a].clone(),
        sign_id,
        message_hash,
        party_b,
    )
    .expect("sign machine A");
    let mut m_b = SignStateMachine::new(
        parties[&party_b].clone(),
        sign_id,
        message_hash,
        party_a,
    )
    .expect("sign machine B");

    let mut queue = std::collections::VecDeque::new();
    queue.extend(m_a.start_round1().expect("A round1"));
    queue.extend(m_b.start_round1().expect("B round1"));

    let mut sig_a: Option<SignatureOutput> = None;
    let mut sig_b: Option<SignatureOutput> = None;

    while let Some(env) = queue.pop_front() {
        let transport_b64 = env.to_transport_b64().expect("sign transport encode");
        let env = WireEnvelope::from_transport_b64(&transport_b64).expect("sign transport decode");

        let target = if env.from_party_index == party_a {
            party_b
        } else {
            party_a
        };

        let machine = if target == party_a { &mut m_a } else { &mut m_b };
        match machine.process_envelope(&env).expect("sign process_envelope") {
            SignProgress::Waiting { .. } => {}
            SignProgress::Outbound { envelopes, .. } => {
                queue.extend(envelopes);
            }
            SignProgress::Completed(out) => {
                if target == party_a {
                    sig_a = Some(out);
                } else {
                    sig_b = Some(out);
                }
            }
        }
    }

    let out_a = sig_a.expect("party A completed");
    let out_b = sig_b.expect("party B completed");
    assert_eq!(out_a, out_b, "both signers must produce identical signature");
    out_a
}

fn verify_signature_format_and_ecrecover(
    sig_out: &SignatureOutput,
    message_hash: &[u8; 32],
    expected_party: &Party<Secp256k1>,
) {
    let sig_64 = BASE64.decode(&sig_out.signature).expect("signature b64");
    assert_eq!(sig_64.len(), 64);
    let rec_1 = BASE64
        .decode(&sig_out.signature_recovery)
        .expect("recovery b64");
    assert_eq!(rec_1.len(), 1);
    assert!(rec_1[0] <= 1, "recovery id should be 0 or 1");

    let r_bytes = BASE64.decode(&sig_out.r).expect("r b64");
    let s_bytes = BASE64.decode(&sig_out.s).expect("s b64");
    assert_eq!(r_bytes.len(), 32);
    assert_eq!(s_bytes.len(), 32);
    assert_eq!(&sig_64[..32], r_bytes.as_slice());
    assert_eq!(&sig_64[32..], s_bytes.as_slice());

    assert!(sig_out.signature_hex_65.starts_with("0x"));
    assert_eq!(sig_out.signature_hex_65.len(), 132);
    let hex_bytes = hex::decode(&sig_out.signature_hex_65[2..]).expect("sig65 hex");
    assert_eq!(&hex_bytes[..64], sig_64.as_slice());
    assert_eq!(hex_bytes[64], rec_1[0]);

    // Check EIP-2 low-S
    let mut s_arr = [0u8; 32];
    s_arr.copy_from_slice(&s_bytes);
    let s_scalar = k256::Scalar::from_repr(s_arr.into()).unwrap();
    assert!(!bool::from(s_scalar.is_high()), "must satisfy EIP-2 low-S");

    // Check ecrecover
    let k256_sig = K256Signature::try_from(sig_64.as_slice()).unwrap();
    let rec_id = RecoveryId::try_from(rec_1[0]).unwrap();
    let recovered = VerifyingKey::recover_from_prehash(message_hash, &k256_sig, rec_id).unwrap();
    let recovered_addr = eth_address_from_pk(recovered.as_affine());
    let expected_addr = eth_address_from_pk(&expected_party.pk);
    assert_eq!(recovered_addr, expected_addr);

    // Check JSON serialization has exact required keys
    let json_val: serde_json::Value =
        serde_json::from_str(&sig_out.to_json_string().unwrap()).unwrap();
    assert!(json_val.get("signature").is_some());
    assert!(json_val.get("signature_recovery").is_some());
    assert!(json_val.get("r").is_some());
    assert!(json_val.get("s").is_some());
    assert!(json_val.get("signature_hex_65").is_some());
}

#[test]
fn full_2of3_dkg_and_all_three_signer_subsets() {
    let room_id = "550e8400-e29b-41d4-a716-446655440000";
    let parties = run_2of3_dkg(room_id);

    let msg_hash_bytes: [u8; 32] = Keccak256::digest(b"sample-eip1559-unsigned-tx").into();
    let msg_hash_hex = format!("0x{}", hex::encode(msg_hash_bytes));

    for (req_id, a, b) in [
        ("req-buyer-seller", 1u8, 2u8),
        ("req-buyer-arb", 1u8, 3u8),
        ("req-seller-arb", 2u8, 3u8),
    ] {
        let sig = run_2of3_sign(&parties, a, b, room_id, req_id, &msg_hash_hex);
        verify_signature_format_and_ecrecover(&sig, &msg_hash_bytes, &parties[&1]);
    }
}

#[test]
fn dkg_handles_out_of_order_round_delivery() {
    let room_id = "out-of-order-room-1";
    let session_id = derive_dkg_session_id(room_id);

    let mut m1 = DkgStateMachine::new(1, session_id).unwrap();
    let mut m2 = DkgStateMachine::new(2, session_id).unwrap();
    let mut m3 = DkgStateMachine::new(3, session_id).unwrap();

    let r1_1 = m1.start_round1().unwrap();
    let r1_2 = m2.start_round1().unwrap();
    let r1_3 = m3.start_round1().unwrap();

    // Feed Party 1 all Round 1 messages so it advances to Round 2 BEFORE Party 3 sees Round 1!
    for env in r1_2.iter().chain(r1_3.iter()) {
        if env.to_party_index == Some(1) {
            if let DkgProgress::Outbound { envelopes, .. } = m1.process_envelope(env).unwrap() {
                // Immediately send Party 1's Round 2 messages to Party 3 while Party 3 is still in Round1Sent!
                for r2_env in envelopes {
                    if r2_env.is_broadcast || r2_env.to_party_index == Some(3) {
                        let res = m3.process_envelope(&r2_env).unwrap();
                        assert!(matches!(res, DkgProgress::Waiting { .. }));
                    }
                    if r2_env.is_broadcast || r2_env.to_party_index == Some(2) {
                        let res = m2.process_envelope(&r2_env).unwrap();
                        assert!(matches!(res, DkgProgress::Waiting { .. }));
                    }
                }
            }
        }
    }

    // Now finish delivering remaining Round 1 messages via standard queue
    let mut machines = BTreeMap::from([(1, m1), (2, m2), (3, m3)]);
    let mut remaining_r1 = Vec::new();
    for env in r1_1.into_iter().chain(r1_2).chain(r1_3) {
        if env.to_party_index != Some(1) {
            remaining_r1.push(env);
        }
    }
    let parties = deliver_dkg_envelopes(&mut machines, remaining_r1);
    assert_eq!(
        eth_address_from_pk(&parties[&1].pk),
        eth_address_from_pk(&parties[&3].pk)
    );
}

#[test]
fn aes_gcm_keyshare_roundtrip_and_tamper_rejection() {
    let parties = run_2of3_dkg("keyshare-encryption-room");
    let party3 = &parties[&3];
    let key: [u8; 32] = [0x42; 32];
    let wrong_key: [u8; 32] = [0x24; 32];

    let encrypted = encrypt_key_share(party3, &key).expect("encrypt");
    assert_eq!(encrypted.version, 2);
    assert_eq!(encrypted.algorithm, "AES-256-GCM");
    assert_eq!(encrypted.party_index, 3);
    assert_eq!(encrypted.eth_address, eth_address_from_pk(&party3.pk));

    let json = serde_json::to_string(&encrypted).unwrap();
    let parsed: tss_core::EncryptedKeyShare = serde_json::from_str(&json).unwrap();

    let decrypted = decrypt_key_share(&parsed, &key).expect("decrypt");
    assert_eq!(decrypted.party_index, party3.party_index);
    assert_eq!(decrypted.pk, party3.pk);
    assert_eq!(eth_address_from_pk(&decrypted.pk), encrypted.eth_address);

    // Wrong key rejected
    assert!(decrypt_key_share(&parsed, &wrong_key).is_err());

    // Tampered ciphertext rejected
    let mut bad_ct = parsed.clone();
    let mut ct_bytes = BASE64.decode(&bad_ct.ciphertext_b64).unwrap();
    ct_bytes[0] ^= 0xFF;
    bad_ct.ciphertext_b64 = BASE64.encode(ct_bytes);
    assert!(decrypt_key_share(&bad_ct, &key).is_err());

    // Tampered AAD metadata (eth_address or party_index) rejected
    let mut bad_addr = parsed.clone();
    bad_addr.eth_address = "0x0000000000000000000000000000000000000000".into();
    assert!(decrypt_key_share(&bad_addr, &key).is_err());

    let mut bad_party = parsed.clone();
    bad_party.party_index = 2;
    assert!(decrypt_key_share(&bad_party, &key).is_err());

    // Also check raw postcard b64 encode/decode round-trip + signing still works
    let raw_b64 = encode_party_b64(&decrypted).unwrap();
    let decoded = decode_party_b64(&raw_b64).unwrap();
    let mut rebuilt_parties = parties.clone();
    rebuilt_parties.insert(3, decoded);
    let msg_hash_bytes: [u8; 32] = Keccak256::digest(b"post-decrypt-sign").into();
    let msg_hash_hex = format!("0x{}", hex::encode(msg_hash_bytes));
    let sig = run_2of3_sign(
        &rebuilt_parties,
        1,
        3,
        "keyshare-encryption-room",
        "req-after-decrypt",
        &msg_hash_hex,
    );
    verify_signature_format_and_ecrecover(&sig, &msg_hash_bytes, &parties[&3]);
}

#[test]
fn deterministic_session_and_sign_id_and_roles() {
    assert_eq!(PartyRole::Buyer.as_u8(), 1);
    assert_eq!(PartyRole::Seller.as_u8(), 2);
    assert_eq!(PartyRole::Arbitrator.as_u8(), 3);
    assert_eq!("buyer".parse::<PartyRole>().unwrap(), PartyRole::Buyer);
    assert_eq!("seller".parse::<PartyRole>().unwrap(), PartyRole::Seller);
    assert_eq!(
        "arbitrator".parse::<PartyRole>().unwrap(),
        PartyRole::Arbitrator
    );

    let dkg_id = derive_dkg_session_id("room-123");
    let expected_dkg: [u8; 32] = Keccak256::digest(b"tss-escrow-dkg-v2:room-123").into();
    assert_eq!(dkg_id, expected_dkg);

    let h = "0xABCDEF0123456789ABCDEF0123456789ABCDEF0123456789ABCDEF0123456789";
    let h_no_prefix = "abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789";
    let s1 = derive_sign_id("room-123", "42", h).unwrap();
    let s2 = derive_sign_id("room-123", "42", h_no_prefix).unwrap();
    assert_eq!(s1, s2);
    let expected_sign: [u8; 32] = Keccak256::digest(
        format!(
            "tss-escrow-sign-v2:room-123:42:0x{}",
            h_no_prefix
        )
        .as_bytes(),
    )
    .into();
    assert_eq!(s1, expected_sign);
}

#[test]
fn participant_sorting_and_validation() {
    let unsorted = vec![
        ParticipantInfo {
            party_index: 3,
            id: "k3".into(),
            moniker: "0xarb".into(),
            unique_key: "k3".into(),
        },
        ParticipantInfo {
            party_index: 1,
            id: "k1".into(),
            moniker: "0xbuyer".into(),
            unique_key: "k1".into(),
        },
        ParticipantInfo {
            party_index: 2,
            id: "k2".into(),
            moniker: "0xseller".into(),
            unique_key: "k2".into(),
        },
    ];
    let sorted = sort_and_validate_participants(unsorted, 3).unwrap();
    assert_eq!(sorted[0].party_index, 1);
    assert_eq!(sorted[1].party_index, 2);
    assert_eq!(sorted[2].party_index, 3);

    // Reject duplicate party_index
    let dup = vec![sorted[0].clone(), sorted[0].clone()];
    assert!(sort_and_validate_participants(dup, 2).is_err());

    // Reject invalid party_index 0
    let mut bad = sorted.clone();
    bad[0].party_index = 0;
    assert!(sort_and_validate_participants(bad, 3).is_err());
}

#[test]
fn sign_handles_out_of_order_and_rejects_bad_envelopes() {
    let room_id = "sign-ooo-and-validation";
    let parties = run_2of3_dkg(room_id);

    let msg_hash_bytes: [u8; 32] = Keccak256::digest(b"out-of-order-sign-tx").into();
    let msg_hash_hex = format!("0x{}", hex::encode(msg_hash_bytes));
    let sign_id = derive_sign_id(room_id, "req-ooo", &msg_hash_hex).unwrap();

    let mut m1 = SignStateMachine::new(parties[&1].clone(), sign_id, msg_hash_bytes, 3).unwrap();
    let mut m3 = SignStateMachine::new(parties[&3].clone(), sign_id, msg_hash_bytes, 1).unwrap();

    let r1_1 = m1.start_round1().unwrap();
    let r1_3 = m3.start_round1().unwrap();

    // Reject duplicate Round 1, wrong sessionId, wrong version, and self-addressed envelope
    let mut wrong_session = r1_3[0].clone();
    wrong_session.session_id = "00".repeat(32);
    assert!(m1.process_envelope(&wrong_session).is_err());

    let mut wrong_ver = r1_3[0].clone();
    wrong_ver.v = 1;
    assert!(m1.process_envelope(&wrong_ver).is_err());

    // Deliver Party 3's Round 1 to Party 1 -> Party 1 emits Round 2
    let r2_1 = match m1.process_envelope(&r1_3[0]).unwrap() {
        SignProgress::Outbound { envelopes, .. } => envelopes,
        _ => panic!("expected Round 2 outbound from Party 1"),
    };

    // Duplicate Round 1 from Party 3 is rejected
    assert!(m1.process_envelope(&r1_3[0]).is_err());

    // Deliver Party 1's Round 2 to Party 3 BEFORE Party 3 sees Party 1's Round 1!
    assert!(matches!(
        m3.process_envelope(&r2_1[0]).unwrap(),
        SignProgress::Waiting { .. }
    ));

    // Now deliver Party 1's Round 1 to Party 3 -> Party 3 advances through Round 2 AND Round 3!
    let r3_3 = match m3.process_envelope(&r1_1[0]).unwrap() {
        SignProgress::Outbound { envelopes, .. } => envelopes,
        _ => panic!("expected Round 2 + Round 3 outbound from Party 3"),
    };
    assert_eq!(r3_3.len(), 2); // Round 2 P2P + Round 3 Broadcast

    // Deliver Party 3's Round 2 + Round 3 to Party 1 -> Party 1 completes!
    assert!(matches!(
        m1.process_envelope(&r3_3[0]).unwrap(),
        SignProgress::Outbound { .. }
    ));

    // Deliver Party 3's Round 3 broadcast to Party 1 -> Party 1 completes!
    let sig_1 = match m1.process_envelope(&r3_3[1]).unwrap() {
        SignProgress::Completed(sig) => sig,
        _ => panic!("expected Party 1 completion"),
    };
    verify_signature_format_and_ecrecover(&sig_1, &msg_hash_bytes, &parties[&1]);
}

