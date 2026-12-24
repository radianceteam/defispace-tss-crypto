use k256::elliptic_curve::PrimeField;
use k256::Secp256k1;
use sha3::{Digest, Keccak256};
use tss_core::{
    build_and_verify_signature_output, derive_dkg_session_id, derive_sign_id, parse_hash_32,
    sort_and_validate_participants, DkgStateMachine, ParticipantInfo, SignProgress,
    SignStateMachine, WireKind,
};

fn run_dkg(room_id: &str) -> std::collections::BTreeMap<u8, dkls23_core::protocols::Party<Secp256k1>> {
    let session_id = derive_dkg_session_id(room_id);
    let mut machines = std::collections::BTreeMap::new();
    let mut queue = std::collections::VecDeque::new();

    for idx in 1..=3u8 {
        let mut m = DkgStateMachine::new(idx, session_id).expect("new dkg");
        queue.extend(m.start_round1().expect("start round1"));
        machines.insert(idx, m);
    }

    let mut parties = std::collections::BTreeMap::new();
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
            match machines.get_mut(&target).unwrap().process_envelope(&env).unwrap() {
                tss_core::DkgProgress::Waiting { .. } => {}
                tss_core::DkgProgress::Outbound { envelopes, .. } => queue.extend(envelopes),
                tss_core::DkgProgress::Completed(out) => {
                    parties.insert(target, out.party);
                }
            }
        }
    }
    parties
}

#[test]
fn rejects_invalid_party_indices_and_signer_subsets() {
    let session_id = derive_dkg_session_id("bad-party-room");
    assert!(DkgStateMachine::new(0, session_id).is_err());
    assert!(DkgStateMachine::new(4, session_id).is_err());

    let parties = run_dkg("bad-subset-room");
    let msg_hash: [u8; 32] = Keccak256::digest(b"subset-check").into();
    let sign_id = derive_sign_id("bad-subset-room", "req-1", &format!("0x{}", hex::encode(msg_hash))).unwrap();

    // [1, 1] self-counterparty rejected
    assert!(SignStateMachine::new(parties[&1].clone(), sign_id, msg_hash, 1).is_err());
    // Out-of-range counterparty 0 or 4 rejected
    assert!(SignStateMachine::new(parties[&1].clone(), sign_id, msg_hash, 0).is_err());
    assert!(SignStateMachine::new(parties[&1].clone(), sign_id, msg_hash, 4).is_err());

    // [1, 1] and [1, 2, 3] rejected by sort_and_validate_participants(expected_len = 2)
    let p1 = ParticipantInfo {
        party_index: 1,
        id: "k1".into(),
        moniker: "0x1".into(),
        unique_key: "k1".into(),
    };
    let p2 = ParticipantInfo {
        party_index: 2,
        id: "k2".into(),
        moniker: "0x2".into(),
        unique_key: "k2".into(),
    };
    let p3 = ParticipantInfo {
        party_index: 3,
        id: "k3".into(),
        moniker: "0x3".into(),
        unique_key: "k3".into(),
    };
    assert!(sort_and_validate_participants(vec![p1.clone(), p1.clone()], 2).is_err());
    assert!(sort_and_validate_participants(vec![p1, p2, p3], 2).is_err());
}

#[test]
fn rejects_malformed_wire_envelopes_and_high_s_tampering() {
    let parties = run_dkg("wire-and-high-s-room");
    let msg_hash: [u8; 32] = Keccak256::digest(b"wire-tamper-msg").into();
    let msg_hex = format!("0x{}", hex::encode(msg_hash));
    let sign_id = derive_sign_id("wire-and-high-s-room", "req-tamper", &msg_hex).unwrap();

    let mut m1 = SignStateMachine::new(parties[&1].clone(), sign_id, msg_hash, 2).unwrap();
    let mut m2 = SignStateMachine::new(parties[&2].clone(), sign_id, msg_hash, 1).unwrap();
    let r1_1 = m1.start_round1().unwrap();
    let r1_2 = m2.start_round1().unwrap();

    let base_env = &r1_2[0];

    // Wrong version
    let mut bad_v = base_env.clone();
    bad_v.v = 99;
    assert!(m1.process_envelope(&bad_v).is_err());

    // Wrong proto
    let mut bad_proto = base_env.clone();
    bad_proto.proto = "legacy-gg20".into();
    assert!(m1.process_envelope(&bad_proto).is_err());

    // Wrong kind
    let mut bad_kind = base_env.clone();
    bad_kind.kind = WireKind::Keygen;
    assert!(m1.process_envelope(&bad_kind).is_err());

    // Mismatched sessionId
    let mut bad_sid = base_env.clone();
    bad_sid.session_id = "ff".repeat(32);
    assert!(m1.process_envelope(&bad_sid).is_err());

    // Wrong from_party_index (3 instead of counterparty 2)
    let mut bad_from = base_env.clone();
    bad_from.from_party_index = 3;
    assert!(m1.process_envelope(&bad_from).is_err());

    // Wrong to_party_index (3 instead of 1)
    let mut bad_to = base_env.clone();
    bad_to.to_party_index = Some(3);
    assert!(m1.process_envelope(&bad_to).is_err());

    // Broadcast flag set on Round 1 P2P
    let mut bad_bcast = base_env.clone();
    bad_bcast.is_broadcast = true;
    bad_bcast.to_party_index = None;
    assert!(m1.process_envelope(&bad_bcast).is_err());

    // Complete valid signing to obtain a real (r, s, v)
    let mut q = std::collections::VecDeque::from([r1_1[0].clone(), r1_2[0].clone()]);
    let mut sig_out = None;
    while let Some(env) = q.pop_front() {
        let target = if env.from_party_index == 1 { 2 } else { 1 };
        let m = if target == 1 { &mut m1 } else { &mut m2 };
        match m.process_envelope(&env).unwrap() {
            SignProgress::Waiting { .. } => {}
            SignProgress::Outbound { envelopes, .. } => q.extend(envelopes),
            SignProgress::Completed(s) => sig_out = Some(s),
        }
    }
    let sig_out = sig_out.expect("valid signature");

    // Extract r, s, v and construct malleable high-S (s' = -s mod n, v' = v ^ 1)
    use base64::{engine::general_purpose::STANDARD as BASE64, Engine as _};
    let r_bytes = BASE64.decode(&sig_out.r).unwrap();
    let s_bytes = BASE64.decode(&sig_out.s).unwrap();
    let v_byte = BASE64.decode(&sig_out.signature_recovery).unwrap()[0];

    let mut s_arr = [0u8; 32];
    s_arr.copy_from_slice(&s_bytes);
    let s_scalar = k256::Scalar::from_repr(s_arr.into()).unwrap();
    let s_high = -s_scalar;
    let s_high_hex = hex::encode(s_high.to_bytes());
    let r_hex = hex::encode(&r_bytes);

    // build_and_verify_signature_output MUST reject high-S tampering
    let err = build_and_verify_signature_output(
        &parties[&1].pk,
        &parse_hash_32(&msg_hex).unwrap(),
        &r_hex,
        &s_high_hex,
        v_byte ^ 1,
    )
    .expect_err("high-S signature must be rejected");
    assert!(err.to_string().contains("EIP-2 low-S"));
}
