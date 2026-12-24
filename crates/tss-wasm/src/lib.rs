use std::collections::BTreeMap;

use dkls23_core::protocols::Party;
use js_sys::{Array, Object, Reflect, Uint8Array};
use k256::Secp256k1;
use serde::{Deserialize, Serialize};
use tss_core::types::{derive_keygen_session_id_v3_strict, derive_sign_id_v3_strict};
use tss_core::{
    build_e2ee_attestation_message as core_build_attestation_msg,
    build_e2ee_delegation_message as core_build_delegation_msg, decode_party_b64,
    derive_dkg_session_id, derive_dkg_session_id_with_nonce, derive_sign_id,
    derive_sign_id_with_nonce, encode_party_b64, eth_address_from_pk, generate_delegate_keypair,
    open_sealed_wire_envelope, parse_hash_32, seal_wire_envelope, sign_eip191_message,
    validate_party_index, validate_safe_id, verify_e2ee_session_key_attestation, x25519_dalek,
    DelegationCert, DkgPhase, DkgProgress, DkgStateMachine, E2eeSessionKeypair,
    SealedWireEnvelope, SignPhase, SignProgress, SignStateMachine, TssError, WireEnvelope,
    WireKind, ENGINE_ID, SEALED_WIRE_PROTOCOL, SEALED_WIRE_VERSION, SHARE_COUNT, THRESHOLD,
    WIRE_PROTOCOL, WIRE_VERSION,
};
use wasm_bindgen::prelude::*;
use zeroize::{Zeroize, Zeroizing};

#[cfg(feature = "parallel")]
pub use wasm_bindgen_rayon::init_thread_pool;

#[wasm_bindgen(start)]
pub fn init_panic_hook() {
    console_error_panic_hook::set_once();
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeygenResultPayload {
    engine: String,
    party_index: u8,
    wallet_address: String,
    checksum_address: String,
    public_key_hex: String,
    key_share: String,
}

impl std::fmt::Debug for KeygenResultPayload {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("KeygenResultPayload")
            .field("engine", &self.engine)
            .field("party_index", &self.party_index)
            .field("wallet_address", &self.wallet_address)
            .field("key_share_len", &self.key_share.len())
            .finish_non_exhaustive()
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct KeyDataInput {
    engine: Option<String>,
    key_share: String,
}

fn to_js_err<E: std::fmt::Display>(err: E) -> JsValue {
    let js_err = js_sys::Error::new(&err.to_string());
    let obj: &JsValue = js_err.as_ref();
    let _ = Reflect::set(obj, &JsValue::from_str("isBan"), &JsValue::from_bool(false));
    let _ = Reflect::set(obj, &JsValue::from_str("bannedPartyIndex"), &JsValue::NULL);
    js_err.into()
}

fn tss_err_to_js_err(err: TssError) -> JsValue {
    match &err {
        TssError::ProtocolAbort {
            party_index,
            is_ban: true,
            banned_party,
            description,
        } => {
            let bp = banned_party.unwrap_or(*party_index);
            let msg = format!("DKLs23 counterparty protocol abort (party {bp}): {description}");
            let js_err = js_sys::Error::new(&msg);
            let obj: &JsValue = js_err.as_ref();
            let _ = Reflect::set(
                obj,
                &JsValue::from_str("code"),
                &JsValue::from_str("BAN_COUNTERPARTY"),
            );
            let _ = Reflect::set(obj, &JsValue::from_str("isBan"), &JsValue::from_bool(true));
            let _ = Reflect::set(
                obj,
                &JsValue::from_str("bannedPartyIndex"),
                &JsValue::from_f64(f64::from(bp)),
            );
            let _ = Reflect::set(
                obj,
                &JsValue::from_str("bannedParty"),
                &JsValue::from_f64(f64::from(bp)),
            );
            js_err.into()
        }
        _ => to_js_err(err),
    }
}

fn set_prop(obj: &Object, key: &str, val: &JsValue) -> Result<(), JsValue> {
    Reflect::set(obj, &JsValue::from_str(key), val).map(|_| ())
}

fn dkg_phase_name(phase: DkgPhase) -> &'static str {
    match phase {
        DkgPhase::Initialized => "Initialized",
        DkgPhase::Round1Sent => "Round1Sent",
        DkgPhase::Round2Sent => "Round2Sent",
        DkgPhase::Round3Sent => "Round3Sent",
        DkgPhase::Completed => "Completed",
    }
}

fn sign_phase_name(phase: SignPhase) -> &'static str {
    match phase {
        SignPhase::Initialized => "Initialized",
        SignPhase::Round1Sent => "Round1Sent",
        SignPhase::Round2Sent => "Round2Sent",
        SignPhase::Round3Sent => "Round3Sent",
        SignPhase::Completed => "Completed",
    }
}

fn envelope_header_to_js(env: &WireEnvelope, include_bytes: bool) -> Result<JsValue, JsValue> {
    let obj = Object::new();
    let kind_str = match env.kind {
        WireKind::Keygen => "keygen",
        WireKind::Sign => "sign",
    };
    set_prop(&obj, "v", &JsValue::from_f64(f64::from(env.v)))?;
    set_prop(&obj, "kind", &JsValue::from_str(kind_str))?;
    set_prop(&obj, "round", &JsValue::from_f64(f64::from(env.round)))?;
    set_prop(
        &obj,
        "fromPartyIndex",
        &JsValue::from_f64(f64::from(env.from_party_index)),
    )?;
    match env.to_party_index {
        Some(target) => set_prop(&obj, "toPartyIndex", &JsValue::from_f64(f64::from(target)))?,
        None => set_prop(&obj, "toPartyIndex", &JsValue::NULL)?,
    }
    set_prop(&obj, "isBroadcast", &JsValue::from_bool(env.is_broadcast))?;
    set_prop(&obj, "sessionId", &JsValue::from_str(&env.session_id))?;
    set_prop(&obj, "isSealed", &JsValue::from_bool(false))?;

    if include_bytes {
        let json = Zeroizing::new(env.to_json_string().map_err(to_js_err)?);
        let bytes = Uint8Array::from(json.as_bytes());
        set_prop(&obj, "bytes", &bytes.into())?;
    }

    Ok(obj.into())
}

fn sealed_header_to_js(sealed: &SealedWireEnvelope) -> Result<JsValue, JsValue> {
    let obj = Object::new();
    let kind_str = match sealed.kind {
        WireKind::Keygen => "keygen",
        WireKind::Sign => "sign",
    };
    set_prop(&obj, "v", &JsValue::from_f64(f64::from(sealed.v)))?;
    set_prop(&obj, "kind", &JsValue::from_str(kind_str))?;
    set_prop(&obj, "roomId", &JsValue::from_str(&sealed.room_id))?;
    set_prop(&obj, "round", &JsValue::from_f64(f64::from(sealed.round)))?;
    set_prop(
        &obj,
        "fromPartyIndex",
        &JsValue::from_f64(f64::from(sealed.from_party_index)),
    )?;
    set_prop(
        &obj,
        "toPartyIndex",
        &JsValue::from_f64(f64::from(sealed.to_party_index)),
    )?;
    set_prop(&obj, "isBroadcast", &JsValue::from_bool(sealed.is_broadcast))?;
    set_prop(&obj, "sessionId", &JsValue::from_str(&sealed.session_id))?;
    set_prop(&obj, "isSealed", &JsValue::from_bool(true))?;
    Ok(obj.into())
}

fn envelopes_to_js_array(envelopes: &[WireEnvelope]) -> Result<Array, JsValue> {
    let arr = Array::new_with_length(u32::try_from(envelopes.len()).unwrap_or(0));
    for (idx, env) in envelopes.iter().enumerate() {
        let item = envelope_header_to_js(env, true)?;
        arr.set(u32::try_from(idx).unwrap_or(0), item);
    }
    Ok(arr)
}

fn parse_wire_envelope_bytes(envelope_bytes: &[u8]) -> Result<WireEnvelope, TssError> {
    let text = std::str::from_utf8(envelope_bytes)
        .map_err(|e| TssError::Deserialization(format!("envelope bytes are not UTF-8: {e}")))?;
    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        WireEnvelope::from_json_str(trimmed)
    } else {
        WireEnvelope::from_transport_b64(trimmed)
    }
}

fn parse_sealed_envelope_bytes(envelope_bytes: &[u8]) -> Result<SealedWireEnvelope, TssError> {
    let text = std::str::from_utf8(envelope_bytes)
        .map_err(|e| TssError::Deserialization(format!("sealed envelope bytes are not UTF-8: {e}")))?;
    let trimmed = text.trim();
    if trimmed.starts_with('{') {
        SealedWireEnvelope::from_json_str(trimmed)
    } else {
        SealedWireEnvelope::from_transport_b64(trimmed)
    }
}

fn decode_party_from_key_data(key_data_json: &str) -> Result<Party<Secp256k1>, TssError> {
    let trimmed = key_data_json.trim();
    if trimmed.starts_with('{') {
        let mut parsed: KeyDataInput = serde_json::from_str(trimmed)
            .map_err(|e| TssError::Deserialization(format!("invalid keyDataJSON: {e}")))?;
        if let Some(ref engine) = parsed.engine {
            if engine != ENGINE_ID {
                parsed.key_share.zeroize();
                return Err(TssError::Deserialization(format!(
                    "unsupported keyData engine '{engine}', expected '{ENGINE_ID}'"
                )));
            }
        }
        let party = decode_party_b64(&parsed.key_share);
        parsed.key_share.zeroize();
        party
    } else {
        decode_party_b64(trimmed)
    }
}

fn parse_message_hash_bytes(message_hash: &[u8]) -> Result<[u8; 32], TssError> {
    if message_hash.len() != 32 {
        return Err(TssError::InvalidMessageHash(format!(
            "expected 32-byte message hash, got {} bytes",
            message_hash.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(message_hash);
    Ok(out)
}

/// Returns engine metadata (`{ engine, threshold, shareCount, wireVersion, wireProtocol, sealedWireVersion, sealedWireProtocol }`).
#[wasm_bindgen]
pub fn engine_info() -> Result<JsValue, JsValue> {
    let obj = Object::new();
    set_prop(&obj, "engine", &JsValue::from_str(ENGINE_ID))?;
    set_prop(&obj, "threshold", &JsValue::from_f64(f64::from(THRESHOLD)))?;
    set_prop(&obj, "shareCount", &JsValue::from_f64(f64::from(SHARE_COUNT)))?;
    set_prop(
        &obj,
        "wireVersion",
        &JsValue::from_f64(f64::from(WIRE_VERSION)),
    )?;
    set_prop(&obj, "wireProtocol", &JsValue::from_str(WIRE_PROTOCOL))?;
    set_prop(
        &obj,
        "sealedWireVersion",
        &JsValue::from_f64(f64::from(SEALED_WIRE_VERSION)),
    )?;
    set_prop(
        &obj,
        "sealedWireProtocol",
        &JsValue::from_str(SEALED_WIRE_PROTOCOL),
    )?;
    Ok(obj.into())
}

/// Computes `keccak256("tss-escrow-dkg-v2:" + roomId)` as 64-char lowercase hex.
#[wasm_bindgen]
pub fn derive_dkg_session_id_hex(room_id: &str) -> String {
    hex::encode(derive_dkg_session_id(room_id))
}

/// Computes DKG session ID mixing an optional server `attempt_nonce`.
#[wasm_bindgen]
pub fn derive_dkg_session_id_with_nonce_hex(
    room_id: &str,
    attempt_nonce: Option<String>,
) -> Result<String, JsValue> {
    let sid = derive_dkg_session_id_with_nonce(room_id, attempt_nonce.as_deref())
        .map_err(tss_err_to_js_err)?;
    Ok(hex::encode(sid))
}

/// Strictly computes v3 DKG session ID requiring a non-empty `attempt_nonce`.
#[wasm_bindgen]
pub fn derive_dkg_session_id_v3_strict_hex(
    room_id: &str,
    attempt_nonce: &str,
) -> Result<String, JsValue> {
    let sid =
        derive_keygen_session_id_v3_strict(room_id, attempt_nonce).map_err(tss_err_to_js_err)?;
    Ok(hex::encode(sid))
}

/// Computes `keccak256("tss-escrow-sign-v2:" + roomId + ":" + signRequestId + ":" + messageHashHex)` as 64-char lowercase hex.
#[wasm_bindgen]
pub fn derive_sign_id_hex(
    room_id: &str,
    sign_request_id: &str,
    message_hash_hex: &str,
) -> Result<String, JsValue> {
    let sign_id =
        derive_sign_id(room_id, sign_request_id, message_hash_hex).map_err(tss_err_to_js_err)?;
    Ok(hex::encode(sign_id))
}

/// Computes Sign session ID mixing an optional server `attempt_nonce`.
#[wasm_bindgen]
pub fn derive_sign_id_with_nonce_hex(
    room_id: &str,
    sign_request_id: &str,
    attempt_nonce: Option<String>,
    message_hash_hex: &str,
) -> Result<String, JsValue> {
    let sign_id = derive_sign_id_with_nonce(
        room_id,
        sign_request_id,
        attempt_nonce.as_deref(),
        message_hash_hex,
    )
    .map_err(tss_err_to_js_err)?;
    Ok(hex::encode(sign_id))
}

/// Strictly computes v3 Sign session ID requiring a non-empty `attempt_nonce`.
#[wasm_bindgen]
pub fn derive_sign_id_v3_strict_hex(
    room_id: &str,
    sign_request_id: &str,
    attempt_nonce: &str,
    message_hash_hex: &str,
) -> Result<String, JsValue> {
    let sign_id =
        derive_sign_id_v3_strict(room_id, sign_request_id, attempt_nonce, message_hash_hex)
            .map_err(tss_err_to_js_err)?;
    Ok(hex::encode(sign_id))
}

/// Parses a `WireEnvelope` (UTF-8 JSON bytes or base64 transport string) and returns its routing header.
#[wasm_bindgen]
pub fn decode_envelope_header(envelope_bytes: &[u8]) -> Result<JsValue, JsValue> {
    let env = parse_wire_envelope_bytes(envelope_bytes).map_err(to_js_err)?;
    envelope_header_to_js(&env, false)
}

/// Parses either a `SealedWireEnvelope` (`v: 3`) or legacy `WireEnvelope` (`v: 2`) routing header.
#[wasm_bindgen]
pub fn decode_sealed_envelope_header(envelope_bytes: &[u8]) -> Result<JsValue, JsValue> {
    if let Ok(sealed) = parse_sealed_envelope_bytes(envelope_bytes) {
        if sealed.v == SEALED_WIRE_VERSION && sealed.proto == SEALED_WIRE_PROTOCOL {
            return sealed_header_to_js(&sealed);
        }
    }
    let env = parse_wire_envelope_bytes(envelope_bytes).map_err(to_js_err)?;
    envelope_header_to_js(&env, false)
}

/// Generates an ephemeral secp256k1 delegation keypair for browser E2EE session attestation.
#[wasm_bindgen]
pub fn generate_e2ee_delegate_keypair() -> Result<JsValue, JsValue> {
    let (sk_bytes, pk_hex) = generate_delegate_keypair().map_err(to_js_err)?;
    let obj = Object::new();
    let mut sk_hex = hex::encode(sk_bytes.as_slice());
    set_prop(&obj, "delegatePrivateKeyHex", &JsValue::from_str(&sk_hex))?;
    sk_hex.zeroize();
    set_prop(&obj, "delegatePublicKeyHex", &JsValue::from_str(&pk_hex))?;
    Ok(obj.into())
}

#[wasm_bindgen]
pub fn build_e2ee_delegation_message(
    wallet_address: &str,
    delegate_pubkey_hex: &str,
    exp_iso: &str,
) -> String {
    core_build_delegation_msg(wallet_address, delegate_pubkey_hex, exp_iso)
}

#[wasm_bindgen]
pub fn build_e2ee_attestation_message(
    room_id: &str,
    session_id_hex: &str,
    party_index: u8,
    x25519_pubkey_hex: &str,
) -> String {
    core_build_attestation_msg(room_id, session_id_hex, party_index, x25519_pubkey_hex)
}

#[wasm_bindgen]
pub fn sign_e2ee_attestation_with_delegate(
    delegate_sk_hex: &str,
    room_id: &str,
    session_id_hex: &str,
    party_index: u8,
    x25519_pubkey_hex: &str,
) -> Result<String, JsValue> {
    let sk_bytes = Zeroizing::new(parse_hash_32(delegate_sk_hex).map_err(to_js_err)?);
    let msg = core_build_attestation_msg(room_id, session_id_hex, party_index, x25519_pubkey_hex);
    let mut fixed = Zeroizing::new([0u8; 32]);
    fixed.copy_from_slice(&*sk_bytes);
    sign_eip191_message(&fixed, &msg).map_err(to_js_err)
}

/// Extracts the 1-based `partyIndex` from a `keyDataJSON` string or raw base64 key share.
#[wasm_bindgen]
pub fn extract_party_index(key_data_json: &str) -> Result<u8, JsValue> {
    let mut party = decode_party_from_key_data(key_data_json).map_err(to_js_err)?;
    let idx = party.party_index.as_u8();
    party.zeroize();
    Ok(idx)
}

/// Extracts the lowercase Ethereum address (`0x...`) from a `keyDataJSON` string or raw base64 key share.
#[wasm_bindgen]
pub fn extract_wallet_address(key_data_json: &str) -> Result<String, JsValue> {
    let mut party = decode_party_from_key_data(key_data_json).map_err(to_js_err)?;
    let addr = eth_address_from_pk(&party.pk);
    party.zeroize();
    Ok(addr)
}

/// WASM-resident ephemeral X25519 E2EE context for a single DKG or Sign session.
#[wasm_bindgen]
pub struct WasmE2eeContext {
    kind: WireKind,
    room_id: String,
    session_id: [u8; 32],
    session_id_hex: String,
    my_party_index: u8,
    keypair: E2eeSessionKeypair,
    peer_keys: BTreeMap<u8, x25519_dalek::PublicKey>,
}

#[wasm_bindgen]
impl WasmE2eeContext {
    #[wasm_bindgen(constructor)]
    pub fn new(
        kind: &str,
        room_id: &str,
        session_id_hex: &str,
        my_party_index: u8,
    ) -> Result<WasmE2eeContext, JsValue> {
        let wire_kind = match kind.trim().to_ascii_lowercase().as_str() {
            "keygen" => WireKind::Keygen,
            "sign" => WireKind::Sign,
            other => {
                return Err(to_js_err(format!(
                    "invalid E2EE kind '{other}': expected 'keygen' or 'sign'"
                )));
            }
        };
        validate_safe_id(room_id, "roomId").map_err(to_js_err)?;
        validate_party_index(my_party_index).map_err(to_js_err)?;
        let session_id = parse_hash_32(session_id_hex).map_err(to_js_err)?;
        let session_id_hex_norm = hex::encode(session_id);
        let keypair = E2eeSessionKeypair::generate().map_err(to_js_err)?;

        Ok(Self {
            kind: wire_kind,
            room_id: room_id.to_string(),
            session_id,
            session_id_hex: session_id_hex_norm,
            my_party_index,
            keypair,
            peer_keys: BTreeMap::new(),
        })
    }

    #[wasm_bindgen(getter)]
    pub fn public_key_hex(&self) -> String {
        self.keypair.public_key_hex()
    }

    #[wasm_bindgen(getter)]
    pub fn attestation_message(&self) -> String {
        core_build_attestation_msg(
            &self.room_id,
            &self.session_id_hex,
            self.my_party_index,
            &self.keypair.public_key_hex(),
        )
    }

    #[wasm_bindgen]
    pub fn sign_attestation_with_delegate(&self, delegate_sk_hex: &str) -> Result<String, JsValue> {
        let sk_bytes = Zeroizing::new(parse_hash_32(delegate_sk_hex).map_err(to_js_err)?);
        let msg = self.attestation_message();
        sign_eip191_message(&sk_bytes, &msg).map_err(to_js_err)
    }

    #[wasm_bindgen]
    pub fn add_verified_peer_key(
        &mut self,
        party_index: u8,
        expected_wallet: &str,
        x25519_pubkey_hex: &str,
        eip191_signature: &str,
        delegation_cert_json: Option<String>,
        now_unix_secs: f64,
    ) -> Result<(), JsValue> {
        if party_index == self.my_party_index {
            return Err(to_js_err("cannot register self as E2EE peer"));
        }
        let cert_opt: Option<DelegationCert> = match delegation_cert_json {
            Some(ref json) if !json.trim().is_empty() && json.trim() != "null" => {
                Some(
                    serde_json::from_str(json)
                        .map_err(|_| to_js_err("invalid delegationCert JSON"))?,
                )
            }
            _ => None,
        };
        let peer_pk = verify_e2ee_session_key_attestation(
            &self.room_id,
            &self.session_id_hex,
            party_index,
            expected_wallet,
            x25519_pubkey_hex,
            eip191_signature,
            cert_opt.as_ref(),
            now_unix_secs as i64,
        )
        .map_err(tss_err_to_js_err)?;

        self.peer_keys.insert(party_index, peer_pk);
        Ok(())
    }

    #[wasm_bindgen]
    pub fn has_peer_key(&self, party_index: u8) -> bool {
        self.peer_keys.contains_key(&party_index)
    }

    #[wasm_bindgen]
    pub fn seal_envelope(
        &self,
        envelope_bytes: &[u8],
        target_party_index: u8,
    ) -> Result<Uint8Array, JsValue> {
        let env = parse_wire_envelope_bytes(envelope_bytes).map_err(to_js_err)?;
        let peer_pk = self.peer_keys.get(&target_party_index).ok_or_else(|| {
            to_js_err(format!(
                "missing verified X25519 peer key for partyIndex {target_party_index}"
            ))
        })?;
        let sealed = seal_wire_envelope(
            &self.room_id,
            &env,
            target_party_index,
            self.keypair.secret_key(),
            peer_pk,
        )
        .map_err(to_js_err)?;
        let json = sealed.to_json_string().map_err(to_js_err)?;
        Ok(Uint8Array::from(json.as_bytes()))
    }

    #[wasm_bindgen]
    pub fn open_envelope(&self, sealed_bytes: &[u8]) -> Result<Uint8Array, JsValue> {
        let sealed = parse_sealed_envelope_bytes(sealed_bytes).map_err(to_js_err)?;
        let peer_pk = self
            .peer_keys
            .get(&sealed.from_party_index)
            .ok_or_else(|| {
                to_js_err(format!(
                    "missing verified X25519 peer key for sender partyIndex {}",
                    sealed.from_party_index
                ))
            })?;
        let inner = open_sealed_wire_envelope(
            &sealed,
            self.kind,
            &self.room_id,
            &self.session_id,
            self.my_party_index,
            self.keypair.secret_key(),
            peer_pk,
        )
        .map_err(to_js_err)?;
        let json = Zeroizing::new(inner.to_json_string().map_err(to_js_err)?);
        Ok(Uint8Array::from(json.as_bytes()))
    }
}

/// Browser WASM 2-of-3 DKLs23 Distributed Key Generation session.
#[wasm_bindgen]
pub struct WasmDkgSession {
    inner: DkgStateMachine,
}

#[wasm_bindgen]
impl WasmDkgSession {
    /// Creates a new DKG session deriving `session_id` from `room_id`.
    #[wasm_bindgen(constructor)]
    pub fn new(party_index: u8, room_id: &str) -> Result<WasmDkgSession, JsValue> {
        let session_id = derive_dkg_session_id(room_id);
        let inner = DkgStateMachine::new(party_index, session_id).map_err(to_js_err)?;
        Ok(Self { inner })
    }

    /// Creates a new DKG session deriving `session_id` from `room_id` + optional `attempt_nonce`.
    #[wasm_bindgen]
    pub fn with_room_and_nonce(
        party_index: u8,
        room_id: &str,
        attempt_nonce: Option<String>,
    ) -> Result<WasmDkgSession, JsValue> {
        let session_id =
            derive_dkg_session_id_with_nonce(room_id, attempt_nonce.as_deref())
                .map_err(tss_err_to_js_err)?;
        let inner = DkgStateMachine::new(party_index, session_id).map_err(tss_err_to_js_err)?;
        Ok(Self { inner })
    }

    /// Creates a new DKG session strictly deriving v3 `session_id` from `room_id` + non-empty `attempt_nonce`.
    #[wasm_bindgen]
    pub fn with_room_and_nonce_strict(
        party_index: u8,
        room_id: &str,
        attempt_nonce: &str,
    ) -> Result<WasmDkgSession, JsValue> {
        let session_id =
            derive_keygen_session_id_v3_strict(room_id, attempt_nonce).map_err(tss_err_to_js_err)?;
        let inner = DkgStateMachine::new(party_index, session_id).map_err(tss_err_to_js_err)?;
        Ok(Self { inner })
    }

    /// Creates a new DKG session using an explicit 32-byte hex `session_id_hex`.
    #[wasm_bindgen]
    pub fn with_session_id(
        party_index: u8,
        session_id_hex: &str,
    ) -> Result<WasmDkgSession, JsValue> {
        let session_id = parse_hash_32(session_id_hex).map_err(to_js_err)?;
        let inner = DkgStateMachine::new(party_index, session_id).map_err(to_js_err)?;
        Ok(Self { inner })
    }

    #[wasm_bindgen(getter)]
    pub fn party_index(&self) -> u8 {
        self.inner.party_index().as_u8()
    }

    #[wasm_bindgen(getter)]
    pub fn session_id_hex(&self) -> String {
        hex::encode(self.inner.session_id())
    }

    #[wasm_bindgen(getter)]
    pub fn phase(&self) -> String {
        dkg_phase_name(self.inner.phase()).to_string()
    }

    /// Executes DKG Phase 1 and returns outbound Round 1 messages.
    #[wasm_bindgen]
    pub fn start_round1(&mut self) -> Result<Array, JsValue> {
        let envelopes = self.inner.start_round1().map_err(tss_err_to_js_err)?;
        envelopes_to_js_array(&envelopes)
    }

    /// Processes an incoming `WireEnvelope` (UTF-8 JSON bytes) and returns progress:
    /// `{ status: "waiting" | "outbound" | "completed", phase, messages?, resultJson? }`.
    #[wasm_bindgen]
    pub fn process_message(&mut self, envelope_bytes: &[u8]) -> Result<JsValue, JsValue> {
        let env = parse_wire_envelope_bytes(envelope_bytes).map_err(to_js_err)?;
        let progress = self
            .inner
            .process_envelope(&env)
            .map_err(tss_err_to_js_err)?;
        self.progress_to_js(progress)
    }

    /// Attempts to advance buffered early messages (useful if messages arrived before `start_round1`).
    #[wasm_bindgen]
    pub fn try_advance(&mut self) -> Result<JsValue, JsValue> {
        let progress = self.inner.try_advance().map_err(tss_err_to_js_err)?;
        self.progress_to_js(progress)
    }

    fn progress_to_js(&self, progress: DkgProgress) -> Result<JsValue, JsValue> {
        let obj = Object::new();
        match progress {
            DkgProgress::Waiting { phase } => {
                set_prop(&obj, "status", &JsValue::from_str("waiting"))?;
                set_prop(&obj, "phase", &JsValue::from_str(dkg_phase_name(phase)))?;
            }
            DkgProgress::Outbound { phase, envelopes } => {
                set_prop(&obj, "status", &JsValue::from_str("outbound"))?;
                set_prop(&obj, "phase", &JsValue::from_str(dkg_phase_name(phase)))?;
                let arr = envelopes_to_js_array(&envelopes)?;
                set_prop(&obj, "messages", &arr.into())?;
            }
            DkgProgress::Completed(mut output) => {
                let key_share = Zeroizing::new(encode_party_b64(&output.party).map_err(to_js_err)?);
                let mut payload = KeygenResultPayload {
                    engine: ENGINE_ID.to_string(),
                    party_index: output.party_index.as_u8(),
                    wallet_address: output.eth_address.clone(),
                    checksum_address: output.checksum_address.clone(),
                    public_key_hex: output.compressed_pk_hex.clone(),
                    key_share: key_share.to_string(),
                };
                output.party.zeroize();
                let mut result_json = serde_json::to_string(&payload).map_err(to_js_err)?;
                payload.key_share.zeroize();

                set_prop(&obj, "status", &JsValue::from_str("completed"))?;
                set_prop(&obj, "phase", &JsValue::from_str("Completed"))?;
                set_prop(
                    &obj,
                    "partyIndex",
                    &JsValue::from_f64(f64::from(output.party_index.as_u8())),
                )?;
                set_prop(
                    &obj,
                    "walletAddress",
                    &JsValue::from_str(&output.eth_address),
                )?;
                set_prop(&obj, "resultJson", &JsValue::from_str(&result_json))?;
                result_json.zeroize();
            }
        }
        Ok(obj.into())
    }
}

/// Browser WASM 2-of-3 DKLs23 threshold signing session.
#[wasm_bindgen]
pub struct WasmSignSession {
    inner: SignStateMachine,
}

#[wasm_bindgen]
impl WasmSignSession {
    /// Creates a new 2-party signing session deriving `sign_id` from `(room_id, sign_request_id, message_hash)`.
    #[wasm_bindgen(constructor)]
    pub fn new(
        key_data_json: &str,
        counterparty_party_index: u8,
        room_id: &str,
        sign_request_id: &str,
        message_hash: &[u8],
    ) -> Result<WasmSignSession, JsValue> {
        Self::with_nonce(
            key_data_json,
            counterparty_party_index,
            room_id,
            sign_request_id,
            None,
            message_hash,
        )
    }

    /// Creates a new 2-party signing session deriving `sign_id` with optional server `attempt_nonce`.
    #[wasm_bindgen]
    pub fn with_nonce(
        key_data_json: &str,
        counterparty_party_index: u8,
        room_id: &str,
        sign_request_id: &str,
        attempt_nonce: Option<String>,
        message_hash: &[u8],
    ) -> Result<WasmSignSession, JsValue> {
        let party = decode_party_from_key_data(key_data_json).map_err(tss_err_to_js_err)?;
        let msg_hash = parse_message_hash_bytes(message_hash).map_err(tss_err_to_js_err)?;
        let msg_hash_hex = format!("0x{}", hex::encode(msg_hash));
        let sign_id = derive_sign_id_with_nonce(
            room_id,
            sign_request_id,
            attempt_nonce.as_deref(),
            &msg_hash_hex,
        )
        .map_err(tss_err_to_js_err)?;
        let inner =
            SignStateMachine::new(party, sign_id, msg_hash, counterparty_party_index)
                .map_err(tss_err_to_js_err)?;
        Ok(Self { inner })
    }

    /// Creates a new 2-party signing session strictly deriving v3 `sign_id` with a required non-empty `attempt_nonce`.
    #[wasm_bindgen]
    pub fn with_nonce_strict(
        key_data_json: &str,
        counterparty_party_index: u8,
        room_id: &str,
        sign_request_id: &str,
        attempt_nonce: &str,
        message_hash: &[u8],
    ) -> Result<WasmSignSession, JsValue> {
        let party = decode_party_from_key_data(key_data_json).map_err(tss_err_to_js_err)?;
        let msg_hash = parse_message_hash_bytes(message_hash).map_err(tss_err_to_js_err)?;
        let msg_hash_hex = format!("0x{}", hex::encode(msg_hash));
        let sign_id =
            derive_sign_id_v3_strict(room_id, sign_request_id, attempt_nonce, &msg_hash_hex)
                .map_err(tss_err_to_js_err)?;
        let inner =
            SignStateMachine::new(party, sign_id, msg_hash, counterparty_party_index)
                .map_err(tss_err_to_js_err)?;
        Ok(Self { inner })
    }

    /// Creates a new 2-party signing session using an explicit 32-byte hex `sign_id_hex`.
    #[wasm_bindgen]
    pub fn with_sign_id(
        key_data_json: &str,
        counterparty_party_index: u8,
        sign_id_hex: &str,
        message_hash: &[u8],
    ) -> Result<WasmSignSession, JsValue> {
        let party = decode_party_from_key_data(key_data_json).map_err(to_js_err)?;
        let msg_hash = parse_message_hash_bytes(message_hash).map_err(to_js_err)?;
        let sign_id = parse_hash_32(sign_id_hex).map_err(to_js_err)?;
        let inner =
            SignStateMachine::new(party, sign_id, msg_hash, counterparty_party_index)
                .map_err(to_js_err)?;
        Ok(Self { inner })
    }

    #[wasm_bindgen(getter)]
    pub fn party_index(&self) -> u8 {
        self.inner.party_index().as_u8()
    }

    #[wasm_bindgen(getter)]
    pub fn counterparty(&self) -> u8 {
        self.inner.counterparty().as_u8()
    }

    #[wasm_bindgen(getter)]
    pub fn sign_id_hex(&self) -> String {
        hex::encode(self.inner.sign_id())
    }

    #[wasm_bindgen(getter)]
    pub fn phase(&self) -> String {
        sign_phase_name(self.inner.phase()).to_string()
    }

    /// Executes Signing Phase 1 and returns outbound Round 1 messages.
    #[wasm_bindgen]
    pub fn start_round1(&mut self) -> Result<Array, JsValue> {
        let envelopes = self.inner.start_round1().map_err(tss_err_to_js_err)?;
        envelopes_to_js_array(&envelopes)
    }

    /// Processes an incoming `WireEnvelope` (UTF-8 JSON bytes) and returns progress:
    /// `{ status: "waiting" | "outbound" | "completed", phase, messages?, signatureJson? }`.
    #[wasm_bindgen]
    pub fn process_message(&mut self, envelope_bytes: &[u8]) -> Result<JsValue, JsValue> {
        let env = parse_wire_envelope_bytes(envelope_bytes).map_err(to_js_err)?;
        let progress = self
            .inner
            .process_envelope(&env)
            .map_err(tss_err_to_js_err)?;
        self.progress_to_js(progress)
    }

    /// Attempts to advance buffered early messages.
    #[wasm_bindgen]
    pub fn try_advance(&mut self) -> Result<JsValue, JsValue> {
        let progress = self.inner.try_advance().map_err(tss_err_to_js_err)?;
        self.progress_to_js(progress)
    }

    fn progress_to_js(&self, progress: SignProgress) -> Result<JsValue, JsValue> {
        let obj = Object::new();
        match progress {
            SignProgress::Waiting { phase } => {
                set_prop(&obj, "status", &JsValue::from_str("waiting"))?;
                set_prop(&obj, "phase", &JsValue::from_str(sign_phase_name(phase)))?;
            }
            SignProgress::Outbound { phase, envelopes } => {
                set_prop(&obj, "status", &JsValue::from_str("outbound"))?;
                set_prop(&obj, "phase", &JsValue::from_str(sign_phase_name(phase)))?;
                let arr = envelopes_to_js_array(&envelopes)?;
                set_prop(&obj, "messages", &arr.into())?;
            }
            SignProgress::Completed(sig_out) => {
                let mut sig_json = sig_out.to_json_string().map_err(to_js_err)?;
                set_prop(&obj, "status", &JsValue::from_str("completed"))?;
                set_prop(&obj, "phase", &JsValue::from_str("Completed"))?;
                set_prop(&obj, "signatureJson", &JsValue::from_str(&sig_json))?;
                sig_json.zeroize();
            }
        }
        Ok(obj.into())
    }
}
