/**
 * Mobile-optimized Pure-Rust DKLs23 WebAssembly Worker Adapter (Hardened E2EE v3)
 *
 * PostMessage protocol:
 *   Incoming: init, reset, syncRoomBans, generatePreParams, initE2eeSession, registerPeerSessionKeys,
 *             generateKeys, generateKeysUpdateBytes, signMessage, signMessageUpdateBytes
 *   Outgoing: wasm_ready, resetDone, roomBansSynced, progress, generatedPreparamsResult, e2eeSessionReady,
 *             peerSessionKeysRegistered, generateKeysNewMessage, generatedKeysResult,
 *             signMessageNewMessage, signMessageResult, error
 */

let wasmMod = null;
let wasmReady = false;
const commandQueue = [];

const MAX_EARLY_QUEUE = 256;

// Active DKG & Sign session state
let dkgSession = null;
let dkgRoomId = null;
let dkgMyUniqueKey = null;
let dkgMyPartyIndex = null;
let dkgUniqueKeyByParty = {};
let dkgPartyByUniqueKey = {};
let dkgEarlyQueue = [];
let dkgE2eeCtx = null;
let dkgRequireE2ee = true;
let dkgPendingOutbound = [];

let signSession = null;
let signRoomId = null;
let signMyUniqueKey = null;
let signMyPartyIndex = null;
let signCounterpartyPartyIndex = null;
let signUniqueKeyByParty = {};
let signPartyByUniqueKey = {};
let signEarlyQueue = [];
let signE2eeCtx = null;
let signRequireE2ee = true;
let signPendingOutbound = [];

// Ephemeral E2EE delegate secret key kept strictly inside the worker (never exposed on window)
let activeDelegateSkHex = null;
let activeDelegatePkHex = null;

// Immutable room -> Set<partyIndex> ban registry across sessions inside this worker
const bannedPartiesByRoom = new Map();

// Cached /api/deal/config fallback defaults for blind-sign RLP verification
let cachedWorkerDealConfig = null;

// Remember partyIndex <-> uniqueKey mappings ONLY from authenticated local DKG/Sign init
let knownPartyByUniqueKey = {};
let knownUniqueKeyByParty = {};

self.onmessage = async (ev) => {
  const message = ev.data || {};
  if (!wasmReady && message.type !== "init") {
    commandQueue.push(ev);
    return;
  }

  const { type, payload } = message;

  try {
    if (!type) {
      throw new Error("Unknown worker command");
    }

    switch (type) {
      case "init":
        await handleInit(payload);
        break;
      case "reset":
        handleReset();
        break;
      case "syncRoomBans":
        handleSyncRoomBans(payload || {});
        break;
      case "generatePreParams":
        handleGeneratePreParams(payload || {});
        break;
      case "createE2eeDelegateKeypair":
        handleCreateE2eeDelegateKeypair(payload || {});
        break;
      case "deriveSessionIds":
        handleDeriveSessionIds(payload || {});
        break;
      case "initE2eeSession":
        handleInitE2eeSession(payload || {});
        break;
      case "registerPeerSessionKeys":
        handleRegisterPeerSessionKeys(payload || {});
        break;
      case "generateKeys":
        handleGenerateKeys(payload || {});
        break;
      case "generateKeysUpdateBytes":
        handleGenerateKeysUpdateBytes(payload || {});
        break;
      case "signMessage":
        await handleSignMessage(payload || {});
        break;
      case "signMessageUpdateBytes":
        handleSignMessageUpdateBytes(payload || {});
        break;
      default:
        throw new Error(`Unsupported command: ${type}`);
    }
  } catch (err) {
    sendError(err);
  }
};

function freeSession(sess) {
  if (sess && typeof sess.free === "function") {
    try {
      sess.free();
    } catch (_ignore) {}
  }
}

function recordRoomPartyBan(roomId, partyIndex) {
  if (roomId === undefined || roomId === null || String(roomId).trim() === "") {
    return;
  }
  const key = String(roomId).trim();
  const pi = Number(partyIndex);
  if (!Number.isInteger(pi) || pi < 1 || pi > 3) {
    return;
  }
  let set = bannedPartiesByRoom.get(key);
  if (!set) {
    set = new Set();
    bannedPartiesByRoom.set(key, set);
  }
  set.add(pi);
}

function seedRoomPartyBans(roomId, bannedPartyIndices) {
  if (
    roomId === undefined ||
    roomId === null ||
    String(roomId).trim() === "" ||
    !Array.isArray(bannedPartyIndices)
  ) {
    return;
  }
  for (const rawPi of bannedPartyIndices) {
    recordRoomPartyBan(roomId, rawPi);
  }
}

function replaceRoomPartyBans(roomId, bannedPartyIndices) {
  if (roomId === undefined || roomId === null || String(roomId).trim() === "") {
    return [];
  }
  const key = String(roomId).trim();
  const nextSet = new Set();
  if (Array.isArray(bannedPartyIndices)) {
    for (const rawPi of bannedPartyIndices) {
      const pi = Number(rawPi);
      if (Number.isInteger(pi) && pi >= 1 && pi <= 3) {
        nextSet.add(pi);
      }
    }
  }
  if (nextSet.size === 0) {
    bannedPartiesByRoom.delete(key);
    return [];
  }
  bannedPartiesByRoom.set(key, nextSet);
  return [...nextSet].sort((a, b) => a - b);
}

function handleSyncRoomBans(payload) {
  const roomId =
    payload.roomId !== undefined && payload.roomId !== null ? String(payload.roomId).trim() : "";
  const synced = replaceRoomPartyBans(roomId, payload.bannedPartyIndices);
  self.postMessage({
    type: "roomBansSynced",
    payload: {
      requestId: payload.requestId || null,
      roomId,
      bannedPartyIndices: synced,
    },
  });
}

function assertNotBannedForDkg(roomId) {
  if (roomId === undefined || roomId === null || String(roomId).trim() === "") {
    return;
  }
  const key = String(roomId).trim();
  const set = bannedPartiesByRoom.get(key);
  if (set && set.size > 0) {
    const parties = [...set].sort((a, b) => a - b).join(", ");
    throw new Error(
      `Refusing DKG in room ${key}: partyIndex (${parties}) is banned`,
    );
  }
}

function assertNotBannedForSign(roomId, counterpartyPartyIndex, myPartyIndex) {
  if (roomId === undefined || roomId === null || String(roomId).trim() === "") {
    return;
  }
  const key = String(roomId).trim();
  const set = bannedPartiesByRoom.get(key);
  if (!set || set.size === 0) {
    return;
  }
  const cp = Number(counterpartyPartyIndex);
  const me = Number(myPartyIndex);
  const cpBanned = Number.isInteger(cp) && cp >= 1 && cp <= 3 && set.has(cp);
  const meBanned = Number.isInteger(me) && me >= 1 && me <= 3 && set.has(me);
  if (cpBanned || meBanned) {
    const bannedTarget = cpBanned ? cp : me;
    throw new Error(
      `Refusing Sign in room ${key}: signing participant partyIndex ${bannedTarget} is banned`,
    );
  }
}

function handleReset() {
  freeSession(dkgSession);
  dkgSession = null;
  freeSession(signSession);
  signSession = null;
  freeSession(dkgE2eeCtx);
  dkgE2eeCtx = null;
  freeSession(signE2eeCtx);
  signE2eeCtx = null;

  dkgRoomId = null;
  dkgMyUniqueKey = null;
  dkgMyPartyIndex = null;
  dkgUniqueKeyByParty = {};
  dkgPartyByUniqueKey = {};
  dkgEarlyQueue = [];
  dkgRequireE2ee = true;
  dkgPendingOutbound = [];

  signRoomId = null;
  signMyUniqueKey = null;
  signMyPartyIndex = null;
  signCounterpartyPartyIndex = null;
  signUniqueKeyByParty = {};
  signPartyByUniqueKey = {};
  signEarlyQueue = [];
  signRequireE2ee = true;
  signPendingOutbound = [];

  activeDelegateSkHex = null;
  activeDelegatePkHex = null;

  knownPartyByUniqueKey = {};
  knownUniqueKeyByParty = {};

  self.postMessage({ type: "resetDone" });
}

function resolveWasmBaseUrl() {
  if (typeof self.location !== "undefined" && self.location.href) {
    if (self.location.pathname && self.location.pathname.includes("/wasm/")) {
      return new URL("./", self.location.href).href;
    }
    return new URL("/wasm/", self.location.href).href;
  }
  return "/wasm/";
}

async function tryInitWasmBundle(baseUrl, jsFile, wasmFile, enableThreads) {
  const jsUrl = new URL(jsFile, baseUrl).href;
  const wasmUrl = new URL(wasmFile, baseUrl).href;

  const headResp = await fetch(wasmUrl, { method: "HEAD" });
  if (!headResp.ok) {
    throw new Error(`WASM bundle not available (${headResp.status}): ${wasmUrl}`);
  }

  const mod = await import(jsUrl);
  if (typeof mod.default === "function") {
    await mod.default({ module_or_path: wasmUrl });
  }
  if (enableThreads && typeof mod.initThreadPool === "function") {
    const threads =
      typeof navigator !== "undefined" && navigator.hardwareConcurrency
        ? Math.min(4, Math.max(2, Number(navigator.hardwareConcurrency)))
        : 2;
    await mod.initThreadPool(threads);
  }
  return mod;
}

async function handleInit() {
  if (wasmReady && wasmMod) {
    self.postMessage({ type: "wasm_ready" });
    return;
  }

  const baseUrl = resolveWasmBaseUrl();
  const canUseThreads =
    self.crossOriginIsolated === true &&
    typeof SharedArrayBuffer !== "undefined";

  let mod = null;
  if (canUseThreads) {
    try {
      mod = await tryInitWasmBundle(
        baseUrl,
        "tss_rust_threads.js",
        "tss_rust_threads_bg.wasm",
        true,
      );
    } catch (_threadsUnavailable) {
      mod = null;
    }
  }

  if (!mod) {
    const jsUrl = new URL("tss_rust.js", baseUrl).href;
    const wasmUrl = new URL("tss_rust_bg.wasm", baseUrl).href;
    mod = await import(jsUrl);
    if (typeof mod.default === "function") {
      await mod.default({ module_or_path: wasmUrl });
    }
  }

  wasmMod = mod;
  wasmReady = true;
  self.postMessage({ type: "wasm_ready" });

  while (commandQueue.length > 0) {
    const queued = commandQueue.shift();
    await self.onmessage(queued);
  }
}

function handleGeneratePreParams(payload) {
  const userId = String(payload.userId ?? "");
  postProgress(userId, 100, "Pre-params Ready!");
  self.postMessage({
    type: "generatedPreparamsResult",
    payload: {
      success: true,
      preParams: JSON.stringify({ engine: "dkls23-v2", ready: true }),
      error: null,
    },
  });
}

function handleCreateE2eeDelegateKeypair(payload) {
  const pair = wasmMod.generate_e2ee_delegate_keypair();
  activeDelegateSkHex = pair.delegatePrivateKeyHex;
  activeDelegatePkHex = pair.delegatePublicKeyHex;

  const wallet = String(payload.walletAddress || "").toLowerCase();
  const expIso = String(payload.expIso || "");
  const delegationMessage =
    wallet && expIso
      ? wasmMod.build_e2ee_delegation_message(
          wallet,
          pair.delegatePublicKeyHex,
          expIso,
        )
      : null;
  self.postMessage({
    type: "e2eeDelegateKeypairReady",
    payload: {
      requestId: payload.requestId || null,
      delegatePublicKeyHex: pair.delegatePublicKeyHex,
      delegationMessage,
    },
  });
}

function handleDeriveSessionIds(payload) {
  const kind = String(payload.kind || "").toLowerCase();
  const roomId = String(payload.roomId ?? "");
  const requireE2ee = Boolean(payload.requireE2ee !== false);
  const rawNonce =
    payload.attemptNonce !== undefined && payload.attemptNonce !== null
      ? String(payload.attemptNonce).trim()
      : "";
  if (requireE2ee && !rawNonce) {
    throw new Error("deriveSessionIds requires a non-empty attemptNonce when E2EE v3 is enabled");
  }
  let sessionIdHex;
  if (kind === "keygen") {
    if (requireE2ee || rawNonce) {
      sessionIdHex = wasmMod.derive_dkg_session_id_v3_strict_hex(roomId, rawNonce);
    } else {
      sessionIdHex = wasmMod.derive_dkg_session_id_with_nonce_hex(roomId, null);
    }
  } else if (kind === "sign") {
    if (requireE2ee || rawNonce) {
      sessionIdHex = wasmMod.derive_sign_id_v3_strict_hex(
        roomId,
        String(payload.signRequestId ?? ""),
        rawNonce,
        String(payload.messageHashHex ?? ""),
      );
    } else {
      sessionIdHex = wasmMod.derive_sign_id_with_nonce_hex(
        roomId,
        String(payload.signRequestId ?? ""),
        null,
        String(payload.messageHashHex ?? ""),
      );
    }
  } else {
    throw new Error(`deriveSessionIds: invalid kind '${kind}'`);
  }
  self.postMessage({
    type: "sessionIdDerived",
    payload: {
      requestId: payload.requestId || null,
      kind,
      sessionIdHex,
    },
  });
}

function handleInitE2eeSession(payload) {
  const kind = String(payload.kind || "").toLowerCase();
  const roomId = String(payload.roomId ?? "");
  const sessionIdHex = String(payload.sessionIdHex ?? "").toLowerCase();
  const partyIndex = Number(payload.partyIndex);
  const delegateSkHex = payload.delegateSkHex
    ? String(payload.delegateSkHex)
    : activeDelegateSkHex;

  if (kind !== "keygen" && kind !== "sign") {
    throw new Error(`initE2eeSession: invalid kind '${kind}'`);
  }

  const ctx = new wasmMod.WasmE2eeContext(kind, roomId, sessionIdHex, partyIndex);
  const x25519PubkeyHex = ctx.public_key_hex;
  const attestationMessage = ctx.attestation_message;
  const sessionSig = delegateSkHex
    ? ctx.sign_attestation_with_delegate(delegateSkHex)
    : null;
  const delegatePublicKeyHex = activeDelegatePkHex;

  if (kind === "keygen") {
    freeSession(dkgE2eeCtx);
    dkgE2eeCtx = ctx;
    dkgRequireE2ee = true;
    dkgPendingOutbound = [];
  } else {
    freeSession(signE2eeCtx);
    signE2eeCtx = ctx;
    signRequireE2ee = true;
    signPendingOutbound = [];
  }

  self.postMessage({
    type: "e2eeSessionReady",
    payload: {
      kind,
      roomId,
      sessionIdHex,
      partyIndex,
      x25519PubkeyHex,
      attestationMessage,
      sessionSig,
      delegatePublicKeyHex,
    },
  });
}

function handleRegisterPeerSessionKeys(payload) {
  const kind = String(payload.kind || "").toLowerCase();
  const peers = Array.isArray(payload.peers) ? payload.peers : [];
  const nowSecs = Math.floor(Date.now() / 1000);

  const ctx = kind === "keygen" ? dkgE2eeCtx : kind === "sign" ? signE2eeCtx : null;
  if (!ctx) {
    throw new Error(`registerPeerSessionKeys: no active ${kind} E2EE context`);
  }

  for (const peer of peers) {
    const pi = Number(peer.partyIndex);
    if (!ctx.has_peer_key(pi)) {
      const certJson = peer.delegationCert
        ? typeof peer.delegationCert === "string"
          ? peer.delegationCert
          : JSON.stringify(peer.delegationCert)
        : null;
      const primaryWallet = String(peer.expectedWallet || "");
      const altWallet =
        pi === 3 && peer.alternateExpectedWallet
          ? String(peer.alternateExpectedWallet)
          : "";
      try {
        ctx.add_verified_peer_key(
          pi,
          primaryWallet,
          String(peer.x25519PubkeyHex || ""),
          String(peer.eip191Signature || ""),
          certJson,
          nowSecs,
        );
      } catch (primaryErr) {
        if (altWallet && altWallet.toLowerCase() !== primaryWallet.toLowerCase()) {
          ctx.add_verified_peer_key(
            pi,
            altWallet,
            String(peer.x25519PubkeyHex || ""),
            String(peer.eip191Signature || ""),
            certJson,
            nowSecs,
          );
        } else {
          throw primaryErr;
        }
      }
    }
  }

  self.postMessage({
    type: "peerSessionKeysRegistered",
    payload: { kind, count: peers.length },
  });

  if (kind === "keygen") {
    flushPendingDkgOutbound();
    drainMatchingDkgEarlyQueue();
  } else {
    flushPendingSignOutbound();
    drainMatchingSignEarlyQueue();
  }
}

function parseParticipantsInput(raw) {
  const list = typeof raw === "string" ? JSON.parse(raw) : raw;
  if (!Array.isArray(list)) {
    throw new Error("participants must be an array or JSON array string");
  }
  return list;
}

function normalizeAndSortDkgParticipants(rawParticipants) {
  const list = parseParticipantsInput(rawParticipants);
  if (list.length !== 3) {
    throw new Error(`2-of-3 DKG requires 3 participants, got ${list.length}`);
  }

  const normalized = list.map((p, idx) => {
    const uniqueKey = String(p.uniqueKey ?? p.id ?? "");
    if (!uniqueKey) {
      throw new Error(`participant[${idx}] missing uniqueKey/id`);
    }
    const rawIndex = Number(p.partyIndex);
    const hasValidIndex = Number.isInteger(rawIndex) && rawIndex >= 1 && rawIndex <= 3;
    return {
      ...p,
      uniqueKey,
      partyIndex: hasValidIndex ? rawIndex : null,
      _origIdx: idx,
    };
  });

  const allHaveValidIndex = normalized.every((p) => p.partyIndex !== null);
  if (!allHaveValidIndex) {
    throw new Error(
      "All DKG participants must specify an explicit valid partyIndex (1..3)",
    );
  }

  normalized.sort((a, b) => a.partyIndex - b.partyIndex);

  const seen = new Set();
  for (const p of normalized) {
    if (seen.has(p.partyIndex)) {
      throw new Error(`Duplicate partyIndex ${p.partyIndex} in DKG participants`);
    }
    seen.add(p.partyIndex);
  }

  return normalized;
}

function handleGenerateKeys(payload) {
  const incomingRoomId =
    payload.roomId !== undefined && payload.roomId !== null && String(payload.roomId).trim() !== ""
      ? String(payload.roomId).trim()
      : null;
  if (incomingRoomId && Array.isArray(payload.bannedPartyIndices)) {
    seedRoomPartyBans(incomingRoomId, payload.bannedPartyIndices);
  }
  assertNotBannedForDkg(incomingRoomId);

  freeSession(dkgSession);
  dkgSession = null;
  dkgRoomId = incomingRoomId;
  dkgUniqueKeyByParty = {};
  dkgPartyByUniqueKey = {};
  dkgPendingOutbound = [];

  const myUniqueKey = String(payload.id ?? "");
  if (!myUniqueKey) {
    throw new Error("generateKeys missing local participant id (uniqueKey)");
  }
  dkgMyUniqueKey = myUniqueKey;

  const sorted = normalizeAndSortDkgParticipants(payload.participants);
  for (const p of sorted) {
    dkgUniqueKeyByParty[p.partyIndex] = p.uniqueKey;
    dkgPartyByUniqueKey[p.uniqueKey] = p.partyIndex;
    knownUniqueKeyByParty[p.partyIndex] = p.uniqueKey;
    knownPartyByUniqueKey[p.uniqueKey] = p.partyIndex;
  }

  const myPartyIndex = dkgPartyByUniqueKey[myUniqueKey];
  if (!myPartyIndex) {
    throw new Error(`Local uniqueKey ${myUniqueKey} not found in DKG participants`);
  }
  dkgMyPartyIndex = myPartyIndex;
  dkgRequireE2ee = Boolean(payload.requireE2ee !== false);
  if (dkgRequireE2ee && !dkgE2eeCtx) {
    throw new Error("generateKeys requires E2EE session context before starting");
  }

  const rawNonce =
    payload.attemptNonce !== undefined && payload.attemptNonce !== null
      ? String(payload.attemptNonce).trim()
      : "";

  if (payload.sessionId) {
    dkgSession = wasmMod.WasmDkgSession.with_session_id(
      myPartyIndex,
      String(payload.sessionId),
    );
  } else if (dkgRequireE2ee) {
    if (!incomingRoomId) {
      throw new Error("generateKeys requires roomId when E2EE v3 is enabled");
    }
    if (!rawNonce) {
      throw new Error("generateKeys requires a non-empty attemptNonce when E2EE v3 is enabled");
    }
    dkgSession = wasmMod.WasmDkgSession.with_room_and_nonce_strict(
      myPartyIndex,
      incomingRoomId,
      rawNonce,
    );
  } else if (incomingRoomId) {
    dkgSession = rawNonce
      ? wasmMod.WasmDkgSession.with_room_and_nonce_strict(
          myPartyIndex,
          incomingRoomId,
          rawNonce,
        )
      : wasmMod.WasmDkgSession.with_room_and_nonce(myPartyIndex, incomingRoomId, null);
  } else {
    const fallbackRoomKey = `fallback-${sorted.map((p) => p.uniqueKey).join("-")}`;
    dkgRoomId = fallbackRoomKey;
    assertNotBannedForDkg(dkgRoomId);
    dkgSession = new wasmMod.WasmDkgSession(myPartyIndex, fallbackRoomKey);
  }

  const round1Messages = dkgSession.start_round1();
  emitDkgMessages(round1Messages);
  drainMatchingDkgEarlyQueue();
}

function drainMatchingDkgEarlyQueue() {
  if (!dkgSession) return;
  const expectedSessionId = dkgSession.session_id_hex.toLowerCase();
  const remaining = [];
  const queued = dkgEarlyQueue.slice();
  dkgEarlyQueue = [];

  for (const item of queued) {
    if (!dkgSession) {
      remaining.push(item);
      continue;
    }
    const hdr = item.hdr;
    if (!hdr?.sessionId || hdr.sessionId.toLowerCase() !== expectedSessionId) {
      remaining.push(item);
      continue;
    }
    if (!dkgUniqueKeyByParty[hdr.fromPartyIndex] || hdr.fromPartyIndex === dkgMyPartyIndex) {
      console.warn(
        `[WASM-Worker] Dropping queued DKG packet from unexpected partyIndex ${hdr.fromPartyIndex}`,
      );
      continue;
    }
    if (dkgRequireE2ee && dkgE2eeCtx && !dkgE2eeCtx.has_peer_key(hdr.fromPartyIndex)) {
      remaining.push(item);
      continue;
    }
    processAuthenticatedDkgItem(item);
  }

  dkgEarlyQueue = remaining.concat(dkgEarlyQueue).slice(-MAX_EARLY_QUEUE);
}

function handleGenerateKeysUpdateBytes(payload) {
  let bytes;
  let hdr;
  try {
    bytes = toUint8Array(payload.bytes);
    hdr = wasmMod.decode_sealed_envelope_header(bytes);
  } catch (hdrErr) {
    console.warn(
      "[WASM-Worker] Dropping DKG packet with malformed outer envelope header:",
      hdrErr?.message || hdrErr,
    );
    return;
  }
  if (!hdr || !hdr.sessionId || !hdr.fromPartyIndex) {
    console.warn("[WASM-Worker] Dropping DKG packet missing outer sessionId/fromPartyIndex");
    return;
  }

  const item = {
    bytes,
    fromId: payload.fromId !== undefined && payload.fromId !== null ? String(payload.fromId) : null,
    isBroadcast: payload.isBroadcast !== undefined ? Boolean(payload.isBroadcast) : null,
    hdr,
  };

  if (!dkgSession) {
    if (dkgEarlyQueue.length < MAX_EARLY_QUEUE) {
      dkgEarlyQueue.push(item);
    }
    return;
  }

  const expectedSessionId = dkgSession.session_id_hex.toLowerCase();
  if (hdr.sessionId.toLowerCase() !== expectedSessionId) {
    if (dkgEarlyQueue.length < MAX_EARLY_QUEUE) {
      dkgEarlyQueue.push(item);
    }
    return;
  }

  if (!dkgUniqueKeyByParty[hdr.fromPartyIndex] || hdr.fromPartyIndex === dkgMyPartyIndex) {
    console.warn(
      `[WASM-Worker] Dropping DKG packet from unexpected partyIndex ${hdr.fromPartyIndex}`,
    );
    return;
  }

  if (dkgRequireE2ee && dkgE2eeCtx && !dkgE2eeCtx.has_peer_key(hdr.fromPartyIndex)) {
    if (dkgEarlyQueue.length < MAX_EARLY_QUEUE) {
      dkgEarlyQueue.push(item);
    }
    return;
  }

  processAuthenticatedDkgItem(item);
}

function authenticateInboundItem(item, uniqueKeyByParty, label) {
  const { hdr, fromId, isBroadcast } = item;
  if (!hdr || !hdr.fromPartyIndex) {
    throw new Error(`${label}: malformed envelope header`);
  }
  const expectedFromId = uniqueKeyByParty[hdr.fromPartyIndex];
  if (!expectedFromId) {
    throw new Error(`${label}: unknown sender partyIndex ${hdr.fromPartyIndex}`);
  }
  if (fromId !== expectedFromId) {
    throw new Error(
      `${label}: sender authentication mismatch (got fromId='${fromId}', expected '${expectedFromId}' for party ${hdr.fromPartyIndex})`,
    );
  }
  if (isBroadcast !== Boolean(hdr.isBroadcast)) {
    throw new Error(
      `${label}: broadcast flag mismatch (transport=${isBroadcast}, envelope=${Boolean(hdr.isBroadcast)})`,
    );
  }
}

function normalizeProtocolError(err, activeRoomId, fallbackSenderParty) {
  const msg = err?.message || String(err);
  const isBan = Boolean(err && err.isBan === true);
  const wrapped = err instanceof Error ? err : new Error(msg);
  if (!isBan) {
    wrapped.isBan = false;
    wrapped.bannedPartyIndex = null;
    return wrapped;
  }

  const candidate = err?.bannedPartyIndex ?? err?.bannedParty;
  let bannedPartyIndex = null;
  if (
    candidate !== null &&
    candidate !== undefined &&
    Number.isInteger(Number(candidate)) &&
    Number(candidate) >= 1 &&
    Number(candidate) <= 3
  ) {
    bannedPartyIndex = Number(candidate);
  } else if (
    fallbackSenderParty !== null &&
    fallbackSenderParty !== undefined &&
    Number.isInteger(Number(fallbackSenderParty)) &&
    Number(fallbackSenderParty) >= 1 &&
    Number(fallbackSenderParty) <= 3
  ) {
    bannedPartyIndex = Number(fallbackSenderParty);
  }

  wrapped.code = "BAN_COUNTERPARTY";
  wrapped.isBan = true;
  wrapped.bannedPartyIndex = bannedPartyIndex;
  wrapped.bannedParty = bannedPartyIndex ?? undefined;
  if (activeRoomId !== undefined && activeRoomId !== null) {
    wrapped.roomId = String(activeRoomId);
  }
  return wrapped;
}

function processAuthenticatedDkgItem(item) {
  if (!dkgSession) return;
  assertNotBannedForDkg(dkgRoomId);

  // Step 1: Outer sender authentication & E2EE AES-GCM decryption.
  // Any forged/spoofed/undecryptable packet MUST be dropped WITHOUT killing dkgSession!
  let innerBytes = item.bytes;
  try {
    authenticateInboundItem(item, dkgUniqueKeyByParty, "DKG");

    if (dkgRequireE2ee) {
      if (!dkgE2eeCtx) {
        console.warn("[WASM-Worker] DKG: dropping packet because E2EE context is missing");
        return;
      }
      if (!item.hdr.isSealed) {
        console.warn("[WASM-Worker] DKG: dropping unsealed v2 packet while E2EE is required");
        return;
      }
      innerBytes = dkgE2eeCtx.open_envelope(item.bytes);
    }
  } catch (outerErr) {
    console.warn(
      "[WASM-Worker] Dropping unauthenticated/forged DKG packet without aborting session:",
      outerErr?.message || outerErr,
    );
    return;
  }

  // Step 2: Authenticated inner WireEnvelope processed by DKLs23 state machine.
  try {
    const progress = dkgSession.process_message(innerBytes);
    if (progress.status === "outbound" && Array.isArray(progress.messages)) {
      emitDkgMessages(progress.messages);
    } else if (progress.status === "completed") {
      const resultJson = progress.resultJson;
      freeSession(dkgSession);
      dkgSession = null;
      dkgRoomId = null;
      freeSession(dkgE2eeCtx);
      dkgE2eeCtx = null;
      dkgRequireE2ee = true;
      dkgPendingOutbound = [];
      dkgEarlyQueue = [];
      self.postMessage({ type: "generatedKeysResult", payload: resultJson });
    }
  } catch (err) {
    const activeRoom = dkgRoomId;
    const errObj = normalizeProtocolError(err, activeRoom, item?.hdr?.fromPartyIndex);
    if (errObj.isBan === true && activeRoom && errObj.bannedPartyIndex) {
      recordRoomPartyBan(activeRoom, errObj.bannedPartyIndex);
    }
    freeSession(dkgSession);
    dkgSession = null;
    dkgRoomId = null;
    freeSession(dkgE2eeCtx);
    dkgE2eeCtx = null;
    dkgRequireE2ee = true;
    dkgPendingOutbound = [];
    throw errObj;
  }
}

function emitDkgMessages(messages) {
  if (dkgRequireE2ee && dkgE2eeCtx) {
    for (const msg of messages) {
      const targets = msg.isBroadcast
        ? [1, 2, 3].filter((pi) => pi !== dkgMyPartyIndex)
        : [Number(msg.toPartyIndex)];

      for (const targetPi of targets) {
        const item = {
          msgBytes: toUint8Array(msg.bytes),
          fromPartyIndex: msg.fromPartyIndex,
          targetPi,
          isBroadcast: Boolean(msg.isBroadcast),
        };
        if (!dkgE2eeCtx.has_peer_key(targetPi)) {
          dkgPendingOutbound.push(item);
        } else {
          sendSealedDkgItem(item);
        }
      }
    }
    return;
  }

  for (const msg of messages) {
    const fromId = dkgUniqueKeyByParty[msg.fromPartyIndex] || dkgMyUniqueKey;
    const toIdList = msg.isBroadcast
      ? []
      : [resolveTargetUniqueKey(dkgUniqueKeyByParty, msg.toPartyIndex, "DKG")];
    self.postMessage({
      type: "generateKeysNewMessage",
      payload: {
        fromId,
        toIdList,
        bytes: toUint8Array(msg.bytes),
        isBroadcast: Boolean(msg.isBroadcast),
      },
    });
  }
}

function sendSealedDkgItem(item) {
  const fromId = dkgUniqueKeyByParty[item.fromPartyIndex] || dkgMyUniqueKey;
  const targetUk = resolveTargetUniqueKey(dkgUniqueKeyByParty, item.targetPi, "DKG");
  const sealedBytes = dkgE2eeCtx.seal_envelope(item.msgBytes, item.targetPi);
  self.postMessage({
    type: "generateKeysNewMessage",
    payload: {
      fromId,
      toIdList: [targetUk],
      bytes: toUint8Array(sealedBytes),
      isBroadcast: item.isBroadcast,
    },
  });
}

function flushPendingDkgOutbound() {
  if (!dkgE2eeCtx || dkgPendingOutbound.length === 0) return;
  const remaining = [];
  for (const item of dkgPendingOutbound) {
    if (dkgE2eeCtx.has_peer_key(item.targetPi)) {
      sendSealedDkgItem(item);
    } else {
      remaining.push(item);
    }
  }
  dkgPendingOutbound = remaining;
}

async function handleSignMessage(payload) {
  const incomingRoomId =
    payload.roomId !== undefined && payload.roomId !== null && String(payload.roomId).trim() !== ""
      ? String(payload.roomId).trim()
      : null;

  freeSession(signSession);
  signSession = null;
  signRoomId = incomingRoomId;
  signUniqueKeyByParty = {};
  signPartyByUniqueKey = {};
  signPendingOutbound = [];

  const myUniqueKey = String(payload.id ?? "");
  if (!myUniqueKey) {
    throw new Error("signMessage missing local participant id (uniqueKey)");
  }
  signMyUniqueKey = myUniqueKey;

  const saveDataStr =
    typeof payload.saveData === "string"
      ? payload.saveData
      : JSON.stringify(payload.saveData);
  if (!saveDataStr) {
    throw new Error("signMessage missing saveData");
  }

  const myPartyIndex = wasmMod.extract_party_index(saveDataStr);
  signMyPartyIndex = myPartyIndex;
  signUniqueKeyByParty[myPartyIndex] = myUniqueKey;
  signPartyByUniqueKey[myUniqueKey] = myPartyIndex;
  knownUniqueKeyByParty[myPartyIndex] = myUniqueKey;
  knownPartyByUniqueKey[myUniqueKey] = myPartyIndex;

  const rawSigners = parseParticipantsInput(payload.participants);
  if (rawSigners.length !== 2) {
    throw new Error(`2-of-3 signing requires exactly 2 signers, got ${rawSigners.length}`);
  }

  const normalizedSigners = rawSigners.map((s) => {
    const uniqueKey = String(s.uniqueKey ?? s.id ?? "");
    if (!uniqueKey) {
      throw new Error("signer entry missing uniqueKey/id");
    }
    const rawIndex = Number(s.partyIndex);
    let partyIndex =
      Number.isInteger(rawIndex) && rawIndex >= 1 && rawIndex <= 3
        ? rawIndex
        : null;
    if (!partyIndex && uniqueKey === myUniqueKey) {
      partyIndex = myPartyIndex;
    }
    if (!partyIndex && knownPartyByUniqueKey[uniqueKey]) {
      partyIndex = knownPartyByUniqueKey[uniqueKey];
    }
    return { ...s, uniqueKey, partyIndex };
  });

  normalizedSigners.sort((a, b) => (a.partyIndex || 99) - (b.partyIndex || 99));

  const counterparty = normalizedSigners.find(
    (s) =>
      s.uniqueKey !== myUniqueKey ||
      (s.partyIndex && s.partyIndex !== myPartyIndex),
  );
  if (!counterparty) {
    throw new Error("Could not determine counterparty in signers list");
  }

  const counterpartyPartyIndex = counterparty.partyIndex;
  if (!counterpartyPartyIndex) {
    throw new Error(
      `Missing partyIndex for counterparty ${counterparty.uniqueKey}; include partyIndex on signers`,
    );
  }
  if (counterpartyPartyIndex === myPartyIndex) {
    throw new Error("Counterparty partyIndex cannot equal local partyIndex");
  }
  if (incomingRoomId && Array.isArray(payload.bannedPartyIndices)) {
    seedRoomPartyBans(incomingRoomId, payload.bannedPartyIndices);
  }
  assertNotBannedForSign(incomingRoomId, counterpartyPartyIndex, myPartyIndex);
  signCounterpartyPartyIndex = counterpartyPartyIndex;

  signUniqueKeyByParty[counterpartyPartyIndex] = counterparty.uniqueKey;
  signPartyByUniqueKey[counterparty.uniqueKey] = counterpartyPartyIndex;
  knownUniqueKeyByParty[counterpartyPartyIndex] = counterparty.uniqueKey;
  knownPartyByUniqueKey[counterparty.uniqueKey] = counterpartyPartyIndex;

  const messageBytes = toUint8Array(payload.message);
  if (messageBytes.length !== 32) {
    throw new Error(`Expected 32-byte message hash, got ${messageBytes.length} bytes`);
  }

  if (!payload.signId && !(incomingRoomId && payload.signRequestId)) {
    throw new Error("signMessage requires explicit signId or (roomId, signRequestId)");
  }

  signRequireE2ee = Boolean(payload.requireE2ee !== false);
  if (signRequireE2ee && !signE2eeCtx) {
    throw new Error("signMessage requires E2EE session context before starting");
  }

  const txMetaObj = payload.txMeta || payload.pendingTransaction || null;
  const hasUnsignedTx =
    typeof (payload.unsignedTx ?? txMetaObj?.unsignedTx) === "string" &&
    String(payload.unsignedTx ?? txMetaObj?.unsignedTx).trim() !== "";
  const skipOptOut = !signRequireE2ee && payload.skipTxVerify === true;
  const mustVerifyTx =
    signRequireE2ee ||
    Boolean(payload.requireUnsignedTx) ||
    (hasUnsignedTx && !skipOptOut);

  if (mustVerifyTx) {
    await verifyUnsignedTxInWorker(payload, messageBytes, signRequireE2ee);
  }

  const rawNonce =
    payload.attemptNonce !== undefined && payload.attemptNonce !== null
      ? String(payload.attemptNonce).trim()
      : "";

  if (payload.signId) {
    signSession = wasmMod.WasmSignSession.with_sign_id(
      saveDataStr,
      counterpartyPartyIndex,
      String(payload.signId),
      messageBytes,
    );
  } else if (signRequireE2ee) {
    if (!rawNonce) {
      throw new Error("signMessage requires a non-empty attemptNonce when E2EE v3 is enabled");
    }
    signSession = wasmMod.WasmSignSession.with_nonce_strict(
      saveDataStr,
      counterpartyPartyIndex,
      incomingRoomId,
      String(payload.signRequestId),
      rawNonce,
      messageBytes,
    );
  } else {
    signSession = rawNonce
      ? wasmMod.WasmSignSession.with_nonce_strict(
          saveDataStr,
          counterpartyPartyIndex,
          incomingRoomId,
          String(payload.signRequestId),
          rawNonce,
          messageBytes,
        )
      : wasmMod.WasmSignSession.with_nonce(
          saveDataStr,
          counterpartyPartyIndex,
          incomingRoomId,
          String(payload.signRequestId),
          null,
          messageBytes,
        );
  }

  const round1Messages = signSession.start_round1();
  emitSignMessages(round1Messages);
  drainMatchingSignEarlyQueue();
}

function drainMatchingSignEarlyQueue() {
  if (!signSession) return;
  const expectedSignId = signSession.sign_id_hex.toLowerCase();
  const remaining = [];
  const queued = signEarlyQueue.slice();
  signEarlyQueue = [];

  for (const item of queued) {
    if (!signSession) {
      remaining.push(item);
      continue;
    }
    const hdr = item.hdr;
    if (!hdr?.sessionId || hdr.sessionId.toLowerCase() !== expectedSignId) {
      remaining.push(item);
      continue;
    }
    if (!signUniqueKeyByParty[hdr.fromPartyIndex] || hdr.fromPartyIndex === signMyPartyIndex) {
      console.warn(
        `[WASM-Worker] Dropping queued Sign packet from non-signer partyIndex ${hdr.fromPartyIndex}`,
      );
      continue;
    }
    if (signRequireE2ee && signE2eeCtx && !signE2eeCtx.has_peer_key(hdr.fromPartyIndex)) {
      remaining.push(item);
      continue;
    }
    processAuthenticatedSignItem(item);
  }

  signEarlyQueue = remaining.concat(signEarlyQueue).slice(-MAX_EARLY_QUEUE);
}

function handleSignMessageUpdateBytes(payload) {
  let bytes;
  let hdr;
  try {
    bytes = toUint8Array(payload.bytes);
    hdr = wasmMod.decode_sealed_envelope_header(bytes);
  } catch (hdrErr) {
    console.warn(
      "[WASM-Worker] Dropping Sign packet with malformed outer envelope header:",
      hdrErr?.message || hdrErr,
    );
    return;
  }
  if (!hdr || !hdr.sessionId || !hdr.fromPartyIndex) {
    console.warn("[WASM-Worker] Dropping Sign packet missing outer sessionId/fromPartyIndex");
    return;
  }

  const item = {
    bytes,
    fromId: payload.fromId !== undefined && payload.fromId !== null ? String(payload.fromId) : null,
    isBroadcast: payload.isBroadcast !== undefined ? Boolean(payload.isBroadcast) : null,
    hdr,
  };

  // NEVER mutate knownUniqueKeyByParty / knownPartyByUniqueKey from unauthenticated incoming messages!
  if (!signSession) {
    if (signEarlyQueue.length < MAX_EARLY_QUEUE) {
      signEarlyQueue.push(item);
    }
    return;
  }

  const expectedSignId = signSession.sign_id_hex.toLowerCase();
  if (hdr.sessionId.toLowerCase() !== expectedSignId) {
    if (signEarlyQueue.length < MAX_EARLY_QUEUE) {
      signEarlyQueue.push(item);
    }
    return;
  }

  if (!signUniqueKeyByParty[hdr.fromPartyIndex] || hdr.fromPartyIndex === signMyPartyIndex) {
    console.warn(
      `[WASM-Worker] Dropping Sign packet from non-signer partyIndex ${hdr.fromPartyIndex}`,
    );
    return;
  }

  if (signRequireE2ee && signE2eeCtx && !signE2eeCtx.has_peer_key(hdr.fromPartyIndex)) {
    if (signEarlyQueue.length < MAX_EARLY_QUEUE) {
      signEarlyQueue.push(item);
    }
    return;
  }

  processAuthenticatedSignItem(item);
}

function processAuthenticatedSignItem(item) {
  if (!signSession) return;
  assertNotBannedForSign(signRoomId, signCounterpartyPartyIndex, signMyPartyIndex);

  // Step 1: Outer sender authentication & E2EE AES-GCM decryption.
  // Any forged/spoofed/undecryptable packet MUST be dropped WITHOUT killing signSession!
  let innerBytes = item.bytes;
  try {
    authenticateInboundItem(item, signUniqueKeyByParty, "Sign");

    if (signRequireE2ee) {
      if (!signE2eeCtx) {
        console.warn("[WASM-Worker] Sign: dropping packet because E2EE context is missing");
        return;
      }
      if (!item.hdr.isSealed) {
        console.warn("[WASM-Worker] Sign: dropping unsealed v2 packet while E2EE is required");
        return;
      }
      innerBytes = signE2eeCtx.open_envelope(item.bytes);
    }
  } catch (outerErr) {
    console.warn(
      "[WASM-Worker] Dropping unauthenticated/forged Sign packet without aborting session:",
      outerErr?.message || outerErr,
    );
    return;
  }

  // Step 2: Authenticated inner WireEnvelope processed by DKLs23 state machine.
  try {
    const progress = signSession.process_message(innerBytes);
    if (progress.status === "outbound" && Array.isArray(progress.messages)) {
      emitSignMessages(progress.messages);
    } else if (progress.status === "completed") {
      const signatureJson = progress.signatureJson;
      freeSession(signSession);
      signSession = null;
      signRoomId = null;
      freeSession(signE2eeCtx);
      signE2eeCtx = null;
      signRequireE2ee = true;
      signPendingOutbound = [];
      signEarlyQueue = [];
      self.postMessage({ type: "signMessageResult", payload: signatureJson });
    }
  } catch (err) {
    const activeRoom = signRoomId;
    const errObj = normalizeProtocolError(err, activeRoom, item?.hdr?.fromPartyIndex);
    if (errObj.isBan === true && activeRoom && errObj.bannedPartyIndex) {
      recordRoomPartyBan(activeRoom, errObj.bannedPartyIndex);
    }
    freeSession(signSession);
    signSession = null;
    signRoomId = null;
    freeSession(signE2eeCtx);
    signE2eeCtx = null;
    signRequireE2ee = true;
    signPendingOutbound = [];
    throw errObj;
  }
}

function emitSignMessages(messages) {
  if (signRequireE2ee && signE2eeCtx) {
    for (const msg of messages) {
      const targetPi = msg.isBroadcast ? signCounterpartyPartyIndex : Number(msg.toPartyIndex);
      const item = {
        msgBytes: toUint8Array(msg.bytes),
        fromPartyIndex: msg.fromPartyIndex,
        targetPi,
        isBroadcast: Boolean(msg.isBroadcast),
      };
      if (!signE2eeCtx.has_peer_key(targetPi)) {
        signPendingOutbound.push(item);
      } else {
        sendSealedSignItem(item);
      }
    }
    return;
  }

  for (const msg of messages) {
    const fromId = signUniqueKeyByParty[msg.fromPartyIndex] || signMyUniqueKey;
    const toIdList = msg.isBroadcast
      ? []
      : [resolveTargetUniqueKey(signUniqueKeyByParty, msg.toPartyIndex, "Sign")];
    self.postMessage({
      type: "signMessageNewMessage",
      payload: {
        fromId,
        toIdList,
        bytes: toUint8Array(msg.bytes),
        isBroadcast: Boolean(msg.isBroadcast),
      },
    });
  }
}

function sendSealedSignItem(item) {
  const fromId = signUniqueKeyByParty[item.fromPartyIndex] || signMyUniqueKey;
  const targetUk = resolveTargetUniqueKey(signUniqueKeyByParty, item.targetPi, "Sign");
  const sealedBytes = signE2eeCtx.seal_envelope(item.msgBytes, item.targetPi);
  self.postMessage({
    type: "signMessageNewMessage",
    payload: {
      fromId,
      toIdList: [targetUk],
      bytes: toUint8Array(sealedBytes),
      isBroadcast: item.isBroadcast,
    },
  });
}

function flushPendingSignOutbound() {
  if (!signE2eeCtx || signPendingOutbound.length === 0) return;
  const remaining = [];
  for (const item of signPendingOutbound) {
    if (signE2eeCtx.has_peer_key(item.targetPi)) {
      sendSealedSignItem(item);
    } else {
      remaining.push(item);
    }
  }
  signPendingOutbound = remaining;
}

function resolveTargetUniqueKey(map, partyIndex, label) {
  const key = map[partyIndex];
  if (!key) {
    throw new Error(`${label}: missing uniqueKey mapping for partyIndex ${partyIndex}`);
  }
  return key;
}

function toUint8Array(value) {
  if (value instanceof Uint8Array) {
    return value;
  }
  if (value instanceof ArrayBuffer) {
    return new Uint8Array(value);
  }
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (Array.isArray(value)) {
    return new Uint8Array(value);
  }
  if (typeof value === "string") {
    return new TextEncoder().encode(value);
  }
  throw new Error("Expected Uint8Array, ArrayBuffer, or byte array");
}

function postProgress(userId, progress, description) {
  self.postMessage({
    type: "progress",
    payload: {
      userId,
      progress,
      description,
    },
  });
}

const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_RHO = [
  0, 1, 62, 28, 27,
  36, 44, 6, 55, 20,
  3, 10, 43, 25, 39,
  41, 45, 15, 21, 8,
  18, 2, 61, 56, 14,
];
const KECCAK_PI = [
  0, 10, 20, 5, 15,
  16, 1, 11, 21, 6,
  7, 17, 2, 12, 22,
  23, 8, 18, 3, 13,
  14, 24, 9, 19, 4,
];
const KECCAK_MASK64 = 0xffffffffffffffffn;

function rotl64(x, n) {
  return n === 0 ? x : ((x << BigInt(n)) | (x >> BigInt(64 - n))) & KECCAK_MASK64;
}

function keccakF(st) {
  const bc = new Array(5);
  const t = new Array(25);
  for (let round = 0; round < 24; round++) {
    for (let x = 0; x < 5; x++) {
      bc[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
    }
    for (let x = 0; x < 5; x++) {
      const d = bc[(x + 4) % 5] ^ rotl64(bc[(x + 1) % 5], 1);
      for (let y = 0; y < 25; y += 5) st[x + y] ^= d;
    }
    for (let i = 0; i < 25; i++) {
      t[KECCAK_PI[i]] = rotl64(st[i], KECCAK_RHO[i]);
    }
    for (let y = 0; y < 25; y += 5) {
      for (let x = 0; x < 5; x++) {
        st[y + x] =
          t[y + x] ^ ((~t[y + ((x + 1) % 5)] & KECCAK_MASK64) & t[y + ((x + 2) % 5)]);
      }
    }
    st[0] ^= KECCAK_RC[round];
  }
}

function keccak256Bytes(input) {
  const rate = 136;
  const st = new Array(25).fill(0n);
  const padLen = rate - (input.length % rate);
  const padded = new Uint8Array(input.length + padLen);
  padded.set(input);
  padded[input.length] = 0x01;
  padded[padded.length - 1] |= 0x80;
  for (let off = 0; off < padded.length; off += rate) {
    for (let i = 0; i < 17; i++) {
      let lane = 0n;
      for (let b = 0; b < 8; b++) {
        lane |= BigInt(padded[off + i * 8 + b]) << BigInt(8 * b);
      }
      st[i] ^= lane;
    }
    keccakF(st);
  }
  const out = new Uint8Array(32);
  for (let i = 0; i < 4; i++) {
    const lane = st[i];
    for (let b = 0; b < 8; b++) {
      out[i * 8 + b] = Number((lane >> BigInt(8 * b)) & 0xffn);
    }
  }
  return out;
}

function bytesToHex(bytes) {
  let out = "0x";
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, "0");
  }
  return out;
}

function hexToBytesStrict(hexStr) {
  if (typeof hexStr !== "string") {
    throw new Error("unsignedTx must be a hex string");
  }
  const clean = hexStr.startsWith("0x") || hexStr.startsWith("0X") ? hexStr.slice(2) : hexStr;
  if (!clean || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error("Invalid hex encoding for unsignedTx");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < clean.length; i += 2) {
    out[i / 2] = parseInt(clean.slice(i, i + 2), 16);
  }
  return out;
}

function decodeRlp(bytes, offset = 0) {
  if (offset >= bytes.length) {
    throw new Error("Unexpected end of RLP buffer");
  }
  const b = bytes[offset];
  if (b <= 0x7f) {
    return { value: bytes.subarray(offset, offset + 1), next: offset + 1 };
  }
  if (b <= 0xb7) {
    const len = b - 0x80;
    const end = offset + 1 + len;
    if (end > bytes.length) throw new Error("RLP short string out of bounds");
    return { value: bytes.subarray(offset + 1, end), next: end };
  }
  if (b <= 0xbf) {
    const ll = b - 0xb7;
    if (offset + 1 + ll > bytes.length) throw new Error("RLP long string length out of bounds");
    let len = 0;
    for (let i = 0; i < ll; i++) len = (len << 8) | bytes[offset + 1 + i];
    const end = offset + 1 + ll + len;
    if (end > bytes.length) throw new Error("RLP long string out of bounds");
    return { value: bytes.subarray(offset + 1 + ll, end), next: end };
  }
  const isShort = b <= 0xf7;
  const ll = isShort ? 0 : b - 0xf7;
  if (offset + 1 + ll > bytes.length) throw new Error("RLP list length out of bounds");
  let len = isShort ? b - 0xc0 : 0;
  if (!isShort) {
    for (let i = 0; i < ll; i++) len = (len << 8) | bytes[offset + 1 + i];
  }
  let pos = offset + 1 + ll;
  const end = pos + len;
  if (end > bytes.length) throw new Error("RLP list out of bounds");
  const items = [];
  while (pos < end) {
    const decoded = decodeRlp(bytes, pos);
    items.push(decoded.value);
    pos = decoded.next;
  }
  if (pos !== end) throw new Error("RLP list length mismatch");
  return { value: items, next: end };
}

function rlpUintBytesToBigInt(bytes, fieldName) {
  if (!(bytes instanceof Uint8Array)) {
    throw new Error(`Sign verification failed: invalid RLP scalar for ${fieldName}`);
  }
  if (bytes.length === 0) {
    return 0n;
  }
  if (bytes[0] === 0) {
    throw new Error(`Sign verification failed: non-canonical leading zero in RLP ${fieldName}`);
  }
  let val = 0n;
  for (let i = 0; i < bytes.length; i++) {
    val = (val << 8n) | BigInt(bytes[i]);
  }
  return val;
}

async function fetchDealConfigInWorker(apiBaseUrl) {
  if (cachedWorkerDealConfig) {
    return cachedWorkerDealConfig;
  }
  if (typeof fetch !== "function") {
    return null;
  }
  try {
    let url = "/api/deal/config";
    if (apiBaseUrl) {
      url = `${String(apiBaseUrl).replace(/\/+$/, "")}/api/deal/config`;
    } else if (typeof self.location !== "undefined" && self.location.href) {
      url = new URL("/api/deal/config", self.location.href).href;
    }
    const resp = await fetch(url);
    if (!resp || !resp.ok) {
      return null;
    }
    const data = await resp.json();
    const cfg = data?.config || data;
    if (cfg && typeof cfg === "object") {
      cachedWorkerDealConfig = {
        tokenAddress: cfg.tokenAddress || null,
        tokenDecimals: cfg.tokenDecimals ?? 18,
        chainId: cfg.chainId ?? null,
        arbitratorWallet: cfg.arbitratorWallet || null,
        daemonAttestationWallet: cfg.daemonAttestationWallet || null,
      };
      return cachedWorkerDealConfig;
    }
  } catch (_ignore) {}
  return null;
}

const ALLOWED_SIGN_PURPOSES = new Set(["payout", "refund", "fee"]);
const MAX_GAS_COST_CEILING_WEI = 50000000000000000n; // 0.05 ETH

async function verifyUnsignedTxInWorker(payload, messageBytes, requireE2ee = true) {
  const txMeta = payload.txMeta || payload.pendingTransaction || null;
  const rawUnsignedTx = payload.unsignedTx ?? txMeta?.unsignedTx ?? "";
  if (typeof rawUnsignedTx !== "string" || rawUnsignedTx.trim() === "") {
    throw new Error("Sign verification failed: unsignedTx RLP is required");
  }
  if (payload.dealConfig && typeof payload.dealConfig === "object") {
    cachedWorkerDealConfig = {
      ...cachedWorkerDealConfig,
      ...payload.dealConfig,
    };
  }

  const txBytes = hexToBytesStrict(rawUnsignedTx.trim());
  if (txBytes.length < 4 || txBytes[0] !== 0x02) {
    throw new Error("Sign verification failed: unsignedTx must be EIP-1559 type 2");
  }

  const computedHash = keccak256Bytes(txBytes);
  for (let i = 0; i < 32; i++) {
    if (computedHash[i] !== messageBytes[i]) {
      throw new Error("Sign verification failed: keccak256(unsignedTx) !== messageToSign");
    }
  }

  const decoded = decodeRlp(txBytes, 1);
  if (decoded.next !== txBytes.length || !Array.isArray(decoded.value) || decoded.value.length !== 9) {
    throw new Error("Sign verification failed: malformed EIP-1559 RLP structure");
  }

  const [
    chainIdBytes,
    nonceBytes,
    maxPriorityFeeBytes,
    maxFeePerGasBytes,
    gasLimitBytes,
    toBytes,
    valueBytes,
    dataBytes,
  ] = decoded.value;
  const decodedChainId = Number(rlpUintBytesToBigInt(chainIdBytes, "chainId"));
  const _decodedNonce = rlpUintBytesToBigInt(nonceBytes, "nonce");
  const decodedMaxPriorityFee = rlpUintBytesToBigInt(
    maxPriorityFeeBytes,
    "maxPriorityFeePerGas",
  );
  const decodedMaxFeePerGas = rlpUintBytesToBigInt(maxFeePerGasBytes, "maxFeePerGas");
  const decodedGasLimit = rlpUintBytesToBigInt(gasLimitBytes, "gasLimit");
  if (!Number.isInteger(decodedChainId) || decodedChainId <= 0) {
    throw new Error("Sign verification failed: invalid transaction chainId");
  }
  if (decodedMaxPriorityFee > decodedMaxFeePerGas) {
    throw new Error(
      "Sign verification failed: maxPriorityFeePerGas exceeds maxFeePerGas",
    );
  }
  const maxGasCostWei = decodedGasLimit * decodedMaxFeePerGas;
  if (maxGasCostWei > MAX_GAS_COST_CEILING_WEI) {
    throw new Error(
      `Sign verification failed: gas cost ceiling exceeded (${maxGasCostWei} > ${MAX_GAS_COST_CEILING_WEI} wei / 0.05 ETH)`,
    );
  }
  if (!(toBytes instanceof Uint8Array) || toBytes.length !== 20) {
    throw new Error("Sign verification failed: invalid transaction 'to' address");
  }
  if (!(valueBytes instanceof Uint8Array) || valueBytes.length !== 0) {
    throw new Error("Sign verification failed: transaction ETH value must be 0n");
  }
  if (!(dataBytes instanceof Uint8Array) || dataBytes.length !== 68) {
    throw new Error("Sign verification failed: calldata must be 68-byte ERC20.transfer");
  }
  // Selector 0xa9059cbb = transfer(address,uint256)
  if (
    dataBytes[0] !== 0xa9 ||
    dataBytes[1] !== 0x05 ||
    dataBytes[2] !== 0x9c ||
    dataBytes[3] !== 0xbb
  ) {
    throw new Error("Sign verification failed: calldata selector is not ERC20 transfer");
  }
  for (let i = 4; i < 16; i++) {
    if (dataBytes[i] !== 0) {
      throw new Error("Sign verification failed: malformed ERC20 transfer recipient padding");
    }
  }

  const toAddress = bytesToHex(toBytes).toLowerCase();
  const recipient = bytesToHex(dataBytes.subarray(16, 36)).toLowerCase();
  let decodedAmountWei = 0n;
  for (let i = 36; i < 68; i++) {
    decodedAmountWei = (decodedAmountWei << 8n) | BigInt(dataBytes[i]);
  }

  const purpose = String(payload.purpose || txMeta?.purpose || "").trim().toLowerCase();
  if (!ALLOWED_SIGN_PURPOSES.has(purpose)) {
    throw new Error(
      `Sign verification failed: purpose '${purpose || "(empty)"}' must be strictly one of payout, refund, or fee`,
    );
  }

  const rw = payload.roleWallets || txMeta?.roleWallets || {};

  let pinnedCfgToken = cachedWorkerDealConfig?.tokenAddress || null;
  let pinnedCfgChainId = cachedWorkerDealConfig?.chainId ?? null;
  let rawExpToken =
    pinnedCfgToken ||
    payload.expectedTokenAddress ||
    payload.tokenAddress ||
    txMeta?.expectedTokenAddress ||
    txMeta?.tokenAddress ||
    null;
  let rawExpChainId =
    pinnedCfgChainId ??
    payload.expectedChainId ??
    payload.chainId ??
    txMeta?.expectedChainId ??
    txMeta?.chainId ??
    null;

  if (
    !rawExpToken ||
    rawExpChainId === null ||
    rawExpChainId === undefined ||
    (purpose === "fee" &&
      !payload.arbitratorWallet &&
      !txMeta?.arbitratorWallet &&
      !rw.arbitrator &&
      !cachedWorkerDealConfig?.arbitratorWallet)
  ) {
    const fetchedCfg = await fetchDealConfigInWorker(payload.apiBaseUrl);
    if (fetchedCfg?.tokenAddress) {
      pinnedCfgToken = fetchedCfg.tokenAddress;
      if (!rawExpToken) rawExpToken = fetchedCfg.tokenAddress;
    }
    if (fetchedCfg?.chainId !== null && fetchedCfg?.chainId !== undefined) {
      pinnedCfgChainId = fetchedCfg.chainId;
      if (rawExpChainId === null || rawExpChainId === undefined) {
        rawExpChainId = fetchedCfg.chainId;
      }
    }
  }

  if (pinnedCfgToken) {
    const normPinnedToken = String(pinnedCfgToken).trim().toLowerCase();
    for (const candidate of [
      payload.expectedTokenAddress,
      payload.tokenAddress,
      txMeta?.expectedTokenAddress,
      txMeta?.tokenAddress,
    ]) {
      if (candidate && String(candidate).trim().toLowerCase() !== normPinnedToken) {
        throw new Error(
          `Sign verification failed: tokenAddress (${candidate}) disagrees with pinned /api/deal/config (${normPinnedToken})`,
        );
      }
    }
    rawExpToken = normPinnedToken;
  }

  if (
    pinnedCfgChainId !== null &&
    pinnedCfgChainId !== undefined &&
    String(pinnedCfgChainId).trim() !== ""
  ) {
    const normPinnedChain = Number(pinnedCfgChainId);
    for (const candidate of [
      payload.expectedChainId,
      payload.chainId,
      txMeta?.expectedChainId,
      txMeta?.chainId,
    ]) {
      if (
        candidate !== null &&
        candidate !== undefined &&
        String(candidate).trim() !== "" &&
        Number(candidate) !== normPinnedChain
      ) {
        throw new Error(
          `Sign verification failed: chainId (${candidate}) disagrees with pinned /api/deal/config (${normPinnedChain})`,
        );
      }
    }
    rawExpChainId = normPinnedChain;
  }

  if (!rawExpToken || !/^0x[0-9a-fA-F]{40}$/.test(String(rawExpToken).trim())) {
    throw new Error(
      "Sign verification failed: non-null expectedTokenAddress is required",
    );
  }
  const expToken = String(rawExpToken).trim().toLowerCase();
  if (toAddress !== expToken) {
    throw new Error(
      `Sign verification failed: tx.to (${toAddress}) !== expected token (${expToken})`,
    );
  }

  const expChainId =
    rawExpChainId !== null && rawExpChainId !== undefined && String(rawExpChainId).trim() !== ""
      ? Number(rawExpChainId)
      : NaN;
  if (!Number.isInteger(expChainId) || expChainId <= 0) {
    throw new Error("Sign verification failed: expectedChainId is required");
  }
  if (Number(decodedChainId) !== Number(expChainId)) {
    throw new Error(
      `Sign verification failed: tx.chainId (${decodedChainId}) !== expectedChainId (${expChainId})`,
    );
  }

  const rawAmount =
    payload.expectedAmountRaw ??
    payload.amountRaw ??
    txMeta?.amountRaw ??
    null;
  if (rawAmount === null || rawAmount === undefined || String(rawAmount).trim() === "") {
    throw new Error("Sign verification failed: txMeta.amountRaw is required");
  }
  const expectedAmountWei = BigInt(String(rawAmount).trim());
  if (BigInt(decodedAmountWei) !== expectedAmountWei) {
    throw new Error(
      `Sign verification failed: ERC20 amount (${decodedAmountWei}) !== expected amountRaw (${expectedAmountWei})`,
    );
  }

  const sellerWallet = String(
    payload.sellerWallet || txMeta?.sellerWallet || rw.seller || "",
  )
    .trim()
    .toLowerCase();
  const buyerWallet = String(
    payload.buyerWallet || txMeta?.buyerWallet || rw.buyer || "",
  )
    .trim()
    .toLowerCase();
  const arbWallet = String(
    payload.arbitratorWallet ||
      txMeta?.arbitratorWallet ||
      rw.arbitrator ||
      cachedWorkerDealConfig?.arbitratorWallet ||
      "",
  )
    .trim()
    .toLowerCase();

  if (purpose === "payout") {
    if (!sellerWallet || (requireE2ee && !/^0x[0-9a-f]{40}$/.test(sellerWallet))) {
      throw new Error("Sign verification failed: seller role wallet is required for payout");
    }
    if (recipient !== sellerWallet) {
      throw new Error(
        `Sign verification failed: payout recipient (${recipient}) !== seller (${sellerWallet})`,
      );
    }
  } else if (purpose === "refund") {
    if (!buyerWallet || (requireE2ee && !/^0x[0-9a-f]{40}$/.test(buyerWallet))) {
      throw new Error("Sign verification failed: buyer role wallet is required for refund");
    }
    if (recipient !== buyerWallet) {
      throw new Error(
        `Sign verification failed: refund recipient (${recipient}) !== buyer (${buyerWallet})`,
      );
    }
  } else if (purpose === "fee") {
    if (!arbWallet || (requireE2ee && !/^0x[0-9a-f]{40}$/.test(arbWallet))) {
      throw new Error("Sign verification failed: arbitrator role wallet is required for fee");
    }
    if (recipient !== arbWallet) {
      throw new Error(
        `Sign verification failed: fee recipient (${recipient}) !== arbitrator (${arbWallet})`,
      );
    }
  }

  if (payload.expectedRecipient) {
    const expRecip = String(payload.expectedRecipient).toLowerCase();
    if (recipient !== expRecip) {
      throw new Error(
        `Sign verification failed: ERC20 recipient (${recipient}) !== expected (${expRecip})`,
      );
    }
  }

  if (Array.isArray(payload.allowedRecipients) && payload.allowedRecipients.length > 0) {
    const allowed = payload.allowedRecipients.map((a) => String(a).toLowerCase());
    if (!allowed.includes(recipient)) {
      throw new Error(
        `Sign verification failed: ERC20 recipient (${recipient}) is not a valid room participant/arbitrator`,
      );
    }
  }
}

function sendError(err) {
  const msg = err?.message || String(err);
  const isBan = Boolean(err && err.isBan === true);
  const rawBp = isBan ? (err?.bannedPartyIndex ?? err?.bannedParty ?? null) : null;
  const bannedPartyIndex =
    rawBp !== null &&
    rawBp !== undefined &&
    Number.isInteger(Number(rawBp)) &&
    Number(rawBp) >= 1 &&
    Number(rawBp) <= 3
      ? Number(rawBp)
      : null;
  const roomId = err?.roomId ?? undefined;
  self.postMessage({
    type: "error",
    payload: msg,
    code: isBan ? "BAN_COUNTERPARTY" : undefined,
    isBan,
    bannedPartyIndex,
    bannedParty: bannedPartyIndex ?? undefined,
    ...(roomId !== undefined ? { roomId } : {}),
  });
}
