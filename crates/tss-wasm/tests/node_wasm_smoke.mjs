import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import crypto from "node:crypto";
import { fileURLToPath, pathToFileURL } from "node:url";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ENGINE_ROOT = path.resolve(__dirname, "../../..");
const REPO_SRC = path.resolve(ENGINE_ROOT, "..");
const WASM_DIR = path.join(REPO_SRC, "frontend-users/public/wasm");
const WASM_JS_PATH = path.join(WASM_DIR, "tss_rust.js");
const WASM_BIN_PATH = path.join(WASM_DIR, "tss_rust_bg.wasm");
const WORKER_PATH = path.join(WASM_DIR, "wasm-worker.js");

async function loadTssWasm() {
  const mod = await import(pathToFileURL(WASM_JS_PATH).href);
  const wasmBytes = fs.readFileSync(WASM_BIN_PATH);
  await mod.default({ module_or_path: wasmBytes });
  return mod;
}

function assertSignatureFormat(sigJsonStr) {
  const parsed = JSON.parse(sigJsonStr);
  assert.equal(typeof parsed.signature, "string");
  assert.equal(typeof parsed.signature_recovery, "string");
  assert.equal(typeof parsed.r, "string");
  assert.equal(typeof parsed.s, "string");
  assert.equal(typeof parsed.signature_hex_65, "string");

  const sig64 = Buffer.from(parsed.signature, "base64");
  const rec1 = Buffer.from(parsed.signature_recovery, "base64");
  const r32 = Buffer.from(parsed.r, "base64");
  const s32 = Buffer.from(parsed.s, "base64");

  assert.equal(sig64.length, 64);
  assert.equal(rec1.length, 1);
  assert.ok(rec1[0] === 0 || rec1[0] === 1, `unexpected recovery id ${rec1[0]}`);
  assert.equal(r32.length, 32);
  assert.equal(s32.length, 32);
  assert.deepEqual(sig64.subarray(0, 32), r32);
  assert.deepEqual(sig64.subarray(32, 64), s32);

  assert.ok(parsed.signature_hex_65.startsWith("0x"));
  assert.equal(parsed.signature_hex_65.length, 132);
  const hex65 = Buffer.from(parsed.signature_hex_65.slice(2), "hex");
  assert.deepEqual(hex65.subarray(0, 64), sig64);
  assert.equal(hex65[64], rec1[0]);

  // Verify EIP-2 low-S: s <= secp256k1.n / 2
  const SECP256K1_N = BigInt(
    "0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141",
  );
  const sBig = BigInt("0x" + s32.toString("hex"));
  assert.ok(sBig > 0n && sBig <= SECP256K1_N / 2n, "s must satisfy EIP-2 low-S");

  return parsed;
}

async function testDirectWasmDkgAndAllSubsets(wasm) {
  console.log("==> [1/2] Direct WASM 2-of-3 DKG + Signing across [1,2], [1,3], [2,3]...");

  const info = wasm.engine_info();
  assert.equal(info.engine, "dkls23-v2");
  assert.equal(info.threshold, 2);
  assert.equal(info.shareCount, 3);

  const roomId = "550e8400-e29b-41d4-a716-446655440000";
  const dkgStart = performance.now();

  const sessions = new Map();
  const queue = [];
  for (const pi of [1, 2, 3]) {
    const s = new wasm.WasmDkgSession(pi, roomId);
    sessions.set(pi, s);
    queue.push(...s.start_round1());
  }

  const keyShares = new Map();
  while (queue.length > 0) {
    const msg = queue.shift();
    const targets = msg.isBroadcast
      ? [1, 2, 3].filter((p) => p !== msg.fromPartyIndex)
      : [msg.toPartyIndex];

    for (const target of targets) {
      const s = sessions.get(target);
      const res = s.process_message(msg.bytes);
      if (res.status === "outbound") {
        queue.push(...res.messages);
      } else if (res.status === "completed") {
        keyShares.set(target, res.resultJson);
      }
    }
  }

  const dkgElapsedMs = performance.now() - dkgStart;
  assert.equal(keyShares.size, 3, "all 3 parties must complete DKG");

  const parsedShares = new Map();
  for (const pi of [1, 2, 3]) {
    const obj = JSON.parse(keyShares.get(pi));
    assert.equal(obj.engine, "dkls23-v2");
    assert.equal(obj.partyIndex, pi);
    assert.match(obj.walletAddress, /^0x[0-9a-f]{40}$/);
    assert.equal(wasm.extract_party_index(keyShares.get(pi)), pi);
    assert.equal(wasm.extract_wallet_address(keyShares.get(pi)), obj.walletAddress);
    parsedShares.set(pi, obj);
  }

  const sharedAddress = parsedShares.get(1).walletAddress;
  assert.equal(parsedShares.get(2).walletAddress, sharedAddress);
  assert.equal(parsedShares.get(3).walletAddress, sharedAddress);
  console.log(`    DKG completed in ${dkgElapsedMs.toFixed(1)} ms -> ${sharedAddress}`);

  for (const s of sessions.values()) s.free();

  // Sign across all 3 subsets: [1,2], [1,3], [2,3]
  for (const [idxA, idxB] of [
    [1, 2],
    [1, 3],
    [2, 3],
  ]) {
    const signReqId = `req-${idxA}-${idxB}`;
    const msgHash = crypto
      .createHash("sha256")
      .update(`test-tx-${idxA}-${idxB}`)
      .digest();

    const signStart = performance.now();
    const signerA = new wasm.WasmSignSession(
      keyShares.get(idxA),
      idxB,
      roomId,
      signReqId,
      msgHash,
    );
    const signerB = new wasm.WasmSignSession(
      keyShares.get(idxB),
      idxA,
      roomId,
      signReqId,
      msgHash,
    );

    const signQueue = [...signerA.start_round1(), ...signerB.start_round1()];
    const results = new Map();

    while (signQueue.length > 0) {
      const msg = signQueue.shift();
      const target = msg.fromPartyIndex === idxA ? idxB : idxA;
      const machine = target === idxA ? signerA : signerB;
      const res = machine.process_message(msg.bytes);
      if (res.status === "outbound") {
        signQueue.push(...res.messages);
      } else if (res.status === "completed") {
        results.set(target, res.signatureJson);
      }
    }

    const signElapsedMs = performance.now() - signStart;
    assert.equal(results.size, 2, `subset [${idxA},${idxB}] must complete`);
    const sigA = assertSignatureFormat(results.get(idxA));
    const sigB = assertSignatureFormat(results.get(idxB));
    assert.deepEqual(sigA, sigB, `subset [${idxA},${idxB}] signatures must match`);

    signerA.free();
    signerB.free();
    console.log(
      `    Sign [${idxA},${idxB}] completed in ${signElapsedMs.toFixed(1)} ms (${sigA.signature_hex_65.slice(0, 18)}...)`,
    );
  }
}

async function createMockWorker(partyLabel) {
  const workerSource = fs.readFileSync(WORKER_PATH, "utf8");

  // Patch dynamic import("./tss_rust.js") / URL import inside vm harness
  const patchedSource = workerSource.replace(
    /mod = await import\(jsUrl\);/g,
    `mod = await globalThis.__nodeImport(jsUrl);`,
  );

  const inbox = [];
  let waitResolve = null;

  const selfObj = {
    location: {
      href: pathToFileURL(WORKER_PATH).href,
      pathname: "/wasm/wasm-worker.js",
    },
    crossOriginIsolated: false,
    postMessage(msg) {
      inbox.push(msg);
      if (waitResolve) {
        const r = waitResolve;
        waitResolve = null;
        r();
      }
    },
    onmessage: null,
  };

  const context = {
    self: selfObj,
    console,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    ArrayBuffer,
    URL,
    JSON,
    Math,
    Number,
    String,
    Boolean,
    Array,
    Object,
    Set,
    Map,
    BigInt,
    Promise,
    Error,
    fetch: async () => ({ ok: false, status: 404 }),
    __nodeImport: async (urlStr) => {
      // Load tss_rust.js via native ESM import and adapt default() for Node Buffer
      const mod = await import(urlStr);
      const wasmPath = urlStr.startsWith("file://")
        ? fileURLToPath(urlStr.replace("tss_rust.js", "tss_rust_bg.wasm"))
        : WASM_BIN_PATH;
      return {
        ...mod,
        default: async () => {
          const buf = fs.readFileSync(wasmPath);
          return mod.default({ module_or_path: buf });
        },
      };
    },
  };
  context.globalThis = context;

  vm.runInNewContext(patchedSource, context, {
    filename: `wasm-worker-${partyLabel}.js`,
  });

  async function nextMessage(predicate) {
    while (true) {
      const idx = inbox.findIndex(predicate);
      if (idx >= 0) {
        return inbox.splice(idx, 1)[0];
      }
      await new Promise((resolve) => {
        waitResolve = resolve;
      });
    }
  }

  async function send(data) {
    await selfObj.onmessage({ data });
  }

  return { send, nextMessage, inbox };
}

async function testWorkerAdapterProtocol() {
  console.log("==> [2/2] wasm-worker.js postMessage protocol (DKG + Sign [1,2], [1,3], [2,3])...");

  const participants = [
    {
      partyIndex: 3,
      id: "uk-arbitrator-3",
      uniqueKey: "uk-arbitrator-3",
      moniker: "0x3333333333333333333333333333333333333333",
    },
    {
      partyIndex: 1,
      id: "uk-buyer-1",
      uniqueKey: "uk-buyer-1",
      moniker: "0x1111111111111111111111111111111111111111",
    },
    {
      partyIndex: 2,
      id: "uk-seller-2",
      uniqueKey: "uk-seller-2",
      moniker: "0x2222222222222222222222222222222222222222",
    },
  ];
  const byUniqueKey = new Map(participants.map((p) => [p.uniqueKey, p]));

  const workers = new Map();
  for (const p of participants) {
    const w = await createMockWorker(`p${p.partyIndex}`);
    await w.send({ type: "init" });
    const ready = await w.nextMessage((m) => m.type === "wasm_ready");
    assert.equal(ready.type, "wasm_ready");

    const preStart = performance.now();
    await w.send({
      type: "generatePreParams",
      payload: { timeout: 120, curveType: 0, userId: p.uniqueKey },
    });
    const preRes = await w.nextMessage((m) => m.type === "generatedPreparamsResult");
    const preMs = performance.now() - preStart;
    assert.equal(preRes.payload.success, true);
    assert.ok(preMs < 50, `preParams took ${preMs}ms, expected <50ms`);
    const parsedPre = JSON.parse(preRes.payload.preParams);
    assert.equal(parsedPre.engine, "dkls23-v2");
    assert.equal(parsedPre.ready, true);

    workers.set(p.uniqueKey, w);
  }

  // Verify requireE2ee defaults to true (failing closed when E2EE session is not initialized)
  await workers.get(participants[0].uniqueKey).send({
    type: "generateKeys",
    payload: {
      id: participants[0].uniqueKey,
      roomId: "e2ee-default-check",
      participants,
      curveType: 0,
      timeout: 120,
    },
  });
  const defaultE2eeErr = await workers
    .get(participants[0].uniqueKey)
    .nextMessage((m) => m.type === "error");
  assert.match(defaultE2eeErr.payload, /E2EE session context/i);

  // Trigger generateKeys on all 3 workers (explicit requireE2ee: false for raw adapter test)
  const roomId = "worker-test-room-42";
  for (const p of participants) {
    await workers.get(p.uniqueKey).send({
      type: "generateKeys",
      payload: {
        id: p.uniqueKey,
        roomId,
        requireE2ee: false,
        participants,
        preParams: JSON.stringify({ engine: "dkls23-v2", ready: true }),
        curveType: 0,
        timeout: 120,
      },
    });
  }

  // Route worker messages until all 3 finish DKG
  const keyResults = new Map();
  while (keyResults.size < 3) {
    let progressed = false;
    for (const p of participants) {
      const w = workers.get(p.uniqueKey);
      while (w.inbox.length > 0) {
        const msg = w.inbox.shift();
        if (msg.type === "error") {
          throw new Error(`Worker ${p.uniqueKey} error: ${msg.payload}`);
        }
        if (msg.type === "generatedKeysResult") {
          keyResults.set(p.uniqueKey, msg.payload);
          progressed = true;
        } else if (msg.type === "generateKeysNewMessage") {
          progressed = true;
          const { fromId, toIdList, bytes, isBroadcast } = msg.payload;
          assert.equal(fromId, p.uniqueKey);
          const targets = isBroadcast
            ? participants.map((x) => x.uniqueKey).filter((uk) => uk !== fromId)
            : toIdList;
          assert.ok(targets.length > 0);
          for (const targetUk of targets) {
            assert.ok(byUniqueKey.has(targetUk));
            await workers.get(targetUk).send({
              type: "generateKeysUpdateBytes",
              payload: { fromId, bytes, isBroadcast },
            });
          }
        }
      }
    }
    if (!progressed) {
      await new Promise((r) => setTimeout(r, 5));
    }
  }

  const addresses = new Set(
    [...keyResults.values()].map((r) => JSON.parse(r).walletAddress),
  );
  assert.equal(addresses.size, 1, "all 3 workers must derive identical walletAddress");
  const walletAddr = [...addresses][0];
  console.log(`    Worker DKG succeeded across unsorted participants -> ${walletAddr}`);

  // Sign across [1,2], [1,3], [2,3] via worker protocol
  for (const [piA, piB] of [
    [1, 2],
    [1, 3],
    [2, 3],
  ]) {
    const pA = participants.find((p) => p.partyIndex === piA);
    const pB = participants.find((p) => p.partyIndex === piB);
    const signers = [pA, pB];
    const msgBytes = crypto
      .createHash("sha256")
      .update(`worker-sign-${piA}-${piB}`)
      .digest();
    const signRequestId = `worker-req-${piA}-${piB}`;

    for (const signer of signers) {
      await workers.get(signer.uniqueKey).send({
        type: "signMessage",
        payload: {
          id: signer.uniqueKey,
          roomId,
          signRequestId,
          requireE2ee: false,
          participants: JSON.stringify(signers),
          message: new Uint8Array(msgBytes),
          saveData: keyResults.get(signer.uniqueKey),
          curveType: 0,
          timeout: 120,
        },
      });
    }

    const signResults = new Map();
    while (signResults.size < 2) {
      let progressed = false;
      for (const signer of signers) {
        const w = workers.get(signer.uniqueKey);
        while (w.inbox.length > 0) {
          const msg = w.inbox.shift();
          if (msg.type === "error") {
            throw new Error(`Worker ${signer.uniqueKey} sign error: ${msg.payload}`);
          }
          if (msg.type === "signMessageResult") {
            signResults.set(signer.uniqueKey, msg.payload);
            progressed = true;
          } else if (msg.type === "signMessageNewMessage") {
            progressed = true;
            const { fromId, toIdList, bytes, isBroadcast } = msg.payload;
            const targets = isBroadcast
              ? signers.map((s) => s.uniqueKey).filter((uk) => uk !== fromId)
              : toIdList;
            for (const targetUk of targets) {
              await workers.get(targetUk).send({
                type: "signMessageUpdateBytes",
                payload: { fromId, bytes, isBroadcast },
              });
            }
          }
        }
      }
      if (!progressed) {
        await new Promise((r) => setTimeout(r, 5));
      }
    }

    const sigA = assertSignatureFormat(signResults.get(pA.uniqueKey));
    const sigB = assertSignatureFormat(signResults.get(pB.uniqueKey));
    assert.deepEqual(sigA, sigB);
    console.log(
      `    Worker Sign [${piA},${piB}] succeeded -> ${sigA.signature_hex_65.slice(0, 18)}...`,
    );
  }
}

async function testLegacyOmittedPartyIndexFallback() {
  console.log("==> [3/6] wasm-worker.js rejects omitted partyIndex in DKG (S1-F06)...");
  const participantsMissingIndex = [
    { id: "uk-1", uniqueKey: "uk-1", moniker: "0x1111111111111111111111111111111111111111" },
    { id: "uk-2", uniqueKey: "uk-2", moniker: "0x2222222222222222222222222222222222222222" },
    { id: "uk-3", uniqueKey: "uk-3", moniker: "0x3333333333333333333333333333333333333333" },
  ];

  const w = await createMockWorker("s1-f06-check");
  await w.send({ type: "init" });
  await w.nextMessage((m) => m.type === "wasm_ready");

  await w.send({
    type: "generateKeys",
    payload: {
      id: "uk-1",
      requireE2ee: false,
      participants: participantsMissingIndex,
      preParams: JSON.stringify({ engine: "dkls23-v2", ready: true }),
      curveType: 0,
      timeout: 120,
    },
  });
  const errMsg = await w.nextMessage((m) => m.type === "error");
  assert.match(errMsg.payload, /partyIndex/i);
  console.log("    Omitted partyIndex in DKG rejected cleanly.");
}

async function testEarlyQueueDkgAndSign() {
  console.log("==> [4/4] wasm-worker.js early Round-1 queue preservation (DKG + Sign)...");
  const participants = [
    { partyIndex: 1, id: "eq-1", uniqueKey: "eq-1", moniker: "0x1111111111111111111111111111111111111111" },
    { partyIndex: 2, id: "eq-2", uniqueKey: "eq-2", moniker: "0x2222222222222222222222222222222222222222" },
    { partyIndex: 3, id: "eq-3", uniqueKey: "eq-3", moniker: "0x3333333333333333333333333333333333333333" },
  ];
  const roomId = "early-queue-dkg-room";
  const workers = new Map();
  for (const p of participants) {
    const w = await createMockWorker(`eq-${p.partyIndex}`);
    await w.send({ type: "init" });
    await w.nextMessage((m) => m.type === "wasm_ready");
    workers.set(p.uniqueKey, w);
  }

  // Only Party 1 & Party 2 start generateKeys first; deliver their Round 1 messages to Party 3 BEFORE Party 3 calls generateKeys
  for (const p of participants.slice(0, 2)) {
    await workers.get(p.uniqueKey).send({
      type: "generateKeys",
      payload: {
        id: p.uniqueKey,
        roomId,
        requireE2ee: false,
        participants,
        curveType: 0,
        timeout: 120,
      },
    });
  }

  for (const p of participants.slice(0, 2)) {
    const w = workers.get(p.uniqueKey);
    for (const msg of w.inbox.splice(0)) {
      if (msg.type === "generateKeysNewMessage") {
        const { fromId, toIdList, bytes, isBroadcast } = msg.payload;
        const targets = isBroadcast
          ? participants.map((x) => x.uniqueKey).filter((uk) => uk !== fromId)
          : toIdList;
        for (const targetUk of targets) {
          await workers.get(targetUk).send({
            type: "generateKeysUpdateBytes",
            payload: { fromId, bytes, isBroadcast },
          });
        }
      }
    }
  }

  // Now Party 3 starts generateKeys late — must drain buffered Round 1 messages from Party 1 & 2!
  await workers.get("eq-3").send({
    type: "generateKeys",
    payload: {
      id: "eq-3",
      roomId,
      requireE2ee: false,
      participants,
      curveType: 0,
      timeout: 120,
    },
  });

  const keyResults = new Map();
  while (keyResults.size < 3) {
    let progressed = false;
    for (const p of participants) {
      const w = workers.get(p.uniqueKey);
      while (w.inbox.length > 0) {
        const msg = w.inbox.shift();
        if (msg.type === "error") throw new Error(msg.payload);
        if (msg.type === "generatedKeysResult") {
          keyResults.set(p.uniqueKey, msg.payload);
          progressed = true;
        } else if (msg.type === "generateKeysNewMessage") {
          progressed = true;
          const { fromId, toIdList, bytes, isBroadcast } = msg.payload;
          const targets = isBroadcast
            ? participants.map((x) => x.uniqueKey).filter((uk) => uk !== fromId)
            : toIdList;
          for (const targetUk of targets) {
            await workers.get(targetUk).send({
              type: "generateKeysUpdateBytes",
              payload: { fromId, bytes, isBroadcast },
            });
          }
        }
      }
    }
    if (!progressed) await new Promise((r) => setTimeout(r, 5));
  }

  const addrs = new Set([...keyResults.values()].map((r) => JSON.parse(r).walletAddress));
  assert.equal(addrs.size, 1);

  // Now test early Round 1 sign message delivered to Party 3 before Party 3 calls signMessage
  const signers = [participants[0], participants[2]];
  const msgBytes = crypto.createHash("sha256").update("early-sign-msg").digest();
  await workers.get("eq-1").send({
    type: "signMessage",
    payload: {
      id: "eq-1",
      roomId,
      signRequestId: "eq-sign-1",
      requireE2ee: false,
      participants: JSON.stringify(signers),
      message: new Uint8Array(msgBytes),
      saveData: keyResults.get("eq-1"),
    },
  });

  const r1 = workers.get("eq-1").inbox.splice(0).filter((m) => m.type === "signMessageNewMessage");
  assert.equal(r1.length, 1);
  await workers.get("eq-3").send({
    type: "signMessageUpdateBytes",
    payload: { fromId: "eq-1", bytes: r1[0].payload.bytes, isBroadcast: false },
  });

  await workers.get("eq-3").send({
    type: "signMessage",
    payload: {
      id: "eq-3",
      roomId,
      signRequestId: "eq-sign-1",
      requireE2ee: false,
      participants: JSON.stringify(signers),
      message: new Uint8Array(msgBytes),
      saveData: keyResults.get("eq-3"),
    },
  });

  const signResults = new Map();
  while (signResults.size < 2) {
    let progressed = false;
    for (const s of signers) {
      const w = workers.get(s.uniqueKey);
      while (w.inbox.length > 0) {
        const msg = w.inbox.shift();
        if (msg.type === "error") throw new Error(msg.payload);
        if (msg.type === "signMessageResult") {
          signResults.set(s.uniqueKey, msg.payload);
          progressed = true;
        } else if (msg.type === "signMessageNewMessage") {
          progressed = true;
          const { fromId, toIdList, bytes, isBroadcast } = msg.payload;
          const targets = isBroadcast
            ? signers.map((x) => x.uniqueKey).filter((uk) => uk !== fromId)
            : toIdList;
          for (const targetUk of targets) {
            await workers.get(targetUk).send({
              type: "signMessageUpdateBytes",
              payload: { fromId, bytes, isBroadcast },
            });
          }
        }
      }
    }
    if (!progressed) await new Promise((r) => setTimeout(r, 5));
  }

  assert.deepEqual(
    assertSignatureFormat(signResults.get("eq-1")),
    assertSignatureFormat(signResults.get("eq-3")),
  );
  console.log(`    Early-queue DKG + Sign [1,3] succeeded -> ${[...addrs][0]}`);
}

async function testE2eeAndSenderAuthAndRejectMissingSignId(wasm) {
  console.log("==> [5/5] E2EE SealedWireEnvelope v3, delegation cert, sender auth, and no fallback signId...");
  const ethersPath = path.join(REPO_SRC, "frontend-users/node_modules/ethers/lib.esm/index.js");
  const { ethers } = await import(pathToFileURL(ethersPath).href);

  const wallets = [
    new ethers.Wallet("0x" + "11".repeat(32)),
    new ethers.Wallet("0x" + "22".repeat(32)),
    new ethers.Wallet("0x" + "33".repeat(32)),
  ];
  const participants = [
    { partyIndex: 1, id: "e2ee-1", uniqueKey: "e2ee-1", moniker: wallets[0].address.toLowerCase(), walletAddress: wallets[0].address.toLowerCase() },
    { partyIndex: 2, id: "e2ee-2", uniqueKey: "e2ee-2", moniker: wallets[1].address.toLowerCase(), walletAddress: wallets[1].address.toLowerCase() },
    { partyIndex: 3, id: "e2ee-3", uniqueKey: "e2ee-3", moniker: wallets[2].address.toLowerCase(), walletAddress: wallets[2].address.toLowerCase() },
  ];

  const roomId = "9001";
  const attemptNonce = "nonce_deadbeef_1234";
  const dkgSessionIdHex = wasm.derive_dkg_session_id_with_nonce_hex(roomId, attemptNonce);
  const expIso = new Date(Date.now() + 3600_000).toISOString();

  const workers = new Map();
  const sessionKeyEntries = [];

  for (let i = 0; i < 3; i += 1) {
    const p = participants[i];
    const w = await createMockWorker(`e2ee-${p.partyIndex}`);
    await w.send({ type: "init" });
    await w.nextMessage((m) => m.type === "wasm_ready");

    await w.send({
      type: "createE2eeDelegateKeypair",
      payload: { requestId: "del-1", walletAddress: p.walletAddress, expIso },
    });
    const delRes = await w.nextMessage((m) => m.type === "e2eeDelegateKeypairReady");
    assert.equal(
      delRes.payload.delegatePrivateKeyHex,
      undefined,
      "E2EE delegate private key MUST remain inside worker",
    );
    const walletSig = await wallets[i].signMessage(delRes.payload.delegationMessage);

    await w.send({
      type: "initE2eeSession",
      payload: {
        kind: "keygen",
        roomId,
        sessionIdHex: dkgSessionIdHex,
        partyIndex: p.partyIndex,
      },
    });
    const e2eeReady = await w.nextMessage((m) => m.type === "e2eeSessionReady");
    sessionKeyEntries.push({
      partyIndex: p.partyIndex,
      expectedWallet: p.walletAddress,
      x25519PubkeyHex: e2eeReady.payload.x25519PubkeyHex,
      eip191Signature: e2eeReady.payload.sessionSig,
      delegationCert: {
        wallet: p.walletAddress,
        delegate: delRes.payload.delegatePublicKeyHex,
        exp: expIso,
        walletEip191Sig: walletSig,
        sessionSig: e2eeReady.payload.sessionSig,
      },
    });
    workers.set(p.uniqueKey, { w, del: delRes.payload, walletSig, wallet: wallets[i] });
  }

  for (const p of participants) {
    const { w } = workers.get(p.uniqueKey);
    const peers = sessionKeyEntries.filter((e) => e.partyIndex !== p.partyIndex);
    await w.send({
      type: "registerPeerSessionKeys",
      payload: { kind: "keygen", sessionIdHex: dkgSessionIdHex, peers },
    });
    await w.nextMessage((m) => m.type === "peerSessionKeysRegistered");
    await w.send({
      type: "generateKeys",
      payload: {
        id: p.uniqueKey,
        roomId,
        attemptNonce,
        requireE2ee: true,
        participants,
        curveType: 0,
        timeout: 120,
      },
    });
  }

  const keyResults = new Map();
  while (keyResults.size < 3) {
    let progressed = false;
    for (const p of participants) {
      const { w } = workers.get(p.uniqueKey);
      while (w.inbox.length > 0) {
        const msg = w.inbox.shift();
        if (msg.type === "error") throw new Error(msg.payload);
        if (msg.type === "generatedKeysResult") {
          keyResults.set(p.uniqueKey, msg.payload);
          progressed = true;
        } else if (msg.type === "generateKeysNewMessage") {
          progressed = true;
          const { fromId, toIdList, bytes, isBroadcast } = msg.payload;
          // Per-peer sealing invariant: even broadcasts MUST specify exact single target in toIdList!
          assert.equal(toIdList.length, 1);
          const hdr = wasm.decode_sealed_envelope_header(bytes);
          assert.equal(hdr.v, 3);
          assert.equal(hdr.isSealed, true);
          assert.equal(hdr.isBroadcast, isBroadcast);
          await workers.get(toIdList[0]).w.send({
            type: "generateKeysUpdateBytes",
            payload: { fromId, bytes, isBroadcast },
          });
        }
      }
    }
    if (!progressed) await new Promise((r) => setTimeout(r, 5));
  }

  // Verify omitting roomId/signRequestId on signMessage is rejected
  const testW = workers.get("e2ee-1").w;
  const dummyHash = crypto.createHash("sha256").update("no-fallback").digest();
  await testW.send({
    type: "signMessage",
    payload: {
      id: "e2ee-1",
      participants: JSON.stringify([participants[0], participants[2]]),
      message: new Uint8Array(dummyHash),
      saveData: keyResults.get("e2ee-1"),
    },
  });
  const noReqErr = await testW.nextMessage((m) => m.type === "error");
  assert.match(noReqErr.payload, /signId|signRequestId/i);

  // Also verify signMessage defaults requireE2ee to true when signE2eeCtx is not initialized
  await testW.send({
    type: "signMessage",
    payload: {
      id: "e2ee-1",
      roomId,
      signRequestId: "999",
      participants: JSON.stringify([participants[0], participants[2]]),
      message: new Uint8Array(dummyHash),
      saveData: keyResults.get("e2ee-1"),
    },
  });
  const noSignE2eeErr = await testW.nextMessage((m) => m.type === "error");
  assert.match(noSignE2eeErr.payload, /E2EE session context/i);

  // Run E2EE Signing [1, 3] and test mandatory RLP + strict nonce + sender spoofing rejection
  const signReqId = "55";
  const signNonce = "sign_nonce_99";
  const e2eeTokenAddress = "0x9999999999999999999999999999999999999999";
  const e2eeErc20 = new ethers.Interface(["function transfer(address to, uint256 amount) returns (bool)"]);
  const e2eeUnsignedTxObj = ethers.Transaction.from({
    type: 2,
    chainId: 11155111,
    nonce: 0,
    maxPriorityFeePerGas: 1_000_000_000n,
    maxFeePerGas: 2_000_000_000n,
    gasLimit: 65000n,
    to: e2eeTokenAddress,
    value: 0n,
    data: e2eeErc20.encodeFunctionData("transfer", [participants[1].walletAddress, 2_500_000n]),
  });
  const msgHex = e2eeUnsignedTxObj.unsignedHash;
  const msgBytes = Buffer.from(msgHex.slice(2), "hex");
  const signIdHex = wasm.derive_sign_id_v3_strict_hex(roomId, signReqId, signNonce, msgHex);
  const signers = [participants[0], participants[2]];
  const signKeyEntries = [];

  for (const s of signers) {
    const entry = workers.get(s.uniqueKey);
    await entry.w.send({
      type: "initE2eeSession",
      payload: {
        kind: "sign",
        roomId,
        sessionIdHex: signIdHex,
        partyIndex: s.partyIndex,
      },
    });
    const e2eeReady = await entry.w.nextMessage((m) => m.type === "e2eeSessionReady");
    signKeyEntries.push({
      partyIndex: s.partyIndex,
      expectedWallet: s.walletAddress,
      x25519PubkeyHex: e2eeReady.payload.x25519PubkeyHex,
      eip191Signature: e2eeReady.payload.sessionSig,
      delegationCert: {
        wallet: s.walletAddress,
        delegate: entry.del.delegatePublicKeyHex,
        exp: expIso,
        walletEip191Sig: entry.walletSig,
        sessionSig: e2eeReady.payload.sessionSig,
      },
    });
  }

  for (const s of signers) {
    const { w } = workers.get(s.uniqueKey);
    const peers = signKeyEntries.filter((e) => e.partyIndex !== s.partyIndex);
    await w.send({
      type: "registerPeerSessionKeys",
      payload: { kind: "sign", sessionIdHex: signIdHex, peers },
    });
    await w.nextMessage((m) => m.type === "peerSessionKeysRegistered");
  }

  // N-M4: When requireE2ee !== false, missing unsignedTx MUST be rejected even if skipTxVerify: true!
  await workers.get("e2ee-1").w.send({
    type: "signMessage",
    payload: {
      id: "e2ee-1",
      roomId,
      signRequestId: signReqId,
      attemptNonce: signNonce,
      requireE2ee: true,
      skipTxVerify: true,
      participants: JSON.stringify(signers),
      message: new Uint8Array(msgBytes),
      saveData: keyResults.get("e2ee-1"),
    },
  });
  const missingTxInE2eeErr = await workers.get("e2ee-1").w.nextMessage((m) => m.type === "error");
  assert.match(missingTxInE2eeErr.payload, /unsignedTx RLP is required/i);
  assert.equal(missingTxInE2eeErr.isBan, false);

  // M5 residual: When requireE2ee !== false, empty/whitespace attemptNonce MUST be rejected!
  await workers.get("e2ee-1").w.send({
    type: "signMessage",
    payload: {
      id: "e2ee-1",
      roomId,
      signRequestId: signReqId,
      attemptNonce: "   ",
      requireE2ee: true,
      unsignedTx: e2eeUnsignedTxObj.unsignedSerialized,
      txMeta: {
        purpose: "payout",
        chainId: 11155111,
        tokenAddress: e2eeTokenAddress,
        amountRaw: "2500000",
        buyerWallet: participants[0].walletAddress,
        sellerWallet: participants[1].walletAddress,
        arbitratorWallet: participants[2].walletAddress,
      },
      participants: JSON.stringify(signers),
      message: new Uint8Array(msgBytes),
      saveData: keyResults.get("e2ee-1"),
    },
  });
  const emptyNonceErr = await workers.get("e2ee-1").w.nextMessage((m) => m.type === "error");
  assert.match(emptyNonceErr.payload, /attemptNonce/i);
  assert.equal(emptyNonceErr.isBan, false);

  for (const s of signers) {
    const { w } = workers.get(s.uniqueKey);
    await w.send({
      type: "signMessage",
      payload: {
        id: s.uniqueKey,
        roomId,
        signRequestId: signReqId,
        attemptNonce: signNonce,
        requireE2ee: true,
        unsignedTx: e2eeUnsignedTxObj.unsignedSerialized,
        dealConfig: {
          chainId: 11155111,
          tokenAddress: e2eeTokenAddress,
          arbitratorWallet: participants[2].walletAddress,
        },
        txMeta: {
          purpose: "payout",
          chainId: 11155111,
          tokenAddress: e2eeTokenAddress,
          amountRaw: "2500000",
          buyerWallet: participants[0].walletAddress,
          sellerWallet: participants[1].walletAddress,
          arbitratorWallet: participants[2].walletAddress,
        },
        participants: JSON.stringify(signers),
        message: new Uint8Array(msgBytes),
        saveData: keyResults.get(s.uniqueKey),
      },
    });
  }

  // S1-F03: Test non-signer 3rd-party spoofing, broadcast mismatch, garbage header, and tampered AES-GCM tag!
  // NONE of these forged packets may emit an error or destroy worker 3's active signSession!
  const p1R1 = await workers.get("e2ee-1").w.nextMessage((m) => m.type === "signMessageNewMessage");

  // (a) Garbage outer envelope bytes
  await workers.get("e2ee-3").w.send({
    type: "signMessageUpdateBytes",
    payload: { fromId: "e2ee-2", bytes: new Uint8Array([1, 2, 3, 4, 5]), isBroadcast: false },
  });
  // (b) Sender spoofing (non-signer 3rd party e2ee-2 replaying e2ee-1's packet)
  await workers.get("e2ee-3").w.send({
    type: "signMessageUpdateBytes",
    payload: { fromId: "e2ee-2", bytes: p1R1.payload.bytes, isBroadcast: p1R1.payload.isBroadcast },
  });
  // (c) Broadcast flag mismatch
  await workers.get("e2ee-3").w.send({
    type: "signMessageUpdateBytes",
    payload: { fromId: "e2ee-1", bytes: p1R1.payload.bytes, isBroadcast: !p1R1.payload.isBroadcast },
  });
  // (d) Tampered outer E2EE AES-GCM ciphertext
  const tamperedSealedObj = JSON.parse(Buffer.from(p1R1.payload.bytes).toString("utf8"));
  const ctRaw = Buffer.from(tamperedSealedObj.ciphertextB64, "base64");
  ctRaw[0] ^= 0xff;
  tamperedSealedObj.ciphertextB64 = ctRaw.toString("base64");
  await workers.get("e2ee-3").w.send({
    type: "signMessageUpdateBytes",
    payload: {
      fromId: "e2ee-1",
      bytes: new Uint8Array(Buffer.from(JSON.stringify(tamperedSealedObj), "utf8")),
      isBroadcast: p1R1.payload.isBroadcast,
    },
  });

  // Verify zero fatal errors emitted on worker 3
  assert.equal(
    workers.get("e2ee-3").w.inbox.filter((m) => m.type === "error").length,
    0,
    "forged/spoofed/tampered outer packets must be dropped WITHOUT emitting error or killing signSession",
  );

  // Now deliver the authentic Round 1 packet from e2ee-1 WITHOUT resetting worker 1 or worker 3!
  await workers.get("e2ee-3").w.send({
    type: "signMessageUpdateBytes",
    payload: { fromId: "e2ee-1", bytes: p1R1.payload.bytes, isBroadcast: p1R1.payload.isBroadcast },
  });

  const signResults = new Map();
  while (signResults.size < 2) {
    let progressed = false;
    for (const s of signers) {
      const { w } = workers.get(s.uniqueKey);
      while (w.inbox.length > 0) {
        const msg = w.inbox.shift();
        if (msg.type === "error") throw new Error(msg.payload);
        if (msg.type === "signMessageResult") {
          signResults.set(s.uniqueKey, msg.payload);
          progressed = true;
        } else if (msg.type === "signMessageNewMessage") {
          progressed = true;
          const { fromId, toIdList, bytes, isBroadcast } = msg.payload;
          assert.equal(toIdList.length, 1);
          await workers.get(toIdList[0]).w.send({
            type: "signMessageUpdateBytes",
            payload: { fromId, bytes, isBroadcast },
          });
        }
      }
    }
    if (!progressed) await new Promise((r) => setTimeout(r, 5));
  }

  const sig1 = assertSignatureFormat(signResults.get("e2ee-1"));
  const sig3 = assertSignatureFormat(signResults.get("e2ee-3"));
  assert.deepEqual(sig1, sig3);
  console.log(`    E2EE Sign [1,3] + delegation cert + S1-F03 session-kill immunity passed -> ${sig1.signature_hex_65.slice(0, 18)}...`);
}

async function testBanCounterpartyPersistenceAndRlpVerification(wasm) {
  console.log("==> [6/6] S1-F01 worker BAN_COUNTERPARTY persistence + S2/S3 HIGH-3 RLP verification...");
  const ethersPath = path.join(REPO_SRC, "frontend-users/node_modules/ethers/lib.esm/index.js");
  const { ethers } = await import(pathToFileURL(ethersPath).href);

  const banRoomId = "9901";
  const participants = [
    { partyIndex: 1, id: "ban-1", uniqueKey: "ban-1", moniker: "0x1111111111111111111111111111111111111111" },
    { partyIndex: 2, id: "ban-2", uniqueKey: "ban-2", moniker: "0x2222222222222222222222222222222222222222" },
    { partyIndex: 3, id: "ban-3", uniqueKey: "ban-3", moniker: "0x3333333333333333333333333333333333333333" },
  ];

  // Run fast DKG for banRoomId
  const sessions = new Map();
  const q = [];
  for (const pi of [1, 2, 3]) {
    const s = new wasm.WasmDkgSession(pi, banRoomId);
    sessions.set(pi, s);
    q.push(...s.start_round1());
  }
  const shares = new Map();
  while (q.length > 0) {
    const m = q.shift();
    const targets = m.isBroadcast ? [1, 2, 3].filter((p) => p !== m.fromPartyIndex) : [m.toPartyIndex];
    for (const t of targets) {
      const res = sessions.get(t).process_message(m.bytes);
      if (res.status === "outbound") q.push(...res.messages);
      else if (res.status === "completed") shares.set(t, res.resultJson);
    }
  }
  for (const s of sessions.values()) s.free();

  // Start worker 3 and raw malicious peer 1 in banRoomId
  const w3 = await createMockWorker("ban-w3");
  await w3.send({ type: "init" });
  await w3.nextMessage((m) => m.type === "wasm_ready");

  const signers = [participants[0], participants[2]];
  const msgBytes = crypto.createHash("sha256").update("ban-test-msg").digest();
  const signReqId = "ban-req-1";

  await w3.send({
    type: "signMessage",
    payload: {
      id: "ban-3",
      roomId: banRoomId,
      signRequestId: signReqId,
      requireE2ee: false,
      participants: JSON.stringify(signers),
      message: new Uint8Array(msgBytes),
      saveData: shares.get(3),
    },
  });
  const w3R1 = await w3.nextMessage((m) => m.type === "signMessageNewMessage");

  // Peer 1 computes legitimate Round 1 & Round 2, then corrupts tail OT byte of Round 2
  const peer1Machine = new wasm.WasmSignSession(shares.get(1), 3, banRoomId, signReqId, msgBytes);
  const p1R1 = peer1Machine.start_round1()[0];
  await w3.send({
    type: "signMessageUpdateBytes",
    payload: { fromId: "ban-1", bytes: p1R1.bytes, isBroadcast: p1R1.isBroadcast },
  });
  const p1R2Progress = peer1Machine.process_message(w3R1.payload.bytes);
  assert.equal(p1R2Progress.status, "outbound");
  peer1Machine.free();

  // Corrupt inner payloadB64 of Party 1's Round 2 envelope to trigger DKLs23 AbortKind::BanCounterparty(1)
  const r2EnvJson = JSON.parse(Buffer.from(p1R2Progress.messages[0].bytes).toString("utf8"));
  const innerRaw = Buffer.from(r2EnvJson.payloadB64, "base64");
  innerRaw[innerRaw.length - 1] ^= 0x01;
  r2EnvJson.payloadB64 = innerRaw.toString("base64");

  await w3.send({
    type: "signMessageUpdateBytes",
    payload: {
      fromId: "ban-1",
      bytes: new Uint8Array(Buffer.from(JSON.stringify(r2EnvJson), "utf8")),
      isBroadcast: Boolean(r2EnvJson.isBroadcast),
    },
  });
  const banErr = await w3.nextMessage((m) => m.type === "error");
  assert.equal(banErr.isBan, true);
  assert.equal(banErr.code, "BAN_COUNTERPARTY");
  assert.equal(banErr.bannedPartyIndex, 1);
  assert.equal(banErr.bannedParty, 1);
  assert.equal(banErr.roomId, banRoomId);

  // B1 / N-H2: DelegationCert with exp = "BAN_COUNTERPARTY 2027-01-01" MUST NOT contain "BAN_COUNTERPARTY"
  // in its error message and MUST have isBan === false (never triggering a false ban)!
  const injectW = await createMockWorker("b1-inject-check");
  await injectW.send({ type: "init" });
  await injectW.nextMessage((m) => m.type === "wasm_ready");
  const injectSid = wasm.derive_dkg_session_id_v3_strict_hex("9909", "inject_nonce_1");
  await injectW.send({
    type: "initE2eeSession",
    payload: { kind: "keygen", roomId: "9909", sessionIdHex: injectSid, partyIndex: 3 },
  });
  await injectW.nextMessage((m) => m.type === "e2eeSessionReady");
  await injectW.send({
    type: "registerPeerSessionKeys",
    payload: {
      kind: "keygen",
      sessionIdHex: injectSid,
      peers: [
        {
          partyIndex: 1,
          expectedWallet: "0x1111111111111111111111111111111111111111",
          x25519PubkeyHex: "aa".repeat(32),
          eip191Signature: "0x" + "11".repeat(65),
          delegationCert: {
            wallet: "0x1111111111111111111111111111111111111111",
            delegate: "02" + "22".repeat(32),
            exp: "BAN_COUNTERPARTY 2027-01-01",
            walletEip191Sig: "0x" + "33".repeat(65),
          },
        },
      ],
    },
  });
  const injectErr = await injectW.nextMessage((m) => m.type === "error");
  assert.ok(
    !String(injectErr.payload).includes("BAN_COUNTERPARTY"),
    `Error must never echo untrusted BAN_COUNTERPARTY string, got: ${injectErr.payload}`,
  );
  assert.equal(injectErr.isBan, false);
  assert.equal(injectErr.bannedPartyIndex, null);

  // Even after worker reset, both generateKeys and signMessage with banned Party 1 in banRoomId MUST be rejected immediately!
  await w3.send({ type: "reset" });
  await w3.nextMessage((m) => m.type === "resetDone");

  await w3.send({
    type: "generateKeys",
    payload: {
      id: "ban-3",
      roomId: banRoomId,
      requireE2ee: false,
      participants,
    },
  });
  const dkgBannedErr = await w3.nextMessage((m) => m.type === "error");
  assert.match(dkgBannedErr.payload, /banned/i);

  await w3.send({
    type: "signMessage",
    payload: {
      id: "ban-3",
      roomId: banRoomId,
      signRequestId: "ban-req-2",
      requireE2ee: false,
      participants: JSON.stringify(signers),
      message: new Uint8Array(msgBytes),
      saveData: shares.get(3),
    },
  });
  const signBannedErr = await w3.nextMessage((m) => m.type === "error");
  assert.match(signBannedErr.payload, /banned/i);

  // Party-scoped ban: Party 1 is banned in banRoomId, so Party 2 + Party 3 ([2, 3]) MUST still be allowed to sign!
  const unbannedSigners23 = [participants[1], participants[2]];
  await w3.send({
    type: "signMessage",
    payload: {
      id: "ban-3",
      roomId: banRoomId,
      signRequestId: "ban-req-23-allowed",
      requireE2ee: false,
      participants: JSON.stringify(unbannedSigners23),
      message: new Uint8Array(msgBytes),
      saveData: shares.get(3),
    },
  });
  const allowed23R1 = await w3.nextMessage((m) => m.type === "signMessageNewMessage");
  assert.equal(allowed23R1.type, "signMessageNewMessage");

  // syncRoomBans action clears Party 1 ban (arbitrator unban) so [1, 3] can sign again!
  await w3.send({
    type: "syncRoomBans",
    payload: { requestId: "unban-1", roomId: banRoomId, bannedPartyIndices: [] },
  });
  const syncedMsg = await w3.nextMessage((m) => m.type === "roomBansSynced");
  assert.deepEqual(Array.from(syncedMsg.payload.bannedPartyIndices), []);

  await w3.send({
    type: "signMessage",
    payload: {
      id: "ban-3",
      roomId: banRoomId,
      signRequestId: "ban-req-after-unban",
      requireE2ee: false,
      participants: JSON.stringify(signers),
      message: new Uint8Array(msgBytes),
      saveData: shares.get(3),
    },
  });
  const unbanned13R1 = await w3.nextMessage((m) => m.type === "signMessageNewMessage");
  assert.equal(unbanned13R1.type, "signMessageNewMessage");

  // Verify S2/S3 HIGH-3 RLP verification inside worker
  const tokenAddress = "0x9999999999999999999999999999999999999999";
  const buyerWallet = "0x1111111111111111111111111111111111111111";
  const sellerWallet = "0x2222222222222222222222222222222222222222";
  const arbWallet = "0x3333333333333333333333333333333333333333";
  const erc20 = new ethers.Interface(["function transfer(address to, uint256 amount) returns (bool)"]);
  const calldata = erc20.encodeFunctionData("transfer", [sellerWallet, 1_500_000n]);
  const unsignedTxObj = ethers.Transaction.from({
    type: 2,
    chainId: 11155111,
    nonce: 0,
    maxPriorityFeePerGas: 1_000_000_000n,
    maxFeePerGas: 2_000_000_000n,
    gasLimit: 65000n,
    to: tokenAddress,
    value: 0n,
    data: calldata,
  });
  const unsignedSerialized = unsignedTxObj.unsignedSerialized;
  const unsignedHashBytes = Buffer.from(unsignedTxObj.unsignedHash.slice(2), "hex");

  const rlpWorker = await createMockWorker("rlp-verify");
  await rlpWorker.send({ type: "init" });
  await rlpWorker.nextMessage((m) => m.type === "wasm_ready");

  const cleanRoomId = "9902";
  const honestSigners = [participants[1], participants[2]];

  // 1. Missing expectedTokenAddress -> rejected
  await rlpWorker.send({
    type: "signMessage",
    payload: {
      id: "ban-3",
      roomId: cleanRoomId,
      signRequestId: "rlp-1",
      requireE2ee: false,
      requireUnsignedTx: true,
      unsignedTx: unsignedSerialized,
      expectedChainId: 11155111,
      expectedAmountRaw: "1500000",
      purpose: "payout",
      roleWallets: { seller: sellerWallet, buyer: buyerWallet, arbitrator: arbWallet },
      participants: JSON.stringify(honestSigners),
      message: new Uint8Array(unsignedHashBytes),
      saveData: shares.get(3),
    },
  });
  assert.match((await rlpWorker.nextMessage((m) => m.type === "error")).payload, /expectedTokenAddress/i);

  // 2. Wrong chainId -> rejected
  await rlpWorker.send({
    type: "signMessage",
    payload: {
      id: "ban-3",
      roomId: cleanRoomId,
      signRequestId: "rlp-2",
      requireE2ee: false,
      requireUnsignedTx: true,
      unsignedTx: unsignedSerialized,
      expectedTokenAddress: tokenAddress,
      expectedChainId: 1,
      expectedAmountRaw: "1500000",
      purpose: "payout",
      roleWallets: { seller: sellerWallet, buyer: buyerWallet, arbitrator: arbWallet },
      participants: JSON.stringify(honestSigners),
      message: new Uint8Array(unsignedHashBytes),
      saveData: shares.get(3),
    },
  });
  assert.match((await rlpWorker.nextMessage((m) => m.type === "error")).payload, /chainId/i);

  // 3. Wrong amountRaw -> rejected
  await rlpWorker.send({
    type: "signMessage",
    payload: {
      id: "ban-3",
      roomId: cleanRoomId,
      signRequestId: "rlp-3",
      requireE2ee: false,
      requireUnsignedTx: true,
      unsignedTx: unsignedSerialized,
      expectedTokenAddress: tokenAddress,
      expectedChainId: 11155111,
      expectedAmountRaw: "999999",
      purpose: "payout",
      roleWallets: { seller: sellerWallet, buyer: buyerWallet, arbitrator: arbWallet },
      participants: JSON.stringify(honestSigners),
      message: new Uint8Array(unsignedHashBytes),
      saveData: shares.get(3),
    },
  });
  assert.match((await rlpWorker.nextMessage((m) => m.type === "error")).payload, /amountRaw/i);

  // 4. Role mismatch (purpose="refund" when recipient is sellerWallet) -> rejected
  await rlpWorker.send({
    type: "signMessage",
    payload: {
      id: "ban-3",
      roomId: cleanRoomId,
      signRequestId: "rlp-4",
      requireE2ee: false,
      requireUnsignedTx: true,
      unsignedTx: unsignedSerialized,
      expectedTokenAddress: tokenAddress,
      expectedChainId: 11155111,
      expectedAmountRaw: "1500000",
      purpose: "refund",
      roleWallets: { seller: sellerWallet, buyer: buyerWallet, arbitrator: arbWallet },
      participants: JSON.stringify(honestSigners),
      message: new Uint8Array(unsignedHashBytes),
      saveData: shares.get(3),
    },
  });
  assert.match((await rlpWorker.nextMessage((m) => m.type === "error")).payload, /refund recipient/i);

  // 5. Missing target role wallet (purpose="payout" with empty roleWallets) -> fail closed!
  await rlpWorker.send({
    type: "signMessage",
    payload: {
      id: "ban-3",
      roomId: cleanRoomId,
      signRequestId: "rlp-5",
      requireE2ee: false,
      requireUnsignedTx: true,
      unsignedTx: unsignedSerialized,
      expectedTokenAddress: tokenAddress,
      expectedChainId: 11155111,
      expectedAmountRaw: "1500000",
      purpose: "payout",
      roleWallets: {},
      participants: JSON.stringify(honestSigners),
      message: new Uint8Array(unsignedHashBytes),
      saveData: shares.get(3),
    },
  });
  assert.match((await rlpWorker.nextMessage((m) => m.type === "error")).payload, /seller role wallet/i);

  // 5b. Purpose "transfer" or empty purpose -> rejected (N-M4)
  await rlpWorker.send({
    type: "signMessage",
    payload: {
      id: "ban-3",
      roomId: cleanRoomId,
      signRequestId: "rlp-5b",
      requireE2ee: false,
      requireUnsignedTx: true,
      unsignedTx: unsignedSerialized,
      expectedTokenAddress: tokenAddress,
      expectedChainId: 11155111,
      expectedAmountRaw: "1500000",
      purpose: "transfer",
      roleWallets: { seller: sellerWallet, buyer: buyerWallet, arbitrator: arbWallet },
      participants: JSON.stringify(honestSigners),
      message: new Uint8Array(unsignedHashBytes),
      saveData: shares.get(3),
    },
  });
  assert.match((await rlpWorker.nextMessage((m) => m.type === "error")).payload, /purpose/i);

  // 5c. Gas cost ceiling > 0.05 ETH -> rejected (N-M4)
  const excessiveGasTx = ethers.Transaction.from({
    type: 2,
    chainId: 11155111,
    nonce: 0,
    maxPriorityFeePerGas: 1_000_000_000n,
    maxFeePerGas: 60_000_000_000n, // 60 gwei * 1,000,000 = 0.06 ETH > 0.05 ETH
    gasLimit: 1_000_000n,
    to: tokenAddress,
    value: 0n,
    data: calldata,
  });
  await rlpWorker.send({
    type: "signMessage",
    payload: {
      id: "ban-3",
      roomId: cleanRoomId,
      signRequestId: "rlp-5c",
      requireE2ee: false,
      requireUnsignedTx: true,
      unsignedTx: excessiveGasTx.unsignedSerialized,
      expectedTokenAddress: tokenAddress,
      expectedChainId: 11155111,
      expectedAmountRaw: "1500000",
      purpose: "payout",
      roleWallets: { seller: sellerWallet, buyer: buyerWallet, arbitrator: arbWallet },
      participants: JSON.stringify(honestSigners),
      message: new Uint8Array(Buffer.from(excessiveGasTx.unsignedHash.slice(2), "hex")),
      saveData: shares.get(3),
    },
  });
  assert.match((await rlpWorker.nextMessage((m) => m.type === "error")).payload, /gas cost ceiling/i);

  // 6. All RLP verification checks match -> emits signMessageNewMessage Round 1!
  await rlpWorker.send({
    type: "signMessage",
    payload: {
      id: "ban-3",
      roomId: cleanRoomId,
      signRequestId: "rlp-6",
      requireE2ee: false,
      requireUnsignedTx: true,
      unsignedTx: unsignedSerialized,
      expectedTokenAddress: tokenAddress,
      expectedChainId: 11155111,
      expectedAmountRaw: "1500000",
      purpose: "payout",
      roleWallets: { seller: sellerWallet, buyer: buyerWallet, arbitrator: arbWallet },
      participants: JSON.stringify(honestSigners),
      message: new Uint8Array(unsignedHashBytes),
      saveData: shares.get(3),
    },
  });
  const okR1 = await rlpWorker.nextMessage((m) => m.type === "signMessageNewMessage");
  assert.equal(okR1.type, "signMessageNewMessage");
  console.log("    BAN_COUNTERPARTY persistence + strict RLP token/chainId/amountRaw/role checks passed.");
}

function createMockIndexedDb() {
  const dbs = new Map();
  return {
    dbs,
    indexedDB: {
      open(name, version) {
        const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
        queueMicrotask(() => {
          let dbEntry = dbs.get(name);
          const needsUpgrade = !dbEntry || dbEntry.version < version;
          if (!dbEntry) {
            dbEntry = { version, stores: new Map() };
            dbs.set(name, dbEntry);
          } else if (needsUpgrade) {
            dbEntry.version = version;
          }
          const db = {
            version: dbEntry.version,
            objectStoreNames: {
              contains: (s) => dbEntry.stores.has(s),
            },
            createObjectStore(s) {
              if (!dbEntry.stores.has(s)) dbEntry.stores.set(s, new Map());
              return {};
            },
            transaction(storeName) {
              const map = dbEntry.stores.get(storeName);
              if (!map) throw new Error(`Missing object store ${storeName}`);
              return {
                objectStore() {
                  return {
                    get(id) {
                      const r = { result: null, onsuccess: null, onerror: null };
                      queueMicrotask(() => {
                        r.result = map.get(id) || null;
                        if (r.onsuccess) r.onsuccess();
                      });
                      return r;
                    },
                    put(val) {
                      const r = { onsuccess: null, onerror: null };
                      queueMicrotask(() => {
                        map.set(val.id, structuredClone(val));
                        if (r.onsuccess) r.onsuccess();
                      });
                      return r;
                    },
                    delete(id) {
                      const r = { onsuccess: null, onerror: null };
                      queueMicrotask(() => {
                        map.delete(id);
                        if (r.onsuccess) r.onsuccess();
                      });
                      return r;
                    },
                  };
                },
              };
            },
          };
          req.result = db;
          if (needsUpgrade && req.onupgradeneeded) req.onupgradeneeded();
          if (req.onsuccess) req.onsuccess();
        });
        return req;
      },
    },
  };
}

async function testBrowserKeyCryptoAndClientHardening() {
  console.log("==> [7/7] Browser TSS_KEY_CRYPTO IDB v2 ban persistence, wallet pinning, ban-report & RLP role checks...");
  const ethersPath = path.join(REPO_SRC, "frontend-users/node_modules/ethers/lib.esm/index.js");
  const { ethers } = await import(pathToFileURL(ethersPath).href);

  // 1. Verify TSS_KEY_CRYPTO IndexedDB v2 bannedParties persistence across page reloads
  const keyCryptoPath = path.join(REPO_SRC, "frontend-users/public/js/tss-key-crypto.js");
  const keyCryptoSrc = fs.readFileSync(keyCryptoPath, "utf8");
  const mockIdb = createMockIndexedDb();

  const loadKeyCryptoVm = () => {
    const win = {};
    const ctx = {
      window: win,
      indexedDB: mockIdb.indexedDB,
      crypto: crypto.webcrypto,
      TextEncoder,
      TextDecoder,
      Uint8Array,
      Array,
      String,
      Number,
      Boolean,
      Map,
      Set,
      Promise,
      Error,
      Date,
      parseInt,
    };
    vm.runInNewContext(keyCryptoSrc, ctx, { filename: "tss-key-crypto.js" });
    return win.TSS_KEY_CRYPTO;
  };

  const kc1 = loadKeyCryptoVm();
  assert.equal(kc1.isCounterpartyBanError({ message: "BAN_COUNTERPARTY", isBan: false }), false);
  assert.equal(kc1.isCounterpartyBanError({ isBan: true }), true);
  assert.equal(await kc1.hasAnyRoomBan("777"), false);
  assert.equal(await kc1.isBanned("777", 1), false);
  await kc1.recordBan("777", 1, "DKLs23 OT verification abort");
  assert.equal(await kc1.isBanned("777", 1), true);
  assert.equal(await kc1.isBanned("777", 2), false);
  assert.equal(await kc1.hasAnyRoomBan("777"), true);
  assert.equal(mockIdb.dbs.get("tss-keystore-db").version, 2);
  assert.equal(mockIdb.dbs.get("tss-keystore-db").stores.has("bannedParties"), true);

  // Simulate fresh page reload (empty in-memory Map, backed by same IndexedDB v2 store)
  const kcReloaded = loadKeyCryptoVm();
  assert.equal(await kcReloaded.isBanned("777", 1), true);
  assert.equal(await kcReloaded.hasAnyRoomBan("777"), true);
  assert.equal(await kcReloaded.hasAnyRoomBan("778"), false);

  // Verify syncRoomBans and removeRoomBan reconcile authoritative server unbans
  assert.deepEqual(Array.from(await kcReloaded.syncRoomBans("777", [2])), [2]);
  assert.equal(await kcReloaded.isBanned("777", 1), false);
  assert.equal(await kcReloaded.isBanned("777", 2), true);
  assert.equal(await kcReloaded.removeRoomBan("777", 2), true);
  assert.equal(await kcReloaded.hasAnyRoomBan("777"), false);

  // 2. Load TSS_USER_CLIENT (stripping static import { API_URL } for VM harness)
  const clientPath = path.join(REPO_SRC, "frontend-users/public/js/tss-client.js");
  const clientSrc = fs
    .readFileSync(clientPath, "utf8")
    .replace(/import\s+\{\s*API_URL\s*\}\s+from\s+["']\.\/config\.js["'];?/, 'const API_URL = "http://mock-api";');

  const fetchCalls = [];
  const winObj = {
    ethers,
    TSS_KEY_CRYPTO: kcReloaded,
    participantsData: {
      buyer: { wallet: "0x1111111111111111111111111111111111111111" },
      seller: { wallet: "0x2222222222222222222222222222222222222222" },
    },
  };
  const clientCtx = {
    window: winObj,
    console,
    setTimeout,
    clearTimeout,
    setInterval,
    clearInterval,
    TextEncoder,
    TextDecoder,
    Uint8Array,
    BigInt,
    Map,
    Set,
    Promise,
    Error,
    Date,
    JSON,
    Math,
    Number,
    String,
    Boolean,
    Array,
    Object,
    encodeURIComponent,
    atob: (b64) => Buffer.from(b64, "base64").toString("binary"),
    btoa: (bin) => Buffer.from(bin, "binary").toString("base64"),
    localStorage: {
      getItem: () => null,
      setItem: () => {},
      removeItem: () => {},
    },
    fetch: async (url, opts = {}) => {
      fetchCalls.push({ url, opts });
      if (url.endsWith("/api/deal/config")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            success: true,
            config: {
              tokenAddress: "0x9999999999999999999999999999999999999999",
              tokenDecimals: 6,
              chainId: 11155111,
              arbitratorWallet: "0x3333333333333333333333333333333333333333",
              daemonAttestationWallet: "0xdddddddddddddddddddddddddddddddddddddddd",
              tokenSymbol: "USDT",
            },
          }),
        };
      }
      if (url.includes("/session-keys")) {
        return {
          ok: true,
          status: 200,
          json: async () => ({
            success: true,
            keys: [
              {
                partyIndex: 2,
                walletAddress: "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef", // swapped wallet!
                x25519PubkeyHex: "aa".repeat(32),
                eip191Signature: "0x" + "11".repeat(65),
              },
            ],
          }),
        };
      }
      if (url.endsWith("/ban-report")) {
        return { ok: true, status: 200, json: async () => ({ success: true }) };
      }
      return { ok: true, status: 200, json: async () => ({ success: true, requests: [] }) };
    },
  };
  vm.runInNewContext(clientSrc, clientCtx, { filename: "tss-client.js" });
  const client = winObj.TSS_USER_CLIENT;
  client.roomId = "888";
  client.authToken = "jwt-test-token";
  client.partyIndex = 1;
  client.walletAddress = "0x1111111111111111111111111111111111111111";

  // Verify /api/deal/config caching & trust-anchor pinning
  await client.ensureDealConfig();
  const initialSubset = [
    { partyIndex: 1, role: "buyer", walletAddress: "0x1111111111111111111111111111111111111111" },
    { partyIndex: 2, role: "seller", walletAddress: "0x2222222222222222222222222222222222222222" },
  ];
  client._verifyAndPinParticipantList(initialSubset);
  assert.equal(client._pinnedPartyWallets.get(2), "0x2222222222222222222222222222222222222222");

  // Swapping walletAddress for pinned partyIndex 2 MUST throw in _verifyAndPinParticipantList and syncPeerSessionKeys!
  assert.throws(
    () =>
      client._verifyAndPinParticipantList([
        { partyIndex: 2, role: "seller", walletAddress: "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef" },
      ]),
    /mismatch|untrusted|swap/i,
  );
  await assert.rejects(
    () => client.syncPeerSessionKeys("sign", "aa".repeat(32), initialSubset),
    /mismatch|untrusted|swap/i,
  );

  // Verify verifyAndDecodeSignRequestTx enforces tokenAddress, chainId, amountRaw, 6-decimal formatting, and strict role matching
  client.participants = [
    { partyIndex: 1, role: "buyer", walletAddress: "0x1111111111111111111111111111111111111111" },
    { partyIndex: 2, role: "seller", walletAddress: "0x2222222222222222222222222222222222222222" },
    { partyIndex: 3, role: "arbitrator", walletAddress: "0x3333333333333333333333333333333333333333" },
  ];
  const erc20 = new ethers.Interface(["function transfer(address to, uint256 amount) returns (bool)"]);
  const txObj = ethers.Transaction.from({
    type: 2,
    chainId: 11155111,
    nonce: 1,
    maxPriorityFeePerGas: 1_000_000_000n,
    maxFeePerGas: 2_000_000_000n,
    gasLimit: 65000n,
    to: "0x9999999999999999999999999999999999999999",
    value: 0n,
    data: erc20.encodeFunctionData("transfer", [
      "0x2222222222222222222222222222222222222222",
      1_500_000n,
    ]),
  });
  const decodedOk = client.verifyAndDecodeSignRequestTx({
    purpose: "payout",
    messageToSign: txObj.unsignedHash,
    pendingTransaction: {
      unsignedTx: txObj.unsignedSerialized,
      amountRaw: "1500000",
    },
  });
  assert.equal(decodedOk.formattedAmount, "1.5");
  assert.equal(decodedOk.tokenDecimals, 6);
  assert.equal(decodedOk.chainId, 11155111);

  assert.throws(
    () =>
      client.verifyAndDecodeSignRequestTx({
        purpose: "refund", // wrong role for seller recipient!
        messageToSign: txObj.unsignedHash,
        pendingTransaction: {
          unsignedTx: txObj.unsignedSerialized,
          amountRaw: "1500000",
        },
      }),
    /Refund recipient/i,
  );

  // N-M4: Reject "transfer" or missing purpose, and reject server txMeta chainId/tokenAddress config disagreement
  assert.throws(
    () =>
      client.verifyAndDecodeSignRequestTx({
        purpose: "transfer",
        messageToSign: txObj.unsignedHash,
        pendingTransaction: {
          unsignedTx: txObj.unsignedSerialized,
          amountRaw: "1500000",
        },
      }),
    /purpose/i,
  );
  assert.throws(
    () =>
      client.verifyAndDecodeSignRequestTx({
        purpose: "payout",
        messageToSign: txObj.unsignedHash,
        pendingTransaction: {
          unsignedTx: txObj.unsignedSerialized,
          amountRaw: "1500000",
          chainId: 1, // disagrees with /api/deal/config chainId 11155111
        },
      }),
    /Config pinning violation/i,
  );

  // N-M4: onTransactionVerify callback returning false MUST reject signing
  client.onTransactionVerify = () => false;
  await assert.rejects(
    () =>
      client._surfaceAndConfirmVerifiedTx({
        purpose: "payout",
        messageToSign: txObj.unsignedHash,
        pendingTransaction: {
          unsignedTx: txObj.unsignedSerialized,
          amountRaw: "1500000",
        },
      }),
    /onTransactionVerify/i,
  );
  client.onTransactionVerify = null;

  // M13: Separate daemonAttestationWallet from /api/deal/config is accepted for Party 3 without breaking arbitratorWallet pinning
  assert.equal(
    client._verifyAndPinPartyWallet(
      3,
      "0xdddddddddddddddddddddddddddddddddddddddd",
      "arbitrator",
    ),
    "0xdddddddddddddddddddddddddddddddddddddddd",
  );
  assert.throws(
    () =>
      client._verifyAndPinPartyWallet(
        3,
        "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
        "arbitrator",
      ),
    /Untrusted|mismatch/i,
  );

  // B1 / N-H2: Structured isCounterpartyBanError check + party-scoped _bannedParties + POST /ban-report
  assert.equal(
    client.isCounterpartyBanError({ message: "BAN_COUNTERPARTY injected", isBan: false }),
    false,
  );
  assert.equal(client.isCounterpartyBanError({ isBan: true }), true);

  await client._handleCounterpartyBan(2, "OT abort", "888");
  assert.equal(client._bannedParties.has(2), true);
  assert.equal(client._bannedParties.has(3), false);
  assert.equal(await kcReloaded.isBanned("888", 2), true);
  const banReportCall = fetchCalls.find((c) => c.url === "http://mock-api/api/tss/rooms/888/ban-report");
  assert.ok(banReportCall, "must POST /api/tss/rooms/888/ban-report");
  assert.equal(banReportCall.opts.headers.Authorization, "Bearer jwt-test-token");
  assert.deepEqual(JSON.parse(banReportCall.opts.body), {
    bannedPartyIndex: 2,
    reason: "OT abort",
  });

  // Party 2 is banned: [1, 2] signing subset is blocked, while [1, 3] signing subset (with Arbitrator Daemon) is ALLOWED!
  assert.equal(
    await client.isSigningSubsetBanned([{ partyIndex: 1 }, { partyIndex: 2 }]),
    true,
  );
  assert.equal(
    await client.isSigningSubsetBanned([{ partyIndex: 1 }, { partyIndex: 3 }]),
    false,
  );
  assert.equal(await client.hasAnyBannedParty(), true);

  // Authoritative server unban reconciles _bannedParties + IndexedDB
  await client.syncRoomBans([]);
  assert.equal(client._bannedParties.size, 0);
  assert.equal(await kcReloaded.isBanned("888", 2), false);

  // Also ban both counterparties (2 and 3) to verify room-wide polling skip when no valid counterparty remains
  await client._handleCounterpartyBan(2, "OT abort p2", "888");
  await client._handleCounterpartyBan(3, "OT abort p3", "888");
  const beforeCalls = fetchCalls.length;
  assert.equal(await client.checkSignRequests(), null);
  await client.startSigning(1);
  await client.autoStartSigning();
  assert.equal(fetchCalls.length, beforeCalls, "fully banned counterparties must make ZERO signing HTTP retries");

  // Verify leaveRoom clears _pinnedPartyWallets, _bannedParties, and _e2eeDelegation
  client._e2eeDelegation = { wallet: client.walletAddress };
  client.leaveRoom();
  assert.equal(client._pinnedPartyWallets.size, 0);
  assert.equal(client._bannedParties.size, 0);
  assert.equal(client._e2eeDelegation, null);

  // 3. Verify frontend/js/signing.js (Admin/Arbitrator UI policy verification)
  const adminSigningPath = path.join(REPO_SRC, "frontend/js/signing.js");
  const adminSigningMod = await import(pathToFileURL(adminSigningPath).href);
  const adminCfg = {
    tokenAddress: "0x9999999999999999999999999999999999999999",
    tokenDecimals: 6,
    chainId: 11155111,
    arbitratorWallet: "0x3333333333333333333333333333333333333333",
    daemonAttestationWallet: "0xdddddddddddddddddddddddddddddddddddddddd",
    tokenSymbol: "USDT",
  };
  const adminParticipants = [
    { partyIndex: 1, role: "buyer", walletAddress: "0x1111111111111111111111111111111111111111" },
    { partyIndex: 2, role: "seller", walletAddress: "0x2222222222222222222222222222222222222222" },
    { partyIndex: 3, role: "arbitrator", walletAddress: "0x3333333333333333333333333333333333333333" },
  ];
  const adminVerified = adminSigningMod.verifySignRequestAgainstConfigAndRoles(
    {
      purpose: "payout",
      messageToSign: txObj.unsignedHash,
      pendingTransaction: {
        unsignedTx: txObj.unsignedSerialized,
        amountRaw: "1500000",
      },
    },
    adminCfg,
    adminParticipants,
  );
  assert.equal(adminVerified.purpose, "payout");
  assert.equal(adminVerified.formattedAmount, "1.5");
  assert.throws(
    () =>
      adminSigningMod.verifySignRequestAgainstConfigAndRoles(
        {
          purpose: "transfer",
          messageToSign: txObj.unsignedHash,
          pendingTransaction: {
            unsignedTx: txObj.unsignedSerialized,
            amountRaw: "1500000",
          },
        },
        adminCfg,
        adminParticipants,
      ),
    /purpose/i,
  );
  console.log("    Browser IDB v2 ban persistence, wallet pinning, ban-report & RLP role checks passed.");
}

async function main() {
  const wasm = await loadTssWasm();
  await testDirectWasmDkgAndAllSubsets(wasm);
  await testWorkerAdapterProtocol();
  await testLegacyOmittedPartyIndexFallback();
  await testEarlyQueueDkgAndSign();
  await testE2eeAndSenderAuthAndRejectMissingSignId(wasm);
  await testBanCounterpartyPersistenceAndRlpVerification(wasm);
  await testBrowserKeyCryptoAndClientHardening();
  console.log("ALL WASM + WORKER SMOKE TESTS PASSED.");
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
