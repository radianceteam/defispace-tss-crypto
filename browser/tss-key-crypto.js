/**
 * TSS Key Custody & Backup Encryption Utilities (Hardened)
 *
 * - Device custody at rest: IndexedDB (`tss-keystore-db`) encrypted with AES-256-GCM
 *   under a non-extractable WebCrypto `CryptoKey` (`extractable: false`).
 *   Zero key material or wrapping keys are ever written to `localStorage`.
 * - Backup KEK (server `/backup` & cross-device restore):
 *   1. Wallet-signed `TSS-BACKUP-KEK-v1:room=<roomId>:wallet=<wallet>` via HKDF-SHA256 (`wallet-kek-v1:...`)
 *   2. Explicit user passphrase (`pbkdf2-v1:...`) or 64-hex recovery key (`iv:ct`).
 */

const TSS_IDB_NAME = "tss-keystore-db";
const TSS_IDB_VERSION = 2;
const STORE_DEVICE_KEYS = "deviceKeys";
const STORE_KEY_SHARES = "keyShares";
const STORE_PRE_PARAMS = "preParams";
const STORE_BANNED_PARTIES = "bannedParties";

// In-memory mirror so ban checks succeed immediately and in environments without IndexedDB
const memoryBannedParties = new Map();

const WALLET_KEK_PREFIX = "wallet-kek-v1:";
const PBKDF2_PREFIX = "pbkdf2-v1:";
const PBKDF2_ITERATIONS = 600_000;

function bytesToHex(bytes) {
  return Array.from(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

function hexToBytes(hex) {
  const clean = String(hex || "").trim();
  if (!/^[0-9a-f]+$/i.test(clean) || clean.length % 2 !== 0) {
    throw new Error("Invalid hex encoding");
  }
  const out = new Uint8Array(clean.length / 2);
  for (let i = 0; i < out.length; i += 1) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function openKeystoreDb() {
  return new Promise((resolve, reject) => {
    if (typeof indexedDB === "undefined") {
      reject(new Error("IndexedDB is required for secure TSS key custody"));
      return;
    }
    const req = indexedDB.open(TSS_IDB_NAME, TSS_IDB_VERSION);
    req.onupgradeneeded = () => {
      const db = req.result;
      if (!db.objectStoreNames.contains(STORE_DEVICE_KEYS)) {
        db.createObjectStore(STORE_DEVICE_KEYS, { keyPath: "id" });
      }
      if (!db.objectStoreNames.contains(STORE_KEY_SHARES)) {
        db.createObjectStore(STORE_KEY_SHARES, { keyPath: "id" });
      }
      if (!db.objectStoreNames.contains(STORE_PRE_PARAMS)) {
        db.createObjectStore(STORE_PRE_PARAMS, { keyPath: "id" });
      }
      if (!db.objectStoreNames.contains(STORE_BANNED_PARTIES)) {
        db.createObjectStore(STORE_BANNED_PARTIES, { keyPath: "id" });
      }
    };
    req.onsuccess = () => resolve(req.result);
    req.onerror = () => reject(req.error || new Error("Failed to open IndexedDB"));
  });
}

async function idbGet(storeName, id) {
  const db = await openKeystoreDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, "readonly");
    const store = tx.objectStore(storeName);
    const req = store.get(id);
    req.onsuccess = () => resolve(req.result || null);
    req.onerror = () => reject(req.error || new Error(`IDB get failed on ${storeName}`));
  });
}

async function idbPut(storeName, value) {
  const db = await openKeystoreDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, "readwrite");
    const store = tx.objectStore(storeName);
    const req = store.put(value);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error || new Error(`IDB put failed on ${storeName}`));
  });
}

async function idbDelete(storeName, id) {
  const db = await openKeystoreDb();
  return new Promise((resolve, reject) => {
    const tx = db.transaction(storeName, "readwrite");
    const store = tx.objectStore(storeName);
    const req = store.delete(id);
    req.onsuccess = () => resolve();
    req.onerror = () => reject(req.error || new Error(`IDB delete failed on ${storeName}`));
  });
}

function scrubLegacyLocalStorage(roomId, walletAddress) {
  if (typeof localStorage === "undefined" || !roomId || !walletAddress) return;
  const lower = String(walletAddress).toLowerCase();
  const candidates = [
    `tss-keys-${roomId}-${lower}`,
    `tss-keys-${roomId}-${walletAddress}`,
    `tss-encryption-key-${roomId}-${lower}`,
    `tss-encryption-key-${roomId}-${walletAddress}`,
  ];
  for (const k of candidates) {
    try {
      localStorage.removeItem(k);
    } catch (_ignore) {}
  }
}

const TSS_KEY_CRYPTO = {
  /**
   * Generates a 64-char hex key for explicit user-held recovery keys (never stored in localStorage).
   */
  async generateEncryptionKey() {
    const key = await crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      true,
      ["encrypt", "decrypt"],
    );
    const rawKey = await crypto.subtle.exportKey("raw", key);
    return bytesToHex(rawKey);
  },

  /**
   * Returns a non-extractable AES-256-GCM CryptoKey (`extractable: false`) stored in IndexedDB.
   */
  async getOrCreateDeviceWrappingKey(roomId, walletAddress) {
    if (!roomId || !walletAddress) {
      throw new Error("roomId and walletAddress are required for device key custody");
    }
    const id = `key:${roomId}:${String(walletAddress).toLowerCase()}`;
    const existing = await idbGet(STORE_DEVICE_KEYS, id);
    if (existing?.key) {
      return existing.key;
    }

    const cryptoKey = await crypto.subtle.generateKey(
      { name: "AES-GCM", length: 256 },
      false, // non-extractable at rest
      ["encrypt", "decrypt"],
    );
    await idbPut(STORE_DEVICE_KEYS, { id, key: cryptoKey, createdAt: Date.now() });
    return cryptoKey;
  },

  /**
   * Encrypts and stores a TSS key share in IndexedDB using the non-extractable device CryptoKey.
   */
  async saveKeyShare(roomId, walletAddress, plaintextJson) {
    if (!roomId || !walletAddress || !plaintextJson) {
      throw new Error("saveKeyShare requires roomId, walletAddress, and plaintextJson");
    }
    const walletLower = String(walletAddress).toLowerCase();
    const wrappingKey = await this.getOrCreateDeviceWrappingKey(roomId, walletLower);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const aad = new TextEncoder().encode(`tss-idb-share-v1:${roomId}:${walletLower}`);
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      wrappingKey,
      new TextEncoder().encode(plaintextJson),
    );
    await idbPut(STORE_KEY_SHARES, {
      id: `share:${roomId}:${walletLower}`,
      roomId: String(roomId),
      walletAddress: walletLower,
      iv: Array.from(iv),
      ciphertext,
      updatedAt: Date.now(),
    });
    scrubLegacyLocalStorage(roomId, walletAddress);
  },

  /**
   * Loads and decrypts a TSS key share from IndexedDB using the non-extractable device CryptoKey.
   */
  async loadKeyShare(roomId, walletAddress) {
    if (!roomId || !walletAddress) return null;
    const walletLower = String(walletAddress).toLowerCase();
    const record = await idbGet(STORE_KEY_SHARES, `share:${roomId}:${walletLower}`);
    if (!record) return null;

    const keyRecord = await idbGet(STORE_DEVICE_KEYS, `key:${roomId}:${walletLower}`);
    if (!keyRecord?.key) return null;

    const iv = new Uint8Array(record.iv);
    const aad = new TextEncoder().encode(`tss-idb-share-v1:${roomId}:${walletLower}`);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      keyRecord.key,
      record.ciphertext,
    );
    return new TextDecoder().decode(plaintext);
  },

  async hasKeyShare(roomId, walletAddress) {
    if (!roomId || !walletAddress) return false;
    const walletLower = String(walletAddress).toLowerCase();
    const record = await idbGet(STORE_KEY_SHARES, `share:${roomId}:${walletLower}`);
    return Boolean(record && record.ciphertext);
  },

  async deleteKeyShare(roomId, walletAddress) {
    if (!roomId || !walletAddress) return;
    const walletLower = String(walletAddress).toLowerCase();
    await idbDelete(STORE_KEY_SHARES, `share:${roomId}:${walletLower}`).catch(() => {});
    await idbDelete(STORE_DEVICE_KEYS, `key:${roomId}:${walletLower}`).catch(() => {});
    scrubLegacyLocalStorage(roomId, walletAddress);
  },

  async savePreParams(roomId, walletAddress, plaintextJson) {
    if (!roomId || !walletAddress || !plaintextJson) return;
    const walletLower = String(walletAddress).toLowerCase();
    const wrappingKey = await this.getOrCreateDeviceWrappingKey(roomId, walletLower);
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const aad = new TextEncoder().encode(`tss-idb-preparams-v1:${roomId}:${walletLower}`);
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      wrappingKey,
      new TextEncoder().encode(plaintextJson),
    );
    await idbPut(STORE_PRE_PARAMS, {
      id: `preparams:${roomId}:${walletLower}`,
      roomId: String(roomId),
      walletAddress: walletLower,
      iv: Array.from(iv),
      ciphertext,
      updatedAt: Date.now(),
    });
    if (typeof localStorage !== "undefined") {
      try {
        localStorage.removeItem(`tss-pre-params-${roomId}-${walletLower}`);
      } catch (_ignore) {}
    }
  },

  async loadPreParams(roomId, walletAddress) {
    if (!roomId || !walletAddress) return null;
    const walletLower = String(walletAddress).toLowerCase();
    const record = await idbGet(STORE_PRE_PARAMS, `preparams:${roomId}:${walletLower}`);
    if (!record) return null;

    const keyRecord = await idbGet(STORE_DEVICE_KEYS, `key:${roomId}:${walletLower}`);
    if (!keyRecord?.key) return null;

    const iv = new Uint8Array(record.iv);
    const aad = new TextEncoder().encode(`tss-idb-preparams-v1:${roomId}:${walletLower}`);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      keyRecord.key,
      record.ciphertext,
    );
    return new TextDecoder().decode(plaintext);
  },

  async deletePreParams(roomId, walletAddress) {
    if (!roomId || !walletAddress) return;
    const walletLower = String(walletAddress).toLowerCase();
    await idbDelete(STORE_PRE_PARAMS, `preparams:${roomId}:${walletLower}`).catch(() => {});
  },

  /**
   * Structured counterparty ban classification (strictly checks `err.isBan === true`, NEVER string matching).
   */
  isCounterpartyBanError(err) {
    return Boolean(err && err.isBan === true);
  },

  /**
   * Records a counterparty protocol-abort ban (`(roomId, partyIndex)`).
   */
  async recordBan(roomId, partyIndex, reason = "PROTOCOL_ABORT_BAN") {
    if (roomId === undefined || roomId === null || String(roomId).trim() === "") {
      return;
    }
    const roomKey = String(roomId).trim();
    const parsedPi = Number(partyIndex);
    const hasValidPi = Number.isInteger(parsedPi) && parsedPi >= 1 && parsedPi <= 3;
    if (!hasValidPi) {
      return;
    }
    const reasonStr = String(reason || "PROTOCOL_ABORT_BAN");
    const bannedAt = Date.now();

    let roomMap = memoryBannedParties.get(roomKey);
    if (!roomMap) {
      roomMap = new Map();
      memoryBannedParties.set(roomKey, roomMap);
    }
    roomMap.set(parsedPi, { reason: reasonStr, bannedAt });

    if (typeof indexedDB !== "undefined") {
      const partyRecord = {
        id: `ban:${roomKey}:${parsedPi}`,
        roomId: roomKey,
        partyIndex: parsedPi,
        reason: reasonStr,
        bannedAt,
      };
      const roomSummaryRecord = {
        id: `ban:room:${roomKey}`,
        roomId: roomKey,
        partyIndex: parsedPi,
        reason: reasonStr,
        bannedAt,
      };
      await Promise.all([
        idbPut(STORE_BANNED_PARTIES, partyRecord),
        idbPut(STORE_BANNED_PARTIES, roomSummaryRecord),
      ]);
    }
  },

  /**
   * Returns sorted array of banned party indices (`1..=3`) for `roomId`.
   */
  async getBannedParties(roomId) {
    if (roomId === undefined || roomId === null || String(roomId).trim() === "") {
      return [];
    }
    const roomKey = String(roomId).trim();
    const found = new Set();
    const memRoom = memoryBannedParties.get(roomKey);
    if (memRoom) {
      for (const pi of memRoom.keys()) {
        if (Number.isInteger(pi) && pi >= 1 && pi <= 3) {
          found.add(pi);
        }
      }
    }

    if (typeof indexedDB !== "undefined") {
      try {
        const [p1, p2, p3] = await Promise.all([
          idbGet(STORE_BANNED_PARTIES, `ban:${roomKey}:1`),
          idbGet(STORE_BANNED_PARTIES, `ban:${roomKey}:2`),
          idbGet(STORE_BANNED_PARTIES, `ban:${roomKey}:3`),
        ]);
        for (const [pi, rec] of [
          [1, p1],
          [2, p2],
          [3, p3],
        ]) {
          if (rec) {
            found.add(pi);
            let roomMap = memoryBannedParties.get(roomKey);
            if (!roomMap) {
              roomMap = new Map();
              memoryBannedParties.set(roomKey, roomMap);
            }
            if (!roomMap.has(pi)) {
              roomMap.set(pi, {
                reason: rec.reason || "PROTOCOL_ABORT_BAN",
                bannedAt: rec.bannedAt || Date.now(),
              });
            }
          }
        }
      } catch (_ignore) {}
    }

    return [...found].sort((a, b) => a - b);
  },

  /**
   * Removes a specific `(roomId, bannedPartyIndex)` ban, or all bans for `roomId` when `bannedPartyIndex` is omitted/null.
   */
  async removeRoomBan(roomId, bannedPartyIndex = null) {
    if (roomId === undefined || roomId === null || String(roomId).trim() === "") {
      return false;
    }
    const roomKey = String(roomId).trim();
    const hasSpecificPi =
      bannedPartyIndex !== undefined &&
      bannedPartyIndex !== null &&
      String(bannedPartyIndex).trim() !== "";
    const parsedPi = hasSpecificPi ? Number(bannedPartyIndex) : null;
    if (hasSpecificPi && (!Number.isInteger(parsedPi) || parsedPi < 1 || parsedPi > 3)) {
      return false;
    }

    let removed = false;
    const memRoom = memoryBannedParties.get(roomKey);
    if (memRoom) {
      if (parsedPi !== null) {
        if (memRoom.delete(parsedPi)) removed = true;
        if (memRoom.size === 0) memoryBannedParties.delete(roomKey);
      } else {
        if (memRoom.size > 0) removed = true;
        memoryBannedParties.delete(roomKey);
      }
    }

    if (typeof indexedDB !== "undefined") {
      try {
        if (parsedPi !== null) {
          const existing = await idbGet(STORE_BANNED_PARTIES, `ban:${roomKey}:${parsedPi}`);
          if (existing) removed = true;
          await idbDelete(STORE_BANNED_PARTIES, `ban:${roomKey}:${parsedPi}`);
          const remaining = await this.getBannedParties(roomKey);
          if (remaining.length === 0) {
            await Promise.all([
              idbDelete(STORE_BANNED_PARTIES, `ban:room:${roomKey}`),
              idbDelete(STORE_BANNED_PARTIES, `ban:${roomKey}:0`),
            ]);
          } else {
            await idbPut(STORE_BANNED_PARTIES, {
              id: `ban:room:${roomKey}`,
              roomId: roomKey,
              partyIndex: remaining[0],
              reason: "PROTOCOL_ABORT_BAN",
              bannedAt: Date.now(),
            });
          }
        } else {
          const anyBefore = await this.hasAnyRoomBan(roomKey);
          if (anyBefore) removed = true;
          await Promise.all([
            idbDelete(STORE_BANNED_PARTIES, `ban:room:${roomKey}`),
            idbDelete(STORE_BANNED_PARTIES, `ban:${roomKey}:0`),
            idbDelete(STORE_BANNED_PARTIES, `ban:${roomKey}:1`),
            idbDelete(STORE_BANNED_PARTIES, `ban:${roomKey}:2`),
            idbDelete(STORE_BANNED_PARTIES, `ban:${roomKey}:3`),
          ]);
        }
      } catch (_ignore) {}
    }

    return removed;
  },

  /**
   * Reconciles local memory + IndexedDB bans for `roomId` with authoritative `serverBannedPartyIndices`.
   */
  async syncRoomBans(roomId, serverBannedPartyIndices) {
    if (roomId === undefined || roomId === null || String(roomId).trim() === "") {
      return [];
    }
    const roomKey = String(roomId).trim();
    if (!Array.isArray(serverBannedPartyIndices)) {
      return this.getBannedParties(roomKey);
    }

    const authoritative = new Set(
      serverBannedPartyIndices
        .map((v) => Number(v))
        .filter((pi) => Number.isInteger(pi) && pi >= 1 && pi <= 3),
    );

    for (const pi of [1, 2, 3]) {
      if (authoritative.has(pi)) {
        const already = await this.isBanned(roomKey, pi);
        if (!already) {
          await this.recordBan(roomKey, pi, "SERVER_AUTHORITATIVE_BAN");
        }
      } else {
        await this.removeRoomBan(roomKey, pi);
      }
    }

    if (authoritative.size === 0 && typeof indexedDB !== "undefined") {
      await Promise.all([
        idbDelete(STORE_BANNED_PARTIES, `ban:room:${roomKey}`).catch(() => {}),
        idbDelete(STORE_BANNED_PARTIES, `ban:${roomKey}:0`).catch(() => {}),
      ]);
    }

    return [...authoritative].sort((a, b) => a - b);
  },

  /**
   * Checks if a specific `partyIndex` is banned in `roomId`.
   */
  async isBanned(roomId, partyIndex) {
    if (
      roomId === undefined ||
      roomId === null ||
      String(roomId).trim() === "" ||
      partyIndex === undefined ||
      partyIndex === null
    ) {
      return false;
    }
    const roomKey = String(roomId).trim();
    const parsedPi = Number(partyIndex);
    if (!Number.isInteger(parsedPi) || parsedPi < 1 || parsedPi > 3) {
      return false;
    }

    const memRoom = memoryBannedParties.get(roomKey);
    if (memRoom && memRoom.has(parsedPi)) {
      return true;
    }

    if (typeof indexedDB !== "undefined") {
      try {
        const rec = await idbGet(STORE_BANNED_PARTIES, `ban:${roomKey}:${parsedPi}`);
        if (rec) {
          let roomMap = memoryBannedParties.get(roomKey);
          if (!roomMap) {
            roomMap = new Map();
            memoryBannedParties.set(roomKey, roomMap);
          }
          roomMap.set(parsedPi, {
            reason: rec.reason || "PROTOCOL_ABORT_BAN",
            bannedAt: rec.bannedAt || Date.now(),
          });
          return true;
        }
      } catch (_ignore) {}
    }
    return false;
  },

  /**
   * Checks whether ANY party has been banned in `roomId`.
   */
  async hasAnyRoomBan(roomId) {
    const parties = await this.getBannedParties(roomId);
    return parties.length > 0;
  },

  /**
   * Canonical Backup KEK signing message (domain-separated per room + wallet).
   */
  getWalletBackupSigningMessage(roomId, walletAddress) {
    return `TSS-BACKUP-KEK-v1:room=${roomId}:wallet=${String(walletAddress).toLowerCase()}`;
  },

  async _deriveBackupKekFromSignature(roomId, walletAddress, signatureHex) {
    if (!signatureHex || typeof signatureHex !== "string") {
      throw new Error("Missing wallet signature for Backup KEK derivation");
    }
    const walletLower = String(walletAddress).toLowerCase();
    const sigBytes = hexToBytes(
      signatureHex.startsWith("0x") ? signatureHex.slice(2) : signatureHex,
    );
    const baseKey = await crypto.subtle.importKey(
      "raw",
      sigBytes,
      "HKDF",
      false,
      ["deriveKey"],
    );
    return crypto.subtle.deriveKey(
      {
        name: "HKDF",
        hash: "SHA-256",
        salt: new TextEncoder().encode("tss-backup-kek-salt-v1"),
        info: new TextEncoder().encode(`TSS-BACKUP-KEK-v1:${roomId}:${walletLower}`),
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  },

  async encryptBackupWithWallet(roomId, walletAddress, plaintextData, signPersonalMessageFn) {
    if (typeof signPersonalMessageFn !== "function") {
      throw new Error("Wallet personal_sign is required for Backup KEK encryption");
    }
    const walletLower = String(walletAddress).toLowerCase();
    const message = this.getWalletBackupSigningMessage(roomId, walletLower);
    const sigHex = await signPersonalMessageFn(message);
    const kek = await this._deriveBackupKekFromSignature(roomId, walletLower, sigHex);

    const iv = crypto.getRandomValues(new Uint8Array(12));
    const aad = new TextEncoder().encode(`TSS-BACKUP-KEK-v1:${roomId}:${walletLower}`);
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      kek,
      new TextEncoder().encode(plaintextData),
    );
    return `${WALLET_KEK_PREFIX}${bytesToHex(iv)}:${bytesToHex(ciphertext)}`;
  },

  async decryptBackupWithWallet(roomId, walletAddress, encryptedData, signPersonalMessageFn) {
    if (typeof encryptedData !== "string" || !encryptedData.startsWith(WALLET_KEK_PREFIX)) {
      throw new Error("Backup is not wallet-KEK encrypted");
    }
    if (typeof signPersonalMessageFn !== "function") {
      throw new Error("Wallet personal_sign is required to decrypt Backup KEK");
    }
    const walletLower = String(walletAddress).toLowerCase();
    const rest = encryptedData.slice(WALLET_KEK_PREFIX.length);
    const colonIdx = rest.indexOf(":");
    if (colonIdx === -1) throw new Error("Invalid wallet-KEK backup format");
    const iv = hexToBytes(rest.slice(0, colonIdx));
    const ct = hexToBytes(rest.slice(colonIdx + 1));

    const message = this.getWalletBackupSigningMessage(roomId, walletLower);
    const sigHex = await signPersonalMessageFn(message);
    const kek = await this._deriveBackupKekFromSignature(roomId, walletLower, sigHex);

    const aad = new TextEncoder().encode(`TSS-BACKUP-KEK-v1:${roomId}:${walletLower}`);
    const plaintext = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      kek,
      ct,
    );
    return new TextDecoder().decode(plaintext);
  },

  async _deriveKeyFromPassphrase(passphrase, saltBytes) {
    const baseKey = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(passphrase),
      "PBKDF2",
      false,
      ["deriveKey"],
    );
    return crypto.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: saltBytes,
        iterations: PBKDF2_ITERATIONS,
        hash: "SHA-256",
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"],
    );
  },

  async encryptBackupWithSecret(plaintextData, secret) {
    if (this.isValidKey(secret)) {
      return this.encrypt(plaintextData, secret.trim());
    }
    if (typeof secret !== "string" || secret.trim().length < 8) {
      throw new Error("Recovery passphrase must be at least 8 characters or a 64-hex key");
    }
    const salt = crypto.getRandomValues(new Uint8Array(16));
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const kek = await this._deriveKeyFromPassphrase(secret.trim(), salt);
    const ciphertext = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      kek,
      new TextEncoder().encode(plaintextData),
    );
    return `${PBKDF2_PREFIX}${bytesToHex(salt)}:${bytesToHex(iv)}:${bytesToHex(ciphertext)}`;
  },

  async decryptBackupWithSecret(encryptedData, secret) {
    if (typeof encryptedData !== "string") {
      throw new Error("Invalid backup payload");
    }
    if (encryptedData.startsWith(PBKDF2_PREFIX)) {
      const parts = encryptedData.slice(PBKDF2_PREFIX.length).split(":");
      if (parts.length !== 3) {
        throw new Error("Invalid PBKDF2 backup format");
      }
      const salt = hexToBytes(parts[0]);
      const iv = hexToBytes(parts[1]);
      const ct = hexToBytes(parts[2]);
      const kek = await this._deriveKeyFromPassphrase(String(secret || "").trim(), salt);
      const decrypted = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv },
        kek,
        ct,
      );
      return new TextDecoder().decode(decrypted);
    }
    if (!this.isValidKey(secret)) {
      throw new Error("This backup requires a 64-hex recovery key");
    }
    return this.decrypt(encryptedData, secret.trim());
  },

  /**
   * Encrypt plaintext data with an explicit 64-hex AES-256-GCM key.
   */
  async encrypt(plaintextData, hexKey) {
    if (!this.isValidKey(hexKey)) {
      throw new Error("Invalid 64-hex encryption key");
    }
    const keyBytes = hexToBytes(hexKey);
    const cryptoKey = await crypto.subtle.importKey(
      "raw",
      keyBytes,
      { name: "AES-GCM" },
      false,
      ["encrypt"],
    );
    const iv = crypto.getRandomValues(new Uint8Array(12));
    const encrypted = await crypto.subtle.encrypt(
      { name: "AES-GCM", iv },
      cryptoKey,
      new TextEncoder().encode(plaintextData),
    );
    return `${bytesToHex(iv)}:${bytesToHex(encrypted)}`;
  },

  /**
   * Decrypt data encrypted with an explicit 64-hex AES-256-GCM key.
   */
  async decrypt(encryptedData, hexKey) {
    if (!this.isValidKey(hexKey)) {
      throw new Error("Invalid 64-hex decryption key");
    }
    const colonIdx = encryptedData.indexOf(":");
    if (colonIdx === -1) throw new Error("Invalid encrypted data format");

    const iv = hexToBytes(encryptedData.slice(0, colonIdx));
    const encBytes = hexToBytes(encryptedData.slice(colonIdx + 1));
    const keyBytes = hexToBytes(hexKey);

    const cryptoKey = await crypto.subtle.importKey(
      "raw",
      keyBytes,
      { name: "AES-GCM" },
      false,
      ["decrypt"],
    );

    const decrypted = await crypto.subtle.decrypt(
      { name: "AES-GCM", iv },
      cryptoKey,
      encBytes,
    );

    return new TextDecoder().decode(decrypted);
  },

  isValidKey(hexKey) {
    return typeof hexKey === "string" && /^[0-9a-f]{64}$/i.test(hexKey.trim());
  },

  isValidBackupSecret(secret) {
    return this.isValidKey(secret) || (typeof secret === "string" && secret.trim().length >= 8);
  },

  isWalletKekBackup(encryptedData) {
    return typeof encryptedData === "string" && encryptedData.startsWith(WALLET_KEK_PREFIX);
  },
};

window.TSS_KEY_CRYPTO = TSS_KEY_CRYPTO;
