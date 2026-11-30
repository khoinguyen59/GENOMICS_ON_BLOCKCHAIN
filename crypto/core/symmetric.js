/**
 * @file symmetric.js
 * @description NIST SP 800-38D AES-256-GCM authenticated symmetric encryption & on-chain data integrity.
 * @module crypto/core/symmetric
 */

const cryptoObj =
  typeof window !== "undefined" && window.crypto
    ? window.crypto
    : globalThis.crypto;

if (!cryptoObj || !cryptoObj.subtle) {
  throw new Error("Web Crypto API (crypto.subtle) is required but not available in this environment.");
}

/**
 * Generate a cryptographically secure 256-bit AES-GCM symmetric key
 * @returns {Promise<CryptoKey>}
 */
export async function generateSymmetricKey() {
  return await cryptoObj.subtle.generateKey(
    {
      name: "AES-GCM",
      length: 256,
    },
    true, // extractable for encryption session
    ["encrypt", "decrypt"]
  );
}

/**
 * Export a symmetric CryptoKey to a hexadecimal string
 * @param {CryptoKey} key 
 * @returns {Promise<string>}
 */
export async function exportKeyToHex(key) {
  const rawKey = await cryptoObj.subtle.exportKey("raw", key);
  const rawView = new Uint8Array(rawKey);
  try {
    return Array.from(rawView)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  } finally {
    rawView.fill(0);
  }
}

/**
 * Import a symmetric CryptoKey from a hexadecimal string
 * @param {string} hexKey
 * @param {boolean|{ extractable?: boolean, usages?: string[] }} [options]
 * @returns {Promise<CryptoKey>}
 */
export async function importKeyFromHex(hexKey, options = {}) {
  if (!hexKey || typeof hexKey !== "string") {
    throw new Error("Invalid hex key: input must be a non-empty string.");
  }
  const trimmedHex = hexKey.trim();
  const cleanHex = trimmedHex.replace(/^0x/i, "");
  if (cleanHex.length !== 64 || !/^[0-9a-fA-F]{64}$/.test(cleanHex)) {
    throw new Error("Invalid AES-256 key hex string: must be exactly 64 hex characters (32 bytes)");
  }
  const matches = cleanHex.match(/.{1,2}/g);
  if (!matches) {
    throw new Error("Invalid hex key format.");
  }
  const extractable =
    typeof options === "boolean"
      ? options
      : options && typeof options === "object" && typeof options.extractable === "boolean"
        ? options.extractable
        : true;
  const usages =
    options && typeof options === "object" && Array.isArray(options.usages) && options.usages.length > 0
      ? options.usages
      : ["encrypt", "decrypt"];
  const bytes = new Uint8Array(
    matches.map((byte) => parseInt(byte, 16))
  );
  try {
    return await cryptoObj.subtle.importKey(
      "raw",
      bytes,
      { name: "AES-GCM", length: 256 },
      extractable,
      usages
    );
  } finally {
    bytes.fill(0);
  }
}

const SINGLE_SHOT_AAD_PREFIX = new TextEncoder().encode("GENOCHAIN-AES256GCM-SINGLE-V1");

/**
 * Normalize binary input safely without silent truncation or zero-filling of plain objects.
 * Accepts Uint8Array, ArrayBuffer, or any ArrayBufferView (Uint16Array, DataView, etc.)
 * via byte-exact view `(buffer, byteOffset, byteLength)`, and optionally UTF-8 strings.
 * Explicitly throws TypeError on null, undefined, plain objects ({ length: 5 }), arrays, or primitives.
 * @param {Uint8Array|ArrayBuffer|ArrayBufferView|string} data
 * @param {{ allowString?: boolean, label?: string }} [options]
 * @returns {{ bytes: Uint8Array, owned: boolean }}
 */
export function normalizeBinaryInput(data, { allowString = false, label = "data" } = {}) {
  if (data === null || data === undefined) {
    throw new TypeError(`Invalid ${label}: input is null or undefined.`);
  }
  if (allowString && typeof data === "string") {
    return { bytes: new TextEncoder().encode(data), owned: true };
  }
  if (data instanceof Uint8Array) {
    return { bytes: data, owned: false };
  }
  if (data instanceof ArrayBuffer) {
    return { bytes: new Uint8Array(data), owned: false };
  }
  if (ArrayBuffer.isView(data)) {
    return {
      bytes: new Uint8Array(data.buffer, data.byteOffset, data.byteLength),
      owned: false,
    };
  }
  throw new TypeError(
    `Invalid ${label}: expected Uint8Array, ArrayBuffer, ArrayBufferView${allowString ? ", or string" : ""}.`
  );
}

function buildSingleShotAad(extraAad = null) {
  if (extraAad === null || extraAad === undefined) {
    return SINGLE_SHOT_AAD_PREFIX;
  }
  const { bytes: extraBytes } = normalizeBinaryInput(extraAad, {
    allowString: true,
    label: "additionalData",
  });
  const out = new Uint8Array(SINGLE_SHOT_AAD_PREFIX.length + 1 + extraBytes.length);
  out.set(SINGLE_SHOT_AAD_PREFIX, 0);
  out[SINGLE_SHOT_AAD_PREFIX.length] = 0x3a; // ':'
  out.set(extraBytes, SINGLE_SHOT_AAD_PREFIX.length + 1);
  return out;
}

function parseIvHex(iv) {
  if (typeof iv !== "string") {
    throw new Error("Invalid AES-GCM IV hex: expected 24 hexadecimal characters (12 bytes).");
  }
  const cleanIv = iv.trim().replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{24}$/.test(cleanIv)) {
    throw new Error("Invalid AES-GCM IV hex: expected 24 hexadecimal characters (12 bytes).");
  }
  return new Uint8Array(cleanIv.match(/.{1,2}/g).map((b) => parseInt(b, 16)));
}

/**
 * Pack IV (12 bytes) and ciphertext into a single binary payload
 * @param {Uint8Array|string} iv 
 * @param {Uint8Array|ArrayBuffer|ArrayBufferView} ciphertext 
 * @returns {Uint8Array}
 */
export function packCiphertextPayload(iv, ciphertext) {
  let ivBytes;
  if (typeof iv === "string") {
    ivBytes = parseIvHex(iv);
  } else if (iv instanceof Uint8Array || iv instanceof ArrayBuffer || ArrayBuffer.isView(iv)) {
    ivBytes = normalizeBinaryInput(iv, { allowString: false, label: "AES-GCM IV" }).bytes;
  } else {
    throw new Error("Invalid AES-GCM IV: expected a 12-byte Uint8Array or 24-character hex string.");
  }
  if (ivBytes.length !== 12) {
    throw new Error("Invalid AES-GCM IV: expected a 12-byte Uint8Array or 24-character hex string.");
  }
  const { bytes: ctBytes } = normalizeBinaryInput(ciphertext, {
    allowString: false,
    label: "ciphertext",
  });
  const payload = new Uint8Array(ivBytes.length + ctBytes.length);
  payload.set(ivBytes, 0);
  payload.set(ctBytes, ivBytes.length);
  return payload;
}

/**
 * Unpack a binary payload into IV (first 12 bytes) and ciphertext
 * @param {Uint8Array|ArrayBuffer|ArrayBufferView} payloadBytes 
 * @returns {{ iv: Uint8Array, ivHex: string, ciphertext: Uint8Array }}
 */
export function unpackCiphertextPayload(payloadBytes) {
  const { bytes } = normalizeBinaryInput(payloadBytes, {
    allowString: false,
    label: "ciphertext payload",
  });
  if (bytes.length < 28) {
    throw new Error("Invalid ciphertext payload: minimum length is 28 bytes (12 IV + 16 GMAC tag)");
  }
  const iv = bytes.slice(0, 12);
  const ciphertext = bytes.slice(12);
  const ivHex = Array.from(iv).map((b) => b.toString(16).padStart(2, "0")).join("");
  return { iv, ivHex, ciphertext };
}

/**
 * Compute the SHA-256 digest of data as an Ethereum-compatible bytes32 hex string (0x...)
 * @param {Uint8Array|ArrayBuffer|ArrayBufferView|string} data 
 * @returns {Promise<string>} 0x-prefixed 64-hex character string
 */
export async function computeDataHash(data) {
  const { bytes, owned } = normalizeBinaryInput(data, {
    allowString: true,
    label: "hash input",
  });
  try {
    const digestBuffer = await cryptoObj.subtle.digest("SHA-256", bytes);
    const hashHex = Array.from(new Uint8Array(digestBuffer))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    return `0x${hashHex}`;
  } finally {
    if (owned && bytes instanceof Uint8Array) {
      bytes.fill(0);
    }
  }
}

/**
 * Verify data integrity against an expected SHA-256 hash (bytes32 hex)
 * @param {Uint8Array|ArrayBuffer|ArrayBufferView|string} data 
 * @param {string} expectedHash 
 * @returns {Promise<boolean>}
 */
export async function verifyDataIntegrity(data, expectedHash) {
  if (typeof expectedHash !== "string") {
    return false;
  }
  const cleanExpected = expectedHash.trim().toLowerCase().replace(/^0x/, "");
  if (!/^[0-9a-f]{64}$/.test(cleanExpected)) {
    return false;
  }
  const actualHash = await computeDataHash(data);
  return actualHash.toLowerCase() === `0x${cleanExpected}`;
}

const MAX_RANDOM_IV_INVOCATIONS_PER_KEY = 0x100000000; // 2^32 per NIST SP 800-38D §8.2.2
const cryptoKeyInvocationMap = new WeakMap();
const keyFingerprintInvocationMap = new Map();

const KEY_FINGERPRINT_PREFIX = new TextEncoder().encode("NIST_800_38D_KEY:");

/**
 * Consume and enforce per-key NIST SP 800-38D §8.2.2 random-IV invocation budget (2^32 per key).
 * Tolerates non-extractable CryptoKeys via WeakMap reference tracking when exportKey is disallowed.
 * P2-04: Hashes raw exported key Uint8Array directly (scrubbed in finally) and only allocates
 * an immutable hex string when `options.includeKeyHex !== false`.
 * @param {CryptoKey} activeKey
 * @param {number} [invocations=1]
 * @param {Object} [options]
 * @param {boolean} [options.includeKeyHex=true]
 * @returns {Promise<{ invocationSequence: number, nonceBudgetRemaining: number, keyHex: string }>}
 */
export async function consumeKeyInvocationBudget(activeKey, invocations = 1, options = {}) {
  if (!activeKey || typeof activeKey !== "object") {
    throw new TypeError("Valid AES-GCM CryptoKey is required for invocation budget tracking.");
  }
  const includeKeyHex = options?.includeKeyHex !== false;
  const rawKnownHex =
    typeof options?.knownKeyHex === "string"
      ? options.knownKeyHex.trim().replace(/^0x/i, "").toLowerCase()
      : "";
  let keyHex = "";
  let keyId = "";
  let rawBytes = null;
  let fpBytes = null;
  try {
    if (/^[0-9a-f]{64}$/.test(rawKnownHex)) {
      rawBytes = new Uint8Array(rawKnownHex.match(/.{1,2}/g).map((b) => parseInt(b, 16)));
    } else {
      const rawBuf = await cryptoObj.subtle.exportKey("raw", activeKey);
      rawBytes = new Uint8Array(rawBuf);
    }
    if (rawBytes.length > 0) {
      fpBytes = new Uint8Array(KEY_FINGERPRINT_PREFIX.length + rawBytes.length);
      fpBytes.set(KEY_FINGERPRINT_PREFIX, 0);
      fpBytes.set(rawBytes, KEY_FINGERPRINT_PREFIX.length);
      keyId = await computeDataHash(fpBytes);
      if (includeKeyHex) {
        keyHex = rawKnownHex
          ? rawKnownHex
          : Array.from(rawBytes)
              .map((b) => b.toString(16).padStart(2, "0"))
              .join("");
      }
    }
  } catch {
    keyHex = "";
  } finally {
    if (fpBytes instanceof Uint8Array) fpBytes.fill(0);
    if (rawBytes instanceof Uint8Array) rawBytes.fill(0);
  }
  const prevCount = Math.max(
    cryptoKeyInvocationMap.get(activeKey) || 0,
    keyId ? (keyFingerprintInvocationMap.get(keyId) || 0) : 0
  );
  if (
    typeof invocations !== "number" ||
    !Number.isInteger(invocations) ||
    invocations < 1 ||
    prevCount + invocations > MAX_RANDOM_IV_INVOCATIONS_PER_KEY
  ) {
    throw new Error("NIST SP 800-38D §8.2.2 random-IV invocation budget (2^32) exhausted for this AES-256-GCM key");
  }
  const invocationSequence = prevCount + invocations;
  cryptoKeyInvocationMap.set(activeKey, invocationSequence);
  if (keyId) {
    if (keyFingerprintInvocationMap.size > 4096 && !keyFingerprintInvocationMap.has(keyId)) {
      const oldestKey = keyFingerprintInvocationMap.keys().next().value;
      keyFingerprintInvocationMap.delete(oldestKey);
    }
    keyFingerprintInvocationMap.set(keyId, invocationSequence);
  }
  return {
    invocationSequence,
    nonceBudgetRemaining: MAX_RANDOM_IV_INVOCATIONS_PER_KEY - invocationSequence,
    keyHex,
  };
}

/**
 * Encrypt a buffer or plaintext string using AES-256-GCM (NIST SP 800-38D) with a fresh 96-bit CSPRNG IV
 * and domain-separated Additional Authenticated Data (AAD).
 * Enforces the NIST SP 800-38D §8.2.2 random-IV invocation budget (2^32 per key).
 * Computes rawDataHash on the actual CIPHERTEXT PACKAGE (IV || Ciphertext)
 * so downloaded IPFS blobs can be verified BEFORE decryption!
 * @param {Uint8Array|ArrayBuffer|ArrayBufferView|string} data Plaintext genomic data (VCF/FASTQ/PDF bytes)
 * @param {CryptoKey|string|null} [key] Optional existing key, otherwise a new one is generated
 * @param {Object} [options] Optional controls (e.g., `{ includeKeyHex: false, aad }`)
 * @returns {Promise<{ payload: Uint8Array, ciphertext: Uint8Array, iv: Uint8Array, ivHex: string, keyHex: string, rawDataHash: string, activeKey: CryptoKey, invocationSequence: number, nonceBudgetRemaining: number }>}
 */
export async function encryptGenomicData(data, key = null, options = {}) {
  const safeOptions = options && typeof options === "object" ? options : {};
  const { bytes: encodedData, owned: ownedEncoded } = normalizeBinaryInput(data, {
    allowString: true,
    label: "plaintext data",
  });

  let activeKey = key;
  const knownKeyHex = typeof key === "string" ? key : null;
  try {
    if (typeof key === "string") {
      activeKey = await importKeyFromHex(key, {
        extractable: false,
        usages: ["encrypt", "decrypt"],
      });
    } else if (!activeKey) {
      activeKey = await generateSymmetricKey();
    }

    const {
      invocationSequence,
      nonceBudgetRemaining,
      keyHex,
    } = await consumeKeyInvocationBudget(activeKey, 1, {
      includeKeyHex: safeOptions.includeKeyHex !== false,
      knownKeyHex,
    });

    // Generate 96-bit CSPRNG IV avoiding "GNC" magic prefix (0x47 0x4E 0x43) to eliminate
    // 2^-31 magic collision ambiguity with GNC1/GNC2 chunked headers in decryptGenomicDataChunked.
    const iv = new Uint8Array(12);
    do {
      cryptoObj.getRandomValues(iv);
    } while (iv[0] === 0x47 && iv[1] === 0x4E && iv[2] === 0x43);

    const additionalData = buildSingleShotAad(safeOptions.aad ?? null);

    const encryptedBuffer = await cryptoObj.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: iv,
        additionalData,
      },
      activeKey,
      encodedData
    );

    const ciphertext = new Uint8Array(encryptedBuffer);
    // Assemble authenticated ciphertext payload: IV (12) || Ciphertext
    const payload = packCiphertextPayload(iv, ciphertext);

    // Compute on-chain integrity hash on the actual ciphertext package (IV || Ciphertext)
    const rawDataHash = await computeDataHash(payload);

    return {
      payload: payload,
      ciphertext: ciphertext,
      iv: iv,
      ivHex: Array.from(iv).map((b) => b.toString(16).padStart(2, "0")).join(""),
      keyHex: keyHex,
      rawDataHash: rawDataHash,
      activeKey: activeKey,
      invocationSequence: invocationSequence,
      nonceBudgetRemaining: nonceBudgetRemaining,
    };
  } finally {
    if (ownedEncoded && encodedData instanceof Uint8Array) {
      encodedData.fill(0);
    }
  }
}

/**
 * Decrypt ciphertext using AES-256-GCM with domain-separated AAD verification.
 * @param {Uint8Array|ArrayBuffer|ArrayBufferView} ciphertext 
 * @param {Uint8Array|string} iv 
 * @param {CryptoKey|string} key 
 * @param {boolean} [asString=true] Whether to return string or Uint8Array
 * @param {Object} [options] Optional controls (`{ aad, allowLegacyUnauthenticatedAad }`)
 * @returns {Promise<string|Uint8Array>}
 */
export async function decryptGenomicData(ciphertext, iv, key, asString = true, options = {}) {
  const safeOptions = options && typeof options === "object" ? options : {};
  const { bytes: ctBytes } = normalizeBinaryInput(ciphertext, {
    allowString: false,
    label: "ciphertext",
  });

  let activeKey = key;
  if (typeof key === "string") {
    activeKey = await importKeyFromHex(key, { extractable: false, usages: ["decrypt"] });
  }
  if (!activeKey || typeof activeKey !== "object") {
    throw new Error("Invalid AES-256 decryption key.");
  }

  let activeIv = iv;
  if (typeof iv === "string") {
    activeIv = parseIvHex(iv);
  } else if (iv instanceof Uint8Array || iv instanceof ArrayBuffer || ArrayBuffer.isView(iv)) {
    activeIv = normalizeBinaryInput(iv, { allowString: false, label: "AES-GCM IV" }).bytes;
  }
  if (!(activeIv instanceof Uint8Array) || activeIv.length !== 12) {
    throw new Error("Invalid AES-GCM IV: expected a 12-byte Uint8Array or 24-character hex string.");
  }

  const additionalData = buildSingleShotAad(safeOptions.aad ?? null);
  let decryptedBuffer;
  try {
    decryptedBuffer = await cryptoObj.subtle.decrypt(
      {
        name: "AES-GCM",
        iv: activeIv,
        additionalData,
      },
      activeKey,
      ctBytes
    );
  } catch (authErr) {
    if (safeOptions.allowLegacyUnauthenticatedAad === true && safeOptions.aad === undefined) {
      decryptedBuffer = await cryptoObj.subtle.decrypt(
        {
          name: "AES-GCM",
          iv: activeIv,
        },
        activeKey,
        ctBytes
      );
    } else {
      throw authErr;
    }
  }

  const decryptedBytes = new Uint8Array(decryptedBuffer);
  if (asString) {
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(decryptedBytes);
    } finally {
      decryptedBytes.fill(0);
    }
  }
  return decryptedBytes;
}

/**
 * Decrypt a full ciphertext package (IV || Ciphertext) using AES-256-GCM
 * @param {Uint8Array|ArrayBuffer|ArrayBufferView} payloadBytes 
 * @param {CryptoKey|string} key 
 * @param {boolean} [asString=true] 
 * @param {Object} [options] Optional controls (`{ aad, allowLegacyUnauthenticatedAad }`)
 * @returns {Promise<string|Uint8Array>}
 */
export async function decryptGenomicPayload(payloadBytes, key, asString = true, options = {}) {
  const { iv, ciphertext } = unpackCiphertextPayload(payloadBytes);
  return await decryptGenomicData(ciphertext, iv, key, asString, options);
}