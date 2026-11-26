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
  const cleanHex = hexKey.startsWith("0x") ? hexKey.slice(2) : hexKey;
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

function parseIvHex(iv) {
  const cleanIv = iv.trim().replace(/^0x/i, "");
  if (!/^[0-9a-fA-F]{24}$/.test(cleanIv)) {
    throw new Error("Invalid AES-GCM IV hex: expected 24 hexadecimal characters (12 bytes).");
  }
  return new Uint8Array(cleanIv.match(/.{1,2}/g).map((b) => parseInt(b, 16)));
}

/**
 * Pack IV (12 bytes) and ciphertext into a single binary payload
 * @param {Uint8Array|string} iv 
 * @param {Uint8Array} ciphertext 
 * @returns {Uint8Array}
 */
export function packCiphertextPayload(iv, ciphertext) {
  const ivBytes = typeof iv === "string" ? parseIvHex(iv) : iv;
  if (!(ivBytes instanceof Uint8Array) || ivBytes.length !== 12) {
    throw new Error("Invalid AES-GCM IV: expected a 12-byte Uint8Array or 24-character hex string.");
  }
  if (!(ciphertext instanceof Uint8Array || ciphertext instanceof ArrayBuffer || ArrayBuffer.isView(ciphertext))) {
    throw new Error("Invalid ciphertext: expected a Uint8Array, ArrayBuffer, or TypedArray.");
  }
  const ctBytes =
    ciphertext instanceof Uint8Array
      ? ciphertext
      : ciphertext instanceof ArrayBuffer
      ? new Uint8Array(ciphertext)
      : new Uint8Array(ciphertext.buffer, ciphertext.byteOffset, ciphertext.byteLength);
  const payload = new Uint8Array(ivBytes.length + ctBytes.length);
  payload.set(ivBytes, 0);
  payload.set(ctBytes, ivBytes.length);
  return payload;
}

/**
 * Unpack a binary payload into IV (first 12 bytes) and ciphertext
 * @param {Uint8Array} payloadBytes 
 * @returns {{ iv: Uint8Array, ivHex: string, ciphertext: Uint8Array }}
 */
export function unpackCiphertextPayload(payloadBytes) {
  if (!payloadBytes) {
    throw new Error("Invalid ciphertext payload: input is null or undefined");
  }
  const bytes = payloadBytes instanceof Uint8Array
    ? payloadBytes
    : new Uint8Array(payloadBytes);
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
 * @param {Uint8Array|string} data 
 * @returns {Promise<string>} 0x-prefixed 64-hex character string
 */
export async function computeDataHash(data) {
  const owned = typeof data === "string";
  const bytes = owned ? new TextEncoder().encode(data) : data;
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
 * @param {Uint8Array|string} data 
 * @param {string} expectedHash 
 * @returns {Promise<boolean>}
 */
export async function verifyDataIntegrity(data, expectedHash) {
  const actualHash = await computeDataHash(data);
  const normExpected = expectedHash.toLowerCase().startsWith("0x")
    ? expectedHash.toLowerCase()
    : `0x${expectedHash.toLowerCase()}`;
  return actualHash.toLowerCase() === normExpected;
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
  const includeKeyHex = options?.includeKeyHex !== false;
  let keyHex = "";
  let keyId = "";
  let rawBytes = null;
  let fpBytes = null;
  try {
    const rawBuf = await cryptoObj.subtle.exportKey("raw", activeKey);
    rawBytes = new Uint8Array(rawBuf);
    if (rawBytes.length > 0) {
      fpBytes = new Uint8Array(KEY_FINGERPRINT_PREFIX.length + rawBytes.length);
      fpBytes.set(KEY_FINGERPRINT_PREFIX, 0);
      fpBytes.set(rawBytes, KEY_FINGERPRINT_PREFIX.length);
      keyId = await computeDataHash(fpBytes);
      if (includeKeyHex) {
        keyHex = Array.from(rawBytes)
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
  if (!Number.isInteger(invocations) || invocations < 1 || prevCount + invocations > MAX_RANDOM_IV_INVOCATIONS_PER_KEY) {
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
 * Encrypt a buffer or plaintext string using AES-256-GCM (NIST SP 800-38D) with a fresh 96-bit CSPRNG IV.
 * Enforces the NIST SP 800-38D §8.2.2 random-IV invocation budget (2^32 per key).
 * Computes rawDataHash on the actual CIPHERTEXT PACKAGE (IV || Ciphertext)
 * so downloaded IPFS blobs can be verified BEFORE decryption!
 * @param {Uint8Array|string} data Plaintext genomic data (VCF/FASTQ/PDF bytes)
 * @param {CryptoKey|string|null} [key] Optional existing key, otherwise a new one is generated
 * @param {Object} [options] Optional controls (e.g., `{ includeKeyHex: false }`)
 * @returns {Promise<{ payload: Uint8Array, ciphertext: Uint8Array, iv: Uint8Array, ivHex: string, keyHex: string, rawDataHash: string, activeKey: CryptoKey, invocationSequence: number, nonceBudgetRemaining: number }>}
 */
export async function encryptGenomicData(data, key = null, options = {}) {
  let activeKey = key;
  if (typeof key === "string") {
    activeKey = await importKeyFromHex(key);
  } else if (!activeKey) {
    activeKey = await generateSymmetricKey();
  }

  const {
    invocationSequence,
    nonceBudgetRemaining,
    keyHex,
  } = await consumeKeyInvocationBudget(activeKey, 1, {
    includeKeyHex: options?.includeKeyHex !== false,
  });

  const iv = cryptoObj.getRandomValues(new Uint8Array(12)); // 96-bit CSPRNG IV for AES-GCM

  const ownedEncoded = typeof data === "string";
  const encodedData = ownedEncoded ? new TextEncoder().encode(data) : data;

  let encryptedBuffer;
  try {
    encryptedBuffer = await cryptoObj.subtle.encrypt(
      {
        name: "AES-GCM",
        iv: iv,
      },
      activeKey,
      encodedData
    );
  } finally {
    if (ownedEncoded && encodedData instanceof Uint8Array) {
      encodedData.fill(0);
    }
  }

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
}

/**
 * Decrypt ciphertext using AES-256-GCM
 * @param {Uint8Array} ciphertext 
 * @param {Uint8Array|string} iv 
 * @param {CryptoKey|string} key 
 * @param {boolean} [asString=true] Whether to return string or Uint8Array
 * @returns {Promise<string|Uint8Array>}
 */
export async function decryptGenomicData(ciphertext, iv, key, asString = true) {
  let activeKey = key;
  if (typeof key === "string") {
    activeKey = await importKeyFromHex(key, { extractable: false, usages: ["decrypt"] });
  }

  let activeIv = iv;
  if (typeof iv === "string") {
    activeIv = parseIvHex(iv);
  }
  if (!(activeIv instanceof Uint8Array) || activeIv.length !== 12) {
    throw new Error("Invalid AES-GCM IV: expected a 12-byte Uint8Array or 24-character hex string.");
  }

  const decryptedBuffer = await cryptoObj.subtle.decrypt(
    {
      name: "AES-GCM",
      iv: activeIv,
    },
    activeKey,
    ciphertext
  );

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
 * @param {Uint8Array} payloadBytes 
 * @param {CryptoKey|string} key 
 * @param {boolean} [asString=true] 
 * @returns {Promise<string|Uint8Array>}
 */
export async function decryptGenomicPayload(payloadBytes, key, asString = true) {
  const { iv, ciphertext } = unpackCiphertextPayload(payloadBytes);
  return await decryptGenomicData(ciphertext, iv, key, asString);
}