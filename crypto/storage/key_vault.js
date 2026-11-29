/**
 * @file key_vault.js
 * @description Sovereign Key Vault persistence, IndexedDB/localStorage storage, and wallet backups.
 * @module crypto/storage/key_vault
 */
import {
  generateAsymmetricKeyPair,
  importPublicKey,
  importPrivateKey,
  packageKeyCapsule,
  decryptKeyCapsule,
  unwrapCohortSearchKeyEnvelope,
  assertStrongRsaPublicKey,
  assertStrongRsaPrivateKey,
} from "../core/asymmetric.js";

const cryptoObj = typeof window !== "undefined" && window.crypto ? window.crypto : globalThis.crypto;
if (!cryptoObj || !cryptoObj.subtle) {
  throw new Error("Web Crypto API (crypto.subtle) is required but not available in this environment.");
}

const memKeyStore = new Map();
const memCapsuleStore = new Map();
const memCohortSaltStore = new Map();
const memClinicalMetaStore = new Map();
const memConfirmedBackupAccounts = new Map();
let activeVaultAccount = "";
export const DEFAULT_PBKDF2_ITERATIONS = 600_000;
export const MAX_PBKDF2_ITERATIONS = 2_000_000;
export const MIN_VAULT_PASSPHRASE_LENGTH = 12;
const LEGACY_PBKDF2_ITERATIONS = 100_000;
const WALLET_BACKUP_PBKDF2_ITERATIONS = 100_000;
const BUYER_SCOPE_PREFIX = "buyer:";
const COHORT_SALT_SCOPE_PREFIX = "cohort_salt:";
const CLINICAL_META_SCOPE_PREFIX = "clinical_meta:";
const VAULT_BACKUP_CONFIRMED_PREFIX = "GENO_VAULT_BACKUP_CONFIRMED_V2:";
const WEAK_PASSPHRASE_ROOTS = new Set([
  "password",
  "passphrase",
  "qwerty",
  "qwertyuiop",
  "asdfgh",
  "asdfghjkl",
  "welcome",
  "admin",
  "administrator",
  "letmein",
  "iloveyou",
  "monkey",
  "dragon",
  "abc",
  "abcdef",
  "abcdefgh",
  "genochain",
]);

/**
 * Enforce minimum passphrase strength at the library boundary (F32 / CRY-04):
 * - Must be a non-empty string with NFC-normalized length >= 12 characters.
 * - Rejects whitespace-only, low-diversity (< 6 unique chars), sequential/trivial dictionary roots
 *   (e.g. "Password1234", "Password1234!", "123456789012!").
 * - Passphrases under 16 chars must span at least 3 character classes AND include at least 1 symbol;
 *   passphrases of 16..19 chars must span at least 3 character classes.
 * @param {string} password
 * @returns {string} NFC-normalized passphrase
 */
export function validateVaultPassphrase(password) {
  if (typeof password !== "string") {
    throw new Error(`Weak vault passphrase: expected a string of at least ${MIN_VAULT_PASSPHRASE_LENGTH} characters.`);
  }
  const normalized = password.normalize("NFC");
  if (normalized.trim().length < MIN_VAULT_PASSPHRASE_LENGTH || normalized.length < MIN_VAULT_PASSPHRASE_LENGTH) {
    throw new Error(
      `Weak vault passphrase rejected: passphrase must be at least ${MIN_VAULT_PASSPHRASE_LENGTH} non-whitespace characters.`
    );
  }
  const uniqueChars = new Set(Array.from(normalized)).size;
  if (uniqueChars < 6) {
    throw new Error("Weak vault passphrase rejected: insufficient character diversity (need at least 6 distinct characters).");
  }
  const alphaCore = normalized.toLowerCase().replace(/[^a-z]/g, "");
  if (alphaCore.length <= 10 && WEAK_PASSPHRASE_ROOTS.has(alphaCore)) {
    throw new Error("Weak vault passphrase rejected: common dictionary pattern detected (e.g., Password1234).");
  }
  if (/^(?:0123456789|1234567890|9876543210|abcdefghij|qwertyuiop)/.test(normalized.toLowerCase().replace(/[^a-z0-9]/g, ""))) {
    throw new Error("Weak vault passphrase rejected: sequential keyboard or numeric run detected.");
  }
  const hasLower = /[a-z]/.test(normalized);
  const hasUpper = /[A-Z]/.test(normalized);
  const hasDigit = /[0-9]/.test(normalized);
  const hasSymbol = /[^a-zA-Z0-9\s]/.test(normalized);
  const classes = (hasLower ? 1 : 0) + (hasUpper ? 1 : 0) + (hasDigit ? 1 : 0) + (hasSymbol ? 1 : 0);
  if (normalized.length < 16 && (classes < 3 || !hasSymbol)) {
    throw new Error(
      "Weak vault passphrase rejected: passphrases under 16 characters must include at least 3 character classes including a symbol (or use a >= 16-character multi-word passphrase)."
    );
  }
  if (normalized.length < 20 && classes < 3) {
    throw new Error(
      "Weak vault passphrase rejected: passphrases under 20 characters must include at least 3 character classes."
    );
  }
  return normalized;
}

function resolveBackupDomain() {
  if (
    typeof window !== "undefined" &&
    window.location &&
    typeof window.location.origin === "string" &&
    window.location.origin.trim().length > 0 &&
    window.location.origin !== "null"
  ) {
    return window.location.origin.trim();
  }
  return "genochain-local";
}
const toHex = (arr) => Array.from(arr).map((b) => b.toString(16).padStart(2, "0")).join("");
const fromHex = (hex) => {
  if (typeof hex !== "string") {
    throw new Error("Invalid hexadecimal string: expected non-empty hex string.");
  }
  const trimmed = hex.trim();
  const clean = /^0x/i.test(trimmed) ? trimmed.slice(2) : trimmed;
  if (clean.length === 0 || clean.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(clean)) {
    throw new Error("Invalid hexadecimal string: expected non-empty even-length hex characters.");
  }
  const pairs = clean.match(/.{1,2}/g);
  return new Uint8Array(pairs.map((b) => parseInt(b, 16)));
};

export function clearVaultMemoryCache() {
  memKeyStore.clear();
  memCapsuleStore.clear();
  memCohortSaltStore.clear();
  memClinicalMetaStore.clear();
  memConfirmedBackupAccounts.clear();
  activeVaultAccount = "";
}

// Pure FIPS 180-4 synchronous SHA-256 over UTF-8 text (zero external deps, browser + Node compatible)
// Used for deterministic synchronous owner-vault fingerprinting (CRY-02).
const SHA256_K = new Uint32Array([
  0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
  0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
  0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
  0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
  0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
  0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
  0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
  0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
]);

function sha256HexSync(utf8Text) {
  const src = new TextEncoder().encode(String(utf8Text || ""));
  const bitLen = src.length * 8;
  const padLen = ((src.length + 9 + 63) & ~63);
  const buf = new Uint8Array(padLen);
  buf.set(src);
  buf[src.length] = 0x80;
  const dv = new DataView(buf.buffer);
  dv.setUint32(padLen - 8, Math.floor(bitLen / 0x100000000), false);
  dv.setUint32(padLen - 4, bitLen >>> 0, false);

  let h0 = 0x6a09e667, h1 = 0xbb67ae85, h2 = 0x3c6ef372, h3 = 0xa54ff53a;
  let h4 = 0x510e527f, h5 = 0x9b05688c, h6 = 0x1f83d9ab, h7 = 0x5be0cd19;
  const w = new Uint32Array(64);
  for (let off = 0; off < padLen; off += 64) {
    for (let i = 0; i < 16; i += 1) w[i] = dv.getUint32(off + i * 4, false);
    for (let i = 16; i < 64; i += 1) {
      const s0 = ((w[i - 15] >>> 7) | (w[i - 15] << 25)) ^ ((w[i - 15] >>> 18) | (w[i - 15] << 14)) ^ (w[i - 15] >>> 3);
      const s1 = ((w[i - 2] >>> 17) | (w[i - 2] << 15)) ^ ((w[i - 2] >>> 19) | (w[i - 2] << 13)) ^ (w[i - 2] >>> 10);
      w[i] = (w[i - 16] + s0 + w[i - 7] + s1) >>> 0;
    }
    let a = h0, b = h1, c = h2, d = h3, e = h4, f = h5, g = h6, h = h7;
    for (let i = 0; i < 64; i += 1) {
      const S1 = ((e >>> 6) | (e << 26)) ^ ((e >>> 11) | (e << 21)) ^ ((e >>> 25) | (e << 7));
      const ch = (e & f) ^ (~e & g);
      const t1 = (h + S1 + ch + SHA256_K[i] + w[i]) >>> 0;
      const S0 = ((a >>> 2) | (a << 30)) ^ ((a >>> 13) | (a << 19)) ^ ((a >>> 22) | (a << 10));
      const maj = (a & b) ^ (a & c) ^ (b & c);
      const t2 = (S0 + maj) >>> 0;
      h = g; g = f; f = e; e = (d + t1) >>> 0;
      d = c; c = b; b = a; a = (t1 + t2) >>> 0;
    }
    h0 = (h0 + a) >>> 0; h1 = (h1 + b) >>> 0; h2 = (h2 + c) >>> 0; h3 = (h3 + d) >>> 0;
    h4 = (h4 + e) >>> 0; h5 = (h5 + f) >>> 0; h6 = (h6 + g) >>> 0; h7 = (h7 + h) >>> 0;
  }
  return [h0, h1, h2, h3, h4, h5, h6, h7].map((v) => v.toString(16).padStart(8, "0")).join("");
}

function summarizeCapsuleVersionAndCipher(capsuleStr) {
  if (typeof capsuleStr !== "string" || !capsuleStr) return "";
  try {
    const parsed = JSON.parse(capsuleStr);
    if (parsed && typeof parsed === "object") {
      const ver = String(parsed.version || "");
      const kc = String(parsed.keyCipher || "");
      const skc = String(parsed.summaryKeyCipher || "");
      if (ver || kc || skc) {
        return sha256HexSync(`${ver}|${kc}|${skc}`);
      }
    }
  } catch { /* non-JSON fallback */ }
  return sha256HexSync(capsuleStr);
}

/**
 * CRY-02: Compute deterministic SHA-256 fingerprint over an owner capsule snapshot:
 * hashes sorted quadruples `(rawCid, dataId, capsuleVersionAndCipherHash, encryptedClinicalMeta?.ciphertextHex || "")`.
 */
export function computeVaultFingerprintFromCapsules(ownerCapsules = []) {
  if (!Array.isArray(ownerCapsules) || ownerCapsules.length === 0) {
    return "vf1:empty";
  }
  const tuples = ownerCapsules
    .filter((item) => item && typeof item.rawCid === "string" && item.rawCid.trim())
    .map((item) => {
      const cid = item.rawCid.trim();
      const dId = item.dataId !== undefined && item.dataId !== null ? String(item.dataId) : "";
      const capHash = summarizeCapsuleVersionAndCipher(item.capsule);
      const metaCipher =
        item.encryptedClinicalMeta && typeof item.encryptedClinicalMeta.ciphertextHex === "string"
          ? item.encryptedClinicalMeta.ciphertextHex.trim()
          : "";
      return [cid, dId, capHash, metaCipher];
    })
    .sort((a, b) => (a[0] !== b[0] ? (a[0] < b[0] ? -1 : 1) : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  if (tuples.length === 0) return "vf1:empty";
  return `vf1:${sha256HexSync(JSON.stringify(tuples))}`;
}

function getLiveOwnerCapsulesFromMemory(normAccount) {
  const scopePrefix = `${normAccount}:`;
  const list = [];
  for (const [k, v] of memCapsuleStore.entries()) {
    if (
      typeof k === "string" &&
      !k.startsWith(BUYER_SCOPE_PREFIX) &&
      !k.startsWith(COHORT_SALT_SCOPE_PREFIX) &&
      !k.startsWith(CLINICAL_META_SCOPE_PREFIX) &&
      k.startsWith(scopePrefix)
    ) {
      const rawCid = k.slice(scopePrefix.length);
      const metaEnv = memClinicalMetaStore.get(`${CLINICAL_META_SCOPE_PREFIX}${normAccount}:${rawCid}`) || null;
      list.push({
        rawCid,
        capsule: v,
        ...(metaEnv ? { encryptedClinicalMeta: metaEnv } : {}),
      });
    }
  }
  return list;
}

export function computeOwnerVaultFingerprintSync(account) {
  const norm = normalizeRequiredAccount(account, "computeOwnerVaultFingerprintSync");
  return computeVaultFingerprintFromCapsules(getLiveOwnerCapsulesFromMemory(norm));
}

export async function computeOwnerVaultFingerprint(account) {
  const norm = normalizeRequiredAccount(account, "computeOwnerVaultFingerprint");
  const rawOwnerCapsules = await getAllOwnerCapsulesPersistent(norm);
  const clinicalMetaMap = await getAllOwnerClinicalMetaSnapshotsPersistent(norm);
  const enriched = rawOwnerCapsules.map((item) => {
    const metaEnv = clinicalMetaMap.get(item.rawCid) || null;
    return metaEnv ? { ...item, encryptedClinicalMeta: metaEnv } : item;
  });
  return computeVaultFingerprintFromCapsules(enriched);
}

// PRIV-04 / PRIV-02: Hybrid AES-256-GCM encrypted clinical metadata snapshot (`GENO-CLINICAL-META-SNAPSHOT-v1`)
function buildClinicalMetaSnapshotAad(normAccount, rawCid, cleanDataId = "") {
  return new TextEncoder().encode(
    `GENO-CLINICAL-META-SNAPSHOT-v1|${normAccount}|${rawCid}|${cleanDataId || ""}`
  );
}

function isValidClinicalMetaEnvelope(env) {
  return Boolean(
    env &&
      typeof env === "object" &&
      !Array.isArray(env) &&
      env.format === "GENO-CLINICAL-META-SNAPSHOT-v1" &&
      env.aadVersion === 1 &&
      typeof env.rawCid === "string" &&
      env.rawCid.trim().length > 0 &&
      typeof env.account === "string" &&
      env.account.trim().length > 0 &&
      typeof env.ivHex === "string" &&
      /^[0-9a-fA-F]{24}$/.test(env.ivHex) &&
      typeof env.ciphertextHex === "string" &&
      env.ciphertextHex.length >= 32 &&
      env.ciphertextHex.length % 2 === 0 &&
      /^[0-9a-fA-F]+$/.test(env.ciphertextHex)
  );
}

export async function encryptClinicalMetaSnapshot(params) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    throw new Error("Options object is required for encryptClinicalMetaSnapshot.");
  }
  const { clinicalMeta, summaryKeyHex = "", rawKeyHex = "", rawCid, account, dataId = null } = params;
  const normAccount = normalizeRequiredAccount(account, "encryptClinicalMetaSnapshot");
  if (typeof rawCid !== "string" || !rawCid.trim()) {
    throw new Error("Valid non-empty rawCid is required for encryptClinicalMetaSnapshot.");
  }
  if (!clinicalMeta || typeof clinicalMeta !== "object") {
    throw new Error("Valid clinicalMeta object is required for encryptClinicalMetaSnapshot.");
  }
  const cleanCid = rawCid.trim();
  const cleanDataId = normalizeVaultDataId(dataId) || "";
  const cleanSumKey = typeof summaryKeyHex === "string" ? summaryKeyHex.trim().replace(/^0x/i, "") : "";
  const cleanRawKey = typeof rawKeyHex === "string" ? rawKeyHex.trim().replace(/^0x/i, "") : "";
  const chosenKeyHex = /^[0-9a-fA-F]{64}$/.test(cleanSumKey)
    ? cleanSumKey
    : /^[0-9a-fA-F]{64}$/.test(cleanRawKey)
      ? cleanRawKey
      : "";
  if (!chosenKeyHex) {
    throw new Error("Valid 256-bit summaryKeyHex or rawKeyHex is required for encryptClinicalMetaSnapshot.");
  }
  const keySource = /^[0-9a-fA-F]{64}$/.test(cleanSumKey) ? "summaryKey" : "rawKey";
  const keyBytes = fromHex(chosenKeyHex);
  const plainBytes = new TextEncoder().encode(JSON.stringify(clinicalMeta));
  const iv = cryptoObj.getRandomValues(new Uint8Array(12));
  const aad = buildClinicalMetaSnapshotAad(normAccount, cleanCid, cleanDataId);
  try {
    const aesKey = await cryptoObj.subtle.importKey("raw", keyBytes, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
    const encBuf = await cryptoObj.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, aesKey, plainBytes);
    return {
      format: "GENO-CLINICAL-META-SNAPSHOT-v1",
      aadVersion: 1,
      rawCid: cleanCid,
      ...(cleanDataId ? { dataId: cleanDataId } : {}),
      account: normAccount,
      keySource,
      ivHex: toHex(iv),
      ciphertextHex: toHex(new Uint8Array(encBuf)),
      createdAt: Date.now(),
    };
  } finally {
    keyBytes.fill(0);
    plainBytes.fill(0);
  }
}

export async function decryptClinicalMetaSnapshot(params) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    throw new Error("Options object is required for decryptClinicalMetaSnapshot.");
  }
  const { envelope, summaryKeyHex = "", rawKeyHex = "", rawCid = "", account = "" } = params;
  if (!isValidClinicalMetaEnvelope(envelope)) {
    throw new Error("Invalid GENO-CLINICAL-META-SNAPSHOT-v1 envelope.");
  }
  const normAccount = account ? normalizeRequiredAccount(account, "decryptClinicalMetaSnapshot") : envelope.account.trim().toLowerCase();
  const cleanCid = rawCid ? String(rawCid).trim() : envelope.rawCid.trim();
  if (normAccount !== envelope.account.trim().toLowerCase() || cleanCid !== envelope.rawCid.trim()) {
    throw new Error("Clinical metadata snapshot binding mismatch (account or rawCid).");
  }
  const cleanSumKey = typeof summaryKeyHex === "string" ? summaryKeyHex.trim().replace(/^0x/i, "") : "";
  const cleanRawKey = typeof rawKeyHex === "string" ? rawKeyHex.trim().replace(/^0x/i, "") : "";
  const candidates = [];
  if (envelope.keySource === "summaryKey") {
    if (/^[0-9a-fA-F]{64}$/.test(cleanSumKey)) candidates.push(cleanSumKey);
    if (/^[0-9a-fA-F]{64}$/.test(cleanRawKey)) candidates.push(cleanRawKey);
  } else {
    if (/^[0-9a-fA-F]{64}$/.test(cleanRawKey)) candidates.push(cleanRawKey);
    if (/^[0-9a-fA-F]{64}$/.test(cleanSumKey)) candidates.push(cleanSumKey);
  }
  if (candidates.length === 0) {
    throw new Error("Valid 256-bit decryption key is required to unwrap GENO-CLINICAL-META-SNAPSHOT-v1.");
  }
  const aad = buildClinicalMetaSnapshotAad(normAccount, cleanCid, envelope.dataId ? String(envelope.dataId) : "");
  const iv = fromHex(envelope.ivHex);
  const ct = fromHex(envelope.ciphertextHex);
  let lastErr = null;
  for (const keyHex of candidates) {
    const keyBytes = fromHex(keyHex);
    let decView = null;
    try {
      const aesKey = await cryptoObj.subtle.importKey("raw", keyBytes, { name: "AES-GCM", length: 256 }, false, ["decrypt"]);
      const decBuf = await cryptoObj.subtle.decrypt({ name: "AES-GCM", iv, additionalData: aad }, aesKey, ct);
      decView = new Uint8Array(decBuf);
      return JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(decView));
    } catch (err) {
      lastErr = err;
    } finally {
      keyBytes.fill(0);
      if (decView) decView.fill(0);
    }
  }
  throw new Error(`Failed to decrypt GENO-CLINICAL-META-SNAPSHOT-v1 (AAD or key mismatch): ${lastErr?.message || lastErr}`);
}

export async function saveOwnerClinicalMetaSnapshotPersistent(rawCid, envelope, account, options = {}) {
  const norm = normalizeRequiredAccount(account, "saveOwnerClinicalMetaSnapshotPersistent");
  if (typeof rawCid !== "string" || !rawCid.trim()) {
    throw new Error("Valid non-empty rawCid is required for saveOwnerClinicalMetaSnapshotPersistent.");
  }
  if (!isValidClinicalMetaEnvelope(envelope)) {
    throw new Error("Valid GENO-CLINICAL-META-SNAPSHOT-v1 envelope is required.");
  }
  const signal = options && typeof options === "object" ? (options.signal ?? null) : null;
  const cleanCid = rawCid.trim();
  const scopedKey = `${CLINICAL_META_SCOPE_PREFIX}${norm}:${cleanCid}`;
  const serialized = JSON.stringify(envelope);
  await withStore("vault_capsules", "readwrite", (s) => s.put(serialized, scopedKey), { signal });
  memClinicalMetaStore.set(scopedKey, envelope);
  return true;
}

export async function loadOwnerClinicalMetaSnapshotPersistent(rawCid, account) {
  const norm = normalizeRequiredAccount(account, "loadOwnerClinicalMetaSnapshotPersistent");
  if (typeof rawCid !== "string" || !rawCid.trim()) return null;
  const cleanCid = rawCid.trim();
  const scopedKey = `${CLINICAL_META_SCOPE_PREFIX}${norm}:${cleanCid}`;
  try {
    const idbVal = await withStore("vault_capsules", "readonly", (s) => s.get(scopedKey));
    if (typeof idbVal === "string" && idbVal.startsWith("{")) {
      const parsed = JSON.parse(idbVal);
      if (isValidClinicalMetaEnvelope(parsed)) {
        memClinicalMetaStore.set(scopedKey, parsed);
        return parsed;
      }
    }
  } catch { /* ignore IDB read error and check volatile RAM */ }
  return memClinicalMetaStore.get(scopedKey) || null;
}

async function getAllOwnerClinicalMetaSnapshotsPersistent(normAccount) {
  const prefix = `${CLINICAL_META_SCOPE_PREFIX}${normAccount}:`;
  const result = new Map();
  const db = await openKeyDatabase();
  if (db) {
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction("vault_capsules", "readonly");
        tx.onerror = () => reject(tx.error || new Error("IDB clinical meta scan failed."));
        tx.onabort = () => reject(tx.error || new Error("IDB clinical meta scan aborted."));
        const req = tx.objectStore("vault_capsules").openCursor();
        req.onsuccess = (e) => {
          const c = e.target.result;
          if (c) {
            if (typeof c.key === "string" && c.key.startsWith(prefix) && typeof c.value === "string") {
              try {
                const parsed = JSON.parse(c.value);
                if (isValidClinicalMetaEnvelope(parsed)) {
                  const cid = c.key.slice(prefix.length);
                  result.set(cid, parsed);
                  memClinicalMetaStore.set(c.key, parsed);
                }
              } catch { /* ignore corrupt */ }
            }
            c.continue();
          } else resolve();
        };
        req.onerror = () => reject(req.error);
      });
    } catch { /* ignore */ }
    finally {
      try { if (typeof db.close === "function") db.close(); } catch { /* ignore */ }
    }
  }
  for (const [k, v] of memClinicalMetaStore.entries()) {
    if (typeof k === "string" && k.startsWith(prefix) && isValidClinicalMetaEnvelope(v)) {
      const cid = k.slice(prefix.length);
      if (!result.has(cid)) result.set(cid, v);
    }
  }
  return result;
}

async function deriveCohortEntriesAesKey(cleanSalt, usage) {
  const matBytes = new TextEncoder().encode(`GENOCHAIN_COHORT_ENTRIES_KEY_V1:${cleanSalt}`);
  let digestView = null;
  try {
    const digestBuf = await cryptoObj.subtle.digest("SHA-256", matBytes);
    digestView = new Uint8Array(digestBuf);
    return await cryptoObj.subtle.importKey(
      "raw",
      digestView,
      { name: "AES-GCM", length: 256 },
      false,
      [usage]
    );
  } finally {
    matBytes.fill(0);
    if (digestView) digestView.fill(0);
  }
}

function buildCohortSaltRecordAad(normAccount, cleanScope) {
  return new TextEncoder().encode(`GENOCHAIN_IDB_COHORT_SALT_AAD_V2:${normAccount}:${cleanScope}`);
}

const cohortSaltKeyInitInFlight = new Map();

async function ensureAccountKeyPairForCohortSalt(norm) {
  const existing = await loadPersistentKeyPair(norm);
  if (existing?.publicKey && existing?.privateKey) return existing;
  if (cohortSaltKeyInitInFlight.has(norm)) {
    return await cohortSaltKeyInitInFlight.get(norm);
  }
  const initPromise = (async () => {
    const rechecked = await loadPersistentKeyPair(norm);
    if (rechecked?.publicKey && rechecked?.privateKey) return rechecked;
    const generated = await generateAsymmetricKeyPair(false);
    await savePersistentKeyPair(norm, generated, { preserveActiveAccount: true });
    return generated;
  })();
  cohortSaltKeyInitInFlight.set(norm, initPromise);
  try {
    return await initPromise;
  } finally {
    cohortSaltKeyInitInFlight.delete(norm);
  }
}

async function persistCohortSaltRecordToIdb(norm, cleanScope, record, { failClosed = false } = {}) {
  const idbPresent =
    (typeof window !== "undefined" && Boolean(window.indexedDB)) ||
    typeof indexedDB !== "undefined";
  if (!idbPresent) return false;
  const scopedKey = `${COHORT_SALT_SCOPE_PREFIX}${norm}:${cleanScope}`;
  try {
    const kp = await ensureAccountKeyPairForCohortSalt(norm);
    if (!kp?.publicKey || !kp?.privateKey) {
      throw new Error("Account RSA-OAEP keypair unavailable; refusing plaintext cohort salt persistence in IndexedDB.");
    }
    assertStrongRsaPublicKey(kp.publicKey);
    const ephemeralAesBytes = cryptoObj.getRandomValues(new Uint8Array(32));
    const iv = cryptoObj.getRandomValues(new Uint8Array(12));
    const aad = buildCohortSaltRecordAad(norm, cleanScope);
    const plainBytes = new TextEncoder().encode(
      JSON.stringify({
        scopeId: cleanScope,
        salt: record.salt,
        entries: record.entries || [],
      })
    );
    let wrappedAesKeyHex = "";
    let ciphertextHex = "";
    try {
      const wrappedBuf = await cryptoObj.subtle.encrypt(
        { name: "RSA-OAEP" },
        kp.publicKey,
        ephemeralAesBytes
      );
      wrappedAesKeyHex = toHex(new Uint8Array(wrappedBuf));
      const ephemeralKey = await cryptoObj.subtle.importKey(
        "raw",
        ephemeralAesBytes,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt"]
      );
      const encBuf = await cryptoObj.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aad },
        ephemeralKey,
        plainBytes
      );
      ciphertextHex = toHex(new Uint8Array(encBuf));
    } finally {
      ephemeralAesBytes.fill(0);
      plainBytes.fill(0);
    }
    const serializedValue = JSON.stringify({
      format: "GENOCHAIN_IDB_COHORT_SALT_V2",
      encMode: "rsa-oaep-aes256gcm-v2",
      scopeId: cleanScope,
      wrappedAesKeyHex,
      ivHex: toHex(iv),
      ciphertextHex,
    });
    await withStore("vault_capsules", "readwrite", (s) => s.put(serializedValue, scopedKey));
    return true;
  } catch (err) {
    if (failClosed) {
      throw err instanceof Error ? err : new Error(String(err));
    }
    return false;
  }
}

/**
 * PRIV-03: Persist a cohort blind-tag search salt (and optional tag descriptors) scoped to `account`
 * in both memory AND IndexedDB v2 (`GenomicsKeyStoreDB` -> `vault_capsules`, RSA-OAEP + AES-GCM wrapped
 * when account keypair exists) so private cohort salts survive across browser sessions and reloads.
 * Never mutates module-global `activeVaultAccount`.
 */
export function saveCohortBlindSaltPersistent(account, scopeId, salt, entries = []) {
  const norm = normalizeRequiredAccount(account, "saveCohortBlindSaltPersistent");
  if ((typeof scopeId !== "string" && typeof scopeId !== "number") || String(scopeId).trim().length === 0) {
    throw new Error("Valid non-empty scopeId is required for saveCohortBlindSaltPersistent.");
  }
  if (typeof salt !== "string" || salt.trim().length === 0) {
    throw new Error("Valid non-empty cohort salt string is required.");
  }
  const cleanScope = String(scopeId).trim();
  const cleanSalt = salt.trim();
  const cleanEntries = Array.isArray(entries)
    ? entries
        .filter((e) => e && typeof e.key === "string" && typeof e.value === "string")
        .map((e) => ({ key: e.key.trim(), value: e.value.trim() }))
    : [];
  const record = { scopeId: cleanScope, salt: cleanSalt, entries: cleanEntries };
  let acctMap = memCohortSaltStore.get(norm);
  if (!acctMap) {
    acctMap = new Map();
    memCohortSaltStore.set(norm, acctMap);
  }
  acctMap.set(cleanScope, record);
  void persistCohortSaltRecordToIdb(norm, cleanScope, record);
  return true;
}

/**
 * PRIV-03: Awaitable IndexedDB + memory persistence helper for cohort blind-tag search salts.
 * Never mutates module-global `activeVaultAccount`.
 */
export async function persistCohortBlindSaltAsync(account, scopeId, salt, entries = []) {
  const norm = normalizeRequiredAccount(account, "persistCohortBlindSaltAsync");
  if ((typeof scopeId !== "string" && typeof scopeId !== "number") || String(scopeId).trim().length === 0) {
    throw new Error("Valid non-empty scopeId is required for persistCohortBlindSaltAsync.");
  }
  if (typeof salt !== "string" || salt.trim().length === 0) {
    throw new Error("Valid non-empty cohort salt string is required.");
  }
  const cleanScope = String(scopeId).trim();
  const cleanSalt = salt.trim();
  const cleanEntries = Array.isArray(entries)
    ? entries
        .filter((e) => e && typeof e.key === "string" && typeof e.value === "string")
        .map((e) => ({ key: e.key.trim(), value: e.value.trim() }))
    : [];
  const record = { scopeId: cleanScope, salt: cleanSalt, entries: cleanEntries };
  let acctMap = memCohortSaltStore.get(norm);
  if (!acctMap) {
    acctMap = new Map();
    memCohortSaltStore.set(norm, acctMap);
  }
  acctMap.set(cleanScope, record);
  await persistCohortSaltRecordToIdb(norm, cleanScope, record, { failClosed: true });
  return true;
}

/**
 * PRIV-03: Load a persisted cohort blind-tag salt record from memory cache for `(account, scopeId)`, or null if absent.
 * Never mutates module-global `activeVaultAccount`.
 */
export function loadCohortBlindSaltPersistent(account, scopeId) {
  const norm = normalizeRequiredAccount(account, "loadCohortBlindSaltPersistent");
  if ((typeof scopeId !== "string" && typeof scopeId !== "number") || String(scopeId).trim().length === 0) {
    throw new Error("Valid non-empty scopeId is required for loadCohortBlindSaltPersistent.");
  }
  const acctMap = memCohortSaltStore.get(norm);
  if (!acctMap) return null;
  return acctMap.get(String(scopeId).trim()) || null;
}

/**
 * PRIV-03: Load all persisted cohort blind-tag salt records for `account` across IndexedDB v2 + memory,
 * unwrapping RSA-OAEP + AES-GCM records in RAM when present and hydrating the session cache.
 * Never mutates module-global `activeVaultAccount`.
 */
export async function getAllCohortBlindSaltsPersistent(account) {
  const norm = normalizeRequiredAccount(account, "getAllCohortBlindSaltsPersistent");
  const prefix = `${COHORT_SALT_SCOPE_PREFIX}${norm}:`;
  const rawIdbRows = [];
  const idbPresent =
    (typeof window !== "undefined" && Boolean(window.indexedDB)) ||
    typeof indexedDB !== "undefined";
  if (idbPresent) {
    try {
      const db = await openKeyDatabase();
      if (db) {
        try {
          await new Promise((resolve, reject) => {
            const tx = db.transaction("vault_capsules", "readonly");
            tx.onerror = () => reject(tx.error || new Error("IndexedDB cohort salt scan failed."));
            tx.onabort = () => reject(tx.error || new Error("IndexedDB cohort salt scan aborted."));
            const req = tx.objectStore("vault_capsules").openCursor();
            req.onsuccess = (e) => {
              const c = e.target.result;
              if (c) {
                if (typeof c.key === "string" && c.key.startsWith(prefix) && typeof c.value === "string") {
                  rawIdbRows.push({ scopeId: c.key.slice(prefix.length), rawValue: c.value });
                }
                c.continue();
              } else {
                resolve();
              }
            };
            req.onerror = () => reject(req.error);
          });
        } finally {
          try { if (typeof db.close === "function") db.close(); } catch { /* ignore */ }
        }
      }
    } catch {
      // Ignore restricted IDB read errors; fall back to memory store
    }
  }

  let acctMap = memCohortSaltStore.get(norm);
  if (rawIdbRows.length > 0) {
    const kp = await loadPersistentKeyPair(norm);
    for (const row of rawIdbRows) {
      try {
        const parsed = JSON.parse(row.rawValue);
        if (
          parsed?.format === "GENOCHAIN_IDB_COHORT_SALT_V2" &&
          kp?.privateKey &&
          typeof parsed.wrappedAesKeyHex === "string" &&
          typeof parsed.ivHex === "string" &&
          typeof parsed.ciphertextHex === "string"
        ) {
          assertStrongRsaPrivateKey(kp.privateKey);
          const unwrappedKeyBuf = await cryptoObj.subtle.decrypt(
            { name: "RSA-OAEP" },
            kp.privateKey,
            fromHex(parsed.wrappedAesKeyHex)
          );
          const rawAesBytes = new Uint8Array(unwrappedKeyBuf);
          let decRecord = null;
          try {
            const ephemeralKey = await cryptoObj.subtle.importKey(
              "raw",
              rawAesBytes,
              { name: "AES-GCM", length: 256 },
              false,
              ["decrypt"]
            );
            const decBuf = await cryptoObj.subtle.decrypt(
              {
                name: "AES-GCM",
                iv: fromHex(parsed.ivHex),
                additionalData: buildCohortSaltRecordAad(norm, row.scopeId),
              },
              ephemeralKey,
              fromHex(parsed.ciphertextHex)
            );
            const decBytes = new Uint8Array(decBuf);
            try {
              decRecord = JSON.parse(new TextDecoder().decode(decBytes));
            } finally {
              decBytes.fill(0);
            }
          } finally {
            rawAesBytes.fill(0);
          }
          if (decRecord && typeof decRecord.salt === "string" && decRecord.salt.trim()) {
            if (!acctMap) {
              acctMap = new Map();
              memCohortSaltStore.set(norm, acctMap);
            }
            if (!acctMap.has(row.scopeId)) {
              acctMap.set(row.scopeId, {
                scopeId: row.scopeId,
                salt: decRecord.salt.trim(),
                entries: Array.isArray(decRecord.entries) ? decRecord.entries : [],
              });
            }
          }
        } else if (parsed?.format === "GENOCHAIN_IDB_COHORT_SALT_V2" && kp?.privateKey && parsed.rsaEnvelope) {
          const unwrapped = await unwrapCohortSearchKeyEnvelope(parsed.rsaEnvelope, kp.privateKey);
          let restoredEntries = [];
          if (parsed.entriesIvHex && parsed.entriesCipherHex) {
            const entriesKey = await deriveCohortEntriesAesKey(unwrapped.cohortSalt, "decrypt");
            const decBuf = await cryptoObj.subtle.decrypt(
              { name: "AES-GCM", iv: fromHex(parsed.entriesIvHex) },
              entriesKey,
              fromHex(parsed.entriesCipherHex)
            );
            const decBytes = new Uint8Array(decBuf);
            try {
              const arr = JSON.parse(new TextDecoder().decode(decBytes));
              if (Array.isArray(arr)) restoredEntries = arr;
            } finally {
              decBytes.fill(0);
            }
          }
          if (!acctMap) {
            acctMap = new Map();
            memCohortSaltStore.set(norm, acctMap);
          }
          if (!acctMap.has(row.scopeId)) {
            acctMap.set(row.scopeId, {
              scopeId: row.scopeId,
              salt: unwrapped.cohortSalt,
              entries: restoredEntries,
            });
          }
        }
      } catch {
        // Ignore malformed or rotated-key IDB cohort record
      }
    }
  }

  return acctMap ? Array.from(acctMap.values()) : [];
}

/**
 * Check whether an account has confirmed an encrypted Sovereign Key Vault V2 backup
 * matching the current live owner-capsule fingerprint (or explicit expectedFingerprint) (CRY-02).
 * Never mutates module-global `activeVaultAccount`.
 */
export function hasConfirmedVaultBackup(account, expectedFingerprint = null) {
  if (typeof account !== "string" || account.trim().length === 0) {
    throw new Error("Valid non-empty account string is required for hasConfirmedVaultBackup.");
  }
  const norm = account.trim().toLowerCase();
  let storedMarker = "";
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      storedMarker = String(window.localStorage.getItem(`${VAULT_BACKUP_CONFIRMED_PREFIX}${norm}`) || "").trim();
    }
  } catch { /* ignore storage restrictions */ }
  if (!storedMarker) {
    storedMarker = memConfirmedBackupAccounts.get(norm) || "";
  }
  if (!storedMarker) return false;
  const targetFp =
    typeof expectedFingerprint === "string" && expectedFingerprint.trim().length > 0
      ? expectedFingerprint.trim()
      : computeOwnerVaultFingerprintSync(norm);
  if (targetFp && targetFp !== "vf1:empty") {
    return storedMarker === targetFp;
  }
  return storedMarker.length > 0;
}

/**
 * CRY-02: Authoritative async backup confirmation check that reads IndexedDB + RAM
 * via `computeOwnerVaultFingerprint(account)` so page reloads and multi-tab mints never
 * suffer RAM-vs-IndexedDB fingerprint desync (zero false positives or false alerts).
 * Never mutates module-global `activeVaultAccount`.
 */
export async function hasConfirmedVaultBackupAsync(account, expectedFingerprint = null) {
  if (typeof account !== "string" || account.trim().length === 0) {
    throw new Error("Valid non-empty account string is required for hasConfirmedVaultBackupAsync.");
  }
  const norm = account.trim().toLowerCase();
  const targetFp =
    typeof expectedFingerprint === "string" && expectedFingerprint.trim().length > 0
      ? expectedFingerprint.trim()
      : await computeOwnerVaultFingerprint(norm);
  return hasConfirmedVaultBackup(norm, targetFp);
}

/**
 * Record that an account has actually saved/confirmed a Sovereign Key Vault V2 backup
 * for a specific `vaultFingerprint` (CRY-02).
 * Stores ONLY a non-secret SHA-256 vault state fingerprint, zero secrets, and never mutates `activeVaultAccount`.
 */
export function markVaultBackupConfirmed(account, vaultFingerprint = null) {
  const norm = normalizeRequiredAccount(account, "markVaultBackupConfirmed");
  const marker =
    typeof vaultFingerprint === "string" && vaultFingerprint.trim().length > 0
      ? vaultFingerprint.trim()
      : computeOwnerVaultFingerprintSync(norm);
  memConfirmedBackupAccounts.set(norm, marker);
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.setItem(`${VAULT_BACKUP_CONFIRMED_PREFIX}${norm}`, marker);
    }
  } catch { /* ignore storage restrictions */ }
  return true;
}

function normalizeRequiredAccount(account, context = "vault operation") {
  if (typeof account !== "string" || account.trim().length === 0) {
    throw new Error(`Valid non-empty account string is required for ${context}.`);
  }
  return account.trim().toLowerCase();
}

function resolveScopeAccount(account, { mutateActive = true } = {}) {
  if (account !== null && account !== undefined) {
    if (typeof account !== "string" || account.trim().length === 0) {
      throw new Error("Invalid account scope: expected a non-empty string.");
    }
    const norm = account.trim().toLowerCase();
    if (mutateActive) {
      activeVaultAccount = norm;
    }
    return norm;
  }
  return activeVaultAccount || "global";
}

function makeScopedCidKey(rawCid, account, options = {}) {
  const scope = resolveScopeAccount(account, options);
  return `${scope}:${rawCid}`;
}

function normalizeVaultDataId(dataId) {
  if (dataId === null || dataId === undefined) return null;
  if (typeof dataId === "number") {
    if (Number.isSafeInteger(dataId) && dataId > 0) return String(dataId);
    throw new TypeError("Invalid vault dataId: expected a positive safe integer, bigint, numeric string, or null/undefined.");
  }
  if (typeof dataId === "bigint") {
    if (dataId > 0n) return dataId.toString();
    throw new TypeError("Invalid vault dataId: expected a positive safe integer, bigint, numeric string, or null/undefined.");
  }
  if (typeof dataId === "string") {
    const s = dataId.trim();
    if (/^\+?\d+$/.test(s)) {
      const n = BigInt(s);
      if (n > 0n) return n.toString();
    }
    throw new TypeError("Invalid vault dataId: expected a positive safe integer, bigint, numeric string, or null/undefined.");
  }
  throw new TypeError("Invalid vault dataId: expected a positive safe integer, bigint, numeric string, or null/undefined.");
}

function toSafeVaultDataIdValue(idStr) {
  if (/^\d+$/.test(idStr)) {
    const num = Number(idStr);
    if (Number.isSafeInteger(num) && num > 0) return num;
  }
  return idStr;
}

function formatBuyerItemKey(rawCid, dataId = null) {
  const cleanId = normalizeVaultDataId(dataId);
  return cleanId ? `id:${cleanId}:${rawCid}` : rawCid;
}

function parseBuyerItemKey(itemKey) {
  if (typeof itemKey === "string" && itemKey.startsWith("id:")) {
    const rest = itemKey.slice(3);
    const sep = rest.indexOf(":");
    if (sep > 0) {
      const idStr = rest.slice(0, sep);
      const rawCid = rest.slice(sep + 1);
      return { dataId: toSafeVaultDataIdValue(idStr), rawCid };
    }
  }
  return { dataId: null, rawCid: itemKey };
}

function makeScopedBuyerKey(rawCid, account, dataId = null, options = {}) {
  const scope = resolveScopeAccount(account, options);
  return `${BUYER_SCOPE_PREFIX}${scope}:${formatBuyerItemKey(rawCid, dataId)}`;
}

function buildSovereignVaultAad({
  format,
  account,
  kdf,
  domain = "",
  iterations = 0,
  saltHex = "",
  ivHex = "",
  capsuleCount = 0,
  ownerCapsuleCount = 0,
  buyerCapsuleCount = 0,
  createdAt = 0,
}) {
  return new TextEncoder().encode(
    JSON.stringify([
      "GENOCHAIN-VAULT-AAD-V1",
      String(format ?? ""),
      String(account ?? "").trim().toLowerCase(),
      String(kdf ?? ""),
      String(domain ?? ""),
      String(iterations ?? ""),
      String(saltHex ?? "").trim().toLowerCase(),
      String(ivHex ?? "").trim().toLowerCase(),
      String(capsuleCount ?? 0),
      String(ownerCapsuleCount ?? 0),
      String(buyerCapsuleCount ?? 0),
      String(createdAt ?? 0),
    ])
  );
}

function buildWalletBackupAad({
  version,
  account,
  domain = "",
  kdfSaltHex = "",
  nonExtractableAnchored = false,
  ivHex = "",
  createdAt = 0,
}) {
  return new TextEncoder().encode(
    JSON.stringify([
      "GENOCHAIN-WALLET-BACKUP-AAD-V1",
      String(version ?? ""),
      String(account ?? "").trim().toLowerCase(),
      String(domain ?? ""),
      String(kdfSaltHex ?? "").trim().toLowerCase(),
      nonExtractableAnchored ? "1" : "0",
      String(ivHex ?? "").trim().toLowerCase(),
      String(createdAt ?? 0),
    ])
  );
}

function openKeyDatabase() {
  const idbApi =
    typeof window !== "undefined"
      ? window.indexedDB
      : (typeof indexedDB !== "undefined" ? indexedDB : undefined);
  if (!idbApi) {
    if (typeof window !== "undefined") {
      return Promise.reject(
        new Error(
          "IndexedDB is unavailable in this browser environment; persistent non-extractable key storage is required (INVARIANT-09)."
        )
      );
    }
    return Promise.resolve(null);
  }
  return new Promise((resolve, reject) => {
    const req = idbApi.open("GenomicsKeyStoreDB", 2);
    req.onupgradeneeded = (e) => {
      const db = e.target.result;
      if (!db.objectStoreNames.contains("keypairs")) db.createObjectStore("keypairs");
      if (!db.objectStoreNames.contains("vault_capsules")) db.createObjectStore("vault_capsules");
    };
    req.onsuccess = () => {
      const db = req.result;
      if (db && typeof db.close === "function") {
        db.onversionchange = () => {
          try { db.close(); } catch { /* ignore */ }
        };
      }
      resolve(db);
    };
    req.onerror = () => reject(req.error);
  });
}

const IDB_UNAVAILABLE = Symbol("IDB_UNAVAILABLE");

function makeIdbAbortError(reason) {
  if (reason instanceof Error && reason.name === "AbortError") return reason;
  const err = new Error(typeof reason === "string" && reason ? reason : "IndexedDB transaction aborted.");
  err.name = "AbortError";
  return err;
}

async function withStore(name, mode, fn, options = {}) {
  const signal = options && typeof options === "object" ? (options.signal ?? null) : null;
  if (signal?.aborted) {
    throw makeIdbAbortError(signal.reason);
  }
  const db = await openKeyDatabase();
  if (signal?.aborted) {
    try {
      if (db && typeof db.close === "function") db.close();
    } catch { /* ignore */ }
    throw makeIdbAbortError(signal.reason);
  }
  if (!db) return options.unavailableSentinel !== undefined ? options.unavailableSentinel : null;
  const closeDb = () => {
    try {
      if (typeof db.close === "function") db.close();
    } catch { /* ignore */ }
  };
  return new Promise((resolve, reject) => {
    if (signal?.aborted) {
      closeDb();
      reject(makeIdbAbortError(signal.reason));
      return;
    }
    let tx;
    try {
      tx = db.transaction(name, mode);
    } catch (txErr) {
      closeDb();
      reject(txErr);
      return;
    }
    if (signal?.aborted) {
      try {
        if (typeof tx.abort === "function") tx.abort();
      } catch { /* ignore */ }
      closeDb();
      reject(makeIdbAbortError(signal.reason));
      return;
    }
    let settled = false;
    let reqResult;
    let abortRequested = false;
    let onAbort = null;
    const cleanupSignal = () => {
      if (signal && onAbort && typeof signal.removeEventListener === "function") {
        signal.removeEventListener("abort", onAbort);
      }
      onAbort = null;
    };
    const finishResolve = (val) => {
      if (!settled) {
        settled = true;
        cleanupSignal();
        closeDb();
        resolve(val);
      }
    };
    const fail = (err) => {
      if (!settled) {
        settled = true;
        cleanupSignal();
        closeDb();
        reject(err || new Error("IndexedDB transaction failed."));
      }
    };
    onAbort = () => {
      if (settled) return;
      abortRequested = true;
      if (typeof tx.abort === "function") {
        try {
          tx.abort();
        } catch (abortErr) {
          // W3C IndexedDB: abort() throws InvalidStateError once the transaction has already entered
          // the committing/finished state; allow it to settle cleanly without crashing the caller.
          if (abortErr?.name !== "InvalidStateError") {
            fail(abortErr);
          }
        }
      } else {
        fail(makeIdbAbortError(signal?.reason));
      }
    };
    if (signal && typeof signal.addEventListener === "function") {
      signal.addEventListener("abort", onAbort, { once: true });
    }
    tx.onerror = () => fail(tx.error);
    tx.onabort = () => {
      if (abortRequested) {
        fail(tx.error && tx.error.name === "AbortError" ? tx.error : makeIdbAbortError(signal?.reason));
      } else {
        fail(tx.error || new Error("IndexedDB transaction aborted."));
      }
    };
    let req;
    try {
      req = fn(tx.objectStore(name));
    } catch (syncErr) {
      fail(syncErr);
      return;
    }
    if (!req) {
      fail(new Error("IndexedDB operation returned no request."));
      return;
    }
    req.onerror = () => {
      if (abortRequested && (!req.error || req.error.name !== "AbortError")) {
        fail(makeIdbAbortError(signal?.reason));
      } else {
        fail(req.error);
      }
    };
    if (mode === "readwrite") {
      req.onsuccess = () => {
        reqResult = req.result;
        if (typeof IDBTransaction === "undefined" || !(tx instanceof IDBTransaction)) {
          finishResolve(reqResult !== undefined ? reqResult : true);
        }
      };
      tx.oncomplete = () => {
        finishResolve(reqResult !== undefined ? reqResult : true);
      };
    } else {
      req.onsuccess = () => {
        reqResult = req.result;
        if (typeof IDBTransaction === "undefined" || !(tx instanceof IDBTransaction)) {
          finishResolve(reqResult !== undefined ? reqResult : null);
        }
      };
      tx.oncomplete = () => {
        finishResolve(reqResult !== undefined ? reqResult : null);
      };
    }
  });
}

export async function saveOwnerCapsulePersistent(rawCid, capsule, account = null, _internalOpts = null) {
  if (typeof rawCid !== "string" || !rawCid.trim() || typeof capsule !== "string" || !capsule) return false;
  if (account !== null && account !== undefined && (typeof account !== "string" || account.trim().length === 0)) {
    return false;
  }
  let ownerAccount = account;
  let derivedFromUntrustedJson = false;
  if (!ownerAccount && typeof capsule === "string" && capsule.startsWith("{")) {
    try {
      const parsed = JSON.parse(capsule);
      if (parsed && typeof parsed.owner === "string" && parsed.owner.trim()) {
        ownerAccount = parsed.owner;
        derivedFromUntrustedJson = true;
      }
    } catch { /* ignore */ }
  }
  // S5-RES-05 / BOOST-V4-06: Untrusted JSON `owner` field NEVER hijacks activeVaultAccount (even when ""),
  // and activeVaultAccount updates strictly AFTER IndexedDB transaction commit succeeds.
  const shouldUpdateActive =
    !(_internalOpts && _internalOpts.preserveActiveAccount === true) &&
    !derivedFromUntrustedJson &&
    typeof account === "string" &&
    account.trim().length > 0;
  const scopedKey = makeScopedCidKey(rawCid, ownerAccount, { mutateActive: false });
  const res = await withStore("vault_capsules", "readwrite", (s) => s.put(capsule, scopedKey));
  memCapsuleStore.set(scopedKey, capsule);
  if (shouldUpdateActive) {
    activeVaultAccount = account.trim().toLowerCase();
  }
  return res !== null ? res : true;
}

export async function loadOwnerCapsulePersistent(rawCid, account = null) {
  if (typeof rawCid !== "string" || !rawCid.trim()) return null;
  if (account !== null && account !== undefined && (typeof account !== "string" || account.trim().length === 0)) {
    return null;
  }
  // Read path must NEVER mutate module-global activeVaultAccount
  const targetAccount =
    typeof account === "string" && account.trim().length > 0
      ? account.trim().toLowerCase()
      : (activeVaultAccount || "global");
  const scopedKey = `${targetAccount}:${rawCid}`;
  try {
    const idb = await withStore("vault_capsules", "readonly", (s) => s.get(scopedKey));
    if (typeof idb === "string" && idb.length > 0) return idb;
  } catch (e) { console.warn("IndexedDB capsule read error:", e); }
  if (memCapsuleStore.has(scopedKey)) return memCapsuleStore.get(scopedKey);

  // S5-RES-05: Owner-verified legacy `global:` / unscoped fallback matching sibling getAllOwnerCapsulesPersistent
  if (targetAccount !== "global") {
    const legacyKeys = [`global:${rawCid}`, rawCid];
    for (const legKey of legacyKeys) {
      let cand = null;
      try {
        const idbLeg = await withStore("vault_capsules", "readonly", (s) => s.get(legKey));
        if (typeof idbLeg === "string" && idbLeg.length > 0) cand = idbLeg;
      } catch (e) { console.warn("IndexedDB legacy capsule read error:", e); }
      if (!cand && memCapsuleStore.has(legKey)) cand = memCapsuleStore.get(legKey);
      if (typeof cand === "string" && cand.startsWith("{")) {
        try {
          const parsed = JSON.parse(cand);
          if (parsed && typeof parsed.owner === "string" && parsed.owner.trim().toLowerCase() === targetAccount) {
            return cand;
          }
        } catch { /* ignore */ }
      }
    }
  }
  return null;
}

export async function saveBuyerCapsulePersistent(rawCid, capsule, account = null, dataId = null, _internalOpts = null) {
  if (typeof rawCid !== "string" || !rawCid.trim() || typeof capsule !== "string" || !capsule) return false;
  if (account !== null && account !== undefined && (typeof account !== "string" || account.trim().length === 0)) {
    return false;
  }
  let buyerAccount = account;
  let derivedFromUntrustedJson = false;
  if (!buyerAccount && typeof capsule === "string" && capsule.startsWith("{")) {
    try {
      const parsed = JSON.parse(capsule);
      if (parsed && typeof parsed.recipient === "string" && parsed.recipient.trim()) {
        buyerAccount = parsed.recipient;
        derivedFromUntrustedJson = true;
      }
    } catch { /* ignore */ }
  }
  // S5-RES-05: Never allow untrusted JSON recipient to hijack activeVaultAccount, and mutate strictly AFTER commit.
  const shouldUpdateActive =
    !(_internalOpts && _internalOpts.preserveActiveAccount === true) &&
    !derivedFromUntrustedJson &&
    typeof account === "string" &&
    account.trim().length > 0;
  const scopedKey = makeScopedBuyerKey(rawCid, buyerAccount, dataId, { mutateActive: false });
  const res = await withStore("vault_capsules", "readwrite", (s) => s.put(capsule, scopedKey));
  memCapsuleStore.set(scopedKey, capsule);
  if (shouldUpdateActive) {
    activeVaultAccount = account.trim().toLowerCase();
  }
  return res !== null ? res : true;
}

export async function loadBuyerCapsulePersistent(rawCid, account = null, dataId = null) {
  if (typeof rawCid !== "string" || !rawCid.trim()) return null;
  if (account !== null && account !== undefined && (typeof account !== "string" || account.trim().length === 0)) {
    return null;
  }
  const targetAccount =
    typeof account === "string" && account.trim().length > 0
      ? account.trim().toLowerCase()
      : activeVaultAccount;
  if (!targetAccount) return null;

  const cleanId = normalizeVaultDataId(dataId);
  const candidateKeys = cleanId
    ? [
        `${BUYER_SCOPE_PREFIX}${targetAccount}:id:${cleanId}:${rawCid}`,
        `${BUYER_SCOPE_PREFIX}${targetAccount}:${rawCid}`,
      ]
    : [`${BUYER_SCOPE_PREFIX}${targetAccount}:${rawCid}`];

  for (const scopedKey of candidateKeys) {
    try {
      const idb = await withStore("vault_capsules", "readonly", (s) => s.get(scopedKey));
      if (typeof idb === "string" && idb.length > 0) return idb;
    } catch (e) { console.warn("IndexedDB buyer capsule read error:", e); }
    if (memCapsuleStore.has(scopedKey)) return memCapsuleStore.get(scopedKey);
  }
  return null;
}

export async function getAllBuyerCapsulesPersistent(account = null) {
  if (account !== null && account !== undefined && (typeof account !== "string" || account.trim().length === 0)) {
    return [];
  }
  const targetAccount =
    typeof account === "string" && account.trim().length > 0
      ? account.trim().toLowerCase()
      : activeVaultAccount;
  if (!targetAccount) return [];
  const scopePrefix = `${BUYER_SCOPE_PREFIX}${targetAccount}:`;
  // H-05: Strict key.startsWith(scopePrefix) isolation ONLY (zero foreign-account parsed.recipient fallback!)
  const matchesBuyer = (key) => typeof key === "string" && key.startsWith(scopePrefix);
  const stripBuyerScope = (key) => key.slice(scopePrefix.length);

  const capsuleMap = new Map();
  const db = await openKeyDatabase();
  if (db) {
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction("vault_capsules", "readonly");
        tx.onerror = () => reject(tx.error || new Error("IndexedDB buyer scan transaction failed."));
        tx.onabort = () => reject(tx.error || new Error("IndexedDB buyer scan transaction aborted."));
        const req = tx.objectStore("vault_capsules").openCursor();
        req.onsuccess = (e) => {
          const c = e.target.result;
          if (c) {
            if (matchesBuyer(c.key)) capsuleMap.set(stripBuyerScope(c.key), c.value);
            c.continue();
          } else resolve();
        };
        req.onerror = () => reject(req.error);
      });
    } catch (e) { console.warn("IndexedDB buyer scan warning:", e); }
    finally {
      try { if (typeof db.close === "function") db.close(); } catch { /* ignore */ }
    }
  }
  for (const [k, v] of memCapsuleStore.entries()) {
    if (matchesBuyer(k)) {
      const bareKey = stripBuyerScope(k);
      if (!capsuleMap.has(bareKey)) capsuleMap.set(bareKey, v);
    }
  }
  return Array.from(capsuleMap.entries()).map(([itemKey, capsule]) => {
    const { dataId, rawCid } = parseBuyerItemKey(itemKey);
    return dataId !== null ? { dataId, rawCid, capsule } : { rawCid, capsule };
  });
}

export async function getAllOwnerCapsulesPersistent(account = null) {
  if (account !== null && account !== undefined && (typeof account !== "string" || account.trim().length === 0)) {
    return [];
  }
  const targetAccount =
    typeof account === "string" && account.trim().length > 0
      ? account.trim().toLowerCase()
      : (activeVaultAccount || "global");
  const scopePrefix = `${targetAccount}:`;
  // H-05: Exact scopePrefix matches ALWAYS win; fallback ONLY on legacy 'global:' or colon-less keys
  // (NEVER foreign 0x...: keys, and legacy fallback can NEVER overwrite an exact scopePrefix entry!)
  const classifyOwnerKey = (key, capStr) => {
    if (
      typeof key !== "string" ||
      key.startsWith(BUYER_SCOPE_PREFIX) ||
      key.startsWith(COHORT_SALT_SCOPE_PREFIX) ||
      key.startsWith(CLINICAL_META_SCOPE_PREFIX)
    ) {
      return null;
    }
    if (key.startsWith(scopePrefix)) {
      return { kind: "exact", bareCid: key.slice(scopePrefix.length) };
    }
    if (targetAccount !== "global") {
      const isLegacyGlobal = key.startsWith("global:");
      const isLegacyUnscoped = !key.includes(":");
      if ((isLegacyGlobal || isLegacyUnscoped) && typeof capStr === "string" && capStr.startsWith("{")) {
        try {
          const parsed = JSON.parse(capStr);
          if (typeof parsed?.owner === "string" && `${parsed.owner.trim().toLowerCase()}:` === scopePrefix) {
            return {
              kind: "legacy",
              bareCid: isLegacyGlobal ? key.slice("global:".length) : key,
            };
          }
        } catch { /* ignore */ }
      }
    }
    return null;
  };

  const exactMap = new Map();
  const legacyMap = new Map();
  const recordEntry = (key, val) => {
    const info = classifyOwnerKey(key, val);
    if (!info || !info.bareCid) return;
    if (info.kind === "exact") {
      if (!exactMap.has(info.bareCid)) exactMap.set(info.bareCid, val);
    } else if (!legacyMap.has(info.bareCid)) {
      legacyMap.set(info.bareCid, val);
    }
  };

  const db = await openKeyDatabase();
  if (db) {
    try {
      await new Promise((resolve, reject) => {
        const tx = db.transaction("vault_capsules", "readonly");
        tx.onerror = () => reject(tx.error || new Error("IndexedDB scan transaction failed."));
        tx.onabort = () => reject(tx.error || new Error("IndexedDB scan transaction aborted."));
        const req = tx.objectStore("vault_capsules").openCursor();
        req.onsuccess = (e) => {
          const c = e.target.result;
          if (c) {
            recordEntry(c.key, c.value);
            c.continue();
          } else resolve();
        };
        req.onerror = () => reject(req.error);
      });
    } catch (e) { console.warn("IndexedDB scan warning:", e); }
    finally {
      try { if (typeof db.close === "function") db.close(); } catch { /* ignore */ }
    }
    // Hydrate exact IndexedDB owner capsules into memCapsuleStore (read-only cache sync; never mutates activeVaultAccount)
    for (const [bareCid, val] of exactMap.entries()) {
      const exactKey = `${scopePrefix}${bareCid}`;
      if (!memCapsuleStore.has(exactKey)) {
        memCapsuleStore.set(exactKey, val);
      }
    }
  }
  for (const [k, v] of memCapsuleStore.entries()) {
    recordEntry(k, v);
  }
  const mergedMap = new Map(exactMap);
  for (const [cid, val] of legacyMap.entries()) {
    if (!mergedMap.has(cid)) mergedMap.set(cid, val);
  }
  return Array.from(mergedMap.entries()).map(([rawCid, capsule]) => ({ rawCid, capsule }));
}

function assertValidWalletSignatureHex(sig) {
  if (typeof sig !== "string" || !/^0x[0-9a-fA-F]{130,}$/.test(sig.trim())) {
    throw new Error(
      "Invalid wallet signature returned by signer: expected >= 65-byte 0x-prefixed hex signature. Smart-contract (EIP-1271) or randomized MPC wallets MUST use passphrase PBKDF2 export instead of wallet-signature KDF."
    );
  }
  return sig.trim();
}

async function deriveVaultKey(
  usage,
  {
    signer,
    account,
    password,
    salt,
    iterations = DEFAULT_PBKDF2_ITERATIONS,
    domain = null,
    verifyDeterministicSignature = false,
  }
) {
  if (signer) {
    if (typeof signer.signMessage !== "function") {
      throw new Error("Valid EVM signer with signMessage() is required for wallet-signature vault KDF.");
    }
    if (!salt || salt.length !== 16 || typeof domain !== "string" || domain.trim().length === 0) {
      throw new Error("Corrupted backup: Wallet-signature v2 vault requires a 16-byte salt and domain binding.");
    }
    const saltHex = toHex(salt);
    const safeIters =
      Number.isInteger(iterations) && iterations >= LEGACY_PBKDF2_ITERATIONS && iterations <= MAX_PBKDF2_ITERATIONS
        ? iterations
        : WALLET_BACKUP_PBKDF2_ITERATIONS;
    const challenge = `GENOCHAIN_SOVEREIGN_KEY_VAULT_BACKUP:${account.toLowerCase()}:domain=${domain}:salt=${saltHex}:v2`;
    const sig = assertValidWalletSignatureHex(await signer.signMessage(challenge));
    if (verifyDeterministicSignature && usage === "encrypt") {
      const sig2 = assertValidWalletSignatureHex(await signer.signMessage(challenge));
      if (sig.toLowerCase() !== sig2.toLowerCase()) {
        throw new Error(
          "Non-deterministic wallet signature detected (e.g., EIP-1271 smart wallet or randomized MPC signer). Wallet-signature KDF would permanently lock this backup; export with a strong PBKDF2 passphrase instead."
        );
      }
    }
    const sigBytes = new TextEncoder().encode(sig);
    try {
      const baseKey = await cryptoObj.subtle.importKey("raw", sigBytes, "PBKDF2", false, ["deriveKey"]);
      return await cryptoObj.subtle.deriveKey(
        { name: "PBKDF2", salt, iterations: safeIters, hash: "SHA-256" },
        baseKey,
        { name: "AES-GCM", length: 256 },
        false,
        [usage]
      );
    } finally {
      sigBytes.fill(0);
    }
  }
  if (password) {
    const normalizedPassword = String(password).normalize("NFC");
    const safeIters =
      Number.isInteger(iterations) && iterations >= LEGACY_PBKDF2_ITERATIONS && iterations <= MAX_PBKDF2_ITERATIONS
        ? iterations
        : DEFAULT_PBKDF2_ITERATIONS;
    const passBytes = new TextEncoder().encode(normalizedPassword);
    try {
      const passKey = await cryptoObj.subtle.importKey("raw", passBytes, "PBKDF2", false, ["deriveKey"]);
      return await cryptoObj.subtle.deriveKey({ name: "PBKDF2", salt, iterations: safeIters, hash: "SHA-256" }, passKey, { name: "AES-GCM", length: 256 }, false, [usage]);
    } finally {
      passBytes.fill(0);
    }
  }
  throw new Error("Signer or password required for secure vault operation.");
}

async function buildPortableRecords(normAccount, capsules, explicitKeyPair = null) {
  const kp = explicitKeyPair || (await loadPersistentKeyPair(normAccount));
  if (!kp || !kp.privateKey || !Array.isArray(capsules)) return [];
  const portable = [];
  for (const item of capsules) {
    if (!item || !item.rawCid || !item.capsule) continue;
    try {
      const { keyHex, summaryKeyHex } = await decryptKeyCapsule(item.capsule, kp.privateKey);
      if (keyHex && keyHex.length === 64) {
        let owner = normAccount;
        try {
          const parsed = typeof item.capsule === "string" ? JSON.parse(item.capsule) : item.capsule;
          if (typeof parsed?.owner === "string" && parsed.owner.trim()) owner = parsed.owner.trim();
        } catch { /* ignore */ }
        const cleanId = normalizeVaultDataId(item.dataId);
        portable.push({
          ...(cleanId ? { dataId: toSafeVaultDataIdValue(cleanId) } : {}),
          rawCid: item.rawCid,
          keyHex,
          ...(summaryKeyHex && summaryKeyHex.length === 64 ? { summaryKeyHex } : {}),
          ...(isValidClinicalMetaEnvelope(item.encryptedClinicalMeta)
            ? { encryptedClinicalMeta: item.encryptedClinicalMeta }
            : {}),
          owner
        });
      }
    } catch {
      // Non-standard or pre-wrapped foreign capsule; keep raw capsule record
    }
  }
  return portable;
}

async function restoreCapsuleCollection(
  normAccount,
  capsules,
  portableRecords,
  activePair,
  saveFn
) {
  let keyRotated = false;
  const portableMap = new Map();
  if (Array.isArray(portableRecords)) {
    for (const rec of portableRecords) {
      if (rec && rec.rawCid && typeof rec.keyHex === "string" && /^[0-9a-fA-F]{64}$/.test(rec.keyHex)) {
        const cleanId = normalizeVaultDataId(rec.dataId);
        const mapKey = formatBuyerItemKey(rec.rawCid, cleanId);
        portableMap.set(mapKey, {
          dataId: cleanId ? (toSafeVaultDataIdValue(cleanId)) : null,
          rawCid: rec.rawCid,
          keyHex: rec.keyHex,
          summaryKeyHex: typeof rec.summaryKeyHex === "string" && /^[0-9a-fA-F]{64}$/.test(rec.summaryKeyHex) ? rec.summaryKeyHex : null,
          encryptedClinicalMeta: isValidClinicalMetaEnvelope(rec.encryptedClinicalMeta) ? rec.encryptedClinicalMeta : null,
          owner: typeof rec.owner === "string" && rec.owner ? rec.owner : normAccount
        });
      }
    }
  }

  const restoredCids = [];
  const seen = new Set();
  if (Array.isArray(capsules)) {
    for (const item of capsules) {
      if (!item || !item.rawCid || !item.capsule) continue;
      const cleanId = normalizeVaultDataId(item.dataId);
      const itemKey = formatBuyerItemKey(item.rawCid, cleanId);
      let capsuleToStore = item.capsule;
      // Only fall back to legacy unscoped rawCid key when item has no composite dataId (prevents cross-dataId key mixing)
      const portableRec = portableMap.get(itemKey) || (!cleanId ? portableMap.get(item.rawCid) : undefined);
      if (activePair && activePair.privateKey && activePair.publicKey && portableRec) {
        let localValid = false;
        try {
          await decryptKeyCapsule(item.capsule, activePair.privateKey);
          localValid = true;
        } catch {
          localValid = false;
        }
        if (!localValid) {
          capsuleToStore = await packageKeyCapsule(
            portableRec.keyHex,
            activePair.publicKey,
            normAccount,
            portableRec.owner || normAccount,
            portableRec.summaryKeyHex ? { summaryKeyHex: portableRec.summaryKeyHex } : null
          );
          keyRotated = true;
        }
      }
      await saveFn(item.rawCid, capsuleToStore, normAccount, cleanId);
      const clinicalMetaEnv =
        (isValidClinicalMetaEnvelope(item.encryptedClinicalMeta) && item.encryptedClinicalMeta) ||
        (isValidClinicalMetaEnvelope(portableRec?.encryptedClinicalMeta) && portableRec.encryptedClinicalMeta) ||
        null;
      if (clinicalMetaEnv) {
        try {
          await saveOwnerClinicalMetaSnapshotPersistent(item.rawCid, clinicalMetaEnv, normAccount);
        } catch { /* ignore best-effort snapshot restore */ }
      }
      restoredCids.push(item.rawCid);
      seen.add(itemKey);
    }
  }
  if (activePair && activePair.publicKey) {
    for (const [mapKey, rec] of portableMap.entries()) {
      if (!seen.has(mapKey)) {
        const rewrapped = await packageKeyCapsule(
          rec.keyHex,
          activePair.publicKey,
          normAccount,
          rec.owner || normAccount,
          rec.summaryKeyHex ? { summaryKeyHex: rec.summaryKeyHex } : null
        );
        await saveFn(rec.rawCid, rewrapped, normAccount, rec.dataId);
        if (isValidClinicalMetaEnvelope(rec.encryptedClinicalMeta)) {
          try {
            await saveOwnerClinicalMetaSnapshotPersistent(rec.rawCid, rec.encryptedClinicalMeta, normAccount);
          } catch { /* ignore best-effort snapshot restore */ }
        }
        restoredCids.push(rec.rawCid);
        keyRotated = true;
      }
    }
  }
  portableMap.clear();
  return { restoredCids, keyRotated };
}

async function restoreCapsulesAcrossDevices(
  normAccount,
  capsules,
  portableRecords,
  targetKeyPair,
  buyerCapsules = [],
  portableBuyerRecords = [],
  { preserveActiveAccount = true } = {}
) {
  let activePair = targetKeyPair || (await loadPersistentKeyPair(normAccount));
  let keyRotated = false;
  const hasPortable =
    (Array.isArray(portableRecords) && portableRecords.length > 0) ||
    (Array.isArray(portableBuyerRecords) && portableBuyerRecords.length > 0);
  if (!activePair && hasPortable) {
    activePair = await generateAsymmetricKeyPair(false);
    await savePersistentKeyPair(normAccount, activePair, { preserveActiveAccount });
    keyRotated = true;
  }

  const ownerRes = await restoreCapsuleCollection(
    normAccount,
    capsules,
    portableRecords,
    activePair,
    (cid, cap, acct) => saveOwnerCapsulePersistent(cid, cap, acct, { preserveActiveAccount })
  );
  const buyerRes = await restoreCapsuleCollection(
    normAccount,
    buyerCapsules,
    portableBuyerRecords,
    activePair,
    (cid, cap, acct, dId) => saveBuyerCapsulePersistent(cid, cap, acct, dId, { preserveActiveAccount })
  );

  return {
    restoredCids: ownerRes.restoredCids,
    restoredBuyerCids: buyerRes.restoredCids,
    keyRotated: keyRotated || ownerRes.keyRotated || buyerRes.keyRotated
  };
}

/**
 * Export encrypted Sovereign Key Vault (`GENOCHAIN-ENCRYPTED-KEY-VAULT-v2`).
 * - Enforces minimum passphrase strength (>= 12 chars, complexity check) when using PBKDF2.
 * - Binds outer envelope metadata (format, account, kdf, domain, iterations, saltHex, ivHex,
 *   capsule counts, createdAt) via AES-256-GCM AAD (`aadVersion: 1`).
 * - NEVER mutates module-global `activeVaultAccount` (F42 sibling sweep).
 * - Caveat (F32): `wallet-signature` KDF requires a deterministic RFC 6979 EOA signer;
 *   smart-contract (EIP-1271) and randomized MPC wallets MUST export with a PBKDF2 passphrase.
 */
export async function exportSovereignKeyVault(params = {}) {
  if (!params || typeof params !== "object") {
    throw new Error("Options object with account is required to export key vault.");
  }
  const {
    signer = null,
    account,
    password = null,
    extraBuyerCapsules = [],
    verifyDeterministicSignature = false,
    includeMeta = false,
  } = params;
  const normAccount = normalizeRequiredAccount(account, "exportSovereignKeyVault");
  const passwordProvided = password !== null && password !== undefined;
  if (passwordProvided && typeof password !== "string") {
    throw new Error("Invalid vault passphrase: expected string.");
  }
  const normalizedPassword = passwordProvided ? validateVaultPassphrase(password) : null;
  const kdfType = passwordProvided ? "pbkdf2" : (signer ? "wallet-signature" : null);
  if (!kdfType) throw new Error("Signer or password required for secure vault export.");
  const rawOwnerCapsules = await getAllOwnerCapsulesPersistent(normAccount);
  const clinicalMetaMap = await getAllOwnerClinicalMetaSnapshotsPersistent(normAccount);
  const capsules = rawOwnerCapsules.map((item) => {
    const metaEnv = clinicalMetaMap.get(item.rawCid) || null;
    return metaEnv ? { ...item, encryptedClinicalMeta: metaEnv } : item;
  });
  const vaultFingerprint = computeVaultFingerprintFromCapsules(capsules);
  const storedBuyers = await getAllBuyerCapsulesPersistent(normAccount);
  const buyerMap = new Map(
    storedBuyers.map((item) => [formatBuyerItemKey(item.rawCid, item.dataId), item])
  );
  if (Array.isArray(extraBuyerCapsules)) {
    for (const item of extraBuyerCapsules) {
      if (item && typeof item.rawCid === "string" && item.rawCid.trim() && typeof item.capsule === "string" && item.capsule) {
        const cleanCid = item.rawCid.trim();
        const cleanId = normalizeVaultDataId(item.dataId);
        const itemKey = formatBuyerItemKey(cleanCid, cleanId);
        if (!buyerMap.has(itemKey)) {
          buyerMap.set(
            itemKey,
            cleanId
              ? { dataId: toSafeVaultDataIdValue(cleanId), rawCid: cleanCid, capsule: item.capsule }
              : { rawCid: cleanCid, capsule: item.capsule }
          );
        }
      }
    }
  }
  const buyerCapsules = Array.from(buyerMap.values());
  const portableRecords = await buildPortableRecords(normAccount, capsules);
  const portableBuyerRecords = await buildPortableRecords(normAccount, buyerCapsules);
  const backupDomain = kdfType === "wallet-signature" ? resolveBackupDomain() : undefined;
  const createdAt = Date.now();
  const capsuleCount = capsules.length + buyerCapsules.length;
  const ownerCapsuleCount = capsules.length;
  const buyerCapsuleCount = buyerCapsules.length;
  const cohortSalts = await getAllCohortBlindSaltsPersistent(normAccount);
  const payloadBytes = new TextEncoder().encode(JSON.stringify({
    version: "GENOCHAIN-SOVEREIGN-VAULT-v2",
    account: normAccount,
    ...(backupDomain ? { domain: backupDomain } : {}),
    capsuleCount,
    ownerCapsuleCount,
    buyerCapsuleCount,
    capsules,
    portableRecords,
    buyerCapsules,
    portableBuyerRecords,
    ...(cohortSalts.length > 0 ? { cohortSalts } : {}),
    exportedAt: createdAt
  }));
  const salt = cryptoObj.getRandomValues(new Uint8Array(16));
  const iterations = kdfType === "pbkdf2" ? DEFAULT_PBKDF2_ITERATIONS : WALLET_BACKUP_PBKDF2_ITERATIONS;
  const saltHex = toHex(salt);
  let encBuffer;
  const iv = cryptoObj.getRandomValues(new Uint8Array(12));
  const ivHex = toHex(iv);
  const aad = buildSovereignVaultAad({
    format: "GENOCHAIN-ENCRYPTED-KEY-VAULT-v2",
    account: normAccount,
    kdf: kdfType,
    domain: backupDomain || "",
    iterations,
    saltHex,
    ivHex,
    capsuleCount,
    ownerCapsuleCount,
    buyerCapsuleCount,
    createdAt,
  });
  try {
    const encKey = await deriveVaultKey("encrypt", {
      signer: kdfType === "wallet-signature" ? signer : null,
      account: normAccount,
      password: kdfType === "pbkdf2" ? normalizedPassword : null,
      salt,
      iterations,
      domain: backupDomain || null,
      verifyDeterministicSignature: Boolean(verifyDeterministicSignature),
    });
    encBuffer = await cryptoObj.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      encKey,
      payloadBytes
    );
  } finally {
    payloadBytes.fill(0);
  }
  const exportedPayload = JSON.stringify({
    format: "GENOCHAIN-ENCRYPTED-KEY-VAULT-v2",
    aadVersion: 1,
    account: normAccount,
    kdf: kdfType,
    ...(backupDomain ? { domain: backupDomain } : {}),
    ...(iterations ? { iterations } : {}),
    saltHex,
    ivHex,
    ciphertextHex: toHex(new Uint8Array(encBuffer)),
    capsuleCount,
    ownerCapsuleCount,
    buyerCapsuleCount,
    vaultFingerprint,
    createdAt,
    ...(kdfType === "wallet-signature"
      ? {
          kdfNotice:
            "Wallet-signature KDF requires deterministic RFC 6979 EOA signing; EIP-1271 smart wallets or randomized MPC signers must use PBKDF2 passphrase export.",
        }
      : {}),
  }, null, 2);
  // CRY-02: Do NOT auto-confirm backup before disk save completes! Callers confirm explicitly with `markVaultBackupConfirmed(account, vaultFingerprint)`.
  if (includeMeta === true) {
    return { payloadJson: exportedPayload, vaultFingerprint };
  }
  return exportedPayload;
}

export async function importSovereignKeyVault(params = {}) {
  if (!params || typeof params !== "object") {
    throw new Error("Options object with account and backupData is required to import key vault.");
  }
  const { signer = null, account, backupData, password = null } = params;
  const norm = normalizeRequiredAccount(account, "importSovereignKeyVault");
  let b;
  try { b = typeof backupData === "string" ? JSON.parse(backupData) : backupData; } catch { throw new Error("Malformed backup file: Invalid JSON syntax."); }
  if (!b || typeof b !== "object" || Array.isArray(b) || b.format !== "GENOCHAIN-ENCRYPTED-KEY-VAULT-v2") {
    throw new Error("Invalid backup format: Not a Genochain Sovereign Key Vault backup.");
  }
  if (!b.account || typeof b.account !== "string") throw new Error("Corrupted backup: Missing account identifier.");
  if (b.account.toLowerCase() !== norm) throw new Error(`Account mismatch: This backup belongs to ${b.account}, but active wallet is ${account}.`);
  if (!b.ivHex || typeof b.ivHex !== "string" || b.ivHex.length !== 24 || !/^[0-9a-fA-F]{24}$/.test(b.ivHex)) throw new Error("Corrupted backup: Invalid IV parameter.");
  if (!b.ciphertextHex || typeof b.ciphertextHex !== "string" || b.ciphertextHex.length < 32 || b.ciphertextHex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(b.ciphertextHex)) throw new Error("Corrupted backup: Invalid ciphertext payload.");
  let decKey;
  let expectedWalletDomain = null;
  let effectiveIterations = DEFAULT_PBKDF2_ITERATIONS;
  if (b.kdf === "wallet-signature") {
    if (!signer) throw new Error("Wallet signer required to restore signature-encrypted vault.");
    if (typeof b.saltHex !== "string" || !/^[0-9a-fA-F]{32}$/.test(b.saltHex)) {
      throw new Error("Corrupted backup: Missing or invalid wallet-signature v2 KDF salt parameter.");
    }
    if (typeof b.domain !== "string" || b.domain.trim().length === 0) {
      throw new Error("Corrupted backup: Missing or invalid wallet-signature v2 domain binding.");
    }
    const currentDomain = resolveBackupDomain();
    if (b.domain !== currentDomain) {
      throw new Error(`Backup domain mismatch: expected ${currentDomain}, got ${b.domain}.`);
    }
    let walletIters = WALLET_BACKUP_PBKDF2_ITERATIONS;
    if (b.iterations !== undefined) {
      if (
        !Number.isInteger(b.iterations) ||
        b.iterations < LEGACY_PBKDF2_ITERATIONS ||
        b.iterations > MAX_PBKDF2_ITERATIONS
      ) {
        throw new Error(
          `Invalid PBKDF2 iterations parameter: expected an integer between ${LEGACY_PBKDF2_ITERATIONS} and ${MAX_PBKDF2_ITERATIONS}.`
        );
      }
      walletIters = b.iterations;
    }
    effectiveIterations = walletIters;
    expectedWalletDomain = currentDomain;
    decKey = await deriveVaultKey("decrypt", {
      signer,
      account: b.account,
      salt: fromHex(b.saltHex),
      iterations: walletIters,
      domain: currentDomain
    });
  } else if (b.kdf === "pbkdf2") {
    if (!password || typeof password !== "string") throw new Error("Password required to restore PBKDF2-encrypted vault.");
    if (!b.saltHex || typeof b.saltHex !== "string" || b.saltHex.length < 16 || b.saltHex.length % 2 !== 0 || !/^[0-9a-fA-F]+$/.test(b.saltHex)) throw new Error("Corrupted backup: Invalid PBKDF2 salt parameter.");
    let pbkdf2Iterations = LEGACY_PBKDF2_ITERATIONS;
    if (b.iterations !== undefined) {
      if (
        !Number.isInteger(b.iterations) ||
        b.iterations < LEGACY_PBKDF2_ITERATIONS ||
        b.iterations > MAX_PBKDF2_ITERATIONS
      ) {
        throw new Error(
          `Invalid PBKDF2 iterations parameter: expected an integer between ${LEGACY_PBKDF2_ITERATIONS} and ${MAX_PBKDF2_ITERATIONS}.`
        );
      }
      pbkdf2Iterations = b.iterations;
    }
    effectiveIterations = pbkdf2Iterations;
    decKey = await deriveVaultKey("decrypt", { password, salt: fromHex(b.saltHex), iterations: pbkdf2Iterations });
  } else throw new Error(`Unsupported KDF algorithm: ${b.kdf}`);

  if (b.aadVersion !== undefined && b.aadVersion !== 1) {
    throw new Error(`Unsupported vault aadVersion: ${String(b.aadVersion)}.`);
  }
  const decryptParams =
    b.aadVersion === 1
      ? {
          name: "AES-GCM",
          iv: fromHex(b.ivHex),
          additionalData: buildSovereignVaultAad({
            format: b.format,
            account: b.account,
            kdf: b.kdf,
            domain: b.domain || "",
            iterations: b.iterations ?? effectiveIterations,
            saltHex: b.saltHex,
            ivHex: b.ivHex,
            capsuleCount: b.capsuleCount ?? 0,
            ownerCapsuleCount: b.ownerCapsuleCount ?? 0,
            buyerCapsuleCount: b.buyerCapsuleCount ?? 0,
            createdAt: b.createdAt ?? 0,
          }),
        }
      : { name: "AES-GCM", iv: fromHex(b.ivHex) };

  let decBuffer;
  try {
    decBuffer = await cryptoObj.subtle.decrypt(decryptParams, decKey, fromHex(b.ciphertextHex));
  } catch {
    throw new Error("Decryption failed: Incorrect password, tampered vault metadata, or signature challenge rejected (MAC check failed).");
  }
  const decView = new Uint8Array(decBuffer);
  let payload;
  try {
    payload = JSON.parse(new TextDecoder().decode(decView));
  } catch {
    throw new Error("Corrupted vault payload: Invalid decrypted structure.");
  } finally {
    decView.fill(0);
  }
  if (!payload || typeof payload !== "object") {
    throw new Error("Corrupted vault payload: Invalid decrypted structure.");
  }
  if (!payload.account || typeof payload.account !== "string" || payload.account.toLowerCase() !== norm) {
    throw new Error(`Account mismatch in decrypted vault payload: expected ${account}, got ${payload.account || "none"}.`);
  }
  if (expectedWalletDomain && (typeof payload.domain !== "string" || payload.domain !== expectedWalletDomain)) {
    throw new Error(`Backup domain mismatch in decrypted vault payload: expected ${expectedWalletDomain}, got ${payload.domain || "none"}.`);
  }
  const { restoredCids, restoredBuyerCids, keyRotated } = await restoreCapsulesAcrossDevices(
    norm,
    payload.capsules,
    payload.portableRecords,
    null,
    payload.buyerCapsules || [],
    payload.portableBuyerRecords || [],
    { preserveActiveAccount: true }
  );
  if (Array.isArray(payload.cohortSalts)) {
    for (const item of payload.cohortSalts) {
      if (item && item.scopeId && typeof item.salt === "string" && item.salt.trim()) {
        try {
          await persistCohortBlindSaltAsync(norm, item.scopeId, item.salt, item.entries || []);
        } catch {}
      }
    }
  }
  return {
    restoredCount: restoredCids.length + restoredBuyerCids.length,
    ownerRestoredCount: restoredCids.length,
    buyerRestoredCount: restoredBuyerCids.length,
    rawCids: restoredCids,
    buyerCids: restoredBuyerCids,
    restoredCohortSaltsCount: Array.isArray(payload.cohortSalts) ? payload.cohortSalts.length : 0,
    keyRotated,
    requiresPublicKeyReRegistration: keyRotated,
  };
}
export async function savePersistentKeyPair(account, keyPair, _internalOpts = null) {
  const norm = normalizeRequiredAccount(account, "savePersistentKeyPair");
  if (!keyPair || typeof keyPair !== "object" || !keyPair.publicKey || !keyPair.privateKey) {
    throw new Error("Valid asymmetric keyPair is required to persist key pair.");
  }
  // Use withStore() for full tx.oncomplete/tx.onabort durability; mutate activeVaultAccount & memKeyStore strictly AFTER commit.
  await withStore("keypairs", "readwrite", (s) => s.put(keyPair, norm));
  if (!(_internalOpts && _internalOpts.preserveActiveAccount === true)) {
    activeVaultAccount = norm;
  }
  memKeyStore.set(norm, keyPair);
  return true;
}
export async function loadPersistentKeyPair(account) {
  if (!account || typeof account !== "string" || !account.trim()) return null;
  const norm = account.trim().toLowerCase();
  // L-FE-01: Read path must NEVER mutate module-global activeVaultAccount.
  // P2-10: Only fall back to memKeyStore when IndexedDB is unavailable (openKeyDatabase() === null).
  const res = await withStore("keypairs", "readonly", (s) => s.get(norm), {
    unavailableSentinel: IDB_UNAVAILABLE,
  });
  if (res === IDB_UNAVAILABLE) {
    return memKeyStore.get(norm) || null;
  }
  if (res && typeof res === "object" && res.publicKey && res.privateKey) return res;
  return null;
}
async function deriveSigAesKeyLegacyV1(signer, account) {
  if (!signer || typeof signer.signMessage !== "function") {
    throw new Error("Valid EVM signer with signMessage() is required.");
  }
  const sig = await signer.signMessage(`GENOMICS_IDENTITY_KEY_BACKUP:${account.toLowerCase()}:v1`);
  const sigBytes = new TextEncoder().encode(sig);
  let hKeyView = null;
  try {
    const hKey = await cryptoObj.subtle.digest("SHA-256", sigBytes);
    hKeyView = new Uint8Array(hKey);
    return await cryptoObj.subtle.importKey("raw", hKeyView, { name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
  } finally {
    sigBytes.fill(0);
    if (hKeyView) hKeyView.fill(0);
  }
}
async function deriveSigAesKeyV2(signer, account, domain, kdfSaltHex, { verifyDeterministicSignature = false } = {}) {
  if (!signer || typeof signer.signMessage !== "function") {
    throw new Error("Valid EVM signer with signMessage() is required.");
  }
  const norm = account.toLowerCase();
  const challenge = `GENOMICS_IDENTITY_KEY_BACKUP:${norm}:domain=${domain}:salt=${kdfSaltHex}:v2`;
  const sig = assertValidWalletSignatureHex(await signer.signMessage(challenge));
  if (verifyDeterministicSignature) {
    const sig2 = assertValidWalletSignatureHex(await signer.signMessage(challenge));
    if (sig.toLowerCase() !== sig2.toLowerCase()) {
      throw new Error(
        "Non-deterministic wallet signature detected (e.g., EIP-1271 smart wallet or randomized MPC signer). Use PBKDF2 passphrase vault export instead."
      );
    }
  }
  const sigBytes = new TextEncoder().encode(sig);
  try {
    const baseKey = await cryptoObj.subtle.importKey("raw", sigBytes, "PBKDF2", false, ["deriveKey"]);
    return await cryptoObj.subtle.deriveKey(
      {
        name: "PBKDF2",
        salt: fromHex(kdfSaltHex),
        iterations: WALLET_BACKUP_PBKDF2_ITERATIONS,
        hash: "SHA-256",
      },
      baseKey,
      { name: "AES-GCM", length: 256 },
      false,
      ["encrypt", "decrypt"]
    );
  } finally {
    sigBytes.fill(0);
  }
}
/**
 * Create a wallet-signature encrypted backup (`GENO-WALLET-BACKUP-v2`) with AES-256-GCM AAD
 * over outer envelope metadata (`aadVersion: 1`). NEVER mutates module-global `activeVaultAccount`.
 * Caveat (F32): Requires a deterministic RFC 6979 EOA signer (`personal_sign`); EIP-1271 smart
 * wallets or randomized MPC signers should use passphrase-protected `exportSovereignKeyVault()`.
 */
export async function createWalletKeyBackup(signer, account, keyPair, extraBuyerCapsules = [], options = {}) {
  const norm = normalizeRequiredAccount(account, "createWalletKeyBackup");
  if (!keyPair || typeof keyPair !== "object" || !keyPair.publicKey || !keyPair.privateKey) {
    throw new Error("Valid asymmetric keyPair is required.");
  }
  assertStrongRsaPublicKey(keyPair.publicKey);
  assertStrongRsaPrivateKey(keyPair.privateKey);
  const pubJwk = await cryptoObj.subtle.exportKey("jwk", keyPair.publicKey);
  let privJwk = null;
  let nonExtractableAnchored = false;
  if (keyPair.privateKey.extractable) {
    privJwk = await cryptoObj.subtle.exportKey("jwk", keyPair.privateKey);
    if (!pubJwk?.n || !privJwk?.n || pubJwk.n !== privJwk.n || !pubJwk?.e || !privJwk?.e || pubJwk.e !== privJwk.e) {
      throw new Error("RSA keypair mismatch: public and private key modulus/exponent do not match.");
    }
  } else {
    if (!signer || typeof signer.getAddress !== "function" || typeof signer.signMessage !== "function") {
      throw new Error("INVARIANT-09 Enforcement: Private key is not extractable");
    }
    const signerAddr = String((await signer.getAddress()) || "").trim().toLowerCase();
    if (!signerAddr || signerAddr !== norm) {
      throw new Error(`Signer address mismatch: expected ${norm}, got ${signerAddr || "none"}.`);
    }
    nonExtractableAnchored = true;
    await savePersistentKeyPair(norm, keyPair, { preserveActiveAccount: true });
  }
  const domain = resolveBackupDomain();
  const kdfSaltHex = toHex(cryptoObj.getRandomValues(new Uint8Array(16)));
  const aesKey = await deriveSigAesKeyV2(signer, norm, domain, kdfSaltHex, {
    verifyDeterministicSignature: Boolean(options?.verifyDeterministicSignature),
  });
  const rawOwnerCapsules = await getAllOwnerCapsulesPersistent(norm);
  const clinicalMetaMap = await getAllOwnerClinicalMetaSnapshotsPersistent(norm);
  const capsules = rawOwnerCapsules.map((item) => {
    const metaEnv = clinicalMetaMap.get(item.rawCid) || null;
    return metaEnv ? { ...item, encryptedClinicalMeta: metaEnv } : item;
  });
  const storedBuyers = await getAllBuyerCapsulesPersistent(norm);
  const buyerMap = new Map(
    storedBuyers.map((item) => [formatBuyerItemKey(item.rawCid, item.dataId), item])
  );
  if (Array.isArray(extraBuyerCapsules)) {
    for (const item of extraBuyerCapsules) {
      if (item && typeof item.rawCid === "string" && item.rawCid.trim() && typeof item.capsule === "string" && item.capsule) {
        const cleanCid = item.rawCid.trim();
        const cleanId = normalizeVaultDataId(item.dataId);
        const itemKey = formatBuyerItemKey(cleanCid, cleanId);
        if (!buyerMap.has(itemKey)) {
          buyerMap.set(
            itemKey,
            cleanId
              ? { dataId: toSafeVaultDataIdValue(cleanId), rawCid: cleanCid, capsule: item.capsule }
              : { rawCid: cleanCid, capsule: item.capsule }
          );
        }
      }
    }
  }
  const buyerCapsules = Array.from(buyerMap.values());
  const portableRecords = await buildPortableRecords(norm, capsules, keyPair);
  const portableBuyerRecords = await buildPortableRecords(norm, buyerCapsules, keyPair);
  const cohortSalts = await getAllCohortBlindSaltsPersistent(norm);
  const iv = cryptoObj.getRandomValues(new Uint8Array(12));
  const ivHex = toHex(iv);
  const createdAt = Date.now();
  const backupPlainBytes = new TextEncoder().encode(
    JSON.stringify({
      pubJwk,
      privJwk,
      nonExtractableAnchored,
      capsules,
      portableRecords,
      buyerCapsules,
      portableBuyerRecords,
      ...(cohortSalts.length > 0 ? { cohortSalts } : {}),
      account: norm,
      domain
    })
  );
  const aad = buildWalletBackupAad({
    version: "GENO-WALLET-BACKUP-v2",
    account: norm,
    domain,
    kdfSaltHex,
    nonExtractableAnchored,
    ivHex,
    createdAt,
  });
  let enc;
  try {
    enc = await cryptoObj.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: aad },
      aesKey,
      backupPlainBytes
    );
  } finally {
    backupPlainBytes.fill(0);
  }
  return JSON.stringify({
    version: "GENO-WALLET-BACKUP-v2",
    aadVersion: 1,
    account: norm,
    domain,
    kdfSaltHex,
    nonExtractableAnchored,
    ivHex,
    ciphertextHex: toHex(new Uint8Array(enc)),
    createdAt
  }, null, 2);
}
export async function restoreWalletKeyBackup(signer, account, backupData, options = {}) {
  if (typeof account !== "string" || !account.trim()) {
    throw new Error("Corrupted wallet backup envelope.");
  }
  let backup;
  try {
    backup = typeof backupData === "string" ? JSON.parse(backupData) : backupData;
  } catch {
    throw new Error("Corrupted wallet backup envelope.");
  }
  const norm = account.trim().toLowerCase();
  if (!backup || typeof backup !== "object" || Array.isArray(backup) || typeof backup.account !== "string") {
    throw new Error("Corrupted wallet backup envelope.");
  }
  if (backup.account.toLowerCase() !== norm) throw new Error("Backup does not match current wallet address.");
  if (
    typeof backup.ivHex !== "string" ||
    !/^[0-9a-fA-F]{24}$/.test(backup.ivHex) ||
    typeof backup.ciphertextHex !== "string" ||
    backup.ciphertextHex.length < 32 ||
    backup.ciphertextHex.length % 2 !== 0 ||
    !/^[0-9a-fA-F]+$/.test(backup.ciphertextHex)
  ) {
    throw new Error("Corrupted wallet backup envelope.");
  }
  if (backup.version !== "GENO-WALLET-BACKUP-v1" && backup.version !== "GENO-WALLET-BACKUP-v2") {
    throw new Error("Corrupted wallet backup envelope.");
  }
  const isV2 = backup.version === "GENO-WALLET-BACKUP-v2";
  if (!isV2) {
    // L-FE-02: Reject legacy unsalted/domain-free v1 wallet backups by default unless explicitly opted in
    if (!options || options.allowLegacyV1 !== true) {
      throw new Error(
        "Legacy GENO-WALLET-BACKUP-v1 backups are disabled by default (unsalted/no domain binding). Re-export as v2 or explicitly pass { allowLegacyV1: true }."
      );
    }
    if (backup.kdfSaltHex !== undefined || backup.domain !== undefined) {
      throw new Error("Corrupted wallet backup envelope.");
    }
  }
  let aesKey;
  let expectedDomain = null;
  if (isV2) {
    if (typeof backup.kdfSaltHex !== "string" || !/^[0-9a-fA-F]{32}$/.test(backup.kdfSaltHex)) {
      throw new Error("Corrupted wallet backup envelope.");
    }
    if (typeof backup.domain !== "string" || backup.domain.trim().length === 0) {
      throw new Error("Corrupted wallet backup envelope.");
    }
    const currentDomain = resolveBackupDomain();
    if (backup.domain !== currentDomain) {
      throw new Error(`Backup domain mismatch: backup is bound to ${backup.domain}, current origin is ${currentDomain}.`);
    }
    expectedDomain = currentDomain;
    aesKey = await deriveSigAesKeyV2(signer, norm, currentDomain, backup.kdfSaltHex);
  } else {
    aesKey = await deriveSigAesKeyLegacyV1(signer, norm);
  }
  if (isV2 && backup.aadVersion !== undefined && backup.aadVersion !== 1) {
    throw new Error(`Unsupported wallet backup aadVersion: ${String(backup.aadVersion)}.`);
  }
  const decryptParams =
    isV2 && backup.aadVersion === 1
      ? {
          name: "AES-GCM",
          iv: fromHex(backup.ivHex),
          additionalData: buildWalletBackupAad({
            version: backup.version,
            account: backup.account,
            domain: backup.domain,
            kdfSaltHex: backup.kdfSaltHex,
            nonExtractableAnchored: Boolean(backup.nonExtractableAnchored),
            ivHex: backup.ivHex,
            createdAt: backup.createdAt ?? 0,
          }),
        }
      : { name: "AES-GCM", iv: fromHex(backup.ivHex) };
  const dec = await cryptoObj.subtle.decrypt(decryptParams, aesKey, fromHex(backup.ciphertextHex));
  const decView = new Uint8Array(dec);
  let parsed;
  try {
    parsed = JSON.parse(new TextDecoder().decode(decView));
  } catch {
    throw new Error("Corrupted wallet backup payload: Invalid decrypted JSON.");
  } finally {
    decView.fill(0);
  }
  if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
    throw new Error("Corrupted wallet backup payload: Expected decrypted JSON object.");
  }
  if (parsed.account && String(parsed.account).trim().toLowerCase() !== norm) {
    throw new Error("Account mismatch in decrypted wallet backup payload.");
  }
  if (expectedDomain && (typeof parsed.domain !== "string" || parsed.domain !== expectedDomain)) {
    throw new Error(`Backup domain mismatch in decrypted payload: expected ${expectedDomain}, got ${parsed.domain || "none"}.`);
  }
  const { pubJwk, privJwk, capsules, portableRecords, buyerCapsules, portableBuyerRecords } = parsed;
  if (!pubJwk || typeof pubJwk !== "object" || Array.isArray(pubJwk) || typeof pubJwk.n !== "string" || !pubJwk.n) {
    throw new Error("Corrupted wallet backup payload: Missing or invalid RSA public JWK.");
  }
  let publicKey = await importPublicKey(pubJwk);
  let privateKey = null;
  let keyRotated = false;
  if (privJwk !== undefined && privJwk !== null) {
    if (typeof privJwk !== "object" || Array.isArray(privJwk) || typeof privJwk.n !== "string" || !privJwk.n) {
      throw new Error("Corrupted wallet backup payload: Invalid RSA private JWK.");
    }
    if (privJwk.n !== pubJwk.n || (privJwk.e && pubJwk.e && privJwk.e !== pubJwk.e)) {
      throw new Error("RSA keypair mismatch in wallet backup: public and private key modulus/exponent do not match.");
    }
    privateKey = await importPrivateKey(privJwk);
  } else {
    const existing = await loadPersistentKeyPair(norm);
    if (existing && existing.privateKey) {
      privateKey = existing.privateKey;
      if (existing.publicKey) {
        publicKey = existing.publicKey;
        try {
          const existingPubJwk = await cryptoObj.subtle.exportKey("jwk", existing.publicKey);
          if (!existingPubJwk?.n || existingPubJwk.n !== pubJwk.n || !existingPubJwk?.e || !pubJwk?.e || existingPubJwk.e !== pubJwk.e) {
            keyRotated = true;
          }
        } catch {
          keyRotated = true;
        }
      } else {
        keyRotated = true;
      }
    } else {
      const freshPair = await generateAsymmetricKeyPair(false);
      publicKey = freshPair.publicKey;
      privateKey = freshPair.privateKey;
      keyRotated = true;
    }
  }
  if (privateKey) await savePersistentKeyPair(norm, { publicKey, privateKey }, { preserveActiveAccount: true });
  const { restoredCids, restoredBuyerCids, keyRotated: capsulesKeyRotated } = await restoreCapsulesAcrossDevices(
    norm,
    capsules,
    portableRecords,
    privateKey ? { publicKey, privateKey } : null,
    buyerCapsules || [],
    portableBuyerRecords || [],
    { preserveActiveAccount: true }
  );
  if (Array.isArray(parsed.cohortSalts)) {
    for (const item of parsed.cohortSalts) {
      if (item && item.scopeId && typeof item.salt === "string" && item.salt.trim()) {
        try {
          await persistCohortBlindSaltAsync(norm, item.scopeId, item.salt, item.entries || []);
        } catch {}
      }
    }
  }
  const effectiveKeyRotated = keyRotated || Boolean(capsulesKeyRotated);
  return {
    publicKey,
    privateKey,
    keyRotated: effectiveKeyRotated,
    requiresPublicKeyReRegistration: effectiveKeyRotated,
    restoredCount: restoredCids.length + restoredBuyerCids.length,
    ownerRestoredCount: restoredCids.length,
    buyerRestoredCount: restoredBuyerCids.length,
    restoredCohortSaltsCount: Array.isArray(parsed.cohortSalts) ? parsed.cohortSalts.length : 0,
    rawCids: restoredCids,
    buyerCids: restoredBuyerCids
  };
}