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
const memConfirmedBackupAccounts = new Set();
let activeVaultAccount = "";
export const DEFAULT_PBKDF2_ITERATIONS = 600_000;
export const MAX_PBKDF2_ITERATIONS = 2_000_000;
export const MIN_VAULT_PASSPHRASE_LENGTH = 12;
const LEGACY_PBKDF2_ITERATIONS = 100_000;
const WALLET_BACKUP_PBKDF2_ITERATIONS = 100_000;
const BUYER_SCOPE_PREFIX = "buyer:";
const COHORT_SALT_SCOPE_PREFIX = "cohort_salt:";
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
  memConfirmedBackupAccounts.clear();
  activeVaultAccount = "";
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
 * Check whether an account has completed an encrypted Sovereign Key Vault V2 backup (CRY-02).
 * Never mutates module-global `activeVaultAccount`.
 */
export function hasConfirmedVaultBackup(account) {
  if (typeof account !== "string" || account.trim().length === 0) {
    throw new Error("Valid non-empty account string is required for hasConfirmedVaultBackup.");
  }
  const norm = account.trim().toLowerCase();
  if (memConfirmedBackupAccounts.has(norm)) return true;
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      return window.localStorage.getItem(`${VAULT_BACKUP_CONFIRMED_PREFIX}${norm}`) === "1";
    }
  } catch { /* ignore storage restrictions */ }
  return false;
}

/**
 * Record that an account has exported/confirmed a Sovereign Key Vault V2 backup (CRY-02).
 * Stores ONLY a boolean marker (`"1"`), zero secrets, and never mutates `activeVaultAccount`.
 */
export function markVaultBackupConfirmed(account) {
  const norm = normalizeRequiredAccount(account, "markVaultBackupConfirmed");
  memConfirmedBackupAccounts.add(norm);
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      window.localStorage.setItem(`${VAULT_BACKUP_CONFIRMED_PREFIX}${norm}`, "1");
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

async function withStore(name, mode, fn, options = {}) {
  const db = await openKeyDatabase();
  if (!db) return options.unavailableSentinel !== undefined ? options.unavailableSentinel : null;
  const closeDb = () => {
    try {
      if (typeof db.close === "function") db.close();
    } catch { /* ignore */ }
  };
  return new Promise((resolve, reject) => {
    let tx;
    try {
      tx = db.transaction(name, mode);
    } catch (txErr) {
      closeDb();
      reject(txErr);
      return;
    }
    let settled = false;
    let reqResult;
    const finishResolve = (val) => {
      if (!settled) {
        settled = true;
        closeDb();
        resolve(val);
      }
    };
    const fail = (err) => {
      if (!settled) {
        settled = true;
        closeDb();
        reject(err || new Error("IndexedDB transaction failed."));
      }
    };
    tx.onerror = () => fail(tx.error);
    tx.onabort = () => fail(tx.error || new Error("IndexedDB transaction aborted."));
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
    req.onerror = () => fail(req.error);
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
      key.startsWith(COHORT_SALT_SCOPE_PREFIX)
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
  } = params;
  const normAccount = normalizeRequiredAccount(account, "exportSovereignKeyVault");
  const passwordProvided = password !== null && password !== undefined;
  if (passwordProvided && typeof password !== "string") {
    throw new Error("Invalid vault passphrase: expected string.");
  }
  const normalizedPassword = passwordProvided ? validateVaultPassphrase(password) : null;
  const kdfType = passwordProvided ? "pbkdf2" : (signer ? "wallet-signature" : null);
  if (!kdfType) throw new Error("Signer or password required for secure vault export.");
  const capsules = await getAllOwnerCapsulesPersistent(normAccount);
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
    createdAt,
    ...(kdfType === "wallet-signature"
      ? {
          kdfNotice:
            "Wallet-signature KDF requires deterministic RFC 6979 EOA signing; EIP-1271 smart wallets or randomized MPC signers must use PBKDF2 passphrase export.",
        }
      : {}),
  }, null, 2);
  markVaultBackupConfirmed(normAccount);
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
  const capsules = await getAllOwnerCapsulesPersistent(norm);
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