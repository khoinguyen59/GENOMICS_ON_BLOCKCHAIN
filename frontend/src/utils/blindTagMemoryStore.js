/**
 * @file blindTagMemoryStore.js
 * @description Volatile in-memory store for donor blind-tag trait entries during the active tab session (FE-03).
 *              Eliminates plaintext trait `{ key, value }` persistence in `window.sessionStorage` while purging
 *              any legacy `genochain_blind_tags_session_v1_*` entries.
 */

const DEFAULT_PUBLIC_COHORT_SALT = "GENOCHAIN_COHORT_SALT_V1";
const volatileBlindTagMapByWallet = new Map();

export function purgeLegacyBlindTagSessionStorage() {
  try {
    if (typeof window === "undefined" || !window.sessionStorage) return;
    const staleKeys = [];
    for (let i = 0; i < window.sessionStorage.length; i += 1) {
      const k = window.sessionStorage.key(i);
      if (k && k.startsWith("genochain_blind_tags_session_v1_")) {
        staleKeys.push(k);
      }
    }
    for (const k of staleKeys) {
      window.sessionStorage.removeItem(k);
    }
  } catch {}
}

function sanitizeBlindTagMap(mapObj) {
  if (!mapObj || typeof mapObj !== "object" || Array.isArray(mapObj)) return {};
  const sanitized = {};
  for (const [k, v] of Object.entries(mapObj)) {
    if (v && Array.isArray(v.entries)) {
      const cleanEntries = v.entries
        .filter((it) => it && typeof it.key === "string" && typeof it.value === "string")
        .map((it) => ({ key: it.key.trim(), value: it.value.trim() }))
        .filter((it) => it.key && it.value)
        .slice(0, 16);
      const cleanSalt = typeof v.salt === "string" ? v.salt.trim() : "";
      const customSaltUsed = Boolean(
        v.customSaltUsed || (cleanSalt && cleanSalt !== DEFAULT_PUBLIC_COHORT_SALT)
      );
      sanitized[String(k)] = {
        entries: cleanEntries,
        ...(cleanSalt ? { salt: cleanSalt } : {}),
        customSaltUsed
      };
    }
  }
  return sanitized;
}

export function loadBlindTagsFromMemory(addr) {
  purgeLegacyBlindTagSessionStorage();
  const norm = typeof addr === "string" ? addr.trim().toLowerCase() : "";
  if (!norm) return {};
  const existing = volatileBlindTagMapByWallet.get(norm);
  return existing ? sanitizeBlindTagMap(existing) : {};
}

export function saveBlindTagsToMemory(addr, mapObj) {
  purgeLegacyBlindTagSessionStorage();
  const norm = typeof addr === "string" ? addr.trim().toLowerCase() : "";
  if (!norm) return;
  volatileBlindTagMapByWallet.set(norm, sanitizeBlindTagMap(mapObj));
}

export function recordMintedBlindTagsInMemory(addr, dataId, { entries = [], salt = "", customSaltUsed = false } = {}) {
  purgeLegacyBlindTagSessionStorage();
  const norm = typeof addr === "string" ? addr.trim().toLowerCase() : "";
  const idNum = Number(dataId);
  if (!norm || !Number.isSafeInteger(idNum) || idNum <= 0) return;
  const current = loadBlindTagsFromMemory(norm);
  current[String(idNum)] = {
    entries: Array.isArray(entries) ? entries.slice(0, 16) : [],
    ...(salt ? { salt: String(salt).trim() } : {}),
    customSaltUsed: Boolean(customSaltUsed)
  };
  volatileBlindTagMapByWallet.set(norm, sanitizeBlindTagMap(current));
}

export function clearBlindTagsMemoryStore(addr = "") {
  purgeLegacyBlindTagSessionStorage();
  const norm = typeof addr === "string" ? addr.trim().toLowerCase() : "";
  if (norm) {
    volatileBlindTagMapByWallet.delete(norm);
  } else {
    volatileBlindTagMapByWallet.clear();
  }
}
