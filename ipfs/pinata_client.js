/**
 * @file pinata_client.js
 * @description Pinata Cloud REST API client for decentralized pinning.
 */

import {
  MAX_IPFS_CONTROL_JSON_BYTES,
  readResponseJsonBounded,
  isValidCanonicalIpfsCid,
  verifyUploadedCidMatchesBytes,
  sanitizeNonPiiUploadFilename,
} from "./kubo_client.js";

// IPFS-04: Personal user-supplied Pinata JWT and Dual-Mode flag live strictly in volatile module RAM
// (zero sessionStorage / localStorage persistence; page reload clears token cleanly).
let runtimeUserPinataJwt = null;
let pinataDualModeEnabled = false;

function purgeLegacyBrowserJwtStorage() {
  if (typeof window === "undefined") return;
  try {
    window.sessionStorage?.removeItem?.("GENO_PINATA_JWT");
  } catch {}
  try {
    window.localStorage?.removeItem?.("GENO_PINATA_JWT");
  } catch {}
}

/**
 * Retrieve configured Pinata JWT from volatile runtime RAM (browser/client) or server-side process.env.PINATA_JWT.
 * F46 & IPFS-04: Never reads build-time VITE_PINATA_JWT and never persists personal JWTs in sessionStorage/localStorage.
 * @returns {string|null}
 */
export function getPinataJwt() {
  purgeLegacyBrowserJwtStorage();
  if (typeof runtimeUserPinataJwt === "string" && runtimeUserPinataJwt.length > 0) {
    return runtimeUserPinataJwt;
  }
  if (typeof window === "undefined" && typeof process !== "undefined" && process.env?.PINATA_JWT) {
    return process.env.PINATA_JWT.trim();
  }
  return null;
}

/**
 * Store personal Pinata JWT strictly in volatile runtime RAM (cleared on page reload)
 * and purge any legacy Web Storage copies.
 * @param {string|null} token
 */
export function setPinataJwt(token) {
  purgeLegacyBrowserJwtStorage();
  const cleaned = typeof token === "string" ? token.trim() : "";
  runtimeUserPinataJwt = cleaned.length > 0 ? cleaned : null;
}

/**
 * IPFS-01 / IPFS-04: Explicitly opt in or out of symmetric 2-way Pinata Cloud Dual-Engine mode.
 * Disabled (`false`) by default so Local Private Kubo fails closed without leaking to Pinata Cloud.
 * @param {boolean} enabled
 */
export function setPinataDualMode(enabled) {
  pinataDualModeEnabled = Boolean(enabled);
}

/**
 * @returns {boolean}
 */
export function isPinataDualModeEnabled() {
  if (pinataDualModeEnabled) return true;
  if (typeof window === "undefined" && typeof process !== "undefined") {
    const raw = String(process.env?.GENO_ENABLE_PINATA_DUAL_MODE || "").trim().toLowerCase();
    return raw === "1" || raw === "true" || raw === "yes";
  }
  return false;
}

/**
 * Upload binary file bytes to Pinata Cloud
 * @param {Uint8Array} fileBytes 
 * @param {string} fileName 
 * @param {string} mimeType 
 * @param {string|null} [customJwt] 
 * @returns {Promise<{ cid: string, pinnedOn: string }|null>}
 */
export async function pinFileToPinata(fileBytes, fileName, mimeType, customJwt = null) {
  const rawJwt = customJwt || getPinataJwt();
  const jwt = typeof rawJwt === "string" ? rawJwt.trim().replace(/^Bearer\s+/i, "").trim() : "";
  if (!jwt || typeof fetch === "undefined") {
    return null;
  }
  try {
    const safeFileName = sanitizeNonPiiUploadFilename(fileName, "payload");
    const formData = new FormData();
    const blob = new Blob([fileBytes], { type: mimeType });
    formData.append("file", blob, safeFileName);

    const payloadSize = fileBytes?.byteLength ?? fileBytes?.length ?? 0;
    const isJsonPayload = mimeType === "application/json";
    const uploadTimeoutMs = isJsonPayload
      ? 15_000
      : Math.max(30_000, Math.min(300_000, 15_000 + Math.ceil((payloadSize || 0) / 65536) * 500));

    const res = await fetch("https://api.pinata.cloud/pinning/pinFileToIPFS", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${jwt}`,
      },
      body: formData,
      signal: AbortSignal.timeout(uploadTimeoutMs),
    });

    if (res.ok) {
      const json = await readResponseJsonBounded(res, MAX_IPFS_CONTROL_JSON_BYTES);
      if (json && typeof json.IpfsHash === "string" && isValidCanonicalIpfsCid(json.IpfsHash)) {
        const trimmedHash = json.IpfsHash.trim();
        const matchesBytes = await verifyUploadedCidMatchesBytes(trimmedHash, fileBytes);
        if (!matchesBytes) {
          const spoofErr = new Error(
            `Cryptographic tamper detected: Pinata API returned CID ${trimmedHash} that does not match locally computed multihash of uploaded payload.`
          );
          spoofErr.tampered = true;
          throw spoofErr;
        }
        return { cid: trimmedHash, pinnedOn: "pinata-cloud" };
      }
    }
    console.warn(`Pinata API file upload failed (HTTP ${res.status}).`);
  } catch (err) {
    if (err?.tampered) throw err;
    console.warn("Pinata API file upload warning:", err.message);
  }
  return null;
}

/**
 * Upload JSON document to Pinata Cloud using deterministic UTF-8 serialization
 * so the pinned IPFS bytes and CIDv0 match client-side SHA-256 metadataHash 100%.
 * @param {Object|string} jsonData 
 * @param {string} [name] 
 * @param {string|null} [customJwt] 
 * @returns {Promise<{ cid: string, pinnedOn: string }|null>}
 */
export async function pinJsonToPinata(jsonData, name = "metadata.json", customJwt = null) {
  const jwt = customJwt || getPinataJwt();
  if (!jwt || typeof fetch === "undefined") {
    return null;
  }
  const safeName = sanitizeNonPiiUploadFilename(name, "metadata", ".json");
  const canonicalJson = typeof jsonData === "string" ? jsonData : JSON.stringify(jsonData, null, 2);
  const jsonBytes = new TextEncoder().encode(canonicalJson);
  return await pinFileToPinata(jsonBytes, safeName, "application/json", jwt);
}
