/**
 * @file pinata_client.js
 * @description Pinata Cloud REST API client for decentralized pinning.
 */

import {
  MAX_IPFS_CONTROL_JSON_BYTES,
  readResponseJsonBounded,
  isValidCanonicalIpfsCid,
  sanitizeNonPiiUploadFilename,
} from "./kubo_client.js";

/**
 * Retrieve configured Pinata JWT from runtime sessionStorage (browser) or server-side process.env.PINATA_JWT.
 * F46: Never reads build-time VITE_PINATA_JWT to prevent static inlining of bearer secrets into client bundles!
 * @returns {string|null}
 */
export function getPinataJwt() {
  if (typeof window !== "undefined") {
    if (window.sessionStorage) {
      const sessionSaved = window.sessionStorage.getItem("GENO_PINATA_JWT");
      if (sessionSaved && sessionSaved.trim().length > 0) return sessionSaved.trim();
    }
  }
  if (typeof process !== "undefined" && process.env?.PINATA_JWT) {
    return process.env.PINATA_JWT.trim();
  }
  return null;
}

/**
 * Persist Pinata JWT in storage
 * @param {string} token 
 */
export function setPinataJwt(token) {
  if (typeof window !== "undefined") {
    if (window.sessionStorage) {
      if (token) window.sessionStorage.setItem("GENO_PINATA_JWT", token);
      else window.sessionStorage.removeItem("GENO_PINATA_JWT");
    }
    if (window.localStorage) {
      window.localStorage.removeItem("GENO_PINATA_JWT");
    }
  }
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
        return { cid: json.IpfsHash.trim(), pinnedOn: "pinata-cloud" };
      }
    }
    console.warn(`Pinata API file upload failed (HTTP ${res.status}).`);
  } catch (err) {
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
