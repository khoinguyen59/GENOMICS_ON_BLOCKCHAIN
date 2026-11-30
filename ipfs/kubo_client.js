/**
 * @file kubo_client.js
 * @description Local IPFS Kubo Daemon RPC Client (http://127.0.0.1:5001).
 */

import contractAddresses from "../frontend/src/contracts/contractAddresses.json" with { type: "json" };
import {
  computeIpfsCidV0,
  computeIpfsCidV1DagPbRawLeavesDigestHex,
  computeIpfsCidV1DagPbUnixFsLeavesDigestHex,
  computeRawDigestByMultihash,
  MULTIHASH_SHA2_256,
  MULTIHASH_SHA2_512,
  MULTIHASH_BLAKE2B_256,
} from "./multihash.js";

const COMPILE_TIME_NON_LOCAL =
  typeof __GENOCHAIN_NON_LOCAL_CHAIN__ !== "undefined" && __GENOCHAIN_NON_LOCAL_CHAIN__;
const DEFAULT_KUBO_RPC = COMPILE_TIME_NON_LOCAL ? "" : "http://127.0.0.1:5001";
const DEFAULT_KUBO_GATEWAY = COMPILE_TIME_NON_LOCAL ? "" : "http://127.0.0.1:8080";
const FORBIDDEN_URI_SCHEME_RE = /^(?:javascript|data|vbscript|file|blob|about):/i;
const BLOCKED_LOOPBACK_SERVICE_PORTS = new Set([
  "22",
  "23",
  "25",
  "110",
  "143",
  "445",
  "2375",
  "2376",
  "3306",
  "5432",
  "6379",
  "9200",
  "11211",
  "27017",
]);
const BLOCKED_METADATA_HOSTNAMES = new Set([
  "metadata.google.internal",
  "metadata.goog",
  "metadata.azure.internal",
  "instance-data",
  "100.100.100.200",
]);

function isBlockedSsrfHost(hostname) {
  const h = String(hostname || "")
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
  if (!h) return true;
  if (BLOCKED_METADATA_HOSTNAMES.has(h)) return true;
  // Unspecified IPv4 & link-local / cloud IMDS (0.0.0.0, 169.254.0.0/16, 100.100.100.200)
  const ipv4Match = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const octs = ipv4Match.slice(1).map(Number);
    if (octs.every((o) => o >= 0 && o <= 255)) {
      if (octs[0] === 0 && octs[1] === 0 && octs[2] === 0 && octs[3] === 0) return true;
      if (octs[0] === 169 && octs[1] === 254) return true;
      if (octs[0] === 100 && octs[1] === 100 && octs[2] === 100 && octs[3] === 200) return true;
    }
  }
  // BOOST-V5-L02 / NEW-W5-S5-01: Reuse canonical parseIpv6Hextets(h) to block unspecified (::),
  // IPv6 link-local (fe80::/10), AWS IPv6 IMDS (fd00:ec2::/32), and embedded IPv4 0.0.0.0,
  // 169.254.0.0/16 & 100.100.100.200 across IPv4-mapped, IPv4-compatible, SIIT, and NAT64 prefixes.
  const hextets = parseIpv6Hextets(h);
  if (hextets) {
    const [h0, h1, h2, h3, h4, h5, h6, h7] = hextets;
    const isZero = h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0 && h6 === 0 && h7 === 0;
    if (isZero) return true;
    if ((h0 & 0xffc0) === 0xfe80) return true;
    if (h0 === 0xfd00 && h1 === 0x0ec2) return true;
    const isV4Mapped = h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0xffff;
    const isV4Compat = h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0;
    const isSiit = h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0xffff && h5 === 0;
    const isNat64WellKnown = h0 === 0x0064 && h1 === 0xff9b && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0;
    const isNat64Local = h0 === 0x0064 && h1 === 0xff9b && h2 === 0x0001;
    if (isV4Mapped || isV4Compat || isSiit || isNat64WellKnown || isNat64Local) {
      const isEmbeddedZero = h6 === 0 && h7 === 0;
      const isEmbeddedLinkLocal = h6 === 0xa9fe; // 169.254.0.0/16
      const isEmbeddedAlibabaImds = h6 === 0x6464 && h7 === 0x64c8; // 100.100.100.200
      if (isEmbeddedZero || isEmbeddedLinkLocal || isEmbeddedAlibabaImds) return true;
    }
  }
  return false;
}

function isSchemelessLoopbackCandidate(stripped) {
  // Extract authority before first '/', '?', '#'
  const authority = stripped.split(/[/?#]/, 1)[0].trim().toLowerCase();
  if (!authority) return false;
  if (authority.startsWith("[")) {
    const closeIdx = authority.indexOf("]");
    const host = closeIdx > 0 ? authority.slice(0, closeIdx + 1) : authority;
    return host === "[::1]";
  }
  const hostOnly = authority.split(":", 1)[0].replace(/\.+$/, "");
  return hostOnly === "localhost" || /^127(?:\.\d{1,3}){3}$/.test(hostOnly);
}

/**
 * Normalize and validate a Kubo RPC or Gateway endpoint URL.
 * - Trims whitespace and strips trailing slashes
 * - Allows internal Vite relative proxy paths ("/ipfs-rpc", "/ipfs-gw")
 * - Prepends "http://" ONLY for schemeless loopback hosts ("localhost:5009", "127.0.0.1:8080")
 *   and defaults schemeless remote hosts to "https://" (F44 cleartext transport protection)
 * - Blocks SSRF cloud metadata / link-local IPs (169.254.169.254, fe80::/10, 0.0.0.0, ::),
 *   embedded URL credentials, non-http(s) schemes, and non-IPFS sensitive loopback service ports (e.g. 6379)
 * @param {string} raw
 * @param {string|null} [fallback=null]
 * @returns {string|null}
 */
export function normalizeKuboEndpoint(raw, fallback = null) {
  if (typeof raw !== "string") return fallback;
  const trimmed = raw.trim();
  if (!trimmed || /\s/.test(trimmed)) return fallback;

  const stripped = trimmed.replace(/\/+$/, "");
  if (stripped === "/ipfs-rpc" || stripped === "/ipfs-gw") {
    return stripped;
  }
  if (stripped.startsWith("/") || stripped.startsWith("\\")) {
    return fallback;
  }

  if (FORBIDDEN_URI_SCHEME_RE.test(stripped)) {
    return fallback;
  }

  let candidate;
  if (/^https?:\/\//i.test(stripped)) {
    candidate = stripped;
  } else if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(stripped)) {
    // Reject non-http(s) schemes such as ftp://, ws://, custom://
    return fallback;
  } else if (/^[a-zA-Z][a-zA-Z0-9+.-]*:(?!\d+(?:\/|$))/.test(stripped)) {
    // Reject scheme:opaque payloads that are not host:port
    return fallback;
  } else {
    const scheme = isSchemelessLoopbackCandidate(stripped) ? "http" : "https";
    candidate = `${scheme}://${stripped}`;
  }

  try {
    const parsed = new URL(candidate);
    if ((parsed.protocol !== "http:" && parsed.protocol !== "https:") || !parsed.hostname) {
      return fallback;
    }
    if (parsed.username || parsed.password) {
      return fallback;
    }
    if (isBlockedSsrfHost(parsed.hostname)) {
      return fallback;
    }
    if (isLoopbackHostname(parsed.hostname) && parsed.port && BLOCKED_LOOPBACK_SERVICE_PORTS.has(parsed.port)) {
      return fallback;
    }
    const cleanPath = parsed.pathname === "/" ? "" : parsed.pathname.replace(/\/+$/, "");
    return `${parsed.origin}${cleanPath}`;
  } catch {
    return fallback;
  }
}

/**
 * Detect whether the Vite build or runtime explicitly targets a non-localhost EVM chain (chainId !== 31337).
 * @returns {boolean}
 */
export function isNonLocalConfiguredChain() {
  if (typeof __GENOCHAIN_NON_LOCAL_CHAIN__ !== "undefined") {
    return Boolean(__GENOCHAIN_NON_LOCAL_CHAIN__);
  }
  try {
    if (typeof import.meta !== "undefined" && import.meta.env?.VITE_CHAIN_ID !== undefined) {
      const raw = String(import.meta.env.VITE_CHAIN_ID).trim();
      if (raw !== "") {
        const parsed = /^[1-9]\d*$/.test(raw) ? Number(raw) : NaN;
        if (Number.isSafeInteger(parsed) && parsed > 0) {
          return parsed !== 31337;
        }
        // Fail closed when VITE_CHAIN_ID is explicitly set to an invalid value
        return true;
      }
    }
  } catch (_) {}
  if (typeof process !== "undefined" && process.env?.VITE_CHAIN_ID !== undefined) {
    const raw = String(process.env.VITE_CHAIN_ID).trim();
    if (raw !== "") {
      const parsed = /^[1-9]\d*$/.test(raw) ? Number(raw) : NaN;
      if (Number.isSafeInteger(parsed) && parsed > 0) {
        return parsed !== 31337;
      }
      // Fail closed when VITE_CHAIN_ID is explicitly set to an invalid value
      return true;
    }
  }
  const bakedRaw = String(contractAddresses?.chainId ?? "").trim();
  const bakedChainId = /^[1-9]\d*$/.test(bakedRaw) ? Number(bakedRaw) : NaN;
  if (Number.isSafeInteger(bakedChainId) && bakedChainId > 0) {
    return bakedChainId !== 31337;
  }
  // C-03: Fail closed when chainId cannot be resolved instead of assuming localhost
  return true;
}

function parseIpv6Hextets(host) {
  if (!host || !host.includes(":")) return null;
  const dblIdx = host.indexOf("::");
  if (dblIdx !== -1 && host.indexOf("::", dblIdx + 2) !== -1) return null;
  const parseSegmentList = (segStr, allowEmbeddedV4) => {
    if (!segStr) return [];
    const tokens = segStr.split(":");
    const out = [];
    for (let i = 0; i < tokens.length; i += 1) {
      const tok = tokens[i];
      if (!tok) return null;
      if (allowEmbeddedV4 && i === tokens.length - 1 && tok.includes(".")) {
        const octs = tok.split(".");
        if (octs.length !== 4) return null;
        const nums = octs.map((o) => (/^\d{1,3}$/.test(o) ? Number(o) : -1));
        if (nums.some((n) => n < 0 || n > 255)) return null;
        out.push(((nums[0] << 8) | nums[1]) >>> 0, ((nums[2] << 8) | nums[3]) >>> 0);
      } else if (/^[0-9a-f]{1,4}$/i.test(tok)) {
        out.push(parseInt(tok, 16));
      } else {
        return null;
      }
    }
    return out;
  };
  if (dblIdx === -1) {
    const groups = parseSegmentList(host, true);
    return groups && groups.length === 8 ? groups : null;
  }
  const left = parseSegmentList(host.slice(0, dblIdx), false);
  const right = parseSegmentList(host.slice(dblIdx + 2), true);
  if (!left || !right || left.length + right.length >= 8) return null;
  const zeros = new Array(8 - left.length - right.length).fill(0);
  return [...left, ...zeros, ...right];
}

export function isLoopbackHostname(hostname) {
  const h = String(hostname || "")
    .trim()
    .toLowerCase()
    .replace(/^\[|\]$/g, "")
    .replace(/\.+$/, "");
  if (!h) return false;
  if (h === "localhost" || h.endsWith(".localhost")) return true;
  const ipv4Match = h.match(/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/);
  if (ipv4Match) {
    const octets = ipv4Match.slice(1).map(Number);
    if (octets.every((o) => o >= 0 && o <= 255)) {
      return octets[0] === 127 || (octets[0] === 0 && octets[1] === 0 && octets[2] === 0 && octets[3] === 0);
    }
  }
  const hextets = parseIpv6Hextets(h);
  if (hextets) {
    const [h0, h1, h2, h3, h4, h5, h6, h7] = hextets;
    const isZero = h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0 && h6 === 0 && h7 === 0;
    const isLoop1 = h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0 && h6 === 0 && h7 === 1;
    if (isZero || isLoop1) return true;
    const isV4LoopOrZero = (h6 >> 8) === 0x7f || (h6 === 0 && h7 === 0);
    const isV4Mapped = h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0xffff;
    const isV4Compat = h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0;
    const isSiit = h0 === 0 && h1 === 0 && h2 === 0 && h3 === 0 && h4 === 0xffff && h5 === 0;
    const isNat64WellKnown = h0 === 0x0064 && h1 === 0xff9b && h2 === 0 && h3 === 0 && h4 === 0 && h5 === 0;
    const isNat64Local = h0 === 0x0064 && h1 === 0xff9b && h2 === 0x0001;
    if ((isV4Mapped || isV4Compat || isSiit || isNat64WellKnown || isNat64Local) && isV4LoopOrZero) {
      return true;
    }
  }
  return false;
}

export function stripTrailingIpfsGatewaySuffix(url) {
  const s = String(url || "").trim().replace(/\/+$/, "");
  if (!s || s === "/ipfs-gw" || s === "/ipfs-rpc") return s;
  if (s.startsWith("/") || s.startsWith("\\")) return s;
  const withoutQueryOrHash = s.replace(/[?#].*$/, "").replace(/\/+$/, "");
  return withoutQueryOrHash.replace(/\/(?:v1\/)?ipfs$/i, "").replace(/\/+$/, "");
}

export function normalizeKuboGatewayEndpoint(raw, fallback = null) {
  const norm = normalizeKuboEndpoint(raw, null);
  if (!norm) return fallback;
  const stripped = stripTrailingIpfsGatewaySuffix(norm);
  return stripped || fallback;
}

export function isLocalRawKuboGateway(url) {
  if (typeof url !== "string") return false;
  const trimmed = url.trim().replace(/\/+$/, "");
  if (!trimmed) return false;
  if (trimmed === "/ipfs-gw") return true;
  const norm = normalizeKuboGatewayEndpoint(trimmed, null);
  if (!norm) return false;
  if (norm === "/ipfs-gw") return true;
  try {
    const parsed = new URL(norm);
    return (
      parsed.protocol === "http:" &&
      isLoopbackHostname(parsed.hostname) &&
      parsed.port === "8080" &&
      (parsed.pathname === "/" || parsed.pathname === "")
    );
  } catch {
    return false;
  }
}

function stripTrailingKuboApiV0(url) {
  return String(url || "").trim().replace(/\/+$/, "").replace(/\/api\/v0$/i, "");
}

export function isLocalRawKuboRpc(url) {
  const norm = stripTrailingKuboApiV0(url);
  if (norm === "/ipfs-rpc") return true;
  try {
    const parsed = new URL(norm);
    return (
      parsed.protocol === "http:" &&
      isLoopbackHostname(parsed.hostname) &&
      parsed.port === "5001" &&
      (parsed.pathname === "/" || parsed.pathname === "")
    );
  } catch {
    return false;
  }
}

/**
 * Return true when an explicit Private IPFS Gateway (distinct from raw local Kubo :8080 / /ipfs-gw)
 * is configured via customGateway, sessionStorage, VITE_KUBO_GATEWAY, or env vars.
 * @param {string|null} [customGateway=null]
 * @returns {boolean}
 */
export function isPrivateIpfsGatewayConfigured(customGateway = null) {
  const explicitGw =
    customGateway && String(customGateway).trim().length > 0
      ? normalizeKuboGatewayEndpoint(String(customGateway).trim(), null)
      : getExplicitKuboGatewayEndpoint();
  return Boolean(explicitGw && !isLocalRawKuboGateway(explicitGw));
}

/**
 * Return explicitly configured Kubo RPC endpoint (without defaulting to 127.0.0.1:5001).
 * @returns {string|null}
 */
export function getExplicitKuboRpcEndpoint() {
  if (typeof window !== "undefined" && window.sessionStorage) {
    const sessionSaved = window.sessionStorage.getItem("GENO_KUBO_RPC");
    const norm = normalizeKuboEndpoint(sessionSaved, null);
    if (norm) return norm;
  }
  try {
    if (typeof import.meta !== "undefined" && import.meta.env?.VITE_KUBO_RPC) {
      const norm = normalizeKuboEndpoint(import.meta.env.VITE_KUBO_RPC, null);
      if (norm) return norm;
    }
  } catch (_) {}
  if (typeof process !== "undefined" && process.env) {
    const envRpc = process.env.IPFS_RPC || process.env.KUBO_RPC;
    const norm = normalizeKuboEndpoint(envRpc, null);
    if (norm) return norm;
  }
  return null;
}

/**
 * Return explicitly configured Kubo / Private IPFS Gateway endpoint (without defaulting to 127.0.0.1:8080).
 * @returns {string|null}
 */
export function getExplicitKuboGatewayEndpoint() {
  if (typeof window !== "undefined" && window.sessionStorage) {
    const sessionSaved = window.sessionStorage.getItem("GENO_KUBO_GATEWAY");
    const norm = normalizeKuboGatewayEndpoint(sessionSaved, null);
    if (norm) return norm;
  }
  try {
    if (typeof import.meta !== "undefined" && import.meta.env?.VITE_KUBO_GATEWAY) {
      const norm = normalizeKuboGatewayEndpoint(import.meta.env.VITE_KUBO_GATEWAY, null);
      if (norm) return norm;
    }
  } catch (_) {}
  if (typeof process !== "undefined" && process.env) {
    const envGw = process.env.IPFS_GATEWAY || process.env.KUBO_GATEWAY;
    const norm = normalizeKuboGatewayEndpoint(envGw, null);
    if (norm) return norm;
  }
  return null;
}

/**
 * Retrieve configured IPFS Kubo RPC Endpoint.
 * Returns "" (never probes 127.0.0.1:5001) on non-31337 chains or when a non-local Private IPFS
 * Gateway is configured without an explicit Kubo RPC override.
 * @returns {string}
 */
export function getKuboRpcEndpoint() {
  const explicitRpc = getExplicitKuboRpcEndpoint();
  if (explicitRpc) return explicitRpc;
  if (isNonLocalConfiguredChain()) return "";
  const explicitGw = getExplicitKuboGatewayEndpoint();
  if (explicitGw && !isLocalRawKuboGateway(explicitGw)) return "";
  return DEFAULT_KUBO_RPC;
}

/**
 * Retrieve configured IPFS Kubo Gateway Endpoint
 * Reads from sessionStorage, import.meta.env, process.env with fallback to default port 8080
 * @returns {string}
 */
export function getKuboGatewayEndpoint() {
  const explicitGw = getExplicitKuboGatewayEndpoint();
  if (explicitGw) return explicitGw;
  if (isNonLocalConfiguredChain()) return "";
  return DEFAULT_KUBO_GATEWAY;
}

/**
 * Persist Kubo Gateway endpoint in storage
 * @param {string} endpoint 
 * @returns {string}
 */
export function setKuboGatewayEndpoint(endpoint) {
  const raw = typeof endpoint === "string" ? endpoint.trim() : "";
  if (!raw) {
    if (typeof window !== "undefined") {
      window.sessionStorage?.removeItem("GENO_KUBO_GATEWAY");
      window.localStorage?.removeItem("GENO_KUBO_GATEWAY");
    }
    return "";
  }
  const normalized = normalizeKuboGatewayEndpoint(raw, null);
  if (!normalized) {
    throw new Error("Invalid Kubo Gateway URL: expected an http:// or https:// endpoint.");
  }
  if (typeof window !== "undefined") {
    if (window.sessionStorage) {
      window.sessionStorage.setItem("GENO_KUBO_GATEWAY", normalized);
    }
    if (window.localStorage) {
      window.localStorage.removeItem("GENO_KUBO_GATEWAY");
    }
  }
  return normalized;
}

/**
 * Persist Kubo RPC endpoint in storage
 * @param {string} endpoint 
 * @returns {string}
 */
export function setKuboRpcEndpoint(endpoint) {
  const raw = typeof endpoint === "string" ? endpoint.trim() : "";
  if (!raw) {
    if (typeof window !== "undefined") {
      window.sessionStorage?.removeItem("GENO_KUBO_RPC");
      window.localStorage?.removeItem("GENO_KUBO_RPC");
    }
    return "";
  }
  const normalized = normalizeKuboEndpoint(raw, null);
  if (!normalized) {
    throw new Error("Invalid Kubo RPC URL: expected an http:// or https:// endpoint.");
  }
  if (typeof window !== "undefined") {
    if (window.sessionStorage) {
      window.sessionStorage.setItem("GENO_KUBO_RPC", normalized);
    }
    if (window.localStorage) {
      window.localStorage.removeItem("GENO_KUBO_RPC");
    }
  }
  return normalized;
}

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
const BASE58_MAP = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE58_ALPHABET.length; i++) {
  BASE58_MAP[BASE58_ALPHABET.charCodeAt(i)] = i;
}

function decodeBase58btc(str) {
  if (!str || typeof str !== "string") return null;
  let leadingZeros = 0;
  while (leadingZeros < str.length && str[leadingZeros] === "1") {
    leadingZeros++;
  }
  const size = Math.ceil((str.length * 733) / 1000) + 1;
  const b256 = new Uint8Array(size);
  let length = 0;
  for (let i = leadingZeros; i < str.length; i++) {
    const code = str.charCodeAt(i);
    if (code >= 128) return null;
    let carry = BASE58_MAP[code];
    if (carry < 0) return null;
    let j = 0;
    for (let k = size - 1; (carry !== 0 || j < length) && k >= 0; k--, j++) {
      carry += 58 * b256[k];
      b256[k] = carry & 0xff;
      carry >>= 8;
    }
    length = j;
  }
  let it = size - length;
  while (it < size && b256[it] === 0) it++;
  const out = new Uint8Array(leadingZeros + (size - it));
  out.set(b256.subarray(it), leadingZeros);
  return out;
}

function decodeBase32Rfc4648(str, uppercase = false) {
  if (!str || typeof str !== "string") return null;
  const outLen = Math.floor((str.length * 5) / 8);
  const out = new Uint8Array(outLen);
  let bits = 0;
  let value = 0;
  let idx = 0;
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    let v = -1;
    if (!uppercase && ch >= 97 && ch <= 122) v = ch - 97;
    else if (uppercase && ch >= 65 && ch <= 90) v = ch - 65;
    else if (ch >= 50 && ch <= 55) v = ch - 24;
    else return null;
    value = (value << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[idx++] = (value >>> bits) & 0xff;
      value &= (1 << bits) - 1;
    }
  }
  if (bits >= 5 || (bits > 0 && (value & ((1 << bits) - 1)) !== 0)) return null;
  return out;
}

function readUnsignedVarint(bytes, offset) {
  if (!(bytes instanceof Uint8Array) || !Number.isInteger(offset) || offset < 0 || offset >= bytes.length) {
    return null;
  }
  let val = 0n;
  let shift = 0n;
  let pos = offset;
  while (pos < bytes.length) {
    const b = bytes[pos++];
    // Reject non-minimal overlong varint encodings (trailing zero byte)
    if (b === 0 && pos > offset + 1) return null;
    if (shift >= 56n) return null;
    val |= BigInt(b & 0x7f) << shift;
    if ((b & 0x80) === 0) {
      if (val > BigInt(Number.MAX_SAFE_INTEGER)) return null;
      const numVal = Number(val);
      if (!Number.isSafeInteger(numVal)) return null;
      return { value: numVal, next: pos };
    }
    shift += 7n;
  }
  return null;
}

export const MAX_IPFS_PAYLOAD_BYTES = 525 * 1024 * 1024; // 525 MiB (covers 500 MiB GNC2 ciphertext + framing)
export const MAX_IPFS_CATALOG_BYTES = 16 * 1024 * 1024; // 16 MiB cap for catalog metadata fetches
export const MAX_IPFS_CONTROL_JSON_BYTES = 2 * 1024 * 1024; // 2 MiB cap for RPC/upload/error JSON responses
export const MAX_IPFS_REFS_BYTES = 16 * 1024 * 1024; // 16 MiB cap for /api/v0/refs/local NDJSON

/**
 * Bounded streaming response body reader (F45 OOM DoS defense).
 * Enforces Content-Length pre-check and hard byte cap while streaming chunks, cancelling
 * the underlying ReadableStream immediately upon overflow.
 * @param {Response} res
 * @param {number} [maxBytes=MAX_IPFS_PAYLOAD_BYTES]
 * @returns {Promise<Uint8Array>}
 */
export async function readResponseBytesBounded(res, maxBytes = MAX_IPFS_PAYLOAD_BYTES) {
  if (!res) throw new Error("Missing HTTP response.");
  const limit = Number.isInteger(maxBytes) && maxBytes > 0 ? maxBytes : MAX_IPFS_PAYLOAD_BYTES;
  const clRaw = res.headers?.get?.("content-length");
  if (clRaw !== null && clRaw !== undefined && String(clRaw).trim() !== "") {
    const cl = Number(String(clRaw).trim());
    if (Number.isFinite(cl) && cl > limit) {
      try { await res.body?.cancel?.(); } catch {}
      throw new Error(`IPFS response exceeds maximum allowed size (${cl} B > ${limit} B limit).`);
    }
  }
  if (res.body && typeof res.body.getReader === "function") {
    const reader = res.body.getReader();
    const chunks = [];
    let total = 0;
    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value && value.byteLength > 0) {
          const view =
            value instanceof Uint8Array
              ? value
              : new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
          total += view.byteLength;
          if (total > limit) {
            try { await reader.cancel("response_size_limit_exceeded"); } catch {}
            throw new Error(`IPFS response stream exceeded maximum allowed size (> ${limit} B limit).`);
          }
          chunks.push(view);
        }
      }
    } finally {
      try { reader.releaseLock?.(); } catch {}
    }
    const out = new Uint8Array(total);
    let off = 0;
    for (const c of chunks) {
      out.set(c, off);
      off += c.byteLength;
    }
    return out;
  }
  // Fallback for mocked Response objects in tests without ReadableStream body
  if (typeof res.arrayBuffer === "function") {
    const buf = await res.arrayBuffer();
    if (buf.byteLength > limit) {
      throw new Error(`IPFS response exceeds maximum allowed size (${buf.byteLength} B > ${limit} B limit).`);
    }
    return new Uint8Array(buf);
  }
  if (typeof res.text === "function") {
    const txt = await res.text();
    const bytes = new TextEncoder().encode(txt);
    if (bytes.byteLength > limit) {
      throw new Error(`IPFS text response exceeds maximum allowed size (${bytes.byteLength} B > ${limit} B limit).`);
    }
    return bytes;
  }
  throw new Error("Unsupported HTTP Response object: cannot read body.");
}

export async function readResponseTextBounded(res, maxBytes = MAX_IPFS_CONTROL_JSON_BYTES) {
  const bytes = await readResponseBytesBounded(res, maxBytes);
  return new TextDecoder("utf-8", { fatal: false }).decode(bytes);
}

export async function readResponseJsonBounded(res, maxBytes = MAX_IPFS_CONTROL_JSON_BYTES) {
  const text = await readResponseTextBounded(res, maxBytes);
  return JSON.parse(text);
}

/**
 * Validate that a CID string returned by an IPFS endpoint is a canonical CIDv0 (Qm...)
 * or RFC 4648 Base32 CIDv1 (b.../B...) before trusting it.
 * @param {string} cid
 * @returns {boolean}
 */
export function isValidCanonicalIpfsCid(cid) {
  if (typeof cid !== "string") return false;
  const trimmed = cid.trim();
  if (!trimmed || trimmed.length > 128) return false;
  return extractSha256MultihashHex(trimmed) !== null || parseCidV1Components(trimmed) !== null;
}

/**
 * IPFS-05: Locally recompute and verify that the CID returned by Kubo / Pinata / Private Gateway
 * cryptographically matches the exact uploaded byte payload before accepting it.
 * Supports CIDv0 (`Qm...`) and Base32 CIDv1 (`b...`/`B...`) across codecs `0x55`, `0x70`, `0x71`
 * and multihashes `0x12` (SHA2-256), `0x13` (SHA2-512), `0xb220` (BLAKE2b-256).
 * @param {string} returnedCid
 * @param {Uint8Array|ArrayBuffer|string} uploadedBytes
 * @returns {Promise<boolean>}
 */
export async function verifyUploadedCidMatchesBytes(returnedCid, uploadedBytes) {
  if (typeof returnedCid !== "string") return false;
  const cid = returnedCid.trim();
  if (!isValidCanonicalIpfsCid(cid)) return false;
  if (cid.startsWith("Qm")) {
    const expectedV0 = await computeIpfsCidV0(uploadedBytes);
    return expectedV0 === cid;
  }
  if (cid[0] === "b" || cid[0] === "B") {
    const parts = parseCidV1Components(cid);
    if (!parts) return false;
    const supportedMh =
      (parts.mhCode === MULTIHASH_SHA2_256 && parts.mhLen === 32) ||
      (parts.mhCode === MULTIHASH_SHA2_512 && parts.mhLen === 64) ||
      (parts.mhCode === MULTIHASH_BLAKE2B_256 && parts.mhLen === 32);
    if (!supportedMh) return false;
    if (parts.codec === 0x55 || parts.codec === 0x71) {
      const digest = await computeRawDigestByMultihash(uploadedBytes, parts.mhCode);
      return parts.digestHex === bytesToHex(digest);
    }
    if (parts.codec === 0x70) {
      if (parts.mhCode === MULTIHASH_SHA2_256) {
        const expectedV0 = await computeIpfsCidV0(uploadedBytes);
        const v0DigestHex = extractSha256MultihashHex(expectedV0);
        if (v0DigestHex && parts.digestHex === v0DigestHex) return true;
      }
      const rawLeavesHex = await computeIpfsCidV1DagPbRawLeavesDigestHex(uploadedBytes, parts.mhCode);
      if (parts.digestHex === rawLeavesHex) return true;
      const unixFsLeavesHex = await computeIpfsCidV1DagPbUnixFsLeavesDigestHex(uploadedBytes, parts.mhCode);
      return parts.digestHex === unixFsLeavesHex;
    }
  }
  return false;
}

function bytesToHex(bytes) {
  let hex = "";
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0");
  }
  return hex;
}

/**
 * Parse an RFC 4648 Base32 CIDv1 (b.../B...) into its canonical version, IPLD codec,
 * multihash code, digest length, and lowercase hex digest.
 * Returns null for malformed, non-canonical, or non-CIDv1 strings.
 * @param {string} cid
 * @returns {{ version: number, codec: number, mhCode: number, mhLen: number, digestHex: string }|null}
 */
export function parseCidV1Components(cid) {
  if (!cid || typeof cid !== "string") return null;
  const trimmed = cid.trim();
  if (trimmed.length < 10 || (trimmed[0] !== "b" && trimmed[0] !== "B")) return null;
  const raw = decodeBase32Rfc4648(trimmed.slice(1), trimmed[0] === "B");
  if (!raw || raw.length < 4) return null;
  const ver = readUnsignedVarint(raw, 0);
  if (!ver || ver.value !== 1) return null;
  const codec = readUnsignedVarint(raw, ver.next);
  if (!codec) return null;
  const mhCode = readUnsignedVarint(raw, codec.next);
  if (!mhCode) return null;
  const mhLen = readUnsignedVarint(raw, mhCode.next);
  if (!mhLen || mhLen.value <= 0) return null;
  if (mhLen.next + mhLen.value !== raw.length) return null;
  return {
    version: 1,
    codec: codec.value,
    mhCode: mhCode.value,
    mhLen: mhLen.value,
    digestHex: bytesToHex(raw.subarray(mhLen.next, mhLen.next + mhLen.value)),
  };
}

/**
 * Extract the canonical 32-byte SHA2-256 multihash digest hex from a CIDv0 (Qm...)
 * or RFC 4648 Base32 CIDv1 (b.../B...) so CIDv0 <-> CIDv1 references to the exact same
 * Kubo block match regardless of IPLD codec (dag-pb 0x70 vs raw 0x55).
 * Returns null for non-SHA2-256, non-canonical, or unsupported multibase CIDs.
 * @param {string} cid
 * @returns {string|null}
 */
export function extractSha256MultihashHex(cid) {
  if (!cid || typeof cid !== "string") return null;
  const trimmed = cid.trim();
  if (trimmed.length === 46 && trimmed.startsWith("Qm")) {
    const raw = decodeBase58btc(trimmed);
    if (!raw || raw.length !== 34 || raw[0] !== 0x12 || raw[1] !== 0x20) return null;
    return bytesToHex(raw.subarray(2, 34));
  }
  const v1 = parseCidV1Components(trimmed);
  if (!v1 || v1.mhCode !== 0x12 || v1.mhLen !== 0x20) return null;
  return v1.digestHex;
}

const KUBO_LOCAL_REFS_TTL_MS = 10000;
let kuboLocalRefsCache = {
  rpcKey: "",
  supported: false,
  online: false,
  cids: null,
  expiresAt: 0,
};
const kuboLocalRefsInFlight = new Map();

export function clearKuboLocalRefsCache() {
  kuboLocalRefsCache = {
    rpcKey: "",
    supported: false,
    online: false,
    cids: null,
    expiresAt: 0,
  };
  kuboLocalRefsInFlight.clear();
}

export async function queryKuboLocalRefs(kuboRpc, isBrowser, isLocalRpc) {
  const now = Date.now();
  if (
    kuboLocalRefsCache.rpcKey === kuboRpc &&
    kuboLocalRefsCache.expiresAt > now
  ) {
    return kuboLocalRefsCache;
  }

  const existingInFlight = kuboLocalRefsInFlight.get(kuboRpc);
  if (existingInFlight) {
    return existingInFlight;
  }

  const fetchPromise = (async () => {
    const rpcBase = stripTrailingKuboApiV0(kuboRpc);
    const refsUrls = isBrowser && isLocalRpc
      ? (DEFAULT_KUBO_RPC ? ["/ipfs-rpc/refs/local", `${DEFAULT_KUBO_RPC}/api/v0/refs/local`] : ["/ipfs-rpc/refs/local"])
      : [`${rpcBase}/api/v0/refs/local`];

    for (const url of refsUrls) {
      try {
        const res = await fetch(url, {
          method: "POST",
          signal: AbortSignal.timeout(2500),
        });
        if (res.ok) {
          const ct = (res.headers?.get?.("content-type") || "").toLowerCase();
          if (url.startsWith("/ipfs-rpc/") && ct.includes("text/html")) {
            continue;
          }
          const text = await readResponseTextBounded(res, MAX_IPFS_REFS_BYTES);
          const cids = new Set();
          for (const line of text.split(/\r?\n/)) {
            const trimmed = line.trim();
            if (!trimmed) continue;
            try {
              const parsed = JSON.parse(trimmed);
              if (parsed && parsed.Ref) {
                cids.add(parsed.Ref);
                const digestHex = extractSha256MultihashHex(parsed.Ref);
                if (digestHex) {
                  cids.add(`sha256:${digestHex}`);
                }
              }
            } catch (_) {}
          }
          const doneAt = Date.now();
          kuboLocalRefsCache = {
            rpcKey: kuboRpc,
            supported: true,
            online: true,
            cids,
            expiresAt: doneAt + KUBO_LOCAL_REFS_TTL_MS,
          };
          return kuboLocalRefsCache;
        }
        if (res.status === 404 || res.status === 405 || res.status === 501) {
          if (url.startsWith("/ipfs-rpc/")) {
            continue;
          }
          const doneAt = Date.now();
          kuboLocalRefsCache = {
            rpcKey: kuboRpc,
            supported: false,
            online: true,
            cids: null,
            expiresAt: doneAt + KUBO_LOCAL_REFS_TTL_MS,
          };
          return kuboLocalRefsCache;
        }
      } catch (_) {}
    }

    const doneAt = Date.now();
    kuboLocalRefsCache = {
      rpcKey: kuboRpc,
      supported: false,
      online: false,
      cids: null,
      expiresAt: doneAt + 5000,
    };
    return kuboLocalRefsCache;
  })();

  kuboLocalRefsInFlight.set(kuboRpc, fetchPromise);
  try {
    return await fetchPromise;
  } finally {
    if (kuboLocalRefsInFlight.get(kuboRpc) === fetchPromise) {
      kuboLocalRefsInFlight.delete(kuboRpc);
    }
  }
}

function generateRandomSiweNonce() {
  const buf = new Uint8Array(16);
  const cryptoApi =
    typeof window !== "undefined" && window.crypto
      ? window.crypto
      : globalThis.crypto;
  cryptoApi.getRandomValues(buf);
  return bytesToHex(buf);
}

const HEADER_CTRL_RE = /[\r\n\x00-\x1f\x7f]/;

function assertSafeHeaderToken(val, label) {
  const s = String(val ?? "").trim();
  if (!s || HEADER_CTRL_RE.test(s)) {
    throw new Error(`Invalid SIWE ${label}: must be non-empty and free of CR/LF/control characters.`);
  }
  return s;
}

const SAFE_UPLOAD_SUFFIX_TOKEN =
  "(?:raw|report|summary|meta|metadata|pdf|enc|cipher|payload|artifact|phenopacket|vcf|fastq|fasta|fa|bam|cram|json|\\d{1,6}|v\\d{1,3})";

const SAFE_UPLOAD_FILENAME_BASENAME_RE = new RegExp(
  `^(?:payload|report|metadata|summary|raw|pdf|cipher|artifact|DONOR_(?!\\d+(?:_|$))[0-9A-Fa-f]{8,64}(?:_${SAFE_UPLOAD_SUFFIX_TOKEN})*|genochain_artifact_[0-9a-f]{8}(?:_${SAFE_UPLOAD_SUFFIX_TOKEN})*|phenopacket_(?:DONOR_(?!\\d+(?:_|$))[0-9A-Fa-f]{8,64}|meta|seed\\d{1,6}|cohort(?:_${SAFE_UPLOAD_SUFFIX_TOKEN})*)|(?:genochain|cohort|dataset|sample|summary|raw|enc|cipher|seed\\d{1,6})(?:_${SAFE_UPLOAD_SUFFIX_TOKEN})+)$`,
  "i"
);

const PROHIBITED_FILENAME_PII_RE =
  /(?:@|\b(?:patient|mrn|ssn|dob|hospital|clinic|realname|john|jane|smith|doe|nguyen|tran|pham)\b|\b\d{3}\s+\d{2}\s+\d{4}\b|\b\d{8,}\b|\b(?:19|20)\d{2}\s*(?:0[1-9]|1[0-2])\s*(?:0[1-9]|[12]\d|3[01])\b)/i;

const SAFE_UPLOAD_EXT_RE = /^\.(?:enc|bin|json|vcf|fastq|fasta|fa|bam|gz|pdf|txt|csv|tsv|c4gh)$/i;

function fnv1a32AliasHex(str) {
  let h = 0x811c9dc5;
  const input = `GENOCHAIN-FILENAME-ALIAS-V1:${String(str || "")}`;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 0x01000193) >>> 0;
  }
  return h.toString(16).padStart(8, "0");
}

/**
 * Enforce INV-01 non-PII filename hygiene at the IPFS upload module boundary (Teamwork S5-01).
 * Strips directory paths, preserves strictly safe pseudonymized / structural non-PII prefixes
 * (DONOR_<hex>, payload, report, metadata, cohort_raw, seed<N>_raw, phenopacket_DONOR_*),
 * and deterministically replaces any raw personal/unpseudonymized filename with
 * `genochain_artifact_<8hex><ext>`. Non-string inputs fail cleanly to `${defaultBase}${requiredExt}`.
 * @param {string|null|undefined} rawFileName
 * @param {string} [defaultBase="payload"]
 * @param {string} [requiredExt=""]
 * @returns {string}
 */
export function sanitizeNonPiiUploadFilename(rawFileName, defaultBase = "payload", requiredExt = "") {
  const normReqExt = typeof requiredExt === "string" && requiredExt.startsWith(".") ? requiredExt.toLowerCase() : "";
  const safeFallbackBase = String(defaultBase || "payload").replace(/[^\w-]/g, "_") || "payload";
  if (typeof rawFileName !== "string") {
    return `${safeFallbackBase}${normReqExt}`;
  }
  const rawStr = rawFileName.trim();
  if (!rawStr) {
    return `${safeFallbackBase}${normReqExt}`;
  }
  const leaf = rawStr.split(/[\\/]/).pop() || "";
  const cleaned = leaf.replace(/[^\w.-]/g, "_").replace(/^\.+/, "").slice(0, 128);
  if (!cleaned) {
    return `${safeFallbackBase}${normReqExt}`;
  }
  let basePart = cleaned;
  let extPart = "";
  if (normReqExt) {
    if (cleaned.toLowerCase().endsWith(normReqExt)) {
      basePart = cleaned.slice(0, cleaned.length - normReqExt.length);
    }
    extPart = normReqExt;
  } else {
    const dotIdx = cleaned.lastIndexOf(".");
    if (dotIdx > 0) {
      const candExt = cleaned.slice(dotIdx);
      if (SAFE_UPLOAD_EXT_RE.test(candExt)) {
        basePart = cleaned.slice(0, dotIdx);
        extPart = candExt.toLowerCase();
      }
    }
  }
  const baseNoTrailingDot = basePart.replace(/\.+$/, "");
  const spacedForPii = rawStr.replace(/[_./\\-]+/g, " ");
  if (
    baseNoTrailingDot &&
    SAFE_UPLOAD_FILENAME_BASENAME_RE.test(baseNoTrailingDot) &&
    !PROHIBITED_FILENAME_PII_RE.test(spacedForPii)
  ) {
    return `${baseNoTrailingDot}${extPart}`.slice(0, 128);
  }
  return `genochain_artifact_${fnv1a32AliasHex(rawStr)}${extPart}`;
}

const KECCAK_RC = [
  0x0000000000000001n, 0x0000000000008082n, 0x800000000000808an, 0x8000000080008000n,
  0x000000000000808bn, 0x0000000080000001n, 0x8000000080008081n, 0x8000000000008009n,
  0x000000000000008an, 0x0000000000000088n, 0x0000000080008009n, 0x000000008000000an,
  0x000000008000808bn, 0x800000000000008bn, 0x8000000000008089n, 0x8000000000008003n,
  0x8000000000008002n, 0x8000000000000080n, 0x000000000000800an, 0x800000008000000an,
  0x8000000080008081n, 0x8000000000008080n, 0x0000000080000001n, 0x8000000080008008n,
];
const KECCAK_ROTL = [
  0n, 1n, 62n, 28n, 27n, 36n, 44n, 6n, 55n, 20n, 3n, 10n, 43n,
  25n, 39n, 41n, 45n, 15n, 21n, 8n, 18n, 2n, 61n, 56n, 14n,
];
const MASK_64 = 0xffffffffffffffffn;

function rotl64(x, n) {
  return n === 0n ? x : (((x << n) | (x >> (64n - n))) & MASK_64);
}

function keccak256AsciiHex(asciiStr) {
  const msg = new TextEncoder().encode(asciiStr);
  const rate = 136;
  const paddedLen = Math.ceil((msg.length + 1) / rate) * rate;
  const buf = new Uint8Array(paddedLen);
  buf.set(msg);
  buf[msg.length] ^= 0x01;
  buf[paddedLen - 1] ^= 0x80;

  const state = new BigUint64Array(25);
  const bc = new BigUint64Array(5);
  const b = new BigUint64Array(25);

  for (let off = 0; off < paddedLen; off += rate) {
    for (let i = 0; i < 17; i++) {
      let lane = 0n;
      const base = off + i * 8;
      for (let k = 0; k < 8; k++) lane |= BigInt(buf[base + k]) << BigInt(k * 8);
      state[i] ^= lane;
    }
    for (let round = 0; round < 24; round++) {
      for (let x = 0; x < 5; x++) {
        bc[x] = state[x] ^ state[x + 5] ^ state[x + 10] ^ state[x + 15] ^ state[x + 20];
      }
      for (let x = 0; x < 5; x++) {
        const t = bc[(x + 4) % 5] ^ rotl64(bc[(x + 1) % 5], 1n);
        for (let y = 0; y < 25; y += 5) state[y + x] ^= t;
      }
      for (let x = 0; x < 5; x++) {
        for (let y = 0; y < 5; y++) {
          const idx = x + 5 * y;
          const newIdx = y + 5 * ((2 * x + 3 * y) % 5);
          b[newIdx] = rotl64(state[idx], KECCAK_ROTL[idx]);
        }
      }
      for (let y = 0; y < 25; y += 5) {
        for (let x = 0; x < 5; x++) {
          state[y + x] = b[y + x] ^ ((~b[y + ((x + 1) % 5)] & MASK_64) & b[y + ((x + 2) % 5)]);
        }
      }
      state[0] ^= KECCAK_RC[round];
    }
  }

  let outHex = "";
  for (let i = 0; i < 4; i++) {
    let lane = state[i];
    for (let k = 0; k < 8; k++) {
      outHex += Number(lane & 0xffn).toString(16).padStart(2, "0");
      lane >>= 8n;
    }
  }
  return outHex;
}

export function toEip55ChecksumAddress(rawAddress) {
  const clean = String(rawAddress || "").trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(clean)) {
    throw new Error(`Invalid Ethereum address for EIP-4361 SIWE: ${clean}`);
  }
  const lower = clean.slice(2).toLowerCase();
  const hashHex = keccak256AsciiHex(lower);
  let out = "0x";
  for (let i = 0; i < 40; i++) {
    const ch = lower[i];
    out += parseInt(hashHex[i], 16) >= 8 ? ch.toUpperCase() : ch;
  }
  return out;
}

const SIWE_EXPIRATION_SPAN_SEC = 180;

function formatEip4361Iso8601(tsSec) {
  return new Date(Number(tsSec) * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
}

function resolveSiweDomainAndUri({
  gatewayUrl = "",
  domain = "",
  uri = "",
  action = "fetch",
  cid = "",
  chainId = 31337,
}) {
  let resolvedDomain = typeof domain === "string" ? domain.trim().toLowerCase() : "";
  let resolvedUri = typeof uri === "string" ? uri.trim() : "";

  if (resolvedDomain && HEADER_CTRL_RE.test(resolvedDomain)) {
    throw new Error("Invalid SIWE domain: control characters are prohibited.");
  }
  if (resolvedUri && HEADER_CTRL_RE.test(resolvedUri)) {
    throw new Error("Invalid SIWE URI: control characters are prohibited.");
  }

  if (!resolvedDomain || !resolvedUri) {
    const rawGw = typeof gatewayUrl === "string" ? gatewayUrl.trim() : "";
    let fullBase = "";
    if (rawGw && /^https?:\/\//i.test(rawGw)) {
      fullBase = rawGw.replace(/\/+$/, "");
    } else if (
      rawGw.startsWith("/") &&
      typeof window !== "undefined" &&
      window.location &&
      typeof window.location.origin === "string" &&
      /^https?:\/\//i.test(window.location.origin)
    ) {
      fullBase = `${window.location.origin.replace(/\/+$/, "")}${rawGw.replace(/\/+$/, "")}`;
    } else if (
      !rawGw &&
      Number(chainId) === 31337 &&
      typeof window !== "undefined" &&
      window.location &&
      typeof window.location.origin === "string" &&
      /^https?:\/\//i.test(window.location.origin)
    ) {
      fullBase = window.location.origin.replace(/\/+$/, "");
    }
    if (fullBase) {
      try {
        const parsed = new URL(fullBase);
        if (!resolvedDomain) resolvedDomain = parsed.host.toLowerCase();
        if (!resolvedUri) {
          const cleanPath =
            parsed.pathname === "/"
              ? ""
              : parsed.pathname.replace(/\/+$/, "").replace(/\/(?:v1\/)?ipfs$/i, "");
          const reqPath =
            action === "upload"
              ? `${cleanPath}/api/v0/upload`
              : `${cleanPath}/ipfs/${encodeURIComponent(cid)}`;
          resolvedUri = `${parsed.origin}${reqPath}`;
        }
      } catch {
        // Ignore unparseable gatewayUrl here
      }
    }
  }

  if (!resolvedDomain && resolvedUri) {
    try {
      const parsedUri = new URL(resolvedUri);
      resolvedDomain = parsedUri.host.toLowerCase();
    } catch {}
  }

  if (!resolvedDomain) {
    if (Number(chainId) !== 31337 && Number(chainId) !== 1337) {
      throw new Error(
        `EIP-4361 SIWE requires an explicit domain or gatewayUrl on non-local chainId=${chainId} (domainless V1 SIWE is prohibited).`
      );
    }
    resolvedDomain = "127.0.0.1:8090";
  }

  if (!resolvedUri) {
    const scheme =
      resolvedDomain.startsWith("127.0.0.1") ||
      resolvedDomain.startsWith("localhost") ||
      resolvedDomain.startsWith("[::1]")
        ? "http"
        : "https";
    const reqPath = action === "upload" ? "/api/v0/upload" : `/ipfs/${encodeURIComponent(cid)}`;
    resolvedUri = `${scheme}://${resolvedDomain}${reqPath}`;
  }

  return { resolvedDomain, resolvedUri };
}

/**
 * Build canonical EIP-4361 SIWE authorization headers matching deploy/genochain_gateway/siwe.py (GW-03).
 * - Always emits standard EIP-4361 signed messages bound to domain, URI, chainId, registry, action,
 *   and resource (`dataId`+`cid` or `contentSha256`) with `X-GenoChain-Domain` & `X-GenoChain-Uri`.
 * - Fails closed on non-local chains (`chainId != 31337`) when domain/gatewayUrl is missing, and never
 *   emits legacy domainless V1 strings.
 * @param {object} params
 * @returns {Promise<Record<string, string>>}
 */
export async function buildSiweGatewayHeaders({
  signer,
  address = "",
  cid = "",
  dataId = null,
  chainId,
  registryAddress,
  action = "fetch",
  contentSha256 = "",
  filename = "",
  nowSec = null,
  nonce = null,
  gatewayUrl = "",
  domain = "",
  uri = "",
}) {
  if (!signer || typeof signer.signMessage !== "function") {
    throw new Error("SIWE gateway auth requires an active EVM signer with signMessage().");
  }
  const resolvedAddress = assertSafeHeaderToken(address || (await signer.getAddress()) || "", "address");
  const checksumAddress = toEip55ChecksumAddress(resolvedAddress);
  const resolvedRegistry = assertSafeHeaderToken(registryAddress || "", "registryAddress").toLowerCase();
  let resolvedChainId = Number(chainId);
  if (!Number.isInteger(resolvedChainId) || resolvedChainId <= 0) {
    const net = await signer.provider?.getNetwork?.().catch(() => null);
    resolvedChainId = Number(net?.chainId || 31337);
  }
  const ts =
    nowSec !== null && nowSec !== undefined && Number.isFinite(Number(nowSec))
      ? Math.floor(Number(nowSec))
      : Math.floor(Date.now() / 1000);
  const resolvedNonce = assertSafeHeaderToken(nonce ? String(nonce) : generateRandomSiweNonce(), "nonce");
  if (!/^[A-Za-z0-9]{16,128}$/.test(resolvedNonce)) {
    throw new Error("Invalid SIWE nonce: must be 16-128 alphanumeric ASCII characters (ERC-4361 ABNF).");
  }
  const issuedAt = formatEip4361Iso8601(ts);
  const expirationTime = formatEip4361Iso8601(ts + SIWE_EXPIRATION_SPAN_SEC);

  if (action === "upload") {
    const cleanSha = assertSafeHeaderToken(contentSha256, "contentSha256").replace(/^0x/i, "").toLowerCase();
    if (!/^[0-9a-f]{64}$/.test(cleanSha)) {
      throw new Error("SIWE upload auth requires a 64-char hex SHA-256 content digest.");
    }
    const { resolvedDomain, resolvedUri } = resolveSiweDomainAndUri({
      gatewayUrl,
      domain,
      uri,
      action: "upload",
      chainId: resolvedChainId,
    });
    const canonicalLines = [
      `${resolvedDomain} wants you to sign in with your Ethereum account:`,
      checksumAddress,
      "",
      `Authorize GenoChain Private IPFS Gateway upload with SHA-256 ${cleanSha}.`,
      "",
      `URI: ${resolvedUri}`,
      "Version: 1",
      `Chain ID: ${resolvedChainId}`,
      `Nonce: ${resolvedNonce}`,
      `Issued At: ${issuedAt}`,
      `Expiration Time: ${expirationTime}`,
      "Resources:",
      `- urn:genochain:registry:${resolvedRegistry}`,
      "- urn:genochain:action:upload",
      `- urn:genochain:sha256:${cleanSha}`,
    ];
    const signature = await signer.signMessage(canonicalLines.join("\n"));
    const headers = {
      "X-GenoChain-Address": checksumAddress,
      "X-GenoChain-Timestamp": String(ts),
      "X-GenoChain-Nonce": resolvedNonce,
      "X-GenoChain-Signature": signature,
      "X-GenoChain-Content-Sha256": cleanSha,
      "X-GenoChain-Domain": resolvedDomain,
      "X-GenoChain-Uri": resolvedUri,
    };
    if (filename) {
      headers["X-GenoChain-Filename"] = sanitizeNonPiiUploadFilename(filename, "payload");
    }
    return headers;
  }

  const parsedDataId = Number(dataId);
  if (!Number.isInteger(parsedDataId) || parsedDataId <= 0) {
    throw new Error("SIWE fetch auth requires a positive integer dataId.");
  }
  const cleanCid = assertSafeHeaderToken(cid, "cid");
  const { resolvedDomain, resolvedUri } = resolveSiweDomainAndUri({
    gatewayUrl,
    domain,
    uri,
    action: "fetch",
    cid: cleanCid,
    chainId: resolvedChainId,
  });
  const canonicalLines = [
    `${resolvedDomain} wants you to sign in with your Ethereum account:`,
    checksumAddress,
    "",
    `Authorize GenoChain Private IPFS Gateway download of dataset #${parsedDataId} artifact ${cleanCid}.`,
    "",
    `URI: ${resolvedUri}`,
    "Version: 1",
    `Chain ID: ${resolvedChainId}`,
    `Nonce: ${resolvedNonce}`,
    `Issued At: ${issuedAt}`,
    `Expiration Time: ${expirationTime}`,
    "Resources:",
    `- urn:genochain:registry:${resolvedRegistry}`,
    "- urn:genochain:action:fetch",
    `- urn:genochain:data-id:${parsedDataId}`,
    `- urn:genochain:cid:${cleanCid}`,
  ];
  const signature = await signer.signMessage(canonicalLines.join("\n"));
  return {
    "X-GenoChain-Data-Id": String(parsedDataId),
    "X-GenoChain-Address": checksumAddress,
    "X-GenoChain-Timestamp": String(ts),
    "X-GenoChain-Nonce": resolvedNonce,
    "X-GenoChain-Signature": signature,
    "X-GenoChain-Domain": resolvedDomain,
    "X-GenoChain-Uri": resolvedUri,
  };
}

/**
 * Upload binary payload to the SIWE-authenticated Private IPFS Gateway (POST /api/v0/upload).
 * Returns null if no non-local private gateway or signer is configured.
 * @param {Uint8Array|ArrayBuffer|string} fileBytes
 * @param {string} [fileName="payload.enc"]
 * @param {string} [mimeType="application/octet-stream"]
 * @param {object} [options={}]
 * @returns {Promise<{ cid: string, size: number, pinnedOn: string }|null>}
 */
export async function uploadToPrivateGateway(
  fileBytes,
  fileName = "payload.enc",
  mimeType = "application/octet-stream",
  options = {}
) {
  if (typeof fetch === "undefined") return null;
  const rawGw = options?.customGateway || getExplicitKuboGatewayEndpoint();
  const gateway = normalizeKuboGatewayEndpoint(rawGw, null);
  if (!gateway) return null;
  const isPrivateGw = !isLocalRawKuboGateway(gateway);
  if (!isPrivateGw && !options?.forceGatewayUpload) return null;

  const signer = options?.signer;
  if (!signer || typeof signer.signMessage !== "function" || !options?.registryAddress) {
    const authErr = new Error(
      "Private IPFS Gateway upload requires an authenticated SIWE signer and registryAddress; unauthenticated Kubo RPC / Pinata fallback is strictly disabled."
    );
    authErr.privateGatewayFailClosed = true;
    authErr.nonRetryable = true;
    throw authErr;
  }

  const bytes =
    fileBytes instanceof Uint8Array
      ? fileBytes
      : fileBytes instanceof ArrayBuffer
        ? new Uint8Array(fileBytes)
        : ArrayBuffer.isView(fileBytes)
          ? new Uint8Array(fileBytes.buffer, fileBytes.byteOffset, fileBytes.byteLength)
          : typeof fileBytes === "string"
            ? new TextEncoder().encode(fileBytes)
            : fileBytes === null || fileBytes === undefined
              ? new Uint8Array(0)
              : (() => {
                  throw new TypeError("uploadToPrivateGateway: expected Uint8Array, ArrayBuffer, ArrayBufferView, or string.");
                })();

  const cryptoApi =
    typeof window !== "undefined" && window.crypto
      ? window.crypto
      : globalThis.crypto;
  const digestBuf = await cryptoApi.subtle.digest("SHA-256", bytes);
  const contentSha256 = bytesToHex(new Uint8Array(digestBuf));

  const safeGatewayFileName = sanitizeNonPiiUploadFilename(fileName, "payload");
  const siweHeaders = await buildSiweGatewayHeaders({
    signer,
    address: options.account || options.address,
    chainId: options.chainId,
    registryAddress: options.registryAddress,
    action: "upload",
    contentSha256,
    filename: safeGatewayFileName,
    gatewayUrl: gateway,
    domain: options.domain || "",
    uri: options.uri || "",
  });

  const payloadSize = bytes.byteLength;
  const uploadTimeoutMs = Math.max(
    30_000,
    Math.min(300_000, 15_000 + Math.ceil((payloadSize || 0) / 65536) * 500)
  );
  let res;
  try {
    res = await fetch(`${gateway}/api/v0/upload`, {
      method: "POST",
      headers: {
        "Content-Type": mimeType || "application/octet-stream",
        ...siweHeaders,
      },
      body: bytes,
      signal: AbortSignal.timeout(uploadTimeoutMs),
    });
  } catch (netErr) {
    const failErr = new Error(
      `Private IPFS Gateway upload network error (${netErr?.message || String(netErr)}); fallback to unauthenticated Kubo RPC or Pinata is strictly disabled.`
    );
    failErr.privateGatewayFailClosed = true;
    failErr.cause = netErr;
    throw failErr;
  }
  if (res.ok) {
    let json = null;
    try {
      json = await readResponseJsonBounded(res, MAX_IPFS_CONTROL_JSON_BYTES);
    } catch (parseErr) {
      const parseFail = new Error(
        `Private IPFS Gateway returned malformed JSON on HTTP ${res.status} (${parseErr?.message || String(parseErr)}); fallback to unauthenticated Kubo RPC or Pinata is strictly disabled.`
      );
      parseFail.status = res.status;
      parseFail.privateGatewayFailClosed = true;
      parseFail.cause = parseErr;
      throw parseFail;
    }
    if (json && typeof json.cid === "string" && isValidCanonicalIpfsCid(json.cid)) {
      const trimmedCid = json.cid.trim();
      const matchesBytes = await verifyUploadedCidMatchesBytes(trimmedCid, bytes);
      if (!matchesBytes) {
        const spoofErr = new Error(
          `Cryptographic tamper detected: Private IPFS Gateway returned CID ${trimmedCid} that does not match locally computed multihash of uploaded payload.`
        );
        spoofErr.status = 502;
        spoofErr.tampered = true;
        spoofErr.privateGatewayFailClosed = true;
        spoofErr.nonRetryable = true;
        throw spoofErr;
      }
      clearKuboLocalRefsCache();
      return {
        cid: trimmedCid,
        size: Number(json.size ?? payloadSize),
        pinnedOn: "private-gateway",
      };
    }
    const missingCidErr = new Error(
      `Private IPFS Gateway returned HTTP ${res.status} without a valid canonical CID; fallback to unauthenticated Kubo RPC or Pinata is strictly disabled.`
    );
    missingCidErr.status = res.status;
    missingCidErr.privateGatewayFailClosed = true;
    throw missingCidErr;
  }
  let errDetail = `HTTP ${res.status}`;
  try {
    const errJson = await readResponseJsonBounded(res, MAX_IPFS_CONTROL_JSON_BYTES);
    if (errJson?.error) errDetail = `${errDetail}: ${errJson.error}`;
  } catch (_) {}
  // Strictly fail closed whenever Private IPFS Gateway is configured (even if VITE_KUBO_RPC is also set):
  // NEVER return null to silently fall back to unauthenticated pinFileToKubo / Pinata Cloud!
  const upErr = new Error(
    `Private IPFS Gateway upload failed (${errDetail}); fallback to unauthenticated Kubo RPC or Pinata is strictly disabled.`
  );
  upErr.status = res.status;
  upErr.privateGatewayFailClosed = true;
  if (res.status === 400 || res.status === 401 || res.status === 403 || res.status === 413 || res.status === 429) {
    upErr.nonRetryable = true;
  }
  throw upErr;
}

let lastKuboUploadDiagnostic = null;

export function getLastKuboUploadDiagnostic() {
  return lastKuboUploadDiagnostic ? { ...lastKuboUploadDiagnostic } : null;
}

function recordKuboUploadDiagnostic(options, diagnostic) {
  const cleanDiag = {
    operation: String(diagnostic?.operation || "kubo-upload"),
    endpoint: String(diagnostic?.endpoint || ""),
    reason: String(diagnostic?.reason || "unknown_error"),
    status: Number.isInteger(diagnostic?.status) ? diagnostic.status : null,
    message: String(diagnostic?.message || "").slice(0, 240),
    timestamp: new Date().toISOString(),
  };
  lastKuboUploadDiagnostic = cleanDiag;
  if (
    options &&
    typeof options === "object" &&
    options.diagnostics &&
    typeof options.diagnostics === "object"
  ) {
    Object.assign(options.diagnostics, cleanDiag);
  }
  return cleanDiag;
}

/**
 * Upload raw/binary bytes to Local IPFS Kubo Daemon (POST /api/v0/add)
 * @param {Uint8Array} fileBytes 
 * @param {string} fileName 
 * @param {string} mimeType 
 * @param {string|null} [customRpc] 
 * @param {object|null} [options]
 * @returns {Promise<{ cid: string, pinnedOn: string }|null>}
 */
export async function pinFileToKubo(fileBytes, fileName, mimeType, customRpc = null, options = null) {
  if (typeof fetch === "undefined") {
    recordKuboUploadDiagnostic(options, {
      operation: "pinFileToKubo",
      reason: "fetch_unavailable",
      message: "Global fetch API is unavailable in this runtime.",
    });
    return null;
  }
  const rawRpc = customRpc !== null && customRpc !== undefined ? customRpc : getKuboRpcEndpoint();
  const kuboRpc = normalizeKuboEndpoint(rawRpc, null);
  if (!kuboRpc) {
    recordKuboUploadDiagnostic(options, {
      operation: "pinFileToKubo",
      reason: "invalid_kubo_rpc",
      message: "Invalid or unconfigured Kubo RPC endpoint.",
    });
    return null;
  }
  const rpcBase = stripTrailingKuboApiV0(kuboRpc);
  try {
    const safeFileName = sanitizeNonPiiUploadFilename(fileName, "payload");
    const buildFormData = () => {
      const fd = new FormData();
      const blob = new Blob([fileBytes], { type: mimeType });
      fd.append("file", blob, safeFileName);
      return fd;
    };

    const isBrowser = typeof window !== "undefined";
    const isLocalDefault = isLocalRawKuboRpc(kuboRpc);
    const kuboUrl = (isBrowser && isLocalDefault)
      ? "/ipfs-rpc/add"
      : `${rpcBase}/api/v0/add`;

    const directUrl = rpcBase === "/ipfs-rpc"
      ? (DEFAULT_KUBO_RPC ? `${DEFAULT_KUBO_RPC}/api/v0/add` : "/ipfs-rpc/add")
      : `${rpcBase}/api/v0/add`;
    const payloadSize = fileBytes?.byteLength ?? fileBytes?.length ?? 0;
    const uploadTimeoutMs = Math.max(
      30_000,
      Math.min(300_000, 15_000 + Math.ceil((payloadSize || 0) / 65536) * 500)
    );
    let res = null;
    let firstFetchErr = null;
    try {
      res = await fetch(kuboUrl, {
        method: "POST",
        body: buildFormData(),
        signal: AbortSignal.timeout(uploadTimeoutMs),
      });
    } catch (fetchErr) {
      firstFetchErr = fetchErr;
      res = null;
    }
    const isHtmlFallback =
      Boolean(res?.ok) &&
      kuboUrl.startsWith("/ipfs-rpc/") &&
      (res.headers?.get?.("content-type") || "").toLowerCase().includes("text/html");
    if ((!res || res.status === 404 || res.status === 405 || res.status === 501 || isHtmlFallback) && kuboUrl !== directUrl) {
      firstFetchErr = null;
      res = await fetch(directUrl, {
        method: "POST",
        body: buildFormData(),
        signal: AbortSignal.timeout(uploadTimeoutMs),
      });
    }

    if (res && res.ok) {
      let json;
      try {
        json = await readResponseJsonBounded(res, MAX_IPFS_CONTROL_JSON_BYTES);
      } catch (parseErr) {
        recordKuboUploadDiagnostic(options, {
          operation: "pinFileToKubo",
          endpoint: kuboUrl,
          status: res.status,
          reason: "invalid_json",
          message: `Malformed JSON response from Kubo: ${parseErr?.message || parseErr}`,
        });
        return null;
      }
      if (json && typeof json.Hash === "string" && isValidCanonicalIpfsCid(json.Hash)) {
        const trimmedHash = json.Hash.trim();
        const matchesBytes = await verifyUploadedCidMatchesBytes(trimmedHash, fileBytes);
        if (!matchesBytes) {
          const spoofErr = new Error(
            `Cryptographic tamper detected: Local Kubo returned CID ${trimmedHash} that does not match locally computed multihash of uploaded payload.`
          );
          spoofErr.tampered = true;
          throw spoofErr;
        }
        clearKuboLocalRefsCache();
        return { cid: trimmedHash, pinnedOn: "local-kubo" };
      }
      recordKuboUploadDiagnostic(options, {
        operation: "pinFileToKubo",
        endpoint: kuboUrl,
        status: res.status,
        reason: "invalid_response_cid",
        message: "Kubo returned HTTP 200 without a canonical IPFS CID Hash.",
      });
      return null;
    }
    if (res) {
      recordKuboUploadDiagnostic(options, {
        operation: "pinFileToKubo",
        endpoint: kuboUrl,
        status: res.status,
        reason: "http_error",
        message: `Kubo HTTP ${res.status} ${res.statusText || ""}`.trim(),
      });
    } else if (firstFetchErr) {
      recordKuboUploadDiagnostic(options, {
        operation: "pinFileToKubo",
        endpoint: kuboUrl,
        reason: firstFetchErr?.name === "TimeoutError" || firstFetchErr?.name === "AbortError" ? "timeout" : "network_error",
        message: firstFetchErr?.message || String(firstFetchErr),
      });
    }
  } catch (err) {
    if (err?.tampered) throw err;
    recordKuboUploadDiagnostic(options, {
      operation: "pinFileToKubo",
      endpoint: rpcBase,
      reason: err?.name === "TimeoutError" || err?.name === "AbortError" ? "timeout" : "request_exception",
      message: err?.message || String(err),
    });
  }
  return null;
}

/**
 * Upload JSON to Local IPFS Kubo Daemon
 * @param {Object|string} jsonData 
 * @param {string} [fileName] 
 * @param {string|null} [customRpc] 
 * @param {object|null} [options]
 * @returns {Promise<{ cid: string, pinnedOn: string }|null>}
 */
export async function pinJsonToKubo(jsonData, fileName = "metadata.json", customRpc = null, options = null) {
  if (typeof fetch === "undefined") {
    recordKuboUploadDiagnostic(options, {
      operation: "pinJsonToKubo",
      reason: "fetch_unavailable",
      message: "Global fetch API is unavailable in this runtime.",
    });
    return null;
  }
  const rawRpc = customRpc !== null && customRpc !== undefined ? customRpc : getKuboRpcEndpoint();
  const kuboRpc = normalizeKuboEndpoint(rawRpc, null);
  if (!kuboRpc) {
    recordKuboUploadDiagnostic(options, {
      operation: "pinJsonToKubo",
      reason: "invalid_kubo_rpc",
      message: "Invalid or unconfigured Kubo RPC endpoint.",
    });
    return null;
  }
  const rpcBase = stripTrailingKuboApiV0(kuboRpc);
  try {
    const safeFileName = sanitizeNonPiiUploadFilename(fileName, "metadata", ".json");
    const jsonString = typeof jsonData === "string" ? jsonData : JSON.stringify(jsonData, null, 2);
    const jsonBytes = new TextEncoder().encode(jsonString);
    const buildFormData = () => {
      const fd = new FormData();
      const blob = new Blob([jsonBytes], { type: "application/json" });
      fd.append("file", blob, safeFileName);
      return fd;
    };

    const isBrowser = typeof window !== "undefined";
    const isLocalDefault = isLocalRawKuboRpc(kuboRpc);
    const kuboUrl = (isBrowser && isLocalDefault)
      ? "/ipfs-rpc/add"
      : `${rpcBase}/api/v0/add`;

    const directUrl = rpcBase === "/ipfs-rpc"
      ? (DEFAULT_KUBO_RPC ? `${DEFAULT_KUBO_RPC}/api/v0/add` : "/ipfs-rpc/add")
      : `${rpcBase}/api/v0/add`;
    let res = null;
    let firstFetchErr = null;
    try {
      res = await fetch(kuboUrl, {
        method: "POST",
        body: buildFormData(),
        signal: AbortSignal.timeout(15_000),
      });
    } catch (fetchErr) {
      firstFetchErr = fetchErr;
      res = null;
    }
    const isHtmlFallback =
      Boolean(res?.ok) &&
      kuboUrl.startsWith("/ipfs-rpc/") &&
      (res.headers?.get?.("content-type") || "").toLowerCase().includes("text/html");
    if ((!res || res.status === 404 || res.status === 405 || res.status === 501 || isHtmlFallback) && kuboUrl !== directUrl) {
      firstFetchErr = null;
      res = await fetch(directUrl, {
        method: "POST",
        body: buildFormData(),
        signal: AbortSignal.timeout(15_000),
      });
    }

    if (res && res.ok) {
      let json;
      try {
        json = await readResponseJsonBounded(res, MAX_IPFS_CONTROL_JSON_BYTES);
      } catch (parseErr) {
        recordKuboUploadDiagnostic(options, {
          operation: "pinJsonToKubo",
          endpoint: kuboUrl,
          status: res.status,
          reason: "invalid_json",
          message: `Malformed JSON response from Kubo: ${parseErr?.message || parseErr}`,
        });
        return null;
      }
      if (json && typeof json.Hash === "string" && isValidCanonicalIpfsCid(json.Hash)) {
        const trimmedHash = json.Hash.trim();
        const matchesBytes = await verifyUploadedCidMatchesBytes(trimmedHash, jsonBytes);
        if (!matchesBytes) {
          const spoofErr = new Error(
            `Cryptographic tamper detected: Local Kubo returned metadata CID ${trimmedHash} that does not match locally computed multihash of uploaded JSON.`
          );
          spoofErr.tampered = true;
          throw spoofErr;
        }
        clearKuboLocalRefsCache();
        return { cid: trimmedHash, pinnedOn: "local-kubo" };
      }
      recordKuboUploadDiagnostic(options, {
        operation: "pinJsonToKubo",
        endpoint: kuboUrl,
        status: res.status,
        reason: "invalid_response_cid",
        message: "Kubo returned HTTP 200 without a canonical IPFS CID Hash.",
      });
      return null;
    }
    if (res) {
      recordKuboUploadDiagnostic(options, {
        operation: "pinJsonToKubo",
        endpoint: kuboUrl,
        status: res.status,
        reason: "http_error",
        message: `Kubo HTTP ${res.status} ${res.statusText || ""}`.trim(),
      });
    } else if (firstFetchErr) {
      recordKuboUploadDiagnostic(options, {
        operation: "pinJsonToKubo",
        endpoint: kuboUrl,
        reason: firstFetchErr?.name === "TimeoutError" || firstFetchErr?.name === "AbortError" ? "timeout" : "network_error",
        message: firstFetchErr?.message || String(firstFetchErr),
      });
    }
  } catch (err) {
    if (err?.tampered) throw err;
    recordKuboUploadDiagnostic(options, {
      operation: "pinJsonToKubo",
      endpoint: rpcBase,
      reason: err?.name === "TimeoutError" || err?.name === "AbortError" ? "timeout" : "request_exception",
      message: err?.message || String(err),
    });
  }
  return null;
}

/**
 * IPFS-03: Inspect the live Kubo daemon's runtime configuration (`/api/v0/config/show` & `/api/v0/swarm/peers`)
 * to assert strict Private Network (`PNET`) isolation (`Bootstrap == []`, `Routing.Type == "none"`, `Peers == 0`).
 * Fails closed if the local daemon is accidentally connected to the public IPFS DHT/bootstrap network.
 * @param {string|null} [customRpc=null]
 * @param {object} [options={}]
 * @returns {Promise<{ verified: boolean, isolated: boolean, bootstrapCount: number, routingType: string, peersCount: number, minimalStub?: boolean }>}
 */
export async function verifyKuboPrivateNetworkConfig(customRpc = null, options = {}) {
  const failClosed = options?.failClosed !== false;
  const allowMinimalStub = Boolean(options?.allowMinimalStub);
  const allowPrivateSwarmPeers = Boolean(options?.allowPrivateSwarmPeers);
  const rawRpc = customRpc !== null && customRpc !== undefined ? customRpc : getKuboRpcEndpoint();
  const kuboRpc = normalizeKuboEndpoint(rawRpc, null);
  if (!kuboRpc || typeof fetch === "undefined") {
    if (failClosed) {
      throw new Error("Unable to verify Kubo Private Network config: invalid or missing Kubo RPC URL.");
    }
    return { verified: false, isolated: false, bootstrapCount: -1, routingType: "unknown", peersCount: -1 };
  }
  const rpcBase = stripTrailingKuboApiV0(kuboRpc);
  let cfgRes;
  try {
    cfgRes = await fetchLocalKuboRpcApi(rpcBase, "config/show", {
      method: "POST",
      signal: AbortSignal.timeout(Number(options?.timeoutMs) > 0 ? Number(options.timeoutMs) : 4000),
    });
  } catch (err) {
    if (failClosed) {
      throw new Error(`Unable to query Kubo /api/v0/config/show at ${rpcBase}: ${err?.message || err}`);
    }
    return { verified: false, isolated: false, bootstrapCount: -1, routingType: "unreachable", peersCount: -1 };
  }

  if (cfgRes.status === 404 || cfgRes.status === 501) {
    if (allowMinimalStub) {
      return { verified: false, isolated: true, bootstrapCount: 0, routingType: "stub", peersCount: 0, minimalStub: true };
    }
    if (failClosed) {
      throw new Error(`Kubo /api/v0/config/show returned HTTP ${cfgRes.status} at ${rpcBase}; cannot confirm PNET isolation.`);
    }
    return { verified: false, isolated: false, bootstrapCount: -1, routingType: `http_${cfgRes.status}`, peersCount: -1 };
  }
  if (!cfgRes.ok) {
    if (failClosed) {
      throw new Error(`Kubo /api/v0/config/show failed with HTTP ${cfgRes.status} at ${rpcBase}.`);
    }
    return { verified: false, isolated: false, bootstrapCount: -1, routingType: `http_${cfgRes.status}`, peersCount: -1 };
  }

  const cfg = await readResponseJsonBounded(cfgRes, 2 * 1024 * 1024);
  const bootstrapList = Array.isArray(cfg?.Bootstrap) ? cfg.Bootstrap : cfg?.Bootstrap ? [cfg.Bootstrap] : [];
  const routingType = String(cfg?.Routing?.Type ?? "").trim().toLowerCase();

  let peersCount = null;
  let peersCheckOk = false;
  let peersErrorDetail = "";
  try {
    const peersRes = await fetchLocalKuboRpcApi(rpcBase, "swarm/peers", {
      method: "POST",
      signal: AbortSignal.timeout(3000),
    });
    if (peersRes.ok) {
      const peersJson = await readResponseJsonBounded(peersRes, MAX_IPFS_CONTROL_JSON_BYTES);
      if (peersJson && (Array.isArray(peersJson.Peers) || peersJson.Peers === null)) {
        peersCount = Array.isArray(peersJson.Peers) ? peersJson.Peers.length : 0;
        peersCheckOk = true;
      } else {
        peersErrorDetail = "malformed /api/v0/swarm/peers response (missing Peers array)";
      }
    } else if (peersRes.status === 404 && allowMinimalStub) {
      peersCount = 0;
      peersCheckOk = true;
    } else {
      peersErrorDetail = `/api/v0/swarm/peers returned HTTP ${peersRes.status}`;
    }
  } catch (err) {
    peersErrorDetail = `/api/v0/swarm/peers request failed: ${err?.message || err}`;
  }

  const bootstrapEmpty = bootstrapList.length === 0;
  const routingIsolated = routingType === "none";
  const peersIsolated = allowPrivateSwarmPeers || (peersCheckOk && peersCount === 0);
  const isolated = bootstrapEmpty && routingIsolated && peersIsolated;

  if (!isolated && failClosed) {
    const violations = [];
    if (!bootstrapEmpty) violations.push(`Bootstrap has ${bootstrapList.length} public peer(s)`);
    if (!routingIsolated) violations.push(`Routing.Type="${cfg?.Routing?.Type ?? "unset"}" (expected "none")`);
    if (!peersIsolated) {
      violations.push(
        peersCheckOk
          ? `Swarm has ${peersCount} active peer(s) (expected 0)`
          : `Swarm peer check failed closed (${peersErrorDetail})`
      );
    }
    const pnetErr = new Error(
      `[IPFS PNET Security Violation] Local Kubo daemon at ${rpcBase} is NOT isolated (${violations.join(", ")}). ` +
        `Run Kubo with LIBP2P_FORCE_PNET=1, Routing.Type="none", and Bootstrap=[] before pinning genomic artifacts.`
    );
    pnetErr.publicKuboDetected = true;
    throw pnetErr;
  }

  return {
    verified: true,
    isolated,
    bootstrapCount: bootstrapList.length,
    routingType: routingType || "unset",
    peersCount: peersCheckOk ? peersCount : -1,
  };
}

// IPFS-06: Staged upload ownership registry, per-multihash mutex, and composite-keyed
// `vault_upload_receipts` (`chainId:registry:kuboOrigin:account:mintSessionId:cid`) for
// synchronized resume-mint <-> orphan-pin GC on Local Kubo (zero race window, shared-CID safe).
const stagedOrphanUploadsByAccount = new Map();
const vaultUploadReceipts = new Map();
const multihashPinLockChains = new Map();
const LOCAL_KUBO_RECEIPTS_STORAGE_KEY = "GENOCHAIN_VAULT_UPLOAD_RECEIPTS_V1";
const DEFAULT_LOCAL_KUBO_HOLD_SEC = 3600;
const DEFAULT_LOCAL_KUBO_MAX_COMMIT_HOLD_SEC = 7200;

function getBrowserLocalStorageSafe() {
  try {
    if (typeof window !== "undefined" && window.localStorage) {
      return window.localStorage;
    }
  } catch {}
  return null;
}

function syncVaultUploadReceiptsFromStorage() {
  const ls = getBrowserLocalStorageSafe();
  if (!ls) return;
  try {
    const raw = ls.getItem(LOCAL_KUBO_RECEIPTS_STORAGE_KEY);
    if (!raw) return;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return;
    vaultUploadReceipts.clear();
    for (const [k, rec] of Object.entries(parsed)) {
      if (rec && typeof rec === "object" && typeof rec.cid === "string" && typeof rec.holdUntil === "number") {
        vaultUploadReceipts.set(k, rec);
      }
    }
  } catch {}
}

function persistVaultUploadReceiptsToStorage() {
  const ls = getBrowserLocalStorageSafe();
  if (!ls) return;
  try {
    const entries = Array.from(vaultUploadReceipts.entries());
    const bounded = entries.length > 256 ? entries.slice(entries.length - 256) : entries;
    ls.setItem(LOCAL_KUBO_RECEIPTS_STORAGE_KEY, JSON.stringify(Object.fromEntries(bounded)));
  } catch {}
}

function normalizeAccountKey(account) {
  return typeof account === "string" && /^0x[0-9a-fA-F]{40}$/.test(account.trim())
    ? account.trim().toLowerCase()
    : "";
}

function canonicalPinMutexKey(cidOrMh) {
  const s = typeof cidOrMh === "string" ? cidOrMh.trim() : "";
  if (!s) return "";
  if (/^[0-9a-f]{64}$/i.test(s)) return s.toLowerCase();
  const mh = extractSha256MultihashHex(s);
  return mh ? mh.toLowerCase() : s;
}

/**
 * IPFS-06: Acquire per-multihash mutual exclusion in strict lexicographical sorted order
 * (anti-deadlock) across BOTH in-process async tasks AND cross-tab browser `navigator.locks`
 * (when available). Used by both `checkAndHoldLocalKuboMintSessionPins` and `gcUnreferencedOrphanPins`.
 */
export async function withMultihashPinMutex(multihashesOrCids, fn) {
  if (typeof fn !== "function") {
    throw new Error("withMultihashPinMutex requires a callback function.");
  }
  const list = Array.isArray(multihashesOrCids) ? multihashesOrCids : [multihashesOrCids];
  const sortedKeys = Array.from(new Set(list.map(canonicalPinMutexKey).filter(Boolean))).sort();
  if (sortedKeys.length === 0) {
    return await fn();
  }

  const acquireInProcess = async (idx, nextFn) => {
    if (idx >= sortedKeys.length) {
      return await nextFn();
    }
    const key = sortedKeys[idx];
    const prev = multihashPinLockChains.get(key) || Promise.resolve();
    let releaseSelf;
    const selfDone = new Promise((resolve) => {
      releaseSelf = resolve;
    });
    const tail = prev.catch(() => {}).then(() => selfDone);
    multihashPinLockChains.set(key, tail);
    await prev.catch(() => {});
    try {
      return await acquireInProcess(idx + 1, nextFn);
    } finally {
      releaseSelf();
      if (multihashPinLockChains.get(key) === tail) {
        multihashPinLockChains.delete(key);
      }
    }
  };

  const hasWebLocks =
    typeof navigator !== "undefined" &&
    navigator &&
    navigator.locks &&
    typeof navigator.locks.request === "function";

  const acquireWebLocks = async (idx, leafFn) => {
    if (!hasWebLocks || idx >= sortedKeys.length) {
      return await leafFn();
    }
    const lockName = `genochain-kubo-pin:${sortedKeys[idx]}`;
    return await navigator.locks.request(lockName, async () => acquireWebLocks(idx + 1, leafFn));
  };

  return await acquireInProcess(0, () => acquireWebLocks(0, fn));
}

function buildUploadReceiptKey({ chainId = 31337, registryAddress = "", kuboOrigin = "", account = "", mintSessionId = "", cid = "" }) {
  const cId = String(chainId ?? 31337).trim();
  const regL = String(registryAddress || "").trim().toLowerCase();
  const origL = String(kuboOrigin || "").trim().toLowerCase().replace(/\/+$/, "");
  const acctL = normalizeAccountKey(account);
  const sess = String(mintSessionId || "").trim();
  const cleanCid = String(cid || "").trim();
  return `${cId}:${regL}:${origL}:${acctL}:${sess}:${cleanCid}`;
}

function resolveNowMs(nowMs) {
  if (nowMs === null || nowMs === undefined || nowMs === "") return Date.now();
  const parsed = Number(nowMs);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : Date.now();
}

export async function recordMintSessionUploadReceipt({
  account,
  chainId = 31337,
  registryAddress = "",
  kuboOrigin = "",
  mintSessionId,
  cids = [],
  stage = "uploaded",
  commitHash = "",
  registerTxHash = "",
  holdSec = DEFAULT_LOCAL_KUBO_HOLD_SEC,
  maxCommitHoldSec = DEFAULT_LOCAL_KUBO_MAX_COMMIT_HOLD_SEC,
  nowMs = null,
} = {}) {
  const acct = normalizeAccountKey(account);
  const sess = String(mintSessionId || "").trim();
  if (!acct || !sess || !Array.isArray(cids)) {
    return { recorded: 0, holdUntil: 0 };
  }
  const cleanCids = Array.from(
    new Set(cids.map((c) => (typeof c === "string" ? c.trim() : "")).filter((c) => isValidCanonicalIpfsCid(c)))
  );
  if (cleanCids.length === 0) return { recorded: 0, holdUntil: 0 };
  const now = resolveNowMs(nowMs);
  const effHoldMs = Math.max(1000, Number(holdSec) * 1000);
  const effMaxMs = Math.max(effHoldMs, Number(maxCommitHoldSec) * 1000);
  const origin = kuboOrigin || getKuboRpcEndpoint() || "local-kubo";

  return await withMultihashPinMutex(cleanCids, async () => {
    syncVaultUploadReceiptsFromStorage();
    recordStagedOrphanUpload(acct, cleanCids);
    let minHoldUntil = Infinity;
    for (const cid of cleanCids) {
      const key = buildUploadReceiptKey({
        chainId,
        registryAddress,
        kuboOrigin: origin,
        account: acct,
        mintSessionId: sess,
        cid,
      });
      const existing = vaultUploadReceipts.get(key);
      const createdAt = existing?.createdAt ?? now;
      const holdUntil = Math.min(now + effHoldMs, createdAt + effMaxMs);
      vaultUploadReceipts.set(key, {
        key,
        chainId: String(chainId ?? 31337),
        registryAddress: String(registryAddress || "").trim().toLowerCase(),
        kuboOrigin: String(origin).trim().toLowerCase().replace(/\/+$/, ""),
        account: acct,
        mintSessionId: sess,
        cid,
        multihash: canonicalPinMutexKey(cid),
        stage: String(stage || "uploaded"),
        commitHash: String(commitHash || existing?.commitHash || ""),
        registerTxHash: String(registerTxHash || existing?.registerTxHash || ""),
        createdAt,
        updatedAt: now,
        holdUntil,
      });
      if (holdUntil < minHoldUntil) minHoldUntil = holdUntil;
    }
    persistVaultUploadReceiptsToStorage();
    return { recorded: cleanCids.length, holdUntil: Number.isFinite(minHoldUntil) ? minHoldUntil : 0 };
  });
}

export async function clearMintSessionUploadReceipt({
  account,
  chainId = null,
  registryAddress = null,
  kuboOrigin = null,
  mintSessionId,
  cids = null,
} = {}) {
  const acct = normalizeAccountKey(account);
  const sess = String(mintSessionId || "").trim();
  if (!acct || !sess) return 0;
  syncVaultUploadReceiptsFromStorage();
  const cidFilter = Array.isArray(cids)
    ? new Set(cids.map((c) => (typeof c === "string" ? c.trim() : "")).filter(Boolean))
    : null;
  const toDeleteKeys = [];
  const lockTargets = [];
  for (const [k, rec] of vaultUploadReceipts.entries()) {
    if (rec.account !== acct || rec.mintSessionId !== sess) continue;
    if (chainId !== null && chainId !== undefined && rec.chainId !== String(chainId)) continue;
    if (registryAddress && rec.registryAddress !== String(registryAddress).trim().toLowerCase()) continue;
    if (kuboOrigin && rec.kuboOrigin !== String(kuboOrigin).trim().toLowerCase().replace(/\/+$/, "")) continue;
    if (cidFilter && !cidFilter.has(rec.cid)) continue;
    toDeleteKeys.push(k);
    lockTargets.push(rec.cid);
  }
  if (toDeleteKeys.length === 0) return 0;
  return await withMultihashPinMutex(lockTargets, async () => {
    syncVaultUploadReceiptsFromStorage();
    let removed = 0;
    for (const k of toDeleteKeys) {
      if (vaultUploadReceipts.delete(k)) removed += 1;
    }
    persistVaultUploadReceiptsToStorage();
    return removed;
  });
}

export function listMintSessionUploadReceipts(account = null) {
  const acct = account ? normalizeAccountKey(account) : "";
  const out = [];
  for (const rec of vaultUploadReceipts.values()) {
    if (!acct || rec.account === acct) out.push({ ...rec });
  }
  return out;
}

export function hasActiveLocalMintSessionForMultihash(cidOrMh, nowMs = null) {
  const targetMh = canonicalPinMutexKey(cidOrMh);
  if (!targetMh) return false;
  const now = resolveNowMs(nowMs);
  for (const rec of vaultUploadReceipts.values()) {
    if ((rec.multihash === targetMh || rec.cid === cidOrMh) && rec.holdUntil > now) {
      return true;
    }
  }
  return false;
}

function createAbortError(message = "The operation was aborted.") {
  const err = new Error(message);
  err.name = "AbortError";
  err.code = "ABORT_ERR";
  return err;
}

function createCombinedAbortSignal(timeoutMs, externalSignal = null) {
  const controller = new AbortController();
  let timerId = null;
  let onExternalAbort = null;
  const cleanup = () => {
    if (timerId !== null) {
      clearTimeout(timerId);
      timerId = null;
    }
    if (externalSignal && onExternalAbort && typeof externalSignal.removeEventListener === "function") {
      externalSignal.removeEventListener("abort", onExternalAbort);
      onExternalAbort = null;
    }
  };
  if (externalSignal) {
    if (externalSignal.aborted) {
      controller.abort(externalSignal.reason || createAbortError());
      return { signal: controller.signal, cleanup };
    }
    if (typeof externalSignal.addEventListener === "function") {
      onExternalAbort = () => {
        controller.abort(externalSignal.reason || createAbortError());
        cleanup();
      };
      externalSignal.addEventListener("abort", onExternalAbort, { once: true });
    }
  }
  if (Number(timeoutMs) > 0 && Number.isFinite(Number(timeoutMs))) {
    timerId = setTimeout(() => {
      controller.abort(new DOMException("The operation timed out.", "TimeoutError"));
      cleanup();
    }, Number(timeoutMs));
    if (typeof timerId.unref === "function") {
      timerId.unref();
    }
  }
  return { signal: controller.signal, cleanup };
}

function isHttpBrowserOrigin() {
  return (
    typeof window !== "undefined" &&
    Boolean(window.location) &&
    typeof window.location.origin === "string" &&
    /^https?:\/\//i.test(window.location.origin)
  );
}

async function fetchLocalKuboRpcApi(rpcBase, apiSubpath, fetchInit = {}) {
  const cleanSubpath = String(apiSubpath || "").replace(/^\/+/, "");
  const directUrl = rpcBase === "/ipfs-rpc"
    ? (DEFAULT_KUBO_RPC ? `${DEFAULT_KUBO_RPC}/api/v0/${cleanSubpath}` : `/ipfs-rpc/${cleanSubpath}`)
    : `${rpcBase}/api/v0/${cleanSubpath}`;
  const isBrowser = typeof window !== "undefined";
  const isLocalDefault = isLocalRawKuboRpc(rpcBase);
  if (!isBrowser || !isLocalDefault) {
    return await fetch(directUrl, fetchInit);
  }
  const proxyUrl = `/ipfs-rpc/${cleanSubpath}`;
  let res = null;
  let proxyErr = null;
  try {
    res = await fetch(proxyUrl, fetchInit);
  } catch (err) {
    proxyErr = err;
    res = null;
  }
  if (proxyErr) {
    if (!isHttpBrowserOrigin() && directUrl !== proxyUrl) {
      return await fetch(directUrl, fetchInit);
    }
    throw proxyErr;
  }
  const isHtmlFallback =
    Boolean(res?.ok) &&
    (res.headers?.get?.("content-type") || "").toLowerCase().includes("text/html");
  if ((res.status === 404 || res.status === 405 || res.status === 501 || isHtmlFallback) && directUrl !== proxyUrl) {
    return await fetch(directUrl, fetchInit);
  }
  return res;
}

async function queryLocalKuboRecursivePinSet(rpcBase, options = {}) {
  const { signal, cleanup } = createCombinedAbortSignal(8000, options?.signal || null);
  let res;
  try {
    res = await fetchLocalKuboRpcApi(rpcBase, "pin/ls?type=recursive", {
      method: "POST",
      signal,
    });
  } finally {
    cleanup();
  }
  if (!res.ok) {
    throw new Error(`Kubo /api/v0/pin/ls returned HTTP ${res.status}`);
  }
  const payload = await readResponseJsonBounded(res, MAX_IPFS_CONTROL_JSON_BYTES);
  if (
    !payload ||
    typeof payload !== "object" ||
    Array.isArray(payload) ||
    !Object.prototype.hasOwnProperty.call(payload, "Keys") ||
    (payload.Keys !== null && (typeof payload.Keys !== "object" || Array.isArray(payload.Keys)))
  ) {
    throw new Error("Malformed JSON payload from Kubo /api/v0/pin/ls (missing Keys object).");
  }
  const keysObj = payload.Keys && typeof payload.Keys === "object" ? payload.Keys : {};
  const pinCids = new Set(Object.keys(keysObj));
  const pinMhs = new Set();
  for (const c of pinCids) {
    const mh = extractSha256MultihashHex(c);
    if (mh) pinMhs.add(mh.toLowerCase());
  }
  return { pinCids, pinMhs };
}

/**
 * IPFS-06: Read-only 3-CID pin availability check on Local Kubo (/api/v0/pin/ls?type=recursive).
 * NEVER mutates `vaultUploadReceipts` or checks `holdUntil`.
 * Returns:
 * - { ipfsStatus: "available", missingCids: [] }
 * - { ipfsStatus: "missing", missingCids: [...] }
 * - { ipfsStatus: "unverified", missingCids: [], error }
 */
export async function checkLocalKuboPinsReadOnly({ cids = [], kuboRpc = null, signal = null } = {}) {
  const cleanCids = Array.isArray(cids)
    ? Array.from(
        new Set(cids.map((c) => (typeof c === "string" ? c.trim() : "")).filter((c) => isValidCanonicalIpfsCid(c)))
      )
    : [];
  if (cleanCids.length === 0) {
    return { ipfsStatus: "unverified", missingCids: [], error: "No valid canonical CIDs provided." };
  }
  const resolvedRpc = normalizeKuboEndpoint(
    kuboRpc !== null && kuboRpc !== undefined ? kuboRpc : getKuboRpcEndpoint(),
    null
  );
  if (!resolvedRpc) {
    return { ipfsStatus: "unverified", missingCids: [], error: "No valid Kubo RPC endpoint configured." };
  }
  const rpcBase = stripTrailingKuboApiV0(resolvedRpc);
  try {
    const pinSet = await queryLocalKuboRecursivePinSet(rpcBase, { signal });
    const missingCids = [];
    for (const cid of cleanCids) {
      const mh = canonicalPinMutexKey(cid);
      const alive = pinSet.pinCids.has(cid) || (mh && pinSet.pinMhs.has(mh));
      if (!alive) missingCids.push(cid);
    }
    return missingCids.length === 0
      ? { ipfsStatus: "available", missingCids: [] }
      : { ipfsStatus: "missing", missingCids };
  } catch (err) {
    return {
      ipfsStatus: "unverified",
      missingCids: [],
      error: err?.message || String(err || "Kubo /api/v0/pin/ls query failed"),
    };
  }
}

/**
 * IPFS-06: Atomically check live Local Kubo recursive pins AND extend `vault_upload_receipts` lease
 * under `withMultihashPinMutex(cids, ...)` so concurrent `gcUnreferencedOrphanPins` can NEVER unpin
 * a CID immediately after resume sees `pinsAlive: true`.
 */
export async function checkAndHoldLocalKuboMintSessionPins({
  account,
  chainId = 31337,
  registryAddress = "",
  kuboRpc = null,
  mintSessionId,
  cids = [],
  stage = "committed",
  commitHash = "",
  holdSec = DEFAULT_LOCAL_KUBO_HOLD_SEC,
  maxCommitHoldSec = DEFAULT_LOCAL_KUBO_MAX_COMMIT_HOLD_SEC,
  nowMs = null,
  preExtendHook = null,
} = {}) {
  const acct = normalizeAccountKey(account);
  const sess = String(mintSessionId || "").trim();
  const cleanCids = Array.isArray(cids)
    ? Array.from(
        new Set(cids.map((c) => (typeof c === "string" ? c.trim() : "")).filter((c) => isValidCanonicalIpfsCid(c)))
      )
    : [];
  if (!acct || !sess || cleanCids.length === 0) {
    return { pinsAlive: false, missingCids: cleanCids, holdUntil: 0 };
  }
  const resolvedRpc = normalizeKuboEndpoint(kuboRpc !== null && kuboRpc !== undefined ? kuboRpc : getKuboRpcEndpoint(), null);
  if (!resolvedRpc) {
    return { pinsAlive: false, missingCids: cleanCids, holdUntil: 0 };
  }
  const rpcBase = stripTrailingKuboApiV0(resolvedRpc);
  const now = resolveNowMs(nowMs);
  const effHoldMs = Math.max(1000, Number(holdSec) * 1000);
  const effMaxMs = Math.max(effHoldMs, Number(maxCommitHoldSec) * 1000);

  return await withMultihashPinMutex(cleanCids, async () => {
    syncVaultUploadReceiptsFromStorage();
    let pinSet;
    try {
      pinSet = await queryLocalKuboRecursivePinSet(rpcBase);
    } catch {
      return { pinsAlive: false, missingCids: cleanCids, holdUntil: 0 };
    }
    const missingCids = [];
    for (const cid of cleanCids) {
      const mh = canonicalPinMutexKey(cid);
      const alive = pinSet.pinCids.has(cid) || (mh && pinSet.pinMhs.has(mh));
      if (!alive) missingCids.push(cid);
    }
    if (missingCids.length > 0) {
      // Re-hydrate concurrent cross-tab localStorage updates for unrelated CIDs before mutating & persisting.
      syncVaultUploadReceiptsFromStorage();
      for (const cid of cleanCids) {
        const key = buildUploadReceiptKey({
          chainId,
          registryAddress,
          kuboOrigin: resolvedRpc,
          account: acct,
          mintSessionId: sess,
          cid,
        });
        vaultUploadReceipts.delete(key);
      }
      persistVaultUploadReceiptsToStorage();
      return { pinsAlive: false, missingCids, holdUntil: 0 };
    }

    if (typeof preExtendHook === "function") {
      await preExtendHook(cleanCids);
    }

    // Re-hydrate concurrent cross-tab localStorage updates added during /api/v0/pin/ls or preExtendHook
    // right before applying our locked-multihash mutations and persisting back to localStorage.
    syncVaultUploadReceiptsFromStorage();

    let minHoldUntil = Infinity;
    const updates = [];
    for (const cid of cleanCids) {
      const key = buildUploadReceiptKey({
        chainId,
        registryAddress,
        kuboOrigin: resolvedRpc,
        account: acct,
        mintSessionId: sess,
        cid,
      });
      const existing = vaultUploadReceipts.get(key);
      const createdAt = existing?.createdAt ?? now;
      const holdUntil = Math.min(now + effHoldMs, createdAt + effMaxMs);
      if (holdUntil <= now) {
        missingCids.push(cid);
      }
      updates.push({ key, cid, createdAt, holdUntil, existing });
      if (holdUntil < minHoldUntil) minHoldUntil = holdUntil;
    }
    if (missingCids.length > 0) {
      for (const u of updates) vaultUploadReceipts.delete(u.key);
      persistVaultUploadReceiptsToStorage();
      return { pinsAlive: false, missingCids, holdUntil: 0, reason: "max_commit_hold_expired" };
    }
    recordStagedOrphanUpload(acct, cleanCids);
    for (const u of updates) {
      vaultUploadReceipts.set(u.key, {
        key: u.key,
        chainId: String(chainId ?? 31337),
        registryAddress: String(registryAddress || "").trim().toLowerCase(),
        kuboOrigin: String(resolvedRpc).trim().toLowerCase().replace(/\/+$/, ""),
        account: acct,
        mintSessionId: sess,
        cid: u.cid,
        multihash: canonicalPinMutexKey(u.cid),
        stage: String(stage || "committed"),
        commitHash: String(commitHash || u.existing?.commitHash || ""),
        createdAt: u.createdAt,
        updatedAt: now,
        holdUntil: u.holdUntil,
      });
    }
    persistVaultUploadReceiptsToStorage();
    return {
      pinsAlive: true,
      missingCids: [],
      holdUntil: Number.isFinite(minHoldUntil) ? minHoldUntil : 0,
    };
  });
}

/**
 * IPFS-06: Synchronize mint-session pin state or execute `resume_check_and_hold` against
 * a configured Private IPFS SIWE Gateway (`POST /api/v0/upload/mint-state`).
 */
export async function syncPrivateGatewayMintState({
  gatewayUrl = "",
  signer,
  account = "",
  chainId = 31337,
  registryAddress = "",
  mintSessionId,
  action = "state",
  mintStage = "uploaded",
  cids = [],
  dataId = null,
  commitHash = "",
  commitTxHash = "",
  registerTxHash = "",
  holdSec = null,
  signal = null,
} = {}) {
  const gwBase = stripTrailingIpfsGatewaySuffix(gatewayUrl || getExplicitKuboGatewayEndpoint() || "");
  if (!gwBase || !signer) return null;
  if (signal?.aborted) {
    throw signal.reason || createAbortError();
  }
  const targetUrl = `${gwBase}/api/v0/upload/mint-state`;
  const bodyObj = {
    mintSessionId: String(mintSessionId || "").trim(),
    action: String(action || "state").trim(),
    mintStage: String(mintStage || "uploaded").trim(),
    cids: Array.isArray(cids) ? cids : [],
    ...(dataId !== null && dataId !== undefined && Number.isFinite(Number(dataId))
      ? { dataId: Number(dataId) }
      : {}),
    ...(commitHash ? { commitHash: String(commitHash) } : {}),
    ...(commitTxHash ? { commitTxHash: String(commitTxHash) } : {}),
    ...(registerTxHash ? { registerTxHash: String(registerTxHash) } : {}),
    ...(holdSec !== null && holdSec !== undefined ? { holdSec: Number(holdSec) } : {}),
  };
  const bodyBytes = new TextEncoder().encode(JSON.stringify(bodyObj));
  const cryptoApi = typeof window !== "undefined" && window.crypto ? window.crypto : globalThis.crypto;
  const digestBuf = await cryptoApi.subtle.digest("SHA-256", bodyBytes);
  const shaHex = bytesToHex(new Uint8Array(digestBuf));
  const siweHeaders = await buildSiweGatewayHeaders({
    signer,
    address: account,
    chainId,
    registryAddress,
    action: "upload",
    contentSha256: shaHex,
    gatewayUrl: gwBase,
    uri: targetUrl,
  });
  const { signal: combinedSignal, cleanup } = createCombinedAbortSignal(15_000, signal);
  let res;
  try {
    res = await fetch(targetUrl, {
      method: "POST",
      headers: { ...siweHeaders, "Content-Type": "application/json" },
      body: bodyBytes,
      signal: combinedSignal,
    });
  } finally {
    cleanup();
  }
  const json = await readResponseJsonBounded(res, MAX_IPFS_CONTROL_JSON_BYTES).catch(() => ({}));
  if (!res.ok) {
    const err = new Error(json?.error || `Private Gateway /api/v0/upload/mint-state returned HTTP ${res.status}`);
    err.status = res.status;
    throw err;
  }
  return json;
}

export function recordStagedOrphanUpload(account, cids) {
  const acct = normalizeAccountKey(account);
  if (!acct || !Array.isArray(cids)) return;
  let set = stagedOrphanUploadsByAccount.get(acct);
  if (!set) {
    set = new Set();
    stagedOrphanUploadsByAccount.set(acct, set);
  }
  for (const rawCid of cids) {
    const cid = typeof rawCid === "string" ? rawCid.trim() : "";
    if (isValidCanonicalIpfsCid(cid)) {
      set.add(cid);
    }
  }
}

export function clearStagedOrphanUpload(account, cids = null) {
  const acct = normalizeAccountKey(account);
  if (!acct) return;
  if (!cids) {
    stagedOrphanUploadsByAccount.delete(acct);
    return;
  }
  const set = stagedOrphanUploadsByAccount.get(acct);
  if (!set) return;
  for (const rawCid of cids) {
    const cid = typeof rawCid === "string" ? rawCid.trim() : "";
    if (cid) set.delete(cid);
  }
  if (set.size === 0) stagedOrphanUploadsByAccount.delete(acct);
}

export function getStagedOrphanUploads(account) {
  const acct = normalizeAccountKey(account);
  if (!acct) return [];
  return Array.from(stagedOrphanUploadsByAccount.get(acct) || []);
}

/**
 * IPFS-06: Strictly match ONLY explicit ERC-721 nonexistent-token reverts for `expectedTokenId`:
 *  - OZ v5 custom error `ERC721NonexistentToken(uint256)` (`0x7e273289` + exact 32-byte ABI uint256 `expectedTokenId`)
 *  - OZ v4 standard revert messages (`"ERC721: invalid token ID"` / `"nonexistent token"`)
 * All other errors (RPC outages, gas errors, or mismatched tokenId reverts) MUST fail closed.
 */
export function isExplicitNonexistentTokenRevert(err, expectedTokenId) {
  if (!err || typeof err !== "object") return false;
  let expectedTid = null;
  try {
    if (expectedTokenId !== null && expectedTokenId !== undefined && expectedTokenId !== "") {
      const parsed = BigInt(expectedTokenId);
      if (parsed >= 0n) expectedTid = parsed;
    }
  } catch {
    expectedTid = null;
  }

  const rawDataCandidates = [
    err.data,
    err.info?.error?.data,
    err.error?.data,
    err.cause?.data,
    err.revert?.data,
    err.info?.data,
  ].filter((v) => typeof v === "string" && v.trim().startsWith("0x"));

  for (const rawHex of rawDataCandidates) {
    const cleanHex = rawHex.trim().toLowerCase();
    if (cleanHex.startsWith("0x7e273289")) {
      if (cleanHex.length !== 74 || expectedTid === null) {
        return false;
      }
      const revertedTid = BigInt(`0x${cleanHex.slice(10)}`);
      return revertedTid === expectedTid;
    }
  }

  if (err.revert && err.revert.name === "ERC721NonexistentToken") {
    const revArg = err.revert.args?.[0];
    if (revArg === undefined || revArg === null || expectedTid === null) return false;
    try {
      return BigInt(revArg) === expectedTid;
    } catch {
      return false;
    }
  }

  const msgText = [err.reason, err.shortMessage, err.message, err.info?.error?.message]
    .filter((s) => typeof s === "string" && s.length > 0)
    .join(" ");
  const inlineHexMatch = msgText.match(/0x7e273289([0-9a-fA-F]{64})/);
  if (inlineHexMatch) {
    if (expectedTid === null) return false;
    return BigInt(`0x${inlineHexMatch[1]}`) === expectedTid;
  }
  if (/0x7e273289/i.test(msgText)) {
    return false;
  }

  if (/ERC721:\s*invalid token ID/i.test(msgText) || /nonexistent token/i.test(msgText)) {
    return true;
  }
  return false;
}

/**
 * IPFS-06: Safely garbage-collect orphan pins ONLY after verifying:
 *   1. Caller `account` owns the staged orphan upload (or is explicitly authorized in `provenOwnerMap`).
 *   2. Zero datasets on-chain (`1..dataCount()`, across all lifecycle states & canonical SHA-256 multihashes)
 *      and zero provenance references still point to the CID.
 * Shared CIDs referenced by another dataset are NEVER unpinned.
 */
export async function gcUnreferencedOrphanPins({
  account,
  registry,
  nft = null,
  kuboRpc = null,
  candidateCids = null,
  provenOwnerMap = null,
  additionalReferencedCids = null,
  nowMs = null,
  preUnpinHook = null,
} = {}) {
  const acct = normalizeAccountKey(account);
  if (!acct) {
    throw new Error("gcUnreferencedOrphanPins requires a valid 0x-prefixed EVM account.");
  }
  if (!registry || typeof registry.dataCount !== "function" || typeof registry.getGenomicData !== "function") {
    throw new Error("gcUnreferencedOrphanPins requires a connected GenomicsRegistry contract to verify 0 on-chain references.");
  }
  const resolvedRpc = normalizeKuboEndpoint(kuboRpc !== null && kuboRpc !== undefined ? kuboRpc : getKuboRpcEndpoint(), null);
  if (!resolvedRpc) {
    throw new Error("gcUnreferencedOrphanPins requires a valid Local Kubo RPC endpoint.");
  }
  const rpcBase = stripTrailingKuboApiV0(resolvedRpc);

  const ownedSet = stagedOrphanUploadsByAccount.get(acct) || new Set();
  const candidates = Array.isArray(candidateCids)
    ? candidateCids.map((c) => String(c || "").trim()).filter(Boolean)
    : Array.from(ownedSet);

  const referencedCids = new Set();
  const referencedDigests = new Set();
  const markReferenced = (rawVal) => {
    const clean = String(rawVal || "").trim().replace(/^ipfs:\/\//i, "").trim();
    if (!clean) return;
    referencedCids.add(clean);
    const mh = extractSha256MultihashHex(clean);
    if (mh) referencedDigests.add(mh);
  };

  if (additionalReferencedCids) {
    for (const extra of additionalReferencedCids) markReferenced(extra);
  }

  let totalCount = 0;
  const scanOnChainRefsThrough = async (targetCount) => {
    for (let id = totalCount + 1; id <= targetCount; id += 1) {
      const d = await registry.getGenomicData(id);
      // GenomicData struct layout: [0]=dataId, [1]=tokenId, [2]=currentOwner, [3]=rawDataHash,
      // [4]=rawCiphertextCid, [5]=summaryCiphertextCid, [6]=metadataCid
      markReferenced(d?.rawCiphertextCid ?? d?.[4]);
      markReferenced(d?.summaryCiphertextCid ?? d?.[5]);
      markReferenced(d?.metadataCid ?? d?.[6]);
      if (nft && typeof nft.tokenURI === "function") {
        const expectedTokenId = d?.tokenId ?? d?.[1] ?? id;
        try {
          const uri = await nft.tokenURI(expectedTokenId);
          markReferenced(uri);
        } catch (uriErr) {
          if (!isExplicitNonexistentTokenRevert(uriErr, expectedTokenId)) {
            throw uriErr;
          }
        }
      }
    }
    totalCount = targetCount;
  };
  await scanOnChainRefsThrough(Number(await registry.dataCount()));

  const removed = [];
  const skippedReferenced = [];
  const skippedUnauthorized = [];
  const skippedActiveSession = [];

  for (const cid of candidates) {
    if (!isValidCanonicalIpfsCid(cid)) continue;
    const provenOwner = provenOwnerMap instanceof Map
      ? normalizeAccountKey(provenOwnerMap.get(cid))
      : provenOwnerMap && typeof provenOwnerMap === "object"
        ? normalizeAccountKey(provenOwnerMap[cid])
        : "";
    const isAuthorized = ownedSet.has(cid) || (provenOwner !== "" && provenOwner === acct);
    if (!isAuthorized) {
      skippedUnauthorized.push(cid);
      continue;
    }

    // IPFS-06: Wrap fresh on-chain re-check + cross-tab session re-check + /api/v0/pin/rm strictly inside per-multihash mutex!
    await withMultihashPinMutex([cid], async () => {
      syncVaultUploadReceiptsFromStorage();
      const latestCount = Number(await registry.dataCount());
      if (latestCount > totalCount) {
        await scanOnChainRefsThrough(latestCount);
      }
      const checkNow = resolveNowMs(nowMs);
      const digestHex = extractSha256MultihashHex(cid);
      const isStillReferenced = referencedCids.has(cid) || (digestHex !== null && referencedDigests.has(digestHex));
      if (isStillReferenced) {
        skippedReferenced.push(cid);
        return;
      }
      if (hasActiveLocalMintSessionForMultihash(cid, checkNow)) {
        skippedActiveSession.push(cid);
        return;
      }
      if (typeof preUnpinHook === "function") {
        await preUnpinHook(cid);
      }
      const rmRes = await fetchLocalKuboRpcApi(rpcBase, `pin/rm?arg=${encodeURIComponent(cid)}`, {
        method: "POST",
        signal: AbortSignal.timeout(10_000),
      });
      if (rmRes.ok) {
        removed.push(cid);
        ownedSet.delete(cid);
        // Re-hydrate concurrent cross-tab localStorage updates added during /api/v0/pin/rm before persisting.
        syncVaultUploadReceiptsFromStorage();
        const mhKey = canonicalPinMutexKey(cid);
        for (const [rk, rec] of Array.from(vaultUploadReceipts.entries())) {
          if ((rec.multihash === mhKey || rec.cid === cid) && rec.holdUntil <= checkNow) {
            vaultUploadReceipts.delete(rk);
          }
        }
        persistVaultUploadReceiptsToStorage();
      }
    });
  }
  if (ownedSet.size === 0) {
    stagedOrphanUploadsByAccount.delete(acct);
  }
  if (removed.length > 0) {
    clearKuboLocalRefsCache();
  }
  return { removed, skippedReferenced, skippedUnauthorized, skippedActiveSession };
}

/**
 * Fetch raw bytes from local Kubo IPFS node or configured Private IPFS SIWE Gateway.
 * Dynamically resolves gateway URL from environment/session configuration with Vite proxy support.
 * Never probes 127.0.0.1:5001 when VITE_KUBO_GATEWAY is configured without VITE_KUBO_RPC or on non-31337 chains.
 * @param {string} cid 
 * @param {string|null} [customGateway] 
 * @param {object} [options={}]
 * @returns {Promise<Uint8Array|null>}
 */
export async function fetchFromKuboGateway(cid, customGateway = null, options = {}) {
  const cleanCid = typeof cid === "string" ? cid.trim() : "";
  if (typeof fetch === "undefined" || !cleanCid) return null;
  const externalSignal = options?.signal || null;
  if (externalSignal?.aborted) {
    throw externalSignal.reason || createAbortError();
  }
  const fastOffline = Boolean(options?.fastOffline);
  const payloadTimeoutMs =
    Number(options?.timeoutMs) > 0 ? Number(options.timeoutMs) : 60_000;

  const explicitRpc = getExplicitKuboRpcEndpoint();
  const kuboRpc = normalizeKuboEndpoint(getKuboRpcEndpoint(), null);
  const explicitGw =
    customGateway && customGateway.trim().length > 0
      ? normalizeKuboGatewayEndpoint(customGateway.trim(), null)
      : getExplicitKuboGatewayEndpoint();
  const isPrivateGatewayConfigured = Boolean(explicitGw && !isLocalRawKuboGateway(explicitGw));
  const isBrowser = typeof window !== "undefined";

  // Step 1: Local Kubo RPC fast path (strictly skipped whenever a Private IPFS Gateway is configured — H-01)
  const shouldProbeKuboRpc = Boolean(kuboRpc && !isPrivateGatewayConfigured);
  if (shouldProbeKuboRpc) {
    const isLocalRpc = isLocalRawKuboRpc(kuboRpc);

    let skipRpcCat = false;
    if (fastOffline) {
      const refsState = await queryKuboLocalRefs(kuboRpc, isBrowser, isLocalRpc);
      if (externalSignal?.aborted) {
        throw externalSignal.reason || createAbortError();
      }
      if (!refsState.online) {
        if (!isPrivateGatewayConfigured) return null;
        skipRpcCat = true;
      } else if (refsState.supported && refsState.cids) {
        const hasDirect = refsState.cids.has(cleanCid);
        const digestHex = hasDirect ? null : extractSha256MultihashHex(cleanCid);
        const hasCanonical = digestHex !== null && refsState.cids.has(`sha256:${digestHex}`);
        if (!hasDirect && !hasCanonical && digestHex !== null) {
          if (!isPrivateGatewayConfigured) return null;
          skipRpcCat = true;
        }
      }
    }

    if (!skipRpcCat) {
      const rpcBase = stripTrailingKuboApiV0(kuboRpc);
      const rpcCandidates =
        isBrowser && isLocalRpc
          ? (DEFAULT_KUBO_RPC
              ? [
                  `/ipfs-rpc/cat?arg=${encodeURIComponent(cleanCid)}&offline=true`,
                  `${DEFAULT_KUBO_RPC}/api/v0/cat?arg=${encodeURIComponent(cleanCid)}&offline=true`,
                ]
              : [`/ipfs-rpc/cat?arg=${encodeURIComponent(cleanCid)}&offline=true`])
          : [`${rpcBase}/api/v0/cat?arg=${encodeURIComponent(cleanCid)}&offline=true`];

      for (const rpcUrl of rpcCandidates) {
        if (externalSignal?.aborted) {
          throw externalSignal.reason || createAbortError();
        }
        const { signal: rpcSignal, cleanup: cleanupRpcSig } = createCombinedAbortSignal(
          fastOffline ? 1500 : payloadTimeoutMs,
          externalSignal
        );
        try {
          const rpcRes = await fetch(rpcUrl, {
            method: "POST",
            signal: rpcSignal,
          });
          if (rpcRes.ok) {
            const ct = (rpcRes.headers?.get?.("content-type") || "").toLowerCase();
            if (ct.includes("text/html")) {
              continue;
            }
            const maxReadBytes =
              Number.isInteger(options?.maxBytes) && options.maxBytes > 0
                ? options.maxBytes
                : (fastOffline ? MAX_IPFS_CATALOG_BYTES : MAX_IPFS_PAYLOAD_BYTES);
            const bytes = await readResponseBytesBounded(rpcRes, maxReadBytes);
            const head = new TextDecoder("utf-8", { fatal: false })
              .decode(bytes.subarray(0, 64))
              .trimStart()
              .toLowerCase();
            if (head.startsWith("<!doctype html") || head.startsWith("<html")) {
              continue;
            }
            return bytes;
          }
          if (rpcRes.status === 500 && fastOffline && !isPrivateGatewayConfigured) {
            return null;
          }
        } catch (rpcErr) {
          if (externalSignal?.aborted || rpcErr?.name === "AbortError") {
            throw externalSignal?.reason || rpcErr;
          }
        } finally {
          cleanupRpcSig();
        }
      }
    }
  }

  if (fastOffline && !isPrivateGatewayConfigured) return null;

  // Step 2: Configured Private IPFS SIWE Gateway (or local Kubo HTTP gateway)
  const gateway =
    explicitGw ||
    (isNonLocalConfiguredChain()
      ? null
      : normalizeKuboGatewayEndpoint(getKuboGatewayEndpoint(), DEFAULT_KUBO_GATEWAY));
  if (!gateway) return null;
  const isLocalDefault = isLocalRawKuboGateway(gateway);

  const candidateUrls =
    isBrowser && isLocalDefault
      ? (DEFAULT_KUBO_GATEWAY
          ? [`/ipfs-gw/ipfs/${encodeURIComponent(cleanCid)}`, `${DEFAULT_KUBO_GATEWAY}/ipfs/${encodeURIComponent(cleanCid)}`]
          : [`/ipfs-gw/ipfs/${encodeURIComponent(cleanCid)}`])
      : [`${gateway}/ipfs/${encodeURIComponent(cleanCid)}`];

  let reqHeaders = options?.headers ? { ...options.headers } : {};
  const canSignSiwe =
    !isLocalDefault &&
    options?.signer &&
    typeof options.signer.signMessage === "function" &&
    Number(options?.dataId) > 0 &&
    Boolean(options?.registryAddress);
  if (canSignSiwe) {
    if (externalSignal?.aborted) {
      throw externalSignal.reason || createAbortError();
    }
    const siweHdrs = await buildSiweGatewayHeaders({
      signer: options.signer,
      address: options.account || options.address,
      cid: cleanCid,
      dataId: options.dataId,
      chainId: options.chainId,
      registryAddress: options.registryAddress,
      action: "fetch",
      gatewayUrl: gateway,
      domain: options.domain || "",
      uri: options.uri || "",
    });
    reqHeaders = { ...siweHdrs, ...reqHeaders };
  }

  const maxReadBytes =
    Number.isInteger(options?.maxBytes) && options.maxBytes > 0
      ? options.maxBytes
      : (fastOffline ? MAX_IPFS_CATALOG_BYTES : MAX_IPFS_PAYLOAD_BYTES);

  for (const url of candidateUrls) {
    if (externalSignal?.aborted) {
      throw externalSignal.reason || createAbortError();
    }
    const { signal: gwSignal, cleanup: cleanupGwSig } = createCombinedAbortSignal(payloadTimeoutMs, externalSignal);
    let res = null;
    try {
      const fetchInit = {
        signal: gwSignal,
      };
      if (Object.keys(reqHeaders).length > 0) {
        fetchInit.headers = reqHeaders;
      }
      res = await fetch(url, fetchInit);
    } catch (fetchErr) {
      if (externalSignal?.aborted || fetchErr?.name === "AbortError") {
        throw externalSignal?.reason || fetchErr;
      }
      if (!isLocalDefault) {
        const netErr = new Error(
          `Private IPFS Gateway fetch failed (${fetchErr?.message || "network or timeout error"}).`
        );
        netErr.status = 0;
        netErr.privateGatewayFailClosed = true;
        throw netErr;
      }
      continue;
    } finally {
      cleanupGwSig();
    }
    if (res.ok) {
      const contentType = (res.headers?.get?.("content-type") || "").toLowerCase();
      if (contentType.includes("text/html")) {
        if (!isLocalDefault) {
          const htmlErr = new Error("Private IPFS Gateway returned unexpected HTML response.");
          htmlErr.status = 502;
          htmlErr.nonRetryable = true;
          htmlErr.privateGatewayFailClosed = true;
          throw htmlErr;
        }
        continue;
      }
      let bytes;
      try {
        bytes = await readResponseBytesBounded(res, maxReadBytes);
      } catch (sizeErr) {
        if (!isLocalDefault) {
          sizeErr.status = 413;
          sizeErr.nonRetryable = true;
          sizeErr.privateGatewayFailClosed = true;
          throw sizeErr;
        }
        continue;
      }
      const head = new TextDecoder("utf-8", { fatal: false })
        .decode(bytes.subarray(0, 64))
        .trimStart()
        .toLowerCase();
      if (head.startsWith("<!doctype html") || head.startsWith("<html")) {
        if (!isLocalDefault) {
          const htmlErr = new Error("Private IPFS Gateway returned unexpected HTML document.");
          htmlErr.status = 502;
          htmlErr.nonRetryable = true;
          htmlErr.privateGatewayFailClosed = true;
          throw htmlErr;
        }
        continue;
      }
      return bytes;
    }
    // Strictly fail-closed on ALL non-2xx responses from a configured Private IPFS Gateway
    // (401, 403, 404, 429, 5xx — authenticated OR unauthenticated) so we NEVER leak private/revoked
    // genomic CIDs or client IPs to public third-party IPFS gateways or hang for 240s.
    if (!isLocalDefault) {
      let errDetail = `HTTP ${res.status}`;
      try {
        const errJson = await readResponseJsonBounded(res, MAX_IPFS_CONTROL_JSON_BYTES);
        if (errJson?.error) errDetail = `${errDetail}: ${errJson.error}`;
      } catch (_) {}
      const gwErr = new Error(
        res.status === 401 || res.status === 403
          ? `Private IPFS Gateway denied access (${errDetail}).`
          : `Private IPFS Gateway request failed (${errDetail}).`
      );
      gwErr.status = res.status;
      gwErr.privateGatewayFailClosed = true;
      if (res.status === 400 || res.status === 401 || res.status === 403 || res.status === 404 || res.status === 413) {
        gwErr.nonRetryable = true;
      }
      throw gwErr;
    }
  }
  return null;
}