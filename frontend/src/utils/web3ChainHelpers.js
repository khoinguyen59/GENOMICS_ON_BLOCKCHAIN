/**
 * @file web3ChainHelpers.js
 * @description Pure EIP-1193 chain validation, post-addChain verification, and wire telemetry helpers (FE-02, FE-03, FE-06).
 */

/**
 * Enforce exact target chain ID match (rejects Ganache 1337 / 0x539 when configuredChainId === 31337).
 * @param {string|number} chainIdHexOrNum
 * @param {number} configuredChainId
 * @param {boolean} [hasValidChainConfig=true]
 * @returns {boolean}
 */
export function isExactTargetChain(chainIdHexOrNum, configuredChainId, hasValidChainConfig = true) {
  if (!hasValidChainConfig || !Number.isSafeInteger(Number(configuredChainId)) || Number(configuredChainId) <= 0) {
    return false;
  }
  if (chainIdHexOrNum === null || chainIdHexOrNum === undefined || chainIdHexOrNum === "" || typeof chainIdHexOrNum === "boolean") {
    return false;
  }
  const parsed = Number(chainIdHexOrNum);
  return Number.isSafeInteger(parsed) && parsed === Number(configuredChainId);
}

/**
 * Ensure an EIP-1193 wallet provider is on the exact configured chain, re-querying `eth_chainId`
 * after BOTH `wallet_switchEthereumChain` AND `wallet_addEthereumChain` (FE-03).
 */
export async function ensureWalletOnConfiguredChain(
  ethProvider,
  {
    configuredChainId,
    configuredChainHex,
    configuredChainName = "",
    configuredRpcUrl = "",
    hasValidChainConfig = true,
    isEpochStale = () => false
  } = {}
) {
  if (!ethProvider || typeof ethProvider.request !== "function") {
    return { ok: false, reason: "missing_provider" };
  }
  let chainIdHex = await ethProvider.request({ method: "eth_chainId" });
  if (isEpochStale()) return { ok: false, stale: true };
  if (isExactTargetChain(chainIdHex, configuredChainId, hasValidChainConfig)) {
    return { ok: true, chainIdHex };
  }

  try {
    await ethProvider.request({
      method: "wallet_switchEthereumChain",
      params: [{ chainId: configuredChainHex }]
    });
    if (isEpochStale()) return { ok: false, stale: true };
    chainIdHex = await ethProvider.request({ method: "eth_chainId" });
    if (isEpochStale()) return { ok: false, stale: true };
    return {
      ok: isExactTargetChain(chainIdHex, configuredChainId, hasValidChainConfig),
      chainIdHex
    };
  } catch (switchErr) {
    if (switchErr?.code === 4902 && configuredRpcUrl) {
      await ethProvider.request({
        method: "wallet_addEthereumChain",
        params: [
          {
            chainId: configuredChainHex,
            chainName: configuredChainName,
            nativeCurrency: { name: "ETH", symbol: "ETH", decimals: 18 },
            rpcUrls: [configuredRpcUrl]
          }
        ]
      });
      if (isEpochStale()) return { ok: false, stale: true };
      // FE-03: Mandatory re-read of eth_chainId after wallet_addEthereumChain (never assume wallet switched!)
      chainIdHex = await ethProvider.request({ method: "eth_chainId" });
      if (isEpochStale()) return { ok: false, stale: true };
      return {
        ok: isExactTargetChain(chainIdHex, configuredChainId, hasValidChainConfig),
        chainIdHex
      };
    }
    throw switchErr;
  }
}

/**
 * F5-30: Bidirectional epoch-guarded session abort helper.
 * Checks `expectedEpoch === epochRef.current` FIRST before bumping the epoch or clearing session state:
 * - Forward race: aborting current epoch bumps epochRef so any late-resolving stale session aborts.
 * - Reverse race: a late failure from an older epoch (expectedEpoch !== epochRef.current) returns false
 *   immediately without incrementing epoch or wiping a newer wallet session's RAM keys/state.
 */
export function executeGuardedSessionAbort(epochRef, expectedEpoch, cleanupFn) {
  if (!epochRef || typeof epochRef !== "object") return false;
  if (expectedEpoch !== undefined && expectedEpoch !== null && expectedEpoch !== epochRef.current) {
    return false;
  }
  epochRef.current += 1;
  if (typeof cleanupFn === "function") {
    cleanupFn();
  }
  return true;
}

function findSubsequenceBytes(haystack, needle) {
  if (!(haystack instanceof Uint8Array) || !(needle instanceof Uint8Array)) return false;
  if (needle.length === 0 || haystack.length < needle.length) return false;
  outer: for (let i = 0; i <= haystack.length - needle.length; i += 1) {
    if (haystack[i] !== needle[0]) continue;
    for (let j = 1; j < needle.length; j += 1) {
      if (haystack[i + j] !== needle[j]) continue outer;
    }
    return true;
  }
  return false;
}

const VCF_HEADER_MARKERS = [
  new TextEncoder().encode("##fileformat=VCF"),
  new TextEncoder().encode("#CHROM\tPOS\tID\tREF\tALT"),
  new TextEncoder().encode("##INFO=<"),
  new TextEncoder().encode("##FORMAT=<"),
];

/**
 * Measure actual ciphertext bytes, IV/tag/hash, and empirically scan wire payload
 * using sliding windows + VCF header markers across 3 explicit phases:
 * `PREVIEW_RAM` -> `PAYLOAD_PREPARED` -> `WIRE_TRANSMITTED` (FE-02).
 */
export function measureCiphertextWireTelemetry({
  plaintextBytes = null,
  plaintextSize = 0,
  encryptedBytes = null,
  ivHex = "",
  tagHex = "",
  dataHash = "",
  rawCid = "",
  summaryCid = "",
  metadataCid = "",
  uploadedArtifactCount = null,
  totalArtifactCount = 3,
  encryptionFormat = "AES-256-GCM",
  sessionStage = "PAYLOAD_PREPARED"
} = {}) {
  const wireBytes =
    encryptedBytes instanceof Uint8Array
      ? encryptedBytes
      : encryptedBytes instanceof ArrayBuffer
        ? new Uint8Array(encryptedBytes)
        : new Uint8Array(0);
  const plainBuf =
    plaintextBytes instanceof Uint8Array
      ? plaintextBytes
      : typeof plaintextBytes === "string"
        ? new TextEncoder().encode(plaintextBytes)
        : null;

  let leakedPlaintextBytes = 0;
  let executedWindowProbes = 0;
  let executedMarkerProbes = 0;
  if (wireBytes.length >= 16) {
    // 1. Sliding window scan across plaintext buffer (head, tail, and distributed interior windows)
    if (plainBuf && plainBuf.length >= 16) {
      const probeLen = Math.min(32, plainBuf.length);
      const windowLen = Math.min(24, plainBuf.length);
      const maxWindows = 32;
      const seenOffsets = new Set();
      const offsets = [0, Math.max(0, plainBuf.length - probeLen)];
      if (plainBuf.length > windowLen * 2) {
        const span = plainBuf.length - windowLen;
        const steps = Math.min(maxWindows, Math.max(4, Math.floor(plainBuf.length / 256)));
        for (let k = 1; k < steps; k += 1) {
          offsets.push(Math.floor((span * k) / steps));
        }
      }
      for (const off of offsets) {
        if (seenOffsets.has(off)) continue;
        seenOffsets.add(off);
        const len = off === 0 || off === plainBuf.length - probeLen ? probeLen : windowLen;
        const probe = plainBuf.subarray(off, Math.min(plainBuf.length, off + len));
        if (probe.length >= 16) {
          executedWindowProbes += 1;
          if (findSubsequenceBytes(wireBytes, probe)) {
            leakedPlaintextBytes += probe.length;
          }
        }
      }
    }
    // 2. Explicit VCF header & schema markers even if plaintextBytes was truncated/sampled
    if (leakedPlaintextBytes === 0) {
      for (const marker of VCF_HEADER_MARKERS) {
        executedMarkerProbes += 1;
        if (findSubsequenceBytes(wireBytes, marker)) {
          leakedPlaintextBytes += marker.length;
        }
      }
    }
  }
  const executedProbeCount = executedWindowProbes + executedMarkerProbes;

  const resolvedPlainSize =
    Number.isFinite(Number(plaintextSize)) && Number(plaintextSize) > 0
      ? Number(plaintextSize)
      : plainBuf
        ? plainBuf.length
        : 0;

  const normalizedStage = String(sessionStage || "PAYLOAD_PREPARED");
  const resolvedTotalArtifacts = Number.isInteger(Number(totalArtifactCount)) && Number(totalArtifactCount) > 0
    ? Number(totalArtifactCount)
    : 3;
  const resolvedUploadedCount =
    Number.isInteger(uploadedArtifactCount) && uploadedArtifactCount >= 0
      ? uploadedArtifactCount
      : normalizedStage === "WIRE_TRANSMITTED" || normalizedStage === "UPLOAD_SESSION_VERIFIED"
        ? resolvedTotalArtifacts
        : normalizedStage === "SUMMARY_UPLOADED"
          ? 2
          : normalizedStage === "RAW_UPLOADED"
            ? 1
            : 0;
  const cidSuffix = rawCid ? `, cid=${String(rawCid).slice(0, 12)}...` : "";
  const uploadSuffix = resolvedUploadedCount > 0 ? `, ipfs=${resolvedUploadedCount}/${resolvedTotalArtifacts}` : "";

  return {
    plaintextSizeInRam: resolvedPlainSize,
    plaintextBytesOverWire: leakedPlaintextBytes,
    ciphertextSize: wireBytes.byteLength,
    executedWindowProbes,
    executedMarkerProbes,
    executedProbeCount,
    uploadedArtifactCount: resolvedUploadedCount,
    totalArtifactCount: resolvedTotalArtifacts,
    ivHex: String(ivHex || ""),
    tagHex: String(tagHex || ""),
    dataHash: String(dataHash || ""),
    ...(rawCid ? { rawCid: String(rawCid) } : {}),
    ...(summaryCid ? { summaryCid: String(summaryCid) } : {}),
    ...(metadataCid ? { metadataCid: String(metadataCid) } : {}),
    encryptionFormat: String(encryptionFormat || "AES-256-GCM"),
    sessionStage: normalizedStage,
    status:
      leakedPlaintextBytes > 0
        ? `SECURITY_ALERT: Detected ${leakedPlaintextBytes} unencrypted bytes in wire payload`
        : executedProbeCount === 0
          ? `${normalizedStage}: ${encryptionFormat} (${wireBytes.byteLength.toLocaleString()} bytes, Not Yet Inspected${uploadSuffix}${cidSuffix})`
          : `${normalizedStage}: ${encryptionFormat} (${wireBytes.byteLength.toLocaleString()} bytes, 0/${executedProbeCount} raw sample probes matched${uploadSuffix}${cidSuffix})`
  };
}
