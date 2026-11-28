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

/**
 * Measure actual upload-session ciphertext bytes, IV/tag/hash, and empirically scan wire payload
 * against plaintext probe slices rather than hardcoding `plaintextBytesOverWire: 0` (FE-02).
 */
export function measureCiphertextWireTelemetry({
  plaintextBytes = null,
  plaintextSize = 0,
  encryptedBytes = null,
  ivHex = "",
  tagHex = "",
  dataHash = "",
  encryptionFormat = "AES-256-GCM",
  sessionStage = "UPLOAD_SESSION_VERIFIED"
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
  if (plainBuf && plainBuf.length >= 16 && wireBytes.length >= 16) {
    const probeLen = Math.min(32, plainBuf.length);
    const headProbe = plainBuf.subarray(0, probeLen);
    const tailProbe = plainBuf.subarray(plainBuf.length - probeLen);
    if (findSubsequenceBytes(wireBytes, headProbe)) {
      leakedPlaintextBytes += headProbe.length;
    } else if (plainBuf.length > probeLen && findSubsequenceBytes(wireBytes, tailProbe)) {
      leakedPlaintextBytes += tailProbe.length;
    }
  }

  const resolvedPlainSize =
    Number.isFinite(Number(plaintextSize)) && Number(plaintextSize) > 0
      ? Number(plaintextSize)
      : plainBuf
        ? plainBuf.length
        : 0;

  return {
    plaintextSizeInRam: resolvedPlainSize,
    plaintextBytesOverWire: leakedPlaintextBytes,
    ciphertextSize: wireBytes.byteLength,
    ivHex: String(ivHex || ""),
    tagHex: String(tagHex || ""),
    dataHash: String(dataHash || ""),
    encryptionFormat: String(encryptionFormat || "AES-256-GCM"),
    sessionStage,
    status:
      leakedPlaintextBytes === 0
        ? `${sessionStage}: ${encryptionFormat} (${wireBytes.byteLength.toLocaleString()} wire bytes, 0 leaked plaintext bytes)`
        : `SECURITY_ALERT: Detected ${leakedPlaintextBytes} unencrypted bytes in wire payload`
  };
}
