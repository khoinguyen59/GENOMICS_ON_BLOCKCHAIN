/**
 * Dataset Service
 * Orchestrates client-side encryption, IPFS decentralization, smart contract transactions,
 * Hybrid Asymmetric Key Wrapping (AES-256-GCM + RSA-OAEP-2048) capsule exchange, and in-memory cryptographic verification.
 */
import { ethers } from "ethers";
import {
  computeDonorWitnessCommitment,
  generateGroth16ProofWithZkey,
  parseExternalGroth16Proof,
  terminateGroth16Prover,
  verifyZkeyIntegrity,
  EXPECTED_ZKEY_SHA256,
} from "../../../crypto/zk/groth16_prover.js";
import {
  encryptGenomicData,
  encryptGenomicDataChunked,
  decryptGenomicPayload,
  decryptGenomicDataChunked,
  exportPublicKey,
  packageKeyCapsule,
  decryptKeyCapsule,
  computeDataHash,
  generateClinicalPdfReport,
  loadPersistentKeyPair,
  saveOwnerCapsulePersistent,
  loadOwnerCapsulePersistent,
  saveBuyerCapsulePersistent,
  loadBuyerCapsulePersistent,
  exportSovereignKeyVault,
  importSovereignKeyVault,
  validateVaultPassphrase,
  hasConfirmedVaultBackup,
  hasConfirmedVaultBackupAsync,
  markVaultBackupConfirmed,
  computeOwnerVaultFingerprintSync,
  computeOwnerVaultFingerprint,
  encryptClinicalMetaSnapshot,
  decryptClinicalMetaSnapshot,
  saveOwnerClinicalMetaSnapshotPersistent,
  loadOwnerClinicalMetaSnapshotPersistent,
  saveCohortBlindSaltPersistent,
  persistCohortBlindSaltAsync,
  loadCohortBlindSaltPersistent,
  getAllCohortBlindSaltsPersistent,
  packageCohortSearchKeyEnvelope,
  unwrapCohortSearchKeyEnvelope
} from "../../../crypto/client_crypto.js";

let cachedZkeyBytesPromise = null;
async function loadBrowserZkeyBytes() {
  if (!cachedZkeyBytesPromise) {
    cachedZkeyBytesPromise = fetch("/zk/genomic_variant.zkey")
      .then(async (resp) => {
        if (!resp.ok) {
          throw new Error(`Unable to fetch Groth16 proving key /zk/genomic_variant.zkey (HTTP ${resp.status}).`);
        }
        const bytes = new Uint8Array(await resp.arrayBuffer());
        // F77: Pin SHA-256 integrity of fetched .zkey proving key before passing bytes into snarkjs
        verifyZkeyIntegrity(bytes, EXPECTED_ZKEY_SHA256);
        return bytes;
      })
      .catch((err) => {
        cachedZkeyBytesPromise = null;
        throw err;
      });
  }
  return cachedZkeyBytesPromise;
}
import {
  buildPhenopacket,
  buildPublicCohortPhenopacket,
  extractEncryptedPhenopacketHex,
  isConfirmedClinicalDiseaseCurie,
  pseudonymizeSubjectId,
  resolveNonVariantPhenotypeCurie
} from "../../../ipfs/phenopacket_builder.js";
import {
  uploadEncryptedRawData,
  uploadEncryptedSummaryReport,
  uploadPhenopacketMetadata,
  retrieveFromIpfs,
  verifySummaryCidIntegrity,
  recordStagedOrphanUpload,
  clearStagedOrphanUpload,
  gcUnreferencedOrphanPins,
  recordMintSessionUploadReceipt,
  clearMintSessionUploadReceipt,
  checkAndHoldLocalKuboMintSessionPins,
  checkLocalKuboPinsReadOnly,
  syncPrivateGatewayMintState,
  isPrivateIpfsGatewayConfigured,
  getExplicitKuboGatewayEndpoint,
  getKuboRpcEndpoint
} from "../../../ipfs/pinata_uploader.js";
import contractAddresses from "../contracts/contractAddresses.json" with { type: "json" };
import GenomicsRegistryABI from "../contracts/GenomicsRegistryABI.json" with { type: "json" };
import GenomicTokenABI from "../contracts/GenomicTokenABI.json" with { type: "json" };
import GenomicZkVerifierABI from "../contracts/GenomicZkVerifierABI.json" with { type: "json" };
import {
  executeSerializedTx,
  smartReadWithRetry,
  sanitizeGenomicMetadata,
  sanitizeMetadataTree,
  queryFilterChunked,
  isBlockRangeLimitError,
  runWithConcurrency
} from "../utils/asyncResilience.js";
import { recordMintedBlindTagsInMemory } from "../utils/blindTagMemoryStore.js";
import { measureCiphertextWireTelemetry } from "../utils/web3ChainHelpers.js";

export {
  queryFilterChunked,
  isBlockRangeLimitError,
  verifySummaryCidIntegrity,
  computeDonorWitnessCommitment,
  gcUnreferencedOrphanPins
};

async function resolveGatewayAuthContext({ signer = null, account = "", contracts = null, dataId = null } = {}) {
  const resolvedSigner = signer || contracts?.signer || null;
  const registryAddress =
    contracts?.registry?.target ||
    contracts?.registry?.address ||
    contractAddresses.GenomicsRegistry ||
    "";
  let chainId = Number(contractAddresses.chainId || 31337);
  try {
    const prov = resolvedSigner?.provider || contracts?.provider || contracts?.registry?.runner?.provider;
    if (prov && typeof prov.getNetwork === "function") {
      const net = await prov.getNetwork();
      if (net?.chainId) chainId = Number(net.chainId);
    }
  } catch {}
  return {
    signer: resolvedSigner,
    account: account || "",
    dataId: dataId !== null && dataId !== undefined ? Number(dataId) : null,
    chainId,
    registryAddress
  };
}

/**
 * Return the deployment block floor from contractAddresses.json so eth_getLogs scans
 * never storm public RPC endpoints starting at genesis block 0.
 * @param {object} [addresses=contractAddresses]
 * @returns {number}
 */
export function getDeploymentStartBlock(addresses = contractAddresses) {
  const raw = Number(addresses?.deployedBlock);
  return Number.isInteger(raw) && raw >= 0 ? raw : 0;
}

/**
 * Compute Domain-Separated Blinded Trait Tag (matches GenomicsRegistry.computeBlindTag)
 */
export function computeBlindTagHex(traitKey, traitValue, datasetSaltHex = "GENOCHAIN_COHORT_SALT_V1") {
  const k = String(traitKey || "").trim();
  const v = String(traitValue || "").trim();
  const salt =
    datasetSaltHex && /^0x[0-9a-fA-F]{64}$/.test(datasetSaltHex)
      ? datasetSaltHex
      : ethers.id(String(datasetSaltHex || "GENOCHAIN_COHORT_SALT_V1"));
  return ethers.keccak256(
    ethers.AbiCoder.defaultAbiCoder().encode(
      ["string", "string", "string", "bytes32"],
      ["GENOCHAIN_BLIND_TAG_V1", k, v, salt]
    )
  );
}

/**
 * Wait until the EVM chain advances strictly past `commitBlock` before submitting
 * a Commit-Reveal `revealAndRegisterGenomicData*` transaction.
 * Tolerates transient `getBlockNumber()` RPC blips during polling, attempts `evm_mine`
 * once on local dev chains, and throws an actionable timeout error if the chain has NOT
 * advanced past `commitBlock` within `timeoutMs` (never blindly sends a reverting reveal tx).
 * @param {object} provider - Ethers v6 Provider
 * @param {number} commitBlock - Block number in which `commitGenomicData` was mined
 * @param {{ timeoutMs?: number, pollIntervalMs?: number }} [options]
 * @returns {Promise<number>} Confirmed block number strictly greater than `commitBlock`
 */
export function computeRegistrationCommitKey(commitHash, account) {
  return ethers.solidityPackedKeccak256(["bytes32", "address"], [commitHash, account]);
}

const BYTES32_HEX_RE = /^0x[0-9a-fA-F]{64}$/;
export const PUBLIC_BLIND_TRAIT_KEYS = new Set(["format", "platform"]);

export function generatePrivateCohortSaltHex() {
  const cryptoApi = typeof window !== "undefined" && window.crypto ? window.crypto : globalThis.crypto;
  const bytes = new Uint8Array(32);
  try {
    cryptoApi.getRandomValues(bytes);
    return "0x" + Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  } finally {
    bytes.fill(0);
  }
}

/**
 * Compute a deterministic local SHA-256 fingerprint of raw plaintext upload input BEFORE
 * Step 1 encryption so UI commit-reveal retry/reload resolves the exact pending commitment
 * in sessionStorage without ever storing plaintext DNA or raw AES keys in sessionStorage.
 * @param {Blob|File|null|undefined} rawFileBlob
 * @param {string|Uint8Array|ArrayBuffer|null|undefined} rawFileText
 * @returns {Promise<string>} 0x-prefixed 64-hex SHA-256 fingerprint
 */
export async function computePlaintextFingerprint(rawFileBlob, rawFileText) {
  const SLICE_BYTES = 4 * 1024 * 1024; // 4 MiB bounded slice for large Blobs
  if (
    rawFileBlob &&
    typeof rawFileBlob.arrayBuffer === "function" &&
    typeof rawFileBlob.size === "number"
  ) {
    if (rawFileBlob.size <= 32 * 1024 * 1024 || typeof rawFileBlob.slice !== "function") {
      const buf = new Uint8Array(await rawFileBlob.arrayBuffer());
      try {
        return await computeDataHash(buf);
      } finally {
        buf.fill(0);
      }
    }
    const sliceHashes = [];
    for (let offset = 0; offset < rawFileBlob.size; offset += SLICE_BYTES) {
      const chunkBuf = new Uint8Array(await rawFileBlob.slice(offset, offset + SLICE_BYTES).arrayBuffer());
      try {
        sliceHashes.push(await computeDataHash(chunkBuf));
      } finally {
        chunkBuf.fill(0);
      }
    }
    const manifestBytes = new TextEncoder().encode(
      `GENOCHAIN_BLOB_FP_V1:${rawFileBlob.size}:${sliceHashes.join(",")}`
    );
    try {
      return await computeDataHash(manifestBytes);
    } finally {
      manifestBytes.fill(0);
    }
  }
  if (rawFileText instanceof Uint8Array) {
    return await computeDataHash(rawFileText);
  }
  if (rawFileText instanceof ArrayBuffer) {
    return await computeDataHash(new Uint8Array(rawFileText));
  }
  const encoded = new TextEncoder().encode(typeof rawFileText === "string" ? rawFileText : "");
  try {
    return await computeDataHash(encoded);
  } finally {
    encoded.fill(0);
  }
}

export async function lookupReusableRegistrationCommitment(
  registry,
  account,
  keyHashOrFingerprint,
  sessionStore = typeof window !== "undefined" ? window.sessionStorage : null
) {
  const commitStorageKey = `GENO_COMMIT_REVEAL:${String(account).toLowerCase()}:${String(keyHashOrFingerprint).toLowerCase()}`;
  const emptyResult = {
    commitStorageKey,
    secretSalt: null,
    commitHash: null,
    commitBlock: 0,
    rawDataHash: null,
    summaryHash: null,
    metadataHash: null,
    rawCid: null,
    summaryCid: null,
    metadataCid: null,
    tokenURI: null,
    blindTags: [],
    metadataFingerprint: null,
    hasFullBundle: false,
  };
  if (!sessionStore) {
    return emptyResult;
  }
  try {
    const savedRaw = sessionStore.getItem(commitStorageKey);
    if (savedRaw) {
      const parsed = JSON.parse(savedRaw);
      if (
        parsed &&
        typeof parsed.secretSalt === "string" &&
        BYTES32_HEX_RE.test(parsed.secretSalt) &&
        typeof parsed.commitHash === "string" &&
        BYTES32_HEX_RE.test(parsed.commitHash)
      ) {
        const effectiveRawDataHash =
          typeof parsed.rawDataHash === "string" && BYTES32_HEX_RE.test(parsed.rawDataHash)
            ? parsed.rawDataHash
            : keyHashOrFingerprint;
        if (typeof effectiveRawDataHash === "string" && BYTES32_HEX_RE.test(effectiveRawDataHash)) {
          const expectedHash = ethers.solidityPackedKeccak256(
            ["bytes32", "bytes32", "address"],
            [effectiveRawDataHash, parsed.secretSalt, account]
          );
          if (expectedHash.toLowerCase() === parsed.commitHash.toLowerCase()) {
            let onChainCommitBlock = 0;
            if (registry && typeof registry.registrationCommitments === "function") {
              try {
                const commitKey = computeRegistrationCommitKey(parsed.commitHash, account);
                const blk = await registry.registrationCommitments(commitKey);
                onChainCommitBlock = Number(blk || 0n);
              } catch {
                onChainCommitBlock = 0;
              }
            }
            if (onChainCommitBlock > 0) {
              const summaryHash =
                typeof parsed.summaryHash === "string" && BYTES32_HEX_RE.test(parsed.summaryHash)
                  ? parsed.summaryHash
                  : null;
              const metadataHash =
                typeof parsed.metadataHash === "string" && BYTES32_HEX_RE.test(parsed.metadataHash)
                  ? parsed.metadataHash
                  : null;
              const rawCid = typeof parsed.rawCid === "string" && parsed.rawCid.trim() ? parsed.rawCid.trim() : null;
              const summaryCid =
                typeof parsed.summaryCid === "string" && parsed.summaryCid.trim() ? parsed.summaryCid.trim() : null;
              const metadataCid =
                typeof parsed.metadataCid === "string" && parsed.metadataCid.trim() ? parsed.metadataCid.trim() : null;
              const tokenURI =
                typeof parsed.tokenURI === "string" && parsed.tokenURI.trim()
                  ? parsed.tokenURI.trim()
                  : metadataCid
                    ? `ipfs://${metadataCid}`
                    : null;
              const blindTags = Array.isArray(parsed.blindTags)
                ? parsed.blindTags.filter((t) => typeof t === "string" && BYTES32_HEX_RE.test(t)).slice(0, 16)
                : [];
              const metadataFingerprint =
                typeof parsed.metadataFingerprint === "string" && BYTES32_HEX_RE.test(parsed.metadataFingerprint)
                  ? parsed.metadataFingerprint
                  : null;
              const mintSessionId =
                typeof parsed.mintSessionId === "string" && parsed.mintSessionId.trim()
                  ? parsed.mintSessionId.trim()
                  : null;
              const hasFullBundle = Boolean(
                parsed.rawDataHash &&
                  BYTES32_HEX_RE.test(parsed.rawDataHash) &&
                  summaryHash &&
                  metadataHash &&
                  rawCid &&
                  summaryCid &&
                  metadataCid &&
                  tokenURI
              );
              return {
                commitStorageKey,
                mintSessionId,
                secretSalt: parsed.secretSalt,
                commitHash: parsed.commitHash,
                commitBlock: onChainCommitBlock,
                rawDataHash: effectiveRawDataHash,
                summaryHash,
                metadataHash,
                rawCid,
                summaryCid,
                metadataCid,
                tokenURI,
                blindTags,
                metadataFingerprint,
                hasFullBundle,
              };
            }
          }
        }
      }
    }
  } catch {}
  return emptyResult;
}

export async function waitForCommitRevealNextBlock(
  provider,
  commitBlock,
  { timeoutMs = 90000, pollIntervalMs = 400 } = {}
) {
  const targetCommitBlock = Number(commitBlock);
  if (!Number.isInteger(targetCommitBlock) || targetCommitBlock <= 0) {
    throw new Error(
      `Commit-reveal receipt missing a valid positive blockNumber (got ${commitBlock}). Aborting reveal to avoid a reverting transaction.`
    );
  }
  if (!provider || typeof provider.getBlockNumber !== "function") {
    throw new Error("Commit-reveal block wait requires a provider supporting getBlockNumber().");
  }

  let curBlock = NaN;
  const readHeadSafe = async () => {
    try {
      const val = Number(await provider.getBlockNumber());
      if (Number.isFinite(val)) curBlock = val;
    } catch {
      // Transient RPC blip during polling; keep polling until timeoutMs expires
    }
    return curBlock;
  };

  await readHeadSafe();
  if ((!Number.isFinite(curBlock) || curBlock <= targetCommitBlock) && typeof provider.send === "function") {
    // F74: Restrict local dev-only evm_mine JSON-RPC call strictly to chainId 31337 / 1337 (never send on live networks)
    let isLocalDevChain = false;
    try {
      if (typeof provider.getNetwork === "function") {
        const net = await provider.getNetwork();
        const cid = net?.chainId !== undefined && net?.chainId !== null ? BigInt(net.chainId) : 0n;
        isLocalDevChain = cid === 31337n || cid === 1337n;
      } else {
        const compileNonLocal =
          typeof __GENOCHAIN_NON_LOCAL_CHAIN__ !== "undefined" && __GENOCHAIN_NON_LOCAL_CHAIN__;
        isLocalDevChain = !compileNonLocal && Number(contractAddresses?.chainId || 0) === 31337;
      }
    } catch {
      isLocalDevChain = false;
    }
    if (isLocalDevChain) {
      await provider.send("evm_mine", []).catch(() => {});
      await readHeadSafe();
    }
  }

  const safeTimeout = Math.max(0, Number(timeoutMs) || 0);
  const safePoll = Math.max(10, Number(pollIntervalMs) || 400);
  const deadline = Date.now() + safeTimeout;
  while ((!Number.isFinite(curBlock) || curBlock <= targetCommitBlock) && Date.now() < deadline) {
    await new Promise((r) => setTimeout(r, Math.min(safePoll, Math.max(10, deadline - Date.now()))));
    await readHeadSafe();
  }

  if (!Number.isFinite(curBlock) || curBlock <= targetCommitBlock) {
    const headLabel = Number.isFinite(curBlock) ? `#${curBlock}` : "unknown";
    throw new Error(
      `Commit-reveal block wait timed out: chain head (${headLabel}) has not advanced past commit block #${targetCommitBlock}. Please wait for the next block before retrying reveal.`
    );
  }
  return curBlock;
}

export const GENO_INFLIGHT_MINT_TX_V1 = "GENO_INFLIGHT_MINT_TX_V1";
const inflightMintTxMutexChains = new Map();
const DEFAULT_PENDING_WAIT_TIMEOUT_MS = 15000;

export function buildInflightMintScopeKey({
  chainId = 31337,
  registryAddress = "",
  account = "",
} = {}) {
  const cId = String(chainId ?? 31337).trim();
  const regL = String(registryAddress || "").trim().toLowerCase();
  const acctL = String(account || "").trim().toLowerCase();
  return `${cId}:${regL}:${acctL}`;
}

function resolveInflightMintStorageKey(scopeKey) {
  const s = String(scopeKey || "").trim();
  if (!s) return "";
  return s.startsWith(`${GENO_INFLIGHT_MINT_TX_V1}:`) ? s : `${GENO_INFLIGHT_MINT_TX_V1}:${s}`;
}

export function readInflightMintTxRecord(persistStore, scopeKey) {
  if (!persistStore || typeof persistStore.getItem !== "function") return null;
  const key = resolveInflightMintStorageKey(scopeKey);
  if (!key) return null;
  try {
    const raw = persistStore.getItem(key);
    if (!raw || typeof raw !== "string") return null;
    const parsed = JSON.parse(raw);
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return null;
    if (typeof parsed.registerTxHash !== "string" || !parsed.registerTxHash.trim()) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function writeInflightMintTxRecord(persistStore, scopeKey, record) {
  if (!persistStore || typeof persistStore.setItem !== "function") return false;
  const key = resolveInflightMintStorageKey(scopeKey);
  if (!key || !record || typeof record !== "object" || Array.isArray(record)) return false;
  try {
    persistStore.setItem(key, JSON.stringify(record));
    return true;
  } catch {
    return false;
  }
}

export function clearInflightMintTxRecord(persistStore, scopeKey) {
  if (!persistStore || typeof persistStore.removeItem !== "function") return false;
  const key = resolveInflightMintStorageKey(scopeKey);
  if (!key) return false;
  try {
    persistStore.removeItem(key);
    return true;
  } catch {
    return false;
  }
}

/**
 * IPFS-06: Cross-tab + intra-process mutual exclusion lock per `scopeKey` using
 * `navigator.locks.request("genochain-mint-tx:" + scopeKey, ...)` with an in-process
 * promise-chain mutex fallback. Held ONLY during synchronous/storage read-write &
 * tx broadcast, NEVER while awaiting `waitForTransaction`.
 */
export async function withInflightMintTxLock(scopeKey, fn) {
  if (typeof fn !== "function") {
    throw new Error("withInflightMintTxLock requires a callback function.");
  }
  const cleanScope = String(scopeKey || "default").trim() || "default";
  const prev = inflightMintTxMutexChains.get(cleanScope) || Promise.resolve();
  let releaseSelf;
  const selfDone = new Promise((resolve) => {
    releaseSelf = resolve;
  });
  const tail = prev.catch(() => {}).then(() => selfDone);
  inflightMintTxMutexChains.set(cleanScope, tail);
  await prev.catch(() => {});
  try {
    const hasWebLocks =
      typeof navigator !== "undefined" &&
      navigator &&
      navigator.locks &&
      typeof navigator.locks.request === "function";
    if (hasWebLocks) {
      return await navigator.locks.request(`genochain-mint-tx:${cleanScope}`, async () => await fn());
    }
    return await fn();
  } finally {
    releaseSelf();
    if (inflightMintTxMutexChains.get(cleanScope) === tail) {
      inflightMintTxMutexChains.delete(cleanScope);
    }
  }
}

function isSameInflightMintRecord(latestRec, waitedTxHash, waitedMintSessionId = "") {
  return Boolean(
    latestRec &&
      typeof latestRec.registerTxHash === "string" &&
      typeof waitedTxHash === "string" &&
      waitedTxHash.trim() !== "" &&
      latestRec.registerTxHash.toLowerCase() === waitedTxHash.toLowerCase() &&
      (!waitedMintSessionId || !latestRec.mintSessionId || latestRec.mintSessionId === waitedMintSessionId)
  );
}

async function safeGetTransactionReceipt(provider, txHash) {
  if (!provider || typeof provider.getTransactionReceipt !== "function" || !txHash) return null;
  try {
    const rx = await provider.getTransactionReceipt(txHash);
    return rx && typeof rx === "object" ? rx : null;
  } catch {
    return null;
  }
}

async function safeGetTransactionWithStatus(provider, txHash) {
  if (!provider || typeof provider.getTransaction !== "function" || !txHash) {
    return { tx: null, error: true };
  }
  try {
    const tx = await provider.getTransaction(txHash);
    return { tx: tx && typeof tx === "object" ? tx : null, error: false };
  } catch {
    return { tx: null, error: true };
  }
}

async function safeGetBlockNumber(provider) {
  if (!provider || typeof provider.getBlockNumber !== "function") return 0;
  try {
    const bn = Number(await provider.getBlockNumber());
    return Number.isInteger(bn) && bn >= 0 ? bn : 0;
  } catch {
    return 0;
  }
}

function bundleMatchesInflightRecord(ds, rec) {
  if (!ds || !rec) return false;
  const rawHash = String(ds.rawDataHash ?? ds[1] ?? "").trim().toLowerCase();
  const rawCid = String(ds.rawCiphertextCid ?? ds.rawCid ?? ds[2] ?? "").trim();
  const sumCid = String(ds.summaryCiphertextCid ?? ds.summaryCid ?? ds[3] ?? "").trim();
  const metaCid = String(ds.metadataCid ?? ds[4] ?? "").trim();
  if (rec.rawDataHash && rawHash !== String(rec.rawDataHash).trim().toLowerCase()) return false;
  if (rec.rawCid && rawCid !== String(rec.rawCid).trim()) return false;
  if (rec.summaryCid && sumCid !== String(rec.summaryCid).trim()) return false;
  if (rec.metadataCid && metaCid !== String(rec.metadataCid).trim()) return false;
  return Boolean(rawCid && sumCid && metaCid);
}

const MAX_NONCE_SCAN_BLOCK_SPAN = 256;

async function verifyTxNonceConsumedByOtherTx({
  provider,
  recAccount,
  txNonce,
  fromBlk,
  confirmBlk,
}) {
  if (confirmBlk < fromBlk || confirmBlk - fromBlk > MAX_NONCE_SCAN_BLOCK_SPAN) {
    return { verified: false };
  }
  if (!provider || typeof provider.getBlock !== "function") {
    return { verified: false };
  }
  const acctLower = recAccount.toLowerCase();
  for (let b = fromBlk; b <= confirmBlk; b += 1) {
    let blk = null;
    try {
      blk = await provider.getBlock(b, true);
    } catch {
      return { verified: false };
    }
    const txs = Array.isArray(blk?.prefetchedTransactions)
      ? blk.prefetchedTransactions
      : Array.isArray(blk?.transactions)
        ? blk.transactions
        : [];
    for (const entry of txs) {
      let txObj = entry && typeof entry === "object" ? entry : null;
      if (!txObj && typeof entry === "string" && typeof provider.getTransaction === "function") {
        try {
          txObj = await provider.getTransaction(entry);
        } catch {
          return { verified: false };
        }
      }
      if (!txObj) continue;
      const fromL = String(txObj.from || "").trim().toLowerCase();
      const nonceNum = Number(txObj.nonce);
      if (fromL === acctLower && Number.isInteger(nonceNum) && nonceNum === txNonce) {
        return { verified: true, tx: txObj };
      }
    }
  }
  return { verified: false };
}

async function waitForTxReceiptWithTimeout(provider, txOrHash, timeoutMs = DEFAULT_PENDING_WAIT_TIMEOUT_MS) {
  const effectiveTimeout = Math.max(50, Number(timeoutMs) || DEFAULT_PENDING_WAIT_TIMEOUT_MS);
  const txObj = txOrHash && typeof txOrHash === "object" ? txOrHash : null;
  const txHash = txObj ? String(txObj.hash || "").trim() : String(txOrHash || "").trim();

  const waitPromise = (async () => {
    if (txObj && typeof txObj.wait === "function") {
      return await txObj.wait();
    }
    if (provider && typeof provider.waitForTransaction === "function" && txHash) {
      return await provider.waitForTransaction(txHash, 1, effectiveTimeout);
    }
    if (provider && typeof provider.getTransactionReceipt === "function" && txHash) {
      const deadline = Date.now() + effectiveTimeout;
      while (Date.now() < deadline) {
        const rx = await safeGetTransactionReceipt(provider, txHash);
        if (rx !== null) return rx;
        await new Promise((r) => setTimeout(r, Math.min(250, Math.max(20, deadline - Date.now()))));
      }
    }
    return null;
  })();

  let timerId = null;
  const timeoutPromise = new Promise((resolve) => {
    timerId = setTimeout(() => resolve("__TIMED_OUT__"), effectiveTimeout);
    if (typeof timerId.unref === "function") timerId.unref();
  });

  try {
    const res = await Promise.race([waitPromise, timeoutPromise]);
    if (res === "__TIMED_OUT__") {
      return txHash ? await safeGetTransactionReceipt(provider, txHash) : null;
    }
    return res && typeof res === "object" ? res : null;
  } catch (err) {
    if (err?.receipt && typeof err.receipt === "object") {
      return err.receipt;
    }
    if (txHash) {
      const fallbackRx = await safeGetTransactionReceipt(provider, txHash);
      if (fallbackRx !== null) return fallbackRx;
    }
    throw err;
  } finally {
    if (timerId !== null) clearTimeout(timerId);
  }
}

async function casClearInflightIfSameTx(persistStore, scopeKey, waitedTxHash, waitedMintSessionId = "") {
  return await withInflightMintTxLock(scopeKey, async () => {
    const latestRec = readInflightMintTxRecord(persistStore, scopeKey);
    const sameTx = isSameInflightMintRecord(latestRec, waitedTxHash, waitedMintSessionId);
    if (sameTx) {
      clearInflightMintTxRecord(persistStore, scopeKey);
    }
    return { sameTx, latestRec };
  });
}

/**
 * IPFS-06: Reconcile any persisted `GENO_INFLIGHT_MINT_TX_V1` record BEFORE encrypting/uploading
 * or broadcasting a new registration tx. Releases `withInflightMintTxLock` before awaiting network
 * calls and enforces Compare-And-Swap (`sameTx` check) upon lock re-acquire, plus immediate
 * short-circuit cleanup on `rx.status === 0` (Step 1 `rx`, Step 2 `rx2`, or Step 3 `rxRetry`).
 */
export async function reconcileInflightMintTx({
  provider,
  registryContract = null,
  targetRegistryAddress = "",
  account = "",
  persistStore = typeof window !== "undefined" ? window.localStorage : null,
  scopeKey,
  pendingWaitTimeoutMs = DEFAULT_PENDING_WAIT_TIMEOUT_MS,
} = {}) {
  const initialRec = await withInflightMintTxLock(scopeKey, async () => {
    return readInflightMintTxRecord(persistStore, scopeKey);
  });
  if (!initialRec || !initialRec.registerTxHash) {
    return { status: "none", receipt: null, record: null, sameTx: false };
  }
  const waitedTxHash = initialRec.registerTxHash;
  const waitedMintSessionId = initialRec.mintSessionId || "";

  // Step 1 (outside lock): check immediate receipt
  const rx = await safeGetTransactionReceipt(provider, waitedTxHash);
  if (rx !== null) {
    const cas = await casClearInflightIfSameTx(persistStore, scopeKey, waitedTxHash, waitedMintSessionId);
    if (!cas.sameTx) {
      return { status: "superseded", receipt: null, record: cas.latestRec, sameTx: false };
    }
    if (Number(rx.status) === 0) {
      return { status: "reverted", receipt: rx, record: cas.latestRec || initialRec, sameTx: true };
    }
    return { status: "confirmed", receipt: rx, record: cas.latestRec || initialRec, sameTx: true };
  }

  // Step 2 (outside lock): wait up to pendingWaitTimeoutMs
  let rx2 = null;
  try {
    rx2 = await waitForTxReceiptWithTimeout(provider, waitedTxHash, pendingWaitTimeoutMs);
  } catch (waitErr) {
    if (waitErr?.receipt && typeof waitErr.receipt === "object") {
      rx2 = waitErr.receipt;
    } else {
      rx2 = null;
    }
  }
  if (rx2 !== null) {
    const cas = await casClearInflightIfSameTx(persistStore, scopeKey, waitedTxHash, waitedMintSessionId);
    if (!cas.sameTx) {
      return { status: "superseded", receipt: null, record: cas.latestRec, sameTx: false };
    }
    if (Number(rx2.status) === 0) {
      return { status: "reverted", receipt: rx2, record: cas.latestRec || initialRec, sameTx: true };
    }
    return { status: "confirmed", receipt: rx2, record: cas.latestRec || initialRec, sameTx: true };
  }

  // Step 3 (outside lock): final receipt retry + mempool check + fail-closed Nonce/RBF reconciliation
  const rxRetry0 = await safeGetTransactionReceipt(provider, waitedTxHash);
  if (rxRetry0 !== null) {
    const cas = await casClearInflightIfSameTx(persistStore, scopeKey, waitedTxHash, waitedMintSessionId);
    if (!cas.sameTx) {
      return { status: "superseded", receipt: null, record: cas.latestRec, sameTx: false };
    }
    if (Number(rxRetry0.status) === 0) {
      return { status: "reverted", receipt: rxRetry0, record: cas.latestRec || initialRec, sameTx: true };
    }
    return { status: "confirmed", receipt: rxRetry0, record: cas.latestRec || initialRec, sameTx: true };
  }

  const txLookup3 = await safeGetTransactionWithStatus(provider, waitedTxHash);
  if (txLookup3.error || txLookup3.tx !== null) {
    return { status: "pending", receipt: null, record: initialRec, sameTx: true };
  }

  // NEVER clear pending solely on getTransaction === null & getTransactionReceipt === null!
  // Reconcile confirmBlk + latestNonce > txNonce + GenomicDataRegistered RBF replacement.
  const recAccount = String(initialRec.account || account || "").trim();
  const txNonce = Number(initialRec.txNonce);
  if (
    !recAccount ||
    !Number.isInteger(txNonce) ||
    txNonce < 0 ||
    !provider ||
    typeof provider.getBlockNumber !== "function" ||
    typeof provider.getTransactionCount !== "function"
  ) {
    return { status: "pending", receipt: null, record: initialRec, sameTx: true };
  }

  let confirmBlk = 0;
  let latestNonce = -1;
  try {
    confirmBlk = Number(await provider.getBlockNumber());
    if (!Number.isInteger(confirmBlk) || confirmBlk < 0) {
      return { status: "pending", receipt: null, record: initialRec, sameTx: true };
    }
    latestNonce = Number(await provider.getTransactionCount(recAccount, confirmBlk));
  } catch {
    return { status: "pending", receipt: null, record: initialRec, sameTx: true };
  }

  if (!Number.isInteger(latestNonce) || latestNonce <= txNonce) {
    return { status: "pending", receipt: null, record: initialRec, sameTx: true };
  }

  // latestNonce > txNonce -> nonce was consumed on-chain! Check final receipt for original txHash first.
  const rxRetry = await safeGetTransactionReceipt(provider, waitedTxHash);
  if (rxRetry !== null) {
    const cas = await casClearInflightIfSameTx(persistStore, scopeKey, waitedTxHash, waitedMintSessionId);
    if (!cas.sameTx) {
      return { status: "superseded", receipt: null, record: cas.latestRec, sameTx: false };
    }
    if (Number(rxRetry.status) === 0) {
      return { status: "reverted", receipt: rxRetry, record: cas.latestRec || initialRec, sameTx: true };
    }
    return { status: "confirmed", receipt: rxRetry, record: cas.latestRec || initialRec, sameTx: true };
  }

  const regAddr = String(initialRec.registryAddress || targetRegistryAddress || registryContract?.target || "").trim();
  const fromBlk = Math.max(0, Number(initialRec.txBlockFloor) || 0);
  if (regAddr && fromBlk <= confirmBlk) {
    const regReader =
      registryContract &&
      String(registryContract.target || registryContract.address || "").trim().toLowerCase() === regAddr.toLowerCase() &&
      typeof registryContract.queryFilter === "function"
        ? registryContract
        : new ethers.Contract(regAddr, GenomicsRegistryABI, provider);
    try {
      const evFilter = regReader.filters.GenomicDataRegistered(null, null, recAccount);
      const logs = await queryFilterChunked(regReader, evFilter, fromBlk, confirmBlk);
      for (const log of logs) {
        if (String(log?.address || "").trim().toLowerCase() !== regAddr.toLowerCase()) continue;
        const candHash = String(log.transactionHash || "").trim();
        if (!candHash) continue;
        const candTxRes = await safeGetTransactionWithStatus(provider, candHash);
        if (candTxRes.error || !candTxRes.tx) {
          return { status: "pending", receipt: null, record: initialRec, sameTx: true };
        }
        if (
          String(candTxRes.tx.from || "").trim().toLowerCase() !== recAccount.toLowerCase() ||
          Number(candTxRes.tx.nonce) !== txNonce
        ) {
          continue;
        }
        const candRx = await safeGetTransactionReceipt(provider, candHash);
        if (!candRx) {
          return { status: "pending", receipt: null, record: initialRec, sameTx: true };
        }
        if (Number(candRx.status) === 0) {
          const cas = await casClearInflightIfSameTx(persistStore, scopeKey, waitedTxHash, waitedMintSessionId);
          if (!cas.sameTx) {
            return { status: "superseded", receipt: null, record: cas.latestRec, sameTx: false };
          }
          return { status: "reverted", receipt: candRx, record: cas.latestRec || initialRec, sameTx: true };
        }
        const mintedId = Number(log?.args?.dataId ?? log?.args?.[0] ?? 0);
        if (Number.isInteger(mintedId) && mintedId > 0 && typeof regReader.getGenomicData === "function") {
          const ds = await regReader.getGenomicData(mintedId);
          if (bundleMatchesInflightRecord(ds, initialRec)) {
            const cas = await casClearInflightIfSameTx(persistStore, scopeKey, waitedTxHash, waitedMintSessionId);
            if (!cas.sameTx) {
              return { status: "superseded", receipt: null, record: cas.latestRec, sameTx: false };
            }
            return {
              status: "confirmed",
              replacedByRbf: true,
              dataId: mintedId,
              receipt: candRx,
              record: cas.latestRec || initialRec,
              sameTx: true,
            };
          }
        }
        const casOther = await casClearInflightIfSameTx(persistStore, scopeKey, waitedTxHash, waitedMintSessionId);
        if (!casOther.sameTx) {
          return { status: "superseded", receipt: null, record: casOther.latestRec, sameTx: false };
        }
        return { status: "nonce_replaced_other", receipt: candRx, record: casOther.latestRec || initialRec, sameTx: true };
      }
    } catch {
      return { status: "pending", receipt: null, record: initialRec, sameTx: true };
    }
  }

  // Fallback within finite 256-block window: directly verify a non-matching tx consumed (recAccount, txNonce)
  const verifiedOther = await verifyTxNonceConsumedByOtherTx({
    provider,
    recAccount,
    txNonce,
    fromBlk,
    confirmBlk,
  });
  if (verifiedOther.verified) {
    const cas = await casClearInflightIfSameTx(persistStore, scopeKey, waitedTxHash, waitedMintSessionId);
    if (!cas.sameTx) {
      return { status: "superseded", receipt: null, record: cas.latestRec, sameTx: false };
    }
    return { status: "nonce_replaced_other", receipt: null, record: cas.latestRec || initialRec, sameTx: true };
  }

  return { status: "pending", receipt: null, record: initialRec, sameTx: true };
}

async function broadcastAndAwaitMintTx({
  scopeKey,
  persistStore,
  provider,
  signer = null,
  chainId = 31337,
  registryAddress = "",
  account,
  mintSessionId,
  bundleMeta,
  broadcastTxFn,
  pendingWaitTimeoutMs = DEFAULT_PENDING_WAIT_TIMEOUT_MS,
}) {
  let tx = null;
  let waitedTxHash = "";
  const txBlockFloor = await safeGetBlockNumber(provider);
  await executeSerializedTx(account, async () => {
    await withInflightMintTxLock(scopeKey, async () => {
      const existing = readInflightMintTxRecord(persistStore, scopeKey);
      if (existing && existing.registerTxHash) {
        throw new Error(
          `In-flight registration transaction (${existing.registerTxHash}) is already pending for this account/registry.`
        );
      }
      tx = await broadcastTxFn();
      waitedTxHash = String(tx?.hash || "").trim();
      const txNonce = Number(tx?.nonce);
      if (waitedTxHash) {
        writeInflightMintTxRecord(persistStore, scopeKey, {
          mintSessionId,
          chainId: Number(chainId || 31337),
          registryAddress: String(registryAddress || "").trim().toLowerCase(),
          account: String(account || "").trim().toLowerCase(),
          registerTxHash: waitedTxHash,
          txNonce: Number.isInteger(txNonce) && txNonce >= 0 ? txNonce : null,
          txBlockFloor,
          txSubmittedAt: Date.now(),
          status: "pending",
          updatedAt: Date.now(),
          ...bundleMeta,
        });
      }
    });
  });

  if (waitedTxHash && mintSessionId && bundleMeta?.rawCid) {
    const recCids = [bundleMeta.rawCid, bundleMeta.summaryCid, bundleMeta.metadataCid].filter(Boolean);
    if (recCids.length > 0) {
      await recordMintSessionUploadReceipt({
        account,
        chainId,
        registryAddress,
        kuboOrigin: getKuboRpcEndpoint(),
        mintSessionId,
        cids: recCids,
        stage: "registering",
        registerTxHash: waitedTxHash,
      }).catch(() => {});
      if (isPrivateIpfsGatewayConfigured() && signer) {
        await syncPrivateGatewayMintState({
          gatewayUrl: getExplicitKuboGatewayEndpoint(),
          signer,
          account,
          chainId,
          registryAddress,
          mintSessionId,
          action: "state",
          mintStage: "registering",
          cids: recCids,
          registerTxHash: waitedTxHash,
        }).catch(() => {});
      }
    }
  }

  // Lock is strictly released BEFORE awaiting waitForTransaction!
  let rx = null;
  try {
    rx = await waitForTxReceiptWithTimeout(provider, tx, pendingWaitTimeoutMs);
  } catch (waitErr) {
    if (waitErr?.receipt && typeof waitErr.receipt === "object") {
      rx = waitErr.receipt;
    } else if (!waitedTxHash) {
      throw waitErr;
    }
  }

  if (rx !== null) {
    if (waitedTxHash) {
      await casClearInflightIfSameTx(persistStore, scopeKey, waitedTxHash, mintSessionId);
    }
    if (Number(rx.status) === 0) {
      throw new Error(`Registration transaction reverted on-chain (${waitedTxHash || "tx"}).`);
    }
    return rx;
  }

  // Timed out waiting for receipt: check final receipt, otherwise KEEP pending record & pin hold for Nonce/RBF reconciliation!
  if (waitedTxHash) {
    const rxRetry = await safeGetTransactionReceipt(provider, waitedTxHash);
    if (rxRetry !== null) {
      await casClearInflightIfSameTx(persistStore, scopeKey, waitedTxHash, mintSessionId);
      if (Number(rxRetry.status) === 0) {
        throw new Error(`Registration transaction reverted on-chain (${waitedTxHash}).`);
      }
      return rxRetry;
    }
    const pendingErr = new Error(
      `Registration transaction (${waitedTxHash}) is still pending on-chain after ${pendingWaitTimeoutMs}ms. Retry publish to reconcile without re-uploading.`
    );
    pendingErr.txBroadcastPending = true;
    pendingErr.registerTxHash = waitedTxHash;
    pendingErr.mintSessionId = mintSessionId;
    throw pendingErr;
  }
  throw new Error("Registration transaction did not return a receipt.");
}

/**
 * IPFS-06: Read-only 3-CID pin verification AFTER receipt `status === 1`.
 * Requires ALL 3 distinct CIDs (raw, summary, metadata); never marks partial CID subsets "available".
 */
export async function verifyRegisteredBundleAvailabilityReadOnly({
  gatewayUrl = "",
  kuboRpc = null,
  signer = null,
  registryContract = null,
  account = "",
  chainId = 31337,
  registryAddress = "",
  dataId = null,
  mintSessionId = "",
  cids = [],
} = {}) {
  let cleanCids = Array.isArray(cids)
    ? Array.from(new Set(cids.map((c) => (typeof c === "string" ? c.trim() : "")).filter(Boolean)))
    : [];
  const parsedDataId = Number(dataId);
  if (
    cleanCids.length < 3 &&
    registryContract &&
    typeof registryContract.getGenomicData === "function" &&
    Number.isInteger(parsedDataId) &&
    parsedDataId > 0
  ) {
    try {
      const ds = await registryContract.getGenomicData(parsedDataId);
      const onChainCids = [
        ds?.rawCiphertextCid ?? ds?.[2] ?? "",
        ds?.summaryCiphertextCid ?? ds?.[3] ?? "",
        ds?.metadataCid ?? ds?.[4] ?? "",
      ]
        .map((c) => (typeof c === "string" ? c.trim() : ""))
        .filter(Boolean);
      cleanCids = Array.from(new Set([...cleanCids, ...onChainCids]));
    } catch {}
  }
  if (cleanCids.length < 3) {
    return {
      ipfsAvailable: null,
      ipfsStatus: "unverified",
      warningCode: "REGISTERED_ONCHAIN_IPFS_UNVERIFIED",
      missingCids: [],
    };
  }
  const hasPrivateGw = isPrivateIpfsGatewayConfigured(gatewayUrl || null);
  if (hasPrivateGw) {
    if (!signer || typeof signer.signMessage !== "function" || !Number.isInteger(parsedDataId) || parsedDataId <= 0) {
      return {
        ipfsAvailable: null,
        ipfsStatus: "unverified",
        warningCode: "REGISTERED_ONCHAIN_IPFS_UNVERIFIED",
        missingCids: [],
      };
    }
    try {
      const gwRes = await syncPrivateGatewayMintState({
        gatewayUrl: gatewayUrl || getExplicitKuboGatewayEndpoint(),
        signer,
        account,
        chainId,
        registryAddress,
        mintSessionId: mintSessionId || `verify_${parsedDataId}`,
        action: "check_registered_pins",
        dataId: parsedDataId,
        cids: cleanCids,
      });
      if (gwRes && gwRes.ipfsStatus === "available") {
        return {
          ipfsAvailable: true,
          ipfsStatus: "available",
          missingCids: [],
        };
      }
      if (gwRes && gwRes.ipfsStatus === "missing") {
        return {
          ipfsAvailable: false,
          ipfsStatus: "missing",
          warningCode: "REGISTERED_ONCHAIN_IPFS_UNAVAILABLE",
          missingCids: Array.isArray(gwRes.missingCids) ? gwRes.missingCids : [],
        };
      }
      return {
        ipfsAvailable: null,
        ipfsStatus: "unverified",
        warningCode: "REGISTERED_ONCHAIN_IPFS_UNVERIFIED",
        missingCids: [],
      };
    } catch (err) {
      return {
        ipfsAvailable: null,
        ipfsStatus: "unverified",
        warningCode: "REGISTERED_ONCHAIN_IPFS_UNVERIFIED",
        missingCids: [],
        error: err?.message || String(err),
      };
    }
  }

  try {
    const localRes = await checkLocalKuboPinsReadOnly({
      cids: cleanCids,
      kuboRpc: kuboRpc !== null && kuboRpc !== undefined ? kuboRpc : getKuboRpcEndpoint(),
    });
    if (localRes?.ipfsStatus === "available") {
      return {
        ipfsAvailable: true,
        ipfsStatus: "available",
        missingCids: [],
      };
    }
    if (localRes?.ipfsStatus === "missing") {
      return {
        ipfsAvailable: false,
        ipfsStatus: "missing",
        warningCode: "REGISTERED_ONCHAIN_IPFS_UNAVAILABLE",
        missingCids: Array.isArray(localRes.missingCids) ? localRes.missingCids : [],
      };
    }
    return {
      ipfsAvailable: null,
      ipfsStatus: "unverified",
      warningCode: "REGISTERED_ONCHAIN_IPFS_UNVERIFIED",
      missingCids: [],
      ...(localRes?.error ? { error: localRes.error } : {}),
    };
  } catch (err) {
    return {
      ipfsAvailable: null,
      ipfsStatus: "unverified",
      warningCode: "REGISTERED_ONCHAIN_IPFS_UNVERIFIED",
      missingCids: [],
      error: err?.message || String(err),
    };
  }
}

/**
 * 3-Step Client-Side Encryption, IPFS Storage, and Smart Contract Registration Pipeline
 */
export async function publishGenomicDataset({
  rawFileText,
  rawFileBlob,
  isChunked = false,
  fileSize = 0,
  subjectId,
  disease,
  geneSymbol,
  hpoCode,
  fileFormat = "",
  format = "",
  ancestryRegion,
  bloodGroup = "",
  clinicalSignificance = "",
  zygosity = "",
  priceGeno,
  durationDays,
  royaltyBps = 1000,
  blindTagSalt = "",
  blindTraits = null,
  account,
  signer,
  registryAddress = null,
  sessionStore = typeof window !== "undefined" ? window.sessionStorage : null,
  persistStore = typeof window !== "undefined" ? window.localStorage : null,
  pendingWaitTimeoutMs = DEFAULT_PENDING_WAIT_TIMEOUT_MS,
  onStepProgress,
  onChunkProgress,
  onEncryptionTelemetry
}) {
  if (!account || !signer) {
    throw new Error("Wallet not connected.");
  }

  // Fail-fast parameter & creator keypair checks BEFORE encrypting or pinning blobs to IPFS
  const trimmedPrice = String(priceGeno ?? "").trim();
  if (!/^\d+(\.\d{1,18})?$/.test(trimmedPrice)) {
    throw new Error("Access fee ($GENO) must be a valid positive decimal number (up to 18 decimals).");
  }
  const priceWei = ethers.parseUnits(trimmedPrice, 18);
  if (priceWei <= 0n) {
    throw new Error("Access fee ($GENO) must be greater than 0.");
  }
  const trimmedDuration = String(durationDays ?? "").trim();
  const parsedDurationDays = /^\d+$/.test(trimmedDuration) ? Number(trimmedDuration) : NaN;
  if (!Number.isInteger(parsedDurationDays) || parsedDurationDays < 1 || parsedDurationDays > 365) {
    throw new Error("Access duration must be an integer between 1 and 365 days.");
  }
  const parsedRoyaltyBps =
    royaltyBps === undefined || royaltyBps === null || String(royaltyBps).trim() === ""
      ? 1000
      : Number(royaltyBps);
  if (!Number.isInteger(parsedRoyaltyBps) || parsedRoyaltyBps < 500 || parsedRoyaltyBps > 1000) {
    throw new Error("EIP-2981 royaltyBps must be an integer between 500 (5%) and 1000 (10%).");
  }

  let ownerKeyPair = null;
  try {
    ownerKeyPair = await loadPersistentKeyPair(account);
  } catch (e) {
    throw new Error(
      `Không thể nạp cặp khóa RSA-OAEP của chủ sở hữu từ IndexedDB; đã hủy đúc on-chain để tránh mất khóa giải mã / Failed to load owner RSA-OAEP keypair from IndexedDB; aborted on-chain mint to prevent AES key loss: ${e?.message || e}`
    );
  }
  if (!ownerKeyPair?.publicKey || !ownerKeyPair?.privateKey) {
    throw new Error(
      "Thiếu cặp khóa RSA-OAEP cục bộ của chủ sở hữu trong IndexedDB; đã hủy giao dịch đúc NFT để tránh mất khóa giải mã AES / Missing local owner RSA-OAEP keypair in IndexedDB; aborted on-chain mint to prevent permanent AES key loss."
    );
  }

  const targetRegistryAddress = registryAddress || contractAddresses.GenomicsRegistry;
  const durationSeconds = parsedDurationDays * 86400;
  const resolvedRoyaltyBps = parsedRoyaltyBps; // Configurable 5%-10% EIP-2981

  // Defensive string coercion for UI metadata inputs (R2-M4)
  const safeDiseaseStr = typeof disease === "string" ? disease.trim() : "";
  const safeGeneStr = typeof geneSymbol === "string" ? geneSymbol.trim() : "";
  const safeHpoStr = typeof hpoCode === "string" ? hpoCode.trim() : "";
  const safeAncestryStr = typeof ancestryRegion === "string" ? ancestryRegion.trim() : "";

  const resolvedClinicalSig = String(clinicalSignificance || "").trim() || "UNSPECIFIED";
  const resolvedZygosity = String(zygosity || "").trim() || "UNSPECIFIED";
  const normalizedBloodGroup = bloodGroup && bloodGroup !== "N/A" ? String(bloodGroup).trim() : "";
  const resolvedFileFormat = String(fileFormat || format || "").trim() || "UNSPECIFIED";

  // Build deduplicated blinded trait tags across canonical keys (up to MAX_BLIND_TAGS_PER_DATASET = 16).
  // PRIV-03 / F-09: Reserve public "GENOCHAIN_COHORT_SALT_V1" strictly for non-sensitive public attributes
  // (format, platform). When blindTagSalt is omitted/blank, auto-generate a 256-bit CSPRNG private cohort salt
  // for all private clinical/genomic traits so on-chain datasetBlindTags cannot be dictionary-reversed!
  const cleanGeneSym = safeGeneStr.split(/[\s(/,:]/)[0];
  const rsIdMatch =
    safeGeneStr.match(/\b(rs\d+)\b/i) ||
    safeHpoStr.match(/\b(rs\d+)\b/i) ||
    (typeof rawFileText === "string" ? rawFileText.match(/\b(rs\d+)\b/i) : null);
  const cleanHpo = safeHpoStr ? safeHpoStr.split(/\s*-\s*/)[0].trim() : "";
  const rawTraits = [
    ["gene", cleanGeneSym],
    ["gene", safeGeneStr],
    ["disease", safeDiseaseStr],
    ["trait", safeDiseaseStr],
    ...(clinicalSignificance ? [["trait", clinicalSignificance]] : []),
    ["hpo", cleanHpo],
    ["ancestry", safeAncestryStr],
    ["rsid", rsIdMatch ? rsIdMatch[1] : ""],
    ...(resolvedFileFormat && resolvedFileFormat !== "UNSPECIFIED" ? [["format", resolvedFileFormat]] : []),
    ...(Array.isArray(blindTraits) ? blindTraits.map((item) => [item?.key, item?.value]) : [])
  ];
  const userProvidedSalt = String(blindTagSalt ?? "").trim();
  const effectiveBlindTagSalt = userProvidedSalt || generatePrivateCohortSaltHex();
  const blindTagEntries = [];
  const seenBlindPair = new Set();
  const blindTagSet = new Set();
  for (const [k, v] of rawTraits) {
    const cleanK = String(k || "").trim();
    const cleanV = String(v || "").trim();
    if (cleanK && cleanV && blindTagSet.size < 16) {
      const pairKey = `${cleanK}\u0000${cleanV}`;
      if (!seenBlindPair.has(pairKey)) {
        seenBlindPair.add(pairKey);
        blindTagEntries.push({ key: cleanK, value: cleanV });
      }
      const isPublicKey = PUBLIC_BLIND_TRAIT_KEYS.has(cleanK.toLowerCase());
      const traitSalt = isPublicKey && !userProvidedSalt ? "GENOCHAIN_COHORT_SALT_V1" : effectiveBlindTagSalt;
      blindTagSet.add(computeBlindTagHex(cleanK, cleanV, traitSalt));
    }
  }
  const blindTags = Array.from(blindTagSet);

  const extractMintedDataIdFromReceipt = (receipt) => {
    let mintedDataId = null;
    try {
      const logs = receipt?.logs || [];
      for (const log of logs) {
        try {
          const parsed = registryWithSigner.interface.parseLog(log);
          if (parsed && parsed.name === "GenomicDataRegistered") {
            const rawId = parsed.args?.dataId ?? parsed.args?.[0];
            if (rawId !== undefined && rawId !== null) {
              mintedDataId = Number(rawId);
              break;
            }
          }
        } catch {}
      }
    } catch {}
    return mintedDataId;
  };

  const persistMintedBlindTagsToSession = (
    receipt,
    saltOverride = effectiveBlindTagSalt,
    entriesOverride = blindTagEntries
  ) => {
    const mintedDataId = extractMintedDataIdFromReceipt(receipt);
    if (account && mintedDataId && Number.isSafeInteger(mintedDataId) && mintedDataId > 0) {
      recordMintedBlindTagsInMemory(account, mintedDataId, {
        entries: Array.isArray(entriesOverride) ? entriesOverride.slice(0, 16) : [],
        salt: saltOverride,
        customSaltUsed: saltOverride !== "GENOCHAIN_COHORT_SALT_V1",
      });
    }
    return mintedDataId;
  };

  // R2-M2 / L-FE-04: Compute deterministic plaintextFingerprint & metadataFingerprint BEFORE Step 1 encryption so
  // UI retry/reload resumes an already-mined commit-reveal session WITHOUT re-encrypting or re-uploading 3 IPFS
  // artifacts (and invalidates stale metadata if the donor explicitly edited form fields before retrying),
  // while storing ZERO plaintext DNA, ZERO PII, ZERO private cohort salts, and ZERO raw AES secret keys in sessionStorage!
  const plaintextFingerprint = await computePlaintextFingerprint(rawFileBlob, rawFileText);
  const metadataFingerprint = await computeDataHash(
    new TextEncoder().encode(
      JSON.stringify({
        fp: plaintextFingerprint,
        subjectInput: String(subjectId || "").trim(),
        disease: safeDiseaseStr,
        geneSymbol: safeGeneStr,
        hpoCode: safeHpoStr,
        ancestryRegion: safeAncestryStr,
        bloodGroup: normalizedBloodGroup,
        clinicalSignificance: resolvedClinicalSig,
        zygosity: resolvedZygosity,
        fileFormat: resolvedFileFormat,
        blindTagEntries,
        explicitBlindTagSalt: userProvidedSalt,
      })
    )
  );
  const commitStorageKey = `GENO_COMMIT_REVEAL:${String(account).toLowerCase()}:${plaintextFingerprint.toLowerCase()}`;
  const registryWithSigner = new ethers.Contract(
    targetRegistryAddress,
    GenomicsRegistryABI,
    signer
  );
  const resolvedChainIdForScope = Number(
    (await signer.provider?.getNetwork?.().catch(() => null))?.chainId || contractAddresses.chainId || 31337
  );
  const inflightScopeKey = buildInflightMintScopeKey({
    chainId: resolvedChainIdForScope,
    registryAddress: targetRegistryAddress,
    account,
  });

  if (persistStore) {
    const reconcileRes = await reconcileInflightMintTx({
      provider: signer.provider,
      registryContract: registryWithSigner,
      targetRegistryAddress,
      account,
      persistStore,
      scopeKey: inflightScopeKey,
      pendingWaitTimeoutMs,
    });
    if (reconcileRes.status === "pending") {
      throw new Error(
        `Registration transaction (${reconcileRes.record?.registerTxHash || "pending"}) is already pending on-chain. Please wait for confirmation before retrying.`
      );
    }
    if (reconcileRes.status === "superseded") {
      throw new Error(
        "Another tab updated or completed this dataset registration transaction. Refresh your vault before retrying."
      );
    }
    if (reconcileRes.status === "confirmed") {
      const rec = reconcileRes.record || {};
      const recCids = [rec.rawCid, rec.summaryCid, rec.metadataCid].filter(Boolean);
      if (sessionStore) {
        try {
          const prefix = `GENO_COMMIT_REVEAL:${String(account).toLowerCase()}:`;
          const keysToClear = [];
          if (typeof sessionStore.length === "number" && typeof sessionStore.key === "function") {
            for (let idx = 0; idx < sessionStore.length; idx += 1) {
              const k = sessionStore.key(idx);
              if (k && k.startsWith(prefix)) keysToClear.push(k);
            }
          }
          for (const k of keysToClear) {
            try {
              const parsedCommit = JSON.parse(sessionStore.getItem(k) || "null");
              if (
                parsedCommit &&
                ((rec.mintSessionId && parsedCommit.mintSessionId === rec.mintSessionId) ||
                  (rec.rawDataHash &&
                    typeof parsedCommit.rawDataHash === "string" &&
                    parsedCommit.rawDataHash.toLowerCase() === String(rec.rawDataHash).toLowerCase()))
              ) {
                sessionStore.removeItem(k);
              }
            } catch {}
          }
        } catch {}
      }
      if (recCids.length > 0) {
        clearStagedOrphanUpload(account, recCids);
        if (rec.mintSessionId) {
          await clearMintSessionUploadReceipt({
            account,
            mintSessionId: rec.mintSessionId,
            cids: recCids,
          }).catch(() => {});
          if (isPrivateIpfsGatewayConfigured()) {
            await syncPrivateGatewayMintState({
              gatewayUrl: getExplicitKuboGatewayEndpoint(),
              signer,
              account,
              chainId: resolvedChainIdForScope,
              registryAddress: targetRegistryAddress,
              mintSessionId: rec.mintSessionId,
              action: "state",
              mintStage: "registered",
              cids: recCids,
              registerTxHash: reconcileRes.receipt?.hash || rec.registerTxHash || "",
            }).catch(() => {});
          }
        }
      }
      // IPFS-06: Reconcile confirmed Dataset A strictly from Dataset A's own persisted record (`rec.rawCid` or `mintedDataId`),
      // NEVER inheriting salt or blind tags from an unrelated Form B currently open in the UI!
      const parsedMintedDataId = extractMintedDataIdFromReceipt(reconcileRes.receipt);
      const mintedDataId = parsedMintedDataId ?? reconcileRes.dataId ?? null;
      let recoveredCohortRec = null;
      if (account) {
        let allCohortRows = null;
        const loadAllCohortRowsOnce = async () => {
          if (allCohortRows !== null) return allCohortRows;
          try {
            allCohortRows = await getAllCohortBlindSaltsPersistent(account);
          } catch {
            allCohortRows = [];
          }
          return allCohortRows;
        };
        if (rec.rawCid) {
          recoveredCohortRec = loadCohortBlindSaltPersistent(account, rec.rawCid);
          if (!recoveredCohortRec) {
            const rows = await loadAllCohortRowsOnce();
            recoveredCohortRec =
              (Array.isArray(rows) ? rows.find((r) => r && r.scopeId === rec.rawCid && r.salt) : null) || null;
          }
        }
        if (!recoveredCohortRec && mintedDataId !== null && mintedDataId !== undefined) {
          const dataIdScope = String(mintedDataId);
          recoveredCohortRec = loadCohortBlindSaltPersistent(account, dataIdScope);
          if (!recoveredCohortRec) {
            const rows = await loadAllCohortRowsOnce();
            recoveredCohortRec =
              (Array.isArray(rows) ? rows.find((r) => r && r.scopeId === dataIdScope && r.salt) : null) || null;
          }
        }
      }
      let blindTagRecoveryStatus = "missing_local_recovery";
      let recoveredEntriesCount = 0;
      if (recoveredCohortRec?.salt) {
        blindTagRecoveryStatus = "recovered";
        const recoveredSalt = String(recoveredCohortRec.salt).trim();
        const recoveredEntries = Array.isArray(recoveredCohortRec.entries)
          ? recoveredCohortRec.entries.slice(0, 16)
          : [];
        recoveredEntriesCount = recoveredEntries.length;
        if (account && mintedDataId !== null && mintedDataId !== undefined) {
          if (Number.isSafeInteger(Number(mintedDataId)) && Number(mintedDataId) > 0) {
            recordMintedBlindTagsInMemory(account, Number(mintedDataId), {
              entries: recoveredEntries,
              salt: recoveredSalt,
              customSaltUsed: recoveredSalt !== "GENOCHAIN_COHORT_SALT_V1",
            });
          }
          try {
            await persistCohortBlindSaltAsync(
              account,
              String(mintedDataId),
              recoveredSalt,
              recoveredEntries
            );
          } catch (idbWarn) {
            console.warn("Post-reconcile IndexedDB cohort salt re-key warning:", idbWarn);
          }
        }
      }
      const availability = await verifyRegisteredBundleAvailabilityReadOnly({
        gatewayUrl: getExplicitKuboGatewayEndpoint(),
        kuboRpc: getKuboRpcEndpoint(),
        signer,
        registryContract: registryWithSigner,
        account,
        chainId: resolvedChainIdForScope,
        registryAddress: targetRegistryAddress,
        dataId: mintedDataId,
        mintSessionId: rec.mintSessionId || "",
        cids: recCids,
      });
      return {
        dataId: mintedDataId,
        rawDataHash: rec.rawDataHash || null,
        summaryDataHash: rec.summaryHash || null,
        metadataHash: rec.metadataHash || null,
        rawCid: rec.rawCid || null,
        summaryCid: rec.summaryCid || null,
        metadataCid: rec.metadataCid || null,
        blindTagsCount: Number.isInteger(Number(rec.blindTagsCount))
          ? Number(rec.blindTagsCount)
          : recoveredEntriesCount,
        resumed: true,
        reconciledInflight: true,
        reconciledMintSessionId: rec.mintSessionId || null,
        blindTagRecoveryStatus,
        ipfsAvailable: availability.ipfsAvailable,
        ipfsStatus: availability.ipfsStatus,
        ...(availability.warningCode ? { warningCode: availability.warningCode } : {}),
        ...(Array.isArray(availability.missingCids) && availability.missingCids.length > 0
          ? { missingCids: availability.missingCids }
          : {}),
      };
    }
  }

  let useCommitReveal = false;
  try {
    if (typeof registryWithSigner.commitRevealRequired === "function") {
      useCommitReveal = Boolean(await registryWithSigner.commitRevealRequired());
    }
  } catch {}

  if (
    useCommitReveal &&
    sessionStore &&
    typeof registryWithSigner.revealAndRegisterGenomicDataBundle === "function"
  ) {
    const resumed = await lookupReusableRegistrationCommitment(
      registryWithSigner,
      account,
      plaintextFingerprint,
      sessionStore
    );
    const metadataMatches =
      !resumed.metadataFingerprint ||
      resumed.metadataFingerprint.toLowerCase() === metadataFingerprint.toLowerCase();
    if (resumed.hasFullBundle && resumed.commitBlock > 0 && metadataMatches) {
      const persistedOwnerCapsule = await loadOwnerCapsulePersistent(resumed.rawCid, account);
      const resumedCids = [resumed.rawCid, resumed.summaryCid, resumed.metadataCid];
      const resumedSessionId = resumed.mintSessionId || `resume_${String(resumed.commitHash || "").slice(2, 18)}`;
      const resolvedChainId = resolvedChainIdForScope;

      // IPFS-06: Atomically verify & extend all 3 pins under per-multihash lock BEFORE submitting `reveal`!
      // If GC already removed any of the 3 CIDs, NEVER reveal dead CIDs: clear stale sessionStorage & fall through to fresh upload+commit+reveal.
      let resumedPinsAlive = false;
      if (persistedOwnerCapsule) {
        try {
          if (isPrivateIpfsGatewayConfigured()) {
            const gwHold = await syncPrivateGatewayMintState({
              gatewayUrl: getExplicitKuboGatewayEndpoint(),
              signer,
              account,
              chainId: resolvedChainId,
              registryAddress: targetRegistryAddress,
              mintSessionId: resumedSessionId,
              action: "resume_check_and_hold",
              cids: resumedCids,
              commitHash: resumed.commitHash,
            });
            resumedPinsAlive = Boolean(gwHold && gwHold.pinsAlive === true);
          } else {
            const localHold = await checkAndHoldLocalKuboMintSessionPins({
              account,
              chainId: resolvedChainId,
              registryAddress: targetRegistryAddress,
              kuboRpc: getKuboRpcEndpoint(),
              mintSessionId: resumedSessionId,
              cids: resumedCids,
              stage: "committed",
              commitHash: resumed.commitHash,
            });
            resumedPinsAlive = Boolean(localHold && localHold.pinsAlive === true);
          }
        } catch {
          resumedPinsAlive = false;
        }
      }

      if (persistedOwnerCapsule && resumedPinsAlive) {
        onStepProgress?.(3);
        const resumedHashesBundle = [resumed.rawDataHash, resumed.summaryHash, resumed.metadataHash];
        const resumedCidsBundle = [resumed.rawCid, resumed.summaryCid, resumed.metadataCid, resumed.tokenURI];
        const resumedBlindTags = resumed.blindTags.length > 0 ? resumed.blindTags : blindTags;
        let recoveredCohortSalt = userProvidedSalt;
        let recoveredCohortEntries = blindTagEntries;
        if (account) {
          const memRec = loadCohortBlindSaltPersistent(account, resumed.rawCid);
          if (memRec?.salt) {
            if (!recoveredCohortSalt) recoveredCohortSalt = memRec.salt;
            if (Array.isArray(memRec.entries) && memRec.entries.length > 0) recoveredCohortEntries = memRec.entries;
          } else {
            try {
              const allRows = await getAllCohortBlindSaltsPersistent(account);
              const matchRow = Array.isArray(allRows)
                ? allRows.find((r) => r && r.scopeId === resumed.rawCid)
                : null;
              if (matchRow?.salt && !recoveredCohortSalt) recoveredCohortSalt = matchRow.salt;
              if (Array.isArray(matchRow?.entries) && matchRow.entries.length > 0) {
                recoveredCohortEntries = matchRow.entries;
              }
            } catch {}
          }
        }
        const finalResumedSalt = recoveredCohortSalt || effectiveBlindTagSalt;
        await waitForCommitRevealNextBlock(signer.provider, resumed.commitBlock);
        const resumedReceipt = await broadcastAndAwaitMintTx({
          scopeKey: inflightScopeKey,
          persistStore,
          provider: signer.provider,
          signer,
          chainId: resolvedChainId,
          registryAddress: targetRegistryAddress,
          account,
          mintSessionId: resumedSessionId,
          bundleMeta: {
            rawDataHash: resumed.rawDataHash,
            summaryHash: resumed.summaryHash,
            metadataHash: resumed.metadataHash,
            rawCid: resumed.rawCid,
            summaryCid: resumed.summaryCid,
            metadataCid: resumed.metadataCid,
            blindTagsCount: resumedBlindTags.length,
          },
          broadcastTxFn: async () =>
            await registryWithSigner.revealAndRegisterGenomicDataBundle(
              resumedHashesBundle,
              resumed.secretSalt,
              resumedCidsBundle,
              priceWei,
              durationSeconds,
              resolvedRoyaltyBps,
              resumedBlindTags
            ),
          pendingWaitTimeoutMs,
        });
        try {
          sessionStore.removeItem(resumed.commitStorageKey);
        } catch {}
        clearStagedOrphanUpload(account, resumedCids);
        await clearMintSessionUploadReceipt({ account, mintSessionId: resumedSessionId, cids: resumedCids }).catch(() => {});
        if (isPrivateIpfsGatewayConfigured()) {
          await syncPrivateGatewayMintState({
            gatewayUrl: getExplicitKuboGatewayEndpoint(),
            signer,
            account,
            chainId: resolvedChainId,
            registryAddress: targetRegistryAddress,
            mintSessionId: resumedSessionId,
            action: "state",
            mintStage: "registered",
            cids: resumedCids,
            registerTxHash: resumedReceipt?.hash || "",
          }).catch(() => {});
        }
        const mintedDataId = persistMintedBlindTagsToSession(
          resumedReceipt,
          finalResumedSalt,
          recoveredCohortEntries
        );
        if (account) {
          const scopeKey =
            mintedDataId !== null && mintedDataId !== undefined ? String(mintedDataId) : resumed.rawCid;
          try {
            await persistCohortBlindSaltAsync(
              account,
              scopeKey,
              finalResumedSalt,
              recoveredCohortEntries
            );
          } catch (idbWarn) {
            console.warn("Post-resume IndexedDB cohort salt re-key warning:", idbWarn);
          }
        }
        const availability = await verifyRegisteredBundleAvailabilityReadOnly({
          gatewayUrl: getExplicitKuboGatewayEndpoint(),
          kuboRpc: getKuboRpcEndpoint(),
          signer,
          registryContract: registryWithSigner,
          account,
          chainId: resolvedChainId,
          registryAddress: targetRegistryAddress,
          dataId: mintedDataId,
          mintSessionId: resumedSessionId,
          cids: resumedCids,
        });
        return {
          dataId: mintedDataId,
          rawDataHash: resumed.rawDataHash,
          summaryDataHash: resumed.summaryHash,
          metadataHash: resumed.metadataHash,
          rawCid: resumed.rawCid,
          summaryCid: resumed.summaryCid,
          metadataCid: resumed.metadataCid,
          blindTagsCount: resumedBlindTags.length,
          resumed: true,
          ipfsAvailable: availability.ipfsAvailable,
          ipfsStatus: availability.ipfsStatus,
          ...(availability.warningCode ? { warningCode: availability.warningCode } : {}),
          ...(Array.isArray(availability.missingCids) && availability.missingCids.length > 0
            ? { missingCids: availability.missingCids }
            : {}),
        };
      }
      // IndexedDB owner capsule missing OR one/more resumed CIDs were GC'd: clear stale sessionStorage & mint-session receipts and fall through cleanly to fresh upload+commit+reveal!
      await clearMintSessionUploadReceipt({ account, mintSessionId: resumedSessionId, cids: resumedCids }).catch(() => {});
      try {
        sessionStore.removeItem(resumed.commitStorageKey);
      } catch {}
    } else if (resumed.hasFullBundle && !metadataMatches) {
      // Donor edited metadata/tags after failed reveal: clear stale commitment record so updated metadata is minted
      try {
        sessionStore.removeItem(resumed.commitStorageKey);
      } catch {}
    }
  }

  // H-04 / R2-M4 / INV-01: Strictly pseudonymize subjectId ONCE before Step 1 so ZERO donor PII or raw filename
  // ever enters PDF report, X-GenoChain-Filename, Pinata filenames, or public Phenopacket JSON.
  const safeSubjectId = pseudonymizeSubjectId(subjectId, null, { strict: true });

  // Step 1: Client-Side WebCrypto Encryption (Chunked Streaming or Standard)
  onStepProgress?.(1);
  let encryptedRaw;
  const isLargeOrChunked =
    isChunked ||
    Boolean(rawFileBlob) ||
    fileFormat === "Crypt4GH" ||
    format === "Crypt4GH" ||
    (typeof rawFileText === "string" && rawFileText.length > 64 * 1024);

  let preparedTelemetryParams = null;
  if (isLargeOrChunked) {
    const inputData = rawFileBlob || rawFileText;
    encryptedRaw = await encryptGenomicDataChunked(inputData, {
      onProgress: onChunkProgress,
      includeKeyHex: false
    });
    const pBytes = encryptedRaw.payload;
    const ivHex = Array.from(pBytes.subarray(24, 36)).map((b) => b.toString(16).padStart(2, "0")).join("");
    const chunk0Len = new DataView(pBytes.buffer, pBytes.byteOffset, pBytes.byteLength).getUint32(20, false);
    const tagHex = Array.from(pBytes.subarray(24 + chunk0Len - 16, 24 + chunk0Len))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    preparedTelemetryParams = {
      plaintextBytes: typeof rawFileText === "string" ? rawFileText : null,
      plaintextSize: fileSize || encryptedRaw.totalPlaintextSize,
      encryptedBytes: pBytes,
      ivHex,
      tagHex,
      dataHash: encryptedRaw.rawDataHash,
      encryptionFormat: "GNC2 (64KB AES-256-GCM)"
    };
    if (typeof onEncryptionTelemetry === "function") {
      onEncryptionTelemetry(
        measureCiphertextWireTelemetry({
          ...preparedTelemetryParams,
          sessionStage: "PAYLOAD_PREPARED"
        })
      );
    }
  } else {
    encryptedRaw = await encryptGenomicData(rawFileText, null, { includeKeyHex: false });
    const ct = encryptedRaw.ciphertext;
    const tagHex = Array.from(ct.subarray(ct.length - 16))
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
    preparedTelemetryParams = {
      plaintextBytes: rawFileText,
      plaintextSize: fileSize || new TextEncoder().encode(typeof rawFileText === "string" ? rawFileText : "").length,
      encryptedBytes: encryptedRaw.payload,
      ivHex: encryptedRaw.ivHex,
      tagHex,
      dataHash: encryptedRaw.rawDataHash,
      encryptionFormat: "AES-256-GCM"
    };
    if (typeof onEncryptionTelemetry === "function") {
      onEncryptionTelemetry(
        measureCiphertextWireTelemetry({
          ...preparedTelemetryParams,
          sessionStage: "PAYLOAD_PREPARED"
        })
      );
    }
  }

  const clinicalPdf = generateClinicalPdfReport({
    subjectId: safeSubjectId,
    disease: safeDiseaseStr,
    gene: safeGeneStr,
    variant: rsIdMatch?.[1] || "Unspecified Genomic Locus"
  });
  const cryptoApi = typeof window !== "undefined" && window.crypto ? window.crypto : globalThis.crypto;
  const summaryKeyBytes = new Uint8Array(32);
  let summaryKeyHex = "";
  let encryptedSummary;
  try {
    cryptoApi.getRandomValues(summaryKeyBytes);
    summaryKeyHex = Array.from(summaryKeyBytes)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  } finally {
    summaryKeyBytes.fill(0);
  }
  try {
    encryptedSummary = await encryptGenomicData(clinicalPdf, summaryKeyHex, { includeKeyHex: false });
  } finally {
    if (clinicalPdf instanceof Uint8Array) {
      clinicalPdf.fill(0);
    }
  }

  // Step 2: IPFS Decentralized Pinning (Fail-Closed SIWE Private IPFS Gateway if configured -> else Pinata -> Local Kubo)
  onStepProgress?.(2);
  const uploadAuthCtx = await resolveGatewayAuthContext({
    signer,
    account,
    contracts: { registry: { target: targetRegistryAddress } },
  });
  const rawUpload = await uploadEncryptedRawData(
    encryptedRaw.payload,
    `${safeSubjectId}_raw`,
    null,
    uploadAuthCtx
  );
  const rawCid = rawUpload?.cid || rawUpload;
  // FE-02: Emit 1/3 RAW_UPLOADED after raw payload HTTP upload; hold WIRE_TRANSMITTED until 3/3 metaUpload completes!
  if (typeof onEncryptionTelemetry === "function" && preparedTelemetryParams) {
    onEncryptionTelemetry(
      measureCiphertextWireTelemetry({
        ...preparedTelemetryParams,
        rawCid,
        uploadedArtifactCount: 1,
        totalArtifactCount: 3,
        sessionStage: "RAW_UPLOADED"
      })
    );
  }

  const summaryUpload = await uploadEncryptedSummaryReport(
    encryptedSummary.payload,
    `${safeSubjectId}_report`,
    null,
    uploadAuthCtx
  );
  const summaryCid = summaryUpload?.cid || summaryUpload;
  if (typeof onEncryptionTelemetry === "function" && preparedTelemetryParams) {
    onEncryptionTelemetry(
      measureCiphertextWireTelemetry({
        ...preparedTelemetryParams,
        rawCid,
        summaryCid,
        uploadedArtifactCount: 2,
        totalArtifactCount: 3,
        sessionStage: "SUMMARY_UPLOADED"
      })
    );
  }

  const actualFileSize = fileSize || (rawFileBlob ? rawFileBlob.size : (encryptedRaw.totalPlaintextSize || (typeof rawFileText === "string" ? new TextEncoder().encode(rawFileText).length : 0)));

  const hpoParts = safeHpoStr.split(/\s*-\s*/);
  const rawPhenoCurie = (hpoParts[0] || "").trim();
  const safePhenoCurie = resolveNonVariantPhenotypeCurie(rawPhenoCurie, safeDiseaseStr);
  const fullPhenopacket = buildPhenopacket({
    subjectId: safeSubjectId,
    disease: safeDiseaseStr,
    diseaseCurie: isConfirmedClinicalDiseaseCurie(rawPhenoCurie) ? rawPhenoCurie : "",
    clinicalSignificance: resolvedClinicalSig,
    consequence: /^SO:\d+$/i.test(rawPhenoCurie) ? safeHpoStr : "",
    zygosity: resolvedZygosity,
    phenotypes: [{ id: safePhenoCurie, label: (hpoParts[1] || safeDiseaseStr || "Genomic Trait").trim() }],
    variants: [{ gene: safeGeneStr, hgvs: "[REDACTED_PROTECTED_UNDER_ENCRYPTED_PAYLOAD]", zygosity: resolvedZygosity }],
    rawDataHash: encryptedRaw.rawDataHash,
    rawCid: rawCid,
    summaryCid: summaryCid,
    summaryDataHash: encryptedSummary.rawDataHash,
    ancestry: safeAncestryStr,
    bloodGroup: normalizedBloodGroup,
    fileFormat: resolvedFileFormat,
    format: format || fileFormat || "UNSPECIFIED",
    fileSize: actualFileSize
  });
  // PRIV-01: Encrypt full clinical GA4GH Phenopacket v2 under summaryKeyHex and publish ONLY cohort-level non-sensitive fields to metadataCid
  const fullPhenopacketBytes = new TextEncoder().encode(JSON.stringify(fullPhenopacket));
  let encryptedClinicalEnvelopeHex = "";
  try {
    const encClinicalPheno = await encryptGenomicData(fullPhenopacketBytes, summaryKeyHex, { includeKeyHex: false });
    encryptedClinicalEnvelopeHex = Array.from(encClinicalPheno.payload)
      .map((b) => b.toString(16).padStart(2, "0"))
      .join("");
  } finally {
    fullPhenopacketBytes.fill(0);
  }
  const phenopacket = buildPublicCohortPhenopacket({
    cohortId: safeSubjectId,
    fileFormat: resolvedFileFormat,
    format: format || fileFormat || "UNSPECIFIED",
    fileSize: actualFileSize,
    rawDataHash: encryptedRaw.rawDataHash,
    rawCid,
    summaryCid,
    summaryDataHash: encryptedSummary.rawDataHash,
    encryptedClinicalEnvelopeHex
  });
  const metaUpload = await uploadPhenopacketMetadata(phenopacket, null, uploadAuthCtx);
  const metadataCid = metaUpload?.cid || metaUpload;
  if (typeof onEncryptionTelemetry === "function" && preparedTelemetryParams) {
    onEncryptionTelemetry(
      measureCiphertextWireTelemetry({
        ...preparedTelemetryParams,
        rawCid,
        summaryCid,
        metadataCid,
        uploadedArtifactCount: 3,
        totalArtifactCount: 3,
        sessionStage: "WIRE_TRANSMITTED"
      })
    );
  }
  const phenopacketBytes = new TextEncoder().encode(JSON.stringify(phenopacket, null, 2));
  const metadataHash = await computeDataHash(phenopacketBytes);

  // Fail-closed creator key persistence BEFORE on-chain mint / commitGenomicData (prevents permanent AES key loss)
  try {
    const ownerPubJwk = await exportPublicKey(ownerKeyPair.publicKey);
    const ownerCapsule = await packageKeyCapsule(
      encryptedRaw.activeKey,
      ownerPubJwk,
      account,
      account,
      { summaryKeyHex }
    );
    await saveOwnerCapsulePersistent(rawCid, ownerCapsule, account);
    await persistCohortBlindSaltAsync(account, rawCid, effectiveBlindTagSalt, blindTagEntries);
    // PRIV-04: Persist hybrid AES-256-GCM encrypted clinical metadata snapshot (survives fresh-browser Vault V2 restore & Gateway 403 post-revoke)
    try {
      const clinicalMetaSnapshotEnv = await encryptClinicalMetaSnapshot({
        clinicalMeta: {
          subjectId: safeSubjectId,
          disease: safeDiseaseStr,
          geneSymbol: safeGeneStr,
          hpoCode: safeHpoStr,
          fileFormat: resolvedFileFormat,
          format: format || fileFormat || resolvedFileFormat,
          ancestryRegion: safeAncestryStr,
          bloodGroup: normalizedBloodGroup,
          clinicalSignificance: resolvedClinicalSig,
          zygosity: resolvedZygosity,
          phenopacket: fullPhenopacket,
        },
        summaryKeyHex,
        rawCid,
        account,
      });
      await saveOwnerClinicalMetaSnapshotPersistent(rawCid, clinicalMetaSnapshotEnv, account);
    } catch {
      // Best-effort snapshot persistence; never blocks initial mint
    }
  } catch (e) {
    throw new Error(
      `Không thể lưu bản sao khóa AES của chủ sở hữu vào IndexedDB; đã hủy giao dịch đúc on-chain để tránh mất khóa / Failed to persist owner AES capsule in IndexedDB; aborted on-chain mint: ${e?.message || e}`
    );
  }

  // Step 3: Smart Contract Bundle Mint (supports both direct and Commit-Reveal mode)
  onStepProgress?.(3);
  const tokenURI = `ipfs://${metadataCid}`;
  const hashesBundle = [encryptedRaw.rawDataHash, encryptedSummary.rawDataHash, metadataHash];
  const cidsBundle = [rawCid, summaryCid, metadataCid, tokenURI];

  // IPFS-06: Stage candidate CIDs under composite `(chainId, registry, kuboOrigin, account, mintSessionId, cid)`
  // BEFORE tx submission; NEVER auto-`pin/rm` on cancellation/failure because another session/dataset may share the CID!
  const mintSessionId = `ms_${Date.now()}_${ethers.hexlify(ethers.randomBytes(6)).slice(2)}`;
  const activeChainId = Number(
    (await signer.provider?.getNetwork?.().catch(() => null))?.chainId || contractAddresses.chainId || 31337
  );
  const uploadedThreeCids = [rawCid, summaryCid, metadataCid];
  recordStagedOrphanUpload(account, uploadedThreeCids);
  await recordMintSessionUploadReceipt({
    account,
    chainId: activeChainId,
    registryAddress: targetRegistryAddress,
    kuboOrigin: getKuboRpcEndpoint(),
    mintSessionId,
    cids: uploadedThreeCids,
    stage: "uploaded",
  }).catch(() => {});
  if (isPrivateIpfsGatewayConfigured()) {
    await syncPrivateGatewayMintState({
      gatewayUrl: getExplicitKuboGatewayEndpoint(),
      signer,
      account,
      chainId: activeChainId,
      registryAddress: targetRegistryAddress,
      mintSessionId,
      action: "state",
      mintStage: "uploaded",
      cids: uploadedThreeCids,
    }).catch(() => {});
  }

  let mintReceipt = null;
  let committedOnChain = false;
  const freshBundleMeta = {
    rawDataHash: encryptedRaw.rawDataHash,
    summaryHash: encryptedSummary.rawDataHash,
    metadataHash,
    rawCid,
    summaryCid,
    metadataCid,
    blindTagsCount: blindTags.length,
  };
  try {
    if (useCommitReveal && typeof registryWithSigner.revealAndRegisterGenomicDataBundle === "function") {
      // R2-M2 / L-FE-04: Persist ONLY public/on-chain commit-reveal metadata (ZERO plaintext DNA, ZERO AES keys!)
      // keyed by (account, plaintextFingerprint) so retries resume directly at reveal with 0 duplicate uploads/commits.
      const secretSalt = ethers.hexlify(ethers.randomBytes(32));
      const commitHash = ethers.solidityPackedKeccak256(
        ["bytes32", "bytes32", "address"],
        [encryptedRaw.rawDataHash, secretSalt, account]
      );
      const pendingCommitPayload = {
        mintSessionId,
        rawDataHash: encryptedRaw.rawDataHash,
        summaryHash: encryptedSummary.rawDataHash,
        metadataHash,
        rawCid,
        summaryCid,
        metadataCid,
        tokenURI,
        secretSalt,
        commitHash,
        commitBlock: 0,
        blindTags,
        metadataFingerprint,
      };
      if (sessionStore) {
        try {
          sessionStore.setItem(commitStorageKey, JSON.stringify(pendingCommitPayload));
        } catch {}
      }
      let commitBlock = 0;
      await executeSerializedTx(account, async () => {
        const commitTx = await registryWithSigner.commitGenomicData(commitHash);
        const commitRec = await commitTx.wait();
        commitBlock = Number(commitRec?.blockNumber || 0);
        if (commitBlock > 0) {
          committedOnChain = true;
          await recordMintSessionUploadReceipt({
            account,
            chainId: activeChainId,
            registryAddress: targetRegistryAddress,
            kuboOrigin: getKuboRpcEndpoint(),
            mintSessionId,
            cids: uploadedThreeCids,
            stage: "committed",
            commitHash,
          }).catch(() => {});
          if (isPrivateIpfsGatewayConfigured()) {
            await syncPrivateGatewayMintState({
              gatewayUrl: getExplicitKuboGatewayEndpoint(),
              signer,
              account,
              chainId: activeChainId,
              registryAddress: targetRegistryAddress,
              mintSessionId,
              action: "state",
              mintStage: "committed",
              cids: uploadedThreeCids,
              commitHash,
              commitTxHash: commitRec?.hash || "",
            }).catch(() => {});
          }
        }
        if (sessionStore && commitBlock > 0) {
          try {
            sessionStore.setItem(
              commitStorageKey,
              JSON.stringify({ ...pendingCommitPayload, commitBlock })
            );
          } catch {}
        }
        await waitForCommitRevealNextBlock(signer.provider, commitBlock);
      });

      mintReceipt = await broadcastAndAwaitMintTx({
        scopeKey: inflightScopeKey,
        persistStore,
        provider: signer.provider,
        signer,
        chainId: activeChainId,
        registryAddress: targetRegistryAddress,
        account,
        mintSessionId,
        bundleMeta: freshBundleMeta,
        broadcastTxFn: async () =>
          await registryWithSigner.revealAndRegisterGenomicDataBundle(
            hashesBundle,
            secretSalt,
            cidsBundle,
            priceWei,
            durationSeconds,
            resolvedRoyaltyBps,
            blindTags
          ),
        pendingWaitTimeoutMs,
      });
      if (sessionStore) {
        try {
          sessionStore.removeItem(commitStorageKey);
        } catch {}
      }
    } else if (typeof registryWithSigner.registerGenomicDataBundle === "function") {
      mintReceipt = await broadcastAndAwaitMintTx({
        scopeKey: inflightScopeKey,
        persistStore,
        provider: signer.provider,
        signer,
        chainId: activeChainId,
        registryAddress: targetRegistryAddress,
        account,
        mintSessionId,
        bundleMeta: freshBundleMeta,
        broadcastTxFn: async () =>
          await registryWithSigner.registerGenomicDataBundle(
            hashesBundle,
            cidsBundle,
            priceWei,
            durationSeconds,
            resolvedRoyaltyBps,
            blindTags
          ),
        pendingWaitTimeoutMs,
      });
    } else {
      mintReceipt = await broadcastAndAwaitMintTx({
        scopeKey: inflightScopeKey,
        persistStore,
        provider: signer.provider,
        signer,
        chainId: activeChainId,
        registryAddress: targetRegistryAddress,
        account,
        mintSessionId,
        bundleMeta: freshBundleMeta,
        broadcastTxFn: async () =>
          await registryWithSigner.registerGenomicData(
            encryptedRaw.rawDataHash,
            rawCid,
            summaryCid,
            metadataCid,
            tokenURI,
            priceWei,
            durationSeconds,
            resolvedRoyaltyBps
          ),
        pendingWaitTimeoutMs,
      });
    }
  } catch (txErr) {
    // IPFS-06: Release ONLY when aborted pre-broadcast/commit or definitely reverted (NOT when committed OR broadcast & still pending!).
    if (!committedOnChain && !txErr?.txBroadcastPending) {
      await clearMintSessionUploadReceipt({ account, mintSessionId, cids: uploadedThreeCids }).catch(() => {});
      if (isPrivateIpfsGatewayConfigured()) {
        await syncPrivateGatewayMintState({
          gatewayUrl: getExplicitKuboGatewayEndpoint(),
          signer,
          account,
          chainId: activeChainId,
          registryAddress: targetRegistryAddress,
          mintSessionId,
          action: "state",
          mintStage: "cancelled",
          cids: uploadedThreeCids,
        }).catch(() => {});
      }
    }
    throw txErr;
  }
  clearStagedOrphanUpload(account, uploadedThreeCids);
  await clearMintSessionUploadReceipt({ account, mintSessionId, cids: uploadedThreeCids }).catch(() => {});
  if (isPrivateIpfsGatewayConfigured()) {
    await syncPrivateGatewayMintState({
      gatewayUrl: getExplicitKuboGatewayEndpoint(),
      signer,
      account,
      chainId: activeChainId,
      registryAddress: targetRegistryAddress,
      mintSessionId,
      action: "state",
      mintStage: "registered",
      cids: uploadedThreeCids,
      registerTxHash: mintReceipt?.hash || "",
    }).catch(() => {});
  }

  const mintedDataId = persistMintedBlindTagsToSession(mintReceipt);
  if (account) {
    const scopeKey =
      mintedDataId !== null && mintedDataId !== undefined ? String(mintedDataId) : rawCid;
    try {
      await persistCohortBlindSaltAsync(
        account,
        scopeKey,
        effectiveBlindTagSalt,
        blindTagEntries
      );
    } catch (idbWarn) {
      console.warn("Post-mint IndexedDB cohort salt re-key warning:", idbWarn);
    }
  }
  const availability = await verifyRegisteredBundleAvailabilityReadOnly({
    gatewayUrl: getExplicitKuboGatewayEndpoint(),
    kuboRpc: getKuboRpcEndpoint(),
    signer,
    registryContract: registryWithSigner,
    account,
    chainId: activeChainId,
    registryAddress: targetRegistryAddress,
    dataId: mintedDataId,
    mintSessionId,
    cids: uploadedThreeCids,
  });
  return {
    dataId: mintedDataId,
    rawDataHash: encryptedRaw.rawDataHash,
    summaryDataHash: encryptedSummary.rawDataHash,
    metadataHash,
    rawCid,
    summaryCid,
    metadataCid,
    blindTagsCount: blindTags.length,
    resumed: false,
    ipfsAvailable: availability.ipfsAvailable,
    ipfsStatus: availability.ipfsStatus,
    ...(availability.warningCode ? { warningCode: availability.warningCode } : {}),
    ...(Array.isArray(availability.missingCids) && availability.missingCids.length > 0
      ? { missingCids: availability.missingCids }
      : {}),
  };
}

const PRE_REVOKE_SNAPSHOT_DEADLINE_MS = 2500;

function createPreRevokeAbortError(reason) {
  if (reason instanceof Error && reason.name === "AbortError") return reason;
  const msg =
    reason instanceof Error
      ? reason.message
      : typeof reason === "string" && reason
        ? reason
        : "The operation was aborted.";
  const err = new Error(msg);
  err.name = "AbortError";
  err.code = "ABORT_ERR";
  return err;
}

function raceWithAbortSignal(promise, signal) {
  if (!signal) return promise;
  if (signal.aborted) {
    return Promise.reject(createPreRevokeAbortError(signal.reason));
  }
  return new Promise((resolve, reject) => {
    const onAbort = () => {
      reject(createPreRevokeAbortError(signal.reason));
    };
    signal.addEventListener("abort", onAbort, { once: true });
    Promise.resolve(promise).then(
      (val) => {
        signal.removeEventListener("abort", onAbort);
        resolve(val);
      },
      (err) => {
        signal.removeEventListener("abort", onAbort);
        reject(err);
      }
    );
  });
}

async function runPreRevokeSnapshotCaptureWithDeadline({
  dataset = null,
  dataId = null,
  account = "",
  signer = null,
  contracts = null,
  researcherKeyPair = null,
  deadlineMs = PRE_REVOKE_SNAPSHOT_DEADLINE_MS,
} = {}) {
  const effectiveDeadlineMs =
    Number.isFinite(Number(deadlineMs)) && Number(deadlineMs) > 0
      ? Number(deadlineMs)
      : PRE_REVOKE_SNAPSHOT_DEADLINE_MS;
  const controller = new AbortController();
  let timerId = null;
  const timeoutPromise = new Promise((resolve) => {
    timerId = setTimeout(() => {
      controller.abort(
        createPreRevokeAbortError(
          `Pre-revoke clinical metadata snapshot timed out after ${effectiveDeadlineMs}ms.`
        )
      );
      resolve({
        captured: false,
        timedOut: true,
        warning: `Pre-revoke metadata snapshot timed out after ${effectiveDeadlineMs}ms (non-blocking).`,
      });
    }, effectiveDeadlineMs);
  });

  try {
    const capturePromise = captureClinicalMetaSnapshotBeforeRevoke({
      dataset,
      dataId,
      account,
      signer,
      contracts,
      researcherKeyPair,
      allowInteractiveSiwe: false,
      singleAttempt: true,
      signal: controller.signal,
    }).catch((err) => ({
      captured: false,
      warning: `Pre-revoke metadata snapshot skipped (non-blocking): ${err?.message || err}`,
    }));
    capturePromise.catch(() => {});

    return await Promise.race([capturePromise, timeoutPromise]);
  } finally {
    if (timerId !== null) {
      clearTimeout(timerId);
      timerId = null;
    }
  }
}

/**
 * PRIV-04: Best-effort non-blocking clinical metadata snapshot backfill for legacy Active records
 * before calling `revokeDataset` (`updateDataStatus(dataId, 2)`).
 * - If a local `GENO-CLINICAL-META-SNAPSHOT-v1` already exists -> returns `{ captured: true, existed: true }`.
 * - If Gateway is online -> fetches & decrypts clinical Phenopacket while still Active, encrypts & persists locally
 *   without triggering interactive SIWE signing (`allowInteractiveSiwe = false`) or retry loops (`singleAttempt = true`).
 * - If Gateway/IPFS fails or deadline `signal` aborts -> returns `{ captured: false, warning }` and NEVER throws/blocks `revokeDataset`!
 */
export async function captureClinicalMetaSnapshotBeforeRevoke({
  dataset = null,
  dataId = null,
  account = "",
  signer = null,
  contracts = null,
  researcherKeyPair = null,
  allowInteractiveSiwe = false,
  singleAttempt = true,
  signal = null,
} = {}) {
  if (signal?.aborted) {
    return { captured: false, warning: "Pre-revoke metadata snapshot aborted before capture." };
  }
  const effectiveDataId = dataId ?? dataset?.dataId ?? null;
  const rawCid = String(dataset?.rawCid || dataset?.rawCiphertextCid || "").trim();
  const metadataCid = String(dataset?.metadataCid || "").trim();
  const activeAccount = String(account || (signer ? await signer.getAddress().catch(() => "") : "") || "").trim();
  if (signal?.aborted) {
    return { captured: false, warning: "Pre-revoke metadata snapshot aborted before capture." };
  }
  if (!activeAccount || !rawCid) {
    return { captured: false, warning: "Missing account or rawCid for pre-revoke snapshot capture." };
  }
  try {
    const existing = await loadOwnerClinicalMetaSnapshotPersistent(rawCid, activeAccount);
    if (existing) {
      return { captured: true, existed: true };
    }
  } catch { /* proceed to capture attempt */ }
  if (signal?.aborted) {
    return { captured: false, warning: "Pre-revoke metadata snapshot aborted before key recovery." };
  }

  try {
    const ownerKeys = await recoverOwnerDatasetKeys({
      dataId: effectiveDataId,
      rawCid,
      ownerAddress: activeAccount,
      ownerKeyPair: researcherKeyPair,
      registry: contracts?.registry || null,
      includeKeyHex: true,
    });
    if (signal?.aborted) {
      return { captured: false, warning: "Pre-revoke metadata snapshot aborted before metadata fetch." };
    }
    if (!ownerKeys?.summaryKeyHex && !ownerKeys?.keyHex) {
      return { captured: false, warning: "Owner DEK unavailable locally; skipped pre-revoke metadata snapshot." };
    }
    if (!metadataCid) {
      return { captured: false, warning: "Metadata CID missing; skipped pre-revoke metadata snapshot." };
    }
    const fetchedPheno = await fetchPhenopacketMetadata({
      metadataCid,
      expectedMetadataHash: dataset?.metadataHash || null,
      signer,
      account: activeAccount,
      contracts,
      dataId: effectiveDataId,
      dataset: {
        ...(dataset && typeof dataset === "object" ? dataset : {}),
        dataId: effectiveDataId,
        rawCid,
        metadataCid,
        owner: dataset?.owner || dataset?.currentOwner || activeAccount,
        currentOwner: dataset?.currentOwner || dataset?.owner || activeAccount,
      },
      researcherKeyPair,
      allowInteractiveSiwe,
      singleAttempt,
      fetchSignal: signal,
    });
    if (signal?.aborted) {
      return { captured: false, warning: "Pre-revoke metadata snapshot aborted after metadata fetch." };
    }
    if (!fetchedPheno || typeof fetchedPheno !== "object") {
      return { captured: false, warning: "Empty clinical Phenopacket returned before revoke." };
    }
    const { extractSafePhenopacketFields } = await import("../utils/phenopacketSafeParser.js");
    if (signal?.aborted) {
      return { captured: false, warning: "Pre-revoke metadata snapshot aborted before encryption." };
    }
    const ext = extractSafePhenopacketFields({
      ipfsMeta: fetchedPheno,
      raw: { rawCiphertextCid: rawCid, summaryCiphertextCid: dataset?.summaryCid || "" },
      dId: effectiveDataId,
    });
    const env = await encryptClinicalMetaSnapshot({
      clinicalMeta: {
        subjectId: String(fetchedPheno?.subject?.id || ""),
        disease: ext.firstDiseaseLabel || ext.firstPhenoLabel || "",
        geneSymbol: ext.geneSym !== "UNSPECIFIED" ? ext.geneSym : "",
        hpoCode: ext.firstPhenoId ? `${ext.firstPhenoId}${ext.firstPhenoLabel ? ` - ${ext.firstPhenoLabel}` : ""}` : "",
        fileFormat: ext.dataFormat !== "UNSPECIFIED" ? ext.dataFormat : "",
        format: ext.dataFormat !== "UNSPECIFIED" ? ext.dataFormat : "",
        ancestryRegion: ext.hancestroLabel || ext.subjectAncestry || "",
        bloodGroup: ext.bloodGrp !== "N/A" ? ext.bloodGrp : "",
        clinicalSignificance: ext.sig !== "UNSPECIFIED" ? ext.sig : "",
        zygosity: ext.zyg !== "UNSPECIFIED" ? ext.zyg : "",
        phenopacket: fetchedPheno,
      },
      summaryKeyHex: ownerKeys.summaryKeyHex || "",
      rawKeyHex: ownerKeys.keyHex || "",
      rawCid,
      account: activeAccount,
      dataId: effectiveDataId,
    });
    if (signal?.aborted) {
      return {
        captured: false,
        warning: "Pre-revoke metadata snapshot aborted before IndexedDB persistence.",
      };
    }
    await saveOwnerClinicalMetaSnapshotPersistent(rawCid, env, activeAccount, { signal });
    return { captured: true, existed: false };
  } catch (err) {
    return {
      captured: false,
      warning: `Pre-revoke metadata snapshot skipped (non-blocking): ${err?.message || err}`,
    };
  }
}

/**
 * Data Status Updates (Pause / Resume / Revoke) - Enforces onlyDataOwner
 */
export async function updateDatasetStatus({
  dataId,
  newStatusNum,
  account,
  signer,
  dataset = null,
  contracts = null,
  researcherKeyPair = null,
  registryAddress = null,
}) {
  if (!signer) throw new Error("Wallet not connected.");
  const activeAccount = account || (await signer.getAddress());
  let snapshotCapture = null;
  // PRIV-04: Non-blocking pre-revoke snapshot backfill for legacy Active records (bounded by 2,500ms budget; NEVER blocks revoke tx!)
  if (Number(newStatusNum) === 2 && (dataset?.rawCid || dataset?.rawCiphertextCid)) {
    try {
      snapshotCapture = await runPreRevokeSnapshotCaptureWithDeadline({
        dataset,
        dataId,
        account: activeAccount,
        signer,
        contracts,
        researcherKeyPair,
      });
    } catch (capErr) {
      snapshotCapture = { captured: false, warning: capErr?.message || String(capErr) };
    }
  }
  const tx = await executeSerializedTx(activeAccount, async () => {
    const registry = new ethers.Contract(
      registryAddress || contractAddresses.GenomicsRegistry,
      GenomicsRegistryABI,
      signer
    );
    const sent = await registry.updateDataStatus(dataId, newStatusNum);
    await sent.wait();
    return sent;
  });
  if (snapshotCapture && tx && typeof tx === "object") {
    tx.snapshotCapture = snapshotCapture;
  }
  return tx;
}

/**
 * Data Access Fee Update - Enforces onlyDataOwner Access Control
 */
export async function updateDatasetPrice({ dataId, newPriceGeno, account, signer }) {
  if (!signer) throw new Error("Wallet not connected.");
  const trimmedPrice = String(newPriceGeno ?? "").trim();
  if (!/^\d+(\.\d{1,18})?$/.test(trimmedPrice)) {
    throw new Error("Access fee ($GENO) must be a valid positive decimal number (up to 18 decimals).");
  }
  const newPriceWei = ethers.parseUnits(trimmedPrice, 18);
  if (newPriceWei <= 0n) {
    throw new Error("Access fee ($GENO) must be greater than 0.");
  }
  const activeAccount = account || (await signer.getAddress());
  return executeSerializedTx(activeAccount, async () => {
    const registry = new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, signer);
    const tx = await registry.updateDataPrice(dataId, newPriceWei);
    await tx.wait();
    return tx;
  });
}

/**
 * Grant Direct Viewing Access without payment - Enforces onlyDataOwner Access Control
 */
export async function grantDirectDatasetAccess({ dataId, recipientAddress, account, signer }) {
  if (!signer) throw new Error("Wallet not connected.");
  if (!ethers.isAddress(recipientAddress)) throw new Error("Invalid recipient EVM address.");
  const activeAccount = account || (await signer.getAddress());
  return executeSerializedTx(activeAccount, async () => {
    const registry = new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, signer);
    const tx = await registry.grantDirectAccess(dataId, recipientAddress);
    await tx.wait();
    return tx;
  });
}

async function fetchOnChainOwnerHandoffCapsule(registry, dataId, ownerAddress) {
  if (!registry || dataId === undefined || dataId === null) return "";
  try {
    if (typeof registry.getOwnerHandoffCapsule === "function") {
      const cap = await registry.getOwnerHandoffCapsule(dataId, ownerAddress ? { from: ownerAddress } : {});
      if (typeof cap === "string" && cap.trim().length > 0) return cap;
    }
  } catch {
    try {
      if (typeof registry.getOwnerHandoffCapsule?.staticCall === "function") {
        const cap = await registry.getOwnerHandoffCapsule.staticCall(
          dataId,
          ownerAddress ? { from: ownerAddress } : {}
        );
        if (typeof cap === "string" && cap.trim().length > 0) return cap;
      }
    } catch {}
  }
  return "";
}

async function recoverOwnerDatasetKeys({
  dataId,
  rawCid,
  ownerAddress,
  ownerKeyPair = null,
  registry = null,
  includeKeyHex = true
}) {
  const effectiveKeyPair = ownerKeyPair || (ownerAddress ? await loadPersistentKeyPair(ownerAddress) : null);
  let lastDecryptErr = null;
  if (effectiveKeyPair?.privateKey) {
    const localOwnerCapsule = rawCid ? await loadOwnerCapsulePersistent(rawCid, ownerAddress) : null;
    if (localOwnerCapsule) {
      try {
        const recovered = await decryptKeyCapsule(localOwnerCapsule, effectiveKeyPair.privateKey, { includeKeyHex });
        if (recovered?.activeKey || recovered?.keyHex) {
          return {
            keyHex: recovered.keyHex || null,
            activeKey: recovered.activeKey || null,
            summaryKeyHex: recovered.summaryKeyHex || null,
            summaryActiveKey: recovered.summaryActiveKey || null,
            source: "local"
          };
        }
      } catch (e) {
        lastDecryptErr = e;
      }
    }
    // NEW-CRITIC-01 / F19: Fallback to on-chain secondary-owner DEK handoff capsule when local vault lacks the DEK
    if (registry && dataId !== undefined && dataId !== null) {
      const handoffCapsule = await fetchOnChainOwnerHandoffCapsule(registry, dataId, ownerAddress);
      if (handoffCapsule) {
        try {
          const recovered = await decryptKeyCapsule(handoffCapsule, effectiveKeyPair.privateKey, { includeKeyHex });
          if (recovered?.activeKey || recovered?.keyHex) {
            if (rawCid && ownerAddress) {
              try {
                await saveOwnerCapsulePersistent(rawCid, handoffCapsule, ownerAddress);
              } catch {}
            }
            return {
              keyHex: recovered.keyHex || null,
              activeKey: recovered.activeKey || null,
              summaryKeyHex: recovered.summaryKeyHex || null,
              summaryActiveKey: recovered.summaryActiveKey || null,
              source: "handoff"
            };
          }
        } catch (e) {
          lastDecryptErr = e;
        }
      }
    }
  }
  return {
    keyHex: null,
    activeKey: null,
    summaryKeyHex: null,
    summaryActiveKey: null,
    decryptError: lastDecryptErr,
    source: null
  };
}

/**
 * Store an RSA-OAEP DEK handoff capsule on-chain for an incoming secondary NFT owner (F19 / NEW-CRITIC-01).
 */
export async function storeOwnerHandoffCapsule({
  dataId,
  nextOwnerAddress,
  nextOwnerPublicKeyJwk = null,
  rawCid,
  ownerAddress,
  account,
  signer,
  registryContract = null,
  ownerKeyPair = null,
}) {
  if (!signer) throw new Error("Wallet not connected.");
  const trimmedNext = String(nextOwnerAddress || "").trim();
  if (!ethers.isAddress(trimmedNext) || trimmedNext === ethers.ZeroAddress) {
    throw new Error("Invalid incoming secondary owner EVM address.");
  }
  const activeAccount = account || ownerAddress || (await signer.getAddress());
  if (trimmedNext.toLowerCase() === activeAccount.toLowerCase()) {
    throw new Error("Incoming secondary owner address must differ from the current owner.");
  }
  const registry =
    registryContract || new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, signer);

  let targetPubKey = nextOwnerPublicKeyJwk;
  if (!targetPubKey) {
    targetPubKey = await registry.researcherPublicKeys(trimmedNext);
  }
  if (!targetPubKey || (typeof targetPubKey === "string" && targetPubKey.trim().length === 0)) {
    throw new Error("Incoming secondary owner has not registered an RSA-OAEP public key on-chain yet.");
  }

  const { keyHex, summaryKeyHex, decryptError } = await recoverOwnerDatasetKeys({
    dataId,
    rawCid,
    ownerAddress: ownerAddress || activeAccount,
    ownerKeyPair,
    registry,
  });
  if (!keyHex) {
    if (decryptError) {
      throw new Error(
        `Unable to unwrap dataset DEK with this device's RSA private key: ${decryptError.name || decryptError.message}`
      );
    }
    throw new Error("Dataset decryption key not found on this device or on-chain handoff capsule.");
  }

  const capsule = await packageKeyCapsule(
    keyHex,
    targetPubKey,
    trimmedNext,
    ownerAddress || activeAccount,
    summaryKeyHex ? { summaryKeyHex } : null
  );

  return executeSerializedTx(activeAccount, async () => {
    const tx = await registry.storeOwnerHandoffCapsule(dataId, trimmedNext, capsule);
    await tx.wait();
    return { tx, capsule };
  });
}

/**
 * Dispatch Key Capsule to a buyer on-chain via storeTransformedCapsule or gas-optimized emitTransformedCapsule
 */
export async function dispatchCapsuleToBuyer({
  dataId,
  recipientAddress,
  recipientPublicKeyJwk,
  rawCid,
  ownerAddress,
  account,
  signer,
  registryContract = null,
  ownerKeyPair = null,
  useEventOnly = false
}) {
  if (!signer) throw new Error("Wallet not connected.");

  const activeAccount = account || ownerAddress || (await signer.getAddress());
  const registry =
    registryContract || new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, signer);
  const { keyHex, summaryKeyHex } = await recoverOwnerDatasetKeys({
    dataId,
    rawCid,
    ownerAddress: ownerAddress || activeAccount,
    ownerKeyPair,
    registry,
  });

  if (!keyHex) {
    throw new Error("Dataset decryption key not found on this device.");
  }

  const capsule = await packageKeyCapsule(
    keyHex,
    recipientPublicKeyJwk,
    recipientAddress,
    ownerAddress || activeAccount,
    summaryKeyHex ? { summaryKeyHex } : null
  );

  return executeSerializedTx(activeAccount, async () => {
    let tx;
    if (useEventOnly && typeof registry.emitTransformedCapsule === "function") {
      // Persists capsule in on-chain storage AND emits CapsuleStored event log for off-chain indexers
      tx = await registry.emitTransformedCapsule(dataId, recipientAddress, capsule);
    } else {
      tx = await registry.storeTransformedCapsule(dataId, recipientAddress, capsule);
    }
    await tx.wait();
    return tx;
  });
}

/**
 * Direct Non-Escrow Access Purchase with Immediate EIP-2981 Royalty Settlement & Slippage Cap
 * (Note: No timelocked escrow or refund guarantee; use purchaseDatasetWithEscrow for fair-exchange escrow.)
 */
export async function purchaseDatasetAccess({ dataset, account, signer, researcherKeyPair }) {
  if (!account || !signer) throw new Error("Wallet not connected.");

  return executeSerializedTx(account, async () => {
    const token = new ethers.Contract(contractAddresses.GenomicToken, GenomicTokenABI, signer);
    const registry = new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, signer);

    const priceWei =
      dataset.priceWei !== undefined && dataset.priceWei !== null && String(dataset.priceWei).trim() !== ""
        ? BigInt(dataset.priceWei)
        : ethers.parseUnits(String(dataset.priceFormatted ?? dataset.price), 18);
    const balWei = await token.balanceOf(account);

    if (balWei < priceWei) {
      throw new Error("Insufficient $GENO balance. Use +1,000 Faucet to fund wallet.");
    }

    // 1/2: Check and approve allowance if needed
    const currentAllowance = await token.allowance(account, contractAddresses.GenomicsRegistry);
    if (currentAllowance < priceWei) {
      const approveTx = await token.approve(contractAddresses.GenomicsRegistry, priceWei);
      await approveTx.wait();
    }

    // 2/2: Grant direct access with mandatory MEV slippage protection (F17)
    const buyTx = await registry["grantAccess(uint256,uint256)"](dataset.dataId, priceWei);
    await buyTx.wait();
    return buyTx;
  });
}

/**
 * Purchase Access with Timelocked Escrow Protection & Dispute Window Refund Guarantee
 */
export async function purchaseDatasetWithEscrow({ dataset, disputeWindowDays = 1, account, signer }) {
  if (!account || !signer) throw new Error("Wallet not connected.");

  return executeSerializedTx(account, async () => {
    const token = new ethers.Contract(contractAddresses.GenomicToken, GenomicTokenABI, signer);
    const registry = new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, signer);

    const priceWei =
      dataset.priceWei !== undefined && dataset.priceWei !== null && String(dataset.priceWei).trim() !== ""
        ? BigInt(dataset.priceWei)
        : ethers.parseUnits(String(dataset.priceFormatted ?? dataset.price), 18);
    const balWei = await token.balanceOf(account);

    if (balWei < priceWei) {
      throw new Error("Insufficient $GENO balance. Use +1,000 Faucet to fund wallet.");
    }

    const currentAllowance = await token.allowance(account, contractAddresses.GenomicsRegistry);
    if (currentAllowance < priceWei) {
      const approveTx = await token.approve(contractAddresses.GenomicsRegistry, priceWei);
      await approveTx.wait();
    }

    // BOOST-V4-06 #1: Clamp disputeWindowSeconds strictly within [1h, min(30d, accessDurationSec)]
    const rawAccessDur = Number(dataset.accessDurationSec ?? dataset.accessDuration ?? 0);
    const maxAllowedWindow =
      Number.isFinite(rawAccessDur) && rawAccessDur >= 3600
        ? Math.min(30 * 86400, Math.floor(rawAccessDur))
        : 30 * 86400;
    const requestedWindow = Math.max(3600, Math.floor(Number(disputeWindowDays || 1) * 86400));
    const disputeWindowSeconds = Math.max(3600, Math.min(requestedWindow, maxAllowedWindow));
    const buyTx = await registry.grantAccessWithEscrow(dataset.dataId, disputeWindowSeconds, priceWei);
    await buyTx.wait();
    return buyTx;
  });
}

/**
 * Claim 100% Escrow Refund if capsule is not delivered within the dispute window
 */
export async function claimDatasetEscrowRefund({ dataId, account, signer }) {
  if (!signer) throw new Error("Wallet not connected.");
  const activeAccount = account || (await signer.getAddress());
  return executeSerializedTx(activeAccount, async () => {
    const registry = new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, signer);
    const tx = await registry.claimEscrowRefund(dataId);
    await tx.wait();
    return tx;
  });
}

/**
 * Claim 100% Buyer Refund if a disputed escrow remains unresolved past DISPUTE_ARBITRATION_TIMEOUT (30 days)
 */
export async function claimDisputeTimeoutRefund({ dataId, account, signer }) {
  if (!signer) throw new Error("Wallet not connected.");
  const activeAccount = account || (await signer.getAddress());
  return executeSerializedTx(activeAccount, async () => {
    const registry = new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, signer);
    const tx = await registry.claimDisputeTimeoutRefund(dataId);
    await tx.wait();
    return tx;
  });
}

/**
 * Buyer explicitly confirms satisfactory capsule delivery and releases escrow immediately
 */
export async function confirmCapsuleAndReleaseEscrow({ dataId, account, signer }) {
  if (!signer) throw new Error("Wallet not connected.");
  const activeAccount = account || (await signer.getAddress());
  return executeSerializedTx(activeAccount, async () => {
    const registry = new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, signer);
    const tx = await registry.confirmCapsuleAndReleaseEscrow(dataId);
    await tx.wait();
    return tx;
  });
}

/**
 * Dispute a delivered or undelivered capsule during the active dispute window
 */
export async function disputeCapsule({ dataId, account, signer }) {
  if (!signer) throw new Error("Wallet not connected.");
  const activeAccount = account || (await signer.getAddress());
  return executeSerializedTx(activeAccount, async () => {
    const registry = new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, signer);
    const tx = await registry.disputeCapsule(dataId);
    await tx.wait();
    return tx;
  });
}

/**
 * Buyer toggles manual confirmation release for their escrow
 */
export async function setManualEscrowRelease({ dataId, manual, account, signer }) {
  if (!signer) throw new Error("Wallet not connected.");
  const activeAccount = account || (await signer.getAddress());
  return executeSerializedTx(activeAccount, async () => {
    const registry = new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, signer);
    const tx = await registry.setManualEscrowRelease(dataId, manual);
    await tx.wait();
    return tx;
  });
}

/**
 * Manually release escrowed payment to seller once capsule is verified/delivered and dispute window passes
 */
export async function releaseEscrow({ dataId, buyer, account, signer }) {
  if (!signer) throw new Error("Wallet not connected.");
  const activeAccount = account || (await signer.getAddress());
  return executeSerializedTx(activeAccount, async () => {
    const registry = new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, signer);
    const tx = await registry.releaseEscrow(dataId, buyer);
    await tx.wait();
    return tx;
  });
}

/**
 * Arbiter admin resolves a post-delivery escrow dispute (refund buyer 100% or release to seller + EIP-2981 royalty)
 */
export async function resolveEscrowDispute({ dataId, buyer, refundBuyer, account, signer }) {
  if (!signer) throw new Error("Wallet not connected.");
  const activeAccount = account || (await signer.getAddress());
  return executeSerializedTx(activeAccount, async () => {
    const registry = new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, signer);
    const tx = await registry.resolveEscrowDispute(dataId, buyer, Boolean(refundBuyer));
    await tx.wait();
    return tx;
  });
}

/**
 * Query active escrow deposit details for a dataset purchase
 */
export async function checkDatasetEscrowStatus({ dataId, account, contracts }) {
  if (!contracts?.registry || !account) return null;
  try {
    const dep = await contracts.registry.escrowDeposits(dataId, account);
    return {
      buyer: dep.buyer,
      amount: Number(ethers.formatUnits(dep.amount, 18)),
      amountWei: dep.amount,
      depositTime: Number(dep.depositTime),
      disputeWindow: Number(dep.disputeWindow),
      released: dep.released,
      refunded: dep.refunded,
      isPending: dep.amount > 0n && !dep.released && !dep.refunded,
    };
  } catch (e) {
    console.warn("Escrow status query error:", e);
    return null;
  }
}

/**
 * Resolve the symmetric AES keys (raw + optional independent summaryKeyHex)
 * via on-chain buyer capsule, event-driven logs, portable buyer vault capsule,
 * persistent owner capsule, or on-chain secondary-owner DEK handoff capsule (F19 / NEW-CRITIC-01).
 */
export async function resolveDatasetKeys({
  dataset,
  account,
  contracts,
  researcherKeyPair,
  includeKeyHex = true
}) {
  // 1. Try to fetch on-chain capsule stored for buyer from contract storage
  let capsuleJson = "";
  try {
    capsuleJson = await contracts.registry.getTransformedCapsule(dataset.dataId, { from: account });
  } catch (_) {
    try {
      capsuleJson = await contracts.registry.getTransformedCapsule.staticCall(dataset.dataId, { from: account });
    } catch {
      try {
        capsuleJson = await contracts.registry.buyerCapsules(dataset.dataId, account, { from: account });
      } catch {
        try {
          capsuleJson = await contracts.registry.getCapsuleForBuyer(dataset.dataId, account, { from: account });
        } catch {
          capsuleJson = "";
        }
      }
    }
  }

  // 1b. Event-driven retrieval fallback if mapping is empty AND dataset is active
  if ((!capsuleJson || capsuleJson.trim().length === 0) && contracts?.registry?.filters?.CapsuleStored) {
    try {
      const hasActive = await contracts.registry.hasActiveAccess(dataset.dataId, account);
      if (hasActive) {
        const filter = contracts.registry.filters.CapsuleStored(dataset.dataId, account);
        const events = await queryFilterChunked(contracts.registry, filter, getDeploymentStartBlock(), "latest");
        if (events && events.length > 0) {
          const latestEvent = events[events.length - 1];
          capsuleJson = latestEvent.args?.capsule || latestEvent.args?.[2] || "";
        }
      }
    } catch (evErr) {
      console.warn("Event-driven capsule retrieval note:", evErr);
    }
  }

  let buyerCapsuleDecryptError = null;
  if (capsuleJson && capsuleJson.trim().length > 0) {
    try {
      const recovered = await decryptKeyCapsule(capsuleJson, researcherKeyPair.privateKey, { includeKeyHex });
      if (recovered?.activeKey || recovered?.keyHex) {
        // Persist encrypted buyer capsule locally (zero plaintext) keyed by (account, dataId, rawCid)
        try {
          await saveBuyerCapsulePersistent(dataset.rawCid, capsuleJson, account, dataset.dataId);
        } catch {}
        return {
          keyHex: recovered.keyHex || null,
          activeKey: recovered.activeKey || null,
          summaryKeyHex: recovered.summaryKeyHex || null,
          summaryActiveKey: recovered.summaryActiveKey || null
        };
      }
    } catch (e) {
      buyerCapsuleDecryptError = e;
      console.warn("Buyer capsule decryption error:", e);
    }
  }

  // 1c. Cross-device Sovereign Vault restored buyer capsule fallback (strictly gated by on-chain active access)
  if (account && dataset.rawCid && researcherKeyPair?.privateKey) {
    try {
      const hasActive = contracts?.registry?.hasActiveAccess
        ? Boolean(await contracts.registry.hasActiveAccess(dataset.dataId, account))
        : false;
      if (hasActive) {
        const localBuyerCapsule = await loadBuyerCapsulePersistent(dataset.rawCid, account, dataset.dataId);
        if (localBuyerCapsule) {
          const recovered = await decryptKeyCapsule(localBuyerCapsule, researcherKeyPair.privateKey, { includeKeyHex });
          if (recovered?.activeKey || recovered?.keyHex) {
            return {
              keyHex: recovered.keyHex || null,
              activeKey: recovered.activeKey || null,
              summaryKeyHex: recovered.summaryKeyHex || null,
              summaryActiveKey: recovered.summaryActiveKey || null
            };
          }
        }
      }
    } catch (e) {
      console.warn("Restored buyer vault capsule note:", e);
    }
  }

  // 2. Check if caller is strictly the data owner with persistent capsule in IndexedDB OR on-chain owner handoff capsule (HIGH-06 / F19 / NEW-CRITIC-01)
  let ownerCapsuleDecryptError = null;
  const effectiveOwnerAddr = dataset?.owner || dataset?.currentOwner || "";
  const isOwner = Boolean(account && effectiveOwnerAddr && account.toLowerCase() === effectiveOwnerAddr.toLowerCase());
  if (isOwner && researcherKeyPair?.privateKey) {
    const recoveredOwner = await recoverOwnerDatasetKeys({
      dataId: dataset.dataId,
      rawCid: dataset.rawCid,
      ownerAddress: account,
      ownerKeyPair: researcherKeyPair,
      registry: contracts?.registry || null,
      includeKeyHex
    });
    if (recoveredOwner?.activeKey || recoveredOwner?.keyHex) {
      return {
        keyHex: recoveredOwner.keyHex || null,
        activeKey: recoveredOwner.activeKey || null,
        summaryKeyHex: recoveredOwner.summaryKeyHex || null,
        summaryActiveKey: recoveredOwner.summaryActiveKey || null
      };
    }
    if (recoveredOwner?.decryptError) {
      ownerCapsuleDecryptError = recoveredOwner.decryptError;
      console.warn("Owner capsule recovery note:", ownerCapsuleDecryptError);
    }
  }

  const unwrapErr = buyerCapsuleDecryptError || ownerCapsuleDecryptError;
  if (unwrapErr) {
    throw new Error(
      `Delivered key capsule could not be unwrapped by this device's RSA-OAEP private key (key mismatch or cross-device key rotation: ${unwrapErr.name || unwrapErr.message}). Import your Sovereign Vault backup or request capsule re-dispatch.`
    );
  }

  throw new Error("Access capsule pending distribution from data owner or capsule dispatcher.");
}

async function resolveAesKeyForDataset(params) {
  const { activeKey, keyHex } = await resolveDatasetKeys({ ...params, includeKeyHex: false });
  return activeKey || keyHex;
}

function hasBinaryMagicOrNullBytes(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) return false;
  // GZIP / BGZF (.vcf.gz, .fastq.gz): 0x1f 0x8b
  if (bytes.length >= 2 && bytes[0] === 0x1f && bytes[1] === 0x8b) return true;
  // BAM uncompressed magic: "BAM\1"
  if (bytes.length >= 4 && bytes[0] === 0x42 && bytes[1] === 0x41 && bytes[2] === 0x4d && bytes[3] === 0x01) return true;
  // Crypt4GH container magic: "crypt4gh"
  if (
    bytes.length >= 8 &&
    bytes[0] === 0x63 && bytes[1] === 0x72 && bytes[2] === 0x79 && bytes[3] === 0x70 &&
    bytes[4] === 0x74 && bytes[5] === 0x34 && bytes[6] === 0x67 && bytes[7] === 0x68
  ) {
    return true;
  }
  const checkLen = Math.min(bytes.length, 8192);
  for (let i = 0; i < checkLen; i++) {
    if (bytes[i] === 0x00) return true;
  }
  return false;
}

export function decodeGenomicPayloadOnce(bytes) {
  if (!(bytes instanceof Uint8Array) || bytes.length === 0) {
    return { isBinary: false, text: "" };
  }
  if (hasBinaryMagicOrNullBytes(bytes)) {
    return { isBinary: true, bytes };
  }
  try {
    const text = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
    return { isBinary: false, text };
  } catch {
    return { isBinary: true, bytes };
  }
}

export function isBinaryGenomicPayload(bytes) {
  return decodeGenomicPayloadOnce(bytes).isBinary;
}

/**
 * In-Memory Decryption: Download Ciphertext -> Verify SHA-256 Hash -> Resolve Capsule -> AES-256-GCM
 * Preserves 100% raw byte fidelity for binary genomic formats (.vcf.gz, .bam, .c4gh) while decoding UTF-8 text formats
 * in a single pass and zeroing intermediate plaintext buffers in RAM (M-02 / INV-04).
 */
export async function decryptDatasetPayload({
  dataset,
  account,
  contracts,
  signer = null,
  researcherKeyPair,
  onProgress,
  allowLegacyGnc1 = false
}) {
  if (!researcherKeyPair) {
    throw new Error("Decryption keypair not initialized.");
  }

  // 1/4: Fetch ciphertext blob from IPFS with resilient exponential backoff & SIWE auth headers for private gateway
  const gatewayAuthOpts = await resolveGatewayAuthContext({
    signer,
    account,
    contracts,
    dataId: dataset.dataId
  });
  const downloadedBlob = await smartReadWithRetry(() =>
    retrieveFromIpfs(dataset.rawCid, undefined, { ...gatewayAuthOpts, privatePayload: true })
  );

  // 2/4: Cryptographic integrity check against on-chain anchor
  const computedHash = await computeDataHash(downloadedBlob);
  if (computedHash.toLowerCase() !== dataset.rawDataHash.toLowerCase()) {
    throw new Error("Cryptographic tamper detected: Downloaded blob hash does not match On-Chain Anchor!");
  }

  // 3/4: Resolve RSA-OAEP Key Capsule
  const recoveredAesKey = await resolveAesKeyForDataset({ dataset, account, contracts, researcherKeyPair });

  // 4/4: In-Memory AES-256-GCM Decryption as lossless Uint8Array first, single-pass UTF-8 decode + scrub
  const rawBytes = await decryptGenomicDataChunked(downloadedBlob, recoveredAesKey, {
    onProgress,
    asString: false,
    expectedRawDataHash: dataset.rawDataHash,
    requireExpectedRawDataHash: true,
    allowLegacyGnc1: Boolean(allowLegacyGnc1)
  });
  let returnRawBytes = false;
  try {
    const decoded = decodeGenomicPayloadOnce(rawBytes);
    if (decoded.isBinary) {
      returnRawBytes = true;
      return rawBytes;
    }
    return decoded.text;
  } finally {
    if (!returnRawBytes && rawBytes instanceof Uint8Array) {
      rawBytes.fill(0);
    }
  }
}

/**
 * Fetch all registry data items pagination-first (getDataItemsPaginated) to stay well within
 * public RPC gas limits on large catalogs, falling back to getAllDataItems() only when unavailable.
 */
export async function fetchAllRegistryDataItems(registry, pageSize = 100) {
  if (!registry) return [];
  if (typeof registry.getDataItemsPaginated === "function") {
    const safePageSize = Math.max(1, Math.floor(Number(pageSize) || 100));
    const collected = [];
    let offset = 0;
    let total = Infinity;
    while (offset < total) {
      const res = await registry.getDataItemsPaginated(offset, safePageSize);
      const pageItems = res?.[0] || [];
      total = Number(res?.[1] ?? 0n);
      if (!pageItems || pageItems.length === 0) break;
      collected.push(...pageItems);
      offset += pageItems.length;
    }
    return collected;
  }
  const rawItems = await registry.getAllDataItems();
  return Array.from(rawItems || []);
}

/**
 * Harvest active on-chain buyer capsules for an account so cross-device Sovereign Key Vault
 * exports capture all purchased datasets even before the researcher clicks "Decrypt" on Device A.
 */
export async function collectActiveBuyerCapsulesForAccount({
  account,
  contracts,
  datasets = null,
  researcherKeyPair = null,
}) {
  if (!account || !contracts?.registry) return [];
  const normAccount = account.toLowerCase();
  const buyerKeyPair = researcherKeyPair || (await loadPersistentKeyPair(account));
  if (!buyerKeyPair?.privateKey) return [];
  const collected = [];
  let items = Array.isArray(datasets) ? datasets : null;
  if (!items) {
    try {
      const rawItems = await fetchAllRegistryDataItems(contracts.registry, 100);
      items = rawItems.map((r) => ({
        dataId: Number(r.dataId),
        owner: r.currentOwner,
        rawCid: r.rawCiphertextCid,
        statusNum: Number(r.status),
      }));
    } catch {
      return [];
    }
  }
  const eligibleItems = items.filter((d) => {
    const dataId = Number(d?.dataId || 0);
    const rawCid = d?.rawCid || d?.rawCiphertextCid || "";
    const ownerAddr = String(d?.owner || d?.currentOwner || "").toLowerCase();
    return Boolean(dataId && rawCid && ownerAddr !== normAccount);
  });
  const harvested = await runWithConcurrency(
    eligibleItems,
    async (d) => {
      const dataId = Number(d?.dataId || 0);
      const rawCid = d?.rawCid || d?.rawCiphertextCid || "";
      try {
        const hasActive = Boolean(await contracts.registry.hasActiveAccess(dataId, account));
        if (!hasActive) return null;
        let capsuleJson = "";
        try {
          capsuleJson = await contracts.registry.getTransformedCapsule(dataId, { from: account });
        } catch {
          try {
            capsuleJson = await contracts.registry.getTransformedCapsule.staticCall(dataId, { from: account });
          } catch {
            try {
              capsuleJson = await contracts.registry.buyerCapsules(dataId, account, { from: account });
            } catch {
              capsuleJson = "";
            }
          }
        }
        if ((!capsuleJson || !capsuleJson.trim()) && contracts.registry?.filters?.CapsuleStored) {
          try {
            const evs = await queryFilterChunked(
              contracts.registry,
              contracts.registry.filters.CapsuleStored(dataId, account),
              getDeploymentStartBlock(),
              "latest"
            );
            if (evs && evs.length > 0) {
              const latest = evs[evs.length - 1];
              capsuleJson = latest.args?.capsule || latest.args?.[2] || "";
            }
          } catch {}
        }
        if (capsuleJson && capsuleJson.trim().length > 0) {
          // H-05 / Bonus #2: Verify capsule unwraps cleanly with active device private key BEFORE persisting/exporting
          const recovered = await decryptKeyCapsule(capsuleJson, buyerKeyPair.privateKey);
          if (!recovered?.keyHex) return null;
          try {
            await saveBuyerCapsulePersistent(rawCid, capsuleJson, account, dataId);
          } catch {}
          return { dataId, rawCid, capsule: capsuleJson };
        }
      } catch {}
      return null;
    },
    6
  );
  for (const entry of harvested) {
    if (entry) collected.push(entry);
  }
  return collected;
}

/**
 * Export Sovereign Encrypted Key Vault Backup (.json)
 * CRY-02: Preserves default `string` return type; pass `{ includeMeta: true }` to receive `{ payloadJson, vaultFingerprint }`.
 */
export async function exportSovereignVault({
  signer,
  account,
  password,
  contracts = null,
  datasets = null,
  extraBuyerCapsules = [],
  includeMeta = false,
  verifyDeterministicSignature,
}) {
  const harvested = contracts?.registry
    ? await collectActiveBuyerCapsulesForAccount({ account, contracts, datasets })
    : [];
  const mergedExtra = [...harvested, ...(Array.isArray(extraBuyerCapsules) ? extraBuyerCapsules : [])];
  const shouldVerifyDetSig =
    typeof verifyDeterministicSignature === "boolean"
      ? verifyDeterministicSignature
      : Boolean(signer && (password === undefined || password === null));
  return await exportSovereignKeyVault({
    signer,
    account,
    password,
    extraBuyerCapsules: mergedExtra,
    includeMeta: Boolean(includeMeta),
    verifyDeterministicSignature: shouldVerifyDetSig,
  });
}

/**
 * Import Sovereign Encrypted Key Vault Backup (.json)
 */
export async function importSovereignVault({ signer, account, backupData, password }) {
  return await importSovereignKeyVault({ signer, account, backupData, password });
}

/**
 * Decrypt Clinical Summary Report (.pdf) using on-chain capsule and return Uint8Array bytes
 */
export async function decryptSummaryReport({ dataset, account, contracts, signer = null, researcherKeyPair }) {
  if (!researcherKeyPair) {
    throw new Error("Decryption keypair not initialized.");
  }
  if (!dataset.summaryCid) {
    throw new Error("No clinical summary report CID associated with this dataset.");
  }

  // 1. Fetch ciphertext blob from IPFS with resilient exponential backoff & SIWE auth headers for private gateway
  const gatewayAuthOpts = await resolveGatewayAuthContext({
    signer,
    account,
    contracts,
    dataId: dataset.dataId
  });
  const downloadedBlob = await smartReadWithRetry(() =>
    retrieveFromIpfs(dataset.summaryCid, undefined, { ...gatewayAuthOpts, privatePayload: true })
  );

  // 1b. Cryptographic SHA-256 integrity check & Dual-Anchor Verification (Invariant 05 & DEF2-2-06)
  const computedHash = await computeDataHash(downloadedBlob);
  if (!computedHash || !/^0x[0-9a-fA-F]{64}$/.test(computedHash)) {
    throw new Error("Integrity check failed: Computed SHA-256 hash is invalid.");
  }

  if (dataset.summaryDataHash) {
    const expectedHash = (dataset.summaryDataHash.startsWith("0x")
      ? dataset.summaryDataHash
      : "0x" + dataset.summaryDataHash
    ).toLowerCase();
    if (computedHash.toLowerCase() !== expectedHash) {
      throw new Error("Cryptographic tamper detected: Downloaded summary report hash does not match On-Chain Anchor!");
    }
  }

  if (dataset.summaryCid) {
    await verifySummaryCidIntegrity(dataset.summaryCid, downloadedBlob, computedHash);
  }

  // 2. Resolve RSA-OAEP Key Capsule (raw key + optional independent random summaryKeyHex)
  const {
    keyHex: recoveredAesKey,
    activeKey: recoveredActiveKey,
    summaryKeyHex: capsuleSummaryKeyHex,
    summaryActiveKey: capsuleSummaryActiveKey
  } = await resolveDatasetKeys({
    dataset,
    account,
    contracts,
    researcherKeyPair
  });

  // 3. Decrypt binary PDF payload: prefer independent random summaryActiveKey / summaryKeyHex packaged inside capsule;
  //    fall back to deterministic domain-separated / base key ONLY for legacy capsules omitting summaryKeyHex.
  const unwrapSummaryOutput = (rawDecryptedBytes) => {
    if (rawDecryptedBytes instanceof Uint8Array && rawDecryptedBytes.length > 2 && rawDecryptedBytes[0] === 0x7b) {
      try {
        const parsedBundle = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(rawDecryptedBytes));
        if (
          parsedBundle &&
          parsedBundle.format === "GENOCHAIN_SUMMARY_BUNDLE_V1" &&
          typeof parsedBundle.pdfHex === "string" &&
          parsedBundle.pdfHex.length >= 16 &&
          parsedBundle.pdfHex.length % 2 === 0
        ) {
          const pdfOut = new Uint8Array(parsedBundle.pdfHex.match(/.{1,2}/g).map((b) => parseInt(b, 16)));
          rawDecryptedBytes.fill(0);
          return pdfOut;
        }
      } catch {
        // Not a JSON summary bundle; return raw PDF bytes untouched
      }
    }
    return rawDecryptedBytes;
  };

  if (capsuleSummaryActiveKey) {
    return unwrapSummaryOutput(await decryptGenomicPayload(downloadedBlob, capsuleSummaryActiveKey, false));
  }
  if (capsuleSummaryKeyHex && /^[0-9a-fA-F]{64}$/.test(capsuleSummaryKeyHex)) {
    return unwrapSummaryOutput(await decryptGenomicPayload(downloadedBlob, capsuleSummaryKeyHex, false));
  }
  const cleanKeyHex = typeof recoveredAesKey === "string" ? recoveredAesKey.replace(/^0x/, "").toLowerCase() : "";
  if (cleanKeyHex.length === 64) {
    const legacySummaryKeyHex = ethers
      .sha256(ethers.toUtf8Bytes(`GENOCHAIN_SUMMARY_PDF_DOMAIN_V1:${cleanKeyHex}`))
      .slice(2);
    try {
      return unwrapSummaryOutput(await decryptGenomicPayload(downloadedBlob, legacySummaryKeyHex, false));
    } catch {
      // Fallback for legacy datasets encrypted prior to domain separation
    }
  }
  const decryptedPdfBytes = await decryptGenomicPayload(downloadedBlob, recoveredActiveKey || recoveredAesKey, false);
  return unwrapSummaryOutput(decryptedPdfBytes);
}

/**
 * Authorize or revoke a delegated capsule delivery worker for a dataset (onlyDataOwner)
 */
export async function setDatasetCapsuleWorker({ dataId, workerAddress, authorized = true, account, signer }) {
  if (!signer) throw new Error("Wallet not connected.");
  if (!ethers.isAddress(workerAddress)) throw new Error("Invalid worker EVM address.");
  const activeAccount = account || (await signer.getAddress());
  return executeSerializedTx(activeAccount, async () => {
    const registry = new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, signer);
    const tx = await registry.setAuthorizedCapsuleWorker(dataId, workerAddress, authorized);
    await tx.wait();
    return tx;
  });
}

/**
 * Toggle global Capsule Dispatcher opt-out for a specific dataset (onlyMutableDataOwner)
 */
export async function setDatasetDispatcherOptOut({ dataId, disabled, account, signer }) {
  if (!signer) throw new Error("Wallet not connected.");
  const activeAccount = account || (await signer.getAddress());
  return executeSerializedTx(activeAccount, async () => {
    const registry = new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, signer);
    const tx = await registry.setDispatcherOptOut(dataId, Boolean(disabled));
    await tx.wait();
    return tx;
  });
}

/**
 * Replace Privacy-Preserving Blinded Trait Tags on-chain (onlyDataOwner, max 16)
 */
export async function updateDatasetBlindTags({ dataId, blindTags, account, signer }) {
  if (!signer) throw new Error("Wallet not connected.");
  const activeAccount = account || (await signer.getAddress());
  return executeSerializedTx(activeAccount, async () => {
    const registry = new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, signer);
    const tx = await registry.setDatasetBlindTags(dataId, blindTags);
    await tx.wait();
    return tx;
  });
}

/**
 * Query datasets matching a privacy-preserving blinded Keccak-256 trait tag on-chain
 */
export async function buildResearcherCohortSearchEnvelope({
  cohortSalt,
  cohortId = "",
  researcherAddress,
  contracts,
}) {
  if (!contracts?.registry) throw new Error("Registry contract not initialized.");
  if (!ethers.isAddress(String(researcherAddress || "").trim())) {
    throw new Error("Valid researcher EVM address is required.");
  }
  const cleanAddr = String(researcherAddress).trim();
  const onChainPubKey = await contracts.registry.researcherPublicKeys(cleanAddr);
  if (!onChainPubKey || typeof onChainPubKey !== "string" || !onChainPubKey.trim()) {
    throw new Error("Target researcher has not registered an RSA-OAEP public key on-chain.");
  }
  return await packageCohortSearchKeyEnvelope(cohortSalt, onChainPubKey.trim(), { cohortId });
}

export async function searchDatasetsByBlindTag({
  traitKey,
  traitValue,
  datasetSalt,
  key,
  value,
  salt,
  cohortDataId = "",
  datasets = [],
  contracts,
  account = "",
  researcherKeyPair = null,
  saveUnwrappedCohortKey = true,
}) {
  if (!contracts?.registry) throw new Error("Registry contract not initialized.");
  const effectiveKey = String(traitKey ?? key ?? "").trim();
  const effectiveKeyLower = effectiveKey.toLowerCase();
  const effectiveValue = String(traitValue ?? value ?? "").trim();
  if (!effectiveKey || !effectiveValue) {
    throw new Error("Both trait key and trait value are required for on-chain blind-tag search.");
  }
  const isPublicAttr = PUBLIC_BLIND_TRAIT_KEYS.has(effectiveKeyLower);
  let rawSaltInput = String(datasetSalt ?? salt ?? "").trim();
  let resolvedCohortId = cohortDataId !== null && cohortDataId !== undefined ? String(cohortDataId).trim() : "";

  // F4-4.2: When caller selects a saved (account, cohortDataId) search key without pasting raw salt,
  // hydrate strictly from that account+cohort scope only (zero cross-account or cross-cohort fallback).
  if (!rawSaltInput && account && resolvedCohortId) {
    let scopedRec = loadCohortBlindSaltPersistent(account, resolvedCohortId);
    if (!scopedRec) {
      try {
        const allRows = await getAllCohortBlindSaltsPersistent(account);
        scopedRec = allRows.find((r) => String(r?.scopeId || "").trim() === resolvedCohortId) || null;
      } catch {
        scopedRec = null;
      }
    }
    if (scopedRec?.salt) {
      rawSaltInput = String(scopedRec.salt).trim();
    }
  }

  let effectiveSalt = rawSaltInput;
  let unwrappedEnvelope = false;
  if (effectiveSalt.startsWith("{") && effectiveSalt.includes("GENO-COHORT-SEARCH-KEY-v1")) {
    const kp = researcherKeyPair || (account ? await loadPersistentKeyPair(account) : null);
    if (!kp?.privateKey) {
      throw new Error("Researcher RSA-OAEP private key in IndexedDB is required to unwrap Cohort Search Key Envelope.");
    }
    const unwrapped = await unwrapCohortSearchKeyEnvelope(effectiveSalt, kp.privateKey);
    effectiveSalt = String(unwrapped.cohortSalt || "").trim();
    unwrappedEnvelope = true;
    const envelopeScope = String(unwrapped.cohortId || resolvedCohortId || "").trim();
    if (envelopeScope) {
      resolvedCohortId = envelopeScope;
      if (account && saveUnwrappedCohortKey && effectiveSalt && effectiveSalt !== "GENOCHAIN_COHORT_SALT_V1") {
        try {
          await persistCohortBlindSaltAsync(account, envelopeScope, effectiveSalt, []);
        } catch {
          // Best-effort persistence when IndexedDB/keypair is unavailable; search still proceeds
        }
      }
    }
  }

  // F4-4.2: Hard fail-closed block against public salt fallback on sensitive attributes!
  if (!isPublicAttr) {
    if (!effectiveSalt) {
      throw new Error(
        `Private cohort salt or GENO-COHORT-SEARCH-KEY-v1 envelope is required for sensitive attribute '${effectiveKey}' (public salt fallback is blocked).`
      );
    }
    if (effectiveSalt === "GENOCHAIN_COHORT_SALT_V1") {
      throw new Error(
        `Public discovery salt 'GENOCHAIN_COHORT_SALT_V1' is restricted strictly to public attributes (format, platform) and cannot be used for '${effectiveKey}'.`
      );
    }
  } else if (!effectiveSalt) {
    effectiveSalt = "GENOCHAIN_COHORT_SALT_V1";
  }

  const blindTag = computeBlindTagHex(effectiveKey, effectiveValue, effectiveSalt);
  const isNumericCohortFilter = Boolean(resolvedCohortId && /^\d+$/.test(resolvedCohortId));
  const effectiveDatasets = isNumericCohortFilter
    ? (datasets || []).filter((d) => String(d?.dataId ?? "") === resolvedCohortId)
    : (datasets || []);
  const checks = await runWithConcurrency(
    effectiveDatasets,
    async (d) => {
      try {
        const matched = await contracts.registry.matchesBlindTag(d.dataId, blindTag);
        return matched ? Number(d.dataId) : null;
      } catch {
        return null;
      }
    },
    6
  );
  return {
    blindTag,
    matchingIds: checks.filter((id) => id !== null),
    resolvedCohortId,
    unwrappedEnvelope,
  };
}

/**
 * Quote on-chain Study Reuse Fee (5% of access price, min 1 wei)
 */
export async function quoteStudyReuse({ dataId, contracts }) {
  if (!contracts?.registry) throw new Error("Registry contract not initialized.");
  const feeWei = await contracts.registry.quoteReuseFee(dataId);
  return {
    feeWei,
    feeGeno: Number(ethers.formatUnits(feeWei, 18))
  };
}

/**
 * Pay 5% Study Reuse Fee (with EIP-2981 royalty split) and anchor unique study commitment on-chain
 */
export async function recordDatasetStudyReuse({ dataId, studyTitleOrId, account, signer }) {
  if (!signer) throw new Error("Wallet not connected.");
  const activeAccount = account || (await signer.getAddress());
  return executeSerializedTx(activeAccount, async () => {
    const token = new ethers.Contract(contractAddresses.GenomicToken, GenomicTokenABI, signer);
    const registry = new ethers.Contract(contractAddresses.GenomicsRegistry, GenomicsRegistryABI, signer);

    const feeWei = await registry.quoteReuseFee(dataId);
    const balWei = await token.balanceOf(activeAccount);
    if (balWei < feeWei) {
      throw new Error("Insufficient $GENO balance to pay 5% Study Reuse Fee.");
    }

    const allowance = await token.allowance(activeAccount, contractAddresses.GenomicsRegistry);
    if (allowance < feeWei) {
      const approveTx = await token.approve(contractAddresses.GenomicsRegistry, feeWei);
      await approveTx.wait();
    }

    const label = String(studyTitleOrId || "").trim() || `${Date.now()}`;
    const studyCommitment = ethers.keccak256(
      ethers.toUtf8Bytes(`GENOCHAIN_STUDY_REUSE_V1:${dataId}:${activeAccount.toLowerCase()}:${label}`)
    );
    const tx = await registry.recordStudyReuse(dataId, studyCommitment, feeWei);
    await tx.wait();
    return {
      tx,
      feeWei,
      feeGeno: Number(ethers.formatUnits(feeWei, 18)),
      studyCommitment
    };
  });
}

/**
 * Retrieve and parse GA4GH Phenopacket v2 JSON metadata from IPFS with optional On-Chain Hash Check.
 * F73: Accepts optional SIWE gateway auth context ({ signer, account, contracts, dataId }) so owners
 * can authenticate to the Private IPFS Gateway even when a dataset is Paused.
 */
export async function fetchPhenopacketMetadata({
  metadataCid,
  expectedMetadataHash = null,
  signer = null,
  account = "",
  contracts = null,
  dataId = null,
  dataset = null,
  researcherKeyPair = null,
  allowInteractiveSiwe = true,
  singleAttempt = false,
  fetchSignal = null,
} = {}) {
  if (!metadataCid) throw new Error("Metadata CID is missing.");
  if (fetchSignal?.aborted) {
    throw createPreRevokeAbortError(fetchSignal.reason);
  }
  const hasAuthContext =
    allowInteractiveSiwe !== false &&
    Boolean(signer || contracts?.signer || (dataId !== null && dataId !== undefined));
  const gatewayAuth = hasAuthContext
    ? await resolveGatewayAuthContext({ signer, account, contracts, dataId })
    : {};
  if (fetchSignal?.aborted) {
    throw createPreRevokeAbortError(fetchSignal.reason);
  }
  const fetchOpts = fetchSignal ? { ...gatewayAuth, signal: fetchSignal } : gatewayAuth;
  const bytes = await raceWithAbortSignal(
    singleAttempt
      ? retrieveFromIpfs(metadataCid, undefined, fetchOpts)
      : smartReadWithRetry(
          async () => {
            if (fetchSignal?.aborted) {
              const abortErr = createPreRevokeAbortError(fetchSignal.reason);
              abortErr.nonRetryable = true;
              throw abortErr;
            }
            return retrieveFromIpfs(metadataCid, undefined, fetchOpts);
          },
          fetchSignal ? { signal: fetchSignal } : {}
        ),
    fetchSignal
  );
  if (fetchSignal?.aborted) {
    throw createPreRevokeAbortError(fetchSignal.reason);
  }
  if (expectedMetadataHash && /^0x[0-9a-fA-F]{64}$/.test(expectedMetadataHash) && expectedMetadataHash !== ethers.ZeroHash) {
    const computedHash = await computeDataHash(bytes);
    if (computedHash.toLowerCase() !== expectedMetadataHash.toLowerCase()) {
      throw new Error("Cryptographic tamper detected: Downloaded Phenopacket JSON hash does not match On-Chain Anchor!");
    }
  } else {
    await verifySummaryCidIntegrity(metadataCid, bytes);
  }
  if (fetchSignal?.aborted) {
    throw createPreRevokeAbortError(fetchSignal.reason);
  }
  const jsonText = new TextDecoder().decode(bytes);
  const sanitizedPublic = sanitizeMetadataTree(JSON.parse(jsonText));

  // PRIV-01: When licensed/owner keypair context is supplied, unwrap AES-256-GCM encrypted clinical Phenopacket v2 in RAM
  const encHex = extractEncryptedPhenopacketHex(sanitizedPublic);
  if (encHex && researcherKeyPair?.privateKey && (dataset || dataId !== null)) {
    const targetDs = dataset || { dataId, rawCid: "" };
    const {
      summaryActiveKey,
      summaryKeyHex,
      activeKey,
      keyHex
    } = await raceWithAbortSignal(
      resolveDatasetKeys({
        dataset: targetDs,
        account,
        contracts,
        researcherKeyPair,
        includeKeyHex: false
      }),
      fetchSignal
    );
    if (fetchSignal?.aborted) {
      throw createPreRevokeAbortError(fetchSignal.reason);
    }
    const envBytes = new Uint8Array(encHex.match(/.{1,2}/g).map((b) => parseInt(b, 16)));
    const candidateKeys = [summaryActiveKey, summaryKeyHex, activeKey, keyHex].filter(Boolean);
    for (const k of candidateKeys) {
      if (fetchSignal?.aborted) {
        throw createPreRevokeAbortError(fetchSignal.reason);
      }
      try {
        const decBytes = await decryptGenomicPayload(envBytes, k, false);
        try {
          const clinicalText = new TextDecoder("utf-8", { fatal: true }).decode(decBytes);
          return sanitizeMetadataTree(JSON.parse(clinicalText));
        } finally {
          if (decBytes instanceof Uint8Array) decBytes.fill(0);
        }
      } catch {
        // Try next candidate key if summaryKey vs rawKey differs
      }
    }
  }
  return sanitizedPublic;
}

/**
 * Query live GenomicZkVerifier linkage and trait possession proof status via GenomicsRegistry & ZkProofVerified events.
 * Prioritizes dataset-bound verification (verifyDatasetBoundTrait) over donor-level fallback (verifyDatasetTraitPossession).
 */
export async function verifyDatasetTraitZkStatus({
  dataId,
  contracts,
  rawDataHash = null,
  variantCommitment = null,
  targetTraitId = null,
  bountyTargetTraitId = null,
  geneSymbol = "",
  rsId = "",
  clinvarId = "",
  owner = "",
  originalCreator = ""
}) {
  const result = {
    linked: false,
    verifierAddress: ethers.ZeroAddress,
    bountyCount: 0,
    verified: false,
    datasetBound: false,
    verificationScope: "none",
    matchedTraitId: null,
    matchedCommitment: null,
  };
  if (!contracts?.registry || !dataId) return result;
  try {
    const verifierAddr = await smartReadWithRetry(() => contracts.registry.zkVerifier());
    result.verifierAddress = verifierAddr || ethers.ZeroAddress;
    result.linked = Boolean(verifierAddr && verifierAddr !== ethers.ZeroAddress);

    const readProvider = contracts.registry.runner?.provider || contracts.registry.runner;
    let zkContract = null;
    if (result.linked && readProvider) {
      zkContract = new ethers.Contract(verifierAddr, GenomicZkVerifierABI, readProvider);
      try {
        result.bountyCount = Number(await smartReadWithRetry(() => zkContract.bountyCount()));
      } catch {
        // Optional view query
      }
    }

    if (!result.linked) return result;

    // Build candidate targetTraitId bytes32 hashes from dataset metadata
    const candidateTraits = new Set();
    const addTraitCandidate = (raw) => {
      const s = String(raw || "").trim();
      if (!s) return;
      if (/^0x[0-9a-fA-F]{64}$/.test(s)) {
        candidateTraits.add(s.toLowerCase());
      } else {
        candidateTraits.add(ethers.id(s).toLowerCase());
      }
    };
    if (targetTraitId) addTraitCandidate(targetTraitId);
    if (bountyTargetTraitId) addTraitCandidate(bountyTargetTraitId);

    const rsMatch =
      String(rsId || "").match(/\b(rs\d+)\b/i) ||
      String(geneSymbol || "").match(/\b(rs\d+)\b/i) ||
      String(clinvarId || "").match(/\b(rs\d+)\b/i);
    const cleanRs = rsMatch ? rsMatch[1] : (rsId && !String(rsId).startsWith("var-") && rsId !== "N/A" ? String(rsId).trim() : "");
    const geneTokens = String(geneSymbol || "")
      .replace(/^var-/i, "")
      .split(/[\s(/,:]+/)
      .map((t) => t.trim())
      .filter((t) => t && !/^rs\d+$/i.test(t) && !/^c\./i.test(t) && !/^p\./i.test(t));

    for (const g of geneTokens) {
      addTraitCandidate(g);
      if (cleanRs) addTraitCandidate(`${g}_${cleanRs}`);
    }
    if (cleanRs) {
      addTraitCandidate(cleanRs);
      if (cleanRs.toLowerCase() === "rs671") {
        addTraitCandidate("ALDH2_rs671");
      }
    }

    const candidateDonors = Array.from(
      new Set(
        [owner, originalCreator]
          .filter((addr) => addr && ethers.isAddress(addr) && addr !== ethers.ZeroAddress)
          .map((addr) => addr.toLowerCase())
      )
    );

    // 0. Dataset-bound ZK verification FIRST (binds proof cryptographically to this exact dataset's rawDataHash)
    if (typeof contracts.registry.verifyDatasetBoundTrait === "function") {
      for (const traitHex of candidateTraits) {
        try {
          const boundVerified = Boolean(
            await smartReadWithRetry(() => contracts.registry.verifyDatasetBoundTrait(dataId, traitHex))
          );
          if (boundVerified) {
            result.verified = true;
            result.datasetBound = true;
            result.verificationScope = "dataset";
            result.matchedTraitId = traitHex;
            return result;
          }
        } catch {}
      }
      // Also inspect DatasetTraitAttested events so custom trait hashes bound to this exact dataset are detected
      if (zkContract?.filters?.DatasetTraitAttested) {
        for (const donorLower of candidateDonors) {
          const donorChecksum = ethers.getAddress(donorLower);
          try {
            const boundLogs = await smartReadWithRetry(() =>
              queryFilterChunked(
                zkContract,
                zkContract.filters.DatasetTraitAttested(null, donorChecksum),
                getDeploymentStartBlock(),
                "latest"
              )
            );
            for (const ev of boundLogs || []) {
              const evTraitId = ev.args?.targetTraitId || ev.args?.[2];
              const evRawHash = ev.args?.rawDataHash || ev.args?.[3];
              const evCommitment = ev.args?.variantCommitment || ev.args?.[4];
              if (!evTraitId) continue;
              if (rawDataHash && evRawHash && String(evRawHash).toLowerCase() !== String(rawDataHash).toLowerCase()) {
                continue;
              }
              const boundVerified = Boolean(
                await smartReadWithRetry(() => contracts.registry.verifyDatasetBoundTrait(dataId, evTraitId))
              );
              if (boundVerified) {
                result.verified = true;
                result.datasetBound = true;
                result.verificationScope = "dataset";
                result.matchedTraitId = evTraitId;
                result.matchedCommitment = evCommitment || null;
                return result;
              }
            }
          } catch {}
        }
      }
    }

    const checkTraitPossessionOnChain = async (tId, comm, donorAddr) => {
      try {
        const checkTraitFn =
          contracts.registry["verifyDatasetTraitPossession(uint256,bytes32,bytes32)"] || null;
        if (typeof checkTraitFn === "function") {
          return Boolean(await smartReadWithRetry(() => checkTraitFn(dataId, tId, comm)));
        }
        if (zkContract && donorAddr && ethers.isAddress(donorAddr)) {
          return Boolean(
            await smartReadWithRetry(() => zkContract.hasVerifiedTraitVariant(tId, comm, donorAddr))
          );
        }
      } catch {
        return false;
      }
      return false;
    };

    // 1. Donor-level fallback: Direct commitment verification if provided on dataset
    const explicitComm =
      variantCommitment && /^0x[0-9a-fA-F]{64}$/.test(variantCommitment)
        ? variantCommitment
        : null;
    if (explicitComm) {
      for (const traitHex of candidateTraits) {
        if (await checkTraitPossessionOnChain(traitHex, explicitComm, owner || originalCreator)) {
          result.verified = true;
          result.datasetBound = false;
          result.verificationScope = "donor";
          result.matchedTraitId = traitHex;
          result.matchedCommitment = explicitComm;
          return result;
        }
      }
      try {
        const checkAnyFn =
          contracts.registry["verifyDatasetTraitPossession(uint256,bytes32)"] ||
          contracts.registry.verifyDatasetTraitPossession;
        if (checkAnyFn && Boolean(await smartReadWithRetry(() => checkAnyFn(dataId, explicitComm)))) {
          result.verified = true;
          result.datasetBound = false;
          result.verificationScope = "donor";
          result.matchedCommitment = explicitComm;
          return result;
        }
      } catch {}
    }

    // 2. Donor-level fallback: Query ZkProofVerified (and ZkBountyClaimed if present) events on GenomicZkVerifier
    if (zkContract) {
      const eventLogs = [];
      for (const donorLower of candidateDonors) {
        const donorChecksum = ethers.getAddress(donorLower);
        if (zkContract.filters?.ZkProofVerified) {
          try {
            const logs = await smartReadWithRetry(() =>
              queryFilterChunked(
                zkContract,
                zkContract.filters.ZkProofVerified(null, donorChecksum),
                getDeploymentStartBlock(),
                "latest"
              )
            );
            if (Array.isArray(logs)) eventLogs.push(...logs);
          } catch {}
        }
        if (zkContract.filters?.ZkBountyClaimed) {
          try {
            const logs = await smartReadWithRetry(() =>
              queryFilterChunked(
                zkContract,
                zkContract.filters.ZkBountyClaimed(null, donorChecksum),
                getDeploymentStartBlock(),
                "latest"
              )
            );
            if (Array.isArray(logs)) eventLogs.push(...logs);
          } catch {}
        }
      }

      for (const ev of eventLogs) {
        const evTraitId = ev.args?.targetTraitId || ev.args?.[2];
        const evCommitment = ev.args?.variantCommitment || ev.args?.[3];
        const evDonor = ev.args?.donor || ev.args?.claimer || ev.args?.[1];
        if (!evTraitId || !evCommitment) continue;
        if (candidateTraits.size > 0 && !candidateTraits.has(String(evTraitId).toLowerCase())) {
          continue;
        }
        const verifiedOnChain = await checkTraitPossessionOnChain(evTraitId, evCommitment, evDonor);
        if (verifiedOnChain) {
          result.verified = true;
          result.datasetBound = false;
          result.verificationScope = "donor";
          result.matchedTraitId = evTraitId;
          result.matchedCommitment = evCommitment;
          return result;
        }
      }
    }
  } catch (err) {
    console.warn("[ZK-Verify] Status check warning:", err?.message || err);
  }
  return result;
}

export const verifyDatasetZkBadge = verifyDatasetTraitZkStatus;

export { parseExternalGroth16Proof };

/**
 * Resolve and submit an authentic BN254 Groth16 ZK Trait Bounty claim for a Data Provider.
 * Supports open demo bounties (claimZkBounty), donor-level lab-attested bounties (claimAttestedZkBounty),
 * and dataset-bound lab-attested bounties (claimDatasetAttestedZkBounty) when rawDataHash is provided.
 */
export async function claimZkTraitBounty({
  bountyId,
  targetTraitId,
  witnessSecret = "",
  explicitProof = null,
  explicitCommitment = null,
  rawDataHash = null,
  attestationDeadline = null,
  labSignature = null,
  verifierAddress = null,
  registryAddress = null,
  account,
  signer
}) {
  if (!signer) throw new Error("Wallet signer required to claim ZK bounty.");
  const donorAddress = account || (await signer.getAddress());
  const cleanSecret = String(witnessSecret || "").trim();
  if (!explicitProof && !cleanSecret) {
    throw new Error("Private witness secret or external Groth16 proof JSON is required.");
  }
  const trimmedRawDataHash = typeof rawDataHash === "string" ? rawDataHash.trim() : "";
  const hasDatasetBinding =
    trimmedRawDataHash.length > 0 && trimmedRawDataHash !== ethers.ZeroHash;
  if (hasDatasetBinding && !/^0x[0-9a-fA-F]{64}$/.test(trimmedRawDataHash)) {
    throw new Error("Invalid dataset rawDataHash (expected 32-byte 0x hex string).");
  }
  const cleanExplicitComm = typeof explicitCommitment === "string" ? explicitCommitment.trim() : "";
  const hasExplicitCommitment = Boolean(
    cleanExplicitComm &&
    /^0x[0-9a-fA-F]{64}$/.test(cleanExplicitComm) &&
    cleanExplicitComm !== ethers.ZeroHash
  );
  const parsedExternal = explicitProof ? parseExternalGroth16Proof(explicitProof) : null;
  if (parsedExternal) {
    if (parsedExternal.bountyId !== null && BigInt(parsedExternal.bountyId) !== BigInt(bountyId)) {
      throw new Error(`External proof bountyId (${parsedExternal.bountyId}) does not match selected Bounty #${bountyId}.`);
    }
    if (parsedExternal.donorAddress && parsedExternal.donorAddress.toLowerCase() !== donorAddress.toLowerCase()) {
      throw new Error(`External proof donorAddress (${parsedExternal.donorAddress}) does not match connected wallet (${donorAddress}).`);
    }
    if (parsedExternal.targetTraitId && targetTraitId && parsedExternal.targetTraitId.toLowerCase() !== targetTraitId.toLowerCase()) {
      throw new Error(`External proof targetTraitId (${parsedExternal.targetTraitId}) does not match Bounty #${bountyId} (${targetTraitId}).`);
    }
    if (
      !hasExplicitCommitment &&
      !(
        parsedExternal.variantCommitment &&
        /^0x[0-9a-fA-F]{64}$/.test(parsedExternal.variantCommitment) &&
        parsedExternal.variantCommitment !== ethers.ZeroHash
      )
    ) {
      throw new Error(
        "External Groth16 proof must include a valid non-zero 32-byte variantCommitment or publicSignals[0] field."
      );
    }
  }
  return executeSerializedTx(donorAddress, async () => {
    const activeRegAddr =
      registryAddress && ethers.isAddress(registryAddress)
        ? registryAddress
        : contractAddresses.GenomicsRegistry;
    const registry = new ethers.Contract(activeRegAddr, GenomicsRegistryABI, signer);
    const zkAddrOnChain =
      verifierAddress && ethers.isAddress(verifierAddress)
        ? verifierAddress
        : await registry.zkVerifier().catch(() => ethers.ZeroAddress);
    const targetZkAddr =
      zkAddrOnChain && zkAddrOnChain !== ethers.ZeroAddress
        ? zkAddrOnChain
        : contractAddresses.GenomicZkVerifier;
    const zk = new ethers.Contract(targetZkAddr, GenomicZkVerifierABI, signer);
    const vkEpoch = Number(await zk.vkEpoch());
    const requiredAttestor = await zk.bountyRequiredAttestor(bountyId).catch(() => ethers.ZeroAddress);
    const isAttested = Boolean(requiredAttestor && requiredAttestor !== ethers.ZeroAddress);

    const sigStr = String(labSignature || "").trim();
    const deadlineNum = Number(attestationDeadline);
    if (isAttested) {
      if (!hasDatasetBinding) {
        throw new Error(
          "Certified Lab-Attested Bounty requires a valid registered dataset rawDataHash (0x...) bound to the lab attestation."
        );
      }
      if (!sigStr || !/^0x[0-9a-fA-F]{130}$/.test(sigStr)) {
        throw new Error("Certified Lab-Attested Bounty requires a valid 65-byte ECDSA lab attestation signature (0x...).");
      }
      if (!Number.isFinite(deadlineNum) || deadlineNum <= 0) {
        throw new Error("Certified Lab-Attested Bounty requires a valid Unix attestation deadline timestamp.");
      }
    }

    let variantCommitment = hasExplicitCommitment ? cleanExplicitComm : null;

    let proof = null;
    if (parsedExternal) {
      if (parsedExternal.vkEpoch !== null && parsedExternal.vkEpoch !== vkEpoch) {
        throw new Error(`External proof vkEpoch (${parsedExternal.vkEpoch}) does not match on-chain vkEpoch (${vkEpoch}).`);
      }
      if (!variantCommitment) {
        variantCommitment = parsedExternal.variantCommitment;
      }
      proof = parsedExternal.proof;
    } else {
      variantCommitment =
        variantCommitment || computeDonorWitnessCommitment(donorAddress, targetTraitId, cleanSecret);
      // Browser-native BN254 Groth16 proving via snarkjs using SHA-256-verified public .zkey
      const net = await signer.provider?.getNetwork?.().catch(() => null);
      const chainId = net?.chainId ? Number(net.chainId) : Number(contractAddresses.chainId || 31337);
      const [snarkjsModule, zkeyBytes] = await Promise.all([
        import("snarkjs"),
        loadBrowserZkeyBytes()
      ]);
      const snarkjs = snarkjsModule?.groth16 ? snarkjsModule : snarkjsModule?.default || snarkjsModule;
      let generated;
      try {
        generated = await generateGroth16ProofWithZkey({
          snarkjs,
          zkeySource: zkeyBytes,
          donorAddress,
          targetTraitId,
          witnessSecret: cleanSecret,
          variantCommitment,
          bountyId: typeof bountyId === "bigint" ? bountyId : BigInt(bountyId),
          verifierAddress: targetZkAddr,
          chainId,
          vkEpoch
        });
      } finally {
        await terminateGroth16Prover();
      }
      proof = generated.proof;
      if (generated.variantCommitment && /^0x[0-9a-fA-F]{64}$/.test(generated.variantCommitment)) {
        variantCommitment = generated.variantCommitment;
      }
    }
    if (!proof || !proof.a || !proof.b || !proof.c) {
      throw new Error("Valid Groth16 proof (a, b, c) is required.");
    }
    let tx;
    let datasetBound = false;
    if (isAttested) {
      datasetBound = true;
      tx = await zk.claimDatasetAttestedZkBounty(
        bountyId,
        proof.a,
        proof.b,
        proof.c,
        variantCommitment,
        trimmedRawDataHash,
        BigInt(Math.floor(deadlineNum)),
        sigStr
      );
    } else {
      tx = await zk.claimZkBounty(bountyId, proof, variantCommitment);
    }
    const receipt = await tx.wait();
    return { tx, receipt, variantCommitment, proof, datasetBound };
  });
}

/**
 * PRIV-04: Rotate encryption keys and publish a re-encrypted successor dataset after revocation.
 * Ensures the prior dataset is permanently Revoked (`status === 2`) on-chain, generates a fresh
 * CSPRNG 256-bit AES-GCM DEK + fresh IV/streamId (`sessionStore: null` prevents commit-reveal reuse),
 * and returns an explicit physical-revocation boundary notice.
 */
export async function rotateRevokedDatasetEncryption({
  revokedDataId,
  autoRevokeIfNeeded = true,
  rawFileText,
  rawFileBlob,
  isChunked = false,
  fileSize = 0,
  subjectId = "",
  disease = "",
  geneSymbol = "",
  hpoCode = "",
  fileFormat = "",
  format = "",
  ancestryRegion = "",
  bloodGroup = "",
  clinicalSignificance = "",
  zygosity = "",
  priceGeno,
  durationDays,
  royaltyBps = 1000,
  blindTagSalt = "",
  blindTraits = null,
  account,
  signer,
  contracts = null,
  researcherKeyPair = null,
  dataset = null,
  requirePreservedMetadata = true,
  registryAddress = null,
  onStepProgress,
  onChunkProgress
}) {
  if (!account || !signer) {
    throw new Error("Wallet not connected.");
  }
  if (revokedDataId === undefined || revokedDataId === null || BigInt(revokedDataId) <= 0n) {
    throw new Error("Valid revokedDataId (> 0) is required for post-revocation key rotation.");
  }
  const activeRegAddr = registryAddress || contractAddresses.GenomicsRegistry;
  const registry = new ethers.Contract(activeRegAddr, GenomicsRegistryABI, signer);
  const priorRecord = await registry.getGenomicData(revokedDataId);
  const priorOwner = String(priorRecord.currentOwner || "").toLowerCase();
  if (!priorOwner || priorOwner !== String(account).toLowerCase()) {
    throw new Error("Only the current dataset owner can rotate keys and publish a successor version.");
  }
  const priorRawCid = String(priorRecord.rawCiphertextCid || dataset?.rawCid || "").trim();
  const priorMetaCid = String(priorRecord.metadataCid || dataset?.metadataCid || "").trim();
  const currentStatus = Number(priorRecord.status);
  if (currentStatus !== 2) {
    if (!autoRevokeIfNeeded) {
      throw new Error(`Prior dataset #${revokedDataId} must be Revoked (status=2) before rotating encryption keys.`);
    }
    await runPreRevokeSnapshotCaptureWithDeadline({
      dataset: dataset || {
        dataId: Number(revokedDataId),
        rawCid: priorRawCid,
        summaryCid: String(priorRecord.summaryCiphertextCid || ""),
        metadataCid: priorMetaCid,
      },
      dataId: Number(revokedDataId),
      account,
      signer,
      contracts: contracts || { registry },
      researcherKeyPair,
    });
    await executeSerializedTx(account, async () => {
      const revTx = await registry.updateDataStatus(revokedDataId, 2);
      await revTx.wait();
    });
  }

  let recoveredMeta = null;
  let recoveredSource = null;
  const ownerKeys = await recoverOwnerDatasetKeys({
    dataId: Number(revokedDataId),
    rawCid: priorRawCid,
    ownerAddress: account,
    ownerKeyPair: researcherKeyPair,
    registry,
    includeKeyHex: true,
  });

  if (priorRawCid && (ownerKeys?.summaryKeyHex || ownerKeys?.keyHex)) {
    try {
      const localSnapEnv = await loadOwnerClinicalMetaSnapshotPersistent(priorRawCid, account);
      if (localSnapEnv) {
        recoveredMeta = await decryptClinicalMetaSnapshot({
          envelope: localSnapEnv,
          summaryKeyHex: ownerKeys.summaryKeyHex || "",
          rawKeyHex: ownerKeys.keyHex || "",
          rawCid: priorRawCid,
          account,
        });
        recoveredSource = "local_encrypted_snapshot";
      }
    } catch {
      recoveredMeta = null;
    }
  }

  if (!recoveredMeta && priorMetaCid) {
    try {
      const fetched = await fetchPhenopacketMetadata({
        metadataCid: priorMetaCid,
        signer,
        account,
        contracts: contracts || { registry },
        dataId: Number(revokedDataId),
        dataset: {
          ...(dataset && typeof dataset === "object" ? dataset : {}),
          dataId: Number(revokedDataId),
          rawCid: priorRawCid,
          metadataCid: priorMetaCid,
          owner: account,
          currentOwner: account,
        },
        researcherKeyPair,
      });
      if (fetched && typeof fetched === "object") {
        const { extractSafePhenopacketFields } = await import("../utils/phenopacketSafeParser.js");
        const ext = extractSafePhenopacketFields({
          ipfsMeta: fetched,
          raw: { rawCiphertextCid: priorRawCid, summaryCiphertextCid: String(priorRecord.summaryCiphertextCid || "") },
          dId: Number(revokedDataId),
        });
        const hasRealClinical = Boolean(
          (ext.firstDiseaseLabel && ext.firstDiseaseLabel !== "UNSPECIFIED") ||
          (ext.geneSym && ext.geneSym !== "UNSPECIFIED")
        );
        if (hasRealClinical) {
          recoveredMeta = {
            subjectId: String(fetched?.subject?.id || ""),
            disease: ext.firstDiseaseLabel || ext.firstPhenoLabel || "",
            geneSymbol: ext.geneSym !== "UNSPECIFIED" ? ext.geneSym : "",
            hpoCode: ext.firstPhenoId ? `${ext.firstPhenoId}${ext.firstPhenoLabel ? ` - ${ext.firstPhenoLabel}` : ""}` : "",
            fileFormat: ext.dataFormat !== "UNSPECIFIED" ? ext.dataFormat : "",
            format: ext.dataFormat !== "UNSPECIFIED" ? ext.dataFormat : "",
            ancestryRegion: ext.hancestroLabel || ext.subjectAncestry || "",
            bloodGroup: ext.bloodGrp !== "N/A" ? ext.bloodGrp : "",
            clinicalSignificance: ext.sig !== "UNSPECIFIED" ? ext.sig : "",
            zygosity: ext.zyg !== "UNSPECIFIED" ? ext.zyg : "",
          };
          recoveredSource = "ipfs_live";
        }
      }
    } catch {
      // Gateway 403 or IPFS unreachable after revocation
    }
  }

  const isPlaceholderVal = (val) => {
    const s = String(val || "").trim().toLowerCase();
    return (
      !s ||
      s === "unspecified" ||
      s === "n/a" ||
      s === "genomic cohort" ||
      s === "cohort" ||
      s === "global cohort" ||
      /^molecular genomic cohort #\d+$/i.test(s) ||
      /^target locus:/i.test(s)
    );
  };

  const resolvedDisease =
    (!isPlaceholderVal(recoveredMeta?.disease) ? recoveredMeta.disease : "") ||
    (!isPlaceholderVal(disease) ? String(disease).trim() : "");
  const resolvedGene =
    (!isPlaceholderVal(recoveredMeta?.geneSymbol) ? recoveredMeta.geneSymbol : "") ||
    (!isPlaceholderVal(geneSymbol) ? String(geneSymbol).trim() : "");
  const resolvedHpo = String(recoveredMeta?.hpoCode || hpoCode || "").trim();
  const resolvedFormat = String(recoveredMeta?.format || recoveredMeta?.fileFormat || format || fileFormat || "VCF v4.2").trim();
  const resolvedAncestry =
    (!isPlaceholderVal(recoveredMeta?.ancestryRegion) ? recoveredMeta.ancestryRegion : "") ||
    (!isPlaceholderVal(ancestryRegion) ? String(ancestryRegion).trim() : "");
  const resolvedBlood = String(recoveredMeta?.bloodGroup || bloodGroup || "").trim();
  const resolvedSig = String(recoveredMeta?.clinicalSignificance || clinicalSignificance || "").trim();
  const resolvedZyg = String(recoveredMeta?.zygosity || zygosity || "").trim();
  const resolvedSubject = String(recoveredMeta?.subjectId || subjectId || `DONOR_ROT_${revokedDataId}`).trim();

  if (requirePreservedMetadata && !recoveredMeta && (!resolvedDisease || !resolvedGene)) {
    throw new Error(
      `PRIV-04 / PRIV-02 fail-closed: Cannot rotate revoked dataset #${revokedDataId} because all clinical metadata sources are unavailable (local GENO-CLINICAL-META-SNAPSHOT-v1 missing and Private Gateway/IPFS denied or unreachable). Restore Sovereign Vault V2 backup or explicitly supply original clinical metadata.`
    );
  }

  const rotated = await publishGenomicDataset({
    rawFileText,
    rawFileBlob,
    isChunked,
    fileSize,
    subjectId: resolvedSubject,
    disease: resolvedDisease,
    geneSymbol: resolvedGene,
    hpoCode: resolvedHpo || "HP:0000005",
    fileFormat: resolvedFormat,
    format: resolvedFormat,
    ancestryRegion: resolvedAncestry || "Global Reference",
    bloodGroup: resolvedBlood,
    clinicalSignificance: resolvedSig,
    zygosity: resolvedZyg,
    priceGeno,
    durationDays,
    royaltyBps,
    blindTagSalt,
    blindTraits,
    account,
    signer,
    registryAddress: activeRegAddr,
    sessionStore: null,
    onStepProgress,
    onChunkProgress
  });

  if (
    priorRecord.rawDataHash &&
    String(priorRecord.rawDataHash).toLowerCase() === String(rotated.rawDataHash).toLowerCase()
  ) {
    throw new Error("Key rotation invariant failed: rotated ciphertext hash must differ from revoked dataset.");
  }

  return {
    revokedDataId: Number(revokedDataId),
    rotatedDataId: rotated.dataId,
    priorRawDataHash: priorRecord.rawDataHash,
    rotatedRawDataHash: rotated.rawDataHash,
    rotatedRawCid: rotated.rawCid,
    rotatedSummaryCid: rotated.summaryCid,
    rotatedMetadataCid: rotated.metadataCid,
    metadataSource: recoveredSource || "explicit_caller",
    preservedMetadata: {
      disease: resolvedDisease,
      geneSymbol: resolvedGene,
      hpoCode: resolvedHpo,
      ancestryRegion: resolvedAncestry,
      bloodGroup: resolvedBlood,
      clinicalSignificance: resolvedSig,
      zygosity: resolvedZyg,
    },
    physicalRevocationNotice:
      "On-chain revocation immediately blocks capsule retrieval and SIWE Gateway downloads; rotated version uses a fresh AES-256-GCM DEK so prior DEK holders cannot decrypt new ciphertext, though plaintext downloaded locally prior to revocation cannot be erased retroactively."
  };
}

export {
  encryptGenomicDataChunked,
  decryptGenomicDataChunked,
  validateVaultPassphrase,
  hasConfirmedVaultBackup,
  hasConfirmedVaultBackupAsync,
  markVaultBackupConfirmed,
  computeOwnerVaultFingerprintSync,
  computeOwnerVaultFingerprint,
  encryptClinicalMetaSnapshot,
  decryptClinicalMetaSnapshot,
  saveOwnerClinicalMetaSnapshotPersistent,
  loadOwnerClinicalMetaSnapshotPersistent,
  saveCohortBlindSaltPersistent,
  persistCohortBlindSaltAsync,
  loadCohortBlindSaltPersistent,
  getAllCohortBlindSaltsPersistent,
  packageCohortSearchKeyEnvelope,
  unwrapCohortSearchKeyEnvelope
};