import hre from "hardhat";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import {
  encryptGenomicData,
  generateClinicalPdfReport,
  generateAsymmetricKeyPair,
  exportPublicKey,
  packageKeyCapsule,
  computeDataHash,
} from "../../crypto/client_crypto.js";
import {
  buildPhenopacket,
  buildPublicCohortPhenopacket,
} from "../../ipfs/phenopacket_builder.js";
import { computeIpfsCidV0 } from "../../ipfs/pinata_uploader.js";
import { pinFileToKubo, pinJsonToKubo, getKuboRpcEndpoint, verifyKuboPrivateNetworkConfig } from "../../ipfs/kubo_client.js";
import {
  EXPECTED_VK_HASH,
  MAINNET_CHAIN_IDS,
  computeVerificationKeyHash,
  evaluateVkChainPolicy,
} from "../../crypto/zk/groth16_prover.js";
import { runLocalGroth16Ceremony } from "../demo/zk_ceremony_helper.mjs";

const VAULT_KDF_DOMAIN = "GENOCHAIN_SEED_VAULT_KDF_V2";
const VAULT_KDF_ITERATIONS = 210000;
const VAULT_AAD_DOMAIN = "GENOCHAIN_SEED_VAULT_AAD_V3";
const MIN_MAINNET_TIMELOCK_DELAY_SEC = 172800; // 48 hours
const MIN_TESTNET_TIMELOCK_DELAY_SEC = 300;    // 5 minutes

function parseEnvFlag(name) {
  const val = String(process.env[name] || "").trim().toLowerCase();
  return val === "1" || val === "true" || val === "yes";
}

function enforceUserOnlyFileAcl(targetPath, isDirectory = false) {
  try {
    fs.chmodSync(targetPath, isDirectory ? 0o700 : 0o600);
  } catch {}
  if (process.platform === "win32") {
    try {
      const userIdent = process.env.USERDOMAIN && process.env.USERNAME
        ? `${process.env.USERDOMAIN}\\${process.env.USERNAME}`
        : (os.userInfo().username || process.env.USERNAME || "");
      if (userIdent) {
        const perm = isDirectory ? `${userIdent}:(OI)(CI)F` : `${userIdent}:F`;
        spawnSync("icacls", [targetPath, "/inheritance:r", "/grant:r", perm], { stdio: "ignore" });
      }
    } catch {}
  }
}

function resolveDefaultVaultKeyDir() {
  const explicitKeyDir = String(process.env.LOCAL_VAULT_KEY_DIR || "").trim();
  if (explicitKeyDir) return path.resolve(explicitKeyDir);
  const explicitVaultDir = String(process.env.LOCAL_VAULT_DIR || "").trim();
  if (explicitVaultDir) {
    // Keep test-isolated LOCAL_VAULT_DIR self-contained inside a separated `keys/` subdirectory
    // while honoring a pre-created `<LOCAL_VAULT_DIR>/dispatcher_vault.key` in legacy unit tests.
    const legacyTestKey = path.join(path.resolve(explicitVaultDir), "dispatcher_vault.key");
    if (fs.existsSync(legacyTestKey)) return path.resolve(explicitVaultDir);
    return path.join(path.resolve(explicitVaultDir), "keys");
  }
  return path.join(os.homedir(), ".genochain_vault_keys");
}

function loadOrCreateDispatcherVaultKey() {
  if (process.env.GENOCHAIN_SEED_VAULT_SECRET) {
    const secret = String(process.env.GENOCHAIN_SEED_VAULT_SECRET);
    const salt = crypto.randomBytes(16);
    const derivedKey = crypto.pbkdf2Sync(
      Buffer.from(`${VAULT_KDF_DOMAIN}:${secret}`, "utf8"),
      salt,
      VAULT_KDF_ITERATIONS,
      32,
      "sha256"
    );
    return {
      key: derivedKey,
      kdfMeta: {
        mode: "env-pbkdf2",
        algorithm: "PBKDF2-HMAC-SHA256",
        iterations: VAULT_KDF_ITERATIONS,
        saltHex: salt.toString("hex"),
        domain: VAULT_KDF_DOMAIN,
      },
    };
  }
  // DISP-01: Separate dispatcher_vault.key outside `.local/` (never co-located with dispatcher_seed_vault.json by default)
  const keyDir = resolveDefaultVaultKeyDir();
  if (!fs.existsSync(keyDir)) {
    fs.mkdirSync(keyDir, { recursive: true, mode: 0o700 });
  }
  enforceUserOnlyFileAcl(keyDir, true);
  const keyPath = path.join(keyDir, "dispatcher_vault.key");
  if (fs.existsSync(keyPath)) {
    enforceUserOnlyFileAcl(keyPath, false);
    const hex = fs.readFileSync(keyPath, "utf8").trim();
    if (!/^[0-9a-fA-F]{64}$/.test(hex)) {
      throw new Error("Invalid dispatcher_vault.key format (expected 64 hex chars).");
    }
    return {
      key: Buffer.from(hex, "hex"),
      kdfMeta: { mode: "keyfile", algorithm: "raw-256" },
    };
  }
  const randomKey = crypto.randomBytes(32);
  fs.writeFileSync(keyPath, randomKey.toString("hex"), { mode: 0o600 });
  enforceUserOnlyFileAcl(keyPath, false);
  return {
    key: randomKey,
    kdfMeta: { mode: "keyfile", algorithm: "raw-256" },
  };
}

function buildVaultEnvelopeAad(dataId, keyRole = "raw", vaultVersion = 3) {
  const numericId = Number(dataId);
  if (!Number.isInteger(numericId) || numericId <= 0) {
    throw new Error(`[VAULT] Invalid dataId for AES-GCM AAD binding: ${dataId}`);
  }
  const role = String(keyRole || "raw").trim().toLowerCase();
  if (role !== "raw" && role !== "summary" && role !== "cohort_salt") {
    throw new Error(`[VAULT] Invalid keyRole for AES-GCM AAD binding: ${keyRole}`);
  }
  return Buffer.from(`${VAULT_AAD_DOMAIN}|dataId=${numericId}|role=${role}|vaultVersion=${Number(vaultVersion)}`, "utf8");
}

function wrapSeedKeyForVault(aesKeyHex, vaultKey, dataId, keyRole = "raw", vaultVersion = 3) {
  const nonce = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", vaultKey, nonce);
  cipher.setAAD(buildVaultEnvelopeAad(dataId, keyRole, vaultVersion));
  const rawBytes = Buffer.from(aesKeyHex.replace(/^0x/, ""), "hex");
  if (rawBytes.length !== 32) {
    throw new Error(`[VAULT] Expected 32-byte AES key hex, got ${rawBytes.length} bytes.`);
  }
  const encrypted = Buffer.concat([cipher.update(rawBytes), cipher.final(), cipher.getAuthTag()]);
  return Buffer.concat([nonce, encrypted]).toString("hex");
}

async function main() {
  console.log("==================================================");
  console.log("[INFO] Deploying Genomics on Blockchain System...");
  console.log("==================================================");

  const explicitRequireIpfs = parseEnvFlag("REQUIRE_IPFS");
  const allowOfflineIpfs = parseEnvFlag("ALLOW_OFFLINE_IPFS") || parseEnvFlag("ALLOW_OFFLINE_SEED");
  const skipSeeding = parseEnvFlag("SKIP_SEEDING");
  const disableFaucet = parseEnvFlag("DISABLE_FAUCET");
  const allowOpenFaucet = parseEnvFlag("ALLOW_OPEN_FAUCET");
  const skipZkCeremony = parseEnvFlag("SKIP_ZK_CEREMONY");
  const allowDevZkVkNonLocal = parseEnvFlag("ALLOW_DEV_ZK_VK_ON_NONLOCAL");
  const verifiedZkCeremonyVkPath = String(process.env.VERIFIED_ZK_CEREMONY_VK_PATH || "").trim();
  const enableTimelock = parseEnvFlag("ENABLE_TIMELOCK");
  const allowEoaOwnerNonLocal = parseEnvFlag("ALLOW_EOA_OWNER_NONLOCAL");
  const allowShortTimelockTestnet = parseEnvFlag("ALLOW_SHORT_TIMELOCK_TESTNET");
  const explicitEnableCommitReveal = parseEnvFlag("ENABLE_COMMIT_REVEAL");
  const explicitDisableCommitReveal = parseEnvFlag("DISABLE_COMMIT_REVEAL");
  const rawFaucetVoucherSigner = String(process.env.FAUCET_VOUCHER_SIGNER || "").trim();
  const rawCapsuleDispatcher = String(process.env.CAPSULE_DISPATCHER_ADDRESS || "").trim();
  const rawInitialLabAttestor = String(process.env.INITIAL_LAB_ATTESTOR || "").trim();

  // SC-02: Fail-fast MAX_BOUNTY_DURATION_SEC validation BEFORE connecting or submitting any deployment transaction (0 gas wasted)
  const rawMaxBountyDurEnv = String(process.env.MAX_BOUNTY_DURATION_SEC ?? "").trim();
  let explicitMaxBountyDurSec = null;
  if (rawMaxBountyDurEnv !== "") {
    if (!/^\d+$/.test(rawMaxBountyDurEnv)) {
      throw new Error(
        `[ZK] Invalid MAX_BOUNTY_DURATION_SEC="${rawMaxBountyDurEnv}": expected integer seconds within [3600, ${365 * 86400}].`
      );
    }
    const parsedMaxDur = Number(rawMaxBountyDurEnv);
    if (!Number.isSafeInteger(parsedMaxDur) || parsedMaxDur < 3600 || parsedMaxDur > 365 * 86400) {
      throw new Error(
        `[ZK] Out-of-range MAX_BOUNTY_DURATION_SEC=${parsedMaxDur}: must be within [3600, ${365 * 86400}] seconds.`
      );
    }
    explicitMaxBountyDurSec = parsedMaxDur;
  }

  const targetNetwork =
    process.env.DEPLOY_TARGET_NETWORK || hre.network?.name || hre.globalOptions?.network || "localhost";
  const connection = await hre.network.connect(targetNetwork);
  const { ethers } = connection;
  const liveNetwork = await ethers.provider.getNetwork();
  const liveChainIdBigInt = BigInt(liveNetwork.chainId);
  const liveChainId = Number(liveChainIdBigInt);
  const isNonLocal = liveChainIdBigInt !== 31337n;
  const isMainnet = MAINNET_CHAIN_IDS.has(liveChainIdBigInt);
  const enableCommitReveal = explicitEnableCommitReveal || (isNonLocal && !explicitDisableCommitReveal);
  // C-05 / NEW-W5-S1-03: Fail closed on all non-local seeded deploys AND localhost seeded deploys
  // (unless ALLOW_OFFLINE_IPFS=1 is explicitly opted in on localhost only).
  const requireIpfs =
    explicitRequireIpfs ||
    (!skipSeeding && (isNonLocal || (targetNetwork === "localhost" && !allowOfflineIpfs)));
  if (!skipSeeding && !isNonLocal && allowOfflineIpfs && !explicitRequireIpfs) {
    console.warn("==============================================================================");
    console.warn("[WARNING: ALLOW_OFFLINE_IPFS=1 MODE — LOCAL CACHE FALLBACK PERMITTED]");
    console.warn("[WARNING: DO NOT USE THIS MODE FOR LIVE VERIFICATION OR PRODUCTION SEEDING]");
    console.warn("==============================================================================");
  }

  // L-SC-05: Fail-fast on non-local chains unless faucet is explicitly disabled, voucher-gated, or opted in
  if (isNonLocal && !disableFaucet && !rawFaucetVoucherSigner && !allowOpenFaucet) {
    throw new Error(
      `[TOKEN] Refusing open faucet deployment on non-local chainId=${liveChainIdBigInt.toString()}. ` +
      `Set DISABLE_FAUCET=1, provide FAUCET_VOUCHER_SIGNER=0x..., or explicitly set ALLOW_OPEN_FAUCET=1.`
    );
  }

  // F64: Fail-fast on non-local chains unless GenomicTimelock governance is enabled (or explicit testnet EOA override)
  if (isNonLocal && !enableTimelock) {
    if (isMainnet || !allowEoaOwnerNonLocal) {
      throw new Error(
        `[GOV] Refusing non-local deployment (chainId=${liveChainIdBigInt.toString()}) without ENABLE_TIMELOCK=1. ` +
        (isMainnet
          ? "Mainnet deployments MUST enforce GenomicTimelock multisig ownership."
          : "Set ENABLE_TIMELOCK=1 (recommended) or explicitly set ALLOW_EOA_OWNER_NONLOCAL=1 for scratch testnets.")
      );
    }
    console.warn(
      `[WARN] ALLOW_EOA_OWNER_NONLOCAL=1 active on testnet chainId=${liveChainIdBigInt.toString()} — EOA retains protocol ownership.`
    );
  }

  // F64 / ZK-04: Guard against deploying single-process local dev Groth16 VK on non-local chains
  // (including when passed via VERIFIED_ZK_CEREMONY_VK_PATH on MAINNET_CHAIN_IDS such as Base Mainnet 8453)
  if (skipZkCeremony && verifiedZkCeremonyVkPath) {
    throw new Error(
      `[ZK] Conflicting flags: SKIP_ZK_CEREMONY=1 and VERIFIED_ZK_CEREMONY_VK_PATH="${verifiedZkCeremonyVkPath}" cannot both be set.`
    );
  }
  if (isNonLocal && !skipZkCeremony && !verifiedZkCeremonyVkPath) {
    const devPolicy = evaluateVkChainPolicy({
      vkHash: EXPECTED_VK_HASH,
      chainId: liveChainIdBigInt,
      allowDevVkOnNonLocal: allowDevZkVkNonLocal,
    });
    if (!devPolicy.allowed) {
      throw new Error(`[ZK] ${devPolicy.reason}`);
    }
    if (devPolicy.warn) {
      console.warn(`[WARN] ${devPolicy.reason}`);
    }
  }
  const BN254_P_MOD = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
  const parseBn254Coord = (rawVal, label) => {
    if (typeof rawVal === "number" && !Number.isSafeInteger(rawVal)) {
      throw new Error(`unsafe non-integer numeric BN254 coordinate for ${label}`);
    }
    const str = typeof rawVal === "bigint" || typeof rawVal === "number" ? String(rawVal) : String(rawVal ?? "").trim();
    if (!/^(?:0x[0-9a-fA-F]+|\d+)$/.test(str)) {
      throw new Error(`malformed BN254 field coordinate for ${label}`);
    }
    const coord = BigInt(str);
    if (coord < 0n || coord >= BN254_P_MOD) {
      throw new Error(`BN254 field coordinate out of range [0, p) for ${label}`);
    }
    return coord;
  };
  const parseG2Point = (rawPt, label) => {
    if (
      !Array.isArray(rawPt) || rawPt.length < 2 ||
      !Array.isArray(rawPt[0]) || rawPt[0].length < 2 ||
      !Array.isArray(rawPt[1]) || rawPt[1].length < 2
    ) {
      throw new Error(`malformed G2 point for ${label}`);
    }
    return [
      [parseBn254Coord(rawPt[0][1], `${label}[0][1]`), parseBn254Coord(rawPt[0][0], `${label}[0][0]`)],
      [parseBn254Coord(rawPt[1][1], `${label}[1][1]`), parseBn254Coord(rawPt[1][0], `${label}[1][0]`)],
    ];
  };
  let parsedExternalVk = null;
  if (verifiedZkCeremonyVkPath) {
    if (!fs.existsSync(verifiedZkCeremonyVkPath)) {
      throw new Error(`[ZK] VERIFIED_ZK_CEREMONY_VK_PATH does not exist: ${verifiedZkCeremonyVkPath}`);
    }
    let extVk = null;
    try {
      extVk = JSON.parse(fs.readFileSync(verifiedZkCeremonyVkPath, "utf8"));
      if (
        !Array.isArray(extVk?.vk_alpha_1) || extVk.vk_alpha_1.length < 2 ||
        !Array.isArray(extVk?.vk_beta_2) || extVk.vk_beta_2.length < 2 ||
        !Array.isArray(extVk?.vk_gamma_2) || extVk.vk_gamma_2.length < 2 ||
        !Array.isArray(extVk?.vk_delta_2) || extVk.vk_delta_2.length < 2 ||
        !Array.isArray(extVk?.IC) || extVk.IC.length !== 4
      ) {
        throw new Error("missing required Groth16 VK fields (vk_alpha_1, vk_beta_2, vk_gamma_2, vk_delta_2, 4 IC points)");
      }
      const parsedAlpha = [
        parseBn254Coord(extVk.vk_alpha_1[0], "vk_alpha_1[0]"),
        parseBn254Coord(extVk.vk_alpha_1[1], "vk_alpha_1[1]"),
      ];
      const parsedBeta = parseG2Point(extVk.vk_beta_2, "vk_beta_2");
      const parsedGamma = parseG2Point(extVk.vk_gamma_2, "vk_gamma_2");
      const parsedDelta = parseG2Point(extVk.vk_delta_2, "vk_delta_2");
      const parsedIc = extVk.IC.map((pt, idx) => {
        if (!Array.isArray(pt) || pt.length < 2) {
          throw new Error(`malformed IC[${idx}] point entry`);
        }
        return [
          parseBn254Coord(pt[0], `IC[${idx}][0]`),
          parseBn254Coord(pt[1], `IC[${idx}][1]`),
        ];
      });
      const extVkHash = computeVerificationKeyHash(extVk).toLowerCase();
      parsedExternalVk = {
        vkHash: extVkHash,
        alpha: parsedAlpha,
        beta: parsedBeta,
        gamma: parsedGamma,
        delta: parsedDelta,
        ic: parsedIc,
      };
    } catch (vkErr) {
      throw new Error(
        `[ZK] Invalid VERIFIED_ZK_CEREMONY_VK_PATH (${verifiedZkCeremonyVkPath}): ${vkErr?.message || vkErr}`
      );
    }
    const extPolicy = evaluateVkChainPolicy({
      vkHash: parsedExternalVk.vkHash,
      chainId: liveChainIdBigInt,
      allowDevVkOnNonLocal: allowDevZkVkNonLocal,
    });
    if (!extPolicy.allowed) {
      throw new Error(`[ZK] ${extPolicy.reason}`);
    }
    if (extPolicy.warn) {
      console.warn(`[WARN] ${extPolicy.reason}`);
    }
  }

  // H-03 trap prevention: on liveChainId === 31337n, explicitly target local Kubo :5001 when no IPFS RPC/Gateway
  // override is configured so stale non-local contractAddresses.json does not break localhost deployment.
  const hasExplicitIpfsEnv = Boolean(
    process.env.IPFS_RPC || process.env.KUBO_RPC || process.env.IPFS_GATEWAY || process.env.KUBO_GATEWAY
  );
  if (liveChainIdBigInt === 31337n && !hasExplicitIpfsEnv) {
    process.env.KUBO_RPC = "http://127.0.0.1:5001";
  }
  const kuboRpcPreflight =
    liveChainIdBigInt === 31337n && !hasExplicitIpfsEnv
      ? "http://127.0.0.1:5001"
      : getKuboRpcEndpoint();
  if (requireIpfs && !skipSeeding) {
    let preflightOk = false;
    try {
      const probe = await fetch(`${kuboRpcPreflight}/api/v0/version`, { method: "POST", signal: AbortSignal.timeout(1200) });
      preflightOk = Boolean(probe && probe.ok);
    } catch (_) {
      preflightOk = false;
    }
    if (!preflightOk) {
      throw new Error(
        `[IPFS] REQUIRE_IPFS=1 is enabled, but local Kubo daemon is not reachable at ${kuboRpcPreflight}. Aborting deployment before sending transactions.`
      );
    }
  }

  const [deployer, account1, researcher] = await ethers.getSigners();
  console.log(`Target Network     : ${targetNetwork} (chainId=${liveChainIdBigInt.toString()})`);
  console.log(`Deployer Address   : ${deployer.address}`);
  if (account1) {
    console.log(`Provider (#1)      : ${account1.address}`);
  }
  if (researcher) {
    console.log(`Researcher (#2)    : ${researcher.address}`);
  }
  console.log(`Production Flags   : SKIP_SEEDING=${skipSeeding ? 1 : 0}, DISABLE_FAUCET=${disableFaucet ? 1 : 0}, ENABLE_TIMELOCK=${enableTimelock ? 1 : 0}`);

  let faucetVoucherSigner = null;
  if (rawFaucetVoucherSigner) {
    if (!ethers.isAddress(rawFaucetVoucherSigner)) {
      throw new Error(`[TOKEN] Invalid FAUCET_VOUCHER_SIGNER address: "${rawFaucetVoucherSigner}"`);
    }
    const normalizedSigner = ethers.getAddress(rawFaucetVoucherSigner);
    if (normalizedSigner === ethers.ZeroAddress) {
      throw new Error(`[TOKEN] Invalid FAUCET_VOUCHER_SIGNER: zero address (${ethers.ZeroAddress}) is forbidden.`);
    }
    faucetVoucherSigner = normalizedSigner;
  }

  let configuredCapsuleDispatcher = null;
  if (rawCapsuleDispatcher) {
    if (!ethers.isAddress(rawCapsuleDispatcher)) {
      throw new Error(`[ROLE] Invalid CAPSULE_DISPATCHER_ADDRESS: "${rawCapsuleDispatcher}"`);
    }
    const normDisp = ethers.getAddress(rawCapsuleDispatcher);
    if (normDisp === ethers.ZeroAddress) {
      throw new Error(`[ROLE] Invalid CAPSULE_DISPATCHER_ADDRESS: zero address (${ethers.ZeroAddress}) is forbidden.`);
    }
    configuredCapsuleDispatcher = normDisp;
  }

  let configuredLabAttestor = null;
  if (rawInitialLabAttestor) {
    if (!ethers.isAddress(rawInitialLabAttestor)) {
      throw new Error(`[ZK] Invalid INITIAL_LAB_ATTESTOR address: "${rawInitialLabAttestor}"`);
    }
    const normLab = ethers.getAddress(rawInitialLabAttestor);
    if (normLab === ethers.ZeroAddress) {
      throw new Error(`[ZK] Invalid INITIAL_LAB_ATTESTOR: zero address (${ethers.ZeroAddress}) is forbidden.`);
    }
    configuredLabAttestor = normLab;
  }

  let configuredTreasury = null;
  const rawTreasuryAddress = String(process.env.TREASURY_ADDRESS || "").trim();
  if (rawTreasuryAddress) {
    if (!ethers.isAddress(rawTreasuryAddress)) {
      throw new Error(`[TOKEN] Invalid TREASURY_ADDRESS: "${rawTreasuryAddress}"`);
    }
    const normTreasury = ethers.getAddress(rawTreasuryAddress);
    if (normTreasury === ethers.ZeroAddress) {
      throw new Error(`[TOKEN] Invalid TREASURY_ADDRESS: zero address (${ethers.ZeroAddress}) is forbidden.`);
    }
    configuredTreasury = normTreasury;
  }

  const reuseExistingDeploy =
    process.env.REUSE_EXISTING_DEPLOY === "1" || process.env.REUSE_EXISTING_DEPLOY === "true";
  if (reuseExistingDeploy) {
    const candidateDir = path.resolve(process.env.OUTPUT_CONTRACTS_DIR || "frontend/src/contracts");
    const candidateAddrPath = path.join(candidateDir, "contractAddresses.json");
    if (fs.existsSync(candidateAddrPath)) {
      // SC-15: Fail-closed deep reuse verification (chainId, bytecode, cross-contract wiring, Timelock, faucet, vkEpoch & verificationKeyHash)
      let existing;
      try {
        existing = JSON.parse(fs.readFileSync(candidateAddrPath, "utf8"));
      } catch (parseErr) {
        throw new Error(
          `[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 failed: unreadable or malformed ${candidateAddrPath}: ${parseErr?.message || parseErr}`
        );
      }
      if (!existing || typeof existing !== "object" || BigInt(existing.chainId ?? -1) !== liveChainIdBigInt) {
        throw new Error(
          `[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 chainId mismatch: manifest=${existing?.chainId ?? "missing"}, live=${liveChainIdBigInt.toString()}.`
        );
      }
      const requiredKeys = ["GenomicToken", "GenomicNFT", "GenomicsRegistry", "GenomicZkVerifier"];
      for (const key of requiredKeys) {
        const addr = existing[key];
        if (!addr || !ethers.isAddress(addr) || ethers.getAddress(addr) === ethers.ZeroAddress) {
          throw new Error(`[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 invalid ${key} address: ${addr || "missing"}`);
        }
        const code = await ethers.provider.getCode(addr);
        if (!code || code === "0x") {
          throw new Error(`[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 missing on-chain bytecode for ${key} at ${addr}`);
        }
      }
      const sameAddr = (a, b) =>
        Boolean(a && b && ethers.isAddress(a) && ethers.isAddress(b) && ethers.getAddress(a) === ethers.getAddress(b));
      const existingToken = await ethers.getContractAt("GenomicToken", existing.GenomicToken);
      const existingNft = await ethers.getContractAt("GenomicNFT", existing.GenomicNFT);
      const existingRegistry = await ethers.getContractAt("GenomicsRegistry", existing.GenomicsRegistry);
      const existingZk = await ethers.getContractAt("GenomicZkVerifier", existing.GenomicZkVerifier);

      let regNft, regToken, regZk, nftReg, zkToken, zkReg;
      try {
        [regNft, regToken, regZk, nftReg, zkToken, zkReg] = await Promise.all([
          existingRegistry.genomicNFT(),
          existingRegistry.paymentToken(),
          existingRegistry.zkVerifier(),
          existingNft.registryContract(),
          existingZk.paymentToken(),
          existingZk.genomicsRegistry(),
        ]);
      } catch (wiringRpcErr) {
        throw new Error(
          `[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 wiring mismatch / RPC verification failed: ${wiringRpcErr?.shortMessage || wiringRpcErr?.message || wiringRpcErr}`
        );
      }
      if (!sameAddr(regNft, existing.GenomicNFT)) {
        throw new Error(`[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 wiring mismatch: registry.genomicNFT()=${regNft} != ${existing.GenomicNFT}`);
      }
      if (!sameAddr(regToken, existing.GenomicToken)) {
        throw new Error(`[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 wiring mismatch: registry.paymentToken()=${regToken} != ${existing.GenomicToken}`);
      }
      if (!sameAddr(regZk, existing.GenomicZkVerifier)) {
        throw new Error(`[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 wiring mismatch: registry.zkVerifier()=${regZk} != ${existing.GenomicZkVerifier}`);
      }
      if (!sameAddr(nftReg, existing.GenomicsRegistry)) {
        throw new Error(`[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 wiring mismatch: nft.registryContract()=${nftReg} != ${existing.GenomicsRegistry}`);
      }
      if (!sameAddr(zkToken, existing.GenomicToken)) {
        throw new Error(`[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 wiring mismatch: zkVerifier.paymentToken()=${zkToken} != ${existing.GenomicToken}`);
      }
      if (!sameAddr(zkReg, existing.GenomicsRegistry)) {
        throw new Error(`[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 wiring mismatch: zkVerifier.genomicsRegistry()=${zkReg} != ${existing.GenomicsRegistry}`);
      }

      // Verify GenomicTimelock presence & governance alignment when enabled or recorded in manifest
      if (enableTimelock || existing.GenomicTimelock) {
        const tlAddr = existing.GenomicTimelock;
        if (!tlAddr || !ethers.isAddress(tlAddr) || ethers.getAddress(tlAddr) === ethers.ZeroAddress) {
          throw new Error("[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 requires GenomicTimelock in manifest when ENABLE_TIMELOCK=1.");
        }
        const tlCode = await ethers.provider.getCode(tlAddr);
        if (!tlCode || tlCode === "0x") {
          throw new Error(`[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 missing GenomicTimelock bytecode at ${tlAddr}`);
        }
        for (const [label, c] of [
          ["GenomicToken", existingToken],
          ["GenomicNFT", existingNft],
          ["GenomicsRegistry", existingRegistry],
          ["GenomicZkVerifier", existingZk],
        ]) {
          const [curOwner, pendOwner] = await Promise.all([c.owner(), c.pendingOwner()]);
          if (!sameAddr(curOwner, tlAddr) && !sameAddr(pendOwner, tlAddr)) {
            throw new Error(
              `[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 Timelock governance mismatch on ${label}: owner=${curOwner}, pendingOwner=${pendOwner}, expected=${tlAddr}`
            );
          }
        }
      }

      // Verify faucet policy consistency
      const [liveFaucetEnabled, liveFaucetVoucherReq, liveFaucetSigner] = await Promise.all([
        existingToken.faucetEnabled(),
        existingToken.faucetVoucherRequired(),
        existingToken.faucetSigner(),
      ]);
      if (disableFaucet && Boolean(liveFaucetEnabled)) {
        throw new Error("[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 faucet mismatch: DISABLE_FAUCET=1 requested, but live faucetEnabled=true.");
      }
      if (faucetVoucherSigner && (!Boolean(liveFaucetVoucherReq) || !sameAddr(liveFaucetSigner, faucetVoucherSigner))) {
        throw new Error(
          `[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 faucet voucher mismatch: live=(required=${liveFaucetVoucherReq}, signer=${liveFaucetSigner}), expected signer=${faucetVoucherSigner}.`
        );
      }

      // Verify Groth16 VK epoch & exact verificationKeyHash() parity
      if (!skipZkCeremony) {
        const expectedReuseVkHash = (parsedExternalVk?.vkHash || EXPECTED_VK_HASH).toLowerCase();
        const [liveVkEpoch, liveVkHash] = await Promise.all([
          existingZk.vkEpoch(),
          existingZk.verificationKeyHash(),
        ]);
        if (BigInt(liveVkEpoch) <= 0n) {
          throw new Error(
            `[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 ZK VK unconfigured: live vkEpoch=${liveVkEpoch.toString()} (expected > 0).`
          );
        }
        if (String(liveVkHash).toLowerCase() !== expectedReuseVkHash) {
          throw new Error(
            `[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 ZK verificationKeyHash mismatch: live=${liveVkHash}, expected=${expectedReuseVkHash}.`
          );
        }
      }

      console.log(
        `[IDEMPOTENT] REUSE_EXISTING_DEPLOY=1 -> Reusing live contract suite (verified wiring & VK) from ${candidateAddrPath} on chainId=${liveChainId} (Registry=${existing.GenomicsRegistry}).`
      );
      return;
    }
  }

  // Fail-fast Timelock governance env validation BEFORE sending any deployment transactions (0 gas wasted)
  let timelockConfig = null;
  if (enableTimelock) {
    const rawDelayEnv = process.env.TIMELOCK_DELAY_SEC;
    let minDelaySec = MIN_MAINNET_TIMELOCK_DELAY_SEC;
    if (rawDelayEnv !== undefined && String(rawDelayEnv).trim() !== "") {
      const trimmedDelay = String(rawDelayEnv).trim();
      if (!/^\d+$/.test(trimmedDelay)) {
        throw new Error(
          `[GOV] Invalid TIMELOCK_DELAY_SEC="${rawDelayEnv}": must be a non-negative integer number of seconds.`
        );
      }
      const parsedDelay = Number(trimmedDelay);
      if (!Number.isSafeInteger(parsedDelay) || parsedDelay < 0) {
        throw new Error(
          `[GOV] Invalid TIMELOCK_DELAY_SEC="${rawDelayEnv}": must be a non-negative safe integer.`
        );
      }
      // F64: Never silently clamp unsafe TIMELOCK_DELAY_SEC down to 60s on non-local chains
      if (isMainnet) {
        if (parsedDelay < MIN_MAINNET_TIMELOCK_DELAY_SEC) {
          throw new Error(
            `[GOV] Refusing unsafe TIMELOCK_DELAY_SEC=${parsedDelay}s on mainnet chainId=${liveChainIdBigInt.toString()} ` +
            `(minimum ${MIN_MAINNET_TIMELOCK_DELAY_SEC}s / 48h required).`
          );
        }
        minDelaySec = parsedDelay;
      } else if (isNonLocal) {
        if (parsedDelay < MIN_TESTNET_TIMELOCK_DELAY_SEC) {
          if (!allowShortTimelockTestnet || parsedDelay < 60) {
            throw new Error(
              `[GOV] Refusing short TIMELOCK_DELAY_SEC=${parsedDelay}s on non-local chainId=${liveChainIdBigInt.toString()} ` +
              `(minimum ${MIN_TESTNET_TIMELOCK_DELAY_SEC}s required; for 60s..299s staging tests set ALLOW_SHORT_TIMELOCK_TESTNET=1).`
            );
          }
          console.warn(
            `[GOV] ALLOW_SHORT_TIMELOCK_TESTNET=1 active: permitting staging delay TIMELOCK_DELAY_SEC=${parsedDelay}s.`
          );
        }
        minDelaySec = parsedDelay;
      } else {
        if (parsedDelay < 60) {
          console.warn(`[GOV] Clamping local dev TIMELOCK_DELAY_SEC=${parsedDelay}s up to minimum 60s.`);
        }
        minDelaySec = Math.max(60, parsedDelay);
      }
    }

    const parseAddressListEnv = (envName, fallbackList, allowZeroAddress = false) => {
      const raw = process.env[envName];
      if (raw === undefined || String(raw).trim() === "") {
        if (!fallbackList) {
          throw new Error(
            `[GOV] ${envName} is required on non-local chainId=${liveChainIdBigInt.toString()} ` +
            `(refusing silent fallback to hot deployer EOA ${deployer.address}).`
          );
        }
        return fallbackList;
      }
      const list = String(raw)
        .split(",")
        .map((item) => item.trim())
        .filter(Boolean);
      if (list.length === 0) {
        throw new Error(`[GOV] Invalid ${envName}: must contain at least one valid EVM address.`);
      }
      const seen = new Set();
      const deduped = [];
      for (const addr of list) {
        if (!ethers.isAddress(addr)) {
          throw new Error(`[GOV] Invalid EVM address in ${envName}: "${addr}"`);
        }
        const normalized = ethers.getAddress(addr);
        if (!allowZeroAddress && normalized === ethers.ZeroAddress) {
          throw new Error(`[GOV] Invalid ${envName}: zero address (${ethers.ZeroAddress}) is forbidden.`);
        }
        const lower = normalized.toLowerCase();
        if (!seen.has(lower)) {
          seen.add(lower);
          deduped.push(normalized);
        }
      }
      return deduped;
    };

    // F64: On non-local chains, NEVER silently fall back TIMELOCK_PROPOSERS/EXECUTORS to hot [deployer.address]
    const localRoleFallback = isNonLocal ? null : [ethers.getAddress(deployer.address)];
    const timelockProposers = parseAddressListEnv("TIMELOCK_PROPOSERS", localRoleFallback, false);
    const timelockExecutors = parseAddressListEnv("TIMELOCK_EXECUTORS", localRoleFallback, true);

    let timelockAdmin = ethers.ZeroAddress;
    if (process.env.TIMELOCK_ADMIN !== undefined && String(process.env.TIMELOCK_ADMIN).trim() !== "") {
      const rawAdmin = String(process.env.TIMELOCK_ADMIN).trim();
      if (!ethers.isAddress(rawAdmin)) {
        throw new Error(`[GOV] Invalid TIMELOCK_ADMIN address: "${rawAdmin}"`);
      }
      timelockAdmin = ethers.getAddress(rawAdmin);
      if (isMainnet && timelockAdmin.toLowerCase() === deployer.address.toLowerCase()) {
        throw new Error(
          `[GOV] Refusing hot deployer EOA (${timelockAdmin}) as TIMELOCK_ADMIN on mainnet; leave TIMELOCK_ADMIN empty for self-administered Timelock.`
        );
      }
    }

    timelockConfig = {
      minDelaySec,
      proposers: timelockProposers,
      executors: timelockExecutors,
      admin: timelockAdmin,
    };
  }

  // Capture block height BEFORE deploying the first contract so historical log scans
  // (OpenSeaActivityFeed, datasetService, capsule_dispatcher) never miss seed or genesis events.
  const deployStartBlock = Number(await ethers.provider.getBlockNumber());
  console.log(`[CHAIN] Pre-deploy start block: ${deployStartBlock}`);

  // 1. Deploy GenomicToken (ERC-20)
  console.log("\n1. Deploying GenomicToken ($GENO)...");
  const GenomicToken = await ethers.getContractFactory("GenomicToken");
  const token = await GenomicToken.deploy(deployer.address);
  await token.waitForDeployment();
  console.log(`[OK] GenomicToken deployed at: ${token.target}`);

  // Apply production faucet policy BEFORE optional Timelock handoff
  if (disableFaucet || faucetVoucherSigner) {
    const enabled = !disableFaucet;
    const voucherRequired = Boolean(faucetVoucherSigner);
    const signerAddr = faucetVoucherSigner || ethers.ZeroAddress;
    const faucetCfgTx = await token.connect(deployer).setFaucetConfig(enabled, voucherRequired, signerAddr);
    await faucetCfgTx.wait();
    console.log(
      `[TOKEN] Faucet policy configured: enabled=${enabled}, voucherRequired=${voucherRequired}, signer=${signerAddr}`
    );
  }

  // 2. Deploy GenomicNFT (ERC-721 + EIP-2981)
  console.log("\n2. Deploying GenomicNFT (ERC-721 + EIP-2981 Royalty)...");
  const GenomicNFT = await ethers.getContractFactory("GenomicNFT");
  const nft = await GenomicNFT.deploy(deployer.address, 1000); // 10% default royalty
  await nft.waitForDeployment();
  console.log(`[OK] GenomicNFT deployed at: ${nft.target}`);

  // 3. Deploy GenomicsRegistry
  console.log("\n3. Deploying GenomicsRegistry (Core Registry + Escrow)...");
  const GenomicsRegistry = await ethers.getContractFactory("GenomicsRegistry");
  const registry = await GenomicsRegistry.deploy(token.target, nft.target, deployer.address);
  await registry.waitForDeployment();
  console.log(`[OK] GenomicsRegistry deployed at: ${registry.target}`);

  // 4. Link Registry Contract in GenomicNFT
  console.log("\n4. Authorizing GenomicsRegistry in GenomicNFT...");
  const authTx = await nft.connect(deployer).setRegistryContract(registry.target);
  await authTx.wait();
  console.log("[OK] GenomicsRegistry authorization completed!");

  // 4.5. Deploy GenomicZkVerifier (BN254 Groth16 Zero-Knowledge Trait Bounty Verifier)
  console.log("\n4.5. Deploying GenomicZkVerifier (BN254 Groth16 Verifier)...");
  const GenomicZkVerifier = await ethers.getContractFactory("GenomicZkVerifier");
  const zkVerifier = await GenomicZkVerifier.deploy(token.target);
  await zkVerifier.waitForDeployment();
  console.log(`[OK] GenomicZkVerifier deployed at: ${zkVerifier.target}`);

  // Link GenomicZkVerifier <-> GenomicsRegistry two-way (F04: verifies registeredRawDataHashes on dataset-bound attestations)
  const linkZkTx = await registry.connect(deployer).setZkVerifier(zkVerifier.target);
  await linkZkTx.wait();
  const linkRegTx = await zkVerifier.connect(deployer).setGenomicsRegistry(registry.target);
  await linkRegTx.wait();
  console.log(`[OK] GenomicsRegistry <-> GenomicZkVerifier two-way link completed (${zkVerifier.target}).`);

  // Least-privilege Capsule Dispatcher assignment:
  // - Under SKIP_SEEDING=1 (production), ONLY authorize CAPSULE_DISPATCHER_ADDRESS if explicitly configured.
  // - Under default local dev seeding (SKIP_SEEDING != 1), authorize configured address or deployer.
  const targetDispatcher = configuredCapsuleDispatcher || (!skipSeeding ? deployer.address : null);
  if (targetDispatcher) {
    const dispTx = await registry.connect(deployer).setCapsuleDispatcher(targetDispatcher);
    await dispTx.wait();
    console.log(`[OK] Capsule Dispatcher authorized: ${targetDispatcher}`);
  } else {
    const disableDispTx = await registry.connect(deployer).disableCapsuleDispatcher();
    await disableDispTx.wait();
    const verifiedDispatcher = await registry.capsuleDispatcher();
    if (verifiedDispatcher !== ethers.ZeroAddress) {
      throw new Error(
        `[PROD] Failed to disable capsuleDispatcher on-chain: expected ${ethers.ZeroAddress}, got ${verifiedDispatcher}`
      );
    }
    console.log(
      `[PROD] SKIP_SEEDING=1 & CAPSULE_DISPATCHER_ADDRESS unset -> capsuleDispatcher disabled to ${verifiedDispatcher} on-chain (least-privilege sovereign mode).`
    );
  }

  // Run local BN254 Groth16 ceremony setup on GenomicZkVerifier (guarded on non-local chains per F64)
  if (parsedExternalVk) {
    await (
      await zkVerifier
        .connect(deployer)
        .setupVerificationKeyV2(
          parsedExternalVk.alpha,
          parsedExternalVk.beta,
          parsedExternalVk.gamma,
          parsedExternalVk.delta,
          parsedExternalVk.ic[0],
          parsedExternalVk.ic[1],
          parsedExternalVk.ic[2],
          parsedExternalVk.ic[3]
        )
    ).wait();
    const epochNow = await zkVerifier.vkEpoch();
    console.log(`[OK] Configured external verified BN254 Groth16 VK from ${verifiedZkCeremonyVkPath} (vkEpoch=${epochNow}).`);
  } else if (!skipZkCeremony) {
    const crsRecord = await runLocalGroth16Ceremony(zkVerifier, deployer);
    console.log(`[OK] Configured BN254 Groth16 Ceremony Verification Key (vkEpoch=${crsRecord.vkEpoch}).`);
  } else {
    console.log("[ZK] SKIP_ZK_CEREMONY=1 -> Skipped local Groth16 VK setup.");
  }

  // Least-privilege Lab Attestor assignment (always enforces requireLabAttestation=true):
  // - Under SKIP_SEEDING=1, ONLY approve INITIAL_LAB_ATTESTOR if explicitly configured.
  // - Under default local dev seeding (SKIP_SEEDING != 1), approve configured address or deployer.
  const targetLabAttestor = configuredLabAttestor || (!skipSeeding ? deployer.address : null);
  if (targetLabAttestor) {
    await (await zkVerifier.connect(deployer).setApprovedLabAttestor(targetLabAttestor, true)).wait();
    console.log(`[OK] Certified Lab Attestor approved (${targetLabAttestor}).`);
  } else {
    console.log("[PROD] SKIP_SEEDING=1 & INITIAL_LAB_ATTESTOR unset -> zero initial lab attestors approved (deployer least-privilege).");
  }
  await (await zkVerifier.connect(deployer).setRequireLabAttestation(true)).wait();
  const defaultProdMaxDurSec = Number(await zkVerifier.DEFAULT_PROD_MAX_BOUNTY_DURATION());
  const configuredMaxBountyDurSec =
    explicitMaxBountyDurSec !== null ? explicitMaxBountyDurSec : defaultProdMaxDurSec;
  await (await zkVerifier.connect(deployer).setMaxBountyDuration(configuredMaxBountyDurSec)).wait();
  const [actualMaxBountyDur, actualVkEpoch, pinnedVkHash] = await Promise.all([
    zkVerifier.maxBountyDuration(),
    zkVerifier.vkEpoch(),
    zkVerifier.verificationKeyHash(),
  ]);
  const vkStatusNote =
    BigInt(actualVkEpoch) === 0n
      ? `VK_HASH=${pinnedVkHash} (constructor NUMS placeholder; vkEpoch=0, SKIP_ZK_CEREMONY=1)`
      : `VK_HASH=${pinnedVkHash} (vkEpoch=${actualVkEpoch.toString()})`;
  console.log(
    `[OK] requireLabAttestation=true, maxBountyDuration=${actualMaxBountyDur.toString()}s, ${vkStatusNote} enforced on GenomicZkVerifier.`
  );

  const publicSeeds = [];
  const secretSeeds = [];
  let dispatcherVaultMeta = { mode: "none", algorithm: "none" };

  if (!skipSeeding) {
    // Fund Account #1 (Provider) and Account #2 (Researcher) with 2,000 $GENO each
    if (account1) {
      const f1 = await token.connect(deployer).transfer(account1.address, ethers.parseUnits("2000", 18));
      await f1.wait();
    }
    if (researcher) {
      const f2 = await token.connect(deployer).transfer(researcher.address, ethers.parseUnits("2000", 18));
      await f2.wait();
    }
    console.log("[OK] Funded Account #1 & Account #2 with 2,000 $GENO each.");

    // Seed BOTH ZK Research Bounty #1 (50 $GENO x 5 claims = 250 $GENO)
    // AND Bounty #2 (60 $GENO x 5 claims = 300 $GENO) as Certified Lab-Attested bounties (zero unattested Sybil bounties)
    const bountyReward = ethers.parseUnits("50", 18);
    const bountyMaxClaims = 5n;
    const attestedBountyReward = ethers.parseUnits("60", 18);
    const attestedBountyMaxClaims = 5n;
    const totalSeedBountyFunding = bountyReward * bountyMaxClaims + attestedBountyReward * attestedBountyMaxClaims;
    const approveBountyTx = await token.connect(deployer).approve(zkVerifier.target, totalSeedBountyFunding);
    await approveBountyTx.wait();
    const createBountyTx = await zkVerifier.connect(deployer).createAttestedZkBounty(
      ethers.id("ALDH2_rs671"),
      "ALDH2 rs671 East Asian Certified Lab-Attested Metabolism Cohort",
      bountyReward,
      bountyMaxClaims,
      86400,
      deployer.address
    );
    await createBountyTx.wait();
    console.log(`[OK] Seed ZK Bounty #1 created on GenomicZkVerifier (50 $GENO x 5 claims, Certified Lab-Attested by ${deployer.address}).`);

    const createAttestedBountyTx = await zkVerifier.connect(deployer).createAttestedZkBounty(
      ethers.id("ACTN3_rs1815739"),
      "ACTN3 rs1815739 Certified Sequencing-Lab Attested Athletic Cohort",
      attestedBountyReward,
      attestedBountyMaxClaims,
      86400,
      deployer.address
    );
    await createAttestedBountyTx.wait();
    console.log(`[OK] Seed ZK Bounty #2 created on GenomicZkVerifier (60 $GENO x 5 claims, Certified Lab-Attested by ${deployer.address}).`);

    // 5. Seed 13 Authenticated Pure Genomic & Population Reference Cohorts On-Chain
    console.log("\n5. Seeding 13 authentic pure genomic cohorts on-chain...");

  // C-05: Fail closed if any authentic genomic dataset file is missing on disk (zero inline synthetic VCF fallbacks)
  const loadRequiredGenomicFile = (relPath) => {
    const fullPath = path.resolve(relPath);
    if (!fs.existsSync(fullPath)) {
      throw new Error(
        `[DEPLOY] Missing required authentic genomic dataset file on disk: ${relPath} (${fullPath}). Refusing synthetic VCF fallback.`
      );
    }
    const content = fs.readFileSync(fullPath, "utf8");
    if (!content || content.trim().length === 0) {
      throw new Error(`[DEPLOY] Empty required genomic dataset file on disk: ${relPath}`);
    }
    return content;
  };

  const na12878RealVcf = loadRequiredGenomicFile("data/downloaded_real_samples/NA12878_chr20_sample.vcf");
  console.log(`[OK] Loaded authentic Broad Institute GIAB NA12878 VCF (${na12878RealVcf.length} bytes)`);

  const khvVcf = loadRequiredGenomicFile("data/diverse_real_datasets/KHV_chr12_1000genomes.vcf");
  const actn3Vcf = loadRequiredGenomicFile("data/diverse_real_datasets/ACTN3_muscle_performance_rs1815739.vcf");
  const aldh2Vcf = loadRequiredGenomicFile("data/seed_samples/ALDH2_alcohol_flush_rs671.vcf");
  const lctVcf = loadRequiredGenomicFile("data/seed_samples/LCT_lactose_intolerance_rs4988235.vcf");
  const cyp1a2Vcf = loadRequiredGenomicFile("data/seed_samples/CYP1A2_caffeine_metabolism_rs762551.vcf");
  const abcc11Vcf = loadRequiredGenomicFile("data/seed_samples/ABCC11_earwax_type_rs17822931.vcf");
  const herc2Vcf = loadRequiredGenomicFile("data/diverse_real_datasets/HERC2_eye_color_rs12913832.vcf");
  const tas2r38Vcf = loadRequiredGenomicFile("data/diverse_real_datasets/TAS2R38_bitter_taste_rs713598.vcf");
  const edarVcf = loadRequiredGenomicFile("data/diverse_real_datasets/EDAR_hair_thickness_rs3827760.vcf");
  const wgsFastq = loadRequiredGenomicFile("data/diverse_real_datasets/Illumina_WGS_reads_sample.fastq");
  const chrmFasta = loadRequiredGenomicFile("data/diverse_real_datasets/GRCh38_chrM_mitochondrial.fa");
  const samtoolsVcf = loadRequiredGenomicFile("data/downloaded_real_samples/SAMtools_bcftools_view.vcf");

  const cohortConfigs = [
    {
      dataId: 1,
      chromosome: "chr12",
      pos: 111803962,
      rsId: "rs671",
      geneSymbol: "KHV_1000G",
      gene: "ALDH2 / ADH1B Multi-locus Loci (chr12)",
      disease: "1000 Genomes Project - Quần thể Hệ Gen Người Kinh TP.HCM (KHV Cohort WGS)",
      clinicalSignificance: "Population Genetics",
      consequence: "missense_variant",
      zygosity: "0/1 Heterozygous",
      assembly: "GRCh38",
      ancestry: "Vietnamese Kinh (1000 Genomes: KHV, HANCESTRO:0755)",
      hpoTerm: "HP:0000005 (Population SNP Callset)",
      region: "Vietnamese (Kinh)",
      bloodGroup: "O+",
      clinvarId: "1000G:KHV",
      fileFormat: "VCF v4.2",
      platform: "1000 Genomes WGS",
      priceGeno: "100",
      durationDays: 45,
      vcfContent: khvVcf,
      phenotypes: [{ id: "HP:0000005", label: "Population SNP Callset" }],
      variants: [{ gene: "ALDH2", chrom: "chr12", pos: 111803962, rsId: "rs671", hgvs: "c.1510G>A", zygosity: "heterozygous" }],
    },
    {
      dataId: 2,
      chromosome: "chr11",
      pos: 66560624,
      rsId: "rs1815739",
      geneSymbol: "ACTN3",
      gene: "ACTN3 (c.1729C>T, rs1815739, p.Arg577Ter)",
      disease: "Đặc Tính Cấu Trúc Sợi Cơ Nhanh & Sức Bền Thể Thao (R577X Polymorphism)",
      clinicalSignificance: "Physical Traits & Performance",
      consequence: "stop_gained",
      zygosity: "0/1 Heterozygous",
      assembly: "GRCh38",
      ancestry: "Global Multi-ethnic Cohort (HANCESTRO:0004)",
      hpoTerm: "HP:0003011 (Fast-twitch muscle fiber trait)",
      region: "Global",
      bloodGroup: "O+",
      clinvarId: "dbSNP:rs1815739",
      fileFormat: "VCF v4.2",
      platform: "Illumina NovaSeq",
      priceGeno: "85",
      durationDays: 30,
      vcfContent: actn3Vcf,
      phenotypes: [{ id: "HP:0003011", label: "Fast-twitch muscle fiber trait" }],
      variants: [{ gene: "ACTN3", chrom: "chr11", pos: 66560624, rsId: "rs1815739", hgvs: "c.1729C>T", zygosity: "heterozygous" }],
    },
    {
      dataId: 3,
      chromosome: "chr12",
      pos: 111803962,
      rsId: "rs671",
      geneSymbol: "ALDH2",
      gene: "ALDH2 (c.1510G>A, rs671, p.Glu504Lys)",
      disease: "Tốc Độ Chuyển Hóa Acetaldehyde & Cồn (Alcohol Dehydrogenase Locus)",
      clinicalSignificance: "Sensory & Metabolism",
      consequence: "missense_variant",
      zygosity: "0/1 Heterozygous",
      assembly: "GRCh38",
      ancestry: "Vietnamese Kinh / East Asian (HANCESTRO:0755)",
      hpoTerm: "HP:0001939 (Acetaldehyde metabolism trait)",
      region: "East Asian",
      bloodGroup: "A+",
      clinvarId: "dbSNP:rs671",
      fileFormat: "VCF v4.2",
      platform: "Illumina NovaSeq",
      priceGeno: "80",
      durationDays: 30,
      vcfContent: aldh2Vcf,
      phenotypes: [
        { id: "HP:0001939", label: "Alcohol dehydrogenase metabolic trait" },
        { id: "HP:0031284", label: "Acetaldehyde sensitivity trait" },
      ],
      variants: [{ gene: "ALDH2", chrom: "chr12", pos: 111803962, rsId: "rs671", hgvs: "c.1510G>A", zygosity: "heterozygous" }],
    },
    {
      dataId: 4,
      chromosome: "chr2",
      pos: 135851076,
      rsId: "rs4988235",
      geneSymbol: "LCT",
      gene: "MCM6 / LCT (c.-13910C>T, rs4988235)",
      disease: "Duy Trì Enzyme Lactase Ở Người Trưởng Thành (Lactase Persistence Locus)",
      clinicalSignificance: "Sensory & Metabolism",
      consequence: "regulatory_variant",
      zygosity: "1/1 Homozygous Alt",
      assembly: "GRCh38",
      ancestry: "Vietnamese / Southeast Asian (HANCESTRO:0502)",
      hpoTerm: "HP:0004789 (Lactase persistence locus)",
      region: "Southeast Asian",
      bloodGroup: "AB+",
      clinvarId: "dbSNP:rs4988235",
      fileFormat: "VCF v4.2",
      platform: "Illumina NovaSeq",
      priceGeno: "75",
      durationDays: 30,
      vcfContent: lctVcf,
      phenotypes: [
        { id: "HP:0004789", label: "Lactase persistence locus" },
      ],
      variants: [{ gene: "LCT", chrom: "chr2", pos: 135851076, rsId: "rs4988235", hgvs: "c.-13910C>T", zygosity: "homozygous" }],
    },
    {
      dataId: 5,
      chromosome: "chr15",
      pos: 74749576,
      rsId: "rs762551",
      geneSymbol: "CYP1A2",
      gene: "CYP1A2 (*1F allele, c.-163A>C, rs762551)",
      disease: "Dược Di Truyền: Tốc Độ Thanh Thải Cafein Ở Gan (CYP1A2 Inducibility)",
      clinicalSignificance: "Pharmacogenomics",
      consequence: "regulatory_variant",
      zygosity: "0/1 Heterozygous",
      assembly: "GRCh38",
      ancestry: "East Asian (HANCESTRO:0009)",
      hpoTerm: "HP:0001939 (Caffeine clearance speed)",
      region: "East Asian",
      bloodGroup: "O-",
      clinvarId: "dbSNP:rs762551",
      fileFormat: "VCF v4.2",
      platform: "Illumina NovaSeq",
      priceGeno: "90",
      durationDays: 45,
      vcfContent: cyp1a2Vcf,
      phenotypes: [{ id: "HP:0001939", label: "Caffeine clearance speed" }],
      variants: [{ gene: "CYP1A2", chrom: "chr15", pos: 74749576, rsId: "rs762551", hgvs: "c.-163A>C", zygosity: "heterozygous" }],
    },
    {
      dataId: 6,
      chromosome: "chr16",
      pos: 48224287,
      rsId: "rs17822931",
      geneSymbol: "ABCC11",
      gene: "ABCC11 (c.538G>A, rs17822931, p.Gly180Arg)",
      disease: "Đặc Tính Ráy Tai Khô & Tuyến Tiết Mồ Hôi Apocrine Đông Á",
      clinicalSignificance: "Physical Traits & Performance",
      consequence: "missense_variant",
      zygosity: "1/1 Homozygous Alt",
      assembly: "GRCh38",
      ancestry: "Vietnamese / East Asian (HANCESTRO:0502)",
      hpoTerm: "HP:0031426 (Cerumen apocrine phenotype)",
      region: "East Asian",
      bloodGroup: "B-",
      clinvarId: "dbSNP:rs17822931",
      fileFormat: "VCF v4.2",
      platform: "Illumina NovaSeq",
      priceGeno: "60",
      durationDays: 30,
      vcfContent: abcc11Vcf,
      phenotypes: [{ id: "HP:0031426", label: "Cerumen apocrine phenotype" }],
      variants: [{ gene: "ABCC11", chrom: "chr16", pos: 48224287, rsId: "rs17822931", hgvs: "c.538G>A", zygosity: "homozygous" }],
    },
    {
      dataId: 7,
      chromosome: "chr20",
      pos: 14370,
      rsId: "GIAB-NA12878",
      geneSymbol: "NA12878",
      gene: "Broad / GIAB NIST Gold Standard Reference Genome (chr20 Callset)",
      disease: "Bộ Chuẩn Đối Chứng Hệ Gen Vàng NIST GIAB (High-Confidence Benchmark Callset)",
      clinicalSignificance: "Reference Benchmark",
      consequence: "synonymous_variant",
      zygosity: "0/1 Heterozygous",
      assembly: "GRCh37",
      ancestry: "European CEPH / Utah Pedigree 1463 (HANCESTRO:0005)",
      hpoTerm: "HP:0000005 (Benchmark Reference Callset)",
      region: "Global / CEU",
      bloodGroup: "O+",
      clinvarId: "GIAB:NA12878",
      fileFormat: "VCF v4.2",
      platform: "GATK Pipeline",
      priceGeno: "110",
      durationDays: 90,
      vcfContent: na12878RealVcf,
      phenotypes: [{ id: "HP:0000005", label: "Reference standard" }],
      variants: [{ gene: "ZNF343", chrom: "chr20", pos: 14370, rsId: "GIAB-NA12878", genomeAssembly: "GRCh37", hgvs: "c.14370G>A", zygosity: "heterozygous" }],
    },
    {
      dataId: 8,
      chromosome: "chr15",
      pos: 28120472,
      rsId: "rs12913832",
      geneSymbol: "HERC2",
      gene: "HERC2 / OCA2 (c.72+208A>G, rs12913832)",
      disease: "Đặc Tính Đa Hình Sắc Tố Màu Mắt & Da (Human Eye Color Variation)",
      clinicalSignificance: "Physical Traits & Performance",
      consequence: "regulatory_variant",
      zygosity: "0/1 Heterozygous",
      assembly: "GRCh38",
      ancestry: "European & Global Reference Panel (HANCESTRO:0005)",
      hpoTerm: "HP:0001000 (Iris pigmentation trait)",
      region: "Global",
      bloodGroup: "A-",
      clinvarId: "dbSNP:rs12913832",
      fileFormat: "VCF v4.2",
      platform: "Illumina NovaSeq",
      priceGeno: "70",
      durationDays: 30,
      vcfContent: herc2Vcf,
      phenotypes: [{ id: "HP:0001000", label: "Human eye color pigmentation" }],
      variants: [{ gene: "HERC2", chrom: "chr15", pos: 28120472, rsId: "rs12913832", hgvs: "c.72+208A>G", zygosity: "heterozygous" }],
    },
    {
      dataId: 9,
      chromosome: "chr7",
      pos: 141972804,
      rsId: "rs713598",
      geneSymbol: "TAS2R38",
      gene: "TAS2R38 (c.145G>C, rs713598, p.Pro49Ala)",
      disease: "Đặc Tính Cảm Nhận Vị Giác Đắng PTC / Rau Xanh (Phenylthiocarbamide Perception)",
      clinicalSignificance: "Sensory & Metabolism",
      consequence: "missense_variant",
      zygosity: "0/1 Heterozygous",
      assembly: "GRCh38",
      ancestry: "East Asian & Southeast Asian (HANCESTRO:0007)",
      hpoTerm: "HP:0000223 (Bitter taste perception)",
      region: "Southeast Asian",
      bloodGroup: "B+",
      clinvarId: "dbSNP:rs713598",
      fileFormat: "VCF v4.2",
      platform: "Illumina NovaSeq",
      priceGeno: "65",
      durationDays: 30,
      vcfContent: tas2r38Vcf,
      phenotypes: [{ id: "HP:0000223", label: "Bitter taste perception" }],
      variants: [{ gene: "TAS2R38", chrom: "chr7", pos: 141972804, rsId: "rs713598", hgvs: "c.145G>C", zygosity: "heterozygous" }],
    },
    {
      dataId: 10,
      chromosome: "chr2",
      pos: 108898064,
      rsId: "rs3827760",
      geneSymbol: "EDAR",
      gene: "EDAR (c.1109T>C, rs3827760, p.Val370Ala)",
      disease: "Đặc Tính Độ Dày Sợi Tóc & Hình Thái Răng Đặc Trưng Đông Á (Val370Ala)",
      clinicalSignificance: "Physical Traits & Performance",
      consequence: "missense_variant",
      zygosity: "1/1 Homozygous Alt",
      assembly: "GRCh38",
      ancestry: "Vietnamese / East Asian (HANCESTRO:0502)",
      hpoTerm: "HP:0001597 (Hair thickness and morphology)",
      region: "Southeast Asian",
      bloodGroup: "AB-",
      clinvarId: "dbSNP:rs3827760",
      fileFormat: "VCF v4.2",
      platform: "Illumina NovaSeq",
      priceGeno: "75",
      durationDays: 30,
      vcfContent: edarVcf,
      phenotypes: [{ id: "HP:0001597", label: "Hair thickness and morphology" }],
      variants: [{ gene: "EDAR", chrom: "chr2", pos: 108898064, rsId: "rs3827760", hgvs: "c.1109T>C", zygosity: "homozygous" }],
    },
    {
      dataId: 11,
      chromosome: "WGS",
      pos: 1000,
      rsId: "NovaSeq-WGS-30x",
      geneSymbol: "FASTQ",
      gene: "Whole Human Genome 30x WGS Reads",
      disease: "Giải Trình Tự Toàn Bộ Hệ Gen Người Đọc Thô 30x (Illumina NovaSeq WGS Reads)",
      clinicalSignificance: "NGS Sequencing Reads",
      consequence: "snv_sequencing_read",
      zygosity: "Multi-read (FASTQ)",
      assembly: "GRCh38",
      ancestry: "Global Reference Benchmark (HANCESTRO:0004)",
      hpoTerm: "HP:0000005 (NGS Sequencing Read Cohort)",
      region: "Global Sequencing Benchmark",
      bloodGroup: "O+",
      clinvarId: "SRA:NovaSeq30x",
      fileFormat: "FASTQ (Reads)",
      platform: "Illumina NovaSeq",
      priceGeno: "120",
      durationDays: 30,
      vcfContent: wgsFastq,
      phenotypes: [{ id: "HP:0000005", label: "Human Whole Genome 30x Reads" }],
      variants: [{ gene: "FASTQ", chrom: "WGS", pos: 1000, rsId: "NovaSeq-WGS-30x", hgvs: "WGS_READ_SET", zygosity: "heterozygous" }],
    },
    {
      dataId: 12,
      chromosome: "chrM",
      pos: 1,
      rsId: "NC_012920.1",
      geneSymbol: "FASTA",
      gene: "Mitochondrial Genome (16,569 bp Circular)",
      disease: "Trình Tự Tham Chiếu Toàn Bộ Hệ Gen Ty Thể Người (chrM Circular Genome)",
      clinicalSignificance: "Reference Benchmark",
      consequence: "circular_chromosome_contig",
      zygosity: "Haploid (chrM)",
      assembly: "rCRS",
      ancestry: "GRCh38 / NC_012920.1 Reference (HANCESTRO:0004)",
      hpoTerm: "HP:0000005 (Circular Mitochondrial Reference)",
      region: "Global Reference",
      bloodGroup: "O+",
      clinvarId: "RefSeq:NC_012920.1",
      fileFormat: "FASTA (Sequence)",
      platform: "GRCh38 Reference",
      priceGeno: "50",
      durationDays: 30,
      vcfContent: chrmFasta,
      phenotypes: [{ id: "HP:0000005", label: "Circular mitochondrial reference contig" }],
      variants: [{ gene: "chrM", chrom: "chrM", pos: 1, rsId: "NC_012920.1", genomeAssembly: "rCRS", hgvs: "NC_012920.1", zygosity: "homozygous" }],
    },
    {
      dataId: 13,
      chromosome: "chr20",
      pos: 76962,
      rsId: "rs6111385",
      geneSymbol: "SAMTOOLS",
      gene: "SAMtools / BCFtools Multi-sample Panel",
      disease: "Bộ Gọi Biến Dị Đa Mẫu Nhiễm Sắc Thể Thường & Giới Tính (chr11, chr20, chrX, chrY)",
      clinicalSignificance: "Reference Benchmark",
      consequence: "missense_variant",
      zygosity: "Multi-sample (0/1, 1/1)",
      assembly: "GRCh37",
      ancestry: "1000 Genomes Reference Panel (HANCESTRO:0004)",
      hpoTerm: "HP:0000005 (Multi-sample Variant Callset)",
      region: "Global Multi-ancestry",
      bloodGroup: "A+",
      clinvarId: "1000G:NA00001",
      fileFormat: "VCF v4.2",
      platform: "SAMtools Panel",
      priceGeno: "95",
      durationDays: 45,
      vcfContent: samtoolsVcf,
      phenotypes: [{ id: "HP:0000005", label: "Multi-sample autosome and sex chromosome callset" }],
      variants: [{ gene: "SAMTOOLS", chrom: "chr20", pos: 76962, rsId: "rs6111385", genomeAssembly: "GRCh37", hgvs: "g.76962T>C", zygosity: "heterozygous" }],
    },
  ];

  const dispatcherVault = loadOrCreateDispatcherVaultKey();
  dispatcherVaultMeta = dispatcherVault.kdfMeta;

  const kuboRpc = getKuboRpcEndpoint();
  let kuboReachable = false;
  try {
    const probe = await fetch(`${kuboRpc}/api/v0/version`, { method: "POST", signal: AbortSignal.timeout(1200) });
    kuboReachable = Boolean(probe && probe.ok);
  } catch (_) {
    kuboReachable = false;
  }
  if (kuboReachable) {
    // IPFS-03: Verify live Kubo daemon is isolated in Private Network mode (`Bootstrap == []`, `Routing.Type == "none"`, `Peers == 0`)
    const pnetCheck = await verifyKuboPrivateNetworkConfig(kuboRpc, {
      failClosed: !parseEnvFlag("ALLOW_PUBLIC_KUBO_DEV"),
    });
    console.log(
      `[IPFS] Local Kubo daemon detected at ${kuboRpc} (PNET isolated=${pnetCheck.isolated}, routing=${pnetCheck.routingType}, peers=${pnetCheck.peersCount}); seeded cohorts will be pinned.`
    );
  } else if (requireIpfs) {
    const offlineHint =
      liveChainIdBigInt === 31337n
        ? " (default for seeded localhost deploys; set ALLOW_OFFLINE_IPFS=1 only for local offline testing)"
        : " (non-local deployments require a reachable IPFS node or SKIP_SEEDING=1)";
    throw new Error(
      `[IPFS] Fail-closed IPFS pinning is enabled${offlineHint}, but Kubo daemon is not reachable at ${kuboRpc}. Aborting deployment.`
    );
  } else {
    console.warn(
      `[WARNING: ALLOW_OFFLINE_IPFS=1 — NO LIVE IPFS PINS EXECUTED] Local Kubo daemon not reachable at ${kuboRpc}. Running in offline local-cache mode.`
    );
  }

  // F-09 / PRIV-03: Generate high-entropy 256-bit CSPRNG private cohort salt (or honor explicit COHORT_BLIND_SALT env)
  // for sensitive clinical/genomic blind tags; reserve "GENOCHAIN_COHORT_SALT_V1" strictly for public format/platform!
  const rawEnvCohortSalt = String(process.env.COHORT_BLIND_SALT || "").trim();
  const privateCohortSaltBytes32 = rawEnvCohortSalt
    ? (/^0x[0-9a-fA-F]{64}$/.test(rawEnvCohortSalt) ? rawEnvCohortSalt.toLowerCase() : ethers.id(rawEnvCohortSalt))
    : ("0x" + crypto.randomBytes(32).toString("hex"));
  const PUBLIC_DISCOVERY_SALT_BYTES32 = ethers.id("GENOCHAIN_COHORT_SALT_V1");

  for (const c of cohortConfigs) {
    // 1. Encrypt raw sequence
    const enc = await encryptGenomicData(c.vcfContent);
    const rawCid = await computeIpfsCidV0(enc.payload);

    // 2. Generate and encrypt ISO 32000 PDF Report
    const pdfBytes = generateClinicalPdfReport({
      subjectId: `SEED_COHORT_${String(c.dataId).padStart(2, "0")}`,
      disease: c.disease,
      gene: c.gene,
      variant: c.rsId,
    });
    const summaryKeyHex = crypto.randomBytes(32).toString("hex");
    const encPdf = await encryptGenomicData(pdfBytes, summaryKeyHex);
    const summaryCid = await computeIpfsCidV0(encPdf.payload);

    // 3. PRIV-01 / F-01: Build 2-layer Phenopacket v2 metadata:
    //    - Full clinical Phenopacket is AES-256-GCM encrypted under summaryKeyHex (`GENOCHAIN_ENCRYPTED_PHENOPACKET_V2`).
    //    - Public `metadataCid` / `tokenURI` & `seedMetadata.json` carry ZERO sensitive individual traits!
    const fullPheno = buildPhenopacket({
      subjectId: `SEED_COHORT_${String(c.dataId).padStart(2, "0")}`,
      disease: c.disease,
      clinicalSignificance: c.clinicalSignificance,
      consequence: c.consequence,
      platform: c.platform,
      zygosity: c.zygosity,
      bloodGroup: c.bloodGroup,
      phenotypes: c.phenotypes,
      variants: c.variants,
      ancestry: c.ancestry,
      fileFormat: c.fileFormat || "VCF v4.2",
      format: c.fileFormat || "VCF v4.2",
      chromosome: c.chromosome,
      rsId: c.rsId,
      pos: c.pos,
      genomeAssembly: c.assembly,
      rawDataHash: enc.rawDataHash,
      rawCid: rawCid,
      summaryCid: summaryCid,
      summaryDataHash: encPdf.rawDataHash,
      fileSize: Buffer.byteLength(c.vcfContent, "utf8"),
    });
    const fullPhenoBytes = Buffer.from(JSON.stringify(fullPheno), "utf8");
    let encryptedClinicalEnvelopeHex = "";
    try {
      const encClinical = await encryptGenomicData(fullPhenoBytes, summaryKeyHex);
      encryptedClinicalEnvelopeHex = Buffer.from(encClinical.payload).toString("hex");
    } finally {
      fullPhenoBytes.fill(0);
    }
    const pheno = buildPublicCohortPhenopacket({
      cohortId: `SEED_COHORT_${String(c.dataId).padStart(2, "0")}`,
      fileFormat: c.fileFormat || "VCF v4.2",
      format: c.fileFormat || "VCF v4.2",
      fileSize: Buffer.byteLength(c.vcfContent, "utf8"),
      platform: c.platform || "Illumina NovaSeq",
      rawDataHash: enc.rawDataHash,
      rawCid: rawCid,
      summaryCid: summaryCid,
      summaryDataHash: encPdf.rawDataHash,
      encryptedClinicalEnvelopeHex,
    });
    const metaJson = JSON.stringify(pheno, null, 2);
    const metaCid = await computeIpfsCidV0(metaJson);
    const metaHash = await computeDataHash(new TextEncoder().encode(metaJson));

    // 4. Pin directly to local Private Kubo daemon (IPFS-06: no process-local RAM cache calls)
    if (kuboReachable) {
      try {
        const pRaw = await pinFileToKubo(enc.payload, `seed${c.dataId}_raw.enc`, "application/octet-stream", kuboRpc);
        const pSum = await pinFileToKubo(encPdf.payload, `seed${c.dataId}_report.enc`, "application/pdf", kuboRpc);
        const pMeta = await pinJsonToKubo(pheno, `phenopacket_seed${c.dataId}.json`, kuboRpc);
        if (requireIpfs && (!pRaw?.cid || !pSum?.cid || !pMeta?.cid)) {
          throw new Error(
            `Kubo returned null pin result for Seed #${c.dataId} (raw=${pRaw?.cid || "null"}, sum=${pSum?.cid || "null"}, meta=${pMeta?.cid || "null"})`
          );
        }
        if (pRaw?.cid !== rawCid || pSum?.cid !== summaryCid || pMeta?.cid !== metaCid) {
          const diffMsg = `[IPFS] Kubo pinned CID diff for Seed #${c.dataId}: raw=${pRaw?.cid || "null"} (expected ${rawCid}), sum=${pSum?.cid || "null"} (expected ${summaryCid}), meta=${pMeta?.cid || "null"} (expected ${metaCid})`;
          if (requireIpfs) {
            throw new Error(diffMsg);
          }
          console.warn(diffMsg);
        }
      } catch (kuboErr) {
        if (requireIpfs) {
          throw new Error(`[IPFS] REQUIRE_IPFS=1 pin failure for Seed #${c.dataId}: ${kuboErr?.message || kuboErr}`);
        }
        console.warn(`[WARN] Kubo pin warning for Seed #${c.dataId}:`, kuboErr?.message || kuboErr);
      }
    }

    const computeSeedBlindTagHex = (traitKey, traitValue, saltBytes32) =>
      ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["string", "string", "string", "bytes32"],
          ["GENOCHAIN_BLIND_TAG_V1", traitKey, traitValue, saltBytes32]
        )
      );
    const tagSet = new Set();
    const addPrivateTag = (k, val) => {
      const cleanVal = String(val || "").trim();
      if (cleanVal && tagSet.size < 16) {
        tagSet.add(computeSeedBlindTagHex(k, cleanVal, privateCohortSaltBytes32));
      }
    };
    const addPublicTag = (k, val) => {
      const cleanVal = String(val || "").trim();
      if (cleanVal && tagSet.size < 16) {
        tagSet.add(computeSeedBlindTagHex(k, cleanVal, PUBLIC_DISCOVERY_SALT_BYTES32));
      }
    };
    addPublicTag("format", c.fileFormat || "VCF v4.2");
    addPublicTag("platform", c.platform || "Illumina NovaSeq");
    addPrivateTag("gene", c.geneSymbol);
    addPrivateTag("gene", c.gene);
    if (Array.isArray(c.variants)) {
      for (const v of c.variants) addPrivateTag("gene", v?.gene);
    }
    addPrivateTag("disease", c.disease);
    addPrivateTag("trait", c.disease);
    addPrivateTag("trait", c.clinicalSignificance);
    addPrivateTag("hpo", c.hpoTerm);
    if (Array.isArray(c.phenotypes)) {
      for (const p of c.phenotypes) addPrivateTag("hpo", p?.id);
    }
    addPrivateTag("ancestry", c.ancestry);
    addPrivateTag("ancestry", c.region);
    addPrivateTag("rsid", c.rsId);
    const blindTags = Array.from(tagSet);

    // 5. Register on-chain via bundle (ensures bundle hashes / metadataHash parity matching deploy_localhost.js)
    const tx = await registry.connect(deployer).registerGenomicDataBundle(
      [enc.rawDataHash, encPdf.rawDataHash, metaHash],
      [rawCid, summaryCid, metaCid, `ipfs://${metaCid}`],
      ethers.parseUnits(c.priceGeno, 18),
      c.durationDays * 86400,
      1000, // 10% royalty
      blindTags
    );
    await tx.wait();
    console.log(
      `[OK] On-chain Seed #${c.dataId} (format=${c.fileFormat || "VCF v4.2"}): dataId=${c.dataId}, price=${c.priceGeno} GENO, rawDataHash=${enc.rawDataHash.substring(0, 14)}...`
    );

    // 6. PRIV-01 / F-01: Public metadata for frontend (0 sensitive individual genomic/clinical traits in seedMetadata.json!)
    publicSeeds.push({
      dataId: c.dataId,
      format: c.fileFormat || "VCF v4.2",
      platform: c.platform || "Illumina NovaSeq",
      priceGeno: Number(c.priceGeno),
      durationDays: c.durationDays,
      rawCid: rawCid,
      metadataCid: metaCid,
      summaryCid: summaryCid,
      rawDataHash: enc.rawDataHash,
      summaryDataHash: encPdf.rawDataHash,
      metadataHash: metaHash,
      phenopacket: pheno,
    });

    // 7. Encapsulated seed key & private cohort salt envelopes (AES-256-GCM wrapped under PBKDF2/keyfile vault key with explicit dataId+role AAD - zero plaintext secrets on disk)
    secretSeeds.push({
      dataId: c.dataId,
      rawCid: rawCid,
      summaryCid: summaryCid,
      encryptedKeyEnvelopeHex: wrapSeedKeyForVault(enc.keyHex, dispatcherVault.key, c.dataId, "raw", 3),
      encryptedSummaryKeyEnvelopeHex: wrapSeedKeyForVault(summaryKeyHex, dispatcherVault.key, c.dataId, "summary", 3),
      encryptedCohortSaltEnvelopeHex: wrapSeedKeyForVault(privateCohortSaltBytes32.slice(2), dispatcherVault.key, c.dataId, "cohort_salt", 3),
      rawDataHash: enc.rawDataHash,
      summaryHash: encPdf.rawDataHash,
    });
  }
  if (dispatcherVault?.key && Buffer.isBuffer(dispatcherVault.key)) {
    dispatcherVault.key.fill(0);
  }
  } else {
    console.log("\n[PROD] SKIP_SEEDING=1 -> Skipped demo funding, seed ZK bounties, and 13 demo genomic cohorts.");
  }

  // F22 & F64: Apply post-seeding production registration restrictions BEFORE optional GenomicTimelock handoff
  // so both SKIP_SEEDING=1 and seeded staging/local deploys with ENABLE_COMMIT_REVEAL=1 succeed cleanly!
  if (isNonLocal || skipSeeding) {
    await (await registry.connect(deployer).setLegacyRegistrationDisabled(true)).wait();
    console.log("[PROD] legacyRegistrationDisabled=true enforced on GenomicsRegistry (atomic 3-hash bundle required).");
  }
  if (enableCommitReveal) {
    await (await registry.connect(deployer).setCommitRevealRequired(true)).wait();
    console.log("[PROD] commitRevealRequired=true enforced on GenomicsRegistry (anti-front-running & CID clone protection).");
  }

  // Optional Treasury separation (SC-11): move remaining initial $GENO supply off hot deployer EOA
  if (configuredTreasury && configuredTreasury.toLowerCase() !== deployer.address.toLowerCase()) {
    const rawRetain = String(process.env.DEPLOYER_RETAIN_GENO || "0").trim();
    const retainWei = ethers.parseUnits(rawRetain || "0", 18);
    const currentDeployerGeno = await token.balanceOf(deployer.address);
    if (currentDeployerGeno > retainWei) {
      const treasuryTransferWei = currentDeployerGeno - retainWei;
      await (await token.connect(deployer).transfer(configuredTreasury, treasuryTransferWei)).wait();
      console.log(
        `[TOKEN] Transferred ${ethers.formatEther(treasuryTransferWei)} $GENO treasury reserve to ${configuredTreasury} (deployer retained ${ethers.formatEther(retainWei)} $GENO).`
      );
    }
  }

  // 5b. Optional Production Governance Timelock Handoff (ENABLE_TIMELOCK=1)
  let timelockAddress = null;
  let timelockHandoff = null;
  if (timelockConfig) {
    console.log(
      `\n[GOV] ENABLE_TIMELOCK=1 -> Deploying GenomicTimelock (minDelay=${timelockConfig.minDelaySec}s, proposers=${timelockConfig.proposers.length}, executors=${timelockConfig.executors.length}, admin=${timelockConfig.admin})...`
    );
    const GenomicTimelock = await ethers.getContractFactory("GenomicTimelock");
    const timelock = await GenomicTimelock.deploy(
      timelockConfig.minDelaySec,
      timelockConfig.proposers,
      timelockConfig.executors,
      timelockConfig.admin
    );
    await timelock.waitForDeployment();
    timelockAddress = timelock.target;
    console.log("[GOV] GenomicTimelock deployed to:", timelockAddress);

    // Initiate Ownable2Step transferOwnership to GenomicTimelock (Timelock executes acceptOwnership after minDelay)
    const handoffContracts = [
      ["GenomicToken", token],
      ["GenomicNFT", nft],
      ["GenomicsRegistry", registry],
      ["GenomicZkVerifier", zkVerifier],
    ];
    for (const [label, contractObj] of handoffContracts) {
      const txHand = await contractObj.connect(deployer).transferOwnership(timelockAddress);
      await txHand.wait();
      console.log(`[GOV] ${label}: initiated 2-step ownership transfer -> pendingOwner=${timelockAddress}`);
    }

    // Generate exact scheduleBatch / executeBatch calldata for Safe / multisig / timelock_accept_ownership.js
    const acceptIface = new ethers.Interface(["function acceptOwnership()"]);
    const acceptPayload = acceptIface.encodeFunctionData("acceptOwnership", []);
    const targets = handoffContracts.map(([, cObj]) => cObj.target);
    const values = handoffContracts.map(() => 0);
    const payloads = handoffContracts.map(() => acceptPayload);
    const predecessor = ethers.ZeroHash;
    const salt = ethers.id(`GENOCHAIN_TIMELOCK_HANDOFF_${timelockAddress.toLowerCase()}`);
    const operationId = await timelock.hashOperationBatch(targets, values, payloads, predecessor, salt);
    const scheduleBatchCalldata = timelock.interface.encodeFunctionData("scheduleBatch", [
      targets,
      values,
      payloads,
      predecessor,
      salt,
      timelockConfig.minDelaySec,
    ]);
    const executeBatchCalldata = timelock.interface.encodeFunctionData("executeBatch", [
      targets,
      values,
      payloads,
      predecessor,
      salt,
    ]);
    timelockHandoff = {
      network: targetNetwork,
      timelockAddress,
      minDelaySec: timelockConfig.minDelaySec,
      targets,
      values,
      payloads,
      predecessor,
      salt,
      operationId,
      scheduleBatchCalldata,
      executeBatchCalldata,
    };
    console.log(`[GOV] Timelock acceptOwnership operationId: ${operationId}`);
    console.log(`[GOV] scheduleBatch calldata (${scheduleBatchCalldata.length} chars): ${scheduleBatchCalldata.slice(0, 66)}...`);
    console.log(`[GOV] executeBatch  calldata (${executeBatchCalldata.length} chars): ${executeBatchCalldata.slice(0, 66)}...`);
  }

  // 6. Save addresses and ABIs for frontend (dynamic network, chainId & pre-deploy deployedBlock)
  const deployedBlock = deployStartBlock;
  const addresses = {
    network: targetNetwork,
    chainId: liveChainId,
    deployedBlock,
    deployedAt: new Date().toISOString(),
    GenomicToken: token.target,
    GenomicNFT: nft.target,
    GenomicsRegistry: registry.target,
    GenomicZkVerifier: zkVerifier.target,
    ...(timelockAddress ? { GenomicTimelock: timelockAddress } : {}),
    Deployer: deployer.address,
    Treasury: configuredTreasury || deployer.address,
  };

  const outputContractsDir = path.resolve(process.env.OUTPUT_CONTRACTS_DIR || "frontend/src/contracts");
  if (!fs.existsSync(outputContractsDir)) {
    fs.mkdirSync(outputContractsDir, { recursive: true });
  }
  const addressesOutPath = path.join(outputContractsDir, "contractAddresses.json");
  const historyBaseDir = path.resolve(
    process.env.DEPLOY_HISTORY_DIR || path.join(process.env.LOCAL_VAULT_DIR || ".local", "deploy_history")
  );
  if (fs.existsSync(addressesOutPath)) {
    // SC-15: Fail closed on DEPLOY_HISTORY_DIR I/O errors BEFORE overwriting contractAddresses.json
    const prevRaw = fs.readFileSync(addressesOutPath, "utf8");
    let prevChainTag = "unknown";
    try {
      const prevParsed = JSON.parse(prevRaw);
      if (prevParsed && prevParsed.chainId !== undefined && prevParsed.chainId !== null) {
        prevChainTag = String(prevParsed.chainId).replace(/[^0-9A-Za-z_-]/g, "") || "unknown";
      }
    } catch {
      prevChainTag = "malformed";
    }
    try {
      fs.mkdirSync(historyBaseDir, { recursive: true, mode: 0o700 });
      const archivePath = path.join(
        historyBaseDir,
        `contractAddresses.chain-${prevChainTag}.${Date.now()}.json`
      );
      fs.writeFileSync(archivePath, prevRaw);
      console.log(`[HISTORY] Archived previous deployment manifest to ${archivePath}`);
    } catch (archiveErr) {
      throw new Error(
        `[HISTORY] Fail-closed abort: unable to archive existing ${addressesOutPath} to ${historyBaseDir} before overwrite: ${archiveErr?.message || archiveErr}`
      );
    }
  }
  fs.writeFileSync(
    addressesOutPath,
    JSON.stringify(addresses, null, 2)
  );
  console.log(`\n[FILE] Contract addresses saved to ${addressesOutPath} (deployedBlock=${deployedBlock})`);

  // Save Contract ABIs for frontend
  const contractsToExport = ["GenomicToken", "GenomicNFT", "GenomicsRegistry", "GenomicZkVerifier", "GenomicTimelock"];
  for (const name of contractsToExport) {
    const artifactPath = path.resolve(`artifacts/contracts/${name}.sol/${name}.json`);
    if (fs.existsSync(artifactPath)) {
      const artifact = JSON.parse(fs.readFileSync(artifactPath, "utf8"));
      const abiOutPath = path.join(outputContractsDir, `${name}ABI.json`);
      fs.writeFileSync(
        abiOutPath,
        JSON.stringify(artifact.abi, null, 2)
      );
      console.log(`[FILE] Exported ABI for ${name} to ${abiOutPath}`);
    }
  }

  // PUBLIC Metadata ONLY for frontend (Zero keys leaked)
  const publicSeedDataStore = {
    seeds: publicSeeds,
  };

  const seedMetadataOutPath = path.join(outputContractsDir, "seedMetadata.json");
  fs.writeFileSync(
    seedMetadataOutPath,
    JSON.stringify(publicSeedDataStore, null, 2)
  );
  console.log(`[FILE] Public seed metadata catalog saved to ${seedMetadataOutPath} (${publicSeeds.length} Cohorts, Zero keys leaked)`);

  // Private key envelopes saved strictly to git-ignored .local/ dispatcher vault
  // F64: Under SKIP_SEEDING=1, NEVER silently overwrite an existing dispatcher_seed_vault.json with seeds: []!
  const localVaultDir = path.resolve(process.env.LOCAL_VAULT_DIR || ".local");
  if (!fs.existsSync(localVaultDir)) {
    fs.mkdirSync(localVaultDir, { recursive: true, mode: 0o700 });
  }
  const vaultOutPath = path.join(localVaultDir, "dispatcher_seed_vault.json");
  if (!skipSeeding) {
    const secretKeyStore = {
      vaultVersion: 3,
      usageProfile: "demo-seed-only",
      aadBinding: VAULT_AAD_DOMAIN,
      vaultKdf: dispatcherVaultMeta,
      deployerAddress: deployer.address,
      seeds: secretSeeds,
    };
    fs.writeFileSync(
      vaultOutPath,
      JSON.stringify(secretKeyStore, null, 2),
      { mode: 0o600 }
    );
    enforceUserOnlyFileAcl(vaultOutPath, false);
    console.log(
      `[SECURITY] Seed secret envelopes saved strictly to ${vaultOutPath} (vaultVersion=3, aad=${VAULT_AAD_DOMAIN}, kdf=${dispatcherVaultMeta.algorithm})`
    );
  } else if (fs.existsSync(vaultOutPath)) {
    console.log(
      `[SECURITY] SKIP_SEEDING=1 -> preserved existing ${vaultOutPath} (refusing to overwrite with empty seeds: []).`
    );
  } else {
    console.log(`[SECURITY] SKIP_SEEDING=1 -> skipped creating empty dispatcher seed vault (${vaultOutPath}).`);
  }

  if (timelockHandoff) {
    timelockHandoff.chainId = liveChainId;
    const handoffOutPath = path.join(localVaultDir, "timelock_handoff.json");
    fs.writeFileSync(
      handoffOutPath,
      JSON.stringify(timelockHandoff, null, 2),
      { mode: 0o600 }
    );
    console.log(`[GOV] Saved Timelock batch handoff payload to ${handoffOutPath}`);
  }

  console.log("\n==================================================");
  console.log(`[SUCCESS] DEPLOYMENT FINISHED SUCCESSFULLY (${publicSeeds.length} COHORTS SEEDED)!`);
  console.log("==================================================");
}

try {
  await main();
} catch (error) {
  console.error("Deployment failed:", error);
  process.exit(1);
}