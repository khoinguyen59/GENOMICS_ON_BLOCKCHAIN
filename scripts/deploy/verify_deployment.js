import hre from "hardhat";
import fs from "node:fs";
import path from "node:path";
import {
  EXPECTED_VK_HASH,
  KNOWN_DEV_LOCAL_VK_HASH,
  MAINNET_CHAIN_IDS,
  computeVerificationKeyHash,
  evaluateVkChainPolicy,
} from "../../crypto/zk/groth16_prover.js";

const CONSTRUCTOR_NUMS_VK_HASH = "0x498bf8643ad48416407ffa46c39e1e6eece8df25d65bff6dbd4bc14e6dac7182";

function parseEnvFlag(name) {
  const val = String(process.env[name] || "").trim().toLowerCase();
  return val === "1" || val === "true" || val === "yes";
}

function resolveExpectedVkHash() {
  const ceremonyVkPath = String(process.env.VERIFIED_ZK_CEREMONY_VK_PATH || "").trim();
  if (ceremonyVkPath) {
    const resolvedPath = path.resolve(ceremonyVkPath);
    const parsedVk = JSON.parse(fs.readFileSync(resolvedPath, "utf8"));
    return { hash: computeVerificationKeyHash(parsedVk).toLowerCase(), source: "ceremony_file" };
  }
  const explicitExpected = String(process.env.EXPECTED_VK_HASH || "").trim();
  if (explicitExpected) {
    if (!/^0x[0-9a-fA-F]{64}$/.test(explicitExpected)) {
      throw new Error(`Malformed EXPECTED_VK_HASH="${explicitExpected}": expected 0x-prefixed 32-byte hex string.`);
    }
    const normExp = explicitExpected.toLowerCase();
    return {
      hash: normExp,
      source: normExp === EXPECTED_VK_HASH.toLowerCase() ? "dev_default" : "explicit_env",
    };
  }
  return { hash: EXPECTED_VK_HASH.toLowerCase(), source: "dev_default" };
}

/**
 * Post-deployment health, wiring, tokenomics, ZK verification key, and governance verification script.
 * Reads deployed addresses from `frontend/src/contracts/contractAddresses.json`
 * (or `OUTPUT_CONTRACTS_DIR/contractAddresses.json`) and exits non-zero on failure.
 */
async function main() {
  const targetNetwork =
    process.env.DEPLOY_TARGET_NETWORK || hre.network?.name || hre.globalOptions?.network || "localhost";
  const connection = await hre.network.connect(targetNetwork);
  const { ethers } = connection;

  const contractsDir = path.resolve(process.env.OUTPUT_CONTRACTS_DIR || "frontend/src/contracts");
  const addrPath = path.join(contractsDir, "contractAddresses.json");
  if (!fs.existsSync(addrPath)) {
    throw new Error(`Missing ${addrPath}. Run deployment before verify_deployment.js.`);
  }

  const addresses = JSON.parse(fs.readFileSync(addrPath, "utf8"));
  const networkInfo = await ethers.provider.getNetwork();
  const actualChainId = BigInt(networkInfo.chainId);
  const isMainnet = MAINNET_CHAIN_IDS.has(actualChainId);
  const allowEoaOwnerNonLocal = parseEnvFlag("ALLOW_EOA_OWNER_NONLOCAL");
  const allowDevZkVkNonLocal = parseEnvFlag("ALLOW_DEV_ZK_VK_ON_NONLOCAL");
  const allowUnconfiguredVk =
    parseEnvFlag("ALLOW_UNCONFIGURED_VK") || parseEnvFlag("SKIP_ZK_CEREMONY");

  let failures = 0;
  let warnings = 0;

  function check(label, ok, detail = "") {
    if (ok) {
      console.log(`[PASS] ${label}${detail ? ` (${detail})` : ""}`);
    } else {
      failures += 1;
      console.error(`[FAIL] ${label}${detail ? ` (${detail})` : ""}`);
    }
    return ok;
  }

  function warn(label, detail = "") {
    warnings += 1;
    console.warn(`[WARN] ${label}${detail ? ` (${detail})` : ""}`);
  }

  function sameAddress(a, b) {
    if (!a || !b || !ethers.isAddress(a) || !ethers.isAddress(b)) return false;
    return ethers.getAddress(a) === ethers.getAddress(b);
  }

  console.log("==================================================");
  console.log("[VERIFY] GenoChain Post-Deployment Verification");
  console.log("==================================================");
  console.log(`Target Network : ${targetNetwork}`);
  console.log(`RPC Chain ID   : ${actualChainId.toString()}`);
  console.log(`Addresses File : ${addrPath}`);

  const hasChainIdField = addresses.chainId !== undefined && addresses.chainId !== null;
  check(
    "Chain ID present and matches contractAddresses.json",
    hasChainIdField && BigInt(addresses.chainId) === actualChainId,
    `expected=${hasChainIdField ? addresses.chainId : "missing"}, actual=${actualChainId.toString()}`
  );

  const requiredNames = ["GenomicToken", "GenomicNFT", "GenomicsRegistry", "GenomicZkVerifier"];
  for (const name of requiredNames) {
    const addr = addresses[name];
    const validAddr = Boolean(addr && ethers.isAddress(addr) && addr !== ethers.ZeroAddress);
    if (!check(`${name} address valid`, validAddr, addr || "missing")) {
      continue;
    }
    const code = await ethers.provider.getCode(addr);
    check(`${name} has on-chain bytecode`, code && code !== "0x", addr);
  }

  if (addresses.GenomicTimelock && ethers.isAddress(addresses.GenomicTimelock) && addresses.GenomicTimelock !== ethers.ZeroAddress) {
    const timelockCode = await ethers.provider.getCode(addresses.GenomicTimelock);
    check("GenomicTimelock has on-chain bytecode", timelockCode && timelockCode !== "0x", addresses.GenomicTimelock);
  } else if (actualChainId !== 31337n) {
    if (!isMainnet && allowEoaOwnerNonLocal) {
      warn(
        "Non-mainnet testnet deployment omits GenomicTimelock under ALLOW_EOA_OWNER_NONLOCAL=1",
        `chainId=${actualChainId.toString()}`
      );
    } else {
      check(
        "Non-local deployment has GenomicTimelock configured",
        false,
        `chainId=${actualChainId.toString()}; sovereign Timelock governance is required on non-local chains`
      );
    }
  } else {
    console.log("[INFO] GenomicTimelock not configured in contractAddresses.json (optional on local dev).");
  }

  if (failures > 0) {
    console.error(`\n[SUMMARY] Aborting deeper checks due to ${failures} address/bytecode failure(s).`);
    process.exitCode = 1;
    return;
  }

  const token = await ethers.getContractAt("GenomicToken", addresses.GenomicToken);
  const nft = await ethers.getContractAt("GenomicNFT", addresses.GenomicNFT);
  const registry = await ethers.getContractAt("GenomicsRegistry", addresses.GenomicsRegistry);
  const zkVerifier = await ethers.getContractAt("GenomicZkVerifier", addresses.GenomicZkVerifier);

  console.log("\n--- 1. Cross-Contract Wiring & Delegate Satellites ---");
  const nftRegistry = await nft.registryContract();
  check("GenomicNFT.registryContract() == GenomicsRegistry", sameAddress(nftRegistry, addresses.GenomicsRegistry), nftRegistry);

  const regToken = await registry.paymentToken();
  check("GenomicsRegistry.paymentToken() == GenomicToken", sameAddress(regToken, addresses.GenomicToken), regToken);

  const regNft = await registry.genomicNFT();
  check("GenomicsRegistry.genomicNFT() == GenomicNFT", sameAddress(regNft, addresses.GenomicNFT), regNft);

  const regZk = await registry.zkVerifier();
  check("GenomicsRegistry.zkVerifier() == GenomicZkVerifier", sameAddress(regZk, addresses.GenomicZkVerifier), regZk);

  const zkToken = await zkVerifier.paymentToken();
  check("GenomicZkVerifier.paymentToken() == GenomicToken", sameAddress(zkToken, addresses.GenomicToken), zkToken);

  if (typeof zkVerifier.genomicsRegistry === "function") {
    const zkReg = await zkVerifier.genomicsRegistry();
    check(
      "GenomicZkVerifier.genomicsRegistry() == GenomicsRegistry",
      sameAddress(zkReg, addresses.GenomicsRegistry),
      zkReg
    );
  }

  const [metaStoreAddr, escrowEngineAddr] = await Promise.all([
    registry.metadataStore(),
    registry.escrowEngine(),
  ]);
  const [metaStoreCode, escrowEngineCode] = await Promise.all([
    metaStoreAddr !== ethers.ZeroAddress ? ethers.provider.getCode(metaStoreAddr) : Promise.resolve("0x"),
    escrowEngineAddr !== ethers.ZeroAddress ? ethers.provider.getCode(escrowEngineAddr) : Promise.resolve("0x"),
  ]);
  check(
    "GenomicsRegistry.metadataStore() has non-zero bytecode",
    metaStoreAddr !== ethers.ZeroAddress && Boolean(metaStoreCode && metaStoreCode !== "0x"),
    metaStoreAddr
  );
  check(
    "GenomicsRegistry.escrowEngine() has non-zero bytecode",
    escrowEngineAddr !== ethers.ZeroAddress && Boolean(escrowEngineCode && escrowEngineCode !== "0x"),
    escrowEngineAddr
  );

  console.log("\n--- 2. Tokenomics, Default Royalty & Faucet Policy ($GENO / EIP-2981) ---");
  const [
    totalSupply,
    maxSupply,
    faucetEnabled,
    faucetVoucherRequired,
    faucetSigner,
    maxRoyaltyBps,
    defaultRoyaltyInfo,
  ] = await Promise.all([
    token.totalSupply(),
    token.MAX_TOTAL_SUPPLY(),
    token.faucetEnabled(),
    token.faucetVoucherRequired(),
    token.faucetSigner(),
    nft.MAX_ROYALTY_BPS(),
    nft.royaltyInfo(0n, 10000n),
  ]);
  check(
    "GenomicToken.totalSupply() <= MAX_TOTAL_SUPPLY",
    totalSupply <= maxSupply,
    `${ethers.formatEther(totalSupply)} / ${ethers.formatEther(maxSupply)} GENO`
  );
  const [defaultRoyaltyReceiver, defaultRoyaltyBps] = defaultRoyaltyInfo;
  check(
    "GenomicNFT default EIP-2981 royalty configured within MAX_ROYALTY_BPS",
    defaultRoyaltyReceiver !== ethers.ZeroAddress &&
      defaultRoyaltyBps > 0n &&
      defaultRoyaltyBps <= BigInt(maxRoyaltyBps),
    `receiver=${defaultRoyaltyReceiver}, defaultBps=${defaultRoyaltyBps.toString()} / max=${maxRoyaltyBps.toString()}`
  );
  const faucetSignerValid = faucetVoucherRequired
    ? Boolean(faucetSigner && ethers.isAddress(faucetSigner) && faucetSigner !== ethers.ZeroAddress)
    : Boolean(faucetSigner && ethers.isAddress(faucetSigner));
  check(
    "GenomicToken.faucetSigner() state consistent with voucher policy",
    faucetSignerValid,
    `voucherRequired=${faucetVoucherRequired}, faucetSigner=${faucetSigner}`
  );
  console.log(
    `[INFO] Faucet status: faucetEnabled=${faucetEnabled}, faucetVoucherRequired=${faucetVoucherRequired}, faucetSigner=${faucetSigner}`
  );
  if (actualChainId !== 31337n) {
    check(
      "Non-local network faucet is disabled or voucher-gated",
      !(faucetEnabled && !faucetVoucherRequired),
      `chainId=${actualChainId.toString()}, faucetEnabled=${faucetEnabled}, faucetVoucherRequired=${faucetVoucherRequired}`
    );
  }
  if (addresses.Deployer && ethers.isAddress(addresses.Deployer) && addresses.Deployer !== ethers.ZeroAddress) {
    const [deployerNativeWei, deployerGenoWei] = await Promise.all([
      ethers.provider.getBalance(addresses.Deployer),
      token.balanceOf(addresses.Deployer),
    ]);
    check(
      "Deployer account native gas balance > 0 and GENO balance <= totalSupply",
      deployerNativeWei > 0n && deployerGenoWei <= totalSupply,
      `native=${ethers.formatEther(deployerNativeWei)} ETH, geno=${ethers.formatEther(deployerGenoWei)} GENO`
    );
  }
  if (
    addresses.Treasury &&
    ethers.isAddress(addresses.Treasury) &&
    addresses.Treasury !== ethers.ZeroAddress &&
    !sameAddress(addresses.Treasury, addresses.Deployer)
  ) {
    const treasuryGenoWei = await token.balanceOf(addresses.Treasury);
    check(
      "Configured Treasury holds non-zero GENO reserve",
      treasuryGenoWei > 0n && treasuryGenoWei <= totalSupply,
      `treasury=${addresses.Treasury}, geno=${ethers.formatEther(treasuryGenoWei)} GENO`
    );
  }

  console.log("\n--- 3. Governance & Operational Safety ---");
  const governed = [
    ["GenomicToken", token],
    ["GenomicNFT", nft],
    ["GenomicsRegistry", registry],
    ["GenomicZkVerifier", zkVerifier],
  ];
  for (const [name, contract] of governed) {
    const [ownerAddr, pendingOwnerAddr] = await Promise.all([contract.owner(), contract.pendingOwner()]);
    check(`${name}.owner() is non-zero`, ownerAddr !== ethers.ZeroAddress, ownerAddr);
    const timelockOwned = Boolean(addresses.GenomicTimelock && sameAddress(ownerAddr, addresses.GenomicTimelock));
    console.log(
      `[INFO] ${name} owner=${ownerAddr}${timelockOwned ? " (GenomicTimelock)" : ""}, pendingOwner=${pendingOwnerAddr}`
    );
    if (actualChainId !== 31337n) {
      if (!timelockOwned && !isMainnet && allowEoaOwnerNonLocal) {
        warn(
          `${name} is owned by EOA on non-mainnet testnet under ALLOW_EOA_OWNER_NONLOCAL=1`,
          `owner=${ownerAddr}`
        );
      } else {
        check(
          `${name} is owned by GenomicTimelock on non-local chain`,
          timelockOwned,
          `owner=${ownerAddr}, timelock=${addresses.GenomicTimelock || "missing"}`
        );
      }
      check(
        `${name}.pendingOwner() == address(0) on non-local chain (no unfinished Ownable2Step handoff)`,
        pendingOwnerAddr === ethers.ZeroAddress,
        `pendingOwner=${pendingOwnerAddr}`
      );
    } else if (pendingOwnerAddr !== ethers.ZeroAddress) {
      warn(`${name} has pending Ownable2Step transfer on localhost`, `pendingOwner=${pendingOwnerAddr}`);
    }
  }

  const [dispatcher, commitReveal, legacyRegDisabled] = await Promise.all([
    registry.capsuleDispatcher(),
    registry.commitRevealRequired(),
    typeof registry.legacyRegistrationDisabled === "function"
      ? registry.legacyRegistrationDisabled()
      : Promise.resolve(false),
  ]);
  console.log(
    `[INFO] GenomicsRegistry.capsuleDispatcher=${dispatcher}, commitRevealRequired=${commitReveal}, legacyRegistrationDisabled=${legacyRegDisabled}`
  );
  if (actualChainId !== 31337n) {
    check(
      "GenomicsRegistry.commitRevealRequired() == true on non-local chain",
      Boolean(commitReveal),
      `commitRevealRequired=${commitReveal}`
    );
    check(
      "GenomicsRegistry.legacyRegistrationDisabled() == true on non-local chain",
      Boolean(legacyRegDisabled),
      `legacyRegistrationDisabled=${legacyRegDisabled}`
    );
  }

  console.log("\n--- 4. Dataset & ZK Verification Key (Groth16 V2) Sanity ---");
  const [
    dataCount,
    vkEpoch,
    ic2,
    ic3,
    requireLabAttestation,
    maxBountyDuration,
    minBountyDuration,
    hardMaxBountyDuration,
    defaultProdMaxDuration,
  ] = await Promise.all([
    registry.dataCount(),
    zkVerifier.vkEpoch(),
    zkVerifier.ic2(),
    zkVerifier.ic3(),
    zkVerifier.requireLabAttestation(),
    zkVerifier.maxBountyDuration(),
    zkVerifier.MIN_BOUNTY_DURATION(),
    zkVerifier.MAX_BOUNTY_DURATION(),
    zkVerifier.DEFAULT_PROD_MAX_BOUNTY_DURATION(),
  ]);
  console.log(
    `[INFO] GenomicsRegistry.dataCount=${dataCount.toString()}, GenomicZkVerifier.vkEpoch=${vkEpoch.toString()}, requireLabAttestation=${requireLabAttestation}, maxBountyDuration=${maxBountyDuration.toString()}s (defaultProd=${defaultProdMaxDuration.toString()}s)`
  );
  check(
    "GenomicZkVerifier.maxBountyDuration() within [MIN_BOUNTY_DURATION, MAX_BOUNTY_DURATION]",
    BigInt(maxBountyDuration) >= BigInt(minBountyDuration) &&
      BigInt(maxBountyDuration) <= BigInt(hardMaxBountyDuration),
    `maxBountyDuration=${maxBountyDuration.toString()}s`
  );
  if (actualChainId !== 31337n) {
    check(
      "GenomicZkVerifier.requireLabAttestation() == true on non-local chain",
      Boolean(requireLabAttestation),
      `chainId=${actualChainId.toString()}, requireLabAttestation=${requireLabAttestation}`
    );
  } else if (!requireLabAttestation) {
    warn("GenomicZkVerifier.requireLabAttestation() is false on localhost");
  }
  const pinnedVkHash = await zkVerifier.verificationKeyHash();
  if (!allowUnconfiguredVk) {
    let expectedVkHash = "";
    let expectedVkSource = "";
    try {
      const resolvedVk = resolveExpectedVkHash();
      expectedVkHash = resolvedVk.hash;
      expectedVkSource = resolvedVk.source;
    } catch (vkErr) {
      check(
        "Expected Groth16 VK_HASH resolved cleanly",
        false,
        vkErr?.message || String(vkErr)
      );
    }
    const normExpectedVk = expectedVkHash ? expectedVkHash.toLowerCase() : "";
    const normPinnedVk = String(pinnedVkHash || "").toLowerCase();
    // ZK-04: Enforce KNOWN_DEV_LOCAL_VK_HASH chain policy regardless of whether VK came from default, env, or VERIFIED_ZK_CEREMONY_VK_PATH
    const vkHashForPolicy =
      normPinnedVk === KNOWN_DEV_LOCAL_VK_HASH.toLowerCase()
        ? normPinnedVk
        : (normExpectedVk || normPinnedVk);
    if (actualChainId !== 31337n && /^0x[0-9a-f]{64}$/.test(vkHashForPolicy)) {
      const vkPolicy = evaluateVkChainPolicy({
        vkHash: vkHashForPolicy,
        chainId: actualChainId,
        allowDevVkOnNonLocal: allowDevZkVkNonLocal,
      });
      if (!vkPolicy.allowed) {
        check(
          "Non-local deployment uses an external multi-party Groth16 ceremony VK (single-process dev VK forbidden)",
          false,
          vkPolicy.reason
        );
      } else if (vkPolicy.warn) {
        warn(
          "Non-mainnet testnet deployment uses single-process local dev Groth16 VK under ALLOW_DEV_ZK_VK_ON_NONLOCAL=1",
          `chainId=${actualChainId.toString()}, VK_HASH=${vkHashForPolicy}`
        );
      }
    }
    check(
      "GenomicZkVerifier.vkEpoch > 0 (Groth16 VK configured)",
      BigInt(vkEpoch) > 0n,
      `vkEpoch=${vkEpoch.toString()}`
    );
    check(
      "GenomicZkVerifier.verificationKeyHash() matches expected ceremony VK_HASH (and is not constructor NUMS placeholder)",
      Boolean(expectedVkHash) &&
        pinnedVkHash !== ethers.ZeroHash &&
        pinnedVkHash.toLowerCase() !== CONSTRUCTOR_NUMS_VK_HASH &&
        pinnedVkHash.toLowerCase() === expectedVkHash.toLowerCase(),
      `actual=${pinnedVkHash}, expected=${expectedVkHash || "unresolvable"}`
    );
    check(
      "GenomicZkVerifier V2 3-input Groth16 IC points configured (ic2.x != 0 && ic3.x != 0)",
      BigInt(ic2.x ?? ic2[0] ?? 0n) !== 0n && BigInt(ic3.x ?? ic3[0] ?? 0n) !== 0n,
      `ic2.x=${(ic2.x ?? ic2[0] ?? 0n).toString().slice(0, 12)}..., ic3.x=${(ic3.x ?? ic3[0] ?? 0n).toString().slice(0, 12)}...`
    );
  } else {
    console.log(
      `[INFO] Skipping Groth16 VK enforcement because ALLOW_UNCONFIGURED_VK=1 / SKIP_ZK_CEREMONY=1 (vkEpoch=${vkEpoch.toString()}, VK_HASH=${pinnedVkHash}${pinnedVkHash.toLowerCase() === CONSTRUCTOR_NUMS_VK_HASH ? " [constructor NUMS placeholder]" : ""}).`
    );
  }

  if (dataCount > 0n) {
    const firstRecord = await registry.getGenomicData(1n);
    check(
      "Sample dataset #1 has valid owner and rawDataHash",
      firstRecord.currentOwner !== ethers.ZeroAddress && firstRecord.rawDataHash !== ethers.ZeroHash,
      `currentOwner=${firstRecord.currentOwner}`
    );
  }

  console.log("\n==================================================");
  console.log(`[SUMMARY] Verification complete: failures=${failures}, warnings=${warnings}`);
  console.log("==================================================");
  if (failures > 0) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error("[ERROR] Verification script failed:", err);
  process.exitCode = 1;
});
