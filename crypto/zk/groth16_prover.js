/**
 * @file groth16_prover.js
 * @description Browser-native & Node-compatible BN254 Groth16 R1CS witness evaluator
 *              and proof formatter for GenoChain zk-Genomics (zero unconstrained slack variables;
 *              proves MiMC-7 witnessSecret preimage knowledge and domain binding — biological
 *              veracity derives from off-chain sequencing-lab ECDSA attestations; production
 *              deployments require externally audited multi-party Powers-of-Tau / Phase 2 VK artifacts).
 *
 * Implements the exact 366-constraint R1CS circuit defined in
 * circuits/genomic_variant_proof.circom:
 *   - 3 Public inputs verified on-chain via GenomicZkVerifier.setupVerificationKeyV2:
 *       pub[0] = variantCommitment  (< R_MOD, exact MiMC-7 Miyaguchi-Preneel hash)
 *       pub[1] = donorTraitBind     = keccak256(targetTraitId || donorAddress) % R_MOD
 *       pub[2] = domainHash         = keccak256(targetTraitId || donor || bountyId || verifier || chainId || vkEpoch) % R_MOD
 *   - 2 Private inputs:
 *       witnessSecret, witnessSecretInv (proves witnessSecret != 0)
 *   - 91-round BN254 MiMC-7 (x^7, gcd(7, R_MOD - 1) == 1) Miyaguchi-Preneel hash:
 *       x_91 + donorTraitBind + witnessSecret === variantCommitment
 *   - Quadratic domain-binding constraint:
 *       domainHash * witnessSecret === domainBind
 */
import { ethers } from "ethers";

export const R_MOD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;
export const BN254_P_MOD = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const MAX_UINT256 = (1n << 256n) - 1n;
export const MIMC_ROUNDS = 91;
export const CIRCUIT_PUB_INPUTS = 3; // wires 1..3: variantCommitment, donorTraitBind, domainHash
export const CIRCUIT_PRV_INPUTS = 2; // wires 4..5: witnessSecret, witnessSecretInv
export const CIRCUIT_WIRES = 370;    // 0:ONE, 1..3:pubIn, 4..5:prvIn, 6..368:91 rounds MiMC-7, 369:domainBind
export const CIRCUIT_CONSTRAINTS = 366; // 1 non-zero guard + 91*4 MiMC-7 gates + 1 domainBind gate
// ZK-04: Canonical Mainnet chain IDs (Ethereum, Base, OP Mainnet, Arbitrum One, Polygon PoS) where single-process dev VK is strictly forbidden
export const MAINNET_CHAIN_IDS = new Set([1n, 8453n, 10n, 42161n, 137n]);
// ZK-04: Explicit staging testnet allowlist where ALLOW_DEV_ZK_VK_ON_NONLOCAL=1 may permit the local dev VK with a warning
export const STAGING_TESTNET_CHAIN_IDS = new Set([11155111n, 84532n, 11155420n, 421614n, 80002n, 17000n]);
// ZK-04: Immutable digest of the repository's single-process local dev Groth16 VK (NEVER modified by ceremony sync)
export const KNOWN_DEV_LOCAL_VK_HASH = "0x58def4da0f0b911935a00233b1062c60411f09a937ad4d2204d0f232a7847ffd";
// F77: SHA-256 digest of frontend/public/zk/genomic_variant.zkey (209,343 B) verified before browser/Node proving
export const EXPECTED_ZKEY_SHA256 = "0xefac574fb364bae04410ce5761645482c71f87a767974c723c11a3cb4491879c";
// ZK-04: Active expected keccak256 digest of 22 EIP-197 BN254 verification key coordinates matching GenomicZkVerifier.verificationKeyHash()
export const EXPECTED_VK_HASH = "0x58def4da0f0b911935a00233b1062c60411f09a937ad4d2204d0f232a7847ffd";

/**
 * ZK-04: Evaluates whether a Groth16 verification key hash is permitted on a given chain ID.
 * Strictly forbids KNOWN_DEV_LOCAL_VK_HASH on all MAINNET_CHAIN_IDS (including Base Mainnet 8453)
 * even when allowDevVkOnNonLocal=true.
 */
export function evaluateVkChainPolicy(params) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    throw new Error("Valid VK chain policy parameters object is required.");
  }
  const { vkHash, chainId, allowDevVkOnNonLocal = false } = params;
  const normVk = assertBytes32Hex(vkHash, "vkHash").toLowerCase();
  const parsedChainId = parseStrictUint256(chainId, "chainId", { min: 1n });
  const isLocal = parsedChainId === 31337n;
  const isMainnet = MAINNET_CHAIN_IDS.has(parsedChainId);
  const isStagingTestnet = STAGING_TESTNET_CHAIN_IDS.has(parsedChainId);
  const isKnownDevVk = normVk === KNOWN_DEV_LOCAL_VK_HASH.toLowerCase();
  if (!isKnownDevVk || isLocal) {
    return { allowed: true, warn: false, isMainnet, isStagingTestnet, isKnownDevVk, reason: "" };
  }
  if (isMainnet) {
    return {
      allowed: false,
      warn: false,
      isMainnet: true,
      isStagingTestnet: false,
      isKnownDevVk: true,
      reason: `Refusing single-process local dev Groth16 VK (${KNOWN_DEV_LOCAL_VK_HASH}) — strictly prohibited on mainnet chainId=${parsedChainId.toString()} even when ALLOW_DEV_ZK_VK_ON_NONLOCAL=1.`,
    };
  }
  if (Boolean(allowDevVkOnNonLocal) && isStagingTestnet) {
    return {
      allowed: true,
      warn: true,
      isMainnet: false,
      isStagingTestnet: true,
      isKnownDevVk: true,
      reason: `Allowlisted staging testnet chainId=${parsedChainId.toString()} uses single-process local dev Groth16 VK (${KNOWN_DEV_LOCAL_VK_HASH}) under ALLOW_DEV_ZK_VK_ON_NONLOCAL=1 (staging only).`,
    };
  }
  if (Boolean(allowDevVkOnNonLocal) && !isStagingTestnet) {
    return {
      allowed: false,
      warn: false,
      isMainnet: false,
      isStagingTestnet: false,
      isKnownDevVk: true,
      reason: `Refusing single-process local dev Groth16 VK (${KNOWN_DEV_LOCAL_VK_HASH}) on non-allowlisted chainId=${parsedChainId.toString()}; ALLOW_DEV_ZK_VK_ON_NONLOCAL=1 is restricted to explicit STAGING_TESTNET_CHAIN_IDS.`,
    };
  }
  return {
    allowed: false,
    warn: false,
    isMainnet: false,
    isStagingTestnet,
    isKnownDevVk: true,
    reason: `Single-process local dev Groth16 VK (${KNOWN_DEV_LOCAL_VK_HASH}) is forbidden on non-local chainId=${parsedChainId.toString()}; provide an audited multi-party ceremony VK via VERIFIED_ZK_CEREMONY_VK_PATH or set ALLOW_DEV_ZK_VK_ON_NONLOCAL=1 on allowlisted staging testnets.`,
  };
}

/**
 * Verifies the SHA-256 integrity of a loaded Groth16 .zkey proving key buffer against
 * a pinned 32-byte digest before feeding bytes into snarkjs.groth16.prove (F77).
 * @param {Uint8Array|ArrayBuffer|ArrayBufferView} zkeyBytes
 * @param {string} [expectedSha256=EXPECTED_ZKEY_SHA256]
 * @returns {string} Verified lowercase 0x-prefixed SHA-256 digest
 */
export function verifyZkeyIntegrity(zkeyBytes, expectedSha256 = EXPECTED_ZKEY_SHA256) {
  let view;
  if (zkeyBytes instanceof Uint8Array) {
    view = zkeyBytes;
  } else if (zkeyBytes instanceof ArrayBuffer) {
    view = new Uint8Array(zkeyBytes);
  } else if (ArrayBuffer.isView(zkeyBytes)) {
    view = new Uint8Array(zkeyBytes.buffer, zkeyBytes.byteOffset, zkeyBytes.byteLength);
  } else {
    throw new Error("Invalid Groth16 zkey payload: expected Uint8Array or ArrayBuffer.");
  }
  if (view.byteLength === 0) {
    throw new Error("Invalid Groth16 zkey payload: empty buffer.");
  }
  const expected = assertBytes32Hex(expectedSha256, "expectedSha256").toLowerCase();
  const actual = ethers.sha256(view).toLowerCase();
  if (actual !== expected) {
    throw new Error(
      `Groth16 proving key integrity check failed: SHA-256 mismatch (expected ${expected}, got ${actual}).`
    );
  }
  return actual;
}

export const MIMC_ROUND_CONSTANTS = Array.from({ length: MIMC_ROUNDS }, (_, i) =>
  BigInt(ethers.keccak256(ethers.toUtf8Bytes(`GENOCHAIN_MIMC7_BN254_R${i}`))) % R_MOD
);

function parseStrictUint256(val, label = "integer", { min = 0n, max = MAX_UINT256 } = {}) {
  let parsed;
  if (typeof val === "bigint") {
    parsed = val;
  } else if (typeof val === "number") {
    if (!Number.isSafeInteger(val)) {
      throw new Error(`Invalid ${label}: expected safe integer or BigInt (got ${val}).`);
    }
    parsed = BigInt(val);
  } else if (typeof val === "string") {
    const trimmed = val.trim();
    if (!trimmed || !/^(?:0x[0-9a-fA-F]+|\d+)$/.test(trimmed)) {
      throw new Error(`Invalid ${label}: expected non-negative integer string.`);
    }
    parsed = BigInt(trimmed);
  } else {
    throw new Error(`Invalid ${label}: expected non-negative integer, BigInt, or numeric string.`);
  }
  if (parsed < min || parsed > max) {
    throw new Error(`Invalid ${label}: value ${parsed.toString()} outside allowed range [${min.toString()}, ${max.toString()}].`);
  }
  return parsed;
}

function toSafeJsonUint(valBig) {
  return valBig <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(valBig) : valBig.toString();
}

function assertBytes32Hex(val, label = "bytes32") {
  if (typeof val !== "string") {
    throw new Error(`Valid ${label} (0x-prefixed 32-byte hex string) is required.`);
  }
  const trimmed = val.trim();
  if (!/^0x[0-9a-fA-F]{64}$/.test(trimmed)) {
    throw new Error(`Valid ${label} (0x-prefixed 32-byte hex string) is required.`);
  }
  return trimmed;
}

function assertEthAddress(val, label = "address") {
  if (typeof val !== "string" || !ethers.isAddress(val.trim())) {
    throw new Error(`Valid ${label} is required.`);
  }
  return ethers.getAddress(val.trim());
}

function frMod(x) {
  const r = x % R_MOD;
  return r >= 0n ? r : r + R_MOD;
}

function frPow(base, exp) {
  let res = 1n;
  let b = frMod(base);
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % R_MOD;
    b = (b * b) % R_MOD;
    e >>= 1n;
  }
  return res;
}

function frInv(a) {
  const v = frMod(a);
  if (v === 0n) throw new Error("Cannot invert zero in BN254 scalar field Fr.");
  return frPow(v, R_MOD - 2n);
}

function writeUint32LE(buf, offset, val) {
  buf[offset] = val & 0xff;
  buf[offset + 1] = (val >>> 8) & 0xff;
  buf[offset + 2] = (val >>> 16) & 0xff;
  buf[offset + 3] = (val >>> 24) & 0xff;
}

function writeUint64LE(buf, offset, valBig) {
  let v = parseStrictUint256(valBig, "uint64", { min: 0n, max: (1n << 64n) - 1n });
  for (let i = 0; i < 8; i++) {
    buf[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

export function writeBigIntLE(buf, offset, valBig) {
  if (!(buf instanceof Uint8Array) || !Number.isInteger(offset) || offset < 0 || offset + 32 > buf.length) {
    throw new Error("Invalid target buffer or offset for writeBigIntLE (requires >= 32 bytes).");
  }
  let v = parseStrictUint256(valBig, "uint256");
  for (let i = 0; i < 32; i++) {
    buf[offset + i] = Number(v & 0xffn);
    v >>= 8n;
  }
}

export function writeFieldLE(buf, offset, fieldBig) {
  const parsed = parseStrictUint256(fieldBig, "BN254 field element", { min: 0n, max: R_MOD - 1n });
  writeBigIntLE(buf, offset, parsed);
}

/**
 * Derives a non-zero BN254 scalar field element from a donor's private witness secret string.
 * Trims surrounding whitespace consistently with UI & CLI helpers (F41).
 */
export function deriveWitnessSecretField(witnessSecret) {
  if (typeof witnessSecret !== "string" || witnessSecret.trim().length === 0) {
    throw new Error("Non-empty witnessSecret preimage is required to generate a Groth16 proof.");
  }
  const cleanSecret = witnessSecret.trim();
  let s =
    BigInt(ethers.keccak256(ethers.toUtf8Bytes(`GENOCHAIN_SECRET_FIELD_V1:${cleanSecret}`))) % R_MOD;
  if (s === 0n) s = 1n;
  return s;
}

/**
 * Computes pub[1] = keccak256(targetTraitId || donorAddress) % R_MOD, matching GenomicZkVerifier.sol.
 */
export function computeDonorTraitBind(donorAddress, targetTraitId) {
  const normDonor = assertEthAddress(donorAddress, "donorAddress");
  const normTrait = assertBytes32Hex(targetTraitId, "targetTraitId");
  return (
    BigInt(
      ethers.keccak256(
        ethers.solidityPacked(["bytes32", "address"], [normTrait, normDonor])
      )
    ) % R_MOD
  );
}

/**
 * Computes pub[2] = keccak256(targetTraitId || donor || bountyId || verifier || chainId || vkEpoch) % R_MOD,
 * matching GenomicZkVerifier.sol.
 */
export function computeDomainHash(params = {}) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    throw new Error("Valid domain hash parameters object is required.");
  }
  const {
    targetTraitId,
    donorAddress,
    bountyId,
    verifierAddress,
    chainId = 31337,
    vkEpoch = 1,
  } = params;
  const normTrait = assertBytes32Hex(targetTraitId, "targetTraitId");
  const normDonor = assertEthAddress(donorAddress, "donorAddress");
  const normVerifier = assertEthAddress(verifierAddress, "verifierAddress");
  const parsedBountyId = parseStrictUint256(bountyId, "bountyId", { min: 0n });
  const parsedChainId = parseStrictUint256(chainId, "chainId", { min: 1n });
  const parsedVkEpoch = parseStrictUint256(vkEpoch, "vkEpoch", { min: 1n });
  const packed = ethers.solidityPacked(
    ["bytes32", "address", "uint256", "address", "uint256", "uint256"],
    [
      normTrait,
      normDonor,
      parsedBountyId,
      normVerifier,
      parsedChainId,
      parsedVkEpoch,
    ]
  );
  return BigInt(ethers.keccak256(packed)) % R_MOD;
}

/**
 * Evaluates the 91-round BN254 MiMC-7 (x^7) Miyaguchi-Preneel hash over Fr:
 *   x_0 = witnessSecret + donorTraitBind
 *   x_{i+1} = (x_i + witnessSecret + C[i])^7   for i = 0..90
 *   H = x_91 + donorTraitBind + witnessSecret  (mod R_MOD)
 */
export function evalMimc7MiyaguchiPreneel(witnessSecretField, donorTraitBind) {
  const s = parseStrictUint256(witnessSecretField, "witnessSecretField", { min: 1n, max: R_MOD - 1n });
  const d = parseStrictUint256(donorTraitBind, "donorTraitBind", { min: 0n, max: R_MOD - 1n });
  let curX = frMod(s + d);
  for (let i = 0; i < MIMC_ROUNDS; i++) {
    const u = frMod(curX + s + MIMC_ROUND_CONSTANTS[i]);
    const t2 = frMod(u * u);
    const t4 = frMod(t2 * t2);
    const t6 = frMod(t4 * t2);
    curX = frMod(t6 * u);
  }
  return frMod(curX + d + s);
}

/**
 * Canonical zero-knowledge witness commitment (< R_MOD, 32-byte 0x hex):
 *   bytes32(MiMC7_MP_91(deriveWitnessSecretField(witnessSecret), keccak256(targetTraitId || donor) % R_MOD))
 */
export function computeDonorWitnessCommitment(donorAddress, targetTraitId, witnessSecret) {
  const secretField = deriveWitnessSecretField(witnessSecret);
  const donorTraitBind = computeDonorTraitBind(donorAddress, targetTraitId);
  const commitmentFr = evalMimc7MiyaguchiPreneel(secretField, donorTraitBind);
  return ethers.zeroPadValue(ethers.toBeHex(commitmentFr), 32);
}

/**
 * Backward-compatible alias for legacy callers computing domain context hash.
 */
export function computePublicSignalBound(params = {}) {
  return computeDomainHash(params);
}

/**
 * Returns the exact 366 R1CS constraints [A, B, C] matching circuits/genomic_variant_proof.circom.
 * Every linear combination is sorted by strictly ascending wireId, with ZERO unconstrained slack variables.
 */
export function getCircuitR1csConstraints() {
  const constraints = [];
  // Wire indices:
  // 0 = 1
  // 1 = variantCommitment (pub[0])
  // 2 = donorTraitBind    (pub[1])
  // 3 = domainHash        (pub[2])
  // 4 = witnessSecret     (prv[0])
  // 5 = witnessSecretInv  (prv[1])
  // round i (0..89): t2=6+4i, t4=7+4i, t6=8+4i, x_{i+1}=9+4i
  // round 90 (final): t2=366, t4=367, t6=368 (output directly constrained to w1 - w2 - w4)
  // 369 = domainBind

  // Constraint 0: witnessSecret * witnessSecretInv === 1
  constraints.push([
    [[4, 1n]],
    [[5, 1n]],
    [[0, 1n]],
  ]);

  // Constraints 1..364: 91 rounds of BN254 MiMC-7 (x^7) + Miyaguchi-Preneel feedforward on final gate
  const NEG_ONE = R_MOD - 1n;
  for (let i = 0; i < MIMC_ROUNDS; i++) {
    const c = MIMC_ROUND_CONSTANTS[i];
    const base = 6 + 4 * i;
    const t2Wire = base;
    const t4Wire = base + 1;
    const t6Wire = base + 2;

    let uTerms;
    if (i === 0) {
      // u_0 = (w4 + w2) + w4 + c = c*1 + 1*w2 + 2*w4
      uTerms = [
        [0, c],
        [2, 1n],
        [4, 2n],
      ];
    } else {
      const prevXWire = 9 + 4 * (i - 1);
      // u_i = c*1 + 1*w4 + 1*x_i
      uTerms = [
        [0, c],
        [4, 1n],
        [prevXWire, 1n],
      ];
    }

    // t2 === u * u
    constraints.push([uTerms, uTerms, [[t2Wire, 1n]]]);
    // t4 === t2 * t2
    constraints.push([[[t2Wire, 1n]], [[t2Wire, 1n]], [[t4Wire, 1n]]]);
    // t6 === t4 * t2
    constraints.push([[[t4Wire, 1n]], [[t2Wire, 1n]], [[t6Wire, 1n]]]);

    if (i < MIMC_ROUNDS - 1) {
      const nextXWire = base + 3;
      // x_{i+1} === t6 * u
      constraints.push([[[t6Wire, 1n]], uTerms, [[nextXWire, 1n]]]);
    } else {
      // Final Miyaguchi-Preneel constraint (ZERO slack variables):
      // t6_90 * u_90 === variantCommitment(w1) - donorTraitBind(w2) - witnessSecret(w4)
      constraints.push([
        [[t6Wire, 1n]],
        uTerms,
        [
          [1, 1n],
          [2, NEG_ONE],
          [4, NEG_ONE],
        ],
      ]);
    }
  }

  // Constraint 365: domainHash * witnessSecret === domainBind (wire 369)
  constraints.push([
    [[3, 1n]],
    [[4, 1n]],
    [[369, 1n]],
  ]);

  return constraints;
}

/**
 * Evaluates the witness assignment w[0..369], verifies all 366 R1CS constraints locally,
 * and serializes an iden3 v2 `.wtns` binary Uint8Array consumable by snarkjs.groth16.prove.
 */
export function buildGenomicWitnessBinary(params = {}) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    throw new Error("Valid witness parameter object is required.");
  }
  const {
    donorAddress,
    targetTraitId,
    witnessSecret,
    variantCommitment = null,
    bountyId,
    verifierAddress,
    chainId = 31337,
    vkEpoch = 1,
    standalone = false,
  } = params;

  const minBounty = standalone ? 0n : 1n;
  const parsedBountyId = parseStrictUint256(bountyId, "bountyId", { min: minBounty });
  const parsedChainId = parseStrictUint256(chainId, "chainId", { min: 1n });
  const parsedVkEpoch = parseStrictUint256(vkEpoch, "vkEpoch", { min: 1n });
  const normVerifier = assertEthAddress(verifierAddress, "verifierAddress");

  const secretField = deriveWitnessSecretField(witnessSecret);
  const witnessSecretInv = frInv(secretField);
  const donorTraitBind = computeDonorTraitBind(donorAddress, targetTraitId);
  const expectedCommitmentFr = evalMimc7MiyaguchiPreneel(secretField, donorTraitBind);
  const expectedCommitmentHex = ethers.zeroPadValue(ethers.toBeHex(expectedCommitmentFr), 32);

  if (variantCommitment !== null && variantCommitment !== undefined && variantCommitment !== "") {
    if (typeof variantCommitment !== "string" || !/^0x[0-9a-fA-F]{64}$/.test(variantCommitment.trim())) {
      throw new Error("Invalid variantCommitment: expected 32-byte 0x-prefixed hex.");
    }
    const cleanCommitment = variantCommitment.trim();
    if (BigInt(cleanCommitment) >= R_MOD) {
      throw new Error("Invalid variantCommitment: value must be strictly less than BN254 scalar field R_MOD.");
    }
    if (cleanCommitment.toLowerCase() !== expectedCommitmentHex.toLowerCase()) {
      throw new Error("Witness preimage binding failed: witnessSecret does not match variantCommitment.");
    }
  }

  const domainHash = computeDomainHash({
    targetTraitId,
    donorAddress,
    bountyId: parsedBountyId,
    verifierAddress: normVerifier,
    chainId: parsedChainId,
    vkEpoch: parsedVkEpoch,
  });

  const w = new Array(CIRCUIT_WIRES).fill(0n);
  w[0] = 1n;
  w[1] = expectedCommitmentFr;
  w[2] = donorTraitBind;
  w[3] = domainHash;
  w[4] = secretField;
  w[5] = witnessSecretInv;

  let curX = frMod(secretField + donorTraitBind);
  for (let i = 0; i < MIMC_ROUNDS; i++) {
    const u = frMod(curX + secretField + MIMC_ROUND_CONSTANTS[i]);
    const t2 = frMod(u * u);
    const t4 = frMod(t2 * t2);
    const t6 = frMod(t4 * t2);
    const nextX = frMod(t6 * u);
    const base = 6 + 4 * i;
    w[base] = t2;
    w[base + 1] = t4;
    w[base + 2] = t6;
    if (i < MIMC_ROUNDS - 1) {
      w[base + 3] = nextX;
    }
    curX = nextX;
  }
  w[369] = frMod(domainHash * secretField);

  // Strict local R1CS constraint verification before invoking Groth16 prover
  const evalLC = (lc) => {
    let acc = 0n;
    for (const [wire, coeff] of lc) {
      acc = frMod(acc + frMod(coeff * w[wire]));
    }
    return acc;
  };
  const constraints = getCircuitR1csConstraints();
  for (let idx = 0; idx < constraints.length; idx++) {
    const [A, B, C] = constraints[idx];
    if (frMod(evalLC(A) * evalLC(B)) !== evalLC(C)) {
      throw new Error(`R1CS constraint #${idx} unsatisfied during witness generation.`);
    }
  }

  // Serialize iden3 wtns v2 binary format
  const sec1Size = 4 + 32 + 4;
  const sec2Size = CIRCUIT_WIRES * 32;
  const totalSize = 12 + (12 + sec1Size) + (12 + sec2Size);
  const wtns = new Uint8Array(totalSize);
  let off = 0;

  // Header "wtns"
  wtns[0] = 0x77; wtns[1] = 0x74; wtns[2] = 0x6e; wtns[3] = 0x73;
  off = 4;
  writeUint32LE(wtns, off, 2); off += 4;
  writeUint32LE(wtns, off, 2); off += 4;

  // Section 1: Metadata
  writeUint32LE(wtns, off, 1); off += 4;
  writeUint64LE(wtns, off, BigInt(sec1Size)); off += 8;
  writeUint32LE(wtns, off, 32); off += 4;
  writeBigIntLE(wtns, off, R_MOD); off += 32;
  writeUint32LE(wtns, off, CIRCUIT_WIRES); off += 4;

  // Section 2: Witness assignments
  writeUint32LE(wtns, off, 2); off += 4;
  writeUint64LE(wtns, off, BigInt(sec2Size)); off += 8;
  for (let i = 0; i < CIRCUIT_WIRES; i++) {
    writeFieldLE(wtns, off, w[i]);
    off += 32;
  }

  return {
    wtns,
    publicSignals: [expectedCommitmentFr, donorTraitBind, domainHash],
    publicSignal: domainHash,
    variantCommitment: expectedCommitmentHex,
  };
}

/**
 * Converts a snarkjs Groth16 proof object into GenomicZkVerifier.ZkProof (EIP-197 G2 order).
 */
export function formatSnarkjsProofForSolidity(snarkProof) {
  if (
    !snarkProof ||
    typeof snarkProof !== "object" ||
    !Array.isArray(snarkProof.pi_a) || snarkProof.pi_a.length < 2 ||
    !Array.isArray(snarkProof.pi_b) || snarkProof.pi_b.length < 2 ||
    !Array.isArray(snarkProof.pi_b[0]) || snarkProof.pi_b[0].length < 2 ||
    !Array.isArray(snarkProof.pi_b[1]) || snarkProof.pi_b[1].length < 2 ||
    !Array.isArray(snarkProof.pi_c) || snarkProof.pi_c.length < 2
  ) {
    throw new Error("Invalid snarkjs Groth16 proof payload.");
  }
  const toCoord = (v, label) => parseStrictUint256(v, label, { min: 0n, max: BN254_P_MOD - 1n }).toString();
  return {
    a: [toCoord(snarkProof.pi_a[0], "pi_a[0]"), toCoord(snarkProof.pi_a[1], "pi_a[1]")],
    // snarkjs outputs G2 as [[x_re, x_im], [y_re, y_im]]; EIP-197 expects [[x_im, x_re], [y_im, y_re]]
    b: [
      [toCoord(snarkProof.pi_b[0][1], "pi_b[0][1]"), toCoord(snarkProof.pi_b[0][0], "pi_b[0][0]")],
      [toCoord(snarkProof.pi_b[1][1], "pi_b[1][1]"), toCoord(snarkProof.pi_b[1][0], "pi_b[1][0]")],
    ],
    c: [toCoord(snarkProof.pi_c[0], "pi_c[0]"), toCoord(snarkProof.pi_c[1], "pi_c[1]")],
  };
}

/**
 * Converts 3-public-input snarkjs verification_key.json into GenomicZkVerifier.setupVerificationKeyV2 arguments.
 */
export function formatVerificationKeyForSolidity(vk) {
  if (
    !vk ||
    typeof vk !== "object" ||
    !Array.isArray(vk.vk_alpha_1) || vk.vk_alpha_1.length < 2 ||
    !Array.isArray(vk.vk_beta_2) || vk.vk_beta_2.length < 2 ||
    !Array.isArray(vk.vk_gamma_2) || vk.vk_gamma_2.length < 2 ||
    !Array.isArray(vk.vk_delta_2) || vk.vk_delta_2.length < 2 ||
    !Array.isArray(vk.IC) ||
    vk.IC.length < 4
  ) {
    throw new Error("Invalid 3-public-input snarkjs verification_key.json structure (expected IC.length >= 4).");
  }
  const fpCoord = (v, label) => parseStrictUint256(v, label, { min: 0n, max: BN254_P_MOD - 1n });
  const g1 = (pt, label) => {
    if (!Array.isArray(pt) || pt.length < 2) throw new Error(`Invalid G1 point ${label} in verification key.`);
    return [fpCoord(pt[0], `${label}[0]`), fpCoord(pt[1], `${label}[1]`)];
  };
  const g2Eip197 = (pt, label) => {
    if (!Array.isArray(pt) || pt.length < 2 || !Array.isArray(pt[0]) || pt[0].length < 2 || !Array.isArray(pt[1]) || pt[1].length < 2) {
      throw new Error(`Invalid G2 point ${label} in verification key.`);
    }
    return [
      [fpCoord(pt[0][1], `${label}[0][1]`), fpCoord(pt[0][0], `${label}[0][0]`)],
      [fpCoord(pt[1][1], `${label}[1][1]`), fpCoord(pt[1][0], `${label}[1][0]`)],
    ];
  };
  return {
    alpha: g1(vk.vk_alpha_1, "vk_alpha_1"),
    beta: g2Eip197(vk.vk_beta_2, "vk_beta_2"),
    gamma: g2Eip197(vk.vk_gamma_2, "vk_gamma_2"),
    delta: g2Eip197(vk.vk_delta_2, "vk_delta_2"),
    ic0: g1(vk.IC[0], "IC[0]"),
    ic1: g1(vk.IC[1], "IC[1]"),
    ic2: g1(vk.IC[2], "IC[2]"),
    ic3: g1(vk.IC[3], "IC[3]"),
  };
}

/**
 * Compute the canonical 32-byte keccak256 digest of a 3-public-input snarkjs verification_key.json
 * matching GenomicZkVerifier.verificationKeyHash() on-chain (ZK-04).
 */
export function computeVerificationKeyHash(vk) {
  const f = formatVerificationKeyForSolidity(vk);
  const words = [
    f.alpha[0],
    f.alpha[1],
    f.beta[0][0],
    f.beta[0][1],
    f.beta[1][0],
    f.beta[1][1],
    f.gamma[0][0],
    f.gamma[0][1],
    f.gamma[1][0],
    f.gamma[1][1],
    f.delta[0][0],
    f.delta[0][1],
    f.delta[1][0],
    f.delta[1][1],
    f.ic0[0],
    f.ic0[1],
    f.ic1[0],
    f.ic1[1],
    f.ic2[0],
    f.ic2[1],
    f.ic3[0],
    f.ic3[1],
  ];
  return ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(Array(22).fill("uint256"), words));
}

/**
 * Cleanly terminates any cached ffjavascript BN254 worker pool on globalThis.curve_bn128
 * so Node.js test runners and CLI scripts exit immediately without hanging.
 */
export async function terminateGroth16Prover() {
  if (typeof globalThis !== "undefined" && globalThis.curve_bn128) {
    try {
      await globalThis.curve_bn128.terminate?.();
    } catch {}
    try {
      delete globalThis.curve_bn128;
    } catch {}
  }
}

/**
 * Generates an authentic BN254 Groth16 proof via snarkjs using ONLY the public .zkey proving key
 * (public proving key only; no setup scalars persisted on disk) — runs identically in browser
 * (vite dev & vite preview) and Node.js.
 */
export async function generateGroth16ProofWithZkey(params = {}) {
  if (!params || typeof params !== "object" || Array.isArray(params)) {
    throw new Error("Valid proof generation options object is required.");
  }
  const {
    snarkjs,
    zkeySource,
    donorAddress,
    targetTraitId,
    witnessSecret,
    variantCommitment = null,
    bountyId,
    verifierAddress,
    chainId = 31337,
    vkEpoch = 1,
    standalone = false,
  } = params;
  if (!snarkjs?.groth16?.prove) {
    throw new Error("snarkjs.groth16.prove is required to generate a Groth16 proof.");
  }
  const parsedBountyId = parseStrictUint256(bountyId, "bountyId", { min: standalone ? 0n : 1n });
  const parsedVkEpoch = parseStrictUint256(vkEpoch, "vkEpoch", { min: 1n });
  const parsedChainId = parseStrictUint256(chainId, "chainId", { min: 1n });
  const { wtns, publicSignal, variantCommitment: boundCommitment } = buildGenomicWitnessBinary({
    donorAddress,
    targetTraitId,
    witnessSecret,
    variantCommitment,
    bountyId: parsedBountyId,
    verifierAddress,
    chainId: parsedChainId,
    vkEpoch: parsedVkEpoch,
    standalone,
  });

  // Use singleThread mode so proving runs cleanly without COOP/COEP SharedArrayBuffer requirements
  // in vite preview browsers and never leaks background worker threads in Node.js.
  // Scrub private witness bytes in finally so secret preimage material never lingers on the JS heap.
  let snarkProof;
  let publicSignals;
  try {
    ({ proof: snarkProof, publicSignals } = await snarkjs.groth16.prove(
      zkeySource,
      wtns,
      undefined,
      { singleThread: true }
    ));
  } finally {
    if (wtns && typeof wtns.fill === "function") {
      wtns.fill(0);
    }
  }
  const solProof = formatSnarkjsProofForSolidity(snarkProof);

  return {
    proof: solProof,
    snarkjsProof: snarkProof,
    publicSignals,
    variantCommitment: boundCommitment,
    publicSignal: publicSignal.toString(),
    bountyId: toSafeJsonUint(parsedBountyId),
    vkEpoch: toSafeJsonUint(parsedVkEpoch),
    protocol: "groth16",
    curve: "bn128",
  };
}

/**
 * Parses an external Groth16 proof JSON payload (either Solidity-formatted { a, b, c }
 * or raw snarkjs { pi_a, pi_b, pi_c } output) into canonical EIP-197 G2 coordinate order.
 */
export function parseExternalGroth16Proof(explicitProofInput) {
  let rawObj = explicitProofInput;
  if (typeof explicitProofInput === "string") {
    try {
      rawObj = JSON.parse(explicitProofInput.trim());
    } catch {
      throw new Error("Invalid External Groth16 Proof JSON: malformed JSON syntax.");
    }
  }
  if (!rawObj || typeof rawObj !== "object" || Array.isArray(rawObj)) {
    throw new Error("Invalid External Groth16 Proof JSON: expected JSON object.");
  }
  const p = rawObj.proof && typeof rawObj.proof === "object" && !Array.isArray(rawObj.proof) ? rawObj.proof : rawObj;
  const isRawSnarkjs = !p.b && Boolean(p.pi_b);
  const a = p.a || p.pi_a;
  const b = p.b || p.pi_b;
  const c = p.c || p.pi_c;
  if (
    !Array.isArray(a) || a.length < 2 ||
    !Array.isArray(b) || b.length < 2 || !Array.isArray(b[0]) || b[0].length < 2 || !Array.isArray(b[1]) || b[1].length < 2 ||
    !Array.isArray(c) || c.length < 2
  ) {
    throw new Error("Invalid Groth16 proof structure: expected { proof: { a: [2], b: [[2],[2]], c: [2] } }.");
  }
  const toCoord = (v, label) => parseStrictUint256(v, label, { min: 0n, max: BN254_P_MOD - 1n }).toString();
  // snarkjs outputs G2 as [[x_re, x_im], [y_re, y_im]]; EIP-197 expects [[x_im, x_re], [y_im, y_re]]
  const normalizedB = isRawSnarkjs
    ? [
        [toCoord(b[0][1], "b[0][1]"), toCoord(b[0][0], "b[0][0]")],
        [toCoord(b[1][1], "b[1][1]"), toCoord(b[1][0], "b[1][0]")],
      ]
    : [
        [toCoord(b[0][0], "b[0][0]"), toCoord(b[0][1], "b[0][1]")],
        [toCoord(b[1][0], "b[1][0]"), toCoord(b[1][1], "b[1][1]")],
      ];
  let parsedCommitment = null;
  if (rawObj.variantCommitment !== undefined && rawObj.variantCommitment !== null && rawObj.variantCommitment !== "") {
    if (typeof rawObj.variantCommitment !== "string") {
      throw new Error("Invalid External Groth16 Proof JSON: variantCommitment must be a 32-byte 0x-prefixed hex string.");
    }
    const rawComm = rawObj.variantCommitment.trim();
    if (!/^0x[0-9a-fA-F]{64}$/.test(rawComm) || /^0x0{64}$/.test(rawComm) || BigInt(rawComm) >= R_MOD) {
      throw new Error("Invalid External Groth16 Proof JSON: variantCommitment must be non-zero 32-byte hex strictly less than R_MOD.");
    }
    parsedCommitment = rawComm;
  } else if (Array.isArray(rawObj.publicSignals) && rawObj.publicSignals.length >= 1) {
    const rawPub0 = rawObj.publicSignals[0];
    if (rawPub0 !== "" && rawPub0 !== null && rawPub0 !== undefined) {
      const pub0 = parseStrictUint256(rawPub0, "publicSignals[0]", { min: 1n, max: R_MOD - 1n });
      parsedCommitment = `0x${pub0.toString(16).padStart(64, "0")}`;
    }
  }
  const parseOptionalUint = (val, label, minVal = 0n) => {
    if (val === undefined || val === null || val === "") return null;
    return toSafeJsonUint(parseStrictUint256(val, label, { min: minVal }));
  };
  const parseOptionalNonEmptyString = (val, label) => {
    if (val === undefined || val === null) return null;
    if (typeof val !== "string") {
      throw new TypeError(`Invalid External Groth16 Proof JSON: ${label} must be a string when provided.`);
    }
    const trimmed = val.trim();
    return trimmed.length > 0 ? trimmed : null;
  };
  return {
    proof: {
      a: [toCoord(a[0], "a[0]"), toCoord(a[1], "a[1]")],
      b: normalizedB,
      c: [toCoord(c[0], "c[0]"), toCoord(c[1], "c[1]")],
    },
    variantCommitment: parsedCommitment,
    bountyId: parseOptionalUint(rawObj.bountyId, "bountyId", 0n),
    vkEpoch: parseOptionalUint(rawObj.vkEpoch, "vkEpoch", 1n),
    donorAddress: parseOptionalNonEmptyString(rawObj.donorAddress, "donorAddress"),
    targetTraitId: parseOptionalNonEmptyString(rawObj.targetTraitId, "targetTraitId"),
  };
}
