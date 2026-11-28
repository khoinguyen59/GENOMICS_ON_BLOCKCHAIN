#!/usr/bin/env node
/**
 * @file zk_prover_cli.mjs
 * @description Offline BN254 Groth16 Witness-Preimage Prover CLI for GenoChain Donors.
 *              Uses real snarkjs Groth16 proving against the compiled 366-constraint MiMC-7 R1CS
 *              proving key (frontend/public/zk/genomic_variant.zkey). Note: biological veracity
 *              derives from off-chain certified sequencing-lab ECDSA attestations, not raw DNA
 *              parsing inside the circuit; production deployments require an external MPC ceremony VK.
 *
 * Usage:
 *   node scripts/demo/zk_prover_cli.mjs --bounty 1 --donor 0x... --trait ALDH2_rs671 --secret-file ./witness.secret
 */
import fs from "node:fs";
import path from "node:path";
import { ethers } from "ethers";
import {
  DEFAULT_ZKEY_PATH,
  DEFAULT_VK_PATH,
  computeDonorWitnessCommitment,
  generateAuthenticGroth16Proof,
} from "./zk_ceremony_helper.mjs";

function printUsage() {
  console.error(
    [
      "Usage: node scripts/demo/zk_prover_cli.mjs --donor <0xAddress> (--secret-file <path> | --secret-stdin | GENOCHAIN_WITNESS_SECRET) [options]",
      "",
      "Required:",
      "  --donor <address>        Donor Ethereum wallet address",
      "  --secret-file <path>     Read private witness secret preimage from file (recommended; avoids ps/argv leak)",
      "  --secret-stdin           Read private witness secret preimage from stdin",
      "  GENOCHAIN_WITNESS_SECRET Environment variable carrying private witness secret preimage",
      "  --secret <string>        [DEPRECATED] Inline CLI secret (leaks in process argv; avoid on shared hosts)",
      "",
      "Options:",
      "  --bounty <id>            Target ZK bounty ID (uint256 BigInt; default: 1)",
      "  --trait <nameOrHash>     Trait identifier string or bytes32 hex (default: ALDH2_rs671)",
      "  --commitment <0xHash>    Optional expected variantCommitment (must match witness preimage)",
      "  --verifier <0xAddress>   Optional GenomicZkVerifier address override",
      "  --rpc-url <url>          Optional EVM RPC URL to dynamically query verifier.vkEpoch() and chainId",
      "  --chain-id <number>      Chain ID override (uint256 BigInt; auto-queried from --rpc-url if provided)",
      "  --vk-epoch <number>      Verification key epoch override (uint256 BigInt; auto-queried from --rpc-url if provided; fallback 1 with warning)",
      "  --zkey <path>            Path to Groth16 .zkey proving key (default: frontend/public/zk/genomic_variant.zkey)",
      "  --vk <path>              Path to verification_key.json for local self-check",
      "  --out <path>             Optional output file path to write proof JSON",
    ].join("\n")
  );
}

function parsePositiveBigIntArg(rawVal, flagName, { min = 1n } = {}) {
  const trimmed = String(rawVal ?? "").trim();
  if (!/^(?:0x[0-9a-fA-F]+|\d+)$/.test(trimmed)) {
    console.error(`[ERROR] Invalid ${flagName}='${rawVal}': expected non-negative integer.`);
    process.exit(1);
  }
  const parsed = BigInt(trimmed);
  if (parsed < min) {
    console.error(`[ERROR] Invalid ${flagName}=${parsed.toString()}: must be >= ${min.toString()}.`);
    process.exit(1);
  }
  return parsed;
}

const args = process.argv.slice(2);
if (args.includes("--help") || args.includes("-h")) {
  printUsage();
  process.exit(0);
}

const getArg = (flag, fallback = null) => {
  const idx = args.indexOf(flag);
  return idx >= 0 && args[idx + 1] !== undefined ? args[idx + 1] : fallback;
};

const donorAddress = getArg("--donor");
const secretFilePath = getArg("--secret-file", null);
const readSecretFromStdin = args.includes("--secret-stdin");
const inlineSecret = getArg("--secret", null);
let rawSecret = "";

if (secretFilePath) {
  const absSecretPath = path.resolve(secretFilePath);
  if (!fs.existsSync(absSecretPath)) {
    console.error(`[ERROR] --secret-file not found: ${absSecretPath}`);
    process.exit(1);
  }
  rawSecret = fs.readFileSync(absSecretPath, "utf8");
} else if (readSecretFromStdin) {
  rawSecret = fs.readFileSync(0, "utf8");
} else if (typeof process.env.GENOCHAIN_WITNESS_SECRET === "string" && process.env.GENOCHAIN_WITNESS_SECRET.trim().length > 0) {
  rawSecret = process.env.GENOCHAIN_WITNESS_SECRET;
} else if (inlineSecret !== null) {
  console.error(
    "[WARN] Passing --secret via CLI argv exposes secrets in process lists; prefer --secret-file, --secret-stdin, or GENOCHAIN_WITNESS_SECRET."
  );
  rawSecret = inlineSecret;
}

const witnessSecret = String(rawSecret || "").trim();
if (!donorAddress || !witnessSecret) {
  printUsage();
  process.exit(1);
}

const addrPath = path.resolve("frontend/src/contracts/contractAddresses.json");
const deployed = fs.existsSync(addrPath) ? JSON.parse(fs.readFileSync(addrPath, "utf8")) : {};

const zkeyPath = path.resolve(getArg("--zkey", DEFAULT_ZKEY_PATH));
const vkPath = path.resolve(getArg("--vk", DEFAULT_VK_PATH));
const bountyId = parsePositiveBigIntArg(getArg("--bounty", "1"), "--bounty", { min: 1n });
const traitRaw = getArg("--trait", "ALDH2_rs671");
const targetTraitId =
  /^0x[0-9a-fA-F]{64}$/.test(traitRaw) ? traitRaw : ethers.id(traitRaw);
const verifierAddress = getArg("--verifier", deployed.GenomicZkVerifier);
if (!verifierAddress || !ethers.isAddress(verifierAddress)) {
  console.error("[ERROR] Missing valid --verifier address and frontend/src/contracts/contractAddresses.json.");
  process.exit(1);
}
const rpcUrl = getArg("--rpc-url", null);
const explicitChainId = getArg("--chain-id", null);
const explicitVkEpoch = getArg("--vk-epoch", null);

let chainId =
  explicitChainId !== null
    ? parsePositiveBigIntArg(explicitChainId, "--chain-id", { min: 1n })
    : parsePositiveBigIntArg(deployed.chainId || 31337, "contractAddresses.chainId", { min: 1n });
let vkEpoch =
  explicitVkEpoch !== null
    ? parsePositiveBigIntArg(explicitVkEpoch, "--vk-epoch", { min: 1n })
    : null;

if (rpcUrl) {
  const provider = new ethers.JsonRpcProvider(rpcUrl);
  if (explicitChainId === null) {
    const net = await provider.getNetwork();
    chainId = BigInt(net.chainId);
  }
  if (vkEpoch === null) {
    const verifier = new ethers.Contract(
      verifierAddress,
      ["function vkEpoch() view returns (uint256)"],
      provider
    );
    const liveEpoch = BigInt(await verifier.vkEpoch());
    if (liveEpoch <= 0n) {
      console.error(`[ERROR] Live verifier at ${verifierAddress} returned invalid vkEpoch=${liveEpoch.toString()}.`);
      process.exit(1);
    }
    vkEpoch = liveEpoch;
  }
} else if (vkEpoch === null) {
  vkEpoch = 1n;
  console.error(
    "[WARN] Neither --vk-epoch nor --rpc-url provided; defaulting vkEpoch=1 offline (pass --rpc-url to read live verifier.vkEpoch())."
  );
}
const explicitCommitment = getArg("--commitment", null);

const variantCommitment =
  explicitCommitment ||
  computeDonorWitnessCommitment(donorAddress, targetTraitId, witnessSecret);

const result = await generateAuthenticGroth16Proof({
  zkeyPath,
  vkPath,
  donorAddress,
  targetTraitId,
  variantCommitment,
  witnessSecret,
  bountyId,
  verifierAddress,
  chainId,
  vkEpoch,
});

const safeJsonUint = (v) => (v <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(v) : v.toString());
const outputPayload = {
  ...result,
  targetTraitId,
  donorAddress,
  verifierAddress,
  chainId: safeJsonUint(chainId),
};

const jsonStr = JSON.stringify(outputPayload, null, 2);
const outPath = getArg("--out", null);
if (outPath) {
  const absOut = path.resolve(outPath);
  fs.mkdirSync(path.dirname(absOut), { recursive: true });
  fs.writeFileSync(absOut, jsonStr + "\n", "utf8");
}

console.log(jsonStr);
process.exit(0);