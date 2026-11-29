#!/usr/bin/env node
/**
 * @file sync_ceremony_artifacts.mjs
 * @description ZK-04: Atomic, parity-checked synchronization tool for audited multi-party Groth16
 *              ceremony artifacts into `frontend/public/zk/{genomic_variant.zkey,verification_key.json}`
 *              and `crypto/zk/groth16_prover.js` (`EXPECTED_ZKEY_SHA256`, `EXPECTED_VK_HASH`)
 *              while preserving immutable `KNOWN_DEV_LOCAL_VK_HASH`.
 *
 * Usage:
 *   node scripts/zk/sync_ceremony_artifacts.mjs \
 *     --zkey <path/to/ceremony.zkey> \
 *     --vk <path/to/ceremony_verification_key.json> \
 *     [--target-dir frontend/public/zk] \
 *     [--prover-file crypto/zk/groth16_prover.js] \
 *     [--update-prover 1|0] \
 *     [--dry-run]
 */
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath } from "node:url";
import * as snarkjs from "snarkjs";
import { ethers } from "ethers";
import {
  R_MOD,
  computeVerificationKeyHash,
  generateGroth16ProofWithZkey,
  terminateGroth16Prover,
} from "../../crypto/zk/groth16_prover.js";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");

function atomicWriteFileSync(destPath, content) {
  const dir = path.dirname(destPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpName = `.${path.basename(destPath)}.tmp.${process.pid}.${crypto.randomBytes(6).toString("hex")}`;
  const tmpPath = path.join(dir, tmpName);
  try {
    fs.writeFileSync(tmpPath, content);
    fs.renameSync(tmpPath, destPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
    throw err;
  }
}

function parseCliArgs(argv) {
  const out = {
    zkey: "",
    vk: "",
    targetDir: path.join(REPO_ROOT, "frontend/public/zk"),
    proverFile: path.join(REPO_ROOT, "crypto/zk/groth16_prover.js"),
    updateProver: true,
    dryRun: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === "--zkey") out.zkey = argv[++i] || "";
    else if (a === "--vk") out.vk = argv[++i] || "";
    else if (a === "--target-dir") out.targetDir = path.resolve(argv[++i] || "");
    else if (a === "--prover-file") out.proverFile = path.resolve(argv[++i] || "");
    else if (a === "--update-prover") {
      const val = String(argv[++i] || "").trim().toLowerCase();
      out.updateProver = val !== "0" && val !== "false" && val !== "no";
    } else if (a === "--dry-run") {
      out.dryRun = true;
    } else {
      throw new Error(`Unknown CLI argument: ${a}`);
    }
  }
  return out;
}

export async function syncCeremonyArtifacts({
  zkeyPath,
  vkPath,
  targetDir = path.join(REPO_ROOT, "frontend/public/zk"),
  proverFile = path.join(REPO_ROOT, "crypto/zk/groth16_prover.js"),
  updateProver = true,
  dryRun = false,
} = {}) {
  const absZkey = path.resolve(String(zkeyPath || "").trim());
  const absVk = path.resolve(String(vkPath || "").trim());
  if (!zkeyPath || !fs.existsSync(absZkey)) {
    throw new Error(`Missing source .zkey file: ${absZkey}`);
  }
  if (!vkPath || !fs.existsSync(absVk)) {
    throw new Error(`Missing source verification_key.json file: ${absVk}`);
  }

  const zkeyBytes = fs.readFileSync(absZkey);
  if (zkeyBytes.length === 0) {
    throw new Error(`Source .zkey file is empty: ${absZkey}`);
  }
  const vkRawText = fs.readFileSync(absVk, "utf8");
  const diskVk = JSON.parse(vkRawText);

  // 1. Export VK directly from source .zkey and verify exact cryptographic & structural parity
  const exportedVk = await snarkjs.zKey.exportVerificationKey(absZkey);
  if (exportedVk.protocol !== "groth16" || exportedVk.curve !== "bn128") {
    throw new Error(`Unexpected VK protocol/curve: ${exportedVk.protocol}/${exportedVk.curve}`);
  }
  if (Number(exportedVk.nPublic) !== 3 || !Array.isArray(exportedVk.IC) || exportedVk.IC.length !== 4) {
    throw new Error(`Expected 3-public-input Groth16 VK (IC.length === 4), got nPublic=${exportedVk.nPublic}, IC=${exportedVk.IC?.length}`);
  }
  const exportedVkHash = computeVerificationKeyHash(exportedVk).toLowerCase();
  const diskVkHash = computeVerificationKeyHash(diskVk).toLowerCase();
  const sameCoordShape =
    diskVk?.protocol === exportedVk.protocol &&
    diskVk?.curve === exportedVk.curve &&
    Number(diskVk?.nPublic) === Number(exportedVk.nPublic) &&
    Array.isArray(diskVk?.IC) &&
    diskVk.IC.length === exportedVk.IC.length &&
    JSON.stringify(diskVk.vk_alpha_1) === JSON.stringify(exportedVk.vk_alpha_1) &&
    JSON.stringify(diskVk.vk_beta_2) === JSON.stringify(exportedVk.vk_beta_2) &&
    JSON.stringify(diskVk.vk_gamma_2) === JSON.stringify(exportedVk.vk_gamma_2) &&
    JSON.stringify(diskVk.vk_delta_2) === JSON.stringify(exportedVk.vk_delta_2) &&
    JSON.stringify(diskVk.IC) === JSON.stringify(exportedVk.IC);
  if (!sameCoordShape || exportedVkHash !== diskVkHash) {
    throw new Error("Source verification_key.json does NOT match snarkjs.zKey.exportVerificationKey(source .zkey).");
  }

  const zkeySha256 = ethers.sha256(zkeyBytes).toLowerCase();
  const vkHash = exportedVkHash;

  // 2. Prove + verify + tamper-reject against source artifacts BEFORE touching destination files
  try {
    const proofRes = await generateGroth16ProofWithZkey({
      snarkjs,
      zkeySource: absZkey,
      donorAddress: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
      targetTraitId: ethers.id("ALDH2_rs671"),
      witnessSecret: "GENOCHAIN_CEREMONY_SYNC_CHECK_V1",
      bountyId: 1,
      verifierAddress: "0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9",
      chainId: 31337,
      vkEpoch: 1,
    });
    const ok = await snarkjs.groth16.verify(diskVk, proofRes.publicSignals, proofRes.snarkjsProof);
    if (!ok) {
      throw new Error("Live Groth16 verification failed for supplied ceremony artifacts.");
    }
    const tampered = [...proofRes.publicSignals];
    tampered[0] = ((BigInt(tampered[0]) + 1n) % R_MOD).toString();
    const badOk = await snarkjs.groth16.verify(diskVk, tampered, proofRes.snarkjsProof);
    if (badOk) {
      throw new Error("Tampered Groth16 public signal was unexpectedly accepted.");
    }
  } finally {
    await terminateGroth16Prover();
  }

  const destZkey = path.join(path.resolve(targetDir), "genomic_variant.zkey");
  const destVk = path.join(path.resolve(targetDir), "verification_key.json");

  if (!dryRun) {
    // 3. Atomic writes via temp-file + rename to canonical frontend/public/zk targets
    atomicWriteFileSync(destZkey, zkeyBytes);
    atomicWriteFileSync(destVk, JSON.stringify(exportedVk, null, 2) + "\n");

    // 4. Optional atomic update of EXPECTED_ZKEY_SHA256 & EXPECTED_VK_HASH (NEVER touching KNOWN_DEV_LOCAL_VK_HASH!)
    if (updateProver && proverFile && fs.existsSync(proverFile)) {
      const origProver = fs.readFileSync(proverFile, "utf8");
      const reZkey = /(export\s+const\s+EXPECTED_ZKEY_SHA256\s*=\s*")0x[0-9a-fA-F]{64}(";)/;
      const reVk = /(export\s+const\s+EXPECTED_VK_HASH\s*=\s*")0x[0-9a-fA-F]{64}(";)/;
      if (!reZkey.test(origProver) || !reVk.test(origProver)) {
        throw new Error(`Unable to locate EXPECTED_ZKEY_SHA256 / EXPECTED_VK_HASH constants in ${proverFile}`);
      }
      const nextProver = origProver
        .replace(reZkey, `$1${zkeySha256}$2`)
        .replace(reVk, `$1${vkHash}$2`);
      if (nextProver !== origProver) {
        atomicWriteFileSync(proverFile, nextProver);
      }
    }
  }

  return {
    destZkey,
    destVk,
    zkeySha256,
    vkHash,
    zkeyBytesLength: zkeyBytes.length,
    dryRun,
  };
}

const isDirectCli =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));

if (isDirectCli) {
  const args = parseCliArgs(process.argv.slice(2));
  syncCeremonyArtifacts({
    zkeyPath: args.zkey,
    vkPath: args.vk,
    targetDir: args.targetDir,
    proverFile: args.proverFile,
    updateProver: args.updateProver,
    dryRun: args.dryRun,
  })
    .then((res) => {
      console.log(
        `[PASS] Synced Groth16 ceremony artifacts atomically (dryRun=${res.dryRun}):\n` +
          `  - zkey       : ${res.destZkey} (${res.zkeyBytesLength} B, SHA-256=${res.zkeySha256})\n` +
          `  - vk         : ${res.destVk} (VK_HASH=${res.vkHash})`
      );
      process.exit(0);
    })
    .catch((err) => {
      console.error("[FAIL] sync_ceremony_artifacts:", err?.message || err);
      process.exit(1);
    });
}
