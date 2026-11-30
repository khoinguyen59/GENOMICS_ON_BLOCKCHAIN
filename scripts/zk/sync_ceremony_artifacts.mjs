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
import { fileURLToPath, pathToFileURL } from "node:url";
import * as snarkjs from "snarkjs";
import { ethers } from "ethers";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
export const DEFAULT_CEREMONY_SYNC_STATE_DIR = path.join(REPO_ROOT, ".local", "ceremony_sync_state");

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

export async function acquireCeremonySyncLock(
  stateDir = DEFAULT_CEREMONY_SYNC_STATE_DIR,
  { role = "zk-sync", timeoutMs = 30000, pollMs = 40, staleMs = 120000 } = {}
) {
  const absStateDir = path.resolve(stateDir);
  fs.mkdirSync(absStateDir, { recursive: true });
  const lockPath = path.join(absStateDir, "sync.lock");
  const token = crypto.randomBytes(12).toString("hex");
  const deadline = Date.now() + Math.max(0, Number(timeoutMs) || 0);

  while (true) {
    try {
      const fd = fs.openSync(lockPath, "wx");
      try {
        const payload = JSON.stringify({
          pid: process.pid,
          role,
          token,
          acquiredAt: new Date().toISOString(),
        });
        fs.writeFileSync(fd, payload, "utf8");
      } finally {
        fs.closeSync(fd);
      }
      let released = false;
      const release = () => {
        if (released) return;
        released = true;
        try {
          if (fs.existsSync(lockPath)) {
            const raw = fs.readFileSync(lockPath, "utf8");
            let own = true;
            try {
              const parsed = JSON.parse(raw);
              if (parsed && parsed.token && parsed.token !== token) own = false;
            } catch {}
            if (own) fs.unlinkSync(lockPath);
          }
        } catch {}
      };
      return { lockPath, stateDir: absStateDir, token, release };
    } catch (err) {
      if (err?.code !== "EEXIST") throw err;
      try {
        const stat = fs.statSync(lockPath);
        const ageMs = Date.now() - stat.mtimeMs;
        let stale = ageMs > staleMs;
        try {
          const parsed = JSON.parse(fs.readFileSync(lockPath, "utf8"));
          if (Number.isInteger(parsed?.pid) && parsed.pid > 0 && parsed.pid !== process.pid && !isPidAlive(parsed.pid) && ageMs > 1000) {
            stale = true;
          }
        } catch {}
        if (stale) {
          try {
            fs.unlinkSync(lockPath);
            continue;
          } catch {}
        }
      } catch {}
      if (Date.now() >= deadline) {
        throw new Error(`Timed out waiting for ceremony sync lock: ${lockPath}`);
      }
      await new Promise((r) => setTimeout(r, pollMs));
    }
  }
}

function sha256HexFile(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return null;
  const st = fs.statSync(filePath);
  if (!st.isFile()) return null;
  return `0x${crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex")}`.toLowerCase();
}

function writeFileFsyncSync(filePath, content) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  const fd = fs.openSync(filePath, "w");
  try {
    fs.writeFileSync(fd, content);
    fs.fsyncSync(fd);
  } finally {
    fs.closeSync(fd);
  }
}

function writeJsonInsideStateDirSync(destPath, obj) {
  const dir = path.dirname(destPath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(dir, `.${path.basename(destPath)}.tmp.${process.pid}.${crypto.randomBytes(6).toString("hex")}`);
  try {
    writeFileFsyncSync(tmpPath, JSON.stringify(obj, null, 2));
    fs.renameSync(tmpPath, destPath);
  } catch (err) {
    try {
      if (fs.existsSync(tmpPath)) fs.unlinkSync(tmpPath);
    } catch {}
    throw err;
  }
}

function moveStagedFileToTarget(stagedPath, targetPath) {
  fs.mkdirSync(path.dirname(targetPath), { recursive: true });
  try {
    fs.renameSync(stagedPath, targetPath);
  } catch (err) {
    if (err?.code === "EXDEV") {
      fs.copyFileSync(stagedPath, targetPath);
      fs.unlinkSync(stagedPath);
    } else {
      throw err;
    }
  }
}

function cleanupRecoveryDirs(absStateDir, journal) {
  for (const key of ["stagingDir", "backupDir"]) {
    const rawDir = journal?.[key];
    if (rawDir) {
      const absDir = path.resolve(String(rawDir));
      if (absDir.startsWith(absStateDir + path.sep) && fs.existsSync(absDir)) {
        fs.rmSync(absDir, { recursive: true, force: true });
      }
    }
  }
}

export function checkAndRecoverCeremonyJournal(
  stateDir = DEFAULT_CEREMONY_SYNC_STATE_DIR,
  { allowClearUnbacked = false } = {}
) {
  const absStateDir = path.resolve(stateDir);
  const journalPath = path.join(absStateDir, "journal.json");
  if (!fs.existsSync(journalPath)) {
    return { recovered: false, journalPath };
  }
  let journal;
  try {
    journal = JSON.parse(fs.readFileSync(journalPath, "utf8"));
  } catch (parseErr) {
    if (allowClearUnbacked) {
      fs.unlinkSync(journalPath);
      return { recovered: true, mode: "cleared_corrupt", journalPath };
    }
    throw new Error(`Corrupted unfinished ceremony sync journal detected at ${journalPath}: ${parseErr?.message || parseErr}`);
  }
  const entries = Array.isArray(journal?.entries) ? journal.entries : [];
  if (entries.length === 0) {
    if (allowClearUnbacked) {
      fs.unlinkSync(journalPath);
      return { recovered: true, mode: "cleared_unbacked", journalPath };
    }
    throw new Error(`Unfinished ceremony sync journal detected at ${journalPath} without recoverable backups.`);
  }

  // Checksum-based roll-forward vs roll-back decision
  const hasAllTargetChecksums = entries.every(
    (e) => typeof e?.targetSha256 === "string" && e.targetSha256.startsWith("0x")
  );
  if (hasAllTargetChecksums) {
    const inspected = entries.map((entry) => {
      const targetPath = path.resolve(String(entry?.targetPath || ""));
      const stagedPath = entry?.stagedPath ? path.resolve(String(entry.stagedPath)) : "";
      const diskSha = targetPath ? sha256HexFile(targetPath) : null;
      const stagedSha =
        stagedPath && stagedPath.startsWith(absStateDir + path.sep) ? sha256HexFile(stagedPath) : null;
      return {
        entry,
        targetPath,
        stagedPath,
        alreadyAtTarget: Boolean(diskSha && diskSha === entry.targetSha256.toLowerCase()),
        stageReady: Boolean(stagedSha && stagedSha === entry.targetSha256.toLowerCase()),
      };
    });
    const anyTargetUpdated = inspected.some((x) => x.alreadyAtTarget);
    const allDone = inspected.every((x) => x.alreadyAtTarget);
    const canRollForward = allDone || (anyTargetUpdated && inspected.every((x) => x.alreadyAtTarget || x.stageReady));
    if (canRollForward) {
      for (const item of inspected) {
        if (!item.alreadyAtTarget) {
          moveStagedFileToTarget(item.stagedPath, item.targetPath);
        }
        const postSha = sha256HexFile(item.targetPath);
        if (!postSha || postSha !== item.entry.targetSha256.toLowerCase()) {
          throw new Error(`Roll-forward checksum verification failed for ${item.targetPath}`);
        }
      }
      cleanupRecoveryDirs(absStateDir, journal);
      fs.unlinkSync(journalPath);
      return { recovered: true, mode: "rolled_forward", journalPath };
    }
  }

  // Roll-back via verified backups (staging copy inside stateDir, zero .tmp in targetDir)
  const restoreStageDir = path.join(absStateDir, "staging", `recover-${process.pid}-${crypto.randomBytes(4).toString("hex")}`);
  fs.mkdirSync(restoreStageDir, { recursive: true });
  try {
    for (let idx = 0; idx < entries.length; idx += 1) {
      const entry = entries[idx];
      const targetPath = path.resolve(String(entry?.targetPath || ""));
      if (!targetPath) {
        throw new Error(`Invalid targetPath in ceremony sync journal: ${journalPath}`);
      }
      if (entry.existedBefore) {
        const backupPath = path.resolve(String(entry?.backupPath || ""));
        if (!backupPath.startsWith(absStateDir + path.sep) || !fs.existsSync(backupPath)) {
          throw new Error(`Missing backup artifact ${backupPath} for unfinished ceremony sync journal ${journalPath}`);
        }
        const expectedPrevSha = typeof entry.prevSha256 === "string" ? entry.prevSha256.toLowerCase() : "";
        const actualBackupSha = sha256HexFile(backupPath);
        if (expectedPrevSha && actualBackupSha !== expectedPrevSha) {
          throw new Error(`Backup checksum mismatch for ${backupPath} (${actualBackupSha} != ${expectedPrevSha})`);
        }
        const diskSha = sha256HexFile(targetPath);
        if (!diskSha || diskSha !== actualBackupSha) {
          const stagedRestore = path.join(restoreStageDir, `${idx}_${path.basename(targetPath)}.restore`);
          fs.copyFileSync(backupPath, stagedRestore);
          moveStagedFileToTarget(stagedRestore, targetPath);
        }
      } else if (fs.existsSync(targetPath)) {
        fs.unlinkSync(targetPath);
      }
    }
  } finally {
    if (fs.existsSync(restoreStageDir)) {
      fs.rmSync(restoreStageDir, { recursive: true, force: true });
    }
  }
  cleanupRecoveryDirs(absStateDir, journal);
  fs.unlinkSync(journalPath);
  return { recovered: true, mode: "restored_backups", journalPath };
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
  proverModulePath = path.join(REPO_ROOT, "crypto/zk/groth16_prover.js"),
  stateDir = DEFAULT_CEREMONY_SYNC_STATE_DIR,
  lockTimeoutMs = 30000,
  updateProver = true,
  dryRun = false,
} = {}) {
  const absStateDir = path.resolve(stateDir);
  const absZkey = path.resolve(String(zkeyPath || "").trim());
  const absVk = path.resolve(String(vkPath || "").trim());
  const destDirAbs = path.resolve(targetDir);
  const destZkey = path.join(destDirAbs, "genomic_variant.zkey");
  const destVk = path.join(destDirAbs, "verification_key.json");
  const absProverFile = proverFile ? path.resolve(proverFile) : "";

  const lock = await acquireCeremonySyncLock(absStateDir, {
    role: "sync_ceremony_artifacts",
    timeoutMs: lockTimeoutMs,
  });
  try {
    checkAndRecoverCeremonyJournal(absStateDir, { allowClearUnbacked: true });

    const {
      R_MOD,
      computeVerificationKeyHash,
      generateGroth16ProofWithZkey,
      terminateGroth16Prover,
    } = await import(`${pathToFileURL(path.resolve(proverModulePath)).href}?v=${Date.now()}`);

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

    const vkPayloadBytes = Buffer.from(JSON.stringify(exportedVk, null, 2) + "\n", "utf8");
    const plannedUpdates = [
      { targetPath: destZkey, content: zkeyBytes },
      { targetPath: destVk, content: vkPayloadBytes },
    ];

    // Pre-validate proverFile & prepare its updated content BEFORE mutating disk or creating staging/journal
    if (updateProver) {
      if (!absProverFile || !fs.existsSync(absProverFile)) {
        throw new Error(`Missing proverFile for ceremony sync: ${absProverFile || "(empty)"}`);
      }
      const origProver = fs.readFileSync(absProverFile, "utf8");
      const reZkey = /(export\s+const\s+EXPECTED_ZKEY_SHA256\s*=\s*")0x[0-9a-fA-F]{64}(";)/;
      const reVk = /(export\s+const\s+EXPECTED_VK_HASH\s*=\s*")0x[0-9a-fA-F]{64}(";)/;
      if (!reZkey.test(origProver) || !reVk.test(origProver)) {
        throw new Error(`Unable to locate EXPECTED_ZKEY_SHA256 / EXPECTED_VK_HASH constants in ${absProverFile}`);
      }
      const nextProver = origProver
        .replace(reZkey, `$1${zkeySha256}$2`)
        .replace(reVk, `$1${vkHash}$2`);
      plannedUpdates.push({
        targetPath: absProverFile,
        content: Buffer.from(nextProver, "utf8"),
      });
    }

    if (!dryRun) {
      // 3. Stage all files + backups + recovery journal strictly OUTSIDE frontend/public/ (inside absStateDir)
      const runId = `${process.pid}-${Date.now()}-${crypto.randomBytes(4).toString("hex")}`;
      const stagingDir = path.join(absStateDir, "staging", runId);
      const backupDir = path.join(absStateDir, "backups", runId);
      const journalPath = path.join(absStateDir, "journal.json");
      fs.mkdirSync(stagingDir, { recursive: true });
      fs.mkdirSync(backupDir, { recursive: true });

      const journalEntries = plannedUpdates.map((item, idx) => {
        const existedBefore = fs.existsSync(item.targetPath);
        const prevSha256 = existedBefore ? sha256HexFile(item.targetPath) : null;
        const backupPath = existedBefore ? path.join(backupDir, `${idx}_${path.basename(item.targetPath)}.bak`) : "";
        if (existedBefore) {
          fs.copyFileSync(item.targetPath, backupPath);
        }
        const stagedPath = path.join(stagingDir, `${idx}_${path.basename(item.targetPath)}.staged`);
        writeFileFsyncSync(stagedPath, item.content);
        const targetSha256 = `0x${crypto.createHash("sha256").update(item.content).digest("hex")}`.toLowerCase();
        return {
          targetPath: item.targetPath,
          stagedPath,
          backupPath,
          existedBefore,
          prevSha256,
          targetSha256,
        };
      });
      writeJsonInsideStateDirSync(journalPath, {
        status: "in_progress",
        pid: process.pid,
        startedAt: new Date().toISOString(),
        stagingDir,
        backupDir,
        zkeySha256,
        vkHash,
        entries: journalEntries,
      });

      try {
        // 4. Promote staged files into targets (ZERO .tmp files ever created inside frontend/public/zk/)
        for (const entry of journalEntries) {
          moveStagedFileToTarget(entry.stagedPath, entry.targetPath);
        }

        // Clear journal, staging & backups only after all target moves succeeded
        cleanupRecoveryDirs(absStateDir, { stagingDir, backupDir });
        if (fs.existsSync(journalPath)) fs.unlinkSync(journalPath);
      } catch (writeErr) {
        try {
          checkAndRecoverCeremonyJournal(absStateDir);
        } catch {}
        throw writeErr;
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
  } finally {
    lock.release();
  }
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
