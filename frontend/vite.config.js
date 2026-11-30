import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath, pathToFileURL } from "node:url";
import { defineConfig, loadEnv } from "vite";
import react from "@vitejs/plugin-react";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

function isPidAlive(pid) {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (err) {
    return err?.code === "EPERM";
  }
}

async function acquireViteCeremonySyncLock(
  stateDir,
  { role = "vite-build", timeoutMs = 30000, pollMs = 40, staleMs = 120000 } = {}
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
        fs.writeFileSync(
          fd,
          JSON.stringify({ pid: process.pid, role, token, acquiredAt: new Date().toISOString() }),
          "utf8"
        );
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

function sha256HexViteFile(filePath) {
  if (!filePath || !fs.existsSync(filePath)) return null;
  const st = fs.statSync(filePath);
  if (!st.isFile()) return null;
  return `0x${crypto.createHash("sha256").update(fs.readFileSync(filePath)).digest("hex")}`.toLowerCase();
}

function moveViteStagedToTarget(stagedPath, targetPath) {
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

function cleanupViteRecoveryDirs(absStateDir, journal) {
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

function checkAndRecoverViteCeremonyJournal(stateDir) {
  const absStateDir = path.resolve(stateDir);
  const journalPath = path.join(absStateDir, "journal.json");
  if (!fs.existsSync(journalPath)) return { recovered: false, journalPath };
  let journal;
  try {
    journal = JSON.parse(fs.readFileSync(journalPath, "utf8"));
  } catch (parseErr) {
    throw new Error(`Corrupted unfinished ceremony sync journal detected at ${journalPath}: ${parseErr?.message || parseErr}`);
  }
  const entries = Array.isArray(journal?.entries) ? journal.entries : [];
  if (entries.length === 0) {
    throw new Error(`Unfinished ceremony sync journal detected at ${journalPath} without recoverable backups.`);
  }

  const hasAllTargetChecksums = entries.every(
    (e) => typeof e?.targetSha256 === "string" && e.targetSha256.startsWith("0x")
  );
  if (hasAllTargetChecksums) {
    const inspected = entries.map((entry) => {
      const targetPath = path.resolve(String(entry?.targetPath || ""));
      const stagedPath = entry?.stagedPath ? path.resolve(String(entry.stagedPath)) : "";
      const diskSha = targetPath ? sha256HexViteFile(targetPath) : null;
      const stagedSha =
        stagedPath && stagedPath.startsWith(absStateDir + path.sep) ? sha256HexViteFile(stagedPath) : null;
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
          moveViteStagedToTarget(item.stagedPath, item.targetPath);
        }
        const postSha = sha256HexViteFile(item.targetPath);
        if (!postSha || postSha !== item.entry.targetSha256.toLowerCase()) {
          throw new Error(`Roll-forward checksum verification failed for ${item.targetPath}`);
        }
      }
      cleanupViteRecoveryDirs(absStateDir, journal);
      fs.unlinkSync(journalPath);
      return { recovered: true, mode: "rolled_forward", journalPath };
    }
  }

  const restoreStageDir = path.join(absStateDir, "staging", `vite-recover-${process.pid}-${crypto.randomBytes(4).toString("hex")}`);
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
        const actualBackupSha = sha256HexViteFile(backupPath);
        if (expectedPrevSha && actualBackupSha !== expectedPrevSha) {
          throw new Error(`Backup checksum mismatch for ${backupPath} (${actualBackupSha} != ${expectedPrevSha})`);
        }
        const diskSha = sha256HexViteFile(targetPath);
        if (!diskSha || diskSha !== actualBackupSha) {
          const stagedRestore = path.join(restoreStageDir, `${idx}_${path.basename(targetPath)}.restore`);
          fs.copyFileSync(backupPath, stagedRestore);
          moveViteStagedToTarget(stagedRestore, targetPath);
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
  cleanupViteRecoveryDirs(absStateDir, journal);
  fs.unlinkSync(journalPath);
  return { recovered: true, mode: "restored_backups", journalPath };
}

export function createCeremonyArtifactLockPlugin(options = {}) {
  const stateDir = path.resolve(options.stateDir || path.join(REPO_ROOT, ".local", "ceremony_sync_state"));
  const proverPath = path.resolve(options.proverPath || path.join(REPO_ROOT, "crypto", "zk", "groth16_prover.js"));
  const lockTimeoutMs = options.lockTimeoutMs ?? 30000;
  let resolvedPublicDir = path.resolve(options.publicDir || path.join(__dirname, "public"));
  let resolvedOutDir = path.resolve(options.outDir || path.join(__dirname, "dist"));
  let command = "build";
  let activeLock = null;
  let exitCleanup = null;
  let expectedZkeySha = "";
  let expectedVkHashStr = "";
  let computeVkHashFn = null;
  let hadBuildError = false;

  const verifyZkDirectoryParity = (baseDir, label) => {
    const zkeyPath = path.join(baseDir, "zk", "genomic_variant.zkey");
    const vkPath = path.join(baseDir, "zk", "verification_key.json");
    if (!fs.existsSync(zkeyPath)) {
      throw new Error(`Missing ZK proving key artifact in ${label}: ${zkeyPath}`);
    }
    if (!fs.existsSync(vkPath)) {
      throw new Error(`Missing ZK verification key artifact in ${label}: ${vkPath}`);
    }
    const zkeyBytes = fs.readFileSync(zkeyPath);
    const actualZkeySha256 = `0x${crypto.createHash("sha256").update(zkeyBytes).digest("hex")}`.toLowerCase();
    if (actualZkeySha256 !== expectedZkeySha) {
      throw new Error(
        `ZK-04 ${label} parity mismatch: genomic_variant.zkey SHA-256 (${actualZkeySha256}) != EXPECTED_ZKEY_SHA256 (${expectedZkeySha})`
      );
    }
    let vkObj;
    let actualVkHash = "";
    try {
      vkObj = JSON.parse(fs.readFileSync(vkPath, "utf8"));
      actualVkHash = computeVkHashFn(vkObj).toLowerCase();
    } catch (vkErr) {
      throw new Error(
        `ZK-04 ${label} parity mismatch: invalid verification_key.json (${vkErr?.message || String(vkErr)})`
      );
    }
    if (actualVkHash !== expectedVkHashStr) {
      throw new Error(
        `ZK-04 ${label} parity mismatch: verification_key.json Keccak hash (${actualVkHash}) != EXPECTED_VK_HASH (${expectedVkHashStr})`
      );
    }
  };

  const releaseActiveLock = () => {
    if (exitCleanup) {
      try {
        process.removeListener("exit", exitCleanup);
      } catch {}
      exitCleanup = null;
    }
    if (activeLock) {
      try {
        activeLock.release();
      } finally {
        activeLock = null;
      }
    }
  };

  return {
    name: "genochain-ceremony-artifact-lock",
    configResolved(resolvedCfg) {
      if (resolvedCfg?.publicDir) {
        resolvedPublicDir = path.resolve(resolvedCfg.publicDir);
      }
      if (resolvedCfg?.build?.outDir) {
        resolvedOutDir = path.resolve(resolvedCfg.root || __dirname, resolvedCfg.build.outDir);
      }
      if (resolvedCfg?.command) {
        command = resolvedCfg.command;
      }
    },
    async buildStart() {
      hadBuildError = false;
      activeLock = await acquireViteCeremonySyncLock(stateDir, {
        role: `vite-${command}`,
        timeoutMs: lockTimeoutMs,
      });
      exitCleanup = () => releaseActiveLock();
      process.once("exit", exitCleanup);
      try {
        checkAndRecoverViteCeremonyJournal(stateDir);
        const {
          EXPECTED_ZKEY_SHA256,
          EXPECTED_VK_HASH,
          computeVerificationKeyHash,
        } = await import(`${pathToFileURL(proverPath).href}?v=${Date.now()}`);
        expectedZkeySha = String(EXPECTED_ZKEY_SHA256 || "").toLowerCase();
        expectedVkHashStr = String(EXPECTED_VK_HASH || "").toLowerCase();
        computeVkHashFn = computeVerificationKeyHash;

        verifyZkDirectoryParity(resolvedPublicDir, "build");
      } catch (err) {
        hadBuildError = true;
        releaseActiveLock();
        throw err;
      } finally {
        if (command === "serve") {
          releaseActiveLock();
        }
      }
    },
    buildEnd(err) {
      if (err) {
        hadBuildError = true;
        try {
          // Error path must always release sync.lock even if closeBundle is skipped
        } finally {
          releaseActiveLock();
        }
      }
    },
    closeBundle() {
      try {
        if (command === "build" && !hadBuildError && computeVkHashFn) {
          verifyZkDirectoryParity(resolvedOutDir, "dist");
        }
      } finally {
        releaseActiveLock();
      }
    },
  };
}

function normalizePositiveChainId(rawValue) {
  const trimmed = String(rawValue ?? "").trim();
  if (!/^[1-9]\d*$/.test(trimmed)) return "";
  const cid = Number(trimmed);
  return Number.isSafeInteger(cid) && cid > 0 ? String(cid) : "";
}

function resolveBakedChainId() {
  try {
    const addrPath = path.resolve(__dirname, "src/contracts/contractAddresses.json");
    const parsed = JSON.parse(fs.readFileSync(addrPath, "utf8"));
    return normalizePositiveChainId(parsed?.chainId);
  } catch {
    // Missing/unreadable contractAddresses.json must fail closed (isNonLocal = true)
  }
  return "";
}

export function isAllowedViteProxyRequest(req, configuredPort = 3000) {
  const secFetchSite = String(req?.headers?.["sec-fetch-site"] || "").trim().toLowerCase();
  if (secFetchSite && secFetchSite !== "same-origin" && secFetchSite !== "none") {
    return false;
  }

  const socketPort = Number(req?.socket?.localPort) || 0;
  const activePort = socketPort > 0 ? socketPort : (Number(configuredPort) || 3000);

  const checkOriginHeaderValue = (rawVal) => {
    const val = String(rawVal || "").trim();
    if (val.toLowerCase() === "null") return false;
    try {
      const parsed = new URL(val);
      if (parsed.protocol !== "http:" && parsed.protocol !== "https:") return false;
      const host = String(parsed.hostname || "").trim().toLowerCase();
      if (host !== "localhost" && host !== "127.0.0.1" && host !== "[::1]") return false;
      const originPort = parsed.port ? Number(parsed.port) : (parsed.protocol === "https:" ? 443 : 80);
      return originPort === activePort;
    } catch {
      return false;
    }
  };

  const originHdr = req?.headers?.origin;
  if (originHdr !== undefined) {
    return checkOriginHeaderValue(originHdr);
  }

  const refererHdr = req?.headers?.referer;
  if (refererHdr !== undefined) {
    return checkOriginHeaderValue(refererHdr);
  }

  // Reject cross-origin browser form POSTs that omit both Origin and Referer while carrying a browser User-Agent
  const ua = String(req?.headers?.["user-agent"] || "");
  const method = String(req?.method || "GET").toUpperCase();
  if (method !== "GET" && method !== "HEAD" && /Mozilla\//i.test(ua)) {
    return false;
  }
  return true;
}

const makeStripBrowserOriginHeaders = (configuredPort = 3000) => (proxy) => {
  // F72 & IPFS-02: Validate same-origin loopback request FIRST, then strip browser Origin/Referer/Sec-Fetch-*
  // headers and normalize User-Agent so Kubo 0.32.1's RPC CSRF middleware accepts legitimate local requests
  // while cross-origin CSRF attempts are rejected with 403 Forbidden before reaching Kubo.
  proxy.on("proxyReq", (proxyReq, req, res) => {
    if (req && !isAllowedViteProxyRequest(req, configuredPort)) {
      try {
        proxyReq.destroy();
      } catch {}
      if (res && !res.headersSent) {
        res.statusCode = 403;
        res.setHeader("Content-Type", "application/json; charset=utf-8");
        res.end(JSON.stringify({ error: "Forbidden: cross-origin Vite IPFS proxy request rejected." }));
      }
      return;
    }
    proxyReq.removeHeader("origin");
    proxyReq.removeHeader("referer");
    proxyReq.removeHeader("sec-fetch-site");
    proxyReq.removeHeader("sec-fetch-mode");
    proxyReq.removeHeader("sec-fetch-dest");
    proxyReq.setHeader("user-agent", "GenoChain-Vite-Proxy/1.0");
  });
};

function createIpfsProxyConfig(configuredPort = 3000) {
  const stripBrowserOriginHeaders = makeStripBrowserOriginHeaders(configuredPort);
  const enforceSameOriginBypass = (req, res) => {
    if (!isAllowedViteProxyRequest(req, configuredPort)) {
      res.statusCode = 403;
      res.setHeader("Content-Type", "application/json; charset=utf-8");
      res.end(JSON.stringify({ error: "Forbidden: cross-origin Vite IPFS proxy request rejected." }));
      return false;
    }
    return undefined;
  };
  return {
    "/ipfs-rpc": {
      target: "http://127.0.0.1:5001",
      rewrite: (reqPath) => reqPath.replace(/^\/ipfs-rpc/, "/api/v0"),
      changeOrigin: true,
      bypass: enforceSameOriginBypass,
      configure: stripBrowserOriginHeaders,
    },
    "/ipfs-gw": {
      target: "http://127.0.0.1:8080",
      rewrite: (reqPath) => reqPath.replace(/^\/ipfs-gw/, ""),
      changeOrigin: true,
      bypass: enforceSameOriginBypass,
      configure: stripBrowserOriginHeaders,
    },
  };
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

export function isLoopbackHost(hostname) {
  const raw = String(hostname || "").trim().toLowerCase().replace(/\.+$/, "");
  const h = raw.startsWith("[") && raw.endsWith("]") ? raw.slice(1, -1) : raw;
  if (!h) return true;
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

export function collectProductionConnectOrigins(env) {
  const rawList = [
    process.env.VITE_CSP_CONNECT_ALLOWLIST ?? env.VITE_CSP_CONNECT_ALLOWLIST ?? "",
    process.env.VITE_CSP_CONNECT_ORIGINS ?? env.VITE_CSP_CONNECT_ORIGINS ?? "",
    process.env.VITE_KUBO_GATEWAY ?? env.VITE_KUBO_GATEWAY ?? "",
    process.env.VITE_KUBO_RPC ?? env.VITE_KUBO_RPC ?? "",
    process.env.VITE_GATEWAY_URL ?? env.VITE_GATEWAY_URL ?? "",
    process.env.VITE_PRIVATE_GATEWAY_URL ?? env.VITE_PRIVATE_GATEWAY_URL ?? "",
    process.env.VITE_IPFS_GATEWAY_URL ?? env.VITE_IPFS_GATEWAY_URL ?? "",
    process.env.VITE_RPC_URL ?? env.VITE_RPC_URL ?? "",
  ]
    .join(",")
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  const origins = new Set();
  for (const item of rawList) {
    try {
      const parsed = new URL(item);
      if ((parsed.protocol === "https:" || parsed.protocol === "wss:") && !isLoopbackHost(parsed.hostname)) {
        origins.add(parsed.origin);
      }
    } catch {
      // Ignore malformed origin entries so CSP directives can never be injected
    }
  }
  return Array.from(origins);
}

export function collectProductionImgOrigins(env = {}) {
  const rawList = [
    process.env.VITE_CSP_IMG_ALLOWLIST ?? env.VITE_CSP_IMG_ALLOWLIST ?? "",
    process.env.VITE_CSP_IMG_ORIGINS ?? env.VITE_CSP_IMG_ORIGINS ?? "",
    process.env.VITE_KUBO_GATEWAY ?? env.VITE_KUBO_GATEWAY ?? "",
    process.env.VITE_GATEWAY_URL ?? env.VITE_GATEWAY_URL ?? "",
    process.env.VITE_PRIVATE_GATEWAY_URL ?? env.VITE_PRIVATE_GATEWAY_URL ?? "",
    process.env.VITE_IPFS_GATEWAY_URL ?? env.VITE_IPFS_GATEWAY_URL ?? "",
    process.env.VITE_IPFS_ACCESS_GATEWAY_URL ?? env.VITE_IPFS_ACCESS_GATEWAY_URL ?? "",
  ]
    .join(",")
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  const origins = new Set();
  for (const item of rawList) {
    try {
      const parsed = new URL(item);
      if (parsed.protocol === "https:" && !isLoopbackHost(parsed.hostname)) {
        origins.add(parsed.origin);
      }
    } catch {
      // Ignore malformed origin entries so CSP directives can never be injected
    }
  }
  return Array.from(origins);
}

export function collectLocalConnectOrigins(env = {}) {
  const rawList = [
    process.env.VITE_CSP_CONNECT_ALLOWLIST ?? env.VITE_CSP_CONNECT_ALLOWLIST ?? "",
    process.env.VITE_CSP_CONNECT_ORIGINS ?? env.VITE_CSP_CONNECT_ORIGINS ?? "",
    process.env.VITE_KUBO_GATEWAY ?? env.VITE_KUBO_GATEWAY ?? "",
    process.env.VITE_KUBO_RPC ?? env.VITE_KUBO_RPC ?? "",
    process.env.VITE_GATEWAY_URL ?? env.VITE_GATEWAY_URL ?? "",
    process.env.VITE_PRIVATE_GATEWAY_URL ?? env.VITE_PRIVATE_GATEWAY_URL ?? "",
    process.env.VITE_IPFS_GATEWAY_URL ?? env.VITE_IPFS_GATEWAY_URL ?? "",
    process.env.VITE_RPC_URL ?? env.VITE_RPC_URL ?? "",
  ]
    .join(",")
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter(Boolean);

  const origins = new Set();
  for (const item of rawList) {
    try {
      const parsed = new URL(item);
      if (parsed.protocol === "http:" || parsed.protocol === "https:" || parsed.protocol === "ws:" || parsed.protocol === "wss:") {
        origins.add(parsed.origin);
      }
    } catch {}
  }
  return Array.from(origins);
}

function stripLoopbackCspForNonLocalChains(
  chainIdOrFlag,
  connectAllowlist = [],
  localExtraOrigins = [],
  imgAllowlist = []
) {
  // R2-L4 / F76 / FE-04: Fail closed (strip ALL loopback CSP origins AND remove wildcard `https:` from connect-src/img-src)
  // whenever chainId is non-31337 OR unknown/missing, and strip public seed directories from non-local dist/ (FE-01).
  const isNonLocal =
    typeof chainIdOrFlag === "boolean"
      ? chainIdOrFlag
      : normalizePositiveChainId(chainIdOrFlag) !== "31337";
  let resolvedOutDir = path.resolve(__dirname, "dist");
  return {
    name: "genochain-prod-csp-hardening",
    configResolved(resolvedCfg) {
      if (resolvedCfg?.build?.outDir) {
        resolvedOutDir = path.resolve(resolvedCfg.root || __dirname, resolvedCfg.build.outDir);
      }
    },
    transformIndexHtml(html) {
      if (!isNonLocal) {
        if (!Array.isArray(localExtraOrigins) || localExtraOrigins.length === 0) return html;
        return html.replace(
          /(<meta\s+http-equiv="Content-Security-Policy"\s+content=")([^"]+)(")/i,
          (_m, prefix, policy, suffix) => {
            const updated = policy.replace(/connect-src\s+([^;]+)/i, (_cm, existing) => {
              const tokens = new Set(existing.trim().split(/\s+/).filter(Boolean));
              for (const orig of localExtraOrigins) tokens.add(orig);
              return `connect-src ${Array.from(tokens).join(" ")}`;
            });
            return `${prefix}${updated}${suffix}`;
          }
        );
      }
      return html.replace(
        /(<meta\s+http-equiv="Content-Security-Policy"\s+content=")([^"]+)(")/i,
        (_m, prefix, policy, suffix) => {
          let cleaned = policy
            .replace(/\s+(?:https?|wss?):\/\/(?:127\.0\.0\.1|localhost):(?:\*|\d+)/gi, "")
            .replace(/\s{2,}/g, " ")
            .replace(/;\s+/g, "; ")
            .trim();
          const narrowedConnect =
            Array.isArray(connectAllowlist) && connectAllowlist.length > 0
              ? `connect-src 'self' ${connectAllowlist.join(" ")}`
              : "connect-src 'self'";
          const narrowedImg =
            Array.isArray(imgAllowlist) && imgAllowlist.length > 0
              ? `img-src 'self' data: blob: ${imgAllowlist.join(" ")}`
              : "img-src 'self' data: blob:";
          cleaned = cleaned
            .replace(/connect-src\s+[^;]+/i, narrowedConnect)
            .replace(/img-src\s+[^;]+/i, narrowedImg);
          return `${prefix}${cleaned}${suffix}`;
        }
      );
    },
    closeBundle() {
      if (!isNonLocal) return;
      for (const pubDataSubdir of ["datasets", "samples", "downloaded"]) {
        const candidateDir = path.join(resolvedOutDir, pubDataSubdir);
        if (fs.existsSync(candidateDir)) {
          const entries = fs.readdirSync(candidateDir);
          for (const entry of entries) {
            const fp = path.join(candidateDir, entry);
            if (fs.statSync(fp).isFile()) {
              fs.unlinkSync(fp);
            }
          }
          try {
            fs.rmdirSync(candidateDir);
          } catch {}
        }
      }
    },
  };
}

export default defineConfig(({ mode }) => {
  // F70: Load frontend/.env* relative to __dirname (not process.cwd()) so repo-root builds work deterministically
  const env = loadEnv(mode, __dirname, "");
  const rawProcessChainId = process.env.VITE_CHAIN_ID;
  const rawEnvChainId = String(
    rawProcessChainId !== undefined && String(rawProcessChainId).trim() !== ""
      ? rawProcessChainId
      : (env.VITE_CHAIN_ID ?? "")
  ).trim();
  const envChainId = normalizePositiveChainId(rawEnvChainId);
  const bakedChainId = resolveBakedChainId();
  // H-03 / R2-L4 / R1-L4: Explicit non-empty invalid VITE_CHAIN_ID (e.g. "0", "abc") MUST FAIL CLOSED
  // (never silently fall back to baked contractAddresses.json 31337!). Fall back to baked chainId ONLY when unset/empty.
  const hasExplicitInvalidEnvChainId = rawEnvChainId !== "" && envChainId === "";
  const effectiveChainId = hasExplicitInvalidEnvChainId
    ? ""
    : (envChainId !== "" ? envChainId : bakedChainId);
  const isNonLocal = effectiveChainId !== "31337";
  const isChainAddressMismatch = Boolean(envChainId && bakedChainId && envChainId !== bakedChainId);
  if (isChainAddressMismatch) {
    const mismatchMsg =
      `[GenoChain Build Warning] Explicit VITE_CHAIN_ID=${envChainId} conflicts with baked ` +
      `frontend/src/contracts/contractAddresses.json (chainId=${bakedChainId}). ` +
      `Update contractAddresses.json for chain ${envChainId} before production deployment ` +
      `(set STRICT_CHAIN_ADDRESS_CHECK=1 to abort builds on mismatch).`;
    console.warn(mismatchMsg);
    const rawStrictFlag = String(
      process.env.STRICT_CHAIN_ADDRESS_CHECK ?? env.STRICT_CHAIN_ADDRESS_CHECK ?? ""
    ).trim();
    const strictCheck = rawStrictFlag === "1" || (mode === "release" && rawStrictFlag !== "0");
    if (strictCheck) {
      throw new Error(mismatchMsg);
    }
  }
  const connectAllowlist = isNonLocal ? collectProductionConnectOrigins(env) : [];
  const imgAllowlist = isNonLocal ? collectProductionImgOrigins(env) : [];
  const localExtraOrigins = isNonLocal ? [] : collectLocalConnectOrigins(env);
  return {
    define: {
      __GENOCHAIN_NON_LOCAL_CHAIN__: JSON.stringify(isNonLocal),
      __GENOCHAIN_TARGET_CHAIN_ID__: JSON.stringify(effectiveChainId),
      __GENOCHAIN_BAKED_CHAIN_ID__: JSON.stringify(bakedChainId),
      __GENOCHAIN_CHAIN_ADDRESS_MISMATCH__: JSON.stringify(isChainAddressMismatch),
    },
    plugins: [
      react(),
      createCeremonyArtifactLockPlugin(),
      stripLoopbackCspForNonLocalChains(isNonLocal, connectAllowlist, localExtraOrigins, imgAllowlist),
    ],
    resolve: {
      alias: {
        ethers: path.resolve(__dirname, "node_modules/ethers"),
      },
    },
    server: {
      port: Number(process.env.VITE_DEV_PORT ?? env.VITE_DEV_PORT ?? 3000) || 3000,
      open: false,
      proxy: createIpfsProxyConfig(Number(process.env.VITE_DEV_PORT ?? env.VITE_DEV_PORT ?? 3000) || 3000),
    },
    preview: isNonLocal ? {} : {
      proxy: createIpfsProxyConfig(Number(process.env.VITE_PREVIEW_PORT ?? env.VITE_PREVIEW_PORT ?? 4173) || 4173),
    },
    build: {
      chunkSizeWarningLimit: 700,
      rollupOptions: {
        output: {
          manualChunks(id) {
            const normId = id.replace(/\\/g, "/");
            if (normId.includes("/node_modules/snarkjs/") || normId.includes("/node_modules/ffjavascript/")) {
              return "vendor-snarkjs";
            }
            if (normId.includes("/node_modules/ethers/")) {
              return "vendor-ethers";
            }
            if (normId.includes("/node_modules/react/") || normId.includes("/node_modules/react-dom/")) {
              return "vendor-react";
            }
            if (normId.includes("/node_modules/")) {
              return "vendor-utils";
            }
            if (normId.includes("/frontend/src/contracts/")) {
              return "contracts-meta";
            }
            if (normId.includes("/crypto/") || normId.includes("/ipfs/")) {
              return "genomics-core";
            }
          },
        },
      },
    },
  };
});