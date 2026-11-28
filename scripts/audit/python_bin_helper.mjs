import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

let cachedDefaultPythonBin = null;

function probePythonExecutable(exePath) {
  if (!exePath || typeof exePath !== "string") return 0;
  const trimmed = exePath.trim();
  if (!trimmed) return 0;
  try {
    const res = spawnSync(
      trimmed,
      [
        "-c",
        "import encodings, sys; assert sys.version_info >= (3, 10); import importlib.util as u; sys.stdout.write('2' if (u.find_spec('eth_account') and u.find_spec('cryptography')) else '1')",
      ],
      { encoding: "utf8", timeout: 5000, windowsHide: true }
    );
    if (res.status !== 0) return 0;
    const out = String(res.stdout || "").trim();
    if (out === "2") return 2;
    if (out === "1") return 1;
    return 0;
  } catch {
    return 0;
  }
}

function collectPathExecutables(envPath) {
  const dirs = String(envPath || "")
    .split(path.delimiter)
    .map((d) => d.trim())
    .filter(Boolean);
  const names =
    process.platform === "win32"
      ? ["python.exe", "python3.exe"]
      : ["python3", "python"];
  const seen = new Set();
  const found = [];
  for (const dir of dirs) {
    for (const name of names) {
      const full = path.join(dir, name);
      const norm = process.platform === "win32" ? full.toLowerCase() : full;
      if (seen.has(norm)) continue;
      seen.add(norm);
      if (fs.existsSync(full)) {
        found.push(full);
      }
    }
  }
  return found;
}

function resolveWindowsPyLauncher() {
  if (process.platform !== "win32") return null;
  try {
    const res = spawnSync(
      "py",
      ["-3", "-c", "import encodings, sys; sys.stdout.write(sys.executable)"],
      { encoding: "utf8", timeout: 5000, windowsHide: true }
    );
    if (res.status === 0) {
      const exe = String(res.stdout || "").trim();
      if (exe && fs.existsSync(exe)) return exe;
    }
  } catch {
    // ignore missing py launcher
  }
  return null;
}

/**
 * Cross-OS deterministic Python interpreter resolver (TEST-02):
 * Priority: env.PYTHON -> env.PYTHON_BIN -> .venv -> PATH (python3 -> python -> py)
 * Skips broken installations (e.g. missing `encodings` or WindowsApps store stubs)
 * and prefers environments where project dependencies (`eth_account`, `cryptography`) are installed.
 */
export function resolvePythonBin(env = process.env) {
  const explicitEnv = String(env?.PYTHON || env?.PYTHON_BIN || "").trim();
  if (explicitEnv) {
    if (probePythonExecutable(explicitEnv) > 0) {
      return explicitEnv;
    }
  }

  const useCache = env === process.env && !explicitEnv;
  if (useCache && cachedDefaultPythonBin) {
    return cachedDefaultPythonBin;
  }

  const venvCandidates = [
    path.resolve(".venv/Scripts/python.exe"),
    path.resolve(".venv/bin/python3"),
    path.resolve(".venv/bin/python"),
    path.resolve("../.venv/Scripts/python.exe"),
    path.resolve("../.venv/bin/python3"),
    path.resolve("../.venv/bin/python"),
  ];

  let bestStdlibFallback = null;

  for (const cand of venvCandidates) {
    if (!fs.existsSync(cand)) continue;
    const score = probePythonExecutable(cand);
    if (score === 2) {
      if (useCache) cachedDefaultPythonBin = cand;
      return cand;
    }
    if (score === 1 && !bestStdlibFallback) {
      bestStdlibFallback = cand;
    }
  }

  const pathCandidates = collectPathExecutables(env?.PATH ?? process.env.PATH);
  const pyLauncherExe = resolveWindowsPyLauncher();
  if (pyLauncherExe) pathCandidates.push(pyLauncherExe);
  pathCandidates.push("python3", "python");

  for (const cand of pathCandidates) {
    const score = probePythonExecutable(cand);
    if (score === 2) {
      if (useCache) cachedDefaultPythonBin = cand;
      return cand;
    }
    if (score === 1 && !bestStdlibFallback) {
      bestStdlibFallback = cand;
    }
  }

  const chosen = bestStdlibFallback || (process.platform === "win32" ? "python" : "python3");
  if (useCache) cachedDefaultPythonBin = chosen;
  return chosen;
}
