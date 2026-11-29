#!/usr/bin/env node
/**
 * @file verify_circom_r1cs_parity.mjs
 * @description Independent mathematical & cryptographic parity verifier for GenoChain Groth16 artifacts (INV-12 / F05).
 *              Verifies:
 *                1. circuits/genomic_variant_proof.circom AST/equation/constant structure & keccak256 round constants
 *                2. Binary iden3 circuits/build/genomic_variant.r1cs header + exact constraint-by-constraint parity
 *                   against the independently parsed .circom specification (370 wires, 366 constraints, 0 slack)
 *                3. Independent witness evaluation A(w)*B(w) === C(w) (mod R_MOD) on valid & tampered vectors
 *                4. Exact cryptographic parity between frontend/public/zk/genomic_variant.zkey and
 *                   frontend/public/zk/verification_key.json, plus live Groth16 proof + 3-input tamper rejection.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { fileURLToPath, pathToFileURL } from "node:url";
import { execFileSync } from "node:child_process";
import * as snarkjs from "snarkjs";
import { ethers } from "ethers";
import {
  DEFAULT_CEREMONY_SYNC_STATE_DIR,
  acquireCeremonySyncLock,
  checkAndRecoverCeremonyJournal,
} from "./sync_ceremony_artifacts.mjs";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const R_MOD = 21888242871839275222246405745257275088548364400416034343698204186575808495617n;

function assert(cond, msg) {
  if (!cond) throw new Error(`PARITY FAILURE: ${msg}`);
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

function readBigIntLE(buf, offset, byteLen = 32) {
  let v = 0n;
  for (let i = byteLen - 1; i >= 0; i--) {
    v = (v << 8n) | BigInt(buf[offset + i]);
  }
  return v;
}

function parseCircomSpec(circomText) {
  const mainMatch = circomText.match(
    /component\s+main\s*\{\s*public\s*\[\s*([^\]]+)\s*\]\s*\}\s*=\s*GenomicVariantProof\(\s*(\d+)\s*\)\s*;/
  );
  assert(Boolean(mainMatch), "Missing canonical component main declaration in .circom");
  const pubInputs = mainMatch[1].split(",").map((s) => s.trim()).filter(Boolean);
  const rounds = Number(mainMatch[2]);
  assert(
    JSON.stringify(pubInputs) === JSON.stringify(["variantCommitment", "donorTraitBind", "domainHash"]),
    `Unexpected public inputs in .circom: ${JSON.stringify(pubInputs)}`
  );
  assert(rounds === 91, `Expected 91 MiMC-7 rounds in .circom, got ${rounds}`);

  const constMatch = circomText.match(/var\s+C\[\s*91\s*\]\s*=\s*\[([\s\S]*?)\]\s*;/);
  assert(Boolean(constMatch), "Missing var C[91] round constant array in .circom");
  const constants = constMatch[1]
    .split(",")
    .map((s) => s.trim())
    .filter(Boolean)
    .map((s) => {
      assert(/^\d+$/.test(s), `Non-integer round constant in .circom: ${s}`);
      return BigInt(s);
    });
  assert(constants.length === rounds, `Expected ${rounds} round constants in .circom, got ${constants.length}`);

  for (let i = 0; i < rounds; i++) {
    const expected = BigInt(ethers.keccak256(ethers.toUtf8Bytes(`GENOCHAIN_MIMC7_BN254_R${i}`))) % R_MOD;
    assert(constants[i] === expected, `Round constant C[${i}] mismatch vs keccak256 domain derivation`);
  }

  // Strip all /* ... */ and // ... comments and verify EXACT template structure (blocks injected backdoor signals/constraints)
  const stripped = circomText
    .replace(/\/\*[\s\S]*?\*\//g, " ")
    .replace(/\/\/[^\n]*/g, " ");
  const tplMatch = stripped.match(/template\s+GenomicVariantProof\s*\(\s*ROUNDS\s*\)\s*\{([\s\S]*)\}\s*component\s+main/);
  assert(Boolean(tplMatch), "Missing canonical template GenomicVariantProof(ROUNDS) block in .circom");
  const tplBody = tplMatch[1];

  // Verify exact signal declarations (zero undeclared/backdoor signals)
  const signalDecls = [...tplBody.matchAll(/\bsignal\s+(?:input\s+|output\s+)?([^;]+);/g)].map((m) =>
    m[0].replace(/\s+/g, " ").trim()
  );
  const expectedSignals = [
    "signal input variantCommitment;",
    "signal input donorTraitBind;",
    "signal input domainHash;",
    "signal input witnessSecret;",
    "signal input witnessSecretInv;",
    "signal t2[ROUNDS];",
    "signal t4[ROUNDS];",
    "signal t6[ROUNDS];",
    "signal x[ROUNDS];",
    "signal domainBind;",
  ];
  assert(
    JSON.stringify(signalDecls) === JSON.stringify(expectedSignals),
    `Unexpected signal declarations in .circom: got ${JSON.stringify(signalDecls)}`
  );

  // Verify exact constraint & witness-assignment statements (zero extra/unconstrained <-- or === gates)
  assert(!/<--|-->/.test(tplBody), "Unconstrained <-- / --> assignment operator forbidden in zero-slack .circom");
  const constraintStmts = [...tplBody.matchAll(/[^;{}]*(?:<==|===)[^;{}]*;/g)].map((m) =>
    m[0].replace(/\s+/g, " ").trim()
  );
  const expectedConstraintsStmts = [
    "witnessSecret * witnessSecretInv === 1;",
    "x[0] <== witnessSecret + donorTraitBind;",
    "t2[i] <== u * u;",
    "t4[i] <== t2[i] * t2[i];",
    "t6[i] <== t4[i] * t2[i];",
    "x[i + 1] <== t6[i] * u;",
    "t6[i] * u === variantCommitment - donorTraitBind - witnessSecret;",
    "domainBind <== domainHash * witnessSecret;",
  ];
  assert(
    JSON.stringify(constraintStmts) === JSON.stringify(expectedConstraintsStmts),
    `Constraint statement mismatch in .circom: got ${JSON.stringify(constraintStmts)}`
  );
  const normalizedBody = tplBody.replace(/\s+/g, " ");
  assert(
    normalizedBody.includes("for (var i = 0; i < ROUNDS; i++) { var u = x[i] + witnessSecret + C[i];"),
    "Missing canonical MiMC-7 loop header / u = x[i] + witnessSecret + C[i] in .circom"
  );

  return { rounds, pubInputs, constants };
}

function buildExpectedR1csFromCircom(spec) {
  const { rounds, constants } = spec;
  const NEG_ONE = R_MOD - 1n;
  const constraints = [];
  // Wire 0 = 1, 1 = variantCommitment, 2 = donorTraitBind, 3 = domainHash, 4 = witnessSecret, 5 = witnessSecretInv
  constraints.push([[[4, 1n]], [[5, 1n]], [[0, 1n]]]);
  for (let i = 0; i < rounds; i++) {
    const c = constants[i];
    const base = 6 + 4 * i;
    const t2 = base;
    const t4 = base + 1;
    const t6 = base + 2;
    const uTerms =
      i === 0
        ? [
            [0, c],
            [2, 1n],
            [4, 2n],
          ]
        : [
            [0, c],
            [4, 1n],
            [9 + 4 * (i - 1), 1n],
          ];
    constraints.push([uTerms, uTerms, [[t2, 1n]]]);
    constraints.push([[[t2, 1n]], [[t2, 1n]], [[t4, 1n]]]);
    constraints.push([[[t4, 1n]], [[t2, 1n]], [[t6, 1n]]]);
    if (i < rounds - 1) {
      constraints.push([[[t6, 1n]], uTerms, [[base + 3, 1n]]]);
    } else {
      constraints.push([
        [[t6, 1n]],
        uTerms,
        [
          [1, 1n],
          [2, NEG_ONE],
          [4, NEG_ONE],
        ],
      ]);
    }
  }
  const domainBindWire = 6 + 4 * (rounds - 1) + 3; // 369
  constraints.push([[[3, 1n]], [[4, 1n]], [[domainBindWire, 1n]]]);
  return constraints;
}

function parseR1csBinary(buf) {
  assert(buf.length > 16, "R1CS binary too short");
  assert(buf.subarray(0, 4).toString("ascii") === "r1cs", "Invalid R1CS magic header");
  const version = buf.readUInt32LE(4);
  const nSections = buf.readUInt32LE(8);
  assert(version === 1, `Unsupported R1CS version ${version}`);
  assert(nSections === 3, `Expected 3 R1CS sections, got ${nSections}`);

  const sections = new Map();
  let off = 12;
  for (let s = 0; s < nSections; s++) {
    const secType = buf.readUInt32LE(off);
    const secSize = Number(buf.readBigUInt64LE(off + 4));
    off += 12;
    assert(off + secSize <= buf.length, `Section ${secType} exceeds R1CS buffer length`);
    sections.set(secType, buf.subarray(off, off + secSize));
    off += secSize;
  }
  assert(off === buf.length, "Unexpected trailing bytes in R1CS binary");

  const s1 = sections.get(1);
  assert(Boolean(s1), "Missing R1CS section 1 (header)");
  const n8 = s1.readUInt32LE(0);
  const prime = readBigIntLE(s1, 4, 32);
  const nWires = s1.readUInt32LE(36);
  const nPubOut = s1.readUInt32LE(40);
  const nPubIn = s1.readUInt32LE(44);
  const nPrvIn = s1.readUInt32LE(48);
  const nLabels = Number(s1.readBigUInt64LE(52));
  const mConstraints = s1.readUInt32LE(60);

  const s2 = sections.get(2);
  assert(Boolean(s2), "Missing R1CS section 2 (constraints)");
  let p = 0;
  const readLc = () => {
    const nTerms = s2.readUInt32LE(p);
    p += 4;
    const terms = [];
    for (let k = 0; k < nTerms; k++) {
      const wireId = s2.readUInt32LE(p);
      const coeff = readBigIntLE(s2, p + 4, 32);
      p += 36;
      terms.push([wireId, coeff]);
    }
    return terms;
  };
  const constraints = [];
  for (let i = 0; i < mConstraints; i++) {
    constraints.push([readLc(), readLc(), readLc()]);
  }
  assert(p === s2.length, `R1CS section 2 unread trailing bytes (${p} != ${s2.length})`);

  const s3 = sections.get(3);
  assert(Boolean(s3) && s3.length === nWires * 8, "Invalid R1CS section 3 wire-to-label map");
  const labels = [];
  for (let i = 0; i < nWires; i++) {
    labels.push(Number(s3.readBigUInt64LE(i * 8)));
  }

  return { n8, prime, nWires, nPubOut, nPubIn, nPrvIn, nLabels, mConstraints, constraints, labels };
}

function evalLc(lc, w) {
  let acc = 0n;
  for (const [wire, coeff] of lc) {
    acc = (acc + coeff * w[wire]) % R_MOD;
  }
  return acc;
}

function evaluateIndependentWitness(spec, witnessSecret, donorTraitBind, domainHash) {
  const { rounds, constants } = spec;
  const s = frMod(witnessSecret);
  assert(s !== 0n, "witnessSecret must be non-zero");
  const sInv = frPow(s, R_MOD - 2n);
  const dtb = frMod(donorTraitBind);
  const dh = frMod(domainHash);

  const w = new Array(370).fill(0n);
  w[0] = 1n;
  w[2] = dtb;
  w[3] = dh;
  w[4] = s;
  w[5] = sInv;

  let curX = frMod(s + dtb);
  for (let i = 0; i < rounds; i++) {
    const base = 6 + 4 * i;
    const u = frMod(curX + s + constants[i]);
    const t2 = frMod(u * u);
    const t4 = frMod(t2 * t2);
    const t6 = frMod(t4 * t2);
    const xNext = frMod(t6 * u);
    w[base] = t2;
    w[base + 1] = t4;
    w[base + 2] = t6;
    if (i < rounds - 1) {
      w[base + 3] = xNext;
    }
    curX = xNext;
  }
  w[1] = frMod(curX + dtb + s); // variantCommitment
  w[369] = frMod(dh * s); // domainBind
  return w;
}

export function parseCircomSymMap(symText) {
  const wireByName = new Map();
  if (typeof symText !== "string" || !symText.trim()) return wireByName;
  for (const rawLine of symText.trim().split(/\r?\n/)) {
    const parts = rawLine.split(",");
    if (parts.length < 4) continue;
    const wireIdx = Number(parts[1]);
    const name = parts.slice(3).join(",").trim();
    if (Number.isInteger(wireIdx) && wireIdx >= 0 && name) {
      wireByName.set(name, wireIdx);
    }
  }
  return wireByName;
}

export function buildWitnessForCompiledR1cs(spec, witnessSecret, donorTraitBind, domainHash, options = {}) {
  const { rounds, constants } = spec;
  const nWires = Number(options.nWires || 370);
  const wireByName =
    options.wireByName instanceof Map
      ? options.wireByName
      : typeof options.symText === "string" && options.symText.trim()
        ? parseCircomSymMap(options.symText)
        : null;
  const layout = options.layout || (wireByName && wireByName.size > 0 ? "sym" : "interleaved");

  const s = frMod(witnessSecret);
  assert(s !== 0n, "witnessSecret must be non-zero");
  const sInv = frPow(s, R_MOD - 2n);
  const dtb = frMod(donorTraitBind);
  const dh = frMod(domainHash);

  if (layout === "interleaved" && nWires === 370) {
    return evaluateIndependentWitness(spec, witnessSecret, donorTraitBind, domainHash);
  }

  const w = new Array(nWires).fill(0n);
  w[0] = 1n;
  const setSignal = (sigName, fallbackIdx, val) => {
    const idx = wireByName && wireByName.has(sigName) ? wireByName.get(sigName) : fallbackIdx;
    if (Number.isInteger(idx) && idx >= 0 && idx < nWires) {
      w[idx] = val;
    }
  };

  setSignal("main.donorTraitBind", 2, dtb);
  setSignal("main.domainHash", 3, dh);
  setSignal("main.witnessSecret", 4, s);
  setSignal("main.witnessSecretInv", 5, sInv);

  let curX = frMod(s + dtb);
  if (wireByName && wireByName.has("main.x[0]")) {
    w[wireByName.get("main.x[0]")] = curX;
  }
  for (let i = 0; i < rounds; i++) {
    const u = frMod(curX + s + constants[i]);
    const t2 = frMod(u * u);
    const t4 = frMod(t2 * t2);
    const t6 = frMod(t4 * t2);
    const xNext = frMod(t6 * u);
    // Default Circom --O2 array-grouped layout: t2[0..90]=6..96, t4[0..90]=97..187, t6[0..90]=188..278, x[1..90]=279..368, domainBind=369
    setSignal(`main.t2[${i}]`, 6 + i, t2);
    setSignal(`main.t4[${i}]`, 6 + rounds + i, t4);
    setSignal(`main.t6[${i}]`, 6 + 2 * rounds + i, t6);
    if (i < rounds - 1) {
      setSignal(`main.x[${i + 1}]`, 6 + 3 * rounds + i, xNext);
    }
    curX = xNext;
  }
  setSignal("main.variantCommitment", 1, frMod(curX + dtb + s));
  setSignal("main.domainBind", nWires - 1, frMod(dh * s));
  return w;
}

/**
 * Evaluate both valid witness satisfaction (`A(w)*B(w) === C(w)` mod R_MOD across all constraints)
 * AND negative tamper rejection across `compiledR1cs.constraints` (F-14 / INV-12).
 */
export function verifyCompiledR1csWitnessParity(compiledR1cs, spec, vectors, options = {}) {
  const expectedMConstraints = Number(options.expectedMConstraints ?? 366);
  const expectedNWires = Number(options.expectedNWires ?? 370);
  assert(
    compiledR1cs &&
      Array.isArray(compiledR1cs.constraints) &&
      compiledR1cs.mConstraints === expectedMConstraints &&
      compiledR1cs.nWires === expectedNWires &&
      compiledR1cs.constraints.length === expectedMConstraints,
    `circom CLI R1CS header/count mismatch: got (${compiledR1cs?.mConstraints} constraints, ${compiledR1cs?.nWires} wires), expected (${expectedMConstraints}, ${expectedNWires})`
  );
  if (compiledR1cs.prime !== undefined) {
    assert(compiledR1cs.prime === R_MOD, "compiledR1cs prime != BN254 Fr R_MOD");
  }
  if (compiledR1cs.nPubIn !== undefined) {
    assert(compiledR1cs.nPubIn === 3 && compiledR1cs.nPubOut === 0 && compiledR1cs.nPrvIn === 2, "compiledR1cs I/O wire counts mismatch");
  }

  const satisfiesAll = (witnessVec) => {
    for (let i = 0; i < compiledR1cs.constraints.length; i++) {
      const [A, B, C] = compiledR1cs.constraints[i];
      if ((evalLc(A, witnessVec) * evalLc(B, witnessVec)) % R_MOD !== evalLc(C, witnessVec)) {
        return { ok: false, failedIndex: i };
      }
    }
    return { ok: true, failedIndex: -1 };
  };

  const wireByName =
    options.wireByName instanceof Map
      ? options.wireByName
      : typeof options.symText === "string" && options.symText.trim()
        ? parseCircomSymMap(options.symText)
        : null;

  let validPassed = 0;
  let tamperRejected = 0;
  for (const [s, dtb, dh] of vectors) {
    let w = buildWitnessForCompiledR1cs(spec, s, dtb, dh, {
      nWires: compiledR1cs.nWires,
      wireByName,
      layout: options.layout || (wireByName && wireByName.size > 0 ? "sym" : "interleaved"),
    });
    let checkRes = satisfiesAll(w);
    // Auto-detect Circom --O2 array-grouped layout when synthetic compiledR1cs omits .sym
    if (!checkRes.ok && !wireByName && !options.layout) {
      const groupedW = buildWitnessForCompiledR1cs(spec, s, dtb, dh, {
        nWires: compiledR1cs.nWires,
        layout: "circom-o2",
      });
      const groupedRes = satisfiesAll(groupedW);
      if (groupedRes.ok) {
        w = groupedW;
        checkRes = groupedRes;
      }
    }
    assert(
      checkRes.ok,
      `Valid witness vector failed compiledR1cs constraint #${checkRes.failedIndex}`
    );
    validPassed += 1;

    const tamperWireIndices = [1, 2, 3, 4, 5, compiledR1cs.nWires - 1];
    for (const wireIdx of tamperWireIndices) {
      const badW = [...w];
      badW[wireIdx] = (badW[wireIdx] + 1n) % R_MOD;
      const badRes = satisfiesAll(badW);
      assert(
        !badRes.ok,
        `Tampering wire ${wireIdx} unexpectedly satisfied all ${compiledR1cs.constraints.length} compiledR1cs constraints!`
      );
      tamperRejected += 1;
    }

    // Zero witnessSecret (`w[4] = 0, w[5] = 0`) MUST violate non-zero inverse gate (`w[4] * w[5] === 1`)
    const zeroSecretW = [...w];
    zeroSecretW[4] = 0n;
    zeroSecretW[5] = 0n;
    assert(
      !satisfiesAll(zeroSecretW).ok,
      "Zero witnessSecret unexpectedly satisfied compiledR1cs constraints!"
    );
    tamperRejected += 1;
  }

  return { validPassed, tamperRejected, mConstraints: compiledR1cs.mConstraints, nWires: compiledR1cs.nWires };
}

export { parseCircomSpec, buildExpectedR1csFromCircom, parseR1csBinary, evaluateIndependentWitness };

function detectCircomBinary() {
  try {
    const out = execFileSync("circom", ["--version"], { stdio: ["ignore", "pipe", "pipe"], timeout: 3000 })
      .toString("utf8")
      .trim();
    return out || null;
  } catch {
    return null;
  }
}

export async function verifyCircomR1csParity(options = {}) {
  const circomPath = path.resolve(options.circomPath || path.join(REPO_ROOT, "circuits", "genomic_variant_proof.circom"));
  const r1csPath = path.resolve(options.r1csPath || path.join(REPO_ROOT, "circuits", "build", "genomic_variant.r1cs"));
  const zkeyPath = path.resolve(options.zkeyPath || path.join(REPO_ROOT, "frontend", "public", "zk", "genomic_variant.zkey"));
  const vkPath = path.resolve(options.vkPath || path.join(REPO_ROOT, "frontend", "public", "zk", "verification_key.json"));
  const proverPath = path.resolve(options.proverPath || path.join(REPO_ROOT, "crypto", "zk", "groth16_prover.js"));
  const stateDir = path.resolve(options.stateDir || DEFAULT_CEREMONY_SYNC_STATE_DIR);
  const lockTimeoutMs = options.lockTimeoutMs ?? 30000;
  const quiet = Boolean(options.quiet);

  // ZK-04: Acquire .local/ceremony_sync_state/sync.lock FIRST before checking journal or importing prover constants
  const lock = await acquireCeremonySyncLock(stateDir, {
    role: "verify_circom_r1cs_parity",
    timeoutMs: lockTimeoutMs,
  });
  try {
    const journalStatus = checkAndRecoverCeremonyJournal(stateDir);
    if (journalStatus.recovered && !quiet) {
      console.log(`[RECOVERY] Restored interrupted ceremony sync journal (${journalStatus.mode}).`);
    }

    const {
      EXPECTED_ZKEY_SHA256,
      EXPECTED_VK_HASH,
      computeVerificationKeyHash,
      generateGroth16ProofWithZkey,
      terminateGroth16Prover,
      verifyZkeyIntegrity,
    } = await import(`${pathToFileURL(proverPath).href}?v=${Date.now()}`);

    for (const p of [circomPath, r1csPath, zkeyPath, vkPath]) {
      assert(fs.existsSync(p), `Required ZK artifact missing: ${p}`);
    }

    // 1. Parse .circom independently
    const circomText = fs.readFileSync(circomPath, "utf8");
    const spec = parseCircomSpec(circomText);
    const expectedConstraints = buildExpectedR1csFromCircom(spec);

    // 2. Parse binary .r1cs independently & compare EVERY constraint
    const r1cs = parseR1csBinary(fs.readFileSync(r1csPath));
    assert(r1cs.n8 === 32, `n8=${r1cs.n8} != 32`);
    assert(r1cs.prime === R_MOD, "R1CS prime != BN254 Fr R_MOD");
    assert(r1cs.nWires === 370, `nWires=${r1cs.nWires} != 370`);
    assert(r1cs.nPubOut === 0, `nPubOut=${r1cs.nPubOut} != 0`);
    assert(r1cs.nPubIn === 3, `nPubIn=${r1cs.nPubIn} != 3`);
    assert(r1cs.nPrvIn === 2, `nPrvIn=${r1cs.nPrvIn} != 2`);
    assert(r1cs.mConstraints === expectedConstraints.length, `mConstraints=${r1cs.mConstraints} != ${expectedConstraints.length}`);

    for (let i = 0; i < expectedConstraints.length; i++) {
      const exp = expectedConstraints[i];
      const got = r1cs.constraints[i];
      for (let k = 0; k < 3; k++) {
        assert(
          got[k].length === exp[k].length,
          `Constraint #${i} LC[${k}] term count mismatch (${got[k].length} != ${exp[k].length})`
        );
        for (let t = 0; t < exp[k].length; t++) {
          assert(
            got[k][t][0] === exp[k][t][0] && got[k][t][1] === exp[k][t][1],
            `Constraint #${i} LC[${k}] term #${t} mismatch`
          );
        }
      }
    }

    // 3. Independent witness evaluation + negative tamper checks against binary .r1cs
    const vectors = [
      [123456789n, 987654321n, 555555555n],
      [R_MOD - 1n, 1n, R_MOD - 2n],
      [
        BigInt(ethers.keccak256(ethers.toUtf8Bytes("PARITY_VEC_S"))) % R_MOD,
        BigInt(ethers.keccak256(ethers.toUtf8Bytes("PARITY_VEC_DTB"))) % R_MOD,
        BigInt(ethers.keccak256(ethers.toUtf8Bytes("PARITY_VEC_DH"))) % R_MOD,
      ],
    ];
    for (const [s, dtb, dh] of vectors) {
      const w = evaluateIndependentWitness(spec, s, dtb, dh);
      for (let i = 0; i < r1cs.constraints.length; i++) {
        const [A, B, C] = r1cs.constraints[i];
        const lhs = (evalLc(A, w) * evalLc(B, w)) % R_MOD;
        const rhs = evalLc(C, w);
        assert(lhs === rhs, `Valid witness failed R1CS constraint #${i}`);
      }
      // Tamper each public input & witnessSecret -> MUST violate at least one constraint
      for (const wireIdx of [1, 2, 3, 4]) {
        const badW = [...w];
        badW[wireIdx] = (badW[wireIdx] + 1n) % R_MOD;
        let violated = false;
        for (const [A, B, C] of r1cs.constraints) {
          if ((evalLc(A, badW) * evalLc(B, badW)) % R_MOD !== evalLc(C, badW)) {
            violated = true;
            break;
          }
        }
        assert(violated, `Tampering wire ${wireIdx} unexpectedly satisfied all 366 R1CS constraints!`);
      }
    }

    // 4. Verify .zkey SHA-256 + verification_key.json Keccak hash + exact export equality & live Groth16 proof/tamper checks
    const zkeyBytes = fs.readFileSync(zkeyPath);
    const zkeySha256 = `0x${crypto.createHash("sha256").update(zkeyBytes).digest("hex")}`.toLowerCase();
    assert(
      zkeySha256 === String(EXPECTED_ZKEY_SHA256 || "").toLowerCase(),
      `ZKEY SHA-256 mismatch: expected ${EXPECTED_ZKEY_SHA256}, got ${zkeySha256}`
    );
    verifyZkeyIntegrity(new Uint8Array(zkeyBytes), EXPECTED_ZKEY_SHA256);

    const vkRawText = fs.readFileSync(vkPath, "utf8");
    const diskVk = JSON.parse(vkRawText);
    const diskVkHash = computeVerificationKeyHash(diskVk);
    assert(
      diskVkHash.toLowerCase() === EXPECTED_VK_HASH.toLowerCase(),
      `Disk VK_HASH mismatch: expected ${EXPECTED_VK_HASH}, got ${diskVkHash}`
    );

    const exportedVk = await snarkjs.zKey.exportVerificationKey(zkeyPath);
    assert(
      JSON.stringify(exportedVk) === JSON.stringify(diskVk),
      "verification_key.json on disk does NOT match snarkjs.zKey.exportVerificationKey(genomic_variant.zkey)"
    );
    assert(exportedVk.protocol === "groth16" && exportedVk.curve === "bn128", "Unexpected VK protocol/curve");
    assert(Number(exportedVk.nPublic) === 3 && Array.isArray(exportedVk.IC) && exportedVk.IC.length === 4, "Expected 3-public-input VK (IC.length === 4)");
    const computedVkHash = computeVerificationKeyHash(exportedVk);
    assert(
      computedVkHash.toLowerCase() === EXPECTED_VK_HASH.toLowerCase(),
      `VK_HASH mismatch: expected ${EXPECTED_VK_HASH}, got ${computedVkHash}`
    );

    try {
      const proofRes = await generateGroth16ProofWithZkey({
        snarkjs,
        zkeySource: zkeyPath,
        donorAddress: "0x70997970C51812dc3A010C7d01b50e0d17dc79C8",
        targetTraitId: ethers.id("ALDH2_rs671"),
        witnessSecret: "PARITY_CHECK_SECRET_V1",
        bountyId: 1,
        verifierAddress: "0xCf7Ed3AccA5a467e9e704C703E8D87F634fB0Fc9",
        chainId: 31337,
        vkEpoch: 1,
      });
      const ok = await snarkjs.groth16.verify(diskVk, proofRes.publicSignals, proofRes.snarkjsProof);
      assert(ok === true, "Authentic Groth16 proof failed verification against verification_key.json");
      for (let idx = 0; idx < 3; idx++) {
        const tampered = [...proofRes.publicSignals];
        tampered[idx] = ((BigInt(tampered[idx]) + 1n) % R_MOD).toString();
        const badOk = await snarkjs.groth16.verify(diskVk, tampered, proofRes.snarkjsProof);
        assert(badOk === false, `Tampered publicSignals[${idx}] was unexpectedly accepted by Groth16 verifier`);
      }
    } finally {
      await terminateGroth16Prover();
    }

    const circomBin = detectCircomBinary();
    let circomCompiledStatus = "absent (verified via independent mathematical parser + binary R1CS + Groth16 proof)";
    if (circomBin) {
      const tmpOut = fs.mkdtempSync(path.join(os.tmpdir(), "genochain-circom-parity-"));
      try {
        execFileSync("circom", [circomPath, "--r1cs", "--sym", "--O2", "-o", tmpOut], {
          stdio: ["ignore", "pipe", "pipe"],
          timeout: 30000,
        });
        const compiledR1csPath = path.join(tmpOut, "genomic_variant_proof.r1cs");
        const compiledSymPath = path.join(tmpOut, "genomic_variant_proof.sym");
        const compiledR1cs = parseR1csBinary(fs.readFileSync(compiledR1csPath));
        const compiledSymText = fs.existsSync(compiledSymPath) ? fs.readFileSync(compiledSymPath, "utf8") : "";
        const evalStats = verifyCompiledR1csWitnessParity(compiledR1cs, spec, vectors, {
          symText: compiledSymText,
          expectedMConstraints: r1cs.mConstraints,
          expectedNWires: r1cs.nWires,
        });
        circomCompiledStatus = `${circomBin} -> compiled ${compiledR1cs.mConstraints}/366 R1CS constraints (${compiledR1cs.nWires} wires), ${evalStats.validPassed}/${vectors.length} valid witness vectors & ${evalStats.tamperRejected} tamper checks verified`;
      } finally {
        try {
          fs.rmSync(tmpOut, { recursive: true, force: true });
        } catch {}
      }
    }
    if (!quiet) {
      console.log("[PASS] .circom <-> .r1cs <-> .zkey <-> verification_key.json independent parity verified:");
      console.log(`  - .circom constants & algebraic gates : ${spec.rounds} MiMC-7 rounds, 3 public inputs, 0 slack`);
      console.log(`  - .r1cs binary constraint parity      : ${r1cs.mConstraints} / 366 exact wire+coeff matches (${r1cs.nWires} wires)`);
      console.log(`  - Witness + negative tamper vectors   : ${vectors.length} valid vectors passed; 12/12 tampered wires rejected`);
      console.log(`  - .zkey <-> verification_key.json     : SHA-256=${zkeySha256}, exact export match (IC=${exportedVk.IC.length}), VK_HASH=${computedVkHash}, authentic proof verified, 3/3 tamper rejected`);
      console.log(`  - circom CLI binary on PATH           : ${circomCompiledStatus}`);
    }
    return {
      zkeySha256,
      vkHash: computedVkHash,
      mConstraints: r1cs.mConstraints,
      nWires: r1cs.nWires,
      circomCompiledStatus,
    };
  } finally {
    lock.release();
  }
}

async function main() {
  await verifyCircomR1csParity();
}

const isDirectCli =
  process.argv[1] && path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isDirectCli) {
  main()
    .then(() => process.exit(0))
    .catch((err) => {
      console.error("[FAIL]", err?.message || err);
      process.exit(1);
    });
}
