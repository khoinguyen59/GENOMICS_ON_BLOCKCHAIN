/**
 * Wave 10 (RC2) — Seeded property-based invariant fuzzer for the escrow pause state machine.
 *
 * Normative reference: docs/specs/07_escrow_pause_state_machine_spec.md (invariants E1..E8).
 * Runs FUZZ_SEEDS (default 48) x FUZZ_STEPS (default 40) random actions on a real Hardhat EVM and checks
 * every invariant against an INDEPENDENT JavaScript model of pause history after every step. On any
 * violation the failure message prints the seed + full action trace so the run is reproducible with
 * FUZZ_SEED_BASE=<seed> FUZZ_SEEDS=1.
 *
 * Env knobs: FUZZ_SEEDS, FUZZ_STEPS, FUZZ_SEED_BASE, FUZZ_INVARIANTS (comma list, default E1..E8; used by
 * the retro-check against historical engines that predate the E7/E8 cooldown/counter API).
 */
import { expect } from "chai";
import hre from "hardhat";
import { generateAsymmetricKeyPair, exportPublicKey, packageKeyCapsule } from "../crypto/client_crypto.js";

const CID_A = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
const CID_B = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx";
const CID_C = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ";

const H = 3600;
const D = 24 * H;
const GRACE = 900;
const REVOKE_GRACE = 24 * H;
const MANUAL_EXT = 7 * D;
const INSPECTION_FLOOR = 24 * H;
const ADVANCES = [1, 899, 900, 901, H, 23 * H, 24 * H, 48 * H, 7 * D];
const ACCESS_DURATIONS = [7 * D, 30 * D, 24 * H, H];
const BUYER_WINDOWS = [H, 24 * H, 7 * D]; // B1 / B2 / B3 requested dispute windows (capped at accessDuration)

const SEEDS = Math.max(1, Number.parseInt(process.env.FUZZ_SEEDS || "48", 10) || 48);
const STEPS = Math.max(1, Number.parseInt(process.env.FUZZ_STEPS || "40", 10) || 40);
const SEED_BASE = Number.parseInt(process.env.FUZZ_SEED_BASE || "1", 10) || 1;
const ENABLED = new Set(
  (process.env.FUZZ_INVARIANTS || "E1,E2,E3,E4,E5,E6,E7,E8")
    .split(",")
    .map((s) => s.trim().toUpperCase())
    .filter(Boolean)
);

function mulberry32(a) {
  return function next() {
    a |= 0;
    a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

const ACTION_WEIGHTS = [
  ["advance", 22],
  ["pause", 12],
  ["unpause", 12],
  ["transferNFT", 5],
  ["revoke", 2],
  ["openEscrow", 14],
  ["deliverCapsule", 14],
  ["dispute", 3],
  ["confirm", 4],
  ["releaseAttempt", 8],
  ["refundAttempt", 6],
  ["setManualHold", 5],
  ["resolveDispute", 2],
];

describe("Wave 10 RC2 — Escrow Pause State Machine Invariant Fuzzer (spec 07: E1..E8)", function () {
  this.timeout(0);

  let ethers;
  let gov, o1, o2, buyers;
  let token, nft, registry, engine;
  let capsules;
  let baseSnapshot;
  const PRICE = 100n * 10n ** 18n;
  const stats = {
    seeds: 0,
    steps: 0,
    actionsOk: {},
    checks: { E1: 0, E2: 0, E3: 0, E4: 0, E5: 0, E6: 0, E7: 0, E8: 0 },
    cooldownReverts: 0,
    e1Strict: 0,
    e2LiteralExceeded: 0,
    e3Expired: 0,
  };

  function decodeError(err) {
    const data = err?.data ?? err?.error?.data ?? err?.info?.error?.data;
    if (typeof data === "string" && data.startsWith("0x") && data.length >= 10) {
      for (const iface of [registry.interface, engine.interface]) {
        try {
          const parsed = iface.parseError(data);
          if (parsed) return parsed.name;
        } catch {
          /* try next interface */
        }
      }
      return `0x${data.slice(2, 10)}`;
    }
    const m = /custom error '([A-Za-z0-9_]+)\(/.exec(String(err?.message || ""));
    if (m) return m[1];
    if (/revert/i.test(String(err?.message || ""))) return "revert";
    return null;
  }

  before(async function () {
    ({ ethers } = await hre.network.create());
    const signers = await ethers.getSigners();
    [gov, o1, o2] = signers;
    buyers = signers.slice(3, 6);

    token = await (await ethers.getContractFactory("GenomicToken")).deploy(gov.address);
    await token.waitForDeployment();
    nft = await (await ethers.getContractFactory("GenomicNFT")).deploy(gov.address, 1000);
    await nft.waitForDeployment();
    registry = await (await ethers.getContractFactory("GenomicsRegistry")).deploy(token.target, nft.target, gov.address);
    await registry.waitForDeployment();
    await (await nft.connect(gov).setRegistryContract(registry.target)).wait();
    engine = await ethers.getContractAt("GenomicsEscrowEngine", await registry.escrowEngine());
    const engineCode = await ethers.provider.getCode(engine.target);
    stats.engineRuntime = { bytes: (engineCode.length - 2) / 2, keccak: ethers.keccak256(engineCode).slice(0, 18) };

    capsules = new Map();
    for (const b of buyers) {
      await (await token.connect(gov).transfer(b.address, ethers.parseEther("20000"))).wait();
      await (await token.connect(b).approve(registry.target, ethers.MaxUint256)).wait();
      const kp = await generateAsymmetricKeyPair(false);
      const pubJwk = await exportPublicKey(kp.publicKey);
      const pubStr = typeof pubJwk === "string" ? pubJwk : JSON.stringify(pubJwk);
      await (await registry.connect(b).registerResearcherPublicKey(pubStr)).wait();
      capsules.set(b.address, await packageKeyCapsule("c3".repeat(32), pubJwk, b.address, o1.address));
    }
    baseSnapshot = await ethers.provider.send("evm_snapshot", []);
  });

  after(function () {
    console.log(`      [fuzz] summary ${JSON.stringify(stats)}`);
  });

  async function runSeed(seed) {
    await ethers.provider.send("evm_revert", [baseSnapshot]);
    baseSnapshot = await ethers.provider.send("evm_snapshot", []);
    const rnd = mulberry32(seed);
    const pick = (arr) => arr[Math.floor(rnd() * arr.length)];
    const trace = [];
    // Fully reproducible absolute clock: historical engines bucketed time by absolute timestamp, so the
    // start instant is derived from the seed (not wall-clock) to make every trace replayable bit-for-bit.
    let now = 2_000_000_000 + Math.floor(rnd() * 86_400);
    await ethers.provider.send("evm_setNextBlockTimestamp", [now]);
    await ethers.provider.send("evm_mine", []);

    const accessDuration = pick(ACCESS_DURATIONS);
    const fail = (inv, msg) => {
      throw new Error(
        `[${inv}] seed=${seed} accessDuration=${accessDuration}s violation: ${msg}\n` +
          `Reproduce: FUZZ_SEED_BASE=${seed} FUZZ_SEEDS=1 npx hardhat test test/EscrowPauseInvariantFuzz.test.js\n` +
          `Trace:\n  ${trace.join("\n  ")}`
      );
    };

    async function send(signer, contract, method, args) {
      now += 1;
      await ethers.provider.send("evm_setNextBlockTimestamp", [now]);
      try {
        const tx = await contract.connect(signer)[method](...args, { gasLimit: 8_000_000 });
        await tx.wait();
        return { ok: true, t: now };
      } catch (err) {
        const name = decodeError(err);
        if (name === null) throw err;
        const latest = Number((await ethers.provider.getBlock("latest")).timestamp);
        if (latest > now) now = latest;
        return { ok: false, t: now, err: name };
      }
    }

    // ---- register dataset (O1 = seller / original creator) ----
    const reg = await send(o1, registry, "registerGenomicData", [
      ethers.id(`fuzz-${seed}`),
      CID_A,
      CID_B,
      CID_C,
      `ipfs://${CID_C}`,
      PRICE,
      accessDuration,
      1000,
    ]);
    if (!reg.ok) throw new Error(`setup: registerGenomicData failed (${reg.err})`);
    const dataId = 1n;
    const tokenId = (await registry.getGenomicData(dataId)).tokenId;
    const registryBase = await token.balanceOf(registry.target);

    // ---- independent model ----
    const m = {
      status: 0,
      owner: o1,
      pausedAt: 0,
      pauser: null,
      ownerPaused: new Map(),
      total: 0,
      lastUnpause: 0,
      lastEscrowUnpause: 0,
      escrows: new Map(),
    };
    const pend = () => [...m.escrows.values()];
    const delivered = () => pend().filter((e) => e.delivered);
    const lockDl = async (addr) => Number(await engine.getEscrowLockDeadline(dataId, addr));
    const ownerPaused = (addr) => m.ownerPaused.get(addr) || 0;
    const nameOf = (s) => (s === o1 ? "O1" : s === o2 ? "O2" : s === gov ? "GOV" : `B${buyers.indexOf(s) + 1}`);

    async function checkGlobal() {
      // E8 Counter Integrity
      if (ENABLED.has("E8")) {
        stats.checks.E8++;
        const c = Number(await engine.activeEscrowCount(dataId));
        if (c !== m.escrows.size) fail("E8", `activeEscrowCount=${c} model=${m.escrows.size}`);
      }
      // E6 Settlement Exclusivity & Conservation
      if (ENABLED.has("E6")) {
        stats.checks.E6++;
        let sum = 0n;
        for (const e of pend()) sum += e.amount;
        const bal = await token.balanceOf(registry.target);
        if (bal !== registryBase + sum) fail("E6", `registry balance=${bal} expected=${registryBase + sum}`);
        for (const b of buyers) {
          const d = await engine.escrowDeposits(dataId, b.address);
          if (d.released && d.refunded) fail("E6", `${nameOf(b)} escrow both released and refunded`);
        }
      }
      for (const e of pend()) {
        const L = await lockDl(e.addr);
        // E3 No Resurrection
        if (ENABLED.has("E3")) {
          stats.checks.E3++;
          if (e.expiredAt !== null && L > now) {
            fail("E3", `${e.name} expired at t=${e.expiredAt} but lockDl resurrected to ${L} > now=${now}`);
          }
          if (e.expiredAt === null && m.status === 0 && now >= L) {
            e.expiredAt = now;
            stats.e3Expired++;
          }
        }
        // E2 Bounded Non-Seller Lock (Active, not revoked, delivered)
        if (ENABLED.has("E2") && m.status === 0 && e.delivered) {
          stats.checks.E2++;
          let rawBase = e.depositTime + e.dw + (e.manual ? MANUAL_EXT : 0);
          if (rawBase > e.expiresAt) rawBase = e.expiresAt;
          const sellerDelta = Math.max(0, ownerPaused(e.seller) - e.sellerBase);
          const maxOther = Math.max(0, rawBase - e.grantedAt);
          const credited = rawBase + sellerDelta + maxOther;
          const bound = Math.max(credited, m.lastUnpause) + GRACE;
          if (L > credited + GRACE) stats.e2LiteralExceeded++;
          if (L > bound) {
            fail("E2", `${e.name} lockDl=${L} > bound=${bound} (rawBase=${rawBase} sellerΔ=${sellerDelta} maxOther=${maxOther} lastUnpause=${m.lastUnpause})`);
          }
        }
      }
    }

    // Adversarial bias (still fully seeded): most seeds start with a delivered escrow, and successful
    // pauses/unpauses frequently enqueue the historical attack shapes (long blackout, immediate re-pause,
    // ownership ping-pong + re-pause) so second-order grace/credit bugs are reachable in 40 steps.
    const queue = [];
    if (rnd() < 0.85) queue.push({ a: "openEscrow" }, { a: "deliverCapsule" });
    if (rnd() < 0.4) queue.push({ a: "openEscrow" }, { a: "deliverCapsule" });
    if (rnd() < 0.5) queue.push({ a: "transferNFT" });
    const isApplicable = (a, step) => {
      switch (a) {
        case "pause":
          return m.status === 0;
        case "unpause":
          return m.status === 1;
        case "revoke":
          return m.status !== 2 && step >= Math.floor(STEPS / 2);
        case "openEscrow":
          return m.status === 0 && m.escrows.size < buyers.length;
        case "deliverCapsule":
          return m.status === 0 && pend().some((e) => !e.delivered);
        case "dispute":
        case "confirm":
          return delivered().length > 0;
        case "releaseAttempt":
        case "refundAttempt":
        case "setManualHold":
          return m.escrows.size > 0;
        case "resolveDispute":
          return pend().some((e) => e.disputed);
        default:
          return true;
      }
    };

    for (let step = 0; step < STEPS; step++) {
      let action = null;
      let forcedAdvance = null;
      while (queue.length && action === null) {
        const q = queue.shift();
        if (isApplicable(q.a, step)) {
          action = q.a;
          forcedAdvance = q.d ?? null;
        }
      }
      if (action === null) {
        // State-aware weighted choice among applicable actions (keeps every invariant family exercised).
        const applicable = ACTION_WEIGHTS.filter(([a]) => isApplicable(a, step));
        const total = applicable.reduce((s, [, w]) => s + w, 0);
        let r = rnd() * total;
        action = applicable[0][0];
        for (const [a, w] of applicable) {
          if ((r -= w) < 0) {
            action = a;
            break;
          }
        }
      }
      let line = `#${step} ${action}`;

      if (action === "advance") {
        const d = forcedAdvance ?? pick(ADVANCES);
        now += d;
        await ethers.provider.send("evm_setNextBlockTimestamp", [now]);
        await ethers.provider.send("evm_mine", []);
        line += ` +${d}s -> t=${now}`;
      } else if (action === "pause") {
        if (m.status !== 0) {
          line += " (skip: not Active)";
        } else {
          const pre = new Map();
          for (const e of delivered()) pre.set(e.addr, await lockDl(e.addr));
          const res = await send(m.owner, registry, "updateDataStatus", [dataId, 1]);
          const expectCooldown = m.escrows.size > 0 && m.lastEscrowUnpause > 0 && res.t < m.lastEscrowUnpause + GRACE;
          line += ` by ${nameOf(m.owner)} t=${res.t} -> ${res.ok ? "OK" : res.err}`;
          if (ENABLED.has("E7")) {
            stats.checks.E7++;
            const gotCooldown = !res.ok && res.err === "PauseCooldownActive";
            if (gotCooldown !== expectCooldown) {
              trace.push(line);
              fail("E7", `PauseCooldownActive=${gotCooldown} expected=${expectCooldown} (count=${m.escrows.size} lastEscrowUnpause=${m.lastEscrowUnpause} t=${res.t})`);
            }
          }
          if (!res.ok && res.err === "PauseCooldownActive") stats.cooldownReverts++;
          if (res.ok) {
            m.status = 1;
            m.pausedAt = res.t;
            m.pauser = m.owner.address;
            for (const e of delivered()) e.lockAtPause = pre.get(e.addr) ?? null;
            const roll = rnd();
            if (roll < 0.35) queue.push({ a: "advance", d: pick([23 * H, 24 * H, 48 * H, 7 * D]) }, { a: "unpause" });
            else if (roll < 0.6) queue.push({ a: "advance", d: pick([1, 899, 900, 901]) }, { a: "unpause" });
          } else if (ENABLED.has("E7") && res.err !== "PauseCooldownActive") {
            trace.push(line);
            fail("E7", `Active->Paused by live owner reverted with unexpected ${res.err}`);
          }
        }
      } else if (action === "unpause") {
        if (m.status !== 1) {
          line += " (skip: not Paused)";
        } else {
          const res = await send(m.owner, registry, "updateDataStatus", [dataId, 0]);
          line += ` by ${nameOf(m.owner)} t=${res.t} -> ${res.ok ? "OK" : res.err}`;
          if (!res.ok) {
            trace.push(line);
            fail("MODEL", `Paused->Active by live owner reverted (${res.err})`);
          }
          const p = m.pausedAt;
          const dur = res.t - p;
          m.ownerPaused.set(m.pauser, ownerPaused(m.pauser) + dur);
          m.total += dur;
          m.lastUnpause = res.t;
          if (m.escrows.size > 0) m.lastEscrowUnpause = res.t;
          m.status = 0;
          m.pausedAt = 0;
          m.pauser = null;
          const roll = rnd();
          if (roll < 0.3) queue.push({ a: "pause" });
          else if (roll < 0.55) queue.push({ a: "transferNFT" }, { a: "pause" });
          else if (roll < 0.7) queue.push({ a: "advance", d: pick([899, 900, 901]) }, { a: "pause" });
          // E1 No-Zero-Grace
          for (const e of delivered()) {
            if (ENABLED.has("E1") && e.lockAtPause !== null && p < e.lockAtPause) {
              stats.checks.E1++;
              const L = await lockDl(e.addr);
              if (L >= res.t + GRACE && e.lockAtPause <= res.t + GRACE) stats.e1Strict++;
              if (L < res.t + GRACE) {
                trace.push(line);
                fail("E1", `${e.name} paused at p=${p} < lockDl(p-)=${e.lockAtPause}; unpaused u=${res.t}; lockDl(u+)=${L} < u+900=${res.t + GRACE}`);
              }
            }
            e.lockAtPause = null;
          }
        }
      } else if (action === "transferNFT") {
        const to = m.owner === o1 ? o2 : o1;
        const res = await send(m.owner, nft, "transferFrom", [m.owner.address, to.address, tokenId]);
        line += ` ${nameOf(m.owner)}->${nameOf(to)} -> ${res.ok ? "OK" : res.err}`;
        if (res.ok) m.owner = to;
      } else if (action === "revoke") {
        if (m.status === 2) {
          line += " (skip: already Revoked)";
        } else {
          const fromStatus = m.status;
          const pre = new Map();
          if (fromStatus === 0) for (const e of delivered()) pre.set(e.addr, await lockDl(e.addr));
          const res = await send(m.owner, registry, "updateDataStatus", [dataId, 2]);
          line += ` from ${fromStatus === 0 ? "Active" : "Paused"} by ${nameOf(m.owner)} t=${res.t} -> ${res.ok ? "OK" : res.err}`;
          if (ENABLED.has("E5")) {
            stats.checks.E5++;
            if (!res.ok) {
              trace.push(line);
              fail("E5", `transition to Revoked blocked (${res.err})`);
            }
          }
          if (res.ok) {
            m.status = 2;
            for (const e of delivered()) {
              const cdl = fromStatus === 0 ? pre.get(e.addr) : e.lockAtPause;
              if (ENABLED.has("E4") && cdl !== null && cdl !== undefined && res.t < cdl) {
                stats.checks.E4++;
                const L = await lockDl(e.addr);
                if (L < res.t + REVOKE_GRACE) {
                  trace.push(line);
                  fail("E4", `${e.name} revoked at r=${res.t} < completedDl=${cdl} but lockDl=${L} < r+24h=${res.t + REVOKE_GRACE}`);
                }
              }
              e.lockAtPause = null;
            }
            m.pausedAt = 0;
          }
        }
      } else if (action === "openEscrow") {
        const idx = Math.floor(rnd() * buyers.length);
        const b = buyers[idx];
        const dw = Math.min(BUYER_WINDOWS[idx], accessDuration);
        const seller = m.owner;
        const res = await send(b, registry, "grantAccessWithEscrow", [dataId, dw, PRICE]);
        line += ` ${nameOf(b)} dw=${dw} seller=${nameOf(seller)} t=${res.t} -> ${res.ok ? "OK" : res.err}`;
        if (res.ok) {
          if (m.escrows.has(b.address)) fail("MODEL", `escrow opened twice for ${nameOf(b)}`);
          m.escrows.set(b.address, {
            addr: b.address,
            name: nameOf(b),
            signer: b,
            amount: PRICE,
            depositTime: res.t,
            dw,
            seller: seller.address,
            delivered: false,
            grantedAt: res.t,
            expiresAt: Number.MAX_SAFE_INTEGER,
            manual: false,
            disputed: false,
            sellerBase: 0,
            totalBase: 0,
            expiredAt: null,
            lockAtPause: null,
          });
        }
      } else if (action === "deliverCapsule") {
        const cands = pend().filter((e) => !e.delivered);
        if (cands.length === 0) {
          line += " (skip: nothing to deliver)";
        } else {
          const e = pick(cands);
          const res = await send(m.owner, registry, "storeTransformedCapsule", [dataId, e.addr, capsules.get(e.addr)]);
          line += ` ${nameOf(m.owner)}->${e.name} t=${res.t} -> ${res.ok ? "OK" : res.err}`;
          if (res.ok) {
            const floor = Math.min(accessDuration, INSPECTION_FLOOR);
            const deadline = e.depositTime + e.dw;
            if (res.t + floor > deadline) e.dw = res.t - e.depositTime + floor;
            e.delivered = true;
            e.grantedAt = res.t;
            e.expiresAt = res.t + accessDuration;
            e.sellerBase = ownerPaused(e.seller);
            e.totalBase = m.total;
            const onchain = await engine.escrowDeposits(dataId, e.addr);
            if (Number(onchain.disputeWindow) !== e.dw) fail("MODEL", `${e.name} disputeWindow model=${e.dw} chain=${onchain.disputeWindow}`);
          }
        }
      } else if (action === "dispute") {
        const cands = delivered().filter((e) => !e.disputed);
        if (cands.length === 0) {
          line += " (skip)";
        } else {
          const e = pick(cands);
          const res = await send(e.signer, registry, "disputeCapsule", [dataId]);
          line += ` ${e.name} t=${res.t} -> ${res.ok ? "OK" : res.err}`;
          if (res.ok) e.disputed = true;
        }
      } else if (action === "confirm") {
        const cands = delivered();
        if (cands.length === 0) {
          line += " (skip)";
        } else {
          const e = pick(cands);
          const res = await send(e.signer, registry, "confirmCapsuleAndReleaseEscrow", [dataId]);
          line += ` ${e.name} t=${res.t} -> ${res.ok ? "OK" : res.err}`;
          if (res.ok) m.escrows.delete(e.addr);
        }
      } else if (action === "releaseAttempt") {
        const cands = pend();
        if (cands.length === 0) {
          line += " (skip)";
        } else {
          const e = pick(cands);
          const callers = [e.signer, m.owner, e.seller === o1.address ? o1 : o2];
          const caller = pick(callers);
          const Lpre = m.status === 1 ? null : await lockDl(e.addr);
          const res = await send(caller, registry, "releaseEscrow", [dataId, e.addr]);
          line += ` ${nameOf(caller)} for ${e.name} t=${res.t} lockDl=${Lpre} -> ${res.ok ? "OK" : res.err}`;
          if (res.ok) {
            if (caller !== e.signer && Lpre !== null && res.t < Lpre) {
              trace.push(line);
              fail("E3", `non-buyer release succeeded at t=${res.t} before lockDl=${Lpre} (lock soundness)`);
            }
            // E1 corollary: a pause that began before the lock deadline must keep the escrow locked until
            // the buyer has had the post-unpause grace, so a non-buyer release DURING such a pause is a violation.
            if (ENABLED.has("E1") && caller !== e.signer && m.status === 1 && e.lockAtPause !== null && m.pausedAt < e.lockAtPause) {
              trace.push(line);
              fail("E1", `non-buyer release succeeded while Paused (pause began p=${m.pausedAt} < lockDl(p-)=${e.lockAtPause})`);
            }
            m.escrows.delete(e.addr);
          }
        }
      } else if (action === "refundAttempt") {
        const cands = pend();
        if (cands.length === 0) {
          line += " (skip)";
        } else {
          const e = pick(cands);
          const method = e.disputed ? "claimDisputeTimeoutRefund" : "claimEscrowRefund";
          const before = await token.balanceOf(e.addr);
          const res = await send(e.signer, registry, method, [dataId]);
          line += ` ${e.name} ${method} t=${res.t} -> ${res.ok ? "OK" : res.err}`;
          if (res.ok) {
            const after = await token.balanceOf(e.addr);
            if (ENABLED.has("E6") && after - before !== e.amount) {
              trace.push(line);
              fail("E6", `${e.name} refund paid ${after - before} != escrowed ${e.amount}`);
            }
            m.escrows.delete(e.addr);
          }
        }
      } else if (action === "setManualHold") {
        const cands = pend();
        if (cands.length === 0) {
          line += " (skip)";
        } else {
          const e = pick(cands);
          const flag = rnd() < 0.65;
          const res = await send(e.signer, registry, "setManualEscrowRelease", [dataId, flag]);
          line += ` ${e.name} manual=${flag} t=${res.t} -> ${res.ok ? "OK" : res.err}`;
          if (res.ok) e.manual = flag;
        }
      } else if (action === "resolveDispute") {
        const cands = pend().filter((e) => e.disputed);
        if (cands.length === 0) {
          line += " (skip)";
        } else {
          const e = pick(cands);
          const refundBuyer = rnd() < 0.5;
          const res = await send(gov, registry, "resolveEscrowDispute", [dataId, e.addr, refundBuyer]);
          line += ` GOV ${e.name} refundBuyer=${refundBuyer} t=${res.t} -> ${res.ok ? "OK" : res.err}`;
          if (res.ok) m.escrows.delete(e.addr);
        }
      }

      if (/-> OK/.test(line) || action === "advance") stats.actionsOk[action] = (stats.actionsOk[action] || 0) + 1;
      line += ` | st=${m.status} n=${m.escrows.size}`;
      trace.push(line);
      await checkGlobal();
      stats.steps++;
    }
    stats.seeds++;
  }

  it(`holds E1..E8 (${[...ENABLED].join(",")}) across ${SEEDS} seeds x ${STEPS} steps (seed base ${SEED_BASE})`, async function () {
    for (let i = 0; i < SEEDS; i++) {
      await runSeed(SEED_BASE + i);
    }
    expect(stats.seeds).to.equal(SEEDS);
    // Non-vacuity: with the CI depth (>= 48 seeds) every invariant family must actually be exercised.
    if (SEEDS >= 48 && STEPS >= 40) {
      for (const inv of ENABLED) {
        expect(stats.checks[inv], `invariant ${inv} was never exercised`).to.be.greaterThan(0);
      }
      if (ENABLED.has("E7")) expect(stats.cooldownReverts, "PauseCooldownActive never observed").to.be.greaterThan(0);
      expect(stats.e3Expired, "no expired escrow ever observed for E3").to.be.greaterThan(0);
    }
  });
});
