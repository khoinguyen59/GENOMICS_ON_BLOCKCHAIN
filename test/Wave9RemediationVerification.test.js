import { expect } from "chai";
import hre from "hardhat";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import {
  generateAsymmetricKeyPair,
  exportPublicKey,
  packageKeyCapsule,
  generateClinicalPdfReport,
  normalizeVietnameseText,
} from "../crypto/client_crypto.js";
import { parseExternalGroth16Proof } from "../crypto/zk/groth16_prover.js";
import { sanitizeNonPiiUploadFilename } from "../ipfs/pinata_uploader.js";
import {
  buildPhenopacket,
  validatePhenopacketSchema,
} from "../ipfs/phenopacket_builder.js";
import { sanitizeGenomicMetadata } from "../frontend/src/utils/asyncResilience.js";

const CID_A = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
const CID_B = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx";
const CID_C = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ";
const URI_A = `ipfs://${CID_C}`;

const PYTHON_BIN = fs.existsSync(path.resolve(".venv/Scripts/python.exe"))
  ? path.resolve(".venv/Scripts/python.exe")
  : fs.existsSync(path.resolve(".venv/bin/python"))
    ? path.resolve(".venv/bin/python")
    : "python";

describe("Wave 9 Architectural Simplification (REPAUSE_COOLDOWN=15m) & Final S2/S4/S5 Remediation Suite", function () {
  this.timeout(180000);

  let ethers;
  let owner, seller, buyer, buyer2, newOwner;
  let token, nft, registry, escrowEngine;
  const PRICE = 100n * 10n ** 18n;
  const DURATION_30D = 30 * 24 * 3600;
  const DURATION_24H = 24 * 3600;

  async function advanceTime(seconds) {
    await ethers.provider.send("evm_increaseTime", [Number(seconds)]);
    await ethers.provider.send("evm_mine", []);
  }

  async function makeKeyAndCapsule(recipientSigner, senderAddr, keyHex = "a5".repeat(32)) {
    const kp = await generateAsymmetricKeyPair(false);
    const pubJwk = await exportPublicKey(kp.publicKey);
    const pubStr = typeof pubJwk === "string" ? pubJwk : JSON.stringify(pubJwk);
    const capsule = await packageKeyCapsule(keyHex, pubJwk, recipientSigner.address, senderAddr);
    return { kp, pubJwk, pubStr, capsule };
  }

  beforeEach(async function () {
    ({ ethers } = await hre.network.create());
    [owner, seller, buyer, buyer2, newOwner] = await ethers.getSigners();

    const TokenF = await ethers.getContractFactory("GenomicToken");
    token = await TokenF.deploy(owner.address);
    await token.waitForDeployment();

    const NftF = await ethers.getContractFactory("GenomicNFT");
    nft = await NftF.deploy(owner.address, 1000);
    await nft.waitForDeployment();

    const RegF = await ethers.getContractFactory("GenomicsRegistry");
    registry = await RegF.deploy(token.target, nft.target, owner.address);
    await registry.waitForDeployment();
    await (await nft.connect(owner).setRegistryContract(registry.target)).wait();
    escrowEngine = await ethers.getContractAt("GenomicsEscrowEngine", await registry.escrowEngine());

    for (const u of [buyer, buyer2, newOwner]) {
      await (await token.connect(owner).transfer(u.address, ethers.parseEther("5000"))).wait();
      await (await token.connect(u).approve(registry.target, ethers.MaxUint256)).wait();
    }
  });

  // =========================================================================
  // PART 1: REPAUSE_COOLDOWN = 15m + Single-Pause Exact Grace (Closes SW-V8-S1-H01/H02/H03)
  // =========================================================================
  it("Part 1 (REPAUSE_COOLDOWN=15m): enforces PauseCooldownActive() while activeEscrowCount>0, 0s GDPR Revoke, 0s non-escrow pause, and closes SW-V8-S1-H01/H02/H03", async function () {
    const k1 = await makeKeyAndCapsule(buyer, seller.address);
    const k2 = await makeKeyAndCapsule(buyer2, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(k1.pubStr)).wait();
    await (await registry.connect(buyer2).registerResearcherPublicKey(k2.pubStr)).wait();

    // 1A. Non-escrow Active <-> Paused (activeEscrowCount == 0) has 0s cooldown!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w9-s1-noescrow"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    expect(await escrowEngine.activeEscrowCount(1n)).to.equal(0n);
    for (let i = 0; i < 3; i++) {
      await (await registry.connect(seller).updateDataStatus(1n, 1)).wait();
      await (await registry.connect(seller).updateDataStatus(1n, 0)).wait();
    }

    // 1B. SW-V8-S1-H01 / BOOST-V8-S1-H02 / S1-V8-02: O2 pauses 50h -> unpauses -> transfers back to O1 ->
    // O1 tries re-pause inside 15m grace -> REVERTS PauseCooldownActive() (zero backward snap!);
    // meanwhile Active -> Revoked GDPR Art. 17 ALWAYS succeeds with 0s cooldown!
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    expect(await escrowEngine.activeEscrowCount(1n)).to.equal(1n);
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, k1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 1n)).wait();

    await advanceTime(100);
    await (await registry.connect(newOwner).updateDataStatus(1n, 1)).wait();
    await advanceTime(50 * 3600);
    const u1b = await (await registry.connect(newOwner).updateDataStatus(1n, 0)).wait();
    const u1bTs = BigInt((await ethers.provider.getBlock(u1b.blockNumber)).timestamp);
    expect(await registry.getEscrowLockDeadline(1n, buyer.address)).to.equal(u1bTs + 900n);

    await (await nft.connect(newOwner).transferFrom(newOwner.address, seller.address, 1n)).wait();
    await expect(registry.connect(seller).updateDataStatus(1n, 1)).to.be.revertedWithCustomError(
      registry,
      "PauseCooldownActive"
    );
    await advanceTime(890);
    await expect(registry.connect(seller).updateDataStatus(1n, 1)).to.be.revertedWithCustomError(
      registry,
      "PauseCooldownActive"
    );
    // GDPR Art. 17 Active -> Revoked MUST succeed with 0s cooldown even inside REPAUSE_COOLDOWN!
    await (await registry.connect(seller).updateDataStatus(1n, 2)).wait();
    // Same-seller revoked during active grace -> buyer claims 100% refund & activeEscrowCount drops to 0!
    await (await registry.connect(buyer).claimEscrowRefund(1n)).wait();
    expect(await escrowEngine.activeEscrowCount(1n)).to.equal(0n);

    // 1C. SW-V8-S1-H02 / BOOST-V8-S1-H01 / S1-V8-01: Pre-delivery 1s pause + Multi-buyer isolation (zero poisoning!)
    await (await registry.connect(seller).registerGenomicData(ethers.id("w9-s1-multibuyer"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(seller).updateDataStatus(2n, 1)).wait();
    await advanceTime(1);
    await (await registry.connect(seller).updateDataStatus(2n, 0)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(2n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(2n, buyer.address, k1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 2n)).wait();
    await advanceTime(100);
    await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait();
    await advanceTime(50 * 3600);
    const u1c = await (await registry.connect(newOwner).updateDataStatus(2n, 0)).wait();
    const u1cTs = BigInt((await ethers.provider.getBlock(u1c.blockNumber)).timestamp);

    // Buyer2 enters & receives capsule right after O2 unpauses -> MUST NOT inherit Buyer1's pause/grace!
    await (await registry.connect(buyer2).grantAccessWithEscrow(2n, DURATION_24H, PRICE)).wait();
    const delB2 = await (await registry.connect(newOwner).storeTransformedCapsule(2n, buyer2.address, k2.capsule)).wait();
    const delB2Ts = BigInt((await ethers.provider.getBlock(delB2.blockNumber)).timestamp);
    expect(await escrowEngine.activeEscrowCount(2n)).to.equal(2n);
    expect(await registry.getEscrowLockDeadline(2n, buyer.address)).to.equal(u1cTs + 900n);
    expect(await registry.getEscrowLockDeadline(2n, buyer2.address)).to.equal(delB2Ts + BigInt(DURATION_24H));

    // After 15m + 5s, Buyer1 settles (activeEscrowCount -> 1) while Buyer2 still has ~23h45m!
    await advanceTime(905);
    await (await registry.connect(seller).releaseEscrow(2n, buyer.address)).wait();
    expect(await escrowEngine.activeEscrowCount(2n)).to.equal(1n);
    await expect(registry.connect(newOwner).releaseEscrow(2n, buyer2.address)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowActive"
    );
    await (await registry.connect(buyer2).confirmCapsuleAndReleaseEscrow(2n)).wait();
    expect(await escrowEngine.activeEscrowCount(2n)).to.equal(0n);
    // Once all escrows settle (activeEscrowCount == 0), rapid pause/unpause has 0s cooldown again!
    await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait();
    await (await registry.connect(newOwner).updateDataStatus(2n, 0)).wait();
    await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait();
    await (await registry.connect(newOwner).updateDataStatus(2n, 0)).wait();

    // 1D. SW-V8-S1-H03 / BOOST-V8-S1-M01: O2 1s-seed + 50h pause loop -> EVEN IF O2 front-runs re-pause at exact
    // cooldown expiry (unpause + 900s), O1 STILL releases immediately & post-cooldown 25h pause causes ZERO resurrection!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w9-s1-no-o2-loop"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(3n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(3n, buyer.address, k1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 3n)).wait();
    await advanceTime(100);
    await (await registry.connect(newOwner).updateDataStatus(3n, 1)).wait();
    await advanceTime(50 * 3600);
    const u1d = await (await registry.connect(newOwner).updateDataStatus(3n, 0)).wait();
    const u1dTs = BigInt((await ethers.provider.getBlock(u1d.blockNumber)).timestamp);

    await ethers.provider.send("evm_setNextBlockTimestamp", [Number(u1dTs) + 899]);
    await expect(registry.connect(newOwner).updateDataStatus(3n, 1)).to.be.revertedWithCustomError(
      registry,
      "PauseCooldownActive"
    );
    // Exact second cooldown ends (u1dTs + 900): even if O2 re-pauses immediately, grace ALREADY expired -> O1 releases cleanly!
    await ethers.provider.send("evm_setNextBlockTimestamp", [Number(u1dTs) + 900]);
    await (await registry.connect(newOwner).updateDataStatus(3n, 1)).wait();
    const sBalBefore = await token.balanceOf(seller.address);
    await (await registry.connect(seller).releaseEscrow(3n, buyer.address)).wait();
    expect(await token.balanceOf(seller.address)).to.equal(sBalBefore + PRICE);
    expect(await escrowEngine.activeEscrowCount(3n)).to.equal(0n);
  });

  // =========================================================================
  // PART 2: S2 Gateway Hardening (SW-V8-S2-M01, L01/BOOST-L01, L02/TW-L01, L03/TW-L02)
  // =========================================================================
  it("Part 2 (SW-V8-S2-M01, L01..L03, TW-V8-S2-L01..L02, BOOST-V8-S2-L01): closes cold-seeded leaf hijacking (Probe B), pre-commit race (Probe A), orphan leaf bump (Probe C), multi-hop transfer stranding, and strict SIWE URI path binding", function () {
    const pyProbe = `
import hashlib, http.client, io, os, sys, tempfile, threading, time
sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw
from eth_account import Account
from eth_account.messages import encode_defunct

CHAIN_ID = 31337
REGISTRY = "0x0000000000000000000000000000000000000001"
now_ts = int(time.time())

ALICE_ACCT = Account.create()
ATTACKER_ACCT = Account.create()
ALICE = "0x1111111111111111111111111111111111111111"
MALLORY = "0x0000000000000000000000000000000000000002" # lexicographically < BOB!
BOB = "0x2222222222222222222222222222222222222222"
CHARLIE = "0xcccccccccccccccccccccccccccccccccccccccc" # lexicographically > BOB!
DAVE = "0xdddddddddddddddddddddddddddddddddddddddd"

ROOT_A = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
ROOT_B = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
ROOT_D = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"
LEAF = "QmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR"
LEAF_D = "QmNrgEMcUygbKzZeZgYFosdd27VE9KnWbyUD73bKZJ3bGi"
ORPH_R1 = "QmWATWQ7fVPP2EFGu71UkfnqhYXDYH566qy47CnJDgvs8u"
ORPH_L1 = "QmSoLPppuBtQSGwKDZT2M73ULpjvfd3aZ6ha4oFGL1KrGM"

MH_A = gw.extract_canonical_multihash(ROOT_A)
MH_B = gw.extract_canonical_multihash(ROOT_B)
MH_D = gw.extract_canonical_multihash(ROOT_D)
MH_L = gw.extract_canonical_multihash(LEAF)
MH_LD = gw.extract_canonical_multihash(LEAF_D)
MH_OR1 = gw.extract_canonical_multihash(ORPH_R1)
MH_OL1 = gw.extract_canonical_multihash(ORPH_L1)

SHA_A = hashlib.sha256(b"W9_ALICE_A").hexdigest()
SHA_B = hashlib.sha256(b"W9_BOB_B").hexdigest()
SHA_O = hashlib.sha256(b"W9_ORPH_1").hexdigest()

with tempfile.TemporaryDirectory() as td:
    # ------------------------------------------------------------------
    # Probe B (SW-V8-S2-M01): Cold-seeded sha_verified=0 root + Mallory dataId=99 (MALLORY < BOB)
    # MUST NOT hijack LEAF or pin-lock revoked ALICE's MH_D!
    # ------------------------------------------------------------------
    db_b = os.path.join(td, "probe_b.sqlite")
    lim_b = gw.UploadRateLimiter(db_path=db_b)
    ok_a, _, tok_a = lim_b.reserve(ALICE, 100, now_ts - 30, client_ip="127.0.0.1")
    assert ok_a and lim_b.commit(tok_a, 100, now_ts - 30, cid=ROOT_A, multihash=MH_A, child_multihashes={MH_L}, content_sha256=SHA_A)
    # ROOT_B has NO sha_verified > 0 row (cold-seeded deploy.js / sha_verified=0)!
    lim_b.backfill_upload_provenance([(MH_B, BOB, "")])
    lim_b.backfill_upload_provenance([(MH_D, ALICE, "")])

    class ProbeBKubo:
        def __init__(self):
            self.pins = {ROOT_A: 100, ROOT_B: 100, ROOT_D: 100}
            self.refs = {ROOT_A: [LEAF], ROOT_B: [LEAF], ROOT_D: [LEAF_D]}
        def list_recursive_pins(self): return list(self.pins.keys())
        def list_dag_refs(self, cid):
            if cid not in self.pins:
                raise FileNotFoundError(cid)
            return list(self.refs.get(cid, []))
        def unpin_cid(self, cid): return self.pins.pop(cid, None) is not None
        def run_gc(self): return True

    class ProbeBReg:
        def __init__(self):
            # Intentionally unsorted order (dataId=99 Mallory BEFORE dataId=2 Bob!)
            self.items = [
                {"dataId": 99, "tokenId": 99, "currentOwner": MALLORY, "originalCreator": MALLORY, "status": 0, "rawCid": ROOT_B, "summaryCid": ROOT_D, "metadataCid": ""},
                {"dataId": 1, "tokenId": 1, "currentOwner": ALICE, "originalCreator": ALICE, "status": 2, "rawCid": ROOT_A, "summaryCid": "", "metadataCid": "", "rawDataHash": "0x" + SHA_A},
                {"dataId": 2, "tokenId": 2, "currentOwner": BOB, "originalCreator": BOB, "status": 0, "rawCid": ROOT_B, "summaryCid": "", "metadataCid": ""},
                {"dataId": 3, "tokenId": 3, "currentOwner": ALICE, "originalCreator": ALICE, "status": 2, "rawCid": ROOT_D, "summaryCid": "", "metadataCid": ""},
            ]
        def get_block_number(self): return 10
        def get_status_updated_events(self, f, t): return [{"dataId": 1, "newStatus": 2, "blockNumber": 10}]
        def get_all_datasets(self): return list(self.items)
        def get_genomic_data(self, did): return next(d for d in self.items if d["dataId"] == int(did))
        def get_original_creator(self, tid): return next(d["originalCreator"] for d in self.items if d["tokenId"] == int(tid))

    kubo_b = ProbeBKubo()
    reg_b = ProbeBReg()
    rec_b = gw.GdprErasureReconciler(reg_b, kubo_b, start_block=1, db_path=db_b, now_fn=lambda: now_ts)
    rec_b.reconcile_once()
    assert lim_b.get_upload_provenance(MH_L) == BOB, f"Probe B FAIL: LEAF hijacked by Mallory: {lim_b.get_upload_provenance(MH_L)}"
    still_mhs, ok_ref = rec_b._collect_still_referenced_mhs()
    assert ok_ref and MH_D not in still_mhs and MH_LD not in still_mhs, f"Probe B FAIL: Mallory pin-locked revoked cold-seeded MH_D: {still_mhs}"
    lim_b._conn.close(); rec_b._conn.close()

    # ------------------------------------------------------------------
    # Probe C (SW-V8-S2-L02): Orphan leaf with same-owner bumped created_at > cutoff purges cleanly!
    # ------------------------------------------------------------------
    db_c = os.path.join(td, "probe_c.sqlite")
    lim_c = gw.UploadRateLimiter(db_path=db_c)
    ok_o1, _, tok_o1 = lim_c.reserve(ALICE, 100, now_ts - 7200, client_ip="127.0.0.1")
    assert ok_o1 and lim_c.commit(tok_o1, 100, now_ts - 7200, cid=ORPH_R1, multihash=MH_OR1, child_multihashes={MH_OL1}, content_sha256=SHA_O)
    # Simulate same-owner bumped created_at (> cutoff = now_ts - 3600) on the sha_verified=2 leaf!
    lim_c._conn.execute("UPDATE upload_provenance SET created_at = ? WHERE multihash = ?", (float(now_ts - 1800), MH_OL1))
    lim_c._conn.commit()

    class ProbeCKubo:
        def __init__(self):
            self.pins = {ORPH_R1: 100}
            self.refs = {ORPH_R1: [ORPH_L1]}
        def list_recursive_pins(self): return list(self.pins.keys())
        def list_dag_refs(self, cid):
            if cid not in self.pins: raise FileNotFoundError(cid)
            return list(self.refs.get(cid, []))
        def unpin_cid(self, cid): return self.pins.pop(cid, None) is not None
        def run_gc(self): return True

    class EmptyReg:
        def get_block_number(self): return 10
        def get_status_updated_events(self, f, t): return []
        def get_all_datasets(self): return []

    rec_c = gw.GdprErasureReconciler(EmptyReg(), ProbeCKubo(), start_block=1, db_path=db_c, orphan_pin_ttl_sec=3600, now_fn=lambda: now_ts)
    res_c = rec_c.reconcile_once()
    assert res_c["gcRan"] is True and res_c["gcPending"] is False
    assert lim_c.get_upload_provenance(MH_OR1) is None
    assert lim_c.get_upload_provenance(MH_OL1) is None, f"Probe C FAIL: bumped-ts orphan leaf stranded: {lim_c.get_upload_provenance(MH_OL1)}"
    lim_c._conn.close(); rec_c._conn.close()

    # ------------------------------------------------------------------
    # TW-V8-S2-L01: Multi-hop NFT transfer (BOB -> CHARLIE -> DAVE) + full revocation!
    # ------------------------------------------------------------------
    db_mh = os.path.join(td, "multihop.sqlite")
    lim_mh = gw.UploadRateLimiter(db_path=db_mh)
    ok_m1, _, tok_m1 = lim_mh.reserve(ALICE, 100, now_ts - 50, client_ip="127.0.0.1")
    assert ok_m1 and lim_mh.commit(tok_m1, 100, now_ts - 50, cid=ROOT_A, multihash=MH_A, child_multihashes={MH_L}, content_sha256=SHA_A)
    ok_m2, _, tok_m2 = lim_mh.reserve(BOB, 100, now_ts - 40, client_ip="127.0.0.1")
    assert ok_m2 and lim_mh.commit(tok_m2, 100, now_ts - 40, cid=ROOT_B, multihash=MH_B, child_multihashes={MH_L}, content_sha256=SHA_B)

    class MhKubo:
        def __init__(self):
            self.pins = {ROOT_A: 100, ROOT_B: 100}
            self.refs = {ROOT_A: [LEAF], ROOT_B: [LEAF]}
        def list_recursive_pins(self): return list(self.pins.keys())
        def list_dag_refs(self, cid):
            if cid not in self.pins: raise FileNotFoundError(cid)
            return list(self.refs.get(cid, []))
        def unpin_cid(self, cid): return self.pins.pop(cid, None) is not None
        def run_gc(self): return True

    class MhReg:
        def __init__(self):
            self.block = 10
            self.events = [{"dataId": 1, "newStatus": 2, "blockNumber": 10}]
            # Hop 1: BOB transferred dataId=2 to CHARLIE (CHARLIE > BOB lexicographically!)
            self.items = [
                {"dataId": 1, "tokenId": 1, "currentOwner": ALICE, "originalCreator": ALICE, "status": 2, "rawCid": ROOT_A, "summaryCid": "", "metadataCid": "", "rawDataHash": "0x" + SHA_A},
                {"dataId": 2, "tokenId": 2, "currentOwner": CHARLIE, "originalCreator": BOB, "status": 0, "rawCid": ROOT_B, "summaryCid": "", "metadataCid": "", "rawDataHash": "0x" + SHA_B},
            ]
        def get_block_number(self): return self.block
        def get_status_updated_events(self, f, t): return [e for e in self.events if f <= e["blockNumber"] <= t]
        def get_all_datasets(self): return list(self.items)
        def get_genomic_data(self, did): return next(d for d in self.items if d["dataId"] == int(did))
        def get_original_creator(self, tid): return next(d["originalCreator"] for d in self.items if d["tokenId"] == int(tid))

    kubo_mh = MhKubo(); reg_mh = MhReg()
    rec_mh = gw.GdprErasureReconciler(reg_mh, kubo_mh, start_block=1, db_path=db_mh, now_fn=lambda: now_ts)
    rec_mh.reconcile_once()
    # Lowest active dataId=2's live nftOwner CHARLIE MUST be preferred over lexicographic BOB!
    assert lim_mh.get_upload_provenance(MH_L) == CHARLIE, f"TW-V8-S2-L01 Hop1 FAIL: expected CHARLIE, got {lim_mh.get_upload_provenance(MH_L)}"

    # Hop 2: CHARLIE transfers dataId=2 to DAVE, then DAVE revokes dataId=2 -> LEAF MUST purge cleanly (not stranded on CHARLIE)!
    reg_mh.items[1]["currentOwner"] = DAVE
    reg_mh.items[1]["status"] = 2
    reg_mh.block = 20
    reg_mh.events.append({"dataId": 2, "newStatus": 2, "blockNumber": 20})
    rec_mh.reconcile_once()
    assert lim_mh.get_upload_provenance(MH_B) is None
    assert lim_mh.get_upload_provenance(MH_L) is None, f"TW-V8-S2-L01 Hop2 FAIL: LEAF stranded on intermediate owner: {lim_mh.get_upload_provenance(MH_L)}"
    lim_mh._conn.close(); rec_mh._conn.close()

# ------------------------------------------------------------------
# Probe A (SW-V8-S2-L01 / BOOST-V8-S2-L01): Pre-commit in-flight unauth GET returns 401!
# ------------------------------------------------------------------
ROOT_BYTES = b"W9_ALICE_PRECOMMIT_ROOT_DATA"
LEAF_BYTES = b"W9_ALICE_PRECOMMIT_LEAF_DATA"
LEGIT_META_BYTES = b'{"phenopacketSchemaVersion":"2.0.0","cohort":"w9-probe-a"}'

class ProbeAKubo:
    def __init__(self):
        self.blobs = {ROOT_D: LEGIT_META_BYTES}
        self.pins = {ROOT_D: len(LEGIT_META_BYTES)}
        self.refs = {ROOT_A: [LEAF]}
    def list_dag_refs(self, cid):
        if cid not in self.blobs: raise FileNotFoundError(cid)
        return list(self.refs.get(cid, []))
    def open_cid_stream(self, cid):
        if cid not in self.blobs: raise FileNotFoundError(cid)
        return io.BytesIO(self.blobs[cid])
    def add_stream(self, stream, filename, length, cid_version=1, pin=True, only_hash=False):
        data = stream.read()
        if not only_hash:
            self.blobs[ROOT_A] = ROOT_BYTES
            self.blobs[LEAF] = LEAF_BYTES
            if pin:
                self.pins[ROOT_A] = len(data)
        return {"cid": ROOT_A, "size": len(data)}
    def pin_cid(self, cid): self.pins[cid] = len(self.blobs.get(cid, b"")); return True
    def unpin_cid(self, cid): self.pins.pop(cid, None); return True

class ProbeAReg:
    def get_all_datasets(self):
        return [
            {"dataId": 1, "tokenId": 1, "currentOwner": ATTACKER_ACCT.address, "originalCreator": ATTACKER_ACCT.address, "status": 0, "rawCid": "", "summaryCid": "", "metadataCid": LEAF},
            {"dataId": 2, "tokenId": 2, "currentOwner": ALICE_ACCT.address, "originalCreator": ALICE_ACCT.address, "status": 0, "rawCid": "", "summaryCid": "", "metadataCid": ROOT_D},
        ]
    def get_genomic_data(self, did): return next(d for d in self.get_all_datasets() if d["dataId"] == int(did))
    def get_original_creator(self, tid): return next(d["originalCreator"] for d in self.get_all_datasets() if d["tokenId"] == int(tid))
    def has_active_access(self, did, addr): return False
    def check_uploader_eligibility(self, addr): return True, "ok"

srv_a = gw.create_gateway_server(
    host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
    registry_adapter=ProbeAReg(), kubo_adapter=ProbeAKubo(), upload_policy="open-dev",
    state_db_path=":memory:", now_fn=lambda: now_ts,
)
port_a = srv_a.server_address[1]
threading.Thread(target=srv_a.serve_forever, daemon=True).start()
try:
    c_warm = http.client.HTTPConnection("127.0.0.1", port_a, timeout=5)
    c_warm.request("GET", f"/ipfs/{ROOT_D}")
    r_w = c_warm.getresponse(); assert r_w.status == 200 and r_w.read() == LEGIT_META_BYTES
    c_warm.close()

    at_precommit = threading.Event()
    allow_commit = threading.Event()
    orig_commit = srv_a.gateway_upload_limiter.commit
    def paused_commit(*args, **kwargs):
        at_precommit.set()
        allow_commit.wait(timeout=5.0)
        return orig_commit(*args, **kwargs)
    srv_a.gateway_upload_limiter.commit = paused_commit

    up_result = {}
    def do_alice_upload():
        sha = hashlib.sha256(ROOT_BYTES).hexdigest()
        nonce = "w9-probe-a-upload-01"
        msg = gw.build_siwe_upload_message(CHAIN_ID, REGISTRY, sha, ALICE_ACCT.address, now_ts, nonce)
        sig = ALICE_ACCT.sign_message(encode_defunct(text=msg)).signature.hex()
        hdrs = {
            "X-GenoChain-Address": ALICE_ACCT.address,
            "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
            "X-GenoChain-Timestamp": str(now_ts),
            "X-GenoChain-Nonce": nonce,
            "X-GenoChain-Content-Sha256": sha,
            "Content-Type": "application/octet-stream",
            "Content-Length": str(len(ROOT_BYTES)),
        }
        cu = http.client.HTTPConnection("127.0.0.1", port_a, timeout=10)
        cu.request("POST", "/api/v0/upload", body=ROOT_BYTES, headers=hdrs)
        ru = cu.getresponse(); up_result["status"] = ru.status; up_result["body"] = ru.read()
        cu.close()

    t_up = threading.Thread(target=do_alice_upload)
    t_up.start()
    assert at_precommit.wait(timeout=5.0), "Probe A setup failed: upload never reached pre-commit barrier"

    # Inside the exact Kubo-pin -> SQLite-commit window: force a catalog refresh AND issue unauth GET /ipfs/<LEAF>!
    srv_a.gateway_catalog_index._run_refresh_if_needed(force_authoritative=True)
    c_atk = http.client.HTTPConnection("127.0.0.1", port_a, timeout=5)
    c_atk.request("GET", f"/ipfs/{LEAF}")
    r_pre = c_atk.getresponse(); r_pre.read()
    assert r_pre.status == 401, f"Probe A FAIL: pre-commit unauth GET leaked HTTP {r_pre.status}!"

    allow_commit.set()
    t_up.join(timeout=5.0)
    assert up_result.get("status") == 200, f"Probe A upload failed: {up_result}"
    with srv_a.gateway_catalog_index._lock:
        assert not srv_a.gateway_catalog_index._inflight_private_mhs, "Probe A FAIL: _inflight_private_mhs leaked!"

    # Post-commit unauth GET MUST also return 401!
    c_atk.request("GET", f"/ipfs/{LEAF}")
    r_post = c_atk.getresponse(); r_post.read()
    assert r_post.status == 401, f"Probe A post-commit FAIL: HTTP {r_post.status}"
    c_atk.close()
finally:
    srv_a.shutdown(); srv_a.server_close()

# ------------------------------------------------------------------
# SW-V8-S2-L03 / TW-V8-S2-L02: Strict SIWE URI path binding!
# ------------------------------------------------------------------
BLOB = b"W9_STRICT_SIWE_URI_CIPHERTEXT"
class UriKubo:
    def open_cid_stream(self, cid): return io.BytesIO(BLOB)
    def list_dag_refs(self, cid): return []
class UriReg:
    def get_all_datasets(self):
        return [{"dataId": 1, "tokenId": 1, "currentOwner": ALICE_ACCT.address, "originalCreator": ALICE_ACCT.address, "status": 0, "rawCid": ROOT_A, "summaryCid": "", "metadataCid": ""}]
    def get_genomic_data(self, did): return self.get_all_datasets()[0]
    def get_original_creator(self, tid): return ALICE_ACCT.address
    def has_active_access(self, did, addr): return False

def make_uri_hdrs(uri_str, nonce):
    msg = gw.build_siwe_auth_message(CHAIN_ID, REGISTRY, 1, ROOT_A, ALICE_ACCT.address, now_ts, nonce, domain="gw.genochain.test", uri=uri_str)
    sig = ALICE_ACCT.sign_message(encode_defunct(text=msg)).signature.hex()
    return {
        "Host": "gw.genochain.test",
        "X-GenoChain-Data-Id": "1",
        "X-GenoChain-Address": ALICE_ACCT.address,
        "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
        "X-GenoChain-Timestamp": str(now_ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Domain": "gw.genochain.test",
        "X-GenoChain-Uri": uri_str,
    }

srv_u = gw.create_gateway_server(
    host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
    registry_adapter=UriReg(), kubo_adapter=UriKubo(),
    expected_siwe_domain="gw.genochain.test", state_db_path=":memory:", now_fn=lambda: now_ts,
)
port_u = srv_u.server_address[1]
threading.Thread(target=srv_u.serve_forever, daemon=True).start()
try:
    cu = http.client.HTTPConnection("127.0.0.1", port_u, timeout=5)
    for label, req_path, signed_uri, expected_status in [
        ("v1_match", f"/v1/ipfs/{ROOT_A}", f"https://gw.genochain.test/v1/ipfs/{ROOT_A}", 200),
        ("v1_with_bare_uri", f"/v1/ipfs/{ROOT_A}", f"https://gw.genochain.test/ipfs/{ROOT_A}", 401),
        ("bare_with_v1_uri", f"/ipfs/{ROOT_A}", f"https://gw.genochain.test/v1/ipfs/{ROOT_A}", 401),
        ("bare_with_evil_prefix", f"/ipfs/{ROOT_A}", f"https://gw.genochain.test/evil/ipfs/{ROOT_A}", 401),
        ("bare_match", f"/ipfs/{ROOT_A}", f"https://gw.genochain.test/ipfs/{ROOT_A}", 200),
    ]:
        cu.request("GET", req_path, headers=make_uri_hdrs(signed_uri, f"w9-uri-{label}-01"))
        resp = cu.getresponse(); resp.read()
        assert resp.status == expected_status, f"SIWE URI {label} FAIL: expected {expected_status}, got {resp.status}"
    cu.close()
finally:
    srv_u.shutdown(); srv_u.server_close()

# Configured gateway_base_path="/proxy" ONLY accepts /proxy/ipfs/<cid> and rejects bare & /evil!
srv_p = gw.create_gateway_server(
    host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
    registry_adapter=UriReg(), kubo_adapter=UriKubo(),
    expected_siwe_domain="gw.genochain.test", gateway_base_path="/proxy",
    state_db_path=":memory:", now_fn=lambda: now_ts,
)
port_p = srv_p.server_address[1]
threading.Thread(target=srv_p.serve_forever, daemon=True).start()
try:
    cp = http.client.HTTPConnection("127.0.0.1", port_p, timeout=5)
    for label, signed_uri, expected_status in [
        ("proxy_match", f"https://gw.genochain.test/proxy/ipfs/{ROOT_A}", 200),
        ("proxy_bare_reject", f"https://gw.genochain.test/ipfs/{ROOT_A}", 401),
        ("proxy_evil_reject", f"https://gw.genochain.test/evil/ipfs/{ROOT_A}", 401),
    ]:
        cp.request("GET", f"/ipfs/{ROOT_A}", headers=make_uri_hdrs(signed_uri, f"w9-pxy-{label}-1"))
        resp = cp.getresponse(); resp.read()
        assert resp.status == expected_status, f"SIWE base_path {label} FAIL: expected {expected_status}, got {resp.status}"
    cp.close()
finally:
    srv_p.shutdown(); srv_p.server_close()

print("W9_PART2_S2_OK")
`;
    const run = spawnSync(PYTHON_BIN, ["-c", pyProbe], { encoding: "utf8" });
    expect(run.status, `Part 2 gateway probe failed:\nSTDOUT:\n${run.stdout}\nSTDERR:\n${run.stderr}`).to.equal(0);
    expect(run.stdout).to.include("W9_PART2_S2_OK");
  });

  // =========================================================================
  // PART 3: S5 & S4 Low Polish (SW-V8-S5-L01..L04, TW-V8-S5-L01, TW-V8-S4-L01)
  // =========================================================================
  it("Part 3 (SW-V8-S5-L01..L04, TW-V8-S5-L01, TW-V8-S4-L01): hardens CCCD/ext filename hygiene, bountyId=0, Phenopacket build+depth>24 fail-closed, Object.create(null) PDF, and stray HTML closing tags", function () {
    // SW-V8-S5-L01: Pure-digit 12-digit CCCD / 16-digit numeric DONOR_ IDs & arbitrary non-allowlisted extensions dropped!
    expect(sanitizeNonPiiUploadFilename("DONOR_0123456789AB_raw.enc", "payload", ".enc")).to.equal("DONOR_0123456789AB_raw.enc");
    expect(sanitizeNonPiiUploadFilename("DONOR_012345678901_raw.enc", "payload", ".enc")).to.match(/^genochain_artifact_[0-9a-f]{8}\.enc$/);
    expect(sanitizeNonPiiUploadFilename("DONOR_1234567890123456.enc", "payload", ".enc")).to.match(/^genochain_artifact_[0-9a-f]{8}\.enc$/);
    expect(sanitizeNonPiiUploadFilename("phenopacket_DONOR_123456789012.json", "payload", ".json")).to.match(/^genochain_artifact_[0-9a-f]{8}\.json$/);
    for (const sneakyExt of ["payload.johndoe", "payload.19990101", "payload.mrn12345", "John_Doe.19990101"]) {
      const cleaned = sanitizeNonPiiUploadFilename(sneakyExt, "payload", "");
      expect(cleaned, `Sneaky suffix leaked for ${sneakyExt}: ${cleaned}`).to.match(/^genochain_artifact_[0-9a-f]{8}$/);
    }
    expect(sanitizeNonPiiUploadFilename("payload.vcf", "payload", "")).to.equal("payload.vcf");
    expect(sanitizeNonPiiUploadFilename("John_Doe.c4gh", "payload", "")).to.match(/^genochain_artifact_[0-9a-f]{8}\.c4gh$/);

    // SW-V8-S5-L02: parseExternalGroth16Proof accepts standalone bountyId=0 while rejecting negative/non-integer/NaN/Infinity
    const baseProof = {
      proof: { a: ["1", "2"], b: [["3", "4"], ["5", "6"]], c: ["7", "8"] },
      variantCommitment: "0x" + "11".repeat(32),
    };
    expect(parseExternalGroth16Proof({ ...baseProof, bountyId: 0 }).bountyId).to.equal(0);
    expect(parseExternalGroth16Proof({ ...baseProof, bountyId: "0" }).bountyId).to.equal(0);
    for (const badBounty of [-1, "-1", 1.5, NaN, Infinity, true, {}, "abc"]) {
      expect(() => parseExternalGroth16Proof({ ...baseProof, bountyId: badBounty })).to.throw();
    }

    // SW-V8-S5-L03 & TW-V8-S5-L01: buildPhenopacket() rejects prohibited consequence/ancestry/platform AND depth>24 fails closed!
    const validBase = {
      subjectId: "DONOR_0123456789AB",
      disease: "Benign population variant",
      diseaseCurie: "SO:0000694",
      variants: [{ gene: "ALDH2", rsId: "rs671", pathogenicity: "BENIGN", interpretationStatus: "CONTRIBUTORY" }],
      rawCid: CID_A,
      rawDataHash: "0x" + "aa".repeat(32),
    };
    expect(() => buildPhenopacket({ ...validBase, consequence: "PATHOGENIC" })).to.throw(/INV-11/);
    expect(() => buildPhenopacket({ ...validBase, ancestry: "NCIT:C3262" })).to.throw(/INV-11/);
    expect(() => buildPhenopacket({ ...validBase, platform: "CAUSATIVE" })).to.throw(/INV-11/);
    // Even without rawCid, prohibited consequence/platform MUST be rejected!
    expect(() => buildPhenopacket({ ...validBase, rawCid: "", consequence: "PATHOGENIC" })).to.throw(/INV-11/);
    expect(() => buildPhenopacket({ ...validBase, rawCid: "", platform: "CAUSATIVE" })).to.throw(/INV-11/);

    const deepPp = buildPhenopacket(validBase);
    let cursor = {};
    deepPp.extraNesting = cursor;
    for (let d = 0; d < 25; d++) {
      cursor.next = d === 24 ? "NCIT:C16355" : {};
      cursor = cursor.next;
    }
    const vDeep = validatePhenopacketSchema(deepPp);
    expect(vDeep.valid).to.equal(false);
    expect(vDeep.errors.join(" ")).to.include("nesting depth");

    // SW-V8-S5-L04: Object.create(null) fields in generateClinicalPdfReport() & normalizeVietnameseText() never throw TypeError!
    const nullProto = Object.create(null);
    expect(normalizeVietnameseText(nullProto)).to.equal("");
    const pdfBytes = generateClinicalPdfReport({
      subjectId: nullProto,
      disease: nullProto,
      gene: nullProto,
      variant: nullProto,
      date: nullProto,
      fontName: nullProto,
    });
    expect(pdfBytes).to.be.instanceOf(Uint8Array);
    expect(new TextDecoder("latin1").decode(pdfBytes.subarray(0, 8))).to.equal("%PDF-1.4");

    // TW-V8-S4-L01: sanitizeGenomicMetadata strips stray closing HTML tags while preserving balanced safe inline & VCF alleles!
    expect(sanitizeGenomicMetadata("<b onclick=alert(1)>hi</b>")).to.equal("hi");
    expect(sanitizeGenomicMetadata("</b>hi</span></a>")).to.equal("hi");
    expect(sanitizeGenomicMetadata("<b>ClinVar rs671</b> <DEL> <INS> <DUP> <INV> <CNV>")).to.equal(
      "<b>ClinVar rs671</b> <DEL> <INS> <DUP> <INV> <CNV>"
    );
  });
});
