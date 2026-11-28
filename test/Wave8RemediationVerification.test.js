import { expect } from "chai";
import hre from "hardhat";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import {
  generateAsymmetricKeyPair,
  exportPublicKey,
  packageKeyCapsule,
  importKeyFromHex,
  generateClinicalPdfReport,
  clearVaultMemoryCache,
  saveOwnerCapsulePersistent,
  getAllOwnerCapsulesPersistent,
} from "../crypto/client_crypto.js";
import { parseExternalGroth16Proof } from "../crypto/zk/groth16_prover.js";
import {
  sanitizeNonPiiUploadFilename,
  buildSiweGatewayHeaders,
  uploadToPrivateGateway,
  pinFileToKubo,
  uploadEncryptedRawData,
  uploadEncryptedSummaryReport,
  uploadPhenopacketMetadata,
  pinFileToPinata,
} from "../ipfs/pinata_uploader.js";
import {
  buildPhenopacket,
  validatePhenopacketSchema,
} from "../ipfs/phenopacket_builder.js";

const CID_A = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
const CID_B = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx";
const CID_C = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ";
const URI_A = `ipfs://${CID_C}`;

const PYTHON_BIN = fs.existsSync(path.resolve(".venv/Scripts/python.exe"))
  ? path.resolve(".venv/Scripts/python.exe")
  : fs.existsSync(path.resolve(".venv/bin/python"))
    ? path.resolve(".venv/bin/python")
    : "python";

describe("Wave 8 Final Blocker-Zeroing & Low Polish Remediation Suite", function () {
  this.timeout(180000);

  let ethers;
  let owner, seller, buyer, buyer2, newOwner;
  let token, nft, registry;
  const PRICE = 100n * 10n ** 18n;
  const DURATION_30D = 30 * 24 * 3600;
  const DURATION_24H = 24 * 3600;

  async function advanceTime(seconds) {
    await ethers.provider.send("evm_increaseTime", [Number(seconds)]);
    await ethers.provider.send("evm_mine", []);
  }

  async function makeKeyAndCapsule(recipientSigner, senderAddr, keyHex = "99".repeat(32)) {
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

    for (const u of [buyer, buyer2, newOwner]) {
      await (await token.connect(owner).transfer(u.address, ethers.parseEther("5000"))).wait();
      await (await token.connect(u).approve(registry.target, ethers.MaxUint256)).wait();
    }
  });

  // =========================================================================
  // ITEM 1 (Teamwork S1-W7-01): Chronological Ring + Bounded Blackout Chaining
  // =========================================================================
  it("Item 1 (S1-W7-01): preserves full 15m grace on chained 23h blackout for BOTH O1 and O2, defeats K+4 kill-pulse & multi-hop bypass, and preserves Wave 5/6/7 anti-grief invariants", async function () {
    const k1 = await makeKeyAndCapsule(buyer, seller.address);
    const k2 = await makeKeyAndCapsule(buyer2, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(k1.pubStr)).wait();
    await (await registry.connect(buyer2).registerResearcherPublicKey(k2.pubStr)).wait();

    // Subcase 1A (O1 seller): 10s pause at rawBase - 1 -> wait 899s (crossing 300s boundary) -> 23h pause -> unpause => FULL 900s grace!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w8-s1-o1"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, k1.capsule)).wait();
    const rawBase1 = await registry.getEscrowLockDeadline(1n, buyer.address);

    await ethers.provider.send("evm_setNextBlockTimestamp", [Number(rawBase1) - 1]);
    await (await registry.connect(seller).updateDataStatus(1n, 1)).wait();
    await advanceTime(10);
    await (await registry.connect(seller).updateDataStatus(1n, 0)).wait();
    await advanceTime(898); // next tx lands +1s -> 899s Active (1s left of b0's 900s grace!)
    await (await registry.connect(seller).updateDataStatus(1n, 1)).wait();
    await advanceTime(23 * 3600);
    const u2O1 = await (await registry.connect(seller).updateDataStatus(1n, 0)).wait();
    const u2O1Ts = BigInt((await ethers.provider.getBlock(u2O1.blockNumber)).timestamp);

    expect(await registry.getEscrowLockDeadline(1n, buyer.address)).to.equal(u2O1Ts + 900n);
    await advanceTime(12); // +1 L1 block: release MUST STILL revert!
    await expect(registry.connect(seller).releaseEscrow(1n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowActive"
    );
    await (await registry.connect(buyer).disputeCapsule(1n)).wait();
    expect(await registry.escrowDisputed(1n, buyer.address)).to.equal(true);

    // Subcase 1B (O2 newOwner) + Subcase 1C (2nd-order K+4 1s kill-pulse defense!):
    // Align rawBase2 % 300 == 0 so a0 % 300 == 299 (b0 = K), a1 % 300 == 298 (b1 = K+3), and +2s lands in K+4!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w8-s1-o2-k4"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_24H, 1000)).wait();
    const blk0 = await ethers.provider.getBlock("latest");
    const pad0 = (298 - (Number(blk0.timestamp) % 300) + 300) % 300;
    if (pad0 > 0) await advanceTime(pad0);
    await (await registry.connect(buyer).grantAccessWithEscrow(2n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(2n, buyer.address, k1.capsule)).wait();
    const rawBase2 = await registry.getEscrowLockDeadline(2n, buyer.address);
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 2n)).wait();

    await ethers.provider.send("evm_setNextBlockTimestamp", [Number(rawBase2) - 1]);
    await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait(); // b0 = K
    await advanceTime(10);
    await (await registry.connect(newOwner).updateDataStatus(2n, 0)).wait();
    await advanceTime(898); // next tx lands at +899s Active -> b1 = K+3
    await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait();
    await advanceTime(23 * 3600);
    const u2O2 = await (await registry.connect(newOwner).updateDataStatus(2n, 0)).wait();
    const u2O2Ts = BigInt((await ethers.provider.getBlock(u2O2.blockNumber)).timestamp);
    expect(await registry.getEscrowLockDeadline(2n, buyer.address)).to.equal(u2O2Ts + 900n);
    expect(await registry.hasActiveAccess(2n, buyer.address)).to.equal(true);

    // 2nd-order K+4 kill-pulse: O2 waits 2s (crossing into K+4 which would evict b0 in a 4-bucket ring!) and fires 1s pause
    await advanceTime(2);
    await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait();
    await advanceTime(1);
    const u3O2 = await (await registry.connect(newOwner).updateDataStatus(2n, 0)).wait();
    const u3O2Ts = BigInt((await ethers.provider.getBlock(u3O2.blockNumber)).timestamp);
    expect(await registry.getEscrowLockDeadline(2n, buyer.address)).to.be.gte(u3O2Ts + 890n);
    await advanceTime(12);
    await expect(registry.connect(seller).releaseEscrow(2n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowActive"
    );
    await (await registry.connect(buyer).disputeCapsule(2n)).wait();
    expect(await registry.escrowDisputed(2n, buyer.address)).to.equal(true);

    // Subcase 1D (2nd-order 3-hop chain + kill-pulse): 10s -> 899s -> 15m -> 899s -> 15m -> 899s -> 22h -> 2s -> 1s kill-pulse!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w8-s1-3hop"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(3n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(3n, buyer.address, k1.capsule)).wait();
    const rawBase3 = await registry.getEscrowLockDeadline(3n, buyer.address);
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 3n)).wait();

    await ethers.provider.send("evm_setNextBlockTimestamp", [Number(rawBase3) - 1]);
    await (await registry.connect(newOwner).updateDataStatus(3n, 1)).wait();
    await advanceTime(10);
    await (await registry.connect(newOwner).updateDataStatus(3n, 0)).wait();
    for (const dur of [15 * 60, 15 * 60, 22 * 3600]) {
      await advanceTime(898);
      await (await registry.connect(newOwner).updateDataStatus(3n, 1)).wait();
      await advanceTime(dur);
      await (await registry.connect(newOwner).updateDataStatus(3n, 0)).wait();
    }
    const after3Hop = BigInt((await ethers.provider.getBlock("latest")).timestamp);
    expect(await registry.getEscrowLockDeadline(3n, buyer.address)).to.equal(after3Hop + 900n);
    // Immediate 1s kill-pulse after 3 hops MUST NOT snap deadline backwards!
    await advanceTime(2);
    await (await registry.connect(newOwner).updateDataStatus(3n, 1)).wait();
    await advanceTime(1);
    const uKill3 = await (await registry.connect(newOwner).updateDataStatus(3n, 0)).wait();
    const uKill3Ts = BigInt((await ethers.provider.getBlock(uKill3.blockNumber)).timestamp);
    expect(await registry.getEscrowLockDeadline(3n, buyer.address)).to.be.gte(uKill3Ts + 890n);
    // Once 15m5s Active elapses, seller releases cleanly!
    await advanceTime(15 * 60 + 5);
    await (await registry.connect(seller).releaseEscrow(3n, buyer.address)).wait();

    // Subcase 1E (Non-regression): Wave 5 2s pulsing, Wave 6 25h loop (after 24h credit exhausted), and BOOST-V6-S1-H1 no resurrection
    await (await registry.connect(seller).registerGenomicData(ethers.id("w8-s1-nonreg"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer2).grantAccessWithEscrow(4n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(4n, buyer2.address, k2.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 4n)).wait();
    // Exhaust 24h credit -> wait to 47h59m -> pause 2m -> wait 898s -> pause 25h -> wait 5s -> MUST release!
    await advanceTime(10);
    await (await registry.connect(newOwner).updateDataStatus(4n, 1)).wait();
    await advanceTime(DURATION_24H);
    await (await registry.connect(newOwner).updateDataStatus(4n, 0)).wait();
    await advanceTime(23 * 3600 + 58 * 60);
    await (await registry.connect(newOwner).updateDataStatus(4n, 1)).wait();
    await advanceTime(180);
    await (await registry.connect(newOwner).updateDataStatus(4n, 0)).wait();
    await advanceTime(898);
    await (await registry.connect(newOwner).updateDataStatus(4n, 1)).wait();
    await advanceTime(25 * 3600);
    await (await registry.connect(newOwner).updateDataStatus(4n, 0)).wait();
    await advanceTime(5);
    await (await registry.connect(seller).releaseEscrow(4n, buyer2.address)).wait();

    // Subcase 1F (2nd-order same-bucket resurrection attack): O2 short pause pre-expiry + post-expiry 15m pause
    // in the EXACT same 300s bucket MUST NOT resurrect an already-expired escrow (BOOST-V6-S1-H1)!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w8-s1-samebucket-res"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(5n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(5n, buyer.address, k1.capsule)).wait();
    const rawBase5 = Number(await registry.getEscrowLockDeadline(5n, buyer.address));
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 5n)).wait();
    const a1_5 = rawBase5 - ((rawBase5 % 300) || 300) + 50;
    await ethers.provider.send("evm_setNextBlockTimestamp", [a1_5]);
    await (await registry.connect(newOwner).updateDataStatus(5n, 1)).wait();
    await advanceTime(10);
    const u1_5 = await (await registry.connect(newOwner).updateDataStatus(5n, 0)).wait();
    const u1_5Ts = (await ethers.provider.getBlock(u1_5.blockNumber)).timestamp;
    await ethers.provider.send("evm_setNextBlockTimestamp", [u1_5Ts + 850]);
    await (await registry.connect(newOwner).updateDataStatus(5n, 1)).wait();
    await advanceTime(10);
    await (await registry.connect(newOwner).updateDataStatus(5n, 0)).wait();
    const dlAfterShort5 = Number(await registry.getEscrowLockDeadline(5n, buyer.address));
    await ethers.provider.send("evm_setNextBlockTimestamp", [dlAfterShort5 + 60]); // 60s past expiry, same 300s bucket!
    await (await registry.connect(newOwner).updateDataStatus(5n, 1)).wait();
    await advanceTime(900);
    const u3_5 = await (await registry.connect(newOwner).updateDataStatus(5n, 0)).wait();
    const u3_5Ts = BigInt((await ethers.provider.getBlock(u3_5.blockNumber)).timestamp);
    expect(await registry.getEscrowLockDeadline(5n, buyer.address)).to.be.lt(u3_5Ts);
    await (await registry.connect(seller).releaseEscrow(5n, buyer.address)).wait();

    // Subcase 1G (2nd-order O1 4-hop blackout chain AFTER O2 burns 24h credit): MUST still give FULL 900s grace!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w8-s1-o2burn-o1chain"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(6n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(6n, buyer.address, k1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 6n)).wait();
    await advanceTime(10);
    await (await registry.connect(newOwner).updateDataStatus(6n, 1)).wait();
    await advanceTime(DURATION_24H);
    await (await registry.connect(newOwner).updateDataStatus(6n, 0)).wait();
    await (await nft.connect(newOwner).transferFrom(newOwner.address, seller.address, 6n)).wait();
    const dlPre6 = Number(await registry.getEscrowLockDeadline(6n, buyer.address));
    await ethers.provider.send("evm_setNextBlockTimestamp", [dlPre6 - 1]);
    await (await registry.connect(seller).updateDataStatus(6n, 1)).wait();
    await advanceTime(10);
    await (await registry.connect(seller).updateDataStatus(6n, 0)).wait();
    for (const d of [900, 900, 900, 23 * 3600]) {
      await advanceTime(898);
      await (await registry.connect(seller).updateDataStatus(6n, 1)).wait();
      await advanceTime(d);
      await (await registry.connect(seller).updateDataStatus(6n, 0)).wait();
    }
    const u6Ts = BigInt((await ethers.provider.getBlock("latest")).timestamp);
    expect(await registry.getEscrowLockDeadline(6n, buyer.address)).to.equal(u6Ts + 900n);
    await expect(registry.connect(seller).releaseEscrow(6n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowActive"
    );

    // Subcase 1H (2nd-order Post-Wave6-25h-loop O2->O1 handoff): O1 pausing 15m post-expiry MUST NOT resurrect!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w8-s1-o2o1-nores"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer2).grantAccessWithEscrow(7n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(7n, buyer2.address, k2.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 7n)).wait();
    await advanceTime(10);
    await (await registry.connect(newOwner).updateDataStatus(7n, 1)).wait();
    await advanceTime(48 * 3600);
    await (await registry.connect(newOwner).updateDataStatus(7n, 0)).wait();
    await advanceTime(898);
    await (await registry.connect(newOwner).updateDataStatus(7n, 1)).wait();
    await advanceTime(25 * 3600);
    await (await registry.connect(newOwner).updateDataStatus(7n, 0)).wait();
    await advanceTime(5);
    await (await nft.connect(newOwner).transferFrom(newOwner.address, seller.address, 7n)).wait();
    await (await registry.connect(seller).updateDataStatus(7n, 1)).wait();
    await advanceTime(900);
    const u7 = await (await registry.connect(seller).updateDataStatus(7n, 0)).wait();
    const u7Ts = BigInt((await ethers.provider.getBlock(u7.blockNumber)).timestamp);
    expect(await registry.getEscrowLockDeadline(7n, buyer2.address)).to.be.lt(u7Ts);
    await (await registry.connect(seller).releaseEscrow(7n, buyer2.address)).wait();
  });

  // =========================================================================
  // ITEM 2 (Swarm SW-V7-S2-M01): Evict Root + Child Leaves from _public_metadata_mhs
  // =========================================================================
  it("Item 2 (SW-V7-S2-M01): POST /api/v0/upload immediately evicts root & DAG-PB child leaves from _public_metadata_mhs (T3, T3b, concurrent refresh T3c)", function () {
    const pyProbe = `
import hashlib, http.client, os, sys, threading, time
sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw
from eth_account import Account
from eth_account.messages import encode_defunct

ALICE = Account.create()
ATTACKER = Account.create()
ROOT_CID = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
LEAF_CID = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
ROOT2_CID = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"
LEGIT_META_CID = "QmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR"

ROOT_BYTES = b"ALICE_ENCRYPTED_DAG_ROOT_PAYLOAD_W8"
LEAF_BYTES = b"ALICE_ENCRYPTED_DAG_LEAF_256K_W8"
ROOT2_BYTES = b"ALICE_ENCRYPTED_SINGLE_BLOB_W8"
LEGIT_META_BYTES = b'{"phenopacketSchemaVersion":"2.0.0","cohort":"w8-legit"}'

CHAIN_ID = 31337
REGISTRY = "0x0000000000000000000000000000000000000001"
now_ts = int(time.time())

def sign_upload(acct, payload, nonce):
    sha = hashlib.sha256(payload).hexdigest()
    msg = gw.build_siwe_upload_message(CHAIN_ID, REGISTRY, sha, acct.address, now_ts, nonce)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    return {
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
        "X-GenoChain-Timestamp": str(now_ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Content-Sha256": sha,
        "Content-Type": "application/octet-stream",
        "Content-Length": str(len(payload)),
    }

class M01Kubo:
    def __init__(self):
        self.blobs = {LEGIT_META_CID: LEGIT_META_BYTES}
        self.pins = {LEGIT_META_CID: len(LEGIT_META_BYTES)}
        self.refs = {ROOT_CID: [LEAF_CID]}
    def list_dag_refs(self, cid):
        if cid not in self.blobs:
            raise FileNotFoundError(cid)
        return list(self.refs.get(cid, []))
    def open_cid_stream(self, cid):
        import io
        if cid not in self.blobs:
            raise FileNotFoundError(cid)
        return io.BytesIO(self.blobs[cid])
    def add_stream(self, stream, filename, length, cid_version=1, pin=True, only_hash=False):
        data = stream.read()
        if data == ROOT_BYTES:
            cid = ROOT_CID
            if not only_hash:
                self.blobs[ROOT_CID] = ROOT_BYTES
                self.blobs[LEAF_CID] = LEAF_BYTES
                if pin:
                    self.pins[ROOT_CID] = len(data)
        elif data == ROOT2_BYTES:
            cid = ROOT2_CID
            if not only_hash:
                self.blobs[ROOT2_CID] = ROOT2_BYTES
                if pin:
                    self.pins[ROOT2_CID] = len(data)
        else:
            cid = LEGIT_META_CID
            if not only_hash:
                self.blobs[LEGIT_META_CID] = data
                if pin:
                    self.pins[LEGIT_META_CID] = len(data)
        return {"cid": cid, "size": len(data)}
    def pin_cid(self, cid):
        self.pins[cid] = len(self.blobs.get(cid, b""))
        return True
    def unpin_cid(self, cid):
        self.pins.pop(cid, None)
        return True

class M01Reg:
    def __init__(self):
        self.scan_hook = None
        # Attacker pre-registered LEAF_CID (T3) and ROOT2_CID (T3b) as metadataCid BEFORE Alice uploaded!
        self.items = [
            {"dataId": 1, "tokenId": 1, "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address, "status": 0, "rawCid": "", "summaryCid": "", "metadataCid": LEAF_CID},
            {"dataId": 2, "tokenId": 2, "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address, "status": 0, "rawCid": "", "summaryCid": "", "metadataCid": ROOT2_CID},
            {"dataId": 3, "tokenId": 3, "currentOwner": ALICE.address, "originalCreator": ALICE.address, "status": 0, "rawCid": "", "summaryCid": "", "metadataCid": LEGIT_META_CID},
        ]
    def get_all_datasets(self):
        if callable(self.scan_hook):
            self.scan_hook()
        return list(self.items)
    def get_genomic_data(self, did):
        return next(d for d in self.items if d["dataId"] == int(did))
    def get_original_creator(self, tid):
        return next(d["originalCreator"] for d in self.items if d["tokenId"] == int(tid))
    def has_active_access(self, did, addr):
        return False
    def check_uploader_eligibility(self, addr):
        return True, "ok"

kubo = M01Kubo()
reg = M01Reg()
srv = gw.create_gateway_server(
    host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
    registry_adapter=reg, kubo_adapter=kubo, upload_policy="open-dev",
    state_db_path=":memory:", now_fn=lambda: now_ts,
)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)

    # Warm catalog BEFORE Alice uploads: Attacker's LEAF_CID & ROOT2_CID enter _public_metadata_mhs!
    conn.request("GET", f"/ipfs/{LEGIT_META_CID}")
    r0 = conn.getresponse(); assert r0.status == 200 and r0.read() == LEGIT_META_BYTES
    leaf_mh = gw.extract_canonical_multihash(LEAF_CID)
    root2_mh = gw.extract_canonical_multihash(ROOT2_CID)
    with srv.gateway_catalog_index._lock:
        assert leaf_mh in srv.gateway_catalog_index._public_metadata_mhs
        assert root2_mh in srv.gateway_catalog_index._public_metadata_mhs

    # T3: Alice uploads DAG-PB ROOT_CID containing child LEAF_CID -> immediate unauth GET /ipfs/<LEAF_CID> MUST be 401!
    conn.request("POST", "/api/v0/upload", body=ROOT_BYTES, headers=sign_upload(ALICE, ROOT_BYTES, "w8-m01-t3-alice-01"))
    r_up1 = conn.getresponse(); body_up1 = r_up1.read()
    assert r_up1.status == 200, f"T3 upload failed: {r_up1.status} {body_up1}"

    conn.request("GET", f"/ipfs/{LEAF_CID}")
    r_leak_leaf = conn.getresponse(); body_leak_leaf = r_leak_leaf.read()
    assert r_leak_leaf.status == 401, f"T3 FAIL: unauth GET /ipfs/<LEAF_CID> leaked HTTP {r_leak_leaf.status}!"

    # T3b: Alice uploads ROOT2_CID (already cached as Attacker's public metadataCid!) -> immediate unauth GET MUST be 401!
    conn.request("POST", "/api/v0/upload", body=ROOT2_BYTES, headers=sign_upload(ALICE, ROOT2_BYTES, "w8-m01-t3b-alice-1"))
    r_up2 = conn.getresponse(); body_up2 = r_up2.read()
    # Wait: ROOT2_CID was already registered on-chain by Attacker (dataId=2), so Alice's upload either gets 403 (first-registrant)
    # OR if Alice was first-registrant/unregistered on-chain, 200. Verify T3b with Attacker registering ROOT2_CID as metadataCid
    # AFTER catalog refresh with Alice owning ROOT_CID:
    assert r_up2.status == 403, f"Expected first-registrant 403 on pre-registered root, got {r_up2.status}"

    # T3b: Verify root MH eviction end-to-end on HTTP 200 POST /api/v0/upload (e.g. stale/cached root MH in _public_metadata_mhs)
    ROOT3_CID = "QmNrgEMcUygbKzZeZgYFosdd27VE9KnWbyUD73bKZJ3bGi"
    ROOT3_BYTES = b"ALICE_ENCRYPTED_STALE_CACHED_ROOT3_W8"
    root3_mh = gw.extract_canonical_multihash(ROOT3_CID)
    orig_add_stream = kubo.add_stream
    def add_stream_with_r3(stream, filename, length, cid_version=1, pin=True, only_hash=False):
        data = stream.read()
        if data == ROOT3_BYTES:
            if not only_hash:
                kubo.blobs[ROOT3_CID] = ROOT3_BYTES
                if pin:
                    kubo.pins[ROOT3_CID] = len(data)
            return {"cid": ROOT3_CID, "size": len(data)}
        import io
        return orig_add_stream(io.BytesIO(data), filename, length, cid_version=cid_version, pin=pin, only_hash=only_hash)
    kubo.add_stream = add_stream_with_r3
    cat = srv.gateway_catalog_index
    with cat._lock:
        cat._public_metadata_mhs.add(root3_mh)
    conn.request("POST", "/api/v0/upload", body=ROOT3_BYTES, headers=sign_upload(ALICE, ROOT3_BYTES, "w8-m01-t3b-alice-2"))
    r_up3 = conn.getresponse(); body_up3 = r_up3.read()
    assert r_up3.status == 200, f"T3b upload failed: {r_up3.status} {body_up3}"
    conn.request("GET", f"/ipfs/{ROOT3_CID}")
    r_leak_r3 = conn.getresponse(); r_leak_r3.read()
    assert r_leak_r3.status == 401, f"T3b FAIL: unauth GET /ipfs/<ROOT3_CID> leaked HTTP {r_leak_r3.status}!"

    # Now test concurrent in-flight refresh race (T3c):
    # Suppose a catalog refresh starts BEFORE Alice commits, sees LEAF_CID without provenance, and finishes AFTER invalidation!
    refresh_started = threading.Event()
    release_refresh = threading.Event()
    with cat._lock:
        cat._public_metadata_mhs.add(leaf_mh)
        cat._last_refresh_mono = 0.0

    def slow_scan_once():
        reg.scan_hook = None
        refresh_started.set()
        release_refresh.wait(timeout=3.0)

    reg.scan_hook = slow_scan_once
    t_ref = threading.Thread(target=lambda: cat._run_refresh_if_needed(force_authoritative=True))
    t_ref.start()
    assert refresh_started.wait(timeout=2.0)
    # While refresh is in-flight, invalidate leaf_mh!
    cat.invalidate_dag_refs_cache(gw.extract_canonical_multihash(ROOT_CID), child_mhs={leaf_mh})
    release_refresh.set()
    t_ref.join(timeout=3.0)
    with cat._lock:
        assert leaf_mh not in cat._public_metadata_mhs, "T3c FAIL: stale in-flight refresh re-added invalidated leaf_mh!"
        assert cat._last_refresh_mono == 0.0, "T3c FAIL: concurrent invalidation did not reset _last_refresh_mono!"

    # Non-regression: Alice's legitimate public Phenopacket still returns 200!
    conn.request("GET", f"/ipfs/{LEGIT_META_CID}")
    r_ok = conn.getresponse(); assert r_ok.status == 200 and r_ok.read() == LEGIT_META_BYTES
    conn.close()
finally:
    srv.shutdown()
    srv.server_close()

print("W8_ITEM2_M01_OK")
`;
    const run = spawnSync(PYTHON_BIN, ["-c", pyProbe], { encoding: "utf8" });
    expect(run.status, `Item 2 probe failed:\nSTDOUT:\n${run.stdout}\nSTDERR:\n${run.stderr}`).to.equal(0);
    expect(run.stdout).to.include("W8_ITEM2_M01_OK");
  });

  // =========================================================================
  // ITEM 3 (SW-V7-S2-M02 / S2-L01 / BOOST-V7-S2-L01): Shared Leaf T4a & T4b
  // =========================================================================
  it("Item 3 (SW-V7-S2-M02): closes cross-owner shared 256 KiB leaf concurrent WAL race (T4a) and sequential ownership corruption (T4b)", function () {
    const pyProbe = `
import hashlib, os, sys, tempfile, time
sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

ALICE = "0x1111111111111111111111111111111111111111"
BOB = "0x2222222222222222222222222222222222222222"
A_ROOT = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
B_ROOT = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
B_PEND = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"
LEAF = "QmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR"
LEAF2 = "QmNrgEMcUygbKzZeZgYFosdd27VE9KnWbyUD73bKZJ3bGi"

MH_A = gw.extract_canonical_multihash(A_ROOT)
MH_B = gw.extract_canonical_multihash(B_ROOT)
MH_L = gw.extract_canonical_multihash(LEAF)
MH_L2 = gw.extract_canonical_multihash(LEAF2)
SHA_A = hashlib.sha256(b"ALICE_ROOT_DATA").hexdigest()
SHA_B = hashlib.sha256(b"BOB_ROOT_DATA").hexdigest()
now_ts = int(time.time())

with tempfile.TemporaryDirectory() as td:
    # ------------------------------------------------------------------
    # T4a: Concurrent race — Bob commits B_root (sharing LEAF) BETWEEN
    # _collect_still_referenced_mhs() and BEGIN IMMEDIATE in _flush_pending_provenance_purges()!
    # ------------------------------------------------------------------
    db_a = os.path.join(td, "t4a.sqlite")
    lim_a = gw.UploadRateLimiter(db_path=db_a)
    ok1, _, t1 = lim_a.reserve(ALICE, 100, now_ts - 20, client_ip="127.0.0.1")
    assert ok1 and lim_a.commit(t1, 100, now_ts - 20, cid=A_ROOT, multihash=MH_A, child_multihashes={MH_L, MH_L2}, content_sha256=SHA_A)

    class T4aKubo:
        def __init__(self):
            self.pins = {A_ROOT: 100}
            self.refs = {A_ROOT: [LEAF, LEAF2], B_ROOT: [LEAF]}
        def list_recursive_pins(self): return list(self.pins.keys())
        def list_dag_refs(self, cid):
            if cid not in self.pins:
                raise FileNotFoundError(cid)
            return list(self.refs.get(cid, []))
        def unpin_cid(self, cid): return self.pins.pop(cid, None) is not None
        def run_gc(self): return True

    class T4aReg:
        def __init__(self):
            self.items = [{"dataId": 1, "tokenId": 1, "currentOwner": ALICE, "originalCreator": ALICE, "status": 2, "rawCid": A_ROOT, "summaryCid": "", "metadataCid": "", "rawDataHash": "0x" + SHA_A}]
        def get_block_number(self): return 10
        def get_status_updated_events(self, f, t): return [{"dataId": 1, "newStatus": 2, "blockNumber": 10}]
        def get_all_datasets(self): return list(self.items)
        def get_genomic_data(self, did): return next(d for d in self.items if d["dataId"] == int(did))
        def get_original_creator(self, tid): return next(d["originalCreator"] for d in self.items if d["tokenId"] == int(tid))

    kubo_a = T4aKubo()
    reg_a = T4aReg()
    rec_a = gw.GdprErasureReconciler(reg_a, kubo_a, start_block=1, db_path=db_a, now_fn=lambda: now_ts)
    # Queue Alice's leaves directly (simulating pre-flush post-GC state)
    kubo_a.pins.pop(A_ROOT, None)
    rec_a._remove_tracked_pins([A_ROOT], purge_provenance=False)
    rec_a._queue_provenance_purges({MH_A}, default_max_ts=float(now_ts))
    rec_a._queue_provenance_purges({MH_L, MH_L2}, default_max_ts=float(now_ts), leaf_only=True, owner_filter=ALICE)

    orig_collect = rec_a._collect_still_referenced_mhs
    injected = [False]
    def racing_collect(*args, **kwargs):
        res = orig_collect(*args, **kwargs)
        if not injected[0]:
            injected[0] = True
            # Bob commits B_root (sharing LEAF) RIGHT AFTER _collect_still_referenced_mhs returns empty!
            kubo_a.pins[B_ROOT] = 100
            ok_b, _, tb = lim_a.reserve(BOB, 100, now_ts, client_ip="127.0.0.1")
            assert ok_b and lim_a.commit(tb, 100, now_ts, cid=B_ROOT, multihash=MH_B, child_multihashes={MH_L}, content_sha256=SHA_B)
        return res
    rec_a._collect_still_referenced_mhs = racing_collect

    flushed1 = rec_a._flush_pending_provenance_purges()
    # Root A_ROOT flushed, LEAF transferred to BOB, LEAF2 deferred (because pin_commit_generation changed!)
    assert lim_a.get_upload_provenance(MH_L) == BOB, f"T4a FAIL: Bob's LEAF provenance lost or stuck on Alice: {lim_a.get_upload_provenance(MH_L)}"
    assert lim_a.get_upload_provenance(MH_L2) == ALICE, "T4a FAIL: pin_commit_generation did not defer leaf_only flush!"
    # Next cycle (no concurrent commit): LEAF stays BOB, unreferenced LEAF2 cleanly purged!
    flushed2 = rec_a._flush_pending_provenance_purges()
    assert flushed2 == 1, f"T4a cycle-2 FAIL: expected 1 flush (LEAF2), got {flushed2}"
    assert lim_a.get_upload_provenance(MH_L) == BOB
    assert lim_a.get_upload_provenance(MH_L2) is None

    # Also verify record_pending_upload() bumps pin_commit_generation!
    gen_before_pend = gw._read_pin_commit_generation(lim_a._conn)
    assert lim_a.record_pending_upload(B_PEND, BOB, 64, now_ts, content_sha256=hashlib.sha256(b"PEND").hexdigest()) is True
    assert gw._read_pin_commit_generation(lim_a._conn) == gen_before_pend + 1

    # ------------------------------------------------------------------
    # T4b: Sequential — Alice revokes A_root (GC fails first cycle -> LEAF queued),
    # Bob commits B_root (sharing LEAF) BEFORE flush -> flush runs ->
    # LEAF MUST transfer cleanly to BOB, Alice blocked, Bob authorized, and
    # when Bob later revokes B_root, LEAF MUST be cleanly purged!
    # ------------------------------------------------------------------
    db_b = os.path.join(td, "t4b.sqlite")
    lim_b = gw.UploadRateLimiter(db_path=db_b)
    ok_a2, _, ta2 = lim_b.reserve(ALICE, 100, now_ts - 30, client_ip="127.0.0.1")
    assert ok_a2 and lim_b.commit(ta2, 100, now_ts - 30, cid=A_ROOT, multihash=MH_A, child_multihashes={MH_L}, content_sha256=SHA_A)

    class T4bKubo:
        def __init__(self):
            self.pins = {A_ROOT: 100}
            self.refs = {A_ROOT: [LEAF], B_ROOT: [LEAF]}
            self.gc_ok = False
        def list_recursive_pins(self): return list(self.pins.keys())
        def list_dag_refs(self, cid):
            if cid not in self.pins:
                raise FileNotFoundError(cid)
            return list(self.refs.get(cid, []))
        def unpin_cid(self, cid): return self.pins.pop(cid, None) is not None
        def run_gc(self): return self.gc_ok

    class T4bReg:
        def __init__(self):
            self.block = 10
            self.events = [{"dataId": 1, "newStatus": 2, "blockNumber": 10}]
            self.items = [{"dataId": 1, "tokenId": 1, "currentOwner": ALICE, "originalCreator": ALICE, "status": 2, "rawCid": A_ROOT, "summaryCid": "", "metadataCid": "", "rawDataHash": "0x" + SHA_A}]
        def get_block_number(self): return self.block
        def get_status_updated_events(self, f, t): return [e for e in self.events if f <= e["blockNumber"] <= t]
        def get_all_datasets(self): return list(self.items)
        def get_genomic_data(self, did): return next(d for d in self.items if d["dataId"] == int(did))
        def get_original_creator(self, tid): return next(d["originalCreator"] for d in self.items if d["tokenId"] == int(tid))

    kubo_b = T4bKubo()
    reg_b = T4bReg()
    rec_b = gw.GdprErasureReconciler(reg_b, kubo_b, start_block=1, db_path=db_b, now_fn=lambda: now_ts)
    # Cycle 1: Alice revokes, GC fails -> A_ROOT unpinned, LEAF queued in pending_provenance_purges(leaf_only=1, owner_filter=ALICE)
    r1 = rec_b.reconcile_once()
    assert r1["gcPending"] is True and lim_b.get_upload_provenance(MH_L) == ALICE

    # Bob uploads & commits B_root (sharing LEAF) BEFORE flush runs!
    kubo_b.pins[B_ROOT] = 100
    ok_b2, _, tb2 = lim_b.reserve(BOB, 100, now_ts, client_ip="127.0.0.1")
    assert ok_b2 and lim_b.commit(tb2, 100, now_ts, cid=B_ROOT, multihash=MH_B, child_multihashes={MH_L}, content_sha256=SHA_B)
    # Ownership MUST immediately transfer to BOB and dequeue LEAF from pending_provenance_purges!
    assert lim_b.get_upload_provenance(MH_L) == BOB, f"T4b FAIL: LEAF stuck on Alice after Bob commit: {lim_b.get_upload_provenance(MH_L)}"
    pq_after_bob = lim_b._conn.execute("SELECT 1 FROM pending_provenance_purges WHERE multihash = ?", (MH_L,)).fetchone()
    assert pq_after_bob is None, "T4b FAIL: stale pending_provenance_purges row remained after transfer to Bob!"

    # Cycle 2: GC succeeds and flush runs -> A_ROOT purged, LEAF stays BOB!
    kubo_b.gc_ok = True
    rec_b.reconcile_once()
    assert lim_b.get_upload_provenance(MH_A) is None
    assert lim_b.get_upload_provenance(MH_L) == BOB

    # Now Bob anchors & GDPR-revokes B_root (dataId=2) -> LEAF MUST be cleanly purged!
    reg_b.block = 15
    reg_b.items.append({"dataId": 2, "tokenId": 2, "currentOwner": BOB, "originalCreator": BOB, "status": 2, "rawCid": B_ROOT, "summaryCid": "", "metadataCid": "", "rawDataHash": "0x" + SHA_B})
    reg_b.events.append({"dataId": 2, "newStatus": 2, "blockNumber": 15})
    r3 = rec_b.reconcile_once()
    assert r3["gcRan"] is True and r3["gcPending"] is False
    assert lim_b.get_upload_provenance(MH_B) is None
    assert lim_b.get_upload_provenance(MH_L) is None, f"T4b FAIL: LEAF not purged after Bob's GDPR revoke: {lim_b.get_upload_provenance(MH_L)}"

    # ------------------------------------------------------------------
    # T4c: Pre-revoke shared leaf — Bob commits B_root (sharing LEAF) BEFORE Alice revokes!
    # When Alice revokes A_root, LEAF MUST immediately re-attribute from revoked Alice to live Bob;
    # and when Bob later GDPR-revokes B_root, LEAF MUST be cleanly purged!
    # ------------------------------------------------------------------
    db_c = os.path.join(td, "t4c.sqlite")
    lim_c = gw.UploadRateLimiter(db_path=db_c)
    ok_ca, _, t_ca = lim_c.reserve(ALICE, 100, now_ts - 30, client_ip="127.0.0.1")
    assert ok_ca and lim_c.commit(t_ca, 100, now_ts - 30, cid=A_ROOT, multihash=MH_A, child_multihashes={MH_L}, content_sha256=SHA_A)
    ok_cb, _, t_cb = lim_c.reserve(BOB, 100, now_ts - 20, client_ip="127.0.0.1")
    assert ok_cb and lim_c.commit(t_cb, 100, now_ts - 20, cid=B_ROOT, multihash=MH_B, child_multihashes={MH_L}, content_sha256=SHA_B)
    kubo_c = T4bKubo(); kubo_c.pins = {A_ROOT: 100, B_ROOT: 100}; kubo_c.gc_ok = True
    reg_c = T4bReg()
    # Add an unauthorized front-runner (lexicographically smaller address 0x0000...0001 < BOB) claiming metadataCid=LEAF!
    # Neither T4c leaf transfer nor post-Bob GDPR purge may be hijacked or blocked by this front-runner!
    FRONT_RUNNER = "0x0000000000000000000000000000000000000001"
    reg_c.items.insert(0, {"dataId": 99, "tokenId": 99, "currentOwner": FRONT_RUNNER, "originalCreator": FRONT_RUNNER, "status": 0, "rawCid": "", "summaryCid": "", "metadataCid": LEAF})
    reg_c.items.append({"dataId": 2, "tokenId": 2, "currentOwner": BOB, "originalCreator": BOB, "status": 0, "rawCid": B_ROOT, "summaryCid": "", "metadataCid": "", "rawDataHash": "0x" + SHA_B})
    rec_c = gw.GdprErasureReconciler(reg_c, kubo_c, start_block=1, db_path=db_c, now_fn=lambda: now_ts)
    rec_c.reconcile_once()
    assert lim_c.get_upload_provenance(MH_A) is None
    assert lim_c.get_upload_provenance(MH_L) == BOB, f"T4c FAIL: LEAF stuck on revoked Alice or hijacked by front-runner: {lim_c.get_upload_provenance(MH_L)}"
    reg_c.block = 20
    reg_c.items[2]["status"] = 2
    reg_c.events.append({"dataId": 2, "newStatus": 2, "blockNumber": 20})
    rec_c.reconcile_once()
    assert lim_c.get_upload_provenance(MH_B) is None
    assert lim_c.get_upload_provenance(MH_L) is None, f"T4c FAIL: LEAF leaked after both Alice and Bob revoked: {lim_c.get_upload_provenance(MH_L)}"

    # ------------------------------------------------------------------
    # T4d: Queued purge row for LEAF (owner_filter=ALICE) flushed while Bob's B_root is live ->
    # flush MUST re-attribute LEAF to BOB instead of leaving it stuck on revoked Alice!
    # ------------------------------------------------------------------
    db_d = os.path.join(td, "t4d.sqlite")
    lim_d = gw.UploadRateLimiter(db_path=db_d)
    ok_da, _, t_da = lim_d.reserve(ALICE, 100, now_ts - 30, client_ip="127.0.0.1")
    assert ok_da and lim_d.commit(t_da, 100, now_ts - 30, cid=A_ROOT, multihash=MH_A, child_multihashes={MH_L}, content_sha256=SHA_A)
    ok_db, _, t_db = lim_d.reserve(BOB, 100, now_ts - 20, client_ip="127.0.0.1")
    assert ok_db and lim_d.commit(t_db, 100, now_ts - 20, cid=B_ROOT, multihash=MH_B, child_multihashes={MH_L}, content_sha256=SHA_B)
    kubo_d = T4bKubo(); kubo_d.pins = {B_ROOT: 100}; kubo_d.gc_ok = True
    reg_d = T4bReg()
    reg_d.items.append({"dataId": 2, "tokenId": 2, "currentOwner": BOB, "originalCreator": BOB, "status": 0, "rawCid": B_ROOT, "summaryCid": "", "metadataCid": "", "rawDataHash": "0x" + SHA_B})
    rec_d = gw.GdprErasureReconciler(reg_d, kubo_d, start_block=1, db_path=db_d, now_fn=lambda: now_ts)
    rec_d._remove_tracked_pins([A_ROOT], purge_provenance=False)
    rec_d._queue_provenance_purges({MH_L}, default_max_ts=float(now_ts), leaf_only=True, owner_filter=ALICE)
    rec_d._flush_pending_provenance_purges()
    assert lim_d.get_upload_provenance(MH_L) == BOB, f"T4d FAIL: LEAF stuck on Alice after flush: {lim_d.get_upload_provenance(MH_L)}"

    for obj in (lim_a, rec_a, lim_b, rec_b, lim_c, rec_c, lim_d, rec_d):
        try:
            obj._conn.close()
        except Exception:
            pass

print("W8_ITEM3_M02_OK")
`;
    const run = spawnSync(PYTHON_BIN, ["-c", pyProbe], { encoding: "utf8" });
    expect(run.status, `Item 3 probe failed:\nSTDOUT:\n${run.stdout}\nSTDERR:\n${run.stderr}`).to.equal(0);
    expect(run.stdout).to.include("W8_ITEM3_M02_OK");
  });

  // =========================================================================
  // ITEM 4 (SW-V7-S2-L02 + Teamwork S6-L01): Gateway Polish
  // =========================================================================
  it("Item 4 (SW-V7-S2-L02 & S6-L01): honors list_dag_refs all_ok retry, filters sha_verified=0 in get_upload_provenance(), and verifies /v1/ipfs/<cid> SIWE route binding", function () {
    const pyProbe = `
import hashlib, http.client, os, sys, tempfile, threading, time
sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw
from eth_account import Account
from eth_account.messages import encode_defunct

ALICE = Account.create()
ATTACKER = Account.create()
CID_R = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
CID_L = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
CID_ORPH = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"
CID_OL = "QmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR"
MH_R = gw.extract_canonical_multihash(CID_R)
MH_L = gw.extract_canonical_multihash(CID_L)
MH_ORPH = gw.extract_canonical_multihash(CID_ORPH)
MH_OL = gw.extract_canonical_multihash(CID_OL)
SHA_R = hashlib.sha256(b"R_W8_L02").hexdigest()
SHA_O = hashlib.sha256(b"O_W8_L02").hexdigest()
now_ts = int(time.time())

with tempfile.TemporaryDirectory() as td:
    # 4A: list_dag_refs transient error in reconcile_once() AND reconcile_orphan_uploads() defers unpinning!
    db_p = os.path.join(td, "l02.sqlite")
    lim = gw.UploadRateLimiter(db_path=db_p)
    ok1, _, t1 = lim.reserve(ALICE.address, 100, now_ts - 10, client_ip="127.0.0.1")
    assert ok1 and lim.commit(t1, 100, now_ts - 10, cid=CID_R, multihash=MH_R, child_multihashes={MH_L}, content_sha256=SHA_R)
    ok2, _, t2 = lim.reserve(ALICE.address, 100, now_ts - 7200, client_ip="127.0.0.1")
    assert ok2 and lim.commit(t2, 100, now_ts - 7200, cid=CID_ORPH, multihash=MH_ORPH, child_multihashes={MH_OL}, content_sha256=SHA_O)

    # 4B: get_upload_provenance() ignores sha_verified=0 even behind a raw lambda wrapper!
    poison_mh = gw.extract_canonical_multihash("QmNrgEMcUygbKzZeZgYFosdd27VE9KnWbyUD73bKZJ3bGi")
    lim.backfill_upload_provenance([(poison_mh, ATTACKER.address, "")])
    raw_lambda = lambda mh: lim.get_upload_provenance(mh)
    assert raw_lambda(poison_mh) is None, "4B FAIL: get_upload_provenance returned sha_verified=0 backfill!"
    assert lim.get_upload_provenance_with_verified(poison_mh) == (ATTACKER.address.lower(), False)

    class FlakyKubo:
        def __init__(self):
            self.fail_refs = True
            self.pins = {CID_R: 100, CID_ORPH: 100}
            self.refs = {CID_R: [CID_L], CID_ORPH: [CID_OL]}
        def list_recursive_pins(self): return list(self.pins.keys())
        def list_dag_refs(self, cid):
            if self.fail_refs:
                raise RuntimeError("transient Kubo refs error")
            if cid not in self.pins:
                raise FileNotFoundError(cid)
            return list(self.refs.get(cid, []))
        def unpin_cid(self, cid): return self.pins.pop(cid, None) is not None
        def run_gc(self): return True

    class FlakyReg:
        def get_block_number(self): return 20
        def get_status_updated_events(self, f, t): return [{"dataId": 1, "newStatus": 2, "blockNumber": 20}]
        def get_all_datasets(self):
            return [{"dataId": 1, "tokenId": 1, "currentOwner": ALICE.address, "originalCreator": ALICE.address, "status": 2, "rawCid": CID_R, "summaryCid": "", "metadataCid": "", "rawDataHash": "0x" + SHA_R}]
        def get_genomic_data(self, did): return self.get_all_datasets()[0]
        def get_original_creator(self, tid): return ALICE.address

    kubo = FlakyKubo()
    rec = gw.GdprErasureReconciler(FlakyReg(), kubo, start_block=1, db_path=db_p, orphan_pin_ttl_sec=3600, now_fn=lambda: now_ts)
    r_fail = rec.reconcile_once()
    assert r_fail["reconcileIncomplete"] is True, f"4A FAIL: expected reconcileIncomplete=True, got {r_fail}"
    assert 1 not in rec.erased_data_ids, "4A FAIL: dataId=1 marked erased despite list_dag_refs failure!"
    assert CID_R in kubo.pins and CID_ORPH in kubo.pins, "4A FAIL: unpinned root before collecting DAG refs!"

    kubo.fail_refs = False
    r_ok = rec.reconcile_once()
    assert r_ok["reconcileIncomplete"] is False and 1 in rec.erased_data_ids
    assert CID_R not in kubo.pins and CID_ORPH not in kubo.pins
    assert lim.get_upload_provenance(MH_L) is None and lim.get_upload_provenance(MH_OL) is None
    lim._conn.close()
    rec._conn.close()

# 4C (Teamwork S6-L01): /v1/ipfs/<cid> SIWE URI binds strictly to /v1/ipfs/<cid>!
CHAIN_ID = 31337
REGISTRY = "0x0000000000000000000000000000000000000001"
BLOB = b"ENCRYPTED_V1_ROUTE_CIPHERTEXT_W8"

class V1Kubo:
    def open_cid_stream(self, cid):
        import io
        return io.BytesIO(BLOB)
    def list_dag_refs(self, cid): return []

class V1Reg:
    def get_all_datasets(self):
        return [{"dataId": 1, "tokenId": 1, "currentOwner": ALICE.address, "originalCreator": ALICE.address, "status": 0, "rawCid": CID_R, "summaryCid": "", "metadataCid": ""}]
    def get_genomic_data(self, did): return self.get_all_datasets()[0]
    def get_original_creator(self, tid): return ALICE.address
    def has_active_access(self, did, addr): return False

srv = gw.create_gateway_server(
    host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
    registry_adapter=V1Reg(), kubo_adapter=V1Kubo(),
    expected_siwe_domain="gw.genochain.test",
    state_db_path=":memory:", now_fn=lambda: now_ts,
)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    def make_v2_headers(uri_str, nonce):
        msg = gw.build_siwe_auth_message(
            CHAIN_ID, REGISTRY, 1, CID_R, ALICE.address, now_ts, nonce,
            domain="gw.genochain.test", uri=uri_str,
        )
        sig = ALICE.sign_message(encode_defunct(text=msg)).signature.hex()
        return {
            "Host": "gw.genochain.test",
            "X-GenoChain-Data-Id": "1",
            "X-GenoChain-Address": ALICE.address,
            "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
            "X-GenoChain-Timestamp": str(now_ts),
            "X-GenoChain-Nonce": nonce,
            "X-GenoChain-Domain": "gw.genochain.test",
            "X-GenoChain-Uri": uri_str,
        }

    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    # Matching /v1/ipfs/<cid> URI MUST return 200!
    conn.request("GET", f"/v1/ipfs/{CID_R}", headers=make_v2_headers(f"https://gw.genochain.test/v1/ipfs/{CID_R}", "w8-v1-ok-00000001"))
    r_v1_ok = conn.getresponse(); body_v1_ok = r_v1_ok.read()
    assert r_v1_ok.status == 200 and body_v1_ok == BLOB, f"S6-L01 FAIL: /v1/ipfs/ valid URI got {r_v1_ok.status} {body_v1_ok}"

    # Bare /ipfs/<cid> URI replayed against /v1/ipfs/<cid> MUST return 401!
    conn.request("GET", f"/v1/ipfs/{CID_R}", headers=make_v2_headers(f"https://gw.genochain.test/ipfs/{CID_R}", "w8-v1-mismatch-01"))
    r_v1_bad = conn.getresponse(); r_v1_bad.read()
    assert r_v1_bad.status == 401, f"S6-L01 FAIL: /ipfs/ URI accepted on /v1/ipfs/ route ({r_v1_bad.status})"
    conn.close()
finally:
    srv.shutdown()
    srv.server_close()

print("W8_ITEM4_L02_S6L01_OK")
`;
    const run = spawnSync(PYTHON_BIN, ["-c", pyProbe], { encoding: "utf8" });
    expect(run.status, `Item 4 probe failed:\nSTDOUT:\n${run.stdout}\nSTDERR:\n${run.stderr}`).to.equal(0);
    expect(run.stdout).to.include("W8_ITEM4_L02_S6L01_OK");
  });

  // =========================================================================
  // ITEM 5 (Teamwork S5-01..S5-04 + Swarm SW-V7-S5-L01): Client Crypto & PII
  // =========================================================================
  it("Item 5 (S5-01..S5-04 & SW-V7-S5-L01): enforces filename PII hygiene, null-safe PDF, strict boolean extractable, hex/proof/vault hardening, and NCIT:C16355 Phenopacket rejection", async function () {
    // S5-01: Filename PII hygiene at module boundaries
    expect(sanitizeNonPiiUploadFilename("payload.enc", "payload", ".enc")).to.equal("payload.enc");
    expect(sanitizeNonPiiUploadFilename("DONOR_0123456789AB_raw", "payload", ".enc")).to.equal("DONOR_0123456789AB_raw.enc");
    expect(sanitizeNonPiiUploadFilename("cohort_raw.enc", "payload", ".enc")).to.equal("cohort_raw.enc");
    const alias1 = sanitizeNonPiiUploadFilename("C:\\Users\\Alice\\John_Doe_MRN12345_19850321.vcf", "payload", ".enc");
    const alias2 = sanitizeNonPiiUploadFilename("C:\\Users\\Alice\\John_Doe_MRN12345_19850321.vcf", "payload", ".enc");
    expect(alias1).to.equal(alias2);
    expect(alias1).to.match(/^genochain_artifact_[0-9a-f]{8}\.enc$/);
    expect(alias1.toLowerCase()).to.not.include("john");
    expect(alias1.toLowerCase()).to.not.include("mrn");
    const aliasCohortPii = sanitizeNonPiiUploadFilename("cohort_patient_nguyen_19990101.enc", "payload", ".enc");
    expect(aliasCohortPii).to.match(/^genochain_artifact_[0-9a-f]{8}\.enc$/);
    // Strict structural allowlist: arbitrary personal names & 8-11 digit IDs appended to safe prefixes MUST be pseudonymized!
    for (const [sneakyPii, reqExt, expRe] of [
      ["DONOR_0123456789AB_Alice_Brown.enc", ".enc", /^genochain_artifact_[0-9a-f]{8}\.enc$/],
      ["cohort_robert_garcia_1988.enc", ".enc", /^genochain_artifact_[0-9a-f]{8}\.enc$/],
      ["raw_le_van_minh.vcf", "", /^genochain_artifact_[0-9a-f]{8}\.vcf$/],
      ["dataset_sarah_connor_999112233.enc", ".enc", /^genochain_artifact_[0-9a-f]{8}\.enc$/],
      ["phenopacket_cohort_david_kim.json", ".json", /^genochain_artifact_[0-9a-f]{8}\.json$/],
    ]) {
      expect(sanitizeNonPiiUploadFilename(sneakyPii, "payload", reqExt)).to.match(expRe);
    }
    expect(sanitizeNonPiiUploadFilename({ bad: true }, "payload", ".enc")).to.equal("payload.enc");
    expect(sanitizeNonPiiUploadFilename(12345, "payload", ".enc")).to.equal("payload.enc");

    // Verify live header & FormData boundary sanitization
    const origFetch = globalThis.fetch;
    const capturedHeaders = [];
    const capturedFormNames = [];
    globalThis.fetch = async (url, init) => {
      if (init?.headers?.["X-GenoChain-Filename"]) {
        capturedHeaders.push(init.headers["X-GenoChain-Filename"]);
      }
      if (init?.body instanceof FormData) {
        const f = init.body.get("file");
        if (f && typeof f.name === "string") capturedFormNames.push(f.name);
      }
      const isPinata = String(url).includes("pinata.cloud");
      const isKuboAdd = String(url).includes("/api/v0/add");
      return new Response(
        JSON.stringify(isPinata ? { IpfsHash: CID_A } : isKuboAdd ? { Hash: CID_A } : { cid: CID_A, size: 4 }),
        { status: 200, headers: { "content-type": "application/json" } }
      );
    };
    try {
      const fakeSigner = {
        getAddress: async () => seller.address,
        signMessage: async () => "0x" + "22".repeat(65),
      };
      const hdrs = await buildSiweGatewayHeaders({
        signer: fakeSigner,
        address: seller.address,
        chainId: 11155111,
        registryAddress: registry.target,
        action: "upload",
        contentSha256: "ab".repeat(32),
        filename: "Nguyen_Trong_Khoi_19990101.vcf",
        gatewayUrl: "https://gw.genochain.test",
      });
      expect(hdrs["X-GenoChain-Filename"]).to.match(/^genochain_artifact_[0-9a-f]{8}\.vcf$/);

      const upOpts = {
        customGateway: "https://gw.genochain.test",
        signer: fakeSigner,
        chainId: 11155111,
        registryAddress: registry.target,
      };
      await uploadToPrivateGateway(new Uint8Array([1, 2, 3, 4]), "Jane_Smith_DOB_19880412.vcf", "application/octet-stream", upOpts);
      await uploadEncryptedRawData(new Uint8Array([1, 2, 3, 4]), "Patient_Zero_SSN_123-45-6789.vcf", null, upOpts);
      await uploadEncryptedSummaryReport(new Uint8Array([1, 2, 3, 4]), "Hospital_Report_John_Doe.pdf", null, upOpts);
      await uploadPhenopacketMetadata({ id: "Patient_John_Doe_MRN999" }, null, upOpts);
      for (const hName of capturedHeaders) {
        expect(hName).to.match(/^genochain_artifact_[0-9a-f]{8}\.(?:vcf|enc|json)$/);
      }
      await pinFileToKubo(new Uint8Array([1, 2, 3, 4]), "John_Doe_raw.vcf", "application/octet-stream", "http://127.0.0.1:5001");
      await pinFileToPinata(new Uint8Array([1, 2, 3, 4]), "Jane_Doe_raw.vcf", "application/octet-stream", "jwt-token");
      expect(capturedFormNames.length).to.equal(2);
      for (const fName of capturedFormNames) {
        expect(fName).to.match(/^genochain_artifact_[0-9a-f]{8}\.vcf$/);
      }
    } finally {
      globalThis.fetch = origFetch;
    }

    // S5-02: generateClinicalPdfReport null / non-object safety
    for (const badArg of [null, undefined, "invalid", 123, []]) {
      const pdfBytes = generateClinicalPdfReport(badArg);
      expect(pdfBytes).to.be.instanceOf(Uint8Array);
      expect(new TextDecoder("latin1").decode(pdfBytes.subarray(0, 8))).to.equal("%PDF-1.4");
    }

    // S5-03: generateAsymmetricKeyPair strict boolean isExtractable check
    for (const badBool of ["false", "true", {}, 1, 0, null]) {
      let threw = false;
      try {
        await generateAsymmetricKeyPair(badBool);
      } catch (err) {
        threw = err instanceof TypeError;
      }
      expect(threw, `Expected TypeError for isExtractable=${String(badBool)}`).to.equal(true);
    }
    const safePair = await generateAsymmetricKeyPair();
    expect(safePair.privateKey.extractable).to.equal(false);

    // S5-04 (a): importKeyFromHex trims whitespace & accepts case-insensitive 0X prefix
    const importedKey = await importKeyFromHex(`  0X${"cd".repeat(32)}  `);
    expect(importedKey.algorithm.name).to.equal("AES-GCM");

    // S5-04 (b): parseExternalGroth16Proof enforces bountyId >= 1 and rejects non-string donorAddress/targetTraitId
    const baseProof = {
      proof: {
        a: ["1", "2"],
        b: [["3", "4"], ["5", "6"]],
        c: ["7", "8"],
      },
      variantCommitment: "0x" + "11".repeat(32),
    };
    expect(() => parseExternalGroth16Proof({ ...baseProof, bountyId: 0 })).to.throw();
    expect(() => parseExternalGroth16Proof({ ...baseProof, bountyId: "0" })).to.throw();
    expect(() => parseExternalGroth16Proof({ ...baseProof, donorAddress: 12345 })).to.throw(TypeError);
    expect(() => parseExternalGroth16Proof({ ...baseProof, targetTraitId: { bad: true } })).to.throw(TypeError);
    const parsedOk = parseExternalGroth16Proof({
      ...baseProof,
      bountyId: 1,
      donorAddress: `  ${seller.address}  `,
      targetTraitId: "  ALDH2_rs671  ",
    });
    expect(parsedOk.bountyId).to.equal(1);
    expect(parsedOk.donorAddress).to.equal(seller.address);
    expect(parsedOk.targetTraitId).to.equal("ALDH2_rs671");

    // S5-04 (c): getAllOwnerCapsulesPersistent trims parsed.owner on legacy global: entries
    clearVaultMemoryCache();
    await saveOwnerCapsulePersistent(
      CID_A,
      JSON.stringify({ v: 1, owner: `  ${seller.address.toUpperCase()}  `, ciphertext: "abc" }),
      "global"
    );
    const recovered = await getAllOwnerCapsulesPersistent(seller.address);
    expect(recovered.some((e) => e.rawCid === CID_A)).to.equal(true);
    clearVaultMemoryCache();

    // SW-V7-S5-L01: buildPhenopacket() & validatePhenopacketSchema() reject NCIT:C16355 & pathological CURIEs/terms
    const validBase = {
      subjectId: "DONOR_0123456789AB",
      disease: "Benign population variant",
      diseaseCurie: "SO:0000694",
      variants: [{ gene: "ALDH2", rsId: "rs671", pathogenicity: "BENIGN", interpretationStatus: "CONTRIBUTORY" }],
      rawCid: CID_A,
      rawDataHash: "0x" + "aa".repeat(32),
    };
    for (const badCurie of ["NCIT:C16355", "NCIT:C168829", "NCIT:C3262", "MONDO:0004992", "HP:0002664"]) {
      expect(() => buildPhenopacket({ ...validBase, diseaseCurie: badCurie })).to.throw(/INV-11/);
    }
    expect(() => buildPhenopacket({ ...validBase, disease: "Pathogenic oncology finding" })).to.throw(/INV-11/);
    expect(() => buildPhenopacket({ ...validBase, phenotypes: [{ id: "NCIT:C16355", label: "Pathogenic" }] })).to.throw(/INV-11/);

    const goodPp = buildPhenopacket(validBase);
    expect(validatePhenopacketSchema(goodPp).valid).to.equal(true);

    // Mutate valid packet with NCIT:C16355 / PATHOGENIC / CAUSATIVE and assert validatePhenopacketSchema rejects!
    const badCuriePp = structuredClone(goodPp);
    badCuriePp.diseases[0].term.id = "NCIT:C16355";
    const vBadCurie = validatePhenopacketSchema(badCuriePp);
    expect(vBadCurie.valid).to.equal(false);
    expect(vBadCurie.errors.join(" ")).to.include("NCIT:C16355");

    const badAcmgPp = structuredClone(goodPp);
    badAcmgPp.interpretations[0].diagnosis.genomicInterpretations[0].variantInterpretation.acmgPathogenicityClassification = "PATHOGENIC";
    expect(validatePhenopacketSchema(badAcmgPp).valid).to.equal(false);

    const badCausPp = structuredClone(goodPp);
    badCausPp.interpretations[0].diagnosis.genomicInterpretations[0].interpretationStatus = "CAUSATIVE";
    expect(validatePhenopacketSchema(badCausPp).valid).to.equal(false);

    // Recursive tree check: prohibited CURIEs hidden inside nested biosamples / medicalActions MUST also be rejected!
    const badBiosamplePp = structuredClone(goodPp);
    badBiosamplePp.biosamples = [{ id: "bio-1", histologicalDiagnosis: { id: "NCIT:C3262", label: "Malignant Neoplasm" } }];
    const vBadBio = validatePhenopacketSchema(badBiosamplePp);
    expect(vBadBio.valid).to.equal(false);
    expect(vBadBio.errors.join(" ")).to.include("NCIT:C3262");
  });

  // =========================================================================
  // ITEM 6 (SW-V7-S6-L01 / BOOST-V7-S6-L01): Complete .gitattributes LF Coverage
  // =========================================================================
  it("Item 6 (SW-V7-S6-L01): enforces LF in .gitattributes across CSS/Circom/TXT/VCF/FA/FASTA/FASTQ/LICENSE with IDX_CRLF == 0 and WT_CRLF == 0", function () {
    const attrs = fs.readFileSync(path.resolve(".gitattributes"), "utf8");
    for (const rule of [
      "*.css text eol=lf",
      "*.circom text eol=lf",
      "*.txt text eol=lf",
      "*.vcf text eol=lf",
      "*.fa text eol=lf",
      "*.fasta text eol=lf",
      "*.fastq text eol=lf",
      "LICENSE text eol=lf",
    ]) {
      expect(attrs).to.include(rule);
    }
    const eolCheck = spawnSync("git", ["ls-files", "--eol"], { encoding: "utf8" });
    expect(eolCheck.status).to.equal(0);
    const lines = eolCheck.stdout.split(/\r?\n/).filter(Boolean);
    const idxCrlf = lines.filter((l) => l.includes("i/crlf"));
    const wtCrlf = lines.filter((l) => l.includes("w/crlf"));
    expect(idxCrlf, `Index CRLF files: ${idxCrlf.join(", ")}`).to.have.lengthOf(0);
    expect(wtCrlf, `Working-tree CRLF files: ${wtCrlf.join(", ")}`).to.have.lengthOf(0);
  });
});
