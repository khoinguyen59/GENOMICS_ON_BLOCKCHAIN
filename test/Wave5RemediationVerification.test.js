import { expect } from "chai";
import hre from "hardhat";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import {
  generateAsymmetricKeyPair,
  exportPublicKey,
  packageKeyCapsule,
  decryptKeyCapsule,
  clearVaultMemoryCache,
  saveOwnerCapsulePersistent,
  loadOwnerCapsulePersistent,
  saveBuyerCapsulePersistent,
  loadBuyerCapsulePersistent,
  getAllOwnerCapsulesPersistent,
  getAllBuyerCapsulesPersistent,
} from "../crypto/client_crypto.js";
import { isLoopbackHostname } from "../ipfs/kubo_client.js";
import { buildPhenopacket } from "../ipfs/phenopacket_builder.js";
import { sanitizeGenomicMetadata } from "../frontend/src/utils/asyncResilience.js";
import { parseVcfMetadata } from "../frontend/src/services/vcf/vcfParser.js";
import {
  TIMELOCK_ACTIONS,
  encodeTimelockAdminAction,
} from "../frontend/src/features/admin/timelockEncoder.js";
import {
  resolveDatasetKeys,
  dispatchCapsuleToBuyer,
  storeOwnerHandoffCapsule,
} from "../frontend/src/services/datasetService.js";
import { resolvePythonBin } from "../scripts/audit/python_bin_helper.mjs";

const CID_A = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
const CID_B = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx";
const CID_C = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ";
const URI_A = `ipfs://${CID_C}`;

const PYTHON_BIN = resolvePythonBin();

const BASH_BIN =
  process.platform === "win32" && fs.existsSync("C:\\Program Files\\Git\\bin\\bash.exe")
    ? "C:\\Program Files\\Git\\bin\\bash.exe"
    : "bash";

describe("Wave 5 Final Polish Remediation Verification Suite (8 H/M Blockers + 14 Low Items)", function () {
  this.timeout(180000);

  let ethers;
  let owner, seller, buyer, buyer2, newOwner;
  let token, nft, registry, zkVerifier;
  const PRICE = 100n * 10n ** 18n;
  const DURATION_30D = 30 * 24 * 3600;
  const DURATION_24H = 24 * 3600;

  async function advanceTime(seconds) {
    await ethers.provider.send("evm_increaseTime", [Number(seconds)]);
    await ethers.provider.send("evm_mine", []);
  }

  async function makeKeyAndCapsule(recipientSigner, senderAddr, keyHex = "ab".repeat(32), extra = null) {
    const kp = await generateAsymmetricKeyPair(false);
    const pubJwk = await exportPublicKey(kp.publicKey);
    const pubStr = typeof pubJwk === "string" ? pubJwk : JSON.stringify(pubJwk);
    const capsule = await packageKeyCapsule(keyHex, pubJwk, recipientSigner.address, senderAddr, extra);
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

    const ZkF = await ethers.getContractFactory("GenomicZkVerifier");
    zkVerifier = await ZkF.deploy(token.target);
    await zkVerifier.waitForDeployment();
    await (await registry.connect(owner).setZkVerifier(zkVerifier.target)).wait();
    await (await zkVerifier.connect(owner).setGenomicsRegistry(registry.target)).wait();

    for (const u of [buyer, buyer2, newOwner]) {
      await (await token.connect(owner).transfer(u.address, ethers.parseEther("5000"))).wait();
      await (await token.connect(u).approve(registry.target, ethers.MaxUint256)).wait();
    }
  });

  // =========================================================================
  // 1. S1-NEW-01 (High): Vectors A, B, C on GenomicsEscrowEngine & GenomicsRegistry
  // =========================================================================
  it("S1-NEW-01 Vector A: blocks Sybil Alice2 pause-lockout release, allows manual hold & dispute while Paused, and unlocks refund when stuck-paused past window", async function () {
    const h = ethers.keccak256(ethers.toUtf8Bytes("w5-s1-vec-a"));
    await (await registry.connect(seller).registerGenomicData(h, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    const k1 = await makeKeyAndCapsule(buyer, seller.address);
    const k2 = await makeKeyAndCapsule(buyer2, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(k1.pubStr)).wait();
    await (await registry.connect(buyer2).registerResearcherPublicKey(k2.pubStr)).wait();

    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(buyer2).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, k1.capsule)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer2.address, k2.capsule)).wait();

    // Seller transfers NFT to Sybil Alice2 (newOwner), who immediately pauses mid-window
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 1n)).wait();
    await advanceTime(3600);
    await (await registry.connect(newOwner).updateDataStatus(1n, 1)).wait(); // Paused

    // Buyer2 CAN enable setManualEscrowRelease(true) while Paused, while false remains blocked (H-01B)
    await (await registry.connect(buyer2).setManualEscrowRelease(1n, true)).wait();
    expect(await registry.manualEscrowRelease(1n, buyer2.address)).to.equal(true);
    await expect(registry.connect(buyer2).setManualEscrowRelease(1n, false)).to.be.revertedWithCustomError(
      registry,
      "DataNotActive"
    );

    // Advance 25 hours (past original 24h window while still Paused by Alice2)
    await advanceTime(25 * 3600);

    // Neither seller nor Alice2 can drain funds via releaseEscrow while Paused!
    await expect(registry.connect(seller).releaseEscrow(1n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DataNotActive"
    );
    await expect(registry.connect(newOwner).releaseEscrow(1n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DataNotActive"
    );

    // Buyer2 CAN still dispute while Paused!
    await (await registry.connect(buyer2).disputeCapsule(1n)).wait();
    expect(await registry.escrowDisputed(1n, buyer2.address)).to.equal(true);

    // Buyer1 (stuck-paused continuously past full 24h window & baseDl) recovers 100% via claimEscrowRefund!
    const b1Before = await token.balanceOf(buyer.address);
    await (await registry.connect(buyer).claimEscrowRefund(1n)).wait();
    expect(await token.balanceOf(buyer.address)).to.equal(b1Before + PRICE);
  });

  it("S1-NEW-01 Vector B: enforces global 15m anti-pulsing grace on secondary owner unpause (both pre-deadline and post-deadline unpause)", async function () {
    // Subcase B1: Secondary owner pauses at T=23h50m and unpauses at T=23h59m -> buyer gets 15m grace until 24h14m
    const h1 = ethers.keccak256(ethers.toUtf8Bytes("w5-s1-vec-b1"));
    await (await registry.connect(seller).registerGenomicData(h1, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    const k1 = await makeKeyAndCapsule(buyer, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(k1.pubStr)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, k1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 1n)).wait();

    await advanceTime(23 * 3600 + 50 * 60);
    await (await registry.connect(newOwner).updateDataStatus(1n, 1)).wait(); // Paused at 23h50m
    await advanceTime(9 * 60);
    const unpauseRc = await (await registry.connect(newOwner).updateDataStatus(1n, 0)).wait(); // Unpaused at 23h59m
    const unpauseTs = BigInt((await ethers.provider.getBlock(unpauseRc.blockNumber)).timestamp);

    expect(await registry.getEscrowLockDeadline(1n, buyer.address)).to.equal(unpauseTs + 15n * 60n);

    // Advance 6m (past original 24h deadline, still inside 15m grace): release blocked, dispute succeeds!
    await advanceTime(6 * 60);
    await expect(registry.connect(seller).releaseEscrow(1n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowActive"
    );
    await (await registry.connect(buyer).disputeCapsule(1n)).wait();
    expect(await registry.escrowDisputed(1n, buyer.address)).to.equal(true);

    // Subcase B2: Alice2 pauses at T=1h, holds until T=25h, unpauses at T=25h & tries 1s re-pause to erase grace
    const h2 = ethers.keccak256(ethers.toUtf8Bytes("w5-s1-vec-b2"));
    await (await registry.connect(seller).registerGenomicData(h2, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    const k2 = await makeKeyAndCapsule(buyer2, seller.address);
    await (await registry.connect(buyer2).registerResearcherPublicKey(k2.pubStr)).wait();
    await (await registry.connect(buyer2).grantAccessWithEscrow(2n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(2n, buyer2.address, k2.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 2n)).wait();

    await advanceTime(3600);
    await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait(); // Paused at 1h
    await advanceTime(24 * 3600);
    const unpauseRc2 = await (await registry.connect(newOwner).updateDataStatus(2n, 0)).wait(); // Unpaused at 25h
    const unpauseTs2 = BigInt((await ethers.provider.getBlock(unpauseRc2.blockNumber)).timestamp);

    // Cannot immediate-drain right after unpausing!
    await expect(registry.connect(seller).releaseEscrow(2n, buyer2.address)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowActive"
    );
    // Wave 9 stronger invariant: 1-second re-pause trick inside the 15m grace REVERTS PauseCooldownActive()!
    await expect(registry.connect(newOwner).updateDataStatus(2n, 1)).to.be.revertedWithCustomError(
      registry,
      "PauseCooldownActive"
    );
    expect(await registry.getEscrowLockDeadline(2n, buyer2.address)).to.be.gte(unpauseTs2 + 15n * 60n);
    await expect(registry.connect(seller).releaseEscrow(2n, buyer2.address)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowActive"
    );
    await (await registry.connect(buyer2).disputeCapsule(2n)).wait();
    expect(await registry.escrowDisputed(2n, buyer2.address)).to.equal(true);
  });

  it("S1-NEW-01 2nd-Order Hardening: blocks secondary-owner infinite pulsing grief (100x), double-pulse 15m+ zero-grace drain, and 1s-blip stuck-paused refund evasion", async function () {
    const k1 = await makeKeyAndCapsule(buyer, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(k1.pubStr)).wait();

    // 1. Wave 9 stronger invariant: 898s (< 15m) re-pause REVERTS PauseCooldownActive(); pulsing 2s every 15m1s (100x)
    // CANNOT extend past grantExpiry + actual pause seconds OR infinitely lock 30d escrow!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w5-2nd-1a-24h"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_24H, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, k1.capsule)).wait();
    const grant1 = await registry.accessGrants(1n, buyer.address);
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 1n)).wait();
    await advanceTime(10);
    await (await registry.connect(newOwner).updateDataStatus(1n, 1)).wait();
    await advanceTime(2);
    await (await registry.connect(newOwner).updateDataStatus(1n, 0)).wait();
    await advanceTime(895);
    await expect(registry.connect(newOwner).updateDataStatus(1n, 1)).to.be.revertedWithCustomError(
      registry,
      "PauseCooldownActive"
    );
    await advanceTime(10);
    for (let i = 0; i < 100; i++) {
      if (i > 0) await advanceTime(901);
      await (await registry.connect(newOwner).updateDataStatus(1n, 1)).wait();
      await advanceTime(2);
      await (await registry.connect(newOwner).updateDataStatus(1n, 0)).wait();
    }
    const dl1After = await registry.getEscrowLockDeadline(1n, buyer.address);
    const now1After = BigInt((await ethers.provider.getBlock("latest")).timestamp);
    expect(dl1After).to.be.lte(grant1.expiresAt + 360n);
    expect(dl1After).to.be.lt(now1After);
    await (await registry.connect(seller).releaseEscrow(1n, buyer.address)).wait();

    // Also on a 30d license: 5x 2s pulsing every 15m1s CANNOT lock seller past 24h + actual pause seconds!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w5-2nd-1a-30d"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(2n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(2n, buyer.address, k1.capsule)).wait();
    const dl2Init = await registry.getEscrowLockDeadline(2n, buyer.address);
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 2n)).wait();
    await advanceTime(23 * 3600 + 50 * 60);
    await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait();
    await advanceTime(2);
    await (await registry.connect(newOwner).updateDataStatus(2n, 0)).wait();
    for (let i = 0; i < 5; i++) {
      await advanceTime(901);
      await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait();
      await advanceTime(2);
      await (await registry.connect(newOwner).updateDataStatus(2n, 0)).wait();
    }
    const dl2After = await registry.getEscrowLockDeadline(2n, buyer.address);
    const now2After = BigInt((await ethers.provider.getBlock("latest")).timestamp);
    expect(dl2After).to.be.lte(dl2Init + 30n);
    expect(dl2After).to.be.lt(now2After);
    await (await registry.connect(seller).releaseEscrow(2n, buyer.address)).wait();

    // 2. Wave 9 stronger invariant: Alice2 immediate double-pulse after 24h pause REVERTS PauseCooldownActive(),
    // guaranteeing buyer full uninterrupted 15m Active grace!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w5-2nd-1c"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(3n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(3n, buyer.address, k1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 3n)).wait();
    await advanceTime(2);
    await (await registry.connect(newOwner).updateDataStatus(3n, 1)).wait();
    await advanceTime(DURATION_24H);
    const unpRc = await (await registry.connect(newOwner).updateDataStatus(3n, 0)).wait();
    const unpTs = BigInt((await ethers.provider.getBlock(unpRc.blockNumber)).timestamp);
    await expect(registry.connect(newOwner).updateDataStatus(3n, 1)).to.be.revertedWithCustomError(
      registry,
      "PauseCooldownActive"
    );
    expect(await registry.getEscrowLockDeadline(3n, buyer.address)).to.be.gte(unpTs + 15n * 60n);
    await expect(registry.connect(seller).releaseEscrow(3n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowActive"
    );
    await (await registry.connect(buyer).disputeCapsule(3n)).wait();

    // 3. Wave 9 stronger invariant: 1-second unpause blip REVERTS PauseCooldownActive(); AND after 15m Active +
    // 18h pause (30h cumulative stuck-paused), buyer STILL unlocks 100% claimEscrowRefund!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w5-2nd-1d"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(4n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(4n, buyer.address, k1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 4n)).wait();
    await advanceTime(2);
    await (await registry.connect(newOwner).updateDataStatus(4n, 1)).wait();
    await advanceTime(12 * 3600);
    await (await registry.connect(newOwner).updateDataStatus(4n, 0)).wait();
    await expect(registry.connect(newOwner).updateDataStatus(4n, 1)).to.be.revertedWithCustomError(
      registry,
      "PauseCooldownActive"
    );
    await advanceTime(15 * 60 + 1);
    await (await registry.connect(newOwner).updateDataStatus(4n, 1)).wait();
    await advanceTime(18 * 3600);
    const balBefore = await token.balanceOf(buyer.address);
    await (await registry.connect(buyer).claimEscrowRefund(4n)).wait();
    expect(await token.balanceOf(buyer.address)).to.equal(balBefore + PRICE);
  });

  it("S1-NEW-01 Vector C: same-seller mid-window revoke permanently blocks releaseEscrow even after 10 days while buyer claims 100% refund", async function () {
    const h = ethers.keccak256(ethers.toUtf8Bytes("w5-s1-vec-c"));
    await (await registry.connect(seller).registerGenomicData(h, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    const k1 = await makeKeyAndCapsule(buyer, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(k1.pubStr)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, k1.capsule)).wait();

    await advanceTime(3600);
    await (await registry.connect(seller).updateDataStatus(1n, 2)).wait(); // Same-seller mid-window revoke!

    // Even 10 days later, seller CANNOT drain funds via releaseEscrow
    await advanceTime(10 * 24 * 3600);
    await expect(registry.connect(seller).releaseEscrow(1n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DataNotActive"
    );

    // Buyer recovers 100% unconditionally via claimEscrowRefund
    const bal0 = await token.balanceOf(buyer.address);
    await (await registry.connect(buyer).claimEscrowRefund(1n)).wait();
    expect(await token.balanceOf(buyer.address)).to.equal(bal0 + PRICE);
  });

  // =========================================================================
  // 2. BOOST-V4-01 (High): Live deploy.js with VERIFIED_ZK_CEREMONY_VK_PATH (8-arg setupVerificationKeyV2 + BN254_P_MOD)
  // =========================================================================
  it("BOOST-V4-01: live deploy.js configures external VERIFIED_ZK_CEREMONY_VK_PATH (8-arg setupVerificationKeyV2, vkEpoch>=1) and rejects out-of-field coords", function () {
    const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "genochain_w5_extvk_"));
    const outContracts = path.join(tmpDir, "contracts");
    const outLocal = path.join(tmpDir, "local");
    fs.mkdirSync(outContracts, { recursive: true });
    fs.mkdirSync(outLocal, { recursive: true });

    try {
      const hhBin = path.resolve("node_modules/hardhat/dist/src/cli.js");
      const vkPath = path.resolve("frontend/public/zk/verification_key.json");
      const okRun = spawnSync(
        process.execPath,
        [hhBin, "run", "--no-compile", "scripts/deploy/deploy.js", "--network", "default"],
        {
          encoding: "utf8",
          env: {
            ...process.env,
            SKIP_SEEDING: "1",
            SKIP_ZK_CEREMONY: "0",
            DISABLE_FAUCET: "1",
            VERIFIED_ZK_CEREMONY_VK_PATH: vkPath,
            OUTPUT_CONTRACTS_DIR: outContracts,
            LOCAL_VAULT_DIR: outLocal,
          },
        }
      );
      expect(okRun.status, `deploy.js failed:\n${okRun.stdout}\n${okRun.stderr}`).to.equal(0);
      expect(okRun.stdout).to.include("Configured external verified BN254 Groth16 VK");
      expect(okRun.stdout).to.include("vkEpoch=1");
      const exported = JSON.parse(fs.readFileSync(path.join(outContracts, "contractAddresses.json"), "utf8"));
      expect(ethers.isAddress(exported.GenomicsRegistry)).to.equal(true);
      expect(ethers.isAddress(exported.GenomicZkVerifier)).to.equal(true);

      // Negative probe: coordinate >= BN254_P_MOD fails closed before sending any tx
      const badVk = JSON.parse(fs.readFileSync(vkPath, "utf8"));
      badVk.vk_alpha_1[0] = "21888242871839275222246405745257275088696311157297823662689037894645226208583"; // == BN254_P_MOD
      const badVkPath = path.join(tmpDir, "bad_vk.json");
      fs.writeFileSync(badVkPath, JSON.stringify(badVk));
      const badRun = spawnSync(
        process.execPath,
        [hhBin, "run", "--no-compile", "scripts/deploy/deploy.js", "--network", "default"],
        {
          encoding: "utf8",
          env: {
            ...process.env,
            SKIP_SEEDING: "1",
            SKIP_ZK_CEREMONY: "0",
            VERIFIED_ZK_CEREMONY_VK_PATH: badVkPath,
            OUTPUT_CONTRACTS_DIR: outContracts,
            LOCAL_VAULT_DIR: outLocal,
          },
        }
      );
      expect(badRun.status).to.not.equal(0);
      expect(badRun.stdout + badRun.stderr).to.include("out of range");
    } finally {
      fs.rmSync(tmpDir, { recursive: true, force: true });
    }
  });

  // =========================================================================
  // 3, 9, 11, 12. V4-S2-M1, V4-S2-L1, V4-S2-L2, BOOST-V4-06 #5 (Gateway & Dispatcher)
  // =========================================================================
  it("V4-S2-M1/L1/L2 + BOOST-V4-06#5: blocks authenticated >256KiB leaf CID aliasing (403), fixes check_allowed 6-tuple, redacts Ankr/WSS/checkpoint secrets, removes dead grace var", function () {
    const pyProbe = `
import json, os, sys, tempfile
sys.path.insert(0, os.path.abspath("deploy"))
sys.path.insert(0, os.path.abspath("scripts/demo"))

import ipfs_access_gateway as gw
import capsule_dispatcher as disp

VICTIM = "0x1111111111111111111111111111111111111111"
ATTACKER = "0x2222222222222222222222222222222222222222"
ROOT_CID = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
LEAF_CID = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
META_CID = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"

class FakeKubo:
    def list_dag_refs(self, cid):
        if cid == ROOT_CID:
            return [LEAF_CID]
        return []

class FakeRegistry:
    def __init__(self):
        self.items = {
            1: {"dataId": 1, "tokenId": 1, "currentOwner": VICTIM, "originalCreator": VICTIM, "status": 0, "rawCid": ROOT_CID, "summaryCid": "", "metadataCid": META_CID},
            2: {"dataId": 2, "tokenId": 2, "currentOwner": ATTACKER, "originalCreator": ATTACKER, "status": 0, "rawCid": LEAF_CID, "summaryCid": "", "metadataCid": META_CID},
            3: {"dataId": 3, "tokenId": 3, "currentOwner": ATTACKER, "originalCreator": ATTACKER, "status": 0, "rawCid": META_CID, "summaryCid": "", "metadataCid": LEAF_CID},
        }
    def get_all_datasets(self):
        return list(self.items.values())
    def get_genomic_data(self, data_id):
        return self.items[int(data_id)]
    def get_original_creator(self, token_id):
        return self.items[int(token_id)]["originalCreator"]
    def has_active_access(self, data_id, addr):
        return False

reg = FakeRegistry()
kubo = FakeKubo()
limiter = gw.UploadRateLimiter(db_path=":memory:", max_uploads_per_hour=5, max_uploads_per_ip_per_hour=2)
cat = gw.PublicMetadataCatalogIndex(
    reg,
    kubo_adapter=kubo,
    provenance_lookup=limiter.get_upload_provenance,
    provenance_backfill=limiter.backfill_upload_provenance,
)

# V4-S2-M1: Authenticated attacker registering dummy dataset pointing at Victim's >256KiB leaf CID MUST get 403!
ok2, st2, rsn2 = gw.authorize_cid_access(reg, 2, LEAF_CID, ATTACKER, catalog_index=cat, provenance_lookup=limiter.get_upload_provenance)
assert (ok2, st2) == (False, 403), f"Expected (False, 403) for attacker rawCid=leaf, got {(ok2, st2, rsn2)}"

ok3, st3, rsn3 = gw.authorize_cid_access(reg, 3, LEAF_CID, ATTACKER, catalog_index=cat, provenance_lookup=limiter.get_upload_provenance)
assert (ok3, st3) == (False, 403), f"Expected (False, 403) for attacker metadataCid=leaf, got {(ok3, st3, rsn3)}"

# Even without provenance_lookup (cold SQLite fallback), catalog_index first_reg_details MUST return Victim's (1, VICTIM, VICTIM) and deny 403!
ok2_cold, st2_cold, rsn2_cold = gw.authorize_cid_access(reg, 2, LEAF_CID, ATTACKER, catalog_index=cat, provenance_lookup=None)
assert (ok2_cold, st2_cold) == (False, 403), f"Cold fallback failed: {(ok2_cold, st2_cold, rsn2_cold)}"

# Victim remains authorized on own dataset #1 ROOT_CID
ok1, st1, _ = gw.authorize_cid_access(reg, 1, ROOT_CID, VICTIM, catalog_index=cat, provenance_lookup=limiter.get_upload_provenance)
assert (ok1, st1) == (True, 200), f"Victim root access broken: {(ok1, st1)}"

# Upload commit child leaf provenance binding (pre-anchor)
limiter2 = gw.UploadRateLimiter(db_path=":memory:", max_uploads_per_hour=5, max_uploads_per_ip_per_hour=2)
ok_res, msg_res, tok = limiter2.reserve(VICTIM, 300000, 1000, client_ip="10.0.0.1")
assert ok_res and tok
root_mh = gw._try_canonical_multihash(ROOT_CID)
leaf_mh = gw._try_canonical_multihash(LEAF_CID)
assert limiter2.commit(tok, 300000, 1001, cid=ROOT_CID, multihash=root_mh, child_multihashes={leaf_mh}, fallback_client_ip="10.0.0.1") is True
assert limiter2.get_upload_provenance(leaf_mh) == VICTIM.lower(), "Leaf provenance not committed on upload!"

# V4-S2-L1: check_allowed() unpacks all 6 values cleanly & enforces per-IP limits
allowed, reason = limiter2.check_allowed(VICTIM, 1024, 1002, client_ip="10.0.0.1")
assert allowed is True, f"check_allowed failed: {reason}"
ok_r2, _, tok2 = limiter2.reserve(ATTACKER, 1000, 1003, client_ip="10.0.0.1")
assert ok_r2 and limiter2.commit(tok2, 1000, 1004, fallback_client_ip="10.0.0.1") is True
allowed_ip, reason_ip = limiter2.check_allowed("0x3333333333333333333333333333333333333333", 1024, 1005, client_ip="10.0.0.1")
assert allowed_ip is False and "Per-IP" in reason_ip, f"Expected per-IP limit rejection, got {(allowed_ip, reason_ip)}"

# V4-S2-L2: 2-segment Ankr & wss://user:pass@host/token redaction in BOTH gateway & dispatcher + checkpoint save redaction
ankr_url = "https://rpc.ankr.com/base_sepolia/0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
wss_url = "wss://alice:topsecretpass@rpc.example.com/a1b2c3d4e5f6a1b2c3d4e5f6"
wss_16hex = "wss://alice:topsecretpass@rpc.example.com/0123456789abcdef"
benign_500 = "https://rpc.example.com/status/healthcheckendpointxyz returned HTTP 500"
ipfs_url = f"https://ipfs.genochain.example.com/ipfs/{ROOT_CID}"
for mod in (gw, disp):
    red_ankr = mod.redact_sensitive_url_text(ankr_url)
    assert "0123456789abcdef" not in red_ankr and "[REDACTED]" in red_ankr, f"Ankr leaked in {mod.__name__}: {red_ankr}"
    red_wss = mod.redact_sensitive_url_text(wss_url)
    assert "topsecretpass" not in red_wss and "a1b2c3d4e5f6" not in red_wss, f"WSS leaked in {mod.__name__}: {red_wss}"
    red_wss16 = mod.redact_sensitive_url_text(wss_16hex)
    assert "0123456789abcdef" not in red_wss16 and "topsecretpass" not in red_wss16, f"WSS 16-hex leaked in {mod.__name__}: {red_wss16}"
    assert mod.redact_sensitive_url_text(benign_500) == benign_500, f"Benign path over-redacted in {mod.__name__}"
    assert mod.redact_sensitive_url_text(ipfs_url) == ipfs_url, f"IPFS CID mangled in {mod.__name__}"

with tempfile.TemporaryDirectory() as td:
    cp_path = os.path.join(td, "cp.json")
    cp = {"chainId": 84532, "registryAddress": VICTIM, "genesisHash": "0x1", "pendingOrders": {}, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {}}
    disp.mark_pending_order(cp["pendingOrders"], "1:0xabc", 1, ATTACKER, True, f"rpc_err: {ankr_url} / {wss_url}")
    disp.save_checkpoint(cp_path, cp, 42)
    persisted = open(cp_path, "r", encoding="utf-8").read()
    assert "0123456789abcdef" not in persisted and "topsecretpass" not in persisted and "a1b2c3d4e5f6" not in persisted

# BOOST-V4-06 #5: Zero dead _post_allow_half_close_grace in gateway
# Wave 10 RC4: scan the facade AND every deploy/genochain_gateway/*.py module (gateway split).
import glob as _glob
gw_src = chr(10).join(
    open(p, "r", encoding="utf-8").read()
    for p in ["deploy/ipfs_access_gateway.py"] + sorted(_glob.glob("deploy/genochain_gateway/*.py"))
)
assert len(gw_src) > 100000, "gateway source scan unexpectedly small"
assert "_post_allow_half_close_grace" not in gw_src, "Dead _post_allow_half_close_grace still present!"
print("PY_WAVE5_OK")
`;
    const run = spawnSync(PYTHON_BIN, ["-c", pyProbe], { encoding: "utf8" });
    expect(run.status, `Python probe failed:\n${run.stdout}\n${run.stderr}`).to.equal(0);
    expect(run.stdout).to.include("PY_WAVE5_OK");
  });

  // =========================================================================
  // 4. S4-NEW-02 + BOOST-V4-04: VITE_KUBO_GATEWAY in CSP + Unified Loopback Rejection
  // =========================================================================
  it("S4-NEW-02/BOOST-V4-04: includes VITE_KUBO_GATEWAY & VITE_KUBO_RPC in prod CSP and rejects all IPv4/IPv6/SIIT/NAT64 loopback hosts uniformly", async function () {
    const { isLoopbackHost, collectProductionConnectOrigins, collectProductionImgOrigins } = await import("../frontend/vite.config.js");

    const origins = collectProductionConnectOrigins({
      VITE_KUBO_GATEWAY: "https://ipfs.genochain.example.com/ipfs",
      VITE_KUBO_RPC: "https://rpc-kubo.genochain.example.com",
      VITE_RPC_URL: "https://sepolia.base.org",
    });
    expect(origins).to.include("https://ipfs.genochain.example.com");
    expect(origins).to.include("https://rpc-kubo.genochain.example.com");
    expect(origins).to.include("https://sepolia.base.org");

    const imgOrigins = collectProductionImgOrigins({
      VITE_CSP_IMG_ALLOWLIST: "https://cdn.genochain.example.com/assets, http://127.0.0.1:8080",
      VITE_IPFS_ACCESS_GATEWAY_URL: "https://ipfs.genochain.example.com",
    });
    expect(imgOrigins).to.include("https://cdn.genochain.example.com");
    expect(imgOrigins).to.include("https://ipfs.genochain.example.com");
    expect(imgOrigins.some((o) => o.includes("127.0.0.1"))).to.equal(false);

    const { default: buildViteCfg } = await import("../frontend/vite.config.js");
    const nonLocalCfg = buildViteCfg({ mode: "production" });
    const prevViteChain = process.env.VITE_CHAIN_ID;
    let transformedHtml = "";
    try {
      process.env.VITE_CHAIN_ID = "11155111";
      const sepCfg = buildViteCfg({ mode: "production" });
      const cspPlugin = sepCfg.plugins.find((p) => p && p.name === "genochain-prod-csp-hardening");
      const baseHtml = fs.readFileSync(path.resolve("frontend/index.html"), "utf8");
      transformedHtml = cspPlugin.transformIndexHtml(baseHtml);
      expect(transformedHtml).to.include("img-src 'self' data: blob:;");
      expect(transformedHtml).to.not.match(/img-src[^;]*https:/);
    } finally {
      if (prevViteChain === undefined) delete process.env.VITE_CHAIN_ID;
      else process.env.VITE_CHAIN_ID = prevViteChain;
    }
    expect(nonLocalCfg).to.be.an("object");

    const loopbackHosts = [
      "127.0.0.1",
      "127.255.0.42",
      "localhost",
      "foo.localhost",
      "0.0.0.0",
      "[::]",
      "[0::]",
      "[::1]",
      "[::0:1]",
      "[0::1]",
      "[::0001]",
      "[0:0:0:0:0:0:0:1]",
      "[::ffff:127.0.0.1]",
      "[::ffff:7f00:1]",
      "[::ffff:0:7f00:1]",
      "[0:0::ffff:0:7f00:1]",
      "[64:ff9b::7f00:1]",
      "[64:ff9b::0:7f00:1]",
      "[64:ff9b:1::7f00:1]",
      "[64:ff9b::127.0.0.1]",
    ];
    for (const h of loopbackHosts) {
      expect(isLoopbackHost(h), `vite isLoopbackHost must reject ${h}`).to.equal(true);
      expect(isLoopbackHostname(h), `kubo_client isLoopbackHostname must reject ${h}`).to.equal(true);
    }
    expect(isLoopbackHost("ipfs.genochain.example.com")).to.equal(false);
    expect(isLoopbackHostname("ipfs.genochain.example.com")).to.equal(false);

    const web3Src = fs.readFileSync(path.resolve("frontend/src/context/Web3Context.jsx"), "utf8");
    expect(web3Src).to.include("isLoopbackHostname");
    expect(web3Src).to.include("return isLoopbackHostname(parsed.hostname)");
  });

  // =========================================================================
  // 5. S4-NEW-03: 6-dec USDC rescueTokens, 16 Timelock Actions, Explicit Booleans, Split-Ownership Lock Fix
  // =========================================================================
  it("S4-NEW-03: encodes 6-decimal USDC rescueTokens/rescueSatelliteTokens, all 16 onlyOwner actions, explicit booleans, and per-contract Timelock lock flags", function () {
    expect(TIMELOCK_ACTIONS).to.have.lengthOf(16);
    const regIface = new ethers.Interface(JSON.parse(fs.readFileSync(path.resolve("frontend/src/contracts/GenomicsRegistryABI.json"), "utf8")));
    const zkIface = new ethers.Interface(JSON.parse(fs.readFileSync(path.resolve("frontend/src/contracts/GenomicZkVerifierABI.json"), "utf8")));

    const addrs = {
      registry: "0x1111111111111111111111111111111111111111",
      token: "0x2222222222222222222222222222222222222222",
      nft: "0x3333333333333333333333333333333333333333",
      zkVerifier: "0x4444444444444444444444444444444444444444",
    };
    const usdcAddr = "0x5555555555555555555555555555555555555555";
    const toAddr = "0x6666666666666666666666666666666666666666";
    const satAddr = "0x7777777777777777777777777777777777777777";

    // 6-decimal USDC rescueTokens -> 25.5 USDC == 25_500_000n (NOT 25.5e18!)
    const rUsdc = encodeTimelockAdminAction({
      action: "rescueTokens",
      addresses: addrs,
      rescueTargetContract: "registry",
      rescueTokenInput: usdcAddr,
      rescueToInput: toAddr,
      rescueAmountInput: "25.5",
      tokenDecimals: 6,
    });
    const parsedUsdc = regIface.parseTransaction({ data: rUsdc.innerCalldata });
    expect(parsedUsdc.name).to.equal("rescueTokens");
    expect(parsedUsdc.args[2]).to.equal(25_500_000n);

    // All 4 newly added Wave-1 onlyOwner actions
    const rSat = encodeTimelockAdminAction({
      action: "rescueSatelliteTokens",
      addresses: addrs,
      rescueSatelliteInput: satAddr,
      rescueTokenInput: usdcAddr,
      rescueToInput: toAddr,
      rescueAmountInput: "10",
      tokenDecimals: 6,
    });
    const parsedSat = regIface.parseTransaction({ data: rSat.innerCalldata });
    expect(parsedSat.name).to.equal("rescueSatelliteTokens");
    expect(parsedSat.args[0]).to.equal(satAddr);
    expect(parsedSat.args[3]).to.equal(10_000_000n);

    const rLink = encodeTimelockAdminAction({
      action: "setGenomicsRegistry",
      addresses: addrs,
      genomicsRegistryInput: addrs.registry,
    });
    expect(rLink.target).to.equal(addrs.zkVerifier);
    expect(zkIface.parseTransaction({ data: rLink.innerCalldata }).args[0]).to.equal(addrs.registry);

    const rPause = encodeTimelockAdminAction({
      action: "setBountyCreationPaused",
      addresses: addrs,
      bountyCreationPaused: false,
      bountyCreationPausedTarget: false, // explicit boolean (NOT forced-inverted to true!)
    });
    expect(zkIface.parseTransaction({ data: rPause.innerCalldata }).args[0]).to.equal(false);

    const rLeg = encodeTimelockAdminAction({
      action: "setLegacyRegistrationDisabled",
      addresses: addrs,
      legacyRegistrationDisabled: true,
      legacyRegistrationDisabledTarget: true, // explicit boolean (NOT forced-inverted to false!)
    });
    expect(regIface.parseTransaction({ data: rLeg.innerCalldata }).args[0]).to.equal(true);

    // Split-ownership boolean trap fixed in AdminPortal.jsx
    const adminSrc = fs.readFileSync(path.resolve("frontend/src/features/admin/AdminPortal.jsx"), "utf8");
    expect(adminSrc).to.include("const registryTimelockLocked = Boolean(telemetry.isRegistryTimelock);");
    expect(adminSrc).to.include("const tokenTimelockLocked = Boolean(telemetry.isTokenTimelock);");
    expect(adminSrc).to.include("const nftTimelockLocked = Boolean(telemetry.isNftTimelock);");
    expect(adminSrc).to.include("const zkTimelockLocked = Boolean(telemetry.isZkTimelock);");
    expect(adminSrc).to.not.include("telemetry.isTimelockGoverned || telemetry.isRegistryTimelock");
  });

  // =========================================================================
  // 6. BOOST-V4-03 / S4-NEW-04: 6,432-char PUA+nonchar saturated sanitizer never throws
  // =========================================================================
  it("BOOST-V4-03: sanitizeGenomicMetadata short-circuits without VCF tokens and never throws on 6,432-char PUA+nonchar saturated strings", function () {
    let saturated = "";
    for (let cp = 0xe000; cp <= 0xf8ff; cp++) saturated += String.fromCharCode(cp);
    for (let cp = 0xfdd0; cp <= 0xfdef; cp++) saturated += String.fromCharCode(cp);
    expect(saturated.length).to.equal(6432);

    // 1. Saturated string WITHOUT VCF tokens short-circuits cleanly and strips XSS
    const resPlain = sanitizeGenomicMetadata(`${saturated}<script>alert(1)</script>OK`);
    expect(resPlain.endsWith("OK")).to.equal(true);
    expect(resPlain).to.not.include("<script>");

    // 2. Saturated string WITH VCF tokens + tag-spliced multi-char sentinel collision probe NEVER throws!
    const hostile = `${saturated}\uE000GNC_0_<img src=x>O\uE001 and <DEL> and A<G>T<iframe srcdoc="x">bad</iframe>`;
    const resVcf = sanitizeGenomicMetadata(hostile);
    expect(resVcf).to.include("<DEL>");
    expect(resVcf).to.include("A<G>T");
    expect(resVcf).to.not.include("<img");
    expect(resVcf).to.not.include("<iframe");
  });

  // =========================================================================
  // 7. NEW-CRITIC-01: Secondary NFT Owner Handoff Decrypt (Active/Paused) + Buyer Escrow Dispatch
  // =========================================================================
  it("NEW-CRITIC-01: secondary NFT owner uses on-chain getOwnerHandoffCapsule fallback to self-decrypt (Active/Paused) and fulfill buyer escrows", async function () {
    clearVaultMemoryCache();
    const origKeyHex = "11".repeat(32);
    const origSumHex = "22".repeat(32);
    const h = ethers.keccak256(ethers.toUtf8Bytes("w5-handoff-e2e"));
    await (await registry.connect(seller).registerGenomicData(h, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();

    // Seller stores own local owner capsule; newOwner & buyer register RSA keys
    const sellerK = await makeKeyAndCapsule(seller, seller.address, origKeyHex, { summaryKeyHex: origSumHex });
    await saveOwnerCapsulePersistent(CID_A, sellerK.capsule, seller.address);
    const newOwnerK = await makeKeyAndCapsule(newOwner, seller.address);
    const buyerK = await makeKeyAndCapsule(buyer, newOwner.address);
    await (await registry.connect(newOwner).registerResearcherPublicKey(newOwnerK.pubStr)).wait();
    await (await registry.connect(buyer).registerResearcherPublicKey(buyerK.pubStr)).wait();

    // Seller uses datasetService.storeOwnerHandoffCapsule to store DEK handoff on-chain for newOwner, then transfers NFT
    await storeOwnerHandoffCapsule({
      dataId: 1n,
      nextOwnerAddress: newOwner.address,
      rawCid: CID_A,
      ownerAddress: seller.address,
      account: seller.address,
      signer: seller,
      registryContract: registry.connect(seller),
      ownerKeyPair: sellerK.kp,
    });
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 1n)).wait();

    // Wipe local cache completely: newOwner has ZERO local owner capsule!
    clearVaultMemoryCache();

    // 1. newOwner resolves keys on Active dataset via on-chain getOwnerHandoffCapsule fallback
    const resolvedActive = await resolveDatasetKeys({
      dataset: { dataId: 1n, rawCid: CID_A, owner: newOwner.address },
      account: newOwner.address,
      contracts: { registry: registry.connect(newOwner) },
      researcherKeyPair: newOwnerK.kp,
    });
    expect(resolvedActive.keyHex).to.equal(origKeyHex);
    expect(resolvedActive.summaryKeyHex).to.equal(origSumHex);

    // 2. newOwner pauses dataset -> STILL resolves keys on Paused dataset after fresh cache wipe!
    clearVaultMemoryCache();
    await (await registry.connect(newOwner).updateDataStatus(1n, 1)).wait();
    const resolvedPaused = await resolveDatasetKeys({
      dataset: { dataId: 1n, rawCid: CID_A, owner: newOwner.address },
      account: newOwner.address,
      contracts: { registry: registry.connect(newOwner) },
      researcherKeyPair: newOwnerK.kp,
    });
    expect(resolvedPaused.keyHex).to.equal(origKeyHex);
    await (await registry.connect(newOwner).updateDataStatus(1n, 0)).wait();

    // 3. Buyer opens escrow -> newOwner (with zero local cache) fulfills via dispatchCapsuleToBuyer fallback!
    clearVaultMemoryCache();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await dispatchCapsuleToBuyer({
      dataId: 1n,
      recipientAddress: buyer.address,
      recipientPublicKeyJwk: buyerK.pubJwk,
      rawCid: CID_A,
      ownerAddress: newOwner.address,
      account: newOwner.address,
      signer: newOwner,
      registryContract: registry.connect(newOwner),
      ownerKeyPair: newOwnerK.kp,
    });
    const deliveredCap = await registry.connect(buyer).getTransformedCapsule(1n);
    const unwrapped = await decryptKeyCapsule(deliveredCap, buyerK.kp.privateKey);
    expect(unwrapped.keyHex).to.equal(origKeyHex);
    expect(unwrapped.summaryKeyHex).to.equal(origSumHex);
  });

  // =========================================================================
  // 8, 10, 18. NEW-S6-ENV-01, V4-S6-L1, RES-F82: bash source + 0 CRLF + SIWE_DOMAIN + CI pipefail
  // =========================================================================
  it("NEW-S6-ENV-01/V4-S6-L1/RES-F82: enforces strict LF, bash-sourceable .env.production.example, SIWE_DOMAIN wiring, and hardened CI workflows", function () {
    for (const rel of ["deploy/.env.production.example", ".gitattributes", "frontend/index.html", "deploy/kubo-private-init.sh"]) {
      const raw = fs.readFileSync(path.resolve(rel));
      expect(raw.includes(Buffer.from("\r\n")), `CRLF detected in ${rel}`).to.equal(false);
    }
    const sourced = spawnSync(
      BASH_BIN,
      ["-c", 'set -euo pipefail; set -a; source deploy/.env.production.example; set +a; printf "%s" "$VITE_CHAIN_NAME"'],
      { encoding: "utf8" }
    );
    expect(sourced.status, sourced.stderr).to.equal(0);
    expect(sourced.stdout).to.equal("Base Sepolia");

    const compose = fs.readFileSync(path.resolve("deploy/docker-compose.vps.yml"), "utf8");
    expect(compose).to.include("SIWE_DOMAIN=");
    const secCi = fs.readFileSync(path.resolve(".github/workflows/security_ci.yml"), "utf8");
    expect(secCi).to.include("docker compose -f deploy/docker-compose.vps.yml");
    expect(secCi).to.include("STRICT_CHAIN_ADDRESS_CHECK=1");
  });

  // =========================================================================
  // 13, 14, 15, 16, 17. S5-RES-05, S5-L01/L02, NEW-S4-03, BOOST-V4-06 #1/#3, S1-RES-07
  // =========================================================================
  it("S5-RES-05/S5-L01/S5-L02/NEW-S4-03/BOOST-V4-06: verifies key_vault isolation & legacy fallback, 0|2 het, PATHOGENICITY reject, and static/window guards", async function () {
    clearVaultMemoryCache();
    const ACCT_A = "0x1111111111111111111111111111111111111111";
    const ACCT_B = "0x2222222222222222222222222222222222222222";

    // Untrusted JSON `owner` MUST NOT hijack empty activeVaultAccount ("")
    const fakeCap = JSON.stringify({ owner: ACCT_B, version: "GENO-ASYM-RSA-OAEP-v2", keyCipher: "aa".repeat(256) });
    await saveOwnerCapsulePersistent(CID_A, fakeCap, null);
    // If activeVaultAccount had been hijacked to ACCT_B, getAllOwnerCapsulesPersistent(null) would return ACCT_B's capsule instead of global!
    expect(await getAllOwnerCapsulesPersistent(null)).to.deep.equal([]);

    // Owner-verified `global:` legacy fallback in loadOwnerCapsulePersistent
    const legacyCapA = JSON.stringify({ owner: ACCT_A, version: "GENO-ASYM-RSA-OAEP-v2", keyCipher: "bb".repeat(256) });
    await saveOwnerCapsulePersistent(CID_B, legacyCapA, "global", { preserveActiveAccount: true });
    expect(await loadOwnerCapsulePersistent(CID_B, ACCT_A)).to.equal(legacyCapA);
    expect(await loadOwnerCapsulePersistent(CID_B, ACCT_B)).to.equal(null);

    // Wave 6 NEW-W5-S5-02 / BOOST-V5-L03 stronger invariant: normalizeVaultDataId throws TypeError on
    // non-positive/malformed/colon IDs instead of silently falling back to unscoped key (null/undefined remain unscoped)
    const buyerCap = JSON.stringify({ recipient: ACCT_A, version: "GENO-ASYM-RSA-OAEP-v2", keyCipher: "cc".repeat(256) });
    for (const badId of ["0", "-1", "0x0", "NaN", "Infinity", "foo:bar"]) {
      let threwTypeErr = false;
      try {
        await saveBuyerCapsulePersistent(CID_C, buyerCap, ACCT_A, badId);
      } catch (e) {
        threwTypeErr = e instanceof TypeError;
      }
      expect(threwTypeErr, `Expected TypeError on malformed dataId=${badId}`).to.equal(true);
    }
    await saveBuyerCapsulePersistent(CID_C, buyerCap, ACCT_A, null);
    expect(await loadBuyerCapsulePersistent(CID_C, ACCT_A, null)).to.equal(buyerCap);
    const allBuyerCaps = await getAllBuyerCapsulesPersistent(ACCT_A);
    expect(allBuyerCaps).to.have.lengthOf(1);
    expect(allBuyerCaps[0].dataId).to.equal(undefined);
    expect(allBuyerCaps[0].rawCid).to.equal(CID_C);

    // S5-L02: vcfParser multiallelic 0|2 -> heterozygous, 2|2 -> homozygous alt
    const vcf02 = "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT\tSAMPLE1\nchr12\t111803962\trs671\tG\tA,T\t99\tPASS\t.\tGT\t0|2\n";
    expect(parseVcfMetadata(vcf02, "multi.vcf", "en").detectedZygosity).to.equal("0/1 Heterozygous");
    const vcf22 = "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT\tSAMPLE1\nchr12\t111803962\trs671\tG\tA,T\t99\tPASS\t.\tGT\t2|2\n";
    expect(parseVcfMetadata(vcf22, "multi2.vcf", "en").detectedZygosity).to.equal("1/1 Homozygous Alt");

    // S5-L02: phenopacket_builder rejects PATHOGENICITY fail-closed, allows NON-PATHOGENICITY
    expect(() =>
      buildPhenopacket({
        subjectId: "DONOR_PATHOGENICITY_TEST",
        disease: "Test",
        clinicalSignificance: "HIGH_PATHOGENICITY",
        variants: [{ gene: "ALDH2", pathogenicity: "PATHOGENICITY" }],
      })
    ).to.throw(/INV-11/i);
    const nonPathPkt = buildPhenopacket({
      subjectId: "DONOR_NON_PATHOGENICITY_TEST",
      disease: "Benign Variant",
      clinicalSignificance: "NON-PATHOGENICITY",
      variants: [{ gene: "ALDH2", pathogenicity: "NON_PATHOGENICITY" }],
    });
    expect(nonPathPkt.metaData.phenopacketSchemaVersion).to.equal("2.0.0");

    // Source checks for S5-L01, BOOST-V4-06 #1/#3, S1-RES-07, S4-RES-06
    const catalogSrc = fs.readFileSync(path.resolve("frontend/src/hooks/useGenomicCatalog.js"), "utf8");
    expect(catalogSrc).to.include("(d.statusNum === 1 || d.statusNum === 2)");
    const verifySrc = fs.readFileSync(path.resolve("scripts/deploy/verify_deployment.js"), "utf8");
    expect(verifySrc).to.include("GenomicsRegistry.commitRevealRequired() == true on non-local chain");
    const axeSrc = fs.readFileSync(path.resolve("scripts/audit/audit_ui_ux_axe.py"), "utf8");
    expect(axeSrc).to.not.include("cmd /c");
  });
});
