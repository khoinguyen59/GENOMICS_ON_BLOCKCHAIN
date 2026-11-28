import { expect } from "chai";
import hre from "hardhat";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import {
  generateAsymmetricKeyPair,
  exportPublicKey,
  packageKeyCapsule,
  clearVaultMemoryCache,
  saveBuyerCapsulePersistent,
  loadBuyerCapsulePersistent,
  getAllBuyerCapsulesPersistent,
  exportSovereignKeyVault,
  importSovereignKeyVault,
} from "../crypto/client_crypto.js";
import { normalizeKuboEndpoint } from "../ipfs/kubo_client.js";
import { parseVcfMetadata } from "../frontend/src/services/vcf/vcfParser.js";
import { extractSafePhenopacketFields } from "../frontend/src/utils/phenopacketSafeParser.js";
import { localizeZygosity } from "../frontend/src/hooks/useGenomicFilters.js";

const CID_A = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
const CID_B = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx";
const CID_C = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ";
const URI_A = `ipfs://${CID_C}`;

const PYTHON_BIN = fs.existsSync(path.resolve(".venv/Scripts/python.exe"))
  ? path.resolve(".venv/Scripts/python.exe")
  : fs.existsSync(path.resolve(".venv/bin/python"))
    ? path.resolve(".venv/bin/python")
    : "python";

describe("Wave 6 Final Surgical Micro-Fix Verification Suite (S1 Escrow + S2 Gateway + All Low Polish)", function () {
  this.timeout(180000);

  let ethers;
  let owner, seller, buyer, buyer2, newOwner;
  let token, nft, registry;
  const PRICE = 100n * 10n ** 18n;
  const DURATION_30D = 30 * 24 * 3600;
  const DURATION_29D = 29 * 24 * 3600;
  const DURATION_7D = 7 * 24 * 3600;
  const DURATION_24H = 24 * 3600;

  async function advanceTime(seconds) {
    await ethers.provider.send("evm_increaseTime", [Number(seconds)]);
    await ethers.provider.send("evm_mine", []);
  }

  async function makeKeyAndCapsule(recipientSigner, senderAddr, keyHex = "cd".repeat(32)) {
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
  // 1. BOOST-V5-H01 / NEW-W5-S1-01: CASE_1A, CASE_1B, CASE_1C (Vector C), CASE_1D
  // =========================================================================
  it("BOOST-V5-H01 CASE_1A & CASE_1B: Paused -> Revoked mid-window blocks 0s-grace drain and preserves manual +7d hold", async function () {
    const k1 = await makeKeyAndCapsule(buyer, seller.address);
    const k2 = await makeKeyAndCapsule(buyer2, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(k1.pubStr)).wait();
    await (await registry.connect(buyer2).registerResearcherPublicKey(k2.pubStr)).wait();

    // CASE_1A: O2 pauses at T=1h, holds 24h (T=25h), revokes (1->2) -> NO 0s-grace drain; buyer retains ~23h to dispute!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w6-case-1a"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, k1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 1n)).wait();

    await advanceTime(3600);
    await (await registry.connect(newOwner).updateDataStatus(1n, 1)).wait(); // Paused at 1h
    await advanceTime(DURATION_24H);
    const revRc = await (await registry.connect(newOwner).updateDataStatus(1n, 2)).wait(); // Paused -> Revoked at 25h
    const revTs = BigInt((await ethers.provider.getBlock(revRc.blockNumber)).timestamp);

    const dl1a = await registry.getEscrowLockDeadline(1n, buyer.address);
    expect(dl1a).to.be.gte(revTs + 22n * 3600n);
    await expect(registry.connect(seller).releaseEscrow(1n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DataNotActive"
    );
    await (await registry.connect(buyer).disputeCapsule(1n)).wait();
    expect(await registry.escrowDisputed(1n, buyer.address)).to.equal(true);

    // CASE_1B: Buyer sets +7d manual hold -> O2 pauses 8d -> O2 revokes -> manual hold NOT defeated!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w6-case-1b"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer2).grantAccessWithEscrow(2n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(2n, buyer2.address, k2.capsule)).wait();
    await (await registry.connect(buyer2).setManualEscrowRelease(2n, true)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 2n)).wait();

    await advanceTime(3600);
    await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait(); // Paused at 1h
    await advanceTime(8 * DURATION_24H);
    const revRc2 = await (await registry.connect(newOwner).updateDataStatus(2n, 2)).wait(); // Paused -> Revoked at 8d+1h
    const revTs2 = BigInt((await ethers.provider.getBlock(revRc2.blockNumber)).timestamp);

    expect(await registry.getEscrowLockDeadline(2n, buyer2.address)).to.be.gte(revTs2 + 7n * BigInt(DURATION_24H));
    await expect(registry.connect(seller).releaseEscrow(2n, buyer2.address)).to.be.revertedWithCustomError(
      registry,
      "DataNotActive"
    );
    await (await registry.connect(buyer2).disputeCapsule(2n)).wait();
    expect(await registry.escrowDisputed(2n, buyer2.address)).to.equal(true);
  });

  it("BOOST-V5-H01 CASE_1C: closes Vector C same-seller bypass across S->O2 and O2->S transfers while keeping post-expiry GDPR revoke safe", async function () {
    const k1 = await makeKeyAndCapsule(buyer, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(k1.pubStr)).wait();

    // 1C-i: S pauses at T=1h -> transfers NFT to O2 -> O2 revokes at T=26h -> Vector C blocks release forever & unlocks buyer refund!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w6-case-1c-i"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, k1.capsule)).wait();
    await advanceTime(3600);
    await (await registry.connect(seller).updateDataStatus(1n, 1)).wait(); // S pauses
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 1n)).wait();
    await advanceTime(25 * 3600);
    await (await registry.connect(newOwner).updateDataStatus(1n, 2)).wait(); // O2 revokes
    await advanceTime(10 * DURATION_24H);
    await expect(registry.connect(seller).releaseEscrow(1n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DataNotActive"
    );
    const bal1 = await token.balanceOf(buyer.address);
    await (await registry.connect(buyer).claimEscrowRefund(1n)).wait();
    expect(await token.balanceOf(buyer.address)).to.equal(bal1 + PRICE);

    // 1C-ii: S transfers NFT to O2 -> O2 pauses at T=1h -> transfers back to S -> S revokes at T=26h -> Vector C STILL triggers!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w6-case-1c-ii"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(2n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(2n, buyer.address, k1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 2n)).wait();
    await advanceTime(3600);
    await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait(); // O2 pauses
    await advanceTime(25 * 3600);
    await (await nft.connect(newOwner).transferFrom(newOwner.address, seller.address, 2n)).wait();
    await (await registry.connect(seller).updateDataStatus(2n, 2)).wait(); // S revokes
    await advanceTime(10 * DURATION_24H);
    await expect(registry.connect(seller).releaseEscrow(2n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DataNotActive"
    );
    const bal2 = await token.balanceOf(buyer.address);
    await (await registry.connect(buyer).claimEscrowRefund(2n)).wait();
    expect(await token.balanceOf(buyer.address)).to.equal(bal2 + PRICE);

    // 1C-iii (Post-expiry GDPR safety): After 24h window expires cleanly, S pauses 2h at T=25h then revokes at T=27h ->
    // MUST NOT retroactively resurrect expired escrow or let buyer steal refund!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w6-case-1c-iii"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_24H, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(3n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(3n, buyer.address, k1.capsule)).wait();
    await advanceTime(25 * 3600);
    await (await registry.connect(seller).updateDataStatus(3n, 1)).wait();
    await advanceTime(2 * 3600);
    await (await registry.connect(seller).updateDataStatus(3n, 2)).wait();
    await expect(registry.connect(buyer).claimEscrowRefund(3n)).to.be.revertedWithCustomError(
      registry,
      "CapsuleAlreadyDelivered"
    );
    await (await registry.connect(seller).releaseEscrow(3n, buyer.address)).wait();
  });

  it("BOOST-V5-H01 CASE_1D: late delivery bounds stuck-paused refund strictly to post-delivery 24h window and blocks revoke drain", async function () {
    const k1 = await makeKeyAndCapsule(buyer, seller.address);
    const k2 = await makeKeyAndCapsule(buyer2, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(k1.pubStr)).wait();
    await (await registry.connect(buyer2).registerResearcherPublicKey(k2.pubStr)).wait();

    await (await registry.connect(seller).registerGenomicData(ethers.id("w6-case-1d"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_29D, PRICE)).wait();
    await (await registry.connect(buyer2).grantAccessWithEscrow(1n, DURATION_29D, PRICE)).wait();

    // Seller delivers VERY LATE at T = 28d 23h -> 24h post-delivery floor sets deadline = 29d 23h
    await advanceTime(28 * DURATION_24H + 23 * 3600);
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, k1.capsule)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer2.address, k2.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 1n)).wait();

    await advanceTime(10);
    await (await registry.connect(newOwner).updateDataStatus(1n, 1)).wait(); // O2 pauses immediately after late delivery
    await advanceTime(DURATION_24H + 100); // 24h+ paused (> full post-delivery window!)

    // Buyer 1 immediately recovers 100% via claimEscrowRefund (NOT stalled for 29 days!)
    const b1Before = await token.balanceOf(buyer.address);
    await (await registry.connect(buyer).claimEscrowRefund(1n)).wait();
    expect(await token.balanceOf(buyer.address)).to.equal(b1Before + PRICE);

    // O2 revokes for Buyer 2 -> Buyer 2 STILL has ~24h to dispute (NO 0s-grace drain!)
    const revRc = await (await registry.connect(newOwner).updateDataStatus(1n, 2)).wait();
    const revTs = BigInt((await ethers.provider.getBlock(revRc.blockNumber)).timestamp);
    expect(await registry.getEscrowLockDeadline(1n, buyer2.address)).to.be.gte(revTs + 22n * 3600n);
    await expect(registry.connect(seller).releaseEscrow(1n, buyer2.address)).to.be.revertedWithCustomError(
      registry,
      "DataNotActive"
    );
    await (await registry.connect(buyer2).disputeCapsule(1n)).wait();
  });

  // =========================================================================
  // 2. BOOST-V5-H02 & S1-V5-CARRYOVER-01: CASE_2A (24h unclamped), PoC 2A, PoC 2B, 2nd-Order Double/Loop
  // =========================================================================
  it("BOOST-V5-H02 CASE_2A & S1-V5-CARRYOVER-01 PoC 2A/2B: unclamped 24h grace, pre-deposit priming, 1-2s carry-over, double-pulse & finite loop", async function () {
    const k1 = await makeKeyAndCapsule(buyer, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(k1.pubStr)).wait();

    // CASE_2A: 24h license (disputeWindow == accessDuration == 24h), O2 pauses 48h (exhausting 24h cross-owner credit)
    // -> unpauses at T=48h+10s -> buyer STILL gets unclamped full 15m grace + live hasActiveAccess & getTransformedCapsule!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w6-case-2a"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_24H, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, k1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 1n)).wait();

    await advanceTime(10);
    await (await registry.connect(newOwner).updateDataStatus(1n, 1)).wait();
    await advanceTime(48 * 3600);
    const unp2aRc = await (await registry.connect(newOwner).updateDataStatus(1n, 0)).wait();
    const unp2aTs = BigInt((await ethers.provider.getBlock(unp2aRc.blockNumber)).timestamp);

    expect(await registry.getEscrowLockDeadline(1n, buyer.address)).to.equal(unp2aTs + 15n * 60n);
    expect(await registry.hasActiveAccess(1n, buyer.address)).to.equal(true);
    expect(await registry.connect(buyer).getTransformedCapsule(1n)).to.equal(k1.capsule);
    await expect(registry.connect(seller).releaseEscrow(1n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowActive"
    );
    await (await registry.connect(buyer).disputeCapsule(1n)).wait();

    // PoC 2A (Pre-deposit priming + 50h pause + immediate 15m1s double-pulse): MUST preserve full 15m grace!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w6-poc-2a"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(seller).updateDataStatus(2n, 1)).wait(); // Pre-deposit prime
    await advanceTime(2);
    await (await registry.connect(seller).updateDataStatus(2n, 0)).wait();
    await advanceTime(500);
    await (await registry.connect(buyer).grantAccessWithEscrow(2n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(2n, buyer.address, k1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 2n)).wait();

    await advanceTime(398); // 2s before stale pre-deposit graceEnd!
    await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait();
    await advanceTime(50 * 3600);
    const unp2bRc = await (await registry.connect(newOwner).updateDataStatus(2n, 0)).wait();
    const unp2bTs = BigInt((await ethers.provider.getBlock(unp2bRc.blockNumber)).timestamp);
    expect(await registry.getEscrowLockDeadline(2n, buyer.address)).to.equal(unp2bTs + 15n * 60n);

    // Wave 9 stronger invariant: Immediate double-pulse after PoC 2A REVERTS PauseCooldownActive(),
    // guaranteeing buyer full 15m uninterrupted Active grace!
    await expect(registry.connect(newOwner).updateDataStatus(2n, 1)).to.be.revertedWithCustomError(
      registry,
      "PauseCooldownActive"
    );
    expect(await registry.getEscrowLockDeadline(2n, buyer.address)).to.equal(unp2bTs + 15n * 60n);

    // PoC 2B (Wave 9 stronger invariant): 898s (< 15m) re-pause REVERTS PauseCooldownActive();
    // pausing 6 minutes after 15m cooldown (still strictly before 48h completedDl) gives full 15m grace!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w6-poc-2b"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(3n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(3n, buyer.address, k1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 3n)).wait();

    // Exhaust 24h cross-owner credit first so completedDl = 48h
    await advanceTime(10);
    await (await registry.connect(newOwner).updateDataStatus(3n, 1)).wait();
    await advanceTime(DURATION_24H);
    await (await registry.connect(newOwner).updateDataStatus(3n, 0)).wait();
    // Advance to 47h40m, emit 2s priming pause, verify 895s re-pause reverts PauseCooldownActive(), then at 47h55m05s pause 6m crossing 48h!
    await advanceTime(23 * 3600 + 39 * 60 + 40);
    await (await registry.connect(newOwner).updateDataStatus(3n, 1)).wait();
    await advanceTime(2);
    await (await registry.connect(newOwner).updateDataStatus(3n, 0)).wait();
    await advanceTime(895);
    await expect(registry.connect(newOwner).updateDataStatus(3n, 1)).to.be.revertedWithCustomError(
      registry,
      "PauseCooldownActive"
    );
    await advanceTime(10); // >= 15m cooldown elapsed, still ~4m50s before 48h!
    await (await registry.connect(newOwner).updateDataStatus(3n, 1)).wait();
    await advanceTime(360); // 6m pause crossing completedDl = 48h
    const unp2cRc = await (await registry.connect(newOwner).updateDataStatus(3n, 0)).wait();
    const unp2cTs = BigInt((await ethers.provider.getBlock(unp2cRc.blockNumber)).timestamp);
    expect(await registry.getEscrowLockDeadline(3n, buyer.address)).to.equal(unp2cTs + 15n * 60n);

    // 2nd-order Infinite 25h Loop check (Wave 9): 895s re-pause REVERTS PauseCooldownActive();
    // once 15m+1s Active elapses, grace expired -> subsequent 25h pause CANNOT resurrect & seller releases cleanly!
    await advanceTime(895);
    await expect(registry.connect(newOwner).updateDataStatus(3n, 1)).to.be.revertedWithCustomError(
      registry,
      "PauseCooldownActive"
    );
    await advanceTime(10); // > 15m Active -> grace expired!
    await (await registry.connect(newOwner).updateDataStatus(3n, 1)).wait();
    await advanceTime(25 * 3600);
    await (await registry.connect(newOwner).updateDataStatus(3n, 0)).wait();
    await (await registry.connect(seller).releaseEscrow(3n, buyer.address)).wait();

    // S1-A1 (Wave 9): 450s (< 15m) re-pause REVERTS PauseCooldownActive(); post-cooldown 58m pause starting before 48h gives full 900s grace!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w6-s1-a1-58m"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(4n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(4n, buyer.address, k1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 4n)).wait();
    await advanceTime(10);
    await (await registry.connect(newOwner).updateDataStatus(4n, 1)).wait();
    await advanceTime(DURATION_24H);
    await (await registry.connect(newOwner).updateDataStatus(4n, 0)).wait();
    await advanceTime(23 * 3600 + 40 * 60);
    await (await registry.connect(newOwner).updateDataStatus(4n, 1)).wait();
    await advanceTime(1);
    await (await registry.connect(newOwner).updateDataStatus(4n, 0)).wait();
    await advanceTime(450);
    await expect(registry.connect(newOwner).updateDataStatus(4n, 1)).to.be.revertedWithCustomError(
      registry,
      "PauseCooldownActive"
    );
    await advanceTime(455); // total 905s > 15m cooldown, still ~4m50s before 48h!
    await (await registry.connect(newOwner).updateDataStatus(4n, 1)).wait();
    await advanceTime(3480); // 58m pause starting before 48h!
    const unpA1Rc = await (await registry.connect(newOwner).updateDataStatus(4n, 0)).wait();
    const unpA1Ts = BigInt((await ethers.provider.getBlock(unpA1Rc.blockNumber)).timestamp);
    expect(await registry.getEscrowLockDeadline(4n, buyer.address)).to.equal(unpA1Ts + 15n * 60n);

    // S1-B (Wave 9): Immediate 61m double-pulse right after crossing 48h REVERTS PauseCooldownActive(),
    // preserving full 15m uninterrupted Active grace!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w6-s1-b-61m"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(5n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(5n, buyer.address, k1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 5n)).wait();
    await advanceTime(2);
    await (await registry.connect(newOwner).updateDataStatus(5n, 1)).wait();
    await advanceTime(23 * 3600 + 59 * 60);
    await (await registry.connect(newOwner).updateDataStatus(5n, 0)).wait();
    await advanceTime(23 * 3600 + 58 * 60);
    await (await registry.connect(newOwner).updateDataStatus(5n, 1)).wait();
    await advanceTime(180);
    const unpB1Rc = await (await registry.connect(newOwner).updateDataStatus(5n, 0)).wait();
    const unpB1Ts = BigInt((await ethers.provider.getBlock(unpB1Rc.blockNumber)).timestamp);
    await expect(registry.connect(newOwner).updateDataStatus(5n, 1)).to.be.revertedWithCustomError(
      registry,
      "PauseCooldownActive"
    );
    expect(await registry.getEscrowLockDeadline(5n, buyer.address)).to.equal(unpB1Ts + 15n * 60n);
    await expect(registry.connect(seller).releaseEscrow(5n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowActive"
    );
  });

  // =========================================================================
  // 3. BOOST-V5-M02 (CASE_3_COMPRESSION): 7d window NOT compressed 672x into 15m + F07 anti-grief cap
  // =========================================================================
  it("BOOST-V5-M02 CASE_3_COMPRESSION: preserves full 7d inspection window across O2 pause while capping O2 grief finitely", async function () {
    const k1 = await makeKeyAndCapsule(buyer, seller.address);
    const k2 = await makeKeyAndCapsule(buyer2, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(k1.pubStr)).wait();
    await (await registry.connect(buyer2).registerResearcherPublicKey(k2.pubStr)).wait();

    await (await registry.connect(seller).registerGenomicData(ethers.id("w6-case-3-7d"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_7D, PRICE)).wait();
    await (await registry.connect(buyer2).grantAccessWithEscrow(1n, DURATION_7D, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, k1.capsule)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer2.address, k2.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 1n)).wait();

    // O2 pauses at T=10s for 7 full days, then unpauses at T=7d+10s
    await advanceTime(10);
    await (await registry.connect(newOwner).updateDataStatus(1n, 1)).wait();
    await advanceTime(DURATION_7D);
    const unpRc = await (await registry.connect(newOwner).updateDataStatus(1n, 0)).wait();
    const unpTs = BigInt((await ethers.provider.getBlock(unpRc.blockNumber)).timestamp);

    // Buyer MUST still have ~7 FULL DAYS (NOT compressed to 15m!)
    const lockDl = await registry.getEscrowLockDeadline(1n, buyer.address);
    expect(lockDl).to.be.gte(unpTs + BigInt(DURATION_7D) - 60n);

    // 1 hour later (well past 15m): releaseEscrow MUST revert, buyer inspects & disputes cleanly!
    await advanceTime(3600);
    await expect(registry.connect(seller).releaseEscrow(1n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowActive"
    );
    expect(await registry.hasActiveAccess(1n, buyer.address)).to.equal(true);
    await (await registry.connect(buyer).disputeCapsule(1n)).wait();

    // Anti-grief F07 check on Buyer 2: O2 pauses 60 days then unpauses -> finite 15m grace, then seller releases!
    await (await registry.connect(newOwner).updateDataStatus(1n, 1)).wait();
    await advanceTime(60 * DURATION_24H);
    await (await registry.connect(newOwner).updateDataStatus(1n, 0)).wait();
    await advanceTime(16 * 60);
    await (await registry.connect(seller).releaseEscrow(1n, buyer2.address)).wait();
  });

  // =========================================================================
  // 4. BOOST-V5-M01 (CASE_4_GRANT_EXPIRED_DURING_SELF_PAUSE): Live access restored post-unpause
  // =========================================================================
  it("BOOST-V5-M01 CASE_4_GRANT_EXPIRED_DURING_SELF_PAUSE: restores hasActiveAccess & getTransformedCapsule after seller self-pause past grantExpiry", async function () {
    const k1 = await makeKeyAndCapsule(buyer, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(k1.pubStr)).wait();

    await (await registry.connect(seller).registerGenomicData(ethers.id("w6-case-4-selfpause"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_24H, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, k1.capsule)).wait();
    const grantBefore = await registry.accessGrants(1n, buyer.address);

    // Seller self-pauses at T=1h for 30h -> unpauses at T=31h (strictly past original grant.expiresAt == 24h!)
    await advanceTime(3600);
    await (await registry.connect(seller).updateDataStatus(1n, 1)).wait();
    await advanceTime(30 * 3600);
    await (await registry.connect(seller).updateDataStatus(1n, 0)).wait();

    const nowAfter = BigInt((await ethers.provider.getBlock("latest")).timestamp);
    expect(nowAfter).to.be.gt(grantBefore.expiresAt);

    // Real decryption & gateway inspection access MUST be active during extended escrow window!
    expect(await registry.hasActiveAccess(1n, buyer.address)).to.equal(true);
    expect(await registry.connect(buyer).getTransformedCapsule(1n)).to.equal(k1.capsule);
    expect(await registry.connect(buyer).buyerCapsules(1n, buyer.address)).to.equal(k1.capsule);

    // Once extended lockDl passes and escrow settles, access expires cleanly (zero infinite license farming!)
    await advanceTime(24 * 3600);
    await (await registry.connect(seller).releaseEscrow(1n, buyer.address)).wait();
    expect(await registry.hasActiveAccess(1n, buyer.address)).to.equal(false);
    await expect(registry.connect(buyer).getTransformedCapsule(1n)).to.be.revertedWithCustomError(
      registry,
      "AccessExpired"
    );
  });

  // =========================================================================
  // 5. V5-S2-M1, V5-S2-L1, BOOST-V5-L02 (Gateway + Dispatcher Python Regression)
  // =========================================================================
  it("V5-S2-M1 / V5-S2-L1 / BOOST-V5-L02: blocks transient DAG-refs backfill poisoning, enforces sha_verified=1 authority, fails closed 502 on DAG-PB upload refs error, fixes check_allowed ip_key & 3-seg/cancelReason redaction", function () {
    const pyProbe = `
import hashlib, http.client, json, os, sys, tempfile, threading, time
sys.path.insert(0, os.path.abspath("deploy"))
sys.path.insert(0, os.path.abspath("scripts/demo"))

import ipfs_access_gateway as gw
import capsule_dispatcher as disp
from eth_account import Account
from eth_account.messages import encode_defunct

VICTIM = "0x1111111111111111111111111111111111111111"
ATTACKER = "0x2222222222222222222222222222222222222222"
ROOT_CID = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
LEAF_CID = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
META_CID = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"

class FlakyKubo:
    def __init__(self):
        self.fail_refs = True
        self.unpinned = []
    def list_dag_refs(self, cid):
        if self.fail_refs:
            raise RuntimeError("transient kubo refs error")
        if cid == ROOT_CID:
            return [LEAF_CID]
        return []
    def add_stream(self, stream, filename, length, cid_version=1, pin=True, only_hash=False):
        return {"cid": ROOT_CID, "size": length}
    def pin_cid(self, cid):
        return True
    def unpin_cid(self, cid):
        self.unpinned.append(cid)
        return True

class FakeRegistry:
    def __init__(self):
        self.items = {
            1: {"dataId": 1, "tokenId": 1, "currentOwner": VICTIM, "originalCreator": VICTIM, "status": 0, "rawCid": ROOT_CID, "summaryCid": "", "metadataCid": META_CID},
            2: {"dataId": 2, "tokenId": 2, "currentOwner": ATTACKER, "originalCreator": ATTACKER, "status": 0, "rawCid": LEAF_CID, "summaryCid": "", "metadataCid": META_CID},
        }
    def get_all_datasets(self):
        return list(self.items.values())
    def get_genomic_data(self, data_id):
        return self.items[int(data_id)]
    def get_original_creator(self, token_id):
        return self.items[int(token_id)]["originalCreator"]
    def has_active_access(self, data_id, addr):
        return False
    def check_uploader_eligibility(self, addr):
        return True, "ok"

reg = FakeRegistry()
kubo = FlakyKubo()
limiter = gw.UploadRateLimiter(db_path=":memory:", max_uploads_per_hour=5, max_uploads_per_ip_per_hour=2)
cat = gw.PublicMetadataCatalogIndex(
    reg,
    kubo_adapter=kubo,
    refresh_ttl_sec=0.01,
    min_forced_refresh_sec=0.0,
    dag_refs_missing_ttl_sec=0.0,
    provenance_lookup=limiter.get_upload_provenance,
    provenance_backfill=limiter.backfill_upload_provenance,
)

# 1. Trigger refresh DURING transient Kubo list_dag_refs failure -> MUST NOT poison SQLite upload_provenance,
#    AND attacker GET /ipfs/<leaf>?dataId=2 MUST fail closed (502) even during the outage, AND upload/non-auth catalog
#    lookups MUST filter tainted entries (> _first_incomplete_dag_data_id) and report has_incomplete_dag_refs() == True!
ok2_outage, st2_outage, rsn2_outage = gw.authorize_cid_access(reg, 2, LEAF_CID, ATTACKER, catalog_index=cat, provenance_lookup=limiter.get_upload_provenance)
assert (ok2_outage, st2_outage) == (False, 502), f"V5-S2-M1 FAIL during transient outage: {(ok2_outage, st2_outage, rsn2_outage)}"
leaf_mh = gw._try_canonical_multihash(LEAF_CID)
assert limiter.get_upload_provenance(leaf_mh) is None, "V5-S2-M1 FAIL: transient refs failure poisoned SQLite backfill!"
assert cat.has_incomplete_dag_refs() is True, "V5-S2-M1 FAIL: has_incomplete_dag_refs() must be True during outage!"
assert cat.get_upload_provenance_info(leaf_mh, None, allow_authoritative_refresh=True)[0] is None, "V5-S2-M1 FAIL: get_upload_provenance_info leaked tainted dataId=2!"
assert cat.get_first_registrant_info(leaf_mh, allow_authoritative_refresh=False) is None, "V5-S2-M1 FAIL: non-auth get_first_registrant_info leaked tainted dataId=2!"

# 2. Kubo recovers -> attacker GET /ipfs/<leaf>?dataId=2 MUST return 403 (NOT 200)!
kubo.fail_refs = False
ok2, st2, rsn2 = gw.authorize_cid_access(reg, 2, LEAF_CID, ATTACKER, catalog_index=cat, provenance_lookup=limiter.get_upload_provenance)
assert (ok2, st2) == (False, 403), f"V5-S2-M1 FAIL after recovery: {(ok2, st2, rsn2)}"
assert cat.has_incomplete_dag_refs() is False, "V5-S2-M1 FAIL: has_incomplete_dag_refs() must clear after recovery!"

# 3. Even if a legacy/pre-Wave-6 SQLite DB ALREADY had a poisoned sha_verified=0 row for ATTACKER AND
#    catalog_index shares that SAME poisoned UploadRateLimiter (production create_gateway_server wiring!),
#    attacker MUST get 403 AND victim on dataId=1 MUST STILL get 200!
limiter_poisoned = gw.UploadRateLimiter(db_path=":memory:")
limiter_poisoned.backfill_upload_provenance([(leaf_mh, ATTACKER, "")])
assert limiter_poisoned.get_upload_provenance_with_verified(leaf_mh) == (ATTACKER.lower(), False)
reg_direct = FakeRegistry()
reg_direct.items[1]["rawCid"] = LEAF_CID
cat_poisoned = gw.PublicMetadataCatalogIndex(
    reg_direct,
    kubo_adapter=kubo,
    refresh_ttl_sec=0.01,
    min_forced_refresh_sec=0.0,
    dag_refs_missing_ttl_sec=0.0,
    provenance_lookup=limiter_poisoned.get_upload_provenance,
    provenance_backfill=limiter_poisoned.backfill_upload_provenance,
)
ok2_p, st2_p, rsn2_p = gw.authorize_cid_access(
    reg_direct, 2, LEAF_CID, ATTACKER, catalog_index=cat_poisoned, provenance_lookup=limiter_poisoned.get_upload_provenance
)
assert (ok2_p, st2_p) == (False, 403), f"V5-S2-M1 FAIL on same-limiter pre-poisoned sha_verified=0 row: {(ok2_p, st2_p, rsn2_p)}"
ok1_v, st1_v, rsn1_v = gw.authorize_cid_access(
    reg_direct, 1, LEAF_CID, VICTIM, catalog_index=cat_poisoned, provenance_lookup=limiter_poisoned.get_upload_provenance_with_verified
)
assert (ok1_v, st1_v) == (True, 200), f"V5-S2-M1 FAIL: victim blocked by poisoned sha_verified=0 row: {(ok1_v, st1_v, rsn1_v)}"
ok2_pv, st2_pv, rsn2_pv = gw.authorize_cid_access(
    reg, 2, LEAF_CID, ATTACKER, catalog_index=cat, provenance_lookup=limiter_poisoned.get_upload_provenance_with_verified
)
assert (ok2_pv, st2_pv) == (False, 403), f"V5-S2-M1 FAIL on explicit with_verified lookup: {(ok2_pv, st2_pv, rsn2_pv)}"

# 4. Gateway-verified SIWE upload (sha_verified=1) STILL overrides front-runner earlier dataId=1 (L3-M1 preserved)!
root_mh = gw._try_canonical_multihash(ROOT_CID)
limiter_frontrun = gw.UploadRateLimiter(db_path=":memory:")
limiter_frontrun.record_upload_provenance(root_mh, ATTACKER, content_sha256="aa"*32, sha_verified=True)
assert limiter_frontrun.get_upload_provenance_with_verified(root_mh) == (ATTACKER.lower(), True)
reg_fr = FakeRegistry()
reg_fr.items[2]["rawCid"] = ROOT_CID
ok_fr_victim, st_fr_victim, _ = gw.authorize_cid_access(
    reg_fr, 2, ROOT_CID, ATTACKER, catalog_index=cat, provenance_lookup=limiter_frontrun.get_upload_provenance_with_verified
)
assert (ok_fr_victim, st_fr_victim) == (True, 200), f"L3-M1 front-run protection regressed: {(ok_fr_victim, st_fr_victim)}"

# 5. Live HTTP POST /api/v0/upload with DAG-PB (0x70) root when list_dag_refs fails -> MUST return 502 & rollback pin!
kubo_fail_up = FlakyKubo()
kubo_fail_up.fail_refs = True
acct = Account.from_key("0x" + "11" * 32)
reg_up = FakeRegistry()
reg_up.items = {}
REG_ADDR = "0x0000000000000000000000000000000000000001"
srv = gw.create_gateway_server(
    host="127.0.0.1",
    port=0,
    chain_id=31337,
    registry_address=REG_ADDR,
    registry_adapter=reg_up,
    kubo_adapter=kubo_fail_up,
    upload_policy="open-dev",
)
port = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()
try:
    body = b"G" * 1024
    sha_hex = hashlib.sha256(body).hexdigest()
    ts_int = int(time.time())
    nonce = "n_dag_fail_502_001"
    msg = gw.build_siwe_upload_message(31337, REG_ADDR, sha_hex, acct.address, ts_int, nonce)
    sig = Account.sign_message(encode_defunct(text=msg), acct.key).signature.hex()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("POST", "/api/v0/upload", body=body, headers={
        "Host": f"127.0.0.1:{port}",
        "Content-Length": str(len(body)),
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts_int),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Content-Sha256": sha_hex,
        "X-GenoChain-Signature": sig,
        "X-GenoChain-Filename": "sample.bin",
    })
    resp = conn.getresponse()
    resp_body = resp.read().decode("utf-8", errors="replace")
    conn.close()
    assert resp.status == 502, f"Expected 502 on DAG-PB list_dag_refs failure, got {resp.status}: {resp_body}"
    assert ROOT_CID in kubo_fail_up.unpinned, f"Expected Kubo rollback unpin on 502, got {kubo_fail_up.unpinned}"
finally:
    srv.shutdown()
    srv.server_close()

# 6. V5-S2-L1: check_allowed() skips per-IP limit when client_ip is "" or "unknown" (parity with reserve())
lim_ip = gw.UploadRateLimiter(db_path=":memory:", max_uploads_per_hour=5, max_uploads_per_ip_per_hour=1)
ok_r, _, tok = lim_ip.reserve(VICTIM, 100, 1000, client_ip="")
assert ok_r and lim_ip.commit(tok, 100, 1001, fallback_client_ip="") is True
ok_chk_empty, _ = lim_ip.check_allowed(ATTACKER, 100, 1002, client_ip="")
ok_chk_unk, _ = lim_ip.check_allowed(ATTACKER, 100, 1002, client_ip="unknown")
assert ok_chk_empty is True and ok_chk_unk is True, f"V5-S2-L1 parity failed: {(ok_chk_empty, ok_chk_unk)}"

# 7. BOOST-V5-L02: 3-segment hex API key redaction in BOTH gateway & dispatcher + inFlightCancelReason checkpoint redaction
three_seg = "https://rpc.example.com/chain/sepolia/0123456789abcdef0123456789abcdef"
three_seg_cid = f"https://ipfs.example.com/v1/ipfs/{ROOT_CID}"
three_seg_benign = "https://rpc.example.com/status/health/servicecheckendpointxyz"
for mod in (gw, disp):
    red3 = mod.redact_sensitive_url_text(three_seg)
    assert "0123456789abcdef" not in red3 and "[REDACTED]" in red3, f"3-seg hex leaked in {mod.__name__}: {red3}"
    assert mod.redact_sensitive_url_text(three_seg_cid) == three_seg_cid, f"CID mangled in {mod.__name__}"
    assert mod.redact_sensitive_url_text(three_seg_benign) == three_seg_benign, f"Benign 3-seg mangled in {mod.__name__}"

with tempfile.TemporaryDirectory() as td:
    cp_path = os.path.join(td, "cp.json")
    cp = {
        "chainId": 84532,
        "registryAddress": VICTIM,
        "genesisHash": "0x1",
        "pendingOrders": {
            "1:0xabc": {
                "dataId": 1,
                "buyer": ATTACKER,
                "inFlightCancelReason": f"rpc_err: {three_seg}",
            }
        },
        "dispatchedKeys": {},
        "quarantined": {},
        "rotationHistory": {},
    }
    disp.save_checkpoint(cp_path, cp, 99)
    persisted = open(cp_path, "r", encoding="utf-8").read()
    assert "0123456789abcdef" not in persisted and "[REDACTED]" in persisted, f"inFlightCancelReason leaked: {persisted}"

print("PY_WAVE6_OK")
`;
    const run = spawnSync(PYTHON_BIN, ["-c", pyProbe], { encoding: "utf8" });
    expect(run.status, `Python Wave 6 probe failed:\n${run.stdout}\n${run.stderr}`).to.equal(0);
    expect(run.stdout).to.include("PY_WAVE6_OK");
  });

  // =========================================================================
  // 6. All Low Polish Items (S1/S4/S5): SSRF IPv6, Multiallelic, key_vault TypeError, UI/Deploy/GNC2
  // =========================================================================
  it("Low Polish (BOOST-V5-L01..L03, NEW-W5-S1-03, NEW-W5-S4-01, NEW-W5-S5-01..02, TW-S4-L01..03, TW-S5-L01)", async function () {
    // 1. BOOST-V5-L02 / NEW-W5-S5-01: SSRF IPv6 embedded 169.254.0.0/16 & 100.100.100.200 across all 5 IPv6 prefixes
    const blockedSsrfUrls = [
      "http://[0:0::ffff:a9fe:a9fe]:80",
      "http://[::169.254.169.254]:80",
      "http://[::ffff:0:169.254.169.254]:80",
      "http://[64:ff9b::169.254.169.254]:80",
      "http://[64:ff9b:1::a9fe:a9fe]:80",
      "http://[64:ff9b:1::6464:64c8]:80",
      "http://[::100.100.100.200]:80",
      "http://[::ffff:0:6464:64c8]:80",
      "http://[fe80:0:0:0::1]:80",
      "http://[fd00:0ec2::254]:80",
    ];
    for (const u of blockedSsrfUrls) {
      expect(normalizeKuboEndpoint(u, null), `MUST block SSRF endpoint ${u}`).to.equal(null);
    }
    expect(normalizeKuboEndpoint("https://ipfs.genochain.example.com", null)).to.equal("https://ipfs.genochain.example.com");

    // 2. TW-S4-L02: Multiallelic 0|2, 1/2, 2|2 across vcfParser, phenopacketSafeParser, useGenomicFilters
    const makePhenoJson = (allelicLabel) =>
      JSON.stringify({
        interpretations: [
          {
            diagnosis: {
              genomicInterpretations: [
                { variantInterpretation: { variationDescriptor: { geneContext: { symbol: "ALDH2" }, allelicState: { label: allelicLabel } } } },
              ],
            },
          },
        ],
      });
    expect(parseVcfMetadata(makePhenoJson("0|2"), "p.json", "en").detectedZygosity).to.equal("0/1 Heterozygous");
    expect(parseVcfMetadata(makePhenoJson("1/2"), "p.json", "en").detectedZygosity).to.equal("0/1 Heterozygous");
    expect(parseVcfMetadata(makePhenoJson("2|2"), "p.json", "en").detectedZygosity).to.equal("1/1 Homozygous Alt");

    expect(extractSafePhenopacketFields({ ipfsMeta: JSON.parse(makePhenoJson("0|2")) }).zyg).to.equal("0/1 Heterozygous");
    expect(extractSafePhenopacketFields({ ipfsMeta: JSON.parse(makePhenoJson("1/2")) }).zyg).to.equal("0/1 Heterozygous");
    expect(extractSafePhenopacketFields({ ipfsMeta: JSON.parse(makePhenoJson("2|2")) }).zyg).to.equal("1/1 Homozygous Alt");

    expect(localizeZygosity("0|2", "en")).to.equal("0/1 (Heterozygous)");
    expect(localizeZygosity("1/2", "en")).to.equal("0/1 (Heterozygous)");
    expect(localizeZygosity("2|2", "en")).to.equal("1/1 (Homozygous Alt)");
    expect(localizeZygosity("0|0", "en")).to.equal("0/0 (Homozygous Ref)");

    // 3. NEW-W5-S5-02 / BOOST-V5-L03: key_vault throws TypeError on malformed non-null/non-undefined dataId while keeping null/undefined unscoped
    clearVaultMemoryCache();
    const ACCT = "0x1111111111111111111111111111111111111111";
    const cap = JSON.stringify({ recipient: ACCT, version: "GENO-ASYM-RSA-OAEP-v2", keyCipher: "ee".repeat(256) });
    await saveBuyerCapsulePersistent(CID_C, cap, ACCT, null);
    expect(await loadBuyerCapsulePersistent(CID_C, ACCT, undefined)).to.equal(cap);
    await saveBuyerCapsulePersistent(CID_C, cap, ACCT, 42);
    expect(await loadBuyerCapsulePersistent(CID_C, ACCT, "42")).to.equal(cap);
    // BigInt > Number.MAX_SAFE_INTEGER dataId preserves exact string precision across export/import round-trip
    await saveBuyerCapsulePersistent(CID_C, cap, ACCT, 12345678901234567890n);
    const bigEntries = await getAllBuyerCapsulesPersistent(ACCT);
    expect(bigEntries.some((e) => e.dataId === "12345678901234567890")).to.equal(true);
    const backupData = await exportSovereignKeyVault({ account: ACCT, password: "StrongPassword123!@#" });
    clearVaultMemoryCache();
    await importSovereignKeyVault({ backupData, account: ACCT, password: "StrongPassword123!@#" });
    expect(await loadBuyerCapsulePersistent(CID_C, ACCT, 12345678901234567890n)).to.equal(cap);

    for (const badId of ["foo:bar", "0", "-1", "NaN", "", "   ", 0, -5, 1.5, Infinity, true, {}]) {
      let saveThrew = false;
      try {
        await saveBuyerCapsulePersistent(CID_C, cap, ACCT, badId);
      } catch (e) {
        saveThrew = e instanceof TypeError;
      }
      expect(saveThrew, `saveBuyerCapsulePersistent MUST throw TypeError on badId=${JSON.stringify(badId)}`).to.equal(true);

      let loadThrew = false;
      try {
        await loadBuyerCapsulePersistent(CID_C, ACCT, badId);
      } catch (e) {
        loadThrew = e instanceof TypeError;
      }
      expect(loadThrew, `loadBuyerCapsulePersistent MUST throw TypeError on badId=${JSON.stringify(badId)}`).to.equal(true);
    }

    // 4. Static checks for BOOST-V5-L01, NEW-W5-S4-01, NEW-W5-S1-03, TW-S4-L01, TW-S4-L03
    const vaultJsx = fs.readFileSync(path.resolve("frontend/src/features/donor/PatientSovereignVault.jsx"), "utf8");
    expect(vaultJsx).to.include('id="modal-owner-handoff"');

    const licJsx = fs.readFileSync(path.resolve("frontend/src/features/researcher/LicensedDatasetsView.jsx"), "utf8");
    expect(licJsx).to.include('item.status === "Revoked"');
    expect(licJsx).to.include('(item.escrowInfo.isManual && item.status !== "Active")');

    const deploySrc = fs.readFileSync(path.resolve("scripts/deploy/deploy.js"), "utf8");
    expect(deploySrc.indexOf("const isNonLocal =")).to.be.lt(deploySrc.indexOf("const requireIpfs ="));
    expect(deploySrc).to.include("isNonLocal || (targetNetwork === \"localhost\" && !allowOfflineIpfs)");

    const dsSvcSrc = fs.readFileSync(path.resolve("frontend/src/services/datasetService.js"), "utf8");
    expect(dsSvcSrc).to.include('variant: rsIdMatch?.[1] || "Verified Next-Gen Sequencing Variant"');

    const web3Src = fs.readFileSync(path.resolve("frontend/src/context/Web3Context.jsx"), "utf8");
    expect(web3Src).to.include('host === "::1" || host === "[::1]"');
    const adminSrc = fs.readFileSync(path.resolve("frontend/src/features/admin/AdminPortal.jsx"), "utf8");
    expect(adminSrc).to.include('window.location.hostname === "::1"');
    expect(adminSrc).to.include('window.location.hostname === "[::1]"');

    // 5. TW-S5-L01: GNC2 chunk reorder, drop, duplication & cross-file splice regression suite passes!
    const fuzzRun = spawnSync(process.execPath, [path.resolve("scripts/audit/test_chunked_fuzz.mjs")], {
      encoding: "utf8",
    });
    expect(fuzzRun.status, `test_chunked_fuzz.mjs failed:\n${fuzzRun.stdout}\n${fuzzRun.stderr}`).to.equal(0);
    expect(fuzzRun.stdout).to.include("All 8 chunked encryption");
  });
});
