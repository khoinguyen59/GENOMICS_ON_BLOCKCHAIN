import { expect } from "chai";
import hre from "hardhat";
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";
import {
  generateAsymmetricKeyPair,
  exportPublicKey,
  packageKeyCapsule,
} from "../crypto/client_crypto.js";

const CID_A = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
const CID_B = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx";
const CID_C = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ";
const URI_A = `ipfs://${CID_C}`;

const PYTHON_BIN = fs.existsSync(path.resolve(".venv/Scripts/python.exe"))
  ? path.resolve(".venv/Scripts/python.exe")
  : fs.existsSync(path.resolve(".venv/bin/python"))
    ? path.resolve(".venv/bin/python")
    : "python";

describe("Wave 7 Final Surgical Remediation Verification Suite (S1 Escrow + S2 Gateway + Cross-OS LF)", function () {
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

  async function makeKeyAndCapsule(recipientSigner, senderAddr, keyHex = "ef".repeat(32)) {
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
  // 1. BOOST-V6-S1-H1: Zero Post-Expiry Resurrection (Exploit 1A, 1B, Case 3)
  // =========================================================================
  it("BOOST-V6-S1-H1: eliminates post-expiry pause+unpause resurrection across O1 GDPR revoke (1A), O2 pause (1B), and O2->O1 interleaving (Case 3)", async function () {
    const k1 = await makeKeyAndCapsule(buyer, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(k1.pubStr)).wait();

    // Exploit 1A: Honest O1 pauses 2h at T=25h (post-expiry) -> unpauses at T=27h -> GDPR revokes -> ZERO resurrection!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w7-h1-1a"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, k1.capsule)).wait();

    await advanceTime(25 * 3600);
    await (await registry.connect(seller).updateDataStatus(1n, 1)).wait();
    await advanceTime(2 * 3600);
    await (await registry.connect(seller).updateDataStatus(1n, 0)).wait();
    const revRc1a = await (await registry.connect(seller).updateDataStatus(1n, 2)).wait();
    const now1a = BigInt((await ethers.provider.getBlock(revRc1a.blockNumber)).timestamp);

    expect(await registry.getEscrowLockDeadline(1n, buyer.address)).to.be.lt(now1a);
    await expect(registry.connect(buyer).claimEscrowRefund(1n)).to.be.revertedWithCustomError(
      registry,
      "CapsuleAlreadyDelivered"
    );
    await expect(registry.connect(buyer).disputeCapsule(1n)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowExpired"
    );
    const sBal1a = await token.balanceOf(seller.address);
    await (await registry.connect(seller).releaseEscrow(1n, buyer.address)).wait();
    expect(await token.balanceOf(seller.address)).to.equal(sBal1a + PRICE);

    // Exploit 1B: O2 pauses 2h at T=25h (post-expiry on 24h license) -> unpauses at T=27h -> ZERO resurrection!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w7-h1-1b"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_24H, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(2n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(2n, buyer.address, k1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 2n)).wait();

    await advanceTime(25 * 3600);
    await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait();
    await advanceTime(2 * 3600);
    const unp1bRc = await (await registry.connect(newOwner).updateDataStatus(2n, 0)).wait();
    const now1b = BigInt((await ethers.provider.getBlock(unp1bRc.blockNumber)).timestamp);

    expect(await registry.getEscrowLockDeadline(2n, buyer.address)).to.be.lt(now1b);
    expect(await registry.hasActiveAccess(2n, buyer.address)).to.equal(false);
    await expect(registry.connect(buyer).getTransformedCapsule(2n)).to.be.revertedWithCustomError(
      registry,
      "AccessExpired"
    );
    await expect(registry.connect(buyer).disputeCapsule(2n)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowExpired"
    );
    const sBal1b = await token.balanceOf(seller.address);
    await (await registry.connect(seller).releaseEscrow(2n, buyer.address)).wait();
    expect(await token.balanceOf(seller.address)).to.equal(sBal1b + PRICE);

    // Case 3: O2 pauses 48h -> unpauses -> expires -> O2 1s pause at T=68h -> O1 buys back & pauses 25h at T=68h10m -> ZERO resurrection!
    await (await registry.connect(seller).registerGenomicData(ethers.id("w7-h1-case3"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(3n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(3n, buyer.address, k1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 3n)).wait();

    await advanceTime(10);
    await (await registry.connect(newOwner).updateDataStatus(3n, 1)).wait();
    await advanceTime(48 * 3600);
    await (await registry.connect(newOwner).updateDataStatus(3n, 0)).wait();
    // Advance 20h past 48h -> T = 68h (well past 48h + 15m grace!)
    await advanceTime(20 * 3600);
    await (await registry.connect(newOwner).updateDataStatus(3n, 1)).wait();
    await advanceTime(1);
    await (await registry.connect(newOwner).updateDataStatus(3n, 0)).wait();
    await advanceTime(10 * 60);
    await (await nft.connect(newOwner).transferFrom(newOwner.address, seller.address, 3n)).wait();
    await (await registry.connect(seller).updateDataStatus(3n, 1)).wait();
    await advanceTime(25 * 3600);
    const unp3Rc = await (await registry.connect(seller).updateDataStatus(3n, 0)).wait();
    const now3 = BigInt((await ethers.provider.getBlock(unp3Rc.blockNumber)).timestamp);

    expect(await registry.getEscrowLockDeadline(3n, buyer.address)).to.be.lt(now3);
    await expect(registry.connect(buyer).disputeCapsule(3n)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowExpired"
    );
    const sBal3 = await token.balanceOf(seller.address);
    await (await registry.connect(seller).releaseEscrow(3n, buyer.address)).wait();
    expect(await token.balanceOf(seller.address)).to.equal(sBal3 + PRICE);

    // Case 4 (Multi-buyer overlapping escrows in the SAME 300s bucket + exact rawBase-1 vs rawBase boundary):
    // Buyer 1 (rawBase_1 = T0 + 24h) and Buyer 2 (rawBase_2 = T0 + 100s + 24h) share the same 300s bucket.
    // A pause at T0 + 24h + 50s (past Buyer 1's rawBase_1, before Buyer 2's rawBase_2) MUST NOT resurrect Buyer 1
    // while giving Buyer 2 full 15m Active grace!
    const k2 = await makeKeyAndCapsule(buyer2, seller.address);
    await (await registry.connect(buyer2).registerResearcherPublicKey(k2.pubStr)).wait();
    await (await registry.connect(seller).registerGenomicData(ethers.id("w7-h1-multibuyer"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_24H, 1000)).wait();
    const blkM = await ethers.provider.getBlock("latest");
    const padM = (80 - (Number(blkM.timestamp) % 300) + 300) % 300;
    if (padM > 0) await advanceTime(padM);
    await (await registry.connect(buyer).grantAccessWithEscrow(4n, DURATION_24H, PRICE)).wait();
    const delM1 = await (await registry.connect(seller).storeTransformedCapsule(4n, buyer.address, k1.capsule)).wait();
    const g1Ts = BigInt((await ethers.provider.getBlock(delM1.blockNumber)).timestamp);
    await advanceTime(100);
    await (await registry.connect(buyer2).grantAccessWithEscrow(4n, DURATION_24H, PRICE)).wait();
    const delM2 = await (await registry.connect(seller).storeTransformedCapsule(4n, buyer2.address, k2.capsule)).wait();
    const g2Ts = BigInt((await ethers.provider.getBlock(delM2.blockNumber)).timestamp);
    expect(g1Ts / 300n).to.equal(g2Ts / 300n); // Both rawBase values fall inside the EXACT same 300s bucket!
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 4n)).wait();

    // Advance to exact midpoint: g1Ts + 24h + 50s (> rawBase_1, < rawBase_2)
    const targetMid = Number(g1Ts + BigInt(DURATION_24H) + 50n);
    const curBlkM = await ethers.provider.getBlock("latest");
    await advanceTime(targetMid - Number(curBlkM.timestamp));
    await (await registry.connect(newOwner).updateDataStatus(4n, 1)).wait();
    await advanceTime(2 * 3600);
    const unpM = await (await registry.connect(newOwner).updateDataStatus(4n, 0)).wait();
    const nowM = BigInt((await ethers.provider.getBlock(unpM.blockNumber)).timestamp);

    // Buyer 1 MUST remain expired (zero resurrection); Buyer 2 MUST remain active with grace!
    expect(await registry.getEscrowLockDeadline(4n, buyer.address)).to.be.lt(nowM);
    expect(await registry.hasActiveAccess(4n, buyer.address)).to.equal(false);
    await expect(registry.connect(buyer).disputeCapsule(4n)).to.be.revertedWithCustomError(registry, "DisputeWindowExpired");
    expect(await registry.getEscrowLockDeadline(4n, buyer2.address)).to.be.gte(nowM + 15n * 60n);
    expect(await registry.hasActiveAccess(4n, buyer2.address)).to.equal(true);
    await (await registry.connect(seller).releaseEscrow(4n, buyer.address)).wait();

    // Case 5 (Exact boundary: pause at gb.minPa == rawBase -> ZERO resurrection; pause at rawBase - 1 -> 15m grace):
    await (await registry.connect(seller).registerGenomicData(ethers.id("w7-h1-exact-bound"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_24H, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(5n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(5n, buyer.address, k1.capsule)).wait();
    const rawBase5 = await registry.getEscrowLockDeadline(5n, buyer.address);
    await ethers.provider.send("evm_setNextBlockTimestamp", [Number(rawBase5)]);
    await (await registry.connect(seller).updateDataStatus(5n, 1)).wait(); // pa == rawBase5 (exact expiry!)
    await advanceTime(3600);
    const unp5 = await (await registry.connect(seller).updateDataStatus(5n, 0)).wait();
    const now5 = BigInt((await ethers.provider.getBlock(unp5.blockNumber)).timestamp);
    expect(await registry.getEscrowLockDeadline(5n, buyer.address)).to.be.lte(now5);
    expect(await registry.hasActiveAccess(5n, buyer.address)).to.equal(false);
    await (await registry.connect(seller).releaseEscrow(5n, buyer.address)).wait();

    await (await registry.connect(seller).registerGenomicData(ethers.id("w7-h1-minus1-bound"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_24H, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(6n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(6n, buyer.address, k1.capsule)).wait();
    const rawBase6 = await registry.getEscrowLockDeadline(6n, buyer.address);
    await ethers.provider.send("evm_setNextBlockTimestamp", [Number(rawBase6) - 1]);
    await (await registry.connect(seller).updateDataStatus(6n, 1)).wait(); // pa == rawBase6 - 1 (1s pre-expiry!)
    await advanceTime(3600);
    const unp6 = await (await registry.connect(seller).updateDataStatus(6n, 0)).wait();
    const now6 = BigInt((await ethers.provider.getBlock(unp6.blockNumber)).timestamp);
    expect(await registry.getEscrowLockDeadline(6n, buyer.address)).to.equal(now6 + 15n * 60n);
    expect(await registry.hasActiveAccess(6n, buyer.address)).to.equal(true);
  });

  // =========================================================================
  // 2. SW-W6-S1-01 / TW-S1-W6-01 / BOOST-V6-S1-M1: Paused -> Revoked revokeFloor
  // =========================================================================
  it("SW-W6-S1-01 / TW-S1-W6-01 / BOOST-V6-S1-M1: Paused -> Revoked after 48h pause AND 16d manual-hold pause enforces exact revTs + 24h floor (zero 0s-grace drain)", async function () {
    const k1 = await makeKeyAndCapsule(buyer, seller.address);
    const k2 = await makeKeyAndCapsule(buyer2, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(k1.pubStr)).wait();
    await (await registry.connect(buyer2).registerResearcherPublicKey(k2.pubStr)).wait();

    // Subcase A: O2 pauses 48h on 24h window -> Paused -> Revoked -> lockDl == revTs + 24h
    await (await registry.connect(seller).registerGenomicData(ethers.id("w7-rev-48h"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(buyer2).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, k1.capsule)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer2.address, k2.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 1n)).wait();

    await advanceTime(3600);
    await (await registry.connect(newOwner).updateDataStatus(1n, 1)).wait();
    await advanceTime(48 * 3600);
    const revRc1 = await (await registry.connect(newOwner).updateDataStatus(1n, 2)).wait();
    const revTs1 = BigInt((await ethers.provider.getBlock(revRc1.blockNumber)).timestamp);

    expect(await registry.getEscrowLockDeadline(1n, buyer.address)).to.equal(revTs1 + BigInt(DURATION_24H));
    await expect(registry.connect(seller).releaseEscrow(1n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DataNotActive"
    );
    await expect(registry.connect(buyer).claimEscrowRefund(1n)).to.be.revertedWithCustomError(
      registry,
      "CapsuleAlreadyDelivered"
    );
    await (await registry.connect(buyer2).disputeCapsule(1n)).wait();
    expect(await registry.escrowDisputed(1n, buyer2.address)).to.equal(true);
    await advanceTime(DURATION_24H + 10);
    await (await registry.connect(seller).releaseEscrow(1n, buyer.address)).wait();

    // Subcase B: Buyer sets +7d manual hold -> O2 pauses 16d -> Paused -> Revoked -> lockDl == revTs2 + 24h (zero -16d backward snap!)
    await (await registry.connect(seller).registerGenomicData(ethers.id("w7-rev-16d"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(2n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(buyer2).grantAccessWithEscrow(2n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(2n, buyer.address, k1.capsule)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(2n, buyer2.address, k2.capsule)).wait();
    await (await registry.connect(buyer).setManualEscrowRelease(2n, true)).wait();
    await (await registry.connect(buyer2).setManualEscrowRelease(2n, true)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 2n)).wait();

    await advanceTime(3600);
    await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait();
    await advanceTime(16 * DURATION_24H);
    const revRc2 = await (await registry.connect(newOwner).updateDataStatus(2n, 2)).wait();
    const revTs2 = BigInt((await ethers.provider.getBlock(revRc2.blockNumber)).timestamp);

    expect(await registry.getEscrowLockDeadline(2n, buyer.address)).to.equal(revTs2 + BigInt(DURATION_24H));
    await expect(registry.connect(seller).releaseEscrow(2n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DataNotActive"
    );
    await (await registry.connect(buyer2).disputeCapsule(2n)).wait();
    expect(await registry.escrowDisputed(2n, buyer2.address)).to.equal(true);
    await advanceTime(DURATION_24H + 10);
    await (await registry.connect(seller).releaseEscrow(2n, buyer.address)).wait();
  });

  // =========================================================================
  // 3. SW-W6-S1-02 / TW-S1-W6-02: Zero capWall 0s-Grace Wipeout
  // =========================================================================
  it("SW-W6-S1-02 / TW-S1-W6-02: preserves full ~15m Active grace after exhausted 48h pause + 12h/23h re-pause + 1s kill-pulse (same-bucket AND across 300s boundary 299->300)", async function () {
    const k1 = await makeKeyAndCapsule(buyer, seller.address);
    const k2 = await makeKeyAndCapsule(buyer2, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(k1.pubStr)).wait();
    await (await registry.connect(buyer2).registerResearcherPublicKey(k2.pubStr)).wait();

    // Subcase A: Same-bucket 48h pause -> 8s Active -> 12h re-pause -> 1s kill-pulse
    await (await registry.connect(seller).registerGenomicData(ethers.id("w7-capwall-same"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_24H, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, k1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 1n)).wait();

    // Align safely well inside a 300s bucket (mod 300 == 50)
    const blkA = await ethers.provider.getBlock("latest");
    const padA = (50 - (Number(blkA.timestamp) % 300) + 300) % 300;
    if (padA > 0) await advanceTime(padA);

    await (await registry.connect(newOwner).updateDataStatus(1n, 1)).wait();
    await advanceTime(48 * 3600);
    await (await registry.connect(newOwner).updateDataStatus(1n, 0)).wait();
    await advanceTime(8);
    await (await registry.connect(newOwner).updateDataStatus(1n, 1)).wait();
    await advanceTime(12 * 3600);
    const unpA1 = await (await registry.connect(newOwner).updateDataStatus(1n, 0)).wait();
    const tsA1 = BigInt((await ethers.provider.getBlock(unpA1.blockNumber)).timestamp);

    expect(await registry.getEscrowLockDeadline(1n, buyer.address)).to.equal(tsA1 + 15n * 60n);
    expect(await registry.hasActiveAccess(1n, buyer.address)).to.equal(true);
    await expect(registry.connect(seller).releaseEscrow(1n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowActive"
    );

    // 1s kill-pulse inside the same bucket MUST NOT snap lockDl backwards
    await advanceTime(1);
    await (await registry.connect(newOwner).updateDataStatus(1n, 1)).wait();
    await advanceTime(1);
    const unpA2 = await (await registry.connect(newOwner).updateDataStatus(1n, 0)).wait();
    const tsA2 = BigInt((await ethers.provider.getBlock(unpA2.blockNumber)).timestamp);
    expect(await registry.getEscrowLockDeadline(1n, buyer.address)).to.equal(tsA2 + 15n * 60n);

    // Once 15m5s Active elapses, seller releases cleanly
    await advanceTime(15 * 60 + 5);
    await (await registry.connect(seller).releaseEscrow(1n, buyer.address)).wait();

    // Subcase B: Crossing 300s boundary (299 -> 300) with 48h pause -> 1s Active -> 23h re-pause -> 1s kill-pulse
    await (await registry.connect(seller).registerGenomicData(ethers.id("w7-capwall-cross300"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_24H, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(2n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(buyer2).grantAccessWithEscrow(2n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(2n, buyer.address, k1.capsule)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(2n, buyer2.address, k2.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 2n)).wait();

    // Align so the next tx (`updateDataStatus(2n, 1)`) mines at Active clock `a % 300 == 299`
    const blkB = await ethers.provider.getBlock("latest");
    const padB = (298 - (Number(blkB.timestamp) % 300) + 300) % 300;
    if (padB > 0) await advanceTime(padB);

    await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait(); // lands at a % 300 == 299 (bucket b)
    await advanceTime(48 * 3600);
    await (await registry.connect(newOwner).updateDataStatus(2n, 0)).wait();
    // Next tx mines +1s Active -> crosses into a % 300 == 0 (bucket b+1)!
    await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait();
    await advanceTime(23 * 3600);
    const unpB1 = await (await registry.connect(newOwner).updateDataStatus(2n, 0)).wait();
    const tsB1 = BigInt((await ethers.provider.getBlock(unpB1.blockNumber)).timestamp);

    const dlB1 = await registry.getEscrowLockDeadline(2n, buyer.address);
    expect(dlB1).to.be.gte(tsB1 + 15n * 60n - 5n);
    await expect(registry.connect(seller).releaseEscrow(2n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowActive"
    );

    // 1s kill-pulse across the boundary MUST still preserve ~15m Active grace!
    await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait();
    await advanceTime(1);
    const unpB2 = await (await registry.connect(newOwner).updateDataStatus(2n, 0)).wait();
    const tsB2 = BigInt((await ethers.provider.getBlock(unpB2.blockNumber)).timestamp);
    expect(await registry.getEscrowLockDeadline(2n, buyer.address)).to.be.gte(tsB2 + 15n * 60n - 10n);

    // Buyer 1 disputes during grace; Buyer 2 waits 15m5s Active and seller releases cleanly!
    await (await registry.connect(buyer).disputeCapsule(2n)).wait();
    expect(await registry.escrowDisputed(2n, buyer.address)).to.equal(true);
    await advanceTime(15 * 60 + 5);
    await (await registry.connect(seller).releaseEscrow(2n, buyer2.address)).wait();
  });

  // =========================================================================
  // 4. SW-W6-S1-03: Early confirmCapsuleAndReleaseEscrow() Preserves Grant Expiry
  // =========================================================================
  it("SW-W6-S1-03: early confirmCapsuleAndReleaseEscrow() after seller self-pause persists extended grant.expiresAt", async function () {
    const k1 = await makeKeyAndCapsule(buyer, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(k1.pubStr)).wait();

    await (await registry.connect(seller).registerGenomicData(ethers.id("w7-confirm-preserve"), CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_24H, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, k1.capsule)).wait();
    const grantBefore = await registry.accessGrants(1n, buyer.address);

    // Seller self-pauses at T=1h for 24h -> unpauses at T=25h (past original grant.expiresAt == 24h)
    await advanceTime(3600);
    await (await registry.connect(seller).updateDataStatus(1n, 1)).wait();
    await advanceTime(DURATION_24H);
    await (await registry.connect(seller).updateDataStatus(1n, 0)).wait();

    const dlBeforeConfirm = await registry.getEscrowLockDeadline(1n, buyer.address);
    expect(dlBeforeConfirm).to.be.gt(grantBefore.expiresAt);

    // Buyer confirms early -> seller receives immediate payout AND buyer retains full remaining paid window!
    const sBalBefore = await token.balanceOf(seller.address);
    await (await registry.connect(buyer).confirmCapsuleAndReleaseEscrow(1n)).wait();
    expect(await token.balanceOf(seller.address)).to.equal(sBalBefore + PRICE);

    const grantAfter = await registry.accessGrants(1n, buyer.address);
    expect(grantAfter.isGranted).to.equal(true);
    expect(grantAfter.expiresAt).to.equal(dlBeforeConfirm);
    expect(await registry.hasActiveAccess(1n, buyer.address)).to.equal(true);
    expect(await registry.connect(buyer).getTransformedCapsule(1n)).to.equal(k1.capsule);

    // 22h later (still inside preserved 23h remaining window): still active!
    await advanceTime(22 * 3600);
    expect(await registry.hasActiveAccess(1n, buyer.address)).to.equal(true);
    expect(await registry.connect(buyer).getTransformedCapsule(1n)).to.equal(k1.capsule);

    // 2h later (past extended expiresAt): expires cleanly!
    await advanceTime(2 * 3600);
    expect(await registry.hasActiveAccess(1n, buyer.address)).to.equal(false);
    await expect(registry.connect(buyer).getTransformedCapsule(1n)).to.be.revertedWithCustomError(
      registry,
      "AccessExpired"
    );
  });

  // =========================================================================
  // 5. SW-V6-S2-H01 / TW-S2-W6-01 / BOOST-V6-S2-H1: Deterministic Kubo Not-Found
  // =========================================================================
  it("SW-V6-S2-H01 / TW-S2-W6-01 / BOOST-V6-S2-H1: deterministic Kubo FileNotFoundError / HTTP 500 not-found never triggers global 502/401 blackout while genuine outages still fail closed", function () {
    const pyProbe = `
import hashlib, http.client, http.server, json, os, sys, threading, time
sys.path.insert(0, os.path.abspath("deploy"))

import ipfs_access_gateway as gw
from eth_account import Account
from eth_account.messages import encode_defunct

VICTIM = Account.create()
HONEST = Account.create()
ATTACKER = Account.create()
REVOKED_RAW = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
ACTIVE_RAW = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
ACTIVE_META = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"
UNPINNED_CID = "QmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR"
NEW_UPLOAD_CID = "QmNrgEMcUygbKzZeZgYFosdd27VE9KnWbyUD73bKZJ3bGi"
META_BYTES = b'{"phenopacketSchemaVersion":"2.0.0","cohort":"w7-test"}'
RAW_BYTES = b"ENCRYPTED_GENOMIC_CIPHERTEXT_W7"
UPLOAD_BYTES = b"HONEST_NEW_UPLOAD_PAYLOAD_W7"

CHAIN_ID = 31337
REGISTRY = "0x0000000000000000000000000000000000000001"

def sign_download(acct, data_id, cid, ts, nonce):
    msg = gw.build_siwe_auth_message(CHAIN_ID, REGISTRY, data_id, cid, acct.address, ts, nonce)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    return {
        "X-GenoChain-Data-Id": str(data_id),
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
    }

def sign_upload(acct, payload, ts, nonce):
    sha = hashlib.sha256(payload).hexdigest()
    msg = gw.build_siwe_upload_message(CHAIN_ID, REGISTRY, sha, acct.address, ts, nonce)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    return {
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Content-Sha256": sha,
        "Content-Type": "application/octet-stream",
        "Content-Length": str(len(payload)),
    }

# Scenario C: Real KuboHttpAdapter.list_dag_refs() against HTTP 500 "ipld: could not find ..." MUST raise FileNotFoundError!
class MockKubo500Handler(http.server.BaseHTTPRequestHandler):
    mode = "not_found"
    def do_POST(self):
        if self.mode == "not_found":
            body = json.dumps({"Message": f"ipld: could not find {UNPINNED_CID}", "Code": 0, "Type": "error"}).encode()
            self.send_response(500)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        elif self.mode == "partial_child_missing":
            body = (
                json.dumps({"Ref": ACTIVE_RAW, "Err": ""}) + "\\n"
                + json.dumps({"Ref": "", "Err": f"block was not found locally (offline): ipld: could not find {UNPINNED_CID}"}) + "\\n"
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        else:
            body = json.dumps({"Message": "internal kubo daemon lock fault", "Code": 0, "Type": "error"}).encode()
            self.send_response(503)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
    def log_message(self, *args):
        pass

mock_kubo_srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), MockKubo500Handler)
mock_kubo_port = mock_kubo_srv.server_address[1]
threading.Thread(target=mock_kubo_srv.serve_forever, daemon=True).start()
try:
    real_adapter = gw.KuboHttpAdapter(f"http://127.0.0.1:{mock_kubo_port}", offline=True, timeout_sec=5.0)
    raised_fnf = False
    try:
        real_adapter.list_dag_refs(UNPINNED_CID)
    except FileNotFoundError:
        raised_fnf = True
    assert raised_fnf, "Scenario C FAIL: HTTP 500 'ipld: could not find' did not raise FileNotFoundError!"

    # Partial DAG-PB traversal (root present with child refs, deeper child missing) MUST raise RuntimeError, NOT FileNotFoundError!
    MockKubo500Handler.mode = "partial_child_missing"
    raised_partial_rt = False
    try:
        real_adapter.list_dag_refs(ACTIVE_RAW)
    except FileNotFoundError:
        raise AssertionError("Scenario C FAIL: partial child missing raised FileNotFoundError (would drop refs & fail open)!")
    except RuntimeError:
        raised_partial_rt = True
    assert raised_partial_rt, "Scenario C FAIL: partial child missing did not raise RuntimeError!"

    MockKubo500Handler.mode = "transient_503"
    raised_non_fnf = False
    try:
        real_adapter.list_dag_refs(UNPINNED_CID)
    except FileNotFoundError:
        raise AssertionError("Scenario C FAIL: HTTP 503 must NOT raise FileNotFoundError!")
    except Exception:
        raised_non_fnf = True
    assert raised_non_fnf, "Scenario C FAIL: HTTP 503 did not raise transient exception!"
finally:
    mock_kubo_srv.shutdown()
    mock_kubo_srv.server_close()

# Scenarios A, B, D on live gateway HTTP server
class SimKubo:
    def __init__(self):
        self.transient_outage = False
        self.blobs = {ACTIVE_META: META_BYTES, ACTIVE_RAW: RAW_BYTES}
        self.pins = {ACTIVE_META: len(META_BYTES), ACTIVE_RAW: len(RAW_BYTES)}
    def list_dag_refs(self, cid):
        if self.transient_outage:
            raise RuntimeError("transient kubo socket timeout")
        if cid not in self.blobs:
            raise FileNotFoundError(f"CID {cid} missing from local blockstore")
        return []
    def open_cid_stream(self, cid):
        import io
        if cid not in self.blobs:
            raise FileNotFoundError(cid)
        return io.BytesIO(self.blobs[cid])
    def add_stream(self, stream, filename, length, cid_version=1, pin=True, only_hash=False):
        data = stream.read()
        if not only_hash:
            self.blobs[NEW_UPLOAD_CID] = data
            if pin:
                self.pins[NEW_UPLOAD_CID] = len(data)
        return {"cid": NEW_UPLOAD_CID, "size": len(data)}
    def pin_cid(self, cid):
        self.pins[cid] = len(self.blobs.get(cid, b""))
        return True
    def unpin_cid(self, cid):
        self.pins.pop(cid, None)
        return True

class SimReg:
    def __init__(self):
        # Dataset 1 is GDPR-revoked & physically GC'd from Kubo (absent); Dataset 2 is active; Dataset 3 is unpinned spam!
        self.items = {
            1: {"dataId": 1, "tokenId": 1, "currentOwner": VICTIM.address, "originalCreator": VICTIM.address, "status": 2, "rawCid": REVOKED_RAW, "summaryCid": "", "metadataCid": ""},
            2: {"dataId": 2, "tokenId": 2, "currentOwner": VICTIM.address, "originalCreator": VICTIM.address, "status": 0, "rawCid": ACTIVE_RAW, "summaryCid": "", "metadataCid": ACTIVE_META},
            3: {"dataId": 3, "tokenId": 3, "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address, "status": 0, "rawCid": UNPINNED_CID, "summaryCid": "", "metadataCid": ""},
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

kubo = SimKubo()
reg = SimReg()
now_ts = int(time.time())
srv = gw.create_gateway_server(
    host="127.0.0.1",
    port=0,
    chain_id=CHAIN_ID,
    registry_address=REGISTRY,
    registry_adapter=reg,
    kubo_adapter=kubo,
    upload_policy="open-dev",
    state_db_path=":memory:",
    now_fn=lambda: now_ts,
)
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    # Scenario A & B: GDPR-erased dataId=1 + unpinned permissionless dataId=3 MUST NOT cause outage!
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", f"/ipfs/{ACTIVE_META}")
    r_meta = conn.getresponse()
    body_meta = r_meta.read()
    assert r_meta.status == 200 and body_meta == META_BYTES, f"Scenario A/B meta FAIL: {r_meta.status} {body_meta}"
    assert srv.gateway_catalog_index.has_incomplete_dag_refs() is False, "Scenario A/B FAIL: absent CID tainted has_incomplete_dag_refs!"

    # Owner download of dataId=2 succeeds 200
    conn.request("GET", f"/ipfs/{ACTIVE_RAW}", headers=sign_download(VICTIM, 2, ACTIVE_RAW, now_ts, "w7-h01-own-dl-001"))
    r_own = conn.getresponse()
    body_own = r_own.read()
    assert r_own.status == 200 and body_own == RAW_BYTES, f"Scenario A/B owner download FAIL: {r_own.status}"

    # Honest POST /api/v0/upload succeeds 200 AND immediately evicts any short-TTL absent cache entry for pin_mh!
    new_up_mh = gw.extract_canonical_multihash(NEW_UPLOAD_CID)
    with srv.gateway_catalog_index._lock:
        srv.gateway_catalog_index._dag_child_absent_cache[new_up_mh] = time.monotonic() + 30.0
    conn.request("POST", "/api/v0/upload", body=UPLOAD_BYTES, headers=sign_upload(HONEST, UPLOAD_BYTES, now_ts, "w7-h01-up-000001"))
    r_up = conn.getresponse()
    body_up = r_up.read()
    assert r_up.status == 200, f"Scenario A/B upload FAIL: {r_up.status} {body_up}"
    with srv.gateway_catalog_index._lock:
        assert new_up_mh not in srv.gateway_catalog_index._dag_child_absent_cache, "Upload did not evict _dag_child_absent_cache!"

    # Scenario D (non-regression): Genuine transient Kubo outage STILL taints has_incomplete_dag_refs & fails closed 502!
    kubo.transient_outage = True
    srv.gateway_catalog_index._dag_child_mhs_cache.clear()
    srv.gateway_catalog_index.invalidate_dag_refs_cache()
    srv.gateway_catalog_index.invalidate()
    conn.request("POST", "/api/v0/upload", body=UPLOAD_BYTES + b"2", headers=sign_upload(HONEST, UPLOAD_BYTES + b"2", now_ts, "w7-h01-up-000002"))
    r_out = conn.getresponse()
    body_out = r_out.read()
    assert r_out.status == 502, f"Scenario D FAIL: transient Kubo outage expected 502, got {r_out.status} {body_out}"
    assert srv.gateway_catalog_index.has_incomplete_dag_refs() is True, "Scenario D FAIL: transient outage must set has_incomplete_dag_refs=True!"
    conn.close()
finally:
    srv.shutdown()
    srv.server_close()

print("W7_S2_H01_OK")
`;
    const run = spawnSync(PYTHON_BIN, ["-c", pyProbe], { encoding: "utf8" });
    expect(run.status, `W7 S2-H01 probe failed:\nSTDOUT:\n${run.stdout}\nSTDERR:\n${run.stderr}`).to.equal(0);
    expect(run.stdout).to.include("W7_S2_H01_OK");
  });

  // =========================================================================
  // 6. SW-V6-S2-M01 / TW-S2-W6-02 / BOOST-V6-S2-M1: sha_verified=0 Sibling Sweep
  // =========================================================================
  it("SW-V6-S2-M01 / TW-S2-W6-02 / BOOST-V6-S2-M1: defeats all 5 sha_verified=0 poisoning attacks (2A, 2B, 4A, 4B, 4C) and enforces 1 > 2 > 0 precedence across all 8 SQLite paths", function () {
    const pyProbe = `
import hashlib, os, sys, tempfile, time
sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

VICTIM = "0x1111111111111111111111111111111111111111"
ATTACKER = "0x2222222222222222222222222222222222222222"
CID_ROOT = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
CID_LEAF = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
CID_PEND = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"
MH_ROOT = gw.extract_canonical_multihash(CID_ROOT)
MH_LEAF = gw.extract_canonical_multihash(CID_LEAF)
MH_PEND = gw.extract_canonical_multihash(CID_PEND)
REAL_BYTES = b"REAL_VICTIM_GENOMIC_BLOB_W7"
REAL_SHA = hashlib.sha256(REAL_BYTES).hexdigest()
POISON_SHA = hashlib.sha256(b"POISON_SHA").hexdigest()
now_ts = int(time.time())

with tempfile.TemporaryDirectory() as td:
    db_path = os.path.join(td, "w7_m01.sqlite")
    lim = gw.UploadRateLimiter(db_path=db_path)

    # Inject stale/poisoned sha_verified = 0 rows for ATTACKER across root, leaf, and pend
    lim.backfill_upload_provenance([
        (MH_ROOT, ATTACKER, POISON_SHA),
        (MH_LEAF, ATTACKER, POISON_SHA),
        (MH_PEND, ATTACKER, POISON_SHA),
    ])
    assert lim.has_persisted_provenance_or_pin(MH_ROOT) is False, "2A FAIL: sha_verified=0 blocked has_persisted_provenance_or_pin!"

    # Scenario 2A & 2B: Victim try_claim_upload_provenance + commit MUST succeed AND overwrite ATTACKER's sha_verified=0 row (zero laundering!)
    ok_res, _, tok = lim.reserve(VICTIM, len(REAL_BYTES), now_ts, client_ip="127.0.0.1")
    assert ok_res and tok, "reserve failed"
    ok_claim, st_claim, rsn_claim, _, _ = lim.try_claim_upload_provenance(
        tok, MH_ROOT, VICTIM, content_sha256=REAL_SHA, now_ts=now_ts
    )
    assert (ok_claim, st_claim) == (True, 200), f"2A FAIL: sha_verified=0 locked out Victim try_claim: {(ok_claim, st_claim, rsn_claim)}"
    committed = lim.commit(
        tok, len(REAL_BYTES), now_ts,
        cid=CID_ROOT, multihash=MH_ROOT, child_multihashes={MH_LEAF}, content_sha256=REAL_SHA,
    )
    assert committed is True, "2A FAIL: sha_verified=0 blocked Victim commit!"

    row_root = lim._conn.execute("SELECT uploader, sha256, sha_verified FROM upload_provenance WHERE multihash = ?", (MH_ROOT,)).fetchone()
    assert row_root == (VICTIM, REAL_SHA, 1), f"2B FAIL: root row laundered/wrong: {row_root}"
    row_leaf = lim._conn.execute("SELECT uploader, sha256, sha_verified FROM upload_provenance WHERE multihash = ?", (MH_LEAF,)).fetchone()
    assert row_leaf == (VICTIM, "", 2), f"2B FAIL: child leaf did not overwrite sha_verified=0: {row_leaf}"

    # Precedence 1 > 2 > 0 check:
    # - Attempting to downgrade root (1) via child leaf (2) or backfill (0) keeps (VICTIM, REAL_SHA, 1)
    lim.backfill_upload_provenance([(MH_ROOT, ATTACKER, POISON_SHA)])
    lim.record_upload_provenance(MH_ROOT, ATTACKER, content_sha256="", sha_verified=2)
    row_root2 = lim._conn.execute("SELECT uploader, sha256, sha_verified FROM upload_provenance WHERE multihash = ?", (MH_ROOT,)).fetchone()
    assert row_root2 == (VICTIM, REAL_SHA, 1), f"Precedence FAIL (1 downgraded): {row_root2}"
    # - Direct verified upload (1) cleanly upgrades leaf (2 -> 1)
    leaf_sha = hashlib.sha256(b"LEAF_BYTES").hexdigest()
    lim.record_upload_provenance(MH_LEAF, VICTIM, content_sha256=leaf_sha, sha_verified=1)
    row_leaf2 = lim._conn.execute("SELECT uploader, sha256, sha_verified FROM upload_provenance WHERE multihash = ?", (MH_LEAF,)).fetchone()
    assert row_leaf2 == (VICTIM, leaf_sha, 1), f"Precedence FAIL (2->1 upgrade failed): {row_leaf2}"

    # record_pending_upload also ignores sha_verified=0 and overwrites ATTACKER -> VICTIM!
    ok_pend = lim.record_pending_upload(CID_PEND, VICTIM, 64, now_ts, content_sha256=REAL_SHA)
    assert ok_pend is True, "2A FAIL: sha_verified=0 blocked Victim record_pending_upload!"
    row_pend = lim._conn.execute("SELECT uploader, sha256, sha_verified FROM upload_provenance WHERE multihash = ?", (MH_PEND,)).fetchone()
    assert row_pend == (VICTIM, REAL_SHA, 1), f"2B FAIL: record_pending_upload laundered row: {row_pend}"

    # Scenarios 4A, 4B, 4C on GdprErasureReconciler with pre-existing sha_verified=0 ATTACKER row!
    db_gdpr = os.path.join(td, "w7_m01_gdpr.sqlite")
    lim_g = gw.UploadRateLimiter(db_path=db_gdpr)
    lim_g.backfill_upload_provenance([(MH_ROOT, ATTACKER, POISON_SHA)])

    class FakeKuboG:
        def __init__(self):
            self.pins = {CID_ROOT: len(REAL_BYTES)}
            self.unpinned = []
        def list_recursive_pins(self):
            return list(self.pins.keys())
        def cat_cid(self, cid):
            return REAL_BYTES if cid == CID_ROOT else b""
        def unpin_cid(self, cid):
            self.unpinned.append(cid)
            return self.pins.pop(cid, None) is not None
        def run_gc(self):
            return True

    # 4A: Victim has ACTIVE dataId=1 (CID_ROOT); ATTACKER registers & revokes dummy dataId=2 referencing CID_ROOT.
    # Poisoned (MH_ROOT, ATTACKER, 0) MUST NOT let ATTACKER unpin Victim's active pin!
    class FakeReg4A:
        def get_block_number(self): return 10
        def get_status_updated_events(self, f, t): return [{"dataId": 2, "newStatus": 2, "blockNumber": 10}]
        def get_all_datasets(self):
            return [
                {"dataId": 1, "tokenId": 1, "currentOwner": VICTIM, "originalCreator": VICTIM, "status": 0, "rawCid": CID_ROOT, "summaryCid": "", "metadataCid": "", "rawDataHash": "0x" + REAL_SHA},
                {"dataId": 2, "tokenId": 2, "currentOwner": ATTACKER, "originalCreator": ATTACKER, "status": 2, "rawCid": CID_ROOT, "summaryCid": "", "metadataCid": "", "rawDataHash": "0x" + REAL_SHA},
            ]
        def get_genomic_data(self, did):
            return next(d for d in self.get_all_datasets() if d["dataId"] == int(did))
        def get_original_creator(self, tid):
            return next(d["originalCreator"] for d in self.get_all_datasets() if d["tokenId"] == int(tid))

    kubo_4a = FakeKuboG()
    rec_4a = gw.GdprErasureReconciler(FakeReg4A(), kubo_4a, start_block=1, db_path=db_gdpr, now_fn=lambda: now_ts)
    assert rec_4a._get_upload_provenance_map({MH_ROOT}) == {}, "4A FAIL: _get_upload_provenance_map returned sha_verified=0 row!"
    r_4a = rec_4a.reconcile_once()
    assert CID_ROOT in kubo_4a.pins and CID_ROOT in r_4a["skippedSharedCids"], f"4A FAIL: attacker unpinned Victim active pin: {r_4a}"

    # 4B & 4C: Victim revokes dataId=1 (CID_ROOT, REAL_SHA) while poisoned (MH_ROOT, ATTACKER, 0) exists ->
    # MUST NOT skip Victim's erasure, MUST authorize REAL_SHA in _resolve_authorized_erasable_shas,
    # and MUST pass _verify_onchain_sha_cid_for_erasure & _verify_dataset_cids_back_sha!
    class FakeReg4BC:
        def get_block_number(self): return 12
        def get_status_updated_events(self, f, t): return [{"dataId": 1, "newStatus": 2, "blockNumber": 12}]
        def get_all_datasets(self):
            return [
                {"dataId": 1, "tokenId": 1, "currentOwner": VICTIM, "originalCreator": VICTIM, "status": 2, "rawCid": CID_ROOT, "summaryCid": "", "metadataCid": "", "rawDataHash": "0x" + REAL_SHA},
            ]
        def get_genomic_data(self, did):
            return self.get_all_datasets()[0]
        def get_original_creator(self, tid):
            return VICTIM

    db_4bc = os.path.join(td, "w7_m01_4bc.sqlite")
    lim_4bc = gw.UploadRateLimiter(db_path=db_4bc)
    lim_4bc.backfill_upload_provenance([(MH_ROOT, ATTACKER, POISON_SHA)])
    kubo_4bc = FakeKuboG()
    rec_4bc = gw.GdprErasureReconciler(FakeReg4BC(), kubo_4bc, start_block=1, db_path=db_4bc, now_fn=lambda: now_ts)
    erasable, _, _ = rec_4bc._resolve_authorized_erasable_shas(1, VICTIM, VICTIM, {REAL_SHA})
    assert REAL_SHA in erasable, f"4C FAIL: sha_verified=0 emptied _resolve_authorized_erasable_shas: {erasable}"
    assert rec_4bc._verify_onchain_sha_cid_for_erasure(
        CID_ROOT, MH_ROOT, REAL_SHA,
        same_owner_active_mhs=set(), other_owner_active_mhs=set(),
        first_mh_owners={MH_ROOT: {VICTIM}}, canonical_owners={VICTIM},
    ) is True, "4C FAIL: _verify_onchain_sha_cid_for_erasure blocked by sha_verified=0!"
    assert rec_4bc._verify_dataset_cids_back_sha(
        [CID_ROOT], REAL_SHA, {VICTIM}, {MH_ROOT: {VICTIM}}, kubo_4bc.list_recursive_pins
    ) is True, "4C FAIL: _verify_dataset_cids_back_sha blocked by sha_verified=0!"
    r_4b = rec_4bc.reconcile_once()
    assert CID_ROOT in r_4b["unpinnedCids"] and CID_ROOT not in kubo_4bc.pins, f"4B FAIL: Victim GDPR erasure skipped: {r_4b}"

    # Sibling 4D: authorize_cid_access() MUST ignore unverified sha_verified=0 rows on dataId=1 / standalone adapter!
    db_auth = os.path.join(td, "w7_m01_auth.sqlite")
    lim_auth = gw.UploadRateLimiter(db_path=db_auth)
    lim_auth.backfill_upload_provenance([(MH_ROOT, ATTACKER, POISON_SHA)])
    class StandaloneRegAuth:
        def get_genomic_data(self, did):
            return {"dataId": 1, "tokenId": 1, "currentOwner": VICTIM, "originalCreator": VICTIM, "status": 0, "rawCid": CID_ROOT, "summaryCid": "", "metadataCid": ""}
        def get_original_creator(self, tid): return VICTIM
        def has_active_access(self, did, addr): return False
    auth_res = gw.authorize_cid_access(
        StandaloneRegAuth(), 1, CID_ROOT, VICTIM,
        catalog_index=None, provenance_lookup=lim_auth.get_upload_provenance_with_verified,
    )
    assert auth_res == (True, 200, "owner"), f"4D FAIL: authorize_cid_access trusted sha_verified=0 row: {auth_res}"

    # Sibling 4E: _flush_pending_provenance_purges() MUST NOT let a poisoned sha_verified=0 row + attacker dummy active dataset block flush!
    class DummyActiveAttackerReg:
        def get_all_datasets(self):
            return [{"dataId": 9, "tokenId": 9, "currentOwner": ATTACKER, "originalCreator": ATTACKER, "status": 0, "rawCid": CID_ROOT, "summaryCid": "", "metadataCid": ""}]
        def get_original_creator(self, tid): return ATTACKER
    rec_flush0 = gw.GdprErasureReconciler(DummyActiveAttackerReg(), FakeKuboG(), start_block=1, db_path=db_auth, now_fn=lambda: now_ts)
    rec_flush0._queue_provenance_purges({MH_ROOT}, default_max_ts=float(now_ts + 5))
    flushed0 = rec_flush0._flush_pending_provenance_purges()
    assert flushed0 == 1 and lim_auth.get_upload_provenance(MH_ROOT) is None, f"4E FAIL: poisoned sha_verified=0 row survived flush: {flushed0}"
    for obj in (lim, lim_g, rec_4a, lim_4bc, rec_4bc, lim_auth, rec_flush0):
        try:
            obj._conn.close()
        except Exception:
            pass

print("W7_S2_M01_OK")
`;
    const run = spawnSync(PYTHON_BIN, ["-c", pyProbe], { encoding: "utf8" });
    expect(run.status, `W7 S2-M01 probe failed:\nSTDOUT:\n${run.stdout}\nSTDERR:\n${run.stderr}`).to.equal(0);
    expect(run.stdout).to.include("W7_S2_M01_OK");
  });

  // =========================================================================
  // 7. SW-V6-S2-M02: Atomic get_upload_provenance_snapshot() Blocks TOCTOU
  // =========================================================================
  it("SW-V6-S2-M02: atomic get_upload_provenance_snapshot() blocks split-lock TOCTOU when catalog recovers mid-upload", function () {
    const pyProbe = `
import hashlib, http.client, os, sys, threading, time
sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw
from eth_account import Account
from eth_account.messages import encode_defunct

VICTIM = Account.create()
ATTACKER = Account.create()
ROOT_CID = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
LEAF_CID = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
LEAF_MH = gw.extract_canonical_multihash(LEAF_CID)
LEAF_BYTES = b"VICTIM_DAG_LEAF_BYTES_W7_TOCTOU"

class RaceKubo:
    def __init__(self):
        self.fail_refs = True
        self.pins = {}
    def list_dag_refs(self, cid):
        if self.fail_refs:
            raise RuntimeError("transient outage during scan")
        return [LEAF_CID] if cid == ROOT_CID else []
    def add_stream(self, stream, filename, length, cid_version=1, pin=True, only_hash=False):
        data = stream.read()
        if not only_hash and pin:
            self.pins[LEAF_CID] = len(data)
        return {"cid": LEAF_CID, "size": len(data)}
    def pin_cid(self, cid):
        self.pins[cid] = len(LEAF_BYTES)
        return True
    def unpin_cid(self, cid):
        self.pins.pop(cid, None)
        return True

class RaceReg:
    def get_all_datasets(self):
        return [
            {"dataId": 1, "tokenId": 1, "currentOwner": VICTIM.address, "originalCreator": VICTIM.address, "status": 0, "rawCid": ROOT_CID, "summaryCid": "", "metadataCid": ""},
        ]
    def check_uploader_eligibility(self, addr):
        return True, "ok"

CHAIN_ID = 31337
REGISTRY = "0x0000000000000000000000000000000000000001"
now_ts = int(time.time())
kubo = RaceKubo()
reg = RaceReg()
srv = gw.create_gateway_server(
    host="127.0.0.1",
    port=0,
    chain_id=CHAIN_ID,
    registry_address=REGISTRY,
    registry_adapter=reg,
    kubo_adapter=kubo,
    upload_policy="open-dev",
    state_db_path=":memory:",
    now_fn=lambda: now_ts,
)

# Simulate exact TOCTOU window: immediately AFTER get_upload_provenance_snapshot releases self._lock
# on an outage snapshot (where mh_entry=None and incomplete_dag=True), flip catalog_index state to healthy!
# With split-lock checks, POST /api/v0/upload would have seen healthy flags and written (LEAF_MH, ATTACKER, 1).
# With atomic get_upload_provenance_snapshot(), it MUST return 502 and write ZERO provenance!
orig_snap = srv.gateway_catalog_index.get_upload_provenance_snapshot
def racing_snap(*args, **kwargs):
    res = orig_snap(*args, **kwargs)
    with srv.gateway_catalog_index._lock:
        srv.gateway_catalog_index._first_incomplete_dag_data_id = None
        srv.gateway_catalog_index._last_refresh_ok = True
    return res
srv.gateway_catalog_index.get_upload_provenance_snapshot = racing_snap

port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    sha = hashlib.sha256(LEAF_BYTES).hexdigest()
    msg = gw.build_siwe_upload_message(CHAIN_ID, REGISTRY, sha, ATTACKER.address, now_ts, "w7-m02-toctou-001")
    sig = ATTACKER.sign_message(encode_defunct(text=msg)).signature.hex()
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("POST", "/api/v0/upload", body=LEAF_BYTES, headers={
        "X-GenoChain-Address": ATTACKER.address,
        "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
        "X-GenoChain-Timestamp": str(now_ts),
        "X-GenoChain-Nonce": "w7-m02-toctou-001",
        "X-GenoChain-Content-Sha256": sha,
        "Content-Type": "application/octet-stream",
        "Content-Length": str(len(LEAF_BYTES)),
    })
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    assert resp.status == 502, f"M02 FAIL: split-snapshot TOCTOU allowed status {resp.status}: {body}"
    assert srv.gateway_upload_limiter.get_upload_provenance(LEAF_MH) is None, "M02 FAIL: attacker poisoned upload_provenance during recovery race!"

    # Sibling check: UploadRateLimiter._resolve_onchain_provenance_for_mh MUST also use atomic snapshot & fail closed on incomplete_dag!
    srv.gateway_upload_limiter._first_registrant_lookup = srv.gateway_catalog_index.get_first_registrant_info
    can_claim_sib, _, _ = srv.gateway_upload_limiter._resolve_onchain_provenance_for_mh(LEAF_MH, ATTACKER.address.lower())
    assert can_claim_sib is False, "M02 sibling FAIL: _resolve_onchain_provenance_for_mh did not fail closed on atomic incomplete_dag snapshot!"
finally:
    srv.shutdown()
    srv.server_close()

print("W7_S2_M02_OK")
`;
    const run = spawnSync(PYTHON_BIN, ["-c", pyProbe], { encoding: "utf8" });
    expect(run.status, `W7 S2-M02 probe failed:\nSTDOUT:\n${run.stdout}\nSTDERR:\n${run.stderr}`).to.equal(0);
    expect(run.stdout).to.include("W7_S2_M02_OK");
  });

  // =========================================================================
  // 8. SW-V6-S2-L01 / TW-S2-W6-03: Purge Unreferenced sha_verified=2 DAG Leaves
  // =========================================================================
  it("SW-V6-S2-L01 / TW-S2-W6-03: purges unreferenced sha_verified=2 DAG-PB child leaves on GDPR Art. 17 & Orphan GC while preserving shared leaves and standalone sha_verified=1 rows", function () {
    const pyProbe = `
import hashlib, os, sys, tempfile, time
sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

VICTIM = "0x1111111111111111111111111111111111111111"
BOB = "0x3333333333333333333333333333333333333333"
R1 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
R2 = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
R_ORPH = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"
L_UNIQUE = "QmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR"
L_SHARED = "QmNrgEMcUygbKzZeZgYFosdd27VE9KnWbyUD73bKZJ3bGi"
L_STANDALONE = "QmWATWQ7fVPP2EFGu71UkfnqhYXDYH566qy47CnJDgvs8u"
L_ORPHAN = "QmSoLPppuBtQSGwKDZT2M73ULpjvfd3aZ6ha4oFGL1KrGM"

MH_R1 = gw.extract_canonical_multihash(R1)
MH_R2 = gw.extract_canonical_multihash(R2)
MH_R_ORPH = gw.extract_canonical_multihash(R_ORPH)
MH_L_UNIQUE = gw.extract_canonical_multihash(L_UNIQUE)
MH_L_SHARED = gw.extract_canonical_multihash(L_SHARED)
MH_L_STANDALONE = gw.extract_canonical_multihash(L_STANDALONE)
MH_L_ORPHAN = gw.extract_canonical_multihash(L_ORPHAN)
now_ts = int(time.time())

with tempfile.TemporaryDirectory() as td:
    db_path = os.path.join(td, "w7_l01.sqlite")
    lim = gw.UploadRateLimiter(db_path=db_path)

    # Bob owns L_STANDALONE as standalone sha_verified=1
    sha_bob = hashlib.sha256(b"BOB_STANDALONE").hexdigest()
    lim.record_upload_provenance(MH_L_STANDALONE, BOB, created_at=float(now_ts - 10), content_sha256=sha_bob, sha_verified=1)

    # Victim uploads R1 (children: L_UNIQUE, L_SHARED, L_STANDALONE)
    sha_r1 = hashlib.sha256(b"R1_DATA").hexdigest()
    ok1, _, t1 = lim.reserve(VICTIM, 100, now_ts - 10, client_ip="127.0.0.1")
    assert ok1 and t1
    assert lim.commit(t1, 100, now_ts - 10, cid=R1, multihash=MH_R1, child_multihashes={MH_L_UNIQUE, MH_L_SHARED, MH_L_STANDALONE}, content_sha256=sha_r1)

    # Victim uploads R2 (still active dataset #2, child: L_SHARED)
    sha_r2 = hashlib.sha256(b"R2_DATA").hexdigest()
    ok2, _, t2 = lim.reserve(VICTIM, 100, now_ts - 10, client_ip="127.0.0.1")
    assert ok2 and t2
    assert lim.commit(t2, 100, now_ts - 10, cid=R2, multihash=MH_R2, child_multihashes={MH_L_SHARED}, content_sha256=sha_r2)

    # Victim uploads expired orphan R_ORPH (child: L_ORPHAN) at now_ts - 7200
    sha_ro = hashlib.sha256(b"R_ORPH_DATA").hexdigest()
    ok3, _, t3 = lim.reserve(VICTIM, 100, now_ts - 7200, client_ip="127.0.0.1")
    assert ok3 and t3
    assert lim.commit(t3, 100, now_ts - 7200, cid=R_ORPH, multihash=MH_R_ORPH, child_multihashes={MH_L_ORPHAN}, content_sha256=sha_ro)

    assert lim.get_upload_provenance(MH_L_UNIQUE) == VICTIM
    assert lim.get_upload_provenance(MH_L_ORPHAN) == VICTIM

    class LeafKubo:
        def __init__(self):
            self.pins = {R1: 100, R2: 100, R_ORPH: 100}
            self.refs_map = {
                R1: [L_UNIQUE, L_SHARED, L_STANDALONE],
                R2: [L_SHARED],
                R_ORPH: [L_ORPHAN],
            }
        def list_recursive_pins(self):
            return list(self.pins.keys())
        def list_dag_refs(self, cid):
            if cid not in self.pins:
                raise FileNotFoundError(cid)
            return list(self.refs_map.get(cid, []))
        def unpin_cid(self, cid):
            return self.pins.pop(cid, None) is not None
        def run_gc(self):
            return True

    class LeafReg:
        def get_block_number(self): return 20
        def get_status_updated_events(self, f, t): return [{"dataId": 1, "newStatus": 2, "blockNumber": 20}]
        def get_all_datasets(self):
            return [
                {"dataId": 1, "tokenId": 1, "currentOwner": VICTIM, "originalCreator": VICTIM, "status": 2, "rawCid": R1, "summaryCid": "", "metadataCid": "", "rawDataHash": "0x" + sha_r1},
                {"dataId": 2, "tokenId": 2, "currentOwner": VICTIM, "originalCreator": VICTIM, "status": 0, "rawCid": R2, "summaryCid": "", "metadataCid": "", "rawDataHash": "0x" + sha_r2},
            ]
        def get_genomic_data(self, did):
            return next(d for d in self.get_all_datasets() if d["dataId"] == int(did))
        def get_original_creator(self, tid):
            return VICTIM

    kubo = LeafKubo()
    rec = gw.GdprErasureReconciler(
        LeafReg(), kubo, start_block=1, db_path=db_path,
        orphan_pin_ttl_sec=3600, now_fn=lambda: now_ts,
    )
    res = rec.reconcile_once()
    assert res["gcRan"] is True and res["gcPending"] is False, f"L01 FAIL: GC did not complete: {res}"
    assert lim.get_upload_provenance(MH_R1) is None, "L01 FAIL: revoked root R1 provenance not purged!"
    assert lim.get_upload_provenance(MH_L_UNIQUE) is None, "L01 FAIL: unreferenced GDPR child leaf L_UNIQUE was NOT purged!"
    assert lim.get_upload_provenance(MH_R_ORPH) is None, "L01 FAIL: orphan root R_ORPH provenance not purged!"
    assert lim.get_upload_provenance(MH_L_ORPHAN) is None, "L01 FAIL: unreferenced orphan child leaf L_ORPHAN was NOT purged!"
    assert lim.get_upload_provenance(MH_L_SHARED) == VICTIM, "L01 FAIL: shared leaf L_SHARED (still referenced by active dataId=2) was wrongly purged!"
    row_bob = lim._conn.execute("SELECT uploader, sha256, sha_verified FROM upload_provenance WHERE multihash = ?", (MH_L_STANDALONE,)).fetchone()
    assert row_bob == (BOB, sha_bob, 1), f"L01 FAIL: Bob's standalone sha_verified=1 leaf was altered: {row_bob}"

    # Crash-restart safety: if a leaf is queued in pending_provenance_purges(leaf_only=1) and a new active dataset
    # referencing that leaf lands before _flush_pending_provenance_purges() runs, flush MUST retain it!
    rec._queue_provenance_purges({MH_L_SHARED}, default_max_ts=float(now_ts + 5), leaf_only=True, owner_filter=VICTIM)
    # Also verify owner_filter deduplication on repeated enqueue
    rec._queue_provenance_purges({MH_L_SHARED}, default_max_ts=float(now_ts + 5), leaf_only=True, owner_filter=BOB)
    rec._queue_provenance_purges({MH_L_SHARED}, default_max_ts=float(now_ts + 5), leaf_only=True, owner_filter=VICTIM)
    dedup_of = rec._conn.execute("SELECT owner_filter FROM pending_provenance_purges WHERE multihash = ?", (MH_L_SHARED,)).fetchone()[0]
    assert dedup_of == f"{VICTIM},{BOB}", f"L01 owner_filter dedup FAIL: {dedup_of}"
    flushed_post = rec._flush_pending_provenance_purges()
    assert flushed_post == 0, f"L01 crash-restart FAIL: flushed active shared leaf: {flushed_post}"
    assert lim.get_upload_provenance(MH_L_SHARED) == VICTIM, "L01 crash-restart FAIL: active shared leaf deleted on flush!"

    # Concurrency race safety: if pending_provenance_purges initially holds ONLY a root row (leaf_only=0)
    # and a leaf_only=1 row for an active shared leaf is concurrently queued while flush is outside self._lock,
    # flush MUST defer the newly queued leaf row (NEVER delete unchecked against empty still_ref_leaf_mhs)!
    injected_race = [False]
    orig_get_all = rec.registry_adapter.get_all_datasets
    def racing_get_all():
        if not injected_race[0]:
            injected_race[0] = True
            rec._queue_provenance_purges({MH_L_SHARED}, default_max_ts=float(now_ts + 10), leaf_only=True, owner_filter=VICTIM)
        return orig_get_all()
    rec.registry_adapter.get_all_datasets = racing_get_all
    rec._queue_provenance_purges({MH_R1}, default_max_ts=float(now_ts + 10))
    rec._flush_pending_provenance_purges()
    assert lim.get_upload_provenance(MH_L_SHARED) == VICTIM, "L01 race FAIL: concurrently queued active leaf was wiped!"
    rec._flush_pending_provenance_purges()
    assert lim.get_upload_provenance(MH_L_SHARED) == VICTIM, "L01 race cycle-2 FAIL: active leaf deleted!"

    # Transient Kubo outage during reconcile_once() MUST queue candidate leaves fail-closed instead of permanently leaking them,
    # and on the next healthy cycle MUST purge BOTH sha_verified=2 and unreferenced cold-backfilled sha_verified=0 leaves!
    db_retry = os.path.join(td, "w7_l01_retry.sqlite")
    lim_r = gw.UploadRateLimiter(db_path=db_retry)
    ok_r, _, t_r = lim_r.reserve(VICTIM, 100, now_ts - 10, client_ip="127.0.0.1")
    assert ok_r and t_r
    assert lim_r.commit(t_r, 100, now_ts - 10, cid=R1, multihash=MH_R1, child_multihashes={MH_L_UNIQUE}, content_sha256=sha_r1)
    lim_r.backfill_upload_provenance([(MH_L_ORPHAN, VICTIM, "")])
    class FlakyKuboR:
        def __init__(self):
            self.fail_r2 = True
            self.pins = {R1: 100, R2: 100}
        def list_recursive_pins(self): return list(self.pins.keys())
        def list_dag_refs(self, cid):
            if cid == R2 and self.fail_r2:
                raise RuntimeError("transient refs outage")
            if cid == R1: return [L_UNIQUE, L_ORPHAN]
            return []
        def unpin_cid(self, cid): return self.pins.pop(cid, None) is not None
        def run_gc(self): return True
    fk_r = FlakyKuboR()
    rec_r = gw.GdprErasureReconciler(LeafReg(), fk_r, start_block=1, db_path=db_retry, now_fn=lambda: now_ts)
    rec_r.reconcile_once()
    assert lim_r.get_upload_provenance(MH_L_UNIQUE) == VICTIM, "L01 outage FAIL: deleted leaf during transient refs fault!"
    fk_r.fail_r2 = False
    rec_r.reconcile_once()
    assert lim_r.get_upload_provenance(MH_L_UNIQUE) is None, "L01 retry FAIL: sha_verified=2 leaf leaked after transient outage!"
    assert lim_r.get_upload_provenance(MH_L_ORPHAN) is None, "L01 retry FAIL: sha_verified=0 leaf leaked after transient outage!"
    for obj in (lim, rec, lim_r, rec_r):
        try:
            obj._conn.close()
        except Exception:
            pass

print("W7_S2_L01_OK")
`;
    const run = spawnSync(PYTHON_BIN, ["-c", pyProbe], { encoding: "utf8" });
    expect(run.status, `W7 S2-L01 probe failed:\nSTDOUT:\n${run.stdout}\nSTDERR:\n${run.stderr}`).to.equal(0);
    expect(run.stdout).to.include("W7_S2_L01_OK");
  });
});
