import { expect } from "chai";
import hre from "hardhat";
import fs from "node:fs";
import path from "node:path";
import {
  encryptGenomicData,
  generateAsymmetricKeyPair,
  exportPublicKey,
  packageKeyCapsule,
  decryptKeyCapsule,
} from "../crypto/client_crypto.js";

const CID_RAW = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
const CID_SUM = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx";
const CID_META = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ";
const URI_META = `ipfs://${CID_META}`;

describe("Cluster C4 Verification: Escrow 30-Day Boundaries (SC-01), UI Escrow Default (SC-04), NFT Transfer Handoff (SC-09) & Price/Commit Policy (SC-10)", function () {
  this.timeout(120000);

  let ethers;
  let arbiter, sellerA, ownerB, buyer1, buyer2, buyer3;
  let token, nft, registry, escrowEngine;
  const PRICE = 100n * 10n ** 18n;
  const DURATION_30D = 30 * 86400;
  const WINDOW_24H = 24 * 3600;
  const THIRTY_DAYS = 30 * 86400;

  beforeEach(async function () {
    ({ ethers } = await hre.network.create());
    [arbiter, sellerA, ownerB, buyer1, buyer2, buyer3] = await ethers.getSigners();

    const TokenF = await ethers.getContractFactory("GenomicToken");
    token = await TokenF.deploy(arbiter.address);
    await token.waitForDeployment();

    const NftF = await ethers.getContractFactory("GenomicNFT");
    nft = await NftF.deploy(arbiter.address, 1000);
    await nft.waitForDeployment();

    const RegF = await ethers.getContractFactory("GenomicsRegistry");
    registry = await RegF.deploy(token.target, nft.target, arbiter.address);
    await registry.waitForDeployment();
    await (await nft.connect(arbiter).setRegistryContract(registry.target)).wait();

    escrowEngine = await ethers.getContractAt("GenomicsEscrowEngine", await registry.escrowEngine());

    for (const b of [buyer1, buyer2, buyer3]) {
      await (await token.connect(arbiter).transfer(b.address, PRICE * 5n)).wait();
      await (await token.connect(b).approve(registry.target, PRICE * 5n)).wait();
      const kp = await generateAsymmetricKeyPair(false);
      const pub = await exportPublicKey(kp.publicKey);
      await (await registry.connect(b).registerResearcherPublicKey(pub)).wait();
    }
  });

  async function openDeliveredDisputedEscrow(buyerSigner, tag) {
    const enc = await encryptGenomicData(`vcf-payload-${tag}`);
    await (
      await registry
        .connect(sellerA)
        .registerGenomicData(enc.rawDataHash, CID_RAW, CID_SUM, CID_META, URI_META, PRICE, DURATION_30D, 1000)
    ).wait();
    const dataId = await registry.dataCount();
    await (await registry.connect(buyerSigner).grantAccessWithEscrow(dataId, WINDOW_24H, PRICE)).wait();

    const buyerPub = await registry.researcherPublicKeys(buyerSigner.address);
    const cap = await packageKeyCapsule(enc.keyHex, buyerPub, buyerSigner.address, sellerA.address);
    await (await registry.connect(sellerA).storeTransformedCapsule(dataId, buyerSigner.address, cap)).wait();
    await (await registry.connect(buyerSigner).disputeCapsule(dataId)).wait();

    const t0 = Number(await registry.escrowDisputedAt(dataId, buyerSigner.address));
    expect(t0).to.be.greaterThan(0);
    return { dataId, t0 };
  }

  it("SC-01 Pre-delivery path: Active enforces depositTime + disputeWindow, while Paused/Revoked refunds immediately (0s wait)", async function () {
    const enc = await encryptGenomicData("c4-predelivery");
    await (
      await registry
        .connect(sellerA)
        .registerGenomicData(enc.rawDataHash, CID_RAW, CID_SUM, CID_META, URI_META, PRICE, DURATION_30D, 1000)
    ).wait();

    await (await registry.connect(buyer1).grantAccessWithEscrow(1n, WINDOW_24H, PRICE)).wait();
    await (await registry.connect(buyer2).grantAccessWithEscrow(1n, WINDOW_24H, PRICE)).wait();

    // While Active and before depositTime + disputeWindow: claimEscrowRefund reverts DisputeWindowActive
    await expect(registry.connect(buyer1).claimEscrowRefund(1n))
      .to.be.revertedWithCustomError(registry, "DisputeWindowActive");

    // Transition to Paused -> undelivered buyer2 can refund immediately without waiting for disputeWindow!
    await (await registry.connect(sellerA).updateDataStatus(1n, 1)).wait();
    const balBefore = await token.balanceOf(buyer2.address);
    await (await registry.connect(buyer2).claimEscrowRefund(1n)).wait();
    expect((await token.balanceOf(buyer2.address)) - balBefore).to.equal(PRICE);

    // Resume after cooldown? Even while Paused or after Active window elapses, buyer1 also refunds 100% cleanly
    const bal1Before = await token.balanceOf(buyer1.address);
    await (await registry.connect(buyer1).claimEscrowRefund(1n)).wait();
    expect((await token.balanceOf(buyer1.address)) - bal1Before).to.equal(PRICE);
    expect(await escrowEngine.activeEscrowCount(1n)).to.equal(0n);
  });

  it("SC-01 Three Mandatory Dispute Boundaries: (1) T0 + 30d - 1, (2) exact T0 + 30d, and (3) > T0 + 30d settlement race preserving released XOR refunded", async function () {
    // --- Boundary 1: Right before 30 days (`now == T0 + 30d - 1`) ---
    const { dataId: id1, t0: t0_1 } = await openDeliveredDisputedEscrow(buyer1, "b1");
    await ethers.provider.send("evm_setNextBlockTimestamp", [t0_1 + THIRTY_DAYS - 1]);
    await expect(registry.connect(buyer1).claimDisputeTimeoutRefund(id1))
      .to.be.revertedWithCustomError(registry, "DisputeArbitrationActive");

    // Arbitrator resolves at T0 + 30d (seller wins -> seller + creator receive 100%, buyer refund blocked)
    const sellerBefore = await token.balanceOf(sellerA.address);
    await (await registry.connect(arbiter).resolveEscrowDispute(id1, buyer1.address, false)).wait();
    expect((await token.balanceOf(sellerA.address)) - sellerBefore).to.equal(PRICE);
    const dep1 = await registry.escrowDeposits(id1, buyer1.address);
    expect(dep1.released).to.equal(true);
    expect(dep1.refunded).to.equal(false);

    // --- Boundary 2: Exact 30-day mark (`now == T0 + 30d`) ---
    const { dataId: id2, t0: t0_2 } = await openDeliveredDisputedEscrow(buyer2, "b2");
    const buyer2Before = await token.balanceOf(buyer2.address);
    await ethers.provider.send("evm_setNextBlockTimestamp", [t0_2 + THIRTY_DAYS]);
    await (await registry.connect(buyer2).claimDisputeTimeoutRefund(id2)).wait();
    expect((await token.balanceOf(buyer2.address)) - buyer2Before).to.equal(PRICE);

    const dep2 = await registry.escrowDeposits(id2, buyer2.address);
    expect(dep2.released).to.equal(false);
    expect(dep2.refunded).to.equal(true);
    await expect(registry.connect(arbiter).resolveEscrowDispute(id2, buyer2.address, false))
      .to.be.revertedWithCustomError(registry, "EscrowNotActive");

    // --- Boundary 3: Past 30 days (`now > T0 + 30d`) while escrow is still open (race: arbiter first vs buyer second) ---
    const { dataId: id3, t0: t0_3 } = await openDeliveredDisputedEscrow(buyer3, "b3");
    await ethers.provider.send("evm_setNextBlockTimestamp", [t0_3 + THIRTY_DAYS + 3600]);
    const seller3Before = await token.balanceOf(sellerA.address);
    await (await registry.connect(arbiter).resolveEscrowDispute(id3, buyer3.address, false)).wait();
    expect((await token.balanceOf(sellerA.address)) - seller3Before).to.equal(PRICE);

    // Late buyer timeout refund attempt MUST revert EscrowNotActive() (preserving E6: released XOR refunded)
    await expect(registry.connect(buyer3).claimDisputeTimeoutRefund(id3))
      .to.be.revertedWithCustomError(registry, "EscrowNotActive");
    const dep3 = await registry.escrowDeposits(id3, buyer3.address);
    expect(dep3.released).to.equal(true);
    expect(dep3.refunded).to.equal(false);
    expect(await token.balanceOf(registry.target)).to.equal(0n);
  });

  it("SC-09 & SC-10: maps tokenToDataId -> activeEscrowCount(dataId), settles finitely across NFT handoff, isolates open escrow amount from price updates, and enforces Paused/CommitReveal guards", async function () {
    const enc = await encryptGenomicData("c4-handoff-price");
    await (
      await registry
        .connect(sellerA)
        .registerGenomicData(enc.rawDataHash, CID_RAW, CID_SUM, CID_META, URI_META, PRICE, DURATION_30D, 1000)
    ).wait();

    const mappedDataId = await registry.tokenToDataId(1n);
    expect(mappedDataId).to.equal(1n);
    expect(await escrowEngine.activeEscrowCount(mappedDataId)).to.equal(0n);

    // Buyer1 opens escrow at PRICE = 100 GENO
    await (await registry.connect(buyer1).grantAccessWithEscrow(1n, WINDOW_24H, PRICE)).wait();
    expect(await escrowEngine.activeEscrowCount(mappedDataId)).to.equal(1n);

    // SC-10: Updating price while Active applies ONLY to new escrows and never alters buyer1's locked dep.amount
    const newPrice = 250n * 10n ** 18n;
    await (await registry.connect(sellerA).updateDataPrice(1n, newPrice)).wait();
    expect((await registry.escrowDeposits(1n, buyer1.address)).amount).to.equal(PRICE);

    // SC-09: SellerA stores RSA-OAEP DEK handoff capsule for incoming ownerB, then transfers NFT #1 -> ownerB
    const ownerBKp = await generateAsymmetricKeyPair(false);
    const ownerBPub = await exportPublicKey(ownerBKp.publicKey);
    await (await registry.connect(ownerB).registerResearcherPublicKey(ownerBPub)).wait();
    const handoffCap = await packageKeyCapsule(enc.keyHex, ownerBPub, ownerB.address, sellerA.address);
    await (await registry.connect(sellerA).storeOwnerHandoffCapsule(1n, ownerB.address, handoffCap)).wait();

    await (await nft.connect(sellerA).transferFrom(sellerA.address, ownerB.address, 1n)).wait();
    const retrievedHandoff = await registry.connect(ownerB).getOwnerHandoffCapsule(1n);
    const unwrappedDek = await decryptKeyCapsule(retrievedHandoff, ownerBKp.privateKey);
    expect(unwrappedDek.keyHex).to.equal(enc.keyHex);

    // Incoming ownerB delivers capsule to buyer1; buyer1 confirms -> recorded sellerA receives 100 GENO, activeEscrowCount returns to 0!
    const buyer1Pub = await registry.researcherPublicKeys(buyer1.address);
    const buyer1Cap = await packageKeyCapsule(unwrappedDek.keyHex, buyer1Pub, buyer1.address, ownerB.address);
    await (await registry.connect(ownerB).storeTransformedCapsule(1n, buyer1.address, buyer1Cap)).wait();

    const sellerABefore = await token.balanceOf(sellerA.address);
    await (await registry.connect(buyer1).confirmCapsuleAndReleaseEscrow(1n)).wait();
    expect((await token.balanceOf(sellerA.address)) - sellerABefore).to.equal(PRICE);
    expect(await escrowEngine.activeEscrowCount(mappedDataId)).to.equal(0n);

    // SC-10: While Paused, updateDataPrice reverts DataNotActive; commitRevealRequired blocks un-committed registration
    await (await registry.connect(ownerB).updateDataStatus(1n, 1)).wait();
    await expect(registry.connect(ownerB).updateDataPrice(1n, PRICE))
      .to.be.revertedWithCustomError(registry, "DataNotActive");

    await (await registry.connect(arbiter).setCommitRevealRequired(true)).wait();
    await expect(
      registry
        .connect(sellerA)
        .registerGenomicData(ethers.id("uncommitted"), CID_RAW, CID_SUM, CID_META, URI_META, PRICE, DURATION_30D, 1000)
    ).to.be.revertedWithCustomError(registry, "CommitmentNotFound");
  });

  it("SC-04: ensures every commercial UI purchase entrypoint defaults to grantAccessWithEscrow and discloses direct grantAccess settlement risk", function () {
    const appSrc = fs.readFileSync(path.resolve("frontend/src/App.jsx"), "utf8");
    const gridSrc = fs.readFileSync(path.resolve("frontend/src/features/researcher/DatasetCatalogGrid.jsx"), "utf8");
    const tableSrc = fs.readFileSync(path.resolve("frontend/src/features/researcher/DatasetCatalogTable.jsx"), "utf8");
    const spotSrc = fs.readFileSync(path.resolve("frontend/src/features/researcher/OpenSeaSpotlightShowcase.jsx"), "utf8");
    const modalSrc = fs.readFileSync(path.resolve("frontend/src/components/modals/AssetDetailModal.jsx"), "utf8");

    expect(appSrc).to.include("safeOptions.useEscrow !== false");
    expect(gridSrc).to.include("onPurchase?.(ds, { useEscrow: true, disputeWindowDays: 1 })");
    expect(tableSrc).to.include("onPurchase?.(ds, { useEscrow: true, disputeWindowDays: 1 })");
    expect(spotSrc).to.include("onPurchase?.(featured, { useEscrow: true, disputeWindowDays: 1 })");
    expect(modalSrc).to.include("setUseEscrow(true)");
    expect(modalSrc).to.include('t("directPurchaseRiskDesc")');
  });
});
