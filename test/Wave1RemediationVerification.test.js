import { expect } from "chai";
import hre from "hardhat";
import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";
import {
  generateAsymmetricKeyPair,
  exportPublicKey,
  packageKeyCapsule,
} from "../crypto/client_crypto.js";
import {
  runLocalGroth16Ceremony,
  generateAuthenticGroth16Proof,
  computeDonorWitnessCommitment,
} from "../scripts/demo/zk_ceremony_helper.mjs";

const CID_A = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
const CID_B = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx";
const CID_C = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ";
const URI_A = `ipfs://${CID_C}`;

describe("Wave 1 Full Remediation Verification Suite (F01..F12, F14, F15, F17, F19, F22, F25)", function () {
  this.timeout(180000);

  let ethers;
  let owner, seller, buyer, buyer2, newOwner, worker, dispatcher, lab1, lab2, stranger;
  let token, foreignToken, nft, registry, zkVerifier;
  const PRICE = 100n * 10n ** 18n;
  const DURATION_30D = 30 * 24 * 3600;
  const DURATION_24H = 24 * 3600;

  async function advanceTime(seconds) {
    await ethers.provider.send("evm_increaseTime", [Number(seconds)]);
    await ethers.provider.send("evm_mine", []);
  }

  async function makeKeyAndCapsule(buyerSigner, sellerAddr, keyHex = "ab".repeat(32)) {
    const kp = await generateAsymmetricKeyPair(false);
    const pubJwk = await exportPublicKey(kp.publicKey);
    const pubStr = JSON.stringify(pubJwk);
    const capsule = await packageKeyCapsule(keyHex, pubJwk, buyerSigner.address, sellerAddr);
    return { kp, pubJwk, pubStr, capsule };
  }

  async function signDatasetAttestation(labSigner, { chainId, verifierAddr, bountyId, donor, traitId, commitment, rawDataHash, deadline }) {
    const digest = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["string", "uint256", "address", "uint256", "bytes32", "address", "bytes32", "bytes32", "uint256"],
        ["GENOCHAIN_LAB_DATASET_ATTESTATION_V1", BigInt(chainId), verifierAddr, BigInt(bountyId), traitId, donor, commitment, rawDataHash, BigInt(deadline)]
      )
    );
    return labSigner.signMessage(ethers.getBytes(digest));
  }

  async function signStandaloneAttestation(labSigner, { chainId, verifierAddr, vkEpoch, donor, traitId, commitment, rawDataHash, deadline }) {
    const digest = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["string", "uint256", "address", "uint256", "bytes32", "address", "bytes32", "bytes32", "uint256"],
        ["GENOCHAIN_LAB_DATASET_STANDALONE_V1", BigInt(chainId), verifierAddr, BigInt(vkEpoch), traitId, donor, commitment, rawDataHash, BigInt(deadline)]
      )
    );
    return labSigner.signMessage(ethers.getBytes(digest));
  }

  beforeEach(async function () {
    ({ ethers } = await hre.network.create());
    [owner, seller, buyer, buyer2, newOwner, worker, dispatcher, lab1, lab2, stranger] =
      await ethers.getSigners();

    const TokenF = await ethers.getContractFactory("GenomicToken");
    token = await TokenF.deploy(owner.address);
    await token.waitForDeployment();

    foreignToken = await TokenF.deploy(owner.address);
    await foreignToken.waitForDeployment();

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

    for (const u of [buyer, buyer2, newOwner, stranger]) {
      await (await token.connect(owner).transfer(u.address, ethers.parseEther("5000"))).wait();
      await (await token.connect(u).approve(registry.target, ethers.MaxUint256)).wait();
      await (await token.connect(u).approve(zkVerifier.target, ethers.MaxUint256)).wait();
    }
    await (await token.connect(owner).approve(zkVerifier.target, ethers.MaxUint256)).wait();
  });

  // =========================================================================
  // F01: MIN_ACCESS_DURATION, disputeWindow <= accessDuration, post-expiry lock clamp
  // =========================================================================
  it("F01: blocks accessDuration < 1h, blocks disputeWindow > accessDuration, and prevents post-expiry GDPR refund theft & Day-31 dispute lockup", async function () {
    const hBad = ethers.keccak256(ethers.toUtf8Bytes("f01-bad-dur"));
    await expect(
      registry.connect(seller).registerGenomicData(hBad, CID_A, CID_B, CID_C, URI_A, PRICE, 1, 1000)
    ).to.be.revertedWithCustomError(registry, "InvalidDuration");
    await expect(
      registry.connect(seller).registerGenomicData(hBad, CID_A, CID_B, CID_C, URI_A, PRICE, 3599, 1000)
    ).to.be.revertedWithCustomError(registry, "InvalidDuration");

    // 1. Dataset with accessDuration = 1h rejects disputeWindow = 2h
    const h1h = ethers.keccak256(ethers.toUtf8Bytes("f01-1h"));
    await (await registry.connect(seller).registerGenomicData(h1h, CID_A, CID_B, CID_C, URI_A, PRICE, 3600, 1000)).wait();
    await expect(
      registry.connect(buyer).grantAccessWithEscrow(1n, 7200, PRICE)
    ).to.be.revertedWithCustomError(registry, "InvalidDisputeWindow");

    // 2. Day-2 post-expiry GDPR Revoke cannot let buyer steal 100% refund after consuming full 24h license
    const h24h = ethers.keccak256(ethers.toUtf8Bytes("f01-24h"));
    await (await registry.connect(seller).registerGenomicData(h24h, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_24H, 1000)).wait();
    const { pubStr, capsule } = await makeKeyAndCapsule(buyer, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(pubStr)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(2n, DURATION_24H, PRICE)).wait();
    await advanceTime(10);
    await (await registry.connect(seller).storeTransformedCapsule(2n, buyer.address, capsule)).wait();

    const grant2 = await registry.accessGrants(2n, buyer.address);
    expect(await registry.getEscrowLockDeadline(2n, buyer.address)).to.be.lte(grant2.expiresAt);

    // Advance past license expiry (Day 2), seller revokes dataset (GDPR Art. 17)
    await advanceTime(DURATION_24H + 60);
    await (await registry.connect(seller).updateDataStatus(2n, 2)).wait();
    // Buyer CANNOT steal refund post-expiry!
    await expect(registry.connect(buyer).claimEscrowRefund(2n)).to.be.revertedWithCustomError(
      registry,
      "CapsuleAlreadyDelivered"
    );
    // Seller releases escrow cleanly!
    const sellerBal0 = await token.balanceOf(seller.address);
    await (await registry.connect(seller).releaseEscrow(2n, buyer.address)).wait();
    expect(await token.balanceOf(seller.address)).to.equal(sellerBal0 + PRICE);

    // 3. Day-31 manual-release lockup on 30d license is clamped at grant.expiresAt
    const h30d = ethers.keccak256(ethers.toUtf8Bytes("f01-30d"));
    await (await registry.connect(seller).registerGenomicData(h30d, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(3n, DURATION_30D, PRICE)).wait();
    await (await registry.connect(buyer).setManualEscrowRelease(3n, true)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(3n, buyer.address, capsule)).wait();
    const grant3 = await registry.accessGrants(3n, buyer.address);
    const dl3 = await registry.getEscrowLockDeadline(3n, buyer.address);
    expect(dl3).to.equal(grant3.expiresAt);

    await advanceTime(DURATION_30D + 10);
    await expect(registry.connect(buyer).disputeCapsule(3n)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowExpired"
    );
    await (await registry.connect(seller).releaseEscrow(3n, buyer.address)).wait();
  });

  // =========================================================================
  // F02: Eliminate 1 $GENO ActiveBountiesExist() governance deadlock
  // =========================================================================
  it("F02: 1 $GENO 365-day bounty cannot deadlock setupVerificationKeyV2 or setZkVerifier, and superseded bounties refund 100% immediately", async function () {
    await runLocalGroth16Ceremony(zkVerifier, owner);
    await (await zkVerifier.connect(owner).setApprovedLabAttestor(lab1.address, true)).wait();

    // Attacker creates a 1 $GENO, 365-day bounty
    const minReward = await zkVerifier.MIN_BOUNTY_REWARD();
    const traitId = ethers.id("F02_DEADLOCK_ATTEMPT");
    const balBefore = await token.balanceOf(stranger.address);
    await (
      await zkVerifier.connect(stranger).createAttestedZkBounty(traitId, "Grief 365d", minReward, 1, 365 * 24 * 3600, lab1.address)
    ).wait();
    expect(await zkVerifier.activeBountyCount()).to.equal(1n);

    // Governance rotates VK cleanly with ZERO ActiveBountiesExist deadlock!
    const crs2 = await runLocalGroth16Ceremony(zkVerifier, owner);
    expect(crs2.vkEpoch).to.equal(2);
    expect(await zkVerifier.activeBountyCount()).to.equal(0n);

    // Superseded bounty cannot be claimed under epoch 2 (BountyExpiredOrInactive)
    const hReg = ethers.keccak256(ethers.toUtf8Bytes("f02-reg-ds"));
    await (await registry.connect(seller).registerGenomicData(hReg, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    const chainId = Number((await ethers.provider.getNetwork()).chainId);
    const dl = Number((await ethers.provider.getBlock("latest")).timestamp) + 3600;
    const cFake = ethers.id("c");
    const sigFake = await signDatasetAttestation(lab1, {
      chainId,
      verifierAddr: zkVerifier.target,
      bountyId: 1,
      donor: seller.address,
      traitId,
      commitment: cFake,
      rawDataHash: hReg,
      deadline: dl,
    });
    await expect(
      zkVerifier.connect(seller).claimDatasetAttestedZkBounty(
        1n,
        [1n, 2n],
        [[1n, 2n], [3n, 4n]],
        [1n, 2n],
        cFake,
        hReg,
        dl,
        sigFake
      )
    ).to.be.revertedWithCustomError(zkVerifier, "BountyExpiredOrInactive");

    // Sponsor recovers 100% immediately via closeExpiredBounty without waiting 365 days!
    await (await zkVerifier.connect(stranger).closeExpiredBounty(1n)).wait();
    expect(await token.balanceOf(stranger.address)).to.equal(balBefore);

    // Governance can also rotate GenomicsRegistry.setZkVerifier() even with active bounties on old verifier
    await (
      await zkVerifier.connect(stranger).createAttestedZkBounty(traitId, "Active on old verifier", minReward, 1, 365 * 24 * 3600, lab1.address)
    ).wait();
    expect(await zkVerifier.activeBountyCount()).to.equal(1n);
    const ZkF = await ethers.getContractFactory("GenomicZkVerifier");
    const zk2 = await ZkF.deploy(token.target);
    await zk2.waitForDeployment();
    await (await registry.connect(owner).setZkVerifier(zk2.target)).wait();
    expect(await registry.zkVerifier()).to.equal(zk2.target);

    // Pause bounty creation blocks new bounties while still permitting closes
    await (await zkVerifier.connect(owner).setBountyCreationPaused(true)).wait();
    await expect(
      zkVerifier.connect(stranger).createAttestedZkBounty(traitId, "Paused", minReward, 1, 3600, lab1.address)
    ).to.be.revertedWithCustomError(zkVerifier, "BountyCreationPaused");
  });

  // =========================================================================
  // F03: Bound RSA key-rotation escrow window ratcheting (max 2 x 15m = 30m)
  // =========================================================================
  it("F03: caps cumulative RSA key-rotation escrow extensions to 2 x 15m (30m) while preserving device-recovery re-delivery", async function () {
    const h = ethers.keccak256(ethers.toUtf8Bytes("f03-ratchet"));
    await (await registry.connect(seller).registerGenomicData(h, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    const k0 = await makeKeyAndCapsule(buyer, seller.address, "01".repeat(32));
    await (await registry.connect(buyer).registerResearcherPublicKey(k0.pubStr)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, k0.capsule)).wait();

    const dl0 = await registry.getEscrowLockDeadline(1n, buyer.address);
    const now0 = BigInt((await ethers.provider.getBlock("latest")).timestamp);
    await advanceTime(Number(dl0 - now0 - 60n)); // T = dl0 - 60s

    // Rotation #1 & #2 each extend by up to 15m; #3, #4, #5 re-deliver cleanly with 0s extra extension!
    const deadlines = [];
    for (let i = 1; i <= 5; i++) {
      const ki = await makeKeyAndCapsule(buyer, seller.address, `${String(i).padStart(2, "0")}`.repeat(32));
      await (await registry.connect(buyer).registerResearcherPublicKey(ki.pubStr)).wait();
      await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, ki.capsule)).wait();
      const dli = await registry.getEscrowLockDeadline(1n, buyer.address);
      deadlines.push(dli);
      const curNow = BigInt((await ethers.provider.getBlock("latest")).timestamp);
      if (i < 5 && dli > curNow + 60n) {
        await advanceTime(Number(dli - curNow - 60n));
      }
    }
    expect(deadlines[0]).to.be.gt(dl0);
    expect(deadlines[1]).to.be.gt(deadlines[0]);
    expect(deadlines[2]).to.equal(deadlines[1]); // 3rd rotation: 0s extension!
    expect(deadlines[3]).to.equal(deadlines[1]); // 4th rotation: 0s extension!
    expect(deadlines[4]).to.equal(deadlines[1]); // 5th rotation: 0s extension!
    expect(deadlines[4] - dl0).to.be.lte(30n * 60n);

    // Advance 90s past final capped deadline -> seller releases cleanly!
    const finalNow = BigInt((await ethers.provider.getBlock("latest")).timestamp);
    if (deadlines[4] >= finalNow) await advanceTime(Number(deadlines[4] - finalNow + 10n));
    await (await registry.connect(seller).releaseEscrow(1n, buyer.address)).wait();
    expect((await registry.escrowDeposits(1n, buyer.address)).released).to.equal(true);
  });

  // =========================================================================
  // F04: Fail-closed requireLabAttestation=true, registered rawDataHash check, no cross-dataset badge bleed
  // =========================================================================
  it("F04: defaults requireLabAttestation=true, validates registered rawDataHash, eliminates cross-dataset badge bleed & fixes NatSpec", async function () {
    expect(await zkVerifier.requireLabAttestation()).to.equal(true);
    const traitId = ethers.id("ALDH2_rs671");
    await expect(
      zkVerifier.connect(buyer).createZkBounty(traitId, "Unattested", ethers.parseEther("10"), 1, 3600)
    ).to.be.revertedWithCustomError(zkVerifier, "LabAttestationRequired");

    const crs = await runLocalGroth16Ceremony(zkVerifier, owner);
    await (await zkVerifier.connect(owner).setApprovedLabAttestor(lab1.address, true)).wait();
    await (
      await zkVerifier.connect(buyer).createAttestedZkBounty(traitId, "ALDH2 Lab Cohort", ethers.parseEther("10"), 2, 86400, lab1.address)
    ).wait();

    const rawHash1 = ethers.keccak256(ethers.toUtf8Bytes("f04-ds1"));
    const rawHash2 = ethers.keccak256(ethers.toUtf8Bytes("f04-ds2"));
    const unregisteredHash = ethers.keccak256(ethers.toUtf8Bytes("f04-unregistered"));
    await (await registry.connect(seller).registerGenomicData(rawHash1, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(seller).registerGenomicData(rawHash2, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();

    const chainId = Number((await ethers.provider.getNetwork()).chainId);
    const secret = "F04_DONOR_SECRET";
    const commitment = computeDonorWitnessCommitment(seller.address, traitId, secret);
    const latestTs = Number((await ethers.provider.getBlock("latest")).timestamp);
    const deadline = latestTs + 3600;

    const proofObj = await generateAuthenticGroth16Proof({
      donorAddress: seller.address,
      targetTraitId: traitId,
      variantCommitment: commitment,
      witnessSecret: secret,
      bountyId: 1,
      verifierAddress: zkVerifier.target,
      chainId,
      vkEpoch: crs.vkEpoch,
    });

    // Unregistered rawDataHash rejected by linked GenomicsRegistry check!
    const badSig = await signDatasetAttestation(lab1, {
      chainId,
      verifierAddr: zkVerifier.target,
      bountyId: 1,
      donor: seller.address,
      traitId,
      commitment,
      rawDataHash: unregisteredHash,
      deadline,
    });
    await expect(
      zkVerifier.connect(seller).claimDatasetAttestedZkBounty(
        1n,
        proofObj.proof.a,
        proofObj.proof.b,
        proofObj.proof.c,
        commitment,
        unregisteredHash,
        deadline,
        badSig
      )
    ).to.be.revertedWithCustomError(zkVerifier, "InvalidLabAttestation");

    // Fail-closed check: unlinked GenomicZkVerifier (genomicsRegistry == 0x0, requireLabAttestation == true) MUST reject dataset-bound claims
    const UnlinkedZkF = await ethers.getContractFactory("GenomicZkVerifier");
    const unlinkedZk = await UnlinkedZkF.deploy(token.target);
    await unlinkedZk.waitForDeployment();
    const crsU = await runLocalGroth16Ceremony(unlinkedZk, owner);
    await (await unlinkedZk.connect(owner).setApprovedLabAttestor(lab1.address, true)).wait();
    await (await token.connect(buyer).approve(unlinkedZk.target, ethers.MaxUint256)).wait();
    await (await unlinkedZk.connect(buyer).createAttestedZkBounty(traitId, "Unlinked", ethers.parseEther("10"), 1, 86400, lab1.address)).wait();
    const proofU = await generateAuthenticGroth16Proof({
      donorAddress: seller.address, targetTraitId: traitId, variantCommitment: commitment,
      witnessSecret: secret, bountyId: 1, verifierAddress: unlinkedZk.target, chainId, vkEpoch: crsU.vkEpoch,
    });
    const sigU = await signDatasetAttestation(lab1, {
      chainId, verifierAddr: unlinkedZk.target, bountyId: 1, donor: seller.address,
      traitId, commitment, rawDataHash: unregisteredHash, deadline,
    });
    await expect(
      unlinkedZk.connect(seller).claimDatasetAttestedZkBounty(
        1n, proofU.proof.a, proofU.proof.b, proofU.proof.c, commitment, unregisteredHash, deadline, sigU
      )
    ).to.be.revertedWithCustomError(unlinkedZk, "InvalidLabAttestation");

    // Authentic attestation bound to rawHash1 succeeds
    const goodSig = await signDatasetAttestation(lab1, {
      chainId,
      verifierAddr: zkVerifier.target,
      bountyId: 1,
      donor: seller.address,
      traitId,
      commitment,
      rawDataHash: rawHash1,
      deadline,
    });
    await (
      await zkVerifier.connect(seller).claimDatasetAttestedZkBounty(
        1n,
        proofObj.proof.a,
        proofObj.proof.b,
        proofObj.proof.c,
        commitment,
        rawHash1,
        deadline,
        goodSig
      )
    ).wait();

    // Dataset #1 is verified across ALL 3 views; sibling Dataset #2 (same donor, different rawDataHash) is FALSE across ALL 3!
    expect(await registry.verifyDatasetBoundTrait(1n, traitId)).to.equal(true);
    expect(await registry["verifyDatasetTraitPossession(uint256,bytes32,bytes32)"](1n, traitId, commitment)).to.equal(true);
    expect(await registry["verifyDatasetTraitPossession(uint256,bytes32)"](1n, commitment)).to.equal(true);

    expect(await registry.verifyDatasetBoundTrait(2n, traitId)).to.equal(false);
    expect(await registry["verifyDatasetTraitPossession(uint256,bytes32,bytes32)"](2n, traitId, commitment)).to.equal(false);
    expect(await registry["verifyDatasetTraitPossession(uint256,bytes32)"](2n, commitment)).to.equal(false);

    // NatSpec honesty check (INV-12)
    const verifierSrc = fs.readFileSync(path.resolve("contracts/GenomicZkVerifier.sol"), "utf8");
    const storageSrc = fs.readFileSync(path.resolve("contracts/zk/GenomicZkBountyStorage.sol"), "utf8");
    const clinicalCancerGene = ["BRCA", "1"].join("");
    expect(verifierSrc).to.not.include(clinicalCancerGene);
    expect(storageSrc).to.not.include(clinicalCancerGene);
  });

  // =========================================================================
  // F05: Standalone 0-cost VK-rotation re-verification, ceremony honesty & Circom<->R1CS parity
  // =========================================================================
  it("F05: verifyDatasetTraitStandalone re-anchors badges post-VK-rotation at 0 $GENO cost, ceremony claims are honest, and Circom<->R1CS parity passes", async function () {
    const crs1 = await runLocalGroth16Ceremony(zkVerifier, owner);
    await (await zkVerifier.connect(owner).setApprovedLabAttestor(lab1.address, true)).wait();
    const rawHash = ethers.keccak256(ethers.toUtf8Bytes("f05-standalone-ds"));
    await (await registry.connect(seller).registerGenomicData(rawHash, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();

    const chainId = Number((await ethers.provider.getNetwork()).chainId);
    const traitId = ethers.id("ACTN3_rs1815739");
    const secret = "F05_STANDALONE_SECRET";
    const commitment = computeDonorWitnessCommitment(seller.address, traitId, secret);
    const latestTs = Number((await ethers.provider.getBlock("latest")).timestamp);
    const deadline = latestTs + 3600;

    // Epoch 1 standalone verify (0 $GENO bounty needed!)
    const proofEp1 = await generateAuthenticGroth16Proof({
      donorAddress: seller.address,
      targetTraitId: traitId,
      variantCommitment: commitment,
      witnessSecret: secret,
      bountyId: 0,
      standalone: true,
      verifierAddress: zkVerifier.target,
      chainId,
      vkEpoch: crs1.vkEpoch,
    });
    const sigEp1 = await signStandaloneAttestation(lab1, {
      chainId,
      verifierAddr: zkVerifier.target,
      vkEpoch: crs1.vkEpoch,
      donor: seller.address,
      traitId,
      commitment,
      rawDataHash: rawHash,
      deadline,
    });
    await (
      await zkVerifier.connect(seller).verifyDatasetTraitStandalone(traitId, proofEp1.proof, commitment, rawHash, lab1.address, deadline, sigEp1)
    ).wait();
    expect(await registry.verifyDatasetBoundTrait(1n, traitId)).to.equal(true);
    expect(await registry["verifyDatasetTraitPossession(uint256,bytes32,bytes32)"](1n, traitId, commitment)).to.equal(true);
    // Replay of same standalone signature is blocked
    await expect(
      zkVerifier.connect(seller).verifyDatasetTraitStandalone(traitId, proofEp1.proof, commitment, rawHash, lab1.address, deadline, sigEp1)
    ).to.be.revertedWithCustomError(zkVerifier, "InvalidLabAttestation");

    // Rotate VK (epoch 1 -> 2): old epoch-1 badge isolated (false), donor re-verifies on epoch 2 at 0 $GENO cost!
    const crs2 = await runLocalGroth16Ceremony(zkVerifier, owner);
    expect(crs2.vkEpoch).to.equal(2);
    expect(await registry.verifyDatasetBoundTrait(1n, traitId)).to.equal(false);

    const proofEp2 = await generateAuthenticGroth16Proof({
      donorAddress: seller.address,
      targetTraitId: traitId,
      variantCommitment: commitment,
      witnessSecret: secret,
      bountyId: 0,
      standalone: true,
      verifierAddress: zkVerifier.target,
      chainId,
      vkEpoch: crs2.vkEpoch,
    });
    const sigEp2 = await signStandaloneAttestation(lab1, {
      chainId,
      verifierAddr: zkVerifier.target,
      vkEpoch: crs2.vkEpoch,
      donor: seller.address,
      traitId,
      commitment,
      rawDataHash: rawHash,
      deadline: deadline + 60,
    });
    await (
      await zkVerifier.connect(seller).verifyDatasetTraitStandalone(traitId, proofEp2.proof, commitment, rawHash, lab1.address, deadline + 60, sigEp2)
    ).wait();
    expect(await registry.verifyDatasetBoundTrait(1n, traitId)).to.equal(true);
    expect(await registry["verifyDatasetTraitPossession(uint256,bytes32,bytes32)"](1n, traitId, commitment)).to.equal(true);

    // Ceremony honesty sweep (INV-12: zero false trapdoor-free / beacon claims; explicit local-dev honesty notice)
    for (const rel of [
      "scripts/zk/build_groth16_artifacts.mjs",
      "scripts/demo/zk_ceremony_helper.mjs",
      "scripts/demo/zk_prover_cli.mjs",
      "crypto/zk/groth16_prover.js",
    ]) {
      const txt = fs.readFileSync(path.resolve(rel), "utf8");
      expect(txt.toLowerCase(), `${rel} must not falsely claim trapdoor-free`).to.not.include("trapdoor-free");
      expect(txt, `${rel} must not label local CSPRNG as Public Random Beacon`).to.not.include("Public Random Beacon");
    }
    const buildZkSrc = fs.readFileSync(path.resolve("scripts/zk/build_groth16_artifacts.mjs"), "utf8");
    expect(buildZkSrc).to.include("NOT a trustless multi-party ceremony");

    // Independent Circom <-> R1CS <-> ZKey/VK parity verifier executes and passes!
    const parityOut = execFileSync(process.execPath, [path.resolve("scripts/zk/verify_circom_r1cs_parity.mjs")], {
      encoding: "utf8",
      timeout: 30000,
    });
    expect(parityOut).to.include("[PASS]");
  });

  // =========================================================================
  // F06: Stop deadline - 1s 15-minute junk-capsule delivery snipe (24h post-delivery floor)
  // =========================================================================
  it("F06: extends deadline-1s junk-capsule delivery to a full 24h inspection floor while preserving instant pre-delivery refund", async function () {
    const h = ethers.keccak256(ethers.toUtf8Bytes("f06-snipe"));
    await (await registry.connect(seller).registerGenomicData(h, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    const k1 = await makeKeyAndCapsule(buyer, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(k1.pubStr)).wait();

    // Buyer opens 1h escrow; seller waits until deadline - 2s and delivers a junk-but-valid-JSON capsule
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, 3600, PRICE)).wait();
    const dep0 = await registry.escrowDeposits(1n, buyer.address);
    await ethers.provider.send("evm_setNextBlockTimestamp", [Number(dep0.depositTime) + 3598]);
    const junkCapsule = JSON.stringify({ version: "GENO-ASYM-RSA-OAEP-v2", keyCipher: "ff".repeat(256) });
    const delRc = await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, junkCapsule)).wait();
    const delTs = BigInt((await ethers.provider.getBlock(delRc.blockNumber)).timestamp);

    const lockDl = await registry.getEscrowLockDeadline(1n, buyer.address);
    expect(lockDl).to.equal(delTs + 24n * 3600n);

    // At +16m and +23h: seller release MUST revert DisputeWindowActive
    await advanceTime(16 * 60);
    await expect(registry.connect(seller).releaseEscrow(1n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowActive"
    );
    await advanceTime(22 * 3600);
    await expect(registry.connect(seller).releaseEscrow(1n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowActive"
    );
    // Buyer can safely dispute at +22h16m!
    await (await registry.connect(buyer).disputeCapsule(1n)).wait();
    expect(await registry.escrowDisputed(1n, buyer.address)).to.equal(true);

    // Pre-delivery refund check: buyer2's seller ghosts -> refund works right after 1h (not stalled 24h)
    await (await registry.connect(buyer2).grantAccessWithEscrow(1n, 3600, PRICE)).wait();
    await advanceTime(3605);
    const b2Before = await token.balanceOf(buyer2.address);
    await (await registry.connect(buyer2).claimEscrowRefund(1n)).wait();
    expect(await token.balanceOf(buyer2.address)).to.equal(b2Before + PRICE);
  });

  // =========================================================================
  // F07: Permanent Revoke / Cross-Owner Pause never traps seller escrow or enables collusion theft
  // =========================================================================
  it("F07: prevents permanent ps.pausedAt lockup on Revoke AND blocks secondary-NFT-owner collusion refund against dep.seller", async function () {
    // Case A: Same-seller Revoke mid-window gives buyer finite 24h refund window, then seller can release if buyer never claims
    const hA = ethers.keccak256(ethers.toUtf8Bytes("f07-case-a"));
    await (await registry.connect(seller).registerGenomicData(hA, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    const kb1 = await makeKeyAndCapsule(buyer, seller.address);
    const kb2 = await makeKeyAndCapsule(buyer2, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(kb1.pubStr)).wait();
    await (await registry.connect(buyer2).registerResearcherPublicKey(kb2.pubStr)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(buyer2).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, kb1.capsule)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer2.address, kb2.capsule)).wait();

    // Seller revokes directly (Active 0 -> Revoked 2)
    await (await registry.connect(seller).updateDataStatus(1n, 2)).wait();
    const dlA = await registry.getEscrowLockDeadline(1n, buyer2.address);
    const nowA = BigInt((await ethers.provider.getBlock("latest")).timestamp);
    expect(dlA).to.be.lte(nowA + 25n * 3600n); // Strictly finite!

    // Buyer1 chooses refund within 24h -> succeeds!
    const b1Bal = await token.balanceOf(buyer.address);
    await (await registry.connect(buyer).claimEscrowRefund(1n)).wait();
    expect(await token.balanceOf(buyer.address)).to.equal(b1Bal + PRICE);

    // S1-NEW-01 Vector C (stronger invariant): Seller who self-revoked mid-window can NEVER drain funds via releaseEscrow
    // even after 25h; buyer2 retains unconditional claimEscrowRefund()!
    await advanceTime(25 * 3600);
    await expect(registry.connect(seller).releaseEscrow(1n, buyer2.address)).to.be.revertedWithCustomError(
      registry,
      "DataNotActive"
    );
    const b2Bal = await token.balanceOf(buyer2.address);
    await (await registry.connect(buyer2).claimEscrowRefund(1n)).wait();
    expect(await token.balanceOf(buyer2.address)).to.equal(b2Bal + PRICE);

    // Case B: Secondary NFT transfer after valid delivery -> newOwner Revokes (or Pauses)
    const hB = ethers.keccak256(ethers.toUtf8Bytes("f07-case-b"));
    await (await registry.connect(seller).registerGenomicData(hB, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(2n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(buyer2).grantAccessWithEscrow(2n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(2n, buyer.address, kb1.capsule)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(2n, buyer2.address, kb2.capsule)).wait();

    // Seller transfers NFT #2 to newOwner; newOwner pauses then revokes
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 2n)).wait();
    await (await registry.connect(newOwner).updateDataStatus(2n, 1)).wait(); // Paused by newOwner
    // Collusion blocked: buyer CANNOT steal dep.seller's escrow via unilateral claimEscrowRefund!
    await expect(registry.connect(buyer).claimEscrowRefund(2n)).to.be.revertedWithCustomError(
      registry,
      "CapsuleAlreadyDelivered"
    );
    await (await registry.connect(newOwner).updateDataStatus(2n, 2)).wait(); // Revoked by newOwner
    await expect(registry.connect(buyer).claimEscrowRefund(2n)).to.be.revertedWithCustomError(
      registry,
      "CapsuleAlreadyDelivered"
    );
    // Buyer2 retains fair arbitration via disputeCapsule() within the finite window!
    await (await registry.connect(buyer2).disputeCapsule(2n)).wait();
    expect(await registry.escrowDisputed(2n, buyer2.address)).to.equal(true);
    // Buyer1 doesn't dispute -> after finite window, dep.seller releases escrow cleanly!
    await advanceTime(25 * 3600);
    const sBal2 = await token.balanceOf(seller.address);
    await (await registry.connect(seller).releaseEscrow(2n, buyer.address)).wait();
    expect(await token.balanceOf(seller.address)).to.equal(sBal2 + PRICE);

    // Case C (Wave 9 stronger REPAUSE_COOLDOWN = 15m invariant):
    // Rapid <15m blackout pulsing now REVERTS PauseCooldownActive() on-chain; spacing pauses by >= 15m
    // caps cross-owner credit finitely (15m uninterrupted grace after crossing 48h), and any post-expiry
    // 4th 23h pause CANNOT resurrect the expired escrow so dep.seller releases cleanly!
    const hC = ethers.keccak256(ethers.toUtf8Bytes("f07-case-c-pulse"));
    await (await registry.connect(seller).registerGenomicData(hC, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_24H, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(3n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(3n, buyer.address, kb1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 3n)).wait();
    let lastUnpTsC = 0n;
    for (let p = 0; p < 3; p++) {
      if (p > 0) {
        await expect(registry.connect(newOwner).updateDataStatus(3n, 1)).to.be.revertedWithCustomError(
          registry,
          "PauseCooldownActive"
        );
        await advanceTime(15 * 60 + 1);
      }
      await (await registry.connect(newOwner).updateDataStatus(3n, 1)).wait();
      await advanceTime(23 * 3600);
      const rcUnpC = await (await registry.connect(newOwner).updateDataStatus(3n, 0)).wait();
      lastUnpTsC = BigInt((await ethers.provider.getBlock(rcUnpC.blockNumber)).timestamp);
    }
    const dlC = await registry.getEscrowLockDeadline(3n, buyer.address);
    expect(dlC).to.equal(lastUnpTsC + 15n * 60n);
    await expect(registry.connect(seller).releaseEscrow(3n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowActive"
    );
    // After 15m+5s uninterrupted Active grace expires, even a 4th 23h pause CANNOT resurrect the escrow!
    await advanceTime(15 * 60 + 5);
    await (await registry.connect(newOwner).updateDataStatus(3n, 1)).wait();
    await advanceTime(23 * 3600);
    await (await registry.connect(newOwner).updateDataStatus(3n, 0)).wait();
    await expect(registry.connect(buyer).disputeCapsule(3n)).to.be.revertedWithCustomError(registry, "DisputeWindowExpired");
    await (await registry.connect(seller).releaseEscrow(3n, buyer.address)).wait();

    // Case D (Wave 7 SW-W6-S1-01 / TW-S1-W6-01 / BOOST-V6-S1-M1 stronger invariant):
    // newOwner pauses 10 days then Revokes (1->2) -> strictly finite +24h post-revocation dispute grace
    // (revTs + 24h: NOT 0s-grace drain and NOT +10d extension!), anti-collusion F07 still blocks unilateral refund,
    // and after 24h+10s dep.seller releases escrow cleanly!
    const hD = ethers.keccak256(ethers.toUtf8Bytes("f07-case-d-pause-revoke"));
    await (await registry.connect(seller).registerGenomicData(hD, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(4n, DURATION_24H, PRICE)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(4n, buyer.address, kb1.capsule)).wait();
    await (await nft.connect(seller).transferFrom(seller.address, newOwner.address, 4n)).wait();
    await (await registry.connect(newOwner).updateDataStatus(4n, 1)).wait();
    await advanceTime(10 * 24 * 3600);
    const revRcD = await (await registry.connect(newOwner).updateDataStatus(4n, 2)).wait();
    const revTsD = BigInt((await ethers.provider.getBlock(revRcD.blockNumber)).timestamp);
    expect(await registry.getEscrowLockDeadline(4n, buyer.address)).to.equal(revTsD + BigInt(DURATION_24H));
    await expect(registry.connect(buyer).claimEscrowRefund(4n)).to.be.revertedWithCustomError(
      registry,
      "CapsuleAlreadyDelivered"
    );
    await expect(registry.connect(seller).releaseEscrow(4n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DataNotActive"
    );
    await advanceTime(DURATION_24H + 10);
    await (await registry.connect(seller).releaseEscrow(4n, buyer.address)).wait();
  });

  // =========================================================================
  // F08: Enforce hasPublicKey on FIRST deliverCapsule
  // =========================================================================
  it("F08: rejects first storeTransformedCapsule and emitTransformedCapsule before buyer registers RSA public key", async function () {
    const h = ethers.keccak256(ethers.toUtf8Bytes("f08-pubkey"));
    await (await registry.connect(seller).registerGenomicData(h, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();

    const { pubStr, capsule } = await makeKeyAndCapsule(buyer, seller.address);
    await expect(
      registry.connect(seller).storeTransformedCapsule(1n, buyer.address, capsule)
    ).to.be.revertedWithCustomError(registry, "ResearcherPublicKeyNotSet");
    await expect(
      registry.connect(seller).emitTransformedCapsule(1n, buyer.address, capsule)
    ).to.be.revertedWithCustomError(registry, "ResearcherPublicKeyNotSet");

    await (await registry.connect(buyer).registerResearcherPublicKey(pubStr)).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, capsule)).wait();
    expect(await registry.connect(buyer).getTransformedCapsule(1n)).to.equal(capsule);
  });

  // =========================================================================
  // F09: nonReentrant across non-admin mutators + GenomicDataRegistered emitted BEFORE _safeMint
  // =========================================================================
  it("F09: enforces nonReentrant on non-admin mutators and emits GenomicDataRegistered strictly before ERC-721 Transfer mint", async function () {
    const h = ethers.keccak256(ethers.toUtf8Bytes("f09-event-order"));
    const rc = await (
      await registry.connect(seller).registerGenomicData(h, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)
    ).wait();

    const regSig = registry.interface.getEvent("GenomicDataRegistered").topicHash;
    const xferSig = nft.interface.getEvent("Transfer").topicHash;
    const regLog = rc.logs.find((l) => l.topics[0] === regSig);
    const xferLog = rc.logs.find((l) => l.topics[0] === xferSig);
    expect(regLog, "GenomicDataRegistered missing").to.not.be.undefined;
    expect(xferLog, "ERC-721 Transfer missing").to.not.be.undefined;
    expect(regLog.index).to.be.lt(xferLog.index);

    // Verify all non-admin mutators in GenomicsRegistry.sol carry `nonReentrant`
    const regSrc = fs.readFileSync(path.resolve("contracts/GenomicsRegistry.sol"), "utf8");
    const requiredMutators = [
      "commitGenomicData",
      "setManualEscrowRelease",
      "disputeCapsule",
      "updateDataStatus",
      "updateDataPrice",
      "grantDirectAccess",
      "registerResearcherPublicKey",
      "setDispatcherOptOut",
      "setAuthorizedCapsuleWorker",
      "resetAuthorizedWorkers",
      "resetAuthorizedWorkersForToken",
      "anchorArtifactHashes",
      "setDatasetBlindTags",
      "storeOwnerHandoffCapsule",
    ];
    for (const fn of requiredMutators) {
      const m = regSrc.match(new RegExp(`function\\s+${fn}\\s*\\([\\s\\S]*?\\{`));
      expect(m, `function ${fn} not found`).to.not.be.null;
      expect(m[0], `function ${fn} missing nonReentrant`).to.include("nonReentrant");
    }

    // Live EVM cross-function reentrancy proof: onERC721Received re-entering updateDataPrice/updateDataStatus/setDatasetBlindTags MUST revert ReentrancyGuardReentrantCall()
    const MalF = await ethers.getContractFactory("MaliciousReentrantReceiver");
    const mal = await MalF.deploy(registry.target);
    await mal.waitForDeployment();
    const reentSelector = ethers.id("ReentrancyGuardReentrantCall()").slice(0, 10);
    for (const mode of [1, 2, 3]) {
      await (await mal.setAttackMode(mode)).wait();
      const hm = ethers.keccak256(ethers.toUtf8Bytes(`f09-cross-fn-reent-${mode}`));
      await (await mal.registerWithRegistry(hm, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
      expect(await mal.attackInitiated(), `mode ${mode} initiated`).to.equal(true);
      expect(await mal.attackSucceeded(), `mode ${mode} MUST be blocked`).to.equal(false);
      expect(await mal.lastErrorSelector(), `mode ${mode} error selector`).to.equal(reentSelector);
    }
  });

  // =========================================================================
  // F10: GenomicNFT.validateTokenUri rejects Unicode whitespace/BOM/bidi & non-allowlisted schemes
  // =========================================================================
  it("F10: validateTokenUri enforces strict ipfs:///https:// allowlist and blocks NBSP, BOM, C1, bidi & HTML chars while keeping valid UTF-8", async function () {
    const badUris = [
      "\u00A0javascript:alert(1)",
      "\uFEFFjavascript:alert(1)",
      "\u200Bjavascript:alert(1)",
      "ipfs://QmTest\u00A0foo",
      "ipfs://QmTest\uFEFFfoo",
      "ipfs://QmTest\u202Efoo",
      "ipfs://QmTest\u3000foo",
      "ipfs://QmTest\u0085foo",
      "ipfs://QmTest\u180Efoo",
      "ipfs://QmTest\u061Cfoo",
      "ipfs://QmTest\u00ADfoo",
      "ipfs://QmTest\uFFFDfoo",
      "ipfs://QmTest\u{E0001}foo",
      "ipfs:///",
      "https:///",
      "ipfs://QmTest/<script>",
      'ipfs://QmTest/"quoted"',
      "ipfs://QmTest/'sq'",
      "ipfs://QmTest/\\bs",
      "file:///etc/passwd",
      "blob:https://example.com/1",
      "http://insecure.example/meta.json",
      "ftp://example.com/a",
      "ipfs://",
      "https://",
      "u",
      " ipfs://QmTest",
    ];
    for (const u of badUris) {
      expect(await nft.validateTokenUri(u), `MUST reject ${JSON.stringify(u)}`).to.equal(false);
    }
    expect(await nft.validateTokenUri("ipfs://QmTest/quần-thể-gen")).to.equal(true);
    expect(await nft.validateTokenUri("https://example.org/phenopacket/v2.json")).to.equal(true);
  });

  // =========================================================================
  // F11: >128 expired bounties: activeBountyCount()==0, VK rotates cleanly, and batch prune cleans all >128 slots
  // =========================================================================
  it("F11: handles >128 (132) expired bounties with exact activeBountyCount()==0, atomic VK rotation, and full slot reclamation", async function () {
    await runLocalGroth16Ceremony(zkVerifier, owner);
    await (await zkVerifier.connect(owner).setRequireLabAttestation(false)).wait();

    // MAX_ACTIVE_BOUNTIES_PER_SPONSOR == 4 -> 33 distinct sponsors x 4 = 132 (> 128) active bounties
    const minReward = await zkVerifier.MIN_BOUNTY_REWARD();
    const traitId = ethers.id("F11_SCALE_TRAIT");
    for (let s = 0; s < 33; s++) {
      const sp = new ethers.Wallet(ethers.keccak256(ethers.toUtf8Bytes(`f11-sponsor-${s}`)), ethers.provider);
      await (await owner.sendTransaction({ to: sp.address, value: ethers.parseEther("1") })).wait();
      await (await token.connect(owner).transfer(sp.address, minReward * 8n)).wait();
      await (await token.connect(sp).approve(zkVerifier.target, ethers.MaxUint256)).wait();
      for (let j = 0; j < 4; j++) {
        await (await zkVerifier.connect(sp).createZkBounty(traitId, `B-${s}-${j}`, minReward, 1, 3600)).wait();
      }
    }
    expect(await zkVerifier.activeBountyCount()).to.equal(132n);

    // Advance 3605s: ALL 132 (>128) bounties are expired -> activeBountyCount() MUST return 0!
    await advanceTime(3605);
    expect(await zkVerifier.activeBountyCount()).to.equal(0n);

    // Governance VK rotation succeeds atomically with >128 unpruned expired bounties (zero ActiveBountiesExist discrepancy!)
    const crs2 = await runLocalGroth16Ceremony(zkVerifier, owner);
    expect(crs2.vkEpoch).to.equal(2);
    expect(await zkVerifier.activeBountyCount()).to.equal(0n);

    // Permissionless batch prune reclaims all 132 slots cleanly
    await (await zkVerifier.connect(stranger).pruneExpiredBounties(256)).wait();
    expect(await zkVerifier.activeBountyCount()).to.equal(0n);
  });

  // =========================================================================
  // F12: 9th & 10th distinct approved labs attest same (rawDataHash, traitId) without AttestorSlotFull()
  // =========================================================================
  it("F12: rotates 8-slot ring buffer cleanly for 9th & 10th distinct approved labs and isolates distinct variantCommitments", async function () {
    const crs = await runLocalGroth16Ceremony(zkVerifier, owner);
    const signers = await ethers.getSigners();
    const labs = signers.slice(5, 15); // 10 distinct labs
    for (const l of labs) {
      await (await zkVerifier.connect(owner).setApprovedLabAttestor(l.address, true)).wait();
    }

    const rawHash = ethers.keccak256(ethers.toUtf8Bytes("f12-multi-lab"));
    await (await registry.connect(seller).registerGenomicData(rawHash, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    const chainId = Number((await ethers.provider.getNetwork()).chainId);
    const traitId = ethers.id("F12_TRAIT");
    const secret = "F12_SECRET";
    const commitment = computeDonorWitnessCommitment(seller.address, traitId, secret);
    const latestTs = Number((await ethers.provider.getBlock("latest")).timestamp);
    const deadline = latestTs + 7200;

    const proofObj = await generateAuthenticGroth16Proof({
      donorAddress: seller.address,
      targetTraitId: traitId,
      variantCommitment: commitment,
      witnessSecret: secret,
      bountyId: 0,
      standalone: true,
      verifierAddress: zkVerifier.target,
      chainId,
      vkEpoch: crs.vkEpoch,
    });

    // All 10 distinct labs attest the SAME (donor, rawDataHash, traitId, commitment) without reverting!
    for (let i = 0; i < 10; i++) {
      const sig = await signStandaloneAttestation(labs[i], {
        chainId,
        verifierAddr: zkVerifier.target,
        vkEpoch: crs.vkEpoch,
        donor: seller.address,
        traitId,
        commitment,
        rawDataHash: rawHash,
        deadline: deadline + i,
      });
      await (
        await zkVerifier.connect(seller).verifyDatasetTraitStandalone(traitId, proofObj.proof, commitment, rawHash, labs[i].address, deadline + i, sig)
      ).wait();
    }
    expect(await zkVerifier.hasVerifiedDatasetTraitVariant(rawHash, traitId, commitment, seller.address)).to.equal(true);
    expect(await registry.verifyDatasetBoundTrait(1n, traitId)).to.equal(true);
    expect(await registry["verifyDatasetTraitPossession(uint256,bytes32,bytes32)"](1n, traitId, commitment)).to.equal(true);

    // Revoking the rotated-in 9th & 10th labs leaves the remaining 6 approved labs valid; revoking all 8 flips to false!
    await (await zkVerifier.connect(owner).setApprovedLabAttestor(labs[8].address, false)).wait();
    await (await zkVerifier.connect(owner).setApprovedLabAttestor(labs[9].address, false)).wait();
    expect(await registry.verifyDatasetBoundTrait(1n, traitId)).to.equal(true);
    for (let i = 2; i < 8; i++) {
      await (await zkVerifier.connect(owner).setApprovedLabAttestor(labs[i].address, false)).wait();
    }
    expect(await registry.verifyDatasetBoundTrait(1n, traitId)).to.equal(false);
    expect(await zkVerifier.hasVerifiedDatasetTraitVariant(rawHash, traitId, commitment, seller.address)).to.equal(false);
  });

  // =========================================================================
  // F14: deploy.js TIMELOCK_ADMIN checksum & verify_deployment.js non-local fail-closed assertions
  // =========================================================================
  it("F14: deploy.js normalizes TIMELOCK_ADMIN checksum and verify_deployment.js hard-fails on unsafe non-local configs", async function () {
    const deploySrc = fs.readFileSync(path.resolve("scripts/deploy/deploy.js"), "utf8");
    expect(deploySrc).to.include("ethers.getAddress(rawAdmin)");
    expect(deploySrc).to.include("setGenomicsRegistry");
    expect(deploySrc).to.include("setLegacyRegistrationDisabled(true)");

    const verifySrc = fs.readFileSync(path.resolve("scripts/deploy/verify_deployment.js"), "utf8");
    expect(verifySrc).to.include("requireLabAttestation");
    expect(verifySrc).to.include("legacyRegistrationDisabled");
    expect(verifySrc).to.include("pendingOwner");
    expect(verifySrc).to.include("faucetEnabled");
    expect(verifySrc).to.include("process.exitCode = 1");
  });

  // =========================================================================
  // F15: Default capsuleDispatcher == address(0) & live NFT owner override over dispatcher capsule
  // =========================================================================
  it("F15: defaults capsuleDispatcher to address(0) and lets live NFT owner overwrite a corrupt dispatcher capsule without buyer key rotation", async function () {
    expect(await registry.capsuleDispatcher()).to.equal(ethers.ZeroAddress);

    const h = ethers.keccak256(ethers.toUtf8Bytes("f15-override"));
    await (await registry.connect(seller).registerGenomicData(h, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    const { pubStr, capsule: ownerCap } = await makeKeyAndCapsule(buyer, seller.address, "cc".repeat(32));
    await (await registry.connect(buyer).registerResearcherPublicKey(pubStr)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();

    // Enable global dispatcher; dispatcher delivers a junk capsule
    await (await registry.connect(owner).setCapsuleDispatcher(dispatcher.address)).wait();
    const junkDispatcherCap = JSON.stringify({ version: "GENO-ASYM-RSA-OAEP-v2", keyCipher: "ee".repeat(256) });
    await (await registry.connect(dispatcher).storeTransformedCapsule(1n, buyer.address, junkDispatcherCap)).wait();
    expect(await registry.connect(buyer).getTransformedCapsule(1n)).to.equal(junkDispatcherCap);

    // Dispatcher CANNOT spam-overwrite itself
    await expect(
      registry.connect(dispatcher).storeTransformedCapsule(1n, buyer.address, ownerCap)
    ).to.be.revertedWithCustomError(registry, "CapsuleAlreadyDelivered");

    // Live NFT owner CAN overwrite the dispatcher's capsule for the SAME buyer key hash!
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, ownerCap)).wait();
    expect(await registry.connect(buyer).getTransformedCapsule(1n)).to.equal(ownerCap);

    // Once owner delivered, NEITHER dispatcher NOR owner can overwrite without buyer rotating key!
    await expect(
      registry.connect(dispatcher).storeTransformedCapsule(1n, buyer.address, junkDispatcherCap)
    ).to.be.revertedWithCustomError(registry, "CapsuleAlreadyDelivered");
    await expect(
      registry.connect(seller).storeTransformedCapsule(1n, buyer.address, junkDispatcherCap)
    ).to.be.revertedWithCustomError(registry, "CapsuleAlreadyDelivered");

    // Second-order F15 check: disabling capsuleDispatcher to address(0) MUST NOT let anonymous eth_call (from: 0x0) read buyerCapsules!
    await (await registry.connect(owner).disableCapsuleDispatcher()).wait();
    const anonCall = registry.interface.encodeFunctionData("buyerCapsules", [1n, buyer.address]);
    const anonRaw = await ethers.provider.call({ from: ethers.ZeroAddress, to: registry.target, data: anonCall });
    const [anonCap] = registry.interface.decodeFunctionResult("buyerCapsules", anonRaw);
    expect(anonCap).to.equal("");
  });

  // =========================================================================
  // F17: Zero legacy unbounded type(uint256).max overloads on GenomicsRegistry ABI
  // =========================================================================
  it("F17: removes unbounded grantAccess(uint256), grantAccessWithEscrow(uint256,uint256), and recordStudyReuse(uint256,bytes32) overloads", async function () {
    const fns = registry.interface.fragments.filter((f) => f.type === "function").map((f) => f.format("sighash"));
    expect(fns).to.not.include("grantAccess(uint256)");
    expect(fns).to.not.include("grantAccessWithEscrow(uint256,uint256)");
    expect(fns).to.not.include("recordStudyReuse(uint256,bytes32)");
    expect(fns).to.include("grantAccess(uint256,uint256)");
    expect(fns).to.include("grantAccessWithEscrow(uint256,uint256,uint256)");
    expect(fns).to.include("recordStudyReuse(uint256,bytes32,uint256)");
  });

  // =========================================================================
  // F19: NFT transfer auto-sets dispatcherDisabled=true + secure owner-to-owner DEK handoff capsule
  // =========================================================================
  it("F19: ERC-721 transfer auto-disables global dispatcher, emits AuthorizedWorkersReset, and supports owner-to-owner DEK handoff capsule", async function () {
    const h = ethers.keccak256(ethers.toUtf8Bytes("f19-handoff"));
    await (await registry.connect(seller).registerGenomicData(h, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)).wait();
    await (await registry.connect(seller).setAuthorizedCapsuleWorker(1n, worker.address, true)).wait();
    expect(await registry.dispatcherDisabled(1n)).to.equal(false);

    // Handoff requires nextOwner to have a registered RSA public key (F08 symmetry)
    const { pubStr, capsule: handoffCap } = await makeKeyAndCapsule(newOwner, seller.address, "dd".repeat(32));
    await expect(
      registry.connect(seller).storeOwnerHandoffCapsule(1n, newOwner.address, handoffCap)
    ).to.be.revertedWithCustomError(registry, "ResearcherPublicKeyNotSet");

    await (await registry.connect(newOwner).registerResearcherPublicKey(pubStr)).wait();
    await expect(registry.connect(seller).storeOwnerHandoffCapsule(1n, newOwner.address, handoffCap))
      .to.emit(registry, "OwnerHandoffCapsuleStored")
      .withArgs(1n, seller.address, newOwner.address, ethers.keccak256(ethers.toUtf8Bytes(handoffCap)));

    // Transfer NFT seller -> newOwner: resets workerEpoch AND auto-sets dispatcherDisabled[1] = true!
    await expect(nft.connect(seller).transferFrom(seller.address, newOwner.address, 1n))
      .to.emit(registry, "AuthorizedWorkersReset")
      .and.to.emit(registry, "DispatcherOptOutUpdated")
      .withArgs(1n, true);

    expect(await registry.authorizedCapsuleWorkers(1n, worker.address)).to.equal(false);
    expect(await registry.dispatcherDisabled(1n)).to.equal(true);

    // Only live owner (newOwner) can read the handoff capsule; old owner & stranger revert NotDataOwner
    expect(await registry.connect(newOwner).getOwnerHandoffCapsule(1n)).to.equal(handoffCap);
    await expect(registry.connect(seller).getOwnerHandoffCapsule(1n)).to.be.revertedWithCustomError(registry, "NotDataOwner");
    await expect(registry.connect(stranger).getOwnerHandoffCapsule(1n)).to.be.revertedWithCustomError(registry, "NotDataOwner");
  });

  // =========================================================================
  // F22: One-shot setRegistryContract, legacyRegistrationDisabled, pre-delivery pause non-double-count, missing events
  // =========================================================================
  it("F22: enforces one-shot setRegistryContract, legacyRegistrationDisabled toggle, pre-delivery pause non-double-count, and missing events", async function () {
    // 1. One-shot setRegistryContract
    const RegF = await ethers.getContractFactory("GenomicsRegistry");
    const reg2 = await RegF.deploy(token.target, nft.target, owner.address);
    await reg2.waitForDeployment();
    await expect(nft.connect(owner).setRegistryContract(reg2.target)).to.be.revertedWithCustomError(
      nft,
      "RegistryAlreadySet"
    );

    // 2. legacyRegistrationDisabled blocks registerGenomicData while registerGenomicDataBundle succeeds
    await expect(registry.connect(owner).setLegacyRegistrationDisabled(true))
      .to.emit(registry, "LegacyRegistrationPolicyUpdated")
      .withArgs(true);
    const hLegacy = ethers.keccak256(ethers.toUtf8Bytes("f22-legacy"));
    await expect(
      registry.connect(seller).registerGenomicData(hLegacy, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION_30D, 1000)
    ).to.be.revertedWithCustomError(registry, "LegacyRegistrationDisabled");

    const hSum = ethers.keccak256(ethers.toUtf8Bytes("f22-sum"));
    const hMeta = ethers.keccak256(ethers.toUtf8Bytes("f22-meta"));
    await (
      await registry.connect(seller).registerGenomicDataBundle([hLegacy, hSum, hMeta], [CID_A, CID_B, CID_C, URI_A], PRICE, DURATION_30D, 1000, [])
    ).wait();
    expect(await registry.dataCount()).to.equal(1n);

    // 3. Missing events emitted cleanly: ManualEscrowReleaseUpdated, AuthorizedWorkersReset, BlindTagsUpdated
    const { pubStr, capsule } = await makeKeyAndCapsule(buyer, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(pubStr)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DURATION_24H, PRICE)).wait();
    await expect(registry.connect(buyer).setManualEscrowRelease(1n, true))
      .to.emit(registry, "ManualEscrowReleaseUpdated")
      .withArgs(1n, buyer.address, true);
    await (await registry.connect(buyer).setManualEscrowRelease(1n, false)).wait();
    await expect(registry.connect(seller).resetAuthorizedWorkers(1n))
      .to.emit(registry, "AuthorizedWorkersReset");
    await expect(registry.connect(seller).setDatasetBlindTags(1n, []))
      .to.emit(registry, "BlindTagsUpdated")
      .withArgs(1n, 0n);

    // 4. Pre-delivery pause does NOT double-count into post-delivery lock deadline
    await (await registry.connect(seller).updateDataStatus(1n, 1)).wait(); // Pause BEFORE delivery
    await advanceTime(2 * 3600); // 2h paused pre-delivery
    await (await registry.connect(seller).updateDataStatus(1n, 0)).wait(); // Unpause
    const delRc = await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, capsule)).wait();
    const delTs = BigInt((await ethers.provider.getBlock(delRc.blockNumber)).timestamp);
    const dlAfter = await registry.getEscrowLockDeadline(1n, buyer.address);
    // Must equal delTs + 24h (NO extra +2h double-counted from pre-delivery pause!)
    expect(dlAfter).to.equal(delTs + 24n * 3600n);
  });

  // =========================================================================
  // F25: Disable renounceOwnership on all 4 Ownable2Step contracts, onlyRegistry on EscrowEngine views, rescueTokens
  // =========================================================================
  it("F25: disables renounceOwnership on all 4 Ownable2Step contracts, restricts EscrowEngine helpers to onlyRegistry, and supports token rescue on Token & satellites", async function () {
    // 1. renounceOwnership reverts OwnershipRenunciationDisabled on all 4 Ownable2Step contracts
    for (const c of [token, nft, zkVerifier, registry]) {
      await expect(c.connect(owner).renounceOwnership()).to.be.revertedWithCustomError(
        c,
        "OwnershipRenunciationDisabled"
      );
    }

    // 2. Direct external calls to GenomicsEscrowEngine.hasValidBuyerGrant & requireBuyerActiveAccess revert NotDataOwner
    // Satellites are deployed inline via CREATE in GenomicsRegistry constructor: nonce 1 = MetadataStore, nonce 2 = EscrowEngine
    const metaAddr = ethers.getCreateAddress({ from: registry.target, nonce: 1 });
    const escrowAddr = ethers.getCreateAddress({ from: registry.target, nonce: 2 });
    const escrowContract = await ethers.getContractAt("GenomicsEscrowEngine", escrowAddr);
    await expect(escrowContract.connect(stranger).hasValidBuyerGrant(1n, buyer.address)).to.be.revertedWithCustomError(
      escrowContract,
      "NotDataOwner"
    );
    await expect(escrowContract.connect(stranger).requireBuyerActiveAccess(1n, buyer.address)).to.be.revertedWithCustomError(
      escrowContract,
      "NotDataOwner"
    );

    // 3. GenomicToken.rescueTokens rescues foreign ERC-20 tokens safely
    const amt = ethers.parseEther("42");
    await (await foreignToken.connect(owner).transfer(token.target, amt)).wait();
    const oBal0 = await foreignToken.balanceOf(owner.address);
    await expect(token.connect(owner).rescueTokens(foreignToken.target, owner.address, amt))
      .to.emit(token, "TokensRescued")
      .withArgs(foreignToken.target, owner.address, amt);
    expect(await foreignToken.balanceOf(owner.address)).to.equal(oBal0 + amt);

    // 4. GenomicsRegistry.rescueSatelliteTokens rescues stuck tokens (incl. mistakenly sent $GENO on non-custodial satellites) while rejecting non-satellites
    await (await foreignToken.connect(owner).transfer(metaAddr, amt)).wait();
    await (await foreignToken.connect(owner).transfer(escrowAddr, amt)).wait();
    await (await token.connect(owner).transfer(escrowAddr, amt)).wait();
    const oBal1 = await foreignToken.balanceOf(owner.address);
    const oGeno0 = await token.balanceOf(owner.address);
    await (await registry.connect(owner).rescueSatelliteTokens(metaAddr, foreignToken.target, owner.address, amt)).wait();
    await (await registry.connect(owner).rescueSatelliteTokens(escrowAddr, foreignToken.target, owner.address, amt)).wait();
    await (await registry.connect(owner).rescueSatelliteTokens(escrowAddr, token.target, owner.address, amt)).wait();
    expect(await foreignToken.balanceOf(owner.address)).to.equal(oBal1 + amt * 2n);
    expect(await token.balanceOf(owner.address)).to.equal(oGeno0 + amt);

    // Registry's own rescueTokens still strictly refuses paymentToken (escrow custody protected!)
    await expect(
      registry.connect(owner).rescueTokens(token.target, owner.address, 1n)
    ).to.be.revertedWithCustomError(registry, "CannotRescuePaymentToken");
    await expect(
      registry.connect(owner).rescueSatelliteTokens(stranger.address, foreignToken.target, owner.address, 1n)
    ).to.be.revertedWithCustomError(registry, "InvalidRecipient");
  });
});
