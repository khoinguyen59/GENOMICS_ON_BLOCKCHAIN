import { expect } from "chai";
import hre from "hardhat";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { execFileSync } from "node:child_process";
import {
  encryptGenomicData,
  decryptGenomicData,
  packCiphertextPayload,
  encryptGenomicDataChunked,
  decryptGenomicDataChunked,
  importKeyFromHex,
  generateAsymmetricKeyPair,
  exportPublicKey,
  packageKeyCapsule,
  decryptKeyCapsule,
  exportSovereignKeyVault,
  importSovereignKeyVault,
  createWalletKeyBackup,
  restoreWalletKeyBackup,
  savePersistentKeyPair,
  loadPersistentKeyPair,
  saveOwnerCapsulePersistent,
  loadOwnerCapsulePersistent,
  saveBuyerCapsulePersistent,
  loadBuyerCapsulePersistent,
  getAllOwnerCapsulesPersistent,
  getAllBuyerCapsulesPersistent,
  clearVaultMemoryCache,
  computeDataHash,
} from "../crypto/client_crypto.js";
import {
  clearKuboLocalRefsCache,
  fetchFromKuboGateway,
  isNonLocalConfiguredChain,
  isLocalRawKuboGateway,
  isLocalRawKuboRpc,
} from "../ipfs/kubo_client.js";
import {
  clearLocalIpfsCache,
  retrieveFromIpfs,
  uploadEncryptedRawData,
  uploadEncryptedSummaryReport,
  uploadPhenopacketMetadata,
  uploadToPrivateGateway,
  setPinataJwt,
  setKuboRpcEndpoint,
  setKuboGatewayEndpoint,
} from "../ipfs/pinata_uploader.js";
import {
  buildPhenopacket,
  extractEncryptedPhenopacketHex,
  validatePhenopacketSchema,
  pseudonymizeSubjectId,
} from "../ipfs/phenopacket_builder.js";
import { parseVcfMetadata } from "../frontend/src/services/vcf/vcfParser.js";
import {
  asSafeString,
  asArray,
  asSafeNumber,
  extractPhenopacketBloodGroup,
  extractSafePhenopacketFields,
  resolveCatalogDisplayFields,
} from "../frontend/src/utils/phenopacketSafeParser.js";
import {
  decodeGenomicPayloadOnce,
  isBinaryGenomicPayload,
  lookupReusableRegistrationCommitment,
  computeRegistrationCommitKey,
  computePlaintextFingerprint,
  publishGenomicDataset,
} from "../frontend/src/services/datasetService.js";
import {
  base58Encode,
  base32Encode,
  computeIpfsCidV0,
  computeIpfsCidV1,
  MULTIHASH_SHA2_256,
  MULTIHASH_SHA2_512,
  MULTIHASH_BLAKE2B_256,
} from "../ipfs/multihash.js";
import {
  sanitizeGenomicMetadata,
  sanitizeMetadataTree,
  formatConfiguredChainText,
} from "../frontend/src/utils/asyncResilience.js";
import { en as enLocale, vi as viLocale } from "../frontend/src/i18n/translations.js";
import {
  runLocalGroth16Ceremony,
  generateAuthenticGroth16Proof,
  computeDonorWitnessCommitment,
} from "../scripts/demo/zk_ceremony_helper.mjs";
import { resolvePythonBin } from "../scripts/audit/python_bin_helper.mjs";

const CID_A = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
const CID_B = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx";
const CID_C = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ";
const URI_A = "ipfs://QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ";

describe("Remediation Regression Suite (Rounds 1..18, R18-01..R18-06 & FIX-70c..f)", function () {
  this.timeout(120000);

  let ethers;
  let owner, seller, buyer, buyer2, lab1, lab2, worker, stranger;
  let token, nft, registry, zkVerifier;
  const PRICE = 100n * 10n ** 18n;
  const DURATION = 30 * 24 * 3600;
  const DISPUTE_WINDOW = 24 * 3600;

  async function advanceTime(sec) {
    await ethers.provider.send("evm_increaseTime", [Number(sec)]);
    await ethers.provider.send("evm_mine", []);
  }

  async function makeRealCapsule(buyerSigner, sellerAddr, keyHex = "ab".repeat(32)) {
    const kp = await generateAsymmetricKeyPair(false);
    const pubJwk = await exportPublicKey(kp.publicKey);
    const capsule = await packageKeyCapsule(keyHex, pubJwk, buyerSigner.address, sellerAddr);
    return { kp, pubJwk, capsule };
  }

  beforeEach(async function () {
    ({ ethers } = await hre.network.create());
    [owner, seller, buyer, buyer2, lab1, lab2, worker, stranger] = await ethers.getSigners();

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

    await (await token.connect(owner).transfer(buyer.address, ethers.parseEther("5000"))).wait();
    await (await token.connect(owner).transfer(buyer2.address, ethers.parseEther("5000"))).wait();
    await (await token.connect(buyer).approve(registry.target, ethers.MaxUint256)).wait();
    await (await token.connect(buyer2).approve(registry.target, ethers.MaxUint256)).wait();
  });

  // =========================================================================
  // R18-01: Sovereign Governance (GenomicTimelock Ownable2Step + disableCapsuleDispatcher)
  // =========================================================================
  it("R18-01a: disableCapsuleDispatcher() zeroes global dispatcher on-chain & blocks global delivery while preserving owner/worker", async function () {
    const hash = ethers.keccak256(ethers.toUtf8Bytes("r18-01a-raw"));
    await (await registry.connect(seller).registerGenomicData(hash, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DISPUTE_WINDOW, PRICE)).wait();

    // F15: Fresh GenomicsRegistry defaults capsuleDispatcher to address(0) (fail-closed least-privilege)
    expect(await registry.capsuleDispatcher()).to.equal(ethers.ZeroAddress);
    await (await registry.connect(owner).setCapsuleDispatcher(owner.address)).wait();
    expect(await registry.capsuleDispatcher()).to.equal(owner.address);
    await expect(registry.connect(owner).setCapsuleDispatcher(ethers.ZeroAddress)).to.be.revertedWithCustomError(
      registry,
      "InvalidRecipient"
    );
    await expect(registry.connect(stranger).disableCapsuleDispatcher()).to.be.revertedWithCustomError(
      registry,
      "OwnableUnauthorizedAccount"
    );

    await expect(registry.connect(owner).disableCapsuleDispatcher())
      .to.emit(registry, "CapsuleDispatcherUpdated")
      .withArgs(owner.address, ethers.ZeroAddress);
    expect(await registry.capsuleDispatcher()).to.equal(ethers.ZeroAddress);

    const { pubJwk, capsule } = await makeRealCapsule(buyer, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(JSON.stringify(pubJwk))).wait();
    // Former global dispatcher (owner) can no longer deliver capsules
    await expect(
      registry.connect(owner).storeTransformedCapsule(1n, buyer.address, capsule)
    ).to.be.revertedWithCustomError(registry, "NotDataOwner");

    // Delegated worker authorized by dataset owner still works cleanly
    await (await registry.connect(seller).setAuthorizedCapsuleWorker(1n, worker.address, true)).wait();
    await (await registry.connect(worker).storeTransformedCapsule(1n, buyer.address, capsule)).wait();
    expect(await registry.connect(buyer).getTransformedCapsule(1n)).to.equal(capsule);

    // Owner can re-enable a non-zero global dispatcher later
    await (await registry.connect(owner).setCapsuleDispatcher(owner.address)).wait();
    expect(await registry.capsuleDispatcher()).to.equal(owner.address);
  });

  it("R18-01b: GenomicTimelock 4-contract Ownable2Step handoff (admin=0x0) enforces delayed sovereign governance", async function () {
    const minDelay = 3600n;
    const TimelockF = await ethers.getContractFactory("GenomicTimelock");
    const timelock = await TimelockF.deploy(minDelay, [owner.address], [owner.address], ethers.ZeroAddress);
    await timelock.waitForDeployment();

    // Verify self-administered (admin == 0x0 -> owner does NOT hold DEFAULT_ADMIN_ROLE)
    const adminRole = await timelock.DEFAULT_ADMIN_ROLE();
    expect(await timelock.hasRole(adminRole, owner.address)).to.equal(false);
    expect(await timelock.hasRole(adminRole, timelock.target)).to.equal(true);

    const targets = [token, nft, registry, zkVerifier];
    const acceptCalldata = token.interface.encodeFunctionData("acceptOwnership");
    const salt = ethers.id("r18-timelock-handoff-salt");

    for (const c of targets) {
      await (await c.connect(owner).transferOwnership(timelock.target)).wait();
      expect(await c.pendingOwner()).to.equal(timelock.target);
      await (await timelock.connect(owner).schedule(c.target, 0n, acceptCalldata, ethers.ZeroHash, salt, minDelay)).wait();
    }

    // Before minDelay elapses, execution MUST revert
    await expect(
      timelock.connect(owner).execute(registry.target, 0n, acceptCalldata, ethers.ZeroHash, salt)
    ).to.be.revertedWithCustomError(timelock, "TimelockUnexpectedOperationState");

    await advanceTime(Number(minDelay) + 5);

    for (const c of targets) {
      await (await timelock.connect(owner).execute(c.target, 0n, acceptCalldata, ethers.ZeroHash, salt)).wait();
      expect(await c.owner()).to.equal(timelock.target);
    }

    // EOA deployer can no longer directly call onlyOwner setters on any of the 4 contracts
    await expect(registry.connect(owner).setCommitRevealRequired(true)).to.be.revertedWithCustomError(
      registry,
      "OwnableUnauthorizedAccount"
    );
    await expect(token.connect(owner).setFaucetConfig(false, false, ethers.ZeroAddress)).to.be.revertedWithCustomError(
      token,
      "OwnableUnauthorizedAccount"
    );

    // Timelock scheduled proposal executes setCommitRevealRequired(true) cleanly
    const setCrData = registry.interface.encodeFunctionData("setCommitRevealRequired", [true]);
    const salt2 = ethers.id("r18-set-commit-reveal");
    await (await timelock.connect(owner).schedule(registry.target, 0n, setCrData, ethers.ZeroHash, salt2, minDelay)).wait();
    await advanceTime(Number(minDelay) + 5);
    await (await timelock.connect(owner).execute(registry.target, 0n, setCrData, ethers.ZeroHash, salt2)).wait();
    expect(await registry.commitRevealRequired()).to.equal(true);
  });

  // =========================================================================
  // R18-02: Escrow Manual Release Pre-Delivery, Pause-Blackout Symmetry & 30-Day Dispute Timeout
  // =========================================================================
  it("R18-02a: setManualEscrowRelease works pre-delivery, extends getEscrowLockDeadline by +7d, and PauseState extends deadline + 15m grace", async function () {
    const hash = ethers.keccak256(ethers.toUtf8Bytes("r18-02a-escrow"));
    await (await registry.connect(seller).registerGenomicData(hash, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION, 1000)).wait();
    const { pubJwk, capsule } = await makeRealCapsule(buyer, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(JSON.stringify(pubJwk))).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DISPUTE_WINDOW, PRICE)).wait();

    const dlBase = await registry.getEscrowLockDeadline(1n, buyer.address);
    // Toggle manual release BEFORE capsule delivery: pre-delivery refund deadline stays at base (buyer not trapped if seller ghosts!)
    await (await registry.connect(buyer).setManualEscrowRelease(1n, true)).wait();
    expect(await registry.manualEscrowRelease(1n, buyer.address)).to.equal(true);
    expect(await registry.getEscrowLockDeadline(1n, buyer.address)).to.equal(dlBase);

    // Deliver valid capsule -> post-delivery lock deadline reflects F06 24h post-delivery floor + 7d manual hold!
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, capsule)).wait();
    const dlManual = await registry.getEscrowLockDeadline(1n, buyer.address);
    expect(dlManual - dlBase).to.be.gte(7n * 24n * 3600n);
    expect(dlManual - dlBase).to.be.lte(7n * 24n * 3600n + 30n);

    // Pause for 2 hours -> unpause -> deadline shifts forward by >= 2 hours
    await (await registry.connect(seller).updateDataStatus(1n, 1)).wait(); // Paused
    // Cannot toggle manual release off while Paused (H-01B invariant)
    await expect(registry.connect(buyer).setManualEscrowRelease(1n, false)).to.be.revertedWithCustomError(
      registry,
      "DataNotActive"
    );
    await advanceTime(7200);
    await (await registry.connect(seller).updateDataStatus(1n, 0)).wait(); // Active
    const dlAfterPause = await registry.getEscrowLockDeadline(1n, buyer.address);
    expect(dlAfterPause).to.be.gte(dlManual + 7200n);

    // Seller cannot self-release after base 24h window because +7d manual hold + pause blackout remain active
    await advanceTime(DISPUTE_WINDOW + 3600);
    await expect(registry.connect(seller).releaseEscrow(1n, buyer.address)).to.be.revertedWithCustomError(
      registry,
      "DisputeWindowActive"
    );

    // Advance past extended deadline -> seller release succeeds cleanly
    await advanceTime(7 * 24 * 3600 + 7200);
    const balBefore = await token.balanceOf(seller.address);
    await (await registry.connect(seller).releaseEscrow(1n, buyer.address)).wait();
    expect(await token.balanceOf(seller.address)).to.equal(balBefore + PRICE);
  });

  it("R18-02b: claimDisputeTimeoutRefund blocks premature claim (< 30d) and settles 100% buyer refund after 30d arbitration timeout", async function () {
    const hash = ethers.keccak256(ethers.toUtf8Bytes("r18-02b-timeout"));
    await (await registry.connect(seller).registerGenomicData(hash, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DISPUTE_WINDOW, PRICE)).wait();

    const { pubJwk, capsule } = await makeRealCapsule(buyer, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(JSON.stringify(pubJwk))).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, capsule)).wait();
    await (await registry.connect(buyer).disputeCapsule(1n)).wait();

    // Before 30 days -> DisputeArbitrationActive
    await advanceTime(29 * 24 * 3600);
    await expect(registry.connect(buyer).claimDisputeTimeoutRefund(1n)).to.be.revertedWithCustomError(
      registry,
      "DisputeArbitrationActive"
    );

    // After 30 days -> unilateral 100% refund succeeds
    await advanceTime(2 * 24 * 3600);
    const balBefore = await token.balanceOf(buyer.address);
    await expect(registry.connect(buyer).claimDisputeTimeoutRefund(1n))
      .to.emit(registry, "EscrowRefunded")
      .withArgs(1n, buyer.address, PRICE);
    expect(await token.balanceOf(buyer.address)).to.equal(balBefore + PRICE);
    expect(await registry.hasActiveAccess(1n, buyer.address)).to.equal(false);
  });

  // =========================================================================
  // R18-03: Authentic Zero-Slack Groth16 V2 Ceremony, Dataset-Bound Lab Attestation & Multi-Lab Isolation
  // =========================================================================
  it("R18-03: authentic snarkjs V2 Groth16 proof + dataset-bound lab attestation + DowngradeNotAllowed + multi-lab slot isolation", async function () {
    const crs = await runLocalGroth16Ceremony(zkVerifier, owner);
    expect(crs.vkEpoch).to.be.gte(1);

    // Downgrade to legacy 1-input setupVerificationKey MUST revert DowngradeNotAllowed
    const dummyG1 = [1n, 2n];
    const dummyG2 = [
      [1n, 2n],
      [3n, 4n],
    ];
    await expect(
      zkVerifier.connect(owner).setupVerificationKey(dummyG1, dummyG2, dummyG2, dummyG2, dummyG1, dummyG1)
    ).to.be.revertedWithCustomError(zkVerifier, "DowngradeNotAllowed");

    // Register dataset owned by seller & link approved labs lab1 and lab2
    const rawDataHash = ethers.keccak256(ethers.toUtf8Bytes("r18-03-dataset-raw"));
    await (await registry.connect(seller).registerGenomicData(rawDataHash, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION, 1000)).wait();
    await (await zkVerifier.connect(owner).setApprovedLabAttestor(lab1.address, true)).wait();
    await (await zkVerifier.connect(owner).setApprovedLabAttestor(lab2.address, true)).wait();
    await (await zkVerifier.connect(owner).setRequireLabAttestation(true)).wait();

    // Create two lab-attested bounties for ALDH2_rs671 (lab1 and lab2)
    const traitId = ethers.id("ALDH2_rs671");
    const reward = ethers.parseEther("50");
    await (await token.connect(buyer).approve(zkVerifier.target, reward * 4n)).wait();
    await (await zkVerifier.connect(buyer).createAttestedZkBounty(traitId, "Lab1 Cohort", reward, 2, 86400, lab1.address)).wait();
    await (await zkVerifier.connect(buyer).createAttestedZkBounty(traitId, "Lab2 Cohort", reward, 2, 86400, lab2.address)).wait();

    // Unattested bounty creation MUST revert when requireLabAttestation == true
    await expect(
      zkVerifier.connect(buyer).createZkBounty(traitId, "Unattested", reward, 1, 86400)
    ).to.be.revertedWithCustomError(zkVerifier, "LabAttestationRequired");

    const chainId = Number((await ethers.provider.getNetwork()).chainId);
    const secret = "DONOR_R18_AUTHENTIC_WITNESS_V1";
    const commitment = computeDonorWitnessCommitment(seller.address, traitId, secret);

    // Proof #1 for Bounty #1 (dataset-bound lab1 attestation)
    const proof1 = await generateAuthenticGroth16Proof({
      donorAddress: seller.address,
      targetTraitId: traitId,
      variantCommitment: commitment,
      witnessSecret: secret,
      bountyId: 1,
      verifierAddress: zkVerifier.target,
      chainId,
      vkEpoch: crs.vkEpoch,
    });

    const latestBlock = await ethers.provider.getBlock("latest");
    const deadline = BigInt(latestBlock.timestamp) + 3600n;
    const abiCoder = ethers.AbiCoder.defaultAbiCoder();
    const dsDigest1 = ethers.keccak256(
      abiCoder.encode(
        ["string", "uint256", "address", "uint256", "bytes32", "address", "bytes32", "bytes32", "uint256"],
        ["GENOCHAIN_LAB_DATASET_ATTESTATION_V1", BigInt(chainId), zkVerifier.target, 1n, traitId, seller.address, commitment, rawDataHash, deadline]
      )
    );
    const sig1 = await lab1.signMessage(ethers.getBytes(dsDigest1));

    await (
      await zkVerifier
        .connect(seller)
        .claimDatasetAttestedZkBounty(1n, proof1.proof.a, proof1.proof.b, proof1.proof.c, commitment, rawDataHash, deadline, sig1)
    ).wait();

    expect(await registry.verifyDatasetBoundTrait(1n, traitId)).to.equal(true);
    expect(await registry.hasDonorClaimedZkBounty(1n, seller.address)).to.equal(true);

    // Proof #2 for Bounty #2 (dataset-bound lab2 attestation)
    const proof2 = await generateAuthenticGroth16Proof({
      donorAddress: seller.address,
      targetTraitId: traitId,
      variantCommitment: commitment,
      witnessSecret: secret,
      bountyId: 2,
      verifierAddress: zkVerifier.target,
      chainId,
      vkEpoch: crs.vkEpoch,
    });
    const dsDigest2 = ethers.keccak256(
      abiCoder.encode(
        ["string", "uint256", "address", "uint256", "bytes32", "address", "bytes32", "bytes32", "uint256"],
        ["GENOCHAIN_LAB_DATASET_ATTESTATION_V1", BigInt(chainId), zkVerifier.target, 2n, traitId, seller.address, commitment, rawDataHash, deadline]
      )
    );
    const sig2 = await lab2.signMessage(ethers.getBytes(dsDigest2));

    // Replaying proof1 on bounty 2 MUST fail with InvalidZkProof
    await expect(
      zkVerifier
        .connect(seller)
        .claimDatasetAttestedZkBounty(2n, proof1.proof.a, proof1.proof.b, proof1.proof.c, commitment, rawDataHash, deadline, sig2)
    ).to.be.revertedWithCustomError(zkVerifier, "InvalidZkProof");

    await (
      await zkVerifier
        .connect(seller)
        .claimDatasetAttestedZkBounty(2n, proof2.proof.a, proof2.proof.b, proof2.proof.c, commitment, rawDataHash, deadline, sig2)
    ).wait();

    // Multi-lab isolation: revoking lab1 leaves lab2's attestation valid; revoking BOTH invalidates!
    await (await zkVerifier.connect(owner).setApprovedLabAttestor(lab1.address, false)).wait();
    expect(await registry.verifyDatasetBoundTrait(1n, traitId)).to.equal(true);
    await (await zkVerifier.connect(owner).setApprovedLabAttestor(lab2.address, false)).wait();
    expect(await registry.verifyDatasetBoundTrait(1n, traitId)).to.equal(false);
  });

  // =========================================================================
  // R18-04: Faucet Voucher, TokenURI XSS, Dispatcher Opt-Out, NFT Transfer Worker Sync & 3-Arg Study Reuse
  // =========================================================================
  it("R18-04: EIP-191 faucet voucher anti-replay, GenomicNFT XSS URI guard, dispatcher opt-out, NFT transfer worker reset & 3-arg study reuse slippage", async function () {
    // 1. Voucher-gated faucet
    await (await token.connect(owner).setFaucetConfig(true, true, lab1.address)).wait();
    await expect(token.connect(stranger).faucet(stranger.address)).to.be.revertedWithCustomError(token, "FaucetVoucherRequired");

    const chainId = Number((await ethers.provider.getNetwork()).chainId);
    const blk = await ethers.provider.getBlock("latest");
    const deadline = BigInt(blk.timestamp) + 600n;
    const nonce = 987654321n;
    const voucherHash = ethers.keccak256(
      ethers.AbiCoder.defaultAbiCoder().encode(
        ["string", "uint256", "address", "address", "uint256", "uint256"],
        ["GENOCHAIN_FAUCET_VOUCHER_V1", BigInt(chainId), token.target, stranger.address, nonce, deadline]
      )
    );
    const voucherSig = await lab1.signMessage(ethers.getBytes(voucherHash));

    await (await token.connect(stranger).claimFaucetWithVoucher(stranger.address, nonce, deadline, voucherSig)).wait();
    expect(await token.balanceOf(stranger.address)).to.equal(ethers.parseEther("1000"));
    // Nonce replay blocked
    await expect(
      token.connect(stranger).claimFaucetWithVoucher(stranger.address, nonce, deadline, voucherSig)
    ).to.be.revertedWithCustomError(token, "FaucetVoucherUsed");

    // 2. GenomicNFT validateTokenUri blocks XSS schemes & control chars
    expect(await nft.validateTokenUri("javascript:alert(1)")).to.equal(false);
    expect(await nft.validateTokenUri("  DATA:text/html,<svg/onload=alert(1)>")).to.equal(false);
    expect(await nft.validateTokenUri("vbscript:msgbox(1)")).to.equal(false);
    expect(await nft.validateTokenUri("ipfs://valid\nnewline")).to.equal(false);
    expect(await nft.validateTokenUri("ipfs://" + "a".repeat(2045))).to.equal(false);
    expect(await nft.validateTokenUri(URI_A)).to.equal(true);

    // 3. Dispatcher opt-out + ERC-721 transfer atomically resets delegated worker in O(1)
    await (await registry.connect(owner).setCapsuleDispatcher(owner.address)).wait();
    const hash = ethers.keccak256(ethers.toUtf8Bytes("r18-04-optout-transfer"));
    await (await registry.connect(seller).registerGenomicData(hash, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION, 1000)).wait();
    await (await registry.connect(seller).setDispatcherOptOut(1n, true)).wait();
    await (await registry.connect(seller).setAuthorizedCapsuleWorker(1n, worker.address, true)).wait();
    expect(await registry.authorizedCapsuleWorkers(1n, worker.address)).to.equal(true);

    await (await registry.connect(buyer).grantAccess(1n, PRICE)).wait();
    const { pubJwk, capsule } = await makeRealCapsule(buyer, seller.address);
    await (await registry.connect(buyer).registerResearcherPublicKey(JSON.stringify(pubJwk))).wait();
    // Global dispatcher (owner) blocked due to opt-out
    await expect(
      registry.connect(owner).storeTransformedCapsule(1n, buyer.address, capsule)
    ).to.be.revertedWithCustomError(registry, "NotDataOwner");

    // 3-arg recordStudyReuse MEV slippage guard + replay block
    const studyId = ethers.id("GWAS_2026_FOLLOWON");
    const expectedFee = (PRICE * 500n) / 10000n;
    await expect(
      registry.connect(buyer)["recordStudyReuse(uint256,bytes32,uint256)"](1n, studyId, expectedFee - 1n)
    ).to.be.revertedWithCustomError(registry, "PriceExceedsMax");
    await (await registry.connect(buyer)["recordStudyReuse(uint256,bytes32,uint256)"](1n, studyId, expectedFee)).wait();
    await expect(
      registry.connect(buyer)["recordStudyReuse(uint256,bytes32,uint256)"](1n, studyId, expectedFee)
    ).to.be.revertedWithCustomError(registry, "StudyReuseAlreadyRecorded");

    // Transfer NFT seller -> buyer2 -> worker epoch advances in O(1), old worker revoked automatically
    const ep0 = await registry.workerEpoch(1n);
    await (await nft.connect(seller).transferFrom(seller.address, buyer2.address, 1n)).wait();
    expect(await registry.workerEpoch(1n)).to.equal(ep0 + 1n);
    expect(await registry.authorizedCapsuleWorkers(1n, worker.address)).to.equal(false);
  });

  // =========================================================================
  // R18-05: Crypto Core (GNC2 Streaming, Vault v2, XSS Sanitizer, Non-Pathological Phenopackets)
  // =========================================================================
  it("R18-05: GNC2 64KB chunked tamper detection, Vault v2 PBKDF2 export/import, fixed-point XSS sanitizer & INVARIANT-11 Phenopackets", async function () {
    // 1. GNC2 streaming round-trip + 1-bit tamper rejection
    const plain = new TextEncoder().encode("ACGT".repeat(40000)); // 160 KB (3 chunks)
    const enc = await encryptGenomicDataChunked(plain);
    expect(new TextDecoder().decode(enc.payload.slice(0, 4))).to.equal("GNC2");
    const dec = await decryptGenomicDataChunked(enc.payload, enc.keyHex);
    expect(Buffer.from(dec).equals(Buffer.from(plain))).to.equal(true);
    const tampered = new Uint8Array(enc.payload);
    tampered[tampered.length - 10] ^= 0x01;
    await expect(decryptGenomicDataChunked(tampered, enc.keyHex)).to.be.rejected;

    // 2. Fixed-point XSS sanitizer preserves VCF <DEL>/<INS> while stripping nested scripts & prototype pollution
    const dirty = 'MAF < 5% <DEL> <scr<script>ipt>alert(1)</script> java\tscript:evil() <img src=x onerror=alert(1)>';
    const clean = sanitizeGenomicMetadata(dirty);
    expect(clean).to.include("MAF < 5%");
    expect(clean).to.include("<DEL>");
    expect(clean.toLowerCase()).to.not.include("script");
    expect(clean.toLowerCase()).to.not.include("onerror");
    const safeObj = sanitizeMetadataTree(JSON.parse('{"__proto__":{"polluted":true},"gene":"ALDH2","note":"<svg onload=x>ok"}'));
    expect(({}).polluted).to.equal(undefined);
    expect(safeObj.gene).to.equal("ALDH2");
    expect(safeObj.note).to.equal("ok");

    // 3. Vault v2 PBKDF2 600k backup + wrong-passphrase rejection
    clearVaultMemoryCache();
    const kp = await generateAsymmetricKeyPair(true);
    const pubJwk = await exportPublicKey(kp.publicKey);
    const cap = await packageKeyCapsule("cd".repeat(32), pubJwk, buyer.address, seller.address);
    const backup = await exportSovereignKeyVault({
      signer: buyer,
      account: buyer.address,
      password: "GenoChain-Strong-Passphrase-2026!",
      extraBuyerCapsules: [{ rawCid: CID_A, capsule: cap }],
    });
    const parsed = JSON.parse(backup);
    expect(parsed.format).to.equal("GENOCHAIN-ENCRYPTED-KEY-VAULT-v2");
    expect(parsed.iterations).to.equal(600000);
    await expect(
      importSovereignKeyVault({ signer: buyer, account: buyer.address, backupData: backup, password: "Wrong-Passphrase-2026!" })
    ).to.be.rejected;
    const restored = await importSovereignKeyVault({
      signer: buyer,
      account: buyer.address,
      backupData: backup,
      password: "GenoChain-Strong-Passphrase-2026!",
    });
    expect(restored.restoredCount).to.be.gte(1);

    // 4. GA4GH Phenopacket v2 schema validation & INVARIANT-11 + FE-01 (zero PATHOGENIC / CAUSATIVE values, zero raw seed files in frontend/public/)
    expect(fs.existsSync("frontend/public/datasets")).to.equal(false);
    expect(fs.existsSync("frontend/public/samples")).to.equal(false);
    for (const dir of ["data/diverse_real_datasets"]) {
      const files = fs.readdirSync(dir).filter((f) => f.startsWith("GA4GH_Phenopacket_") && f.endsWith(".json"));
      expect(files.length).to.be.gte(3);
      for (const f of files) {
        const raw = fs.readFileSync(path.join(dir, f), "utf8");
        expect(/"(PATHOGENIC|LIKELY_PATHOGENIC|CAUSATIVE)"/.test(raw), `INVARIANT-11 breach in ${dir}/${f}`).to.equal(false);
        const validation = validatePhenopacketSchema(JSON.parse(raw));
        expect(validation.valid, `Invalid schema in ${dir}/${f}: ${validation.errors.join("; ")}`).to.equal(true);
      }
    }
  });

  // =========================================================================
  // FIX-70c [R18-03]: Private IPFS Gateway DoS, Anti-Sybil Upload, Concurrent Quota, Chunked Abort & Orphan-Pin GC
  // =========================================================================
  it("FIX-70c [R18-03]: Private IPFS Gateway blocks random-CID amplification, Sybil uploads, concurrent quota races, malformed/over-quota chunked streams, upload nonce saturation & orphan-pin TTL GC", async function () {
    this.timeout(30000);
    const pyDosSuite = `
import base64, hashlib, http.client, json, os, sys, tempfile, threading, time
from eth_account import Account
from eth_account.messages import encode_defunct

sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

CID_PUB = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"
CID_PRIV = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
CID_ORPHAN = "b" + base64.b32encode(bytes([0x01, 0x55, 0x12, 0x20]) + hashlib.sha256(b"fix70c_orphan_pin").digest()).decode("ascii").rstrip("=").lower()

def make_random_cidv1(i):
    d = hashlib.sha256(f"rand_cid_{i}".encode()).digest()
    return "b" + base64.b32encode(bytes([0x01, 0x55, 0x12, 0x20]) + d).decode("ascii").rstrip("=").lower()

DONOR = Account.create()
BUYER = Account.create()
SYBIL = Account.create()
CHAIN_ID = 84532
REG = "0x3333333333333333333333333333333333333333"

class DosReg:
    def __init__(self):
        self.calls = 0
        self.datasets = [
            {"dataId": 1, "currentOwner": DONOR.address, "rawCid": CID_PRIV, "summaryCid": "", "metadataCid": CID_PUB, "status": 0}
        ]
    def is_connected(self): return True
    def get_block_number(self): return 200
    def get_all_datasets(self):
        self.calls += 1
        return list(self.datasets)
    def get_genomic_data(self, d):
        for ds in self.datasets:
            if ds["dataId"] == int(d): return ds
        raise ValueError("DataNotFound")
    def has_active_access(self, d, a):
        return int(d) == 1 and a.lower() == BUYER.address.lower()
    def is_upload_eligible(self, a, min_wei, min_geno):
        return a.lower() == DONOR.address.lower()
    def get_status_updated_events(self, a, b):
        return []

class DosKubo:
    def __init__(self):
        self.upload_delay = 0.0
        self.seq = 0
        self.pins = {CID_ORPHAN: 1024}
        self.gc_runs = 0
    def health_check(self): return True
    def cat_cid(self, cid):
        return b'{"phenopacket":true}' if cid == CID_PUB else b"ENCRYPTED_GENOME_BYTES"
    def add_stream(self, stream, fn, cl, cid_version=1):
        data = stream.read(cl)
        if self.upload_delay > 0:
            time.sleep(self.upload_delay)
        self.seq += 1
        d = hashlib.sha256(f"dos_upload_{self.seq}".encode()).digest()
        cid = "b" + base64.b32encode(bytes([0x01, 0x55, 0x12, 0x20]) + d).decode("ascii").rstrip("=").lower()
        self.pins[cid] = len(data)
        return {"cid": cid, "size": len(data)}
    def unpin_cid(self, cid):
        return self.pins.pop(cid, None) is not None
    def run_gc(self):
        self.gc_runs += 1
        return True

with tempfile.TemporaryDirectory() as td:
    db_file = os.path.join(td, "fix70c.sqlite")
    now_box = [int(time.time())]
    reg = DosReg()
    kubo = DosKubo()
    SIWE_DOM = "gateway.genochain.example"
    UP_URI = f"https://{SIWE_DOM}/api/v0/upload"
    DL_URI = f"https://{SIWE_DOM}/ipfs/{CID_PRIV}"
    nonces = gw.NonceStore(db_path=db_file, max_entries=100, upload_max_entries=2)
    srv = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REG,
        registry_adapter=reg, kubo_adapter=kubo, nonce_store=nonces, state_db_path=db_file,
        max_upload_bytes_per_hour=100_000, max_global_upload_bytes_per_hour=500_000,
        max_total_pinned_bytes=5_000_000, upload_policy="onchain-eligible",
        min_forced_refresh_sec=5.0, expected_siwe_domain=SIWE_DOM,
    )
    # Seed an unanchored orphan pin directly into pending_uploads
    srv.gateway_upload_limiter.record_pending_upload(CID_ORPHAN, DONOR.address, 1024, uploaded_at=now_box[0])
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    port = srv.server_address[1]
    try:
        # 1. Public metadata serves 200 on first scan; 10 random CID probes must NOT cause RPC amplification!
        c0 = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        c0.request("GET", f"/ipfs/{CID_PUB}")
        r0 = c0.getresponse(); r0.read(); c0.close()
        assert r0.status == 200 and reg.calls == 1

        for idx in range(10):
            rc = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            rc.request("GET", f"/ipfs/{make_random_cidv1(idx)}")
            rr = rc.getresponse(); rr.read(); rc.close()
            assert rr.status == 401
        assert reg.calls <= 2, f"Random-CID RPC amplification! 10 probes triggered {reg.calls} scans"

        # 2. Anti-Sybil onchain-eligible upload policy: zero-balance throwaway SYBIL gets 403 with 0 NonceStore entries consumed!
        payload_small = b"A" * 1024
        sha_small = hashlib.sha256(payload_small).hexdigest()
        n_syb = "fix70csybilnonce00001"
        s_syb = Account.sign_message(encode_defunct(text=gw.build_siwe_upload_message(CHAIN_ID, REG, sha_small, SYBIL.address, now_box[0], n_syb, domain=SIWE_DOM, uri=UP_URI)), SYBIL.key).signature.hex()
        cs = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        cs.request("POST", "/api/v0/upload", body=payload_small, headers={
            "Content-Type": "application/octet-stream",
            "X-GenoChain-Address": SYBIL.address,
            "X-GenoChain-Timestamp": str(now_box[0]),
            "X-GenoChain-Nonce": n_syb,
            "X-GenoChain-Signature": s_syb,
            "X-GenoChain-Content-Sha256": sha_small,
            "X-GenoChain-Domain": SIWE_DOM,
            "X-GenoChain-Uri": UP_URI,
        })
        rs = cs.getresponse(); rs.read(); cs.close()
        assert rs.status == 403, f"Expected 403 for ineligible Sybil uploader, got {rs.status}"
        assert nonces.count() == 0, f"Ineligible upload consumed NonceStore: {nonces.count()}"

        # 3. Record 1 valid download nonce BEFORE testing upload concurrency & upload nonce saturation
        n_dl = "fix70cdownloadnonce01"
        s_dl = Account.sign_message(encode_defunct(text=gw.build_siwe_auth_message(CHAIN_ID, REG, 1, CID_PRIV, BUYER.address, now_box[0], n_dl, domain=SIWE_DOM, uri=DL_URI)), BUYER.key).signature.hex()
        cdl = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        cdl.request("GET", f"/ipfs/{CID_PRIV}", headers={
            "X-GenoChain-Data-Id": "1",
            "X-GenoChain-Address": BUYER.address,
            "X-GenoChain-Timestamp": str(now_box[0]),
            "X-GenoChain-Nonce": n_dl,
            "X-GenoChain-Signature": "0x" + s_dl if not s_dl.startswith("0x") else s_dl,
            "X-GenoChain-Domain": SIWE_DOM,
            "X-GenoChain-Uri": DL_URI,
        })
        rdl = cdl.getresponse(); rdl.read(); cdl.close()
        assert rdl.status == 200 and nonces.count("download") == 1

        # 4. Atomic quota reservation under 4 parallel single-EOA 60 KB uploads against 100 KB/hr cap -> strictly 1x 200 and 3x 429!
        payload_60k = b"B" * 60_000
        sha_60k = hashlib.sha256(payload_60k).hexdigest()
        kubo.upload_delay = 0.25
        results = []
        barrier = threading.Barrier(4)

        def do_parallel_upload(i):
            ni = f"fix70cparnonce00000{i}"
            si = Account.sign_message(encode_defunct(text=gw.build_siwe_upload_message(CHAIN_ID, REG, sha_60k, DONOR.address, now_box[0], ni, domain=SIWE_DOM, uri=UP_URI)), DONOR.key).signature.hex()
            barrier.wait()
            cp = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
            cp.request("POST", "/api/v0/upload", body=payload_60k, headers={
                "Content-Type": "application/octet-stream",
                "X-GenoChain-Address": DONOR.address,
                "X-GenoChain-Timestamp": str(now_box[0]),
                "X-GenoChain-Nonce": ni,
                "X-GenoChain-Signature": si,
                "X-GenoChain-Content-Sha256": sha_60k,
                "X-GenoChain-Domain": SIWE_DOM,
                "X-GenoChain-Uri": UP_URI,
            })
            rp = cp.getresponse(); rp.read(); cp.close()
            results.append(rp.status)

        threads = [threading.Thread(target=do_parallel_upload, args=(i,)) for i in range(4)]
        for t in threads: t.start()
        for t in threads: t.join()
        kubo.upload_delay = 0.0
        assert results.count(200) == 1 and results.count(429) == 3, f"Concurrent quota race! Got {results}"

        # 5. Chunked upload strict hex rejection (0x10 -> 400) AND incremental chunk quota abort (>40 KB remaining -> 429 BEFORE full spool)
        for bad_hex in (b"0x10", b"+10", b"1_0"):
            nb = f"fix70cbadhex00{bad_hex.decode().replace('+','p').replace('_','u')}0001"
            sb = Account.sign_message(encode_defunct(text=gw.build_siwe_upload_message(CHAIN_ID, REG, sha_small, DONOR.address, now_box[0], nb, domain=SIWE_DOM, uri=UP_URI)), DONOR.key).signature.hex()
            cb = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            cb.putrequest("POST", "/api/v0/upload")
            cb.putheader("Transfer-Encoding", "chunked")
            cb.putheader("X-GenoChain-Address", DONOR.address)
            cb.putheader("X-GenoChain-Timestamp", str(now_box[0]))
            cb.putheader("X-GenoChain-Nonce", nb)
            cb.putheader("X-GenoChain-Signature", sb)
            cb.putheader("X-GenoChain-Content-Sha256", sha_small)
            cb.putheader("X-GenoChain-Domain", SIWE_DOM)
            cb.putheader("X-GenoChain-Uri", UP_URI)
            cb.endheaders()
            cb.send(bad_hex + b"\\r\\n" + b"0" * 16 + b"\\r\\n0\\r\\n\\r\\n")
            rb = cb.getresponse(); rb.read(); cb.close()
            assert rb.status == 400, f"Malformed chunk hex {bad_hex!r} expected 400, got {rb.status}"

        # Remaining quota for DONOR is 40,000 B; declare a 50,000 B chunk -> must abort 429 BEFORE even sending the chunk body!
        ncq = "fix70cchunkquota00001"
        scq = Account.sign_message(encode_defunct(text=gw.build_siwe_upload_message(CHAIN_ID, REG, sha_60k, DONOR.address, now_box[0], ncq, domain=SIWE_DOM, uri=UP_URI)), DONOR.key).signature.hex()
        ccq = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        ccq.putrequest("POST", "/api/v0/upload")
        ccq.putheader("Transfer-Encoding", "chunked")
        ccq.putheader("X-GenoChain-Address", DONOR.address)
        ccq.putheader("X-GenoChain-Timestamp", str(now_box[0]))
        ccq.putheader("X-GenoChain-Nonce", ncq)
        ccq.putheader("X-GenoChain-Signature", scq)
        ccq.putheader("X-GenoChain-Content-Sha256", sha_60k)
        ccq.putheader("X-GenoChain-Domain", SIWE_DOM)
        ccq.putheader("X-GenoChain-Uri", UP_URI)
        ccq.endheaders()
        ccq.send(f"{50_000:x}\\r\\n".encode())
        rcq = ccq.getresponse(); rcq.read(); ccq.close()
        assert rcq.status == 429, f"Over-quota chunked upload expected immediate 429, got {rcq.status}"

        # 6. Upload NonceStore saturation (upload_max_entries=2): 2nd small upload succeeds (200), 3rd returns 429 WITHOUT evicting download nonce!
        for idx, exp_status in ((2, 200), (3, 429)):
            ns = f"fix70csatnonce00000{idx}"
            ss = Account.sign_message(encode_defunct(text=gw.build_siwe_upload_message(CHAIN_ID, REG, sha_small, DONOR.address, now_box[0], ns, domain=SIWE_DOM, uri=UP_URI)), DONOR.key).signature.hex()
            csat = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            csat.request("POST", "/api/v0/upload", body=payload_small, headers={
                "Content-Type": "application/octet-stream",
                "X-GenoChain-Address": DONOR.address,
                "X-GenoChain-Timestamp": str(now_box[0]),
                "X-GenoChain-Nonce": ns,
                "X-GenoChain-Signature": ss,
                "X-GenoChain-Content-Sha256": sha_small,
                "X-GenoChain-Domain": SIWE_DOM,
                "X-GenoChain-Uri": UP_URI,
            })
            rsat = csat.getresponse(); rsat.read(); csat.close()
            assert rsat.status == exp_status, f"Upload saturation step #{idx} expected {exp_status}, got {rsat.status}"
        assert nonces.count("download") == 1 and nonces.is_used(BUYER.address, n_dl, now_ts=now_box[0], namespace="download") is True

        # 7. Orphan-Pin TTL GC: advance clock past orphan_pin_ttl_sec (3600s) -> CID_ORPHAN unpinned & repo/gc run!
        rec = gw.GdprErasureReconciler(
            reg, kubo, start_block=195, db_path=db_file,
            orphan_pin_ttl_sec=3600, now_fn=lambda: now_box[0] + 4000,
        )
        res_orphan = rec.reconcile_once()
        assert CID_ORPHAN in res_orphan["orphanUnpinnedCids"], f"Orphan pin was NOT GC'd: {res_orphan}"
        assert res_orphan["gcRan"] is True and kubo.gc_runs >= 1
        rec.close()
    finally:
        srv.shutdown(); srv.server_close()
        srv.gateway_upload_limiter.close()
        nonces.close()

print("FIX70C_DOS_QUOTA_OK")
`;
    const out = execFileSync(resolvePythonBin(), ["-c", pyDosSuite], { encoding: "utf8" });
    expect(out).to.include("FIX70C_DOS_QUOTA_OK");
  });

  // =========================================================================
  // FIX-70d [R18-04 & R18-05]: Dispatcher Dynamic NFT Resolution, Bounded HEAD Health Server & Fail-Closed Private Gateway Client
  // =========================================================================
  it("FIX-70d [R18-04 & R18-05]: verifies capsule_dispatcher dynamic registry.genomicNFT() resolution & bounded HEAD-capable health server, strict Private Gateway fail-closed client (0 public CID leaks on 401/404/503/timeout), and no double .enc.enc", async function () {
    this.timeout(25000);
    const pyDispR18 = `
import http.client, sys, threading
sys.path.insert(0, "scripts/demo")
import capsule_dispatcher as cd

BAKED_REG = "0x1111111111111111111111111111111111111111"
BAKED_NFT = "0x2222222222222222222222222222222222222222"
LIVE_REG  = "0x3333333333333333333333333333333333333333"
LIVE_NFT  = "0x4444444444444444444444444444444444444444"

class LiveRegStub:
    class functions:
        @staticmethod
        def genomicNFT():
            class Call:
                def call(self): return LIVE_NFT
            return Call()

class BrokenRegStub:
    class functions:
        @staticmethod
        def genomicNFT():
            class Call:
                def call(self): raise RuntimeError("rpc down")
            return Call()

addrs = {"GenomicsRegistry": BAKED_REG, "GenomicNFT": BAKED_NFT}
assert cd.resolve_genomic_nft_address(LiveRegStub(), addrs, LIVE_REG) == LIVE_NFT
assert cd.resolve_genomic_nft_address(BrokenRegStub(), addrs, LIVE_REG) is None
assert cd.resolve_genomic_nft_address(BrokenRegStub(), addrs, BAKED_REG) == BAKED_NFT

lock = threading.Lock()
state = {"rpcConnected": True, "chainId": 84532, "lastBlock": 10}
srv, _ = cd.start_health_server("127.0.0.1", 0, state, lock, max_workers=16, socket_timeout_sec=5.0)
port = srv.server_address[1]
try:
    assert srv.daemon_threads is True and srv.allow_reuse_address is True and srv._max_workers == 16
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    c.request("HEAD", "/healthz")
    r1 = c.getresponse(); b1 = r1.read()
    assert r1.status == 200 and b1 == b"" and int(r1.getheader("Content-Length", "0")) > 0
    with lock:
        state["rpcConnected"] = False
    c.request("HEAD", "/healthz")
    r2 = c.getresponse(); b2 = r2.read()
    assert r2.status == 503 and b2 == b""
    c.request("HEAD", "/metrics")
    r3 = c.getresponse(); b3 = r3.read()
    assert r3.status == 200 and b3 == b""
    c.close()
finally:
    srv.shutdown(); srv.server_close()

print("FIX70D_DISP_OK")
`;
    const dispOut = execFileSync(resolvePythonBin(), ["-c", pyDispR18], { encoding: "utf8" });
    expect(dispOut).to.include("FIX70D_DISP_OK");

    const origFetch = globalThis.fetch;
    try {
      for (const scenario of ["unauth-401", "erased-404", "upstream-503", "network-timeout"]) {
        const calls = [];
        globalThis.fetch = async (url) => {
          calls.push(String(url));
          if (!String(url).startsWith("https://private.genochain.test/")) {
            throw new Error(`PUBLIC GATEWAY LEAK on ${scenario}: ${url}`);
          }
          if (scenario === "unauth-401") return new Response(JSON.stringify({ error: "Missing auth" }), { status: 401, headers: { "content-type": "application/json" } });
          if (scenario === "erased-404") return new Response(JSON.stringify({ error: "Not found" }), { status: 404, headers: { "content-type": "application/json" } });
          if (scenario === "upstream-503") return new Response(JSON.stringify({ error: "Service unavailable" }), { status: 503, headers: { "content-type": "application/json" } });
          throw new Error("ETIMEDOUT");
        };
        clearKuboLocalRefsCache();
        clearLocalIpfsCache();
        let caught = null;
        try {
          await retrieveFromIpfs(CID_A, "https://gateway.pinata.cloud/ipfs", {
            customGateway: "https://private.genochain.test",
            timeoutMs: 200,
          });
        } catch (err) {
          caught = err;
        }
        expect(caught, `Expected fail-closed throw on ${scenario}`).to.not.equal(null);
        expect(caught.privateGatewayFailClosed).to.equal(true);
        const publicCalls = calls.filter((u) => !u.startsWith("https://private.genochain.test/"));
        expect(publicCalls.length, `Public gateway leak on ${scenario}: ${publicCalls}`).to.equal(0);
      }

      const dsSrc = fs.readFileSync(path.resolve("frontend/src/services/datasetService.js"), "utf8");
      expect(dsSrc).to.not.include("_raw.enc");
      expect(dsSrc).to.not.include("_report.enc");
      const uploaderSrc = fs.readFileSync(path.resolve("ipfs/pinata_uploader.js"), "utf8");
      expect(uploaderSrc).to.include('.endsWith(".enc")');
    } finally {
      globalThis.fetch = origFetch;
      clearKuboLocalRefsCache();
      clearLocalIpfsCache();
    }
  });

  // =========================================================================
  // FIX-70e [R18-06 Polish]: wtns.fill(0), Atomic IPFS Settings, AdminPortal Timelock, CSP & CI Parity
  // =========================================================================
  it("FIX-70e [R18-06 Polish]: scrubs Groth16 witness bytes in finally, validates IPFS settings atomically, detects GenomicTimelock governance in AdminPortal, strips loopback CSP on non-local Vite builds, and syncs runbook/CI", async function () {
    const { generateGroth16ProofWithZkey } = await import("../crypto/zk/groth16_prover.js");
    let capturedWtnsSuccess = null;
    await generateGroth16ProofWithZkey({
      snarkjs: {
        groth16: {
          prove: async (_zkey, wtnsBuf) => {
            capturedWtnsSuccess = wtnsBuf;
            expect(wtnsBuf.some((b) => b !== 0)).to.equal(true);
            return {
              proof: { pi_a: ["1", "2"], pi_b: [["1", "2"], ["3", "4"]], pi_c: ["5", "6"] },
              publicSignals: ["1"],
            };
          },
        },
      },
      zkeySource: new Uint8Array([1]),
      donorAddress: seller.address,
      targetTraitId: ethers.id("ALDH2_rs671"),
      witnessSecret: "0x" + "12".repeat(32),
      bountyId: 1,
      verifierAddress: registry.target,
      chainId: 31337,
      vkEpoch: 1,
    });
    expect(capturedWtnsSuccess).to.not.equal(null);
    expect(capturedWtnsSuccess.every((b) => b === 0), "wtns buffer was NOT zeroed on success!").to.equal(true);

    let capturedWtnsErr = null;
    let proveFailed = false;
    try {
      await generateGroth16ProofWithZkey({
        snarkjs: {
          groth16: {
            prove: async (_zkey, wtnsBuf) => {
              capturedWtnsErr = wtnsBuf;
              throw new Error("simulated prover abort");
            },
          },
        },
        zkeySource: new Uint8Array([1]),
        donorAddress: seller.address,
        targetTraitId: ethers.id("ALDH2_rs671"),
        witnessSecret: "0x" + "34".repeat(32),
        bountyId: 1,
        verifierAddress: registry.target,
        chainId: 31337,
        vkEpoch: 1,
      });
    } catch {
      proveFailed = true;
    }
    expect(proveFailed).to.equal(true);
    expect(capturedWtnsErr.every((b) => b === 0), "wtns buffer was NOT zeroed on error!").to.equal(true);

    const web3Src = fs.readFileSync(path.resolve("frontend/src/context/Web3Context.jsx"), "utf8");
    const idxGwCheck = web3Src.indexOf('throw new Error("Invalid Kubo Gateway URL');
    const idxRpcSet = web3Src.indexOf("const normalizedRpc = setKuboRpcStorage(rpc)");
    expect(idxGwCheck).to.be.gt(0);
    expect(idxGwCheck).to.be.lt(idxRpcSet);

    const adminSrc = fs.readFileSync(path.resolve("frontend/src/features/admin/AdminPortal.jsx"), "utf8");
    expect(adminSrc).to.include("GenomicTimelockABI");
    expect(adminSrc).to.include("admin-timelock-mode-banner");
    expect(adminSrc).to.include('encodeFunctionData("schedule"');

    const idxHtml = fs.readFileSync(path.resolve("frontend/index.html"), "utf8");
    expect(idxHtml).to.not.include("fonts.googleapis.com");
    const viteSrc = fs.readFileSync(path.resolve("frontend/vite.config.js"), "utf8");
    expect(viteSrc).to.include("transformIndexHtml");
    expect(viteSrc).to.include("genochain-prod-csp-hardening");

    const runbook = fs.readFileSync(path.resolve("deploy/DEPLOYMENT_RUNBOOK.md"), "utf8");
    expect(runbook).to.not.include("deploy/secrets/dispatcher_seed_vault.json");
    expect(runbook).to.include("deploy/secrets/vault/dispatcher_seed_vault.json");
    const ciYml = fs.readFileSync(path.resolve(".github/workflows/ci.yml"), "utf8");
    const secYml = fs.readFileSync(path.resolve(".github/workflows/security_ci.yml"), "utf8");
    expect(ciYml).to.include("bash -n deploy/kubo-private-init.sh");
    expect(ciYml).to.include("npm run audit:slither");
    expect(ciYml).to.include("capsuleDispatcher disabled to 0x0000000000000000000000000000000000000000 on-chain");
    expect(secYml).to.include("bash -n deploy/kubo-private-init.sh");
    expect(secYml).to.include("npm run audit:slither");
  });

  // =========================================================================
  // FIX-70f [R18-Review]: First-Claimant Cooldown Bypass, Anchored Pinned Cap, HTTP Smuggling, RPC Backoff & Edge Guards
  // =========================================================================
  it("FIX-70f [R18-Review]: closes First-Claimant cooldown bypass & RPC fail-open, enforces anchored tracked_pins storage cap & FD cleanup, adds RPC failure backoff & non-blocking cached reads, rejects unsupported TE/duplicate CL, fixes null/empty upload filenames, live dispatcher chainId & AdminPortal Timelock validation/execute calldata", async function () {
    this.timeout(30000);
    const pyReviewSuite = `
import base64, hashlib, http.client, json, os, socket, sys, tempfile, threading, time
from eth_account import Account
from eth_account.messages import encode_defunct

sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

CID_V0 = "QmW2WQi7j6c7UgJTarActp7tDNikE4B2qXtFCfLPdsgaTQ"
mh_v0 = gw.extract_canonical_multihash(CID_V0)
digest = bytes.fromhex(mh_v0.split(":")[-1])
CID_V1_DAGPB = "b" + base64.b32encode(bytes([0x01, 0x70, 0x12, 0x20]) + digest).decode("ascii").rstrip("=").lower()
CID_META = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
CID_RAND = "b" + base64.b32encode(bytes([0x01, 0x55, 0x12, 0x20]) + hashlib.sha256(b"fix70f_probe").digest()).decode("ascii").rstrip("=").lower()

VICTIM = Account.create()
ATTACKER = Account.create()
CHAIN_ID = 84532
REG = "0x4444444444444444444444444444444444444444"

class CooldownAttackReg:
    def __init__(self):
        self.datasets = []
        self.fail_catalog = False
    def is_connected(self): return True
    def get_all_datasets(self):
        if self.fail_catalog:
            raise RuntimeError("RPC down")
        return list(self.datasets)
    def get_genomic_data(self, d):
        for ds in self.datasets:
            if ds["dataId"] == int(d): return ds
        raise ValueError("DataNotFound")
    def has_active_access(self, d, b): return False

class StubKubo:
    def health_check(self): return True
    def cat_cid(self, cid): return b"SECRET_VICTIM_GENOME"

SIWE_DOM1 = "gateway.genochain.example"
reg1 = CooldownAttackReg()
srv1 = gw.create_gateway_server(
    host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REG,
    registry_adapter=reg1, kubo_adapter=StubKubo(), min_forced_refresh_sec=5.0,
    expected_siwe_domain=SIWE_DOM1,
)
threading.Thread(target=srv1.serve_forever, daemon=True).start()
p1 = srv1.server_address[1]
try:
    for probe in (CID_META, CID_RAND):
        c = http.client.HTTPConnection("127.0.0.1", p1, timeout=5)
        c.request("GET", f"/ipfs/{probe}")
        r = c.getresponse(); r.read(); c.close()
    reg1.datasets.append({"dataId": 1, "currentOwner": VICTIM.address, "rawCid": CID_V0, "summaryCid": "", "metadataCid": CID_META, "status": 0})
    reg1.datasets.append({"dataId": 2, "currentOwner": ATTACKER.address, "rawCid": CID_V1_DAGPB, "summaryCid": "", "metadataCid": CID_META, "status": 0})
    now = int(time.time())
    nonce = "fix70fcooldownbypass1"
    uri1 = f"https://{SIWE_DOM1}/ipfs/{CID_V1_DAGPB}"
    msg = gw.build_siwe_auth_message(CHAIN_ID, REG, 2, CID_V1_DAGPB, ATTACKER.address, now, nonce, domain=SIWE_DOM1, uri=uri1)
    sig = Account.sign_message(encode_defunct(text=msg), ATTACKER.key).signature.hex()
    c = http.client.HTTPConnection("127.0.0.1", p1, timeout=5)
    c.request("GET", f"/ipfs/{CID_V1_DAGPB}", headers={
        "X-GenoChain-Data-Id": "2",
        "X-GenoChain-Address": ATTACKER.address,
        "X-GenoChain-Timestamp": str(now),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": "0x" + sig if not sig.startswith("0x") else sig,
        "X-GenoChain-Domain": SIWE_DOM1,
        "X-GenoChain-Uri": uri1,
    })
    r = c.getresponse(); body = r.read(); c.close()
    assert r.status == 403 and b"earlier dataset #1" in body, f"Cooldown bypass leaked! {r.status} {body}"

    reg1.fail_catalog = True
    srv1.gateway_catalog_index._first_registrant_by_mh.clear()
    srv1.gateway_catalog_index.invalidate()
    ok1b, code1b, _ = gw.authorize_cid_access(reg1, 2, CID_V1_DAGPB, ATTACKER.address, catalog_index=srv1.gateway_catalog_index)
    assert ok1b is False and code1b == 502, f"Catalog outage failed open: ok={ok1b}, code={code1b}"
finally:
    srv1.shutdown(); srv1.server_close()

class PinCapReg:
    def __init__(self):
        self.datasets = []
        self.events = []
    def is_connected(self): return True
    def get_block_number(self): return 100
    def get_all_datasets(self): return list(self.datasets)
    def get_genomic_data(self, d):
        for ds in self.datasets:
            if ds["dataId"] == int(d): return ds
        raise ValueError("DataNotFound")
    def get_status_updated_events(self, a, b): return list(self.events)

class PinCapKubo:
    def __init__(self):
        self.seq = 0
        self.pins = {}
    def health_check(self): return True
    def add_stream(self, stream, fn, cl, cid_version=1):
        data = stream.read(cl)
        self.seq += 1
        d = hashlib.sha256(f"fix70f_pin_{self.seq}".encode()).digest()
        c = "b" + base64.b32encode(bytes([0x01, 0x55, 0x12, 0x20]) + d).decode("ascii").rstrip("=").lower()
        self.pins[c] = len(data)
        return {"cid": c, "size": len(data)}
    def unpin_cid(self, cid):
        return self.pins.pop(cid, None) is not None
    def run_gc(self): return True

with tempfile.TemporaryDirectory() as td:
    db2 = os.path.join(td, "fix70f_pins.sqlite")
    reg2 = PinCapReg()
    kubo2 = PinCapKubo()
    LOCAL_CHAIN_ID = 31337
    srv2 = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=LOCAL_CHAIN_ID, registry_address=REG,
        registry_adapter=reg2, kubo_adapter=kubo2, state_db_path=db2,
        max_upload_bytes_per_hour=500_000, max_global_upload_bytes_per_hour=500_000,
        max_total_pinned_bytes=100_000, upload_policy="open-dev",
    )
    threading.Thread(target=srv2.serve_forever, daemon=True).start()
    p2 = srv2.server_address[1]
    dom2 = f"127.0.0.1:{p2}"
    uri2 = f"http://{dom2}/api/v0/upload"
    rec2 = gw.GdprErasureReconciler(reg2, kubo2, start_block=95, db_path=db2, orphan_pin_ttl_sec=3600)
    try:
        payload = b"P" * 80_000
        sha = hashlib.sha256(payload).hexdigest()
        now = int(time.time())
        n1 = "fix70fpincapnonce0001"
        s1 = Account.sign_message(encode_defunct(text=gw.build_siwe_upload_message(LOCAL_CHAIN_ID, REG, sha, ATTACKER.address, now, n1, domain=dom2, uri=uri2)), ATTACKER.key).signature.hex()
        c = http.client.HTTPConnection("127.0.0.1", p2, timeout=5)
        c.request("POST", "/api/v0/upload", body=payload, headers={
            "X-GenoChain-Address": ATTACKER.address, "X-GenoChain-Timestamp": str(now),
            "X-GenoChain-Nonce": n1, "X-GenoChain-Signature": s1, "X-GenoChain-Content-Sha256": sha,
            "X-GenoChain-Domain": dom2, "X-GenoChain-Uri": uri2,
        })
        r1 = c.getresponse(); j1 = json.loads(r1.read().decode()); c.close()
        assert r1.status == 200
        reg2.datasets.append({"dataId": 1, "currentOwner": ATTACKER.address, "rawCid": j1["cid"], "summaryCid": "", "metadataCid": "", "status": 0})
        rec2.reconcile_once()

        n2 = "fix70fpincapnonce0002"
        s2 = Account.sign_message(encode_defunct(text=gw.build_siwe_upload_message(LOCAL_CHAIN_ID, REG, sha, ATTACKER.address, now, n2, domain=dom2, uri=uri2)), ATTACKER.key).signature.hex()
        c = http.client.HTTPConnection("127.0.0.1", p2, timeout=5)
        c.request("POST", "/api/v0/upload", body=payload, headers={
            "X-GenoChain-Address": ATTACKER.address, "X-GenoChain-Timestamp": str(now),
            "X-GenoChain-Nonce": n2, "X-GenoChain-Signature": s2, "X-GenoChain-Content-Sha256": sha,
            "X-GenoChain-Domain": dom2, "X-GenoChain-Uri": uri2,
        })
        r2 = c.getresponse(); r2.read(); c.close()
        assert r2.status == 429, f"Anchored pinned cap bypassed! status={r2.status}"

        reg2.datasets[0]["status"] = 2
        reg2.events.append({"dataId": 1, "newStatus": 2, "blockNumber": 100})
        rec2.reconcile_once()
        n3 = "fix70fpincapnonce0003"
        s3 = Account.sign_message(encode_defunct(text=gw.build_siwe_upload_message(LOCAL_CHAIN_ID, REG, sha, ATTACKER.address, now, n3, domain=dom2, uri=uri2)), ATTACKER.key).signature.hex()
        c = http.client.HTTPConnection("127.0.0.1", p2, timeout=5)
        c.request("POST", "/api/v0/upload", body=payload, headers={
            "X-GenoChain-Address": ATTACKER.address, "X-GenoChain-Timestamp": str(now),
            "X-GenoChain-Nonce": n3, "X-GenoChain-Signature": s3, "X-GenoChain-Content-Sha256": sha,
            "X-GenoChain-Domain": dom2, "X-GenoChain-Uri": uri2,
        })
        r3 = c.getresponse(); r3.read(); c.close()
        assert r3.status == 200, f"Post-erasure upload expected 200, got {r3.status}"

        small = b"HELLO_GENO"
        small_sha = hashlib.sha256(small).hexdigest()
        n_te = "fix70fbadtenonce0001"
        s_te = Account.sign_message(encode_defunct(text=gw.build_siwe_upload_message(LOCAL_CHAIN_ID, REG, small_sha, ATTACKER.address, now, n_te, domain=dom2, uri=uri2)), ATTACKER.key).signature.hex()
        ct = http.client.HTTPConnection("127.0.0.1", p2, timeout=5)
        ct.putrequest("POST", "/api/v0/upload")
        ct.putheader("Transfer-Encoding", "gzip, chunked")
        ct.putheader("X-GenoChain-Address", ATTACKER.address)
        ct.putheader("X-GenoChain-Timestamp", str(now))
        ct.putheader("X-GenoChain-Nonce", n_te)
        ct.putheader("X-GenoChain-Signature", s_te)
        ct.putheader("X-GenoChain-Content-Sha256", small_sha)
        ct.putheader("X-GenoChain-Domain", dom2)
        ct.putheader("X-GenoChain-Uri", uri2)
        ct.endheaders()
        rt = ct.getresponse(); rt.read(); ct.close()
        assert rt.status == 501, f"Unsupported TE expected 501, got {rt.status}"

        n_cl = "fix70fdupclnonce0001"
        s_cl = Account.sign_message(encode_defunct(text=gw.build_siwe_upload_message(LOCAL_CHAIN_ID, REG, small_sha, ATTACKER.address, now, n_cl, domain=dom2, uri=uri2)), ATTACKER.key).signature.hex()
        raw_req = (
            f"POST /api/v0/upload HTTP/1.1\\r\\nHost: 127.0.0.1:{p2}\\r\\n"
            f"Content-Length: 10\\r\\nContent-Length: 10\\r\\n"
            f"X-GenoChain-Address: {ATTACKER.address}\\r\\nX-GenoChain-Timestamp: {now}\\r\\n"
            f"X-GenoChain-Nonce: {n_cl}\\r\\nX-GenoChain-Signature: {s_cl}\\r\\nX-GenoChain-Content-Sha256: {small_sha}\\r\\n"
            f"X-GenoChain-Domain: {dom2}\\r\\nX-GenoChain-Uri: {uri2}\\r\\n"
            f"Connection: close\\r\\n\\r\\nHELLO_GENO"
        ).encode()
        sk = socket.create_connection(("127.0.0.1", p2), timeout=5)
        sk.sendall(raw_req)
        resp_line = sk.recv(4096).splitlines()[0]
        sk.close()
        assert b" 400 " in resp_line, f"Duplicate CL expected 400, got {resp_line!r}"
    finally:
        rec2.close(); srv2.shutdown(); srv2.server_close()

class FailingReg:
    def __init__(self): self.calls = 0
    def get_all_datasets(self):
        self.calls += 1
        raise RuntimeError("RPC 503")

freg = FailingReg()
fidx = gw.PublicMetadataCatalogIndex(freg, refresh_ttl_sec=10.0, min_forced_refresh_sec=5.0)
for _ in range(10):
    fidx.is_public_active_metadata_cid(CID_META)
assert freg.calls == 1, f"RPC failure backoff broken: {freg.calls} calls"

class SlowRefreshReg:
    def __init__(self):
        self.calls = 0
        self.started = threading.Event()
        self.release = threading.Event()
    def get_all_datasets(self):
        self.calls += 1
        if self.calls == 2:
            self.started.set()
            self.release.wait(timeout=5.0)
        return [{"dataId": 1, "currentOwner": VICTIM.address, "rawCid": CID_V0, "summaryCid": "", "metadataCid": CID_META, "status": 0}]

sreg = SlowRefreshReg()
sidx = gw.PublicMetadataCatalogIndex(sreg, refresh_ttl_sec=1.0, min_forced_refresh_sec=0.5)
assert sidx.is_public_active_metadata_cid(CID_META) is True
sidx._last_refresh_mono = time.monotonic() - 1.5
t_bg = threading.Thread(target=lambda: sidx.is_public_active_metadata_cid(CID_RAND))
t_bg.start()
assert sreg.started.wait(timeout=2.0)
t0 = time.monotonic()
res_cached = sidx.is_public_active_metadata_cid(CID_META)
elapsed = time.monotonic() - t0
sreg.release.set()
t_bg.join()
assert res_cached is True and elapsed < 0.2, f"Cached reader blocked during slow refresh ({elapsed:.2f}s)"

print("FIX70F_REVIEW_PY_OK")
`;
    const pyOut = execFileSync(resolvePythonBin(), ["-c", pyReviewSuite], { encoding: "utf8" });
    expect(pyOut).to.include("FIX70F_REVIEW_PY_OK");

    const origFetch = globalThis.fetch;
    const seenFilenames = [];
    const expectedCid1234 = await computeIpfsCidV0(new Uint8Array([1, 2, 3, 4]));
    globalThis.fetch = async (_url, init) => {
      seenFilenames.push(init?.headers?.["X-GenoChain-Filename"]);
      return new Response(JSON.stringify({ cid: expectedCid1234, size: 4 }), {
        status: 200,
        headers: { "content-type": "application/json" },
      });
    };
    try {
      const upOpts = {
        customGateway: "https://private.genochain.test",
        signer: {
          getAddress: async () => seller.address,
          signMessage: async () => "0x" + "11".repeat(65),
        },
        chainId: 84532,
        registryAddress: registry.target,
      };
      await uploadEncryptedRawData(new Uint8Array([1, 2, 3, 4]), null, null, upOpts);
      await uploadEncryptedRawData(new Uint8Array([1, 2, 3, 4]), "", null, upOpts);
      await uploadEncryptedSummaryReport(new Uint8Array([1, 2, 3, 4]), undefined, null, upOpts);
      await uploadEncryptedRawData(new Uint8Array([1, 2, 3, 4]), "cohort_raw.enc", null, upOpts);
      expect(seenFilenames).to.deep.equal(["payload.enc", "payload.enc", "report.enc", "cohort_raw.enc"]);
    } finally {
      globalThis.fetch = origFetch;
    }

    const adminSrc = fs.readFileSync(path.resolve("frontend/src/features/admin/AdminPortal.jsx"), "utf8");
    expect(adminSrc).to.include('encodeFunctionData("execute"');
    expect(adminSrc).to.include("admin-timelock-copy-exec-btn");
    expect(adminSrc).to.include("trimmedDisp === ethers.ZeroAddress");
    expect(adminSrc).to.include("trimmedZk === ethers.ZeroAddress");
    const dispSrc = fs.readFileSync(path.resolve("scripts/demo/capsule_dispatcher.py"), "utf8");
    expect(dispSrc).to.include('"chainId": live_chain_id');
  });

  // =========================================================================
  // R18-06a: Multi-Agent Randomized Escrow State-Machine Invariant Fuzzer (60 ops)
  // =========================================================================
  it("R18-06a: 60-step multi-agent escrow invariant fuzzer enforces exact $GENO conservation, zero dust loss, and zero trapped funds", async function () {
    this.timeout(90000);
    const totalSupply = await token.totalSupply();
    const actors = [owner, seller, buyer, buyer2, lab1, lab2, worker, stranger];
    // Register 3 datasets owned by seller
    for (let d = 1; d <= 3; d++) {
      const h = ethers.keccak256(ethers.toUtf8Bytes(`fuzz-ds-${d}`));
      const royalty = BigInt(d * 1000); // 10%, 20%, 30%
      await (await registry.connect(seller).registerGenomicData(h, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION, royalty)).wait();
    }
    // Transfer dataset #2 NFT to lab1 so secondary royalty split is exercised too
    await (await nft.connect(seller).transferFrom(seller.address, lab1.address, 2n)).wait();
    await (await token.connect(owner).transfer(stranger.address, ethers.parseEther("5000"))).wait();
    await (await token.connect(stranger).approve(registry.target, ethers.MaxUint256)).wait();

    const buyers = [buyer, buyer2, stranger];
    const ownerFor = (d) => (d === 2 ? lab1 : seller);
    const capCache = new Map();
    for (const b of buyers) {
      const { pubJwk, capsule } = await makeRealCapsule(b, seller.address);
      await (await registry.connect(b).registerResearcherPublicKey(JSON.stringify(pubJwk))).wait();
      capCache.set(b.address, capsule);
    }

    async function assertSupplyConservation() {
      let sum = await token.balanceOf(registry.target);
      sum += await token.balanceOf(zkVerifier.target);
      for (const a of actors) {
        sum += await token.balanceOf(a.address);
      }
      expect(sum, "$GENO conservation violated!").to.equal(totalSupply);
    }

    // Deterministic PRNG (LCG) for reproducible 60-step multi-agent fuzzing
    let seed = 0x5eed1234n;
    const nextRand = (mod) => {
      seed = (seed * 1664525n + 1013904223n) & 0xffffffffn;
      return Number(seed % BigInt(mod));
    };

    const activePairs = new Set();
    let executedOps = 0;

    for (let step = 0; step < 60; step++) {
      const dId = nextRand(3) + 1;
      const b = buyers[nextRand(buyers.length)];
      const dsOwner = ownerFor(dId);
      const key = `${dId}:${b.address}`;
      const op = nextRand(9);

      try {
        if (op === 0) {
          await (await registry.connect(b).grantAccessWithEscrow(BigInt(dId), DISPUTE_WINDOW, PRICE)).wait();
          activePairs.add(key);
        } else if (op === 1) {
          await (await registry.connect(dsOwner).storeTransformedCapsule(BigInt(dId), b.address, capCache.get(b.address))).wait();
        } else if (op === 2) {
          await (await registry.connect(b).setManualEscrowRelease(BigInt(dId), nextRand(2) === 0)).wait();
        } else if (op === 3) {
          await (await registry.connect(dsOwner).updateDataStatus(BigInt(dId), nextRand(2))).wait(); // Active/Paused
        } else if (op === 4) {
          await (await registry.connect(b).confirmCapsuleAndReleaseEscrow(BigInt(dId))).wait();
        } else if (op === 5) {
          await (await registry.connect(b).disputeCapsule(BigInt(dId))).wait();
        } else if (op === 6) {
          await (await registry.connect(owner).resolveEscrowDispute(BigInt(dId), b.address, nextRand(2) === 0)).wait();
        } else if (op === 7) {
          await (await registry.connect(b).claimEscrowRefund(BigInt(dId))).wait();
        } else {
          await advanceTime(3600 * (nextRand(12) + 1));
        }
        executedOps++;
      } catch {
        // Expected reverts on invalid state transitions; state MUST remain consistent
      }
      await assertSupplyConservation();
    }
    expect(executedOps).to.be.gte(15);

    // Ensure every open escrow can cleanly settle to zero locked balance (no trapped funds)
    for (let d = 1; d <= 3; d++) {
      const ds = await registry.getGenomicData(BigInt(d));
      if (Number(ds.status) === 1) {
        await (await registry.connect(ownerFor(d)).updateDataStatus(BigInt(d), 0)).wait();
      }
    }
    await advanceTime(35 * 24 * 3600);
    for (const pair of activePairs) {
      const [dStr, bAddr] = pair.split(":");
      const dId = BigInt(dStr);
      const bSigner = buyers.find((x) => x.address === bAddr);
      const dep = await registry.escrowDeposits(dId, bAddr);
      if (dep.amount > 0n && !dep.released && !dep.refunded) {
        const isDisp = await registry.escrowDisputed(dId, bAddr);
        if (isDisp) {
          await (await registry.connect(bSigner).claimDisputeTimeoutRefund(dId)).wait();
        } else if (dep.capsuleDelivered) {
          await (await registry.connect(ownerFor(Number(dId))).releaseEscrow(dId, bAddr)).wait();
        } else {
          await (await registry.connect(bSigner).claimEscrowRefund(dId)).wait();
        }
      }
    }
    expect(await token.balanceOf(registry.target), "Trapped funds remained in registry escrow!").to.equal(0n);
    await assertSupplyConservation();
  });

  // =========================================================================
  // R18-06b: Pause-Pulsing Anti-Griefing & Post-Release Multi-Device RSA Key Rotation
  // =========================================================================
  it("R18-06b: enforces 15m anti-pause-pulsing cutoff, permits fair settlement while Paused/Revoked, and preserves expiresAt on post-release RSA capsule rotation", async function () {
    const hash = ethers.keccak256(ethers.toUtf8Bytes("r18-06b-pause-rotation"));
    await (await registry.connect(seller).registerGenomicData(hash, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION, 1000)).wait();
    await (await registry.connect(buyer).grantAccessWithEscrow(1n, DISPUTE_WINDOW, PRICE)).wait();

    const { pubJwk: pubJwk1, capsule: cap1 } = await makeRealCapsule(buyer, seller.address, "11".repeat(32));
    await (await registry.connect(buyer).registerResearcherPublicKey(JSON.stringify(pubJwk1))).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, cap1)).wait();

    // Wave 9 stronger invariant (REPAUSE_COOLDOWN = 15m while activeEscrowCount > 0):
    // Rapid re-pause < 15m after unpause REVERTS PauseCooldownActive(), guaranteeing full 15m uninterrupted grace;
    // pauses spaced >= 15m apart still succeed and buyer cannot abuse refund mid-window.
    for (let i = 0; i < 3; i++) {
      if (i > 0) {
        await expect(registry.connect(seller).updateDataStatus(1n, 1)).to.be.revertedWithCustomError(
          registry,
          "PauseCooldownActive"
        );
        await advanceTime(15 * 60 + 1);
      }
      await (await registry.connect(seller).updateDataStatus(1n, 1)).wait();
      await advanceTime(300);
      await expect(registry.connect(buyer).claimEscrowRefund(1n)).to.be.revertedWithCustomError(
        registry,
        "CapsuleAlreadyDelivered"
      );
      await (await registry.connect(seller).updateDataStatus(1n, 0)).wait();
    }

    // After 15m cooldown elapses, seller pauses -> buyer can still honestly confirm & release escrow
    await advanceTime(15 * 60 + 1);
    await (await registry.connect(seller).updateDataStatus(1n, 1)).wait();
    const balBefore = await token.balanceOf(seller.address);
    await (await registry.connect(buyer).confirmCapsuleAndReleaseEscrow(1n)).wait();
    expect(await token.balanceOf(seller.address)).to.equal(balBefore + PRICE);

    // Unpause dataset & verify post-release RSA key rotation:
    // (a) Without rotating buyer's on-chain public key, re-delivery reverts CapsuleAlreadyDelivered;
    // (b) After buyer registers a new RSA public key, re-delivery succeeds WITHOUT resetting expiresAt!
    await (await registry.connect(seller).updateDataStatus(1n, 0)).wait();
    const grantBefore = await registry.accessGrants(1n, buyer.address);
    await advanceTime(3600);
    const { pubJwk: pubJwk2, capsule: cap2 } = await makeRealCapsule(buyer, seller.address, "22".repeat(32));
    await expect(
      registry.connect(seller).storeTransformedCapsule(1n, buyer.address, cap2)
    ).to.be.revertedWithCustomError(registry, "CapsuleAlreadyDelivered");
    await (await registry.connect(buyer).registerResearcherPublicKey(JSON.stringify(pubJwk2))).wait();
    await (await registry.connect(seller).storeTransformedCapsule(1n, buyer.address, cap2)).wait();
    const grantAfter = await registry.accessGrants(1n, buyer.address);
    expect(grantAfter.expiresAt).to.equal(grantBefore.expiresAt);
    expect(await registry.connect(buyer).getTransformedCapsule(1n)).to.equal(cap2);
  });

  // =========================================================================
  // R18-06c: SWAR 32-Byte validateCapsule Edge Cases & Full CIDv0/CIDv1 Matrix
  // =========================================================================
  it("R18-06c: SWAR validateCapsule rejects escapes/duplicates/oversize/trailing garbage while accepting 8KB capsules, and validateCid verifies CIDv0 + CIDv1 (raw/dag-pb/dag-cbor x SHA2-256/BLAKE2b-256/SHA2-512)", async function () {
    const validHex512 = "ab".repeat(256);
    const validCap = JSON.stringify({ version: "GENO-ASYM-RSA-OAEP-v2", keyCipher: validHex512 });
    expect(await nft.validateCapsule(validCap)).to.equal(true);

    // Reject unicode escape, duplicate keyCipher, trailing garbage, odd-length hex, all-zero hex, >8KB
    expect(await nft.validateCapsule(`{"key\\u0043ipher":"${validHex512}"}`)).to.equal(false);
    expect(await nft.validateCapsule(`{"keyCipher":"${validHex512}","keyCipher":"${validHex512}"}`)).to.equal(false);
    expect(await nft.validateCapsule(`${validCap} trailing`)).to.equal(false);
    expect(await nft.validateCapsule(`{"keyCipher":"${"a".repeat(513)}"}`)).to.equal(false);
    expect(await nft.validateCapsule(`{"keyCipher":"${"0".repeat(512)}"}`)).to.equal(false);
    expect(await nft.validateCapsule(`{"keyCipher":"${"ab".repeat(256)}","pad":"${"x".repeat(8200)}"}`)).to.equal(false);

    // Valid ~7.8 KB capsule MUST pass SWAR validation within reasonable gas
    const largeCap = JSON.stringify({ version: "GENO-ASYM-RSA-OAEP-v2", pad: "z".repeat(7100), keyCipher: validHex512 });
    expect(largeCap.length).to.be.gt(7500);
    expect(largeCap.length).to.be.lte(8192);
    expect(await nft.validateCapsule(largeCap)).to.equal(true);
    const largeGas = await nft.validateCapsule.estimateGas(largeCap);
    expect(largeGas).to.be.lt(500000n);

    // Full CIDv0 & CIDv1 multihash parity matrix against GenomicNFT.validateCid
    const sampleBytes = new TextEncoder().encode("GENOCHAIN_CID_MATRIX_PAYLOAD_V2");
    const cidV0 = await computeIpfsCidV0(sampleBytes);
    expect(await nft.validateCid(cidV0)).to.equal(true);

    const codecs = [0x55, 0x70, 0x71]; // raw, dag-pb, dag-cbor
    const mhCodes = [MULTIHASH_SHA2_256, MULTIHASH_BLAKE2B_256, MULTIHASH_SHA2_512];
    for (const codec of codecs) {
      for (const mhCode of mhCodes) {
        const cidV1 = await computeIpfsCidV1(sampleBytes, { codec, mhCode });
        expect(await nft.validateCid(cidV1), `validateCid rejected valid CIDv1 codec=0x${codec.toString(16)} mh=0x${mhCode.toString(16)}: ${cidV1}`).to.equal(true);
      }
    }
    // Reject invalid CIDv1 (unsupported codec 0x99, invalid base32 char '0', truncated)
    expect(await nft.validateCid("bafkrei0000000000000000000000000000000000000000000000000000")).to.equal(false);
    expect(await nft.validateCid("bafkreishort")).to.equal(false);
  });

  // =========================================================================
  // R18-06d: Commit-Reveal Same-Block Guard, Sender Isolation & Bundle Registration
  // =========================================================================
  it("R18-06d: commitGenomicData enforces CommitmentTooNew, cross-sender salt isolation, and atomic revealAndRegisterGenomicDataBundle", async function () {
    await (await registry.connect(owner).setCommitRevealRequired(true)).wait();
    const rawHash = ethers.keccak256(ethers.toUtf8Bytes("r18-06d-raw"));
    const sumHash = ethers.keccak256(ethers.toUtf8Bytes("r18-06d-sum"));
    const metaHash = ethers.keccak256(ethers.toUtf8Bytes("r18-06d-meta"));
    const salt = ethers.keccak256(ethers.toUtf8Bytes("r18-06d-salt"));
    const tag1 = ethers.keccak256(ethers.AbiCoder.defaultAbiCoder().encode(["string", "string", "string", "bytes32"], ["GENOCHAIN_BLIND_TAG_V1", "gene", "ALDH2", salt]));

    // Direct registration blocked when commit-reveal is required
    await expect(
      registry.connect(seller).registerGenomicData(rawHash, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION, 1000)
    ).to.be.revertedWithCustomError(registry, "CommitmentNotFound");

    const commitment = ethers.solidityPackedKeccak256(["bytes32", "bytes32", "address"], [rawHash, salt, seller.address]);
    await (await registry.connect(seller).commitGenomicData(commitment)).wait();

    // Front-runner (stranger) trying to reveal seller's commitment MUST fail CommitmentNotFound
    await expect(
      registry
        .connect(stranger)
        .revealAndRegisterGenomicDataBundle([rawHash, sumHash, metaHash], salt, [CID_A, CID_B, CID_C, URI_A], PRICE, DURATION, 1000, [tag1])
    ).to.be.revertedWithCustomError(registry, "CommitmentNotFound");

    // Next-block reveal succeeds atomically with 3-artifact hashes & blind tags
    await (
      await registry
        .connect(seller)
        .revealAndRegisterGenomicDataBundle([rawHash, sumHash, metaHash], salt, [CID_A, CID_B, CID_C, URI_A], PRICE, DURATION, 1000, [tag1])
    ).wait();
    expect(await registry.dataCount()).to.equal(1n);
    const anchored = await registry.getArtifactHashes(1n);
    expect(anchored.rawDataHash).to.equal(rawHash);
    expect(anchored.summaryDataHash).to.equal(sumHash);
    expect(anchored.metadataHash).to.equal(metaHash);
    expect(await registry.matchesBlindTag(1n, tag1)).to.equal(true);
  });

  // =========================================================================
  // R18-06e: Groth16 VK Epoch Rotation (1 -> 2), Fail-Closed Missing vkPath & Clean Phenopacket Deduplication
  // =========================================================================
  it("R18-06e: rotates Groth16 vkEpoch cleanly (1 -> 2), fails closed on explicit missing vkPath, and deduplicates HANCESTRO in buildPhenopacket", async function () {
    const crs1 = await runLocalGroth16Ceremony(zkVerifier, owner);
    expect(crs1.vkEpoch).to.equal(1);
    const crs2 = await runLocalGroth16Ceremony(zkVerifier, owner);
    expect(crs2.vkEpoch).to.equal(2);

    const chainId = Number((await ethers.provider.getNetwork()).chainId);
    const traitId = ethers.id("ACTN3_rs1815739");
    const secret = "DONOR_EPOCH2_WITNESS_SECRET";
    const commitment = computeDonorWitnessCommitment(seller.address, traitId, secret);

    // Explicit non-existent vkPath MUST fail closed (never silently skip verification!)
    await expect(
      generateAuthenticGroth16Proof({
        donorAddress: seller.address,
        targetTraitId: traitId,
        variantCommitment: commitment,
        witnessSecret: secret,
        bountyId: 1,
        verifierAddress: zkVerifier.target,
        chainId,
        vkEpoch: 2,
        vkPath: path.resolve("frontend/public/zk/nonexistent_vk_file.json"),
      })
    ).to.be.rejectedWith(/Missing Groth16 verification key/);

    // Epoch-2 proof verifies cleanly on-chain while epoch-1 proof is rejected (legacy unattested mode for epoch isolation check)
    await (await zkVerifier.connect(owner).setRequireLabAttestation(false)).wait();
    await (await token.connect(buyer).approve(zkVerifier.target, ethers.parseEther("200"))).wait();
    await (await zkVerifier.connect(buyer).createZkBounty(traitId, "Epoch2 Cohort", ethers.parseEther("50"), 2, 86400)).wait();

    const proofEp1 = await generateAuthenticGroth16Proof({
      donorAddress: seller.address,
      targetTraitId: traitId,
      variantCommitment: commitment,
      witnessSecret: secret,
      bountyId: 1,
      verifierAddress: zkVerifier.target,
      chainId,
      vkEpoch: 1,
    });
    await expect(
      zkVerifier.connect(seller).claimZkBounty(1n, proofEp1.proof, commitment)
    ).to.be.revertedWithCustomError(zkVerifier, "InvalidZkProof");

    const proofEp2 = await generateAuthenticGroth16Proof({
      donorAddress: seller.address,
      targetTraitId: traitId,
      variantCommitment: commitment,
      witnessSecret: secret,
      bountyId: 1,
      verifierAddress: zkVerifier.target,
      chainId,
      vkEpoch: 2,
    });
    await (await zkVerifier.connect(seller).claimZkBounty(1n, proofEp2.proof, commitment)).wait();
    expect(await zkVerifier.hasVerifiedTraitVariant(traitId, commitment, seller.address)).to.equal(true);

    // buildPhenopacket deduplicates HANCESTRO:0755 (Vietnamese Kinh KHV, UNC-03) and maps SO: out of phenotypicFeatures (PRIV-05)
    const pp = buildPhenopacket({
      subjectId: "ANON_DEDUP_TEST_01",
      disease: "Benign ALDH2 Polymorphism",
      ancestry: "Vietnamese Kinh (KHV)",
      phenotypes: [
        { id: "SO:0001583", label: "missense_variant" },
        { id: "HANCESTRO:0755", label: "Vietnamese Kinh (KHV)" },
      ],
      variants: [{ gene: "ALDH2", rsId: "rs671", chrom: "chr12", pos: 111803962, zygosity: "0/1 Heterozygous" }],
    });
    const hancestroCount = pp.phenotypicFeatures.filter((f) => f.type?.id === "HANCESTRO:0755").length;
    expect(hancestroCount).to.equal(1);
    expect(pp.phenotypicFeatures.some((f) => String(f.type?.id || "").startsWith("SO:"))).to.equal(false);
    expect(pp.diseases).to.deep.equal([]);
    expect(pp.interpretations).to.deep.equal([]);
    expect(validatePhenopacketSchema(pp).valid).to.equal(true);
  });

  // =========================================================================
  // R18-06f: Private IPFS Gateway Owner-Scoped Shared-CID GDPR Art. 17 Erasure & Anti-Squatting
  // =========================================================================
  it("R18-06f: Private IPFS Gateway preserves same-owner shared CIDs until all owner datasets are Revoked, while blocking third-party CID squatters from vetoing GDPR erasure", async function () {
    this.timeout(25000);
    const pyGdprRef = `
import os, sys, tempfile
sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

CID_SHARED = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
CID_SQUATTED = "QmW2WQi7j6c7UgJTarActp7tDNikE4B2qXtFCfLPdsgaTQ"
CID_META_1 = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
CID_META_2 = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"
OWNER_A = "0x1111111111111111111111111111111111111111"
SQUATTER = "0x2222222222222222222222222222222222222222"

class RefReg:
    def __init__(self):
        self.datasets = [
            # Same-owner shared rawCid across datasets #1 and #2
            {"dataId": 1, "currentOwner": OWNER_A, "rawCid": CID_SHARED, "summaryCid": "", "metadataCid": CID_META_1, "status": 2},
            {"dataId": 2, "currentOwner": OWNER_A, "rawCid": CID_SHARED, "summaryCid": "", "metadataCid": CID_META_2, "status": 0},
            # Victim dataset #3 revoked while third-party SQUATTER dataset #4 squats on CID_SQUATTED
            {"dataId": 3, "currentOwner": OWNER_A, "rawCid": CID_SQUATTED, "summaryCid": "", "metadataCid": "", "status": 2},
            {"dataId": 4, "currentOwner": SQUATTER, "rawCid": CID_SQUATTED, "summaryCid": "", "metadataCid": "", "status": 0},
        ]
        self.events = [
            {"dataId": 1, "newStatus": 2, "blockNumber": 10},
            {"dataId": 3, "newStatus": 2, "blockNumber": 11},
        ]
    def is_connected(self): return True
    def get_block_number(self): return 12
    def get_all_datasets(self): return list(self.datasets)
    def get_genomic_data(self, d):
        for ds in self.datasets:
            if ds["dataId"] == int(d): return ds
        raise ValueError("DataNotFound")
    def get_status_updated_events(self, a, b): return list(self.events)

class RefKubo:
    def __init__(self):
        self.pins = {CID_SHARED: 100, CID_SQUATTED: 100, CID_META_1: 50, CID_META_2: 50}
        self.unpinned = []
        self.gc_runs = 0
    def health_check(self): return True
    def unpin_cid(self, cid):
        self.unpinned.append(cid)
        return self.pins.pop(cid, None) is not None
    def run_gc(self):
        self.gc_runs += 1
        return True

with tempfile.TemporaryDirectory() as td:
    db = os.path.join(td, "refcount.sqlite")
    reg = RefReg()
    kubo = RefKubo()
    rec = gw.GdprErasureReconciler(reg, kubo, start_block=5, db_path=db)
    try:
        r1 = rec.reconcile_once()
        # 1. Same owner still has active dataset #2 -> CID_SHARED MUST stay pinned (skippedSharedCids)!
        assert CID_SHARED in kubo.pins and CID_SHARED in r1["skippedSharedCids"], f"Same-owner shared CID prematurely unpinned: {r1}"
        assert CID_META_1 not in kubo.pins, f"Unshared metadata CID_META_1 should be unpinned: {r1}"
        # 2. Third-party squatter (#4) CANNOT block victim OWNER_A's GDPR Art. 17 erasure of CID_SQUATTED!
        assert CID_SQUATTED not in kubo.pins, f"Third-party squatter blocked GDPR Art. 17 erasure: {r1}"

        # 3. Once OWNER_A also revokes dataset #2 -> CID_SHARED & CID_META_2 MUST be unpinned + repo/gc executed!
        reg.datasets[1]["status"] = 2
        reg.events.append({"dataId": 2, "newStatus": 2, "blockNumber": 12})
        r2 = rec.reconcile_once()
        assert CID_SHARED not in kubo.pins and CID_META_2 not in kubo.pins, f"Expected full erasure after both owner datasets revoked: {r2}"
        assert kubo.gc_runs >= 1
    finally:
        rec.close()
print("GDPR_REFCOUNT_OK")
`;
    const out = execFileSync(resolvePythonBin(), ["-c", pyGdprRef], { encoding: "utf8" });
    expect(out).to.include("GDPR_REFCOUNT_OK");
  });

  // =========================================================================
  // R18-06g: Non-31337 i18n Chain-Text Parity (Zero Hardhat/31337 Leaks), EIP-191/8-char Copy & Modal Trap LIFO Guard
  // =========================================================================
  it("R18-06g: formatConfiguredChainText strips 100% Hardhat/31337 strings across EN & VI locales, faucet/vault copy matches contract & UI rules, and useModalFocusTrap enforces LIFO stack isolation", async function () {
    for (const [lang, dict] of [["en", enLocale], ["vi", viLocale]]) {
      for (const [k, v] of Object.entries(dict)) {
        if (typeof v !== "string") continue;
        const formatted = formatConfiguredChainText(v, 11155111, "Sepolia");
        expect(formatted, `${lang}.${k} leaked 'Hardhat' on Sepolia: ${formatted}`).to.not.match(/\bHardhat\b/i);
        expect(formatted, `${lang}.${k} leaked '31337' on Sepolia: ${formatted}`).to.not.match(/\b31337\b/);
      }
      // Verify EIP-191 faucet voucher copy (matches GenomicToken.sol:222) and >= 12 char passphrase copy (F32 strengthened MIN_VAULT_PASSPHRASE_LENGTH=12 in key_vault.js + PatientSovereignVault.jsx)
      expect(dict.faucetVoucherModalDesc).to.include("EIP-191");
      expect(dict.faucetVoucherModalDesc).to.not.include("EIP-712");
      expect(dict.adminFaucetVoucherLabel).to.include("EIP-191");
      expect(dict.vaultPassphraseTooShort).to.include("12");
    }

    // Verify LIFO stacked-modal guard & inert/hidden ancestor exclusion in useModalFocusTrap.js
    const trapSrc = fs.readFileSync(path.resolve("frontend/src/hooks/useModalFocusTrap.js"), "utf8");
    expect(trapSrc).to.include("activeTrapStack");
    expect(trapSrc).to.include("isTopTrap()");
    expect(trapSrc).to.include("parentContainer");
    expect(trapSrc).to.include("[inert], [hidden], [aria-hidden='true']");
  });

  // =========================================================================
  // R18-06h: Private IPFS Gateway Upload-Provenance Front-Running Defense (L3-M1) & 525 MiB Framing Cap
  // =========================================================================
  it("R18-06h: upload_provenance blocks mempool front-runner CID hijacking, metadataCid SIWE bypass, & GDPR pin-lock/erasure DoS across CIDv0/CIDv1 aliases and ERC-721 transfers", async function () {
    this.timeout(25000);
    const pyFrontRun = `
import hashlib, json, os, sys, tempfile, threading, time, urllib.error, urllib.request
from eth_account import Account
from eth_account.messages import encode_defunct

sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

assert gw.MAX_UPLOAD_BYTES == 525 * 1024 * 1024, f"Expected 525 MiB upload cap, got {gw.MAX_UPLOAD_BYTES}"
assert gw.MAX_STREAM_BYTES == 525 * 1024 * 1024, f"Expected 525 MiB stream cap, got {gw.MAX_STREAM_BYTES}"

VICTIM = Account.create()
NEW_OWNER = Account.create()
ATTACKER = Account.create()
BUYER = Account.create()
CHAIN_ID = 31337
REGISTRY = "0x9fE46736679d2D9a65F0992F2272dE9f3c7fa6e0"
CID_V0 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
CID_V1 = "bafybeie5nqv6kd3qnfjupgvz34woh3oksc3iau6abmyajn7qvtf6d2ho34"
assert gw.extract_canonical_multihash(CID_V0) == gw.extract_canonical_multihash(CID_V1)
RAW_BYTES = b"GNC2_ENCRYPTED_VICTIM_GENOMIC_CIPHERTEXT_PAYLOAD_BYTES"

class FrontRunRegistry:
    def __init__(self):
        self.datasets = []
        self.events = []
        self.licenses = {}
    def is_connected(self): return True
    def get_block_number(self): return 25
    def get_all_datasets(self): return list(self.datasets)
    def get_genomic_data(self, d):
        for ds in self.datasets:
            if ds["dataId"] == int(d): return ds
        raise KeyError("DataNotFound")
    def has_active_access(self, d, buyer):
        return (int(d), str(buyer).lower()) in self.licenses
    def get_status_updated_events(self, a, b): return list(self.events)

class FrontRunKubo:
    def __init__(self):
        self.blobs = {}
        self.pins = {}
        self.unpinned = []
        self.gc_runs = 0
    def health_check(self): return True
    def add_stream(self, stream, filename, content_length, cid_version=1):
        data = stream.read(content_length)
        cid_ret = CID_V1 if cid_version == 1 else CID_V0
        self.blobs[CID_V1] = data
        self.blobs[CID_V0] = data
        self.pins[cid_ret] = len(data)
        return {"cid": cid_ret, "size": len(data)}
    def list_recursive_pins(self):
        return list(self.pins.keys())
    def cat_cid(self, cid):
        if cid not in self.blobs:
            raise FileNotFoundError(cid)
        return self.blobs[cid]
    def unpin_cid(self, cid):
        self.unpinned.append(cid)
        removed = self.pins.pop(cid, None) is not None
        if removed:
            self.blobs.pop(cid, None)
        return removed
    def run_gc(self):
        self.gc_runs += 1
        return True

def sign_upload(acct, payload_bytes, ts, nonce):
    sha = hashlib.sha256(payload_bytes).hexdigest()
    msg = gw.build_siwe_upload_message(CHAIN_ID, REGISTRY, sha, acct.address, ts, nonce)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    return {
        "Content-Type": "application/octet-stream",
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
        "X-GenoChain-Content-Sha256": sha,
        "X-GenoChain-Filename": "victim_raw.enc",
    }

def sign_download(acct, data_id, cid, ts, nonce):
    msg = gw.build_siwe_auth_message(CHAIN_ID, REGISTRY, data_id, cid, acct.address, ts, nonce)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    return {
        "X-GenoChain-Data-Id": str(data_id),
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
    }

with tempfile.TemporaryDirectory() as td:
    db_path = os.path.join(td, "frontrun_gateway.sqlite")
    reg = FrontRunRegistry()
    kubo = FrontRunKubo()
    now_ts = int(time.time())
    srv = gw.create_gateway_server(
        host="127.0.0.1",
        port=0,
        chain_id=CHAIN_ID,
        registry_address=REGISTRY,
        registry_adapter=reg,
        kubo_adapter=kubo,
        state_db_path=db_path,
        upload_policy="open-dev",
        now_fn=lambda: now_ts,
    )
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        # 1. Victim uploads ciphertext via SIWE POST /api/v0/upload -> Kubo returns CIDv1, records upload_provenance(mh -> VICTIM)
        up_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload",
            data=RAW_BYTES,
            headers=sign_upload(VICTIM, RAW_BYTES, now_ts, "uploadnoncevictim0001"),
            method="POST",
        )
        with urllib.request.urlopen(up_req, timeout=5) as resp:
            assert resp.status == 200
            up_body = json.loads(resp.read().decode("utf-8"))
            assert up_body["cid"] == CID_V1

        # 2. Front-runner attempts SIWE bypass by setting metadataCid = VICTIM's CIDv0/CIDv1 BEFORE Victim confirms
        reg.datasets = [
            {"dataId": 1, "tokenId": 1, "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address, "rawCid": "", "summaryCid": "", "metadataCid": CID_V0, "status": 0},
        ]
        srv.gateway_catalog_index.invalidate()
        for probe_cid in (CID_V0, CID_V1):
            unauth_status = None
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{port}/ipfs/{probe_cid}", timeout=5)
            except urllib.error.HTTPError as e:
                unauth_status = e.code
            assert unauth_status == 401, f"Front-run metadataCid bypass MUST fail 401 for {probe_cid}, got {unauth_status}"

        # 3. Front-runner registers dummy dataset #1 referencing VICTIM's CIDv0 BEFORE VICTIM's dataset #2 lands (also CIDv0)
        reg.datasets = [
            {"dataId": 1, "tokenId": 1, "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address, "rawCid": CID_V0, "summaryCid": "", "metadataCid": "", "status": 0},
            {"dataId": 2, "tokenId": 2, "currentOwner": VICTIM.address, "originalCreator": VICTIM.address, "rawCid": CID_V0, "summaryCid": "", "metadataCid": "", "status": 0},
            {"dataId": 3, "tokenId": 3, "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address, "rawCid": CID_V1, "summaryCid": "", "metadataCid": "", "status": 0},
        ]
        reg.licenses[(2, BUYER.address.lower())] = True
        srv.gateway_catalog_index.invalidate()

        # 4. Front-runner trying to download via front-run dataset #1 MUST be denied (403)
        att_req = urllib.request.Request(
            f"http://127.0.0.1:{port}/ipfs/{CID_V0}",
            headers=sign_download(ATTACKER, 1, CID_V0, now_ts, "dlnonceattacker0001"),
        )
        att_status = None
        try:
            urllib.request.urlopen(att_req, timeout=5)
        except urllib.error.HTTPError as e:
            att_status = e.code
        assert att_status == 403, f"Front-runner MUST be denied 403, got {att_status}"

        # 5. Victim (dataset #2, CIDv0 alias of uploaded CIDv1) and Victim's licensed buyer MUST both succeed (200)
        for who, n in [(VICTIM, "dlnoncevictim0002"), (BUYER, "dlnoncebuyer0003")]:
            ok_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/ipfs/{CID_V0}",
                headers=sign_download(who, 2, CID_V0, now_ts, n),
            )
            with urllib.request.urlopen(ok_req, timeout=5) as resp:
                assert resp.status == 200
                assert resp.read() == RAW_BYTES

        # 6. ERC-721 Transfer (VICTIM -> NEW_OWNER): NEW_OWNER & BUYER still get 200 via originalCreator provenance!
        reg.datasets[1]["currentOwner"] = NEW_OWNER.address
        srv.gateway_catalog_index.invalidate()
        for who, n in [(NEW_OWNER, "dlnoncenewowner0004"), (BUYER, "dlnoncebuyer0005")]:
            ok_req = urllib.request.Request(
                f"http://127.0.0.1:{port}/ipfs/{CID_V0}",
                headers=sign_download(who, 2, CID_V0, now_ts, n),
            )
            with urllib.request.urlopen(ok_req, timeout=5) as resp:
                assert resp.status == 200
                assert resp.read() == RAW_BYTES

        # 7. Front-runner revokes dummy dataset #3 trying to trigger GDPR unpin/repo-gc -> VICTIM's CIDv1 pin MUST survive!
        reg.datasets[2]["status"] = 2
        reg.events.append({"dataId": 3, "newStatus": 2, "blockNumber": 18})
        rec = gw.GdprErasureReconciler(reg, kubo, start_block=1, db_path=db_path)
        try:
            r1 = rec.reconcile_once()
            assert CID_V1 in kubo.pins and CID_V1 in r1["skippedSharedCids"], f"Front-runner wiped victim pin: {r1}"
            assert srv.gateway_upload_limiter.get_upload_provenance(gw.extract_canonical_multihash(CID_V0)) == VICTIM.address.lower()

            # 8. Legitimate owner (NEW_OWNER) revokes dataset #2 WHILE front-runner's earlier dataset #1 stays ACTIVE (status=0)!
            # Front-runner dataId=1 MUST NOT pin-lock GDPR Art. 17 erasure, and CIDv1 alias MUST be physically unpinned & GC'd!
            reg.datasets[1]["status"] = 2
            reg.events.append({"dataId": 2, "newStatus": 2, "blockNumber": 19})
            r2 = rec.reconcile_once()
            assert CID_V1 not in kubo.pins and CID_V1 in r2["unpinnedCids"], f"GDPR erasure pin-locked by active front-runner: {r2}"
            assert kubo.gc_runs >= 1
            assert srv.gateway_upload_limiter.get_upload_provenance(gw.extract_canonical_multihash(CID_V0)) is None
        finally:
            rec.close()
    finally:
        srv.shutdown()
        srv.server_close()

print("FRONTRUN_PROVENANCE_DEFENSE_OK")
`;
    const out = execFileSync(resolvePythonBin(), ["-c", pyFrontRun], { encoding: "utf8" });
    expect(out).to.include("FRONTRUN_PROVENANCE_DEFENSE_OK");
  });

  // =========================================================================
  // R18-06i: Strict IV/UTF-8 Validation, Hybrid KMS+Local Dispatcher Key Load & INV-11 Phenopacket Clamp
  // =========================================================================
  it("R18-06i: enforces strict 12B IV & fatal UTF-8 decoding in WebCrypto, INV-11 non-pathological phenopacket clamp, and hybrid KMS+local summary vault loading", async function () {
    // 1. packCiphertextPayload rejects non-12-byte Uint8Array IVs & null/undefined ciphertext; decryptGenomicData rejects non-12-byte IVs
    expect(() => packCiphertextPayload(new Uint8Array(8), new Uint8Array(32))).to.throw(/12-byte/);
    expect(() => packCiphertextPayload(new Uint8Array(16), new Uint8Array(32))).to.throw(/12-byte/);
    expect(() => packCiphertextPayload(new Uint8Array(12), null)).to.throw(/Invalid ciphertext/);
    expect(() => packCiphertextPayload(new Uint8Array(12), undefined)).to.throw(/Invalid ciphertext/);

    // 2. Invalid UTF-8 bytes decrypted with asString=true reject cleanly under fatal TextDecoder (both monolithic & GNC2)
    const invalidUtf8 = new Uint8Array([0xff, 0xfe, 0x80, 0xc0]);
    const monoEnc = await encryptGenomicData(invalidUtf8);
    await expect(decryptGenomicData(monoEnc.ciphertext, new Uint8Array(16), monoEnc.keyHex, false)).to.be.rejectedWith(/12-byte/);
    await expect(decryptGenomicData(monoEnc.ciphertext, monoEnc.iv, monoEnc.keyHex, true)).to.be.rejected;
    const monoRaw = await decryptGenomicData(monoEnc.ciphertext, monoEnc.iv, monoEnc.keyHex, false);
    expect(Array.from(monoRaw)).to.deep.equal(Array.from(invalidUtf8));

    const chunkEnc = await encryptGenomicDataChunked(invalidUtf8);
    await expect(decryptGenomicDataChunked(chunkEnc.payload, chunkEnc.keyHex, { asString: true })).to.be.rejected;
    const chunkRaw = await decryptGenomicDataChunked(chunkEnc.payload, chunkEnc.keyHex, { asString: false });
    expect(Array.from(chunkRaw)).to.deep.equal(Array.from(invalidUtf8));

    // 3. INV-11 (F29 stricter fail-closed invariant): buildPhenopacket REJECTS PATHOGENIC, LIKELY_PATHOGENIC,
    //    and CAUSATIVE inputs instead of silently rewriting clinical semantics, while benign inputs validate cleanly without NCIT:C16355
    expect(() =>
      buildPhenopacket({
        subjectId: "ANON_INV11_CLAMP_01",
        disease: "Functional Polymorphism Cohort",
        clinicalSignificance: "PATHOGENIC",
        bloodGroup: "O+",
        variants: [{ gene: "ALDH2", rsId: "rs671", pathogenicity: "PATHOGENIC", interpretationStatus: "CAUSATIVE" }],
      })
    ).to.throw(/INV-11|prohibited/i);
    const pp = buildPhenopacket({
      subjectId: "ANON_INV11_CLAMP_01",
      disease: "Functional Polymorphism Cohort",
      clinicalSignificance: "Functional Variation",
      bloodGroup: "O+",
      variants: [{ gene: "ALDH2", rsId: "rs671", pathogenicity: "BENIGN", interpretationStatus: "CONTRIBUTORY", zygosity: "0|1" }],
    });
    const ppJson = JSON.stringify(pp);
    expect(ppJson).to.not.match(/"(PATHOGENIC|LIKELY_PATHOGENIC|CAUSATIVE)"/);
    expect(ppJson).to.not.include("NCIT:C16355");
    expect(validatePhenopacketSchema(pp).valid).to.equal(true);

    // 4. Hybrid KMS raw key + local AES-GCM summary key loads cleanly in capsule_dispatcher.py using LOCAL_VAULT_DIR
    const pyHybrid = `
import os, sys, json, tempfile
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, os.path.abspath("scripts/demo"))
import capsule_dispatcher as cd

with tempfile.TemporaryDirectory() as td:
    vk = os.urandom(32)
    with open(os.path.join(td, "dispatcher_vault.key"), "w", encoding="utf-8") as f:
        f.write(vk.hex())
    sum_key = os.urandom(32)
    nonce = os.urandom(12)
    sum_env = (nonce + AESGCM(vk).encrypt(nonce, sum_key, None)).hex()
    vault_path = os.path.join(td, "dispatcher_seed_vault.json")
    raw_key = os.urandom(32).hex()
    orig_kms_dec = cd.kms_decrypt_seed_key
    cd.kms_decrypt_seed_key = lambda env: raw_key
    try:
        with open(vault_path, "w", encoding="utf-8") as f:
            json.dump({
                "vaultVersion": 2,
                "vaultKdf": {"mode": "keyfile", "algorithm": "raw-256"},
                "seeds": [{
                    "dataId": 1,
                    "kmsKeyEnvelope": {"mode": "aws-kms-envelope-v1"},
                    "encryptedSummaryKeyEnvelopeHex": sum_env
                }]
            }, f)
        sk, ssk = cd.load_vault_keys(vault_path, os.getcwd())
        assert sk[1] == raw_key and ssk[1] == sum_key.hex()
    finally:
        cd.kms_decrypt_seed_key = orig_kms_dec
print("HYBRID_VAULT_OK")
`;
    const pyOut = execFileSync(resolvePythonBin(), ["-c", pyHybrid], { encoding: "utf8" });
    expect(pyOut).to.include("HYBRID_VAULT_OK");
  });

  // =========================================================================
  // R18-06j: Phase 5 Private IPFS Gateway Hardening (REV-01A/B, REV-02, REV-03, L3-L1/L2, L3-01/02)
  // =========================================================================
  it("R18-06j: blocks post-anchor upload_provenance hijack (REV-01A/B), cross-owner private_mhs metadata censorship (REV-02), orphan-pin lock & TOCTOU (REV-03/L3-L2), pre-GC provenance purge (L3-L1/L3-02) & batched chunk quota contention (L3-01)", async function () {
    this.timeout(30000);
    const pyPhase5Gateway = `
import base64, hashlib, http.client, json, os, sqlite3, sys, tempfile, threading, time, urllib.error, urllib.request
from eth_account import Account
from eth_account.messages import encode_defunct

sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

VICTIM = Account.create()
BUYER = Account.create()
ATTACKER = Account.create()
CHAIN_ID = 31337
REGISTRY = "0x5FbDB2315678afecb367f032d93F642f64180aa3"

CID_META_V0 = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
mh_meta = gw.extract_canonical_multihash(CID_META_V0)
meta_digest = bytes.fromhex(mh_meta.split(":")[-1])
CID_META_V1 = "b" + base64.b32encode(bytes([0x01, 0x70, 0x12, 0x20]) + meta_digest).decode("ascii").rstrip("=").lower()
assert gw.extract_canonical_multihash(CID_META_V1) == mh_meta

CID_RAW_V0 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
mh_raw = gw.extract_canonical_multihash(CID_RAW_V0)
raw_digest = bytes.fromhex(mh_raw.split(":")[-1])
CID_RAW_V1 = "b" + base64.b32encode(bytes([0x01, 0x70, 0x12, 0x20]) + raw_digest).decode("ascii").rstrip("=").lower()
assert gw.extract_canonical_multihash(CID_RAW_V1) == mh_raw

CID_ORPHAN = "b" + base64.b32encode(bytes([0x01, 0x55, 0x12, 0x20]) + hashlib.sha256(b"rev03_orphan_payload").digest()).decode("ascii").rstrip("=").lower()
CID_PREGC = "b" + base64.b32encode(bytes([0x01, 0x55, 0x12, 0x20]) + hashlib.sha256(b"l3l1_pregc_payload").digest()).decode("ascii").rstrip("=").lower()
CID_REUP = "b" + base64.b32encode(bytes([0x01, 0x55, 0x12, 0x20]) + hashlib.sha256(b"l3l1_reupload_payload").digest()).decode("ascii").rstrip("=").lower()
CID_OUTAGE = "b" + base64.b32encode(bytes([0x01, 0x55, 0x12, 0x20]) + hashlib.sha256(b"rpc_outage_502_payload").digest()).decode("ascii").rstrip("=").lower()
CID_RACE = "b" + base64.b32encode(bytes([0x01, 0x55, 0x12, 0x20]) + hashlib.sha256(b"l3l2_unpin_race_payload").digest()).decode("ascii").rstrip("=").lower()
CID_TINY = "b" + base64.b32encode(bytes([0x01, 0x55, 0x12, 0x20]) + hashlib.sha256(b"l301_tiny_chunks").digest()).decode("ascii").rstrip("=").lower()

META_BYTES = b'{"id":"ANON_VICTIM_01","phenopacket":true}'
RAW_BYTES = b"GNC2_ENCRYPTED_VICTIM_RAW_SEQ_BYTES"
ORPHAN_BYTES = b"ABANDONED_VICTIM_UPLOAD_BYTES"
PREGC_BYTES = b"PRE_GC_PROTECTED_CIPHERTEXT_BYTES"
REUP_BYTES = b"DELAYED_GC_LEGIT_REUPLOAD_BYTES"
OUTAGE_BYTES = b"RPC_OUTAGE_SHOULD_NOT_PIN_BYTES"
RACE_BYTES = b"CONCURRENT_UNPIN_TOCTOU_RACE_BYTES"

def sign_upload(acct, payload_bytes, ts, nonce):
    sha = hashlib.sha256(payload_bytes).hexdigest()
    msg = gw.build_siwe_upload_message(CHAIN_ID, REGISTRY, sha, acct.address, ts, nonce)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    return {
        "Content-Type": "application/octet-stream",
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
        "X-GenoChain-Content-Sha256": sha,
    }

def sign_download(acct, data_id, cid, ts, nonce):
    msg = gw.build_siwe_auth_message(CHAIN_ID, REGISTRY, data_id, cid, acct.address, ts, nonce)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    return {
        "X-GenoChain-Data-Id": str(data_id),
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
    }

class Phase5Reg:
    def __init__(self):
        self.datasets = []
        self.events = []
        self.licenses = {}
        self.fail_catalog_rpc = False
    def is_connected(self): return not self.fail_catalog_rpc
    def get_block_number(self): return 50
    def get_all_datasets(self):
        if self.fail_catalog_rpc:
            raise RuntimeError("Simulated Ethereum RPC outage")
        return list(self.datasets)
    def get_genomic_data(self, d):
        for ds in self.datasets:
            if ds["dataId"] == int(d): return ds
        raise KeyError("DataNotFound")
    def has_active_access(self, d, buyer):
        return (int(d), str(buyer).lower()) in self.licenses
    def get_status_updated_events(self, a, b): return list(self.events)

class Phase5Kubo:
    def __init__(self):
        self.blobs = {
            CID_META_V0: META_BYTES, CID_META_V1: META_BYTES,
            CID_RAW_V0: RAW_BYTES, CID_RAW_V1: RAW_BYTES,
            CID_ORPHAN: ORPHAN_BYTES, CID_PREGC: PREGC_BYTES,
            CID_REUP: REUP_BYTES,
        }
        self.pins = {CID_META_V0: len(META_BYTES), CID_RAW_V0: len(RAW_BYTES)}
        self.gc_should_succeed = True
        self.gc_runs = 0
        self.on_unpin_hook = None
    def health_check(self): return True
    def add_stream(self, stream, filename, content_length, cid_version=1, pin=True):
        data = stream.read(content_length)
        if data == META_BYTES:
            cid = CID_META_V1
        elif data == RAW_BYTES:
            cid = CID_RAW_V1
        elif data == ORPHAN_BYTES:
            cid = CID_ORPHAN
        elif data == PREGC_BYTES:
            cid = CID_PREGC
        elif data == REUP_BYTES:
            cid = CID_REUP
        elif data == OUTAGE_BYTES:
            cid = CID_OUTAGE
        else:
            cid = CID_TINY
        self.blobs[cid] = data
        if pin:
            self.pins[cid] = len(data)
        return {"cid": cid, "size": len(data)}
    def pin_cid(self, cid):
        if cid not in self.blobs:
            raise FileNotFoundError(cid)
        self.pins[cid] = len(self.blobs[cid])
        return True
    def list_recursive_pins(self): return list(self.pins.keys())
    def cat_cid(self, cid):
        if cid not in self.blobs:
            raise FileNotFoundError(cid)
        return self.blobs[cid]
    def unpin_cid(self, cid):
        res = self.pins.pop(cid, None) is not None
        if callable(self.on_unpin_hook):
            self.on_unpin_hook(cid)
        return res
    def run_gc(self):
        self.gc_runs += 1
        if not self.gc_should_succeed:
            return False
        # Physically delete unpinned blocks on successful GC
        for c in list(self.blobs.keys()):
            if c not in self.pins:
                mh_c = gw.extract_canonical_multihash(c)
                if not any(gw.extract_canonical_multihash(p) == mh_c for p in self.pins):
                    self.blobs.pop(c, None)
        return True

with tempfile.TemporaryDirectory() as td:
    db_path = os.path.join(td, "phase5_gateway.sqlite")
    reg = Phase5Reg()
    kubo = Phase5Kubo()
    now_ts = int(time.time())

    # Pre-existing anchored dataset #1 BEFORE gateway SQLite DB even exists (fresh/upgraded gateway scenario)
    reg.datasets = [
        {
            "dataId": 1, "tokenId": 1,
            "currentOwner": VICTIM.address, "originalCreator": VICTIM.address,
            "rawCid": CID_RAW_V0, "summaryCid": "", "metadataCid": CID_META_V0, "status": 0,
        }
    ]
    reg.licenses[(1, BUYER.address.lower())] = True

    srv = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
        registry_adapter=reg, kubo_adapter=kubo, state_db_path=db_path,
        upload_policy="open-dev", now_fn=lambda: now_ts,
    )
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # ------------------------------------------------------------------
        # REV-01A: Fresh DB (0 upload_provenance) -> ATTACKER re-uploads Victim's public metadataCid
        # ------------------------------------------------------------------
        assert srv.gateway_upload_limiter.get_upload_provenance(mh_meta) is None
        req_1a = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload", data=META_BYTES,
            headers=sign_upload(ATTACKER, META_BYTES, now_ts, "rev01aattackerupload01"),
            method="POST",
        )
        st_1a = None
        try:
            urllib.request.urlopen(req_1a, timeout=5)
        except urllib.error.HTTPError as e:
            st_1a = e.code
        assert st_1a == 403, f"REV-01A expected 403, got {st_1a}"
        # Wave 8 SW-V7-S2-L02 stricter invariant: on-chain backfill persists (VICTIM, False) while get_upload_provenance() ignores sha_verified=0
        assert srv.gateway_upload_limiter.get_upload_provenance_with_verified(mh_meta) == (VICTIM.address.lower(), False)
        assert srv.gateway_upload_limiter.get_upload_provenance(mh_meta) is None

        # Victim's public metadata STILL serves 200; Attacker revoking dummy #2 MUST NOT unpin Victim's metadata!
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/ipfs/{CID_META_V0}", timeout=5) as r_pub:
            assert r_pub.status == 200 and r_pub.read() == META_BYTES

        reg.datasets.append({
            "dataId": 2, "tokenId": 2,
            "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address,
            "rawCid": "", "summaryCid": "", "metadataCid": CID_META_V1, "status": 2,
        })
        reg.events.append({"dataId": 2, "newStatus": 2, "blockNumber": 10})
        rec = gw.GdprErasureReconciler(reg, kubo, start_block=1, db_path=db_path, now_fn=lambda: now_ts)
        r_1a = rec.reconcile_once()
        assert CID_META_V0 in kubo.pins and CID_META_V1 in r_1a["skippedSharedCids"], f"REV-01A unpinned Victim metadata: {r_1a}"

        # ------------------------------------------------------------------
        # REV-01B: Licensed BUYER re-uploads Victim's anchored rawCid -> blocked 403, owner keeps 200, dummy revoke cannot unpin!
        # ------------------------------------------------------------------
        req_1b = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload", data=RAW_BYTES,
            headers=sign_upload(BUYER, RAW_BYTES, now_ts, "rev01bbuyerupload0001"),
            method="POST",
        )
        st_1b = None
        try:
            urllib.request.urlopen(req_1b, timeout=5)
        except urllib.error.HTTPError as e:
            st_1b = e.code
        assert st_1b == 403, f"REV-01B expected 403, got {st_1b}"
        # Wave 8 SW-V7-S2-L02 stricter invariant: on-chain backfill persists (VICTIM, False) while get_upload_provenance() ignores sha_verified=0
        assert srv.gateway_upload_limiter.get_upload_provenance_with_verified(mh_raw) == (VICTIM.address.lower(), False)
        assert srv.gateway_upload_limiter.get_upload_provenance(mh_raw) is None

        # Owner still downloads dataId=1 (200)
        req_own = urllib.request.Request(
            f"http://127.0.0.1:{port}/ipfs/{CID_RAW_V0}",
            headers=sign_download(VICTIM, 1, CID_RAW_V0, now_ts, "rev01bownerdl00000001"),
        )
        with urllib.request.urlopen(req_own, timeout=5) as r_own:
            assert r_own.status == 200 and r_own.read() == RAW_BYTES

        reg.datasets.append({
            "dataId": 3, "tokenId": 3,
            "currentOwner": BUYER.address, "originalCreator": BUYER.address,
            "rawCid": CID_RAW_V1, "summaryCid": "", "metadataCid": "", "status": 2,
        })
        reg.events.append({"dataId": 3, "newStatus": 2, "blockNumber": 11})
        r_1b = rec.reconcile_once()
        assert CID_RAW_V0 in kubo.pins and CID_RAW_V1 in r_1b["skippedSharedCids"], f"REV-01B unpinned Victim ciphertext: {r_1b}"

        # ------------------------------------------------------------------
        # REV-02: Attacker registers & revokes dummy dataset setting rawCid = Victim.metadataCid -> Victim stays PUBLIC (200)!
        # ------------------------------------------------------------------
        reg.datasets.append({
            "dataId": 4, "tokenId": 4,
            "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address,
            "rawCid": CID_META_V1, "summaryCid": "", "metadataCid": "", "status": 2,
        })
        reg.datasets.append({
            "dataId": 5, "tokenId": 5,
            "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address,
            "rawCid": "", "summaryCid": CID_META_V0, "metadataCid": "", "status": 0,
        })
        srv.gateway_catalog_index.invalidate()
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/ipfs/{CID_META_V0}", timeout=5) as r_rev02:
            assert r_rev02.status == 200 and r_rev02.read() == META_BYTES

        # ------------------------------------------------------------------
        # REV-03 + L3-L2: Abandoned Victim upload referenced by Attacker dummy dataset is STILL GC'd cleanly!
        # ------------------------------------------------------------------
        req_orp = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload", data=ORPHAN_BYTES,
            headers=sign_upload(VICTIM, ORPHAN_BYTES, now_ts, "rev03victimorphan0001"),
            method="POST",
        )
        with urllib.request.urlopen(req_orp, timeout=5) as r_orp:
            assert r_orp.status == 200
        # Attacker references Victim's abandoned CID in an Active dummy dataset #6 trying to pin-lock it forever
        reg.datasets.append({
            "dataId": 6, "tokenId": 6,
            "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address,
            "rawCid": CID_ORPHAN, "summaryCid": "", "metadataCid": "", "status": 0,
        })
        rec_orphan = gw.GdprErasureReconciler(
            reg, kubo, start_block=1, db_path=db_path,
            orphan_pin_ttl_sec=3600, now_fn=lambda: now_ts + 4000,
        )
        r_orp_gc = rec_orphan.reconcile_once()
        assert CID_ORPHAN in r_orp_gc["orphanUnpinnedCids"], f"REV-03 orphan pin was immortalized by attacker: {r_orp_gc}"
        assert CID_ORPHAN not in kubo.pins
        rec_orphan.close()

        # ------------------------------------------------------------------
        # L3-L1 + L3-02: Deferred/failed run_gc() MUST retain upload_provenance & persist _gc_pending across restarts!
        # ------------------------------------------------------------------
        req_pg = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload", data=PREGC_BYTES,
            headers=sign_upload(VICTIM, PREGC_BYTES, now_ts, "l3l1victimpregc000001"),
            method="POST",
        )
        with urllib.request.urlopen(req_pg, timeout=5) as r_pg:
            assert r_pg.status == 200
        mh_pregc = gw.extract_canonical_multihash(CID_PREGC)

        # Front-runner lands earlier dataId=7 (Active); Victim lands dataId=8 and then revokes dataId=8
        reg.datasets.append({
            "dataId": 7, "tokenId": 7,
            "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address,
            "rawCid": CID_PREGC, "summaryCid": "", "metadataCid": "", "status": 0,
        })
        reg.datasets.append({
            "dataId": 8, "tokenId": 8,
            "currentOwner": VICTIM.address, "originalCreator": VICTIM.address,
            "rawCid": CID_PREGC, "summaryCid": "", "metadataCid": "", "status": 2,
        })
        reg.events.append({"dataId": 8, "newStatus": 2, "blockNumber": 20})
        srv.gateway_catalog_index.invalidate()

        # Simulate Kubo repo/gc failure -> unpinned block still exists in Kubo blobs!
        kubo.gc_should_succeed = False
        r_fail_gc = rec.reconcile_once()
        assert r_fail_gc["gcRan"] is False and r_fail_gc["gcPending"] is True
        assert srv.gateway_upload_limiter.get_upload_provenance(mh_pregc) == VICTIM.address.lower(), "L3-L1 purged upload_provenance BEFORE repo/gc succeeded!"

        # Front-runner (dataId=7) MUST STILL receive 403 while block awaits GC!
        req_fr = urllib.request.Request(
            f"http://127.0.0.1:{port}/ipfs/{CID_PREGC}",
            headers=sign_download(ATTACKER, 7, CID_PREGC, now_ts, "l3l1frontrunnerdl0001"),
        )
        st_fr = None
        try:
            urllib.request.urlopen(req_fr, timeout=5)
        except urllib.error.HTTPError as e:
            st_fr = e.code
        assert st_fr == 403, f"L3-L1 front-runner bypassed 403 before GC! got {st_fr}"

        # Simulate process restart with new reconciler reading SQLite: _gc_pending MUST still be True!
        rec.close()
        rec_restarted = gw.GdprErasureReconciler(reg, kubo, start_block=1, db_path=db_path, now_fn=lambda: now_ts + 5)
        assert rec_restarted._gc_pending is True, "L3-02 _gc_pending did not survive restart!"
        kubo.gc_should_succeed = True
        r_ok_gc = rec_restarted.reconcile_once()
        assert r_ok_gc["gcRan"] is True and r_ok_gc["gcPending"] is False
        assert srv.gateway_upload_limiter.get_upload_provenance(mh_pregc) is None, "L3-L1 did not flush upload_provenance AFTER repo/gc succeeded!"
        assert CID_PREGC not in kubo.blobs
        rec_restarted.close()

        # ------------------------------------------------------------------
        # L3-01: Tiny-chunk streaming upload does NOT hit SQLite on every chunk!
        # ------------------------------------------------------------------
        tiny_chunks = [b"x" * 64 for _ in range(32)]  # 2048 bytes in 32 tiny chunks
        tiny_full = b"".join(tiny_chunks)
        tiny_sha = hashlib.sha256(tiny_full).hexdigest()
        n_tiny = "l301tinychunksnonce1"
        s_tiny = VICTIM.sign_message(encode_defunct(text=gw.build_siwe_upload_message(CHAIN_ID, REGISTRY, tiny_sha, VICTIM.address, now_ts, n_tiny))).signature.hex()

        orig_usage = srv.gateway_upload_limiter._usage_locked
        usage_calls = [0]
        def counted_usage(*a, **kw):
            usage_calls[0] += 1
            return orig_usage(*a, **kw)
        srv.gateway_upload_limiter._usage_locked = counted_usage
        try:
            ct = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            ct.putrequest("POST", "/api/v0/upload")
            ct.putheader("Transfer-Encoding", "chunked")
            ct.putheader("X-GenoChain-Address", VICTIM.address)
            ct.putheader("X-GenoChain-Timestamp", str(now_ts))
            ct.putheader("X-GenoChain-Nonce", n_tiny)
            ct.putheader("X-GenoChain-Signature", s_tiny if s_tiny.startswith("0x") else "0x" + s_tiny)
            ct.putheader("X-GenoChain-Content-Sha256", tiny_sha)
            ct.endheaders()
            for ch in tiny_chunks:
                ct.send(f"{len(ch):x}\\r\\n".encode() + ch + b"\\r\\n")
            ct.send(b"0\\r\\n\\r\\n")
            rt = ct.getresponse(); rt.read(); ct.close()
            assert rt.status == 200, f"L3-01 tiny chunk upload failed: {rt.status}"
            # 1 check at reserve() + 1 final verify_streamed_quota() == 2 (NOT 34!)
            assert usage_calls[0] <= 3, f"L3-01 fired {usage_calls[0]} SQLite quota checks for 32 tiny chunks!"
        finally:
            srv.gateway_upload_limiter._usage_locked = orig_usage

        # ------------------------------------------------------------------
        # Phase 5 Review Hardening #1: Zero untracked Kubo pins on 403 / 502!
        # ------------------------------------------------------------------
        assert CID_META_V1 not in kubo.pins, "403 REV-01A cross-owner re-upload polluted Kubo pins with CID_META_V1!"
        assert CID_RAW_V1 not in kubo.pins, "403 REV-01B cross-owner re-upload polluted Kubo pins with CID_RAW_V1!"
        reg.fail_catalog_rpc = True
        srv.gateway_catalog_index.invalidate()
        try:
            req_502 = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v0/upload",
                data=OUTAGE_BYTES,
                headers=sign_upload(VICTIM, OUTAGE_BYTES, now_ts, "outage502nopin0001"),
                method="POST",
            )
            st_502 = None
            try:
                urllib.request.urlopen(req_502, timeout=5)
            except urllib.error.HTTPError as e:
                st_502 = e.code
            assert st_502 == 502, f"Expected 502 on catalog RPC outage, got {st_502}"
            assert CID_OUTAGE not in kubo.pins, "502 RPC outage leaked an untracked immortal Kubo pin!"
            # Direct record_pending_upload() MUST also fail closed when catalog RPC is down!
            assert srv.gateway_upload_limiter.record_pending_upload(CID_OUTAGE, ATTACKER.address, len(OUTAGE_BYTES), now_ts) is False
            assert srv.gateway_upload_limiter.get_upload_provenance(gw.extract_canonical_multihash(CID_OUTAGE)) is None
        finally:
            reg.fail_catalog_rpc = False
            srv.gateway_catalog_index.invalidate()

        # ------------------------------------------------------------------
        # Phase 5 Review Hardening #2A: Delayed GC MUST NOT wipe provenance of a legitimate re-upload!
        # ------------------------------------------------------------------
        mh_reup = gw.extract_canonical_multihash(CID_REUP)
        req_reup1 = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload",
            data=REUP_BYTES,
            headers=sign_upload(VICTIM, REUP_BYTES, now_ts, "reuplegitnonce0001"),
            method="POST",
        )
        with urllib.request.urlopen(req_reup1, timeout=5) as r_reup1:
            assert r_reup1.status == 200
        reg.datasets.append({
            "dataId": 9, "tokenId": 9, "currentOwner": VICTIM.address, "originalCreator": VICTIM.address,
            "rawCid": CID_REUP, "summaryCid": "", "metadataCid": "", "status": 2,
        })
        reg.events.append({"dataId": 9, "newStatus": 2})
        rec_reup = gw.GdprErasureReconciler(reg, kubo, start_block=1, db_path=db_path, now_fn=lambda: now_ts + 2)
        try:
            kubo.gc_should_succeed = False
            r_reup_fail = rec_reup.reconcile_once()
            assert r_reup_fail["gcRan"] is False and r_reup_fail["gcPending"] is True
            # Before delayed GC succeeds, Victim legitimately re-uploads CID_REUP!
            req_reup2 = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v0/upload",
                data=REUP_BYTES,
                headers=sign_upload(VICTIM, REUP_BYTES, now_ts + 5, "reuplegitnonce0002"),
                method="POST",
            )
            with urllib.request.urlopen(req_reup2, timeout=5) as r_reup2:
                assert r_reup2.status == 200
            # Now delayed GC succeeds: Victim's re-uploaded provenance & pin MUST survive!
            kubo.gc_should_succeed = True
            r_reup_ok = rec_reup.reconcile_once()
            assert r_reup_ok["gcRan"] is True
            assert srv.gateway_upload_limiter.get_upload_provenance(mh_reup) == VICTIM.address.lower(), "Delayed GC wiped provenance of legitimate re-upload!"
            assert CID_REUP in kubo.pins, "Delayed GC lost pin of legitimate re-upload!"
        finally:
            rec_reup.close()

        # ------------------------------------------------------------------
        # Phase 5 Review Hardening #2B: Post-unpin TOCTOU concurrent re-upload recovery!
        # ------------------------------------------------------------------
        rec_race = gw.GdprErasureReconciler(reg, kubo, start_block=1, db_path=db_path, orphan_pin_ttl_sec=60, now_fn=lambda: now_ts + 1000)
        assert srv.gateway_upload_limiter.record_pending_upload(CID_RACE, VICTIM.address, len(RACE_BYTES), now_ts) is True
        kubo.blobs[CID_RACE] = RACE_BYTES
        kubo.pins[CID_RACE] = len(RACE_BYTES)
        def _simulate_concurrent_reupload(unpinned_cid):
            if unpinned_cid == CID_RACE:
                srv.gateway_upload_limiter.record_pending_upload(CID_RACE, VICTIM.address, len(RACE_BYTES), now_ts + 1000)
        kubo.on_unpin_hook = _simulate_concurrent_reupload
        try:
            unpinned_race = rec_race.reconcile_orphan_uploads(now_ts=now_ts + 1000)
            assert CID_RACE not in unpinned_race, "Concurrent re-upload during unpin was still reported as orphan-unpinned!"
            assert CID_RACE in kubo.pins, "Concurrent re-upload during unpin was NOT re-pinned in Kubo!"
            assert srv.gateway_upload_limiter.get_upload_provenance(gw.extract_canonical_multihash(CID_RACE)) == VICTIM.address.lower()
        finally:
            kubo.on_unpin_hook = None
            rec_race.close()
    finally:
        srv.shutdown(); srv.server_close()

print("PHASE5_GATEWAY_REMEDIATION_OK")
`;
    const out = execFileSync(resolvePythonBin(), ["-c", pyPhase5Gateway], { encoding: "utf8" });
    expect(out).to.include("PHASE5_GATEWAY_REMEDIATION_OK");
  });

  // =========================================================================
  // R18-06k: Key Vault Fail-Closed Account Scope (LOW-01), WCAG Focus Tokens (L4-L1), Modal Hotkey Guard (L4-L3) & Pure Updater (REV-I06)
  // =========================================================================
  it("R18-06k: fails closed on empty/null key_vault account scopes (LOW-01) and enforces WCAG focus tokens, modal '/' guard & pure state updater", async function () {
    clearVaultMemoryCache();
    const capOwner = JSON.stringify({ version: "GENO-ASYM-RSA-OAEP-v2", owner: seller.address, keyCipher: "ab".repeat(256) });
    const capBuyer = JSON.stringify({ version: "GENO-ASYM-RSA-OAEP-v2", recipient: buyer.address, keyCipher: "cd".repeat(256) });
    await saveOwnerCapsulePersistent(CID_A, capOwner, seller.address);
    await saveBuyerCapsulePersistent(CID_B, capBuyer, buyer.address);

    // Explicit empty string scope MUST fail closed (never scan across accounts)
    expect(await loadOwnerCapsulePersistent(CID_A, "")).to.equal(null);
    expect(await loadBuyerCapsulePersistent(CID_B, "")).to.equal(null);
    expect(await getAllOwnerCapsulesPersistent("")).to.deep.equal([]);
    expect(await getAllBuyerCapsulesPersistent("")).to.deep.equal([]);

    // Cross-account scope isolation: buyer cannot read seller's owner capsule and vice versa,
    // AND read-path must NEVER mutate module-global activeVaultAccount!
    await saveOwnerCapsulePersistent(CID_A, capOwner, seller.address); // sets activeVaultAccount = seller
    expect(await loadOwnerCapsulePersistent(CID_A, buyer.address)).to.equal(null);
    // If read mutated activeVaultAccount to buyer, default-scope read would fail; must still resolve seller!
    expect(await loadOwnerCapsulePersistent(CID_A)).to.equal(capOwner);
    expect(await loadBuyerCapsulePersistent(CID_B, seller.address)).to.equal(null);
    expect(await getAllOwnerCapsulesPersistent(buyer.address)).to.deep.equal([]);
    expect(await getAllBuyerCapsulesPersistent(seller.address)).to.deep.equal([]);

    // Legitimate scoped reads still succeed
    expect(await loadOwnerCapsulePersistent(CID_A, seller.address)).to.equal(capOwner);
    expect(await loadBuyerCapsulePersistent(CID_B, buyer.address)).to.equal(capBuyer);
    clearVaultMemoryCache();
    // After clearing activeVaultAccount (wallet disconnected), null buyer scope MUST fail closed!
    expect(await loadBuyerCapsulePersistent(CID_B, null)).to.equal(null);
    expect(await getAllBuyerCapsulesPersistent(null)).to.deep.equal([]);

    // Verify L4-L1 focus ring tokens, L4-03 --bg-elevated, F-02 global '/' guard in Navbar, L4-04 toast-warning, L4-F3 partialWarning, and REV-I06 pure setPurchasedData updater + unmount scrub
    const tokensCss = fs.readFileSync(path.resolve("frontend/src/styles/tokens.css"), "utf8");
    expect(tokensCss).to.include("--focus-ring-color: #005fcc;");
    expect(tokensCss).to.include("--focus-ring-color: #38bdf8;");
    expect(tokensCss).to.include("--bg-elevated: var(--bg-surface-elevated);");
    expect(tokensCss).to.include("--accent-emerald-text: #065f46;");
    expect(tokensCss).to.not.include("--accent-emerald-text: #047857;");
    const baseCss = fs.readFileSync(path.resolve("frontend/src/styles/base.css"), "utf8");
    expect(baseCss).to.include("var(--focus-ring-color");
    const navbarSrc = fs.readFileSync(path.resolve("frontend/src/components/common/Navbar.jsx"), "utf8");
    expect(navbarSrc).to.include('[role="dialog"][aria-modal="true"]');
    expect(navbarSrc).to.include('getElementById("nav-search-input")');
    expect(navbarSrc).to.include('aria-label={t("ariaClearSearch")}');
    const filterBarSrc = fs.readFileSync(path.resolve("frontend/src/features/researcher/GenomicFilterBar.jsx"), "utf8");
    expect(filterBarSrc).to.not.include('getElementById("input-filter-search")');
    const toastSrc = fs.readFileSync(path.resolve("frontend/src/components/common/Toast.jsx"), "utf8");
    expect(toastSrc).to.include("toast-warning");
    const modalsCss = fs.readFileSync(path.resolve("frontend/src/styles/components/modals.css"), "utf8");
    expect(modalsCss).to.include(".toast-warning");
    // GATE-11-AXE: Backdrop blur & translucency isolated to ::before, modalSlideUp never sets opacity: 0
    const backdropRuleMatch = modalsCss.match(/\.terminal-modal-backdrop\s*\{([^}]*)\}/);
    expect(backdropRuleMatch).to.not.equal(null);
    expect(backdropRuleMatch[1]).to.not.include("backdrop-filter");
    expect(backdropRuleMatch[1]).to.not.include("background:");
    const backdropBeforeMatch = modalsCss.match(/\.terminal-modal-backdrop::before\s*\{([^}]*)\}/);
    expect(backdropBeforeMatch).to.not.equal(null);
    expect(backdropBeforeMatch[1]).to.include("backdrop-filter: blur(18px);");
    expect(backdropBeforeMatch[1]).to.include("pointer-events: none;");
    expect(modalsCss).to.include('[data-theme="light"] .terminal-modal-backdrop::before');
    const slideUpMatch = modalsCss.match(/@keyframes modalSlideUp\s*\{([\s\S]*?)\n\}/);
    expect(slideUpMatch).to.not.equal(null);
    expect(slideUpMatch[1]).to.not.include("opacity: 0");
    const axeScriptSrc = fs.readFileSync(path.resolve("scripts/audit/audit_ui_ux_axe.py"), "utf8");
    expect(axeScriptSrc).to.include("audit_modal_three_stages");
    expect(axeScriptSrc).to.include("document.getAnimations");
    expect(axeScriptSrc).to.include("transitioning_50pct");
    expect(axeScriptSrc).to.include("1280");
    expect(axeScriptSrc).to.include("1366");
    expect(axeScriptSrc).to.include("1440");
    expect(axeScriptSrc).to.include("1024");
    expect(axeScriptSrc).to.include("390");
    const decHookSrc = fs.readFileSync(path.resolve("frontend/src/hooks/useDatasetDecryption.js"), "utf8");
    expect(decHookSrc).to.not.include("p.decryptedPdfBytes.fill(0)");
    expect(decHookSrc).to.include("useEffect(() =>");
    expect(decHookSrc).to.include("partialWarning");
    const catalogHookSrc = fs.readFileSync(path.resolve("frontend/src/hooks/useGenomicCatalog.js"), "utf8");
    expect(catalogHookSrc).to.include("partialWarning: p.partialWarning ?? null");
  });

  // =========================================================================
  // R18-06l: Phase 6 Gateway Pre-Hash (F-03), Single-RPC Atomic Claim & Concurrency (F-01), Delayed Purge Retry (L3-03) & Dispatcher Missing-Key Queue (L3-02)
  // =========================================================================
  it("R18-06l: enforces only-hash=true zero-write 403/502 (F-03), single-RPC atomic concurrent duplicate-CID claim & fail-closed commit (F-01), post-GC purge retry (L3-03) & dispatcher missing_seed_key queue (L3-02)", async function () {
    const pyPhase6 = `
import hashlib, http.server, json, os, sqlite3, tempfile, threading, time, urllib.error, urllib.request
from eth_account import Account
from eth_account.messages import encode_defunct
import deploy.ipfs_access_gateway as gw

CHAIN_ID = 31337
REGISTRY = "0x1111111111111111111111111111111111111111"
ALICE = Account.from_key("0x" + "11" * 32)
BOB = Account.from_key("0x" + "22" * 32)
CHARLIE = Account.from_key("0x" + "33" * 32)

CID_ANCHORED   = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
CID_FRESH_1    = "bafybeihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
CID_RACE_DUP   = "bafybeibml5uieyxa5tufngvg7fgwbkwvlsuntwbxgtskoqynbt7wlchmfm"
CID_OUTAGE     = "bafybeiczsscdsbs7ffqz55asqdf3smv6klcw3gofszvwlyarci47bgf354"
CID_COMMIT_ERR = "bafybeiemxf5abjwjbikoz4mc3a3dla6ual3jsgpdr4cjr3oz3evfyavhwq"
CID_COMMIT_CON = "bafybeigvgzoolc3drupxhlevdp2ugqcrbcsqfmcek2zxiw5wctk3xjpjwy"
CID_PURGE      = "bafybeifx7yeb55armcsxwwitkymga5xf53dxiarykms3ygqic223w5sk3m"
CID_REVOKED    = "bafybeihkoviema7g3gxyt6la7vd5ho32ictqbilu3wnlo3rs7ewhnp7lly"

ANCHORED_BYTES = b"PHASE6_ANCHORED_OWNER_BYTES"
FRESH1_BYTES   = b"PHASE6_FRESH_SINGLE_RPC_BYTES"
RACE_BYTES     = b"PHASE6_CONCURRENT_RACE_DUP_BYTES"
OUTAGE_BYTES   = b"PHASE6_OUTAGE_ZERO_WRITE_BYTES"
ERR_BYTES      = b"PHASE6_COMMIT_SQLITE_ERR_BYTES"
CON_BYTES      = b"PHASE6_COMMIT_CONFLICT_BYTES"
PURGE_BYTES    = b"PHASE6_POST_GC_PURGE_RETRY_BYTES"
REVOKED_BYTES  = b"PHASE6_GDPR_REVOKED_REUPLOAD_BYTES"

BYTES_TO_CID = {
    ANCHORED_BYTES: CID_ANCHORED,
    FRESH1_BYTES: CID_FRESH_1,
    RACE_BYTES: CID_RACE_DUP,
    OUTAGE_BYTES: CID_OUTAGE,
    ERR_BYTES: CID_COMMIT_ERR,
    CON_BYTES: CID_COMMIT_CON,
    PURGE_BYTES: CID_PURGE,
    REVOKED_BYTES: CID_REVOKED,
}

def sign_upload(acct, payload_bytes, ts, nonce):
    sha = hashlib.sha256(payload_bytes).hexdigest()
    msg = gw.build_siwe_upload_message(CHAIN_ID, REGISTRY, sha, acct.address, ts, nonce)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    return {
        "Content-Type": "application/octet-stream",
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
        "X-GenoChain-Content-Sha256": sha,
    }

# 0. Verify KuboHttpAdapter.add_stream(..., only_hash=True) transmits only-hash=true&pin=false over HTTP
seen_kubo_paths = []
class MockKuboRpcHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): return
    def do_POST(self):
        seen_kubo_paths.append(self.path)
        cl = int(self.headers.get("Content-Length", "0"))
        if cl > 0:
            self.rfile.read(cl)
        body = json.dumps({"Name": "f.enc", "Hash": CID_FRESH_1, "Size": str(len(FRESH1_BYTES))}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

mock_kubo_srv = http.server.HTTPServer(("127.0.0.1", 0), MockKuboRpcHandler)
threading.Thread(target=mock_kubo_srv.serve_forever, daemon=True).start()
try:
    import io
    adapter = gw.KuboHttpAdapter(rpc_url=f"http://127.0.0.1:{mock_kubo_srv.server_address[1]}")
    r_oh = adapter.add_stream(io.BytesIO(FRESH1_BYTES), "f.enc", len(FRESH1_BYTES), cid_version=1, pin=True, only_hash=True)
    assert r_oh["cid"] == CID_FRESH_1
    assert any("only-hash=true" in p and "pin=false" in p for p in seen_kubo_paths), f"only-hash=true missing in Kubo URL: {seen_kubo_paths}"
finally:
    mock_kubo_srv.shutdown(); mock_kubo_srv.server_close()

class Phase6Reg:
    def __init__(self):
        self.datasets = []
        self.events = []
        self.fail_catalog_rpc = False
        self.fail_after_n = None
        self.rpc_calls = 0
    def is_connected(self): return not self.fail_catalog_rpc
    def get_block_number(self): return 100
    def get_all_datasets(self):
        self.rpc_calls += 1
        if self.fail_catalog_rpc:
            raise RuntimeError("Simulated RPC outage")
        if self.fail_after_n is not None and self.rpc_calls >= self.fail_after_n:
            raise RuntimeError("Simulated transient RPC failure")
        return list(self.datasets)
    def get_genomic_data(self, d):
        for ds in self.datasets:
            if ds["dataId"] == int(d): return ds
        raise KeyError("DataNotFound")
    def has_active_access(self, d, buyer): return False
    def get_status_updated_events(self, a, b): return list(self.events)

class Phase6Kubo:
    def __init__(self):
        self.written_blocks = {}
        self.pins = {}
        self.only_hash_calls = 0
        self.write_calls = 0
        self.delay_on_write_sec = 0.0
        self.gc_runs = 0
    def health_check(self): return True
    def add_stream(self, stream, filename, content_length, cid_version=1, pin=True, only_hash=False):
        data = stream.read(content_length)
        cid = BYTES_TO_CID[data]
        if only_hash:
            self.only_hash_calls += 1
            return {"cid": cid, "size": len(data)}
        if self.delay_on_write_sec > 0:
            time.sleep(self.delay_on_write_sec)
        self.write_calls += 1
        self.written_blocks[cid] = data
        if pin:
            self.pins[cid] = len(data)
        return {"cid": cid, "size": len(data)}
    def pin_cid(self, cid):
        if cid not in self.written_blocks:
            raise FileNotFoundError(cid)
        self.pins[cid] = len(self.written_blocks[cid])
        return True
    def unpin_cid(self, cid):
        return self.pins.pop(cid, None) is not None
    def list_recursive_pins(self): return list(self.pins.keys())
    def cat_cid(self, cid):
        if cid not in self.written_blocks:
            raise FileNotFoundError(cid)
        return self.written_blocks[cid]
    def run_gc(self):
        self.gc_runs += 1
        for c in list(self.written_blocks.keys()):
            if c not in self.pins:
                self.written_blocks.pop(c, None)
        return True

with tempfile.TemporaryDirectory() as td:
    db_path = os.path.join(td, "phase6_gateway.sqlite")
    reg = Phase6Reg()
    kubo = Phase6Kubo()
    now_ts = int(time.time())
    reg.datasets = [
        {
            "dataId": 1, "tokenId": 1,
            "currentOwner": ALICE.address, "originalCreator": ALICE.address,
            "rawCid": CID_ANCHORED, "summaryCid": "", "metadataCid": "", "status": 0,
        },
        {
            "dataId": 2, "tokenId": 2,
            "currentOwner": ALICE.address, "originalCreator": ALICE.address,
            "rawCid": CID_REVOKED, "summaryCid": "", "metadataCid": "", "status": 2,
        },
    ]

    srv = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
        registry_adapter=reg, kubo_adapter=kubo, state_db_path=db_path,
        upload_policy="open-dev", now_fn=lambda: now_ts, min_forced_refresh_sec=5.0,
    )
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # ------------------------------------------------------------------
        # F-01A: Normal upload performs at most 1 catalog RPC scan (no redundant 2nd RPC, no post-upload invalidate!)
        # ------------------------------------------------------------------
        reg.rpc_calls = 0
        req_ok = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload",
            data=FRESH1_BYTES,
            headers=sign_upload(ALICE, FRESH1_BYTES, now_ts, "p6f01anormal000001"),
            method="POST",
        )
        with urllib.request.urlopen(req_ok, timeout=5) as resp_ok:
            assert resp_ok.status == 200
        assert reg.rpc_calls <= 1, f"F-01A expected <=1 catalog RPC on normal upload, got {reg.rpc_calls}"
        assert CID_FRESH_1 in kubo.pins and CID_FRESH_1 in kubo.written_blocks

        # ------------------------------------------------------------------
        # F-03: Rejected 403 (anchored owner mismatch AND GDPR-revoked ciphertext re-upload) write ZERO blocks to Kubo!
        # ------------------------------------------------------------------
        writes_before = kubo.write_calls
        for label, payload, cid_target, nonce_val in (
            ("anchored-403", ANCHORED_BYTES, CID_ANCHORED, "p6f03anchored4030001"),
            ("revoked-403", REVOKED_BYTES, CID_REVOKED, "p6f03revoked4030001"),
        ):
            req_403 = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v0/upload",
                data=payload,
                headers=sign_upload(BOB, payload, now_ts, nonce_val),
                method="POST",
            )
            st_403 = None
            try:
                urllib.request.urlopen(req_403, timeout=5)
            except urllib.error.HTTPError as e:
                st_403 = e.code
            assert st_403 == 403, f"F-03 {label} expected 403, got {st_403}"
            assert cid_target not in kubo.written_blocks, f"F-03 {label} wrote unpinned block to Kubo!"
            assert cid_target not in kubo.pins, f"F-03 {label} pinned rejected CID!"
        assert kubo.write_calls == writes_before, f"F-03 403 rejections invoked write_calls: {kubo.write_calls} vs {writes_before}"
        # GDPR Art. 17: rejected 403 probe on revoked CID must NOT resurrect purged upload_provenance row
        assert srv.gateway_upload_limiter.get_upload_provenance(gw.extract_canonical_multihash(CID_REVOKED)) is None, (
            "GDPR-revoked 403 probe resurrected purged upload_provenance row!"
        )

        # ------------------------------------------------------------------
        # F-01D + F-03: Catalog RPC outage returns 502 with rpc_calls == 1 (no 2x amplification) AND 0 Kubo block writes!
        # ------------------------------------------------------------------
        reg.fail_catalog_rpc = True
        srv.gateway_catalog_index.invalidate()
        reg.rpc_calls = 0
        writes_before_502 = kubo.write_calls
        try:
            req_502 = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v0/upload",
                data=OUTAGE_BYTES,
                headers=sign_upload(ALICE, OUTAGE_BYTES, now_ts, "p6f01doutage50201"),
                method="POST",
            )
            st_502 = None
            try:
                urllib.request.urlopen(req_502, timeout=5)
            except urllib.error.HTTPError as e:
                st_502 = e.code
            assert st_502 == 502, f"F-01D expected 502, got {st_502}"
            assert reg.rpc_calls == 1, f"F-01D expected exactly 1 RPC call on 502 outage, got {reg.rpc_calls}"
            assert CID_OUTAGE not in kubo.written_blocks and CID_OUTAGE not in kubo.pins
            assert kubo.write_calls == writes_before_502, "F-03 502 outage wrote block to Kubo!"
        finally:
            reg.fail_catalog_rpc = False
            srv.gateway_catalog_index.invalidate()

        # ------------------------------------------------------------------
        # F-01C: Live 2-thread threading.Barrier(2) concurrent Alice/Bob duplicate-CID race -> STRICTLY 1x200 + 1x403!
        # ------------------------------------------------------------------
        kubo.delay_on_write_sec = 0.08
        barrier = threading.Barrier(2)
        race_results = {}
        def _race_upload(name, acct, nonce_s):
            req_r = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v0/upload",
                data=RACE_BYTES,
                headers=sign_upload(acct, RACE_BYTES, now_ts, nonce_s),
                method="POST",
            )
            barrier.wait()
            try:
                with urllib.request.urlopen(req_r, timeout=10) as resp_r:
                    race_results[name] = resp_r.status
            except urllib.error.HTTPError as e:
                race_results[name] = e.code
        t_a = threading.Thread(target=_race_upload, args=("alice", ALICE, "p6f01cracealice0001"))
        t_b = threading.Thread(target=_race_upload, args=("bob", BOB, "p6f01cracebob000001"))
        t_a.start(); t_b.start()
        t_a.join(); t_b.join()
        kubo.delay_on_write_sec = 0.0
        statuses = sorted(race_results.values())
        assert statuses == [200, 403], f"F-01C concurrent duplicate-CID race MUST return strictly [200, 403], got {race_results}"
        winner_addr = ALICE.address.lower() if race_results["alice"] == 200 else BOB.address.lower()
        mh_race = gw.extract_canonical_multihash(CID_RACE_DUP)
        assert srv.gateway_upload_limiter.get_upload_provenance(mh_race) == winner_addr
        pending_cids = {p["cid"]: p["uploader"] for p in srv.gateway_upload_limiter.list_pending_uploads()}
        assert pending_cids.get(CID_RACE_DUP) == winner_addr, f"F-01C winner missing from pending_uploads: {pending_cids}"

        # ------------------------------------------------------------------
        # F-01B: Commit failure / conflict MUST fail closed (NEVER return 200 without tracking/provenance!)
        # ------------------------------------------------------------------
        orig_commit = srv.gateway_upload_limiter.commit
        def _failing_commit(*a, **kw):
            if kw.get("cid") == CID_COMMIT_ERR:
                raise sqlite3.OperationalError("Simulated SQLite write fault")
            if kw.get("cid") == CID_COMMIT_CON:
                # Simulate a second process winning SQLite upload_provenance 1ms before real orig_commit()
                mh_con = gw.extract_canonical_multihash(CID_COMMIT_CON)
                srv.gateway_upload_limiter.record_upload_provenance(mh_con, ALICE.address, created_at=float(now_ts))
            return orig_commit(*a, **kw)
        srv.gateway_upload_limiter.commit = _failing_commit
        try:
            req_err = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v0/upload",
                data=ERR_BYTES,
                headers=sign_upload(CHARLIE, ERR_BYTES, now_ts, "p6f01bcommiterr01"),
                method="POST",
            )
            st_err = None
            try:
                urllib.request.urlopen(req_err, timeout=5)
            except urllib.error.HTTPError as e:
                st_err = e.code
            assert st_err == 502, f"F-01B SQLite commit fault expected 502, got {st_err}"
            assert CID_COMMIT_ERR not in kubo.pins, "F-01B failed commit left CID pinned!"
            assert srv.gateway_upload_limiter.get_upload_provenance(gw.extract_canonical_multihash(CID_COMMIT_ERR)) is None

            kubo.pins[CID_COMMIT_CON] = len(CON_BYTES)  # Alice's pin in another process
            req_con = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v0/upload",
                data=CON_BYTES,
                headers=sign_upload(CHARLIE, CON_BYTES, now_ts, "p6f01bcommitcon01"),
                method="POST",
            )
            st_con = None
            try:
                urllib.request.urlopen(req_con, timeout=5)
            except urllib.error.HTTPError as e:
                st_con = e.code
            assert st_con == 403, f"F-01B real SQLite commit provenance conflict expected 403, got {st_con}"
            assert CID_COMMIT_CON in kubo.pins, "F-01B cross-process conflict must NOT unpin winner's pin!"
            assert srv.gateway_upload_limiter.get_upload_provenance(gw.extract_canonical_multihash(CID_COMMIT_CON)) == ALICE.address.lower()
        finally:
            srv.gateway_upload_limiter.commit = orig_commit

        # ------------------------------------------------------------------
        # F-01E: Pin-survival & clean HTTP fault-safety on SQLite errors:
        # 1) Active on-chain anchored CID re-upload hitting commit() SQLite error MUST NOT unpin live dataset
        # 2) Previously committed 200 OK CID retry hitting commit() SQLite error MUST NOT unpin committed pin
        # 3) try_claim_upload_provenance() SQLite error MUST return clean JSON 502 (never drop socket)
        # 4) Quota-only commit(cid=None) SQLite error on 403 MUST return clean JSON 403 (never drop socket)
        # ------------------------------------------------------------------
        kubo.pins[CID_ANCHORED] = len(ANCHORED_BYTES)
        def _always_fail_commit(*a, **kw):
            raise sqlite3.OperationalError("database is locked")
        srv.gateway_upload_limiter.commit = _always_fail_commit
        try:
            req_anch_err = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v0/upload",
                data=ANCHORED_BYTES,
                headers=sign_upload(ALICE, ANCHORED_BYTES, now_ts, "p6f01eancherr001"),
                method="POST",
            )
            st_ae = None
            try:
                urllib.request.urlopen(req_anch_err, timeout=5)
            except urllib.error.HTTPError as e:
                st_ae = e.code
            assert st_ae == 502, f"F-01E active anchored commit fault expected 502, got {st_ae}"
            assert CID_ANCHORED in kubo.pins, "F-01E commit fault unpinned an active on-chain dataset!"

            req_re_err = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v0/upload",
                data=FRESH1_BYTES,
                headers=sign_upload(ALICE, FRESH1_BYTES, now_ts, "p6f01eretryerr01"),
                method="POST",
            )
            st_re = None
            try:
                urllib.request.urlopen(req_re_err, timeout=5)
            except urllib.error.HTTPError as e:
                st_re = e.code
            assert st_re == 502, f"F-01E committed retry fault expected 502, got {st_re}"
            assert CID_FRESH_1 in kubo.pins, "F-01E retry commit fault unpinned previously committed 200 OK pin!"

            req_403_db_err = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v0/upload",
                data=FRESH1_BYTES,
                headers=sign_upload(BOB, FRESH1_BYTES, now_ts, "p6f01e403dberr01"),
                method="POST",
            )
            st_403_db = None
            try:
                urllib.request.urlopen(req_403_db_err, timeout=5)
            except urllib.error.HTTPError as e:
                st_403_db = e.code
                assert "error" in json.loads(e.read().decode())
            assert st_403_db == 403, f"F-01E quota commit fault during 403 expected clean 403, got {st_403_db}"
        finally:
            srv.gateway_upload_limiter.commit = orig_commit

        orig_try_claim = srv.gateway_upload_limiter.try_claim_upload_provenance
        def _fail_try_claim(*a, **kw):
            raise sqlite3.OperationalError("database is locked")
        srv.gateway_upload_limiter.try_claim_upload_provenance = _fail_try_claim
        try:
            req_tc_err = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v0/upload",
                data=FRESH1_BYTES,
                headers=sign_upload(ALICE, FRESH1_BYTES, now_ts, "p6f01etryclaimerr"),
                method="POST",
            )
            st_tc = None
            try:
                urllib.request.urlopen(req_tc_err, timeout=5)
            except urllib.error.HTTPError as e:
                st_tc = e.code
                assert "error" in json.loads(e.read().decode())
            assert st_tc == 502, f"F-01E try_claim SQLite fault expected clean 502, got {st_tc}"
        finally:
            srv.gateway_upload_limiter.try_claim_upload_provenance = orig_try_claim

        # ------------------------------------------------------------------
        # L3-03: Post-GC transient RPC failure retries _flush_pending_provenance_purges() on next healthy cycle!
        # ------------------------------------------------------------------
        req_p = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload",
            data=PURGE_BYTES,
            headers=sign_upload(ALICE, PURGE_BYTES, now_ts, "p6l303purgeretry1"),
            method="POST",
        )
        with urllib.request.urlopen(req_p, timeout=5) as rp:
            assert rp.status == 200
        mh_purge = gw.extract_canonical_multihash(CID_PURGE)
        assert srv.gateway_upload_limiter.get_upload_provenance(mh_purge) == ALICE.address.lower()
        reg.datasets.append({
            "dataId": 3, "tokenId": 3,
            "currentOwner": ALICE.address, "originalCreator": ALICE.address,
            "rawCid": CID_PURGE, "summaryCid": "", "metadataCid": "", "status": 2,
        })
        reg.events.append({"dataId": 3, "newStatus": 2, "blockNumber": 99})
        rec = gw.GdprErasureReconciler(reg, kubo, start_block=1, db_path=db_path, now_fn=lambda: now_ts + 10)
        try:
            # Make get_all_datasets succeed during revocation refcount + orphan checks, then fail DURING _flush_pending_provenance_purges!
            orig_collect = rec._collect_anchored_owners_by_mh
            fail_flush_once = [True]
            def _flaky_collect():
                if fail_flush_once[0] and kubo.gc_runs > 0:
                    fail_flush_once[0] = False
                    raise RuntimeError("Transient RPC timeout after run_gc()")
                return orig_collect()
            rec._collect_anchored_owners_by_mh = _flaky_collect
            r_c1 = rec.reconcile_once()
            assert r_c1["gcRan"] is True and r_c1["gcPending"] is False
            assert r_c1["flushedProvenancePurges"] == 0
            # Provenance is preserved during transient RPC outage (fail-closed)
            assert srv.gateway_upload_limiter.get_upload_provenance(mh_purge) == ALICE.address.lower()
            # Next healthy cycle: NO new revocations, NO new orphans, _gc_pending == False -> MUST retry & flush!
            r_c2 = rec.reconcile_once()
            assert r_c2["gcPending"] is False
            assert r_c2["flushedProvenancePurges"] >= 1, f"L3-03 stranded pending_provenance_purges: {r_c2}"
            assert srv.gateway_upload_limiter.get_upload_provenance(mh_purge) is None, "L3-03 failed to purge provenance on retry!"
        finally:
            rec.close()
    finally:
        srv.shutdown(); srv.server_close()

print("PHASE6_MICRO_POLISH_OK")
`;
    const out = execFileSync(resolvePythonBin(), ["-c", pyPhase6], { encoding: "utf8" });
    expect(out).to.include("PHASE6_MICRO_POLISH_OK");
  });

  // =========================================================================
  // R18-06m: Live Multi-Block (>5 Blocks) capsule_dispatcher.py Vault Hot-Reload & Zero-Leak Pruning (L3-02)
  // =========================================================================
  it("R18-06m: delivers missing_seed_key order after >5 blocks upon vault hot-reload while pruning opted-out, refunded & expired orders", async function () {
    this.timeout(90000);
    const nodeExec = process.execPath;
    const hhCli = path.resolve("node_modules/hardhat/dist/src/cli.js");
    const pyDispatcherE2E = `
import json, os, secrets, socket, subprocess, sys, tempfile, time
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization, hashes
from web3 import Web3

sock = socket.socket()
sock.bind(("127.0.0.1", 0))
rpc_port = sock.getsockname()[1]
sock.close()

node_proc = subprocess.Popen(
    [sys.argv[1], sys.argv[2], "node", "--hostname", "127.0.0.1", "--port", str(rpc_port)],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
try:
    rpc_url = f"http://127.0.0.1:{rpc_port}"
    w3 = Web3(Web3.HTTPProvider(rpc_url))
    for _ in range(80):
        if w3.is_connected():
            break
        time.sleep(0.25)
    assert w3.is_connected(), "Ephemeral Hardhat node failed to boot"
    deployer, provider, buyer = w3.eth.accounts[0], w3.eth.accounts[1], w3.eth.accounts[2]

    def deploy(rel, *args):
        art = json.load(open(os.path.join("artifacts", "contracts", rel), encoding="utf-8"))
        c = w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"])
        rc = w3.eth.wait_for_transaction_receipt(c.constructor(*args).transact({"from": deployer}))
        return w3.eth.contract(address=rc.contractAddress, abi=art["abi"])

    tok = deploy("GenomicToken.sol/GenomicToken.json", deployer)
    nft = deploy("GenomicNFT.sol/GenomicNFT.json", deployer, 1000)
    reg = deploy("GenomicsRegistry.sol/GenomicsRegistry.json", tok.address, nft.address, deployer)
    w3.eth.wait_for_transaction_receipt(nft.functions.setRegistryContract(reg.address).transact({"from": deployer}))
    w3.eth.wait_for_transaction_receipt(reg.functions.setCapsuleDispatcher(deployer).transact({"from": deployer}))
    w3.eth.wait_for_transaction_receipt(tok.functions.transfer(buyer, 10000 * 10**18).transact({"from": deployer}))
    w3.eth.wait_for_transaction_receipt(tok.functions.approve(reg.address, 10000 * 10**18).transact({"from": buyer}))

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")
    w3.eth.wait_for_transaction_receipt(reg.functions.registerResearcherPublicKey(pub_pem).transact({"from": buyer}))

    c1 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
    c2 = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
    c3 = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"
    for idx, dur in ((1, 86400), (2, 86400), (3, 86400), (4, 3600), (5, 86400), (6, 86400), (7, 86400), (8, 3600)):
        w3.eth.wait_for_transaction_receipt(
            reg.functions.registerGenomicData(Web3.keccak(text=f"disp-l302-{idx}"), c1, c2, c3, "ipfs://" + c3, 100 * 10**18, dur, 1000).transact({"from": provider})
        )
    # ds2: sovereign opt-out; ds3: refunded escrow; ds4: expired grant
    # ds5: fulfilled sovereign escrow (provider delivers capsule directly, NOT opted out, NOT in seed_keys)
    # ds6: fulfilled sovereign direct grant (provider delivers capsule directly, NOT opted out, NOT in seed_keys)
    # ds7: revoked dataset with pre-seeded stale dispatchedKeys/quarantined checkpoint entries
    # ds8: prior fulfilled direct grant that expires, followed by a NEW unfulfilled escrow (capsuleDelivered=False) -> MUST NOT be dropped!
    w3.eth.wait_for_transaction_receipt(reg.functions.setDispatcherOptOut(2, True).transact({"from": provider}))
    price_wei = 100 * 10**18
    w3.eth.wait_for_transaction_receipt(reg.functions.grantAccessWithEscrow(1, 7200, price_wei).transact({"from": buyer}))
    w3.eth.wait_for_transaction_receipt(reg.functions.grantAccessWithEscrow(2, 7200, price_wei).transact({"from": buyer}))
    w3.eth.wait_for_transaction_receipt(reg.functions.grantAccessWithEscrow(3, 3600, price_wei).transact({"from": buyer}))
    w3.eth.wait_for_transaction_receipt(reg.functions.grantAccess(4, price_wei).transact({"from": buyer}))
    w3.eth.wait_for_transaction_receipt(reg.functions.grantAccessWithEscrow(5, 7200, price_wei).transact({"from": buyer}))
    w3.eth.wait_for_transaction_receipt(reg.functions.grantAccess(6, price_wei).transact({"from": buyer}))
    w3.eth.wait_for_transaction_receipt(reg.functions.grantAccess(7, price_wei).transact({"from": buyer}))
    w3.eth.wait_for_transaction_receipt(reg.functions.grantAccess(8, price_wei).transact({"from": buyer}))

    # Provider (sovereign donor) directly delivers valid RSA-OAEP JSON capsules for ds5, ds6 & initial ds8 grant
    sov_ct = priv.public_key().encrypt(
        secrets.token_bytes(32),
        padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
    ).hex()
    sov_cap = json.dumps({"alg": "RSA-OAEP-2048", "keyCipher": sov_ct})
    w3.eth.wait_for_transaction_receipt(reg.functions.storeTransformedCapsule(5, buyer, sov_cap).transact({"from": provider}))
    w3.eth.wait_for_transaction_receipt(reg.functions.storeTransformedCapsule(6, buyer, sov_cap).transact({"from": provider}))
    w3.eth.wait_for_transaction_receipt(reg.functions.storeTransformedCapsule(8, buyer, sov_cap).transact({"from": provider}))
    w3.eth.wait_for_transaction_receipt(reg.functions.updateDataStatus(7, 2).transact({"from": provider}))

    w3.provider.make_request("evm_increaseTime", [4000])
    w3.provider.make_request("evm_mine", [])
    w3.eth.wait_for_transaction_receipt(reg.functions.claimEscrowRefund(3).transact({"from": buyer}))
    # Buyer's initial ds8 grant has now expired (dur=3600 < 4000); buyer opens a brand-new escrow on ds8 (disputeWindow<=accessDuration per F01)!
    w3.eth.wait_for_transaction_receipt(reg.functions.grantAccessWithEscrow(8, 3600, price_wei).transact({"from": buyer}))

    with tempfile.TemporaryDirectory() as td:
        vault_file = os.path.join(td, "vault.json")
        cp_file = os.path.join(td, "cp.json")
        vault_key_hex = secrets.token_hex(32)
        with open(os.path.join(td, "dispatcher_vault.key"), "w", encoding="utf-8") as kf:
            kf.write(vault_key_hex)
        with open(vault_file, "w", encoding="utf-8") as vf:
            json.dump({"seeds": []}, vf)
        # Pre-seed stale dispatchedKeys (ds7 revoked) & quarantined (ds4 expired) entries while keys absent from seed_keys
        k4 = f"4:{buyer.lower()}"
        k5 = f"5:{buyer.lower()}"
        k6 = f"6:{buyer.lower()}"
        k7 = f"7:{buyer.lower()}"
        with open(cp_file, "w", encoding="utf-8") as cpf:
            json.dump({
                "lastBlock": 1,
                "dispatchedKeys": {k7: {"dataId": 7, "buyer": buyer, "isEscrow": False}},
                "quarantined": {k4: {"dataId": 4, "buyer": buyer, "reason": "stale"}},
                "pendingOrders": {},
            }, cpf)

        def run_disp():
            r = subprocess.run(
                [
                    sys.executable, os.path.join("scripts", "demo", "capsule_dispatcher.py"),
                    "--unlocked-local-signer", "--rpc-url", rpc_url,
                    "--registry-address", reg.address, "--deployed-block", "1",
                    "--vault-file", vault_file, "--checkpoint", cp_file,
                    "--no-verify-ipfs-artifacts",
                ],
                capture_output=True, text=True, timeout=30,
            )
            assert r.returncode == 0, f"capsule_dispatcher failed: rc={r.returncode}\\n{r.stderr}"

        # Cycle 1: vault empty -> ONLY ds1 AND renewed unfulfilled escrow ds8 queued as missing_seed_key;
        # opted-out ds2, refunded ds3, expired ds4, fulfilled sovereign escrow ds5, fulfilled sovereign direct-grant ds6,
        # AND revoked ds7 are all excluded/pruned!
        run_disp()
        cp1 = json.load(open(cp_file, encoding="utf-8"))
        k1 = f"1:{buyer.lower()}"
        k8 = f"8:{buyer.lower()}"
        assert sorted(cp1["pendingOrders"].keys()) == sorted([k1, k8]), f"Unexpected pendingOrders: {cp1['pendingOrders']}"
        assert cp1["pendingOrders"][k1]["reason"] == "missing_seed_key"
        assert cp1["pendingOrders"][k8]["reason"] == "missing_seed_key"
        assert k5 not in cp1["pendingOrders"] and k6 not in cp1["pendingOrders"], f"Fulfilled sovereign orders leaked into pendingOrders: {cp1['pendingOrders']}"
        assert k7 not in cp1.get("dispatchedKeys", {}), f"Stale revoked missing-key dispatchedKeys entry not pruned: {cp1}"
        assert k4 not in cp1.get("quarantined", {}), f"Stale expired missing-key quarantined entry not pruned: {cp1}"

        # Advance 10 blocks (> 5-block recheck window), then hot-reload vault with ds1 & ds8 AES-256-GCM key envelopes
        for _ in range(10):
            w3.provider.make_request("evm_mine", [])
        aes_raw = secrets.token_bytes(32)
        iv = secrets.token_bytes(12)
        env_hex = (iv + AESGCM(bytes.fromhex(vault_key_hex)).encrypt(iv, aes_raw, None)).hex()
        with open(vault_file, "w", encoding="utf-8") as vf:
            json.dump({"seeds": [
                {"dataId": 1, "encryptedKeyEnvelopeHex": env_hex},
                {"dataId": 8, "encryptedKeyEnvelopeHex": env_hex},
            ]}, vf)

        # Cycle 2: delivers BOTH ds1 and renewed escrow ds8 from pendingOrders and empties pendingOrders completely!
        run_disp()
        cp2 = json.load(open(cp_file, encoding="utf-8"))
        assert cp2["pendingOrders"] == {}, f"Stale pendingOrders remained: {cp2['pendingOrders']}"
        assert k1 in cp2["dispatchedKeys"] and k8 in cp2["dispatchedKeys"]
        # escrowDeposits tuple: [0]=buyer, [1]=released, [2]=refunded, [3]=capsuleDelivered, ...
        assert reg.functions.escrowDeposits(8, buyer).call()[3] is True, "Renewed escrow ds8 capsuleDelivered not set!"
        cap8 = reg.functions.buyerCapsules(8, buyer).call()
        assert cap8, "Renewed escrow ds8 capsule not delivered after hot-reload!"
        dec8 = priv.decrypt(
            bytes.fromhex(json.loads(cap8)["keyCipher"]),
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        assert dec8 == aes_raw, "Decrypted AES key mismatch for renewed escrow ds8!"
        cap1 = reg.functions.buyerCapsules(1, buyer).call()
        assert cap1, "Capsule not delivered after vault hot-reload!"
        dec = priv.decrypt(
            bytes.fromhex(json.loads(cap1)["keyCipher"]),
            padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None),
        )
        assert dec == aes_raw, "Decrypted AES key mismatch after hot-reload delivery!"
finally:
    node_proc.terminate()
    try:
        node_proc.wait(timeout=5)
    except Exception:
        node_proc.kill()

print("DISPATCHER_L302_LIVE_HOT_RELOAD_OK")
`;
    const out = execFileSync(resolvePythonBin(), ["-c", pyDispatcherE2E, nodeExec, hhCli], {
      encoding: "utf8",
      timeout: 80000,
    });
    expect(out).to.include("DISPATCHER_L302_LIVE_HOT_RELOAD_OK");
  });

  // =========================================================================
  // R18-06n: Cross-Codec (dag-pb CIDv0 vs raw-leaves CIDv1) REV-01 & GDPR Art. 17 Pin-Retention Bypass (Boost F-01)
  // =========================================================================
  it("R18-06n: blocks <=256 KiB and >256 KiB multi-chunk cross-codec re-uploads (403, 0 Kubo writes) & purges cross-codec GDPR alias pins", async function () {
    const smallPayload = new Uint8Array(16 * 1024);
    for (let i = 0; i < smallPayload.length; i++) smallPayload[i] = (i * 31 + 7) & 0xff;
    const largePayload = new Uint8Array(300 * 1024); // > 256 KiB multi-chunk!
    for (let i = 0; i < largePayload.length; i++) largePayload[i] = (i * 17 + 13) & 0xff;

    const smallCidV0 = await computeIpfsCidV0(smallPayload);
    const smallCidV1Raw = await computeIpfsCidV1(smallPayload, 0x55, MULTIHASH_SHA2_256);
    const largeCidV0 = await computeIpfsCidV0(largePayload);
    const largeCidV1Raw = await computeIpfsCidV1(largePayload, 0x55, MULTIHASH_SHA2_256);
    expect(smallCidV0).to.not.equal(smallCidV1Raw);
    expect(largeCidV0).to.not.equal(largeCidV1Raw);

    const pyCrossCodec = `
import base64, hashlib, json, os, sqlite3, sys, tempfile, threading, time, urllib.error, urllib.request
from eth_account import Account
from eth_account.messages import encode_defunct
import deploy.ipfs_access_gateway as gw

SMALL_CID_V0, SMALL_CID_V1, LARGE_CID_V0, LARGE_CID_V1 = sys.argv[1:5]
CHAIN_ID = 31337
REGISTRY = "0x1111111111111111111111111111111111111111"
ALICE = Account.from_key("0x" + "11" * 32)
BOB   = Account.from_key("0x" + "22" * 32)

SMALL_BYTES = bytes((i * 31 + 7) & 0xff for i in range(16 * 1024))
LARGE_BYTES = bytes((i * 17 + 13) & 0xff for i in range(300 * 1024))
SMALL_SHA = hashlib.sha256(SMALL_BYTES).hexdigest()
LARGE_SHA = hashlib.sha256(LARGE_BYTES).hexdigest()
SUM_BYTES = b"SHARED_CROSS_CODEC_SUMMARY_PDF_BYTES"
SUM_SHA   = hashlib.sha256(SUM_BYTES).hexdigest()
SUM_CID_V0 = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
SUM_CID_V1 = "bafkreihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"

# Verify canonical multihashes truly differ across dag-pb CIDv0 vs raw-leaves CIDv1!
assert gw.extract_canonical_multihash(SMALL_CID_V0) != gw.extract_canonical_multihash(SMALL_CID_V1)
assert gw.extract_canonical_multihash(LARGE_CID_V0) != gw.extract_canonical_multihash(LARGE_CID_V1)

def sign_upload(acct, payload_bytes, ts, nonce):
    sha = hashlib.sha256(payload_bytes).hexdigest()
    msg = gw.build_siwe_upload_message(CHAIN_ID, REGISTRY, sha, acct.address, ts, nonce)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    return {
        "Content-Type": "application/octet-stream",
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
        "X-GenoChain-Content-Sha256": sha,
    }

class CrossCodecReg:
    def __init__(self):
        self.datasets = []
        self.events = []
    def is_connected(self): return True
    def get_block_number(self): return 120
    def get_all_datasets(self): return list(self.datasets)
    def get_genomic_data(self, d):
        for ds in self.datasets:
            if ds["dataId"] == int(d): return ds
        raise KeyError("DataNotFound")
    def has_active_access(self, d, buyer): return False
    def get_status_updated_events(self, a, b): return list(self.events)

class CrossCodecKubo:
    def __init__(self):
        self.written_blocks = {}
        self.pins = {}
        self.write_calls = 0
        self.gc_runs = 0
    def health_check(self): return True
    def add_stream(self, stream, filename, content_length, cid_version=1, pin=True, only_hash=False):
        data = stream.read(content_length)
        if data == SMALL_BYTES:
            cid = SMALL_CID_V1
        elif data == LARGE_BYTES:
            cid = LARGE_CID_V1
        elif data == SUM_BYTES:
            cid = SUM_CID_V1
        else:
            raise ValueError("unexpected payload")
        if only_hash:
            return {"cid": cid, "size": len(data)}
        self.write_calls += 1
        self.written_blocks[cid] = data
        if pin:
            self.pins[cid] = len(data)
        return {"cid": cid, "size": len(data)}
    def unpin_cid(self, cid):
        return self.pins.pop(cid, None) is not None
    def list_recursive_pins(self):
        return list(self.pins.keys())
    def run_gc(self):
        self.gc_runs += 1
        for c in list(self.written_blocks.keys()):
            if c not in self.pins:
                self.written_blocks.pop(c, None)
        return True

with tempfile.TemporaryDirectory() as td:
    db_path = os.path.join(td, "legacy_migrated.sqlite")
    # 1. Seed a legacy SQLite DB WITHOUT sha256 columns to verify backward-compatible ALTER TABLE migration!
    legacy_conn = sqlite3.connect(db_path)
    legacy_conn.execute("CREATE TABLE tracked_pins (cid TEXT PRIMARY KEY, multihash TEXT NOT NULL, size_bytes INTEGER NOT NULL, pinned_at INTEGER NOT NULL)")
    legacy_conn.execute("CREATE TABLE upload_provenance (multihash TEXT PRIMARY KEY, uploader TEXT NOT NULL, created_at REAL NOT NULL)")
    legacy_conn.execute("CREATE TABLE pending_uploads (cid TEXT PRIMARY KEY, multihash TEXT NOT NULL, uploader TEXT NOT NULL, size_bytes INTEGER NOT NULL, uploaded_at INTEGER NOT NULL)")
    legacy_conn.commit()
    legacy_conn.close()

    reg = CrossCodecReg()
    kubo = CrossCodecKubo()
    now_ts = int(time.time())
    # Seed #1 (<= 256 KiB dag-pb CIDv0) and Seed #2 (> 256 KiB multi-chunk dag-pb CIDv0) owned by ALICE
    reg.datasets = [
        {
            "dataId": 1, "tokenId": 1, "currentOwner": ALICE.address, "originalCreator": ALICE.address,
            "rawDataHash": "0x" + SMALL_SHA, "summaryHash": SUM_SHA, "metadataHash": "",
            "rawCid": SMALL_CID_V0, "summaryCid": SUM_CID_V0, "metadataCid": "", "status": 0,
        },
        {
            "dataId": 2, "tokenId": 2, "currentOwner": ALICE.address, "originalCreator": ALICE.address,
            "rawDataHash": "0x" + LARGE_SHA, "summaryHash": "", "metadataHash": "",
            "rawCid": LARGE_CID_V0, "summaryCid": "", "metadataCid": "", "status": 0,
        },
    ]
    kubo.pins[SMALL_CID_V0] = len(SMALL_BYTES)
    kubo.pins[LARGE_CID_V0] = len(LARGE_BYTES)

    srv = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
        registry_adapter=reg, kubo_adapter=kubo, state_db_path=db_path,
        upload_policy="open-dev", now_fn=lambda: now_ts, min_forced_refresh_sec=0.25,
    )
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # 2. Bob attempts cross-codec re-upload of BOTH <=256 KiB (Seed #1) AND >256 KiB multi-chunk (Seed #2) -> MUST 403 with 0 Kubo writes!
        for label, payload, v1_cid, nonce_s in (
            ("small-16kib-cross-codec", SMALL_BYTES, SMALL_CID_V1, "r1806nbobsmall00001"),
            ("large-300kib-multichunk-cross-codec", LARGE_BYTES, LARGE_CID_V1, "r1806nboblarge00001"),
            ("summary-hash-cross-codec", SUM_BYTES, SUM_CID_V1, "r1806nbobsum0000001"),
        ):
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v0/upload",
                data=payload, headers=sign_upload(BOB, payload, now_ts, nonce_s), method="POST",
            )
            st = None
            try:
                urllib.request.urlopen(req, timeout=5)
            except urllib.error.HTTPError as e:
                st = e.code
            assert st == 403, f"{label} expected 403, got {st}"
            assert v1_cid not in kubo.pins and v1_cid not in kubo.written_blocks, f"{label} wrote block to Kubo!"
        assert kubo.write_calls == 0, f"Cross-codec 403 rejections wrote {kubo.write_calls} blocks to Kubo!"
        assert srv.gateway_upload_limiter.get_upload_provenance(gw.extract_canonical_multihash(SMALL_CID_V1)) is None
        assert srv.gateway_upload_limiter.get_upload_provenance(gw.extract_canonical_multihash(LARGE_CID_V1)) is None

        # 3. ALICE uploads her own cross-codec CIDv1 copy of Seed #1 while Active -> succeeds (200) and records sha256 in tracked_pins!
        req_ok = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload",
            data=SMALL_BYTES, headers=sign_upload(ALICE, SMALL_BYTES, now_ts, "r1806nalicev100001"), method="POST",
        )
        with urllib.request.urlopen(req_ok, timeout=5) as r_ok:
            assert r_ok.status == 200
        assert SMALL_CID_V1 in kubo.pins

        # 4. ALICE revokes Seed #1 (GDPR Art. 17 status=2) -> even WITHOUT catalog_index.invalidate() (warm 60s TTL!),
        #    re-upload MUST reject 403 via authoritative refresh, and reconciler MUST unpin BOTH CIDv0 AND cross-codec CIDv1!
        reg.datasets[0]["status"] = 2
        writes_before_stale = kubo.write_calls
        req_stale = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload",
            data=SMALL_BYTES, headers=sign_upload(ALICE, SMALL_BYTES, now_ts, "r1806nalicestale01"), method="POST",
        )
        st_stale = None
        try:
            urllib.request.urlopen(req_stale, timeout=5)
        except urllib.error.HTTPError as e:
            st_stale = e.code
        assert st_stale == 403, f"Warm-cache post-GDPR upload expected 403 without invalidate(), got {st_stale}"
        assert kubo.write_calls == writes_before_stale, "Warm-cache post-GDPR upload wrote to Kubo!"

        reg.events.append({"dataId": 1, "newStatus": 2, "blockNumber": 119})
        rec = gw.GdprErasureReconciler(
            reg, kubo, start_block=115, db_path=db_path, catalog_index=srv.gateway_catalog_index,
        )
        try:
            r_gdpr = rec.reconcile_once()
            assert SMALL_CID_V0 not in kubo.pins, f"CIDv0 still pinned after GDPR erasure: {kubo.pins}"
            assert SMALL_CID_V1 not in kubo.pins, f"Cross-codec CIDv1 alias survived GDPR erasure: {kubo.pins}"
            assert r_gdpr["gcRan"] is True
        finally:
            rec.close()

        # 5. Post-revocation cross-codec re-upload (by BOB OR ALICE) MUST reject 403 with 0 Kubo writes & 0 provenance resurrection!
        writes_pre_rev = kubo.write_calls
        for who, n_rev in ((BOB, "r1806nbobrev0000001"), (ALICE, "r1806nalicerev00001")):
            req_rev = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v0/upload",
                data=SMALL_BYTES, headers=sign_upload(who, SMALL_BYTES, now_ts, n_rev), method="POST",
            )
            st_rev = None
            try:
                urllib.request.urlopen(req_rev, timeout=5)
            except urllib.error.HTTPError as e:
                st_rev = e.code
            assert st_rev == 403, f"Post-GDPR cross-codec upload expected 403, got {st_rev}"
        assert kubo.write_calls == writes_pre_rev, "Post-GDPR cross-codec upload wrote to Kubo!"
        assert srv.gateway_upload_limiter.get_upload_provenance(gw.extract_canonical_multihash(SMALL_CID_V1)) is None

        # 6. Cross-owner rawDataHash GDPR sabotage defense: BOB copies ALICE's active Seed #2 rawDataHash into dummy #3 & revokes #3!
        #    ALICE's cross-codec LARGE_CID_V1 pin AND tracked_pins row MUST survive 100% intact!
        req_alice_l = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload",
            data=LARGE_BYTES, headers=sign_upload(ALICE, LARGE_BYTES, now_ts, "r1806nalicelarge01"), method="POST",
        )
        with urllib.request.urlopen(req_alice_l, timeout=5) as r_al:
            assert r_al.status == 200
        assert LARGE_CID_V1 in kubo.pins
        reg.datasets.append({
            "dataId": 3, "tokenId": 3, "currentOwner": BOB.address, "originalCreator": BOB.address,
            "rawDataHash": "0x" + LARGE_SHA, "summaryHash": "", "metadataHash": "",
            "rawCid": SUM_CID_V0, "summaryCid": "", "metadataCid": "", "status": 2,
        })
        reg.events.append({"dataId": 3, "newStatus": 2, "blockNumber": 120})
        rec_sab = gw.GdprErasureReconciler(
            reg, kubo, start_block=120, db_path=db_path, catalog_index=srv.gateway_catalog_index,
        )
        try:
            rec_sab.reconcile_once()
        finally:
            rec_sab.close()
        assert LARGE_CID_V0 in kubo.pins and LARGE_CID_V1 in kubo.pins, "Attacker dummy rawDataHash revoke wiped Alice's active pins!"
        chk_conn = sqlite3.connect(db_path)
        tp_cnt = chk_conn.execute("SELECT COUNT(*) FROM tracked_pins WHERE sha256 = ?", (LARGE_SHA,)).fetchone()[0]
        chk_conn.close()
        assert tp_cnt >= 1, "Attacker dummy rawDataHash revoke wiped Alice's tracked_pins accounting!"

        # 7. Pre-existing unauthorized attacker cross-codec alias anchored at #14 MUST be unpinned when ALICE revokes Seed #2!
        #    AND even if an attacker front-ran dataId=0/earlier active dataset with the same rawDataHash, gdpr_erased_shas
        #    tombstone keeps sha_revoked=True after upload_provenance flush!
        db_alias = os.path.join(td, "preexisting_alias.sqlite")
        kubo_al = CrossCodecKubo()
        kubo_al.pins = {SMALL_CID_V0: len(SMALL_BYTES), SMALL_CID_V1: len(SMALL_BYTES)}
        lim_al = gw.UploadRateLimiter(db_path=db_alias)
        try:
            lim_al.record_pending_upload(SMALL_CID_V1, BOB.address, len(SMALL_BYTES), now_ts, content_sha256=SMALL_SHA)
            reg_al = CrossCodecReg()
            reg_al.datasets = [
                {
                    "dataId": 1, "tokenId": 1, "currentOwner": ALICE.address, "originalCreator": ALICE.address,
                    "rawDataHash": "0x" + SMALL_SHA, "summaryHash": "", "metadataHash": "",
                    "rawCid": SMALL_CID_V0, "summaryCid": "", "metadataCid": "", "status": 2,
                },
                {
                    "dataId": 14, "tokenId": 14, "currentOwner": BOB.address, "originalCreator": BOB.address,
                    "rawDataHash": "0x" + "cd" * 32, "summaryHash": "", "metadataHash": "",
                    "rawCid": SMALL_CID_V1, "summaryCid": "", "metadataCid": "", "status": 0,
                },
            ]
            reg_al.events = [{"dataId": 1, "newStatus": 2, "blockNumber": 119}]
            rec_al = gw.GdprErasureReconciler(reg_al, kubo_al, start_block=115, db_path=db_alias)
            try:
                rec_al.reconcile_once()
            finally:
                rec_al.close()
            assert SMALL_CID_V0 not in kubo_al.pins and SMALL_CID_V1 not in kubo_al.pins, "Pre-existing attacker cross-codec alias survived Victim GDPR revoke!"
            assert lim_al.get_upload_provenance(gw.extract_canonical_multihash(SMALL_CID_V1)) is None, "Unauthorized attacker cross-codec provenance survived GDPR repo/gc!"
            assert lim_al.get_erased_sha_owner(SMALL_SHA) == ALICE.address.lower()
            # Even if attacker had front-run an earlier active dataset with SMALL_SHA, tombstone keeps it revoked!
            reg_al.datasets = [
                {
                    "dataId": 1, "tokenId": 1, "currentOwner": BOB.address, "originalCreator": BOB.address,
                    "rawDataHash": "0x" + SMALL_SHA, "summaryHash": "", "metadataHash": "",
                    "rawCid": SUM_CID_V0, "summaryCid": "", "metadataCid": "", "status": 0,
                },
                {
                    "dataId": 2, "tokenId": 2, "currentOwner": ALICE.address, "originalCreator": ALICE.address,
                    "rawDataHash": "0x" + SMALL_SHA, "summaryHash": "", "metadataHash": "",
                    "rawCid": SMALL_CID_V0, "summaryCid": "", "metadataCid": "", "status": 2,
                },
            ]
            cat_al = gw.PublicMetadataCatalogIndex(
                reg_al,
                provenance_lookup=lim_al.get_upload_provenance,
                sha_provenance_lookup=lim_al.get_upload_provenance_by_sha,
                erased_sha_lookup=lim_al.get_erased_sha_owner,
            )
            cat_al.refresh_now()
            assert cat_al.is_revoked_sha(SMALL_SHA) is True, "Front-runner hijacked revoked_shas after GDPR provenance flush!"
        finally:
            lim_al.close()
    finally:
        srv.shutdown(); srv.server_close()

print("R18_06N_CROSS_CODEC_PROVENANCE_AND_GDPR_OK")
`;
    const out = execFileSync(
      resolvePythonBin(),
      ["-c", pyCrossCodec, smallCidV0, smallCidV1Raw, largeCidV0, largeCidV1Raw],
      { encoding: "utf8", timeout: 45000 }
    );
    expect(out).to.include("R18_06N_CROSS_CODEC_PROVENANCE_AND_GDPR_OK");
  });

  // =========================================================================
  // R18-06o: Private IPFS Gateway Upload Routing Precedence & Fail-Closed Guard (Teamwork F-01 + F-08)
  // =========================================================================
  it("R18-06o: routes uploads exclusively to Private IPFS Gateway (bypassing Pinata) and never falls back to Pinata or raw Kubo RPC on errors", async function () {
    const [, uploader] = await ethers.getSigners();
    const origFetch = globalThis.fetch;
    const origGw = process.env.IPFS_GATEWAY;
    const origRpc = process.env.IPFS_RPC;

    const observedUrls = [];
    let gatewayMode = "ok";
    const mockPrivateGw = "https://private-ipfs.genochain.example";
    const fakeRegistry = "0x1111111111111111111111111111111111111111";

    process.env.IPFS_GATEWAY = mockPrivateGw;
    process.env.IPFS_RPC = "http://127.0.0.1:5001"; // Deliberately set alongside Private Gateway!
    setPinataJwt("mock-pinata-jwt-must-never-be-called");

    globalThis.fetch = async (url, init) => {
      const sUrl = String(url);
      observedUrls.push(sUrl);
      if (sUrl.includes("pinata.cloud") || sUrl.includes("127.0.0.1:5001")) {
        throw new Error(`FORBIDDEN FALLBACK LEAK TO ${sUrl}`);
      }
      if (gatewayMode === "network_error") {
        throw new TypeError("Simulated Private Gateway network error");
      }
      if (gatewayMode === "502") {
        return new Response(JSON.stringify({ error: "Gateway 502 outage" }), {
          status: 502,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (gatewayMode === "403") {
        return new Response(JSON.stringify({ error: "Provenance hijack blocked" }), {
          status: 403,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (gatewayMode === "malformed_200") {
        return new Response("<html>502 Bad Gateway proxy page</html>", {
          status: 200,
          headers: { "Content-Type": "text/html" },
        });
      }
      if (gatewayMode === "missing_cid_200") {
        return new Response(JSON.stringify({ ok: true }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      // IPFS-05: Compute authentic CIDv0 of uploaded body so local CID recomputation check succeeds on happy path
      const bodyBytes = init?.body instanceof Uint8Array
        ? init.body
        : typeof init?.body === "string"
          ? new TextEncoder().encode(init.body)
          : new Uint8Array(0);
      const validMockCid = await computeIpfsCidV0(bodyBytes);
      return new Response(JSON.stringify({ cid: validMockCid, size: bodyBytes.byteLength || 12 }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    };

    try {
      const authOpts = {
        signer: uploader,
        account: uploader.address,
        chainId: 31337,
        registryAddress: fakeRegistry,
      };
      const sampleBytes = new Uint8Array([1, 2, 3, 4, 5, 6]);
      const sampleMeta = { id: "r1806o-meta", metaData: { phenopacketSchemaVersion: "2.0.0" } };

      // 1. Happy path: ALL upload paths route FIRST & EXCLUSIVELY to Private Gateway (0 Pinata, 0 Kubo RPC)
      const r1 = await uploadEncryptedRawData(sampleBytes, "cohort_raw", "explicit-pinata-jwt-ignored", authOpts);
      const r2 = await uploadEncryptedSummaryReport(sampleBytes, "cohort_pdf", "explicit-pinata-jwt-ignored", authOpts);
      const r3 = await uploadPhenopacketMetadata(sampleMeta, "explicit-pinata-jwt-ignored", authOpts);
      expect(r1.pinnedOn).to.equal("private-gateway");
      expect(r2.pinnedOn).to.equal("private-gateway");
      expect(r3.pinnedOn).to.equal("private-gateway");
      expect(observedUrls.length).to.equal(3);
      expect(observedUrls.every((u) => u === `${mockPrivateGw}/api/v0/upload`)).to.be.true;

      // 2. Fail-closed on 502, 403, network error, malformed 200 HTML, AND 200 JSON missing cid even when BOTH VITE_KUBO_RPC/IPFS_RPC & Pinata JWT are set!
      for (const mode of ["502", "403", "network_error", "malformed_200", "missing_cid_200"]) {
        gatewayMode = mode;
        for (const fn of [
          () => uploadEncryptedRawData(sampleBytes, "raw", "explicit-jwt", authOpts),
          () => uploadEncryptedSummaryReport(sampleBytes, "pdf", "explicit-jwt", authOpts),
          () => uploadPhenopacketMetadata(sampleMeta, "explicit-jwt", authOpts),
          () => uploadToPrivateGateway(sampleBytes, "direct.enc", "application/octet-stream", authOpts),
        ]) {
          let caught = null;
          try {
            await fn();
          } catch (err) {
            caught = err;
          }
          expect(caught, `Expected fail-closed throw on ${mode}`).to.not.be.null;
          expect(caught.privateGatewayFailClosed).to.equal(true);
          if (mode === "403") expect(caught.nonRetryable).to.equal(true);
        }
      }

      // 3. Missing signer/registryAddress when Private Gateway configured MUST ALSO fail closed (0 Pinata/Kubo calls)
      gatewayMode = "ok";
      let missingAuthErr = null;
      try {
        await uploadEncryptedRawData(sampleBytes, "noauth", "explicit-jwt", {});
      } catch (err) {
        missingAuthErr = err;
      }
      expect(missingAuthErr).to.not.be.null;
      expect(missingAuthErr.privateGatewayFailClosed).to.equal(true);

      // Assert ZERO requests ever touched Pinata Cloud or unauthenticated 127.0.0.1:5001 Kubo RPC
      expect(observedUrls.some((u) => u.includes("pinata.cloud") || u.includes("127.0.0.1:5001"))).to.be.false;
    } finally {
      globalThis.fetch = origFetch;
      setPinataJwt("");
      if (origGw === undefined) delete process.env.IPFS_GATEWAY;
      else process.env.IPFS_GATEWAY = origGw;
      if (origRpc === undefined) delete process.env.IPFS_RPC;
      else process.env.IPFS_RPC = origRpc;
    }
  });

  // =========================================================================
  // R18-06p: Gateway Atomic Rollback, Fail-Closed None, list_recursive_pins Retry,
  //          GC Generation Race, Download NonceStore 429, 502 Nonce/Quota Preservation & Creator Fallback
  // =========================================================================
  it("R18-06p: enforces atomic rollback guard & None fail-closed, list_recursive_pins retry, GC generation preservation, download NonceStore 429, 502 nonce/quota preservation & cold creator auth", async function () {
    const pyPhase7 = `
import hashlib, http.client, http.server, json, os, sqlite3, tempfile, threading, time, urllib.error, urllib.request
from eth_account import Account
from eth_account.messages import encode_defunct
import deploy.ipfs_access_gateway as gw

CHAIN_ID = 31337
REGISTRY = "0x1111111111111111111111111111111111111111"
ALICE   = Account.from_key("0x" + "11" * 32)
BUYER2  = Account.from_key("0x" + "22" * 32)
CHARLIE = Account.from_key("0x" + "33" * 32)

CID_RB_RACE = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
CID_RB_NONE = "bafybeihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
CID_RB_GRD  = "bafybeibml5uieyxa5tufngvg7fgwbkwvlsuntwbxgtskoqynbt7wlchmfm"
CID_OUT_502 = "bafybeiczsscdsbs7ffqz55asqdf3smv6klcw3gofszvwlyarci47bgf354"
CID_DL_SAT  = "bafybeiemxf5abjwjbikoz4mc3a3dla6ual3jsgpdr4cjr3oz3evfyavhwq"
CID_GDPR_P  = "bafybeigvgzoolc3drupxhlevdp2ugqcrbcsqfmcek2zxiw5wctk3xjpjwy"
CID_GDPR_V0 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
CID_GDPR_V1 = "bafybeie5gq4jcxzmsym6hynw74g3f6v6n7u2k3y7o5b6g5y7o5b6g5y7oe"
CID_SHARED  = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"

B_RB_RACE = b"PHASE7_RB_CONCURRENT_SAME_OWNER"
B_RB_NONE = b"PHASE7_RB_SQLITE_NONE_FAIL_CLOSED"
B_RB_GRD  = b"PHASE7_RB_GUARD_ACTIVE_DURING_UNPIN"
B_OUT_502 = b"Q" * 8000

MAP = {
    B_RB_RACE: CID_RB_RACE,
    B_RB_NONE: CID_RB_NONE,
    B_RB_GRD:  CID_RB_GRD,
    B_OUT_502: CID_OUT_502,
}

def sign_upload(acct, payload_bytes, ts, nonce):
    sha = hashlib.sha256(payload_bytes).hexdigest()
    msg = gw.build_siwe_upload_message(CHAIN_ID, REGISTRY, sha, acct.address, ts, nonce)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    return {
        "Content-Type": "application/octet-stream",
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
        "X-GenoChain-Content-Sha256": sha,
    }

def sign_dl(acct, data_id, cid, ts, nonce):
    msg = gw.build_siwe_auth_message(CHAIN_ID, REGISTRY, data_id, cid, acct.address, ts, nonce)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    return {
        "X-GenoChain-Data-Id": str(data_id),
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
    }

# 1. Verify KuboHttpAdapter.list_recursive_pins() raises on HTTP 500 instead of silently returning []
class FailingPinLsHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a): return
    def do_POST(self):
        self.send_response(500)
        self.end_headers()
        self.wfile.write(b'{"Message":"kubo transient error"}')

fail_kubo_srv = http.server.HTTPServer(("127.0.0.1", 0), FailingPinLsHandler)
threading.Thread(target=fail_kubo_srv.serve_forever, daemon=True).start()
try:
    ka = gw.KuboHttpAdapter(rpc_url=f"http://127.0.0.1:{fail_kubo_srv.server_address[1]}")
    raised_pin_ls = False
    try:
        ka.list_recursive_pins()
    except Exception:
        raised_pin_ls = True
    assert raised_pin_ls, "KuboHttpAdapter.list_recursive_pins() silently swallowed HTTP 500!"
finally:
    fail_kubo_srv.shutdown(); fail_kubo_srv.server_close()

class P7Reg:
    def __init__(self):
        self.datasets = []
        self.events = []
        self.fail_catalog = False
    def is_connected(self): return not self.fail_catalog
    def get_block_number(self): return 200
    def get_all_datasets(self):
        if self.fail_catalog:
            raise RuntimeError("transient rpc outage")
        return list(self.datasets)
    def get_genomic_data(self, d):
        for ds in self.datasets:
            if ds["dataId"] == int(d): return ds
        raise KeyError("DataNotFound")
    def has_active_access(self, d, buyer): return False
    def get_status_updated_events(self, a, b): return list(self.events)

class P7Kubo:
    def __init__(self):
        self.pins = {}
        self.written = {}
        self.fail_pin_ls = False
        self.on_unpin = None
        self.on_gc = None
        self.gc_runs = 0
    def health_check(self): return True
    def add_stream(self, stream, filename, content_length, cid_version=1, pin=True, only_hash=False):
        data = stream.read(content_length)
        cid = MAP[data]
        if only_hash:
            return {"cid": cid, "size": len(data)}
        self.written[cid] = data
        if pin:
            self.pins[cid] = len(data)
        return {"cid": cid, "size": len(data)}
    def unpin_cid(self, cid):
        if callable(self.on_unpin):
            self.on_unpin(cid)
        return self.pins.pop(cid, None) is not None
    def list_recursive_pins(self):
        if self.fail_pin_ls:
            raise RuntimeError("transient kubo pin/ls outage")
        return list(self.pins.keys())
    def cat_cid(self, cid):
        return self.written.get(cid, b"GENO_BYTES")
    def run_gc(self):
        self.gc_runs += 1
        if callable(self.on_gc):
            self.on_gc()
        return True

with tempfile.TemporaryDirectory() as td:
    db_path = os.path.join(td, "phase7.sqlite")
    reg = P7Reg()
    kubo = P7Kubo()
    now_ts = int(time.time())
    reg.datasets = [
        # Dataset #1: originally created by ALICE, NFT transferred to BUYER2
        {
            "dataId": 1, "tokenId": 1,
            "currentOwner": BUYER2.address, "originalCreator": ALICE.address,
            "rawCid": CID_DL_SAT, "summaryCid": CID_SHARED, "metadataCid": "", "status": 0,
        },
        # Dataset #2: owned & created by ALICE sharing CID_SHARED (cold-SQLite creator fallback test)
        {
            "dataId": 2, "tokenId": 2,
            "currentOwner": ALICE.address, "originalCreator": ALICE.address,
            "rawCid": CID_GDPR_P, "summaryCid": CID_SHARED, "metadataCid": "", "status": 0,
        },
        # Dataset #3: owned by attacker CHARLIE spoofing CID_SHARED -> MUST 403
        {
            "dataId": 3, "tokenId": 3,
            "currentOwner": CHARLIE.address, "originalCreator": CHARLIE.address,
            "rawCid": CID_GDPR_V0, "summaryCid": CID_SHARED, "metadataCid": "", "status": 0,
        },
    ]
    kubo.written[CID_DL_SAT] = b"DL_SAT_BYTES"
    kubo.written[CID_SHARED] = b"SHARED_SUMMARY_BYTES"
    nonces = gw.NonceStore(db_path=db_path, max_entries=2, upload_max_entries=10)
    srv = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
        registry_adapter=reg, kubo_adapter=kubo, nonce_store=nonces, state_db_path=db_path,
        upload_policy="open-dev", now_fn=lambda: now_ts, min_forced_refresh_sec=0.25,
        max_upload_bytes_per_hour=10000, max_global_upload_bytes_per_hour=50000, max_total_pinned_bytes=50000,
    )
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # 2. Cold-SQLite fallback creator auth (no upload_provenance row for CID_SHARED):
        #    ALICE (originalCreator of #1) accessing #2 MUST succeed (200); CHARLIE spoofing #3 MUST fail (403)!
        ok_alice, st_alice, _ = gw.authorize_cid_access(
            reg, 2, CID_SHARED, ALICE.address, catalog_index=srv.gateway_catalog_index, provenance_lookup=None,
        )
        assert ok_alice and st_alice == 200, f"Cold creator fallback wrongly blocked originalCreator ALICE: {(ok_alice, st_alice)}"
        ok_charlie, st_charlie, _ = gw.authorize_cid_access(
            reg, 3, CID_SHARED, CHARLIE.address, catalog_index=srv.gateway_catalog_index, provenance_lookup=None,
        )
        assert (not ok_charlie) and st_charlie == 403, f"Cold creator fallback failed to block attacker CHARLIE: {(ok_charlie, st_charlie)}"

        # 3. Download NonceStore fail-closed 429 saturation (max_entries=2): 2x 200, 3rd -> 429, nonce #1 NOT evicted!
        for idx, exp in ((1, 200), (2, 200), (3, 429)):
            n_dl = f"p7dlsatnonce0000{idx}"
            req_dl = urllib.request.Request(
                f"http://127.0.0.1:{port}/ipfs/{CID_DL_SAT}",
                headers=sign_dl(BUYER2, 1, CID_DL_SAT, now_ts, n_dl),
            )
            st_dl = None
            try:
                with urllib.request.urlopen(req_dl, timeout=5) as resp_dl:
                    st_dl = resp_dl.status
            except urllib.error.HTTPError as e:
                st_dl = e.code
            assert st_dl == exp, f"Download saturation #{idx} expected {exp}, got {st_dl}"
        assert nonces.count("download") == 2
        # Replay nonce #1 MUST still be rejected with 401 (proving 0% eviction of unexpired download nonces!)
        req_rep = urllib.request.Request(
            f"http://127.0.0.1:{port}/ipfs/{CID_DL_SAT}",
            headers=sign_dl(BUYER2, 1, CID_DL_SAT, now_ts, "p7dlsatnonce00001"),
        )
        st_rep = None
        try:
            urllib.request.urlopen(req_rep, timeout=5)
        except urllib.error.HTTPError as e:
            st_rep = e.code
        assert st_rep == 401, f"Evicted download nonce replayed with {st_rep} instead of 401!"

        # 4. 502 catalog RPC outage MUST preserve BOTH upload nonce AND byte quota (8000 B vs 10000 B/hr cap),
        #    EVEN when catalog_index already holds a warm pre-outage cache!
        srv.gateway_catalog_index.refresh_now()
        reg.fail_catalog = True
        outage_nonce = "p7502preservednonce1"
        req_502 = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload",
            data=B_OUT_502, headers=sign_upload(ALICE, B_OUT_502, now_ts, outage_nonce), method="POST",
        )
        st_502 = None
        try:
            urllib.request.urlopen(req_502, timeout=5)
        except urllib.error.HTTPError as e:
            st_502 = e.code
        assert st_502 == 502, f"Expected 502 on warm-cache catalog outage, got {st_502}"
        assert nonces.is_used(ALICE.address, outage_nonce, now_ts=now_ts, namespace="upload") is False, "502 outage burned upload nonce!"
        # Recover RPC and retry the EXACT SAME signed request (same nonce, 8000 B) -> MUST return 200 (proves nonce + quota preserved!)
        reg.fail_catalog = False
        srv.gateway_catalog_index.invalidate()
        req_retry = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload",
            data=B_OUT_502, headers=sign_upload(ALICE, B_OUT_502, now_ts, outage_nonce), method="POST",
        )
        with urllib.request.urlopen(req_retry, timeout=5) as resp_retry:
            assert resp_retry.status == 200, f"Retry after 502 failed: {resp_retry.status}"

        # 5a. Atomic rollback TOCTOU elimination via REAL SQLite BEFORE INSERT fault inside UploadRateLimiter.commit():
        #     concurrent same-owner join right before commit() SQLite fault -> verdict=False (NOT unpinned!)
        limiter = srv.gateway_upload_limiter
        mh_race = gw.extract_canonical_multihash(CID_RB_RACE)
        with limiter._lock, gw._sqlite_write_tx(limiter._conn):
            limiter._conn.execute(
                "CREATE TRIGGER fail_tracked_pins_insert BEFORE INSERT ON tracked_pins "
                "BEGIN SELECT RAISE(ABORT, 'simulated sqlite write fault'); END"
            )
        try:
            ok_r1, _, tok1 = limiter.reserve(ALICE.address, len(B_RB_RACE), now_ts)
            ok_r2, _, tok2 = limiter.reserve(ALICE.address, len(B_RB_RACE), now_ts)
            assert ok_r1 and ok_r2
            c1 = limiter.try_claim_upload_provenance(tok1, mh_race, ALICE.address, now_ts=now_ts)
            assert c1[0] and limiter.is_new_unshared_claim(tok1, mh_race) is True
            # Second same-owner request joins claim BEFORE tok1 commits -> atomically revokes tok1 rollback eligibility!
            c2 = limiter.try_claim_upload_provenance(tok2, mh_race, ALICE.address, now_ts=now_ts)
            assert c2[0] and limiter.is_new_unshared_claim(tok1, mh_race) is False
            raised_in_commit = False
            try:
                limiter.commit(
                    tok1, len(B_RB_RACE), now_ts,
                    cid=CID_RB_RACE, multihash=mh_race, content_sha256=hashlib.sha256(B_RB_RACE).hexdigest(),
                    verified_onchain_provenance=(True, None, set()),
                )
            except sqlite3.IntegrityError:
                raised_in_commit = True
            assert raised_in_commit, "Expected real SQLite trigger ABORT inside UploadRateLimiter.commit()!"
            can_rb_shared = limiter.acquire_rollback_eligibility(tok1, mh_race)
            assert can_rb_shared is False, "Shared concurrent claim wrongly permitted rollback inside real commit() fault!"
            limiter.release_rollback_guard(tok1)
            limiter.release(tok2)

            # 5b. Real SQLite commit() fault during HTTP upload: rollback guard stays active DURING _rollback_kubo_block()
            #     (blocking concurrent claims with 503 until unpin finishes!) AND fail-closed 'is False' on None!
            concurrent_during_unpin = []
            mh_grd = gw.extract_canonical_multihash(CID_RB_GRD)
            def _on_unpin_check(cid_u):
                if cid_u == CID_RB_GRD:
                    ok_rt, _, tok_c = limiter.reserve(ALICE.address, len(B_RB_GRD), now_ts)
                    if ok_rt and tok_c:
                        try:
                            res_c = limiter.try_claim_upload_provenance(
                                tok_c, mh_grd, ALICE.address,
                                content_sha256=hashlib.sha256(B_RB_GRD).hexdigest(), now_ts=now_ts,
                            )
                            concurrent_during_unpin.append(res_c[1])
                        finally:
                            limiter.release(tok_c)
            kubo.on_unpin = _on_unpin_check
            req_grd = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v0/upload",
                data=B_RB_GRD, headers=sign_upload(ALICE, B_RB_GRD, now_ts, "p7rbguard00000001"), method="POST",
            )
            try:
                urllib.request.urlopen(req_grd, timeout=5)
            except urllib.error.HTTPError as e:
                assert e.code == 502
            assert concurrent_during_unpin == [503], f"Rollback guard was NOT held during unpin_cid: {concurrent_during_unpin}"
            assert CID_RB_GRD not in kubo.pins

            # Now simulate SQLite read fault returning None on has_persisted_provenance_or_pin -> MUST fail closed (DO NOT UNPIN!)
            orig_has_pers = limiter.has_persisted_provenance_or_pin
            limiter.has_persisted_provenance_or_pin = lambda mh: None
            try:
                req_none = urllib.request.Request(
                    f"http://127.0.0.1:{port}/api/v0/upload",
                    data=B_RB_NONE, headers=sign_upload(ALICE, B_RB_NONE, now_ts, "p7rbnone000000001"), method="POST",
                )
                try:
                    urllib.request.urlopen(req_none, timeout=5)
                except urllib.error.HTTPError as e:
                    assert e.code == 502
                assert CID_RB_NONE in kubo.pins, "Fail-closed violation: unpinned CID when has_persisted_provenance_or_pin returned None!"
            finally:
                limiter.has_persisted_provenance_or_pin = orig_has_pers
        finally:
            kubo.on_unpin = None
            with limiter._lock, gw._sqlite_write_tx(limiter._conn):
                limiter._conn.execute("DROP TRIGGER IF EXISTS fail_tracked_pins_insert")

        # 6. GDPR list_recursive_pins() exception retry + GC generation race preservation
        CID_GDPR_UNIQ = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
        reg.datasets.append({
            "dataId": 4, "tokenId": 4,
            "currentOwner": ALICE.address, "originalCreator": ALICE.address,
            "rawCid": CID_GDPR_UNIQ, "summaryCid": "", "metadataCid": "", "status": 2,
        })
        reg.events.append({"dataId": 4, "newStatus": 2, "blockNumber": 199})
        kubo.pins[CID_GDPR_UNIQ] = 100
        rec = gw.GdprErasureReconciler(reg, kubo, start_block=195, db_path=db_path)
        try:
            # Cycle 1: list_recursive_pins raises -> MUST NOT mark dataId=4 erased or advance last_block!
            kubo.fail_pin_ls = True
            r1 = rec.reconcile_once()
            assert r1["reconcileIncomplete"] is True
            assert 4 not in rec.erased_data_ids, "dataId=4 permanently marked erased despite list_recursive_pins() error!"
            assert rec.last_block == 195, f"last_block advanced past failed reconciliation: {rec.last_block}"

            # Cycle 2: Kubo recovers AND concurrent limiter.mark_gc_pending() fires DURING run_gc()!
            kubo.fail_pin_ls = False
            bumped_once = {"done": False}
            def _bump_gc_midflight():
                if not bumped_once["done"]:
                    bumped_once["done"] = True
                    limiter.mark_gc_pending()
            kubo.on_gc = _bump_gc_midflight
            r2 = rec.reconcile_once()
            assert r2["reconcileIncomplete"] is False
            assert 4 in rec.erased_data_ids and CID_GDPR_UNIQ not in kubo.pins
            assert r2["gcRan"] is True
            assert r2["gcPending"] is True, "Concurrent mark_gc_pending() during run_gc() was overwritten to False!"

            # Cycle 3: No new bumps -> run_gc() executes again and cleanly clears gcPending to False!
            kubo.on_gc = None
            r3 = rec.reconcile_once()
            assert r3["gcRan"] is True and r3["gcPending"] is False
        finally:
            rec.close()
    finally:
        srv.shutdown(); srv.server_close()
        nonces.close()

print("R18_06P_PHASE7_GATEWAY_INVARIANTS_OK")
`;
    const out = execFileSync(resolvePythonBin(), ["-c", pyPhase7], {
      encoding: "utf8",
      timeout: 45000,
    });
    expect(out).to.include("R18_06P_PHASE7_GATEWAY_INVARIANTS_OK");
  });

  // =========================================================================
  // R18-06q: Phase 8 BOOST-H01 (V1/V2A/V2B + Mid-Stream GDPR Commit Rollback + sha_verified Migration),
  //          BOOST-L01 (4 MiB Early-Abort Socket Hygiene), L3-01 (Orphan TTL Recheck) & L3-04 (Dispatcher Renewed Paused/Opt-Out Escrow)
  // =========================================================================
  it("R18-06q: blocks BOOST-H01 V1/V2A/V2B & mid-stream GDPR commit bypass, enforces 4 MiB early-abort JSON hygiene, orphan TTL anchor recheck & dispatcher renewed paused/opted-out escrow tracking", async function () {
    this.timeout(120000);
    const seedBytes = new Uint8Array(12 * 1024);
    for (let i = 0; i < seedBytes.length; i++) seedBytes[i] = (i * 29 + 5) & 0xff;
    const seedCidV0 = await computeIpfsCidV0(seedBytes);
    const seedCidV1 = await computeIpfsCidV1(seedBytes, 0x55, MULTIHASH_SHA2_256);
    expect(seedCidV0).to.not.equal(seedCidV1);

    const pyPhase8Gateway = `
import hashlib, http.client, io, json, os, socket, sqlite3, sys, tempfile, threading, time, urllib.error, urllib.request
from eth_account import Account
from eth_account.messages import encode_defunct
import deploy.ipfs_access_gateway as gw

SEED_CID_V0, SEED_CID_V1 = sys.argv[1:3]
CHAIN_ID = 31337
REGISTRY = "0x1111111111111111111111111111111111111111"
ALICE    = Account.from_key("0x" + "11" * 32)
VICTIM   = Account.from_key("0x" + "22" * 32)
ATTACKER = Account.from_key("0x" + "33" * 32)

SEED_BYTES   = bytes((i * 29 + 5) & 0xff for i in range(12 * 1024))
V1_BYTES     = b"BOOST_H01_V1_VICTIM_PENDING_CIPHERTEXT_PAYLOAD"
V2A_BYTES    = b"BOOST_H01_V2A_VICTIM_ACTIVE_CIPHERTEXT_PAYLOAD"
ATK_D_BYTES  = b"BOOST_H01_ATTACKER_DUMMY_UPLOAD_BYTES_DIFF_HASH"
MID_BYTES    = b"BOOST_H01_MIDSTREAM_GDPR_COMMIT_ROLLBACK_BYTES"
ORPH1_BYTES  = b"TEAMWORK_L301_ORPHAN_PRE_UNPIN_ANCHORED_BYTES"
ORPH2_BYTES  = b"TEAMWORK_L301_ORPHAN_POST_UNPIN_ANCHORED_BYTES"

SEED_SHA  = hashlib.sha256(SEED_BYTES).hexdigest()
V1_SHA    = hashlib.sha256(V1_BYTES).hexdigest()
V2A_SHA   = hashlib.sha256(V2A_BYTES).hexdigest()
ATK_D_SHA = hashlib.sha256(ATK_D_BYTES).hexdigest()
MID_SHA   = hashlib.sha256(MID_BYTES).hexdigest()

CID_V1        = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
CID_V2A       = "bafybeihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
CID_ATK_D     = "bafybeibml5uieyxa5tufngvg7fgwbkwvlsuntwbxgtskoqynbt7wlchmfm"
CID_MID       = "bafybeiczsscdsbs7ffqz55asqdf3smv6klcw3gofszvwlyarci47bgf354"
CID_DUMMY_UNP = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
CID_DUMMY_2A  = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
CID_DUMMY_2B  = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"
CID_ORPH1     = "bafybeiemxf5abjwjbikoz4mc3a3dla6ual3jsgpdr4cjr3oz3evfyavhwq"
CID_ORPH2     = "bafybeigvgzoolc3drupxhlevdp2ugqcrbcsqfmcek2zxiw5wctk3xjpjwy"

BYTES_TO_CID = {
    SEED_BYTES:  SEED_CID_V1,
    V1_BYTES:    CID_V1,
    V2A_BYTES:   CID_V2A,
    ATK_D_BYTES: CID_ATK_D,
    MID_BYTES:   CID_MID,
    ORPH1_BYTES: CID_ORPH1,
    ORPH2_BYTES: CID_ORPH2,
}
CID_TO_BYTES = {v: k for k, v in BYTES_TO_CID.items()}
CID_TO_BYTES[SEED_CID_V0] = SEED_BYTES

def sign_upload(acct, payload_bytes, ts, nonce):
    sha = hashlib.sha256(payload_bytes).hexdigest()
    msg = gw.build_siwe_upload_message(CHAIN_ID, REGISTRY, sha, acct.address, ts, nonce)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    return {
        "Content-Type": "application/octet-stream",
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
        "X-GenoChain-Content-Sha256": sha,
    }

class P8Reg:
    def __init__(self):
        self.datasets = []
        self.events = []
        self.on_get_all = None
    def is_connected(self): return True
    def get_block_number(self): return 300
    def get_all_datasets(self):
        if callable(self.on_get_all):
            self.on_get_all()
        return list(self.datasets)
    def get_genomic_data(self, d):
        for ds in self.datasets:
            if ds["dataId"] == int(d): return ds
        raise KeyError("DataNotFound")
    def has_active_access(self, d, buyer): return False
    def get_status_updated_events(self, a, b): return list(self.events)

class P8Kubo:
    def __init__(self):
        self.pins = {}
        self.written = {}
        self.write_calls = 0
        self.gc_runs = 0
        self.on_pin_write = None
        self.on_unpin = None
    def health_check(self): return True
    def add_stream(self, stream, filename, content_length, cid_version=1, pin=True, only_hash=False):
        data = stream.read(content_length)
        cid = BYTES_TO_CID[data]
        if only_hash:
            return {"cid": cid, "size": len(data)}
        self.write_calls += 1
        self.written[cid] = data
        if pin:
            self.pins[cid] = len(data)
            if callable(self.on_pin_write):
                self.on_pin_write(cid, data)
        return {"cid": cid, "size": len(data)}
    def pin_cid(self, cid):
        self.pins[cid] = len(CID_TO_BYTES.get(cid, b"x"))
        return True
    def unpin_cid(self, cid):
        res = self.pins.pop(cid, None) is not None
        if callable(self.on_unpin):
            self.on_unpin(cid)
        return res
    def list_recursive_pins(self):
        return list(self.pins.keys())
    def cat_cid(self, cid):
        if cid in self.written:
            return self.written[cid]
        if cid in self.pins and cid in CID_TO_BYTES:
            return CID_TO_BYTES[cid]
        raise FileNotFoundError(cid)
    def run_gc(self):
        self.gc_runs += 1
        for c in list(self.written.keys()):
            if c not in self.pins:
                self.written.pop(c, None)
        return True

with tempfile.TemporaryDirectory() as td:
    # ------------------------------------------------------------------
    # 0. Legacy SQLite migration: pre-Phase-8 upload_provenance WITHOUT sha_verified
    #    marks rows matching tracked_pins as sha_verified=1 and backfills as sha_verified=0!
    # ------------------------------------------------------------------
    mig_db = os.path.join(td, "legacy_p7.sqlite")
    mc = sqlite3.connect(mig_db)
    mc.execute("CREATE TABLE tracked_pins (cid TEXT PRIMARY KEY, multihash TEXT NOT NULL, size_bytes INTEGER NOT NULL, pinned_at INTEGER NOT NULL, sha256 TEXT NOT NULL DEFAULT '')")
    mc.execute("CREATE TABLE pending_uploads (cid TEXT PRIMARY KEY, multihash TEXT NOT NULL, uploader TEXT NOT NULL, size_bytes INTEGER NOT NULL, uploaded_at INTEGER NOT NULL, sha256 TEXT NOT NULL DEFAULT '')")
    mc.execute("CREATE TABLE upload_provenance (multihash TEXT PRIMARY KEY, uploader TEXT NOT NULL, created_at REAL NOT NULL, sha256 TEXT NOT NULL DEFAULT '')")
    mh_gw = gw.extract_canonical_multihash(CID_V1)
    mh_bf = gw.extract_canonical_multihash(CID_DUMMY_2B)
    mc.execute("INSERT INTO tracked_pins VALUES(?, ?, ?, ?, ?)", (CID_V1, mh_gw, 100, 1000, V1_SHA))
    mc.execute("INSERT INTO upload_provenance VALUES(?, ?, ?, ?)", (mh_gw, VICTIM.address.lower(), 1000.0, V1_SHA))
    mc.execute("INSERT INTO upload_provenance VALUES(?, ?, ?, ?)", (mh_bf, ATTACKER.address.lower(), 1001.0, SEED_SHA))
    mc.commit()
    mc.close()
    lim_mig = gw.UploadRateLimiter(db_path=mig_db)
    try:
        rows_mig = dict(lim_mig._conn.execute("SELECT multihash, sha_verified FROM upload_provenance").fetchall())
        assert rows_mig[mh_gw] == 1, f"Legacy gateway-uploaded row lost sha_verified=1: {rows_mig}"
        assert rows_mig[mh_bf] == 0, f"Legacy unverified backfill row wrongly promoted to sha_verified=1: {rows_mig}"
    finally:
        lim_mig.close()

    db_path = os.path.join(td, "phase8_gateway.sqlite")
    reg = P8Reg()
    kubo = P8Kubo()
    now_ts = int(time.time())

    # Seed #1 owned by ALICE (cold-seeded into Kubo as dag-pb CIDv0, NOT uploaded through gateway)
    reg.datasets = [
        {
            "dataId": 1, "tokenId": 1,
            "currentOwner": ALICE.address, "originalCreator": ALICE.address,
            "rawDataHash": "0x" + SEED_SHA, "summaryHash": "", "metadataHash": "",
            "rawCid": SEED_CID_V0, "summaryCid": "", "metadataCid": "", "status": 0,
        },
        {
            "dataId": 2, "tokenId": 2,
            "currentOwner": ALICE.address, "originalCreator": ALICE.address,
            "rawDataHash": "0x" + MID_SHA, "summaryHash": "", "metadataHash": "",
            "rawCid": CID_DUMMY_UNP, "summaryCid": "", "metadataCid": "", "status": 0,
        },
    ]
    kubo.pins[SEED_CID_V0] = len(SEED_BYTES)
    kubo.written[SEED_CID_V0] = SEED_BYTES

    srv = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
        registry_adapter=reg, kubo_adapter=kubo, state_db_path=db_path,
        upload_policy="open-dev", now_fn=lambda: now_ts, min_forced_refresh_sec=0.1,
    )
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        def post_upload(acct, payload, nonce):
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v0/upload",
                data=payload, headers=sign_upload(acct, payload, now_ts, nonce), method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=10) as resp:
                    return resp.status, json.loads(resp.read().decode("utf-8"))
            except urllib.error.HTTPError as e:
                return e.code, json.loads(e.read().decode("utf-8"))

        # ------------------------------------------------------------------
        # 1. BOOST-H01 V1: Mempool Front-Run Revoke Before Victim Lands On-Chain
        #    (covers unpinned dummy CID, attacker-uploaded dummy CID, AND Victim-CID copy!)
        # ------------------------------------------------------------------
        st_v1, _ = post_upload(VICTIM, V1_BYTES, "p8v1victimupload00001")
        assert st_v1 == 200 and CID_V1 in kubo.pins
        # Attacker also uploads their own unrelated dummy bytes D so CID_ATK_D IS pinned in Kubo
        st_ad, _ = post_upload(ATTACKER, ATK_D_BYTES, "p8v1atkdummy000000001")
        assert st_ad == 200 and CID_ATK_D in kubo.pins
        # Attacker front-runs & revokes 3 dummy datasets claiming rawDataHash=V1_SHA before Victim lands
        reg.datasets.extend([
            {
                "dataId": 10, "tokenId": 10, "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address,
                "rawDataHash": "0x" + V1_SHA, "summaryHash": "", "metadataHash": "",
                "rawCid": CID_DUMMY_UNP, "summaryCid": "", "metadataCid": "", "status": 2,
            },
            {
                "dataId": 11, "tokenId": 11, "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address,
                "rawDataHash": "0x" + V1_SHA, "summaryHash": "", "metadataHash": "",
                "rawCid": CID_ATK_D, "summaryCid": "", "metadataCid": "", "status": 2,
            },
            {
                "dataId": 12, "tokenId": 12, "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address,
                "rawDataHash": "0x" + V1_SHA, "summaryHash": "", "metadataHash": "",
                "rawCid": CID_V1, "summaryCid": "", "metadataCid": "", "status": 2,
            },
        ])
        reg.events.extend([
            {"dataId": 10, "newStatus": 2, "blockNumber": 295},
            {"dataId": 11, "newStatus": 2, "blockNumber": 296},
            {"dataId": 12, "newStatus": 2, "blockNumber": 297},
        ])
        rec1 = gw.GdprErasureReconciler(
            reg, kubo, start_block=290, db_path=db_path, catalog_index=srv.gateway_catalog_index
        )
        try:
            rec1.reconcile_once()
        finally:
            rec1.close()
        assert CID_V1 in kubo.pins, f"BOOST-H01 V1 FAILED: Attacker front-run revoke destroyed Victim's pending pin!"
        assert srv.gateway_upload_limiter.get_erased_sha_owner(V1_SHA) is None, "BOOST-H01 V1 FAILED: gdpr_erased_shas poisoned!"
        srv.gateway_catalog_index.refresh_now()
        assert srv.gateway_catalog_index.is_revoked_sha(V1_SHA) is False, "BOOST-H01 V1 FAILED: _revoked_shas poisoned!"
        # Victim retains 200; Attacker remains 403 with 0 Kubo writes
        st_v1_re, _ = post_upload(VICTIM, V1_BYTES, "p8v1victimreup0000001")
        assert st_v1_re == 200, f"BOOST-H01 V1 FAILED: Victim locked out with {st_v1_re}!"
        w_before_v1_atk = kubo.write_calls
        st_v1_atk, _ = post_upload(ATTACKER, V1_BYTES, "p8v1atkreup0000000001")
        assert st_v1_atk == 403 and kubo.write_calls == w_before_v1_atk

        # ------------------------------------------------------------------
        # 2. BOOST-H01 V2A: Active Front-Run summaryHash + Backfill + Revoke Against Active Victim Dataset
        # ------------------------------------------------------------------
        st_v2a, _ = post_upload(VICTIM, V2A_BYTES, "p8v2avictimup00000001")
        assert st_v2a == 200 and CID_V2A in kubo.pins
        reg.datasets.extend([
            {
                "dataId": 18, "tokenId": 18, "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address,
                "rawDataHash": "0x" + "ab" * 32, "summaryHash": "0x" + V2A_SHA, "metadataHash": "",
                "rawCid": CID_DUMMY_UNP, "summaryCid": CID_DUMMY_2A, "metadataCid": "", "status": 0,
            },
            {
                "dataId": 19, "tokenId": 19, "currentOwner": VICTIM.address, "originalCreator": VICTIM.address,
                "rawDataHash": "0x" + V2A_SHA, "summaryHash": "", "metadataHash": "",
                "rawCid": CID_V2A, "summaryCid": "", "metadataCid": "", "status": 0,
            },
        ])
        srv.gateway_catalog_index.refresh_now()
        # Verify catalog backfill NEVER attached V2A_SHA or sha_verified=1 to Attacker's dummy CID_DUMMY_2A!
        mh_d2a = gw.extract_canonical_multihash(CID_DUMMY_2A)
        chk_c = sqlite3.connect(db_path)
        row_d2a = chk_c.execute("SELECT uploader, sha256, sha_verified FROM upload_provenance WHERE multihash = ?", (mh_d2a,)).fetchone()
        chk_c.close()
        assert row_d2a is not None and row_d2a[1] == "" and row_d2a[2] == 0, f"BOOST-H01 V2A backfill poisoned upload_provenance: {row_d2a}"
        # Attacker now revokes dataId=18 -> Victim's ACTIVE dataId=19 pin MUST survive 100%!
        for ds in reg.datasets:
            if ds["dataId"] == 18:
                ds["status"] = 2
        reg.events.append({"dataId": 18, "newStatus": 2, "blockNumber": 298})
        rec2a = gw.GdprErasureReconciler(
            reg, kubo, start_block=298, db_path=db_path, catalog_index=srv.gateway_catalog_index
        )
        try:
            rec2a.reconcile_once()
        finally:
            rec2a.close()
        assert CID_V2A in kubo.pins, "BOOST-H01 V2A FAILED: Attacker summaryHash revoke destroyed Victim's ACTIVE Kubo pin!"
        assert srv.gateway_upload_limiter.get_erased_sha_owner(V2A_SHA) is None, "BOOST-H01 V2A FAILED: gdpr_erased_shas poisoned!"
        srv.gateway_catalog_index.refresh_now()
        assert srv.gateway_catalog_index.is_revoked_sha(V2A_SHA) is False

        # Cold-SQLite V2A variant: fresh empty DB where Victim's dataId=19 is Active and Attacker's dataId=18 is Revoked
        cold_db = os.path.join(td, "cold_v2a.sqlite")
        rec_cold = gw.GdprErasureReconciler(reg, kubo, start_block=298, db_path=cold_db)
        try:
            rec_cold.reconcile_once()
        finally:
            rec_cold.close()
        assert CID_V2A in kubo.pins, "BOOST-H01 Cold-SQLite V2A FAILED: Attacker dummy revoke wiped Victim's ACTIVE pin!"

        # ------------------------------------------------------------------
        # 3. BOOST-H01 V2B: Zero-Race Cross-Codec Provenance Bypass Against Existing Active Seed #1
        # ------------------------------------------------------------------
        w_pre_2b = kubo.write_calls
        st_2b_0, _ = post_upload(ATTACKER, SEED_BYTES, "p8v2batkinit0000001")
        assert st_2b_0 == 403 and kubo.write_calls == w_pre_2b
        # Attacker registers Active dataId=20 with summaryHash=SEED_SHA + fresh dummy summaryCid
        reg.datasets.append({
            "dataId": 20, "tokenId": 20, "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address,
            "rawDataHash": "0x" + "ef" * 32, "summaryHash": "0x" + SEED_SHA, "metadataHash": "",
            "rawCid": CID_DUMMY_UNP, "summaryCid": CID_DUMMY_2B, "metadataCid": "", "status": 0,
        })
        srv.gateway_catalog_index.refresh_now()
        st_2b_1, _ = post_upload(ATTACKER, SEED_BYTES, "p8v2batkafterbf0001")
        assert st_2b_1 == 403 and SEED_CID_V1 not in kubo.pins and kubo.write_calls == w_pre_2b, f"BOOST-H01 V2B FAILED: got {st_2b_1}!"
        # Defense-in-depth: even if a raw unverified (sha_verified=0) backfill row is forced into SQLite, STILL 403!
        mh_d2b = gw.extract_canonical_multihash(CID_DUMMY_2B)
        with srv.gateway_upload_limiter._lock, gw._sqlite_write_tx(srv.gateway_upload_limiter._conn):
            srv.gateway_upload_limiter._conn.execute(
                "INSERT OR REPLACE INTO upload_provenance(multihash, uploader, created_at, sha256, sha_verified) VALUES(?, ?, ?, ?, 0)",
                (mh_d2b, ATTACKER.address.lower(), float(now_ts), SEED_SHA),
            )
        st_2b_2, _ = post_upload(ATTACKER, SEED_BYTES, "p8v2batkrawbf000001")
        assert st_2b_2 == 403 and SEED_CID_V1 not in kubo.pins and kubo.write_calls == w_pre_2b, f"BOOST-H01 V2B raw sha_verified=0 bypass: {st_2b_2}!"

        # ------------------------------------------------------------------
        # 4. Mid-Stream UploadRateLimiter.commit() GDPR Erasure Recheck & Clean Rollback
        # ------------------------------------------------------------------
        def _midstream_gdpr(cid_written, _data):
            if cid_written == CID_MID:
                with srv.gateway_upload_limiter._lock, gw._sqlite_write_tx(srv.gateway_upload_limiter._conn):
                    srv.gateway_upload_limiter._conn.execute(
                        "INSERT OR REPLACE INTO gdpr_erased_shas(sha256, canonical_owner, erased_at) VALUES(?, ?, ?)",
                        (MID_SHA, ALICE.address.lower(), now_ts + 1),
                    )
        kubo.on_pin_write = _midstream_gdpr
        try:
            st_mid, body_mid = post_upload(ALICE, MID_BYTES, "p8midstreamgdpr00001")
            assert st_mid == 403, f"Mid-stream GDPR commit expected 403, got {st_mid} ({body_mid})"
            assert CID_MID not in kubo.pins, "Mid-stream GDPR rollback failed to unpin newly pinned CID!"
        finally:
            kubo.on_pin_write = None

        # ------------------------------------------------------------------
        # 5. BOOST-L01 / L3-02 / H-09:
        #    - Eligible caller 4 MiB early-abort (after eligible_ok==True -> bounded <=0.5s active drain)
        #      returns clean HTTP 400 JSON with zero TCP RST!
        #    - Unauthenticated 4 MiB early-abort (bad nonce -> 401) enforces stricter H-09 invariant:
        #      strictly 0ms non-blocking kernel drain (<= 64 KiB) + SHUT_WR (zero worker starvation).
        #    - Chunked Unterminated/Oversized Trailer Returns HTTP 400.
        # ------------------------------------------------------------------
        big_4mib = b"A" * (4 * 1024 * 1024)
        # 5a. Eligible caller (ALICE) early-abort after eligibility (quota 429 -> bounded <=0.5s active drain, 0 TCP RST!)
        elig_4m_hdrs = sign_upload(ALICE, big_4mib, now_ts, "p8elig4mearlyabort1")
        req_4m = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload",
            data=big_4mib, headers=elig_4m_hdrs, method="POST",
        )
        st_4m = None
        body_4m = None
        orig_max_bph = srv.gateway_upload_limiter._max_bytes
        srv.gateway_upload_limiter._max_bytes = 1024 * 1024  # 1 MiB < 4 MiB -> eligible 429 early-abort!
        try:
            urllib.request.urlopen(req_4m, timeout=15)
        except urllib.error.HTTPError as e:
            st_4m = e.code
            body_4m = json.loads(e.read().decode("utf-8"))
        finally:
            srv.gateway_upload_limiter._max_bytes = orig_max_bph
        assert st_4m == 429 and isinstance(body_4m, dict) and "error" in body_4m, f"BOOST-L01 4MiB eligible early-abort failed: {(st_4m, body_4m)}"

        # 5b. Unauthenticated 4 MiB early-abort (bad nonce -> 401) MUST reject immediately via 0ms non-blocking drain (H-09)
        bad_hdrs = sign_upload(ALICE, big_4mib, now_ts, "short")  # invalid nonce (<16 chars) -> early 401!
        s_unauth_4m = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            t_u0 = time.monotonic()
            s_unauth_4m.sendall(
                (
                    f"POST /api/v0/upload HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: {len(big_4mib)}\\r\\n"
                    + "".join(f"{k}: {v}\\r\\n" for k, v in bad_hdrs.items())
                    + "\\r\\n"
                ).encode("ascii")
            )
            s_unauth_4m.settimeout(2.0)
            resp_u4m = s_unauth_4m.recv(4096)
            dt_u4m = time.monotonic() - t_u0
            assert b"401" in resp_u4m and dt_u4m < 0.2, f"H-09 unauth 4MiB 401 stalled: dt={dt_u4m:.3f}s resp={resp_u4m[:80]}"
        finally:
            s_unauth_4m.close()

        # Oversized chunked trailer line (> 4096 bytes) MUST fail closed with HTTP 400
        chunk_body_bytes = b"OK_CHUNK"
        chunk_sha = hashlib.sha256(chunk_body_bytes).hexdigest()
        ch_hdrs = sign_upload(ALICE, chunk_body_bytes, now_ts, "p8chunkbadtrailer01")
        cc = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
        cc.putrequest("POST", "/api/v0/upload")
        cc.putheader("Transfer-Encoding", "chunked")
        for hk, hv in ch_hdrs.items():
            cc.putheader(hk, hv)
        cc.endheaders()
        cc.send(f"{len(chunk_body_bytes):x}\\r\\n".encode("ascii") + chunk_body_bytes + b"\\r\\n0\\r\\n" + (b"X" * 5000) + b"\\r\\n\\r\\n")
        resp_ch = cc.getresponse()
        st_ch = resp_ch.status
        resp_ch.read()
        cc.close()
        assert st_ch == 400, f"Malformed oversized chunked trailer expected 400, got {st_ch}"

        # ------------------------------------------------------------------
        # 6. Teamwork L3-01: Orphan-Pin TTL Recheck (Pre-Unpin & Post-Unpin Concurrent On-Chain Anchor)
        # ------------------------------------------------------------------
        st_o1, _ = post_upload(VICTIM, ORPH1_BYTES, "p8l301orphanpre0001")
        st_o2, _ = post_upload(VICTIM, ORPH2_BYTES, "p8l301orphanpost001")
        assert st_o1 == 200 and st_o2 == 200
        assert CID_ORPH1 in kubo.pins and CID_ORPH2 in kubo.pins

        # Simulate: initial _collect_anchored_owners_by_mh() sees neither anchored;
        # on the 2nd get_all_datasets() call (pre-unpin recheck for CID_ORPH1), CID_ORPH1 becomes anchored;
        # during unpin_cid(CID_ORPH2), CID_ORPH2 becomes anchored on-chain -> post-unpin recheck restores pin!
        get_all_calls = [0]
        def _on_get_all():
            get_all_calls[0] += 1
            if get_all_calls[0] == 2:
                reg.datasets.append({
                    "dataId": 30, "tokenId": 30, "currentOwner": VICTIM.address, "originalCreator": VICTIM.address,
                    "rawCid": CID_ORPH1, "summaryCid": "", "metadataCid": "", "status": 0,
                })
        def _on_unpin_orphan(cid_u):
            if cid_u == CID_ORPH2:
                reg.datasets.append({
                    "dataId": 31, "tokenId": 31, "currentOwner": VICTIM.address, "originalCreator": VICTIM.address,
                    "rawCid": CID_ORPH2, "summaryCid": "", "metadataCid": "", "status": 0,
                })
        reg.on_get_all = _on_get_all
        kubo.on_unpin = _on_unpin_orphan
        rec_orp = gw.GdprErasureReconciler(
            reg, kubo, start_block=300, db_path=db_path, orphan_pin_ttl_sec=3600, now_fn=lambda: now_ts + 4000
        )
        try:
            unp_list = rec_orp.reconcile_orphan_uploads()
        finally:
            reg.on_get_all = None
            kubo.on_unpin = None
            rec_orp.close()
        assert CID_ORPH1 not in unp_list and CID_ORPH1 in kubo.pins, f"L3-01 pre-unpin anchor recheck failed: {unp_list}"
        assert CID_ORPH2 not in unp_list and CID_ORPH2 in kubo.pins, f"L3-01 post-unpin anchor recovery failed: {unp_list}"
        assert srv.gateway_upload_limiter.get_upload_provenance(gw.extract_canonical_multihash(CID_ORPH1)) == VICTIM.address.lower()
        assert srv.gateway_upload_limiter.get_upload_provenance(gw.extract_canonical_multihash(CID_ORPH2)) == VICTIM.address.lower()

        # ------------------------------------------------------------------
        # 7. Cross-Dataset Arbitrary Active-Pin Destruction & Booby-Trap Defense
        #    (Attacker pairs summaryHash=H_ATK_D with summaryCid=SEED_CID_V0 / CID_V1 and revokes;
        #     AND plants summaryHash=V2A_SHA with summaryCid=SEED_CID_V0 so Victim revoking #19
        #     cannot booby-trap ALICE's active Seed #1 pin — tested warm AND cold minimal!)
        # ------------------------------------------------------------------
        # Ensure Victim's pending CID_V1 and Attacker's CID_ATK_D are freshly pinned after Step 6's +4000s orphan GC
        st_x_v, _ = post_upload(VICTIM, V1_BYTES, "p8xdsvictimpend0001")
        st_x_a, _ = post_upload(ATTACKER, ATK_D_BYTES, "p8xdsatkdummy000001")
        assert st_x_v == 200 and st_x_a == 200
        assert SEED_CID_V0 in kubo.pins and CID_V1 in kubo.pins and CID_ATK_D in kubo.pins
        reg.datasets.extend([
            {
                "dataId": 40, "tokenId": 40, "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address,
                "rawDataHash": "0x" + ATK_D_SHA, "summaryHash": "", "metadataHash": "",
                "rawCid": CID_ATK_D, "summaryCid": "", "metadataCid": "", "status": 2,
            },
            {
                "dataId": 41, "tokenId": 41, "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address,
                "rawDataHash": "0x" + "91" * 32, "summaryHash": "0x" + ATK_D_SHA, "metadataHash": "0x" + ATK_D_SHA,
                "rawCid": CID_DUMMY_UNP, "summaryCid": SEED_CID_V0, "metadataCid": CID_V1, "status": 2,
            },
            {
                "dataId": 42, "tokenId": 42, "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address,
                "rawDataHash": "0x" + "92" * 32, "summaryHash": "0x" + V2A_SHA, "metadataHash": "",
                "rawCid": CID_DUMMY_UNP, "summaryCid": SEED_CID_V0, "metadataCid": "", "status": 0,
            },
        ])
        reg.events.extend([
            {"dataId": 40, "newStatus": 2, "blockNumber": 299},
            {"dataId": 41, "newStatus": 2, "blockNumber": 299},
        ])
        srv.gateway_catalog_index.refresh_now()
        rec_xds = gw.GdprErasureReconciler(
            reg, kubo, start_block=299, db_path=db_path, catalog_index=srv.gateway_catalog_index
        )
        try:
            rec_xds.reconcile_once()
        finally:
            rec_xds.close()
        assert CID_ATK_D not in kubo.pins, "Attacker's own revoked dataId=40 pin was not erased!"
        assert SEED_CID_V0 in kubo.pins, "Cross-dataset summaryHash/summaryCid attack destroyed ALICE's active Seed #1 pin!"
        assert CID_V1 in kubo.pins, "Cross-dataset metadataHash/metadataCid attack destroyed Victim's pending pin!"

        # Booby-trap check: Victim now legitimately revokes dataId=19 (V2A_SHA) -> CID_V2A erased, ALICE's Seed #1 MUST survive!
        for ds in reg.datasets:
            if ds["dataId"] == 19:
                ds["status"] = 2
        reg.events.append({"dataId": 19, "newStatus": 2, "blockNumber": 300})
        srv.gateway_catalog_index.refresh_now()
        rec_bt = gw.GdprErasureReconciler(
            reg, kubo, start_block=300, db_path=db_path, catalog_index=srv.gateway_catalog_index
        )
        try:
            rec_bt.reconcile_once()
        finally:
            rec_bt.close()
        assert CID_V2A not in kubo.pins, "Legitimate revocation of dataId=19 failed to erase CID_V2A!"
        assert SEED_CID_V0 in kubo.pins, "Booby-trap dataId=42 destroyed ALICE's active Seed #1 pin when Victim revoked dataId=19!"

        # Cold-SQLite minimal-Kubo (no cat_cid/open_cid_stream) defense for cross-dataset attack
        class MinKubo:
            def __init__(self, pins):
                self.pins = dict(pins)
            def health_check(self): return True
            def list_recursive_pins(self): return list(self.pins.keys())
            def unpin_cid(self, cid): return self.pins.pop(cid, None) is not None
            def run_gc(self): return True
        min_k = MinKubo({SEED_CID_V0: 100, CID_ATK_D: 10, CID_V2A: 10})
        rec_min = gw.GdprErasureReconciler(reg, min_k, start_block=299, db_path=os.path.join(td, "cold_xds_min.sqlite"))
        try:
            rec_min.reconcile_once()
        finally:
            rec_min.close()
        assert SEED_CID_V0 in min_k.pins, "Cold minimal-Kubo cross-dataset/booby-trap attack destroyed ALICE's active Seed #1 pin!"

        # ------------------------------------------------------------------
        # 8. Same-Second erasure_rev Monotonic Mid-Stream commit() GDPR Guard
        # ------------------------------------------------------------------
        lim_ss = gw.UploadRateLimiter(db_path=os.path.join(td, "same_sec.sqlite"))
        try:
            T_SS = 1732450123
            mh_ss = gw.extract_canonical_multihash(CID_ATK_D)
            with lim_ss._lock, gw._sqlite_write_tx(lim_ss._conn):
                lim_ss._conn.execute(
                    "INSERT INTO gdpr_erased_shas(sha256, canonical_owner, erased_at, erasure_rev) VALUES(?, ?, ?, 1)",
                    (ATK_D_SHA, ALICE.address.lower(), T_SS),
                )
            ok_rs, _, tok_ss = lim_ss.reserve(ALICE.address, len(ATK_D_BYTES), T_SS)
            assert ok_rs
            ok_cs, _, _, canon_ss, allow_ss = lim_ss.try_claim_upload_provenance(
                tok_ss, mh_ss, ALICE.address,
                content_sha256=ATK_D_SHA, first_sha_info=(2, ALICE.address.lower(), ALICE.address.lower(), 0), now_ts=T_SS,
            )
            assert ok_cs
            rec_ss = gw.GdprErasureReconciler(P8Reg(), MinKubo({}), start_block=0, db_path=os.path.join(td, "same_sec.sqlite"), now_fn=lambda: T_SS)
            try:
                rec_ss._record_erased_shas({ATK_D_SHA}, ALICE.address.lower())
            finally:
                rec_ss.close()
            comm_ss = lim_ss.commit(
                tok_ss, len(ATK_D_BYTES), T_SS,
                cid=CID_ATK_D, multihash=mh_ss, content_sha256=ATK_D_SHA,
                verified_onchain_provenance=(True, canon_ss, allow_ss),
            )
            assert comm_ss is False and lim_ss.pop_commit_reject_reason(tok_ss) == "gdpr_erased", "Same-second erasure_rev bypass in commit()!"
            lim_ss.release_rollback_guard(tok_ss)
        finally:
            lim_ss.close()

        # ------------------------------------------------------------------
        # 9. Anti-Slowloris Total Wall-Clock Deadline on Early-Abort POST Drain
        # ------------------------------------------------------------------
        s_slow = socket.create_connection(("127.0.0.1", port), timeout=10)
        try:
            s_slow.sendall(
                b"POST /api/v0/upload HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\n"
                b"Content-Length: 500000\\r\\nX-GenoChain-Timestamp: bad\\r\\n\\r\\n"
            )
            t0_slow = time.monotonic()
            resp_slow = b""
            s_slow.setblocking(False)
            for _ in range(12):
                time.sleep(0.5)
                try:
                    c_slow = s_slow.recv(4096)
                    if c_slow:
                        resp_slow += c_slow
                        break
                except BlockingIOError:
                    pass
                try:
                    s_slow.sendall(b"A")
                except OSError:
                    break
            elapsed_slow = time.monotonic() - t0_slow
            assert b"401" in resp_slow and elapsed_slow <= gw.EARLY_ABORT_DRAIN_TIMEOUT_SEC + 1.5, (
                f"Slowloris drain exceeded total deadline: elapsed={elapsed_slow:.2f}s resp={resp_slow[:80]}"
            )
        finally:
            s_slow.close()
    finally:
        srv.shutdown(); srv.server_close()

print("R18_06Q_GATEWAY_OK")
`;
    const gwOut = execFileSync(resolvePythonBin(), ["-c", pyPhase8Gateway, seedCidV0, seedCidV1], {
      encoding: "utf8",
      timeout: 60000,
    });
    expect(gwOut).to.include("R18_06Q_GATEWAY_OK");

    // Teamwork L3-04: capsule_dispatcher.py MUST track renewed unfulfilled escrows (capsuleDelivered=False)
    // in pendingOrders when dataset is Paused OR worker is opted-out, EVEN IF dispatchedKeys has a prior
    // completed purchase under the EXACT SAME RSA public key!
    const nodeExec = process.execPath;
    const hhCli = path.resolve("node_modules/hardhat/dist/src/cli.js");
    const pyPhase8Dispatcher = `
import hashlib, json, os, secrets, socket, subprocess, sys, tempfile, time
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives import serialization, hashes
from web3 import Web3

sock = socket.socket()
sock.bind(("127.0.0.1", 0))
rpc_port = sock.getsockname()[1]
sock.close()

node_proc = subprocess.Popen(
    [sys.argv[1], sys.argv[2], "node", "--hostname", "127.0.0.1", "--port", str(rpc_port)],
    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
)
try:
    rpc_url = f"http://127.0.0.1:{rpc_port}"
    w3 = Web3(Web3.HTTPProvider(rpc_url))
    for _ in range(80):
        if w3.is_connected():
            break
        time.sleep(0.25)
    assert w3.is_connected(), "Ephemeral Hardhat node failed to boot"
    deployer, provider, buyer = w3.eth.accounts[0], w3.eth.accounts[1], w3.eth.accounts[2]

    def deploy(rel, *args):
        art = json.load(open(os.path.join("artifacts", "contracts", rel), encoding="utf-8"))
        c = w3.eth.contract(abi=art["abi"], bytecode=art["bytecode"])
        rc = w3.eth.wait_for_transaction_receipt(c.constructor(*args).transact({"from": deployer}))
        return w3.eth.contract(address=rc.contractAddress, abi=art["abi"])

    tok = deploy("GenomicToken.sol/GenomicToken.json", deployer)
    nft = deploy("GenomicNFT.sol/GenomicNFT.json", deployer, 1000)
    reg = deploy("GenomicsRegistry.sol/GenomicsRegistry.json", tok.address, nft.address, deployer)
    w3.eth.wait_for_transaction_receipt(nft.functions.setRegistryContract(reg.address).transact({"from": deployer}))
    w3.eth.wait_for_transaction_receipt(reg.functions.setCapsuleDispatcher(deployer).transact({"from": deployer}))
    w3.eth.wait_for_transaction_receipt(tok.functions.transfer(buyer, 10000 * 10**18).transact({"from": deployer}))
    w3.eth.wait_for_transaction_receipt(tok.functions.approve(reg.address, 10000 * 10**18).transact({"from": buyer}))

    priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    pub_pem = priv.public_key().public_bytes(
        serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
    ).decode("utf-8")
    pk_hash = hashlib.sha256(pub_pem.strip().encode("utf-8")).hexdigest()
    w3.eth.wait_for_transaction_receipt(reg.functions.registerResearcherPublicKey(pub_pem).transact({"from": buyer}))

    c1 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
    c2 = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
    c3 = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"
    # ds1: will be PAUSED after renewed escrow opens; ds2: will be OPTED-OUT when renewed escrow opens
    price_wei = 100 * 10**18
    for idx in (1, 2):
        w3.eth.wait_for_transaction_receipt(
            reg.functions.registerGenomicData(Web3.keccak(text=f"disp-l304-{idx}"), c1, c2, c3, "ipfs://" + c3, price_wei, 3600, 1000).transact({"from": provider})
        )
        w3.eth.wait_for_transaction_receipt(reg.functions.grantAccess(idx, price_wei).transact({"from": buyer}))
    # Advance past 3600s grant expiry -> Buyer opens NEW renewed escrows (capsuleDelivered=False) with SAME pubkey (disputeWindow<=accessDuration per F01)!
    w3.provider.make_request("evm_increaseTime", [4000])
    w3.provider.make_request("evm_mine", [])
    w3.eth.wait_for_transaction_receipt(reg.functions.grantAccessWithEscrow(1, 3600, price_wei).transact({"from": buyer}))
    w3.eth.wait_for_transaction_receipt(reg.functions.grantAccessWithEscrow(2, 3600, price_wei).transact({"from": buyer}))
    # Pause ds1 and opt-out ds2 BEFORE dispatcher runs
    w3.eth.wait_for_transaction_receipt(reg.functions.updateDataStatus(1, 1).transact({"from": provider}))
    w3.eth.wait_for_transaction_receipt(reg.functions.setDispatcherOptOut(2, True).transact({"from": provider}))

    with tempfile.TemporaryDirectory() as td:
        vault_file = os.path.join(td, "vault.json")
        cp_file = os.path.join(td, "cp.json")
        vault_key_hex = secrets.token_hex(32)
        with open(os.path.join(td, "dispatcher_vault.key"), "w", encoding="utf-8") as kf:
            kf.write(vault_key_hex)
        aes_raw = secrets.token_bytes(32)
        iv = secrets.token_bytes(12)
        env_hex = (iv + AESGCM(bytes.fromhex(vault_key_hex)).encrypt(iv, aes_raw, None)).hex()
        with open(vault_file, "w", encoding="utf-8") as vf:
            json.dump({"seeds": [
                {"dataId": 1, "encryptedKeyEnvelopeHex": env_hex},
                {"dataId": 2, "encryptedKeyEnvelopeHex": env_hex},
            ]}, vf)
        k1 = f"1:{buyer.lower()}"
        k2 = f"2:{buyer.lower()}"
        # Pre-seed dispatchedKeys with the EXACT SAME pubkeyHash from Buyer's earlier expired purchase!
        with open(cp_file, "w", encoding="utf-8") as cpf:
            json.dump({
                "lastBlock": 1,
                "dispatchedKeys": {
                    k1: {"dataId": 1, "buyer": buyer, "isEscrow": False, "pubkeyHash": pk_hash},
                    k2: {"dataId": 2, "buyer": buyer, "isEscrow": False, "pubkeyHash": pk_hash},
                },
                "quarantined": {},
                "pendingOrders": {},
            }, cpf)

        def run_disp():
            r = subprocess.run(
                [
                    sys.executable, os.path.join("scripts", "demo", "capsule_dispatcher.py"),
                    "--unlocked-local-signer", "--rpc-url", rpc_url,
                    "--registry-address", reg.address, "--deployed-block", "1",
                    "--vault-file", vault_file, "--checkpoint", cp_file,
                    "--no-verify-ipfs-artifacts",
                ],
                capture_output=True, text=True, timeout=30,
            )
            assert r.returncode == 0, f"capsule_dispatcher failed: rc={r.returncode}\\n{r.stderr}"

        # Cycle 1: BOTH renewed unfulfilled escrows MUST be tracked in pendingOrders despite same-key dispatchedKeys!
        run_disp()
        cp1 = json.load(open(cp_file, encoding="utf-8"))
        assert k1 in cp1["pendingOrders"] and cp1["pendingOrders"][k1]["reason"] == "dataset_paused_status_1", f"L3-04 paused renewed escrow dropped: {cp1['pendingOrders']}"
        assert k2 in cp1["pendingOrders"] and cp1["pendingOrders"][k2]["reason"] == "opted_out", f"L3-04 opted-out renewed escrow dropped: {cp1['pendingOrders']}"

        # Advance >5 blocks, unpause ds1 & re-enable dispatcher on ds2 -> Cycle 2 MUST deliver BOTH!
        for _ in range(8):
            w3.provider.make_request("evm_mine", [])
        w3.eth.wait_for_transaction_receipt(reg.functions.updateDataStatus(1, 0).transact({"from": provider}))
        w3.eth.wait_for_transaction_receipt(reg.functions.setDispatcherOptOut(2, False).transact({"from": provider}))
        run_disp()
        cp2 = json.load(open(cp_file, encoding="utf-8"))
        assert cp2["pendingOrders"] == {}, f"L3-04 pendingOrders not cleared after delivery: {cp2['pendingOrders']}"
        assert reg.functions.escrowDeposits(1, buyer).call()[3] is True, "L3-04 unpaused renewed escrow not delivered!"
        assert reg.functions.escrowDeposits(2, buyer).call()[3] is True, "L3-04 re-authorized renewed escrow not delivered!"
finally:
    node_proc.terminate()
    try:
        node_proc.wait(timeout=5)
    except Exception:
        node_proc.kill()

print("R18_06Q_DISPATCHER_L304_OK")
`;
    const dispOut = execFileSync(resolvePythonBin(), ["-c", pyPhase8Dispatcher, nodeExec, hhCli], {
      encoding: "utf8",
      timeout: 80000,
    });
    expect(dispOut).to.include("R18_06Q_DISPATCHER_L304_OK");
  });

  // =========================================================================
  // R18-06r: Phase 9 Gateway Concurrency/Ownership Closure (L3-F1, L3-F2/L3-F01,
  //          BOOST-L3/L3-F02, L3-F03) & Non-Local Fail-Closed retrieveFromIpfs (L3-F3)
  // =========================================================================
  it("R18-06r: closes L3-F1 legacy metadataHash=0x0 kubo_match guard, L3-F2/L3-F01 tombstone-before-unpin & exact tracked_pins removal, BOOST-L3/L3-F02 deferred peer rollback, L3-F03 orphan TTL vs inflight upload, and L3-F3 non-local fail-closed retrieveFromIpfs", async function () {
    this.timeout(90000);
    const pyPhase9Gateway = `
import base64, hashlib, json, os, sqlite3, sys, tempfile, threading, time, urllib.error, urllib.request
from eth_account import Account
from eth_account.messages import encode_defunct
import deploy.ipfs_access_gateway as gw

CHAIN_ID = 31337
REGISTRY = "0x1111111111111111111111111111111111111111"
VICTIM   = Account.from_key("0x" + "11" * 32)
ATTACKER = Account.from_key("0x" + "22" * 32)
ALICE    = Account.from_key("0x" + "33" * 32)

META_BYTES   = b'{"id":"legacy-phenopacket","metaData":{"phenopacketSchemaVersion":"2.0.0"}}'
META_SHA     = hashlib.sha256(META_BYTES).hexdigest()
CID_V_META   = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
CID_V_RAW    = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
CID_ATK_RAW  = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"

REV_BYTES    = b"PHASE9_L3F2_CONCURRENT_COMMIT_TRANSITION_WINDOW_BYTES"
REV_SHA      = hashlib.sha256(REV_BYTES).hexdigest()
CID_REV_V0   = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"
CID_REV_LATE = "bafybeihdwdcefgh4dqkjv67uzcmw7ojee6xedzdetojuzjevtenxquvyku"
CID_REV_CONC = "bafybeibml5uieyxa5tufngvg7fgwbkwvlsuntwbxgtskoqynbt7wlchmfm"

PEER_BYTES   = b"PHASE9_BOOST_L3_PEER_TOKEN_DEFERRED_ROLLBACK_BYTES"
PEER_SHA     = hashlib.sha256(PEER_BYTES).hexdigest()
CID_PEER     = "bafybeiczsscdsbs7ffqz55asqdf3smv6klcw3gofszvwlyarci47bgf354"

ORPH_A_BYTES = b"PHASE9_L3F03_ORPHAN_PRE_INFLIGHT_SKIP_BYTES"
ORPH_B_BYTES = b"PHASE9_L3F03_ORPHAN_POST_INFLIGHT_RECOVERY_BYTES"
CID_ORPH_A   = "bafybeiemxf5abjwjbikoz4mc3a3dla6ual3jsgpdr4cjr3oz3evfyavhwq"
CID_ORPH_B   = "bafybeigvgzoolc3drupxhlevdp2ugqcrbcsqfmcek2zxiw5wctk3xjpjwy"

BYTES_TO_CID = {
    META_BYTES:   CID_V_META,
    REV_BYTES:    CID_REV_CONC,
    PEER_BYTES:   CID_PEER,
    ORPH_A_BYTES: CID_ORPH_A,
    ORPH_B_BYTES: CID_ORPH_B,
}
CID_TO_BYTES = {
    CID_V_META:   META_BYTES,
    CID_REV_V0:   REV_BYTES,
    CID_REV_LATE: REV_BYTES,
    CID_REV_CONC: REV_BYTES,
    CID_PEER:     PEER_BYTES,
    CID_ORPH_A:   ORPH_A_BYTES,
    CID_ORPH_B:   ORPH_B_BYTES,
}

def sign_upload(acct, payload_bytes, ts, nonce):
    sha = hashlib.sha256(payload_bytes).hexdigest()
    msg = gw.build_siwe_upload_message(CHAIN_ID, REGISTRY, sha, acct.address, ts, nonce)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    return {
        "Content-Type": "application/octet-stream",
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
        "X-GenoChain-Content-Sha256": sha,
    }

class P9Reg:
    def __init__(self):
        self.datasets = []
        self.events = []
    def is_connected(self): return True
    def get_block_number(self): return 400
    def get_all_datasets(self): return list(self.datasets)
    def get_genomic_data(self, d):
        for ds in self.datasets:
            if ds["dataId"] == int(d): return ds
        raise KeyError("DataNotFound")
    def has_active_access(self, d, buyer): return False
    def get_status_updated_events(self, a, b): return list(self.events)

class P9Kubo:
    def __init__(self):
        self.pins = {}
        self.written = {}
        self.on_list_pins = None
        self.on_unpin = None
        self.on_pin_write = None
    def health_check(self): return True
    def add_stream(self, stream, filename, content_length, cid_version=1, pin=True, only_hash=False):
        data = stream.read(content_length)
        cid = BYTES_TO_CID[data]
        if only_hash:
            return {"cid": cid, "size": len(data)}
        self.written[cid] = data
        if pin:
            self.pins[cid] = len(data)
            if callable(self.on_pin_write):
                self.on_pin_write(cid, data)
        return {"cid": cid, "size": len(data)}
    def pin_cid(self, cid):
        self.pins[cid] = len(CID_TO_BYTES.get(cid, b"x"))
        return True
    def unpin_cid(self, cid):
        if callable(self.on_unpin):
            self.on_unpin(cid)
        return self.pins.pop(cid, None) is not None
    def list_recursive_pins(self):
        if callable(self.on_list_pins):
            self.on_list_pins()
        return list(self.pins.keys())
    def cat_cid(self, cid):
        if cid in self.written:
            return self.written[cid]
        if cid in CID_TO_BYTES:
            return CID_TO_BYTES[cid]
        raise FileNotFoundError(cid)
    def run_gc(self):
        for c in list(self.written.keys()):
            if c not in self.pins:
                self.written.pop(c, None)
        return True

with tempfile.TemporaryDirectory() as td:
    now_ts = int(time.time())

    # ------------------------------------------------------------------
    # 1. Teamwork L3-F1: Legacy registerGenomicData (metadataHash=0x0, sha_verified=0)
    #    Attacker pairs summaryCid = Victim.metadataCid & summaryHash = sha256(Victim.metadataCid)
    #    and revokes! Even though live Kubo cat_cid() matches META_SHA (kubo_match == True),
    #    ownership guards MUST run BEFORE kubo_match and preserve Victim's active metadataCid!
    # ------------------------------------------------------------------
    db1 = os.path.join(td, "l3_f1.sqlite")
    reg1 = P9Reg()
    kubo1 = P9Kubo()
    kubo1.pins = {CID_V_META: len(META_BYTES), CID_V_RAW: 100, CID_ATK_RAW: 50}
    kubo1.written[CID_V_META] = META_BYTES
    reg1.datasets = [
        {
            "dataId": 1, "tokenId": 1,
            "currentOwner": VICTIM.address, "originalCreator": VICTIM.address,
            "rawDataHash": "0x" + "11" * 32, "summaryHash": "", "metadataHash": "",
            "rawCid": CID_V_RAW, "summaryCid": "", "metadataCid": CID_V_META, "status": 0,
        },
        {
            "dataId": 2, "tokenId": 2,
            "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address,
            "rawDataHash": "0x" + "22" * 32, "summaryHash": "0x" + META_SHA, "metadataHash": "",
            "rawCid": CID_ATK_RAW, "summaryCid": CID_V_META, "metadataCid": "", "status": 2,
        },
    ]
    reg1.events = [{"dataId": 2, "newStatus": 2, "blockNumber": 399}]
    lim1 = gw.UploadRateLimiter(db_path=db1, kubo_adapter=kubo1)
    cat1 = gw.PublicMetadataCatalogIndex(
        reg1,
        provenance_lookup=lim1.get_upload_provenance,
        provenance_backfill=lim1.backfill_upload_provenance,
        sha_provenance_lookup=lim1.get_upload_provenance_by_sha,
        erased_sha_lookup=lim1.get_erased_sha_owner,
    )
    cat1.refresh_now()
    rec1 = gw.GdprErasureReconciler(reg1, kubo1, start_block=395, db_path=db1, catalog_index=cat1)
    try:
        rec1.reconcile_once()
        assert CID_V_META in kubo1.pins, "L3-F1 FAILED: Attacker destroyed Victim's legacy metadataHash=0x0 active metadataCid via kubo_match!"
        assert CID_ATK_RAW not in kubo1.pins, "L3-F1 sanity: Attacker's own revoked rawCid should be erased!"
        assert lim1.get_erased_sha_owner(META_SHA) is None, "L3-F1 FAILED: Attacker poisoned gdpr_erased_shas tombstone for Victim's legacy metadataHash=0x0 artifact!"
        mh_v_meta = gw.extract_canonical_multihash(CID_V_META)
        ok_rv, _, tok_v = lim1.reserve(VICTIM.address, len(META_BYTES), now_ts)
        assert ok_rv
        fi_v, fsi_v, sr_v = cat1.get_upload_provenance_info(mh_v_meta, META_SHA, allow_authoritative_refresh=True)
        ok_cv, st_cv, err_cv, _, _ = lim1.try_claim_upload_provenance(
            tok_v, mh_v_meta, VICTIM.address, first_info=fi_v, content_sha256=META_SHA,
            first_sha_info=fsi_v, sha_revoked=sr_v, now_ts=now_ts,
        )
        assert ok_cv and st_cv == 200, f"L3-F1 FAILED: Victim blocked from re-uploading legacy metadata ({st_cv}: {err_cv})"
        lim1.release(tok_v)
    finally:
        rec1.close(); lim1.close()

    # ------------------------------------------------------------------
    # 2. Teamwork L3-F2 / Swarm L3-F01:
    #    (a) Tombstone persisted & catalog_index invalidated BEFORE list_recursive_pins()/unpin_cid()
    #    (b) Concurrent UploadRateLimiter.commit() during unpin_cid() rejects with gdpr_erased!
    #    (c) Late transition-window pin in tracked_pins is swept & unpinned before cleanup!
    #    (d) _remove_tracked_pins NEVER deletes rows for un-unpinned CIDs matching sha256/multihash!
    # ------------------------------------------------------------------
    db2 = os.path.join(td, "l3_f2.sqlite")
    reg2 = P9Reg()
    kubo2 = P9Kubo()
    kubo2.pins = {CID_REV_V0: len(REV_BYTES), CID_REV_LATE: len(REV_BYTES)}
    reg2.datasets = [
        {
            "dataId": 1, "tokenId": 1,
            "currentOwner": ALICE.address, "originalCreator": ALICE.address,
            "rawDataHash": "0x" + REV_SHA, "summaryHash": "", "metadataHash": "",
            "rawCid": CID_REV_V0, "summaryCid": "", "metadataCid": "", "status": 2,
        }
    ]
    reg2.events = [{"dataId": 1, "newStatus": 2, "blockNumber": 399}]
    lim2 = gw.UploadRateLimiter(db_path=db2, kubo_adapter=kubo2)
    cat2 = gw.PublicMetadataCatalogIndex(
        reg2,
        provenance_lookup=lim2.get_upload_provenance,
        provenance_backfill=lim2.backfill_upload_provenance,
        sha_provenance_lookup=lim2.get_upload_provenance_by_sha,
        erased_sha_lookup=lim2.get_erased_sha_owner,
    )
    cat2.refresh_now()
    assert cat2._last_refresh_mono > 0.0

    # Prepare an in-flight upload token that passed try_claim_upload_provenance BEFORE reconciliation
    mh_conc = gw.extract_canonical_multihash(CID_REV_CONC)
    ok_r2, _, tok_conc = lim2.reserve(ALICE.address, len(REV_BYTES), now_ts)
    assert ok_r2
    ok_c2, _, _, canon2, allow2 = lim2.try_claim_upload_provenance(
        tok_conc, mh_conc, ALICE.address, content_sha256=REV_SHA, now_ts=now_ts
    )
    assert ok_c2

    observed = {"tombstone_before_list": False, "catalog_inv_before_list": False, "conc_commit_ok": None, "conc_reason": None}
    late_injected = [False]
    def _on_list_pins():
        observed["tombstone_before_list"] = (lim2.get_erased_sha_owner(REV_SHA) == ALICE.address.lower())
        observed["catalog_inv_before_list"] = (cat2._last_refresh_mono == 0.0)
    def _on_unpin_l3f2(cid_u):
        if cid_u == CID_REV_V0 and not late_injected[0]:
            late_injected[0] = True
            # Concurrent commit during unpin_cid MUST fail with gdpr_erased because tombstone is already persisted!
            observed["conc_commit_ok"] = lim2.commit(
                tok_conc, len(REV_BYTES), now_ts,
                cid=CID_REV_CONC, multihash=mh_conc, content_sha256=REV_SHA,
                verified_onchain_provenance=(True, canon2, allow2),
            )
            observed["conc_reason"] = lim2.pop_commit_reject_reason(tok_conc)
            lim2.release_rollback_guard(tok_conc)
            # Also simulate a raw transition-window row landing in tracked_pins/pending_uploads during unpin!
            mh_late = gw.extract_canonical_multihash(CID_REV_LATE)
            c_inj = sqlite3.connect(db2)
            c_inj.execute(
                "INSERT OR REPLACE INTO tracked_pins(cid, multihash, size_bytes, pinned_at, sha256) VALUES(?, ?, ?, ?, ?)",
                (CID_REV_LATE, mh_late, len(REV_BYTES), now_ts, REV_SHA),
            )
            c_inj.commit()
            c_inj.close()

    kubo2.on_list_pins = _on_list_pins
    kubo2.on_unpin = _on_unpin_l3f2
    rec2 = gw.GdprErasureReconciler(reg2, kubo2, start_block=395, db_path=db2, catalog_index=cat2)
    try:
        rec2.reconcile_once()
        assert observed["tombstone_before_list"] is True, f"L3-F2 FAILED: tombstone not written before list_recursive_pins: {observed}"
        assert observed["catalog_inv_before_list"] is True, f"L3-F2 FAILED: catalog not invalidated before list_recursive_pins: {observed}"
        assert observed["conc_commit_ok"] is False and observed["conc_reason"] == "gdpr_erased", f"L3-F2 FAILED: concurrent commit succeeded during unpin: {observed}"
        assert CID_REV_V0 not in kubo2.pins and CID_REV_LATE not in kubo2.pins, f"L3-F2 FAILED: transition-window pin survived: {kubo2.pins}"

        # Verify _remove_tracked_pins NEVER deletes a tracked_pins/pending_uploads row whose CID was NOT unpinned!
        mh_keep = gw.extract_canonical_multihash(CID_REV_CONC)
        with rec2._lock, gw._sqlite_write_tx(rec2._conn):
            rec2._conn.execute(
                "INSERT OR REPLACE INTO tracked_pins(cid, multihash, size_bytes, pinned_at, sha256) VALUES(?, ?, ?, ?, ?)",
                (CID_REV_CONC, mh_keep, len(REV_BYTES), now_ts, REV_SHA),
            )
            rec2._conn.execute(
                "INSERT OR REPLACE INTO pending_uploads(cid, multihash, uploader, size_bytes, uploaded_at, sha256) VALUES(?, ?, ?, ?, ?, ?)",
                (CID_REV_CONC, mh_keep, ALICE.address.lower(), len(REV_BYTES), now_ts, REV_SHA),
            )
        rec2._remove_tracked_pins([CID_REV_V0], {mh_keep}, shas={REV_SHA}, purge_provenance=False)
        with rec2._lock:
            tp_left = rec2._conn.execute("SELECT cid FROM tracked_pins WHERE cid = ?", (CID_REV_CONC,)).fetchone()
            pu_left = rec2._conn.execute("SELECT cid FROM pending_uploads WHERE cid = ?", (CID_REV_CONC,)).fetchone()
        assert tp_left is not None and pu_left is not None, "L3-F2 FAILED: _remove_tracked_pins deleted un-unpinned CID row!"
    finally:
        rec2.close(); lim2.close()

    # ------------------------------------------------------------------
    # 3. Boost BOOST-L3 / Swarm L3-F02: Deferred rollback when T1 hits gdpr_erased
    #    while same-owner peer T2 still holds _inflight_mh_claims[mh], and T2 later
    #    exits via release() (e.g. 401 replay or add_fn error) — tested BOTH via
    #    direct UploadRateLimiter API AND full concurrent HTTP do_POST!
    # ------------------------------------------------------------------
    db3 = os.path.join(td, "boost_l3.sqlite")
    kubo3 = P9Kubo()
    kubo3.pins[CID_PEER] = len(PEER_BYTES)
    lim3 = gw.UploadRateLimiter(db_path=db3, kubo_adapter=kubo3)
    try:
        mh_peer = gw.extract_canonical_multihash(CID_PEER)
        ok_t1, _, t1 = lim3.reserve(ALICE.address, len(PEER_BYTES), now_ts)
        ok_t2, _, t2 = lim3.reserve(ALICE.address, len(PEER_BYTES), now_ts)
        assert ok_t1 and ok_t2
        c1_ok, _, _, p1, a1 = lim3.try_claim_upload_provenance(t1, mh_peer, ALICE.address, content_sha256=PEER_SHA, now_ts=now_ts)
        c2_ok, _, _, p2, a2 = lim3.try_claim_upload_provenance(t2, mh_peer, ALICE.address, content_sha256=PEER_SHA, now_ts=now_ts)
        assert c1_ok and c2_ok
        # Mid-stream GDPR tombstone arrives
        with lim3._lock, gw._sqlite_write_tx(lim3._conn):
            lim3._conn.execute(
                "INSERT INTO gdpr_erased_shas(sha256, canonical_owner, erased_at, erasure_rev) VALUES(?, ?, ?, 1)",
                (PEER_SHA, ALICE.address.lower(), now_ts),
            )
        # T1 commits -> rejected with gdpr_erased, deferred because T2 still holds mh_peer!
        res_t1 = lim3.commit(t1, len(PEER_BYTES), now_ts, cid=CID_PEER, multihash=mh_peer, content_sha256=PEER_SHA, verified_onchain_provenance=(True, p1, a1))
        assert res_t1 is False and lim3.pop_commit_reject_reason(t1) == "gdpr_erased"
        assert lim3.acquire_rollback_eligibility(t1, mh_peer) is False
        lim3.release_rollback_guard(t1)
        assert CID_PEER in kubo3.pins, "T1 wrongly unpinned while peer T2 still held claim!"
        # T2 exits via release() (simulating 401 replay / 502 add_fn error) -> MUST roll back deferred CID_PEER!
        rb_cids = lim3.release(t2)
        assert CID_PEER in rb_cids and CID_PEER not in kubo3.pins, f"BOOST-L3 FAILED: peer T2 release() stranded pin! rb={rb_cids} pins={kubo3.pins}"
        assert lim3.has_inflight_mh(mh_peer) is False
    finally:
        lim3.close()

    # Live HTTP concurrent peer test: T1 pins & hits mid-stream gdpr_erased while T2 is in-flight
    # and then T2 fails with 401 replay -> ZERO stranded pins in Kubo!
    db3_http = os.path.join(td, "boost_l3_http.sqlite")
    reg3h = P9Reg()
    kubo3h = P9Kubo()
    srv3 = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
        registry_adapter=reg3h, kubo_adapter=kubo3h, state_db_path=db3_http,
        upload_policy="open-dev", now_fn=lambda: now_ts,
    )
    port3 = srv3.server_address[1]
    t2_claimed = threading.Event()
    t1_done = threading.Event()
    orig_consume = srv3.gateway_nonce_store.consume_checked
    def _coordinated_consume(addr, nonce, **kwargs):
        if nonce == "p9peert2replay0001":
            # Signal T1 that T2 has acquired _inflight_mh_claims[mh_peer], wait for T1 to pin+403, then return replay!
            t2_claimed.set()
            t1_done.wait(timeout=5.0)
            return "replay"
        return orig_consume(addr, nonce, **kwargs)
    srv3.gateway_nonce_store.consume_checked = _coordinated_consume

    def _on_pin_t1(cid_w, _data):
        if cid_w == CID_PEER:
            # Wait until T2 holds the peer claim, then insert GDPR tombstone right before T1 commits!
            t2_claimed.wait(timeout=5.0)
            with srv3.gateway_upload_limiter._lock, gw._sqlite_write_tx(srv3.gateway_upload_limiter._conn):
                srv3.gateway_upload_limiter._conn.execute(
                    "INSERT OR REPLACE INTO gdpr_erased_shas(sha256, canonical_owner, erased_at, erasure_rev) VALUES(?, ?, ?, 1)",
                    (PEER_SHA, ALICE.address.lower(), now_ts),
                )
    kubo3h.on_pin_write = _on_pin_t1
    threading.Thread(target=srv3.serve_forever, daemon=True).start()
    try:
        http_res = {}
        def _send_peer(key_name, nonce_val):
            req = urllib.request.Request(
                f"http://127.0.0.1:{port3}/api/v0/upload",
                data=PEER_BYTES, headers=sign_upload(ALICE, PEER_BYTES, now_ts, nonce_val), method="POST",
            )
            try:
                with urllib.request.urlopen(req, timeout=10) as r:
                    http_res[key_name] = r.status
            except urllib.error.HTTPError as e:
                http_res[key_name] = e.code
            if key_name == "t1":
                t1_done.set()
        th2 = threading.Thread(target=_send_peer, args=("t2", "p9peert2replay0001"))
        th1 = threading.Thread(target=_send_peer, args=("t1", "p9peert1gdpr0000001"))
        th2.start()
        assert t2_claimed.wait(timeout=5.0), "T2 never reached consume_checked"
        th1.start()
        th1.join(timeout=10.0)
        th2.join(timeout=10.0)
        assert http_res.get("t1") == 403 and http_res.get("t2") == 401, f"BOOST-L3 HTTP unexpected statuses: {http_res}"
        assert CID_PEER not in kubo3h.pins, f"BOOST-L3 HTTP FAILED: Kubo pin stranded after T2 401 replay exit: {kubo3h.pins}"
    finally:
        srv3.shutdown(); srv3.server_close()

    # ------------------------------------------------------------------
    # 4. Swarm L3-F03: Orphan-Pin TTL GC vs In-Flight Same-Owner Re-Upload
    #    (a) Pre-unpin skip when upload_limiter.has_inflight_mh(mh) is True
    #    (b) Post-unpin TOCTOU re-pin recovery when upload arrives during unpin_cid()
    # ------------------------------------------------------------------
    db4 = os.path.join(td, "l3_f03.sqlite")
    reg4 = P9Reg()
    kubo4 = P9Kubo()
    kubo4.pins = {CID_ORPH_A: len(ORPH_A_BYTES), CID_ORPH_B: len(ORPH_B_BYTES)}
    lim4 = gw.UploadRateLimiter(db_path=db4, kubo_adapter=kubo4)
    try:
        lim4.record_pending_upload(CID_ORPH_A, ALICE.address, len(ORPH_A_BYTES), now_ts - 4000)
        lim4.record_pending_upload(CID_ORPH_B, ALICE.address, len(ORPH_B_BYTES), now_ts - 4000)
        mh_oa = gw.extract_canonical_multihash(CID_ORPH_A)
        mh_ob = gw.extract_canonical_multihash(CID_ORPH_B)
        # Hold an active in-flight upload claim on CID_ORPH_A BEFORE orphan GC starts
        ok_oa, _, tok_oa = lim4.reserve(ALICE.address, len(ORPH_A_BYTES), now_ts)
        assert ok_oa
        c_oa, _, _, _, _ = lim4.try_claim_upload_provenance(tok_oa, mh_oa, ALICE.address, now_ts=now_ts)
        assert c_oa

        # Simulate a concurrent upload acquiring mh_ob DURING kubo4.unpin_cid(CID_ORPH_B)!
        tok_ob_box = [None]
        unpin_calls_4 = []
        def _on_unpin_4(cid_u):
            unpin_calls_4.append(cid_u)
            if cid_u == CID_ORPH_B and tok_ob_box[0] is None:
                ok_ob, _, t_ob = lim4.reserve(ALICE.address, len(ORPH_B_BYTES), now_ts)
                assert ok_ob
                c_ob, _, _, _, _ = lim4.try_claim_upload_provenance(t_ob, mh_ob, ALICE.address, now_ts=now_ts)
                assert c_ob
                tok_ob_box[0] = t_ob
        kubo4.on_unpin = _on_unpin_4

        rec4 = gw.GdprErasureReconciler(
            reg4, kubo4, start_block=400, db_path=db4,
            orphan_pin_ttl_sec=3600, now_fn=lambda: now_ts, upload_limiter=lim4,
        )
        try:
            unp4 = rec4.reconcile_orphan_uploads()
            assert CID_ORPH_A not in unpin_calls_4 and CID_ORPH_A in kubo4.pins, f"L3-F03 pre-unpin skip failed: calls={unpin_calls_4}"
            assert CID_ORPH_B not in unp4 and CID_ORPH_B in kubo4.pins, f"L3-F03 post-unpin recovery failed: unp={unp4} pins={kubo4.pins}"
        finally:
            rec4.close()
        lim4.release(tok_oa)
        if tok_ob_box[0]:
            lim4.release(tok_ob_box[0])
    finally:
        lim4.close()

    # ------------------------------------------------------------------
    # 5. Deep edge-case closure inside R18-06r:
    #    (a) Fresh post-tombstone list_recursive_pins() after conflict verification (L3-F2)
    #    (b) Partial-SHA legacy dataset transition-window re-commit sweep (L3-F2)
    #    (c) Cross-alias (CIDv0 expired vs CIDv1 re-upload) orphan GC preservation (L3-F03)
    # ------------------------------------------------------------------
    cid_alias_v0 = CID_V_META
    mh_alias_bytes = gw._decode_base58btc(cid_alias_v0)
    cid_alias_v1 = "b" + base64.b32encode(bytes([0x01, 0x70]) + mh_alias_bytes).decode("ascii").lower().rstrip("=")
    shared_alias_mh = gw.extract_canonical_multihash(cid_alias_v0)
    assert gw.extract_canonical_multihash(cid_alias_v1) == shared_alias_mh

    # (a) Pre-tombstone list_recursive_pins during conflict MUST NOT cache stale pins across _record_erased_shas
    db5a = os.path.join(td, "l3_f2_fresh_list.sqlite")
    conf_bytes = b"ALICE_CONFLICT_POST_TOMBSTONE_LIST"
    conf_sha = hashlib.sha256(conf_bytes).hexdigest()
    reg5a = P9Reg()
    reg5a.datasets = [
        {"dataId": 1, "tokenId": 1, "currentOwner": ALICE.address, "originalCreator": ALICE.address,
         "rawDataHash": "0x" + conf_sha, "summaryHash": "", "metadataHash": "",
         "rawCid": cid_alias_v0, "summaryCid": "", "metadataCid": "", "status": 2},
        {"dataId": 2, "tokenId": 2, "currentOwner": ATTACKER.address, "originalCreator": ATTACKER.address,
         "rawDataHash": "0x" + conf_sha, "summaryHash": "", "metadataHash": "",
         "rawCid": CID_ATK_RAW, "summaryCid": "", "metadataCid": "", "status": 0},
    ]
    reg5a.events = [{"dataId": 1, "newStatus": 2, "blockNumber": 399}]
    kubo5a = P9Kubo()
    kubo5a.pins = {cid_alias_v0: len(conf_bytes)}
    kubo5a.written[cid_alias_v0] = conf_bytes
    list_cnt_5a = [0]
    kubo5a.on_list_pins = lambda: list_cnt_5a.__setitem__(0, list_cnt_5a[0] + 1)
    orig_cat_5a = kubo5a.cat_cid
    def _cat_inject_alias(c):
        kubo5a.pins[cid_alias_v1] = len(conf_bytes)
        return orig_cat_5a(c)
    kubo5a.cat_cid = _cat_inject_alias
    rec5a = gw.GdprErasureReconciler(reg5a, kubo5a, start_block=395, db_path=db5a)
    try:
        rec5a.reconcile_once()
        assert list_cnt_5a[0] >= 2 and cid_alias_v1 not in kubo5a.pins, f"L3-F2 stale pins_cache_box: cnt={list_cnt_5a[0]} pins={kubo5a.pins}"
    finally:
        rec5a.close()

    # (b) Partial-SHA legacy dataset: CID without on-chain hash re-committed during unpin loop MUST be re-unpinned
    db5b = os.path.join(td, "l3_f2_partial_sha.sqlite")
    reg5b = P9Reg()
    reg5b.datasets = [
        {"dataId": 1, "tokenId": 1, "currentOwner": ALICE.address, "originalCreator": ALICE.address,
         "rawDataHash": "", "summaryHash": "0x" + "aa" * 32, "metadataHash": "",
         "rawCid": CID_V_META, "summaryCid": CID_V_RAW, "metadataCid": "", "status": 2},
    ]
    reg5b.events = [{"dataId": 1, "newStatus": 2, "blockNumber": 399}]
    kubo5b = P9Kubo()
    kubo5b.pins = {CID_V_META: len(META_BYTES), CID_V_RAW: 100}
    lim5b = gw.UploadRateLimiter(db_path=db5b, kubo_adapter=kubo5b)
    lim5b.record_pending_upload(CID_V_META, ALICE.address, len(META_BYTES), now_ts - 10)
    re_comm_5b = [False]
    def _on_unpin_5b(c):
        if c == CID_V_RAW and not re_comm_5b[0]:
            re_comm_5b[0] = True
            kubo5b.pins[CID_V_META] = len(META_BYTES)
            lim5b.record_pending_upload(CID_V_META, ALICE.address, len(META_BYTES), now_ts + 5)
    kubo5b.on_unpin = _on_unpin_5b
    rec5b = gw.GdprErasureReconciler(reg5b, kubo5b, start_block=395, db_path=db5b)
    try:
        rec5b.reconcile_once()
        assert CID_V_META not in kubo5b.pins, f"L3-F2 partial-SHA re-commit ghost pin survived: {kubo5b.pins}"
    finally:
        rec5b.close(); lim5b.close()

    # (c) Cross-alias orphan GC: expired CIDv0 orphan MUST NOT wipe newly committed same-MH CIDv1 alias
    db5c = os.path.join(td, "l3_f03_cross_alias.sqlite")
    reg5c = P9Reg()
    kubo5c = P9Kubo()
    kubo5c.pins = {cid_alias_v0: 100, cid_alias_v1: 100}
    lim5c = gw.UploadRateLimiter(db_path=db5c, kubo_adapter=kubo5c)
    lim5c.record_pending_upload(cid_alias_v0, ALICE.address, 100, now_ts - 4000)
    reup_5c = [False]
    def _on_unpin_5c(c):
        if c == cid_alias_v1 and not reup_5c[0]:
            reup_5c[0] = True
            ok_r5, _, t5 = lim5c.reserve(ALICE.address, 100, now_ts)
            assert ok_r5
            c5_ok, _, _, _, _ = lim5c.try_claim_upload_provenance(t5, shared_alias_mh, ALICE.address, now_ts=now_ts)
            assert c5_ok
            lim5c.commit(t5, 100, now_ts, cid=cid_alias_v1, multihash=shared_alias_mh, verified_onchain_provenance=(True, ALICE.address.lower(), {ALICE.address.lower()}))
            lim5c.release_rollback_guard(t5)
    kubo5c.on_unpin = _on_unpin_5c
    rec5c = gw.GdprErasureReconciler(reg5c, kubo5c, start_block=400, db_path=db5c, orphan_pin_ttl_sec=3600, now_fn=lambda: now_ts, upload_limiter=lim5c)
    try:
        rec5c.reconcile_orphan_uploads()
        assert cid_alias_v1 in kubo5c.pins, f"L3-F03 cross-alias CIDv1 wiped by orphan GC: {kubo5c.pins}"
    finally:
        rec5c.close(); lim5c.close()

print("R18_06R_GATEWAY_CONCURRENCY_OK")
`;
    const pyOut = execFileSync(resolvePythonBin(), ["-c", pyPhase9Gateway], {
      encoding: "utf8",
      timeout: 60000,
    });
    expect(pyOut).to.include("R18_06R_GATEWAY_CONCURRENCY_OK");

    // Teamwork L3-F3: Non-local build fail-closed retrieveFromIpfs when VITE_KUBO_GATEWAY is omitted
    const origFetch = globalThis.fetch;
    const origViteChainId = process.env.VITE_CHAIN_ID;
    const origIpfsGw = process.env.IPFS_GATEWAY;
    const origKuboGw = process.env.KUBO_GATEWAY;
    const origIpfsRpc = process.env.IPFS_RPC;
    const origKuboRpc = process.env.KUBO_RPC;
    const origCompileFlag = globalThis.__GENOCHAIN_NON_LOCAL_CHAIN__;
    try {
      delete process.env.IPFS_GATEWAY;
      delete process.env.KUBO_GATEWAY;
      delete process.env.IPFS_RPC;
      delete process.env.KUBO_RPC;
      const CID_TEST = await computeIpfsCidV0(new Uint8Array([1, 2, 3]));

      for (const mode of ["env-sepolia", "compile-flag"]) {
        if (mode === "env-sepolia") {
          process.env.VITE_CHAIN_ID = "11155111";
          delete globalThis.__GENOCHAIN_NON_LOCAL_CHAIN__;
        } else {
          delete process.env.VITE_CHAIN_ID;
          globalThis.__GENOCHAIN_NON_LOCAL_CHAIN__ = true;
        }
        const fetchCalls = [];
        globalThis.fetch = async (url) => {
          fetchCalls.push(String(url));
          return new Response(new Uint8Array([1, 2, 3]), { status: 200 });
        };
        clearKuboLocalRefsCache();
        clearLocalIpfsCache();

        // 1. Private ciphertext fetch (dataId + privatePayload) MUST fail closed with 0 public gateway calls
        let err1 = null;
        try {
          await retrieveFromIpfs(CID_TEST, "https://gateway.pinata.cloud/ipfs", { dataId: 1, privatePayload: true });
        } catch (e) {
          err1 = e;
        }
        expect(err1, `${mode} private ciphertext should fail closed`).to.not.equal(null);
        expect(err1.privateGatewayFailClosed).to.equal(true);
        expect(fetchCalls.length, `${mode} leaked fetch calls: ${fetchCalls}`).to.equal(0);

        // 2. Default retrieveFromIpfs without allowPublicGatewayFallback MUST fail closed with 0 public calls
        let err2 = null;
        try {
          await retrieveFromIpfs(CID_TEST);
        } catch (e) {
          err2 = e;
        }
        expect(err2, `${mode} default retrieve should fail closed`).to.not.equal(null);
        expect(err2.privateGatewayFailClosed).to.equal(true);
        expect(fetchCalls.length).to.equal(0);

        // 3. Even with allowPublicGatewayFallback: true, private dataId fetch MUST STILL fail closed!
        let err3 = null;
        try {
          await retrieveFromIpfs(CID_TEST, "https://gateway.pinata.cloud/ipfs", {
            fastCatalog: true,
            dataId: 1,
            allowPublicGatewayFallback: true,
          });
        } catch (e) {
          err3 = e;
        }
        expect(err3, `${mode} private dataId opt-in bypass must fail closed`).to.not.equal(null);
        expect(err3.privateGatewayFailClosed).to.equal(true);
        expect(fetchCalls.length).to.equal(0);

        // 3b. Authenticated account/headers opt-in bypass MUST ALSO fail closed!
        let err3b = null;
        try {
          await retrieveFromIpfs(CID_TEST, "https://gateway.pinata.cloud/ipfs", {
            fastCatalog: true,
            account: "0x1111111111111111111111111111111111111111",
            allowPublicGatewayFallback: true,
          });
        } catch (e) {
          err3b = e;
        }
        expect(err3b, `${mode} authenticated account opt-in bypass must fail closed`).to.not.equal(null);
        expect(err3b.privateGatewayFailClosed).to.equal(true);
        expect(fetchCalls.length).to.equal(0);

        // 4. Explicit non-private metadata opt-in (fastCatalog + allowPublicGatewayFallback, no dataId/signer/account) succeeds
        const optInBytes = await retrieveFromIpfs(CID_TEST, "https://gateway.pinata.cloud/ipfs", {
          fastCatalog: true,
          allowPublicGatewayFallback: true,
        });
        expect(optInBytes.length).to.equal(3);
        expect(fetchCalls.length).to.equal(1);
      }
    } finally {
      globalThis.fetch = origFetch;
      if (origViteChainId === undefined) delete process.env.VITE_CHAIN_ID;
      else process.env.VITE_CHAIN_ID = origViteChainId;
      if (origIpfsGw === undefined) delete process.env.IPFS_GATEWAY;
      else process.env.IPFS_GATEWAY = origIpfsGw;
      if (origKuboGw === undefined) delete process.env.KUBO_GATEWAY;
      else process.env.KUBO_GATEWAY = origKuboGw;
      if (origIpfsRpc === undefined) delete process.env.IPFS_RPC;
      else process.env.IPFS_RPC = origIpfsRpc;
      if (origKuboRpc === undefined) delete process.env.KUBO_RPC;
      else process.env.KUBO_RPC = origKuboRpc;
      if (origCompileFlag === undefined) delete globalThis.__GENOCHAIN_NON_LOCAL_CHAIN__;
      else globalThis.__GENOCHAIN_NON_LOCAL_CHAIN__ = origCompileFlag;
      clearKuboLocalRefsCache();
      clearLocalIpfsCache();
    }
  });

  it("R18-07a [Gate 19]: Frontend Phenopacket fuzzing, ErrorBoundary, non-overlapping slow polling, quote-aware XSS sanitizer, PII pseudonymization, multi-account/dataId vault isolation & Private Gateway read precedence", async function () {
    // 1. H-02 / UNC-01: Malformed & prototype-hostile Phenopacket fuzzing never throws TypeError
    const evilObj = Object.create(null);
    const evilToString = { toString: null, valueOf: null };
    const malformedPayloads = [
      null,
      undefined,
      [],
      "not-an-object",
      {
        files: { not: "an-array" },
        measurements: { assay: 123 },
        phenotypicFeatures: [{ type: { id: 12345, label: { nested: "obj" } } }, null, 42],
        diseases: [{ term: { label: evilToString } }],
        interpretations: [{ diagnosis: { genomicInterpretations: [{ variantInterpretation: { variationDescriptor: { id: evilObj, geneContext: { symbol: { bad: 1 } }, vcfRecord: { chrom: 99, pos: "NaN", genomeAssembly: evilToString }, allelicState: { label: [] } } } }] } }],
        subject: { id: evilToString, bloodGroup: { o: "pos" }, ancestry: ["EAS"] },
        metaData: { externalReferences: { bad: true } },
        format: { mime: "vcf" },
      },
      {
        files: [{ uri: 42, fileAttributes: { fileFormat: evilObj, summaryDataHash: evilToString } }],
        measurements: [{ assay: { id: "LOINC:882-1" }, value: { ontologyClass: { label: evilToString } } }],
        subject: { bloodGroup: "O+" },
      },
    ];
    for (const payload of malformedPayloads) {
      const fields = extractSafePhenopacketFields({
        ipfsMeta: payload,
        raw: { rawCiphertextCid: CID_A, summaryCiphertextCid: CID_B },
        dId: 99,
      });
      expect(typeof fields.geneSym).to.equal("string");
      expect(typeof fields.geneInfo).to.equal("string");
      expect(typeof fields.chrom).to.equal("string");
      expect(typeof fields.cleanRsId).to.equal("string");
      expect(typeof fields.dataFormat).to.equal("string");
      expect(typeof fields.bloodGrp).to.equal("string");
      expect(typeof fields.firstDiseaseLabel).to.equal("string");
      expect(typeof fields.hancestroLabel).to.equal("string");
      expect(Number.isFinite(fields.posVal)).to.equal(true);
      expect(typeof extractPhenopacketBloodGroup(payload)).to.equal("string");
    }
    expect(asSafeString(evilToString, "fallback")).to.equal("fallback");
    expect(asSafeString(evilObj, "fallback")).to.equal("fallback");
    expect(asSafeNumber("112241766")).to.equal(112241766);
    expect(asArray({ a: 1 })).to.deep.equal([]);

    // Verify ErrorBoundary exists, wraps <App />, and contains 0 raw Unicode emojis
    const ebSrc = fs.readFileSync(path.resolve("frontend/src/components/common/ErrorBoundary.jsx"), "utf8");
    const appSrc = fs.readFileSync(path.resolve("frontend/src/App.jsx"), "utf8");
    const filtersSrc = fs.readFileSync(path.resolve("frontend/src/hooks/useGenomicFilters.js"), "utf8");
    expect(ebSrc).to.include("getDerivedStateFromError");
    expect(ebSrc).to.include("componentDidCatch");
    expect(ebSrc).to.not.match(/[\u{1F300}-\u{1FAFF}]/u);
    expect(appSrc).to.include("ErrorBoundary");
    expect(filtersSrc).to.include('typeof val === "string"');

    // 2. H-06 / NEW-S4-01 / NEW-S4-02: Non-overlapping sequential polling & modal catch guard
    const licSrc = fs.readFileSync(path.resolve("frontend/src/features/researcher/LicensedDatasetsView.jsx"), "utf8");
    const modalSrc = fs.readFileSync(path.resolve("frontend/src/components/modals/AssetDetailModal.jsx"), "utf8");
    expect(licSrc).to.not.include("setInterval(");
    expect(licSrc).to.include("setTimeout(pollOnce,");
    expect(licSrc).to.include('typeof item.gene === "string"');
    expect(modalSrc).to.include(".catch(() =>");

    // Empirical sequential polling probe: slow fetch (> cadence) must NEVER overlap (maxInFlight === 1)
    let inFlight = 0;
    let maxInFlight = 0;
    let pollRuns = 0;
    let cancelled = false;
    let pollTimer = null;
    await new Promise((resolve) => {
      const slowPoll = async () => {
        if (cancelled) return;
        inFlight += 1;
        maxInFlight = Math.max(maxInFlight, inFlight);
        try {
          await new Promise((r) => setTimeout(r, 80));
          pollRuns += 1;
        } finally {
          inFlight -= 1;
        }
        if (pollRuns >= 3) {
          cancelled = true;
          resolve();
          return;
        }
        if (!cancelled) {
          pollTimer = setTimeout(slowPoll, 15);
        }
      };
      slowPoll();
    });
    if (pollTimer) clearTimeout(pollTimer);
    expect(maxInFlight).to.equal(1);
    expect(pollRuns).to.equal(3);

    // 3. M-03: Quote-aware O(N) HTML sanitizer neutralizes quote-smuggled tags & unclosed scripts while preserving VCF alleles
    const smuggledIframe = sanitizeGenomicMetadata('<iframe title="<" srcdoc="<script>alert(1)</script>">fallback</iframe>clean');
    expect(smuggledIframe).to.equal("clean");
    const smuggledIframeUnclosed = sanitizeGenomicMetadata('<iframe title="<" srcdoc="<script>alert(1)</script>">');
    expect(smuggledIframeUnclosed).to.equal("");
    const smuggledImg = sanitizeGenomicMetadata('<img title="<" src=x onerror=alert(1)>safe');
    expect(smuggledImg).to.equal("safe");
    const unclosedScript = sanitizeGenomicMetadata("prefix<script>alert(1)");
    expect(unclosedScript).to.equal("prefix");
    const unclosedComment = sanitizeGenomicMetadata("keep<!-- hidden payload");
    expect(unclosedComment).to.equal("keep");
    const vcfSafe = sanitizeGenomicMetadata("MAF < 5% <DEL> <INS> <NON_REF> <STR> <DEL:ME:ALU> <b>ClinVar rs671</b>");
    expect(vcfSafe).to.include("MAF < 5%");
    expect(vcfSafe).to.include("<DEL>");
    expect(vcfSafe).to.include("<INS>");
    expect(vcfSafe).to.include("<NON_REF>");
    expect(vcfSafe).to.include("<DEL:ME:ALU>");
    expect(vcfSafe).to.include("<b>ClinVar rs671</b>");
    // O(N) non-quadratic guard: 15,000 unclosed <svg> tags must strip cleanly in < 100ms
    const tSan0 = Date.now();
    expect(sanitizeGenomicMetadata("<svg>".repeat(15000))).to.equal("");
    expect(Date.now() - tSan0).to.be.below(100);

    // 4. H-04 / NEW-S5-01: Zero raw PII / filename / col-10 / DONOR_ / SUBJ_ / non-mito FASTA header leakage
    const piiGenericVcf = "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT\tPATIENT_JOHN_DOE_MRN9988\nchr7\t55249071\trs9999999\tC\tT\t99\tPASS\tDP=64\tGT\t0/1\n";
    const vcfRes = parseVcfMetadata(piiGenericVcf, "John_Doe_MRN_998877.vcf");
    expect(vcfRes.detectedSubject).to.equal("SAMPLE_LOCAL_01");
    expect(JSON.stringify(vcfRes).toLowerCase()).to.not.include("john");
    expect(JSON.stringify(vcfRes).toLowerCase()).to.not.include("mrn");
    const piiAldhVcf = "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT\tPATIENT_JOHN_DOE_MRN9988\nchr12\t112241766\trs671\tG\tA\t99\tPASS\tGENE=ALDH2\tGT\t0/1\n";
    const aldhRes = parseVcfMetadata(piiAldhVcf, "John_Doe_MRN_998877.vcf");
    expect(JSON.stringify(aldhRes).toLowerCase()).to.not.include("john");
    expect(JSON.stringify(aldhRes).toLowerCase()).to.not.include("mrn");

    const fastqRes = parseVcfMetadata("@PATIENT_JANE_SMITH_001\nACGTACGT\n+\nIIIIIIII\n", "Jane_Smith_Run.fastq");
    expect(fastqRes.detectedSubject).to.equal("RUN_FASTQ_LOCAL_01");
    expect(JSON.stringify(fastqRes).toLowerCase()).to.not.include("jane");

    const fastaRes = parseVcfMetadata(">Bob_Private_Donor_ChrM\nACGTACGTACGT\n", "Bob_Private.fasta");
    expect(fastaRes.detectedSubject).to.equal("REF_FASTA_LOCAL_01");
    expect(JSON.stringify(fastaRes).toLowerCase()).to.not.include("bob");
    // Non-mitochondrial FASTA header carrying donor name / MRN MUST NOT leak into detectedGene or detectedTrait
    const fastaNonMitoRes = parseVcfMetadata(">Bob_Private_Donor_Chr1\nACGTACGTACGT\n", "Bob_Private_Chr1.fasta");
    expect(fastaNonMitoRes.detectedSubject).to.equal("REF_FASTA_LOCAL_01");
    expect(JSON.stringify(fastaNonMitoRes).toLowerCase()).to.not.include("bob");
    expect(fastaNonMitoRes.detectedGene).to.include("CONTIG_LOCAL_01");
    const fastaCanonicalRes = parseVcfMetadata(">chr12 Homo sapiens\nACGTACGT\n", "ref.fasta");
    expect(fastaCanonicalRes.detectedGene).to.include("chr12");

    const jsonResPii = parseVcfMetadata(JSON.stringify({ subject: { id: "DONOR_John_Doe" } }), "donor.json");
    expect(jsonResPii.detectedSubject).to.equal("SUBJECT_PHENOPACKET");
    const canonAnon = "ANON_0123456789abcdef0123456789abcdef";
    const jsonResCanon = parseVcfMetadata(JSON.stringify({ subject: { id: canonAnon } }), "donor.json");
    expect(jsonResCanon.detectedSubject).to.equal(canonAnon);

    for (const rawId of ["MRN_12345", "DONOR_John_Doe", "SUBJ_123", "Patient_Alice"]) {
      const hashed = pseudonymizeSubjectId(rawId, null, { strict: true });
      expect(hashed).to.match(/^ANON_[0-9a-f]{32}$/);
      expect(hashed).to.not.include("MRN");
      expect(hashed).to.not.include("John");
      expect(hashed).to.not.include("SUBJ");
      expect(hashed).to.not.include("Alice");
    }
    expect(pseudonymizeSubjectId(canonAnon, null, { strict: true })).to.equal(canonAnon);
    // Stricter R2-M4 / INV-01 invariant: only canonical SEED_COHORT_\d{2,4} and SAMPLE_1000G_[A-Z0-9]{3,10}
    // (plus non-numeric hex ANON_/DONOR_) are exempted; freeform SEED_*/COHORT_* and pure-digit IDs are hashed!
    expect(pseudonymizeSubjectId("SEED_COHORT_01", null, { strict: true })).to.equal("SEED_COHORT_01");
    expect(pseudonymizeSubjectId("SAMPLE_1000G_KHV01", null, { strict: true })).to.equal("SAMPLE_1000G_KHV01");
    expect(pseudonymizeSubjectId("SEED_KHV_01", null, { strict: true })).to.match(/^ANON_[0-9a-f]{32}$/);
    expect(pseudonymizeSubjectId("COHORT_JOHN_DOE_MRN123", null, { strict: true })).to.match(/^ANON_[0-9a-f]{32}$/);
    expect(pseudonymizeSubjectId("SEED_NGUYEN_VAN_A", null, { strict: true })).to.match(/^ANON_[0-9a-f]{32}$/);
    expect(pseudonymizeSubjectId("DONOR_079203012345", null, { strict: true })).to.match(/^ANON_[0-9a-f]{32}$/);
    const pp = buildPhenopacket({
      subjectId: "DONOR_John_Doe",
      geneSymbol: "ALDH2",
      rsId: "rs671",
      rawCid: CID_A,
      summaryCid: CID_B,
      rawDataHash: "0x" + "11".repeat(32),
      summaryDataHash: "0x" + "22".repeat(32),
    });
    expect(pp.subject.id).to.match(/^ANON_[0-9a-f]{32}$/);
    expect(JSON.stringify(pp)).to.not.include("DONOR_John_Doe");

    // 5. H-05 / Bonus #2 / UNC-03 / L-FE-01 / L-FE-02: Multi-account & composite dataId vault isolation
    clearVaultMemoryCache();
    const kpB1 = await generateAsymmetricKeyPair(true);
    const kpB2 = await generateAsymmetricKeyPair(true);
    const pubB1 = await exportPublicKey(kpB1.publicKey);
    const capData1 = await packageKeyCapsule("aa".repeat(32), pubB1, buyer.address, seller.address);
    const capData2 = await packageKeyCapsule("bb".repeat(32), pubB1, buyer.address, seller.address);
    await saveBuyerCapsulePersistent(CID_A, capData1, buyer.address, 1);
    await saveBuyerCapsulePersistent(CID_A, capData2, buyer.address, 2);
    expect(await loadBuyerCapsulePersistent(CID_A, buyer.address, 1)).to.equal(capData1);
    expect(await loadBuyerCapsulePersistent(CID_A, buyer.address, 2)).to.equal(capData2);
    // Account B2 must NEVER see Account B1's buyer or owner capsules
    const b2BuyerCaps = await getAllBuyerCapsulesPersistent(buyer2.address);
    expect(b2BuyerCaps.length).to.equal(0);
    await saveOwnerCapsulePersistent(CID_B, capData1, buyer.address);
    const b2OwnerCaps = await getAllOwnerCapsulesPersistent(buyer2.address);
    expect(b2OwnerCaps.length).to.equal(0);
    // L-FE-01: loadPersistentKeyPair must NOT mutate activeVaultAccount
    await savePersistentKeyPair(buyer2.address, kpB2);
    await saveOwnerCapsulePersistent(CID_C, "owner-cap-b2", buyer2.address);
    await savePersistentKeyPair(buyer.address, kpB1); // activeVaultAccount = buyer
    await saveOwnerCapsulePersistent(CID_C, "owner-cap-b1", buyer.address);
    await loadPersistentKeyPair(buyer2.address); // read-only: MUST keep activeVaultAccount = buyer
    expect(await loadOwnerCapsulePersistent(CID_C)).to.equal("owner-cap-b1");
    expect(await loadOwnerCapsulePersistent(CID_C, buyer2.address)).to.equal("owner-cap-b2");
    // L-FE-02: Legacy GENO-WALLET-BACKUP-v1 rejected by default, accepted ONLY with { allowLegacyV1: true }
    const v1Sig = await buyer.signMessage(`GENOMICS_IDENTITY_KEY_BACKUP:${buyer.address.toLowerCase()}:v1`);
    const v1Hash = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(v1Sig));
    const v1Aes = await crypto.subtle.importKey("raw", v1Hash, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
    const v1Iv = crypto.getRandomValues(new Uint8Array(12));
    const v1Priv = await crypto.subtle.exportKey("jwk", kpB1.privateKey);
    const v1Plain = new TextEncoder().encode(JSON.stringify({ account: buyer.address.toLowerCase(), pubJwk: JSON.parse(pubB1), privJwk: v1Priv, capsules: [] }));
    const v1Ct = new Uint8Array(await crypto.subtle.encrypt({ name: "AES-GCM", iv: v1Iv }, v1Aes, v1Plain));
    const legacyV1Backup = JSON.stringify({
      version: "GENO-WALLET-BACKUP-v1",
      account: buyer.address.toLowerCase(),
      ivHex: Buffer.from(v1Iv).toString("hex"),
      ciphertextHex: Buffer.from(v1Ct).toString("hex"),
    });
    await expect(restoreWalletKeyBackup(buyer, buyer.address, legacyV1Backup)).to.be.rejectedWith(/disabled by default/i);
    const legacyOk = await restoreWalletKeyBackup(buyer, buyer.address, legacyV1Backup, { allowLegacyV1: true });
    expect(legacyOk.privateKey).to.not.equal(null);

    // 6. H-01 / H-03 / M-01 / L-FE-03 / L-FE-04 / L-SC-05: Private Gateway read precedence + source checks
    const origFetch = globalThis.fetch;
    const origRpc = process.env.KUBO_RPC;
    const origGw = process.env.KUBO_GATEWAY;
    const seenUrls = [];
    try {
      process.env.KUBO_RPC = "http://127.0.0.1:5001";
      process.env.KUBO_GATEWAY = "https://private-gw.genochain.example";
      clearKuboLocalRefsCache();
      globalThis.fetch = async (url) => {
        seenUrls.push(String(url));
        return new Response(new Uint8Array([71, 69, 78, 79]), { status: 200 });
      };
      const out = await fetchFromKuboGateway(CID_A, "https://private-gw.genochain.example", {
        authHeaders: { "X-GenoChain-Address": buyer.address },
      });
      expect(out.length).to.equal(4);
      expect(seenUrls.every((u) => !u.includes("127.0.0.1:5001")), `Leaked Kubo RPC read: ${seenUrls}`).to.equal(true);
      expect(seenUrls[0]).to.include("https://private-gw.genochain.example/ipfs/");
    } finally {
      globalThis.fetch = origFetch;
      if (origRpc === undefined) delete process.env.KUBO_RPC; else process.env.KUBO_RPC = origRpc;
      if (origGw === undefined) delete process.env.KUBO_GATEWAY; else process.env.KUBO_GATEWAY = origGw;
      clearKuboLocalRefsCache();
    }
    expect(isLocalRawKuboGateway("http://127.0.0.1:8080")).to.equal(true);
    expect(isLocalRawKuboGateway("https://ipfs.genochain.example")).to.equal(false);
    expect(isLocalRawKuboRpc("http://127.0.0.1:5001")).to.equal(true);
    expect(isLocalRawKuboRpc("https://ipfs.genochain.example")).to.equal(false);
    expect(typeof isNonLocalConfiguredChain()).to.equal("boolean");

    // Live EVM L-FE-04 probe: lookupReusableRegistrationCommitment queries REAL GenomicsRegistry.registrationCommitments(commitKey)
    const rawHashCommit = "0x" + "55".repeat(32);
    const saltCommit = "0x" + "77".repeat(32);
    const innerCommitHash = ethers.solidityPackedKeccak256(
      ["bytes32", "bytes32", "address"],
      [rawHashCommit, saltCommit, seller.address]
    );
    const commitTxLive = await registry.connect(seller).commitGenomicData(innerCommitHash);
    const commitRecLive = await commitTxLive.wait();
    const expectedCommitKey = computeRegistrationCommitKey(innerCommitHash, seller.address);
    expect(await registry.registrationCommitments(expectedCommitKey)).to.equal(BigInt(commitRecLive.blockNumber));
    const memSession = new Map();
    const fakeSessionStore = {
      getItem: (k) => (memSession.has(k) ? memSession.get(k) : null),
      setItem: (k, v) => memSession.set(k, String(v)),
      removeItem: (k) => memSession.delete(k),
    };
    const cStorageKey = `GENO_COMMIT_REVEAL:${seller.address.toLowerCase()}:${rawHashCommit.toLowerCase()}`;
    fakeSessionStore.setItem(
      cStorageKey,
      JSON.stringify({ commitHash: innerCommitHash, secretSalt: saltCommit, commitBlock: 0 })
    );
    const resumed = await lookupReusableRegistrationCommitment(
      registry.connect(seller),
      seller.address,
      rawHashCommit,
      fakeSessionStore
    );
    expect(resumed.secretSalt).to.equal(saltCommit);
    expect(resumed.commitHash).to.equal(innerCommitHash);
    expect(resumed.commitBlock).to.equal(Number(commitRecLive.blockNumber));

    const dsSrc = fs.readFileSync(path.resolve("frontend/src/services/datasetService.js"), "utf8");
    const adminSrc = fs.readFileSync(path.resolve("frontend/src/features/admin/AdminPortal.jsx"), "utf8");
    const deploySrc = fs.readFileSync(path.resolve("scripts/deploy/deploy.js"), "utf8");
    expect(dsSrc).to.include("timeoutMs = 90000");
    expect(dsSrc).to.include("registrationCommitments");
    expect(dsSrc).to.include("GENO_COMMIT_REVEAL:");
    expect(adminSrc).to.include("tok.balanceOf(activeAddr)");
    expect(deploySrc).to.include("ALLOW_OPEN_FAUCET");
    expect(deploySrc).to.include("Refusing open faucet deployment on non-local");
  });

  it("R18-07b [Gate 20]: Private IPFS Gateway per-wallet GET isolation, trusted-proxy CIDRs, spooled-byte abort/bad-SHA quota, 80 stalled POSTs, deadlines, minimal cached /healthz, permanent originalCreator cache, 502 refresh timeout & atomic swarm keygen", async function () {
    const pyBin = resolvePythonBin();
    const pyScript = `
import concurrent.futures, hashlib, http.client, json, os, socket, sqlite3, stat, sys, tempfile, threading, time, urllib.error, urllib.request
from eth_account import Account
from eth_account.messages import encode_defunct
import deploy.ipfs_access_gateway as gw
import deploy.generate_swarm_key as keygen

CHAIN_ID = 31337
REGISTRY = "0x1111111111111111111111111111111111111111"
OWNER   = Account.from_key("0x" + "11" * 32)
WALLET_A = Account.from_key("0x" + "22" * 32)
WALLET_B = Account.from_key("0x" + "33" * 32)
STRANGER = Account.from_key("0x" + "44" * 32)

CID_PRIV = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
CID_PUB  = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
CID_UP   = "bafybeigdyrzt5sfp7udm7hu76uh7y26nf3efuylqabf3oclgtqy55fbzdi"

def sign_get(acct, cid, data_id, ts, nonce):
    msg = gw.build_siwe_auth_message(CHAIN_ID, REGISTRY, data_id, cid, acct.address, ts, nonce)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    return {
        "X-GenoChain-Data-Id": str(data_id),
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
    }

def sign_upload(acct, sha_hex, ts, nonce):
    msg = gw.build_siwe_upload_message(CHAIN_ID, REGISTRY, sha_hex, acct.address, ts, nonce)
    sig = acct.sign_message(encode_defunct(text=msg)).signature.hex()
    return {
        "Content-Type": "application/octet-stream",
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig if sig.startswith("0x") else "0x" + sig,
        "X-GenoChain-Content-Sha256": sha_hex,
    }

# 1. Trusted proxy CIDR resolution (NEW-S2-02)
nets = gw.parse_trusted_proxy_cidrs("127.0.0.1/32,172.18.0.0/16")
assert gw.resolve_client_ip("203.0.113.5", {"X-Real-IP": "1.2.3.4", "X-Forwarded-For": "5.6.7.8"}, nets) == "203.0.113.5"
assert gw.resolve_client_ip("172.18.0.4", {"X-Forwarded-For": "9.9.9.9, 198.51.100.7, 172.18.0.2"}, nets) == "198.51.100.7"
assert gw.resolve_client_ip("127.0.0.1", {"X-Real-IP": "198.51.100.9"}, nets) == "198.51.100.9"
assert gw.resolve_client_ip("127.0.0.1", {"X-Real-IP": "198.51.100.9"}, []) == "127.0.0.1"

# 2. NonceStore per-wallet saturation isolation (H-07)
with tempfile.TemporaryDirectory() as td:
    ns_db = os.path.join(td, "nonces.sqlite")
    ns = gw.NonceStore(db_path=ns_db, max_entries=100, max_entries_per_address=2, upload_max_entries=100, upload_max_entries_per_address=2)
    try:
        t0 = int(time.time())
        assert ns.consume_checked(WALLET_A.address, "na0000000000000001", now_ts=t0) == "ok"
        assert ns.consume_checked(WALLET_A.address, "na0000000000000002", now_ts=t0) == "ok"
        assert ns.consume_checked(WALLET_A.address, "na0000000000000003", now_ts=t0) == "wallet_saturated"
        # Wallet B MUST remain completely unaffected!
        assert ns.consume_checked(WALLET_B.address, "nb0000000000000001", now_ts=t0) == "ok"
    finally:
        ns.close()

    # 3. Permanent originalCreator cache (M-07)
    class FakeNft:
        def __init__(self):
            self.calls = 0
        def get_creator(self, token_id):
            self.calls += 1
            return OWNER.address if token_id == 1 else "0x0000000000000000000000000000000000000000"
    adapter = gw.Web3RegistryAdapter.__new__(gw.Web3RegistryAdapter)
    adapter._cache_lock = threading.Lock()
    adapter._original_creator_cache = {}
    adapter._max_creator_cache_entries = 100_000
    adapter._cached_genomic_nft = None
    adapter._zk_verifier_cache = None
    fake_nft = FakeNft()
    class _FnCall:
        def __init__(self, fn, *args): self._fn = fn; self._args = args
        def call(self): return self._fn(*self._args)
    class _RegContract:
        class functions:
            @staticmethod
            def genomicNFT(): return _FnCall(lambda: "0x2222222222222222222222222222222222222222")
    class _NftContract:
        class functions:
            @staticmethod
            def originalCreatorOf(tid): return _FnCall(fake_nft.get_creator, tid)
    class _FakeEthW3:
        def contract(self, address=None, abi=None): return _NftContract()
    class _FakeW3Obj:
        eth = _FakeEthW3()
    adapter.registry = _RegContract()
    adapter.w3 = _FakeW3Obj()
    for _ in range(5):
        assert adapter.get_original_creator(1) == OWNER.address.lower()
    assert fake_nft.calls == 1, f"Expected 1 cached RPC call, got {fake_nft.calls}"
    # Zero address must NOT be cached
    assert adapter.get_original_creator(2) is None
    assert adapter.get_original_creator(2) is None
    assert fake_nft.calls == 3

    # 4. Live HTTP Gateway: per-wallet GET 429 vs Wallet B 200, minimal cached /healthz,
    #    bad-SHA + mid-stream abort quota charging, 80 stalled POSTs, deadlines, download concurrency cap,
    #    negative-cached ineligible EOAs & 502 refresh timeout!
    class G20Reg:
        def __init__(self):
            self.connected_calls = 0
            self.elig_calls = 0
            self.block_refresh = None
            self.datasets = [{
                "dataId": 1, "tokenId": 1, "currentOwner": OWNER.address, "originalCreator": OWNER.address,
                "rawCid": CID_PRIV, "summaryCid": "", "metadataCid": CID_PUB, "status": 0,
            }]
        def is_connected(self):
            self.connected_calls += 1
            return True
        def get_all_datasets(self):
            if self.block_refresh is not None:
                self.block_refresh.wait(timeout=3.0)
            return list(self.datasets)
        def get_genomic_data(self, d):
            if int(d) == 1:
                return dict(self.datasets[0])
            raise KeyError("DataNotFound")
        def has_active_access(self, d, buyer):
            return buyer.lower() in {WALLET_A.address.lower(), WALLET_B.address.lower()}
        def check_uploader_eligibility_with_status(self, addr, min_wei=0, min_geno=0):
            self.elig_calls += 1
            if addr.lower() == OWNER.address.lower():
                return True, "owner", False
            return False, "not eligible", False

    class G20Kubo:
        def __init__(self):
            self.slow_stream_gate = None
            self.pins = {CID_PRIV: 20, CID_PUB: 20}
        def health_check(self): return True
        def open_cid_stream(self, cid):
            if self.slow_stream_gate is not None:
                self.slow_stream_gate.wait(timeout=3.0)
            class _FakeStream:
                def __init__(self, data):
                    self._data = data
                    self._pos = 0
                def read(self, n=-1):
                    if self._pos >= len(self._data): return b""
                    if n < 0: n = len(self._data)
                    out = self._data[self._pos:self._pos + n]
                    self._pos += len(out)
                    return out
                def close(self): pass
            return _FakeStream(b'{"ok":true,"cid":"' + cid.encode("ascii") + b'"}')
        def add_stream(self, stream, filename, content_length, cid_version=1, pin=True, only_hash=False):
            data = stream.read(content_length)
            return {"cid": CID_UP, "size": len(data)}
        def list_recursive_pins(self): return list(self.pins.keys())
        def unpin_cid(self, cid): return True

    reg = G20Reg()
    kubo = G20Kubo()
    now_box = [int(time.time())]
    srv = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
        registry_adapter=reg, kubo_adapter=kubo, state_db_path=os.path.join(td, "g20.sqlite"),
        upload_policy="onchain-eligible", now_fn=lambda: now_box[0],
        max_uploads_per_hour=50, max_upload_bytes_per_hour=3000,
        auth_get_rate_per_min=3, unauth_get_rate_per_min=4,
        upload_ip_rate_per_min=200, ineligible_ip_rate_per_min=3,
        health_cache_ttl_sec=5.0, header_read_deadline_sec=0.45,
        upload_body_deadline_sec=0.45, max_concurrent_downloads_per_ip=2,
        catalog_wait_timeout_sec=0.2,
    )
    port = srv.server_address[1]
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        # 4A. Minimal cached /healthz (M-06)
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as r1:
            hz1 = json.loads(r1.read().decode("utf-8"))
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as r2:
            hz2 = json.loads(r2.read().decode("utf-8"))
        assert set(hz1.keys()) == {"status", "rpcConnected", "kuboConnected"}, f"Extra /healthz keys: {hz1}"
        assert hz1["status"] == "ok" and hz2 == hz1
        assert reg.connected_calls == 1, f"/healthz was not cached: connected_calls={reg.connected_calls}"

        # 4B. Per-wallet GET isolation: Wallet A floods -> 429; Wallet B on same IP -> 200!
        def get_priv(acct, nonce):
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/ipfs/{CID_PRIV}",
                headers=sign_get(acct, CID_PRIV, 1, now_box[0], nonce),
            )
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                return e.code
        for i in range(3):
            assert get_priv(WALLET_A, f"g20waget000000000{i}") == 200
        assert get_priv(WALLET_A, "g20waget0000000009") == 429, "Wallet A should hit per-wallet GET 429"
        assert get_priv(WALLET_B, "g20wbget0000000001") == 200, "Wallet B on same IP must still get 200!"

        # 4C. Unauth public GET hits per-IP limit cleanly (4 allowed -> 5th is 429)
        pub_codes = []
        for _ in range(5):
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/ipfs/{CID_PUB}", timeout=5) as r:
                    pub_codes.append(r.status)
            except urllib.error.HTTPError as e:
                pub_codes.append(e.code)
        assert pub_codes == [200, 200, 200, 200, 429], f"Unexpected unauth GET codes: {pub_codes}"
        # Even while unauth IP bucket is saturated, authenticated Wallet B STILL gets 200!
        assert get_priv(WALLET_B, "g20wbget0000000002") == 200, "Unauth IP flood starved authenticated Wallet B!"

        # 4D. H-08: Bad-SHA debits bytes_spooled AND burns upload nonce; mid-stream abort debits bytes_spooled until 429!
        bad_payload = b"X" * 1200
        wrong_sha = hashlib.sha256(b"DIFFERENT").hexdigest()
        bad_nonce = "g20badshanonced001"
        req_bad = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload",
            data=bad_payload, headers=sign_upload(OWNER, wrong_sha, now_box[0], bad_nonce), method="POST",
        )
        try:
            urllib.request.urlopen(req_bad, timeout=5)
            raise AssertionError("Expected 400 on bad SHA")
        except urllib.error.HTTPError as e:
            assert e.code == 400
        # Replaying same nonce MUST fail 401 (nonce was consumed on bad SHA!)
        req_replay = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload",
            data=b"DIFFERENT", headers=sign_upload(OWNER, wrong_sha, now_box[0], bad_nonce), method="POST",
        )
        try:
            urllib.request.urlopen(req_replay, timeout=5)
            raise AssertionError("Expected 401 on bad-SHA nonce replay")
        except urllib.error.HTTPError as e:
            assert e.code == 401

        # Mid-stream partial fixed-length abort (Content-Length: 1600 fits 1200+1600<=3000; sends 1400 bytes then closes) debits 1400 bytes -> total 2600/3000!
        part_sha = hashlib.sha256(b"Y" * 1600).hexdigest()
        part_hdrs = sign_upload(OWNER, part_sha, now_box[0], "g20midabortfix0001")
        s_ab = socket.create_connection(("127.0.0.1", port), timeout=5)
        raw_req = (
            "POST /api/v0/upload HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 1600\\r\\n"
            + "".join(f"{k}: {v}\\r\\n" for k, v in part_hdrs.items())
            + "\\r\\n"
        ).encode("ascii") + (b"Y" * 1400)
        s_ab.sendall(raw_req)
        s_ab.shutdown(socket.SHUT_WR)
        ab_resp = b""
        try:
            ab_resp = s_ab.recv(4096)
        except OSError:
            pass
        s_ab.close()
        assert b"400" in ab_resp, f"Expected 400 on partial mid-stream abort, got {ab_resp[:120]}"
        time.sleep(0.15)
        # Now 2600/3000 bytes used -> next 800-byte upload MUST hit 429 quota exceeded!
        over_payload = b"Z" * 800
        req_over = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload",
            data=over_payload, headers=sign_upload(OWNER, hashlib.sha256(over_payload).hexdigest(), now_box[0], "g20overquota000001"), method="POST",
        )
        try:
            urllib.request.urlopen(req_over, timeout=5)
            raise AssertionError("Expected 429 after bad-SHA + mid-stream abort quota debit")
        except urllib.error.HTTPError as e:
            assert e.code == 429, f"Expected 429 after H-08 debits, got {e.code}"

        # 4E. M-08: Negative cache on ineligible EOA + per-IP ineligible burst 429
        in_sha = hashlib.sha256(b"A").hexdigest()
        elig_codes = []
        for i in range(4):
            req_in = urllib.request.Request(
                f"http://127.0.0.1:{port}/api/v0/upload",
                data=b"A", headers=sign_upload(STRANGER, in_sha, now_box[0], f"g20inelignonce0000{i}"), method="POST",
            )
            try:
                urllib.request.urlopen(req_in, timeout=5)
            except urllib.error.HTTPError as e:
                elig_codes.append(e.code)
        assert elig_codes == [403, 403, 403, 429], f"Unexpected M-08 codes: {elig_codes}"
        assert reg.elig_calls == 1, f"Ineligible EOA was not negative-cached: elig_calls={reg.elig_calls}"

        # 4F. H-09: 80 concurrent stalled unauth POSTs reject fast + live /healthz responds without stall
        def _stalled_unauth(_idx):
            t_s = time.monotonic()
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                s.sendall(b"POST /api/v0/upload HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 500000\\r\\nX-GenoChain-Timestamp: bad\\r\\n\\r\\n")
                s.settimeout(3.0)
                data = s.recv(1024)
                return (b"401" in data or b"503" in data), (time.monotonic() - t_s)
            finally:
                s.close()
        t_burst0 = time.monotonic()
        with concurrent.futures.ThreadPoolExecutor(max_workers=80) as ex:
            futs = [ex.submit(_stalled_unauth, i) for i in range(80)]
            t_hz0 = time.monotonic()
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=3) as rhz:
                hz_code = rhz.status
            hz_dt = time.monotonic() - t_hz0
            res_80 = [f.result() for f in futs]
        burst_dt = time.monotonic() - t_burst0
        assert all(ok for ok, _ in res_80), f"Some stalled POSTs failed: {sum(1 for ok,_ in res_80 if ok)}/80"
        med_dt = sorted(dt for _, dt in res_80)[40]
        assert hz_code == 200 and hz_dt < 0.5, f"/healthz stalled during 80 POST burst: {hz_dt:.3f}s"
        assert med_dt < 0.5 and burst_dt < 2.0, f"80 stalled POSTs too slow: median={med_dt:.3f}s total={burst_dt:.3f}s"

        # 4G. Bonus #4: Multi-header AND single-line 1-byte drip Slowloris MUST abort 408 near deadline!
        s_hdr = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            s_hdr.sendall(b"GET /healthz HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\n")
            s_hdr.setblocking(False)
            hdr_resp = b""
            for _ in range(12):
                time.sleep(0.12)
                try:
                    ch = s_hdr.recv(1024)
                    if ch:
                        hdr_resp += ch
                        break
                except BlockingIOError:
                    pass
                try:
                    s_hdr.sendall(b"X-Drip: 1\\r\\n")
                except OSError:
                    break
            assert b"408" in hdr_resp, f"Expected 408 on drip-feed header timeout, got {hdr_resp[:80]}"
        finally:
            s_hdr.close()

        # 4G-2. Single-header-line 1-byte drip Slowloris MUST NOT bypass 0.45s header deadline via BufferedReader.readline!
        s_line = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            t_sl0 = time.monotonic()
            s_line.sendall(b"GET /healthz HTTP/1.1\\r\\nX-Single-Line: ")
            s_line.setblocking(False)
            sl_resp = b""
            for _ in range(12):
                time.sleep(0.12)
                try:
                    ch = s_line.recv(1024)
                    if ch:
                        sl_resp += ch
                        break
                except BlockingIOError:
                    pass
                try:
                    s_line.sendall(b"A")
                except OSError:
                    break
            sl_dt = time.monotonic() - t_sl0
            assert b"408" in sl_resp and sl_dt < 1.1, f"Single-line Slowloris bypassed header deadline: dt={sl_dt:.2f}s resp={sl_resp[:80]}"
        finally:
            s_line.close()

        # 4G-3. H-09: 16 concurrent unauth 404 POSTs trickling 1024B/8ms MUST reject 0ms without starving /healthz!
        def _trickle_404(_i):
            t_tr0 = time.monotonic()
            st = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                st.sendall(b"POST /nonexistent HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 8388608\\r\\n\\r\\n")
                st.settimeout(1.5)
                r = st.recv(1024)
                return b"404" in r, (time.monotonic() - t_tr0)
            finally:
                st.close()
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
            tr_futs = [ex.submit(_trickle_404, i) for i in range(16)]
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=3) as rhz2:
                assert rhz2.status == 200
            tr_res = [f.result() for f in tr_futs]
        assert all(ok and dt < 0.25 for ok, dt in tr_res), f"Unauth 404 trickle DoS stalled workers: {tr_res[:4]}"

        # 4G-4. H-08: Both fixed-length 408 partial-buffer timeout AND chunked mid-stream disconnect MUST debit exact bytes_spooled!
        now_box[0] += 3700  # advance past earlier 1h upload window so OWNER has fresh 3000B budget
        t_408_sha = hashlib.sha256(b"Q" * 1500).hexdigest()
        t_408_hdrs = sign_upload(OWNER, t_408_sha, now_box[0], "g20408partial00001")
        s_408 = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            s_408.sendall(
                (
                    "POST /api/v0/upload HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 1500\\r\\n"
                    + "".join(f"{k}: {v}\\r\\n" for k, v in t_408_hdrs.items())
                    + "\\r\\n"
                ).encode("ascii") + (b"Q" * 1400)
            )
            s_408.settimeout(3.0)
            resp_408 = s_408.recv(4096)
            assert b"408" in resp_408, f"Expected 408 on stalled fixed-length upload, got {resp_408[:80]}"
        finally:
            s_408.close()

        # Chunked mid-stream disconnect: 700B chunk 1 + 400B of 700B chunk 2 + EOF -> 400 + debits 1100B! (total 2500/3000)
        ch_ab_sha = hashlib.sha256(b"C" * 1400).hexdigest()
        ch_ab_hdrs = sign_upload(OWNER, ch_ab_sha, now_box[0], "g20chunkmidabort1")
        s_cha = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            s_cha.sendall(
                (
                    "POST /api/v0/upload HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nTransfer-Encoding: chunked\\r\\n"
                    + "".join(f"{k}: {v}\\r\\n" for k, v in ch_ab_hdrs.items())
                    + "\\r\\n"
                ).encode("ascii") + b"2bc\\r\\n" + (b"C" * 700) + b"\\r\\n2bc\\r\\n" + (b"C" * 400)
            )
            s_cha.shutdown(socket.SHUT_WR)
            s_cha.settimeout(3.0)
            resp_cha = s_cha.recv(4096)
            assert b"400" in resp_cha, f"Expected 400 on chunked mid-stream abort, got {resp_cha[:80]}"
        finally:
            s_cha.close()
        time.sleep(0.15)
        # 1400 + 1100 = 2500/3000 debited -> next 600B upload MUST hit 429!
        req_over2 = urllib.request.Request(
            f"http://127.0.0.1:{port}/api/v0/upload",
            data=b"D" * 600, headers=sign_upload(OWNER, hashlib.sha256(b"D" * 600).hexdigest(), now_box[0], "g20overafter408ch01"), method="POST",
        )
        try:
            urllib.request.urlopen(req_over2, timeout=5)
            raise AssertionError("Expected 429 after 408 partial + chunked mid-stream abort quota debit")
        except urllib.error.HTTPError as e:
            assert e.code == 429, f"Expected 429 after 408+chunked debits, got {e.code}"

        # 4H. NEW-S2-01: Per-IP concurrent download stream cap (max=2 -> 3rd returns 429)
        gate = threading.Event()
        kubo.slow_stream_gate = gate
        def _dl(nonce):
            req = urllib.request.Request(
                f"http://127.0.0.1:{port}/ipfs/{CID_PRIV}",
                headers=sign_get(OWNER, CID_PRIV, 1, now_box[0], nonce),
            )
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    r.read()
                    return r.status
            except urllib.error.HTTPError as e:
                return e.code
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            f1 = ex.submit(_dl, "g20concdl0000000001")
            f2 = ex.submit(_dl, "g20concdl0000000002")
            time.sleep(0.15)
            f3 = ex.submit(_dl, "g20concdl0000000003")
            c3 = f3.result()
            gate.set()
            c1, c2 = f1.result(), f2.result()
        kubo.slow_stream_gate = None
        assert sorted([c1, c2, c3]) == [200, 200, 429], f"Expected [200, 200, 429], got {[c1, c2, c3]}"

        # 4I. M-07: Catalog refresh wait timeout returns 502 (fail-closed for ALL dataId>=1, never falling back to stale data)
        # Clear upload_provenance for CID_PRIV so authorize_cid_access MUST verify First-Claimant via catalog_index
        with srv.gateway_upload_limiter._lock, gw._sqlite_write_tx(srv.gateway_upload_limiter._conn):
            srv.gateway_upload_limiter._conn.execute("DELETE FROM upload_provenance")
        block_ev = threading.Event()
        reg.block_refresh = block_ev
        srv.gateway_catalog_index.invalidate()
        # Trigger blocked refresh in background, then assert refresh_now()==False & live HTTP GET returns 502!
        t_ref = threading.Thread(target=lambda: srv.gateway_catalog_index.refresh_now(), daemon=True)
        t_ref.start()
        time.sleep(0.05)
        try:
            assert srv.gateway_catalog_index.refresh_now() is False
            ok_auth, st_auth, _ = gw.authorize_cid_access(
                reg, 1, CID_PRIV, WALLET_B.address, catalog_index=srv.gateway_catalog_index, provenance_lookup=None
            )
            assert ok_auth is False and st_auth == 502, f"Expected (False, 502) for data_id=1 on refresh timeout, got {(ok_auth, st_auth)}"
            req_502 = urllib.request.Request(
                f"http://127.0.0.1:{port}/ipfs/{CID_PRIV}",
                headers=sign_get(WALLET_B, CID_PRIV, 1, now_box[0], "g20refresh5020001"),
            )
            try:
                urllib.request.urlopen(req_502, timeout=5)
                raise AssertionError("Expected 502 on catalog refresh timeout")
            except urllib.error.HTTPError as e:
                assert e.code == 502, f"Expected 502 on catalog timeout, got {e.code}"
        finally:
            block_ev.set()
            reg.block_refresh = None
            t_ref.join(timeout=3.0)
    finally:
        srv.shutdown(); srv.server_close()

    # 5. M-06 cold /healthz fail-closed check (degraded -> 503 with exact 3 keys)
    class _DeadReg(G20Reg):
        def is_connected(self): return False
    srv_dead = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
        registry_adapter=_DeadReg(), kubo_adapter=kubo, state_db_path=os.path.join(td, "dead.sqlite"),
        health_cache_ttl_sec=5.0,
    )
    dead_port = srv_dead.server_address[1]
    threading.Thread(target=srv_dead.serve_forever, daemon=True).start()
    try:
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{dead_port}/healthz", timeout=5)
            raise AssertionError("Expected 503 on degraded /healthz")
        except urllib.error.HTTPError as e:
            assert e.code == 503
            hz_dead = json.loads(e.read().decode("utf-8"))
            assert hz_dead == {"status": "degraded", "rpcConnected": False, "kuboConnected": True}
    finally:
        srv_dead.shutdown(); srv_dead.server_close()

    # 6. L-PY-02: Atomic swarm.key generation & symlink rejection
    key_out = os.path.join(td, "swarm.key")
    res_p1 = keygen.generate_swarm_key_file(key_out, force=False)
    assert str(res_p1) == key_out and os.path.isfile(key_out)
    raw_k = open(key_out, "rb").read()
    lines_k = raw_k.decode("ascii").splitlines()
    assert b"\\r\\n" not in raw_k and lines_k[0] == "/key/swarm/psk/1.0.0/" and lines_k[1] == "/base16/" and len(lines_k[2]) == 64
    try:
        keygen.generate_swarm_key_file(key_out, force=False)
        raise AssertionError("Expected FileExistsError without force")
    except FileExistsError:
        pass
    keygen.generate_swarm_key_file(key_out, force=True)
    raw_k2 = open(key_out, "rb").read()
    assert raw_k2 != raw_k and b"\\r\\n" not in raw_k2
    # Explicit symlink rejection check
    sym_path = os.path.join(td, "symlink_swarm.key")
    try:
        os.symlink(key_out, sym_path)
        sym_created = True
    except OSError:
        sym_created = False
    if sym_created:
        try:
            keygen.generate_swarm_key_file(sym_path, force=True)
            raise AssertionError("Symlink target must be rejected")
        except ValueError:
            pass

print("R18_07B_GATE20_OK")
`;
    const out = execFileSync(pyBin, ["-c", pyScript], {
      cwd: process.cwd(),
      encoding: "utf8",
      timeout: 60000,
    });
    expect(out).to.include("R18_07B_GATE20_OK");
  });

  it("R18-07c [Gate 21]: Capsule Dispatcher RSA/gas/fee ceilings, receipt-timeout inFlight persistence & same-nonce RBF, bounded scan, non-blocking health server & *_FILE secrets", async function () {
    const pyBin = resolvePythonBin();
    const pyScript = `
import base64, json, os, socket, tempfile, threading, time
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from web3 import Web3
import scripts.demo.capsule_dispatcher as disp

def _b64u(n_int):
    raw = n_int.to_bytes((n_int.bit_length() + 7) // 8, "big")
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")

# 1. M-09: Reject > 4096-bit RSA, weak 1024-bit, abnormal e > 65537, even e, oversized JWK/PEM; accept 2048 & 4096
k2048 = rsa.generate_private_key(public_exponent=65537, key_size=2048).public_key()
pn2048 = k2048.public_numbers()
jwk_ok = json.dumps({"kty": "RSA", "n": _b64u(pn2048.n), "e": _b64u(pn2048.e)})
assert disp.import_jwk_rsa_pubkey(jwk_ok).key_size == 2048

# Oversize 8192-bit synthetic modulus (rejected BEFORE RSAPublicNumbers!)
big_n = (1 << 8191) | 1
jwk_8192 = json.dumps({"kty": "RSA", "n": _b64u(big_n), "e": _b64u(65537)})
try:
    disp.import_jwk_rsa_pubkey(jwk_8192)
    raise AssertionError("8192-bit RSA must be rejected")
except ValueError:
    pass

# Abnormal exponent e=65539 (> MAX_RSA_PUBLIC_EXPONENT) & even e=4
for bad_e in (65539, 4, 1):
    try:
        disp.import_jwk_rsa_pubkey(json.dumps({"kty": "RSA", "n": _b64u(pn2048.n), "e": _b64u(bad_e)}))
        raise AssertionError(f"Bad exponent {bad_e} must be rejected")
    except ValueError:
        pass

# Oversized JWK (> 16384 chars) and oversized PEM (> 4096 bytes)
try:
    disp.import_jwk_rsa_pubkey("{" + " " * 17000 + "}")
    raise AssertionError("Oversized JWK must be rejected")
except ValueError:
    pass
try:
    disp.import_jwk_rsa_pubkey("-----BEGIN PUBLIC KEY-----\\n" + "A" * 5000 + "\\n-----END PUBLIC KEY-----")
    raise AssertionError("Oversized PEM must be rejected")
except ValueError:
    pass

# Gas limit & fee ceiling enforcement (never clamp below estimated_gas!)
ok_g, gl_ok, _ = disp.check_gas_limit_ceiling(200_000, 1_500_000)
assert ok_g and gl_ok >= 250_000 and gl_ok <= 1_500_000
ok_g2, gl_bad, _ = disp.check_gas_limit_ceiling(1_300_000, 1_500_000)
assert not ok_g2 and gl_bad == 1_625_000
ok_f, _ = disp.validate_fee_params_ceiling({"maxFeePerGas": int(120 * 1e9), "maxPriorityFeePerGas": int(2 * 1e9)}, int(100 * 1e9))
assert not ok_f
ok_f2, _ = disp.validate_fee_params_ceiling({"maxFeePerGas": int(80 * 1e9), "maxPriorityFeePerGas": int(2 * 1e9)}, int(100 * 1e9))
assert ok_f2

# 2. M-10: Receipt-timeout inFlight persistence, mark_pending_order preservation & same-nonce RBF reconciliation
WORKER_ADDR = "0x1111111111111111111111111111111111111111"

class _FakeEth:
    def __init__(self, receipts, confirmed_nonce=5, send_err=None, wait_timeout=False):
        self._receipts = receipts
        self._confirmed_nonce = confirmed_nonce
        self._send_err = send_err
        self._wait_timeout = wait_timeout
        self.sent_txs = []
        self.chain_id = 31337
    def get_transaction_receipt(self, tx_hash):
        r = self._receipts.get(tx_hash)
        if r is None:
            raise Exception("Transaction not found")
        return r
    def wait_for_transaction_receipt(self, tx_hash, timeout=120):
        if self._wait_timeout:
            raise TimeoutError("receipt timeout")
        return {"status": 1, "transactionHash": tx_hash}
    def get_transaction_count(self, addr, block="latest"):
        return self._confirmed_nonce
    def get_block(self, tag):
        return {"number": 100, "timestamp": 1700000000, "baseFeePerGas": int(10 * 1e9)}
    @property
    def max_priority_fee(self):
        return int(1 * 1e9)
    @property
    def gas_price(self):
        return int(12 * 1e9)
    def send_transaction(self, tx_dict):
        if self._send_err is not None:
            raise self._send_err
        self.sent_txs.append(dict(tx_dict))
        return bytes.fromhex("aa" * 32)

class _FakeW3:
    def __init__(self, eth):
        self.eth = eth
    @staticmethod
    def to_wei(val, unit):
        return Web3.to_wei(val, unit)

class _FakeBuildTx:
    def build_transaction(self, params):
        return dict(params)

tx_orig = Web3.to_hex(bytes.fromhex("12" * 32))
with tempfile.TemporaryDirectory() as cp_td:
    cp_path = os.path.join(cp_td, "cp.json")
    # Verify mark_pending_order preserves inFlight* fields unless clear_inflight=True
    pend = {}
    disp.mark_pending_order(pend, "1:0xabc", 1, "0xabc", True, "tx_pending")
    disp.record_inflight_tx(
        pend, "1:0xabc", 1, "0xabc", True, tx_orig,
        {"nonce": 5, "gas": 300000, "maxFeePerGas": int(20 * 1e9), "maxPriorityFeePerGas": int(2 * 1e9)},
        "pk1", False,
    )
    disp.mark_pending_order(pend, "1:0xabc", 1, "0xabc", True, "receipt_timeout")
    assert pend["1:0xabc"]["inFlightTxHash"] == tx_orig and pend["1:0xabc"]["inFlightNonce"] == 5

    # Case 2A: Mined status==1 -> reconciled with 0 duplicate txs & inFlight cleared!
    cp = {"lastBlock": 10, "pendingOrders": pend, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {}}
    w3_mined = _FakeW3(_FakeEth({tx_orig: {"status": 1, "transactionHash": bytes.fromhex("12" * 32)}}, confirmed_nonce=6))
    st_a, _ = disp.reconcile_inflight_tx(
        w3=w3_mined, worker_account=WORKER_ADDR, private_key=None,
        order_key="1:0xabc", data_id=1, buyer="0xabc",
        checkpoint=cp, checkpoint_file=cp_path, saved_block=10,
        max_gas_limit=1_500_000, max_fee_wei=int(100 * 1e9), receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=5, build_tx_fn=lambda: _FakeBuildTx(),
    )
    assert st_a == "mined_ok" and len(w3_mined.eth.sent_txs) == 0 and "1:0xabc" not in cp["pendingOrders"]
    assert cp["dispatchedKeys"]["1:0xabc"]["pubkeyHash"] == "pk1"

    # Case 2B: Unmined with confirmed_nonce <= inFlightNonce -> SAME-NONCE RBF (>= 1.15x), NEVER nonce+1!
    cp2 = {"lastBlock": 10, "pendingOrders": {}, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {}}
    disp.record_inflight_tx(
        cp2["pendingOrders"], "2:0xdef", 2, "0xdef", True, tx_orig,
        {"nonce": 5, "gas": 300000, "maxFeePerGas": int(20 * 1e9), "maxPriorityFeePerGas": int(2 * 1e9)},
        "pk2", False,
    )
    eth_rbf = _FakeEth({}, confirmed_nonce=5, wait_timeout=True)
    st_b, _ = disp.reconcile_inflight_tx(
        w3=_FakeW3(eth_rbf), worker_account=WORKER_ADDR, private_key=None,
        order_key="2:0xdef", data_id=2, buyer="0xdef",
        checkpoint=cp2, checkpoint_file=cp_path, saved_block=10,
        max_gas_limit=1_500_000, max_fee_wei=int(100 * 1e9), receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=5, build_tx_fn=lambda: _FakeBuildTx(),
    )
    assert st_b == "timeout_pending" and len(eth_rbf.sent_txs) == 1
    rbf_tx = eth_rbf.sent_txs[0]
    assert rbf_tx["nonce"] == 5, f"RBF used wrong nonce: {rbf_tx}"
    assert rbf_tx["maxFeePerGas"] >= int(20 * 1e9 * 1.15)
    assert cp2["pendingOrders"]["2:0xdef"]["inFlightTxHash"] == Web3.to_hex(bytes.fromhex("aa" * 32))
    assert cp2["pendingOrders"]["2:0xdef"]["rbfAttempts"] == 1

    # Case 2C: RBF exceeding --max-fee-gwei MUST wait and preserve inFlight (0 nonce+1 tx!)
    eth_cap = _FakeEth({}, confirmed_nonce=5)
    st_c, _ = disp.reconcile_inflight_tx(
        w3=_FakeW3(eth_cap), worker_account=WORKER_ADDR, private_key=None,
        order_key="2:0xdef", data_id=2, buyer="0xdef",
        checkpoint=cp2, checkpoint_file=cp_path, saved_block=10,
        max_gas_limit=1_500_000, max_fee_wei=int(10 * 1e9), receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=5, build_tx_fn=lambda: _FakeBuildTx(),
    )
    assert st_c == "waiting_fee_cap" and len(eth_cap.sent_txs) == 0 and cp2["pendingOrders"]["2:0xdef"]["inFlightNonce"] == 5

    # Case 2D: Unmined with confirmed_nonce > inFlightNonce -> clear inFlight to re-evaluate
    eth_adv = _FakeEth({}, confirmed_nonce=6)
    st_d, _ = disp.reconcile_inflight_tx(
        w3=_FakeW3(eth_adv), worker_account=WORKER_ADDR, private_key=None,
        order_key="2:0xdef", data_id=2, buyer="0xdef",
        checkpoint=cp2, checkpoint_file=cp_path, saved_block=10,
        max_gas_limit=1_500_000, max_fee_wei=int(100 * 1e9), receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=5, build_tx_fn=lambda: _FakeBuildTx(),
    )
    assert st_d == "cleared_reprocess" and "inFlightTxHash" not in cp2["pendingOrders"]["2:0xdef"]

    # Case 2E: RBF 'nonce too low' race MUST re-check original tx receipt before clearing!
    cp3 = {"lastBlock": 10, "pendingOrders": {}, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {}}
    disp.record_inflight_tx(
        cp3["pendingOrders"], "3:0x999", 3, "0x999", True, tx_orig,
        {"nonce": 7, "gas": 300000, "maxFeePerGas": int(20 * 1e9), "maxPriorityFeePerGas": int(2 * 1e9)},
        "pk3", False,
    )
    class _RaceEth(_FakeEth):
        def __init__(self):
            super().__init__({}, confirmed_nonce=7, send_err=Exception("nonce too low"))
            self._rcpt_calls = 0
        def get_transaction_receipt(self, tx_hash):
            self._rcpt_calls += 1
            if self._rcpt_calls >= 2:
                return {"status": 1, "transactionHash": bytes.fromhex("12" * 32)}
            raise Exception("Transaction not found")
    st_e, _ = disp.reconcile_inflight_tx(
        w3=_FakeW3(_RaceEth()), worker_account=WORKER_ADDR, private_key=None,
        order_key="3:0x999", data_id=3, buyer="0x999",
        checkpoint=cp3, checkpoint_file=cp_path, saved_block=10,
        max_gas_limit=1_500_000, max_fee_wei=int(100 * 1e9), receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=5, build_tx_fn=lambda: (_FakeBuildTx(), "pk3_rotated"),
    )
    assert st_e == "mined_ok" and cp3["dispatchedKeys"]["3:0x999"]["pubkeyHash"] == "pk3"
    assert "saved_inflight_pubkey_hash" in open("scripts/demo/capsule_dispatcher.py", "r", encoding="utf-8").read()

# 3. NEW-S3-01 & NEW-S3-02: Non-blocking health server overflow + read_secret_file
with tempfile.TemporaryDirectory() as td:
    sf = os.path.join(td, "pk.secret")
    open(sf, "w", encoding="utf-8").write("  0xabc123  \\n")
    assert disp.read_secret_file(sf) == "0xabc123"
    empty_sf = os.path.join(td, "empty.secret")
    open(empty_sf, "w", encoding="utf-8").write("   \\n")
    assert disp.read_secret_file(empty_sf) is None
    assert disp.read_secret_file(os.path.join(td, "missing.secret")) is None

src_disp = open("scripts/demo/capsule_dispatcher.py", "r", encoding="utf-8").read()
assert "self._worker_sem.acquire(blocking=False)" in src_disp
assert "interrupted_mid_cycle" in src_disp
assert "parse_known_args" not in src_disp
assert "parse_args()" in src_disp

print("R18_07C_GATE21_OK")
`;
    const out = execFileSync(pyBin, ["-c", pyScript], {
      cwd: process.cwd(),
      encoding: "utf8",
      timeout: 60000,
    });
    expect(out).to.include("R18_07C_GATE21_OK");
  });

  it("R18-07d [Gate 22]: Client Crypto RAM scrubbing (.fill(0) in finally), non-extractable decrypt keys decoupled from key-invocation budget, single-pass UTF-8 decode & M-04 key-rotation detection", async function () {
    // 1. Non-extractable decrypt key vs preserved encrypt key-invocation budget (Bonus #3)
    const testKeyHex = "5a".repeat(32);
    const nonExtKey = await importKeyFromHex(testKeyHex, { extractable: false, usages: ["decrypt"] });
    expect(nonExtKey.extractable).to.equal(false);
    await expect(crypto.subtle.exportKey("raw", nonExtKey)).to.be.rejected;

    // Caller-owned Uint8Array inputs MUST NOT be mutated/zeroed by encrypt or decrypt
    const plainBytes = new TextEncoder().encode("##fileformat=VCFv4.2\nchr12\t112241766\trs671\tG\tA\n");
    const plainSnapshot = new Uint8Array(plainBytes);
    const encMono = await encryptGenomicData(plainBytes);
    expect(encMono.invocationSequence).to.be.gte(1);
    expect(Buffer.from(plainBytes).equals(Buffer.from(plainSnapshot))).to.equal(true);

    const ctSnap = new Uint8Array(encMono.ciphertext);
    const decMono = await decryptGenomicData(encMono.ciphertext, encMono.ivHex, encMono.keyHex, false);
    expect(Buffer.from(decMono).equals(Buffer.from(plainSnapshot))).to.equal(true);
    expect(Buffer.from(encMono.ciphertext).equals(Buffer.from(ctSnap))).to.equal(true);

    // 2. Chunked GNC2 encrypt/decrypt preserves caller input & scrubs on mid-stream chunk-3 auth failure
    const bigPlain = new TextEncoder().encode("ACGT".repeat(45000)); // 180 KB -> 3 chunks
    const bigSnap = new Uint8Array(bigPlain);
    const encChunked = await encryptGenomicDataChunked(bigPlain);
    expect(encChunked.invocationSequence).to.be.gte(1);
    expect(Buffer.from(bigPlain).equals(Buffer.from(bigSnap))).to.equal(true);
    const decChunkedStr = await decryptGenomicDataChunked(encChunked.payload, encChunked.keyHex, { asString: true });
    expect(decChunkedStr.length).to.equal(bigSnap.length);
    const corruptedChunk3 = new Uint8Array(encChunked.payload);
    corruptedChunk3[corruptedChunk3.length - 5] ^= 0xff;
    await expect(decryptGenomicDataChunked(corruptedChunk3, encChunked.keyHex, { asString: false })).to.be.rejected;

    // 3. Single-pass decodeGenomicPayloadOnce & binary magic detection
    const utf8Res = decodeGenomicPayloadOnce(plainSnapshot);
    expect(utf8Res.isBinary).to.equal(false);
    expect(utf8Res.text).to.include("rs671");
    const bamMagic = new Uint8Array([0x42, 0x41, 0x4d, 0x01, 0x00, 0x01]); // BAM\1
    expect(decodeGenomicPayloadOnce(bamMagic).isBinary).to.equal(true);
    expect(isBinaryGenomicPayload(bamMagic)).to.equal(true);
    const c4ghMagic = new TextEncoder().encode("crypt4gh\x01\x00");
    expect(decodeGenomicPayloadOnce(c4ghMagic).isBinary).to.equal(true);
    const gzMagic = new Uint8Array([0x1f, 0x8b, 0x08, 0x00, 0x01, 0x02]);
    expect(decodeGenomicPayloadOnce(gzMagic).isBinary).to.equal(true);

    // 4. Verify .fill(0) RAM scrubbing in finally across all 4 crypto modules + datasetService
    for (const relPath of [
      "crypto/core/symmetric.js",
      "crypto/core/streaming.js",
      "crypto/core/asymmetric.js",
      "crypto/storage/key_vault.js",
      "frontend/src/services/datasetService.js",
    ]) {
      const src = fs.readFileSync(path.resolve(relPath), "utf8");
      expect(src, `${relPath} missing .fill(0) RAM scrubbing`).to.include(".fill(0)");
    }

    // 5. M-04: restoreWalletKeyBackup detects pubJwk.n mismatch on non-extractable anchored backup even with 0 capsules
    clearVaultMemoryCache();
    const kpOld = await generateAsymmetricKeyPair(false); // non-extractable Device A
    const kpNew = await generateAsymmetricKeyPair(false); // non-extractable Device B (different n!)
    await savePersistentKeyPair(buyer.address, kpOld);
    const backupFromOld = await createWalletKeyBackup(buyer, buyer.address, kpOld, []);
    // Simulate restoring backupFromOld onto Device B (which has kpNew stored, 0 capsules)
    await savePersistentKeyPair(buyer.address, kpNew);
    const restoredDiff = await restoreWalletKeyBackup(buyer, buyer.address, backupFromOld);
    expect(restoredDiff.keyRotated).to.equal(true);
    expect(restoredDiff.requiresPublicKeyReRegistration).to.equal(true);
    // Restoring backupFromOld onto Device A (same modulus n) reports keyRotated: false
    await savePersistentKeyPair(buyer.address, kpOld);
    const restoredSame = await restoreWalletKeyBackup(buyer, buyer.address, backupFromOld);
    expect(restoredSame.keyRotated).to.equal(false);
    expect(restoredSame.requiresPublicKeyReRegistration).to.equal(false);
  });

  // =========================================================================
  // R18-08a [Round 2 P0 — Gateway R2-H1, R2-H2, R2-H3, R2-H4 & R2-L2]
  // =========================================================================
  it("R18-08a [Round 2 P0]: Gateway blocks concurrent same-nonce spool-then-replay refund (R2-H1), stalled chunked upload worker starvation + 0-byte 408 debit/nonce burn (R2-H2), pre-ecrecover CPU flood on POST/GET (R2-H3), throwaway-EOA RPC flood + LRU eviction bypass (R2-H4) & R2-L2", async function () {
    this.timeout(60000);
    const pyR2Gw = `
import concurrent.futures
import hashlib
import json
import os
import socket
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from eth_account import Account
from eth_account.messages import encode_defunct

sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

CHAIN_ID = 31337
REGISTRY = "0x5FbDB2315678afecb367f032d93F642f64180aa3"
OWNER = Account.create()
WALLET_A = Account.create()
WALLET_B = Account.create()
STRANGER = Account.create()
CID_PRIV = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
CID_PUB = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
CID_UP_1 = "QmW2WQi7j6c7UgJTarActp7tDNikE4B2qXtFCfLPdsgaTQ"
CID_UP_2 = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ"

def sign_get(acct, cid, data_id, ts, nonce, bad_sig=False):
    msg = gw.build_siwe_auth_message(CHAIN_ID, REGISTRY, data_id, cid, acct.address, ts, nonce)
    sig = "0x" + ("11" * 64) + "1b" if bad_sig else Account.sign_message(encode_defunct(text=msg), acct.key).signature.hex()
    return {
        "X-GenoChain-Data-Id": str(data_id),
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig,
    }

def sign_upload(acct, sha_hex, ts, nonce, bad_sig=False):
    msg = gw.build_siwe_upload_message(CHAIN_ID, REGISTRY, sha_hex, acct.address, ts, nonce)
    sig = "0x" + ("22" * 64) + "1b" if bad_sig else Account.sign_message(encode_defunct(text=msg), acct.key).signature.hex()
    return {
        "Content-Type": "application/octet-stream",
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig,
        "X-GenoChain-Content-Sha256": sha_hex,
    }

class R2Reg:
    def __init__(self):
        self.rpc_auth_calls = 0
        self.elig_had_rpc_err = False
        self.fail_catalog = False
        self.health_gate = None
        self.datasets = [{
            "dataId": 1, "tokenId": 1, "currentOwner": OWNER.address, "originalCreator": OWNER.address,
            "rawCid": CID_PRIV, "summaryCid": "", "metadataCid": CID_PUB, "status": 0,
        }]
    def is_connected(self):
        if self.health_gate is not None:
            self.health_gate.wait(timeout=3.0)
        return True
    def get_all_datasets(self):
        if self.fail_catalog:
            raise RuntimeError("catalog RPC offline")
        return list(self.datasets)
    def get_genomic_data(self, d):
        self.rpc_auth_calls += 1
        if int(d) == 1:
            return dict(self.datasets[0])
        raise KeyError("DataNotFound")
    def has_active_access(self, d, buyer):
        self.rpc_auth_calls += 1
        return buyer.lower() in {WALLET_A.address.lower(), WALLET_B.address.lower()}
    def check_uploader_eligibility_with_status(self, addr, min_wei=0, min_geno=0):
        if self.elig_had_rpc_err:
            return False, "transient rpc fault", True
        if addr.lower() in {OWNER.address.lower(), WALLET_A.address.lower()}:
            return True, "eligible", False
        return False, "not eligible", False

class R2Kubo:
    def __init__(self):
        self.counter = 0
        self.pins = {CID_PRIV: 20, CID_PUB: 20}
    def health_check(self): return True
    def cat_cid(self, cid): return b'{"ok":true}'
    def add_stream(self, stream, filename, content_length, cid_version=1, pin=True, only_hash=False):
        data = stream.read(content_length)
        cid = CID_UP_1 if hashlib.sha256(data).digest()[0] % 2 == 0 else CID_UP_2
        return {"cid": cid, "size": len(data)}
    def list_recursive_pins(self): return list(self.pins.keys())
    def unpin_cid(self, cid): return True

with tempfile.TemporaryDirectory() as td:
    # ------------------------------------------------------------------
    # TEST 1: R2-H1 Concurrent Same-Nonce Spool-Then-Replay & Post-Spool Quota Debit
    # ------------------------------------------------------------------
    reg1 = R2Reg()
    kubo1 = R2Kubo()
    now1 = [int(time.time())]
    srv1 = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
        registry_adapter=reg1, kubo_adapter=kubo1, state_db_path=os.path.join(td, "r2h1.sqlite"),
        upload_policy="onchain-eligible", now_fn=lambda: now1[0],
        max_uploads_per_hour=5, max_upload_bytes_per_hour=2500,
        upload_ip_rate_per_min=200, upload_idle_timeout_sec=2.0, upload_body_deadline_sec=5.0,
    )
    p1 = srv1.server_address[1]
    threading.Thread(target=srv1.serve_forever, daemon=True).start()
    try:
        body1 = b"A" * 1000
        sha1 = hashlib.sha256(body1).hexdigest()
        shared_nonce = "r2h1concurrentnonce01"
        hdrs1 = sign_upload(OWNER, sha1, now1[0], shared_nonce)

        # Open Request #1, send headers + half body so it is actively spooling with shared_nonce in flight
        s_hold = socket.create_connection(("127.0.0.1", p1), timeout=5)
        try:
            s_hold.sendall(
                (
                    f"POST /api/v0/upload HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: {len(body1)}\\r\\n"
                    + "".join(f"{k}: {v}\\r\\n" for k, v in hdrs1.items())
                    + "\\r\\n"
                ).encode("ascii") + body1[:300]
            )
            time.sleep(0.12)
            # Concurrent Request #2 with SAME (OWNER, shared_nonce) MUST immediately reject 401 before spooling!
            t_dup0 = time.monotonic()
            req_dup = urllib.request.Request(
                f"http://127.0.0.1:{p1}/api/v0/upload", data=body1, headers=hdrs1, method="POST"
            )
            try:
                urllib.request.urlopen(req_dup, timeout=5)
                raise AssertionError("Concurrent duplicate nonce should have been rejected with 401")
            except urllib.error.HTTPError as e:
                assert e.code == 401, f"Expected 401 on concurrent in-flight nonce, got {e.code}"
                assert (time.monotonic() - t_dup0) < 0.5
            # Finish Request #1 cleanly -> MUST succeed 200 (1000/2500 bytes used)
            s_hold.sendall(body1[300:])
            s_hold.settimeout(5.0)
            resp_hold = s_hold.recv(4096)
            assert b"200" in resp_hold, f"Expected 200 on first request after concurrent dup rejected, got {resp_hold[:100]}"
        finally:
            s_hold.close()

        # Second-order R2-H1 check: transient 502 releases inflight_nonces cleanly so sequential retry succeeds 200!
        reg1.fail_catalog = True
        srv1.gateway_catalog_index.invalidate()
        retry_body = b"B" * 400
        retry_sha = hashlib.sha256(retry_body).hexdigest()
        retry_nonce = "r2h1502releasenonce01"
        req_502 = urllib.request.Request(
            f"http://127.0.0.1:{p1}/api/v0/upload",
            data=retry_body, headers=sign_upload(OWNER, retry_sha, now1[0], retry_nonce), method="POST",
        )
        try:
            urllib.request.urlopen(req_502, timeout=5)
            raise AssertionError("Expected 502 on catalog outage")
        except urllib.error.HTTPError as e:
            assert e.code == 502
        reg1.fail_catalog = False
        srv1.gateway_catalog_index.invalidate()
        with urllib.request.urlopen(req_502, timeout=5) as r_ok:
            assert r_ok.status == 200, f"inflight_nonces leaked after 502! got {r_ok.status}"
        # Now 1400/2500 bytes used.

        # Post-spool rejection debit on claim_status == 503 (simulated active rollback guard on CID_UP_1/2):
        # Spooled 900 bytes -> 503 MUST still debit 900 bytes (total 2300/2500 -> next 400B hits 429!)
        b_503 = b"C" * 900
        sha_503 = hashlib.sha256(b_503).hexdigest()
        target_cid = CID_UP_1 if hashlib.sha256(b_503).digest()[0] % 2 == 0 else CID_UP_2
        target_mh = gw.extract_canonical_multihash(target_cid)
        limiter1 = srv1.gateway_upload_limiter
        with limiter1._lock:
            limiter1._inflight_mh_claims[target_mh] = (OWNER.address.lower(), {"fake-rb-tok"})
            limiter1._rollback_guards["fake-rb-tok"] = (target_mh, "")
        try:
            req_rb = urllib.request.Request(
                f"http://127.0.0.1:{p1}/api/v0/upload",
                data=b_503, headers=sign_upload(OWNER, sha_503, now1[0], "r2h1claim503debit01"), method="POST",
            )
            try:
                urllib.request.urlopen(req_rb, timeout=5)
                raise AssertionError("Expected 503 on rollback guard contention")
            except urllib.error.HTTPError as e:
                assert e.code == 503, f"Expected 503, got {e.code}"
        finally:
            with limiter1._lock:
                limiter1._rollback_guards.pop("fake-rb-tok", None)
                limiter1._inflight_mh_claims.pop(target_mh, None)
        # 1400 + 900 = 2300/2500 debited -> next 400B upload MUST return 429!
        b_over = b"D" * 400
        req_over = urllib.request.Request(
            f"http://127.0.0.1:{p1}/api/v0/upload",
            data=b_over, headers=sign_upload(OWNER, hashlib.sha256(b_over).hexdigest(), now1[0], "r2h1overafter50301"), method="POST",
        )
        try:
            urllib.request.urlopen(req_over, timeout=5)
            raise AssertionError("Expected 429 proving 503 post-spool bytes were debited")
        except urllib.error.HTTPError as e:
            assert e.code == 429, f"Expected 429 after 503 debit, got {e.code}"
    finally:
        srv1.shutdown()
        srv1.server_close()

    # ------------------------------------------------------------------
    # TEST 2: R2-H2 1-Wallet Stalled Chunked Upload Worker-Pool Starvation + Idle Timeout + 0-Byte 408 Debit/Nonce Burn
    # ------------------------------------------------------------------
    reg2 = R2Reg()
    kubo2 = R2Kubo()
    now2 = [int(time.time())]
    srv2 = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
        registry_adapter=reg2, kubo_adapter=kubo2, state_db_path=os.path.join(td, "r2h2.sqlite"),
        upload_policy="onchain-eligible", now_fn=lambda: now2[0],
        max_workers=10, max_concurrent_uploads_per_wallet=4, max_concurrent_uploads_per_ip=6,
        max_uploads_per_hour=4, max_upload_bytes_per_hour=100_000,
        upload_ip_rate_per_min=200, upload_idle_timeout_sec=0.35, upload_body_deadline_sec=30.0,
    )
    p2 = srv2.server_address[1]
    threading.Thread(target=srv2.serve_forever, daemon=True).start()
    try:
        sha_z = hashlib.sha256(b"X").hexdigest()
        stalled_socks = []
        stalled_nonces = [f"r2h2stalledch00000{i}" for i in range(4)]
        t_st0 = time.monotonic()
        for n in stalled_nonces:
            s = socket.create_connection(("127.0.0.1", p2), timeout=5)
            hdrs = sign_upload(OWNER, sha_z, now2[0], n)
            s.sendall(
                (
                    "POST /api/v0/upload HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nTransfer-Encoding: chunked\\r\\n"
                    + "".join(f"{k}: {v}\\r\\n" for k, v in hdrs.items())
                    + "\\r\\n"
                ).encode("ascii")
            )
            stalled_socks.append(s)
        time.sleep(0.08)

        # 5th..7th concurrent uploads from OWNER MUST reject 429 immediately (<150ms, 0ms drain!)
        for j in range(3):
            t_cap0 = time.monotonic()
            s5 = socket.create_connection(("127.0.0.1", p2), timeout=5)
            try:
                hdrs5 = sign_upload(OWNER, sha_z, now2[0], f"r2h2overflowcap000{j}")
                s5.sendall(
                    (
                        "POST /api/v0/upload HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nTransfer-Encoding: chunked\\r\\n"
                        + "".join(f"{k}: {v}\\r\\n" for k, v in hdrs5.items())
                        + "\\r\\n"
                    ).encode("ascii")
                )
                s5.settimeout(2.0)
                r5 = s5.recv(1024)
                dt5 = time.monotonic() - t_cap0
                assert b"429" in r5 and dt5 < 0.25, f"Expected fast 429 on upload concurrency cap, got dt={dt5:.3f}s resp={r5[:80]}"
            finally:
                s5.close()

        # Meanwhile /healthz AND authorized /ipfs/<cid> MUST respond 200 fast (ZERO global 503 blackout!)
        t_hz0 = time.monotonic()
        with urllib.request.urlopen(f"http://127.0.0.1:{p2}/healthz", timeout=2) as rhz:
            assert rhz.status == 200 and (time.monotonic() - t_hz0) < 0.25
        req_dl_live = urllib.request.Request(
            f"http://127.0.0.1:{p2}/ipfs/{CID_PRIV}",
            headers=sign_get(WALLET_A, CID_PRIV, 1, now2[0], "r2h2livedlnonce001"),
        )
        with urllib.request.urlopen(req_dl_live, timeout=2) as rdl:
            assert rdl.status == 200

        # Wait for all 4 0-byte stalled chunked uploads to hit idle timeout 408 (~0.35s, NOT 30s!)
        for s in stalled_socks:
            try:
                s.settimeout(2.0)
                resp_st = s.recv(1024)
                assert b"408" in resp_st, f"Expected 408 idle timeout on 0-byte chunked stall, got {resp_st[:80]}"
            finally:
                s.close()
        total_idle_dt = time.monotonic() - t_st0
        assert total_idle_dt < 2.5, f"0-byte chunked stall did not enforce tight idle timeout: {total_idle_dt:.2f}s"

        # Verify ALL 4 nonces were burned on 0-byte 408 timeout!
        for n in stalled_nonces:
            assert srv2.gateway_nonce_store.is_used(OWNER.address, n, now_ts=now2[0], namespace="upload"), (
                f"0-byte 408 timeout failed to burn upload nonce {n}"
            )
        # Verify ALL 4 upload count slots were debited (max_uploads_per_hour=4 -> 5th upload from OWNER hits 429!)
        req_5th = urllib.request.Request(
            f"http://127.0.0.1:{p2}/api/v0/upload",
            data=b"X", headers=sign_upload(OWNER, sha_z, now2[0], "r2h2after4408s00001"), method="POST",
        )
        try:
            urllib.request.urlopen(req_5th, timeout=3)
            raise AssertionError("Expected 429 proving 0-byte 408 timeouts debited upload count quota!")
        except urllib.error.HTTPError as e:
            assert e.code == 429, f"Expected 429 after 4x 0-byte 408 debits, got {e.code}"

        # Second-order check: active upload slots were cleanly released so WALLET_A can run a 3-artifact parallel mint!
        def _mint_art(idx):
            b = f"artifact-{idx}".encode("ascii")
            req = urllib.request.Request(
                f"http://127.0.0.1:{p2}/api/v0/upload",
                data=b, headers=sign_upload(WALLET_A, hashlib.sha256(b).hexdigest(), now2[0], f"r2h2parallel3art00{idx}"), method="POST",
            )
            with urllib.request.urlopen(req, timeout=5) as r:
                return r.status
        with concurrent.futures.ThreadPoolExecutor(max_workers=3) as ex:
            art_codes = list(ex.map(_mint_art, range(3)))
        assert art_codes == [200, 200, 200], f"Legitimate 3-artifact parallel mint blocked: {art_codes}"
    finally:
        srv2.shutdown()
        srv2.server_close()

    # ------------------------------------------------------------------
    # TEST 3: R2-H3 Pre-Rate-Limit Unauthenticated ecrecover CPU/GIL DoS on POST & GET
    # ------------------------------------------------------------------
    ec_calls = [0]
    orig_recover = gw.Account.recover_message
    def _counted_recover(*args, **kwargs):
        ec_calls[0] += 1
        return orig_recover(*args, **kwargs)
    gw.Account.recover_message = _counted_recover
    try:
        # 3A. POST bad-sig flood (bad_auth_rate_per_min=5 -> 5x 401, 10x 429, EXACTLY 5 ecrecover calls!)
        reg3 = R2Reg()
        kubo3 = R2Kubo()
        now3 = [int(time.time())]
        srv3 = gw.create_gateway_server(
            host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
            registry_adapter=reg3, kubo_adapter=kubo3, state_db_path=os.path.join(td, "r2h3_post.sqlite"),
            upload_policy="onchain-eligible", now_fn=lambda: now3[0],
            bad_auth_rate_per_min=5, unauth_get_rate_per_min=20,
        )
        p3 = srv3.server_address[1]
        threading.Thread(target=srv3.serve_forever, daemon=True).start()
        try:
            ec_calls[0] = 0
            post_codes = []
            sha_b = hashlib.sha256(b"Z").hexdigest()
            for i in range(15):
                req_bs = urllib.request.Request(
                    f"http://127.0.0.1:{p3}/api/v0/upload",
                    data=b"Z", headers=sign_upload(OWNER, sha_b, now3[0], f"r2h3postbadsig000{i:02d}", bad_sig=True), method="POST",
                )
                try:
                    urllib.request.urlopen(req_bs, timeout=5)
                except urllib.error.HTTPError as e:
                    post_codes.append(e.code)
            assert post_codes == ([401] * 5 + [429] * 10), f"Unexpected POST bad-sig codes: {post_codes}"
            assert ec_calls[0] == 5, f"POST ecrecover burned on 429s! ec_calls={ec_calls[0]}"

            # 80 concurrent stalled missing-header POSTs MUST STILL return 80/80 401 in <250ms median with 0 ecrecover!
            ec_before_80 = ec_calls[0]
            def _missing_hdr_post(_i):
                t0 = time.monotonic()
                s = socket.create_connection(("127.0.0.1", p3), timeout=5)
                try:
                    s.sendall(b"POST /api/v0/upload HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 500000\\r\\n\\r\\n")
                    s.settimeout(3.0)
                    d = s.recv(1024)
                    return (b"401" in d), (time.monotonic() - t0)
                finally:
                    s.close()
            with concurrent.futures.ThreadPoolExecutor(max_workers=80) as ex:
                res80 = list(ex.map(_missing_hdr_post, range(80)))
            assert all(ok for ok, _ in res80), f"Missing-header 80 POSTs had non-401: {sum(1 for ok,_ in res80 if ok)}/80"
            assert sorted(dt for _, dt in res80)[40] < 0.25, "80 stalled missing-header POSTs too slow"
            assert ec_calls[0] == ec_before_80, f"Missing-header POSTs invoked ecrecover: {ec_calls[0] - ec_before_80}"
        finally:
            srv3.shutdown()
            srv3.server_close()

        # 3B. GET bad-sig flood (bad_auth_rate_per_min=5 -> 5x 401, 15x 429, EXACTLY 5 ecrecover calls!)
        srv3g = gw.create_gateway_server(
            host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
            registry_adapter=R2Reg(), kubo_adapter=R2Kubo(), state_db_path=os.path.join(td, "r2h3_get.sqlite"),
            upload_policy="onchain-eligible", now_fn=lambda: now3[0],
            bad_auth_rate_per_min=5, unauth_get_rate_per_min=30,
        )
        p3g = srv3g.server_address[1]
        threading.Thread(target=srv3g.serve_forever, daemon=True).start()
        try:
            ec_calls[0] = 0
            get_codes = []
            for i in range(20):
                req_gb = urllib.request.Request(
                    f"http://127.0.0.1:{p3g}/ipfs/{CID_PRIV}",
                    headers=sign_get(OWNER, CID_PRIV, 1, now3[0], f"r2h3getbadsig000{i:02d}", bad_sig=True),
                )
                try:
                    urllib.request.urlopen(req_gb, timeout=5)
                except urllib.error.HTTPError as e:
                    get_codes.append(e.code)
            assert get_codes == ([401] * 5 + [429] * 15), f"Unexpected GET bad-sig codes: {get_codes}"
            assert ec_calls[0] == 5, f"GET ecrecover burned on 429s! ec_calls={ec_calls[0]}"
        finally:
            srv3g.shutdown()
            srv3g.server_close()
    finally:
        gw.Account.recover_message = orig_recover

    # ------------------------------------------------------------------
    # TEST 4: R2-H4 Throwaway-EOA Signed-GET RPC Flood & auth_get_wallet_limiter LRU Eviction Bypass
    # ------------------------------------------------------------------
    reg4 = R2Reg()
    kubo4 = R2Kubo()
    now4 = [int(time.time())]
    srv4 = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
        registry_adapter=reg4, kubo_adapter=kubo4, state_db_path=os.path.join(td, "r2h4.sqlite"),
        upload_policy="onchain-eligible", now_fn=lambda: now4[0],
        trusted_proxy_cidrs="127.0.0.1/32",
        auth_get_rate_per_min=2, auth_get_wallet_max_keys=16, denied_get_ip_rate_per_min=5,
    )
    p4 = srv4.server_address[1]
    threading.Thread(target=srv4.serve_forever, daemon=True).start()
    try:
        # Legitimate authorized WALLET_A consumes its 2/min quota -> 3rd gets 429
        def _signed_get(acct, nonce, xff="203.0.113.10"):
            hdrs = sign_get(acct, CID_PRIV, 1, now4[0], nonce)
            hdrs["X-Forwarded-For"] = xff
            req = urllib.request.Request(f"http://127.0.0.1:{p4}/ipfs/{CID_PRIV}", headers=hdrs)
            try:
                with urllib.request.urlopen(req, timeout=5) as r:
                    return r.status
            except urllib.error.HTTPError as e:
                return e.code
        assert _signed_get(WALLET_A, "r2h4waok00000000001") == 200
        assert _signed_get(WALLET_A, "r2h4waok00000000002") == 200
        assert _signed_get(WALLET_A, "r2h4wa4290000000003") == 429

        # 4A. Single-IP 25 throwaway EOAs: first 5 -> 403, remaining 20 -> 429 with ZERO extra EVM RPCs!
        rpc_before = reg4.rpc_auth_calls
        throw_codes = []
        for i in range(25):
            eoa = Account.create()
            throw_codes.append(_signed_get(eoa, f"r2h4throw1ip00000{i:02d}", xff="198.51.100.77"))
        rpc_delta = reg4.rpc_auth_calls - rpc_before
        assert throw_codes == ([403] * 5 + [429] * 20), f"Unexpected throwaway codes: {throw_codes}"
        assert rpc_delta == 10, f"Expected exactly 5*2=10 RPC calls (0 post-429), got {rpc_delta}"

        # 4B. Multi-IP 25 throwaway EOAs (exceeding auth_get_wallet_max_keys=16) MUST NEVER evict WALLET_A!
        for i in range(25):
            eoa = Account.create()
            st = _signed_get(eoa, f"r2h4throwmip00000{i:02d}", xff=f"198.51.101.{i + 1}")
            assert st == 403, f"Expected 403 for fresh IP throwaway EOA, got {st}"
        assert len(srv4.gateway_auth_get_wallet_limiter._buckets) == 1, (
            f"Unauthorized throwaway EOAs polluted auth_get_wallet_limiter: {len(srv4.gateway_auth_get_wallet_limiter._buckets)}"
        )
        assert _signed_get(WALLET_A, "r2h4wastill42900004") == 429, "WALLET_A was evicted from auth_get_wallet_limiter!"

        # ------------------------------------------------------------------
        # TEST 5: R2-L2 (502 on eligibility RPC error, 503 on hung stale /healthz, GDPR reconciler RPC catch)
        # ------------------------------------------------------------------
        reg4.elig_had_rpc_err = True
        sha_el = hashlib.sha256(b"E").hexdigest()
        for i in range(4):
            req_e = urllib.request.Request(
                f"http://127.0.0.1:{p4}/api/v0/upload",
                data=b"E", headers=sign_upload(STRANGER, sha_el, now4[0], f"r2l2elig5020000000{i}"), method="POST",
            )
            try:
                urllib.request.urlopen(req_e, timeout=5)
                raise AssertionError("Expected 502 on eligibility had_rpc_error=True")
            except urllib.error.HTTPError as e:
                assert e.code == 502, f"Expected 502 (not 403/429) on eligibility RPC error, got {e.code}"
        reg4.elig_had_rpc_err = False
    finally:
        srv4.shutdown()
        srv4.server_close()

    # R2-L2b: Warm /healthz refresh hang past TTL returns 503 (not stale 200)
    reg5 = R2Reg()
    srv5 = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
        registry_adapter=reg5, kubo_adapter=R2Kubo(), state_db_path=os.path.join(td, "r2l2_hz.sqlite"),
        health_cache_ttl_sec=0.15, health_wait_timeout_sec=0.15,
    )
    p5 = srv5.server_address[1]
    threading.Thread(target=srv5.serve_forever, daemon=True).start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{p5}/healthz", timeout=3) as rh1:
            assert rh1.status == 200
        time.sleep(0.22)  # expire health cache TTL
        hang_gate = threading.Event()
        reg5.health_gate = hang_gate
        def _leader_hz():
            try:
                urllib.request.urlopen(f"http://127.0.0.1:{p5}/healthz", timeout=5).read()
            except Exception:
                pass
        t_lead = threading.Thread(target=_leader_hz, daemon=True)
        t_lead.start()
        time.sleep(0.05)
        try:
            urllib.request.urlopen(f"http://127.0.0.1:{p5}/healthz", timeout=3)
            raise AssertionError("Expected 503 when stale warm /healthz refresh hangs past wait timeout")
        except urllib.error.HTTPError as e:
            assert e.code == 503, f"Expected 503 on hung stale /healthz, got {e.code}"
        finally:
            hang_gate.set()
            t_lead.join(timeout=2.0)
    finally:
        srv5.shutdown()
        srv5.server_close()

    # R2-L2c: GdprErasureReconciler catches per-dataset get_genomic_data RPC error -> still runs orphan GC & keeps last_block!
    class _GdprErrReg:
        def get_block_number(self): return 50
        def get_status_updated_events(self, f, t): return [{"dataId": 99, "newStatus": 2}]
        def get_genomic_data(self, d): raise RuntimeError("RPC getGenomicData transient timeout")
        def get_all_datasets(self): return []
    class _GdprTrackKubo:
        def __init__(self):
            self.gc_calls = 0
            self.unpinned = []
        def unpin_cid(self, c):
            self.unpinned.append(c)
            return True
        def run_gc(self):
            self.gc_calls += 1
            return True
    tk = _GdprTrackKubo()
    rec = gw.GdprErasureReconciler(_GdprErrReg(), tk, start_block=10, db_path=os.path.join(td, "r2l2_gdpr.sqlite"), orphan_pin_ttl_sec=1)
    try:
        # Insert an expired orphan upload so reconcile_orphan_uploads() & run_gc() prove they still run!
        with rec._lock, gw._sqlite_write_tx(rec._conn):
            rec._conn.execute(
                "INSERT INTO pending_uploads(cid, multihash, uploader, size_bytes, uploaded_at, sha256) VALUES(?, ?, ?, ?, ?, ?)",
                (CID_UP_1, gw.extract_canonical_multihash(CID_UP_1), OWNER.address.lower(), 123, 1, ""),
            )
        res_rec = rec.reconcile_once()
        assert res_rec["reconcileIncomplete"] is True, f"Expected reconcileIncomplete=True: {res_rec}"
        assert rec.last_block == 10, f"last_block should NOT advance on RPC error: {rec.last_block}"
        assert CID_UP_1 in res_rec["orphanUnpinnedCids"] and tk.gc_calls == 1, f"Orphan GC skipped on RPC error: {res_rec}"
    finally:
        rec.close()

    # ------------------------------------------------------------------
    # TEST 6: Round 2 Second-Order Audit Hardening (valid-sig ecrecover cap, in-flight replay cap,
    #         already_pinned fallback_address debit, stall-then-EOF 0-byte quota + nonce burn)
    # ------------------------------------------------------------------
    class _LegacyPinnedKubo:
        def add_stream(self, stream, filename, content_length, cid_version=1):
            stream.read()
            return {"cid": CID_UP_1, "size": content_length}
        def is_connected(self): return True
        def unpin_cid(self, c): return True

    ec2 = [0]
    orig_rec2 = gw.Account.recover_message
    def _cnt_rec2(*a, **kw):
        ec2[0] += 1
        return orig_rec2(*a, **kw)
    gw.Account.recover_message = _cnt_rec2
    try:
        now6 = [int(time.time())]
        srv6 = gw.create_gateway_server(
            host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
            registry_adapter=R2Reg(), kubo_adapter=_LegacyPinnedKubo(),
            state_db_path=os.path.join(td, "r2_so1.sqlite"),
            upload_policy="onchain-eligible", now_fn=lambda: now6[0],
            denied_get_ip_rate_per_min=3, upload_ip_rate_per_min=3, bad_auth_rate_per_min=3,
            max_upload_bytes_per_hour=2500, max_uploads_per_hour=5, upload_idle_timeout_sec=0.4,
        )
        p6 = srv6.server_address[1]
        threading.Thread(target=srv6.serve_forever, daemon=True).start()
        try:
            # 6A. Valid-sig throwaway GET flood -> 3x 403 + 7x 429 with EXACTLY 3 ecrecover calls!
            ec2[0] = 0
            c6g = []
            for i in range(10):
                eoa = Account.create()
                req = urllib.request.Request(
                    f"http://127.0.0.1:{p6}/ipfs/{CID_PRIV}",
                    headers=sign_get(eoa, CID_PRIV, 1, now6[0], f"r2soget00000000{i:02d}"),
                )
                try: urllib.request.urlopen(req, timeout=3)
                except urllib.error.HTTPError as e: c6g.append(e.code)
            assert c6g == [403] * 3 + [429] * 7 and ec2[0] == 3, f"Valid-sig GET ecrecover leak: {c6g} ec={ec2[0]}"

            # 6B. Valid-sig throwaway POST flood -> 3x 403 + 7x 429 with EXACTLY 3 ecrecover calls!
            ec2[0] = 0
            c6p = []
            sha6 = hashlib.sha256(b"P").hexdigest()
            for i in range(10):
                eoa = Account.create()
                req = urllib.request.Request(
                    f"http://127.0.0.1:{p6}/api/v0/upload",
                    data=b"P", headers=sign_upload(eoa, sha6, now6[0], f"r2sopost00000000{i:02d}"), method="POST",
                )
                try: urllib.request.urlopen(req, timeout=3)
                except urllib.error.HTTPError as e: c6p.append(e.code)
            assert c6p == [403] * 3 + [429] * 7 and ec2[0] == 3, f"Valid-sig POST ecrecover leak: {c6p} ec={ec2[0]}"
        finally:
            srv6.shutdown()
            srv6.server_close()

        # 6C. In-flight replay flood capped by bad_auth_ip_limiter (0 post-429 ecrecover),
        #     already_pinned post-spool replay charges real OWNER (NEVER 'unknown'),
        #     AND stall-then-EOF 400 debits 1 byte + burns upload nonce!
        srv6b = gw.create_gateway_server(
            host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REGISTRY,
            registry_adapter=R2Reg(), kubo_adapter=_LegacyPinnedKubo(),
            state_db_path=os.path.join(td, "r2_so2.sqlite"),
            upload_policy="onchain-eligible", now_fn=lambda: now6[0],
            bad_auth_rate_per_min=3, upload_ip_rate_per_min=100,
            max_upload_bytes_per_hour=5000, max_uploads_per_hour=10, upload_idle_timeout_sec=0.4,
        )
        p6b = srv6b.server_address[1]
        threading.Thread(target=srv6b.serve_forever, daemon=True).start()
        try:
            # 6C-1: already_pinned=True cross-process post-spool replay charges OWNER.address (not 'unknown')!
            b_ap = b"Q" * 1200
            sha_ap = hashlib.sha256(b_ap).hexdigest()
            n_ap = "r2soalreadypinned01"
            s_ap = socket.create_connection(("127.0.0.1", p6b), timeout=5)
            h_ap = sign_upload(OWNER, sha_ap, now6[0], n_ap)
            s_ap.sendall((f"POST /api/v0/upload HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: {len(b_ap)}\\r\\n" + "".join(f"{k}: {v}\\r\\n" for k,v in h_ap.items()) + "\\r\\n").encode("ascii") + b_ap[:300])
            time.sleep(0.08)
            srv6b.gateway_nonce_store.consume_checked(OWNER.address, n_ap, now_ts=now6[0], namespace="upload")
            s_ap.sendall(b_ap[300:])
            r_ap = s_ap.recv(1024)
            s_ap.close()
            assert b"401" in r_ap, f"Expected 401 on cross-process replay, got {r_ap[:80]}"
            qrows_ap = srv6b.gateway_upload_limiter._conn.execute("SELECT address, size_bytes FROM upload_quota_events").fetchall()
            assert qrows_ap == [(OWNER.address.lower(), 1200)], f"already_pinned replay charged wrong address: {qrows_ap}"

            # 6C-2: Stall 0.25s (< 0.4s idle) then EOF -> 400 MUST debit 1 byte + burn upload nonce!
            n_eof = "r2sostalleof0000001"
            s_eof = socket.create_connection(("127.0.0.1", p6b), timeout=5)
            h_eof = sign_upload(OWNER, hashlib.sha256(b"E").hexdigest(), now6[0], n_eof)
            s_eof.sendall(("POST /api/v0/upload HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nTransfer-Encoding: chunked\\r\\n" + "".join(f"{k}: {v}\\r\\n" for k,v in h_eof.items()) + "\\r\\n").encode("ascii"))
            time.sleep(0.26)
            s_eof.shutdown(socket.SHUT_WR)
            r_eof = s_eof.recv(1024)
            s_eof.close()
            assert b"400" in r_eof, f"Expected 400 on stall-then-EOF, got {r_eof[:80]}"
            assert srv6b.gateway_nonce_store.is_used(OWNER.address, n_eof, now_ts=now6[0], namespace="upload"), "Stall-then-EOF failed to burn nonce!"
            qrows_eof = srv6b.gateway_upload_limiter._conn.execute("SELECT address, size_bytes FROM upload_quota_events").fetchall()
            assert (OWNER.address.lower(), 1) in qrows_eof, f"Stall-then-EOF failed to debit quota: {qrows_eof}"

            # 6C-3: In-flight replay flood records into bad_auth_ip_limiter -> capped at remaining budget!
            b_if = b"R" * 400
            h_if = sign_upload(OWNER, hashlib.sha256(b_if).hexdigest(), now6[0], "r2soinflightflood01")
            s_if = socket.create_connection(("127.0.0.1", p6b), timeout=5)
            s_if.sendall((f"POST /api/v0/upload HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: {len(b_if)}\\r\\n" + "".join(f"{k}: {v}\\r\\n" for k,v in h_if.items()) + "\\r\\n").encode("ascii") + b_if[:20])
            time.sleep(0.08)
            ec2[0] = 0
            c6if = []
            for _ in range(8):
                req_if = urllib.request.Request(f"http://127.0.0.1:{p6b}/api/v0/upload", data=b_if, headers=h_if, method="POST")
                try: urllib.request.urlopen(req_if, timeout=3)
                except urllib.error.HTTPError as e: c6if.append(e.code)
            s_if.close()
            # 1 bad_auth already recorded in 6C-1 -> only 2 remaining before 429!
            assert c6if == [401, 401] + [429] * 6 and ec2[0] == 2, f"In-flight replay flood leaked ecrecover: {c6if} ec={ec2[0]}"
        finally:
            srv6b.shutdown()
            srv6b.server_close()
    finally:
        gw.Account.recover_message = orig_rec2

print("R18_08A_OK")
`;
    const out = execFileSync(resolvePythonBin(), ["-"], { input: pyR2Gw, encoding: "utf8", timeout: 55000 });
    expect(out).to.include("R18_08A_OK");
  });

  // =========================================================================
  // R18-08b [Round 2 P1 — Dispatcher R2-M1 & R2-L3]
  // =========================================================================
  it("R18-08b [Round 2 P1]: Dispatcher re-estimates RBF gas on 2048->4096 rotation, cancels stuck nonce cleanly on CapsuleAlreadyDelivered without reverting storeTransformedCapsule, preserves old H1 on mined revert & computes dynamic 503 Content-Length", async function () {
    this.timeout(30000);
    const pyR2Disp = `
import os
import sys
import tempfile
from web3 import Web3

sys.path.insert(0, os.path.abspath("scripts/demo"))
import capsule_dispatcher as disp

WORKER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
TX1 = Web3.to_hex(bytes.fromhex("11" * 32))

class _FakeEth:
    def __init__(self, receipts=None, confirmed_nonce=5, wait_timeout=False, wait_status=1):
        self._receipts = receipts or {}
        self._confirmed_nonce = confirmed_nonce
        self._wait_timeout = wait_timeout
        self._wait_status = wait_status
        self.sent_txs = []
        self.chain_id = 31337
    def get_transaction_receipt(self, tx_hash):
        r = self._receipts.get(tx_hash)
        if r is None:
            raise Exception("Transaction not found")
        return r
    def wait_for_transaction_receipt(self, tx_hash, timeout=120):
        if self._wait_timeout:
            raise TimeoutError("receipt timeout")
        return {"status": self._wait_status, "transactionHash": tx_hash}
    def get_transaction_count(self, addr, block="latest"):
        return self._confirmed_nonce
    def get_block(self, tag):
        return {"number": 100, "timestamp": 1700000000, "baseFeePerGas": int(10 * 1e9)}
    @property
    def max_priority_fee(self): return int(1 * 1e9)
    @property
    def gas_price(self): return int(12 * 1e9)
    def send_transaction(self, tx_dict):
        self.sent_txs.append(dict(tx_dict))
        return bytes.fromhex("bb" * 32)

class _FakeW3:
    def __init__(self, eth): self.eth = eth
    @staticmethod
    def to_wei(v, u): return Web3.to_wei(v, u)

class _EstTxFn:
    def __init__(self, est_gas=None, est_err=None, call_err=None):
        self._est_gas = est_gas
        self._est_err = est_err
        self._call_err = call_err
        self.est_calls = 0
    def estimate_gas(self, params):
        self.est_calls += 1
        if self._est_err is not None:
            raise self._est_err
        return self._est_gas
    def call(self, params, block_identifier="latest"):
        if self._call_err is not None:
            raise self._call_err
        return None
    def build_transaction(self, params):
        return {**params, "data": "0xdeadbeef"}

with tempfile.TemporaryDirectory() as td:
    cp_file = os.path.join(td, "cp.json")

    # 1. R2-M1a: 2048 -> 4096-bit key rotation RBF MUST re-estimate gas (stale 1.6M -> fresh 2,687,500)
    cp1 = {"lastBlock": 10, "pendingOrders": {}, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {}}
    disp.record_inflight_tx(
        cp1["pendingOrders"], "1:0xabc", 1, "0xabc", True, TX1,
        {"nonce": 5, "gas": 1_600_000, "maxFeePerGas": int(20 * 1e9), "maxPriorityFeePerGas": int(2 * 1e9)},
        "H1_2048", False,
    )
    eth1 = _FakeEth({}, confirmed_nonce=5, wait_timeout=True)
    rot_fn = _EstTxFn(est_gas=2_150_000)
    st1, _ = disp.reconcile_inflight_tx(
        w3=_FakeW3(eth1), worker_account=WORKER, private_key=None,
        order_key="1:0xabc", data_id=1, buyer="0xabc",
        checkpoint=cp1, checkpoint_file=cp_file, saved_block=10,
        max_gas_limit=3_000_000, max_fee_wei=int(100 * 1e9), receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=5, build_tx_fn=lambda: (rot_fn, "H2_4096"),
    )
    assert st1 == "timeout_pending" and rot_fn.est_calls == 1 and len(eth1.sent_txs) == 1
    assert eth1.sent_txs[0]["gas"] == int(2_150_000 * 1.25), f"Stale inFlightGasLimit used: {eth1.sent_txs[0]['gas']}"
    assert cp1["pendingOrders"]["1:0xabc"]["inFlightPubkeyHash"] == "H2_4096"

    # 2. R2-M1b: estimate_gas() reverts with CapsuleAlreadyDelivered -> 21,000-gas 0-value self-transfer cancel!
    cp2 = {"lastBlock": 10, "pendingOrders": {}, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {}}
    disp.record_inflight_tx(
        cp2["pendingOrders"], "2:0xdef", 2, "0xdef", True, TX1,
        {"nonce": 8, "gas": 1_600_000, "maxFeePerGas": int(20 * 1e9), "maxPriorityFeePerGas": int(2 * 1e9)},
        "H1_OLD", False,
    )
    eth2 = _FakeEth({}, confirmed_nonce=8, wait_timeout=False)
    delivered_fn = _EstTxFn(est_err=Exception("execution reverted: custom error CapsuleAlreadyDelivered()"))
    st2, pl2 = disp.reconcile_inflight_tx(
        w3=_FakeW3(eth2), worker_account=WORKER, private_key=None,
        order_key="2:0xdef", data_id=2, buyer="0xdef",
        checkpoint=cp2, checkpoint_file=cp_file, saved_block=10,
        max_gas_limit=3_000_000, max_fee_wei=int(100 * 1e9), receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=5, build_tx_fn=lambda: (delivered_fn, "H2_NEW"),
    )
    assert st2 == "rbf_cancelled_terminal", f"Expected rbf_cancelled_terminal, got {st2} {pl2}"
    assert pl2 == ("already_delivered", "CapsuleAlreadyDelivered", "H1_OLD"), f"Unexpected cancel payload: {pl2}"
    assert len(eth2.sent_txs) == 1 and eth2.sent_txs[0]["gas"] == 21_000 and eth2.sent_txs[0]["to"] == WORKER and eth2.sent_txs[0]["value"] == 0

    # 2b. Second-order: cancel TX timeout -> subsequent cycle mines cancel TX -> MUST return rbf_cancelled_terminal (NEVER mined_ok!)
    cp2b = {"lastBlock": 10, "pendingOrders": {}, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {}}
    disp.record_inflight_tx(
        cp2b["pendingOrders"], "2b:0xdef", 2, "0xdef", True, TX1,
        {"nonce": 9, "gas": 1_600_000, "maxFeePerGas": int(20 * 1e9), "maxPriorityFeePerGas": int(2 * 1e9)},
        "H1_BAD", False,
    )
    eth2b_to = _FakeEth({}, confirmed_nonce=9, wait_timeout=True)
    bad_cap_fn = _EstTxFn(est_err=Exception("execution reverted: custom error InvalidCapsuleFormat()"))
    st2b_1, c_hex = disp.reconcile_inflight_tx(
        w3=_FakeW3(eth2b_to), worker_account=WORKER, private_key=None,
        order_key="2b:0xdef", data_id=2, buyer="0xdef",
        checkpoint=cp2b, checkpoint_file=cp_file, saved_block=10,
        max_gas_limit=3_000_000, max_fee_wei=int(100 * 1e9), receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=5, build_tx_fn=lambda: (bad_cap_fn, "H2_BAD"),
    )
    assert st2b_1 == "timeout_pending" and cp2b["pendingOrders"]["2b:0xdef"]["inFlightCancelAction"] == "quarantine"
    eth2b_mined = _FakeEth({c_hex: {"status": 1, "transactionHash": bytes.fromhex("bb" * 32)}}, confirmed_nonce=10)
    st2b_2, pl2b_2 = disp.reconcile_inflight_tx(
        w3=_FakeW3(eth2b_mined), worker_account=WORKER, private_key=None,
        order_key="2b:0xdef", data_id=2, buyer="0xdef",
        checkpoint=cp2b, checkpoint_file=cp_file, saved_block=10,
        max_gas_limit=3_000_000, max_fee_wei=int(100 * 1e9), receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=5, build_tx_fn=lambda: (bad_cap_fn, "H2_BAD"),
    )
    assert st2b_2 == "rbf_cancelled_terminal" and pl2b_2[0] == "quarantine", f"Cancel TX misinterpreted: {st2b_2} {pl2b_2}"
    assert "2b:0xdef" not in cp2b["dispatchedKeys"]

    # 3. R2-M1c: Mined revert (status==0) of TX #1 (H1) while buyer rotated to H2 MUST return H1 (NEVER H2!)
    cp3 = {"lastBlock": 10, "pendingOrders": {}, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {}}
    disp.record_inflight_tx(
        cp3["pendingOrders"], "3:0x999", 3, "0x999", True, TX1,
        {"nonce": 12, "gas": 1_500_000, "maxFeePerGas": int(20 * 1e9), "maxPriorityFeePerGas": int(2 * 1e9)},
        "H1_OLD_BAD", False,
    )
    eth3 = _FakeEth({TX1: {"status": 0, "gasUsed": 120000, "blockNumber": 100, "transactionHash": bytes.fromhex("11" * 32)}}, confirmed_nonce=13)
    sim_fn = _EstTxFn(call_err=Exception("execution reverted: custom error InvalidCapsuleFormat()"))
    st3, pl3 = disp.reconcile_inflight_tx(
        w3=_FakeW3(eth3), worker_account=WORKER, private_key=None,
        order_key="3:0x999", data_id=3, buyer="0x999",
        checkpoint=cp3, checkpoint_file=cp_file, saved_block=10,
        max_gas_limit=3_000_000, max_fee_wei=int(100 * 1e9), receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=5, build_tx_fn=lambda: (sim_fn, "H2_NEW_VALID"),
    )
    assert st3 == "mined_revert" and len(pl3) == 4
    assert pl3[1] == "quarantine" and pl3[3] == "H1_OLD_BAD", f"Mined revert clobbered rotated key H2! got {pl3}"

    # 3b. Second-order BUG-4: cancel-RBF 'nonce too low' when original TX #1 mined (cancel receipt None,
    #     confirmed_nonce > target_nonce) MUST return 'cleared_reprocess' (NEVER falsely quarantine)!
    cp3b = {"lastBlock": 10, "pendingOrders": {}, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {}}
    disp.record_inflight_tx(
        cp3b["pendingOrders"], "3b:0x888", 3, "0x888", True, "0x" + "cc" * 32,
        {"nonce": 14, "gas": 21_000, "maxFeePerGas": int(20 * 1e9), "maxPriorityFeePerGas": int(2 * 1e9)},
        "H1_ORIG_VALID", False,
    )
    cp3b["pendingOrders"]["3b:0x888"]["inFlightCancelAction"] = "quarantine"
    cp3b["pendingOrders"]["3b:0x888"]["inFlightCancelReason"] = "InvalidCapsuleFormat"
    cp3b["pendingOrders"]["3b:0x888"]["inFlightCancelPubkeyHash"] = "H2_BROKEN"
    class _CancelRaceEth(_FakeEth):
        def __init__(self):
            super().__init__({}, confirmed_nonce=14)
            self._nc_calls = 0
        def get_transaction_count(self, addr, block="latest"):
            self._nc_calls += 1
            return 14 if self._nc_calls == 1 else 15
        def send_transaction(self, tx_dict):
            raise Exception("nonce too low")
    st3b, pl3b = disp.reconcile_inflight_tx(
        w3=_FakeW3(_CancelRaceEth()), worker_account=WORKER, private_key=None,
        order_key="3b:0x888", data_id=3, buyer="0x888",
        checkpoint=cp3b, checkpoint_file=cp_file, saved_block=10,
        max_gas_limit=3_000_000, max_fee_wei=int(100 * 1e9), receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=5, build_tx_fn=lambda: None,
    )
    assert st3b == "cleared_reprocess", f"Cancel nonce-too-low race misclassified: {st3b} {pl3b}"
    assert "inFlightTxHash" not in cp3b["pendingOrders"]["3b:0x888"]

    # 4. R2-L3: Verify dynamic Content-Length (no hardcoded 43) and no nonlocal saved_inflight_pubkey_hash
    src = open("scripts/demo/capsule_dispatcher.py", "r", encoding="utf-8").read()
    assert "nonlocal saved_inflight_pubkey_hash" not in src
    assert "Content-Length: 43" not in src
    assert "Content-Length: {len(body_503)}" in src

print("R18_08B_OK")
`;
    const out = execFileSync(resolvePythonBin(), ["-c", pyR2Disp], { encoding: "utf8", timeout: 25000 });
    expect(out).to.include("R18_08B_OK");
  });

  // =========================================================================
  // R18-08c [Round 2 P1 — End-to-End Commit-Reveal UI Retry Resume R2-M2]
  // =========================================================================
  it("R18-08c [Round 2 P1]: publishGenomicDataset resumes commit-reveal cleanly on UI retry (commitCalls===1, uploadCalls===3, revealCalls===1, 0 AES keys/plaintext in sessionStorage)", async function () {
    this.timeout(30000);
    await (await registry.connect(owner).setCommitRevealRequired(true)).wait();

    // Start local HTTP mock Kubo RPC server returning canonical CIDv0 hashes & counting uploads
    let uploadCalls = 0;
    const pinnedBlobs = new Map();
    const kuboServer = http.createServer(async (req, res) => {
      if (req.url && req.url.startsWith("/api/v0/add")) {
        const chunks = [];
        for await (const ch of req) chunks.push(ch);
        const bodyBuf = Buffer.concat(chunks);
        let filePayload = bodyBuf;
        const ctHeader = String(req.headers["content-type"] || "");
        const bMatch = ctHeader.match(/boundary=(?:"([^"]+)"|([^;]+))/i);
        if (bMatch) {
          const boundaryStr = (bMatch[1] || bMatch[2] || "").trim();
          const hdrEnd = bodyBuf.indexOf(Buffer.from("\r\n\r\n"));
          const tailMarker = Buffer.from(`\r\n--${boundaryStr}`);
          const tailStart = hdrEnd >= 0 ? bodyBuf.indexOf(tailMarker, hdrEnd + 4) : -1;
          if (hdrEnd >= 0 && tailStart >= hdrEnd + 4) {
            filePayload = bodyBuf.subarray(hdrEnd + 4, tailStart);
          }
        }
        uploadCalls += 1;
        const cid = await computeIpfsCidV0(new Uint8Array(filePayload));
        pinnedBlobs.set(cid, filePayload);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Name: "file", Hash: cid, Size: String(filePayload.length) }));
        return;
      }
      if (req.url && req.url.startsWith("/api/v0/pin/ls")) {
        const keys = {};
        for (const c of pinnedBlobs.keys()) keys[c] = { Type: "recursive" };
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Keys: keys }));
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });
    await new Promise((resolve) => kuboServer.listen(0, "127.0.0.1", resolve));
    const kuboPort = kuboServer.address().port;

    clearVaultMemoryCache();
    const ownerKp = await generateAsymmetricKeyPair(false);
    await savePersistentKeyPair(seller.address, ownerKp);

    const memSession = new Map();
    const fakeSessionStore = {
      getItem: (k) => (memSession.has(k) ? memSession.get(k) : null),
      setItem: (k, v) => memSession.set(k, String(v)),
      removeItem: (k) => memSession.delete(k),
    };

    let commitCalls = 0;
    let revealCalls = 0;
    let failRevealOnce = true;
    const regIface = registry.interface;
    const proxiedSeller = new Proxy(seller, {
      get(target, prop, receiver) {
        if (prop === "sendTransaction") {
          return async (txReq) => {
            try {
              const parsed = regIface.parseTransaction({ data: txReq.data });
              if (parsed?.name === "commitGenomicData") commitCalls += 1;
              if (parsed?.name === "revealAndRegisterGenomicDataBundle") {
                if (failRevealOnce) {
                  failRevealOnce = false;
                  throw new Error("Simulated post-commit reveal failure (MetaMask/RPC timeout)");
                }
                revealCalls += 1;
              }
            } catch (parseErr) {
              if (String(parseErr?.message || "").includes("Simulated post-commit")) throw parseErr;
            }
            return target.sendTransaction(txReq);
          };
        }
        const val = Reflect.get(target, prop, target);
        return typeof val === "function" ? val.bind(target) : val;
      },
    });

    const sampleVcf =
      "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT\tSAMPLE1\nchr12\t112241766\trs671\tG\tA\t99\tPASS\tGENE=ALDH2\tGT\t0/1\n";
    const regAddr = await registry.getAddress();

    const prevKuboRpc = process.env.KUBO_RPC;
    const prevIpfsRpc = process.env.IPFS_RPC;
    setPinataJwt("");
    setKuboGatewayEndpoint("");
    process.env.KUBO_RPC = `http://127.0.0.1:${kuboPort}`;
    delete process.env.IPFS_RPC;
    try {
      // Attempt #1: Encrypts, uploads 3 artifacts, persists owner capsule, mines commitGenomicData, then fails on reveal!
      let threwOnReveal = false;
      let caughtErrMsg = "";
      try {
        await publishGenomicDataset({
          rawFileText: sampleVcf,
          subjectId: "DONOR_RETRY_TEST",
          disease: "ALDH2 Trait",
          geneSymbol: "ALDH2",
          hpoCode: "SO:0001583 - Missense",
          ancestryRegion: "East Asian",
          priceGeno: "50",
          durationDays: 30,
          royaltyBps: 1000,
          account: seller.address,
          signer: proxiedSeller,
          registryAddress: regAddr,
          sessionStore: fakeSessionStore,
        });
      } catch (err) {
        caughtErrMsg = String(err?.message || err);
        threwOnReveal = caughtErrMsg.includes("Simulated post-commit");
      }
      expect(threwOnReveal, `Unexpected Attempt #1 error: ${caughtErrMsg}`).to.equal(true);
      expect(commitCalls).to.equal(1);
      expect(uploadCalls).to.equal(3);
      expect(revealCalls).to.equal(0);

      // Verify sessionStorage key is deterministic plaintextFingerprint and holds ZERO AES keys or plaintext DNA!
      const expectedFp = await computePlaintextFingerprint(null, sampleVcf);
      const expectedKey = `GENO_COMMIT_REVEAL:${seller.address.toLowerCase()}:${expectedFp.toLowerCase()}`;
      expect(memSession.has(expectedKey)).to.equal(true);
      const storedStr = memSession.get(expectedKey);
      expect(storedStr).to.not.include("keyHex");
      expect(storedStr).to.not.include("summaryKeyHex");
      expect(storedStr).to.not.include("##fileformat=VCFv4.2");
      expect(storedStr).to.not.include("112241766");
      const storedObj = JSON.parse(storedStr);
      expect(storedObj.commitBlock).to.be.greaterThan(0);
      expect(await loadOwnerCapsulePersistent(storedObj.rawCid, seller.address)).to.be.a("string");

      // Attempt #2 on EXACT SAME plaintext VCF: MUST short-circuit Steps 1 & 2 (uploadCalls===3, commitCalls===1) and reveal cleanly!
      const res2 = await publishGenomicDataset({
        rawFileText: sampleVcf,
        subjectId: "DONOR_RETRY_TEST",
        disease: "ALDH2 Trait",
        geneSymbol: "ALDH2",
        hpoCode: "SO:0001583 - Missense",
        ancestryRegion: "East Asian",
        priceGeno: "50",
        durationDays: 30,
        royaltyBps: 1000,
        account: seller.address,
        signer: proxiedSeller,
        registryAddress: regAddr,
        sessionStore: fakeSessionStore,
      });
      expect(res2.resumed).to.equal(true);
      expect(uploadCalls).to.equal(3); // NOT 6!
      expect(commitCalls).to.equal(1); // NOT 2!
      expect(revealCalls).to.equal(1);
      expect((await registry.getAllDataItems()).length).to.equal(1);
      expect(memSession.has(expectedKey)).to.equal(false); // Cleaned up after reveal!
      const ds = await registry.getGenomicData(1);
      expect(ds.rawCiphertextCid).to.equal(storedObj.rawCid);
      // Owner can decrypt their IndexedDB capsule cleanly, and NEITHER actual AES key ever touched sessionStorage!
      const persistedCap = await loadOwnerCapsulePersistent(ds.rawCiphertextCid, seller.address);
      const decryptedCap = await decryptKeyCapsule(persistedCap, ownerKp.privateKey);
      const rawAesKeyHex = typeof decryptedCap === "string" ? decryptedCap : decryptedCap.keyHex;
      expect(rawAesKeyHex).to.match(/^[0-9a-f]{64}$/i);
      expect(decryptedCap.summaryKeyHex).to.match(/^[0-9a-f]{64}$/i);
      expect(storedStr.toLowerCase()).to.not.include(rawAesKeyHex.toLowerCase());
      expect(storedStr.toLowerCase()).to.not.include(decryptedCap.summaryKeyHex.toLowerCase());

      // Second-order BUG-5: If donor edits metadata fields after failed reveal before retrying the SAME file,
      // metadataFingerprint mismatch MUST invalidate stale metadataCid and mint fresh with updated metadata!
      failRevealOnce = true;
      let threwEdit = false;
      try {
        await publishGenomicDataset({
          rawFileText: sampleVcf,
          subjectId: "DONOR_RETRY_TEST",
          disease: "ALDH2 Original Trait",
          geneSymbol: "ALDH2",
          hpoCode: "SO:0001583 - Missense",
          ancestryRegion: "East Asian",
          priceGeno: "50",
          durationDays: 30,
          royaltyBps: 1000,
          account: seller.address,
          signer: proxiedSeller,
          registryAddress: regAddr,
          sessionStore: fakeSessionStore,
        });
      } catch (err) {
        threwEdit = String(err?.message || err).includes("Simulated post-commit");
      }
      expect(threwEdit).to.equal(true);
      const staleSaved = JSON.parse(memSession.get(expectedKey));
      expect(staleSaved.metadataFingerprint).to.match(/^0x[0-9a-f]{64}$/i);

      const uploadsBeforeEdit = uploadCalls;
      const commitsBeforeEdit = commitCalls;
      const resEdited = await publishGenomicDataset({
        rawFileText: sampleVcf,
        subjectId: "DONOR_RETRY_TEST",
        disease: "ALDH2 Updated Trait Edited",
        geneSymbol: "ALDH2",
        hpoCode: "SO:0001583 - Missense",
        ancestryRegion: "East Asian",
        priceGeno: "50",
        durationDays: 30,
        royaltyBps: 1000,
        account: seller.address,
        signer: proxiedSeller,
        registryAddress: regAddr,
        sessionStore: fakeSessionStore,
      });
      expect(resEdited.resumed).to.equal(false);
      expect(uploadCalls).to.equal(uploadsBeforeEdit + 3);
      expect(commitCalls).to.equal(commitsBeforeEdit + 1);
      expect(resEdited.metadataCid).to.not.equal(staleSaved.metadataCid);
    } finally {
      if (prevKuboRpc === undefined) delete process.env.KUBO_RPC;
      else process.env.KUBO_RPC = prevKuboRpc;
      if (prevIpfsRpc === undefined) delete process.env.IPFS_RPC;
      else process.env.IPFS_RPC = prevIpfsRpc;
      setKuboRpcEndpoint("");
      setKuboGatewayEndpoint("");
      await new Promise((resolve) => kuboServer.close(resolve));
    }
  });

  // =========================================================================
  // R18-08d [Round 2 P1/P2 — R2-M3, R2-M4, R2-L4 & R2-L5]
  // =========================================================================
  it("R18-08d [Round 2 P1/P2]: Verifies R2-M3 malformed modal fail-closed, R2-M4 zero raw REF>ALT/CONTIG_PII/non-string JSON & strict buildPhenopacket default, R2-L4 vite fail-closed & Web3Context reset, and R2-L5 deploy/CI hygiene", async function () {
    // 1. R2-M4: Generic VCF fallback strips raw REF>ALT alleles, POS & freeform CHROM/ID
    const piiGenericVcf =
      "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT\tPATIENT_ALICE\n" +
      "PATIENT_JOHN_DOE_MRN123\t999888\tSECRET_VAR_999\tACGTACGT\tTGCATGCA\t99\tPASS\t.\tGT\t0/1\n";
    const genRes1 = parseVcfMetadata(piiGenericVcf, "custom_donor.vcf");
    expect(genRes1.detectedGene).to.equal("Đa Alen Hệ Gen (Unannotated VCF Callset)");
    expect(JSON.stringify(genRes1)).to.not.include("ACGT");
    expect(JSON.stringify(genRes1)).to.not.include("JOHN_DOE");
    expect(JSON.stringify(genRes1)).to.not.include("SECRET_VAR");
    expect(JSON.stringify(genRes1)).to.not.include("999888");

    const canonGenericVcf =
      "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT\tS1\n" +
      "chr12\t111803962\trs123456\tG\tA\t99\tPASS\t.\tGT\t0/1\n";
    const genRes2 = parseVcfMetadata(canonGenericVcf, "canon.vcf");
    expect(genRes2.detectedGene).to.equal("Đa Alen Hệ Gen (chr12 (rs123456))");
    expect(genRes2.detectedGene).to.not.include("G>A");
    expect(genRes2.detectedGene).to.not.include("111803962");

    // 2. R2-M4: FASTA CONTIG_ allowlist rejects >CONTIG_JOHN_DOE, allows >CONTIG_0042
    const fastaBad = parseVcfMetadata(">CONTIG_JOHN_DOE\nACGTACGT\n", "bad.fasta");
    expect(fastaBad.detectedGene).to.include("CONTIG_LOCAL_01");
    expect(JSON.stringify(fastaBad)).to.not.include("JOHN_DOE");
    const fastaOk = parseVcfMetadata(">CONTIG_0042\nACGTACGT\n", "ok.fasta");
    expect(fastaOk.detectedGene).to.include("CONTIG_0042");

    // 3. R2-M4: Non-string JSON Phenopacket fields never corrupt React state
    const badJsonPp = JSON.stringify({
      diseases: [{ term: { label: { evil: "obj" } } }],
      phenotypicFeatures: [{ type: { label: ["BAD_ARR"] } }],
      genes: [{ nested: true }],
      subject: { id: 12345 },
    });
    const badJsonRes = parseVcfMetadata(badJsonPp, "evil.json");
    expect(typeof badJsonRes.detectedGene).to.equal("string");
    expect(typeof badJsonRes.detectedTrait).to.equal("string");
    expect(typeof badJsonRes.detectedDisease).to.equal("string");
    expect(typeof badJsonRes.detectedSubject).to.equal("string");
    expect(badJsonRes.detectedGene).to.equal("GA4GH Target Gene");
    expect(badJsonRes.detectedTrait).to.equal("GA4GH Phenopacket Genomic Characterization");
    expect(badJsonRes.detectedSubject).to.equal("SUBJECT_PHENOPACKET");

    // 4. R2-M4: buildPhenopacket() defaults to { strict: true } & hashes freeform COHORT_*/SEED_*/numeric DONOR_*
    for (const unsafeId of ["COHORT_JOHN_DOE_MRN123", "SEED_NGUYEN_VAN_A", "DONOR_079203012345", "ANON_KHV_8821"]) {
      const ppStrict = buildPhenopacket({ subjectId: unsafeId, disease: "Benign Trait" });
      expect(ppStrict.subject.id, `${unsafeId} leaked unhashed in buildPhenopacket()`).to.match(/^ANON_[0-9a-f]{32}$/);
      expect(JSON.stringify(ppStrict)).to.not.include(unsafeId);
    }
    const ppSeed = buildPhenopacket({ subjectId: "SEED_COHORT_01", disease: "Benign Trait" });
    expect(ppSeed.subject.id).to.equal("SEED_COHORT_01");
    const pp1000g = buildPhenopacket({ subjectId: "SAMPLE_1000G_KHV01", disease: "Benign Trait" });
    expect(pp1000g.subject.id).to.equal("SAMPLE_1000G_KHV01");

    // 5. R2-M3: AssetDetailModal & all 3 catalog views fail-closed on malformed metadata + App.jsx blocks malformed purchase + EN/VI parity
    const modalSrc = fs.readFileSync(path.resolve("frontend/src/components/modals/AssetDetailModal.jsx"), "utf8");
    const appSrc = fs.readFileSync(path.resolve("frontend/src/App.jsx"), "utf8");
    const gridSrc = fs.readFileSync(path.resolve("frontend/src/features/researcher/DatasetCatalogGrid.jsx"), "utf8");
    const tableSrc = fs.readFileSync(path.resolve("frontend/src/features/researcher/DatasetCatalogTable.jsx"), "utf8");
    const spotSrc = fs.readFileSync(path.resolve("frontend/src/features/researcher/OpenSeaSpotlightShowcase.jsx"), "utf8");
    expect(modalSrc).to.include('verificationStatus === "verified"');
    expect(modalSrc).to.include('verificationStatus === "malformed"');
    expect(modalSrc).to.include('t("evmMetadataMalformedBadge")');
    expect(modalSrc).to.include('t("btnMetadataMalformed")');
    expect(gridSrc).to.include('t("btnMetadataMalformed")');
    expect(tableSrc).to.include('t("btnMetadataMalformed")');
    expect(spotSrc).to.include('t("btnMetadataMalformed")');
    expect(appSrc).to.include('dataset?.metadataVerificationStatus === "malformed"');
    expect(appSrc).to.include('t("purchaseBlockedMalformedErr")');
    expect(enLocale.evmMetadataMalformedBadge).to.be.a("string");
    expect(viLocale.evmMetadataMalformedBadge).to.be.a("string");
    expect(enLocale.btnMetadataMalformed).to.be.a("string");
    expect(viLocale.btnMetadataMalformed).to.be.a("string");
    expect(enLocale.purchaseBlockedMalformedErr).to.be.a("string");
    expect(viLocale.purchaseBlockedMalformedErr).to.be.a("string");

    // 5b. Second-order BUG-7 + U-01/C-04b: vcfParser handles null/non-string cleanly (never mislabels null as VCF) & CRLF FASTQ safely
    const nullVcf = parseVcfMetadata(null, null);
    expect(nullVcf.detectedGene).to.equal("Unrecognized Genomic File");
    expect(nullVcf.detectedFormat).to.equal("UNSPECIFIED");
    const crlfFq = parseVcfMetadata("@SEQ1\r\nACGT\r\n+\r\nIIII\r\n", "reads.txt");
    expect(crlfFq.detectedSubject).to.equal("RUN_FASTQ_LOCAL_01");

    // 6. R2-L4: vite.config.js fail-closed when unset+missing & Web3Context balance reset + healthCheckInFlight
    const viteSrc = fs.readFileSync(path.resolve("frontend/vite.config.js"), "utf8");
    const web3Src = fs.readFileSync(path.resolve("frontend/src/context/Web3Context.jsx"), "utf8");
    expect(viteSrc).to.include("normalizePositiveChainId");
    expect(viteSrc).to.include('const isNonLocal = effectiveChainId !== "31337";');
    expect(web3Src).to.include("parsePositiveChainId");
    expect(web3Src).to.include("let healthCheckInFlight = false;");
    expect(web3Src).to.include("if (healthCheckInFlight) return;");

    // 7. R2-L5: deploy runbook, docker-compose, Caddyfile & security_ci Python setup
    const runbookSrc = fs.readFileSync(path.resolve("deploy/DEPLOYMENT_RUNBOOK.md"), "utf8");
    const composeSrc = fs.readFileSync(path.resolve("deploy/docker-compose.vps.yml"), "utf8");
    const caddySrc = fs.readFileSync(path.resolve("deploy/Caddyfile.example"), "utf8");
    const secCiSrc = fs.readFileSync(path.resolve(".github/workflows/security_ci.yml"), "utf8");
    expect(runbookSrc).to.include("deploy/secrets/aws_secret_access_key.txt");
    expect(composeSrc).to.include("10001:10001");
    expect(caddySrc).to.include("SINGLE CIDR token");
    expect(secCiSrc).to.include("Setup Python 3.12 (for VITE_CHAIN_ID-unset build-drift probe)");
  });

  // =========================================================================
  // R18-09a [Round 1/6 — U-02 On-Chain 3-Artifact Distinct CIDs & Hashes]
  // =========================================================================
  it("R18-09a [U-02]: Enforces pairwise distinct CIDs in mintGenomicNFT/registerGenomicData and pairwise distinct SHA-256 hashes in registerGenomicDataBundle/anchorArtifactHashes", async function () {
    const h1 = ethers.keccak256(ethers.toUtf8Bytes("U02_RAW_HASH_1"));
    const h2 = ethers.keccak256(ethers.toUtf8Bytes("U02_SUM_HASH_1"));
    const h3 = ethers.keccak256(ethers.toUtf8Bytes("U02_META_HASH_1"));

    // 1. Duplicate CIDs revert InvalidDataHashOrCid
    for (const [c1, c2, c3] of [
      [CID_A, CID_A, CID_C],
      [CID_A, CID_B, CID_A],
      [CID_A, CID_B, CID_B],
    ]) {
      let reverted = false;
      try {
        await registry.connect(seller).registerGenomicData(h1, c1, c2, c3, URI_A, PRICE, DURATION, 1000);
      } catch (err) {
        reverted = String(err.message).includes("InvalidDataHashOrCid");
      }
      expect(reverted, `Expected InvalidDataHashOrCid for duplicate CIDs (${c1}, ${c2}, ${c3})`).to.equal(true);
    }

    // 2. Duplicate artifact hashes in registerGenomicDataBundle revert InvalidDataHashOrCid
    for (const [rh, sh, mh] of [
      [h1, h1, h3],
      [h1, h2, h1],
      [h1, h2, h2],
    ]) {
      let reverted = false;
      try {
        await registry
          .connect(seller)
          .registerGenomicDataBundle([rh, sh, mh], [CID_A, CID_B, CID_C, URI_A], PRICE, DURATION, 1000, []);
      } catch (err) {
        reverted = String(err.message).includes("InvalidDataHashOrCid");
      }
      expect(reverted, "Expected InvalidDataHashOrCid for duplicate bundle hashes").to.equal(true);
    }

    // 3. Valid legacy registration + anchorArtifactHashes rejects duplicate hashes
    await registry.connect(seller).registerGenomicData(h1, CID_A, CID_B, CID_C, URI_A, PRICE, DURATION, 1000);
    for (const [sh, mh] of [
      [h1, h3],
      [h2, h1],
      [h2, h2],
    ]) {
      let reverted = false;
      try {
        await registry.connect(seller).anchorArtifactHashes(1, sh, mh);
      } catch (err) {
        reverted = String(err.message).includes("InvalidDataHashOrCid");
      }
      expect(reverted, "Expected InvalidDataHashOrCid in anchorArtifactHashes for duplicate hashes").to.equal(true);
    }

    // 4. Valid 3 distinct hashes succeed
    await registry.connect(seller).anchorArtifactHashes(1, h2, h3);
    const anchored = await registry.getArtifactHashes(1);
    expect(anchored[0]).to.equal(h1);
    expect(anchored[1]).to.equal(h2);
    expect(anchored[2]).to.equal(h3);
  });

  // =========================================================================
  // R18-09b [Round 1/6 — C-01 Gate 20 Pre-ecrecover DoS, Per-IP GET Cap & Pre-RPC wallet_saturated]
  // =========================================================================
  it("R18-09b [C-01 / Gate 20]: Blocks over-quota signed-GET replay at 0 ecrecover, protects victims from spoofed-address bad-sig floods, enforces per-IP signed-GET cap at 0 ecrecover/0 RPCs, and enforces pre-RPC wallet_saturated with TTL-expiry recovery", async function () {
    this.timeout(40000);
    const pyScript = `
import http.client, json, os, sys, tempfile, threading, time
from eth_account import Account
from eth_account.messages import encode_defunct

sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

CID_PRIV = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG"
CID_PUB = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx"
CHAIN_ID = 84532
REG = "0x5555555555555555555555555555555555555555"

OWNER = Account.create()
WALLET_A = Account.create()
VICTIM = Account.create()
SYBIL_WALLETS = [Account.create() for _ in range(7)]
SAT_WALLET = Account.create()
ALL_ALLOWED = {a.address.lower() for a in ([OWNER, WALLET_A, VICTIM, SAT_WALLET] + SYBIL_WALLETS)}

ecrecover_calls = [0]
orig_recover = gw.Account.recover_message

def counting_recover(*args, **kwargs):
    ecrecover_calls[0] += 1
    return orig_recover(*args, **kwargs)

gw.Account.recover_message = staticmethod(counting_recover)

class C01Reg:
    def __init__(self):
        self.rpc_auth_calls = 0
        self.datasets = [{
            "dataId": 1, "tokenId": 1, "currentOwner": OWNER.address, "originalCreator": OWNER.address,
            "rawCid": CID_PRIV, "summaryCid": "", "metadataCid": CID_PUB, "status": 0,
        }]
    def is_connected(self): return True
    def get_all_datasets(self): return list(self.datasets)
    def get_genomic_data(self, d):
        self.rpc_auth_calls += 1
        return dict(self.datasets[0])
    def has_active_access(self, d, buyer):
        self.rpc_auth_calls += 1
        return buyer.lower() in ALL_ALLOWED

class C01Kubo:
    def health_check(self): return True
    def cat_cid(self, cid): return b"ENCRYPTED_GENOMIC_CIPHERTEXT_C01"

SIWE_DOM_C01 = "gateway.genochain.example"

def sign_get(acct, cid, data_id, nonce, ts=None, bad_sig=False):
    ts = int(time.time()) if ts is None else int(ts)
    uri = f"https://{SIWE_DOM_C01}/ipfs/{cid}"
    msg = gw.build_siwe_auth_message(CHAIN_ID, REG, data_id, cid, acct.address, ts, nonce, domain=SIWE_DOM_C01, uri=uri)
    sig = "0x" + ("11" * 64) + "1b" if bad_sig else Account.sign_message(encode_defunct(text=msg), acct.key).signature.hex()
    return {
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig,
        "X-GenoChain-Data-Id": str(data_id),
        "X-GenoChain-Domain": SIWE_DOM_C01,
        "X-GenoChain-Uri": uri,
    }

def do_get(port, cid, headers, xff=None):
    hdrs = dict(headers)
    if xff:
        hdrs["X-Forwarded-For"] = xff
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    conn.request("GET", f"/ipfs/{cid}", headers=hdrs)
    resp = conn.getresponse()
    body = resp.read()
    conn.close()
    return resp.status, body

with tempfile.TemporaryDirectory() as td:
    db_path = os.path.join(td, "c01_state.sqlite")
    now_box = [int(time.time())]
    reg = C01Reg()
    nonces = gw.NonceStore(db_path=db_path, ttl_sec=5, max_entries_per_address=4, upload_max_entries_per_address=4, max_entries=500)
    srv = gw.create_gateway_server(
        host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REG,
        registry_adapter=reg, kubo_adapter=C01Kubo(), nonce_store=nonces,
        state_db_path=db_path, now_fn=lambda: now_box[0],
        trusted_proxy_cidrs=["127.0.0.0/8"],
        auth_get_rate_per_min=2,
        auth_get_ip_rate_per_min=6,
        expected_siwe_domain=SIWE_DOM_C01,
    )
    port = srv.server_address[1]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        # (i) Over-quota signed-GET replay: 2 ok, then 40 fresh-nonce signed GETs -> ALL 429 at 0 ecrecover & 0 RPCs!
        for idx in range(2):
            st, body = do_get(port, CID_PRIV, sign_get(WALLET_A, CID_PRIV, 1, f"c01waoknonce0000{idx:04d}", ts=now_box[0]), xff="10.1.1.1")
            assert st == 200, f"Expected 200 on initial GET {idx}, got {st} ({body})"
        ec_before = ecrecover_calls[0]
        rpc_before = reg.rpc_auth_calls
        for idx in range(40):
            st, _ = do_get(port, CID_PRIV, sign_get(WALLET_A, CID_PRIV, 1, f"c01waburstn00000{idx:04d}", ts=now_box[0]), xff="10.1.1.2")
            assert st == 429, f"Expected 429 on over-quota burst {idx}, got {st}"
        assert ecrecover_calls[0] == ec_before, f"Expected 0 ecrecover during over-quota burst, delta={ecrecover_calls[0] - ec_before}"
        assert reg.rpc_auth_calls == rpc_before, f"Expected 0 RPCs during over-quota burst, delta={reg.rpc_auth_calls - rpc_before}"

        # (ii) Spoofed X-GenoChain-Address: <VICTIM> with bad signature flood MUST NOT lock out Victim
        for idx in range(12):
            bad_hdrs = sign_get(VICTIM, CID_PRIV, 1, f"c01spoofnonce000{idx:04d}", ts=now_box[0], bad_sig=True)
            st, _ = do_get(port, CID_PRIV, bad_hdrs, xff="10.2.2.99")
            assert st in (401, 429), f"Expected 401/429 on spoofed sig, got {st}"
        st_vic, body_vic = do_get(port, CID_PRIV, sign_get(VICTIM, CID_PRIV, 1, "c01victimlegit0001", ts=now_box[0]), xff="10.2.2.1")
        assert st_vic == 200 and body_vic == b"ENCRYPTED_GENOMIC_CIPHERTEXT_C01", f"Victim was locked out! status={st_vic}"

        # (ii-b) Pre-ecrecover GET nonce replay check (VICTIM not over-quota -> 401 at 0 ecrecover & 0 RPCs!)
        ec_before = ecrecover_calls[0]
        rpc_before = reg.rpc_auth_calls
        st_rep, _ = do_get(port, CID_PRIV, sign_get(VICTIM, CID_PRIV, 1, "c01victimlegit0001", ts=now_box[0]), xff="10.2.2.2")
        assert st_rep == 401, f"Expected 401 on replayed GET nonce, got {st_rep}"
        assert ecrecover_calls[0] == ec_before, f"Expected 0 ecrecover on GET replay, delta={ecrecover_calls[0] - ec_before}"
        assert reg.rpc_auth_calls == rpc_before, f"Expected 0 RPCs on GET replay, delta={reg.rpc_auth_calls - rpc_before}"

        # (iii) Per-IP signed-GET multi-wallet Sybil cap (auth_get_ip_rate_per_min=6): 6 distinct wallets 200, 7th -> 429 at 0 ecrecover & 0 RPCs
        for idx in range(6):
            st, _ = do_get(port, CID_PRIV, sign_get(SYBIL_WALLETS[idx], CID_PRIV, 1, f"c01sybilnonce000{idx:04d}", ts=now_box[0]), xff="10.3.3.3")
            assert st == 200, f"Expected 200 on sybil wallet {idx}, got {st}"
        ec_before = ecrecover_calls[0]
        rpc_before = reg.rpc_auth_calls
        st7, _ = do_get(port, CID_PRIV, sign_get(SYBIL_WALLETS[6], CID_PRIV, 1, "c01sybilnonce0000006", ts=now_box[0]), xff="10.3.3.3")
        assert st7 == 429, f"Expected 429 on 7th wallet from same IP, got {st7}"
        assert ecrecover_calls[0] == ec_before, f"Expected 0 ecrecover on IP cap, delta={ecrecover_calls[0] - ec_before}"
        assert reg.rpc_auth_calls == rpc_before, f"Expected 0 RPCs on IP cap, delta={reg.rpc_auth_calls - rpc_before}"

        # (iv) Pre-RPC wallet_saturated (0 ecrecover, 0 RPCs) + TTL-expiry recovery (AND expires_at >= ?)
        now0 = now_box[0]
        for idx in range(4):
            res = nonces.consume_checked(SAT_WALLET.address.lower(), f"c01satseedn00000{idx:04d}", now_ts=now0, namespace="download")
            assert res == "ok", f"Expected ok seeding nonce {idx}, got {res}"
        ec_before = ecrecover_calls[0]
        rpc_before = reg.rpc_auth_calls
        st_sat, _ = do_get(port, CID_PRIV, sign_get(SAT_WALLET, CID_PRIV, 1, "c01satextran0001", ts=now0), xff="10.4.4.4")
        assert st_sat == 429, f"Expected 429 when wallet_saturated, got {st_sat}"
        assert ecrecover_calls[0] == ec_before, f"Expected 0 ecrecover when wallet_saturated, delta={ecrecover_calls[0] - ec_before}"
        assert reg.rpc_auth_calls == rpc_before, f"Expected 0 RPCs when wallet_saturated, delta={reg.rpc_auth_calls - rpc_before}"

        # Verify read-only check_capacity recovers strictly after TTL expiry without any DB writes/prunes!
        # NonceStore clamps ttl_sec to >= 60s -> expires_at == now0 + 60 -> saturated at now0+60, ok at now0+61
        assert nonces.check_capacity(SAT_WALLET.address.lower(), now_ts=now0 + 60, namespace="download") == "wallet_saturated"
        assert nonces.check_capacity(SAT_WALLET.address.lower(), now_ts=now0 + 61, namespace="download") == "ok"
        now_box[0] = now0 + 61
        st_rec, _ = do_get(port, CID_PRIV, sign_get(SAT_WALLET, CID_PRIV, 1, "c01satrecovn0001", ts=now_box[0]), xff="10.4.4.4")
        assert st_rec == 200, f"Expected 200 recovery after TTL expiry, got {st_rec}"

        # (v) do_POST pre-ecrecover upload replay (401) & upload wallet_saturated (429) at 0 ecrecover & 0 RPCs
        import hashlib, socket
        up_body = b"UPLOAD_PAYLOAD_C01"
        up_sha = hashlib.sha256(up_body).hexdigest()
        for idx in range(4):
            r_up = nonces.consume_checked(SAT_WALLET.address.lower(), f"c01upseedn000000{idx:04d}", now_ts=now_box[0], namespace="upload")
            assert r_up == "ok", f"Expected ok seeding upload nonce {idx}, got {r_up}"
        def do_post_signed(acct, nonce_val, xff_ip):
            up_uri = f"https://{SIWE_DOM_C01}/api/v0/upload"
            msg = gw.build_siwe_upload_message(CHAIN_ID, REG, up_sha, acct.address, now_box[0], nonce_val, domain=SIWE_DOM_C01, uri=up_uri)
            sig_hex = Account.sign_message(encode_defunct(text=msg), acct.key).signature.hex()
            conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
            conn.request("POST", "/api/v0/upload", body=up_body, headers={
                "X-GenoChain-Address": acct.address,
                "X-GenoChain-Timestamp": str(now_box[0]),
                "X-GenoChain-Nonce": nonce_val,
                "X-GenoChain-Signature": sig_hex,
                "X-GenoChain-Content-Sha256": up_sha,
                "X-GenoChain-Domain": SIWE_DOM_C01,
                "X-GenoChain-Uri": up_uri,
                "X-Forwarded-For": xff_ip,
            })
            resp = conn.getresponse()
            resp.read()
            conn.close()
            return resp.status
        ec_before = ecrecover_calls[0]
        rpc_before = reg.rpc_auth_calls
        assert do_post_signed(SAT_WALLET, "c01upseedn0000000000", "10.5.5.1") == 401
        assert do_post_signed(SAT_WALLET, "c01upfreshn00009999", "10.5.5.2") == 429
        assert ecrecover_calls[0] == ec_before, f"Expected 0 ecrecover on pre-ecrecover POST replay/saturation, delta={ecrecover_calls[0] - ec_before}"
        assert reg.rpc_auth_calls == rpc_before, f"Expected 0 RPCs on pre-ecrecover POST replay/saturation"

        # (vi) Second-order DoS guard: 40 unclosed stalled CL=100 unauth POSTs on 8 workers -> 40/40 401 (0 503!)
        srv8 = gw.create_gateway_server(
            host="127.0.0.1", port=0, chain_id=CHAIN_ID, registry_address=REG,
            registry_adapter=reg, kubo_adapter=C01Kubo(), state_db_path=os.path.join(td, "stalled8.sqlite"),
            max_workers=8, expected_siwe_domain=SIWE_DOM_C01,
        )
        port8 = srv8.server_address[1]
        t8 = threading.Thread(target=srv8.serve_forever, daemon=True)
        t8.start()
        try:
            stalled_socks = []
            for _ in range(40):
                sk = socket.create_connection(("127.0.0.1", port8), timeout=5)
                sk.sendall(b"POST /api/v0/upload HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 100\\r\\n\\r\\n")
                stalled_socks.append(sk)
            got_401 = 0
            for sk in stalled_socks:
                line0 = sk.recv(4096).split(b"\\r\\n")[0]
                assert b"401" in line0, f"Unauth stalled CL=100 POST exhausted workers or failed: {line0}"
                got_401 += 1
            for sk in stalled_socks:
                sk.close()
            assert got_401 == 40
        finally:
            srv8.shutdown()
            srv8.server_close()

        print("C01_GATE20_ALL_PASS")
    finally:
        srv.shutdown()
        srv.server_close()
        nonces.close()
        gw.Account.recover_message = orig_recover
`;
    const out = execFileSync(resolvePythonBin(), ["-c", pyScript], { encoding: "utf8" });
    expect(out).to.include("C01_GATE20_ALL_PASS");
  });

  // =========================================================================
  // R18-09c [Round 1/6 — C-02, U-04 & U-05 Gate 21 Complete Same-Nonce Cancel, Stage 0 Pre-Pass & fsync]
  // =========================================================================
  it("R18-09c [C-02 / U-04 / U-05 / Gate 21]: Cancels stuck inFlightNonce across all 8+ unrecoverable RBF branches, auto-unquarantines on RSA rotation H2->H3, preserves waiting on network errors, orders Stage 0 ascending by nonce, and fsyncs checkpoints", async function () {
    this.timeout(30000);
    const pyScript = `
import inspect, json, os, sys, tempfile, time
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from eth_account import Account

sys.path.insert(0, os.path.abspath("scripts/demo"))
import capsule_dispatcher as cd

# 1. Verify os.fsync in save_checkpoint (U-05)
save_src = inspect.getsource(cd.save_checkpoint)
assert "os.fsync" in save_src and "cf.flush()" in save_src, "save_checkpoint missing flush+os.fsync"

# 2. Verify partition_inflight_tasks Stage-0 ascending nonce ordering (U-04)
tasks = [
    {"orderKey": "1:0xaaa", "dataId": 1, "buyer": "0xaaa", "isEscrow": True},
    {"orderKey": "2:0xbbb", "dataId": 2, "buyer": "0xbbb", "isEscrow": True},
    {"orderKey": "3:0xccc", "dataId": 3, "buyer": "0xccc", "isEscrow": False},
    {"orderKey": "4:0xddd", "dataId": 4, "buyer": "0xddd", "isEscrow": True},
]
pending = {
    "2:0xbbb": {"inFlightTxHash": "0x" + "22"*32, "inFlightNonce": 12},
    "4:0xddd": {"inFlightTxHash": "0x" + "44"*32, "inFlightNonce": 9},
    "3:0xccc": {"reason": "missing_seed_key"},
}
inf, reg = cd.partition_inflight_tasks(tasks, pending)
assert [t["dataId"] for t in inf] == [4, 2], f"Expected Stage 0 ascending nonce [4, 2], got {[t['dataId'] for t in inf]}"
assert [t["dataId"] for t in reg] == [1, 3], f"Expected Stage 1 regular [1, 3], got {[t['dataId'] for t in reg]}"

# Generate valid 2048-bit & invalid keys
priv_valid = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pem_valid = priv_valid.public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
).decode("utf-8")
pem_bad = "-----BEGIN PUBLIC KEY-----\\nNOT_VALID_DER_KEY\\n-----END PUBLIC KEY-----"
h_bad = cd.compute_pubkey_hash(pem_bad)
h_valid = cd.compute_pubkey_hash(pem_valid)
assert h_bad != h_valid

DISPATCHER_ACCT = Account.create()
BUYER = "0x1111111111111111111111111111111111111111"
SEED_HEX = "aa" * 32
ORDER_KEY = f"1:{BUYER.lower()}"
REG_ABI = json.load(open("frontend/src/contracts/GenomicsRegistryABI.json", encoding="utf-8"))
ERR_MAP = cd.build_error_selector_map(REG_ABI)

class MockEth:
    def __init__(self, gas_price=10**9):
        self.chain_id = 31337
        self.gas_price = gas_price
        self.max_priority_fee = 10**9
        self.account = Account
        self.sent_txs = []
        self._block_gas = 30_000_000
    def get_transaction_receipt(self, tx_hash):
        from web3.exceptions import TransactionNotFound
        raise TransactionNotFound(tx_hash)
    def get_transaction_count(self, addr, block="latest"):
        return 7
    def get_block(self, tag):
        return {"baseFeePerGas": 10**9, "gasLimit": self._block_gas}
    def send_raw_transaction(self, raw_tx):
        tx_hash = b"\\x99" * 32
        self.sent_txs.append(raw_tx)
        return tx_hash
    def wait_for_transaction_receipt(self, tx_hash, timeout=120):
        return {"status": 1, "transactionHash": tx_hash}

class MockW3:
    def __init__(self):
        self.eth = MockEth()
    def to_hex(self, b):
        return "0x" + b.hex() if isinstance(b, (bytes, bytearray)) else str(b)
    def to_wei(self, val, unit):
        return int(val) * (10**9 if unit == "gwei" else 1)

class MockCall:
    def __init__(self, fn):
        self._fn = fn
    def call(self):
        return self._fn()

class MockTxBuilder:
    def __init__(self, est_fn):
        self._est_fn = est_fn
    def estimate_gas(self, params):
        return self._est_fn(params)
    def build_transaction(self, params):
        return {"to": "0x2222222222222222222222222222222222222222", "value": 0, "data": "0x1234", **params}

class MockRegistry:
    def __init__(self, status=0, pubkey=pem_valid, data_err=None, est_fn=None):
        self._status = status
        self._pubkey = pubkey
        self._data_err = data_err
        self._est_fn = est_fn or (lambda p: 180_000)
        self.functions = self
    def getGenomicData(self, data_id):
        def _run():
            if self._data_err:
                raise self._data_err
            return (data_id, 1, DISPATCHER_ACCT.address, b"\\x01"*32, "QmA", "QmB", "QmC", 100, 86400, self._status, 0, 0)
        return MockCall(_run)
    def researcherPublicKeys(self, buyer):
        return MockCall(lambda: self._pubkey)
    def hasActiveAccess(self, data_id, buyer):
        return MockCall(lambda: True)
    def storeTransformedCapsule(self, data_id, buyer, capsule):
        return MockTxBuilder(self._est_fn)

def make_ckpt(nonce=7, gas=1_500_000):
    return {
        "lastProcessedBlock": 10,
        "dispatchedKeys": {},
        "pendingOrders": {
            ORDER_KEY: {
                "dataId": 1,
                "buyer": BUYER,
                "isEscrow": True,
                "inFlightTxHash": "0x" + "11"*32,
                "inFlightNonce": nonce,
                "inFlightGasLimit": gas,
                "inFlightMaxFeePerGas": 2 * 10**9,
                "inFlightMaxPriorityFeePerGas": 10**9,
                "inFlightSentAt": int(time.time()) - 300,
                "inFlightRbfAttempts": 0,
                "inFlightPubkeyHash": "old_h1",
            }
        },
        "quarantined": {},
        "rotationHistory": {},
    }

with tempfile.TemporaryDirectory() as td:
    ckpt_path = os.path.join(td, "ckpt.json")
    def run_reconcile(reg, seed_keys=None, max_gas_limit=3_000_000, build_override=None):
        w3 = MockW3()
        ckpt = make_ckpt()
        if build_override is None:
            build_fn = lambda: cd.build_rbf_tx_for_order(
                registry=reg, registry_abi=REG_ABI,
                seed_keys=seed_keys if seed_keys is not None else {1: SEED_HEX},
                seed_summary_keys={}, error_selector_map=ERR_MAP,
                data_id=1, buyer=BUYER, saved_inflight_pubkey_hash="old_h1",
            )
        else:
            build_fn = build_override
        st, detail = cd.reconcile_inflight_tx(
            w3=w3, worker_account=DISPATCHER_ACCT.address, private_key=DISPATCHER_ACCT.key.hex(),
            order_key=ORDER_KEY, data_id=1, buyer=BUYER,
            checkpoint=ckpt, checkpoint_file=ckpt_path, saved_block=10,
            max_gas_limit=max_gas_limit, max_fee_wei=100 * 10**9,
            receipt_timeout=1.0, error_selector_map=ERR_MAP,
            max_rotations_per_hour=20, build_tx_fn=build_fn,
        )
        return st, detail, len(w3.eth.sent_txs)

    # Test all 8+ unrecoverable RBF branches -> ALL emit same-nonce cancel (sent_txs == 1)
    # (1) missing_seed_key -> cancel + requeue
    st, d, sent = run_reconcile(MockRegistry(), seed_keys={})
    assert st == "rbf_cancelled_terminal" and d[0] == "requeue" and sent == 1, f"Branch 1 failed: {st}, {d}, sent={sent}"

    # (2) DataNotFound -> cancel + prune
    st, d, sent = run_reconcile(MockRegistry(data_err=Exception("execution reverted: custom error DataNotFound()")))
    assert st == "rbf_cancelled_terminal" and d[0] == "prune" and sent == 1, f"Branch 2 failed: {st}, {d}, sent={sent}"

    # (3a) Revoked (status=2) -> cancel + prune; (3b) Paused (status=1) -> cancel + requeue
    st, d, sent = run_reconcile(MockRegistry(status=2))
    assert st == "rbf_cancelled_terminal" and d[0] == "prune" and sent == 1, f"Branch 3a failed: {st}, {d}, sent={sent}"
    st, d, sent = run_reconcile(MockRegistry(status=1))
    assert st == "rbf_cancelled_terminal" and d[0] == "requeue" and sent == 1, f"Branch 3b failed: {st}, {d}, sent={sent}"

    # (4) Empty researcherPublicKeys -> cancel + requeue
    st, d, sent = run_reconcile(MockRegistry(pubkey=""))
    assert st == "rbf_cancelled_terminal" and d[0] == "requeue" and sent == 1, f"Branch 4 failed: {st}, {d}, sent={sent}"

    # (5) Invalid RSA key -> cancel + quarantine keyed on NEW broken key hash h_bad (NOT old_h1)
    st, d, sent = run_reconcile(MockRegistry(pubkey=pem_bad))
    assert st == "rbf_cancelled_terminal" and d[0] == "quarantine" and d[2] == h_bad and sent == 1, f"Branch 5 failed: {st}, {d}, sent={sent}"

    # (6) build_tx_fn returns None -> cancel + requeue
    st, d, sent = run_reconcile(MockRegistry(), build_override=lambda: None)
    assert st == "rbf_cancelled_terminal" and d[0] == "requeue" and sent == 1, f"Branch 6 failed: {st}, {d}, sent={sent}"

    # (7) estimate_gas() reverts with TRANSIENT_REVERT_ERRORS (EnforcedPause) -> cancel + requeue
    def est_paused(params):
        raise Exception("execution reverted: custom error EnforcedPause()")
    st, d, sent = run_reconcile(MockRegistry(est_fn=est_paused))
    assert st == "rbf_cancelled_terminal" and d[0] == "requeue" and sent == 1, f"Branch 7 failed: {st}, {d}, sent={sent}"

    # (8a) Fresh gas cap exceeded -> cancel + requeue
    st, d, sent = run_reconcile(MockRegistry(est_fn=lambda p: 5_000_000), max_gas_limit=500_000)
    assert st == "rbf_cancelled_terminal" and d[0] == "requeue" and sent == 1, f"Branch 8a failed: {st}, {d}, sent={sent}"

    # (8b) Downgrade 4096->2048 under tight gas cap (prev inFlightGasLimit=1_500_000, fresh_est=180_000, cap=500_000) -> succeeds RBF!
    st, d, sent = run_reconcile(MockRegistry(est_fn=lambda p: 180_000), max_gas_limit=500_000)
    assert st == "mined_ok" and sent == 1, f"Branch 8b (downgrade gas cap) failed: {st}, {d}, sent={sent}"

    # (9) _send_same_nonce_cancel guard when max_gas_limit < 21_000 -> waiting_gas_cap (0 broadcast)
    st, d, sent = run_reconcile(MockRegistry(), seed_keys={}, max_gas_limit=10_000)
    assert st == "waiting_gas_cap" and sent == 0, f"Branch 9 (max_gas_limit < 21000) failed: {st}, {d}, sent={sent}"

    # (10) Transient network ConnectionError in build_tx_fn -> stays in 'waiting' (NEVER spurious cancel!)
    def net_err():
        raise ConnectionError("RPC 502 temporary gateway hiccup")
    st, d, sent = run_reconcile(MockRegistry(), build_override=net_err)
    assert st == "waiting" and sent == 0, f"Branch 10 (transient RPC error) failed: {st}, {d}, sent={sent}"

# Verify Stage-0 defers higher-nonce inFlight tasks once a lower nonce remains unresolved
main_src = inspect.getsource(cd.main)
assert "inflight_deferred_by_lower_nonce" in main_src, "Stage 0 missing higher-nonce deferral guard"

print("C02_U04_U05_GATE21_ALL_PASS")
`;
    const out = execFileSync(resolvePythonBin(), ["-c", pyScript], { encoding: "utf8" });
    expect(out).to.include("C02_U04_U05_GATE21_ALL_PASS");
  });

  // =========================================================================
  // R18-09d [Round 1/6 — C-03 Fail-Closed IPFS on 31337, C-04a/b Truthfulness, U-01 Formats, P2-04/P2-10/P3-01 & C-05..U-07]
  // =========================================================================
  it("R18-09d [C-03..U-07 / DiD]: Enforces fail-closed IPFS on 31337, live IPFS precedence & zero fabricated defaults, binary format detection, keyHex opt-out, key_vault IDB guard, and demo/CI/infra hygiene", async function () {
    // 1. C-03: retrieveFromIpfs on 31337 NEVER dials public gateways (pinata.cloud, dweb.link, ipfs.io, w3s.link)
    const origFetch = globalThis.fetch;
    const fetchedUrls = [];
    const prevChain = process.env.VITE_CHAIN_ID;
    const prevGw = process.env.VITE_KUBO_GATEWAY;
    const prevRpc = process.env.VITE_KUBO_RPC;
    try {
      process.env.VITE_CHAIN_ID = "31337";
      process.env.VITE_KUBO_GATEWAY = "";
      process.env.VITE_KUBO_RPC = "http://127.0.0.1:59998";
      setKuboRpcEndpoint("");
      setKuboGatewayEndpoint("");
      clearLocalIpfsCache();
      clearKuboLocalRefsCache();

      globalThis.fetch = async (url) => {
        fetchedUrls.push(String(url));
        throw new Error("ECONNREFUSED");
      };

      for (const opts of [
        { privatePayload: true },
        { fastCatalog: true },
        { fastCatalog: true, allowPublicGatewayFallback: "false" },
      ]) {
        let caughtErr = null;
        try {
          await retrieveFromIpfs(CID_A, undefined, opts);
        } catch (err) {
          caughtErr = err;
        }
        expect(caughtErr, `Expected fail-closed throw for ${JSON.stringify(opts)}`).to.not.equal(null);
        expect(caughtErr.privateGatewayFailClosed).to.equal(true);
      }

      const publicLeaks = fetchedUrls.filter((u) =>
        /gateway\.pinata\.cloud|dweb\.link|ipfs\.io|w3s\.link/i.test(u)
      );
      expect(publicLeaks, `Public gateway leak detected on 31337: ${publicLeaks.join(", ")}`).to.deep.equal([]);

      // Invalid explicit VITE_CHAIN_ID must fail closed (never fall through to baked 31337)
      const { isNonLocalConfiguredChain } = await import("../ipfs/kubo_client.js");
      process.env.VITE_CHAIN_ID = "not-a-chain-id";
      expect(isNonLocalConfiguredChain()).to.equal(true);
      process.env.VITE_CHAIN_ID = "0";
      expect(isNonLocalConfiguredChain()).to.equal(true);
    } finally {
      globalThis.fetch = origFetch;
      if (prevChain === undefined) delete process.env.VITE_CHAIN_ID;
      else process.env.VITE_CHAIN_ID = prevChain;
      if (prevGw === undefined) delete process.env.VITE_KUBO_GATEWAY;
      else process.env.VITE_KUBO_GATEWAY = prevGw;
      if (prevRpc === undefined) delete process.env.VITE_KUBO_RPC;
      else process.env.VITE_KUBO_RPC = prevRpc;
      clearKuboLocalRefsCache();
    }

    // 2. C-04a & C-04b: Live ipfsMeta overrides seedMatch/preset; null/malformed injects ZERO fabricated biological defaults
    const livePheno = buildPhenopacket({
      subjectId: "SEED_COHORT_01",
      disease: "Live IPFS Disease Label",
      clinicalSignificance: "Pharmacogenomics",
      consequence: "stop_gained",
      platform: "PacBio HiFi",
      zygosity: "1/1 (Homozygous Alt)",
      bloodGroup: "B-",
      ancestry: "East Asian (HANCESTRO:0009)",
      fileFormat: "BAM (Binary)",
      rawCid: CID_A,
      rawDataHash: "0x" + "11".repeat(32),
      chromosome: "chr7",
      rsId: "rs713598",
      pos: 141972804,
      genomeAssembly: "GRCh38",
      variants: [{ gene: "TAS2R38", chrom: "chr7", pos: 141972804, rsId: "rs713598", hgvs: "c.145G>C", zygosity: "homozygous" }],
    });
    expect(livePheno.files[0].fileAttributes.variantConsequence).to.equal("stop_gained");
    expect(livePheno.files[0].fileAttributes.sequencingPlatform).to.equal("PacBio HiFi");

    const parsedLive = extractSafePhenopacketFields({
      ipfsMeta: livePheno,
      raw: { rawCiphertextCid: CID_A, summaryCiphertextCid: CID_B },
      seedMatch: {
        geneSymbol: "STALE_SEED",
        gene: "STALE_SEED_GENE",
        disease: "STALE_SEED_DISEASE",
        consequence: "synonymous_variant",
        platform: "OldPlatform",
        bloodGroup: "O+",
        format: "VCF v4.2",
      },
      preset: { gene: "STALE_PRESET_GENE", format: "VCF v4.2", bloodGroup: "A+" },
      dId: 1,
    });
    expect(parsedLive.firstDiseaseLabel).to.equal("Live IPFS Disease Label");
    expect(parsedLive.cons).to.equal("stop_gained");
    expect(parsedLive.seqPlatform).to.equal("PacBio HiFi");
    expect(parsedLive.bloodGrp).to.equal("B-");
    expect(parsedLive.dataFormat).to.equal("BAM (Binary)");

    const parsedEmpty = extractSafePhenopacketFields({ ipfsMeta: null, raw: {}, seedMatch: null, preset: null, dId: 99 });
    for (const forbidden of ["missense_variant", "GRCh38", "Illumina NovaSeq", "0/1 Heterozygous", "Physiological Traits", "1000 Genomes"]) {
      expect(JSON.stringify(parsedEmpty)).to.not.include(forbidden);
    }

    // 2b. Partial live IPFS Phenopacket MUST NOT backfill omitted biological fields from static seedMatch/preset
    const parsedPartialLive = extractSafePhenopacketFields({
      ipfsMeta: { id: "pheno-partial", files: [{ uri: `ipfs://${CID_A}` }] },
      raw: { rawCiphertextCid: CID_A },
      seedMatch: {
        geneSymbol: "STALE_SEED",
        chromosome: "chr12",
        rsId: "rs671",
        consequence: "missense_variant",
        assembly: "GRCh38",
        platform: "Illumina NovaSeq",
        bloodGroup: "O+",
        format: "VCF v4.2",
        zygosity: "0/1 Heterozygous",
      },
      preset: { geneSymbol: "STALE_PRESET", format: "VCF v4.2", bloodGroup: "A+", zygosity: "1/1 Homozygous Alt" },
      dId: 1,
    });
    expect(parsedPartialLive.cons).to.equal("UNSPECIFIED");
    expect(parsedPartialLive.refAssembly).to.equal("UNSPECIFIED");
    expect(parsedPartialLive.seqPlatform).to.equal("UNSPECIFIED");
    expect(parsedPartialLive.zyg).to.equal("UNSPECIFIED");
    expect(parsedPartialLive.dataFormat).to.equal("UNSPECIFIED");
    expect(parsedPartialLive.bloodGrp).to.equal("N/A");
    expect(parsedPartialLive.chrom).to.equal("UNSPECIFIED");
    expect(parsedPartialLive.cleanRsId).to.equal("N/A");

    // 3. U-01 & P2-03: Binary/compressed genomic format detection + strict ANON_<32hex> col-10 guard
    expect(parseVcfMetadata("binary-bam", "cohort.bam").detectedFormat).to.equal("BAM (Binary)");
    expect(parseVcfMetadata("binary-bcf", "cohort.bcf").detectedFormat).to.equal("BCF (Binary)");
    expect(parseVcfMetadata("crypt4gh", "vault.c4gh").detectedFormat).to.equal("Crypt4GH");
    expect(parseVcfMetadata("gzipped", "calls.vcf.gz").detectedFormat).to.equal("VCF.GZ (BGZF)");
    expect(parseVcfMetadata("gzipped-gvcf", "calls.gvcf.gz").detectedFormat).to.equal("VCF.GZ (BGZF)");
    expect(parseVcfMetadata("gzipped", "reads.fastq.gz").detectedFormat).to.equal("FASTQ (Reads)");
    expect(parseVcfMetadata("##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\n", "calls.g.vcf").detectedFormat).to.equal("gVCF");

    const vcfUnsafeAnon =
      "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT\tANON_JOHN_DOE\n" +
      "chr12\t111803962\trs999999\tG\tA\t99\tPASS\t.\tGT\t0/1\n";
    expect(parseVcfMetadata(vcfUnsafeAnon, "test.vcf").detectedSubject).to.equal("SAMPLE_LOCAL_01");
    const validAnon = "ANON_" + "a1b2c3d4".repeat(4);
    const vcfValidAnon =
      `##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT\t${validAnon}\n` +
      "chr12\t111803962\trs999999\tG\tA\t99\tPASS\t.\tGT\t0/1\n";
    expect(parseVcfMetadata(vcfValidAnon, "test.vcf").detectedSubject).to.equal(validAnon);

    // 4. P2-04: includeKeyHex: false avoids hex materialization while returning activeKey
    const encNoHex = await encryptGenomicData("GENOMIC_PAYLOAD_P204", null, { includeKeyHex: false });
    expect(encNoHex.keyHex).to.equal("");
    expect(encNoHex.activeKey).to.not.equal(undefined);
    const encChunkNoHex = await encryptGenomicDataChunked(new TextEncoder().encode("CHUNKED_P204"), { includeKeyHex: false });
    expect(encChunkNoHex.keyHex).to.equal("");
    expect(encChunkNoHex.activeKey).to.not.equal(undefined);

    // 5. U-06: Non-tautological presetCatalog 13/13 format + bloodGroup parity against seedMetadata.json.seeds
    const { PRESET_CATALOG } = await import("../frontend/src/services/vcf/presetCatalog.js");
    const PRESET_KEY_BY_DATA_ID = {
      1: "KHV_1000G", 2: "ACTN3_PERFORMANCE", 3: "ALDH2_METABOLISM", 4: "LCT_LACTASE",
      5: "CYP1A2_CAFFEINE", 6: "ABCC11_EARWAX", 7: "NA12878_GIAB", 8: "HERC2_PIGMENTATION",
      9: "TAS2R38_TASTE", 10: "EDAR_MORPHOLOGY", 11: "WGS_FASTQ_READS",
      12: "CHRM_MITOCHONDRIAL", 13: "SAMTOOLS_REF_PANEL",
    };
    const seedMeta = JSON.parse(fs.readFileSync(path.resolve("frontend/src/contracts/seedMetadata.json"), "utf8"));
    expect(Array.isArray(seedMeta.seeds)).to.equal(true);
    expect(seedMeta.seeds.length).to.equal(13);
    expect(Object.keys(PRESET_CATALOG).length).to.equal(13);
    let checkedSeeds = 0;
    const forbiddenSeedTraits = ["gene", "geneSymbol", "rsId", "chromosome", "pos", "zygosity", "bloodGroup", "ancestry", "disease"];
    for (const seedRec of seedMeta.seeds) {
      const presetKey = PRESET_KEY_BY_DATA_ID[Number(seedRec.dataId)];
      expect(presetKey, `Missing preset mapping for dataId=${seedRec.dataId}`).to.be.a("string");
      const preset = PRESET_CATALOG[presetKey];
      expect(preset.format, `Missing format on preset #${seedRec.dataId}`).to.equal(seedRec.format);
      expect(validatePhenopacketSchema(seedRec.phenopacket).valid, `Invalid public Phenopacket on seed #${seedRec.dataId}`).to.equal(true);
      expect(extractEncryptedPhenopacketHex(seedRec.phenopacket), `Missing PRIV-01 encrypted envelope on seed #${seedRec.dataId}`).to.match(/^[0-9a-f]{64,}$/i);
      for (const fk of forbiddenSeedTraits) {
        expect(seedRec, `PRIV-01 leak on seed #${seedRec.dataId}: ${fk}`).to.not.have.property(fk);
      }
      checkedSeeds += 1;
    }
    expect(checkedSeeds).to.equal(13);

    // 6. C-04b, C-05, C-06, C-07, U-03, U-05, U-07 & P2-01/P2-10/P3-01 source hygiene assertions
    const dsSvcSrc = fs.readFileSync(path.resolve("frontend/src/services/datasetService.js"), "utf8");
    expect(dsSvcSrc).to.not.include('clinicalSignificance = "Physiological Traits"');
    expect(dsSvcSrc).to.not.include('zygosity = "0/1 Heterozygous"');
    const studioSrc = fs.readFileSync(path.resolve("frontend/src/features/donor/DragDropMintingStudio.jsx"), "utf8");
    expect(studioSrc).to.include('<option value="UNSPECIFIED">{t("sigUnspecified")}</option>');
    const kvSrc = fs.readFileSync(path.resolve("crypto/storage/key_vault.js"), "utf8");
    expect(kvSrc).to.include("IDB_UNAVAILABLE");

    const pkgJson = JSON.parse(fs.readFileSync(path.resolve("package.json"), "utf8"));
    expect(pkgJson.scripts["demo:web3"]).to.not.include("--offline");
    expect(pkgJson.scripts["demo:web3:offline"]).to.include("--offline-demo");
    expect(pkgJson.scripts["deploy:localhost:offline"]).to.include("ALLOW_OFFLINE_IPFS");

    const deploySrc = fs.readFileSync(path.resolve("scripts/deploy/deploy.js"), "utf8");
    expect(deploySrc).to.include("loadRequiredGenomicFile");
    expect(deploySrc).to.include("consequence: c.consequence");
    expect(deploySrc).to.include("platform: c.platform");

    const liveE2eSrc = fs.readFileSync(path.resolve("scripts/demo/live_execution_e2e.mjs"), "utf8");
    expect(liveE2eSrc).to.not.include("GENOCHAIN_LIVE_SUMMARY_PDF_SHA256");
    expect(liveE2eSrc).to.include("registerGenomicDataBundle");
    expect(liveE2eSrc).to.include("pinFileToKubo");

    const web3CtxSrc = fs.readFileSync(path.resolve("frontend/src/context/Web3Context.jsx"), "utf8");
    expect(web3CtxSrc).to.include("HAS_VALID_CHAIN_CONFIG");
    expect(web3CtxSrc).to.include("clearBlindTagSessionStorage");
    expect(web3CtxSrc).to.include("clearKuboLocalRefsCache");
    expect(web3CtxSrc).to.include("isLoopbackEndpointUrl");
    expect(web3CtxSrc).to.not.include('setIpfsHealthStatus(pinataJwt ? "online" : "unconfigured")');
    expect(fs.existsSync(path.resolve("frontend/src/components/modals/DevSignerConfirmModal.jsx"))).to.equal(true);

    const ipfsModalSrc = fs.readFileSync(path.resolve("frontend/src/components/modals/IpfsSettingsModal.jsx"), "utf8");
    expect(ipfsModalSrc).to.include("const handleClose");
    const decryptHookSrc = fs.readFileSync(path.resolve("frontend/src/hooks/useDatasetDecryption.js"), "utf8");
    expect(decryptHookSrc).to.include("let committed = false;");

    for (const wf of [".github/workflows/ci.yml", ".github/workflows/security_ci.yml"]) {
      const wfSrc = fs.readFileSync(path.resolve(wf), "utf8");
      expect(wfSrc, `${wf} still uses floating @v4/@v5`).to.not.match(/uses:\s+actions\/(checkout|setup-node|setup-python)@v[0-9]+(\s|$)/);
    }
    const envExample = fs.readFileSync(path.resolve("deploy/.env.production.example"), "utf8");
    expect(envExample).to.include("GATEWAY_AUTH_GET_IP_RATE_PER_MIN=300");
    expect(envExample).to.not.match(/^DISPATCHER_PRIVATE_KEY=/m);
    expect(envExample).to.not.match(/^AWS_SECRET_ACCESS_KEY=/m);
    expect(fs.existsSync(path.resolve("FULL_REPO_SECURITY_AND_LOGIC_AUDIT.md"))).to.equal(false);
    expect(fs.existsSync(path.resolve("docs/FULL_REPO_SECURITY_AND_LOGIC_AUDIT.md"))).to.equal(true);

    for (const pyDs of [
      "scripts/datasets/download_real_sample.py",
      "scripts/datasets/discover_genomic_samples.py",
      "scripts/datasets/discover_phenopackets.py",
    ]) {
      const dsSrc = fs.readFileSync(path.resolve(pyDs), "utf8");
      expect(dsSrc, `${pyDs} uses unverified SSL context`).to.not.include("_create_unverified_context");
      expect(dsSrc, `${pyDs} missing ssl.create_default_context`).to.include("ssl.create_default_context()");
    }
  });

  // =========================================================================
  // R2-01 [R1-C1]: Dispatcher UnsupportedAlgorithm SPKI PEM HoL Cancel & Auto-Unquarantine
  // =========================================================================
  it("R2-01 [R1-C1]: Dispatcher normalizes secp160r1 & SM2 UnsupportedAlgorithm SPKI PEMs to ValueError, emits 21k-gas cancel tx, quarantines H2, and auto-unquarantines on valid RSA-2048 H3", async function () {
    this.timeout(45000);
    const pyR2C1 = `
import base64
import json
import os
import sys
import tempfile
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from web3 import Web3

sys.path.insert(0, os.path.abspath("scripts/demo"))
import capsule_dispatcher as disp

WORKER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
OWNER_ADDR = "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
BUYER = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
TX1 = Web3.to_hex(bytes.fromhex("a1" * 32))
SEED_AES_HEX = "22" * 32

def make_ec_spki_pem(curve_oid_der: bytes, pub_bitstring_len: int) -> str:
    ec_oid = bytes.fromhex("06072a8648ce3d0201")
    alg_inner = ec_oid + curve_oid_der
    alg_seq = bytes([0x30, len(alg_inner)]) + alg_inner
    pub_bytes = bytes([0x00, 0x04]) + bytes([0x11] * (pub_bitstring_len - 1))
    bit_str = bytes([0x03, len(pub_bytes)]) + pub_bytes
    spki_inner = alg_seq + bit_str
    spki = bytes([0x30, len(spki_inner)]) + spki_inner
    return "-----BEGIN PUBLIC KEY-----\\n" + base64.b64encode(spki).decode("ascii") + "\\n-----END PUBLIC KEY-----"

pem_secp160r1 = make_ec_spki_pem(bytes.fromhex("06052b81040008"), 41)
pem_sm2 = make_ec_spki_pem(bytes.fromhex("06082a811ccf5501822d"), 65)

# Non-tautological proof: raw cryptography.load_pem_public_key raises UnsupportedAlgorithm for BOTH curves
for label, pem in [("secp160r1", pem_secp160r1), ("SM2", pem_sm2)]:
    try:
        serialization.load_pem_public_key(pem.encode("utf-8"))
        raise AssertionError(f"{label} unexpectedly loaded by cryptography!")
    except UnsupportedAlgorithm:
        pass
    try:
        disp.import_jwk_rsa_pubkey(pem)
        raise AssertionError(f"{label} was NOT rejected by import_jwk_rsa_pubkey!")
    except ValueError:
        pass

# Generate genuine RSA-2048 SPKI PEM for H3 recovery
rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
pem_rsa2048 = rsa_priv.public_key().public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo,
).decode("utf-8")

class _CallObj:
    def __init__(self, val):
        self._val = val
    def call(self, *args, **kwargs):
        return self._val

class _FakeTxFn:
    def __init__(self, capsule_json):
        self.capsule_json = capsule_json
    def estimate_gas(self, params):
        return 600_000
    def build_transaction(self, params):
        return dict(params)

class _FakeRegFuncs:
    def __init__(self, pubkey_ref):
        self._pk_ref = pubkey_ref
    def getGenomicData(self, data_id):
        # tuple layout: index 2 = currentOwner, index 9 = status (0 = Active)
        return _CallObj((data_id, data_id, OWNER_ADDR, "raw", "sum", "meta", b"\\x00"*32, 100, 86400, 0, 0, 1))
    def researcherPublicKeys(self, buyer):
        return _CallObj(self._pk_ref[0])
    def storeTransformedCapsule(self, data_id, buyer, cap_json):
        return _FakeTxFn(cap_json)

class _FakeReg:
    def __init__(self, pubkey_ref):
        self.functions = _FakeRegFuncs(pubkey_ref)

class _FakeEth:
    def __init__(self):
        self.chain_id = 31337
        self.sent_txs = []
        self.max_priority_fee = 2_000_000_000
    def get_transaction_receipt(self, tx_hash):
        raise Exception("Transaction not found")
    def get_transaction_count(self, addr, block="latest"):
        return 7
    def get_block(self, blk):
        return {"baseFeePerGas": 1_000_000_000}
    def send_transaction(self, tx):
        self.sent_txs.append(dict(tx))
        return bytes.fromhex("cc" * 32)
    def wait_for_transaction_receipt(self, tx_hash, timeout=120):
        return {"status": 1, "transactionHash": tx_hash}

class _FakeW3:
    def __init__(self):
        self.eth = _FakeEth()
    @staticmethod
    def to_wei(val, unit):
        return Web3.to_wei(val, unit)

with tempfile.TemporaryDirectory() as tmpd:
    cp_file = os.path.join(tmpd, "cp.json")
    for label, bad_pem in [("secp160r1", pem_secp160r1), ("SM2", pem_sm2)]:
        pk_ref = [bad_pem]
        reg = _FakeReg(pk_ref)
        w3 = _FakeW3()
        h1 = disp.compute_pubkey_hash("old-valid-key")
        h2 = disp.compute_pubkey_hash(bad_pem)
        order_key = f"1:{BUYER.lower()}"
        cp = {
            "chainId": 31337,
            "registryAddress": "0x" + "11" * 20,
            "genesisHash": "",
            "lastBlock": 10,
            "pendingOrders": {
                order_key: {
                    "dataId": 1,
                    "buyer": BUYER,
                    "isEscrow": False,
                    "inFlightTxHash": TX1,
                    "inFlightNonce": 7,
                    "inFlightGasLimit": 1_500_000,
                    "inFlightMaxFeePerGas": 10_000_000_000,
                    "inFlightMaxPriorityFeePerGas": 2_000_000_000,
                    "inFlightPubkeyHash": h1,
                    "rbfAttempts": 0,
                }
            },
            "dispatchedKeys": {},
            "quarantined": {},
            "rotationHistory": {},
        }
        status, payload = disp.reconcile_inflight_tx(
            w3=w3,
            worker_account=WORKER,
            private_key=None,
            order_key=order_key,
            data_id=1,
            buyer=BUYER,
            checkpoint=cp,
            checkpoint_file=cp_file,
            saved_block=10,
            max_gas_limit=3_000_000,
            max_fee_wei=100_000_000_000,
            receipt_timeout=5.0,
            error_selector_map={},
            max_rotations_per_hour=20,
            build_tx_fn=lambda: disp.build_rbf_tx_for_order(
                registry=reg,
                registry_abi=[],
                seed_keys={1: SEED_AES_HEX},
                seed_summary_keys={},
                error_selector_map={},
                data_id=1,
                buyer=BUYER,
                saved_inflight_pubkey_hash=h1,
            ),
            base_fee_override=1_000_000_000,
            chain_id=31337,
        )
        assert status == "rbf_cancelled_terminal", f"{label}: expected rbf_cancelled_terminal, got {status} ({payload})"
        c_action, c_reason, c_pk_hash = payload
        assert c_action == "quarantine", f"{label}: expected quarantine action, got {c_action}"
        assert c_pk_hash == h2, f"{label}: expected quarantine hash H2={h2}, got {c_pk_hash}"
        assert len(w3.eth.sent_txs) == 1, f"{label}: expected exactly 1 cancel tx, got {len(w3.eth.sent_txs)}"
        ctx = w3.eth.sent_txs[0]
        assert ctx["to"] == WORKER and ctx["value"] == 0 and ctx["gas"] == 21_000 and ctx["nonce"] == 7, f"{label}: bad cancel tx {ctx}"
        assert "inFlightTxHash" not in cp["pendingOrders"][order_key], f"{label}: inFlightTxHash not cleared"

        # Buyer rotates on-chain to valid RSA-2048 H3 != H2 -> auto-unquarantine & valid capsule build!
        pk_ref[0] = pem_rsa2048
        h3 = disp.compute_pubkey_hash(pem_rsa2048)
        assert h3 != h2, f"{label}: H3 collided with H2"
        tx_fn_ok, built_h3 = disp.build_rbf_tx_for_order(
            registry=reg,
            registry_abi=[],
            seed_keys={1: SEED_AES_HEX},
            seed_summary_keys={},
            error_selector_map={},
            data_id=1,
            buyer=BUYER,
            saved_inflight_pubkey_hash=h2,
        )
        assert built_h3 == h3
        cap_obj = json.loads(tx_fn_ok.capsule_json)
        assert cap_obj["version"] == "GENO-ASYM-RSA-OAEP-v2" and len(cap_obj["keyCipher"]) == 512

print("R2_01_OK")
`;
    const out = execFileSync(resolvePythonBin(), ["-"], { input: pyR2C1, encoding: "utf8", timeout: 40000 });
    expect(out).to.include("R2_01_OK");
  });

  // =========================================================================
  // R2-02 [R1-C3 & R1-C4]: Dispatcher 4-Matrix Fee Escalation, Cap Guard, chainId & build_transaction Guard
  // =========================================================================
  it("R2-02 [R1-C3 & R1-C4]: Dispatcher escalates fees on underpriced & unmined already-known across regular RBF and 21k cancel, enforces max-fee cap, caches chainId & guards build_transaction", async function () {
    this.timeout(45000);
    const pyR2C34 = `
import json
import os
import sys
import tempfile
from web3 import Web3

sys.path.insert(0, os.path.abspath("scripts/demo"))
import capsule_dispatcher as disp

WORKER = "0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266"
BUYER = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
TX1 = Web3.to_hex(bytes.fromhex("b2" * 32))

class _FakeTxFn:
    def __init__(self, fail_build=False):
        self.fail_build = fail_build
        self.built_params = []
    def estimate_gas(self, params):
        return 600_000
    def build_transaction(self, params):
        self.built_params.append(dict(params))
        if self.fail_build:
            raise RuntimeError("transient rpc build_transaction failure")
        return dict(params)

class _RejectingEth:
    def __init__(self, err_msg, max_rejects=10):
        self._err_msg = err_msg
        self._max_rejects = max_rejects
        self.attempted_fees = []
        self.chain_id_reads = 0
        self.max_priority_fee = 1_000_000_000
    @property
    def chain_id(self):
        self.chain_id_reads += 1
        return 31337
    def get_transaction_receipt(self, tx_hash):
        raise Exception("Transaction not found")
    def get_transaction_count(self, addr, block="latest"):
        return 9
    def get_block(self, blk):
        return {"baseFeePerGas": 1_000_000_000}
    def send_transaction(self, tx):
        self.attempted_fees.append((int(tx["maxFeePerGas"]), int(tx["maxPriorityFeePerGas"]), int(tx["gas"]), tx.get("chainId")))
        if len(self.attempted_fees) <= self._max_rejects:
            raise ValueError(self._err_msg)
        return bytes.fromhex("dd" * 32)
    def wait_for_transaction_receipt(self, tx_hash, timeout=120):
        return {"status": 1, "transactionHash": tx_hash}

class _FakeW3:
    def __init__(self, eth):
        self.eth = eth
    @staticmethod
    def to_wei(val, unit):
        return Web3.to_wei(val, unit)

with tempfile.TemporaryDirectory() as tmpd:
    # Test ALL 4 matrices: {regular_rbf, cancel_21k} x {"replacement transaction underpriced", "already known"}
    for mode in ("regular_rbf", "cancel_21k"):
        for err_msg in ("replacement transaction underpriced", "already known"):
            cp_file = os.path.join(tmpd, f"cp_{mode}_{err_msg.replace(' ', '_')}.json")
            eth = _RejectingEth(err_msg, max_rejects=2)
            w3 = _FakeW3(eth)
            order_key = f"1:{BUYER.lower()}"
            cp = {
                "chainId": 31337,
                "registryAddress": "0x" + "11" * 20,
                "genesisHash": "",
                "lastBlock": 10,
                "pendingOrders": {
                    order_key: {
                        "dataId": 1,
                        "buyer": BUYER,
                        "isEscrow": False,
                        "inFlightTxHash": TX1,
                        "inFlightNonce": 9,
                        "inFlightGasLimit": 1_500_000,
                        "inFlightMaxFeePerGas": 20_000_000_000,
                        "inFlightMaxPriorityFeePerGas": 2_000_000_000,
                        "inFlightPubkeyHash": "0x" + "aa" * 32,
                        "rbfAttempts": 0,
                    }
                },
                "dispatchedKeys": {},
                "quarantined": {},
                "rotationHistory": {},
            }
            if mode == "cancel_21k":
                cp["pendingOrders"][order_key]["inFlightCancelAction"] = "requeue"
                cp["pendingOrders"][order_key]["inFlightCancelReason"] = "test_cancel"

            tx_fn = _FakeTxFn()
            for cyc in (1, 2):
                st, _ = disp.reconcile_inflight_tx(
                    w3=w3,
                    worker_account=WORKER,
                    private_key=None,
                    order_key=order_key,
                    data_id=1,
                    buyer=BUYER,
                    checkpoint=cp,
                    checkpoint_file=cp_file,
                    saved_block=10,
                    max_gas_limit=3_000_000,
                    max_fee_wei=100_000_000_000,
                    receipt_timeout=5.0,
                    error_selector_map={},
                    max_rotations_per_hour=20,
                    build_tx_fn=lambda: tx_fn,
                    base_fee_override=1_000_000_000,
                    chain_id=31337,
                )
                assert st == "waiting", f"{mode}/{err_msg} cyc {cyc}: expected waiting, got {st}"
                assert cp["pendingOrders"][order_key]["rbfAttempts"] == cyc, f"{mode}/{err_msg}: rbfAttempts not incremented"
                # Checkpoint file must be persisted on disk with updated fee floor
                with open(cp_file, "r", encoding="utf-8") as cf:
                    disk_cp = json.load(cf)
                assert disk_cp["pendingOrders"][order_key]["inFlightMaxFeePerGas"] == eth.attempted_fees[-1][0]

            # Cycle 3 succeeds at strictly higher fee!
            st3, _ = disp.reconcile_inflight_tx(
                w3=w3,
                worker_account=WORKER,
                private_key=None,
                order_key=order_key,
                data_id=1,
                buyer=BUYER,
                checkpoint=cp,
                checkpoint_file=cp_file,
                saved_block=10,
                max_gas_limit=3_000_000,
                max_fee_wei=100_000_000_000,
                receipt_timeout=5.0,
                error_selector_map={},
                max_rotations_per_hour=20,
                build_tx_fn=lambda: tx_fn,
                base_fee_override=1_000_000_000,
                chain_id=31337,
            )
            expected_st3 = "rbf_cancelled_terminal" if mode == "cancel_21k" else "mined_ok"
            assert st3 == expected_st3, f"{mode}/{err_msg} cyc 3: expected {expected_st3}, got {st3}"
            assert len(eth.attempted_fees) == 3
            f0, f1, f2 = [x[0] for x in eth.attempted_fees]
            assert f0 < f1 < f2 <= 100_000_000_000, f"{mode}/{err_msg}: non-monotonic fees {eth.attempted_fees}"
            assert all(x[3] == 31337 for x in eth.attempted_fees), f"{mode}/{err_msg}: missing chainId"
            assert eth.chain_id_reads == 0, f"{mode}/{err_msg}: redundant w3.eth.chain_id RPC call made!"

    # Cap guard: NEVER exceed max_fee_wei even under repeated underpriced rejections
    cp_cap_file = os.path.join(tmpd, "cp_cap.json")
    eth_cap = _RejectingEth("replacement transaction underpriced", max_rejects=10)
    w3_cap = _FakeW3(eth_cap)
    ok_cap = f"2:{BUYER.lower()}"
    cp_cap = {
        "chainId": 31337,
        "registryAddress": "0x" + "11" * 20,
        "genesisHash": "",
        "lastBlock": 10,
        "pendingOrders": {
            ok_cap: {
                "dataId": 2,
                "buyer": BUYER,
                "isEscrow": False,
                "inFlightTxHash": TX1,
                "inFlightNonce": 9,
                "inFlightGasLimit": 1_500_000,
                "inFlightMaxFeePerGas": 20_000_000_000,
                "inFlightMaxPriorityFeePerGas": 2_000_000_000,
                "inFlightPubkeyHash": "0x" + "aa" * 32,
                "rbfAttempts": 0,
            }
        },
        "dispatchedKeys": {},
        "quarantined": {},
        "rotationHistory": {},
    }
    hit_cap = False
    for _ in range(10):
        st_c, _ = disp.reconcile_inflight_tx(
            w3=w3_cap,
            worker_account=WORKER,
            private_key=None,
            order_key=ok_cap,
            data_id=2,
            buyer=BUYER,
            checkpoint=cp_cap,
            checkpoint_file=cp_cap_file,
            saved_block=10,
            max_gas_limit=3_000_000,
            max_fee_wei=30_000_000_000,
            receipt_timeout=5.0,
            error_selector_map={},
            max_rotations_per_hour=20,
            build_tx_fn=lambda: _FakeTxFn(),
            base_fee_override=1_000_000_000,
            chain_id=31337,
        )
        if st_c == "waiting_fee_cap":
            hit_cap = True
            break
    assert hit_cap, "Cap guard failed to stop escalating at max_fee_wei=30 gwei!"
    assert all(x[0] <= 30_000_000_000 for x in eth_cap.attempted_fees), f"Exceeded max_fee_wei: {eth_cap.attempted_fees}"

    # R1-C4: Guarded tx_fn.build_transaction() transient RPC failure returns ('waiting', 'rbf_build_tx_error: ...')
    eth_b = _RejectingEth("never_sent", max_rejects=0)
    w3_b = _FakeW3(eth_b)
    cp_b = {
        "chainId": 31337,
        "registryAddress": "0x" + "11" * 20,
        "genesisHash": "",
        "lastBlock": 10,
        "pendingOrders": {
            ok_cap: {
                "dataId": 2,
                "buyer": BUYER,
                "isEscrow": False,
                "inFlightTxHash": TX1,
                "inFlightNonce": 9,
                "inFlightGasLimit": 1_500_000,
                "inFlightMaxFeePerGas": 10_000_000_000,
                "inFlightMaxPriorityFeePerGas": 2_000_000_000,
                "inFlightPubkeyHash": "0x" + "aa" * 32,
                "rbfAttempts": 0,
            }
        },
        "dispatchedKeys": {},
        "quarantined": {},
        "rotationHistory": {},
    }
    st_b, msg_b = disp.reconcile_inflight_tx(
        w3=w3_b,
        worker_account=WORKER,
        private_key=None,
        order_key=ok_cap,
        data_id=2,
        buyer=BUYER,
        checkpoint=cp_b,
        checkpoint_file=cp_cap_file,
        saved_block=10,
        max_gas_limit=3_000_000,
        max_fee_wei=100_000_000_000,
        receipt_timeout=5.0,
        error_selector_map={},
        max_rotations_per_hour=20,
        build_tx_fn=lambda: _FakeTxFn(fail_build=True),
        base_fee_override=1_000_000_000,
        chain_id=31337,
    )
    assert st_b == "waiting" and "rbf_build_tx_error" in str(msg_b), f"Expected rbf_build_tx_error, got {st_b} {msg_b}"

    # Second-order guard: "already known" + transient get_transaction_count RPC error MUST NOT escalate fees!
    class _RpcBlipAlreadyKnownEth(_RejectingEth):
        def __init__(self):
            super().__init__("already known", max_rejects=10)
            self.nonce_reads = 0
        def get_transaction_count(self, addr, block="latest"):
            self.nonce_reads += 1
            if self.nonce_reads == 1:
                return 9
            raise ConnectionError("transient post-send nonce rpc timeout")

    cp_blip_file = os.path.join(tmpd, "cp_blip.json")
    cp_blip = json.loads(json.dumps(cp_b))
    st_blip, msg_blip = disp.reconcile_inflight_tx(
        w3=_FakeW3(_RpcBlipAlreadyKnownEth()),
        worker_account=WORKER,
        private_key=None,
        order_key=ok_cap,
        data_id=2,
        buyer=BUYER,
        checkpoint=cp_blip,
        checkpoint_file=cp_blip_file,
        saved_block=10,
        max_gas_limit=3_000_000,
        max_fee_wei=100_000_000_000,
        receipt_timeout=5.0,
        error_selector_map={},
        max_rotations_per_hour=20,
        build_tx_fn=lambda: _FakeTxFn(),
        base_fee_override=1_000_000_000,
        chain_id=31337,
    )
    assert st_blip == "waiting" and "unverified" in str(msg_blip), f"Expected unverified waiting, got {(st_blip, msg_blip)}"
    assert cp_blip["pendingOrders"][ok_cap]["rbfAttempts"] == 0, "Falsely incremented rbfAttempts during RPC blip!"
    assert cp_blip["pendingOrders"][ok_cap]["inFlightMaxFeePerGas"] == 10_000_000_000, "Falsely escalated fee floor during RPC blip!"

    # Legacy gasPrice fee-floor escalation + cap guard
    class _LegacyRejectEth:
        chain_id = 31337
        gas_price = 10_000_000_000
        def __init__(self):
            self.attempted_gp = []
        def get_transaction_receipt(self, h): raise Exception("Transaction not found")
        def get_transaction_count(self, a, b="latest"): return 9
        def get_block(self, b): return {}
        def send_transaction(self, tx):
            self.attempted_gp.append(int(tx["gasPrice"]))
            if len(self.attempted_gp) <= 1:
                raise ValueError("replacement transaction underpriced")
            return bytes.fromhex("ee" * 32)
        def wait_for_transaction_receipt(self, h, timeout=120):
            return {"status": 1, "transactionHash": h}

    eth_leg = _LegacyRejectEth()
    cp_leg_file = os.path.join(tmpd, "cp_leg.json")
    cp_leg = {
        "chainId": 31337, "registryAddress": "0x" + "11" * 20, "genesisHash": "", "lastBlock": 10,
        "pendingOrders": {ok_cap: {
            "dataId": 2, "buyer": BUYER, "isEscrow": False, "inFlightTxHash": TX1,
            "inFlightNonce": 9, "inFlightGasLimit": 1_500_000, "inFlightGasPrice": 20_000_000_000,
            "inFlightPubkeyHash": "0x" + "aa" * 32, "rbfAttempts": 0,
        }},
        "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {},
    }
    st_l1, _ = disp.reconcile_inflight_tx(
        w3=_FakeW3(eth_leg), worker_account=WORKER, private_key=None, order_key=ok_cap,
        data_id=2, buyer=BUYER, checkpoint=cp_leg, checkpoint_file=cp_leg_file, saved_block=10,
        max_gas_limit=3_000_000, max_fee_wei=100_000_000_000, receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=20, build_tx_fn=lambda: _FakeTxFn(),
        base_fee_override=None, chain_id=31337,
    )
    assert st_l1 == "waiting" and cp_leg["pendingOrders"][ok_cap]["inFlightGasPrice"] == eth_leg.attempted_gp[0]
    st_l2, _ = disp.reconcile_inflight_tx(
        w3=_FakeW3(eth_leg), worker_account=WORKER, private_key=None, order_key=ok_cap,
        data_id=2, buyer=BUYER, checkpoint=cp_leg, checkpoint_file=cp_leg_file, saved_block=10,
        max_gas_limit=3_000_000, max_fee_wei=100_000_000_000, receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=20, build_tx_fn=lambda: _FakeTxFn(),
        base_fee_override=None, chain_id=31337,
    )
    assert st_l2 == "mined_ok" and eth_leg.attempted_gp[1] > eth_leg.attempted_gp[0]

print("R2_02_OK")
`;
    const out = execFileSync(resolvePythonBin(), ["-"], { input: pyR2C34, encoding: "utf8", timeout: 40000 });
    expect(out).to.include("R2_02_OK");
  });

  // =========================================================================
  // R2-03 [R1-L8]: Block-Window Preservation, Checkpoint Sanitization, Strict b64url & Strict v2 vaultKdf
  // =========================================================================
  it("R2-03 [R1-L8]: Dispatcher preserves Cycle-1 start_block across unresolved cycles, sanitizes corrupt numeric checkpoint fields, enforces strict RFC 4648 b64url_decode & fails closed on missing v2 vaultKdf", async function () {
    this.timeout(30000);
    const pyR2L8 = `
import json
import os
import sys
import tempfile
from web3 import Web3

sys.path.insert(0, os.path.abspath("scripts/demo"))
import capsule_dispatcher as disp

# 1. Block-window preservation across Cycle 2+ when saved_block == 0 && deployed_block == 0
s1, init1 = disp.compute_cycle_start_block(
    cycle_num=1, from_block=None, saved_block=0, deployed_block=0,
    latest_block=2100, block_window=2000, initial_start_block=None
)
assert s1 == 100 and init1 == 100, f"Cycle 1 expected 100, got {(s1, init1)}"

s2, init2 = disp.compute_cycle_start_block(
    cycle_num=2, from_block=None, saved_block=0, deployed_block=0,
    latest_block=5000, block_window=2000, initial_start_block=init1
)
assert s2 == 100 and init2 == 100, f"Cycle 2 skipped blocks! Expected 100, got {(s2, init2)}"

s3, init3 = disp.compute_cycle_start_block(
    cycle_num=3, from_block=None, saved_block=5000, deployed_block=0,
    latest_block=5050, block_window=2000, initial_start_block=init2
)
assert s3 == 4995 and init3 is None, f"Cycle 3 after save expected (4995, None), got {(s3, init3)}"

# 2. Checkpoint schema sanitization ('' / corrupt numeric fields never crash load/partition/reconcile)
with tempfile.TemporaryDirectory() as tmpd:
    cp_file = os.path.join(tmpd, "corrupt_cp.json")
    buyer = "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC"
    okey = f"1:{buyer.lower()}"
    raw_cp = {
        "chainId": 31337,
        "registryAddress": "0x" + "11" * 20,
        "genesisHash": "",
        "lastBlock": "",
        "initialStartBlock": 100,
        "updatedAt": "bad",
        "pendingOrders": {
            okey: {
                "dataId": 1,
                "buyer": buyer,
                "isEscrow": False,
                "inFlightTxHash": "0x" + "ee" * 32,
                "inFlightNonce": "",
                "inFlightGasLimit": "not-an-int",
                "inFlightMaxFeePerGas": "",
                "inFlightMaxPriorityFeePerGas": "nan",
                "rbfAttempts": "",
            }
        },
        "dispatchedKeys": {
            "9:0xbad": {"dataId": "not_int", "buyer": "0xNOT_AN_ADDR"},
            okey: {"dataId": 1, "buyer": buyer.lower(), "dispatchedAt": "bad_ts"},
        },
        "quarantined": {
            "8:0xbad": {"dataId": 8, "buyer": "0xNOT_AN_ADDR"},
        },
        "rotationHistory": {buyer.lower(): ["bad", "", 9999999999]},
    }
    with open(cp_file, "w", encoding="utf-8") as f:
        json.dump(raw_cp, f)
    loaded = disp.load_checkpoint(cp_file, chain_id=31337, registry_address="0x" + "11" * 20)
    assert loaded["lastBlock"] == 0 and loaded["initialStartBlock"] == 100
    assert "inFlightNonce" not in loaded["pendingOrders"][okey]
    assert "inFlightGasLimit" not in loaded["pendingOrders"][okey]
    assert "9:0xbad" not in loaded["dispatchedKeys"] and okey in loaded["dispatchedKeys"]
    assert "dispatchedAt" not in loaded["dispatchedKeys"][okey]
    assert "8:0xbad" not in loaded["quarantined"]
    # Corrupt addedAt in mark_pending_order must never raise ValueError
    mp_res = disp.mark_pending_order({"1:0xabc": {"addedAt": "corrupt"}}, "1:0xabc", 1, buyer, False, "test_corrupt_added_at")
    assert isinstance(mp_res["addedAt"], int) and mp_res["addedAt"] > 0
    disp.prune_rotation_history(loaded["rotationHistory"], now_ts=1_700_000_000)

    # Direct call with unsanitized '' inFlightNonce still must not crash partition or reconcile
    bad_pending = {okey: {"dataId": 1, "buyer": buyer, "inFlightTxHash": "0x" + "ee" * 32, "inFlightNonce": "", "inFlightGasLimit": ""}}
    inf_tasks, reg_tasks = disp.partition_inflight_tasks([{"orderKey": okey, "dataId": 1, "buyer": buyer}], bad_pending)
    assert len(inf_tasks) == 1 and len(reg_tasks) == 0

    class _EthMin:
        chain_id = 31337
        def get_transaction_receipt(self, h): raise Exception("Transaction not found")
        def get_transaction_count(self, a, b="latest"): return 0
    class _W3Min:
        eth = _EthMin()
    cp_live = {"chainId": 31337, "registryAddress": "", "genesisHash": "", "lastBlock": 0, "pendingOrders": bad_pending, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {}}
    st_bad, rsn_bad = disp.reconcile_inflight_tx(
        w3=_W3Min(), worker_account="0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266",
        private_key=None, order_key=okey, data_id=1, buyer=buyer,
        checkpoint=cp_live, checkpoint_file=cp_file, saved_block=0,
        max_gas_limit=3_000_000, max_fee_wei=100_000_000_000, receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=20, build_tx_fn=None, chain_id=31337,
    )
    assert st_bad == "cleared_reprocess" and rsn_bad == "missing_inflight_nonce", f"Got {(st_bad, rsn_bad)}"

# 3. Strict RFC 4648 b64url_decode
assert disp.b64url_decode("AQAB") == b"\\x01\\x00\\x01"
assert disp.b64url_decode("YWI") == b"ab"
assert disp.b64url_decode("YWI=") == b"ab"
for bad_b64 in ["", "AQ+B", "AQ/B", "AQ AB", "AQ!B", "AQAB\\n", "=", "==", "====", "a", "ab=", "abc==", "AQ==="]:
    try:
        disp.b64url_decode(bad_b64)
        raise AssertionError(f"b64url_decode accepted invalid input: {bad_b64!r}")
    except ValueError:
        pass

# 4. Strict v2 vaultKdf fail-closed when GENOCHAIN_SEED_VAULT_SECRET is set
prev_sec = os.environ.get("GENOCHAIN_SEED_VAULT_SECRET")
os.environ["GENOCHAIN_SEED_VAULT_SECRET"] = "test-v2-secret-value"
try:
    for bad_v2 in [
        {"vaultVersion": 2},
        {"vaultVersion": 2, "vaultKdf": None},
        {"vaultVersion": 2, "vaultKdf": {}},
        {"vaultVersion": 2, "vaultKdf": {"mode": ""}},
        {"vaultVersion": 2, "vaultKdf": {"mode": "keyfile"}},
        {"vaultVersion": 2, "vaultKdf": {"mode": "none"}},
        {"vaultVersion": 2, "vaultKdf": {"mode": "env-pbkdf2", "algorithm": "MD5", "saltHex": "11" * 16, "iterations": 600000}},
    ]:
        try:
            disp.load_dispatcher_vault_key(os.getcwd(), vault_data=bad_v2)
            raise AssertionError(f"v2 vault silently fell back to unsalted v1 SHA-256 for {bad_v2!r}")
        except ValueError:
            pass
    # Legacy v1 still supported
    v1_key = disp.load_dispatcher_vault_key(os.getcwd(), vault_data={"vaultVersion": 1})
    assert len(v1_key) == 32
finally:
    if prev_sec is None:
        os.environ.pop("GENOCHAIN_SEED_VAULT_SECRET", None)
    else:
        os.environ["GENOCHAIN_SEED_VAULT_SECRET"] = prev_sec

print("R2_03_OK")
`;
    const out = execFileSync(resolvePythonBin(), ["-"], { input: pyR2L8, encoding: "utf8", timeout: 30000 });
    expect(out).to.include("R2_03_OK");
  });

  // =========================================================================
  // R2-04 [R1-L1]: Gateway Delayed _post_allow_half_close_grace & 0ms Non-Blocking Concurrency-Cap 429
  // =========================================================================
  it("R2-04 [R1-L1]: Gateway rejects 40 concurrent stalled dummy-header POSTs on max_workers=8 with 0x503 and returns 0ms drain on L6574 concurrency-cap 429", async function () {
    this.timeout(45000);
    const pyR2L1 = `
import concurrent.futures
import hashlib
import os
import socket
import sys
import tempfile
import threading
import time
from eth_account import Account
from eth_account.messages import encode_defunct

sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

OWNER = Account.create()
CHAIN_ID = 31337
REG = "0x5FbDB2315678afecb367f032d93F642f64180aa3"

def sign_upload(acct, sha_hex, ts, nonce):
    msg = gw.build_siwe_upload_message(CHAIN_ID, REG, sha_hex, acct.address, ts, nonce)
    sig = Account.sign_message(encode_defunct(text=msg), acct.key).signature.hex()
    if not sig.startswith("0x"):
        sig = "0x" + sig
    return {
        "Content-Type": "application/octet-stream",
        "X-GenoChain-Address": acct.address,
        "X-GenoChain-Timestamp": str(ts),
        "X-GenoChain-Nonce": nonce,
        "X-GenoChain-Signature": sig,
        "X-GenoChain-Content-Sha256": sha_hex,
        "X-GenoChain-Filename": "payload.enc",
    }

class _FakeReg:
    def is_connected(self):
        return True
    def get_all_datasets(self):
        return []
    def get_genomic_data(self, data_id):
        raise KeyError("DataNotFound")
    def has_active_access(self, data_id, addr):
        return False
    def check_uploader_eligibility_with_status(self, addr, min_wei=0, min_geno=0):
        return (addr.lower() == OWNER.address.lower(), "eligible" if addr.lower() == OWNER.address.lower() else "denied", False)

class _FakeKubo:
    def health_check(self):
        return True
    def cat_cid(self, cid):
        return b"{}"
    def add_stream(self, stream, filename, content_length, cid_version=1, pin=True, only_hash=False):
        data = stream.read(content_length)
        return {"cid": "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG", "size": len(data)}
    def list_recursive_pins(self):
        return []
    def unpin_cid(self, cid):
        return True

with tempfile.TemporaryDirectory() as tmpd:
    now_ts = [1_700_000_000]
    srv = gw.create_gateway_server(
        host="127.0.0.1",
        port=0,
        chain_id=CHAIN_ID,
        registry_address=REG,
        registry_adapter=_FakeReg(),
        kubo_adapter=_FakeKubo(),
        state_db_path=os.path.join(tmpd, "gw_r2l1.sqlite"),
        spool_dir=os.path.join(tmpd, "spool"),
        now_fn=lambda: now_ts[0],
        max_workers=8,
        max_concurrent_uploads_per_wallet=1,
        max_concurrent_uploads_per_ip=4,
        max_concurrent_uploads_global=4,
        upload_idle_timeout_sec=2.0,
        upload_body_deadline_sec=4.0,
        bad_auth_rate_per_min=100,
    )
    port = srv.server_address[1]
    t_srv = threading.Thread(target=srv.serve_forever, daemon=True)
    t_srv.start()
    try:
        # (i) 40 concurrent stalled POSTs with dummy Timestamp: 1 + Signature: fake + CL: 100 (body never sent!)
        def _send_dummy_stalled(_idx):
            s = socket.create_connection(("127.0.0.1", port), timeout=5)
            try:
                req = (
                    "POST /api/v0/upload HTTP/1.1\\r\\n"
                    "Host: 127.0.0.1\\r\\n"
                    "X-GenoChain-Timestamp: 1\\r\\n"
                    "X-GenoChain-Signature: fake\\r\\n"
                    "Content-Length: 100\\r\\n\\r\\n"
                ).encode("ascii")
                s.sendall(req)
                resp = s.recv(1024)
                first_line = resp.split(b"\\r\\n", 1)[0].decode("ascii", errors="replace")
                parts = first_line.split(" ")
                return int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else 0
            finally:
                s.close()

        with concurrent.futures.ThreadPoolExecutor(max_workers=40) as pool:
            codes = list(pool.map(_send_dummy_stalled, range(40)))
        assert len(codes) == 40, f"Expected 40 responses, got {len(codes)}"
        assert 503 not in codes, f"Worker pool starved (503 seen) under dummy-header stalled POSTs: {codes}"
        assert all(c in (401, 429) for c in codes), f"Unexpected status codes: {codes}"

        # (ii) L6574 concurrency-cap 429 with stalled CL=100 body -> strict 0ms drain (no 3ms/500ms hold!)
        sha1 = hashlib.sha256(b"A" * 100).hexdigest()
        h1 = sign_upload(OWNER, sha1, now_ts[0], "r2l1holdernonce0001")
        holder = socket.create_connection(("127.0.0.1", port), timeout=5)
        try:
            holder.sendall((
                "POST /api/v0/upload HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 100\\r\\n"
                + "".join(f"{k}: {v}\\r\\n" for k, v in h1.items()) + "\\r\\n"
            ).encode("ascii") + b"A" * 10)
            time.sleep(0.08)

            cap_latencies_ms = []
            for idx_cap in range(3):
                sha2 = hashlib.sha256(f"B{idx_cap}".encode("ascii") * 50).hexdigest()
                h2 = sign_upload(OWNER, sha2, now_ts[0], f"r2l1cap429nonce000{idx_cap}")
                s2 = socket.create_connection(("127.0.0.1", port), timeout=5)
                try:
                    t0 = time.perf_counter()
                    s2.sendall((
                        "POST /api/v0/upload HTTP/1.1\\r\\nHost: 127.0.0.1\\r\\nContent-Length: 100\\r\\n"
                        + "".join(f"{k}: {v}\\r\\n" for k, v in h2.items()) + "\\r\\n"
                    ).encode("ascii"))
                    chunks = []
                    while True:
                        c = s2.recv(2048)
                        if not c:
                            break
                        chunks.append(c)
                    resp2 = b"".join(chunks)
                    elapsed_ms = (time.perf_counter() - t0) * 1000.0
                    assert b"429" in resp2 and b"Too many concurrent uploads" in resp2, f"Expected concurrency-cap 429, got {resp2[:250]}"
                    cap_latencies_ms.append(elapsed_ms)
                finally:
                    s2.close()
            assert min(cap_latencies_ms) < 15.0 and max(cap_latencies_ms) < 60.0, (
                f"Concurrency-cap 429 stalled (expected 0ms non-blocking drain, <15ms): {cap_latencies_ms}"
            )
        finally:
            holder.close()
    finally:
        srv.shutdown()
        srv.server_close()

print("R2_04_OK")
`;
    const out = execFileSync(resolvePythonBin(), ["-"], { input: pyR2L1, encoding: "utf8", timeout: 40000 });
    expect(out).to.include("R2_04_OK");
  });

  // =========================================================================
  // R2-05 [R1-L2]: On-Chain Canonical Multihash Distinctness in GenomicNFT.sol
  // =========================================================================
  it("R2-05 [R1-L2]: GenomicNFT blocks identical-multihash CIDv0 / CIDv1 dag-pb / CIDv1 raw aliasing on both registerGenomicData and registerGenomicDataBundle", async function () {
    const payload1 = new TextEncoder().encode("GENOCHAIN-R2-CANONICAL-MULTIHASH-PAYLOAD-1");
    const payload2 = new TextEncoder().encode("GENOCHAIN-R2-CANONICAL-MULTIHASH-PAYLOAD-2");
    const payload3 = new TextEncoder().encode("GENOCHAIN-R2-CANONICAL-MULTIHASH-PAYLOAD-3");

    // Same 32-byte SHA2-256 digest encoded as CIDv0 (Qm...), CIDv1 dag-pb (bafybei...), and CIDv1 raw (bafkrei...)
    const dig1 = ethers.getBytes(ethers.sha256(payload1));
    const cidV0_1 = base58Encode(Uint8Array.from([0x12, 0x20, ...dig1]));
    const cidV1DagPb_1 = `b${base32Encode(Uint8Array.from([0x01, 0x70, 0x12, 0x20, ...dig1]))}`;
    const cidV1Raw_1 = `b${base32Encode(Uint8Array.from([0x01, 0x55, 0x12, 0x20, ...dig1]))}`;

    const cidV1DagPb_2 = await computeIpfsCidV1(payload2, { codec: 0x70 });
    const cidV1Raw_3 = await computeIpfsCidV1(payload3, { codec: 0x55 });

    // Confirm all individual encodings pass validateCid and are distinct strings sharing 1 multihash
    expect(await nft.validateCid(cidV0_1)).to.equal(true);
    expect(await nft.validateCid(cidV1DagPb_1)).to.equal(true);
    expect(await nft.validateCid(cidV1Raw_1)).to.equal(true);
    expect(cidV0_1.startsWith("Qm")).to.equal(true);
    expect(cidV1DagPb_1.startsWith("bafybei")).to.equal(true);
    expect(cidV1Raw_1.startsWith("bafkrei")).to.equal(true);
    expect(cidV0_1).to.not.equal(cidV1DagPb_1);
    expect(cidV1DagPb_1).to.not.equal(cidV1Raw_1);

    const h1 = ethers.sha256(payload1);
    const h2 = ethers.sha256(payload2);
    const h3 = ethers.sha256(payload3);

    // (a) registerGenomicData: CIDv0 + identical-multihash CIDv1 dag-pb -> REVERT
    await expect(
      registry.connect(seller).registerGenomicData(
        h1, cidV0_1, cidV1DagPb_1, cidV1Raw_3, URI_A, PRICE, DURATION, 1000
      )
    ).to.be.revertedWithCustomError(nft, "InvalidDataHashOrCid");

    // (b) registerGenomicData: CIDv1 dag-pb + identical-multihash CIDv1 raw -> REVERT
    await expect(
      registry.connect(seller).registerGenomicData(
        h1, cidV1DagPb_1, cidV1DagPb_2, cidV1Raw_1, URI_A, PRICE, DURATION, 1000
      )
    ).to.be.revertedWithCustomError(nft, "InvalidDataHashOrCid");

    // (c) registerGenomicDataBundle: CIDv0 + identical-multihash CIDv1 dag-pb + CIDv1 raw -> REVERT
    await expect(
      registry.connect(seller).registerGenomicDataBundle(
        [h1, h2, h3], [cidV0_1, cidV1DagPb_1, cidV1Raw_1, URI_A], PRICE, DURATION, 1000, []
      )
    ).to.be.revertedWithCustomError(nft, "InvalidDataHashOrCid");

    // (d) registerGenomicDataBundle: 3 genuinely distinct multihashes (CIDv0 + CIDv1 dag-pb + CIDv1 raw) -> SUCCEEDS!
    await (await registry.connect(seller).registerGenomicDataBundle(
      [h1, h2, h3], [cidV0_1, cidV1DagPb_2, cidV1Raw_3, URI_A], PRICE, DURATION, 1000, []
    )).wait();
    const rec = await nft.getGenomicRecord(1);
    expect(rec.rawCiphertextCid).to.equal(cidV0_1);
    expect(rec.summaryCiphertextCid).to.equal(cidV1DagPb_2);
    expect(rec.metadataCid).to.equal(cidV1Raw_3);

    // (e) Boundary fuzzing on Base58 CIDv0 (min/max/below-min/above-max) + CIDv1 BLAKE2b-256 (62c) & SHA2-512 (110c)
    const cidV0Min = base58Encode(Uint8Array.from([0x12, 0x20, ...new Uint8Array(32).fill(0x00)]));
    const cidV0Max = base58Encode(Uint8Array.from([0x12, 0x20, ...new Uint8Array(32).fill(0xff)]));
    const cidV0BelowMin = base58Encode(Uint8Array.from([0x12, 0x1f, ...new Uint8Array(32).fill(0xff)]));
    const cidV0AboveMax = base58Encode(Uint8Array.from([0x12, 0x21, ...new Uint8Array(32).fill(0x00)]));
    expect(await nft.validateCid(cidV0Min)).to.equal(true);
    expect(await nft.validateCid(cidV0Max)).to.equal(true);
    expect(await nft.validateCid(cidV0BelowMin)).to.equal(false);
    expect(await nft.validateCid(cidV0AboveMax)).to.equal(false);

    const h4 = ethers.sha256(new TextEncoder().encode("GENOCHAIN-R2-BLAKE2B-UNIQUE-HASH-4"));
    const h5 = ethers.sha256(new TextEncoder().encode("GENOCHAIN-R2-SHA512-UNIQUE-HASH-5"));
    const h6 = ethers.sha256(new TextEncoder().encode("GENOCHAIN-R2-CROSS-ALG-UNIQUE-HASH-6"));

    // BLAKE2b-256 (len=62) cross-codec aliasing MUST REVERT; non-zero trailing bit MUST fail validateCid
    const b2DagPb = `b${base32Encode(Uint8Array.from([0x01, 0x70, 0xa0, 0xe4, 0x02, 0x20, ...dig1]))}`;
    const b2Raw = `b${base32Encode(Uint8Array.from([0x01, 0x55, 0xa0, 0xe4, 0x02, 0x20, ...dig1]))}`;
    expect(b2DagPb.length).to.equal(62);
    expect(await nft.validateCid(b2DagPb)).to.equal(true);
    expect(await nft.validateCid(b2Raw)).to.equal(true);
    const B32_ALPH = "abcdefghijklmnopqrstuvwxyz234567";
    const flipLowBitB32 = (cid) => {
      const last = cid[cid.length - 1];
      const idx = B32_ALPH.indexOf(last);
      return cid.slice(0, -1) + B32_ALPH[idx ^ 1];
    };
    expect(await nft.validateCid(flipLowBitB32(b2DagPb))).to.equal(false);
    await expect(
      registry.connect(seller).registerGenomicData(h4, b2DagPb, b2Raw, cidV1Raw_3, URI_A, PRICE, DURATION, 1000)
    ).to.be.revertedWithCustomError(nft, "InvalidDataHashOrCid");

    // SHA2-512 (len=110) cross-codec aliasing MUST REVERT; distinct low-32B half SUCCEEDS; non-zero trailing bit MUST fail
    const sha512A = Uint8Array.from([...dig1, ...new Uint8Array(32).fill(0xaa)]);
    const sha512B = Uint8Array.from([...dig1, ...new Uint8Array(32).fill(0xbb)]);
    const s512DagPbA = `b${base32Encode(Uint8Array.from([0x01, 0x70, 0x13, 0x40, ...sha512A]))}`;
    const s512RawA = `b${base32Encode(Uint8Array.from([0x01, 0x55, 0x13, 0x40, ...sha512A]))}`;
    const s512RawB = `b${base32Encode(Uint8Array.from([0x01, 0x55, 0x13, 0x40, ...sha512B]))}`;
    expect(s512DagPbA.length).to.equal(110);
    expect(await nft.validateCid(s512DagPbA)).to.equal(true);
    expect(await nft.validateCid(flipLowBitB32(s512DagPbA))).to.equal(false);
    await expect(
      registry.connect(seller).registerGenomicData(h5, s512DagPbA, s512RawA, cidV1Raw_3, URI_A, PRICE, DURATION, 1000)
    ).to.be.revertedWithCustomError(nft, "InvalidDataHashOrCid");

    // Cross-hash-algorithm namespace separation (SHA2-256 vs BLAKE2b-256 with identical 32B digest + SHA2-512) -> SUCCEEDS!
    await (await registry.connect(seller).registerGenomicData(
      h6, cidV0_1, b2DagPb, s512RawB, URI_A, PRICE, DURATION, 1000
    )).wait();
  });

  // =========================================================================
  // R2-06 [R1-C2, R1-L3, R1-L4, R1-L7, R1-L9]: 13/13 EN Localization, Partial Live Phenopacket, Web3/UI & Docker Digests
  // =========================================================================
  it("R2-06 [R1-C2/L3/L4/L7/L9]: All 13 seeded cohorts render English titleEn in EN mode, modified live Phenopacket overrides, partial live Phenopacket has 0 static backfill, and L3/L4/L7/L9 invariants hold", async function () {
    const { PRESET_CATALOG } = await import("../frontend/src/services/vcf/presetCatalog.js");
    const {
      formatConfiguredChainText,
      resolveIpfsRpcProbeUrls,
      selectActiveIpfsEndpoint,
    } = await import("../frontend/src/utils/asyncResilience.js");
    const {
      isNonLocalConfiguredChain,
      isLocalRawKuboGateway,
      isLocalRawKuboRpc,
    } = await import("../ipfs/kubo_client.js");
    const PRESET_KEY_BY_DATA_ID = {
      1: "KHV_1000G", 2: "ACTN3_PERFORMANCE", 3: "ALDH2_METABOLISM", 4: "LCT_LACTASE",
      5: "CYP1A2_CAFFEINE", 6: "ABCC11_EARWAX", 7: "NA12878_GIAB", 8: "HERC2_PIGMENTATION",
      9: "TAS2R38_TASTE", 10: "EDAR_MORPHOLOGY", 11: "WGS_FASTQ_READS",
      12: "CHRM_MITOCHONDRIAL", 13: "SAMTOOLS_REF_PANEL",
    };
    const seedMeta = JSON.parse(fs.readFileSync(path.resolve("frontend/src/contracts/seedMetadata.json"), "utf8"));
    const VIET_DIACRITICS_RE = /[àáảãạăằắẳẵặâầấẩẫậđèéẻẽẹêềếểễệìíỉĩịòóỏõọôồốổỗộơờớởỡợùúủũụưừứửữựỳýỷỹỵ]/i;

    // (i) ALL 13 seeded cohorts with unlocked live Phenopacket matching preset Vietnamese genomicTrait & HPO ID -> English titleEn/traitEn, Vietnamese titleVi!
    for (const seedRec of seedMeta.seeds) {
      const preset = PRESET_CATALOG[PRESET_KEY_BY_DATA_ID[Number(seedRec.dataId)]];
      const seedHpoId = "HP:0000005";
      const seedFixture = {
        ...seedRec,
        disease: preset.genomicTrait,
        hpoTerm: `${seedHpoId} (${preset.traitEn})`,
        phenotypeLabel: preset.traitEn,
        clinicalSignificance: preset.clinicalSignificance,
      };
      const liveSeedPheno = {
        id: `pheno-seed-${seedRec.dataId}`,
        diseases: [{ term: { id: "MONDO:0000001", label: seedFixture.disease } }],
        phenotypicFeatures: [{ type: { id: seedHpoId, label: preset.traitEn } }],
        metaData: {
          externalReferences: [{ id: "GENOCHAIN_CLINICAL_SIGNIFICANCE", description: seedFixture.clinicalSignificance }],
        },
        files: [{ uri: `ipfs://${seedRec.rawCid}` }],
      };
      const extracted = extractSafePhenopacketFields({
        ipfsMeta: liveSeedPheno,
        raw: { rawCiphertextCid: seedRec.rawCid, summaryCiphertextCid: seedRec.summaryCid },
        seedMatch: seedFixture,
        preset,
      });
      const disp = resolveCatalogDisplayFields({
        ipfsMeta: liveSeedPheno,
        extracted,
        fallbackSeed: seedFixture,
        fallbackPreset: preset,
        dId: seedRec.dataId,
      });
      expect(disp.titleEn, `Cohort #${seedRec.dataId} titleEn leaked Vietnamese: ${disp.titleEn}`).to.equal(preset.titleEn);
      expect(VIET_DIACRITICS_RE.test(disp.titleEn), `Cohort #${seedRec.dataId} titleEn has Vietnamese diacritics: ${disp.titleEn}`).to.equal(false);
      expect(VIET_DIACRITICS_RE.test(disp.traitEn), `Cohort #${seedRec.dataId} traitEn has Vietnamese diacritics: ${disp.traitEn}`).to.equal(false);
      expect(disp.titleVi, `Cohort #${seedRec.dataId} titleVi mismatch`).to.equal(preset.titleVi);
      expect(disp.categoryEn, `Cohort #${seedRec.dataId} categoryEn mismatch`).to.equal(preset.categoryEn);
    }

    // (ii) Genuinely modified live Phenopacket overrides titleEn/titleVi AND live category overrides categoryEn/categoryVi
    const preset1 = PRESET_CATALOG.KHV_1000G;
    const seed1 = {
      ...seedMeta.seeds[0],
      disease: preset1.genomicTrait,
      hpoTerm: "HP:0000005 (Population SNP Callset)",
      phenotypeLabel: "Population SNP Callset",
      clinicalSignificance: preset1.clinicalSignificance,
    };
    const editedLive = {
      id: "pheno-edited-live",
      diseases: [{ term: { id: "MONDO:0000001", label: "Custom Edited Live Cohort" } }],
      phenotypicFeatures: [{ type: { id: "HP:0000005", label: "Custom Edited Phenotype" } }],
      categoryEn: "Custom Live Category EN",
      categoryVi: "Danh Muc Live Tuy Chinh",
      metaData: { externalReferences: [{ id: "GENOCHAIN_CLINICAL_SIGNIFICANCE", description: "Pharmacogenomics" }] },
      files: [{ uri: `ipfs://${seed1.rawCid}` }],
    };
    const extEdited = extractSafePhenopacketFields({ ipfsMeta: editedLive, raw: { rawCiphertextCid: seed1.rawCid }, seedMatch: seed1, preset: preset1 });
    const dispEdited = resolveCatalogDisplayFields({ ipfsMeta: editedLive, extracted: extEdited, fallbackSeed: seed1, fallbackPreset: preset1, dId: 1 });
    expect(dispEdited.titleEn).to.equal("Custom Edited Live Cohort");
    expect(dispEdited.titleVi).to.equal("Custom Edited Live Cohort");
    expect(dispEdited.traitEn).to.equal("Custom Edited Phenotype");
    expect(dispEdited.categoryEn).to.equal("Custom Live Category EN");
    expect(dispEdited.categoryVi).to.equal("Danh Muc Live Tuy Chinh");

    // (ii-b) Live Phenopacket keeping seed disease but EDITING phenotypicFeatures -> live phenotype MUST win over preset.traitEn/Vi!
    const editedPhenoOnly = {
      id: "pheno-edited-trait-only",
      diseases: [{ term: { id: "MONDO:0000001", label: seed1.disease } }],
      phenotypicFeatures: [{ type: { id: "HP:0009999", label: "Custom Live Phenotype Trait" } }],
      files: [{ uri: `ipfs://${seed1.rawCid}` }],
    };
    const extEditedPheno = extractSafePhenopacketFields({ ipfsMeta: editedPhenoOnly, raw: { rawCiphertextCid: seed1.rawCid }, seedMatch: seed1, preset: preset1 });
    const dispEditedPheno = resolveCatalogDisplayFields({ ipfsMeta: editedPhenoOnly, extracted: extEditedPheno, fallbackSeed: seed1, fallbackPreset: preset1, dId: 1 });
    expect(dispEditedPheno.titleEn).to.equal(preset1.titleEn);
    expect(dispEditedPheno.traitEn).to.equal("Custom Live Phenotype Trait");
    expect(dispEditedPheno.traitVi).to.equal("Custom Live Phenotype Trait");

    // (ii-c) Partial live Phenopacket keeping seed disease while OMITTING phenotypicFeatures -> ZERO static preset.traitEn backfill!
    const noPhenoPartial = {
      id: "pheno-no-pheno",
      diseases: [{ term: { id: "MONDO:0000001", label: seed1.disease } }],
      files: [{ uri: `ipfs://${seed1.rawCid}` }],
    };
    const extNoPheno = extractSafePhenopacketFields({ ipfsMeta: noPhenoPartial, raw: { rawCiphertextCid: seed1.rawCid }, seedMatch: seed1, preset: preset1 });
    const dispNoPheno = resolveCatalogDisplayFields({ ipfsMeta: noPhenoPartial, extracted: extNoPheno, fallbackSeed: seed1, fallbackPreset: preset1, dId: 1 });
    expect(dispNoPheno.traitEn).to.equal(preset1.titleEn);
    expect(dispNoPheno.traitEn).to.not.equal(preset1.traitEn);

    // (iii) Partial live Phenopacket matching a seed has ZERO static backfill of omitted disease/titleEn/categoryEn
    const partialLive = { id: "pheno-partial", files: [{ uri: `ipfs://${seed1.rawCid}` }] };
    const extPartial = extractSafePhenopacketFields({ ipfsMeta: partialLive, raw: { rawCiphertextCid: seed1.rawCid }, seedMatch: seed1, preset: preset1 });
    const dispPartial = resolveCatalogDisplayFields({ ipfsMeta: partialLive, extracted: extPartial, fallbackSeed: seed1, fallbackPreset: preset1, dId: 1 });
    expect(dispPartial.disease).to.equal("Molecular Genomic Cohort #1");
    expect(dispPartial.titleEn).to.equal("Molecular Genomic Cohort #1");
    expect(dispPartial.titleVi).to.equal("Mẫu Hệ Gen Phân Tử #1");
    expect(dispPartial.traitEn).to.equal("Genomic Trait #1");
    expect(dispPartial.category).to.equal("UNSPECIFIED");
    expect(dispPartial.categoryEn).to.equal("On-Chain Cohort");
    expect(dispPartial.categoryVi).to.equal("Mẫu Di Truyền On-Chain");

    // (iv) Behavioral R1-L3 assertions: /ipfs-rpc no duplicate /api/v0, local :5001 same-origin proxy first, Private Gateway footer precedence
    expect(resolveIpfsRpcProbeUrls("/ipfs-rpc", { isBrowserLocalOrigin: true, isLocalRawKuboRpcFn: isLocalRawKuboRpc })).to.deep.equal([
      "/ipfs-rpc/version",
    ]);
    expect(resolveIpfsRpcProbeUrls("http://127.0.0.1:5001", { isBrowserLocalOrigin: true, isLocalRawKuboRpcFn: isLocalRawKuboRpc })).to.deep.equal([
      "/ipfs-rpc/version",
      "http://127.0.0.1:5001/api/v0/version",
    ]);
    expect(resolveIpfsRpcProbeUrls("https://ipfs-rpc.example.org", { isBrowserLocalOrigin: true, isLocalRawKuboRpcFn: isLocalRawKuboRpc })).to.deep.equal([
      "https://ipfs-rpc.example.org/api/v0/version",
    ]);
    expect(selectActiveIpfsEndpoint({
      kuboGateway: "http://127.0.0.1:8090",
      kuboRpc: "http://127.0.0.1:5001",
      isLocalRawKuboGatewayFn: isLocalRawKuboGateway,
    })).to.deep.equal({ isPrivateGateway: true, activeIpfsEndpoint: "http://127.0.0.1:8090" });
    expect(selectActiveIpfsEndpoint({
      kuboGateway: "http://127.0.0.1:8080",
      kuboRpc: "http://127.0.0.1:5001",
      isLocalRawKuboGatewayFn: isLocalRawKuboGateway,
    })).to.deep.equal({ isPrivateGateway: false, activeIpfsEndpoint: "http://127.0.0.1:5001" });

    // (v) Behavioral R1-L4 fail-closed parity across kubo_client.js & formatConfiguredChainText
    const prevViteCid = process.env.VITE_CHAIN_ID;
    try {
      for (const badCid of ["0", "abc", "031337", "-1", "31337x"]) {
        process.env.VITE_CHAIN_ID = badCid;
        expect(isNonLocalConfiguredChain(), `VITE_CHAIN_ID=${badCid} must fail closed`).to.equal(true);
      }
      process.env.VITE_CHAIN_ID = "31337";
      expect(isNonLocalConfiguredChain()).to.equal(false);
      process.env.VITE_CHAIN_ID = "11155111";
      expect(isNonLocalConfiguredChain()).to.equal(true);
    } finally {
      if (prevViteCid === undefined) delete process.env.VITE_CHAIN_ID;
      else process.env.VITE_CHAIN_ID = prevViteCid;
    }
    const unconfText = formatConfiguredChainText("EVM 31337 Live (Hardhat)", 0, "");
    expect(unconfText).to.not.include("31337");
    expect(unconfText).to.not.include("Hardhat");

    // R1-L3, R1-L4, R1-L7 & R1-L9 static guard invariants
    const studioSrc = fs.readFileSync(path.resolve("frontend/src/features/donor/DragDropMintingStudio.jsx"), "utf8");
    for (const ext of [".bcf", ".gvcf", ".g.vcf", ".gvcf.gz", ".fq.gz"]) {
      expect(studioSrc, `DragDropMintingStudio <input accept> missing ${ext}`).to.include(ext);
    }
    for (const badgeFile of [
      "frontend/src/features/researcher/DatasetCatalogGrid.jsx",
      "frontend/src/features/researcher/DatasetCatalogTable.jsx",
      "frontend/src/features/researcher/OpenSeaSpotlightShowcase.jsx",
      "frontend/src/components/modals/AssetDetailModal.jsx",
    ]) {
      const bSrc = fs.readFileSync(path.resolve(badgeFile), "utf8");
      expect(bSrc, `${badgeFile} missing ipfs_unreachable badge branch`).to.include('=== "ipfs_unreachable"');
      expect(bSrc, `${badgeFile} missing evmMetadataUnreachableBadge`).to.include("evmMetadataUnreachableBadge");
    }

    const bottomBarSrc = fs.readFileSync(path.resolve("frontend/src/components/common/OpenSeaBottomBar.jsx"), "utf8");
    expect(bottomBarSrc).to.include("selectActiveIpfsEndpoint");
    const web3Src = fs.readFileSync(path.resolve("frontend/src/context/Web3Context.jsx"), "utf8");
    expect(web3Src).to.include("resolveIpfsRpcProbeUrls");
    expect(web3Src).to.include("effectAbortCtrl?.abort()");
    expect(web3Src).to.include("/^[1-9]\\d*$/");

    const viteSrc = fs.readFileSync(path.resolve("frontend/vite.config.js"), "utf8");
    expect(viteSrc).to.include("hasExplicitInvalidEnvChainId");
    expect(viteSrc).to.include("/^[1-9]\\d*$/");

    // R1-L9: Verified multi-arch OCI image index @sha256: pins across all 4 Docker files
    expect(fs.readFileSync(path.resolve("deploy/docker-compose.vps.yml"), "utf8")).to.match(
      /image:\s+ipfs\/kubo:v0\.32\.1@sha256:[0-9a-f]{64}/
    );
    expect(fs.readFileSync(path.resolve("deploy/Dockerfile.caddy"), "utf8")).to.match(
      /FROM\s+caddy:2\.8\.4-alpine@sha256:[0-9a-f]{64}/
    );
    expect(fs.readFileSync(path.resolve("deploy/Dockerfile.gateway"), "utf8")).to.match(
      /FROM\s+python:3\.12\.10-slim-bookworm@sha256:[0-9a-f]{64}/
    );
    expect(fs.readFileSync(path.resolve("deploy/Dockerfile.dispatcher"), "utf8")).to.match(
      /FROM\s+python:3\.12\.10-slim-bookworm@sha256:[0-9a-f]{64}/
    );
  });

  // =========================================================================
  // R3-01 [R2-C1 Layer B + Sibling Solidity Strings]: On-chain ASCII / UTF-8 Defense-in-Depth
  // =========================================================================
  it("R3-01: enforces printable ASCII on researcherPublicKeys and strict RFC-3629 UTF-8 + length caps on ZkVerifier & GenomicNFT", async function () {
    const abiCoder = ethers.AbiCoder.defaultAbiCoder();
    const selRegPk = ethers.id("registerResearcherPublicKey(string)").slice(0, 10);
    const selValidateUri = ethers.id("validateTokenUri(string)").slice(0, 10);
    const selValidateCap = ethers.id("validateCapsule(string)").slice(0, 10);
    const selCreateBounty = ethers.id("createZkBounty(bytes32,string,uint256,uint256,uint256)").slice(0, 10);

    // (1) GenomicsMetadataStore.setResearcherPublicKey: reject raw 0xff, NUL 0x00, control 0x01, 0x7f, non-ASCII UTF-8, whitespace-only
    const badPubkeyPayloads = [
      "0xff",
      "0x610062", // a\x00b
      "0x016162", // \x01ab
      "0x617f62", // a\x7fb
      "0xc3a9", // valid UTF-8 'é' (non-ASCII, rejected for JWK/PEM)
      "0x20090a0d", // whitespace-only
    ];
    for (const badHex of badPubkeyPayloads) {
      const calldata = selRegPk + abiCoder.encode(["bytes"], [badHex]).slice(2);
      let reverted = false;
      try {
        await (await buyer.sendTransaction({ to: registry.target, data: calldata })).wait();
      } catch {
        reverted = true;
      }
      expect(reverted, `registerResearcherPublicKey(${badHex}) MUST revert`).to.equal(true);
    }
    // Valid JWK JSON & multi-line PEM with \n / \r\n / spaces succeed
    const validPem = "-----BEGIN PUBLIC KEY-----\r\nMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8A\n-----END PUBLIC KEY-----\n";
    await (await registry.connect(buyer).registerResearcherPublicKey(validPem)).wait();
    expect(await registry.researcherPublicKeys(buyer.address)).to.equal(validPem);

    // (2) GenomicZkVerifier: enforce 1..512 byte length + strict RFC-3629 UTF-8 on traitDescription
    await (await zkVerifier.connect(owner).setRequireLabAttestation(false)).wait();
    const reward = ethers.parseUnits("10", 18);
    await (await token.connect(owner).mint(buyer.address, ethers.parseUnits("1000", 18))).wait();
    await (await token.connect(buyer).approve(zkVerifier.target, ethers.parseUnits("1000", 18))).wait();
    const traitId = ethers.id("R3_UTF8_BOUNTY");
    const badUtf8HexList = [
      "0xff", // invalid start byte
      "0x80", // lone continuation
      "0xc0af", // overlong 2-byte '/'
      "0xe080af", // overlong 3-byte
      "0xeda080", // UTF-16 high surrogate U+D800
      "0xe282", // truncated 3-byte sequence
      "0xf4908080", // > U+10FFFF
      "0x410042", // NUL control char
      "0x", // empty string
      "0x" + "61".repeat(513), // > 512 byte cap
    ];
    for (const badHex of badUtf8HexList) {
      const calldata =
        selCreateBounty +
        abiCoder.encode(["bytes32", "bytes", "uint256", "uint256", "uint256"], [traitId, badHex, reward, 1, 86400]).slice(2);
      let reverted = false;
      try {
        await (await buyer.sendTransaction({ to: zkVerifier.target, data: calldata })).wait();
      } catch {
        reverted = true;
      }
      expect(reverted, `createZkBounty(badDesc=${badHex.slice(0, 18)}) MUST revert`).to.equal(true);
    }
    // Valid Vietnamese UTF-8 & exact 512-byte ASCII description succeed
    const viDesc = "Biến thể chuyển hóa cồn ALDH2 rs671(A) — Quần thể Người Kinh TP.HCM";
    await (await zkVerifier.connect(buyer).createZkBounty(traitId, viDesc, reward, 1, 86400)).wait();
    const bId1 = await zkVerifier.bountyCount();
    expect((await zkVerifier.bounties(bId1)).traitDescription).to.equal(viDesc);
    const exact512 = "A".repeat(512);
    await (await zkVerifier.connect(buyer).createZkBounty(ethers.id("R3_512_BOUND"), exact512, reward, 1, 86400)).wait();
    expect(await zkVerifier.MAX_TRAIT_DESCRIPTION_BYTES()).to.equal(512n);

    // (3) GenomicNFT.validateTokenUri & validateCapsule: reject invalid UTF-8 while accepting valid UTF-8
    const callBool = async (sel, rawHex) => {
      const data = sel + abiCoder.encode(["bytes"], [rawHex]).slice(2);
      const ret = await ethers.provider.call({ to: nft.target, data });
      return abiCoder.decode(["bool"], ret)[0];
    };
    const uriPrefix = Buffer.from("ipfs://QmTestValidPrefix_", "utf8");
    for (const badTail of [Buffer.from([0xff]), Buffer.from([0xc0, 0xaf]), Buffer.from([0xed, 0xa0, 0x80]), Buffer.from([0xe2, 0x82])]) {
      const rawUriHex = "0x" + Buffer.concat([uriPrefix, badTail]).toString("hex");
      expect(await callBool(selValidateUri, rawUriHex), `validateTokenUri(${rawUriHex}) MUST return false`).to.equal(false);
    }
    const validUtf8UriHex = "0x" + Buffer.from("ipfs://QmTest/quần-thể-gen", "utf8").toString("hex");
    expect(await callBool(selValidateUri, validUtf8UriHex)).to.equal(true);

    const goodCipher = "ab".repeat(256); // 512 hex chars
    const capPre = Buffer.from(`{"keyCipher":"${goodCipher}","note":"`, "utf8");
    const capPost = Buffer.from('"}', "utf8");
    for (const badMid of [
      Buffer.from([0xff]),
      Buffer.from([0xc0, 0xaf]),
      Buffer.from([0xed, 0xa0, 0x80]),
      Buffer.from([0xe2, 0x82]),
      Buffer.concat([Buffer.from([0xff]), Buffer.from('\\"ok', "utf8")]), // bad UTF-8 before JSON escape!
    ]) {
      const rawCapHex = "0x" + Buffer.concat([capPre, badMid, capPost]).toString("hex");
      expect(await callBool(selValidateCap, rawCapHex), `validateCapsule bad UTF-8 MUST return false`).to.equal(false);
    }
    const validUtf8CapHex = "0x" + Buffer.concat([capPre, Buffer.from("Người Kinh TP.HCM \\\"OK\\\"", "utf8"), capPost]).toString("hex");
    expect(await callBool(selValidateCap, validUtf8CapHex)).to.equal(true);
  });

  // =========================================================================
  // R3-02 [R2-C1 Layer A]: Live Subprocess + Unit Dispatcher Resilience vs 0xff Poisoned Logs & Pubkeys
  // =========================================================================
  it("R3-02: capsule_dispatcher survives poisoned 0xff ResearcherKeyRegistered logs & pubkeys (Stage-0 cancel + Stage-1 quarantine + innocent delivery)", async function () {
    const pyR3C1 = String.raw`
import http.server, json, os, socketserver, subprocess, sys, tempfile, threading, time, hashlib
from eth_abi import encode as abi_encode
from eth_account import Account
from web3 import Web3
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

sys.path.insert(0, os.path.abspath("scripts/demo"))
import capsule_dispatcher as cd

WORKER = Account.from_key("0x" + "11" * 32)
OWNER_ADDR = Web3.to_checksum_address("0x" + "22" * 20)
POISON_BUYER = Web3.to_checksum_address("0x" + "33" * 20)
INNOCENT_BUYER = Web3.to_checksum_address("0x" + "44" * 20)
REG_ADDR = Web3.to_checksum_address("0x" + "55" * 20)
NFT_ADDR = Web3.to_checksum_address("0x" + "66" * 20)
SEED_AES_HEX = "ab" * 32

rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
INNOCENT_PEM = rsa_priv.public_key().public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo,
).decode("ascii")
POISON_RAW = b"\xff\xfe\xfd"
POISON_SHA256 = "sha256:" + hashlib.sha256(POISON_RAW).hexdigest()

# ------------------------------------------------------------------
# Part A: Stage-0 RBF unit check (both raw w3.eth.call AND mocked UnicodeDecodeError)
# ------------------------------------------------------------------
class RawCallEth:
    def __init__(self, raw_pk_bytes):
        self.raw_pk_bytes = raw_pk_bytes
        self.sent_txs = []
        self.chain_id = 31337
    def call(self, tx):
        return abi_encode(["bytes"], [self.raw_pk_bytes])
    def get_transaction_receipt(self, _h):
        return None
    def get_transaction_count(self, _addr, _blk="latest"):
        return 7
    def get_block(self, _blk):
        return {"number": 50, "timestamp": int(time.time()), "baseFeePerGas": 1_000_000_000}
    @property
    def max_priority_fee(self):
        return 1_000_000_000
    def send_raw_transaction(self, raw_tx):
        self.sent_txs.append(raw_tx)
        return b"\xaa" * 32
    def send_transaction(self, tx):
        self.sent_txs.append(tx)
        return b"\xaa" * 32
    def wait_for_transaction_receipt(self, h, timeout=5):
        return {"status": 1, "transactionHash": h, "gasUsed": 21_000}

class MockW3Stage0:
    def __init__(self, raw_pk_bytes):
        self.eth = RawCallEth(raw_pk_bytes)
    @staticmethod
    def to_wei(v, u):
        return Web3.to_wei(v, u)

class MockRegStage0:
    def __init__(self, mode="unicode_err"):
        self.mode = mode
        self.address = REG_ADDR
        self.functions = self
    def getGenomicData(self, did):
        return type("C", (), {"call": lambda _s: (did, 1, OWNER_ADDR, OWNER_ADDR, b"\x01"*32, "QmA", "QmB", "QmC", 100, 0, 86400, 1000, 0, 0)})()
    def researcherPublicKeys(self, _buyer):
        def _c(_s):
            raise UnicodeDecodeError("utf-8", POISON_RAW, 0, 1, "invalid start byte")
        return type("C", (), {"call": _c})()
    def storeTransformedCapsule(self, *_a):
        raise AssertionError("MUST NOT build capsule for non-UTF-8 pubkey")

with tempfile.TemporaryDirectory() as td:
    cp_file = os.path.join(td, "s0.json")
    w3_s0 = MockW3Stage0(POISON_RAW)
    # (A1) Mocked UnicodeDecodeError path
    reg_mock = MockRegStage0()
    cp = {
        "chainId": 31337, "registryAddress": REG_ADDR.lower(), "genesisHash": "",
        "lastBlock": 10, "pendingOrders": {
            f"1:{POISON_BUYER.lower()}": {
                "dataId": 1, "buyer": POISON_BUYER, "isEscrow": True,
                "inFlightTxHash": "0x" + "99" * 32, "inFlightNonce": 7,
                "inFlightGasLimit": 1_500_000, "inFlightMaxFeePerGas": 10_000_000_000,
                "inFlightMaxPriorityFeePerGas": 2_000_000_000, "inFlightPubkeyHash": "old_h",
            }
        }, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {},
    }
    st, payload = cd.reconcile_inflight_tx(
        w3=w3_s0, worker_account=WORKER.address, private_key=None,
        order_key=f"1:{POISON_BUYER.lower()}", data_id=1, buyer=POISON_BUYER,
        checkpoint=cp, checkpoint_file=cp_file, saved_block=10,
        max_gas_limit=3_000_000, max_fee_wei=100_000_000_000, receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=20,
        build_tx_fn=lambda: cd.build_rbf_tx_for_order(
            registry=reg_mock, registry_abi=[], seed_keys={1: SEED_AES_HEX},
            seed_summary_keys={}, error_selector_map={}, data_id=1,
            buyer=POISON_BUYER, saved_inflight_pubkey_hash="old_h",
        ),
        base_fee_override=1_000_000_000, chain_id=31337,
    )
    assert st == "rbf_cancelled_terminal", f"Stage0 expected rbf_cancelled_terminal, got {st} ({payload})"
    assert payload == ("quarantine", "invalid_utf8_pubkey", POISON_SHA256), f"Unexpected Stage0 payload: {payload}"
    assert len(w3_s0.eth.sent_txs) == 1 and w3_s0.eth.sent_txs[0]["gas"] == 21_000 and w3_s0.eth.sent_txs[0]["nonce"] == 7

    # (A2) Direct fetch_researcher_pubkey_safe raw w3.eth.call path
    try:
        cd.fetch_researcher_pubkey_safe(w3_s0, type("R", (), {"address": REG_ADDR})(), POISON_BUYER)
        raise AssertionError("Expected InvalidUtf8PubkeyError")
    except cd.InvalidUtf8PubkeyError as e:
        assert e.pubkey_hash == POISON_SHA256

# ------------------------------------------------------------------
# Part B: LIVE subprocess capsule_dispatcher.py against real HTTP JSON-RPC server
# serving poisoned 0xff ResearcherKeyRegistered log + 0xff researcherPublicKeys + innocent buyer
# ------------------------------------------------------------------
TOPIC_ACCESS_GRANTED = Web3.to_hex(Web3.keccak(text="AccessGranted(uint256,address,uint256,uint256,uint256)"))
TOPIC_KEY_REG = Web3.to_hex(Web3.keccak(text="ResearcherKeyRegistered(address,string)"))
SEL_CAPSULE_DISP = Web3.keccak(text="capsuleDispatcher()")[:4].hex()
SEL_GET_DATA = Web3.keccak(text="getGenomicData(uint256)")[:4].hex()
SEL_ESCROW = Web3.keccak(text="escrowDeposits(uint256,address)")[:4].hex()
SEL_HAS_ACCESS = Web3.keccak(text="hasActiveAccess(uint256,address)")[:4].hex()
SEL_PUBKEY = Web3.keccak(text="researcherPublicKeys(address)")[:4].hex()
SEL_BUYER_CAP = Web3.keccak(text="buyerCapsules(uint256,address)")[:4].hex()
SEL_IS_WORKER = Web3.keccak(text="isAuthorizedWorker(uint256,address)")[:4].hex()
SEL_DISP_DIS = Web3.keccak(text="dispatcherDisabled(uint256)")[:4].hex()
SEL_GENOMIC_NFT = Web3.keccak(text="genomicNFT()")[:4].hex()
SEL_VALIDATE_CAP = Web3.keccak(text="validateCapsule(string)")[:4].hex()

def pad_addr_topic(a):
    return "0x" + ("0" * 24) + a[2:].lower()

def pad_u256_topic(n):
    return "0x" + hex(n)[2:].zfill(64)

now_ts = int(time.time())
delivered_txs = []
tx_counter = [0]

class PoisonRpcHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_a):
        pass
    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        req = json.loads(self.rfile.read(ln).decode("utf-8"))
        m = req.get("method")
        p = req.get("params") or []
        res = None
        if m == "web3_clientVersion":
            res = "MockPoisonRPC/1.0"
        elif m == "eth_chainId":
            res = hex(31337)
        elif m == "eth_blockNumber":
            res = hex(25)
        elif m == "eth_getBlockByNumber":
            blk_num = 0 if p and p[0] in ("0x0", 0) else 25
            res = {
                "number": hex(blk_num),
                "hash": "0x" + ("01" if blk_num == 0 else "25") * 32,
                "parentHash": "0x" + "00" * 32,
                "nonce": "0x" + "00" * 8,
                "sha3Uncles": "0x" + "00" * 32,
                "logsBloom": "0x" + "00" * 256,
                "transactionsRoot": "0x" + "00" * 32,
                "stateRoot": "0x" + "00" * 32,
                "receiptsRoot": "0x" + "00" * 32,
                "miner": OWNER_ADDR,
                "difficulty": "0x0",
                "totalDifficulty": "0x0",
                "extraData": "0x",
                "size": "0x100",
                "gasLimit": hex(30_000_000),
                "gasUsed": "0x0",
                "timestamp": hex(now_ts),
                "baseFeePerGas": hex(1_000_000_000),
                "transactions": [],
                "uncles": [],
            }
        elif m == "eth_getLogs":
            flt = p[0] if p else {}
            topics = flt.get("topics") or []
            t0 = topics[0].lower() if topics and isinstance(topics[0], str) else ""
            if t0 == TOPIC_ACCESS_GRANTED.lower():
                ag_data = "0x" + abi_encode(["uint256", "uint256"], [100, 10]).hex()
                res = [
                    {
                        "address": REG_ADDR, "blockHash": "0x" + "10" * 32, "blockNumber": hex(20),
                        "transactionHash": "0x" + "a1" * 32, "transactionIndex": "0x0", "logIndex": "0x0",
                        "removed": False,
                        "topics": [TOPIC_ACCESS_GRANTED, pad_u256_topic(1), pad_addr_topic(POISON_BUYER), pad_u256_topic(now_ts + 86400)],
                        "data": ag_data,
                    },
                    {
                        "address": REG_ADDR, "blockHash": "0x" + "10" * 32, "blockNumber": hex(21),
                        "transactionHash": "0x" + "a2" * 32, "transactionIndex": "0x0", "logIndex": "0x1",
                        "removed": False,
                        "topics": [TOPIC_ACCESS_GRANTED, pad_u256_topic(1), pad_addr_topic(INNOCENT_BUYER), pad_u256_topic(now_ts + 86400)],
                        "data": ag_data,
                    },
                ]
            elif t0 == TOPIC_KEY_REG.lower():
                # Poisoned non-UTF-8 0xff ResearcherKeyRegistered log that previously crashed web3.py!
                poison_data = "0x" + abi_encode(["bytes"], [POISON_RAW]).hex()
                res = [
                    {
                        "address": REG_ADDR, "blockHash": "0x" + "10" * 32, "blockNumber": hex(22),
                        "transactionHash": "0x" + "a3" * 32, "transactionIndex": "0x0", "logIndex": "0x2",
                        "removed": False,
                        "topics": [TOPIC_KEY_REG, pad_addr_topic(POISON_BUYER)],
                        "data": poison_data,
                    },
                ]
            else:
                res = []
        elif m == "eth_call":
            tx = p[0]
            data_hex = (tx.get("data") or tx.get("input") or "0x")[2:].lower()
            sel = data_hex[:8]
            if sel == SEL_CAPSULE_DISP:
                res = "0x" + abi_encode(["address"], [WORKER.address]).hex()
            elif sel == SEL_GENOMIC_NFT:
                res = "0x" + abi_encode(["address"], [NFT_ADDR]).hex()
            elif sel == SEL_VALIDATE_CAP:
                res = "0x" + abi_encode(["bool"], [True]).hex()
            elif sel == SEL_GET_DATA:
                res = "0x" + abi_encode(
                    ["(uint256,uint256,address,bytes32,string,string,string,uint256,uint256,uint8,uint256,uint256)"],
                    [(1, 1, OWNER_ADDR, b"\x01"*32, "QmRaw", "QmSum", "QmMeta", 100, 86400, 0, 0, now_ts - 100)],
                ).hex()
            elif sel == SEL_ESCROW:
                res = "0x" + abi_encode(
                    ["address","bool","bool","bool","address","uint256","uint256","uint256"],
                    [OWNER_ADDR, False, False, False, OWNER_ADDR, 0, 0, 0],
                ).hex()
            elif sel == SEL_HAS_ACCESS:
                res = "0x" + abi_encode(["bool"], [True]).hex()
            elif sel == SEL_IS_WORKER:
                res = "0x" + abi_encode(["bool"], [True]).hex()
            elif sel == SEL_DISP_DIS:
                res = "0x" + abi_encode(["bool"], [False]).hex()
            elif sel == SEL_PUBKEY:
                addr_arg = Web3.to_checksum_address("0x" + data_hex[-40:])
                if addr_arg.lower() == POISON_BUYER.lower():
                    res = "0x" + abi_encode(["bytes"], [POISON_RAW]).hex()
                elif addr_arg.lower() == INNOCENT_BUYER.lower():
                    res = "0x" + abi_encode(["bytes"], [INNOCENT_PEM.encode("utf-8")]).hex()
                else:
                    res = "0x" + abi_encode(["bytes"], [b""]).hex()
            elif sel == SEL_BUYER_CAP:
                addr_arg = Web3.to_checksum_address("0x" + data_hex[-40:])
                if addr_arg.lower() == INNOCENT_BUYER.lower() and len(delivered_txs) > 0:
                    res = "0x" + abi_encode(["bytes"], [b'{"version":"GENO-ASYM-RSA-OAEP-v2"}']).hex()
                else:
                    res = "0x" + abi_encode(["bytes"], [b""]).hex()
            else:
                res = "0x" + ("00" * 32)
        elif m == "eth_getTransactionCount":
            res = hex(tx_counter[0])
        elif m == "eth_estimateGas":
            res = hex(400_000)
        elif m == "eth_maxPriorityFeePerGas":
            res = hex(1_000_000_000)
        elif m == "eth_gasPrice":
            res = hex(2_000_000_000)
        elif m == "eth_sendRawTransaction":
            tx_counter[0] += 1
            h = "0x" + hex(tx_counter[0])[2:].zfill(64)
            delivered_txs.append(h)
            res = h
        elif m == "eth_getTransactionReceipt":
            h = p[0]
            res = {
                "transactionHash": h, "transactionIndex": "0x0", "blockHash": "0x" + "25" * 32,
                "blockNumber": hex(25), "from": WORKER.address, "to": REG_ADDR,
                "cumulativeGasUsed": hex(350_000), "gasUsed": hex(350_000),
                "contractAddress": None, "logs": [], "logsBloom": "0x" + "00" * 256,
                "status": "0x1", "effectiveGasPrice": hex(2_000_000_000), "type": "0x2",
            }
        else:
            res = None
        body = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1), "result": res}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

class ReuseServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    allow_reuse_address = True
    daemon_threads = True

srv = ReuseServer(("127.0.0.1", 0), PoisonRpcHandler)
port = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()

try:
    with tempfile.TemporaryDirectory() as td:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        vault_path = os.path.join(td, "vault.json")
        vkey_path = os.path.join(td, "dispatcher_vault.key")
        ckpt_path = os.path.join(td, "ckpt.json")
        vkey = os.urandom(32)
        with open(vkey_path, "w", encoding="utf-8") as kf:
            kf.write(vkey.hex())
        nonce12 = os.urandom(12)
        env_hex = (nonce12 + AESGCM(vkey).encrypt(nonce12, bytes.fromhex(SEED_AES_HEX), None)).hex()
        with open(vault_path, "w", encoding="utf-8") as vf:
            json.dump({"vaultVersion": 2, "seeds": [{"dataId": 1, "encryptedKeyEnvelopeHex": env_hex}]}, vf)

        # DISP-02: Pass worker signing key via restricted secret file (--private-key-file) rather than process argv
        pk_file = os.path.join(td, "worker_pk.secret")
        with open(pk_file, "w", encoding="utf-8") as pkf:
            pkf.write(WORKER.key.hex())

        cmd = [
            sys.executable, os.path.abspath("scripts/demo/capsule_dispatcher.py"),
            "--rpc-url", f"http://127.0.0.1:{port}",
            "--private-key-file", pk_file,
            "--vault-file", vault_path,
            "--checkpoint", ckpt_path,
            "--registry-address", REG_ADDR,
            "--deployed-block", "1",
            "--from-block", "1",
            "--max-cycles", "1",
            "--no-verify-ipfs-artifacts",
            "--json-logs",
        ]
        # Cycle 1: survives 0xff log + 0xff pubkey, quarantines poisoned buyer, delivers innocent buyer!
        proc1 = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        assert proc1.returncode == 0, f"Cycle 1 failed rc={proc1.returncode}: {proc1.stdout}\n{proc1.stderr}"
        with open(ckpt_path, "r", encoding="utf-8") as cf:
            cp1 = json.load(cf)
        assert cp1["lastBlock"] == 25, f"lastBlock did not advance past poisoned block: {cp1['lastBlock']}"
        pk_key = f"1:{POISON_BUYER.lower()}"
        ik_key = f"1:{INNOCENT_BUYER.lower()}"
        assert pk_key in cp1["quarantined"], f"Poisoned buyer not quarantined: {cp1}"
        assert cp1["quarantined"][pk_key]["pubkeyHash"] == POISON_SHA256
        assert pk_key not in cp1["pendingOrders"], f"Poisoned buyer remained in pendingOrders: {cp1}"
        assert ik_key in cp1["dispatchedKeys"], f"Innocent buyer was NOT delivered: {cp1}"
        assert len(delivered_txs) == 1, f"Expected 1 delivered tx for innocent buyer, got {len(delivered_txs)}"

        # Cycle 2: skips already-quarantined poisoned buyer cleanly without re-quarantining
        proc2 = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
        assert proc2.returncode == 0, f"Cycle 2 failed rc={proc2.returncode}: {proc2.stdout}\n{proc2.stderr}"
        assert "quarantined_skipped" in proc2.stdout, f"Cycle 2 did not deduplicate quarantine skip: {proc2.stdout}"
        assert len(delivered_txs) == 1, f"Cycle 2 unexpectedly sent another tx: {len(delivered_txs)}"
finally:
    srv.shutdown()
    srv.server_close()

print("R3_02_OK")
`;
    const out = execFileSync(resolvePythonBin(), ["-"], { input: pyR3C1, encoding: "utf8", timeout: 60000 });
    expect(out).to.include("R3_02_OK");
  });

  // =========================================================================
  // R3-03 [R2-L3]: Dispatcher Nethermind/Erigon Error Variants & Legacy-to-EIP-1559 Fee Floor
  // =========================================================================
  it("R3-03: dispatcher matches Nethermind/Erigon fee-too-low variants and seeds EIP-1559 floor from legacy inFlightGasPrice", async function () {
    const pyR3L3 = String.raw`
import os, sys, tempfile, math
from web3 import Web3
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

sys.path.insert(0, os.path.abspath("scripts/demo"))
import capsule_dispatcher as cd

# (1) Error-variant matching across Geth/Nethermind/Erigon/Besu
for msg in [
    "replacement transaction underpriced",
    "ReplacementNotAllowed: FeeTooLow",
    "fee too low to replace tx",
    "gas price too low",
    "GasPriceTooLow: txpool",
    "fee cap too low",
    "max fee per gas less than block base fee",
]:
    assert cd._is_underpriced_or_fee_too_low_error(msg), f"Failed to match: {msg}"
for non_msg in ["nonce too low", "insufficient funds for transfer", "execution reverted"]:
    assert not cd._is_underpriced_or_fee_too_low_error(non_msg), f"False positive on: {non_msg}"

# (2) Legacy Type-0 checkpoint (inFlightGasPrice=30 gwei) reconciled on EIP-1559 block (baseFee=1 gwei)
# MUST bump >= ceil(30 * 1.15) = 34.5 gwei (NEVER drop to 3.45 gwei), AND persist fee floor on Nethermind FeeTooLow!
WORKER = Web3.to_checksum_address("0x" + "11" * 20)
BUYER = Web3.to_checksum_address("0x" + "22" * 20)
OWNER = Web3.to_checksum_address("0x" + "33" * 20)
SEED = "cd" * 32
pem = rsa.generate_private_key(65537, 2048).public_key().public_bytes(
    serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo
).decode("ascii")

class DummyTxFn:
    def estimate_gas(self, _p):
        return 500_000
    def build_transaction(self, params):
        return dict(params)

class MockRegL3:
    def __init__(self):
        self.functions = self
    def getGenomicData(self, did):
        return type("C", (), {"call": lambda _s: (did, 1, OWNER, OWNER, b"\x01"*32, "QmA", "QmB", "QmC", 100, 0, 86400, 1000, 0, 0)})()
    def researcherPublicKeys(self, _b):
        return type("C", (), {"call": lambda _s: pem})()
    def storeTransformedCapsule(self, *_a):
        return DummyTxFn()

class MockEthL3:
    def __init__(self, fail_msg=None):
        self.fail_msg = fail_msg
        self.sent = []
        self.chain_id = 31337
    def get_transaction_receipt(self, _h):
        return None
    def get_transaction_count(self, _a, _b="latest"):
        return 4
    def get_block(self, _b):
        return {"number": 100, "timestamp": 1000, "baseFeePerGas": 1_000_000_000}
    @property
    def max_priority_fee(self):
        return 1_000_000_000
    def send_transaction(self, tx):
        self.sent.append(dict(tx))
        if self.fail_msg:
            raise ValueError(self.fail_msg)
        return b"\xbb" * 32
    def wait_for_transaction_receipt(self, h, timeout=5):
        return {"status": 1, "transactionHash": h, "gasUsed": 400_000}

class MockW3L3:
    def __init__(self, fail_msg=None):
        self.eth = MockEthL3(fail_msg)
    @staticmethod
    def to_wei(v, u):
        return Web3.to_wei(v, u)

with tempfile.TemporaryDirectory() as td:
    cp_file = os.path.join(td, "l3.json")
    ok = f"1:{BUYER.lower()}"
    cp = {
        "chainId": 31337, "registryAddress": "0x" + "55"*20, "genesisHash": "",
        "lastBlock": 10, "pendingOrders": {
            ok: {
                "dataId": 1, "buyer": BUYER, "isEscrow": True,
                "inFlightTxHash": "0x" + "12" * 32, "inFlightNonce": 4,
                "inFlightGasLimit": 1_500_000,
                "inFlightGasPrice": 30_000_000_000,  # Legacy Type-0 30 gwei!
                "inFlightPubkeyHash": "h1",
            }
        }, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {},
    }
    w3_nm = MockW3L3(fail_msg="ReplacementNotAllowed: FeeTooLow")
    reg = MockRegL3()
    st1, _ = cd.reconcile_inflight_tx(
        w3=w3_nm, worker_account=WORKER, private_key=None,
        order_key=ok, data_id=1, buyer=BUYER,
        checkpoint=cp, checkpoint_file=cp_file, saved_block=10,
        max_gas_limit=3_000_000, max_fee_wei=100_000_000_000, receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=20,
        build_tx_fn=lambda: cd.build_rbf_tx_for_order(
            registry=reg, registry_abi=[], seed_keys={1: SEED},
            seed_summary_keys={}, error_selector_map={}, data_id=1,
            buyer=BUYER, saved_inflight_pubkey_hash="h1",
        ),
        base_fee_override=1_000_000_000, chain_id=31337,
    )
    assert st1 == "waiting", f"Expected waiting on FeeTooLow, got {st1}"
    first_tx = w3_nm.eth.sent[0]
    expected_floor = (30_000_000_000 * 115 + 99) // 100  # 34.5 gwei
    assert first_tx["maxFeePerGas"] >= expected_floor, f"Legacy->1559 dropped maxFeePerGas to {first_tx['maxFeePerGas']} < {expected_floor}"
    assert first_tx["maxPriorityFeePerGas"] >= expected_floor, f"Legacy->1559 dropped tip to {first_tx['maxPriorityFeePerGas']} < {expected_floor}"
    assert cp["pendingOrders"][ok]["inFlightMaxFeePerGas"] == first_tx["maxFeePerGas"], "FeeTooLow did not persist fee floor!"

    # Next cycle bumps 1.15x above 34.5 gwei -> >= 39.675 gwei!
    w3_ok = MockW3L3(fail_msg=None)
    st2, _ = cd.reconcile_inflight_tx(
        w3=w3_ok, worker_account=WORKER, private_key=None,
        order_key=ok, data_id=1, buyer=BUYER,
        checkpoint=cp, checkpoint_file=cp_file, saved_block=10,
        max_gas_limit=3_000_000, max_fee_wei=100_000_000_000, receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=20,
        build_tx_fn=lambda: cd.build_rbf_tx_for_order(
            registry=reg, registry_abi=[], seed_keys={1: SEED},
            seed_summary_keys={}, error_selector_map={}, data_id=1,
            buyer=BUYER, saved_inflight_pubkey_hash="h1",
        ),
        base_fee_override=1_000_000_000, chain_id=31337,
    )
    assert st2 == "mined_ok", f"Expected mined_ok on 2nd cycle, got {st2}"
    assert w3_ok.eth.sent[0]["maxFeePerGas"] >= (expected_floor * 115 + 99) // 100

print("R3_03_OK")
`;
    const out = execFileSync(resolvePythonBin(), ["-"], { input: pyR3L3, encoding: "utf8", timeout: 40000 });
    expect(out).to.include("R3_03_OK");
  });

  // =========================================================================
  // R3-04 [R2-L1, R2-L2, R2-L4, R2-L5, R2-I1]: Frontend Telemetry, Kubo ?format=raw & /api/v0 Parity, Localized UI/Alt & Standalone Edited-Label Guard
  // =========================================================================
  it("R3-04: verifies R2-L1/L2/L4/L5/I1 endpoint normalization, truthful EVM states, localized titles/alts & edited-label authority", async function () {
    const {
      resolveIpfsRpcProbeUrls,
      resolveIpfsGatewayProbeUrls,
      resolveEvmTelemetryState,
    } = await import("../frontend/src/utils/asyncResilience.js");
    const { isLocalRawKuboRpc, isLocalRawKuboGateway } = await import("../ipfs/kubo_client.js");
    const { PRESET_CATALOG } = await import("../frontend/src/services/vcf/presetCatalog.js");
    const seedMeta = JSON.parse(fs.readFileSync(path.resolve("frontend/src/contracts/seedMetadata.json"), "utf8"));

    // R2-L1: /api/v0 normalization + ?format=raw local Kubo probe + AdminPortal/Web3Context parity
    expect(isLocalRawKuboRpc("http://127.0.0.1:5001/api/v0")).to.equal(true);
    expect(isLocalRawKuboRpc("http://127.0.0.1:5001/api/v0/")).to.equal(true);
    expect(
      resolveIpfsRpcProbeUrls("http://127.0.0.1:5001/api/v0", {
        isBrowserLocalOrigin: true,
        isLocalRawKuboRpcFn: isLocalRawKuboRpc,
      })
    ).to.deep.equal(["/ipfs-rpc/version", "http://127.0.0.1:5001/api/v0/version"]);
    expect(
      resolveIpfsRpcProbeUrls("https://kubo.example.org/api/v0", {
        isBrowserLocalOrigin: false,
        isLocalRawKuboRpcFn: isLocalRawKuboRpc,
      })
    ).to.deep.equal(["https://kubo.example.org/api/v0/version"]);
    expect(
      resolveIpfsGatewayProbeUrls("http://127.0.0.1:8080", {
        isBrowserLocalOrigin: true,
        isLocalRawKuboGatewayFn: isLocalRawKuboGateway,
      })
    ).to.deep.equal([
      "/ipfs-gw/ipfs/QmUNLLsPACCz1vLxQVkXqqLX5R1X345qqfHbsf67hvA3Nn?format=raw",
      "http://127.0.0.1:8080/ipfs/QmUNLLsPACCz1vLxQVkXqqLX5R1X345qqfHbsf67hvA3Nn?format=raw",
    ]);
    expect(
      resolveIpfsGatewayProbeUrls("/ipfs-gw", {
        isBrowserLocalOrigin: true,
        isLocalRawKuboGatewayFn: isLocalRawKuboGateway,
      })
    ).to.deep.equal(["/ipfs-gw/ipfs/QmUNLLsPACCz1vLxQVkXqqLX5R1X345qqfHbsf67hvA3Nn?format=raw"]);

    const adminSrc = fs.readFileSync(path.resolve("frontend/src/features/admin/AdminPortal.jsx"), "utf8");
    expect(adminSrc).to.include("selectActiveIpfsEndpoint");
    const web3Src = fs.readFileSync(path.resolve("frontend/src/context/Web3Context.jsx"), "utf8");
    expect(web3Src).to.include("resolveIpfsGatewayProbeUrls");
    expect(web3Src).to.include('payload.status === "ok"');
    expect(web3Src).to.include('setEvmHealthStatus("wallet_required")');
    expect(web3Src).to.include('setEvmHealthStatus("unconfigured")');

    // R2-L2: Truthful EVM telemetry states across all 5 modes
    expect(resolveEvmTelemetryState({ hasValidChainConfig: false, evmHealthStatus: "unconfigured", wrongChain: true })).to.deep.equal({
      mode: "unconfigured", showErrorBanner: true, allowSwitchCta: false, allowRetryCta: false,
    });
    expect(resolveEvmTelemetryState({ hasValidChainConfig: true, evmHealthStatus: "wallet_required", wrongChain: false })).to.deep.equal({
      mode: "wallet_required", showErrorBanner: false, allowSwitchCta: false, allowRetryCta: false,
    });
    expect(resolveEvmTelemetryState({ hasValidChainConfig: true, evmHealthStatus: "offline", wrongChain: false })).to.deep.equal({
      mode: "offline", showErrorBanner: true, allowSwitchCta: false, allowRetryCta: true,
    });
    expect(resolveEvmTelemetryState({ hasValidChainConfig: true, evmHealthStatus: "online", wrongChain: true })).to.deep.equal({
      mode: "wrong_chain", showErrorBanner: true, allowSwitchCta: true, allowRetryCta: false,
    });
    expect(resolveEvmTelemetryState({ hasValidChainConfig: true, evmHealthStatus: "online", wrongChain: false })).to.deep.equal({
      mode: "online", showErrorBanner: false, allowSwitchCta: false, allowRetryCta: false,
    });

    // R2-L4: Zero raw Vietnamese .disease in the 4 UI/alt sites
    const vaultSrc = fs.readFileSync(path.resolve("frontend/src/features/donor/PatientSovereignVault.jsx"), "utf8");
    expect(vaultSrc).to.not.include("{grantModalData.disease}");
    expect(vaultSrc).to.not.include("{dispatchModalData.disease}");
    const spotSrc = fs.readFileSync(path.resolve("frontend/src/features/researcher/OpenSeaSpotlightShowcase.jsx"), "utf8");
    expect(spotSrc).to.not.include("alt={featured.disease}");
    const coverSrc = fs.readFileSync(path.resolve("frontend/src/components/common/GenomicVisualCover.jsx"), "utf8");
    expect(coverSrc).to.not.include("alt={dataset?.disease");
    expect(coverSrc).to.include("useLanguage()");

    // R2-L5: Standalone edited-label & empty-hpoTerm guard on resolveCatalogDisplayFields
    const preset1 = PRESET_CATALOG.KHV_1000G;
    const seed1 = {
      ...seedMeta.seeds[0],
      disease: preset1.genomicTrait,
      hpoTerm: "HP:0000005 (Population SNP Callset)",
      phenotypeLabel: "Population SNP Callset",
    };
    // (a) Same disease & same HP:0000005 ID, but EDITED phenotype label -> live edited label MUST win!
    const editedSameId = {
      id: "pheno-edited-same-id",
      diseases: [{ term: { id: "MONDO:0000001", label: seed1.disease } }],
      phenotypicFeatures: [{ type: { id: "HP:0000005", label: "Custom Edited Standalone Phenotype" } }],
      files: [{ uri: `ipfs://${seed1.rawCid}` }],
    };
    const extSameId = extractSafePhenopacketFields({ ipfsMeta: editedSameId, raw: { rawCiphertextCid: seed1.rawCid }, seedMatch: seed1, preset: preset1 });
    const dispSameId = resolveCatalogDisplayFields({ ipfsMeta: editedSameId, extracted: extSameId, fallbackSeed: seed1, fallbackPreset: preset1, dId: 1 });
    expect(dispSameId.traitEn).to.equal("Custom Edited Standalone Phenotype");
    expect(dispSameId.traitVi).to.equal("Custom Edited Standalone Phenotype");

    // (b) Standalone call with empty fallbackSeed.hpoTerm -> MUST NOT blindly match preset trait!
    const dispEmptyHpo = resolveCatalogDisplayFields({
      ipfsMeta: editedSameId,
      extracted: extSameId,
      fallbackSeed: { disease: seed1.disease, hpoTerm: "" },
      fallbackPreset: preset1,
      dId: 1,
    });
    expect(dispEmptyHpo.traitEn).to.equal("Custom Edited Standalone Phenotype");

    // (c) Unmodified seeded phenotype label (matches seed.phenotypeLabel / hpoTerm paren label) -> localized EN/VI preset trait!
    const unmodifiedSeed1 = {
      id: "pheno-unmod-1",
      diseases: [{ term: { id: "MONDO:0000001", label: seed1.disease } }],
      phenotypicFeatures: [{ type: { id: "HP:0000005", label: "Population SNP Callset" } }],
      files: [{ uri: `ipfs://${seed1.rawCid}` }],
    };
    const extUnmod1 = extractSafePhenopacketFields({ ipfsMeta: unmodifiedSeed1, raw: { rawCiphertextCid: seed1.rawCid }, seedMatch: seed1, preset: preset1 });
    const dispUnmod1 = resolveCatalogDisplayFields({ ipfsMeta: unmodifiedSeed1, extracted: extUnmod1, fallbackSeed: seed1, fallbackPreset: preset1, dId: 1 });
    expect(dispUnmod1.traitEn).to.equal(preset1.traitEn);
    expect(dispUnmod1.traitVi).to.equal(preset1.traitVi);

    // R2-I1: Dead _post_allow_half_close_grace = False removed on over-quota 429
    // Wave 10 RC4: gateway source now spans the facade + deploy/genochain_gateway/*.py package modules.
    const gwSrc = [path.resolve("deploy/ipfs_access_gateway.py")]
      .concat(
        fs
          .readdirSync(path.resolve("deploy/genochain_gateway"))
          .filter((f) => f.endsWith(".py"))
          .sort()
          .map((f) => path.resolve("deploy/genochain_gateway", f))
      )
      .map((p) => fs.readFileSync(p, "utf8"))
      .join("\n");
    const quotaIdx = gwSrc.indexOf("if not allowed_quota or not res_token:");
    expect(quotaIdx).to.be.greaterThan(0);
    expect(gwSrc.slice(quotaIdx, quotaIdx + 360)).to.not.include("_post_allow_half_close_grace = False");
  });

  // =========================================================================
  // R4-01 [R3-S3-M1]: Transient Corrupt/Empty RPC eth_call Never Cancels Honest RBF or Quarantines Buyers; isEscrow Preserved
  // =========================================================================
  it("R4-01: fetch_researcher_pubkey_safe propagates truncated ABI, EVM revert & empty 0x as transient (0 cancel TXs / 0 false quarantine) while preserving genuine 0xff handling & quarantine isEscrow", async function () {
    const pyR401 = String.raw`
import http.server, json, os, socketserver, subprocess, sys, tempfile, threading, time, hashlib
from eth_abi import encode as abi_encode
from eth_abi.exceptions import DecodingError
from eth_account import Account
from web3 import Web3
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, os.path.abspath("scripts/demo"))
import capsule_dispatcher as cd

WORKER = Account.from_key("0x" + "11" * 32)
OWNER_ADDR = Web3.to_checksum_address("0x" + "22" * 20)
BUYER_TRUNC = Web3.to_checksum_address("0x" + "31" * 20)
BUYER_REVERT = Web3.to_checksum_address("0x" + "32" * 20)
BUYER_EMPTY0X = Web3.to_checksum_address("0x" + "33" * 20)
BUYER_POISON = Web3.to_checksum_address("0x" + "34" * 20)
BUYER_UNREG = Web3.to_checksum_address("0x" + "35" * 20)
REG_ADDR = Web3.to_checksum_address("0x" + "55" * 20)
NFT_ADDR = Web3.to_checksum_address("0x" + "66" * 20)
SEED_AES_HEX = "ab" * 32

rsa_priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
VALID_PEM = rsa_priv.public_key().public_bytes(
    encoding=serialization.Encoding.PEM,
    format=serialization.PublicFormat.SubjectPublicKeyInfo,
).decode("ascii")

# (a) Truncated 68B ABI (offset=0x20, length=0x40, only 4 bytes of data -> InsufficientDataBytes)
TRUNC_68B = abi_encode(["uint256", "uint256"], [32, 64]) + b"\xde\xad\xbe\xef"
assert len(TRUNC_68B) == 68
# (b) Raw EVM Error(string) revert payload (0x08c379a0... -> InvalidPointer)
EVM_REVERT_PAYLOAD = bytes.fromhex("08c379a0") + abi_encode(["string"], ["execution reverted: node syncing"])
# (c) Empty 0x response (lagging/pruned node)
EMPTY_0X = b""
# (d) Genuine unregistered buyer (64B ABI-encoded empty string)
GENUINE_EMPTY_ABI = abi_encode(["bytes"], [b""])
assert len(GENUINE_EMPTY_ABI) == 64
# (e) Genuine on-chain non-UTF-8 string (0xff)
POISON_RAW = b"\xff\xfe\xfd"
POISON_ABI = abi_encode(["bytes"], [POISON_RAW])
POISON_SHA256 = "sha256:" + hashlib.sha256(POISON_RAW).hexdigest()

# ------------------------------------------------------------------
# Part A: Unit tests on fetch_researcher_pubkey_safe + Stage-0 RBF
# ------------------------------------------------------------------
class RawReturnEth:
    def __init__(self, raw_ret):
        self.raw_ret = raw_ret
        self.sent_txs = []
        self.chain_id = 31337
    def call(self, _tx):
        return self.raw_ret
    def get_transaction_receipt(self, _h):
        return None
    def get_transaction_count(self, _addr, _blk="latest"):
        return 7
    def get_block(self, _blk):
        return {"number": 50, "timestamp": int(time.time()), "baseFeePerGas": 1_000_000_000}
    @property
    def max_priority_fee(self):
        return 1_000_000_000
    def send_transaction(self, tx):
        self.sent_txs.append(tx)
        return b"\xbb" * 32
    def wait_for_transaction_receipt(self, h, timeout=5):
        return {"status": 1, "transactionHash": h, "gasUsed": 21_000}

class MockW3Raw:
    def __init__(self, raw_ret):
        self.eth = RawReturnEth(raw_ret)
    @staticmethod
    def to_wei(v, u):
        return Web3.to_wei(v, u)

class MockRegRaw:
    def __init__(self):
        self.address = REG_ADDR
        # Intentionally omit researcherPublicKeys so fetch_researcher_pubkey_safe uses raw w3.eth.call
        self.functions = type("F", (), {
            "getGenomicData": lambda _s, did: type("C", (), {
                "call": lambda _c: (did, 1, OWNER_ADDR, OWNER_ADDR, b"\x01"*32, "QmA", "QmB", "QmC", 100, 0, 86400, 1000, 0, 0)
            })(),
            "storeTransformedCapsule": lambda _s, *_a: None,
        })()

with tempfile.TemporaryDirectory() as td:
    # 1. All 3 transient payloads MUST raise non-InvalidUtf8PubkeyError and keep Stage-0 in 'waiting' (0 cancel TXs!)
    for label, raw_ret in [
        ("truncated_68b", TRUNC_68B),
        ("evm_revert", EVM_REVERT_PAYLOAD),
        ("empty_0x", EMPTY_0X),
    ]:
        w3_t = MockW3Raw(raw_ret)
        reg_t = MockRegRaw()
        raised = None
        try:
            cd.fetch_researcher_pubkey_safe(w3_t, reg_t, BUYER_TRUNC)
        except Exception as exc:
            raised = exc
        assert raised is not None, f"{label}: MUST raise transient error"
        assert not isinstance(raised, cd.InvalidUtf8PubkeyError), f"{label}: MUST NOT raise InvalidUtf8PubkeyError, got {raised!r}"
        if label in ("truncated_68b", "evm_revert"):
            assert isinstance(raised, DecodingError), f"{label}: expected DecodingError, got {type(raised)}"

        cp_file = os.path.join(td, f"s0_{label}.json")
        ok = f"1:{BUYER_TRUNC.lower()}"
        cp = {
            "chainId": 31337, "registryAddress": REG_ADDR.lower(), "genesisHash": "",
            "lastBlock": 10, "pendingOrders": {
                ok: {
                    "dataId": 1, "buyer": BUYER_TRUNC, "isEscrow": True,
                    "inFlightTxHash": "0x" + "99" * 32, "inFlightNonce": 7,
                    "inFlightGasLimit": 1_500_000, "inFlightMaxFeePerGas": 10_000_000_000,
                    "inFlightMaxPriorityFeePerGas": 2_000_000_000, "inFlightPubkeyHash": "old_h",
                }
            }, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {},
        }
        st, payload = cd.reconcile_inflight_tx(
            w3=w3_t, worker_account=WORKER.address, private_key=None,
            order_key=ok, data_id=1, buyer=BUYER_TRUNC,
            checkpoint=cp, checkpoint_file=cp_file, saved_block=10,
            max_gas_limit=3_000_000, max_fee_wei=100_000_000_000, receipt_timeout=5.0,
            error_selector_map={}, max_rotations_per_hour=20,
            build_tx_fn=lambda _w=w3_t, _r=reg_t: cd.build_rbf_tx_for_order(
                registry=_r, registry_abi=[], seed_keys={1: SEED_AES_HEX},
                seed_summary_keys={}, error_selector_map={}, data_id=1,
                buyer=BUYER_TRUNC, saved_inflight_pubkey_hash="old_h", w3=_w,
            ),
            base_fee_override=1_000_000_000, chain_id=31337,
        )
        assert st == "waiting", f"{label}: Stage-0 expected 'waiting', got {st} ({payload})"
        assert len(w3_t.eth.sent_txs) == 0, f"{label}: Stage-0 MUST send 0 cancel TXs, sent {len(w3_t.eth.sent_txs)}"
        assert cp["pendingOrders"][ok]["inFlightNonce"] == 7, f"{label}: inFlightNonce must stay intact"

    # 2. Genuine unregistered buyer (64B ABI empty string) -> returns "" and Stage-0 cancels+requeues
    w3_unreg = MockW3Raw(GENUINE_EMPTY_ABI)
    reg_unreg = MockRegRaw()
    assert cd.fetch_researcher_pubkey_safe(w3_unreg, reg_unreg, BUYER_UNREG) == ""
    cp_u = {
        "chainId": 31337, "registryAddress": REG_ADDR.lower(), "genesisHash": "",
        "lastBlock": 10, "pendingOrders": {
            f"1:{BUYER_UNREG.lower()}": {
                "dataId": 1, "buyer": BUYER_UNREG, "isEscrow": False,
                "inFlightTxHash": "0x" + "88" * 32, "inFlightNonce": 7,
                "inFlightGasLimit": 1_500_000, "inFlightMaxFeePerGas": 10_000_000_000,
                "inFlightMaxPriorityFeePerGas": 2_000_000_000, "inFlightPubkeyHash": "old_h",
            }
        }, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {},
    }
    st_u, pay_u = cd.reconcile_inflight_tx(
        w3=w3_unreg, worker_account=WORKER.address, private_key=None,
        order_key=f"1:{BUYER_UNREG.lower()}", data_id=1, buyer=BUYER_UNREG,
        checkpoint=cp_u, checkpoint_file=os.path.join(td, "s0_unreg.json"), saved_block=10,
        max_gas_limit=3_000_000, max_fee_wei=100_000_000_000, receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=20,
        build_tx_fn=lambda: cd.build_rbf_tx_for_order(
            registry=reg_unreg, registry_abi=[], seed_keys={1: SEED_AES_HEX},
            seed_summary_keys={}, error_selector_map={}, data_id=1,
            buyer=BUYER_UNREG, saved_inflight_pubkey_hash="old_h", w3=w3_unreg,
        ),
        base_fee_override=1_000_000_000, chain_id=31337,
    )
    assert st_u == "rbf_cancelled_terminal" and pay_u[0] == "requeue" and pay_u[1] == "missing_pubkey"
    assert len(w3_unreg.eth.sent_txs) == 1 and w3_unreg.eth.sent_txs[0]["gas"] == 21_000

    # 3. Genuine 0xff non-UTF-8 string STILL raises InvalidUtf8PubkeyError and triggers Stage-0 cancel+quarantine
    w3_p = MockW3Raw(POISON_ABI)
    reg_p = MockRegRaw()
    try:
        cd.fetch_researcher_pubkey_safe(w3_p, reg_p, BUYER_POISON)
        raise AssertionError("Expected InvalidUtf8PubkeyError")
    except cd.InvalidUtf8PubkeyError as e:
        assert e.pubkey_hash == POISON_SHA256
    cp_p = {
        "chainId": 31337, "registryAddress": REG_ADDR.lower(), "genesisHash": "",
        "lastBlock": 10, "pendingOrders": {
            f"1:{BUYER_POISON.lower()}": {
                "dataId": 1, "buyer": BUYER_POISON, "isEscrow": True,
                "inFlightTxHash": "0x" + "77" * 32, "inFlightNonce": 7,
                "inFlightGasLimit": 1_500_000, "inFlightMaxFeePerGas": 10_000_000_000,
                "inFlightMaxPriorityFeePerGas": 2_000_000_000, "inFlightPubkeyHash": "old_h",
            }
        }, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {},
    }
    st_p, pay_p = cd.reconcile_inflight_tx(
        w3=w3_p, worker_account=WORKER.address, private_key=None,
        order_key=f"1:{BUYER_POISON.lower()}", data_id=1, buyer=BUYER_POISON,
        checkpoint=cp_p, checkpoint_file=os.path.join(td, "s0_poison.json"), saved_block=10,
        max_gas_limit=3_000_000, max_fee_wei=100_000_000_000, receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=20,
        build_tx_fn=lambda: cd.build_rbf_tx_for_order(
            registry=reg_p, registry_abi=[], seed_keys={1: SEED_AES_HEX},
            seed_summary_keys={}, error_selector_map={}, data_id=1,
            buyer=BUYER_POISON, saved_inflight_pubkey_hash="old_h", w3=w3_p,
        ),
        base_fee_override=1_000_000_000, chain_id=31337,
    )
    assert st_p == "rbf_cancelled_terminal" and pay_p == ("quarantine", "invalid_utf8_pubkey", POISON_SHA256)

# ------------------------------------------------------------------
# Part B: LIVE subprocess Stage-1 test + isEscrow=True quarantine/unquarantine preservation
# ------------------------------------------------------------------
TOPIC_ACCESS_GRANTED = Web3.to_hex(Web3.keccak(text="AccessGranted(uint256,address,uint256,uint256,uint256)"))
TOPIC_ESCROW_DEP = Web3.to_hex(Web3.keccak(text="EscrowDeposited(uint256,address,uint256,uint256)"))
SEL_CAPSULE_DISP = Web3.keccak(text="capsuleDispatcher()")[:4].hex()
SEL_GET_DATA = Web3.keccak(text="getGenomicData(uint256)")[:4].hex()
SEL_ESCROW = Web3.keccak(text="escrowDeposits(uint256,address)")[:4].hex()
SEL_HAS_ACCESS = Web3.keccak(text="hasActiveAccess(uint256,address)")[:4].hex()
SEL_PUBKEY = Web3.keccak(text="researcherPublicKeys(address)")[:4].hex()
SEL_BUYER_CAP = Web3.keccak(text="buyerCapsules(uint256,address)")[:4].hex()
SEL_IS_WORKER = Web3.keccak(text="isAuthorizedWorker(uint256,address)")[:4].hex()
SEL_DISP_DIS = Web3.keccak(text="dispatcherDisabled(uint256)")[:4].hex()
SEL_GENOMIC_NFT = Web3.keccak(text="genomicNFT()")[:4].hex()
SEL_VALIDATE_CAP = Web3.keccak(text="validateCapsule(string)")[:4].hex()

def pad_addr_topic(a):
    return "0x" + ("0" * 24) + a[2:].lower()

def pad_u256_topic(n):
    return "0x" + hex(n)[2:].zfill(64)

now_ts = int(time.time())
rpc_state = {"poison_rotated": False, "fail_get_data": False, "tx_count": 0, "block_num": 25}

class Stage1RpcHandler(http.server.BaseHTTPRequestHandler):
    def log_message(self, *_a):
        pass
    def do_POST(self):
        ln = int(self.headers.get("Content-Length", "0"))
        req = json.loads(self.rfile.read(ln).decode("utf-8"))
        m = req.get("method")
        p = req.get("params") or []
        res = None
        if m == "web3_clientVersion":
            res = "MockR401RPC/1.0"
        elif m == "eth_chainId":
            res = hex(31337)
        elif m == "eth_blockNumber":
            res = hex(rpc_state["block_num"])
        elif m == "eth_getBlockByNumber":
            blk_num = 0 if p and p[0] in ("0x0", 0) else rpc_state["block_num"]
            res = {
                "number": hex(blk_num),
                "hash": "0x" + ("01" if blk_num == 0 else "25") * 32,
                "parentHash": "0x" + "00" * 32, "nonce": "0x" + "00" * 8,
                "sha3Uncles": "0x" + "00" * 32, "logsBloom": "0x" + "00" * 256,
                "transactionsRoot": "0x" + "00" * 32, "stateRoot": "0x" + "00" * 32,
                "receiptsRoot": "0x" + "00" * 32, "miner": OWNER_ADDR,
                "difficulty": "0x0", "totalDifficulty": "0x0", "extraData": "0x",
                "size": "0x100", "gasLimit": hex(30_000_000), "gasUsed": "0x0",
                "timestamp": hex(now_ts), "baseFeePerGas": hex(1_000_000_000),
                "transactions": [], "uncles": [],
            }
        elif m == "eth_getLogs":
            flt = p[0] if p else {}
            topics = flt.get("topics") or []
            t0 = topics[0].lower() if topics and isinstance(topics[0], str) else ""
            if t0 == TOPIC_ACCESS_GRANTED.lower() and not rpc_state["poison_rotated"]:
                ag_data = "0x" + abi_encode(["uint256", "uint256"], [100, 10]).hex()
                res = [
                    {
                        "address": REG_ADDR, "blockHash": "0x" + "10" * 32, "blockNumber": hex(20),
                        "transactionHash": "0x" + "a1" * 32, "transactionIndex": "0x0", "logIndex": "0x0",
                        "removed": False,
                        "topics": [TOPIC_ACCESS_GRANTED, pad_u256_topic(1), pad_addr_topic(BUYER_REVERT), pad_u256_topic(now_ts + 86400)],
                        "data": ag_data,
                    },
                    {
                        "address": REG_ADDR, "blockHash": "0x" + "10" * 32, "blockNumber": hex(21),
                        "transactionHash": "0x" + "a2" * 32, "transactionIndex": "0x0", "logIndex": "0x1",
                        "removed": False,
                        "topics": [TOPIC_ACCESS_GRANTED, pad_u256_topic(1), pad_addr_topic(BUYER_EMPTY0X), pad_u256_topic(now_ts + 86400)],
                        "data": ag_data,
                    },
                ]
            elif t0 == TOPIC_ESCROW_DEP.lower() and not rpc_state["poison_rotated"]:
                ed_data = "0x" + abi_encode(["uint256"], [86400]).hex()
                res = [
                    {
                        "address": REG_ADDR, "blockHash": "0x" + "10" * 32, "blockNumber": hex(22),
                        "transactionHash": "0x" + "a3" * 32, "transactionIndex": "0x0", "logIndex": "0x0",
                        "removed": False,
                        "topics": [TOPIC_ESCROW_DEP, pad_u256_topic(1), pad_addr_topic(BUYER_TRUNC), pad_u256_topic(100)],
                        "data": ed_data,
                    },
                    {
                        "address": REG_ADDR, "blockHash": "0x" + "10" * 32, "blockNumber": hex(23),
                        "transactionHash": "0x" + "a4" * 32, "transactionIndex": "0x0", "logIndex": "0x1",
                        "removed": False,
                        "topics": [TOPIC_ESCROW_DEP, pad_u256_topic(1), pad_addr_topic(BUYER_POISON), pad_u256_topic(100)],
                        "data": ed_data,
                    },
                ]
            else:
                res = []
        elif m == "eth_call":
            tx = p[0]
            data_hex = (tx.get("data") or tx.get("input") or "0x")[2:].lower()
            sel = data_hex[:8]
            if sel == SEL_CAPSULE_DISP:
                res = "0x" + abi_encode(["address"], [WORKER.address]).hex()
            elif sel == SEL_GENOMIC_NFT:
                res = "0x" + abi_encode(["address"], [NFT_ADDR]).hex()
            elif sel == SEL_VALIDATE_CAP:
                res = "0x" + abi_encode(["bool"], [True]).hex()
            elif sel == SEL_GET_DATA:
                if rpc_state["fail_get_data"]:
                    body = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1), "error": {"code": -32000, "message": "temporary upstream timeout"}}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                res = "0x" + abi_encode(
                    ["(uint256,uint256,address,bytes32,string,string,string,uint256,uint256,uint8,uint256,uint256)"],
                    [(1, 1, OWNER_ADDR, b"\x01"*32, "QmRaw", "QmSum", "QmMeta", 100, 86400, 0, 0, now_ts - 100)],
                ).hex()
            elif sel == SEL_ESCROW:
                addr_arg = Web3.to_checksum_address("0x" + data_hex[-40:])
                if addr_arg.lower() in (BUYER_TRUNC.lower(), BUYER_POISON.lower()):
                    res = "0x" + abi_encode(
                        ["address","bool","bool","bool","address","uint256","uint256","uint256"],
                        [OWNER_ADDR, False, False, False, OWNER_ADDR, 100, now_ts - 50, 86400],
                    ).hex()
                else:
                    res = "0x" + abi_encode(
                        ["address","bool","bool","bool","address","uint256","uint256","uint256"],
                        [OWNER_ADDR, False, False, False, OWNER_ADDR, 0, 0, 0],
                    ).hex()
            elif sel == SEL_HAS_ACCESS:
                res = "0x" + abi_encode(["bool"], [True]).hex()
            elif sel == SEL_IS_WORKER:
                res = "0x" + abi_encode(["bool"], [True]).hex()
            elif sel == SEL_DISP_DIS:
                res = "0x" + abi_encode(["bool"], [False]).hex()
            elif sel == SEL_PUBKEY:
                addr_arg = Web3.to_checksum_address("0x" + data_hex[-40:])
                if addr_arg.lower() == BUYER_TRUNC.lower():
                    res = "0x" + TRUNC_68B.hex()
                elif addr_arg.lower() == BUYER_REVERT.lower():
                    res = "0x" + EVM_REVERT_PAYLOAD.hex()
                elif addr_arg.lower() == BUYER_EMPTY0X.lower():
                    res = "0x"
                elif addr_arg.lower() == BUYER_POISON.lower():
                    if rpc_state["poison_rotated"]:
                        res = "0x" + abi_encode(["bytes"], [VALID_PEM.encode("utf-8")]).hex()
                    else:
                        res = "0x" + POISON_ABI.hex()
                else:
                    res = "0x" + GENUINE_EMPTY_ABI.hex()
            elif sel == SEL_BUYER_CAP:
                res = "0x" + abi_encode(["bytes"], [b""]).hex()
            else:
                res = "0x" + ("00" * 32)
        elif m == "eth_getTransactionCount":
            res = hex(rpc_state["tx_count"])
        elif m == "eth_estimateGas":
            res = hex(400_000)
        elif m == "eth_maxPriorityFeePerGas":
            res = hex(1_000_000_000)
        elif m == "eth_gasPrice":
            res = hex(2_000_000_000)
        elif m == "eth_sendRawTransaction":
            rpc_state["tx_count"] += 1
            res = "0x" + hex(rpc_state["tx_count"])[2:].zfill(64)
        elif m == "eth_getTransactionReceipt":
            res = {
                "transactionHash": p[0], "transactionIndex": "0x0",
                "blockHash": "0x" + "26" * 32, "blockNumber": hex(rpc_state["block_num"]),
                "from": WORKER.address, "to": REG_ADDR,
                "cumulativeGasUsed": hex(300_000), "gasUsed": hex(300_000),
                "contractAddress": None, "logs": [], "logsBloom": "0x" + "00" * 256, "status": "0x1",
            }
        else:
            res = "0x0"
        body = json.dumps({"jsonrpc": "2.0", "id": req.get("id", 1), "result": res}).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

srv = socketserver.TCPServer(("127.0.0.1", 0), Stage1RpcHandler)
port = srv.server_address[1]
t = threading.Thread(target=srv.serve_forever, daemon=True)
t.start()
try:
    with tempfile.TemporaryDirectory() as td:
        vault_path = os.path.join(td, "vault.json")
        vkey_path = os.path.join(td, "dispatcher_vault.key")
        cp_path = os.path.join(td, "cp.json")
        vkey = os.urandom(32)
        with open(vkey_path, "w", encoding="utf-8") as kf:
            kf.write(vkey.hex())
        nonce12 = os.urandom(12)
        env_hex = (nonce12 + AESGCM(vkey).encrypt(nonce12, bytes.fromhex(SEED_AES_HEX), None)).hex()
        with open(vault_path, "w", encoding="utf-8") as vf:
            json.dump({"vaultVersion": 2, "seeds": [{"dataId": 1, "encryptedKeyEnvelopeHex": env_hex}]}, vf)
        env = dict(os.environ)
        env["DISPATCHER_PRIVATE_KEY"] = WORKER.key.hex()
        env["GENOMICS_REGISTRY_ADDRESS"] = REG_ADDR
        # Cycle 1: transient faults stay in pendingOrders (0 quarantine); genuine 0xff escrow buyer quarantined with isEscrow=True
        proc1 = subprocess.run(
            [
                sys.executable, os.path.abspath("scripts/demo/capsule_dispatcher.py"),
                "--rpc-url", f"http://127.0.0.1:{port}",
                "--registry-address", REG_ADDR,
                "--vault-file", vault_path,
                "--checkpoint", cp_path,
                "--deployed-block", "1",
                "--from-block", "1",
                "--max-cycles", "1",
                "--no-verify-ipfs-artifacts",
            ],
            env=env, capture_output=True, text=True, timeout=30,
        )
        assert proc1.returncode == 0, f"Cycle 1 failed: {proc1.stdout}\n{proc1.stderr}"
        cp1 = json.load(open(cp_path, "r", encoding="utf-8"))
        for b_addr in (BUYER_TRUNC, BUYER_REVERT, BUYER_EMPTY0X):
            k = f"1:{b_addr.lower()}"
            assert k in cp1["pendingOrders"], f"{k} MUST stay in pendingOrders on transient eth_call fault!"
            assert k not in cp1["quarantined"], f"{k} MUST NOT be falsely quarantined!"
        kp = f"1:{BUYER_POISON.lower()}"
        assert kp in cp1["quarantined"], f"{kp} genuine 0xff MUST be quarantined"
        assert cp1["quarantined"][kp].get("isEscrow") is True, f"Quarantined escrow entry MUST preserve isEscrow=True, got {cp1['quarantined'][kp]}"

        # Verify load_checkpoint preserves isEscrow=True on quarantined records
        reloaded = cd.load_checkpoint(cp_path, chain_id=31337, registry_address=REG_ADDR)
        assert reloaded["quarantined"][kp].get("isEscrow") is True

        # Cycle 1b: Transient getGenomicData RPC fault while kp is quarantined MUST NOT duplicate kp into pendingOrders!
        rpc_state["fail_get_data"] = True
        rpc_state["block_num"] = 26
        proc1b = subprocess.run(
            [
                sys.executable, os.path.abspath("scripts/demo/capsule_dispatcher.py"),
                "--rpc-url", f"http://127.0.0.1:{port}",
                "--registry-address", REG_ADDR,
                "--vault-file", vault_path,
                "--checkpoint", cp_path,
                "--deployed-block", "1",
                "--max-cycles", "1",
                "--no-verify-ipfs-artifacts",
            ],
            env=env, capture_output=True, text=True, timeout=30,
        )
        assert proc1b.returncode == 0, f"Cycle 1b failed: {proc1b.stdout}\n{proc1b.stderr}"
        cp1b = json.load(open(cp_path, "r", encoding="utf-8"))
        assert kp in cp1b["quarantined"] and cp1b["quarantined"][kp].get("isEscrow") is True
        assert kp not in cp1b["pendingOrders"], "Quarantined order MUST NOT be duplicated into pendingOrders on transient getGenomicData error!"

        # Cycle 2: BUYER_POISON rotates to valid RSA key (no new EscrowDeposited log in block 27) -> auto-unquarantined & delivered with isEscrow=True!
        rpc_state["fail_get_data"] = False
        rpc_state["poison_rotated"] = True
        rpc_state["block_num"] = 27
        proc2 = subprocess.run(
            [
                sys.executable, os.path.abspath("scripts/demo/capsule_dispatcher.py"),
                "--rpc-url", f"http://127.0.0.1:{port}",
                "--registry-address", REG_ADDR,
                "--vault-file", vault_path,
                "--checkpoint", cp_path,
                "--deployed-block", "1",
                "--max-cycles", "1",
                "--no-verify-ipfs-artifacts",
            ],
            env=env, capture_output=True, text=True, timeout=30,
        )
        assert proc2.returncode == 0, f"Cycle 2 failed: {proc2.stdout}\n{proc2.stderr}"
        cp2 = json.load(open(cp_path, "r", encoding="utf-8"))
        assert kp not in cp2["quarantined"], "Rotated buyer MUST be auto-unquarantined"
        assert kp in cp2["dispatchedKeys"], "Rotated buyer MUST be delivered"
        assert cp2["dispatchedKeys"][kp].get("isEscrow") is True, "Delivered unquarantined escrow buyer MUST preserve isEscrow=True"
finally:
    srv.shutdown()
    srv.server_close()

print("R4_01_OK")
`;
    const out = execFileSync(resolvePythonBin(), ["-"], { input: pyR401, encoding: "utf8", timeout: 60000 });
    expect(out).to.include("R4_01_OK");
  });

  // =========================================================================
  // R4-02 [B3-L1]: Sub-1-Gwei L2 --max-fee-gwei Support (No 1-Gwei Self-Deadlock; Real Spikes Still Halted)
  // =========================================================================
  it("R4-02: build_fee_params & Stage-0 RBF support sub-1-gwei L2 caps (0.1/0.05/0.001 gwei) without self-deadlock while halting on genuine fee spikes", async function () {
    const pyR402 = String.raw`
import os, sys, tempfile, time
from web3 import Web3

sys.path.insert(0, os.path.abspath("scripts/demo"))
import capsule_dispatcher as cd

WORKER = Web3.to_checksum_address("0x" + "11" * 20)
OWNER = Web3.to_checksum_address("0x" + "22" * 20)
BUYER = Web3.to_checksum_address("0x" + "33" * 20)
REG = Web3.to_checksum_address("0x" + "44" * 20)

class L2Eth:
    def __init__(self, base_fee, prio_fee, fail_prio=False):
        self._base = base_fee
        self._prio = prio_fee
        self._fail_prio = fail_prio
        self.sent = []
        self.chain_id = 84532
    def get_block(self, _blk):
        return {"number": 100, "baseFeePerGas": self._base}
    @property
    def max_priority_fee(self):
        if self._fail_prio:
            raise RuntimeError("eth_maxPriorityFeePerGas unsupported")
        return self._prio
    def get_transaction_receipt(self, _h):
        return None
    def get_transaction_count(self, _addr, _blk="latest"):
        return 5
    def send_transaction(self, tx):
        self.sent.append(tx)
        return b"\xcc" * 32
    def wait_for_transaction_receipt(self, h, timeout=5):
        return {"status": 1, "transactionHash": h, "gasUsed": 250_000}

class MockL2W3:
    def __init__(self, base_fee, prio_fee, fail_prio=False):
        self.eth = L2Eth(base_fee, prio_fee, fail_prio=fail_prio)
    @staticmethod
    def to_wei(v, u):
        return Web3.to_wei(v, u)

class DummyTxFn:
    def estimate_gas(self, _p):
        return 300_000
    def build_transaction(self, params):
        return dict(params)

# 1. Sub-1-gwei AND exact 1.0..1.5 gwei tight L2 caps (normal RPC, RPC failure, 0-tip RPC, and 1-wei 1.25x bump)
cases = [
    (int(0.005 * 1e9), int(0.01 * 1e9), int(0.1 * 1e9)),
    (int(0.005 * 1e9), int(0.01 * 1e9), int(0.05 * 1e9)),
    (int(0.0001 * 1e9), int(0.0002 * 1e9), int(0.001 * 1e9)),
    (int(0.005 * 1e9), int(0.01 * 1e9), int(1.0 * 1e9)),
    (int(0.3 * 1e9), int(0.01 * 1e9), int(1.5 * 1e9)),
]
for base_f, prio_f, cap in cases:
    for fail_p in (False, True):
        for test_prio in ([prio_f, 0] if not fail_p else [prio_f]):
            for bump in (1.0, 1.25):
                w3_l2 = MockL2W3(base_f, test_prio, fail_prio=fail_p)
                fees = cd.build_fee_params(w3_l2, bump_factor=bump, base_fee_override=base_f, max_fee_wei=cap)
                ok, msg = cd.validate_fee_params_ceiling(fees, cap)
                assert ok, f"base={base_f} prio={test_prio} fail={fail_p} bump={bump} cap={cap} failed: {fees} ({msg})"
                assert 1 <= fees["maxPriorityFeePerGas"] <= fees["maxFeePerGas"] <= cap

# 1b. Ultra-low 1-wei RPC tip MUST strictly bump to >= 2 wei on 1.25x Stage-1 retry (never truncate to 1)
w3_1wei = MockL2W3(int(0.0001 * 1e9), 1)
fees_1wei = cd.build_fee_params(w3_1wei, bump_factor=1.25, base_fee_override=int(0.0001 * 1e9), max_fee_wei=int(0.001 * 1e9))
assert fees_1wei["maxPriorityFeePerGas"] >= 2, f"1-wei tip * 1.25 must bump to >= 2 wei, got {fees_1wei}"
assert cd.validate_fee_params_ceiling(fees_1wei, int(0.001 * 1e9))[0]

# 2. Genuine baseFee > cap spike AND genuine RPC max_priority_fee > cap spike MUST STILL fail ceiling & halt in waiting_fee_cap
w3_base_spike = MockL2W3(int(0.2 * 1e9), int(0.01 * 1e9))
cap_01 = int(0.1 * 1e9)
fees_spike = cd.build_fee_params(w3_base_spike, bump_factor=1.0, base_fee_override=int(0.2 * 1e9), max_fee_wei=cap_01)
ok_sp, _ = cd.validate_fee_params_ceiling(fees_spike, cap_01)
assert not ok_sp, f"Genuine baseFee=0.2 gwei > cap=0.1 gwei MUST be rejected! got {fees_spike}"

w3_prio_spike = MockL2W3(int(0.005 * 1e9), int(0.2 * 1e9))
fees_pspike = cd.build_fee_params(w3_prio_spike, bump_factor=1.0, base_fee_override=int(0.005 * 1e9), max_fee_wei=cap_01)
ok_psp, _ = cd.validate_fee_params_ceiling(fees_pspike, cap_01)
assert not ok_psp, f"Genuine RPC prio=0.2 gwei > cap=0.1 gwei MUST be rejected! got {fees_pspike}"

# 3. Stage-0 RBF on sub-1-gwei & exact 1.0..1.5 gwei L2 caps (incl. legacy->1559) succeeds with >=1.15x bump & <= cap, while baseFee spike halts
with tempfile.TemporaryDirectory() as td:
    for idx, (base_f, prio_f, cap) in enumerate(cases):
        w3_rbf = MockL2W3(base_f, prio_f)
        ok_key = f"1:{BUYER.lower()}"
        prev_max = base_f * 2 + prio_f
        cp = {
            "chainId": 84532, "registryAddress": REG.lower(), "genesisHash": "",
            "lastBlock": 10, "pendingOrders": {
                ok_key: {
                    "dataId": 1, "buyer": BUYER, "isEscrow": False,
                    "inFlightTxHash": "0x" + "aa" * 32, "inFlightNonce": 5,
                    "inFlightGasLimit": 400_000, "inFlightMaxFeePerGas": prev_max,
                    "inFlightMaxPriorityFeePerGas": prio_f, "inFlightPubkeyHash": "h1",
                }
            }, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {},
        }
        st, _ = cd.reconcile_inflight_tx(
            w3=w3_rbf, worker_account=WORKER, private_key=None,
            order_key=ok_key, data_id=1, buyer=BUYER,
            checkpoint=cp, checkpoint_file=os.path.join(td, f"rbf_{idx}.json"), saved_block=10,
            max_gas_limit=3_000_000, max_fee_wei=cap, receipt_timeout=5.0,
            error_selector_map={}, max_rotations_per_hour=20,
            build_tx_fn=lambda: (DummyTxFn(), "h1"),
            base_fee_override=base_f, chain_id=84532,
        )
        assert st == "mined_ok", f"Sub/tight-gwei RBF case {idx} expected mined_ok, got {st}"
        assert len(w3_rbf.eth.sent) == 1
        tx = w3_rbf.eth.sent[0]
        assert tx["maxPriorityFeePerGas"] >= (prio_f * 115 + 99) // 100
        assert tx["maxFeePerGas"] >= (prev_max * 115 + 99) // 100
        assert tx["maxPriorityFeePerGas"] <= tx["maxFeePerGas"] <= cap

    # Legacy Type-0 checkpoint -> EIP-1559 RBF at both 0.05 gwei and exact 1.0 gwei
    for leg_idx, leg_cap in enumerate((int(0.05 * 1e9), int(1.0 * 1e9))):
        w3_leg = MockL2W3(int(0.005 * 1e9), int(0.01 * 1e9))
        ok_key = f"1:{BUYER.lower()}"
        cp_leg = {
            "chainId": 84532, "registryAddress": REG.lower(), "genesisHash": "",
            "lastBlock": 10, "pendingOrders": {
                ok_key: {
                    "dataId": 1, "buyer": BUYER, "isEscrow": False,
                    "inFlightTxHash": "0x" + "ab" * 32, "inFlightNonce": 5,
                    "inFlightGasLimit": 400_000, "inFlightGasPrice": int(0.02 * 1e9),
                    "inFlightPubkeyHash": "h1",
                }
            }, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {},
        }
        st_leg, _ = cd.reconcile_inflight_tx(
            w3=w3_leg, worker_account=WORKER, private_key=None,
            order_key=ok_key, data_id=1, buyer=BUYER,
            checkpoint=cp_leg, checkpoint_file=os.path.join(td, f"rbf_leg_{leg_idx}.json"), saved_block=10,
            max_gas_limit=3_000_000, max_fee_wei=leg_cap, receipt_timeout=5.0,
            error_selector_map={}, max_rotations_per_hour=20,
            build_tx_fn=lambda: (DummyTxFn(), "h1"),
            base_fee_override=int(0.005 * 1e9), chain_id=84532,
        )
        assert st_leg == "mined_ok", f"Legacy->1559 RBF cap={leg_cap} expected mined_ok, got {st_leg}"
        assert w3_leg.eth.sent[0]["maxFeePerGas"] <= leg_cap

    # Stage-0 RBF with genuine baseFee=0.2 gwei > cap=0.1 gwei MUST halt in waiting_fee_cap
    cp_sp = {
        "chainId": 84532, "registryAddress": REG.lower(), "genesisHash": "",
        "lastBlock": 10, "pendingOrders": {
            f"1:{BUYER.lower()}": {
                "dataId": 1, "buyer": BUYER, "isEscrow": False,
                "inFlightTxHash": "0x" + "aa" * 32, "inFlightNonce": 5,
                "inFlightGasLimit": 400_000, "inFlightMaxFeePerGas": int(0.02 * 1e9),
                "inFlightMaxPriorityFeePerGas": int(0.01 * 1e9), "inFlightPubkeyHash": "h1",
            }
        }, "dispatchedKeys": {}, "quarantined": {}, "rotationHistory": {},
    }
    st_sp, _ = cd.reconcile_inflight_tx(
        w3=w3_base_spike, worker_account=WORKER, private_key=None,
        order_key=f"1:{BUYER.lower()}", data_id=1, buyer=BUYER,
        checkpoint=cp_sp, checkpoint_file=os.path.join(td, "rbf_spike.json"), saved_block=10,
        max_gas_limit=3_000_000, max_fee_wei=cap_01, receipt_timeout=5.0,
        error_selector_map={}, max_rotations_per_hour=20,
        build_tx_fn=lambda: (DummyTxFn(), "h1"),
        base_fee_override=int(0.2 * 1e9), chain_id=84532,
    )
    assert st_sp == "waiting_fee_cap" and len(w3_base_spike.eth.sent) == 0

# 4. Backward compatibility: omitting max_fee_wei or >=1 gwei keeps >=1 gwei floor
w3_l1 = MockL2W3(int(1 * 1e9), int(0.1 * 1e9))
fees_l1 = cd.build_fee_params(w3_l1, bump_factor=1.0, base_fee_override=int(1 * 1e9))
assert fees_l1["maxPriorityFeePerGas"] >= int(1e9)

print("R4_02_OK")
`;
    const out = execFileSync(resolvePythonBin(), ["-"], { input: pyR402, encoding: "utf8", timeout: 40000 });
    expect(out).to.include("R4_02_OK");
  });

  // =========================================================================
  // R4-03 [R3-NEW-L1]: Trailing /ipfs & /v1/ipfs Normalization Across kubo_client.js, pinata_uploader.js & Live HTTP
  // =========================================================================
  it("R4-03: strips trailing /ipfs and /v1/ipfs across isLocalRawKuboGateway, uploadToPrivateGateway & fetchFromKuboGateway while preserving /ipfs-gw", async function () {
    const {
      stripTrailingIpfsGatewaySuffix,
      normalizeKuboGatewayEndpoint,
    } = await import("../ipfs/kubo_client.js");
    const pinataMod = await import("../ipfs/pinata_uploader.js");
    const {
      selectActiveIpfsEndpoint,
      resolveIpfsGatewayProbeUrls,
    } = await import("../frontend/src/utils/asyncResilience.js");

    expect(pinataMod.stripTrailingIpfsGatewaySuffix).to.equal(stripTrailingIpfsGatewaySuffix);
    expect(pinataMod.normalizeKuboGatewayEndpoint).to.equal(normalizeKuboGatewayEndpoint);

    // 1. Unit parity for /ipfs, /ipfs/, /v1/ipfs, /V1/IPFS/, query/hash, scheme-less, invalid /ipfs-gw/ipfs & /ipfs-gw preservation
    expect(stripTrailingIpfsGatewaySuffix("http://127.0.0.1:8080/ipfs")).to.equal("http://127.0.0.1:8080");
    expect(stripTrailingIpfsGatewaySuffix("http://127.0.0.1:8080/ipfs/")).to.equal("http://127.0.0.1:8080");
    expect(stripTrailingIpfsGatewaySuffix("http://127.0.0.1:8080/v1/ipfs")).to.equal("http://127.0.0.1:8080");
    expect(stripTrailingIpfsGatewaySuffix("http://127.0.0.1:8080/V1/IPFS/")).to.equal("http://127.0.0.1:8080");
    expect(stripTrailingIpfsGatewaySuffix("http://127.0.0.1:8080/ipfs?format=raw")).to.equal("http://127.0.0.1:8080");
    expect(stripTrailingIpfsGatewaySuffix("http://127.0.0.1:8080/v1/ipfs#frag")).to.equal("http://127.0.0.1:8080");
    expect(stripTrailingIpfsGatewaySuffix("https://gateway.example/v1/ipfs/")).to.equal("https://gateway.example");
    expect(stripTrailingIpfsGatewaySuffix("https://gateway.example/proxy/v1/ipfs/")).to.equal("https://gateway.example/proxy");
    expect(stripTrailingIpfsGatewaySuffix("/ipfs-gw")).to.equal("/ipfs-gw");
    expect(stripTrailingIpfsGatewaySuffix("/ipfs-gw/")).to.equal("/ipfs-gw");
    expect(stripTrailingIpfsGatewaySuffix("/ipfs-gw/ipfs")).to.equal("/ipfs-gw/ipfs");

    expect(isLocalRawKuboGateway("http://127.0.0.1:8080/ipfs")).to.equal(true);
    expect(isLocalRawKuboGateway("http://127.0.0.1:8080/ipfs/")).to.equal(true);
    expect(isLocalRawKuboGateway("http://127.0.0.1:8080/v1/ipfs")).to.equal(true);
    expect(isLocalRawKuboGateway("http://127.0.0.1:8080/V1/IPFS/")).to.equal(true);
    expect(isLocalRawKuboGateway("http://127.0.0.1:8080/ipfs?format=raw")).to.equal(true);
    expect(isLocalRawKuboGateway("http://127.0.0.1:8080/v1/ipfs#frag")).to.equal(true);
    expect(isLocalRawKuboGateway("127.0.0.1:8080/ipfs")).to.equal(true);
    expect(isLocalRawKuboGateway("http://[::1]:8080/ipfs")).to.equal(true);
    expect(isLocalRawKuboGateway("http://localhost:8080/ipfs")).to.equal(true);
    expect(isLocalRawKuboGateway("/ipfs-gw")).to.equal(true);
    expect(isLocalRawKuboGateway("/ipfs-gw/ipfs")).to.equal(false);
    expect(normalizeKuboGatewayEndpoint("/ipfs-gw/ipfs", null)).to.equal(null);
    expect(isLocalRawKuboGateway("javascript:alert(1)/ipfs")).to.equal(false);
    expect(isLocalRawKuboGateway("http://127.0.0.1:8080/ipfs/../../evil")).to.equal(false);
    expect(isLocalRawKuboGateway("http://127.0.0.1:8090/ipfs")).to.equal(false);
    expect(isLocalRawKuboGateway("https://gateway.example/v1/ipfs")).to.equal(false);

    expect(
      selectActiveIpfsEndpoint({
        kuboGateway: "http://127.0.0.1:8080/ipfs",
        kuboRpc: "http://127.0.0.1:5001",
        isLocalRawKuboGatewayFn: isLocalRawKuboGateway,
      })
    ).to.deep.equal({
      isPrivateGateway: false,
      activeIpfsEndpoint: "http://127.0.0.1:5001",
    });
    expect(
      resolveIpfsGatewayProbeUrls("http://127.0.0.1:8080/ipfs?format=raw", {
        isBrowserLocalOrigin: true,
        isLocalRawKuboGatewayFn: isLocalRawKuboGateway,
      })
    ).to.deep.equal([
      "/ipfs-gw/ipfs/QmUNLLsPACCz1vLxQVkXqqLX5R1X345qqfHbsf67hvA3Nn?format=raw",
      "http://127.0.0.1:8080/ipfs/QmUNLLsPACCz1vLxQVkXqqLX5R1X345qqfHbsf67hvA3Nn?format=raw",
    ]);
    const web3CtxSrc = fs.readFileSync(path.resolve("frontend/src/context/Web3Context.jsx"), "utf8");
    expect(web3CtxSrc).to.include("normalizeKuboGatewayEndpoint(rawGw, null)");
    expect(web3CtxSrc).to.include("stripTrailingIpfsGatewaySuffix(kuboGateway)");

    // 2. Live ephemeral 127.0.0.1:0 HTTP test verifying exact POST /api/v0/upload & GET /ipfs/<cid> routes
    // IPFS-05: Compute authentic CIDv0 from TEST_PAYLOAD so local CID recomputation invariant passes
    const TEST_PAYLOAD = new Uint8Array([0x47, 0x4e, 0x43, 0x32, 0x01, 0x02, 0x03, 0x04]);
    const TEST_CID = await computeIpfsCidV0(TEST_PAYLOAD);
    const recorded = [];
    const server = http.createServer((req, res) => {
      recorded.push({ method: req.method, url: req.url });
      if (req.method === "POST" && req.url === "/api/v0/upload") {
        const chunks = [];
        req.on("data", (c) => chunks.push(c));
        req.on("end", () => {
          const total = Buffer.concat(chunks).length;
          res.writeHead(200, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ cid: TEST_CID, size: total }));
        });
        return;
      }
      if (req.method === "GET" && req.url === `/ipfs/${TEST_CID}`) {
        res.writeHead(200, { "Content-Type": "application/octet-stream" });
        res.end(Buffer.from(TEST_PAYLOAD));
        return;
      }
      res.writeHead(404, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ error: `unexpected route ${req.method} ${req.url}` }));
    });
    await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
    const { port } = server.address();
    try {
      const [signer] = await ethers.getSigners();
      const dummyReg = "0x" + "55".repeat(20);
      for (const suffix of ["/ipfs", "/ipfs/", "/v1/ipfs", "/v1/ipfs/"]) {
        const gwUrl = `http://127.0.0.1:${port}${suffix}`;
        const upRes = await uploadToPrivateGateway(TEST_PAYLOAD, "sample.enc", "application/octet-stream", {
          customGateway: gwUrl,
          signer,
          registryAddress: dummyReg,
          chainId: 31337,
        });
        expect(upRes, `upload failed for ${gwUrl}`).to.not.equal(null);
        expect(upRes.cid).to.equal(TEST_CID);
        expect(upRes.pinnedOn).to.equal("private-gateway");

        const fetched = await fetchFromKuboGateway(TEST_CID, gwUrl);
        expect(fetched, `fetch failed for ${gwUrl}`).to.be.instanceOf(Uint8Array);
        expect(Buffer.from(fetched).equals(Buffer.from(TEST_PAYLOAD))).to.equal(true);
      }
      expect(recorded).to.have.lengthOf(8);
      for (let i = 0; i < recorded.length; i += 2) {
        expect(recorded[i]).to.deep.equal({ method: "POST", url: "/api/v0/upload" });
        expect(recorded[i + 1]).to.deep.equal({ method: "GET", url: `/ipfs/${TEST_CID}` });
      }
    } finally {
      await new Promise((resolve) => server.close(resolve));
    }
  });

  // =========================================================================
  // R4-04 [L-I18N-01]: Complete EN/VI Localization Across vcfParser, PRESET_CATALOG & DragDropMintingStudio
  // =========================================================================
  it("R4-04: parseVcfMetadata(en) emits 0 Vietnamese diacritics across all formats/cohorts and DragDropMintingStudio localizes default trait, presets & royalty option", async function () {
    const { PRESET_CATALOG } = await import("../frontend/src/services/vcf/presetCatalog.js");
    const viDiacriticRe = /[ÀÁÂÃÈÉÊÌÍÒÓÔÕÙÚĂĐĨŨƠàáâãèéêìíòóôõùúăđĩũơƯĂẠẢẤẦẨẪẬẮẰẲẴẶẸẺẼỀỀỂưăạảấầẩẫậắằẳẵặẹẻẽềềểỄỆỈỊỌỎỐỒỔỖỘỚỜỞỠỢỤỦỨỪễệỉịọỏốồổỗộớờởỡợụủứừỬỮỰỲỴÝỶỸửữựỳỵỷỹ]/;

    const parserFixtures = [
      ["fastq", "@SEQ1\nACGTACGT\n+\nIIIIIIII\n", "reads.fastq"],
      ["fasta_mito", ">chrM Homo sapiens mitochondrion\nACGTACGT\n", "chrM.fa"],
      ["fasta_contig", ">chr12 Homo sapiens\nACGTACGT\n", "chr12.fasta"],
      ["khv", "##fileformat=VCFv4.2\n##source=1000Genomes_Phase3_KHV_WGS\n", "KHV_chr12.vcf"],
      ["actn3", "##fileformat=VCFv4.2\nchr11\t66560624\trs1815739\tC\tT\n", "actn3.vcf"],
      ["herc2", "##fileformat=VCFv4.2\nchr15\t28120472\trs12913832\tA\tG\n", "herc2.vcf"],
      ["tas2r38", "##fileformat=VCFv4.2\nchr7\t141972905\trs713598\tG\tC\n", "tas2r38.vcf"],
      ["edar", "##fileformat=VCFv4.2\nchr2\t108897145\trs3827760\tT\tC\n", "edar.vcf"],
      ["aldh2", "##fileformat=VCFv4.2\nchr12\t111803962\trs671\tG\tA\n", "aldh2.vcf"],
      ["lct", "##fileformat=VCFv4.2\nchr2\t135851076\trs4988235\tC\tT\n", "lct.vcf"],
      ["abcc11", "##fileformat=VCFv4.2\nchr16\t48224287\trs17822931\tG\tA\n", "abcc11.vcf"],
      ["cyp1a2", "##fileformat=VCFv4.2\nchr15\t74749576\trs762551\tA\tC\n", "cyp1a2.vcf"],
      ["na12878", "##fileformat=VCFv4.2\nchr20\t10000\t.\tA\tG\n", "NA12878_chr20.vcf"],
      ["gvcf", "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\nchr1\t100\t.\tA\t<NON_REF>\t.\t.\tEND=200\n", "sample.gvcf"],
      ["generic_vcf", "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\nchr7\t55249071\trs999999\tC\tT\t99\tPASS\t.\n", "generic.vcf"],
    ];

    for (const [label, content, filename] of parserFixtures) {
      const enRes = parseVcfMetadata(content, filename, "en");
      const viRes = parseVcfMetadata(content, filename, "vi");
      expect(enRes.detectedGene, `${label} EN detectedGene`).to.be.a("string").and.not.empty;
      expect(enRes.detectedTrait, `${label} EN detectedTrait`).to.be.a("string").and.not.empty;
      expect(viDiacriticRe.test(enRes.detectedGene), `${label} EN detectedGene leaked Vietnamese: ${enRes.detectedGene}`).to.equal(false);
      expect(viDiacriticRe.test(enRes.detectedTrait), `${label} EN detectedTrait leaked Vietnamese: ${enRes.detectedTrait}`).to.equal(false);
      expect(viDiacriticRe.test(`${viRes.detectedGene} ${viRes.detectedTrait}`), `${label} VI must return Vietnamese`).to.equal(true);
    }

    // All 13 presets must have clean EN traitEn (0 Vietnamese diacritics) and non-empty VI traitVi
    const presets = Object.values(PRESET_CATALOG);
    expect(presets).to.have.lengthOf(13);
    for (const p of presets) {
      expect(p.traitEn, `preset ${p.id} missing traitEn`).to.be.a("string").and.not.empty;
      expect(p.traitVi, `preset ${p.id} missing traitVi`).to.be.a("string").and.not.empty;
      expect(viDiacriticRe.test(p.traitEn), `preset ${p.id} traitEn leaked Vietnamese: ${p.traitEn}`).to.equal(false);
    }

    // DragDropMintingStudio source assertions for all 3 sites + full uploaded/parsed toggle sync
    const studioSrc = fs.readFileSync(path.resolve("frontend/src/features/donor/DragDropMintingStudio.jsx"), "utf8");
    expect(studioSrc).to.include("DEFAULT_TRAIT_EN");
    expect(studioSrc).to.include("DEFAULT_TRAIT_VI");
    expect(studioSrc).to.include('lang === "en" ? DEFAULT_TRAIT_EN : DEFAULT_TRAIT_VI');
    expect(studioSrc).to.include("langRef.current");
    expect(studioSrc).to.include("parseVcfMetadata(content, filename, activeLang)");
    expect(studioSrc).to.include('parseVcfMetadata("", file.name, activeLang)');
    expect(studioSrc).to.include("parseVcfMetadata(auto.fileContent, auto.fileName, lang)");
    expect(studioSrc).to.include("preset.traitEn || preset.titleEn");
    expect(studioSrc).to.include('t("royaltyDefaultLabel")');
    expect(studioSrc).to.not.include("1000 bps — Default");
    expect(enLocale.royaltyDefaultLabel).to.equal("Default");
    expect(viLocale.royaltyDefaultLabel).to.equal("Mặc định");
  });

  // =========================================================================
  // R4-05 [B3-I1]: GenomicZkVerifier Rejects Whitespace-Only traitDescription on Live EVM
  // =========================================================================
  it("R4-05: GenomicZkVerifier.createZkBounty reverts on whitespace/DEL-only traitDescription while accepting valid UTF-8", async function () {
    const [deployer, sponsor] = await ethers.getSigners();
    const TokenF = await ethers.getContractFactory("GenomicToken");
    const token = await TokenF.deploy(deployer.address);
    await token.waitForDeployment();

    const ZkF = await ethers.getContractFactory("GenomicZkVerifier");
    const zk = await ZkF.deploy(token.target);
    await zk.waitForDeployment();
    await zk.connect(deployer).setRequireLabAttestation(false);

    const reward = ethers.parseUnits("10", 18);
    await token.transfer(sponsor.address, ethers.parseUnits("500", 18));
    await token.connect(sponsor).approve(zk.target, ethers.MaxUint256);

    const traitId = ethers.keccak256(ethers.toUtf8Bytes("ALDH2_RS671_WS_TEST"));
    for (const badDesc of [" ", "   ", "\t\n ", "\r\t\n", "\x7f", " \x7f\t"]) {
      let reverted = false;
      try {
        await zk.connect(sponsor).createZkBounty(traitId, badDesc, reward, 1, 3600);
      } catch (err) {
        reverted = true;
        expect(String(err)).to.include("InvalidBountyParameters");
      }
      expect(reverted, `createZkBounty MUST revert on whitespace-only ${JSON.stringify(badDesc)}`).to.equal(true);
    }

    // Valid non-whitespace ASCII & UTF-8 descriptions succeed
    await expect(zk.connect(sponsor).createZkBounty(traitId, "  ALDH2 Alcohol Metabolism", reward, 1, 3600))
      .to.emit(zk, "ZkBountyCreated");
    await expect(zk.connect(sponsor).createZkBounty(traitId, "Chuyển hóa cồn ALDH2 rs671", reward, 1, 3600))
      .to.emit(zk, "ZkBountyCreated");
  });
});
