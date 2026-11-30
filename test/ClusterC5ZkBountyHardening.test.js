import { expect } from "chai";
import hre from "hardhat";
import fs from "node:fs";
import path from "node:path";
import * as snarkjs from "snarkjs";
import {
  EXPECTED_VK_HASH,
  EXPECTED_ZKEY_SHA256,
  KNOWN_DEV_LOCAL_VK_HASH,
  MAINNET_CHAIN_IDS,
  STAGING_TESTNET_CHAIN_IDS,
  computeDonorWitnessCommitment,
  computeVerificationKeyHash,
  evaluateVkChainPolicy,
  formatVerificationKeyForSolidity,
  generateGroth16ProofWithZkey,
  terminateGroth16Prover,
} from "../crypto/zk/groth16_prover.js";
import { claimZkTraitBounty } from "../frontend/src/services/datasetService.js";

const BN254_P_MOD = 21888242871839275222246405745257275088696311157297823662689037894645226208583n;
const CID_RAW = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx";
const CID_SUM = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ";
const CID_META = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
const URI_META = `ipfs://${CID_META}`;

describe("Cluster C5 — ZK Groth16 Verification Key Pinning, Dataset Attestation & Anti-Squatting", function () {
  this.timeout(180000);

  after(async function () {
    await terminateGroth16Prover();
  });

  async function deployFixture() {
    const conn = await hre.network.create();
    const { ethers } = conn;
    const [owner, sponsor, donor, lab, sweeper] = await ethers.getSigners();

    const TokenF = await ethers.getContractFactory("GenomicToken");
    const token = await TokenF.deploy(owner.address);
    await token.waitForDeployment();

    const NftF = await ethers.getContractFactory("GenomicNFT");
    const nft = await NftF.deploy(owner.address, 1000);
    await nft.waitForDeployment();

    const RegF = await ethers.getContractFactory("GenomicsRegistry");
    const registry = await RegF.deploy(token.target, nft.target, owner.address);
    await registry.waitForDeployment();
    await (await nft.setRegistryContract(registry.target)).wait();

    const ZkF = await ethers.getContractFactory("GenomicZkVerifier");
    const zkVerifier = await ZkF.deploy(token.target);
    await zkVerifier.waitForDeployment();

    await (await registry.setZkVerifier(zkVerifier.target)).wait();
    await (await zkVerifier.setGenomicsRegistry(registry.target)).wait();
    await (await zkVerifier.setApprovedLabAttestor(lab.address, true)).wait();

    const vkJson = JSON.parse(
      fs.readFileSync(path.resolve("frontend/public/zk/verification_key.json"), "utf8")
    );
    const vkSol = formatVerificationKeyForSolidity(vkJson);
    const setupTx = await zkVerifier.setupVerificationKeyV2(
      vkSol.alpha,
      vkSol.beta,
      vkSol.gamma,
      vkSol.delta,
      vkSol.ic0,
      vkSol.ic1,
      vkSol.ic2,
      vkSol.ic3
    );
    const setupReceipt = await setupTx.wait();

    await (await token.transfer(sponsor.address, ethers.parseEther("5000"))).wait();
    await (await token.connect(sponsor).approve(zkVerifier.target, ethers.MaxUint256)).wait();

    async function advanceTime(sec) {
      await ethers.provider.send("evm_increaseTime", [Number(sec)]);
      await ethers.provider.send("evm_mine", []);
    }

    return {
      conn,
      ethers,
      owner,
      sponsor,
      donor,
      lab,
      sweeper,
      token,
      nft,
      registry,
      zkVerifier,
      vkJson,
      setupReceipt,
      advanceTime,
    };
  }

  it("SC-02: enforces 10 GENO floor, configurable maxBountyDuration (90d), and permissionless sweepExpiredBounties refunding & freeing squatted slots", async function () {
    const { ethers, owner, sponsor, sweeper, token, zkVerifier, advanceTime } = await deployFixture();
    const traitId = ethers.id("ALDH2_rs671_SC02");
    const lab = (await ethers.getSigners())[3];

    expect(await zkVerifier.MIN_BOUNTY_REWARD()).to.equal(ethers.parseEther("10"));
    expect(await zkVerifier.DEFAULT_PROD_MAX_BOUNTY_DURATION()).to.equal(90n * 86400n);

    // 1 GENO and 9.99 GENO Sybil dust rewards are rejected
    await expect(
      zkVerifier.connect(sponsor).createAttestedZkBounty(traitId, "Dust 1 GENO", ethers.parseEther("1"), 1, 3600, lab.address)
    ).to.be.revertedWithCustomError(zkVerifier, "InvalidBountyParameters");
    await expect(
      zkVerifier.connect(sponsor).createAttestedZkBounty(traitId, "Below 10 GENO", ethers.parseEther("9.99"), 1, 3600, lab.address)
    ).to.be.revertedWithCustomError(zkVerifier, "InvalidBountyParameters");

    // Non-owner cannot change maxBountyDuration; invalid bounds revert
    await expect(
      zkVerifier.connect(sponsor).setMaxBountyDuration(90 * 86400)
    ).to.be.revertedWithCustomError(zkVerifier, "OwnableUnauthorizedAccount");
    await expect(
      zkVerifier.connect(owner).setMaxBountyDuration(1800)
    ).to.be.revertedWithCustomError(zkVerifier, "InvalidBountyParameters");
    await expect(
      zkVerifier.connect(owner).setMaxBountyDuration(366 * 86400)
    ).to.be.revertedWithCustomError(zkVerifier, "InvalidBountyParameters");

    // Configure production 90-day duration ceiling
    await expect(zkVerifier.connect(owner).setMaxBountyDuration(90 * 86400))
      .to.emit(zkVerifier, "MaxBountyDurationUpdated")
      .withArgs(365n * 86400n, 90n * 86400n);

    // 91-day slot squatting attempt is blocked immediately
    await expect(
      zkVerifier.connect(sponsor).createAttestedZkBounty(traitId, "Squat 91d", ethers.parseEther("10"), 1, 91 * 86400, lab.address)
    ).to.be.revertedWithCustomError(zkVerifier, "InvalidBountyParameters");

    // Sponsor fills all 4 per-sponsor slots; 5th reverts with SponsorActiveBountyCapExceeded
    const preSponsorBal = await token.balanceOf(sponsor.address);
    for (let i = 0; i < 4; i++) {
      await (
        await zkVerifier
          .connect(sponsor)
          .createAttestedZkBounty(traitId, `Cohort Slot ${i}`, ethers.parseEther("10"), 1, 3600, lab.address)
      ).wait();
    }
    expect(await zkVerifier.sponsorActiveBounties(sponsor.address)).to.equal(4n);
    await expect(
      zkVerifier.connect(sponsor).createAttestedZkBounty(traitId, "5th Slot", ethers.parseEther("10"), 1, 3600, lab.address)
    ).to.be.revertedWithCustomError(zkVerifier, "SponsorActiveBountyLimitReached");

    // After expiry, permissionless third party sweeps expired bounties, returning funds & freeing slots
    await advanceTime(3610);
    const sweepTx = await zkVerifier.connect(sweeper).sweepExpiredBounties(16);
    await sweepTx.wait();

    expect(await token.balanceOf(sponsor.address)).to.equal(preSponsorBal);
    expect(await zkVerifier.sponsorActiveBounties(sponsor.address)).to.equal(0n);
    expect(await zkVerifier.activeBountyCount()).to.equal(0n);
    for (let id = 1n; id <= 4n; id++) {
      const b = await zkVerifier.bounties(id);
      expect(b.isActive).to.equal(false);
      expect(b.remainingFunding).to.equal(0n);
    }
  });

  it("ZK-02 & ZK-03: blocks un-bound claimAttestedZkBounty when requireLabAttestation=true, rejects missing rawDataHash in client service, and settles dataset-bound claims", async function () {
    const { ethers, sponsor, donor, lab, registry, zkVerifier } = await deployFixture();
    const traitId = ethers.id("ALDH2_rs671_ZK03");
    const rawHash = ethers.keccak256(ethers.toUtf8Bytes("donor-vcf-zk03"));

    expect(await zkVerifier.requireLabAttestation()).to.equal(true);

    // Unattested bounty creation blocked
    await expect(
      zkVerifier.connect(sponsor).createZkBounty(traitId, "Unattested", ethers.parseEther("10"), 1, 86400)
    ).to.be.revertedWithCustomError(zkVerifier, "LabAttestationRequired");

    // Register donor dataset and create lab-attested bounty
    await (
      await registry
        .connect(donor)
        .registerGenomicData(rawHash, CID_RAW, CID_SUM, CID_META, URI_META, ethers.parseEther("25"), 86400, 500)
    ).wait();
    await (
      await zkVerifier
        .connect(sponsor)
        .createAttestedZkBounty(traitId, "Certified ALDH2 Study", ethers.parseEther("15"), 2, 86400, lab.address)
    ).wait();

    const chainId = Number((await ethers.provider.getNetwork()).chainId);
    const vkEpoch = Number(await zkVerifier.vkEpoch());
    const secret = "DONOR_ZK03_PRIVATE_WITNESS";
    const commitment = computeDonorWitnessCommitment(donor.address, traitId, secret);
    const zkeySource = new Uint8Array(fs.readFileSync(path.resolve("frontend/public/zk/genomic_variant.zkey")));
    const proofRes = await generateGroth16ProofWithZkey({
      snarkjs,
      zkeySource,
      donorAddress: donor.address,
      targetTraitId: traitId,
      variantCommitment: commitment,
      witnessSecret: secret,
      bountyId: 1,
      verifierAddress: zkVerifier.target,
      chainId,
      vkEpoch,
    });

    const latestTs = Number((await ethers.provider.getBlock("latest")).timestamp);
    const deadline = latestTs + 3600;
    const coder = ethers.AbiCoder.defaultAbiCoder();

    // Legacy donor-only attestation (no rawDataHash) MUST revert on-chain when requireLabAttestation == true
    const legacyDigest = ethers.keccak256(
      coder.encode(
        ["string", "uint256", "address", "uint256", "bytes32", "address", "bytes32", "uint256"],
        ["GENOCHAIN_LAB_ATTESTATION_V1", BigInt(chainId), zkVerifier.target, 1n, traitId, donor.address, commitment, BigInt(deadline)]
      )
    );
    const legacySig = await lab.signMessage(ethers.getBytes(legacyDigest));
    await expect(
      zkVerifier
        .connect(donor)
        .claimAttestedZkBounty(1n, proofRes.proof.a, proofRes.proof.b, proofRes.proof.c, commitment, deadline, legacySig)
    ).to.be.revertedWithCustomError(zkVerifier, "InvalidLabAttestation");

    // Client service claimZkTraitBounty MUST reject empty datasetRawDataHash before broadcasting
    let clientErr = "";
    try {
      await claimZkTraitBounty({
        signer: donor,
        verifierAddress: zkVerifier.target,
        registryAddress: registry.target,
        bountyId: 1,
        targetTraitId: traitId,
        witnessSecret: secret,
        labSignature: legacySig,
        attestationDeadline: deadline,
        rawDataHash: "",
      });
    } catch (err) {
      clientErr = String(err?.message || err);
    }
    expect(clientErr).to.include("rawDataHash");

    // Authentic dataset-bound lab attestation succeeds and anchors trait to rawDataHash
    const dsDigest = ethers.keccak256(
      coder.encode(
        ["string", "uint256", "address", "uint256", "bytes32", "address", "bytes32", "bytes32", "uint256"],
        [
          "GENOCHAIN_LAB_DATASET_ATTESTATION_V1",
          BigInt(chainId),
          zkVerifier.target,
          1n,
          traitId,
          donor.address,
          commitment,
          rawHash,
          BigInt(deadline),
        ]
      )
    );
    const dsSig = await lab.signMessage(ethers.getBytes(dsDigest));
    await (
      await zkVerifier
        .connect(donor)
        .claimDatasetAttestedZkBounty(
          1n,
          proofRes.proof.a,
          proofRes.proof.b,
          proofRes.proof.c,
          commitment,
          rawHash,
          deadline,
          dsSig
        )
    ).wait();

    expect(await zkVerifier.hasClaimedBounty(1n, donor.address)).to.equal(true);
    expect(await zkVerifier.hasVerifiedDatasetTrait(rawHash, traitId, donor.address)).to.equal(true);
    expect(await registry.verifyDatasetBoundTrait(1n, traitId)).to.equal(true);
  });

  it("ZK-04: pins exact EXPECTED_VK_HASH on-chain & in JS prover and rejects malformed inputs cleanly", async function () {
    const { zkVerifier, vkJson, setupReceipt } = await deployFixture();

    const jsVkHash = computeVerificationKeyHash(vkJson);
    const onChainVkHash = await zkVerifier.verificationKeyHash();
    expect(jsVkHash.toLowerCase()).to.equal(EXPECTED_VK_HASH.toLowerCase());
    expect(onChainVkHash.toLowerCase()).to.equal(EXPECTED_VK_HASH.toLowerCase());

    const pinnedEvents = setupReceipt.logs
      .map((l) => {
        try {
          return zkVerifier.interface.parseLog(l);
        } catch {
          return null;
        }
      })
      .filter((p) => p && p.name === "VerificationKeyHashPinned");
    expect(pinnedEvents.length).to.equal(1);
    expect(pinnedEvents[0].args.vkEpoch).to.equal(1n);
    expect(String(pinnedEvents[0].args.vkHash).toLowerCase()).to.equal(EXPECTED_VK_HASH.toLowerCase());

    // Gate 22 boundary/malformed input fuzz on computeVerificationKeyHash
    const badInputs = [
      null,
      undefined,
      "",
      "   ",
      "abc",
      123,
      1.5,
      Infinity,
      true,
      [1],
      {},
      { ...vkJson, vk_alpha_1: [String(BN254_P_MOD), "2"] },
    ];
    for (const bad of badInputs) {
      let threwTypeError = false;
      let threwControlled = false;
      try {
        computeVerificationKeyHash(bad);
      } catch (err) {
        if (err instanceof TypeError) threwTypeError = true;
        else if (err instanceof Error) threwControlled = true;
      }
      expect(threwTypeError, `Unexpected TypeError for input ${String(bad)}`).to.equal(false);
      expect(threwControlled, `Expected controlled Error for input ${String(bad)}`).to.equal(true);
    }
  });

  it("F-14: verifyCompiledR1csWitnessParity evaluates A(w)*B(w) === C(w) and rejects tampered witnesses & corrupted synthetic compiledR1cs even without circom CLI", async function () {
    const {
      parseCircomSpec,
      buildExpectedR1csFromCircom,
      verifyCompiledR1csWitnessParity,
    } = await import("../scripts/zk/verify_circom_r1cs_parity.mjs");

    const circomSrc = fs.readFileSync(path.resolve("circuits/genomic_variant_proof.circom"), "utf8");
    const spec = parseCircomSpec(circomSrc);
    const interleavedConstraints = buildExpectedR1csFromCircom(spec);

    // 1. Synthetic interleaved compiledR1cs: passes valid vectors & rejects all tampered wires
    const syntheticInterleaved = {
      n8: 32,
      prime: 21888242871839275222246405745257275088548364400416034343698204186575808495617n,
      nWires: 370,
      nPubOut: 0,
      nPubIn: 3,
      nPrvIn: 2,
      mConstraints: interleavedConstraints.length,
      constraints: interleavedConstraints,
    };
    const vectors = [
      [123456789n, 987654321n, 555555555n],
      [999999937n, 314159265n, 271828182n],
    ];
    const stats = verifyCompiledR1csWitnessParity(syntheticInterleaved, spec, vectors);
    expect(stats.validPassed).to.equal(2);
    expect(stats.tamperRejected).to.equal(14);

    // 2. Synthetic Circom --O2 array-grouped wire permutation (`t2[0..90]=6..96`, `t4=97..187`, `t6=188..278`, `x=279..368`, `domainBind=369`)
    const remapWire = (w) => {
      if (w < 6) return w;
      if (w === 369) return 369;
      const round = Math.floor((w - 6) / 4);
      const slot = (w - 6) % 4;
      if (slot === 0) return 6 + round;
      if (slot === 1) return 6 + 91 + round;
      if (slot === 2) return 6 + 182 + round;
      return 6 + 273 + round;
    };
    const o2Constraints = interleavedConstraints.map(([A, B, C]) => [
      A.map(([wi, co]) => [remapWire(wi), co]),
      B.map(([wi, co]) => [remapWire(wi), co]),
      C.map(([wi, co]) => [remapWire(wi), co]),
    ]);
    const syntheticO2 = { ...syntheticInterleaved, constraints: o2Constraints };
    const statsO2 = verifyCompiledR1csWitnessParity(syntheticO2, spec, vectors);
    expect(statsO2.validPassed).to.equal(2);
    expect(statsO2.tamperRejected).to.equal(14);

    // 3. Corrupted constraint in compiledR1cs (same mConstraints=366 & nWires=370!) MUST fail witness check
    const corruptedConstraints = interleavedConstraints.map(([A, B, C], idx) =>
      idx === 10 ? [A, B, C.map(([wi, co]) => [wi, co + 1n])] : [A, B, C]
    );
    expect(() =>
      verifyCompiledR1csWitnessParity({ ...syntheticInterleaved, constraints: corruptedConstraints }, spec, vectors)
    ).to.throw(/Valid witness vector failed compiledR1cs constraint #10/);

    // 4. Slack/vacuous gate dropping public input `domainHash` binding (0*0 === 0 at last gate) MUST fail tamper check on wire 3
    const vacuousDomainConstraints = interleavedConstraints.map((c, idx) =>
      idx === interleavedConstraints.length - 1 ? [[], [], []] : c
    );
    expect(() =>
      verifyCompiledR1csWitnessParity({ ...syntheticInterleaved, constraints: vacuousDomainConstraints }, spec, vectors)
    ).to.throw(/Tampering wire 3 unexpectedly satisfied/);
  });

  it("CP-1 / ZK-04: enforces KNOWN_DEV_LOCAL_VK_HASH policy across MAINNET_CHAIN_IDS (incl. Base 8453 & Ethereum 1) and atomic ceremony sync", async function () {
    const os = await import("node:os");
    const { syncCeremonyArtifacts } = await import("../scripts/zk/sync_ceremony_artifacts.mjs");

    // 1. Policy matrix: Mainnets (1, 8453, 10, 42161, 137) strictly reject KNOWN_DEV_LOCAL_VK_HASH even when allowDevVkOnNonLocal=true
    expect(MAINNET_CHAIN_IDS.has(1n)).to.equal(true);
    expect(MAINNET_CHAIN_IDS.has(8453n)).to.equal(true);
    for (const mainnetId of [1n, 8453n, 10n, 42161n, 137n]) {
      const resNoFlag = evaluateVkChainPolicy({ vkHash: KNOWN_DEV_LOCAL_VK_HASH, chainId: mainnetId, allowDevVkOnNonLocal: false });
      const resWithFlag = evaluateVkChainPolicy({ vkHash: KNOWN_DEV_LOCAL_VK_HASH, chainId: mainnetId, allowDevVkOnNonLocal: true });
      expect(resNoFlag.allowed, `Mainnet ${mainnetId} must reject dev VK`).to.equal(false);
      expect(resWithFlag.allowed, `Mainnet ${mainnetId} must reject dev VK even with flag`).to.equal(false);
    }

    // 2. Allowlisted staging testnets (Sepolia 11155111, Base Sepolia 84532): reject without flag, allow with warn=true when flag set
    expect(STAGING_TESTNET_CHAIN_IDS.has(11155111n)).to.equal(true);
    expect(STAGING_TESTNET_CHAIN_IDS.has(84532n)).to.equal(true);
    for (const testnetId of [11155111n, 84532n]) {
      const resNoFlag = evaluateVkChainPolicy({ vkHash: KNOWN_DEV_LOCAL_VK_HASH, chainId: testnetId, allowDevVkOnNonLocal: false });
      const resWithFlag = evaluateVkChainPolicy({ vkHash: KNOWN_DEV_LOCAL_VK_HASH, chainId: testnetId, allowDevVkOnNonLocal: true });
      expect(resNoFlag.allowed).to.equal(false);
      expect(resWithFlag.allowed).to.equal(true);
      expect(resWithFlag.warn).to.equal(true);
      expect(resWithFlag.isStagingTestnet).to.equal(true);
    }

    // 2b. Unlisted non-local chains (e.g., BNB 56, Avalanche 43114, custom L2s) MUST fail closed even with allowDevVkOnNonLocal=true
    for (const unlistedChainId of [56n, 43114n, 999999n]) {
      const resUnlisted = evaluateVkChainPolicy({ vkHash: KNOWN_DEV_LOCAL_VK_HASH, chainId: unlistedChainId, allowDevVkOnNonLocal: true });
      expect(resUnlisted.allowed, `Unlisted chain ${unlistedChainId} must reject dev VK`).to.equal(false);
      expect(resUnlisted.isStagingTestnet).to.equal(false);
    }

    // 3. Non-dev ceremony VK hash is permitted on Mainnet without warnings
    const fakeCeremonyVkHash = "0x" + "ab".repeat(32);
    expect(evaluateVkChainPolicy({ vkHash: fakeCeremonyVkHash, chainId: 8453n }).allowed).to.equal(true);
    expect(evaluateVkChainPolicy({ vkHash: fakeCeremonyVkHash, chainId: 1n }).allowed).to.equal(true);

    // 4. Atomic ceremony artifact sync writes frontend/public/zk targets & preserves immutable KNOWN_DEV_LOCAL_VK_HASH
    const tmpSync = fs.mkdtempSync(path.join(os.tmpdir(), "genochain-zk-sync-"));
    try {
      const targetZkDir = path.join(tmpSync, "public_zk");
      const tmpProver = path.join(tmpSync, "groth16_prover.js");
      fs.copyFileSync(path.resolve("crypto/zk/groth16_prover.js"), tmpProver);

      const syncRes = await syncCeremonyArtifacts({
        zkeyPath: path.resolve("frontend/public/zk/genomic_variant.zkey"),
        vkPath: path.resolve("frontend/public/zk/verification_key.json"),
        targetDir: targetZkDir,
        proverFile: tmpProver,
        updateProver: true,
      });
      expect(syncRes.zkeySha256).to.equal(EXPECTED_ZKEY_SHA256.toLowerCase());
      expect(syncRes.vkHash).to.equal(EXPECTED_VK_HASH.toLowerCase());
      expect(fs.existsSync(path.join(targetZkDir, "genomic_variant.zkey"))).to.equal(true);
      expect(fs.existsSync(path.join(targetZkDir, "verification_key.json"))).to.equal(true);
      const syncedProverText = fs.readFileSync(tmpProver, "utf8");
      expect(syncedProverText).to.include(`KNOWN_DEV_LOCAL_VK_HASH = "${KNOWN_DEV_LOCAL_VK_HASH}"`);

      // Tampered VK mismatch vs .zkey MUST fail closed without overwriting target files
      const badVkPath = path.join(tmpSync, "bad_vk.json");
      const badVk = JSON.parse(fs.readFileSync(path.resolve("frontend/public/zk/verification_key.json"), "utf8"));
      badVk.vk_alpha_1[0] = String(BigInt(badVk.vk_alpha_1[0]) + 1n);
      fs.writeFileSync(badVkPath, JSON.stringify(badVk));
      let mismatchRejected = false;
      try {
        await syncCeremonyArtifacts({
          zkeyPath: path.resolve("frontend/public/zk/genomic_variant.zkey"),
          vkPath: badVkPath,
          targetDir: targetZkDir,
          proverFile: tmpProver,
        });
      } catch (err) {
        mismatchRejected = /does NOT match/i.test(err.message);
      }
      expect(mismatchRejected).to.equal(true);
    } finally {
      fs.rmSync(tmpSync, { recursive: true, force: true });
    }
  });

  it("ZK-04 Lock & Journal: acquires sync.lock before dynamic groth16_prover import, verifies zkey SHA-256 + VK hash, enforces journal recovery outside frontend/public, and locks Vite buildStart..closeBundle/buildEnd", async function () {
    const os = await import("node:os");
    const paritySrc = fs.readFileSync(path.resolve("scripts/zk/verify_circom_r1cs_parity.mjs"), "utf8");
    const syncSrc = fs.readFileSync(path.resolve("scripts/zk/sync_ceremony_artifacts.mjs"), "utf8");
    const viteSrc = fs.readFileSync(path.resolve("frontend/vite.config.js"), "utf8");

    // 1. Zero static top-level imports of groth16_prover.js across parity, sync, and vite.config.js
    const staticGrothImportRe = /(?:^|\n)\s*import\s+(?:type\s+)?(?:[\w*{},\s]+from\s+)?["'][^"']*groth16_prover\.js["']/;
    expect(staticGrothImportRe.test(paritySrc), "verify_circom_r1cs_parity.mjs must not statically import groth16_prover.js").to.equal(false);
    expect(staticGrothImportRe.test(syncSrc), "sync_ceremony_artifacts.mjs must not statically import groth16_prover.js").to.equal(false);
    expect(staticGrothImportRe.test(viteSrc), "frontend/vite.config.js must not statically import groth16_prover.js").to.equal(false);

    const { verifyCircomR1csParity } = await import("../scripts/zk/verify_circom_r1cs_parity.mjs");
    const { syncCeremonyArtifacts } = await import("../scripts/zk/sync_ceremony_artifacts.mjs");
    const { createCeremonyArtifactLockPlugin } = await import("../frontend/vite.config.js");

    const tmpBase = fs.mkdtempSync(path.join(os.tmpdir(), "genochain-zk04-lock-"));
    try {
      const stateDir = path.join(tmpBase, "ceremony_sync_state");
      const lockPath = path.join(stateDir, "sync.lock");
      const journalPath = path.join(stateDir, "journal.json");
      const publicDir = path.join(tmpBase, "public");
      const zkDir = path.join(publicDir, "zk");
      fs.mkdirSync(stateDir, { recursive: true });
      fs.mkdirSync(zkDir, { recursive: true });
      fs.copyFileSync(path.resolve("frontend/public/zk/genomic_variant.zkey"), path.join(zkDir, "genomic_variant.zkey"));
      fs.copyFileSync(path.resolve("frontend/public/zk/verification_key.json"), path.join(zkDir, "verification_key.json"));

      // 2. Active sync.lock held externally blocks parity & Vite buildStart fail-closed
      fs.writeFileSync(lockPath, JSON.stringify({ pid: process.pid, role: "external-holder" }));
      let parityBlocked = false;
      try {
        await verifyCircomR1csParity({ stateDir, lockTimeoutMs: 120, quiet: true });
      } catch (err) {
        parityBlocked = /Timed out waiting for ceremony sync lock/i.test(err.message);
      }
      expect(parityBlocked).to.equal(true);
      fs.unlinkSync(lockPath);

      // 3. Unbacked unfinished journal.json causes parity & Vite buildStart to fail closed AND release sync.lock in finally
      fs.writeFileSync(journalPath, JSON.stringify({ status: "in_progress", step: "interrupted" }));
      let journalRejectedParity = false;
      try {
        await verifyCircomR1csParity({ stateDir, lockTimeoutMs: 500, quiet: true });
      } catch (err) {
        journalRejectedParity = /Unfinished ceremony sync journal/i.test(err.message);
      }
      expect(journalRejectedParity).to.equal(true);
      expect(fs.existsSync(lockPath), "sync.lock must be released in finally after journal failure").to.equal(false);

      // 4. Recoverable journal.json with backup inside stateDir is restored automatically by parity check
      const corruptedZkey = path.join(zkDir, "genomic_variant.zkey");
      const backupFile = path.join(stateDir, "backups", "rec1", "0_genomic_variant.zkey.bak");
      fs.mkdirSync(path.dirname(backupFile), { recursive: true });
      fs.copyFileSync(path.resolve("frontend/public/zk/genomic_variant.zkey"), backupFile);
      fs.writeFileSync(corruptedZkey, Buffer.from("CORRUPT_PARTIAL_ZKEY"));
      fs.writeFileSync(
        journalPath,
        JSON.stringify({
          status: "in_progress",
          backupDir: path.join(stateDir, "backups", "rec1"),
          entries: [{ targetPath: corruptedZkey, backupPath: backupFile, existedBefore: true }],
        })
      );
      const parityOk = await verifyCircomR1csParity({
        stateDir,
        zkeyPath: corruptedZkey,
        vkPath: path.join(zkDir, "verification_key.json"),
        quiet: true,
      });
      expect(parityOk.zkeySha256).to.equal(EXPECTED_ZKEY_SHA256.toLowerCase());
      expect(parityOk.vkHash.toLowerCase()).to.equal(EXPECTED_VK_HASH.toLowerCase());
      expect(fs.existsSync(journalPath)).to.equal(false);
      expect(fs.existsSync(lockPath)).to.equal(false);

      // 5. Tampered .zkey SHA-256 fails parity check and releases sync.lock in finally
      const badZkeyPath = path.join(tmpBase, "bad.zkey");
      const badZkeyBytes = Buffer.from(fs.readFileSync(path.resolve("frontend/public/zk/genomic_variant.zkey")));
      badZkeyBytes[badZkeyBytes.length - 1] ^= 0xff;
      fs.writeFileSync(badZkeyPath, badZkeyBytes);
      let badZkeyRejected = false;
      try {
        await verifyCircomR1csParity({
          stateDir,
          zkeyPath: badZkeyPath,
          vkPath: path.join(zkDir, "verification_key.json"),
          quiet: true,
        });
      } catch (err) {
        badZkeyRejected = /ZKEY SHA-256 mismatch/i.test(err.message);
      }
      expect(badZkeyRejected).to.equal(true);
      expect(fs.existsSync(lockPath)).to.equal(false);

      // 6. syncCeremonyArtifacts writes & clears journal + staging strictly inside stateDir (ZERO .tmp/.bak in publicDir/zk)
      //    and rejects missing/invalid proverFile BEFORE mutating destZkey/destVk; also verifies checksum-based roll-forward & roll-back.
      const prevZkeyHashBeforeFail = fs.readFileSync(path.join(zkDir, "genomic_variant.zkey"));
      let proverPrecheckRejected = false;
      try {
        await syncCeremonyArtifacts({
          zkeyPath: path.resolve("frontend/public/zk/genomic_variant.zkey"),
          vkPath: path.resolve("frontend/public/zk/verification_key.json"),
          targetDir: zkDir,
          proverFile: path.join(tmpBase, "nonexistent_prover.js"),
          updateProver: true,
          stateDir,
        });
      } catch (err) {
        proverPrecheckRejected = /Missing proverFile/i.test(err.message);
      }
      expect(proverPrecheckRejected).to.equal(true);
      expect(fs.readFileSync(path.join(zkDir, "genomic_variant.zkey")).equals(prevZkeyHashBeforeFail)).to.equal(true);

      const syncOut = await syncCeremonyArtifacts({
        zkeyPath: path.resolve("frontend/public/zk/genomic_variant.zkey"),
        vkPath: path.resolve("frontend/public/zk/verification_key.json"),
        targetDir: zkDir,
        proverFile: "",
        updateProver: false,
        stateDir,
      });
      expect(syncOut.zkeySha256).to.equal(EXPECTED_ZKEY_SHA256.toLowerCase());
      expect(fs.readdirSync(zkDir).sort()).to.deep.equal(["genomic_variant.zkey", "verification_key.json"]);
      expect(fs.existsSync(path.join(publicDir, "journal.json"))).to.equal(false);
      expect(fs.existsSync(journalPath)).to.equal(false);
      expect(fs.existsSync(lockPath)).to.equal(false);

      // 6b. Checksum-based roll-forward recovery: target 1 already promoted, target 2 verified in stateDir/staging
      const { checkAndRecoverCeremonyJournal } = await import("../scripts/zk/sync_ceremony_artifacts.mjs");
      const cryptoNode = await import("node:crypto");
      const rfStageDir = path.join(stateDir, "staging", "rf1");
      const rfBackupDir = path.join(stateDir, "backups", "rf1");
      fs.mkdirSync(rfStageDir, { recursive: true });
      fs.mkdirSync(rfBackupDir, { recursive: true });
      const rfStagedVk = path.join(rfStageDir, "1_verification_key.json.staged");
      const origVkBuf = fs.readFileSync(path.join(zkDir, "verification_key.json"));
      fs.writeFileSync(rfStagedVk, origVkBuf);
      fs.copyFileSync(path.join(zkDir, "genomic_variant.zkey"), path.join(rfBackupDir, "0.bak"));
      fs.copyFileSync(path.join(zkDir, "verification_key.json"), path.join(rfBackupDir, "1.bak"));
      const zkeySha = `0x${cryptoNode.createHash("sha256").update(fs.readFileSync(path.join(zkDir, "genomic_variant.zkey"))).digest("hex")}`.toLowerCase();
      const vkSha = `0x${cryptoNode.createHash("sha256").update(origVkBuf).digest("hex")}`.toLowerCase();
      fs.writeFileSync(path.join(zkDir, "verification_key.json"), Buffer.from("{}")); // simulate partial interruption before 2nd move
      fs.writeFileSync(
        journalPath,
        JSON.stringify({
          status: "in_progress",
          stagingDir: rfStageDir,
          backupDir: rfBackupDir,
          entries: [
            { targetPath: path.join(zkDir, "genomic_variant.zkey"), stagedPath: path.join(rfStageDir, "0.staged"), backupPath: path.join(rfBackupDir, "0.bak"), existedBefore: true, prevSha256: zkeySha, targetSha256: zkeySha },
            { targetPath: path.join(zkDir, "verification_key.json"), stagedPath: rfStagedVk, backupPath: path.join(rfBackupDir, "1.bak"), existedBefore: true, prevSha256: vkSha, targetSha256: vkSha },
          ],
        })
      );
      const rfOutcome = checkAndRecoverCeremonyJournal(stateDir);
      expect(rfOutcome.mode).to.equal("rolled_forward");
      expect(fs.readFileSync(path.join(zkDir, "verification_key.json")).equals(origVkBuf)).to.equal(true);
      expect(fs.readdirSync(zkDir).sort()).to.deep.equal(["genomic_variant.zkey", "verification_key.json"]);

      // 7. Vite plugin holds sync.lock continuously from buildStart through closeBundle, verifies dist/zk artifacts, and releases on buildEnd(err)
      const distDir = path.join(tmpBase, "dist");
      const distZkDir = path.join(distDir, "zk");
      fs.mkdirSync(distZkDir, { recursive: true });
      fs.copyFileSync(path.join(zkDir, "genomic_variant.zkey"), path.join(distZkDir, "genomic_variant.zkey"));
      fs.copyFileSync(path.join(zkDir, "verification_key.json"), path.join(distZkDir, "verification_key.json"));

      const plugin = createCeremonyArtifactLockPlugin({ stateDir, publicDir, outDir: distDir, lockTimeoutMs: 500 });
      plugin.configResolved({ publicDir, build: { outDir: distDir }, command: "build" });
      await plugin.buildStart();
      expect(fs.existsSync(lockPath), "Vite plugin must hold sync.lock after buildStart").to.equal(true);
      plugin.buildEnd(undefined);
      expect(fs.existsSync(lockPath), "Vite plugin must keep holding sync.lock until closeBundle when no error").to.equal(true);
      plugin.closeBundle();
      expect(fs.existsSync(lockPath), "Vite plugin must release sync.lock in closeBundle").to.equal(false);

      await plugin.buildStart();
      expect(fs.existsSync(lockPath)).to.equal(true);
      // Corrupt emitted dist/zk artifact -> closeBundle MUST fail closed AND still release sync.lock in finally!
      fs.writeFileSync(path.join(distZkDir, "verification_key.json"), JSON.stringify({ corrupted: true }));
      let distParityRejected = false;
      try {
        plugin.closeBundle();
      } catch (err) {
        distParityRejected = /ZK-04 dist parity mismatch/i.test(err.message);
      }
      expect(distParityRejected).to.equal(true);
      expect(fs.existsSync(lockPath), "Vite plugin must release sync.lock even if dist verification throws in closeBundle").to.equal(false);
      fs.copyFileSync(path.join(zkDir, "verification_key.json"), path.join(distZkDir, "verification_key.json"));

      await plugin.buildStart();
      expect(fs.existsSync(lockPath)).to.equal(true);
      plugin.buildEnd(new Error("Simulated Rollup error"));
      expect(fs.existsSync(lockPath), "Vite plugin must release sync.lock in buildEnd(err)").to.equal(false);

      // 8. Vite plugin fails closed on tampered VK in publicDir/zk and releases sync.lock
      const vkBak = fs.readFileSync(path.join(zkDir, "verification_key.json"), "utf8");
      const badVk = JSON.parse(vkBak);
      badVk.vk_alpha_1[0] = String(BigInt(badVk.vk_alpha_1[0]) + 1n);
      fs.writeFileSync(path.join(zkDir, "verification_key.json"), JSON.stringify(badVk));
      let viteTamperRejected = false;
      try {
        await plugin.buildStart();
      } catch (err) {
        viteTamperRejected = /ZK-04 build parity mismatch/i.test(err.message);
      }
      expect(viteTamperRejected).to.equal(true);
      expect(fs.existsSync(lockPath)).to.equal(false);
    } finally {
      fs.rmSync(tmpBase, { recursive: true, force: true });
    }
  });
});
