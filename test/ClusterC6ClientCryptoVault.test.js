import { expect } from "chai";
import hre from "hardhat";
import fs from "node:fs";
import path from "node:path";
import {
  clearVaultMemoryCache,
  computeDataHash,
  decryptGenomicDataChunked,
  decryptKeyCapsule,
  encryptGenomicData,
  encryptGenomicDataChunked,
  exportPublicKey,
  exportSovereignKeyVault,
  generateAsymmetricKeyPair,
  hasConfirmedVaultBackup,
  importSovereignKeyVault,
  loadOwnerCapsulePersistent,
  markVaultBackupConfirmed,
  packageKeyCapsule,
  restoreWalletKeyBackup,
  saveOwnerCapsulePersistent,
  savePersistentKeyPair,
  validateVaultPassphrase,
} from "../crypto/client_crypto.js";

const cryptoObj = globalThis.crypto;

async function buildLegacyGnc1Payload(plainBytes, rawKeyBytes) {
  const chunkSize = 64;
  const chunkCount = Math.max(1, Math.ceil(plainBytes.length / chunkSize));
  const aesKey = await cryptoObj.subtle.importKey("raw", rawKeyBytes, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
  const header = new Uint8Array(20);
  header.set([0x47, 0x4e, 0x43, 0x31], 0); // 'GNC1'
  const hv = new DataView(header.buffer);
  hv.setUint32(4, chunkSize, false);
  hv.setUint32(8, chunkCount, false);
  hv.setBigUint64(12, BigInt(plainBytes.length), false);

  const chunks = [header];
  for (let i = 0; i < chunkCount; i++) {
    const slice = plainBytes.subarray(i * chunkSize, Math.min(plainBytes.length, (i + 1) * chunkSize));
    const iv = cryptoObj.getRandomValues(new Uint8Array(12));
    const aad = new Uint8Array(16);
    const av = new DataView(aad.buffer);
    av.setUint32(0, i >>> 0, false);
    av.setUint32(4, chunkCount >>> 0, false);
    av.setBigUint64(8, BigInt(plainBytes.length), false);
    const encBuf = new Uint8Array(await cryptoObj.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad }, aesKey, slice));
    const blockLen = 12 + encBuf.length;
    const block = new Uint8Array(4 + blockLen);
    new DataView(block.buffer).setUint32(0, blockLen, false);
    block.set(iv, 4);
    block.set(encBuf, 16);
    chunks.push(block);
  }
  const totalLen = chunks.reduce((acc, c) => acc + c.length, 0);
  const out = new Uint8Array(totalLen);
  let offset = 0;
  for (const c of chunks) {
    out.set(c, offset);
    offset += c.length;
  }
  return out;
}

describe("Cluster C6 — Client Cryptography, Passphrase Policy, Legacy Recovery & Post-Revocation Key Rotation", function () {
  this.timeout(120000);

  beforeEach(function () {
    clearVaultMemoryCache();
  });

  it("CRY-01, CRY-02 & CRY-04: rejects Password1234/dictionary patterns, tracks backup confirmation without mutating activeVaultAccount, and restores legacy V1 -> V2", async function () {
    const { ethers } = await hre.network.create();
    const [walletA, walletB] = await ethers.getSigners();

    for (const weak of [
      "Password1234",
      "Password1234!",
      "password123456",
      "Qwertyuiop12!",
      "123456789012!",
      "Admin1234567!",
      "Genochain123!",
      "aaaaabbbbb1!",
    ]) {
      expect(() => validateVaultPassphrase(weak), `Expected weak passphrase '${weak}' to be rejected`).to.throw(
        /Weak vault passphrase/i
      );
    }

    expect(validateVaultPassphrase("GenoChain-Vault-Strong!2026")).to.equal("GenoChain-Vault-Strong!2026");
    expect(validateVaultPassphrase("StrongPassword123!@#")).to.equal("StrongPassword123!@#");

    // Seed activeVaultAccount for walletA, then verify walletB backup confirmation never hijacks walletA's active scope
    await saveOwnerCapsulePersistent("QmWalletAScopeAnchor11111111111111111111111111", '{"v":1}', walletA.address);
    expect(hasConfirmedVaultBackup(walletB.address)).to.equal(false);

    const vaultBJson = await exportSovereignKeyVault({
      account: walletB.address,
      password: "GenoChain-Vault-Strong!2026",
    });
    expect(hasConfirmedVaultBackup(walletB.address)).to.equal(true);
    // Unscoped read still resolves to walletA (activeVaultAccount untouched!)
    expect(await loadOwnerCapsulePersistent("QmWalletAScopeAnchor11111111111111111111111111")).to.equal('{"v":1}');

    const importedB = await importSovereignKeyVault({
      account: walletB.address,
      backupData: vaultBJson,
      password: "GenoChain-Vault-Strong!2026",
    });
    expect(importedB.restoredCount).to.equal(0);

    // Construct a legacy GENO-WALLET-BACKUP-v1 envelope and verify default reject + opt-in V1 -> V2 migration
    const kpLegacy = await generateAsymmetricKeyPair(true);
    const pubJwk = await cryptoObj.subtle.exportKey("jwk", kpLegacy.publicKey);
    const privJwk = await cryptoObj.subtle.exportKey("jwk", kpLegacy.privateKey);
    const sigV1 = await walletA.signMessage(`GENOMICS_IDENTITY_KEY_BACKUP:${walletA.address.toLowerCase()}:v1`);
    const v1KeyHash = await cryptoObj.subtle.digest("SHA-256", new TextEncoder().encode(sigV1));
    const v1AesKey = await cryptoObj.subtle.importKey("raw", v1KeyHash, { name: "AES-GCM", length: 256 }, false, ["encrypt"]);
    const v1Iv = cryptoObj.getRandomValues(new Uint8Array(12));
    const v1Plain = new TextEncoder().encode(
      JSON.stringify({
        pubJwk,
        privJwk,
        capsules: [],
        portableRecords: [],
        account: walletA.address.toLowerCase(),
      })
    );
    const v1Ct = new Uint8Array(await cryptoObj.subtle.encrypt({ name: "AES-GCM", iv: v1Iv }, v1AesKey, v1Plain));
    const toHex = (u8) => Array.from(u8).map((b) => b.toString(16).padStart(2, "0")).join("");
    const legacyV1Envelope = JSON.stringify({
      version: "GENO-WALLET-BACKUP-v1",
      account: walletA.address.toLowerCase(),
      ivHex: toHex(v1Iv),
      ciphertextHex: toHex(v1Ct),
    });

    let defaultV1Rejected = false;
    try {
      await restoreWalletKeyBackup(walletA, walletA.address, legacyV1Envelope);
    } catch (err) {
      defaultV1Rejected = /disabled by default/i.test(err.message);
    }
    expect(defaultV1Rejected).to.equal(true);

    const restoredV1 = await restoreWalletKeyBackup(walletA, walletA.address, legacyV1Envelope, { allowLegacyV1: true });
    expect(restoredV1.publicKey).to.exist;
    expect(restoredV1.privateKey).to.exist;

    // Gate 22 boundary fuzz on hasConfirmedVaultBackup & markVaultBackupConfirmed
    for (const bad of [null, undefined, "", "   ", 123, true, {}, []]) {
      expect(() => hasConfirmedVaultBackup(bad)).to.throw(Error);
      expect(() => markVaultBackupConfirmed(bad)).to.throw(Error);
    }
  });

  it("CRY-03 & CRY-05: enforces expectedRawDataHash pre-decryption check, defaults allowLegacyGnc1=false with opt-in recovery, and supports zero-keyHex capsule unwrap", async function () {
    const sampleText = "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\nchr12\t111803962\trs671\tG\tA\n";
    const enc = await encryptGenomicDataChunked(sampleText, { chunkSize: 32 });

    // Valid expectedRawDataHash succeeds
    const decOk = await decryptGenomicDataChunked(enc.payload, enc.activeKey, {
      expectedRawDataHash: enc.rawDataHash,
      requireExpectedRawDataHash: true,
    });
    expect(decOk).to.equal(sampleText);

    // Missing hash when requireExpectedRawDataHash=true fails closed BEFORE decryption
    let missingHashRejected = false;
    try {
      await decryptGenomicDataChunked(enc.payload, enc.activeKey, { requireExpectedRawDataHash: true });
    } catch (err) {
      missingHashRejected = /Missing expectedRawDataHash/i.test(err.message);
    }
    expect(missingHashRejected).to.equal(true);

    // Mismatched expectedRawDataHash fails closed BEFORE decryption
    const wrongHash = "0x" + "ab".repeat(32);
    let wrongHashRejected = false;
    try {
      await decryptGenomicDataChunked(enc.payload, enc.activeKey, { expectedRawDataHash: wrongHash });
    } catch (err) {
      wrongHashRejected = /does not match expectedRawDataHash/i.test(err.message);
    }
    expect(wrongHashRejected).to.equal(true);

    // Legacy GNC1 payload: rejected by default, recovered cleanly with { allowLegacyGnc1: true }
    const rawKeyBytes = cryptoObj.getRandomValues(new Uint8Array(32));
    const keyHex = Array.from(rawKeyBytes).map((b) => b.toString(16).padStart(2, "0")).join("");
    const plainBytes = new TextEncoder().encode(sampleText);
    const gnc1Bytes = await buildLegacyGnc1Payload(plainBytes, rawKeyBytes);
    const gnc1Hash = await computeDataHash(gnc1Bytes);

    let gnc1DefaultRejected = false;
    try {
      await decryptGenomicDataChunked(gnc1Bytes, keyHex, { expectedRawDataHash: gnc1Hash });
    } catch (err) {
      gnc1DefaultRejected = /Legacy GNC1 chunked payload rejected by default/i.test(err.message);
    }
    expect(gnc1DefaultRejected).to.equal(true);

    const gnc1Recovered = await decryptGenomicDataChunked(gnc1Bytes, keyHex, {
      expectedRawDataHash: gnc1Hash,
      allowLegacyGnc1: true,
    });
    expect(gnc1Recovered).to.equal(sampleText);

    // CRY-05 + CRY-04: Non-extractable activeKey unwrap with includeKeyHex=false & capsule validity across NFT transfer
    const buyerKp = await generateAsymmetricKeyPair(false);
    const buyerPubJwk = await exportPublicKey(buyerKp.publicKey);
    const capsule = await packageKeyCapsule(
      enc.activeKey,
      buyerPubJwk,
      "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
      "0x70997970C51812dc3A010C7d01b50e0d17dc79C8"
    );
    const unwrappedNoHex = await decryptKeyCapsule(capsule, buyerKp.privateKey, { includeKeyHex: false });
    expect(unwrappedNoHex.keyHex).to.equal(null);
    expect(unwrappedNoHex.activeKey).to.exist;
    expect(unwrappedNoHex.activeKey.extractable).to.equal(false);
    const decFromNonExtractable = await decryptGenomicDataChunked(enc.payload, unwrappedNoHex.activeKey, {
      expectedRawDataHash: enc.rawDataHash,
    });
    expect(decFromNonExtractable).to.equal(sampleText);
  });

  it("PRIV-04 & CRY-06: rotates DEK on post-revocation successor dataset (blocking prior DEK holders) and eliminates FIPS 140-3 / GENO_DATA_KEY_ remnants", async function () {
    const { ethers } = await hre.network.create();
    const [admin, ownerA, ownerB, buyer] = await ethers.getSigners();

    const TokenF = await ethers.getContractFactory("GenomicToken");
    const token = await TokenF.deploy(admin.address);
    await token.waitForDeployment();
    const NftF = await ethers.getContractFactory("GenomicNFT");
    const nft = await NftF.deploy(admin.address, 1000);
    await nft.waitForDeployment();
    const RegF = await ethers.getContractFactory("GenomicsRegistry");
    const registry = await RegF.deploy(token.target, nft.target, admin.address);
    await registry.waitForDeployment();
    await (await nft.connect(admin).setRegistryContract(registry.target)).wait();
    await (await token.connect(admin).transfer(buyer.address, ethers.parseEther("500"))).wait();
    await (await token.connect(buyer).approve(registry.target, ethers.MaxUint256)).wait();

    const buyerKp = await generateAsymmetricKeyPair(false);
    const buyerPubJwk = await exportPublicKey(buyerKp.publicKey);
    await (await registry.connect(buyer).registerResearcherPublicKey(buyerPubJwk)).wait();

    const vcfV1 = "##fileformat=VCFv4.2\nchr12\t111803962\trs671\tG\tA\n";
    const encV1 = await encryptGenomicDataChunked(vcfV1);
    const cid1 = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx";
    const cid2 = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ";
    const cid3 = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";

    await (
      await registry
        .connect(ownerA)
        .registerGenomicData(encV1.rawDataHash, cid1, cid2, cid3, `ipfs://${cid3}`, ethers.parseEther("50"), 86400, 1000)
    ).wait();
    await (await registry.connect(buyer).grantAccess(1n, ethers.parseEther("50"))).wait();

    const capV1 = await packageKeyCapsule(encV1.activeKey, buyerPubJwk, buyer.address, ownerA.address);
    await (await registry.connect(ownerA).storeTransformedCapsule(1n, buyer.address, capV1)).wait();

    // Verify capsule remains valid even after NFT transfer ownerA -> ownerB while Active (CRY-04)
    await (await nft.connect(ownerA).transferFrom(ownerA.address, ownerB.address, 1n)).wait();
    const onChainCapAfterTransfer = await registry.connect(buyer).getTransformedCapsule(1n);
    const buyerUnwrappedV1 = await decryptKeyCapsule(onChainCapAfterTransfer, buyerKp.privateKey);
    expect(await decryptGenomicDataChunked(encV1.payload, buyerUnwrappedV1.activeKey)).to.equal(vcfV1);

    // OwnerB revokes dataset #1 and publishes rotated v2 with fresh CSPRNG AES-256-GCM DEK (PRIV-04)
    await (await registry.connect(ownerB).updateDataStatus(1n, 2)).wait();
    await expect(registry.connect(buyer).getTransformedCapsule(1n)).to.be.revertedWithCustomError(
      registry,
      "DataNotActive"
    );

    const encV2 = await encryptGenomicDataChunked(vcfV1);
    expect(encV2.rawDataHash).to.not.equal(encV1.rawDataHash);
    await (
      await registry
        .connect(ownerB)
        .registerGenomicData(encV2.rawDataHash, cid1, cid2, cid3, `ipfs://${cid3}`, ethers.parseEther("50"), 86400, 1000)
    ).wait();

    // Revoked buyer's v1 DEK CANNOT decrypt rotated v2 ciphertext!
    let oldKeyFailedOnRotated = false;
    try {
      await decryptGenomicDataChunked(encV2.payload, buyerUnwrappedV1.activeKey, {
        expectedRawDataHash: encV2.rawDataHash,
      });
    } catch {
      oldKeyFailedOnRotated = true;
    }
    expect(oldKeyFailedOnRotated).to.equal(true);

    // CRY-06 hygiene verification
    const streamingSrc = fs.readFileSync(path.resolve("crypto/core/streaming.js"), "utf8");
    const serviceSrc = fs.readFileSync(path.resolve("frontend/src/services/datasetService.js"), "utf8");
    expect(streamingSrc).to.not.include("FIPS 140-3");
    expect(serviceSrc).to.not.include("GENO_DATA_KEY_");
  });
});
