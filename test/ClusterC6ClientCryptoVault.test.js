import { expect } from "chai";
import hre from "hardhat";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {
  clearVaultMemoryCache,
  computeDataHash,
  computeOwnerVaultFingerprint,
  computeOwnerVaultFingerprintSync,
  computeVaultFingerprintFromCapsules,
  createWalletKeyBackup,
  decryptClinicalMetaSnapshot,
  decryptGenomicDataChunked,
  decryptKeyCapsule,
  encryptClinicalMetaSnapshot,
  encryptGenomicData,
  encryptGenomicDataChunked,
  exportPublicKey,
  exportSovereignKeyVault,
  generateAsymmetricKeyPair,
  getAllCohortBlindSaltsPersistent,
  hasConfirmedVaultBackup,
  hasConfirmedVaultBackupAsync,
  importSovereignKeyVault,
  loadOwnerCapsulePersistent,
  loadOwnerClinicalMetaSnapshotPersistent,
  markVaultBackupConfirmed,
  packageKeyCapsule,
  persistCohortBlindSaltAsync,
  restoreWalletKeyBackup,
  saveBuyerCapsulePersistent,
  saveOwnerCapsulePersistent,
  saveOwnerClinicalMetaSnapshotPersistent,
  savePersistentKeyPair,
  validateVaultPassphrase,
} from "../crypto/client_crypto.js";
import { computeIpfsCidV0, setKuboGatewayEndpoint, setKuboRpcEndpoint } from "../ipfs/pinata_uploader.js";
import {
  captureClinicalMetaSnapshotBeforeRevoke,
  decryptDatasetPayload,
  fetchPhenopacketMetadata,
  publishGenomicDataset,
  rotateRevokedDatasetEncryption,
  updateDatasetStatus,
} from "../frontend/src/services/datasetService.js";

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

    // Seed activeVaultAccount for walletA, then verify walletB export/confirmation never hijacks walletA's active scope
    await saveOwnerCapsulePersistent("QmWalletAScopeAnchor11111111111111111111111111", '{"v":1}', walletA.address);
    expect(hasConfirmedVaultBackup(walletB.address)).to.equal(false);

    // CRY-02: Default exportSovereignKeyVault() returns JSON string (backward compatible) and NEVER auto-confirms backup!
    const vaultBJson = await exportSovereignKeyVault({
      account: walletB.address,
      password: "GenoChain-Vault-Strong!2026",
    });
    expect(vaultBJson).to.be.a("string");
    expect(hasConfirmedVaultBackup(walletB.address)).to.equal(false);

    // Explicit confirmation with exported fingerprint flips confirmed state without hijacking walletA's active scope
    const vaultBMeta = await exportSovereignKeyVault({
      account: walletB.address,
      password: "GenoChain-Vault-Strong!2026",
      includeMeta: true,
    });
    expect(vaultBMeta.payloadJson).to.be.a("string");
    expect(vaultBMeta.vaultFingerprint).to.be.a("string").and.include("vf1:");
    markVaultBackupConfirmed(walletB.address, vaultBMeta.vaultFingerprint);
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

    // #5: String hex key passed to encryptGenomicData & encryptGenomicDataChunked produces extractable=false CryptoKey
    // while keeping knownKeyHex NIST 2^32 invocation-budget tracking and keyHex intact.
    const fixedHexKey = "ab".repeat(32);
    const encHexSingle = await encryptGenomicData("ALDH2_rs671_HEX_NON_EXT", fixedHexKey);
    expect(encHexSingle.activeKey.extractable).to.equal(false);
    expect(encHexSingle.keyHex).to.equal(fixedHexKey);
    expect(encHexSingle.invocationSequence).to.be.greaterThanOrEqual(1);

    const encHexChunk = await encryptGenomicDataChunked(sampleText, { key: fixedHexKey });
    expect(encHexChunk.activeKey.extractable).to.equal(false);
    expect(encHexChunk.keyHex).to.equal(fixedHexKey);
    expect(encHexChunk.invocationSequence).to.be.greaterThan(encHexSingle.invocationSequence);
    expect(await decryptGenomicDataChunked(encHexChunk.payload, encHexChunk.activeKey)).to.equal(sampleText);

    // #8: exportSovereignVault defaults verifyDeterministicSignature=true for passwordless wallet-signature backups
    const { exportSovereignVault } = await import("../frontend/src/services/datasetService.js");
    let signCallCount = 0;
    const nonDetSigner = {
      address: "0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC",
      async signMessage() {
        signCallCount += 1;
        return "0x" + (signCallCount % 2 === 1 ? "11" : "22").repeat(65);
      },
    };
    let nonDetRejected = false;
    try {
      await exportSovereignVault({ signer: nonDetSigner, account: nonDetSigner.address });
    } catch (e) {
      nonDetRejected = /Non-deterministic wallet signature detected/i.test(String(e?.message || ""));
    }
    expect(nonDetRejected).to.equal(true);
    expect(signCallCount).to.equal(2);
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
    const keyVaultSrc = fs.readFileSync(path.resolve("crypto/storage/key_vault.js"), "utf8");
    const vaultUiSrc = fs.readFileSync(path.resolve("frontend/src/features/donor/PatientSovereignVault.jsx"), "utf8");
    expect(streamingSrc).to.not.include("FIPS 140-3");
    expect(serviceSrc).to.not.include("GENO_DATA_KEY_");
    expect(keyVaultSrc).to.not.include("GENOCHAIN_IDB_COHORT_SALT_PLAIN_V1");
    expect(vaultUiSrc).to.include("rotateRevokedDatasetEncryption");
    expect(vaultUiSrc).to.include("btn-vault-rotate-");
  });

  it("F-07 & F-12: executes rotateRevokedDatasetEncryption end-to-end, enforces allowLegacyGnc1 in decryptDatasetPayload, and encrypts >500-char cohort salts in IndexedDB without PLAIN_V1 or activeVaultAccount mutation", async function () {
    const { ethers } = await hre.network.create();
    const [admin, donor, buyer, walletOther] = await ethers.getSigners();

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

    // Spin up in-process Kubo HTTP stub for end-to-end publishGenomicDataset + rotateRevokedDatasetEncryption + decryptDatasetPayload
    const kuboBlobs = new Map();
    const kuboStub = http.createServer(async (req, res) => {
      const url = new URL(req.url, "http://127.0.0.1");
      if (req.method === "POST" && url.pathname === "/api/v0/add") {
        const chunks = [];
        for await (const c of req) chunks.push(c);
        const rawBody = Buffer.concat(chunks);
        const marker = Buffer.from("\r\n\r\n");
        const headerEnd = rawBody.indexOf(marker);
        const trailingBoundary = rawBody.lastIndexOf(Buffer.from("\r\n--"));
        const fileBytes =
          headerEnd !== -1 && trailingBoundary > headerEnd + 4
            ? new Uint8Array(rawBody.subarray(headerEnd + 4, trailingBoundary))
            : new Uint8Array(rawBody);
        const cid = await computeIpfsCidV0(fileBytes);
        kuboBlobs.set(cid, fileBytes);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Name: "blob", Hash: cid, Size: String(fileBytes.byteLength) }));
        return;
      }
      if (req.method === "POST" && url.pathname === "/api/v0/cat") {
        const cid = url.searchParams.get("arg") || "";
        const b = kuboBlobs.get(cid);
        if (!b) {
          res.writeHead(404);
          res.end("not found");
          return;
        }
        res.writeHead(200, { "Content-Type": "application/octet-stream" });
        res.end(Buffer.from(b));
        return;
      }
      if (req.method === "GET" && url.pathname.startsWith("/ipfs/")) {
        const cid = url.pathname.replace(/^\/ipfs\//, "").split("/")[0];
        const b = kuboBlobs.get(cid);
        if (!b) {
          res.writeHead(404);
          res.end("not found");
          return;
        }
        res.writeHead(200, { "Content-Type": "application/octet-stream" });
        res.end(Buffer.from(b));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ Version: "0.32.1", Bootstrap: [], Routing: { Type: "none" }, Peers: [] }));
    });
    await new Promise((r) => kuboStub.listen(0, "127.0.0.1", r));
    const kuboUrl = `http://127.0.0.1:${kuboStub.address().port}`;
    const prevIpfsRpc = process.env.IPFS_RPC;
    process.env.IPFS_RPC = kuboUrl;
    setKuboRpcEndpoint(kuboUrl);
    setKuboGatewayEndpoint(kuboUrl);

    const prevIdb = globalThis.indexedDB;
    const idbStores = { keypairs: new Map(), vault_capsules: new Map() };
    globalThis.indexedDB = {
      open: () => {
        const openReq = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
        queueMicrotask(() => {
          const db = {
            objectStoreNames: { contains: (n) => Boolean(idbStores[n]) },
            createObjectStore: (n) => {
              idbStores[n] = new Map();
              return {};
            },
            close: () => {},
            transaction: (storeName) => {
              const storeMap = idbStores[storeName] || (idbStores[storeName] = new Map());
              const tx = {
                oncomplete: null,
                onerror: null,
                onabort: null,
                objectStore: () => ({
                  put: (val, key) => {
                    storeMap.set(key, val);
                    const r = { result: key, error: null, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      r.onsuccess?.();
                      tx.oncomplete?.();
                    });
                    return r;
                  },
                  get: (key) => {
                    const r = { result: storeMap.get(key), error: null, onsuccess: null, onerror: null };
                    queueMicrotask(() => {
                      r.onsuccess?.();
                      tx.oncomplete?.();
                    });
                    return r;
                  },
                  openCursor: () => {
                    const entries = Array.from(storeMap.entries());
                    let idx = 0;
                    const r = { result: null, error: null, onsuccess: null, onerror: null };
                    const step = () => {
                      if (idx < entries.length) {
                        const [k, v] = entries[idx++];
                        const cursor = { key: k, value: v, continue: () => queueMicrotask(step) };
                        r.result = cursor;
                        r.onsuccess?.({ target: { result: cursor } });
                      } else {
                        r.result = null;
                        r.onsuccess?.({ target: { result: null } });
                        tx.oncomplete?.();
                      }
                    };
                    queueMicrotask(step);
                    return r;
                  },
                }),
              };
              return tx;
            },
          };
          openReq.result = db;
          openReq.onsuccess?.();
        });
        return openReq;
      },
    };

    try {
      const donorKp = await generateAsymmetricKeyPair(false);
      await savePersistentKeyPair(donor.address, donorKp);
      await (await registry.connect(donor).registerResearcherPublicKey(await exportPublicKey(donorKp.publicKey))).wait();

      const buyerKp = await generateAsymmetricKeyPair(false);
      const buyerPubJwk = await exportPublicKey(buyerKp.publicKey);
      await savePersistentKeyPair(buyer.address, buyerKp);
      await (await registry.connect(buyer).registerResearcherPublicKey(buyerPubJwk)).wait();

      const vcfPayload = "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\nchr12\t111803962\trs671\tG\tA\n";
      const v1 = await publishGenomicDataset({
        rawFileText: vcfPayload,
        subjectId: "DONOR_ROT_E2E_01",
        disease: "ALDH2 Metabolism Study",
        geneSymbol: "ALDH2",
        hpoCode: "HP:0001939",
        format: "VCF v4.2",
        ancestryRegion: "Vietnamese Kinh",
        priceGeno: "40",
        durationDays: "30",
        royaltyBps: 1000,
        account: donor.address,
        signer: donor,
        registryAddress: registry.target,
      });
      expect(v1.dataId).to.equal(1);

      // Rotate directly via rotateRevokedDatasetEncryption (autoRevokeIfNeeded=true revokes #1 -> status=2 and mints #2!)
      const rot = await rotateRevokedDatasetEncryption({
        revokedDataId: 1,
        autoRevokeIfNeeded: true,
        rawFileText: vcfPayload,
        subjectId: "DONOR_ROT_E2E_02",
        disease: "ALDH2 Metabolism Study",
        geneSymbol: "ALDH2",
        hpoCode: "HP:0001939",
        format: "VCF v4.2",
        ancestryRegion: "Vietnamese Kinh",
        priceGeno: "40",
        durationDays: "30",
        royaltyBps: 1000,
        account: donor.address,
        signer: donor,
        registryAddress: registry.target,
      });

      expect(rot.revokedDataId).to.equal(1);
      expect(rot.rotatedDataId).to.equal(2);
      expect(rot.rotatedRawCid).to.not.equal(v1.rawCid);
      expect(rot.rotatedSummaryCid).to.not.equal(v1.summaryCid);
      expect(rot.rotatedRawDataHash).to.not.equal(v1.rawDataHash);

      const rec1 = await registry.getGenomicData(1n);
      const rec2 = await registry.getGenomicData(2n);
      expect(Number(rec1.status)).to.equal(2); // Revoked untouched!
      expect(Number(rec2.status)).to.equal(0); // Active successor!

      // F-07: decryptDatasetPayload rejects GNC1 by default, succeeds when allowLegacyGnc1: true
      const rawKeyBytes = cryptoObj.getRandomValues(new Uint8Array(32));
      const keyHex = Array.from(rawKeyBytes).map((b) => b.toString(16).padStart(2, "0")).join("");
      const gnc1Bytes = await buildLegacyGnc1Payload(new TextEncoder().encode(vcfPayload), rawKeyBytes);
      const gnc1Hash = await computeDataHash(gnc1Bytes);
      const gnc1Cid = await computeIpfsCidV0(gnc1Bytes);
      kuboBlobs.set(gnc1Cid, gnc1Bytes);
      await (
        await registry
          .connect(donor)
          .registerGenomicData(gnc1Hash, gnc1Cid, rot.rotatedSummaryCid, rot.rotatedMetadataCid, `ipfs://${rot.rotatedMetadataCid}`, ethers.parseEther("25"), 86400, 1000)
      ).wait();
      await (await registry.connect(buyer).grantAccess(3n, ethers.parseEther("25"))).wait();
      const gnc1Capsule = await packageKeyCapsule(keyHex, buyerPubJwk, buyer.address, donor.address);
      await (await registry.connect(donor).storeTransformedCapsule(3n, buyer.address, gnc1Capsule)).wait();
      await saveBuyerCapsulePersistent(gnc1Cid, gnc1Capsule, buyer.address, 3);

      const gnc1Dataset = {
        dataId: 3,
        rawCid: gnc1Cid,
        rawDataHash: gnc1Hash,
        currentOwner: donor.address,
      };
      let defaultServiceGnc1Rejected = false;
      try {
        await decryptDatasetPayload({
          dataset: gnc1Dataset,
          account: buyer.address,
          contracts: { registry },
          signer: buyer,
          researcherKeyPair: buyerKp,
        });
      } catch (err) {
        defaultServiceGnc1Rejected = /Legacy GNC1 chunked payload rejected by default/i.test(err.message);
      }
      expect(defaultServiceGnc1Rejected).to.equal(true);

      const recoveredFromService = await decryptDatasetPayload({
        dataset: gnc1Dataset,
        account: buyer.address,
        contracts: { registry },
        signer: buyer,
        researcherKeyPair: buyerKp,
        allowLegacyGnc1: true,
      });
      expect(recoveredFromService).to.equal(vcfPayload);

      // F-07: >500-char cohort salt + entries encrypted via RSA-OAEP + ephemeral AES-256-GCM in IndexedDB (0 PLAIN_V1, 0 activeVaultAccount mutation)
      await saveOwnerCapsulePersistent("QmActiveAnchorForDonor1111111111111111111111111", '{"anchor":true}', donor.address);
      const hugeSalt = "PRIVATE_LONG_SALT_" + "9f8e7d6c5b4a".repeat(55); // > 650 chars (> RSA-OAEP 190B block limit!)
      const entries = [
        { key: "gene", value: "ALDH2" },
        { key: "ancestry", value: "HANCESTRO:0755" },
      ];
      // Note: walletOther has NO pre-initialized RSA keypair yet — concurrent persistCohortBlindSaltAsync calls share single keypair init with preserveActiveAccount=true!
      await Promise.all([
        persistCohortBlindSaltAsync(walletOther.address, "77", hugeSalt, entries),
        persistCohortBlindSaltAsync(walletOther.address, "78", "0x" + "ab".repeat(32), [{ key: "rsid", value: "rs671" }]),
      ]);

      // Active vault account MUST still be donor.address!
      expect(await loadOwnerCapsulePersistent("QmActiveAnchorForDonor1111111111111111111111111")).to.equal('{"anchor":true}');

      const idbRaw = idbStores.vault_capsules.get(`cohort_salt:${walletOther.address.toLowerCase()}:77`);
      expect(idbRaw).to.be.a("string");
      expect(idbRaw).to.include("GENOCHAIN_IDB_COHORT_SALT_V2");
      expect(idbRaw).to.include("rsa-oaep-aes256gcm-v2");
      expect(idbRaw).to.not.include("PLAIN_V1");
      expect(idbRaw).to.not.include(hugeSalt);
      expect(idbRaw).to.not.include("ALDH2");

      // Wipe RAM and verify clean IndexedDB decryption of BOTH concurrently persisted cohort salts
      const keypairBackupInIdb = idbStores.keypairs.get(walletOther.address.toLowerCase());
      expect(keypairBackupInIdb).to.exist;
      clearVaultMemoryCache();
      const hydrated = await getAllCohortBlindSaltsPersistent(walletOther.address);
      expect(hydrated).to.have.lengthOf(2);
      const hydrated77 = hydrated.find((r) => r.scopeId === "77");
      expect(hydrated77?.salt).to.equal(hugeSalt);
      expect(hydrated77?.entries).to.deep.equal(entries);

      // Verify GENO-WALLET-BACKUP-v2 also preserves and restores cohortSalts across devices
      const walletBackupJson = await createWalletKeyBackup(walletOther, walletOther.address, keypairBackupInIdb);
      clearVaultMemoryCache();
      idbStores.vault_capsules.clear();
      const walletRestoreRes = await restoreWalletKeyBackup(walletOther, walletOther.address, walletBackupJson);
      expect(walletRestoreRes.restoredCohortSaltsCount).to.equal(2);
      const restoredWalletSalts = await getAllCohortBlindSaltsPersistent(walletOther.address);
      expect(restoredWalletSalts.find((r) => r.scopeId === "77")?.salt).to.equal(hugeSalt);
    } finally {
      globalThis.indexedDB = prevIdb;
      if (prevIpfsRpc === undefined) delete process.env.IPFS_RPC;
      else process.env.IPFS_RPC = prevIpfsRpc;
      setKuboRpcEndpoint("http://127.0.0.1:5001");
      setKuboGatewayEndpoint("http://127.0.0.1:8080");
      await new Promise((r) => kuboStub.close(r));
    }
  });

  it("CP-2 / CRY-02: preserves default string return, binds includeMeta vaultFingerprint across picker/download branches, and keeps reminder open when a new DEK is added mid-save", async function () {
    const { ethers } = await hre.network.create();
    const [donor] = await ethers.getSigners();
    const STRONG_PW = "GenoChain-CP2-Vault!2026#";

    await saveOwnerCapsulePersistent("QmCP2FirstCid111111111111111111111111111111111", JSON.stringify({ version: "GENO-CAPSULE-v2", keyCipher: "aa11" }), donor.address);
    const fp1 = computeOwnerVaultFingerprintSync(donor.address);
    expect(fp1).to.match(/^vf1:[0-9a-f]{64}$/);
    expect(await computeOwnerVaultFingerprint(donor.address)).to.equal(fp1);

    // 1. Default return type is strictly backward-compatible JSON string and does NOT auto-confirm
    const defaultStr = await exportSovereignKeyVault({ account: donor.address, password: STRONG_PW });
    expect(defaultStr).to.be.a("string");
    expect(JSON.parse(defaultStr).format).to.equal("GENOCHAIN-ENCRYPTED-KEY-VAULT-v2");
    expect(hasConfirmedVaultBackup(donor.address)).to.equal(false);

    // 2. `{ includeMeta: true }` returns `{ payloadJson, vaultFingerprint }`
    const { payloadJson, vaultFingerprint: exportedFp1 } = await exportSovereignKeyVault({
      account: donor.address,
      password: STRONG_PW,
      includeMeta: true,
    });
    expect(payloadJson).to.be.a("string");
    expect(exportedFp1).to.equal(fp1);
    expect(hasConfirmedVaultBackup(donor.address)).to.equal(false);

    // 3. Branch A (showSaveFilePicker): AbortError and stream write error leave marker unconfirmed
    const simulatePickerSave = async ({ abort = false, writeFail = false, addDekMidSave = false }) => {
      const res = await exportSovereignKeyVault({ account: donor.address, password: STRONG_PW, includeMeta: true });
      if (abort) {
        const err = new Error("User aborted");
        err.name = "AbortError";
        throw err;
      }
      if (addDekMidSave) {
        await saveOwnerCapsulePersistent("QmCP2SecondCid22222222222222222222222222222222", JSON.stringify({ version: "GENO-CAPSULE-v2", keyCipher: "bb22" }), donor.address);
      }
      if (writeFail) {
        throw new Error("Disk full during writable.close()");
      }
      markVaultBackupConfirmed(donor.address, res.vaultFingerprint);
      return res.vaultFingerprint;
    };

    let aborted = false;
    try { await simulatePickerSave({ abort: true }); } catch (e) { aborted = e.name === "AbortError"; }
    expect(aborted).to.equal(true);
    expect(hasConfirmedVaultBackup(donor.address)).to.equal(false);

    let writeFailed = false;
    try { await simulatePickerSave({ writeFail: true }); } catch { writeFailed = true; }
    expect(writeFailed).to.equal(true);
    expect(hasConfirmedVaultBackup(donor.address)).to.equal(false);

    // Confirming exact exportedFp1 while a new DEK was added mid-save STILL keeps hasConfirmedVaultBackup === false!
    const confirmedOldFp = await simulatePickerSave({ addDekMidSave: true });
    expect(confirmedOldFp).to.equal(fp1);
    const fp2 = computeOwnerVaultFingerprintSync(donor.address);
    expect(fp2).to.not.equal(fp1);
    expect(hasConfirmedVaultBackup(donor.address)).to.equal(false);
    expect(hasConfirmedVaultBackup(donor.address, fp1)).to.equal(true);

    // 4. Branch B (<a download> + explicit #btn-confirm-vault-saved): download alone leaves false; confirming stale fp2 after 3rd DEK stays false; fresh export + confirm turns true
    const dlExport = await exportSovereignKeyVault({ account: donor.address, password: STRONG_PW, includeMeta: true });
    expect(dlExport.vaultFingerprint).to.equal(fp2);
    expect(hasConfirmedVaultBackup(donor.address)).to.equal(false);

    // Add 3rd DEK before clicking "Tôi đã lưu tệp sao lưu an toàn"
    await saveOwnerCapsulePersistent("QmCP2ThirdCid333333333333333333333333333333333", JSON.stringify({ version: "GENO-CAPSULE-v2", keyCipher: "cc33" }), donor.address);
    markVaultBackupConfirmed(donor.address, dlExport.vaultFingerprint);
    expect(hasConfirmedVaultBackup(donor.address)).to.equal(false);

    // Final fresh export + confirm matches live fp3 -> true
    const finalExport = await exportSovereignKeyVault({ account: donor.address, password: STRONG_PW, includeMeta: true });
    markVaultBackupConfirmed(donor.address, finalExport.vaultFingerprint);
    expect(hasConfirmedVaultBackup(donor.address)).to.equal(true);

    // 5. Reload-resilience (IndexedDB vs RAM): reloading page (empty RAM) + minting a new capsule -> export + confirm MUST succeed without false alert,
    //    AND reloading with an unbacked-up IndexedDB capsule MUST return false via hasConfirmedVaultBackupAsync (zero false positive!)
    const prevIdbC2 = globalThis.indexedDB;
    const prevWinC2 = globalThis.window;
    const idbC2 = { keypairs: new Map(), vault_capsules: new Map() };
    const lsC2 = new Map();
    const mockIdbC2 = {
      open: () => {
        const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
        queueMicrotask(() => {
          const db = {
            objectStoreNames: { contains: (n) => Boolean(idbC2[n]) },
            createObjectStore: (n) => { idbC2[n] = new Map(); return {}; },
            close: () => {},
            transaction: (storeName) => {
              const m = idbC2[storeName] || (idbC2[storeName] = new Map());
              const tx = {
                oncomplete: null, onerror: null, onabort: null,
                objectStore: () => ({
                  put: (val, key) => { m.set(key, val); const r = { result: key, onsuccess: null }; queueMicrotask(() => { r.onsuccess?.(); tx.oncomplete?.(); }); return r; },
                  get: (key) => { const r = { result: m.get(key), onsuccess: null }; queueMicrotask(() => { r.onsuccess?.(); tx.oncomplete?.(); }); return r; },
                  openCursor: () => {
                    const entries = Array.from(m.entries()); let idx = 0; const r = { result: null, onsuccess: null };
                    const step = () => {
                      if (idx < entries.length) { const [k, v] = entries[idx++]; const c = { key: k, value: v, continue: () => queueMicrotask(step) }; r.result = c; r.onsuccess?.({ target: { result: c } }); }
                      else { r.result = null; r.onsuccess?.({ target: { result: null } }); tx.oncomplete?.(); }
                    };
                    queueMicrotask(step); return r;
                  },
                }),
              };
              return tx;
            },
          };
          req.result = db; req.onsuccess?.();
        });
        return req;
      },
    };
    globalThis.window = {
      indexedDB: mockIdbC2,
      localStorage: {
        getItem: (k) => (lsC2.has(k) ? lsC2.get(k) : null),
        setItem: (k, v) => lsC2.set(k, String(v)),
        removeItem: (k) => lsC2.delete(k),
      },
    };
    globalThis.indexedDB = mockIdbC2;
    try {
      clearVaultMemoryCache();
      await saveOwnerCapsulePersistent("QmReloadCidOne1111111111111111111111111111111", JSON.stringify({ version: "GENO-CAPSULE-v2", keyCipher: "11" }), donor.address);
      const expOne = await exportSovereignKeyVault({ account: donor.address, password: STRONG_PW, includeMeta: true });
      markVaultBackupConfirmed(donor.address, expOne.vaultFingerprint);
      expect(await hasConfirmedVaultBackupAsync(donor.address)).to.equal(true);
      // Simulate another tab/session adding CidTwo directly into IndexedDB + browser reload wiping RAM
      idbC2.vault_capsules.set(`${donor.address.toLowerCase()}:QmReloadCidTwo2222222222222222222222222222222`, JSON.stringify({ version: "GENO-CAPSULE-v2", keyCipher: "22" }));
      clearVaultMemoryCache();
      // Authoritative async check MUST return false (no false positive on empty RAM!)
      expect(await hasConfirmedVaultBackupAsync(donor.address)).to.equal(false);
      // Reload again, mint CidThree into RAM + IDB, export full backup and confirm -> BOTH sync & async MUST return true!
      clearVaultMemoryCache();
      await saveOwnerCapsulePersistent("QmReloadCidThr3333333333333333333333333333333", JSON.stringify({ version: "GENO-CAPSULE-v2", keyCipher: "33" }), donor.address);
      const expAll = await exportSovereignKeyVault({ account: donor.address, password: STRONG_PW, includeMeta: true });
      markVaultBackupConfirmed(donor.address, expAll.vaultFingerprint);
      expect(hasConfirmedVaultBackup(donor.address)).to.equal(true);
      expect(await hasConfirmedVaultBackupAsync(donor.address)).to.equal(true);
    } finally {
      globalThis.indexedDB = prevIdbC2;
      globalThis.window = prevWinC2;
      clearVaultMemoryCache();
    }

    // Verify UI wiring in PatientSovereignVault.jsx and DragDropMintingStudio.jsx
    const vaultUi = fs.readFileSync(path.resolve("frontend/src/features/donor/PatientSovereignVault.jsx"), "utf8");
    const studioUi = fs.readFileSync(path.resolve("frontend/src/features/donor/DragDropMintingStudio.jsx"), "utf8");
    expect(vaultUi).to.include('id="btn-export-vault-picker"');
    expect(vaultUi).to.include('id="btn-export-vault-download"');
    expect(vaultUi).to.include('id="btn-confirm-vault-saved"');
    expect(vaultUi).to.include("includeMeta: true");
    expect(vaultUi).to.include("hasConfirmedVaultBackupAsync");
    expect(vaultUi).to.include("await writable.close()");
    expect(studioUi).to.include('id="btn-post-mint-vault-picker"');
    expect(studioUi).to.include('id="btn-post-mint-vault-download"');
    expect(studioUi).to.include('id="btn-post-mint-confirm-vault-saved"');
    expect(studioUi).to.include("includeMeta: true");
    expect(studioUi).to.include("hasConfirmedVaultBackupAsync");
    expect(computeVaultFingerprintFromCapsules(null)).to.equal("vf1:empty");
  });

  it("CP-2 / PRIV-04 & PRIV-02: backfills legacy Active clinicalMetaSnapshot before revoke (non-blocking on Gateway outage), survives fresh-browser RSA restore under Gateway 403, and fails closed when all sources lost", async function () {
    const { ethers } = await hre.network.create();
    const [admin, donor] = await ethers.getSigners();
    const STRONG_PW = "GenoChain-CP2-Meta!2026#";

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

    // Stub Kubo/Gateway that can toggle 403 on revoked CIDs and simulate network outage
    const blobs = new Map();
    const revokedBlockedCids = new Set();
    let simulateGatewayOutage = false;

    const gwStub = http.createServer(async (req, res) => {
      const url = new URL(req.url, "http://127.0.0.1");
      if (req.method === "POST" && url.pathname === "/api/v0/add") {
        const chunks = [];
        for await (const c of req) chunks.push(c);
        const rawBody = Buffer.concat(chunks);
        const marker = Buffer.from("\r\n\r\n");
        const headerEnd = rawBody.indexOf(marker);
        const trailingBoundary = rawBody.lastIndexOf(Buffer.from("\r\n--"));
        const fileBytes =
          headerEnd !== -1 && trailingBoundary > headerEnd + 4
            ? new Uint8Array(rawBody.subarray(headerEnd + 4, trailingBoundary))
            : new Uint8Array(rawBody);
        const cid = await computeIpfsCidV0(fileBytes);
        blobs.set(cid, fileBytes);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ Name: "blob", Hash: cid, Size: String(fileBytes.byteLength) }));
        return;
      }
      if ((req.method === "POST" && url.pathname === "/api/v0/cat") || (req.method === "GET" && url.pathname.startsWith("/ipfs/"))) {
        const cid = req.method === "POST" ? (url.searchParams.get("arg") || "") : url.pathname.replace(/^\/ipfs\//, "").split("/")[0];
        if (simulateGatewayOutage) {
          res.writeHead(503, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "gateway_offline" }));
          return;
        }
        if (revokedBlockedCids.has(cid)) {
          res.writeHead(403, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "dataset_revoked_forbidden" }));
          return;
        }
        const b = blobs.get(cid);
        if (!b) {
          res.writeHead(404);
          res.end("not found");
          return;
        }
        res.writeHead(200, { "Content-Type": "application/octet-stream" });
        res.end(Buffer.from(b));
        return;
      }
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ Version: "0.32.1", Bootstrap: [], Routing: { Type: "none" }, Peers: [] }));
    });
    await new Promise((r) => gwStub.listen(0, "127.0.0.1", r));
    const gwUrl = `http://127.0.0.1:${gwStub.address().port}`;
    const prevIpfsRpc = process.env.IPFS_RPC;
    process.env.IPFS_RPC = gwUrl;
    setKuboRpcEndpoint(gwUrl);
    setKuboGatewayEndpoint(gwUrl);

    const prevIdb = globalThis.indexedDB;
    const idbStores = { keypairs: new Map(), vault_capsules: new Map() };
    globalThis.indexedDB = {
      open: () => {
        const openReq = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
        queueMicrotask(() => {
          const db = {
            objectStoreNames: { contains: (n) => Boolean(idbStores[n]) },
            createObjectStore: (n) => { idbStores[n] = new Map(); return {}; },
            close: () => {},
            transaction: (storeName) => {
              const storeMap = idbStores[storeName] || (idbStores[storeName] = new Map());
              const tx = {
                oncomplete: null, onerror: null, onabort: null,
                objectStore: () => ({
                  put: (val, key) => {
                    storeMap.set(key, val);
                    const r = { result: key, error: null, onsuccess: null, onerror: null };
                    queueMicrotask(() => { r.onsuccess?.(); tx.oncomplete?.(); });
                    return r;
                  },
                  get: (key) => {
                    const r = { result: storeMap.get(key), error: null, onsuccess: null, onerror: null };
                    queueMicrotask(() => { r.onsuccess?.(); tx.oncomplete?.(); });
                    return r;
                  },
                  openCursor: () => {
                    const entries = Array.from(storeMap.entries());
                    let idx = 0;
                    const r = { result: null, error: null, onsuccess: null, onerror: null };
                    const step = () => {
                      if (idx < entries.length) {
                        const [k, v] = entries[idx++];
                        const cursor = { key: k, value: v, continue: () => queueMicrotask(step) };
                        r.result = cursor;
                        r.onsuccess?.({ target: { result: cursor } });
                      } else {
                        r.result = null;
                        r.onsuccess?.({ target: { result: null } });
                        tx.oncomplete?.();
                      }
                    };
                    queueMicrotask(step);
                    return r;
                  },
                }),
              };
              return tx;
            },
          };
          openReq.result = db;
          openReq.onsuccess?.();
        });
        return openReq;
      },
    };

    try {
      const donorKp1 = await generateAsymmetricKeyPair(false);
      await savePersistentKeyPair(donor.address, donorKp1);
      await (await registry.connect(donor).registerResearcherPublicKey(await exportPublicKey(donorKp1.publicKey))).wait();

      const vcfPayload = "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\nchr12\t111803962\trs671\tG\tA\n";
      const pub1 = await publishGenomicDataset({
        rawFileText: vcfPayload,
        subjectId: "DONOR_CP2_LEGACY_01",
        disease: "ALDH2 Ethanol Metabolism Variant Cohort",
        geneSymbol: "ALDH2",
        hpoCode: "HP:0001939",
        format: "VCF v4.2",
        ancestryRegion: "Vietnamese Kinh",
        clinicalSignificance: "Benign Polymorphism",
        zygosity: "0/1 Heterozygous",
        priceGeno: "60",
        durationDays: "30",
        royaltyBps: 1000,
        account: donor.address,
        signer: donor,
        registryAddress: registry.target,
      });
      expect(pub1.dataId).to.equal(1);

      // Verify publish auto-saved GENO-CLINICAL-META-SNAPSHOT-v1; now delete it to simulate a LEGACY Active dataset!
      const snapKey1 = `clinical_meta:${donor.address.toLowerCase()}:${pub1.rawCid}`;
      expect(idbStores.vault_capsules.has(snapKey1)).to.equal(true);
      idbStores.vault_capsules.delete(snapKey1);
      clearVaultMemoryCache();
      expect(await loadOwnerClinicalMetaSnapshotPersistent(pub1.rawCid, donor.address)).to.equal(null);

      // Case A: Pre-revoke backfill on legacy Active dataset while Gateway is online captures snapshot + executes revoke!
      const ds1MetaObj = {
        dataId: 1,
        rawCid: pub1.rawCid,
        summaryCid: pub1.summaryCid,
        metadataCid: pub1.metadataCid,
        price: 60,
        durationDays: 30,
        royaltyBps: 1000,
      };
      const rev1 = await updateDatasetStatus({
        dataId: 1,
        newStatusNum: 2,
        signer: donor,
        account: donor.address,
        contracts: { registry },
        dataset: ds1MetaObj,
        researcherKeyPair: donorKp1,
        registryAddress: registry.target,
      });
      expect(rev1.snapshotCapture?.captured).to.equal(true);
      expect(Number((await registry.getGenomicData(1n)).status)).to.equal(2);
      const backfilledEnv = await loadOwnerClinicalMetaSnapshotPersistent(pub1.rawCid, donor.address);
      expect(backfilledEnv).to.exist;
      expect(backfilledEnv.format).to.equal("GENO-CLINICAL-META-SNAPSHOT-v1");

      // Case B: Legacy Active dataset while Gateway is OFFLINE warns, yet STILL executes revokeDataset without blocking!
      const pub2 = await publishGenomicDataset({
        rawFileText: vcfPayload,
        subjectId: "DONOR_CP2_LEGACY_02",
        disease: "ACTN3 Athletic Sprint Trait",
        geneSymbol: "ACTN3",
        hpoCode: "HP:0003700",
        format: "VCF v4.2",
        ancestryRegion: "East Asian",
        priceGeno: "45",
        durationDays: "30",
        royaltyBps: 1000,
        account: donor.address,
        signer: donor,
        registryAddress: registry.target,
      });
      idbStores.vault_capsules.delete(`clinical_meta:${donor.address.toLowerCase()}:${pub2.rawCid}`);
      clearVaultMemoryCache();
      simulateGatewayOutage = true;
      const rev2 = await updateDatasetStatus({
        dataId: 2,
        newStatusNum: 2,
        signer: donor,
        account: donor.address,
        contracts: { registry },
        dataset: { dataId: 2, rawCid: pub2.rawCid, summaryCid: pub2.summaryCid, metadataCid: pub2.metadataCid },
        researcherKeyPair: donorKp1,
        registryAddress: registry.target,
      });
      simulateGatewayOutage = false;
      expect(rev2.snapshotCapture?.warning).to.be.a("string").and.not.empty;
      expect(Number((await registry.getGenomicData(2n)).status)).to.equal(2);

      // Case C: Export Vault V2 -> wipe browser -> generate BRAND-NEW RSA keypair -> import Vault V2 -> Gateway returns 403 for revoked #1 -> rotate preserves 100% original metadata!
      const vaultExportV2 = await exportSovereignKeyVault({
        account: donor.address,
        password: STRONG_PW,
      });

      // Wipe browser RAM + IndexedDB completely (fresh browser)
      clearVaultMemoryCache();
      idbStores.keypairs.clear();
      idbStores.vault_capsules.clear();

      // Fresh browser creates a brand-new RSA-OAEP keypair
      const donorKpFresh = await generateAsymmetricKeyPair(false);
      await savePersistentKeyPair(donor.address, donorKpFresh);
      await (await registry.connect(donor).registerResearcherPublicKey(await exportPublicKey(donorKpFresh.publicKey))).wait();

      const importRes = await importSovereignKeyVault({
        account: donor.address,
        backupData: vaultExportV2,
        password: STRONG_PW,
      });
      expect(importRes.keyRotated).to.equal(true);
      expect(importRes.restoredCount).to.be.at.least(1);

      // Private Gateway now returns 403 Forbidden for all CIDs of Revoked dataset #1!
      revokedBlockedCids.add(pub1.rawCid);
      revokedBlockedCids.add(pub1.summaryCid);
      revokedBlockedCids.add(pub1.metadataCid);

      // Rotate #1 on the fresh browser WITHOUT passing manual metadata fields!
      const rotFresh = await rotateRevokedDatasetEncryption({
        revokedDataId: 1,
        rawFileText: vcfPayload,
        priceGeno: "60",
        durationDays: "30",
        royaltyBps: 1000,
        account: donor.address,
        signer: donor,
        registryAddress: registry.target,
        researcherKeyPair: donorKpFresh,
      });
      expect(rotFresh.rotatedDataId).to.equal(3);
      expect(rotFresh.metadataSource).to.equal("local_encrypted_snapshot");
      expect(rotFresh.preservedMetadata).to.exist;
      expect(rotFresh.preservedMetadata.geneSymbol).to.equal("ALDH2");
      expect(rotFresh.preservedMetadata.disease).to.include("ALDH2");
      expect(rotFresh.preservedMetadata.ancestryRegion).to.include("Vietnamese");

      // Case D: Delete all local snapshots + Gateway 403 -> rotation without manual metadata FAILS CLOSED cleanly!
      idbStores.vault_capsules.delete(`clinical_meta:${donor.address.toLowerCase()}:${pub1.rawCid}`);
      clearVaultMemoryCache();
      let allLostRejected = false;
      try {
        await rotateRevokedDatasetEncryption({
          revokedDataId: 1,
          rawFileText: vcfPayload,
          priceGeno: "60",
          durationDays: "30",
          royaltyBps: 1000,
          account: donor.address,
          signer: donor,
          registryAddress: registry.target,
          researcherKeyPair: donorKpFresh,
        });
      } catch (err) {
        allLostRejected = /Cannot rotate revoked dataset #1 because all clinical metadata sources are unavailable/i.test(err.message);
      }
      expect(allLostRejected).to.equal(true);

      // Also verify AAD binding tamper rejection on encryptClinicalMetaSnapshot / decryptClinicalMetaSnapshot
      const testKey = "11".repeat(32);
      const env = await encryptClinicalMetaSnapshot({
        clinicalMeta: { geneSymbol: "ALDH2", disease: "Test Trait" },
        summaryKeyHex: testKey,
        rawCid: pub1.rawCid,
        account: donor.address,
        dataId: 1,
      });
      const decOk = await decryptClinicalMetaSnapshot({ envelope: env, summaryKeyHex: testKey, rawCid: pub1.rawCid, account: donor.address });
      expect(decOk.geneSymbol).to.equal("ALDH2");
      let aadTamperFailed = false;
      try {
        await decryptClinicalMetaSnapshot({ envelope: { ...env, dataId: "999" }, summaryKeyHex: testKey, rawCid: pub1.rawCid, account: donor.address });
      } catch {
        aadTamperFailed = true;
      }
      expect(aadTamperFailed).to.equal(true);
    } finally {
      globalThis.indexedDB = prevIdb;
      if (prevIpfsRpc === undefined) delete process.env.IPFS_RPC;
      else process.env.IPFS_RPC = prevIpfsRpc;
      setKuboRpcEndpoint("http://127.0.0.1:5001");
      setKuboGatewayEndpoint("http://127.0.0.1:8080");
      await new Promise((r) => gwStub.close(r));
    }
  });

  it("Low #4: clears pendingConfirmFingerprint / postMintPendingFingerprint on wallet switch and guards async export against cross-wallet localStorage pollution", async function () {
    const vaultSrc = fs.readFileSync(
      path.resolve("frontend/src/features/donor/PatientSovereignVault.jsx"),
      "utf8"
    );
    const studioSrc = fs.readFileSync(
      path.resolve("frontend/src/features/donor/DragDropMintingStudio.jsx"),
      "utf8"
    );

    // 1. Both components MUST clear pending confirmation fingerprints inside a useEffect([account]) hook
    expect(vaultSrc).to.match(/useEffect\(\(\)\s*=>\s*\{[\s\S]*?setPendingConfirmFingerprint\(""\);[\s\S]*?\},\s*\[account\]\)/);
    expect(studioSrc).to.match(/useEffect\(\(\)\s*=>\s*\{[\s\S]*?setPostMintPendingFingerprint\(""\);[\s\S]*?\},\s*\[account\]\)/);

    // 2. Both components MUST snapshot exportAccount, bind pendingConfirmAccountRef / postMintConfirmAccountRef, and verify activeAccountRef.current
    expect(vaultSrc).to.include("const exportAccount = account;");
    expect(vaultSrc).to.include("pendingConfirmAccountRef");
    expect(vaultSrc).to.match(/pendingConfirmAccountRef\.current\s*!==\s*confirmAccount\.toLowerCase\(\)/);
    expect(vaultSrc).to.match(/activeAccountRef\.current[\s\S]*?setPendingConfirmFingerprint\(vaultFingerprint/);
    expect(studioSrc).to.include("const activeAccountRef = useRef(account);");
    expect(studioSrc).to.include("const exportAccount = account;");
    expect(studioSrc).to.include("postMintConfirmAccountRef");
    expect(studioSrc).to.match(/postMintConfirmAccountRef\.current\s*!==\s*confirmAccount\.toLowerCase\(\)/);
    expect(studioSrc).to.match(/activeAccountRef\.current[\s\S]*?publishAccount\.toLowerCase\(\)[\s\S]*?setNeedsPostMintBackup\(true\)/);
    expect(studioSrc).to.match(/activeAccountRef\.current[\s\S]*?setPostMintPendingFingerprint\(vaultFingerprint/);

    // 3. Verify markVaultBackupConfirmed + hasConfirmedVaultBackupAsync isolate Wallet A vs Wallet B fingerprints in localStorage + IndexedDB
    const { ethers } = await hre.network.create();
    const [, walletA, walletB] = await ethers.getSigners();
    const lsMap = new Map();
    const idbLow4 = { keypairs: new Map(), vault_capsules: new Map() };
    const mockIdbLow4 = {
      open: () => {
        const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
        queueMicrotask(() => {
          const db = {
            objectStoreNames: { contains: (n) => Boolean(idbLow4[n]) },
            createObjectStore: (n) => { idbLow4[n] = new Map(); return {}; },
            close: () => {},
            transaction: (storeName) => {
              const m = idbLow4[storeName] || (idbLow4[storeName] = new Map());
              const tx = {
                oncomplete: null, onerror: null, onabort: null,
                objectStore: () => ({
                  put: (val, key) => { m.set(key, val); const r = { result: key, onsuccess: null }; queueMicrotask(() => { r.onsuccess?.(); tx.oncomplete?.(); }); return r; },
                  get: (key) => { const r = { result: m.get(key), onsuccess: null }; queueMicrotask(() => { r.onsuccess?.(); tx.oncomplete?.(); }); return r; },
                  openCursor: () => {
                    const entries = Array.from(m.entries()); let idx = 0; const r = { result: null, onsuccess: null };
                    const step = () => {
                      if (idx < entries.length) { const [k, v] = entries[idx++]; const c = { key: k, value: v, continue: () => queueMicrotask(step) }; r.result = c; r.onsuccess?.({ target: { result: c } }); }
                      else { r.result = null; r.onsuccess?.({ target: { result: null } }); tx.oncomplete?.(); }
                    };
                    queueMicrotask(step); return r;
                  },
                }),
              };
              return tx;
            },
          };
          req.result = db; req.onsuccess?.();
        });
        return req;
      },
    };
    const prevWindow = globalThis.window;
    const prevIdb = globalThis.indexedDB;
    globalThis.window = {
      ...(prevWindow || {}),
      indexedDB: mockIdbLow4,
      localStorage: {
        getItem: (k) => (lsMap.has(k) ? lsMap.get(k) : null),
        setItem: (k, v) => lsMap.set(k, String(v)),
        removeItem: (k) => lsMap.delete(k),
      },
    };
    globalThis.indexedDB = mockIdbLow4;
    try {
      const STRONG_PW = "GenoChain-Low4-Vault!2026#";
      clearVaultMemoryCache();
      await saveOwnerCapsulePersistent("QmLow4CidWalletA111111111111111111111111111111", JSON.stringify({ version: "GENO-CAPSULE-v2", keyCipher: "aa11" }), walletA.address);
      await saveOwnerCapsulePersistent("QmLow4CidWalletB222222222222222222222222222222", JSON.stringify({ version: "GENO-CAPSULE-v2", keyCipher: "bb22" }), walletB.address);

      const expA = await exportSovereignKeyVault({ account: walletA.address, password: STRONG_PW, includeMeta: true });
      const expB = await exportSovereignKeyVault({ account: walletB.address, password: STRONG_PW, includeMeta: true });
      expect(expA.vaultFingerprint).to.not.equal(expB.vaultFingerprint);

      // Confirming Wallet A's fingerprint MUST NOT mark Wallet B as confirmed (nor pollute Wallet B's localStorage key)
      markVaultBackupConfirmed(walletA.address, expA.vaultFingerprint);
      expect(await hasConfirmedVaultBackupAsync(walletA.address)).to.equal(true);
      expect(await hasConfirmedVaultBackupAsync(walletB.address)).to.equal(false);
      expect(lsMap.get(`GENOCHAIN_VAULT_BACKUP_CONFIRMED_${walletB.address.toLowerCase()}`)).to.equal(undefined);

      // Even if Wallet A's fingerprint were mistakenly written under Wallet B, fingerprint mismatch MUST return false!
      markVaultBackupConfirmed(walletB.address, expA.vaultFingerprint);
      expect(await hasConfirmedVaultBackupAsync(walletB.address)).to.equal(false);
    } finally {
      if (prevWindow === undefined) delete globalThis.window;
      else globalThis.window = prevWindow;
      if (prevIdb === undefined) delete globalThis.indexedDB;
      else globalThis.indexedDB = prevIdb;
      clearVaultMemoryCache();
    }
  });

  it("PRIV-04 / PRIV-02: W3C IDBTransaction.abort() rolls back pending snapshot writes without polluting RAM and swallows committing InvalidStateError cleanly", async function () {
    const { ethers } = await hre.network.create();
    const [, donor] = await ethers.getSigners();
    const account = donor.address;
    const makeEnv = (cid) =>
      encryptClinicalMetaSnapshot({
        clinicalMeta: { geneSymbol: "ALDH2", disease: "Acetaldehyde Metabolism" },
        summaryKeyHex: "11".repeat(32),
        rawCid: cid,
        account,
        dataId: 42,
      });

    const prevIdb = globalThis.indexedDB;
    const prevIdbTx = globalThis.IDBTransaction;

    class MockIDBTransaction {
      constructor() {
        this.oncomplete = null;
        this.onerror = null;
        this.onabort = null;
        this.error = null;
      }
    }
    globalThis.IDBTransaction = MockIDBTransaction;

    const idbStores = { keypairs: new Map(), vault_capsules: new Map() };
    let openTxCount = 0;
    let txModeBehavior = "abortable"; // "abortable" | "committing"
    let abortThrownInvalidStateCount = 0;
    let unhandledRejectionCount = 0;
    const onUnhandled = () => {
      unhandledRejectionCount += 1;
    };
    process.on("unhandledRejection", onUnhandled);

    globalThis.indexedDB = {
      open: () => {
        const openReq = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
        queueMicrotask(() => {
          const db = {
            objectStoreNames: { contains: (n) => Boolean(idbStores[n]) },
            createObjectStore: (n) => {
              idbStores[n] = new Map();
              return {};
            },
            close: () => {},
            transaction: (storeName) => {
              openTxCount += 1;
              const storeMap = idbStores[storeName] || (idbStores[storeName] = new Map());
              const tx = new MockIDBTransaction();
              let pendingWrite = null;
              let aborted = false;
              let committing = false;
              let finished = false;
              tx.abort = () => {
                if (committing || finished) {
                  abortThrownInvalidStateCount += 1;
                  const err = new Error("Failed to execute 'abort' on 'IDBTransaction': The transaction has already started committing.");
                  err.name = "InvalidStateError";
                  throw err;
                }
                aborted = true;
                pendingWrite = null;
                const abortErr = new Error("Transaction aborted");
                abortErr.name = "AbortError";
                tx.error = abortErr;
                queueMicrotask(() => tx.onabort?.());
              };
              tx.objectStore = () => ({
                put: (val, key) => {
                  pendingWrite = { key, val };
                  const r = { result: key, error: null, onsuccess: null, onerror: null };
                  if (txModeBehavior === "committing") {
                    setTimeout(() => {
                      r.onsuccess?.();
                      committing = true;
                      setTimeout(() => {
                        if (!aborted) {
                          storeMap.set(pendingWrite.key, pendingWrite.val);
                          finished = true;
                          tx.oncomplete?.();
                        }
                      }, 35);
                    }, 5);
                  } else {
                    setTimeout(() => {
                      if (aborted) return;
                      storeMap.set(pendingWrite.key, pendingWrite.val);
                      finished = true;
                      r.onsuccess?.();
                      tx.oncomplete?.();
                    }, 45);
                  }
                  return r;
                },
                get: (key) => {
                  const r = { result: storeMap.get(key), error: null, onsuccess: null, onerror: null };
                  queueMicrotask(() => {
                    r.onsuccess?.();
                    tx.oncomplete?.();
                  });
                  return r;
                },
              });
              return tx;
            },
          };
          openReq.result = db;
          openReq.onsuccess?.();
        });
        return openReq;
      },
    };

    try {
      clearVaultMemoryCache();

      // 1. Already-aborted signal rejects immediately with AbortError before opening any IDB transaction and leaves RAM empty
      const cidPre = "QmPreAbortedSnapshot1111111111111111111111111";
      const envPre = await makeEnv(cidPre);
      const preCtrl = new AbortController();
      preCtrl.abort();
      let preErr = null;
      try {
        await saveOwnerClinicalMetaSnapshotPersistent(cidPre, envPre, account, { signal: preCtrl.signal });
      } catch (err) {
        preErr = err;
      }
      expect(preErr?.name).to.equal("AbortError");
      expect(openTxCount).to.equal(0);
      expect(await loadOwnerClinicalMetaSnapshotPersistent(cidPre, account)).to.equal(null);

      // 2. Active abortable tx aborted mid-flight: tx.abort() rolls back IDB AND memClinicalMetaStore stays empty
      const cidAbort = "QmMidFlightAbortSnapshot222222222222222222222";
      const envAbort = await makeEnv(cidAbort);
      txModeBehavior = "abortable";
      const midCtrl = new AbortController();
      let listenerRemoved = false;
      const origRemove = midCtrl.signal.removeEventListener.bind(midCtrl.signal);
      midCtrl.signal.removeEventListener = (...a) => {
        listenerRemoved = true;
        return origRemove(...a);
      };
      const pMid = saveOwnerClinicalMetaSnapshotPersistent(cidAbort, envAbort, account, { signal: midCtrl.signal });
      setTimeout(() => midCtrl.abort(), 12);
      let midErr = null;
      try {
        await pMid;
      } catch (err) {
        midErr = err;
      }
      expect(midErr?.name).to.equal("AbortError");
      expect(listenerRemoved).to.equal(true);
      expect(idbStores.vault_capsules.has(`clinical_meta:${account.toLowerCase()}:${cidAbort}`)).to.equal(false);
      expect(await loadOwnerClinicalMetaSnapshotPersistent(cidAbort, account)).to.equal(null);

      // 3. Transaction already in `committing` state when signal aborts: tx.abort() throws InvalidStateError -> swallowed cleanly,
      //    tx.oncomplete commits IDB AND updates memClinicalMetaStore consistently with 0 unhandled rejections!
      const cidCommit = "QmCommittingInvalidStateSnapshot3333333333333";
      const envCommit = await makeEnv(cidCommit);
      txModeBehavior = "committing";
      const commitCtrl = new AbortController();
      const pCommit = saveOwnerClinicalMetaSnapshotPersistent(cidCommit, envCommit, account, { signal: commitCtrl.signal });
      setTimeout(() => commitCtrl.abort(), 18); // fires after req.onsuccess (committing=true) and before tx.oncomplete (40ms)
      const commitRes = await pCommit;
      expect(commitRes).to.equal(true);
      expect(abortThrownInvalidStateCount).to.equal(1);
      expect(idbStores.vault_capsules.has(`clinical_meta:${account.toLowerCase()}:${cidCommit}`)).to.equal(true);
      const loadedCommitted = await loadOwnerClinicalMetaSnapshotPersistent(cidCommit, account);
      expect(loadedCommitted).to.deep.equal(envCommit);
      expect(unhandledRejectionCount).to.equal(0);
    } finally {
      process.off("unhandledRejection", onUnhandled);
      if (prevIdb === undefined) delete globalThis.indexedDB;
      else globalThis.indexedDB = prevIdb;
      if (prevIdbTx === undefined) delete globalThis.IDBTransaction;
      else globalThis.IDBTransaction = prevIdbTx;
      clearVaultMemoryCache();
    }
  });

  it("#12 PRIV-04 / PRIV-02: fetchPhenopacketMetadata & captureClinicalMetaSnapshotBeforeRevoke enforce allowInteractiveSiwe=false, singleAttempt=true, and AbortSignal cancellation", async function () {
    const { ethers } = await hre.network.create();
    const [, donor] = await ethers.getSigners();
    const phenoObj = {
      id: "pheno-12-unit",
      subject: { id: "DONOR_UNIT1234" },
      phenotypicFeatures: [{ type: { id: "HP:0001939", label: "Metabolism" } }],
      metaData: { created: "2026-01-01T00:00:00Z", createdBy: "GenoChain", resources: [], phenopacketSchemaVersion: "2.0.0" },
    };
    const phenoBytes = new TextEncoder().encode(JSON.stringify(phenoObj));
    const phenoCid = await computeIpfsCidV0(phenoBytes);
    const phenoHash = await computeDataHash(phenoBytes);

    let gatewayMode = "ok"; // "ok" | "503" | "slow"
    let gatewayFetchCount = 0;
    const gwServer = http.createServer((req, res) => {
      const url = new URL(req.url, "http://127.0.0.1");
      if (req.method === "GET" && url.pathname.startsWith("/ipfs/")) {
        gatewayFetchCount += 1;
        if (gatewayMode === "503") {
          res.writeHead(503, { "Content-Type": "application/json" });
          res.end(JSON.stringify({ error: "unavailable" }));
          return;
        }
        if (gatewayMode === "slow") {
          const t = setTimeout(() => {
            if (!res.writableEnded) {
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(Buffer.from(phenoBytes));
            }
          }, 4000);
          res.on("close", () => clearTimeout(t));
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(Buffer.from(phenoBytes));
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });
    await new Promise((r) => gwServer.listen(0, "127.0.0.1", r));
    const gwUrl = `http://127.0.0.1:${gwServer.address().port}`;
    const prevIpfsGw = process.env.IPFS_GATEWAY;
    const prevIpfsRpc = process.env.IPFS_RPC;
    process.env.IPFS_GATEWAY = gwUrl;
    delete process.env.IPFS_RPC;
    setKuboGatewayEndpoint(gwUrl);

    let signMessageCount = 0;
    const spiedSigner = new Proxy(donor, {
      get(target, prop, receiver) {
        if (prop === "signMessage") {
          return async (...args) => {
            signMessageCount += 1;
            return target.signMessage(...args);
          };
        }
        const val = Reflect.get(target, prop, receiver);
        return typeof val === "function" ? val.bind(target) : val;
      },
    });
    const fakeContracts = { registry: { target: "0x0000000000000000000000000000000000001234" }, signer: spiedSigner };

    const prevIdb = globalThis.indexedDB;
    let idbPutCalls = 0;
    const idbStores = { keypairs: new Map(), vault_capsules: new Map() };
    globalThis.indexedDB = {
      open: () => {
        const req = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
        queueMicrotask(() => {
          const db = {
            objectStoreNames: { contains: (n) => Boolean(idbStores[n]) },
            createObjectStore: (n) => { idbStores[n] = new Map(); return {}; },
            close: () => {},
            transaction: (storeName) => {
              const m = idbStores[storeName] || (idbStores[storeName] = new Map());
              return {
                oncomplete: null, onerror: null, onabort: null,
                objectStore: () => ({
                  put: (val, key) => {
                    idbPutCalls += 1;
                    m.set(key, val);
                    const r = { result: key, onsuccess: null };
                    queueMicrotask(() => { r.onsuccess?.(); });
                    return r;
                  },
                  get: (key) => {
                    const r = { result: m.get(key), onsuccess: null };
                    queueMicrotask(() => { r.onsuccess?.(); });
                    return r;
                  },
                }),
              };
            },
          };
          req.result = db;
          req.onsuccess?.();
        });
        return req;
      },
    };

    try {
      // 1. allowInteractiveSiwe: false guarantees 0 signer.signMessage calls even with Private Gateway configured
      gatewayMode = "ok";
      gatewayFetchCount = 0;
      signMessageCount = 0;
      const metaNoSiwe = await fetchPhenopacketMetadata({
        metadataCid: phenoCid,
        expectedMetadataHash: phenoHash,
        signer: spiedSigner,
        account: donor.address,
        contracts: fakeContracts,
        dataId: 7,
        allowInteractiveSiwe: false,
        singleAttempt: true,
      });
      expect(metaNoSiwe.id).to.equal("pheno-12-unit");
      expect(signMessageCount).to.equal(0);
      expect(gatewayFetchCount).to.equal(1);

      // Control: allowInteractiveSiwe: true DOES sign SIWE on the same Private Gateway
      signMessageCount = 0;
      await fetchPhenopacketMetadata({
        metadataCid: phenoCid,
        expectedMetadataHash: phenoHash,
        signer: spiedSigner,
        account: donor.address,
        contracts: fakeContracts,
        dataId: 7,
        allowInteractiveSiwe: true,
        singleAttempt: true,
      });
      expect(signMessageCount).to.equal(1);

      // 2. singleAttempt: true bypasses multi-retry backoff on 503 (strictly 1 HTTP request)
      gatewayMode = "503";
      gatewayFetchCount = 0;
      let err503 = null;
      try {
        await fetchPhenopacketMetadata({
          metadataCid: phenoCid,
          expectedMetadataHash: phenoHash,
          signer: spiedSigner,
          account: donor.address,
          contracts: fakeContracts,
          dataId: 7,
          allowInteractiveSiwe: false,
          singleAttempt: true,
        });
      } catch (e) {
        err503 = e;
      }
      expect(err503).to.exist;
      expect(gatewayFetchCount).to.equal(1);

      // 3. Pre-aborted and mid-flight fetchSignal abort immediately with AbortError
      gatewayMode = "slow";
      gatewayFetchCount = 0;
      const preAbort = new AbortController();
      preAbort.abort();
      let preAbortErr = null;
      try {
        await fetchPhenopacketMetadata({
          metadataCid: phenoCid,
          expectedMetadataHash: phenoHash,
          signer: spiedSigner,
          account: donor.address,
          contracts: fakeContracts,
          dataId: 7,
          allowInteractiveSiwe: false,
          singleAttempt: true,
          fetchSignal: preAbort.signal,
        });
      } catch (e) {
        preAbortErr = e;
      }
      expect(preAbortErr?.name).to.equal("AbortError");
      expect(gatewayFetchCount).to.equal(0);

      const midAbort = new AbortController();
      const tStart = Date.now();
      setTimeout(() => midAbort.abort(), 50);
      let midAbortErr = null;
      try {
        await fetchPhenopacketMetadata({
          metadataCid: phenoCid,
          expectedMetadataHash: phenoHash,
          signer: spiedSigner,
          account: donor.address,
          contracts: fakeContracts,
          dataId: 7,
          allowInteractiveSiwe: false,
          singleAttempt: true,
          fetchSignal: midAbort.signal,
        });
      } catch (e) {
        midAbortErr = e;
      }
      expect(midAbortErr?.name).to.equal("AbortError");
      expect(Date.now() - tStart).to.be.lessThan(1000);

      // 4. captureClinicalMetaSnapshotBeforeRevoke respects signal?.aborted before saving to IDB
      const donorKp = await generateAsymmetricKeyPair(false);
      await savePersistentKeyPair(donor.address, donorKp);
      idbPutCalls = 0;
      const capPreCtrl = new AbortController();
      capPreCtrl.abort();
      const capPreRes = await captureClinicalMetaSnapshotBeforeRevoke({
        dataset: { dataId: 7, rawCid: "QmRawPreAbort1111111111111111111111111111111111", metadataCid: phenoCid },
        dataId: 7,
        account: donor.address,
        signer: spiedSigner,
        contracts: fakeContracts,
        researcherKeyPair: donorKp,
        signal: capPreCtrl.signal,
      });
      expect(capPreRes.captured).to.equal(false);
      expect(idbPutCalls).to.equal(0);
    } finally {
      if (prevIdb === undefined) delete globalThis.indexedDB;
      else globalThis.indexedDB = prevIdb;
      if (prevIpfsGw === undefined) delete process.env.IPFS_GATEWAY;
      else process.env.IPFS_GATEWAY = prevIpfsGw;
      if (prevIpfsRpc === undefined) delete process.env.IPFS_RPC;
      else process.env.IPFS_RPC = prevIpfsRpc;
      setKuboGatewayEndpoint("http://127.0.0.1:8080");
      setKuboRpcEndpoint("http://127.0.0.1:5001");
      await new Promise((r) => gwServer.close(r));
      clearVaultMemoryCache();
    }
  });

  it("#12 PRIV-04 / PRIV-02: updateDatasetStatus & rotateRevokedDatasetEncryption enforce 2,500ms deadline, 0 SIWE signMessage, 0 post-deadline IDB puts, and safe abortable/committing tx settlement", async function () {
    const { ethers } = await hre.network.create();
    const [admin, donor] = await ethers.getSigners();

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

    const phenoObj = {
      id: "pheno-12-deadline",
      subject: { id: "DONOR_DEADLINE12" },
      phenotypicFeatures: [{ type: { id: "HP:0001939", label: "ALDH2 Ethanol Metabolism" } }],
      metaData: { created: "2026-01-01T00:00:00Z", createdBy: "GenoChain", resources: [], phenopacketSchemaVersion: "2.0.0" },
    };
    const phenoBytes = new TextEncoder().encode(JSON.stringify(phenoObj));
    const phenoCid = await computeIpfsCidV0(phenoBytes);
    const phenoHash = await computeDataHash(phenoBytes);

    let gwBehavior = "stalled"; // "stalled" | "fast"
    let activeTrackDataId = null;
    const gwBlobs = new Map([[phenoCid, phenoBytes]]);
    const gwStub = http.createServer(async (req, res) => {
      const url = new URL(req.url, "http://127.0.0.1");
      if (req.method === "POST" && url.pathname === "/api/v0/upload") {
        const chunks = [];
        for await (const c of req) chunks.push(c);
        const body = new Uint8Array(Buffer.concat(chunks));
        const cid = await computeIpfsCidV0(body);
        gwBlobs.set(cid, body);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ cid, size: body.byteLength }));
        return;
      }
      if (req.method === "POST" && url.pathname === "/api/v0/mint-state") {
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ ok: true, ipfsStatus: "available", pinsAlive: true, missingCids: [] }));
        return;
      }
      if (req.method === "GET" && url.pathname.startsWith("/ipfs/")) {
        const cid = url.pathname.replace(/^\/ipfs\//, "").split("/")[0];
        if (activeTrackDataId !== null) {
          try {
            const onChainRec = await registry.getGenomicData(activeTrackDataId);
            if (Number(onChainRec.status) === 2) {
              res.writeHead(403, { "Content-Type": "application/json" });
              res.end(JSON.stringify({ error: "dataset_revoked_forbidden" }));
              return;
            }
          } catch {}
        }
        const blob = gwBlobs.get(cid);
        if (gwBehavior === "stalled") {
          const t = setTimeout(() => {
            if (!res.writableEnded) {
              res.writeHead(200, { "Content-Type": "application/json" });
              res.end(blob ? Buffer.from(blob) : Buffer.from(phenoBytes));
            }
          }, 6000);
          res.on("close", () => clearTimeout(t));
          return;
        }
        if (!blob) {
          res.writeHead(404);
          res.end("not found");
          return;
        }
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(Buffer.from(blob));
        return;
      }
      res.writeHead(404);
      res.end("not found");
    });
    await new Promise((r) => gwStub.listen(0, "127.0.0.1", r));
    const gwUrl = `http://127.0.0.1:${gwStub.address().port}`;
    const prevIpfsGw = process.env.IPFS_GATEWAY;
    const prevIpfsRpc = process.env.IPFS_RPC;
    process.env.IPFS_GATEWAY = gwUrl;
    delete process.env.IPFS_RPC;
    setKuboGatewayEndpoint(gwUrl);

    const prevIdb = globalThis.indexedDB;
    const prevIdbTx = globalThis.IDBTransaction;
    class MockIDBTransaction {
      constructor() {
        this.oncomplete = null;
        this.onerror = null;
        this.onabort = null;
        this.error = null;
      }
    }
    globalThis.IDBTransaction = MockIDBTransaction;

    const idbStores = { keypairs: new Map(), vault_capsules: new Map() };
    let idbPutMode = "instant"; // "instant" | "slow_abortable" | "slow_committing"
    let snapshotPutTimestamps = [];
    let abortCalledCount = 0;
    let invalidStateThrownCount = 0;
    let unhandledRejectionCount = 0;
    const onUnhandled = () => {
      unhandledRejectionCount += 1;
    };
    process.on("unhandledRejection", onUnhandled);

    globalThis.indexedDB = {
      open: () => {
        const openReq = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
        queueMicrotask(() => {
          const db = {
            objectStoreNames: { contains: (n) => Boolean(idbStores[n]) },
            createObjectStore: (n) => { idbStores[n] = new Map(); return {}; },
            close: () => {},
            transaction: (storeName) => {
              const storeMap = idbStores[storeName] || (idbStores[storeName] = new Map());
              const tx = new MockIDBTransaction();
              let pendingWrite = null;
              let aborted = false;
              let committing = false;
              let finished = false;
              tx.abort = () => {
                abortCalledCount += 1;
                if (committing || finished) {
                  invalidStateThrownCount += 1;
                  const err = new Error("Transaction already committing.");
                  err.name = "InvalidStateError";
                  throw err;
                }
                aborted = true;
                pendingWrite = null;
                const abortErr = new Error("Transaction aborted");
                abortErr.name = "AbortError";
                tx.error = abortErr;
                queueMicrotask(() => tx.onabort?.());
              };
              tx.objectStore = () => ({
                put: (val, key) => {
                  const isClinicalSnap = typeof key === "string" && key.startsWith("clinical_meta:");
                  if (isClinicalSnap) {
                    snapshotPutTimestamps.push(Date.now());
                  }
                  const r = { result: key, error: null, onsuccess: null, onerror: null };
                  if (isClinicalSnap && idbPutMode === "slow_abortable") {
                    pendingWrite = { key, val };
                    setTimeout(() => {
                      if (aborted) return;
                      storeMap.set(pendingWrite.key, pendingWrite.val);
                      finished = true;
                      r.onsuccess?.();
                      tx.oncomplete?.();
                    }, 3500);
                    return r;
                  }
                  if (isClinicalSnap && idbPutMode === "slow_committing") {
                    pendingWrite = { key, val };
                    // Enter `committing` at ~2400ms (just before the 2500ms deadline) and complete at ~2750ms
                    setTimeout(() => {
                      if (aborted) return;
                      r.onsuccess?.();
                      committing = true;
                      setTimeout(() => {
                        if (!aborted) {
                          storeMap.set(pendingWrite.key, pendingWrite.val);
                          finished = true;
                          tx.oncomplete?.();
                        }
                      }, 350);
                    }, 2350);
                    return r;
                  }
                  storeMap.set(key, val);
                  queueMicrotask(() => {
                    r.onsuccess?.();
                    tx.oncomplete?.();
                  });
                  return r;
                },
                get: (key) => {
                  const r = { result: storeMap.get(key), error: null, onsuccess: null, onerror: null };
                  queueMicrotask(() => {
                    r.onsuccess?.();
                    tx.oncomplete?.();
                  });
                  return r;
                },
              });
              return tx;
            },
          };
          openReq.result = db;
          openReq.onsuccess?.();
        });
        return openReq;
      },
    };

    try {
      const donorKp = await generateAsymmetricKeyPair(false);
      await savePersistentKeyPair(donor.address, donorKp);
      await (await registry.connect(donor).registerResearcherPublicKey(await exportPublicKey(donorKp.publicKey))).wait();

      const rawKey = cryptoObj.getRandomValues(new Uint8Array(32));
      const rawKeyHex = Array.from(rawKey).map((b) => b.toString(16).padStart(2, "0")).join("");
      const pubJwk = await exportPublicKey(donorKp.publicKey);
      const vcf = "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\nchr12\t111803962\trs671\tG\tA\n";

      const registerLegacyDataset = async (idxLabel) => {
        const enc = await encryptGenomicDataChunked(`${vcf}#${idxLabel}\n`);
        const rawCid = await computeIpfsCidV0(enc.payload);
        const summaryCid = await computeIpfsCidV0(new TextEncoder().encode(`summary-${idxLabel}`));
        const cap = await packageKeyCapsule(rawKeyHex, pubJwk, donor.address, donor.address, { summaryKeyHex: rawKeyHex });
        await saveOwnerCapsulePersistent(rawCid, cap, donor.address);
        await (
          await registry
            .connect(donor)
            .registerGenomicData(enc.rawDataHash, rawCid, summaryCid, phenoCid, `ipfs://${phenoCid}`, ethers.parseEther("50"), 86400, 1000)
        ).wait();
        const dataId = Number(await registry.dataCount());
        return { dataId, rawCid, summaryCid, metadataCid: phenoCid, metadataHash: phenoHash };
      };

      const fetchSignMessagesBeforeRevoke = [];
      let trackingRevokeDataId = null;
      let firstTxSentAt = null;
      const spiedSigner = new Proxy(donor, {
        get(target, prop, receiver) {
          if (prop === "sendTransaction") {
            return async (...args) => {
              if (firstTxSentAt === null) firstTxSentAt = Date.now();
              return target.sendTransaction(...args);
            };
          }
          if (prop === "signMessage") {
            return async (msg, ...rest) => {
              if (typeof msg === "string" && (msg.includes("action:fetch") || msg.includes("download of dataset"))) {
                let isStillActive = true;
                if (trackingRevokeDataId !== null) {
                  try {
                    isStillActive = Number((await registry.getGenomicData(trackingRevokeDataId)).status) !== 2;
                  } catch {}
                }
                if (isStillActive) {
                  fetchSignMessagesBeforeRevoke.push(msg);
                }
              }
              return target.signMessage(msg, ...rest);
            };
          }
          const val = Reflect.get(target, prop, receiver);
          return typeof val === "function" ? val.bind(target) : val;
        },
      });

      // --- Scenario 1: updateDatasetStatus with stalled Gateway (>2,500ms) ---
      const ds1 = await registerLegacyDataset("stalled-gw");
      activeTrackDataId = ds1.dataId;
      trackingRevokeDataId = ds1.dataId;
      gwBehavior = "stalled";
      idbPutMode = "instant";
      snapshotPutTimestamps = [];
      fetchSignMessagesBeforeRevoke.length = 0;

      const t1 = Date.now();
      const rev1 = await updateDatasetStatus({
        dataId: ds1.dataId,
        newStatusNum: 2,
        signer: spiedSigner,
        account: donor.address,
        contracts: { registry },
        dataset: ds1,
        researcherKeyPair: donorKp,
        registryAddress: registry.target,
      });
      const elapsed1 = Date.now() - t1;
      expect(elapsed1).to.be.at.least(2400);
      expect(elapsed1).to.be.lessThan(4200);
      expect(rev1.snapshotCapture?.captured).to.equal(false);
      expect(rev1.snapshotCapture?.timedOut).to.equal(true);
      expect(fetchSignMessagesBeforeRevoke.length).to.equal(0);
      expect(snapshotPutTimestamps.length).to.equal(0);
      expect(Number((await registry.getGenomicData(ds1.dataId)).status)).to.equal(2);
      // Wait briefly to confirm 0 post-deadline saveOwnerClinicalMetaSnapshotPersistent calls ever initiate
      await new Promise((r) => setTimeout(r, 100));
      expect(snapshotPutTimestamps.length).to.equal(0);

      // --- Scenario 2: updateDatasetStatus with fast Gateway + slow abortable IDB put ---
      const ds2 = await registerLegacyDataset("abortable-idb");
      activeTrackDataId = ds2.dataId;
      trackingRevokeDataId = ds2.dataId;
      gwBehavior = "fast";
      idbPutMode = "slow_abortable";
      snapshotPutTimestamps = [];
      abortCalledCount = 0;
      invalidStateThrownCount = 0;
      fetchSignMessagesBeforeRevoke.length = 0;

      const t2 = Date.now();
      const rev2 = await updateDatasetStatus({
        dataId: ds2.dataId,
        newStatusNum: 2,
        signer: spiedSigner,
        account: donor.address,
        contracts: { registry },
        dataset: ds2,
        researcherKeyPair: donorKp,
        registryAddress: registry.target,
      });
      const elapsed2 = Date.now() - t2;
      expect(elapsed2).to.be.at.least(2400);
      expect(elapsed2).to.be.lessThan(4200);
      expect(abortCalledCount).to.be.at.least(1);
      expect(invalidStateThrownCount).to.equal(0);
      expect(fetchSignMessagesBeforeRevoke.length).to.equal(0);
      expect(rev2.snapshotCapture?.captured).to.equal(false);
      expect(Number((await registry.getGenomicData(ds2.dataId)).status)).to.equal(2);
      // Wait past original 3500ms put timer: aborted IDB tx stayed rolled back in both IDB & RAM
      await new Promise((r) => setTimeout(r, 1200));
      expect(idbStores.vault_capsules.has(`clinical_meta:${donor.address.toLowerCase()}:${ds2.rawCid}`)).to.equal(false);
      expect(await loadOwnerClinicalMetaSnapshotPersistent(ds2.rawCid, donor.address)).to.equal(null);

      // --- Scenario 3: updateDatasetStatus with fast Gateway + IDB tx already in `committing` state at 2,500ms (InvalidStateError) ---
      const ds3 = await registerLegacyDataset("committing-idb");
      activeTrackDataId = ds3.dataId;
      trackingRevokeDataId = ds3.dataId;
      gwBehavior = "fast";
      idbPutMode = "slow_committing";
      snapshotPutTimestamps = [];
      abortCalledCount = 0;
      invalidStateThrownCount = 0;
      fetchSignMessagesBeforeRevoke.length = 0;

      const t3 = Date.now();
      const rev3 = await updateDatasetStatus({
        dataId: ds3.dataId,
        newStatusNum: 2,
        signer: spiedSigner,
        account: donor.address,
        contracts: { registry },
        dataset: ds3,
        researcherKeyPair: donorKp,
        registryAddress: registry.target,
      });
      const elapsed3 = Date.now() - t3;
      expect(elapsed3).to.be.at.least(2400);
      expect(elapsed3).to.be.lessThan(4200);
      expect(abortCalledCount).to.be.at.least(1);
      expect(invalidStateThrownCount).to.be.at.least(1);
      expect(fetchSignMessagesBeforeRevoke.length).to.equal(0);
      expect(Number((await registry.getGenomicData(ds3.dataId)).status)).to.equal(2);
      // Wait for committing tx.oncomplete to finish cleanly -> IDB & RAM stay synchronized with 0 unhandled rejections
      await new Promise((r) => setTimeout(r, 550));
      expect(idbStores.vault_capsules.has(`clinical_meta:${donor.address.toLowerCase()}:${ds3.rawCid}`)).to.equal(true);
      expect(await loadOwnerClinicalMetaSnapshotPersistent(ds3.rawCid, donor.address)).to.exist;

      // --- Scenario 4: rotateRevokedDatasetEncryption (autoRevokeIfNeeded=true) with stalled Gateway -> 2,500ms deadline, 0 pre-revoke fetch SIWE, 0 pre-revoke IDB puts, revoke+rotate proceed ---
      const ds4 = await registerLegacyDataset("rotate-stalled-gw");
      activeTrackDataId = ds4.dataId;
      trackingRevokeDataId = ds4.dataId;
      gwBehavior = "stalled";
      idbPutMode = "instant";
      snapshotPutTimestamps = [];
      fetchSignMessagesBeforeRevoke.length = 0;
      firstTxSentAt = null;

      const t4 = Date.now();
      const rot4 = await rotateRevokedDatasetEncryption({
        revokedDataId: ds4.dataId,
        autoRevokeIfNeeded: true,
        rawFileText: `${vcf}#rotated-4\n`,
        subjectId: "DONOR_ROT12_OK",
        disease: "ALDH2 Ethanol Metabolism",
        geneSymbol: "ALDH2",
        hpoCode: "HP:0001939",
        format: "VCF v4.2",
        ancestryRegion: "Vietnamese Kinh",
        priceGeno: "55",
        durationDays: "30",
        royaltyBps: 1000,
        account: donor.address,
        signer: spiedSigner,
        contracts: { registry },
        dataset: ds4,
        researcherKeyPair: donorKp,
        registryAddress: registry.target,
      });
      const elapsed4 = Date.now() - t4;
      expect(firstTxSentAt).to.be.a("number");
      expect(firstTxSentAt - t4).to.be.at.least(2400);
      expect(firstTxSentAt - t4).to.be.lessThan(4200);
      expect(elapsed4).to.be.lessThan(15000);
      expect(fetchSignMessagesBeforeRevoke.length).to.equal(0);
      expect(idbStores.vault_capsules.has(`clinical_meta:${donor.address.toLowerCase()}:${ds4.rawCid}`)).to.equal(false);
      expect(Number((await registry.getGenomicData(ds4.dataId)).status)).to.equal(2);
      expect(rot4.rotatedDataId).to.be.greaterThan(ds4.dataId);

      // --- Scenario 5: rotateRevokedDatasetEncryption (autoRevokeIfNeeded=true) with fast Gateway + abortable IDB put ---
      const ds5 = await registerLegacyDataset("rotate-abortable-idb");
      activeTrackDataId = ds5.dataId;
      trackingRevokeDataId = ds5.dataId;
      gwBehavior = "fast";
      idbPutMode = "slow_abortable";
      snapshotPutTimestamps = [];
      abortCalledCount = 0;
      invalidStateThrownCount = 0;
      fetchSignMessagesBeforeRevoke.length = 0;
      firstTxSentAt = null;

      const t5 = Date.now();
      const rot5 = await rotateRevokedDatasetEncryption({
        revokedDataId: ds5.dataId,
        autoRevokeIfNeeded: true,
        rawFileText: `${vcf}#rotated-5\n`,
        subjectId: "DONOR_ROT12_ABORT",
        disease: "ACTN3 Athletic Sprint",
        geneSymbol: "ACTN3",
        hpoCode: "HP:0003700",
        format: "VCF v4.2",
        ancestryRegion: "Vietnamese Kinh",
        priceGeno: "55",
        durationDays: "30",
        royaltyBps: 1000,
        account: donor.address,
        signer: spiedSigner,
        contracts: { registry },
        dataset: ds5,
        researcherKeyPair: donorKp,
        registryAddress: registry.target,
      });
      const elapsed5 = Date.now() - t5;
      expect(firstTxSentAt).to.be.a("number");
      expect(firstTxSentAt - t5).to.be.at.least(2400);
      expect(firstTxSentAt - t5).to.be.lessThan(4200);
      expect(elapsed5).to.be.lessThan(15000);
      expect(abortCalledCount).to.be.at.least(1);
      expect(fetchSignMessagesBeforeRevoke.length).to.equal(0);
      await new Promise((r) => setTimeout(r, 1200));
      expect(idbStores.vault_capsules.has(`clinical_meta:${donor.address.toLowerCase()}:${ds5.rawCid}`)).to.equal(false);
      expect(Number((await registry.getGenomicData(ds5.dataId)).status)).to.equal(2);
      expect(rot5.rotatedDataId).to.be.greaterThan(ds5.dataId);
      expect(unhandledRejectionCount).to.equal(0);
    } finally {
      process.off("unhandledRejection", onUnhandled);
      if (prevIdb === undefined) delete globalThis.indexedDB;
      else globalThis.indexedDB = prevIdb;
      if (prevIdbTx === undefined) delete globalThis.IDBTransaction;
      else globalThis.IDBTransaction = prevIdbTx;
      if (prevIpfsGw === undefined) delete process.env.IPFS_GATEWAY;
      else process.env.IPFS_GATEWAY = prevIpfsGw;
      if (prevIpfsRpc === undefined) delete process.env.IPFS_RPC;
      else process.env.IPFS_RPC = prevIpfsRpc;
      setKuboGatewayEndpoint("http://127.0.0.1:8080");
      setKuboRpcEndpoint("http://127.0.0.1:5001");
      await new Promise((r) => gwStub.close(r));
      clearVaultMemoryCache();
    }
  });
});
