import { expect } from "chai";
import hre from "hardhat";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import {
  clearVaultMemoryCache,
  computeDataHash,
  encryptGenomicData,
  exportPublicKey,
  exportSovereignKeyVault,
  generateAsymmetricKeyPair,
  generateClinicalPdfReport,
  importSovereignKeyVault,
  loadCohortBlindSaltPersistent,
  getAllCohortBlindSaltsPersistent,
  persistCohortBlindSaltAsync,
  packageCohortSearchKeyEnvelope,
  packageKeyCapsule,
  savePersistentKeyPair,
  unwrapCohortSearchKeyEnvelope,
} from "../crypto/client_crypto.js";
import {
  buildPhenopacket,
  buildPublicCohortPhenopacket,
  resolveHancestroCurie,
  resolveNonVariantPhenotypeCurie,
  validatePhenopacketSchema,
} from "../ipfs/phenopacket_builder.js";
import {
  computeIpfsCidV0,
  getStagedOrphanUploads,
  setKuboGatewayEndpoint,
  setPinataJwt,
} from "../ipfs/pinata_uploader.js";
import {
  buildResearcherCohortSearchEnvelope,
  computeBlindTagHex,
  decryptSummaryReport,
  fetchPhenopacketMetadata,
  publishGenomicDataset,
  searchDatasetsByBlindTag,
} from "../frontend/src/services/datasetService.js";

function startInMemoryKuboServer() {
  const blobsByCid = new Map();
  const server = http.createServer(async (req, res) => {
    const url = new URL(req.url, "http://127.0.0.1");
    if (req.method === "POST" && url.pathname === "/api/v0/version") {
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ Version: "0.32.1" }));
      return;
    }
    if (req.method === "POST" && url.pathname === "/api/v0/add") {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const rawBody = Buffer.concat(chunks);
      const ct = String(req.headers["content-type"] || "");
      const bMatch = ct.match(/boundary=(?:"([^"]+)"|([^;]+))/i);
      let fileBytes = rawBody;
      if (bMatch) {
        const boundary = `--${(bMatch[1] || bMatch[2]).trim()}`;
        const headerEnd = rawBody.indexOf("\r\n\r\n");
        if (headerEnd !== -1) {
          const payloadStart = headerEnd + 4;
          const closingIdx = rawBody.indexOf(`\r\n${boundary}`, payloadStart);
          if (closingIdx !== -1) {
            fileBytes = rawBody.subarray(payloadStart, closingIdx);
          }
        }
      }
      const u8 = new Uint8Array(fileBytes);
      const cid = await computeIpfsCidV0(u8);
      blobsByCid.set(cid, u8);
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ Name: "blob", Hash: cid, Size: String(u8.length) }));
      return;
    }
    if (req.method === "POST" && url.pathname === "/api/v0/cat") {
      const cid = url.searchParams.get("arg");
      const found = blobsByCid.get(cid);
      if (!found) {
        res.writeHead(404);
        res.end("not found");
        return;
      }
      res.writeHead(200, { "Content-Type": "application/octet-stream" });
      res.end(Buffer.from(found));
      return;
    }
    if (req.method === "POST" && url.pathname === "/api/v0/pin/ls") {
      const keys = {};
      for (const c of blobsByCid.keys()) keys[c] = { Type: "recursive" };
      res.writeHead(200, { "Content-Type": "application/json" });
      res.end(JSON.stringify({ Keys: keys }));
      return;
    }
    res.writeHead(404);
    res.end();
  });
  return new Promise((resolve) => {
    server.listen(0, "127.0.0.1", () => {
      const { port } = server.address();
      resolve({ server, port, blobsByCid });
    });
  });
}

describe("Cluster C7 — Two-Layer Phenopacket Privacy, Ontology Accuracy, Honest PDF & Cross-Browser Blind Tags", function () {
  this.timeout(120000);

  beforeEach(function () {
    clearVaultMemoryCache();
  });

  it("PRIV-02, PRIV-05, ADD-02 & UNC-03: enforces INV-11 PATHOGENIC block, non-fabricated ACMG/sex/date/PDF defaults, omitted diagnosis on benign records, Layer-2 fileAttributes & HANCESTRO v2025-04-01 contextual mapping", function () {
    // UNC-03: Accurate HANCESTRO v2025-04-01 contextual lookup
    expect(resolveHancestroCurie("Vietnamese Kinh (1000 Genomes: KHV)")).to.equal("HANCESTRO:0755");
    expect(resolveHancestroCurie("Vietnamese Population")).to.equal("HANCESTRO:0502");
    expect(resolveHancestroCurie("Southeast Asian Population")).to.equal("HANCESTRO:0007");
    expect(resolveHancestroCurie("Han Chinese")).to.equal("HANCESTRO:0027");
    expect(resolveHancestroCurie("Chinese Population")).to.equal("HANCESTRO:0021");
    expect(resolveHancestroCurie("Korean Population")).to.equal("HANCESTRO:0022");
    expect(resolveHancestroCurie("East Asian")).to.equal("HANCESTRO:0009");
    expect(resolveHancestroCurie("Oceanian")).to.equal("HANCESTRO:0017");

    // PRIV-05: Sequence Ontology variant codes mapped out of phenotypes/diseases to valid HPO CURIEs
    expect(resolveNonVariantPhenotypeCurie("SO:0001583", "ALDH2 Alcohol Metabolism")).to.equal("HP:0001939");
    expect(resolveNonVariantPhenotypeCurie("SO:0000694", "Population Cohort")).to.equal("HP:0000005");
    expect(resolveNonVariantPhenotypeCurie("HP:0001000", "Iris Pigmentation")).to.equal("HP:0001000");

    // PRIV-05: Benign non-diagnostic buildPhenopacket omits diseases[] & diagnosis, stores GenoChain variant keys ONLY in Layer-2 files[0].fileAttributes
    const pktSoMapped = buildPhenopacket({
      subjectId: "DONOR_SO_MAP_01",
      disease: "ALDH2 Alcohol Metabolism",
      diseaseCurie: "SO:0001583",
      ancestry: "Vietnamese Kinh (KHV)",
      phenotypes: [{ id: "SO:0001583", label: "missense_variant" }],
      variants: [{ gene: "ALDH2", rsId: "rs671", chrom: "chr12", pos: 111803962, zygosity: "0/1 Heterozygous" }],
    });
    expect(pktSoMapped.phenotypicFeatures.some((f) => String(f.type?.id || "").startsWith("SO:"))).to.equal(false);
    expect(pktSoMapped.phenotypicFeatures.some((f) => f.type?.id === "HP:0001939")).to.equal(true);
    expect(pktSoMapped.phenotypicFeatures.some((f) => f.type?.id === "HANCESTRO:0755")).to.equal(true);
    expect(pktSoMapped.diseases).to.deep.equal([]);
    expect(pktSoMapped.interpretations).to.deep.equal([]);
    expect(JSON.stringify(pktSoMapped)).to.not.include("MONDO:0000001");
    expect(JSON.stringify(pktSoMapped)).to.not.include("2026-01-01");
    expect(pktSoMapped.files[0].fileAttributes.geneSymbol).to.equal("ALDH2");
    expect(pktSoMapped.files[0].fileAttributes.hgncId).to.equal("HGNC:404");
    expect(pktSoMapped.files[0].fileAttributes.variantId).to.equal("rs671");
    expect(pktSoMapped.files[0].fileAttributes.chromosome).to.equal("chr12");
    expect(pktSoMapped.files[0].fileAttributes.position).to.equal("111803962");
    expect(pktSoMapped.files[0].fileAttributes.allelicStateId).to.equal("GENO:0000135");
    expect(validatePhenopacketSchema(pktSoMapped).valid).to.equal(true);

    // Reject SO: in phenotypicFeatures, diagnosis missing disease, HP:/MONDO:0000001 in diseases/diagnosis; accept legacy with allowLegacyDiagnosis
    const tamperedSoPkt = structuredClone(pktSoMapped);
    tamperedSoPkt.phenotypicFeatures[0].type.id = "SO:0001583";
    expect(validatePhenopacketSchema(tamperedSoPkt).valid).to.equal(false);

    const diagMissingDisease = structuredClone(pktSoMapped);
    diagMissingDisease.interpretations = [{ id: "i-1", progressStatus: "COMPLETED", diagnosis: { genomicInterpretations: [] } }];
    expect(validatePhenopacketSchema(diagMissingDisease).valid).to.equal(false);

    const legacyMondoRootPkt = structuredClone(pktSoMapped);
    legacyMondoRootPkt.diseases = [{ term: { id: "MONDO:0000001", label: "Legacy Benign Trait" } }];
    legacyMondoRootPkt.interpretations = [
      { id: "i-legacy", progressStatus: "COMPLETED", diagnosis: { disease: { id: "MONDO:0000001", label: "Legacy Benign Trait" }, genomicInterpretations: [] } },
    ];
    expect(validatePhenopacketSchema(legacyMondoRootPkt).valid).to.equal(false);
    expect(validatePhenopacketSchema(legacyMondoRootPkt, { allowLegacyDiagnosis: true }).valid).to.equal(true);

    const hpInDiseasesPkt = structuredClone(pktSoMapped);
    hpInDiseasesPkt.diseases = [{ term: { id: "HP:0001939", label: "Metabolism" } }];
    expect(validatePhenopacketSchema(hpInDiseasesPkt).valid).to.equal(false);
    expect(validatePhenopacketSchema(hpInDiseasesPkt, { allowLegacyDiagnosis: true }).valid).to.equal(true);

    // Layer-1 public cohort Phenopacket exposes ZERO variant/trait attributes
    const pubCohortPkt = buildPublicCohortPhenopacket({ cohortId: "SEED_01", rawCid: "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG" });
    expect(JSON.stringify(pubCohortPkt)).to.not.include("2026-01-01");
    expect(pubCohortPkt.files[0].fileAttributes).to.not.have.property("geneSymbol");
    expect(pubCohortPkt.files[0].fileAttributes).to.not.have.property("cohortTraitLabel");

    // PRIV-02: Missing sex -> UNKNOWN_SEX / UNKNOWN_KARYOTYPE; missing ACMG -> NOT_PROVIDED; unrecognized ACMG -> UNCERTAIN_SIGNIFICANCE; real timestamp
    const pktMissing = buildPhenopacket({
      subjectId: "DONOR_PRIV02_MISSING",
      disease: "Population Trait Study",
      variants: [{ gene: "ALDH2", rsId: "rs671" }],
    });
    expect(pktMissing.subject.sex).to.equal("UNKNOWN_SEX");
    expect(pktMissing.subject.karyotypicSex).to.equal("UNKNOWN_KARYOTYPE");
    expect(pktMissing.files[0].fileAttributes.acmgClassification).to.equal("NOT_PROVIDED");
    expect(pktMissing.metaData.created).to.not.match(/-01-01T00:00:00\.000Z$/);
    expect(validatePhenopacketSchema(pktMissing).valid).to.equal(true);

    const pktUnrec = buildPhenopacket({
      subjectId: "DONOR_PRIV02_UNREC",
      disease: "Metabolic Trait",
      clinicalSignificance: "Physiological Traits",
      variants: [{ gene: "ALDH2", rsId: "rs671" }],
    });
    expect(pktUnrec.files[0].fileAttributes.acmgClassification).to.equal("UNCERTAIN_SIGNIFICANCE");

    // INV-11: PATHOGENIC / LIKELY_PATHOGENIC / CAUSATIVE remain strictly blocked
    expect(() =>
      buildPhenopacket({
        subjectId: "DONOR_BAD_PATH",
        disease: "Test",
        clinicalSignificance: "PATHOGENIC",
      })
    ).to.throw(/INV-11/);

    // ADD-02: FASTQ PDF omits Phred Q30 unless qualityProfile/phredScore is explicitly passed
    const pdfNoQual = new TextDecoder().decode(
      generateClinicalPdfReport({
        subjectId: "SEED_COHORT_11",
        disease: "Short-read WGS FASTQ",
        gene: "FASTQ",
        variant: "WGS",
      })
    );
    expect(pdfNoQual).to.not.include("Phred Q30");
    expect(pdfNoQual).to.include("quality metrics not supplied");

    const pdfWithQual = new TextDecoder().decode(
      generateClinicalPdfReport({
        subjectId: "SEED_COHORT_11",
        disease: "Short-read WGS FASTQ",
        gene: "FASTQ",
        variant: "WGS",
        qualityProfile: "Measured Phred Q32 mean",
      })
    );
    expect(pdfWithQual).to.include("Measured Phred Q32 mean");
  });

  it("PRIV-01 & PRIV-03: enforces 0 sensitive individual fields in public metadataCid, full clinical Phenopacket + legacy/bundle PDF decryption post-purchase, and cross-session/cross-browser client-side blind tag search", async function () {
    const { ethers } = await hre.network.create();
    const [admin, donor, researcher] = await ethers.getSigners();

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
    await (await token.connect(admin).transfer(researcher.address, ethers.parseEther("500"))).wait();
    await (await token.connect(researcher).approve(registry.target, ethers.MaxUint256)).wait();

    const donorKp = await generateAsymmetricKeyPair(false);
    await savePersistentKeyPair(donor.address, donorKp);
    const researcherKp = await generateAsymmetricKeyPair(false);
    const researcherPubJwk = await exportPublicKey(researcherKp.publicKey);
    await (await registry.connect(researcher).registerResearcherPublicKey(researcherPubJwk)).wait();

    const kubo = await startInMemoryKuboServer();
    const prevKuboRpc = process.env.KUBO_RPC;
    setPinataJwt("");
    setKuboGatewayEndpoint("");
    process.env.KUBO_RPC = `http://127.0.0.1:${kubo.port}`;

    try {
      const privateCohortSalt = "PRIVATE_KHV_COHORT_SALT_2026_SECRET";
      const sampleVcf =
        "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT\tDONOR01\nchr12\t111803962\trs671\tG\tA\t99\tPASS\tGENE=ALDH2\tGT\t0/1\n";

      // 1. Donor publishes dataset in Session A with private cohort salt
      const published = await publishGenomicDataset({
        rawFileText: sampleVcf,
        subjectId: "MRN_JOHN_DOE_9912",
        disease: "Acetaldehyde Dehydrogenase Metabolism",
        geneSymbol: "ALDH2",
        hpoCode: "SO:0001583 - Missense Polymorphism",
        ancestryRegion: "Vietnamese Kinh (1000 Genomes: KHV)",
        bloodGroup: "O+",
        clinicalSignificance: "BENIGN",
        zygosity: "0/1 Heterozygous",
        fileFormat: "VCF v4.2",
        priceGeno: "80",
        durationDays: 30,
        royaltyBps: 1000,
        blindTagSalt: privateCohortSalt,
        account: donor.address,
        signer: donor,
        registryAddress: registry.target,
        sessionStore: null,
      });

      // 2. Pre-purchase check on public metadataCid: 0 sensitive individual fields in plaintext & passes GA4GH schema validator!
      const rawPublicMetaBytes = kubo.blobsByCid.get(published.metadataCid);
      expect(rawPublicMetaBytes).to.be.instanceOf(Uint8Array);
      const rawPublicMetaText = new TextDecoder().decode(rawPublicMetaBytes);
      const parsedPublicMeta = JSON.parse(rawPublicMetaText);
      const schemaCheck = validatePhenopacketSchema(parsedPublicMeta);
      expect(schemaCheck.valid, schemaCheck.errors.join("; ")).to.equal(true);
      expect(rawPublicMetaText).to.not.include("ALDH2");
      expect(rawPublicMetaText).to.not.include("rs671");
      expect(rawPublicMetaText).to.not.include("111803962");
      expect(rawPublicMetaText).to.not.include("Heterozygous");
      expect(rawPublicMetaText).to.not.include("O+");
      expect(rawPublicMetaText).to.not.include("Acetaldehyde");
      expect(rawPublicMetaText).to.not.include("Vietnamese");
      expect(rawPublicMetaText).to.not.include("MRN_JOHN_DOE");
      expect(parsedPublicMeta.subject.sex).to.equal("UNKNOWN_SEX");

      // 3. PRIV-03 Cross-Session (Donor Session A -> Session B) & Cross-Browser (Researcher device)
      const donorVaultBackup = await exportSovereignKeyVault({
        account: donor.address,
        password: "GenoChain-Vault-Strong!2026",
      });
      const searchKeyEnvelope = await packageCohortSearchKeyEnvelope(privateCohortSalt, researcherPubJwk, {
        cohortId: published.dataId,
      });

      // Simulate fresh browser session (wipe all memory caches!)
      clearVaultMemoryCache();
      expect(loadCohortBlindSaltPersistent(donor.address, String(published.dataId))).to.equal(null);

      // Donor Session B restores Sovereign Vault V2 and recovers exact private cohort salt
      await importSovereignKeyVault({
        account: donor.address,
        backupData: donorVaultBackup,
        password: "GenoChain-Vault-Strong!2026",
      });
      const restoredSaltRec = loadCohortBlindSaltPersistent(donor.address, String(published.dataId));
      expect(restoredSaltRec?.salt).to.equal(privateCohortSalt);

      // Researcher on separate browser/device unwraps Cohort Search Key Envelope and searches with 0 computeBlindTag RPC calls
      let computeBlindTagRpcCalls = 0;
      const spiedRegistry = new Proxy(registry, {
        get(target, prop, receiver) {
          if (prop === "computeBlindTag") {
            computeBlindTagRpcCalls += 1;
            throw new Error("PRIV-03 violation: computeBlindTag must never be called over RPC!");
          }
          const val = Reflect.get(target, prop, receiver);
          return typeof val === "function" ? val.bind(target) : val;
        },
      });
      const unwrappedSearch = await unwrapCohortSearchKeyEnvelope(searchKeyEnvelope, researcherKp.privateKey);
      expect(unwrappedSearch.cohortSalt).to.equal(privateCohortSalt);

      const searchHit = await searchDatasetsByBlindTag({
        key: "gene",
        value: "ALDH2",
        salt: unwrappedSearch.cohortSalt,
        contracts: { registry: spiedRegistry },
        datasets: [{ dataId: published.dataId }],
      });
      expect(computeBlindTagRpcCalls).to.equal(0);
      expect(searchHit.matchingIds).to.deep.equal([Number(published.dataId)]);

      // 4. Researcher purchases dataset -> Donor delivers capsule -> Post-purchase decryption recovers FULL Clinical Phenopacket & PDF!
      await savePersistentKeyPair(donor.address, donorKp);
      await importSovereignKeyVault({
        account: donor.address,
        backupData: donorVaultBackup,
        password: "GenoChain-Vault-Strong!2026",
      });
      await (await registry.connect(researcher).grantAccess(published.dataId, ethers.parseEther("80"))).wait();

      // Re-dispatch capsule from donor's restored owner vault to researcher
      const { dispatchCapsuleToBuyer } = await import("../frontend/src/services/datasetService.js");
      await dispatchCapsuleToBuyer({
        dataId: published.dataId,
        recipientAddress: researcher.address,
        recipientPublicKeyJwk: researcherPubJwk,
        rawCid: published.rawCid,
        ownerAddress: donor.address,
        account: donor.address,
        signer: donor,
        registryContract: registry.connect(donor),
        ownerKeyPair: donorKp,
      });

      const dsDescriptor = {
        dataId: published.dataId,
        owner: donor.address,
        rawCid: published.rawCid,
        summaryCid: published.summaryCid,
        metadataCid: published.metadataCid,
        rawDataHash: published.rawDataHash,
        summaryDataHash: published.summaryDataHash,
        metadataHash: published.metadataHash,
      };
      const researcherContracts = { registry: registry.connect(researcher) };

      const decryptedClinicalPheno = await fetchPhenopacketMetadata({
        metadataCid: published.metadataCid,
        expectedMetadataHash: published.metadataHash,
        account: researcher.address,
        contracts: researcherContracts,
        dataId: published.dataId,
        dataset: dsDescriptor,
        researcherKeyPair: researcherKp,
      });
      expect(validatePhenopacketSchema(decryptedClinicalPheno).valid).to.equal(true);
      expect(decryptedClinicalPheno.diseases).to.deep.equal([]);
      expect(decryptedClinicalPheno.interpretations).to.deep.equal([]);
      expect(decryptedClinicalPheno.files[0].fileAttributes.geneSymbol).to.equal("ALDH2");
      expect(
        decryptedClinicalPheno.phenotypicFeatures.some((f) => f.type?.id === "HP:0001939")
      ).to.equal(true);
      expect(
        decryptedClinicalPheno.phenotypicFeatures.some((f) => f.type?.id === "HANCESTRO:0755")
      ).to.equal(true);

      const decryptedPdf = await decryptSummaryReport({
        dataset: dsDescriptor,
        account: researcher.address,
        contracts: researcherContracts,
        researcherKeyPair: researcherKp,
      });
      expect(new TextDecoder().decode(decryptedPdf.subarray(0, 8))).to.include("%PDF-1.4");

      // Also verify bundled GENOCHAIN_SUMMARY_BUNDLE_V1 compatibility in decryptSummaryReport
      const bundleKeyHex = "33".repeat(32);
      const bundlePayload = JSON.stringify({
        format: "GENOCHAIN_SUMMARY_BUNDLE_V1",
        pdfHex: Buffer.from("%PDF-1.4\n%LegacyOrBundledTest\n%%EOF\n", "utf8").toString("hex"),
      });
      const encBundle = await encryptGenomicData(bundlePayload, bundleKeyHex);
      const bundleCid = await computeIpfsCidV0(encBundle.payload);
      const bundleHash = await computeDataHash(encBundle.payload);
      kubo.blobsByCid.set(bundleCid, encBundle.payload);

      const rawDataHash2 = ethers.keccak256(ethers.toUtf8Bytes("bundle-summary-test-2"));
      await (
        await registry
          .connect(donor)
          .registerGenomicDataBundle(
            [rawDataHash2, bundleHash, published.metadataHash],
            [published.rawCid, bundleCid, published.metadataCid, `ipfs://${published.metadataCid}`],
            ethers.parseEther("50"),
            86400,
            1000,
            []
          )
      ).wait();
      const ds2Id = await registry.dataCount();
      await (await registry.connect(researcher).grantAccess(ds2Id, ethers.parseEther("50"))).wait();
      const capBundle = await packageKeyCapsule("44".repeat(32), researcherPubJwk, researcher.address, donor.address, {
        summaryKeyHex: bundleKeyHex,
      });
      await (await registry.connect(donor).storeTransformedCapsule(ds2Id, researcher.address, capBundle)).wait();

      const unwrappedBundlePdf = await decryptSummaryReport({
        dataset: {
          dataId: Number(ds2Id),
          owner: donor.address,
          rawCid: published.rawCid,
          summaryCid: bundleCid,
          summaryDataHash: bundleHash,
        },
        account: researcher.address,
        contracts: researcherContracts,
        researcherKeyPair: researcherKp,
      });
      expect(new TextDecoder().decode(unwrappedBundlePdf)).to.include("%PDF-1.4");
    } finally {
      kubo.server.close();
      if (prevKuboRpc === undefined) delete process.env.KUBO_RPC;
      else process.env.KUBO_RPC = prevKuboRpc;
    }
  });

  it("PRIV-03 IndexedDB v2 reload survival + on-chain researcher envelope auto-unwrap + Gate 22 boundary fuzz", async function () {
    const { ethers } = await hre.network.create();
    const [deployer, donor, researcher] = await ethers.getSigners();
    const TokenF = await ethers.getContractFactory("GenomicToken");
    const token = await TokenF.deploy(deployer.address);
    await token.waitForDeployment();
    const NftF = await ethers.getContractFactory("GenomicNFT");
    const nft = await NftF.deploy(deployer.address, 1000);
    await nft.waitForDeployment();
    const RegF = await ethers.getContractFactory("GenomicsRegistry");
    const registry = await RegF.deploy(token.target, nft.target, deployer.address);
    await registry.waitForDeployment();
    await (await nft.connect(deployer).setRegistryContract(registry.target)).wait();

    // Install minimal IndexedDB v2 shim to simulate real browser tab reload (wiping RAM while preserving IDB)
    const idbStores = { keypairs: new Map(), vault_capsules: new Map() };
    const prevIdb = globalThis.indexedDB;
    globalThis.indexedDB = {
      open(_name, _ver) {
        const openReq = { result: null, error: null, onupgradeneeded: null, onsuccess: null, onerror: null };
        queueMicrotask(() => {
          const db = {
            objectStoreNames: { contains: (n) => Boolean(idbStores[n]) },
            createObjectStore: (n) => {
              if (!idbStores[n]) idbStores[n] = new Map();
            },
            close: () => {},
            transaction: (storeName, _mode) => {
              const storeMap = idbStores[storeName];
              const tx = {
                error: null,
                onerror: null,
                onabort: null,
                oncomplete: null,
                objectStore: () => ({
                  put: (val, key) => {
                    const r = { result: key, error: null, onsuccess: null, onerror: null };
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
      clearVaultMemoryCache();
      const donorKp = await generateAsymmetricKeyPair();
      const researcherKp = await generateAsymmetricKeyPair();
      await savePersistentKeyPair(donor.address, donorKp);
      await savePersistentKeyPair(researcher.address, researcherKp);

      const researcherPubJwk = await exportPublicKey(researcherKp.publicKey);
      await (
        await registry.connect(researcher).registerResearcherPublicKey(researcherPubJwk)
      ).wait();

      const secretSalt = "PRIVATE_RELOAD_SURVIVAL_SALT_998877";
      await persistCohortBlindSaltAsync(donor.address, "1", secretSalt, [{ key: "gene", value: "ALDH2" }]);

      // Verify IndexedDB stored RSA-OAEP + AES-GCM ciphertext (ZERO plaintext salt or gene in raw IDB value!)
      const rawIdbVal = idbStores.vault_capsules.get(`cohort_salt:${donor.address.toLowerCase()}:1`);
      expect(rawIdbVal).to.be.a("string");
      expect(rawIdbVal).to.include("GENOCHAIN_IDB_COHORT_SALT_V2");
      expect(rawIdbVal).to.not.include(secretSalt);
      expect(rawIdbVal).to.not.include("ALDH2");

      // Simulate browser F5 tab reload: wipe 100% of JS RAM!
      clearVaultMemoryCache();
      expect(loadCohortBlindSaltPersistent(donor.address, "1")).to.equal(null);

      // Session B hydrates directly from IndexedDB v2 AND includes it in Vault V2 export!
      const hydrated = await getAllCohortBlindSaltsPersistent(donor.address);
      expect(hydrated).to.have.lengthOf(1);
      expect(hydrated[0].salt).to.equal(secretSalt);
      expect(hydrated[0].entries).to.deep.equal([{ key: "gene", value: "ALDH2" }]);

      // Build on-chain researcher envelope & auto-unwrap inside searchDatasetsByBlindTag
      const envJson = await buildResearcherCohortSearchEnvelope({
        cohortSalt: secretSalt,
        cohortId: 1,
        researcherAddress: researcher.address,
        contracts: { registry },
      });
      expect(envJson).to.include("GENO-COHORT-SEARCH-KEY-v1");
      expect(envJson).to.not.include(secretSalt);

      const tagHash = ethers.keccak256(
        ethers.AbiCoder.defaultAbiCoder().encode(
          ["string", "string", "string", "bytes32"],
          ["GENOCHAIN_BLIND_TAG_V1", "gene", "ALDH2", ethers.id(secretSalt)]
        )
      );
      const cidA = "QmYwAPJzv5CZsnA625s3Xf2nemtYgPpHdWEz79ojWnPbdG";
      const cidB = "QmZ4tDuvesekSs4qM5ZBKpXiZGun7S2CYtEZRB3DYXkjGx";
      const cidC = "QmPZ9qBzzyAtRaQQQUZr6xHS6wVfETRR249s63UME18znJ";
      await (
        await registry
          .connect(donor)
          .registerGenomicDataBundle(
            [ethers.id("raw-p03"), ethers.id("sum-p03"), ethers.id("meta-p03")],
            [cidA, cidB, cidC, `ipfs://${cidC}`],
            ethers.parseEther("50"),
            86400,
            1000,
            [tagHash]
          )
      ).wait();

      const resSearch = await searchDatasetsByBlindTag({
        traitKey: "gene",
        traitValue: "ALDH2",
        datasetSalt: envJson,
        datasets: [{ dataId: 1 }],
        contracts: { registry },
        account: researcher.address,
      });
      expect(resSearch.matchingIds).to.deep.equal([1]);

      // Gate 22 boundary fuzz on newly exported async helpers
      for (const badAcct of [null, undefined, "", "   ", 123, {}, true]) {
        let threwGet = false;
        try {
          await getAllCohortBlindSaltsPersistent(badAcct);
        } catch {
          threwGet = true;
        }
        expect(threwGet).to.equal(true);
        let threwSave = false;
        try {
          await persistCohortBlindSaltAsync(badAcct, "1", "salt");
        } catch {
          threwSave = true;
        }
        expect(threwSave).to.equal(true);
      }
    } finally {
      globalThis.indexedDB = prevIdb;
      clearVaultMemoryCache();
    }
  });

  it("F-09: blank blindTagSalt auto-generates 256-bit CSPRNG private cohort salt (blocking GENOCHAIN_COHORT_SALT_V1 dictionary attacks) and preserves salt across Commit-Reveal resume", async function () {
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
    await (await registry.connect(admin).setCommitRevealRequired(true)).wait();

    const kubo = await startInMemoryKuboServer();
    const prevKubo = process.env.KUBO_RPC;
    setPinataJwt("");
    setKuboGatewayEndpoint("");
    process.env.KUBO_RPC = `http://127.0.0.1:${kubo.port}`;

    const memSession = new Map();
    const fakeSessionStore = {
      getItem: (k) => (memSession.has(k) ? memSession.get(k) : null),
      setItem: (k, v) => memSession.set(k, String(v)),
      removeItem: (k) => memSession.delete(k),
    };

    try {
      const donorKp = await generateAsymmetricKeyPair();
      await savePersistentKeyPair(donor.address, donorKp);
      await (await registry.connect(donor).registerResearcherPublicKey(await exportPublicKey(donorKp.publicKey))).wait();

      let failRevealOnce = true;
      const origSend = donor.sendTransaction.bind(donor);
      const revealSelector = registry.interface.getFunction("revealAndRegisterGenomicDataBundle").selector.toLowerCase();
      const proxiedDonor = new Proxy(donor, {
        get(target, prop, receiver) {
          if (prop === "sendTransaction") {
            return async (txReq) => {
              const dataHex = String(txReq?.data || "").toLowerCase();
              if (failRevealOnce && dataHex.startsWith(revealSelector)) {
                failRevealOnce = false;
                throw new Error("Simulated reveal interruption before reload");
              }
              return origSend(txReq);
            };
          }
          const val = Reflect.get(target, prop, receiver);
          return typeof val === "function" ? val.bind(target) : val;
        },
      });

      const sampleVcf = "##fileformat=VCFv4.2\n#CHROM\tPOS\tID\tREF\tALT\nchr12\t111803962\trs671\tG\tA\n";

      // Attempt #1 with blank blindTagSalt (""): commits with CSPRNG private salt, then fails before reveal
      let interrupted = false;
      try {
        await publishGenomicDataset({
          rawFileText: sampleVcf,
          subjectId: "DONOR_F09_BLANK_SALT",
          disease: "ALDH2 Metabolic Cohort",
          geneSymbol: "ALDH2",
          hpoCode: "HP:0001939 - Metabolism",
          ancestryRegion: "Vietnamese Kinh",
          fileFormat: "VCF v4.2",
          priceGeno: "60",
          durationDays: 30,
          royaltyBps: 1000,
          blindTagSalt: "",
          account: donor.address,
          signer: proxiedDonor,
          registryAddress: registry.target,
          sessionStore: fakeSessionStore,
        });
      } catch (err) {
        interrupted = /Simulated reveal interruption/i.test(err.message);
      }
      expect(interrupted).to.equal(true);
      expect(getStagedOrphanUploads(donor.address).length).to.equal(3);

      // Verify sessionStorage NEVER contains any private cohort salt
      for (const sessionVal of memSession.values()) {
        expect(sessionVal).to.not.include("effectiveBlindTagSalt");
      }

      // Attempt #2 with blank blindTagSalt (""): MUST resume (resumed: true), clear staged orphans, and persist exact CSPRNG salt under dataId=1!
      const resumedPub = await publishGenomicDataset({
        rawFileText: sampleVcf,
        subjectId: "DONOR_F09_BLANK_SALT",
        disease: "ALDH2 Metabolic Cohort",
        geneSymbol: "ALDH2",
        hpoCode: "HP:0001939 - Metabolism",
        ancestryRegion: "Vietnamese Kinh",
        fileFormat: "VCF v4.2",
        priceGeno: "60",
        durationDays: 30,
        royaltyBps: 1000,
        blindTagSalt: "",
        account: donor.address,
        signer: proxiedDonor,
        registryAddress: registry.target,
        sessionStore: fakeSessionStore,
      });
      expect(resumedPub.resumed).to.equal(true);
      expect(resumedPub.dataId).to.equal(1);
      expect(getStagedOrphanUploads(donor.address)).to.deep.equal([]);

      const persistedSaltRec = loadCohortBlindSaltPersistent(donor.address, "1");
      expect(persistedSaltRec).to.exist;
      expect(persistedSaltRec.salt).to.match(/^0x[0-9a-f]{64}$/i);
      expect(persistedSaltRec.salt).to.not.equal("GENOCHAIN_COHORT_SALT_V1");

      // Dictionary attack with public "GENOCHAIN_COHORT_SALT_V1" MUST FAIL on all private traits!
      for (const [privK, privV] of [
        ["gene", "ALDH2"],
        ["disease", "ALDH2 Metabolic Cohort"],
        ["hpo", "HP:0001939"],
        ["ancestry", "Vietnamese Kinh"],
        ["rsid", "rs671"],
      ]) {
        const dictTag = computeBlindTagHex(privK, privV, "GENOCHAIN_COHORT_SALT_V1");
        expect(await registry.matchesBlindTag(1n, dictTag), `Public dictionary salt leaked ${privK}=${privV}!`).to.equal(false);
        const authTag = computeBlindTagHex(privK, privV, persistedSaltRec.salt);
        expect(await registry.matchesBlindTag(1n, authTag), `Authorized private cohort salt missed ${privK}=${privV}!`).to.equal(true);
      }

      // Allowed public attribute ("format") still matches under "GENOCHAIN_COHORT_SALT_V1"
      const publicFormatTag = computeBlindTagHex("format", "VCF v4.2", "GENOCHAIN_COHORT_SALT_V1");
      expect(await registry.matchesBlindTag(1n, publicFormatTag)).to.equal(true);

      // Sibling UI sweep: PatientSovereignVault never defaults private blind tags to public salt, and GenomicFilterBar blocks public salt fallback & exposes format/platform
      const vaultUiSrc = fs.readFileSync(path.resolve("frontend/src/features/donor/PatientSovereignVault.jsx"), "utf8");
      const filterBarSrc = fs.readFileSync(path.resolve("frontend/src/features/researcher/GenomicFilterBar.jsx"), "utf8");
      expect(vaultUiSrc).to.not.include("useState(DEFAULT_PUBLIC_COHORT_SALT)");
      expect(vaultUiSrc).to.not.include("cleanSalt || DEFAULT_PUBLIC_COHORT_SALT");
      expect(vaultUiSrc).to.include("PUBLIC_BLIND_TRAIT_KEYS");
      expect(filterBarSrc).to.not.include('useState("GENOCHAIN_COHORT_SALT_V1")');
      expect(filterBarSrc).to.not.include('blindSalt.trim() || "GENOCHAIN_COHORT_SALT_V1"');
      expect(filterBarSrc).to.include("blind-search-cohort-select");
      expect(filterBarSrc).to.include('<option value="format">');
      expect(filterBarSrc).to.include('<option value="platform">');

      // F4-4.2: searchDatasetsByBlindTag strictly rejects blank or public salt on sensitive attributes, while permitting public salt on format/platform
      for (const badSalt of ["", "   ", "GENOCHAIN_COHORT_SALT_V1"]) {
        let threw = false;
        try {
          await searchDatasetsByBlindTag({
            traitKey: "gene",
            traitValue: "ALDH2",
            datasetSalt: badSalt,
            datasets: [{ dataId: 1 }],
            contracts: { registry },
            account: donor.address,
          });
        } catch (err) {
          threw = /Private cohort salt|Public discovery salt/i.test(err.message);
        }
        expect(threw, `Expected searchDatasetsByBlindTag to reject salt=${JSON.stringify(badSalt)} for gene`).to.equal(true);
      }
      const pubFormatSearch = await searchDatasetsByBlindTag({
        traitKey: "format",
        traitValue: "VCF v4.2",
        datasetSalt: "",
        datasets: [{ dataId: 1 }],
        contracts: { registry },
      });
      expect(pubFormatSearch.matchingIds).to.deep.equal([1]);

      // PRIV-05: phenopacketSafeParser reads benign non-diagnostic Layer-2 fileAttributes AND resolves EN/VI bilingual titles when diseases === []
      const { extractSafePhenopacketFields, resolveCatalogDisplayFields } = await import(
        "../frontend/src/utils/phenopacketSafeParser.js"
      );
      const { PRESET_CATALOG } = await import("../frontend/src/services/vcf/presetCatalog.js");
      const benignLayer2 = buildPhenopacket({
        subjectId: "SEED_COHORT_01",
        disease: PRESET_CATALOG.KHV_1000G.genomicTrait,
        ancestry: "Vietnamese Kinh (1000 Genomes: KHV)",
        phenotypes: [{ id: "HP:0000005", label: "Population SNP Callset" }],
        variants: [{ gene: "ALDH2", chrom: "chr12", pos: 111803962, rsId: "rs671", zygosity: "0/1 Heterozygous" }],
        rawCid: resumedPub.rawCid,
        rawDataHash: resumedPub.rawDataHash,
      });
      expect(benignLayer2.diseases).to.deep.equal([]);
      expect(benignLayer2.interpretations).to.deep.equal([]);
      const extBenign = extractSafePhenopacketFields({
        ipfsMeta: benignLayer2,
        raw: { rawCiphertextCid: resumedPub.rawCid },
        seedMatch: {
          disease: PRESET_CATALOG.KHV_1000G.genomicTrait,
          hpoTerm: "HP:0000005 (Population SNP Callset)",
          phenotypeLabel: "Population SNP Callset",
          geneSymbol: "KHV_1000G",
        },
        preset: PRESET_CATALOG.KHV_1000G,
      });
      expect(extBenign.geneSym).to.equal("ALDH2");
      expect(extBenign.chrom).to.equal("chr12");
      expect(extBenign.cleanRsId).to.equal("rs671");
      expect(extBenign.posVal).to.equal(111803962);
      const dispBenign = resolveCatalogDisplayFields({
        ipfsMeta: benignLayer2,
        extracted: extBenign,
        fallbackSeed: {
          disease: PRESET_CATALOG.KHV_1000G.genomicTrait,
          hpoTerm: "HP:0000005 (Population SNP Callset)",
          phenotypeLabel: "Population SNP Callset",
        },
        fallbackPreset: PRESET_CATALOG.KHV_1000G,
        dId: 1,
      });
      expect(dispBenign.titleEn).to.equal(PRESET_CATALOG.KHV_1000G.titleEn);
      expect(dispBenign.titleVi).to.equal(PRESET_CATALOG.KHV_1000G.titleVi);
    } finally {
      if (prevKubo === undefined) delete process.env.KUBO_RPC;
      else process.env.KUBO_RPC = prevKubo;
      await new Promise((r) => kubo.server.close(r));
    }
  });
});
