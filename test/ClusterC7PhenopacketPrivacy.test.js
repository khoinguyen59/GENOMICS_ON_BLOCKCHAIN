import { expect } from "chai";
import hre from "hardhat";
import http from "node:http";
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
import { computeIpfsCidV0, setKuboGatewayEndpoint, setPinataJwt } from "../ipfs/pinata_uploader.js";
import {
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

  it("PRIV-02, PRIV-05, ADD-02 & UNC-03: enforces INV-11 PATHOGENIC block, non-fabricated ACMG/sex/date/PDF defaults, HPO/MONDO mapping & HANCESTRO Vietnamese/SEA split", function () {
    // UNC-03: Accurate HANCESTRO lookup (Vietnamese/Kinh=0391, Southeast Asian=0022, Chinese=0021, Oceanian=0017)
    expect(resolveHancestroCurie("Vietnamese Kinh (1000 Genomes: KHV)")).to.equal("HANCESTRO:0391");
    expect(resolveHancestroCurie("Southeast Asian Population")).to.equal("HANCESTRO:0022");
    expect(resolveHancestroCurie("Han Chinese")).to.equal("HANCESTRO:0021");
    expect(resolveHancestroCurie("Oceanian")).to.equal("HANCESTRO:0017");

    // PRIV-05: Sequence Ontology variant codes mapped out of phenotypes/diseases to valid HPO CURIEs
    expect(resolveNonVariantPhenotypeCurie("SO:0001583", "ALDH2 Alcohol Metabolism")).to.equal("HP:0001939");
    expect(resolveNonVariantPhenotypeCurie("SO:0000694", "Population Cohort")).to.equal("HP:0000005");
    expect(resolveNonVariantPhenotypeCurie("HP:0001000", "Iris Pigmentation")).to.equal("HP:0001000");

    // PRIV-02: Missing sex -> UNKNOWN_SEX / UNKNOWN_KARYOTYPE; missing ACMG -> NOT_PROVIDED; unrecognized ACMG -> UNCERTAIN_SIGNIFICANCE; real timestamp
    const pktMissing = buildPhenopacket({
      subjectId: "DONOR_PRIV02_MISSING",
      disease: "Population Trait Study",
      variants: [{ gene: "ALDH2", rsId: "rs671" }],
    });
    expect(pktMissing.subject.sex).to.equal("UNKNOWN_SEX");
    expect(pktMissing.subject.karyotypicSex).to.equal("UNKNOWN_KARYOTYPE");
    const giMissing = pktMissing.interpretations[0].diagnosis.genomicInterpretations[0];
    expect(giMissing.variantInterpretation.acmgPathogenicityClassification).to.equal("NOT_PROVIDED");
    expect(pktMissing.metaData.created).to.not.match(/-01-01T00:00:00\.000Z$/);
    expect(validatePhenopacketSchema(pktMissing).valid).to.equal(true);

    const pktUnrec = buildPhenopacket({
      subjectId: "DONOR_PRIV02_UNREC",
      disease: "Metabolic Trait",
      clinicalSignificance: "Physiological Traits",
      variants: [{ gene: "ALDH2", rsId: "rs671" }],
    });
    expect(
      pktUnrec.interpretations[0].diagnosis.genomicInterpretations[0].variantInterpretation.acmgPathogenicityClassification
    ).to.equal("UNCERTAIN_SIGNIFICANCE");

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
      expect(
        decryptedClinicalPheno.interpretations[0].diagnosis.genomicInterpretations[0].variantInterpretation
          .variationDescriptor.geneContext.symbol
      ).to.equal("ALDH2");
      expect(decryptedClinicalPheno.diseases[0].term.id).to.equal("HP:0001939");
      expect(
        decryptedClinicalPheno.phenotypicFeatures.some((f) => f.type?.id === "HANCESTRO:0391")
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
});
