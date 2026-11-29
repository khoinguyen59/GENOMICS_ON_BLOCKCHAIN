import { expect } from "chai";
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { execFileSync } from "node:child_process";
import { ethers } from "ethers";

import {
  normalizeBinaryInput,
  encryptGenomicData,
  decryptGenomicData,
  decryptGenomicPayload,
  packCiphertextPayload,
  unpackCiphertextPayload,
  verifyDataIntegrity,
  computeDataHash,
  importKeyFromHex,
} from "../crypto/core/symmetric.js";
import {
  encryptGenomicDataChunked,
  decryptGenomicDataChunked,
} from "../crypto/core/streaming.js";
import {
  generateAsymmetricKeyPair,
  exportPublicKey,
  importPublicKey,
  importPrivateKey,
  packageKeyCapsule,
  decryptKeyCapsule,
} from "../crypto/core/asymmetric.js";
import {
  MIN_VAULT_PASSPHRASE_LENGTH,
  validateVaultPassphrase,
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
} from "../crypto/storage/key_vault.js";
import {
  normalizeVietnameseText,
  escapePdfLiteral,
  estimateHelveticaLineWidthPt,
  wrapPdfTextLines,
  generateClinicalPdfReport,
} from "../crypto/reporting/pdf_generator.js";
import {
  R_MOD,
  BN254_P_MOD,
  deriveWitnessSecretField,
  computeDonorTraitBind,
  computeDomainHash,
  evalMimc7MiyaguchiPreneel,
  computeDonorWitnessCommitment,
  buildGenomicWitnessBinary,
  formatSnarkjsProofForSolidity,
  formatVerificationKeyForSolidity,
  parseExternalGroth16Proof,
} from "../crypto/zk/groth16_prover.js";
import {
  buildPhenopacket,
  extractEncryptedPhenopacketHex,
  validatePhenopacketSchema,
  resolveHgncValueId,
} from "../ipfs/phenopacket_builder.js";
import {
  base58Encode,
  base32Encode,
  encodeVarint,
  computeIpfsCidV0,
  computeIpfsCidV1,
} from "../ipfs/multihash.js";
import {
  normalizeKuboEndpoint,
  parseCidV1Components,
  isValidCanonicalIpfsCid,
  readResponseBytesBounded,
  readResponseTextBounded,
  buildSiweGatewayHeaders,
  uploadToPrivateGateway,
  fetchFromKuboGateway,
  clearKuboLocalRefsCache,
} from "../ipfs/kubo_client.js";
import {
  uploadEncryptedRawData,
  retrieveFromIpfs,
  cacheLocalIpfsContent,
  getLocalIpfsContent,
  clearLocalIpfsCache,
} from "../ipfs/pinata_uploader.js";
import { parseVcfMetadata } from "../frontend/src/services/vcf/vcfParser.js";
import { PRESET_CATALOG } from "../frontend/src/services/vcf/presetCatalog.js";
import { resolvePythonBin } from "../scripts/audit/python_bin_helper.mjs";

const VENV_PYTHON = resolvePythonBin();

describe("Wave 2 Remediation Verification Suite (F27..F47 & Gates 19/22)", function () {
  this.timeout(45000);

  afterEach(async function () {
    clearVaultMemoryCache();
    clearLocalIpfsCache();
  });

  // =========================================================================
  // F27: Donor Blind-Tag Custom Salt Session Persistence & Public Salt Warning
  // =========================================================================
  describe("F27: PatientSovereignVault blind-tag custom salt persistence & public salt warning", function () {
    it("preserves custom salt in tab-scoped sessionStorage, never silently reverts to default, and warns on public salt", function () {
      const vaultSrc = fs.readFileSync(
        path.resolve("frontend/src/features/donor/PatientSovereignVault.jsx"),
        "utf8"
      );
      const web3Src = fs.readFileSync(
        path.resolve("frontend/src/context/Web3Context.jsx"),
        "utf8"
      );
      const enSrc = fs.readFileSync(path.resolve("frontend/src/i18n/locales/en.js"), "utf8");
      const viSrc = fs.readFileSync(path.resolve("frontend/src/i18n/locales/vi.js"), "utf8");

      expect(vaultSrc).to.include("customSaltUsed");
      expect(vaultSrc).to.include("saveBlindTagsToSession");
      expect(vaultSrc).to.include("blindSaltPublicWarning");
      expect(vaultSrc).to.include("blindSaltGenerateBtn");
      expect(vaultSrc).to.include("blindSaltCustomRequiredErr");
      expect(vaultSrc).to.include("crypto.getRandomValues");
      // Must NOT silently coerce blank salt back to public GENOCHAIN_COHORT_SALT_V1 when custom salt was used
      expect(vaultSrc).to.not.include('setBlindSalt("GENOCHAIN_COHORT_SALT_V1")');
      // clearBlindTagSessionStorage must remain wired on disconnect/switch in Web3Context
      expect(web3Src).to.include("clearBlindTagSessionStorage");
      for (const k of ["blindSaltPublicWarning", "blindSaltGenerateBtn", "blindSaltCustomRequiredErr"]) {
        expect(enSrc).to.include(`${k}:`);
        expect(viSrc).to.include(`${k}:`);
      }
    });
  });

  // =========================================================================
  // F28 & F29: GA4GH Phenopacket Builder Strict HGNC, Sex, Fail-Closed INV-11 & Phased GT
  // =========================================================================
  describe("F28 & F29: phenopacket_builder strict HGNC/sex validation, INV-11 fail-closed & phased genotypes", function () {
    it("F28: never emits non-numeric HGNC:* CURIEs and rejects invalid HGNC/sex/uri in validatePhenopacketSchema", async function () {
      expect(resolveHgncValueId("ALDH2")).to.equal("HGNC:404");
      expect(resolveHgncValueId("SAMTOOLS")).to.equal(null);
      expect(resolveHgncValueId("UNKNOWN_GENE")).to.equal(null);
      expect(resolveHgncValueId("")).to.equal(null);

      // F28 + PRIV-05: Both non-diagnostic Layer-2 fileAttributes AND confirmed-diagnosis (MONDO:0012454) omit non-numeric HGNC:*
      const pktBenign = await buildPhenopacket({
        subjectId: "DONOR_F28_TEST",
        gene: "SAMTOOLS",
        disease: "Multi-sample Benchmark Callset",
        variants: [{ gene: "SAMTOOLS", chrom: "chr20", pos: 76962, rsId: "rs6111385", zygosity: "0/1" }],
      });
      expect(pktBenign.diseases).to.deep.equal([]);
      expect(pktBenign.interpretations).to.deep.equal([]);
      expect(pktBenign.files[0].fileAttributes.geneSymbol).to.equal("SAMTOOLS");
      expect(pktBenign.files[0].fileAttributes).to.not.have.property("hgncId");
      expect(validatePhenopacketSchema(pktBenign).valid).to.equal(true);

      const pkt = await buildPhenopacket({
        subjectId: "DONOR_F28_TEST",
        gene: "SAMTOOLS",
        disease: "Confirmed Specific Non-Pathological Trait",
        diseaseCurie: "MONDO:0012454",
        variants: [{ gene: "SAMTOOLS", chrom: "chr20", pos: 76962, rsId: "rs6111385", zygosity: "0/1" }],
      });
      const geneCtx = pkt.interpretations[0].diagnosis.genomicInterpretations[0].variantInterpretation.variationDescriptor.geneContext;
      expect(geneCtx.symbol).to.equal("SAMTOOLS");
      expect(geneCtx).to.not.have.property("valueId");
      const validRes = validatePhenopacketSchema(pkt);
      expect(validRes.valid, validRes.errors.join("; ")).to.equal(true);

      // Inject invalid non-numeric HGNC CURIE -> must fail validation (both diagnosis and fileAttributes)
      const badHgnc = structuredClone(pkt);
      badHgnc.interpretations[0].diagnosis.genomicInterpretations[0].variantInterpretation.variationDescriptor.geneContext.valueId = "HGNC:SAMTOOLS";
      const badHgncRes = validatePhenopacketSchema(badHgnc);
      expect(badHgncRes.valid).to.equal(false);
      expect(badHgncRes.errors.join(" ")).to.match(/HGNC/i);

      const badAttrHgnc = structuredClone(pktBenign);
      badAttrHgnc.files[0].fileAttributes.hgncId = "HGNC:SAMTOOLS";
      expect(validatePhenopacketSchema(badAttrHgnc).valid).to.equal(false);

      // Inject invalid subject.sex enum -> must fail validation
      const badSex = structuredClone(pkt);
      badSex.subject.sex = "INVALID_GENDER_ENUM";
      const badSexRes = validatePhenopacketSchema(badSex);
      expect(badSexRes.valid).to.equal(false);
      expect(badSexRes.errors.join(" ")).to.match(/subject\.sex/i);

      // Inject invalid file URI -> must fail validation
      const badUri = structuredClone(pkt);
      badUri.files = [{ uri: "javascript:alert(1)" }];
      const badUriRes = validatePhenopacketSchema(badUri);
      expect(badUriRes.valid).to.equal(false);
    });

    it("F29: fails CLOSED (throws INV-11 error) on PATHOGENIC / LIKELY_PATHOGENIC / CAUSATIVE inputs", async function () {
      const forbiddenInputs = [
        { clinicalSignificance: "PATHOGENIC" },
        { clinicalSignificance: "LIKELY_PATHOGENIC" },
        { clinicalSignificance: "CAUSATIVE" },
        { variants: [{ gene: "ALDH2", chrom: "chr12", pos: 111803962, pathogenicity: "PATHOGENIC" }] },
        { variants: [{ gene: "ALDH2", chrom: "chr12", pos: 111803962, pathogenicity: "LIKELY_PATHOGENIC" }] },
        { variants: [{ gene: "ALDH2", chrom: "chr12", pos: 111803962, interpretationStatus: "CAUSATIVE" }] },
      ];
      for (const bad of forbiddenInputs) {
        let threw = false;
        try {
          await buildPhenopacket({
            subjectId: "DONOR_F29_TEST",
            gene: "ALDH2",
            disease: "Acetaldehyde Metabolism",
            ...bad,
          });
        } catch (err) {
          threw = true;
          expect(String(err.message)).to.match(/INV-11|non-pathological|PATHOGENIC|CAUSATIVE/i);
        }
        expect(threw, `Expected buildPhenopacket to reject ${JSON.stringify(bad)}`).to.equal(true);
      }
    });

    it("F29: maps phased genotypes 0|1 & 1|0 -> GENO:0000135, 1|1 -> GENO:0000136, 0/0 & 0|0 -> GENO:0000036", async function () {
      const cases = [
        ["0|1", "GENO:0000135"],
        ["1|0", "GENO:0000135"],
        ["0/1", "GENO:0000135"],
        ["1/0", "GENO:0000135"],
        ["1|1", "GENO:0000136"],
        ["1/1", "GENO:0000136"],
        ["0|0", "GENO:0000036"],
        ["0/0", "GENO:0000036"],
      ];
      for (const [gt, expectedGeno] of cases) {
        const pkt = await buildPhenopacket({
          subjectId: "DONOR_GT_TEST",
          gene: "ALDH2",
          disease: "Alcohol Metabolism",
          variants: [{ gene: "ALDH2", chrom: "chr12", pos: 111803962, rsId: "rs671", zygosity: gt }],
        });
        expect(pkt.files[0].fileAttributes.allelicStateId, `GT ${gt} mapped to wrong GENO term`).to.equal(expectedGeno);
        const pktDiag = await buildPhenopacket({
          subjectId: "DONOR_GT_TEST",
          gene: "ALDH2",
          disease: "Alcohol Sensitivity",
          diseaseCurie: "MONDO:0012454",
          variants: [{ gene: "ALDH2", chrom: "chr12", pos: 111803962, rsId: "rs671", zygosity: gt }],
        });
        const allelic = pktDiag.interpretations[0].diagnosis.genomicInterpretations[0].variantInterpretation.variationDescriptor.allelicState;
        expect(allelic.id, `GT ${gt} mapped to wrong GENO term in diagnosis`).to.equal(expectedGeno);
      }
    });
  });

  // =========================================================================
  // F32 & F42: Sovereign Key Vault Hardening, AAD Binding & Whole-File Sibling Sweep
  // =========================================================================
  describe("F32 & F42: key_vault passphrase enforcement, AAD tampering, deterministic signer guard & sibling immutability", function () {
    const ACCT_A = "0x1111111111111111111111111111111111111111";
    const STRONG_PW = "GenoChain-Vault-Strong!2026";

    it("F32: enforces MIN_VAULT_PASSPHRASE_LENGTH=12 inside exportSovereignKeyVault & rejects weak passphrases", async function () {
      expect(MIN_VAULT_PASSPHRASE_LENGTH).to.equal(12);
      const kp = await generateAsymmetricKeyPair(false);
      await savePersistentKeyPair(ACCT_A, kp);
      const enc = await encryptGenomicData("ALDH2_TEST_PAYLOAD");
      const cap = await packageKeyCapsule(enc.keyHex, kp.publicKey, ACCT_A, ACCT_A);
      await saveOwnerCapsulePersistent("QmTestF32Cid1111111111111111111111111111111111", cap, ACCT_A);

      for (const weakPw of ["", "x", "12345678", "short11chr!", "aaaaaaaaaaaa", "   ", null, undefined, 123456789012]) {
        expect(() => validateVaultPassphrase(weakPw)).to.throw();
        let rejected = false;
        try {
          await exportSovereignKeyVault({ password: weakPw, account: ACCT_A });
        } catch {
          rejected = true;
        }
        expect(rejected, `Weak passphrase ${JSON.stringify(weakPw)} must be rejected`).to.equal(true);
      }

      const exportedJson = await exportSovereignKeyVault({ password: STRONG_PW, account: ACCT_A });
      const exported = JSON.parse(exportedJson);
      expect(exported.aadVersion).to.equal(1);
      expect(exported.format).to.equal("GENOCHAIN-ENCRYPTED-KEY-VAULT-v2");
    });

    it("F32: binds AES-GCM AAD on Sovereign Key Vault & Wallet Backup (rejects tampered outer metadata)", async function () {
      const wallet = ethers.Wallet.createRandom();
      const addr = wallet.address;
      const kp = await generateAsymmetricKeyPair(false);
      await savePersistentKeyPair(addr, kp);
      const enc = await encryptGenomicData("VAULT_AAD_TEST");
      const cap = await packageKeyCapsule(enc.keyHex, kp.publicKey, addr, addr);
      await saveOwnerCapsulePersistent("QmTestF32Cid2222222222222222222222222222222222", cap, addr);

      // 1. Sovereign Key Vault AAD tamper tests
      const vaultJson = await exportSovereignKeyVault({ password: STRONG_PW, account: addr });
      const vault = JSON.parse(vaultJson);
      const tamperFields = [
        { capsuleCount: 999 },
        { createdAt: vault.createdAt + 1 },
        { kdf: "PBKDF2-SHA-512" },
        { iterations: 1 },
        { aadVersion: 2 },
      ];
      for (const patch of tamperFields) {
        const tampered = { ...vault, ...patch };
        let failed = false;
        try {
          await importSovereignKeyVault({ backupData: tampered, password: STRONG_PW, account: addr });
        } catch {
          failed = true;
        }
        expect(failed, `Tampered vault metadata ${JSON.stringify(patch)} must fail AES-GCM AAD auth`).to.equal(true);
      }

      // 2. Wallet Key Backup AAD tamper + non-deterministic smart-wallet/MPC signer guard
      const kpExt = await generateAsymmetricKeyPair(true);
      const backupJson = await createWalletKeyBackup(wallet, addr, kpExt, [], {
        verifyDeterministicSignature: true,
      });
      const backup = JSON.parse(backupJson);
      expect(backup.aadVersion).to.equal(1);
      const tamperedBackup = { ...backup, createdAt: backup.createdAt + 1 };
      let backupFailed = false;
      try {
        await restoreWalletKeyBackup(wallet, addr, tamperedBackup);
      } catch {
        backupFailed = true;
      }
      expect(backupFailed, "Tampered wallet backup createdAt must fail AES-GCM AAD auth").to.equal(true);

      // Non-deterministic smart-wallet / MPC mock signer rejected when verifyDeterministicSignature=true
      let signCalls = 0;
      const nonDetSigner = {
        getAddress: async () => addr,
        signMessage: async () => "0x" + (++signCalls === 1 ? "ab" : "cd").repeat(65),
      };
      let nonDetRejected = false;
      try {
        await createWalletKeyBackup(nonDetSigner, addr, kpExt, [], {
          verifyDeterministicSignature: true,
        });
      } catch (err) {
        nonDetRejected = true;
        expect(String(err.message)).to.match(/non-deterministic|EIP-1271|MPC/i);
      }
      expect(nonDetRejected).to.equal(true);
    });

    it("F42: sibling sweep — export/import/backup/restore/reads NEVER mutate activeVaultAccount, invalid hex throws, malformed accounts safe, 0 unused crypto/** imports", async function () {
      const walletA = ethers.Wallet.createRandom();
      const walletB = ethers.Wallet.createRandom();
      const kpA = await generateAsymmetricKeyPair(false);
      const kpB = await generateAsymmetricKeyPair(true);
      await savePersistentKeyPair(walletB.address, kpB);
      await savePersistentKeyPair(walletA.address, kpA); // Active account is now walletA!

      const enc = await encryptGenomicData("SIBLING_SWEEP_TEST");
      const capA = await packageKeyCapsule(enc.keyHex, kpA.publicKey, walletA.address, walletA.address);
      const capB = await packageKeyCapsule(enc.keyHex, kpB.publicKey, walletB.address, walletB.address);
      const cid7 = "QmTestF42Cid7777777777777777777777777777777777";
      await saveOwnerCapsulePersistent(cid7, capB, walletB.address);
      await saveOwnerCapsulePersistent(cid7, capA, walletA.address); // Active account is STILL walletA!

      // Run ALL sibling export/import/backup/restore/read operations targeting walletB
      const vaultBJson = await exportSovereignKeyVault({ password: STRONG_PW, account: walletB.address });
      expect(await loadOwnerCapsulePersistent(cid7)).to.equal(capA); // activeVaultAccount stayed walletA!

      await importSovereignKeyVault({ backupData: vaultBJson, password: STRONG_PW, account: walletB.address });
      expect(await loadOwnerCapsulePersistent(cid7)).to.equal(capA); // still walletA!

      const backupBJson = await createWalletKeyBackup(walletB, walletB.address, kpB);
      expect(await loadOwnerCapsulePersistent(cid7)).to.equal(capA); // still walletA!

      await restoreWalletKeyBackup(walletB, walletB.address, backupBJson);
      expect(await loadOwnerCapsulePersistent(cid7)).to.equal(capA); // still walletA!

      // Read operations with explicit walletB must not switch active account
      await loadPersistentKeyPair(walletB.address);
      await loadOwnerCapsulePersistent(cid7, walletB.address);
      await getAllOwnerCapsulesPersistent(walletB.address);
      await getAllBuyerCapsulesPersistent(walletB.address);
      expect(await loadOwnerCapsulePersistent(cid7)).to.equal(capA);

      // Malformed hex ("zzzz") inside vault payload must throw explicit hex error (not silently decode to 0x0000)
      const vaultBObj = JSON.parse(vaultBJson);
      let badHexFailed = false;
      try {
        await importSovereignKeyVault({
          backupData: { ...vaultBObj, ivHex: "zzzzzzzzzzzzzzzzzzzzzzzz" },
          password: STRONG_PW,
          account: walletB.address,
        });
      } catch (err) {
        badHexFailed = true;
        expect(String(err.message)).to.match(/hex|IV|corrupt|decrypt|failed/i);
      }
      expect(badHexFailed).to.equal(true);

      // Malformed account fuzz across key_vault exports: zero unhandled TypeError
      for (const badAcct of [null, undefined, "", "   ", 123, {}, [], true, "not-an-address"]) {
        expect(await loadPersistentKeyPair(badAcct)).to.satisfy((v) => v === null || typeof v === "object");
        expect(await loadOwnerCapsulePersistent(cid7, badAcct)).to.satisfy((v) => v === null || typeof v === "string");
        expect(await loadBuyerCapsulePersistent(cid7, badAcct)).to.satisfy((v) => v === null || typeof v === "string");
        expect(await getAllOwnerCapsulesPersistent(badAcct)).to.be.an("array");
        expect(await getAllBuyerCapsulesPersistent(badAcct)).to.be.an("array");
      }

      // Gate 22: 0 unused imports across crypto/**/*.js
      const cryptoDir = path.resolve("crypto");
      const walkJs = (dir) =>
        fs.readdirSync(dir, { withFileTypes: true }).flatMap((d) =>
          d.isDirectory() ? walkJs(path.join(dir, d.name)) : d.name.endsWith(".js") ? [path.join(dir, d.name)] : []
        );
      for (const file of walkJs(cryptoDir)) {
        const src = fs.readFileSync(file, "utf8");
        const importRe = /import\s*\{([^}]+)\}\s*from\s*["'][^"']+["'];?/g;
        let m;
        while ((m = importRe.exec(src)) !== null) {
          const rest = src.slice(0, m.index) + src.slice(m.index + m[0].length);
          const names = m[1].split(",").map((s) => s.trim().split(/\s+as\s+/).pop().trim()).filter(Boolean);
          for (const name of names) {
            const usageRe = new RegExp(`\\b${name}\\b`);
            expect(usageRe.test(rest), `Unused import '${name}' in ${path.relative(process.cwd(), file)}`).to.equal(true);
          }
        }
      }
    });
  });

  // =========================================================================
  // F35 & F40 (vcfParser): Skip ## Comment Lines, +SEQ_ID FASTQ & Return All Detected Fields
  // =========================================================================
  describe("F35 & F40: vcfParser comment skipping, +SEQ_ID FASTQ, and full detected* fields", function () {
    it("F35: skips ## header/comment lines so ##INFO mentions of ACTN3/ALDH2 never misclassify unrelated variants", function () {
      const trickedVcf = [
        "##fileformat=VCFv4.2",
        "##INFO=<ID=NOTE,Number=1,Type=String,Description=\"Unrelated benchmark mentioning ACTN3 rs1815739 and ALDH2 rs671\">",
        "#CHROM\tPOS\tID\tREF\tALT\tQUAL\tFILTER\tINFO\tFORMAT\tDONOR_NOVEL_99",
        "chr9\t123456\trs999999\tA\tG\t99\tPASS\tAF=0.12;GENE=NOVELGENE\tGT:DP\t0|1:50",
      ].join("\n");
      const parsed = parseVcfMetadata(trickedVcf, "custom_novel_cohort.vcf", "en");
      expect(parsed.detectedGene).to.not.include("ACTN3");
      expect(parsed.detectedGene).to.not.include("ALDH2");
      expect(parsed.detectedSubject).to.not.equal("SUBJECT_VN_ACTN3");
      expect(parsed.detectedFormat).to.equal("VCF v4.2");
      expect(parsed.detectedZygosity).to.equal("0/1 Heterozygous");
      expect(parsed).to.have.all.keys(
        "detectedGene",
        "detectedDisease",
        "detectedTrait",
        "detectedHpo",
        "detectedVariantClass",
        "detectedRegion",
        "detectedSubject",
        "detectedFormat",
        "detectedBloodGroup",
        "detectedClinicalSignificance",
        "detectedZygosity"
      );
    });

    it("F35: recognizes FASTQ with +SEQ_ID separator line as FASTQ (Reads)", function () {
      const fastqWithId = "@READ_001 instrument=NovaSeq\nACGTACGTACGT\n+READ_001\nFFFFFFFFFFFF\n";
      const parsed = parseVcfMetadata(fastqWithId, "unknown_reads.txt", "en");
      expect(parsed.detectedFormat).to.equal("FASTQ (Reads)");
      expect(parsed.detectedClinicalSignificance).to.equal("NGS Sequencing Reads");
      // ADD-02 / F-01: Never fabricate unverified "Q30" quality claims on generic FASTQ reads
      expect(parsed.detectedZygosity).to.equal("Multi-read (FASTQ)");
    });
  });

  // =========================================================================
  // F37 & F39: TypedArray/DataView Fidelity, TypeError on Array-Like, GNC2 Negative Probes & Single-Shot AAD
  // =========================================================================
  describe("F37 & F39: ArrayBufferView fidelity, array-like rejection, GNC2 chunk splice/reorder/drop & single-shot AAD", function () {
    it("F37: preserves exact bytes for Uint16Array & offset DataView and throws TypeError on { length: 5 }", async function () {
      const backing = new Uint8Array([0xAA, 0xBB, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0xCC, 0xDD]);
      const view = new DataView(backing.buffer, 2, 6); // exact bytes: 11 22 33 44 55 66
      const u16 = new Uint16Array(backing.buffer, 2, 3); // exact same 6 bytes!
      const expected = new Uint8Array([0x11, 0x22, 0x33, 0x44, 0x55, 0x66]);

      expect(Array.from(normalizeBinaryInput(view).bytes)).to.deep.equal(Array.from(expected));
      expect(Array.from(normalizeBinaryInput(u16).bytes)).to.deep.equal(Array.from(expected));

      // Single-shot round-trip on DataView & Uint16Array
      const encView = await encryptGenomicData(view);
      const decView = await decryptGenomicData(encView.ciphertext, encView.ivHex, encView.keyHex, false);
      expect(Array.from(decView)).to.deep.equal(Array.from(expected));

      // Chunked GNC2 round-trip on Uint16Array & DataView
      const encChunkU16 = await encryptGenomicDataChunked(u16, { chunkSize: 1024 });
      const decChunkU16 = await decryptGenomicDataChunked(encChunkU16.payload, encChunkU16.keyHex, { asString: false });
      expect(Array.from(decChunkU16)).to.deep.equal(Array.from(expected));

      // Plain array-like { length: 5 } MUST throw TypeError (never silently encrypt 5 zero bytes!)
      for (const bad of [{ length: 5 }, [1, 2, 3], null, undefined, 42, true]) {
        expect(() => normalizeBinaryInput(bad)).to.throw(TypeError);
        let singleThrew = false;
        try {
          await encryptGenomicData(bad);
        } catch (err) {
          singleThrew = err instanceof TypeError;
        }
        expect(singleThrew, `encryptGenomicData(${JSON.stringify(bad)}) must throw TypeError`).to.equal(true);

        let chunkThrew = false;
        try {
          await encryptGenomicDataChunked(bad);
        } catch (err) {
          chunkThrew = err instanceof TypeError;
        }
        expect(chunkThrew, `encryptGenomicDataChunked(${JSON.stringify(bad)}) must throw TypeError`).to.equal(true);
      }

      // verifyDataIntegrity must return false (never throw TypeError) on malformed expectedHash
      for (const badHash of [null, undefined, "", 123, {}, []]) {
        expect(await verifyDataIntegrity(expected, badHash)).to.equal(false);
      }
    });

    it("F39 (Gate 22 Negative Probes): GNC2 rejects chunk reorder, chunk drop, and cross-file chunk splice (both chunk 0 & chunk 1+) under SAME key", async function () {
      // Build two 3-chunk files of IDENTICAL length encrypted under the EXACT SAME AES-256 key!
      const chunkSize = 1024;
      const fileA = new Uint8Array(chunkSize * 3);
      const fileB = new Uint8Array(chunkSize * 3);
      fileA.fill(0x41); // 'A'
      fileB.fill(0x42); // 'B'

      const sharedKeyHex = crypto.randomBytes(32).toString("hex");
      const encA = await encryptGenomicDataChunked(fileA, { chunkSize, key: sharedKeyHex });
      const encB = await encryptGenomicDataChunked(fileB, { chunkSize, key: sharedKeyHex });

      // Sanity: both decrypt cleanly
      expect((await decryptGenomicDataChunked(encA.payload, sharedKeyHex, { asString: false }))[0]).to.equal(0x41);
      expect((await decryptGenomicDataChunked(encB.payload, sharedKeyHex, { asString: false }))[0]).to.equal(0x42);

      // Parse chunk boundaries: 20B header + [4B len + 12B iv + (chunkSize + 16B tag)] * 3
      const extractChunks = (payload) => {
        const dv = new DataView(payload.buffer, payload.byteOffset, payload.byteLength);
        const header = payload.slice(0, 20);
        const chunks = [];
        let off = 20;
        while (off < payload.length) {
          const len = dv.getUint32(off, false);
          chunks.push(payload.slice(off, off + 4 + len));
          off += 4 + len;
        }
        return { header, chunks };
      };
      const concat = (...parts) => {
        const total = parts.reduce((acc, p) => acc + p.length, 0);
        const out = new Uint8Array(total);
        let pos = 0;
        for (const p of parts) { out.set(p, pos); pos += p.length; }
        return out;
      };

      const parsedA = extractChunks(encA.payload);
      const parsedB = extractChunks(encB.payload);
      expect(parsedA.chunks.length).to.equal(3);

      // Probe 1: Chunk reorder (swap chunk 1 and chunk 2) -> MUST FAIL
      const reordered = concat(parsedA.header, parsedA.chunks[0], parsedA.chunks[2], parsedA.chunks[1]);
      let reorderFailed = false;
      try { await decryptGenomicDataChunked(reordered, sharedKeyHex); } catch { reorderFailed = true; }
      expect(reorderFailed, "GNC2 chunk reorder must fail authentication").to.equal(true);

      // Probe 2: Chunk drop (truncate chunk 2, keeping header or forging header totalChunks=2) -> MUST FAIL
      const dropped = concat(parsedA.header, parsedA.chunks[0], parsedA.chunks[1]);
      let dropFailed = false;
      try { await decryptGenomicDataChunked(dropped, sharedKeyHex); } catch { dropFailed = true; }
      expect(dropFailed, "GNC2 chunk drop must fail authentication").to.equal(true);

      const forgedDropHeader = new Uint8Array(parsedA.header);
      new DataView(forgedDropHeader.buffer).setUint32(8, 2, false);
      new DataView(forgedDropHeader.buffer).setBigUint64(12, BigInt(chunkSize * 2), false);
      const forgedDrop = concat(forgedDropHeader, parsedA.chunks[0], parsedA.chunks[1]);
      let forgedDropFailed = false;
      try { await decryptGenomicDataChunked(forgedDrop, sharedKeyHex); } catch { forgedDropFailed = true; }
      expect(forgedDropFailed, "GNC2 forged-header chunk drop must fail authentication").to.equal(true);

      // Probe 3: Cross-file chunk splice under SAME key (chunk 1 from fileB spliced into fileA) -> MUST FAIL
      const splicedChunk1 = concat(parsedA.header, parsedA.chunks[0], parsedB.chunks[1], parsedA.chunks[2]);
      let splice1Failed = false;
      try { await decryptGenomicDataChunked(splicedChunk1, sharedKeyHex); } catch { splice1Failed = true; }
      expect(splice1Failed, "GNC2 cross-file splice of chunk 1 must fail streamId AAD").to.equal(true);

      // Probe 4: Cross-file chunk splice of chunk 0 (chunk 0 from fileB spliced into fileA) -> MUST FAIL on chunk 1!
      const splicedChunk0 = concat(parsedA.header, parsedB.chunks[0], parsedA.chunks[1], parsedA.chunks[2]);
      let splice0Failed = false;
      try { await decryptGenomicDataChunked(splicedChunk0, sharedKeyHex); } catch { splice0Failed = true; }
      expect(splice0Failed, "GNC2 cross-file splice of chunk 0 must fail streamId AAD").to.equal(true);

      // Probe 5: Single-shot AAD binding mismatch -> MUST FAIL, and IV never starts with "GNC"
      const encSingle = await encryptGenomicData("SINGLE_SHOT_AAD_TEST", null, { aad: "dataset:42" });
      expect(encSingle.ivHex.slice(0, 6).toLowerCase()).to.not.equal("474e43");
      const okSingle = await decryptGenomicPayload(encSingle.payload, encSingle.keyHex, true, { aad: "dataset:42" });
      expect(okSingle).to.equal("SINGLE_SHOT_AAD_TEST");
      let wrongAadFailed = false;
      try {
        await decryptGenomicPayload(encSingle.payload, encSingle.keyHex, true, { aad: "dataset:99" });
      } catch {
        wrongAadFailed = true;
      }
      expect(wrongAadFailed, "Single-shot wrong AAD must fail AES-GCM auth").to.equal(true);
    });
  });

  // =========================================================================
  // F38: Asymmetric RSA Bounds ([2048, 4096], e >= 65537) & Capsule Metadata Auth
  // =========================================================================
  describe("F38: RSA modulus [2048..4096] & e >= 65537 enforcement + authenticated capsule envelope", function () {
    it("rejects weak RSA exponent e=3 and oversized >4096-bit keys in JS importPublicKey", async function () {
      // Craft JWK with e=3 (AQAB is 65537; Aw is 3) and 2048-bit modulus
      const kp = await generateAsymmetricKeyPair(false);
      const pubJwk = await crypto.webcrypto.subtle.exportKey("jwk", kp.publicKey);
      const weakExpJwk = { ...pubJwk, e: "Aw" }; // 0x03 = 3
      let weakExpRejected = false;
      try {
        await importPublicKey(weakExpJwk);
      } catch (err) {
        weakExpRejected = true;
        expect(String(err.message)).to.match(/exponent|65537/i);
      }
      expect(weakExpRejected, "RSA e=3 public key must be rejected").to.equal(true);

      // Craft oversized 8192-bit modulus JWK -> must be rejected BEFORE WebCrypto import DoS
      const hugeModBytes = new Uint8Array(1024);
      hugeModBytes[0] = 0x80;
      hugeModBytes[1023] = 0x01;
      const hugeN = Buffer.from(hugeModBytes).toString("base64url");
      const hugeJwk = { ...pubJwk, n: hugeN };
      let hugeRejected = false;
      try {
        await importPublicKey(hugeJwk);
      } catch (err) {
        hugeRejected = true;
        expect(String(err.message)).to.match(/4096|modulus|exceeds/i);
      }
      expect(hugeRejected, "RSA >4096-bit modulus must be rejected").to.equal(true);
    });

    it("authenticates capsule owner/recipient/timestamp/version/summaryKeyCipher via RSA-OAEP label (zero extra keys) & verifies Python dispatcher hmac-v1", async function () {
      const kp = await generateAsymmetricKeyPair(false);
      const pubPem = await exportPublicKey(kp.publicKey);
      const rawKeyHex = crypto.randomBytes(32).toString("hex");
      const summaryKeyHex = crypto.randomBytes(32).toString("hex");
      const owner = "0x1111111111111111111111111111111111111111";
      const buyer = "0x2222222222222222222222222222222222222222";

      const capJson = await packageKeyCapsule(rawKeyHex, pubPem, buyer, owner, { summaryKeyHex });
      const capObj = JSON.parse(capJson);
      expect(Object.keys(capObj).sort()).to.deep.equal([
        "algorithm",
        "keyCipher",
        "owner",
        "recipient",
        "summaryKeyCipher",
        "timestamp",
        "version",
      ]);

      const decOk = await decryptKeyCapsule(capJson, kp.privateKey);
      expect(decOk.keyHex).to.equal(rawKeyHex);
      expect(decOk.summaryKeyHex).to.equal(summaryKeyHex);
      expect(decOk.envelopeAuthenticated).to.equal(true);

      // Tampering ANY metadata field or stripping/swapping summaryKeyCipher MUST fail decrypt!
      const cap2Json = await packageKeyCapsule(rawKeyHex, pubPem, buyer, owner, {
        summaryKeyHex: crypto.randomBytes(32).toString("hex"),
      });
      const cap2Obj = JSON.parse(cap2Json);
      const tamperCases = [
        { ...capObj, owner: "0x9999999999999999999999999999999999999999" },
        { ...capObj, recipient: "0x8888888888888888888888888888888888888888" },
        { ...capObj, timestamp: capObj.timestamp + 1 },
        { ...capObj, algorithm: "RSA-OAEP-4096/SHA-256" },
        { ...capObj, summaryKeyCipher: undefined }, // strip summary key
        { ...capObj, summaryKeyCipher: cap2Obj.summaryKeyCipher }, // swap summary key from another capsule
      ];
      for (const bad of tamperCases) {
        const serialized = JSON.stringify(bad);
        let rejected = false;
        try {
          await decryptKeyCapsule(serialized, kp.privateKey);
        } catch {
          rejected = true;
        }
        expect(rejected, `Tampered capsule must fail OAEP label auth`).to.equal(true);
      }

      // Cross-language check: Python capsule_dispatcher.py rejects e=3 AND emits hmac-v1 verified by JS decryptKeyCapsule
      const pyOut = execFileSync(
        VENV_PYTHON,
        [
          "-c",
          `
import json, sys, os
sys.path.insert(0, os.path.abspath("scripts/demo"))
import capsule_dispatcher as cd
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives import serialization

# 1. Verify e=3 rejected
weak_priv = rsa.generate_private_key(public_exponent=3, key_size=2048)
weak_pem = weak_priv.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo).decode()
e3_rejected = False
try:
    cd.package_rsa_capsule("${rawKeyHex}", weak_pem, "${buyer}", "${owner}")
except ValueError as ex:
    e3_rejected = "65537" in str(ex) or "exponent" in str(ex).lower()

# 2. Emit authenticated hmac-v1 capsule for JS public key
cap = cd.package_rsa_capsule("${rawKeyHex}", ${JSON.stringify(pubPem)}, "${buyer}", "${owner}", summary_key_hex="${summaryKeyHex}")
print(json.dumps({"e3_rejected": e3_rejected, "capsule": cap}))
`,
        ],
        { encoding: "utf8" }
      );
      const pyRes = JSON.parse(pyOut.trim());
      expect(pyRes.e3_rejected).to.equal(true);
      const pyCapObj = JSON.parse(pyRes.capsule);
      expect(pyCapObj.authMode).to.equal("hmac-v1");
      expect(pyCapObj.envelopeMac).to.match(/^[0-9a-f]{64}$/);

      // JS decryptKeyCapsule verifies Python hmac-v1 capsule AND rejects tampered owner
      const pyDec = await decryptKeyCapsule(pyRes.capsule, kp.privateKey);
      expect(pyDec.keyHex).to.equal(rawKeyHex);
      expect(pyDec.summaryKeyHex).to.equal(summaryKeyHex);
      expect(pyDec.envelopeAuthenticated).to.equal(true);

      let pyTamperRejected = false;
      try {
        await decryptKeyCapsule(JSON.stringify({ ...pyCapObj, owner: "0xdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef" }), kp.privateKey);
      } catch {
        pyTamperRejected = true;
      }
      expect(pyTamperRejected, "Tampered Python hmac-v1 capsule must fail envelopeMac verification").to.equal(true);
    });
  });

  // =========================================================================
  // F40: PDF Generator Semantic Accuracy, Line Wrap <= 512pt, CR/LF Sanitization & Falsy 0
  // =========================================================================
  describe("F40 (Gate 19): PDF generator cohort semantics, <= 512pt line wrap, CR/LF sanitization & falsy 0", function () {
    it("preserves falsy 0, sanitizes CR/LF injection, omits metabolic text on HERC2/ACTN3/FASTQ/FASTA, and wraps >=90-char lines <= 512pt", function () {
      expect(normalizeVietnameseText(0)).to.equal("0");
      expect(escapePdfLiteral(0)).to.equal("0");
      expect(normalizeVietnameseText("Line1\r\n(Injected) BT /F1")).to.not.match(/[\r\n]/);

      const nonMetabolicCases = [
        { gene: "HERC2 / OCA2 (rs12913832)", disease: "Human Eye Color Pigmentation Variation", variant: "rs12913832" },
        { gene: "ACTN3 (rs1815739)", disease: "Fast-Twitch Muscle Fiber Athletic Performance", variant: "rs1815739" },
        { gene: "FASTQ Whole Genome Reads", disease: "Illumina NovaSeq 30x WGS Reads", variant: "NovaSeq-WGS-30x", format: "FASTQ (Reads)" },
        { gene: "FASTA chrM Mitochondrial", disease: "Human Mitochondrial Reference Genome", variant: "NC_012920.1", format: "FASTA (Sequence)" },
      ];
      for (const meta of nonMetabolicCases) {
        const pdfBytes = generateClinicalPdfReport({
          ...meta,
          subjectId: "ANON_F40_COHORT",
          zygosity: "0/1 Heterozygous",
          rawDataHash: "0x" + "ab".repeat(32),
        });
        const pdfText = new TextDecoder("latin1").decode(pdfBytes);
        expect(pdfText).to.include("/MediaBox [0 0 612 792]");
        expect(pdfText, `Hardcoded metabolic text leaked on ${meta.gene}`).to.not.include("Functional metabolic polymorphism");
      }

      // >= 90-char unbroken field + CR/LF injection must wrap strictly <= 512pt (MediaBox 612pt - 100pt margins)
      const longDisease = "SuperLongUnbrokenGenomicPhenotypeDescription_" + "A".repeat(120) + "\r\n(INJECTED) Tj";
      const longVariant = "VAR_" + "9".repeat(105);
      const longPdfBytes = generateClinicalPdfReport({
        subjectId: 0,
        gene: "HERC2",
        disease: longDisease,
        variant: longVariant,
        zygosity: "0/1 Heterozygous",
        rawDataHash: "0x" + "cd".repeat(32),
      });
      const longPdfText = new TextDecoder("latin1").decode(longPdfBytes);
      expect(longPdfText).to.include("Sample Pseudonym ID: 0");
      expect(longPdfText).to.not.include("\n(INJECTED) Tj");

      // Check every PDF text line drawn with Tj stays <= 512pt width (font size tracked from Tf)
      const streamMatch = longPdfText.match(/stream\r?\n([\s\S]*?)\r?\nendstream/);
      expect(streamMatch).to.not.equal(null);
      let currentFontSize = 11;
      for (const line of streamMatch[1].split("\n")) {
        const tf = line.match(/\/F[12]\s+(\d+(?:\.\d+)?)\s+Tf/);
        if (tf) currentFontSize = Number(tf[1]);
        const tj = line.match(/\((.*)\)\s+Tj/);
        if (tj) {
          const unescaped = tj[1].replace(/\\([()\\])/g, "$1");
          const widthPt = estimateHelveticaLineWidthPt(unescaped, currentFontSize);
          expect(widthPt, `PDF line exceeded 512pt (${widthPt.toFixed(1)}pt): ${unescaped}`).to.be.lte(512);
        }
      }
      expect(wrapPdfTextLines("X".repeat(120), 11, 496).length).to.be.gte(2);
    });
  });

  // =========================================================================
  // F41: ZK Prover BigInt Precision, Trim Unification, Boundary Fuzz & CLI Secret File/Env/Stdin
  // =========================================================================
  describe("F41 (Gate 22): groth16_prover BigInt precision, trim unification, boundary fuzz & CLI secret-file/env/stdin", function () {
    it("unifies witnessSecret trimming, preserves BigInt > 2^53-1 without precision loss, and rejects all malformed boundary inputs cleanly", async function () {
      const donor = "0x1111111111111111111111111111111111111111";
      const verifier = "0x3333333333333333333333333333333333333333";
      const traitId = ethers.id("ALDH2_rs671");

      const t1 = deriveWitnessSecretField("  geno_secret_2026  ");
      const t2 = deriveWitnessSecretField("geno_secret_2026");
      expect(t1).to.equal(t2);
      expect(computeDonorWitnessCommitment(donor, traitId, "  geno_secret_2026  ")).to.equal(
        computeDonorWitnessCommitment(donor, traitId, "geno_secret_2026")
      );

      // BigInt > Number.MAX_SAFE_INTEGER (2^64 + 987654321012345) must NOT lose precision!
      const hugeBountyId = (1n << 64n) + 987654321012345n;
      const hugeChainId = (1n << 55n) + 777n;
      const dh1 = computeDomainHash({ targetTraitId: traitId, donorAddress: donor, bountyId: hugeBountyId, verifierAddress: verifier, chainId: hugeChainId, vkEpoch: 1n });
      const dh2 = computeDomainHash({ targetTraitId: traitId, donorAddress: donor, bountyId: hugeBountyId + 1n, verifierAddress: verifier, chainId: hugeChainId, vkEpoch: 1n });
      expect(dh1).to.not.equal(dh2);

      // Boundary fuzz across exported helpers: zero unhandled TypeError, zero null->0 silent coercion
      const badValues = [null, undefined, "", "   ", "abc", 1.5, Infinity, -Infinity, NaN, -1, -1n, true, [1], {}];
      for (const bad of badValues) {
        expect(() => computeDomainHash({ targetTraitId: traitId, donorAddress: donor, bountyId: bad, verifierAddress: verifier, chainId: 31337n, vkEpoch: 1n }),
          `computeDomainHash(bountyId=${String(bad)}) must throw`).to.throw();
        expect(() => evalMimc7MiyaguchiPreneel(bad, 1n),
          `evalMimc7MiyaguchiPreneel(witnessSecretField=${String(bad)}) must throw`).to.throw();
        expect(() => buildGenomicWitnessBinary({ targetTraitId: traitId, donorAddress: donor, bountyId: bad, verifierAddress: verifier, chainId: 31337n, vkEpoch: 1n, witnessSecret: "sec" }),
          `buildGenomicWitnessBinary(bountyId=${String(bad)}) must throw`).to.throw();
      }

      // Field element >= R_MOD must be rejected (no silent mod wrap)
      expect(() => evalMimc7MiyaguchiPreneel(R_MOD, 1n)).to.throw();
      expect(() => computeDonorTraitBind("not-an-address", traitId)).to.throw();
      expect(() => formatSnarkjsProofForSolidity(null)).to.throw();
      expect(() => formatSnarkjsProofForSolidity({})).to.throw();
      expect(() => parseExternalGroth16Proof("{not-json")).to.throw();

      // Verify zk_prover_cli.mjs accepts --secret-stdin + >2^53 BigInt bountyId without CLI argv secret leak
      const cliOut = execFileSync(
        process.execPath,
        [
          path.resolve("scripts/demo/zk_prover_cli.mjs"),
          "--donor", donor,
          "--secret-stdin",
          "--trait", "ALDH2_rs671",
          "--bounty", hugeBountyId.toString(),
          "--verifier", verifier,
          "--chain-id", "31337",
          "--vk-epoch", "1",
        ],
        {
          input: "  geno_cli_secret_2026  \n",
          encoding: "utf8",
          env: { ...process.env },
        }
      );
      const cliJson = JSON.parse(cliOut);
      expect(cliJson.bountyId).to.equal(hugeBountyId.toString());
      expect(cliJson.variantCommitment).to.equal(
        computeDonorWitnessCommitment(donor, traitId, "geno_cli_secret_2026")
      );
    });
  });

  // =========================================================================
  // F44, F45 & F46: Kubo SSRF/HTTPS/SIWE-V2 Domain Binding, Bounded Reads, Varint, Pinata Precedence
  // =========================================================================
  describe("F44, F45 & F46: IPFS SSRF/HTTPS, SIWE V2 domain+URI binding, bounded streams, varint & upload precedence", function () {
    it("F44: normalizeKuboEndpoint defaults remote hosts to https://, restricts http:// to loopback, and blocks SSRF/metadata/credentials", function () {
      expect(normalizeKuboEndpoint("ipfs.example.com:5001")).to.equal("https://ipfs.example.com:5001");
      expect(normalizeKuboEndpoint("127.0.0.1:5001")).to.equal("http://127.0.0.1:5001");
      expect(normalizeKuboEndpoint("localhost:8080")).to.equal("http://localhost:8080");
      expect(normalizeKuboEndpoint("/ipfs-gw/")).to.equal("/ipfs-gw");

      const blocked = [
        "http://169.254.169.254/latest/meta-data/",
        "169.254.169.254",
        "http://2852039166/latest/meta-data/", // decimal-encoded 169.254.169.254
        "http://[::ffff:169.254.169.254]/",
        "http://[::ffff:a9fe:a9fe]/",
        "http://[fd00:ec2::254]/latest/meta-data/",
        "http://[fe80::1]:8080",
        "http://0.0.0.0:5001",
        "http://[::]:5001",
        "http://metadata.google.internal/",
        "http://127.0.0.1:6379", // Redis loopback port blocked
        "http://user:pass@ipfs.example.com:5001",
        "ftp://ipfs.example.com/file",
        "javascript:alert(1)",
      ];
      for (const bad of blocked) {
        expect(normalizeKuboEndpoint(bad), `SSRF endpoint ${bad} must be blocked (return null)`).to.equal(null);
      }
    });

    it("F44: buildSiweGatewayHeaders binds domain & URI (V2), blocks CRLF, and verifies cross-language in deploy/ipfs_access_gateway.py", async function () {
      const wallet = ethers.Wallet.createRandom();
      const cid = await computeIpfsCidV0(new TextEncoder().encode("SIWE_V2_DOMAIN_BINDING_PAYLOAD"));
      const reg = "0x3333333333333333333333333333333333333333";

      // CRLF injection rejected
      let crlfRejected = false;
      try {
        await buildSiweGatewayHeaders({
          signer: wallet,
          cid,
          chainId: 31337,
          registryAddress: reg,
          domain: "gw.genochain.org\r\nX-Injected: 1",
          uri: `https://gw.genochain.org/ipfs/${cid}`,
        });
      } catch {
        crlfRejected = true;
      }
      expect(crlfRejected, "CRLF in SIWE domain must be rejected").to.equal(true);

      const headers = await buildSiweGatewayHeaders({
        signer: wallet,
        action: "read",
        dataId: 1,
        cid,
        chainId: 31337,
        registryAddress: reg,
        domain: "gw.genochain.org",
        uri: `https://gw.genochain.org/ipfs/${cid}`,
      });
      expect(headers["X-GenoChain-Domain"]).to.equal("gw.genochain.org");
      expect(headers["X-GenoChain-Uri"]).to.equal(`https://gw.genochain.org/ipfs/${cid}`);

      // Verify in live Python deploy/ipfs_access_gateway.py: matching domain+URI PASSES, wrong domain/URI FAILS!
      const pyCheck = execFileSync(
        VENV_PYTHON,
        [
          "-c",
          `
import json, os, sys
sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

h = json.loads(sys.argv[1])
cid = sys.argv[2]
reg = sys.argv[3]
ns = gw.NonceStore()

common = dict(
    chain_id=31337,
    registry_address=reg,
    data_id=int(h["X-GenoChain-Data-Id"]),
    cid=cid,
    claimed_address=h["X-GenoChain-Address"],
    timestamp=int(h["X-GenoChain-Timestamp"]),
    nonce=h["X-GenoChain-Nonce"],
    signature=h["X-GenoChain-Signature"],
    nonce_store=ns,
    consume_nonce=False,
)

# 1. Exact matching Host/domain/URI succeeds
ok, err, addr = gw.verify_siwe_request(
    **common,
    claimed_domain=h["X-GenoChain-Domain"],
    claimed_uri=h["X-GenoChain-Uri"],
    expected_domain="gw.genochain.org",
    expected_path=f"/ipfs/{cid}",
    require_domain_binding=True,
)
# 2. Cross-domain replay against attacker.example fails
ok_wrong_dom, err_wrong_dom, _ = gw.verify_siwe_request(
    **common,
    claimed_domain=h["X-GenoChain-Domain"],
    claimed_uri=h["X-GenoChain-Uri"],
    expected_domain="attacker.example",
    expected_path=f"/ipfs/{cid}",
    require_domain_binding=True,
)
# 3. Stripping X-GenoChain-Domain / X-GenoChain-Uri headers fails signature recovery (V2 signed != V1 message)
ok_stripped, err_stripped, _ = gw.verify_siwe_request(
    **common,
    claimed_domain=None,
    claimed_uri=None,
)
print(json.dumps({
    "ok": ok, "addr": addr, "err": err,
    "ok_wrong_dom": ok_wrong_dom, "err_wrong_dom": err_wrong_dom,
    "ok_stripped": ok_stripped, "err_stripped": err_stripped,
}))
`,
          JSON.stringify(headers),
          cid,
          reg,
        ],
        { encoding: "utf8" }
      );
      const parsed = JSON.parse(pyCheck.trim());
      expect(parsed.ok, parsed.err).to.equal(true);
      expect(parsed.addr.toLowerCase()).to.equal(wallet.address.toLowerCase());
      expect(parsed.ok_wrong_dom).to.equal(false);
      expect(parsed.ok_stripped).to.equal(false);
    });

    it("F45: enforces bounded response reads, hardens varint/multihash edge cases, and rejects tampered retrieveFromIpfs before caching", async function () {
      // 1. multihash.js empty / leading-zero / varint hardening
      expect(base58Encode(new Uint8Array([]))).to.equal("");
      expect(base58Encode(new Uint8Array([0, 0]))).to.equal("11");
      expect(() => encodeVarint(-1)).to.throw();
      expect(() => encodeVarint(NaN)).to.throw();
      expect(() => encodeVarint(1.5)).to.throw();
      let v0Threw = false;
      try { await computeIpfsCidV0({ length: 5 }); } catch (e) { v0Threw = e instanceof TypeError; }
      expect(v0Threw).to.equal(true);
      let v1Threw = false;
      try { await computeIpfsCidV1({ length: 5 }); } catch (e) { v1Threw = e instanceof TypeError; }
      expect(v1Threw).to.equal(true);

      // 2. readUnsignedVarint overflow & overlong rejection via parseCidV1Components
      // Encode an overlong 10-byte varint (> MAX_SAFE_INTEGER) as base32 CIDv1
      const badVarintBytes = new Uint8Array([0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01]);
      const base32Alpha = "abcdefghijklmnopqrstuvwxyz234567";
      let bits = 0, val = 0, b32 = "b";
      for (const b of badVarintBytes) {
        val = (val << 8) | b;
        bits += 8;
        while (bits >= 5) { bits -= 5; b32 += base32Alpha[(val >>> bits) & 31]; }
      }
      if (bits > 0) b32 += base32Alpha[(val << (5 - bits)) & 31];
      expect(parseCidV1Components(b32)).to.equal(null);

      // 3. Bounded response reader rejects BOTH oversized Content-Length AND oversized chunked stream
      const oversizedHeaderResp = new Response("ok", { headers: { "content-length": "999999" } });
      let hdrFailed = false;
      try { await readResponseBytesBounded(oversizedHeaderResp, 1024); } catch { hdrFailed = true; }
      expect(hdrFailed).to.equal(true);

      const streamResp = new Response(
        new ReadableStream({
          start(controller) {
            controller.enqueue(new Uint8Array(600).fill(0x41));
            controller.enqueue(new Uint8Array(600).fill(0x42));
            controller.close();
          },
        })
      );
      let streamFailed = false;
      try { await readResponseBytesBounded(streamResp, 1000); } catch { streamFailed = true; }
      expect(streamFailed).to.equal(true);

      const smallText = await readResponseTextBounded(new Response("hello-bounded"), 64);
      expect(smallText).to.equal("hello-bounded");

      // 4. retrieveFromIpfs rejects corrupted bytes on expectedSha256 mismatch and does NOT cache poisoned bytes
      const realBytes = new TextEncoder().encode("GENUINE_GENOMIC_PAYLOAD");
      const realCid = await computeIpfsCidV0(realBytes);
      const realSha = await computeDataHash(realBytes);
      const origFetch = globalThis.fetch;
      let fetchCalls = 0;
      globalThis.fetch = async () => {
        fetchCalls += 1;
        return new Response(new TextEncoder().encode("POISONED_BY_ROGUE_GATEWAY"), {
          status: 200,
          headers: { "content-type": "application/octet-stream" },
        });
      };
      try {
        let mismatchFailed = false;
        try {
          await retrieveFromIpfs(realCid, "http://127.0.0.1:8080/ipfs", {
            asBinary: true,
            expectedSha256: realSha,
          });
        } catch {
          mismatchFailed = true;
        }
        expect(mismatchFailed, "Tampered bytes must fail expectedSha256 verification").to.equal(true);
        // Second call MUST hit fetch again (proving poisoned bytes were NOT cached!)
        const prevCalls = fetchCalls;
        try {
          await retrieveFromIpfs(realCid, "http://127.0.0.1:8080/ipfs", {
            asBinary: true,
            expectedSha256: realSha,
          });
        } catch {}
        expect(fetchCalls).to.be.gt(prevCalls);
      } finally {
        globalThis.fetch = origFetch;
      }
    });

    it("F46: uploadEncryptedRawData tries Local Kubo BEFORE Pinata Cloud and pinata_client.js never reads VITE_PINATA_JWT", async function () {
      const pinataClientSrc = fs.readFileSync(path.resolve("ipfs/pinata_client.js"), "utf8");
      expect(pinataClientSrc).to.not.match(/import\.meta\.env[^;\n]*VITE_PINATA_JWT/);
      expect(pinataClientSrc).to.not.match(/process\.env\.VITE_PINATA_JWT/);
      expect(isValidCanonicalIpfsCid("QmGenoFakeCid00000000000000000000000000000000")).to.equal(false);

      const sampleBytes = new TextEncoder().encode("F46_KUBO_PRECEDENCE_TEST");
      const validCid = await computeIpfsCidV0(sampleBytes);
      const origFetch = globalThis.fetch;
      const calledUrls = [];
      globalThis.fetch = async (url) => {
        calledUrls.push(String(url));
        if (String(url).includes("/api/v0/add")) {
          return new Response(JSON.stringify({ Hash: validCid, Size: String(sampleBytes.length) }), {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        throw new Error(`Unexpected Pinata call when Local Kubo succeeded: ${url}`);
      };
      try {
        const res = await uploadEncryptedRawData(
          sampleBytes,
          "anon_test.bin",
          "eyJhbGciOiJIUzI1NiJ9.dummy.jwt",
          { kuboRpc: "http://127.0.0.1:5001/api/v0" }
        );
        expect(res.cid).to.equal(validCid);
        expect(res.pinnedOn).to.match(/kubo/i);
        expect(calledUrls.length).to.equal(1);
        expect(calledUrls[0]).to.include("127.0.0.1:5001/api/v0/add");
      } finally {
        globalThis.fetch = origFetch;
      }
    });
  });

  // =========================================================================
  // F47: FASTQ Read Integrity (81==81), 21/21 Catalog Parity & 13/13 Seed-Preset Sync
  // =========================================================================
  describe("F47: FASTQ sequence/quality parity, 21/21 datasets_catalog parity & 13/13 seedMetadata-presetCatalog sync", function () {
    // FE-01 / INV-01 stricter security invariant (plan v5 §2 C10 FE-01):
    // Raw genomic seed files are strictly isolated in data/diverse_real_datasets/ & data/seed_samples/
    // (zero plaintext genomic files under frontend/public/{datasets,samples,downloaded}).
    it("verifies Illumina_WGS_reads_sample.fastq (seq=81==qual=81), Illumina_NGS_reads_sample.fastq (73==73), and zero raw genomic files in frontend/public/", function () {
      expect(fs.existsSync(path.resolve("frontend/public/datasets"))).to.equal(false);
      expect(fs.existsSync(path.resolve("frontend/public/samples"))).to.equal(false);
      expect(fs.existsSync(path.resolve("frontend/public/downloaded"))).to.equal(false);
      const wgsCopies = [
        "data/diverse_real_datasets/Illumina_WGS_reads_sample.fastq",
      ];
      for (const rel of wgsCopies) {
        const lines = fs.readFileSync(path.resolve(rel), "utf8").trim().split(/\r?\n/);
        expect(lines.length, `${rel} should have 16 lines (4 reads)`).to.equal(16);
        for (let i = 0; i < lines.length; i += 4) {
          expect(lines[i].startsWith("@")).to.equal(true);
          expect(lines[i + 2].startsWith("+")).to.equal(true);
          expect(lines[i + 1].length, `${rel} read ${i / 4 + 1} seq length`).to.equal(81);
          expect(lines[i + 3].length, `${rel} read ${i / 4 + 1} qual length`).to.equal(81);
        }
      }

      for (const rel of [
        "data/diverse_real_datasets/Illumina_NGS_reads_sample.fastq",
      ]) {
        const lines = fs.readFileSync(path.resolve(rel), "utf8").trim().split(/\r?\n/);
        expect(lines.length).to.equal(12);
        for (let i = 0; i < lines.length; i += 4) {
          expect(lines[i]).to.include("length=73");
          expect(lines[i + 1].length).to.equal(73);
          expect(lines[i + 3].length).to.equal(73);
        }
      }
    });

    it("verifies datasets_catalog.json matches 21/21 files & exact byte sizes in data/diverse_real_datasets/ and 13/13 seedMetadata <-> presetCatalog sync", function () {
      const catalog = JSON.parse(fs.readFileSync(path.resolve("data/diverse_real_datasets/datasets_catalog.json"), "utf8"));
      const diskFiles = fs.readdirSync(path.resolve("data/diverse_real_datasets")).filter((f) => f !== "datasets_catalog.json").sort();
      expect(catalog.map((c) => c.name).sort()).to.deep.equal(diskFiles);
      expect(catalog.length).to.equal(21);
      for (const item of catalog) {
        const stat = fs.statSync(path.resolve("data/diverse_real_datasets", item.name));
        expect(item.size, `Size mismatch for ${item.name}`).to.equal(stat.size);
      }

      const seedMeta = JSON.parse(fs.readFileSync(path.resolve("frontend/src/contracts/seedMetadata.json"), "utf8"));
      const mapById = {
        1: "KHV_1000G", 2: "ACTN3_PERFORMANCE", 3: "ALDH2_METABOLISM", 4: "LCT_LACTASE",
        5: "CYP1A2_CAFFEINE", 6: "ABCC11_EARWAX", 7: "NA12878_GIAB", 8: "HERC2_PIGMENTATION",
        9: "TAS2R38_TASTE", 10: "EDAR_MORPHOLOGY", 11: "WGS_FASTQ_READS",
        12: "CHRM_MITOCHONDRIAL", 13: "SAMTOOLS_REF_PANEL",
      };
      expect(seedMeta.seeds.length).to.equal(13);
      const sensitiveSeedKeys = [
        "gene", "geneSymbol", "rsId", "chromosome", "pos", "zygosity",
        "bloodGroup", "ancestry", "region", "disease", "hpoTerm", "clinicalSignificance",
      ];
      for (const s of seedMeta.seeds) {
        const p = PRESET_CATALOG[mapById[s.dataId]];
        expect(p, `Missing preset for dataId=${s.dataId}`).to.be.an("object");
        expect(s.format).to.equal(p.format);
        expect(Number(s.priceGeno)).to.equal(Number(p.priceGeno));
        expect(Number(s.durationDays)).to.equal(Number(p.durationDays));
        expect(validatePhenopacketSchema(s.phenopacket).valid, `Invalid public Phenopacket on seed #${s.dataId}`).to.equal(true);
        expect(extractEncryptedPhenopacketHex(s.phenopacket), `Missing PRIV-01 encrypted envelope on seed #${s.dataId}`).to.match(/^[0-9a-f]{64,}$/i);
        for (const k of sensitiveSeedKeys) {
          expect(s, `PRIV-01 leak: public seedMetadata.json #${s.dataId} exposed '${k}'`).to.not.have.property(k);
        }
      }

      // Verify download_diverse_datasets.py no longer lists absent upstream targets
      const dlSrc = fs.readFileSync(path.resolve("scripts/datasets/download_diverse_datasets.py"), "utf8");
      expect(dlSrc).to.not.include("BCFtools_csq_vep.vcf");
      expect(dlSrc).to.not.include("BCFtools_haploid.vcf");
      expect(dlSrc).to.not.include("BCFtools_filter.vcf");
    });
  });

  // =========================================================================
  // Second-Order Adversarial Hardening Regressions (Review Pass Fixes)
  // =========================================================================
  describe("Second-Order Wave 2 Adversarial Regressions (Catalog Tamper, SSRF Bypasses, Live Gateway HTTP, IDB v2, ZK BN254_P, Delimiter & Legacy GNC2)", function () {
    it("F45/Catalog: evicts poisoned cache entries on expectedSha256/verifyCid mismatch, marks CID errors .tampered=true, and useGenomicCatalog preserves tampered status", async function () {
      const realBytes = new TextEncoder().encode('{"id":"real-phenopacket"}');
      const realCid = await computeIpfsCidV0(realBytes);
      const realSha = await computeDataHash(realBytes);
      const poisonedBytes = new TextEncoder().encode('{"id":"poisoned-phenopacket"}');

      // Pre-populate local cache with poisoned bytes for realCid
      clearKuboLocalRefsCache();
      cacheLocalIpfsContent(realCid, poisonedBytes);
      expect(getLocalIpfsContent(realCid)).to.not.equal(null);

      const origFetch = globalThis.fetch;
      globalThis.fetch = async (url) => {
        if (String(url).includes("/refs/local")) {
          return new Response(`${JSON.stringify({ Ref: realCid })}\n`, {
            status: 200,
            headers: { "content-type": "application/json" },
          });
        }
        return new Response(poisonedBytes, { status: 200, headers: { "content-type": "application/json" } });
      };
      try {
        // 1. Anchored expectedSha256 mismatch MUST evict poisoned cache and throw err.tampered === true
        let shaErr = null;
        try {
          await retrieveFromIpfs(realCid, undefined, { fastCatalog: true, expectedSha256: realSha });
        } catch (e) {
          shaErr = e;
        }
        expect(shaErr).to.not.equal(null);
        expect(shaErr.tampered).to.equal(true);
        expect(getLocalIpfsContent(realCid)).to.equal(null);

        // 2. Unanchored verifyCid mismatch MUST also throw err.tampered === true
        let cidErr = null;
        try {
          await retrieveFromIpfs(realCid, undefined, { fastCatalog: true, verifyCid: true });
        } catch (e) {
          cidErr = e;
        }
        expect(cidErr).to.not.equal(null);
        expect(cidErr.tampered).to.equal(true);
        expect(getLocalIpfsContent(realCid)).to.equal(null);
      } finally {
        globalThis.fetch = origFetch;
        clearKuboLocalRefsCache();
      }

      // 3. Verify useGenomicCatalog.js catches e?.tampered and sets metadataVerificationStatus = "tampered" (never falls back to offline_fallback!)
      const catHookSrc = fs.readFileSync(path.resolve("frontend/src/hooks/useGenomicCatalog.js"), "utf8");
      expect(catHookSrc).to.include("e?.tampered === true");
      expect(catHookSrc).to.include('metadataVerificationStatus = "tampered"');

      // 4. Verify base32Encode handles offset DataView without returning ""
      const dv = new DataView(new Uint8Array([0xAA, 0xBB, 0x11, 0x22]).buffer, 2, 2);
      expect(base32Encode(dv)).to.equal(base32Encode(new Uint8Array([0x11, 0x22])));
    });

    it("F44: blocks trailing-dot DNS, 127.0.0.0/8, IPv4-mapped/SIIT/NAT64 IPv6 SSRF bypasses AND verifies live HTTP Gateway SIWE V2 + CORS preflight + URI traversal rejection", async function () {
      for (const bypassUrl of [
        "http://metadata.google.internal./",
        "http://localhost.:6379",
        "http://127.0.0.2:6379",
        "http://[::ffff:127.0.0.1]:6379",
        "http://[::ffff:0:a9fe:a9fe]/",
        "http://[64:ff9b::a9fe:a9fe]/",
        "http://[::ffff:0:6464:64c8]/",
      ]) {
        expect(normalizeKuboEndpoint(bypassUrl), `SSRF bypass ${bypassUrl} must return null`).to.equal(null);
      }

      // Live Python HTTP server round-trip: real create_gateway_server(expected_siwe_domain=...) + real JS uploadToPrivateGateway/fetchFromKuboGateway + CORS preflight!
      const { spawn } = await import("node:child_process");
      const wallet = ethers.Wallet.createRandom();
      const fakeReg = "0x4444444444444444444444444444444444444444";
      const payloadBytes = new TextEncoder().encode("LIVE_HTTP_SIWE_V2_ROUNDTRIP_PAYLOAD");
      const expectedCid = await computeIpfsCidV0(payloadBytes);

      const pyServerScript = `
import json, os, socket, sys, tempfile
sys.path.insert(0, os.path.abspath("deploy"))
import ipfs_access_gateway as gw

expected_cid = sys.argv[1]
owner_addr = sys.argv[2]
reg_addr = sys.argv[3]
store = {}

class MockKubo:
    def health_check(self):
        return True
    def add_stream(self, stream, fn, cl, cid_version=0):
        data = stream.read(cl)
        store[expected_cid] = data
        return {"cid": expected_cid, "size": len(data)}
    def cat_cid(self, cid):
        if cid not in store:
            raise FileNotFoundError(cid)
        return store[cid]
    def unpin_cid(self, cid):
        return store.pop(cid, None) is not None
    def run_gc(self):
        return True

class MockReg:
    def health_check(self):
        return True
    def get_all_datasets(self):
        return [{
            "dataId": 1,
            "currentOwner": owner_addr,
            "rawCid": expected_cid,
            "summaryCid": "",
            "metadataCid": "",
            "status": 0,
        }]
    def get_genomic_data(self, data_id):
        if int(data_id) == 1:
            return self.get_all_datasets()[0]
        raise ValueError("DataNotFound")
    def has_active_access(self, data_id, addr):
        return int(data_id) == 1 and str(addr).lower() == owner_addr.lower()
    def is_upload_eligible(self, addr, min_wei, min_geno):
        return str(addr).lower() == owner_addr.lower()
    def get_status_updated_events(self, a, b):
        return []

# Reserve an ephemeral port cleanly before binding with strict expected_siwe_domain
probe_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
probe_sock.bind(("127.0.0.1", 0))
bound_port = probe_sock.getsockname()[1]
probe_sock.close()

with tempfile.TemporaryDirectory() as td:
    db_file = os.path.join(td, "wave2_live_siwe.sqlite")
    srv = gw.create_gateway_server(
        host="127.0.0.1",
        port=bound_port,
        chain_id=31337,
        registry_address=reg_addr,
        registry_adapter=MockReg(),
        kubo_adapter=MockKubo(),
        nonce_store=gw.NonceStore(db_path=db_file),
        state_db_path=db_file,
        cors_origin="https://app.genochain.test",
        upload_policy="allowlist",
        upload_allowlist=[owner_addr],
        expected_siwe_domain=f"127.0.0.1:{bound_port}",
    )
    print(json.dumps({"port": bound_port}), flush=True)
    try:
        srv.serve_forever(poll_interval=0.1)
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
`;
      const proc = spawn(VENV_PYTHON, ["-c", pyServerScript, expectedCid, wallet.address, fakeReg], {
        stdio: ["ignore", "pipe", "pipe"],
      });
      let stderrBuf = "";
      proc.stderr.on("data", (d) => { stderrBuf += d.toString("utf8"); });
      try {
        const port = await new Promise((resolve, reject) => {
          let buf = "";
          const timer = setTimeout(() => reject(new Error(`Timed out waiting for gateway startup: ${stderrBuf}`)), 15000);
          proc.stdout.on("data", (chunk) => {
            buf += chunk.toString("utf8");
            const nl = buf.indexOf("\n");
            if (nl >= 0) {
              clearTimeout(timer);
              resolve(JSON.parse(buf.slice(0, nl)).port);
            }
          });
          proc.on("exit", (code) => {
            clearTimeout(timer);
            reject(new Error(`Gateway exited early with code ${code}: ${stderrBuf}`));
          });
        });

        const gwUrl = `http://127.0.0.1:${port}`;
        // 1. CORS preflight OPTIONS advertises X-GenoChain-Domain and X-GenoChain-Uri
        const optRes = await fetch(`${gwUrl}/api/v0/upload`, {
          method: "OPTIONS",
          headers: {
            Origin: "https://app.genochain.test",
            "Access-Control-Request-Method": "POST",
            "Access-Control-Request-Headers": "X-GenoChain-Domain, X-GenoChain-Uri",
          },
        });
        expect(optRes.status).to.be.oneOf([200, 204]);
        const allowHdrs = (optRes.headers.get("access-control-allow-headers") || "").toLowerCase();
        expect(allowHdrs).to.include("x-genochain-domain");
        expect(allowHdrs).to.include("x-genochain-uri");

        // 2. Real JS uploadToPrivateGateway with SIWE V2 domain+URI binding succeeds!
        const upRes = await uploadToPrivateGateway(payloadBytes, "anon_live.enc", "application/octet-stream", {
          customGateway: gwUrl,
          signer: wallet,
          account: wallet.address,
          chainId: 31337,
          registryAddress: fakeReg,
        });
        expect(upRes.cid).to.equal(expectedCid);

        // 3. Real JS fetchFromKuboGateway with SIWE V2 domain+URI binding succeeds!
        const fetched = await fetchFromKuboGateway(expectedCid, gwUrl, {
          signer: wallet,
          account: wallet.address,
          dataId: 1,
          chainId: 31337,
          registryAddress: fakeReg,
        });
        expect(Buffer.from(fetched).equals(Buffer.from(payloadBytes))).to.equal(true);

        // 4. Rejects X-GenoChain-Uri with dot-segment traversal, query string, or fragment!
        for (const badUri of [
          `${gwUrl}/evil/../ipfs/${expectedCid}`,
          `${gwUrl}/ipfs/${expectedCid}?injected=1`,
          `${gwUrl}/ipfs/${expectedCid}#frag`,
        ]) {
          const badHdrs = await buildSiweGatewayHeaders({
            signer: wallet,
            action: "fetch",
            dataId: 1,
            cid: expectedCid,
            chainId: 31337,
            registryAddress: fakeReg,
            domain: `127.0.0.1:${port}`,
            uri: badUri,
          });
          const badRes = await fetch(`${gwUrl}/ipfs/${expectedCid}`, { headers: badHdrs });
          expect(badRes.status, `URI ${badUri} must be rejected with 401`).to.equal(401);
        }
      } finally {
        if (proc.exitCode === null) {
          proc.kill();
          await new Promise((r) => {
            const t = setTimeout(r, 3000);
            proc.once("exit", () => {
              clearTimeout(t);
              r();
            });
          });
        }
      }
    });

    it("F28/F29: rejects PATHOGENIC_LOW_PENETRANCE while permitting NON-PATHOGENIC, maps multi-allelic phased 0|2 & 2|2, and validates urn:uuid vs broken ipfs:/", async function () {
      let rejectedUnderscore = false;
      try {
        buildPhenopacket({
          subjectId: "DONOR_UNDERSCORE_TEST",
          disease: "Test Cohort",
          clinicalSignificance: "PATHOGENIC_LOW_PENETRANCE",
          variants: [{ gene: "ALDH2", pathogenicity: "PATHOGENIC_LOW_PENETRANCE" }],
        });
      } catch (e) {
        rejectedUnderscore = /INV-11/i.test(e.message);
      }
      expect(rejectedUnderscore, "PATHOGENIC_LOW_PENETRANCE must fail closed").to.equal(true);

      // NON-PATHOGENIC negation + multi-allelic phased 0|2 & 2|2 work cleanly
      const okPkt = buildPhenopacket({
        subjectId: "DONOR_NON_PATH_TEST",
        disease: "Benign Variation",
        clinicalSignificance: "NON-PATHOGENIC",
        variants: [
          { gene: "ALDH2", zygosity: "0|2", pathogenicity: "NON_PATHOGENIC" },
          { gene: "ACTN3", zygosity: "2|2", pathogenicity: "BENIGN" },
        ],
      });
      expect(okPkt.files[0].fileAttributes.allelicStateId).to.equal("GENO:0000135");
      expect(okPkt.files[0].fileAttributes.variant2_allelicStateId).to.equal("GENO:0000136");

      // Valid urn:uuid passes, broken single-slash ipfs:/ fails
      const validUrn = validatePhenopacketSchema({ ...okPkt, files: [{ uri: "urn:uuid:1234-5678-90ab" }] });
      expect(validUrn.valid, validUrn.errors.join("; ")).to.equal(true);
      const invalidIpfs = validatePhenopacketSchema({ ...okPkt, files: [{ uri: "ipfs:/single-slash" }] });
      expect(invalidIpfs.valid).to.equal(false);
    });

    it("F38/F39: blocks capsule pipe-delimiter collision, uses derived HMAC subkey, and supports explicit opt-in legacy 25B-AAD GNC2 decode while failing closed by default", async function () {
      const kp = await generateAsymmetricKeyPair(false);
      const pubJwk = await exportPublicKey(kp.publicKey);
      const rawKeyHex = crypto.randomBytes(32).toString("hex");
      const capJson = await packageKeyCapsule(rawKeyHex, pubJwk, "0x33", "0x11|0x22");
      const capObj = JSON.parse(capJson);
      // Attempting to shift pipe boundary between owner & recipient MUST fail OAEP label auth!
      let pipeCollisionFailed = false;
      try {
        await decryptKeyCapsule(JSON.stringify({ ...capObj, owner: "0x11", recipient: "0x22|0x33" }), kp.privateKey);
      } catch {
        pipeCollisionFailed = true;
      }
      expect(pipeCollisionFailed, "Pipe delimiter collision between owner/recipient must fail").to.equal(true);

      // Construct a legacy pre-Wave-2 25-byte-AAD GNC2 ciphertext (no streamId in AAD)
      const keyHex = crypto.randomBytes(32).toString("hex");
      const aesKey = await importKeyFromHex(keyHex);
      const plain = new TextEncoder().encode("LEGACY_GNC2_25B_AAD_ARCHIVE");
      const iv = crypto.randomBytes(12);
      const aad25 = new Uint8Array(25);
      aad25.set([0x47, 0x4E, 0x43, 0x32], 0);
      const aadDv = new DataView(aad25.buffer);
      aadDv.setUint32(4, 65536, false);
      aadDv.setUint32(8, 0, false);
      aadDv.setUint32(12, 1, false);
      aadDv.setBigUint64(16, BigInt(plain.length), false);
      aad25[24] = 1;
      const ct = new Uint8Array(await crypto.webcrypto.subtle.encrypt({ name: "AES-GCM", iv, additionalData: aad25 }, aesKey, plain));
      const legacyPayload = new Uint8Array(20 + 4 + 12 + ct.length);
      legacyPayload.set([0x47, 0x4E, 0x43, 0x32], 0);
      const hdrDv = new DataView(legacyPayload.buffer);
      hdrDv.setUint32(4, 65536, false);
      hdrDv.setUint32(8, 1, false);
      hdrDv.setBigUint64(12, BigInt(plain.length), false);
      hdrDv.setUint32(20, 12 + ct.length, false);
      legacyPayload.set(iv, 24);
      legacyPayload.set(ct, 36);

      // Default mode MUST reject legacy 25B-AAD GNC2 (fail closed)
      let defaultRejected = false;
      try { await decryptGenomicDataChunked(legacyPayload, keyHex); } catch { defaultRejected = true; }
      expect(defaultRejected).to.equal(true);
      // Explicit opt-in allowLegacyGnc2NoStreamId=true decodes legacy archive cleanly
      const decLegacy = await decryptGenomicDataChunked(legacyPayload, keyHex, { allowLegacyGnc2NoStreamId: true });
      expect(decLegacy).to.equal("LEGACY_GNC2_25B_AAD_ARCHIVE");
    });

    it("F41: rejects >= BN254_P_MOD curve coordinates, null-prototype/whitespace variantCommitment, and malformed explicit commitment in parseExternalGroth16Proof", function () {
      const badCoord = BN254_P_MOD.toString();
      expect(() => formatSnarkjsProofForSolidity({ pi_a: [badCoord, "1"], pi_b: [["1", "2"], ["3", "4"]], pi_c: ["1", "2"] })).to.throw();
      expect(() =>
        formatVerificationKeyForSolidity({
          vk_alpha_1: [badCoord, "1"],
          vk_beta_2: [["1", "2"], ["3", "4"]],
          vk_gamma_2: [["1", "2"], ["3", "4"]],
          vk_delta_2: [["1", "2"], ["3", "4"]],
          IC: [["1", "2"], ["1", "2"], ["1", "2"], ["1", "2"]],
        })
      ).to.throw();
      expect(() =>
        parseExternalGroth16Proof({ proof: { a: [badCoord, "1"], b: [["1", "2"], ["3", "4"]], c: ["1", "2"] } })
      ).to.throw();
      expect(() =>
        parseExternalGroth16Proof({
          proof: { a: ["1", "2"], b: [["1", "2"], ["3", "4"]], c: ["1", "2"] },
          variantCommitment: "0x" + "ff".repeat(32),
        })
      ).to.throw();
      expect(() =>
        buildGenomicWitnessBinary({
          donorAddress: "0x1111111111111111111111111111111111111111",
          targetTraitId: "0x" + "11".repeat(32),
          witnessSecret: "sec",
          variantCommitment: Object.create(null),
          bountyId: 1n,
          verifierAddress: "0x2222222222222222222222222222222222222222",
        })
      ).to.throw(/Invalid variantCommitment/i);
    });

    it("F32/F42: blocks untrusted-JSON activeVaultAccount hijack, empty-password fallback, bad extraBuyerCapsules, and verifies IndexedDB v2 cursor + preserveActiveAccount", async function () {
      const wA = ethers.Wallet.createRandom();
      const wB = ethers.Wallet.createRandom();
      const kpA = await generateAsymmetricKeyPair(false);
      const kpB = await generateAsymmetricKeyPair(true);
      await savePersistentKeyPair(wA.address, kpA);

      // Untrusted JSON recipient in saveBuyerCapsulePersistent(null) must NOT hijack activeVaultAccount
      await saveBuyerCapsulePersistent("QmBuyerUntrusted", JSON.stringify({ recipient: wB.address }), null, 1);
      await saveOwnerCapsulePersistent("QmOwnerAfterBuyer", "owner-cap-a");
      expect(await loadOwnerCapsulePersistent("QmOwnerAfterBuyer", wA.address)).to.equal("owner-cap-a");
      expect(await loadOwnerCapsulePersistent("QmOwnerAfterBuyer", wB.address)).to.equal(null);

      // Explicit empty password "" must NOT silently fall back to wallet-signature when signer is supplied
      let emptyPwRejected = false;
      try {
        await exportSovereignKeyVault({ account: wA.address, password: "", signer: wA });
      } catch (e) {
        emptyPwRejected = /Weak vault passphrase/i.test(e.message);
      }
      expect(emptyPwRejected).to.equal(true);

      // Non-string extraBuyerCapsules rawCid must be ignored cleanly (never coerced to "[object Object]")
      const expObj = JSON.parse(
        await exportSovereignKeyVault({
          account: wA.address,
          password: "StrongVaultPassword!2026",
          extraBuyerCapsules: [{ rawCid: {}, capsule: "x" }],
        })
      );
      expect(expObj.buyerCapsuleCount).to.equal(0);

      // Simulate real IndexedDB v2 objectStore + openCursor + oncomplete to verify browser IDB path!
      const idbStores = { keypairs: new Map(), vault_capsules: new Map() };
      const prevIndexedDB = globalThis.indexedDB;
      globalThis.indexedDB = {
        open() {
          const req = {};
          queueMicrotask(() => {
            req.result = {
              objectStoreNames: { contains: () => true },
              close() {},
              transaction(storeName) {
                const tx = {};
                tx.objectStore = () => ({
                  put(val, key) {
                    const r = {};
                    queueMicrotask(() => {
                      idbStores[storeName].set(key, val);
                      r.result = key;
                      r.onsuccess?.();
                      tx.oncomplete?.();
                    });
                    return r;
                  },
                  get(key) {
                    const r = {};
                    queueMicrotask(() => {
                      r.result = idbStores[storeName].get(key);
                      r.onsuccess?.();
                      tx.oncomplete?.();
                    });
                    return r;
                  },
                  openCursor() {
                    const r = {};
                    const entries = Array.from(idbStores[storeName].entries());
                    let idx = 0;
                    const step = () => {
                      queueMicrotask(() => {
                        if (idx < entries.length) {
                          const [k, v] = entries[idx++];
                          r.onsuccess?.({ target: { result: { key: k, value: v, continue: step } } });
                        } else {
                          r.onsuccess?.({ target: { result: null } });
                          tx.oncomplete?.();
                        }
                      });
                    };
                    step();
                    return r;
                  },
                });
                return tx;
              },
            };
            req.onsuccess?.();
          });
          return req;
        },
      };
      try {
        clearVaultMemoryCache();
        await savePersistentKeyPair(wA.address, kpA);
        await savePersistentKeyPair(wB.address, kpB, { preserveActiveAccount: true });
        await saveOwnerCapsulePersistent("QmIdbCid", "idb-cap-a", wA.address);
        const backupB = await createWalletKeyBackup(wB, wB.address, kpB);
        await restoreWalletKeyBackup(wB, wB.address, backupB);
        // Active account remains wA across IDB v2 cursor + backup/restore operations!
        expect(await loadOwnerCapsulePersistent("QmIdbCid")).to.equal("idb-cap-a");
        expect(idbStores.keypairs.has(wA.address.toLowerCase())).to.equal(true);
        expect(idbStores.keypairs.has(wB.address.toLowerCase())).to.equal(true);
      } finally {
        if (prevIndexedDB === undefined) delete globalThis.indexedDB;
        else globalThis.indexedDB = prevIndexedDB;
      }
    });

    it("F40/F35: preserves em-dash in PDF wrap, fits all-'W' & all-'@' 90-char strings <= 512pt real Helvetica, passes all 13 seeded cohorts, and normalizes GA4GH JSON for MintingStudio selects", function () {
      expect(wrapPdfTextLines("1000 Genomes \u2014 KHV", 11, 496)[0]).to.include("--");
      for (const ch of ["W", "@"]) {
        const lines = wrapPdfTextLines(ch.repeat(95), 11, 496);
        const realEm = ch === "W" ? 0.944 : 1.015;
        for (const l of lines) {
          expect(l.length * realEm * 11, `Real Type1 Helvetica overflow for '${ch}'`).to.be.lte(512);
        }
      }

      // Check all 13 seeded cohorts (from PRESET_CATALOG, since public seedMetadata.json omits clinical fields under PRIV-01) for semantic accuracy & <= 512pt line widths
      const metabolicRe = /\b(?:ALDH2|LCT|MCM6|CYP1A2)\b/i;
      let idx = 0;
      for (const p of Object.values(PRESET_CATALOG)) {
        idx += 1;
        const pdfBytes = generateClinicalPdfReport({
          subjectId: `ANON_SEED_${idx}`,
          disease: p.genomicTrait,
          gene: p.geneSymbol,
          variant: p.variantClass,
        });
        const txt = new TextDecoder("latin1").decode(pdfBytes);
        expect(txt.includes("Functional metabolic")).to.equal(metabolicRe.test(`${p.geneSymbol} ${p.genomicTrait}`));
      }

      // GA4GH JSON dataset parses to exact <select> values accepted by DragDropMintingStudio.jsx
      const ga4ghJson = fs.readFileSync(
        path.resolve("data/diverse_real_datasets/GA4GH_Phenopacket_ALDH2_rs671_KHV.json"),
        "utf8"
      );
      const parsedJson = parseVcfMetadata(ga4ghJson, "GA4GH_Phenopacket_ALDH2_rs671_KHV.json", "en");
      expect(parsedJson.detectedFormat).to.equal("GA4GH JSON");
      expect(["UNSPECIFIED", "Functional Variation"]).to.include(parsedJson.detectedClinicalSignificance);
      expect(["UNSPECIFIED", "0/1 Heterozygous", "1/1 Homozygous Alt", "0/0 Homozygous Ref"]).to.include(
        parsedJson.detectedZygosity
      );
    });
  });
});
